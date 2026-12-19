// Copying files into a volume, and locking a drive while keeping its files (Import.h).
#include "Import.h"
#include "VolumeInternal.h"

#include "sha.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

namespace chaff::volume {

namespace fs = std::filesystem;
using chaff::detail::Report;

namespace {

constexpr size_t kChunk = 1 << 20;
constexpr uint64_t kCommitEvery = 64ull << 20;
constexpr size_t kDigest = CryptoPP::SHA256::DIGESTSIZE;
using Digest = std::array<uint8_t, kDigest>;

fs::path PathOf(const std::string& utf8) { return fs::path(std::u8string(utf8.begin(), utf8.end())); }
std::string Utf8Of(const fs::path& p)
{
    const std::u8string s = p.u8string();
    return std::string(s.begin(), s.end());
}

// The system's own folders at the root of a drive: never copied.
bool IsSystemFolder(const fs::path& name)
{
    const std::string n = FoldName(Utf8Of(name));
    return n == FoldName("System Volume Information") || n == FoldName("$RECYCLE.BIN");
}

// Maps progress inside a step to a part [a, b] of the whole.
class Part : public Progress {
public:
    Part(Progress* p, double a, double b, bool cancellable = true) : m_p(p), m_a(a), m_b(b), m_cancellable(cancellable) {}
    void Report(const std::string& stage, double f) override
    {
        if (m_p) m_p->Report(stage, m_a + (m_b - m_a) * std::clamp(f, 0.0, 1.0));
    }
    bool Cancelled() const override { return m_cancellable && m_p && m_p->Cancelled(); }
private:
    Progress* m_p;
    double m_a, m_b;
    bool m_cancellable;
};

struct SourceInfo {
    uint64_t created = 0, modified = 0;
    uint32_t attributes = 0;
    bool link = false;   // a symbolic link or junction (reparse point)
};

#ifdef _WIN32
uint64_t FileTime(const FILETIME& t) { return ((uint64_t)t.dwHighDateTime << 32) | t.dwLowDateTime; }
#endif

SourceInfo InfoOf(const fs::path& p, const fs::directory_entry& e)
{
    SourceInfo i;
#ifdef _WIN32
    (void)e;
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) {
        i.created = FileTime(d.ftCreationTime);
        i.modified = FileTime(d.ftLastWriteTime);
        i.attributes = d.dwFileAttributes & (kAttrReadOnly | kAttrHidden | kAttrSystem | kAttrArchive);
        i.link = (d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
#else
    std::error_code ec;
    i.link = e.is_symlink(ec);
    struct stat st {};
    if (::lstat(p.c_str(), &st) == 0) {
        const int64_t unix100ns = (int64_t)st.st_mtim.tv_sec * 10000000 + st.st_mtim.tv_nsec / 100;
        i.modified = i.created = (uint64_t)(unix100ns + 116444736000000000ll);
    }
#endif
    return i;
}

class Hasher {
public:
    void Add(const uint8_t* p, size_t n) { m_h.Update(p, n); }
    Digest Final()
    {
        Digest d{};
        m_h.Final(d.data());
        return d;
    }
private:
    CryptoPP::SHA256 m_h;
};

// Reads a file of the volume and returns its digest.
Digest VolumeDigest(Volume& v, Ino ino, uint64_t size, std::vector<uint8_t>& buf)
{
    Hasher h;
    uint64_t pos = 0;
    while (pos < size) {
        const size_t want = (size_t)std::min<uint64_t>(buf.size(), size - pos);
        const size_t got = v.Read(ino, pos, buf.data(), want);
        if (got != want) throw Error("A file came back shorter from the volume.");
        h.Add(buf.data(), got);
        pos += got;
    }
    return h.Final();
}

void CommitIfLarge(Volume& v)
{
    if (v.PendingBytes() >= kCommitEvery) v.Commit();
}

// ---- measuring

struct Walker {
    Progress* progress;
    TreeStats stats;
    std::vector<std::string> listing;   // "path|size|modified" of every entry, to notice changes

    void Walk(const fs::path& folder, const std::string& rel, bool root)
    {
        std::error_code ec;
        fs::directory_iterator it(folder, fs::directory_options::none, ec);
        if (ec) {
            stats.problems.push_back((rel.empty() ? Utf8Of(folder) : rel) + ": cannot be listed (" + ec.message() + ")");
            return;
        }
        std::vector<fs::directory_entry> entries;
        for (; it != fs::directory_iterator(); it.increment(ec)) {
            if (ec) break;
            entries.push_back(*it);
        }
        std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return a.path() < b.path(); });
        for (const fs::directory_entry& e : entries) {
            const fs::path name = e.path().filename();
            if (root && IsSystemFolder(name)) continue;
            const std::string n = Utf8Of(name);
            const std::string r = rel.empty() ? n : rel + "\\" + n;
            const SourceInfo info = InfoOf(e.path(), e);
            if (info.link) {
                stats.problems.push_back(r + ": a link (shortcut to another place), which a volume cannot hold");
                continue;
            }
            const std::string why = CheckName(n);
            if (!why.empty()) {
                stats.problems.push_back(r + ": " + why);
                continue;
            }
            if (e.is_directory(ec)) {
                ++stats.folders;
                listing.push_back(r + "|d");
                Walk(e.path(), r, false);
            } else {
                const uint64_t size = e.file_size(ec);
                if (ec) {
                    stats.problems.push_back(r + ": cannot be read (" + ec.message() + ")");
                    continue;
                }
                ++stats.files;
                stats.bytes += size;
                listing.push_back(r + "|" + std::to_string(size) + "|" + std::to_string(info.modified));
                if ((stats.files & 255) == 0) Report(progress, "Listing the files", 0.0);
            }
        }
    }
};

Walker Measure(const std::string& folderUtf8, Progress* progress)
{
    Walker w{ progress, {}, {} };
    const fs::path root = PathOf(folderUtf8);
    std::error_code ec;
    if (!fs::is_directory(root, ec)) throw Error("This folder cannot be opened: " + folderUtf8);
    w.Walk(root, "", true);
    return w;
}

// ---- copying a folder in

struct Copier {
    Volume& v;
    Progress* progress;
    uint64_t total, done = 0;
    TreeStats stats;
    std::vector<uint8_t> buf = std::vector<uint8_t>(kChunk);

    void Folder(const fs::path& folder, Ino into, bool root)
    {
        std::error_code ec;
        std::vector<fs::directory_entry> entries;
        fs::directory_iterator it(folder, fs::directory_options::none, ec);
        if (ec) throw Error("This folder cannot be listed: " + Utf8Of(folder) + " (" + ec.message() + ")");
        for (; it != fs::directory_iterator(); it.increment(ec)) {
            if (ec) throw Error("This folder cannot be listed: " + Utf8Of(folder) + " (" + ec.message() + ")");
            entries.push_back(*it);
        }
        for (const fs::directory_entry& e : entries) {
            const fs::path name = e.path().filename();
            if (root && IsSystemFolder(name)) continue;
            const std::string n = Utf8Of(name);
            const SourceInfo info = InfoOf(e.path(), e);
            if (info.link) throw Error("A link cannot go into a volume: " + Utf8Of(e.path()));
            if (e.is_directory(ec)) {
                const Attr a = v.Create(into, n, NodeType::Folder, info.attributes);
                ++stats.folders;
                Folder(e.path(), a.ino, false);
                v.SetTimes(a.ino, info.created, info.modified, info.modified);   // after its contents
            } else {
                File(e.path(), n, into, info);
            }
        }
    }

    void File(const fs::path& p, const std::string& name, Ino into, const SourceInfo& info)
    {
        std::ifstream in(p, std::ios::binary);
        if (!in) throw Error("This file cannot be read: " + Utf8Of(p));
        const Attr a = v.Create(into, name, NodeType::File);
        Hasher h;
        uint64_t pos = 0;
        while (in) {
            in.read(reinterpret_cast<char*>(buf.data()), (std::streamsize)buf.size());
            const size_t got = (size_t)in.gcount();
            if (!got) break;
            h.Add(buf.data(), got);
            v.Write(a.ino, pos, buf.data(), got);
            pos += got;
            done += got;
            Report(progress, "Copying the files", total ? (double)done / (double)total : 0.0);
            CommitIfLarge(v);
        }
        if (in.bad()) throw Error("This file could not be read to the end: " + Utf8Of(p));
        const Digest want = h.Final();
        if (VolumeDigest(v, a.ino, pos, buf) != want) throw Error("A file did not come back the same from the volume: " + Utf8Of(p));
        if (info.attributes) v.SetAttributes(a.ino, info.attributes);
        v.SetTimes(a.ino, info.created, info.modified, info.modified);
        ++stats.files;
        stats.bytes += pos;
    }
};

// ---- copying a volume into another

struct VolumeCopier {
    Volume& from;
    Volume& to;
    Progress* progress;
    uint64_t total, done = 0;
    std::vector<uint8_t> buf = std::vector<uint8_t>(kChunk);

    void Folder(Ino src, Ino dst)
    {
        for (const DirEntry& e : from.ReadDir(src)) {
            const Attr& s = e.attr;
            if (s.type == NodeType::Folder) {
                const Attr d = to.Create(dst, e.name, NodeType::Folder, s.attributes, s.mode);
                Folder(s.ino, d.ino);
                to.SetTimes(d.ino, s.created, s.modified, s.changed);
            } else if (s.type == NodeType::Symlink) {
                to.CreateSymlink(dst, e.name, from.ReadSymlink(s.ino));
            } else {
                const Attr d = to.Create(dst, e.name, NodeType::File, 0, s.mode);
                Hasher h;
                uint64_t pos = 0;
                while (pos < s.size) {
                    const size_t want = (size_t)std::min<uint64_t>(buf.size(), s.size - pos);
                    const size_t got = from.Read(s.ino, pos, buf.data(), want);
                    if (got != want) throw Error("A file came back shorter from the temporary volume: " + e.name);
                    h.Add(buf.data(), got);
                    to.Write(d.ino, pos, buf.data(), got);
                    pos += got;
                    done += got;
                    Report(progress, "Copying the files onto the drive", total ? (double)done / (double)total : 0.0);
                    CommitIfLarge(to);
                }
                if (VolumeDigest(to, d.ino, pos, buf) != h.Final())
                    throw Error("A file did not come back the same from the drive: " + e.name);
                if (s.attributes) to.SetAttributes(d.ino, s.attributes);
                to.SetTimes(d.ino, s.created, s.modified, s.changed);
            }
        }
    }
};

uint64_t UsedBytes(Volume& v)
{
    const VolumeInfo i = v.Info();
    return i.totalBytes - i.freeBytes;
}

void CheckSound(Volume& v, Progress* progress, const char* what)
{
    const std::vector<std::string> problems = v.Check(progress);
    if (!problems.empty())
        throw Error(std::string("The ") + what + " did not pass its check: " + problems.front());
}

} // namespace

TreeStats MeasureTree(const std::string& folderUtf8, Progress* progress)
{
    return Measure(folderUtf8, progress).stats;
}

uint64_t VolumeSizeFor(const TreeStats& t)
{
    // Data blocks with their tree nodes (1 in 64, plus the upper levels), the inodes, a folder listing
    // or two per folder, the header and backup header, then 10% and 32 MiB for commits made on the way.
    const uint64_t dataBlocks = t.bytes / kBlock + t.files;
    const uint64_t blocks = dataBlocks + dataBlocks / 60 + t.files * 3 + t.folders * 4 + (t.files + t.folders) / 16 + 64;
    const uint64_t bytes = blocks * kBlock + 2 * kHeaderArea;
    const uint64_t size = bytes + bytes / 10 + (32ull << 20);
    return std::max(size, kMinVolumeSize);
}

TreeStats CopyTreeIn(const std::string& folderUtf8, Volume& v, Progress* progress)
{
    const TreeStats measured = MeasureTree(folderUtf8);
    Copier c{ v, progress, measured.bytes };
    c.Folder(PathOf(folderUtf8), kRootIno, true);
    v.Commit();
    return c.stats;
}

void CopyVolume(Volume& from, Volume& to, Progress* progress)
{
    const VolumeInfo i = from.Info();
    VolumeCopier c{ from, to, progress, i.totalBytes - i.freeBytes };
    c.Folder(kRootIno, kRootIno);
    to.Commit();
}

std::string NewStagingPath(const std::string& folderUtf8, const std::string& target)
{
    std::string t;
    for (char ch : target)
        if (std::isalnum((unsigned char)ch)) t += ch;
    std::random_device rd;
    for (int i = 0; i < 1000; ++i) {
        const std::string name = "ChaffVault temporary copy of " + t + " " + std::to_string(rd() % 1000000) + ".cvol";
        const fs::path p = PathOf(folderUtf8) / PathOf(name);
        std::error_code ec;
        if (!fs::exists(p, ec)) return Utf8Of(p);
    }
    throw Error("No free name for the temporary volume in " + folderUtf8);
}

KeepFilesResult CreateKeepingFiles(const std::string& driveFolderUtf8, const std::function<std::unique_ptr<Store>()>& openTarget,
                                   const Credentials& cred, const CreateOptions& opt, const std::string& stagingPathUtf8,
                                   Progress* progress)
{
    KeepFilesResult result;
    const fs::path stagingPath = PathOf(stagingPathUtf8);
    auto dropStaging = [&] {
        std::error_code ec;
        fs::remove(stagingPath, ec);
    };

    // 1. Measure; copy into the temporary volume; check it.
    Report(progress, "Listing the files", 0.0);
    Walker before = Measure(driveFolderUtf8, progress);
    if (!before.stats.problems.empty()) {
        std::string list;
        for (size_t i = 0; i < before.stats.problems.size() && i < 8; ++i) list += "\n  " + before.stats.problems[i];
        if (before.stats.problems.size() > 8) list += "\n  ... and " + std::to_string(before.stats.problems.size() - 8) + " more";
        throw Error("Nothing was changed: these cannot go into a volume. Move, rename or delete them first." + list);
    }
    std::unique_ptr<Store> stagingStore = CreateFileStore(stagingPathUtf8, VolumeSizeFor(before.stats));
    std::unique_ptr<Volume> staging;
    uint64_t needed = 0;
    try {
        CreateOptions so = opt;
        so.makeRecoveryKey = false;
        so.skipRandomFill = true;   // a temporary copy: hiding how much of it is used is not needed
        so.label = "ChaffVault temporary copy";
        Part p1(progress, 0.0, 0.02);
        Create(*stagingStore, cred, so, &p1);
        staging = Volume::Open(*stagingStore, cred, false, &p1);
        Part p2(progress, 0.02, 0.40);
        Copier c{ *staging, &p2, before.stats.bytes };
        c.Folder(PathOf(driveFolderUtf8), kRootIno, true);
        staging->Commit();
        result.copied = c.stats;
        Part p3(progress, 0.40, 0.45);
        CheckSound(*staging, &p3, "temporary copy");
        needed = UsedBytes(*staging);

        // 2. Nothing changed on the drive meanwhile?
        Report(progress, "Checking that nothing changed on the drive", 0.45);
        if (Measure(driveFolderUtf8, nullptr).listing != before.listing)
            throw Error("Files on the drive changed while they were being copied. Nothing was changed on the drive: "
                        "close the programs using it and try again.");
    } catch (...) {
        staging.reset();
        stagingStore.reset();
        dropStaging();
        throw;
    }

    // 3. Open the drive (it disappears from Windows); does the volume fit?
    std::unique_ptr<Store> target;
    try {
        Report(progress, "Opening the drive", 0.46);
        target = openTarget();
        const uint64_t room = PoolBlocks(target->Size()) * kBlock;
        if (needed + needed / 50 + (8ull << 20) > room)
            throw Error("The drive is too full to be encrypted where it is: its files need about " +
                        std::to_string((needed + (1 << 20) - 1) >> 20) + " MB in a volume, and the volume on the drive "
                        "would hold " + std::to_string(room >> 20) + " MB. Nothing was changed: free some space on it first.");
    } catch (...) {
        target.reset();
        staging.reset();
        stagingStore.reset();
        dropStaging();
        throw;
    }

    // 4-6. From here the drive is erased: no cancelling, and the temporary volume is kept on failure.
    try {
        Part p4(progress, 0.47, 0.65, false);
        result.created = Create(*target, cred, opt, &p4);
        std::unique_ptr<Volume> v = Volume::Open(*target, cred, false, &p4);
        Part p5(progress, 0.65, 0.93, false);
        CopyVolume(*staging, *v, &p5);
        Part p6(progress, 0.93, 1.0, false);
        CheckSound(*v, &p6, "volume on the drive");
        v.reset();
        target->Flush();
    } catch (const std::exception& e) {
        throw KeepFilesError(std::string("The drive was erased, but copying the files back did not finish: ") + e.what() +
                             "\n\nYour files are safe in the temporary volume:\n" + stagingPathUtf8 +
                             "\n\nIt opens like any volume (Unlock, A volume) with the same passphrase. Copy the files "
                             "from it, then delete it.", stagingPathUtf8);
    }
    staging.reset();
    stagingStore.reset();
    dropStaging();
    Report(progress, "Done", 1.0);
    return result;
}

} // namespace chaff::volume
