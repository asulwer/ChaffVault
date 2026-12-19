// Split store: a volume kept as same-size files ("buckets") with random names in a folder, for folders a
// cloud service syncs. The service uploads only the buckets that change, and sees nothing but files of
// 8 MiB of random-looking bytes with random names: no file names, no number of files, no sizes, no
// structure. The bucket order is the order of the names (sorted), so nothing else is stored.
//
// A cloud copy is only as consistent as the service makes it: buckets uploaded from different moments
// can mix commits. The volume detects that (every block is authenticated) but cannot repair it; open
// the volume where it was written, or after the service has finished syncing.
#include "Volume.h"

#include "VolumeInternal.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <list>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <system_error>
#include <vector>

namespace chaff::volume {

namespace fs = std::filesystem;

namespace {

constexpr size_t kNameLength = 20;
constexpr char kAlphabet[] = "abcdefghijklmnopqrstuvwxyz234567";   // base32: 100 bits per name
constexpr size_t kOpenBuckets = 64;

fs::path PathOf(const std::string& utf8) { return fs::path(std::u8string(utf8.begin(), utf8.end())); }

std::string Utf8Of(const fs::path& p)
{
    const std::u8string s = p.u8string();
    return std::string(s.begin(), s.end());
}

bool IsBucketName(const std::string& name)
{
    if (name.size() != kNameLength) return false;
    for (char c : name)
        if (!std::strchr(kAlphabet, c) || !c) return false;
    return true;
}

// The bucket files of a folder, in order (sorted names); empty if there are none.
std::vector<fs::path> Buckets(const fs::path& folder, std::string* why)
{
    std::vector<fs::path> out;
    std::error_code ec;
    if (!fs::is_directory(folder, ec)) {
        if (why) *why = "This is not a folder.";
        return {};
    }
    for (fs::directory_iterator it(folder, ec), end; !ec && it != end; it.increment(ec)) {
        const fs::path p = it->path();
        if (!IsBucketName(Utf8Of(p.filename()))) continue;   // desktop.ini, a sync client's own files...
        if (!it->is_regular_file(ec) || it->file_size(ec) != kBucketSize) {
            if (why) *why = "The folder holds a damaged part of a volume: " + Utf8Of(p.filename()) + ".";
            return {};
        }
        out.push_back(p);
    }
    std::sort(out.begin(), out.end(), [](const fs::path& a, const fs::path& b) { return a.filename() < b.filename(); });
    if (out.size() < kMinVolumeSize / kBucketSize) {
        if (why) *why = out.empty() ? "The folder holds no volume." : "The folder holds only part of a volume.";
        return {};
    }
    return out;
}

class SplitStore : public Store {
public:
    SplitStore(std::vector<fs::path> buckets, bool readOnly) : m_paths(std::move(buckets)), m_readOnly(readOnly) {}
    ~SplitStore() override
    {
        try { FlushLocked(); } catch (...) {}
    }
    uint64_t Size() const override { return (uint64_t)m_paths.size() * kBucketSize; }
    void Read(uint64_t pos, uint8_t* out, size_t len) override
    {
        std::lock_guard<std::mutex> lock(m_mu);
        Within(pos, len);
        while (len) {
            const size_t b = (size_t)(pos / kBucketSize);
            const uint64_t off = pos % kBucketSize;
            const size_t n = (size_t)std::min<uint64_t>(len, kBucketSize - off);
            Bucket(b).Read(off, out, n);
            pos += n; out += n; len -= n;
        }
    }
    void Write(uint64_t pos, const uint8_t* data, size_t len) override
    {
        std::lock_guard<std::mutex> lock(m_mu);
        if (m_readOnly) throw FsError(FsError::Code::ReadOnly, "The volume is open read-only.");
        Within(pos, len);
        while (len) {
            const size_t b = (size_t)(pos / kBucketSize);
            const uint64_t off = pos % kBucketSize;
            const size_t n = (size_t)std::min<uint64_t>(len, kBucketSize - off);
            Bucket(b).Write(off, data, n);
            m_dirty.insert(b);
            pos += n; data += n; len -= n;
        }
    }
    void Flush() override
    {
        std::lock_guard<std::mutex> lock(m_mu);
        FlushLocked();
    }

private:
    void Within(uint64_t pos, size_t len) const
    {
        if (pos > Size() || len > Size() - pos) throw Error("Access past the end of the volume.");
    }

    // An open bucket; the least recently used one is closed (after a flush if written) beyond kOpenBuckets.
    Store& Bucket(size_t b)
    {
        auto it = m_open.find(b);
        if (it != m_open.end()) {
            m_lru.splice(m_lru.begin(), m_lru, it->second.second);
            return *it->second.first;
        }
        if (m_open.size() >= kOpenBuckets) {
            const size_t victim = m_lru.back();
            if (m_dirty.count(victim)) {
                m_open[victim].first->Flush();
                m_dirty.erase(victim);
            }
            m_open.erase(victim);
            m_lru.pop_back();
        }
        std::unique_ptr<Store> st = OpenFileStore(Utf8Of(m_paths[b]), m_readOnly);
        if (st->Size() != kBucketSize) throw Error("A part of the volume has the wrong size: " + Utf8Of(m_paths[b].filename()) + ".");
        m_lru.push_front(b);
        auto& slot = m_open[b];
        slot.first = std::move(st);
        slot.second = m_lru.begin();
        return *slot.first;
    }

    void FlushLocked()
    {
        for (size_t b : m_dirty) {
            auto it = m_open.find(b);
            if (it != m_open.end()) it->second.first->Flush();
        }
        m_dirty.clear();
    }

    std::vector<fs::path> m_paths;
    bool m_readOnly;
    std::mutex m_mu;
    std::map<size_t, std::pair<std::unique_ptr<Store>, std::list<size_t>::iterator>> m_open;
    std::list<size_t> m_lru;
    std::set<size_t> m_dirty;
};

} // namespace

void DeleteSplitStoreParts(const std::string& folderUtf8)
{
    std::error_code ec;
    std::vector<fs::path> parts;
    for (fs::directory_iterator it(PathOf(folderUtf8), ec), end; !ec && it != end; it.increment(ec))
        if (IsBucketName(Utf8Of(it->path().filename()))) parts.push_back(it->path());
    for (const fs::path& p : parts) fs::remove(p, ec);
}

bool IsSplitStore(const std::string& folderUtf8)
{
    return !Buckets(PathOf(folderUtf8), nullptr).empty();
}

std::unique_ptr<Store> OpenSplitStore(const std::string& folderUtf8, bool readOnly)
{
    std::string why;
    std::vector<fs::path> buckets = Buckets(PathOf(folderUtf8), &why);
    if (buckets.empty()) throw Error(why);
    return std::make_unique<SplitStore>(std::move(buckets), readOnly);
}

std::unique_ptr<Store> CreateSplitStore(const std::string& folderUtf8, uint64_t size)
{
    const fs::path folder = PathOf(folderUtf8);
    std::error_code ec;
    if (fs::exists(folder, ec)) {
        if (!fs::is_directory(folder, ec)) throw Error("A file has this name: choose a new folder.");
        if (!fs::is_empty(folder, ec)) throw Error("The folder is not empty: choose a new or empty folder.");
    } else if (!fs::create_directories(folder, ec)) {
        throw Error("Cannot create the folder: " + ec.message() + ".");
    }
    const size_t count = (size_t)std::max<uint64_t>((size + kBucketSize - 1) / kBucketSize, kMinVolumeSize / kBucketSize);
    auto rng = chaff::detail::NewNoiseStream();
    std::set<std::string> names;
    while (names.size() < count) {
        std::string n;
        for (size_t i = 0; i < kNameLength; ++i) n += kAlphabet[rng->Next32() % 32];
        names.insert(n);
    }
    std::vector<fs::path> paths;
    try {
        for (const std::string& n : names) {
            const fs::path p = folder / n;
            CreateFileStore(Utf8Of(p), kBucketSize);   // closed again at once
            paths.push_back(p);
        }
    } catch (...) {
        for (const fs::path& p : paths) fs::remove(p, ec);
        throw;
    }
    std::sort(paths.begin(), paths.end(), [](const fs::path& a, const fs::path& b) { return a.filename() < b.filename(); });
    return std::make_unique<SplitStore>(std::move(paths), false);
}

} // namespace chaff::volume
