// Linux platform layer tests (Platform_linux.cpp, Hardening_linux.cpp): crash-safe output files,
// streaming input, paths. Run under the same process hardening as the app.
#include "FolderIO.h"
#include "Hardening.h"
#include "HiddenFolder.h"
#include "Internal.h"
#include "Platform.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

static int g_checks = 0, g_failures = 0;
#define CHECK(cond) do { ++g_checks; if (!(cond)) { ++g_failures; std::printf("  FAILED: %s (line %d)\n", #cond, __LINE__); } } while (0)

static std::vector<uint8_t> Bytes(size_t n, uint8_t seed)
{
    std::vector<uint8_t> v(n);
    for (size_t i = 0; i < n; ++i) v[i] = (uint8_t)(i * 131 + seed);
    return v;
}

static size_t EntriesIn(const fs::path& dir)
{
    size_t n = 0;
    for (const auto& e : fs::directory_iterator(dir)) { (void)e; ++n; }
    return n;
}

// A 24-bit BMP of random pixels: a cover with plenty of texture.
static std::vector<uint8_t> NoisyBmp(int w, int h, uint32_t seed)
{
    const uint32_t stride = ((uint32_t)w * 24 + 31) / 32 * 4;
    std::vector<uint8_t> f(54 + (size_t)stride * h);
    auto le = [&](size_t at, uint32_t v, int n) { for (int i = 0; i < n; ++i) f[at + i] = (uint8_t)(v >> (8 * i)); };
    f[0] = 'B'; f[1] = 'M';
    le(2, (uint32_t)f.size(), 4); le(10, 54, 4); le(14, 40, 4); le(18, (uint32_t)w, 4); le(22, (uint32_t)h, 4);
    le(26, 1, 2); le(28, 24, 2);
    uint32_t x = seed * 2654435761u + 1;
    for (size_t i = 54; i < f.size(); ++i) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; f[i] = (uint8_t)x; }
    return f;
}

int main()
{
    hardening::HardenProcess();
    rlimit core{};
    getrlimit(RLIMIT_CORE, &core);
    CHECK(core.rlim_cur == 0);
    CHECK(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0);
    CHECK(!hardening::CaptureProtectionAvailable());

    const fs::path dir = fs::temp_directory_path() / ("chaffvault-test-" + std::to_string(getpid()));
    fs::create_directories(dir);
    const std::string target = (dir / "out file é.bin").string();   // spaces and UTF-8 in the name

    std::printf("[FileSink]\n");
    const auto data = Bytes(3 * 1024 * 1024 + 17, 7);
    {
        platform::FileSink sink(target);
        sink.Write(data.data(), data.size());
        CHECK(!platform::FileExists(target));          // nothing visible before Commit
        CHECK(EntriesIn(dir) == 0);                     // unnamed (O_TMPFILE) on this file system
        sink.Commit();
        CHECK(sink.Written() == data.size());
    }
    CHECK(platform::ReadFileBytes(target, 1u << 30) == data);
    struct stat st;
    CHECK(stat(target.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);   // private to the user

    // A failed or cancelled write leaves the existing file untouched and no temporary file behind.
    {
        platform::FileSink sink(target);
        const auto other = Bytes(1000, 9);
        sink.Write(other.data(), other.size());
    }
    CHECK(platform::ReadFileBytes(target, 1u << 30) == data);
    CHECK(EntriesIn(dir) == 1);

    // Commit replaces the existing file in one step.
    const auto replacement = Bytes(12345, 3);
    {
        platform::FileSink sink(target);
        sink.Write(replacement.data(), replacement.size());
        sink.Commit();
    }
    CHECK(platform::ReadFileBytes(target, 1u << 30) == replacement);
    CHECK(EntriesIn(dir) == 1);

    std::printf("[FileSource]\n");
    {
        platform::FileSource src(target);
        CHECK(src.Size() == replacement.size());
        std::vector<uint8_t> a(replacement.size()), b(replacement.size());
        src.Read(a.data(), a.size());
        CHECK(a == replacement);
        bool threw = false;
        try { uint8_t x; src.Read(&x, 1); } catch (const std::exception&) { threw = true; }
        CHECK(threw);
        CHECK(src.Rewind());
        src.Read(b.data(), b.size());
        CHECK(b == replacement);
        // ReadAt does not move the position of Read.
        CHECK(src.Rewind() && replacement.size() >= 4);
        uint8_t first = 0, at[2] = {};
        CHECK(src.ReadAt(replacement.size() - 2, at, 2));
        CHECK(at[0] == replacement[replacement.size() - 2] && at[1] == replacement.back());
        src.Read(&first, 1);
        CHECK(first == replacement[0]);
        CHECK(!src.ReadAt(replacement.size() - 1, at, 2));
    }
    bool threw = false;
    try { platform::FileSource missing((dir / "missing").string()); } catch (const std::exception&) { threw = true; }
    CHECK(threw);

    std::printf("[paths]\n");
    const std::string link = (dir / "hard link").string();
    CHECK(::link(target.c_str(), link.c_str()) == 0);
    CHECK(platform::SamePath(target, link));
    CHECK(platform::SamePath(target, (dir / "." / "out file é.bin").string()));
    CHECK(!platform::SamePath(target, (dir / "other").string()));
    CHECK(platform::FileName(target) == "out file é.bin");
    CHECK(platform::ReplaceFileName(target, "x.locked") == (dir / "x.locked").string());
    CHECK(platform::FileSize(target) == (int64_t)replacement.size());
    CHECK(platform::FileSize(dir.string()) == -1);
    CHECK(platform::FreeDiskSpace(target) > 0 && platform::FreeDiskSpace(target) != UINT64_MAX);
    CHECK(platform::EndsWithNoCase("report.PDF.Locked", ".locked"));
    CHECK(!platform::EndsWithNoCase("locked", ".locked"));
    CHECK(platform::FromPath(platform::ToPath(target)) == target);
    CHECK(platform::FormatBytes(8995189) == "8,995,189");

    std::printf("[synced folders]\n");
    CHECK(platform::SyncClientForFolderName("OneDrive") == "OneDrive");
    CHECK(platform::SyncClientForFolderName("OneDrive - Contoso") == "OneDrive");
    CHECK(platform::SyncClientForFolderName("Dropbox (Personal)") == "Dropbox");
    CHECK(platform::SyncClientForFolderName("google drive") == "Google Drive");
    CHECK(platform::SyncClientForFolderName("Nextcloud") == "Nextcloud");
    CHECK(platform::SyncClientForFolderName("Documents").empty());
    CHECK(platform::SyncClientForFolderName("OneDriveBackup").empty());
    CHECK(platform::SyncClientForFolderName("Box").empty());
    CHECK(platform::SyncedFolderName(target).empty());
    CHECK(platform::SyncedFolderName("").empty());
    fs::create_directories(dir / "Dropbox" / "Work");
    CHECK(platform::SyncedFolderName((dir / "Dropbox" / "Work" / "plan.pdf").string()) == "Dropbox");
    CHECK(platform::SyncedFolderName((dir / "Dropbox" / "Work").string()) == "Dropbox");
    CHECK(platform::SyncedFolderName((dir / "Nextcloud" / "not yet" / "a.txt").string()) == "Nextcloud");
    fs::create_symlink(dir / "Dropbox" / "Work", dir / "Work link");
    CHECK(platform::SyncedFolderName((dir / "Work link" / "plan.pdf").string()) == "Dropbox");
    CHECK(platform::SyncedFolderName("/run/user/1000/gvfs/google-drive:host=example.com,user=x/a.txt") == "Google Drive");

    std::vector<uint8_t> secret(64, 0xAA);
    platform::SecureWipe(secret.data(), secret.size());
    CHECK(secret == std::vector<uint8_t>(64, 0));

    std::printf("[hidden shares in a folder]\n");
    {
        const fs::path covers = dir / "covers", out = dir / "hidden", mixed = dir / "mixed" / "deep";
        fs::create_directories(covers);
        fs::create_directories(out);
        fs::create_directories(mixed);
        for (int i = 0; i < 6; ++i)
            platform::WriteFileBytes((covers / ("photo " + std::to_string(i) + ".bmp")).string(), NoisyBmp(300 + 10 * i, 400, (uint32_t)i + 1));
        platform::WriteFileBytes((covers / "notes.txt").string(), Bytes(100, 1));
        const auto listed = hidden::ListCovers(covers.string(), false);
        CHECK(listed.size() == 6 && listed[0].samples > listed[5].samples);

        chaff::detail::g_fastKdfForTests = true;
        chaff::MainPasswords main;
        main.a = "correct horse battery staple 1"; main.b = "second password two"; main.d = "the password d 4";
        main.enableB = main.enableD = true;
        const auto secret = Bytes(20000, 5);
        chaff::VectorSource src(secret);
        const hidden::HideResult r = hidden::HideInFolder(src, nullptr, main, chaff::DecoyPasswords(), chaff::LockOptions(),
                                                          2, 3, covers.string(), out.string(), nullptr);
        CHECK(r.written.size() == 3 && EntriesIn(out) == 3);
        CHECK(fs::exists(out / "photo 5.bmp") && fs::exists(out / "photo 4.bmp") && fs::exists(out / "photo 3.bmp"));
        CHECK(fs::last_write_time(out / "photo 5.bmp") == fs::last_write_time(covers / "photo 5.bmp"));

        // Two of the three copies, renamed, among other files in a subfolder.
        fs::copy_file(out / "photo 5.bmp", mixed / "a.bmp");
        fs::copy_file(out / "photo 3.bmp", mixed / "b.bmp");
        fs::copy_file(covers / "photo 0.bmp", mixed / "c.bmp");
        chaff::VectorSink plain;
        const hidden::FoundInfo f = hidden::UnlockFromFolder((dir / "mixed").string(), plain, main, nullptr);
        CHECK(plain.bytes == secret && f.found == 2 && f.threshold == 2 && f.shares == 3);

        // One copy only: says how many were found.
        fs::remove(mixed / "b.bmp");
        chaff::VectorSink none;
        std::string why;
        try { hidden::UnlockFromFolder((dir / "mixed").string(), none, main, nullptr); } catch (const chaff::Error& e) { why = e.what(); }
        CHECK(why.find("Only 1 of the 2") != std::string::npos && none.bytes.empty());

        // Too few covers: refused before anything is written.
        fs::remove_all(out);
        fs::create_directories(out);
        chaff::VectorSource src2(secret);
        bool refused = false;
        try { hidden::HideInFolder(src2, nullptr, main, chaff::DecoyPasswords(), chaff::LockOptions(), 2, 7, covers.string(), out.string(), nullptr); }
        catch (const chaff::Error&) { refused = true; }
        CHECK(refused && EntriesIn(out) == 0);
    }

    std::printf("[folders on disk]\n");
    {
        const fs::path src = dir / "Photos é", place = dir / "unlocked here";
        fs::create_directories(src / "2025" / "summer");
        fs::create_directories(src / "empty folder");
        fs::create_directories(place);
        platform::WriteFileBytes((src / "a.txt").string(), Bytes(10, 1));
        platform::WriteFileBytes((src / "2025" / "big.bin").string(), Bytes(200000, 2));
        platform::WriteFileBytes((src / "2025" / "summer" / "beach é.jpg").string(), Bytes(5000, 3));
        platform::WriteFileBytes((src / "zero").string(), {});
        fs::create_symlink(src / "a.txt", src / "link to a");
        fs::create_directory_symlink(dir, src / "link to outside");   // never followed
        const folderio::Listing l = folderio::ListFolder(src.string());
        CHECK(l.files == 4 && l.dirs == 3 && l.skipped == 2 && l.bytes == 205010);
        CHECK(l.entries.front().path == "2025" && l.entries.front().isDir);
        CHECK(l.streamSize == chaff::FolderStreamSize(l.entries));

        // Lock-side stream into the unlock-side output: the folder comes back.
        auto stream = folderio::OpenInput(src.string());
        CHECK(stream->Size() == l.streamSize);
        std::vector<uint8_t> bytes((size_t)stream->Size());
        stream->Read(bytes.data(), bytes.size());
        const std::string out = (place / "Photos é").string();
        auto unlockTo = [&](const std::string& o, size_t step) {
            folderio::UnlockOutput sink(o);
            for (size_t i = 0; i < bytes.size(); i += step) sink.Write(bytes.data() + i, std::min(step, bytes.size() - i));
            sink.Commit();
            return sink.FinalPath();
        };
        CHECK(unlockTo(out, 1000) == out);
        CHECK(platform::ReadFileBytes((place / "Photos é" / "2025" / "big.bin").string(), 1 << 20) == Bytes(200000, 2));
        CHECK(platform::ReadFileBytes((place / "Photos é" / "2025" / "summer" / "beach é.jpg").string(), 1 << 20) == Bytes(5000, 3));
        CHECK(platform::FileSize((place / "Photos é" / "zero").string()) == 0);
        CHECK(fs::is_directory(place / "Photos é" / "empty folder"));
        CHECK(!fs::exists(place / "Photos é" / "link to a") && !fs::exists(place / "Photos é" / "link to outside"));
        // The name is taken: a new name, nothing merged.
        CHECK(unlockTo(out, 4096) == out + " (2)");
        CHECK(EntriesIn(place) == 2);
        // Cut short: nothing is left behind.
        {
            folderio::UnlockOutput sink(out);
            sink.Write(bytes.data(), bytes.size() / 2);
            CHECK(sink.IsFolder() && EntriesIn(place) == 3);
        }
        CHECK(EntriesIn(place) == 2);
        // Ordinary data is a file.
        {
            const auto data = Bytes(5000, 9);
            folderio::UnlockOutput sink((place / "plain.bin").string());
            sink.Write(data.data(), data.size());
            sink.Commit();
            CHECK(!sink.IsFolder() && platform::ReadFileBytes((place / "plain.bin").string(), 1 << 20) == data);
        }
        // A name Windows could not create is refused when locking, with its path.
        platform::WriteFileBytes((src / "a:b").string(), Bytes(3, 4));
        std::string why;
        try { folderio::ListFolder(src.string()); } catch (const chaff::Error& e) { why = e.what(); }
        CHECK(why.find("a:b") != std::string::npos);
        CHECK(folderio::IsInside((src / "x" / "y.locked").string(), src.string()));
        CHECK(folderio::IsInside(src.string(), src.string()));
        CHECK(!folderio::IsInside((dir / "Photos é.locked").string(), src.string()));
    }

    fs::remove_all(dir);
    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
