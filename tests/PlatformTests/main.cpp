// Linux platform layer tests (Platform_linux.cpp, Hardening_linux.cpp): crash-safe output files,
// streaming input, paths. Run under the same process hardening as the app.
#include "Hardening.h"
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

    fs::remove_all(dir);
    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
