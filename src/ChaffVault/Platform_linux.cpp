// Platform services, Linux implementation (see Platform.h).
//
// File dialogs are the desktop's own: kdialog on KDE Plasma (Kubuntu), zenity elsewhere (GNOME, Ubuntu),
// started as child processes. Output files are written to an unnamed O_TMPFILE that the kernel
// discards if anything goes wrong, and linked into place only when complete.
#include "Platform.h"

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>
#include <stdexcept>
#include <system_error>

#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace fs = std::filesystem;

namespace platform {

namespace {
void (*g_dialogPump)() = nullptr;
}

void SetDialogPump(void (*pump)()) { g_dialogPump = pump; }

std::filesystem::path ToPath(const std::string& utf8) { return std::filesystem::path(utf8); }
std::string FromPath(const std::filesystem::path& p) { return p.string(); }

void SecureWipe(void* p, size_t n)
{
    if (p && n) ::explicit_bzero(p, n);
}

bool EndsWithNoCase(const std::string& s, const std::string& suffix)
{
    return s.size() >= suffix.size() && ::strcasecmp(s.c_str() + s.size() - suffix.size(), suffix.c_str()) == 0;
}

// =============================================================================================
// Child processes
// =============================================================================================
namespace {

bool InPath(const std::string& program)
{
    const char* path = std::getenv("PATH");
    std::string dirs = path ? path : "/usr/bin:/bin";
    size_t start = 0;
    while (start <= dirs.size()) {
        const size_t end = dirs.find(':', start);
        const std::string dir = dirs.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (!dir.empty() && ::access((dir + "/" + program).c_str(), X_OK) == 0) return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}

// Runs argv[0] (searched in PATH) with its standard output captured. Keeps the window responsive
// (g_dialogPump) while waiting. Returns the exit status, or -1 if it could not be started.
int Run(const std::vector<std::string>& args, std::string* out)
{
    int pipefd[2];
    if (::pipe2(pipefd, O_CLOEXEC) != 0) return -1;

    posix_spawn_file_actions_t fa;
    ::posix_spawn_file_actions_init(&fa);
    ::posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
    std::vector<char*> argv;
    for (const std::string& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    pid_t pid = 0;
    const int rc = ::posix_spawnp(&pid, argv[0], &fa, nullptr, argv.data(), environ);
    ::posix_spawn_file_actions_destroy(&fa);
    ::close(pipefd[1]);
    if (rc != 0) {
        ::close(pipefd[0]);
        return -1;
    }

    std::string data;
    char buf[4096];
    for (;;) {
        pollfd pfd{ pipefd[0], POLLIN, 0 };
        const int ready = ::poll(&pfd, 1, 30);
        if (ready > 0) {
            const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
            if (n > 0) { data.append(buf, (size_t)n); continue; }
            if (n == 0) break;                       // the child closed its output
            if (errno != EINTR && errno != EAGAIN) break;
        } else if (ready < 0 && errno != EINTR) {
            break;
        }
        if (g_dialogPump) g_dialogPump();
    }
    ::close(pipefd[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (out) {
        while (!data.empty() && (data.back() == '\n' || data.back() == '\r')) data.pop_back();
        *out = data;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

enum class DialogTool { None, KDialog, Zenity };

DialogTool PickDialogTool()
{
    const char* desktop = std::getenv("XDG_CURRENT_DESKTOP");
    const bool kde = desktop && std::strstr(desktop, "KDE") != nullptr;
    const bool haveK = InPath("kdialog"), haveZ = InPath("zenity");
    if (kde && haveK) return DialogTool::KDialog;
    if (haveZ) return DialogTool::Zenity;
    if (haveK) return DialogTool::KDialog;
    return DialogTool::None;
}

std::string HomeDir()
{
    const char* home = std::getenv("HOME");
    return home && *home ? home : "/";
}

bool RunDialog(const std::vector<std::string>& args, std::string& pathUtf8)
{
    std::string out;
    if (Run(args, &out) != 0 || out.empty()) return false;
    pathUtf8 = out;
    return true;
}

} // namespace

bool OpenFileDialog(WindowHandle, const char* title, std::string& pathUtf8)
{
    switch (PickDialogTool()) {
    case DialogTool::KDialog:
        return RunDialog({ "kdialog", "--title", title, "--getopenfilename", HomeDir() }, pathUtf8);
    case DialogTool::Zenity:
        return RunDialog({ "zenity", "--file-selection", std::string("--title=") + title }, pathUtf8);
    default:
        std::fprintf(stderr, "ChaffVault: no file dialog available (install zenity or kdialog)\n");
        return false;
    }
}

bool OpenFolderDialog(WindowHandle, const char* title, std::string& pathUtf8)
{
    switch (PickDialogTool()) {
    case DialogTool::KDialog:
        return RunDialog({ "kdialog", "--title", title, "--getexistingdirectory", HomeDir() }, pathUtf8);
    case DialogTool::Zenity:
        return RunDialog({ "zenity", "--file-selection", "--directory", std::string("--title=") + title }, pathUtf8);
    default:
        std::fprintf(stderr, "ChaffVault: no file dialog available (install zenity or kdialog)\n");
        return false;
    }
}

bool SaveFileDialog(WindowHandle, const char* title, const std::string& suggestedUtf8, std::string& pathUtf8)
{
    const std::string start = suggestedUtf8.empty() ? HomeDir() + "/" : suggestedUtf8;
    switch (PickDialogTool()) {
    case DialogTool::KDialog:
        return RunDialog({ "kdialog", "--title", title, "--getsavefilename", start }, pathUtf8);
    case DialogTool::Zenity:
        // No --confirm-overwrite: ChaffVault asks itself before replacing a file.
        return RunDialog({ "zenity", "--file-selection", "--save", std::string("--title=") + title,
                           "--filename=" + start }, pathUtf8);
    default:
        std::fprintf(stderr, "ChaffVault: no file dialog available (install zenity or kdialog)\n");
        return false;
    }
}

// =============================================================================================
// Paths and files
// =============================================================================================
int64_t FileSize(const std::string& pathUtf8)
{
    if (pathUtf8.empty()) return -1;
    struct stat st;
    if (::stat(pathUtf8.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    return (int64_t)st.st_size;
}

bool FileExists(const std::string& pathUtf8)
{
    struct stat st;
    return !pathUtf8.empty() && ::stat(pathUtf8.c_str(), &st) == 0;
}

namespace {
std::string FileUri(const std::string& absPath)
{
    static const char* hex = "0123456789ABCDEF";
    std::string uri = "file://";
    for (unsigned char c : absPath) {
        if (std::isalnum(c) || c == '/' || c == '-' || c == '_' || c == '.' || c == '~') uri += (char)c;
        else { uri += '%'; uri += hex[c >> 4]; uri += hex[c & 15]; }
    }
    return uri;
}
} // namespace

void RevealInExplorer(const std::string& pathUtf8)
{
    std::error_code ec;
    const fs::path abs = fs::absolute(ToPath(pathUtf8), ec);
    // The freedesktop file-manager interface selects the file (Nautilus, Dolphin, Nemo, Thunar...).
    const int rc = Run({ "dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.FileManager1",
                         "--type=method_call", "/org/freedesktop/FileManager1", "org.freedesktop.FileManager1.ShowItems",
                         "array:string:" + FileUri(abs.string()), "string:" }, nullptr);
    if (rc != 0) Run({ "xdg-open", abs.parent_path().string() }, nullptr);
}

void OpenFolder(const std::string& pathUtf8)
{
    Run({ "xdg-open", pathUtf8 }, nullptr);
}

bool OpenUrl(const std::string& url)
{
    if (url.rfind("https://", 0) != 0) return false;
    // The desktop portal asks the session to open the address, so the browser starts outside this
    // process. A browser started as a child would inherit PR_SET_NO_NEW_PRIVS (Hardening_linux.cpp),
    // which breaks browsers that need it to start, such as the Firefox snap on Ubuntu.
    if (InPath("gdbus") &&
        Run({ "gdbus", "call", "--session", "--dest", "org.freedesktop.portal.Desktop",
              "--object-path", "/org/freedesktop/portal/desktop",
              "--method", "org.freedesktop.portal.OpenURI.OpenURI", "", url, "{}" }, nullptr) == 0)
        return true;
    // No portal: xdg-open, in the background so that a browser that keeps running does not hold the app.
    return Run({ "sh", "-c", "xdg-open \"$1\" >/dev/null 2>&1 &", "sh", url }, nullptr) == 0;
}

std::string ReplaceFileName(const std::string& pathUtf8, const std::string& newNameUtf8)
{
    fs::path p = ToPath(pathUtf8);
    p.replace_filename(ToPath(newNameUtf8));
    return FromPath(p);
}

bool SamePath(const std::string& a, const std::string& b)
{
    if (a.empty() || b.empty()) return false;
    struct stat sa, sb;
    if (::stat(a.c_str(), &sa) == 0 && ::stat(b.c_str(), &sb) == 0)
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    std::error_code ec;
    return fs::absolute(ToPath(a), ec).lexically_normal() == fs::absolute(ToPath(b), ec).lexically_normal();
}

std::string FileName(const std::string& pathUtf8)
{
    return FromPath(ToPath(pathUtf8).filename());
}

std::vector<uint8_t> ReadFileBytes(const std::string& pathUtf8, uint64_t maxSize)
{
    const int64_t size = FileSize(pathUtf8);
    if (size < 0) throw std::runtime_error("Cannot open file:\n" + pathUtf8);
    if ((uint64_t)size > maxSize) throw std::runtime_error("File is too large:\n" + pathUtf8);
    std::ifstream in(ToPath(pathUtf8), std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open file:\n" + pathUtf8);
    std::vector<uint8_t> data((size_t)size);
    if (size > 0 && !in.read(reinterpret_cast<char*>(data.data()), size))
        throw std::runtime_error("Cannot read file:\n" + pathUtf8);
    return data;
}

void WriteFileBytes(const std::string& pathUtf8, const std::vector<uint8_t>& data)
{
    FileSink sink(pathUtf8);
    if (!data.empty()) sink.Write(data.data(), data.size());
    sink.Commit();
}

uint64_t FreeDiskSpace(const std::string& pathUtf8)
{
    std::error_code ec;
    fs::path p = ToPath(pathUtf8);
    if (!fs::is_directory(p, ec)) p = p.parent_path();
    if (p.empty()) p = ".";
    struct statvfs sv;
    if (::statvfs(p.c_str(), &sv) != 0) return UINT64_MAX;
    return (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
}

static std::string SyncClientInPath(const fs::path& p)
{
    // GNOME Online Accounts mounts Google Drive and OneDrive through GVfs.
    const std::string s = p.string();
    if (s.find("/gvfs/google-drive:") != std::string::npos) return "Google Drive";
    if (s.find("/gvfs/onedrive:") != std::string::npos) return "OneDrive";
    for (const fs::path& part : p) {
        std::string client = SyncClientForFolderName(part.string());
        if (!client.empty()) return client;
    }
    return {};
}

std::string SyncedFolderName(const std::string& pathUtf8)
{
    if (pathUtf8.empty()) return {};
    std::error_code ec;
    fs::path p = ToPath(pathUtf8);
    if (!fs::is_directory(p, ec)) p = p.parent_path();
    if (p.empty()) p = ".";
    std::string client = SyncClientInPath(fs::absolute(p, ec));
    if (client.empty()) {
        // a link into a synced folder (~/Documents -> ~/Dropbox/Documents)
        const fs::path real = fs::weakly_canonical(p, ec);
        if (!ec) client = SyncClientInPath(real);
    }
    return client;
}

// =============================================================================================
// FileSource
// =============================================================================================
FileSource::FileSource(const std::string& pathUtf8) : m_path(pathUtf8)
{
    m_fd = ::open(pathUtf8.c_str(), O_RDONLY | O_CLOEXEC);
    if (m_fd < 0) throw std::runtime_error("Cannot open file:\n" + pathUtf8);
    struct stat st;
    if (::fstat(m_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(m_fd);
        m_fd = -1;
        throw std::runtime_error("Not a regular file:\n" + pathUtf8);
    }
    m_size = (uint64_t)st.st_size;
    ::posix_fadvise(m_fd, 0, 0, POSIX_FADV_SEQUENTIAL);
}

FileSource::~FileSource()
{
    if (m_fd >= 0) ::close(m_fd);
}

void FileSource::Read(uint8_t* out, size_t len)
{
    while (len) {
        const ssize_t got = ::read(m_fd, out, len < (1u << 30) ? len : (1u << 30));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) throw std::runtime_error("Cannot read file (unexpected end or I/O error):\n" + m_path);
        out += got;
        len -= (size_t)got;
    }
}

bool FileSource::Rewind()
{
    return ::lseek(m_fd, 0, SEEK_SET) == 0;
}

bool FileSource::ReadAt(uint64_t pos, uint8_t* out, size_t len)
{
    if (pos > m_size || len > m_size - pos) return false;
    while (len) {   // pread does not move the file offset
        const ssize_t got = ::pread(m_fd, out, len, (off_t)pos);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return false;
        out += got;
        pos += (uint64_t)got;
        len -= (size_t)got;
    }
    return true;
}

// =============================================================================================
// FileSink
// =============================================================================================
namespace {

std::string DirOf(const std::string& path)
{
    const fs::path parent = ToPath(path).parent_path();
    return parent.empty() ? std::string(".") : FromPath(parent);
}

// ".name.1a2b3c4d.partial" next to `final`: hidden (leading dot) and unique.
std::string TempNameFor(const std::string& final)
{
    static std::random_device rd;
    char suffix[24];
    std::snprintf(suffix, sizeof(suffix), ".%08x.partial", (unsigned)rd());
    return DirOf(final) + "/." + FileName(final) + suffix;
}

} // namespace

FileSink::FileSink(const std::string& pathUtf8) : m_pathUtf8(pathUtf8)
{
    // Unnamed: if the program crashes or is killed, the kernel frees it and nothing is left behind.
    m_fd = ::open(DirOf(pathUtf8).c_str(), O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
    if (m_fd < 0) {
        // File systems without O_TMPFILE (FAT, exFAT, NTFS USB drives): a hidden named temporary file,
        // deleted on failure or cancel (but not if the program is killed).
        for (int attempt = 0; attempt < 8 && m_fd < 0; ++attempt) {
            m_temp = TempNameFor(pathUtf8);
            m_fd = ::open(m_temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (m_fd < 0 && errno != EEXIST) break;
        }
    }
    if (m_fd < 0) throw std::runtime_error("Cannot create file:\n" + pathUtf8);
}

FileSink::~FileSink()
{
    if (m_fd >= 0) ::close(m_fd);
    if (!m_committed && !m_temp.empty()) ::unlink(m_temp.c_str());
}

void FileSink::Write(const uint8_t* data, size_t len)
{
    while (len) {
        const ssize_t put = ::write(m_fd, data, len < (1u << 30) ? len : (1u << 30));
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) throw std::runtime_error("Cannot write file (disk full?):\n" + m_pathUtf8);
        data += put;
        len -= (size_t)put;
        m_written += (uint64_t)put;
    }
}

void FileSink::Commit()
{
    if (::fsync(m_fd) != 0) throw std::runtime_error("Cannot write file:\n" + m_pathUtf8);
    if (m_temp.empty()) {
        // Give the unnamed file a hidden temporary name, then rename it over the destination.
        const std::string proc = "/proc/self/fd/" + std::to_string(m_fd);
        for (int attempt = 0; attempt < 8; ++attempt) {
            const std::string name = TempNameFor(m_pathUtf8);
            if (::linkat(AT_FDCWD, proc.c_str(), AT_FDCWD, name.c_str(), AT_SYMLINK_FOLLOW) == 0) { m_temp = name; break; }
            if (errno != EEXIST) break;
        }
        if (m_temp.empty()) throw std::runtime_error("Cannot write file:\n" + m_pathUtf8);
    }
    if (::rename(m_temp.c_str(), m_pathUtf8.c_str()) != 0) {
        ::unlink(m_temp.c_str());
        m_temp.clear();
        throw std::runtime_error("Cannot replace the file:\n" + m_pathUtf8);
    }
    m_committed = true;
    ::close(m_fd);
    m_fd = -1;
    // Make the new name durable too.
    const int dir = ::open(DirOf(m_pathUtf8).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir >= 0) { ::fsync(dir); ::close(dir); }
}

std::string FormatBytes(uint64_t n)
{
    std::string digits = std::to_string(n);
    std::string out;
    const int len = (int)digits.size();
    for (int i = 0; i < len; ++i) {
        out += digits[(size_t)i];
        const int rest = len - 1 - i;
        if (rest > 0 && rest % 3 == 0) out += ',';
    }
    return out;
}

} // namespace platform
