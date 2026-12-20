// Backing stores of ChaffVault volumes: memory, files and devices.
#include "Drives.h"
#include "Volume.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <mutex>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winioctl.h>
#else
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/sysmacros.h>
#endif
#endif

namespace chaff::volume {

void MemoryStore::Read(uint64_t pos, uint8_t* out, size_t len)
{
    if (pos > m_bytes.size() || len > m_bytes.size() - pos) throw Error("Read past the end of the volume.");
    if (len) std::memcpy(out, m_bytes.data() + pos, len);
}

void MemoryStore::Write(uint64_t pos, const uint8_t* data, size_t len)
{
    if (pos > m_bytes.size() || len > m_bytes.size() - pos) throw Error("Write past the end of the volume.");
    if (len) std::memcpy(m_bytes.data() + pos, data, len);
}

uint64_t PoolBlocks(uint64_t size)
{
    if (size < kMinVolumeSize) return 0;
    return (size - 2 * kHeaderArea) / kBlock;
}

namespace {

#ifdef _WIN32
std::wstring Wide(const std::string& s)
{
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) throw Error("Invalid file name.");
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string LastError(const char* what)
{
    const DWORD e = GetLastError();
    char buf[256] = {};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, buf, sizeof(buf), nullptr);
    std::string m = buf;
    while (!m.empty() && (m.back() == '\n' || m.back() == '\r' || m.back() == ' ')) m.pop_back();
    return std::string(what) + ": " + m;
}

// Windows Security's "Controlled folder access" blocks unknown programs from writing to drives.
const char kWritesBlocked[] =
    "Windows refused to write to the drive. Windows Security's \"Controlled folder access\" blocks programs it does not "
    "know from writing to drives: allow this program (ChaffVault.exe or chaffvault-cli.exe) in Windows Security > "
    "Virus & threat protection > Ransomware protection > Allow an app through Controlled folder access, then try again.";

class FileStore : public Store {
public:
    FileStore(HANDLE h, uint64_t size, bool drive = false) : m_h(h), m_size(size), m_drive(drive) {}
    ~FileStore() override { CloseHandle(m_h); }
    uint64_t Size() const override { return m_size; }
    void Read(uint64_t pos, uint8_t* out, size_t len) override
    {
        while (len) {
            const DWORD chunk = (DWORD)std::min<size_t>(len, 1u << 24);
            OVERLAPPED ov = {};
            ov.Offset = (DWORD)pos;
            ov.OffsetHigh = (DWORD)(pos >> 32);
            DWORD got = 0;
            if (!ReadFile(m_h, out, chunk, &got, &ov) || got != chunk) throw Error(LastError("Reading the volume failed"));
            pos += got; out += got; len -= got;
        }
    }
    void Write(uint64_t pos, const uint8_t* data, size_t len) override
    {
        while (len) {
            const DWORD chunk = (DWORD)std::min<size_t>(len, 1u << 24);
            OVERLAPPED ov = {};
            ov.Offset = (DWORD)pos;
            ov.OffsetHigh = (DWORD)(pos >> 32);
            DWORD put = 0;
            if (!WriteFile(m_h, data, chunk, &put, &ov) || put != chunk) {
                if (m_drive && GetLastError() == ERROR_ACCESS_DENIED) throw Error(kWritesBlocked);
                throw Error(LastError("Writing the volume failed"));
            }
            pos += put; data += put; len -= put;
        }
    }
    void Flush() override
    {
        // Drives are opened write-through (each write is on the disk when it returns), and Windows
        // cannot flush a partition taken from its file system ("not ready"): nothing more to do.
        if (!FlushFileBuffers(m_h) && !m_drive) throw Error(LastError("Flushing the volume failed"));
    }
private:
    HANDLE m_h;
    uint64_t m_size;
    bool m_drive;
};

uint64_t HandleSize(HANDLE h)
{
    LARGE_INTEGER li = {};
    if (GetFileSizeEx(h, &li) && li.QuadPart > 0) return (uint64_t)li.QuadPart;
    GET_LENGTH_INFORMATION gl = {};
    DWORD ret = 0;
    if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gl, sizeof(gl), &ret, nullptr))
        return (uint64_t)gl.Length.QuadPart;
    return 0;
}
#else
class FileStore : public Store {
public:
    FileStore(int fd, uint64_t size) : m_fd(fd), m_size(size) {}
    ~FileStore() override { ::close(m_fd); }
    uint64_t Size() const override { return m_size; }
    void Read(uint64_t pos, uint8_t* out, size_t len) override
    {
        while (len) {
            const ssize_t n = ::pread(m_fd, out, len, (off_t)pos);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) throw Error(std::string("Reading the volume failed: ") + std::strerror(errno));
            pos += (uint64_t)n; out += n; len -= (size_t)n;
        }
    }
    void Write(uint64_t pos, const uint8_t* data, size_t len) override
    {
        while (len) {
            const ssize_t n = ::pwrite(m_fd, data, len, (off_t)pos);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) throw Error(std::string("Writing the volume failed: ") + std::strerror(errno));
            pos += (uint64_t)n; data += n; len -= (size_t)n;
        }
    }
    void Flush() override
    {
        if (::fsync(m_fd) != 0) throw Error(std::string("Flushing the volume failed: ") + std::strerror(errno));
    }
private:
    int m_fd;
    uint64_t m_size;
};

uint64_t FdSize(int fd)
{
    struct stat st = {};
    if (fstat(fd, &st) != 0) return 0;
    if (S_ISREG(st.st_mode)) return (uint64_t)st.st_size;
#ifdef BLKGETSIZE64
    uint64_t sz = 0;
    if (S_ISBLK(st.st_mode) && ioctl(fd, BLKGETSIZE64, &sz) == 0) return sz;
#endif
    return 0;
}
#endif

} // namespace

std::unique_ptr<Store> OpenFileStore(const std::string& path, bool readOnly)
{
#ifdef _WIN32
    const HANDLE h = CreateFileW(Wide(path).c_str(), GENERIC_READ | (readOnly ? 0 : GENERIC_WRITE),
                                 FILE_SHARE_READ | (readOnly ? FILE_SHARE_WRITE : 0), nullptr, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw Error(LastError("Cannot open the volume"));
    const uint64_t size = HandleSize(h);
    return std::make_unique<FileStore>(h, size);
#else
    const int fd = ::open(path.c_str(), (readOnly ? O_RDONLY : O_RDWR) | O_CLOEXEC);
    if (fd < 0) throw Error(std::string("Cannot open the volume: ") + std::strerror(errno));
    return std::make_unique<FileStore>(fd, FdSize(fd));
#endif
}

std::unique_ptr<Store> CreateFileStore(const std::string& path, uint64_t size)
{
#ifdef _WIN32
    const HANDLE h = CreateFileW(Wide(path).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw Error(LastError("Cannot create the volume"));
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)size;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN) || !SetEndOfFile(h)) {
        const std::string why = LastError("Cannot make the volume that large");
        CloseHandle(h);
        DeleteFileW(Wide(path).c_str());
        throw Error(why);
    }
    return std::make_unique<FileStore>(h, size);
#else
    const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) throw Error(std::string("Cannot create the volume: ") + std::strerror(errno));
    if (::ftruncate(fd, (off_t)size) != 0) {
        const std::string why = std::string("Cannot make the volume that large: ") + std::strerror(errno);
        ::close(fd);
        ::unlink(path.c_str());
        throw Error(why);
    }
    return std::make_unique<FileStore>(fd, size);
#endif
}

// =============================================================================================
// Whole partitions
// =============================================================================================
namespace {

class SectorStore : public Store {
public:
    SectorStore(std::unique_ptr<Store> inner, uint32_t sector)
        : m_in(std::move(inner)), m_sector(sector), m_size(m_in->Size() / sector * sector), m_raw(kChunk + sector)
    {
        const uintptr_t p = reinterpret_cast<uintptr_t>(m_raw.data());
        m_buf = m_raw.data() + (sector - p % sector) % sector;
    }
    uint64_t Size() const override { return m_size; }
    void Read(uint64_t pos, uint8_t* out, size_t len) override
    {
        std::lock_guard<std::mutex> lock(m_mu);
        Within(pos, len);
        while (len) {
            const uint64_t start = pos / m_sector * m_sector;
            const size_t off = (size_t)(pos - start);
            const size_t n = std::min(len, kChunk - off);
            const size_t span = Round(off + n);
            m_in->Read(start, m_buf, span);
            std::memcpy(out, m_buf + off, n);
            pos += n; out += n; len -= n;
        }
    }
    void Write(uint64_t pos, const uint8_t* data, size_t len) override
    {
        std::lock_guard<std::mutex> lock(m_mu);
        Within(pos, len);
        while (len) {
            const uint64_t start = pos / m_sector * m_sector;
            const size_t off = (size_t)(pos - start);
            const size_t n = std::min(len, kChunk - off);
            const size_t span = Round(off + n);
            // Partly written sectors (only the first and the last can be): keep their other bytes.
            if (off) m_in->Read(start, m_buf, m_sector);
            if ((off + n) % m_sector && (span > m_sector || !off))
                m_in->Read(start + span - m_sector, m_buf + span - m_sector, m_sector);
            std::memcpy(m_buf + off, data, n);
            m_in->Write(start, m_buf, span);
            pos += n; data += n; len -= n;
        }
    }
    void Flush() override { m_in->Flush(); }
private:
    static constexpr size_t kChunk = 1u << 20;
    size_t Round(size_t v) const { return (v + m_sector - 1) / m_sector * m_sector; }
    void Within(uint64_t pos, size_t len) const
    {
        if (pos > m_size || len > m_size - pos) throw Error("Access past the end of the drive.");
    }
    std::unique_ptr<Store> m_in;
    uint32_t m_sector;
    uint64_t m_size;
    std::vector<uint8_t> m_raw;
    uint8_t* m_buf;
    std::mutex m_mu;
};

} // namespace

std::unique_ptr<Store> SectorAligned(std::unique_ptr<Store> inner, uint32_t sector)
{
    if (!sector || (sector & (sector - 1)) || sector > (1u << 20)) throw Error("Unsupported sector size.");
    return std::make_unique<SectorStore>(std::move(inner), sector);
}

#ifdef _WIN32

namespace {

std::string Narrow(const std::wstring& w)
{
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)std::max(n, 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::string SystemText(uint32_t e)
{
    char buf[256] = {};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, buf, sizeof(buf), nullptr);
    std::string m = buf;
    while (!m.empty() && (m.back() == '\n' || m.back() == '\r' || m.back() == ' ' || m.back() == '.')) m.pop_back();
    return m;
}

// "\Device\HarddiskVolume7" for a partition; substituted and network drives point elsewhere.
bool IsPartition(const std::string& drive)
{
    wchar_t target[1024] = {};
    if (!QueryDosDeviceW(Wide(drive).c_str(), target, 1024)) return false;
    if (std::wcsncmp(target, L"\\Device\\", 8) != 0) return false;
    wchar_t fs[64] = {};
    if (GetVolumeInformationW(Wide(drive + "\\").c_str(), nullptr, 0, nullptr, nullptr, nullptr, fs, 64) &&
        !_wcsicmp(fs, L"ChaffVault"))
        return false;   // an open ChaffVault volume
    return true;
}

char DriveOf(const wchar_t* path)
{
    return path && path[0] && path[1] == L':' ? (char)std::toupper((unsigned char)path[0]) : 0;
}

// Drives holding Windows' page files.
std::string PageFileDrives()
{
    std::string out;
    for (const wchar_t* value : { L"PagingFiles", L"ExistingPageFiles" }) {
        wchar_t buf[4096] = {};
        DWORD size = sizeof(buf) - sizeof(wchar_t) * 2;
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
                         value, RRF_RT_REG_MULTI_SZ, nullptr, buf, &size) != ERROR_SUCCESS)
            continue;
        for (const wchar_t* p = buf; *p; p += std::wcslen(p) + 1) {
            const wchar_t* q = std::wcsncmp(p, L"\\??\\", 4) == 0 ? p + 4 : p;
            if (const char d = DriveOf(q)) out += d;
        }
    }
    return out;
}

// Bus and model of a disk or volume handle (opened with no access).
void Describe(HANDLE h, bool& usb, bool& removableMedia, std::string* model)
{
    usb = removableMedia = false;
    STORAGE_PROPERTY_QUERY q = {};
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    uint8_t desc[1024] = {};
    DWORD ret = 0;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), desc, sizeof(desc), &ret, nullptr) ||
        ret < sizeof(STORAGE_DEVICE_DESCRIPTOR))
        return;
    const auto* d = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(desc);
    usb = d->BusType == BusTypeUsb;
    removableMedia = d->RemovableMedia != FALSE;
    if (model) {
        auto field = [&](DWORD off) {
            std::string s;
            if (off && off < ret) for (const char* p = reinterpret_cast<const char*>(desc) + off; *p && p < reinterpret_cast<const char*>(desc) + ret; ++p) s += *p;
            while (!s.empty() && s.back() == ' ') s.pop_back();
            while (!s.empty() && s.front() == ' ') s.erase(s.begin());
            return s;
        };
        const std::string vendor = field(d->VendorIdOffset), product = field(d->ProductIdOffset);
        *model = vendor.empty() ? product : product.empty() ? vendor : vendor + " " + product;
    }
}

uint64_t RawSize(const std::string& drive, bool& usb)
{
    const std::wstring path = L"\\\\.\\" + Wide(drive);
    HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    usb = false;
    if (h == INVALID_HANDLE_VALUE) return 0;
    bool removableMedia = false;
    Describe(h, usb, removableMedia, nullptr);
    GET_LENGTH_INFORMATION gl = {};
    DWORD ret = 0;
    uint64_t size = 0;
    if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &gl, sizeof(gl), &ret, nullptr)) size = (uint64_t)gl.Length.QuadPart;
    CloseHandle(h);
    return size;
}

// The disks a volume lies on (\\.\E: or \\?\Volume{...}, without a trailing backslash).
std::vector<int> DisksOf(const std::wstring& volumePath)
{
    std::vector<int> out;
    HANDLE h = CreateFileW(volumePath.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return out;
    uint8_t buf[sizeof(VOLUME_DISK_EXTENTS) + 31 * sizeof(DISK_EXTENT)] = {};
    DWORD ret = 0;
    if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, buf, sizeof(buf), &ret, nullptr)) {
        const auto* e = reinterpret_cast<const VOLUME_DISK_EXTENTS*>(buf);
        for (DWORD i = 0; i < e->NumberOfDiskExtents && i < 32; ++i) out.push_back((int)e->Extents[i].DiskNumber);
    }
    CloseHandle(h);
    return out;
}

// Every volume (\\?\Volume{...}, without a trailing backslash) on disk `n`.
std::vector<std::wstring> VolumesOnDisk(int n)
{
    std::vector<std::wstring> out;
    wchar_t name[MAX_PATH] = {};
    const HANDLE find = FindFirstVolumeW(name, MAX_PATH);
    if (find == INVALID_HANDLE_VALUE) return out;
    do {
        std::wstring p = name;
        if (!p.empty() && p.back() == L'\\') p.pop_back();
        for (int d : DisksOf(p))
            if (d == n) { out.push_back(p); break; }
    } while (FindNextVolumeW(find, name, MAX_PATH));
    FindVolumeClose(find);
    return out;
}

int DiskNumber(const std::string& target)   // "disk2" -> 2
{
    return std::atoi(target.c_str() + 4);
}

std::wstring DiskPath(int n) { return L"\\\\.\\PhysicalDrive" + std::to_wstring(n); }

std::string Lower(std::string s)
{
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

} // namespace

bool IsDriveLetter(const std::string& s)
{
    if (s.empty() || s.size() > 3 || !std::isalpha((unsigned char)s[0])) return false;
    if (s.size() >= 2 && s[1] != ':') return false;
    if (s.size() == 3 && s[2] != '\\' && s[2] != '/') return false;
    return true;
}

bool IsDiskTarget(const std::string& sIn)
{
    std::string s = Lower(sIn);
    s.erase(std::remove(s.begin(), s.end(), ' '), s.end());
    for (const char* prefix : { "disk", "\\\\.\\physicaldrive", "//./physicaldrive" }) {
        const size_t n = std::strlen(prefix);
        if (s.size() > n && s.size() <= n + 3 && s.compare(0, n, prefix) == 0 &&
            s.find_first_not_of("0123456789", n) == std::string::npos)
            return true;
    }
    return false;
}

std::string NormalizeDrive(const std::string& s)
{
    if (!IsDriveLetter(s)) throw Error("Not a drive letter: " + s);
    return std::string(1, (char)std::toupper((unsigned char)s[0])) + ":";
}

std::string NormalizeTarget(const std::string& s)
{
    if (IsDriveLetter(s)) return NormalizeDrive(s);
    if (!IsDiskTarget(s)) throw Error("Not a drive letter or a disk: " + s);
    size_t i = s.size();
    while (i && std::isdigit((unsigned char)s[i - 1])) --i;
    return "disk" + std::to_string(std::atoi(s.c_str() + i));
}

std::string TargetName(const std::string& target)
{
    return IsDiskTarget(target) ? "Disk " + std::to_string(DiskNumber(NormalizeTarget(target))) : target;
}

bool IsElevated()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION e = {};
    DWORD ret = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &e, sizeof(e), &ret) && e.TokenIsElevated;
    CloseHandle(token);
    return ok;
}

std::vector<DriveInfo> ListDrives()
{
    wchar_t windows[MAX_PATH] = {}, exe[MAX_PATH] = {};
    GetWindowsDirectoryW(windows, MAX_PATH);
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    const char windowsDrive = DriveOf(windows), exeDrive = DriveOf(exe);
    const wchar_t* exeName = std::wcsrchr(exe, L'\\');
    const std::string program = Narrow(exeName ? exeName + 1 : exe);
    const std::string pageFiles = PageFileDrives();

    std::vector<DriveInfo> out;
    std::vector<std::pair<int, std::string>> diskLetters;    // disk, letter
    std::vector<std::pair<int, std::string>> diskRefusals;   // disk, why
    const DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        DriveInfo d;
        d.letter = std::string(1, (char)('A' + i)) + ":";
        const std::wstring root = Wide(d.letter + "\\");
        const UINT type = GetDriveTypeW(root.c_str());
        if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE) continue;
        if (!IsPartition(d.letter)) continue;
        wchar_t label[MAX_PATH + 1] = {}, fs[64] = {};
        if (GetVolumeInformationW(root.c_str(), label, MAX_PATH + 1, nullptr, nullptr, nullptr, fs, 64)) {
            d.label = Narrow(label);
            d.fileSystem = Narrow(fs);
        }
        bool usb = false;
        d.size = RawSize(d.letter, usb);
        ULARGE_INTEGER total = {};
        if (!d.size && GetDiskFreeSpaceExW(root.c_str(), nullptr, &total, nullptr)) d.size = total.QuadPart;
        d.removable = type == DRIVE_REMOVABLE || usb;
        const char c = d.letter[0];
        if (c == windowsDrive) d.refusal = "Windows is on it";
        else if (pageFiles.find(c) != std::string::npos) d.refusal = "Windows keeps its page file on it";
        else if (c == exeDrive) d.refusal = program + " runs from it";
        for (int disk : DisksOf(L"\\\\.\\" + Wide(d.letter))) {
            diskLetters.push_back({ disk, d.letter });
            if (!d.refusal.empty()) diskRefusals.push_back({ disk, d.refusal + " (" + d.letter + ")" });
        }
        out.push_back(d);
    }

    // Whole disks. Numbers can have gaps (a disk removed): try a few past the last one found.
    int misses = 0;
    for (int n = 0; n < 64 && misses < 8; ++n) {
        const HANDLE h = CreateFileW(DiskPath(n).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) { ++misses; continue; }
        misses = 0;
        DriveInfo d;
        d.disk = true;
        d.letter = "disk" + std::to_string(n);
        bool usb = false, removableMedia = false;
        Describe(h, usb, removableMedia, &d.model);
        d.removable = usb || removableMedia;
        DISK_GEOMETRY_EX g = {};
        DWORD ret = 0;
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &g, sizeof(g), &ret, nullptr))
            d.size = (uint64_t)g.DiskSize.QuadPart;
        CloseHandle(h);
        for (const auto& [disk, letter] : diskLetters)
            if (disk == n) d.letters += (d.letters.empty() ? "" : ", ") + letter;
        for (const auto& [disk, why] : diskRefusals)
            if (disk == n && d.refusal.empty()) d.refusal = why;
        // Partitions without a letter count too: an EFI or recovery partition marks a system disk.
        if (d.letters.empty() && !VolumesOnDisk(n).empty()) d.letters = "partitions without a letter";
        out.push_back(d);
    }
    return out;
}

std::string DriveErrorMessage(const std::string& target, DriveError::Step step, uint32_t e)
{
    const std::string name = TargetName(target);
    switch (step) {
    case DriveError::Open:
        if (e == ERROR_ACCESS_DENIED) return "Opening " + name + " needs administrator rights.";
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return name + " does not exist.";
        if (e == ERROR_NOT_SUPPORTED) return name + " cannot hold a volume (a network, substituted or ChaffVault drive, or a disk Windows needs).";
        if (e == ERROR_NOT_EMPTY) return name + " has partitions: it holds no whole-disk volume.";
        return name + " cannot be opened: " + SystemText(e) + ".";
    case DriveError::Lock:
        return name + " is in use: close the files, folders and programs using it (an Explorer window on it too), "
                      "then try again.";
    case DriveError::Dismount:
        return "Windows would not let go of " + name + ": " + SystemText(e) + ".";
    case DriveError::Erase:
        if (e == ERROR_ACCESS_DENIED) return kWritesBlocked;   // the helper is elevated: only Windows Security refuses
        return "The partitions of " + name + " could not be deleted: " + SystemText(e) + ".";
    case DriveError::Handover:
        return "Passing " + name + " to this program failed: " + SystemText(e) + ".";
    }
    return name + ": " + SystemText(e) + ".";
}

namespace {

[[noreturn]] void Fail(const std::string& target, DriveError::Step step, DWORD e)
{
    throw DriveError(step, e, DriveErrorMessage(target, step, e));
}

// Opens a volume (a letter or a \\?\Volume{...} path) and takes it from Windows: locked, dismounted.
HANDLE LockVolume(const std::wstring& path, const std::string& target, DWORD flags)
{
    const HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) Fail(target, DriveError::Open, GetLastError());
    DWORD ret = 0;
    if (!DeviceIoControl(h, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &ret, nullptr)) {
        const DWORD e = GetLastError();
        CloseHandle(h);
        Fail(target, DriveError::Lock, e);
    }
    if (!DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &ret, nullptr)) {
        const DWORD e = GetLastError();
        CloseHandle(h);
        Fail(target, DriveError::Dismount, e);
    }
    return h;
}

OsHandle OpenDiskHandle(const std::string& target, bool erase)
{
    const int n = DiskNumber(target);
    for (const DriveInfo& d : ListDrives())
        if (d.disk && d.letter == target && !d.refusal.empty()) Fail(target, DriveError::Open, ERROR_NOT_SUPPORTED);
    const std::vector<std::wstring> volumes = VolumesOnDisk(n);
    if (!erase && !volumes.empty()) Fail(target, DriveError::Open, ERROR_NOT_EMPTY);
    // Write-through and unbuffered, as partitions (see OpenDriveHandle).
    const HANDLE disk = CreateFileW(DiskPath(n).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING, nullptr);
    if (disk == INVALID_HANDLE_VALUE) Fail(target, DriveError::Open, GetLastError());
    if (erase && !volumes.empty()) {
        // Take every partition from Windows, then delete the partition table.
        std::vector<HANDLE> locked;
        try {
            for (const std::wstring& v : volumes) locked.push_back(LockVolume(v, target, 0));
        } catch (...) {
            for (HANDLE h : locked) CloseHandle(h);
            CloseHandle(disk);
            throw;
        }
        DWORD ret = 0;
        const BOOL deleted = DeviceIoControl(disk, IOCTL_DISK_DELETE_DRIVE_LAYOUT, nullptr, 0, nullptr, 0, &ret, nullptr);
        const DWORD e = GetLastError();
        if (deleted) DeviceIoControl(disk, IOCTL_DISK_UPDATE_PROPERTIES, nullptr, 0, nullptr, 0, &ret, nullptr);
        for (HANDLE h : locked) CloseHandle(h);
        if (!deleted) {
            CloseHandle(disk);
            Fail(target, DriveError::Erase, e);
        }
    }
    return disk;
}

} // namespace

OsHandle OpenDriveHandle(const std::string& targetIn, bool erase)
{
    const std::string target = NormalizeTarget(targetIn);
    if (IsDiskTarget(target)) return OpenDiskHandle(target, erase);
    if (!IsPartition(target)) Fail(target, DriveError::Open, ERROR_NOT_SUPPORTED);
    // Write-through and unbuffered: every write is on the disk when it returns, in order (the
    // reads and writes are whole aligned sectors from aligned memory, see SectorStore).
    const HANDLE h = LockVolume(L"\\\\.\\" + Wide(target), target, FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING);
    DWORD ret = 0;
    DeviceIoControl(h, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &ret, nullptr);   // the last sectors too
    return h;
}

std::unique_ptr<Store> DriveStore(OsHandle handle, bool readOnly, bool disk)
{
    const HANDLE h = static_cast<HANDLE>(handle);
    uint64_t size = HandleSize(h);
    if (disk) size = size > 2 * kDiskTailReserve ? size - kDiskTailReserve : 0;
    DISK_GEOMETRY_EX g = {};
    DWORD ret = 0;
    uint32_t sector = 4096;
    if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &g, sizeof(g), &ret, nullptr) &&
        g.Geometry.BytesPerSector > sector)
        sector = g.Geometry.BytesPerSector;
    if (!size) {
        CloseHandle(h);
        throw Error("Cannot read the size of the drive.");
    }
    std::unique_ptr<Store> st = SectorAligned(std::make_unique<FileStore>(h, size, true), sector);
    if (!readOnly) {
        // Find out now whether writes are allowed (rewriting the first sector as it is), rather than
        // at the first save of a mounted volume.
        std::vector<uint8_t> first(sector);
        st->Read(0, first.data(), first.size());
        st->Write(0, first.data(), first.size());
        st->Flush();
    }
    return st;
}

#else

// ---------------------------------------------------------------------------------------------
// Linux: a partition is its block device (/dev/sdb1), a whole disk its device (/dev/sdb). Opening one
// needs root and is exclusive (O_EXCL): the kernel refuses while it is mounted or used (LVM, RAID,
// dm-crypt), and nothing else can open it exclusively meanwhile.
// ---------------------------------------------------------------------------------------------
namespace {

std::string ReadSys(const std::string& path)
{
    std::ifstream f(path);
    std::string s;
    std::getline(f, s);
    while (!s.empty() && std::isspace((unsigned char)s.back())) s.pop_back();
    size_t b = 0;
    while (b < s.size() && std::isspace((unsigned char)s[b])) ++b;
    return s.substr(b);
}

bool BlockDevice(const std::string& path, dev_t* rdev = nullptr)
{
    struct stat st = {};
    if (::stat(path.c_str(), &st) != 0 || !S_ISBLK(st.st_mode)) return false;
    if (rdev) *rdev = st.st_rdev;
    return true;
}

std::string RealPath(const std::string& p)
{
    char buf[PATH_MAX];
    return ::realpath(p.c_str(), buf) ? std::string(buf) : std::string();
}

// The device's directory in sysfs (.../block/sdb, or .../block/sdb/sdb1 for a partition).
std::string SysDir(dev_t d)
{
#ifdef __linux__
    return RealPath("/sys/dev/block/" + std::to_string(major(d)) + ":" + std::to_string(minor(d)));
#else
    (void)d;
    return {};
#endif
}

bool IsPartitionDir(const std::string& sys) { return !sys.empty() && ::access((sys + "/partition").c_str(), F_OK) == 0; }

std::vector<std::string> DirNames(const std::string& path)
{
    std::vector<std::string> out;
    if (DIR* d = ::opendir(path.c_str())) {
        while (dirent* e = ::readdir(d))
            if (e->d_name[0] != '.') out.push_back(e->d_name);
        ::closedir(d);
    }
    std::sort(out.begin(), out.end());
    return out;
}

// Partitions of a disk (sysfs names: sdb1, nvme0n1p1...).
std::vector<std::string> PartitionsOf(const std::string& diskSys, const std::string& name)
{
    std::vector<std::string> out;
    for (const std::string& n : DirNames(diskSys))
        if (n.rfind(name, 0) == 0 && IsPartitionDir(diskSys + "/" + n)) out.push_back(n);
    return out;
}

dev_t DevOf(const std::string& sys)
{
#ifdef __linux__
    const std::string mm = ReadSys(sys + "/dev");
    const size_t c = mm.find(':');
    if (c == std::string::npos) return 0;
    return makedev((unsigned)std::strtoul(mm.c_str(), nullptr, 10), (unsigned)std::strtoul(mm.c_str() + c + 1, nullptr, 10));
#else
    (void)sys;
    return 0;
#endif
}

std::string Unescape(const std::string& s)   // /proc/mounts writes " " as \040
{
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size() && std::isdigit((unsigned char)s[i + 1])) {
            out += (char)std::strtol(s.substr(i + 1, 3).c_str(), nullptr, 8);
            i += 3;
        } else {
            out += s[i];
        }
    }
    return out;
}

[[noreturn]] void Fail(const std::string& target, DriveError::Step step, int e)
{
    throw DriveError(step, (uint32_t)e, DriveErrorMessage(target, step, (uint32_t)e));
}

} // namespace

bool IsDriveLetter(const std::string& s)
{
    dev_t d = 0;
    return s.rfind("/dev/", 0) == 0 && BlockDevice(s, &d) && IsPartitionDir(SysDir(d));
}

bool IsDiskTarget(const std::string& s)
{
    dev_t d = 0;
    return s.rfind("/dev/", 0) == 0 && BlockDevice(s, &d) && !IsPartitionDir(SysDir(d));
}

std::string NormalizeTarget(const std::string& s)
{
    const std::string r = RealPath(s);
    if (r.empty() || !BlockDevice(r)) throw Error("Not a partition or disk device: " + s);
    return r;
}
std::string NormalizeDrive(const std::string& s) { return NormalizeTarget(s); }
std::string TargetName(const std::string& target) { return target; }
bool IsElevated() { return ::geteuid() == 0; }

std::vector<DriveInfo> ListDrives()
{
    // Mounted devices, swap, and the devices of / and of this program.
    std::map<dev_t, std::pair<std::string, std::string>> mounts;   // device -> (mount point, file system)
    {
        std::ifstream f("/proc/self/mounts");
        for (std::string line; std::getline(f, line);) {
            std::istringstream is(line);
            std::string dev, dir, type;
            is >> dev >> dir >> type;
            dev_t d = 0;
            if (BlockDevice(dev, &d) && !mounts.count(d)) mounts[d] = { Unescape(dir), type };
        }
    }
    std::set<dev_t> swaps;
    {
        std::ifstream f("/proc/swaps");
        std::string line;
        std::getline(f, line);   // header
        while (std::getline(f, line)) {
            std::istringstream is(line);
            std::string dev;
            is >> dev;
            dev_t d = 0;
            if (BlockDevice(Unescape(dev), &d)) swaps.insert(d);
        }
    }
    struct stat rootSt = {}, exeSt = {};
    ::stat("/", &rootSt);
    ::stat("/proc/self/exe", &exeSt);

    auto refusalOf = [&](const std::string& sys, const std::string& dev) -> std::string {
        const dev_t d = DevOf(sys);
        if (d == rootSt.st_dev) return "the system is on it";
        if (d == exeSt.st_dev) return "chaffvault-cli runs from it";
        if (swaps.count(d)) return "it is used as swap";
        auto m = mounts.find(d);
        if (m != mounts.end()) return "it is mounted at " + m->second.first + " (unmount it first)";
        if (!DirNames(sys + "/holders").empty()) return "the system uses it (LVM, RAID or encryption)";
        (void)dev;
        return {};
    };

    std::vector<DriveInfo> parts, disks;
    for (const std::string& name : DirNames("/sys/block")) {
        const std::string sys = RealPath("/sys/block/" + name);
        if (sys.empty() || sys.find("/devices/virtual/") != std::string::npos) continue;   // loop, ram, dm...
        if (name.rfind("sr", 0) == 0 || name.rfind("fd", 0) == 0) continue;                // optical, floppy
        const bool removable = ReadSys(sys + "/removable") == "1" || sys.find("/usb") != std::string::npos;
        const std::string model = ReadSys(sys + "/device/model");
        DriveInfo disk;
        disk.letter = "/dev/" + name;
        disk.disk = true;
        disk.model = model;
        disk.removable = removable;
        disk.size = std::strtoull(ReadSys(sys + "/size").c_str(), nullptr, 10) * 512;
        disk.refusal = refusalOf(sys, disk.letter);
        for (const std::string& pn : PartitionsOf(sys, name)) {
            const std::string psys = sys + "/" + pn;
            DriveInfo p;
            p.letter = "/dev/" + pn;
            p.removable = removable;
            p.size = std::strtoull(ReadSys(psys + "/size").c_str(), nullptr, 10) * 512;
            const auto m = mounts.find(DevOf(psys));
            if (m != mounts.end()) p.fileSystem = m->second.second;
            p.refusal = refusalOf(psys, p.letter);
            if (disk.refusal.empty() && !p.refusal.empty()) disk.refusal = p.letter + ": " + p.refusal;
            disk.letters += (disk.letters.empty() ? "" : ", ") + p.letter;
            parts.push_back(p);
        }
        disks.push_back(disk);
    }
    parts.insert(parts.end(), disks.begin(), disks.end());
    return parts;
}

std::string DriveErrorMessage(const std::string& target, DriveError::Step step, uint32_t e)
{
    const int err = (int)e;
    switch (step) {
    case DriveError::Open:
        if (err == EACCES || err == EPERM) return "Opening " + target + " needs root: run the command with sudo.";
        if (err == EBUSY) return target + " is in use (mounted, or used by the system): unmount it first.";
        if (err == ENOENT) return target + " does not exist.";
        if (err == ENOTEMPTY) return target + " has partitions: it holds no whole-disk volume.";
        return target + " cannot be opened: " + std::strerror(err) + ".";
    case DriveError::Erase:
        return "The partitions of " + target + " could not be removed: " + std::strerror(err) + ".";
    default:
        return target + ": " + std::strerror(err) + ".";
    }
}

OsHandle OpenDriveHandle(const std::string& targetIn, bool erase)
{
    const std::string target = NormalizeTarget(targetIn);
    dev_t d = 0;
    BlockDevice(target, &d);
    const std::string sys = SysDir(d);
    const bool disk = !IsPartitionDir(sys);
    const std::string name = sys.substr(sys.find_last_of('/') + 1);
    const std::vector<std::string> partitions = disk ? PartitionsOf(sys, name) : std::vector<std::string>{};
    if (disk && !erase && !partitions.empty()) Fail(target, DriveError::Open, ENOTEMPTY);
    for (const DriveInfo& i : ListDrives())
        if (i.letter == target && !i.refusal.empty()) throw DriveError(DriveError::Open, EBUSY, "No volume on " + target + ": " + i.refusal + ".");
    const int fd = ::open(target.c_str(), O_RDWR | O_EXCL | O_CLOEXEC);
    if (fd < 0) Fail(target, DriveError::Open, errno);
    if (disk && erase && !partitions.empty()) {
        // No partition table any more: zeros over its first and last MiB, then the kernel forgets the
        // partitions (BLKRRPART).
        const uint64_t size = FdSize(fd);
        std::vector<uint8_t> zero(1u << 20, 0);
        for (const uint64_t at : { (uint64_t)0, size > zero.size() ? size - zero.size() : 0 }) {
            if (::pwrite(fd, zero.data(), zero.size(), (off_t)at) != (ssize_t)zero.size()) {
                const int e = errno;
                ::close(fd);
                Fail(target, DriveError::Erase, e);
            }
        }
        ::fsync(fd);
#ifdef BLKRRPART
        if (::ioctl(fd, BLKRRPART) != 0 && errno == EBUSY) {
            ::close(fd);
            Fail(target, DriveError::Erase, EBUSY);
        }
#endif
    }
    return reinterpret_cast<OsHandle>((intptr_t)fd);
}

std::unique_ptr<Store> DriveStore(OsHandle handle, bool readOnly, bool disk)
{
    const int fd = (int)reinterpret_cast<intptr_t>(handle);
    uint64_t size = FdSize(fd);
    if (disk) size = size > 2 * kDiskTailReserve ? size - kDiskTailReserve : 0;   // as on Windows
    if (!size) {
        ::close(fd);
        throw Error("Cannot read the size of the drive.");
    }
    uint32_t sector = 4096;
#ifdef BLKSSZGET
    int logical = 0;
    if (::ioctl(fd, BLKSSZGET, &logical) == 0 && logical > (int)sector) sector = (uint32_t)logical;
#endif
    std::unique_ptr<Store> st = SectorAligned(std::make_unique<FileStore>(fd, size), sector);
    if (!readOnly) {
        std::vector<uint8_t> first(sector);
        st->Read(0, first.data(), first.size());
        st->Write(0, first.data(), first.size());
        st->Flush();
    }
    return st;
}

#endif

} // namespace chaff::volume
