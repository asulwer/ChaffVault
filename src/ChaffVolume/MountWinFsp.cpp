// Windows bridge: serves a Volume as a drive through WinFsp. EXPERIMENTAL.
//
// WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos
// https://github.com/winfsp/winfsp (used under its FLOSS exception).
//
// The WinFsp DLL is delay-loaded: FspLoad finds it through the registry (the process only searches
// System32 for DLLs, see Hardening.cpp), so a computer without WinFsp still runs everything else.
//
// Every file gets the same security descriptor: full access for the user who mounted the volume and
// for SYSTEM, nobody else. Changes are committed every few seconds, on flush requests, when much is
// pending, and when the volume is unmounted.
#if defined(_WIN32) && __has_include(<winfsp/winfsp.h>)
#define CHAFF_HAVE_WINFSP 1
#ifndef NOMINMAX
#define NOMINMAX
#endif
#pragma warning(push)
#pragma warning(disable : 4324)   // padding in WinFsp's own structures
#include <winfsp/winfsp.h>
#pragma warning(pop)
#include <sddl.h>
#endif
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

#include "Mount.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <new>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace chaff::volume {

#ifdef CHAFF_HAVE_WINFSP

namespace {

constexpr uint32_t kKeptAttributes = kAttrReadOnly | kAttrHidden | kAttrSystem | kAttrArchive;
constexpr uint64_t kCommitWhenPending = 64ull << 20;
constexpr auto kCommitEvery = std::chrono::seconds(5);

// An NTSTATUS to return as it is.
struct NtStatus { NTSTATUS status; };

std::string Utf8(const wchar_t* w, size_t n)
{
    if (!n) return {};
    const int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, (int)n, nullptr, 0, nullptr, nullptr);
    if (len <= 0) throw NtStatus{ STATUS_OBJECT_NAME_INVALID };
    std::string s((size_t)len, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, (int)n, s.data(), len, nullptr, nullptr);
    return s;
}

std::string Utf8(const std::wstring& w) { return Utf8(w.data(), w.size()); }

std::wstring Wide(const std::string& s)
{
    if (s.empty()) return {};
    const int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)std::max(len, 0), L'\0');
    if (len > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), len);
    return w;
}

NTSTATUS StatusOf(FsError::Code c)
{
    switch (c) {
    case FsError::Code::NotFound:    return STATUS_OBJECT_NAME_NOT_FOUND;
    case FsError::Code::Exists:      return STATUS_OBJECT_NAME_COLLISION;
    case FsError::Code::NotEmpty:    return STATUS_DIRECTORY_NOT_EMPTY;
    case FsError::Code::NotFolder:   return STATUS_NOT_A_DIRECTORY;
    case FsError::Code::IsFolder:    return STATUS_FILE_IS_A_DIRECTORY;
    case FsError::Code::InvalidName: return STATUS_OBJECT_NAME_INVALID;
    case FsError::Code::NoSpace:     return STATUS_DISK_FULL;
    case FsError::Code::ReadOnly:    return STATUS_MEDIA_WRITE_PROTECTED;
    case FsError::Code::Corrupt:     return STATUS_FILE_CORRUPT_ERROR;
    case FsError::Code::Invalid:     return STATUS_INVALID_PARAMETER;
    }
    return STATUS_UNEXPECTED_IO_ERROR;
}

// Runs an operation; no exception ever goes back into WinFsp.
template <class F>
NTSTATUS Guard(F&& f) noexcept
{
    try {
        return f();
    } catch (const NtStatus& s) {
        return s.status;
    } catch (const FsError& e) {
        return StatusOf(e.code);
    } catch (const std::bad_alloc&) {
        return STATUS_INSUFFICIENT_RESOURCES;
    } catch (const Error&) {
        return STATUS_IO_DEVICE_ERROR;      // the store failed, or the volume is damaged
    } catch (...) {
        return STATUS_UNEXPECTED_IO_ERROR;
    }
}

// A folder listing, in the engine's order (folded names), kept between the calls of one scan.
struct Listed {
    std::string key;      // folded UTF-8 name
    std::wstring name;
    Attr attr;
};

struct FileCtx {
    Ino ino = 0;
    bool folder = false;
    std::vector<Listed> listing;
};

FileCtx& Ctx(PVOID p) { return *static_cast<FileCtx*>(p); }

struct Split {
    std::string parent, leaf;
};

// "\a\b\c" -> "\a\b" and "c".
Split SplitPath(PCWSTR name)
{
    const std::wstring w(name);
    const size_t p = w.find_last_of(L'\\');
    Split s;
    if (p == std::wstring::npos) {
        s.leaf = Utf8(w);
    } else {
        s.parent = Utf8(w.data(), p);
        s.leaf = Utf8(w.data() + p + 1, w.size() - p - 1);
    }
    return s;
}

void Fill(const Attr& a, FSP_FSCTL_FILE_INFO* fi)
{
    std::memset(fi, 0, sizeof(*fi));
    uint32_t attributes = a.attributes & kKeptAttributes;
    if (a.type == NodeType::Folder) attributes |= FILE_ATTRIBUTE_DIRECTORY;
    else if (!attributes) attributes = FILE_ATTRIBUTE_NORMAL;
    fi->FileAttributes = attributes;
    fi->FileSize = a.size;
    fi->AllocationSize = (a.size + kBlock - 1) / kBlock * kBlock;
    fi->CreationTime = a.created;
    fi->LastAccessTime = a.modified;   // access times are not kept (they would turn every read into a write)
    fi->LastWriteTime = a.modified;
    fi->ChangeTime = a.changed;
    fi->IndexNumber = a.ino;
}

uint32_t WindowsAttributes(const Attr& a)
{
    FSP_FSCTL_FILE_INFO fi;
    Fill(a, &fi);
    return fi.FileAttributes;
}

// The security descriptor of every file: owner and group the current user; full access for the
// user and SYSTEM only.
std::vector<uint8_t> OwnerOnlySecurity()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) throw Error("Cannot read the current user.");
    DWORD n = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &n);
    std::vector<uint8_t> user(n);
    const BOOL ok = GetTokenInformation(token, TokenUser, user.data(), n, &n);
    CloseHandle(token);
    LPWSTR sidText = nullptr;
    if (!ok || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, &sidText))
        throw Error("Cannot read the current user.");
    const std::wstring sid(sidText);
    LocalFree(sidText);
    const std::wstring sddl = L"O:" + sid + L"G:" + sid + L"D:P(A;;FA;;;" + sid + L")(A;;FA;;;SY)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    ULONG size = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, &size))
        throw Error("Cannot build the security settings of the volume.");
    std::vector<uint8_t> out(static_cast<uint8_t*>(sd), static_cast<uint8_t*>(sd) + size);
    LocalFree(sd);
    return out;
}

std::string StatusText(const char* what, NTSTATUS st)
{
    char hex[16];
    std::snprintf(hex, sizeof(hex), "0x%08lX", (unsigned long)st);
    return std::string(what) + " (WinFsp status " + hex + ").";
}

} // namespace

struct Mount::Impl {
    Impl(Volume& v, bool ro) : vol(v), readOnly(ro) {}

    Volume& vol;
    bool readOnly;
    FSP_FILE_SYSTEM* fs = nullptr;
    std::vector<uint8_t> security;
    std::string where;

    // Open files and folders, from Create / Open to Cleanup (the program closed its last handle).
    struct Opened {
        std::wstring path;
        bool folder = false;
        uint32_t pid = 0;
    };
    mutable std::mutex openMu;
    std::map<const void*, Opened> opened;

    void Track(const void* ctx, PCWSTR name, bool folder)
    {
        std::lock_guard<std::mutex> lock(openMu);
        opened[ctx] = Opened{ name ? std::wstring(name) : std::wstring(), folder, FspFileSystemOperationProcessId() };
    }
    void Untrack(const void* ctx)
    {
        std::lock_guard<std::mutex> lock(openMu);
        opened.erase(ctx);
    }
    void Renamed(const void* ctx, PCWSTR name)
    {
        std::lock_guard<std::mutex> lock(openMu);
        auto it = opened.find(ctx);
        if (it != opened.end()) it->second.path = name;
    }

    std::thread committer;
    std::mutex mu;
    std::condition_variable cv;
    bool stopping = false;

    static Impl& Of(FSP_FILE_SYSTEM* f) { return *static_cast<Impl*>(f->UserContext); }

    // The folder at `path`; a missing or non-folder parent is "path not found", as Windows expects.
    Attr Parent(const std::string& path)
    {
        try {
            const Attr a = vol.Resolve(path);
            if (a.type == NodeType::Folder) return a;
        } catch (const FsError& e) {
            if (e.code != FsError::Code::NotFound && e.code != FsError::Code::NotFolder) throw;
        }
        throw NtStatus{ STATUS_OBJECT_PATH_NOT_FOUND };
    }

    Attr Find(PCWSTR name)
    {
        const Split s = SplitPath(name);
        const Attr parent = Parent(s.parent);
        if (s.leaf.empty()) return parent;
        Attr a;
        if (!vol.TryLookup(parent.ino, s.leaf, a)) throw NtStatus{ STATUS_OBJECT_NAME_NOT_FOUND };
        return a;
    }

    NTSTATUS CopySecurity(PSECURITY_DESCRIPTOR sd, SIZE_T* size) const
    {
        if (!size) return STATUS_SUCCESS;
        if (*size < security.size()) {
            *size = security.size();
            return STATUS_BUFFER_OVERFLOW;
        }
        *size = security.size();
        if (sd) std::memcpy(sd, security.data(), security.size());
        return STATUS_SUCCESS;
    }

    void CommitIfLarge()
    {
        if (vol.PendingBytes() >= kCommitWhenPending) vol.Commit();
    }
};

namespace {

using Impl = Mount::Impl;

NTSTATUS OpGetVolumeInfo(FSP_FILE_SYSTEM* fs, FSP_FSCTL_VOLUME_INFO* vi)
{
    return Guard([&] {
        const VolumeInfo i = Impl::Of(fs).vol.Info();
        vi->TotalSize = i.totalBytes;
        vi->FreeSize = i.freeBytes;
        std::wstring label = Wide(i.label.empty() ? std::string("ChaffVault") : i.label);
        if (label.size() > 32) label.resize(32);
        std::memcpy(vi->VolumeLabel, label.data(), label.size() * sizeof(WCHAR));
        vi->VolumeLabelLength = (UINT16)(label.size() * sizeof(WCHAR));
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpGetSecurityByName(FSP_FILE_SYSTEM* fs, PWSTR name, PUINT32 attributes, PSECURITY_DESCRIPTOR sd, SIZE_T* size)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const Attr a = m.Find(name);
        if (attributes) *attributes = WindowsAttributes(a);
        return m.CopySecurity(sd, size);
    });
}

NTSTATUS OpCreate(FSP_FILE_SYSTEM* fs, PWSTR name, UINT32 createOptions, UINT32, UINT32 fileAttributes,
                  PSECURITY_DESCRIPTOR, UINT64, PVOID* context, FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const Split s = SplitPath(name);
        const Attr parent = m.Parent(s.parent);
        const bool folder = (createOptions & FILE_DIRECTORY_FILE) != 0;
        uint32_t attributes = fileAttributes & kKeptAttributes;
        if (!folder) attributes |= kAttrArchive;
        const Attr a = m.vol.Create(parent.ino, s.leaf, folder ? NodeType::Folder : NodeType::File, attributes);
        *context = new FileCtx{ a.ino, folder, {} };
        m.Track(*context, name, folder);
        Fill(a, fi);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpOpen(FSP_FILE_SYSTEM* fs, PWSTR name, UINT32, UINT32, PVOID* context, FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const Attr a = m.Find(name);
        *context = new FileCtx{ a.ino, a.type == NodeType::Folder, {} };
        m.Track(*context, name, a.type == NodeType::Folder);
        Fill(a, fi);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpOverwrite(FSP_FILE_SYSTEM* fs, PVOID context, UINT32 fileAttributes, BOOLEAN replaceAttributes, UINT64,
                     FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const FileCtx& c = Ctx(context);
        m.vol.Truncate(c.ino, 0);
        uint32_t attributes = (fileAttributes & kKeptAttributes) | kAttrArchive;
        if (!replaceAttributes) attributes |= m.vol.GetAttr(c.ino).attributes & kKeptAttributes;
        m.vol.SetAttributes(c.ino, attributes);
        const uint64_t now = Now();
        m.vol.SetTimes(c.ino, 0, now, now);
        Fill(m.vol.GetAttr(c.ino), fi);
        return STATUS_SUCCESS;
    });
}

VOID OpCleanup(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR name, ULONG flags)
{
    Impl::Of(fs).Untrack(context);
    (void)Guard([&] {
        Impl& m = Impl::Of(fs);
        const FileCtx& c = Ctx(context);
        if (flags & FspCleanupDelete) {
            if (!name) return STATUS_SUCCESS;
            const Split s = SplitPath(name);
            const Attr parent = m.Parent(s.parent);
            Attr a;
            if (m.vol.TryLookup(parent.ino, s.leaf, a) && a.ino == c.ino) m.vol.Remove(parent.ino, s.leaf);
            return STATUS_SUCCESS;
        }
        if (m.readOnly) return STATUS_SUCCESS;
        if ((flags & FspCleanupSetArchiveBit) && !c.folder) {
            const Attr a = m.vol.GetAttr(c.ino);
            if (!(a.attributes & kAttrArchive)) m.vol.SetAttributes(c.ino, (a.attributes & kKeptAttributes) | kAttrArchive);
        }
        if (flags & (FspCleanupSetLastWriteTime | FspCleanupSetChangeTime)) {
            const uint64_t now = Now();
            m.vol.SetTimes(c.ino, 0, (flags & FspCleanupSetLastWriteTime) ? now : 0, now);
        }
        return STATUS_SUCCESS;
    });
}

VOID OpClose(FSP_FILE_SYSTEM* fs, PVOID context)
{
    Impl::Of(fs).Untrack(context);
    delete static_cast<FileCtx*>(context);
}

NTSTATUS OpRead(FSP_FILE_SYSTEM* fs, PVOID context, PVOID buffer, UINT64 offset, ULONG length, PULONG done)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const FileCtx& c = Ctx(context);
        const Attr a = m.vol.GetAttr(c.ino);
        if (offset >= a.size) return STATUS_END_OF_FILE;
        *done = (ULONG)m.vol.Read(c.ino, offset, static_cast<uint8_t*>(buffer), length);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpWrite(FSP_FILE_SYSTEM* fs, PVOID context, PVOID buffer, UINT64 offset, ULONG length,
                 BOOLEAN toEnd, BOOLEAN constrained, PULONG done, FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const FileCtx& c = Ctx(context);
        const Attr a = m.vol.GetAttr(c.ino);
        if (constrained) {
            // Paging writes never grow the file.
            if (offset >= a.size) {
                *done = 0;
                Fill(a, fi);
                return STATUS_SUCCESS;
            }
            length = (ULONG)std::min<uint64_t>(length, a.size - offset);
        } else if (toEnd) {
            offset = a.size;
        }
        m.vol.Write(c.ino, offset, static_cast<const uint8_t*>(buffer), length);
        *done = length;
        Fill(m.vol.GetAttr(c.ino), fi);
        m.CommitIfLarge();
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpFlush(FSP_FILE_SYSTEM* fs, PVOID context, FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        m.vol.Commit();
        if (context) Fill(m.vol.GetAttr(Ctx(context).ino), fi);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpGetFileInfo(FSP_FILE_SYSTEM* fs, PVOID context, FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Fill(Impl::Of(fs).vol.GetAttr(Ctx(context).ino), fi);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpSetBasicInfo(FSP_FILE_SYSTEM* fs, PVOID context, UINT32 fileAttributes, UINT64 created, UINT64,
                        UINT64 written, UINT64 changed, FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const FileCtx& c = Ctx(context);
        if (fileAttributes != INVALID_FILE_ATTRIBUTES) m.vol.SetAttributes(c.ino, fileAttributes & kKeptAttributes);
        // 0 leaves a time unchanged; -1 and -2 are "stop / resume updating it" requests, not times.
        auto t = [](UINT64 v) -> uint64_t { return (v == 0 || v >= (UINT64)-2) ? 0 : v; };
        if (t(created) || t(written) || t(changed)) m.vol.SetTimes(c.ino, t(created), t(written), t(changed));
        Fill(m.vol.GetAttr(c.ino), fi);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpSetFileSize(FSP_FILE_SYSTEM* fs, PVOID context, UINT64 size, BOOLEAN allocationOnly, FSP_FSCTL_FILE_INFO* fi)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const FileCtx& c = Ctx(context);
        // Allocation is not reserved ahead; a smaller allocation cuts the file.
        if (!allocationOnly || size < m.vol.GetAttr(c.ino).size) m.vol.Truncate(c.ino, size);
        Fill(m.vol.GetAttr(c.ino), fi);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpCanDelete(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR)
{
    return Guard([&] {
        const FileCtx& c = Ctx(context);
        if (c.folder && !Impl::Of(fs).vol.ReadDir(c.ino).empty()) return STATUS_DIRECTORY_NOT_EMPTY;
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpRename(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR name, PWSTR newName, BOOLEAN replace)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        const FileCtx& c = Ctx(context);
        const Split from = SplitPath(name), to = SplitPath(newName);
        const Attr fromParent = m.Parent(from.parent), toParent = m.Parent(to.parent);
        Attr target;
        if (m.vol.TryLookup(toParent.ino, to.leaf, target) && target.ino != c.ino) {
            if (!replace) return STATUS_OBJECT_NAME_COLLISION;
            if (target.type == NodeType::Folder) return STATUS_ACCESS_DENIED;   // Windows never replaces a folder
        }
        m.vol.Rename(fromParent.ino, from.leaf, toParent.ino, to.leaf, replace);
        m.Renamed(context, newName);
        return STATUS_SUCCESS;
    });
}

NTSTATUS OpGetSecurity(FSP_FILE_SYSTEM* fs, PVOID, PSECURITY_DESCRIPTOR sd, SIZE_T* size)
{
    return Guard([&] { return Impl::Of(fs).CopySecurity(sd, size); });
}

bool AddDirEntry(const std::wstring& name, const Attr& a, PVOID buffer, ULONG length, PULONG done)
{
    // Names are at most 255 characters: 510 UTF-16 units.
    union {
        FSP_FSCTL_DIR_INFO info;
        uint8_t raw[sizeof(FSP_FSCTL_DIR_INFO) + 512 * sizeof(WCHAR)];
    } d;
    const size_t n = std::min<size_t>(name.size(), 512);
    std::memset(&d.info, 0, sizeof(d.info));
    d.info.Size = (UINT16)(sizeof(FSP_FSCTL_DIR_INFO) + n * sizeof(WCHAR));
    Fill(a, &d.info.FileInfo);
    std::memcpy(d.info.FileNameBuf, name.data(), n * sizeof(WCHAR));
    return FspFileSystemAddDirInfo(&d.info, buffer, length, done) != FALSE;
}

// Entries in the engine's order (by folded name, like NTFS ignores case), "." and ".." first in
// folders other than the root. A scan starts without a marker; each later call continues after
// the last name returned.
NTSTATUS OpReadDirectory(FSP_FILE_SYSTEM* fs, PVOID context, PWSTR, PWSTR marker, PVOID buffer, ULONG length, PULONG done)
{
    return Guard([&] {
        Impl& m = Impl::Of(fs);
        FileCtx& c = Ctx(context);
        if (!marker) {
            c.listing.clear();
            for (const DirEntry& e : m.vol.ReadDir(c.ino)) c.listing.push_back({ FoldName(e.name), Wide(e.name), e.attr });
        }
        const bool dots = c.ino != kRootIno;
        size_t start = 0;       // in the listing
        int dotsFrom = dots ? 0 : 2;
        if (marker) {
            if (!std::wcscmp(marker, L".")) {
                dotsFrom = 1;
            } else if (!std::wcscmp(marker, L"..")) {
                dotsFrom = 2;
            } else {
                dotsFrom = 2;
                const std::string key = FoldName(Utf8(marker, std::wcslen(marker)));
                start = (size_t)(std::upper_bound(c.listing.begin(), c.listing.end(), key,
                                                  [](const std::string& k, const Listed& l) { return k < l.key; }) -
                                 c.listing.begin());
            }
        }
        if (dotsFrom < 2) {
            const Attr self = m.vol.GetAttr(c.ino);
            if (dotsFrom == 0 && !AddDirEntry(L".", self, buffer, length, done)) return STATUS_SUCCESS;
            if (!AddDirEntry(L"..", self, buffer, length, done)) return STATUS_SUCCESS;
        }
        for (size_t i = start; i < c.listing.size(); ++i)
            if (!AddDirEntry(c.listing[i].name, c.listing[i].attr, buffer, length, done)) return STATUS_SUCCESS;
        FspFileSystemAddDirInfo(nullptr, buffer, length, done);   // the end of the listing
        return STATUS_SUCCESS;
    });
}

const FSP_FILE_SYSTEM_INTERFACE& Interface()
{
    static const FSP_FILE_SYSTEM_INTERFACE iface = [] {
        FSP_FILE_SYSTEM_INTERFACE i{};
        i.GetVolumeInfo = OpGetVolumeInfo;
        i.GetSecurityByName = OpGetSecurityByName;
        i.Create = OpCreate;
        i.Open = OpOpen;
        i.Overwrite = OpOverwrite;
        i.Cleanup = OpCleanup;
        i.Close = OpClose;
        i.Read = OpRead;
        i.Write = OpWrite;
        i.Flush = OpFlush;
        i.GetFileInfo = OpGetFileInfo;
        i.SetBasicInfo = OpSetBasicInfo;
        i.SetFileSize = OpSetFileSize;
        i.CanDelete = OpCanDelete;
        i.Rename = OpRename;
        i.GetSecurity = OpGetSecurity;
        i.ReadDirectory = OpReadDirectory;
        return i;
    }();
    return iface;
}

} // namespace

std::string Mount::Unavailable()
{
    // Loaded once found; until then tried again every 2 seconds (WinFsp may be installed meanwhile).
    static std::mutex mu;
    static bool loaded = false;
    static std::chrono::steady_clock::time_point tried{};
    std::lock_guard<std::mutex> lock(mu);
    if (!loaded) {
        const auto now = std::chrono::steady_clock::now();
        if (tried == std::chrono::steady_clock::time_point{} || now - tried >= std::chrono::seconds(2)) {
            tried = now;
            loaded = NT_SUCCESS(FspLoad(nullptr));
        }
    }
    if (loaded) return {};
    const std::string installer = WinFspInstaller();
    if (!installer.empty())
        return "WinFsp is not installed. Volumes need it to appear as a drive: install it with the installer "
               "that comes with ChaffVault (" + installer + "), then try again.";
    return "WinFsp is not installed. Volumes need it to appear as a drive: install it from "
           "https://winfsp.dev/rel/ and try again.";
}

std::string Mount::Outdated()
{
    if (!Unavailable().empty()) return {};
    // The version of the DLL in use, from its version resource (VS_VERSIONINFO: a 40-byte head, then
    // VS_FIXEDFILEINFO). It is installed together with the driver. Not readable: nothing is said.
    static const std::string warning = []() -> std::string {
        const HMODULE dll = GetModuleHandleW(L"winfsp-x64.dll");
        const HRSRC res = dll ? FindResourceW(dll, MAKEINTRESOURCEW(VS_VERSION_INFO), RT_VERSION) : nullptr;
        const HGLOBAL data = res ? LoadResource(dll, res) : nullptr;
        const auto* p = data ? static_cast<const unsigned char*>(LockResource(data)) : nullptr;
        VS_FIXEDFILEINFO info{};
        if (!p || SizeofResource(dll, res) < 40 + sizeof(info)) return {};
        std::memcpy(&info, p + 40, sizeof(info));
        if (info.dwSignature != VS_FFI_SIGNATURE) return {};
        const unsigned major = HIWORD(info.dwFileVersionMS), minor = LOWORD(info.dwFileVersionMS),
                       build = HIWORD(info.dwFileVersionLS);
        if (!WinFspIsOld(major, minor, build)) return {};
        return "The WinFsp on this computer (" + std::to_string(major) + "." + std::to_string(minor) + "." +
               std::to_string(build) + ") has known security flaws: a program running on this computer could use its "
               "driver to gain more rights. Update it to WinFsp 2.2 or later.";
    }();
    return warning;
}

Mount::Mount(Volume& volume, const std::string& mountPoint, bool readOnly)
    : m(std::make_unique<Impl>(volume, readOnly))
{
    const std::string why = Unavailable();
    if (!why.empty()) throw Error(why);
    m->security = OwnerOnlySecurity();

    FSP_FSCTL_VOLUME_PARAMS vp{};
    vp.Version = sizeof(FSP_FSCTL_VOLUME_PARAMS);
    vp.SectorSize = 512;
    vp.SectorsPerAllocationUnit = kBlock / 512;
    vp.MaxComponentLength = 255;
    vp.VolumeCreationTime = Now();
    vp.VolumeSerialNumber = std::random_device{}();
    vp.FileInfoTimeout = 1000;
    vp.CaseSensitiveSearch = 0;
    vp.CasePreservedNames = 1;
    vp.UnicodeOnDisk = 1;
    vp.PersistentAcls = 0;           // like FAT: one fixed security descriptor, no Security tab
    vp.ReadOnlyVolume = readOnly ? 1 : 0;
    vp.PostCleanupWhenModifiedOnly = 0;  // every Cleanup: it tells when a program closed a file (OpenFiles)
    vp.FlushAndPurgeOnCleanup = 1;   // decrypted data leaves the system cache when the last handle closes
    vp.UmFileContextIsUserContext2 = 1;
    wcscpy_s(vp.FileSystemName, L"ChaffVault");

    wchar_t device[] = L"" FSP_FSCTL_DISK_DEVICE_NAME;
    NTSTATUS st = FspFileSystemCreate(device, &vp, &Interface(), &m->fs);
    if (!NT_SUCCESS(st)) {
        m->fs = nullptr;
        throw Error(StatusText("WinFsp could not start the volume", st));
    }
    m->fs->UserContext = m.get();

    std::wstring where = Wide(mountPoint);
    st = FspFileSystemSetMountPoint(m->fs, where.empty() ? nullptr : where.data());
    if (NT_SUCCESS(st)) {
        m->where = Utf8(std::wstring(m->fs->MountPoint));
        st = FspFileSystemStartDispatcher(m->fs, 0);
    }
    if (!NT_SUCCESS(st)) {
        FspFileSystemDelete(m->fs);
        m->fs = nullptr;
        if (!where.empty()) throw Error("Cannot mount at " + mountPoint + ": the drive letter is in use or invalid.");
        throw Error(StatusText("Cannot mount the volume", st));
    }

    m->committer = std::thread([impl = m.get()] {
        std::unique_lock<std::mutex> lock(impl->mu);
        while (!impl->cv.wait_for(lock, kCommitEvery, [impl] { return impl->stopping; })) {
            lock.unlock();
            try { impl->vol.Commit(); } catch (...) {}   // reported again by the next commit
            lock.lock();
        }
    });
}

Mount::~Mount()
{
    try { Stop(); } catch (...) {}
}

std::string Mount::Where() const { return m->where; }

std::vector<Mount::OpenFile> Mount::OpenFiles() const
{
    std::vector<Impl::Opened> now;
    {
        std::lock_guard<std::mutex> lock(m->openMu);
        for (const auto& [ctx, o] : m->opened) now.push_back(o);
    }
    std::map<uint32_t, std::string> programs;
    std::vector<OpenFile> out;
    for (const Impl::Opened& o : now) {
        OpenFile f;
        f.path = m->where + (o.path.empty() ? std::string("\\") : Utf8(o.path.data(), o.path.size()));
        f.folder = o.folder;
        f.pid = o.pid;
        auto it = programs.find(o.pid);
        if (it == programs.end()) {
            std::string name;
            if (const HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, o.pid)) {
                wchar_t image[MAX_PATH] = {};
                DWORD n = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, image, &n)) {
                    const wchar_t* base = std::wcsrchr(image, L'\\');
                    base = base ? base + 1 : image;
                    name = Utf8(base, std::wcslen(base));
                }
                CloseHandle(h);
            }
            it = programs.emplace(o.pid, name).first;
        }
        f.program = it->second;
        out.push_back(std::move(f));
    }
    return out;
}

void Mount::Stop()
{
    if (m->fs) {
        FspFileSystemStopDispatcher(m->fs);   // waits for the operations in progress
        FspFileSystemDelete(m->fs);           // removes the drive letter
        m->fs = nullptr;
    }
    if (m->committer.joinable()) {
        {
            std::lock_guard<std::mutex> lock(m->mu);
            m->stopping = true;
        }
        m->cv.notify_all();
        m->committer.join();
    }
    m->vol.Commit();
}

#elif defined(_WIN32) || !defined(CHAFF_HAVE_FUSE)   // no WinFsp (or FUSE) at build time

struct Mount::Impl {};

std::string Mount::Unavailable()
{
#ifdef _WIN32
    return "This build of ChaffVault cannot mount volumes (it was built without WinFsp).";
#else
    return "This build of ChaffVault cannot mount volumes (it was built without FUSE).";
#endif
}

std::string Mount::Outdated() { return {}; }
Mount::Mount(Volume&, const std::string&, bool) { throw Error(Unavailable()); }
Mount::~Mount() = default;
std::string Mount::Where() const { return {}; }
std::vector<Mount::OpenFile> Mount::OpenFiles() const { return {}; }
void Mount::Stop() {}

#endif

// 2.2 was released as build 26323. Its betas (26112 to 26286) count as old: which fixes they have is not known.
bool Mount::WinFspIsOld(unsigned major, unsigned minor, unsigned build)
{
    if (major != 2) return major < 2;
    return minor != 2 ? minor < 2 : build < 26323;
}

#ifdef _WIN32
std::string Mount::WinFspInstaller()
{
    // Looked for once: the files next to the executable do not change while it runs.
    static const std::string found = []() -> std::string {
        // The release zip has the WinFsp installer next to the executables (winfsp-<version>.msi).
        wchar_t exe[MAX_PATH] = {};
        const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        if (!n || n >= MAX_PATH) return {};
        std::wstring dir(exe, n);
        const size_t slash = dir.find_last_of(L'\\');
        if (slash == std::wstring::npos) return {};
        dir.resize(slash + 1);
        WIN32_FIND_DATAW fd;
        const HANDLE h = FindFirstFileW((dir + L"winfsp-*.msi").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return {};
        std::wstring best;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && std::wstring(fd.cFileName) > best) best = fd.cFileName;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (best.empty()) return {};
        const std::wstring full = dir + best;
        const int len = WideCharToMultiByte(CP_UTF8, 0, full.data(), (int)full.size(), nullptr, 0, nullptr, nullptr);
        std::string out((size_t)std::max(len, 0), '\0');
        if (len > 0) WideCharToMultiByte(CP_UTF8, 0, full.data(), (int)full.size(), out.data(), len, nullptr, nullptr);
        return out;
    }();
    return found;
}

void Mount::InstallWinFsp()
{
    const std::string msi = WinFspInstaller();
    if (msi.empty()) throw Error("The WinFsp installer is not next to ChaffVault: install WinFsp from https://winfsp.dev/rel/.");
    const int len = MultiByteToWideChar(CP_UTF8, 0, msi.data(), (int)msi.size(), nullptr, 0);
    std::wstring wmsi((size_t)std::max(len, 0), L'\0');
    if (len > 0) MultiByteToWideChar(CP_UTF8, 0, msi.data(), (int)msi.size(), wmsi.data(), len);
    wchar_t system[MAX_PATH] = {};
    const UINT sn = GetSystemDirectoryW(system, MAX_PATH);
    if (!sn || sn >= MAX_PATH) throw Error("Cannot find Windows Installer.");
    const std::wstring msiexec = std::wstring(system, sn) + L"\\msiexec.exe";
    const std::wstring params = L"/i \"" + wmsi + L"\"";
    // Windows Installer shows its own window and asks for administrator rights (WinFsp has a driver).
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"open";
    sei.lpFile = msiexec.c_str();
    sei.lpParameters = params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) throw Error("Cannot start the WinFsp installer.");
    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);
    if (code == 1602) throw Error("The WinFsp installation was cancelled.");
    if (code != 0 && code != 3010 && code != 1641)
        throw Error("The WinFsp installer stopped with error " + std::to_string(code) + ".");
}
#else
std::string Mount::WinFspInstaller() { return {}; }
void Mount::InstallWinFsp() { throw Error("WinFsp is for Windows."); }
#endif

} // namespace chaff::volume
