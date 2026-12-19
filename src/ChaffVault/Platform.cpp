// Platform services, Windows implementation (see Platform.h).
#include "Platform.h"

#include <shobjidl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <winternl.h>   // NTSTATUS, used by cfapi.h
#include <cfapi.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <system_error>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <random>
#include <vector>

namespace fs = std::filesystem;

namespace platform {

std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string WideToUtf8(const std::wstring& w)
{
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::filesystem::path ToPath(const std::string& utf8) { return std::filesystem::path(Utf8ToWide(utf8)); }
std::string FromPath(const std::filesystem::path& p) { return WideToUtf8(p.wstring()); }

void SecureWipe(void* p, size_t n)
{
    if (p && n) ::SecureZeroMemory(p, n);
}

bool EndsWithNoCase(const std::string& s, const std::string& suffix)
{
    return s.size() >= suffix.size() && _stricmp(s.c_str() + s.size() - suffix.size(), suffix.c_str()) == 0;
}

namespace {

template <class T>
struct ComPtr {
    T* p = nullptr;
    ~ComPtr() { if (p) p->Release(); }
    T** operator&() { return &p; }
    T* operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

// The dialogs' own identity, so that the state Windows keeps for them (last folder, size) is
// separate from other programs' and can be cleared.
// {144E3A0B-54AA-42A0-B9CF-EB535C9F196E}
const GUID kDialogClient = { 0x144e3a0b, 0x54aa, 0x42a0, { 0xb9, 0xcf, 0xeb, 0x53, 0x5c, 0x9f, 0x19, 0x6e } };

// Leaves no record of the files chosen: they are not added to Recent files, Quick access or the
// file dialogs' history (FOS_DONTADDTORECENT), and the folder last used is forgotten afterwards.
bool RunDialog(IFileDialog* dlg, HWND owner, std::string& out)
{
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_DONTADDTORECENT);
    dlg->SetClientGuid(kDialogClient);
    const HRESULT shown = dlg->Show(owner);
    dlg->ClearClientData();
    if (FAILED(shown)) return false;
    ComPtr<IShellItem> item;
    if (FAILED(dlg->GetResult(&item))) return false;
    PWSTR path = nullptr;
    if (FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) return false;
    out = WideToUtf8(path);
    ::CoTaskMemFree(path);
    return true;
}

const COMDLG_FILTERSPEC kAllFiles[] = { { L"All files (*.*)", L"*.*" } };

} // namespace

bool OpenFileDialog(WindowHandle owner, const char* title, std::string& pathUtf8)
{
    ComPtr<IFileOpenDialog> dlg;
    if (FAILED(::CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))))
        return false;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST);
    dlg->SetTitle(Utf8ToWide(title).c_str());
    dlg->SetFileTypes(1, kAllFiles);
    return RunDialog(dlg.p, owner, pathUtf8);
}

bool OpenFolderDialog(WindowHandle owner, const char* title, std::string& pathUtf8)
{
    ComPtr<IFileOpenDialog> dlg;
    if (FAILED(::CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))))
        return false;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dlg->SetTitle(Utf8ToWide(title).c_str());
    return RunDialog(dlg.p, owner, pathUtf8);
}

bool SaveFileDialog(WindowHandle owner, const char* title, const std::string& suggestedUtf8, std::string& pathUtf8)
{
    ComPtr<IFileSaveDialog> dlg;
    if (FAILED(::CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))))
        return false;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST);
    dlg->SetTitle(Utf8ToWide(title).c_str());
    dlg->SetFileTypes(1, kAllFiles);

    if (!suggestedUtf8.empty()) {
        const fs::path suggested(Utf8ToWide(suggestedUtf8));
        dlg->SetFileName(suggested.filename().c_str());
        if (suggested.has_parent_path()) {
            ComPtr<IShellItem> folder;
            if (SUCCEEDED(::SHCreateItemFromParsingName(suggested.parent_path().c_str(), nullptr, IID_PPV_ARGS(&folder))))
                dlg->SetFolder(folder.p);
        }
    }
    return RunDialog(dlg.p, owner, pathUtf8);
}

int64_t FileSize(const std::string& pathUtf8)
{
    if (pathUtf8.empty()) return -1;
    std::error_code ec;
    const fs::path p(Utf8ToWide(pathUtf8));
    if (!fs::is_regular_file(p, ec)) return -1;
    const auto n = fs::file_size(p, ec);
    return ec ? -1 : (int64_t)n;
}

bool FileExists(const std::string& pathUtf8)
{
    std::error_code ec;
    return !pathUtf8.empty() && fs::exists(fs::path(Utf8ToWide(pathUtf8)), ec);
}

void RevealInExplorer(const std::string& pathUtf8)
{
    const std::wstring args = L"/select,\"" + Utf8ToWide(pathUtf8) + L"\"";
    ::ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
}

void OpenFolder(const std::string& pathUtf8)
{
    // The folder itself as the file to open (a quoted "Z:\" argument would end in an escaped quote).
    ::ShellExecuteW(nullptr, L"open", Utf8ToWide(pathUtf8).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

bool OpenUrl(const std::string& url)
{
    if (url.rfind("https://", 0) != 0) return false;
    return (INT_PTR)::ShellExecuteW(nullptr, L"open", Utf8ToWide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL) > 32;
}

std::string ReplaceFileName(const std::string& pathUtf8, const std::string& newNameUtf8)
{
    fs::path p(Utf8ToWide(pathUtf8));
    p.replace_filename(Utf8ToWide(newNameUtf8));
    return WideToUtf8(p.wstring());
}

bool SamePath(const std::string& a, const std::string& b)
{
    std::error_code ec;
    const fs::path pa(Utf8ToWide(a)), pb(Utf8ToWide(b));
    if (fs::exists(pa, ec) && fs::exists(pb, ec)) return fs::equivalent(pa, pb, ec);
    return _wcsicmp(fs::absolute(pa, ec).c_str(), fs::absolute(pb, ec).c_str()) == 0;
}

std::string FileName(const std::string& pathUtf8)
{
    return WideToUtf8(fs::path(Utf8ToWide(pathUtf8)).filename().wstring());
}

std::vector<uint8_t> ReadFileBytes(const std::string& pathUtf8, uint64_t maxSize)
{
    const int64_t size = FileSize(pathUtf8);
    if (size < 0) throw std::runtime_error("Cannot open file:\n" + pathUtf8);
    if ((uint64_t)size > maxSize) throw std::runtime_error("File is too large:\n" + pathUtf8);

    std::ifstream in(fs::path(Utf8ToWide(pathUtf8)), std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open file:\n" + pathUtf8);
    std::vector<uint8_t> data((size_t)size);
    if (size > 0 && !in.read(reinterpret_cast<char*>(data.data()), size))
        throw std::runtime_error("Cannot read file:\n" + pathUtf8);
    return data;
}

void WriteFileBytes(const std::string& pathUtf8, const std::vector<uint8_t>& data)
{
    std::ofstream out(fs::path(Utf8ToWide(pathUtf8)), std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("Cannot create file:\n" + pathUtf8);
    if (!data.empty() && !out.write(reinterpret_cast<const char*>(data.data()), (std::streamsize)data.size()))
        throw std::runtime_error("Cannot write file:\n" + pathUtf8);
    out.close();
    if (!out) throw std::runtime_error("Cannot write file:\n" + pathUtf8);
}

uint64_t FreeDiskSpace(const std::string& pathUtf8)
{
    std::error_code ec;
    fs::path p(Utf8ToWide(pathUtf8));
    if (!fs::is_directory(p, ec)) p = p.parent_path();
    ULARGE_INTEGER freeBytes;
    if (::GetDiskFreeSpaceExW(p.c_str(), &freeBytes, nullptr, nullptr)) return freeBytes.QuadPart;
    return UINT64_MAX;
}

std::string SyncedFolderName(const std::string& pathUtf8)
{
    if (pathUtf8.empty()) return {};
    std::error_code ec;
    fs::path p(Utf8ToWide(pathUtf8));
    if (!fs::is_directory(p, ec)) p = p.parent_path();
    const fs::path folder = p;
    while (p.has_relative_path() && !fs::exists(p, ec)) p = p.parent_path();   // nearest existing folder
    if (p.empty()) return {};

    // Cloud Files API. cldapi.dll is loaded on first use, from System32 only, so the app still starts
    // where it is missing.
    using GetSyncRootInfo = decltype(&::CfGetSyncRootInfoByPath);
    static const GetSyncRootInfo getInfo = []() -> GetSyncRootInfo {
        HMODULE m = ::LoadLibraryExW(L"cldapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        return m ? reinterpret_cast<GetSyncRootInfo>(::GetProcAddress(m, "CfGetSyncRootInfoByPath")) : nullptr;
    }();
    if (getInfo) {
        CF_SYNC_ROOT_PROVIDER_INFO info{};
        DWORD length = 0;
        if (SUCCEEDED(getInfo(p.c_str(), CF_SYNC_ROOT_INFO_PROVIDER, &info, sizeof(info), &length))) {
            info.ProviderName[CF_MAX_PROVIDER_NAME_LENGTH] = L'\0';
            const std::string name = WideToUtf8(info.ProviderName);
            return name.empty() ? "a cloud service" : name;
        }
    }

    // Google Drive for desktop shows the cloud as a virtual drive labelled "Google Drive".
    wchar_t root[MAX_PATH + 1], label[MAX_PATH + 1];
    if (::GetVolumePathNameW(p.c_str(), root, MAX_PATH + 1) &&
        ::GetVolumeInformationW(root, label, MAX_PATH + 1, nullptr, nullptr, nullptr, nullptr, 0) &&
        ::_wcsicmp(label, L"Google Drive") == 0)
        return "Google Drive";

    for (fs::path q = folder;; q = q.parent_path()) {   // including folders not created yet
        const std::string client = SyncClientForFolderName(WideToUtf8(q.filename().wstring()));
        if (!client.empty()) return client;
        if (!q.has_relative_path()) break;
    }
    return {};
}

FileSource::FileSource(const std::string& pathUtf8) : m_path(pathUtf8)
{
    m_h = ::CreateFileW(Utf8ToWide(pathUtf8).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                        FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (m_h == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot open file:\n" + pathUtf8);
    LARGE_INTEGER size;
    if (!::GetFileSizeEx(m_h, &size)) throw std::runtime_error("Cannot read file size:\n" + pathUtf8);
    m_size = (uint64_t)size.QuadPart;
}

FileSource::~FileSource()
{
    if (m_h != INVALID_HANDLE_VALUE) ::CloseHandle(m_h);
}

void FileSource::Read(uint8_t* out, size_t len)
{
    while (len) {
        const DWORD want = (DWORD)(len < (1u << 30) ? len : (1u << 30));
        DWORD got = 0;
        if (!::ReadFile(m_h, out, want, &got, nullptr) || got == 0)
            throw std::runtime_error("Cannot read file (unexpected end or I/O error):\n" + m_path);
        out += got;
        len -= got;
    }
}

bool FileSource::Rewind()
{
    LARGE_INTEGER zero{};
    return ::SetFilePointerEx(m_h, zero, nullptr, FILE_BEGIN) != 0;
}

bool FileSource::ReadAt(uint64_t pos, uint8_t* out, size_t len)
{
    if (pos > m_size || len > m_size - pos || len > (1u << 30)) return false;
    // A read at an offset moves the file pointer of a synchronous handle: put it back.
    LARGE_INTEGER zero{}, here{};
    if (!::SetFilePointerEx(m_h, zero, &here, FILE_CURRENT)) return false;
    OVERLAPPED ov{};
    ov.Offset = (DWORD)pos;
    ov.OffsetHigh = (DWORD)(pos >> 32);
    DWORD got = 0;
    const bool ok = ::ReadFile(m_h, out, (DWORD)len, &got, &ov) && got == len;
    return ::SetFilePointerEx(m_h, here, nullptr, FILE_BEGIN) && ok;
}

FileSink::FileSink(const std::string& pathUtf8) : m_final(Utf8ToWide(pathUtf8)), m_pathUtf8(pathUtf8)
{
    // Hidden temporary file in the same folder, so that the final rename never copies data.
    std::random_device rd;
    for (int attempt = 0; attempt < 8 && m_h == INVALID_HANDLE_VALUE; ++attempt) {
        wchar_t suffix[24];
        std::swprintf(suffix, std::size(suffix), L".%08x.partial", (unsigned)rd());
        m_temp = m_final + suffix;
        m_h = ::CreateFileW(m_temp.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (m_h == INVALID_HANDLE_VALUE && ::GetLastError() != ERROR_FILE_EXISTS) break;
    }
    if (m_h == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot create file:\n" + pathUtf8);
    m_autoDelete = SetDeleteOnClose(true);
}

bool FileSink::SetDeleteOnClose(bool on)
{
    FILE_DISPOSITION_INFO di{};
    di.DeleteFile = on ? TRUE : FALSE;
    return ::SetFileInformationByHandle(m_h, FileDispositionInfo, &di, sizeof(di)) != FALSE;
}

FileSink::~FileSink()
{
    if (m_h != INVALID_HANDLE_VALUE) ::CloseHandle(m_h);   // deletes the temporary file if marked
    if (!m_committed && !m_autoDelete) ::DeleteFileW(m_temp.c_str());
}

void FileSink::Write(const uint8_t* data, size_t len)
{
    while (len) {
        const DWORD want = (DWORD)(len < (1u << 30) ? len : (1u << 30));
        DWORD put = 0;
        if (!::WriteFile(m_h, data, want, &put, nullptr) || put == 0)
            throw std::runtime_error("Cannot write file (disk full?):\n" + m_pathUtf8);
        data += put;
        len -= put;
        m_written += put;
    }
}

void FileSink::Commit()
{
    if (!::FlushFileBuffers(m_h)) throw std::runtime_error("Cannot write file:\n" + m_pathUtf8);
    if (m_autoDelete && !SetDeleteOnClose(false)) throw std::runtime_error("Cannot write file:\n" + m_pathUtf8);

    // Rename the open temporary file over the destination (replacing it atomically).
    std::vector<uint8_t> buf(sizeof(FILE_RENAME_INFO) + (m_final.size() + 1) * sizeof(wchar_t));
    auto* ri = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
    ri->ReplaceIfExists = TRUE;
    ri->RootDirectory = nullptr;
    ri->FileNameLength = (DWORD)(m_final.size() * sizeof(wchar_t));
    std::memcpy(ri->FileName, m_final.c_str(), (m_final.size() + 1) * sizeof(wchar_t));
    if (!::SetFileInformationByHandle(m_h, FileRenameInfo, ri, (DWORD)buf.size())) {
        if (m_autoDelete) SetDeleteOnClose(true);
        throw std::runtime_error("Cannot replace the file (is it open in another program?):\n" + m_pathUtf8);
    }
    m_committed = true;

    FILE_BASIC_INFO bi{};
    bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;   // no longer hidden; zero times = unchanged
    ::SetFileInformationByHandle(m_h, FileBasicInfo, &bi, sizeof(bi));
    ::CloseHandle(m_h);
    m_h = INVALID_HANDLE_VALUE;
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
