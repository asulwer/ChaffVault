// Opening a partition without administrator rights: an elevated copy of the program (Windows asks the
// user) opens and locks it, and passes the handle back. See Drives.h.
#include "Drives.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#endif

#include <string>

namespace chaff::volume {

#ifdef _WIN32

namespace {

// The helper's exit code: the handle value (a multiple of 4) on success; on failure this bit, the
// step << 16 and the low 16 bits of the system error.
constexpr DWORD kHelperFailed = 0x80000000u;

std::wstring Wide(const std::string& s)
{
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

int Failed(DriveError::Step step, DWORD e)
{
    return (int)(kHelperFailed | ((DWORD)step << 16) | (e & 0xFFFF));
}

} // namespace

OsHandle DriveHandleFromHelper(const std::string& drive, const char* helperSwitch, void* ownerWindow, bool erase)
{
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    const std::wstring params = Wide(helperSwitch) + L" " + Wide(drive) + L" " + std::to_wstring(GetCurrentProcessId()) +
                                (erase ? L" erase" : L"");
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    sei.hwnd = static_cast<HWND>(ownerWindow);
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = params.c_str();
    sei.nShow = SW_HIDE;
    const BOOL started = ShellExecuteExW(&sei);
    const DWORD startError = GetLastError();
    if (SUCCEEDED(com)) CoUninitialize();
    if (!started) {
        if (startError == ERROR_CANCELLED) throw Error("Windows did not give administrator rights: " + TargetName(drive) + " was not opened.");
        throw Error("Cannot ask Windows for administrator rights to open " + TargetName(drive) + ".");
    }
    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);
    if (code & kHelperFailed) throw Error(DriveErrorMessage(drive, (DriveError::Step)((code >> 16) & 0xFF), code & 0xFFFF));
    if (code == 0 || code % 4) throw Error("Opening " + TargetName(drive) + " failed (the administrator helper stopped).");
    return reinterpret_cast<OsHandle>((uintptr_t)code);
}

int DriveHandleHelperMain(const std::string& drive, const std::string& pidText, bool erase)
{
    if (pidText.empty() || pidText.size() > 10 || pidText.find_first_not_of("0123456789") != std::string::npos)
        return Failed(DriveError::Handover, ERROR_INVALID_PARAMETER);
    const DWORD pid = (DWORD)std::stoul(pidText);
    const HANDLE parent = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!parent) return Failed(DriveError::Handover, GetLastError());
    // Only to another copy of this same program.
    wchar_t mine[MAX_PATH] = {}, theirs[MAX_PATH] = {};
    DWORD n = MAX_PATH;
    GetModuleFileNameW(nullptr, mine, MAX_PATH);
    if (!QueryFullProcessImageNameW(parent, 0, theirs, &n) || _wcsicmp(mine, theirs) != 0) {
        CloseHandle(parent);
        return Failed(DriveError::Handover, ERROR_ACCESS_DENIED);
    }
    OsHandle h = nullptr;
    try {
        h = OpenDriveHandle(drive, erase);
    } catch (const DriveError& e) {
        CloseHandle(parent);
        return Failed(e.step, e.osError);
    } catch (...) {
        CloseHandle(parent);
        return Failed(DriveError::Open, ERROR_INVALID_PARAMETER);
    }
    HANDLE dup = nullptr;
    const BOOL ok = DuplicateHandle(GetCurrentProcess(), static_cast<HANDLE>(h), parent, &dup, 0, FALSE,
                                    DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    const DWORD e = GetLastError();
    CloseHandle(parent);
    if (!ok) return Failed(DriveError::Handover, e);
    return (int)(uintptr_t)dup;
}

std::unique_ptr<Store> OpenDrive(const std::string& drive, bool readOnly, const char* helperSwitch, void* ownerWindow,
                                 bool erase)
{
    const std::string d = NormalizeTarget(drive);
    const bool disk = IsDiskTarget(d);
    if (!IsElevated()) return DriveStore(DriveHandleFromHelper(d, helperSwitch, ownerWindow, erase), readOnly, disk);
    return DriveStore(OpenDriveHandle(d, erase), readOnly, disk);
}

#else

OsHandle DriveHandleFromHelper(const std::string& drive, const char*, void*, bool erase) { return OpenDriveHandle(drive, erase); }
int DriveHandleHelperMain(const std::string&, const std::string&, bool) { return 1; }
std::unique_ptr<Store> OpenDrive(const std::string& drive, bool readOnly, const char*, void*, bool erase)
{
    return DriveStore(OpenDriveHandle(drive, erase), readOnly, IsDiskTarget(drive));
}

#endif

} // namespace chaff::volume
