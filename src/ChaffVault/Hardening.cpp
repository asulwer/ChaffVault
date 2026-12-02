// Process and window hardening, Windows implementation (see Hardening.h).
#include "Hardening.h"

#include <cstdlib>
#include <cstring>
#include <string>

namespace hardening {

namespace {

// A crash must not leave a dump of the process memory (passwords, keys, unlocked data) behind.
// Terminating from the unhandled-exception filter stops Windows Error Reporting from writing one.
// (Fail-fast exits such as stack-buffer or heap corruption bypass the filter; they are rare.)
LONG WINAPI TerminateOnCrash(EXCEPTION_POINTERS*)
{
    ::TerminateProcess(::GetCurrentProcess(), 0xC0DE0001);
    return EXCEPTION_EXECUTE_HANDLER;
}

template <class T>
void Mitigate(PROCESS_MITIGATION_POLICY policy, T& value)
{
    // Best effort: a policy the running Windows does not know is simply skipped.
    ::SetProcessMitigationPolicy(policy, &value, sizeof(value));
}

} // namespace

void HardenProcess()
{
    // DLL search: System32 only, never the application or current folder.
    ::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    ::SetDllDirectoryW(L"");

    PROCESS_MITIGATION_IMAGE_LOAD_POLICY image{};
    image.NoRemoteImages = 1;
    image.NoLowMandatoryLabelImages = 1;
    image.PreferSystem32Images = 1;
    Mitigate(ProcessImageLoadPolicy, image);

    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
    ext.DisableExtensionPoints = 1;
    Mitigate(ProcessExtensionPointDisablePolicy, ext);

    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY handles{};
    handles.RaiseExceptionOnInvalidHandleReference = 1;
    handles.HandleExceptionsPermanentlyEnabled = 1;
    Mitigate(ProcessStrictHandleCheckPolicy, handles);

    // No crash dialogs or dumps.
    ::SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    ::SetUnhandledExceptionFilter(TerminateOnCrash);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
}

bool CaptureProtectionAvailable() { return true; }

bool SetCaptureProtection(HWND hwnd, bool on)
{
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif
    if (!on) return ::SetWindowDisplayAffinity(hwnd, WDA_NONE) != FALSE;
    if (::SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)) return true;
    return ::SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != FALSE;   // older Windows 10
}

void LockInRam(const void* p, size_t n)
{
    SIZE_T minWs = 0, maxWs = 0;
    HANDLE self = ::GetCurrentProcess();
    if (::GetProcessWorkingSetSize(self, &minWs, &maxWs) && minWs < 32u * 1024 * 1024) {
        const SIZE_T want = 32u * 1024 * 1024;
        ::SetProcessWorkingSetSize(self, want, maxWs > want ? maxWs : want + 16u * 1024 * 1024);
    }
    ::VirtualLock(const_cast<void*>(p), n);
}

bool CopyPrivateText(HWND owner, std::string_view utf8)
{
    const int wlen = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), (int)utf8.size(), nullptr, 0);
    if (wlen < 0) return false;

    HGLOBAL text = ::GlobalAlloc(GMEM_MOVEABLE, ((size_t)wlen + 1) * sizeof(wchar_t));
    if (!text) return false;
    auto* w = static_cast<wchar_t*>(::GlobalLock(text));
    ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), (int)utf8.size(), w, wlen);
    w[wlen] = 0;
    ::GlobalUnlock(text);

    if (!::OpenClipboard(owner)) { ::GlobalFree(text); return false; }
    ::EmptyClipboard();
    if (!::SetClipboardData(CF_UNICODETEXT, text)) ::GlobalFree(text);

    // Documented opt-outs: clipboard history, cloud clipboard and clipboard monitors skip
    // content that carries these formats.
    auto setDword = [](const wchar_t* format, DWORD value) {
        const UINT id = ::RegisterClipboardFormatW(format);
        HGLOBAL h = ::GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
        if (!id || !h) { if (h) ::GlobalFree(h); return; }
        *static_cast<DWORD*>(::GlobalLock(h)) = value;
        ::GlobalUnlock(h);
        if (!::SetClipboardData(id, h)) ::GlobalFree(h);
    };
    setDword(L"ExcludeClipboardContentFromMonitorProcessing", 0);
    setDword(L"CanIncludeInClipboardHistory", 0);
    setDword(L"CanUploadToCloudClipboard", 0);
    ::CloseClipboard();
    return true;
}

} // namespace hardening
