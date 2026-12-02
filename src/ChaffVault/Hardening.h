// Process and window hardening of ChaffVault (Hardening.cpp on Windows, Hardening_linux.cpp on Linux).
#pragma once

#include "Platform.h"

#include <string_view>

namespace hardening {

// Call first in main, before any window is created.
// Windows:
//  - DLLs load from System32 only (no DLL planting from the download folder or current folder),
//  - no remote, low-integrity or non-System32-preferred images,
//  - no legacy extension points (AppInit DLLs, global window hooks, Winsock LSPs),
//  - invalid handles terminate the process,
//  - a crash terminates immediately instead of writing a crash dump that could hold keys.
// Linux:
//  - no core dumps, and other processes of the same user cannot attach a debugger (not dumpable),
//  - no new privileges for anything the app starts (file dialogs).
void HardenProcess();

// Whether this system can hide a window from screen capture (Windows only).
bool CaptureProtectionAvailable();

// Hide the window from screenshots, screen recording and screen sharing (Windows 10 2004 and later;
// on older systems it shows as a black rectangle). Returns false if refused or not available.
bool SetCaptureProtection(platform::WindowHandle window, bool on);

// Locks [p, p + n) into RAM (best effort; the pages are never written to the page file).
void LockInRam(const void* p, size_t n);

#ifdef _WIN32
// Copies text to the clipboard, marked so that Windows keeps it out of clipboard history (Win+V),
// cloud clipboard sync and clipboard monitors. Returns false if the clipboard was busy.
bool CopyPrivateText(HWND owner, std::string_view utf8);
#endif

} // namespace hardening
