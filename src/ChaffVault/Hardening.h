// Process and window hardening of ChaffVault (Hardening.cpp).
#pragma once

#include <windows.h>

#include <string_view>

namespace hardening {

// Call first in wWinMain, before any other DLL is loaded or window created:
//  - DLLs load from System32 only (no DLL planting from the download folder or current folder),
//  - no remote, low-integrity or non-System32-preferred images,
//  - no legacy extension points (AppInit DLLs, global window hooks, Winsock LSPs),
//  - invalid handles terminate the process,
//  - a crash terminates immediately instead of writing a crash dump that could hold keys.
void HardenProcess();

// Hide `hwnd` from screenshots, screen recording and screen sharing (Windows 10 2004 and later;
// on older systems it shows as a black rectangle). Returns false if Windows refused.
bool SetCaptureProtection(HWND hwnd, bool on);

// Locks [p, p + n) into RAM (best effort; the pages are never written to the page file).
void LockInRam(const void* p, size_t n);

// Copies text to the clipboard, marked so that Windows keeps it out of clipboard history (Win+V),
// cloud clipboard sync and clipboard monitors. Returns false if the clipboard was busy.
bool CopyPrivateText(HWND owner, std::string_view utf8);

} // namespace hardening
