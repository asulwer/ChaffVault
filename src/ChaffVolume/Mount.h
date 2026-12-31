// Serving an open volume as a drive. Windows: WinFsp (https://winfsp.dev); Linux: FUSE (libfuse 3).
// EXPERIMENTAL.
//
// WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos
// https://github.com/winfsp/winfsp (used under its FLOSS exception).
#pragma once

#include "Volume.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace chaff::volume {

class Mount {
public:
    // Empty if volumes can be mounted here; otherwise a plain explanation (WinFsp missing...).
    static std::string Unavailable();

    // Windows: a warning if the installed WinFsp is older than 2.2 (its driver has known security flaws:
    // CVE-2026-3006, CVE-2026-7162), otherwise empty. Volumes still open. Linux: always empty.
    static std::string Outdated();
    static bool WinFspIsOld(unsigned major, unsigned minor, unsigned build);

    // Windows: the WinFsp installer that comes with ChaffVault (next to the executable), or empty.
    static std::string WinFspInstaller();
    // Windows: runs that installer (its own window; Windows asks for administrator rights) and waits.
    // Throws Error if it is missing, cancelled or fails.
    static void InstallWinFsp();

    // Starts serving `volume` at `mountPoint`. Windows: "X:", or empty for the next free letter from
    // Z: down. Linux: a folder (made if missing, else it must be empty), or empty for a new folder in
    // ~/ChaffVault named after the volume (removed again when unmounted). The volume must stay open
    // until Stop or the destructor. Throws Error.
    Mount(Volume& volume, const std::string& mountPoint, bool readOnly);
    ~Mount();
    Mount(const Mount&) = delete;
    Mount& operator=(const Mount&) = delete;

    // Where it is mounted ("X:", or the folder on Linux).
    std::string Where() const;

    // What programs have open on the drive now (from opening to closing their handle), to warn
    // before locking: a program that still has a file open may lose unsaved changes.
    struct OpenFile {
        std::string path;          // "X:\folder\file.txt" (Linux: "/home/me/ChaffVault/Volume/file.txt")
        bool folder = false;       // a folder (an Explorer window, a command prompt in it...)
        uint32_t pid = 0;
        std::string program;       // "WINWORD.EXE", or empty if it has ended
    };
    std::vector<OpenFile> OpenFiles() const;

    // Unmounts (waits for operations in progress) and commits. Safe to call more than once.
    void Stop();

    struct Impl;
private:
    std::unique_ptr<Impl> m;
};

} // namespace chaff::volume
