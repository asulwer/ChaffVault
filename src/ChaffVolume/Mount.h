// Serving an open volume as a drive. Windows: WinFsp (https://winfsp.dev). EXPERIMENTAL.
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

    // Starts serving `volume` at `mountPoint` ("X:", or empty for the next free letter from Z:
    // down). The volume must stay open until Stop or the destructor. Throws Error.
    Mount(Volume& volume, const std::string& mountPoint, bool readOnly);
    ~Mount();
    Mount(const Mount&) = delete;
    Mount& operator=(const Mount&) = delete;

    // Where it is mounted ("X:").
    std::string Where() const;

    // What programs have open on the drive now (from opening to closing their handle), to warn
    // before locking: a program that still has a file open may lose unsaved changes.
    struct OpenFile {
        std::string path;          // "X:\folder\file.txt"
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
