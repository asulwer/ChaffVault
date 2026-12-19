// Operating-system services for the app: file dialogs, binary file I/O, paths. Platform.cpp
// implements them for Windows, Platform_linux.cpp for Linux. Strings are UTF-8 everywhere.
#pragma once

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "ChaffCore.h"

namespace platform {

#ifdef _WIN32
using WindowHandle = HWND;
std::wstring Utf8ToWide(const std::string& s);
std::string  WideToUtf8(const std::wstring& s);
#else
using WindowHandle = void*;   // the SDL window
// Called repeatedly while a file dialog (a child process) is open, to keep the window responsive.
void SetDialogPump(void (*pump)());
#endif

// UTF-8 path string <-> std::filesystem::path.
std::filesystem::path ToPath(const std::string& utf8);
std::string FromPath(const std::filesystem::path& p);

// Wipes memory in a way the compiler cannot optimize away.
void SecureWipe(void* p, size_t n);
// Case-insensitive (ASCII) suffix test: EndsWithNoCase("a.LOCKED", ".locked").
bool EndsWithNoCase(const std::string& s, const std::string& suffix);

// Native file dialogs. Return false if the user cancelled (or no dialog is available).
bool OpenFileDialog(WindowHandle owner, const char* title, std::string& pathUtf8);
bool SaveFileDialog(WindowHandle owner, const char* title, const std::string& suggestedUtf8, std::string& pathUtf8);
bool OpenFolderDialog(WindowHandle owner, const char* title, std::string& pathUtf8);

int64_t FileSize(const std::string& pathUtf8);               // -1 if missing
bool    FileExists(const std::string& pathUtf8);
// Shows the file in the file manager (selected where the file manager supports it).
void    RevealInExplorer(const std::string& pathUtf8);
// Opens a folder (or a drive, "Z:\\") in the file manager.
void    OpenFolder(const std::string& pathUtf8);
// Opens an https:// address in the default web browser. Returns false if it is not https:// or could
// not be handed over. ImGui's TextLinkOpenURL() calls it (Platform_OpenInShellFn, set in main).
bool    OpenUrl(const std::string& url);
// The cloud service that syncs the folder holding `pathUtf8` (a file or folder, which need not exist
// yet), such as "OneDrive" or "Dropbox"; empty if none is found. Windows asks the Cloud Files API
// (OneDrive, iCloud, Dropbox and other clients register their folders there) and recognises Google
// Drive's virtual drive; both platforms also recognise the default folder names of common clients.
// Touches the disk: call it when the path changes, not every frame.
std::string SyncedFolderName(const std::string& pathUtf8);

// The sync client whose default folder has this name ("OneDrive - Contoso" -> "OneDrive"), or empty.
// Only distinctive names count, so an ordinary folder is not mistaken for a synced one.
inline std::string SyncClientForFolderName(const std::string& name)
{
    std::string n = name;
    for (char& c : n) if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
    auto starts = [&](const char* prefix) { return n.rfind(prefix, 0) == 0; };
    if (n == "onedrive" || starts("onedrive - ")) return "OneDrive";
    if (n == "dropbox" || starts("dropbox (")) return "Dropbox";
    if (n == "google drive" || n == "googledrive" || n == "my drive") return "Google Drive";
    if (n == "icloud drive" || n == "iclouddrive") return "iCloud Drive";
    if (n == "nextcloud") return "Nextcloud";
    if (n == "owncloud") return "ownCloud";
    if (n == "pcloud drive" || n == "pclouddrive") return "pCloud";
    if (n == "mega" || n == "megasync") return "MEGA";
    if (n == "box sync") return "Box";
    return {};
}

// Same folder, different name.
std::string ReplaceFileName(const std::string& pathUtf8, const std::string& newNameUtf8);
bool    SamePath(const std::string& a, const std::string& b); // same file on disk
std::string FileName(const std::string& pathUtf8);

// Throw std::runtime_error with a readable message on failure.
std::vector<uint8_t> ReadFileBytes(const std::string& pathUtf8, uint64_t maxSize);
void WriteFileBytes(const std::string& pathUtf8, const std::vector<uint8_t>& data);

std::string FormatBytes(uint64_t n);   // 8995189 -> "8,995,189"

// Free bytes on the volume holding `pathUtf8` (a file or folder path); UINT64_MAX if unknown.
uint64_t FreeDiskSpace(const std::string& pathUtf8);

// Streaming file access for files of any size.
class FileSource : public chaff::ByteSource {
public:
    explicit FileSource(const std::string& pathUtf8);
    ~FileSource() override;
    uint64_t Size() const override { return m_size; }
    void Read(uint8_t* out, size_t len) override;
    bool Rewind() override;
    bool ReadAt(uint64_t pos, uint8_t* out, size_t len) override;
private:
#ifdef _WIN32
    HANDLE m_h = INVALID_HANDLE_VALUE;   // opened without write sharing: it cannot change meanwhile
#else
    int m_fd = -1;
#endif
    uint64_t m_size = 0;
    std::string m_path;
};

// Creates `path` safely. The data goes to a temporary file next to it that the system removes by
// itself if the operation fails, is cancelled, or the program crashes or is killed (Windows:
// delete-on-close; Linux: an unnamed O_TMPFILE where the file system supports it). Only Commit()
// moves it to `path`, replacing an existing file in one step: an existing file is never damaged by a
// failed operation.
class FileSink : public chaff::ByteSink {
public:
    explicit FileSink(const std::string& pathUtf8);
    ~FileSink() override;
    void Write(const uint8_t* data, size_t len) override;
    void Commit();
    uint64_t Written() const { return m_written; }
private:
#ifdef _WIN32
    bool SetDeleteOnClose(bool on);
    HANDLE m_h = INVALID_HANDLE_VALUE;
    std::wstring m_final, m_temp;
    bool m_autoDelete = false;   // the temporary file is marked for deletion by Windows
#else
    int m_fd = -1;
    std::string m_temp;          // empty for an unnamed O_TMPFILE
#endif
    std::string m_pathUtf8;
    uint64_t m_written = 0;
    bool m_committed = false;
};

} // namespace platform
