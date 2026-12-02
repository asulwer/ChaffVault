// Win32 helpers: UTF-8 <-> UTF-16, native file dialogs, binary file I/O.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

#include "ChaffCore.h"

namespace platform {

std::wstring Utf8ToWide(const std::string& s);
std::string  WideToUtf8(const std::wstring& s);

// Native Explorer dialogs. Return false if the user cancelled.
bool OpenFileDialog(HWND owner, const wchar_t* title, std::string& pathUtf8);
bool SaveFileDialog(HWND owner, const wchar_t* title, const std::string& suggestedUtf8, std::string& pathUtf8);

int64_t FileSize(const std::string& pathUtf8);               // -1 if missing
bool    FileExists(const std::string& pathUtf8);
// Opens File Explorer with the file selected.
void    RevealInExplorer(const std::string& pathUtf8);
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
    bool Rewind() override;   // the file is opened without write sharing: it cannot change in between
private:
    HANDLE m_h = INVALID_HANDLE_VALUE;
    uint64_t m_size = 0;
    std::string m_path;
};

// Creates `path` safely. The data goes to a hidden temporary file next to it, which Windows
// deletes by itself if the operation fails, is cancelled, or the program crashes or is killed.
// Only Commit() moves it to `path`, replacing an existing file in one step: an existing file is
// never damaged by a failed operation.
class FileSink : public chaff::ByteSink {
public:
    explicit FileSink(const std::string& pathUtf8);
    ~FileSink() override;
    void Write(const uint8_t* data, size_t len) override;
    void Commit();
    uint64_t Written() const { return m_written; }
private:
    bool SetDeleteOnClose(bool on);
    HANDLE m_h = INVALID_HANDLE_VALUE;
    std::wstring m_final, m_temp;
    std::string m_pathUtf8;
    uint64_t m_written = 0;
    bool m_committed = false;
    bool m_autoDelete = false;   // the temporary file is marked for deletion by Windows
};

} // namespace platform
