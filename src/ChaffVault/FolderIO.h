// Folders on disk, for both platforms: listing a folder to lock it, and writing an unlocked folder.
#pragma once
#include "ChaffCore.h"
#include "Platform.h"

#include <memory>
#include <string>
#include <vector>

namespace folderio {

// What a folder holds, to lock it: folders and regular files, sorted by name, each folder before its
// contents. Links, junctions and special files are skipped (never followed) and counted.
struct Listing {
    std::vector<chaff::FolderEntry> entries;
    uint64_t files = 0, dirs = 0, bytes = 0, skipped = 0;
    uint64_t streamSize = 0;   // size of the folder stream (what gets locked)
};
// Throws chaff::Error naming the problem (a name that cannot be stored, a folder that cannot be read).
Listing ListFolder(const std::string& rootUtf8);

// The data to lock for `pathUtf8`: the file itself, or the stream of a folder (listed now).
std::unique_ptr<chaff::ByteSource> OpenInput(const std::string& pathUtf8);

// Whether `pathUtf8` is `folderUtf8` or inside it (lexically, after making both absolute).
bool IsInside(const std::string& pathUtf8, const std::string& folderUtf8);

// Unlocked data: written to a file at `out`, or, when it turns out to be a folder stream, rebuilt as
// a folder named `out` (or "out (2)" and so on if that name is taken: nothing is merged or replaced).
// Nothing is left behind unless Commit() succeeds: the file is a platform::FileSink, the folder is
// built under a temporary name next to `out` and renamed at the end.
// With `replaceFile` false, a file result refuses an existing `out` (an Error, before anything is
// written); a folder result always takes a new name.
class UnlockOutput : public chaff::ByteSink {
public:
    explicit UnlockOutput(std::string outUtf8, bool replaceFile = true);
    ~UnlockOutput() override;
    void Write(const uint8_t* data, size_t len) override;
    void Commit();
    bool IsFolder() const { return m_folder; }
    const std::string& FinalPath() const { return m_final; }
    uint64_t Files() const;
    uint64_t Dirs() const;
private:
    class Writer;
    void Decide();
    std::string m_out, m_final;
    std::vector<uint8_t> m_probe;
    bool m_decided = false, m_folder = false, m_replaceFile = true;
    std::unique_ptr<platform::FileSink> m_file;
    std::unique_ptr<Writer> m_writer;
    std::unique_ptr<chaff::FolderExtractor> m_extract;
};

} // namespace folderio
