// ChaffVault volumes: copying files into a volume, and locking a drive while keeping its files.
//
// A volume is a file system of its own (not a layer under NTFS), so a drive cannot be encrypted
// where its files lie. CreateKeepingFiles moves them instead: into a temporary volume file on another
// disk (encrypted with the same credentials, so the files are never written anywhere unencrypted),
// then the drive is erased and becomes the volume, and the files are copied back. Every file is
// checked against a SHA-256 of what was read from the drive, and both volumes are checked whole.
#pragma once

#include "Volume.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace chaff::volume {

struct TreeStats {
    uint64_t files = 0, folders = 0, bytes = 0;
    // What cannot go into a volume (links, names a volume refuses, files that cannot be read), each
    // "path: why". CreateKeepingFiles refuses to erase a drive while this is not empty.
    std::vector<std::string> problems;
};

// What a folder holds. At the root of a drive, "System Volume Information" and "$RECYCLE.BIN" (the
// system's own) are left out.
TreeStats MeasureTree(const std::string& folderUtf8, Progress* progress = nullptr);

// Size of a store whose volume has room for `t`, with a margin for the file system's own blocks.
uint64_t VolumeSizeFor(const TreeStats& t);

// Copies the files and folders of `folderUtf8` into the root of `v` (names, contents, dates,
// read-only / hidden / system / archive), committing as it goes. Each file is read back from the
// volume and compared with what was read from the folder. Throws on the first problem.
TreeStats CopyTreeIn(const std::string& folderUtf8, Volume& v, Progress* progress = nullptr);

// Copies everything in `from` into the root of `to`, checking every file the same way.
void CopyVolume(Volume& from, Volume& to, Progress* progress = nullptr);

// A new, unused path for the temporary volume in `folderUtf8`.
std::string NewStagingPath(const std::string& folderUtf8, const std::string& target);

// Thrown when the drive was already erased: the files are safe in the temporary volume, which opens
// with the same credentials. The message says so and names it.
class KeepFilesError : public Error {
public:
    KeepFilesError(const std::string& what, std::string stagingPath) : Error(what), staging(std::move(stagingPath)) {}
    std::string staging;
};

struct KeepFilesResult {
    CreateResult created;
    TreeStats copied;
};

// Turns the drive whose files are in `driveFolderUtf8` ("E:\\") into a volume, keeping its files:
// 1. copies them into a new volume file at `stagingPathUtf8` (same credentials, no recovery key) and
//    checks it; 2. checks that nothing changed on the drive meanwhile; 3. `openTarget()` opens the drive
//    for writing (Windows: locks and dismounts it, which fails if programs have files open on it);
//    4. creates the volume on it (erasing it); 5. copies the files in and checks the volume; 6. deletes
//    the temporary volume. Before step 4, any failure (or cancelling) leaves the drive as it was and
//    deletes the temporary volume. From step 4 on it cannot be cancelled, and a failure throws
//    KeepFilesError, keeping the temporary volume.
KeepFilesResult CreateKeepingFiles(const std::string& driveFolderUtf8, const std::function<std::unique_ptr<Store>()>& openTarget,
                                   const Credentials& cred, const CreateOptions& opt, const std::string& stagingPathUtf8,
                                   Progress* progress = nullptr);

} // namespace chaff::volume
