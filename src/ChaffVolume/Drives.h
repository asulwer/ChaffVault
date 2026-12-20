// Volumes on whole partitions (USB drives, a partition of a disk) and on whole disks. EXPERIMENTAL.
//
// Windows: a partition is named by its drive letter ("E:"), a whole disk by its number ("disk2", also
// written \\.\PhysicalDrive2). Opening a partition for a volume locks it and dismounts Windows' file
// system from it, so nothing else reads or writes it while the volume is open; that needs
// administrator rights. The tools get the handle from an elevated copy of themselves, so the volume
// is still mounted in the user's own session.
//
// A whole-disk volume has no partition table: Windows shows no drive letter for it and never offers
// to format it (Disk Management offers to "initialize" it: that must be refused). Creating one deletes
// the disk's partitions first. The last 1 MiB of the disk stays unused, so the volume's backup header
// survives even an accepted GPT initialization (which writes its own backup in the last sectors).
//
// Linux: a partition or disk is a block device path (/dev/sdb1, /dev/sdb), opened with OpenFileStore.
#pragma once

#include "Volume.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace chaff::volume {

using OsHandle = void*;   // Windows HANDLE

constexpr uint64_t kDiskTailReserve = 1ull << 20;   // left unused at the end of a whole disk

struct DriveInfo {
    std::string letter;        // the target: "E:" for a partition, "disk2" for a whole disk
    bool disk = false;         // a whole disk
    std::string label;         // partitions: the volume label
    std::string fileSystem;    // partitions: empty if none Windows recognizes (unformatted, or a volume)
    std::string model;         // disks: "SanDisk Ultra"
    std::string letters;       // disks: the drive letters of its partitions ("E:, F:"), empty if none
    uint64_t size = 0;         // bytes; 0 if Windows does not say without administrator rights
    bool removable = false;
    std::string refusal;       // why no volume may be created here (Windows is on it...), or empty
};

// Fixed and removable partitions with a letter, then whole disks (Windows; empty elsewhere).
std::vector<DriveInfo> ListDrives();

// "E", "e:", "E:\" are drive letters; "disk2", "Disk 2" and "\\.\PhysicalDrive2" whole disks
// (Windows only). Normalized: "E:", "disk2".
bool IsDriveLetter(const std::string& s);
bool IsDiskTarget(const std::string& s);
std::string NormalizeDrive(const std::string& s);       // letters only
std::string NormalizeTarget(const std::string& s);      // letters and disks
// "E:" or "Disk 2", for messages.
std::string TargetName(const std::string& target);

// Whether this process runs with administrator rights.
bool IsElevated();

// Thrown by OpenDriveHandle: which step failed and the system error, so an elevated helper can
// report it through its exit code.
class DriveError : public Error {
public:
    enum Step { Open = 1, Lock = 2, Dismount = 3, Handover = 4, Erase = 5 };
    DriveError(Step s, uint32_t code, const std::string& what) : Error(what), step(s), osError(code) {}
    Step step;
    uint32_t osError;
};
// The message for a step and system error (used again by the process that started the helper).
std::string DriveErrorMessage(const std::string& target, DriveError::Step step, uint32_t osError);

// Opens a partition (locked and dismounted) or a whole disk. Needs administrator rights. A partition's
// lock lasts as long as the handle (and any duplicate of it) is open. A whole disk must have no
// partitions, unless `erase`: then its partitions are locked, dismounted and deleted first.
OsHandle OpenDriveHandle(const std::string& target, bool erase = false);

// A store over a handle from OpenDriveHandle (takes ownership): every read and write is done in
// whole 4 KiB-aligned sectors; a whole disk's last kDiskTailReserve bytes are left out. Unless
// `readOnly`, checks first that Windows lets it write (Windows Security's Controlled folder access
// may not), and throws a plain explanation if not.
std::unique_ptr<Store> DriveStore(OsHandle handle, bool readOnly, bool disk = false);

// Opens a partition or disk for a volume (DriveStore). Without administrator rights, runs this
// program again as administrator (Windows asks the user) with "<helperSwitch> <target> <pid> [erase]";
// that copy calls DriveHandleHelperMain, which opens it and passes the handle back to this process
// (only to a process running this same program). `ownerWindow` owns Windows' prompt.
std::unique_ptr<Store> OpenDrive(const std::string& target, bool readOnly, const char* helperSwitch, void* ownerWindow,
                                 bool erase = false);
OsHandle DriveHandleFromHelper(const std::string& target, const char* helperSwitch, void* ownerWindow, bool erase = false);
// The elevated copy: returns the process exit code to end with (the handle, or the error).
int DriveHandleHelperMain(const std::string& target, const std::string& parentPid, bool erase = false);

// Sector-aligned access over any store (exposed for tests): reads and writes of any size and
// position become reads and writes of whole `sector`-byte sectors, through an aligned buffer.
std::unique_ptr<Store> SectorAligned(std::unique_ptr<Store> inner, uint32_t sector);

} // namespace chaff::volume
