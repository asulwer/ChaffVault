// ChaffVault volumes: an encrypted, authenticated, copy-on-write file system kept in a container file,
// a partition or a drive. EXPERIMENTAL: the format may still change.
//
// Layers (bottom up):
//   Store        the backing bytes: memory (tests), a file, a device
//   header       salt, key slots, root records (VolumeCrypto.cpp)
//   blocks       4 KiB blocks, each sealed with a fresh nonce; pointers carry the tags (Merkle tree)
//   trees        radix trees of block pointers (fanout 64): file contents, inode table, free-space bitmap
//   file system  inodes, folders, names (FileSystem.cpp)
//
// Nothing is ever overwritten in place: changes go to free blocks and become visible at a commit,
// which writes a new root record. A crash leaves the last commit intact.
#pragma once

#include "ChaffCore.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace chaff::volume {

// ---------------------------------------------------------------------------------------------
// Backing store
// ---------------------------------------------------------------------------------------------
class Store {
public:
    virtual ~Store() = default;
    virtual uint64_t Size() const = 0;
    virtual void Read(uint64_t pos, uint8_t* out, size_t len) = 0;     // throws on error
    virtual void Write(uint64_t pos, const uint8_t* data, size_t len) = 0;
    virtual void Flush() = 0;                                          // durable once it returns
};

// In memory (tests, fuzzing).
class MemoryStore : public Store {
public:
    explicit MemoryStore(uint64_t size) : m_bytes((size_t)size) {}
    uint64_t Size() const override { return m_bytes.size(); }
    void Read(uint64_t pos, uint8_t* out, size_t len) override;
    void Write(uint64_t pos, const uint8_t* data, size_t len) override;
    void Flush() override {}
    std::vector<uint8_t>& Bytes() { return m_bytes; }
private:
    std::vector<uint8_t> m_bytes;
};

// A file (container) or a device opened by path (UTF-8). Create makes a new file of `size` bytes and
// never replaces an existing one.
std::unique_ptr<Store> OpenFileStore(const std::string& pathUtf8, bool readOnly);
std::unique_ptr<Store> CreateFileStore(const std::string& pathUtf8, uint64_t size);

// Split store, for folders a cloud service syncs: the volume as files of 8 MiB with random names in a
// folder (SplitStore.cpp). Create needs a new or empty folder.
constexpr uint64_t kBucketSize = 8ull << 20;
bool IsSplitStore(const std::string& folderUtf8);
std::unique_ptr<Store> OpenSplitStore(const std::string& folderUtf8, bool readOnly);
std::unique_ptr<Store> CreateSplitStore(const std::string& folderUtf8, uint64_t size);
// Deletes the parts of a split store (after a failed creation); other files stay.
void DeleteSplitStoreParts(const std::string& folderUtf8);

// ---------------------------------------------------------------------------------------------
// Sizes
// ---------------------------------------------------------------------------------------------
constexpr uint32_t kBlock = 4096;
constexpr uint64_t kHeaderArea = 64 * 1024;
constexpr uint64_t kMinVolumeSize = 16ull * 1024 * 1024;
// Blocks in the pool of a store of `size` bytes (0 if too small).
uint64_t PoolBlocks(uint64_t size);

// ---------------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------------
// A password set (MainPasswords: a, plus b/c/d when enabled, keyfile and hardwareKey, all
// needed together; an unused b/c/d counts as empty, not as a copy of a), or a recovery key
// (12 words). A backupHardwareKey adds a second slot that opens with the backup key instead.
struct Credentials {
    MainPasswords main;
    std::string recoveryKey;               // when set, `main` is ignored
    const PrivateKey* privateKey = nullptr;  // when set, opens a public-key slot (the others are ignored)
    std::vector<std::vector<uint8_t>> shares;   // when set: shares made by AddShares (enough of them)
};

// Deniable mode: chaff blocks written every cycle (every 5 seconds while open). More chaff carries
// hidden writes faster, at the cost of more writing to the drive.
constexpr uint32_t kChaffLow = 64, kChaffMedium = 256, kChaffHigh = 1024;

struct CreateOptions {
    Kdf kdf = Kdf::Argon2id;   // Argon2id (256 MiB) or Argon2idStrong (1 GiB)
    CipherSuite suite;         // default AES-256 + Serpent-256 + XChaCha20, as files
    std::string label;         // volume name shown by the system (up to 32 characters)
    bool makeRecoveryKey = true;
    bool skipRandomFill = false;   // tests and temporary copies: nothing is filled with random data first
    // Quick create: only the places where file systems and partition tables keep their headers are
    // overwritten (the first and last 16 MiB, and 1 MiB in the middle), not the whole store. What was
    // there before stays readable until it is written over, and it shows how much of the volume was ever
    // used. Not with `deniable`, which depends on the fill. Changing the volume key overwrites the rest.
    bool quick = false;
    // Deniable mode: the credentials of Create open the hidden volume (and the recovery key is for it);
    // `decoy` (passwords, keyfile, security key, as `main`) opens only the decoy. Each opens a volume
    // of its own; nothing shows that the hidden one exists.
    bool deniable = false;
    MainPasswords decoy;
    uint32_t chaffBlocks = kChaffMedium;
};

// The smallest store for a deniable volume with this chaff rate (the sweep needs room to turn).
uint64_t MinDeniableSize(uint32_t chaffBlocks);
// The safe limit of decoy-only use of a deniable volume of this size: bytes the sweep may cover
// before it can reach hidden data (shown when creating; VolumeInfo tells how much was used).
uint64_t SafeDecoyBytes(uint64_t storeSize);
// The chaff of the cycle-th cycle since the volume was opened: the chosen amount for the first 5
// minutes, then a half, a quarter, and from 15 minutes on an eighth, never below 32 blocks (a cycle
// always has room for a small hidden commit). The same in every session (it
// depends on nothing else), so the hidden volume's changes save fastest early in a session, and the
// decoy can be used on its own for longer.
uint32_t ChaffForCycle(uint32_t chaffBlocks, uint64_t cycle);
// How long the decoy can stay open on its own (idle) before its sweep can reach hidden data.
uint64_t SafeDecoySeconds(uint64_t storeSize, uint32_t chaffBlocks);

struct CreateResult {
    std::string recoveryKey;   // 12 words, shown once; empty if not asked for
};

// Writes a new, empty volume over the whole store (erasing it). Checks the passphrase rules.
CreateResult Create(Store& store, const Credentials& cred, const CreateOptions& opt, Progress* progress = nullptr);

// ---------------------------------------------------------------------------------------------
// File system
// ---------------------------------------------------------------------------------------------
using Ino = uint64_t;
constexpr Ino kRootIno = 1;

enum class NodeType : uint8_t { None = 0, File = 1, Folder = 2, Symlink = 3 };

// Attribute bits (Windows meanings; kept on every system).
constexpr uint32_t kAttrReadOnly = 0x1, kAttrHidden = 0x2, kAttrSystem = 0x4, kAttrArchive = 0x20;

struct Attr {
    Ino ino = 0;
    NodeType type = NodeType::None;
    uint64_t size = 0;           // bytes (folders: 0)
    uint64_t allocated = 0;      // bytes of blocks in use
    uint64_t created = 0;        // 100 ns units since 1601-01-01 (Windows FILETIME)
    uint64_t modified = 0;
    uint64_t changed = 0;        // metadata change
    uint32_t attributes = 0;
    uint16_t mode = 0;           // POSIX permission bits
};

struct DirEntry {
    std::string name;            // as created (UTF-8)
    Attr attr;
};

struct VolumeInfo {
    uint64_t totalBytes = 0, freeBytes = 0;
    uint64_t generation = 0;
    std::string label;
    CipherSuite suite;
    bool deniable = false;       // made in deniable mode (true for the decoy too: the mode is not hidden)
    bool hidden = false;         // this is the hidden volume
    uint32_t chaffBlocks = 0;
    uint32_t chaffNow = 0;       // deniable: chaff of the next cycle (it slows down while open)
    uint64_t safeDecoyBytes = 0; // hidden volume: decoy-only use the hidden data is safe from
    uint64_t decoyUsedBytes = 0; // hidden volume: decoy-only use since it was last open
    std::string notice;          // what to tell the user when it opens (or empty)
    bool rekeying = false;       // a re-key is under way (RekeyStep moves on with it)
    double rekeyProgress = 0;    // its progress, 0..1
};

// Thrown for file system errors the bridges map to system error codes.
class FsError : public Error {
public:
    enum class Code { NotFound, Exists, NotEmpty, NotFolder, IsFolder, InvalidName, NoSpace, ReadOnly, Corrupt, Invalid };
    FsError(Code c, const std::string& what) : Error(what), code(c) {}
    Code code;
};

// The time now, in the units of Attr.
uint64_t Now();

// Name rules (the same on every system, so a volume opens everywhere): 1-255 characters, no
// control characters, none of \ / : * ? " < > |, no trailing dot or space, not a reserved
// Windows name (CON, NUL, COM1, ...). Returns an explanation, or empty if valid.
std::string CheckName(const std::string& utf8);
// Case folding used to compare names (case-insensitive, case-preserving).
std::string FoldName(const std::string& utf8);

class Volume {
public:
    // Opens with the credentials, trying the primary header then the backup. Throws Error with a
    // plain message if the credentials do not open it.
    static std::unique_ptr<Volume> Open(Store& store, const Credentials& cred, bool readOnly = false,
                                        Progress* progress = nullptr);
    ~Volume();

    VolumeInfo Info();

    // Lookup and attributes.
    Attr GetAttr(Ino ino);
    Attr Lookup(Ino parent, const std::string& name);          // throws NotFound
    bool TryLookup(Ino parent, const std::string& name, Attr& out);
    Attr Resolve(const std::string& path);                     // "/a/b" or "\\a\\b", from the root
    std::vector<DirEntry> ReadDir(Ino folder);                 // sorted by folded name

    // Changes.
    Attr Create(Ino parent, const std::string& name, NodeType type, uint32_t attributes = 0, uint16_t mode = 0);
    Attr CreateSymlink(Ino parent, const std::string& name, const std::string& target);
    std::string ReadSymlink(Ino ino);
    size_t Read(Ino ino, uint64_t offset, uint8_t* out, size_t len);    // returns bytes read (short at the end)
    void Write(Ino ino, uint64_t offset, const uint8_t* data, size_t len);
    void Truncate(Ino ino, uint64_t size);
    void SetAttributes(Ino ino, uint32_t attributes);
    void SetMode(Ino ino, uint16_t mode);
    void SetTimes(Ino ino, uint64_t created, uint64_t modified, uint64_t changed);   // 0 = unchanged
    void Remove(Ino parent, const std::string& name);          // file, link, or empty folder
    // Moves or renames. If the target exists: replaced when `replace` (a file by a file, an empty
    // folder by a folder), otherwise Exists. Renaming to another case of the same name is allowed.
    void Rename(Ino fromParent, const std::string& fromName, Ino toParent, const std::string& toName, bool replace);

    // Makes every change so far durable (a no-op without changes). Called by the bridges on flush
    // requests, every few seconds, and on close.
    void Commit();
    // Bytes of changes held in memory; the bridges commit when it grows.
    uint64_t PendingBytes();

    // Closes without committing (tests: simulates a crash after the last commit).
    void Abandon();

    // Checks every block reachable from the root against its tag, and the free-space map. Returns
    // the problems found (empty: the volume is sound).
    std::vector<std::string> Check(Progress* progress = nullptr);

    // Key slots. Adding writes a new slot for `added` (a passphrase with keyfile / security key, or
    // a recovery key: then the 12 new words are returned). Removing erases the slot that `removed`
    // opens; the last slot cannot be removed.
    std::string AddCredentials(const Credentials& added, Kdf kdf = Kdf::Argon2id, bool newRecoveryKey = false);
    void RemoveCredentials(const Credentials& removed);
    int SlotCount();

    // Public-key slots: the volume opens with the private key of `pk` (Credentials::privateKey), as a
    // file locked for that key; share a volume without sharing a passphrase. Each slot also holds, under
    // the volume key, which public key it is for, so it can be removed with the public key alone.
    void AddPublicKey(const PublicKey& pk);
    void RemovePublicKey(const PublicKey& pk);        // throws if no slot is for it, or it is the last one
    int PublicKeyCount();

    // Share slot: a new random secret opens the volume; it is split into `count` shares (2..16), any
    // `needed` of which rebuild it (Shamir, as for files). Returns the shares (97 bytes each), to be
    // kept apart: by different people, in different places. Open with Credentials::shares.
    std::vector<std::vector<uint8_t>> AddShares(int needed, int count);

    // Re-keying: a new volume key (and, if given, other ciphers), so that nobody who had the old one
    // (an old copy of the header and an old passphrase, a removed recovery key or shares, the key from
    // a computer's memory) can read the volume any more. Every key slot is replaced by slots for `keep`
    // (with its backup security key, if read) and, if asked, a new recovery key (its words are
    // returned); other passphrases, public keys and shares must be added again. RekeyStep then moves
    // the blocks to the new key a part at a time and overwrites the free space, so nothing under the
    // old key is left. Crash-safe; an interrupted re-key goes on after the volume is opened again
    // (VolumeInfo::rekeying). Not for deniable volumes yet.
    std::string StartRekey(const Credentials& keep, Kdf kdf = Kdf::Argon2id, bool newRecoveryKey = false,
                           const CipherSuite* suite = nullptr);
    // About `blocks` blocks of work (rewritten or overwritten). Returns true while there is more to do.
    bool RekeyStep(uint64_t blocks = 2048);

    // A hidden volume that is open: its decoy, as a volume of its own (to mount as a second drive). Its
    // changes travel in the same cycles as the hidden volume's, so keeping the decoy's files up to date
    // this way does not use up its safe limit. Valid while this volume exists: destroy it first.
    std::unique_ptr<Volume> DecoyView();

    struct Impl;
private:
    friend struct VolumeTestAccess;
    explicit Volume(std::unique_ptr<Impl> impl);
    Volume(Impl* view);              // DecoyView: not owned
    std::unique_ptr<Impl> m_owned;
    Impl* m = nullptr;
    bool m_view = false;
};

} // namespace chaff::volume
