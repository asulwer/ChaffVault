// Internal building blocks of ChaffVault volumes. Not part of the public API.
#pragma once

#include <functional>

#include "Volume.h"
#include "Internal.h"

#include <array>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <vector>

namespace chaff::volume::detail {

using chaff::detail::SecByteBlock;
using chaff::detail::KeyStream;
using chaff::detail::FormatSpec;
using CryptoPP::byte;

// ---------------------------------------------------------------------------------------------
// Header area (64 KiB, at the start and, as a backup, right after the pool):
//
//   0       salt[48]
//   48      48 key slots of 1,312 bytes: nonce[32] || body[1,216] || tags[64]
//   63488   root record A (512 bytes, its own sector)
//   64000   root record B
//   rest    random
//
// Nothing is in clear: the salt is random, slots, root records and filler are indistinguishable
// from random bytes.
// ---------------------------------------------------------------------------------------------
constexpr size_t kSalt = 48;
constexpr size_t kSlots = 48;
constexpr size_t kSlotSize = 1312;
constexpr size_t kSlotNonce = 32;
constexpr size_t kSlotTag = 64;
constexpr size_t kSlotBody = kSlotSize - kSlotNonce - kSlotTag;
constexpr size_t kSlotsOffset = kSalt;
constexpr size_t kRootRecordSize = 512;
constexpr size_t kRootOffset[2] = { 63488, 64000 };
constexpr size_t kVolumeKey = 64;
static_assert(kSlotsOffset + kSlots * kSlotSize <= kRootOffset[0], "slots overlap the root records");

// Windows reads a partition table from a disk whose bytes 510-511 are 55 AA. A volume never has them
// there, so a whole-disk volume never looks partitioned (random bytes would, once in 65,536). They fall
// in key slot 0, which is sealed again (new nonce) or filled again until they differ.
constexpr size_t kBootSignatureInSlot0 = 510 - kSlotsOffset;
static_assert(kBootSignatureInSlot0 + 2 <= kSlotSize, "bytes 510-511 must be in slot 0");
inline bool HasBootSignature(const unsigned char* slot0)
{
    return slot0[kBootSignatureInSlot0] == 0x55 && slot0[kBootSignatureInSlot0 + 1] == 0xAA;
}

// Hidden: a deniable volume's real credentials. The decoy counts the slot as unused; it holds both
// volume keys (the decoy's, then the hidden volume's), so the real credentials open both.
enum class SlotKind : uint8_t { Passphrase = 1, Recovery = 2, Shares = 3, Hidden = 4 };

// ---------------------------------------------------------------------------------------------
// Two MACs over the same bytes, as files (format 4+): every tag of a volume is HMAC-SHA512 cut to 32
// bytes, then keyed BLAKE2b-256, each under its own key, so forging one needs both broken.
// ---------------------------------------------------------------------------------------------
constexpr size_t kTagSize = 64;
struct MacKeys {
    SecByteBlock hmac, blake;    // 64 bytes each
};

// ---------------------------------------------------------------------------------------------
// Block pointers: where a block is and how to check it. 128 bytes:
//   addr+1[8] || gen[8] || nonce[16] || tags[64] || epoch[1] || zero[31]; all zero = no block.
// The epoch says which volume key sealed the block: it changes when the volume is re-keyed, and
// while blocks move to the new key both are in use.
// ---------------------------------------------------------------------------------------------
struct Ptr {
    uint64_t addr = 0;           // block index in the pool
    uint64_t gen = 0;            // commit generation that wrote it
    std::array<byte, 16> nonce{};
    std::array<byte, kTagSize> tags{};
    uint8_t epoch = 0;
    bool present = false;

    bool operator==(const Ptr& o) const
    {
        return present == o.present && addr == o.addr && gen == o.gen && nonce == o.nonce && tags == o.tags &&
               epoch == o.epoch;
    }
};
constexpr size_t kPtrSize = 128;
constexpr size_t kFanout = kBlock / kPtrSize;    // 32 pointers per tree node
void PutPtr(byte* out, const Ptr& p);
Ptr  GetPtr(const byte* in);

// What a block holds; bound into its tag, so a block cannot be read as another kind.
enum class BlockType : uint8_t {
    FileData = 1, InodeBlock = 3, BitmapPage = 4,
    FileNode = 0x11, InodeNode = 0x13, BitmapNode = 0x14,
};

inline uint64_t Le64(const byte* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }
inline uint32_t Le32(const byte* p) { uint32_t v = 0; for (int i = 3; i >= 0; --i) v = (v << 8) | p[i]; return v; }
inline uint16_t Le16(const byte* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
inline void PutLe64(byte* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (byte)(v >> (8 * i)); }
inline void PutLe32(byte* p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (byte)(v >> (8 * i)); }
inline void PutLe16(byte* p, uint16_t v) { p[0] = (byte)v; p[1] = (byte)(v >> 8); }

// ---------------------------------------------------------------------------------------------
// Keys of an open volume, and block sealing.
//
//   per block write: nonce = 16 random bytes (new every time)
//   IV of cipher k  = BLAKE2b(ivKey_k, nonce || addr || gen), cut to the cipher's IV size
//   ciphertext      = plaintext XOR K1 XOR K2 [XOR K3]       (independent keys, as files)
//   tags            = HMAC-SHA512/256 || BLAKE2b-256 of "CVB1" || type || addr || gen || nonce || ciphertext
// ---------------------------------------------------------------------------------------------
class BlockCrypto {
public:
    BlockCrypto(const SecByteBlock& volumeKey, const byte* salt, const CipherSuite& suite);
    ~BlockCrypto();
    // Encrypts `block` (kBlock bytes) in place and fills the pointer (addr and gen set by the caller).
    void Seal(byte* block, BlockType type, Ptr& p, KeyStream& rng);
    // The same with p.nonce already drawn (parallel sealing: nonces are drawn in order, then each
    // thread seals with its own BlockCrypto; an instance is not safe to share between threads).
    void SealWithNonce(byte* block, BlockType type, Ptr& p);
    // Checks and decrypts in place. False if the tag does not match.
    bool Open(byte* block, BlockType type, const Ptr& p);
private:
    void Tag(const byte* ct, BlockType type, const Ptr& p, byte out[kTagSize]);
    void Xor(byte* block, const Ptr& p);
    struct Layer;
    std::vector<std::unique_ptr<Layer>> m_layers;
    MacKeys m_mac;
};

// ---------------------------------------------------------------------------------------------
// Root record: the commit state. 512 bytes: nonce[24] || ciphertext[424] || tags[64].
// ---------------------------------------------------------------------------------------------
struct TreeRef {
    Ptr root;
    uint8_t height = 0;          // 0: root is the data block of index 0; h: node covering 64^h blocks
};

struct RootState {
    uint64_t generation = 0;
    uint64_t poolBlocks = 0;
    CipherSuite suite;
    uint64_t nextIno = 2;
    TreeRef inodes;              // inode blocks (16 inodes each)
    TreeRef bitmap;              // free-space bitmap pages (32,768 blocks each)
    std::string label;
    uint16_t flags = 0;
    uint64_t slotMask = 0;       // key slots in use (bit i = slot i); unused slots are random bytes
    // Deniable mode (flags & kRootDeniable): the sweep (see Deniable in Volume.cpp).
    uint64_t head = 0;           // next block the sweep looks at
    uint64_t anchorSlot = 0;     // the block the last cycle wrote first (the hidden anchor, or random)
    uint32_t chaff = 0;          // chaff blocks per cycle
    uint64_t zone = 0;           // blocks ahead of the head the hidden volume keeps clear
    uint8_t epoch = 0;           // key epoch of the volume key (new blocks are sealed with it)
};
constexpr uint16_t kRootDeniable = 1;
// Re-keying: blocks are moving from the previous volume key to this one. The previous key is in the
// re-key record (inode 0 of the inode table, under the new key).
constexpr uint16_t kRootRekeying = 2;

class RootCrypto {
public:
    RootCrypto(const SecByteBlock& volumeKey, const byte* salt);
    void Seal(const RootState& s, byte out[kRootRecordSize], KeyStream& rng);
    std::optional<RootState> Open(const byte in[kRootRecordSize]);
private:
    SecByteBlock m_encKey;
    MacKeys m_mac;
};

// ---------------------------------------------------------------------------------------------
// Hidden volume anchor: one pool block, nonce[24] || ciphertext || tags[64], under keys from the hidden
// volume key. Random-looking to anyone without it; written at the anchor slot of every cycle.
// ---------------------------------------------------------------------------------------------
struct HiddenState {
    uint64_t generation = 0;     // hidden commits
    uint64_t outerGen = 0;       // the decoy generation of the cycle that wrote it
    uint64_t head = 0;           // the sweep head after that cycle
    CipherSuite suite;
    uint64_t nextIno = 2;
    TreeRef inodes;
    std::string label;
    std::vector<uint8_t> slots;  // header slots holding the hidden credentials (kHiddenSlot... entries)
    uint8_t epoch = 0;           // key epoch of the hidden volume key
    uint16_t flags = 0;          // kRootRekeying: its blocks are moving to a new key
};
// Entries of a hidden volume's slot list: the slot index, and its kind in the top bits. A passphrase,
// recovery key or set of shares has two hidden slots (no flag). A public key has two public-key slots
// (kHiddenSlotRecipient) wrapping a random secret, followed by the two hidden slots its derived master
// opens (kHiddenSlotOfKey).
constexpr uint8_t kHiddenSlotIndex = 0x3F, kHiddenSlotRecipient = 0x80, kHiddenSlotOfKey = 0x40;

class AnchorCrypto {
public:
    AnchorCrypto(const SecByteBlock& hiddenKey, const byte* salt);
    void Seal(const HiddenState& s, byte out[kBlock], KeyStream& rng);
    std::optional<HiddenState> Open(const byte in[kBlock]);
private:
    SecByteBlock m_encKey;
    MacKeys m_mac;
};

// ---------------------------------------------------------------------------------------------
// Key slots.
// ---------------------------------------------------------------------------------------------
// The volume's own KDF settings (labels distinct from every file format).
const FormatSpec& VolumeFormat(Kdf kdf);
// Master of a set of credentials for one KDF (recovery keys ignore the KDF).
SecByteBlock CredentialMaster(const Credentials& c, const byte* salt, Kdf kdf);
// The same passwords and keyfile with the backup security key in place of the first one (its own key
// slot). Refuses a backup key that is the first key again.
Credentials BackupKeyCredentials(const Credentials& c);
// Normalizes and checks a recovery key (12 words of the word list). Empty on error.
std::string NormalizeRecoveryKey(const std::string& words);
std::string NewRecoveryKey(KeyStream& rng);

void SealSlot(const SecByteBlock& master, const byte* salt, SlotKind kind, const SecByteBlock& volumeKey,
              byte out[kSlotSize], KeyStream& rng);
// The volume key, if the slot opens with this master.
bool OpenSlot(const SecByteBlock& master, const byte* salt, const byte slot[kSlotSize], SecByteBlock& volumeKey);
// Hidden slots (SlotKind::Hidden): both volume keys. OpenSlot never opens them.
void SealHiddenSlot(const SecByteBlock& master, const byte* salt, const SecByteBlock& outerKey, const SecByteBlock& hiddenKey,
                    byte out[kSlotSize], KeyStream& rng);
bool OpenHiddenSlot(const SecByteBlock& master, const byte* salt, const byte slot[kSlotSize], SecByteBlock& outerKey,
                    SecByteBlock& hiddenKey);

// Public-key slot: a recipient slot (kRecipientSlotSize) sealing the volume key for one public key,
// then nonce[16] || id[32] || tags[32]: the public key's id encrypted, and authenticated with the slot
// (HMAC-SHA512/128 || BLAKE2b-128: the trailer has 80 bytes),
// under keys from the volume key (random-looking to anyone without it).
// `secret` (64 bytes): what the slot wraps instead of the volume key (a hidden volume's public keys).
void SealPublicKeySlot(const PublicKey& pk, const SecByteBlock& volumeKey, const byte* salt, size_t slotIndex,
                       byte out[kSlotSize], KeyStream& rng, const SecByteBlock* secret = nullptr);
// A hidden volume's public key: the master of its hidden slots, from the secret its public-key slots wrap.
SecByteBlock PublicKeyHiddenMaster(const SecByteBlock& secret, const byte* salt);
bool OpenPublicKeySlot(const PrivateKey& key, const byte slot[kSlotSize], SecByteBlock& volumeKey);
// With the volume key: whether the slot is a public-key slot, and for which key (32 bytes of its id).
bool PublicKeySlotOwner(const SecByteBlock& volumeKey, const byte* salt, size_t slotIndex, const byte slot[kSlotSize],
                        std::string& id32);
std::string PublicKeyOwnerId(const PublicKey& pk);   // the 32 bytes PublicKeySlotOwner returns for it

// Reads the header areas and finds the volume key. Fills `area` with the header area that opened
// (primary first) and `slotIndex` with the slot. Throws a plain Error if nothing opens.
struct Unlocked {
    SecByteBlock volumeKey;
    std::vector<byte> area;          // the 64 KiB header area that opened
    bool fromBackup = false;
    size_t slotIndex = 0;
    bool hidden = false;             // a hidden slot opened: volumeKey is the decoy's, hiddenKey the hidden volume's
    SecByteBlock hiddenKey;
    // Other volume keys the same credentials open (a re-key cut short between writing the new slots and
    // erasing the old ones): Open keeps the key of the newest root record.
    std::vector<SecByteBlock> otherKeys;
    // The same for a hidden volume: other hidden keys (same decoy key) these credentials open.
    std::vector<SecByteBlock> otherHiddenKeys;
};
Unlocked UnlockHeader(Store& store, const Credentials& cred, Progress* progress);

// Deniable mode: milliseconds between cycles (5,000). Tests set 0: no timer; Commit runs a cycle.
void SetCycleMillisecondsForTests(int ms);
// Inodes and folder listings kept in memory (50,000 and 2,000); tests set small ones.
void SetCacheLimitsForTests(size_t inodes, size_t dirs);
// Tests only: hostile contents under valid tags, as anyone holding the volume key could write them.
// The raw 256 bytes of an inode, changed and committed; a file's (or folder's) contents replaced by
// `bytes` with the size set to `size` (which may disagree), committed; the raw contents of a file.
void RawInodeForTests(Volume& v, Ino ino, const std::function<void(uint8_t* inode256)>& change);
void RawFileDataForTests(Volume& v, Ino ino, const std::vector<uint8_t>& bytes, uint64_t size);
std::vector<uint8_t> RawFileDataOfForTests(Volume& v, Ino ino);

uint64_t BackupHeaderOffset(uint64_t poolBlocks);
inline uint64_t BlockOffset(uint64_t addr) { return kHeaderArea + addr * kBlock; }

} // namespace chaff::volume::detail
