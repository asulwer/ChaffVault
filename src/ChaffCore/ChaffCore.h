// ChaffCore - the ChaffVault engine: layered encryption hidden in noise, with decoys.
//
//   Key derivation  Argon2id (default) or scrypt, both memory-hard. All main passwords (A, B, C, D and an optional keyfile)
//                   feed ONE derivation, so every guess of the full set costs a full scrypt.
//                   Password D alone also feeds the whitening key, shared with the decoy.
//   Layer 1         Cipher cascade: 1 to 3 user-selected ciphers (CTR keystreams or native stream
//                   ciphers) with independent keys, then HMAC-SHA512 (encrypt-then-MAC). The
//                   selection is stored masked and authenticated: unlocking detects it.
//   Layer 2         Scrambling: keyed Fisher-Yates shuffle of each segment of the stream.
//   Layer 3         Whitening: fixed-size blocks (Noise + Data = 960 bytes) whose slots hold the
//                   stream, noise or the decoy stream, plus one chi-squared correction slot;
//                   every block is permuted by a CSPRNG keyed from password D.
//
// Containers carry no header and no version field: [salt 48][blocks x 960][random tail 0..959].
// Blocks are processed in segments (65536 blocks, ~60 Mb), so files of any size are streamed
// with constant memory, without a size ceiling. Unlock tries every known format version and aspect until a MAC matches.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace chaff {

// ---------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------
constexpr uint64_t kBlockSize         = 960;                  // Noise + Data bytes per block
constexpr uint64_t kHeaderSize        = 256;                  // per-stream overhead (tags, descriptor, header)
constexpr uint64_t kSaltSize          = 48;                   // random salt prefix
constexpr uint64_t kMaxTail           = kBlockSize - 1;       // random tail hiding the size pattern
// No size ceiling: files are streamed segment by segment, so the only bounds are disk space
// and 64-bit arithmetic.
constexpr size_t   kMinPasswordLen    = 8;
constexpr size_t   kMaxPasswordLen    = 256;
constexpr double   kMinHammingPct     = 25.0;
constexpr double   kMinMainSetBits    = 75.0;                 // required estimated strength of the main set (6 generated words: 77.5)
constexpr int      kDefaultPassphraseWords = 7;            // Words button: 7 x 12.9 = 90 bits
constexpr double   kKeyfileBits       = 128.0;                // most strength credited to a keyfile (16 bytes or more)
constexpr size_t   kKeyfileSize       = 64;                   // bytes written by GenerateKeyfile (512 random bits)
constexpr uint64_t kMinKeyfileSize    = 16;                   // smallest keyfile accepted to lock (128 bits); any size unlocks
constexpr int      kNoiseLevelCount   = 9;
constexpr int      kDefaultNoiseLevel = 0;                    // 300% (locked file ~4x the original)

// Password-hashing function used to derive the keys. Argon2idStrong uses 4x the memory of
// Argon2id (1 GiB): each guess costs more, and so does every unlock.
enum class Kdf { Argon2id, Scrypt, Argon2idStrong };
const char* KdfName(Kdf k);

struct NoiseLevel {
    int percent;   // noise / data * 100
    int noise;     // noise bytes per block
    int data;      // data bytes per block
    int slots;     // kBlockSize / data
    int aspects;   // slots - 1 (one slot is reserved for the chi-squared self-adjustment)
};

const NoiseLevel& GetNoiseLevel(int index);

// ---------------------------------------------------------------------------------------------
// Cipher selection (layer 1)
// ---------------------------------------------------------------------------------------------
constexpr int kMaxCipherLayers = 3;

struct CipherInfo {
    int id;                 // stable id stored (masked) in containers; 0 = none
    const char* name;
    const char* family;     // "SPN", "Feistel", "ARX", ...
};

// Ciphers offered for the cascade, in display order.
const std::vector<CipherInfo>& AvailableCiphers();
const CipherInfo* FindCipher(int id);

struct CipherSuite {
    std::array<int, kMaxCipherLayers> layers{ 1, 2, 7 };   // AES-256, Serpent-256, XChaCha20
    int Count() const;
    bool operator==(const CipherSuite& o) const { return layers == o.layers; }
};

// At least one cipher, layer 1 set, no gaps, no duplicates, known ids.
bool        IsValidSuite(const CipherSuite& s, std::string* why = nullptr);
std::string SuiteName(const CipherSuite& s);   // "AES-256 + Serpent-256 + XChaCha20"

// ---------------------------------------------------------------------------------------------
// Size arithmetic
// ---------------------------------------------------------------------------------------------
// A container is kSaltSize + blocks * kBlockSize + tail bytes, tail random in [0, kMaxTail].
uint64_t BlocksForPlain(uint64_t plainSize, int noiseIndex);
uint64_t LockedBinarySize(uint64_t plainSize, int noiseIndex);      // without the tail
uint64_t LockedBinarySizeMax(uint64_t plainSize, int noiseIndex);   // with the largest tail
// Only 64-bit arithmetic bounds the size (no ceiling otherwise).
uint64_t MaxPlainSize(int noiseIndex);
bool     PlainSizeFits(uint64_t plainSize, int noiseIndex);

struct Range { uint64_t inf = 0, sup = 0; };
// Decoy sizes that fill the container like the secret does (most plausible). Any decoy up to
// `sup` is accepted; smaller ones are padded.
Range    DecoySizeRange(uint64_t plainSize, int noiseIndex);
// Maximum plain size recoverable from a container (0 if the size cannot be a container).
uint64_t EstimatedUnlockedSize(uint64_t lockedBinarySize, int noiseIndex);
bool     IsValidLockedSize(uint64_t lockedBinarySize);

// ---------------------------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------------------------
struct MainPasswords {
    std::string a, b, c, d;
    bool enableB = false, enableC = false, enableD = false;
    std::vector<uint8_t> keyfile;   // KeyfileDigest() of the keyfile, empty if none
    // Size of the keyfile in bytes. CheckMainPasswords refuses 1 to kMinKeyfileSize - 1 bytes and credits
    // 8 bits per byte, at most kKeyfileBits. 0 means not known and gives the full credit.
    // It is not part of the key: only CheckMainPasswords reads it.
    uint64_t keyfileSize = 0;
    // HardwareKeyDigest() of the security key's answer, empty if none. Counts like a keyfile of
    // kKeyfileBits; with a keyfile too, both are needed.
    std::vector<uint8_t> hardwareKey;
    // Lock only: HardwareKeyDigest() of a second (backup) security key, empty if none. Either key then
    // opens the file: see kKeySlotSize. Needs hardwareKey, and must be another key. Unlock ignores it:
    // give the key at hand in hardwareKey.
    std::vector<uint8_t> backupHardwareKey;

    // Disabled passwords are replaced by password A.
    const std::string& EffA() const { return a; }
    const std::string& EffB() const { return enableB ? b : a; }
    const std::string& EffC() const { return enableC ? c : a; }
    const std::string& EffD() const { return enableD ? d : a; }
};

struct DecoyPasswords {
    bool enabled = false;
    std::string a, b, c;
    bool enableB = false, enableC = false;

    const std::string& EffA() const { return a; }
    const std::string& EffB() const { return enableB ? b : a; }
    const std::string& EffC() const { return enableC ? c : a; }
};

struct Strength {
    double bits = 0.0;     // estimated entropy
    const char* label = "";
    int level = 0;         // 0 very weak .. 4 very strong
};

struct CheckResult {
    bool ok = false;
    std::string message;   // "Main: ok", "Main: Main_A too similar to Main_B", ...
    std::string detail;    // "H(A,B | A,C | B,C) = (32%, 38%, 43%)", "A = B = C = D", ...
    double setBits = 0.0;  // estimated strength of the whole set
};

double   HammingPercent(const std::string& x, const std::string& y);
Strength EstimateStrength(const std::string& password);
Strength StrengthFromBits(double bits);

// Rules to LOCK: lengths, distinct passwords, enough estimated strength.
CheckResult CheckMainPasswords(const MainPasswords& m);
CheckResult CheckDecoyPasswords(const DecoyPasswords& d, const MainPasswords& m);
// Rules to UNLOCK: only that the passwords are present (strength rules may change over time).
CheckResult CheckUnlockPasswords(const MainPasswords& m);

std::string GeneratePassword(size_t length = 20);
// Memorable passphrase of random words from the EFF list (12.9 bits per word; 6 words = 77 bits).
std::string GeneratePassphrase(int words = kDefaultPassphraseWords);
// Estimated bits of a passphrase made by GeneratePassphrase with `words` words.
double PassphraseBits(int words);
std::vector<uint8_t> KeyfileDigest(const std::vector<uint8_t>& content);
class ByteSource;
class Progress;
// Same digest, reading the keyfile in pieces: any size. Reports progress and can be cancelled.
std::vector<uint8_t> KeyfileDigest(ByteSource& content, Progress* progress = nullptr);
// Strength credited to a keyfile of `size` bytes: min(8 * size, kKeyfileBits); kKeyfileBits if size is 0 (not known).
double KeyfileBits(uint64_t size);
// Contents for a new keyfile: kKeyfileSize random bytes (as many bits as the keyfile digest holds).
std::vector<uint8_t> GenerateKeyfile();

// Hardware key: a FIDO2 security key's hmac-secret answer acts as a keyfile that cannot be copied.
// The key answers HMAC-SHA-256(its secret, salt); the salt is fixed, so the answer is the same each time.
constexpr size_t kHardwareSecretSize = 32;
// The WebAuthn PRF input ChaffVault sends (Windows turns it into the salt itself).
std::vector<uint8_t> HardwareKeyPrfInput();
// The hmac-secret salt for a PRF input, as WebAuthn defines it: SHA-256("WebAuthn PRF" || 0x00 || input).
// Sent as is through libfido2 (Linux), so both systems get the same answer.
std::vector<uint8_t> HardwareKeySalt(const std::vector<uint8_t>& prfInput);
// What goes into MainPasswords::hardwareKey for the key's answer.
std::vector<uint8_t> HardwareKeyDigest(const uint8_t secret[kHardwareSecretSize]);
// Backup key: a file locked with two security keys (MainPasswords::backupHardwareKey) uses a random
// 64-byte secret in place of the key's digest, and carries it twice at the end of its random tail, in
// two key slots of kKeySlotSize bytes (random order), one for each key: nonce[32] || secret XOR
// AES-256-CTR[64] || BLAKE2b-256 tag[32], keyed by HKDF-SHA512 of the key's digest. They look like the
// random tail they replace. Unlock tries both slots with the key it is given, then the key alone.
constexpr size_t kKeySlotSize = 128;
constexpr int    kKeySlots    = 2;
// The error Lock gives when the backup key is the main key.
extern const char* const kSameBackupKeyMessage;

// ---------------------------------------------------------------------------------------------
// Self test (SelfTest.cpp)
// ---------------------------------------------------------------------------------------------
// Known-answer tests of every algorithm the engine uses (the eight ciphers, SHA-512, HMAC, HKDF,
// BLAKE2b, Argon2id, scrypt, DEFLATE, ML-KEM-768, X25519, Elligator 2) and checks that the fast code paths this processor selects
// (AES-NI, SSE2, AVX2...) give the same output as the plain ones, which the known answers cover.
// The expected values come from the algorithms' published test vectors. Takes well under a second;
// the app runs it at startup and refuses to lock or unlock if anything fails.
struct SelfTestResult {
    std::string failed;   // name of the first check that failed; empty if all passed
    int checks = 0;
    double milliseconds = 0;
    bool Passed() const { return failed.empty(); }
};
SelfTestResult RunSelfTest();

// ---------------------------------------------------------------------------------------------
// Progress / errors
// ---------------------------------------------------------------------------------------------
class Progress {
public:
    virtual ~Progress() = default;
    virtual void Report(const std::string& stage, double fraction) = 0;
    virtual bool Cancelled() const = 0;
};

class Error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Cancelled : public Error {
public:
    Cancelled() : Error("Operation cancelled.") {}
};

// ---------------------------------------------------------------------------------------------
// Streaming I/O
// ---------------------------------------------------------------------------------------------
// Sequential source: Read() must deliver exactly `len` bytes or throw.
class ByteSource {
public:
    virtual ~ByteSource() = default;
    virtual uint64_t Size() const = 0;
    virtual void Read(uint8_t* out, size_t len) = 0;
    // Back to the first byte. Sources that cannot rewind return false; data is then never
    // compressed (measuring the compressed size takes a first pass over the data).
    virtual bool Rewind() { return false; }
    // Reads `len` bytes at `pos` without moving the position of Read(). Sources that cannot return
    // false; a file locked with a backup key then opens only with the first key (see kKeySlotSize).
    virtual bool ReadAt(uint64_t pos, uint8_t* out, size_t len) { (void)pos; (void)out; (void)len; return false; }
};

class ByteSink {
public:
    virtual ~ByteSink() = default;
    virtual void Write(const uint8_t* data, size_t len) = 0;
};

class VectorSource : public ByteSource {
public:
    explicit VectorSource(const std::vector<uint8_t>& v) : m_v(v) {}
    uint64_t Size() const override { return m_v.size(); }
    bool Rewind() override { m_pos = 0; return true; }
    bool ReadAt(uint64_t pos, uint8_t* out, size_t len) override
    {
        if (pos > m_v.size() || len > m_v.size() - pos) return false;
        if (len) std::memcpy(out, m_v.data() + pos, len);
        return true;
    }
    void Read(uint8_t* out, size_t len) override
    {
        if (len > m_v.size() - m_pos) throw Error("Unexpected end of data.");
        if (len) std::memcpy(out, m_v.data() + m_pos, len);
        m_pos += len;
    }
private:
    const std::vector<uint8_t>& m_v;
    size_t m_pos = 0;
};

class VectorSink : public ByteSink {
public:
    void Write(const uint8_t* data, size_t len) override { bytes.insert(bytes.end(), data, data + len); }
    std::vector<uint8_t> bytes;
};

// ---------------------------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------------------------
struct LockOptions {
    int noiseIndex = kDefaultNoiseLevel;
    Kdf kdf = Kdf::Argon2id;      // the newest format using this KDF is used
    CipherSuite mainSuite;
    CipherSuite decoySuite;
    // DEFLATE the data (and the decoy) before locking, when that makes the container smaller.
    // Already compressed data (photos, videos, archives) is detected and stored as it is.
    bool compress = true;
    // Lean container, for hidden shares (the cover files take the place of the noise): no noise,
    // no tail; every block holds the stream, or half the stream and half the decoy's.
    // [salt 48][blocks x 960]. The noise level is ignored. Opened with UnlockLean.
    bool lean = false;
};

struct UnlockInfo {
    uint64_t plainSize = 0;    // size of the unlocked data
    uint64_t storedSize = 0;   // size inside the container (smaller when compressed)
    bool compressed = false;
    CipherSuite suite;
    int formatId = 0;
    int noiseIndex = 0;   // detected noise level
};

// Streams `data` (and `decoyData` when decoy.enabled) into a container written to `out`.
// The decoy is locked with its own A/B/C, the main D and no keyfile.
void Lock(ByteSource& data, ByteSource* decoyData, ByteSink& out,
          const MainPasswords& main, const DecoyPasswords& decoy,
          const LockOptions& options, Progress* progress = nullptr);

// Streams the plain data of a container to `out`. The noise level and the cipher selection are
// detected; `noiseHint` (-1 = none) is only tried first. If the final MAC fails after data was
// written, an Error is thrown: the caller must discard what was written.
UnlockInfo Unlock(ByteSource& locked, ByteSink& out, const MainPasswords& passwords,
                  int noiseHint = -1, Progress* progress = nullptr);

// Unlock for a lean container (LockOptions::lean). info.noiseIndex is -1.
UnlockInfo UnlockLean(ByteSource& locked, ByteSink& out, const MainPasswords& passwords,
                      Progress* progress = nullptr);

// A fake container, compatible (by size) with a plain stream of `plainSize` bytes.
void WhiteNoise(uint64_t plainSize, int noiseIndex, ByteSink& out, Progress* progress = nullptr);

// In-memory conveniences (tests, small data).
std::vector<uint8_t> Lock(const std::vector<uint8_t>& data, const MainPasswords& main,
                          const DecoyPasswords& decoy, const std::vector<uint8_t>* decoyData,
                          const LockOptions& options, Progress* progress = nullptr);
std::vector<uint8_t> Unlock(const std::vector<uint8_t>& locked, const MainPasswords& passwords,
                            int noiseHint = -1, Progress* progress = nullptr, UnlockInfo* info = nullptr);
std::vector<uint8_t> WhiteNoise(uint64_t plainSize, int noiseIndex);

// ---------------------------------------------------------------------------------------------
// Secret sharing (Shamir, byte-wise over GF(2^8)): a locked file can be written as N shares, any K
// of which rebuild it; fewer reveal nothing about it. Each share is the data size + 33 bytes and
// looks like random data: [x: 1 random nonzero byte][y: (data || check) evaluated at x], the check
// being 32 bytes of SHA-512 over the data, which tells on joining whether the shares rebuild it.
// ---------------------------------------------------------------------------------------------
constexpr int kMaxShares = 16;
constexpr uint64_t kShareOverhead = 33;

uint64_t ShareSize(uint64_t dataSize);

// Splits whatever is written to it into `shares.size()` shares (2..kMaxShares), any `threshold`
// (2..shares.size()) of which rebuild it. Call Finish() after the last Write().
class ShareWriter : public ByteSink {
public:
    ShareWriter(int threshold, const std::vector<ByteSink*>& shares);
    ~ShareWriter() override;
    void Write(const uint8_t* data, size_t len) override;
    void Finish();
private:
    struct Impl;
    std::unique_ptr<Impl> m;
};

// Rebuilds the data from shares of one split, as it is read. Throws an Error if the shares cannot
// belong together (sizes, coordinates). Whether they really rebuilt the data is only known at the
// end: Verify() reads what is left and checks.
class JoinSource : public ByteSource {
public:
    explicit JoinSource(const std::vector<ByteSource*>& shares);
    ~JoinSource() override;
    uint64_t Size() const override;
    void Read(uint8_t* out, size_t len) override;
    // Works when every share can (FileSource, VectorSource); not counted by Verify().
    bool ReadAt(uint64_t pos, uint8_t* out, size_t len) override;
    bool Verify();
private:
    struct Impl;
    std::unique_ptr<Impl> m;
};

extern const char* const kSharesDoNotMatch;

// Whole-stream conveniences. JoinShares throws kSharesDoNotMatch if the shares do not rebuild the
// data (the caller must then discard what was written).
void SplitShares(ByteSource& data, int threshold, const std::vector<ByteSink*>& shares, Progress* progress = nullptr);
void JoinShares(const std::vector<ByteSource*>& shares, ByteSink& out, Progress* progress = nullptr);

// ---------------------------------------------------------------------------------------------
// Folders (Folder.cpp): a folder is locked as one stream, a POSIX tar archive (pax format) that starts
// with a global header marking it as ChaffVault's. The container format does not change: the stream
// is ordinary data to the engine, so passphrases, public keys, decoys, shares and hidden shares all
// work with folders. Only names, sizes and contents are kept: no dates, owners or permissions.
// ---------------------------------------------------------------------------------------------
struct FolderEntry {
    std::string path;     // relative, '/'-separated, UTF-8 (IsSafeFolderPath)
    bool isDir = false;
    uint64_t size = 0;    // files only
};

// A path read from a stream is safe to create under a folder: relative, '/'-separated, no empty,
// "." or ".." parts, no control characters or \ : * ? " < > |, no Windows device names (CON, NUL,
// COM1...), no part ending in a dot or a space, at most 4096 bytes. `why` says what is wrong.
bool IsSafeFolderPath(const std::string& path, std::string* why = nullptr);

// Size of the stream for these entries (directories first-listed before their contents).
uint64_t FolderStreamSize(const std::vector<FolderEntry>& entries);

// The stream of a folder. `open(i)` gives the content of file entry i; a size that differs from the
// entry's (the file changed meanwhile) throws an Error naming the file.
class FolderSource : public ByteSource {
public:
    using Opener = std::function<std::unique_ptr<ByteSource>(size_t index)>;
    FolderSource(std::vector<FolderEntry> entries, Opener open);
    ~FolderSource() override;
    uint64_t Size() const override { return m_size; }
    void Read(uint8_t* out, size_t len) override;
    bool Rewind() override;
private:
    void NextPart();
    std::vector<FolderEntry> m_entries;
    Opener m_open;
    uint64_t m_size = 0;
    size_t m_next = 0;                    // next entry to emit
    std::vector<uint8_t> m_head;          // headers (and padding) waiting to be read
    size_t m_headPos = 0;
    std::unique_ptr<ByteSource> m_file;   // content being read
    uint64_t m_fileLeft = 0, m_padLeft = 0;
    bool m_ended = false;
};

// Bytes needed to tell whether unlocked data is a folder stream.
constexpr size_t kFolderProbeSize = 1024;
// Whether the data starts like a ChaffVault folder stream (give min(size, kFolderProbeSize) bytes).
bool IsFolderStream(const uint8_t* first, size_t len);

// Where an extracted folder goes. Paths are checked with IsSafeFolderPath first; directories come
// before their contents. CreateFile must refuse a name that already exists (never overwrite).
class FolderTarget {
public:
    virtual ~FolderTarget() = default;
    virtual void MakeDir(const std::string& path) = 0;
    virtual ByteSink& BeginFile(const std::string& path, uint64_t size) = 0;
    virtual void EndFile() = 0;
};

// Rebuilds a folder from its stream, as the stream is written. Throws an Error on anything a
// ChaffVault folder stream does not contain (unsafe paths, links, a name twice, a damaged header).
class FolderExtractor : public ByteSink {
public:
    explicit FolderExtractor(FolderTarget& target);
    void Write(const uint8_t* data, size_t len) override;
    // After the last byte: throws if the stream ended early.
    void Finish();
    uint64_t Files() const { return m_files; }
    uint64_t Dirs() const { return m_dirs; }
private:
    void Header();
    FolderTarget& m_t;
    uint8_t m_block[512] = {};
    size_t m_have = 0;
    enum class State { Header, PaxData, FileData, Padding, Ended } m_state = State::Header;
    bool m_sawMarker = false;
    uint64_t m_left = 0, m_pad = 0;
    std::string m_pax;                    // extended header being read
    bool m_paxGlobal = false;             // it is a global header (skipped)
    std::string m_paxPath;
    bool m_paxHasSize = false;
    uint64_t m_paxSize = 0;
    ByteSink* m_sink = nullptr;
    int m_zeroBlocks = 0;
    uint64_t m_files = 0, m_dirs = 0;
    std::vector<std::string> m_seen;      // sorted, for duplicate names
};

// ---------------------------------------------------------------------------------------------
// Hidden shares (Hidden.cpp): a lean container is dispersed into N pieces, any K of which rebuild
// it (Rabin's information dispersal over GF(2^8): each piece is 1/K of the container), and each
// piece is hidden in the least significant bits of a cover file: PNG or BMP pictures, WAV sound.
//
// Only password D finds the pieces (the decoy shares it): an Argon2id derivation of D gives the
// keys. In a cover of S samples, piece bits go to positions given by a keyed pseudo-random
// permutation of [0, S), at most one bit per kSamplesPerHiddenBit samples. A sample whose least
// significant bit differs is moved by +1 or -1 at random (LSB matching, much harder to detect than
// replacing the bit). Nothing is in clear: [nonce 16][header 48][piece], all but the nonce
// encrypted, the header holding a keyed check of itself and of the piece.
// ---------------------------------------------------------------------------------------------
constexpr uint64_t kSamplesPerHiddenBit = 4;
constexpr uint64_t kHiddenOverhead = 16 + 48;   // bytes hidden besides the piece
constexpr double   kMinCoverTexture = 0.35;     // flatter covers (drawings, screenshots, silence) are refused

enum class CoverKind { Png, Bmp, Wav };
const char* CoverKindName(CoverKind k);

// A picture or sound whose samples can carry a piece.
class Cover {
public:
    // PNG: greyscale or colour, 8 or 16 bits, with or without alpha (never changed), not
    // interlaced, no palette. BMP: 24 or 32 bits, uncompressed. WAV: PCM, 8, 16 or 24 bits.
    // Throws an Error saying why a file cannot be used.
    static std::unique_ptr<Cover> Load(std::vector<uint8_t> file);
    // Kind and number of samples from the start of a file (64 KiB is enough), without decoding:
    // to list candidate covers quickly. False if the file cannot be a cover.
    static bool Probe(const uint8_t* head, size_t len, uint64_t fileSize, CoverKind& kind, uint64_t& samples);

    ~Cover();
    CoverKind Kind() const;
    uint64_t Samples() const;
    // Share of samples that differ from their neighbour by 2 or more: changes hide in texture and
    // noise, not in flat areas. Covers under kMinCoverTexture are not used.
    double Texture() const;
    std::vector<uint8_t> Save() const;   // the file, with the changed samples

    struct Impl;
    std::unique_ptr<Impl> m;
private:
    Cover();
};

// Most piece bytes a cover of `samples` samples can hold (0 if none).
uint64_t HiddenCapacity(uint64_t samples);
// Size of each piece of a container of `containerSize` bytes split for `threshold`.
uint64_t HiddenPieceSize(uint64_t containerSize, int threshold);

struct HiddenPiece {
    uint64_t lockId = 0;          // random, the same for every piece of one lock
    int index = 0;                // 1..shares
    int threshold = 0, shares = 0;
    uint64_t containerSize = 0;
    std::vector<uint8_t> data;
};

// Keys of the hidden layer, from password D (one Argon2id derivation, a second or two).
class HiddenKey {
public:
    explicit HiddenKey(const std::string& d);
    ~HiddenKey();
    struct Impl;
    std::unique_ptr<Impl> m;
};

// Splits a container into `shares` pieces (2..kMaxShares), any `threshold` of which rebuild it.
std::vector<HiddenPiece> Disperse(const std::vector<uint8_t>& container, int threshold, int shares);
// Rebuilds the container from pieces of one lock (at least `threshold` distinct ones). Throws
// kSharesDoNotMatch if they are too few or do not belong together.
std::vector<uint8_t> Gather(const std::vector<HiddenPiece>& pieces);
// Hides a piece in a cover. Throws an Error if it does not fit or the cover is too flat.
void HidePiece(Cover& cover, const HiddenKey& key, const HiddenPiece& piece, Progress* progress = nullptr);
// Looks for a piece hidden with `key`. False if there is none (or it is damaged).
bool FindPiece(const Cover& cover, const HiddenKey& key, HiddenPiece& out);

// ---------------------------------------------------------------------------------------------
// Public keys: lock a file for people, unlock it with your private key
// ---------------------------------------------------------------------------------------------
// Each key pair is two key pairs used together (hybrid): X25519 and ML-KEM-768 (FIPS 203). Opening
// the file takes breaking both, so it stays protected if one of them falls (ML-KEM against future
// quantum computers, X25519 against a flaw in the newer ML-KEM).
//
// A locked file = recipient slots (one per recipient, kRecipientSlotSize bytes each, in random
// order) || a format 7 container keyed by a random file key. Each slot carries the file key for
// one recipient and, like the rest of the file, looks like random bytes: the X25519 part is an
// Elligator 2 representative and the ML-KEM ciphertext is encrypted under the X25519 secret.
constexpr size_t kPublicKeySize     = 32 + 1184;   // X25519 public key || ML-KEM-768 encapsulation key
constexpr size_t kPrivateSeedSize   = 64;          // both key pairs are derived from this seed
constexpr size_t kRecipientSlotSize = 32 + 1088 + 80 + 32;
constexpr int    kMaxRecipients     = 8;
constexpr size_t kMaxKeyNameLen     = 64;          // bytes of UTF-8

struct PublicKey {
    std::array<uint8_t, kPublicKeySize> bytes{};
    std::string name;               // label chosen by its owner; not checked by anything
    bool operator==(const PublicKey& o) const { return bytes == o.bytes; }
    // Six words from the passphrase list (77 bits): compare them with the owner's over another
    // channel (phone, in person) before trusting a public key received by email.
    std::string Fingerprint() const;
};

// Text form, safe to paste in an email:
//   -----BEGIN CHAFFVAULT PUBLIC KEY-----
//   Name: <name>                          (optional)
//   <base64 of "CVpk" 01 || key || 4-byte checksum, 64 characters per line>
//   -----END CHAFFVAULT PUBLIC KEY-----
std::string EncodePublicKey(const PublicKey& key);
// False (with the reason) if the text holds no valid public key. Extra text around it is ignored.
bool DecodePublicKey(const std::string& text, PublicKey& out, std::string* why = nullptr);

class PrivateKey {
public:
    static PrivateKey Generate(const std::string& name);
    PrivateKey(const uint8_t seed[kPrivateSeedSize], const std::string& name);
    ~PrivateKey();
    PrivateKey(const PrivateKey&);
    PrivateKey& operator=(const PrivateKey&);
    const PublicKey& Public() const;
    const std::string& Name() const;
    struct Impl;
    std::unique_ptr<Impl> m;
};

// The private key file: a ChaffVault container (indistinguishable from random bytes like any
// other) locked with `passwords`, holding "CVkey" 01 00 00 || seed || name length || name.
std::vector<uint8_t> LockPrivateKey(const PrivateKey& key, const MainPasswords& passwords, Kdf kdf = Kdf::Argon2id);
// Throws an Error if the passwords are wrong or the file is not a private key.
PrivateKey UnlockPrivateKey(const std::vector<uint8_t>& file, const MainPasswords& passwords);

// Locks `data` for 1..kMaxRecipients public keys (duplicates are removed). Uses the noise level,
// cipher selection and compression of `opt`; no decoy and no lean form.
void LockForRecipients(ByteSource& data, ByteSink& out, const std::vector<PublicKey>& recipients,
                       const LockOptions& opt, Progress* progress = nullptr);
// Random bytes from the engine's generator (fake containers of files locked for public keys).
std::vector<uint8_t> NoiseBytes(size_t n);
// Bytes the recipient slots add to the locked file.
inline uint64_t RecipientsSize(int count) { return (uint64_t)count * kRecipientSlotSize; }
// Unlocks a file locked for `key`'s public key. Same contract as Unlock.
UnlockInfo UnlockWithKey(ByteSource& locked, ByteSink& out, const PrivateKey& key,
                         int noiseHint = -1, Progress* progress = nullptr);

// Parameters of the KDF used for new containers with `k`.
std::string KdfDescription(Kdf k);
// "format 2 (Argon2id, since ChaffVault 2026.12.01)": readable name of a container format.
std::string FormatName(int formatId);

} // namespace chaff
