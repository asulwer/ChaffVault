// Internal building blocks of the engine. Not part of the public API.
#pragma once

#include "ChaffCore.h"

#include <array>
#include <cstdlib>
#include <atomic>
#include <functional>
#include <memory>
#include <vector>

#include "cryptlib.h"
#include "secblock.h"
#include "modes.h"
#include "aes.h"
#include "hmac.h"
#include "sha.h"
#include "blake2.h"

// ML-KEM-768 from mlkem-native (MlKem.c, configured by MlKemConfig.h). Return 0 on success.
extern "C" {
int chaff_mlkem_keypair_derand(uint8_t pk[1184], uint8_t sk[2400], const uint8_t coins[64]);
int chaff_mlkem_enc_derand(uint8_t ct[1088], uint8_t ss[32], const uint8_t pk[1184], const uint8_t coins[32]);
int chaff_mlkem_dec(uint8_t ss[32], const uint8_t ct[1088], const uint8_t sk[2400]);
int chaff_mlkem_check_pk(const uint8_t pk[1184]);
int chaff_mlkem_check_sk(const uint8_t sk[2400]);
}

namespace chaff::detail {

using CryptoPP::byte;

// ---------------------------------------------------------------------------------------------
// Locked key memory (SecureMemory.cpp). Every key, master and derived secret of the engine lives
// in whole pages that are locked into RAM (VirtualLock: never written to the page file) and wiped
// before they are released. Locking is best effort: if Windows refuses it, the memory is still
// wiped on release.
// ---------------------------------------------------------------------------------------------
void* LockedAllocate(size_t bytes);
void  LockedFree(void* p, size_t bytes);   // wipes, unlocks and releases
// Number of allocations whose pages Windows refused to lock (tests and diagnostics).
size_t LockFailureCount();

template <class T>
class LockedAllocator : public CryptoPP::AllocatorBase<T> {
    using Base = CryptoPP::AllocatorBase<T>;
public:
    using value_type = typename Base::value_type;
    using size_type = typename Base::size_type;
    using difference_type = typename Base::difference_type;
    using pointer = typename Base::pointer;
    using const_pointer = typename Base::const_pointer;
    using reference = typename Base::reference;
    using const_reference = typename Base::const_reference;

    pointer allocate(size_type n, const void* = nullptr)
    {
        this->CheckSize(n);
        return n ? static_cast<pointer>(LockedAllocate(n * sizeof(T))) : nullptr;
    }
    void deallocate(void* p, size_type n)
    {
        if (p) LockedFree(p, n * sizeof(T));
    }
    pointer reallocate(T* oldPtr, size_type oldSize, size_type newSize, bool preserve)
    {
        return CryptoPP::StandardReallocate(*this, oldPtr, oldSize, newSize, preserve);
    }
    template <class U> struct rebind { typedef LockedAllocator<U> other; };
    LockedAllocator() {}
    template <class U> LockedAllocator(const LockedAllocator<U>&) {}
};

// Secret byte buffers of the engine: Crypto++ SecBlock in locked, wiped pages.
using SecByteBlock = CryptoPP::SecBlock<byte, LockedAllocator<byte>>;

// ---------------------------------------------------------------------------------------------
// Deterministic CSPRNG: AES-256 in CTR mode over a zero stream. Random access via Seek().
// With a second key, an XChaCha20 keystream is XORed in: the output stays unpredictable while either
// cipher holds. NewNoiseStream (every random key, salt and passphrase) works that way; the streams that
// locked files depend on (whitening, scrambling, slots) are AES alone and must not change.
// ---------------------------------------------------------------------------------------------
class KeyStream {
public:
    KeyStream(const byte* key32, const byte* iv16);
    KeyStream(const byte* key32, const byte* iv16, const byte* chachaKey32, const byte* chachaNonce24);

    void     Generate(byte* out, size_t len);
    byte     NextByte();
    uint32_t Next32();
    uint64_t Next64();
    double   NextUnit();               // uniform in (0, 1)
    void     Seek(uint64_t byteOffset); // absolute keystream position (AES alone only)

private:
    void Refill();
    void Fill(byte* out, size_t len);

    CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption m_ctr;
    std::unique_ptr<CryptoPP::SymmetricCipher> m_second;   // XChaCha20, or none
    std::vector<byte> m_buf;
    size_t m_pos;
};

std::unique_ptr<KeyStream> NewNoiseStream();

// EFF Large Wordlist (Wordlist.cpp).
constexpr size_t kWordlistSize = 7776;
extern const char* const kWordlist[kWordlistSize];

// ---------------------------------------------------------------------------------------------
// Format versions. Containers carry no version field: Lock uses the first entry of Formats()
// with the requested KDF, Unlock tries every entry in order.
// ---------------------------------------------------------------------------------------------
// A released format must never change (otherwise its files no longer open): add a new entry
// instead.
//
// Layout 1 (formats 1-3): one MAC (HMAC-SHA512, 32-byte tags), inner header = magic, length, random.
// Layout 2 (formats 4+):  two MACs over the same bytes (HMAC-SHA512 and keyed BLAKE2b-512, 32 bytes
//                         each: a forgery must break both hash families), inner header = magic,
//                         stored length, flags (bit 0: DEFLATE-compressed), original length, random.
// Both keep the same total overhead (kHeaderSize), so the size arithmetic is shared.
struct FormatSpec {
    uint8_t  id;
    Kdf      kdf;
    uint64_t cost;           // scrypt: N (128*N*r bytes)     Argon2id: memory in KiB
    uint64_t rounds;         // scrypt: r                     Argon2id: passes (t)
    uint64_t lanes;          // scrypt: p                     Argon2id: lanes/threads (p)
    uint64_t segmentBlocks;  // blocks per processing segment (>= 16)
    const char* label;       // domain-separation prefix for every derived key, tag and magic
    const char* introducedIn;
    uint8_t  layout = 1;
    // The memory-hard derivation may be shared with an older format (its label and id are used in
    // the KDF salt instead of this format's): both formats then cost a single derivation to try.
    // Every key, tag and magic is still expanded with this format's own label and id.
    const char* kdfLabel = nullptr;
    uint8_t  kdfId = 0;

    const char* KdfLabel() const { return kdfLabel ? kdfLabel : label; }
    uint8_t     KdfId() const { return kdfLabel ? kdfId : id; }
    uint64_t    TagSize() const { return layout >= 2 ? 64 : 32; }   // tag0 and final tag, each
    bool        SameKdf(const FormatSpec& o) const
    {
        return kdf == o.kdf && cost == o.cost && rounds == o.rounds && lanes == o.lanes &&
               KdfId() == o.KdfId() && std::string(KdfLabel()) == o.KdfLabel();
    }
};

std::vector<FormatSpec>& Formats();

// Derivations above this memory cost run one after the other instead of in parallel, so that
// locking with a decoy never needs several GiB at once.
constexpr uint64_t kParallelKdfMaxKiB = 256 * 1024;
inline bool RunKdfsInParallel(const FormatSpec& f) { return f.kdf == Kdf::Scrypt || f.cost <= kParallelKdfMaxKiB; }

// Thrown when a key derivation cannot get its memory (Argon2id 1 GiB on a busy computer).
class KdfMemoryError : public Error {
public:
    using Error::Error;
};

// Tests only: use a tiny scrypt cost so thousands of derivations stay fast.
extern std::atomic<bool> g_fastKdfForTests;

// ---------------------------------------------------------------------------------------------
// Key material
// ---------------------------------------------------------------------------------------------
SecByteBlock DeriveSetMaster(const FormatSpec& f, const byte* salt,
                             const std::string& a, const std::string& b, const std::string& c,
                             const std::string& d, const std::vector<uint8_t>& keyfile);
SecByteBlock DeriveWhiteMaster(const FormatSpec& f, const byte* salt, const std::string& d);
// The keyfile part of the key: the keyfile digest, the hardware key digest, or both combined.
// Throws if a hardware key is given but was not read (all zeros). `fileSecret` (a file locked with a
// backup key) takes the place of the hardware key digest.
std::vector<uint8_t> KeyMaterial(const MainPasswords& m, const SecByteBlock* fileSecret = nullptr);
// Backup key (see kKeySlotSize). Lock: a random file secret, and in `slots` the kKeySlots slots that
// carry it for m.hardwareKey and m.backupHardwareKey. Throws if either was not read or they are one key.
SecByteBlock MakeKeySlots(const MainPasswords& m, KeyStream& rng, std::vector<byte>& slots);
// Unlock: the file secret, if one of the slots at the end of `locked` opens with the key `digest`.
bool OpenKeySlots(ByteSource& locked, const std::vector<uint8_t>& digest, SecByteBlock& fileSecret);

constexpr size_t kDescriptorSize = 16;

struct StreamKeys {
    SecByteBlock layerSeed;                 // per-layer cipher keys are derived from it
    SecByteBlock descriptorMask;            // masks the stored cipher selection
    SecByteBlock macKey;                    // HMAC-SHA512
    SecByteBlock blakeKey;                  // keyed BLAKE2b-512 (layout 2 only)
    SecByteBlock scrambleKey, scrambleIv;
};

struct WhiteKeys {
    SecByteBlock key, iv;
};

StreamKeys ExpandStreamKeys(const SecByteBlock& master, const byte* salt, const FormatSpec& f);
WhiteKeys  ExpandWhiteKeys(const SecByteBlock& master, const byte* salt, const FormatSpec& f);

// Descriptor = [count][id1][id2][id3][0 x 12], stored XOR mask.
void EncodeDescriptor(const CipherSuite& s, const StreamKeys& keys, byte out[kDescriptorSize]);
bool DecodeDescriptor(const byte in[kDescriptorSize], const StreamKeys& keys, CipherSuite& s);

// ---------------------------------------------------------------------------------------------
// Layer 1: cascade of 1..3 independent keystreams, XORed in place (encrypt == decrypt).
// Stateful: consecutive Process() calls continue the keystreams.
// ---------------------------------------------------------------------------------------------
class Cascade {
public:
    Cascade(const CipherSuite& suite, const StreamKeys& keys, const byte* salt, const FormatSpec& f);
    ~Cascade();
    void Process(byte* data, size_t len);
private:
    std::vector<std::unique_ptr<CryptoPP::SymmetricCipher>> m_layers;
};

// MACs: tag0 authenticates segment 0 (fast aspect / password check), the final tag the whole
// stream (descriptor + every ciphertext byte, bound to the total length). Tags are f.TagSize()
// bytes: HMAC-SHA512 truncated to 32 bytes, then (layout 2) keyed BLAKE2b-512 truncated to 32.
class StreamMac {
public:
    StreamMac(const StreamKeys& keys, const FormatSpec& f, const char* what, uint64_t totalLen);
    void Update(const byte* p, size_t n);
    void Final(byte* out);   // f.TagSize() bytes
private:
    CryptoPP::HMAC<CryptoPP::SHA512> m_hmac;
    std::unique_ptr<CryptoPP::BLAKE2b> m_blake;
};

void Tag0(const StreamKeys& keys, const FormatSpec& f, uint64_t totalLen, const byte* p, size_t n, byte* out);
std::unique_ptr<StreamMac> NewFinalMac(const StreamKeys& keys, const FormatSpec& f, uint64_t totalLen);

// 8-byte magic of the inner header: label[0..4] + fixed suffix 03 01 A5 3C.
void FormatMagic(const FormatSpec& f, byte out[8]);

// ---------------------------------------------------------------------------------------------
// Layer 2: keyed Fisher-Yates shuffle of one segment (and its exact inverse).
// ---------------------------------------------------------------------------------------------
void Scramble(byte* data, size_t len, const StreamKeys& keys, uint64_t segment, bool inverse,
              Progress* progress, const char* stage, double from, double to);

// ---------------------------------------------------------------------------------------------
// Layer 3 helpers.
// ---------------------------------------------------------------------------------------------
void NextBlockPermutation(KeyStream& white, uint16_t perm[kBlockSize]);
void ChiSquareAdjust(const uint64_t hist[256], byte* adj, size_t adjLen, KeyStream& noise);
double ChiSquare(const uint64_t hist[256], uint64_t total);

// GF(2^8) with the AES polynomial (Sharing.cpp): Shamir shares and the dispersal of hidden shares.
byte GfMul(byte a, byte b);
byte GfDiv(byte a, byte b);                  // b != 0
std::array<byte, 256> GfMulTable(byte m);    // t[v] = v * m

// Master of the hidden-share layer (Hidden.cpp): Argon2id of password D alone, with a fixed salt
// (the cover files carry nothing in clear), using the derivation of format 4.
SecByteBlock DeriveHiddenMaster(const std::string& d);

void CheckCancel(Progress* p);
void Report(Progress* p, const char* stage, double fraction);

// ---------------------------------------------------------------------------------------------
// Public-key containers (Recipients.cpp)
// ---------------------------------------------------------------------------------------------
// Format 7: the container of a file locked for public keys. Not in Formats(): password Lock never
// writes it and password Unlock never tries it. Its masters come from the file key carried by the
// recipient slots, expanded with HKDF (no password, so no memory-hard derivation).
const FormatSpec& RecipientFormat();

// One secret of 64 bytes sealed for one public key in a recipient slot (kRecipientSlotSize bytes), as a
// file's slots but under the caller's own `label`, so slots of different uses never mix (volumes).
std::string PublicKeyId(const PublicKey& pk);   // 64 bytes
void SealForPublicKey(const PublicKey& pk, const byte secret[64], const char* label, byte* slot, detail::KeyStream& rng);
// True, with the secret, if `slot` was sealed for `key` under `label`.
bool OpenWithPrivateKey(const PrivateKey& key, const byte* slot, const char* label, SecByteBlock& secret);

// Keys supplied directly instead of derived from passwords. derive(salt, setMaster, whiteMaster)
// is called once the container salt is known.
struct PresetKeys {
    const FormatSpec* spec = nullptr;
    std::function<void(const byte* salt, SecByteBlock& setMaster, SecByteBlock& whiteMaster)> derive;
};
void LockWithKeys(ByteSource& data, ByteSink& out, const PresetKeys& keys, const LockOptions& opt, Progress* progress);
UnlockInfo UnlockWithKeys(ByteSource& locked, ByteSink& out, const PresetKeys& keys, int noiseHint, Progress* progress);

} // namespace chaff::detail

namespace chaff {

using CryptoPP::byte;

// Inside of a cover (Hidden.cpp), here for the tests.
struct Cover::Impl {
    CoverKind kind = CoverKind::Png;
    std::vector<byte> file;    // BMP, WAV: the file, changed in place. PNG: the original file.
    std::vector<byte> pixels;  // PNG: the decoded image, rows without their filter byte
    // Sample i -> byte offset: row = i / perRow, then column and channel within the row.
    uint64_t base = 0, rowStride = 0, perRow = 0, samples = 0;
    int perPixel = 1, pixelBytes = 1, sampleBytes = 1;
    int neighbour = 1;         // distance to the previous sample of the same channel
    enum class Enc { U8, U16BE, S16LE, S24LE } enc = Enc::U8;
    // PNG: what is kept around the image data.
    std::vector<byte> pngBefore, pngAfter;
    uint32_t width = 0, height = 0;
    int bitDepth = 8, colorType = 2, channels = 3;
    double texture = 0;

    byte* Buf() { return kind == CoverKind::Png ? pixels.data() : file.data(); }
    const byte* Buf() const { return kind == CoverKind::Png ? pixels.data() : file.data(); }

    uint64_t Offset(uint64_t i) const
    {
        const uint64_t row = i / perRow, rem = i % perRow;
        return base + row * rowStride + (rem / (uint64_t)perPixel) * (uint64_t)pixelBytes +
               (rem % (uint64_t)perPixel) * (uint64_t)sampleBytes;
    }
    int32_t Get(uint64_t i) const
    {
        const byte* p = Buf() + Offset(i);
        switch (enc) {
        case Enc::U8: return p[0];
        case Enc::U16BE: return (int32_t)(p[0] << 8 | p[1]);
        case Enc::S16LE: return (int32_t)(int16_t)(uint16_t)(p[0] | p[1] << 8);
        case Enc::S24LE: { int32_t v = p[0] | p[1] << 8 | p[2] << 16; return (v & 0x800000) ? v - 0x1000000 : v; }
        }
        return 0;
    }
    void Range(int32_t& lo, int32_t& hi) const
    {
        switch (enc) {
        case Enc::U8: lo = 0; hi = 255; break;
        case Enc::U16BE: lo = 0; hi = 65535; break;
        case Enc::S16LE: lo = -32768; hi = 32767; break;
        case Enc::S24LE: lo = -8388608; hi = 8388607; break;
        }
    }
    void Set(uint64_t i, int32_t v)
    {
        byte* p = Buf() + Offset(i);
        switch (enc) {
        case Enc::U8: p[0] = (byte)v; break;
        case Enc::U16BE: p[0] = (byte)(v >> 8); p[1] = (byte)v; break;
        case Enc::S16LE: p[0] = (byte)v; p[1] = (byte)(v >> 8); break;
        case Enc::S24LE: p[0] = (byte)v; p[1] = (byte)(v >> 8); p[2] = (byte)(v >> 16); break;
        }
    }
    int Bit(uint64_t i) const { return Get(i) & 1; }

    void MeasureTexture()
    {
        // On at most ~2 million samples spread over the cover.
        const uint64_t step = std::max<uint64_t>(1, samples / 2000000);
        int32_t lo, hi;
        Range(lo, hi);
        uint64_t seen = 0, textured = 0;
        for (uint64_t i = (uint64_t)neighbour; i < samples; i += step) {
            if (i % perRow < (uint64_t)neighbour) continue;   // first pixel of a row
            const int32_t a = Get(i), b = Get(i - (uint64_t)neighbour);
            ++seen;
            if (std::abs(a - b) >= 2 && a != lo && a != hi) ++textured;
        }
        texture = seen ? (double)textured / (double)seen : 0.0;
    }

    void LoadPng();
    void LoadBmp();
    void LoadWav();
    std::vector<byte> SavePng() const;
};

} // namespace chaff
