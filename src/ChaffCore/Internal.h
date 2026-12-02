// Internal building blocks of the engine. Not part of the public API.
#pragma once

#include "ChaffCore.h"

#include <atomic>
#include <memory>

#include "cryptlib.h"
#include "secblock.h"
#include "modes.h"
#include "aes.h"
#include "hmac.h"
#include "sha.h"
#include "blake2.h"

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
// ---------------------------------------------------------------------------------------------
class KeyStream {
public:
    KeyStream(const byte* key32, const byte* iv16);

    void     Generate(byte* out, size_t len);
    byte     NextByte();
    uint32_t Next32();
    uint64_t Next64();
    double   NextUnit();               // uniform in (0, 1)
    void     Seek(uint64_t byteOffset); // absolute keystream position

private:
    void Refill();

    CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption m_ctr;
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

void CheckCancel(Progress* p);
void Report(Progress* p, const char* stage, double fraction);

} // namespace chaff::detail
