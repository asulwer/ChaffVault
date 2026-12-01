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

namespace chaff::detail {

using CryptoPP::byte;
using CryptoPP::SecByteBlock;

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
// Format versions. Containers carry no version field: Lock uses Formats().front(), Unlock tries
// every entry (newest first).
// ---------------------------------------------------------------------------------------------
// A released format must never change (otherwise its files no longer open): add a new entry
// instead. Unlock tries every entry, newest first.
struct FormatSpec {
    uint8_t  id;
    Kdf      kdf;
    uint64_t cost;           // scrypt: N (128*N*r bytes)     Argon2id: memory in KiB
    uint64_t rounds;         // scrypt: r                     Argon2id: passes (t)
    uint64_t lanes;          // scrypt: p                     Argon2id: lanes/threads (p)
    uint64_t segmentBlocks;  // blocks per processing segment (>= 16)
    const char* label;       // domain-separation prefix for every derived key, tag and magic
    const char* introducedIn;
};

std::vector<FormatSpec>& Formats();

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
// stream (descriptor + every ciphertext byte, bound to the total length).
void Tag0(const StreamKeys& keys, const FormatSpec& f, uint64_t totalLen, const byte* p, size_t n, byte out[32]);
std::unique_ptr<CryptoPP::HMAC<CryptoPP::SHA512>> NewFinalMac(const StreamKeys& keys, const FormatSpec& f, uint64_t totalLen);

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
