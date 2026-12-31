#include "Internal.h"

#include <cstdio>
#include <cstring>

#include "osrng.h"
#include "rdrand.h"
#include "cpu.h"
#include "hkdf.h"
#include "scrypt.h"
#include "misc.h"
#include "serpent.h"
#include "twofish.h"
#include "camellia.h"
#include "aria.h"
#include "cast.h"
#include "kalyna.h"
#include "lea.h"
#include "threefish.h"
#include "chacha.h"
#include "salsa.h"

#include "argon2.h"

namespace chaff {

// =============================================================================================
// Cipher catalogue
// =============================================================================================
const std::vector<CipherInfo>& AvailableCiphers()
{
    static const std::vector<CipherInfo> list = {
        { 1, "AES-256",      "SPN, CTR" },
        { 2, "Serpent-256",  "SPN, CTR" },
        { 3, "Twofish-256",  "Feistel, CTR" },
        { 4, "Camellia-256", "Feistel, CTR" },
        { 5, "ARIA-256",     "SPN, CTR" },
        { 6, "CAST-256",     "Feistel, CTR" },
        { 7, "XChaCha20",    "ARX stream" },
        { 8, "XSalsa20",     "ARX stream" },
        { 9, "Threefish-512", "ARX, CTR" },
        { 10, "LEA-256",      "ARX, CTR" },
        { 11, "Kalyna-256/512", "SPN, CTR" },
    };
    return list;
}

const CipherInfo* FindCipher(int id)
{
    for (const CipherInfo& c : AvailableCiphers())
        if (c.id == id) return &c;
    return nullptr;
}

int CipherSuite::Count() const
{
    int n = 0;
    for (int id : layers) if (id) ++n;
    return n;
}

bool IsValidSuite(const CipherSuite& s, std::string* why)
{
    auto fail = [&](const char* m) { if (why) *why = m; return false; };
    if (s.layers[0] == 0) return fail("Layer 1 must use a cipher");
    bool gap = false;
    for (int i = 0; i < kMaxCipherLayers; ++i) {
        const int id = s.layers[i];
        if (id == 0) { gap = true; continue; }
        if (gap) return fail("Fill the layers in order (no empty layer before a used one)");
        if (!FindCipher(id)) return fail("Unknown cipher");
        for (int j = 0; j < i; ++j)
            if (s.layers[j] == id) return fail("Each cipher can be used only once");
    }
    return true;
}

std::string SuiteName(const CipherSuite& s)
{
    std::string out;
    for (int id : s.layers) {
        if (!id) continue;
        const CipherInfo* c = FindCipher(id);
        if (!out.empty()) out += " + ";
        out += c ? c->name : "?";
    }
    return out.empty() ? std::string("(none)") : out;
}

} // namespace chaff

namespace chaff::detail {

using namespace CryptoPP;

// =============================================================================================
// Progress helpers
// =============================================================================================
void CheckCancel(Progress* p)
{
    if (p && p->Cancelled()) throw chaff::Cancelled();
}

void Report(Progress* p, const char* stage, double fraction)
{
    if (!p) return;
    if (p->Cancelled()) throw chaff::Cancelled();
    p->Report(stage, fraction);
}

// =============================================================================================
// KeyStream
// =============================================================================================
namespace { constexpr size_t kStreamBuffer = 64 * 1024; }

KeyStream::KeyStream(const byte* key32, const byte* iv16)
    : m_buf(kStreamBuffer), m_pos(kStreamBuffer)
{
    m_ctr.SetKeyWithIV(key32, 32, iv16, 16);
}

KeyStream::KeyStream(const byte* key32, const byte* iv16, const byte* chachaKey32, const byte* chachaNonce24)
    : KeyStream(key32, iv16)
{
    auto second = std::make_unique<XChaCha20::Encryption>();
    second->SetKeyWithIV(chachaKey32, 32, chachaNonce24, 24);
    m_second = std::move(second);
}

void KeyStream::Fill(byte* out, size_t len)
{
    std::memset(out, 0, len);
    m_ctr.ProcessData(out, out, len);
    if (m_second) m_second->ProcessData(out, out, len);
}

void KeyStream::Refill()
{
    Fill(m_buf.data(), m_buf.size());
    m_pos = 0;
}

void KeyStream::Generate(byte* out, size_t len)
{
    const size_t avail = m_buf.size() - m_pos;
    const size_t take = len < avail ? len : avail;
    std::memcpy(out, m_buf.data() + m_pos, take);
    m_pos += take;
    out += take;
    len -= take;
    if (len) Fill(out, len);
}

byte KeyStream::NextByte()
{
    if (m_pos >= m_buf.size()) Refill();
    return m_buf[m_pos++];
}

uint32_t KeyStream::Next32()
{
    byte b[4];
    Generate(b, 4);
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

uint64_t KeyStream::Next64()
{
    return (uint64_t)Next32() | ((uint64_t)Next32() << 32);
}

double KeyStream::NextUnit()
{
    return ((double)(Next64() >> 11) + 0.5) * (1.0 / 9007199254740992.0);
}

void KeyStream::Seek(uint64_t byteOffset)
{
    if (m_second) throw chaff::Error("Internal error: a random stream has no positions.");
    m_ctr.Seek(byteOffset);
    m_pos = m_buf.size();
}

std::unique_ptr<KeyStream> NewNoiseStream()
{
    SHA512 hash;
    SecByteBlock seed(64);

    AutoSeededRandomPool pool;
    pool.GenerateBlock(seed, seed.size());
    hash.Update(seed, seed.size());

    try {
#if CRYPTOPP_BOOL_X86 || CRYPTOPP_BOOL_X32 || CRYPTOPP_BOOL_X64
        if (HasRDSEED()) { RDSEED r; r.GenerateBlock(seed, seed.size()); hash.Update(seed, seed.size()); }
        else if (HasRDRAND()) { RDRAND r; r.GenerateBlock(seed, seed.size()); hash.Update(seed, seed.size()); }
#endif
    } catch (const CryptoPP::Exception&) {
        // Fall back to the OS generator only.
    }

    SecByteBlock digest(SHA512::DIGESTSIZE);
    hash.Final(digest);

    // Two ciphers with keys of their own. Much of a stream's output is published (salts, noise), next to
    // keys that must stay secret: finding the AES key from it says nothing about the XChaCha20 key.
    static const char kInfo[] = "ChaffVault noise v2";
    SecByteBlock keys(32 + 16 + 32 + 24);
    HKDF<SHA512>().DeriveKey(keys, keys.size(), digest, digest.size(), nullptr, 0,
                             reinterpret_cast<const byte*>(kInfo), sizeof(kInfo) - 1);
    return std::make_unique<KeyStream>(keys.data(), keys.data() + 32, keys.data() + 48, keys.data() + 80);
}

// =============================================================================================
// Format versions
// =============================================================================================
std::atomic<bool> g_fastKdfForTests{ false };

// Domain-separation label of format 1. These exact bytes are mixed into every key, tag and magic
// of format 1 containers: they are frozen and must never change.
static const char kFormat1Label[] = "\x4D\x4F\x42\x46\x33";

std::vector<FormatSpec>& Formats()
{
    // NEVER edit a released entry: files locked with it would stop opening.
    // Lock uses the first entry with the requested KDF; Unlock tries the entries in this order, so
    // the default format comes first and the slowest one last (a wrong password costs them all).
    // Each layout 2 format reuses the derivation of the layout 1 format with the same KDF and is
    // listed just before it: trying both costs one derivation.
    // Segments of 65536 blocks: 60 Mb of container, <= 15 Mb of stream in memory.
    static std::vector<FormatSpec> formats = {
        // Argon2id: 256 MiB, 4 passes, 4 lanes (RFC 9106 style parameters, memory-hard). Default.
        { 4, Kdf::Argon2id, 256 * 1024, 4, 4, 65536, "CHV4", "ChaffVault 2026.12.02.1", 2, "CHV2", 2 },
        { 2, Kdf::Argon2id, 256 * 1024, 4, 4, 65536, "CHV2", "ChaffVault 2026.12.01" },
        // scrypt: N = 2^17, r = 8 (128 MiB). Frozen label bytes of the first release.
        { 5, Kdf::Scrypt, 1ull << 17, 8, 1, 65536, "CHV5", "ChaffVault 2026.12.02.1", 2, kFormat1Label, 1 },
        { 1, Kdf::Scrypt, 1ull << 17, 8, 1, 65536, kFormat1Label, "first release" },
        // Argon2id: 1 GiB, 3 passes, 4 lanes. Optional, for passphrases that must resist more.
        { 6, Kdf::Argon2idStrong, 1024 * 1024, 3, 4, 65536, "CHV6", "ChaffVault 2026.12.02.1", 2, "CHV3", 3 },
        { 3, Kdf::Argon2idStrong, 1024 * 1024, 3, 4, 65536, "CHV3", "ChaffVault 2026.12.02" },
    };
    return formats;
}

const FormatSpec& RecipientFormat()
{
    // NEVER edit: files locked for public keys would stop opening. The KDF fields are unused (the
    // masters come from the file key, see Recipients.cpp).
    static const FormatSpec f = { 7, Kdf::Argon2id, 0, 0, 0, 65536, "CHV7", "ChaffVault 2026.12.11", 2 };
    return f;
}

void FormatMagic(const FormatSpec& f, byte out[8])
{
    static const byte kSuffix[4] = { 0x03, 0x01, 0xA5, 0x3C };
    for (int i = 0; i < 4; ++i) out[i] = (byte)f.label[i];
    std::memcpy(out + 4, kSuffix, 4);
}

// =============================================================================================
// Key derivation
// =============================================================================================
namespace {

void AppendField(SecByteBlock& buf, size_t& pos, const byte* p, size_t n)
{
    const uint32_t len = (uint32_t)n;
    for (int i = 0; i < 4; ++i) buf[pos++] = (byte)(len >> (8 * i));
    if (n) std::memcpy(buf.data() + pos, p, n);
    pos += n;
}

// Memory-hard derivation of a 64-byte master. The salt is the container salt + the format's
// label + purpose + id, so every format and purpose gets independent output.
SecByteBlock Derive64(const FormatSpec& f, const byte* secret, size_t secretLen,
                      const byte* salt, const char* purpose)
{
    std::string s(reinterpret_cast<const char*>(salt), (size_t)kSaltSize);
    s += f.KdfLabel();
    s += '/';
    s += purpose;
    s += '/';
    s += (char)f.KdfId();

    const bool fast = g_fastKdfForTests.load();
    SecByteBlock out(64);
    if (f.kdf == Kdf::Scrypt) {
        CryptoPP::Scrypt kdf;
        kdf.DeriveKey(out, out.size(), secret, secretLen,
                      reinterpret_cast<const byte*>(s.data()), s.size(),
                      fast ? 1024 : f.cost, fast ? 8 : f.rounds, fast ? 1 : f.lanes);
    } else {
        const uint32_t t = fast ? 1u : (uint32_t)f.rounds;
        const uint32_t m = fast ? 1024u : (uint32_t)f.cost;
        const uint32_t p = fast ? 1u : (uint32_t)f.lanes;
        const int rc = argon2id_hash_raw(t, m, p, secret, secretLen, s.data(), s.size(), out.data(), out.size());
        if (rc == ARGON2_MEMORY_ALLOCATION_ERROR)
            throw KdfMemoryError("Not enough free memory for the key derivation (" + std::to_string(m / 1024) +
                                 " MiB). Close other programs and try again.");
        if (rc != ARGON2_OK)
            throw Error(std::string("Argon2id failed: ") + argon2_error_message(rc));
    }
    return out;
}

SecByteBlock Expand(const SecByteBlock& ikm, const byte* salt, const FormatSpec& f, const std::string& what, size_t len)
{
    std::string info = f.label;
    info += '/';
    info += std::to_string(f.id);
    info += '/';
    info += what;
    SecByteBlock out(len);
    HKDF<SHA512> kdf;
    kdf.DeriveKey(out, len, ikm, ikm.size(), salt, (size_t)kSaltSize,
                  reinterpret_cast<const byte*>(info.data()), info.size());
    return out;
}

} // namespace

SecByteBlock DeriveSetMaster(const FormatSpec& f, const byte* salt,
                             const std::string& a, const std::string& b, const std::string& c,
                             const std::string& d, const std::vector<uint8_t>& keyfile)
{
    SecByteBlock secret(5 * 4 + a.size() + b.size() + c.size() + d.size() + keyfile.size());
    size_t pos = 0;
    AppendField(secret, pos, reinterpret_cast<const byte*>(a.data()), a.size());
    AppendField(secret, pos, reinterpret_cast<const byte*>(b.data()), b.size());
    AppendField(secret, pos, reinterpret_cast<const byte*>(c.data()), c.size());
    AppendField(secret, pos, reinterpret_cast<const byte*>(d.data()), d.size());
    AppendField(secret, pos, keyfile.data(), keyfile.size());
    return Derive64(f, secret.data(), pos, salt, "set");
}

SecByteBlock DeriveWhiteMaster(const FormatSpec& f, const byte* salt, const std::string& d)
{
    return Derive64(f, reinterpret_cast<const byte*>(d.data()), d.size(), salt, "whiten");
}

SecByteBlock DeriveHiddenMaster(const std::string& d)
{
    // Never change: hidden shares written before would no longer be found.
    static const char kLabel[] = "ChaffVault hidden shares v1";
    byte digest[64];
    SHA512().CalculateDigest(digest, reinterpret_cast<const byte*>(kLabel), sizeof(kLabel) - 1);
    for (const FormatSpec& f : Formats())
        if (f.id == 4) return Derive64(f, reinterpret_cast<const byte*>(d.data()), d.size(), digest, "hidden");
    throw Error("Format 4 is missing.");
}

StreamKeys ExpandStreamKeys(const SecByteBlock& m, const byte* salt, const FormatSpec& id)
{
    StreamKeys k;
    k.layerSeed      = Expand(m, salt, id, "layers", 64);
    k.descriptorMask = Expand(m, salt, id, "descriptor", kDescriptorSize);
    k.macKey         = Expand(m, salt, id, "hmac-sha512", 64);
    if (id.layout >= 2) k.blakeKey = Expand(m, salt, id, "blake2b-512", 64);
    k.scrambleKey    = Expand(m, salt, id, "scramble/key", 32);
    k.scrambleIv     = Expand(m, salt, id, "scramble/iv", 16);
    return k;
}

WhiteKeys ExpandWhiteKeys(const SecByteBlock& m, const byte* salt, const FormatSpec& id)
{
    WhiteKeys w;
    w.key = Expand(m, salt, id, "whiten/key", 32);
    w.iv  = Expand(m, salt, id, "whiten/iv", 16);
    return w;
}

// =============================================================================================
// Descriptor
// =============================================================================================
void EncodeDescriptor(const CipherSuite& s, const StreamKeys& keys, byte out[kDescriptorSize])
{
    std::memset(out, 0, kDescriptorSize);
    out[0] = (byte)s.Count();
    for (int i = 0; i < kMaxCipherLayers; ++i) out[1 + i] = (byte)s.layers[i];
    xorbuf(out, keys.descriptorMask, kDescriptorSize);
}

bool DecodeDescriptor(const byte in[kDescriptorSize], const StreamKeys& keys, CipherSuite& s)
{
    byte d[kDescriptorSize];
    std::memcpy(d, in, kDescriptorSize);
    xorbuf(d, keys.descriptorMask, kDescriptorSize);
    for (size_t i = 1 + kMaxCipherLayers; i < kDescriptorSize; ++i)
        if (d[i] != 0) return false;
    CipherSuite c;
    for (int i = 0; i < kMaxCipherLayers; ++i) c.layers[i] = d[1 + i];
    if (!IsValidSuite(c) || c.Count() != d[0]) return false;
    s = c;
    return true;
}

// =============================================================================================
// Layer 1: cascade
// =============================================================================================
namespace {

// CTR with an IV of one block (16 bytes for the 128-bit ciphers, 32 for Kalyna-256, 64 for
// Threefish-512), the whole block counting up big-endian. Threefish's tweak stays zero: the key is
// already unique to the file, layer and cipher.
template <class C>
std::unique_ptr<SymmetricCipher> MakeCtr(const SecByteBlock& key, const SecByteBlock& iv)
{
    auto p = std::make_unique<typename CTR_Mode<C>::Encryption>();
    p->SetKeyWithIV(key, key.size(), iv, C::BLOCKSIZE);
    return p;
}

// Key and IV bytes each cipher takes. Ciphers 1-8 keep the sizes of the first release (the IV is
// derived as 24 bytes; the block ciphers use the first 16).
size_t LayerKeySize(int id) { return id == 9 || id == 11 ? 64 : 32; }
size_t LayerIvSize(int id) { return id == 9 ? 64 : id == 11 ? 32 : 24; }

template <class C>
std::unique_ptr<SymmetricCipher> MakeStream(const SecByteBlock& key, const SecByteBlock& iv)
{
    auto p = std::make_unique<typename C::Encryption>();
    p->SetKeyWithIV(key, key.size(), iv, 24);
    return p;
}

} // namespace

Cascade::Cascade(const CipherSuite& suite, const StreamKeys& keys, const byte* salt, const FormatSpec& f)
{
    for (int slot = 0; slot < kMaxCipherLayers; ++slot) {
        const int id = suite.layers[slot];
        if (!id) continue;
        const std::string base = "layer/" + std::to_string(slot) + "/" + std::to_string(id);
        const SecByteBlock key = Expand(keys.layerSeed, salt, f, base + "/key", LayerKeySize(id));
        const SecByteBlock iv  = Expand(keys.layerSeed, salt, f, base + "/iv", LayerIvSize(id));
        switch (id) {
        case 1: m_layers.push_back(MakeCtr<AES>(key, iv)); break;
        case 2: m_layers.push_back(MakeCtr<Serpent>(key, iv)); break;
        case 3: m_layers.push_back(MakeCtr<Twofish>(key, iv)); break;
        case 4: m_layers.push_back(MakeCtr<Camellia>(key, iv)); break;
        case 5: m_layers.push_back(MakeCtr<ARIA>(key, iv)); break;
        case 6: m_layers.push_back(MakeCtr<CAST256>(key, iv)); break;
        case 7: m_layers.push_back(MakeStream<XChaCha20>(key, iv)); break;
        case 8: m_layers.push_back(MakeStream<XSalsa20>(key, iv)); break;
        case 9: m_layers.push_back(MakeCtr<Threefish512>(key, iv)); break;
        case 10: m_layers.push_back(MakeCtr<LEA>(key, iv)); break;
        case 11: m_layers.push_back(MakeCtr<Kalyna256>(key, iv)); break;
        default: throw Error("Unknown cipher in the selection.");
        }
    }
}

Cascade::~Cascade() = default;

void Cascade::Process(byte* data, size_t len)
{
    for (auto& c : m_layers) c->ProcessData(data, data, len);
}

// =============================================================================================
// MACs
// =============================================================================================
namespace {
// MAC header: label + "/" + what, 8-byte little-endian total length, format id.
// For format 1 this reproduces the first release's MAC input byte for byte.
std::string MacHeader(const FormatSpec& f, const char* what, uint64_t totalLen)
{
    std::string h = std::string(f.label) + "/" + what;
    for (int i = 0; i < 8; ++i) h += (char)(byte)(totalLen >> (8 * i));
    h += (char)f.id;
    return h;
}
} // namespace

StreamMac::StreamMac(const StreamKeys& keys, const FormatSpec& f, const char* what, uint64_t totalLen)
    : m_hmac(keys.macKey, keys.macKey.size())
{
    if (f.layout >= 2) m_blake = std::make_unique<BLAKE2b>(keys.blakeKey.data(), keys.blakeKey.size());
    const std::string head = MacHeader(f, what, totalLen);
    Update(reinterpret_cast<const byte*>(head.data()), head.size());
}

void StreamMac::Update(const byte* p, size_t n)
{
    m_hmac.Update(p, n);
    if (m_blake) m_blake->Update(p, n);
}

void StreamMac::Final(byte* out)
{
    byte full[64];
    m_hmac.Final(full);
    std::memcpy(out, full, 32);
    if (m_blake) {
        m_blake->Final(full);
        std::memcpy(out + 32, full, 32);
    }
    SecureWipeBuffer(full, sizeof(full));
}

void Tag0(const StreamKeys& keys, const FormatSpec& f, uint64_t totalLen, const byte* p, size_t n, byte* out)
{
    StreamMac mac(keys, f, "tag0", totalLen);
    mac.Update(p, n);
    mac.Final(out);
}

std::unique_ptr<StreamMac> NewFinalMac(const StreamKeys& keys, const FormatSpec& f, uint64_t totalLen)
{
    return std::make_unique<StreamMac>(keys, f, "final", totalLen);
}

// =============================================================================================
// Layer 2: scrambling (per segment)
// =============================================================================================
void Scramble(byte* data, size_t len, const StreamKeys& keys, uint64_t segment, bool inverse,
              Progress* progress, const char* stage, double from, double to)
{
    if (len < 2) return;

    // Swap index for step i is j_i = PRF(i) mod (i + 1), with PRF(i) the i-th 64-bit word of
    // the segment's scrambling keystream (IV tweaked by the segment index).
    byte iv[16];
    std::memcpy(iv, keys.scrambleIv.data(), 16);
    for (int i = 0; i < 8; ++i) iv[8 + i] ^= (byte)(segment >> (8 * i));
    KeyStream ks(keys.scrambleKey.data(), iv);

    constexpr size_t kBatch = 1 << 16;
    std::vector<uint64_t> r(kBatch);
    const double span = to - from;
    size_t done = 0;

    auto step = [&](size_t i, uint64_t v) {
        const size_t j = (size_t)(v % (uint64_t)(i + 1));
        const byte t = data[i];
        data[i] = data[j];
        data[j] = t;
    };

    if (!inverse) {
        size_t hi = len - 1;
        for (;;) {
            const size_t lo = (hi + 1 > kBatch) ? hi + 1 - kBatch : 1;
            const size_t cnt = hi - lo + 1;
            ks.Seek(8ull * lo);
            ks.Generate(reinterpret_cast<byte*>(r.data()), 8 * cnt);
            for (size_t i = hi;; --i) {
                step(i, r[i - lo]);
                if (i == lo) break;
            }
            done += cnt;
            Report(progress, stage, from + span * (double)done / (double)len);
            if (lo == 1) break;
            hi = lo - 1;
        }
    } else {
        for (size_t lo = 1; lo < len; lo += kBatch) {
            const size_t hi = (lo + kBatch - 1 < len - 1) ? lo + kBatch - 1 : len - 1;
            const size_t cnt = hi - lo + 1;
            ks.Seek(8ull * lo);
            ks.Generate(reinterpret_cast<byte*>(r.data()), 8 * cnt);
            for (size_t i = lo; i <= hi; ++i) step(i, r[i - lo]);
            done += cnt;
            Report(progress, stage, from + span * (double)done / (double)len);
        }
    }
}

} // namespace chaff::detail

namespace chaff {
const char* KdfName(Kdf k)
{
    switch (k) {
    case Kdf::Argon2id:       return "Argon2id";
    case Kdf::Argon2idStrong: return "Argon2id 1 GiB";
    case Kdf::Scrypt:         return "scrypt";
    }
    return "?";
}

std::string KdfDescription(Kdf k)
{
    for (const detail::FormatSpec& f : detail::Formats()) {
        if (f.kdf != k) continue;
        char buf[160];
        if (k != Kdf::Scrypt)
            std::snprintf(buf, sizeof(buf), "Argon2id (m = %llu MiB, t = %llu, p = %llu)",
                          (unsigned long long)(f.cost / 1024), (unsigned long long)f.rounds, (unsigned long long)f.lanes);
        else
            std::snprintf(buf, sizeof(buf), "scrypt (N = %llu, r = %llu, p = %llu: %llu MiB)",
                          (unsigned long long)f.cost, (unsigned long long)f.rounds, (unsigned long long)f.lanes,
                          (unsigned long long)(128 * f.cost * f.rounds / (1024 * 1024)));
        return buf;
    }
    return KdfName(k);
}

std::string FormatName(int formatId)
{
    if (formatId == detail::RecipientFormat().id)
        return "format " + std::to_string(formatId) + " (public keys, since " + detail::RecipientFormat().introducedIn + ")";
    for (const detail::FormatSpec& f : detail::Formats())
        if (f.id == formatId)
            return "format " + std::to_string(formatId) + " (" + KdfName(f.kdf) + ", since " + f.introducedIn + ")";
    return "format " + std::to_string(formatId) + " (unknown)";
}

} // namespace chaff
