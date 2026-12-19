// Keys of ChaffVault volumes: key slots, root records and block sealing.
#include "VolumeInternal.h"

#include "aes.h"
#include "blake2.h"
#include "aria.h"
#include "camellia.h"
#include "cast.h"
#include "chacha.h"
#include "hkdf.h"
#include "hmac.h"
#include "kalyna.h"
#include "lea.h"
#include "misc.h"
#include "salsa.h"
#include "serpent.h"
#include "sha.h"
#include "threefish.h"
#include "twofish.h"

#include <algorithm>
#include <cctype>

namespace chaff::volume::detail {

using namespace CryptoPP;
using chaff::detail::Report;

namespace {

// Every key of a volume is expanded from the volume key (or a credential master) with this prefix.
const char kInfoPrefix[] = "ChaffVault volume v1/";

SecByteBlock Expand(const byte* ikm, size_t ikmLen, const byte* salt, const std::string& what, size_t len)
{
    const std::string info = kInfoPrefix + what;
    SecByteBlock out(len);
    HKDF<SHA512> kdf;
    kdf.DeriveKey(out, len, ikm, ikmLen, salt, kSalt, reinterpret_cast<const byte*>(info.data()), info.size());
    return out;
}

SecByteBlock Expand(const SecByteBlock& ikm, const byte* salt, const std::string& what, size_t len)
{
    return Expand(ikm.data(), ikm.size(), salt, what, len);
}

MacKeys MakeMacKeys(const SecByteBlock& ikm, const byte* salt, const std::string& what)
{
    return { Expand(ikm, salt, what + "/hmac-sha512", 64), Expand(ikm, salt, what + "/blake2b", 64) };
}

// HMAC-SHA512 cut to `half` bytes, then keyed BLAKE2b with a `half`-byte digest, over the same bytes.
class DualMac {
public:
    explicit DualMac(const MacKeys& k, size_t half = kTagSize / 2)
        : m_hmac(k.hmac.data(), k.hmac.size()),
          m_blake(k.blake.data(), k.blake.size(), nullptr, 0, nullptr, 0, false, (unsigned)half), m_half(half) {}
    void Update(const byte* p, size_t n) { m_hmac.Update(p, n); m_blake.Update(p, n); }
    void Final(byte* out)   // 2 * half bytes
    {
        byte full[SHA512::DIGESTSIZE];
        m_hmac.Final(full);
        std::memcpy(out, full, m_half);
        SecureWipeArray(full, sizeof(full));
        m_blake.Final(out + m_half);
    }
private:
    HMAC<SHA512> m_hmac;
    BLAKE2b m_blake;
    size_t m_half;
};

size_t LayerKeySize(int id) { return id == 9 || id == 11 ? 64 : 32; }
size_t LayerIvSize(int id)
{
    switch (id) {
    case 7: case 8: return 24;   // XChaCha20, XSalsa20
    case 9: return 64;           // Threefish-512 block
    case 11: return 32;          // Kalyna-256 block
    default: return 16;          // 128-bit blocks
    }
}

template <class C>
std::unique_ptr<SymmetricCipher> MakeCtr(const SecByteBlock& key)
{
    auto p = std::make_unique<typename CTR_Mode<C>::Encryption>();
    std::vector<byte> zero(C::BLOCKSIZE, 0);
    p->SetKeyWithIV(key, key.size(), zero.data(), zero.size());
    return p;
}

template <class C>
std::unique_ptr<SymmetricCipher> MakeStream(const SecByteBlock& key)
{
    auto p = std::make_unique<typename C::Encryption>();
    byte zero[24] = {};
    p->SetKeyWithIV(key, key.size(), zero, sizeof(zero));
    return p;
}

std::unique_ptr<SymmetricCipher> MakeLayer(int id, const SecByteBlock& key)
{
    switch (id) {
    case 1: return MakeCtr<AES>(key);
    case 2: return MakeCtr<Serpent>(key);
    case 3: return MakeCtr<Twofish>(key);
    case 4: return MakeCtr<Camellia>(key);
    case 5: return MakeCtr<ARIA>(key);
    case 6: return MakeCtr<CAST256>(key);
    case 7: return MakeStream<XChaCha20>(key);
    case 8: return MakeStream<XSalsa20>(key);
    case 9: return MakeCtr<Threefish512>(key);
    case 10: return MakeCtr<LEA>(key);
    case 11: return MakeCtr<Kalyna256>(key);
    default: throw Error("Unknown cipher in the volume.");
    }
}

} // namespace

// =============================================================================================
// Pointers
// =============================================================================================
void PutPtr(byte* out, const Ptr& p)
{
    std::memset(out, 0, kPtrSize);
    if (!p.present) return;
    PutLe64(out, p.addr + 1);
    PutLe64(out + 8, p.gen);
    std::memcpy(out + 16, p.nonce.data(), 16);
    std::memcpy(out + 32, p.tags.data(), kTagSize);
    out[96] = p.epoch;                                 // then 31 reserved bytes, zero
}

Ptr GetPtr(const byte* in)
{
    Ptr p;
    const uint64_t a = Le64(in);
    if (a == 0) return p;
    p.present = true;
    p.addr = a - 1;
    p.gen = Le64(in + 8);
    std::memcpy(p.nonce.data(), in + 16, 16);
    std::memcpy(p.tags.data(), in + 32, kTagSize);
    p.epoch = in[96];
    return p;
}

// =============================================================================================
// Blocks
// =============================================================================================
struct BlockCrypto::Layer {
    std::unique_ptr<SymmetricCipher> cipher;
    SecByteBlock ivKey;
    size_t ivSize = 16;
};

BlockCrypto::BlockCrypto(const SecByteBlock& volumeKey, const byte* salt, const CipherSuite& suite)
{
    if (!IsValidSuite(suite)) throw Error("The volume's cipher selection is not valid.");
    for (int slot = 0; slot < kMaxCipherLayers; ++slot) {
        const int id = suite.layers[slot];
        if (!id) continue;
        const std::string base = "block/layer/" + std::to_string(slot) + "/" + std::to_string(id);
        auto l = std::make_unique<Layer>();
        l->cipher = MakeLayer(id, Expand(volumeKey, salt, base + "/key", LayerKeySize(id)));
        l->ivKey = Expand(volumeKey, salt, base + "/iv", 64);
        l->ivSize = LayerIvSize(id);
        m_layers.push_back(std::move(l));
    }
    m_mac = MakeMacKeys(volumeKey, salt, "block/mac");
}

BlockCrypto::~BlockCrypto() = default;

void BlockCrypto::Xor(byte* block, const Ptr& p)
{
    byte in[32];
    std::memcpy(in, p.nonce.data(), 16);
    PutLe64(in + 16, p.addr);
    PutLe64(in + 24, p.gen);
    for (auto& l : m_layers) {
        byte iv[64];
        BLAKE2b h(l->ivKey.data(), l->ivKey.size(), nullptr, 0, nullptr, 0, false, (unsigned)l->ivSize);
        h.Update(in, sizeof(in));
        h.Final(iv);
        l->cipher->Resynchronize(iv, (int)l->ivSize);
        l->cipher->ProcessData(block, block, kBlock);
    }
}

void BlockCrypto::Tag(const byte* ct, BlockType type, const Ptr& p, byte out[kTagSize])
{
    byte head[4 + 1 + 8 + 8 + 16];
    std::memcpy(head, "CVB1", 4);
    head[4] = (byte)type;
    PutLe64(head + 5, p.addr);
    PutLe64(head + 13, p.gen);
    std::memcpy(head + 21, p.nonce.data(), 16);
    DualMac h(m_mac);
    h.Update(head, sizeof(head));
    h.Update(ct, kBlock);
    h.Final(out);
}

void BlockCrypto::Seal(byte* block, BlockType type, Ptr& p, KeyStream& rng)
{
    rng.Generate(p.nonce.data(), p.nonce.size());
    SealWithNonce(block, type, p);
}

void BlockCrypto::SealWithNonce(byte* block, BlockType type, Ptr& p)
{
    p.present = true;
    Xor(block, p);
    Tag(block, type, p, p.tags.data());
}

bool BlockCrypto::Open(byte* block, BlockType type, const Ptr& p)
{
    byte tag[kTagSize];
    Tag(block, type, p, tag);
    if (!VerifyBufsEqual(tag, p.tags.data(), kTagSize)) return false;
    Xor(block, p);
    return true;
}

// =============================================================================================
// Root records: nonce[24] || XChaCha20 ciphertext[424] || tags[64] (version 3: two MACs, the sweep
// fields of deniable mode).
// =============================================================================================
namespace {
constexpr size_t kRootNonce = 24, kRootTag = kTagSize;
constexpr size_t kRootBody = kRootRecordSize - kRootNonce - kRootTag;
constexpr size_t kLabelBytes = 32;
constexpr uint16_t kRootVersion = 3;
static_assert(kRootBody == 424, "root record size");
static_assert(2 + 8 + 8 + 4 + 8 + 2 * (kPtrSize + 1) + 2 + 6 + kLabelBytes + 8 + 8 + 4 + 8 + 1 <= kRootBody, "root record fields");

void RootTag(const MacKeys& keys, const char* domain, const byte* in, size_t len, byte out[kTagSize])
{
    DualMac h(keys);
    h.Update(reinterpret_cast<const byte*>(domain), 4);
    h.Update(in, len);
    h.Final(out);
}
}

RootCrypto::RootCrypto(const SecByteBlock& volumeKey, const byte* salt)
    : m_encKey(Expand(volumeKey, salt, "root/enc", 32)), m_mac(MakeMacKeys(volumeKey, salt, "root/mac"))
{
}

void RootCrypto::Seal(const RootState& s, byte out[kRootRecordSize], KeyStream& rng)
{
    byte* nonce = out;
    byte* body = out + kRootNonce;
    byte* tag = out + kRootNonce + kRootBody;
    std::memset(body, 0, kRootBody);
    size_t o = 0;
    PutLe16(body + o, kRootVersion); o += 2;
    PutLe64(body + o, s.generation); o += 8;
    PutLe64(body + o, s.poolBlocks); o += 8;
    body[o] = (byte)s.suite.Count();
    for (int i = 0; i < kMaxCipherLayers; ++i) body[o + 1 + i] = (byte)s.suite.layers[i];
    o += 4;
    PutLe64(body + o, s.nextIno); o += 8;
    PutPtr(body + o, s.inodes.root); o += kPtrSize;
    body[o++] = s.inodes.height;
    PutPtr(body + o, s.bitmap.root); o += kPtrSize;
    body[o++] = s.bitmap.height;
    PutLe16(body + o, s.flags); o += 2;
    for (int i = 0; i < 6; ++i) body[o + i] = (byte)(s.slotMask >> (8 * i));
    o += 6;
    const size_t n = std::min(s.label.size(), kLabelBytes);
    std::memcpy(body + o, s.label.data(), n);
    o += kLabelBytes;
    PutLe64(body + o, s.head); o += 8;
    PutLe64(body + o, s.anchorSlot); o += 8;
    PutLe32(body + o, s.chaff); o += 4;
    PutLe64(body + o, s.zone); o += 8;
    body[o++] = s.epoch;

    rng.Generate(nonce, kRootNonce);
    XChaCha20::Encryption c;
    c.SetKeyWithIV(m_encKey, m_encKey.size(), nonce, kRootNonce);
    c.ProcessData(body, body, kRootBody);
    RootTag(m_mac, "CVR3", out, kRootNonce + kRootBody, tag);
}

std::optional<RootState> RootCrypto::Open(const byte in[kRootRecordSize])
{
    byte tag[kTagSize];
    RootTag(m_mac, "CVR3", in, kRootNonce + kRootBody, tag);
    if (!VerifyBufsEqual(tag, in + kRootNonce + kRootBody, kTagSize)) return std::nullopt;
    byte body[kRootBody] = {};
    XChaCha20::Encryption c;
    c.SetKeyWithIV(m_encKey, m_encKey.size(), in, kRootNonce);
    c.ProcessData(body, in + kRootNonce, kRootBody);

    RootState s;
    size_t o = 0;
    const uint16_t version = Le16(body + o);
    if (version != kRootVersion) {
        SecureWipeArray(body, sizeof(body));
        return std::nullopt;
    }
    o += 2;
    s.generation = Le64(body + o); o += 8;
    s.poolBlocks = Le64(body + o); o += 8;
    const int count = body[o];
    for (int i = 0; i < kMaxCipherLayers; ++i) s.suite.layers[i] = body[o + 1 + i];
    o += 4;
    if (!IsValidSuite(s.suite) || s.suite.Count() != count) return std::nullopt;
    s.nextIno = Le64(body + o); o += 8;
    s.inodes.root = GetPtr(body + o); o += kPtrSize;
    s.inodes.height = body[o++];
    s.bitmap.root = GetPtr(body + o); o += kPtrSize;
    s.bitmap.height = body[o++];
    s.flags = Le16(body + o); o += 2;
    s.slotMask = 0;
    for (int i = 0; i < 6; ++i) s.slotMask |= (uint64_t)body[o + i] << (8 * i);
    o += 6;
    size_t n = 0;
    while (n < kLabelBytes && body[o + n]) ++n;
    s.label.assign(reinterpret_cast<const char*>(body + o), n);
    o += kLabelBytes;
    s.head = Le64(body + o); o += 8;
    s.anchorSlot = Le64(body + o); o += 8;
    s.chaff = Le32(body + o); o += 4;
    s.zone = Le64(body + o); o += 8;
    s.epoch = body[o++];
    SecureWipeArray(body, sizeof(body));
    if (s.inodes.height > 10 || s.bitmap.height > 10) return std::nullopt;
    if ((s.flags & kRootDeniable) && (s.head >= s.poolBlocks || s.anchorSlot >= s.poolBlocks || !s.chaff || !s.zone))
        return std::nullopt;
    if ((s.flags & kRootDeniable) && (s.flags & kRootRekeying)) return std::nullopt;   // a decoy is never re-keyed
    return s;
}

// =============================================================================================
// Hidden volume anchors: nonce[24] || XChaCha20 ciphertext[4008] || tags[64]
// =============================================================================================
namespace {
constexpr size_t kAnchorBody = kBlock - kRootNonce - kRootTag;
}

AnchorCrypto::AnchorCrypto(const SecByteBlock& hiddenKey, const byte* salt)
    : m_encKey(Expand(hiddenKey, salt, "anchor/enc", 32)), m_mac(MakeMacKeys(hiddenKey, salt, "anchor/mac"))
{
}

void AnchorCrypto::Seal(const HiddenState& s, byte out[kBlock], KeyStream& rng)
{
    byte* nonce = out;
    byte* body = out + kRootNonce;
    byte* tag = out + kRootNonce + kAnchorBody;
    rng.Generate(body, kAnchorBody);   // the unused part stays random under the encryption too
    size_t o = 0;
    std::memcpy(body, "CVH1", 4); o += 4;
    PutLe64(body + o, s.generation); o += 8;
    PutLe64(body + o, s.outerGen); o += 8;
    PutLe64(body + o, s.head); o += 8;
    body[o] = (byte)s.suite.Count();
    for (int i = 0; i < kMaxCipherLayers; ++i) body[o + 1 + i] = (byte)s.suite.layers[i];
    o += 4;
    PutLe64(body + o, s.nextIno); o += 8;
    PutPtr(body + o, s.inodes.root); o += kPtrSize;
    body[o++] = s.inodes.height;
    std::memset(body + o, 0, kLabelBytes);
    std::memcpy(body + o, s.label.data(), std::min(s.label.size(), kLabelBytes));
    o += kLabelBytes;
    body[o++] = (byte)std::min<size_t>(s.slots.size(), kSlots);
    for (size_t i = 0; i < kSlots; ++i) body[o + i] = i < s.slots.size() ? s.slots[i] : 0;
    o += kSlots;
    body[o++] = s.epoch;
    PutLe16(body + o, s.flags); o += 2;

    rng.Generate(nonce, kRootNonce);
    XChaCha20::Encryption c;
    c.SetKeyWithIV(m_encKey, m_encKey.size(), nonce, kRootNonce);
    c.ProcessData(body, body, kAnchorBody);
    RootTag(m_mac, "CVH1", out, kRootNonce + kAnchorBody, tag);
}

std::optional<HiddenState> AnchorCrypto::Open(const byte in[kBlock])
{
    byte tag[kTagSize];
    RootTag(m_mac, "CVH1", in, kRootNonce + kAnchorBody, tag);
    if (!VerifyBufsEqual(tag, in + kRootNonce + kAnchorBody, kTagSize)) return std::nullopt;
    SecByteBlock body(kAnchorBody);
    XChaCha20::Encryption c;
    c.SetKeyWithIV(m_encKey, m_encKey.size(), in, kRootNonce);
    c.ProcessData(body.data(), in + kRootNonce, kAnchorBody);
    if (std::memcmp(body.data(), "CVH1", 4) != 0) return std::nullopt;
    HiddenState s;
    size_t o = 4;
    s.generation = Le64(body + o); o += 8;
    s.outerGen = Le64(body + o); o += 8;
    s.head = Le64(body + o); o += 8;
    const int count = body[o];
    for (int i = 0; i < kMaxCipherLayers; ++i) s.suite.layers[i] = body[o + 1 + i];
    o += 4;
    if (!IsValidSuite(s.suite) || s.suite.Count() != count) return std::nullopt;
    s.nextIno = Le64(body + o); o += 8;
    s.inodes.root = GetPtr(body + o); o += kPtrSize;
    s.inodes.height = body[o++];
    size_t n = 0;
    while (n < kLabelBytes && body[o + n]) ++n;
    s.label.assign(reinterpret_cast<const char*>(body.data() + o), n);
    o += kLabelBytes;
    const size_t slots = body[o++];
    if (slots > kSlots || s.inodes.height > 10) return std::nullopt;
    for (size_t i = 0; i < slots; ++i) {
        const byte e = body[o + i];
        if ((e & kHiddenSlotIndex) >= kSlots || (e & kHiddenSlotRecipient && e & kHiddenSlotOfKey)) return std::nullopt;
        s.slots.push_back(e);
    }
    o += kSlots;
    s.epoch = body[o++];
    s.flags = Le16(body + o); o += 2;
    if (s.flags & ~kRootRekeying) return std::nullopt;
    return s;
}

// =============================================================================================
// Credentials and slots
// =============================================================================================
const FormatSpec& VolumeFormat(Kdf kdf)
{
    // NEVER edit once volumes are released: they would stop opening. Labels differ from every file
    // format, so a passphrase used for files and volumes gives unrelated keys.
    static const FormatSpec argon = { 101, Kdf::Argon2id, 256 * 1024, 4, 4, 65536, "CVV1", "volumes (experimental)", 2 };
    static const FormatSpec strong = { 102, Kdf::Argon2idStrong, 1024 * 1024, 3, 4, 65536, "CVV2", "volumes (experimental)", 2 };
    if (kdf == Kdf::Argon2idStrong) return strong;
    if (kdf == Kdf::Argon2id) return argon;
    throw Error("Volumes use Argon2id.");
}

std::string NormalizeRecoveryKey(const std::string& words)
{
    std::vector<std::string> parts;
    std::string cur;
    for (char ch : words) {
        const unsigned char u = (unsigned char)ch;
        if (std::isalpha(u)) cur += (char)std::tolower(u);
        else if (!cur.empty()) { parts.push_back(cur); cur.clear(); }
    }
    if (!cur.empty()) parts.push_back(cur);
    if (parts.size() != 12) return {};
    std::string out;
    for (const std::string& w : parts) {
        bool found = false;
        for (size_t i = 0; i < chaff::detail::kWordlistSize && !found; ++i) {
            found = w == chaff::detail::kWordlist[i];
        }
        if (!found) return {};
        if (!out.empty()) out += ' ';
        out += w;
    }
    return out;
}

std::string NewRecoveryKey(KeyStream& rng)
{
    // Only words made of letters, so the key survives retyping; rejection sampling keeps it uniform.
    std::string out;
    int count = 0;
    while (count < 12) {
        const uint32_t r = rng.Next32() & 0x1FFF;            // 0..8191
        if (r >= chaff::detail::kWordlistSize) continue;
        const std::string w = chaff::detail::kWordlist[r];
        if (!std::all_of(w.begin(), w.end(), [](char c) { return std::isalpha((unsigned char)c) != 0; })) continue;
        if (!out.empty()) out += ' ';
        out += w;
        ++count;
    }
    return out;
}

SecByteBlock CredentialMaster(const Credentials& c, const byte* salt, Kdf kdf)
{
    if (!c.shares.empty()) {
        // A random secret: no memory-hard derivation needed.
        std::vector<std::unique_ptr<chaff::VectorSource>> owned;
        std::vector<chaff::ByteSource*> sources;
        for (const std::vector<uint8_t>& s : c.shares) {
            owned.push_back(std::make_unique<chaff::VectorSource>(s));
            sources.push_back(owned.back().get());
        }
        chaff::VectorSink secret;
        try {
            chaff::JoinShares(sources, secret);
        } catch (const Error&) {
            throw Error("These shares do not open the volume: too few of them, from different sets, or damaged.");
        }
        if (secret.bytes.size() != 64) throw Error("These are not shares of a volume.");
        SecByteBlock master = Expand(secret.bytes.data(), secret.bytes.size(), salt, "shares", 64);
        SecureWipeBuffer(secret.bytes.data(), secret.bytes.size());
        return master;
    }
    if (!c.recoveryKey.empty()) {
        const std::string norm = NormalizeRecoveryKey(c.recoveryKey);
        if (norm.empty()) throw Error("This is not a recovery key: it is 12 words from the passphrase word list.");
        return Expand(reinterpret_cast<const byte*>(norm.data()), norm.size(), salt, "recovery", 64);
    }
    const std::vector<uint8_t> km = chaff::detail::KeyMaterial(c.main);
    // Passwords B, C and D as on the Lock page; an unused one counts as empty (not as password A, unlike
    // files), so volumes made with the passphrase alone open the same.
    const MainPasswords& m = c.main;
    static const std::string kNone;
    return chaff::detail::DeriveSetMaster(VolumeFormat(kdf), salt, m.a, m.enableB ? m.b : kNone, m.enableC ? m.c : kNone,
                                          m.enableD ? m.d : kNone, km);
}

Credentials BackupKeyCredentials(const Credentials& c)
{
    if (c.main.hardwareKey.size() != c.main.backupHardwareKey.size() || c.main.hardwareKey.empty())
        throw Error("The backup security key was not read.");
    if (CryptoPP::VerifyBufsEqual(c.main.hardwareKey.data(), c.main.backupHardwareKey.data(), c.main.hardwareKey.size()))
        throw Error(chaff::kSameBackupKeyMessage);
    Credentials b;
    b.main = c.main;
    b.main.hardwareKey = c.main.backupHardwareKey;
    b.main.backupHardwareKey.clear();
    return b;
}

namespace {
struct SlotKeys {
    SecByteBlock stream, aes;
    MacKeys mac;
};
SlotKeys MakeSlotKeys(const SecByteBlock& master, const byte* salt)
{
    return { Expand(master, salt, "slot/xchacha20", 32), Expand(master, salt, "slot/aes", 32),
             MakeMacKeys(master, salt, "slot/mac") };
}
void SlotXor(const SlotKeys& k, const byte* nonce, byte* body)
{
    XChaCha20::Encryption x;
    x.SetKeyWithIV(k.stream, k.stream.size(), nonce, 24);
    x.ProcessData(body, body, kSlotBody);
    CTR_Mode<AES>::Encryption a;
    a.SetKeyWithIV(k.aes, k.aes.size(), nonce + 16, 16);
    a.ProcessData(body, body, kSlotBody);
}
void SlotTag(const SlotKeys& k, const byte* slot, byte out[kSlotTag])
{
    DualMac h(k.mac);
    h.Update(reinterpret_cast<const byte*>("CVS1"), 4);
    h.Update(slot, kSlotNonce + kSlotBody);
    h.Final(out);
}
}

void SealSlot(const SecByteBlock& master, const byte* salt, SlotKind kind, const SecByteBlock& volumeKey,
              byte out[kSlotSize], KeyStream& rng)
{
    const SlotKeys k = MakeSlotKeys(master, salt);
    byte* nonce = out;
    byte* body = out + kSlotNonce;
    rng.Generate(nonce, kSlotNonce);
    rng.Generate(body, kSlotBody);
    body[0] = (byte)kind;
    std::memset(body + 1, 0, 7);
    std::memcpy(body + 8, volumeKey.data(), kVolumeKey);
    SlotXor(k, nonce, body);
    SlotTag(k, out, out + kSlotNonce + kSlotBody);
}

bool OpenSlot(const SecByteBlock& master, const byte* salt, const byte slot[kSlotSize], SecByteBlock& volumeKey)
{
    const SlotKeys k = MakeSlotKeys(master, salt);
    byte tag[kSlotTag];
    SlotTag(k, slot, tag);
    if (!VerifyBufsEqual(tag, slot + kSlotNonce + kSlotBody, kSlotTag)) return false;
    SecByteBlock body(kSlotBody);
    std::memcpy(body.data(), slot + kSlotNonce, kSlotBody);
    SlotXor(k, slot, body.data());
    if (body[0] != (byte)SlotKind::Passphrase && body[0] != (byte)SlotKind::Recovery && body[0] != (byte)SlotKind::Shares) return false;
    volumeKey.Assign(body.data() + 8, kVolumeKey);
    return true;
}

void SealHiddenSlot(const SecByteBlock& master, const byte* salt, const SecByteBlock& outerKey, const SecByteBlock& hiddenKey,
                    byte out[kSlotSize], KeyStream& rng)
{
    const SlotKeys k = MakeSlotKeys(master, salt);
    byte* nonce = out;
    byte* body = out + kSlotNonce;
    rng.Generate(nonce, kSlotNonce);
    rng.Generate(body, kSlotBody);
    body[0] = (byte)SlotKind::Hidden;
    std::memset(body + 1, 0, 7);
    std::memcpy(body + 8, outerKey.data(), kVolumeKey);
    std::memcpy(body + 8 + kVolumeKey, hiddenKey.data(), kVolumeKey);
    SlotXor(k, nonce, body);
    SlotTag(k, out, out + kSlotNonce + kSlotBody);
}

bool OpenHiddenSlot(const SecByteBlock& master, const byte* salt, const byte slot[kSlotSize], SecByteBlock& outerKey,
                    SecByteBlock& hiddenKey)
{
    const SlotKeys k = MakeSlotKeys(master, salt);
    byte tag[kSlotTag];
    SlotTag(k, slot, tag);
    if (!VerifyBufsEqual(tag, slot + kSlotNonce + kSlotBody, kSlotTag)) return false;
    SecByteBlock body(kSlotBody);
    std::memcpy(body.data(), slot + kSlotNonce, kSlotBody);
    SlotXor(k, slot, body.data());
    if (body[0] != (byte)SlotKind::Hidden) return false;
    outerKey.Assign(body.data() + 8, kVolumeKey);
    hiddenKey.Assign(body.data() + 8 + kVolumeKey, kVolumeKey);
    return true;
}

uint64_t BackupHeaderOffset(uint64_t poolBlocks) { return kHeaderArea + poolBlocks * kBlock; }

// =============================================================================================
// Public-key slots
// =============================================================================================
namespace {
const char kVolumeRecipientLabel[] = "ChaffVault volume recipient v1/";
constexpr size_t kTrailer = kSlotSize - kRecipientSlotSize;
static_assert(kTrailer == 16 + 32 + 32, "public-key slot trailer");

// HMAC-SHA512/128 || BLAKE2b-128: the trailer has room for 32 bytes of tags.
void OwnerTag(const MacKeys& keys, size_t slotIndex, const byte* slot, byte out[32])
{
    byte idx[8];
    PutLe64(idx, slotIndex);
    DualMac mac(keys, 16);
    mac.Update(idx, sizeof(idx));
    mac.Update(slot, kSlotSize - 32);
    mac.Final(out);
}
} // namespace

std::string PublicKeyOwnerId(const PublicKey& pk) { return chaff::detail::PublicKeyId(pk).substr(0, 32); }

SecByteBlock PublicKeyHiddenMaster(const SecByteBlock& secret, const byte* salt)
{
    return Expand(secret, salt, "public key/hidden master", 64);
}

void SealPublicKeySlot(const PublicKey& pk, const SecByteBlock& volumeKey, const byte* salt, size_t slotIndex,
                       byte out[kSlotSize], KeyStream& rng, const SecByteBlock* secret)
{
    chaff::detail::SealForPublicKey(pk, secret ? secret->data() : volumeKey.data(), kVolumeRecipientLabel, out, rng);
    byte* t = out + kRecipientSlotSize;
    rng.Generate(t, 16);
    const std::string id = PublicKeyOwnerId(pk);
    std::memcpy(t + 16, id.data(), 32);
    const SecByteBlock k = Expand(volumeKey, salt, "public key slot", 32);
    const MacKeys mac = MakeMacKeys(volumeKey, salt, "public key slot/mac");
    KeyStream ks(k.data(), t);
    byte pad[32];
    ks.Generate(pad, sizeof(pad));
    for (size_t i = 0; i < 32; ++i) t[16 + i] ^= pad[i];
    OwnerTag(mac, slotIndex, out, t + 48);
}

bool OpenPublicKeySlot(const PrivateKey& key, const byte slot[kSlotSize], SecByteBlock& volumeKey)
{
    return chaff::detail::OpenWithPrivateKey(key, slot, kVolumeRecipientLabel, volumeKey);
}

bool PublicKeySlotOwner(const SecByteBlock& volumeKey, const byte* salt, size_t slotIndex, const byte slot[kSlotSize],
                        std::string& id32)
{
    const SecByteBlock k = Expand(volumeKey, salt, "public key slot", 32);
    const MacKeys mac = MakeMacKeys(volumeKey, salt, "public key slot/mac");
    byte tag[32];
    OwnerTag(mac, slotIndex, slot, tag);
    const byte* t = slot + kRecipientSlotSize;
    if (!VerifyBufsEqual(tag, t + 48, 32)) return false;
    KeyStream ks(k.data(), t);
    byte pad[32];
    ks.Generate(pad, sizeof(pad));
    id32.assign(32, '\0');
    for (size_t i = 0; i < 32; ++i) id32[i] = (char)(t[16 + i] ^ pad[i]);
    return true;
}

Unlocked UnlockHeader(Store& store, const Credentials& cred, Progress* progress)
{
    const uint64_t pool = PoolBlocks(store.Size());
    if (!pool) throw Error("This is not a ChaffVault volume (too small).");
    std::vector<byte> areas[2];
    areas[0].resize(kHeaderArea);
    store.Read(0, areas[0].data(), kHeaderArea);
    areas[1].resize(kHeaderArea);
    store.Read(BackupHeaderOffset(pool), areas[1].data(), kHeaderArea);
    const bool sameSalt = std::memcmp(areas[0].data(), areas[1].data(), kSalt) == 0;

    if (cred.privateKey) {
        Report(progress, "Checking the private key", 0.0);
        for (int a = 0; a < 2; ++a)
            for (size_t i = 0; i < kSlots; ++i) {
                SecByteBlock key;
                if (OpenPublicKeySlot(*cred.privateKey, areas[a].data() + kSlotsOffset + i * kSlotSize, key)) {
                    // A hidden volume's public key: the secret opens its hidden slots.
                    const SecByteBlock master = PublicKeyHiddenMaster(key, areas[a].data());
                    for (size_t j = 0; j < kSlots; ++j) {
                        SecByteBlock outer, hidden;
                        if (OpenHiddenSlot(master, areas[a].data(), areas[a].data() + kSlotsOffset + j * kSlotSize, outer, hidden)) {
                            Unlocked u;
                            u.volumeKey = outer;
                            u.hiddenKey = hidden;
                            u.hidden = true;
                            u.area = areas[a];
                            u.fromBackup = a == 1;
                            u.slotIndex = j;
                            return u;
                        }
                    }
                    Unlocked u;
                    u.volumeKey = key;
                    u.area = areas[a];
                    u.fromBackup = a == 1;
                    u.slotIndex = i;
                    return u;
                }
            }
        throw Error("This private key does not open the volume.");
    }

    const bool recovery = !cred.recoveryKey.empty();
    const bool shares = !cred.shares.empty();
    const std::vector<Kdf> kdfs = recovery || shares ? std::vector<Kdf>{ Kdf::Argon2id }
                                                     : std::vector<Kdf>{ Kdf::Argon2id, Kdf::Argon2idStrong };
    size_t step = 0;
    const size_t steps = kdfs.size() * (sameSalt ? 1 : 2);
    for (Kdf kdf : kdfs) {
        SecByteBlock master;
        for (int a = 0; a < 2; ++a) {
            if (a == 0 || !sameSalt) {
                chaff::detail::CheckCancel(progress);
                Report(progress, "Checking the credentials", (double)step / (double)steps);
                master = CredentialMaster(cred, areas[a].data(), kdf);
                ++step;
            }
            for (size_t i = 0; i < kSlots; ++i) {
                SecByteBlock key, hiddenKey;
                const byte* slot = areas[a].data() + kSlotsOffset + i * kSlotSize;
                const bool opened = OpenSlot(master, areas[a].data(), slot, key);
                const bool hidden = !opened && OpenHiddenSlot(master, areas[a].data(), slot, key, hiddenKey);
                if (opened || hidden) {
                    Unlocked u;
                    u.volumeKey = key;
                    u.area = areas[a];
                    u.fromBackup = a == 1;
                    u.slotIndex = i;
                    u.hidden = hidden;
                    u.hiddenKey = hiddenKey;
                    if (hidden) {
                        // Other hidden keys (an interrupted re-key of the hidden volume).
                        for (size_t j = i + 1; j < kSlots; ++j) {
                            SecByteBlock ok, hk;
                            if (OpenHiddenSlot(master, areas[a].data(), areas[a].data() + kSlotsOffset + j * kSlotSize, ok, hk) &&
                                ok == u.volumeKey && hk != u.hiddenKey) {
                                bool known = false;
                                for (const SecByteBlock& k : u.otherHiddenKeys) known = known || k == hk;
                                if (!known) u.otherHiddenKeys.push_back(hk);
                            }
                        }
                    } else {
                        // Other keys these credentials open (an interrupted re-key), in this area and, with
                        // the same salt, the other one.
                        for (int b = a; b < 2; ++b) {
                            if (b != a && !sameSalt) break;
                            for (size_t j = b == a ? i + 1 : 0; j < kSlots; ++j) {
                                SecByteBlock other;
                                if (!OpenSlot(master, areas[b].data(), areas[b].data() + kSlotsOffset + j * kSlotSize, other))
                                    continue;
                                bool known = other == u.volumeKey;
                                for (const SecByteBlock& k : u.otherKeys) known = known || other == k;
                                if (!known) u.otherKeys.push_back(other);
                            }
                        }
                    }
                    return u;
                }
            }
        }
    }
    throw Error(shares ? "These shares do not open the volume."
                : recovery ? "This recovery key does not open the volume."
                         : "These credentials do not open the volume (or it is not a ChaffVault volume).");
}

} // namespace chaff::volume::detail
