// Public-key locking: hybrid X25519 (Monocypher, with Elligator 2) + ML-KEM-768 (mlkem-native).
//
// Key pair. A 64-byte random seed; HKDF-SHA512 expands it into the X25519 secret key and the
// ML-KEM-768 key generation seed (d || z). Public key = X25519 public key || encapsulation key.
//
// Recipient slot (kRecipientSlotSize = 1232 bytes), for public key (X, EK) with id = SHA-512 of it:
//   hidden[32]   Elligator 2 representative of an ephemeral X25519 key: uniform random bytes
//   ct'[1088]    ML-KEM-768 ciphertext XOR AES-256-CTR(HKDF(ss1, hidden, "hide" || id))
//   wrapped[80]  (file key[64] || recipient count[1] || 0[15]) XOR AES-256-CTR(slot key)
//   tag[32]      keyed BLAKE2b-256 (slot MAC key) of hidden || ct' || wrapped
// with ss1 = X25519(ephemeral, X), (ct, ss2) = ML-KEM-768.Encaps(EK) and
//   slot key || IV || MAC key = HKDF-SHA512(ikm = ss1 || ss2, salt = hidden || X,
//                                           info = "slot" || id || SHA-512(ct))
// The slot key depends on both shared secrets: finding the file key takes breaking X25519 and
// ML-KEM-768. ML-KEM ciphertexts are not uniform (their compressed coefficients are biased), so
// they are encrypted under the X25519 secret: the file looks random to anyone who cannot break
// X25519. If X25519 falls, the ciphertext shows, but the file key stays protected by ML-KEM.
//
// The rest of the file is a format 7 container whose masters are HKDF expansions of the file key.
// To unlock, each of the first kMaxRecipients slot positions is tried; the one whose tag matches
// gives the file key and the number of slots, hence where the container starts.
#include "Internal.h"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "base64.h"
#include "filters.h"
#include "hkdf.h"
#include "misc.h"

extern "C" {
#include "monocypher.h"
}

namespace chaff {

using namespace detail;
using CryptoPP::byte;

namespace {

constexpr size_t kX       = 32;     // X25519 key, shared secret, Elligator representative
constexpr size_t kEk      = 1184;   // ML-KEM-768 encapsulation key
constexpr size_t kDk      = 2400;   // ML-KEM-768 decapsulation key
constexpr size_t kCt      = 1088;   // ML-KEM-768 ciphertext
constexpr size_t kSs      = 32;     // ML-KEM shared secret
constexpr size_t kFileKey = 64;
constexpr size_t kWrapped = 80;
constexpr size_t kTag     = 32;
static_assert(kRecipientSlotSize == kX + kCt + kWrapped + kTag, "slot layout");
static_assert(kPublicKeySize == kX + kEk, "public key layout");

// Never change these labels: files and keys made before would no longer open.
const char kKeyLabel[]    = "ChaffVault private key v1/";
const char kIdLabel[]     = "ChaffVault public key v1";
const char kSlotLabel[]   = "ChaffVault recipient v1/";
const char kFprLabel[]    = "ChaffVault fingerprint v1";
const byte kKeyMagic[8]   = { 'C', 'V', 'k', 'e', 'y', 0x01, 0x00, 0x00 };
const byte kPubMagic[5]   = { 'C', 'V', 'p', 'k', 0x01 };
const char kBegin[]       = "-----BEGIN CHAFFVAULT PUBLIC KEY-----";
const char kEnd[]         = "-----END CHAFFVAULT PUBLIC KEY-----";

SecByteBlock Hkdf(const byte* ikm, size_t ikmLen, const byte* salt, size_t saltLen, const std::string& info, size_t len)
{
    SecByteBlock out(len);
    CryptoPP::HKDF<CryptoPP::SHA512> kdf;
    kdf.DeriveKey(out, len, ikm, ikmLen, salt, saltLen, reinterpret_cast<const byte*>(info.data()), info.size());
    return out;
}

std::string Id(const PublicKey& k)
{
    byte d[64];
    CryptoPP::SHA512 h;
    h.Update(reinterpret_cast<const byte*>(kIdLabel), sizeof(kIdLabel) - 1);
    h.Update(k.bytes.data(), k.bytes.size());
    h.Final(d);
    return std::string(reinterpret_cast<const char*>(d), sizeof(d));
}

void XorStream(byte* p, size_t n, const byte* key32, const byte* iv16)
{
    std::vector<byte> ks(n);
    KeyStream s(key32, iv16);
    s.Generate(ks.data(), n);
    for (size_t i = 0; i < n; ++i) p[i] ^= ks[i];
    CryptoPP::SecureWipeBuffer(ks.data(), n);
}

bool AllZero(const byte* p, size_t n)
{
    byte acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

// Keys hiding the ML-KEM ciphertext, from the X25519 secret alone.
SecByteBlock HideKeys(const byte ss1[kX], const byte hidden[kX], const std::string& id, const char* label = kSlotLabel)
{
    return Hkdf(ss1, kX, hidden, kX, std::string(label) + "hide/" + id, 48);
}

// Slot key (32) || IV (16) || MAC key (64), from both shared secrets.
SecByteBlock SlotKeys(const byte ss1[kX], const byte ss2[kSs], const byte hidden[kX], const PublicKey& pk,
                      const std::string& id, const byte ct[kCt], const char* label = kSlotLabel)
{
    SecByteBlock ikm(kX + kSs);
    std::memcpy(ikm.data(), ss1, kX);
    std::memcpy(ikm.data() + kX, ss2, kSs);
    byte salt[2 * kX];
    std::memcpy(salt, hidden, kX);
    std::memcpy(salt + kX, pk.bytes.data(), kX);
    byte ctHash[64];
    CryptoPP::SHA512().CalculateDigest(ctHash, ct, kCt);
    std::string info = std::string(label) + "slot/" + id;
    info.append(reinterpret_cast<const char*>(ctHash), sizeof(ctHash));
    return Hkdf(ikm.data(), ikm.size(), salt, sizeof(salt), info, 32 + 16 + 64);
}

void SlotTag(const byte* macKey64, const byte* slot, byte out[kTag])
{
    CryptoPP::BLAKE2b mac(macKey64, 64, nullptr, 0, nullptr, 0, false, (unsigned int)kTag);
    mac.Update(slot, kX + kCt + kWrapped);
    mac.Final(out);
}

PresetKeys FileKeys(const SecByteBlock& fileKey)
{
    PresetKeys keys;
    keys.spec = &RecipientFormat();
    keys.derive = [fileKey](const byte* salt, SecByteBlock& set, SecByteBlock& white) {
        const FormatSpec& f = RecipientFormat();
        const std::string base = std::string(f.label) + "/" + std::to_string(f.id) + "/file key/";
        set = Hkdf(fileKey.data(), fileKey.size(), salt, kSaltSize, base + "set", 64);
        white = Hkdf(fileKey.data(), fileKey.size(), salt, kSaltSize, base + "whiten", 64);
    };
    return keys;
}

// The rest of a locked file after its recipient slots: what was read ahead, then the source.
class BodySource : public ByteSource {
public:
    BodySource(std::vector<byte> ahead, ByteSource& rest, uint64_t size)
        : m_ahead(std::move(ahead)), m_rest(rest), m_size(size) {}
    uint64_t Size() const override { return m_size; }
    void Read(uint8_t* out, size_t len) override
    {
        const size_t take = std::min(len, m_ahead.size() - m_pos);
        if (take) std::memcpy(out, m_ahead.data() + m_pos, take);
        m_pos += take;
        if (len > take) m_rest.Read(out + take, len - take);
    }
private:
    std::vector<byte> m_ahead;
    size_t m_pos = 0;
    ByteSource& m_rest;
    uint64_t m_size;
};

std::string CleanName(const std::string& name)
{
    std::string out;
    for (char c : name)
        if ((unsigned char)c >= 0x20 && c != 0x7F) out += c;
    while (!out.empty() && out.back() == ' ') out.pop_back();
    while (!out.empty() && out.front() == ' ') out.erase(out.begin());
    if (out.size() > kMaxKeyNameLen) {
        out.resize(kMaxKeyNameLen);
        while (!out.empty() && ((unsigned char)out.back() & 0xC0) == 0x80) out.pop_back();   // cut UTF-8 sequence
        if (!out.empty() && ((unsigned char)out.back() & 0x80)) out.pop_back();
    }
    return out;
}

} // namespace

// =============================================================================================
// Keys
// =============================================================================================
struct PrivateKey::Impl {
    SecByteBlock seed{ kPrivateSeedSize };
    SecByteBlock xSecret{ kX };
    SecByteBlock dk{ kDk };
    PublicKey pub;
};

PrivateKey::PrivateKey(const uint8_t seed[kPrivateSeedSize], const std::string& name) : m(std::make_unique<Impl>())
{
    std::memcpy(m->seed.data(), seed, kPrivateSeedSize);
    const SecByteBlock xs = Hkdf(seed, kPrivateSeedSize, nullptr, 0, std::string(kKeyLabel) + "x25519", kX);
    const SecByteBlock coins = Hkdf(seed, kPrivateSeedSize, nullptr, 0, std::string(kKeyLabel) + "ml-kem-768", 64);
    std::memcpy(m->xSecret.data(), xs.data(), kX);
    crypto_x25519_public_key(m->pub.bytes.data(), m->xSecret.data());
    if (chaff_mlkem_keypair_derand(m->pub.bytes.data() + kX, m->dk.data(), coins.data()) != 0)
        throw Error("ML-KEM key generation failed.");
    m->pub.name = CleanName(name);
}

PrivateKey PrivateKey::Generate(const std::string& name)
{
    SecByteBlock seed(kPrivateSeedSize);
    NewNoiseStream()->Generate(seed.data(), seed.size());
    return PrivateKey(seed.data(), name);
}

PrivateKey::~PrivateKey() = default;
PrivateKey::PrivateKey(const PrivateKey& o) : m(std::make_unique<Impl>(*o.m)) {}
PrivateKey& PrivateKey::operator=(const PrivateKey& o)
{
    if (this != &o) m = std::make_unique<Impl>(*o.m);
    return *this;
}
const PublicKey& PrivateKey::Public() const { return m->pub; }
const std::string& PrivateKey::Name() const { return m->pub.name; }

std::string PublicKey::Fingerprint() const
{
    byte d[64];
    CryptoPP::SHA512 h;
    h.Update(reinterpret_cast<const byte*>(kFprLabel), sizeof(kFprLabel) - 1);
    h.Update(bytes.data(), bytes.size());
    h.Final(d);
    // 128 bits read as a number, written in base 7776: six words (77.5 bits), bias below 2^-50.
    byte n[16];
    std::memcpy(n, d, sizeof(n));
    std::string out;
    for (int w = 0; w < 6; ++w) {
        uint32_t rem = 0;
        for (byte& b : n) {
            const uint32_t cur = (rem << 8) | b;
            b = (byte)(cur / (uint32_t)kWordlistSize);
            rem = cur % (uint32_t)kWordlistSize;
        }
        if (!out.empty()) out += ' ';
        out += kWordlist[rem];
    }
    return out;
}

std::string EncodePublicKey(const PublicKey& key)
{
    std::vector<byte> raw(kPubMagic, kPubMagic + sizeof(kPubMagic));
    raw.insert(raw.end(), key.bytes.begin(), key.bytes.end());
    byte d[64];
    CryptoPP::SHA512().CalculateDigest(d, raw.data(), raw.size());
    raw.insert(raw.end(), d, d + 4);

    std::string b64;
    CryptoPP::StringSource(raw.data(), raw.size(), true,
                           new CryptoPP::Base64Encoder(new CryptoPP::StringSink(b64), true, 64));
    std::string out = std::string(kBegin) + "\n";
    const std::string name = CleanName(key.name);
    if (!name.empty()) out += "Name: " + name + "\n";
    out += b64;   // ends with a newline
    if (out.back() != '\n') out += '\n';
    out += std::string(kEnd) + "\n";
    return out;
}

bool DecodePublicKey(const std::string& text, PublicKey& out, std::string* why)
{
    auto fail = [&](const char* msg) { if (why) *why = msg; return false; };
    const size_t b = text.find(kBegin);
    if (b == std::string::npos) return fail("No ChaffVault public key found.");
    const size_t e = text.find(kEnd, b);
    if (e == std::string::npos) return fail("The public key is cut off: its last line is missing.");

    std::string name, body;
    size_t pos = b + sizeof(kBegin) - 1;
    while (pos < e) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos || nl > e) nl = e;
        std::string line = text.substr(pos, nl - pos);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        size_t lead = 0;
        while (lead < line.size() && (line[lead] == ' ' || line[lead] == '\t' || line[lead] == '>')) ++lead;   // quoted email
        line.erase(0, lead);
        if (line.rfind("Name:", 0) == 0) name = line.substr(5);
        else body += line;
        pos = nl + 1;
    }
    for (char c : body)
        if (!(std::isalnum((unsigned char)c) || c == '+' || c == '/' || c == '='))
            return fail("The public key contains characters that do not belong to it.");

    std::string raw;
    CryptoPP::StringSource(body, true, new CryptoPP::Base64Decoder(new CryptoPP::StringSink(raw)));
    if (raw.size() != sizeof(kPubMagic) + kPublicKeySize + 4) return fail("The public key is damaged or incomplete.");
    const byte* r = reinterpret_cast<const byte*>(raw.data());
    if (std::memcmp(r, kPubMagic, sizeof(kPubMagic)) != 0) return fail("This public key was made by a newer version of ChaffVault.");
    byte d[64];
    CryptoPP::SHA512().CalculateDigest(d, r, raw.size() - 4);
    if (std::memcmp(d, r + raw.size() - 4, 4) != 0) return fail("The public key is damaged (its checksum does not match).");

    PublicKey k;
    std::memcpy(k.bytes.data(), r + sizeof(kPubMagic), kPublicKeySize);
    if (chaff_mlkem_check_pk(k.bytes.data() + kX) != 0) return fail("The public key is not valid.");
    byte probe[kX], scalar[kX] = { 9 };
    crypto_x25519(probe, scalar, k.bytes.data());
    crypto_wipe(scalar, sizeof(scalar));
    if (AllZero(probe, kX)) return fail("The public key is not valid.");
    k.name = CleanName(name);
    out = std::move(k);
    return true;
}

std::vector<uint8_t> LockPrivateKey(const PrivateKey& key, const MainPasswords& passwords, Kdf kdf)
{
    std::vector<uint8_t> plain(kKeyMagic, kKeyMagic + sizeof(kKeyMagic));
    plain.insert(plain.end(), key.m->seed.begin(), key.m->seed.end());
    const std::string& name = key.Name();
    plain.push_back((uint8_t)name.size());
    plain.insert(plain.end(), name.begin(), name.end());

    LockOptions opt;
    opt.kdf = kdf;
    opt.compress = false;
    VectorSource src(plain);
    VectorSink sink;
    Lock(src, nullptr, sink, passwords, DecoyPasswords{}, opt);
    CryptoPP::SecureWipeBuffer(plain.data(), plain.size());
    return std::move(sink.bytes);
}

PrivateKey UnlockPrivateKey(const std::vector<uint8_t>& file, const MainPasswords& passwords)
{
    std::vector<uint8_t> plain = Unlock(file, passwords);
    struct Wipe { std::vector<uint8_t>& v; ~Wipe() { CryptoPP::SecureWipeBuffer(v.data(), v.size()); } } wipe{ plain };
    const size_t fixed = sizeof(kKeyMagic) + kPrivateSeedSize + 1;
    if (plain.size() < fixed || std::memcmp(plain.data(), kKeyMagic, sizeof(kKeyMagic)) != 0)
        throw Error("This locked file is not a private key.");
    const size_t nameLen = plain[fixed - 1];
    if (plain.size() != fixed + nameLen) throw Error("This private key is damaged.");
    return PrivateKey(plain.data() + sizeof(kKeyMagic),
                      std::string(reinterpret_cast<const char*>(plain.data() + fixed), nameLen));
}

std::vector<uint8_t> NoiseBytes(size_t n)
{
    std::vector<uint8_t> v(n);
    if (n) NewNoiseStream()->Generate(v.data(), n);
    return v;
}

// =============================================================================================
// Lock and unlock
// =============================================================================================
void LockForRecipients(ByteSource& data, ByteSink& out, const std::vector<PublicKey>& recipients,
                       const LockOptions& opt, Progress* progress)
{
    std::vector<PublicKey> list;
    for (const PublicKey& k : recipients)
        if (std::find(list.begin(), list.end(), k) == list.end()) list.push_back(k);
    if (list.empty()) throw Error("Choose at least one public key to lock the file for.");
    if ((int)list.size() > kMaxRecipients)
        throw Error("A file can be locked for at most " + std::to_string(kMaxRecipients) + " public keys.");
    if (opt.lean) throw Error("A file locked with public keys cannot be hidden in pictures or sounds.");
    if (data.Size() == 0) throw Error("Nothing to lock: the secret data is empty.");

    auto rng = NewNoiseStream();
    // Random order: a slot's position tells nothing about whom it is for.
    for (size_t i = list.size(); i > 1; --i) std::swap(list[i - 1], list[rng->Next32() % (uint32_t)i]);

    SecByteBlock fileKey(kFileKey);
    rng->Generate(fileKey.data(), kFileKey);

    std::vector<byte> slots(list.size() * kRecipientSlotSize);
    for (size_t r = 0; r < list.size(); ++r) {
        const PublicKey& pk = list[r];
        const std::string id = Id(pk);
        byte* slot = slots.data() + r * kRecipientSlotSize;
        byte* hidden = slot;
        byte* ct = slot + kX;
        byte* wrapped = ct + kCt;

        SecByteBlock seed(kX), eph(kX), ss1(kX), ss2(kSs), coins(32);
        rng->Generate(seed.data(), kX);
        crypto_elligator_key_pair(hidden, eph.data(), seed.data());
        crypto_x25519(ss1.data(), eph.data(), pk.bytes.data());
        if (AllZero(ss1.data(), kX)) throw Error("A public key is not valid.");

        rng->Generate(coins.data(), coins.size());
        if (chaff_mlkem_enc_derand(ct, ss2.data(), pk.bytes.data() + kX, coins.data()) != 0)
            throw Error("A public key is not valid.");

        const SecByteBlock sk = SlotKeys(ss1.data(), ss2.data(), hidden, pk, id, ct);
        const SecByteBlock hk = HideKeys(ss1.data(), hidden, id);
        XorStream(ct, kCt, hk.data(), hk.data() + 32);

        std::memset(wrapped, 0, kWrapped);
        std::memcpy(wrapped, fileKey.data(), kFileKey);
        wrapped[kFileKey] = (byte)list.size();
        XorStream(wrapped, kWrapped, sk.data(), sk.data() + 32);
        SlotTag(sk.data() + 48, slot, slot + kX + kCt + kWrapped);
    }
    CheckCancel(progress);
    out.Write(slots.data(), slots.size());

    LockWithKeys(data, out, FileKeys(fileKey), opt, progress);
}

UnlockInfo UnlockWithKey(ByteSource& locked, ByteSink& out, const PrivateKey& key, int noiseHint, Progress* progress)
{
    const uint64_t size = locked.Size();
    const char* notFor = "Unlock failed: the file was not locked for this key, or it is damaged.";
    if (size < kRecipientSlotSize + kSaltSize + kBlockSize) throw Error(notFor);

    const size_t ahead = (size_t)std::min<uint64_t>(size, (uint64_t)kMaxRecipients * kRecipientSlotSize);
    std::vector<byte> head(ahead);
    locked.Read(head.data(), ahead);

    const PublicKey& pk = key.Public();
    const std::string id = Id(pk);
    SecByteBlock fileKey;
    size_t count = 0;
    for (size_t i = 0; i < (size_t)kMaxRecipients && (i + 1) * kRecipientSlotSize <= ahead && !count; ++i) {
        CheckCancel(progress);
        const byte* slot = head.data() + i * kRecipientSlotSize;
        const byte* hidden = slot;

        SecByteBlock eph(kX), ss1(kX), ss2(kSs), ct(kCt);
        crypto_elligator_map(eph.data(), hidden);
        crypto_x25519(ss1.data(), key.m->xSecret.data(), eph.data());
        const SecByteBlock hk = HideKeys(ss1.data(), hidden, id);
        std::memcpy(ct.data(), slot + kX, kCt);
        XorStream(ct.data(), kCt, hk.data(), hk.data() + 32);
        // Implicit rejection: a slot for someone else gives a pseudorandom secret, not an error.
        if (chaff_mlkem_dec(ss2.data(), ct.data(), key.m->dk.data()) != 0) continue;

        const SecByteBlock sk = SlotKeys(ss1.data(), ss2.data(), hidden, pk, id, ct.data());
        byte tag[kTag];
        SlotTag(sk.data() + 48, slot, tag);
        if (!CryptoPP::VerifyBufsEqual(tag, slot + kX + kCt + kWrapped, kTag)) continue;

        SecByteBlock wrapped(kWrapped);
        std::memcpy(wrapped.data(), slot + kX + kCt, kWrapped);
        XorStream(wrapped.data(), kWrapped, sk.data(), sk.data() + 32);
        const size_t n = wrapped[kFileKey];
        if (n <= i || n > (size_t)kMaxRecipients || !AllZero(wrapped.data() + kFileKey + 1, kWrapped - kFileKey - 1))
            throw Error("Unlock failed: the file is damaged (bad recipient slot).");
        fileKey.Assign(wrapped.data(), kFileKey);
        count = n;
    }
    if (!count) throw Error(notFor);

    const size_t start = count * kRecipientSlotSize;
    if (start > ahead) throw Error("Unlock failed: the file is damaged (bad recipient slot).");
    BodySource body(std::vector<byte>(head.begin() + (ptrdiff_t)start, head.end()), locked, size - start);
    return UnlockWithKeys(body, out, FileKeys(fileKey), noiseHint, progress);
}

// =============================================================================================
// A secret for one public key (volumes' public-key slots)
// =============================================================================================
namespace detail {

std::string PublicKeyId(const PublicKey& pk) { return Id(pk); }

void SealForPublicKey(const PublicKey& pk, const byte secret[kFileKey], const char* label, byte* slot, KeyStream& rng)
{
    const std::string id = Id(pk);
    byte* hidden = slot;
    byte* ct = slot + kX;
    byte* wrapped = ct + kCt;
    SecByteBlock seed(kX), eph(kX), ss1(kX), ss2(kSs), coins(32);
    rng.Generate(seed.data(), kX);
    crypto_elligator_key_pair(hidden, eph.data(), seed.data());
    crypto_x25519(ss1.data(), eph.data(), pk.bytes.data());
    if (AllZero(ss1.data(), kX)) throw Error("The public key is not valid.");
    rng.Generate(coins.data(), coins.size());
    if (chaff_mlkem_enc_derand(ct, ss2.data(), pk.bytes.data() + kX, coins.data()) != 0) throw Error("The public key is not valid.");
    const SecByteBlock sk = SlotKeys(ss1.data(), ss2.data(), hidden, pk, id, ct, label);
    const SecByteBlock hk = HideKeys(ss1.data(), hidden, id, label);
    XorStream(ct, kCt, hk.data(), hk.data() + 32);
    std::memset(wrapped, 0, kWrapped);
    std::memcpy(wrapped, secret, kFileKey);
    XorStream(wrapped, kWrapped, sk.data(), sk.data() + 32);
    SlotTag(sk.data() + 48, slot, slot + kX + kCt + kWrapped);
}

bool OpenWithPrivateKey(const PrivateKey& key, const byte* slot, const char* label, SecByteBlock& secret)
{
    const PublicKey& pk = key.Public();
    const std::string id = Id(pk);
    const byte* hidden = slot;
    SecByteBlock eph(kX), ss1(kX), ss2(kSs), ct(kCt);
    crypto_elligator_map(eph.data(), hidden);
    crypto_x25519(ss1.data(), key.m->xSecret.data(), eph.data());
    const SecByteBlock hk = HideKeys(ss1.data(), hidden, id, label);
    std::memcpy(ct.data(), slot + kX, kCt);
    XorStream(ct.data(), kCt, hk.data(), hk.data() + 32);
    if (chaff_mlkem_dec(ss2.data(), ct.data(), key.m->dk.data()) != 0) return false;
    const SecByteBlock sk = SlotKeys(ss1.data(), ss2.data(), hidden, pk, id, ct.data(), label);
    byte tag[kTag];
    SlotTag(sk.data() + 48, slot, tag);
    if (!CryptoPP::VerifyBufsEqual(tag, slot + kX + kCt + kWrapped, kTag)) return false;
    SecByteBlock wrapped(kWrapped);
    std::memcpy(wrapped.data(), slot + kX + kCt, kWrapped);
    XorStream(wrapped.data(), kWrapped, sk.data(), sk.data() + 32);
    if (!AllZero(wrapped.data() + kFileKey, kWrapped - kFileKey)) return false;
    secret.Assign(wrapped.data(), kFileKey);
    return true;
}

} // namespace detail

} // namespace chaff
