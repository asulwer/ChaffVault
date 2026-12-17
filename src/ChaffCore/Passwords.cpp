#include "Internal.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "blake2.h"
#include "hkdf.h"
#include "misc.h"
#include "sha.h"

namespace chaff {

// =============================================================================================
// Hamming distance
// =============================================================================================
double HammingPercent(const std::string& x, const std::string& y)
{
    const size_t n = std::max(x.size(), y.size());
    if (n == 0) return 0.0;
    size_t bits = 0;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char a = i < x.size() ? (unsigned char)x[i] : 0;
        const unsigned char b = i < y.size() ? (unsigned char)y[i] : 0;
        bits += (size_t)std::popcount((unsigned)(a ^ b));
    }
    return 100.0 * (double)bits / (double)(8 * n);
}

// =============================================================================================
// Strength estimate
// =============================================================================================
namespace {

const char* const kCommonWords[] = {
    "password", "passwd", "pass", "qwerty", "letmein", "welcome", "admin", "login", "dragon",
    "monkey", "master", "shadow", "sunshine", "princess", "football", "baseball", "soccer",
    "hockey", "iloveyou", "love", "secret", "hello", "test", "guest", "root", "user", "summer",
    "winter", "spring", "autumn", "freedom", "whatever", "trustno", "starwars", "superman",
    "batman", "michael", "jordan", "charlie", "computer", "internet", "cookie", "ninja",
    "mustang", "access", "flower", "hunter", "killer", "banana", "orange", "apple", "pepper",
    "ginger", "cheese", "chocolate", "money", "jesus", "matrix", "abc", "chaffvault", "crypto",
    "private", "default", "changeme", "london", "berlin", "paris", "america", "blink", "angel",
};

const char* const kKeyboardRows[] = { "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890" };

char LeetNormalize(char c)
{
    switch (c) {
    case '0': return 'o';
    case '1': return 'i';
    case '3': return 'e';
    case '4': return 'a';
    case '5': return 's';
    case '7': return 't';
    case '@': return 'a';
    case '$': return 's';
    case '!': return 'i';
    default:  return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
}

int KeyboardPos(char c, int& row)
{
    for (int r = 0; r < 4; ++r) {
        const char* p = std::strchr(kKeyboardRows[r], c);
        if (p && c) { row = r; return (int)(p - kKeyboardRows[r]); }
    }
    return -1;
}

} // namespace

Strength StrengthFromBits(double bits)
{
    Strength s;
    s.bits = bits;
    // "Strong" starts at the minimum required to lock (kMinMainSetBits).
    if (bits < 28)                   { s.level = 0; s.label = "Very weak"; }
    else if (bits < 50)              { s.level = 1; s.label = "Weak"; }
    else if (bits < kMinMainSetBits) { s.level = 2; s.label = "Fair"; }
    else if (bits < 90)              { s.level = 3; s.label = "Strong"; }
    else                             { s.level = 4; s.label = "Very strong"; }
    return s;
}

Strength EstimateStrength(const std::string& pw)
{
    const size_t n = pw.size();
    if (n == 0) return StrengthFromBits(0.0);

    bool lower = false, upper = false, digit = false, symbol = false, high = false;
    for (unsigned char c : pw) {
        if (c >= 'a' && c <= 'z') lower = true;
        else if (c >= 'A' && c <= 'Z') upper = true;
        else if (c >= '0' && c <= '9') digit = true;
        else if (c >= 0x80) high = true;
        else symbol = true;
    }
    const double pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (high ? 128 : 0);
    const double perChar = std::log2(pool < 2 ? 2 : pool);

    std::string s(n, '\0');
    std::string lowerOnly(n, '\0');
    for (size_t i = 0; i < n; ++i) {
        s[i] = LeetNormalize(pw[i]);
        lowerOnly[i] = (pw[i] >= 'A' && pw[i] <= 'Z') ? (char)(pw[i] - 'A' + 'a') : pw[i];
    }

    std::vector<bool> weak(n, false);
    double extra = 0.0;

    for (size_t i = 1; i < n; ++i) {
        // Repeats: "aaaa"
        if (lowerOnly[i] == lowerOnly[i - 1]) weak[i] = true;
        // Sequences: "abcd", "4321"
        if (i >= 2) {
            const int d1 = (unsigned char)lowerOnly[i] - (unsigned char)lowerOnly[i - 1];
            const int d2 = (unsigned char)lowerOnly[i - 1] - (unsigned char)lowerOnly[i - 2];
            if (d1 == d2 && (d1 == 1 || d1 == -1)) { weak[i] = true; weak[i - 1] = true; }
        }
        // Keyboard walks: "qwer", "asdf", "7890"
        if (i >= 2) {
            int r0 = -1, r1 = -2, r2 = -3;
            const int p0 = KeyboardPos(lowerOnly[i - 2], r0);
            const int p1 = KeyboardPos(lowerOnly[i - 1], r1);
            const int p2 = KeyboardPos(lowerOnly[i], r2);
            if (p0 >= 0 && p1 >= 0 && p2 >= 0 && r0 == r1 && r1 == r2 && p1 - p0 == p2 - p1 && (p1 - p0 == 1 || p1 - p0 == -1)) {
                weak[i] = true; weak[i - 1] = true;
            }
        }
    }

    // Years 1900..2039
    for (size_t i = 0; i + 4 <= n; ++i) {
        const std::string y = pw.substr(i, 4);
        if (std::all_of(y.begin(), y.end(), [](char c) { return c >= '0' && c <= '9'; })) {
            const int v = std::atoi(y.c_str());
            if (v >= 1900 && v <= 2039) {
                for (size_t k = i; k < i + 4; ++k) weak[k] = true;
                extra += 7.0;
                i += 3;
            }
        }
    }

    // Common words (leet-normalized, case-insensitive)
    for (const char* w : kCommonWords) {
        const size_t wl = std::strlen(w);
        for (size_t pos = s.find(w); pos != std::string::npos; pos = s.find(w, pos + 1)) {
            bool fresh = false;
            for (size_t k = pos; k < pos + wl; ++k) { fresh = fresh || !weak[k]; weak[k] = true; }
            if (fresh) extra += 10.0;
        }
    }

    double bits = extra;
    for (size_t i = 0; i < n; ++i) bits += weak[i] ? 1.0 : perChar;
    return StrengthFromBits(bits);
}

// =============================================================================================
// Checks
// =============================================================================================
namespace {

int Pct(double v) { return (int)std::floor(v); }

bool LengthOk(const std::string& s)
{
    return s.size() >= kMinPasswordLen && s.size() <= kMaxPasswordLen;
}

std::string HammingDetail(const std::string& a, const std::string& b, const std::string& c)
{
    char buf[128];
    std::snprintf(buf, sizeof(buf), "H(A,B | A,C | B,C) = (%d%%, %d%%, %d%%)",
                  Pct(HammingPercent(a, b)), Pct(HammingPercent(a, c)), Pct(HammingPercent(b, c)));
    return buf;
}

bool CheckTriple(const char* prefix, const std::string& a, const std::string& b, const std::string& c,
                 bool enB, bool enC, CheckResult& r)
{
    const std::string p = prefix;
    if (!LengthOk(a)) { r.message = p + ": " + p + "_A length must be 8..256"; return false; }
    if (enB && !LengthOk(b)) { r.message = p + ": " + p + "_B length must be 8..256"; return false; }
    if (enC && !LengthOk(c)) { r.message = p + ": " + p + "_C length must be 8..256"; return false; }

    if (enB && HammingPercent(a, b) < kMinHammingPct) { r.message = p + ": " + p + "_A too similar to " + p + "_B"; return false; }
    if (enC && HammingPercent(a, c) < kMinHammingPct) { r.message = p + ": " + p + "_A too similar to " + p + "_C"; return false; }
    if (enB && enC && HammingPercent(b, c) < kMinHammingPct) { r.message = p + ": " + p + "_B too similar to " + p + "_C"; return false; }
    return true;
}

// Sum of the strengths of the passwords that are actually independent.
double SetBits(const std::vector<const std::string*>& distinct)
{
    double bits = 0.0;
    for (size_t i = 0; i < distinct.size(); ++i) {
        bool independent = true;
        for (size_t j = 0; j < i; ++j)
            if (HammingPercent(*distinct[i], *distinct[j]) < kMinHammingPct) independent = false;
        if (independent) bits += EstimateStrength(*distinct[i]).bits;
    }
    return bits;
}

} // namespace

CheckResult CheckMainPasswords(const MainPasswords& m)
{
    CheckResult r;
    r.detail = (!m.enableB && !m.enableC) ? (m.enableD ? "A = B = C" : "A = B = C = D")
                                           : HammingDetail(m.EffA(), m.EffB(), m.EffC());

    std::vector<const std::string*> distinct = { &m.a };
    if (m.enableB) distinct.push_back(&m.b);
    if (m.enableC) distinct.push_back(&m.c);
    if (m.enableD) distinct.push_back(&m.d);
    const double keyfileBits = m.keyfile.empty() ? 0.0 : KeyfileBits(m.keyfileSize);
    r.setBits = SetBits(distinct) + std::max(keyfileBits, m.hardwareKey.empty() ? 0.0 : kKeyfileBits);

    if (!CheckTriple("Main", m.a, m.b, m.c, m.enableB, m.enableC, r)) return r;
    if (!m.backupHardwareKey.empty() && m.hardwareKey.empty()) {
        r.message = "Main: a backup key needs the security key too";
        return r;
    }
    if (!m.keyfile.empty() && m.keyfileSize > 0 && m.keyfileSize < kMinKeyfileSize) {
        r.message = "Main: keyfile too small (" + std::to_string(m.keyfileSize) + " bytes, at least " +
                    std::to_string(kMinKeyfileSize) + " are needed to lock)";
        return r;
    }
    if (m.enableD && !LengthOk(m.d)) { r.message = "Main: Main_D length must be 8..256"; return r; }
    if (r.setBits < kMinMainSetBits) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "Main: passwords too weak (%d of %d bits), add length or passwords",
                      (int)r.setBits, (int)kMinMainSetBits);
        r.message = buf;
        return r;
    }

    r.ok = true;
    r.message = "Main: ok";
    return r;
}

CheckResult CheckDecoyPasswords(const DecoyPasswords& d, const MainPasswords& m)
{
    CheckResult r;
    if (!d.enabled) {
        r.ok = true;
        r.detail = "Disabled";
        r.message = "Decoy: disabled";
        return r;
    }

    const std::string& a = d.EffA();
    const std::string& b = d.EffB();
    const std::string& c = d.EffC();
    r.detail = (!d.enableB && !d.enableC) ? "A = B = C" : HammingDetail(a, b, c);
    std::vector<const std::string*> distinct = { &d.a };
    if (d.enableB) distinct.push_back(&d.b);
    if (d.enableC) distinct.push_back(&d.c);
    r.setBits = SetBits(distinct);

    if (!CheckTriple("Decoy", d.a, d.b, d.c, d.enableB, d.enableC, r)) return r;

    if (a == m.EffA()) { r.message = "Decoy: Main_A = Decoy_A"; return r; }
    if (b == m.EffB()) { r.message = m.enableB ? "Decoy: Main_B = Decoy_B" : "Decoy: Main_A = Decoy_B"; return r; }
    if (c == m.EffC()) { r.message = m.enableC ? "Decoy: Main_C = Decoy_C" : "Decoy: Main_A = Decoy_C"; return r; }

    // Main_D (whitening) is shared by main and decoy data. If it were disabled it would be
    // Main_A, and unlocking the decoy under coercion would reveal Main_A.
    if (!m.enableD) { r.message = "Decoy: enable Main_D, it is shared with the decoy"; return r; }
    if (m.EffD() == m.EffA()) { r.message = "Decoy: Main_D must differ from Main_A"; return r; }

    r.ok = true;
    r.message = "Decoy: ok";
    return r;
}

CheckResult CheckUnlockPasswords(const MainPasswords& m)
{
    CheckResult r;
    auto present = [](const std::string& s) { return !s.empty() && s.size() <= kMaxPasswordLen; };
    if (!present(m.a)) { r.message = "Main: enter Main_A"; return r; }
    if (m.enableB && !present(m.b)) { r.message = "Main: enter Main_B or disable it"; return r; }
    if (m.enableC && !present(m.c)) { r.message = "Main: enter Main_C or disable it"; return r; }
    if (m.enableD && !present(m.d)) { r.message = "Main: enter Main_D or disable it"; return r; }
    r.ok = true;
    r.message = "Main: ok";
    return r;
}

// =============================================================================================
// Generator / keyfile
// =============================================================================================
std::string GeneratePassword(size_t length)
{
    static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    constexpr unsigned kCount = 62;
    constexpr unsigned kLimit = 256 - (256 % kCount); // rejection sampling, no modulo bias
    auto rng = detail::NewNoiseStream();
    std::string out;
    out.reserve(length);
    while (out.size() < length) {
        const unsigned b = rng->NextByte();
        if (b < kLimit) out += kAlphabet[b % kCount];
    }
    return out;
}

std::string GeneratePassphrase(int words)
{
    auto rng = detail::NewNoiseStream();
    constexpr uint32_t kLimit = 65536u - (65536u % (uint32_t)detail::kWordlistSize); // no modulo bias
    std::string out;
    for (int i = 0; i < words;) {
        const uint32_t r = rng->Next32() & 0xFFFFu;
        if (r >= kLimit) continue;
        if (!out.empty()) out += ' ';
        out += detail::kWordlist[r % detail::kWordlistSize];
        ++i;
    }
    return out;
}

double PassphraseBits(int words)
{
    return words * std::log2((double)detail::kWordlistSize);
}

double KeyfileBits(uint64_t size)
{
    // A file cannot hold more unpredictability than its bits; most hold far less, which the warning
    // in the app (and the documentation) points out.
    if (size == 0 || size >= (uint64_t)(kKeyfileBits / 8)) return kKeyfileBits;
    return 8.0 * (double)size;
}

std::vector<uint8_t> GenerateKeyfile()
{
    auto rng = detail::NewNoiseStream();
    std::vector<uint8_t> out(kKeyfileSize);
    for (uint8_t& b : out) b = rng->NextByte();
    return out;
}

namespace {
// Frozen label bytes: changing them would make every keyfile-protected container unreadable.
const char kKeyfileLabel[] = "MOBF3/keyfile";

void StartKeyfileHash(CryptoPP::SHA512& h)
{
    h.Update(reinterpret_cast<const CryptoPP::byte*>(kKeyfileLabel), sizeof(kKeyfileLabel) - 1);
}

std::vector<uint8_t> FinishKeyfileHash(CryptoPP::SHA512& h)
{
    std::vector<uint8_t> d(CryptoPP::SHA512::DIGESTSIZE);
    h.Final(d.data());
    return d;
}
} // namespace

namespace {
// Frozen labels: changing them would make every container locked with a security key unreadable.
const char kHardwarePrfLabel[] = "ChaffVault hardware key v1";
const char kHardwareDigestLabel[] = "ChaffVault hardware key v1/answer";
const char kKeyfileAndHardwareLabel[] = "ChaffVault keyfile + hardware key v1";

std::vector<uint8_t> Sha512Of(std::initializer_list<std::pair<const void*, size_t>> parts)
{
    CryptoPP::SHA512 h;
    for (const auto& p : parts) h.Update(static_cast<const CryptoPP::byte*>(p.first), p.second);
    std::vector<uint8_t> d(CryptoPP::SHA512::DIGESTSIZE);
    h.Final(d.data());
    return d;
}
} // namespace

std::vector<uint8_t> HardwareKeyPrfInput()
{
    std::vector<uint8_t> d(CryptoPP::SHA256::DIGESTSIZE);
    CryptoPP::SHA256().CalculateDigest(d.data(), reinterpret_cast<const CryptoPP::byte*>(kHardwarePrfLabel),
                                       sizeof(kHardwarePrfLabel) - 1);
    return d;
}

std::vector<uint8_t> HardwareKeySalt(const std::vector<uint8_t>& prfInput)
{
    static const char kPrf[] = "WebAuthn PRF";   // includes the 0x00 separator
    CryptoPP::SHA256 h;
    h.Update(reinterpret_cast<const CryptoPP::byte*>(kPrf), sizeof(kPrf));
    h.Update(prfInput.data(), prfInput.size());
    std::vector<uint8_t> d(CryptoPP::SHA256::DIGESTSIZE);
    h.Final(d.data());
    return d;
}

std::vector<uint8_t> HardwareKeyDigest(const uint8_t secret[kHardwareSecretSize])
{
    return Sha512Of({ { kHardwareDigestLabel, sizeof(kHardwareDigestLabel) - 1 }, { secret, kHardwareSecretSize } });
}

const char* const kSameBackupKeyMessage =
    "The backup key is the same security key: touch your other key when asked for the backup key.";

namespace detail {
namespace {
// Frozen label: changing it would make every file locked with a backup key unreadable.
const char kKeySlotLabel[] = "ChaffVault backup key slot v1";
constexpr size_t kSlotNonce = 32, kSlotSecret = 64, kSlotTag = 32;
static_assert(kKeySlotSize == kSlotNonce + kSlotSecret + kSlotTag, "key slot layout");

// A security key digest that was read (the app's placeholder is all zeros).
bool IsKeyDigest(const std::vector<uint8_t>& d)
{
    return d.size() == CryptoPP::SHA512::DIGESTSIZE &&
           !std::all_of(d.begin(), d.end(), [](uint8_t b) { return b == 0; });
}

// Encryption key (32) || IV (16) || MAC key (64) of a slot, from the key's digest and the slot's nonce.
SecByteBlock KeySlotKeys(const std::vector<uint8_t>& digest, const byte* nonce)
{
    SecByteBlock out(32 + 16 + 64);
    CryptoPP::HKDF<CryptoPP::SHA512> kdf;
    kdf.DeriveKey(out, out.size(), digest.data(), digest.size(), nonce, kSlotNonce,
                  reinterpret_cast<const byte*>(kKeySlotLabel), sizeof(kKeySlotLabel) - 1);
    return out;
}

void KeySlotTag(const byte* macKey64, const byte* slot, byte out[kSlotTag])
{
    CryptoPP::BLAKE2b mac(macKey64, 64, nullptr, 0, nullptr, 0, false, (unsigned int)kSlotTag);
    mac.Update(slot, kSlotNonce + kSlotSecret);
    mac.Final(out);
}

void XorKeyStream(byte* p, size_t n, const SecByteBlock& keys)
{
    SecByteBlock ks(n);
    KeyStream s(keys.data(), keys.data() + 32);
    s.Generate(ks.data(), n);
    for (size_t i = 0; i < n; ++i) p[i] ^= ks[i];
}
} // namespace

std::vector<uint8_t> KeyMaterial(const MainPasswords& m, const SecByteBlock* fileSecret)
{
    if (m.hardwareKey.empty()) return m.keyfile;
    if (!IsKeyDigest(m.hardwareKey)) throw Error("The security key was not read.");
    const std::vector<uint8_t> hw = fileSecret ? std::vector<uint8_t>(fileSecret->begin(), fileSecret->end())
                                               : m.hardwareKey;
    if (m.keyfile.empty()) return hw;
    return Sha512Of({ { kKeyfileAndHardwareLabel, sizeof(kKeyfileAndHardwareLabel) - 1 },
                      { m.keyfile.data(), m.keyfile.size() }, { hw.data(), hw.size() } });
}

SecByteBlock MakeKeySlots(const MainPasswords& m, KeyStream& rng, std::vector<byte>& slots)
{
    if (!IsKeyDigest(m.hardwareKey)) throw Error("The security key was not read.");
    if (!IsKeyDigest(m.backupHardwareKey)) throw Error("The backup security key was not read.");
    if (CryptoPP::VerifyBufsEqual(m.hardwareKey.data(), m.backupHardwareKey.data(), m.hardwareKey.size()))
        throw Error(kSameBackupKeyMessage);
    SecByteBlock secret(kSlotSecret);
    rng.Generate(secret.data(), secret.size());
    // Random order: a slot's position tells nothing about which key it is for.
    const std::vector<uint8_t>* keys[kKeySlots] = { &m.hardwareKey, &m.backupHardwareKey };
    if (rng.Next32() & 1) std::swap(keys[0], keys[1]);
    slots.assign(kKeySlots * kKeySlotSize, 0);
    for (int i = 0; i < kKeySlots; ++i) {
        byte* s = slots.data() + (size_t)i * kKeySlotSize;
        rng.Generate(s, kSlotNonce);
        const SecByteBlock k = KeySlotKeys(*keys[i], s);
        std::memcpy(s + kSlotNonce, secret.data(), kSlotSecret);
        XorKeyStream(s + kSlotNonce, kSlotSecret, k);
        KeySlotTag(k.data() + 48, s, s + kSlotNonce + kSlotSecret);
    }
    return secret;
}

bool OpenKeySlots(ByteSource& locked, const std::vector<uint8_t>& digest, SecByteBlock& fileSecret)
{
    if (!IsKeyDigest(digest)) return false;
    const uint64_t size = locked.Size();
    const size_t n = kKeySlots * kKeySlotSize;
    if (size < n) return false;
    std::vector<byte> slots(n);
    if (!locked.ReadAt(size - n, slots.data(), n)) return false;
    for (int i = 0; i < kKeySlots; ++i) {
        const byte* s = slots.data() + (size_t)i * kKeySlotSize;
        const SecByteBlock k = KeySlotKeys(digest, s);
        byte tag[kSlotTag];
        KeySlotTag(k.data() + 48, s, tag);
        if (!CryptoPP::VerifyBufsEqual(tag, s + kSlotNonce + kSlotSecret, kSlotTag)) continue;
        fileSecret.New(kSlotSecret);
        std::memcpy(fileSecret.data(), s + kSlotNonce, kSlotSecret);
        XorKeyStream(fileSecret.data(), kSlotSecret, k);
        return true;
    }
    return false;
}
} // namespace detail

std::vector<uint8_t> KeyfileDigest(const std::vector<uint8_t>& content)
{
    CryptoPP::SHA512 h;
    StartKeyfileHash(h);
    h.Update(content.data(), content.size());
    return FinishKeyfileHash(h);
}

std::vector<uint8_t> KeyfileDigest(ByteSource& content, Progress* progress)
{
    CryptoPP::SHA512 h;
    StartKeyfileHash(h);
    const uint64_t total = content.Size();
    CryptoPP::SecByteBlock buf(1 << 20);
    for (uint64_t done = 0; done < total;) {
        const size_t n = (size_t)std::min<uint64_t>(buf.size(), total - done);
        content.Read(buf.data(), n);
        h.Update(buf.data(), n);
        done += n;
        detail::Report(progress, "Reading the keyfile", (double)done / (double)total);
    }
    return FinishKeyfileHash(h);
}

} // namespace chaff
