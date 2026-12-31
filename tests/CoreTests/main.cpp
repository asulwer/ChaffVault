// ChaffCore (ChaffVault engine) self tests: layers, cipher suites, password rules, round trips, decoy
// deniability, segmentation/streaming, versions, golden files, failure modes, sizes, statistics.
#define _CRT_SECURE_NO_WARNINGS   // plain fopen for the golden files
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

#include <fstream>

#include "ChaffCore.h"
#include "Internal.h"

#include "chacha.h"
#include "filters.h"
#include "zlib.h"
#include "cpu.h"
#include "hmac.h"
#include "osrng.h"
#include "sha.h"
#include "xed25519.h"

extern "C" {
#include "monocypher.h"
}

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <random>
#include <string>
#include <utility>
#include <vector>

using namespace chaff;

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond) do { ++g_checks; if (!(cond)) { ++g_failures; std::printf("  FAILED: %s (line %d)\n", #cond, __LINE__); } } while (0)

static std::vector<uint8_t> RandomBytes(size_t n, uint32_t seed)
{
    std::mt19937 rng(seed);
    std::vector<uint8_t> v(n);
    for (auto& b : v) b = (uint8_t)rng();
    return v;
}

static MainPasswords GoodMain()
{
    MainPasswords m;
    m.a = "some_crypt_a"; m.b = "another_crypt_b"; m.c = "scramble_c"; m.d = "whiten_d";
    m.enableB = m.enableC = m.enableD = true;
    return m;
}

static DecoyPasswords GoodDecoy()
{
    DecoyPasswords d;
    d.enabled = true;
    d.a = "12345678"; d.b = "qwertyui"; d.c = "zxcvbnm,";
    d.enableB = d.enableC = true;
    return d;
}

static MainPasswords AsDecoy(const DecoyPasswords& decoy, const MainPasswords& main)
{
    MainPasswords p;
    p.a = decoy.a; p.b = decoy.b; p.c = decoy.c; p.d = main.d;
    p.enableB = decoy.enableB; p.enableC = decoy.enableC; p.enableD = true;
    return p;
}

static LockOptions Opt(int noise)
{
    LockOptions o;
    o.noiseIndex = noise;
    return o;
}

static CipherSuite Suite(int a, int b = 0, int c = 0)
{
    CipherSuite s;
    s.layers = { a, b, c };
    return s;
}

static bool UnlockFails(const std::vector<uint8_t>& locked, const MainPasswords& p, int noise)
{
    try { Unlock(locked, p, noise); return false; }
    catch (const Error&) { return true; }
}

static double ChiSquareOf(const std::vector<uint8_t>& v)
{
    uint64_t h[256] = {};
    for (uint8_t b : v) ++h[b];
    const double e = v.size() / 256.0;
    double chi = 0;
    for (int i = 0; i < 256; ++i) chi += (h[i] - e) * (h[i] - e) / e;
    return chi;
}

// Temporarily makes a test format the newest one (small segments etc.).
struct ScopedFormat {
    explicit ScopedFormat(detail::FormatSpec f) { detail::Formats().insert(detail::Formats().begin(), f); }
    ~ScopedFormat() { detail::Formats().erase(detail::Formats().begin()); }
};

// ---------------------------------------------------------------------------------------------
static void TestLayers()
{
    using namespace chaff::detail;
    std::printf("[layers]\n");
    byte salt[kSaltSize] = { 1, 2, 3 };
    SecByteBlock master(64);
    for (int i = 0; i < 64; ++i) master[i] = (byte)(i * 3 + 1);
    const StreamKeys k = ExpandStreamKeys(master, salt, Formats().front());

    for (size_t len : { (size_t)288, (size_t)100000 }) {
        std::vector<byte> orig(len);
        for (size_t i = 0; i < len; ++i) orig[i] = (byte)(i * 31 + 7);

        auto s = orig;
        Scramble(s.data(), len, k, 0, false, nullptr, "", 0, 1);
        CHECK(s != orig);
        auto s1 = orig;
        Scramble(s1.data(), len, k, 1, false, nullptr, "", 0, 1);
        CHECK(s1 != s);                           // each segment has its own permutation
        Scramble(s.data(), len, k, 0, true, nullptr, "", 0, 1);
        CHECK(s == orig);

        // Every cipher alone, and split processing equals one-shot processing.
        for (const CipherInfo& c : AvailableCiphers()) {
            auto x = orig, y = orig;
            { Cascade e(Suite(c.id), k, salt, Formats().front()); e.Process(x.data(), len); }
            CHECK(x != orig);
            { Cascade e(Suite(c.id), k, salt, Formats().front()); e.Process(y.data(), 100); e.Process(y.data() + 100, len - 100); }
            CHECK(x == y);
            { Cascade dcr(Suite(c.id), k, salt, Formats().front()); dcr.Process(x.data(), len); }
            if (x != orig) std::printf("  cipher %s does not round trip\n", c.name);
            CHECK(x == orig);
        }
        // Layer order matters for the keys (a different slot gives a different keystream).
        auto p = orig, q = orig;
        { Cascade e(Suite(1, 2), k, salt, Formats().front()); e.Process(p.data(), len); }
        { Cascade e(Suite(2, 1), k, salt, Formats().front()); e.Process(q.data(), len); }
        CHECK(p != q);
    }

    // Frozen keystreams of every cipher (first 16 bytes of the SHA-512 of 4 KiB of zeros): a change
    // to a cipher's key or IV size, or to its mode, would make the files locked with it unreadable.
    {
        std::string got;
        for (const CipherInfo& c : AvailableCiphers()) {
            std::vector<byte> z(4096, 0);
            Cascade e(Suite(c.id), k, salt, Formats().front());
            e.Process(z.data(), z.size());
            byte h[64];
            CryptoPP::SHA512().CalculateDigest(h, z.data(), z.size());
            char hex[33];
            for (int i = 0; i < 16; ++i) std::snprintf(hex + 2 * i, 3, "%02x", h[i]);
            got += std::to_string(c.id) + ":" + hex + "\n";
        }
        static const char kFrozen[] =
            "1:332d77c24d5690ac6584751ee0f7337e\n"
            "2:a7da4c8ac0122dec3aaea573e9d5d6c5\n"
            "3:72f6cc73fad73a2b03f950a86853af6b\n"
            "4:45ea7bd147582a15a2d82fe27f86a77f\n"
            "5:4ca183db1fe40a501aabed3d118da4d0\n"
            "6:5d96f20febb1a9d3aa0c6cd6b844aa3e\n"
            "7:2028f8a899e3a2000b1eaf1c3671ff57\n"
            "8:2818a942945eddd71441e534380fded4\n"
            "9:8efbf04c7dde58e81bd6f763b0712355\n"
            "10:4f18c42e7da27a8c4872782db25b3591\n"
            "11:84938b7b63e1009e313e37d18bdf6d52\n";
        if (got != kFrozen) std::printf("  keystreams:\n%s", got.c_str());
        CHECK(got == kFrozen);
    }

    // Descriptor
    byte desc[kDescriptorSize];
    const CipherSuite s3 = Suite(3, 8, 4);
    EncodeDescriptor(s3, k, desc);
    CipherSuite back;
    CHECK(DecodeDescriptor(desc, k, back) && back == s3);
    desc[5] ^= 1;
    CHECK(!DecodeDescriptor(desc, k, back));

    KeyStream w1(k.scrambleKey.data(), k.scrambleIv.data()), w2(k.scrambleKey.data(), k.scrambleIv.data());
    uint16_t p1[kBlockSize], p2[kBlockSize];
    NextBlockPermutation(w1, p1);
    NextBlockPermutation(w2, p2);
    CHECK(std::memcmp(p1, p2, sizeof(p1)) == 0);
    bool seen[kBlockSize] = {};
    for (uint16_t v : p1) seen[v] = true;
    bool all = true;
    for (bool b : seen) all = all && b;
    CHECK(all);

    const auto base = DeriveSetMaster(Formats().front(), salt, "a1", "b1", "c1", "d1", {});
    CHECK(base != DeriveSetMaster(Formats().front(), salt, "a2", "b1", "c1", "d1", {}));
    CHECK(base != DeriveSetMaster(Formats().front(), salt, "a1", "b1", "c1", "d2", {}));
    CHECK(base != DeriveSetMaster(Formats().front(), salt, "a1", "b1", "c1", "d1", { 1 }));
    CHECK(base != DeriveSetMaster(Formats().front(), salt, "a1b", "1", "c1", "d1", {}));
}

// The random stream: AES-256-CTR XOR XChaCha20, each with its own key, however it is read.
static void TestNoiseStream()
{
    std::printf("[random stream]\n");
    using chaff::detail::KeyStream;
    using chaff::detail::NewNoiseStream;
    using CryptoPP::byte;
    byte key[32 + 16 + 32 + 24];
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = (byte)(i * 7 + 3);
    const size_t n = 300'000;
    std::vector<byte> aes(n), both(n), expect(n, 0);
    KeyStream(key, key + 32).Generate(aes.data(), n);
    CryptoPP::XChaCha20::Encryption x;
    x.SetKeyWithIV(key + 48, 32, key + 80, 24);
    x.ProcessData(expect.data(), expect.data(), n);
    CHECK(aes != expect);
    for (size_t i = 0; i < n; ++i) expect[i] ^= aes[i];
    KeyStream(key, key + 32, key + 48, key + 80).Generate(both.data(), n);
    CHECK(both == expect);
    // In pieces, across the internal buffer and past it: the two ciphers stay in step.
    KeyStream s(key, key + 32, key + 48, key + 80);
    std::vector<byte> pieces;
    const size_t sizes[] = { 1, 3, 64, 1000, 65'535, 65'536, 65'537, 7, 100'000 };
    KeyStream a(key, key + 32);
    std::vector<byte> aesPieces;
    for (size_t len : sizes) {
        std::vector<byte> p(len), q(len);
        pieces.push_back(s.NextByte());
        aesPieces.push_back(a.NextByte());
        s.Generate(p.data(), len);
        a.Generate(q.data(), len);
        pieces.insert(pieces.end(), p.begin(), p.end());
        aesPieces.insert(aesPieces.end(), q.begin(), q.end());
    }
    // Reads take from the buffer or straight from the ciphers, alike for AES alone and for the pair: what
    // is left without AES must be the XChaCha20 stream from the same place.
    std::vector<byte> xs(1 << 20, 0);
    CryptoPP::XChaCha20::Encryption x2;
    x2.SetKeyWithIV(key + 48, 32, key + 80, 24);
    x2.ProcessData(xs.data(), xs.data(), xs.size());
    std::vector<byte> as(1 << 20);
    KeyStream(key, key + 32).Generate(as.data(), as.size());
    size_t found = 0, total = 0;
    for (size_t i = 0; i + 32 <= pieces.size(); i += 997, ++total) {
        const auto at = std::search(as.begin(), as.end(), aesPieces.begin() + (ptrdiff_t)i, aesPieces.begin() + (ptrdiff_t)i + 32);
        if (at == as.end()) { ++found; continue; }   // spans two reads: checked by its neighbours
        bool same = true;
        for (size_t j = 0; j < 32; ++j) same = same && (byte)(pieces[i + j] ^ aesPieces[i + j]) == xs[(size_t)(at - as.begin()) + j];
        found += same;
    }
    CHECK(found == total && total > 100);
    bool refused = false;
    try { s.Seek(0); } catch (const chaff::Error&) { refused = true; }
    CHECK(refused);
    // Every stream is new, and looks random.
    std::vector<byte> r1(1 << 20), r2(1 << 20);
    NewNoiseStream()->Generate(r1.data(), r1.size());
    NewNoiseStream()->Generate(r2.data(), r2.size());
    CHECK(r1 != r2);
    for (const auto* r : { &r1, &r2 }) {
        double hist[256] = {}, chi = 0;
        for (byte b : *r) ++hist[b];
        const double e = (double)r->size() / 256;
        for (double h : hist) chi += (h - e) * (h - e) / e;
        CHECK(chi < 400);
    }
}

static void TestSuites()
{
    std::printf("[cipher suites]\n");
    std::string why;
    CHECK(IsValidSuite(CipherSuite()));
    CHECK(SuiteName(CipherSuite()) == "AES-256 + Serpent-256 + XChaCha20");
    CHECK(IsValidSuite(Suite(7)));
    CHECK(!IsValidSuite(Suite(0, 1), &why));
    CHECK(!IsValidSuite(Suite(1, 0, 2), &why));
    CHECK(!IsValidSuite(Suite(1, 1), &why));
    CHECK(!IsValidSuite(Suite(1, 99), &why));
    CHECK(AvailableCiphers().size() == 11);

    const MainPasswords main = GoodMain();
    const auto data = RandomBytes(4000, 77);
    const std::vector<CipherSuite> suites = {
        Suite(1), Suite(2), Suite(3), Suite(4), Suite(5), Suite(6), Suite(7), Suite(8),
        Suite(9), Suite(10), Suite(11), Suite(9, 11, 10), Suite(11, 7), Suite(10, 1, 9),
        Suite(3, 7), Suite(8, 5, 6), Suite(4, 2, 1), CipherSuite(),
    };
    for (const CipherSuite& s : suites) {
        LockOptions o = Opt(3);
        o.mainSuite = s;
        const auto locked = Lock(data, main, DecoyPasswords(), nullptr, o);
        UnlockInfo info;
        CHECK(Unlock(locked, main, 3, nullptr, &info) == data);
        CHECK(info.suite == s);    // detected without being told
    }
    std::printf("  %zu suites locked, detected and unlocked\n", suites.size());

    LockOptions bad = Opt(3);
    bad.mainSuite = Suite(1, 1);
    bool threw = false;
    try { Lock(data, main, DecoyPasswords(), nullptr, bad); } catch (const Error&) { threw = true; }
    CHECK(threw);
}

static void TestPasswordRules()
{
    std::printf("[passwords / strength]\n");
    MainPasswords m = GoodMain();
    CheckResult r = CheckMainPasswords(m);
    CHECK(r.ok);
    CHECK(r.detail == "H(A,B | A,C | B,C) = (32%, 38%, 43%)");

    m.b = "some_crypt_b";
    CHECK(CheckMainPasswords(m).message == "Main: Main_A too similar to Main_B");
    m = GoodMain(); m.c = "some_crypt_c";
    CHECK(CheckMainPasswords(m).message == "Main: Main_A too similar to Main_C");
    m = GoodMain(); m.c = "another_crypt_c";
    CHECK(CheckMainPasswords(m).message == "Main: Main_B too similar to Main_C");

    CHECK(EstimateStrength("password").level == 0);
    CHECK(EstimateStrength("Password1990!").bits < 60);
    CHECK(EstimateStrength("aaaaaaaaaaaa").level == 0);
    CHECK(EstimateStrength("abcdefgh1234").bits < 36);
    CHECK(EstimateStrength("qwertyuiop").level <= 1);
    // Generated passwords are strong. The estimate can lower one that happens to hold a pattern (a
    // short sequence or a common word), so most, not all, must stay above 100 bits.
    const std::string gen = GeneratePassword(20);
    CHECK(gen.size() == 20 && GeneratePassword(20) != gen);
    int strongCount = 0;
    for (int i = 0; i < 20; ++i) strongCount += EstimateStrength(GeneratePassword(20)).bits > 100 ? 1 : 0;
    CHECK(strongCount >= 16);

    // Word passphrases: 6 words from the EFF list (77.5 bits), enough to lock on their own.
    const std::string phrase = GeneratePassphrase(6);
    CHECK(std::count(phrase.begin(), phrase.end(), ' ') == 5 && phrase != GeneratePassphrase(6));
    CHECK(PassphraseBits(6) > 77 && PassphraseBits(6) < 78);
    CHECK(PassphraseBits(kDefaultPassphraseWords) > 90 && PassphraseBits(kDefaultPassphraseWords) < 91);
    {
        const std::string def = GeneratePassphrase();     // default: 7 words
        CHECK(std::count(def.begin(), def.end(), ' ') == kDefaultPassphraseWords - 1);
        // The minimum accepts 6 generated words and refuses 5.
        CHECK(PassphraseBits(6) >= kMinMainSetBits && PassphraseBits(5) < kMinMainSetBits);
    }
    {
        // The fuzzer's fixed passwords (tests/Fuzz/fuzz.cpp) must stay accepted for locking.
        MainPasswords fz; fz.a = "fuzzing-password-A1"; fz.d = "fuzzing-password-D4"; fz.enableD = true;
        DecoyPasswords fd; fd.enabled = true; fd.a = "fuzzing-decoy-password-A2";
        const CheckResult fr = CheckMainPasswords(fz);
        std::printf("  fuzz passwords: %.1f bits\n", fr.setBits);
        CHECK(fr.ok);
        CHECK(CheckDecoyPasswords(fd, fz).ok);
    }
    MainPasswords pp; pp.a = phrase;
    CHECK(CheckMainPasswords(pp).ok);
    std::printf("  sample passphrase: \"%s\"\n", phrase.c_str());

    m = MainPasswords(); m.a = "password1234";
    r = CheckMainPasswords(m);
    CHECK(!r.ok && r.message.find("too weak") != std::string::npos);
    CHECK(CheckUnlockPasswords(m).ok);
    m.keyfile = KeyfileDigest({ 1, 2, 3 });
    CHECK(CheckMainPasswords(m).ok);                      // size not given: full credit

    // Keyfile credit by size: 8 bits per byte, full credit from 16 bytes.
    CHECK(KeyfileBits(0) == kKeyfileBits && KeyfileBits(16) == kKeyfileBits && KeyfileBits(1 << 20) == kKeyfileBits);
    CHECK(KeyfileBits(3) == 24.0 && KeyfileBits(15) == 120.0);
    {
        const double base = CheckMainPasswords(MainPasswords{ m.a }).setBits;
        m.keyfileSize = 3;                                // under 16 bytes: refused to lock, whatever the passwords
        r = CheckMainPasswords(m);
        CHECK(r.setBits == base + 24.0);
        CHECK(!r.ok && r.message.find("keyfile too small") != std::string::npos);
        MainPasswords strong; strong.a = GeneratePassphrase(8);
        strong.keyfile = m.keyfile; strong.keyfileSize = 15;
        CHECK(!CheckMainPasswords(strong).ok);
        CHECK(CheckUnlockPasswords(strong).ok);           // unlocking accepts any keyfile
        strong.keyfileSize = kMinKeyfileSize;
        CHECK(CheckMainPasswords(strong).ok);
        m.keyfileSize = 16;
        r = CheckMainPasswords(m);
        CHECK(r.ok && r.setBits == base + kKeyfileBits);
        m.keyfileSize = 0;
    }

    // Keyfiles read in pieces give the same digest as read at once, for any size.
    for (size_t n : { (size_t)1, (size_t)16, (size_t)1048576, (size_t)3 * 1048576 + 7 }) {
        std::vector<uint8_t> content(n);
        for (size_t i = 0; i < n; ++i) content[i] = (uint8_t)(i * 131 + 7);
        VectorSource src(content);
        CHECK(KeyfileDigest(src) == KeyfileDigest(content));
    }

    // Created keyfiles: kKeyfileSize random bytes, different every time.
    const std::vector<uint8_t> k1 = GenerateKeyfile(), k2 = GenerateKeyfile();
    CHECK(k1.size() == kKeyfileSize && k2.size() == kKeyfileSize);
    CHECK(k1 != k2);
    CHECK(KeyfileDigest(k1) != KeyfileDigest(k2));

    m = MainPasswords(); m.a = std::string("correct horse battery staple and a much longer tail ") + std::string(150, 'x');
    CHECK(CheckMainPasswords(m).ok);
    m.a += std::string(100, 'y');
    CHECK(!CheckMainPasswords(m).ok);

    DecoyPasswords d = GoodDecoy();
    r = CheckDecoyPasswords(d, GoodMain());
    CHECK(r.ok && r.detail == "H(A,B | A,C | B,C) = (35%, 39%, 34%)");
    d.a = "some_crypt_a"; d.b = "another_crypt_b"; d.c = "scramble_c";
    CHECK(CheckDecoyPasswords(d, GoodMain()).message == "Decoy: Main_A = Decoy_A");
    MainPasswords noD = GoodMain(); noD.enableD = false;
    CHECK(!CheckDecoyPasswords(GoodDecoy(), noD).ok);
}

static void TestSizes()
{
    std::printf("[sizes]\n");
    CHECK(BlocksForPlain(1, 0) * kBlockSize == 1920);
    CHECK(BlocksForPlain(1, 3) * kBlockSize == 2880);
    CHECK(BlocksForPlain(1, 8) * kBlockSize == 16320);
    CHECK(BlocksForPlain(8995189, 3) * kBlockSize == 89954880);

    const Range r = DecoySizeRange(8995189, 3);
    CHECK(r.sup - r.inf + 1 == 96);
    CHECK(BlocksForPlain(r.inf, 3) == BlocksForPlain(8995189, 3));
    CHECK(BlocksForPlain(r.sup, 3) == BlocksForPlain(8995189, 3));
    CHECK(BlocksForPlain(r.inf - 1, 3) != BlocksForPlain(8995189, 3));
    CHECK(BlocksForPlain(r.sup + 1, 3) != BlocksForPlain(8995189, 3));

    // No ceiling: 10 TB and 1 PB plain files are accepted at every noise level; only 64-bit
    // overflow is refused.
    for (int n = 0; n < kNoiseLevelCount; ++n) {
        CHECK(PlainSizeFits(10'000'000'000'000ull, n));
        CHECK(PlainSizeFits(1'000'000'000'000'000ull, n));
        CHECK(!PlainSizeFits(0, n));
        CHECK(LockedBinarySizeMax(MaxPlainSize(n), n) >= MaxPlainSize(n));   // no wrap-around
        CHECK(!PlainSizeFits(~0ull, n));
    }
    CHECK(IsValidLockedSize(5'000'000'000'000ull));
    std::printf("  no ceiling; largest representable plain size at 300%%: %llu bytes\n",
                (unsigned long long)MaxPlainSize(0));
}

static void TestRoundTrips()
{
    std::printf("[round trips, every noise level]\n");
    const MainPasswords main = GoodMain();
    for (int n = 0; n < kNoiseLevelCount; ++n) {
        for (size_t size : { (size_t)1, (size_t)15, (size_t)1000, (size_t)12345 }) {
            const auto data = RandomBytes(size, (uint32_t)(n * 1000 + size));
            const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(n));
            const uint64_t base = LockedBinarySize(size, n);
            CHECK(locked.size() >= base && locked.size() <= base + kMaxTail);
            CHECK(Unlock(locked, main, n) == data);
        }
        std::printf("  noise %d%% ok\n", GetNoiseLevel(n).percent);
    }
}

static void TestDecoy()
{
    std::printf("[decoy / deniability]\n");
    MainPasswords main = GoodMain();
    main.keyfile = KeyfileDigest({ 9, 8, 7 });
    const DecoyPasswords decoy = GoodDecoy();
    for (int n : { 0, 3, 8 }) {
        const auto secret = RandomBytes(5000, 7);
        const Range r = DecoySizeRange(secret.size(), n);
        const auto fake = RandomBytes((size_t)r.inf, 8);
        LockOptions o = Opt(n);
        o.mainSuite = Suite(2, 3, 7);
        o.decoySuite = Suite(1);          // the decoy may use a different encryption
        const auto locked = Lock(secret, main, decoy, &fake, o);

        UnlockInfo mi, di;
        CHECK(Unlock(locked, main, n, nullptr, &mi) == secret);
        CHECK(Unlock(locked, AsDecoy(decoy, main), n, nullptr, &di) == fake);
        CHECK(mi.suite == o.mainSuite && di.suite == o.decoySuite);

        const auto bad = RandomBytes((size_t)r.sup + 1, 9);
        bool threw = false;
        try { Lock(secret, main, decoy, &bad, o); } catch (const Error&) { threw = true; }
        CHECK(threw);

        // Any smaller decoy is accepted (padded), and unlocks to exactly itself.
        const auto tiny = RandomBytes(10, 12);
        const auto withTiny = Lock(secret, main, decoy, &tiny, o);
        CHECK(Unlock(withTiny, main) == secret);
        CHECK(Unlock(withTiny, AsDecoy(decoy, main)) == tiny);
        std::printf("  noise %d%% ok\n", GetNoiseLevel(n).percent);
    }
}

static void TestSegments()
{
    std::printf("[segmented streams]\n");
    // 16-block segments: a few KB already spans many segments; the final tag straddles
    // segment boundaries at the small data sizes (d = 16).
    ScopedFormat small(detail::FormatSpec{ 9, Kdf::Argon2id, 1024, 1, 1, 16, "TST9", "test" });
    const MainPasswords main = GoodMain();
    const DecoyPasswords decoy = GoodDecoy();
    int cases = 0;
    for (int n : { 0, 3, 7, 8 }) {
        for (size_t size : { (size_t)1, (size_t)200, (size_t)3839, (size_t)9000, (size_t)50000 }) {
            const auto data = RandomBytes(size, (uint32_t)(size + n));
            const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(n));
            CHECK(Unlock(locked, main, n) == data);
            ++cases;
        }
        // Decoy across segments.
        const auto secret = RandomBytes(20000, 5);
        const auto fake = RandomBytes((size_t)DecoySizeRange(secret.size(), n).sup, 6);
        const auto both = Lock(secret, main, decoy, &fake, Opt(n));
        CHECK(Unlock(both, main, n) == secret);
        CHECK(Unlock(both, AsDecoy(decoy, main), n) == fake);
    }
    std::printf("  %d multi-segment round trips + decoys ok\n", cases);

    // Damage in a middle segment is caught by the final MAC.
    const auto data = RandomBytes(60000, 1);
    auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
    const size_t mid = (size_t)(kSaltSize + (locked.size() - kSaltSize) / 2 / kBlockSize * kBlockSize);
    for (size_t i = 0; i < kBlockSize; ++i) locked[mid + i] ^= 0xFF;
    bool macError = false;
    try { Unlock(locked, main, 3); }
    catch (const Error& e) { macError = std::string(e.what()).find("final MAC") != std::string::npos; }
    CHECK(macError);
}

static void TestStreaming()
{
    std::printf("[streaming sources / sinks]\n");
    // A source that serves data in small odd-sized pieces still works (sequential reads).
    struct Chunky : ByteSource {
        const std::vector<uint8_t>& v; size_t pos = 0;
        explicit Chunky(const std::vector<uint8_t>& x) : v(x) {}
        uint64_t Size() const override { return v.size(); }
        void Read(uint8_t* out, size_t len) override {
            if (len > v.size() - pos) throw Error("eof");
            std::memcpy(out, v.data() + pos, len); pos += len;
        }
    };
    ScopedFormat small(detail::FormatSpec{ 9, Kdf::Argon2id, 1024, 1, 1, 16, "TST9", "test" });
    const MainPasswords main = GoodMain();
    const auto data = RandomBytes(123457, 3);
    Chunky src(data);
    VectorSink locked;
    Lock(src, nullptr, locked, main, DecoyPasswords(), Opt(4));
    Chunky lsrc(locked.bytes);
    VectorSink plain;
    const UnlockInfo info = Unlock(lsrc, plain, main, 4);
    CHECK(plain.bytes == data && info.plainSize == data.size() && info.formatId == 9);

    VectorSink noise;
    WhiteNoise(123457, 4, noise);
    CHECK(noise.bytes.size() >= LockedBinarySize(123457, 4) && noise.bytes.size() <= LockedBinarySize(123457, 4) + kMaxTail);
}

static void TestFailures()
{
    std::printf("[wrong passwords / keyfile / noise / tampering]\n");
    MainPasswords main = GoodMain();
    main.keyfile = KeyfileDigest({ 1, 2, 3, 4 });
    const auto data = RandomBytes(3000, 11);
    const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
    CHECK(Unlock(locked, main, 3) == data);

    MainPasswords w = main; w.a = "some_crypt_x"; CHECK(UnlockFails(locked, w, 3));
    w = main; w.b = "another_crypt_x"; CHECK(UnlockFails(locked, w, 3));
    w = main; w.c = "scramble_x"; CHECK(UnlockFails(locked, w, 3));
    w = main; w.d = "whiten_x"; CHECK(UnlockFails(locked, w, 3));
    w = main; w.keyfile.clear(); CHECK(UnlockFails(locked, w, 3));
    // The noise level is detected: no hint, or a wrong hint, still unlocks.
    {
        UnlockInfo info;
        CHECK(Unlock(locked, main, -1, nullptr, &info) == data && info.noiseIndex == 3);
        CHECK(Unlock(locked, main, 7, nullptr, &info) == data && info.noiseIndex == 3);
        for (int n : { 0, 8 }) {
            const auto other = Lock(data, main, DecoyPasswords(), nullptr, Opt(n));
            CHECK(Unlock(other, main, -1, nullptr, &info) == data && info.noiseIndex == n);
        }
    }

    const size_t blocksEnd = (size_t)(kSaltSize + ((locked.size() - kSaltSize) / kBlockSize) * kBlockSize);
    CHECK(Unlock(std::vector<uint8_t>(locked.begin(), locked.begin() + (ptrdiff_t)blocksEnd), main, 3) == data);
    CHECK(UnlockFails(std::vector<uint8_t>(locked.begin(), locked.begin() + (ptrdiff_t)(blocksEnd - 1)), main, 3));

    for (size_t blk : { (size_t)0, (blocksEnd - kSaltSize) / kBlockSize - 1 }) {
        auto t = locked;
        for (size_t i = 0; i < kBlockSize; ++i) t[kSaltSize + blk * kBlockSize + i] ^= 0x5A;
        CHECK(UnlockFails(t, main, 3));
    }
    auto badSalt = locked; badSalt[3] ^= 1;
    CHECK(UnlockFails(badSalt, main, 3));
    CHECK(Lock(data, main, DecoyPasswords(), nullptr, Opt(3)) != locked);
}

static void TestVersions()
{
    std::printf("[format versions]\n");
    const MainPasswords main = GoodMain();
    const auto data = RandomBytes(40000, 31);

    // Default = newest format (Argon2id); the legacy scrypt format can still be chosen.
    UnlockInfo info;
    const auto argonFile = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
    CHECK(Unlock(argonFile, main, 3, nullptr, &info) == data && info.formatId == 4);
    LockOptions scryptOpt = Opt(3);
    scryptOpt.kdf = Kdf::Scrypt;
    const auto scryptFile = Lock(data, main, DecoyPasswords(), nullptr, scryptOpt);
    CHECK(Unlock(scryptFile, main, 3, nullptr, &info) == data && info.formatId == 5);
    LockOptions strongOpt = Opt(3);
    strongOpt.kdf = Kdf::Argon2idStrong;
    const auto strongFile = Lock(data, main, DecoyPasswords(), nullptr, strongOpt);
    CHECK(Unlock(strongFile, main, 3, nullptr, &info) == data && info.formatId == 6);
    // Unlock tries the default format first and the 1 GiB format last. Each layout 2 format shares
    // the derivation of the layout 1 format after it (one derivation tries both), and nothing else.
    {
        const auto& f = detail::Formats();
        CHECK(f.size() == 6);
        CHECK(f[0].id == 4 && f[1].id == 2 && f[2].id == 5 && f[3].id == 1 && f[4].id == 6 && f[5].id == 3);
        for (size_t i = 0; i < f.size(); ++i)
            for (size_t j = 0; j < f.size(); ++j)
                CHECK(f[i].SameKdf(f[j]) == (i / 2 == j / 2));
        for (size_t i = 0; i < f.size(); i += 2) CHECK(f[i].layout == 2 && f[i + 1].layout == 1);
    }
    CHECK(!detail::RunKdfsInParallel(detail::Formats().back()) && detail::RunKdfsInParallel(detail::Formats()[0]));
    // With a decoy, the 1 GiB format derives its keys one after the other; both sides open.
    {
        const DecoyPasswords dec = GoodDecoy();
        const auto decoyData = RandomBytes(30000, 32);
        const auto both = Lock(data, main, dec, &decoyData, strongOpt);
        CHECK(Unlock(both, main, 3, nullptr, &info) == data && info.formatId == 6);
        CHECK(Unlock(both, AsDecoy(dec, main), 3) == decoyData);
    }

    // A future build adds format 8: new files use it, every older file still opens.
    std::vector<uint8_t> newFile;
    {
        ScopedFormat newer(detail::FormatSpec{ 8, Kdf::Argon2id, 2048, 2, 1, 32, "TST8", "a future build" });
        CHECK(Unlock(argonFile, main, 3) == data);
        CHECK(Unlock(scryptFile, main, 3) == data);
        newFile = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
        CHECK(Unlock(newFile, main, 3, nullptr, &info) == data && info.formatId == 8);
    }
    // Today's build does not know format 8.
    CHECK(UnlockFails(newFile, main, 3));

    CHECK(FormatName(1) == "format 1 (scrypt, since first release)");
    CHECK(FormatName(2) == "format 2 (Argon2id, since ChaffVault 2026.12.01)");
    CHECK(FormatName(3) == "format 3 (Argon2id 1 GiB, since ChaffVault 2026.12.02)");
    CHECK(FormatName(4) == "format 4 (Argon2id, since ChaffVault 2026.12.02.1)");
    CHECK(FormatName(7) == "format 7 (public keys, since ChaffVault 2026.12.11)");
    CHECK(FormatName(8) == "format 8 (unknown)");
    std::string msg;
    try { Unlock(newFile, main, 3); } catch (const Error& e) { msg = e.what(); }
    CHECK(msg.find("newer version of ChaffVault") != std::string::npos);
}

static const uint8_t* GoldenSeed();
static std::vector<uint8_t> SimulatedKeyAnswer(uint8_t keyId, const std::vector<uint8_t>& salt);
// The golden file with a backup key: simulated keys 0 and 1, either of which opens it.
static MainPasswords GoldenBackupKeyMain(uint8_t key)
{
    MainPasswords m;
    m.a = "golden-file-password-A1";
    m.d = "golden-file-password-D4";
    m.enableD = true;
    const auto salt = HardwareKeySalt(HardwareKeyPrfInput());
    m.hardwareKey = HardwareKeyDigest(SimulatedKeyAnswer(key, salt).data());
    return m;
}
static const char kGoldenBackupPlain[] = "ChaffVault golden file, backup key (format 4 with key slots). Do not regenerate.";
static std::vector<uint8_t> LockFor(const std::vector<uint8_t>& data, const std::vector<PublicKey>& to, int noise);
static bool UnlockFor(const std::vector<uint8_t>& locked, const PrivateKey& key, std::vector<uint8_t>& out,
                      UnlockInfo* info, std::string* error);

// Golden files: one real container per released format, kept in the repository. Every future
// build must still open them (the "never change a released format" rule, enforced).
static const char* const kGoldenPasswords[] = { "golden-file-password-A1", "golden-file-password-D4" };
static std::string GoldenPlain(int id)
{
    const std::string line = "ChaffVault golden file, format " + std::to_string(id) + ". Do not regenerate.";
    if (id < 4) return line;
    // Formats 4+: long and repetitive, so the golden file also covers the compressed form.
    std::string text;
    for (int i = 0; i < 200; ++i) text += line + " Line " + std::to_string(i) + ".\n";
    return text;
}
static MainPasswords GoldenMain()
{
    MainPasswords m;
    m.a = kGoldenPasswords[0];
    m.d = kGoldenPasswords[1];
    m.enableD = true;
    return m;
}

static void WriteAll(const std::string& path, const std::vector<uint8_t>& data)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), (std::streamsize)data.size());
}

static std::vector<uint8_t> ReadAll(const std::string& path)
{
    std::vector<uint8_t> v;
    if (FILE* f = std::fopen(path.c_str(), "rb")) {
        uint8_t buf[65536];
        size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) v.insert(v.end(), buf, buf + n);
        std::fclose(f);
    }
    return v;
}

// Released formats and the KDF that selects each one when locking.
static const std::pair<int, Kdf> kGoldenFormats[] = { { 1, Kdf::Scrypt }, { 2, Kdf::Argon2id }, { 3, Kdf::Argon2idStrong },
                                                       { 4, Kdf::Argon2id }, { 5, Kdf::Scrypt }, { 6, Kdf::Argon2idStrong } };

// Writes the golden file of every format that has none yet. Existing golden files are never
// rewritten: they are the files that past releases produced.
static void MakeGolden(const std::string& dir)
{
    detail::g_fastKdfForTests = false;
    for (const auto& [id, k] : kGoldenFormats) {
        const std::string path = dir + "/format" + std::to_string(id) + ".locked";
        if (!ReadAll(path).empty()) { std::printf("kept %s\n", path.c_str()); continue; }
        LockOptions o = Opt(3);
        o.kdf = k;
        if (detail::Formats().end() == std::find_if(detail::Formats().begin(), detail::Formats().end(),
                                                    [&](const detail::FormatSpec& f) { return f.id == id && f.kdf == k; })) continue;
        // Lock uses the newest format with the KDF: only that format's golden file can be made now.
        if (std::find_if(detail::Formats().begin(), detail::Formats().end(),
                         [&](const detail::FormatSpec& f) { return f.kdf == k; })->id != id) {
            std::printf("cannot make %s: format %d is no longer the newest with its KDF\n", path.c_str(), id);
            continue;
        }
        const std::string plain = GoldenPlain(id);
        const auto locked = Lock(std::vector<uint8_t>(plain.begin(), plain.end()), GoldenMain(), DecoyPasswords(), nullptr, o);
        WriteAll(path, locked);
        std::printf("wrote %s (%zu bytes)\n", path.c_str(), locked.size());
    }
    // Format 7: locked for the public key of a fixed seed.
    const std::string path7 = dir + "/format7.locked";
    if (!ReadAll(path7).empty()) std::printf("kept %s\n", path7.c_str());
    else {
        const std::string plain = GoldenPlain(7);
        const auto locked = LockFor(std::vector<uint8_t>(plain.begin(), plain.end()), { PrivateKey(GoldenSeed(), "Golden").Public() }, 3);
        WriteAll(path7, locked);
        std::printf("wrote %s (%zu bytes)\n", path7.c_str(), locked.size());
    }
    // A backup key (key slots at the end of the tail), format 4.
    const std::string pathB = dir + "/backupkey.locked";
    if (!ReadAll(pathB).empty()) std::printf("kept %s\n", pathB.c_str());
    else {
        MainPasswords m = GoldenBackupKeyMain(0);
        m.backupHardwareKey = GoldenBackupKeyMain(1).hardwareKey;
        const std::string plain = kGoldenBackupPlain;
        const auto locked = Lock(std::vector<uint8_t>(plain.begin(), plain.end()), m, DecoyPasswords(), nullptr, Opt(3));
        WriteAll(pathB, locked);
        std::printf("wrote %s (%zu bytes)\n", pathB.c_str(), locked.size());
    }
}

static void TestGolden(const std::string& dir)
{
    std::printf("[golden files: every released format still opens]\n");
    detail::g_fastKdfForTests = false;
    for (const auto& [id, kdf] : kGoldenFormats) {
        (void)kdf;
        const auto locked = ReadAll(dir + "/format" + std::to_string(id) + ".locked");
        CHECK(!locked.empty());
        if (locked.empty()) { std::printf("  missing golden file for format %d\n", id); continue; }
        UnlockInfo info;
        const auto plain = Unlock(locked, GoldenMain(), 3, nullptr, &info);
        const std::string expect = GoldenPlain(id);
        CHECK(std::string(plain.begin(), plain.end()) == expect);
        CHECK(info.formatId == id);
        CHECK(info.compressed == (id >= 4));
        std::printf("  format %d opens: %s%s\n", id, FormatName(info.formatId).c_str(), info.compressed ? ", compressed" : "");
    }
    {
        const auto locked = ReadAll(dir + "/format7.locked");
        CHECK(!locked.empty());
        std::vector<uint8_t> plain;
        UnlockInfo info;
        CHECK(!locked.empty() && UnlockFor(locked, PrivateKey(GoldenSeed(), ""), plain, &info, nullptr));
        const std::string expect = GoldenPlain(7);
        CHECK(std::string(plain.begin(), plain.end()) == expect);
        CHECK(info.formatId == 7 && info.compressed);
        if (!locked.empty()) std::printf("  format 7 opens: %s%s\n", FormatName(info.formatId).c_str(), info.compressed ? ", compressed" : "");
    }
    {
        const auto locked = ReadAll(dir + "/backupkey.locked");
        CHECK(!locked.empty());
        if (!locked.empty()) {
            for (const uint8_t key : { (uint8_t)0, (uint8_t)1 }) {
                UnlockInfo info;
                const auto plain = Unlock(locked, GoldenBackupKeyMain(key), 3, nullptr, &info);
                CHECK(std::string(plain.begin(), plain.end()) == kGoldenBackupPlain);
                CHECK(info.formatId == 4);
            }
            CHECK(UnlockFails(locked, GoldenBackupKeyMain(2), 3));
            std::printf("  backup key file opens with either key\n");
        }
    }
    detail::g_fastKdfForTests = true;
}

// Keys live in whole pages locked into RAM and are wiped on release.
// Crypto++ computes ChaCha 8 (AVX2) or 4 (SSE2) blocks at a time. Crypto++ 8.9.0's SSE2 code could
// carry from keystream word 12 into word 13 (GH #1362): XChaCha20, the default third layer, then
// gave different bytes depending on the CPU and on how the data was split. Every code path must
// give the same keystream as the plain one-block code.
static void TestChaChaPaths()
{
    std::printf("ChaCha SIMD paths\n");
    using namespace CryptoPP;
    HasSSE2();   // run the CPU detection before overriding its results
    const bool hadAvx2 = g_hasAVX2, hadSse2 = g_hasSSE2;

    struct Path { const char* name; bool avx2, sse2; };
    std::vector<Path> paths = { { "plain", false, false } };
    if (hadSse2) paths.push_back({ "SSE2", false, true });
    if (hadAvx2) paths.push_back({ "AVX2", true, true });

    auto unhex = [](const char* h) {
        std::vector<uint8_t> v;
        for (; h[0] && h[1]; h += 2) v.push_back((uint8_t)std::stoi(std::string(h, 2), nullptr, 16));
        return v;
    };

    // Upstream regression vectors of GH #1362 (Bernstein's reference code): ChaCha8, 12 and 20,
    // 256 zero bytes, a carry in block 1, 2 or 3. Only the first 64 bytes are compared against the
    // reference here; the full 256 bytes are compared between the code paths below.
    struct Vector { int rounds; const char* iv; const char* first64; };
    const Vector vectors[] = {
        { 8,  "17CFDB3A00000000", "F4BEF5FF324505F5AC995FF0069314F3584A2392F450B93A4D7B049A3D0BE9148C0963D502E3585E1FC230F156F6A1C4DE685737CB4677BDEC137E96229EEB1C" },
        { 12, "C163C31C00000000", "51433D526D00E44E9905838B1A69048CD0BAD2E1748057A9DF92BFCEF09FBD24502A694CAD0490134A2E182284ABBB4AD413A9B0616E26C1C1798A3416402A4D" },
        { 20, "8BE87FDB00000000", "0BD19BFEB4F50A08BDB20235C159586875AD7770EAB9C3A29D7F218513C00FB789CFAD34E144B330B2992F9624E36BD05EC35ED8EBBE6D1C5EB6D999748DBC9F" },
    };
    byte key[32];
    for (int i = 0; i < 32; ++i) key[i] = (byte)i;

    for (const Vector& v : vectors) {
        const std::vector<uint8_t> iv = unhex(v.iv), ref = unhex(v.first64);
        std::vector<uint8_t> plain;
        for (const Path& p : paths) {
            g_hasAVX2 = p.avx2;
            g_hasSSE2 = p.sse2;
            ChaCha::Encryption e;
            e.SetKey(key, 32, MakeParameters(Name::Rounds(), v.rounds)(Name::IV(), ConstByteArrayParameter(iv.data(), iv.size())));
            std::vector<uint8_t> out(256, 0);
            e.ProcessData(out.data(), out.data(), out.size());
            CHECK(std::equal(ref.begin(), ref.end(), out.begin()));
            if (plain.empty()) plain = out;
            if (out != plain) std::printf("  ChaCha%d differs on the %s path\n", v.rounds, p.name);
            CHECK(out == plain);
        }
    }

    // XChaCha20 as the cascade uses it (32-byte key, 24-byte nonce): block 404749542 of this stream
    // carries in word 12 (found by search). The stream starts at block counter 1 and XChaCha20 has
    // no Seek(), so "InitialBlock" starts it at that block's 4-block group.
    byte nonce[24];
    for (int i = 0; i < 24; ++i) nonce[i] = (byte)(0x40 + i);
    nonce[23] = 0;
    const uint64_t group = 404749540;
    std::vector<uint8_t> plain;
    for (const Path& p : paths) {
        g_hasAVX2 = p.avx2;
        g_hasSSE2 = p.sse2;
        for (size_t len : { (size_t)256, (size_t)512, (size_t)1024 }) {
            XChaCha20::Encryption e;
            e.SetKey(key, 32, MakeParameters(Name::IV(), ConstByteArrayParameter(static_cast<const byte*>(nonce), (size_t)24, false))("InitialBlock", (word64)(group + 1)));
            std::vector<uint8_t> out(len, 0);
            e.ProcessData(out.data(), out.data(), out.size());
            out.resize(256);
            if (plain.empty()) plain = out;
            if (out != plain) std::printf("  XChaCha20 differs on the %s path (%zu bytes)\n", p.name, len);
            CHECK(out == plain);
        }
    }
    CHECK(plain[2 * 64 + 48] == 0 && plain[2 * 64 + 49] == 0 && plain[2 * 64 + 50] == 0 && plain[2 * 64 + 51] == 0);

    g_hasAVX2 = hadAvx2;
    g_hasSSE2 = hadSse2;
}

// The startup self test passes on this processor's code paths, and on the paths of older processors
// that CI machines would not run: no AVX2, baseline x86-64 (SSE2 only, no AES-NI) and plain C.
// The feature flags are switched together, as a real processor has them: Crypto++ sets AES keys up
// for AES-NI when AES-NI and SSE4.1 are present but uses AES-NI only when SSE2 is too.
static void TestSelfTest()
{
    std::printf("[startup self test]\n");
    using namespace CryptoPP;
    HasSSE2();   // run the CPU detection before overriding its results
    bool* const flags[] = { &g_hasSSE2, &g_hasSSSE3, &g_hasSSE41, &g_hasSSE42, &g_hasAESNI,
                            &g_hasCLMUL, &g_hasAVX, &g_hasAVX2, &g_hasSHA };
    bool saved[std::size(flags)];
    for (size_t i = 0; i < std::size(flags); ++i) saved[i] = *flags[i];

    const SelfTestResult r = RunSelfTest();
    if (!r.Passed()) std::printf("  failed: %s\n", r.failed.c_str());
    std::printf("  %d checks in %.0f ms\n", r.checks, r.milliseconds);
    CHECK(r.Passed());
    CHECK(r.checks >= 38);

    struct Profile { const char* name; size_t keep; };   // keep the first `keep` flags of `flags`
    for (const Profile& p : { Profile{ "without AVX", 6 }, Profile{ "SSE2 only", 1 }, Profile{ "plain C", 0 } }) {
        for (size_t i = 0; i < std::size(flags); ++i) *flags[i] = i < p.keep && saved[i];
        const SelfTestResult q = RunSelfTest();
        if (!q.Passed()) std::printf("  failed (%s): %s\n", p.name, q.failed.c_str());
        CHECK(q.Passed());
    }
    for (size_t i = 0; i < std::size(flags); ++i) *flags[i] = saved[i];
}

static void TestLockedMemory()
{
    std::printf("[locked key memory]\n");
    const uint8_t* p = nullptr;
    {
        detail::SecByteBlock k(64);
        p = k.data();
#ifdef _WIN32
        MEMORY_BASIC_INFORMATION mbi{};
        CHECK(::VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi));
        CHECK(mbi.BaseAddress == p && mbi.State == MEM_COMMIT);   // a page of its own
#else
        CHECK(reinterpret_cast<uintptr_t>(p) % 4096 == 0);        // a page of its own
#endif
        k.Grow(5000);                                              // reallocation keeps working
        CHECK(k.size() == 5000);
    }
    // Every allocation made so far by the whole test run could be locked.
    CHECK(detail::LockFailureCount() == 0);
    std::printf("  lock failures: %zu\n", detail::LockFailureCount());
}

// Source that cannot rewind: its data is never compressed.
class OneShotSource : public ByteSource {
public:
    explicit OneShotSource(const std::vector<uint8_t>& v) : m_v(v) {}
    uint64_t Size() const override { return m_v.size(); }
    void Read(uint8_t* out, size_t len) override { std::memcpy(out, m_v.data() + m_pos, len); m_pos += len; }
private:
    const std::vector<uint8_t>& m_v;
    size_t m_pos = 0;
};

static std::vector<uint8_t> TextLike(size_t n, uint32_t seed)
{
    static const char* words[] = { "chaff ", "vault ", "noise ", "layer ", "block ", "decoy ", "lock ", "key " };
    std::mt19937 rng(seed);
    std::vector<uint8_t> v;
    while (v.size() < n) for (const char* c = words[rng() % 8]; *c && v.size() < n; ++c) v.push_back((uint8_t)*c);
    return v;
}

static void TestDualMac()
{
    std::printf("[two MACs (formats 4+)]\n");
    const MainPasswords main = GoodMain();
    const auto data = RandomBytes(20000, 61);
    const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
    // Same overhead as layout 1: the size arithmetic does not depend on the format.
    CHECK(locked.size() >= LockedBinarySize(data.size(), 3) && locked.size() <= LockedBinarySizeMax(data.size(), 3));

    const auto& f4 = detail::Formats()[0];
    const auto& f2 = detail::Formats()[1];
    CHECK(f4.TagSize() == 64 && f2.TagSize() == 32);
    uint8_t salt[kSaltSize] = { 1, 2, 3 };
    const auto master = detail::DeriveSetMaster(f4, salt, "a", "b", "c", "d", {});
    // Shared derivation, independent keys.
    CHECK(master == detail::DeriveSetMaster(f2, salt, "a", "b", "c", "d", {}));
    const auto k4 = detail::ExpandStreamKeys(master, salt, f4), k2 = detail::ExpandStreamKeys(master, salt, f2);
    CHECK(k4.macKey != k2.macKey && k4.layerSeed != k2.layerSeed && k4.blakeKey.size() == 64 && k2.blakeKey.empty());

    // Each half of a tag is checked: damaging the HMAC half or the BLAKE2b half alone fails.
    uint8_t tag[64], tag2[64];
    const uint8_t msg[5] = { 1, 2, 3, 4, 5 };
    detail::Tag0(k4, f4, 1000, msg, sizeof(msg), tag);
    std::memcpy(tag2, tag, 64);
    CHECK(std::memcmp(tag, tag + 32, 32) != 0);
    detail::StreamMac m(k4, f4, "tag0", 1000);
    m.Update(msg, 2);
    m.Update(msg + 2, 3);
    m.Final(tag2);
    CHECK(std::memcmp(tag, tag2, 64) == 0);   // streaming == one shot

    // The final tags sit in the last 64 bytes of the stream; flipping any byte of the stream fails.
    int failures = 0, tries = 0;
    for (size_t pos = kSaltSize; pos < locked.size(); pos += 997, ++tries) {
        auto bad = locked;
        bad[pos] ^= 0x01;
        try { if (Unlock(bad, main, 3) != data) ++failures; } catch (const Error&) { ++failures; }
    }
    // Noise slots carry nothing, so some flips have no effect; none may change the data.
    std::printf("  %d of %d single-byte changes rejected\n", failures, tries);
    CHECK(failures > 0);
}

static void TestCompression()
{
    std::printf("[compression]\n");
    const MainPasswords main = GoodMain();
    UnlockInfo info;

    // Text compresses: smaller container, same data back.
    const auto text = TextLike(300000, 1);
    const auto lockedText = Lock(text, main, DecoyPasswords(), nullptr, Opt(0));
    CHECK(Unlock(lockedText, main, 0, nullptr, &info) == text);
    CHECK(info.compressed && info.plainSize == text.size() && info.storedSize < text.size() / 2);
    CHECK(lockedText.size() < LockedBinarySize(text.size(), 0) / 2);
    std::printf("  text: %zu -> %llu bytes stored, container %zu bytes\n", text.size(),
                (unsigned long long)info.storedSize, lockedText.size());

    // Random data does not: stored as it is, the container has the usual size.
    const auto random = RandomBytes(300000, 2);
    const auto lockedRandom = Lock(random, main, DecoyPasswords(), nullptr, Opt(0));
    CHECK(Unlock(lockedRandom, main, 0, nullptr, &info) == random);
    CHECK(!info.compressed && info.storedSize == random.size());
    CHECK(lockedRandom.size() >= LockedBinarySize(random.size(), 0));

    // Larger than the 8 MiB sample: given up early, still correct.
    const auto bigRandom = RandomBytes(9u << 20, 3);
    CHECK(Unlock(Lock(bigRandom, main, DecoyPasswords(), nullptr, Opt(0)), main, 0, nullptr, &info) == bigRandom);
    CHECK(!info.compressed);

    // Turned off, or a source that cannot be read twice: not compressed.
    LockOptions off = Opt(0);
    off.compress = false;
    CHECK(Unlock(Lock(text, main, DecoyPasswords(), nullptr, off), main, 0, nullptr, &info) == text);
    CHECK(!info.compressed);
    {
        OneShotSource src(text);
        VectorSink sink;
        Lock(src, nullptr, sink, main, DecoyPasswords(), Opt(0));
        CHECK(Unlock(sink.bytes, main, 0, nullptr, &info) == text);
        CHECK(!info.compressed);
    }

    // Tiny data: compressing cannot remove a block, so it is stored as it is.
    const std::vector<uint8_t> tiny(10, 'a');
    CHECK(Unlock(Lock(tiny, main, DecoyPasswords(), nullptr, Opt(0)), main, 0, nullptr, &info) == tiny);
    CHECK(!info.compressed);

    // Compressible secret, random decoy: the container fits the larger stored set; both open.
    {
        const DecoyPasswords dec = GoodDecoy();
        const auto decoyData = RandomBytes(200000, 4);
        const auto both = Lock(text, main, dec, &decoyData, Opt(0));
        CHECK(Unlock(both, main, 0, nullptr, &info) == text && info.compressed);
        CHECK(Unlock(both, AsDecoy(dec, main), 0, nullptr, &info) == decoyData && !info.compressed);
        CHECK(both.size() >= LockedBinarySize(decoyData.size(), 0) && both.size() < LockedBinarySize(text.size(), 0));
    }

    // Compressed data over many segments.
    {
        ScopedFormat small(detail::FormatSpec{ 9, Kdf::Argon2id, 1024, 1, 1, 16, "TST9", "test", 2 });
        const auto t = TextLike(2000000, 5);
        CHECK(Unlock(Lock(t, main, DecoyPasswords(), nullptr, Opt(3)), main, 3, nullptr, &info) == t);
        CHECK(info.compressed && info.formatId == 9);
    }
}

static std::vector<std::vector<uint8_t>> Split(const std::vector<uint8_t>& data, int k, int n)
{
    std::vector<VectorSink> sinks(n);
    std::vector<ByteSink*> outs;
    for (auto& s : sinks) outs.push_back(&s);
    VectorSource src(data);
    SplitShares(src, k, outs);
    std::vector<std::vector<uint8_t>> shares;
    for (auto& s : sinks) shares.push_back(std::move(s.bytes));
    return shares;
}

static std::vector<uint8_t> Join(const std::vector<const std::vector<uint8_t>*>& shares)
{
    std::vector<VectorSource> srcs;
    srcs.reserve(shares.size());
    for (const auto* s : shares) srcs.emplace_back(*s);
    std::vector<ByteSource*> in;
    for (auto& s : srcs) in.push_back(&s);
    VectorSink out;
    JoinShares(in, out);
    return std::move(out.bytes);
}

static bool JoinFails(const std::vector<const std::vector<uint8_t>*>& shares)
{
    try { Join(shares); } catch (const Error&) { return true; }
    return false;
}

static void TestSharing()
{
    std::printf("[secret sharing]\n");
    const auto data = RandomBytes(100000, 71);
    const auto sh = Split(data, 3, 5);
    CHECK(sh.size() == 5);
    std::vector<uint8_t> xs;
    for (const auto& s : sh) {
        CHECK(s.size() == ShareSize(data.size()) && s.size() == data.size() + 33);
        CHECK(s[0] != 0 && std::find(xs.begin(), xs.end(), s[0]) == xs.end());
        xs.push_back(s[0]);
    }

    // Every set of 3, 4 or 5 shares rebuilds the data, in any order; every set of 2 fails.
    int ok = 0, sets = 0;
    for (int mask = 0; mask < 32; ++mask) {
        std::vector<const std::vector<uint8_t>*> pick;
        for (int i = 4; i >= 0; --i) if (mask & (1 << i)) pick.push_back(&sh[i]);
        if (pick.size() < 2) continue;
        ++sets;
        if (pick.size() >= 3) { if (Join(pick) == data) ++ok; }
        else if (JoinFails(pick)) ++ok;
    }
    CHECK(ok == sets);
    std::printf("  3 of 5: %d of %d share sets behave\n", ok, sets);

    // The same share twice counts once.
    CHECK(Join({ &sh[0], &sh[0], &sh[2], &sh[4] }) == data);
    CHECK(JoinFails({ &sh[1], &sh[1], &sh[3] }));

    // Shares of another split of the same data, or a damaged share, do not rebuild it.
    const auto other = Split(data, 3, 5);
    CHECK(JoinFails({ &sh[0], &sh[1], &other[2] }));
    auto damaged = sh[1];
    damaged[5000] ^= 0x40;
    CHECK(JoinFails({ &sh[0], &damaged, &sh[2] }));
    auto shorter = sh[2];
    shorter.pop_back();
    CHECK(JoinFails({ &sh[0], &sh[1], &shorter }));

    // Limits, extremes, sizes that cross the internal chunks.
    bool threw = false;
    try { Split(data, 1, 3); } catch (const Error&) { threw = true; }
    CHECK(threw);
    threw = false;
    try { Split(data, 4, 3); } catch (const Error&) { threw = true; }
    CHECK(threw);
    threw = false;
    try { Split(data, 2, kMaxShares + 1); } catch (const Error&) { threw = true; }
    CHECK(threw);
    {
        const std::vector<uint8_t> one{ 0x42 };
        const auto s2 = Split(one, 2, 2);
        CHECK(Join({ &s2[0], &s2[1] }) == one);
        const auto big = RandomBytes(200000, 72);
        const auto s16 = Split(big, 16, 16);
        std::vector<const std::vector<uint8_t>*> all, fifteen;
        for (const auto& s : s16) all.push_back(&s);
        fifteen.assign(all.begin(), all.end() - 1);
        CHECK(Join(all) == big);
        CHECK(JoinFails(fifteen));
    }

    // Lock straight into shares, unlock straight from them: no whole locked file anywhere.
    {
        const MainPasswords main = GoodMain();
        const auto secret = TextLike(150000, 9);
        std::vector<VectorSink> sinks(3);
        std::vector<ByteSink*> outs;
        for (auto& x : sinks) outs.push_back(&x);
        ShareWriter writer(2, outs);
        VectorSource src(secret);
        Lock(src, nullptr, writer, main, DecoyPasswords(), Opt(0));
        writer.Finish();
        // Shares equal a split of the locked file: same size rule.
        CHECK(sinks[0].bytes.size() == sinks[2].bytes.size() && sinks[0].bytes.size() > kShareOverhead);

        auto unlockFrom = [&](std::vector<const std::vector<uint8_t>*> pick, bool& verified) {
            std::vector<VectorSource> srcs;
            srcs.reserve(pick.size());
            for (const auto* x : pick) srcs.emplace_back(*x);
            std::vector<ByteSource*> in;
            for (auto& x : srcs) in.push_back(&x);
            // Shares of different splits may share a random x (1 in 255): then they count as one.
            std::unique_ptr<JoinSource> joined;
            try { joined = std::make_unique<JoinSource>(in); } catch (const Error&) { verified = false; return std::vector<uint8_t>(); }
            JoinSource& join = *joined;
            VectorSink out;
            bool ok = true;
            try { Unlock(join, out, main, 0); } catch (const Error&) { ok = false; }
            verified = join.Verify();
            return ok ? out.bytes : std::vector<uint8_t>();
        };
        bool verified = false;
        CHECK(unlockFrom({ &sinks[2].bytes, &sinks[0].bytes }, verified) == secret && verified);
        CHECK(unlockFrom({ &sinks[1].bytes, &sinks[2].bytes }, verified) == secret && verified);
        // A share of another split: Unlock fails, and the shares say why.
        std::vector<VectorSink> others(2);
        std::vector<ByteSink*> otherOuts = { &others[0], &others[1] };
        ShareWriter w2(2, otherOuts);
        w2.Write(sinks[0].bytes.data(), sinks[0].bytes.size() - kShareOverhead);
        w2.Finish();
        CHECK(unlockFrom({ &sinks[0].bytes, &others[1].bytes }, verified).empty() && !verified);
    }

    // A share of all-zero data still looks like random bytes.
    const std::vector<uint8_t> zeros(500000, 0);
    const auto zs = Split(zeros, 2, 2);
    const double chi = ChiSquareOf(zs[0]);
    std::printf("  chi2 of a share of zeros: %.1f\n", chi);
    CHECK(chi > 150 && chi < 380);
}

// ---------------------------------------------------------------------------------------------
// Hidden shares: lean containers, dispersal, covers.
// ---------------------------------------------------------------------------------------------
static uint32_t TestCrc(const uint8_t* p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    }
    return ~c;
}

static void PutBE(std::vector<uint8_t>& v, uint32_t x) { for (int i = 3; i >= 0; --i) v.push_back((uint8_t)(x >> (8 * i))); }
static void PutLE(std::vector<uint8_t>& v, uint32_t x, int n) { for (int i = 0; i < n; ++i) v.push_back((uint8_t)(x >> (8 * i))); }

static void PngChunk(std::vector<uint8_t>& f, const char* type, const std::vector<uint8_t>& data)
{
    PutBE(f, (uint32_t)data.size());
    const size_t at = f.size();
    f.insert(f.end(), type, type + 4);
    f.insert(f.end(), data.begin(), data.end());
    PutBE(f, TestCrc(&f[at], 4 + data.size()));
}

// A noisy test picture (filter 0 rows). `flat` makes it one colour.
static std::vector<uint8_t> MakePng(uint32_t w, uint32_t h, int colorType, int depth, uint32_t seed, bool flat = false)
{
    const int ch = colorType == 0 ? 1 : colorType == 2 ? 3 : colorType == 4 ? 2 : colorType == 6 ? 4 : 1;
    const size_t rb = (size_t)w * ch * (depth / 8);
    std::mt19937 rng(seed);
    std::vector<uint8_t> raw;
    for (uint32_t y = 0; y < h; ++y) {
        raw.push_back(0);
        for (size_t x = 0; x < rb; ++x) raw.push_back(flat ? 200 : (uint8_t)rng());
    }
    std::string z;
    CryptoPP::ZlibCompressor comp(new CryptoPP::StringSink(z));
    comp.Put(raw.data(), raw.size());
    comp.MessageEnd();
    std::vector<uint8_t> f = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
    std::vector<uint8_t> ihdr;
    PutBE(ihdr, w); PutBE(ihdr, h);
    ihdr.push_back((uint8_t)depth); ihdr.push_back((uint8_t)colorType); ihdr.push_back(0); ihdr.push_back(0); ihdr.push_back(0);
    PngChunk(f, "IHDR", ihdr);
    if (colorType == 3) PngChunk(f, "PLTE", std::vector<uint8_t>(768, 1));
    PngChunk(f, "tEXt", { 'C', 'o', 'm', 'm', 'e', 'n', 't', 0, 'h', 'i' });
    const size_t half = z.size() / 2;   // two IDAT chunks
    PngChunk(f, "IDAT", std::vector<uint8_t>(z.begin(), z.begin() + (ptrdiff_t)half));
    PngChunk(f, "IDAT", std::vector<uint8_t>(z.begin() + (ptrdiff_t)half, z.end()));
    PngChunk(f, "IEND", {});
    return f;
}

static std::vector<uint8_t> MakeBmp(int32_t w, int32_t h, int bpp, uint32_t seed)
{
    const uint32_t stride = ((uint32_t)w * bpp + 31) / 32 * 4;
    const uint32_t rows = (uint32_t)(h < 0 ? -h : h);
    std::vector<uint8_t> f = { 'B', 'M' };
    PutLE(f, 54 + stride * rows, 4); PutLE(f, 0, 4); PutLE(f, 54, 4);
    PutLE(f, 40, 4); PutLE(f, (uint32_t)w, 4); PutLE(f, (uint32_t)h, 4); PutLE(f, 1, 2); PutLE(f, (uint32_t)bpp, 2);
    PutLE(f, 0, 4); PutLE(f, stride * rows, 4); PutLE(f, 2835, 4); PutLE(f, 2835, 4); PutLE(f, 0, 4); PutLE(f, 0, 4);
    const auto px = RandomBytes((size_t)stride * rows, seed);
    f.insert(f.end(), px.begin(), px.end());
    return f;
}

static std::vector<uint8_t> MakeWav(uint32_t frames, int chans, int bits, uint32_t seed)
{
    const uint32_t dataLen = frames * chans * (bits / 8);
    std::vector<uint8_t> f = { 'R', 'I', 'F', 'F' };
    PutLE(f, 4 + 8 + 16 + 8 + 12 + 8 + dataLen, 4);
    f.insert(f.end(), { 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ' });
    PutLE(f, 16, 4); PutLE(f, 1, 2); PutLE(f, (uint32_t)chans, 2); PutLE(f, 44100, 4);
    PutLE(f, 44100u * chans * (bits / 8), 4); PutLE(f, (uint32_t)(chans * bits / 8), 2); PutLE(f, (uint32_t)bits, 2);
    f.insert(f.end(), { 'L', 'I', 'S', 'T' });   // a chunk before the sound, as many editors write
    PutLE(f, 4, 4);
    f.insert(f.end(), { 'I', 'N', 'F', 'O' });
    f.insert(f.end(), { 'd', 'a', 't', 'a' });
    PutLE(f, dataLen, 4);
    const auto s = RandomBytes(dataLen, seed);
    f.insert(f.end(), s.begin(), s.end());
    return f;
}

static bool LoadFails(const std::vector<uint8_t>& f)
{
    try { Cover::Load(f); return false; } catch (const Error&) { return true; }
}

// ---------------------------------------------------------------------------------------------
// Public keys: ML-KEM-768 (official vectors), X25519 and Elligator 2, recipient slots
// ---------------------------------------------------------------------------------------------
static std::vector<uint8_t> FromHex(const std::string& h)
{
    std::vector<uint8_t> v(h.size() / 2);
    for (size_t i = 0; i < v.size(); ++i) v[i] = (uint8_t)std::stoi(h.substr(2 * i, 2), nullptr, 16);
    return v;
}

static std::string Sha512Hex(const uint8_t* p, size_t n)
{
    uint8_t d[64];
    CryptoPP::SHA512().CalculateDigest(d, p, n);
    static const char* x = "0123456789abcdef";
    std::string s;
    for (uint8_t b : d) { s += x[b >> 4]; s += x[b & 15]; }
    return s;
}

// Known answers from NIST ACVP-Server and C2SP Wycheproof (vectors/mlkem768.txt).
#define GOLDEN_FINGERPRINT "navigate blinker unsure overlying recant cattishly"

static void TestMlKem(const std::string& path)
{
    std::printf("[ML-KEM-768: NIST and Wycheproof known answers]\n");
    FILE* f = std::fopen(path.c_str(), "rb");
    CHECK(f != nullptr);
    if (!f) { std::printf("  missing %s\n", path.c_str()); return; }
    std::string text;
    char buf[65536];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) text.append(buf, n);
    std::fclose(f);

    int counts[6] = {}, bad = 0;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();   // checked out with CRLF
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> w;
        for (size_t a = 0; a < line.size();) {
            size_t b = line.find(' ', a);
            if (b == std::string::npos) b = line.size();
            w.push_back(line.substr(a, b - a));
            a = b + 1;
        }
        std::vector<uint8_t> pk(1184), sk(2400), ct(1088), ss(32);
        bool ok = false;
        if (w[0] == "keygen" && w.size() == 4) {
            const auto seed = FromHex(w[1]);
            ok = chaff_mlkem_keypair_derand(pk.data(), sk.data(), seed.data()) == 0 &&
                 Sha512Hex(pk.data(), pk.size()) == w[2] && Sha512Hex(sk.data(), sk.size()) == w[3];
            ++counts[0];
        } else if (w[0] == "encaps" && w.size() == 5) {
            const auto ek = FromHex(w[1]), m = FromHex(w[2]);
            ok = chaff_mlkem_enc_derand(ct.data(), ss.data(), ek.data(), m.data()) == 0 &&
                 Sha512Hex(ct.data(), ct.size()) == w[3] && ss == FromHex(w[4]);
            ++counts[1];
        } else if (w[0] == "badek" && w.size() == 2) {
            const auto ek = FromHex(w[1]);
            const uint8_t m[32] = {};
            ok = chaff_mlkem_check_pk(ek.data()) != 0 &&
                 chaff_mlkem_enc_derand(ct.data(), ss.data(), ek.data(), m) != 0;
            ++counts[2];
        } else if (w[0] == "decaps" && w.size() == 4) {
            const auto dk = FromHex(w[1]), c = FromHex(w[2]);
            ok = chaff_mlkem_dec(ss.data(), c.data(), dk.data()) == 0 && ss == FromHex(w[3]);
            ++counts[3];
        } else if (w[0] == "decseed" && w.size() == 4) {
            const auto seed = FromHex(w[1]), c = FromHex(w[2]);
            ok = chaff_mlkem_keypair_derand(pk.data(), sk.data(), seed.data()) == 0 &&
                 chaff_mlkem_dec(ss.data(), c.data(), sk.data()) == 0 && ss == FromHex(w[3]);
            ++counts[4];
        } else if (w[0] == "dkcheck" && w.size() == 3) {
            const auto dk = FromHex(w[1]);
            ok = (chaff_mlkem_check_sk(dk.data()) == 0) == (w[2] == "1");
            ++counts[5];
        }
        if (!ok) ++bad;
    }
    std::printf("  %d key generations, %d encapsulations, %d refused keys, %d+%d decapsulations, %d key checks\n",
                counts[0], counts[1], counts[2], counts[3], counts[4], counts[5]);
    CHECK(counts[0] >= 25 && counts[1] >= 25 && counts[2] >= 10 && counts[3] >= 10 && counts[4] >= 10 && counts[5] >= 10);
    CHECK(bad == 0);
}

// A private key file holds only a seed: every version must derive the same keys from it, or files locked
// for that key would stop opening. The digest is from 2026.12.24; NEVER change it.
static void TestKeysFrozen()
{
    std::printf("[keys from seeds]\n");
    CryptoPP::SHA512 h;
    uint8_t seed[64];
    for (uint32_t i = 0; i < 1000; ++i) {
        const uint8_t in[4] = { (uint8_t)i, (uint8_t)(i >> 8), 0x43, 0x56 };
        CryptoPP::SHA512().CalculateDigest(seed, in, sizeof(in));
        const PrivateKey k(seed, "");
        h.Update(k.Public().bytes.data(), k.Public().bytes.size());
        uint8_t hidden[32], secret[32], curve[32], shared[32], half[32];
        std::memcpy(half, seed + 32, 32);   // wiped by the call
        crypto_elligator_key_pair(hidden, secret, half);
        crypto_elligator_map(curve, hidden);
        crypto_x25519(shared, seed, curve);
        h.Update(hidden, 32);
        h.Update(secret, 32);
        h.Update(shared, 32);
    }
    uint8_t d[64];
    h.Final(d);
    static const char* x = "0123456789abcdef";
    std::string got;
    for (uint8_t b : d) { got += x[b >> 4]; got += x[b & 15]; }
    CHECK(got == "3f36c6939f98c7a3f5b2bf4bc697cfeeb2c7581eeabb049ad8b7107ec2222b01"
                 "b34c29fbe6e1c601b28a69c3a49a48d4ea2d3615f6efb0dadc46aac4b4e29418");
}

static void TestCurve25519()
{
    std::printf("X25519 (RFC 7748, against Crypto++) and Elligator 2\n");
    // RFC 7748 section 6.1.
    const auto a = FromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto b = FromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    uint8_t apub[32], bpub[32], s1[32], s2[32];
    crypto_x25519_public_key(apub, a.data());
    crypto_x25519_public_key(bpub, b.data());
    CHECK(std::vector<uint8_t>(apub, apub + 32) == FromHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    CHECK(std::vector<uint8_t>(bpub, bpub + 32) == FromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    crypto_x25519(s1, a.data(), bpub);
    crypto_x25519(s2, b.data(), apub);
    CHECK(std::vector<uint8_t>(s1, s1 + 32) == FromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
    CHECK(std::memcmp(s1, s2, 32) == 0);

    // Against an independent implementation (Crypto++ / curve25519-donna), random keys.
    CryptoPP::AutoSeededRandomPool rng;
    int same = 0, roundTrips = 0, agree = 0;
    unsigned topBits[4] = {};
    for (int i = 0; i < 200; ++i) {
        uint8_t x[32], y[32], xp[32], yp[32], k1[32], k2[32];
        rng.GenerateBlock(x, 32);
        rng.GenerateBlock(y, 32);
        crypto_x25519_public_key(xp, x);
        CryptoPP::x25519 cx(x);
        uint8_t cxp[32];
        cx.GeneratePublicKey(rng, x, cxp);
        crypto_x25519_public_key(yp, y);
        crypto_x25519(k1, x, yp);
        CryptoPP::x25519 dummy;
        const bool agreed = dummy.Agree(k2, y, xp, false);
        if (agreed && std::memcmp(k1, k2, 32) == 0 && std::memcmp(xp, cxp, 32) == 0) ++same;

        // Elligator 2: the representative maps back to a key whose shared secret is the same.
        uint8_t seed[32], hidden[32], esk[32], curve[32], e1[32], e2[32];
        rng.GenerateBlock(seed, 32);
        crypto_elligator_key_pair(hidden, esk, seed);
        crypto_elligator_map(curve, hidden);
        crypto_x25519(e1, esk, yp);
        crypto_x25519(e2, y, curve);
        if (std::memcmp(e1, e2, 32) == 0) ++agree;
        uint8_t back[32];
        if (crypto_elligator_rev(back, curve, hidden[31] & 0xC0) == 0) {
            uint8_t again[32];
            crypto_elligator_map(again, back);
            if (std::memcmp(again, curve, 32) == 0) ++roundTrips;
        }
        ++topBits[hidden[31] >> 6];
    }
    CHECK(same == 200);
    CHECK(agree == 200);
    CHECK(roundTrips == 200);
    // The two top bits of a representative are random too (raw X25519 keys always have bit 255 clear).
    for (unsigned t : topBits) CHECK(t > 20);
}

static std::vector<uint8_t> LockFor(const std::vector<uint8_t>& data, const std::vector<PublicKey>& to, int noise = 3)
{
    VectorSource src(data);
    VectorSink sink;
    LockForRecipients(src, sink, to, Opt(noise));
    return sink.bytes;
}

static bool UnlockFor(const std::vector<uint8_t>& locked, const PrivateKey& key, std::vector<uint8_t>& out,
                      UnlockInfo* info = nullptr, std::string* error = nullptr)
{
    try {
        VectorSource src(locked);
        VectorSink sink;
        const UnlockInfo i = UnlockWithKey(src, sink, key);
        if (info) *info = i;
        out = sink.bytes;
        return true;
    } catch (const Error& e) {
        if (error) *error = e.what();
        return false;
    }
}

static const uint8_t* GoldenSeed()
{
    static uint8_t seed[kPrivateSeedSize];
    for (size_t i = 0; i < kPrivateSeedSize; ++i) seed[i] = (uint8_t)(0xC7 ^ (i * 29));
    return seed;
}

static void TestRecipients()
{
    std::printf("[public keys: hybrid X25519 + ML-KEM-768 recipients]\n");
    const PrivateKey alice = PrivateKey::Generate("Alice");
    const PrivateKey bob = PrivateKey::Generate("  Bob\r\n the Builder ");
    const PrivateKey carol = PrivateKey::Generate("");
    const PrivateKey eve = PrivateKey::Generate("Eve");
    CHECK(bob.Name() == "Bob the Builder");
    CHECK(!(alice.Public() == bob.Public()));

    // Deterministic from the seed; the fingerprint of the golden key is frozen.
    const PrivateKey g1(GoldenSeed(), "Golden"), g2(GoldenSeed(), "Other name");
    CHECK(g1.Public() == g2.Public());
    const std::string fpr = g1.Public().Fingerprint();
    std::printf("  golden key fingerprint: %s\n", fpr.c_str());
    CHECK(fpr == GOLDEN_FINGERPRINT);
    CHECK(alice.Public().Fingerprint() != bob.Public().Fingerprint());

    // Text form.
    const std::string text = EncodePublicKey(alice.Public());
    PublicKey back;
    std::string why;
    CHECK(DecodePublicKey(text, back, &why));
    CHECK(back == alice.Public() && back.name == "Alice");
    std::string crlf, quoted = "Here is my key:\n\n";
    for (char c : text) { if (c == '\n') crlf += '\r'; crlf += c; }
    for (size_t p = 0; p < text.size();) {
        const size_t nl = text.find('\n', p);
        quoted += "> " + text.substr(p, nl - p + 1);
        p = nl + 1;
    }
    CHECK(DecodePublicKey("hello\r\n" + crlf + "bye", back, &why) && back == alice.Public());
    CHECK(DecodePublicKey(quoted, back, &why) && back == alice.Public());
    {
        std::string broken = text;
        const size_t at = broken.find('\n', broken.find("Name:")) + 10;
        broken[at] = broken[at] == 'A' ? 'B' : 'A';
        CHECK(!DecodePublicKey(broken, back, &why));
        CHECK(!DecodePublicKey(text.substr(0, text.size() / 2), back, &why));
        CHECK(!DecodePublicKey("no key here", back, &why));
        std::string star = text;
        star[star.find('\n', star.find("Name:")) + 5] = '*';
        CHECK(!DecodePublicKey(star, back, &why));
    }
    {
        // A low-order X25519 point is refused, when decoding and when locking.
        PublicKey weak = alice.Public();
        std::fill(weak.bytes.begin(), weak.bytes.begin() + 32, (uint8_t)0);
        CHECK(!DecodePublicKey(EncodePublicKey(weak), back, &why));
        bool threw = false;
        try { (void)LockFor({ 1, 2, 3 }, { weak }); } catch (const Error&) { threw = true; }
        CHECK(threw);
        // An encapsulation key that is not reduced mod q is refused.
        PublicKey badEk = alice.Public();
        badEk.bytes[32] = 0xFF; badEk.bytes[33] |= 0x0F;
        CHECK(!DecodePublicKey(EncodePublicKey(badEk), back, &why));
        threw = false;
        try { (void)LockFor({ 1, 2, 3 }, { badEk }); } catch (const Error&) { threw = true; }
        CHECK(threw);
    }

    // One recipient.
    const auto data = RandomBytes(5000, 11);
    std::vector<uint8_t> out;
    UnlockInfo info;
    const auto one = LockFor(data, { alice.Public() });
    CHECK(UnlockFor(one, alice, out, &info) && out == data);
    CHECK(info.formatId == 7 && info.noiseIndex == 3);
    CHECK(!UnlockFor(one, bob, out));
    CHECK(one.size() >= RecipientsSize(1) + LockedBinarySize(data.size(), 3) &&
          one.size() < RecipientsSize(1) + LockedBinarySizeMax(data.size(), 3) + 1);
    // Not a password container, and a password container does not open with a key.
    bool threw = false;
    try { (void)Unlock(one, GoodMain()); } catch (const Error&) { threw = true; }
    CHECK(threw);
    const auto pw = Lock(data, GoodMain(), DecoyPasswords(), nullptr, Opt(3));
    CHECK(!UnlockFor(pw, alice, out));

    // Several recipients, duplicates removed, any of them opens it; others do not.
    const auto three = LockFor(data, { alice.Public(), bob.Public(), carol.Public(), bob.Public() }, 0);
    for (const PrivateKey* k : { &alice, &bob, &carol }) CHECK(UnlockFor(three, *k, out) && out == data);
    std::string err;
    CHECK(!UnlockFor(three, eve, out, nullptr, &err));
    CHECK(err.find("not locked for this key") != std::string::npos);
    CHECK(three.size() >= RecipientsSize(3) + LockedBinarySize(data.size(), 0));

    // The order of the slots is random.
    int aliceFirst = 0;
    for (int i = 0; i < 16; ++i) {
        const auto two = LockFor({ 1, 2, 3, 4 }, { alice.Public(), bob.Public() }, 8);
        // Each key finds its slot wherever it is.
        std::vector<uint8_t> swapped = two;
        std::swap_ranges(swapped.begin(), swapped.begin() + kRecipientSlotSize, swapped.begin() + kRecipientSlotSize);
        CHECK(UnlockFor(swapped, alice, out) && UnlockFor(swapped, bob, out));
        // Count which slot is Alice's: with Bob's slot destroyed, only Alice's remains.
        std::vector<uint8_t> noFirst = two;
        for (size_t k = 0; k < kRecipientSlotSize; ++k) noFirst[k] ^= 0x5A;
        if (!UnlockFor(noFirst, alice, out)) ++aliceFirst;
    }
    CHECK(aliceFirst > 0 && aliceFirst < 16);

    // Limits.
    std::vector<PublicKey> nine;
    for (int i = 0; i < kMaxRecipients + 1; ++i) nine.push_back(PrivateKey::Generate("k").Public());
    threw = false;
    try { (void)LockFor(data, nine); } catch (const Error&) { threw = true; }
    CHECK(threw);
    nine.pop_back();
    const auto eight = LockFor({ 9, 9, 9 }, nine, 8);
    threw = false;
    try { (void)LockFor(data, {}); } catch (const Error&) { threw = true; }
    CHECK(threw);
    CHECK(eight.size() >= RecipientsSize(8));

    // Tampering: any changed byte of a slot, or of the salt after it, is detected (the container's own
    // data is covered by its MACs, tested above; its noise bytes carry nothing).
    for (size_t at : { (size_t)0, (size_t)31, (size_t)32, (size_t)40, (size_t)1119, (size_t)1120, (size_t)1199,
                       (size_t)1200, kRecipientSlotSize - 1, kRecipientSlotSize + 10 }) {
        std::vector<uint8_t> t = one;
        t[at] ^= 0x01;
        CHECK(!UnlockFor(t, alice, out));
    }
    CHECK(!UnlockFor(std::vector<uint8_t>(one.begin(), one.begin() + 2000), alice, out));

    // The slots look like random bytes: byte histogram of 64 slots.
    {
        uint64_t hist[256] = {};
        uint64_t total = 0;
        for (int i = 0; i < 64; ++i) {
            const auto f = LockFor({ 7 }, { alice.Public() }, 8);
            for (size_t k = 0; k < kRecipientSlotSize; ++k) ++hist[f[k]];
            total += kRecipientSlotSize;
        }
        const double chi = detail::ChiSquare(hist, total);
        std::printf("  slot bytes: chi-squared %.1f (255 degrees of freedom)\n", chi);
        CHECK(chi > 170 && chi < 350);
    }

    // Private key file.
    MainPasswords keyPw;
    keyPw.a = "private-key-passphrase";
    const auto keyFile = LockPrivateKey(bob, keyPw);
    const PrivateKey bob2 = UnlockPrivateKey(keyFile, keyPw);
    CHECK(bob2.Public() == bob.Public() && bob2.Name() == bob.Name());
    CHECK(UnlockFor(three, bob2, out) && out == data);
    keyPw.a = "wrong-key-passphrase";
    threw = false;
    try { (void)UnlockPrivateKey(keyFile, keyPw); } catch (const Error&) { threw = true; }
    CHECK(threw);
    // A locked file that is not a key.
    threw = false;
    try { (void)UnlockPrivateKey(pw, GoodMain()); } catch (const Error& e) { threw = std::string(e.what()).find("not a private key") != std::string::npos; }
    CHECK(threw);
}

static void TestHidden()
{
    std::printf("[hidden shares]\n");
    const MainPasswords main = GoodMain();
    const DecoyPasswords decoy = GoodDecoy();

    // Lean containers: no noise, no tail; with or without decoy, compressed or not.
    {
        const auto secret = RandomBytes(3000, 41);
        std::vector<uint8_t> text(20000, 'x');
        LockOptions o;
        o.lean = true;
        const auto locked = Lock(secret, main, DecoyPasswords{}, nullptr, o);
        CHECK(locked.size() == kSaltSize + ((secret.size() + kHeaderSize + kBlockSize - 1) / kBlockSize) * kBlockSize);
        VectorSource src(locked);
        VectorSink sink;
        const UnlockInfo info = UnlockLean(src, sink, main);
        CHECK(sink.bytes == secret && info.noiseIndex == -1);
        CHECK(UnlockFails(locked, main, -1));   // not a noise container
        bool wrong = false;
        try { VectorSource s2(locked); VectorSink k2; UnlockLean(s2, k2, AsDecoy(decoy, main)); } catch (const Error&) { wrong = true; }
        CHECK(wrong);

        const auto fake = RandomBytes(1000, 42);
        const auto both = Lock(text, main, decoy, &fake, o);
        CHECK(both.size() == kSaltSize + 3 * kBlockSize);   // text compressed; the decoy needs 3 half-blocks
        VectorSource s3(both), s4(both);
        VectorSink k3, k4;
        CHECK(UnlockLean(s3, k3, main).compressed && k3.bytes == text);
        UnlockLean(s4, k4, AsDecoy(decoy, main));
        CHECK(k4.bytes == fake);
    }

    // Dispersal: every subset of K pieces rebuilds, fewer do not.
    {
        for (size_t len : { (size_t)1, (size_t)2, (size_t)1000, (size_t)1001, (size_t)4099 }) {
            const auto data = RandomBytes(len, (uint32_t)len);
            const auto pieces = Disperse(data, 3, 5);
            CHECK(pieces.size() == 5 && pieces[0].data.size() == HiddenPieceSize(len, 3));
            int ok = 0;
            for (int a = 0; a < 5; ++a)
                for (int b = a + 1; b < 5; ++b)
                    for (int c = b + 1; c < 5; ++c)
                        ok += Gather({ pieces[c], pieces[a], pieces[b] }) == data;
            CHECK(ok == 10);
            bool few = false;
            try { Gather({ pieces[0], pieces[1], pieces[1] }); } catch (const Error&) { few = true; }
            CHECK(few);
            auto other = Disperse(data, 3, 5);
            bool mixed = false;
            try { Gather({ pieces[0], pieces[1], other[2] }); } catch (const Error&) { mixed = true; }
            CHECK(mixed);
        }
        const auto data = RandomBytes(777, 5);
        const auto p16 = Disperse(data, 16, 16);
        CHECK(Gather(p16) == data);
        const auto p2 = Disperse(data, 2, 16);
        CHECK(Gather({ p2[15], p2[7] }) == data);
    }

    // Covers: load, probe, hide, save, reload, find; samples move by at most 1, alpha never.
    const HiddenKey key(main.EffD()), otherKey("another-password-d");
    struct Case { const char* name; std::vector<uint8_t> file; };
    std::vector<Case> cases = {
        { "PNG RGB 8", MakePng(160, 120, 2, 8, 1) },
        { "PNG RGBA 8", MakePng(150, 101, 6, 8, 2) },
        { "PNG grey 16", MakePng(120, 90, 0, 16, 3) },
        { "PNG grey+alpha 16", MakePng(100, 80, 4, 16, 4) },
        { "BMP 24 bottom-up", MakeBmp(101, 77, 24, 5) },
        { "BMP 32 top-down", MakeBmp(90, -70, 32, 6) },
        { "WAV 16 stereo", MakeWav(30000, 2, 16, 7) },
        { "WAV 24 mono", MakeWav(40000, 1, 24, 8) },
        { "WAV 8 mono", MakeWav(60000, 1, 8, 9) },
    };
    for (const Case& t : cases) {
        auto cover = Cover::Load(t.file);
        CoverKind kind;
        uint64_t probed = 0;
        CHECK(Cover::Probe(t.file.data(), std::min<size_t>(t.file.size(), 65536), t.file.size(), kind, probed));
        CHECK(kind == cover->Kind() && probed == cover->Samples());
        CHECK(cover->Texture() > 0.9);
        HiddenPiece none;
        CHECK(!FindPiece(*cover, key, none));

        HiddenPiece p;
        p.lockId = 0x1122334455667788ull;
        p.index = 2; p.threshold = 2; p.shares = 3;
        p.data = RandomBytes((size_t)HiddenCapacity(cover->Samples()), 77);
        p.containerSize = p.data.size() * 2;
        HidePiece(*cover, key, p);
        const auto saved = cover->Save();
        auto again = Cover::Load(saved);
        HiddenPiece found;
        CHECK(FindPiece(*again, key, found));
        CHECK(found.data == p.data && found.lockId == p.lockId && found.index == 2 && found.containerSize == p.containerSize);
        CHECK(!FindPiece(*again, otherKey, none));

        // Compare the samples of the original and the saved file.
        auto orig = Cover::Load(t.file);
        uint64_t changed = 0;
        bool within = true;
        for (uint64_t i = 0; i < orig->Samples(); ++i) {
            const int32_t a = orig->m->Get(i), b = again->m->Get(i);
            if (a != b) ++changed;
            within &= std::abs(a - b) <= 1;
        }
        CHECK(within);
        // About half the hidden bits needed a change: at most 1 sample in 8 (+ slack).
        CHECK(changed > orig->Samples() / 20 && changed < orig->Samples() / 7);
        if (cover->Kind() == CoverKind::Png) {
            // Alpha and the bytes outside the samples are unchanged: compare whole decoded rows
            // except the used channels.
            const auto& o = orig->m->pixels;
            const auto& n = again->m->pixels;
            CHECK(o.size() == n.size());
            const int ch = orig->m->channels, sb = orig->m->sampleBytes;
            if (ch == 2 || ch == 4) {
                bool alphaSame = true;
                for (size_t px = 0; px < o.size() / (size_t)(ch * sb); ++px)
                    for (int b = 0; b < sb; ++b) alphaSame &= o[(px * ch + ch - 1) * sb + b] == n[(px * ch + ch - 1) * sb + b];
                CHECK(alphaSame);
            }
            CHECK(std::search(saved.begin(), saved.end(), std::begin("tEXtComment"), std::end("tEXtComment") - 1) != saved.end());
        } else {
            CHECK(saved.size() == t.file.size());
            CHECK(std::equal(saved.begin(), saved.begin() + 44, t.file.begin()));   // headers unchanged
        }

        // A piece one byte too large is refused.
        HiddenPiece big = p;
        big.data.push_back(0);
        bool tooBig = false;
        try { auto c2 = Cover::Load(t.file); HidePiece(*c2, key, big); } catch (const Error&) { tooBig = true; }
        CHECK(tooBig);

        // Damage: flip the low bit of many samples: the piece is no longer found.
        auto damaged = Cover::Load(saved);
        for (uint64_t i = 0; i < damaged->Samples(); i += 3) damaged->m->Set(i, damaged->m->Get(i) ^ 1);
        CHECK(!FindPiece(*damaged, key, none));
        std::printf("  %s ok (%llu samples, %llu bytes per share)\n", t.name, (unsigned long long)cover->Samples(),
                    (unsigned long long)HiddenCapacity(cover->Samples()));
    }

    // Unusable files.
    CHECK(LoadFails({ 0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 'J', 'F', 'I', 'F' }));   // JPEG
    CHECK(LoadFails(MakePng(20, 20, 3, 8, 1)));                                  // palette
    {
        auto png = MakePng(20, 20, 2, 8, 1);
        png[40] ^= 1;   // inside a chunk: bad checksum
        CHECK(LoadFails(png));
        auto bmp = MakeBmp(20, 20, 24, 1);
        bmp.resize(bmp.size() - 1);
        CHECK(LoadFails(bmp));
        // Headers claiming huge pictures in a tiny file: refused, nothing read past the end.
        auto huge = MakeBmp(4, 4, 32, 1);
        for (int i = 0; i < 4; ++i) { huge[18 + i] = i < 3 ? 0xFF : 0x7F; huge[22 + i] = i < 3 ? 0xFF : 0x7F; }
        CHECK(LoadFails(huge));
        auto bigPng = MakePng(4, 4, 2, 8, 1);
        CoverKind kind;
        uint64_t samples;
        bigPng[16] = bigPng[17] = bigPng[20] = bigPng[21] = 0x7F;   // IHDR width and height (CRC now wrong too)
        CHECK(LoadFails(bigPng) && !Cover::Probe(bigPng.data(), bigPng.size(), bigPng.size(), kind, samples));
    }
    {
        auto flat = Cover::Load(MakePng(200, 200, 2, 8, 1, true));
        CHECK(flat->Texture() < kMinCoverTexture);
        HiddenPiece p;
        p.index = 1; p.threshold = 2; p.shares = 2; p.data = { 1, 2, 3 }; p.containerSize = 6;
        bool refused = false;
        try { HidePiece(*flat, key, p); } catch (const Error&) { refused = true; }
        CHECK(refused);
    }

    // The whole flow: lean lock with decoy, 3 of 5 pieces in 5 covers, any 3 unlock both.
    {
        const auto secret = RandomBytes(9000, 50);
        const auto fake = RandomBytes(4000, 51);
        LockOptions o;
        o.lean = true;
        const auto container = Lock(secret, main, decoy, &fake, o);
        const auto pieces = Disperse(container, 3, 5);
        std::vector<std::vector<uint8_t>> files;
        for (int i = 0; i < 5; ++i) {
            auto c = Cover::Load(i % 2 ? MakeWav(120000, 2, 16, 60 + i) : MakePng(400, 300, 2, 8, 60 + i));
            HidePiece(*c, key, pieces[(size_t)i]);
            files.push_back(c->Save());
        }
        const std::pair<MainPasswords, std::vector<uint8_t>> expect[2] = { { main, secret }, { AsDecoy(decoy, main), fake } };
        for (const auto& [who, want] : expect) {
            const HiddenKey k(who.EffD());   // the decoy has the same D
            std::vector<HiddenPiece> got;
            for (int i : { 4, 1, 2 }) {
                HiddenPiece p;
                CHECK(FindPiece(*Cover::Load(files[(size_t)i]), k, p));
                got.push_back(p);
            }
            const auto rebuilt = Gather(got);
            CHECK(rebuilt == container);
            VectorSource src(rebuilt);
            VectorSink out;
            UnlockLean(src, out, who);
            CHECK(out.bytes == want);
        }
        std::printf("  3 of 5 covers, secret and decoy ok\n");
    }
}

static void TestRealKdf()
{
    std::printf("[real key derivation cost]\n");
    detail::g_fastKdfForTests = false;
    const MainPasswords main = GoodMain();
    const auto data = RandomBytes(1000, 5);
    for (Kdf k : { Kdf::Argon2id, Kdf::Scrypt, Kdf::Argon2idStrong }) {
        LockOptions o = Opt(3);
        o.kdf = k;
        auto t0 = std::chrono::steady_clock::now();
        const auto locked = Lock(data, main, DecoyPasswords(), nullptr, o);
        auto t1 = std::chrono::steady_clock::now();
        CHECK(Unlock(locked, main, 3) == data);
        auto t2 = std::chrono::steady_clock::now();
        std::printf("  %-14s lock %.2fs, unlock %.2fs\n", KdfName(k), std::chrono::duration<double>(t1 - t0).count(),
                    std::chrono::duration<double>(t2 - t1).count());
    }
    detail::g_fastKdfForTests = true;
}

static void TestStatistics()
{
    std::printf("[statistics / white noise]\n");
    const MainPasswords main = GoodMain();
    const auto wn = WhiteNoise(12345, 3);
    CHECK(wn.size() >= LockedBinarySize(12345, 3) && wn.size() <= LockedBinarySizeMax(12345, 3));

    const auto big = RandomBytes(2000000, 21);
    for (int i = 0; i < 4; ++i) {
        const double chi = ChiSquareOf(Lock(big, main, DecoyPasswords(), nullptr, Opt(0)));
        std::printf("  chi2 run %d: %.1f\n", i + 1, chi);
        CHECK(chi > 150 && chi < 380);
    }
    {
        // Many segments: per-segment correction still gives a random-looking whole file.
        ScopedFormat small(detail::FormatSpec{ 9, Kdf::Argon2id, 1024, 1, 1, 64, "TST9", "test" });
        const double chi = ChiSquareOf(Lock(big, main, DecoyPasswords(), nullptr, Opt(0)));
        std::printf("  chi2 with ~140 segments: %.1f\n", chi);
        CHECK(chi > 150 && chi < 380);
    }
    const std::vector<uint8_t> zeros(1000000, 0);
    const auto lz = Lock(zeros, main, DecoyPasswords(), nullptr, Opt(8));
    std::printf("  chi2 all-zero input: %.1f\n", ChiSquareOf(lz));
    CHECK(Unlock(lz, main, 8) == zeros);
}

static void TestLarge()
{
    std::printf("[large file, 40 MB at 900%% = 7 real segments]\n");
    const MainPasswords main = GoodMain();
    const auto data = RandomBytes(40u * 1024 * 1024, 99);
    auto t0 = std::chrono::steady_clock::now();
    const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
    auto t1 = std::chrono::steady_clock::now();
    const auto back = Unlock(locked, main, 3);
    auto t2 = std::chrono::steady_clock::now();
    CHECK(back == data);
    std::printf("  locked %llu bytes, lock %.2fs, unlock %.2fs (fast KDF)\n", (unsigned long long)locked.size(),
                std::chrono::duration<double>(t1 - t0).count(), std::chrono::duration<double>(t2 - t1).count());
}

// A simulated FIDO2 security key: hmac-secret answers HMAC-SHA-256(the key's own secret, salt).
static std::vector<uint8_t> SimulatedKeyAnswer(uint8_t keyId, const std::vector<uint8_t>& salt)
{
    uint8_t credRandom[32];
    for (int i = 0; i < 32; ++i) credRandom[i] = (uint8_t)(i + keyId * 32);
    CryptoPP::HMAC<CryptoPP::SHA256> mac(credRandom, sizeof(credRandom));
    std::vector<uint8_t> out(32);
    mac.CalculateDigest(out.data(), salt.data(), salt.size());
    return out;
}

// A folder kept in memory, as FolderTarget sees it.
struct MemoryFolder : FolderTarget {
    std::vector<std::string> dirs;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> files;
    VectorSink sink;
    std::string current;
    uint64_t expected = 0;
    void MakeDir(const std::string& path) override { dirs.push_back(path); }
    ByteSink& BeginFile(const std::string& path, uint64_t size) override
    {
        current = path; expected = size; sink.bytes.clear();
        return sink;
    }
    void EndFile() override
    {
        if (sink.bytes.size() != expected) throw Error("wrong size");
        files.emplace_back(current, sink.bytes);
    }
};

static std::vector<uint8_t> FolderStream(const std::vector<FolderEntry>& entries,
                                         const std::vector<std::vector<uint8_t>>& contents)
{
    FolderSource src(entries, [&](size_t i) { return std::make_unique<VectorSource>(contents[i]); });
    std::vector<uint8_t> out((size_t)src.Size());
    src.Read(out.data(), out.size());
    return out;
}

// Extracts `stream` written `step` bytes at a time; empty optional-like flag on error.
static bool Extract(const std::vector<uint8_t>& stream, MemoryFolder& m, size_t step = 0)
{
    try {
        FolderExtractor x(m);
        if (!step) x.Write(stream.data(), stream.size());
        else for (size_t i = 0; i < stream.size(); i += step) x.Write(stream.data() + i, std::min(step, stream.size() - i));
        x.Finish();
        return true;
    } catch (const Error&) {
        return false;
    }
}

// Rewrites the ustar name of the header at `offset` and fixes its checksum.
static void PatchName(std::vector<uint8_t>& s, size_t offset, const std::string& name)
{
    std::memset(&s[offset], 0, 100);
    std::memcpy(&s[offset], name.data(), name.size());
    std::memset(&s[offset + 148], ' ', 8);
    unsigned sum = 0;
    for (size_t i = 0; i < 512; ++i) sum += s[offset + i];
    char buf[8];
    std::snprintf(buf, sizeof(buf), "%06o", sum);
    std::memcpy(&s[offset + 148], buf, 7);
    s[offset + 155] = ' ';
}

static void TestFolders()
{
    std::printf("[folders]\n");
    // Paths.
    for (const char* ok : { "a", "a/b/c.txt", "Read me.md", "\xC3\xA9t\xC3\xA9/caf\xC3\xA9.txt", ".hidden", "a..b", "COM10", "console.txt" })
        CHECK(IsSafeFolderPath(ok));
    for (const char* bad : { "", "/etc/passwd", "../x", "a/../b", "a/./b", "a//b", "a/", "C:/x", "a\\b", "x:y", "con",
                             "NUL.txt", "a/Com1.log", "lpt9", "trailing.", "trailing ", "a\x01" "b", "q?" })
        CHECK(!IsSafeFolderPath(bad));
    CHECK(!IsSafeFolderPath(std::string(4097, 'a')));

    // Round trip: folders, an empty file, block-boundary sizes, long and non-ASCII names.
    const std::string longName = std::string(60, 'd') + "/" + std::string(70, 'f') + ".bin";
    std::vector<FolderEntry> e = {
        { "docs", true, 0 }, { "docs/empty.txt", false, 0 }, { "docs/one.bin", false, 1 },
        { "docs/block.bin", false, 512 }, { "docs/more.bin", false, 513 }, { "\xE6\x97\xA5\xE6\x9C\xAC", true, 0 },
        { "\xE6\x97\xA5\xE6\x9C\xAC/\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB.txt", false, 3000 },
        { std::string(60, 'd'), true, 0 }, { longName, false, 70000 },
    };
    std::vector<std::vector<uint8_t>> c(e.size());
    for (size_t i = 0; i < e.size(); ++i) c[i] = RandomBytes((size_t)e[i].size, (int)i + 70);
    const auto stream = FolderStream(e, c);
    CHECK(stream.size() == FolderStreamSize(e));
    CHECK(stream.size() % 512 == 0);
    CHECK(IsFolderStream(stream.data(), std::min(stream.size(), kFolderProbeSize)));
    CHECK(!IsFolderStream(c[8].data(), kFolderProbeSize));
    CHECK(!IsFolderStream(stream.data(), 100));
    // Frozen: a change in layout would make old folder files open differently.
    CHECK(Sha512Hex(stream.data(), stream.size()).substr(0, 32) == "d507117b5f8264858bc2dafae3354274");
    for (size_t step : { (size_t)0, (size_t)1, (size_t)7, (size_t)512, (size_t)4096 }) {
        MemoryFolder m;
        CHECK(Extract(stream, m, step));
        CHECK(m.dirs == std::vector<std::string>({ "docs", "\xE6\x97\xA5\xE6\x9C\xAC", std::string(60, 'd') }));
        bool same = m.files.size() == 6;
        size_t k = 0;
        for (size_t i = 0; same && i < e.size(); ++i)
            if (!e[i].isDir) same = m.files[k].first == e[i].path && m.files[k].second == c[i], ++k;
        CHECK(same);
    }
    // Reading twice gives the same stream (compression measures first).
    {
        FolderSource src(e, [&](size_t i) { return std::make_unique<VectorSource>(c[i]); });
        std::vector<uint8_t> a((size_t)src.Size()), b(a.size());
        src.Read(a.data(), 1000); src.Rewind(); src.Read(b.data(), b.size());
        CHECK(b == stream);
    }
    // An empty folder is a stream too.
    {
        const auto empty = FolderStream({}, {});
        MemoryFolder m;
        CHECK(Extract(empty, m) && m.dirs.empty() && m.files.empty());
    }
    // Unsafe names are refused when locking.
    bool threw = false;
    try { FolderSource bad({ { "../x", false, 0 } }, nullptr); } catch (const Error&) { threw = true; }
    CHECK(threw);
    // A file that changed size meanwhile.
    threw = false;
    try {
        std::vector<uint8_t> shorter(10);
        FolderSource src({ { "f", false, 11 } }, [&](size_t) { return std::make_unique<VectorSource>(shorter); });
        std::vector<uint8_t> out((size_t)src.Size());
        src.Read(out.data(), out.size());
    } catch (const Error& x) { threw = std::string(x.what()).find("changed") != std::string::npos; }
    CHECK(threw);

    // Crafted streams are refused: a path escaping the folder, a name twice, damage, truncation.
    const auto simple = FolderStream({ { "aaaa", false, 5 }, { "bbbb", false, 5 } }, { RandomBytes(5, 1), RandomBytes(5, 2) });
    const size_t h1 = 1024, h2 = 1024 + 1024;   // after the global header (2 blocks); each file: header + 1 block
    for (const char* evil : { "../aa", "/etc", "a/../../b", "C:\\x", "con" }) {
        auto s = simple; PatchName(s, h1, evil);
        MemoryFolder m; CHECK(!Extract(s, m)); CHECK(m.files.empty());
    }
    { auto s = simple; PatchName(s, h2, "aaaa"); MemoryFolder m; CHECK(!Extract(s, m)); }
    { auto s = simple; s[h1 + 156] = '2'; PatchName(s, h1, "aaaa"); MemoryFolder m; CHECK(!Extract(s, m)); }   // symlink
    { auto s = simple; s[h1 + 10] ^= 1; MemoryFolder m; CHECK(!Extract(s, m)); }                              // checksum
    { auto s = simple; s[0] ^= 1; MemoryFolder m; CHECK(!Extract(s, m)); }                                   // marker
    { auto s = simple; s.resize(s.size() - 512); MemoryFolder m; CHECK(!Extract(s, m)); }                     // end
    { auto s = simple; s.push_back(1); MemoryFolder m; CHECK(!Extract(s, m)); }
    { MemoryFolder m; CHECK(!Extract(RandomBytes(4096, 9), m)); }

    // Through the engine: a folder locks and unlocks like any data.
    const MainPasswords main = GoodMain();

    VectorSink locked;
    {
        FolderSource src(e, [&](size_t i) { return std::make_unique<VectorSource>(c[i]); });
        chaff::Lock(src, nullptr, locked, main, DecoyPasswords(), Opt(3));
    }
    CHECK(Unlock(locked.bytes, main, 3) == stream);
}

static void TestHardwareKey()
{
    std::printf("[hardware key]\n");
    // Frozen values (computed independently in Python): changing any would lock people out.
    const auto prf = HardwareKeyPrfInput();
    CHECK(prf == FromHex("3b509b7b0151ba8a9fed3266c75971ae982c779b46a46f861f276ef1c27cb3cf"));
    const auto salt = HardwareKeySalt(prf);
    CHECK(salt == FromHex("8e124107296e5ff538ee7cef22e13dbdc3b12f89641d51b3b0846c1aa53b67fb"));
    const auto answer = SimulatedKeyAnswer(0, salt);
    CHECK(answer == FromHex("92c5fc90963a5868bb0727ca795cabbfb7849ed45e2775a6b8eea3fb2feb9611"));
    const auto digest = HardwareKeyDigest(answer.data());
    CHECK(digest == FromHex("f6b0765aebbb10018c3460458d39e43c7ee07e4ff9845d831fb234257531c7b8"
                            "914f8c29e144f5b7f064e025db738e74160de470442a35bc35c8e6a895d035ac"));
    MainPasswords both;
    both.keyfile = KeyfileDigest({ 1, 2, 3 });
    both.hardwareKey = digest;
    CHECK(detail::KeyMaterial(both) == FromHex("5f91d053f92fb805171239b2564daa373151f587d7f8a99c5688f64524a5d6a4"
                                               "a414e7e0682da38915d75b5799648ecaac1db68c04603492a24527bf46cf4c7d"));
    // Alone, each is used as is: files locked with a keyfile only are unchanged.
    MainPasswords kfOnly; kfOnly.keyfile = both.keyfile;
    CHECK(detail::KeyMaterial(kfOnly) == both.keyfile);
    MainPasswords hwOnly; hwOnly.hardwareKey = digest;
    CHECK(detail::KeyMaterial(hwOnly) == digest);

    // Lock and unlock with the key; another key, no key, or the key without the keyfile fail.
    MainPasswords main = GoodMain();
    main.hardwareKey = digest;
    const auto data = RandomBytes(2000, 41);
    auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
    CHECK(Unlock(locked, main, 3) == data);
    MainPasswords w = main; w.hardwareKey = HardwareKeyDigest(SimulatedKeyAnswer(1, salt).data());
    CHECK(UnlockFails(locked, w, 3));
    w = main; w.hardwareKey.clear(); CHECK(UnlockFails(locked, w, 3));
    main.keyfile = both.keyfile;
    locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
    CHECK(Unlock(locked, main, 3) == data);
    w = main; w.keyfile.clear(); CHECK(UnlockFails(locked, w, 3));
    w = main; w.hardwareKey.clear(); CHECK(UnlockFails(locked, w, 3));

    // A key that was not read (the app's placeholder) is refused, to lock and to unlock.
    w = main; w.hardwareKey.assign(64, 0);
    bool threw = false;
    try { (void)Lock(data, w, DecoyPasswords(), nullptr, Opt(3)); } catch (const Error& e) { threw = std::string(e.what()).find("security key") != std::string::npos; }
    CHECK(threw);
    CHECK(UnlockFails(locked, w, 3));

    // It counts like a keyfile toward the strength rule.
    MainPasswords weak; weak.a = "short passphrase x";
    const double before = CheckMainPasswords(weak).setBits;
    weak.hardwareKey = digest;
    CHECK(CheckMainPasswords(weak).setBits == before + kKeyfileBits);

    // A private key file that also needs the security key.
    const PrivateKey key = PrivateKey::Generate("Hardware");
    MainPasswords keyPw; keyPw.a = "private-key-passphrase"; keyPw.hardwareKey = digest;
    const auto keyFile = LockPrivateKey(key, keyPw);
    CHECK(UnlockPrivateKey(keyFile, keyPw).Public() == key.Public());
    keyPw.hardwareKey.clear();
    threw = false;
    try { (void)UnlockPrivateKey(keyFile, keyPw); } catch (const Error&) { threw = true; }
    CHECK(threw);
}

// A file locked with a backup key: either key opens it, nothing else does, and it looks like any file.
static void TestBackupKey()
{
    std::printf("[backup key]\n");
    const auto salt = HardwareKeySalt(HardwareKeyPrfInput());
    const auto k0 = HardwareKeyDigest(SimulatedKeyAnswer(0, salt).data());
    const auto k1 = HardwareKeyDigest(SimulatedKeyAnswer(1, salt).data());
    const auto k2 = HardwareKeyDigest(SimulatedKeyAnswer(2, salt).data());
    auto with = [](MainPasswords m, const std::vector<uint8_t>& hw) { m.hardwareKey = hw; m.backupHardwareKey.clear(); return m; };

    MainPasswords main = GoodMain();
    main.hardwareKey = k0;
    main.backupHardwareKey = k1;
    const auto data = RandomBytes(3000, 77);
    for (int round = 0; round < 12; ++round) {
        const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(round % 9));
        CHECK(Unlock(locked, with(main, k0), round % 9) == data);
        CHECK(Unlock(locked, with(main, k1), round % 9) == data);
        CHECK(UnlockFails(locked, with(main, k2), round % 9));
        CHECK(UnlockFails(locked, with(main, {}), round % 9));
        // The slots end the tail: a block never holds them, and the size stays any size.
        CHECK((locked.size() - kSaltSize) % kBlockSize >= kKeySlots * kKeySlotSize);
    }
    // The same file locked without the backup key does not open with the backup key.
    {
        const auto locked = Lock(data, with(main, k0), DecoyPasswords(), nullptr, Opt(3));
        CHECK(Unlock(locked, with(main, k0), 3) == data);
        CHECK(UnlockFails(locked, with(main, k1), 3));
    }
    // With a keyfile too: either key, and the keyfile, are needed.
    {
        MainPasswords m = main;
        m.keyfile = KeyfileDigest({ 9, 8, 7 });
        const auto locked = Lock(data, m, DecoyPasswords(), nullptr, Opt(3));
        CHECK(Unlock(locked, with(m, k1), 3) == data);
        MainPasswords w = with(m, k1); w.keyfile.clear();
        CHECK(UnlockFails(locked, w, 3));
    }
    // The decoy opens without any key, as before.
    {
        const DecoyPasswords decoy = GoodDecoy();
        const auto decoyData = RandomBytes(2500, 78);
        const auto locked = Lock(data, main, decoy, &decoyData, Opt(3));
        CHECK(Unlock(locked, with(main, k1), 3) == data);
        CHECK(Unlock(locked, AsDecoy(decoy, main), 3) == decoyData);
    }
    // Refused: the same key twice, a key that was not read, a backup without the main key.
    auto lockError = [&](const MainPasswords& m) {
        try { (void)Lock(data, m, DecoyPasswords(), nullptr, Opt(3)); return std::string(); }
        catch (const Error& e) { return std::string(e.what()); }
    };
    { MainPasswords m = main; m.backupHardwareKey = k0; CHECK(lockError(m).find("same security key") != std::string::npos); }
    { MainPasswords m = main; m.backupHardwareKey.assign(64, 0); CHECK(lockError(m).find("backup security key was not read") != std::string::npos); }
    { MainPasswords m = main; m.hardwareKey.clear(); CHECK(!lockError(m).empty()); CHECK(!CheckMainPasswords(m).ok); }

    // Lean container (hidden shares), shares, private key.
    {
        LockOptions o = Opt(3); o.lean = true;
        const auto locked = Lock(data, main, DecoyPasswords(), nullptr, o);
        for (const auto& hw : { k0, k1 }) {
            VectorSource src(locked); VectorSink out;
            UnlockLean(src, out, with(main, hw));
            CHECK(out.bytes == data);
        }
    }
    {
        const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
        VectorSource in(locked);
        VectorSink s1, s2, s3;
        SplitShares(in, 2, { &s1, &s2, &s3 });
        VectorSource a(s1.bytes), c(s3.bytes);
        JoinSource join({ &a, &c });
        VectorSink out;
        Unlock(join, out, with(main, k1));
        CHECK(out.bytes == data);
        CHECK(join.Verify());
    }
    {
        const PrivateKey key = PrivateKey::Generate("Backup");
        MainPasswords pw; pw.a = "private-key-passphrase"; pw.hardwareKey = k0; pw.backupHardwareKey = k1;
        const auto file = LockPrivateKey(key, pw);
        CHECK(UnlockPrivateKey(file, with(pw, k1)).Public() == key.Public());
        CHECK(UnlockPrivateKey(file, with(pw, k0)).Public() == key.Public());
    }
    // A source that cannot read at an offset opens it with neither key (the slots cannot be read).
    {
        const auto locked = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
        OneShotSource src(locked);
        VectorSink out;
        bool threw = false;
        try { Unlock(src, out, with(main, k0), 3); } catch (const Error&) { threw = true; }
        CHECK(threw);
    }
}

int main(int argc, char** argv)
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    const std::string arg1 = argc > 1 ? argv[1] : "";
    const bool quick = arg1 == "--quick";

    // Golden files live next to this source file. Deterministic builds (/pathmap) make __FILE__
    // relative to the repository root, so a relative path is resolved from the current folder first,
    // then from the executable's folder (bin\x64\<Configuration>\ is three levels below the root).
    std::filesystem::path goldenDir = std::filesystem::path(__FILE__).parent_path() / "golden";
    if (goldenDir.is_relative() && !std::filesystem::exists(goldenDir) && argc > 0) {
        const auto root = std::filesystem::absolute(argv[0]).parent_path() / ".." / ".." / "..";
        goldenDir = std::filesystem::weakly_canonical(root / goldenDir);
    }
    if (arg1 == "--make-golden") {
        MakeGolden(goldenDir.string());
        return 0;
    }

    detail::g_fastKdfForTests = true;
    try {
        TestGolden(goldenDir.string());
        TestLayers();
        TestNoiseStream();
        TestSuites();
        TestPasswordRules();
        TestSizes();
        TestRoundTrips();
        TestDecoy();
        TestSegments();
        TestStreaming();
        TestFailures();
        TestVersions();
        TestDualMac();
        TestCompression();
        TestSharing();
        TestHidden();
        TestMlKem((goldenDir.parent_path() / "vectors" / "mlkem768.txt").string());
        TestKeysFrozen();
        TestCurve25519();
        TestRecipients();
        TestHardwareKey();
        TestBackupKey();
        TestFolders();
        TestStatistics();
        TestRealKdf();
        TestLockedMemory();
        TestChaChaPaths();
        TestSelfTest();
        if (!quick) TestLarge();
    } catch (const std::exception& e) {
        std::printf("UNEXPECTED EXCEPTION: %s\n", e.what());
        return 2;
    }

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
