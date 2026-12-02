// ChaffCore (ChaffVault engine) self tests: layers, cipher suites, password rules, round trips, decoy
// deniability, segmentation/streaming, versions, golden files, failure modes, sizes, statistics.
#define _CRT_SECURE_NO_WARNINGS   // plain fopen for the golden files
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "ChaffCore.h"
#include "Internal.h"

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
    CHECK(AvailableCiphers().size() == 8);

    const MainPasswords main = GoodMain();
    const auto data = RandomBytes(4000, 77);
    const std::vector<CipherSuite> suites = {
        Suite(1), Suite(2), Suite(3), Suite(4), Suite(5), Suite(6), Suite(7), Suite(8),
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
    const std::string gen = GeneratePassword(20);
    CHECK(gen.size() == 20 && EstimateStrength(gen).bits > 100 && GeneratePassword(20) != gen);

    // Word passphrases: 6 words from the EFF list (77.5 bits), enough to lock on their own.
    const std::string phrase = GeneratePassphrase(6);
    CHECK(std::count(phrase.begin(), phrase.end(), ' ') == 5 && phrase != GeneratePassphrase(6));
    CHECK(PassphraseBits(6) > 77 && PassphraseBits(6) < 78);
    MainPasswords pp; pp.a = phrase;
    CHECK(CheckMainPasswords(pp).ok);
    std::printf("  sample passphrase: \"%s\"\n", phrase.c_str());

    m = MainPasswords(); m.a = "password1234";
    r = CheckMainPasswords(m);
    CHECK(!r.ok && r.message.find("too weak") != std::string::npos);
    CHECK(CheckUnlockPasswords(m).ok);
    m.keyfile = KeyfileDigest({ 1, 2, 3 });
    CHECK(CheckMainPasswords(m).ok);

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
    CHECK(Unlock(argonFile, main, 3, nullptr, &info) == data && info.formatId == 2);
    LockOptions scryptOpt = Opt(3);
    scryptOpt.kdf = Kdf::Scrypt;
    const auto scryptFile = Lock(data, main, DecoyPasswords(), nullptr, scryptOpt);
    CHECK(Unlock(scryptFile, main, 3, nullptr, &info) == data && info.formatId == 1);
    LockOptions strongOpt = Opt(3);
    strongOpt.kdf = Kdf::Argon2idStrong;
    const auto strongFile = Lock(data, main, DecoyPasswords(), nullptr, strongOpt);
    CHECK(Unlock(strongFile, main, 3, nullptr, &info) == data && info.formatId == 3);
    // Unlock tries the default format first and the 1 GiB format last.
    CHECK(detail::Formats()[0].id == 2 && detail::Formats().back().id == 3);
    CHECK(!detail::RunKdfsInParallel(detail::Formats().back()) && detail::RunKdfsInParallel(detail::Formats()[0]));
    // With a decoy, the 1 GiB format derives its keys one after the other; both sides open.
    {
        const DecoyPasswords dec = GoodDecoy();
        const auto decoyData = RandomBytes(30000, 32);
        const auto both = Lock(data, main, dec, &decoyData, strongOpt);
        CHECK(Unlock(both, main, 3, nullptr, &info) == data && info.formatId == 3);
        CHECK(Unlock(both, AsDecoy(dec, main), 3) == decoyData);
    }

    // A future build adds format 7: new files use it, every older file still opens.
    std::vector<uint8_t> newFile;
    {
        ScopedFormat newer(detail::FormatSpec{ 7, Kdf::Argon2id, 2048, 2, 1, 32, "TST7", "a future build" });
        CHECK(Unlock(argonFile, main, 3) == data);
        CHECK(Unlock(scryptFile, main, 3) == data);
        newFile = Lock(data, main, DecoyPasswords(), nullptr, Opt(3));
        CHECK(Unlock(newFile, main, 3, nullptr, &info) == data && info.formatId == 7);
    }
    // Today's build does not know format 7.
    CHECK(UnlockFails(newFile, main, 3));

    CHECK(FormatName(1) == "format 1 (scrypt, since first release)");
    CHECK(FormatName(2) == "format 2 (Argon2id, since ChaffVault 2026.12.01)");
    CHECK(FormatName(3) == "format 3 (Argon2id 1 GiB, since ChaffVault 2026.12.02)");
    CHECK(FormatName(7) == "format 7 (unknown)");
    std::string msg;
    try { Unlock(newFile, main, 3); } catch (const Error& e) { msg = e.what(); }
    CHECK(msg.find("newer version of ChaffVault") != std::string::npos);
}

// Golden files: one real container per released format, kept in the repository. Every future
// build must still open them (the "never change a released format" rule, enforced).
static const char* const kGoldenPasswords[] = { "golden-file-password-A1", "golden-file-password-D4" };
static std::string GoldenPlain(int id)
{
    return "ChaffVault golden file, format " + std::to_string(id) + ". Do not regenerate.";
}
static MainPasswords GoldenMain()
{
    MainPasswords m;
    m.a = kGoldenPasswords[0];
    m.d = kGoldenPasswords[1];
    m.enableD = true;
    return m;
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
static const std::pair<int, Kdf> kGoldenFormats[] = { { 1, Kdf::Scrypt }, { 2, Kdf::Argon2id }, { 3, Kdf::Argon2idStrong } };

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
        const std::string plain = GoldenPlain(id);
        const auto locked = Lock(std::vector<uint8_t>(plain.begin(), plain.end()), GoldenMain(), DecoyPasswords(), nullptr, o);
        if (FILE* f = std::fopen(path.c_str(), "wb")) { std::fwrite(locked.data(), 1, locked.size(), f); std::fclose(f); }
        std::printf("wrote %s (%zu bytes)\n", path.c_str(), locked.size());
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
        std::printf("  format %d opens: %s\n", id, FormatName(info.formatId).c_str());
    }
    detail::g_fastKdfForTests = true;
}

// Keys live in whole pages locked into RAM and are wiped on release.
static void TestLockedMemory()
{
    std::printf("[locked key memory]\n");
    const uint8_t* p = nullptr;
    {
        detail::SecByteBlock k(64);
        p = k.data();
        MEMORY_BASIC_INFORMATION mbi{};
        CHECK(::VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi));
        CHECK(mbi.BaseAddress == p && mbi.State == MEM_COMMIT);   // a page of its own
        k.Grow(5000);                                              // reallocation keeps working
        CHECK(k.size() == 5000);
    }
    // Every allocation made so far by the whole test run could be locked.
    CHECK(detail::LockFailureCount() == 0);
    std::printf("  lock failures: %zu\n", detail::LockFailureCount());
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
        TestSuites();
        TestPasswordRules();
        TestSizes();
        TestRoundTrips();
        TestDecoy();
        TestSegments();
        TestStreaming();
        TestFailures();
        TestVersions();
        TestStatistics();
        TestRealKdf();
        TestLockedMemory();
        if (!quick) TestLarge();
    } catch (const std::exception& e) {
        std::printf("UNEXPECTED EXCEPTION: %s\n", e.what());
        return 2;
    }

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
