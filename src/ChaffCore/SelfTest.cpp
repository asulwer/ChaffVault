// Startup self test: known-answer tests of every algorithm the engine uses, run on this computer's
// own code paths. CI only proves the code right on CI's processors; a fault in one SIMD path (such as
// Crypto++ #1362, a wrong ChaCha keystream word on processors without AVX2) shows up only on the
// processors that select it. Running the vectors here, on the user's processor, catches it before a
// file is locked.
//
// Sources of the expected values:
//   AES-256        FIPS-197 appendix C.3
//   Serpent-256    Serpent submission package (Crypto++ TestData/serpentv.dat)
//   Twofish-256    Twofish paper, 256-bit key, I = 3 (TestData/twofishv.dat)
//   Camellia-256   RFC 3713 appendix A
//   ARIA-256       Crypto++ TestData/aria.dat
//   CAST-256       RFC 2612 appendix B
//   XChaCha20      draft-irtf-cfrg-xchacha A.2 (304 keystream bytes; SHA-512 of them stored)
//   XSalsa20       NaCl (naclcrypto-20090308) via Crypto++ TestVectors/salsa.txt (139 bytes)
//   SHA-512        FIPS 180-2 ("abc", one million "a")
//   HMAC-SHA512    RFC 4231 test case 2
//   HKDF-SHA512    RFC 5869 test case 1 inputs with SHA-512, computed with Python's hmac
//   BLAKE2b        keyed, computed with Python's hashlib (the BLAKE2 reference code)
//   Argon2id       RFC 9106 section 5.3
//   scrypt         RFC 7914 section 12
//   DEFLATE        a stream made by zlib (Python, raw DEFLATE, level 9)
// The fast paths (bulk CTR, multi-block ChaCha/Salsa) are checked against the one-block paths that
// the vectors cover, over 4 KiB and at uneven offsets, plus the XChaCha20 counter carry of #1362.
#include "Internal.h"

#include <chrono>
#include <cstring>
#include <string>
#include <vector>

#include "argon2.h"
#include "aria.h"
#include "camellia.h"
#include "cast.h"
#include "chacha.h"
#include "filters.h"
#include "hkdf.h"
#include "osrng.h"
#include "salsa.h"
#include "scrypt.h"
#include "serpent.h"
#include "twofish.h"
#include "zdeflate.h"
#include "zinflate.h"

namespace chaff {

namespace {

using namespace CryptoPP;
using Bytes = std::vector<byte>;

Bytes Hex(const char* s)
{
    auto nibble = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    Bytes out;
    for (; s[0] && s[1]; s += 2) out.push_back((byte)(nibble(s[0]) << 4 | nibble(s[1])));
    return out;
}

Bytes Pattern(size_t n, byte mul, byte add)
{
    Bytes b(n);
    for (size_t i = 0; i < n; ++i) b[i] = (byte)(i * mul + add);
    return b;
}

Bytes Sha512Of(const byte* p, size_t n)
{
    Bytes d(SHA512::DIGESTSIZE);
    SHA512().CalculateDigest(d.data(), p, n);
    return d;
}

class Runner {
public:
    void Check(const char* name, bool ok)
    {
        ++m_result.checks;
        if (!ok && m_result.failed.empty()) m_result.failed = name;
    }
    // A check that throws counts as failed.
    template <class F>
    void Run(const char* name, F f)
    {
        bool ok = false;
        try { ok = f(); } catch (...) { ok = false; }
        Check(name, ok);
    }
    SelfTestResult& Result() { return m_result; }
private:
    SelfTestResult m_result;
};

// ------------------------------------------------------------------------- block ciphers

template <class C>
bool BlockKat(const char* key, const char* plain, const char* cipher)
{
    const Bytes k = Hex(key), p = Hex(plain), c = Hex(cipher);
    typename C::Encryption e(k.data(), k.size());
    byte out[16];
    e.ProcessBlock(p.data(), out);
    return std::memcmp(out, c.data(), 16) == 0;
}

// CTR as the engine uses it (CTR_Mode, 16-byte IV, whole-block big-endian counter) against the
// one-block encryption the known answer covers: in one call (the processor's multi-block path) and
// in uneven pieces. The IV ends near 2^32 so the counter carries across a 32-bit word.
template <class C>
bool CtrMatchesBlocks()
{
    const Bytes key = Pattern(32, 7, 1);
    Bytes iv = Pattern(16, 13, 5);
    iv[12] = iv[13] = iv[14] = 0xFF;
    iv[15] = 0xF0;
    constexpr size_t kLen = 4096;

    Bytes bulk(kLen, 0);
    typename CTR_Mode<C>::Encryption ctr;
    ctr.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    ctr.ProcessData(bulk.data(), bulk.data(), bulk.size());

    Bytes pieces(kLen, 0);
    ctr.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    for (size_t pos = 0, step = 13; pos < kLen; pos += step, step = step * 3 % 509 + 1) {
        const size_t n = std::min(step, kLen - pos);
        ctr.ProcessData(pieces.data() + pos, pieces.data() + pos, n);
    }

    Bytes single(kLen);
    typename C::Encryption e(key.data(), key.size());
    byte counter[16];
    std::memcpy(counter, iv.data(), 16);
    for (size_t off = 0; off < kLen; off += 16) {
        e.ProcessBlock(counter, single.data() + off);
        IncrementCounterByOne(counter, 16);
    }
    return bulk == single && pieces == single;
}

// ------------------------------------------------------------------------- stream ciphers

template <class C>
bool StreamKat(const char* key, const char* iv, size_t len, const char* sha512)
{
    const Bytes k = Hex(key), v = Hex(iv);
    typename C::Encryption c;
    c.SetKeyWithIV(k.data(), k.size(), v.data(), v.size());
    Bytes stream(len, 0);
    c.ProcessData(stream.data(), stream.data(), len);
    return Sha512Of(stream.data(), len) == Hex(sha512);
}

// Keystream in one call (the processor's 4- or 8-block SIMD path) against 64-byte calls (one
// block at a time, the plain path) and uneven pieces.
template <class C>
bool StreamPathsAgree()
{
    const Bytes key = Pattern(32, 11, 3), iv = Pattern(24, 5, 9);
    constexpr size_t kLen = 4096;
    typename C::Encryption c;

    Bytes bulk(kLen, 0);
    c.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    c.ProcessData(bulk.data(), bulk.data(), kLen);

    Bytes blocks(kLen, 0);
    c.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    for (size_t off = 0; off < kLen; off += 64) c.ProcessData(blocks.data() + off, blocks.data() + off, 64);

    Bytes pieces(kLen, 0);
    c.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    for (size_t pos = 0, step = 7; pos < kLen; pos += step, step = step * 5 % 701 + 1) {
        const size_t n = std::min(step, kLen - pos);
        c.ProcessData(pieces.data() + pos, pieces.data() + pos, n);
    }
    return bulk == blocks && pieces == blocks;
}

// Crypto++ #1362: the SSE2 code carried from keystream word 12 into word 13 when the 32-bit block
// counter wrapped inside a 4-block group. Block 404749542 of this XChaCha20 stream wraps it, so the
// stream is started at that block's group ("InitialBlock") and the 4- and 8-block paths (256 and
// 512 bytes in one call) are compared with one block at a time.
bool XChaChaCounterCarry()
{
    const Bytes key = Pattern(32, 1, 0);
    Bytes nonce = Pattern(24, 1, 0x40);
    nonce[23] = 0;
    const word64 firstBlock = 404749540 + 1;
    auto stream = [&](size_t len, size_t piece) {
        XChaCha20::Encryption e;
        e.SetKey(key.data(), key.size(),
                 MakeParameters(Name::IV(), ConstByteArrayParameter(nonce.data(), nonce.size(), false))
                               ("InitialBlock", firstBlock));
        Bytes out(len, 0);
        for (size_t off = 0; off < len; off += piece) e.ProcessData(out.data() + off, out.data() + off, piece);
        out.resize(256);
        return out;
    };
    const Bytes single = stream(256, 64);
    return stream(256, 256) == single && stream(512, 512) == single &&
           single[2 * 64 + 48] == 0 && single[2 * 64 + 49] == 0 && single[2 * 64 + 50] == 0 && single[2 * 64 + 51] == 0;
}

// ------------------------------------------------------------------------- hashes and KDFs

bool Sha512Kats()
{
    const std::string million(1000000, 'a');
    return Sha512Of(reinterpret_cast<const byte*>("abc"), 3) ==
               Hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                   "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") &&
           Sha512Of(reinterpret_cast<const byte*>(million.data()), million.size()) ==
               Hex("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                   "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");
}

bool HmacKat()
{
    const std::string key = "Jefe", msg = "what do ya want for nothing?";
    HMAC<SHA512> mac(reinterpret_cast<const byte*>(key.data()), key.size());
    Bytes out(mac.DigestSize());
    mac.CalculateDigest(out.data(), reinterpret_cast<const byte*>(msg.data()), msg.size());
    return out == Hex("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                      "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
}

bool HkdfKat()
{
    const Bytes ikm(22, 0x0b), salt = Pattern(13, 1, 0), info = Pattern(10, 1, 0xf0);
    Bytes out(42);
    HKDF<SHA512>().DeriveKey(out.data(), out.size(), ikm.data(), ikm.size(), salt.data(), salt.size(),
                             info.data(), info.size());
    return out == Hex("832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb");
}

bool Blake2bKat()
{
    const Bytes key = Pattern(64, 1, 0), msg = Pattern(255, 1, 0);
    BLAKE2b h(key.data(), key.size());
    h.Update(msg.data(), msg.size());
    Bytes out(h.DigestSize());
    h.Final(out.data());
    return out == Hex("142709d62e28fcccd0af97fad0f8465b971e82201dc51070faa0372aa43e9248"
                      "4be1c1e73ba10906d5d1853db6a4106e0a7bf9800d373d6dee2d46d62ef2a461");
}

bool Argon2idKat()
{
    Bytes pwd(32, 0x01), salt(16, 0x02), secret(8, 0x03), ad(12, 0x04), out(32);
    argon2_context ctx{};
    ctx.out = out.data();
    ctx.outlen = (uint32_t)out.size();
    ctx.pwd = pwd.data();
    ctx.pwdlen = (uint32_t)pwd.size();
    ctx.salt = salt.data();
    ctx.saltlen = (uint32_t)salt.size();
    ctx.secret = secret.data();
    ctx.secretlen = (uint32_t)secret.size();
    ctx.ad = ad.data();
    ctx.adlen = (uint32_t)ad.size();
    ctx.t_cost = 3;
    ctx.m_cost = 32;
    ctx.lanes = 4;
    ctx.threads = 4;
    ctx.version = ARGON2_VERSION_13;
    ctx.flags = ARGON2_DEFAULT_FLAGS;
    return argon2id_ctx(&ctx) == ARGON2_OK &&
           out == Hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
}

bool ScryptKats()
{
    Scrypt kdf;
    const byte none = 0;
    Bytes a(64), b(64);
    kdf.DeriveKey(a.data(), a.size(), &none, 0, &none, 0, 16, 1, 1);
    const std::string pw = "password", salt = "NaCl";
    kdf.DeriveKey(b.data(), b.size(), reinterpret_cast<const byte*>(pw.data()), pw.size(),
                  reinterpret_cast<const byte*>(salt.data()), salt.size(), 1024, 8, 16);
    return a == Hex("77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
                    "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906") &&
           b == Hex("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
                    "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");
}

// ------------------------------------------------------------------------- DEFLATE

// zlib's output for 40 numbered lines of text: Crypto++'s decoder must give the text back.
bool InflateKnownStream()
{
    const Bytes raw = Hex(
        "add63b0ec2400c45d19e55780508dbfc5bf6401f608604860c24137eab47a2a740bab5a55b1d3d795357316eab2115e9"
        "438a52425f24356d90c95a4a1de43634fbb3ecbafc6825e6a79c86cbb5977c0fddf79caaf74b0ef9381e6d7e96142b19"
        "5672ac34c54a33ac34c74a0bacb4c44a2b4e26889c53ae1c73e59c2b075d39e9ca5157ceba72d895d36e9c7603379dd3"
        "6e9c76e3b41ba7dd38edc669374ebb71da9dd3ee9c76075f184ebb73da9dd3ee9c76e7b43ba7ddffd5fe01");
    std::string text;
    StringSource(raw.data(), raw.size(), true, new Inflator(new StringSink(text)));
    return text.size() == 2990 &&
           Sha512Of(reinterpret_cast<const byte*>(text.data()), text.size()) ==
               Hex("541310e47dd9730912ec2931675e242bb3aefcfb678f5cd242494f9f085b8061"
                   "09ef2075ab0d9e4f7a1a8ceedd10a8b9c96ba3af6115248b52d64046fd310e87");
}

// Compress and decompress 96 KiB of text, repeats and noise.
bool DeflateRoundTrip()
{
    std::string data;
    for (int i = 0; data.size() < 32768; ++i) data += "line " + std::to_string(i * 7919 % 1000) + " of the self test\n";
    data.append(32768, 'x');
    Bytes noise(32768, 0);
    CTR_Mode<AES>::Encryption ctr;
    const Bytes key(32, 0x5a), iv(16, 0);
    ctr.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    ctr.ProcessData(noise.data(), noise.data(), noise.size());
    data.append(reinterpret_cast<const char*>(noise.data()), noise.size());

    std::string packed, back;
    StringSource(data, true, new Deflator(new StringSink(packed)));
    StringSource(packed, true, new Inflator(new StringSink(back)));
    return back == data && packed.size() < data.size();
}

// ------------------------------------------------------------------------- random numbers

// Not a statistical test: catches a generator that is stuck or returns zeros.
bool RandomLooksAlive()
{
    AutoSeededRandomPool pool;
    byte a[32], b[32];
    pool.GenerateBlock(a, sizeof(a));
    pool.GenerateBlock(b, sizeof(b));
    int distinct = 0;
    for (int i = 1; i < 32; ++i) distinct += a[i] != a[0];
    return std::memcmp(a, b, sizeof(a)) != 0 && distinct > 0;
}

} // namespace

SelfTestResult RunSelfTest()
{
    const auto start = std::chrono::steady_clock::now();
    Runner t;

    t.Run("SHA-512", Sha512Kats);
    t.Run("HMAC-SHA512", HmacKat);
    t.Run("HKDF-SHA512", HkdfKat);
    t.Run("BLAKE2b", Blake2bKat);

    t.Run("AES-256", [] { return BlockKat<AES>(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089"); });
    t.Run("Serpent-256", [] { return BlockKat<Serpent>(
        "00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100",
        "1032547698badcfeefcdab8967452301", "93df9a3cafe387bd999eebe393a17fca"); });
    t.Run("Twofish-256", [] { return BlockKat<Twofish>(
        "d43bb7556ea32e46f2a282b7d45b4e0d57ff739d4dc92c1bd7fc01700cc8216f",
        "90afe91bb288544f2c32dc239b2635e6", "6cb4561c40bf0a9705931cb6d408e7fa"); });
    t.Run("Camellia-256", [] { return BlockKat<Camellia>(
        "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
        "0123456789abcdeffedcba9876543210", "9acc237dff16d76c20ef7c919e3a7509"); });
    t.Run("ARIA-256", [] { return BlockKat<ARIA>(
        "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
        "0123456789abcdeffedcba9876543210", "2f4792014ae2d9b812adbac663dc762b"); });
    t.Run("CAST-256", [] { return BlockKat<CAST256>(
        "2342bb9efa38542cbed0ac83940ac2988d7c47ce264908461cc1b5137ae6b604",
        "00000000000000000000000000000000", "4f6a2038286897b9c9870136553317fa"); });

    t.Run("AES-256 CTR", CtrMatchesBlocks<AES>);
    t.Run("Serpent-256 CTR", CtrMatchesBlocks<Serpent>);
    t.Run("Twofish-256 CTR", CtrMatchesBlocks<Twofish>);
    t.Run("Camellia-256 CTR", CtrMatchesBlocks<Camellia>);
    t.Run("ARIA-256 CTR", CtrMatchesBlocks<ARIA>);
    t.Run("CAST-256 CTR", CtrMatchesBlocks<CAST256>);

    t.Run("XChaCha20", [] { return StreamKat<XChaCha20>(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        "404142434445464748494a4b4c4d4e4f5051525354555658", 304,
        "8581f90ee102770de1cbfa036156d2213ad8bae32e9bb0c1e807de069f1cc43d"
        "88941a55be0c4b01d9f5961964d56e0788dc746e63d9c23ee679a6ea6f9fae08"); });
    t.Run("XSalsa20", [] { return StreamKat<XSalsa20>(
        "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389",
        "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37", 139,
        "d27f2473335e248ea9e29cc9ae680ad144871a54ce3314a12f8d561cfc24a18c"
        "a11060b21768f2c13a39aebfcd6272ab8e9a25228713b4ef1cab6b614fa088c8"); });
    t.Run("XChaCha20 SIMD", StreamPathsAgree<XChaCha20>);
    t.Run("XSalsa20 SIMD", StreamPathsAgree<XSalsa20>);
    t.Run("XChaCha20 counter carry", XChaChaCounterCarry);

    t.Run("Argon2id", Argon2idKat);
    t.Run("scrypt", ScryptKats);
    t.Run("DEFLATE decoder", InflateKnownStream);
    t.Run("DEFLATE round trip", DeflateRoundTrip);
    t.Run("Random generator", RandomLooksAlive);

    SelfTestResult r = t.Result();
    r.milliseconds = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
    return r;
}

} // namespace chaff
