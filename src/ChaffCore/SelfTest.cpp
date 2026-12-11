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
//   Threefish-512  Skein 1.3 golden KAT internals (Crypto++ TestVectors/threefish.txt, vectors 7 and 8)
//   LEA-256        LEA reference vectors, lea_vs.c (Crypto++ TestVectors/lea.txt)
//   Kalyna-256/512 Kalyna reference implementation (Crypto++ TestVectors/kalyna.txt)
//   XChaCha20      draft-irtf-cfrg-xchacha A.2 (304 keystream bytes; SHA-512 of them stored)
//   XSalsa20       NaCl (naclcrypto-20090308) via Crypto++ TestVectors/salsa.txt (139 bytes)
//   SHA-512        FIPS 180-2 ("abc", one million "a")
//   HMAC-SHA512    RFC 4231 test case 2
//   HKDF-SHA512    RFC 5869 test case 1 inputs with SHA-512, computed with Python's hmac
//   BLAKE2b        keyed, computed with Python's hashlib (the BLAKE2 reference code)
//   Argon2id       RFC 9106 section 5.3
//   scrypt         RFC 7914 section 12
//   DEFLATE        a stream made by zlib (Python, raw DEFLATE, level 9)
//   ML-KEM-768     NIST ACVP-Server (key generation and encapsulation test case 26), C2SP Wycheproof
//                  mlkem_768_test case 194 (decapsulation of a modified ciphertext)
//   X25519         RFC 7748 section 6.1
//   Elligator 2    Monocypher's Python reference (tests/gen/elligator.py)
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
#include "kalyna.h"
#include "lea.h"
#include "threefish.h"
#include "osrng.h"
#include "salsa.h"
#include "scrypt.h"
#include "serpent.h"
#include "twofish.h"
#include "zdeflate.h"
#include "zinflate.h"

extern "C" {
#include "monocypher.h"
}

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

Bytes Sha512Of(const Bytes& v) { return Sha512Of(v.data(), v.size()); }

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
    byte out[C::BLOCKSIZE];
    e.ProcessBlock(p.data(), out);
    return p.size() == C::BLOCKSIZE && c.size() == C::BLOCKSIZE && std::memcmp(out, c.data(), C::BLOCKSIZE) == 0;
}

// Threefish-512 with a tweak (the engine leaves it zero; this vector checks the key schedule fully).
bool ThreefishTweakKat()
{
    const Bytes k = Hex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
                        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f");
    const Bytes t = Hex("000102030405060708090a0b0c0d0e0f");
    const Bytes p = Hex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0"
                        "dfdedddcdbdad9d8d7d6d5d4d3d2d1d0cfcecdcccbcac9c8c7c6c5c4c3c2c1c0");
    const Bytes c = Hex("e304439626d45a2cb401cad8d636249a6338330eb06d45dd8b36b90e97254779"
                        "272a0a8d99463504784420ea18c9a725af11dffea10162348927673d5c1caf3d");
    Threefish512::Encryption e;
    e.SetKey(k.data(), k.size(), MakeParameters(Name::Tweak(), ConstByteArrayParameter(t.data(), t.size(), false)));
    byte out[64];
    e.ProcessBlock(p.data(), out);
    return std::memcmp(out, c.data(), 64) == 0;
}

// CTR as the engine uses it (CTR_Mode, one-block IV, whole-block big-endian counter) against the
// one-block encryption the known answer covers: in one call (the processor's multi-block path) and
// in uneven pieces. The IV ends near 2^32 so the counter carries across a 32-bit word.
template <class C>
bool CtrMatchesBlocks()
{
    constexpr size_t B = C::BLOCKSIZE;
    const Bytes key = Pattern(C::MAX_KEYLENGTH, 7, 1);   // the size the engine uses
    Bytes iv = Pattern(B, 13, 5);
    iv[B - 4] = iv[B - 3] = iv[B - 2] = 0xFF;
    iv[B - 1] = 0xF0;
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
    byte counter[B];
    std::memcpy(counter, iv.data(), B);
    for (size_t off = 0; off < kLen; off += B) {
        e.ProcessBlock(counter, single.data() + off);
        IncrementCounterByOne(counter, (unsigned)B);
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
// ML-KEM-768 (mlkem-native): FIPS 203 key generation, encapsulation and decapsulation.
bool MlKemKeyGenKat()
{
    // NIST ACVP-Server ML-KEM-keyGen-FIPS203, ML-KEM-768 test case 26: seed d || z.
    const Bytes coins = Hex("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb"
                            "c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05");
    Bytes ek(1184), dk(2400);
    if (chaff_mlkem_keypair_derand(ek.data(), dk.data(), coins.data()) != 0) return false;
    return Sha512Of(ek) == Hex("f92421003d7de9f6437499996449964ddc69aff53351de02b65351c4f739ee40"
                               "a47ea81c0509703fde54cea8230a4f6f5145f1d3e046d5822498a31190e27c78") &&
           Sha512Of(dk) == Hex("1a2c14349b8f149fc9c5f677abda4b7e6ed9a12c2230e08eeb4050f912ced852"
                               "f49b9bc0a47efd34d788558ea97748d873fe2a6d9f4a1873531d9e4683f45944");
}

bool MlKemEncapsKat()
{
    // NIST ACVP-Server ML-KEM-encapDecap-FIPS203, ML-KEM-768 encapsulation test case 26.
    const Bytes ek = Hex(
        "018a1fc1e2bd2c86099ca1558111661dfc88832419cbeb09e5353c0d210fe7b8460807938f694247b9ab59f302410884"
        "8586ad27e376fc4abca36a300463015b470e819abd6da451a00ca1a4ca85fdab1c348b0640c03f64225e475957e515c2"
        "091c4c7b7c0307662a734cc9c39a6dbf3085a7a671cbc45e4124560d4b9acef99bcbf4364fb59ef725bf7e68c41cc52d"
        "df788ab70c08bcb8723442484bdb4ead3863a3ccc385c83d466aac1920a825c1208384059fac353516cd259cba5bb13f"
        "8052ca89c4c8cf032906442d623c3fad02112a176576dc0af3c2b0f52cb33d69178d09ceba52a641c87b21338c66f1b0"
        "f8c7a39ce46a4c33047f0a5d0f34b3857461dc073e3b4c8e73e453c8e09f9c2b283d349e304c8d1f4a73b45026b8477e"
        "217a0ba28669410b913928ccdb03aefd0c8b4ae5c8c4165e1802c334d68f53f5bfd86aa1ef432e83b8ab34157a27e782"
        "37c81ba70c8ed21827fe2849c5271f443218b112b4fec66095b74a64cba9a9c07713fcc646025787182d03589e209a5e"
        "b671833bea59f6493fa4643393e34579e88aed44c5bb77c9fd6b8f4e214227f825f8e22135530d94c19ec309509da094"
        "f9b3a9272117617132d0f16c7d78bb56145b3bd26be33ac68379a4ef81bf348bc6f4f9178c4a85411b5cebcc02de10c0"
        "db133b2b64c96154b4ce48bb77acb130f3005f90810e4a8c02ca81a9178a19d81cd3a120920088b18322962980a0c376"
        "7d49a5b29313e8c65875675774f5b34c2a2a03ac2ab11595eae43e1d2c3d5fc753da454cfbca3601aba7a130cff84a6e"
        "a82526fda8c2e267a39e054ce43167e3b7a90b6088646c786e0a3c0d4a4e0d24279ca857f0539ede0a2536acbd1fe25d"
        "b105a174babb2f5b462ef05b4b61818db60d261a95737b0659c376d2589f787a1f5187cea0d44578192829ac8cb9089d"
        "d5d95e03388e86600294869a88b8583c49c3013a7a9012997aa31441409a64c611541c3e70b55d28fa83dd4b6d02ab33"
        "14724fb2b60b38f5cdb6f647ec067c80697b8bf1b7f0ab8753919d90b24966497d2e46b6952966cfbca43296ba4ed215"
        "14f991aef705a39a02efe86d1dc547622c48176716565036ff54923758218ec0872fa0643382a3fe5392cb326b47bcc1"
        "3d5a16956c93330b44f4345314b5c80adc00e3427ba3a62b39e5579781591f71925c7bbe246a0aae119b1865751feb27"
        "d280bd316013002496b9f7929869b308f76cc5590a96f54bb0dac28a323831a251b2e65da3415272e91bb03453b71275"
        "beec997318b08c327248208a9d7ba3d8e94d5f31c1f4f0476dc48ad5473fb6662243d71c9939926d6783f774bd723718"
        "8b0b585b4315fa209b2e78980ff8586372cb926a0ed97a018ad1c3e0820abbb05d97e6cf7f42b160d874e27037163a62"
        "9d2b1e84851cee2793720113faf8b79fa3abf232448b71cba6e931120bceaa1363fb678985a20802bc6fb5a2c846ba1c"
        "404cbe0a1b9da6c482b00a288df11d47c906aec63281b170e775bc7555a50f49c8cae3698bb372a447242ac22a836cc4"
        "519b7b53ba1ec02b583a4320f39a4ee2ac80da994e989c8c88891c22c720c2e700d8a43d859a1c302b58ba31a8c0e0ab"
        "cbbbb57626cb6aea0f9898c3d99d7754bdaea7c07b21f23b899db09539e4a021");
    const Bytes m = Hex("e6fdbf2bfa64beeac0fc8b546bdf79004a222e0aa372258f1f403246603258de");
    Bytes ct(1088), ss(32);
    if (ek.size() != 1184 || chaff_mlkem_enc_derand(ct.data(), ss.data(), ek.data(), m.data()) != 0) return false;
    return ss == Hex("35ef26ba6059871449db4367b76aac203869e75362f6e6af7864af6e0de22c88") &&
           Sha512Of(ct) == Hex("9208f0225ef8d1fac686c290e896931bd826286d196bfeedddbbe90ca198d1ea"
                               "13be8d0cc7acf75ee29a61bfc8d227fa718bafddde4e29b047afd00790e20e58");
}

bool MlKemDecapsKat()
{
    // C2SP Wycheproof mlkem_768_test.json test case 194: a modified ciphertext, which must give the
    // implicit-rejection secret (the decapsulation key comes from the seed).
    const Bytes seed = Hex("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d"
                           "8626ed79d451140800e03b59b956f8210e556067407d13dc90fa9e8b872bfb8f");
    const Bytes ct = Hex(
        "c9391085b8d3ea9794212541b2914f08964d33521d3f67ad66096ebfb1f706424b49558f755b5625bae236f2e0079601"
        "c766f7d960808f7e2bb0c7a5e066ed346de628f8c57eebabbb0c22d911548463693ef3ce52a53f7ff415f00e657ae1c5"
        "a48fa5ec6e4be5cf462daffc84d2f6d5ff55dc9bbe8bb0d725ec64fd4cd4bd8dba0a844e8b5ce4b6a28934d7f7a05099"
        "1fe185b506b451dabfad52d52cb2114ca7d9a5cf986c8fdc1bc10ec0c1869e50c03c55a76192a1049aca636ba9020bda"
        "a8d0f58c763b0b89845ca06d4c4ddc21433e16b9c62e44871fdbc05ba218af871fdd7dcfa464e60faa5265264ce1391b"
        "d9a8c5faa7626d5f159b9805b975710a3503a0b858a11c6a647cc0e19ac88b1be9056c95b4d2087d0951d1d2f4992491"
        "117e6347794ba54571ec49bba71af3413d38a30bf5872248d1f6d07c86baf782e73d2637f043d341a00921857d8b21dd"
        "f3e1d6310036ed27af49e5de1b900fe4de79808ff29f9570859612b15adc01fbb265b305b1e3a12ae419da5b74261fa2"
        "84c101da3d8dca8b2e4521aca571ef44a058e844ff32b16d5aaea05f7f3af8e2ab16222e347662eddfb891d0ecc2a55c"
        "5638f9dde92d9a3d544a5f901ac501acd1ea6a010201fcb10ad702c425a94bdf5890d500a2a147eee1d1fcba8c3abe7c"
        "2dfe70f346f033d816a0b2791b4f0b2d956d9ee5971715399a5688302495e2e07c1c8c01527184bcd0c208bc159f2e13"
        "318c0bb3dd24a6a7fc849f83385ed4dba07fe1d7bd5640cc9ed5ccfdd68763cb0d0edf61b292177fc1d2d3c11dd04950"
        "56bcb12558aebcfddef9feb4aebc57afd9023c65cfe65a24e33f1b00111e92e63e011eaf0b212cf95743cd07f5189ece"
        "1f205b7f6fcb2e6b1961b5404cebe47c8cd13b8599d5b49e6d87eeda36e9b8fc4c00635896aa2b75896e336d1b612ee1"
        "3db811e1f07e61748d920f4865f3f11741399dc6162c91ca168a02329dff821d58198712dd558abb099b3a0baf9da1b7"
        "30b2aa73bcf58d74f357b06f7211c804b6c8af16ff3509fad1d35b14bfdced7db8a6a25c48e5956480724daa057cd660"
        "b67ee3e472574182679d485838a6476eac02141075c812af7967ba7c9185cc2abd2a4545b80f3d3104d58d654a57792d"
        "cfabbe9c0715e8de2ef81ef404c8168fd7a43efab3d448e686a088efd26a26159948926723d7eccc39e3c1b719cf8bec"
        "b7be7e964f22cd8cb1b7e25e800ea97d60a64cc0bbd9cb407a3ab9f88f5e29169eeafd4e0322fde6590ae093ce8feeae"
        "98b622caa7556ff426c9e7a404ce69355830a7a67767a76c7d9a97b84bfcf50a02f75c235d2f9c671138049ffc7c8055"
        "926c03eb3fb87f9695185a42eca9a41655873d30a6b3bf428b246223484a8ff61ee3eeafff10e99c2c13a76284d063e5"
        "6ab711a35a85b5383df81da23490f66e8ea3fcba067f5530c6541c2b8f74717c35023e7b9b3956c3ee2ff84ba03ccf4b"
        "4b5321b9240895481bc6d63c1693c1847852f8e97f50a133532ac3ee1e52d464");
    Bytes ek(1184), dk(2400), ss(32);
    if (ct.size() != 1088 || chaff_mlkem_keypair_derand(ek.data(), dk.data(), seed.data()) != 0) return false;
    if (chaff_mlkem_dec(ss.data(), ct.data(), dk.data()) != 0) return false;
    return ss == Hex("d8f24fa38430a171f93f27d46c52e0bc636d0a1fd5b9571951afbf1ad0b895a5");
}

// X25519 (Monocypher): RFC 7748 section 6.1.
bool X25519Kat()
{
    const Bytes a = Hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const Bytes bPub = Hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    Bytes aPub(32), shared(32);
    crypto_x25519_public_key(aPub.data(), a.data());
    crypto_x25519(shared.data(), a.data(), bPub.data());
    return aPub == Hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a") &&
           shared == Hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
}

// Elligator 2 (Monocypher): representative -> point, from Monocypher's Python reference
// (tests/gen/elligator.py, big-integer arithmetic), and the inverse map back.
bool ElligatorKat()
{
    const Bytes r = Hex("673a505e107189ee54ca93310ac42e4545e9e59050aaac6f8b5f64292e47e057");
    Bytes u(32), back(32), again(32);
    crypto_elligator_map(u.data(), r.data());
    if (u != Hex("fe565f4fb81417f1d3b31e6940b34e40ca0ffad817d042e634316babd8027104")) return false;
    if (crypto_elligator_rev(back.data(), u.data(), r[31] & 0xC0) != 0) return false;
    crypto_elligator_map(again.data(), back.data());
    return again == u;
}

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

    t.Run("Threefish-512", [] { return BlockKat<Threefish512>(
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000",
        "b1a2bbc6ef6025bc40eb3822161f36e375d1bb0aee3186fbd19e47c5d479947b"
        "7bc2f8586e35f0cff7e7f03084b0b7b1f1ab3961a580a3e97eb41ea14a6d7bbe"); });
    t.Run("Threefish-512 tweak", ThreefishTweakKat);
    t.Run("LEA-256", [] { return BlockKat<LEA>(
        "4f6779e2bd1e9319c63015acffefd7a791f0ed59df1b700769fe82e2f0668c35",
        "dc31cae3da5e0a11c966b020d7cffede", "eda2042098f667e857a02db8caa7dff2"); });
    t.Run("Kalyna-256/512", [] { return BlockKat<Kalyna256>(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        "606990e9e6b7b67a4bd6d893d72268b78e02c83c3cd7e102fd2e74a8fdfe5dd9"); });

    t.Run("AES-256 CTR", CtrMatchesBlocks<AES>);
    t.Run("Serpent-256 CTR", CtrMatchesBlocks<Serpent>);
    t.Run("Twofish-256 CTR", CtrMatchesBlocks<Twofish>);
    t.Run("Camellia-256 CTR", CtrMatchesBlocks<Camellia>);
    t.Run("ARIA-256 CTR", CtrMatchesBlocks<ARIA>);
    t.Run("CAST-256 CTR", CtrMatchesBlocks<CAST256>);
    t.Run("Threefish-512 CTR", CtrMatchesBlocks<Threefish512>);
    t.Run("LEA-256 CTR", CtrMatchesBlocks<LEA>);
    t.Run("Kalyna-256/512 CTR", CtrMatchesBlocks<Kalyna256>);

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
    t.Run("ML-KEM-768 key generation", MlKemKeyGenKat);
    t.Run("ML-KEM-768 encapsulation", MlKemEncapsKat);
    t.Run("ML-KEM-768 decapsulation", MlKemDecapsKat);
    t.Run("X25519", X25519Kat);
    t.Run("Elligator 2", ElligatorKat);
    t.Run("Random generator", RandomLooksAlive);

    SelfTestResult r = t.Result();
    r.milliseconds = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
    return r;
}

} // namespace chaff
