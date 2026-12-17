// Secret sharing: Shamir's scheme applied to every byte, over GF(2^8) (AES polynomial).
//
// Split: for each secret byte s, a random polynomial p(x) = s + c1 x + ... + c(K-1) x^(K-1); share i
// stores p(x_i), with x_i a random, distinct, nonzero byte stored as the share's first byte. The
// secret is the data followed by a 32-byte check (SHA-512 of a label and the data), so every share
// is information-theoretically independent of the data and random-looking, x_i included.
//
// Join: Lagrange interpolation at x = 0 with whatever shares are given. With K or more shares of one
// split it gives back the data and a matching check; otherwise the check fails.
#include "Internal.h"

#include <algorithm>
#include <cstring>

#include "misc.h"

namespace chaff {

using namespace detail;
using CryptoPP::byte;

const char* const kSharesDoNotMatch =
    "These shares do not rebuild the locked file: some are missing (fewer than the number needed), "
    "they come from different splits, or one is damaged.";

namespace {

constexpr size_t kChunk = 1u << 16;
constexpr size_t kCheckSize = 32;
const char kCheckLabel[] = "ChaffVault share check v1";

struct GF256 {
    byte exp[512], log[256];
    GF256()
    {
        byte x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = x;
            log[x] = (byte)i;
            x = (byte)(x ^ (x << 1) ^ ((x & 0x80) ? 0x1B : 0));   // multiply by 3 modulo 0x11B
        }
        for (int i = 255; i < 512; ++i) exp[i] = exp[i - 255];
        log[0] = 0;
    }
    byte Mul(byte a, byte b) const { return (a && b) ? exp[log[a] + log[b]] : 0; }
    byte Div(byte a, byte b) const { return a ? exp[log[a] + 255 - log[b]] : 0; }
};

const GF256& Field()
{
    static const GF256 f;
    return f;
}

using MulTable = std::array<byte, 256>;

MulTable TableFor(byte m)
{
    MulTable t;
    for (int v = 0; v < 256; ++v) t[v] = Field().Mul((byte)v, m);
    return t;
}

void StartCheck(CryptoPP::SHA512& h) { h.Update(reinterpret_cast<const byte*>(kCheckLabel), sizeof(kCheckLabel)); }

} // namespace

namespace detail {
byte GfMul(byte a, byte b) { return Field().Mul(a, b); }
byte GfDiv(byte a, byte b) { return Field().Div(a, b); }
std::array<byte, 256> GfMulTable(byte m) { return TableFor(m); }
} // namespace detail

uint64_t ShareSize(uint64_t dataSize) { return dataSize + kShareOverhead; }

// =============================================================================================
// Split
// =============================================================================================
struct ShareWriter::Impl {
    std::vector<ByteSink*> shares;
    std::vector<MulTable> mulX;
    int k1 = 1;
    std::unique_ptr<KeyStream> noise;
    CryptoPP::SHA512 hash;
    SecByteBlock coeffs;
    std::vector<byte> y;
    bool finished = false;

    void Emit(const byte* data, size_t len)
    {
        while (len) {
            const size_t n = std::min(len, kChunk);
            noise->Generate(coeffs, n * (size_t)k1);   // coefficient j of byte t at coeffs[j * n + t]
            for (size_t i = 0; i < shares.size(); ++i) {
                const byte* mx = mulX[i].data();
                // Horner: ((c(K-1) x + c(K-2)) x + ... + c1) x + s
                for (size_t t = 0; t < n; ++t) {
                    byte acc = 0;
                    for (int j = k1 - 1; j >= 0; --j) acc = mx[acc ^ coeffs[(size_t)j * n + t]];
                    y[t] = acc ^ data[t];
                }
                shares[i]->Write(y.data(), n);
            }
            data += n;
            len -= n;
        }
    }
};

ShareWriter::ShareWriter(int threshold, const std::vector<ByteSink*>& shares) : m(std::make_unique<Impl>())
{
    const int n = (int)shares.size();
    if (n < 2 || n > kMaxShares) throw Error("Choose between 2 and " + std::to_string(kMaxShares) + " shares.");
    if (threshold < 2 || threshold > n) throw Error("The number of shares needed must be between 2 and the number of shares.");
    m->shares = shares;
    m->k1 = threshold - 1;
    m->noise = NewNoiseStream();
    m->coeffs.New(kChunk * (size_t)m->k1);
    m->y.resize(kChunk);
    StartCheck(m->hash);

    // Distinct random nonzero x coordinates, each share's first byte.
    std::vector<byte> xs;
    while ((int)xs.size() < n) {
        const byte x = m->noise->NextByte();
        if (x && std::find(xs.begin(), xs.end(), x) == xs.end()) xs.push_back(x);
    }
    for (int i = 0; i < n; ++i) {
        m->mulX.push_back(TableFor(xs[i]));
        shares[i]->Write(&xs[i], 1);
    }
}

ShareWriter::~ShareWriter()
{
    if (m && !m->y.empty()) CryptoPP::SecureWipeBuffer(m->y.data(), m->y.size());
}

void ShareWriter::Write(const uint8_t* data, size_t len)
{
    if (m->finished) throw Error("Shares already finished.");
    m->hash.Update(data, len);
    m->Emit(data, len);
}

void ShareWriter::Finish()
{
    if (m->finished) return;
    byte full[CryptoPP::SHA512::DIGESTSIZE];
    m->hash.Final(full);
    m->Emit(full, kCheckSize);
    CryptoPP::SecureWipeBuffer(full, sizeof(full));
    m->finished = true;
}

void SplitShares(ByteSource& data, int threshold, const std::vector<ByteSink*>& shares, Progress* progress)
{
    if (data.Size() == 0) throw Error("Nothing to split: the file is empty.");
    ShareWriter w(threshold, shares);
    const uint64_t total = data.Size();
    SecByteBlock buf(kChunk);
    for (uint64_t done = 0; done < total;) {
        const size_t n = (size_t)std::min<uint64_t>(kChunk, total - done);
        data.Read(buf, n);
        w.Write(buf, n);
        done += n;
        Report(progress, "Splitting", (double)done / (double)total);
    }
    w.Finish();
}

// =============================================================================================
// Join
// =============================================================================================
struct JoinSource::Impl {
    std::vector<ByteSource*> shares;
    std::vector<MulTable> mulL;
    uint64_t dataSize = 0, pos = 0;
    CryptoPP::SHA512 hash;
    std::vector<byte> y;
    int verified = -1;   // -1 not yet, 0 failed, 1 ok

    // Interpolates the next `len` bytes of (data || check) into out.
    void Combine(byte* out, size_t len)
    {
        std::memset(out, 0, len);
        for (size_t i = 0; i < shares.size(); ++i) {
            shares[i]->Read(y.data(), len);
            const byte* mul = mulL[i].data();
            for (size_t t = 0; t < len; ++t) out[t] ^= mul[y[t]];
        }
    }
};

JoinSource::JoinSource(const std::vector<ByteSource*>& in) : m(std::make_unique<Impl>())
{
    if (in.size() < 2) throw Error("Select at least 2 shares.");
    const uint64_t size = in[0]->Size();
    for (ByteSource* s : in)
        if (s->Size() != size) throw Error(kSharesDoNotMatch);
    if (size <= kShareOverhead) throw Error("This is not a share: it is too small.");

    // x coordinates; the same share given twice counts once.
    std::vector<byte> xs;
    for (ByteSource* s : in) {
        byte x;
        s->Read(&x, 1);
        if (x == 0) throw Error(kSharesDoNotMatch);
        if (std::find(xs.begin(), xs.end(), x) != xs.end()) continue;
        xs.push_back(x);
        m->shares.push_back(s);
    }
    if (m->shares.size() < 2) throw Error("Select at least 2 different shares.");

    // Lagrange coefficients at 0: L_i = prod_{j != i} x_j / (x_j - x_i), "-" being XOR in GF(2^8).
    for (size_t i = 0; i < xs.size(); ++i) {
        byte l = 1;
        for (size_t j = 0; j < xs.size(); ++j)
            if (j != i) l = Field().Mul(l, Field().Div(xs[j], (byte)(xs[j] ^ xs[i])));
        m->mulL.push_back(TableFor(l));
    }
    m->dataSize = size - kShareOverhead;
    m->y.resize(kChunk);
    StartCheck(m->hash);
}

JoinSource::~JoinSource()
{
    if (m && !m->y.empty()) CryptoPP::SecureWipeBuffer(m->y.data(), m->y.size());
}

uint64_t JoinSource::Size() const { return m->dataSize; }

void JoinSource::Read(uint8_t* out, size_t len)
{
    if (len > m->dataSize - m->pos) throw Error("Unexpected end of data.");
    while (len) {
        const size_t n = std::min(len, kChunk);
        m->Combine(out, n);
        m->hash.Update(out, n);
        out += n;
        len -= n;
        m->pos += n;
    }
}

bool JoinSource::ReadAt(uint64_t pos, uint8_t* out, size_t len)
{
    if (pos > m->dataSize || len > m->dataSize - pos) return false;
    std::vector<byte> y(len);
    std::memset(out, 0, len);
    for (size_t i = 0; i < m->shares.size(); ++i) {
        if (!m->shares[i]->ReadAt(1 + pos, y.data(), len)) return false;   // after the x coordinate
        const byte* mul = m->mulL[i].data();
        for (size_t t = 0; t < len; ++t) out[t] ^= mul[y[t]];
    }
    CryptoPP::SecureWipeBuffer(y.data(), y.size());
    return true;
}

bool JoinSource::Verify()
{
    if (m->verified >= 0) return m->verified == 1;
    SecByteBlock rest(kChunk);
    while (m->pos < m->dataSize) Read(rest, (size_t)std::min<uint64_t>(kChunk, m->dataSize - m->pos));
    byte check[kCheckSize];
    m->Combine(check, kCheckSize);
    byte expect[CryptoPP::SHA512::DIGESTSIZE];
    m->hash.Final(expect);
    m->verified = CryptoPP::VerifyBufsEqual(expect, check, kCheckSize) ? 1 : 0;
    CryptoPP::SecureWipeBuffer(check, sizeof(check));
    return m->verified == 1;
}

void JoinShares(const std::vector<ByteSource*>& shares, ByteSink& out, Progress* progress)
{
    JoinSource src(shares);
    const uint64_t total = src.Size();
    SecByteBlock buf(kChunk);
    for (uint64_t done = 0; done < total;) {
        const size_t n = (size_t)std::min<uint64_t>(kChunk, total - done);
        src.Read(buf, n);
        out.Write(buf, n);
        done += n;
        Report(progress, "Joining", (double)done / (double)total);
    }
    if (!src.Verify()) throw Error(kSharesDoNotMatch);
}

} // namespace chaff
