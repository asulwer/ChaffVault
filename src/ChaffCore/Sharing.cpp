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

// Multiplication table by a fixed element.
void MulTable(byte m, byte table[256])
{
    for (int v = 0; v < 256; ++v) table[v] = Field().Mul((byte)v, m);
}

// The secret stream: the data, then the check.
class CheckedSource {
public:
    explicit CheckedSource(ByteSource& src) : m_src(src), m_size(src.Size())
    {
        m_hash.Update(reinterpret_cast<const byte*>(kCheckLabel), sizeof(kCheckLabel));
    }
    uint64_t Size() const { return m_size + kCheckSize; }
    void Read(byte* out, size_t len)
    {
        while (len) {
            if (m_pos < m_size) {
                const size_t n = (size_t)std::min<uint64_t>(len, m_size - m_pos);
                m_src.Read(out, n);
                m_hash.Update(out, n);
                out += n; len -= n; m_pos += n;
            } else {
                if (m_pos == m_size) {
                    byte full[CryptoPP::SHA512::DIGESTSIZE];
                    m_hash.Final(full);
                    std::memcpy(m_check, full, kCheckSize);
                    CryptoPP::SecureWipeBuffer(full, sizeof(full));
                }
                const size_t off = (size_t)(m_pos - m_size);
                const size_t n = std::min(len, kCheckSize - off);
                if (n == 0) throw Error("Unexpected end of data.");
                std::memcpy(out, m_check + off, n);
                out += n; len -= n; m_pos += n;
            }
        }
    }
    ~CheckedSource() { CryptoPP::SecureWipeBuffer(m_check, sizeof(m_check)); }
private:
    ByteSource& m_src;
    uint64_t m_size, m_pos = 0;
    CryptoPP::SHA512 m_hash;
    byte m_check[kCheckSize] = {};
};

} // namespace

uint64_t ShareSize(uint64_t dataSize) { return dataSize + kShareOverhead; }

void SplitShares(ByteSource& data, int threshold, const std::vector<ByteSink*>& shares, Progress* progress)
{
    const int n = (int)shares.size();
    if (n < 2 || n > kMaxShares) throw Error("Choose between 2 and " + std::to_string(kMaxShares) + " shares.");
    if (threshold < 2 || threshold > n) throw Error("The number of shares needed must be between 2 and the number of shares.");
    if (data.Size() == 0) throw Error("Nothing to split: the file is empty.");

    auto noise = NewNoiseStream();

    // Distinct random nonzero x coordinates.
    std::vector<byte> xs;
    while ((int)xs.size() < n) {
        const byte x = noise->NextByte();
        if (x && std::find(xs.begin(), xs.end(), x) == xs.end()) xs.push_back(x);
    }
    std::vector<std::array<byte, 256>> mulX(n);
    for (int i = 0; i < n; ++i) {
        MulTable(xs[i], mulX[i].data());
        shares[i]->Write(&xs[i], 1);
    }

    CheckedSource src(data);
    const uint64_t total = src.Size();
    const int k1 = threshold - 1;
    SecByteBlock secret(kChunk), coeffs(kChunk * (size_t)k1);
    std::vector<byte> y(kChunk);

    for (uint64_t done = 0; done < total;) {
        const size_t len = (size_t)std::min<uint64_t>(kChunk, total - done);
        src.Read(secret, len);
        noise->Generate(coeffs, len * (size_t)k1);   // coefficient j of byte t at coeffs[j * len + t]
        for (int i = 0; i < n; ++i) {
            const byte* m = mulX[i].data();
            // Horner: ((c(K-1) x + c(K-2)) x + ... + c1) x + s
            for (size_t t = 0; t < len; ++t) {
                byte acc = 0;
                for (int j = k1 - 1; j >= 0; --j) acc = m[acc ^ coeffs[(size_t)j * len + t]];
                y[t] = acc ^ secret[t];
            }
            shares[i]->Write(y.data(), len);
        }
        done += len;
        Report(progress, "Splitting", (double)done / (double)total);
    }
    CryptoPP::SecureWipeBuffer(y.data(), y.size());
}

void JoinShares(const std::vector<ByteSource*>& in, ByteSink& out, Progress* progress)
{
    const char* const kNoMatch =
        "These shares do not rebuild a file: some are missing (fewer than the number needed), "
        "they come from different splits, or one is damaged.";
    if (in.size() < 2) throw Error("Select at least 2 shares.");
    const uint64_t size = in[0]->Size();
    for (ByteSource* s : in)
        if (s->Size() != size) throw Error(kNoMatch);
    if (size <= kShareOverhead) throw Error("This is not a share: it is too small.");

    // x coordinates; the same share given twice counts once.
    std::vector<ByteSource*> shares;
    std::vector<byte> xs;
    for (ByteSource* s : in) {
        byte x;
        s->Read(&x, 1);
        if (x == 0) throw Error(kNoMatch);
        if (std::find(xs.begin(), xs.end(), x) != xs.end()) continue;
        xs.push_back(x);
        shares.push_back(s);
    }
    if (shares.size() < 2) throw Error("Select at least 2 different shares.");

    // Lagrange coefficients at 0: L_i = prod_{j != i} x_j / (x_j - x_i), "-" being XOR in GF(2^8).
    const size_t n = shares.size();
    std::vector<std::array<byte, 256>> mulL(n);
    for (size_t i = 0; i < n; ++i) {
        byte l = 1;
        for (size_t j = 0; j < n; ++j)
            if (j != i) l = Field().Mul(l, Field().Div(xs[j], (byte)(xs[j] ^ xs[i])));
        MulTable(l, mulL[i].data());
    }

    const uint64_t total = size - 1;             // data + check
    const uint64_t dataSize = total - kCheckSize;
    CryptoPP::SHA512 hash;
    hash.Update(reinterpret_cast<const byte*>(kCheckLabel), sizeof(kCheckLabel));
    SecByteBlock secret(kChunk);
    std::vector<byte> y(kChunk);
    byte check[kCheckSize];

    for (uint64_t done = 0; done < total;) {
        const size_t len = (size_t)std::min<uint64_t>(kChunk, total - done);
        std::memset(secret, 0, len);
        for (size_t i = 0; i < n; ++i) {
            shares[i]->Read(y.data(), len);
            const byte* m = mulL[i].data();
            for (size_t t = 0; t < len; ++t) secret[t] ^= m[y[t]];
        }
        // Data part to the output and the hash, check part kept.
        const size_t dataLen = done < dataSize ? (size_t)std::min<uint64_t>(len, dataSize - done) : 0;
        if (dataLen) {
            hash.Update(secret, dataLen);
            out.Write(secret, dataLen);
        }
        for (size_t t = dataLen; t < len; ++t) check[done + t - dataSize] = secret[t];
        done += len;
        Report(progress, "Joining", (double)done / (double)total);
    }
    CryptoPP::SecureWipeBuffer(y.data(), y.size());

    byte expect[CryptoPP::SHA512::DIGESTSIZE];
    hash.Final(expect);
    const bool ok = CryptoPP::VerifyBufsEqual(expect, check, kCheckSize);
    CryptoPP::SecureWipeBuffer(check, sizeof(check));
    if (!ok) throw Error(kNoMatch);
}

} // namespace chaff
