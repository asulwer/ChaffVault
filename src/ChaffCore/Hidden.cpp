// Hidden shares: information dispersal of a lean container, each piece hidden in the least
// significant bits of a picture (PNG, BMP) or a sound (WAV). See ChaffCore.h.
//
// In a cover of S samples, hidden bit i goes to sample P(i), P a keyed pseudo-random permutation of
// [0, S) (a 4-round Feistel network over the smallest power of 4 >= S, with cycle walking; its round
// function is SipHash-1-3 keyed from the hidden master and S). Bits are hidden least significant
// first:
//   bits [0, 128)        nonce: 16 random bytes, in clear (random-looking like any LSB)
//   bits [128, 512)      header, 48 bytes, encrypted with a keystream keyed by (master, nonce):
//                        [magic 8][lock id 8][index 1][threshold 1][shares 1][0 1]
//                        [container size 8][piece size 4][check 16]
//   bits [512, ...)      piece, encrypted with the same keystream
// check = keyed BLAKE2b-128 of the header's first 32 bytes and the piece, so a damaged or foreign
// piece is ignored rather than spoiling the rebuild.
#include "Internal.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>

#include "hkdf.h"
#include "filters.h"
#include "misc.h"
#include "zlib.h"

namespace chaff {

using namespace detail;
using CryptoPP::byte;

namespace {

constexpr size_t kNonceSize = 16;
constexpr size_t kHeadSize = 48;
constexpr size_t kCheckedHead = 32;
constexpr byte kMagic[8] = { 'C', 'V', 'h', 'i', 'd', 'e', 0x01, 0x00 };
// Decoding limits: no cover may make us allocate more than this.
constexpr uint64_t kMaxImageBytes = 1ull << 30;
constexpr uint64_t kMaxSide = 1ull << 24;   // pixels per row or column: keeps every product in 64 bits

uint32_t GetBE32(const byte* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
void PutBE32(byte* p, uint32_t v) { p[0] = (byte)(v >> 24); p[1] = (byte)(v >> 16); p[2] = (byte)(v >> 8); p[3] = (byte)v; }
uint16_t GetLE16(const byte* p) { return (uint16_t)(p[0] | p[1] << 8); }
uint32_t GetLE32(const byte* p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
void PutLE32(byte* p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (byte)(v >> (8 * i)); }
uint64_t GetLE64(const byte* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }
void PutLE64(byte* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (byte)(v >> (8 * i)); }

// ---------------------------------------------------------------------------------------------
// PNG CRC-32
// ---------------------------------------------------------------------------------------------
uint32_t Crc32(const byte* p, size_t n, uint32_t crc = 0)
{
    static const auto table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    crc = ~crc;
    for (size_t i = 0; i < n; ++i) crc = table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

int Paeth(int a, int b, int c)
{
    const int p = a + b - c, pa = std::abs(p - a), pb = std::abs(p - b), pc = std::abs(p - c);
    return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
}

const byte kPngSig[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };

// ---------------------------------------------------------------------------------------------
// SipHash-1-3 of one 64-bit word: the round function of the position permutation.
// ---------------------------------------------------------------------------------------------
inline uint64_t Rotl(uint64_t x, int b) { return (x << b) | (x >> (64 - b)); }

inline void SipRound(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3)
{
    v0 += v1; v1 = Rotl(v1, 13); v1 ^= v0; v0 = Rotl(v0, 32);
    v2 += v3; v3 = Rotl(v3, 16); v3 ^= v2;
    v0 += v3; v3 = Rotl(v3, 21); v3 ^= v0;
    v2 += v1; v1 = Rotl(v1, 17); v1 ^= v2; v2 = Rotl(v2, 32);
}

inline uint64_t Sip13(uint64_t k0, uint64_t k1, uint64_t m)
{
    uint64_t v0 = k0 ^ 0x736f6d6570736575ull, v1 = k1 ^ 0x646f72616e646f6dull;
    uint64_t v2 = k0 ^ 0x6c7967656e657261ull, v3 = k1 ^ 0x7465646279746573ull;
    v3 ^= m; SipRound(v0, v1, v2, v3); v0 ^= m;
    const uint64_t b = 8ull << 56;
    v3 ^= b; SipRound(v0, v1, v2, v3); v0 ^= b;
    v2 ^= 0xFF;
    SipRound(v0, v1, v2, v3); SipRound(v0, v1, v2, v3); SipRound(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

class Permutation {
public:
    Permutation(const byte key[64], uint64_t n) : m_n(n)
    {
        int bits = 1;
        while (bits < 64 && (1ull << bits) < n) ++bits;
        m_h = (bits + 1) / 2;
        m_mask = (1ull << m_h) - 1;
        for (int r = 0; r < 4; ++r) { m_k[r][0] = GetLE64(key + 16 * r); m_k[r][1] = GetLE64(key + 16 * r + 8); }
    }
    uint64_t operator()(uint64_t i) const
    {
        uint64_t x = i;
        do {
            uint64_t L = x >> m_h, R = x & m_mask;
            for (int r = 0; r < 4; ++r) {
                const uint64_t t = L ^ (Sip13(m_k[r][0], m_k[r][1], R) & m_mask);
                L = R;
                R = t;
            }
            x = (L << m_h) | R;
        } while (x >= m_n);
        return x;
    }
private:
    uint64_t m_n, m_mask;
    int m_h;
    uint64_t m_k[4][2];
};

} // namespace

// =============================================================================================
// Covers
// =============================================================================================
const char* CoverKindName(CoverKind k)
{
    switch (k) {
    case CoverKind::Png: return "PNG";
    case CoverKind::Bmp: return "BMP";
    case CoverKind::Wav: return "WAV";
    }
    return "?";
}


namespace {

[[noreturn]] void Unusable(const std::string& why) { throw Error(why); }

struct PngChunk { uint32_t len; const byte* type; const byte* data; size_t start, end; };

// Walks the chunks of a PNG; f returns false to stop.
template <class F>
void ForEachChunk(const std::vector<byte>& f, F fn)
{
    size_t pos = 8;
    while (pos + 12 <= f.size()) {
        const uint32_t len = GetBE32(&f[pos]);
        if (len > f.size() - pos - 12) Unusable("This PNG file is damaged (a chunk runs past the end).");
        PngChunk c{ len, &f[pos + 4], &f[pos + 8], pos, pos + 12 + (size_t)len };
        if (GetBE32(&f[pos + 8 + len]) != Crc32(&f[pos + 4], 4 + (size_t)len))
            Unusable("This PNG file is damaged (bad checksum).");
        if (!fn(c)) return;
        if (std::memcmp(c.type, "IEND", 4) == 0) return;
        pos = c.end;
    }
}

} // namespace

void Cover::Impl::LoadPng()
{
    const byte* ihdr = nullptr;
    std::string idat;
    size_t firstIdat = 0, lastIdatEnd = 0;
    bool sawIend = false;
    ForEachChunk(file, [&](const PngChunk& c) {
        if (std::memcmp(c.type, "IHDR", 4) == 0) {
            if (c.len != 13) Unusable("This PNG file is damaged (bad header).");
            ihdr = c.data;
        } else if (std::memcmp(c.type, "IDAT", 4) == 0) {
            if (lastIdatEnd && lastIdatEnd != c.start) Unusable("This PNG file is damaged (split image data).");
            if (!firstIdat) firstIdat = c.start;
            lastIdatEnd = c.end;
            idat.append(reinterpret_cast<const char*>(c.data), c.len);
        } else if (std::memcmp(c.type, "IEND", 4) == 0) {
            sawIend = true;
        } else if (std::memcmp(c.type, "acTL", 4) == 0) {
            Unusable("Animated PNG: not supported.");
        }
        return true;
    });
    if (!ihdr || !firstIdat || !sawIend) Unusable("This PNG file is damaged or incomplete.");
    width = GetBE32(ihdr);
    height = GetBE32(ihdr + 4);
    bitDepth = ihdr[8];
    colorType = ihdr[9];
    if (ihdr[10] != 0 || ihdr[11] != 0) Unusable("This PNG file uses an unknown compression or filter method.");
    if (ihdr[12] != 0) Unusable("Interlaced PNG: not supported. Save it again without interlacing.");
    if (colorType == 3) Unusable("PNG with a palette (256 colours or fewer): changing it would show. Use a photo.");
    switch (colorType) {
    case 0: channels = 1; break;
    case 2: channels = 3; break;
    case 4: channels = 2; break;
    case 6: channels = 4; break;
    default: Unusable("This PNG file is damaged (unknown colour type).");
    }
    if (bitDepth != 8 && bitDepth != 16) Unusable("PNG with fewer than 8 bits per sample: not supported.");
    if (width == 0 || height == 0) Unusable("This PNG file is empty.");
    if (width > kMaxSide || height > kMaxSide) Unusable("This picture is too large.");
    sampleBytes = bitDepth / 8;
    pixelBytes = channels * sampleBytes;
    const uint64_t rowBytes = (uint64_t)width * (uint64_t)pixelBytes;
    if (rowBytes * height > kMaxImageBytes) Unusable("This picture is too large.");

    // Inflate, never past the expected size.
    const uint64_t expected = (rowBytes + 1) * height;
    std::vector<byte> raw;   // grows with the data actually there (the header alone could claim 1 GiB)
    try {
        CryptoPP::ZlibDecompressor z;
        const byte* p = reinterpret_cast<const byte*>(idat.data());
        size_t left = idat.size();
        auto drain = [&] {
            const size_t avail = (size_t)z.MaxRetrievable();
            if (raw.size() + avail > expected) Unusable("This PNG file is damaged (too much image data).");
            const size_t old = raw.size();
            raw.resize(old + avail);
            z.Get(raw.data() + old, avail);
        };
        while (left) {
            const size_t n = std::min<size_t>(left, 1 << 16);
            z.Put(p, n);
            p += n;
            left -= n;
            drain();
        }
        z.MessageEnd();
        drain();
    } catch (const CryptoPP::Exception&) {
        Unusable("This PNG file is damaged (bad image data).");
    }
    if (raw.size() != expected) Unusable("This PNG file is damaged (image data too short).");

    // Undo the filters.
    pixels.assign((size_t)(rowBytes * height), 0);
    const size_t rb = (size_t)rowBytes, bpp = (size_t)pixelBytes;
    for (uint32_t y = 0; y < height; ++y) {
        const byte filter = raw[(size_t)y * (rb + 1)];
        const byte* in = &raw[(size_t)y * (rb + 1) + 1];
        byte* out = &pixels[(size_t)y * rb];
        const byte* up = y ? out - rb : nullptr;
        for (size_t x = 0; x < rb; ++x) {
            const int a = x >= bpp ? out[x - bpp] : 0, b = up ? up[x] : 0, c = (up && x >= bpp) ? up[x - bpp] : 0;
            int v = in[x];
            switch (filter) {
            case 0: break;
            case 1: v += a; break;
            case 2: v += b; break;
            case 3: v += (a + b) / 2; break;
            case 4: v += Paeth(a, b, c); break;
            default: Unusable("This PNG file is damaged (unknown row filter).");
            }
            out[x] = (byte)v;
        }
    }

    pngBefore.assign(file.begin(), file.begin() + (ptrdiff_t)firstIdat);
    pngAfter.assign(file.begin() + (ptrdiff_t)lastIdatEnd, file.end());
    const bool alpha = colorType == 4 || colorType == 6;
    perPixel = channels - (alpha ? 1 : 0);   // alpha is never changed
    neighbour = perPixel;
    base = 0;
    rowStride = rowBytes;
    perRow = (uint64_t)width * (uint64_t)perPixel;
    samples = perRow * height;
    enc = bitDepth == 16 ? Enc::U16BE : Enc::U8;
}

std::vector<byte> Cover::Impl::SavePng() const
{
    // Filter every row with the filter giving the smallest sum of absolute values (the usual
    // heuristic), then compress.
    const size_t rb = (size_t)rowStride, bpp = (size_t)pixelBytes;
    std::vector<byte> raw;
    raw.reserve((rb + 1) * height);
    std::vector<byte> cand[5];
    for (auto& c : cand) c.resize(rb);
    for (uint32_t y = 0; y < height; ++y) {
        const byte* row = &pixels[(size_t)y * rb];
        const byte* up = y ? row - rb : nullptr;
        uint64_t best = UINT64_MAX;
        int bestF = 0;
        for (int f = 0; f < 5; ++f) {
            uint64_t sum = 0;
            for (size_t x = 0; x < rb; ++x) {
                const int a = x >= bpp ? row[x - bpp] : 0, b = up ? up[x] : 0, c = (up && x >= bpp) ? up[x - bpp] : 0;
                int pred = 0;
                switch (f) {
                case 1: pred = a; break;
                case 2: pred = b; break;
                case 3: pred = (a + b) / 2; break;
                case 4: pred = Paeth(a, b, c); break;
                }
                const byte v = (byte)(row[x] - pred);
                cand[f][x] = v;
                sum += v < 128 ? v : 256 - v;
            }
            if (sum < best) { best = sum; bestF = f; }
        }
        raw.push_back((byte)bestF);
        raw.insert(raw.end(), cand[bestF].begin(), cand[bestF].end());
    }
    std::string z;
    CryptoPP::ZlibCompressor comp(new CryptoPP::StringSink(z), CryptoPP::Deflator::DEFAULT_DEFLATE_LEVEL);
    comp.Put(raw.data(), raw.size());
    comp.MessageEnd();

    std::vector<byte> out(pngBefore);
    constexpr size_t kIdatChunk = 1 << 16;
    for (size_t pos = 0; pos < z.size(); pos += kIdatChunk) {
        const size_t n = std::min(kIdatChunk, z.size() - pos);
        const size_t at = out.size();
        out.resize(at + 12 + n);
        PutBE32(&out[at], (uint32_t)n);
        std::memcpy(&out[at + 4], "IDAT", 4);
        std::memcpy(&out[at + 8], z.data() + pos, n);
        PutBE32(&out[at + 8 + n], Crc32(&out[at + 4], 4 + n));
    }
    out.insert(out.end(), pngAfter.begin(), pngAfter.end());
    return out;
}

void Cover::Impl::LoadBmp()
{
    const std::vector<byte>& f = file;
    if (f.size() < 54) Unusable("This BMP file is damaged (too short).");
    const uint32_t off = GetLE32(&f[10]), dib = GetLE32(&f[14]);
    if (dib < 40) Unusable("Old-style BMP: not supported.");
    const int32_t w = (int32_t)GetLE32(&f[18]), h = (int32_t)GetLE32(&f[22]);
    const uint16_t planes = GetLE16(&f[26]), bpp = GetLE16(&f[28]);
    const uint32_t comp = GetLE32(&f[30]);
    if (planes != 1 || w <= 0 || h == 0 || h == INT32_MIN) Unusable("This BMP file is damaged.");
    if (bpp != 24 && bpp != 32) Unusable("BMP with " + std::to_string(bpp) + " bits per pixel: only 24 and 32 bits are supported.");
    if (comp != 0) Unusable("Compressed BMP: not supported.");
    const uint64_t rows = (uint64_t)(h < 0 ? -(int64_t)h : h);
    const uint64_t stride = (((uint64_t)w * bpp + 31) / 32) * 4;
    if ((uint64_t)w > kMaxSide || rows > kMaxSide || off > f.size() || rows > (f.size() - off) / stride)
        Unusable("This BMP file is damaged (pixels missing).");
    width = (uint32_t)w;
    height = (uint32_t)rows;
    base = off;
    rowStride = stride;
    perPixel = 3;   // a 32-bit pixel's fourth byte is left alone
    pixelBytes = bpp / 8;
    sampleBytes = 1;
    neighbour = 3;
    perRow = (uint64_t)w * 3;
    samples = perRow * height;
    enc = Enc::U8;
}

void Cover::Impl::LoadWav()
{
    const std::vector<byte>& f = file;
    uint16_t format = 0, chans = 0, bits = 0;
    uint64_t dataOff = 0, dataLen = 0;
    bool haveFmt = false, haveData = false;
    size_t pos = 12;
    while (pos + 8 <= f.size() && !haveData) {
        const uint32_t len = GetLE32(&f[pos + 4]);
        const byte* id = &f[pos];
        const size_t body = pos + 8;
        if (std::memcmp(id, "fmt ", 4) == 0) {
            if (len < 16 || len > f.size() - body) Unusable("This WAV file is damaged (bad format chunk).");
            format = GetLE16(&f[body]);
            chans = GetLE16(&f[body + 2]);
            bits = GetLE16(&f[body + 14]);
            if (format == 0xFFFE && len >= 40) format = GetLE16(&f[body + 24]);   // WAVE_FORMAT_EXTENSIBLE
            haveFmt = true;
        } else if (std::memcmp(id, "data", 4) == 0) {
            dataOff = body;
            dataLen = std::min<uint64_t>(len, f.size() - body);
            haveData = true;
        }
        pos = body + (size_t)len + (len & 1);
    }
    if (!haveFmt || !haveData) Unusable("This WAV file is damaged (format or sound missing).");
    if (format != 1) Unusable("This WAV file is not plain PCM (it is compressed or floating point): not supported.");
    if (bits != 8 && bits != 16 && bits != 24) Unusable("WAV with " + std::to_string(bits) + " bits per sample: only 8, 16 and 24 are supported.");
    if (chans == 0) Unusable("This WAV file is damaged (no channels).");
    sampleBytes = bits / 8;
    const uint64_t frame = (uint64_t)sampleBytes * chans;
    const uint64_t frames = dataLen / frame;
    base = dataOff;
    rowStride = 0;
    perPixel = 1;
    pixelBytes = sampleBytes;
    neighbour = chans;
    samples = frames * chans;
    perRow = std::max<uint64_t>(1, samples);
    enc = bits == 8 ? Enc::U8 : bits == 16 ? Enc::S16LE : Enc::S24LE;
}

Cover::Cover() : m(std::make_unique<Impl>()) {}
Cover::~Cover() = default;
CoverKind Cover::Kind() const { return m->kind; }
uint64_t Cover::Samples() const { return m->samples; }
double Cover::Texture() const { return m->texture; }

std::unique_ptr<Cover> Cover::Load(std::vector<uint8_t> file)
{
    std::unique_ptr<Cover> c(new Cover());
    Impl& i = *c->m;
    i.file = std::move(file);
    const std::vector<byte>& f = i.file;
    if (f.size() >= 8 && std::memcmp(f.data(), kPngSig, 8) == 0) {
        i.kind = CoverKind::Png;
        i.LoadPng();
    } else if (f.size() >= 2 && f[0] == 'B' && f[1] == 'M') {
        i.kind = CoverKind::Bmp;
        i.LoadBmp();
    } else if (f.size() >= 12 && std::memcmp(f.data(), "RIFF", 4) == 0 && std::memcmp(f.data() + 8, "WAVE", 4) == 0) {
        i.kind = CoverKind::Wav;
        i.LoadWav();
    } else {
        Unusable("Not a PNG, BMP or WAV file. JPEG, MP3 and other compressed files cannot hide shares: "
                 "compression would destroy them.");
    }
    if (i.samples == 0) Unusable("This file has no samples.");
    i.MeasureTexture();
    return c;
}

bool Cover::Probe(const uint8_t* h, size_t len, uint64_t fileSize, CoverKind& kind, uint64_t& samples)
{
    if (len >= 33 && std::memcmp(h, kPngSig, 8) == 0 && std::memcmp(h + 12, "IHDR", 4) == 0) {
        const uint64_t w = GetBE32(h + 16), ht = GetBE32(h + 20);
        const int depth = h[24], type = h[25];
        if ((depth != 8 && depth != 16) || h[28] != 0 || w > kMaxSide || ht > kMaxSide) return false;
        const int used = type == 0 || type == 4 ? 1 : type == 2 || type == 6 ? 3 : 0;
        if (!used) return false;
        kind = CoverKind::Png;
        samples = w * ht * (uint64_t)used;
        return samples > 0;
    }
    if (len >= 54 && h[0] == 'B' && h[1] == 'M') {
        const int32_t w = (int32_t)GetLE32(h + 18), ht = (int32_t)GetLE32(h + 22);
        const uint16_t bpp = GetLE16(h + 28);
        if (GetLE32(h + 14) < 40 || GetLE32(h + 30) != 0 || (bpp != 24 && bpp != 32) || w <= 0 || ht == 0 || ht == INT32_MIN ||
            (uint64_t)w > kMaxSide || (uint64_t)(ht < 0 ? -(int64_t)ht : ht) > kMaxSide)
            return false;
        kind = CoverKind::Bmp;
        samples = (uint64_t)w * (uint64_t)(ht < 0 ? -(int64_t)ht : ht) * 3;
        return true;
    }
    if (len >= 12 && std::memcmp(h, "RIFF", 4) == 0 && std::memcmp(h + 8, "WAVE", 4) == 0) {
        uint16_t format = 0, chans = 0, bits = 0;
        size_t pos = 12;
        while (pos + 8 <= len) {
            const uint32_t clen = GetLE32(h + pos + 4);
            if (std::memcmp(h + pos, "fmt ", 4) == 0 && clen >= 16 && pos + 8 + 16 <= len) {
                format = GetLE16(h + pos + 8);
                chans = GetLE16(h + pos + 10);
                bits = GetLE16(h + pos + 22);
                if (format == 0xFFFE && clen >= 40 && pos + 8 + 26 <= len) format = GetLE16(h + pos + 32);
            } else if (std::memcmp(h + pos, "data", 4) == 0) {
                if (format != 1 || chans == 0 || (bits != 8 && bits != 16 && bits != 24)) return false;
                const uint64_t avail = fileSize > pos + 8 ? std::min<uint64_t>(clen, fileSize - pos - 8) : 0;
                const uint64_t frame = (uint64_t)(bits / 8) * chans;
                kind = CoverKind::Wav;
                samples = avail / frame * chans;
                return samples > 0;
            }
            pos += 8 + (size_t)clen + (clen & 1);
        }
    }
    return false;
}

std::vector<uint8_t> Cover::Save() const
{
    return m->kind == CoverKind::Png ? m->SavePng() : m->file;
}

uint64_t HiddenCapacity(uint64_t samples)
{
    const uint64_t bytes = samples / kSamplesPerHiddenBit / 8;
    return bytes > kHiddenOverhead ? bytes - kHiddenOverhead : 0;
}

uint64_t HiddenPieceSize(uint64_t containerSize, int threshold)
{
    return threshold > 0 ? (containerSize + (uint64_t)threshold - 1) / (uint64_t)threshold : 0;
}

// =============================================================================================
// Keys
// =============================================================================================
struct HiddenKey::Impl {
    SecByteBlock master;

    SecByteBlock Expand(const byte* salt, size_t saltLen, const char* what, size_t len) const
    {
        SecByteBlock out(len);
        CryptoPP::HKDF<CryptoPP::SHA512> kdf;
        const std::string info = std::string("ChaffVault hidden/") + what;
        kdf.DeriveKey(out, len, master, master.size(), salt, saltLen,
                      reinterpret_cast<const byte*>(info.data()), info.size());
        return out;
    }
    Permutation Positions(uint64_t samples) const
    {
        byte s[8];
        PutLE64(s, samples);
        const SecByteBlock k = Expand(s, sizeof(s), "positions", 64);
        return Permutation(k.data(), samples);
    }
    std::unique_ptr<KeyStream> Stream(const byte nonce[kNonceSize]) const
    {
        const SecByteBlock k = Expand(nonce, kNonceSize, "stream", 48);
        return std::make_unique<KeyStream>(k.data(), k.data() + 32);
    }
    void Check(const byte* head32, const std::vector<byte>& data, byte out[16]) const
    {
        const SecByteBlock k = Expand(nullptr, 0, "check", 32);
        CryptoPP::BLAKE2b h(k.data(), k.size(), nullptr, 0, nullptr, 0, false, 16);
        h.Update(head32, kCheckedHead);
        if (!data.empty()) h.Update(data.data(), data.size());
        h.TruncatedFinal(out, 16);
    }
};

HiddenKey::HiddenKey(const std::string& d) : m(std::make_unique<Impl>())
{
    m->master = DeriveHiddenMaster(d);
}

HiddenKey::~HiddenKey() = default;

// =============================================================================================
// Dispersal: piece x (1..n) holds, for every group of K container bytes d_0..d_(K-1),
// y = d_0 + d_1 x + ... + d_(K-1) x^(K-1). Any K pieces give a Vandermonde system.
// =============================================================================================
std::vector<HiddenPiece> Disperse(const std::vector<uint8_t>& container, int k, int n)
{
    if (n < 2 || n > kMaxShares) throw Error("Choose between 2 and " + std::to_string(kMaxShares) + " shares.");
    if (k < 2 || k > n) throw Error("The number of shares needed must be between 2 and the number of shares.");
    if (container.empty()) throw Error("Nothing to split.");
    const size_t L = container.size(), m = (size_t)HiddenPieceSize(L, k);
    const uint64_t id = NewNoiseStream()->Next64();
    std::vector<HiddenPiece> pieces((size_t)n);
    for (int x = 1; x <= n; ++x) {
        HiddenPiece& p = pieces[(size_t)x - 1];
        p.lockId = id;
        p.index = x;
        p.threshold = k;
        p.shares = n;
        p.containerSize = L;
        p.data.assign(m, 0);
        byte power = 1;
        for (int t = 0; t < k; ++t) {
            const auto tab = GfMulTable(power);
            for (size_t j = 0; j < m; ++j) {
                const size_t at = j * (size_t)k + (size_t)t;
                if (at < L) p.data[j] ^= tab[container[at]];
            }
            power = GfMul(power, (byte)x);
        }
    }
    return pieces;
}

std::vector<uint8_t> Gather(const std::vector<HiddenPiece>& all)
{
    if (all.empty()) throw Error(kSharesDoNotMatch);
    const HiddenPiece& first = all[0];
    const int k = first.threshold;
    const uint64_t L = first.containerSize;
    const size_t m = (size_t)HiddenPieceSize(L, k);
    std::vector<const HiddenPiece*> use;
    for (const HiddenPiece& p : all) {
        if (p.lockId != first.lockId || p.threshold != k || p.shares != first.shares || p.containerSize != L ||
            p.data.size() != m || p.index < 1 || p.index > first.shares)
            throw Error(kSharesDoNotMatch);
        bool dup = false;
        for (const HiddenPiece* u : use) dup |= u->index == p.index;
        if (!dup && (int)use.size() < k) use.push_back(&p);
    }
    if (k < 2 || (int)use.size() < k) throw Error(kSharesDoNotMatch);

    // Invert V (V[r][t] = x_r^t) by Gauss-Jordan elimination.
    std::vector<std::vector<byte>> a((size_t)k, std::vector<byte>((size_t)(2 * k), 0));
    for (int r = 0; r < k; ++r) {
        byte power = 1;
        for (int t = 0; t < k; ++t) { a[r][t] = power; power = GfMul(power, (byte)use[r]->index); }
        a[r][k + r] = 1;
    }
    for (int c = 0; c < k; ++c) {
        int piv = c;
        while (piv < k && !a[piv][c]) ++piv;
        if (piv == k) throw Error(kSharesDoNotMatch);
        std::swap(a[piv], a[c]);
        const byte inv = GfDiv(1, a[c][c]);
        for (int j = 0; j < 2 * k; ++j) a[c][j] = GfMul(a[c][j], inv);
        for (int r = 0; r < k; ++r) {
            if (r == c || !a[r][c]) continue;
            const byte f = a[r][c];
            for (int j = 0; j < 2 * k; ++j) a[r][j] ^= GfMul(f, a[c][j]);
        }
    }
    // d_t = sum_r W[t][r] y_r with W = V^-1 = a[.][k..2k).
    std::vector<uint8_t> out((size_t)L, 0);
    for (int t = 0; t < k; ++t)
        for (int r = 0; r < k; ++r) {
            const auto tab = GfMulTable(a[t][k + r]);
            const std::vector<byte>& y = use[r]->data;
            for (size_t j = 0; j < m; ++j) {
                const size_t at = j * (size_t)k + (size_t)t;
                if (at < L) out[at] ^= tab[y[j]];
            }
        }
    return out;
}

// =============================================================================================
// Hiding and finding
// =============================================================================================
void HidePiece(Cover& cover, const HiddenKey& key, const HiddenPiece& piece, Progress* progress)
{
    Cover::Impl& c = *cover.m;
    if (c.texture < kMinCoverTexture)
        throw Error("This file is too flat (drawing, screenshot or silence): changes would show.");
    if (piece.data.size() > HiddenCapacity(c.samples)) throw Error("This share does not fit in this file.");
    if (piece.data.size() > UINT32_MAX) throw Error("This share is too large.");

    auto noise = NewNoiseStream();
    byte nonce[kNonceSize];
    noise->Generate(nonce, kNonceSize);
    byte head[kHeadSize] = {};
    std::memcpy(head, kMagic, 8);
    PutLE64(head + 8, piece.lockId);
    head[16] = (byte)piece.index;
    head[17] = (byte)piece.threshold;
    head[18] = (byte)piece.shares;
    PutLE64(head + 20, piece.containerSize);
    PutLE32(head + 28, (uint32_t)piece.data.size());
    key.m->Check(head, piece.data, head + kCheckedHead);

    // The bytes to hide: nonce, then the encrypted header and piece.
    std::vector<byte> bytes(kNonceSize + kHeadSize + piece.data.size());
    std::memcpy(bytes.data(), nonce, kNonceSize);
    std::memcpy(bytes.data() + kNonceSize, head, kHeadSize);
    if (!piece.data.empty()) std::memcpy(bytes.data() + kNonceSize + kHeadSize, piece.data.data(), piece.data.size());
    {
        auto ks = key.m->Stream(nonce);
        std::vector<byte> mask(bytes.size() - kNonceSize);
        ks->Generate(mask.data(), mask.size());
        for (size_t i = 0; i < mask.size(); ++i) bytes[kNonceSize + i] ^= mask[i];
        CryptoPP::SecureWipeBuffer(mask.data(), mask.size());
    }

    const Permutation pos = key.m->Positions(c.samples);
    int32_t lo, hi;
    c.Range(lo, hi);
    const uint64_t bits = (uint64_t)bytes.size() * 8;
    uint32_t coin = 0;
    int coinLeft = 0;
    for (uint64_t i = 0; i < bits; ++i) {
        if ((i & 0xFFFF) == 0) {
            CheckCancel(progress);
            Report(progress, "Hiding the share", (double)i / (double)bits);
        }
        const int bit = (bytes[(size_t)(i >> 3)] >> (i & 7)) & 1;
        const uint64_t s = pos(i);
        const int32_t v = c.Get(s);
        if ((v & 1) == bit) continue;
        if (!coinLeft) { coin = noise->Next32(); coinLeft = 32; }
        const bool up = (coin & 1) != 0;
        coin >>= 1;
        --coinLeft;
        c.Set(s, v == lo ? v + 1 : v == hi ? v - 1 : up ? v + 1 : v - 1);
    }
    CryptoPP::SecureWipeBuffer(bytes.data(), bytes.size());
    CryptoPP::SecureWipeBuffer(head, sizeof(head));
}

bool FindPiece(const Cover& cover, const HiddenKey& key, HiddenPiece& out)
{
    const Cover::Impl& c = *cover.m;
    const uint64_t cap = HiddenCapacity(c.samples);
    if (cap == 0) return false;
    const Permutation pos = key.m->Positions(c.samples);
    uint64_t i = 0;
    auto read = [&](byte* dst, size_t n) {
        for (size_t b = 0; b < n; ++b) {
            byte v = 0;
            for (int k = 0; k < 8; ++k, ++i) v |= (byte)(c.Bit(pos(i)) << k);
            dst[b] = v;
        }
    };
    byte nonce[kNonceSize], head[kHeadSize];
    read(nonce, kNonceSize);
    read(head, kHeadSize);
    auto ks = key.m->Stream(nonce);
    byte mask[kHeadSize];
    ks->Generate(mask, kHeadSize);
    for (size_t b = 0; b < kHeadSize; ++b) head[b] ^= mask[b];
    if (std::memcmp(head, kMagic, 8) != 0) return false;

    HiddenPiece p;
    p.lockId = GetLE64(head + 8);
    p.index = head[16];
    p.threshold = head[17];
    p.shares = head[18];
    p.containerSize = GetLE64(head + 20);
    const uint64_t len = GetLE32(head + 28);
    if (head[19] != 0 || p.shares < 2 || p.shares > kMaxShares || p.threshold < 2 || p.threshold > p.shares ||
        p.index < 1 || p.index > p.shares || len > cap || len != HiddenPieceSize(p.containerSize, p.threshold))
        return false;
    p.data.resize((size_t)len);
    read(p.data.data(), p.data.size());
    std::vector<byte> pm(p.data.size());
    ks->Generate(pm.data(), pm.size());
    for (size_t b = 0; b < pm.size(); ++b) p.data[b] ^= pm[b];

    byte check[16];
    key.m->Check(head, p.data, check);
    if (!CryptoPP::VerifyBufsEqual(check, head + kCheckedHead, 16)) return false;
    out = std::move(p);
    return true;
}

} // namespace chaff
