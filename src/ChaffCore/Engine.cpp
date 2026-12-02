#include "Internal.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <future>

#include "misc.h"

namespace chaff {

using namespace detail;
using CryptoPP::byte;

namespace {

// Logical stream of X = blocks * data bytes (before scrambling):
//   [     0,    32)  tag0  = HMAC(segment 0 bytes [32, min(L0, X-32)))
//   [    32,    48)  cipher selection descriptor (masked)
//   [    48,  X-32)  ciphertext = inner XOR cascade keystream
//   [  X-32,     X)  final tag = HMAC(bytes [32, X-32))
// inner = [magic 8][plain length 8][random 160][plain data][random padding]
// Overhead 32 + 16 + 176 + 32 = 256 = kHeaderSize.
// The stream is cut in segments of segmentBlocks blocks; each segment is scrambled and
// whitened on its own, so memory use does not depend on the file size.
constexpr uint64_t kTagSize = 32;
constexpr uint64_t kDescPos = 32;
constexpr uint64_t kCipherPos = kDescPos + kDescriptorSize;   // 48
constexpr uint64_t kInnerHeader = 176;                        // magic + length + random
constexpr size_t   kIoChunk = 1u << 20;

void PutLE64(byte* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (byte)(v >> (8 * i)); }
uint64_t GetLE64(const byte* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }

struct Segmentation {
    uint64_t blocks, perSegment, count;
    Segmentation(uint64_t total, uint64_t s) : blocks(total), perSegment(s), count((total + s - 1) / s) {}
    uint64_t Blocks(uint64_t i) const { return std::min(perSegment, blocks - i * perSegment); }
    uint64_t FirstBlock(uint64_t i) const { return i * perSegment; }
};

// ---------------------------------------------------------------------------------------------
// Lock side: produces the logical stream of one data set (main or decoy), segment by segment.
// ---------------------------------------------------------------------------------------------
class StreamWriter {
public:
    StreamWriter(ByteSource& src, const SecByteBlock& master, const CipherSuite& suite,
                 const byte* salt, const FormatSpec& spec, uint64_t total, KeyStream& noise)
        : m_src(src), m_keys(ExpandStreamKeys(master, salt, spec)),
          m_cascade(suite, m_keys, salt, spec), m_spec(spec), m_total(total),
          m_len(src.Size()), m_noise(noise)
    {
        EncodeDescriptor(suite, m_keys, m_desc);
        FormatMagic(spec, m_header);
        PutLE64(m_header + 8, m_len);
        noise.Generate(m_header + 16, kInnerHeader - 16);
        m_finalMac = NewFinalMac(m_keys, spec, total);
    }

    // Fills seg = logical bytes [a, b), then scrambles it as segment `index`.
    void Fill(byte* seg, uint64_t a, uint64_t b, uint64_t index)
    {
        const uint64_t ctEnd = m_total - kTagSize;

        // Inner plaintext + cascade over the ciphertext range.
        const uint64_t lo = std::max(a, kCipherPos), hi = std::min(b, ctEnd);
        if (lo < hi) {
            byte* out = seg + (lo - a);
            uint64_t q = lo - kCipherPos;            // position in the inner stream
            const uint64_t qEnd = hi - kCipherPos;
            while (q < qEnd) {
                if (q < kInnerHeader) {
                    const uint64_t n = std::min(qEnd, kInnerHeader) - q;
                    std::memcpy(out, m_header + q, (size_t)n);
                    out += n; q += n;
                } else if (q < kInnerHeader + m_len) {
                    const uint64_t n = std::min(qEnd, kInnerHeader + m_len) - q;
                    m_src.Read(out, (size_t)n);
                    out += n; q += n;
                } else {
                    const uint64_t n = qEnd - q;
                    m_noise.Generate(out, (size_t)n);
                    out += n; q += n;
                }
            }
            m_cascade.Process(seg + (lo - a), (size_t)(hi - lo));
        }

        // Descriptor (segment 0 only).
        if (a < kCipherPos) std::memcpy(seg + kDescPos - a, m_desc, kDescriptorSize);

        // Final MAC covers [32, X-32) in order.
        const uint64_t mlo = std::max(a, kDescPos), mhi = std::min(b, ctEnd);
        if (mlo < mhi) m_finalMac->Update(seg + (mlo - a), (size_t)(mhi - mlo));

        // tag0 over the authenticated part of segment 0.
        if (a == 0) Tag0(m_keys, m_spec, m_total, seg + kDescPos, (size_t)(std::min(b, ctEnd) - kDescPos), seg);

        // Final tag bytes (may straddle two segments).
        if (b > ctEnd) {
            if (!m_finalDone) { byte full[64]; m_finalMac->Final(full); std::memcpy(m_final, full, kTagSize); m_finalDone = true; }
            const uint64_t from = std::max(a, ctEnd);
            std::memcpy(seg + (from - a), m_final + (from - ctEnd), (size_t)(b - from));
        }

        Scramble(seg, (size_t)(b - a), m_keys, index, false, nullptr, "", 0, 0);
    }

private:
    ByteSource& m_src;
    StreamKeys m_keys;
    Cascade m_cascade;
    const FormatSpec& m_spec;
    uint64_t m_total, m_len;
    KeyStream& m_noise;
    byte m_desc[kDescriptorSize];
    byte m_header[kInnerHeader];
    std::unique_ptr<CryptoPP::HMAC<CryptoPP::SHA512>> m_finalMac;
    byte m_final[kTagSize];
    bool m_finalDone = false;
};

void ApplyWhitening(byte* body, uint64_t blocks, KeyStream& white, bool forward)
{
    uint16_t perm[kBlockSize];
    byte tmp[kBlockSize];
    for (uint64_t b = 0; b < blocks; ++b) {
        byte* blk = body + b * kBlockSize;
        NextBlockPermutation(white, perm);
        std::memcpy(tmp, blk, kBlockSize);
        if (forward) for (size_t p = 0; p < kBlockSize; ++p) blk[perm[p]] = tmp[p];
        else         for (size_t p = 0; p < kBlockSize; ++p) blk[p] = tmp[perm[p]];
    }
    CryptoPP::SecureWipeBuffer(tmp, sizeof(tmp));
}

} // namespace

// =============================================================================================
// Lock
// =============================================================================================
void Lock(ByteSource& data, ByteSource* decoyData, ByteSink& out,
          const MainPasswords& main, const DecoyPasswords& decoy,
          const LockOptions& opt, Progress* progress)
{
    const NoiseLevel& nl = GetNoiseLevel(opt.noiseIndex);
    const uint64_t d = (uint64_t)nl.data;
    const uint64_t size = data.Size();

    if (size == 0) throw Error("Nothing to lock: the secret data is empty.");
    if (!PlainSizeFits(size, opt.noiseIndex))
        throw Error("Secret data is too large for the selected noise level.");

    const CheckResult mainCheck = CheckMainPasswords(main);
    if (!mainCheck.ok) throw Error(mainCheck.message);
    std::string why;
    if (!IsValidSuite(opt.mainSuite, &why)) throw Error("Main encryption: " + why);

    const uint64_t blocks = BlocksForPlain(size, opt.noiseIndex);
    const uint64_t total = blocks * d;

    const bool useDecoy = decoy.enabled;
    if (useDecoy) {
        const CheckResult decoyCheck = CheckDecoyPasswords(decoy, main);
        if (!decoyCheck.ok) throw Error(decoyCheck.message);
        if (!IsValidSuite(opt.decoySuite, &why)) throw Error("Decoy encryption: " + why);
        if (!decoyData || decoyData->Size() == 0) throw Error("Decoy is enabled but the decoy data is empty.");
        // Any decoy that fits works (the rest is random padding). A decoy close to the secret's
        // size is more plausible: the UI shows that range as a hint.
        if (BlocksForPlain(decoyData->Size(), opt.noiseIndex) > blocks) {
            const Range r = DecoySizeRange(size, opt.noiseIndex);
            char buf[160];
            std::snprintf(buf, sizeof(buf), "The decoy is too large: it must be at most %llu bytes.",
                          (unsigned long long)r.sup);
            throw Error(buf);
        }
    }

    // Newest format using the requested KDF.
    const FormatSpec* chosen = nullptr;
    for (const FormatSpec& f : Formats())
        if (f.kdf == opt.kdf) { chosen = &f; break; }
    if (!chosen) throw Error("No container format uses the requested key derivation.");
    const FormatSpec& spec = *chosen;
    auto noise = NewNoiseStream();
    const size_t tail = (size_t)(noise->Next32() % (uint32_t)(kMaxTail + 1));
    byte salt[kSaltSize];
    noise->Generate(salt, kSaltSize);

    // Keys: the derivations run in parallel, unless they need too much memory at once.
    Report(progress, "Deriving keys", 0.0);
    const std::string& D = main.EffD();
    const auto policy = RunKdfsInParallel(spec) ? std::launch::async : std::launch::deferred;
    auto fWhite = std::async(policy, [&] { return DeriveWhiteMaster(spec, salt, D); });
    std::future<SecByteBlock> fDecoy;
    if (useDecoy)
        fDecoy = std::async(policy, [&] {
            return DeriveSetMaster(spec, salt, decoy.EffA(), decoy.EffB(), decoy.EffC(), D, {});
        });
    const SecByteBlock mainMaster = DeriveSetMaster(spec, salt, main.EffA(), main.EffB(), main.EffC(), D, main.keyfile);
    const WhiteKeys whiteKeys = ExpandWhiteKeys(fWhite.get(), salt, spec);
    SecByteBlock decoyMaster;
    if (useDecoy) decoyMaster = fDecoy.get();
    CheckCancel(progress);

    StreamWriter mainWriter(data, mainMaster, opt.mainSuite, salt, spec, total, *noise);
    std::unique_ptr<StreamWriter> decoyWriter;
    if (useDecoy)
        decoyWriter = std::make_unique<StreamWriter>(*decoyData, decoyMaster, opt.decoySuite, salt, spec, total, *noise);

    const int adjSlot = nl.slots - 1;
    const int aspectMain = (int)(noise->Next32() % (uint32_t)nl.aspects);
    int aspectDecoy = -1;
    if (useDecoy)
        aspectDecoy = (aspectMain + 1 + (int)(noise->Next32() % (uint32_t)(nl.aspects - 1))) % nl.aspects;

    KeyStream white(whiteKeys.key.data(), whiteKeys.iv.data());
    const Segmentation segs(blocks, spec.segmentBlocks);
    const uint64_t maxSeg = segs.Blocks(0);
    std::vector<byte> mainSeg((size_t)(maxSeg * d)), decoySeg(useDecoy ? (size_t)(maxSeg * d) : 0);
    std::vector<byte> body((size_t)(maxSeg * kBlockSize)), adj((size_t)(maxSeg * d)), tailBytes(tail);
    char stage[64];

    out.Write(salt, kSaltSize);

    for (uint64_t i = 0; i < segs.count; ++i) {
        const uint64_t nb = segs.Blocks(i);
        const uint64_t a = segs.FirstBlock(i) * d, b = a + nb * d;
        std::snprintf(stage, sizeof(stage), segs.count > 1 ? "Locking segment %llu/%llu" : "Locking",
                      (unsigned long long)(i + 1), (unsigned long long)segs.count);
        Report(progress, stage, 0.05 + 0.95 * (double)i / (double)segs.count);

        // Layers 1 + 2 for this segment.
        mainWriter.Fill(mainSeg.data(), a, b, i);
        if (useDecoy) decoyWriter->Fill(decoySeg.data(), a, b, i);

        // Layer 3: slots, noise, chi-squared correction, permutation.
        uint64_t hist[256] = {};
        if (i == 0) for (byte v : salt) ++hist[v];
        for (uint64_t k = 0; k < nb; ++k) {
            byte* blk = body.data() + k * kBlockSize;
            for (int s = 0; s < nl.slots; ++s) {
                if (s == adjSlot) continue;
                byte* slot = blk + (size_t)s * d;
                if (s == aspectMain)       std::memcpy(slot, mainSeg.data() + k * d, (size_t)d);
                else if (s == aspectDecoy) std::memcpy(slot, decoySeg.data() + k * d, (size_t)d);
                else                       noise->Generate(slot, (size_t)d);
                for (size_t t = 0; t < d; ++t) ++hist[slot[t]];
            }
        }
        const bool last = (i + 1 == segs.count);
        if (last) {
            noise->Generate(tailBytes.data(), tail);   // the tail hides the "48 + 960 n" pattern
            for (byte v : tailBytes) ++hist[v];
        }
        noise->Generate(adj.data(), (size_t)(nb * d));
        ChiSquareAdjust(hist, adj.data(), (size_t)(nb * d), *noise);
        for (uint64_t k = 0; k < nb; ++k)
            std::memcpy(body.data() + k * kBlockSize + (size_t)adjSlot * d, adj.data() + k * d, (size_t)d);

        ApplyWhitening(body.data(), nb, white, true);
        out.Write(body.data(), (size_t)(nb * kBlockSize));
    }
    if (tail) out.Write(tailBytes.data(), tail);

    CryptoPP::SecureWipeBuffer(mainSeg.data(), mainSeg.size());
    if (!decoySeg.empty()) CryptoPP::SecureWipeBuffer(decoySeg.data(), decoySeg.size());
    Report(progress, "Done", 1.0);
}

// =============================================================================================
// Unlock
// =============================================================================================
UnlockInfo Unlock(ByteSource& locked, ByteSink& out, const MainPasswords& passwords,
                  int noiseHint, Progress* progress)
{
    const uint64_t size = locked.Size();

    if (!IsValidLockedSize(size)) throw Error("This is not a locked container: it is too small.");
    const CheckResult check = CheckUnlockPasswords(passwords);
    if (!check.ok) throw Error(check.message);

    const uint64_t blocks = (size - kSaltSize) / kBlockSize;   // the tail is ignored

    // The noise level is not stored: try them all (the hint first, then the default). The keys
    // and the whitening permutation do not depend on it, so each extra level only costs the
    // gather + unscramble + tag check of segment 0 for each of its aspects.
    std::vector<int> levels;
    if (noiseHint >= 0 && noiseHint < kNoiseLevelCount) levels.push_back(noiseHint);
    if (std::find(levels.begin(), levels.end(), kDefaultNoiseLevel) == levels.end()) levels.push_back(kDefaultNoiseLevel);
    for (int i = 0; i < kNoiseLevelCount; ++i)
        if (std::find(levels.begin(), levels.end(), i) == levels.end()) levels.push_back(i);
    int totalAspects = 0;
    for (int li : levels) totalAspects += GetNoiseLevel(li).aspects;

    byte salt[kSaltSize];
    locked.Read(salt, kSaltSize);

    // Read the largest first segment any known format may use; later segments are streamed.
    uint64_t maxSeg = 0;
    for (const FormatSpec& f : Formats()) maxSeg = std::max(maxSeg, f.segmentBlocks);
    const uint64_t prefixBlocks = std::min(blocks, maxSeg);
    std::vector<byte> prefix((size_t)(prefixBlocks * kBlockSize));
    locked.Read(prefix.data(), prefix.size());

    const std::string& D = passwords.EffD();
    const auto& formats = Formats();
    char stage[96];
    std::string skipped;   // formats that could not be tried for lack of memory

    for (size_t fi = 0; fi < formats.size(); ++fi) {
        const FormatSpec& spec = formats[fi];
        const double fbase = (double)fi / (double)formats.size();
        Report(progress, "Deriving keys", fbase);

        SecByteBlock master, whiteMaster;
        try {
            auto fWhite = std::async(RunKdfsInParallel(spec) ? std::launch::async : std::launch::deferred,
                                     [&] { return DeriveWhiteMaster(spec, salt, D); });
            master = DeriveSetMaster(spec, salt, passwords.EffA(), passwords.EffB(), passwords.EffC(), D,
                                     passwords.keyfile);
            whiteMaster = fWhite.get();
        } catch (const KdfMemoryError&) {
            // A file of another format must still open on a computer short of memory.
            skipped += skipped.empty() ? "" : ", ";
            skipped += FormatName(spec.id);
            continue;
        }
        const StreamKeys keys = ExpandStreamKeys(master, salt, spec);
        const WhiteKeys whiteKeys = ExpandWhiteKeys(whiteMaster, salt, spec);

        const Segmentation segs(blocks, spec.segmentBlocks);
        const uint64_t nb0 = segs.Blocks(0);

        // Segment 0: undo the whitening once, then look for the (noise level, aspect) pair whose
        // tag0 matches.
        std::vector<byte> body(prefix.begin(), prefix.begin() + (ptrdiff_t)(nb0 * kBlockSize));
        KeyStream white(whiteKeys.key.data(), whiteKeys.iv.data());
        ApplyWhitening(body.data(), nb0, white, false);

        std::vector<byte> seg;
        int aspect = -1, level = -1, tried = 0;
        CipherSuite suite;
        for (int li : levels) {
            const NoiseLevel& cand = GetNoiseLevel(li);
            const uint64_t cd = (uint64_t)cand.data;
            const uint64_t ctotal = blocks * cd;
            if (ctotal <= kHeaderSize) { tried += cand.aspects; continue; }
            const uint64_t cL0 = nb0 * cd;
            seg.resize((size_t)cL0);
            for (int a = 0; a < cand.aspects; ++a, ++tried) {
                Report(progress, "Searching for the data", fbase + (0.1 + 0.15 * (double)tried / totalAspects) / formats.size());
                for (uint64_t k = 0; k < nb0; ++k)
                    std::memcpy(seg.data() + k * cd, body.data() + k * kBlockSize + (size_t)a * cd, (size_t)cd);
                Scramble(seg.data(), (size_t)cL0, keys, 0, true, nullptr, "", 0, 0);

                byte tag[kTagSize];
                Tag0(keys, spec, ctotal, seg.data() + kDescPos, (size_t)(std::min(cL0, ctotal - kTagSize) - kDescPos), tag);
                if (!CryptoPP::VerifyBufsEqual(tag, seg.data(), kTagSize)) continue;
                if (!DecodeDescriptor(seg.data() + kDescPos, keys, suite)) continue;
                aspect = a;
                level = li;
                break;
            }
            if (aspect >= 0) break;
        }
        if (aspect < 0) continue;   // try the next (older) format

        const uint64_t d = (uint64_t)GetNoiseLevel(level).data;
        const uint64_t total = blocks * d;
        const uint64_t ctEnd = total - kTagSize;

        // Found: stream every segment through MAC, cascade and the sink.
        Cascade cascade(suite, keys, salt, spec);
        auto finalMac = NewFinalMac(keys, spec, total);
        byte magic[8];
        FormatMagic(spec, magic);
        byte header[kInnerHeader];
        byte finalTag[kTagSize];
        uint64_t plainLen = 0;
        uint64_t prefixPos = nb0 * kBlockSize;   // prefix bytes already consumed

        for (uint64_t i = 0; i < segs.count; ++i) {
            const uint64_t nb = segs.Blocks(i);
            const uint64_t a = segs.FirstBlock(i) * d, b = a + nb * d;
            if (i > 0) {
                // Next segment: from what is left of the prefix, then from the source.
                body.resize((size_t)(nb * kBlockSize));
                const uint64_t fromPrefix = std::min<uint64_t>(prefix.size() - prefixPos, nb * kBlockSize);
                std::memcpy(body.data(), prefix.data() + prefixPos, (size_t)fromPrefix);
                prefixPos += fromPrefix;
                if (fromPrefix < nb * kBlockSize)
                    locked.Read(body.data() + fromPrefix, (size_t)(nb * kBlockSize - fromPrefix));
                ApplyWhitening(body.data(), nb, white, false);
                seg.resize((size_t)(nb * d));
                for (uint64_t k = 0; k < nb; ++k)
                    std::memcpy(seg.data() + k * d, body.data() + k * kBlockSize + (size_t)aspect * d, (size_t)d);
                Scramble(seg.data(), (size_t)(nb * d), keys, i, true, nullptr, "", 0, 0);
            }
            std::snprintf(stage, sizeof(stage), segs.count > 1 ? "Unlocking segment %llu/%llu" : "Unlocking",
                          (unsigned long long)(i + 1), (unsigned long long)segs.count);
            Report(progress, stage, 0.2 + 0.8 * (double)i / (double)segs.count);

            const uint64_t mlo = std::max(a, kDescPos), mhi = std::min(b, ctEnd);
            if (mlo < mhi) finalMac->Update(seg.data() + (mlo - a), (size_t)(mhi - mlo));

            const uint64_t lo = std::max(a, kCipherPos), hi = std::min(b, ctEnd);
            if (lo < hi) {
                byte* p = seg.data() + (lo - a);
                cascade.Process(p, (size_t)(hi - lo));
                uint64_t q = lo - kCipherPos;
                const uint64_t qEnd = hi - kCipherPos;
                while (q < qEnd) {
                    if (q < kInnerHeader) {
                        const uint64_t n = std::min(qEnd, kInnerHeader) - q;
                        std::memcpy(header + q, p, (size_t)n);
                        p += n; q += n;
                        if (q == kInnerHeader) {
                            plainLen = GetLE64(header + 8);
                            if (std::memcmp(header, magic, sizeof(magic)) != 0 || plainLen == 0 ||
                                plainLen > total - kHeaderSize)
                                throw Error("Unlock failed: the container is damaged (bad inner header).");
                        }
                    } else if (q < kInnerHeader + plainLen) {
                        const uint64_t n = std::min(qEnd, kInnerHeader + plainLen) - q;
                        out.Write(p, (size_t)n);
                        p += n; q += n;
                    } else {
                        q = qEnd;   // padding
                    }
                }
            }

            if (b > ctEnd) {
                const uint64_t from = std::max(a, ctEnd);
                std::memcpy(finalTag + (from - ctEnd), seg.data() + (from - a), (size_t)(b - from));
            }
        }

        byte expected[64];
        finalMac->Final(expected);
        CryptoPP::SecureWipeBuffer(seg.data(), seg.size());
        if (!CryptoPP::VerifyBufsEqual(expected, finalTag, kTagSize))
            throw Error("Unlock failed: the container was modified or damaged (final MAC mismatch).");

        Report(progress, "Done", 1.0);
        UnlockInfo info;
        info.plainSize = plainLen;
        info.suite = suite;
        info.formatId = spec.id;
        info.noiseIndex = level;
        return info;
    }

    if (!skipped.empty())
        throw Error("Unlock failed: wrong passwords or keyfile, or not a locked container. Not enough free memory "
                    "to try " + skipped + ": close other programs and try again.");
    throw Error("Unlock failed: wrong passwords or keyfile, or not a locked container. "
                "The file may also have been locked by a newer version of ChaffVault.");
}

// =============================================================================================
// White noise
// =============================================================================================
void WhiteNoise(uint64_t plainSize, int noiseIndex, ByteSink& out, Progress* progress)
{
    if (!PlainSizeFits(plainSize, noiseIndex))
        throw Error("Selected data is empty or too large for the selected noise level.");
    auto noise = NewNoiseStream();
    const uint64_t tail = noise->Next32() % (uint32_t)(kMaxTail + 1);
    const uint64_t total = LockedBinarySize(plainSize, noiseIndex) + tail;
    std::vector<byte> buf(kIoChunk);
    for (uint64_t done = 0; done < total;) {
        const size_t n = (size_t)std::min<uint64_t>(kIoChunk, total - done);
        noise->Generate(buf.data(), n);
        out.Write(buf.data(), n);
        done += n;
        Report(progress, "Generating white noise", (double)done / (double)total);
    }
}

// =============================================================================================
// In-memory conveniences
// =============================================================================================
std::vector<uint8_t> Lock(const std::vector<uint8_t>& data, const MainPasswords& main,
                          const DecoyPasswords& decoy, const std::vector<uint8_t>* decoyData,
                          const LockOptions& options, Progress* progress)
{
    VectorSource src(data);
    std::vector<uint8_t> none;
    VectorSource dsrc(decoyData ? *decoyData : none);
    VectorSink sink;
    Lock(src, decoyData ? &dsrc : nullptr, sink, main, decoy, options, progress);
    return std::move(sink.bytes);
}

std::vector<uint8_t> Unlock(const std::vector<uint8_t>& locked, const MainPasswords& passwords,
                            int noiseIndex, Progress* progress, UnlockInfo* info)
{
    VectorSource src(locked);
    VectorSink sink;
    try {
        const UnlockInfo i = Unlock(src, sink, passwords, noiseIndex, progress);
        if (info) *info = i;
    } catch (...) {
        if (!sink.bytes.empty()) CryptoPP::SecureWipeBuffer(sink.bytes.data(), sink.bytes.size());
        throw;
    }
    return std::move(sink.bytes);
}

std::vector<uint8_t> WhiteNoise(uint64_t plainSize, int noiseIndex)
{
    VectorSink sink;
    WhiteNoise(plainSize, noiseIndex, sink, nullptr);
    return std::move(sink.bytes);
}

} // namespace chaff
