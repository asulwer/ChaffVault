#include "Internal.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <future>

#include "misc.h"
#include "zdeflate.h"
#include "zinflate.h"

namespace chaff {

using namespace detail;
using CryptoPP::byte;

namespace {

// Logical stream of X = blocks * data bytes (before scrambling), T = tag size of the format
// (32 for layout 1, 64 for layout 2):
//   [     0,     T)  tag0  = MAC(segment 0 bytes [T, min(L0, X-T)))
//   [     T,  T+16)  cipher selection descriptor (masked)
//   [  T+16,   X-T)  ciphertext = inner XOR cascade keystream
//   [   X-T,     X)  final tag = MAC(bytes [T, X-T))
// inner, layout 1 = [magic 8][plain length 8][random 160][plain data][random padding]
// inner, layout 2 = [magic 8][stored length 8][flags 1][original length 8][random 87][stored data][random padding]
// Overhead 2T + 16 + inner header = 256 = kHeaderSize in both layouts.
// The stream is cut in segments of segmentBlocks blocks; each segment is scrambled and
// whitened on its own, so memory use does not depend on the file size.
constexpr uint64_t kInnerHeaderMax = 176;
constexpr size_t   kIoChunk = 1u << 20;
constexpr byte     kFlagDeflate = 0x01;

struct Layout {
    uint64_t tag, desc, cipher, inner;
    explicit Layout(const FormatSpec& f)
        : tag(f.TagSize()), desc(tag), cipher(tag + kDescriptorSize), inner(kHeaderSize - 2 * tag - kDescriptorSize) {}
};

void PutLE64(byte* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (byte)(v >> (8 * i)); }
uint64_t GetLE64(const byte* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }

// Blocks of `d` stream bytes each needed for `stored` bytes of data.
uint64_t BlocksFor(uint64_t stored, uint64_t d) { return (stored + kHeaderSize + d - 1) / d; }

struct Segmentation {
    uint64_t blocks, perSegment, count;
    Segmentation(uint64_t total, uint64_t s) : blocks(total), perSegment(s), count((total + s - 1) / s) {}
    uint64_t Blocks(uint64_t i) const { return std::min(perSegment, blocks - i * perSegment); }
    uint64_t FirstBlock(uint64_t i) const { return i * perSegment; }
};

// ---------------------------------------------------------------------------------------------
// Lock side: the bytes stored for one data set, compressed with DEFLATE when that makes the
// container smaller. Deciding takes a first pass that only counts the compressed bytes (nothing is
// kept); the second pass compresses again while locking, which gives the same bytes.
// ---------------------------------------------------------------------------------------------
class Payload : public ByteSource {
public:
    Payload(ByteSource& src, bool tryCompress, uint64_t d, Progress* progress, double from, double to)
        : m_src(src), m_original(src.Size()), m_stored(src.Size())
    {
        if (!tryCompress || m_original == 0 || !src.Rewind()) return;
        const uint64_t compressed = Measure(progress, from, to);
        if (!src.Rewind()) throw Error("The data could not be read a second time.");
        if (compressed && BlocksFor(compressed, d) < BlocksFor(m_original, d)) {
            m_stored = compressed;
            m_deflator = std::make_unique<CryptoPP::Deflator>();
        }
    }

    uint64_t Size() const override { return m_stored; }
    uint64_t Original() const { return m_original; }
    bool Compressed() const { return m_deflator != nullptr; }

    void Read(uint8_t* out, size_t len) override
    {
        if (!m_deflator) { m_src.Read(out, len); return; }
        while (m_deflator->MaxRetrievable() < len) {
            if (m_read == m_original) throw Error("The data changed while it was being locked.");
            Pump();
        }
        m_deflator->Get(out, len);
    }

private:
    void Pump()
    {
        const size_t n = (size_t)std::min<uint64_t>(kIoChunk, m_original - m_read);
        m_buf.resize(kIoChunk);
        m_src.Read(m_buf.data(), n);
        m_read += n;
        m_deflator->Put(m_buf.data(), n);
        if (m_read == m_original) m_deflator->MessageEnd();
        CryptoPP::SecureWipeBuffer(m_buf.data(), n);
    }

    // Compressed size, or 0 when the data does not compress (checked on the first 8 MiB).
    uint64_t Measure(Progress* progress, double from, double to)
    {
        CryptoPP::Deflator d;
        std::vector<byte> buf(kIoChunk);
        uint64_t in = 0, out = 0;
        while (in < m_original) {
            const size_t n = (size_t)std::min<uint64_t>(kIoChunk, m_original - in);
            m_src.Read(buf.data(), n);
            in += n;
            d.Put(buf.data(), n);
            if (in == m_original) d.MessageEnd();
            out += d.MaxRetrievable();
            d.Skip(d.MaxRetrievable());
            Report(progress, "Measuring compression", from + (to - from) * (double)in / (double)m_original);
            if (in >= (8u << 20) && in < m_original && (double)out > 0.97 * (double)in) { out = 0; break; }
        }
        CryptoPP::SecureWipeBuffer(buf.data(), buf.size());
        return out;
    }

    ByteSource& m_src;
    uint64_t m_original, m_stored;
    uint64_t m_read = 0;
    std::unique_ptr<CryptoPP::Deflator> m_deflator;
    std::vector<byte> m_buf;
};

// Unlock side: inflates compressed data into the real sink, never past the stored original size.
class InflateSink : public ByteSink {
public:
    InflateSink(ByteSink& out, uint64_t originalLen) : m_out(out), m_limit(originalLen), m_buf(kIoChunk) {}
    ~InflateSink() override { CryptoPP::SecureWipeBuffer(m_buf.data(), m_buf.size()); }

    void Write(const uint8_t* data, size_t len) override
    {
        try { m_inflator.Put(data, len); }
        catch (const CryptoPP::Exception&) { throw Damaged(); }
        Drain();
    }

    void Finish()
    {
        try { m_inflator.MessageEnd(); }
        catch (const CryptoPP::Exception&) { throw Damaged(); }
        Drain();
        if (m_written != m_limit) throw Damaged();
    }

private:
    static Error Damaged() { return Error("Unlock failed: the container is damaged (bad compressed data)."); }

    void Drain()
    {
        while (const size_t avail = (size_t)std::min<CryptoPP::lword>(m_inflator.MaxRetrievable(), m_buf.size())) {
            if (avail > m_limit - m_written) throw Damaged();
            m_inflator.Get(m_buf.data(), avail);
            m_out.Write(m_buf.data(), avail);
            m_written += avail;
        }
    }

    ByteSink& m_out;
    uint64_t m_limit, m_written = 0;
    CryptoPP::Inflator m_inflator;
    std::vector<byte> m_buf;
};

// ---------------------------------------------------------------------------------------------
// Lock side: produces the logical stream of one data set (main or decoy), segment by segment.
// ---------------------------------------------------------------------------------------------
class StreamWriter {
public:
    StreamWriter(Payload& src, const SecByteBlock& master, const CipherSuite& suite,
                 const byte* salt, const FormatSpec& spec, uint64_t total, KeyStream& noise)
        : m_src(src), m_keys(ExpandStreamKeys(master, salt, spec)),
          m_cascade(suite, m_keys, salt, spec), m_spec(spec), m_lay(spec), m_total(total),
          m_len(src.Size()), m_noise(noise)
    {
        EncodeDescriptor(suite, m_keys, m_desc);
        FormatMagic(spec, m_header);
        PutLE64(m_header + 8, m_len);
        if (spec.layout >= 2) {
            m_header[16] = src.Compressed() ? kFlagDeflate : 0;
            PutLE64(m_header + 17, src.Original());
            noise.Generate(m_header + 25, (size_t)(m_lay.inner - 25));
        } else {
            noise.Generate(m_header + 16, (size_t)(m_lay.inner - 16));
        }
        m_finalMac = NewFinalMac(m_keys, spec, total);
    }

    // Fills seg = logical bytes [a, b), then scrambles it as segment `index`.
    void Fill(byte* seg, uint64_t a, uint64_t b, uint64_t index)
    {
        const Layout& L = m_lay;
        const uint64_t ctEnd = m_total - L.tag;

        // Inner plaintext + cascade over the ciphertext range.
        const uint64_t lo = std::max(a, L.cipher), hi = std::min(b, ctEnd);
        if (lo < hi) {
            byte* out = seg + (lo - a);
            uint64_t q = lo - L.cipher;              // position in the inner stream
            const uint64_t qEnd = hi - L.cipher;
            while (q < qEnd) {
                if (q < L.inner) {
                    const uint64_t n = std::min(qEnd, L.inner) - q;
                    std::memcpy(out, m_header + q, (size_t)n);
                    out += n; q += n;
                } else if (q < L.inner + m_len) {
                    const uint64_t n = std::min(qEnd, L.inner + m_len) - q;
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
        if (a < L.cipher) std::memcpy(seg + L.desc - a, m_desc, kDescriptorSize);

        // Final MAC covers [T, X-T) in order.
        const uint64_t mlo = std::max(a, L.desc), mhi = std::min(b, ctEnd);
        if (mlo < mhi) m_finalMac->Update(seg + (mlo - a), (size_t)(mhi - mlo));

        // tag0 over the authenticated part of segment 0.
        if (a == 0) Tag0(m_keys, m_spec, m_total, seg + L.desc, (size_t)(std::min(b, ctEnd) - L.desc), seg);

        // Final tag bytes (may straddle two segments).
        if (b > ctEnd) {
            if (!m_finalDone) { m_finalMac->Final(m_final); m_finalDone = true; }
            const uint64_t from = std::max(a, ctEnd);
            std::memcpy(seg + (from - a), m_final + (from - ctEnd), (size_t)(b - from));
        }

        Scramble(seg, (size_t)(b - a), m_keys, index, false, nullptr, "", 0, 0);
    }

private:
    Payload& m_src;
    StreamKeys m_keys;
    Cascade m_cascade;
    const FormatSpec& m_spec;
    Layout m_lay;
    uint64_t m_total, m_len;
    KeyStream& m_noise;
    byte m_desc[kDescriptorSize];
    byte m_header[kInnerHeaderMax];
    std::unique_ptr<StreamMac> m_finalMac;
    byte m_final[64];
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
namespace {

// `preset`: keys supplied by the caller (public-key containers) instead of derived from the
// passwords, which are then ignored; no decoy, no lean container.
void LockImpl(ByteSource& data, ByteSource* decoyData, ByteSink& out,
              const MainPasswords& main, const DecoyPasswords& decoy,
              const LockOptions& opt, Progress* progress, const PresetKeys* preset)
{
    if (preset && (decoy.enabled || opt.lean)) throw Error("A file locked with public keys has no decoy and no lean form.");
    const bool lean = opt.lean;
    const bool useDecoy = decoy.enabled;
    // Geometry of a block: `slots` slots of d bytes, one of them (adjSlot) the chi-squared
    // correction. A lean container has no noise: one slot, or two with a decoy, and no correction.
    const NoiseLevel& nl = GetNoiseLevel(opt.noiseIndex);
    const int slots = lean ? (useDecoy ? 2 : 1) : nl.slots;
    const int aspects = lean ? slots : nl.aspects;
    const int adjSlot = lean ? -1 : nl.slots - 1;
    const uint64_t d = lean ? kBlockSize / (uint64_t)slots : (uint64_t)nl.data;
    const uint64_t size = data.Size();

    if (size == 0) throw Error("Nothing to lock: the secret data is empty.");
    if (!lean && !PlainSizeFits(size, opt.noiseIndex))
        throw Error("Secret data is too large for the selected noise level.");

    if (!preset) {
        const CheckResult mainCheck = CheckMainPasswords(main);
        if (!mainCheck.ok) throw Error(mainCheck.message);
    }
    auto noise = NewNoiseStream();
    // With a backup key, a random file secret takes the place of the key's digest; the two key slots
    // that carry it end the tail.
    std::vector<byte> keySlots;
    SecByteBlock fileSecret;
    if (!preset && !main.backupHardwareKey.empty()) fileSecret = MakeKeySlots(main, *noise, keySlots);
    const std::vector<uint8_t> keyMaterial =
        preset ? std::vector<uint8_t>{} : KeyMaterial(main, keySlots.empty() ? nullptr : &fileSecret);
    std::string why;
    if (!IsValidSuite(opt.mainSuite, &why)) throw Error("Main encryption: " + why);

    if (useDecoy) {
        const CheckResult decoyCheck = CheckDecoyPasswords(decoy, main);
        if (!decoyCheck.ok) throw Error(decoyCheck.message);
        if (!IsValidSuite(opt.decoySuite, &why)) throw Error("Decoy encryption: " + why);
        if (!decoyData || decoyData->Size() == 0) throw Error("Decoy is enabled but the decoy data is empty.");
        // Any decoy that fits works (the rest is random padding). A decoy close to the secret's
        // size is more plausible: the UI shows that range as a hint.
        if (BlocksFor(decoyData->Size(), d) > BlocksFor(size, d)) {
            char buf[160];
            std::snprintf(buf, sizeof(buf), "The decoy is too large: it must be at most %llu bytes.",
                          (unsigned long long)(BlocksFor(size, d) * d - kHeaderSize));
            throw Error(buf);
        }
    }

    // Newest format using the requested KDF.
    const FormatSpec* chosen = preset ? preset->spec : nullptr;
    if (!preset)
        for (const FormatSpec& f : Formats())
            if (f.kdf == opt.kdf) { chosen = &f; break; }
    if (!chosen) throw Error("No container format uses the requested key derivation.");
    const FormatSpec& spec = *chosen;

    // What is stored: the data, or its DEFLATE stream when that makes the container smaller. The
    // container fits the larger of the two stored sets.
    const bool compress = opt.compress && spec.layout >= 2;
    Payload mainPayload(data, compress, d, progress, 0.0, useDecoy ? 0.025 : 0.05);
    std::unique_ptr<Payload> decoyPayload;
    if (useDecoy) decoyPayload = std::make_unique<Payload>(*decoyData, compress, d, progress, 0.025, 0.05);
    uint64_t blocks = BlocksFor(mainPayload.Size(), d);
    if (useDecoy) blocks = std::max(blocks, BlocksFor(decoyPayload->Size(), d));
    const uint64_t total = blocks * d;

    // The key slots (if any) are the last bytes of the tail, which stays under one block.
    const size_t tail = keySlots.size() +
        (lean ? 0 : (size_t)(noise->Next32() % (uint32_t)(kMaxTail + 1 - keySlots.size())));
    byte salt[kSaltSize];
    noise->Generate(salt, kSaltSize);

    // Keys: the derivations run in parallel, unless they need too much memory at once.
    Report(progress, "Deriving keys", 0.05);
    SecByteBlock mainMaster, whiteMaster, decoyMaster;
    if (preset) {
        preset->derive(salt, mainMaster, whiteMaster);
    } else {
        const std::string& D = main.EffD();
        const auto policy = RunKdfsInParallel(spec) ? std::launch::async : std::launch::deferred;
        auto fWhite = std::async(policy, [&] { return DeriveWhiteMaster(spec, salt, D); });
        std::future<SecByteBlock> fDecoy;
        if (useDecoy)
            fDecoy = std::async(policy, [&] {
                return DeriveSetMaster(spec, salt, decoy.EffA(), decoy.EffB(), decoy.EffC(), D, {});
            });
        mainMaster = DeriveSetMaster(spec, salt, main.EffA(), main.EffB(), main.EffC(), D, keyMaterial);
        whiteMaster = fWhite.get();
        if (useDecoy) decoyMaster = fDecoy.get();
    }
    const WhiteKeys whiteKeys = ExpandWhiteKeys(whiteMaster, salt, spec);
    CheckCancel(progress);

    StreamWriter mainWriter(mainPayload, mainMaster, opt.mainSuite, salt, spec, total, *noise);
    std::unique_ptr<StreamWriter> decoyWriter;
    if (useDecoy)
        decoyWriter = std::make_unique<StreamWriter>(*decoyPayload, decoyMaster, opt.decoySuite, salt, spec, total, *noise);

    const int aspectMain = (int)(noise->Next32() % (uint32_t)aspects);
    int aspectDecoy = -1;
    if (useDecoy)
        aspectDecoy = (aspectMain + 1 + (int)(noise->Next32() % (uint32_t)(aspects - 1))) % aspects;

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
            for (int s = 0; s < slots; ++s) {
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
            noise->Generate(tailBytes.data(), tail - keySlots.size());   // the tail hides the "48 + 960 n" pattern
            if (!keySlots.empty()) std::memcpy(tailBytes.data() + (tail - keySlots.size()), keySlots.data(), keySlots.size());
            for (byte v : tailBytes) ++hist[v];
        }
        if (adjSlot >= 0) {
            noise->Generate(adj.data(), (size_t)(nb * d));
            ChiSquareAdjust(hist, adj.data(), (size_t)(nb * d), *noise);
            for (uint64_t k = 0; k < nb; ++k)
                std::memcpy(body.data() + k * kBlockSize + (size_t)adjSlot * d, adj.data() + k * d, (size_t)d);
        }

        ApplyWhitening(body.data(), nb, white, true);
        out.Write(body.data(), (size_t)(nb * kBlockSize));
    }
    if (tail) out.Write(tailBytes.data(), tail);

    CryptoPP::SecureWipeBuffer(mainSeg.data(), mainSeg.size());
    if (!decoySeg.empty()) CryptoPP::SecureWipeBuffer(decoySeg.data(), decoySeg.size());
    Report(progress, "Done", 1.0);
}

} // namespace

void Lock(ByteSource& data, ByteSource* decoyData, ByteSink& out,
          const MainPasswords& main, const DecoyPasswords& decoy,
          const LockOptions& opt, Progress* progress)
{
    LockImpl(data, decoyData, out, main, decoy, opt, progress, nullptr);
}

namespace detail {

void LockWithKeys(ByteSource& data, ByteSink& out, const PresetKeys& keys, const LockOptions& opt, Progress* progress)
{
    LockImpl(data, nullptr, out, MainPasswords{}, DecoyPasswords{}, opt, progress, &keys);
}

} // namespace detail

// =============================================================================================
// Unlock
// =============================================================================================
namespace {

// One way blocks may be cut: `aspects` slots of `data` bytes may hold the stream.
struct Geometry { int level; int data; int aspects; };

UnlockInfo UnlockImpl(ByteSource& locked, ByteSink& out, const MainPasswords& passwords,
                      int noiseHint, Progress* progress, bool lean, const PresetKeys* preset = nullptr)
{
    const uint64_t size = locked.Size();

    if (!IsValidLockedSize(size)) throw Error("This is not a locked container: it is too small.");
    if (!preset) {
        const CheckResult check = CheckUnlockPasswords(passwords);
        if (!check.ok) throw Error(check.message);
    }
    // A file locked with a backup key carries its secret in two key slots at its end; any other file
    // uses the key's digest itself.
    SecByteBlock fileSecret;
    const bool slotOpened = !preset && OpenKeySlots(locked, passwords.hardwareKey, fileSecret);
    const std::vector<uint8_t> keyMaterial =
        preset ? std::vector<uint8_t>{} : KeyMaterial(passwords, slotOpened ? &fileSecret : nullptr);

    const uint64_t blocks = (size - kSaltSize) / kBlockSize;   // the tail is ignored

    // The noise level is not stored: try them all (the hint first, then the default). The keys
    // and the whitening permutation do not depend on it, so each extra level only costs the
    // gather + unscramble + tag check of segment 0 for each of its aspects.
    std::vector<int> levels;
    if (noiseHint >= 0 && noiseHint < kNoiseLevelCount) levels.push_back(noiseHint);
    if (std::find(levels.begin(), levels.end(), kDefaultNoiseLevel) == levels.end()) levels.push_back(kDefaultNoiseLevel);
    for (int i = 0; i < kNoiseLevelCount; ++i)
        if (std::find(levels.begin(), levels.end(), i) == levels.end()) levels.push_back(i);
    std::vector<Geometry> geos;
    if (lean) {
        geos.push_back({ -1, (int)kBlockSize, 1 });
        geos.push_back({ -1, (int)kBlockSize / 2, 2 });
    } else {
        for (int li : levels) geos.push_back({ li, GetNoiseLevel(li).data, GetNoiseLevel(li).aspects });
    }
    int totalAspects = 0;
    for (const Geometry& g : geos) totalAspects += g.aspects;

    byte salt[kSaltSize];
    locked.Read(salt, kSaltSize);

    // Read the largest first segment any known format may use; later segments are streamed.
    uint64_t maxSeg = 0;
    for (const FormatSpec& f : Formats()) maxSeg = std::max(maxSeg, f.segmentBlocks);
    const uint64_t prefixBlocks = std::min(blocks, maxSeg);
    std::vector<byte> prefix((size_t)(prefixBlocks * kBlockSize));
    locked.Read(prefix.data(), prefix.size());

    const std::string& D = passwords.EffD();
    // With preset keys only their format can match.
    const std::vector<FormatSpec> formats = preset ? std::vector<FormatSpec>{ *preset->spec } : Formats();
    char stage[96];
    std::string skipped;   // formats that could not be tried for lack of memory

    // Formats sharing a derivation (FormatSpec::SameKdf) are adjacent: derive once for both.
    const FormatSpec* derivedFor = nullptr;
    bool derivedOk = false;
    SecByteBlock master, whiteMaster;

    for (size_t fi = 0; fi < formats.size(); ++fi) {
        const FormatSpec& spec = formats[fi];
        const double fbase = (double)fi / (double)formats.size();
        const Layout L(spec);

        if (!derivedFor || !derivedFor->SameKdf(spec)) {
            Report(progress, "Deriving keys", fbase);
            derivedFor = &spec;
            derivedOk = false;
            if (preset) {
                preset->derive(salt, master, whiteMaster);
                derivedOk = true;
            } else {
                try {
                    auto fWhite = std::async(RunKdfsInParallel(spec) ? std::launch::async : std::launch::deferred,
                                             [&] { return DeriveWhiteMaster(spec, salt, D); });
                    master = DeriveSetMaster(spec, salt, passwords.EffA(), passwords.EffB(), passwords.EffC(), D,
                                             keyMaterial);
                    whiteMaster = fWhite.get();
                    derivedOk = true;
                } catch (const KdfMemoryError&) {
                }
            }
        }
        if (!derivedOk) {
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
        int aspect = -1, tried = 0;
        const Geometry* found = nullptr;
        CipherSuite suite;
        for (const Geometry& cand : geos) {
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

                byte tag[64];
                Tag0(keys, spec, ctotal, seg.data() + L.desc, (size_t)(std::min(cL0, ctotal - L.tag) - L.desc), tag);
                if (!CryptoPP::VerifyBufsEqual(tag, seg.data(), (size_t)L.tag)) continue;
                if (!DecodeDescriptor(seg.data() + L.desc, keys, suite)) continue;
                aspect = a;
                found = &cand;
                break;
            }
            if (aspect >= 0) break;
        }
        if (aspect < 0) continue;   // try the next (older) format

        const uint64_t d = (uint64_t)found->data;
        const uint64_t total = blocks * d;
        const uint64_t ctEnd = total - L.tag;

        // Found: stream every segment through MAC, cascade and the sink.
        Cascade cascade(suite, keys, salt, spec);
        auto finalMac = NewFinalMac(keys, spec, total);
        byte magic[8];
        FormatMagic(spec, magic);
        byte header[kInnerHeaderMax];
        byte finalTag[64];
        uint64_t plainLen = 0, originalLen = 0;
        std::unique_ptr<InflateSink> inflater;
        ByteSink* plainOut = &out;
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

            const uint64_t mlo = std::max(a, L.desc), mhi = std::min(b, ctEnd);
            if (mlo < mhi) finalMac->Update(seg.data() + (mlo - a), (size_t)(mhi - mlo));

            const uint64_t lo = std::max(a, L.cipher), hi = std::min(b, ctEnd);
            if (lo < hi) {
                byte* p = seg.data() + (lo - a);
                cascade.Process(p, (size_t)(hi - lo));
                uint64_t q = lo - L.cipher;
                const uint64_t qEnd = hi - L.cipher;
                while (q < qEnd) {
                    if (q < L.inner) {
                        const uint64_t n = std::min(qEnd, L.inner) - q;
                        std::memcpy(header + q, p, (size_t)n);
                        p += n; q += n;
                        if (q == L.inner) {
                            plainLen = GetLE64(header + 8);
                            originalLen = plainLen;
                            bool bad = std::memcmp(header, magic, sizeof(magic)) != 0 || plainLen == 0 ||
                                       plainLen > total - kHeaderSize;
                            if (!bad && spec.layout >= 2) {
                                const byte flags = header[16];
                                originalLen = GetLE64(header + 17);
                                bad = (flags & ~kFlagDeflate) != 0 || originalLen == 0 ||
                                      (!(flags & kFlagDeflate) && originalLen != plainLen);
                                if (!bad && (flags & kFlagDeflate)) {
                                    inflater = std::make_unique<InflateSink>(out, originalLen);
                                    plainOut = inflater.get();
                                }
                            }
                            if (bad) throw Error("Unlock failed: the container is damaged (bad inner header).");
                        }
                    } else if (q < L.inner + plainLen) {
                        const uint64_t n = std::min(qEnd, L.inner + plainLen) - q;
                        plainOut->Write(p, (size_t)n);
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
        if (!CryptoPP::VerifyBufsEqual(expected, finalTag, (size_t)L.tag))
            throw Error("Unlock failed: the container was modified or damaged (final MAC mismatch).");
        if (inflater) inflater->Finish();

        Report(progress, "Done", 1.0);
        UnlockInfo info;
        info.plainSize = originalLen;
        info.storedSize = plainLen;
        info.compressed = inflater != nullptr;
        info.suite = suite;
        info.formatId = spec.id;
        info.noiseIndex = found->level;
        return info;
    }

    if (preset) throw Error("Unlock failed: the file was not locked for this key, or it is damaged.");
    if (!skipped.empty())
        throw Error("Unlock failed: wrong passwords or keyfile, or not a locked container. Not enough free memory "
                    "to try " + skipped + ": close other programs and try again.");
    throw Error("Unlock failed: wrong passwords or keyfile, or not a locked container. "
                "The file may also have been locked by a newer version of ChaffVault.");
}

} // namespace

UnlockInfo Unlock(ByteSource& locked, ByteSink& out, const MainPasswords& passwords,
                  int noiseHint, Progress* progress)
{
    return UnlockImpl(locked, out, passwords, noiseHint, progress, false);
}

UnlockInfo UnlockLean(ByteSource& locked, ByteSink& out, const MainPasswords& passwords, Progress* progress)
{
    return UnlockImpl(locked, out, passwords, -1, progress, true);
}

namespace detail {

UnlockInfo UnlockWithKeys(ByteSource& locked, ByteSink& out, const PresetKeys& keys, int noiseHint, Progress* progress)
{
    return UnlockImpl(locked, out, MainPasswords{}, noiseHint, progress, false, &keys);
}

} // namespace detail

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
