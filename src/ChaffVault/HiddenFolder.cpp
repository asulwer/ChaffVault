#include "HiddenFolder.h"

#include "Platform.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <memory>
#include <system_error>

namespace hidden {

namespace {

constexpr uint64_t kMaxCoverFile = 1ull << 30;
constexpr uint64_t kMaxHiddenData = 1ull << 30;

// Reports a part [from, to] of the whole operation.
class Part : public chaff::Progress {
public:
    Part(chaff::Progress* p, double from, double to) : m_p(p), m_from(from), m_to(to) {}
    void Report(const std::string& stage, double f) override { if (m_p) m_p->Report(stage, m_from + (m_to - m_from) * f); }
    bool Cancelled() const override { return m_p && m_p->Cancelled(); }
private:
    chaff::Progress* m_p;
    double m_from, m_to;
};

void Wipe(std::vector<uint8_t>& v)
{
    if (!v.empty()) platform::SecureWipe(v.data(), v.size());
}

void Check(chaff::Progress* p)
{
    if (p && p->Cancelled()) throw chaff::Cancelled();
}

bool HasCoverExtension(const std::string& name)
{
    return platform::EndsWithNoCase(name, ".png") || platform::EndsWithNoCase(name, ".bmp") ||
           platform::EndsWithNoCase(name, ".wav");
}

bool ProbeFile(const std::filesystem::path& p, CoverEntry& e)
{
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    std::vector<uint8_t> head(65536);
    f.read(reinterpret_cast<char*>(head.data()), (std::streamsize)head.size());
    head.resize((size_t)f.gcount());
    std::error_code ec;
    const uint64_t size = std::filesystem::file_size(p, ec);
    if (ec) return false;
    if (!chaff::Cover::Probe(head.data(), head.size(), size, e.kind, e.samples)) return false;
    e.path = platform::FromPath(p);
    return true;
}

std::unique_ptr<chaff::Cover> LoadCover(const std::string& path)
{
    return chaff::Cover::Load(platform::ReadFileBytes(path, kMaxCoverFile));
}

} // namespace

std::vector<CoverEntry> ListCovers(const std::string& folder, bool recursive, size_t maxFiles)
{
    std::vector<CoverEntry> out;
    if (folder.empty()) return out;
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = platform::ToPath(folder);
    if (!fs::is_directory(root, ec)) return out;
    size_t seen = 0;
    auto visit = [&](const fs::directory_entry& d) {
        std::error_code e2;
        if (!d.is_regular_file(e2) || !HasCoverExtension(platform::FromPath(d.path().filename()))) return;
        ++seen;
        CoverEntry c;
        if (ProbeFile(d.path(), c)) out.push_back(c);
    };
    const auto opts = fs::directory_options::skip_permission_denied;
    if (recursive) {
        for (fs::recursive_directory_iterator it(root, opts, ec), end; !ec && it != end && seen < maxFiles; it.increment(ec))
            visit(*it);
    } else {
        for (fs::directory_iterator it(root, opts, ec), end; !ec && it != end && seen < maxFiles; it.increment(ec))
            visit(*it);
    }
    std::stable_sort(out.begin(), out.end(), [](const CoverEntry& a, const CoverEntry& b) { return a.samples > b.samples; });
    return out;
}

uint64_t LeanContainerSizeMax(uint64_t size, uint64_t decoySize, bool decoy)
{
    const uint64_t d = decoy ? chaff::kBlockSize / 2 : chaff::kBlockSize;
    const uint64_t stored = decoy ? std::max(size, decoySize) : size;
    return chaff::kSaltSize + (stored + chaff::kHeaderSize + d - 1) / d * chaff::kBlockSize;
}

bool CoversSuffice(const std::vector<CoverEntry>& covers, uint64_t pieceSize, int shares)
{
    int fit = 0;
    for (const CoverEntry& c : covers) fit += c.Capacity() >= pieceSize;
    return fit >= shares;
}

HideResult HideInFolder(chaff::ByteSource& data, chaff::ByteSource* decoyData, const chaff::MainPasswords& main,
                        const chaff::DecoyPasswords& decoy, chaff::LockOptions options, int threshold, int shares,
                        const std::string& coverFolder, const std::string& outFolder, chaff::Progress* progress)
{
    if (data.Size() > kMaxHiddenData) throw chaff::Error("This file is too large to hide in pictures or sounds.");
    if (progress) progress->Report("Looking at the pictures and sounds", 0.0);
    const std::vector<CoverEntry> covers = ListCovers(coverFolder, false);
    if ((int)covers.size() < shares)
        throw chaff::Error("The folder has " + std::to_string(covers.size()) + " usable PNG, BMP or WAV files; " +
                           std::to_string(shares) + " are needed, one per share.");

    // 1. Lean container in memory, 2. pieces.
    options.lean = true;
    chaff::VectorSink container;
    {
        Part part(progress, 0.0, 0.45);
        chaff::Lock(data, decoyData, container, main, decoy, options, &part);
    }
    HideResult r;
    r.containerSize = container.bytes.size();
    r.compressed = r.containerSize < LeanContainerSizeMax(data.Size(), decoyData ? decoyData->Size() : 0, decoy.enabled);
    std::vector<chaff::HiddenPiece> pieces = chaff::Disperse(container.bytes, threshold, shares);
    Wipe(container.bytes);
    r.pieceSize = chaff::HiddenPieceSize(r.containerSize, threshold);
    if (!CoversSuffice(covers, r.pieceSize, shares)) {
        const uint64_t best = covers.size() >= (size_t)shares ? covers[(size_t)shares - 1].Capacity() : 0;
        throw chaff::Error("The pictures and sounds are too small: each share needs " + platform::FormatBytes(r.pieceSize) +
                           " bytes, but only " + std::to_string(std::count_if(covers.begin(), covers.end(),
                           [&](const CoverEntry& c) { return c.Capacity() >= r.pieceSize; })) + " of the files can hold that (the " +
                           std::to_string(shares) + "th largest holds " + platform::FormatBytes(best) +
                           "). Add larger files, or choose fewer shares or more needed.");
    }

    // 3. Keys, 4. one piece per cover, largest covers first.
    if (progress) progress->Report("Deriving the hiding key", 0.45);
    const chaff::HiddenKey key(main.EffD());
    Check(progress);
    std::vector<std::unique_ptr<platform::FileSink>> sinks;
    std::vector<std::string> sources;
    std::string skipped;
    size_t next = 0;
    for (int i = 0; i < shares; ++i) {
        bool done = false;
        while (!done && next < covers.size()) {
            const CoverEntry& c = covers[next++];
            if (c.Capacity() < r.pieceSize) break;
            Part part(progress, 0.5 + 0.5 * i / shares, 0.5 + 0.5 * (i + 1) / shares);
            part.Report("Hiding share " + std::to_string(i + 1) + " of " + std::to_string(shares), 0.0);
            std::unique_ptr<chaff::Cover> cover;
            try {
                cover = LoadCover(c.path);
                if (cover->Texture() < chaff::kMinCoverTexture)
                    throw chaff::Error("too flat (a drawing, screenshot or silence)");
            } catch (const chaff::Cancelled&) {
                throw;
            } catch (const std::exception& e) {
                skipped += "\n" + platform::FileName(c.path) + ": " + e.what();
                continue;
            }
            chaff::HidePiece(*cover, key, pieces[(size_t)i], &part);
            const std::string dest = platform::FromPath(platform::ToPath(outFolder) / platform::ToPath(c.path).filename());
            auto sink = std::make_unique<platform::FileSink>(dest);
            const std::vector<uint8_t> bytes = cover->Save();
            sink->Write(bytes.data(), bytes.size());
            sinks.push_back(std::move(sink));
            sources.push_back(c.path);
            r.written.push_back(dest);
            done = true;
        }
        if (!done)
            throw chaff::Error("Not enough usable pictures or sounds: " + std::to_string(i) + " of " + std::to_string(shares) +
                               " shares could be hidden." + (skipped.empty() ? std::string() : "\nSkipped:" + skipped));
    }
    for (auto& p : pieces) Wipe(p.data);

    for (auto& s : sinks) s->Commit();
    // Same modification time as the original: a fresh date would single the copies out.
    for (size_t i = 0; i < sources.size(); ++i) {
        std::error_code ec;
        const auto t = std::filesystem::last_write_time(platform::ToPath(sources[i]), ec);
        if (!ec) std::filesystem::last_write_time(platform::ToPath(r.written[i]), t, ec);
    }
    if (progress) progress->Report("Done", 1.0);
    return r;
}

FoundInfo UnlockFromFolder(const std::string& folder, chaff::ByteSink& out, const chaff::MainPasswords& passwords,
                           chaff::Progress* progress)
{
    if (progress) progress->Report("Deriving the hiding key", 0.0);
    const chaff::HiddenKey key(passwords.EffD());
    Check(progress);
    if (progress) progress->Report("Listing the pictures and sounds", 0.15);
    const std::vector<CoverEntry> covers = ListCovers(folder, true);
    if (covers.empty()) throw chaff::Error("This folder has no PNG, BMP or WAV files that could hold a share.");

    FoundInfo r;
    std::map<uint64_t, std::vector<chaff::HiddenPiece>> groups;
    std::string lastError;
    for (size_t i = 0; i < covers.size(); ++i) {
        Check(progress);
        if (progress)
            progress->Report("Looking for shares (" + std::to_string(i + 1) + " of " + std::to_string(covers.size()) + " files)",
                             0.2 + 0.6 * (double)i / (double)covers.size());
        ++r.examined;
        chaff::HiddenPiece piece;
        try {
            if (!chaff::FindPiece(*LoadCover(covers[i].path), key, piece)) continue;
        } catch (const chaff::Cancelled&) {
            throw;
        } catch (const std::exception&) {
            continue;   // not a usable file: it cannot hold a share
        }
        auto& g = groups[piece.lockId];
        if (std::any_of(g.begin(), g.end(), [&](const chaff::HiddenPiece& p) { return p.index == piece.index; })) continue;
        g.push_back(std::move(piece));
        if (r.found < (int)g.size()) { r.found = (int)g.size(); r.threshold = g[0].threshold; r.shares = g[0].shares; }
        if ((int)g.size() < g[0].threshold) continue;

        // Enough shares of one lock: rebuild and unlock (to memory first: a failure writes nothing).
        try {
            const std::vector<uint8_t> container = chaff::Gather(g);
            chaff::VectorSource src(container);
            chaff::VectorSink plain;
            Part part(progress, 0.8, 1.0);
            try {
                r.info = chaff::UnlockLean(src, plain, passwords, &part);
            } catch (...) {
                Wipe(plain.bytes);
                throw;
            }
            out.Write(plain.bytes.data(), plain.bytes.size());
            Wipe(plain.bytes);
            r.found = (int)g.size();
            r.threshold = g[0].threshold;
            r.shares = g[0].shares;
            return r;
        } catch (const chaff::Cancelled&) {
            throw;
        } catch (const chaff::Error& e) {
            lastError = e.what();   // shares of another lock with the same password D: keep looking
            g.clear();
        }
    }
    if (!lastError.empty()) throw chaff::Error(lastError);
    if (r.found == 0)
        throw chaff::Error("No hidden shares were found in this folder (" + std::to_string(r.examined) + " files examined). "
                           "Check the passphrase and password D, and that the files were copied unchanged: re-saving, "
                           "resizing or converting a picture or sound erases what it hides.");
    throw chaff::Error("Only " + std::to_string(r.found) + " of the " + std::to_string(r.threshold) +
                       " shares needed were found in this folder. Add the folders or files holding the others.");
}

} // namespace hidden
