// Hidden shares on disk: choosing cover files in a folder, hiding the shares of a lean container in
// copies of them, and finding the shares again in a folder (any names, any order, other files mixed
// in). The engine part (embedding, dispersal) is chaff::HidePiece / FindPiece / Disperse / Gather.
#pragma once

#include "ChaffCore.h"

#include <string>
#include <vector>

namespace hidden {

struct CoverEntry {
    std::string path;
    chaff::CoverKind kind = chaff::CoverKind::Png;
    uint64_t samples = 0;
    uint64_t Capacity() const { return chaff::HiddenCapacity(samples); }
};

// PNG, BMP and WAV files of a folder that may carry a share, read from their headers only, largest
// capacity first. `recursive` also looks in subfolders. Stops after `maxFiles` files examined.
std::vector<CoverEntry> ListCovers(const std::string& folder, bool recursive, size_t maxFiles = 20000);

// Lean container size for `size` bytes of data (and a decoy), before compression: the most a lock can need.
uint64_t LeanContainerSizeMax(uint64_t size, uint64_t decoySize, bool decoy);

// The `shares` largest covers can each hold a piece of `pieceSize` bytes.
bool CoversSuffice(const std::vector<CoverEntry>& covers, uint64_t pieceSize, int shares);

struct HideResult {
    std::vector<std::string> written;   // the copies, in outFolder
    uint64_t containerSize = 0;
    uint64_t pieceSize = 0;
    bool compressed = false;
};

// Locks `data` (and the decoy) as a lean container, splits it into `shares` pieces, any `threshold`
// of which rebuild it, and hides each piece in a copy of one cover from `coverFolder`, written to
// `outFolder` under the same name, with the original's modification time. Covers that cannot be used
// (damaged, too flat) are skipped. Nothing is kept unless every share was written.
HideResult HideInFolder(chaff::ByteSource& data, chaff::ByteSource* decoyData, const chaff::MainPasswords& main,
                        const chaff::DecoyPasswords& decoy, chaff::LockOptions options, int threshold, int shares,
                        const std::string& coverFolder, const std::string& outFolder, chaff::Progress* progress);

struct FoundInfo {
    chaff::UnlockInfo info;
    int found = 0, threshold = 0, shares = 0;
    uint64_t examined = 0;
};

// Looks for hidden shares in `folder` and its subfolders and unlocks them into `out` as soon as
// enough shares of one lock are found.
FoundInfo UnlockFromFolder(const std::string& folder, chaff::ByteSink& out, const chaff::MainPasswords& passwords,
                           chaff::Progress* progress);

} // namespace hidden
