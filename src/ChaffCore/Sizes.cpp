#include "ChaffCore.h"

#include <limits>

namespace chaff {

namespace {

const NoiseLevel kLevels[kNoiseLevelCount] = {
    //  %   noise data slots aspects
    {  300, 720, 240,  4,  3 },
    {  400, 768, 192,  5,  4 },
    {  500, 800, 160,  6,  5 },
    {  900, 864,  96, 10,  9 },
    { 1100, 880,  80, 12, 11 },
    { 1400, 896,  64, 15, 14 },
    { 1900, 912,  48, 20, 19 },
    { 2900, 928,  32, 30, 29 },
    { 5900, 944,  16, 60, 59 },
};

constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();

// No ceiling: only what a 64-bit container size can express.
constexpr uint64_t kMaxBlocks = (kU64Max - kSaltSize - kMaxTail) / kBlockSize;

} // namespace

const NoiseLevel& GetNoiseLevel(int index)
{
    if (index < 0) index = 0;
    if (index >= kNoiseLevelCount) index = kNoiseLevelCount - 1;
    return kLevels[index];
}

uint64_t MaxPlainSize(int noiseIndex)
{
    return kMaxBlocks * (uint64_t)GetNoiseLevel(noiseIndex).data - kHeaderSize;
}

bool PlainSizeFits(uint64_t plainSize, int noiseIndex)
{
    return plainSize >= 1 && plainSize <= MaxPlainSize(noiseIndex);
}

uint64_t BlocksForPlain(uint64_t plainSize, int noiseIndex)
{
    const uint64_t d = (uint64_t)GetNoiseLevel(noiseIndex).data;
    if (plainSize > MaxPlainSize(noiseIndex)) return kU64Max;   // overflow guard
    return (plainSize + kHeaderSize + d - 1) / d;
}

uint64_t LockedBinarySize(uint64_t plainSize, int noiseIndex)
{
    return kSaltSize + BlocksForPlain(plainSize, noiseIndex) * kBlockSize;
}

uint64_t LockedBinarySizeMax(uint64_t plainSize, int noiseIndex)
{
    return LockedBinarySize(plainSize, noiseIndex) + kMaxTail;
}

Range DecoySizeRange(uint64_t plainSize, int noiseIndex)
{
    // blocks(x) == n  <=>  (n-1)*d - 256 < x <= n*d - 256
    const uint64_t d = (uint64_t)GetNoiseLevel(noiseIndex).data;
    const uint64_t n = BlocksForPlain(plainSize, noiseIndex);
    Range r;
    r.sup = n * d - kHeaderSize;
    const uint64_t low = (n - 1) * d;
    r.inf = (low + 1 > kHeaderSize) ? low + 1 - kHeaderSize : 1;
    return r;
}

bool IsValidLockedSize(uint64_t lockedBinarySize)
{
    return lockedBinarySize >= kSaltSize + kBlockSize;
}

uint64_t EstimatedUnlockedSize(uint64_t lockedBinarySize, int noiseIndex)
{
    if (!IsValidLockedSize(lockedBinarySize)) return 0;
    const uint64_t n = (lockedBinarySize - kSaltSize) / kBlockSize;
    const uint64_t cap = n * (uint64_t)GetNoiseLevel(noiseIndex).data;
    return cap > kHeaderSize ? cap - kHeaderSize : 0;
}

} // namespace chaff
