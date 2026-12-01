#include "Internal.h"

#include <cmath>
#include <cstring>
#include <numbers>

namespace chaff::detail {

void NextBlockPermutation(KeyStream& white, uint16_t perm[kBlockSize])
{
    uint32_t r[kBlockSize - 1];
    white.Generate(reinterpret_cast<byte*>(r), sizeof(r));
    for (uint16_t i = 0; i < kBlockSize; ++i) perm[i] = i;
    for (size_t i = kBlockSize - 1; i > 0; --i) {
        const size_t j = r[kBlockSize - 1 - i] % (uint32_t)(i + 1);
        const uint16_t t = perm[i];
        perm[i] = perm[j];
        perm[j] = t;
    }
}

double ChiSquare(const uint64_t hist[256], uint64_t total)
{
    if (!total) return 0.0;
    const double e = (double)total / 256.0;
    double chi = 0.0;
    for (int v = 0; v < 256; ++v) {
        const double d = (double)hist[v] - e;
        chi += d * d / e;
    }
    return chi;
}

void ChiSquareAdjust(const uint64_t hist[256], byte* adj, size_t adjLen, KeyStream& noise)
{
    if (!adjLen) return;

    int64_t orig[256] = {};
    for (size_t i = 0; i < adjLen; ++i) ++orig[adj[i]];

    int64_t cnt[256];
    double h[256];
    uint64_t total = adjLen;
    for (int v = 0; v < 256; ++v) {
        cnt[v] = orig[v];
        h[v] = (double)(hist[v] + (uint64_t)orig[v]);
        total += hist[v];
    }
    const double e = (double)total / 256.0;

    double chi = 0.0;
    for (int v = 0; v < 256; ++v) chi += (h[v] - e) * (h[v] - e) / e;

    // Target statistic drawn from chi-squared(255) (Wilson-Hilferty approximation), so that the
    // container exceeds the chi-squared distribution 50% of the times, like genuine noise.
    const double k = 255.0;
    const double u1 = noise.NextUnit(), u2 = noise.NextUnit();
    const double z = std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * std::numbers::pi * u2);
    const double t = 1.0 - 2.0 / (9.0 * k) + z * std::sqrt(2.0 / (9.0 * k));
    const double target = k * t * t * t;

    const int64_t maxStep = std::max<int64_t>(1, (int64_t)std::sqrt(e));
    constexpr double kTolerance = 0.01;

    for (int iter = 0; iter < 400000 && std::fabs(target - chi) > kTolerance; ++iter) {
        const double diff = target - chi;

        // Pick a value that still has adjustment bytes to give away.
        int u = -1;
        for (int tries = 0; tries < 64 && u < 0; ++tries) {
            const int v = noise.NextByte();
            if (cnt[v] > 0) u = v;
        }
        if (u < 0) continue;
        const int w = noise.NextByte();
        if (w == u) continue;

        const double hu = h[u], hw = h[w];
        double m;
        int64_t limit = std::min<int64_t>(cnt[u], maxStep);
        if (diff < 0) {
            // Flatten: move bytes from a more frequent value to a less frequent one.
            const double d = hu - hw;
            if (d < 2.0) continue;
            const double disc = d * d + 2.0 * diff * e;
            m = disc <= 0.0 ? d / 2.0 : (d - std::sqrt(disc)) / 2.0;
            limit = std::min<int64_t>(limit, (int64_t)(d / 2.0));
        } else {
            // Roughen: move bytes from a less frequent value to a more frequent one.
            if (hu > hw) continue;
            const double d = hw - hu;
            m = (-d + std::sqrt(d * d + 2.0 * diff * e)) / 2.0;
        }
        int64_t mi = std::llround(m);
        if (mi < 1) mi = 1;
        if (mi > limit) mi = limit;
        if (mi < 1) continue;

        const double md = (double)mi;
        const double delta = ((hu - md - e) * (hu - md - e) - (hu - e) * (hu - e)
                            + (hw + md - e) * (hw + md - e) - (hw - e) * (hw - e)) / e;
        if (std::fabs(diff - delta) >= std::fabs(diff)) continue;

        cnt[u] -= mi; cnt[w] += mi;
        h[u] -= md;   h[w] += md;
        chi += delta;
    }

    // Rewrite the adjustment bytes to match the new counts, placing the new values in random
    // order over randomly located surplus positions.
    std::vector<byte> incoming;
    int64_t surplus[256];
    for (int v = 0; v < 256; ++v) {
        surplus[v] = orig[v] - cnt[v];
        for (int64_t n = 0; n < -surplus[v]; ++n) incoming.push_back((byte)v);
    }
    for (size_t i = incoming.size(); i > 1; --i) {
        const size_t j = (size_t)(noise.Next64() % i);
        std::swap(incoming[i - 1], incoming[j]);
    }
    size_t next = 0;
    for (size_t i = 0; i < adjLen && next < incoming.size(); ++i) {
        const byte v = adj[i];
        if (surplus[v] > 0) {
            --surplus[v];
            adj[i] = incoming[next++];
        }
    }
}

} // namespace chaff::detail
