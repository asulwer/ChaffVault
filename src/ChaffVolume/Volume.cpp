// ChaffVault volumes: allocation, copy-on-write trees, commits and the file system.
#include "VolumeInternal.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <condition_variable>
#include <exception>
#include <functional>
#include <set>
#include <thread>
#include <unordered_map>

namespace chaff::volume {

using namespace detail;
using chaff::detail::NewNoiseStream;
using chaff::detail::Report;
using chaff::detail::CheckCancel;

namespace {

constexpr uint64_t kBitsPerPage = (uint64_t)kBlock * 8;   // 32,768 blocks per bitmap page
constexpr uint64_t kInodesPerBlock = 16;
constexpr size_t kInodeSize = kBlock / kInodesPerBlock;   // 256 bytes
constexpr uint64_t kCacheMax = 4096;                       // decrypted blocks kept (16 MiB)
std::atomic<size_t> g_inodeCacheMax{ 50000 };              // clean inodes kept (about 15 MB)
std::atomic<size_t> g_dirCacheMax{ 2000 };                 // clean folder listings kept
constexpr uint64_t kReserveBlocks = 256;                   // kept free for commit metadata
constexpr uint64_t kMaxFolderBytes = 256ull << 20;         // a listing of about a million names
constexpr uint64_t kMaxLinkBytes = 4095;
constexpr uint64_t kTableOwner = UINT64_MAX;               // owner of the inode table's blocks
std::atomic<int> g_cycleMs{ 5000 };                         // deniable mode: time between cycles

uint64_t Span(int level)    // leaves under a node of this level
{
    uint64_t s = 1;
    for (int i = 0; i < level; ++i) s *= kFanout;
    return s;
}

uint8_t HeightFor(uint64_t maxIndex)   // smallest height whose tree holds index maxIndex
{
    uint8_t h = 0;
    while (Span(h) <= maxIndex) ++h;
    return h;
}

using Buf = std::shared_ptr<std::vector<byte>>;
Buf NewBuf() { return std::make_shared<std::vector<byte>>(kBlock, (byte)0); }

// Changes to one tree's leaves, applied at the next commit. A null buffer removes the leaf.
// Leaves at or beyond `cutoff` are removed (truncation), except those set in `leaves`.
struct Pending {
    std::map<uint64_t, Buf> leaves;
    uint64_t cutoff = UINT64_MAX;
    bool Empty() const { return leaves.empty() && cutoff == UINT64_MAX; }
};

struct Inode {
    NodeType type = NodeType::None;
    uint16_t mode = 0;
    uint32_t attributes = 0;
    uint64_t size = 0;
    uint64_t created = 0, modified = 0, changed = 0;
    Ino parent = 0;
    TreeRef data;
};

void PutInode(byte* p, const Inode& n)
{
    std::memset(p, 0, kInodeSize);
    if (n.type == NodeType::None) return;
    p[0] = (byte)n.type;
    PutLe16(p + 2, n.mode);
    PutLe32(p + 4, n.attributes);
    PutLe64(p + 8, n.size);
    PutLe64(p + 16, n.created);
    PutLe64(p + 24, n.modified);
    PutLe64(p + 32, n.changed);
    PutLe64(p + 40, n.parent);
    p[48] = n.data.height;
    PutPtr(p + 56, n.data.root);
}

Inode GetInode(const byte* p)
{
    Inode n;
    n.type = (NodeType)p[0];
    if (p[0] > 3) throw FsError(FsError::Code::Corrupt, "An inode of the volume is damaged.");
    n.mode = Le16(p + 2);
    n.attributes = Le32(p + 4);
    n.size = Le64(p + 8);
    n.created = Le64(p + 16);
    n.modified = Le64(p + 24);
    n.changed = Le64(p + 32);
    n.parent = Le64(p + 40);
    n.data.height = p[48];
    n.data.root = GetPtr(p + 56);
    if (n.data.height > 10) throw FsError(FsError::Code::Corrupt, "An inode of the volume is damaged.");
    return n;
}

struct CachedInode {
    Inode node;
    bool dirty = false;      // must be written at the next commit
    bool deleted = false;    // removed: its blocks are freed at the next commit
    Pending pending;         // changed contents
};

struct DirEntryRec {
    std::string name;
    Ino ino = 0;
    NodeType type = NodeType::None;
};

struct DirState {
    std::map<std::string, DirEntryRec> entries;   // folded name -> entry
    bool dirty = false;
};

} // namespace

// =============================================================================================
// Implementation state
// =============================================================================================
struct Volume::Impl {
    std::mutex mu;
    Store& store;
    bool readOnly = false;
    bool abandoned = false;
    bool broken = false;          // a commit failed: nothing more is written
    std::array<byte, kSalt> salt{};
    SecByteBlock volumeKey;
    std::unique_ptr<BlockCrypto> crypto;
    std::vector<std::unique_ptr<BlockCrypto>> workers;   // one per thread for parallel sealing / opening
    std::unique_ptr<RootCrypto> rootCrypto;
    std::map<uint64_t, Ptr> presealed;                   // leaf index -> pointer, sealed ahead (PresealLeaves)
    std::unique_ptr<KeyStream> rng;
    RootState root;
    int rootSlot = 0;             // root record slot (A = 0, B = 1) holding the current commit

    // Allocation: a block is free for this transaction only if free now AND in the last commit.
    std::vector<uint64_t> usedNow, usedCommitted;
    uint64_t usedNowCount = 0, unionCount = 0, cursor = 0;
    std::set<uint64_t> dirtyPages;

    std::unordered_map<Ino, CachedInode> inodes;
    std::unordered_map<Ino, DirState> dirs;
    std::unordered_map<uint64_t, std::pair<Ptr, Buf>> cache;
    uint64_t pendingBlocks = 0;
    bool anyChange = false;

    // ---------------------------------------------------------------- deniable mode
    // A deniable volume writes in a sweep through the pool. Each cycle takes, from the head: the
    // anchor slot, the decoy's new blocks, then `chaff` more free blocks, and writes every one of
    // them: random bytes when only the decoy is open; the hidden volume's anchor and blocks when it
    // is. The hidden volume keeps its blocks out of the zone ahead of the head by moving them into
    // the chaff as the head comes near. Nothing it does changes what an observer of the drive sees.
    bool hidden = false;                        // the hidden volume (its state is in anchors)
    Impl* owner = nullptr;                      // a decoy opened with the hidden volume: that volume
    std::unique_ptr<Impl> outer;                // the hidden volume: its decoy
    std::unique_ptr<AnchorCrypto> anchorCrypto; // the hidden volume
    std::vector<uint8_t> hiddenSlots;           // the hidden volume: its header slots (kHiddenSlot... entries)
    std::map<uint64_t, std::vector<byte>>* defer = nullptr;   // the decoy during a cycle: writes held back
    uint64_t sweepPos = 0, reservedSlot = UINT64_MAX;          // the decoy during a cycle
    std::vector<uint64_t> allocList;            // the hidden volume during a cycle: where it may write
    size_t allocPos = 0;
    std::function<uint64_t()> allocMore;
    struct Owner { uint64_t ino; uint64_t index; int level; };
    std::unordered_map<uint64_t, Owner> owners; // the hidden volume: what each of its blocks holds
    uint64_t curOwner = 0;
    std::set<uint64_t> forcedInodeBlocks;       // inode blocks to write again (moved)
    std::condition_variable cv;
    std::thread ticker;
    bool stopTicker = false;
    uint64_t cycles = 0;
    uint64_t sessionCycles = 0;                 // the primary: cycles since the volume was opened
    uint64_t decoyUse = 0;                      // the hidden volume: sweep advance by decoy-only use
    int deferredCycles = 0;                     // the hidden volume: cycles its commit did not fit in
    std::string notice;
    std::function<void(uint64_t, byte*)> rawTableHook;   // tests only (RawInodeForTests)

    // ---------------------------------------------------------------- re-keying
    // Blocks sealed with the previous volume key (epoch oldEpoch) are still read with oldCrypto; new
    // ones are sealed with the current key. The previous key is in the re-key record, kept in the
    // unused inode 0 of the inode table (under the current key).
    std::unique_ptr<BlockCrypto> oldCrypto;
    uint8_t oldEpoch = 0;
    std::array<byte, kInodeSize> rekeyRecord{};
    bool rekeyDirty = false;      // the record changed: inode block 0 is written at the next commit
    int rekeyPhase = 0;           // 0: file contents, 1: inode table and free-space map, 2: free space, 3: done
    uint64_t rekeyIno = 1;        // phase 0: the next inode to look at
    bool rekeyFound = false;      // this pass found blocks under the old key (another pass checks)
    uint64_t rekeyWipe = 0;       // phase 2: the next block
    uint64_t rekeyDone = 0;       // blocks moved this session (progress)
    mutable double rekeyShown = 0;   // progress reported so far (never goes back)

    bool Deniable() const { return hidden || (root.flags & kRootDeniable) != 0; }
    Impl& Primary() { return owner ? *owner : *this; }
    Impl& Decoy() { return outer ? *outer : *this; }

    explicit Impl(Store& s) : store(s) {}

    // ---------------------------------------------------------------- errors
    [[noreturn]] void Corrupt(const std::string& what)
    {
        throw FsError(FsError::Code::Corrupt, "The volume is damaged: " + what);
    }
    void CheckWritable()
    {
        if (broken) throw FsError(FsError::Code::ReadOnly, "The volume stopped accepting changes after a write error. Close it and open it again.");
        if (readOnly) throw FsError(FsError::Code::ReadOnly, "The volume is open read-only.");
    }

    // ---------------------------------------------------------------- allocation
    bool Bit(const std::vector<uint64_t>& v, uint64_t a) const { return (v[a >> 6] >> (a & 63)) & 1; }
    void SetBit(std::vector<uint64_t>& v, uint64_t a, bool on)
    {
        if (on) v[a >> 6] |= 1ull << (a & 63); else v[a >> 6] &= ~(1ull << (a & 63));
    }
    uint64_t PageCount() const { return (root.poolBlocks + kBitsPerPage - 1) / kBitsPerPage; }
    uint64_t FreeForTransaction() const { return root.poolBlocks - unionCount; }

    bool FreeBoth(uint64_t a) const { return !Bit(usedNow, a) && !Bit(usedCommitted, a); }

    // The decoy: the first block at or after `from` (wrapping) that is free now and in the last
    // commit, other than the anchor slot.
    uint64_t NextSweepFree(uint64_t from)
    {
        const uint64_t pool = root.poolBlocks;
        from %= pool;
        for (uint64_t n = 0; n < pool;) {
            const uint64_t a = (from + n) % pool;
            if ((a & 63) == 0 && a + 64 <= pool && (usedNow[a >> 6] | usedCommitted[a >> 6]) == ~0ull) {
                n += 64;
                continue;
            }
            if (a != reservedSlot && FreeBoth(a)) return a;
            ++n;
        }
        throw FsError(FsError::Code::NoSpace, "The volume is full.");
    }

    uint64_t AllocateSweep()
    {
        const uint64_t a = NextSweepFree(sweepPos);
        SetBit(usedNow, a, true);
        ++usedNowCount;
        ++unionCount;
        dirtyPages.insert(a / kBitsPerPage);
        sweepPos = a + 1;
        return a;
    }

    uint64_t AllocateHidden()
    {
        uint64_t a;
        if (allocPos < allocList.size()) a = allocList[allocPos++];
        else if (allocMore) a = allocMore();
        else throw FsError(FsError::Code::NoSpace, "The hidden volume is full.");
        SetBit(usedNow, a, true);
        ++usedNowCount;
        ++unionCount;
        return a;
    }

    uint64_t Allocate()
    {
        if (hidden) return AllocateHidden();
        if (root.flags & kRootDeniable) return AllocateSweep();
        const uint64_t words = usedNow.size();
        for (uint64_t n = 0; n < words; ++n) {
            const uint64_t w = (cursor + n) % words;
            const uint64_t busy = usedNow[w] | usedCommitted[w];
            if (busy == ~0ull) continue;
            const uint64_t bit = (uint64_t)std::countr_one(busy);
            const uint64_t a = w * 64 + bit;
            if (a >= root.poolBlocks) continue;
            SetBit(usedNow, a, true);
            ++usedNowCount;
            ++unionCount;
            dirtyPages.insert(a / kBitsPerPage);
            cursor = w;
            return a;
        }
        throw FsError(FsError::Code::NoSpace, "The volume is full.");
    }

    void Free(uint64_t a)
    {
        if (a >= root.poolBlocks || !Bit(usedNow, a)) Corrupt("a block is freed twice");
        SetBit(usedNow, a, false);
        --usedNowCount;
        if (!Bit(usedCommitted, a)) --unionCount;
        dirtyPages.insert(a / kBitsPerPage);
        if (hidden) owners.erase(a);
    }

    // ---------------------------------------------------------------- parallel work
    void MakeWorkers(const CipherSuite& suite)
    {
        const unsigned n = std::clamp(std::thread::hardware_concurrency(), 1u, 8u);
        workers.clear();
        if (n > 1)
            for (unsigned i = 0; i < n; ++i) workers.push_back(std::make_unique<BlockCrypto>(volumeKey, salt.data(), suite));
    }

    // f(i, crypto) for i in [0, n), on several threads when there is enough work (each thread with
    // its own BlockCrypto). The first exception is passed on once every thread has stopped.
    void Parallel(size_t n, const std::function<void(size_t, BlockCrypto&)>& f)
    {
        const size_t threads = std::min(workers.size(), n / 16);
        if (threads <= 1) {
            for (size_t i = 0; i < n; ++i) f(i, *crypto);
            return;
        }
        std::vector<std::thread> pool;
        std::exception_ptr error;
        std::mutex errorMu;
        const size_t per = (n + threads - 1) / threads;
        for (size_t t = 0; t < threads; ++t)
            pool.emplace_back([&, t] {
                try {
                    for (size_t i = t * per; i < std::min(n, (t + 1) * per); ++i) f(i, *workers[t]);
                } catch (...) {
                    std::lock_guard<std::mutex> lock(errorMu);
                    if (!error) error = std::current_exception();
                }
            });
        for (std::thread& th : pool) th.join();
        if (error) std::rethrow_exception(error);
    }

    // Seals the new leaves of a file in parallel before its tree is built (BuildAt takes them from
    // `presealed`), and writes them in runs of consecutive blocks.
    void PresealLeaves(const Pending& pend, BlockType type, uint64_t gen)
    {
        std::vector<std::pair<uint64_t, Buf>> todo;
        for (const auto& [i, b] : pend.leaves)
            if (b) todo.push_back({ i, b });
        if (todo.size() < 32 || workers.empty()) return;
        std::vector<Ptr> ptrs(todo.size());
        for (size_t k = 0; k < todo.size(); ++k) {
            ptrs[k].addr = Allocate();
            ptrs[k].gen = gen;
            ptrs[k].epoch = root.epoch;
            rng->Generate(ptrs[k].nonce.data(), ptrs[k].nonce.size());
        }
        std::vector<byte> sealed(todo.size() * (size_t)kBlock);
        Parallel(todo.size(), [&](size_t k, BlockCrypto& c) {
            byte* b = sealed.data() + k * kBlock;
            std::memcpy(b, todo[k].second->data(), kBlock);
            c.SealWithNonce(b, type, ptrs[k]);
        });
        // Consecutive addresses in one write.
        std::vector<size_t> order(todo.size());
        for (size_t k = 0; k < order.size(); ++k) order[k] = k;
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return ptrs[a].addr < ptrs[b].addr; });
        std::vector<byte> run;
        for (size_t s = 0; s < order.size();) {
            size_t e = s + 1;
            while (e < order.size() && ptrs[order[e]].addr == ptrs[order[e - 1]].addr + 1) ++e;
            run.resize((e - s) * (size_t)kBlock);
            for (size_t k = s; k < e; ++k) std::memcpy(run.data() + (k - s) * kBlock, sealed.data() + order[k] * kBlock, kBlock);
            PutBlocks(BlockOffset(ptrs[order[s]].addr), run.data(), run.size());
            s = e;
        }
        for (size_t k = 0; k < todo.size(); ++k) {
            presealed[todo[k].first] = ptrs[k];
            if (hidden) owners[ptrs[k].addr] = { curOwner, todo[k].first, 0 };
            if (cache.size() >= kCacheMax) cache.clear();
            cache[ptrs[k].addr] = { ptrs[k], std::make_shared<std::vector<byte>>(*todo[k].second) };
        }
    }

    // Leaves sealed ahead but not used by the tree (none are expected) go back to the free space.
    void DropPresealed()
    {
        for (const auto& [i, p] : presealed) Free(p.addr);
        presealed.clear();
    }

    // Reads and opens, in parallel, the blocks of a large read that are not in the cache yet.
    void Prefetch(CachedInode& c, uint64_t first, uint64_t last)
    {
        if (workers.empty() || last - first + 1 < 32) return;
        last = std::min(last, first + kCacheMax / 2 - 1);
        std::vector<Ptr> ptrs;
        for (uint64_t i = first; i <= last; ++i) {
            if (c.pending.leaves.count(i) || i >= c.pending.cutoff) continue;
            const Ptr p = TreeGet(c.node.data, BlockType::FileData, i);
            if (!p.present || p.epoch != root.epoch) continue;   // a block under the previous key: read alone
            if (p.addr >= root.poolBlocks) Corrupt("a block pointer is out of range");
            auto it = cache.find(p.addr);
            if (it != cache.end() && it->second.first == p) continue;
            ptrs.push_back(p);
        }
        if (ptrs.size() < 32) return;
        std::vector<Buf> bufs(ptrs.size());
        for (size_t k = 0; k < ptrs.size(); ++k) {
            bufs[k] = NewBuf();
            store.Read(BlockOffset(ptrs[k].addr), bufs[k]->data(), kBlock);
        }
        std::vector<char> ok(ptrs.size(), 0);
        Parallel(ptrs.size(), [&](size_t k, BlockCrypto& cr) { ok[k] = cr.Open(bufs[k]->data(), BlockType::FileData, ptrs[k]); });
        if (cache.size() + ptrs.size() > kCacheMax) cache.clear();
        for (size_t k = 0; k < ptrs.size(); ++k)
            if (ok[k]) cache[ptrs[k].addr] = { ptrs[k], bufs[k] };   // a bad block is reported by ReadBlock
    }

    // ---------------------------------------------------------------- blocks
    BlockCrypto& CryptoFor(const Ptr& p)
    {
        if (p.epoch == root.epoch) return *crypto;
        if (oldCrypto && p.epoch == oldEpoch) return *oldCrypto;
        Corrupt("block " + std::to_string(p.addr) + " is sealed with an unknown key");
    }

    Buf ReadBlock(const Ptr& p, BlockType type)
    {
        if (!p.present) return NewBuf();
        if (p.addr >= root.poolBlocks) Corrupt("a block pointer is out of range");
        auto it = cache.find(p.addr);
        if (it != cache.end() && it->second.first == p) return it->second.second;
        Buf b = NewBuf();
        auto held = defer ? defer->find(BlockOffset(p.addr)) : std::map<uint64_t, std::vector<byte>>::iterator{};
        if (defer && held != defer->end()) std::memcpy(b->data(), held->second.data(), kBlock);
        else store.Read(BlockOffset(p.addr), b->data(), kBlock);
        if (!CryptoFor(p).Open(b->data(), type, p)) Corrupt("block " + std::to_string(p.addr) + " does not match its tag");
        if (cache.size() >= kCacheMax) cache.clear();
        cache[p.addr] = { p, b };
        return b;
    }

    void PutBlocks(uint64_t offset, const byte* data, size_t len)
    {
        if (!defer) {
            store.Write(offset, data, len);
            return;
        }
        for (size_t o = 0; o < len; o += kBlock) (*defer)[offset + o].assign(data + o, data + o + kBlock);
    }

    // level/index: where the block is in its tree (kept for the hidden volume, which moves blocks).
    Ptr WriteBlock(const std::vector<byte>& plain, BlockType type, uint64_t addr, uint64_t gen, int level = 0, uint64_t index = 0)
    {
        std::vector<byte> b = plain;
        Ptr p;
        p.addr = addr;
        p.gen = gen;
        p.epoch = root.epoch;
        crypto->Seal(b.data(), type, p, *rng);
        PutBlocks(BlockOffset(addr), b.data(), kBlock);
        if (hidden) owners[addr] = { curOwner, index, level };
        auto plainCopy = std::make_shared<std::vector<byte>>(plain);
        if (cache.size() >= kCacheMax) cache.clear();
        cache[addr] = { p, plainCopy };
        return p;
    }

    // ---------------------------------------------------------------- trees
    static BlockType NodeTypeOf(BlockType leaf)
    {
        switch (leaf) {
        case BlockType::FileData: return BlockType::FileNode;
        case BlockType::InodeBlock: return BlockType::InodeNode;
        case BlockType::BitmapPage: return BlockType::BitmapNode;
        default: return leaf;
        }
    }

    // Pointer to the node at `level` covering leaf `index` (level == height: the root).
    Ptr TreeNode(const TreeRef& t, BlockType leaf, uint64_t index, int level)
    {
        if (!t.root.present || index >= Span(t.height)) return {};
        Ptr p = t.root;
        for (int l = t.height; l > level; --l) {
            Buf n = ReadBlock(p, NodeTypeOf(leaf));
            const uint64_t child = (index / Span(l - 1)) % kFanout;
            p = GetPtr(n->data() + child * kPtrSize);
            if (!p.present) return {};
        }
        return p;
    }
    Ptr TreeGet(const TreeRef& t, BlockType leaf, uint64_t index) { return TreeNode(t, leaf, index, 0); }

    void FreeSubtree(const Ptr& p, int level, BlockType leaf)
    {
        if (!p.present) return;
        if (level > 0) {
            Buf n = ReadBlock(p, NodeTypeOf(leaf));
            const Buf keep = n;   // the cache may drop it while recursing
            for (size_t i = 0; i < kFanout; ++i) FreeSubtree(GetPtr(keep->data() + i * kPtrSize), level - 1, leaf);
        }
        Free(p.addr);
    }

    // Applies `pend` to the tree, writing new leaves and nodes (copy-on-write) and freeing the old
    // ones. Used for file contents and the inode table (not the bitmap: see CommitBitmap).
    TreeRef CommitTree(const TreeRef& old, const Pending& pend, BlockType leaf, uint64_t gen)
    {
        if (pend.Empty()) return old;
        uint64_t maxIndex = 0;
        bool anyLeaf = false;
        for (const auto& [i, b] : pend.leaves)
            if (b) { maxIndex = std::max(maxIndex, i); anyLeaf = true; }
        uint8_t height = old.root.present ? old.height : 0;
        if (anyLeaf) height = std::max(height, HeightFor(maxIndex));
        const int oldHeight = old.root.present ? old.height : -1;
        const Ptr r = Build(height, 0, old.root, oldHeight, pend, leaf, gen);
        TreeRef out;
        if (r.present) { out.root = r; out.height = height; }
        return out;
    }

    // `old` is the node at this level, or (level > oldHeight) a node that would hold the old root as
    // its first child.
    Ptr Build(int level, uint64_t base, const Ptr& oldRoot, int oldHeight, const Pending& pend, BlockType leaf, uint64_t gen)
    {
        return BuildAt(level, base, level <= oldHeight ? NodeAtLevel(oldRoot, oldHeight, level, base, leaf) : Ptr{},
                       level > oldHeight && base == 0 && oldHeight >= 0, oldRoot, oldHeight, pend, leaf, gen);
    }

    Ptr NodeAtLevel(const Ptr& oldRoot, int oldHeight, int level, uint64_t base, BlockType leaf)
    {
        TreeRef t{ oldRoot, (uint8_t)oldHeight };
        return TreeNode(t, leaf, base, level);
    }

    static bool HasLeaves(const Pending& pend, uint64_t base, uint64_t span)
    {
        auto it = pend.leaves.lower_bound(base);
        return it != pend.leaves.end() && it->first < base + span;
    }
    static bool Touched(const Pending& pend, uint64_t base, uint64_t span)
    {
        return pend.cutoff < base + span || HasLeaves(pend, base, span);
    }

    Ptr BuildAt(int level, uint64_t base, const Ptr& old, bool wrapsOldRoot, const Ptr& oldRoot, int oldHeight,
                const Pending& pend, BlockType leaf, uint64_t gen)
    {
        const uint64_t span = Span(level);
        if (!wrapsOldRoot && !Touched(pend, base, span)) return old;
        if (level == 0) {
            auto it = pend.leaves.find(base);
            if (old.present) Free(old.addr);
            if (it != pend.leaves.end()) {
                if (!it->second) return {};
                auto ps = presealed.find(base);
                if (ps != presealed.end()) {
                    const Ptr p = ps->second;
                    presealed.erase(ps);
                    return p;
                }
                return WriteBlock(*it->second, leaf, Allocate(), gen, 0, base);
            }
            return {};   // beyond the cutoff
        }
        // Children of the old node.
        std::array<Ptr, kFanout> kids{};
        if (wrapsOldRoot) {
            if (level - 1 == oldHeight) kids[0] = oldRoot;
        } else if (old.present) {
            Buf n = ReadBlock(old, NodeTypeOf(leaf));
            for (size_t i = 0; i < kFanout; ++i) kids[i] = GetPtr(n->data() + i * kPtrSize);
        }
        const uint64_t childSpan = Span(level - 1);
        bool any = false;
        for (size_t i = 0; i < kFanout; ++i) {
            const uint64_t cb = base + i * childSpan;
            const bool childWraps = wrapsOldRoot && i == 0 && level - 1 > oldHeight;
            if (childWraps || Touched(pend, cb, childSpan)) {
                if (!childWraps && pend.cutoff <= cb && !HasLeaves(pend, cb, childSpan)) {
                    FreeSubtree(kids[i], level - 1, leaf);
                    kids[i] = {};
                } else {
                    kids[i] = BuildAt(level - 1, cb, childWraps ? Ptr{} : kids[i], childWraps, oldRoot, oldHeight, pend, leaf, gen);
                }
            }
            any = any || kids[i].present;
        }
        if (old.present) Free(old.addr);
        if (!any) return {};
        std::vector<byte> node(kBlock, 0);
        for (size_t i = 0; i < kFanout; ++i) PutPtr(node.data() + i * kPtrSize, kids[i]);
        return WriteBlock(node, NodeTypeOf(leaf), Allocate(), gen, level, base);
    }

    // ---------------------------------------------------------------- bitmap
    // The bitmap describes its own blocks, so new places for its changed pages and nodes are chosen
    // first (which may change more pages), then everything is sealed with the final contents.
    void CommitBitmap(uint64_t gen)
    {
        const int h = root.bitmap.height;
        std::map<uint64_t, uint64_t> pageAddr;                       // page -> new address
        std::map<std::pair<int, uint64_t>, uint64_t> nodeAddr;       // (level, index) -> new address
        for (;;) {
            std::vector<uint64_t> todo;
            for (uint64_t p : dirtyPages)
                if (!pageAddr.count(p)) todo.push_back(p);
            if (todo.empty()) break;
            for (uint64_t p : todo) {
                const Ptr old = TreeGet(root.bitmap, BlockType::BitmapPage, p);
                pageAddr[p] = Allocate();
                if (old.present) Free(old.addr);
                for (int l = 1; l <= h; ++l) {
                    const uint64_t ni = p / Span(l);
                    if (nodeAddr.count({ l, ni })) continue;
                    const Ptr oldNode = TreeNode(root.bitmap, BlockType::BitmapPage, p, l);
                    nodeAddr[{ l, ni }] = Allocate();
                    if (oldNode.present) Free(oldNode.addr);
                }
            }
        }
        // Seal pages, then nodes level by level.
        std::map<std::pair<int, uint64_t>, Ptr> sealed;   // (level, index) -> pointer
        for (const auto& [p, addr] : pageAddr) {
            std::vector<byte> page(kBlock, 0);
            std::memcpy(page.data(), usedNow.data() + p * (kBitsPerPage / 64), kBlock);
            sealed[{ 0, p }] = WriteBlock(page, BlockType::BitmapPage, addr, gen);
        }
        for (int l = 1; l <= h; ++l) {
            for (const auto& [key, addr] : nodeAddr) {
                if (key.first != l) continue;
                const uint64_t ni = key.second;
                std::vector<byte> node(kBlock, 0);
                const Ptr oldNode = TreeNode(root.bitmap, BlockType::BitmapPage, ni * Span(l), l);
                if (oldNode.present) {
                    Buf n = ReadBlock(oldNode, BlockType::BitmapNode);
                    std::memcpy(node.data(), n->data(), kBlock);
                }
                for (size_t c = 0; c < kFanout; ++c) {
                    auto it = sealed.find({ l - 1, ni * kFanout + c });
                    if (it != sealed.end()) PutPtr(node.data() + c * kPtrSize, it->second);
                }
                sealed[{ l, ni }] = WriteBlock(node, BlockType::BitmapNode, addr, gen);
            }
        }
        auto top = sealed.find({ h, 0 });
        if (top != sealed.end()) root.bitmap.root = top->second;
    }

    // ---------------------------------------------------------------- inodes
    CachedInode& Load(Ino ino)
    {
        auto it = inodes.find(ino);
        if (it != inodes.end()) {
            if (it->second.deleted) throw FsError(FsError::Code::NotFound, "Not found.");
            return it->second;
        }
        if (ino == 0 || ino >= root.nextIno) throw FsError(FsError::Code::NotFound, "Not found.");
        const Ptr p = TreeGet(root.inodes, BlockType::InodeBlock, ino / kInodesPerBlock);
        if (!p.present) throw FsError(FsError::Code::NotFound, "Not found.");
        Buf b = ReadBlock(p, BlockType::InodeBlock);
        Inode n = GetInode(b->data() + (ino % kInodesPerBlock) * kInodeSize);
        if (n.type == NodeType::None) throw FsError(FsError::Code::NotFound, "Not found.");
        CachedInode& c = inodes[ino];
        c.node = n;
        return c;
    }

    Attr ToAttr(Ino ino, const Inode& n) const
    {
        Attr a;
        a.ino = ino;
        a.type = n.type;
        a.size = n.type == NodeType::Folder ? 0 : n.size;
        a.allocated = (n.size + kBlock - 1) / kBlock * kBlock;
        a.created = n.created;
        a.modified = n.modified;
        a.changed = n.changed;
        a.attributes = n.attributes;
        a.mode = n.mode;
        return a;
    }

    void Touch(CachedInode& c, bool contents)
    {
        const uint64_t t = Now();
        if (contents) c.node.modified = t;
        c.node.changed = t;
        c.dirty = true;
        anyChange = true;
    }

    // ---------------------------------------------------------------- file contents
    // A copy of block `i` of the file as it is now (pending change, committed block or zeros).
    Buf BlockOf(CachedInode& c, uint64_t i)
    {
        auto it = c.pending.leaves.find(i);
        if (it != c.pending.leaves.end()) return it->second ? it->second : NewBuf();
        if (i >= c.pending.cutoff) return NewBuf();
        return ReadBlock(TreeGet(c.node.data, BlockType::FileData, i), BlockType::FileData);
    }

    void SetBlock(CachedInode& c, uint64_t i, Buf b)
    {
        auto [it, inserted] = c.pending.leaves.insert({ i, b });
        if (!inserted) it->second = b;
        else ++pendingBlocks;
        anyChange = true;
    }

    size_t ReadData(CachedInode& c, uint64_t off, byte* out, size_t len)
    {
        if (off >= c.node.size) return 0;
        len = (size_t)std::min<uint64_t>(len, c.node.size - off);
        if (len) Prefetch(c, off / kBlock, (off + len - 1) / kBlock);
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = off + done;
            const uint64_t i = pos / kBlock;
            const size_t in = (size_t)(pos % kBlock);
            const size_t n = std::min<size_t>(len - done, kBlock - in);
            Buf b = BlockOf(c, i);
            std::memcpy(out + done, b->data() + in, n);
            done += n;
        }
        return len;
    }

    // The hidden volume: blocks it may use. The zone, two cycles of chaff and the decoy's blocks stay out.
    uint64_t HiddenLimit() const
    {
        const Impl& o = *outer;
        const uint64_t keep = o.root.zone + 2ull * o.root.chaff + 64 + o.usedNowCount;
        return o.root.poolBlocks > keep ? o.root.poolBlocks - keep : 0;
    }
    uint64_t HiddenFree() const { return HiddenLimit() > unionCount ? HiddenLimit() - unionCount : 0; }
    // The hidden volume: changes it may hold before waiting for a cycle (they must fit in its chaff).
    uint64_t HiddenPendingLimit() const { return std::max<uint64_t>(8, ChaffForCycle(outer->root.chaff, sessionCycles) / 3); }

    void EnsureSpace(uint64_t moreBlocks)
    {
        if (hidden) {
            if (HiddenFree() < pendingBlocks + moreBlocks + moreBlocks / 32 + 16)
                throw FsError(FsError::Code::NoSpace, "The hidden volume is full.");
            return;
        }
        // A cycle's sweep must stay well inside the zone: large changes are written in several.
        if ((root.flags & kRootDeniable) && anyChange && pendingBlocks + moreBlocks > root.zone / 4) CommitLocked();
        const uint64_t need = pendingBlocks + moreBlocks + moreBlocks / 32 + kReserveBlocks;
        if (FreeForTransaction() >= need) return;
        if (anyChange) CommitLocked();   // frees the old copies of committed blocks
        if (FreeForTransaction() < moreBlocks + moreBlocks / 32 + kReserveBlocks)
            throw FsError(FsError::Code::NoSpace, "The volume is full.");
    }

    void WriteData(CachedInode& c, uint64_t off, const byte* data, size_t len)
    {
        if (!len) return;
        if (off + len < off) throw FsError(FsError::Code::Invalid, "Write past the maximum file size.");
        const uint64_t first = off / kBlock, last = (off + len - 1) / kBlock;
        EnsureSpace(last - first + 1);
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = off + done;
            const uint64_t i = pos / kBlock;
            const size_t in = (size_t)(pos % kBlock);
            const size_t n = std::min<size_t>(len - done, kBlock - in);
            Buf b;
            if (in == 0 && n == kBlock) b = NewBuf();
            else b = std::make_shared<std::vector<byte>>(*BlockOf(c, i));
            std::memcpy(b->data() + in, data + done, n);
            SetBlock(c, i, b);
            done += n;
        }
        c.node.size = std::max<uint64_t>(c.node.size, off + len);
    }

    void TruncateData(CachedInode& c, uint64_t size)
    {
        if (size < c.node.size) {
            const uint64_t keep = (size + kBlock - 1) / kBlock;
            for (auto it = c.pending.leaves.lower_bound(keep); it != c.pending.leaves.end();) {
                it = c.pending.leaves.erase(it);
                --pendingBlocks;
            }
            c.pending.cutoff = std::min(c.pending.cutoff, keep);
            if (size % kBlock) {
                const uint64_t i = keep - 1;
                Buf b = std::make_shared<std::vector<byte>>(*BlockOf(c, i));
                std::memset(b->data() + size % kBlock, 0, kBlock - size % kBlock);
                SetBlock(c, i, b);
            }
            anyChange = true;
        }
        c.node.size = size;
    }

    // ---------------------------------------------------------------- folders
    DirState& Dir(Ino ino)
    {
        CachedInode& c = Load(ino);
        if (c.node.type != NodeType::Folder) throw FsError(FsError::Code::NotFolder, "Not a folder.");
        auto it = dirs.find(ino);
        if (it != dirs.end()) return it->second;
        if (c.node.size > kMaxFolderBytes) Corrupt("a folder listing is too large");
        std::vector<byte> raw((size_t)c.node.size);
        ReadData(c, 0, raw.data(), raw.size());
        DirState d;
        size_t o = 0;
        auto need = [&](size_t n) { if (raw.size() - o < n) Corrupt("a folder listing is cut short"); };
        if (!raw.empty()) {
            need(8);
            if (std::memcmp(raw.data(), "CVD1", 4) != 0) Corrupt("a folder listing has a wrong format");
            const uint32_t count = Le32(raw.data() + 4);
            o = 8;
            for (uint32_t k = 0; k < count; ++k) {
                need(11);
                DirEntryRec e;
                e.ino = Le64(raw.data() + o);
                e.type = (NodeType)raw[o + 8];
                const uint16_t len = Le16(raw.data() + o + 9);
                o += 11;
                need(len);
                e.name.assign(reinterpret_cast<const char*>(raw.data() + o), len);
                o += len;
                if (!CheckName(e.name).empty() || e.ino == 0 || (uint8_t)e.type == 0 || (uint8_t)e.type > 3)
                    Corrupt("a folder listing has an invalid entry");
                d.entries[FoldName(e.name)] = e;
            }
        }
        return dirs[ino] = std::move(d);
    }

    void SaveDir(Ino ino, DirState& d)
    {
        std::vector<byte> raw;
        if (!d.entries.empty()) {
            raw.resize(8);
            std::memcpy(raw.data(), "CVD1", 4);
            PutLe32(raw.data() + 4, (uint32_t)d.entries.size());
            for (const auto& [k, e] : d.entries) {
                const size_t o = raw.size();
                raw.resize(o + 11 + e.name.size());
                PutLe64(raw.data() + o, e.ino);
                raw[o + 8] = (byte)e.type;
                PutLe16(raw.data() + o + 9, (uint16_t)e.name.size());
                std::memcpy(raw.data() + o + 11, e.name.data(), e.name.size());
            }
        }
        CachedInode& c = Load(ino);
        TruncateData(c, 0);
        if (!raw.empty()) {
            // Whole blocks: written without reading the old ones.
            for (uint64_t i = 0; i * kBlock < raw.size(); ++i) {
                Buf b = NewBuf();
                std::memcpy(b->data(), raw.data() + i * kBlock, std::min<size_t>(kBlock, raw.size() - (size_t)(i * kBlock)));
                SetBlock(c, i, b);
            }
            c.node.size = raw.size();
        }
        c.dirty = true;
        d.dirty = false;
    }

    // ---------------------------------------------------------------- commit
    // Every change made durable: a hidden volume's commit may need more than one cycle.
    void CommitAllLocked()
    {
        CommitLocked();
        for (int i = 0; i < 16 && hidden && anyChange; ++i) CommitLocked();
    }

    void CommitLocked()
    {
        CheckWritable();
        if (Deniable()) {
            Primary().RunCycle();
            return;
        }
        if (!anyChange) return;
        try {
            const uint64_t gen = root.generation + 1;
            CommitBody(gen);
            // Root record, after every block is on the disk.
            store.Flush();
            root.generation = gen;
            WriteRootRecord();
            store.Flush();
        } catch (...) {
            broken = true;
            throw;
        }
        AfterCommit();
    }

    // Writes every new block of a commit (held back during a cycle, see defer); nothing refers to them
    // until the root record (or the hidden anchor) is written.
    void CommitBody(uint64_t gen)
    {
        // 1. Folder listings into their files.
        for (auto& [ino, d] : dirs)
            if (d.dirty) SaveDir(ino, d);
        // 2. File contents; removed inodes free their blocks.
        std::set<uint64_t> inodeBlocks = forcedInodeBlocks;
        if (rekeyDirty) inodeBlocks.insert(0);
        for (auto& [ino, c] : inodes) {
            curOwner = ino;
            if (c.deleted) {
                FreeSubtree(c.node.data.root, c.node.data.height, BlockType::FileData);
                c.node = Inode{};
                c.pending = Pending{};
                inodeBlocks.insert(ino / kInodesPerBlock);
                continue;
            }
            if (!c.pending.Empty()) {
                PresealLeaves(c.pending, BlockType::FileData, gen);
                c.node.data = CommitTree(c.node.data, c.pending, BlockType::FileData, gen);
                DropPresealed();
                c.pending = Pending{};
                c.dirty = true;
            }
            if (c.dirty) inodeBlocks.insert(ino / kInodesPerBlock);
        }
        // 3. Inode table.
        curOwner = kTableOwner;
        Pending table;
        for (uint64_t bi : inodeBlocks) {
            Buf cur = ReadBlock(TreeGet(root.inodes, BlockType::InodeBlock, bi), BlockType::InodeBlock);
            Buf b = std::make_shared<std::vector<byte>>(*cur);
            bool any = false;
            if (bi == 0 && rekeyDirty) std::memcpy(b->data(), rekeyRecord.data(), kInodeSize);
            for (uint64_t k = 0; k < kInodesPerBlock; ++k) {
                const Ino ino = bi * kInodesPerBlock + k;
                auto it = inodes.find(ino);
                if (it != inodes.end() && (it->second.dirty || it->second.deleted))
                    PutInode(b->data() + k * kInodeSize, it->second.node);
                any = any || b->data()[k * kInodeSize] != 0;
            }
            if (rawTableHook) {
                rawTableHook(bi, b->data());
                any = true;
            }
            table.leaves[bi] = any ? b : nullptr;
        }
        root.inodes = CommitTree(root.inodes, table, BlockType::InodeBlock, gen);
        // 4. Free-space bitmap (the hidden volume has none: its blocks are found from its trees).
        if (!hidden) CommitBitmap(gen);
    }

    void WriteRootRecord()
    {
        byte rec[kRootRecordSize];
        rootCrypto->Seal(root, rec, *rng);
        const int slot = 1 - rootSlot;
        store.Write(kRootOffset[slot], rec, kRootRecordSize);
        store.Write(BackupHeaderOffset(root.poolBlocks) + kRootOffset[slot], rec, kRootRecordSize);
        rootSlot = slot;
    }

    // Forgets clean inodes and folder listings when there are many (a volume with millions of files,
    // a re-key or a check reading all of them). Only between operations: nothing may hold a reference.
    void TrimCaches()
    {
        if (inodes.size() > g_inodeCacheMax.load())
            for (auto it = inodes.begin(); it != inodes.end();) {
                const CachedInode& c = it->second;
                if (it->first != kRootIno && !c.dirty && !c.deleted && c.pending.Empty()) it = inodes.erase(it);
                else ++it;
            }
        if (dirs.size() > g_dirCacheMax.load())
            for (auto it = dirs.begin(); it != dirs.end();) {
                if (it->first != kRootIno && !it->second.dirty) it = dirs.erase(it);
                else ++it;
            }
    }

    void AfterCommit()
    {
        usedCommitted = usedNow;
        unionCount = usedNowCount;
        dirtyPages.clear();
        for (auto it = inodes.begin(); it != inodes.end();) {
            if (it->second.deleted) it = inodes.erase(it);
            else { it->second.dirty = false; ++it; }
        }
        pendingBlocks = 0;
        anyChange = false;
        forcedInodeBlocks.clear();
        rekeyDirty = false;
    }

    // ---------------------------------------------------------------- deniable mode: cycles
    static void WriteRuns(Store& st, const std::map<uint64_t, std::vector<byte>>& blocks)
    {
        std::vector<byte> run;
        for (auto it = blocks.begin(); it != blocks.end();) {
            const uint64_t first = it->first;
            run.clear();
            uint64_t next = first;
            while (it != blocks.end() && it->first == next && run.size() < (4u << 20)) {
                run.insert(run.end(), it->second.begin(), it->second.end());
                next += kBlock;
                ++it;
            }
            st.Write(first, run.data(), run.size());
        }
    }

    // One cycle, on the primary (the hidden volume, or a decoy opened on its own).
    void RunCycle()
    {
        Impl& o = Decoy();
        Impl* h = outer ? this : nullptr;
        o.CheckWritable();
        if (h) h->CheckWritable();
        const uint64_t pool = o.root.poolBlocks;
        const uint64_t gen = o.root.generation + 1;
        std::map<uint64_t, std::vector<byte>> held;
        bool hiddenDone = true;
        try {
            // 1. The anchor slot, the decoy's new blocks (held back), then the chaff.
            o.reservedSlot = UINT64_MAX;
            const uint64_t slot = o.NextSweepFree(o.root.head);
            o.reservedSlot = slot;
            o.sweepPos = slot + 1;
            o.defer = &held;
            o.CommitBody(gen);
            o.defer = nullptr;
            uint64_t next = o.sweepPos;
            std::vector<uint64_t> chaff;
            std::set<uint64_t> seen;
            const uint32_t chaffNow = ChaffForCycle(o.root.chaff, sessionCycles);
            for (uint32_t i = 0; i < chaffNow; ++i) {
                uint64_t a;
                try { a = o.NextSweepFree(next); } catch (const FsError&) { break; }
                if (!seen.insert(a).second) break;   // all the way round: the volume is nearly full
                chaff.push_back(a);
                next = a + 1;
            }
            // 2. The hidden volume: its blocks into chaff, then its anchor into the slot.
            std::vector<char> used(chaff.size(), 0);
            if (h) hiddenDone = h->HiddenCommit(o, slot, chaff, used, next, held);
            // 3. Random bytes into the rest, the decoy's blocks, then its root record.
            std::map<uint64_t, std::vector<byte>> out;
            auto random = [&](uint64_t a) {
                std::vector<byte>& r = out[BlockOffset(a)];
                r.resize(kBlock);
                o.rng->Generate(r.data(), kBlock);
            };
            if (!h) random(slot);
            for (size_t i = 0; i < chaff.size(); ++i)
                if (!used[i]) random(chaff[i]);
            for (auto& kv : held) out[kv.first] = std::move(kv.second);
            WriteRuns(o.store, out);
            o.store.Flush();
            o.root.generation = gen;
            o.root.head = next % pool;
            o.root.anchorSlot = slot;
            o.WriteRootRecord();
            o.store.Flush();
        } catch (...) {
            o.defer = nullptr;
            o.broken = true;
            if (h) h->broken = true;
            cv.notify_all();
            throw;
        }
        o.reservedSlot = UINT64_MAX;
        o.AfterCommit();
        if (h && hiddenDone) h->AfterCommit();
        ++cycles;
        ++sessionCycles;
        cv.notify_all();
    }

    // The hidden volume's part of a cycle: moves its blocks out of the way of this cycle's writes and
    // of the zone ahead, writes its changes into chaff positions, then its anchor into the slot.
    // False if the commit waits for the next cycle (only the anchor was written).
    bool HiddenCommit(Impl& o, uint64_t slot, const std::vector<uint64_t>& chaff, std::vector<char>& used,
                      uint64_t& next, const std::map<uint64_t, std::vector<byte>>& held)
    {
        const uint64_t pool = o.root.poolBlocks;
        auto live = [&](uint64_t a) { return Bit(usedNow, a) || Bit(usedCommitted, a); };
        // Blocks this cycle overwrites move first (only after decoy-only use reached hidden data).
        bool mandatory = false;
        if (live(slot)) { Relocate(slot); mandatory = true; }
        for (const auto& kv : held) {
            const uint64_t a = (kv.first - kHeaderArea) / kBlock;
            if (live(a)) { Relocate(a); mandatory = true; }
        }
        uint64_t room = 0;
        for (uint64_t a : chaff) {
            if (live(a)) { Relocate(a); mandatory = true; }
            else ++room;
        }
        // A commit that does not fit in the chaff waits for the next cycle (a larger cycle would show):
        // the anchor of the current state goes into the slot instead. Not when blocks had to move, and
        // not forever (a change that never fits is written after three cycles).
        if (!mandatory && anyChange && EstimateCommit() > room && deferredCycles < 3) {
            ++deferredCycles;
            byte block[kBlock];
            anchorCrypto->Seal(State(o.root.generation + 1, next % pool), block, *rng);
            store.Write(BlockOffset(slot), block, kBlock);
            store.Flush();
            return false;
        }
        deferredCycles = 0;
        // Then those in the zone ahead, nearest first, while the chaff has room for them (checked before
        // every move when the chaff is small).
        const uint64_t budget = room * 3 / 4;
        const int every = budget < 512 ? 1 : 16;
        int sinceEstimate = every - 1;
        uint64_t a = next % pool;
        for (uint64_t scanned = 0; scanned < o.root.zone;) {
            if ((a & 63) == 0 && a + 64 <= pool && usedCommitted[a >> 6] == 0) {
                scanned += 64;
                a = (a + 64) % pool;
                continue;
            }
            if (Bit(usedCommitted, a) && Bit(usedNow, a)) {
                if (++sinceEstimate >= every) {
                    sinceEstimate = 0;
                    if (EstimateCommit() > budget) break;
                }
                Relocate(a);
            }
            ++scanned;
            a = (a + 1) % pool;
        }
        // Where to write: chaff positions holding nothing of the hidden volume; more of the sweep if
        // they run out (only when hidden data lies right at the head, after decoy-only overuse).
        allocList.clear();
        allocPos = 0;
        std::vector<size_t> listIndex;
        for (size_t i = 0; i < chaff.size(); ++i)
            if (!live(chaff[i])) {
                allocList.push_back(chaff[i]);
                listIndex.push_back(i);
            }
        const std::set<uint64_t> chaffSet(chaff.begin(), chaff.end());
        allocMore = [&]() -> uint64_t {
            for (uint64_t tries = 0; tries < pool; ++tries) {
                const uint64_t b = o.NextSweepFree(next);
                next = b + 1;
                if (b == slot || chaffSet.count(b) || live(b)) continue;
                return b;
            }
            throw FsError(FsError::Code::NoSpace, "The hidden volume is full.");
        };
        const uint64_t hgen = root.generation + 1;
        try {
            CommitBody(hgen);
        } catch (...) {
            allocMore = nullptr;
            throw;
        }
        allocMore = nullptr;
        for (size_t k = 0; k < std::min(allocPos, listIndex.size()); ++k) used[listIndex[k]] = 1;
        store.Flush();
        root.generation = hgen;
        byte block[kBlock];
        anchorCrypto->Seal(State(o.root.generation + 1, next % pool), block, *rng);
        store.Write(BlockOffset(slot), block, kBlock);
        store.Flush();
        return true;
    }

    HiddenState State(uint64_t outerGen, uint64_t head) const
    {
        HiddenState st;
        st.generation = root.generation;
        st.outerGen = outerGen;
        st.head = head;
        st.suite = root.suite;
        st.nextIno = root.nextIno;
        st.inodes = root.inodes;
        st.label = root.label;
        st.slots = hiddenSlots;
        st.epoch = root.epoch;
        st.flags = root.flags & kRootRekeying;
        return st;
    }

    // The leaf index of the first leaf under the node at (level, base) of tree t.
    uint64_t FirstLeafUnder(const TreeRef& t, BlockType leaf, int level, uint64_t base)
    {
        Ptr p = TreeNode(t, leaf, base, level);
        while (level > 0 && p.present) {
            Buf n = ReadBlock(p, NodeTypeOf(leaf));
            size_t k = 0;
            while (k < kFanout && !GetPtr(n->data() + k * kPtrSize).present) ++k;
            if (k == kFanout) break;
            p = GetPtr(n->data() + k * kPtrSize);
            base += k * Span(level - 1);
            --level;
        }
        return base;
    }

    // The hidden volume: makes the next commit write the block at `a` (and its tree path) elsewhere.
    void Relocate(uint64_t a)
    {
        auto it = owners.find(a);
        if (it == owners.end()) return;   // freed by the changes being committed
        const Owner w = it->second;
        if (w.ino == kTableOwner) {
            forcedInodeBlocks.insert(w.level == 0 ? w.index : FirstLeafUnder(root.inodes, BlockType::InodeBlock, w.level, w.index));
            anyChange = true;
            return;
        }
        CachedInode* c = nullptr;
        try { c = &Load(w.ino); } catch (const FsError&) { return; }   // removed: freed by this commit
        const uint64_t i = w.level == 0 ? w.index : FirstLeafUnder(c->node.data, BlockType::FileData, w.level, w.index);
        if (i >= c->pending.cutoff || c->pending.leaves.count(i)) return;   // written or freed anyway
        SetBlock(*c, i, std::make_shared<std::vector<byte>>(*BlockOf(*c, i)));
        c->dirty = true;
    }

    // The hidden volume: about how many blocks the next commit writes.
    uint64_t EstimateCommit()
    {
        uint64_t n = 8;
        std::set<uint64_t> table(forcedInodeBlocks);
        auto pathNodes = [&](const std::set<uint64_t>& idx, int height) {
            uint64_t k = idx.size();
            for (int l = 1; l <= height; ++l) {
                std::set<uint64_t> up;
                for (uint64_t i : idx) up.insert(i / Span(l));
                k += up.size();
            }
            return k;
        };
        for (const auto& [ino, c] : inodes) {
            if (c.deleted || c.dirty) table.insert(ino / kInodesPerBlock);
            if (c.deleted) continue;
            auto d = dirs.find(ino);
            const bool dirDirty = d != dirs.end() && d->second.dirty;
            if (c.pending.Empty() && !dirDirty) continue;
            table.insert(ino / kInodesPerBlock);
            std::set<uint64_t> idx;
            for (const auto& [i, b] : c.pending.leaves)
                if (b) idx.insert(i);
            if (dirDirty) {
                uint64_t bytes = 8;
                for (const auto& [k, e] : d->second.entries) bytes += 11 + e.name.size();
                for (uint64_t i = 0; i * kBlock < bytes; ++i) idx.insert(i);
            }
            const uint64_t maxIndex = idx.empty() ? 0 : *idx.rbegin();
            const int height = std::max<int>(c.node.data.root.present ? c.node.data.height : 0, HeightFor(maxIndex));
            n += pathNodes(idx, height) + 1;
            if (c.pending.cutoff != UINT64_MAX) n += height + 1;
        }
        const uint64_t maxBlock = root.nextIno / kInodesPerBlock;
        n += pathNodes(table, std::max<int>(root.inodes.height, HeightFor(maxBlock))) + 1;
        return n + n / 10;
    }

    // ---------------------------------------------------------------- deniable mode: timer
    void StartTicker()
    {
        if (!Deniable() || readOnly || g_cycleMs.load() <= 0) return;
        const auto every = std::chrono::milliseconds(g_cycleMs.load());
        ticker = std::thread([this, every] {
            std::unique_lock<std::mutex> lock(mu);
            while (!stopTicker) {
                if (cv.wait_for(lock, every, [this] { return stopTicker; })) break;
                try {
                    if (!broken && !abandoned) RunCycle();
                } catch (...) {
                    // broken is set; every later change reports it
                }
            }
        });
    }

    void StopTicker()
    {
        {
            std::lock_guard<std::mutex> lock(mu);
            stopTicker = true;
        }
        cv.notify_all();
        if (ticker.joinable()) ticker.join();
    }

    // Waits (lock held, released meanwhile) for the next cycle.
    void WaitCycle(std::unique_lock<std::mutex>& lock)
    {
        const uint64_t c = cycles;
        cv.wait(lock, [&] { return cycles != c || stopTicker || broken; });
        CheckWritable();
    }

    // The hidden volume: the chaff of the next cycle.
    uint64_t CycleRoom() const { return ChaffForCycle(outer->root.chaff, sessionCycles); }

    // The hidden volume: waits until its changes (with the tree and inode blocks they rewrite) fit in a
    // cycle.
    void WaitForRoom(std::unique_lock<std::mutex>& lock)
    {
        while (anyChange && (pendingBlocks >= HiddenPendingLimit() || EstimateCommit() > CycleRoom() * 3 / 4)) {
            if (ticker.joinable()) WaitCycle(lock);
            else RunCycle();
        }
    }

    // ---------------------------------------------------------------- deniable mode: open
    // The newest anchor: at the last cycle's slot; or where the next cycle would put it (a cycle cut
    // short after its anchor); or, after decoy-only use, behind the head.
    HiddenState FindAnchor(Progress* progress)
    {
        Impl& o = *outer;
        const uint64_t pool = o.root.poolBlocks;
        std::optional<HiddenState> best;
        auto tryAt = [&](uint64_t a, uint64_t outerGen) {
            byte b[kBlock];
            store.Read(BlockOffset(a), b, kBlock);
            auto st = anchorCrypto->Open(b);
            if (st && st->outerGen == outerGen && (!best || st->generation > best->generation)) best = st;
        };
        tryAt(o.root.anchorSlot, o.root.generation);
        try { tryAt(o.NextSweepFree(o.root.head), o.root.generation + 1); } catch (const FsError&) {}
        if (best) return *best;
        std::vector<byte> buf(256 * (size_t)kBlock);
        for (uint64_t back = 0; back < pool;) {
            CheckCancel(progress);
            Report(progress, "Looking for the hidden volume (the decoy was used on its own)", (double)back / (double)pool);
            const uint64_t last = (o.root.head + 2 * pool - 1 - back) % pool;   // newest first
            const uint64_t first = last >= 255 ? last - 255 : 0;
            const uint64_t n = last - first + 1;
            store.Read(BlockOffset(first), buf.data(), (size_t)(n * kBlock));
            for (uint64_t j = n; j-- > 0;) {
                const uint64_t a = first + j;
                if (!o.FreeBoth(a)) continue;
                auto st = anchorCrypto->Open(buf.data() + j * kBlock);
                if (st && st->outerGen <= o.root.generation) return *st;
            }
            back += n;
        }
        throw Error("These credentials open a hidden volume, but its data was not found: the decoy may have been used on its own far beyond its safe limit.");
    }

    void MarkUsed(const Ptr& p, uint64_t ino, int level, uint64_t index)
    {
        if (p.addr >= root.poolBlocks) Corrupt("a block pointer is out of range");
        if (Bit(usedNow, p.addr)) Corrupt("block " + std::to_string(p.addr) + " is used twice");
        SetBit(usedNow, p.addr, true);
        ++usedNowCount;
        owners[p.addr] = { ino, index, level };
    }

    void MarkTree(const Ptr& p, int level, uint64_t base, BlockType leaf, uint64_t ino, std::vector<std::pair<uint64_t, Ptr>>* leaves)
    {
        if (!p.present) return;
        MarkUsed(p, ino, level, base);
        if (level == 0) {
            if (leaves) leaves->push_back({ base, p });
            return;
        }
        const Buf n = ReadBlock(p, NodeTypeOf(leaf));
        for (size_t i = 0; i < kFanout; ++i)
            MarkTree(GetPtr(n->data() + i * kPtrSize), level - 1, base + i * Span(level - 1), leaf, ino, leaves);
    }

    // The hidden volume: which blocks it uses, from its trees.
    void WalkHidden(Progress* progress)
    {
        const uint64_t words = PageCount() * (kBitsPerPage / 64);
        usedNow.assign(words, 0);
        usedNowCount = 0;
        owners.clear();
        std::vector<std::pair<uint64_t, Ptr>> tableLeaves;
        MarkTree(root.inodes.root, root.inodes.height, 0, BlockType::InodeBlock, kTableOwner, &tableLeaves);
        size_t done = 0;
        for (const auto& [bi, p] : tableLeaves) {
            CheckCancel(progress);
            Report(progress, "Reading the hidden volume", 0.5 + 0.5 * (double)++done / (double)tableLeaves.size());
            const Buf b = ReadBlock(p, BlockType::InodeBlock);
            for (uint64_t k = 0; k < kInodesPerBlock; ++k) {
                if (bi == 0 && k == 0) continue;   // inode 0: the re-key record, or zeros
                const Inode n = GetInode(b->data() + k * kInodeSize);
                if (n.type != NodeType::None) MarkTree(n.data.root, n.data.height, 0, BlockType::FileData, bi * kInodesPerBlock + k, nullptr);
            }
        }
        for (uint64_t a = root.poolBlocks; a < words * 64; ++a) SetBit(usedNow, a, true);
        usedCommitted = usedNow;
        unionCount = usedNowCount;
    }

    // The hidden volume: header slots, two per credential set, where the decoy has none.
    // The hidden volume: header slots that neither it nor the decoy uses.
    std::vector<size_t> FreeHiddenSlots() const
    {
        uint64_t taken = outer->root.slotMask;
        for (uint8_t e : hiddenSlots) taken |= 1ull << (e & kHiddenSlotIndex);
        std::vector<size_t> freeSlots;
        for (size_t i = 0; i < kSlots; ++i)
            if (!((taken >> i) & 1)) freeSlots.push_back(i);
        return freeSlots;
    }
    size_t TakeFreeSlot(std::vector<size_t>& freeSlots)
    {
        if (freeSlots.empty()) throw Error("Every key slot is in use.");
        const size_t pick = rng->Next32() % freeSlots.size();
        const size_t slot = freeSlots[pick];
        freeSlots.erase(freeSlots.begin() + (long)pick);
        return slot;
    }
    void WriteSlotBoth(size_t slot, const byte* rec)
    {
        store.Write(kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
        store.Write(BackupHeaderOffset(root.poolBlocks) + kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
    }

    void AddHiddenSlots(const std::vector<SecByteBlock>& masters, uint8_t flag = 0)
    {
        std::vector<size_t> freeSlots = FreeHiddenSlots();
        if (freeSlots.size() < 2 * masters.size()) throw Error("Every key slot is in use.");
        for (const SecByteBlock& master : masters)
            for (int copy = 0; copy < 2; ++copy) {
                const size_t slot = TakeFreeSlot(freeSlots);
                byte rec[kSlotSize];
                do SealHiddenSlot(master, salt.data(), outer->volumeKey, volumeKey, rec, *rng);
                while (slot == 0 && HasBootSignature(rec));
                WriteSlotBoth(slot, rec);
                hiddenSlots.push_back((uint8_t)(slot | flag));
            }
        store.Flush();
    }

    // The hidden volume: ways to open it (each has two copies of its slots).
    int HiddenWays() const
    {
        int plain = 0, keys = 0;
        for (uint8_t e : hiddenSlots) {
            if (e & kHiddenSlotRecipient) ++keys;
            else if (!(e & kHiddenSlotOfKey)) ++plain;
        }
        return plain / 2 + keys / 2;
    }

    // The hidden volume: erases these list entries' slots (random bytes, both copies) and forgets them.
    void EraseHiddenEntries(const std::vector<uint8_t>& entries)
    {
        for (uint8_t e : entries) {
            const size_t i = e & kHiddenSlotIndex;
            byte rnd[kSlotSize];
            do rng->Generate(rnd, sizeof(rnd));
            while (i == 0 && HasBootSignature(rnd));
            WriteSlotBoth(i, rnd);
            auto it = std::find(hiddenSlots.begin(), hiddenSlots.end(), e);
            if (it != hiddenSlots.end()) hiddenSlots.erase(it);
        }
        store.Flush();
    }

    // The hidden volume: the entries of the public key `id32` (its public-key slots and the hidden slots
    // after them).
    std::vector<uint8_t> HiddenKeyEntries(const std::string& id32)
    {
        std::vector<byte> area(kHeaderArea);
        store.Read(0, area.data(), kHeaderArea);
        std::vector<uint8_t> out;
        bool inGroup = false;
        for (uint8_t e : hiddenSlots) {
            const size_t i = e & kHiddenSlotIndex;
            if (e & kHiddenSlotRecipient) {
                std::string keyId;
                inGroup = PublicKeySlotOwner(volumeKey, salt.data(), i, area.data() + kSlotsOffset + i * kSlotSize, keyId) &&
                          keyId == id32;
                if (inGroup) out.push_back(e);
            } else if (e & kHiddenSlotOfKey) {
                if (inGroup) out.push_back(e);
            } else {
                inGroup = false;
            }
        }
        return out;
    }

    // ---------------------------------------------------------------- open
    // ---------------------------------------------------------------- re-keying
    // Re-key record (inode 0, 256 bytes): zero[4] || "CVK1" || old epoch || cipher count || cipher
    // ids[3] || zero[3] || old volume key[64] || zero. All zero when no re-key is under way.
    void SetRekeyRecord(const SecByteBlock& oldKey, const CipherSuite& oldSuite, uint8_t epoch)
    {
        rekeyRecord.fill(0);
        std::memcpy(rekeyRecord.data() + 4, "CVK1", 4);
        rekeyRecord[8] = epoch;
        rekeyRecord[9] = (byte)oldSuite.Count();
        for (int i = 0; i < kMaxCipherLayers; ++i) rekeyRecord[10 + i] = (byte)oldSuite.layers[i];
        std::memcpy(rekeyRecord.data() + 16, oldKey.data(), kVolumeKey);
        rekeyDirty = true;
    }

    // At open: the previous key, if a re-key is under way (inode block 0 is always under the new key:
    // the commit that started the re-key wrote it).
    void LoadRekeyRecord()
    {
        if (!(root.flags & kRootRekeying)) return;
        const Ptr p = TreeGet(root.inodes, BlockType::InodeBlock, 0);
        if (!p.present || p.epoch != root.epoch) Corrupt("the re-key record is missing");
        Buf b = ReadBlock(p, BlockType::InodeBlock);
        const byte* r = b->data();
        CipherSuite suite;
        for (int i = 0; i < kMaxCipherLayers; ++i) suite.layers[i] = r[10 + i];
        if (std::memcmp(r + 4, "CVK1", 4) != 0 || r[8] == root.epoch || !IsValidSuite(suite) || suite.Count() != r[9])
            Corrupt("the re-key record is damaged");
        std::memcpy(rekeyRecord.data(), r, kInodeSize);
        oldEpoch = r[8];
        SecByteBlock oldKey(r + 16, kVolumeKey);
        oldCrypto = std::make_unique<BlockCrypto>(oldKey, salt.data(), suite);
    }

    // Leaves of a tree sealed with the previous key (at most `limit`). False if the limit cut it short.
    bool OldLeaves(const Ptr& p, int level, uint64_t base, std::vector<std::pair<uint64_t, Ptr>>& out, size_t limit)
    {
        if (!p.present) return true;
        if (out.size() >= limit) return false;
        if (level == 0) {
            if (p.epoch != root.epoch) out.push_back({ base, p });
            return true;
        }
        const Buf n = ReadBlock(p, BlockType::FileNode);
        for (size_t i = 0; i < kFanout; ++i)
            if (!OldLeaves(GetPtr(n->data() + i * kPtrSize), level - 1, base + i * Span(level - 1), out, limit)) return false;
        return true;
    }

    // One step of a re-key (with the lock held). Each step ends with a commit, so it is crash-safe:
    // blocks under either key stay readable until the record is cleared at the end.
    bool RekeyStepLocked(uint64_t budget)
    {
        if (!(root.flags & kRootRekeying)) return false;
        CheckWritable();
        if (anyChange) CommitLocked();
        uint64_t spare;
        if (hidden) {
            // Hidden changes travel in the chaff: a cycle's worth at a time.
            const uint64_t free = HiddenFree();
            spare = free > 64 ? std::min<uint64_t>(free - 64, HiddenPendingLimit()) : 0;
        } else {
            const uint64_t room = FreeForTransaction();
            spare = room > kReserveBlocks + 64 ? (room - kReserveBlocks - 64) * 31 / 32 : 0;
        }
        budget = std::max<uint64_t>(1, budget);
        switch (rekeyPhase) {
        case 0: {   // file contents (folder listings too): rewrite the leaves under the old key
            if (!spare) throw FsError(FsError::Code::NoSpace, "Changing the volume key needs a little free space (about 2 MB).");
            budget = std::min(budget, spare);
            uint64_t added = 0;
            while (rekeyIno < root.nextIno && added < budget) {
                CachedInode* c = nullptr;
                try {
                    c = &Load(rekeyIno);
                } catch (const FsError& e) {
                    if (e.code != FsError::Code::NotFound) throw;
                    ++rekeyIno;
                    continue;
                }
                std::vector<std::pair<uint64_t, Ptr>> old;
                const bool whole = OldLeaves(c->node.data.root, c->node.data.height, 0, old, (size_t)(budget - added));
                for (const auto& [i, ptr] : old) {
                    if (c->pending.leaves.count(i) || i >= c->pending.cutoff) continue;
                    const Buf b = ReadBlock(ptr, BlockType::FileData);
                    SetBlock(*c, i, std::make_shared<std::vector<byte>>(*b));
                    ++added;
                }
                if (whole) ++rekeyIno;
                else break;
            }
            if (added) rekeyFound = true;
            rekeyDone += added;
            if (rekeyIno >= root.nextIno) rekeyPhase = 1;
            if (anyChange) CommitLocked();
            return true;
        }
        case 1: {   // the inode table and the free-space map (their nodes follow their leaves)
            for (uint64_t bi = 0; bi * kInodesPerBlock < root.nextIno; ++bi) {
                const Ptr p = TreeGet(root.inodes, BlockType::InodeBlock, bi);
                if (p.present && p.epoch != root.epoch) forcedInodeBlocks.insert(bi);
            }
            for (uint64_t pg = 0; pg < PageCount(); ++pg) {
                const Ptr p = TreeGet(root.bitmap, BlockType::BitmapPage, pg);
                if (p.present && p.epoch != root.epoch) dirtyPages.insert(pg);
            }
            if (!forcedInodeBlocks.empty() || !dirtyPages.empty()) {
                rekeyFound = true;
                rekeyDone += forcedInodeBlocks.size() + dirtyPages.size();
                anyChange = true;
                CommitLocked();
            }
            // A pass that moved something is followed by one that checks nothing is left.
            if (rekeyFound) { rekeyPhase = 0; rekeyIno = 1; rekeyFound = false; }
            else { rekeyPhase = 2; rekeyWipe = 0; }
            return true;
        }
        case 2: {   // free space: random bytes over everything the old key sealed and is no longer used
            if (Deniable()) {
                // Not for a hidden volume: a pass over the whole volume at once would show in copies; the
                // chaff overwrites the old free blocks as the sweep goes round.
                rekeyPhase = 3;
                return true;
            }
            const uint64_t pool = root.poolBlocks;
            std::vector<byte> run;
            uint64_t done = 0;
            while (rekeyWipe < pool && done < budget) {
                if (!FreeBoth(rekeyWipe)) { ++rekeyWipe; continue; }
                const uint64_t first = rekeyWipe;
                while (rekeyWipe < pool && FreeBoth(rekeyWipe) && rekeyWipe - first < 256 && done < budget) { ++rekeyWipe; ++done; }
                run.resize((size_t)(rekeyWipe - first) * kBlock);
                rng->Generate(run.data(), run.size());
                store.Write(BlockOffset(first), run.data(), run.size());
            }
            store.Flush();
            if (rekeyWipe >= pool) rekeyPhase = 3;
            return true;
        }
        default: {   // done: clear the record (the old key leaves the volume)
            rekeyRecord.fill(0);
            rekeyDirty = true;
            root.flags &= (uint16_t)~kRootRekeying;
            anyChange = true;
            CommitLocked();
            oldCrypto.reset();
            rekeyPhase = 0;
            rekeyIno = 1;
            rekeyShown = 0;
            return false;
        }
        }
    }

    double RekeyProgress() const
    {
        if (!(root.flags & kRootRekeying)) return 0;
        double p;
        if (rekeyPhase >= 2) p = 0.9 + 0.1 * (double)rekeyWipe / (double)std::max<uint64_t>(1, root.poolBlocks);
        else p = std::min(0.89, 0.9 * (double)rekeyDone / (double)std::max<uint64_t>(1, usedNowCount));
        rekeyShown = std::max(rekeyShown, std::min(1.0, p));
        return rekeyShown;
    }

    void LoadBitmap()
    {
        const uint64_t words = PageCount() * (kBitsPerPage / 64);
        usedNow.assign(words, 0);
        for (uint64_t p = 0; p < PageCount(); ++p) {
            const Ptr ptr = TreeGet(root.bitmap, BlockType::BitmapPage, p);
            if (!ptr.present) Corrupt("a page of the free-space map is missing");
            Buf b = ReadBlock(ptr, BlockType::BitmapPage);
            std::memcpy(usedNow.data() + p * (kBitsPerPage / 64), b->data(), kBlock);
        }
        usedNowCount = 0;
        for (uint64_t a = 0; a < root.poolBlocks; ++a) usedNowCount += Bit(usedNow, a);
        // Bits past the pool count as used.
        for (uint64_t a = root.poolBlocks; a < words * 64; ++a) SetBit(usedNow, a, true);
        usedCommitted = usedNow;
        unionCount = usedNowCount;
    }
};

// =============================================================================================
// Create
// =============================================================================================
namespace {

uint8_t BitmapHeight(uint64_t pages) { return pages <= 1 ? 0 : HeightFor(pages - 1); }

// Pieces of random data made ahead by a few threads, each with a stream of its own (its own random key),
// while the caller writes: a fast drive does not wait for them. Which thread made a piece does not matter,
// and each piece is handed out once.
class RandomPieces {
public:
    static constexpr size_t kPiece = 1u << 20;
    RandomPieces()
    {
        const size_t threads = std::clamp<size_t>(std::thread::hardware_concurrency() / 2, 1, 4);
        m_buffers.resize(2 * threads + 1);
        for (auto& b : m_buffers) {
            b.resize(kPiece);
            m_empty.push_back(&b);
        }
        try {
            for (size_t i = 0; i < threads; ++i) m_threads.emplace_back([this] { Work(); });
        } catch (...) {
            Stop();
            throw;
        }
    }
    ~RandomPieces() { Stop(); }
    RandomPieces(const RandomPieces&) = delete;
    RandomPieces& operator=(const RandomPieces&) = delete;

    // The next piece; the one handed out before is made again.
    const std::vector<byte>& Next()
    {
        std::unique_lock<std::mutex> lock(m_mu);
        if (m_out) {
            m_empty.push_back(m_out);
            m_out = nullptr;
            m_wake.notify_one();
        }
        m_done.wait(lock, [&] { return !m_ready.empty() || m_error; });
        if (m_error) std::rethrow_exception(m_error);
        m_out = m_ready.back();
        m_ready.pop_back();
        return *m_out;
    }
private:
    void Work()
    {
        try {
            const std::unique_ptr<KeyStream> rng = NewNoiseStream();
            std::unique_lock<std::mutex> lock(m_mu);
            for (;;) {
                m_wake.wait(lock, [&] { return m_stop || !m_empty.empty(); });
                if (m_stop) return;
                std::vector<byte>* b = m_empty.back();
                m_empty.pop_back();
                lock.unlock();
                rng->Generate(b->data(), b->size());
                lock.lock();
                m_ready.push_back(b);
                m_done.notify_one();
            }
        } catch (...) {
            std::lock_guard<std::mutex> lock(m_mu);
            if (!m_error) m_error = std::current_exception();
            m_done.notify_one();
        }
    }
    void Stop()
    {
        {
            std::lock_guard<std::mutex> lock(m_mu);
            m_stop = true;
        }
        m_wake.notify_all();
        for (std::thread& t : m_threads) t.join();
        m_threads.clear();
    }
    std::mutex m_mu;
    std::condition_variable m_wake, m_done;
    std::vector<std::vector<byte>> m_buffers;
    std::vector<std::vector<byte>*> m_empty, m_ready;
    std::vector<byte>* m_out = nullptr;
    std::exception_ptr m_error;
    bool m_stop = false;
    std::vector<std::thread> m_threads;
};

void FillRandom(Store& store, Progress* progress)
{
    const uint64_t size = store.Size();
    RandomPieces pieces;
    for (uint64_t pos = 0; pos < size;) {
        CheckCancel(progress);
        const size_t n = (size_t)std::min<uint64_t>(RandomPieces::kPiece, size - pos);
        store.Write(pos, pieces.Next().data(), n);
        pos += n;
        Report(progress, "Filling the volume with random data", (double)pos / (double)size);
    }
}

// Quick create: random data only over the headers an earlier file system or partition table may have
// left, so that no system takes the volume for it. The backups count too: NTFS keeps its spare boot
// sector in the last sector (older versions in the middle), GPT its spare table at the end.
void FillEdges(Store& store, KeyStream& rng, Progress* progress)
{
    constexpr uint64_t kMiB = 1ull << 20, kEdge = 16 * kMiB;
    const uint64_t size = store.Size();
    std::vector<byte> buf((size_t)kMiB);
    auto fill = [&](uint64_t pos, uint64_t end) {
        while (pos < end) {
            CheckCancel(progress);
            const size_t n = (size_t)std::min<uint64_t>(buf.size(), end - pos);
            rng.Generate(buf.data(), n);
            store.Write(pos, buf.data(), n);
            pos += n;
        }
    };
    Report(progress, "Overwriting the old headers", 0.0);
    if (size <= 2 * kEdge + kMiB) { fill(0, size); return; }
    fill(0, kEdge);
    const uint64_t middle = (size / 2 - kMiB / 2) / kBlock * kBlock;
    fill(middle, middle + kMiB);
    fill((size - kEdge) / kBlock * kBlock, size);
}

} // namespace

uint64_t MinDeniableSize(uint32_t chaffBlocks)
{
    return std::max<uint64_t>(kMinVolumeSize, 2 * kHeaderArea + 40ull * chaffBlocks * kBlock);
}

namespace {
uint64_t ZoneBlocks(uint64_t pool) { return pool / 5; }
}

uint64_t SafeDecoyBytes(uint64_t storeSize) { return ZoneBlocks(PoolBlocks(storeSize)) * kBlock; }

uint32_t ChaffForCycle(uint32_t chaffBlocks, uint64_t cycle)
{
    const uint64_t every = 60;   // 5 minutes of 5-second cycles
    const uint32_t shift = cycle < every ? 0 : cycle < 2 * every ? 1 : cycle < 3 * every ? 2 : 3;
    return std::max<uint32_t>(std::min<uint32_t>(chaffBlocks, 32), chaffBlocks >> shift);
}

uint64_t SafeDecoySeconds(uint64_t storeSize, uint32_t chaffBlocks)
{
    // An idle decoy session: each cycle sweeps its chaff and the anchor slot.
    const uint64_t zone = ZoneBlocks(PoolBlocks(storeSize));
    uint64_t swept = 0, k = 0;
    while (swept < zone) swept += ChaffForCycle(chaffBlocks, k++) + 1;
    return k * 5;
}

CreateResult Create(Store& store, const Credentials& cred, const CreateOptions& opt, Progress* progress)
{
    if (!cred.recoveryKey.empty()) throw Error("A volume is created with a passphrase; the recovery key comes with it.");
    const CheckResult check = CheckMainPasswords(cred.main);
    if (!check.ok) throw Error(check.message);
    if (opt.deniable) {
        if (opt.quick) throw Error("A deniable volume cannot be created quickly: it depends on the random data that fills it.");
        const CheckResult dc = CheckMainPasswords(opt.decoy);
        if (!dc.ok) throw Error("Decoy: " + dc.message);
        if (opt.chaffBlocks < kChaffLow || opt.chaffBlocks > kChaffHigh) throw Error("The chaff rate is not valid.");
    }
    if (!IsValidSuite(opt.suite)) throw Error("The cipher selection is not valid.");
    const uint64_t pool = PoolBlocks(store.Size());
    if (!pool) throw Error("A volume needs at least 16 MiB.");
    if (opt.label.size() > 32) throw Error("The volume name can have at most 32 bytes.");
    if (opt.deniable && store.Size() < MinDeniableSize(opt.chaffBlocks))
        throw Error("A deniable volume with this chaff rate needs at least " +
                    std::to_string((MinDeniableSize(opt.chaffBlocks) + (1 << 20) - 1) >> 20) + " MiB.");

    auto rng = NewNoiseStream();
    if (opt.quick) FillEdges(store, *rng, progress);
    else if (!opt.skipRandomFill) FillRandom(store, progress);

    // Keys and header area.
    std::array<byte, kSalt> salt{};
    rng->Generate(salt.data(), salt.size());
    SecByteBlock volumeKey(kVolumeKey), hiddenKey;
    rng->Generate(volumeKey.data(), volumeKey.size());
    if (opt.deniable) {
        hiddenKey.New(kVolumeKey);
        rng->Generate(hiddenKey.data(), hiddenKey.size());
    }
    std::vector<byte> area(kHeaderArea);
    rng->Generate(area.data(), area.size());
    std::memcpy(area.data(), salt.data(), kSalt);

    // Each slot at a random place. A standard volume: the passphrase's, a second one for a backup
    // security key, the recovery key's. A deniable one: the decoy's (and its backup key's), then the
    // real credentials' as hidden slots, two copies each, which the decoy counts as unused.
    struct NewSlot { SecByteBlock master; SlotKind kind; size_t index; };
    std::vector<NewSlot> slots;
    uint64_t mask = 0, taken = 0;
    auto seal = [&](const NewSlot& s, byte* out) {
        if (s.kind == SlotKind::Hidden) SealHiddenSlot(s.master, salt.data(), volumeKey, hiddenKey, out, *rng);
        else SealSlot(s.master, salt.data(), s.kind, volumeKey, out, *rng);
    };
    auto place = [&](const SecByteBlock& master, SlotKind kind) {
        size_t i;
        do i = rng->Next32() % kSlots;
        while ((taken >> i) & 1);
        taken |= 1ull << i;
        if (kind != SlotKind::Hidden) mask |= 1ull << i;
        slots.push_back({ master, kind, i });
        seal(slots.back(), area.data() + kSlotsOffset + i * kSlotSize);
    };
    Report(progress, "Deriving the key", 0.0);
    const SecByteBlock mainMaster = CredentialMaster(cred, salt.data(), opt.kdf);
    SecByteBlock backupMaster;
    if (!cred.main.backupHardwareKey.empty()) {
        Report(progress, "Deriving the key of the backup security key", 0.0);
        backupMaster = CredentialMaster(BackupKeyCredentials(cred), salt.data(), opt.kdf);
    }
    const SlotKind mainKind = opt.deniable ? SlotKind::Hidden : SlotKind::Passphrase;
    const int copies = opt.deniable ? 2 : 1;
    if (opt.deniable) {
        Credentials dc;
        dc.main = opt.decoy;
        Report(progress, "Deriving the decoy's key", 0.0);
        const SecByteBlock decoyMaster = CredentialMaster(dc, salt.data(), opt.kdf);
        if (decoyMaster.size() == mainMaster.size() && CryptoPP::VerifyBufsEqual(decoyMaster.data(), mainMaster.data(), mainMaster.size()))
            throw Error("The decoy's passwords must be different from the real ones.");
        place(decoyMaster, SlotKind::Passphrase);
        if (!opt.decoy.backupHardwareKey.empty())
            place(CredentialMaster(BackupKeyCredentials(dc), salt.data(), opt.kdf), SlotKind::Passphrase);
    }
    for (int c = 0; c < copies; ++c) place(mainMaster, mainKind);
    if (!backupMaster.empty())
        for (int c = 0; c < copies; ++c) place(backupMaster, mainKind);
    CreateResult result;
    if (opt.makeRecoveryKey) {
        result.recoveryKey = NewRecoveryKey(*rng);
        Credentials rc;
        rc.recoveryKey = result.recoveryKey;
        const SecByteBlock rm = CredentialMaster(rc, salt.data(), Kdf::Argon2id);
        for (int c = 0; c < copies; ++c) place(rm, opt.deniable ? SlotKind::Hidden : SlotKind::Recovery);
    }
    byte* const slot0 = area.data() + kSlotsOffset;
    while (HasBootSignature(slot0)) {
        bool sealed = false;
        for (const NewSlot& s : slots)
            if (s.index == 0) { seal(s, slot0); sealed = true; }
        if (!sealed) rng->Generate(slot0, kSlotSize);
    }
    store.Write(0, area.data(), area.size());
    store.Write(BackupHeaderOffset(pool), area.data(), area.size());

    // An empty file system: the root folder, committed once.
    auto impl = std::make_unique<Volume::Impl>(store);
    impl->salt = salt;
    impl->volumeKey = volumeKey;
    impl->rng = std::move(rng);
    impl->crypto = std::make_unique<BlockCrypto>(volumeKey, salt.data(), opt.suite);
    impl->MakeWorkers(opt.suite);
    impl->rootCrypto = std::make_unique<RootCrypto>(volumeKey, salt.data());
    impl->root.poolBlocks = pool;
    impl->root.suite = opt.suite;
    impl->root.label = opt.label;
    impl->root.slotMask = mask;
    impl->root.nextIno = 2;
    impl->root.bitmap.height = BitmapHeight(impl->PageCount());
    if (opt.deniable) {
        impl->root.flags |= kRootDeniable;
        impl->root.chaff = opt.chaffBlocks;
        impl->root.zone = ZoneBlocks(pool);
        impl->root.head = impl->rng->Next32() % pool;
        impl->root.anchorSlot = impl->root.head;
    }
    impl->rootSlot = 1;   // the first commit goes to record A
    const uint64_t words = impl->PageCount() * (kBitsPerPage / 64);
    impl->usedNow.assign(words, 0);
    for (uint64_t a = pool; a < words * 64; ++a) impl->SetBit(impl->usedNow, a, true);
    impl->usedCommitted = impl->usedNow;
    for (uint64_t p = 0; p < impl->PageCount(); ++p) impl->dirtyPages.insert(p);

    auto emptyRoot = [](Volume::Impl& v) {
        CachedInode& r = v.inodes[kRootIno];
        r.node.type = NodeType::Folder;
        r.node.created = r.node.modified = r.node.changed = Now();
        r.node.mode = 0755;
        r.node.parent = kRootIno;
        r.dirty = true;
        v.dirs[kRootIno] = DirState{};
        v.anyChange = true;
    };
    emptyRoot(*impl);
    Report(progress, "Writing the empty volume", 0.99);
    std::unique_ptr<Volume::Impl> h;
    if (!opt.deniable) {
        impl->CommitLocked();
    } else {
        h = std::make_unique<Volume::Impl>(store);
        h->hidden = true;
        h->salt = salt;
        h->volumeKey = hiddenKey;
        h->rng = NewNoiseStream();
        h->crypto = std::make_unique<BlockCrypto>(hiddenKey, salt.data(), opt.suite);
        h->MakeWorkers(opt.suite);
        h->anchorCrypto = std::make_unique<AnchorCrypto>(hiddenKey, salt.data());
        h->root.poolBlocks = pool;
        h->root.suite = opt.suite;
        h->root.label = opt.label;
        h->root.nextIno = 2;
        for (const NewSlot& s : slots)
            if (s.kind == SlotKind::Hidden) h->hiddenSlots.push_back((uint8_t)s.index);
        h->usedNow.assign(words, 0);
        for (uint64_t a = pool; a < words * 64; ++a) h->SetBit(h->usedNow, a, true);
        h->usedCommitted = h->usedNow;
        emptyRoot(*h);
        impl->owner = h.get();
        h->outer = std::move(impl);
        h->RunCycle();
    }
    Volume::Impl& o = h ? *h->outer : *impl;
    // Random over the unused root record, so both records always look alike.
    byte rec[kRootRecordSize];
    o.rng->Generate(rec, sizeof(rec));
    store.Write(kRootOffset[1], rec, sizeof(rec));
    store.Write(BackupHeaderOffset(pool) + kRootOffset[1], rec, sizeof(rec));
    store.Flush();
    o.abandoned = true;
    if (h) h->abandoned = true;
    Report(progress, "Done", 1.0);
    return result;
}

// =============================================================================================
// Open
// =============================================================================================
std::unique_ptr<Volume> Volume::Open(Store& store, const Credentials& cred, bool readOnly, Progress* progress)
{
    Unlocked u = UnlockHeader(store, cred, progress);
    auto impl = std::make_unique<Impl>(store);
    impl->readOnly = readOnly;
    std::memcpy(impl->salt.data(), u.area.data(), kSalt);
    impl->rng = NewNoiseStream();

    // The newest valid root record of either header copy, under any key the credentials open (more
    // than one only after a re-key cut short while its slots were being replaced).
    const uint64_t pool = PoolBlocks(store.Size());
    std::optional<RootState> best;
    int bestSlot = 0;
    std::vector<SecByteBlock> keys{ u.volumeKey };
    keys.insert(keys.end(), u.otherKeys.begin(), u.otherKeys.end());
    for (const SecByteBlock& key : keys) {
        auto rc = std::make_unique<RootCrypto>(key, impl->salt.data());
        bool better = false;
        for (const uint64_t base : { (uint64_t)0, BackupHeaderOffset(pool) }) {
            for (int s = 0; s < 2; ++s) {
                byte rec[kRootRecordSize];
                store.Read(base + kRootOffset[s], rec, sizeof(rec));
                auto st = rc->Open(rec);
                if (st && (!best || st->generation > best->generation)) { best = st; bestSlot = s; better = true; }
            }
        }
        if (better) {
            impl->volumeKey = key;
            impl->rootCrypto = std::move(rc);
        }
    }
    if (!best) throw Error("The volume is damaged: no valid root record.");
    if (best->poolBlocks != pool) throw Error("The volume's size has changed: it was " +
                                              std::to_string(best->poolBlocks) + " blocks, it is now " + std::to_string(pool) + ".");
    impl->root = *best;
    impl->rootSlot = bestSlot;
    impl->crypto = std::make_unique<BlockCrypto>(impl->volumeKey, impl->salt.data(), impl->root.suite);
    impl->MakeWorkers(impl->root.suite);
    impl->LoadRekeyRecord();
    if (impl->root.bitmap.height != BitmapHeight(impl->PageCount())) throw Error("The volume is damaged: wrong free-space map.");
    Report(progress, "Reading the free-space map", 0.9);
    impl->LoadBitmap();
    impl->Load(kRootIno);
    // Opened from the backup header because the main one was overwritten (its salt differs: Windows
    // initialized a whole-disk volume, or something wrote over the volume's start). Copy the salt and
    // the key slots back (not the root records: the main copy may hold the newest one); read-only
    // opens only say so. A difference in one slot alone is left as it is (an interrupted key change).
    std::string headerNotice;
    if (u.fromBackup) {
        std::vector<byte> first(kSalt);
        store.Read(0, first.data(), kSalt);
        if (std::memcmp(first.data(), u.area.data(), kSalt) != 0) {
            if (readOnly) {
                headerNotice = "The volume's main header was overwritten (for a whole disk: Windows initialized it); it "
                               "opened from its backup copy. Open it without read-only once to repair the main header.";
            } else {
                store.Write(0, u.area.data(), kRootOffset[0]);
                store.Flush();
                headerNotice = "The volume's main header was overwritten (for a whole disk: Windows initialized it); it "
                               "opened from its backup copy and the main header was repaired. If Windows offers to "
                               "initialize the disk again, never accept.";
            }
        }
    }
    impl->notice = headerNotice;
    // A re-key cut short after its first commit may leave slots of the previous key that the root record
    // no longer counts: unused slots are random bytes, so all of them are filled again (both copies).
    if ((impl->root.flags & kRootRekeying) && !(impl->root.flags & kRootDeniable) && !readOnly) {
        for (size_t i = 0; i < kSlots; ++i) {
            if ((impl->root.slotMask >> i) & 1) continue;
            byte rnd[kSlotSize];
            do impl->rng->Generate(rnd, sizeof(rnd));
            while (i == 0 && HasBootSignature(rnd));
            store.Write(kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
            store.Write(BackupHeaderOffset(pool) + kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
        }
        store.Flush();
    }
    if (u.hidden) {
        if (!(impl->root.flags & kRootDeniable)) throw Error("The volume is damaged: wrong root record.");
        auto h = std::make_unique<Impl>(store);
        h->hidden = true;
        h->readOnly = readOnly;
        h->salt = impl->salt;
        h->rng = NewNoiseStream();
        impl->owner = h.get();
        h->outer = std::move(impl);
        const Impl& o = *h->outer;
        // The newest hidden state among the hidden keys these credentials open (more than one only after
        // a re-key cut short while its slots were being replaced).
        std::vector<SecByteBlock> hiddenKeys{ u.hiddenKey };
        hiddenKeys.insert(hiddenKeys.end(), u.otherHiddenKeys.begin(), u.otherHiddenKeys.end());
        std::optional<HiddenState> found;
        std::string why;
        for (const SecByteBlock& key : hiddenKeys) {
            auto ac = std::make_unique<AnchorCrypto>(key, h->salt.data());
            std::swap(h->anchorCrypto, ac);
            try {
                const HiddenState st = h->FindAnchor(progress);
                if (!found || st.generation > found->generation) {
                    found = st;
                    h->volumeKey = key;
                    continue;
                }
            } catch (const Error& e) {
                if (why.empty()) why = e.what();
            }
            std::swap(h->anchorCrypto, ac);   // keep the better one
        }
        if (!found) throw Error(why);
        const HiddenState st = *found;
        h->root.poolBlocks = pool;
        h->root.generation = st.generation;
        h->root.suite = st.suite;
        h->root.nextIno = st.nextIno;
        h->root.inodes = st.inodes;
        h->root.label = st.label;
        h->hiddenSlots = st.slots;
        h->root.epoch = st.epoch;
        h->root.flags = st.flags;
        h->crypto = std::make_unique<BlockCrypto>(h->volumeKey, h->salt.data(), st.suite);
        h->MakeWorkers(st.suite);
        h->LoadRekeyRecord();
        h->WalkHidden(progress);
        // An interrupted re-key may leave the previous key's hidden slots: every slot that neither the
        // decoy nor this volume uses is random bytes, so they are all filled again.
        if ((h->root.flags & kRootRekeying) && !readOnly) {
            std::vector<size_t> unused = h->FreeHiddenSlots();
            for (size_t i : unused) {
                byte rnd[kSlotSize];
                do h->rng->Generate(rnd, sizeof(rnd));
                while (i == 0 && HasBootSignature(rnd));
                h->WriteSlotBoth(i, rnd);
            }
            store.Flush();
        }
        h->Load(kRootIno);
        // Decoy-only use since the hidden volume was last open: how far the sweep went.
        const uint64_t genDiff = o.root.generation > st.outerGen ? o.root.generation - st.outerGen : 0;
        const uint64_t advance = (o.root.head + pool - st.head) % pool;
        h->decoyUse = genDiff ? std::max(advance, genDiff * ((uint64_t)ChaffForCycle(o.root.chaff, UINT64_MAX) + 1)) : 0;
        if (h->decoyUse >= o.root.zone) {
            h->notice = "The decoy was used on its own beyond its safe limit since the hidden volume was last open: "
                        "some hidden files may be damaged. Check the volume for damage.";
        } else if (h->decoyUse) {
            const uint64_t pct = std::max<uint64_t>(1, h->decoyUse * 100 / o.root.zone);
            // Cycles for the hidden volume to move that much of its data out of the zone again.
            uint64_t moved = 0, k = 0;
            while (moved < h->decoyUse) moved += ChaffForCycle(o.root.chaff, k++) / 2 + 1;
            const uint64_t minutes = k * 5 / 60 + 1;
            h->notice = "The decoy was used on its own since the hidden volume was last open: " + std::to_string(pct) +
                        "% of its safe limit. Keep the hidden volume open (and unlocked) for about " +
                        std::to_string(minutes) + " minute" + (minutes == 1 ? "" : "s") + " to make all of it safe again.";
        }
        if (!headerNotice.empty()) h->notice = h->notice.empty() ? headerNotice : headerNotice + "\n\n" + h->notice;
        impl = std::move(h);
    }
    auto vol = std::unique_ptr<Volume>(new Volume(std::move(impl)));
    vol->m->StartTicker();
    return vol;
}

void detail::SetCycleMillisecondsForTests(int ms) { g_cycleMs = ms; }
struct VolumeTestAccess {
    static Volume::Impl& Of(Volume& v) { return *v.m; }
};

void detail::RawInodeForTests(Volume& v, Ino ino, const std::function<void(uint8_t*)>& change)
{
    Volume::Impl& m = VolumeTestAccess::Of(v);
    std::lock_guard<std::mutex> lock(m.Primary().mu);
    if (m.anyChange) m.CommitLocked();
    const uint64_t bi = ino / kInodesPerBlock;
    m.forcedInodeBlocks.insert(bi);
    m.rawTableHook = [&](uint64_t b, byte* block) {
        if (b == bi) change(block + (ino % kInodesPerBlock) * kInodeSize);
    };
    m.anyChange = true;
    try {
        m.CommitLocked();
    } catch (...) {
        m.rawTableHook = nullptr;
        throw;
    }
    m.rawTableHook = nullptr;
    m.inodes.clear();
    m.dirs.clear();
    m.cache.clear();
}

void detail::RawFileDataForTests(Volume& v, Ino ino, const std::vector<uint8_t>& bytes, uint64_t size)
{
    Volume::Impl& m = VolumeTestAccess::Of(v);
    std::lock_guard<std::mutex> lock(m.Primary().mu);
    m.dirs.erase(ino);
    CachedInode& c = m.Load(ino);
    m.TruncateData(c, 0);
    for (uint64_t i = 0; i * kBlock < bytes.size(); ++i) {
        Buf b = NewBuf();
        std::memcpy(b->data(), bytes.data() + i * kBlock, std::min<size_t>(kBlock, bytes.size() - (size_t)(i * kBlock)));
        m.SetBlock(c, i, b);
    }
    c.node.size = size;
    c.dirty = true;
    m.anyChange = true;
    m.CommitLocked();
    m.inodes.clear();
    m.dirs.clear();
    m.cache.clear();
}

std::vector<uint8_t> detail::RawFileDataOfForTests(Volume& v, Ino ino)
{
    Volume::Impl& m = VolumeTestAccess::Of(v);
    std::lock_guard<std::mutex> lock(m.Primary().mu);
    CachedInode& c = m.Load(ino);
    std::vector<uint8_t> out((size_t)std::min<uint64_t>(c.node.size, 16u << 20));
    m.ReadData(c, 0, out.data(), out.size());
    return out;
}

void detail::SetCacheLimitsForTests(size_t inodes, size_t dirs)
{
    g_inodeCacheMax = inodes;
    g_dirCacheMax = dirs;
}

Volume::Volume(std::unique_ptr<Impl> impl) : m_owned(std::move(impl)) { m = m_owned.get(); }
Volume::Volume(Impl* view) : m(view), m_view(true) {}

std::unique_ptr<Volume> Volume::DecoyView()
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    if (!m->hidden || !m->outer) throw Error("Only an open hidden volume has a decoy to show.");
    return std::unique_ptr<Volume>(new Volume(m->outer.get()));
}

Volume::~Volume()
{
    if (!m) return;
    if (m_view) {
        // The decoy of an open hidden volume: its last changes go out in a cycle now.
        if (m->abandoned || m->readOnly || m->broken) return;
        try {
            std::lock_guard<std::mutex> lock(m->Primary().mu);
            if (m->anyChange) m->CommitLocked();
        } catch (...) {
        }
        return;
    }
    m->StopTicker();
    if (m->abandoned || m->readOnly || m->broken) return;
    try {
        std::lock_guard<std::mutex> lock(m->Primary().mu);
        m->CommitAllLocked();
    } catch (...) {
        // Nothing to report to from a destructor: the last commit is intact.
    }
}

void Volume::Abandon()
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    m->abandoned = true;
}

// =============================================================================================
// File system operations
// =============================================================================================
VolumeInfo Volume::Info()
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    VolumeInfo i;
    i.totalBytes = m->root.poolBlocks * kBlock;
    const uint64_t used = m->usedNowCount + m->pendingBlocks;
    i.freeBytes = used >= m->root.poolBlocks ? 0 : (m->root.poolBlocks - used) * kBlock;
    i.generation = m->root.generation;
    i.label = m->root.label;
    i.suite = m->root.suite;
    if (m->Deniable()) {
        const Impl& o = m->Decoy();
        i.deniable = true;
        i.chaffBlocks = o.root.chaff;
        i.chaffNow = ChaffForCycle(o.root.chaff, m->Primary().sessionCycles);
        if (m->hidden) {
            i.hidden = true;
            i.totalBytes = m->HiddenLimit() * kBlock;
            const uint64_t free = m->HiddenFree();
            i.freeBytes = (free > m->pendingBlocks ? free - m->pendingBlocks : 0) * kBlock;
            i.safeDecoyBytes = o.root.zone * kBlock;
            i.decoyUsedBytes = m->decoyUse * kBlock;
        }
    }
    i.notice = m->notice;
    i.rekeying = (m->root.flags & kRootRekeying) != 0;
    i.rekeyProgress = m->RekeyProgress();
    return i;
}

Attr Volume::GetAttr(Ino ino)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    return m->ToAttr(ino, m->Load(ino).node);
}

bool Volume::TryLookup(Ino parent, const std::string& name, Attr& out)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    DirState& d = m->Dir(parent);
    auto it = d.entries.find(FoldName(name));
    if (it == d.entries.end()) return false;
    out = m->ToAttr(it->second.ino, m->Load(it->second.ino).node);
    return true;
}

Attr Volume::Lookup(Ino parent, const std::string& name)
{
    Attr a;
    if (!TryLookup(parent, name, a)) throw FsError(FsError::Code::NotFound, "\"" + name + "\" was not found.");
    return a;
}

Attr Volume::Resolve(const std::string& path)
{
    Attr cur = GetAttr(kRootIno);
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && (path[i] == '/' || path[i] == '\\')) ++i;
        size_t j = i;
        while (j < path.size() && path[j] != '/' && path[j] != '\\') ++j;
        if (j > i) {
            if (cur.type != NodeType::Folder) throw FsError(FsError::Code::NotFolder, "Not a folder.");
            cur = Lookup(cur.ino, path.substr(i, j - i));
        }
        i = j;
    }
    return cur;
}

std::vector<DirEntry> Volume::ReadDir(Ino folder)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    DirState& d = m->Dir(folder);
    std::vector<DirEntry> out;
    out.reserve(d.entries.size());
    for (const auto& [k, e] : d.entries) {
        DirEntry de;
        de.name = e.name;
        de.attr = m->ToAttr(e.ino, m->Load(e.ino).node);
        out.push_back(std::move(de));
    }
    return out;
}

Attr Volume::Create(Ino parent, const std::string& name, NodeType type, uint32_t attributes, uint16_t mode)
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) m->WaitForRoom(lock);   // the hidden volume: changes that fit in a cycle
    if (type != NodeType::File && type != NodeType::Folder && type != NodeType::Symlink)
        throw FsError(FsError::Code::Invalid, "Unknown kind of entry.");
    const std::string why = CheckName(name);
    if (!why.empty()) throw FsError(FsError::Code::InvalidName, why);
    DirState& d = m->Dir(parent);
    const std::string key = FoldName(name);
    if (d.entries.count(key)) throw FsError(FsError::Code::Exists, "\"" + name + "\" already exists.");
    m->EnsureSpace(2);
    const Ino ino = m->root.nextIno++;
    CachedInode& c = m->inodes[ino];
    c.node.type = type;
    c.node.attributes = attributes;
    c.node.mode = mode ? mode : (type == NodeType::Folder ? 0755 : 0644);
    c.node.created = c.node.modified = c.node.changed = Now();
    c.node.parent = parent;
    c.dirty = true;
    if (type == NodeType::Folder) m->dirs[ino] = DirState{};
    d.entries[key] = DirEntryRec{ name, ino, type };
    d.dirty = true;
    m->Touch(m->Load(parent), true);
    return m->ToAttr(ino, c.node);
}

Attr Volume::CreateSymlink(Ino parent, const std::string& name, const std::string& target)
{
    if (target.empty() || target.size() > kMaxLinkBytes) throw FsError(FsError::Code::Invalid, "A link target has 1 to 4,095 bytes.");
    const Attr a = Create(parent, name, NodeType::Symlink);
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    CachedInode& c = m->Load(a.ino);
    m->WriteData(c, 0, reinterpret_cast<const byte*>(target.data()), target.size());
    return m->ToAttr(a.ino, c.node);
}

std::string Volume::ReadSymlink(Ino ino)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    CachedInode& c = m->Load(ino);
    if (c.node.type != NodeType::Symlink) throw FsError(FsError::Code::Invalid, "Not a link.");
    if (c.node.size > kMaxLinkBytes) m->Corrupt("a link target is too long");
    std::string s((size_t)c.node.size, '\0');
    m->ReadData(c, 0, reinterpret_cast<byte*>(s.data()), s.size());
    return s;
}

size_t Volume::Read(Ino ino, uint64_t offset, uint8_t* out, size_t len)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    CachedInode& c = m->Load(ino);
    if (c.node.type == NodeType::Folder) throw FsError(FsError::Code::IsFolder, "This is a folder.");
    return m->ReadData(c, offset, out, len);
}

void Volume::Write(Ino ino, uint64_t offset, const uint8_t* data, size_t len)
{
    if (m->hidden) {
        // The hidden volume's changes travel in chaff: a little at a time.
        for (size_t done = 0; done < len || (len == 0 && done == 0);) {
            std::unique_lock<std::mutex> lock(m->Primary().mu);
            m->CheckWritable();
            m->WaitForRoom(lock);
            CachedInode& c = m->Load(ino);
            if (c.node.type != NodeType::File) throw FsError(c.node.type == NodeType::Folder ? FsError::Code::IsFolder : FsError::Code::Invalid, "Not a file.");
            const size_t n = std::min(len - done, (size_t)std::max<uint64_t>(1, m->HiddenPendingLimit() / 2) * kBlock);
            m->WriteData(c, offset + done, data + done, n);
            m->Touch(m->Load(ino), true);
            done += n;
            if (!len) break;
        }
        return;
    }
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    CachedInode& c = m->Load(ino);
    if (c.node.type != NodeType::File) throw FsError(c.node.type == NodeType::Folder ? FsError::Code::IsFolder : FsError::Code::Invalid, "Not a file.");
    m->WriteData(c, offset, data, len);
    m->Touch(m->Load(ino), true);
}

void Volume::Truncate(Ino ino, uint64_t size)
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) m->WaitForRoom(lock);   // the hidden volume: changes that fit in a cycle
    CachedInode& c = m->Load(ino);
    if (c.node.type != NodeType::File) throw FsError(c.node.type == NodeType::Folder ? FsError::Code::IsFolder : FsError::Code::Invalid, "Not a file.");
    if (size == c.node.size) return;
    m->TruncateData(c, size);
    m->Touch(c, true);
}

void Volume::SetAttributes(Ino ino, uint32_t attributes)
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) m->WaitForRoom(lock);   // the hidden volume: changes that fit in a cycle
    CachedInode& c = m->Load(ino);
    c.node.attributes = attributes;
    m->Touch(c, false);
}

void Volume::SetMode(Ino ino, uint16_t mode)
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) m->WaitForRoom(lock);   // the hidden volume: changes that fit in a cycle
    CachedInode& c = m->Load(ino);
    c.node.mode = mode & 07777;
    m->Touch(c, false);
}

void Volume::SetTimes(Ino ino, uint64_t created, uint64_t modified, uint64_t changed)
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) m->WaitForRoom(lock);   // the hidden volume: changes that fit in a cycle
    CachedInode& c = m->Load(ino);
    if (created) c.node.created = created;
    if (modified) c.node.modified = modified;
    c.node.changed = changed ? changed : Now();
    c.dirty = true;
    m->anyChange = true;
}

void Volume::Remove(Ino parent, const std::string& name)
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) m->WaitForRoom(lock);   // the hidden volume: changes that fit in a cycle
    DirState& d = m->Dir(parent);
    auto it = d.entries.find(FoldName(name));
    if (it == d.entries.end()) throw FsError(FsError::Code::NotFound, "\"" + name + "\" was not found.");
    const Ino ino = it->second.ino;
    CachedInode& c = m->Load(ino);
    if (c.node.type == NodeType::Folder) {
        if (!m->Dir(ino).entries.empty()) throw FsError(FsError::Code::NotEmpty, "The folder is not empty.");
        m->dirs.erase(ino);
    }
    m->pendingBlocks -= std::min<uint64_t>(m->pendingBlocks, c.pending.leaves.size());
    c.pending = Pending{};
    c.deleted = true;
    m->anyChange = true;
    d.entries.erase(it);
    d.dirty = true;
    m->Touch(m->Load(parent), true);
}

void Volume::Rename(Ino fromParent, const std::string& fromName, Ino toParent, const std::string& toName, bool replace)
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) m->WaitForRoom(lock);   // the hidden volume: changes that fit in a cycle
    const std::string why = CheckName(toName);
    if (!why.empty()) throw FsError(FsError::Code::InvalidName, why);
    DirState& from = m->Dir(fromParent);
    const std::string fromKey = FoldName(fromName);
    auto fit = from.entries.find(fromKey);
    if (fit == from.entries.end()) throw FsError(FsError::Code::NotFound, "\"" + fromName + "\" was not found.");
    const DirEntryRec moving = fit->second;
    const std::string toKey = FoldName(toName);

    if (fromParent == toParent && fromKey == toKey) {   // only the case changes
        fit->second.name = toName;
        from.dirty = true;
        m->Touch(m->Load(fromParent), true);
        return;
    }
    // A folder cannot move into itself or below itself.
    if (moving.type == NodeType::Folder) {
        Ino p = toParent;
        for (int depth = 0;; ++depth) {
            if (p == moving.ino) throw FsError(FsError::Code::Invalid, "A folder cannot be moved into itself.");
            if (p == kRootIno) break;
            if (depth > 100000) m->Corrupt("a folder is its own ancestor");
            p = m->Load(p).node.parent;
        }
    }
    DirState& to = m->Dir(toParent);
    auto tit = to.entries.find(toKey);
    if (tit != to.entries.end()) {
        if (!replace) throw FsError(FsError::Code::Exists, "\"" + toName + "\" already exists.");
        const Ino victim = tit->second.ino;
        CachedInode& v = m->Load(victim);
        if (v.node.type == NodeType::Folder) {
            if (moving.type != NodeType::Folder) throw FsError(FsError::Code::IsFolder, "A folder cannot be replaced by a file.");
            if (!m->Dir(victim).entries.empty()) throw FsError(FsError::Code::NotEmpty, "The folder to replace is not empty.");
            m->dirs.erase(victim);
        } else if (moving.type == NodeType::Folder) {
            throw FsError(FsError::Code::NotFolder, "A file cannot be replaced by a folder.");
        }
        m->pendingBlocks -= std::min<uint64_t>(m->pendingBlocks, v.pending.leaves.size());
        v.pending = Pending{};
        v.deleted = true;
        to.entries.erase(tit);
    }
    DirState& from2 = m->Dir(fromParent);   // references stay valid (unordered_map), refetched for clarity
    from2.entries.erase(fromKey);
    from2.dirty = true;
    DirEntryRec moved = moving;
    moved.name = toName;
    m->Dir(toParent).entries[toKey] = moved;
    m->Dir(toParent).dirty = true;
    CachedInode& c = m->Load(moving.ino);
    c.node.parent = toParent;
    m->Touch(c, false);
    m->Touch(m->Load(fromParent), true);
    if (toParent != fromParent) m->Touch(m->Load(toParent), true);
}

void Volume::Commit()
{
    std::unique_lock<std::mutex> lock(m->Primary().mu);
    if (m->readOnly) return;
    if (m->Deniable()) {
        // Cycles keep their own time: the decoy may start one for its changes (it does the same when
        // opened on its own), the hidden volume waits for the next one.
        if (!m->anyChange) return;
        if (m->hidden && m->ticker.joinable()) {
            for (int i = 0; i < 16 && m->anyChange; ++i) m->WaitCycle(lock);
            m->TrimCaches();
            return;
        }
    }
    m->CommitAllLocked();
    m->TrimCaches();
}

uint64_t Volume::PendingBytes()
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    return m->pendingBlocks * kBlock;
}

// =============================================================================================
// Check
// =============================================================================================
std::vector<std::string> Volume::Check(Progress* progress)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    if (!m->readOnly && m->anyChange) m->CommitLocked();
    std::vector<std::string> problems;
    std::vector<uint64_t> seen(m->usedNow.size(), 0);
    m->cache.clear();   // check what is on the disk, not what is remembered
    auto mark = [&](const Ptr& p, const char* what) {
        if (p.addr >= m->root.poolBlocks) { problems.push_back(std::string(what) + ": pointer out of range"); return false; }
        if (m->Bit(seen, p.addr)) { problems.push_back(std::string(what) + ": block " + std::to_string(p.addr) + " is used twice"); return false; }
        m->SetBit(seen, p.addr, true);
        if (!m->Bit(m->usedCommitted, p.addr)) problems.push_back(std::string(what) + ": block " + std::to_string(p.addr) + " is in use but marked free");
        return true;
    };
    using LeafFn = std::function<void(uint64_t, const Buf&)>;
    std::function<void(const Ptr&, int, uint64_t, BlockType, const char*, const LeafFn&)> walkAt =
        [&](const Ptr& p, int level, uint64_t base, BlockType leaf, const char* what, const LeafFn& onLeaf) {
        if (!p.present || !mark(p, what)) return;
        try {
            Buf b = m->ReadBlock(p, level ? Impl::NodeTypeOf(leaf) : leaf);
            const Buf keep = b;
            if (level) {
                for (size_t i = 0; i < kFanout; ++i)
                    walkAt(GetPtr(keep->data() + i * kPtrSize), level - 1, base + i * Span(level - 1), leaf, what, onLeaf);
            } else if (onLeaf) {
                onLeaf(base, keep);
            }
        } catch (const Error& e) {
            problems.push_back(std::string(what) + ": " + e.what());
        }
    };
    auto walk = [&](const Ptr& p, int level, BlockType leaf, const char* what, const LeafFn& onLeaf) {
        walkAt(p, level, 0, leaf, what, onLeaf);
    };
    if (!m->hidden) walk(m->root.bitmap.root, m->root.bitmap.height, BlockType::BitmapPage, "free-space map", nullptr);
    // The inode table, and through each inode its contents.
    uint64_t done = 0;
    walk(m->root.inodes.root, m->root.inodes.height, BlockType::InodeBlock, "inode table", [&](uint64_t bi, const Buf& b) {
        CheckCancel(progress);
        Report(progress, "Checking files", std::min(0.99, (double)(++done * kInodesPerBlock) / (double)m->root.nextIno));
        for (uint64_t k = 0; k < kInodesPerBlock; ++k) {
            const Ino ino = bi * kInodesPerBlock + k;
            try {
                if (ino == 0) continue;   // never a file: the re-key record, or zeros
                const Inode n = GetInode(b->data() + k * kInodeSize);
                if (n.type == NodeType::None) continue;
                if (ino >= m->root.nextIno) problems.push_back("inode " + std::to_string(ino) + " is beyond the last one");
                walk(n.data.root, n.data.height, BlockType::FileData, "file contents", nullptr);
                if (n.type == NodeType::Folder) m->Dir(ino);
            } catch (const Error& e) {
                problems.push_back("inode " + std::to_string(ino) + ": " + e.what());
            }
        }
    });
    uint64_t leaked = 0;
    for (uint64_t a = 0; a < m->root.poolBlocks; ++a)
        if (m->Bit(m->usedCommitted, a) && !m->Bit(seen, a)) ++leaked;
    if (leaked) problems.push_back(std::to_string(leaked) + " blocks are marked in use but belong to nothing");
    m->TrimCaches();
    return problems;
}

// =============================================================================================
// Key slots
// =============================================================================================
namespace {
}

int Volume::SlotCount()
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    if (m->hidden) return m->HiddenWays();
    return std::popcount(m->root.slotMask);
}

// The key derivation (Argon2id, seconds) runs without the lock, so a mounted volume keeps working
// meanwhile; the lock is taken only to write the slot and commit. The salt never changes once open.
std::string Volume::AddCredentials(const Credentials& added, Kdf kdf, bool newRecoveryKey)
{
    Credentials c = added;
    {
        std::lock_guard<std::mutex> lock(m->Primary().mu);
        m->CheckWritable();
        if (std::popcount(m->root.slotMask) >= (int)kSlots) throw Error("Every key slot is in use.");
        if (newRecoveryKey) { c = Credentials{}; c.recoveryKey = NewRecoveryKey(*m->rng); }
    }
    if (!newRecoveryKey && c.recoveryKey.empty()) {
        const CheckResult check = CheckMainPasswords(c.main);
        if (!check.ok) throw Error(check.message);
    }
    // With a backup security key: a second slot, the same passwords with the other key.
    std::vector<SecByteBlock> masters;
    masters.push_back(CredentialMaster(c, m->salt.data(), kdf));
    if (c.recoveryKey.empty() && !c.main.backupHardwareKey.empty())
        masters.push_back(CredentialMaster(BackupKeyCredentials(c), m->salt.data(), kdf));

    std::lock_guard<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) {
        m->AddHiddenSlots(masters);
        m->anyChange = true;
        m->CommitLocked();
        return newRecoveryKey ? c.recoveryKey : std::string();
    }
    std::vector<size_t> freeSlots;
    for (size_t i = 0; i < kSlots; ++i)
        if (!((m->root.slotMask >> i) & 1)) freeSlots.push_back(i);
    if (freeSlots.size() < masters.size()) throw Error("Every key slot is in use.");
    for (const SecByteBlock& master : masters) {
        const size_t pick = m->rng->Next32() % freeSlots.size();
        const size_t slot = freeSlots[pick];
        freeSlots.erase(freeSlots.begin() + (long)pick);
        byte rec[kSlotSize];
        do {
            SealSlot(master, m->salt.data(), c.recoveryKey.empty() ? SlotKind::Passphrase : SlotKind::Recovery, m->volumeKey, rec, *m->rng);
        } while (slot == 0 && HasBootSignature(rec));
        // The slot first (both copies), then the root record that counts it.
        m->store.Write(kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
        m->store.Flush();
        m->store.Write(BackupHeaderOffset(m->root.poolBlocks) + kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
        m->root.slotMask |= 1ull << slot;
    }
    m->anyChange = true;
    m->CommitLocked();
    return newRecoveryKey ? c.recoveryKey : std::string();
}

namespace {
// Overwrites key slot `i` with random bytes in both header copies, then commits without it.
void EraseSlotLocked(Volume::Impl& v, size_t i)
{
    if (std::popcount(v.root.slotMask) <= 1) throw Error("This is the only way to open the volume: add another first.");
    byte rnd[kSlotSize];
    do v.rng->Generate(rnd, sizeof(rnd));
    while (i == 0 && HasBootSignature(rnd));
    v.store.Write(kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
    v.store.Write(BackupHeaderOffset(v.root.poolBlocks) + kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
    v.store.Flush();
    v.root.slotMask &= ~(1ull << i);
    v.anyChange = true;
    v.CommitLocked();
}

// The hidden volume: removes the public key `id32` (its public-key slots and hidden slots).
void RemoveHiddenKeyLocked(Volume::Impl& v, const std::string& id32)
{
    const std::vector<uint8_t> entries = v.HiddenKeyEntries(id32);
    if (entries.empty()) throw Error("This public key does not open the volume.");
    if (v.HiddenWays() <= 1) throw Error("This is the only way to open the volume: add another first.");
    v.EraseHiddenEntries(entries);
    v.anyChange = true;
    v.CommitLocked();
}

std::vector<byte> PrimaryArea(Volume::Impl& v)
{
    std::vector<byte> area(kHeaderArea);
    v.store.Read(0, area.data(), kHeaderArea);
    return area;
}
} // namespace

void Volume::AddPublicKey(const PublicKey& pk)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) {
        // Two public-key slots wrap a new secret; the master derived from it opens two hidden slots.
        if (!m->HiddenKeyEntries(PublicKeyOwnerId(pk)).empty()) throw Error("This public key already opens the volume.");
        std::vector<size_t> freeSlots = m->FreeHiddenSlots();
        if (freeSlots.size() < 4) throw Error("Every key slot is in use.");
        SecByteBlock secret(64);
        m->rng->Generate(secret.data(), secret.size());
        for (int copy = 0; copy < 2; ++copy) {
            const size_t slot = m->TakeFreeSlot(freeSlots);
            byte rec[kSlotSize];
            do SealPublicKeySlot(pk, m->volumeKey, m->salt.data(), slot, rec, *m->rng, &secret);
            while (slot == 0 && HasBootSignature(rec));
            m->WriteSlotBoth(slot, rec);
            m->hiddenSlots.push_back((uint8_t)(slot | kHiddenSlotRecipient));
        }
        m->AddHiddenSlots({ PublicKeyHiddenMaster(secret, m->salt.data()) }, kHiddenSlotOfKey);
        m->anyChange = true;
        m->CommitLocked();
        return;
    }
    const std::vector<byte> area = PrimaryArea(*m);
    const std::string id = PublicKeyOwnerId(pk);
    std::vector<size_t> freeSlots;
    for (size_t i = 0; i < kSlots; ++i) {
        if (!((m->root.slotMask >> i) & 1)) {
            freeSlots.push_back(i);
            continue;
        }
        std::string owner;
        if (PublicKeySlotOwner(m->volumeKey, m->salt.data(), i, area.data() + kSlotsOffset + i * kSlotSize, owner) && owner == id)
            throw Error("This public key already opens the volume.");
    }
    if (freeSlots.empty()) throw Error("Every key slot is in use.");
    const size_t slot = freeSlots[m->rng->Next32() % freeSlots.size()];
    byte rec[kSlotSize];
    do SealPublicKeySlot(pk, m->volumeKey, m->salt.data(), slot, rec, *m->rng);
    while (slot == 0 && HasBootSignature(rec));
    m->store.Write(kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
    m->store.Flush();
    m->store.Write(BackupHeaderOffset(m->root.poolBlocks) + kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
    m->root.slotMask |= 1ull << slot;
    m->anyChange = true;
    m->CommitLocked();
}

std::vector<std::vector<uint8_t>> Volume::AddShares(int needed, int count)
{
    if (needed < 2 || count < needed || count > chaff::kMaxShares)
        throw Error("Shares: 2 to " + std::to_string(chaff::kMaxShares) + " of them, and at least as many as are needed.");
    std::vector<uint8_t> secret(64);
    {
        std::lock_guard<std::mutex> lock(m->Primary().mu);
        m->CheckWritable();
        if (!m->hidden && std::popcount(m->root.slotMask) >= (int)kSlots) throw Error("Every key slot is in use.");
        if (m->hidden && m->FreeHiddenSlots().size() < 2) throw Error("Every key slot is in use.");
        m->rng->Generate(secret.data(), secret.size());
    }
    std::vector<chaff::VectorSink> sinks((size_t)count);
    std::vector<chaff::ByteSink*> outs;
    for (auto& s : sinks) outs.push_back(&s);
    {
        chaff::VectorSource src(secret);
        chaff::SplitShares(src, needed, outs);
    }
    CryptoPP::SecureWipeBuffer(secret.data(), secret.size());
    Credentials c;
    for (auto& s : sinks) c.shares.push_back(std::move(s.bytes));
    const SecByteBlock master = CredentialMaster(c, m->salt.data(), Kdf::Argon2id);

    std::lock_guard<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) {
        m->AddHiddenSlots({ master });
        m->anyChange = true;
        m->CommitLocked();
        return c.shares;
    }
    std::vector<size_t> freeSlots;
    for (size_t i = 0; i < kSlots; ++i)
        if (!((m->root.slotMask >> i) & 1)) freeSlots.push_back(i);
    if (freeSlots.empty()) throw Error("Every key slot is in use.");
    const size_t slot = freeSlots[m->rng->Next32() % freeSlots.size()];
    byte rec[kSlotSize];
    do SealSlot(master, m->salt.data(), SlotKind::Shares, m->volumeKey, rec, *m->rng);
    while (slot == 0 && HasBootSignature(rec));
    m->store.Write(kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
    m->store.Flush();
    m->store.Write(BackupHeaderOffset(m->root.poolBlocks) + kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
    m->root.slotMask |= 1ull << slot;
    m->anyChange = true;
    m->CommitLocked();
    return c.shares;
}

void Volume::RemovePublicKey(const PublicKey& pk)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    m->CheckWritable();
    if (m->hidden) {
        RemoveHiddenKeyLocked(*m, PublicKeyOwnerId(pk));
        return;
    }
    const std::vector<byte> area = PrimaryArea(*m);
    const std::string id = PublicKeyOwnerId(pk);
    for (size_t i = 0; i < kSlots; ++i) {
        if (!((m->root.slotMask >> i) & 1)) continue;
        std::string owner;
        if (PublicKeySlotOwner(m->volumeKey, m->salt.data(), i, area.data() + kSlotsOffset + i * kSlotSize, owner) && owner == id) {
            EraseSlotLocked(*m, i);
            return;
        }
    }
    throw Error("This public key does not open the volume.");
}

int Volume::PublicKeyCount()
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    if (m->hidden) {
        int keys = 0;
        for (uint8_t e : m->hiddenSlots) keys += (e & kHiddenSlotRecipient) != 0;
        return keys / 2;
    }
    const std::vector<byte> area = PrimaryArea(*m);
    int n = 0;
    for (size_t i = 0; i < kSlots; ++i) {
        std::string owner;
        if (((m->root.slotMask >> i) & 1) &&
            PublicKeySlotOwner(m->volumeKey, m->salt.data(), i, area.data() + kSlotsOffset + i * kSlotSize, owner))
            ++n;
    }
    return n;
}

void Volume::RemoveCredentials(const Credentials& removed)
{
    {
        std::lock_guard<std::mutex> lock(m->Primary().mu);
        m->CheckWritable();
        if (removed.privateKey && m->hidden) {
            const std::vector<byte> area = PrimaryArea(*m);
            for (uint8_t e : m->hiddenSlots) {
                if (!(e & kHiddenSlotRecipient)) continue;
                const size_t i = e & kHiddenSlotIndex;
                SecByteBlock secret;
                std::string id;
                if (OpenPublicKeySlot(*removed.privateKey, area.data() + kSlotsOffset + i * kSlotSize, secret) &&
                    PublicKeySlotOwner(m->volumeKey, m->salt.data(), i, area.data() + kSlotsOffset + i * kSlotSize, id)) {
                    RemoveHiddenKeyLocked(*m, id);
                    return;
                }
            }
            throw Error("This private key does not open the volume.");
        }
        if (removed.privateKey) {
            const std::vector<byte> area = PrimaryArea(*m);
            for (size_t i = 0; i < kSlots; ++i) {
                SecByteBlock key;
                if (((m->root.slotMask >> i) & 1) &&
                    OpenPublicKeySlot(*removed.privateKey, area.data() + kSlotsOffset + i * kSlotSize, key)) {
                    EraseSlotLocked(*m, i);
                    return;
                }
            }
            throw Error("This private key does not open the volume.");
        }
    }
    const std::vector<Kdf> kdfs = removed.recoveryKey.empty() && removed.shares.empty()
                                      ? std::vector<Kdf>{ Kdf::Argon2id, Kdf::Argon2idStrong }
                                      : std::vector<Kdf>{ Kdf::Argon2id };
    for (Kdf kdf : kdfs) {
        const SecByteBlock master = CredentialMaster(removed, m->salt.data(), kdf);
        std::lock_guard<std::mutex> lock(m->Primary().mu);
        m->CheckWritable();
        std::vector<byte> area(kHeaderArea);
        m->store.Read(0, area.data(), kHeaderArea);
        if (m->hidden) {
            // Every copy of the set's hidden slot.
            std::vector<uint8_t> opens;
            for (uint8_t e : m->hiddenSlots) {
                if (e & (kHiddenSlotRecipient | kHiddenSlotOfKey)) continue;   // a public key's: removed by its key
                const size_t i = e & kHiddenSlotIndex;
                SecByteBlock ok, hk;
                if (OpenHiddenSlot(master, m->salt.data(), area.data() + kSlotsOffset + i * kSlotSize, ok, hk)) opens.push_back(e);
            }
            if (opens.empty()) continue;
            if (m->HiddenWays() <= 1) throw Error("This is the only way to open the volume: add another first.");
            m->EraseHiddenEntries(opens);
            m->anyChange = true;
            m->CommitLocked();
            return;
        }
        for (size_t i = 0; i < kSlots; ++i) {
            if (!((m->root.slotMask >> i) & 1)) continue;
            SecByteBlock key;
            if (!OpenSlot(master, m->salt.data(), area.data() + kSlotsOffset + i * kSlotSize, key)) continue;
            if (std::popcount(m->root.slotMask) <= 1) throw Error("This is the only way to open the volume: add another first.");
            // Erase the slot (both copies) before the root record stops counting it.
            byte rnd[kSlotSize];
            do m->rng->Generate(rnd, sizeof(rnd));
            while (i == 0 && HasBootSignature(rnd));
            m->store.Write(kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
            m->store.Write(BackupHeaderOffset(m->root.poolBlocks) + kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
            m->store.Flush();
            m->root.slotMask &= ~(1ull << i);
            m->anyChange = true;
            m->CommitLocked();
            return;
        }
    }
    throw Error("These credentials do not open any key slot of this volume.");
}

// =============================================================================================
// Re-keying
// =============================================================================================
// The order keeps the volume openable at every moment: the new slots are written into free slot
// places (the old ones still open the old root records), then the first commit under the new key
// (with the re-key record holding the old key, and a root record counting only the new slots), then
// the old slots are erased, then a second commit so no root record under the old key is left.
std::string Volume::StartRekey(const Credentials& keep, Kdf kdf, bool newRecoveryKey, const CipherSuite* suite)
{
    std::string words;
    {
        std::lock_guard<std::mutex> lock(m->Primary().mu);
        m->CheckWritable();
        if (m->Deniable() && !m->hidden)
            throw Error("A deniable volume's key is changed from its hidden volume: open it with the hidden volume's "
                        "passphrase (the decoy's own key does not change).");
        if (m->root.flags & kRootRekeying) throw Error("The volume key is already being changed: let it finish first.");
        if (suite && !IsValidSuite(*suite)) throw Error("The cipher selection is not valid.");
        if (newRecoveryKey) words = NewRecoveryKey(*m->rng);
    }
    if (!keep.recoveryKey.empty() || !keep.shares.empty() || keep.privateKey)
        throw Error("Keep a passphrase (with its keyfile or security key): a new recovery key can be made at the same time.");
    const CheckResult check = CheckMainPasswords(keep.main);
    if (!check.ok) throw Error(check.message);
    // Argon2id without the lock: the drive keeps working meanwhile.
    std::vector<std::pair<SlotKind, SecByteBlock>> masters;
    masters.push_back({ SlotKind::Passphrase, CredentialMaster(keep, m->salt.data(), kdf) });
    if (!keep.main.backupHardwareKey.empty())
        masters.push_back({ SlotKind::Passphrase, CredentialMaster(BackupKeyCredentials(keep), m->salt.data(), kdf) });
    if (!words.empty()) {
        Credentials r;
        r.recoveryKey = words;
        masters.push_back({ SlotKind::Recovery, CredentialMaster(r, m->salt.data(), Kdf::Argon2id) });
    }

    std::lock_guard<std::mutex> lock(m->Primary().mu);
    Impl& v = *m;
    v.CheckWritable();
    if (v.root.flags & kRootRekeying) throw Error("The volume key is already being changed: let it finish first.");
    if (v.anyChange) v.CommitLocked();
    if (v.hidden) {
        // A hidden volume: only its own key changes (the decoy's does not, so the decoy shows no trace).
        // New hidden slots (decoy key, new hidden key) first; the cycle that writes the anchor under the
        // new key switches; then the old slots are erased and a second cycle follows.
        std::vector<size_t> freeSlots = v.FreeHiddenSlots();
        if (freeSlots.size() < 2 * masters.size())
            throw Error("Too many key slots are in use to change the volume key: remove some first.");
        if (v.HiddenFree() < 512) throw Error("Changing the volume key needs a little free space (about 2 MB).");
        SecByteBlock newKey(kVolumeKey);
        v.rng->Generate(newKey.data(), newKey.size());
        std::vector<uint8_t> newEntries;
        for (const auto& [kind, master] : masters)
            for (int copy = 0; copy < 2; ++copy) {
                const size_t slot = v.TakeFreeSlot(freeSlots);
                byte rec[kSlotSize];
                do SealHiddenSlot(master, v.salt.data(), v.outer->volumeKey, newKey, rec, *v.rng);
                while (slot == 0 && HasBootSignature(rec));
                v.WriteSlotBoth(slot, rec);
                newEntries.push_back((uint8_t)slot);
            }
        v.store.Flush();
        const std::vector<uint8_t> oldEntries = v.hiddenSlots;
        const CipherSuite newSuite = suite ? *suite : v.root.suite;
        v.SetRekeyRecord(v.volumeKey, v.root.suite, v.root.epoch);
        v.oldCrypto = std::move(v.crypto);
        v.oldEpoch = v.root.epoch;
        v.root.epoch = (uint8_t)(v.root.epoch + 1);
        v.volumeKey = newKey;
        v.root.suite = newSuite;
        v.crypto = std::make_unique<BlockCrypto>(newKey, v.salt.data(), newSuite);
        v.MakeWorkers(newSuite);
        v.anchorCrypto = std::make_unique<AnchorCrypto>(newKey, v.salt.data());
        v.hiddenSlots = newEntries;
        v.root.flags |= kRootRekeying;
        v.rekeyPhase = 0;
        v.rekeyIno = 1;
        v.rekeyFound = false;
        v.rekeyDone = 0;
        v.anyChange = true;
        v.CommitLocked();
        v.EraseHiddenEntries(oldEntries);
        v.anyChange = true;
        v.CommitLocked();
        return words;
    }
    std::vector<size_t> freeSlots;
    for (size_t i = 0; i < kSlots; ++i)
        if (!((v.root.slotMask >> i) & 1)) freeSlots.push_back(i);
    if (freeSlots.size() < masters.size())
        throw Error("Too many key slots are in use to change the volume key: remove " +
                    std::to_string(masters.size() - freeSlots.size()) + " first.");
    if (v.FreeForTransaction() < kReserveBlocks + 512)
        throw Error("Changing the volume key needs a little free space (about 4 MB).");

    // 1. The new key, sealed into free slot places (both header copies).
    SecByteBlock newKey(kVolumeKey);
    v.rng->Generate(newKey.data(), newKey.size());
    uint64_t newMask = 0;
    for (const auto& [kind, master] : masters) {
        const size_t pick = v.rng->Next32() % freeSlots.size();
        const size_t slot = freeSlots[pick];
        freeSlots.erase(freeSlots.begin() + (long)pick);
        byte rec[kSlotSize];
        do SealSlot(master, v.salt.data(), kind, newKey, rec, *v.rng);
        while (slot == 0 && HasBootSignature(rec));
        v.store.Write(kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
        v.store.Write(BackupHeaderOffset(v.root.poolBlocks) + kSlotsOffset + slot * kSlotSize, rec, kSlotSize);
        newMask |= 1ull << slot;
    }
    v.store.Flush();

    // 2. Switch to the new key; the first commit writes the re-key record and the root record.
    const uint64_t oldMask = v.root.slotMask;
    const CipherSuite newSuite = suite ? *suite : v.root.suite;
    v.SetRekeyRecord(v.volumeKey, v.root.suite, v.root.epoch);
    v.oldCrypto = std::move(v.crypto);
    v.oldEpoch = v.root.epoch;
    v.root.epoch = (uint8_t)(v.root.epoch + 1);
    v.volumeKey = newKey;
    v.root.suite = newSuite;
    v.crypto = std::make_unique<BlockCrypto>(newKey, v.salt.data(), newSuite);
    v.MakeWorkers(newSuite);
    v.rootCrypto = std::make_unique<RootCrypto>(newKey, v.salt.data());
    v.root.slotMask = newMask;
    v.root.flags |= kRootRekeying;
    v.rekeyPhase = 0;
    v.rekeyIno = 1;
    v.rekeyFound = false;
    v.rekeyDone = 0;
    v.anyChange = true;
    v.CommitLocked();

    // 3. The old slots, erased; 4. a second commit replaces the last root record under the old key.
    for (size_t i = 0; i < kSlots; ++i) {
        if (!((oldMask >> i) & 1) || ((newMask >> i) & 1)) continue;
        byte rnd[kSlotSize];
        do v.rng->Generate(rnd, sizeof(rnd));
        while (i == 0 && HasBootSignature(rnd));
        v.store.Write(kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
        v.store.Write(BackupHeaderOffset(v.root.poolBlocks) + kSlotsOffset + i * kSlotSize, rnd, kSlotSize);
    }
    v.store.Flush();
    v.anyChange = true;
    v.CommitLocked();
    return words;
}

bool Volume::RekeyStep(uint64_t blocks)
{
    std::lock_guard<std::mutex> lock(m->Primary().mu);
    if (m->readOnly) return false;
    const bool more = m->RekeyStepLocked(blocks);
    m->TrimCaches();
    return more;
}

} // namespace chaff::volume
