// ChaffVault volumes (experimental): tests of the format, the key slots, the file system, and of
// crash safety (every prefix of a commit's writes, with unflushed writes lost in any order).
//
//   VolumeTests [--quick] [--seed N]
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#endif

#include "Drives.h"
#include "Import.h"
#include "Mount.h"
#include "Volume.h"
#include "VolumeInternal.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace chaff;
using namespace chaff::volume;

static int g_failures = 0;
static int g_checks = 0;
static bool g_quick = false;
static uint32_t g_seed = 12345;

#define CHECK(cond) do { ++g_checks; if (!(cond)) { ++g_failures; std::printf("  FAILED: %s (line %d)\n", #cond, __LINE__); } } while (0)

template <class F>
static bool Throws(F f, FsError::Code* code = nullptr)
{
    try { f(); } catch (const FsError& e) { if (code) *code = e.code; return true; } catch (const Error&) { return true; }
    return false;
}

static Credentials Pass(const std::string& p)
{
    Credentials c;
    c.main.a = p;
    return c;
}

static const char* kPass = "orbit velvet candle harbor mosaic tundra quill";

static std::vector<uint8_t> Bytes(size_t n, std::mt19937& rng)
{
    std::vector<uint8_t> v(n);
    for (auto& b : v) b = (uint8_t)rng();
    return v;
}

// =============================================================================================
// A store that loses unflushed writes: reads see every write; a "crash" keeps the flushed bytes
// and any subset of the writes made since the last flush (disks reorder writes between flushes).
// =============================================================================================
class FaultStore : public Store {
public:
    explicit FaultStore(std::vector<uint8_t> image) : m_durable(std::move(image)), m_view(m_durable) {}
    uint64_t Size() const override { return m_view.size(); }
    void Read(uint64_t pos, uint8_t* out, size_t len) override { std::memcpy(out, m_view.data() + pos, len); }
    void Write(uint64_t pos, const uint8_t* data, size_t len) override
    {
        if (m_failAfter >= 0 && m_writes >= m_failAfter) throw Error("Simulated power cut.");
        ++m_writes;
        std::memcpy(m_view.data() + pos, data, len);
        m_pending.push_back({ pos, std::vector<uint8_t>(data, data + len) });
    }
    void Flush() override
    {
        if (m_failAfter >= 0 && m_writes >= m_failAfter) throw Error("Simulated power cut.");
        for (const auto& w : m_pending) std::memcpy(m_durable.data() + w.pos, w.data.data(), w.data.size());
        m_pending.clear();
    }
    // The image after a crash now: flushed bytes plus a random subset of the unflushed writes.
    std::vector<uint8_t> CrashImage(std::mt19937& rng) const
    {
        std::vector<uint8_t> img = m_durable;
        std::vector<size_t> order(m_pending.size());
        for (size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::shuffle(order.begin(), order.end(), rng);
        for (size_t i : order)
            if (rng() & 1) std::memcpy(img.data() + m_pending[i].pos, m_pending[i].data.data(), m_pending[i].data.size());
        return img;
    }
    void FailAfter(int64_t writes) { m_failAfter = writes; m_writes = 0; }
    int64_t Writes() const { return m_writes; }
    const std::vector<uint8_t>& View() const { return m_view; }
private:
    struct W { uint64_t pos; std::vector<uint8_t> data; };
    std::vector<uint8_t> m_durable, m_view;
    std::vector<W> m_pending;
    int64_t m_failAfter = -1, m_writes = 0;
};

// =============================================================================================
// Reference model: what the volume should contain.
// =============================================================================================
struct ModelEntry {
    std::string name;                 // as created
    NodeType type = NodeType::File;
    std::string data;                 // files and links
    std::map<std::string, ModelEntry> kids;   // folded name -> entry
};

using Model = ModelEntry;

static ModelEntry* Find(Model& root, const std::vector<std::string>& path)
{
    ModelEntry* cur = &root;
    for (const std::string& p : path) {
        auto it = cur->kids.find(FoldName(p));
        if (it == cur->kids.end()) return nullptr;
        cur = &it->second;
    }
    return cur;
}

static std::string Describe(Volume& v, Ino ino, const std::string& indent)
{
    std::string s;
    for (const DirEntry& e : v.ReadDir(ino)) {
        s += indent + e.name + (e.attr.type == NodeType::Folder ? "/" : "") + " " + std::to_string(e.attr.size) + "\n";
        if (e.attr.type == NodeType::Folder) s += Describe(v, e.attr.ino, indent + "  ");
    }
    return s;
}

// True if the volume holds exactly the model.
static bool Same(Volume& v, Ino ino, const ModelEntry& m, std::string& why)
{
    const std::vector<DirEntry> list = v.ReadDir(ino);
    if (list.size() != m.kids.size()) { why = "entry count differs"; return false; }
    for (const DirEntry& e : list) {
        auto it = m.kids.find(FoldName(e.name));
        if (it == m.kids.end()) { why = "unexpected " + e.name; return false; }
        const ModelEntry& me = it->second;
        if (me.name != e.name) { why = "name case " + e.name + " vs " + me.name; return false; }
        if (me.type != e.attr.type) { why = "type of " + e.name; return false; }
        if (me.type == NodeType::Folder) {
            if (!Same(v, e.attr.ino, me, why)) return false;
        } else if (me.type == NodeType::Symlink) {
            if (v.ReadSymlink(e.attr.ino) != me.data) { why = "link " + e.name; return false; }
        } else {
            if (e.attr.size != me.data.size()) { why = "size of " + e.name; return false; }
            std::string got(me.data.size(), '\0');
            const size_t n = v.Read(e.attr.ino, 0, reinterpret_cast<uint8_t*>(got.data()), got.size());
            if (n != got.size() || got != me.data) { why = "contents of " + e.name; return false; }
        }
    }
    return true;
}

// =============================================================================================
// Random operations, applied to the volume and the model together.
// =============================================================================================
static const char* const kNames[] = { "a", "A", "b.txt", "B.TXT", "notes", "Déjà vu", "ÉTÉ", "x", "data.bin", "Ω" };

struct Walker {
    std::mt19937 rng;
    explicit Walker(uint32_t seed) : rng(seed) {}

    std::vector<std::string> RandomFolder(Model& m)
    {
        std::vector<std::string> path;
        ModelEntry* cur = &m;
        while (rng() % 3 == 0) {
            std::vector<const ModelEntry*> folders;
            for (const auto& [k, e] : cur->kids) if (e.type == NodeType::Folder) folders.push_back(&e);
            if (folders.empty()) break;
            const ModelEntry* f = folders[rng() % folders.size()];
            path.push_back(f->name);
            cur = Find(m, path);
        }
        return path;
    }

    // One random operation. Errors the volume reports must be the ones the model predicts.
    void Step(Volume& v, Model& m)
    {
        const std::vector<std::string> dirPath = RandomFolder(m);
        ModelEntry* dir = Find(m, dirPath);
        std::string path;
        for (const auto& p : dirPath) path += "/" + p;
        const Ino dirIno = v.Resolve(path).ino;
        const std::string name = kNames[rng() % (sizeof(kNames) / sizeof(kNames[0]))];
        const std::string key = FoldName(name);
        auto it = dir->kids.find(key);
        const bool exists = it != dir->kids.end();
        switch (rng() % 10) {
        case 0: case 1: {   // create a file or folder
            const NodeType t = rng() % 3 == 0 ? NodeType::Folder : NodeType::File;
            const bool threw = Throws([&] { v.Create(dirIno, name, t); });
            CHECK(threw == exists);
            if (!exists) { ModelEntry e; e.name = name; e.type = t; dir->kids[key] = e; }
            break;
        }
        case 2: case 3: case 4: {   // write
            if (!exists || it->second.type != NodeType::File) break;
            ModelEntry& e = it->second;
            const uint64_t off = rng() % 4 == 0 ? rng() % 300000 : (e.data.empty() ? 0 : rng() % (e.data.size() + 1));
            const size_t len = rng() % 4 == 0 ? rng() % 70000 : rng() % 5000;
            std::vector<uint8_t> d = Bytes(len, rng);
            v.Write(v.Lookup(dirIno, name).ino, off, d.data(), d.size());
            if (e.data.size() < off + len) e.data.resize((size_t)(off + len), '\0');
            if (len) std::memcpy(e.data.data() + off, d.data(), len);
            break;
        }
        case 5: {   // truncate
            if (!exists || it->second.type != NodeType::File) break;
            ModelEntry& e = it->second;
            const uint64_t size = rng() % 2 ? rng() % (e.data.size() + 1) : rng() % 200000;
            v.Truncate(v.Lookup(dirIno, name).ino, size);
            e.data.resize((size_t)size, '\0');
            break;
        }
        case 6: {   // remove
            const bool notEmpty = exists && it->second.type == NodeType::Folder && !it->second.kids.empty();
            const bool threw = Throws([&] { v.Remove(dirIno, name); });
            CHECK(threw == (!exists || notEmpty));
            if (exists && !notEmpty) dir->kids.erase(it);
            break;
        }
        case 7: case 8: {   // rename / move
            if (!exists) break;
            const std::vector<std::string> toPath = RandomFolder(m);
            ModelEntry* to = Find(m, toPath);
            std::string tp;
            for (const auto& p : toPath) tp += "/" + p;
            const std::string toName = kNames[rng() % (sizeof(kNames) / sizeof(kNames[0]))];
            const std::string toKey = FoldName(toName);
            const bool replace = rng() % 2;
            // Expected outcome.
            bool into = false;   // moving a folder into itself
            if (it->second.type == NodeType::Folder) {
                std::vector<std::string> self = dirPath;
                self.push_back(it->second.name);
                if (toPath.size() >= self.size()) {
                    bool prefix = true;
                    for (size_t i = 0; i < self.size(); ++i) prefix = prefix && FoldName(toPath[i]) == FoldName(self[i]);
                    into = prefix;
                }
            }
            const bool sameSpot = to == dir && toKey == key;
            auto tit = to->kids.find(toKey);
            bool ok = !into;
            if (ok && !sameSpot && tit != to->kids.end()) {
                const ModelEntry& victim = tit->second;
                ok = replace && (victim.type == NodeType::Folder) == (it->second.type == NodeType::Folder) &&
                     (victim.type != NodeType::Folder || victim.kids.empty());
            }
            const Ino toIno = v.Resolve(tp).ino;
            const bool threw = Throws([&] { v.Rename(dirIno, name, toIno, toName, replace); });
            CHECK(threw == !ok);
            if (ok) {
                ModelEntry moved = it->second;
                moved.name = toName;
                dir->kids.erase(it);
                to = Find(m, toPath);
                to->kids[toKey] = moved;
            }
            break;
        }
        case 9: {   // symbolic link
            const std::string target = "../target/" + std::to_string(rng() % 1000);
            const bool threw = Throws([&] { v.CreateSymlink(dirIno, name, target); });
            CHECK(threw == exists);
            if (!exists) { ModelEntry e; e.name = name; e.type = NodeType::Symlink; e.data = target; dir->kids[key] = e; }
            break;
        }
        }
    }
};

// =============================================================================================
// Tests
// =============================================================================================
static std::vector<uint8_t> NewVolumeImage(uint64_t size, Credentials cred = Pass(kPass), std::string* recovery = nullptr,
                                           CreateOptions opt = {})
{
    MemoryStore s(size);
    const CreateResult r = Create(s, cred, opt);
    if (recovery) *recovery = r.recoveryKey;
    return s.Bytes();
}

static void TestNames()
{
    std::printf("Names\n");
    CHECK(CheckName("report.pdf").empty());
    CHECK(CheckName("Déjà vu").empty());
    CHECK(!CheckName("").empty());
    CHECK(!CheckName("a/b").empty());
    CHECK(!CheckName("a\\b").empty());
    CHECK(!CheckName("what?").empty());
    CHECK(!CheckName("name.").empty());
    CHECK(!CheckName("name ").empty());
    CHECK(!CheckName("CON").empty());
    CHECK(!CheckName("con.txt").empty());
    CHECK(!CheckName("Com1").empty());
    CHECK(CheckName("COM10").empty());
    CHECK(CheckName("console").empty());
    CHECK(!CheckName(".").empty());
    CHECK(!CheckName("..").empty());
    CHECK(!CheckName(std::string("a\x01")).empty());
    CHECK(!CheckName(std::string("\xC3")).empty());        // truncated UTF-8
    CHECK(!CheckName(std::string("\xC0\xAF")).empty());    // overlong
    CHECK(!CheckName(std::string(256, 'x')).empty());
    CHECK(CheckName(std::string(255, 'x')).empty());
    CHECK(FoldName("ReadMe.TXT") == FoldName("readme.txt"));
    CHECK(FoldName("ÉTÉ") == FoldName("été"));
    CHECK(FoldName("Ωmega") == FoldName("ωMEGA"));
    CHECK(FoldName("Москва") == FoldName("МОСКВА"));
    CHECK(FoldName("a") != FoldName("b"));
}

static void TestCrypto()
{
    std::printf("Block and slot crypto\n");
    using namespace chaff::volume::detail;
    auto rng = chaff::detail::NewNoiseStream();
    SecByteBlock key(64);
    rng->Generate(key.data(), key.size());
    byte salt[kSalt];
    rng->Generate(salt, sizeof(salt));
    for (const CipherSuite suite : { CipherSuite{}, CipherSuite{ { 1, 0, 0 } }, CipherSuite{ { 9, 11, 8 } }, CipherSuite{ { 3, 4, 10 } } }) {
        BlockCrypto bc(key, salt, suite);
        std::vector<byte> plain(kBlock), b;
        rng->Generate(plain.data(), plain.size());
        Ptr p;
        p.addr = 77;
        p.gen = 5;
        b = plain;
        bc.Seal(b.data(), BlockType::FileData, p, *rng);
        CHECK(b != plain);
        std::vector<byte> c = b;
        CHECK(bc.Open(c.data(), BlockType::FileData, p) && c == plain);
        c = b; c[100] ^= 1;
        CHECK(!bc.Open(c.data(), BlockType::FileData, p));
        c = b;
        CHECK(!bc.Open(c.data(), BlockType::InodeBlock, p));     // another kind of block
        // Either MAC alone wrong: refused (HMAC-SHA512 first, BLAKE2b second).
        for (size_t at : { (size_t)0, (size_t)31, (size_t)32, kTagSize - 1 }) {
            Ptr t = p; t.tags[at] ^= 1; c = b;
            CHECK(!bc.Open(c.data(), BlockType::FileData, t));
        }
        Ptr q = p; q.addr = 78; c = b;
        CHECK(!bc.Open(c.data(), BlockType::FileData, q));       // moved
        q = p; q.gen = 4; c = b;
        CHECK(!bc.Open(c.data(), BlockType::FileData, q));       // older generation
        // Same plaintext, same place: different ciphertext (fresh nonce).
        std::vector<byte> b2 = plain;
        Ptr p2; p2.addr = 77; p2.gen = 5;
        bc.Seal(b2.data(), BlockType::FileData, p2, *rng);
        CHECK(b2 != b);
    }
    // Pointers.
    Ptr p; p.present = true; p.addr = 0; p.gen = 9; p.nonce[3] = 7; p.tags[63] = 1;
    byte raw[kPtrSize];
    PutPtr(raw, p);
    CHECK(GetPtr(raw) == p);
    PutPtr(raw, Ptr{});
    CHECK(!GetPtr(raw).present);
    // Root records.
    RootCrypto rc(key, salt);
    RootState st;
    st.generation = 42; st.poolBlocks = 1000; st.nextIno = 17; st.label = "Vault"; st.slotMask = 0x800000000001ull;
    st.inodes.root = p; st.inodes.height = 2;
    byte rec[kRootRecordSize];
    rc.Seal(st, rec, *rng);
    auto back = rc.Open(rec);
    CHECK(back && back->generation == 42 && back->poolBlocks == 1000 && back->nextIno == 17 && back->label == "Vault" &&
          back->slotMask == 0x800000000001ull && back->inodes.root == p && back->inodes.height == 2 && back->suite == st.suite);
    rec[50] ^= 1;
    CHECK(!rc.Open(rec));
    for (size_t at : { kRootRecordSize - kTagSize, kRootRecordSize - 1 }) {   // either MAC
        rc.Seal(st, rec, *rng);
        rec[at] ^= 1;
        CHECK(!rc.Open(rec));
    }
    // Slots.
    SecByteBlock m1(64), m2(64), out;
    rng->Generate(m1.data(), 64);
    rng->Generate(m2.data(), 64);
    byte slot[kSlotSize];
    SealSlot(m1, salt, SlotKind::Passphrase, key, slot, *rng);
    CHECK(OpenSlot(m1, salt, slot, out) && out == key);
    CHECK(!OpenSlot(m2, salt, slot, out));
    for (size_t at : { kSlotSize - kTagSize, kSlotSize - 1 }) {   // either MAC
        byte bad[kSlotSize];
        std::memcpy(bad, slot, kSlotSize);
        bad[at] ^= 1;
        CHECK(!OpenSlot(m1, salt, bad, out));
    }
    // Recovery keys.
    const std::string words = NewRecoveryKey(*rng);
    CHECK(NormalizeRecoveryKey(words) == words);
    std::string messy = words;
    std::transform(messy.begin(), messy.end(), messy.begin(), [](char c) { return c == ' ' ? '-' : (char)std::toupper((unsigned char)c); });
    CHECK(NormalizeRecoveryKey("  " + messy + " ") == words);
    CHECK(NormalizeRecoveryKey("not a recovery key").empty());
}

static void TestCreateOpen()
{
    std::printf("Create and open\n");
    std::string recovery;
    std::vector<uint8_t> img = NewVolumeImage(20ull << 20, Pass(kPass), &recovery);
    CHECK(!recovery.empty());
    {
        MemoryStore s(0);
        s.Bytes() = img;
        auto v = Volume::Open(s, Pass(kPass));
        CHECK(v->ReadDir(kRootIno).empty());
        CHECK(v->SlotCount() == 2);
        CHECK(v->Check().empty());
        const VolumeInfo i = v->Info();
        CHECK(i.totalBytes == PoolBlocks(20ull << 20) * kBlock && i.freeBytes > 0 && i.freeBytes < i.totalBytes);
    }
    {
        MemoryStore s(0);
        s.Bytes() = img;
        CHECK(Throws([&] { Volume::Open(s, Pass("wrong wrong wrong wrong wrong wrong wrong")); }));
        Credentials r; r.recoveryKey = recovery;
        auto v = Volume::Open(s, r);
        CHECK(v->ReadDir(kRootIno).empty());
    }
    // Weak passphrases are refused when creating.
    CHECK(Throws([&] { MemoryStore s(20ull << 20); Create(s, Pass("short"), {}); }));
    // Too small.
    CHECK(Throws([&] { MemoryStore s(1ull << 20); Create(s, Pass(kPass), {}); }));
    // Nothing in clear: the salt and header look random, and no ASCII marker appears anywhere.
    const char* markers[] = { "CVD1", "CVR3", "CVB1", "CVS1", "CVH1", "ChaffVault" };
    // A 4-byte marker turns up by chance about once in 200 MB of random bytes: once is chance, more is not.
    for (const char* mk : markers) {
        size_t found = 0;
        for (auto it = img.begin(); (it = std::search(it, img.end(), mk, mk + std::strlen(mk))) != img.end(); ++it) ++found;
        CHECK(found <= (std::strlen(mk) <= 4 ? 1u : 0u));
    }
    uint64_t hist[256] = {};
    for (uint8_t b : img) ++hist[b];
    const double expect = (double)img.size() / 256.0;
    double chi = 0;
    for (uint64_t h : hist) chi += ((double)h - expect) * ((double)h - expect) / expect;
    CHECK(chi < 400.0);   // chi-squared, 255 degrees of freedom: random data is ~255 +- 23
    // Damaged primary header: the backup opens it.
    {
        MemoryStore s(0);
        s.Bytes() = img;
        std::fill(s.Bytes().begin(), s.Bytes().begin() + (long)kHeaderArea, (uint8_t)0);
        auto v = Volume::Open(s, Pass(kPass));
        CHECK(v->ReadDir(kRootIno).empty());
    }
    // Overwritten start (Windows initializing a whole disk: GPT on 4 KiB sectors writes 24 KiB): a
    // read-only open says so and changes nothing; a writable open repairs the main header, which then
    // opens the volume on its own (the backup header destroyed); a sound volume has no notice.
    {
        MemoryStore s(0);
        s.Bytes() = img;
        const size_t backup = s.Bytes().size() - kHeaderArea;
        std::mt19937 grng(g_seed);
        for (size_t i = 0; i < 24 * 1024; ++i) s.Bytes()[i] = (uint8_t)grng();
        const std::vector<uint8_t> damaged = s.Bytes();
        {
            auto v = Volume::Open(s, Pass(kPass), true);
            CHECK(v->Info().notice.find("backup copy") != std::string::npos);
            CHECK(v->Info().notice.find("repaired") == std::string::npos);
        }
        CHECK(s.Bytes() == damaged);
        {
            auto v = Volume::Open(s, Pass(kPass));
            CHECK(v->Info().notice.find("repaired") != std::string::npos);
        }
        CHECK(std::equal(s.Bytes().begin(), s.Bytes().begin() + 63488, s.Bytes().begin() + (long)backup));
        CHECK(s.Bytes()[510] != 0x55 || s.Bytes()[511] != 0xAA);
        std::fill(s.Bytes().begin() + (long)backup, s.Bytes().end(), (uint8_t)0);
        auto v = Volume::Open(s, Pass(kPass));
        CHECK(v->Info().notice.empty());
        CHECK(v->Check().empty());
    }
    {
        MemoryStore s(0);
        s.Bytes() = img;
        CHECK(Volume::Open(s, Pass(kPass))->Info().notice.empty());
    }
}

static void TestBasics()
{
    std::printf("Files and folders\n");
    MemoryStore s(0);
    s.Bytes() = NewVolumeImage(64ull << 20);
    std::mt19937 rng(g_seed);
    const std::vector<uint8_t> big = Bytes(5'000'000, rng);
    {
        auto v = Volume::Open(s, Pass(kPass));
        const Attr docs = v->Create(kRootIno, "Documents", NodeType::Folder);
        const Attr f = v->Create(docs.ino, "Report.txt", NodeType::File);
        const char text[] = "hello volume";
        v->Write(f.ino, 0, reinterpret_cast<const uint8_t*>(text), sizeof(text) - 1);
        CHECK(v->Lookup(docs.ino, "report.TXT").ino == f.ino);          // any case
        CHECK(v->ReadDir(docs.ino).at(0).name == "Report.txt");          // case kept
        FsError::Code code{};
        CHECK(Throws([&] { v->Create(docs.ino, "REPORT.txt", NodeType::File); }, &code) && code == FsError::Code::Exists);
        CHECK(Throws([&] { v->Create(docs.ino, "bad:name", NodeType::File); }, &code) && code == FsError::Code::InvalidName);
        CHECK(Throws([&] { v->Remove(kRootIno, "Documents"); }, &code) && code == FsError::Code::NotEmpty);
        // A big file: tree of height 3 (more than 1,024 blocks).
        const Attr b = v->Create(kRootIno, "big.bin", NodeType::File);
        v->Write(b.ino, 0, big.data(), big.size());
        // Sparse: a hole, then data far away.
        const Attr sp = v->Create(kRootIno, "sparse", NodeType::File);
        v->Write(sp.ino, 20'000'000, reinterpret_cast<const uint8_t*>("end"), 3);
        v->Commit();
        CHECK(v->Check().empty());
    }
    {
        auto v = Volume::Open(s, Pass(kPass));
        const Attr f = v->Resolve("/documents/report.txt");
        char buf[64] = {};
        CHECK(v->Read(f.ino, 0, reinterpret_cast<uint8_t*>(buf), sizeof(buf)) == 12 && std::string(buf) == "hello volume");
        const Attr b = v->Resolve("big.bin");
        std::vector<uint8_t> got(big.size());
        CHECK(b.size == big.size() && v->Read(b.ino, 0, got.data(), got.size()) == big.size() && got == big);
        const Attr sp = v->Resolve("sparse");
        CHECK(sp.size == 20'000'003);
        std::vector<uint8_t> hole(10000, 1);
        v->Read(sp.ino, 9'000'000, hole.data(), hole.size());
        CHECK(std::all_of(hole.begin(), hole.end(), [](uint8_t c) { return c == 0; }));
        // Truncate in the middle of a block, grow again: the tail reads as zeros.
        v->Truncate(b.ino, 4097);
        v->Truncate(b.ino, 9000);
        std::vector<uint8_t> t(9000);
        CHECK(v->Read(b.ino, 0, t.data(), t.size()) == 9000);
        CHECK(std::equal(t.begin(), t.begin() + 4097, big.begin()) && std::all_of(t.begin() + 4097, t.end(), [](uint8_t c) { return c == 0; }));
        // Rename: case only, then a move, then a replacing move.
        const Attr docs = v->Resolve("Documents");
        v->Rename(docs.ino, "report.txt", docs.ino, "REPORT.TXT", false);
        CHECK(v->ReadDir(docs.ino).at(0).name == "REPORT.TXT");
        v->Rename(docs.ino, "report.txt", kRootIno, "moved.txt", false);
        CHECK(v->ReadDir(docs.ino).empty());
        CHECK(Throws([&] { v->Rename(kRootIno, "moved.txt", kRootIno, "big.bin", false); }));
        v->Rename(kRootIno, "moved.txt", kRootIno, "big.bin", true);
        CHECK(v->Resolve("big.bin").size == 12);
        CHECK(Throws([&] { v->Rename(kRootIno, "Documents", docs.ino, "inside", false); }));   // into itself
        v->Remove(kRootIno, "Documents");
        v->Remove(kRootIno, "sparse");
        v->Commit();
        CHECK(v->Check().empty());
    }
    {
        // Everything freed comes back: only the root folder and the 12-byte file remain.
        auto v = Volume::Open(s, Pass(kPass));
        CHECK(v->ReadDir(kRootIno).size() == 1);
        const VolumeInfo i = v->Info();
        CHECK(i.freeBytes > i.totalBytes - 200 * kBlock);
        CHECK(v->Check().empty());
    }
}

static void TestModel()
{
    const int rounds = g_quick ? 3 : 12;
    const int steps = g_quick ? 300 : 1500;
    std::printf("Random operations against a model (%d x %d)\n", rounds, steps);
    for (int r = 0; r < rounds; ++r) {
        MemoryStore s(0);
        s.Bytes() = NewVolumeImage(48ull << 20);
        Model model;
        model.type = NodeType::Folder;
        Walker w(g_seed + (uint32_t)r * 7919u);
        auto v = Volume::Open(s, Pass(kPass));
        for (int i = 0; i < steps; ++i) {
            w.Step(*v, model);
            const uint32_t x = w.rng() % 100;
            if (x < 5) v->Commit();
            else if (x < 7) { v.reset(); v = Volume::Open(s, Pass(kPass)); }
        }
        std::string why;
        const bool same = Same(*v, kRootIno, model, why);
        CHECK(same);
        if (!same) std::printf("    round %d: %s\n%s", r, why.c_str(), Describe(*v, kRootIno, "    ").c_str());
        v.reset();
        v = Volume::Open(s, Pass(kPass));
        CHECK(Same(*v, kRootIno, model, why));
        const auto problems = v->Check();
        CHECK(problems.empty());
        for (const auto& p : problems) std::printf("    %s\n", p.c_str());
    }
}

static void TestCrashes()
{
    const int rounds = g_quick ? 40 : 300;
    std::printf("Crashes during commits (%d)\n", rounds);
    std::mt19937 rng(g_seed ^ 0xC0FFEE);
    const std::vector<uint8_t> base = NewVolumeImage(24ull << 20);
    int landedNew = 0, keptOld = 0;
    for (int r = 0; r < rounds; ++r) {
        FaultStore fs(base);
        Model model;
        model.type = NodeType::Folder;
        Walker w(g_seed + 1000u + (uint32_t)r);
        Model committed = model;
        {
            auto v = Volume::Open(fs, Pass(kPass));
            for (int i = 0; i < 60; ++i) w.Step(*v, model);
            v->Commit();
            committed = model;
            for (int i = 0; i < 60; ++i) w.Step(*v, model);
            // Cut the power after a random number of writes of the next commit.
            fs.FailAfter((int64_t)(rng() % 200));
            try { v->Commit(); } catch (const Error&) {}
            fs.FailAfter(-1);
            v->Abandon();
        }
        // Reopen the crash image: it must be exactly the last or the new commit, and sound.
        MemoryStore crashed(0);
        crashed.Bytes() = fs.CrashImage(rng);
        std::unique_ptr<Volume> v;
        try { v = Volume::Open(crashed, Pass(kPass)); } catch (const Error& e) { std::printf("    open failed: %s\n", e.what()); }
        CHECK(v != nullptr);
        if (!v) continue;
        std::string why;
        const bool isOld = Same(*v, kRootIno, committed, why);
        const bool isNew = !isOld && Same(*v, kRootIno, model, why);
        CHECK(isOld || isNew);
        landedNew += isNew;
        keptOld += isOld;
        const auto problems = v->Check();
        CHECK(problems.empty());
        for (const auto& p : problems) std::printf("    %s\n", p.c_str());
        // And it keeps working.
        const Attr f = v->Create(kRootIno, "after-crash", NodeType::File);
        v->Write(f.ino, 0, reinterpret_cast<const uint8_t*>("ok"), 2);
        v->Commit();
        CHECK(v->Check().empty());
    }
    std::printf("    %d crashes kept the previous commit, %d the new one\n", keptOld, landedNew);
}

static void TestTamper()
{
    std::printf("Tampering\n");
    MemoryStore s(0);
    s.Bytes() = NewVolumeImage(20ull << 20);
    const std::vector<uint8_t> empty = s.Bytes();
    {
        auto v = Volume::Open(s, Pass(kPass));
        const Attr f = v->Create(kRootIno, "f", NodeType::File);
        std::vector<uint8_t> d(100000, 0x5A);
        v->Write(f.ino, 0, d.data(), d.size());
        v->Commit();
    }
    // Damage, one at a time, each block the commit wrote: whenever the block is in use, reading or
    // checking must report it, and wrong data must never come back.
    const std::vector<uint8_t> good = s.Bytes();
    const uint64_t pool = PoolBlocks(good.size());
    std::vector<uint64_t> written;
    for (uint64_t b = 0; b < pool; ++b)
        if (std::memcmp(good.data() + kHeaderArea + b * kBlock, empty.data() + kHeaderArea + b * kBlock, kBlock) != 0)
            written.push_back(b);
    std::mt19937 rng(g_seed);
    int noticed = 0;
    for (uint64_t blk : written) {
        s.Bytes() = good;
        s.Bytes()[kHeaderArea + blk * kBlock + rng() % kBlock] ^= (uint8_t)(1 + rng() % 255);
        bool reported = false;
        try {
            auto v = Volume::Open(s, Pass(kPass));
            try {
                const Attr f = v->Resolve("f");
                std::vector<uint8_t> d(100000);
                CHECK(v->Read(f.ino, 0, d.data(), d.size()) == d.size());
                CHECK(std::all_of(d.begin(), d.end(), [](uint8_t c) { return c == 0x5A; }));
            } catch (const Error&) { reported = true; }
            reported = !v->Check().empty() || reported;
            v->Abandon();
        } catch (const Error&) { reported = true; }   // the root folder or the free-space map
        noticed += reported;
    }
    CHECK(noticed >= 26);   // at least the file's 25 data blocks and its tree node
    std::printf("    %d blocks written, %d of them in use and reported when damaged\n", (int)written.size(), noticed);
    // The header: a damaged slot or root record falls back to the backup copy.
    s.Bytes() = good;
    for (size_t i = 0; i < kHeaderArea; i += 97) s.Bytes()[i] ^= 0xFF;
    auto v = Volume::Open(s, Pass(kPass));
    CHECK(v->Resolve("f").size == 100000);
}

static void TestSlots()
{
    std::printf("Key slots\n");
    MemoryStore s(0);
    std::string recovery;
    s.Bytes() = NewVolumeImage(20ull << 20, Pass(kPass), &recovery);
    const char* second = "lantern pickle gravity meadow cobalt summit fiddle";
    {
        auto v = Volume::Open(s, Pass(kPass));
        v->AddCredentials(Pass(second));
        CHECK(v->SlotCount() == 3);
        CHECK(Throws([&] { v->AddCredentials(Pass("weak")); }));
    }
    {
        auto v = Volume::Open(s, Pass(second));
        v->RemoveCredentials(Pass(kPass));
        CHECK(v->SlotCount() == 2);
        Credentials r; r.recoveryKey = recovery;
        v->RemoveCredentials(r);
        CHECK(v->SlotCount() == 1);
        CHECK(Throws([&] { v->RemoveCredentials(Pass(second)); }));   // the last one stays
        const std::string fresh = v->AddCredentials({}, Kdf::Argon2id, true);
        CHECK(!fresh.empty() && v->SlotCount() == 2);
        Credentials r2; r2.recoveryKey = fresh;
        v.reset();
        CHECK(Volume::Open(s, r2) != nullptr);
    }
    CHECK(Throws([&] { Volume::Open(s, Pass(kPass)); }));
    Credentials r; r.recoveryKey = recovery;
    CHECK(Throws([&] { Volume::Open(s, r); }));
    // Keyfile and security key digests take part, as for files.
    {
        Credentials c = Pass(kPass);
        c.main.keyfile = KeyfileDigest(std::vector<uint8_t>(64, 7));
        MemoryStore k(20ull << 20);
        CreateOptions o; o.makeRecoveryKey = false;
        Create(k, c, o);
        CHECK(Volume::Open(k, c) != nullptr);
        CHECK(Throws([&] { Volume::Open(k, Pass(kPass)); }));
    }
    // Passwords B, C and D, as on the Lock page: all of them are needed.
    {
        Credentials c = Pass(kPass);
        c.main.b = "second password"; c.main.enableB = true;
        c.main.d = "fourth password"; c.main.enableD = true;
        MemoryStore k(20ull << 20);
        CreateOptions o; o.makeRecoveryKey = false;
        Create(k, c, o);
        CHECK(Volume::Open(k, c) != nullptr);
        CHECK(Throws([&] { Volume::Open(k, Pass(kPass)); }));
        Credentials noD = c; noD.main.enableD = false;
        CHECK(Throws([&] { Volume::Open(k, noD); }));
        Credentials swapped = c; std::swap(swapped.main.b, swapped.main.d);
        CHECK(Throws([&] { Volume::Open(k, swapped); }));
        Credentials unusedC = c; unusedC.main.c = "ignored password";   // C is off: its text does not count
        CHECK(Volume::Open(k, unusedC) != nullptr);
    }
    // A backup security key: its own slot with the same passwords; either key opens.
    {
        auto digest = [](uint8_t fill) {
            uint8_t answer[kHardwareSecretSize];
            std::memset(answer, fill, sizeof(answer));
            return HardwareKeyDigest(answer);
        };
        Credentials c = Pass(kPass);
        c.main.hardwareKey = digest(1);
        c.main.backupHardwareKey = digest(2);
        MemoryStore k(20ull << 20);
        CreateOptions o; o.makeRecoveryKey = false;
        Create(k, c, o);
        Credentials first = Pass(kPass), backup = Pass(kPass), other = Pass(kPass);
        first.main.hardwareKey = digest(1);
        backup.main.hardwareKey = digest(2);
        other.main.hardwareKey = digest(3);
        CHECK(Volume::Open(k, first) != nullptr);
        CHECK(Volume::Open(k, backup) != nullptr);
        CHECK(Throws([&] { Volume::Open(k, other); }));
        CHECK(Throws([&] { Volume::Open(k, Pass(kPass)); }));
        {
            auto v = Volume::Open(k, first);
            CHECK(v->SlotCount() == 2);
            Credentials more = Pass("lantern pickle gravity meadow cobalt summit fiddle");
            more.main.hardwareKey = digest(4);
            more.main.backupHardwareKey = digest(5);
            v->AddCredentials(more);
            CHECK(v->SlotCount() == 4);
            Credentials same = more; same.main.backupHardwareKey = digest(4);
            CHECK(Throws([&] { v->AddCredentials(same); }));          // the backup key must be another key
            CHECK(v->SlotCount() == 4);
            v->RemoveCredentials(backup);                             // the lost key's slot only
            CHECK(v->SlotCount() == 3);
        }
        CHECK(Throws([&] { Volume::Open(k, backup); }));
        CHECK(Volume::Open(k, first) != nullptr);
        Credentials more5 = Pass("lantern pickle gravity meadow cobalt summit fiddle");
        more5.main.hardwareKey = digest(5);
        CHECK(Volume::Open(k, more5) != nullptr);
        CHECK(Throws([&] { MemoryStore z(20ull << 20); Credentials same = c; same.main.backupHardwareKey = digest(1); Create(z, same, o); }));
    }
}

static void TestPublicKeys()
{
    std::printf("Public-key slots\n");
    MemoryStore s(0);
    CreateOptions co;
    co.makeRecoveryKey = false;
    s.Bytes() = NewVolumeImage(20ull << 20, Pass(kPass), nullptr, co);
    const PrivateKey alice = PrivateKey::Generate("Alice"), bob = PrivateKey::Generate("Bob");
    Credentials asAlice, asBob;
    asAlice.privateKey = &alice;
    asBob.privateKey = &bob;
    {
        auto v = Volume::Open(s, Pass(kPass));
        CHECK(v->PublicKeyCount() == 0);                         // a passphrase slot is not a public-key slot
        v->AddPublicKey(alice.Public());
        CHECK(Throws([&] { v->AddPublicKey(alice.Public()); }));  // once per key
        CHECK(v->PublicKeyCount() == 1 && v->SlotCount() == 2);
        const Attr f = v->Create(kRootIno, "shared.txt", NodeType::File);
        v->Write(f.ino, 0, reinterpret_cast<const uint8_t*>("for Alice"), 9);
    }
    {
        auto v = Volume::Open(s, asAlice);
        char buf[16] = {};
        CHECK(v->Read(v->Resolve("shared.txt").ino, 0, reinterpret_cast<uint8_t*>(buf), 16) == 9 && std::string(buf) == "for Alice");
        v->AddPublicKey(bob.Public());                           // Alice can share it further
        CHECK(v->PublicKeyCount() == 2);
    }
    CHECK(Volume::Open(s, asBob) != nullptr);
    {
        // Revoked with her public key alone (no private key needed).
        auto v = Volume::Open(s, Pass(kPass));
        v->RemovePublicKey(alice.Public());
        CHECK(Throws([&] { v->RemovePublicKey(alice.Public()); }));
        CHECK(v->PublicKeyCount() == 1 && v->SlotCount() == 2);
    }
    CHECK(Throws([&] { Volume::Open(s, asAlice); }));
    {
        auto v = Volume::Open(s, asBob);
        v->RemoveCredentials(asBob);                             // a private key removes its own slot
        CHECK(v->SlotCount() == 1 && v->PublicKeyCount() == 0);
        CHECK(Throws([&] { v->RemoveCredentials(Pass(kPass)); }));   // never the last way in
    }
    CHECK(Throws([&] { Volume::Open(s, asBob); }));
    CHECK(Volume::Open(s, Pass(kPass))->Check().empty());
    // The header still looks random: no public key, name or marker in clear.
    const std::string pkText = std::string(reinterpret_cast<const char*>(alice.Public().bytes.data()), 32);
    CHECK(std::search(s.Bytes().begin(), s.Bytes().begin() + (long)kHeaderArea, pkText.begin(), pkText.end()) ==
          s.Bytes().begin() + (long)kHeaderArea);
}

static void TestShares()
{
    std::printf("Share slots (any k of n)\n");
    MemoryStore s(0);
    CreateOptions co;
    co.makeRecoveryKey = false;
    s.Bytes() = NewVolumeImage(20ull << 20, Pass(kPass), nullptr, co);
    std::vector<std::vector<uint8_t>> shares;
    {
        auto v = Volume::Open(s, Pass(kPass));
        CHECK(Throws([&] { v->AddShares(1, 3); }) && Throws([&] { v->AddShares(4, 3); }) && Throws([&] { v->AddShares(2, 17); }));
        shares = v->AddShares(2, 3);
        CHECK(shares.size() == 3 && shares[0].size() == 64 + kShareOverhead && v->SlotCount() == 2);
    }
    auto with = [](std::initializer_list<std::vector<uint8_t>> l) { Credentials c; c.shares = l; return c; };
    CHECK(Volume::Open(s, with({ shares[0], shares[2] })) != nullptr);              // any two
    CHECK(Volume::Open(s, with({ shares[2], shares[1] })) != nullptr);
    CHECK(Volume::Open(s, with({ shares[0], shares[1], shares[2] })) != nullptr);   // or all three
    CHECK(Throws([&] { Volume::Open(s, with({ shares[1] })); }));                   // one is not enough
    std::vector<uint8_t> bad = shares[1];
    bad[10] ^= 1;
    CHECK(Throws([&] { Volume::Open(s, with({ shares[0], bad })); }));              // a damaged share
    std::vector<std::vector<uint8_t>> other;
    {
        auto v = Volume::Open(s, Pass(kPass));
        other = v->AddShares(2, 2);                                                  // a second set
    }
    CHECK(Throws([&] { Volume::Open(s, with({ shares[0], other[1] })); }));         // sets do not mix
    {
        auto v = Volume::Open(s, with({ other[0], other[1] }));
        v->RemoveCredentials(with({ shares[1], shares[2] }));                        // revoke the first set
        CHECK(v->SlotCount() == 2);
    }
    CHECK(Throws([&] { Volume::Open(s, with({ shares[0], shares[1] })); }));
    CHECK(Volume::Open(s, Pass(kPass))->Check().empty());
}

static void TestFull()
{
    std::printf("A full volume\n");
    MemoryStore s(0);
    s.Bytes() = NewVolumeImage(kMinVolumeSize);
    auto v = Volume::Open(s, Pass(kPass));
    std::vector<uint8_t> chunk(1 << 20, 1);
    FsError::Code code{};
    int written = 0;
    const Attr f = v->Create(kRootIno, "fill", NodeType::File);
    const bool full = Throws([&] { for (int i = 0; i < 64; ++i) { v->Write(f.ino, (uint64_t)i << 20, chunk.data(), chunk.size()); ++written; } }, &code);
    CHECK(full && code == FsError::Code::NoSpace);
    CHECK(written >= 12);
    v->Commit();
    CHECK(v->Check().empty());
    v->Remove(kRootIno, "fill");
    v->Commit();
    const Attr g = v->Create(kRootIno, "again", NodeType::File);
    for (int i = 0; i < 10; ++i) v->Write(g.ino, (uint64_t)i << 20, chunk.data(), chunk.size());
    v->Commit();
    CHECK(v->Check().empty());
}

// A store that, like a disk device, accepts only whole sectors at sector offsets, from sector-aligned memory.
class StrictSectorStore : public Store {
public:
    StrictSectorStore(MemoryStore& m, uint32_t sector) : m_m(m), m_s(sector) {}
    uint64_t Size() const override { return m_m.Size() - 1000; }   // not a whole number of sectors
    void Read(uint64_t pos, uint8_t* out, size_t len) override { Check(pos, out, len); m_m.Read(pos, out, len); ++reads; }
    void Write(uint64_t pos, const uint8_t* data, size_t len) override { Check(pos, data, len); m_m.Write(pos, data, len); ++writes; }
    void Flush() override {}
    int reads = 0, writes = 0;
private:
    void Check(uint64_t pos, const void* p, size_t len) const
    {
        if (pos % m_s || len % m_s || reinterpret_cast<uintptr_t>(p) % m_s || !len) throw Error("misaligned device access");
    }
    MemoryStore& m_m;
    uint32_t m_s;
};

// The fill: every byte once, no piece written twice, and it stops at a cancel or a failed write.
class FillStore : public MemoryStore {
public:
    using MemoryStore::MemoryStore;
    void Write(uint64_t pos, const uint8_t* data, size_t len) override
    {
        if (++writes == failAt) throw Error("Simulated full disk.");
        MemoryStore::Write(pos, data, len);
    }
    int writes = 0, failAt = -1;
};

class CancelAt : public chaff::Progress {
public:
    explicit CancelAt(int n) : m_n(n) {}
    void Report(const std::string&, double f) override { ++m_reports; ordered = ordered && f >= m_last; m_last = f; }
    bool Cancelled() const override { return m_reports >= m_n; }
    bool ordered = true;
private:
    int m_n, m_reports = 0;
    double m_last = 0;
};

static void TestWinFspVersion()
{
    std::printf("WinFsp versions\n");
    CHECK(Mount::WinFspIsOld(1, 12, 22339) && Mount::WinFspIsOld(2, 0, 23075) && Mount::WinFspIsOld(2, 1, 25156));
    CHECK(Mount::WinFspIsOld(2, 2, 26112) && Mount::WinFspIsOld(2, 2, 26286));   // betas of 2.2
    CHECK(!Mount::WinFspIsOld(2, 2, 26323) && !Mount::WinFspIsOld(2, 2, 27001));
    CHECK(!Mount::WinFspIsOld(2, 3, 1) && !Mount::WinFspIsOld(3, 0, 0));
    CHECK(Mount::Outdated().empty());   // the pinned version is not old
}

static void TestFill()
{
    std::printf("Filling with random data\n");
    constexpr uint64_t kMiB = 1ull << 20;
    CreateOptions o;
    o.makeRecoveryKey = false;
    {
        FillStore st(70 * kMiB + 12345);   // the last piece is short
        std::fill(st.Bytes().begin(), st.Bytes().end(), (uint8_t)0xA5);
        Create(st, Pass(kPass), o);
        const std::vector<uint8_t>& b = st.Bytes();
        std::set<std::string> seen;
        uint64_t hist[256] = {};
        for (uint8_t x : b) ++hist[x];
        size_t blocks = 0;
        for (size_t i = 0; i + 32 <= b.size(); i += 4096, ++blocks) seen.emplace((const char*)b.data() + i, 32);
        // The two copies of the header are alike (16 blocks each); nothing else is.
        CHECK(seen.size() + 16 >= blocks);
        const double expect = (double)b.size() / 256;
        double chi = 0;
        for (uint64_t h : hist) chi += ((double)h - expect) * ((double)h - expect) / expect;
        CHECK(chi < 400);   // 255 degrees of freedom: far beyond 1 in a million
        CHECK(!std::all_of(b.end() - 64, b.end(), [](uint8_t x) { return x == 0xA5; }));
        CHECK(Volume::Open(st, Pass(kPass))->Check().empty());
    }
    for (const int at : { 0, 1, 7, 40 }) {
        FillStore st(64 * kMiB);
        CancelAt p(at);
        bool cancelled = false;
        try { Create(st, Pass(kPass), o, &p); } catch (const chaff::Cancelled&) { cancelled = true; }
        CHECK(cancelled && st.writes == at && p.ordered);
    }
    for (const int at : { 1, 2, 30, 64 }) {
        FillStore st(64 * kMiB);
        st.failAt = at;
        std::string why;
        try { Create(st, Pass(kPass), o); } catch (const chaff::Error& e) { why = e.what(); }
        CHECK(why == "Simulated full disk." && st.writes == at);
    }
}

// Quick create: the old headers go, the rest of the store is left alone, and the volume works; changing
// the volume key overwrites what was left.
static void TestQuickCreate()
{
    std::printf("Quick create\n");
    constexpr uint64_t kMiB = 1ull << 20;
    const auto old = [](const std::vector<uint8_t>& b, uint64_t from, uint64_t to) {
        uint64_t n = 0;
        for (uint64_t i = from; i < to; ++i) n += b[(size_t)i] == 0xA5;
        return (double)n / (double)(to - from);
    };
    MemoryStore st(64 * kMiB + 4096);   // the end is not a multiple of 1 MiB
    std::fill(st.Bytes().begin(), st.Bytes().end(), (uint8_t)0xA5);
    CreateOptions o;
    o.quick = true;
    const CreateResult r = Create(st, Pass(kPass), o);
    CHECK(!r.recoveryKey.empty());
    const std::vector<uint8_t>& b = st.Bytes();
    const uint64_t size = st.Size(), mid = size / 2;
    CHECK(old(b, 0, 16 * kMiB) < 0.01);
    CHECK(old(b, size - 16 * kMiB, size) < 0.01);
    CHECK(old(b, size - 512, size) < 0.1);                    // NTFS's spare boot sector
    CHECK(old(b, mid - 4096, mid + 4096) < 0.05);             // and that of older versions
    CHECK(old(b, 17 * kMiB, 31 * kMiB) > 0.9);                // left as it was
    Model model;
    model.type = NodeType::Folder;
    Walker w(g_seed + 77);
    std::string why;
    {
        auto v = Volume::Open(st, Pass(kPass));
        for (int i = 0; i < 400; ++i) w.Step(*v, model);
        v->Commit();
    }
    {
        auto v = Volume::Open(st, Pass(kPass));
        CHECK(Same(*v, kRootIno, model, why));
        CHECK(v->Check().empty());
        v->StartRekey(Pass(kPass), Kdf::Argon2id, false, nullptr);
        while (v->RekeyStep()) {}
        CHECK(Same(*v, kRootIno, model, why));
        CHECK(v->Check().empty());
    }
    CHECK(old(b, 0, size) < 0.01);
    // A small one is filled completely.
    MemoryStore small(kMinVolumeSize);
    std::fill(small.Bytes().begin(), small.Bytes().end(), (uint8_t)0xA5);
    Create(small, Pass(kPass), o);
    CHECK(old(small.Bytes(), 0, small.Size()) < 0.01);
    CHECK(Volume::Open(small, Pass(kPass))->Check().empty());
    // Never with a decoy; nothing is written.
    MemoryStore d(64 * kMiB);
    o.deniable = true;
    o.decoy = Pass("quarrel stadium lantern copper meadow violin harbor").main;
    CHECK(Throws([&] { Create(d, Pass(kPass), o); }));
    CHECK(std::all_of(d.Bytes().begin(), d.Bytes().end(), [](uint8_t x) { return x == 0; }));
}

static void TestSectors()
{
    std::printf("Sector-aligned access (drives)\n");
    for (const uint32_t sector : { 512u, 4096u }) {
        MemoryStore mem(24ull << 20);
        auto strictOwned = std::make_unique<StrictSectorStore>(mem, sector);
        StrictSectorStore* strict = strictOwned.get();
        auto st = SectorAligned(std::move(strictOwned), sector);
        CHECK(st->Size() == (mem.Size() - 1000) / sector * sector);   // the odd tail is not used
        // Odd sizes and places, across sector and chunk boundaries.
        std::mt19937 rng(g_seed + sector);
        std::vector<uint8_t> shadow(mem.Size(), 0);
        for (int i = 0; i < 300; ++i) {
            const uint64_t pos = rng() % (mem.Size() - 3'000'000);
            const size_t len = rng() % 4 == 0 ? rng() % 2'500'000 : rng() % 9000;
            std::vector<uint8_t> d = Bytes(len, rng);
            st->Write(pos, d.data(), d.size());
            std::copy(d.begin(), d.end(), shadow.begin() + (long)pos);
            std::vector<uint8_t> back(len);
            const uint64_t rpos = rng() % (mem.Size() - 3'000'000);
            std::vector<uint8_t> r(len);
            st->Read(rpos, r.data(), r.size());
            CHECK(std::equal(r.begin(), r.end(), shadow.begin() + (long)rpos));
        }
        CHECK(mem.Bytes() == shadow);
        CHECK(Throws([&] { uint8_t x; st->Read(st->Size(), &x, 1); }));
        // A whole volume over it.
        CreateOptions o;
        o.makeRecoveryKey = false;
        Create(*st, Pass(kPass), o);
        {
            auto v = Volume::Open(*st, Pass(kPass));
            Model model;
            model.type = NodeType::Folder;
            Walker w(g_seed + sector);
            for (int i = 0; i < 400; ++i) w.Step(*v, model);
            v->Commit();
            std::string why;
            v.reset();
            v = Volume::Open(*st, Pass(kPass));
            CHECK(Same(*v, kRootIno, model, why));
            CHECK(v->Check().empty());
        }
        CHECK(strict->reads > 0 && strict->writes > 0);
    }
}

static std::string U8(const std::filesystem::path& p);

static void TestSplitStore()
{
    std::printf("Split store (cloud folders)\n");
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("chaffvault-split-test-" + std::to_string(g_seed));
    fs::remove_all(dir);
    const std::string d = U8(dir);
    std::mt19937 rng(g_seed);
    const std::vector<uint8_t> data = Bytes(3'000'000, rng);
    {
        auto st = CreateSplitStore(d, 40ull << 20);
        CHECK(st->Size() == 5 * kBucketSize);
        CreateOptions o;
        o.makeRecoveryKey = false;
        Create(*st, Pass(kPass), o);
        auto v = Volume::Open(*st, Pass(kPass));
        const Attr f = v->Create(kRootIno, "photo.jpg", NodeType::File);
        v->Write(f.ino, 0, data.data(), data.size());
    }
    // Five files of exactly 8 MiB with random 20-letter names, nothing else.
    int buckets = 0;
    for (const auto& e : fs::directory_iterator(dir)) {
        ++buckets;
        CHECK(e.file_size() == kBucketSize && e.path().filename().string().size() == 20 && !e.path().has_extension());
    }
    CHECK(buckets == 5);
    CHECK(IsSplitStore(d));
    {
        auto st = OpenSplitStore(d, false);
        auto v = Volume::Open(*st, Pass(kPass));
        const Attr f = v->Resolve("photo.jpg");
        std::vector<uint8_t> got(data.size());
        CHECK(v->Read(f.ino, 0, got.data(), got.size()) == data.size() && got == data);
        CHECK(v->Check().empty());
    }
    // A sync client's own file in the folder is ignored.
    { std::ofstream(dir / "desktop.ini") << "[.ShellClassInfo]"; }
    CHECK(IsSplitStore(d));
    {
        auto st = OpenSplitStore(d, true);
        CHECK(Volume::Open(*st, Pass(kPass), true)->Resolve("photo.jpg").size == data.size());
    }
    CHECK(Throws([&] { CreateSplitStore(d, 40ull << 20); }));                 // not empty
    // A missing or cut part is reported, not opened as something else.
    std::vector<fs::path> parts;
    for (const auto& e : fs::directory_iterator(dir))
        if (e.path().filename().string().size() == 20) parts.push_back(e.path());
    std::sort(parts.begin(), parts.end());
    fs::resize_file(parts[2], kBucketSize - 1);
    CHECK(!IsSplitStore(d) && Throws([&] { OpenSplitStore(d, false); }));
    fs::remove(parts[2]);
    {
        // One part gone: the volume no longer lines up, and it says so instead of returning wrong data.
        bool failed = false;
        try {
            auto st = OpenSplitStore(d, true);
            auto v = Volume::Open(*st, Pass(kPass), true);
            std::vector<uint8_t> got(data.size());
            v->Read(v->Resolve("photo.jpg").ino, 0, got.data(), got.size());
            failed = got != data || !v->Check().empty();
        } catch (const Error&) {
            failed = true;
        }
        CHECK(failed);
    }
    fs::remove_all(dir);
}

static void TestTargets()
{
    std::printf("Drive and disk names, partition-table mark\n");
#ifdef _WIN32
    CHECK(IsDriveLetter("e") && IsDriveLetter("E:") && IsDriveLetter("e:\\") && !IsDriveLetter("E:x") && !IsDriveLetter("disk2"));
    CHECK(IsDiskTarget("disk2") && IsDiskTarget("Disk 12") && IsDiskTarget("\\\\.\\PhysicalDrive3") && IsDiskTarget("//./physicaldrive0"));
    CHECK(!IsDiskTarget("disk") && !IsDiskTarget("disk1234") && !IsDiskTarget("diskette") && !IsDiskTarget("E:"));
    CHECK(NormalizeTarget("e:") == "E:" && NormalizeTarget("Disk 2") == "disk2" && NormalizeTarget("\\\\.\\PHYSICALDRIVE7") == "disk7");
    CHECK(TargetName("disk2") == "Disk 2" && TargetName("E:") == "E:");
    // The drives Windows needs are never offered: the Windows drive and its disk.
    bool windowsRefused = false, diskRefused = false;
    wchar_t win[MAX_PATH] = {};
    GetWindowsDirectoryW(win, MAX_PATH);
    const std::string winDrive = std::string(1, (char)std::toupper(win[0])) + ":";
    for (const DriveInfo& d : ListDrives()) {
        if (!d.disk && d.letter == winDrive) windowsRefused = !d.refusal.empty();
        if (d.disk && d.letters.find(winDrive) != std::string::npos) diskRefused = !d.refusal.empty();
    }
    CHECK(windowsRefused && diskRefused);
#else
    // Linux: block devices only; the device holding / (and its disk) is never offered.
    CHECK(!IsDriveLetter("/dev/null") && !IsDiskTarget("/dev/null") && !IsDiskTarget("E:") && !IsDriveLetter("/tmp"));
    CHECK(Throws([] { NormalizeTarget("/dev/no-such-device"); }));
    struct stat root = {};
    ::stat("/", &root);
    int rootSeen = 0;
    for (const DriveInfo& d : ListDrives()) {
        CHECK(d.letter.rfind("/dev/", 0) == 0);
        struct stat st = {};
        if (::stat(d.letter.c_str(), &st) == 0 && st.st_rdev == root.st_dev) {
            ++rootSeen;
            CHECK(!d.refusal.empty());
        }
        if (!d.disk) CHECK(IsDriveLetter(d.letter));
        else CHECK(IsDiskTarget(d.letter));
    }
    std::printf("    %d drives listed%s\n", (int)ListDrives().size(), rootSeen ? " (the system's refused)" : "");
#endif
    // Bytes 510-511 are never 55 AA (Windows would read a partition table from a whole disk).
    using namespace chaff::volume::detail;
    std::vector<uint8_t> slot0(kSlotSize, 0);
    slot0[kBootSignatureInSlot0] = 0x55;
    slot0[kBootSignatureInSlot0 + 1] = 0xAA;
    CHECK(HasBootSignature(slot0.data()));
    int marked = 0;
    for (int i = 0; i < (g_quick ? 20 : 100); ++i) {
        MemoryStore st(kMinVolumeSize);
        CreateOptions o;
        o.makeRecoveryKey = i % 2 == 0;
        o.skipRandomFill = true;
        Create(st, Pass(kPass), o);
        marked += st.Bytes()[510] == 0x55 && st.Bytes()[511] == 0xAA;
        if (i < 4) {
            // Slot 0 written again by adding and removing keys.
            auto v = Volume::Open(st, Pass(kPass));
            for (int k = 0; k < 47 && v->SlotCount() < 48; ++k) v->AddCredentials({}, Kdf::Argon2id, true);
            CHECK(v->SlotCount() == 48);
            marked += st.Bytes()[510] == 0x55 && st.Bytes()[511] == 0xAA;
        }
    }
    CHECK(marked == 0);
}

static std::string U8(const std::filesystem::path& p)
{
    const auto s = p.u8string();
    return std::string(s.begin(), s.end());
}

static void TestFileStore()
{
    std::printf("Container file\n");
    namespace fs = std::filesystem;
    const fs::path p = fs::temp_directory_path() / ("chaffvault-volume-test-" + std::to_string(g_seed) + ".cvol");
    fs::remove(p);
    {
        auto st = CreateFileStore(U8(p), 20ull << 20);
        CreateOptions o; o.makeRecoveryKey = false;
        Create(*st, Pass(kPass), o);
        CHECK(Throws([&] { CreateFileStore(U8(p), 20ull << 20); }));   // never replaced
    }
    {
        auto st = OpenFileStore(U8(p), false);
        auto v = Volume::Open(*st, Pass(kPass));
        const Attr f = v->Create(kRootIno, "on disk", NodeType::File);
        v->Write(f.ino, 0, reinterpret_cast<const uint8_t*>("persisted"), 9);
    }
    {
        auto st = OpenFileStore(U8(p), true);
        auto v = Volume::Open(*st, Pass(kPass), true);
        char buf[16] = {};
        CHECK(v->Read(v->Resolve("on disk").ino, 0, reinterpret_cast<uint8_t*>(buf), 16) == 9 && std::string(buf) == "persisted");
        CHECK(Throws([&] { v->Create(kRootIno, "x", NodeType::File); }));   // read-only
    }
    fs::remove(p);
}

static std::string ReadAll(Volume& v, const std::string& path)
{
    const Attr a = v.Resolve(path);
    std::string s((size_t)a.size, '\0');
    if (a.size) v.Read(a.ino, 0, reinterpret_cast<uint8_t*>(s.data()), s.size());
    return s;
}

#ifdef _WIN32
// ---- Mounted as a drive: ordinary Windows file calls, then the result checked through the engine.
static std::wstring W(const std::string& s)
{
    std::wstring w(s.size(), L'\0');
    w.resize((size_t)MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), (int)w.size()));
    return w;
}

static bool WriteAll(const std::wstring& path, const void* data, size_t len, DWORD disposition = CREATE_ALWAYS)
{
    const HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, disposition, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const uint8_t* p = static_cast<const uint8_t*>(data);
    bool ok = true;
    while (ok && len) {
        const DWORD chunk = (DWORD)std::min<size_t>(len, 1 << 20);
        DWORD done = 0;
        ok = WriteFile(h, p, chunk, &done, nullptr) && done == chunk;
        p += chunk;
        len -= chunk;
    }
    return CloseHandle(h) && ok;
}

static bool WriteAll(const std::wstring& path, const std::string& s) { return WriteAll(path, s.data(), s.size()); }

static std::string ReadAll(const std::wstring& path)
{
    const HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "<cannot open>";
    LARGE_INTEGER size;
    GetFileSizeEx(h, &size);
    std::string s((size_t)size.QuadPart, '\0');
    size_t at = 0;
    while (at < s.size()) {
        DWORD done = 0;
        if (!ReadFile(h, s.data() + at, (DWORD)std::min<size_t>(s.size() - at, 1 << 20), &done, nullptr) || !done) break;
        at += done;
    }
    CloseHandle(h);
    return at == s.size() ? s : "<short read>";
}

static std::vector<std::wstring> List(const std::wstring& folder)
{
    std::vector<std::wstring> names;
    WIN32_FIND_DATAW fd;
    const HANDLE h = FindFirstFileW((folder + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return names;
    do {
        if (std::wcscmp(fd.cFileName, L".") && std::wcscmp(fd.cFileName, L"..")) names.push_back(fd.cFileName);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return names;
}

// A store over a MemoryStore it does not own (for CreateKeepingFiles' openTarget), which can fail
// every write once this many bytes were written.
class BorrowedStore : public Store {
public:
    BorrowedStore(MemoryStore& m, int64_t failAfterBytes = -1) : m_m(m), m_failAfter(failAfterBytes) {}
    uint64_t Size() const override { return m_m.Size(); }
    void Read(uint64_t pos, uint8_t* out, size_t len) override { m_m.Read(pos, out, len); }
    void Write(uint64_t pos, const uint8_t* data, size_t len) override
    {
        if (m_failAfter >= 0 && (m_written += len) > (uint64_t)m_failAfter) throw Error("Simulated drive failure.");
        m_m.Write(pos, data, len);
    }
    void Flush() override {}
private:
    MemoryStore& m_m;
    int64_t m_failAfter;
    uint64_t m_written = 0;
};

static void TestImport()
{
    std::printf("Copying files in, and drives kept in place\n");
    namespace fs = std::filesystem;
    std::mt19937 rng(g_seed);
    const fs::path base = fs::temp_directory_path() / ("chaffvault-import-test-" + std::to_string(g_seed));
    fs::remove_all(base);
    const fs::path src = base / "drive";
    fs::create_directories(src / "sub" / "deeper");
    fs::create_directories(src / "System Volume Information");   // the system's: left out
    fs::create_directories(src / "empty folder");
    std::map<std::string, std::string> files = {
        { "a.txt", "hello" },
        { "empty.bin", "" },
        { "sub\\b.txt", "in a folder" },
        { "sub\\deeper\\big.bin", "" },
        { "sub\\deeper\\\xC3\xA9t\xC3\xA9.txt", "unicode name" },
    };
    { std::string big(3 * 1024 * 1024 + 123, '\0'); for (auto& c : big) c = (char)rng(); files["sub\\deeper\\big.bin"] = big; }
    for (const auto& [rel, data] : files) {
        std::string r = rel;
        std::replace(r.begin(), r.end(), '\\', '/');
        std::ofstream(src / fs::path(std::u8string(r.begin(), r.end())), std::ios::binary).write(data.data(), (std::streamsize)data.size());
    }
    std::ofstream(src / "System Volume Information" / "x").write("x", 1);
#ifdef _WIN32
    SetFileAttributesW((src / "a.txt").c_str(), FILE_ATTRIBUTE_HIDDEN);
#endif
    auto same = [&](Volume& v) {
        bool ok = true;
        for (const auto& [rel, data] : files) ok = ok && ReadAll(v, rel) == data;
        Attr x;
        ok = ok && !v.TryLookup(kRootIno, "System Volume Information", x);
        ok = ok && v.Resolve("empty folder").type == NodeType::Folder;
        return ok;
    };

    const TreeStats t = MeasureTree(U8(src));
    CHECK(t.files == files.size() && t.folders == 3 && t.problems.empty());
    CHECK(VolumeSizeFor(t) >= kMinVolumeSize);
    {
        MemoryStore s(VolumeSizeFor(t));
        CreateOptions o; o.makeRecoveryKey = false; o.skipRandomFill = true;
        Create(s, Pass(kPass), o);
        auto v = Volume::Open(s, Pass(kPass));
        const TreeStats c = CopyTreeIn(U8(src), *v);
        CHECK(c.files == files.size() && c.bytes == t.bytes);
        CHECK(same(*v));
#ifdef _WIN32
        CHECK((v->Resolve("a.txt").attributes & kAttrHidden) != 0);
#endif
        CHECK(v->Resolve("sub\\b.txt").modified != 0);
        // Into a second volume, as the drive gets it from the temporary copy.
        MemoryStore s2(VolumeSizeFor(t));
        Create(s2, Pass(kPass), o);
        auto v2 = Volume::Open(s2, Pass(kPass));
        CopyVolume(*v, *v2);
        CHECK(same(*v2));
        CHECK(v2->Resolve("sub\\b.txt").modified == v->Resolve("sub\\b.txt").modified);
    }

    const fs::path tmp = base / "temp";
    fs::create_directories(tmp);
    auto stagingLeft = [&] { return !fs::is_empty(tmp); };
    CreateOptions o; o.skipRandomFill = true;
    // Kept in place: the drive becomes a volume holding the files; the temporary copy is gone.
    {
        MemoryStore drive(64ull << 20);
        const KeepFilesResult r = CreateKeepingFiles(U8(src), [&] { return std::make_unique<BorrowedStore>(drive); },
                                                     Pass(kPass), o, NewStagingPath(U8(tmp), "E:"));
        CHECK(!r.created.recoveryKey.empty() && r.copied.files == files.size());
        CHECK(!stagingLeft());
        auto v = Volume::Open(drive, Pass(kPass));
        CHECK(same(*v));
        CHECK(v->Check().empty());
        Credentials rk; rk.recoveryKey = r.created.recoveryKey;
        CHECK(Volume::Open(drive, rk) != nullptr);
    }
    // The drive cannot be opened (files open on it): nothing changed, no temporary copy left.
    {
        CHECK(Throws([&] {
            CreateKeepingFiles(U8(src), []() -> std::unique_ptr<Store> { throw Error("The drive is in use."); },
                               Pass(kPass), o, NewStagingPath(U8(tmp), "E:"));
        }));
        CHECK(!stagingLeft());
    }
    // Too small for its files once a volume: refused before erasing.
    {
        const fs::path full = base / "full drive";
        fs::create_directories(full);
        std::string big(20u << 20, 'x');
        std::ofstream(full / "big.bin", std::ios::binary).write(big.data(), (std::streamsize)big.size());
        MemoryStore drive(kMinVolumeSize + (4u << 20));
        std::vector<uint8_t> before = drive.Bytes();
        bool tooFull = false;
        try {
            CreateKeepingFiles(U8(full), [&] { return std::make_unique<BorrowedStore>(drive); }, Pass(kPass), o,
                               NewStagingPath(U8(tmp), "E:"));
        } catch (const KeepFilesError&) {
        } catch (const Error& e) {
            tooFull = std::string(e.what()).find("too full") != std::string::npos;
        }
        CHECK(tooFull && drive.Bytes() == before && !stagingLeft());
    }
    // The drive fails after it was erased: the temporary copy stays, opens with the passphrase, holds everything.
    {
        MemoryStore drive(64ull << 20);
        const std::string staging = NewStagingPath(U8(tmp), "E:");
        bool kept = false;
        try {
            CreateKeepingFiles(U8(src), [&] { return std::make_unique<BorrowedStore>(drive, 1 << 20); }, Pass(kPass), o, staging);
        } catch (const KeepFilesError& e) {
            kept = e.staging == staging && std::string(e.what()).find(staging) != std::string::npos;
        }
        CHECK(kept && stagingLeft());
        auto st = OpenFileStore(staging, true);
        auto v = Volume::Open(*st, Pass(kPass), true);
        CHECK(same(*v));
    }
    // Cancelled while copying: nothing changed, no temporary copy left.
    {
        fs::remove_all(tmp);
        fs::create_directories(tmp);
        struct CancelSoon : Progress {
            int n = 0;
            void Report(const std::string&, double) override { ++n; }
            bool Cancelled() const override { return n > 3; }
        } cancel;
        MemoryStore drive(64ull << 20);
        std::vector<uint8_t> before = drive.Bytes();
        bool cancelled = false;
        try {
            CreateKeepingFiles(U8(src), [&] { return std::make_unique<BorrowedStore>(drive); }, Pass(kPass), o,
                               NewStagingPath(U8(tmp), "E:"), &cancel);
        } catch (const chaff::Cancelled&) {
            cancelled = true;
        }
        CHECK(cancelled && drive.Bytes() == before && !stagingLeft());
    }
    fs::remove_all(base);
}

#endif

// =============================================================================================
// Deniable volumes
// =============================================================================================
static const char* kDecoy = "decoy lantern meadow copper violin sparrow";
static const char* kOther = "second granite willow puzzle ember canyon";

static std::vector<uint8_t> NewDeniableImage(uint64_t size, uint32_t chaff, std::string* recovery = nullptr)
{
    CreateOptions opt;
    opt.deniable = true;
    opt.decoy.a = kDecoy;
    opt.chaffBlocks = chaff;
    opt.skipRandomFill = true;
    return NewVolumeImage(size, Pass(kPass), recovery, opt);
}

// Pool blocks that differ between two images.
static size_t ChangedBlocks(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b)
{
    size_t n = 0;
    const uint64_t pool = PoolBlocks(a.size());
    for (uint64_t i = 0; i < pool; ++i)
        if (std::memcmp(a.data() + chaff::volume::detail::BlockOffset(i), b.data() + chaff::volume::detail::BlockOffset(i), kBlock) != 0) ++n;
    return n;
}

static void Put(Volume& v, Model& m, const std::string& name, const std::vector<uint8_t>& data)
{
    Attr a;
    if (!v.TryLookup(kRootIno, name, a)) a = v.Create(kRootIno, name, NodeType::File);
    v.Truncate(a.ino, 0);
    v.Write(a.ino, 0, data.data(), data.size());
    ModelEntry e;
    e.name = name;
    e.type = NodeType::File;
    e.data.assign(data.begin(), data.end());
    m.kids[FoldName(name)] = e;
}

static void TestDeniable()
{
    std::printf("Deniable volumes (decoy and hidden)\n");
    chaff::volume::detail::SetCycleMillisecondsForTests(0);
    std::mt19937 rng(g_seed ^ 0xD1CE);
    const uint32_t chaff = kChaffLow;
    std::string recovery;
    MemoryStore s(0);
    s.Bytes() = NewDeniableImage(24ull << 20, chaff, &recovery);

    // The chaff schedule: full for 5 minutes, then a half, a quarter, an eighth; the safe time grows.
    CHECK(ChaffForCycle(256, 0) == 256 && ChaffForCycle(256, 59) == 256 && ChaffForCycle(256, 60) == 128 &&
          ChaffForCycle(256, 179) == 64 && ChaffForCycle(256, 180) == 32 && ChaffForCycle(256, 100000) == 32 &&
          ChaffForCycle(64, 100000) == 32 && ChaffForCycle(64, 60) == 32);
    CHECK(SafeDecoySeconds(1ull << 30, kChaffMedium) > 3600 && SafeDecoySeconds(1ull << 30, kChaffHigh) < SafeDecoySeconds(1ull << 30, kChaffMedium));
    // Refused: too small for the chaff rate; the decoy with the real passwords.
    {
        CreateOptions o;
        o.deniable = true;
        o.decoy.a = kDecoy;
        o.chaffBlocks = kChaffHigh;
        o.skipRandomFill = true;
        MemoryStore t(24ull << 20);
        CHECK(Throws([&] { Create(t, Pass(kPass), o); }));
        o.chaffBlocks = kChaffLow;
        o.decoy.a = kPass;
        CHECK(Throws([&] { Create(t, Pass(kPass), o); }));
    }
    // The decoy: a volume of its own, in deniable mode, showing nothing hidden.
    {
        auto d = Volume::Open(s, Pass(kDecoy));
        const VolumeInfo i = d->Info();
        CHECK(i.deniable && !i.hidden && i.chaffBlocks == chaff);
        CHECK(d->ReadDir(kRootIno).empty());
        CHECK(d->SlotCount() == 1);
        const Attr f = d->Create(kRootIno, "tax 2025.txt", NodeType::File);
        d->Write(f.ino, 0, reinterpret_cast<const uint8_t*>("decoy"), 5);
        d->Commit();
        CHECK(d->Check().empty());
    }
    // The hidden volume: its own files, many cycles (the sweep goes round the pool several times, so
    // its blocks keep moving out of the zone).
    Model model;
    model.type = NodeType::Folder;
    Walker w(g_seed + 77);
    std::string why;
    {
        auto h = Volume::Open(s, Pass(kPass));
        const VolumeInfo i = h->Info();
        CHECK(i.deniable && i.hidden && i.decoyUsedBytes > 0 && i.decoyUsedBytes < i.safeDecoyBytes);   // the decoy was opened first
        CHECK(i.safeDecoyBytes == SafeDecoyBytes(s.Size()));
        CHECK(h->ReadDir(kRootIno).empty());
        CHECK(h->SlotCount() == 2);   // the passphrase and the recovery key
        for (int k = 0; k < (g_quick ? 200 : 800); ++k) {
            w.Step(*h, model);
            if (k % 8 == 7) h->Commit();
        }
        h->Commit();
        CHECK(Same(*h, kRootIno, model, why));
        CHECK(h->Check().empty());
        // A cycle with changes only in the hidden volume writes the anchor slot and the chaff: the same
        // as a cycle of the decoy alone.
        // Long open: the chaff has slowed down (to an eighth after 15 minutes of cycles).
        uint32_t last = h->Info().chaffNow;
        for (int n = 0; n < 400 && h->Info().chaffNow > ChaffForCycle(chaff, UINT64_MAX); ++n) {
            Put(*h, model, "tick", Bytes(100, rng));
            h->Commit();
            CHECK(h->Info().chaffNow <= last);
            last = h->Info().chaffNow;
        }
        CHECK(h->Info().chaffNow == ChaffForCycle(chaff, UINT64_MAX));
        for (int k = 0; k < 12; ++k) {
            const std::vector<uint8_t> before = s.Bytes();
            const uint32_t now = h->Info().chaffNow;
            Put(*h, model, "probe " + std::to_string(k % 4), Bytes(k < 5 ? 1000 + k * 1500 : (size_t)(rng() % 100'000), rng));
            h->Commit();
            const uint64_t changed = ChangedBlocks(before, s.Bytes());
            CHECK(changed > 0 && changed % (now + 1) == 0);   // whole cycles of the same size
            if (changed % (now + 1)) std::printf("    probe %d: %llu blocks changed, cycles of %u\n", k, (unsigned long long)changed, now + 1);
        }
        // Many new files at once (metadata only): saved over several cycles, each of the usual size.
        {
            const std::vector<uint8_t> before = s.Bytes();
            const uint32_t now = h->Info().chaffNow;
            for (int f = 0; f < (g_quick ? 200 : 600); ++f) {
                const std::string name = "many " + std::to_string(f);
                h->Create(kRootIno, name, NodeType::File);
                ModelEntry e;
                e.name = name;
                model.kids[FoldName(name)] = e;
            }
            h->Commit();
            const uint64_t changed = ChangedBlocks(before, s.Bytes());
            CHECK(changed > 0 && changed % (now + 1) == 0);
            if (changed % (now + 1)) std::printf("    many files: %llu blocks changed, cycles of %u\n", (unsigned long long)changed, now + 1);
        }
    }
    {
        auto h = Volume::Open(s, Pass(kPass));
        CHECK(Same(*h, kRootIno, model, why));
        CHECK(h->Info().decoyUsedBytes == 0);
        CHECK(h->Check().empty());
    }
    // Decoy-only use within the limit: hidden files intact; the hidden volume says how much was used.
    {
        auto d = Volume::Open(s, Pass(kDecoy));
        CHECK(ReadAll(*d, "/tax 2025.txt") == "decoy");
        CHECK(d->ReadDir(kRootIno).size() == 1);
        for (int k = 0; k < 6; ++k) {
            const std::vector<uint8_t> data = Bytes(20000, rng);
            const Attr f = d->Create(kRootIno, "photo " + std::to_string(k) + ".jpg", NodeType::File);
            d->Write(f.ino, 0, data.data(), data.size());
            d->Commit();
        }
        CHECK(d->Check().empty());
    }
    {
        auto h = Volume::Open(s, Pass(kPass));
        const VolumeInfo i = h->Info();
        CHECK(i.decoyUsedBytes > 0 && i.decoyUsedBytes < i.safeDecoyBytes);
        CHECK(i.notice.find("safe limit") != std::string::npos);
        CHECK(Same(*h, kRootIno, model, why));
        CHECK(h->Check().empty());
        for (int k = 0; k < 150; ++k) {
            w.Step(*h, model);
            if (k % 8 == 7) h->Commit();
        }
        h->Commit();
        CHECK(Same(*h, kRootIno, model, why));
        CHECK(h->Check().empty());
    }
    {
        auto d = Volume::Open(s, Pass(kDecoy));
        CHECK(d->ReadDir(kRootIno).size() == 7);
        CHECK(d->Check().empty());
    }
    // Other credentials: the recovery key opens the hidden volume; a wrong passphrase nothing.
    {
        Credentials rc;
        rc.recoveryKey = recovery;
        auto h = Volume::Open(s, rc);
        CHECK(h->Info().hidden && Same(*h, kRootIno, model, why));
    }
    CHECK(Throws([&] { Volume::Open(s, Pass("wrong wrong wrong wrong wrong wrong")); }));
    // Hidden key slots: add a set, open with it, remove the first one.
    {
        auto h = Volume::Open(s, Pass(kPass));
        h->AddCredentials(Pass(kOther));
        CHECK(h->SlotCount() == 3);
        h->RemoveCredentials(Pass(kPass));
        CHECK(h->SlotCount() == 2);
    }
    // Public keys and shares on the hidden volume: they open the hidden volume, never the decoy; the
    // decoy's own count does not change; removing them works by key, by private key, and by shares.
    {
        const PrivateKey alice = PrivateKey::Generate("Alice"), bob = PrivateKey::Generate("Bob");
        Credentials asAlice, asBob;
        asAlice.privateKey = &alice;
        asBob.privateKey = &bob;
        std::vector<std::vector<uint8_t>> shares;
        {
            auto h = Volume::Open(s, Pass(kOther));
            h->AddPublicKey(alice.Public());
            CHECK(Throws([&] { h->AddPublicKey(alice.Public()); }));
            h->AddPublicKey(bob.Public());
            shares = h->AddShares(2, 3);
            CHECK(h->PublicKeyCount() == 2 && h->SlotCount() == 5);
        }
        {
            auto h = Volume::Open(s, asAlice);
            CHECK(h->Info().hidden && Same(*h, kRootIno, model, why));
            CHECK(h->PublicKeyCount() == 2);
        }
        {
            Credentials sc;
            sc.shares = { shares[0], shares[2] };
            auto h = Volume::Open(s, sc);
            CHECK(h->Info().hidden && Same(*h, kRootIno, model, why));
        }
        {
            auto d = Volume::Open(s, Pass(kDecoy));
            CHECK(!d->Info().hidden && d->SlotCount() == 1 && d->PublicKeyCount() == 0);
        }
        {
            auto h = Volume::Open(s, Pass(kOther));
            h->RemovePublicKey(alice.Public());
            CHECK(Throws([&] { h->RemovePublicKey(alice.Public()); }));
            h->RemoveCredentials(asBob);
            Credentials sc;
            sc.shares = { shares[1], shares[2] };
            h->RemoveCredentials(sc);
            CHECK(h->PublicKeyCount() == 0 && h->SlotCount() == 2);
            CHECK(Throws([&] { h->RemoveCredentials(asAlice); }));
        }
        CHECK(Throws([&] { Volume::Open(s, asAlice); }));
        CHECK(Throws([&] { Volume::Open(s, asBob); }));
        Credentials sc;
        sc.shares = { shares[0], shares[1] };
        CHECK(Throws([&] { Volume::Open(s, sc); }));
        CHECK(Volume::Open(s, Pass(kOther))->Info().hidden);
    }
    // The decoy, shown while the hidden volume is open: its changes go out in the hidden volume's cycles,
    // the decoy sees them when opened alone, and the safe limit is not used.
    {
        std::mt19937 drng(g_seed ^ 0xD0C);
        const std::vector<uint8_t> letter = Bytes(300'000, drng);
        {
            auto h = Volume::Open(s, Pass(kOther));
            CHECK(Throws([&] { Volume::Open(s, Pass(kDecoy))->DecoyView(); }));   // not a hidden volume
            auto d = h->DecoyView();
            CHECK(!d->Info().hidden && d->Info().deniable);
            const Attr f = d->Create(kRootIno, "shopping list.txt", NodeType::File);
            d->Write(f.ino, 0, letter.data(), letter.size());
            d->Commit();
            const Attr g = h->Create(kRootIno, "hidden note.txt", NodeType::File);
            h->Write(g.ino, 0, letter.data(), 1000);
            ModelEntry e; e.name = "hidden note.txt"; e.data.assign(letter.begin(), letter.begin() + 1000);
            model.kids[FoldName(e.name)] = e;
            d.reset();
            h->Commit();
            CHECK(Same(*h, kRootIno, model, why));
            CHECK(h->Check().empty());
        }
        {
            auto h = Volume::Open(s, Pass(kOther));
            CHECK(h->Info().notice.empty() && h->Info().decoyUsedBytes == 0);   // nothing used of the limit
            CHECK(Same(*h, kRootIno, model, why));
        }
        {
            auto d = Volume::Open(s, Pass(kDecoy), true);
            std::vector<uint8_t> back(letter.size());
            const Attr f = d->Lookup(kRootIno, "shopping list.txt");
            CHECK(f.size == letter.size() && d->Read(f.ino, 0, back.data(), back.size()) == back.size() && back == letter);
            CHECK(d->Check().empty());
        }
    }
    {
        auto h = Volume::Open(s, Pass(kOther));
        CHECK(h->Info().hidden && Same(*h, kRootIno, model, why));
    }
    CHECK(Throws([&] { Volume::Open(s, Pass(kPass)); }));
    {
        auto d = Volume::Open(s, Pass(kDecoy));
        CHECK(!d->Info().hidden && d->SlotCount() == 1);
    }
    if (!why.empty()) std::printf("    %s\n", why.c_str());

    // With the timer: cycles run by themselves, each writing the anchor slot and the chaff.
    {
        MemoryStore t(0);
        t.Bytes() = NewDeniableImage(24ull << 20, chaff);
        chaff::volume::detail::SetCycleMillisecondsForTests(40);
        const std::vector<uint8_t> img0 = t.Bytes();
        {
            auto d = Volume::Open(t, Pass(kDecoy));
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        const size_t c1 = ChangedBlocks(img0, t.Bytes());
        CHECK(c1 > chaff && c1 % (chaff + 1) == 0);
        const std::vector<uint8_t> img1 = t.Bytes();
        const std::vector<uint8_t> data = Bytes(300000, rng);
        {
            auto h = Volume::Open(t, Pass(kPass));
            const Attr f = h->Create(kRootIno, "letter.pdf", NodeType::File);
            h->Write(f.ino, 0, data.data(), data.size());   // waits for cycles to carry it
            h->Commit();
        }
        const size_t c2 = ChangedBlocks(img1, t.Bytes());
        CHECK(c2 > chaff && c2 % (chaff + 1) == 0);
        chaff::volume::detail::SetCycleMillisecondsForTests(0);
        auto h = Volume::Open(t, Pass(kPass));
        CHECK(ReadAll(*h, "/letter.pdf") == std::string(data.begin(), data.end()));
        CHECK(h->Check().empty());
    }

    // Decoy-only use past the limit: the hidden volume says so (or cannot be read any more).
    {
        auto d = Volume::Open(s, Pass(kDecoy));
        for (int k = 0; k < 40; ++k) {
            const Attr f = d->Resolve("/tax 2025.txt");
            d->Write(f.ino, 0, reinterpret_cast<const uint8_t*>("DECOY"), 5);
            d->Commit();
        }
    }
    {
        std::unique_ptr<Volume> h;
        try { h = Volume::Open(s, Pass(kOther)); } catch (const Error&) {}
        CHECK(!h || h->Info().notice.find("beyond") != std::string::npos);
    }
}

static void TestDeniableCrashes()
{
    const int rounds = g_quick ? 20 : 120;
    std::printf("Deniable volumes: crashes during cycles (%d)\n", rounds);
    chaff::volume::detail::SetCycleMillisecondsForTests(0);
    std::mt19937 rng(g_seed ^ 0xDEC0);
    const std::vector<uint8_t> base = NewDeniableImage(48ull << 20, kChaffMedium);
    int landedNew = 0, keptOld = 0, skipped = 0;
    for (int r = 0; r < rounds; ++r) {
        FaultStore fs(base);
        Model model;
        model.type = NodeType::Folder;
        Walker w(g_seed + 5000u + (uint32_t)r);
        Model committed = model;
        bool valid = true;
        {
            auto v = Volume::Open(fs, Pass(kPass));
            for (int i = 0; i < 30; ++i) w.Step(*v, model);
            v->Commit();
            committed = model;
            const uint64_t g = v->Info().generation;
            for (int i = 0; i < 15; ++i) w.Step(*v, model);
            valid = v->Info().generation == g;   // no cycle ran inside the steps
            fs.FailAfter((int64_t)(rng() % 40));
            try { v->Commit(); } catch (const Error&) {}
            fs.FailAfter(-1);
            v->Abandon();
        }
        if (!valid) { ++skipped; continue; }
        MemoryStore crashed(0);
        crashed.Bytes() = fs.CrashImage(rng);
        std::unique_ptr<Volume> v;
        try { v = Volume::Open(crashed, Pass(kPass)); } catch (const Error& e) { std::printf("    open failed: %s\n", e.what()); }
        CHECK(v != nullptr);
        if (!v) continue;
        std::string why;
        const bool isOld = Same(*v, kRootIno, committed, why);
        const bool isNew = !isOld && Same(*v, kRootIno, model, why);
        CHECK(isOld || isNew);
        landedNew += isNew;
        keptOld += isOld;
        const auto problems = v->Check();
        CHECK(problems.empty());
        for (const auto& p : problems) std::printf("    %s\n", p.c_str());
        const Attr f = v->Create(kRootIno, "after-crash", NodeType::File);
        v->Write(f.ino, 0, reinterpret_cast<const uint8_t*>("ok"), 2);
        v->Commit();
        CHECK(v->Check().empty());
        v.reset();
        auto d = Volume::Open(crashed, Pass(kDecoy));
        CHECK(d->Check().empty());
    }
    std::printf("    %d crashes kept the previous cycle, %d the new one (%d rounds skipped)\n", keptOld, landedNew, skipped);
}

// =============================================================================================
// Hostile volumes: someone holding the key (a volume shared through a public key) writes malformed
// inodes, folder listings and links under valid tags. Opening and using such a volume must fail with
// plain errors, never crash, hang, or run out of memory.
// =============================================================================================
static int g_hostileOps = 0;
static void Explore(Volume& v, Ino ino, int depth, std::set<Ino>& seen)
{
    if (depth > 8 || ++g_hostileOps > 3000 || !seen.insert(ino).second) return;
    std::vector<uint8_t> buf(65536);
    for (const DirEntry& e : v.ReadDir(ino)) {
        try {
            const Attr a = v.GetAttr(e.attr.ino);
            Attr b;
            v.TryLookup(ino, e.name, b);
            if (a.type == NodeType::Folder) Explore(v, a.ino, depth + 1, seen);
            else if (a.type == NodeType::Symlink) v.ReadSymlink(a.ino);
            else {
                v.Read(a.ino, 0, buf.data(), buf.size());
                if (a.size > 1) v.Read(a.ino, a.size - 1, buf.data(), 1);
                v.Read(a.ino, ~0ull - 10, buf.data(), 100);
            }
        } catch (const chaff::Error&) {
        }
    }
}

static void TestHostile()
{
    const int rounds = g_quick ? 80 : 400;
    std::printf("Hostile volumes (%d)\n", rounds);
    using namespace chaff::volume::detail;
    std::vector<uint8_t> base;
    std::vector<Ino> inos;
    Ino folder = 0, link = 0;
    {
        MemoryStore s(0);
        s.Bytes() = NewVolumeImage(20ull << 20);
        auto v = Volume::Open(s, Pass(kPass));
        std::mt19937 rng(g_seed);
        const Attr a = v->Create(kRootIno, "a.txt", NodeType::File);
        const std::vector<uint8_t> big = Bytes(300'000, rng);
        v->Write(a.ino, 0, big.data(), big.size());
        const Attr f = v->Create(kRootIno, "folder", NodeType::Folder);
        folder = f.ino;
        for (int i = 0; i < 40; ++i) {
            const Attr x = v->Create(f.ino, "file " + std::to_string(i), NodeType::File);
            v->Write(x.ino, 0, big.data(), 100 + (size_t)i);
            inos.push_back(x.ino);
        }
        const Attr sub = v->Create(f.ino, "sub", NodeType::Folder);
        link = v->CreateSymlink(sub.ino, "link", "../a.txt").ino;
        inos.insert(inos.end(), { kRootIno, a.ino, f.ino, sub.ino, link });
        v.reset();
        base = s.Bytes();
    }
    std::mt19937 rng(g_seed ^ 0xBAD);
    int opened = 0, refused = 0, unexpected = 0;
    for (int r = 0; r < rounds; ++r) {
        MemoryStore s(0);
        s.Bytes() = base;
        const int kind = r % 4;
        try {
            auto v = Volume::Open(s, Pass(kPass));
            if (kind == 0) {   // random bytes of an inode
                const Ino ino = inos[rng() % inos.size()];
                RawInodeForTests(*v, ino, [&](uint8_t* p) {
                    for (int k = 1 + (int)(rng() % 6); k > 0; --k) p[rng() % 256] ^= (uint8_t)(1u << (rng() % 8));
                });
            } else if (kind == 1) {   // chosen fields: type, size, height, parent, the tree root
                const Ino ino = inos[rng() % inos.size()];
                RawInodeForTests(*v, ino, [&](uint8_t* p) {
                    switch (rng() % 6) {
                    case 0: p[0] = (uint8_t)(rng() % 5); break;
                    case 1: for (int i = 0; i < 8; ++i) p[8 + i] = (uint8_t)rng(); break;
                    case 2: p[48] = (uint8_t)(rng() % 12); break;
                    case 3: { const uint64_t par = rng() % 3 ? ino : rng(); std::memcpy(p + 40, &par, 8); break; }
                    case 4: for (int i = 0; i < 16; ++i) p[56 + i] = (uint8_t)rng(); break;
                    default: p[56 + 96] = (uint8_t)rng(); break;   // the key epoch
                    }
                });
            } else if (kind == 2) {   // a folder listing
                const Ino dir = rng() % 2 ? folder : kRootIno;
                std::vector<uint8_t> raw = RawFileDataOfForTests(*v, dir);
                uint64_t size = raw.size();
                switch (rng() % 7) {
                case 0: for (int k = 0; k < 4; ++k) raw[rng() % raw.size()] ^= (uint8_t)rng(); break;
                case 1: raw.resize(rng() % raw.size()); size = raw.size(); break;
                case 2: { const uint32_t n = (uint32_t)rng(); std::memcpy(raw.data() + 4, &n, 4); break; }
                case 3: { const uint16_t n = 0xFFFF; std::memcpy(raw.data() + 8 + 9, &n, 2); break; }
                case 4: { const uint64_t self = dir; std::memcpy(raw.data() + 8, &self, 8); break; }   // a loop
                case 5: { const uint64_t away = rng(); std::memcpy(raw.data() + 8, &away, 8); break; }
                default: size = ((uint64_t)rng() << 20) | 1; break;   // a size its blocks do not hold
                }
                RawFileDataForTests(*v, dir, raw, size);
            } else {   // a link
                std::vector<uint8_t> raw = { '.', '.' };
                RawFileDataForTests(*v, link, raw, rng() % 2 ? (uint64_t)rng() : 3);
            }
        } catch (const chaff::Error&) {
        }
        // Use it: every error must be a plain one.
        try {
            auto v = Volume::Open(s, Pass(kPass));
            ++opened;
            g_hostileOps = 0;
            std::set<Ino> seen;
            try { Explore(*v, kRootIno, 0, seen); } catch (const chaff::Error&) {}
            try { v->Check(); } catch (const chaff::Error&) {}
            try {
                const Attr n = v->Create(kRootIno, "new", NodeType::File);
                v->Write(n.ino, 0, base.data(), 10000);
                v->Rename(kRootIno, "new", folder, "moved", true);
            } catch (const chaff::Error&) {}
            try { v->Remove(kRootIno, "folder"); } catch (const chaff::Error&) {}
            try { v->Commit(); } catch (const chaff::Error&) {}
        } catch (const chaff::Error&) {
            ++refused;
        } catch (const std::exception& e) {
            ++unexpected;
            std::printf("    round %d (kind %d): %s\n", r, kind, e.what());
        }
    }
    CHECK(unexpected == 0);
    std::printf("    %d opened and used, %d refused at open, %d unexpected errors\n", opened, refused, unexpected);
}

// Small caches: clean inodes and folder listings are forgotten between operations and read again.
static void TestSmallCaches()
{
    std::printf("Small inode and folder caches\n");
    chaff::volume::detail::SetCacheLimitsForTests(8, 3);
    MemoryStore s(0);
    s.Bytes() = NewVolumeImage(32ull << 20);
    Model model;
    model.type = NodeType::Folder;
    Walker w(g_seed + 808u);
    std::string why;
    {
        auto v = Volume::Open(s, Pass(kPass));
        for (int i = 0; i < (g_quick ? 300 : 1200); ++i) {
            w.Step(*v, model);
            if (i % 7 == 0) v->Commit();
            if (i % 97 == 0) CHECK(Same(*v, kRootIno, model, why));
        }
        CHECK(Same(*v, kRootIno, model, why));
        CHECK(v->Check().empty());
        v->StartRekey(Pass(kPass));
        while (v->RekeyStep(16)) {}
        CHECK(Same(*v, kRootIno, model, why));
    }
    auto v = Volume::Open(s, Pass(kPass));
    CHECK(Same(*v, kRootIno, model, why) && v->Check().empty());
    if (!why.empty()) std::printf("    %s\n", why.c_str());
    chaff::volume::detail::SetCacheLimitsForTests(50000, 2000);
}

// =============================================================================================
// Re-keying
// =============================================================================================
static int RunRekey(Volume& v, uint64_t budget, int limit = 100000)
{
    int steps = 0;
    while (v.RekeyStep(budget) && ++steps < limit) {}
    return steps;
}

// Pool blocks (4 KiB, after the header area) equal in both images.
static uint64_t SameBlocks(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b)
{
    uint64_t same = 0;
    for (uint64_t o = kHeaderArea; o + kBlock <= a.size() - kHeaderArea; o += kBlock)
        same += std::memcmp(a.data() + o, b.data() + o, kBlock) == 0;
    return same;
}

static void TestRekey()
{
    std::printf("Re-keying\n");
    MemoryStore s(0);
    std::string oldRecovery;
    s.Bytes() = NewVolumeImage(32ull << 20, Pass(kPass), &oldRecovery);
    Model model;
    model.type = NodeType::Folder;
    Walker w(g_seed + 77u);
    {
        auto v = Volume::Open(s, Pass(kPass));
        for (int i = 0; i < 300; ++i) w.Step(*v, model);
        std::mt19937 rng(g_seed);
        const std::vector<uint8_t> big = Bytes(3'000'000, rng);
        const Attr b = v->Create(kRootIno, "big.bin", NodeType::File);
        v->Write(b.ino, 0, big.data(), big.size());
        ModelEntry e; e.name = "big.bin"; e.data.assign(big.begin(), big.end());
        model.kids[FoldName("big.bin")] = e;
        v->AddCredentials(Pass(kOther));
        v->Commit();
        // Free space holding old data: a file written, then removed.
        const Attr gone = v->Create(kRootIno, "gone.bin", NodeType::File);
        v->Write(gone.ino, 0, big.data(), 1'000'000);
        v->Commit();
        v->Remove(kRootIno, "gone.bin");
        v->Commit();
        CHECK(v->SlotCount() == 3);
    }
    const std::vector<uint8_t> before = s.Bytes();
    std::string why;
    std::string newRecovery;
    {
        auto v = Volume::Open(s, Pass(kPass));
        const CipherSuite serpentOnly{ { 2, 0, 0 } };
        // Refusals.
        Credentials rk; rk.recoveryKey = oldRecovery;
        CHECK(Throws([&] { v->StartRekey(rk); }));
        newRecovery = v->StartRekey(Pass(kPass), Kdf::Argon2id, true, &serpentOnly);
        CHECK(!newRecovery.empty() && newRecovery != oldRecovery);
        CHECK(Throws([&] { v->StartRekey(Pass(kPass)); }));        // already under way
        CHECK(v->Info().rekeying);
        CHECK(v->SlotCount() == 2);
        CHECK(Same(*v, kRootIno, model, why));
        // A part, then changes in between, then close in the middle.
        for (int i = 0; i < 5; ++i) v->RekeyStep(64);
        for (int i = 0; i < 40; ++i) w.Step(*v, model);
        v->Commit();
        CHECK(v->Info().rekeying && v->Info().rekeyProgress > 0);
    }
    {
        // Read-only in the middle: both keys read.
        auto v = Volume::Open(s, Pass(kPass), true);
        CHECK(v->Info().rekeying);
        CHECK(Same(*v, kRootIno, model, why));
        CHECK(v->Check().empty());
    }
    {
        auto v = Volume::Open(s, Pass(kPass));
        CHECK(v->Info().rekeying);
        double last = 0;
        bool rising = true;
        while (v->RekeyStep(256)) {
            const double p = v->Info().rekeyProgress;
            rising = rising && p + 1e-9 >= last && p <= 1.0;
            last = p;
            if (std::uniform_int_distribution<int>(0, 3)(w.rng) == 0) { w.Step(*v, model); v->Commit(); }
        }
        CHECK(rising);
        CHECK(!v->Info().rekeying);
        CHECK(!v->RekeyStep());
        CHECK(v->Info().suite == (CipherSuite{ { 2, 0, 0 } }));
        CHECK(Same(*v, kRootIno, model, why));
        CHECK(v->Check().empty());
    }
    const std::vector<uint8_t> after = s.Bytes();
    // Nothing of the old volume is left: every pool block was written again (used ones under the new
    // key, free ones with random bytes).
    CHECK(SameBlocks(before, after) == 0);
    // The old credentials no longer open it; the kept passphrase and the new recovery key do.
    CHECK(Throws([&] { Volume::Open(s, Pass(kOther)); }));
    Credentials oldR; oldR.recoveryKey = oldRecovery;
    CHECK(Throws([&] { Volume::Open(s, oldR); }));
    Credentials newR; newR.recoveryKey = newRecovery;
    CHECK(Volume::Open(s, newR)->Check().empty());
    // An old copy of the header (its slots and root records, under the old key) with today's drive:
    // the old key finds nothing it sealed.
    {
        MemoryStore mix(0);
        mix.Bytes() = after;
        std::memcpy(mix.Bytes().data(), before.data(), kHeaderArea);
        std::memcpy(mix.Bytes().data() + mix.Bytes().size() - kHeaderArea, before.data() + before.size() - kHeaderArea, kHeaderArea);
        bool unreadable = false;
        try {
            auto v = Volume::Open(mix, Pass(kOther), true);
            unreadable = !v->Check().empty();
        } catch (const Error&) {
            unreadable = true;
        }
        CHECK(unreadable);
    }
    // A second re-key (epochs go on), with the same ciphers.
    {
        auto v = Volume::Open(s, Pass(kPass));
        v->StartRekey(Pass(kOther));
        RunRekey(*v, 4096);
        CHECK(!v->Info().rekeying && Same(*v, kRootIno, model, why) && v->Check().empty());
    }
    CHECK(Throws([&] { Volume::Open(s, Pass(kPass)); }));
    CHECK(Volume::Open(s, Pass(kOther))->Check().empty());
    // Deniable volumes: only the hidden volume's key changes, from the hidden volume; the decoy shows no
    // trace (never re-keying, same key, sound); the hidden volume's public keys must be added again.
    {
        chaff::volume::detail::SetCycleMillisecondsForTests(0);
        MemoryStore d(0);
        d.Bytes() = NewDeniableImage(48ull << 20, kChaffLow);
        Model hm;
        hm.type = NodeType::Folder;
        Walker hw(g_seed + 4242u);
        const PrivateKey alice = PrivateKey::Generate("Alice");
        Credentials asAlice;
        asAlice.privateKey = &alice;
        {
            auto v = Volume::Open(d, Pass(kDecoy));
            CHECK(Throws([&] { v->StartRekey(Pass(kDecoy)); }));   // the decoy alone: refused
            const Attr f = v->Create(kRootIno, "decoy.txt", NodeType::File);
            v->Write(f.ino, 0, reinterpret_cast<const uint8_t*>("plain"), 5);
        }
        std::string words;
        {
            auto h = Volume::Open(d, Pass(kPass));
            for (int i = 0; i < 60; ++i) hw.Step(*h, hm);
            h->AddPublicKey(alice.Public());
            h->Commit();
            words = h->StartRekey(Pass(kPass), Kdf::Argon2id, true);
            CHECK(!words.empty() && h->Info().rekeying && h->SlotCount() == 2 && h->PublicKeyCount() == 0);
            for (int k = 0; k < 3; ++k) h->RekeyStep(32);
        }
        {
            // The decoy in the middle: nothing to see, nothing to do.
            auto v = Volume::Open(d, Pass(kDecoy));
            CHECK(!v->Info().rekeying && !v->RekeyStep());
            CHECK(v->Check().empty());
        }
        {
            auto h = Volume::Open(d, Pass(kPass));
            CHECK(h->Info().hidden && h->Info().rekeying);
            CHECK(Same(*h, kRootIno, hm, why));
            int steps = 0;
            while (h->RekeyStep(64) && ++steps < 100000)
                if (steps % 5 == 0) { hw.Step(*h, hm); h->Commit(); }
            CHECK(!h->Info().rekeying);
            CHECK(Same(*h, kRootIno, hm, why));
            CHECK(h->Check().empty());   // every hidden block under the new key (the old one is gone)
        }
        CHECK(Throws([&] { Volume::Open(d, asAlice); }));
        Credentials nr;
        nr.recoveryKey = words;
        {
            auto h = Volume::Open(d, nr);
            CHECK(h->Info().hidden && Same(*h, kRootIno, hm, why) && h->Info().notice.empty());
        }
        {
            auto v = Volume::Open(d, Pass(kDecoy));
            CHECK(!v->Info().hidden && v->Lookup(kRootIno, "decoy.txt").size == 5 && v->Check().empty());
        }
    }
}

// Power cuts while starting a re-key and during its steps: the volume always opens with the kept
// passphrase, holds the last committed contents (or the newer ones), is sound, and the re-key finishes.
static void TestRekeyCrashes()
{
    const int rounds = g_quick ? 12 : 60;
    std::printf("Re-keying: crashes (%d)\n", rounds);
    std::mt19937 rng(g_seed ^ 0x2E4E);
    std::vector<uint8_t> base;
    Model baseModel;
    baseModel.type = NodeType::Folder;
    {
        MemoryStore s(0);
        s.Bytes() = NewVolumeImage(24ull << 20);
        auto v = Volume::Open(s, Pass(kPass));
        Walker w(g_seed + 99u);
        for (int i = 0; i < 150; ++i) w.Step(*v, baseModel);
        v->Commit();
        v.reset();
        base = s.Bytes();
    }
    // Writes made by starting a re-key, so the cuts land inside it.
    int64_t startWrites = 0;
    {
        FaultStore fs(base);
        auto v = Volume::Open(fs, Pass(kPass));
        fs.FailAfter(1'000'000);
        v->StartRekey(Pass(kPass));
        startWrites = fs.Writes();
        fs.FailAfter(-1);
        v->Abandon();
    }
    CHECK(startWrites > 4);
    int duringStart = 0, startedAfter = 0;
    for (int r = 0; r < rounds; ++r) {
        FaultStore fs(base);
        Model model = baseModel, committed = baseModel;
        Walker w(g_seed + 7000u + (uint32_t)r);
        const bool inStart = r % 3 == 0;
        {
            auto v = Volume::Open(fs, Pass(kPass));
            if (inStart) {
                fs.FailAfter((int64_t)(rng() % (uint64_t)(startWrites + 1)));
                try { v->StartRekey(Pass(kPass)); } catch (const Error&) {}
            } else {
                v->StartRekey(Pass(kPass));
                for (int k = (int)(rng() % 6); k > 0; --k) v->RekeyStep(48);
                for (int i = 0; i < 10; ++i) w.Step(*v, model);
                fs.FailAfter((int64_t)(rng() % 40));
                try { while (v->RekeyStep(48)) {} } catch (const Error&) {}
            }
            fs.FailAfter(-1);
            v->Abandon();
        }
        MemoryStore crashed(0);
        crashed.Bytes() = fs.CrashImage(rng);
        std::unique_ptr<Volume> v;
        try { v = Volume::Open(crashed, Pass(kPass)); } catch (const Error& e) { std::printf("    open failed: %s\n", e.what()); }
        CHECK(v != nullptr);
        if (!v) continue;
        std::string why;
        CHECK(Same(*v, kRootIno, committed, why) || Same(*v, kRootIno, model, why));
        const auto problems = v->Check();
        CHECK(problems.empty());
        for (const auto& p : problems) std::printf("    %s\n", p.c_str());
        if (inStart) {
            ++duringStart;
            startedAfter += v->Info().rekeying;
            if (!v->Info().rekeying) v->StartRekey(Pass(kPass));
        }
        RunRekey(*v, 512);
        CHECK(!v->Info().rekeying);
        CHECK(v->Check().empty());
        v.reset();
        CHECK(Volume::Open(crashed, Pass(kPass))->Check().empty());
    }
    std::printf("    %d cuts while starting (%d writes; %d had started), %d during the steps\n", duringStart,
                (int)startWrites, startedAfter, rounds - duringStart);

    // A hidden volume's re-key: cuts while starting it and during its steps.
    chaff::volume::detail::SetCycleMillisecondsForTests(0);
    std::vector<uint8_t> dbase;
    Model hm;
    hm.type = NodeType::Folder;
    {
        MemoryStore st(0);
        st.Bytes() = NewDeniableImage(48ull << 20, kChaffLow);
        auto h = Volume::Open(st, Pass(kPass));
        Walker w(g_seed + 31u);
        for (int i = 0; i < 40; ++i) w.Step(*h, hm);
        h->Commit();
        h.reset();
        dbase = st.Bytes();
    }
    int64_t hiddenStart = 0;
    {
        FaultStore fs(dbase);
        auto h = Volume::Open(fs, Pass(kPass));
        fs.FailAfter(1'000'000);
        h->StartRekey(Pass(kPass));
        hiddenStart = fs.Writes();
        fs.FailAfter(-1);
        h->Abandon();
    }
    const int hrounds = g_quick ? 8 : 30;
    int hStarted = 0;
    for (int r = 0; r < hrounds; ++r) {
        FaultStore fs(dbase);
        const bool inStart = r % 2 == 0;
        {
            auto h = Volume::Open(fs, Pass(kPass));
            if (inStart) {
                fs.FailAfter((int64_t)(rng() % (uint64_t)(hiddenStart + 1)));
                try { h->StartRekey(Pass(kPass)); } catch (const Error&) {}
            } else {
                h->StartRekey(Pass(kPass));
                for (int k = (int)(rng() % 4); k > 0; --k) h->RekeyStep(32);
                fs.FailAfter((int64_t)(rng() % 60));
                try { while (h->RekeyStep(32)) {} } catch (const Error&) {}
            }
            fs.FailAfter(-1);
            h->Abandon();
        }
        MemoryStore crashed(0);
        crashed.Bytes() = fs.CrashImage(rng);
        std::unique_ptr<Volume> h;
        try { h = Volume::Open(crashed, Pass(kPass)); } catch (const Error& e) { std::printf("    hidden open failed: %s\n", e.what()); }
        CHECK(h != nullptr && h->Info().hidden);
        if (!h) continue;
        std::string why;
        CHECK(Same(*h, kRootIno, hm, why));
        CHECK(h->Check().empty());
        hStarted += h->Info().rekeying;
        if (!h->Info().rekeying) h->StartRekey(Pass(kPass));
        RunRekey(*h, 64);
        CHECK(!h->Info().rekeying && h->Check().empty() && Same(*h, kRootIno, hm, why));
        h.reset();
        CHECK(Volume::Open(crashed, Pass(kDecoy))->Check().empty());
        CHECK(Volume::Open(crashed, Pass(kPass))->Info().hidden);
    }
    std::printf("    hidden volume: %d cuts (%d writes to start; %d had started)\n", hrounds, (int)hiddenStart, hStarted);
}

#ifdef _WIN32
static void TestMount()
{
    std::printf("Mounted as a drive (WinFsp)\n");
    const std::string why = Mount::Unavailable();
    if (!why.empty()) {
        std::printf("    skipped: %s\n", why.c_str());
        return;
    }
    MemoryStore s(0);
    CreateOptions co;
    co.label = "Test vault";
    s.Bytes() = NewVolumeImage(64ull << 20, Pass(kPass), nullptr, co);
    std::mt19937 rng(g_seed);
    const std::vector<uint8_t> big = Bytes(20'000'000, rng);
    const std::string text = "hello from Windows";
    std::wstring root;
    {
        auto v = Volume::Open(s, Pass(kPass));
        Mount mnt(*v, "", false);
        root = W(mnt.Where()) + L"\\";
        std::printf("    at %s\n", mnt.Where().c_str());
        CHECK(mnt.Where().size() == 2 && mnt.Where()[1] == ':');

        ULARGE_INTEGER avail{}, total{};
        CHECK(GetDiskFreeSpaceExW(root.c_str(), &avail, &total, nullptr) && total.QuadPart == v->Info().totalBytes);
        wchar_t label[64] = {}, fsName[64] = {};
        CHECK(GetVolumeInformationW(root.c_str(), label, 64, nullptr, nullptr, nullptr, fsName, 64));
        CHECK(std::wstring(label) == L"Test vault" && std::wstring(fsName) == L"ChaffVault");

        // Folders, files, any case, names kept as typed.
        CHECK(CreateDirectoryW((root + L"Docs").c_str(), nullptr));
        CHECK(!CreateDirectoryW((root + L"DOCS").c_str(), nullptr) && GetLastError() == ERROR_ALREADY_EXISTS);
        CHECK(WriteAll(root + L"Docs\\Note.txt", text));
        CHECK(ReadAll(root + L"docs\\NOTE.TXT") == text);
        CHECK(List(root + L"Docs") == std::vector<std::wstring>{ L"Note.txt" });
        CHECK(WriteAll(root + L"Docs\\Déjà vu Ω.txt", "unicode"));
        CHECK(ReadAll(root + L"docs\\DÉJÀ VU ω.TXT") == "unicode");
        CHECK(GetFileAttributesW((root + L"Missing\\x.txt").c_str()) == INVALID_FILE_ATTRIBUTES &&
              GetLastError() == ERROR_PATH_NOT_FOUND);

        // A large file, read back whole.
        CHECK(WriteAll(root + L"big.bin", big.data(), big.size()));
        const std::string back = ReadAll(root + L"big.bin");
        CHECK(back.size() == big.size() && std::memcmp(back.data(), big.data(), big.size()) == 0);

        // Open files are listed, with their program, until it closes them.
        {
            const std::string bigPath = mnt.Where() + "\\big.bin";
            auto listed = [&] {
                for (const Mount::OpenFile& f : mnt.OpenFiles())
                    if (!f.folder && f.path == bigPath) return f;
                return Mount::OpenFile{};
            };
            const HANDLE h = CreateFileW((root + L"big.bin").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
            const Mount::OpenFile f = listed();
            CHECK(h != INVALID_HANDLE_VALUE && f.path == bigPath && f.pid == GetCurrentProcessId() &&
                  _stricmp(f.program.c_str(), "VolumeTests.exe") == 0);
            CloseHandle(h);
            bool gone = false;
            for (int i = 0; i < 100 && !gone; ++i) {
                gone = listed().path.empty();
                if (!gone) Sleep(20);
            }
            CHECK(gone);
        }

        // Append, truncate, overwrite.
        {
            const HANDLE h = CreateFileW((root + L"Docs\\Note.txt").c_str(), FILE_APPEND_DATA, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            DWORD done = 0;
            CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "!!", 2, &done, nullptr) && done == 2);
            CloseHandle(h);
        }
        CHECK(ReadAll(root + L"Docs\\Note.txt") == text + "!!");
        {
            const HANDLE h = CreateFileW((root + L"big.bin").c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            LARGE_INTEGER at;
            at.QuadPart = 5000;
            CHECK(h != INVALID_HANDLE_VALUE && SetFilePointerEx(h, at, nullptr, FILE_BEGIN) && SetEndOfFile(h));
            CloseHandle(h);
        }
        CHECK(ReadAll(root + L"big.bin") == std::string(big.begin(), big.begin() + 5000));
        CHECK(WriteAll(root + L"big.bin", "small"));
        CHECK(ReadAll(root + L"big.bin") == "small");
        CHECK(WriteAll(root + L"big.bin", big.data(), big.size()));

        // Rename, move, replace, delete.
        CHECK(MoveFileExW((root + L"Docs\\Note.txt").c_str(), (root + L"Moved.txt").c_str(), 0));
        CHECK(GetFileAttributesW((root + L"Docs\\Note.txt").c_str()) == INVALID_FILE_ATTRIBUTES);
        CHECK(WriteAll(root + L"other.txt", "x"));
        CHECK(!MoveFileExW((root + L"Moved.txt").c_str(), (root + L"other.txt").c_str(), 0));
        CHECK(MoveFileExW((root + L"Moved.txt").c_str(), (root + L"other.txt").c_str(), MOVEFILE_REPLACE_EXISTING));
        CHECK(ReadAll(root + L"other.txt") == text + "!!");
        CHECK(MoveFileExW((root + L"other.txt").c_str(), (root + L"OTHER.txt").c_str(), 0));      // case only
        CHECK(List(root) == (std::vector<std::wstring>{ L"big.bin", L"Docs", L"OTHER.txt" }));   // any case, like NTFS
        CHECK(DeleteFileW((root + L"other.txt").c_str()));
        CHECK(!RemoveDirectoryW((root + L"Docs").c_str()) && GetLastError() == ERROR_DIR_NOT_EMPTY);
        CHECK(CreateDirectoryW((root + L"Empty").c_str(), nullptr) && RemoveDirectoryW((root + L"Empty").c_str()));
        CHECK(MoveFileExW((root + L"Docs").c_str(), (root + L"Papers").c_str(), 0));               // a folder

        // A folder too long for one listing call: every name once, in order.
        CHECK(CreateDirectoryW((root + L"Many").c_str(), nullptr));
        std::vector<std::wstring> made;
        for (int i = 0; i < 2000; ++i) {
            wchar_t nm[64];
            swprintf_s(nm, L"File number %04d with a longer name.txt", i);
            made.push_back(nm);
            CHECK(WriteAll(root + L"Many\\" + nm, ""));
        }
        CHECK(List(root + L"Many") == made);
        for (int i = 0; i < 2000; ++i) DeleteFileW((root + L"Many\\" + made[(size_t)i]).c_str());
        CHECK(List(root + L"Many").empty() && RemoveDirectoryW((root + L"Many").c_str()));

        // Attributes and times.
        CHECK(SetFileAttributesW((root + L"Papers\\Déjà vu Ω.txt").c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_READONLY));
        const DWORD at = GetFileAttributesW((root + L"Papers\\Déjà vu Ω.txt").c_str());
        CHECK(at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_HIDDEN) && (at & FILE_ATTRIBUTE_READONLY));
        CHECK(!DeleteFileW((root + L"Papers\\Déjà vu Ω.txt").c_str()));                        // read-only
        {
            const HANDLE h = CreateFileW((root + L"big.bin").c_str(), FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES, 0, nullptr,
                                         OPEN_EXISTING, 0, nullptr);
            FILETIME ft;
            ft.dwLowDateTime = 0x12345678;
            ft.dwHighDateTime = 0x01D00000;   // 2014
            FILETIME c{}, a{}, w{};
            CHECK(h != INVALID_HANDLE_VALUE && SetFileTime(h, nullptr, nullptr, &ft) && GetFileTime(h, &c, &a, &w));
            CHECK(w.dwLowDateTime == ft.dwLowDateTime && w.dwHighDateTime == ft.dwHighDateTime);
            CloseHandle(h);
        }
        mnt.Stop();
        CHECK(GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES);   // the drive is gone
    }
    {
        // What Windows wrote, read through the engine.
        auto v = Volume::Open(s, Pass(kPass));
        const Attr b = v->Resolve("big.bin");
        std::vector<uint8_t> got(big.size());
        CHECK(b.size == big.size() && v->Read(b.ino, 0, got.data(), got.size()) == big.size() && got == big);
        CHECK(b.modified == ((uint64_t)0x01D00000 << 32 | 0x12345678));
        const Attr n = v->Resolve("Papers/déjà vu ω.txt");
        CHECK((n.attributes & (kAttrHidden | kAttrReadOnly)) == (kAttrHidden | kAttrReadOnly));
        CHECK(v->ReadDir(kRootIno).size() == 2);
        CHECK(v->Check().empty());
    }
    {
        // Read-only: everything reads, nothing changes.
        auto v = Volume::Open(s, Pass(kPass), true);
        Mount mnt(*v, "", true);
        root = W(mnt.Where()) + L"\\";
        CHECK(ReadAll(root + L"Papers\\Déjà vu Ω.txt") == "unicode");
        CHECK(!CreateDirectoryW((root + L"New").c_str(), nullptr));
        CHECK(!WriteAll(root + L"big.bin", "no"));
        mnt.Stop();
    }
}
#else
// Linux: the same through FUSE, with POSIX calls.
static bool PosixWrite(const std::string& path, const void* data, size_t n, int flags = O_WRONLY | O_CREAT | O_TRUNC)
{
    const int fd = ::open(path.c_str(), flags, 0644);
    if (fd < 0) return false;
    const uint8_t* p = static_cast<const uint8_t*>(data);
    size_t done = 0;
    while (done < n) {
        const ssize_t w = ::write(fd, p + done, n - done);
        if (w <= 0) break;
        done += (size_t)w;
    }
    return ::close(fd) == 0 && done == n;
}

static bool PosixWrite(const std::string& path, const std::string& s, int flags = O_WRONLY | O_CREAT | O_TRUNC)
{
    return PosixWrite(path, s.data(), s.size(), flags);
}

static std::string PosixRead(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) return "<missing>";
    return std::string(std::istreambuf_iterator<char>(f), {});
}

static std::vector<std::string> PosixList(const std::string& dir)
{
    std::vector<std::string> out;
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec)) out.push_back(e.path().filename().string());
    std::sort(out.begin(), out.end());
    return out;
}

static void TestMount()
{
    namespace fs = std::filesystem;
    std::printf("Mounted as a folder (FUSE)\n");
    const std::string why = Mount::Unavailable();
    if (!why.empty()) {
        std::printf("    skipped: %s\n", why.c_str());
        return;
    }
    MemoryStore s(0);
    CreateOptions co;
    co.label = "Test vault";
    s.Bytes() = NewVolumeImage(64ull << 20, Pass(kPass), nullptr, co);
    std::mt19937 rng(g_seed);
    const std::vector<uint8_t> big = Bytes(20'000'000, rng);
    const std::string text = "hello from Linux";
    const fs::path base = fs::temp_directory_path() / ("chaffvault-mount-test-" + std::to_string(g_seed));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base);
    const std::string dir = (base / "mnt").string();
    const uint64_t when = 130000000000000000ull;   // 2012, in the units of Attr
    {
        auto v = Volume::Open(s, Pass(kPass));
        Mount mnt(*v, dir, false);
        std::printf("    at %s\n", mnt.Where().c_str());
        CHECK(mnt.Where() == dir);
        const std::string root = dir + "/";

        struct statvfs sv{};
        CHECK(::statvfs(dir.c_str(), &sv) == 0 && (uint64_t)sv.f_blocks * sv.f_frsize == v->Info().totalBytes / kBlock * kBlock);

        // Folders, files, any case, names kept as typed.
        CHECK(::mkdir((root + "Docs").c_str(), 0755) == 0);
        CHECK(::mkdir((root + "DOCS").c_str(), 0755) != 0 && errno == EEXIST);
        CHECK(PosixWrite(root + "Docs/Note.txt", text));
        CHECK(PosixRead(root + "docs/NOTE.TXT") == text);
        CHECK(PosixList(root + "Docs") == std::vector<std::string>{ "Note.txt" });
        CHECK(PosixWrite(root + "Docs/Déjà vu Ω.txt", "unicode"));
        CHECK(PosixRead(root + "docs/DÉJÀ VU ω.TXT") == "unicode");
        CHECK(::access((root + "Missing/x.txt").c_str(), F_OK) != 0 && errno == ENOENT);

        // A large file, read back whole.
        CHECK(PosixWrite(root + "big.bin", big.data(), big.size()));
        const std::string back = PosixRead(root + "big.bin");
        CHECK(back.size() == big.size() && std::memcmp(back.data(), big.data(), big.size()) == 0);

        // Open files are listed, with their program, until it closes them.
        {
            const std::string bigPath = root + "big.bin";
            auto listed = [&] {
                for (const Mount::OpenFile& f : mnt.OpenFiles())
                    if (!f.folder && f.path == bigPath) return f;
                return Mount::OpenFile{};
            };
            const int fd = ::open(bigPath.c_str(), O_RDONLY);
            const Mount::OpenFile f = listed();
            CHECK(fd >= 0 && f.path == bigPath && f.pid == (uint32_t)::getpid() && f.program == "VolumeTests");
            ::close(fd);
            bool gone = false;
            for (int i = 0; i < 100 && !gone; ++i) {
                gone = listed().path.empty();
                if (!gone) std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            CHECK(gone);
        }

        // Append, truncate, overwrite.
        CHECK(PosixWrite(root + "Docs/Note.txt", std::string("!!"), O_WRONLY | O_APPEND));
        CHECK(PosixRead(root + "Docs/Note.txt") == text + "!!");
        CHECK(::truncate((root + "big.bin").c_str(), 5000) == 0);
        CHECK(PosixRead(root + "big.bin") == std::string(big.begin(), big.begin() + 5000));
        CHECK(PosixWrite(root + "big.bin", "small"));
        CHECK(PosixRead(root + "big.bin") == "small");
        CHECK(PosixWrite(root + "big.bin", big.data(), big.size()));

        // Rename, move, replace, delete.
        CHECK(::rename((root + "Docs/Note.txt").c_str(), (root + "Moved.txt").c_str()) == 0);
        CHECK(::access((root + "Docs/Note.txt").c_str(), F_OK) != 0);
        CHECK(PosixWrite(root + "other.txt", "x"));
        CHECK(::rename((root + "Moved.txt").c_str(), (root + "other.txt").c_str()) == 0);   // replaces, as POSIX does
        CHECK(PosixRead(root + "other.txt") == text + "!!");
        CHECK(::rename((root + "other.txt").c_str(), (root + "OTHER.txt").c_str()) == 0);   // case only
        CHECK(PosixList(dir) == (std::vector<std::string>{ "Docs", "OTHER.txt", "big.bin" }));
        CHECK(::unlink((root + "other.txt").c_str()) == 0);
        CHECK(::rmdir((root + "Docs").c_str()) != 0 && errno == ENOTEMPTY);
        CHECK(::unlink((root + "Docs").c_str()) != 0 && errno == EISDIR);
        CHECK(::mkdir((root + "Empty").c_str(), 0755) == 0 && ::rmdir((root + "Empty").c_str()) == 0);
        CHECK(::rename((root + "Docs").c_str(), (root + "Papers").c_str()) == 0);   // a folder

        // A folder with many entries: every name once.
        CHECK(::mkdir((root + "Many").c_str(), 0755) == 0);
        std::vector<std::string> made;
        for (int i = 0; i < 2000; ++i) {
            char nm[64];
            std::snprintf(nm, sizeof(nm), "File number %04d with a longer name.txt", i);
            made.push_back(nm);
            CHECK(PosixWrite(root + "Many/" + nm, ""));
        }
        std::sort(made.begin(), made.end());
        CHECK(PosixList(root + "Many") == made);
        for (const std::string& nm : made) ::unlink((root + "Many/" + nm).c_str());
        CHECK(PosixList(root + "Many").empty() && ::rmdir((root + "Many").c_str()) == 0);

        // Permissions, links, times.
        struct stat st{};
        CHECK(::chmod((root + "Papers/Déjà vu Ω.txt").c_str(), 0600) == 0);
        CHECK(::stat((root + "Papers/Déjà vu Ω.txt").c_str(), &st) == 0 && (st.st_mode & 07777) == 0600 &&
              S_ISREG(st.st_mode) && st.st_uid == ::getuid());
        CHECK(::symlink("Papers/Déjà vu Ω.txt", (root + "link").c_str()) == 0);
        char target[256] = {};
        CHECK(::readlink((root + "link").c_str(), target, sizeof(target) - 1) > 0 && std::string(target) == "Papers/Déjà vu Ω.txt");
        CHECK(PosixRead(root + "link") == "unicode");
        CHECK(::unlink((root + "link").c_str()) == 0);
        timespec times[2] = {};
        times[0].tv_nsec = UTIME_OMIT;
        times[1].tv_sec = (time_t)((when - 116444736000000000ull) / 10000000);
        CHECK(::utimensat(AT_FDCWD, (root + "big.bin").c_str(), times, 0) == 0);
        CHECK(::stat((root + "big.bin").c_str(), &st) == 0 && st.st_mtim.tv_sec == times[1].tv_sec);
        mnt.Stop();
        CHECK(!fs::exists(dir));   // the folder made for the mount is gone
    }
    {
        // What Linux wrote, read through the engine.
        auto v = Volume::Open(s, Pass(kPass));
        const Attr b = v->Resolve("big.bin");
        std::vector<uint8_t> got(big.size());
        CHECK(b.size == big.size() && v->Read(b.ino, 0, got.data(), got.size()) == big.size() && got == big);
        CHECK(b.modified == when);
        const Attr n = v->Resolve("Papers/déjà vu ω.txt");
        CHECK(n.mode == 0600);
        CHECK(v->ReadDir(kRootIno).size() == 2);
        CHECK(v->Check().empty());
    }
    {
        // Read-only: everything reads, nothing changes.
        auto v = Volume::Open(s, Pass(kPass), true);
        Mount mnt(*v, dir, true);
        const std::string root = dir + "/";
        CHECK(PosixRead(root + "Papers/Déjà vu Ω.txt") == "unicode");
        CHECK(::mkdir((root + "New").c_str(), 0755) != 0 && errno == EROFS);
        CHECK(!PosixWrite(root + "big.bin", "no"));
        mnt.Stop();
    }
    fs::remove_all(base, ec);
}
#endif

static void Speed()
{
    std::printf("Speed (memory store, AES + Serpent + XChaCha20)\n");
    MemoryStore s(0);
    s.Bytes() = NewVolumeImage(160ull << 20);
    auto v = Volume::Open(s, Pass(kPass));
    std::vector<uint8_t> chunk(1 << 20, 3);
    const Attr f = v->Create(kRootIno, "speed", NodeType::File);
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 64; ++i) v->Write(f.ino, (uint64_t)i << 20, chunk.data(), chunk.size());
    v->Commit();
    auto t1 = std::chrono::steady_clock::now();
    v.reset();
    v = Volume::Open(s, Pass(kPass));
    auto t2 = std::chrono::steady_clock::now();
    for (int i = 0; i < 64; ++i) v->Read(v->Resolve("speed").ino, (uint64_t)i << 20, chunk.data(), chunk.size());
    auto t3 = std::chrono::steady_clock::now();
    const double w = std::chrono::duration<double>(t1 - t0).count(), r = std::chrono::duration<double>(t3 - t2).count();
    std::printf("    write %.0f MB/s, read %.0f MB/s (up to %u threads)\n", 64 / w * 1.048576, 64 / r * 1.048576,
                std::clamp(std::thread::hardware_concurrency(), 1u, 8u));
}

int main(int argc, char** argv)
{
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--quick")) g_quick = true;
        else if (!std::strcmp(argv[i], "--seed") && i + 1 < argc) g_seed = (uint32_t)std::strtoul(argv[++i], nullptr, 10);
    }
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif
    chaff::detail::g_fastKdfForTests = true;
    std::setvbuf(stdout, nullptr, _IONBF, 0);   // progress shows at once, also through a pipe (CI)
    std::printf("VolumeTests (seed %u%s)\n", g_seed, g_quick ? ", quick" : "");
    try {
        TestNames();
        TestCrypto();
        TestCreateOpen();
        TestBasics();
        TestSlots();
        TestPublicKeys();
        TestShares();
        TestModel();
        TestCrashes();
        TestTamper();
        TestFull();
        TestFileStore();
        TestSectors();
        TestWinFspVersion();
        TestFill();
        TestQuickCreate();
        TestTargets();
        TestSplitStore();
#ifdef _WIN32
        TestImport();
#endif
        TestDeniable();
        TestDeniableCrashes();
        TestHostile();
        TestSmallCaches();
        TestRekey();
        TestRekeyCrashes();
        TestMount();
        Speed();
    } catch (const std::exception& e) {
        ++g_failures;
        std::printf("  EXCEPTION: %s\n", e.what());
    }
    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
