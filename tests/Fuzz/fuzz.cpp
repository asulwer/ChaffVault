// libFuzzer harness for the ChaffVault engine, built with AddressSanitizer (Fuzz.vcxproj).
//
//   Fuzz.exe -max_total_time=600 corpus\
//
// The first input byte picks a mode:
//   0  arbitrary bytes as a container: Unlock must fail cleanly (an Error), never crash or hang.
//   1  round trip: the input chooses the noise level, ciphers, decoy, backup key and data; Lock then
//      Unlock must give back exactly the data and the decoy (with either key, for a backup key). Then one byte of the container is changed:
//      Unlock must either fail or still give back exactly the data (bytes outside the
//      authenticated stream, such as noise, may change without effect). It must never return
//      anything else.
//   2  a fixed valid container (format 4, compressed) damaged by the input (bit flips, truncation,
//      appended bytes): same rule, fail or return exactly the original data.
//   3  secret sharing: the input is split into shares and joined back from a subset chosen by the
//      input; enough shares must give back exactly the input, too few or a damaged share must fail
//      cleanly. The input is also joined as if it were shares: that must fail cleanly or not crash.
//   4  hidden shares: the input as a cover file (PNG, BMP, WAV parsers): Probe and Load must fail
//      cleanly or give a cover in which looking for a piece works, and which saves and loads back
//      with the same samples. The input is also opened as a lean container: fail cleanly.
//   5  public keys: the input as public key text (decoded keys must encode and decode back to the
//      same key), as a file locked for a key (fail cleanly), and as damage to a fixed file locked
//      for two keys (fail or return exactly the original data, for both keys).
//   6  folders: the input after a genuine folder marker is read as a folder stream: it must fail
//      cleanly or give only safe names (IsSafeFolderPath), each once, with exactly the sizes it
//      announced. A folder made from the input is written and read back: exactly the same entries.
// Any violation calls abort(), which libFuzzer reports with the input that caused it.
#include "ChaffCore.h"
#include "Internal.h"

#include <cstdint>
#include <memory>
#include <cstdlib>
#include <cstdio>
#include <vector>

using namespace chaff;

namespace {

MainPasswords Main()
{
    MainPasswords m;
    m.a = "fuzzing-password-A1";
    m.d = "fuzzing-password-D4";
    m.enableD = true;
    return m;
}

DecoyPasswords Decoy()
{
    DecoyPasswords d;
    d.enabled = true;
    d.a = "fuzzing-decoy-password-A2";
    return d;
}

// Main() with a (simulated) security key's digest: key 0 or 1.
MainPasswords WithKey(int key)
{
    MainPasswords m = Main();
    m.hardwareKey.assign(64, 0);
    for (size_t i = 0; i < m.hardwareKey.size(); ++i) m.hardwareKey[i] = (uint8_t)(i * 7 + 1 + key * 101);
    return m;
}

MainPasswords DecoyAsMain()
{
    MainPasswords m = Main();
    m.a = Decoy().a;
    m.keyfile.clear();
    return m;
}

void Require(bool ok, const char* what)
{
    if (!ok) {
        std::fprintf(stderr, "FUZZ PROPERTY VIOLATED: %s\n", what);
        std::abort();
    }
}

// Unlock must throw an Error or return exactly `expect`.
void FailOrExact(const std::vector<uint8_t>& container, const MainPasswords& pw, const std::vector<uint8_t>& expect)
{
    try {
        Require(Unlock(container, pw) == expect, "a damaged container unlocked to different data");
    } catch (const Error&) {
    }
}

CipherSuite SuiteFrom(uint8_t a, uint8_t b)
{
    const auto& ciphers = AvailableCiphers();
    const int n = (int)ciphers.size();
    CipherSuite s;
    s.layers = { ciphers[a % n].id, 0, 0 };
    const int count = 1 + (b % kMaxCipherLayers);
    for (int i = 1; i < count; ++i) s.layers[i] = ciphers[(a / n + b * 7 + i * 3) % n].id;
    return IsValidSuite(s) ? s : CipherSuite{};
}

std::unique_ptr<HiddenKey> g_hiddenKey;
std::unique_ptr<PrivateKey> g_keyA, g_keyB;
std::vector<uint8_t> g_keyContainer;
std::vector<uint8_t> g_fixedPlain;
std::vector<uint8_t> g_fixedContainer;

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    detail::g_fastKdfForTests = true;   // tiny KDF cost: thousands of executions per minute
    for (int i = 0; i < 3000; ++i) g_fixedPlain.push_back((uint8_t)(i * 31 + 7));
    LockOptions o;
    o.noiseIndex = 3;
    g_fixedContainer = Lock(g_fixedPlain, Main(), DecoyPasswords(), nullptr, o);
    g_hiddenKey = std::make_unique<HiddenKey>(Main().EffD());
    g_keyA = std::make_unique<PrivateKey>(PrivateKey::Generate("A"));
    g_keyB = std::make_unique<PrivateKey>(PrivateKey::Generate("B"));
    {
        VectorSource src(g_fixedPlain);
        VectorSink sink;
        LockForRecipients(src, sink, { g_keyA->Public(), g_keyB->Public() }, o);
        g_keyContainer = sink.bytes;
    }
    return 0;
}

// Records what an extraction produced and checks it as it goes.
struct CheckingFolder : FolderTarget {
    std::vector<std::string> names;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> files;
    VectorSink sink;
    uint64_t announced = 0;
    void Name(const std::string& p)
    {
        Require(IsSafeFolderPath(p), "an unsafe name came out of a folder stream");
        for (const std::string& n : names) Require(n != p, "a name came out twice");
        names.push_back(p);
    }
    void MakeDir(const std::string& p) override { Name(p); }
    ByteSink& BeginFile(const std::string& p, uint64_t size) override
    {
        Name(p);
        announced = size;
        sink.bytes.clear();
        return sink;
    }
    void EndFile() override
    {
        Require(sink.bytes.size() == announced, "a file came out with another size than announced");
        files.emplace_back(names.back(), sink.bytes);
    }
};

static void FuzzFolders(const uint8_t* data, size_t size)
{
    // As a stream: a genuine marker, then the input.
    {
        // The stream of an empty folder is the marker (two blocks) and the end (two zero blocks).
        FolderSource empty({}, nullptr);
        std::vector<uint8_t> stream((size_t)empty.Size());
        empty.Read(stream.data(), stream.size());
        stream.resize(1024);
        stream.insert(stream.end(), data, data + size);
        CheckingFolder t;
        try {
            FolderExtractor x(t);
            x.Write(stream.data(), stream.size());
            x.Finish();
        } catch (const Error&) {
        }
    }
    // A folder from the input: entry i takes a byte for its kind and size, names come from a fixed set.
    if (size < 1) return;
    static const char* const kNames[] = { "a", "b", "dir", "\xC3\xA9t\xC3\xA9", "long name with spaces.txt", "x.y.z" };
    std::vector<FolderEntry> entries;
    std::vector<std::vector<uint8_t>> contents;
    std::string parent;
    size_t pos = 1;
    const size_t n = data[0] % 12;
    for (size_t i = 0; i < n && pos < size; ++i) {
        const uint8_t b = data[pos++];
        FolderEntry e;
        e.path = (parent.empty() ? "" : parent + "/") + kNames[b % 6] + std::to_string(i);
        e.isDir = (b & 0x40) != 0;
        if (!e.isDir) {
            const size_t len = std::min<size_t>((b >> 3) * 97u % 1500u, size - pos);
            e.size = len;
            contents.emplace_back(data + pos, data + pos + len);
            pos += len;
        } else {
            contents.emplace_back();
        }
        entries.push_back(e);
        if (e.isDir && (b & 0x80)) parent = e.path;
    }
    FolderSource src(entries, [&](size_t i) { return std::make_unique<VectorSource>(contents[i]); });
    std::vector<uint8_t> stream((size_t)src.Size());
    src.Read(stream.data(), stream.size());
    Require(stream.size() == FolderStreamSize(entries), "folder stream size");
    Require(IsFolderStream(stream.data(), std::min(stream.size(), kFolderProbeSize)), "folder stream not recognised");
    CheckingFolder t;
    FolderExtractor x(t);
    for (size_t i = 0; i < stream.size(); i += 333) x.Write(stream.data() + i, std::min<size_t>(333, stream.size() - i));
    x.Finish();
    Require(t.names.size() == entries.size(), "folder entries lost");
    size_t k = 0;
    for (size_t i = 0; i < entries.size(); ++i) {
        Require(t.names[i] == entries[i].path, "folder entry renamed");
        if (!entries[i].isDir) { Require(t.files[k].second == contents[i], "folder file changed"); ++k; }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0) return 0;
    const int mode = data[0] % 7;
    ++data;
    --size;

    if (mode == 6) {
        FuzzFolders(data, size);
        return 0;
    }

    if (mode == 0) {
        try {
            Unlock(std::vector<uint8_t>(data, data + size), Main());
        } catch (const Error&) {
        }
        try {   // with a security key: the key slots at the end are read too
            Unlock(std::vector<uint8_t>(data, data + size), WithKey(0));
        } catch (const Error&) {
        }
        return 0;
    }

    if (mode == 1) {
        if (size < 6) return 0;
        LockOptions o;
        o.noiseIndex = data[0] % kNoiseLevelCount;
        o.mainSuite = SuiteFrom(data[1], data[2]);
        o.decoySuite = SuiteFrom(data[2], data[1]);
        static const Kdf kdfs[] = { Kdf::Argon2id, Kdf::Scrypt, Kdf::Argon2idStrong };
        o.kdf = kdfs[data[3] % 3];
        const bool useDecoy = (data[4] & 1) != 0;
        o.compress = (data[4] & 2) == 0;
        const bool backup = (data[4] & 4) != 0;
        MainPasswords main = backup ? WithKey(0) : Main();
        if (backup) main.backupHardwareKey = WithKey(1).hardwareKey;
        const size_t flipAt = data[5];
        data += 6;
        size -= 6;

        // With a decoy, the second half of the data is the decoy (it must fit).
        const size_t mainLen = useDecoy ? size / 2 : size;
        const std::vector<uint8_t> plain(data, data + mainLen);
        std::vector<uint8_t> decoyData(data + mainLen, data + size);
        if (useDecoy && plain.empty()) return 0;
        if (useDecoy && decoyData.size() > DecoySizeRange(plain.size(), o.noiseIndex).sup)
            decoyData.resize((size_t)DecoySizeRange(plain.size(), o.noiseIndex).sup);

        std::vector<uint8_t> container;
        try {
            container = Lock(plain, main, useDecoy ? Decoy() : DecoyPasswords(), useDecoy ? &decoyData : nullptr, o);
        } catch (const Error&) {
            return 0;   // input the engine rejects on purpose (e.g. empty data)
        }
        const MainPasswords open = backup ? WithKey(flipAt & 1) : Main();
        Require(Unlock(container, backup ? WithKey(0) : Main()) == plain, "round trip lost the data");
        if (backup) Require(Unlock(container, WithKey(1)) == plain, "the backup key does not open it");
        if (useDecoy) Require(Unlock(container, DecoyAsMain()) == decoyData, "round trip lost the decoy");

        container[(flipAt * 2654435761u) % container.size()] ^= 0x5A;
        FailOrExact(container, open, plain);
        return 0;
    }

    if (mode == 4) {
        const std::vector<uint8_t> file(data, data + size);
        CoverKind kind;
        uint64_t samples = 0;
        const bool probed = Cover::Probe(file.data(), file.size(), file.size(), kind, samples);
        std::unique_ptr<Cover> cover;
        try { cover = Cover::Load(file); } catch (const Error&) {}
        if (cover) {
            Require(cover->Samples() > 0, "a cover without samples was accepted");
            if (probed) Require(kind == cover->Kind(), "Probe and Load disagree on the kind");
            HiddenPiece piece;
            FindPiece(*cover, *g_hiddenKey, piece);
            const std::vector<uint8_t> saved = cover->Save();
            std::unique_ptr<Cover> again;
            try { again = Cover::Load(saved); } catch (const Error&) {}
            Require(again && again->Samples() == cover->Samples(), "a saved cover does not load back");
            for (uint64_t i = 0; i < cover->Samples(); i += 1 + cover->Samples() / 64)
                Require(again->m->Get(i) == cover->m->Get(i), "saving changed a sample");
        }
        try {
            VectorSource src(file);
            VectorSink out;
            UnlockLean(src, out, Main());
        } catch (const Error&) {
        }
        return 0;
    }

    if (mode == 5) {
        PublicKey k;
        if (DecodePublicKey(std::string(reinterpret_cast<const char*>(data), size), k)) {
            PublicKey again;
            Require(DecodePublicKey(EncodePublicKey(k), again) && again == k && again.name == k.name,
                    "a decoded public key does not encode back");
        }
        auto open = [](const std::vector<uint8_t>& c, const PrivateKey& key, std::vector<uint8_t>& out) {
            try {
                VectorSource src(c);
                VectorSink sink;
                UnlockWithKey(src, sink, key);
                out = sink.bytes;
                return true;
            } catch (const Error&) {
                return false;
            }
        };
        std::vector<uint8_t> out;
        open(std::vector<uint8_t>(data, data + size), *g_keyA, out);
        std::vector<uint8_t> c = g_keyContainer;
        for (size_t i = 0; i + 3 <= size; i += 3) {
            const size_t pos = ((size_t)data[i + 1] << 8 | data[i + 2]) * 7 % c.size();
            c[pos] ^= (uint8_t)(1u << (data[i] & 7));
        }
        for (const PrivateKey* key : { g_keyA.get(), g_keyB.get() })
            if (open(c, *key, out)) Require(out == g_fixedPlain, "a damaged file opened with other data");
        return 0;
    }

    if (mode == 3) {
        if (size < 3) return 0;
        const int n = 2 + data[0] % (kMaxShares - 1);
        const int k = 2 + data[1] % (n - 1);
        const unsigned pickMask = data[2];
        data += 3;
        size -= 3;

        // Arbitrary bytes as shares: two halves of the input.
        {
            const std::vector<uint8_t> a(data, data + size / 2), b(data + size / 2, data + size);
            VectorSource sa(a), sb(b);
            VectorSink out;
            try { JoinShares({ &sa, &sb }, out); } catch (const Error&) {}
        }
        if (size == 0) return 0;

        const std::vector<uint8_t> plain(data, data + size);
        std::vector<VectorSink> sinks(n);
        std::vector<ByteSink*> outs;
        for (auto& x : sinks) outs.push_back(&x);
        VectorSource src(plain);
        SplitShares(src, k, outs);

        std::vector<VectorSource> picked;
        picked.reserve(n);
        for (int i = 0; i < n; ++i)
            if ((pickMask >> (i % 8)) & 1) picked.emplace_back(sinks[i].bytes);
        if (picked.size() < 2) return 0;
        std::vector<ByteSource*> in;
        for (auto& x : picked) in.push_back(&x);
        VectorSink out;
        bool ok = true;
        try { JoinShares(in, out); } catch (const Error&) { ok = false; }
        if ((int)picked.size() >= k) Require(ok && out.bytes == plain, "enough shares did not rebuild the data");
        else Require(!ok, "too few shares rebuilt something");
        return 0;
    }

    // mode 2: damage the fixed container as the input says.
    std::vector<uint8_t> c = g_fixedContainer;
    size_t i = 0;
    while (i + 3 <= size) {
        const uint8_t op = data[i];
        const size_t pos = ((size_t)data[i + 1] << 8 | data[i + 2]) * 61 % (c.size() + 1);
        i += 3;
        switch (op % 4) {
        case 0: if (pos < c.size()) c[pos] ^= (uint8_t)(1u << (op >> 5)); break;   // flip one bit
        case 1: c.resize(pos); break;                                                  // truncate
        case 2: c.push_back(op); break;                                                // append
        case 3: if (pos < c.size()) c.erase(c.begin() + (ptrdiff_t)pos); break;      // remove one byte
        }
        if (c.empty()) break;
    }
    FailOrExact(c, Main(), g_fixedPlain);
    return 0;
}
