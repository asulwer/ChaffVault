// Folders as one stream: a POSIX tar archive (pax interchange format), written and read here.
//
// Layout: a pax global header whose only record is the ChaffVault marker, then for each entry an
// optional pax extended header (for paths that do not fit the ustar name field, or are not plain
// ASCII, and for sizes of 8 GiB or more), the ustar header, the content padded to 512 bytes, and two
// zero blocks at the end. Dates are 0, modes 0644 (files) and 0755 (folders), no owners: only names,
// sizes and contents are kept. Any tar program can list or extract the stream.
#include "Internal.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace chaff {

namespace {

constexpr size_t kBlock = 512;
constexpr uint64_t kMaxUstarSize = 077777777777ULL;   // 11 octal digits
constexpr size_t kMaxPath = 4096;
const char kMarkerRecord[] = "comment=ChaffVault folder 1";

uint64_t Padding(uint64_t n) { return (kBlock - n % kBlock) % kBlock; }

// "<len> <key>=<value>\n", where <len> counts the whole record, its own digits included.
std::string PaxRecord(const std::string& kv)
{
    size_t len = kv.size() + 3;   // space, newline, at least one digit
    for (;;) {
        const size_t total = std::to_string(len).size() + 1 + kv.size() + 1;
        if (total == len) break;
        len = total;
    }
    return std::to_string(len) + " " + kv + "\n";
}

bool FitsUstarName(const std::string& name)
{
    if (name.size() > 100) return false;
    for (unsigned char c : name)
        if (c < 0x20 || c > 0x7E) return false;
    return true;
}

std::string EntryName(const FolderEntry& e) { return e.isDir ? e.path + "/" : e.path; }

std::string PaxFor(const FolderEntry& e)
{
    std::string pax;
    if (!FitsUstarName(EntryName(e))) pax += PaxRecord("path=" + e.path);
    if (!e.isDir && e.size > kMaxUstarSize) pax += PaxRecord("size=" + std::to_string(e.size));
    return pax;
}

void Octal(char* field, size_t width, uint64_t v)
{
    // width - 1 digits and a NUL.
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%0*llo", (int)(width - 1), (unsigned long long)v);
    std::memcpy(field, buf, width - 1);
    field[width - 1] = 0;
}

void UstarHeader(uint8_t out[kBlock], const std::string& name, char type, uint64_t size, unsigned mode)
{
    std::memset(out, 0, kBlock);
    char* h = reinterpret_cast<char*>(out);
    std::memcpy(h, name.data(), std::min<size_t>(name.size(), 100));
    Octal(h + 100, 8, mode);
    Octal(h + 108, 8, 0);
    Octal(h + 116, 8, 0);
    Octal(h + 124, 12, size);
    Octal(h + 136, 12, 0);
    h[156] = type;
    std::memcpy(h + 257, "ustar", 6);
    std::memcpy(h + 263, "00", 2);
    std::memset(h + 148, ' ', 8);
    unsigned sum = 0;
    for (size_t i = 0; i < kBlock; ++i) sum += out[i];
    std::snprintf(h + 148, 8, "%06o", sum);
    h[155] = ' ';
}

// Appends a pax header (type 'g' or 'x') carrying `records`, padded.
void AppendPax(std::vector<uint8_t>& out, char type, const std::string& records, const std::string& name)
{
    uint8_t h[kBlock];
    UstarHeader(h, name, type, records.size(), 0644);
    out.insert(out.end(), h, h + kBlock);
    out.insert(out.end(), records.begin(), records.end());
    out.insert(out.end(), (size_t)Padding(records.size()), 0);
}

std::vector<uint8_t> GlobalHeader()
{
    std::vector<uint8_t> out;
    AppendPax(out, 'g', PaxRecord(kMarkerRecord), "pax_global_header");
    return out;
}

std::vector<uint8_t> EntryHeaders(const FolderEntry& e)
{
    std::vector<uint8_t> out;
    const std::string pax = PaxFor(e);
    const std::string name = EntryName(e);
    if (!pax.empty()) AppendPax(out, 'x', pax, "PaxHeaders/entry");
    uint8_t h[kBlock];
    // A name that does not fit keeps an ASCII stand-in; tar programs use the pax path instead.
    UstarHeader(h, FitsUstarName(name) ? name : std::string(e.isDir ? "ChaffVault/folder/" : "ChaffVault/file"),
                e.isDir ? '5' : '0', e.isDir || e.size > kMaxUstarSize ? 0 : e.size, e.isDir ? 0755 : 0644);
    out.insert(out.end(), h, h + kBlock);
    return out;
}

bool AllZero(const uint8_t* p, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (p[i]) return false;
    return true;
}

uint64_t ParseOctal(const uint8_t* p, size_t n, bool& ok)
{
    uint64_t v = 0;
    size_t i = 0;
    while (i < n && p[i] == ' ') ++i;
    bool any = false;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; ++i) {
        if (v > (UINT64_MAX >> 3)) { ok = false; return 0; }
        v = v * 8 + (p[i] - '0');
        any = true;
    }
    for (; i < n; ++i) if (p[i] != 0 && p[i] != ' ') { ok = false; return 0; }
    if (!any) ok = false;
    return v;
}

[[noreturn]] void Damaged(const std::string& what)
{
    throw Error("The unlocked folder is damaged or was not made by ChaffVault (" + what + ").");
}

} // namespace

// =============================================================================================
// Paths
// =============================================================================================
bool IsSafeFolderPath(const std::string& path, std::string* why)
{
    auto fail = [&](const std::string& m) { if (why) *why = m; return false; };
    if (path.empty()) return fail("empty name");
    if (path.size() > kMaxPath) return fail("name too long");
    if (path.front() == '/') return fail("absolute path");
    size_t start = 0;
    for (;;) {
        const size_t end = path.find('/', start);
        const std::string part = path.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (part.empty()) return fail("empty part in a name");
        if (part == "." || part == "..") return fail("\".\" or \"..\" in a name");
        if (part.back() == '.' || part.back() == ' ') return fail("a name ending in a dot or a space");
        for (unsigned char c : part)
            if (c < 0x20 || c == 0x7F || std::strchr("\\:*?\"<>|", c)) return fail("a character not allowed in names");
        // Windows device names, with or without an extension.
        std::string stem = part.substr(0, part.find('.'));
        for (char& c : stem) c = (char)std::toupper((unsigned char)c);
        static const char* const kDevices[] = { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$" };
        for (const char* d : kDevices) if (stem == d) return fail("a reserved device name");
        if (stem.size() == 4 && (stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0) &&
            stem[3] >= '0' && stem[3] <= '9')
            return fail("a reserved device name");
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}

// =============================================================================================
// Writing
// =============================================================================================
uint64_t FolderStreamSize(const std::vector<FolderEntry>& entries)
{
    uint64_t total = GlobalHeader().size();
    for (const FolderEntry& e : entries) {
        total += EntryHeaders(e).size();
        if (!e.isDir) total += e.size + Padding(e.size);
    }
    return total + 2 * kBlock;
}

FolderSource::FolderSource(std::vector<FolderEntry> entries, Opener open)
    : m_entries(std::move(entries)), m_open(std::move(open))
{
    for (const FolderEntry& e : m_entries)
        if (!IsSafeFolderPath(e.path)) throw Error("This name cannot be locked in a folder: " + e.path);
    m_size = FolderStreamSize(m_entries);
    Rewind();
}

FolderSource::~FolderSource() = default;

bool FolderSource::Rewind()
{
    m_next = 0;
    m_head = GlobalHeader();
    m_headPos = 0;
    m_file.reset();
    m_fileLeft = m_padLeft = 0;
    m_ended = false;
    return true;
}

void FolderSource::NextPart()
{
    m_head.clear();
    m_headPos = 0;
    if (m_next == m_entries.size()) {
        if (m_ended) throw Error("Unexpected end of data.");
        m_head.assign(2 * kBlock, 0);
        m_ended = true;
        return;
    }
    const size_t i = m_next++;
    const FolderEntry& e = m_entries[i];
    m_head = EntryHeaders(e);
    if (!e.isDir) {
        m_file = m_open(i);
        if (!m_file || m_file->Size() != e.size)
            throw Error("A file changed while the folder was being locked: " + e.path);
        m_fileLeft = e.size;
        m_padLeft = Padding(e.size);
    }
}

void FolderSource::Read(uint8_t* out, size_t len)
{
    while (len) {
        if (m_headPos < m_head.size()) {
            const size_t n = std::min(len, m_head.size() - m_headPos);
            std::memcpy(out, m_head.data() + m_headPos, n);
            m_headPos += n; out += n; len -= n;
        } else if (m_fileLeft) {
            const size_t n = (size_t)std::min<uint64_t>(len, m_fileLeft);
            m_file->Read(out, n);
            m_fileLeft -= n; out += n; len -= n;
            if (!m_fileLeft) m_file.reset();
        } else if (m_padLeft) {
            const size_t n = (size_t)std::min<uint64_t>(len, m_padLeft);
            std::memset(out, 0, n);
            m_padLeft -= n; out += n; len -= n;
        } else {
            NextPart();
        }
    }
}

// =============================================================================================
// Reading
// =============================================================================================
bool IsFolderStream(const uint8_t* first, size_t len)
{
    const std::vector<uint8_t> g = GlobalHeader();
    if (len < g.size()) return false;
    // The global header is the same in every stream, checksum included.
    return std::memcmp(first, g.data(), g.size()) == 0;
}

FolderExtractor::FolderExtractor(FolderTarget& target) : m_t(target) {}

void FolderExtractor::Header()
{
    const uint8_t* b = m_block;
    if (AllZero(b, kBlock)) {
        if (!m_sawMarker) Damaged("no folder marker");
        if (++m_zeroBlocks == 2) m_state = State::Ended;
        return;
    }
    if (m_zeroBlocks) Damaged("data after an end block");
    if (std::memcmp(b + 257, "ustar", 5) != 0) Damaged("not a tar header");
    unsigned sum = 0;
    for (size_t i = 0; i < kBlock; ++i) sum += (i >= 148 && i < 156) ? ' ' : b[i];
    bool ok = true;
    const uint64_t stored = ParseOctal(b + 148, 8, ok);
    if (!ok || stored != sum) Damaged("header checksum");
    const char type = (char)b[156];
    const uint64_t size = ParseOctal(b + 124, 12, ok);
    if (!ok) Damaged("size field");

    if (!m_sawMarker) {
        const std::vector<uint8_t> g = GlobalHeader();
        if (type != 'g' || std::memcmp(b, g.data(), kBlock) != 0) Damaged("no folder marker");
        m_sawMarker = true;
        m_paxGlobal = true;
        m_pax.clear();
        m_left = size; m_pad = Padding(size);
        m_state = State::PaxData;
        return;
    }
    if (type == 'g' || type == 'x') {
        if (size > 1 << 20) Damaged("extended header too large");
        m_pax.clear();
        m_paxGlobal = type == 'g';   // global headers carry nothing ChaffVault reads
        m_left = size; m_pad = Padding(size);
        m_state = State::PaxData;
        return;
    }
    if (type != '0' && type != '\0' && type != '5') Damaged("links and special files are not supported");

    std::string path;
    if (!m_paxPath.empty()) {
        path = m_paxPath;
    } else {
        const size_t n = strnlen(reinterpret_cast<const char*>(b), 100);
        path.assign(reinterpret_cast<const char*>(b), n);
        if (b[345]) {   // ustar prefix
            const size_t pn = strnlen(reinterpret_cast<const char*>(b + 345), 155);
            path = std::string(reinterpret_cast<const char*>(b + 345), pn) + "/" + path;
        }
    }
    const bool isDir = type == '5';
    while (!path.empty() && path.back() == '/') path.pop_back();
    std::string why;
    if (!IsSafeFolderPath(path, &why)) Damaged(why + ": " + path);
    const auto it = std::lower_bound(m_seen.begin(), m_seen.end(), path);
    if (it != m_seen.end() && *it == path) Damaged("the name appears twice: " + path);
    m_seen.insert(it, path);
    const uint64_t fileSize = m_paxHasSize ? m_paxSize : size;
    m_paxPath.clear();
    m_paxHasSize = false;

    if (isDir) {
        m_t.MakeDir(path);
        ++m_dirs;
        return;
    }
    m_sink = &m_t.BeginFile(path, fileSize);
    ++m_files;
    m_left = fileSize; m_pad = Padding(fileSize);
    m_state = State::FileData;
    if (!m_left) { m_t.EndFile(); m_sink = nullptr; m_state = State::Header; }
}

void FolderExtractor::Write(const uint8_t* data, size_t len)
{
    while (len) {
        switch (m_state) {
        case State::Header: {
            const size_t n = std::min(len, kBlock - m_have);
            std::memcpy(m_block + m_have, data, n);
            m_have += n; data += n; len -= n;
            if (m_have == kBlock) { m_have = 0; Header(); }
            break;
        }
        case State::PaxData: {
            if (m_left) {
                const size_t n = (size_t)std::min<uint64_t>(len, m_left);
                m_pax.append(reinterpret_cast<const char*>(data), n);
                m_left -= n; data += n; len -= n;
            } else if (m_pad) {
                const size_t n = (size_t)std::min<uint64_t>(len, m_pad);
                m_pad -= n; data += n; len -= n;
            }
            if (!m_left && !m_pad) {
                if (!m_paxGlobal) {
                    // Records: "<len> <key>=<value>\n".
                    size_t pos = 0;
                    while (pos < m_pax.size()) {
                        const size_t sp = m_pax.find(' ', pos);
                        if (sp == std::string::npos) Damaged("extended header");
                        const unsigned long long rec = std::strtoull(m_pax.substr(pos, sp - pos).c_str(), nullptr, 10);
                        if (rec == 0 || pos + rec > m_pax.size() || m_pax[pos + rec - 1] != '\n') Damaged("extended header");
                        const std::string kv = m_pax.substr(sp + 1, pos + rec - sp - 2);
                        const size_t eq = kv.find('=');
                        if (eq == std::string::npos) Damaged("extended header");
                        const std::string key = kv.substr(0, eq), value = kv.substr(eq + 1);
                        if (key == "path") m_paxPath = value;
                        else if (key == "size") {
                            if (value.empty() || value.size() > 19 || value.find_first_not_of("0123456789") != std::string::npos)
                                Damaged("extended header size");
                            m_paxSize = std::stoull(value);
                            m_paxHasSize = true;
                        }
                        pos += rec;
                    }
                }
                m_state = State::Header;
            }
            break;
        }
        case State::FileData: {
            const size_t n = (size_t)std::min<uint64_t>(len, m_left);
            m_sink->Write(data, n);
            m_left -= n; data += n; len -= n;
            if (!m_left) { m_t.EndFile(); m_sink = nullptr; m_state = m_pad ? State::Padding : State::Header; }
            break;
        }
        case State::Padding: {
            const size_t n = (size_t)std::min<uint64_t>(len, m_pad);
            m_pad -= n; data += n; len -= n;
            if (!m_pad) m_state = State::Header;
            break;
        }
        case State::Ended:
            if (!AllZero(data, len)) Damaged("data after the end");
            len = 0;
            break;
        }
    }
}

void FolderExtractor::Finish()
{
    if (m_state != State::Ended) Damaged("it ends too early");
}

} // namespace chaff
