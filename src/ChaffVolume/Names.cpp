// File names in ChaffVault volumes: the same rules on every system, so a volume made on one opens
// on the others. Names compare case-insensitively and keep their case.
#include "Volume.h"

#include <chrono>
#include <cstring>

namespace chaff::volume {

namespace {

// Decodes UTF-8; false on invalid sequences (overlong, surrogates, > U+10FFFF).
bool Decode(const std::string& s, std::u32string& out)
{
    out.clear();
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = (unsigned char)s[i];
        char32_t cp;
        int extra;
        if (c < 0x80) { cp = c; extra = 0; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
        else return false;
        if (i + (size_t)extra >= s.size()) return false;   // truncated sequence
        for (int k = 1; k <= extra; ++k) {
            const unsigned char d = (unsigned char)s[i + (size_t)k];
            if ((d & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3F);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000)) return false;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        out.push_back(cp);
        i += (size_t)extra + 1;
    }
    return true;
}

void Encode(char32_t cp, std::string& out)
{
    if (cp < 0x80) out += (char)cp;
    else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) {
        out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F));
    } else {
        out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 0x3F));
        out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F));
    }
}

// Simple case folding for the scripts most names use: Latin (Basic, Latin-1, Extended-A), Greek
// and Cyrillic. Other characters compare exactly.
char32_t Fold(char32_t c)
{
    if (c >= 'A' && c <= 'Z') return c + 32;
    if (c < 0x80) return c;
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return c + 32;
    if (c >= 0x100 && c <= 0x137) return c | 1;                 // pairs: even upper, odd lower
    if (c >= 0x139 && c <= 0x148) return (c & 1) ? c + 1 : c;  // pairs: odd upper, even lower
    if (c >= 0x14A && c <= 0x177) return c | 1;
    if (c == 0x178) return 0xFF;
    if (c >= 0x179 && c <= 0x17E) return (c & 1) ? c + 1 : c;
    if (c >= 0x391 && c <= 0x3A9 && c != 0x3A2) return c + 32;  // Greek capitals
    if (c >= 0x410 && c <= 0x42F) return c + 32;                // Cyrillic capitals
    if (c >= 0x400 && c <= 0x40F) return c + 80;
    return c;
}

bool IsReserved(const std::u32string& name)
{
    // The part before the first dot, without trailing spaces, folded.
    std::string base;
    for (char32_t c : name) {
        if (c == '.') break;
        if (c >= 0x80) return false;
        base += (char)Fold(c);
    }
    while (!base.empty() && base.back() == ' ') base.pop_back();
    static const char* const kNames[] = { "con", "prn", "aux", "nul", "conin$", "conout$" };
    for (const char* n : kNames)
        if (base == n) return true;
    if (base.size() == 4 && (base.compare(0, 3, "com") == 0 || base.compare(0, 3, "lpt") == 0) &&
        base[3] >= '0' && base[3] <= '9')
        return true;
    return false;
}

} // namespace

std::string CheckName(const std::string& utf8)
{
    std::u32string cps;
    if (!Decode(utf8, cps)) return "The name is not valid text (UTF-8).";
    if (cps.empty()) return "A name cannot be empty.";
    if (cps.size() > 255) return "A name can have at most 255 characters.";
    if (utf8 == "." || utf8 == "..") return "\".\" and \"..\" are not names.";
    for (char32_t c : cps) {
        if (c < 0x20 || c == 0x7F) return "A name cannot contain control characters.";
        if (std::strchr("\\/:*?\"<>|", (int)c) && c < 0x80) return "A name cannot contain \\ / : * ? \" < > |";
    }
    if (cps.back() == '.' || cps.back() == ' ') return "A name cannot end with a dot or a space.";
    if (IsReserved(cps)) return "This name is reserved by Windows (CON, NUL, COM1, ...).";
    return {};
}

std::string FoldName(const std::string& utf8)
{
    std::u32string cps;
    if (!Decode(utf8, cps)) return utf8;
    std::string out;
    out.reserve(utf8.size());
    for (char32_t c : cps) Encode(Fold(c), out);
    return out;
}

uint64_t Now()
{
    using namespace std::chrono;
    const auto t = duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
    return (uint64_t)(t / 100) + 116444736000000000ull;
}

} // namespace chaff::volume
