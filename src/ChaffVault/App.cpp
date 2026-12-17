#include "App.h"
#include "BuildInfo.h"
#include "FolderIO.h"
#include "Hardening.h"
#include "HardwareKey.h"

#include "misc/cpp/imgui_stdlib.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <memory>

using platform::FormatBytes;
namespace fs = std::filesystem;

namespace {

// =============================================================================================
// Widgets
// =============================================================================================
enum class Tone { Ok, Bad, Neutral, Dark, Warn };

void StatusBar(const char* text, Tone tone, float width = -1.0f)
{
    const ImGuiStyle& style = ImGui::GetStyle();
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const float w = width > 0 ? width : ImGui::GetContentRegionAvail().x;
    const float h = ImGui::GetFrameHeight();

    ImU32 bg, fg = IM_COL32_WHITE;
    switch (tone) {
    case Tone::Ok:   bg = IM_COL32(0, 128, 0, 255); break;
    case Tone::Bad:  bg = IM_COL32(176, 32, 32, 255); break;
    case Tone::Warn: bg = IM_COL32(190, 120, 0, 255); break;
    case Tone::Dark: bg = IM_COL32(16, 16, 16, 255); break;
    default:         bg = IM_COL32(214, 214, 214, 255); fg = IM_COL32(40, 40, 40, 255); break;
    }

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(pos, ImVec2(pos.x + w, pos.y + h), bg, style.FrameRounding);
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const float tx = pos.x + (w - ts.x) * 0.5f;
    dl->PushClipRect(pos, ImVec2(pos.x + w, pos.y + h), true);
    dl->AddText(ImVec2(tx > pos.x + 4 ? tx : pos.x + 4, pos.y + (h - ts.y) * 0.5f), fg, text);
    dl->PopClipRect();
    ImGui::Dummy(ImVec2(w, h));
}

void CenteredText(const char* text)
{
    const float w = ImGui::GetContentRegionAvail().x;
    const float tw = ImGui::CalcTextSize(text).x;
    if (tw < w) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + (w - tw) * 0.5f);
    ImGui::TextUnformatted(text);
}

const ImVec4 kGreen(0.0f, 0.5f, 0.0f, 1.0f);
const ImVec4 kRed(0.75f, 0.1f, 0.1f, 1.0f);
const ImVec4 kAmber(0.70f, 0.42f, 0.0f, 1.0f);

void ColoredText(const ImVec4& c, const std::string& text)
{
    ImGui::PushStyleColor(ImGuiCol_Text, c);
    ImGui::TextWrapped("%s", text.c_str());
    ImGui::PopStyleColor();
}

void HelpMarker(const char* text)
{
    ImGui::TextDisabled("(?)");
    if (ImGui::BeginItemTooltip()) {
        ImGui::PushTextWrapPos(ImGui::GetFontSize() * 30.0f);
        ImGui::TextUnformatted(text);
        ImGui::PopTextWrapPos();
        ImGui::EndTooltip();
    }
}

void Section(const char* title, const char* help = nullptr)
{
    ImGui::Spacing();
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 1.15f);
    ImGui::TextUnformatted(title);
    ImGui::PopFont();
    if (help) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        HelpMarker(help);
    }
    ImGui::Separator();
}

float LabelWidth() { return ImGui::GetFontSize() * 8.0f; }

ImVec4 StrengthColor(int level)
{
    switch (level) {
    case 0:  return ImVec4(0.75f, 0.10f, 0.10f, 1.0f);
    case 1:  return ImVec4(0.85f, 0.40f, 0.05f, 1.0f);
    case 2:  return ImVec4(0.65f, 0.55f, 0.00f, 1.0f);
    case 3:  return ImVec4(0.10f, 0.55f, 0.10f, 1.0f);
    default: return ImVec4(0.00f, 0.45f, 0.20f, 1.0f);
    }
}

void SetBuf(PasswordBuf& buf, const std::string& v)
{
    platform::SecureWipe(buf.s, sizeof(buf.s));
    std::memcpy(buf.s, v.data(), std::min(v.size(), sizeof(buf.s) - 1));
}

// Width of a group of password rows' fields (PasswordRow): they share one width, so they line up. The
// fields fill the row after the label, leaving room for what follows them ([Words] [Random], [Use],
// the strength label), and are at least wide enough to show the longest text whole. Call at the start
// of a row. `neededWidth` gets the window width the rows need (whatever the window's width now), which
// the window grows to (App::NeededWidth), so a long passphrase is never cut off.
struct PasswordFields {
    float fieldWidth = 0.0f;
    float neededWidth = 0.0f;
};

PasswordFields MeasurePasswordFields(std::initializer_list<const PasswordBuf*> bufs, bool show, bool generators,
                                     const char* enableLabel)
{
    const ImGuiStyle& st = ImGui::GetStyle();
    float trailing = 0.0f;
    if (generators)
        for (const char* b : { "Words", "Random" })
            trailing += st.ItemSpacing.x + ImGui::CalcTextSize(b).x + st.FramePadding.x * 2.0f;
    if (enableLabel)
        trailing += st.ItemSpacing.x + ImGui::GetFrameHeight() + st.ItemInnerSpacing.x + ImGui::CalcTextSize(enableLabel).x;
    float strength = 0.0f;
    for (double bits : { 0.0, 30.0, 60.0, 80.0, 100.0 })
        strength = std::max(strength, ImGui::CalcTextSize(chaff::StrengthFromBits(bits).label).x);
    trailing += st.ItemSpacing.x + strength;

    // Text width: password fields show one '*' per character (UTF-8 code point).
    const float star = ImGui::CalcTextSize("*").x;
    float text = 0.0f;
    for (const PasswordBuf* b : bufs) {
        float w;
        if (show) w = ImGui::CalcTextSize(b->s).x;
        else {
            int chars = 0;
            for (const char* p = b->s; *p; ++p) chars += ((unsigned char)*p & 0xC0) != 0x80;
            w = chars * star;
        }
        text = std::max(text, w);
    }
    const float fs = ImGui::GetFontSize();
    // Past 60 font sizes (several lines of words) the field scrolls instead.
    const float minField = std::max(fs * 17.0f, std::min(text + st.FramePadding.x * 2.0f + fs, fs * 60.0f));

    const float avail = ImGui::GetContentRegionAvail().x + ImGui::GetCursorPosX() - LabelWidth();
    PasswordFields f;
    f.fieldWidth = std::max(minField, avail - trailing);
    f.neededWidth = ImGui::GetIO().DisplaySize.x - avail + minField + trailing;
    return f;
}

// Label | field | [Words] [Random] | [Use] | strength
void PasswordRow(const char* label, const char* id, float fieldWidth, PasswordBuf& buf, bool editable, bool& show,
                 bool generators, bool* enable = nullptr, const char* enableLabel = nullptr, bool enableEditable = true)
{
    ImGui::PushID(id);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted(label);
    ImGui::SameLine(LabelWidth());
    ImGui::BeginDisabled(!editable);
    ImGui::SetNextItemWidth(fieldWidth);
    ImGui::InputTextWithHint("##pw", "type a passphrase", buf.s, sizeof(buf.s), show ? 0 : ImGuiInputTextFlags_Password);
    if (generators) {
        ImGui::SameLine();
        if (ImGui::Button("Words")) { SetBuf(buf, chaff::GeneratePassphrase(chaff::kDefaultPassphraseWords)); show = true; }
        ImGui::SetItemTooltip("Generate 7 random words (about 90 bits). Easy to remember and type.\nWrite it down: a lost passphrase cannot be recovered.");
        ImGui::SameLine();
        if (ImGui::Button("Random")) { SetBuf(buf, chaff::GeneratePassword(20)); show = true; }
        ImGui::SetItemTooltip("Generate 20 random letters and digits (about 119 bits).");
    }
    ImGui::EndDisabled();
    if (enable) {
        ImGui::SameLine();
        ImGui::BeginDisabled(!enableEditable);
        ImGui::Checkbox(enableLabel, enable);
        ImGui::EndDisabled();
    }
    if (editable && buf.s[0]) {
        const chaff::Strength st = chaff::EstimateStrength(buf.s);
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(StrengthColor(st.level), "%s", st.label);
        ImGui::SetItemTooltip("Estimated strength: %d bits", (int)st.bits);
    }
    ImGui::PopID();
}

void SetStrengthBar(double bits, double required)
{
    const chaff::Strength st = chaff::StrengthFromBits(bits);
    char txt[128];
    if (required > 0)
        std::snprintf(txt, sizeof(txt), "Whole set: %d bits (needs %d) - %s", (int)bits, (int)required, st.label);
    else
        std::snprintf(txt, sizeof(txt), "Whole set: %d bits - %s", (int)bits, st.label);
    StatusBar(txt, bits >= required ? Tone::Ok : Tone::Bad);
}

// "Layers  [cipher 1] + [cipher 2] + [cipher 3]" on one row.
void SuitePicker(const char* id, const char* label, chaff::CipherSuite& suite)
{
    ImGui::PushID(id);
    const auto& ciphers = chaff::AvailableCiphers();
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted(label);
    ImGui::SameLine(LabelWidth());
    for (int layer = 0; layer < chaff::kMaxCipherLayers; ++layer) {
        ImGui::PushID(layer);
        if (layer > 0) {
            ImGui::SameLine();
            ImGui::TextUnformatted("+");
            ImGui::SameLine();
        }
        const chaff::CipherInfo* cur = chaff::FindCipher(suite.layers[layer]);
        ImGui::SetNextItemWidth(ImGui::GetFontSize() * 9.0f);
        if (ImGui::BeginCombo("##cipher", cur ? cur->name : "(none)", ImGuiComboFlags_HeightLargest)) {
            if (layer > 0 && ImGui::Selectable("(none)", cur == nullptr))
                for (int k = layer; k < chaff::kMaxCipherLayers; ++k) suite.layers[k] = 0;
            for (const chaff::CipherInfo& c : ciphers) {
                bool usedElsewhere = false;
                for (int k = 0; k < chaff::kMaxCipherLayers; ++k)
                    if (k != layer && suite.layers[k] == c.id) usedElsewhere = true;
                ImGui::BeginDisabled(usedElsewhere);
                char item[64];
                std::snprintf(item, sizeof(item), "%s  (%s)", c.name, c.family);
                if (ImGui::Selectable(item, cur && cur->id == c.id)) suite.layers[layer] = c.id;
                ImGui::EndDisabled();
            }
            ImGui::EndCombo();
        }
        if (cur) ImGui::SetItemTooltip("Layer %d: %s (%s)", layer + 1, cur->name, cur->family);
        ImGui::PopID();
    }
    std::string why;
    if (!chaff::IsValidSuite(suite, &why)) {
        ImGui::SetCursorPosX(LabelWidth());
        ColoredText(kRed, why);
    }
    ImGui::PopID();
}

void NoiseSlider(int& noise)
{
    const chaff::NoiseLevel& nl = chaff::GetNoiseLevel(noise);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Noise");
    ImGui::SameLine(LabelWidth());
    char fmt[64];
    // The slider treats this as a format string: "%%%%" -> "%%" here -> "%" on screen.
    std::snprintf(fmt, sizeof(fmt), "%d%%%%  (locked file ~%dx)", nl.percent, (int)(chaff::kBlockSize / nl.data));
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 17.0f);
    ImGui::SliderInt("##noise", &noise, 0, chaff::kNoiseLevelCount - 1, fmt);
    ImGui::SameLine();
    HelpMarker("How much random noise surrounds your data. More noise = more hiding places for the data "
               "(and room for a decoy), but a bigger locked file. Unlocking finds the level by itself.");
}

bool BigButton(const char* label, bool enabled = true, float widthEm = 9.0f)
{
    ImGui::BeginDisabled(!enabled);
    const bool r = ImGui::Button(label, ImVec2(ImGui::GetFontSize() * widthEm, ImGui::GetFrameHeight() * 1.6f));
    ImGui::EndDisabled();
    return r;
}

// Browse row: read-only path + Browse. Returns true when a file was picked.
// `folderTitle`: also offer a folder (Folder... button), picked with that dialog title.
bool FileRow(const char* id, FilePick& pick, platform::WindowHandle hwnd, const char* title, const char* folderTitle = nullptr)
{
    ImGui::PushID(id);
    const float buttonW = ImGui::GetFontSize() * 6.0f;
    const float spacing = ImGui::GetStyle().ItemSpacing.x;
    std::string shown = pick.path;
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - (buttonW + spacing) * (folderTitle ? 2 : 1));
    ImGui::InputTextWithHint("##path", folderTitle ? "Click File or Folder, or drop a file or folder on this window"
                                                   : "Click Browse, or drop a file on this window",
                             &shown, ImGuiInputTextFlags_ReadOnly);
    ImGui::SameLine();
    bool changed = false;
    std::string picked;
    if (ImGui::Button(folderTitle ? "File..." : "Browse...", ImVec2(buttonW, 0)) && platform::OpenFileDialog(hwnd, title, picked)) {
        pick.Set(picked);
        changed = true;
    }
    if (folderTitle) {
        ImGui::SameLine();
        if (ImGui::Button("Folder...", ImVec2(buttonW, 0)) && platform::OpenFolderDialog(hwnd, folderTitle, picked)) {
            pick.Set(picked);
            changed = true;
        }
    }
    if (pick.folder && pick.size >= 0) {
        std::string what = "Folder: " + std::to_string(pick.files) + (pick.files == 1 ? " file" : " files");
        if (pick.dirs) what += " in " + std::to_string(pick.dirs) + (pick.dirs == 1 ? " folder" : " folders");
        what += ", " + FormatBytes((uint64_t)pick.size) + " bytes to lock";
        if (pick.skipped) what += " (" + std::to_string(pick.skipped) + " links or special files skipped)";
        ImGui::TextDisabled("%s", what.c_str());
    }
    else if (pick.size >= 0) ImGui::TextDisabled("Size: %s bytes", FormatBytes((uint64_t)pick.size).c_str());
    else if (pick.folder) ColoredText(kRed, pick.error.empty() ? "This folder cannot be read." : pick.error);
    else if (!pick.path.empty()) ColoredText(kRed, "This file cannot be opened.");
    ImGui::PopID();
    return changed;
}

// Folder row: read-only path + Browse. Returns true when a folder was picked.
bool FolderRow(const char* id, std::string& folder, platform::WindowHandle hwnd, const char* title, const char* hint)
{
    ImGui::PushID(id);
    const float buttonW = ImGui::GetFontSize() * 6.0f;
    std::string shown = folder;
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - buttonW - ImGui::GetStyle().ItemSpacing.x);
    ImGui::InputTextWithHint("##folder", hint, &shown, ImGuiInputTextFlags_ReadOnly);
    ImGui::SameLine();
    bool changed = false;
    std::string picked;
    if (ImGui::Button("Browse...", ImVec2(buttonW, 0)) && platform::OpenFolderDialog(hwnd, title, picked)) {
        folder = picked;
        changed = true;
    }
    ImGui::PopID();
    return changed;
}

bool IsFolder(const std::string& path)
{
    std::error_code ec;
    return !path.empty() && fs::is_directory(platform::ToPath(path), ec);
}

void WipeString(std::string& s)
{
    if (!s.empty()) platform::SecureWipe(s.data(), s.size());
    s.clear();
}

// A public key file is small text; anything that cannot be read gives an empty string.
std::string ReadSmallText(const std::string& path)
{
    try {
        const std::vector<uint8_t> v = platform::ReadFileBytes(path, 64 * 1024);
        return std::string(v.begin(), v.end());
    } catch (...) {
        return {};
    }
}

bool LooksLikePublicKey(const std::string& path)
{
    const int64_t size = platform::FileSize(path);
    return size > 0 && size <= 64 * 1024 && ReadSmallText(path).find("BEGIN CHAFFVAULT PUBLIC KEY") != std::string::npos;
}

std::string KeyLabel(const chaff::PublicKey& k)
{
    return k.name.empty() ? std::string("(no name)") : k.name;
}

// "Main: Main_A length must be 8..256" -> "Password A length must be 8..256"
std::string Friendly(std::string m, bool simple)
{
    for (const char* p : { "Main: ", "Decoy: " })
        if (m.rfind(p, 0) == 0) m.erase(0, std::strlen(p));
    if (m.find("too weak") != std::string::npos && simple) {
        const size_t open = m.find('(');
        const std::string bits = open != std::string::npos ? m.substr(open, m.find(')') - open + 1) : "";
        return "Passphrase too weak " + bits + ": use 7 random words, or press Words.";
    }
    struct { const char* from; const char* to; } map[] = {
        { "Main_A", simple ? "the passphrase" : "password A" }, { "Main_B", "password B" },
        { "Main_C", "password C" }, { "Main_D", "password D" }, { "Decoy_A", "the decoy passphrase" },
        { "Decoy_B", "decoy password B" }, { "Decoy_C", "decoy password C" },
        { "length must be 8..256", "must be 8 to 256 characters" },
    };
    for (const auto& r : map)
        for (size_t pos; (pos = m.find(r.from)) != std::string::npos;) m.replace(pos, std::strlen(r.from), r.to);
    if (!m.empty()) m[0] = (char)std::toupper((unsigned char)m[0]);
    return m;
}

std::string UniquePath(const std::string& pathUtf8)
{
    if (!platform::FileExists(pathUtf8)) return pathUtf8;
    const fs::path p = platform::ToPath(pathUtf8);
    for (int i = 2; i < 1000; ++i) {
        const fs::path c = p.parent_path() / platform::ToPath(platform::FromPath(p.stem()) + " (" + std::to_string(i) + ")" +
                                                           platform::FromPath(p.extension()));
        const std::string s = platform::FromPath(c);
        if (!platform::FileExists(s)) return s;
    }
    return pathUtf8;
}

std::string LockSuggestion(const std::string& in)
{
    return in.empty() ? std::string() : UniquePath(in + ".locked");
}

std::string UnlockSuggestion(const std::string& in)
{
    if (in.empty()) return {};
    const std::string ext = ".locked";
    if (in.size() > ext.size() && platform::EndsWithNoCase(in, ext))
        return UniquePath(in.substr(0, in.size() - ext.size()));
    return UniquePath(in + ".unlocked");
}

std::string SharePath(const std::string& base, int i) { return base + "." + std::to_string(i); }

// "report.locked.3" -> "report.locked": the name a share was made from.
std::string StripShareNumber(const std::string& share)
{
    const size_t dot = share.find_last_of('.');
    const size_t slash = share.find_last_of("\\/");
    if (dot != std::string::npos && dot + 1 < share.size() && (slash == std::string::npos || dot > slash) &&
        share.find_first_not_of("0123456789", dot + 1) == std::string::npos)
        return share.substr(0, dot);
    return share;
}

// Names for `count` fake containers next to `out`: "name (2).locked", "name (3).locked", ...
// skipping files that exist and the names in `taken`.
std::vector<std::string> FakePaths(const std::string& out, int count, const std::vector<std::string>& taken)
{
    std::vector<std::string> paths;
    if (out.empty()) return paths;
    const fs::path p = platform::ToPath(out);
    for (int i = 2; (int)paths.size() < count && i < 10000; ++i) {
        const fs::path c = p.parent_path() / platform::ToPath(platform::FromPath(p.stem()) + " (" + std::to_string(i) + ")" +
                                                           platform::FromPath(p.extension()));
        const std::string path = platform::FromPath(c);
        if (platform::FileExists(path) || std::find(taken.begin(), taken.end(), path) != taken.end()) continue;
        paths.push_back(path);
    }
    return paths;
}

// List of share files with Remove buttons and an Add button.
void ShareList(std::vector<FilePick>& parts, platform::WindowHandle hwnd)
{
    int remove = -1;
    for (size_t i = 0; i < parts.size(); ++i) {
        ImGui::PushID((int)i);
        if (ImGui::SmallButton("Remove")) remove = (int)i;
        ImGui::SameLine();
        ImGui::TextUnformatted(parts[i].path.c_str());
        if (parts[i].size < 0) { ImGui::SameLine(); ImGui::TextColored(kRed, "(cannot be opened)"); }
        ImGui::PopID();
    }
    if (remove >= 0) parts.erase(parts.begin() + remove);
    if (parts.empty()) ImGui::TextDisabled("No shares yet: click Add a share, or drop shares on this window.");
    std::string picked;
    if (ImGui::Button("Add a share...") && platform::OpenFileDialog(hwnd, "Select a share of the locked file", picked)) {
        FilePick f;
        f.Set(picked);
        parts.push_back(f);
    }
}

std::string Duration(double s)
{
    char b[48];
    if (s < 90) std::snprintf(b, sizeof(b), "about %d s left", (int)std::ceil(s));
    else if (s < 5400) std::snprintf(b, sizeof(b), "about %d min left", (int)std::ceil(s / 60));
    else std::snprintf(b, sizeof(b), "about %.1f h left", s / 3600);
    return b;
}

} // namespace

// =============================================================================================
// State
// =============================================================================================
chaff::MainPasswords SetupState::Main(bool advanced) const
{
    chaff::MainPasswords m;
    m.a = a.Str();
    if (advanced) {
        m.b = b.Str(); m.c = c.Str(); m.d = d.Str();
        m.enableB = enB; m.enableC = enC; m.enableD = enD;
        m.keyfile = keyfileDigest;
        m.keyfileSize = keyfileDigest.empty() ? 0 : (uint64_t)keyfileSize;
        hw.Apply(m);
    }
    return m;
}

void HwKeyUse::Apply(chaff::MainPasswords& m) const
{
    // 64 zero bytes: "read the security key". The engine refuses it if it is still there when locking.
    if (on) m.hardwareKey.assign(64, 0);
    else m.hardwareKey.clear();
    if (on && backup) m.backupHardwareKey.assign(64, 0);
    else m.backupHardwareKey.clear();
}

void HwKeyUse::Wipe()
{
    platform::SecureWipe(pin.s, sizeof(pin.s));
    platform::SecureWipe(backupPin.s, sizeof(backupPin.s));
}

namespace {
// Worker thread: if `m` asks for the security key, asks the key (Windows shows its own prompts) and
// puts the key's answer in place of the placeholder; then the backup key's, if it is asked for too.
chaff::MainPasswords WithHardwareKey(Job& job, platform::WindowHandle owner, const std::string& pin,
                                     const chaff::MainPasswords& in, const std::string& backupPin = {})
{
    chaff::MainPasswords m = in;
    if (m.hardwareKey.empty()) return m;
    job.Report(hwkey::kAppAsksPin ? "Touch your security key" : "Waiting for the security key", 0.0);
    uint8_t answer[chaff::kHardwareSecretSize];
    hwkey::Answer(owner, pin, answer);
    m.hardwareKey = chaff::HardwareKeyDigest(answer);
    if (!m.backupHardwareKey.empty()) {
        job.Report(hwkey::kAppAsksPin ? "Plug in your backup key and touch it"
                                      : "Waiting for the backup key (plug it in and touch it)", 0.0);
        hwkey::Answer(owner, backupPin, answer);
        m.backupHardwareKey = chaff::HardwareKeyDigest(answer);
    }
    platform::SecureWipe(answer, sizeof(answer));
    return m;
}
} // namespace

chaff::DecoyPasswords SetupState::Decoy(bool advanced) const
{
    chaff::DecoyPasswords p;
    if (!advanced) return p;
    p.enabled = decoyOn;
    p.a = da.Str(); p.b = db.Str(); p.c = dc.Str();
    p.enableB = denB; p.enableC = denC;
    return p;
}

void SetupState::Wipe()
{
    for (PasswordBuf* p : { &a, &b, &c, &d, &da, &db, &dc }) platform::SecureWipe(p->s, sizeof(p->s));
    hw.Wipe();
    if (!keyfileDigest.empty()) platform::SecureWipe(keyfileDigest.data(), keyfileDigest.size());
    keyfileDigest.clear();
    keyfileSize = 0;
}

void FilePick::Set(const std::string& p)
{
    path = p;
    Refresh();
}

void FilePick::Refresh()
{
    folder = IsFolder(path);
    files = dirs = skipped = 0;
    error.clear();
    if (!folder) {
        size = platform::FileSize(path);
        return;
    }
    try {
        const folderio::Listing l = folderio::ListFolder(path);
        size = (int64_t)l.streamSize;
        files = l.files; dirs = l.dirs; skipped = l.skipped;
    } catch (const chaff::Error& e) {
        size = -1;
        error = e.what();
    }
}

// =============================================================================================
// App
// =============================================================================================
App::App(platform::WindowHandle window) : m_hwnd(window), m_selfTest(chaff::RunSelfTest()) {}

App::~App()
{
    m_job.Cancel();
    m_lock.setup.Wipe();
    m_unlock.setup.Wipe();
    platform::SecureWipe(m_unlock.keyPass.s, sizeof(m_unlock.keyPass.s));
    m_unlock.keyHw.Wipe();
    m_keys.Wipe();
}

void KeysPage::Wipe()
{
    for (PasswordBuf* p : { &pass, &privPass, &setupPin }) platform::SecureWipe(p->s, sizeof(p->s));
    hw.Wipe();
    privHw.Wipe();
}

void App::Frame()
{
    std::string error;
    bool cancelled = false;
    if (m_job.Poll(error, cancelled)) {
        if (cancelled) ShowMessage("Cancelled", m_job.Title() == "Reading the keyfile"
                                                    ? "Reading the keyfile was cancelled. No keyfile was selected."
                                                    : "The operation was cancelled. No output file was kept.");
        else if (!error.empty()) ShowMessage("Something went wrong", error);
    }

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    m_neededHeight = 0.0f;
    m_neededWidth = 0.0f;
    ImGui::Begin("##root", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                 ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus);
    switch (m_screen) {
    case Screen::Home:   DrawHome(); break;
    case Screen::Lock:   DrawLock(); break;
    case Screen::Unlock: DrawUnlock(); break;
    case Screen::Keys:   DrawKeys(); break;
    case Screen::About:  DrawAbout(); break;
    }
    ImGui::End();
    DrawModals();
}

void App::OnFileDropped(const std::string& path)
{
    if (m_job.Active()) return;
    switch (m_screen) {
    case Screen::Unlock:
        if (m_unlock.fromHidden) { if (IsFolder(path)) m_unlock.hiddenFolder = path; }
        else if (m_unlock.fromShares) { FilePick f; f.Set(path); m_unlock.parts.push_back(f); }
        else m_unlock.file.Set(path);
        break;
    case Screen::Lock:
        if (m_lock.useKeys && LooksLikePublicKey(path)) AddRecipient(ReadSmallText(path));
        else m_lock.file.Set(path);
        break;
    case Screen::Keys:
        m_keys.pubFile.Set(path);
        ViewPublicKey(ReadSmallText(path));
        break;
    default: {
        const std::string ext = ".locked";
        const bool looksLocked = path.size() > ext.size() && platform::EndsWithNoCase(path, ext);
        if (looksLocked) { m_unlock.file.Set(path); m_screen = Screen::Unlock; }
        else             { m_lock.file.Set(path);   m_screen = Screen::Lock; }
        break;
    }
    }
}

bool App::BeginPage(const char* id, float footer)
{
    return ImGui::BeginChild(id, ImVec2(0, -footer), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar);
}

void App::EndPage()
{
    // Needed = what the window has now + what the content is missing (or has to spare): it does not
    // depend on the window size, so growing the window to it does not change it.
    const float content = ImGui::GetCursorPosY();
    m_neededHeight = std::max(m_neededHeight, ImGui::GetIO().DisplaySize.y + content - ImGui::GetWindowHeight());
    ImGui::EndChild();
}

bool App::PageHeader(const char* title, const char* subtitle)
{
    bool stay = true;
    if (ImGui::Button("< Home")) stay = false;
    ImGui::SameLine();
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 1.3f);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted(title);
    ImGui::PopFont();
    const float cbW = ImGui::CalcTextSize("Advanced options").x + ImGui::GetFrameHeight() + ImGui::GetStyle().ItemSpacing.x * 3;
    ImGui::SameLine();
    const float right = ImGui::GetCursorPosX() + ImGui::GetContentRegionAvail().x;
    ImGui::SetCursorPosX(right - cbW);
    ImGui::Checkbox("Advanced options", &m_advanced);
    ImGui::SetItemTooltip("Show extra passwords, keyfile, decoy, cipher choice, key derivation, noise level,\n"
                          "shares and fake containers. When off, safe defaults are used and those settings are ignored.");
    ImGui::TextDisabled("%s", subtitle);
    ImGui::Separator();
    return stay;
}

// ---------------------------------------------------------------------------------------------
// Home / About
// ---------------------------------------------------------------------------------------------
void App::DrawHome()
{
    const float fs = ImGui::GetStyle().FontSizeBase;
    ImGui::Spacing();
    ImGui::PushFont(nullptr, fs * 2.0f);
    CenteredText("ChaffVault");
    ImGui::PopFont();
    CenteredText("Layered encryption hidden in noise");
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
    CenteredText("version " CHAFFVAULT_VERSION);
    ImGui::PopStyleColor();
    ImGui::Spacing();
    ImGui::Spacing();

    const ImVec2 bsize(fs * 13.0f, ImGui::GetFrameHeight() * 2.2f);
    const float left = (ImGui::GetContentRegionAvail().x - fs * 36.0f) * 0.5f;
    auto entry = [&](const char* label, const char* line1, const char* line2) {
        if (left > 0) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + left);
        const bool clicked = ImGui::Button(label, bsize);
        ImGui::SameLine();
        ImGui::BeginGroup();
        ImGui::Dummy(ImVec2(0, bsize.y * 0.12f));
        ImGui::TextUnformatted(line1);
        ImGui::TextDisabled("%s", line2);
        ImGui::EndGroup();
        ImGui::Spacing();
        return clicked;
    };
    if (entry("Lock a file", "Encrypt a copy of any file or folder, of any size.", "Your original stays untouched."))
        m_screen = Screen::Lock;
    if (entry("Unlock a file", "Get the original back with your passphrase.", "Encryption and noise level are detected."))
        m_screen = Screen::Unlock;
    if (entry("Keys", "Create your keys, or check a public key.", "Lock files for people without sharing a passphrase."))
        m_screen = Screen::Keys;
    if (entry("About", "Version and credits.",
              hardening::CaptureProtectionAvailable() ? "Hide this window from screen capture." : "The version is the build date."))
        m_screen = Screen::About;

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    if (!m_selfTest.Passed())
        ColoredText(kRed, "Self test failed: " + m_selfTest.failed + " gives wrong results on this computer, so "
                    "locking and unlocking are turned off. Please report it (About, Project).");
    else
        CenteredText("Tip: drop a file or folder on this window to lock it (or a .locked file to unlock it).");
    ImGui::Spacing();
    if (left > 0) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + left);
    ImGui::Checkbox("Advanced options", &m_advanced);
    ImGui::SameLine();
    HelpMarker("Off: one passphrase and safe defaults (recommended).\n"
               "On: extra passwords, keyfile, decoy file, cipher choice, key derivation, noise level, "
               "shares and fake containers.");
    m_neededHeight = std::max(m_neededHeight, ImGui::GetCursorPosY() + ImGui::GetStyle().WindowPadding.y);
}

void App::DrawAbout()
{
    if (!PageHeader("About ChaffVault", "Version " CHAFFVAULT_VERSION " (the version is the build date).")) {
        m_screen = Screen::Home;
        return;
    }
    BeginPage("##about", 0.0f);
    if (hardening::CaptureProtectionAvailable()) {
        Section("Privacy of this window");
        if (ImGui::Checkbox("Hide this window from screenshots, screen recording and screen sharing", &m_captureProtected))
            hardening::SetCaptureProtection(m_hwnd, m_captureProtected);
        ImGui::SameLine();
        HelpMarker("On by default. Programs that capture the screen (including malware and remote-viewing tools) "
                   "see a blank window instead of your passphrases. Turn it off to take a screenshot of ChaffVault; "
                   "it is on again the next time ChaffVault starts (unless it is started with --allow-capture).");
    }

    Section("Project");
    ImGui::TextUnformatted("Source code, documentation and releases:");
    ImGui::SameLine();
    ImGui::TextLinkOpenURL("github.com/asulwer/ChaffVault", "https://github.com/asulwer/ChaffVault");
    ImGui::SetItemTooltip("Opens in your web browser. ChaffVault itself never connects to the internet.");

    Section("Self test");
    if (m_selfTest.Passed())
        ImGui::Text("Passed at startup: %d checks of every algorithm, on this processor, in %.0f ms.",
                    m_selfTest.checks, m_selfTest.milliseconds);
    else
        ColoredText(kRed, "Failed at startup: " + m_selfTest.failed + ". Locking and unlocking are turned off.");
    ImGui::SameLine();
    HelpMarker("Every time it starts, ChaffVault checks each cipher, hash and key derivation against published "
               "test vectors, using the fast code this processor selects (AES-NI, SSE2, AVX2). A fault that "
               "shows up only on some processors is caught before a file is locked.");

    Section("Credits");
    ImGui::TextWrapped("Built with Dear ImGui, Crypto++, the Argon2 reference implementation, mlkem-native (ML-KEM) "
                       "and Monocypher (X25519); on Linux, libfido2 (security keys). "
                       "Passphrase words: EFF Large Wordlist (Electronic Frontier Foundation, CC BY 3.0 US).");
    ImGui::TextWrapped("This program was not written for illegal use. Usage that may violate your country's laws is forbidden.");
    EndPage();
}

// ---------------------------------------------------------------------------------------------
// Shared sections
// ---------------------------------------------------------------------------------------------
void App::DrawPassphrase(SetupState& s, bool forLock)
{
    const PasswordFields fields = m_advanced
        ? MeasurePasswordFields({ &s.a, &s.b, &s.c, &s.d }, s.show, forLock, "Use B")
        : MeasurePasswordFields({ &s.a }, s.show, forLock, nullptr);
    m_neededWidth = std::max(m_neededWidth, fields.neededWidth);
    PasswordRow("Passphrase", "##a", fields.fieldWidth, s.a, true, s.show, forLock);
    ImGui::SetCursorPosX(LabelWidth());
    ImGui::Checkbox("Show", &s.show);
    if (m_advanced) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("   Extra passwords B, C, D below are optional.");
        ImGui::SameLine();
        HelpMarker("The passphrase above is password A. Each extra password must be guessed too, so they add up. "
                   "Password D also protects the noise and is shared with the decoy. Unused passwords are the same "
                   "as password A.");
    }

    if (forLock) {
        const chaff::CheckResult mc = chaff::CheckMainPasswords(s.Main(m_advanced));
        ImGui::SetCursorPosX(LabelWidth());
        ImGui::BeginGroup();
        if (!s.a.s[0])
            ImGui::TextDisabled("Use 7 random words (at least 6), or press Words to generate them.");
        else if (!mc.ok)
            ColoredText(kRed, Friendly(mc.message, !m_advanced));
        else
            ColoredText(kGreen, "Strong enough. Write it down: a lost passphrase cannot be recovered.");
        ImGui::EndGroup();
    }

    if (!m_advanced) {
        if (!forLock) {
            ImGui::SetCursorPosX(LabelWidth());
            ImGui::TextDisabled("Locked with extra passwords, a keyfile or a security key? Turn on Advanced options.");
        }
        return;
    }

    PasswordRow("Password B", "##b", fields.fieldWidth, s.b, s.enB, s.show, forLock, &s.enB, "Use B");
    PasswordRow("Password C", "##c", fields.fieldWidth, s.c, s.enC, s.show, forLock, &s.enC, "Use C");
    PasswordRow("Password D", "##d", fields.fieldWidth, s.d, s.enD, s.show, forLock, &s.enD, "Use D");
    if (forLock) {
        const chaff::CheckResult mc = chaff::CheckMainPasswords(s.Main(true));
        ImGui::SetCursorPosX(LabelWidth());
        SetStrengthBar(mc.setBits, chaff::kMinMainSetBits);
    }
    ImGui::Spacing();
    DrawKeyfile(s, forLock);
    DrawHardwareKey(s.hw, "##hw", forLock);
}

void App::DrawHardwareKey(HwKeyUse& h, const char* id, bool forLock)
{
    std::string why;
    const bool available = hwkey::Available(why);
    if (!available) h.on = false;
    ImGui::PushID(id);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Security key");
    ImGui::SameLine(LabelWidth());
    ImGui::BeginDisabled(!available);
    ImGui::Checkbox(forLock ? "Also require my security key" : "It also needs my security key", &h.on);
    ImGui::EndDisabled();
    ImGui::SameLine();
    HelpMarker(forLock
        ? "A FIDO2 security key (YubiKey, Nitrokey, SoloKey, Titan...) becomes a second factor, like a keyfile that "
          "cannot be copied: the key keeps its secret on its chip, and nothing about it is written in the file.\n\n"
          "Set the key up once on the Keys page. It must have a PIN. Without this key the file cannot be opened: a "
          "second key does not replace it, and setting the key up again or resetting it locks you out."
        : "Tick this if the security key was required when the file (or the private key) was locked. Plug it in; "
          "you will be asked for its PIN and to touch it. If a backup key was added when locking, either key "
          "works.");
    if (!available) {
        ImGui::SetCursorPosX(LabelWidth());
        ImGui::TextDisabled("%s", why.c_str());
    } else if (h.on) {
        if (hwkey::kAppAsksPin) {
            ImGui::SetCursorPosX(LabelWidth());
            ImGui::SetNextItemWidth(ImGui::GetFontSize() * 10.0f);
            ImGui::InputTextWithHint("##pin", "the key's PIN", h.pin.s, sizeof(h.pin.s), ImGuiInputTextFlags_Password);
        }
        if (forLock) {
            ImGui::SetCursorPosX(LabelWidth());
            ImGui::Checkbox("A backup key can open it too", &h.backup);
            ImGui::SameLine();
            HelpMarker("Either of two security keys then opens the file (with the passphrase): if one is lost or "
                       "breaks, the other still works. Set both up once on the Keys page.\n\n"
                       "When locking, you touch your security key, then your backup key. Nothing in the file "
                       "shows that there are two keys.");
            if (h.backup && hwkey::kAppAsksPin) {
                ImGui::SetCursorPosX(LabelWidth());
                ImGui::SetNextItemWidth(ImGui::GetFontSize() * 10.0f);
                ImGui::InputTextWithHint("##backuppin", "the backup key's PIN", h.backupPin.s, sizeof(h.backupPin.s),
                                         ImGuiInputTextFlags_Password);
            }
            ImGui::SetCursorPosX(LabelWidth());
            ImGui::PushTextWrapPos(0.0f);
            ImGui::TextColored(kAmber, h.backup
                ? "Without one of these two security keys the file cannot be opened."
                : "Without this security key the file cannot be opened. Keep a copy of the original somewhere "
                  "safe, or add a backup key.");
            ImGui::PopTextWrapPos();
        }
    }
    ImGui::PopID();
}

void App::DrawKeyfile(SetupState& s, bool forLock)
{
    // Keyfiles of kMinKeyfileSize (16) bytes or more lock; below the size Create makes, a warning stays.
    constexpr int64_t kSmallKeyfile = (int64_t)chaff::kKeyfileSize;
    // Keyfiles up to this size are read at once; larger ones on the worker thread, with progress.
    constexpr int64_t kReadAtOnce = 64ll * 1024 * 1024;

    SetupState* const st = &s;   // a member of the page: still there when a background read ends
    auto use = [st](const std::string& path, std::vector<uint8_t> digest, int64_t size) {
        if (!st->keyfileDigest.empty()) platform::SecureWipe(st->keyfileDigest.data(), st->keyfileDigest.size());
        st->keyfileDigest = std::move(digest);
        st->keyfilePath = path;
        st->keyfileSize = size;
    };

    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Keyfile");
    ImGui::SameLine(LabelWidth());
    const float buttons = ImGui::GetFontSize() * (forLock ? 14.0f : 9.5f);
    std::string shown = s.keyfilePath;
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - buttons);
    ImGui::InputTextWithHint("##keyfile", "(none) - optional second factor", &shown, ImGuiInputTextFlags_ReadOnly);
    if (forLock) {
        ImGui::SameLine();
        if (ImGui::Button("Create...##kf")) {
            std::string picked;
            if (platform::SaveFileDialog(m_hwnd, "Save the new keyfile", "ChaffVault.key", picked)) {
                std::vector<uint8_t> content;
                try {
                    // Never replace a file: it may be the keyfile of files locked earlier.
                    if (platform::FileExists(picked))
                        throw std::runtime_error("A file with this name already exists. Choose a new name: if it is "
                                                 "a keyfile, replacing it would make the files locked with it "
                                                 "impossible to open.");
                    content = chaff::GenerateKeyfile();
                    platform::WriteFileBytes(picked, content);
                    if (platform::ReadFileBytes(picked, chaff::kKeyfileSize) != content)
                        throw std::runtime_error("The keyfile could not be written correctly:\n" + picked);
                    use(picked, chaff::KeyfileDigest(content), (int64_t)content.size());
                    platform::SecureWipe(content.data(), content.size());
                    ShowMessage("Keyfile", "Keyfile created and selected:\n" + picked + "\n\nIt holds " +
                                std::to_string(chaff::kKeyfileSize) + " random bytes. Keep a copy somewhere else, "
                                "for example on a USB drive, and never change it: without this exact file, files "
                                "locked with it cannot be opened.");
                } catch (const std::exception& e) {
                    if (!content.empty()) platform::SecureWipe(content.data(), content.size());
                    ShowMessage("Keyfile", e.what());
                }
            }
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Browse...##kf")) {
        std::string picked;
        if (platform::OpenFileDialog(m_hwnd, "Select a keyfile (any file that never changes)", picked)) {
            const int64_t size = platform::FileSize(picked);
            if (size < 0) {
                ShowMessage("Keyfile", "Cannot open the file:\n" + picked);
            } else if (size == 0) {
                ShowMessage("Keyfile", "The keyfile is empty.");
            } else if (forLock && size < (int64_t)chaff::kMinKeyfileSize) {
                ShowMessage("Keyfile", "This file is only " + std::to_string(size) + " bytes. A keyfile needs at least " +
                            std::to_string(chaff::kMinKeyfileSize) + " bytes to lock a file: a smaller one is too easy "
                            "to guess. Use Create... for a random keyfile.");
            } else if (size <= kReadAtOnce) {
                try {
                    platform::FileSource src(picked);
                    use(picked, chaff::KeyfileDigest(src), size);
                } catch (const std::exception& e) {
                    ShowMessage("Keyfile", e.what());
                }
            } else {
                auto digest = std::make_shared<std::vector<uint8_t>>();
                m_job.Start("Reading the keyfile",
                    [picked, digest](Job& job) {
                        platform::FileSource src(picked);
                        *digest = chaff::KeyfileDigest(src, &job);
                    },
                    [use, picked, digest, size] { use(picked, std::move(*digest), size); });
            }
        }
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(s.keyfilePath.empty());
    if (ImGui::Button("Clear##kf")) {
        platform::SecureWipe(s.keyfileDigest.data(), s.keyfileDigest.size());
        s.keyfileDigest.clear();
        s.keyfilePath.clear();
        s.keyfileSize = 0;
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    HelpMarker(forLock
        ? "Any file of at least 16 bytes, of any size, that is needed, together with the passwords, to unlock. Keep "
          "a copy and never modify it: without the exact same file the locked file cannot be opened.\n\n"
          "Its strength comes from being hard to guess, not from its size: Create makes a file of 64 random "
          "bytes. A file that exists elsewhere (a download, a song, a system file, a photo you shared) is weak "
          "at any size."
        : "The keyfile used when the file was locked: the exact same file is needed.");

    if (forLock && !s.keyfilePath.empty() && s.keyfileSize < kSmallKeyfile) {
        ImGui::SetCursorPosX(LabelWidth());
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextColored(kAmber, "This keyfile is only %lld bytes, so it may be easy to guess. "
                           "Use Create... for a random keyfile.", (long long)s.keyfileSize);
        ImGui::PopTextWrapPos();
    }
}

void App::DrawOutput(const char* id, std::string& out, bool& edited, const std::string& suggestion,
                     const char* dialogTitle, bool existsNote)
{
    ImGui::PushID(id);
    if (!edited) out = suggestion;
    const float buttonW = ImGui::GetFontSize() * 6.0f;
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - buttonW - ImGui::GetStyle().ItemSpacing.x);
    if (ImGui::InputTextWithHint("##out", "choose the file to create", &out)) edited = true;
    ImGui::SameLine();
    if (ImGui::Button("Change...", ImVec2(buttonW, 0))) {
        std::string picked;
        if (platform::SaveFileDialog(m_hwnd, dialogTitle, out.empty() ? suggestion : out, picked)) {
            out = picked;
            edited = true;
        }
    }
    if (edited && !suggestion.empty() && out != suggestion) {
        if (ImGui::SmallButton("Use the suggested name")) edited = false;
        ImGui::SameLine();
    }
    if (existsNote && platform::FileExists(out))
        ColoredText(kAmber, "A file with this name already exists: you will be asked before it is replaced.");
    else ImGui::TextDisabled("Any name works: the name is not stored inside the file.");
    ImGui::PopID();
}

// ---------------------------------------------------------------------------------------------
// Lock
// ---------------------------------------------------------------------------------------------
void App::DrawLock()
{
    if (!PageHeader("Lock a file", "Encrypts a copy of a file or folder and hides it in noise. The original is not changed.")) {
        m_screen = Screen::Home;
        return;
    }
    LockPage& p = m_lock;
    SetupState& s = p.setup;
    const float footer = ImGui::GetFrameHeight() * 1.6f + ImGui::GetStyle().ItemSpacing.y * 3;

    BeginPage("##lock", footer);
    Section("1. File or folder to lock", "Any file or folder, any size. A folder is locked as one file holding "
                                         "everything in it: names and contents, not dates or permissions.");
    FileRow("##file", p.file, m_hwnd, "Select the file to lock", "Select the folder to lock");

    Section("2. Lock with", "A passphrase: anyone who knows it can unlock the file. Public keys: only the people whose "
                            "public keys you add can unlock it, each with their own private key; no passphrase is shared.");
    int with = p.useKeys ? 1 : 0;
    ImGui::RadioButton("A passphrase", &with, 0);
    ImGui::SameLine();
    ImGui::RadioButton("Public keys", &with, 1);
    p.useKeys = with == 1;
    if (p.useKeys) DrawRecipients();
    else DrawPassphrase(s, true);

    if (m_advanced && !p.useKeys) {
        Section("Decoy (optional)",
                "A second, harmless file hidden in the same container with other passwords. If you are forced to "
                "unlock, give the decoy passwords: the decoy comes out, and nothing shows that more is hidden.");
        ImGui::Checkbox("Hide a decoy file in the same container", &s.decoyOn);
        ImGui::SameLine();
        HelpMarker("To open the decoy later, on the Unlock page: the decoy's passphrase and passwords B, C below, "
                   "the same password D as the secret, and no keyfile.");
        if (s.decoyOn) {
            if (!s.enD)
                ColoredText(kRed, "A decoy needs password D (shared by the secret and the decoy): turn on \"Use D\" above.");
            FileRow("##decoy", p.decoyFile, m_hwnd, "Select the decoy file", "Select the decoy folder");
            if (p.file.size > 0 && p.decoyFile.size > 0) {
                const chaff::Range r = chaff::DecoySizeRange((uint64_t)p.file.size, s.noise);
                const uint64_t ds = (uint64_t)p.decoyFile.size;
                if (ds > r.sup)
                    ColoredText(kRed, "The decoy is too large: it must be at most " + FormatBytes(r.sup) + " bytes.");
                else if (ds < r.inf)
                    ColoredText(kAmber, "Fits. More believable if it is between " + FormatBytes(r.inf) + " and " +
                                FormatBytes(r.sup) + " bytes, because it then explains the locked file's size.");
                else
                    ColoredText(kGreen, "Good size: the decoy explains the locked file's size.");
            }
            const PasswordFields decoy = MeasurePasswordFields({ &s.da, &s.db, &s.dc }, s.show, true, "Use B");
            m_neededWidth = std::max(m_neededWidth, decoy.neededWidth);
            ImGui::SetCursorPosX(LabelWidth());
            ImGui::TextDisabled("The decoy's own passwords, entered with the same names on the Unlock page:");
            PasswordRow("Passphrase", "##da", decoy.fieldWidth, s.da, true, s.show, true);
            PasswordRow("Password B", "##db", decoy.fieldWidth, s.db, s.denB, s.show, true, &s.denB, "Use B");
            PasswordRow("Password C", "##dc", decoy.fieldWidth, s.dc, s.denC, s.show, true, &s.denC, "Use C");
            const chaff::CheckResult dc = chaff::CheckDecoyPasswords(s.Decoy(true), s.Main(true));
            if (!dc.ok) ColoredText(kRed, Friendly(dc.message, false));
            SuitePicker("##decoysuite", "Decoy layers", s.decoySuite);
        }

    }
    if (m_advanced) {
        Section("Encryption and noise", "Defaults are strong. Unlocking detects every one of these settings.");
        SuitePicker("##mainsuite", "Layers", s.mainSuite);
    }
    if (m_advanced && !p.useKeys) {
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted("Key derivation");
        ImGui::SameLine(LabelWidth());
        int kdf = s.kdf == chaff::Kdf::Argon2id ? 0 : s.kdf == chaff::Kdf::Argon2idStrong ? 1 : 2;
        ImGui::RadioButton("Argon2id (recommended)", &kdf, 0);
        ImGui::SameLine();
        ImGui::RadioButton("Argon2id 1 GiB (stronger)", &kdf, 1);
        ImGui::SameLine();
        ImGui::RadioButton("scrypt", &kdf, 2);
        s.kdf = kdf == 0 ? chaff::Kdf::Argon2id : kdf == 1 ? chaff::Kdf::Argon2idStrong : chaff::Kdf::Scrypt;
        ImGui::SameLine();
        const std::string kdfHelp = chaff::KdfDescription(s.kdf) +
            (s.kdf == chaff::Kdf::Argon2idStrong
                 ? "\n\nEvery passphrase guess costs 4x more than with the default. Locking and unlocking need 1 GiB "
                   "of free memory and take a few seconds longer, on every computer that opens the file."
                 : "");
        HelpMarker(kdfHelp.c_str());
    }
    if (m_advanced) {
        NoiseSlider(s.noise);
        ImGui::SameLine();
        ImGui::Checkbox("Compress", &s.compress);
        ImGui::SameLine();
        HelpMarker("On by default. Text, documents and databases are compressed first, which makes the locked file "
                   "smaller. Photos, videos and archives are already compressed: they are detected and stored as they "
                   "are. Locking a compressible file reads it twice (once to measure, once to lock).");

        Section("Shares and fake containers (optional)",
                "Shares: the locked file is written as several files, any chosen number of which rebuild it when "
                "unlocking; fewer reveal nothing. Fake containers: files of pure noise, sized like the locked file, "
                "that nobody can tell apart from it.");
        ImGui::Checkbox("Write as shares", &p.split);
        ImGui::SameLine();
        HelpMarker("Example: 3 shares, any 2 needed. Keep them in different places: losing one loses nothing, finding "
                   "one reveals nothing. Unlocking needs the passphrase and enough shares. The shares do not say how "
                   "many are needed: write it down.");
        if (p.split) {
            ImGui::SameLine(LabelWidth() * 1.6f);
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted("Shares");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(ImGui::GetFontSize() * 6.0f);
            ImGui::SliderInt("##n", &p.shares, 2, chaff::kMaxShares);
            p.shares = std::clamp(p.shares, 2, chaff::kMaxShares);
            ImGui::SameLine();
            ImGui::TextUnformatted("Needed");
            ImGui::SameLine();
            ImGui::SetNextItemWidth(ImGui::GetFontSize() * 6.0f);
            ImGui::SliderInt("##k", &p.needed, 2, p.shares);
            p.needed = std::clamp(p.needed, 2, p.shares);
            ImGui::SameLine();
            ImGui::TextDisabled("any %d of %d unlock it", p.needed, p.shares);
        }
        if (p.split && p.useKeys) {
            ImGui::BeginDisabled();
            bool off = false;
            ImGui::Checkbox("Hide the shares in pictures or sounds", &off);
            ImGui::EndDisabled();
            ImGui::SameLine();
            ImGui::TextDisabled("(with a passphrase only: password D finds the shares)");
        } else if (p.split) {
            ImGui::Checkbox("Hide the shares in pictures or sounds", &p.hide);
            ImGui::SameLine();
            HelpMarker("Each share is hidden inside a copy of one of your photos (PNG, BMP) or recordings (WAV): the "
                       "copies look and sound the same, and nothing shows that they hold anything. Only password D (or "
                       "the passphrase, without D) finds the shares again. The pictures take the place of the noise, so "
                       "the noise level is not used.\n\nUse your own photos and recordings that were never shared, then "
                       "delete the originals: anyone with an original and its copy can see the differences. The copies "
                       "must be kept exactly as they are: converting, resizing, editing or sending them through apps that "
                       "re-compress pictures (most messengers and social networks) erases the shares.");
            if (p.hide) {
                FolderRow("##covers", p.coverFolder, m_hwnd, "Choose the folder of pictures and sounds",
                          "Click Browse to choose a folder of photos (PNG, BMP) or recordings (WAV)");
                if (p.coversListed != p.coverFolder) {   // listed when the folder changes, not every frame
                    p.coversListed = p.coverFolder;
                    p.covers = hidden::ListCovers(p.coverFolder, false);
                }
                if (!p.coverFolder.empty()) {
                    const uint64_t decoySize = s.decoyOn && p.decoyFile.size > 0 ? (uint64_t)p.decoyFile.size : 0;
                    const uint64_t piece = p.file.size > 0
                        ? chaff::HiddenPieceSize(hidden::LeanContainerSizeMax((uint64_t)p.file.size, decoySize, s.decoyOn), p.needed)
                        : 0;
                    const int n = (int)p.covers.size();
                    const uint64_t nth = n >= p.shares ? p.covers[(size_t)p.shares - 1].Capacity() : 0;
                    std::string line = std::to_string(n) + " usable file" + (n == 1 ? "" : "s");
                    if (n < p.shares) {
                        ColoredText(kAmber, line + ": " + std::to_string(p.shares) + " are needed, one per share. JPEG, MP3 "
                                    "and other compressed files cannot be used.");
                    } else if (piece) {
                        line += "  -  each share: up to " + FormatBytes(piece) + " bytes  -  the " + std::to_string(p.shares) +
                                " largest files hold at least " + FormatBytes(nth) + " bytes each";
                        if (nth >= piece) ImGui::TextDisabled("%s", line.c_str());
                        else ColoredText(kAmber, line + ". This may not fit unless the file compresses well: add larger "
                                         "files, or choose fewer shares or more needed.");
                    } else {
                        ImGui::TextDisabled("%s", line.c_str());
                    }
                }
            }
        }
        if (!p.Hiding(true)) {
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted("Fake containers");
            ImGui::SameLine(LabelWidth());
            ImGui::SetNextItemWidth(ImGui::GetFontSize() * 12.0f);
            ImGui::SliderInt("##fakes", &p.fakes, 0, 10);
            p.fakes = std::clamp(p.fakes, 0, 10);
            ImGui::SameLine();
            HelpMarker("Files of pure random noise with the size of the locked file, saved next to it. They have no content "
                       "and no password, and cannot be told apart from real locked files: nobody can tell which file holds "
                       "something.");
        }
    }

    const bool split = m_advanced && p.split;
    const bool hiding = p.Hiding(m_advanced);
    const int fakes = m_advanced && !hiding ? p.fakes : 0;
    if (hiding) {
        Section("3. Save the pictures and sounds in",
                "Copies of the chosen files, holding the shares, are written to this folder under the same names. The "
                "originals are never modified.");
        FolderRow("##hideout", p.hideOut, m_hwnd, "Choose where to save the pictures and sounds",
                  "Click Browse to choose an empty folder");
        if (!p.hideOut.empty() && !p.coverFolder.empty() && platform::SamePath(p.hideOut, p.coverFolder))
            ColoredText(kRed, "Choose another folder than the one holding the originals.");
        else
            ImGui::TextDisabled("Afterwards, delete the originals or keep them where nobody can compare them with the copies.");
        EndPage();
        ImGui::Separator();
        const std::string blocker = LockBlocker();
        if (BigButton("Lock", blocker.empty())) StartLock();
        if (!blocker.empty()) {
            ImGui::SameLine();
            ImGui::AlignTextToFramePadding();
            ImGui::TextColored(kRed, "%s", blocker.c_str());
        }
        return;
    }
    Section(split ? "3. Save the shares as" : "3. Save the locked file as",
            split ? "The shares get this name followed by .1, .2, ... The original file is never modified."
                  : "A new file is created. The original file is never modified.");
    DrawOutput("##out", p.out, p.outEdited, LockSuggestion(p.file.path),
               split ? "Base name of the shares" : "Save the locked file as", !split);
    if ((split || fakes > 0) && !p.out.empty()) {
        std::string line;
        if (split)
            line = "Creates " + platform::FileName(SharePath(p.out, 1)) + " ... " + platform::FileName(SharePath(p.out, p.shares));
        const std::vector<std::string> fp = FakePaths(p.out, fakes, {});
        if (!fp.empty()) {
            line += line.empty() ? "Fake containers: " : "  -  fake containers: ";
            line += platform::FileName(fp.front());
            if (fp.size() > 1) line += " ... " + platform::FileName(fp.back());
        }
        ImGui::TextDisabled("%s", line.c_str());
        bool exists = false;
        for (int i = 1; split && i <= p.shares && !exists; ++i) exists = platform::FileExists(SharePath(p.out, i));
        if (exists) ColoredText(kAmber, "Some of these files already exist: you will be asked before they are replaced.");
    }
    if (p.file.size > 0) {
        const int noise = m_advanced ? s.noise : chaff::kDefaultNoiseLevel;
        const uint64_t hi = chaff::LockedBinarySizeMax((uint64_t)p.file.size, noise) +
                            (p.useKeys ? chaff::RecipientsSize((int)p.recipients.size()) : 0);
        const uint64_t total = (split ? chaff::ShareSize(hi) * (uint64_t)p.shares : hi) + hi * (uint64_t)fakes;
        const uint64_t freeSpace = platform::FreeDiskSpace(p.out.empty() ? p.file.path : p.out);
        const bool compress = !m_advanced || s.compress;
        std::string line = (compress ? "Locked file: up to " : "Locked file: about ") + FormatBytes(hi) + " bytes" +
                           (compress ? " (smaller if it compresses)" : "");
        if (total != hi) line += "  -  all files: up to " + FormatBytes(total) + " bytes";
        if (freeSpace != UINT64_MAX) line += "  -  free space: " + FormatBytes(freeSpace) + " bytes";
        if (freeSpace != UINT64_MAX && freeSpace < total) ColoredText(kRed, line + "  (not enough space)");
        else ImGui::TextDisabled("%s", line.c_str());
    }
    EndPage();

    ImGui::Separator();
    const std::string blocker = LockBlocker();
    if (BigButton("Lock", blocker.empty())) StartLock();
    if (!blocker.empty()) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kRed, "%s", blocker.c_str());
    }
}

std::string App::LockBlocker() const
{
    const LockPage& p = m_lock;
    const SetupState& s = p.setup;
    if (!m_selfTest.Passed()) return "The startup self test failed (" + m_selfTest.failed + ").";
    if (p.file.path.empty()) return "Choose the file or folder to lock.";
    if (p.file.size < 0) return p.file.folder ? "The folder cannot be locked (see above)." : "The file cannot be opened.";
    if (p.file.size == 0) return "The file is empty.";
    if (p.useKeys) {
        if (p.recipients.empty()) return "Add the public key of at least one person.";
        if (m_advanced && !chaff::IsValidSuite(s.mainSuite)) return "Check the encryption layers.";
    }
    const chaff::MainPasswords main = s.Main(m_advanced);
    const chaff::CheckResult mc = chaff::CheckMainPasswords(main);
    if (!p.useKeys && m_advanced && s.hw.on && hwkey::kAppAsksPin && !s.hw.pin.s[0]) return "Enter the security key's PIN.";
    if (!p.useKeys && m_advanced && s.hw.on && s.hw.backup && hwkey::kAppAsksPin && !s.hw.backupPin.s[0])
        return "Enter the backup key's PIN.";
    if (!p.useKeys && !mc.ok) return s.a.s[0] ? Friendly(mc.message, !m_advanced) : "Enter or generate a passphrase.";
    if (m_advanced && !p.useKeys) {
        if (!chaff::IsValidSuite(s.mainSuite)) return "Check the encryption layers.";
        if (s.decoyOn) {
            const chaff::CheckResult dc = chaff::CheckDecoyPasswords(s.Decoy(true), main);
            if (!dc.ok) {
                const std::string m = Friendly(dc.message, false);
                return m.find("ecoy") != std::string::npos ? m : "Decoy: " + m;
            }
            if (p.decoyFile.size <= 0) return "Choose the decoy file or folder.";
            if ((uint64_t)p.decoyFile.size > chaff::DecoySizeRange((uint64_t)p.file.size, s.noise).sup)
                return "The decoy is too large.";
            if (!chaff::IsValidSuite(s.decoySuite)) return "Check the decoy encryption layers.";
        }
    }
    if (p.Hiding(m_advanced)) {
        if (p.coverFolder.empty()) return "Choose the folder of pictures and sounds.";
        if ((int)p.covers.size() < p.shares)
            return "The folder needs at least " + std::to_string(p.shares) + " usable PNG, BMP or WAV files.";
        if (p.hideOut.empty()) return "Choose where to save the pictures and sounds.";
        if (!IsFolder(p.hideOut)) return "The folder to save in cannot be opened.";
        if (platform::SamePath(p.hideOut, p.coverFolder)) return "Save the copies in another folder.";
        if (p.file.folder && folderio::IsInside(p.hideOut, p.file.path)) return "Save the copies outside the folder being locked.";
        return {};
    }
    if (p.out.empty()) return "Choose where to save the locked file.";
    if (platform::SamePath(p.out, p.file.path)) return "Save under a different name (the original is never overwritten).";
    if (p.file.folder && folderio::IsInside(p.out, p.file.path)) return "Save outside the folder being locked.";
    if (m_advanced && p.split)
        for (int i = 1; i <= p.shares; ++i)
            if (platform::SamePath(SharePath(p.out, i), p.file.path) ||
                (s.decoyOn && !p.useKeys && platform::SamePath(SharePath(p.out, i), p.decoyFile.path)))
                return "A share would replace the file being locked.";
    if (m_advanced && s.decoyOn && !p.useKeys && platform::SamePath(p.out, p.decoyFile.path)) return "Do not overwrite the decoy file.";
    return {};
}

void App::StartLock()
{
    if (!m_selfTest.Passed()) return;   // the button is disabled too
    const LockPage& p = m_lock;
    const SetupState& s = p.setup;
    const bool adv = m_advanced;

    chaff::LockOptions opt;
    if (adv) {
        opt.noiseIndex = s.noise;
        opt.mainSuite = s.mainSuite;
        opt.decoySuite = s.decoySuite;
        opt.kdf = s.kdf;
        opt.compress = s.compress;
    }
    const bool split = adv && p.split;
    const int n = p.shares, k = p.needed;
    if (p.Hiding(adv)) {
        StartHiddenLock(opt);
        return;
    }
    const std::vector<chaff::PublicKey> recipients = p.useKeys ? p.recipients : std::vector<chaff::PublicKey>{};
    const uint64_t slots = chaff::RecipientsSize((int)recipients.size());
    const uint64_t hi = chaff::LockedBinarySizeMax((uint64_t)p.file.size, opt.noiseIndex) + slots;

    // Every file this lock creates; all of them are kept only if everything succeeds.
    std::vector<std::string> outputs;
    if (split) for (int i = 1; i <= n; ++i) outputs.push_back(SharePath(p.out, i));
    else outputs.push_back(p.out);
    const std::vector<std::string> fakePaths = FakePaths(p.out, adv ? p.fakes : 0, outputs);

    const uint64_t needed = (split ? chaff::ShareSize(hi) * (uint64_t)n : hi) + hi * fakePaths.size();
    const uint64_t freeSpace = platform::FreeDiskSpace(p.out);
    if (freeSpace != UINT64_MAX && freeSpace < needed) {
        ShowMessage("Not enough space", "Locking needs up to " + FormatBytes(needed) + " bytes, but only " +
                    FormatBytes(freeSpace) + " are free on that drive.");
        return;
    }

    const std::string in = p.file.path, decoyIn = p.decoyFile.path, out = p.out;
    const chaff::MainPasswords mainIn = recipients.empty() ? s.Main(adv) : chaff::MainPasswords{};
    const std::string hwPin = s.hw.pin.Str(), hwPin2 = s.hw.backupPin.Str();
    const chaff::DecoyPasswords decoy = recipients.empty() ? s.Decoy(adv) : chaff::DecoyPasswords{};
    const uint64_t size = (uint64_t)p.file.size;
    const std::string what = p.file.folder ? "folder" : "file";

    auto go = [this, in, decoyIn, out, mainIn, hwPin, hwPin2, decoy, opt, size, what, split, k, outputs, fakePaths, recipients, slots] {
        auto lockedSize = std::make_shared<uint64_t>(0);
        m_job.Start("Locking",
            [=](Job& job) {
                const chaff::MainPasswords main = WithHardwareKey(job, m_hwnd, hwPin, mainIn, hwPin2);
                job.Report("Reading", 0.0);
                const std::unique_ptr<chaff::ByteSource> srcPtr = folderio::OpenInput(in);
                chaff::ByteSource& src = *srcPtr;
                std::unique_ptr<chaff::ByteSource> decoySrc;
                if (decoy.enabled) decoySrc = folderio::OpenInput(decoyIn);
                // Each sink is deleted automatically unless committed at the very end.
                std::vector<std::unique_ptr<platform::FileSink>> sinks;
                for (const std::string& o : outputs) sinks.push_back(std::make_unique<platform::FileSink>(o));
                if (split) {
                    std::vector<chaff::ByteSink*> shareSinks;
                    for (auto& x : sinks) shareSinks.push_back(x.get());
                    chaff::ShareWriter shares(k, shareSinks);
                    if (recipients.empty()) chaff::Lock(src, decoySrc.get(), shares, main, decoy, opt, &job);
                    else chaff::LockForRecipients(src, shares, recipients, opt, &job);
                    shares.Finish();
                    *lockedSize = sinks[0]->Written() - chaff::kShareOverhead;
                } else {
                    if (recipients.empty()) chaff::Lock(src, decoySrc.get(), *sinks[0], main, decoy, opt, &job);
                    else chaff::LockForRecipients(src, *sinks[0], recipients, opt, &job);
                    *lockedSize = sinks[0]->Written();
                }
                // Fakes: as many blocks as the locked file, their own random tail (and random bytes in
                // place of the recipient slots).
                const uint64_t fakePlain = chaff::EstimatedUnlockedSize(*lockedSize - slots, opt.noiseIndex);
                for (size_t i = 0; i < fakePaths.size(); ++i) {
                    sinks.push_back(std::make_unique<platform::FileSink>(fakePaths[i]));
                    job.Report("Creating fake container " + std::to_string(i + 1) + "/" + std::to_string(fakePaths.size()), 0.0);
                    if (slots) {
                        const std::vector<uint8_t> head = chaff::NoiseBytes((size_t)slots);
                        sinks.back()->Write(head.data(), head.size());
                    }
                    chaff::WhiteNoise(fakePlain, opt.noiseIndex, *sinks.back(), &job);
                }
                for (auto& x : sinks) x->Commit();
            },
            [this, out, lockedSize, opt, decoy, size, what, split, k, outputs, fakePaths, recipients, slots] {
                const std::string key = recipients.empty() ? "the passphrase" : "a private key";
                std::string msg;
                if (split)
                    msg = "Your " + what + " is locked, as " + std::to_string(outputs.size()) + " shares:\n" + outputs.front() +
                          "\n...\n" + outputs.back() + "\n\nAny " + std::to_string(k) + " of them, with " + key + ", unlock "
                          "it. Keep them in different places and remember that " + std::to_string(k) + " are needed.\n\n";
                else
                    msg = "Your " + what + " is locked:\n" + out + "\n\n";
                if (!recipients.empty()) {
                    msg += "Only these people can unlock it, each with their own private key:\n";
                    for (const chaff::PublicKey& r : recipients) msg += "  " + KeyLabel(r) + "  (" + r.Fingerprint() + ")\n";
                    msg += "\n";
                }
                msg += FormatBytes(*lockedSize) + " bytes  -  " + chaff::SuiteName(opt.mainSuite) + "  -  " +
                       (recipients.empty() ? chaff::KdfName(opt.kdf) : std::string("X25519 + ML-KEM-768")) +
                       "  -  noise " + std::to_string(chaff::GetNoiseLevel(opt.noiseIndex).percent) + "%";
                if (*lockedSize < chaff::LockedBinarySize(size, opt.noiseIndex) + slots) msg += "  -  compressed";
                if (decoy.enabled) msg += "\nDecoy inside, encrypted with " + chaff::SuiteName(opt.decoySuite) + ".";
                if (!fakePaths.empty()) {
                    msg += "\n" + std::to_string(fakePaths.size()) + " fake container" + (fakePaths.size() > 1 ? "s" : "") +
                           " next to it: " + platform::FileName(fakePaths.front());
                    if (fakePaths.size() > 1) msg += " ... " + platform::FileName(fakePaths.back());
                    msg += ".";
                }
                msg += "\n\nThe original " + what + " was not changed." +
                       (recipients.empty() ? std::string(" Keep your passphrase safe.") : std::string());
                ShowMessage("Locked", msg, outputs.front());
                m_lock.outEdited = false;
            });
    };
    std::string existing;
    for (const std::string& o : outputs)
        if (platform::FileExists(o)) existing += (existing.empty() ? "" : "\n") + o;
    if (!existing.empty()) ConfirmOverwrite(existing, go);
    else go();
}

void App::StartHiddenLock(const chaff::LockOptions& opt)
{
    const LockPage& p = m_lock;
    const SetupState& s = p.setup;
    const std::string in = p.file.path, decoyIn = p.decoyFile.path, covers = p.coverFolder, outFolder = p.hideOut;
    const std::string what = p.file.folder ? "folder" : "file";
    const chaff::MainPasswords mainIn = s.Main(true);
    const std::string hwPin = s.hw.pin.Str(), hwPin2 = s.hw.backupPin.Str();
    const chaff::DecoyPasswords decoy = s.Decoy(true);
    const int n = p.shares, k = p.needed;

    auto go = [this, in, decoyIn, covers, outFolder, mainIn, hwPin, hwPin2, decoy, opt, what, n, k] {
        auto result = std::make_shared<hidden::HideResult>();
        m_job.Start("Locking",
            [=](Job& job) {
                const chaff::MainPasswords main = WithHardwareKey(job, m_hwnd, hwPin, mainIn, hwPin2);
                job.Report("Reading", 0.0);
                const std::unique_ptr<chaff::ByteSource> srcPtr = folderio::OpenInput(in);
                chaff::ByteSource& src = *srcPtr;
                std::unique_ptr<chaff::ByteSource> decoySrc;
                if (decoy.enabled) decoySrc = folderio::OpenInput(decoyIn);
                *result = hidden::HideInFolder(src, decoySrc.get(), main, decoy, opt, k, n, covers, outFolder, &job);
            },
            [this, result, outFolder, covers, opt, decoy, what, k] {
                std::string names;
                for (const std::string& w : result->written) names += "\n" + platform::FileName(w);
                std::string msg = "Your " + what + " is locked and hidden, as " + std::to_string(result->written.size()) +
                    " shares in these copies, in " + outFolder + ":" + names + "\n\nAny " + std::to_string(k) + " of them, "
                    "with the passphrase, unlock it: on the Unlock page, choose \"Shares hidden in pictures or sounds\" and "
                    "a folder holding them (other files may be there too). Remember that " + std::to_string(k) + " are "
                    "needed.\n\nKeep the copies exactly as they are: converting, resizing, editing or re-compressing them "
                    "erases the shares. Delete the originals in " + covers + ", or keep them where nobody can compare them "
                    "with the copies.\n\n";
                msg += FormatBytes(result->pieceSize) + " bytes per share  -  " + chaff::SuiteName(opt.mainSuite) + "  -  " +
                       chaff::KdfName(opt.kdf);
                if (result->compressed) msg += "  -  compressed";
                if (decoy.enabled) msg += "\nDecoy inside, encrypted with " + chaff::SuiteName(opt.decoySuite) + ".";
                ShowMessage("Locked and hidden", msg, result->written.empty() ? std::string() : result->written.front());
            });
    };
    // Covers are used largest first: any of them may be copied, so ask about every name already there.
    std::string existing;
    for (const hidden::CoverEntry& c : p.covers) {
        const std::string dest = platform::FromPath(platform::ToPath(outFolder) / platform::ToPath(c.path).filename());
        if (platform::FileExists(dest)) existing += (existing.empty() ? "" : "\n") + dest;
    }
    if (!existing.empty()) ConfirmOverwrite(existing, go);
    else go();
}

// ---------------------------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------------------------
void App::DrawUnlock()
{
    if (!PageHeader("Unlock a file", "Restores the original from a locked file. The locked file is not changed.")) {
        m_screen = Screen::Home;
        return;
    }
    UnlockPage& p = m_unlock;
    SetupState& s = p.setup;
    const float footer = ImGui::GetFrameHeight() * 1.6f + ImGui::GetStyle().ItemSpacing.y * 3;

    BeginPage("##unlock", footer);
    Section("1. Locked file", "The file created by Lock (any name), or its shares. Encryption, noise level and format "
                              "are detected.");
    int from = p.fromHidden ? 2 : p.fromShares ? 1 : 0;
    ImGui::RadioButton("A locked file", &from, 0);
    ImGui::SameLine();
    ImGui::RadioButton("Shares of a locked file", &from, 1);
    ImGui::SameLine();
    ImGui::RadioButton("Shares hidden in pictures or sounds", &from, 2);
    p.fromShares = from == 1;
    p.fromHidden = from == 2;
    if (p.fromHidden) {
        FolderRow("##hidden", p.hiddenFolder, m_hwnd, "Choose the folder holding the pictures or sounds",
                  "Click Browse to choose the folder holding the pictures or sounds");
        ImGui::TextDisabled("Subfolders are searched too, and other files may be there: only the shares are used.");
    } else if (!p.fromShares) {
        FileRow("##file", p.file, m_hwnd, "Select the locked file");
        if (p.file.size >= 0 && !chaff::IsValidLockedSize((uint64_t)p.file.size))
            ColoredText(kRed, "This file is too small to be a locked file.");
    } else {
        ImGui::TextDisabled("Add at least as many shares as were needed when locking, in any order.");
        ShareList(p.parts, m_hwnd);
    }

    Section("2. Unlock with", "The passphrase used to lock (for a decoy, the decoy passphrase, with the same password D), "
                              "or, for a file locked for your public key, your private key and its passphrase.");
    if (p.fromHidden) {
        DrawPassphrase(s, false);
    } else {
        int with = p.withKey ? 1 : 0;
        ImGui::RadioButton("The passphrase", &with, 0);
        ImGui::SameLine();
        ImGui::RadioButton("My private key", &with, 1);
        p.withKey = with == 1;
        if (!p.withKey) {
            DrawPassphrase(s, false);
        } else {
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted("Private key");
            ImGui::SameLine(LabelWidth());
            ImGui::BeginGroup();
            FileRow("##key", p.keyFile, m_hwnd, "Select your private key file");
            ImGui::EndGroup();
            const PasswordFields f = MeasurePasswordFields({ &p.keyPass }, p.keyShow, false, nullptr);
            m_neededWidth = std::max(m_neededWidth, f.neededWidth);
            PasswordRow("Passphrase", "##keypass", f.fieldWidth, p.keyPass, true, p.keyShow, false);
            ImGui::SetCursorPosX(LabelWidth());
            ImGui::Checkbox("Show##key", &p.keyShow);
            ImGui::SameLine();
            ImGui::TextDisabled("  the passphrase of your private key");
            DrawHardwareKey(p.keyHw, "##keyhw", false);
        }
    }

    Section("3. Save the unlocked file as", "A new file is created. The locked file is never modified.");
    const std::string source = p.fromHidden ? p.hiddenFolder
                             : p.fromShares ? (p.parts.empty() ? std::string() : StripShareNumber(p.parts[0].path)) : p.file.path;
    DrawOutput("##out", p.out, p.outEdited, UnlockSuggestion(source), "Save the unlocked file as");
    const std::string folder = platform::FromPath(platform::ToPath(p.out).parent_path());
    if (folder != p.syncCheckedFolder) {   // checked when the folder changes, not every frame
        p.syncCheckedFolder = folder;
        p.syncedBy = platform::SyncedFolderName(p.out);
    }
    if (!p.syncedBy.empty())
        ColoredText(kAmber, "This folder is synced by " + p.syncedBy + ": the unlocked copy would be uploaded to the "
                    "cloud. Choose a folder that is not synced.");
    else
        ImGui::TextDisabled("The unlocked copy is not encrypted. Deleting it later may not erase it from SSDs or backups.");
    EndPage();

    ImGui::Separator();
    const std::string blocker = UnlockBlocker();
    if (BigButton("Unlock", blocker.empty())) StartUnlock();
    if (!blocker.empty()) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kRed, "%s", blocker.c_str());
    }
}

std::string App::UnlockBlocker() const
{
    const UnlockPage& p = m_unlock;
    if (!m_selfTest.Passed()) return "The startup self test failed (" + m_selfTest.failed + ").";
    if (p.fromHidden) {
        if (p.hiddenFolder.empty()) return "Choose the folder holding the pictures or sounds.";
        if (!IsFolder(p.hiddenFolder)) return "This folder cannot be opened.";
    } else if (!p.fromShares) {
        if (p.file.path.empty()) return "Choose the locked file.";
        if (p.file.size < 0) return "The file cannot be opened.";
        if (!chaff::IsValidLockedSize((uint64_t)p.file.size)) return "Not a locked file (too small).";
    } else {
        if (p.parts.size() < 2) return "Add at least 2 shares.";
        for (const FilePick& f : p.parts) {
            if (f.size < 0) return "A share cannot be opened.";
            if (f.size != p.parts[0].size) return "The shares have different sizes: they do not belong together.";
            if (platform::SamePath(f.path, p.out)) return "Save under a name that is not one of the shares.";
        }
        if ((uint64_t)p.parts[0].size <= chaff::kShareOverhead ||
            !chaff::IsValidLockedSize((uint64_t)p.parts[0].size - chaff::kShareOverhead))
            return "These files are too small to be shares of a locked file.";
    }
    if (p.WithKey()) {
        if (p.keyFile.path.empty()) return "Choose your private key file.";
        if (p.keyFile.size < 0) return "The private key file cannot be opened.";
        if (!chaff::IsValidLockedSize((uint64_t)p.keyFile.size) || p.keyFile.size > 1024 * 1024)
            return "This is not a private key file.";
        if (!p.keyPass.s[0]) return "Enter the passphrase of your private key.";
        if (p.keyHw.on && hwkey::kAppAsksPin && !p.keyHw.pin.s[0]) return "Enter the security key's PIN.";
    } else {
        const chaff::CheckResult uc = chaff::CheckUnlockPasswords(p.setup.Main(m_advanced));
        if (!uc.ok) return p.setup.a.s[0] ? Friendly(uc.message, !m_advanced) : "Enter the passphrase.";
        if (m_advanced && p.setup.hw.on && hwkey::kAppAsksPin && !p.setup.hw.pin.s[0]) return "Enter the security key's PIN.";
    }
    if (p.out.empty()) return "Choose where to save the unlocked file.";
    if (!p.fromShares && !p.fromHidden && platform::SamePath(p.out, p.file.path)) return "Save under a different name.";
    return {};
}

// What an unlock produced, for its message.
struct UnlockedAs {
    std::string path;
    bool folder = false;
    uint64_t files = 0, dirs = 0;
    static UnlockedAs Of(const folderio::UnlockOutput& o) { return { o.FinalPath(), o.IsFolder(), o.Files(), o.Dirs() }; }
    std::string Describe() const
    {
        if (!folder) return "Your file is unlocked:\n" + path + "\n\n";
        std::string s = "Your folder is unlocked:\n" + path + "\n\n" + std::to_string(files) + (files == 1 ? " file" : " files");
        if (dirs) s += " in " + std::to_string(dirs) + (dirs == 1 ? " folder" : " folders");
        return s + ", ";
    }
};

void App::StartUnlock()
{
    if (!m_selfTest.Passed()) return;   // the button is disabled too
    const UnlockPage& p = m_unlock;
    if (p.fromHidden) {
        StartHiddenUnlock();
        return;
    }
    const uint64_t lockedSize = p.fromShares ? (uint64_t)p.parts[0].size - chaff::kShareOverhead : (uint64_t)p.file.size;
    const uint64_t needed = chaff::EstimatedUnlockedSize(lockedSize, 0);
    const uint64_t freeSpace = platform::FreeDiskSpace(p.out);
    if (freeSpace != UINT64_MAX && freeSpace < needed) {
        ShowMessage("Not enough space", "The unlocked file may need up to " + FormatBytes(needed) + " bytes, but only " +
                    FormatBytes(freeSpace) + " are free on that drive.");
        return;
    }
    const std::string in = p.file.path, out = p.out;
    std::vector<std::string> shares;
    if (p.fromShares) for (const FilePick& f : p.parts) shares.push_back(f.path);
    const chaff::MainPasswords mainIn = p.setup.Main(m_advanced);
    const bool withKey = p.WithKey();
    const std::string keyPath = p.keyFile.path;
    chaff::MainPasswords keyPassIn;
    keyPassIn.a = p.keyPass.Str();
    p.keyHw.Apply(keyPassIn);
    const std::string hwPin = withKey ? p.keyHw.pin.Str() : p.setup.hw.pin.Str();

    auto go = [this, in, shares, out, mainIn, withKey, keyPath, keyPassIn, hwPin] {
        auto info = std::make_shared<chaff::UnlockInfo>();
        auto result = std::make_shared<UnlockedAs>();
        m_job.Start("Unlocking",
            [=](Job& job) {
                std::unique_ptr<chaff::PrivateKey> key;
                chaff::MainPasswords main;
                if (withKey) {
                    const std::vector<uint8_t> keyFile = platform::ReadFileBytes(keyPath, 1024 * 1024);
                    const chaff::MainPasswords keyPass = WithHardwareKey(job, m_hwnd, hwPin, keyPassIn);
                    job.Report("Opening the private key", 0.0);
                    try {
                        key = std::make_unique<chaff::PrivateKey>(chaff::UnlockPrivateKey(keyFile, keyPass));
                    } catch (const chaff::Cancelled&) {
                        throw;
                    } catch (const chaff::Error&) {
                        throw chaff::Error(keyPass.hardwareKey.empty()
                            ? "The private key does not open: wrong passphrase, or not a private key file."
                            : "The private key does not open: wrong passphrase or security key, or not a private key file.");
                    }
                } else {
                    main = WithHardwareKey(job, m_hwnd, hwPin, mainIn);
                }
                auto open = [&](chaff::ByteSource& src, chaff::ByteSink& to) {
                    return key ? chaff::UnlockWithKey(src, to, *key, -1, &job) : chaff::Unlock(src, to, main, -1, &job);
                };
                folderio::UnlockOutput sink(out);   // nothing is kept if the check fails or on cancel
                if (shares.empty()) {
                    platform::FileSource src(in);
                    *info = open(src, sink);
                } else {
                    std::vector<std::unique_ptr<platform::FileSource>> srcs;
                    std::vector<chaff::ByteSource*> parts;
                    for (const std::string& s : shares) {
                        srcs.push_back(std::make_unique<platform::FileSource>(s));
                        parts.push_back(srcs.back().get());
                    }
                    chaff::JoinSource join(parts);
                    try {
                        *info = open(join, sink);
                    } catch (const chaff::Cancelled&) {
                        throw;
                    } catch (const chaff::Error&) {
                        // Wrong shares look like a wrong passphrase to Unlock: the shares' own check tells.
                        if (!join.Verify()) throw chaff::Error(chaff::kSharesDoNotMatch);
                        throw;
                    }
                    if (!join.Verify()) throw chaff::Error(chaff::kSharesDoNotMatch);
                }
                sink.Commit();
                *result = UnlockedAs::Of(sink);
            },
            [this, info, result] {
                ShowMessage("Unlocked",
                    result->Describe() + FormatBytes(info->plainSize) + " bytes" +
                    (info->compressed ? " (stored compressed: " + FormatBytes(info->storedSize) + " bytes)" : std::string()) +
                    "\n\nDetected: " + chaff::SuiteName(info->suite) + ", noise " +
                    std::to_string(chaff::GetNoiseLevel(info->noiseIndex).percent) + "%, " +
                    chaff::FormatName(info->formatId) + ".",
                    result->path);
                m_unlock.outEdited = false;
            });
    };
    if (platform::FileExists(out)) ConfirmOverwrite(out, go);
    else go();
}

void App::StartHiddenUnlock()
{
    const UnlockPage& p = m_unlock;
    const std::string folder = p.hiddenFolder, out = p.out;
    const chaff::MainPasswords mainIn = p.setup.Main(m_advanced);
    const std::string hwPin = p.setup.hw.pin.Str();
    auto go = [this, folder, out, mainIn, hwPin] {
        auto found = std::make_shared<hidden::FoundInfo>();
        auto result = std::make_shared<UnlockedAs>();
        m_job.Start("Unlocking",
            [=](Job& job) {
                const chaff::MainPasswords main = WithHardwareKey(job, m_hwnd, hwPin, mainIn);
                folderio::UnlockOutput sink(out);   // nothing is kept unless everything succeeds
                *found = hidden::UnlockFromFolder(folder, sink, main, &job);
                sink.Commit();
                *result = UnlockedAs::Of(sink);
            },
            [this, found, result] {
                const chaff::UnlockInfo& info = found->info;
                ShowMessage("Unlocked",
                    result->Describe() + FormatBytes(info.plainSize) + " bytes" +
                    (info.compressed ? " (stored compressed: " + FormatBytes(info.storedSize) + " bytes)" : std::string()) +
                    "\n\nRebuilt from " + std::to_string(found->found) + " hidden shares (any " + std::to_string(found->threshold) +
                    " of " + std::to_string(found->shares) + "), found among " + std::to_string(found->examined) + " files.\n"
                    "Detected: " + chaff::SuiteName(info.suite) + ", " + chaff::FormatName(info.formatId) + ".",
                    result->path);
                m_unlock.outEdited = false;
            });
    };
    if (platform::FileExists(out)) ConfirmOverwrite(out, go);
    else go();
}

// ---------------------------------------------------------------------------------------------
// Modals
// ---------------------------------------------------------------------------------------------
// ---------------------------------------------------------------------------------------------
// Public keys
// ---------------------------------------------------------------------------------------------
void App::AddRecipient(const std::string& text)
{
    LockPage& p = m_lock;
    chaff::PublicKey k;
    std::string why;
    if (!chaff::DecodePublicKey(text, k, &why)) { p.recipientError = why; return; }
    if (std::find(p.recipients.begin(), p.recipients.end(), k) != p.recipients.end()) {
        p.recipientError = "This public key is already in the list.";
        return;
    }
    if ((int)p.recipients.size() >= chaff::kMaxRecipients) {
        p.recipientError = "A file can be locked for at most " + std::to_string(chaff::kMaxRecipients) + " public keys.";
        return;
    }
    p.recipients.push_back(k);
    p.recipientError.clear();
}

void App::DrawRecipients()
{
    LockPage& p = m_lock;
    if (p.recipients.empty())
        ImGui::TextDisabled("Add the public key of everyone who may unlock the file. To open it yourself too, add yours.");
    int remove = -1;
    for (size_t i = 0; i < p.recipients.size(); ++i) {
        ImGui::PushID((int)i);
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted(KeyLabel(p.recipients[i]).c_str());
        ImGui::SameLine(LabelWidth() * 1.5f);
        ImGui::TextDisabled("%s", p.recipients[i].Fingerprint().c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Remove")) remove = (int)i;
        ImGui::PopID();
    }
    if (remove >= 0) p.recipients.erase(p.recipients.begin() + remove);

    const bool full = (int)p.recipients.size() >= chaff::kMaxRecipients;
    ImGui::BeginDisabled(full);
    std::string picked;
    if (ImGui::Button("Add a public key file...") && platform::OpenFileDialog(m_hwnd, "Select a public key file", picked))
        AddRecipient(ReadSmallText(picked));
    ImGui::SameLine();
    if (ImGui::Button("Paste a public key")) {
        const char* clip = ImGui::GetClipboardText();
        AddRecipient(clip ? std::string(clip) : std::string());
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    HelpMarker("A public key is a short text starting with -----BEGIN CHAFFVAULT PUBLIC KEY-----, made on the Keys page. "
               "Before trusting one received by email or message, check its six words with its owner by phone or in "
               "person: someone could have sent you their own key instead.");
    if (!p.recipientError.empty()) ColoredText(kRed, p.recipientError);
    else ImGui::TextDisabled("%d of %d public keys. Files can also be dropped on this window.", (int)p.recipients.size(),
                             chaff::kMaxRecipients);
}

void App::ViewPublicKey(const std::string& text)
{
    KeysPage& k = m_keys;
    k.viewed = chaff::DecodePublicKey(text, k.view, &k.viewError);
}

void App::DrawKeys()
{
    if (!PageHeader("Keys", "Your key pair lets people lock files for you without sharing a passphrase.")) {
        m_screen = Screen::Home;
        return;
    }
    KeysPage& k = m_keys;
    const float footer = ImGui::GetStyle().ItemSpacing.y;
    BeginPage("##keys", footer);

    Section("1. Create your keys",
            "Two files. The public key: give it to anyone who will lock files for you (it cannot unlock anything). "
            "The private key: keep it, with its passphrase; together they unlock the files locked for you. "
            "The keys combine X25519 and ML-KEM-768: a file stays safe unless both are broken, including by a "
            "future quantum computer.");
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Name");
    ImGui::SameLine(LabelWidth());
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 17.0f);
    ImGui::InputTextWithHint("##name", "optional, shown with your public key", &k.name);
    if (k.name.size() > chaff::kMaxKeyNameLen) k.name.resize(chaff::kMaxKeyNameLen);
    const PasswordFields f = MeasurePasswordFields({ &k.pass }, k.show, true, nullptr);
    m_neededWidth = std::max(m_neededWidth, f.neededWidth);
    PasswordRow("Passphrase", "##pass", f.fieldWidth, k.pass, true, k.show, true);
    ImGui::SetCursorPosX(LabelWidth());
    ImGui::Checkbox("Show", &k.show);
    chaff::MainPasswords pw;
    pw.a = k.pass.Str();
    const chaff::CheckResult pc = chaff::CheckMainPasswords(pw);
    ImGui::SetCursorPosX(LabelWidth());
    if (!k.pass.s[0]) ImGui::TextDisabled("Protects the private key file. Use 7 random words, or press Words.");
    else if (!pc.ok) ColoredText(kRed, Friendly(pc.message, true));
    else ColoredText(kGreen, "Strong enough. Write it down: a lost passphrase cannot be recovered.");
    DrawHardwareKey(k.hw, "##createhw", true);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Private key");
    ImGui::SameLine(LabelWidth());
    ImGui::BeginGroup();
    DrawOutput("##priv", k.privOut, k.privEdited, "", "Save the private key as");
    ImGui::EndGroup();
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Public key");
    ImGui::SameLine(LabelWidth());
    ImGui::BeginGroup();
    DrawOutput("##pub", k.pubOut, k.pubEdited, "", "Save the public key as");
    ImGui::EndGroup();
    std::string blocker;
    if (!m_selfTest.Passed()) blocker = "The startup self test failed (" + m_selfTest.failed + ").";
    else if (!pc.ok) blocker = k.pass.s[0] ? "Choose a stronger passphrase." : "Enter or generate a passphrase.";
    else if (k.hw.on && hwkey::kAppAsksPin && !k.hw.pin.s[0]) blocker = "Enter the security key's PIN.";
    else if (k.hw.on && k.hw.backup && hwkey::kAppAsksPin && !k.hw.backupPin.s[0]) blocker = "Enter the backup key's PIN.";
    else if (k.privOut.empty()) blocker = "Choose where to save the private key.";
    else if (k.pubOut.empty()) blocker = "Choose where to save the public key.";
    else if (platform::SamePath(k.privOut, k.pubOut) || k.privOut == k.pubOut) blocker = "Save the two keys under different names.";
    ImGui::SetCursorPosX(LabelWidth());
    if (BigButton("Create", blocker.empty())) StartCreateKeys();
    if (!blocker.empty()) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kRed, "%s", blocker.c_str());
    }

    Section("2. Check a public key",
            "Shows a public key's name and its six words. Before locking files for someone, compare the words with "
            "theirs by phone or in person: a key received by email could have been replaced on the way.");
    if (FileRow("##pubfile", k.pubFile, m_hwnd, "Select a public key file")) ViewPublicKey(ReadSmallText(k.pubFile.path));
    if (ImGui::Button("Paste a public key")) {
        const char* clip = ImGui::GetClipboardText();
        k.pubFile = FilePick();
        ViewPublicKey(clip ? std::string(clip) : std::string());
    }
    if (k.viewed) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted(KeyLabel(k.view).c_str());
        ImGui::SameLine();
        ColoredText(kGreen, k.view.Fingerprint());
    } else if (!k.viewError.empty()) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ColoredText(kRed, k.viewError);
    }

    Section("3. Your public key again",
            "Lost your public key file? It is rebuilt from your private key and its passphrase.");
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Private key");
    ImGui::SameLine(LabelWidth());
    ImGui::BeginGroup();
    FileRow("##privfile", k.privFile, m_hwnd, "Select your private key file");
    ImGui::EndGroup();
    const PasswordFields f2 = MeasurePasswordFields({ &k.privPass }, k.privShow, false, nullptr);
    m_neededWidth = std::max(m_neededWidth, f2.neededWidth);
    PasswordRow("Passphrase", "##privpass", f2.fieldWidth, k.privPass, true, k.privShow, false);
    ImGui::SetCursorPosX(LabelWidth());
    ImGui::Checkbox("Show##priv", &k.privShow);
    DrawHardwareKey(k.privHw, "##privhw", false);
    const bool ready = m_selfTest.Passed() && k.privFile.size > 0 && k.privPass.s[0] &&
                       !(k.privHw.on && hwkey::kAppAsksPin && !k.privHw.pin.s[0]);
    ImGui::SetCursorPosX(LabelWidth());
    ImGui::BeginDisabled(!ready || m_job.Active());
    if (ImGui::Button("Copy the public key")) StartExportPublicKey(false);
    ImGui::SameLine();
    if (ImGui::Button("Save the public key as...")) StartExportPublicKey(true);
    ImGui::EndDisabled();

    Section("4. Security key",
            "A FIDO2 security key (YubiKey, Nitrokey, SoloKey, Titan...) can be required, with the passphrase, to "
            "open a locked file or a private key: tick \"Security key\" when locking. Set the key up once here, "
            "and a backup key too if you have one. It needs a PIN, and keeps one ChaffVault entry (one of its "
            "passkey slots).");
    std::string hwWhy;
    const bool hwAvailable = hwkey::Available(hwWhy);
    if (!hwAvailable) {
        ImGui::TextDisabled("%s", hwWhy.c_str());
    } else {
        if (hwkey::kAppAsksPin) {
            ImGui::AlignTextToFramePadding();
            ImGui::TextUnformatted("PIN");
            ImGui::SameLine(LabelWidth());
            ImGui::SetNextItemWidth(ImGui::GetFontSize() * 10.0f);
            ImGui::InputTextWithHint("##setuppin", "the key's PIN", k.setupPin.s, sizeof(k.setupPin.s),
                                     ImGuiInputTextFlags_Password);
        }
        const bool pinOk = !hwkey::kAppAsksPin || k.setupPin.s[0];
        ImGui::BeginDisabled(!m_selfTest.Passed() || !pinOk || m_job.Active());
        if (hwkey::kAppAsksPin) ImGui::SetCursorPosX(LabelWidth());
        if (ImGui::Button("Set up a security key...")) StartSetupHardwareKey();
        ImGui::SameLine();
        if (ImGui::Button("Test it")) StartTestHardwareKey();
        ImGui::EndDisabled();
        ImGui::SameLine();
        HelpMarker("Set up: makes ChaffVault's entry on the key. Doing it again on a key already set up replaces the "
                   "entry, and the files locked with the old one can no longer be opened.\n\n"
                   "Test: asks the key for its answer, to check it is set up and works.");
    }
    EndPage();
}

void App::StartCreateKeys()
{
    KeysPage& k = m_keys;
    const std::string name = k.name, privOut = k.privOut, pubOut = k.pubOut;
    chaff::MainPasswords pwIn;
    pwIn.a = k.pass.Str();
    k.hw.Apply(pwIn);
    const std::string hwPin = k.hw.pin.Str(), hwPin2 = k.hw.backupPin.Str();
    auto go = [this, name, privOut, pubOut, pwIn, hwPin, hwPin2] {
        auto pub = std::make_shared<chaff::PublicKey>();
        m_job.Start("Creating your keys",
            [=](Job& job) {
                const chaff::MainPasswords pw = WithHardwareKey(job, m_hwnd, hwPin, pwIn, hwPin2);
                job.Report("Creating your keys", 0.0);
                const chaff::PrivateKey key = chaff::PrivateKey::Generate(name);
                const std::vector<uint8_t> locked = chaff::LockPrivateKey(key, pw);
                const std::string text = chaff::EncodePublicKey(key.Public());
                platform::FileSink priv(privOut), pubSink(pubOut);
                priv.Write(locked.data(), locked.size());
                pubSink.Write(reinterpret_cast<const uint8_t*>(text.data()), text.size());
                priv.Commit();
                pubSink.Commit();
                *pub = key.Public();
            },
            [this, privOut, pubOut, pub] {
                ShowMessage("Keys created",
                    "Private key:\n" + privOut + "\nKeep it, and its passphrase, safe. Anyone with both can open the files "
                    "locked for you; without them, nobody can, not even you.\n\nPublic key:\n" + pubOut +
                    "\nGive it to the people who will lock files for you. It cannot unlock anything.\n\n"
                    "Its six words: " + pub->Fingerprint() + "\nTell them these words (by phone or in person) so they "
                    "can check that the key they received is yours.",
                    pubOut);
                platform::SecureWipe(m_keys.pass.s, sizeof(m_keys.pass.s));
                m_keys.privEdited = m_keys.pubEdited = false;
                m_keys.privOut.clear();
                m_keys.pubOut.clear();
            });
    };
    std::string existing;
    for (const std::string& o : { privOut, pubOut })
        if (platform::FileExists(o)) existing += (existing.empty() ? "" : "\n") + o;
    if (!existing.empty()) ConfirmOverwrite(existing, go);
    else go();
}

void App::StartExportPublicKey(bool save)
{
    KeysPage& k = m_keys;
    std::string out;
    if (save && !platform::SaveFileDialog(m_hwnd, "Save the public key as", "public key.txt", out)) return;
    const std::string keyPath = k.privFile.path;
    chaff::MainPasswords pwIn;
    pwIn.a = k.privPass.Str();
    k.privHw.Apply(pwIn);
    const std::string hwPin = k.privHw.pin.Str();
    auto text = std::make_shared<std::string>();
    auto fpr = std::make_shared<std::string>();
    m_job.Start("Opening the private key",
        [=](Job& job) {
            const chaff::MainPasswords pw = WithHardwareKey(job, m_hwnd, hwPin, pwIn);
            job.Report("Opening the private key", 0.0);
            const std::vector<uint8_t> file = platform::ReadFileBytes(keyPath, 1024 * 1024);
            std::unique_ptr<chaff::PrivateKey> key;
            try {
                key = std::make_unique<chaff::PrivateKey>(chaff::UnlockPrivateKey(file, pw));
            } catch (const chaff::Cancelled&) {
                throw;
            } catch (const chaff::Error&) {
                throw chaff::Error("The private key does not open: wrong passphrase, or not a private key file.");
            }
            *text = chaff::EncodePublicKey(key->Public());
            *fpr = key->Public().Fingerprint();
            if (!out.empty()) {
                platform::FileSink sink(out);
                sink.Write(reinterpret_cast<const uint8_t*>(text->data()), text->size());
                sink.Commit();
            }
        },
        [this, out, text, fpr] {
            if (out.empty()) {
                ImGui::SetClipboardText(text->c_str());
                ShowMessage("Public key copied", "Your public key is on the clipboard: paste it into an email or a "
                            "message.\n\nIts six words: " + *fpr);
            } else {
                ShowMessage("Public key saved", "Your public key:\n" + out + "\n\nIts six words: " + *fpr, out);
            }
            platform::SecureWipe(m_keys.privPass.s, sizeof(m_keys.privPass.s));
        });
}

void App::ShowMessage(const std::string& title, const std::string& text, const std::string& revealPath)
{
    m_msgTitle = title;
    m_msgText = text;
    m_msgReveal = revealPath;
    m_msgPending = true;
}

void App::Confirm(const std::string& title, const std::string& text, const std::string& yes, std::function<void()> go)
{
    m_confirmTitle = title;
    m_confirmButton = yes;
    m_confirmText = text;
    m_confirmYes = std::move(go);
    m_confirmPending = true;
}

void App::StartSetupHardwareKey()
{
    const std::string pin = m_keys.setupPin.Str();
    auto go = [this, pin] {
        m_job.Start("Setting up the security key",
            [=](Job& job) {
                job.Report(hwkey::kAppAsksPin ? "Touch your security key" : "Waiting for the security key", 0.0);
                hwkey::Setup(m_hwnd, pin);
            },
            [this] {
                platform::SecureWipe(m_keys.setupPin.s, sizeof(m_keys.setupPin.s));
                ShowMessage("Security key ready",
                    "The security key is set up for ChaffVault. To use it, tick \"Security key\" when locking a file "
                    "(Advanced options) or creating your keys.\n\nKeep it safe: the files locked with it cannot be "
                    "opened without it, and a second key does not replace it. Setting this key up again, or resetting "
                    "it, also makes them impossible to open.");
            });
    };
    Confirm("Set up the security key?",
            "ChaffVault will make its entry on the security key plugged in now. You will be asked for the key's PIN "
            "(and to create one if it has none) and to touch it.\n\nIf this key was already set up for ChaffVault, "
            "its entry is replaced: the files locked with it before can no longer be opened.",
            "Set up", go);
}

void App::StartTestHardwareKey()
{
    const std::string pin = m_keys.setupPin.Str();
    m_job.Start("Testing the security key",
        [=](Job& job) {
            chaff::MainPasswords m;
            m.hardwareKey.assign(64, 0);
            (void)WithHardwareKey(job, m_hwnd, pin, m);
        },
        [this] {
            ShowMessage("Security key", "The security key answered: it is set up for ChaffVault and works.");
        });
}

void App::ConfirmOverwrite(const std::string& path, std::function<void()> go)
{
    m_confirmTitle = "Replace file?";
    m_confirmButton = "Replace";
    m_confirmText = "This file already exists:\n" + path + "\n\nReplace it?";
    m_confirmYes = std::move(go);
    m_confirmPending = true;
}

void App::DrawModals()
{
    const ImVec2 center = ImGui::GetMainViewport()->GetCenter();
    const float fs = ImGui::GetFontSize();

    // Progress with time estimate
    if (m_job.Active() && !ImGui::IsPopupOpen("Please wait")) ImGui::OpenPopup("Please wait");
    ImGui::SetNextWindowPos(center, ImGuiCond_Always, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(fs * 26.0f, 0));
    if (ImGui::BeginPopupModal("Please wait", nullptr, ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                                                       ImGuiWindowFlags_NoScrollbar)) {
        if (!m_job.Active()) {
            ImGui::CloseCurrentPopup();
        } else {
            std::string stage;
            double fraction = 0.0;
            m_job.Snapshot(stage, fraction);
            const double elapsed = m_job.ElapsedSeconds();
            ImGui::TextUnformatted(m_job.Title().c_str());
            ImGui::TextDisabled("%s", stage.c_str());
            char pct[16];
            std::snprintf(pct, sizeof(pct), "%d%%", (int)(fraction * 100.0 + 0.5));
            ImGui::ProgressBar((float)fraction, ImVec2(-FLT_MIN, 0), pct);
            if (fraction > 0.03 && elapsed > 1.5) ImGui::TextDisabled("%s", Duration(elapsed * (1.0 - fraction) / fraction).c_str());
            else ImGui::TextDisabled("Estimating time...");
            ImGui::BeginDisabled(m_job.Cancelled());
            if (ImGui::Button("Cancel", ImVec2(-FLT_MIN, 0))) m_job.Cancel();
            ImGui::EndDisabled();
        }
        ImGui::EndPopup();
    }

    // Overwrite confirmation
    const std::string confirmId = m_confirmTitle + "###confirm";
    if (m_confirmPending && !m_job.Active()) { ImGui::OpenPopup(confirmId.c_str()); m_confirmPending = false; }
    ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (ImGui::BeginPopupModal(confirmId.c_str(), nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoScrollbar)) {
        ImGui::PushTextWrapPos(fs * 34.0f);
        ImGui::TextUnformatted(m_confirmText.c_str());
        ImGui::PopTextWrapPos();
        ImGui::Spacing();
        if (ImGui::Button(m_confirmButton.c_str(), ImVec2(fs * 7.0f, 0))) {
            ImGui::CloseCurrentPopup();
            auto go = std::move(m_confirmYes);
            m_confirmYes = nullptr;
            if (go) go();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(fs * 7.0f, 0)) || ImGui::IsKeyPressed(ImGuiKey_Escape)) {
            m_confirmYes = nullptr;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    // Messages
    if (m_msgPending && !m_job.Active()) { ImGui::OpenPopup("Message###msg"); m_msgPending = false; }
    ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSizeConstraints(ImVec2(fs * 18.0f, 0), ImVec2(fs * 38.0f, FLT_MAX));
    const std::string title = m_msgTitle + "###msg";
    if (ImGui::BeginPopupModal(title.c_str(), nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoScrollbar)) {
        ImGui::PushTextWrapPos(fs * 36.0f);
        ImGui::TextUnformatted(m_msgText.c_str());
        ImGui::PopTextWrapPos();
        ImGui::Spacing();
        if (!m_msgReveal.empty()) {
            if (ImGui::Button("Open folder", ImVec2(fs * 7.0f, 0))) {
                platform::RevealInExplorer(m_msgReveal);
                ImGui::CloseCurrentPopup();
            }
            ImGui::SameLine();
        }
        if (ImGui::Button("OK", ImVec2(fs * 7.0f, 0)) || ImGui::IsKeyPressed(ImGuiKey_Enter))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}
