#include "App.h"
#include "BuildInfo.h"
#include "Hardening.h"

#include "misc/cpp/imgui_stdlib.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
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
    ::SecureZeroMemory(buf.s, sizeof(buf.s));
    std::memcpy(buf.s, v.data(), std::min(v.size(), sizeof(buf.s) - 1));
}

// Label | field | [Words] [Random] | [Use] | strength
void PasswordRow(const char* label, const char* id, PasswordBuf& buf, bool editable, bool& show,
                 bool generators, bool* enable = nullptr, const char* enableLabel = nullptr, bool enableEditable = true)
{
    ImGui::PushID(id);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted(label);
    ImGui::SameLine(LabelWidth());
    ImGui::BeginDisabled(!editable);
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 17.0f);
    ImGui::InputTextWithHint("##pw", "type a passphrase", buf.s, sizeof(buf.s), show ? 0 : ImGuiInputTextFlags_Password);
    if (generators) {
        ImGui::SameLine();
        if (ImGui::Button("Words")) { SetBuf(buf, chaff::GeneratePassphrase(6)); show = true; }
        ImGui::SetItemTooltip("Generate 6 random words (about 77 bits). Easy to remember and type.\nWrite it down: a lost passphrase cannot be recovered.");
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

void SuitePicker(const char* id, chaff::CipherSuite& suite)
{
    ImGui::PushID(id);
    const auto& ciphers = chaff::AvailableCiphers();
    for (int layer = 0; layer < chaff::kMaxCipherLayers; ++layer) {
        ImGui::PushID(layer);
        char label[32];
        std::snprintf(label, sizeof(label), "Layer %d", layer + 1);
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted(label);
        ImGui::SameLine(LabelWidth());
        const chaff::CipherInfo* cur = chaff::FindCipher(suite.layers[layer]);
        ImGui::SetNextItemWidth(ImGui::GetFontSize() * 14.0f);
        if (ImGui::BeginCombo("##cipher", cur ? cur->name : "(none)")) {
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
        if (cur) { ImGui::SameLine(); ImGui::TextDisabled("%s", cur->family); }
        ImGui::PopID();
    }
    std::string why;
    if (!chaff::IsValidSuite(suite, &why)) ColoredText(kRed, why);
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
bool FileRow(const char* id, FilePick& pick, HWND hwnd, const wchar_t* title)
{
    ImGui::PushID(id);
    const float buttonW = ImGui::GetFontSize() * 6.0f;
    std::string shown = pick.path;
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - buttonW - ImGui::GetStyle().ItemSpacing.x);
    ImGui::InputTextWithHint("##path", "Click Browse, or drop a file on this window", &shown, ImGuiInputTextFlags_ReadOnly);
    ImGui::SameLine();
    bool changed = false;
    std::string picked;
    if (ImGui::Button("Browse...", ImVec2(buttonW, 0)) && platform::OpenFileDialog(hwnd, title, picked)) {
        pick.Set(picked);
        changed = true;
    }
    if (pick.size >= 0) ImGui::TextDisabled("Size: %s bytes", FormatBytes((uint64_t)pick.size).c_str());
    else if (!pick.path.empty()) ColoredText(kRed, "This file cannot be opened.");
    ImGui::PopID();
    return changed;
}

void WipeString(std::string& s)
{
    if (!s.empty()) ::SecureZeroMemory(s.data(), s.size());
    s.clear();
}

// "Main: Main_A length must be 8..256" -> "Password A length must be 8..256"
std::string Friendly(std::string m, bool simple)
{
    for (const char* p : { "Main: ", "Decoy: " })
        if (m.rfind(p, 0) == 0) m.erase(0, std::strlen(p));
    if (m.find("too weak") != std::string::npos && simple) {
        const size_t open = m.find('(');
        const std::string bits = open != std::string::npos ? m.substr(open, m.find(')') - open + 1) : "";
        return "Passphrase too weak " + bits + ": use 6 random words, or press Words.";
    }
    struct { const char* from; const char* to; } map[] = {
        { "Main_A", simple ? "the passphrase" : "password A" }, { "Main_B", "password B" },
        { "Main_C", "password C" }, { "Main_D", "password D" }, { "Decoy_A", "decoy password A" },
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
    const fs::path p(platform::Utf8ToWide(pathUtf8));
    for (int i = 2; i < 1000; ++i) {
        fs::path c = p.parent_path() / (p.stem().wstring() + L" (" + std::to_wstring(i) + L")" + p.extension().wstring());
        const std::string s = platform::WideToUtf8(c.wstring());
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
    if (in.size() > ext.size() && _stricmp(in.c_str() + in.size() - ext.size(), ext.c_str()) == 0)
        return UniquePath(in.substr(0, in.size() - ext.size()));
    return UniquePath(in + ".unlocked");
}

std::string SharePath(const std::string& base, int i) { return base + "." + std::to_string(i); }

// "report.pdf.3" -> "report.pdf": the name a share's file came from.
std::string JoinSuggestion(const std::string& share)
{
    if (share.empty()) return {};
    const size_t dot = share.find_last_of('.');
    const size_t slash = share.find_last_of("\\/");
    if (dot != std::string::npos && dot + 1 < share.size() && (slash == std::string::npos || dot > slash) &&
        share.find_first_not_of("0123456789", dot + 1) == std::string::npos)
        return UniquePath(share.substr(0, dot));
    return UniquePath(share + ".joined");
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
    }
    return m;
}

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
    for (PasswordBuf* p : { &a, &b, &c, &d, &da, &db, &dc }) ::SecureZeroMemory(p->s, sizeof(p->s));
    if (!keyfileDigest.empty()) ::SecureZeroMemory(keyfileDigest.data(), keyfileDigest.size());
    keyfileDigest.clear();
}

void FilePick::Set(const std::string& p)
{
    path = p;
    Refresh();
}

void FilePick::Refresh()
{
    size = platform::FileSize(path);
}

// =============================================================================================
// App
// =============================================================================================
App::App(HWND hwnd) : m_hwnd(hwnd) {}

App::~App()
{
    m_job.Cancel();
    m_lock.setup.Wipe();
    m_unlock.setup.Wipe();
}

void App::Frame()
{
    std::string error;
    bool cancelled = false;
    if (m_job.Poll(error, cancelled)) {
        if (cancelled) ShowMessage("Cancelled", "The operation was cancelled. No output file was kept.");
        else if (!error.empty()) ShowMessage("Something went wrong", error);
    }

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::Begin("##root", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                 ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus);
    switch (m_screen) {
    case Screen::Home:   DrawHome(); break;
    case Screen::Lock:   DrawLock(); break;
    case Screen::Unlock: DrawUnlock(); break;
    case Screen::Fake:   DrawFake(); break;
    case Screen::Split:  DrawSplit(); break;
    case Screen::About:  DrawAbout(); break;
    }
    ImGui::End();
    DrawModals();
}

void App::OnFileDropped(const std::string& path)
{
    if (m_job.Active()) return;
    switch (m_screen) {
    case Screen::Unlock: m_unlock.file.Set(path); break;
    case Screen::Fake:   m_fake.reference.Set(path); break;
    case Screen::Lock:   m_lock.file.Set(path); break;
    case Screen::Split:
        if (m_split.join) { FilePick f; f.Set(path); m_split.parts.push_back(f); }
        else m_split.file.Set(path);
        break;
    default: {
        const std::string ext = ".locked";
        const bool looksLocked = path.size() > ext.size() &&
                                 _stricmp(path.c_str() + path.size() - ext.size(), ext.c_str()) == 0;
        if (looksLocked) { m_unlock.file.Set(path); m_screen = Screen::Unlock; }
        else             { m_lock.file.Set(path);   m_screen = Screen::Lock; }
        break;
    }
    }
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
    ImGui::SetItemTooltip("Show extra passwords, keyfile, decoy, cipher choice, key derivation and noise level.\n"
                          "When off, safe defaults are used and those settings are ignored.");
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
    if (entry("Lock a file", "Encrypt a copy of any file, of any size.", "Your original stays untouched."))
        m_screen = Screen::Lock;
    if (entry("Unlock a file", "Get the original back with your passphrase.", "Encryption and noise level are detected."))
        m_screen = Screen::Unlock;
    if (entry("Fake container", "Create a noise file that looks locked.", "Nobody can tell it from a real one."))
        m_screen = Screen::Fake;
    if (entry("Split or join", "Split a file into shares, any few of which rebuild it.", "One share alone reveals nothing."))
        m_screen = Screen::Split;
    if (entry("About", "How ChaffVault protects your files.", "Algorithms, formats and credits."))
        m_screen = Screen::About;

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    CenteredText("Tip: drop a file on this window to lock it (or a .locked file to unlock it).");
    ImGui::Spacing();
    if (left > 0) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + left);
    ImGui::Checkbox("Advanced options", &m_advanced);
    ImGui::SameLine();
    HelpMarker("Off: one passphrase and safe defaults (recommended).\n"
               "On: extra passwords, keyfile, decoy file, cipher choice, key derivation and noise level.");
}

void App::DrawAbout()
{
    if (!PageHeader("About ChaffVault", "Version " CHAFFVAULT_VERSION " (the version is the build date).")) {
        m_screen = Screen::Home;
        return;
    }
    ImGui::BeginChild("##about");
    Section("Privacy of this window");
    if (ImGui::Checkbox("Hide this window from screenshots, screen recording and screen sharing", &m_captureProtected))
        hardening::SetCaptureProtection(m_hwnd, m_captureProtected);
    ImGui::SameLine();
    HelpMarker("On by default. Programs that capture the screen (including malware and remote-viewing tools) "
               "see a blank window instead of your passphrases. Turn it off to take a screenshot of ChaffVault; "
               "it is on again the next time ChaffVault starts (unless it is started with --allow-capture).");

    Section("How your file is protected");
    ImGui::TextWrapped(
        "1. Your passphrase (plus any extra passwords and keyfile) goes through Argon2id or scrypt, which are "
        "deliberately slow and memory-hungry, so guessing passphrases is very expensive.\n\n"
        "2. The file is compressed when that makes it smaller, then encrypted by a cascade of 1 to 3 ciphers, "
        "each with its own key (default AES-256, Serpent-256 and XChaCha20), and authenticated twice, with "
        "HMAC-SHA512 and BLAKE2b: any change or wrong passphrase is detected.\n\n"
        "3. The encrypted data is shuffled and scattered among random noise. The locked file has no header and "
        "looks like random bytes, exactly like a fake container.\n\n"
        "4. Optionally, a decoy file is hidden in the same container with other passwords. Under pressure you can "
        "reveal the decoy; nothing shows that another file exists.");

    Section("Versions and old files");
    ImGui::TextWrapped(
        "Locked files store no version. Unlocking tries every container format this build knows, so files made "
        "by any older build always open. A file made by a newer build may use a format this one does not know.");
    for (int id : { 6, 5, 4, 3, 2, 1 }) ImGui::BulletText("%s", chaff::FormatName(id).c_str());

    Section("Algorithms");
    for (const chaff::CipherInfo& c : chaff::AvailableCiphers()) ImGui::BulletText("Cipher: %s (%s)", c.name, c.family);
    ImGui::BulletText("Key derivation: %s (default)", chaff::KdfDescription(chaff::Kdf::Argon2id).c_str());
    ImGui::BulletText("Key derivation: %s (stronger)", chaff::KdfDescription(chaff::Kdf::Argon2idStrong).c_str());
    ImGui::BulletText("Key derivation: %s", chaff::KdfDescription(chaff::Kdf::Scrypt).c_str());
    ImGui::BulletText("Authentication: HMAC-SHA512 and keyed BLAKE2b-512 (formats 4 to 6; HMAC-SHA512 alone before).");
    ImGui::BulletText("Compression: DEFLATE, only when it makes the locked file smaller (formats 4 to 6).");
    ImGui::BulletText("Secret sharing: Shamir's scheme over GF(2^8), with a SHA-512 check.");
    ImGui::BulletText("Randomness: OS generator mixed with CPU RDSEED/RDRAND.");

    Section("Credits");
    ImGui::TextWrapped("Built with Dear ImGui, Crypto++ and the Argon2 reference implementation. "
                       "Passphrase words: EFF Large Wordlist (Electronic Frontier Foundation, CC BY 3.0 US).");
    ImGui::TextWrapped("This program was not written for illegal use. Usage that may violate your country's laws is forbidden.");
    ImGui::EndChild();
}

// ---------------------------------------------------------------------------------------------
// Shared sections
// ---------------------------------------------------------------------------------------------
void App::DrawPassphrase(SetupState& s, bool forLock)
{
    PasswordRow("Passphrase", "##a", s.a, true, s.show, forLock);
    ImGui::SetCursorPosX(LabelWidth());
    ImGui::Checkbox("Show", &s.show);

    if (forLock) {
        const chaff::CheckResult mc = chaff::CheckMainPasswords(s.Main(m_advanced));
        ImGui::SetCursorPosX(LabelWidth());
        ImGui::BeginGroup();
        if (!s.a.s[0])
            ImGui::TextDisabled("Use at least 6 random words, or press Words to generate them.");
        else if (!mc.ok)
            ColoredText(kRed, Friendly(mc.message, !m_advanced));
        else
            ColoredText(kGreen, "Strong enough. Write it down: a lost passphrase cannot be recovered.");
        ImGui::EndGroup();
    }

    if (!m_advanced) {
        if (!forLock) {
            ImGui::SetCursorPosX(LabelWidth());
            ImGui::TextDisabled("Locked with extra passwords or a keyfile? Turn on Advanced options.");
        }
        return;
    }

    ImGui::Spacing();
    ImGui::SetCursorPosX(LabelWidth());
    ImGui::TextDisabled("Extra passwords (optional). The passphrase above is password A.");
    ImGui::SameLine();
    HelpMarker("Each extra password must be guessed too, so they add up. Password D also protects the noise "
               "and is shared with the decoy. Unused passwords are the same as password A.");
    PasswordRow("Password B", "##b", s.b, s.enB, s.show, forLock, &s.enB, "Use B");
    PasswordRow("Password C", "##c", s.c, s.enC, s.show, forLock, &s.enC, "Use C");
    PasswordRow("Password D", "##d", s.d, s.enD, s.show, forLock, &s.enD, "Use D");
    if (forLock) {
        const chaff::CheckResult mc = chaff::CheckMainPasswords(s.Main(true));
        ImGui::SetCursorPosX(LabelWidth());
        SetStrengthBar(mc.setBits, chaff::kMinMainSetBits);
    }
    ImGui::Spacing();
    DrawKeyfile(s);
}

void App::DrawKeyfile(SetupState& s)
{
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Keyfile");
    ImGui::SameLine(LabelWidth());
    const float buttons = ImGui::GetFontSize() * 9.5f;
    std::string shown = s.keyfilePath;
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - buttons);
    ImGui::InputTextWithHint("##keyfile", "(none) - optional second factor", &shown, ImGuiInputTextFlags_ReadOnly);
    ImGui::SameLine();
    if (ImGui::Button("Browse...##kf")) {
        std::string picked;
        if (platform::OpenFileDialog(m_hwnd, L"Select a keyfile (any file that never changes)", picked)) {
            try {
                const std::vector<uint8_t> content = platform::ReadFileBytes(picked, 64ull * 1024 * 1024);
                if (content.empty()) throw std::runtime_error("The keyfile is empty.");
                s.keyfileDigest = chaff::KeyfileDigest(content);
                s.keyfilePath = picked;
            } catch (const std::exception& e) {
                ShowMessage("Keyfile", e.what());
            }
        }
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(s.keyfilePath.empty());
    if (ImGui::Button("Clear##kf")) {
        ::SecureZeroMemory(s.keyfileDigest.data(), s.keyfileDigest.size());
        s.keyfileDigest.clear();
        s.keyfilePath.clear();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    HelpMarker("Any file (up to 64 Mb) that is needed, together with the passwords, to unlock. Keep a copy "
               "and never modify it: without the exact same file the locked file cannot be opened.");
}

void App::DrawOutput(const char* id, std::string& out, bool& edited, const std::string& suggestion,
                     const wchar_t* dialogTitle, bool existsNote)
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
    if (!PageHeader("Lock a file", "Encrypts a copy of a file and hides it in noise. The original is not changed.")) {
        m_screen = Screen::Home;
        return;
    }
    LockPage& p = m_lock;
    SetupState& s = p.setup;
    const float footer = ImGui::GetFrameHeight() * 1.6f + ImGui::GetStyle().ItemSpacing.y * 3;

    ImGui::BeginChild("##lock", ImVec2(0, -footer));
    Section("1. File to lock", "Any file, any size. To lock several files, put them in a zip archive first.");
    FileRow("##file", p.file, m_hwnd, L"Select the file to lock");

    Section("2. Passphrase", "The only thing needed to unlock (unless Advanced options add more). "
                             "Six random words are strong and easy to remember.");
    DrawPassphrase(s, true);

    if (m_advanced) {
        Section("Decoy (optional)",
                "A second, harmless file hidden in the same container with other passwords. If you are forced to "
                "unlock, give the decoy passwords: the decoy comes out, and nothing shows that more is hidden.");
        ImGui::Checkbox("Hide a decoy file in the same container", &s.decoyOn);
        if (s.decoyOn) {
            if (!s.enD)
                ColoredText(kRed, "A decoy needs password D (shared by the secret and the decoy): turn on \"Use D\" above.");
            FileRow("##decoy", p.decoyFile, m_hwnd, L"Select the decoy file");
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
            PasswordRow("Decoy A", "##da", s.da, true, s.show, true);
            PasswordRow("Decoy B", "##db", s.db, s.denB, s.show, true, &s.denB, "Use B");
            PasswordRow("Decoy C", "##dc", s.dc, s.denC, s.show, true, &s.denC, "Use C");
            const chaff::CheckResult dc = chaff::CheckDecoyPasswords(s.Decoy(true), s.Main(true));
            if (!dc.ok) ColoredText(kRed, Friendly(dc.message, false));
            ImGui::TextDisabled("To open the decoy later: decoy passwords as A / B / C, plus the same password D.");
            ImGui::Spacing();
            ImGui::TextUnformatted("Decoy encryption");
            SuitePicker("##decoysuite", s.decoySuite);
        }

        Section("Encryption and noise", "Defaults are strong. Unlocking detects every one of these settings.");
        SuitePicker("##mainsuite", s.mainSuite);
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
        NoiseSlider(s.noise);
        ImGui::SetCursorPosX(LabelWidth());
        ImGui::Checkbox("Compress before locking", &s.compress);
        ImGui::SameLine();
        HelpMarker("On by default. Text, documents and databases are compressed first, which makes the locked file "
                   "smaller. Photos, videos and archives are already compressed: they are detected and stored as they "
                   "are. Locking a compressible file reads it twice (once to measure, once to lock).");
    }

    Section("3. Save the locked file as", "A new file is created. The original file is never modified.");
    DrawOutput("##out", p.out, p.outEdited, LockSuggestion(p.file.path), L"Save the locked file as");
    if (p.file.size > 0) {
        const int noise = m_advanced ? s.noise : chaff::kDefaultNoiseLevel;
        const uint64_t hi = chaff::LockedBinarySizeMax((uint64_t)p.file.size, noise);
        const uint64_t freeSpace = platform::FreeDiskSpace(p.out.empty() ? p.file.path : p.out);
        const bool compress = !m_advanced || s.compress;
        std::string line = (compress ? "Locked file: up to " : "Locked file: about ") + FormatBytes(hi) + " bytes" +
                           (compress ? " (smaller if it compresses)" : "");
        if (freeSpace != UINT64_MAX) line += "  -  free space: " + FormatBytes(freeSpace) + " bytes";
        if (freeSpace != UINT64_MAX && freeSpace < hi) ColoredText(kRed, line + "  (not enough space)");
        else ImGui::TextDisabled("%s", line.c_str());
    }
    ImGui::EndChild();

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
    if (p.file.path.empty()) return "Choose the file to lock.";
    if (p.file.size < 0) return "The file cannot be opened.";
    if (p.file.size == 0) return "The file is empty.";
    const chaff::MainPasswords main = s.Main(m_advanced);
    const chaff::CheckResult mc = chaff::CheckMainPasswords(main);
    if (!mc.ok) return s.a.s[0] ? Friendly(mc.message, !m_advanced) : "Enter or generate a passphrase.";
    if (m_advanced) {
        if (!chaff::IsValidSuite(s.mainSuite)) return "Check the encryption layers.";
        if (s.decoyOn) {
            const chaff::CheckResult dc = chaff::CheckDecoyPasswords(s.Decoy(true), main);
            if (!dc.ok) {
                const std::string m = Friendly(dc.message, false);
                return m.find("ecoy") != std::string::npos ? m : "Decoy: " + m;
            }
            if (p.decoyFile.size <= 0) return "Choose the decoy file.";
            if ((uint64_t)p.decoyFile.size > chaff::DecoySizeRange((uint64_t)p.file.size, s.noise).sup)
                return "The decoy is too large.";
            if (!chaff::IsValidSuite(s.decoySuite)) return "Check the decoy encryption layers.";
        }
    }
    if (p.out.empty()) return "Choose where to save the locked file.";
    if (platform::SamePath(p.out, p.file.path)) return "Save under a different name (the original is never overwritten).";
    if (m_advanced && s.decoyOn && platform::SamePath(p.out, p.decoyFile.path)) return "Do not overwrite the decoy file.";
    return {};
}

void App::StartLock()
{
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
    const uint64_t needed = chaff::LockedBinarySizeMax((uint64_t)p.file.size, opt.noiseIndex);
    const uint64_t freeSpace = platform::FreeDiskSpace(p.out);
    if (freeSpace != UINT64_MAX && freeSpace < needed) {
        ShowMessage("Not enough space", "The locked file needs up to " + FormatBytes(needed) + " bytes, but only " +
                    FormatBytes(freeSpace) + " are free on that drive.");
        return;
    }

    const std::string in = p.file.path, decoyIn = p.decoyFile.path, out = p.out;
    const chaff::MainPasswords main = s.Main(adv);
    const chaff::DecoyPasswords decoy = s.Decoy(adv);
    const uint64_t size = (uint64_t)p.file.size;

    auto go = [this, in, decoyIn, out, main, decoy, opt, size] {
        auto written = std::make_shared<uint64_t>(0);
        m_job.Start("Locking",
            [=](Job& job) {
                platform::FileSource src(in);
                std::unique_ptr<platform::FileSource> decoySrc;
                if (decoy.enabled) decoySrc = std::make_unique<platform::FileSource>(decoyIn);
                platform::FileSink sink(out);   // deleted automatically if anything fails
                chaff::Lock(src, decoySrc.get(), sink, main, decoy, opt, &job);
                sink.Commit();
                *written = sink.Written();
            },
            [this, out, written, opt, decoy, size] {
                std::string msg = "Your file is locked:\n" + out + "\n\n" + FormatBytes(*written) + " bytes  -  " +
                                  chaff::SuiteName(opt.mainSuite) + "  -  " + chaff::KdfName(opt.kdf) + "  -  noise " +
                                  std::to_string(chaff::GetNoiseLevel(opt.noiseIndex).percent) + "%";
                if (*written < chaff::LockedBinarySize(size, opt.noiseIndex)) msg += "  -  compressed";
                if (decoy.enabled) msg += "\nDecoy inside, encrypted with " + chaff::SuiteName(opt.decoySuite) + ".";
                msg += "\n\nThe original file was not changed. Keep your passphrase safe.";
                ShowMessage("Locked", msg, out);
                m_lock.outEdited = false;
            });
    };
    if (platform::FileExists(out)) ConfirmOverwrite(out, go);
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

    ImGui::BeginChild("##unlock", ImVec2(0, -footer));
    Section("1. Locked file", "The file created by Lock (any name). Encryption, noise level and format are detected.");
    FileRow("##file", p.file, m_hwnd, L"Select the locked file");
    if (p.file.size >= 0 && !chaff::IsValidLockedSize((uint64_t)p.file.size))
        ColoredText(kRed, "This file is too small to be a locked file.");

    Section("2. Passphrase", "The passphrase used to lock. For a decoy, the decoy passphrase (with the same password D).");
    DrawPassphrase(s, false);

    Section("3. Save the unlocked file as", "A new file is created. The locked file is never modified.");
    DrawOutput("##out", p.out, p.outEdited, UnlockSuggestion(p.file.path), L"Save the unlocked file as");
    ImGui::TextDisabled("The unlocked copy is not encrypted. Deleting it later may not erase it from SSDs or backups.");
    ImGui::EndChild();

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
    if (p.file.path.empty()) return "Choose the locked file.";
    if (p.file.size < 0) return "The file cannot be opened.";
    if (!chaff::IsValidLockedSize((uint64_t)p.file.size)) return "Not a locked file (too small).";
    const chaff::CheckResult uc = chaff::CheckUnlockPasswords(p.setup.Main(m_advanced));
    if (!uc.ok) return p.setup.a.s[0] ? Friendly(uc.message, !m_advanced) : "Enter the passphrase.";
    if (p.out.empty()) return "Choose where to save the unlocked file.";
    if (platform::SamePath(p.out, p.file.path)) return "Save under a different name.";
    return {};
}

void App::StartUnlock()
{
    const UnlockPage& p = m_unlock;
    const uint64_t needed = chaff::EstimatedUnlockedSize((uint64_t)p.file.size, 0);
    const uint64_t freeSpace = platform::FreeDiskSpace(p.out);
    if (freeSpace != UINT64_MAX && freeSpace < needed) {
        ShowMessage("Not enough space", "The unlocked file may need up to " + FormatBytes(needed) + " bytes, but only " +
                    FormatBytes(freeSpace) + " are free on that drive.");
        return;
    }
    const std::string in = p.file.path, out = p.out;
    const chaff::MainPasswords main = p.setup.Main(m_advanced);

    auto go = [this, in, out, main] {
        auto info = std::make_shared<chaff::UnlockInfo>();
        m_job.Start("Unlocking",
            [=](Job& job) {
                platform::FileSource src(in);
                platform::FileSink sink(out);   // deleted if the check fails or on cancel
                *info = chaff::Unlock(src, sink, main, -1, &job);
                sink.Commit();
            },
            [this, out, info] {
                ShowMessage("Unlocked",
                    "Your file is unlocked:\n" + out + "\n\n" + FormatBytes(info->plainSize) + " bytes" +
                    (info->compressed ? " (stored compressed: " + FormatBytes(info->storedSize) + " bytes)" : std::string()) +
                    "\n\nDetected: " + chaff::SuiteName(info->suite) + ", noise " +
                    std::to_string(chaff::GetNoiseLevel(info->noiseIndex).percent) + "%, " +
                    chaff::FormatName(info->formatId) + ".",
                    out);
                m_unlock.outEdited = false;
            });
    };
    if (platform::FileExists(out)) ConfirmOverwrite(out, go);
    else go();
}

// ---------------------------------------------------------------------------------------------
// Fake container
// ---------------------------------------------------------------------------------------------
void App::DrawFake()
{
    if (!PageHeader("Create a fake container", "A file of pure random noise that looks exactly like a locked file.")) {
        m_screen = Screen::Home;
        return;
    }
    FakePage& p = m_fake;
    const float footer = ImGui::GetFrameHeight() * 1.6f + ImGui::GetStyle().ItemSpacing.y * 3;

    ImGui::BeginChild("##fake", ImVec2(0, -footer));
    ImGui::TextWrapped("Fake containers contain no data and have no password, yet they cannot be told apart from "
                       "locked files. Keeping a few around makes it impossible to tell which file holds something.");

    Section("1. Size", "The fake gets the size a locked copy of the chosen file would have.");
    ImGui::TextUnformatted("Make it as big as a locked copy of:");
    FileRow("##ref", p.reference, m_hwnd, L"Select a file to match its locked size");
    NoiseSlider(p.noise);
    if (p.reference.size > 0)
        ImGui::TextDisabled("Fake container: about %s bytes",
                            FormatBytes(chaff::LockedBinarySizeMax((uint64_t)p.reference.size, p.noise)).c_str());

    Section("2. Save as");
    DrawOutput("##out", p.out, p.outEdited, LockSuggestion(p.reference.path), L"Save the fake container as");
    ImGui::EndChild();

    ImGui::Separator();
    const std::string blocker = FakeBlocker();
    if (BigButton("Create", blocker.empty())) StartFake();
    if (!blocker.empty()) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kRed, "%s", blocker.c_str());
    }
}

std::string App::FakeBlocker() const
{
    const FakePage& p = m_fake;
    if (p.reference.path.empty()) return "Choose a file to match its size.";
    if (p.reference.size <= 0) return "That file is empty or cannot be opened.";
    if (p.out.empty()) return "Choose where to save the fake container.";
    if (platform::SamePath(p.out, p.reference.path)) return "Save under a different name.";
    return {};
}

void App::StartFake()
{
    const uint64_t size = (uint64_t)m_fake.reference.size;
    const int noise = m_fake.noise;
    const std::string out = m_fake.out;
    auto go = [this, size, noise, out] {
        auto written = std::make_shared<uint64_t>(0);
        m_job.Start("Creating fake container",
            [=](Job& job) {
                platform::FileSink sink(out);
                chaff::WhiteNoise(size, noise, sink, &job);
                sink.Commit();
                *written = sink.Written();
            },
            [this, out, written] {
                ShowMessage("Fake container created", "Saved " + FormatBytes(*written) + " bytes of noise:\n" + out, out);
                m_fake.outEdited = false;
            });
    };
    if (platform::FileExists(out)) ConfirmOverwrite(out, go);
    else go();
}

// ---------------------------------------------------------------------------------------------
// Split / join
// ---------------------------------------------------------------------------------------------
void App::DrawSplit()
{
    if (!PageHeader("Split or join", "Splits a file into shares: any chosen number of them rebuild it, fewer reveal nothing.")) {
        m_screen = Screen::Home;
        return;
    }
    SplitPage& p = m_split;
    const float footer = ImGui::GetFrameHeight() * 1.6f + ImGui::GetStyle().ItemSpacing.y * 3;

    int mode = p.join ? 1 : 0;
    ImGui::RadioButton("Split a file into shares", &mode, 0);
    ImGui::SameLine();
    ImGui::RadioButton("Join shares into the file", &mode, 1);
    p.join = mode == 1;

    ImGui::BeginChild("##split", ImVec2(0, -footer));
    if (!p.join) {
        ImGui::TextWrapped("Example: split a keyfile or a locked file into 3 shares, any 2 of which rebuild it, and keep "
                           "them in different places. Losing one share loses nothing; finding one share reveals nothing.");
        Section("1. File to split", "Any file: a keyfile, a locked file, a document. Each share is as big as the file.");
        FileRow("##file", p.file, m_hwnd, L"Select the file to split");

        Section("2. Shares", "Shares look like random data and do not say how many exist or how many are needed. "
                             "Write down how many are needed: with fewer, the file cannot be rebuilt.");
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted("Shares");
        ImGui::SameLine(LabelWidth());
        ImGui::SetNextItemWidth(ImGui::GetFontSize() * 12.0f);
        ImGui::SliderInt("##n", &p.shares, 2, chaff::kMaxShares);
        p.shares = std::clamp(p.shares, 2, chaff::kMaxShares);
        ImGui::AlignTextToFramePadding();
        ImGui::TextUnformatted("Needed");
        ImGui::SameLine(LabelWidth());
        ImGui::SetNextItemWidth(ImGui::GetFontSize() * 12.0f);
        ImGui::SliderInt("##k", &p.needed, 2, p.shares);
        p.needed = std::clamp(p.needed, 2, p.shares);
        ImGui::SetCursorPosX(LabelWidth());
        ImGui::TextDisabled("Any %d of the %d shares rebuild the file; up to %d can be lost.", p.needed, p.shares,
                            p.shares - p.needed);

        Section("3. Save the shares as", "The shares get this name followed by .1, .2, ... The name is not stored inside them.");
        DrawOutput("##out", p.out, p.outEdited, p.file.path, L"Base name of the shares", false);
        if (!p.out.empty()) {
            ImGui::TextDisabled("Creates %s ... %s", platform::FileName(SharePath(p.out, 1)).c_str(),
                                platform::FileName(SharePath(p.out, p.shares)).c_str());
            bool exists = false;
            for (int i = 1; i <= p.shares && !exists; ++i) exists = platform::FileExists(SharePath(p.out, i));
            if (exists) ColoredText(kAmber, "Some of these files already exist: you will be asked before they are replaced.");
        }
        if (p.file.size > 0) {
            const uint64_t need = chaff::ShareSize((uint64_t)p.file.size) * (uint64_t)p.shares;
            const uint64_t freeSpace = platform::FreeDiskSpace(p.out.empty() ? p.file.path : p.out);
            std::string line = "Shares: " + FormatBytes(chaff::ShareSize((uint64_t)p.file.size)) + " bytes each, " +
                               FormatBytes(need) + " in all";
            if (freeSpace != UINT64_MAX && freeSpace < need) ColoredText(kRed, line + "  (not enough space)");
            else ImGui::TextDisabled("%s", line.c_str());
        }
    } else {
        Section("1. Shares", "Add at least as many shares of the file as were needed when it was split, in any order.");
        int remove = -1;
        for (size_t i = 0; i < p.parts.size(); ++i) {
            ImGui::PushID((int)i);
            if (ImGui::SmallButton("Remove")) remove = (int)i;
            ImGui::SameLine();
            ImGui::TextUnformatted(p.parts[i].path.c_str());
            if (p.parts[i].size < 0) { ImGui::SameLine(); ImGui::TextColored(kRed, "(cannot be opened)"); }
            ImGui::PopID();
        }
        if (remove >= 0) p.parts.erase(p.parts.begin() + remove);
        if (p.parts.empty()) ImGui::TextDisabled("No shares yet: click Add a share, or drop shares on this window.");
        std::string picked;
        if (ImGui::Button("Add a share...") && platform::OpenFileDialog(m_hwnd, L"Select a share", picked)) {
            FilePick f;
            f.Set(picked);
            p.parts.push_back(f);
        }

        Section("2. Save the rebuilt file as", "A new file is created. The shares are not changed.");
        DrawOutput("##joinout", p.joinOut, p.joinOutEdited, p.parts.empty() ? std::string() : JoinSuggestion(p.parts[0].path),
                   L"Save the rebuilt file as");
    }
    ImGui::EndChild();

    ImGui::Separator();
    const std::string blocker = p.join ? JoinBlocker() : SplitBlocker();
    if (BigButton(p.join ? "Join" : "Split", blocker.empty())) {
        if (p.join) StartJoin();
        else StartSplit();
    }
    if (!blocker.empty()) {
        ImGui::SameLine();
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kRed, "%s", blocker.c_str());
    }
}

std::string App::SplitBlocker() const
{
    const SplitPage& p = m_split;
    if (p.file.path.empty()) return "Choose the file to split.";
    if (p.file.size < 0) return "The file cannot be opened.";
    if (p.file.size == 0) return "The file is empty.";
    if (p.out.empty()) return "Choose the name of the shares.";
    for (int i = 1; i <= p.shares; ++i)
        if (platform::SamePath(SharePath(p.out, i), p.file.path)) return "A share would replace the file itself.";
    return {};
}

std::string App::JoinBlocker() const
{
    const SplitPage& p = m_split;
    if (p.parts.size() < 2) return "Add at least 2 shares.";
    for (const FilePick& f : p.parts) {
        if (f.size < 0) return "A share cannot be opened.";
        if (platform::SamePath(f.path, p.joinOut)) return "Save under a name that is not one of the shares.";
    }
    if (p.joinOut.empty()) return "Choose where to save the rebuilt file.";
    return {};
}

void App::StartSplit()
{
    const SplitPage& p = m_split;
    const uint64_t need = chaff::ShareSize((uint64_t)p.file.size) * (uint64_t)p.shares;
    const uint64_t freeSpace = platform::FreeDiskSpace(p.out);
    if (freeSpace != UINT64_MAX && freeSpace < need) {
        ShowMessage("Not enough space", "The shares need " + FormatBytes(need) + " bytes, but only " +
                    FormatBytes(freeSpace) + " are free on that drive.");
        return;
    }
    const std::string in = p.file.path, base = p.out;
    const int n = p.shares, k = p.needed;
    auto go = [this, in, base, n, k] {
        m_job.Start("Splitting",
            [=](Job& job) {
                platform::FileSource src(in);
                std::vector<std::unique_ptr<platform::FileSink>> sinks;   // all deleted if anything fails
                std::vector<chaff::ByteSink*> outs;
                for (int i = 1; i <= n; ++i) {
                    sinks.push_back(std::make_unique<platform::FileSink>(SharePath(base, i)));
                    outs.push_back(sinks.back().get());
                }
                chaff::SplitShares(src, k, outs, &job);
                for (auto& s : sinks) s->Commit();
            },
            [this, base, n, k] {
                ShowMessage("Split",
                    "The file is split into " + std::to_string(n) + " shares:\n" + SharePath(base, 1) + "\n...\n" +
                    SharePath(base, n) + "\n\nAny " + std::to_string(k) + " of them rebuild it (Join). Keep them in "
                    "different places, and remember that " + std::to_string(k) + " are needed. The original file was "
                    "not changed.",
                    SharePath(base, 1));
                m_split.outEdited = false;
            });
    };
    std::string existing;
    for (int i = 1; i <= n; ++i)
        if (platform::FileExists(SharePath(base, i))) existing += (existing.empty() ? "" : "\n") + SharePath(base, i);
    if (!existing.empty()) ConfirmOverwrite(existing, go);
    else go();
}

void App::StartJoin()
{
    const SplitPage& p = m_split;
    std::vector<std::string> parts;
    for (const FilePick& f : p.parts) parts.push_back(f.path);
    const std::string out = p.joinOut;
    auto go = [this, parts, out] {
        auto written = std::make_shared<uint64_t>(0);
        m_job.Start("Joining",
            [=](Job& job) {
                std::vector<std::unique_ptr<platform::FileSource>> srcs;
                std::vector<chaff::ByteSource*> in;
                for (const std::string& s : parts) {
                    srcs.push_back(std::make_unique<platform::FileSource>(s));
                    in.push_back(srcs.back().get());
                }
                platform::FileSink sink(out);   // deleted if the shares do not rebuild the file
                chaff::JoinShares(in, sink, &job);
                sink.Commit();
                *written = sink.Written();
            },
            [this, out, written] {
                ShowMessage("Joined", "The file is rebuilt:\n" + out + "\n\n" + FormatBytes(*written) + " bytes.", out);
                m_split.joinOutEdited = false;
            });
    };
    if (platform::FileExists(out)) ConfirmOverwrite(out, go);
    else go();
}

// ---------------------------------------------------------------------------------------------
// Modals
// ---------------------------------------------------------------------------------------------
void App::ShowMessage(const std::string& title, const std::string& text, const std::string& revealPath)
{
    m_msgTitle = title;
    m_msgText = text;
    m_msgReveal = revealPath;
    m_msgPending = true;
}

void App::ConfirmOverwrite(const std::string& path, std::function<void()> go)
{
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
    if (ImGui::BeginPopupModal("Please wait", nullptr, ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove)) {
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
    if (m_confirmPending && !m_job.Active()) { ImGui::OpenPopup("Replace file?"); m_confirmPending = false; }
    ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    if (ImGui::BeginPopupModal("Replace file?", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::PushTextWrapPos(fs * 34.0f);
        ImGui::TextUnformatted(m_confirmText.c_str());
        ImGui::PopTextWrapPos();
        ImGui::Spacing();
        if (ImGui::Button("Replace", ImVec2(fs * 7.0f, 0))) {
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
    if (ImGui::BeginPopupModal(title.c_str(), nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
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
