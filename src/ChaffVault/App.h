// ChaffVault user interface (Dear ImGui): a Home screen with guided tasks (Lock a file,
// Unlock a file, Fake container, Split or join). "Advanced options" reveals the expert settings;
// when it is off, safe defaults are used and the hidden settings are ignored.
#pragma once

#include "Job.h"
#include "Platform.h"
#include "ChaffCore.h"

#include "imgui.h"

#include <functional>
#include <string>
#include <vector>

struct PasswordBuf {
    char s[chaff::kMaxPasswordLen + 1] = {};
    std::string Str() const { return std::string(s); }
};

// Passwords and options of one task (the Lock and Unlock pages each have their own).
struct SetupState {
    PasswordBuf a, b, c, d;
    bool enB = false, enC = false, enD = false;

    bool decoyOn = false;
    PasswordBuf da, db, dc;
    bool denB = false, denC = false;

    chaff::CipherSuite mainSuite;
    chaff::CipherSuite decoySuite;
    chaff::Kdf kdf = chaff::Kdf::Argon2id;
    bool compress = true;

    std::string keyfilePath;
    std::vector<uint8_t> keyfileDigest;

    int  noise = chaff::kDefaultNoiseLevel;
    bool show = false;

    // `advanced` false: only password A and the defaults count.
    chaff::MainPasswords Main(bool advanced) const;
    chaff::DecoyPasswords Decoy(bool advanced) const;
    void Wipe();
};

struct FilePick {
    std::string path;
    int64_t size = -1;
    void Set(const std::string& p);
    void Refresh();
};

struct LockPage {
    FilePick file, decoyFile;
    std::string out;
    bool outEdited = false;
    SetupState setup;
};

struct UnlockPage {
    FilePick file;
    std::string out;
    bool outEdited = false;
    SetupState setup;
};

struct FakePage {
    FilePick reference;
    std::string out;
    bool outEdited = false;
    int noise = chaff::kDefaultNoiseLevel;
};

// Split a file into N shares (any K rebuild it), or join shares back.
struct SplitPage {
    bool join = false;
    FilePick file;                 // split: the file
    std::string out;               // split: base name, shares are out.1 .. out.N
    bool outEdited = false;
    int shares = 3, needed = 2;
    std::vector<FilePick> parts;   // join: the shares
    std::string joinOut;
    bool joinOutEdited = false;
};

enum class Screen { Home, Lock, Unlock, Fake, Split, About };

class App {
public:
    explicit App(HWND hwnd);
    ~App();

    void SetFonts(ImFont* ui, ImFont* mono) { m_uiFont = ui; m_monoFont = mono; }
    void SetCaptureProtected(bool on) { m_captureProtected = on; }
    void Frame();
    void OnFileDropped(const std::string& pathUtf8);
    bool Busy() const { return m_job.Active(); }

private:
    // Screens
    void DrawHome();
    void DrawAbout();
    void DrawLock();
    void DrawUnlock();
    void DrawFake();
    void DrawSplit();
    bool PageHeader(const char* title, const char* subtitle);   // false = back to Home

    // Shared sections
    void DrawPassphrase(SetupState& s, bool forLock);
    void DrawKeyfile(SetupState& s);
    // `existsNote` false: the caller tells itself whether the files it will create exist.
    void DrawOutput(const char* id, std::string& out, bool& edited, const std::string& suggestion,
                    const wchar_t* dialogTitle, bool existsNote = true);

    // Actions
    std::string LockBlocker() const;
    std::string UnlockBlocker() const;
    std::string FakeBlocker() const;
    std::string SplitBlocker() const;
    std::string JoinBlocker() const;
    void StartLock();
    void StartUnlock();
    void StartFake();
    void StartSplit();
    void StartJoin();
    void ConfirmOverwrite(const std::string& path, std::function<void()> go);

    // Modals
    void ShowMessage(const std::string& title, const std::string& text, const std::string& revealPath = {});
    void DrawModals();

    HWND m_hwnd;
    ImFont* m_uiFont = nullptr;
    ImFont* m_monoFont = nullptr;

    Screen m_screen = Screen::Home;
    bool m_advanced = false;
    bool m_captureProtected = true;   // window hidden from screen capture (Hardening.h)
    LockPage m_lock;
    UnlockPage m_unlock;
    FakePage m_fake;
    SplitPage m_split;

    Job m_job;

    bool m_msgPending = false;
    std::string m_msgTitle, m_msgText, m_msgReveal;

    bool m_confirmPending = false;
    std::string m_confirmText;
    std::function<void()> m_confirmYes;
};
