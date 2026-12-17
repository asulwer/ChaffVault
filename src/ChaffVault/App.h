// ChaffVault user interface (Dear ImGui): a Home screen with two guided tasks (Lock a file,
// Unlock a file). Locking can also write the locked file as shares and create fake containers;
// unlocking can read from shares. Shares can also be hidden in pictures and sounds. A file can also be locked for
// people's public keys and unlocked with a private key (Keys page). "Advanced options" reveals the expert settings;
// when it is off, safe defaults are used and the hidden settings are ignored.
#pragma once

#include "HiddenFolder.h"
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

// "Also needs my security key", and the key's PIN where the app asks for it (Linux).
struct HwKeyUse {
    bool on = false;
    PasswordBuf pin;
    // Lock only: a second (backup) key can open the file too; its PIN where the app asks for it.
    bool backup = false;
    PasswordBuf backupPin;
    // Puts a placeholder in `m` (read on the worker thread, before locking or unlocking).
    void Apply(chaff::MainPasswords& m) const;
    void Wipe();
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
    int64_t keyfileSize = 0;        // bytes, for the small-keyfile warning
    HwKeyUse hw;                    // advanced: the security key is needed too

    int  noise = chaff::kDefaultNoiseLevel;
    bool show = false;

    // `advanced` false: only password A and the defaults count.
    chaff::MainPasswords Main(bool advanced) const;
    chaff::DecoyPasswords Decoy(bool advanced) const;
    void Wipe();
};

struct FilePick {
    std::string path;
    int64_t size = -1;             // a folder: the size of its stream (what gets locked)
    bool folder = false;
    uint64_t files = 0, dirs = 0, skipped = 0;
    std::string error;             // why a folder cannot be locked
    void Set(const std::string& p);
    void Refresh();
};

struct LockPage {
    FilePick file, decoyFile;
    std::string out;               // the locked file, or the base name of its shares (out.1 .. out.N)
    bool outEdited = false;
    SetupState setup;
    bool split = false;            // write the locked file as shares
    int shares = 3, needed = 2;
    int fakes = 0;                 // fake containers to create next to it
    bool hide = false;             // hide the shares in pictures or sounds (with split)
    std::string coverFolder;       // the pictures and sounds to hide them in
    std::string hideOut;           // folder receiving the copies that hold the shares
    std::vector<hidden::CoverEntry> covers;   // usable files of coverFolder, largest first
    std::string coversListed;      // the coverFolder `covers` was listed for
    bool useKeys = false;          // lock for public keys instead of a passphrase
    std::vector<chaff::PublicKey> recipients;
    std::string recipientError;    // why the last public key could not be added
    bool Hiding(bool advanced) const { return advanced && split && hide && !useKeys; }
};

struct UnlockPage {
    bool fromShares = false;
    bool fromHidden = false;       // shares hidden in pictures or sounds, found in a folder
    std::string hiddenFolder;
    FilePick file;
    std::vector<FilePick> parts;   // shares of a locked file
    std::string out;
    bool outEdited = false;
    std::string syncCheckedFolder; // folder of `out` last checked for cloud sync
    std::string syncedBy;          // its sync client, or empty
    SetupState setup;
    bool withKey = false;          // unlock with a private key instead of a passphrase
    FilePick keyFile;              // the private key file
    PasswordBuf keyPass;           // its passphrase
    bool keyShow = false;
    HwKeyUse keyHw;                // the private key also needs the security key
    bool WithKey() const { return withKey && !fromHidden; }
};

struct KeysPage {
    // Create a key pair.
    std::string name;
    PasswordBuf pass;
    bool show = false;
    std::string privOut, pubOut;
    bool privEdited = false, pubEdited = false;
    HwKeyUse hw;                   // the private key file also needs the security key
    // Check a public key.
    FilePick pubFile;
    bool viewed = false;
    chaff::PublicKey view;
    std::string viewError;
    // The public key again, from the private key.
    FilePick privFile;
    PasswordBuf privPass;
    bool privShow = false;
    HwKeyUse privHw;
    // Set up a security key.
    PasswordBuf setupPin;
    void Wipe();
};

enum class Screen { Home, Lock, Unlock, Keys, About };

class App {
public:
    explicit App(platform::WindowHandle window);
    ~App();

    void SetFonts(ImFont* ui, ImFont* mono) { m_uiFont = ui; m_monoFont = mono; }
    void SetCaptureProtected(bool on) { m_captureProtected = on; }
    void Frame();
    void OnFileDropped(const std::string& pathUtf8);
    bool Busy() const { return m_job.Active(); }
    // Client height (pixels) the current page needs to show everything without scrolling. The window
    // grows to it: the app never shows scrollbars.
    float NeededHeight() const { return m_neededHeight; }
    float NeededWidth() const { return m_neededWidth; }     // 0, or the width a long passphrase needs

private:
    // Screens
    void DrawHome();
    void DrawAbout();
    void DrawLock();
    void DrawUnlock();
    void DrawKeys();
    bool PageHeader(const char* title, const char* subtitle);   // false = back to Home
    bool BeginPage(const char* id, float footer);   // scroll-free child holding a page's content
    void EndPage();                                 // records how much height the content needed

    // Shared sections
    void DrawPassphrase(SetupState& s, bool forLock);
    void DrawKeyfile(SetupState& s, bool forLock);
    void DrawHardwareKey(HwKeyUse& h, const char* id, bool forLock);
    void StartSetupHardwareKey();
    void StartTestHardwareKey();
    void Confirm(const std::string& title, const std::string& text, const std::string& yes, std::function<void()> go);
    void DrawRecipients();
    void AddRecipient(const std::string& text);   // public key text, from a file or the clipboard
    // `existsNote` false: the caller tells itself whether the files it will create exist.
    void DrawOutput(const char* id, std::string& out, bool& edited, const std::string& suggestion,
                    const char* dialogTitle, bool existsNote = true);

    // Actions
    std::string LockBlocker() const;
    std::string UnlockBlocker() const;
    void StartLock();
    void StartHiddenLock(const chaff::LockOptions& opt);
    void StartUnlock();
    void StartHiddenUnlock();
    void StartCreateKeys();
    void StartExportPublicKey(bool save);
    void ViewPublicKey(const std::string& text);
    void ConfirmOverwrite(const std::string& path, std::function<void()> go);

    // Modals
    void ShowMessage(const std::string& title, const std::string& text, const std::string& revealPath = {});
    void DrawModals();

    platform::WindowHandle m_hwnd;
    ImFont* m_uiFont = nullptr;
    ImFont* m_monoFont = nullptr;

    Screen m_screen = Screen::Home;
    float m_neededHeight = 0.0f;
    float m_neededWidth = 0.0f;
    bool m_advanced = false;
    bool m_captureProtected = true;   // window hidden from screen capture (Hardening.h)
    chaff::SelfTestResult m_selfTest; // run at startup; locking and unlocking are refused if it failed
    LockPage m_lock;
    UnlockPage m_unlock;
    KeysPage m_keys;

    Job m_job;

    bool m_msgPending = false;
    std::string m_msgTitle, m_msgText, m_msgReveal;

    bool m_confirmPending = false;
    std::string m_confirmTitle = "Replace file?", m_confirmButton = "Replace";
    std::string m_confirmText;
    std::function<void()> m_confirmYes;
};
