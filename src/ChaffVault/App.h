// ChaffVault user interface (Dear ImGui): a Home screen with two guided tasks (Lock a file,
// Unlock a file). Locking can also write the locked file as shares and create fake containers;
// unlocking can read from shares. Shares can also be hidden in pictures and sounds. A file can also be locked for
// people's public keys and unlocked with a private key (Keys page). Volumes (experimental): encrypted
// files that open as a drive (Volumes page). "Advanced options" reveals the expert settings;
// when it is off, safe defaults are used and the hidden settings are ignored.
#pragma once

#include "HiddenFolder.h"
#include "Drives.h"
#include "Job.h"
#include "Mount.h"
#include "Platform.h"
#include "ChaffCore.h"

#include "imgui.h"

#include <functional>
#include <memory>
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
    bool volume = false;           // create a volume (the volume fields are in VolumesPage) instead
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
    bool volume = false;           // open a volume as a drive (the volume fields are in VolumesPage)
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

// The app's elevated helper for drives: "ChaffVault.exe --drive-handle E: <pid>" (Drives.h, main.cpp).
inline constexpr char kDriveHelperSwitch[] = "--drive-handle";

// A volume opened as a drive.
struct OpenedVolume {
    std::string source;            // the volume file, or the drive it is on ("E:")
    std::string where;             // "Z:"
    bool readOnly = false;
    std::unique_ptr<chaff::volume::Store> store;
    std::unique_ptr<chaff::volume::Volume> volume;
    std::unique_ptr<chaff::volume::Mount> mount;
    // A hidden volume's decoy, shown as a second drive (Volume::DecoyView), or none.
    std::unique_ptr<chaff::volume::Volume> decoy;
    std::unique_ptr<chaff::volume::Mount> decoyMount;
    std::string decoyWhere;
    void HideDecoy();
    // Removes the drive and saves the last changes; throws if they could not be saved.
    void Lock();
};

struct VolumesPage {
    // Drives (Windows), listed when a drive is first chosen and on Refresh.
    std::vector<chaff::volume::DriveInfo> drives;
    bool drivesListed = false;
    // Open a volume (Unlock page).
    bool openDrive = false;        // from a drive instead of a file
    std::string splitChecked;      // the folder last checked for a split volume, and the answer
    bool splitOk = false;
    std::string openDriveLetter;
    FilePick file;
    SetupState open;               // passwords A to D, keyfile and security key, as for files
    bool useRecovery = false;      // the 12-word recovery key instead
    bool useKey = false;           // a private key file instead (a public-key slot)
    bool useShares = false;        // share files instead (a share slot)
    std::vector<FilePick> shareParts;
    FilePick keyFile;
    PasswordBuf keyPass;           // the private key's passphrase
    bool keyShow = false;
    HwKeyUse keyHw;                // the private key also needs the security key
    PasswordBuf recovery;
    bool recoveryShow = false;
    char letter = 0;               // 0: the next free letter
    bool readOnly = false;
    // Create a volume (Lock page).
    bool createOnDrive = false;    // on a whole drive (erasing it) instead of a new file
    bool createSplit = false;      // as a folder of same-size files (for cloud folders)
    std::string createDriveLetter;
    bool eraseConfirmed = false;
    std::string eraseConfirmedFor; // the drive the box was ticked for
    bool quickCreate = false;      // advanced, erasing a drive: its old contents are not overwritten
    bool keepFiles = true;         // a partition holding files: keep them (encrypt it in place) rather than erase it
    std::string tempFolder;        // where the temporary encrypted copy goes meanwhile; empty: the system's temp folder
    std::string out;
    int size = 1;
    int sizeUnit = 1;              // 0 MB, 1 GB
    std::string label;
    SetupState create;             // passwords A to D, keyfile, security key and a backup key, as for files
    bool strongKdf = false;        // Argon2id with 1 GiB
    bool recoveryKey = true;
    bool deniable = false;         // advanced: a decoy volume (create.da/db/dc) hides this one
    int chaff = 1;                 // deniable: 0 low, 1 medium, 2 high
    // The keys of an open volume (its passphrases and recovery keys).
    std::string keysFor;           // the drive letter of the open volume shown, or empty
    int keysTask = 0;              // 0 change the passphrase, 1 add one, 2 new recovery key, 3 remove one,
                                   // 4/5 add/remove a public key, 6 make shares, 7 change the volume key
    bool keysRekeyRecovery = true; // change the volume key: make a new recovery key too
    chaff::CipherSuite keysRekeySuite;   // ... and its ciphers (Advanced options), from the volume's
    std::string keysRekeySuiteFor;       // the volume keysRekeySuite was taken from
    SetupState keysOld;            // the current passphrase (change), or the one to remove
    SetupState keysNew;            // the new passphrase (change, add)
    bool keysRemoveRecovery = false;
    bool keysRemoveShares = false;     // remove a set of shares (enough of them)
    std::vector<FilePick> keysRemoveParts;
    PasswordBuf keysRecovery;      // the recovery key to remove
    bool keysRecoveryShow = false;
    FilePick keysPubFile;          // the public key to add or remove
    chaff::PublicKey keysPub;
    bool keysPubOk = false;
    std::string keysPubError;
    int sharesNeeded = 2, sharesCount = 3;   // making shares
    std::string sharesOut;         // base name: base.1 .. base.N
    int keysPublic = -1;           // public-key slots of the volume shown (-1: count again)
    std::string keysPublicFor;
    void Wipe();
};

enum class Screen { Home, Lock, Unlock, Keys, Volumes, About };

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
    // The window is being closed: true if it may close now. With volumes open it asks first, and
    // QuitRequested() becomes true once they are locked.
    bool MayClose();
    bool QuitRequested() const { return m_quit; }
    // Locks every open volume now (closing, logging off, shutting down).
    void LockAllVolumes();

private:
    // Screens
    void DrawHome();
    void DrawAbout();
    void DrawLock();
    void DrawUnlock();
    void DrawKeys();
    void DrawVolumes();
    void DrawLockVolume();     // the Lock page's "A volume" (creates one)
    void DrawUnlockVolume();   // the Unlock page's "A volume" (opens one)
    bool PageHeader(const char* title, const char* subtitle);   // false = back to Home
    bool BeginPage(const char* id, float footer);   // scroll-free child holding a page's content
    void EndPage();                                 // records how much height the content needed

    // Shared sections
    void DrawPassphrase(SetupState& s, bool forLock);
    void DrawKeyfile(SetupState& s, bool forLock);
    void DrawHardwareKey(HwKeyUse& h, const char* id, bool forLock, bool backupOption = true);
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
    void StartOpenVolume();
    void StartCheckVolume();
    void StartInstallWinFsp();
    void StartCreateVolume();
    void DrawVolumeKeys(OpenedVolume& o);
    void StartVolumeKeys(OpenedVolume& o);
    void LockVolume(size_t index);
    // Locks the volumes at these drive letters, asking first if programs have files open on them.
    void LockVolumes(const std::vector<std::string>& wheres);
    void ViewPublicKey(const std::string& text);
    void ConfirmOverwrite(const std::string& path, std::function<void()> go);

    // Modals
    // copyText: a recovery key shown in the message, offered with a Copy button.
    void ShowMessage(const std::string& title, const std::string& text, const std::string& revealPath = {},
                     const std::string& copyText = {});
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
    VolumesPage m_vol;
    // Before m_job: a job that is opening a volume finishes (joins) before these are locked.
    std::vector<std::unique_ptr<OpenedVolume>> m_opened;
    bool m_quit = false;

    Job m_job;

    bool m_msgPending = false;
    std::string m_msgTitle, m_msgText, m_msgReveal, m_msgCopy;
    bool m_msgCopied = false;

    bool m_confirmPending = false;
    std::string m_confirmTitle = "Replace file?", m_confirmButton = "Replace";
    std::string m_confirmText;
    std::function<void()> m_confirmYes;
};
