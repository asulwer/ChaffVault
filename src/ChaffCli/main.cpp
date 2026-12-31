// chaffvault-cli: lock and unlock files and folders from a terminal or a script.
//
//   chaffvault-cli lock   <file or folder> [-o out] [options]
//   chaffvault-cli unlock <locked file, or its shares> [-o out] [options]
//   chaffvault-cli keygen --name <name> -o <base>
//   chaffvault-cli key-setup | key-test
//   chaffvault-cli create-volume | mount | check-volume      (experimental)
//   chaffvault-cli selftest | version | help
//
// The same engine, formats and rules as the app: a file locked here unlocks in the app and the other
// way round. Passphrases are never taken on the command line (other users can read it in the process
// list): they are typed at a hidden prompt, or read from a file or from standard input.
#include "BuildInfo.h"
#include "ChaffCore.h"
#include "Drives.h"
#include "FolderIO.h"
#include "Hardening.h"
#include "HardwareKey.h"
#include "Import.h"
#include "Mount.h"
#include "Platform.h"
#include "Volume.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <io.h>
#define isatty _isatty
#define fileno _fileno
#else
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace {

constexpr int kExitOk = 0, kExitError = 1, kExitUsage = 2;

struct UsageError : std::runtime_error { using std::runtime_error::runtime_error; };

const char kHelp[] =
"chaffvault-cli " CHAFFVAULT_VERSION " - lock and unlock files and folders\n"
"\n"
"Usage:\n"
"  chaffvault-cli lock <file or folder> [-o OUT] [options]\n"
"  chaffvault-cli unlock <locked file> [-o OUT] [options]\n"
"  chaffvault-cli unlock <share> <share>... [-o OUT] [options]\n"
"  chaffvault-cli keygen --name NAME -o BASE     (writes BASE.key and BASE.pub)\n"
"  chaffvault-cli key-setup | key-test           (set up or test a security key)\n"
"  chaffvault-cli create-volume FILE --size SIZE (experimental: an encrypted drive, see below)\n"
"  chaffvault-cli create-volume DRIVE: --erase   (the same on a whole partition, such as a USB drive)\n"
"  chaffvault-cli create-volume DRIVE: --keep-files   (the same, keeping the files on it)\n"
"  chaffvault-cli create-volume diskN --erase    (on a whole disk: its partitions are deleted)\n"
"  chaffvault-cli create-volume FOLDER --size SIZE --split   (as files of 8 MB, for a cloud folder)\n"
"  chaffvault-cli mount VOLUME [DRIVE: | FOLDER] | check-volume VOLUME | list-drives   (VOLUME: FILE, DRIVE: or diskN)\n"
"  chaffvault-cli rekey-volume VOLUME            (a new volume key: old keys and header copies stop working)\n"
"  chaffvault-cli selftest | version | help\n"
"\n"
"Passphrase (lock, unlock, keygen; default: typed twice at a hidden prompt, once to unlock):\n"
"  --passphrase-file F   first line of F\n"
"  --passphrase-stdin    first line of standard input\n"
"  --generate            lock or keygen with a new 7-word passphrase, shown on standard error\n"
"  --keyfile F           a keyfile too (both are needed to unlock)\n"
"\n"
"Security key (lock, unlock, keygen; a FIDO2 key set up with key-setup or in the app):\n"
"  --security-key        also require (or use) the security key; you enter its PIN and touch it\n"
"  --backup-key          lock or keygen: a second key can open it too (you touch both keys).\n"
"                        To unlock, --security-key with either key.\n"
"  With --key, --security-key is for the private key file.\n"
"\n"
"Lock options:\n"
"  -o, --out OUT         the locked file (default: <input>.locked)\n"
"  --to PUBLIC_KEY       lock for this public key file instead of a passphrase (repeat, up to 8)\n"
"  --noise PERCENT       noise added, as a percentage of the data: 300 (default), 400, 500, 900,\n"
"                        1100, 1400, 1900, 2900 or 5900\n"
"  --kdf NAME            argon2id (default), argon2id-1g or scrypt\n"
"  --ciphers A,B,C       1 to 3 ciphers, outer layer first (default: aes,serpent,xchacha20;\n"
"                        see 'chaffvault-cli version' for the names)\n"
"  --no-compress         store the data as it is\n"
"  --shares N --needed K write N shares (OUT.1 .. OUT.N), any K of which unlock\n"
"\n"
"Unlock options:\n"
"  -o, --out OUT         where to write (default: the input without .locked). A locked folder comes\n"
"                        back as a folder; if OUT exists, a number is added instead of merging.\n"
"  --key PRIVATE_KEY     unlock with your private key (asks for its passphrase)\n"
"\n"
"Volumes (EXPERIMENTAL: the format may still change; keep other copies of what you put in one):\n"
"  A container file that opens as a drive. Windows: mounting needs WinFsp (https://winfsp.dev; its installer\n"
"  comes in the release zip). Linux: it opens as a folder, ~/ChaffVault/NAME unless a FOLDER is given\n"
"  (FUSE: the fuse3 package; names ignore case there too, as on Windows).\n"
"  --size SIZE           create-volume: 16M or more (K, M, G or T)\n"
"  --label NAME          create-volume: the drive's name (up to 32 characters)\n"
"  --no-recovery-key     create-volume: no 12-word recovery key (shown once otherwise)\n"
"  --recovery-key        mount, check-volume: the recovery key instead of the passphrase\n"
"  --key PRIVATE_KEY     mount, check-volume: open with your private key (asks for its passphrase)\n"
"  add-public-key VOLUME PUBLIC_KEY      the volume also opens with that key's private key (share it\n"
"  remove-public-key VOLUME PUBLIC_KEY   without sharing a passphrase), or no longer does\n"
"  add-shares VOLUME --shares N --needed K -o BASE   any K of the N share files BASE.1.. open it\n"
"  --share FILE          mount, check-volume...: open with share files (repeat; enough of one set)\n"
"  --read-only           mount: no changes\n"
"  --split               create-volume: a new or empty folder of same-size files with random names,\n"
"                        for folders a cloud service syncs (only the changed files are uploaded)\n"
"  --erase               create-volume on a drive (E:) or a whole disk (disk2, see list-drives): erases\n"
"                        it. Drives and disks need administrator rights: Windows asks each time.\n"
"                        On Linux a drive is its partition device (/dev/sdb1) and a disk its device\n"
"                        (/dev/sdb); run as root (sudo), with nothing on it mounted.\n"
"  --quick               with --erase: seconds instead of hours on a large drive, by not filling it with\n"
"                        random data first. Files that were on it may be recovered until new data\n"
"                        replaces them (rekey-volume overwrites the rest later). Not with --deniable.\n"
"  --keep-files          create-volume on a partition (E:): keeps its files, encrypting it in place. They\n"
"                        are copied into a temporary volume (same passphrase), the drive becomes the\n"
"                        volume, and they are copied back and checked. Needs free space for them in:\n"
"  --temp FOLDER         the temporary volume's folder, on another drive (default: the temp folder)\n"
"  --deniable            create-volume: hide the volume behind a decoy volume. The passphrase (and\n"
"                        keyfile, security key) opens the hidden volume; a decoy passphrase, asked for\n"
"                        next, opens only the decoy. While open it writes random chaff every 5 seconds\n"
"                        that carries the hidden volume's changes. Not with --keep-files.\n"
"  --decoy-passphrase-file FILE   create-volume --deniable: the decoy's passphrase, from a file\n"
"  rekey-volume VOLUME   changes the volume key and moves every block to it, then overwrites the free\n"
"                        space: removed passphrases, recovery keys, shares, public keys and old copies\n"
"                        of the header no longer open it. Opened with the passphrase it keeps (with\n"
"                        --keyfile, --security-key; --backup-key keeps a backup key too); a new recovery\n"
"                        key is shown unless --no-recovery-key; --ciphers changes the ciphers. Other ways\n"
"                        to open it must be added again. If stopped, run it again (or mount: it goes on).\n"
"  --with-decoy          mount, when the passphrase opens a hidden volume: its decoy too, as a second\n"
"                        drive; changing the decoy from there does not use up its safe limit\n"
"  --chaff LEVEL         create-volume --deniable: low, medium (default) or high: chaff per 5 seconds\n"
"                        (256 KB, 1 MB, 4 MB) for the first 5 minutes open, then slowing down to an\n"
"                        eighth (at least 128 KB); more carries hidden changes faster but writes more\n"
"  mount runs until Ctrl+C, which locks the volume again. --kdf and --ciphers apply to create-volume\n"
"  and rekey-volume.\n"
"\n"
"Common:\n"
"  --force               replace an existing output file (use it to unlock over an existing file);\n"
"                        key-setup: replace the key's ChaffVault entry without asking\n"
"  --quiet               no progress or summary\n"
"\n"
"Passwords B, C and D, decoys and hidden shares are in the app only. Exit status: 0 done, 1 failed\n"
"(wrong passphrase, damaged file...), 2 wrong usage.\n";

// ---------------------------------------------------------------------------------------------
// Passphrases
// ---------------------------------------------------------------------------------------------
std::string TrimLine(std::string s)
{
    const size_t nl = s.find_first_of("\r\n");
    if (nl != std::string::npos) s.resize(nl);
    return s;
}

std::string ReadLineFrom(FILE* f)
{
    std::string s;
    for (int c; (c = std::fgetc(f)) != EOF && c != '\n';) s += (char)c;
    return TrimLine(s);
}

// Reads a line without echo from the terminal (the console on Windows), UTF-8.
std::string PromptHidden(const char* prompt)
{
    std::fprintf(stderr, "%s", prompt);
    std::fflush(stderr);
    std::string line;
#ifdef _WIN32
    HANDLE in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, 0, nullptr);
    if (in == INVALID_HANDLE_VALUE) throw chaff::Error("No terminal to type the passphrase in: use --passphrase-file or --passphrase-stdin.");
    DWORD mode = 0;
    GetConsoleMode(in, &mode);
    SetConsoleMode(in, (mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    std::wstring w;
    wchar_t buf[256];
    DWORD got = 0;
    while (ReadConsoleW(in, buf, 256, &got, nullptr) && got) {
        w.append(buf, got);
        if (w.find(L'\n') != std::wstring::npos) break;
    }
    SetConsoleMode(in, mode);
    CloseHandle(in);
    line = TrimLine(platform::WideToUtf8(w));
    platform::SecureWipe(w.data(), w.size() * sizeof(wchar_t));
    platform::SecureWipe(buf, sizeof(buf));
#else
    const int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) throw chaff::Error("No terminal to type the passphrase in: use --passphrase-file or --passphrase-stdin.");
    termios old{};
    const bool tty = tcgetattr(fd, &old) == 0;
    if (tty) { termios t = old; t.c_lflag &= ~(tcflag_t)ECHO; tcsetattr(fd, TCSAFLUSH, &t); }
    char c;
    while (read(fd, &c, 1) == 1 && c != '\n') line += c;
    if (tty) tcsetattr(fd, TCSAFLUSH, &old);
    close(fd);
    line = TrimLine(line);
#endif
    std::fprintf(stderr, "\n");
    return line;
}

struct Options {
    std::string command;
    std::vector<std::string> inputs;
    std::string out, passFile, keyfile, key, name, kdf = "argon2id", ciphers;
    std::vector<std::string> to;
    bool passStdin = false, generate = false, noCompress = false, force = false, quiet = false;
    bool securityKey = false, backupKey = false;
    std::string size, label;
    bool readOnly = false, recoveryKey = false, noRecoveryKey = false, erase = false, split = false;
    bool keepFiles = false;
    bool quick = false;
    std::string tempFolder;
    bool deniable = false, withDecoy = false;
    std::string decoyPassFile, chaff;
    std::vector<std::string> shareFiles;   // --share: shares of a volume, to open it
    int noise = -1, shares = 0, needed = 0;
};

std::string GetPassphrase(const Options& o, bool confirm, const char* what = "Passphrase")
{
    if (!o.passFile.empty()) {
        const std::vector<uint8_t> b = platform::ReadFileBytes(o.passFile, 64 * 1024);
        std::string s(b.begin(), b.end());
        if (s.size() >= 3 && (uint8_t)s[0] == 0xEF && (uint8_t)s[1] == 0xBB && (uint8_t)s[2] == 0xBF) s.erase(0, 3);
        return TrimLine(s);
    }
    if (o.passStdin) return ReadLineFrom(stdin);
    const std::string first = PromptHidden((std::string(what) + ": ").c_str());
    if (confirm && PromptHidden("Again: ") != first) throw chaff::Error("The two passphrases differ.");
    return first;
}

// ---------------------------------------------------------------------------------------------
// Progress on standard error
// ---------------------------------------------------------------------------------------------
class ConsoleProgress : public chaff::Progress {
public:
    explicit ConsoleProgress(bool on) : m_on(on && isatty(fileno(stderr))) {}
    ~ConsoleProgress() override { Done(); }
    void Report(const std::string& stage, double fraction) override
    {
        if (!m_on) return;
        const int pct = (int)(fraction * 100 + 0.5);
        if (stage == m_stage && pct == m_pct) return;
        m_stage = stage; m_pct = pct;
        std::fprintf(stderr, "\r%s... %3d%%   ", stage.c_str(), pct);
        std::fflush(stderr);
        m_shown = true;
    }
    bool Cancelled() const override { return false; }
    void Done()
    {
        if (m_shown) std::fprintf(stderr, "\r%*s\r", 60, "");
        m_shown = false;
    }
private:
    bool m_on, m_shown = false;
    std::string m_stage;
    int m_pct = -1;
};

// ---------------------------------------------------------------------------------------------
// Option parsing
// ---------------------------------------------------------------------------------------------
std::string Lower(std::string s)
{
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

int NoiseIndex(int percent)
{
    for (int i = 0; i < chaff::kNoiseLevelCount; ++i)
        if (chaff::GetNoiseLevel(i).percent == percent) return i;
    std::string list;
    for (int i = 0; i < chaff::kNoiseLevelCount; ++i) list += (i ? ", " : "") + std::to_string(chaff::GetNoiseLevel(i).percent);
    throw UsageError("--noise must be one of " + list + ".");
}

chaff::Kdf KdfFrom(const std::string& s)
{
    const std::string l = Lower(s);
    if (l == "argon2id") return chaff::Kdf::Argon2id;
    if (l == "argon2id-1g") return chaff::Kdf::Argon2idStrong;
    if (l == "scrypt") return chaff::Kdf::Scrypt;
    throw UsageError("--kdf must be argon2id, argon2id-1g or scrypt.");
}

// "aes" matches "AES-256", "kalyna" matches "Kalyna-256/512": a cipher name or the start of one.
chaff::CipherSuite SuiteFrom(const std::string& list)
{
    chaff::CipherSuite s;
    s.layers = { 0, 0, 0 };
    size_t n = 0, start = 0;
    for (;;) {
        const size_t comma = list.find(',', start);
        const std::string want = Lower(list.substr(start, comma == std::string::npos ? std::string::npos : comma - start));
        const chaff::CipherInfo* hit = nullptr;
        int hits = 0;
        for (const chaff::CipherInfo& c : chaff::AvailableCiphers()) {
            const std::string name = Lower(c.name);
            if (name == want) { hit = &c; hits = 1; break; }
            if (!want.empty() && name.compare(0, want.size(), want) == 0) { hit = &c; ++hits; }
        }
        if (hits != 1) throw UsageError("Unknown or ambiguous cipher '" + want + "' (see 'chaffvault-cli version').");
        if (n == chaff::kMaxCipherLayers) throw UsageError("At most 3 ciphers.");
        s.layers[n++] = hit->id;
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    std::string why;
    if (!chaff::IsValidSuite(s, &why)) throw UsageError("--ciphers: " + why);
    return s;
}

Options Parse(int argc, char** argv)
{
    Options o;
    if (argc < 2) throw UsageError("No command.");
    o.command = argv[1];
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        auto value = [&]() -> std::string {
            if (i + 1 >= argc) throw UsageError(a + " needs a value.");
            return argv[++i];
        };
        auto number = [&]() -> int {
            const std::string v = value();
            if (v.empty() || v.size() > 6 || v.find_first_not_of("0123456789") != std::string::npos)
                throw UsageError(a + " needs a number.");
            return std::stoi(v);
        };
        if (a == "-o" || a == "--out") o.out = value();
        else if (a == "--passphrase-file") o.passFile = value();
        else if (a == "--passphrase-stdin") o.passStdin = true;
        else if (a == "--generate") o.generate = true;
        else if (a == "--keyfile") o.keyfile = value();
        else if (a == "--security-key") o.securityKey = true;
        else if (a == "--backup-key") o.securityKey = o.backupKey = true;
        else if (a == "--key") o.key = value();
        else if (a == "--to") o.to.push_back(value());
        else if (a == "--name") o.name = value();
        else if (a == "--noise") o.noise = NoiseIndex(number());
        else if (a == "--kdf") o.kdf = value();
        else if (a == "--ciphers") o.ciphers = value();
        else if (a == "--no-compress") o.noCompress = true;
        else if (a == "--shares") o.shares = number();
        else if (a == "--needed") o.needed = number();
        else if (a == "--size") o.size = value();
        else if (a == "--label") o.label = value();
        else if (a == "--read-only") o.readOnly = true;
        else if (a == "--recovery-key") o.recoveryKey = true;
        else if (a == "--no-recovery-key") o.noRecoveryKey = true;
        else if (a == "--erase") o.erase = true;
        else if (a == "--quick") o.quick = true;
        else if (a == "--keep-files") o.keepFiles = true;
        else if (a == "--temp") o.tempFolder = value();
        else if (a == "--deniable") o.deniable = true;
        else if (a == "--with-decoy") o.withDecoy = true;
        else if (a == "--decoy-passphrase-file") o.decoyPassFile = value();
        else if (a == "--chaff") o.chaff = value();
        else if (a == "--split") o.split = true;
        else if (a == "--share") o.shareFiles.push_back(value());
        else if (a == "--force") o.force = true;
        else if (a == "--quiet" || a == "-q") o.quiet = true;
        else if (a == "--") { for (++i; i < argc; ++i) o.inputs.push_back(argv[i]); }
        else if (a.size() > 1 && a[0] == '-') throw UsageError("Unknown option " + a + ".");
        else o.inputs.push_back(a);
    }
    if (!o.passFile.empty() + o.passStdin + o.generate > 1)
        throw UsageError("Use only one of --passphrase-file, --passphrase-stdin and --generate.");
    return o;
}

void Say(const Options& o, const std::string& s)
{
    if (!o.quiet) std::fprintf(stderr, "%s\n", s.c_str());
}

void RequireSelfTest()
{
    const chaff::SelfTestResult r = chaff::RunSelfTest();
    if (!r.Passed()) throw chaff::Error("The startup self test failed (" + r.failed + "): this computer gives wrong results.");
}

void RefuseExisting(const Options& o, const std::string& path)
{
    if (!o.force && platform::FileExists(path)) throw chaff::Error(path + " exists (use --force to replace it).");
}

// ---------------------------------------------------------------------------------------------
// Security keys
// ---------------------------------------------------------------------------------------------
// The window Windows' security key prompts belong to: the terminal in front.
platform::WindowHandle PromptOwner()
{
#ifdef _WIN32
    HWND h = GetForegroundWindow();
    return h ? h : GetConsoleWindow();
#else
    return nullptr;
#endif
}

void RequireSecurityKeys()
{
    hwkey::g_setupWhere = "with 'chaffvault-cli key-setup' (or on the app's Keys page)";
    std::string why;
    if (!hwkey::Available(why)) throw chaff::Error(why);
}

// The digest of a security key's answer. `which` names it in the prompts ("security key", "backup key").
std::vector<uint8_t> AskSecurityKey(const char* which)
{
    std::string pin;
    if (hwkey::kAppAsksPin) pin = PromptHidden((std::string("PIN of the ") + which + ": ").c_str());
    std::fprintf(stderr, hwkey::kAppAsksPin ? "Touch the %s.\n" : "Use the %s: Windows asks for its PIN and a touch.\n", which);
    uint8_t answer[chaff::kHardwareSecretSize];
    try {
        hwkey::Answer(PromptOwner(), pin, answer);
    } catch (...) {
        platform::SecureWipe(pin.data(), pin.size());
        throw;
    }
    platform::SecureWipe(pin.data(), pin.size());
    std::vector<uint8_t> d = chaff::HardwareKeyDigest(answer);
    platform::SecureWipe(answer, sizeof(answer));
    return d;
}

// Puts the security key's (and the backup key's) answer in `m`, after the passphrase was checked.
void ReadSecurityKeys(const Options& o, bool locking, chaff::MainPasswords& m)
{
    if (!o.securityKey) return;
    m.hardwareKey = AskSecurityKey("security key");
    if (locking && o.backupKey) {
        m.backupHardwareKey = AskSecurityKey("backup key");
        if (m.backupHardwareKey == m.hardwareKey) throw chaff::Error(chaff::kSameBackupKeyMessage);
    }
}

// Passphrase and keyfile into MainPasswords, checked like the app does when locking. The security
// keys are not read yet (placeholders): ReadSecurityKeys, once nothing else can fail early.
chaff::MainPasswords Passwords(const Options& o, bool locking, std::string& generated)
{
    chaff::MainPasswords m;
    if (o.generate) {
        if (!locking) throw UsageError("--generate is for lock and keygen.");
        generated = chaff::GeneratePassphrase();
        m.a = generated;
    } else {
        m.a = GetPassphrase(o, locking);
    }
    if (!o.keyfile.empty()) {
        platform::FileSource kf(o.keyfile);
        m.keyfileSize = kf.Size();
        m.keyfile = chaff::KeyfileDigest(kf);
    }
    if (o.securityKey) {
        RequireSecurityKeys();
        m.hardwareKey.assign(64, 0);
        if (locking && o.backupKey) m.backupHardwareKey.assign(64, 0);
    }
    if (locking) {
        const chaff::CheckResult r = chaff::CheckMainPasswords(m);
        if (!r.ok) throw chaff::Error(r.message + " Use --generate for a strong passphrase.");
    } else if (m.a.empty() && m.keyfile.empty() && !o.securityKey) {
        throw chaff::Error("No passphrase.");
    }
    return m;
}

std::string DefaultUnlockName(const std::string& in)
{
    const std::string ext = ".locked";
    if (in.size() > ext.size() && platform::EndsWithNoCase(in, ext)) return in.substr(0, in.size() - ext.size());
    return in + ".unlocked";
}

// "report.locked.3" -> "report.locked"
std::string StripShareNumber(const std::string& s)
{
    const size_t dot = s.find_last_of('.');
    if (dot == std::string::npos || dot + 1 == s.size() || s.find_first_not_of("0123456789", dot + 1) != std::string::npos) return s;
    return s.substr(0, dot);
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------
int Lock(const Options& o)
{
    if (o.inputs.size() != 1) throw UsageError("lock takes one file or folder.");
    if (!o.key.empty()) throw UsageError("--key is for unlock.");
    const std::string in = o.inputs[0];
    const std::string out = o.out.empty() ? in + ".locked" : o.out;
    if (platform::SamePath(in, out)) throw chaff::Error("The output would replace the input.");
    if (folderio::IsInside(out, in)) throw chaff::Error("Save outside the folder being locked.");
    const bool split = o.shares > 0 || o.needed > 0;
    if (split && (o.needed < 2 || o.shares < o.needed || o.shares > 16))
        throw UsageError("--shares N --needed K needs 2 <= K <= N <= 16.");
    std::vector<std::string> outputs;
    if (split) for (int i = 1; i <= o.shares; ++i) outputs.push_back(out + "." + std::to_string(i));
    else outputs.push_back(out);
    for (const std::string& p : outputs) {
        if (platform::SamePath(p, in)) throw chaff::Error("A share would replace the input.");
        RefuseExisting(o, p);
    }

    chaff::LockOptions opt;
    if (o.noise >= 0) opt.noiseIndex = o.noise;
    opt.kdf = KdfFrom(o.kdf);
    if (!o.ciphers.empty()) opt.mainSuite = SuiteFrom(o.ciphers);
    opt.compress = !o.noCompress;

    std::vector<chaff::PublicKey> recipients;
    for (const std::string& f : o.to) {
        const std::vector<uint8_t> b = platform::ReadFileBytes(f, 64 * 1024);
        chaff::PublicKey k;
        std::string why;
        if (!chaff::DecodePublicKey(std::string(b.begin(), b.end()), k, &why)) throw chaff::Error(f + ": " + why);
        recipients.push_back(k);
    }
    if (recipients.size() > (size_t)chaff::kMaxRecipients) throw UsageError("At most 8 public keys.");
    std::string generated;
    chaff::MainPasswords main;
    if (recipients.empty()) main = Passwords(o, true, generated);
    else if (!o.passFile.empty() || o.passStdin || o.generate || !o.keyfile.empty() || o.securityKey)
        throw UsageError("--to locks for public keys: no passphrase, keyfile or security key.");

    RequireSelfTest();
    ReadSecurityKeys(o, true, main);
    ConsoleProgress progress(!o.quiet);
    const std::unique_ptr<chaff::ByteSource> src = folderio::OpenInput(in);
    const bool folder = dynamic_cast<platform::FileSource*>(src.get()) == nullptr;
    std::vector<std::unique_ptr<platform::FileSink>> sinks;
    for (const std::string& p : outputs) sinks.push_back(std::make_unique<platform::FileSink>(p));
    uint64_t written = 0;
    auto run = [&](chaff::ByteSink& to) {
        if (recipients.empty()) chaff::Lock(*src, nullptr, to, main, chaff::DecoyPasswords(), opt, &progress);
        else chaff::LockForRecipients(*src, to, recipients, opt, &progress);
    };
    if (split) {
        std::vector<chaff::ByteSink*> ptrs;
        for (auto& s : sinks) ptrs.push_back(s.get());
        chaff::ShareWriter shares(o.needed, ptrs);
        run(shares);
        shares.Finish();
    } else {
        run(*sinks[0]);
    }
    for (auto& s : sinks) { written += s->Written(); s->Commit(); }
    progress.Done();
    if (!generated.empty()) std::fprintf(stderr, "Passphrase: %s\nWrite it down: without it the %s cannot be unlocked.\n",
                                         generated.c_str(), folder ? "folder" : "file");
    Say(o, std::string("Locked ") + (folder ? "folder " : "") + in + "\n  -> " +
        (split ? outputs.front() + " .. " + outputs.back() + " (any " + std::to_string(o.needed) + " of " +
                     std::to_string(o.shares) + " unlock)" : out) +
        "\n  " + platform::FormatBytes(written) + " bytes, " + chaff::SuiteName(opt.mainSuite) + ", " +
        (recipients.empty() ? std::string(chaff::KdfName(opt.kdf)) : std::to_string(recipients.size()) + " public key(s)") +
        ", noise " + std::to_string(chaff::GetNoiseLevel(opt.noiseIndex).percent) + "%");
    return kExitOk;
}

// --key: the private key file, opened with its passphrase (and keyfile / security key).
std::unique_ptr<chaff::PrivateKey> LoadPrivateKey(const Options& o)
{
    const std::vector<uint8_t> file = platform::ReadFileBytes(o.key, 1024 * 1024);
    chaff::MainPasswords kp;
    kp.a = GetPassphrase(o, false, "Private key passphrase");
    if (!o.keyfile.empty()) { platform::FileSource kf(o.keyfile); kp.keyfile = chaff::KeyfileDigest(kf); }
    if (o.securityKey) { RequireSecurityKeys(); ReadSecurityKeys(o, false, kp); }
    try {
        return std::make_unique<chaff::PrivateKey>(chaff::UnlockPrivateKey(file, kp));
    } catch (const chaff::Error&) {
        throw chaff::Error(o.securityKey
            ? "The private key does not open: wrong passphrase or security key, or not a private key file."
            : "The private key does not open: wrong passphrase, or not a private key file.");
    }
}

chaff::PublicKey ReadPublicKey(const std::string& path)
{
    const std::vector<uint8_t> b = platform::ReadFileBytes(path, 64 * 1024);
    chaff::PublicKey k;
    std::string why;
    if (!chaff::DecodePublicKey(std::string(b.begin(), b.end()), k, &why)) throw chaff::Error(path + ": " + why);
    return k;
}

int Unlock(const Options& o)
{
    if (o.inputs.empty()) throw UsageError("unlock takes a locked file, or two or more shares.");
    if (o.generate || !o.to.empty() || o.shares || o.needed || !o.ciphers.empty() || o.noise >= 0)
        throw UsageError("Lock options given to unlock (the settings are detected).");
    if (o.backupKey) throw UsageError("--backup-key is for lock and keygen: to unlock, --security-key with either key.");
    const bool fromShares = o.inputs.size() > 1;
    const std::string out = o.out.empty() ? DefaultUnlockName(fromShares ? StripShareNumber(o.inputs[0]) : o.inputs[0]) : o.out;
    for (const std::string& in : o.inputs)
        if (platform::SamePath(in, out)) throw chaff::Error("The output would replace the input.");
    // An existing name: a folder result takes a new name; a file result needs --force (UnlockOutput).

    std::unique_ptr<chaff::PrivateKey> key;
    chaff::MainPasswords main;
    std::string unused;
    if (!o.key.empty()) {
        key = LoadPrivateKey(o);
    } else {
        main = Passwords(o, false, unused);
        ReadSecurityKeys(o, false, main);
    }

    RequireSelfTest();
    ConsoleProgress progress(!o.quiet);
    folderio::UnlockOutput sink(out, o.force);   // nothing is kept unless everything succeeds
    auto open = [&](chaff::ByteSource& src) {
        return key ? chaff::UnlockWithKey(src, sink, *key, -1, &progress) : chaff::Unlock(src, sink, main, -1, &progress);
    };
    chaff::UnlockInfo info;
    if (!fromShares) {
        platform::FileSource src(o.inputs[0]);
        info = open(src);
    } else {
        std::vector<std::unique_ptr<platform::FileSource>> srcs;
        std::vector<chaff::ByteSource*> parts;
        for (const std::string& s : o.inputs) {
            srcs.push_back(std::make_unique<platform::FileSource>(s));
            parts.push_back(srcs.back().get());
        }
        chaff::JoinSource join(parts);
        try {
            info = open(join);
        } catch (const chaff::Error&) {
            if (!join.Verify()) throw chaff::Error(chaff::kSharesDoNotMatch);
            throw;
        }
        if (!join.Verify()) throw chaff::Error(chaff::kSharesDoNotMatch);
    }
    sink.Commit();
    progress.Done();
    std::string what = sink.IsFolder()
        ? "folder, " + std::to_string(sink.Files()) + " files in " + std::to_string(sink.Dirs()) + " folders"
        : "file, " + platform::FormatBytes(info.plainSize) + " bytes";
    Say(o, "Unlocked " + what + "\n  -> " + sink.FinalPath() + "\n  " + chaff::SuiteName(info.suite) + ", noise " +
        std::to_string(chaff::GetNoiseLevel(info.noiseIndex).percent) + "%, " + chaff::FormatName(info.formatId));
    return kExitOk;
}

int Keygen(const Options& o)
{
    if (o.name.empty() || o.out.empty()) throw UsageError("keygen needs --name NAME and -o BASE.");
    if (!o.inputs.empty()) throw UsageError("keygen takes no file.");
    const std::string priv = o.out + ".key", pub = o.out + ".pub";
    RefuseExisting(o, priv);
    RefuseExisting(o, pub);
    std::string generated;
    chaff::MainPasswords pw = Passwords(o, true, generated);
    RequireSelfTest();
    ReadSecurityKeys(o, true, pw);
    const chaff::PrivateKey key = chaff::PrivateKey::Generate(o.name);
    const std::vector<uint8_t> locked = chaff::LockPrivateKey(key, pw, KdfFrom(o.kdf));
    const std::string text = chaff::EncodePublicKey(key.Public());
    platform::FileSink a(priv), b(pub);
    a.Write(locked.data(), locked.size());
    b.Write(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    a.Commit();
    b.Commit();
    if (!generated.empty()) std::fprintf(stderr, "Passphrase of the private key: %s\n", generated.c_str());
    Say(o, "Private key: " + priv + " (keep it and its passphrase safe)\nPublic key:  " + pub +
           " (give it to people who will lock files for you)\nIts six words: " + key.Public().Fingerprint());
    return kExitOk;
}

int KeySetup(const Options& o)
{
    if (!o.inputs.empty()) throw UsageError("key-setup takes no file.");
    RequireSecurityKeys();
    if (!o.force) {
        std::fprintf(stderr,
            "This makes ChaffVault's entry on the security key plugged in now. If the key already has one, it is\n"
            "replaced, and files locked with the old entry can no longer be opened.\n");
        if (Lower(PromptHidden("Type yes to go on: ")) != "yes") throw chaff::Error("Nothing was changed.");
    }
    std::string pin;
    if (hwkey::kAppAsksPin) pin = PromptHidden("PIN of the security key: ");
    std::fprintf(stderr, hwkey::kAppAsksPin ? "Touch the security key.\n" : "Windows asks for the key's PIN and a touch.\n");
    try {
        hwkey::Setup(PromptOwner(), pin);
    } catch (...) {
        platform::SecureWipe(pin.data(), pin.size());
        throw;
    }
    platform::SecureWipe(pin.data(), pin.size());
    Say(o, "The security key is set up for ChaffVault. Use --security-key to lock or unlock with it.");
    return kExitOk;
}

int KeyTest(const Options& o)
{
    if (!o.inputs.empty()) throw UsageError("key-test takes no file.");
    RequireSecurityKeys();
    (void)AskSecurityKey("security key");
    Say(o, "The security key answered: it is set up for ChaffVault and works.");
    return kExitOk;
}

// ---------------------------------------------------------------------------------------------
// Volumes (experimental)
// ---------------------------------------------------------------------------------------------
namespace volume = chaff::volume;

// "2G", "500M", "64m", "1T", "20000000": bytes (K, M, G, T are powers of 1024).
uint64_t ParseSize(const std::string& s)
{
    size_t i = 0;
    while (i < s.size() && std::isdigit((unsigned char)s[i])) ++i;
    if (i == 0 || i > 15) throw UsageError("--size needs a number, such as 2G or 500M.");
    uint64_t n = std::stoull(s.substr(0, i));
    std::string unit = Lower(s.substr(i));
    if (unit.size() > 1 && (unit == "kb" || unit == "mb" || unit == "gb" || unit == "tb" || unit.substr(1) == "ib"))
        unit = unit.substr(0, 1);
    int shift = 0;
    if (unit == "k") shift = 10;
    else if (unit == "m") shift = 20;
    else if (unit == "g") shift = 30;
    else if (unit == "t") shift = 40;
    else if (!unit.empty() && unit != "b") throw UsageError("--size: unknown unit '" + s.substr(i) + "' (use K, M, G or T).");
    if (shift && n > (UINT64_MAX >> shift)) throw UsageError("--size is too large.");
    return n << shift;
}

// "E", "e:", "E:\" -> "E:".
std::string DriveLetter(const std::string& s)
{
    if (s.empty() || !std::isalpha((unsigned char)s[0]) || s.size() > 3 || (s.size() >= 2 && s[1] != ':') ||
        (s.size() == 3 && s[2] != '\\' && s[2] != '/'))
        throw UsageError("The drive must be a letter, such as E: .");
    return std::string(1, (char)std::toupper((unsigned char)s[0])) + ":";
}

// The credentials to open (or create) a volume. With --key, `key` keeps the private key alive.
volume::Credentials VolumeCredentials(const Options& o, bool creating, std::string& generated,
                                      std::unique_ptr<chaff::PrivateKey>* key = nullptr)
{
    volume::Credentials c;
    if (!o.shareFiles.empty()) {
        if (creating) throw UsageError("--share opens a volume; create it with a passphrase.");
        if (!o.key.empty() || o.recoveryKey) throw UsageError("Use one of --share, --key and --recovery-key.");
        for (const std::string& f : o.shareFiles) c.shares.push_back(platform::ReadFileBytes(f, 4096));
        return c;
    }
    if (!o.key.empty()) {
        if (creating || !key) throw UsageError("--key opens a volume (mount, check-volume...); create it with a passphrase.");
        if (o.recoveryKey) throw UsageError("Use either --key or --recovery-key.");
        *key = LoadPrivateKey(o);
        c.privateKey = key->get();
        return c;
    }
    if (o.recoveryKey) {
        if (creating) throw UsageError("--recovery-key is for mount and check-volume.");
        if (o.generate || !o.keyfile.empty() || o.securityKey)
            throw UsageError("--recovery-key replaces the passphrase, keyfile and security key.");
        c.recoveryKey = GetPassphrase(o, false, "Recovery key");
        if (c.recoveryKey.empty()) throw chaff::Error("No recovery key.");
        return c;
    }
    c.main = Passwords(o, creating, generated);
    return c;
}

// ---- Partitions (Windows: drive letters). Opening one needs administrator rights: unless this process
// has them, an elevated copy of the tool opens and locks the partition and passes the handle back
// (as its exit code), so the volume itself is mounted in the user's own session, where Explorer sees it.
// The command-line tool's elevated helper: "chaffvault-cli __drive-handle E: <pid>" (Drives.h).
constexpr char kDriveHelperSwitch[] = "__drive-handle";

std::unique_ptr<volume::Store> OpenDrive(const std::string& target, bool readOnly, bool erase = false)
{
    return volume::OpenDrive(target, readOnly, kDriveHelperSwitch, PromptOwner(), erase);
}

bool IsDriveTarget(const std::string& s) { return volume::IsDriveLetter(s) || volume::IsDiskTarget(s); }

// A container file, a partition given by its drive letter, or a whole disk ("disk2").
std::unique_ptr<volume::Store> OpenTarget(const std::string& target, bool readOnly)
{
    if (IsDriveTarget(target)) return OpenDrive(volume::NormalizeTarget(target), readOnly);
    std::error_code ec;
    if (std::filesystem::is_directory(std::filesystem::path(std::u8string(target.begin(), target.end())), ec))
        return volume::OpenSplitStore(target, readOnly);
    return volume::OpenFileStore(target, readOnly);
}

// A person at a console (isatty is also true for NUL on Windows).
bool InteractiveInput()
{
#ifdef _WIN32
    DWORD mode = 0;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
    return isatty(fileno(stdin)) != 0;
#endif
}

std::string DescribeDrive(const volume::DriveInfo& d)
{
    if (d.disk) {
        std::string s = d.letter + " (" + (d.model.empty() ? std::string("disk") : d.model) + ", " +
                        (d.removable ? "removable" : "fixed");
        s += d.size ? ", " + platform::FormatBytes(d.size) + " bytes" : ", size unknown";
        s += d.letters.empty() ? ", no partitions" : ", holds " + d.letters;
        return s + ")";
    }
    std::string s = d.letter + " (" + (d.removable ? "removable" : "fixed");
    if (!d.label.empty()) s += ", \"" + d.label + "\"";
#ifdef _WIN32
    s += d.fileSystem.empty() ? ", no file system Windows knows" : ", " + d.fileSystem;
#else
    s += d.fileSystem.empty() ? ", not mounted" : ", " + d.fileSystem;
#endif
    s += d.size ? ", " + platform::FormatBytes(d.size) + " bytes" : ", size unknown";
    return s + ")";
}

int ListDrivesCommand(const Options& o)
{
    if (!o.inputs.empty()) throw UsageError("list-drives takes no argument.");
    const std::vector<volume::DriveInfo> drives = volume::ListDrives();
    if (drives.empty()) {
        std::printf("No drives found.\n");
        return kExitOk;
    }
#ifdef _WIN32
    const char* partHead = "Partitions (create-volume DRIVE: --erase erases the whole partition):\n";
    const char* diskHead = "\nWhole disks (create-volume diskN --erase deletes the disk's partitions and erases it):\n";
#else
    const char* partHead = "Partitions (create-volume /dev/sdXN --erase erases the whole partition; needs root):\n";
    const char* diskHead = "\nWhole disks (create-volume /dev/sdX --erase removes the disk's partitions and erases it):\n";
#endif
    for (const bool disks : { false, true }) {
        std::printf("%s", disks ? diskHead : partHead);
        for (const volume::DriveInfo& d : drives)
            if (d.disk == disks)
                std::printf("  %s%s\n", DescribeDrive(d).c_str(), d.refusal.empty() ? "" : ("  - not usable: " + d.refusal).c_str());
    }
    return kExitOk;
}

// --deniable: the decoy's passphrase and the chaff rate.
void ApplyDeniable(const Options& o, volume::CreateOptions& opt)
{
    if (!o.deniable) {
        if (!o.decoyPassFile.empty() || !o.chaff.empty()) throw UsageError("--decoy-passphrase-file and --chaff go with --deniable.");
        return;
    }
    if (o.keepFiles) throw UsageError("--deniable cannot keep a drive's files: use --erase.");
    if (o.quick) throw UsageError("--quick does not go with --deniable, which depends on the random data.");
    opt.deniable = true;
    if (o.chaff.empty() || o.chaff == "medium") opt.chaffBlocks = volume::kChaffMedium;
    else if (o.chaff == "low") opt.chaffBlocks = volume::kChaffLow;
    else if (o.chaff == "high") opt.chaffBlocks = volume::kChaffHigh;
    else throw UsageError("--chaff: low, medium or high.");
    if (!o.decoyPassFile.empty()) {
        Options d;
        d.passFile = o.decoyPassFile;
        opt.decoy.a = GetPassphrase(d, false);
    } else {
        if (!InteractiveInput()) throw UsageError("--deniable without a terminal needs --decoy-passphrase-file.");
        Options d;
        opt.decoy.a = GetPassphrase(d, true, "Decoy passphrase");
    }
    const chaff::CheckResult c = chaff::CheckMainPasswords(opt.decoy);
    if (!c.ok) throw chaff::Error("Decoy passphrase: " + c.message);
}

std::string DeniableNote(const volume::CreateOptions& opt, uint64_t storeSize)
{
    if (!opt.deniable) return std::string();
    const double hours = (double)volume::SafeDecoySeconds(storeSize, opt.chaffBlocks) / 3600.0;
    char h[32];
    const long minutes = std::max(1L, std::lround(hours * 60));
    if (hours >= 2) std::snprintf(h, sizeof(h), "%.0f hours", hours);
    else std::snprintf(h, sizeof(h), minutes == 1 ? "%ld minute" : "%ld minutes", minutes);
    return std::string("\n  Deniable: the passphrase opens the hidden volume, the decoy passphrase only the decoy. Use the "
                       "decoy on its own for at most about ") + h + " open between two uses of the hidden volume (less "
                       "when writing to it): beyond that, hidden files can be lost.";
}

int CreateVolumeOnDrive(const Options& o, const std::string& driveIn)
{
    const std::string drive = volume::NormalizeTarget(driveIn);
    const std::string name = volume::TargetName(drive);
    const bool disk = volume::IsDiskTarget(drive);
    if (!o.size.empty()) throw UsageError("A volume on a drive takes all of it: no --size.");
    if (o.erase && o.keepFiles) throw UsageError("--erase or --keep-files, not both.");
    if (o.quick && o.keepFiles) throw UsageError("--quick goes with --erase: with --keep-files the unencrypted files would stay on the drive.");
    if (o.quick && o.deniable) throw UsageError("--quick does not go with --deniable, which depends on the random data.");
    if (o.keepFiles && disk) throw UsageError("--keep-files is for a partition (a drive letter such as E:), not a whole disk.");
#ifndef _WIN32
    if (o.keepFiles) throw UsageError("--keep-files is available on Windows only for now: use --erase.");
#endif
    if (!o.erase && !o.keepFiles)
        throw UsageError("Creating a volume on " + name + " erases everything on it: add --erase" +
                         (disk ? std::string(".") : std::string(", or --keep-files to keep its files.")));
    const std::vector<volume::DriveInfo> drives = volume::ListDrives();
    const auto it = std::find_if(drives.begin(), drives.end(), [&](const volume::DriveInfo& d) { return d.letter == drive; });
    if (it == drives.end()) throw chaff::Error(name + " is not a fixed or removable drive or disk (see 'chaffvault-cli list-drives').");
    if (!it->refusal.empty()) throw chaff::Error("No volume on " + name + ": " + it->refusal + ".");
    volume::CreateOptions opt;
    opt.kdf = KdfFrom(o.kdf);
    if (opt.kdf == chaff::Kdf::Scrypt) throw UsageError("Volumes use argon2id or argon2id-1g.");
    if (!o.ciphers.empty()) opt.suite = SuiteFrom(o.ciphers);
    opt.label = o.label;
    if (opt.label.size() > 32) throw UsageError("--label: at most 32 characters.");
    opt.makeRecoveryKey = !o.noRecoveryKey;
    opt.quick = o.quick;

    if (o.keepFiles) {
        if (o.deniable) throw UsageError("--deniable cannot keep a drive's files: use --erase.");
        if (it->fileSystem.empty()) throw chaff::Error(name + " has no file system, so no files to keep: use --erase.");
        const std::string temp = o.tempFolder.empty() ? platform::FromPath(std::filesystem::temp_directory_path()) : o.tempFolder;
        std::error_code ec;
        if (!std::filesystem::is_directory(platform::ToPath(temp), ec)) throw chaff::Error("--temp: this folder cannot be opened: " + temp);
        if (temp.size() >= 2 && temp[1] == ':' && std::toupper((unsigned char)temp[0]) == std::toupper((unsigned char)drive[0]))
            throw UsageError("--temp: the temporary volume must be on another drive than " + drive + ".");
        std::fprintf(stderr, "The files on %s are copied into a temporary encrypted volume in %s, then %s is erased and "
                             "becomes the volume, and the files are copied back and checked. Close every program using "
                             "%s, and do not unplug it until this is done.\n",
                     DescribeDrive(*it).c_str(), temp.c_str(), drive.c_str(), drive.c_str());
        if (InteractiveInput() && !o.passStdin) {
            std::fprintf(stderr, "Type YES to continue: ");
            if (TrimLine(ReadLineFrom(stdin)) != "YES") throw chaff::Error("Nothing was changed.");
        }
        std::string generated;
        volume::Credentials cred = VolumeCredentials(o, true, generated);
        RequireSelfTest();
        ReadSecurityKeys(o, true, cred.main);
        const std::string staging = volume::NewStagingPath(temp, drive);
        volume::KeepFilesResult kr;
        {
            ConsoleProgress progress(!o.quiet);
            kr = volume::CreateKeepingFiles(drive + "\\", [&] { return OpenDrive(drive, false, false); }, cred, opt, staging,
                                            &progress);
        }
        if (!generated.empty()) std::fprintf(stderr, "Passphrase: %s\n", generated.c_str());
        if (!kr.created.recoveryKey.empty()) std::fprintf(stderr, "Recovery key: %s\n", kr.created.recoveryKey.c_str());
        if (!generated.empty() || !kr.created.recoveryKey.empty())
            std::fprintf(stderr, "Write %s down: it is shown only now.\n",
                         generated.empty() || kr.created.recoveryKey.empty() ? "it" : "both");
        Say(o, "Encrypted " + name + " in place: " + std::to_string(kr.copied.files) + " files, " +
                   std::to_string(kr.copied.bytes) + " bytes, each checked; " + chaff::SuiteName(opt.suite) + ", " +
                   chaff::KdfName(opt.kdf) + ". The temporary copy was deleted.\n  Windows now sees " + drive +
                   " as unformatted and may offer to format it: never accept, that erases the volume.\n  Open it with: "
                   "chaffvault-cli mount " + drive);
        return kExitOk;
    }

    std::fprintf(stderr, "Everything on %s will be erased%s.\n", DescribeDrive(*it).c_str(),
                 disk && !it->letters.empty() ? ", and its partitions deleted" : "");
    if (o.quick)
        std::fprintf(stderr, "Quick: files that were on it before may be recovered until new data replaces them.\n");
    if (InteractiveInput() && !o.passStdin) {
        std::fprintf(stderr, "Type ERASE to continue: ");
        if (TrimLine(ReadLineFrom(stdin)) != "ERASE") throw chaff::Error("Nothing was changed.");
    }
    std::string generated;
    volume::Credentials cred = VolumeCredentials(o, true, generated);
    ApplyDeniable(o, opt);
    RequireSelfTest();
    ReadSecurityKeys(o, true, cred.main);
    volume::CreateResult r;
    uint64_t storeSize = 0;
    {
        std::unique_ptr<volume::Store> store = OpenDrive(drive, false, disk);
        storeSize = store->Size();
        ConsoleProgress progress(!o.quiet);
        r = volume::Create(*store, cred, opt, &progress);
    }
    if (!generated.empty()) std::fprintf(stderr, "Passphrase: %s\n", generated.c_str());
    if (!r.recoveryKey.empty()) std::fprintf(stderr, "Recovery key: %s\n", r.recoveryKey.c_str());
    if (!generated.empty() || !r.recoveryKey.empty())
        std::fprintf(stderr, "Write %s down: it is shown only now.\n", generated.empty() || r.recoveryKey.empty() ? "it" : "both");
    Say(o, "Created a volume on " + name + ", " + chaff::SuiteName(opt.suite) + ", " + chaff::KdfName(opt.kdf) + ".\n  " +
#ifdef _WIN32
               (disk ? "Windows now sees an empty disk. Disk Management may offer to initialize it: never accept (the "
                       "volume would then open only from its backup header)."
                     : "Windows now sees " + drive + " as unformatted and may offer to format it: never accept, that "
                       "erases the volume.") +
#else
               (disk ? "The disk has no partition table now: if a program offers to create one, never accept (the "
                       "volume would then open only from its backup header)."
                     : "Other programs now see " + drive + " as unformatted and may offer to format it: never accept, "
                       "that erases the volume.") +
#endif
               DeniableNote(opt, storeSize) + "\n  Open it with: chaffvault-cli mount " + drive);
    return kExitOk;
}

int CreateVolume(const Options& o)
{
    if (o.inputs.size() != 1) throw UsageError("create-volume takes the path of the new container file, or a drive.");
    if (IsDriveTarget(o.inputs[0])) return CreateVolumeOnDrive(o, o.inputs[0]);
    if (o.erase || o.keepFiles) throw UsageError(std::string(o.erase ? "--erase" : "--keep-files") + " is for a volume on a drive.");
    if (o.quick) throw UsageError("--quick is for a volume on a drive, with --erase.");
    if (o.size.empty()) throw UsageError("create-volume needs --size, for example --size 2G.");
    const std::string path = o.inputs[0];
    const uint64_t size = ParseSize(o.size);
    if (size < volume::kMinVolumeSize) throw UsageError("--size must be at least 16M.");
    if (!o.split && platform::FileExists(path)) throw chaff::Error(path + " exists: a new volume never replaces a file.");
    volume::CreateOptions opt;
    opt.kdf = KdfFrom(o.kdf);
    if (opt.kdf == chaff::Kdf::Scrypt) throw UsageError("Volumes use argon2id or argon2id-1g.");
    if (!o.ciphers.empty()) opt.suite = SuiteFrom(o.ciphers);
    opt.label = o.label;
    if (opt.label.size() > 32) throw UsageError("--label: at most 32 characters.");
    opt.makeRecoveryKey = !o.noRecoveryKey;

    std::string generated;
    volume::Credentials cred = VolumeCredentials(o, true, generated);
    ApplyDeniable(o, opt);
    RequireSelfTest();
    ReadSecurityKeys(o, true, cred.main);
    volume::CreateResult r;
    {
        std::unique_ptr<volume::Store> store = o.split ? volume::CreateSplitStore(path, size) : volume::CreateFileStore(path, size);
        ConsoleProgress progress(!o.quiet);
        try {
            r = volume::Create(*store, cred, opt, &progress);
        } catch (...) {
            store.reset();
            std::error_code ec;
            if (o.split) volume::DeleteSplitStoreParts(path);
            else std::filesystem::remove(std::filesystem::path(std::u8string(path.begin(), path.end())), ec);
            throw;
        }
    }
    if (!generated.empty()) std::fprintf(stderr, "Passphrase: %s\n", generated.c_str());
    if (!r.recoveryKey.empty()) std::fprintf(stderr, "Recovery key: %s\n", r.recoveryKey.c_str());
    if (!generated.empty() || !r.recoveryKey.empty())
        std::fprintf(stderr, "Write %s down: it is shown only now.\n", generated.empty() || r.recoveryKey.empty() ? "it" : "both");
    Say(o, std::string(o.split ? "Created a split volume in " : "Created volume ") + path + "\n  " +
               platform::FormatBytes(o.split ? (size + volume::kBucketSize - 1) / volume::kBucketSize * volume::kBucketSize : size) +
               " bytes, " + chaff::SuiteName(opt.suite) + ", " +
               chaff::KdfName(opt.kdf) + DeniableNote(opt, size) + "\n  Open it with: chaffvault-cli mount \"" + path + "\"");
    return kExitOk;
}

// Stopping a mount: Ctrl+C asks (files still open are listed first); closing the window, logging
// off, shutting down (Windows) or SIGTERM / SIGHUP (Linux) lock at once.
#ifdef _WIN32
HANDLE g_stopMount = nullptr, g_mountDone = nullptr;
std::atomic<bool> g_closing{ false };   // the window is closing, or Windows is ending the session

BOOL WINAPI OnConsoleEvent(DWORD type)
{
    if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT) g_closing = true;
    SetEvent(g_stopMount);
    // Closing the window, logging off and shutting down end the process when this returns: wait
    // (Windows allows about 5 seconds) for the volume to be locked.
    if (type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT)
        WaitForSingleObject(g_mountDone, 4500);
    return TRUE;
}

void PrepareStop()
{
    g_stopMount = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_mountDone = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(OnConsoleEvent, TRUE);
}

// Waits for a stop request; true if it must lock at once.
bool WaitStop()
{
    WaitForSingleObject(g_stopMount, INFINITE);
    ResetEvent(g_stopMount);
    return g_closing;
}

void StopDone() { SetEvent(g_mountDone); }
#else
sigset_t g_stopSignals;

// Before any thread starts (they inherit the mask): the signals are taken by sigwait only.
void PrepareStop()
{
    sigemptyset(&g_stopSignals);
    sigaddset(&g_stopSignals, SIGINT);
    sigaddset(&g_stopSignals, SIGTERM);
    sigaddset(&g_stopSignals, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &g_stopSignals, nullptr);
}

bool WaitStop()
{
    int sig = 0;
    while (sigwait(&g_stopSignals, &sig) != 0) {}
    return sig != SIGINT;
}

void StopDone() {}
#endif

int MountVolume(const Options& o)
{
#ifdef _WIN32
    if (o.inputs.empty() || o.inputs.size() > 2) throw UsageError("mount takes a volume and, optionally, a drive letter.");
    const std::string drive = o.inputs.size() == 2 ? DriveLetter(o.inputs[1]) : std::string();
#else
    if (o.inputs.empty() || o.inputs.size() > 2) throw UsageError("mount takes a volume and, optionally, a folder.");
    const std::string drive = o.inputs.size() == 2 ? o.inputs[1] : std::string();
#endif
    const std::string why = volume::Mount::Unavailable();
    if (!why.empty()) throw chaff::Error(why);
#ifdef _WIN32
    const std::string old = volume::Mount::Outdated();
    if (!old.empty()) std::fprintf(stderr, "Warning: %s The installer comes in the ChaffVault zip, or get it from "
                                           "https://winfsp.dev/rel/.\n", old.c_str());
    if (!drive.empty() && volume::IsDriveLetter(o.inputs[0]) && volume::NormalizeDrive(o.inputs[0]) == drive)
        throw UsageError("Mount it at another letter than the drive it is on (or let a free one be chosen).");
#endif
    std::unique_ptr<chaff::PrivateKey> privateKey;
    std::unique_ptr<volume::Volume> vol;
    std::unique_ptr<volume::Store> store;
    {
        std::string unused;
        volume::Credentials cred = VolumeCredentials(o, false, unused, &privateKey);   // before Windows asks for rights
        RequireSelfTest();
        if (!o.recoveryKey && o.key.empty() && o.shareFiles.empty()) ReadSecurityKeys(o, false, cred.main);
        store = OpenTarget(o.inputs[0], o.readOnly);
        ConsoleProgress progress(!o.quiet);
        vol = volume::Volume::Open(*store, cred, o.readOnly, &progress);
    }
    PrepareStop();
    {
        volume::Mount mount(*vol, drive, o.readOnly);
        // --with-decoy: the decoy of the hidden volume too, as a second drive (changed safely from here).
        std::unique_ptr<volume::Volume> decoy;
        std::unique_ptr<volume::Mount> decoyMount;
        if (o.withDecoy) {
            if (!vol->Info().hidden) {
                std::fprintf(stderr, "--with-decoy: only a hidden volume has a decoy to show.\n");
            } else {
                decoy = vol->DecoyView();
                decoyMount = std::make_unique<volume::Mount>(*decoy, std::string(), o.readOnly);
                Say(o, "The decoy is at " + decoyMount->Where() + ". Changing it from here does not use up its safe limit.");
            }
        }
        const volume::VolumeInfo info = vol->Info();
        if (!info.notice.empty()) std::fprintf(stderr, "%s\n", info.notice.c_str());
        Say(o, "Mounted at " + mount.Where() + (o.readOnly ? " (read-only)" : "") + (info.hidden ? " (the hidden volume)" : "") + ", " +
                   platform::FormatBytes(info.freeBytes) + " bytes free of " + platform::FormatBytes(info.totalBytes) +
                   ".\nPress Ctrl+C to lock it.");
        // An unfinished change of the volume key goes on while mounted (it is safe to stop at any time).
        std::atomic<bool> stopRekey{ false };
        std::thread rekey;
        if (info.rekeying && !o.readOnly) {
            Say(o, "The change of the volume key was not finished: it goes on in the background.");
            rekey = std::thread([&] {
                try {
                    while (!stopRekey && vol->RekeyStep(512)) {}
                    if (!stopRekey) Say(o, "The volume key is changed.");
                } catch (const std::exception& e) {
                    std::fprintf(stderr, "Changing the volume key stopped: %s\n", e.what());
                }
            });
        }
        // Ctrl+C with files still open: list them, and lock at the next Ctrl+C. Closing the window or
        // ending the session locks at once (there is no time to ask).
        bool warned = false;
        for (;;) {
            const bool closing = WaitStop();
            if (closing || warned) break;
            std::string busy;
            for (const volume::Mount::OpenFile& f : mount.OpenFiles())
                if (!f.folder) busy += "  " + f.path + (f.program.empty() ? std::string() : "   (" + f.program + ")") + "\n";
            if (busy.empty()) break;
            std::fprintf(stderr, "Programs still have these files open:\n%sSave and close them, then press Ctrl+C. "
                                 "Press Ctrl+C now to lock anyway (unsaved changes in them may be lost).\n", busy.c_str());
            warned = true;
        }
        Say(o, "Locking...");
        stopRekey = true;
        if (rekey.joinable()) rekey.join();
        if (decoyMount) decoyMount->Stop();
        decoyMount.reset();
        decoy.reset();
        mount.Stop();
    }
    vol.reset();
    store.reset();
    Say(o, "Locked.");
    StopDone();
    return kExitOk;
}

int CheckVolume(const Options& o)
{
    if (o.inputs.size() != 1) throw UsageError("check-volume takes one volume.");
    std::string unused;
    std::unique_ptr<chaff::PrivateKey> privateKey;
    volume::Credentials cred = VolumeCredentials(o, false, unused, &privateKey);
    RequireSelfTest();
    if (!o.recoveryKey && o.key.empty() && o.shareFiles.empty()) ReadSecurityKeys(o, false, cred.main);
    std::unique_ptr<volume::Store> store = OpenTarget(o.inputs[0], true);
    std::unique_ptr<volume::Volume> vol;
    {
        ConsoleProgress progress(!o.quiet);
        vol = volume::Volume::Open(*store, cred, true, &progress);
    }
    std::vector<std::string> problems;
    {
        ConsoleProgress progress(!o.quiet);
        problems = vol->Check(&progress);
    }
    if (!problems.empty()) {
        for (const std::string& p : problems) std::fprintf(stderr, "  %s\n", p.c_str());
        throw chaff::Error("The volume is damaged: " + std::to_string(problems.size()) + " problem(s).");
    }
    const volume::VolumeInfo info = vol->Info();
    Say(o, "The volume is sound: " + platform::FormatBytes(info.totalBytes - info.freeBytes) + " bytes used of " +
               platform::FormatBytes(info.totalBytes) + ", " + chaff::SuiteName(info.suite) + ".");
    return kExitOk;
}

// add-shares VOLUME --shares N --needed K -o BASE: a new way to open the volume with any K of N share
// files (BASE.1 .. BASE.N). The volume is opened with the usual credentials.
int AddSharesCommand(const Options& o)
{
    if (o.inputs.size() != 1) throw UsageError("add-shares takes a volume.");
    if (o.out.empty()) throw UsageError("add-shares needs -o BASE (the shares are BASE.1 .. BASE.N).");
    if (o.needed < 2 || o.shares < o.needed || o.shares > chaff::kMaxShares)
        throw UsageError("add-shares needs --shares N --needed K with 2 <= K <= N <= 16.");
    std::vector<std::string> outs;
    for (int i = 1; i <= o.shares; ++i) {
        outs.push_back(o.out + "." + std::to_string(i));
        RefuseExisting(o, outs.back());
    }
    std::string unused;
    std::unique_ptr<chaff::PrivateKey> privateKey;
    volume::Credentials cred = VolumeCredentials(o, false, unused, &privateKey);
    RequireSelfTest();
    if (!o.recoveryKey && o.key.empty() && o.shareFiles.empty()) ReadSecurityKeys(o, false, cred.main);
    std::unique_ptr<volume::Store> store = OpenTarget(o.inputs[0], false);
    std::unique_ptr<volume::Volume> vol;
    {
        ConsoleProgress progress(!o.quiet);
        vol = volume::Volume::Open(*store, cred, false, &progress);
    }
    const std::vector<std::vector<uint8_t>> shares = vol->AddShares(o.needed, o.shares);
    vol.reset();
    for (size_t i = 0; i < shares.size(); ++i) {
        platform::FileSink sink(outs[i]);
        sink.Write(shares[i].data(), shares[i].size());
        sink.Commit();
    }
    Say(o, "Wrote " + std::to_string(o.shares) + " shares: " + outs.front() + " .. " + outs.back() + "\n  Any " +
               std::to_string(o.needed) + " of them open the volume (mount VOLUME --share F --share F...). Keep them apart.");
    return kExitOk;
}

// rekey-volume VOLUME: a new volume key (see Volume::StartRekey). Opened with the passphrase set that is
// kept; an interrupted re-key is continued. Stopping it (Ctrl+C) at any point is safe.
int RekeyVolume(const Options& o)
{
    if (o.inputs.size() != 1) throw UsageError("rekey-volume takes one volume.");
    if (o.recoveryKey || !o.key.empty() || !o.shareFiles.empty())
        throw UsageError("rekey-volume opens the volume with the passphrase it keeps (not --recovery-key, --key or --share).");
    if (o.readOnly) throw UsageError("rekey-volume changes the volume: not with --read-only.");
    std::string unused;
    volume::Credentials cred = VolumeCredentials(o, false, unused);
    RequireSelfTest();
    ReadSecurityKeys(o, true, cred.main);
    std::unique_ptr<volume::Store> store = OpenTarget(o.inputs[0], false);
    std::unique_ptr<volume::Volume> vol;
    {
        ConsoleProgress progress(!o.quiet);
        vol = volume::Volume::Open(*store, cred, false, &progress);
    }
    std::string words;
    if (vol->Info().rekeying) {
        Say(o, "Going on with the change of the volume key.");
    } else {
        std::optional<chaff::CipherSuite> suite;
        if (!o.ciphers.empty()) suite = SuiteFrom(o.ciphers);
        ConsoleProgress progress(!o.quiet);
        progress.Report("Making the new key slots", 0.0);
        words = vol->StartRekey(cred, KdfFrom(o.kdf), !o.noRecoveryKey, suite ? &*suite : nullptr);
    }
    if (!words.empty()) {
        std::fprintf(stderr, "New recovery key: %s\nWrite it down: it is shown only now (an older one no longer opens the volume).\n",
                     words.c_str());
    }
    {
        ConsoleProgress progress(!o.quiet);
        while (vol->RekeyStep()) progress.Report("Moving the volume to the new key", vol->Info().rekeyProgress);
    }
    const volume::VolumeInfo info = vol->Info();
    vol.reset();
    store.reset();
    Say(o, "The volume key is changed (" + chaff::SuiteName(info.suite) + "). It opens with this passphrase" +
               std::string(words.empty() ? "" : " and the new recovery key") +
               " only: add other passphrases, public keys and shares again if they are still wanted.\n"
               "  Copies of the volume made before still open with the old keys: delete them." +
               (info.hidden ? std::string("\n  Only the hidden volume's key changed (not the decoy's); old blocks in free space are "
                                          "overwritten by the chaff as the volume is used.")
                            : std::string()));
    return kExitOk;
}

// add-public-key / remove-public-key VOLUME PUBLIC_KEY: the volume opens (or no longer opens) with that
// public key's private key. The volume is opened with the usual credentials (passphrase, --key...).
int PublicKeyCommand(const Options& o, bool add)
{
    const char* cmd = add ? "add-public-key" : "remove-public-key";
    if (o.inputs.size() != 2) throw UsageError(std::string(cmd) + " takes a volume and a public key file.");
    const chaff::PublicKey pk = ReadPublicKey(o.inputs[1]);
    std::string unused;
    std::unique_ptr<chaff::PrivateKey> privateKey;
    volume::Credentials cred = VolumeCredentials(o, false, unused, &privateKey);
    RequireSelfTest();
    if (!o.recoveryKey && o.key.empty() && o.shareFiles.empty()) ReadSecurityKeys(o, false, cred.main);
    std::unique_ptr<volume::Store> store = OpenTarget(o.inputs[0], false);
    std::unique_ptr<volume::Volume> vol;
    {
        ConsoleProgress progress(!o.quiet);
        vol = volume::Volume::Open(*store, cred, false, &progress);
    }
    if (add) vol->AddPublicKey(pk);
    else vol->RemovePublicKey(pk);
    const int keys = vol->PublicKeyCount(), slots = vol->SlotCount();
    vol.reset();
    Say(o, std::string(add ? "The volume now opens with the private key of " : "The volume no longer opens with the private key of ") +
               (pk.name.empty() ? std::string("this public key") : "\"" + pk.name + "\"") + " (" + pk.Fingerprint() + ").\n  " +
               std::to_string(keys) + " public key(s), " + std::to_string(slots) + " way(s) to open it in all." +
               (add ? "" : "\n  A copy of the volume made before still opens with it."));
    return kExitOk;
}

int SelfTest()
{
    const chaff::SelfTestResult r = chaff::RunSelfTest();
    if (!r.Passed()) {
        std::fprintf(stderr, "Self test FAILED: %s\n", r.failed.c_str());
        return kExitError;
    }
    std::printf("Self test passed: %d checks in %.0f ms.\n", r.checks, r.milliseconds);
    return kExitOk;
}

int Version()
{
    std::printf("chaffvault-cli %s\n\nCiphers (--ciphers):\n", CHAFFVAULT_VERSION);
    for (const chaff::CipherInfo& c : chaff::AvailableCiphers()) std::printf("  %-16s %s\n", c.name, c.family);
    std::printf("\nNoise levels (--noise): ");
    for (int i = 0; i < chaff::kNoiseLevelCount; ++i) std::printf("%s%d", i ? ", " : "", chaff::GetNoiseLevel(i).percent);
    std::printf("\n\nVolumes use WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos\n"
                "(https://github.com/winfsp/winfsp) to appear as drives on Windows.\n");
    return kExitOk;
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** wargv)
{
    std::vector<std::string> utf8;
    for (int i = 0; i < argc; ++i) utf8.push_back(platform::WideToUtf8(wargv[i]));
    std::vector<char*> ptrs;
    for (std::string& s : utf8) ptrs.push_back(s.data());
    char** argv = ptrs.data();
    SetConsoleOutputCP(CP_UTF8);
#else
int main(int argc, char** argv)
{
#endif
    hardening::HardenProcess();
    try {
        const Options o = Parse(argc, argv);
        if (o.command == "lock") return Lock(o);
        if (o.command == "unlock") return Unlock(o);
        if (o.command == "keygen") return Keygen(o);
        if (o.command == "key-setup") return KeySetup(o);
        if (o.command == "key-test") return KeyTest(o);
        if (o.command == "create-volume") return CreateVolume(o);
        if (o.command == "mount") return MountVolume(o);
        if (o.command == "check-volume") return CheckVolume(o);
        if (o.command == "rekey-volume") return RekeyVolume(o);
        if (o.command == "list-drives") return ListDrivesCommand(o);
        if (o.command == "add-public-key") return PublicKeyCommand(o, true);
        if (o.command == "add-shares") return AddSharesCommand(o);
        if (o.command == "remove-public-key") return PublicKeyCommand(o, false);
        if (o.command == kDriveHelperSwitch)
            return o.inputs.size() == 2 || (o.inputs.size() == 3 && o.inputs[2] == "erase")
                ? volume::DriveHandleHelperMain(o.inputs[0], o.inputs[1], o.inputs.size() == 3) : kExitUsage;
        if (o.command == "selftest") return SelfTest();
        if (o.command == "version" || o.command == "--version") return Version();
        if (o.command == "help" || o.command == "--help" || o.command == "-h") { std::printf("%s", kHelp); return kExitOk; }
        throw UsageError("Unknown command '" + o.command + "'.");
    } catch (const UsageError& e) {
        std::fprintf(stderr, "chaffvault-cli: %s\nRun 'chaffvault-cli help' for usage.\n", e.what());
        return kExitUsage;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "\nchaffvault-cli: %s\n", e.what());
        return kExitError;
    }
}
