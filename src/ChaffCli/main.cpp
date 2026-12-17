// chaffvault-cli: lock and unlock files and folders from a terminal or a script.
//
//   chaffvault-cli lock   <file or folder> [-o out] [options]
//   chaffvault-cli unlock <locked file, or its shares> [-o out] [options]
//   chaffvault-cli keygen --name <name> -o <base>
//   chaffvault-cli key-setup | key-test
//   chaffvault-cli selftest | version | help
//
// The same engine, formats and rules as the app: a file locked here unlocks in the app and the other
// way round. Passphrases are never taken on the command line (other users can read it in the process
// list): they are typed at a hidden prompt, or read from a file or from standard input.
#include "BuildInfo.h"
#include "ChaffCore.h"
#include "FolderIO.h"
#include "Hardening.h"
#include "HardwareKey.h"
#include "Platform.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include <io.h>
#define isatty _isatty
#define fileno _fileno
#else
#include <fcntl.h>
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
"  -o OUT                the locked file (default: <input>.locked)\n"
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
"  -o OUT                where to write (default: the input without .locked). A locked folder comes\n"
"                        back as a folder; if OUT exists, a number is added instead of merging.\n"
"  --key PRIVATE_KEY     unlock with your private key (asks for its passphrase)\n"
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
        const std::vector<uint8_t> file = platform::ReadFileBytes(o.key, 1024 * 1024);
        chaff::MainPasswords kp;
        kp.a = GetPassphrase(o, false, "Private key passphrase");
        if (!o.keyfile.empty()) { platform::FileSource kf(o.keyfile); kp.keyfile = chaff::KeyfileDigest(kf); }
        if (o.securityKey) { RequireSecurityKeys(); ReadSecurityKeys(o, false, kp); }
        try {
            key = std::make_unique<chaff::PrivateKey>(chaff::UnlockPrivateKey(file, kp));
        } catch (const chaff::Error&) {
            throw chaff::Error(o.securityKey
                ? "The private key does not open: wrong passphrase or security key, or not a private key file."
                : "The private key does not open: wrong passphrase, or not a private key file.");
        }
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
    std::printf("\n");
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
