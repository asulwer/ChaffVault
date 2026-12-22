"""End-to-end tests of chaffvault-cli: lock and unlock files, folders, shares and public keys, and check
that mistakes fail cleanly (exit status 1 or 2, nothing written).

    python tests/cli_test.py path/to/chaffvault-cli[.exe]

Uses only the standard library. Runs in a new temporary folder that it removes at the end.
"""
import filecmp
import os
import shutil
import subprocess
import sys
import tempfile

CLI = os.path.abspath(sys.argv[1])
checks = failures = 0


def check(ok, what):
    global checks, failures
    checks += 1
    if not ok:
        failures += 1
        print("  FAILED:", what)


def run(*args, stdin=None):
    p = subprocess.run([CLI, *args], input=stdin, capture_output=True, text=True, encoding="utf-8")
    return p.returncode, p.stdout + p.stderr


def same_tree(a, b):
    c = filecmp.dircmp(a, b)
    if c.left_only or c.right_only or c.diff_files or c.funny_files:
        return False
    _, mismatch, errors = filecmp.cmpfiles(a, b, c.common_files, shallow=False)
    return not mismatch and not errors and all(same_tree(os.path.join(a, d), os.path.join(b, d)) for d in c.common_dirs)


def main():
    root = tempfile.mkdtemp(prefix="chaffvault-cli-test ")
    try:
        os.chdir(root)
        pw = "correct horse battery staple orbit lantern velvet"
        with open("pass.txt", "w", encoding="utf-8") as f:
            f.write(pw + "\n")
        with open("data.bin", "wb") as f:
            f.write(os.urandom(150000) + b"text " * 20000)

        print("[basics]")
        code, out = run("version")
        check(code == 0 and "Threefish-512" in out, "version lists the ciphers")
        code, out = run("selftest")
        check(code == 0 and "passed" in out, "selftest")
        check(run("help")[0] == 0, "help")
        check(run("frobnicate")[0] == 2, "unknown command is a usage error")
        check(run("lock", "data.bin", "--noise", "42")[0] == 2, "bad noise level is a usage error")
        # Security keys: usage only (a real key needs a person to touch it).
        code, out = run("help")
        check("--security-key" in out and "--backup-key" in out and "key-setup" in out, "help lists the security key options")
        check(run("unlock", "x.locked", "--backup-key", "--passphrase-file", "pass.txt")[0] == 2,
              "--backup-key to unlock is a usage error")
        check(run("key-test", "data.bin")[0] == 2, "key-test takes no file")

        print("[file]")
        code, out = run("lock", "data.bin", "--passphrase-file", "pass.txt", "--quiet")
        check(code == 0 and os.path.exists("data.bin.locked") and out == "", "lock a file, quietly")
        code, out = run("unlock", "data.bin.locked", "-o", "back.bin", "--passphrase-stdin", stdin=pw + "\n")
        check(code == 0 and filecmp.cmp("data.bin", "back.bin", shallow=False), "unlock it from standard input")
        check("file" in out and "back.bin" in out, "unlock summary")
        code, out = run("unlock", "data.bin.locked", "-o", "wrong.bin", "--passphrase-stdin", stdin="not it at all\n")
        check(code == 1 and not os.path.exists("wrong.bin"), "a wrong passphrase fails and writes nothing")
        code, out = run("unlock", "data.bin.locked", "-o", "back.bin", "--passphrase-file", "pass.txt")
        check(code == 1 and "exists" in out, "unlocking over an existing file needs --force")
        check(run("unlock", "data.bin.locked", "-o", "back.bin", "--passphrase-file", "pass.txt", "--force")[0] == 0,
              "and works with it")
        code, _ = run("lock", "data.bin", "--passphrase-file", "pass.txt")
        check(code == 1, "an existing output is not replaced")
        code, _ = run("lock", "data.bin", "--passphrase-file", "pass.txt", "--force", "--noise", "400",
                      "--ciphers", "threefish,kalyna", "--kdf", "scrypt", "--no-compress")
        check(code == 0, "lock with options, replacing")
        code, out = run("unlock", "data.bin.locked", "-o", "back2.bin", "--passphrase-file", "pass.txt")
        check(code == 0 and filecmp.cmp("data.bin", "back2.bin", shallow=False), "unlock it")
        check("Threefish-512 + Kalyna-256/512" in out and "400%" in out, "the settings are detected")
        code, out = run("lock", "data.bin", "-o", "weak.locked", "--passphrase-stdin", stdin="password\n")
        check(code == 1 and not os.path.exists("weak.locked"), "a weak passphrase is refused")
        check(run("lock", "data.bin", "--ciphers", "aes,aes", "--passphrase-file", "pass.txt", "-o", "x")[0] == 2,
              "a cipher twice is a usage error")

        print("[generated passphrase and keyfile]")
        with open("key.file", "wb") as f:
            f.write(os.urandom(64))
        code, out = run("lock", "data.bin", "-o", "gen.locked", "--generate", "--keyfile", "key.file")
        words = [l.split(": ", 1)[1] for l in out.splitlines() if l.startswith("Passphrase: ")]
        check(code == 0 and len(words) == 1 and len(words[0].split()) == 7, "a generated 7-word passphrase")
        code, _ = run("unlock", "gen.locked", "-o", "gen.bin", "--keyfile", "key.file", "--passphrase-stdin", stdin=words[0] + "\n")
        check(code == 0 and filecmp.cmp("data.bin", "gen.bin", shallow=False), "unlock with passphrase and keyfile")
        code, _ = run("unlock", "gen.locked", "-o", "gen2.bin", "--passphrase-stdin", stdin=words[0] + "\n")
        check(code == 1 and not os.path.exists("gen2.bin"), "without the keyfile it fails")

        print("[folder]")
        os.makedirs(os.path.join("Photos é", "2025", "summer"))
        os.makedirs(os.path.join("Photos é", "empty"))
        with open(os.path.join("Photos é", "2025", "summer", "beach 日.jpg"), "wb") as f:
            f.write(os.urandom(70000))
        open(os.path.join("Photos é", "zero"), "wb").close()
        code, out = run("lock", "Photos é", "--passphrase-file", "pass.txt")
        check(code == 0 and os.path.exists("Photos é.locked") and "folder" in out, "lock a folder")
        check(run("lock", "Photos é", "-o", os.path.join("Photos é", "in.locked"),
                  "--passphrase-file", "pass.txt")[0] == 1, "the output cannot be inside the folder")
        os.makedirs("restore")
        code, out = run("unlock", "Photos é.locked", "-o", os.path.join("restore", "Photos é"), "--passphrase-file", "pass.txt")
        check(code == 0 and same_tree("Photos é", os.path.join("restore", "Photos é")), "unlock the folder")
        code, out = run("unlock", "Photos é.locked", "-o", os.path.join("restore", "Photos é"), "--passphrase-file", "pass.txt")
        check(code == 0 and os.path.isdir(os.path.join("restore", "Photos é (2)")), "a taken name gets a number")
        check(sorted(os.listdir("restore")) == ["Photos é", "Photos é (2)"], "nothing else is left")

        print("[shares]")
        code, _ = run("lock", "data.bin", "-o", "split.locked", "--shares", "3", "--needed", "2", "--passphrase-file", "pass.txt")
        check(code == 0 and all(os.path.exists("split.locked.%d" % i) for i in (1, 2, 3)), "write 3 shares")
        code, _ = run("unlock", "split.locked.3", "split.locked.1", "--passphrase-file", "pass.txt")
        check(code == 0 and filecmp.cmp("data.bin", "split", shallow=False), "any 2 unlock (default name)")
        code, out = run("unlock", "split.locked.3", "data.bin.locked", "-o", "mixed", "--passphrase-file", "pass.txt")
        check(code == 1 and not os.path.exists("mixed"), "shares that do not belong together fail")
        check(run("lock", "data.bin", "--shares", "3", "--needed", "4", "--passphrase-file", "pass.txt", "-o", "y")[0] == 2,
              "needed above shares is a usage error")

        print("[public keys]")
        code, out = run("keygen", "--name", "Test person", "-o", "me", "--passphrase-file", "pass.txt")
        check(code == 0 and os.path.exists("me.key") and os.path.exists("me.pub"), "keygen")
        check("six words" in out, "keygen shows the fingerprint")
        code, _ = run("lock", "data.bin", "-o", "forme.locked", "--to", "me.pub")
        check(code == 0, "lock for a public key")
        code, _ = run("unlock", "forme.locked", "-o", "forme.bin", "--key", "me.key", "--passphrase-file", "pass.txt")
        check(code == 0 and filecmp.cmp("data.bin", "forme.bin", shallow=False), "unlock with the private key")
        code, _ = run("unlock", "forme.locked", "-o", "forme2.bin", "--passphrase-file", "pass.txt")
        check(code == 1 and not os.path.exists("forme2.bin"), "the passphrase alone does not open it")
        code, _ = run("unlock", "forme.locked", "-o", "forme3.bin", "--key", "me.key", "--passphrase-stdin", stdin="wrong one\n")
        check(code == 1, "a wrong private key passphrase fails")
        check(run("lock", "data.bin", "--to", "me.pub", "--passphrase-file", "pass.txt", "-o", "z")[0] == 2,
              "public keys and a passphrase together are a usage error")
        check(run("lock", "data.bin", "--to", "me.pub", "--security-key", "-o", "z")[0] == 2,
              "public keys and a security key together are a usage error")

        print("[volumes: quick create]")
        check(run("create-volume", "q.cvol", "--size", "16M", "--quick", "--passphrase-file", "pass.txt")[0] == 2
              and not os.path.exists("q.cvol"), "--quick is only for drives")
        drive = "Q:" if os.name == "nt" else "/dev/chaffvault-none"
        check(run("create-volume", drive, "--erase", "--quick", "--deniable", "--passphrase-file", "pass.txt")[0] == 2,
              "--quick does not go with --deniable")
        check(run("create-volume", drive, "--keep-files", "--quick", "--passphrase-file", "pass.txt")[0] == 2,
              "--quick does not go with --keep-files")
        check(run("create-volume", drive, "--quick", "--passphrase-file", "pass.txt")[0] == 2, "--quick needs --erase")

        print("[volumes: re-keying]")
        code, out = run("create-volume", "v.cvol", "--size", "16M", "--passphrase-file", "pass.txt")
        old_rk = [l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("Recovery key:")]
        check(code == 0 and len(old_rk) == 1, "create a volume with a recovery key")
        with open("old-rk.txt", "w", encoding="utf-8") as f:
            f.write(old_rk[0] + "\n" if old_rk else "\n")
        code, out = run("rekey-volume", "v.cvol", "--passphrase-file", "pass.txt", "--ciphers", "serpent")
        new_rk = [l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("New recovery key:")]
        check(code == 0 and len(new_rk) == 1 and "Serpent-256" in out, "rekey-volume: new key, new recovery key, ciphers")
        with open("new-rk.txt", "w", encoding="utf-8") as f:
            f.write(new_rk[0] + "\n" if new_rk else "\n")
        code, out = run("check-volume", "v.cvol", "--passphrase-file", "pass.txt")
        check(code == 0 and "sound" in out and "Serpent-256" in out, "the passphrase opens it")
        check(run("check-volume", "v.cvol", "--recovery-key", "--passphrase-file", "new-rk.txt")[0] == 0,
              "the new recovery key opens it")
        check(run("check-volume", "v.cvol", "--recovery-key", "--passphrase-file", "old-rk.txt")[0] == 1,
              "the old recovery key no longer does")
        check(run("rekey-volume", "v.cvol", "--recovery-key", "--passphrase-file", "new-rk.txt")[0] == 2,
              "rekey-volume keeps a passphrase, not a recovery key")
    finally:
        os.chdir(os.path.dirname(root))
        shutil.rmtree(root, ignore_errors=True)
    print("\n%d checks, %d failures" % (checks, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
