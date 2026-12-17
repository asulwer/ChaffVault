---
title: Command line
nav_order: 7.9
---

# Command line
{: .no_toc }

1. TOC
{:toc}

`chaffvault-cli` locks and unlocks files and folders from a terminal or a script. It uses the same engine,
formats and rules as the app: a file locked with one opens with the other.

* **Windows**: `chaffvault-cli.exe` is in the zip, next to `ChaffVault.exe`. Releases after 2026.12.11
  also offer it as a separate download, with its own checksum and build attestation.
* **Linux**: the `.deb` installs it as `/usr/bin/chaffvault-cli` (manual page: `man chaffvault-cli`).

## Lock and unlock

```sh
chaffvault-cli lock report.pdf                 # writes report.pdf.locked
chaffvault-cli unlock report.pdf.locked        # writes report.pdf
chaffvault-cli lock "Trip photos"              # a whole folder, as one file
chaffvault-cli unlock "Trip photos.locked"     # comes back as a folder
```

The passphrase is typed at a hidden prompt, twice when locking. `--generate` locks with a new
seven-word passphrase instead and shows it once: write it down. The passphrase must be as strong as the
app requires (75 bits; seven generated words have 90).

An existing output file is never replaced unless you add `--force`. A folder whose name is taken comes
back under a new name (`Trip photos (2)`); nothing is merged into an existing folder. If anything fails
(a wrong passphrase, a damaged file), nothing is left behind and the exit status is 1; wrong usage
(an unknown option, a missing value) exits with 2. Success is 0.

## Passphrases in scripts

Passphrases are never accepted on the command line, where other users of the computer can read them in
the process list. A script gives them in a file or on standard input:

```sh
chaffvault-cli lock backup.tar --passphrase-file ~/.backup-pass
printf '%s\n' "$PASS" | chaffvault-cli unlock backup.tar.locked --passphrase-stdin
```

Only the first line is read. Keep such a file readable by you only, and remember that it unlocks
everything locked with it.

## Options

| Option | |
|---|---|
| `-o OUT`, `--out OUT` | Output file (or folder, when unlocking a folder) |
| `--keyfile F` | A keyfile too: both are needed to unlock |
| `--security-key` | Also require (lock) or use (unlock) your [security key]({% link hardware-key.md %}) |
| `--backup-key` | Lock or keygen: a second security key can open it too (implies `--security-key`) |
| `--to PUBLIC_KEY` | Lock for a public key instead of a passphrase (repeat, up to 8) |
| `--key PRIVATE_KEY` | Unlock with your private key (asks for its passphrase) |
| `--noise PERCENT` | 300 (default), 400, 500, 900, 1100, 1400, 1900, 2900 or 5900 |
| `--kdf NAME` | `argon2id` (default), `argon2id-1g` or `scrypt` |
| `--ciphers A,B,C` | 1 to 3 ciphers, outer layer first: `aes,serpent,xchacha20` by default. A name or its start: `threefish,kalyna,lea` |
| `--no-compress` | Store the data as it is |
| `--shares N --needed K` | Write N shares (`OUT.1` … `OUT.N`), any K of which unlock |
| `--force` | Replace an existing output file |
| `-q`, `--quiet` | No progress or summary |

To unlock shares, give two or more of them: `chaffvault-cli unlock report.pdf.locked.1 report.pdf.locked.3`.

## Keys

```sh
chaffvault-cli keygen --name "Alex" -o alex     # alex.key (private) and alex.pub (public)
chaffvault-cli lock plan.odt --to alex.pub
chaffvault-cli unlock plan.odt.locked --key alex.key
```

The keys are the same as the app's [public keys]({% link public-keys.md %}): `keygen` shows the six
words to check a public key by phone.

## Security keys

The same security keys as the app, set up once here or on the app's Keys page:

```sh
chaffvault-cli key-setup                                   # once per key; key-test checks it
chaffvault-cli lock vault.vhdx --security-key
chaffvault-cli lock vault.vhdx --backup-key                # either of two keys opens it
chaffvault-cli unlock vault.vhdx.locked --security-key     # with either key
```

On Windows, Windows asks for the key's PIN and a touch, as in the app. On Linux the PIN is typed at a
hidden prompt, then you touch the key. With `--backup-key`, you are asked for the security key, then for
the backup key. With `--key`, `--security-key` is for the private key file; `keygen --security-key` makes a
private key file that needs it. `key-setup` asks before replacing the key's ChaffVault entry (files locked
with the old entry no longer open); `--force` skips the question.

## Other commands

* `chaffvault-cli selftest` runs the startup self test (known-answer tests of every cipher and hash on
  this processor). `lock`, `unlock` and `keygen` run it first and stop if it fails.
* `chaffvault-cli version` shows the version, the cipher names and the noise levels.
* `chaffvault-cli help` shows the usage and every option.

## In the app only

Passwords B, C and D, decoys, fake containers and hidden shares are in the app. A file that needs them
unlocks there.
