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
| `-o OUT`, `--out OUT` | Output file (or folder, when unlocking a folder); for `keygen` and `add-shares`, the start of the file names |
| `--passphrase-file F` | The passphrase is the first line of `F` |
| `--passphrase-stdin` | The passphrase is the first line of standard input |
| `--generate` | Lock, keygen or create-volume with a new seven-word passphrase, shown once |
| `--keyfile F` | A keyfile too: both are needed to unlock |
| `--security-key` | Also require (lock) or use (unlock) your [security key]({% link hardware-key.md %}) |
| `--backup-key` | Lock or keygen: a second security key can open it too (implies `--security-key`) |
| `--to PUBLIC_KEY` | Lock for a public key instead of a passphrase (repeat, up to 8) |
| `--key PRIVATE_KEY` | Unlock with your private key (asks for its passphrase) |
| `--noise PERCENT` | 300 (default), 400, 500, 900, 1100, 1400, 1900, 2900 or 5900 |
| `--kdf NAME` | `argon2id` (default), `argon2id-1g` or `scrypt` |
| `--ciphers A,B,C` | 1 to 3 ciphers, outer layer first: `aes,serpent,xchacha20` by default. A name or its start: `threefish,kalyna,lea` |
| `--no-compress` | Store the data as it is |
| `--shares N --needed K` | Write N shares (`OUT.1` … `OUT.N`), any K of which unlock (2 ≤ K ≤ N ≤ 16) |
| `--name NAME` | Keygen: the name in the key |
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

## Volumes (experimental)

A [volume](volumes.html) is an encrypted container that opens as a drive. On Windows, opening one needs
[WinFsp](https://winfsp.dev/rel/) (its installer is in the release zip); on Linux it opens as a folder,
with FUSE (the `fuse3` package).

```
chaffvault-cli create-volume Vault.cvol --size 2G          a volume file
chaffvault-cli create-volume CloudFolder --size 2G --split  files of 8 MB, for a synced folder
chaffvault-cli create-volume E: --erase                    a whole partition (a USB drive)
chaffvault-cli create-volume E: --erase --quick            the same in seconds, without overwriting all of it
chaffvault-cli create-volume E: --keep-files               the same, keeping its files (in place; Windows only)
chaffvault-cli create-volume Vault.cvol --size 4G --deniable   hidden behind a decoy (asks for both)
chaffvault-cli create-volume disk2 --erase                 a whole disk (its partitions are deleted)
chaffvault-cli list-drives                                 partitions and disks, and which can be used
chaffvault-cli mount Vault.cvol [F:]                       open it as a drive until Ctrl+C
chaffvault-cli mount Vault.cvol [~/Private]                Linux: as a folder (default ~/ChaffVault/LABEL)
chaffvault-cli check-volume Vault.cvol                     read and check every part of it
chaffvault-cli add-public-key Vault.cvol friend.pub        it also opens with that key's private key
chaffvault-cli remove-public-key Vault.cvol friend.pub
chaffvault-cli add-shares Vault.cvol --shares 3 --needed 2 -o share   any 2 of share.1 .. share.3 open it
chaffvault-cli rekey-volume Vault.cvol                     a new volume key (old keys stop working)
chaffvault-cli mount Vault.cvol --with-decoy               a hidden volume, and its decoy as a second drive
```

On **Linux**, a partition is given by its device (`/dev/sdb1`) and a whole disk by its own (`/dev/sdb`);
`list-drives` lists them, and the tool must run as root (`sudo`), with nothing on the device mounted.
`mount` opens a volume as a folder: `~/ChaffVault/<label>` (`Volume` if it has no label; ` 2` is added if
the folder is taken) unless you give one (made if missing, otherwise it must be empty; a folder made for
it is removed when it is locked). Names ignore case there
too, as on Windows. **Ctrl+C** locks it, as does `kill` (SIGTERM) or closing the terminal (SIGHUP).

* **Creating** asks for a new passphrase (or takes `--passphrase-file`, `--generate`...) and shows a
  12-word **recovery key** once (`--no-recovery-key` to skip it). `--label` names the drive (up to 32
  characters); `--kdf` (`argon2id` or `argon2id-1g`, not `scrypt`) and `--ciphers` work as for `lock`. A
  volume never replaces a file; drives and disks need `--erase`, and when the tool is used at a terminal
  it also asks you to type `ERASE` (not with `--passphrase-stdin`). `--quick`, with `--erase`, does not fill
  the drive with random data first: files that were on it may be recovered until new data replaces them (see
  [Quick create](volumes.html#quick-create)). `--keep-files` (Windows only for now;
  on Linux use `--erase`) keeps a partition's files instead: at a terminal it asks you to type `YES`;
  they go through a temporary volume (same passphrase) in `--temp FOLDER` (default: the temp folder; on
  another drive), and are copied back and checked (see
  [Keep a drive's files](volumes.html#keep-a-drives-files-encrypt-it-in-place)).
  `--deniable` hides the volume behind a decoy: the passphrase opens the hidden volume, a decoy
  passphrase (asked for next, or `--decoy-passphrase-file FILE`) only the decoy; `--chaff low|medium|high`
  sets the chaff written every 5 seconds for the first 5 minutes open (it then slows down to an eighth, at least 128 KB). It prints the decoy's safe limit (see
  [Deniable volumes](volumes.html#deniable-volumes-a-decoy)). `mount` says when the hidden volume opened
  and how much of that limit decoy-only use took.
* **Opening** (`mount`, `check-volume`, `add-public-key`, `remove-public-key`, `add-shares`) takes the
  passphrase as usual, or `--recovery-key` (the 12 words, typed at the prompt or given with
  `--passphrase-file` or `--passphrase-stdin`), `--key PRIVATE_KEY` (with the private key's passphrase),
  or `--share FILE` repeated (enough shares of one set). `mount --read-only` changes nothing.
* **`mount`** keeps running: **Ctrl+C** locks the volume. If programs still have files open on the
  drive, the first Ctrl+C lists them and the second locks anyway. Closing the window locks at once.
* On **Windows**, **drives and disks** (`E:`, `disk2`) need administrator rights: Windows asks for them
  each time one is opened, and the volume is still mounted in your own session.
* **`rekey-volume`** [changes the volume key](volumes.html#change-the-volume-key): every block is moved to
  a new key and the free space is overwritten, so removed passphrases, recovery keys, shares, public keys
  and old copies of the header no longer open the volume. It opens the volume with the passphrase it
  keeps (with `--keyfile`, `--security-key`; `--backup-key` keeps a backup key too), shows a new
  recovery key unless `--no-recovery-key`, and `--kdf` and `--ciphers` change the key derivation and
  the ciphers. It does not take `--recovery-key`, `--key` or `--share`. Other ways to open it must be
  added again. Stopping it is safe: run it again, or `mount` the volume, and it goes on.
* Changing passphrases and recovery keys, and removing shares, is on the app's Keys button for now.

## Other commands

* `chaffvault-cli selftest` runs the startup self test (known-answer tests of every cipher and hash on
  this processor). Every command that locks, unlocks, makes a key or opens a volume runs it first and
  stops if it fails.
* `chaffvault-cli version` (or `--version`) shows the version, the cipher names and the noise levels.
* `chaffvault-cli help` (or `--help`, `-h`) shows the usage and every option.

## In the app only

Passwords B, C and D, decoy files, fake containers and hidden shares are in the app. A file that needs them
unlocks there.
