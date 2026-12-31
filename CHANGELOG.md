# Changelog

Versions are named after their build date (`yyyy.MM.dd`, with `.N` for a further release on the same
day). Every version opens files locked by all older versions; see
[Versions and compatibility](https://asulwer.github.io/ChaffVault/versions.html).

## 2026.12.31

Stronger random keys, a warning about old WinFsp versions, and updated encryption libraries. No format
changes: files and volumes made before open as they did.

### Changed
- **Random keys, salts and passphrases** no longer depend on AES alone: they come from AES-256 and XChaCha20
  together, with separate keys, and stay secret if one of the two is ever broken. A precaution: AES-256 is
  not broken.
- **Old WinFsp versions**: opening a volume warns when the WinFsp on the computer is older than 2.2, whose
  driver fixes security flaws (CVE-2026-3006, CVE-2026-7162), and the app offers to update it.
- **Crypto++ and Monocypher** updated to their current upstream versions (`a0156e2` and `00264d3`). None of
  the fixes concerned code that ChaffVault uses. Files, keys and volumes of every kind made with 2026.12.24
  were checked to open with this version, and the reverse.
- **Documentation**: a change that touches only the noise in a locked file is not reported, and the file
  still opens with the right content; the pages said that any change is detected.
- **Documentation**: what it would mean for files locked for public keys if X25519 is broken, after the
  December 2026 advice to move away from elliptic curves of its size.

## 2026.12.24

Creating a volume on a fast SSD is quicker.

### Changed
- **Creating a volume** on a fast SSD is quicker: the random data that fills it is made by several threads
  while the drive writes, not in turns with it. Slower drives (USB sticks, memory cards, hard disks) take as
  long as before: they were the limit.

## 2026.12.22

Quick create: a volume on a large drive in seconds instead of hours.

### Added
- **Quick create** for volumes on a drive or disk (Advanced options, or `create-volume --erase --quick`): does
  not fill the drive with random data first, so it takes seconds instead of hours on a large one. Off by
  default: files that were on the drive before may be recovered until new data replaces them, and it shows how
  much of the volume was used. **Change the volume key** overwrites the rest later. Not with a decoy.

## 2026.12.21

A Copy button for volume recovery keys; documentation and screenshots brought up to date.

### Added
- **Copy recovery key**: the message that shows a volume's new recovery key (when it is created, from
  Keys, or when its key is changed) has a button that copies the 12 words, to paste into a password
  manager. As with everything the app copies, Windows keeps it out of clipboard history and cloud sync, and
  the clipboard is cleared after 30 seconds.

### Changed
- **Documentation** brought up to date with volumes on Windows and Linux: every page now covers them
  where they apply (getting started, lock and unlock, advanced options, security, design, versions,
  security keys, public keys, FAQ, comparison, Linux, building), and the command-line page and manual
  pages list every command and option. The security and design pages describe the volume format and its
  limits: an open volume is readable by every program on your account, a complete older copy of a volume
  opens without a warning, and SSDs and flash drives may keep old data.
- **Screenshots** retaken from 2026.12.20, with new ones of volumes: Lock a volume, Unlock a volume, the
  Volumes page and a volume's keys.
- **Linux app**: the Lock page no longer offers folders of small files and drives for volumes, which the
  Linux app does not make; it points to `chaffvault-cli create-volume`.

### Fixed
- **Windows zip**: includes the license files of mlkem-native and Monocypher.

## 2026.12.20

Volumes open on Windows (WinFsp is included) and on Linux (as a folder); the license is now GPLv3.

### Added
- **Volumes on Linux open as a folder** (experimental), through FUSE: `chaffvault-cli mount VOLUME
  [FOLDER]`, and **Unlock a file → A volume** in the app. By default the folder is `~/ChaffVault/<name>`,
  removed again when the volume is locked. Names ignore case, as on Windows, so a volume opens the same
  on both. The `.deb` now depends on `fuse3`.
- **WinFsp comes with ChaffVault**: the Windows zip includes the WinFsp installer (2.2, unmodified), and
  the app offers **Install WinFsp** when a volume is opened without it.

### Changed
- **License**: ChaffVault is now released under the GNU General Public License, version 3 or later
  (`GPL-3.0-or-later`). Versions up to 2026.12.19 stay under the MIT License.
- **Linux**: the app and the command-line tool no longer set "no new privileges" on themselves, which
  kept FUSE's `fusermount3` from mounting a volume. Core dumps and debugging by other programs stay off.

### Fixed
- **Volumes on Windows**: release 2026.12.19 was built without WinFsp, so it could not open volumes as
  drives ("built without WinFsp"). Releases are now built with it, and the build fails if it is missing.
- **Command-line tool**: `mount` says "Mounted at K:, … bytes free" instead of "Mounted at K::".

## 2026.12.19

Volumes (experimental): encrypted containers that open as drives.

### Added
- **Volumes (experimental)**: an encrypted container that opens as a drive (Windows, with
  [WinFsp](https://winfsp.dev)). In the app: **Lock a file → A volume** to create one, **Unlock a file → A volume** to open it, and
  **Home → Volumes** for the volumes open now; on the command line: `create-volume`,
  `mount`, `check-volume`, `list-drives`, `add-public-key`, `remove-public-key`, `add-shares`.
  - In a file, in a folder of files of 8 MB with random names (for cloud folders), on a whole partition
    (a USB drive) or on a whole disk. A partition's files can be kept (encrypted in place): they go
    through a temporary encrypted volume on the computer and are copied back and checked
    (`create-volume E: --keep-files`).
  - Locked like a file: a passphrase, with passwords B, C, D, a keyfile and a security key (and a backup
    key) in Advanced options. Opens with that, a 12-word recovery key, a private key, or
    any *k* of *n* shares; up to 48 of them, changed at once without encrypting again.
  - Every block is encrypted with a fresh nonce and checked by two MACs, HMAC-SHA512 and keyed BLAKE2b,
    as files (Merkle tree); nothing is overwritten in place, so a crash keeps the last saved state; the
    whole container looks like random data. A header overwritten by Windows initializing a whole disk
    is repaired from its backup copy.
  - **Deniable volumes** (Advanced options, `create-volume --deniable`): a hidden volume behind a decoy
    volume with its own passwords. While open, the volume writes random chaff every 5 seconds (Low,
    Medium or High, slowing down after 5 minutes open) that carries the hidden volume's changes, so
    copies of the drive taken at different times look the same whether or not a hidden volume is used. Using the decoy on its own is safe up
    to a limit shown when creating; opening the hidden volume tells how much of it was used. While the
    hidden volume is open, its decoy can be shown as a second drive (**Show the decoy**,
    `mount --with-decoy`) and kept up to date without using up that limit. The hidden volume takes
    public keys and shares like any volume.
  - **Change the volume key** (Keys, `rekey-volume`): a new key for the whole volume; every block moves
    to it and the free space is overwritten, so removed keys and old copies of the header no longer
    read it, optionally with other ciphers. The drive stays usable; it can be stopped and goes on later.
    A deniable volume's hidden volume changes its own key (the decoy's stays, so it shows no trace).
  - Linux (command line): volumes on partitions and whole disks (`/dev/sdb1`, `/dev/sdb`, as root), and
    `list-drives`; mounting still needs Windows.
  - Locking warns about files still open on the drive. The format may still change.
  See [Volumes](https://asulwer.github.io/ChaffVault/volumes.html).

### Fixed
- **Command-line documentation**: the Linux manual page covers security keys (`--security-key`,
  `--backup-key`, `key-setup`, `key-test`) and the other commands; the guide and `help` mention `--out`,
  `help` and exit status 2.

## 2026.12.17.2

A clearer security key message in the command-line tool.

### Fixed
- **Command-line tool**: a security key that is not set up for ChaffVault now says to run
  `chaffvault-cli key-setup` (or use the app's Keys page), instead of only the app's Keys page.

## 2026.12.17.1

Security keys and backup keys in the command-line tool.

### Added
- **Security keys in the command-line tool**: `--security-key` to lock, unlock or create keys with a security
  key, `--backup-key` to let a second key open it too, and the commands `key-setup` and `key-test`. Files
  locked with a security key in the app now unlock from the command line too.

## 2026.12.17

Backup security keys: a file can be locked so that either of two security keys opens it.

### Added
- **Backup security key**: a file (or a private key) can be locked so that either of two security keys
  opens it, so losing one key no longer locks you out. Tick *A backup key can open it too* under
  *Security key* when locking; you touch both keys once. Each file gets a random secret carried in two
  key slots at the end of its random tail, which look like the rest of the file; a decoy still opens
  without any key. Such files open in this version and later; other files are unchanged.

## 2026.12.15.1

No changes to the app or its file formats; library updates are now fuzzed before they are merged.

### Development
- The fuzzer also runs on pull requests that update a library under `external/` (such as a
  Monocypher update), not only on engine changes.

## 2026.12.15

Clearer security key messages on Windows, the command-line tool as its own download, and a Monocypher
update that removes a possible timing leak.

### Added
- **`chaffvault-cli.exe` is a separate download** on the release page, listed in `SHA256SUMS.txt` with its
  own build attestation (`gh attestation verify chaffvault-cli.exe --repo asulwer/ChaffVault`). It is still
  in the zip too. `packaging/verify_release.py` checks it.

### Fixed
- **Security key messages on Windows**: a cancelled prompt, or a key that is not set up for ChaffVault yet,
  showed a raw error ("NotAllowedError, 0x800704C7") on some Windows versions; it now says what happened
  and to set the key up first on the Keys page. A key not touched in time says so.
- **Monocypher updated** to upstream commit `55158d3`, which removes a possible timing leak in its
  constant-time comparison (used by the Elligator code that hides public keys). File format unchanged.

### Development
- The fuzzer runs for 5 minutes on every pull request that changes the engine, before it is merged, and
  for 30 minutes every night (it ran after merging and weekly).

## 2026.12.11

Hidden shares: the shares of a locked file can be hidden inside copies of your own photos (PNG, BMP) or
recordings (WAV), so that nothing shows they exist. Public keys: a file can be locked for people's public
keys, with no passphrase to share, and stays safe against future quantum computers. Security keys: a
YubiKey or another FIDO2 key can be required to unlock a file or a private key. Three more ciphers can be
chosen for the cascade. Whole folders can be locked, and a command-line tool locks and unlocks from
scripts. Files locked by earlier versions open unchanged. Hidden shares, files locked for
public keys and files using a new cipher need this version or later to unlock; other files locked by this
version open in 2026.12.02.1 and later.

### Added
- **Hide the shares in pictures or sounds** (Lock page, Advanced options, with Write as shares). Each share
  goes into a copy of a file from a folder you choose, written to another folder with the same name and
  modification date; the originals are not changed. The shares are split by information dispersal, so
  each is only the locked data divided by the number needed, and noise is not added: the pictures take
  its place. Only password D (or the passphrase without D) finds them. See
  [Hidden shares](https://asulwer.github.io/ChaffVault/hidden-shares.html).
- **Shares hidden in pictures or sounds** (Unlock page): choose a folder; its subfolders are searched too,
  other files may be there, and the copies may have been renamed.
- **Public keys.** A new **Keys** page creates your key pair (a private key file protected by a passphrase,
  and a public key to give out, with a six-word fingerprint to check it by phone), checks a public key, and
  rebuilds your public key from your private key. On the Lock page, **Lock with: Public keys** locks a file
  for up to 8 public keys; on the Unlock page, **Unlock with: My private key** opens it. The keys combine
  X25519 and ML-KEM-768 (FIPS 203): a file stays locked unless both are broken. Like every ChaffVault file,
  it looks like random bytes: nothing shows who it is for, or that public keys were used. See
  [Public keys](https://asulwer.github.io/ChaffVault/public-keys.html).
- **Security keys.** A FIDO2 security key (YubiKey, Nitrokey, SoloKey, Titan...) can be required, with
  the passphrase, to unlock a file (Advanced options, under the keyfile) or a private key. Set it up once
  on the Keys page; it needs a PIN. The key's hmac-secret answer acts like a keyfile that cannot be copied,
  nothing about the key is stored in the file, and a file locked on Windows opens on Linux with the same
  key. Without the key the file cannot be opened. See
  [Security keys](https://asulwer.github.io/ChaffVault/hardware-key.html).
- **Three more ciphers** for the cascade (Advanced options): **Threefish-512** (the block cipher of Skein,
  a SHA-3 finalist, with a 512-bit key and block), **LEA-256** (Korean standard, ISO/IEC 29192-2) and
  **Kalyna-256/512** (Ukrainian standard DSTU 7624). Each has a key of at least 256 bits, a block of at least
  128 bits and no known practical attack; as every layer has its own key, a cascade is never weaker for
  including one. The default stays AES-256 + Serpent-256 + XChaCha20.
- **Lock a folder** (Lock page: **Folder…**, or drop a folder on the window). It is locked as one file,
  with everything in it, and comes back as a folder when unlocked, under a new name if the name is taken;
  nothing is merged or replaced. Every option works with folders: public keys, decoys, shares and hidden
  shares. Names and contents are kept, not dates or permissions; links are skipped, never followed. Older
  versions unlock a locked folder as a tar archive. See
  [Lock a file](https://asulwer.github.io/ChaffVault/lock.html).
- **Command-line tool**, `chaffvault-cli` (in the Windows zip, and `/usr/bin/chaffvault-cli` in the
  .deb): lock and unlock files and folders, with a passphrase, a keyfile, public keys or shares, and
  create key pairs. Same engine and formats as the app. Passphrases are typed at a hidden prompt or read
  from a file or standard input, never from the command line. See
  [Command line](https://asulwer.github.io/ChaffVault/cli.html).
- **Reproducibility is checked**: CI builds every change twice, in different folders, on Windows and
  Linux, and fails if any byte of the app, the command-line tool, the zip or the .deb differs.
  `packaging/verify_release.py` compares your own build of a release tag with the published files. The Windows build now always uses the 64-bit-hosted compiler, whichever MSBuild runs it. See
  [Reproducible builds](https://asulwer.github.io/ChaffVault/building.html#reproducible-builds).
- **Startup self test** also checks ML-KEM-768 (NIST and Wycheproof vectors), X25519 (RFC 7748) and
  Elligator 2, and Threefish-512, LEA-256 and Kalyna-256/512 (reference vectors, one block and CTR).
- New libraries, for public keys only: [mlkem-native](https://github.com/pq-code-package/mlkem-native)
  v2.1.0 (ML-KEM-768) and [Monocypher](https://monocypher.org) 4.0.3 (X25519 and Elligator 2). On Linux,
  the system's [libfido2](https://developers.yubico.com/libfido2/) for security keys (Windows uses its own
  support).

## 2026.12.06.3

Clearer decoy passwords: on the Lock page they are called Passphrase, Password B and Password C, as on the
Unlock page where they are entered. File compatibility is unchanged: files locked by earlier versions open
unchanged, and files locked by this version open in 2026.12.02.1 and later.

### Changed
- The decoy's passwords on the Lock page are called **Passphrase**, **Password B** and **Password C**, as
  on the Unlock page where they are entered, instead of Decoy A, B and C.

## 2026.12.06.2

Wider passphrase fields: the passphrase and password fields fill the row and show the whole text, and a
longer passphrase widens the window. File compatibility is unchanged: files locked by earlier versions
open unchanged, and files locked by this version open in 2026.12.02.1 and later.

### Changed
- **Wider passphrase fields.** The passphrase and password B, C, D fields (and the decoy's) share one
  width that fills the row and grows to show the whole text, so seven words fit without scrolling. A
  longer passphrase widens the window as needed, up to the screen width.

## 2026.12.06.1

Documentation only: the FAQ and the comparison page list Linux as supported, and say there is no macOS
version. The app is unchanged from 2026.12.06 apart from its version. File compatibility is unchanged:
files locked by earlier versions open unchanged, and files locked by this version open in 2026.12.02.1
and later.

### Documentation
- The [FAQ](https://asulwer.github.io/ChaffVault/faq.html) and the
  [comparison](https://asulwer.github.io/ChaffVault/compare.html) list Linux as supported (they still said
  Windows only); there is no macOS version.

## 2026.12.06

A self test at startup and a warning for synced folders. Every time it starts, ChaffVault checks every
algorithm it uses against published test vectors on this computer's processor, and turns off locking and
unlocking if any check fails. The Unlock page warns when the unlocked file would be saved in a folder
synced to the cloud. The documentation shows how to verify a download with `gh attestation`. File
compatibility is unchanged: files locked by earlier versions open unchanged, and files locked by this
version open in 2026.12.02.1 and later.

### Added
- **Self test at startup.** Every time it starts, ChaffVault checks every algorithm it uses (the eight
  ciphers, SHA-512, HMAC, HKDF, BLAKE2b, Argon2id, scrypt, DEFLATE) against published test vectors, on
  this processor's own fast code paths (AES-NI, SSE2, AVX2), in about 50 ms. A fault that appears only on
  some processors, like the ChaCha fault fixed in 2026.12.02.1, is caught before a file is locked: if
  anything fails, locking and unlocking are turned off and the Home screen says which check failed. The
  About page shows the result.
- **Warning for synced folders.** The Unlock page warns when the unlocked file would be saved in a folder
  synced by a cloud service (OneDrive, iCloud, Dropbox, Google Drive, Nextcloud and others), because the
  unlocked copy would be uploaded as soon as it is written. On Windows it asks the system which folders
  sync clients have registered; on both platforms it also recognises the default folders of common clients.

### Documentation
- [Getting started](https://asulwer.github.io/ChaffVault/getting-started.html) shows how to check with
  `gh attestation verify` that a download was built by this project's release workflow, not only that its
  checksum matches.

## 2026.12.05

Stronger passphrases and keyfiles: the *Words* button makes 7 words, locking needs an estimated 75 bits,
keyfiles can be created in the app, must have at least 16 bytes and have no size limit. A link to the
project on the About page, file dialogs that leave no record on Windows, and a new *Weak points* section
in the documentation. File compatibility is unchanged: files locked by earlier versions open unchanged,
and files locked by this version open in 2026.12.02.1 and later. The stricter rules apply only when
locking.

### Added
- A link to the project on GitHub (source code, documentation and releases) on the About page. It opens
  in your web browser; ChaffVault itself still never connects to the internet.
- **Create keyfile**: *Create…* next to *Keyfile* (Lock page, Advanced options) saves a new keyfile of 64
  random bytes and selects it. It never replaces an existing file.
- A warning when the chosen keyfile is smaller than 64 bytes: a file that small may be easy to guess.

### Changed
- **Keyfiles must have at least 16 bytes to lock** (128 bits, the strength a keyfile is credited with).
  Smaller files are refused when you choose them on the Lock page. Unlocking accepts a keyfile of any size.
- **No keyfile size limit**: the 64 MB limit is gone. Keyfiles are read in pieces; one over 64 MB is read
  in the background with a progress bar and can be cancelled. Keyfiles give the same key as before.
- **Seven words by default**: the *Words* button makes 7 random words (about 90 bits) instead of 6
  (77 bits).
- **Stronger minimum to lock**: the passwords must reach an estimated 75 bits instead of 60. Six random
  words (77 bits) are still accepted; five (65 bits) are not. The strength labels follow: *Strong* starts
  at 75 bits and *Very strong* at 90. Unlocking is unchanged.
- **No record of the files you choose (Windows).** ChaffVault's Open and Save dialogs no longer add the
  chosen files to Recent files, Quick access or the dialogs' history, and forget the folder last used.

### Documentation
- [Security](https://asulwer.github.io/ChaffVault/security.html) has a new *Weak points* section: the
  passphrase and keyfile, the computer, the unlocked file and the original, traces outside the locked
  file, the program you run, people, and losing your own access.

## 2026.12.04

A shorter About page: it keeps the version, the screen-capture setting (Windows) and the credits, and the
technical details are in the documentation. File compatibility is unchanged: files locked by earlier
versions open unchanged, and files locked by this version open in 2026.12.02.1 and later.

### Changed
- The About page is shorter: it keeps the version, the screen-capture setting (Windows) and the credits.
  The summary of how a file is protected, the list of container formats and the algorithm details are
  in the [documentation](https://asulwer.github.io/ChaffVault/design.html) instead.

## 2026.12.03

An app icon, a padlock hidden in noise, on Windows and Linux, and ChaffVault is no longer submitted to
winget: download it from the GitHub releases (Windows) or install it with APT (Linux). File compatibility
is unchanged: files locked by earlier versions open unchanged, and files locked by this version open in
2026.12.02.1 and later.

### Added
- An app icon: a padlock hidden in noise. Windows shows it on the .exe, the window and the taskbar; on
  Linux it replaces the old icon in menus and docks, with fixed sizes for desktops that do not draw SVG.

### Changed
- ChaffVault is no longer submitted to winget. Download it from the GitHub releases (Windows) or install
  it with APT (Linux).

## 2026.12.02.1

New container formats with two MACs and compression, shares and fake containers while locking, the
Crypto++ ChaCha fix, a window without scrollbars, and the first Linux release: a `.deb` for Debian 12+,
Ubuntu 22.04+ and Kubuntu, and a signed APT repository. Files locked by earlier versions open unchanged;
files locked by this version need 2026.12.02.1 or later.

### Changed
- **Fake containers are created while locking** (0 to 10, next to the locked file, sized like it) instead of
  on a page of their own. The *Fake container* page is gone; the Home screen has Lock, Unlock and About.
- **No scrollbars**: the window sizes itself to the page (and cannot be made smaller than it), and the
  Advanced options of the Lock page take less room (cipher layers on one row, shorter notes).

### Fixed
- **XChaCha20 keystream on computers without AVX2.** Crypto++ is updated from the 8.9.0 release to its
  current `master` (commit `5873a73`), which fixes a wrong 4-byte keystream word in its SSE2 ChaCha code
  ([Crypto++ #1362](https://github.com/weidai11/cryptopp/issues/1362)). On a computer without AVX2, about
  0.6% of files per GiB that use XChaCha20 (the default third layer) were affected; see
  [Versions and compatibility](https://asulwer.github.io/ChaffVault/versions.html) for files locked that way.
  The update also brings an upstream fix for a buffer overrun in Crypto++'s DEFLATE decoder.

### Added
- **Linux: Debian 12+, Ubuntu 22.04+, Kubuntu** (amd64). A `.deb` on every release, and a signed APT
  repository for updates with the rest of the system; see
  [Install on Linux](https://asulwer.github.io/ChaffVault/linux.html). Same engine and file formats as on
  Windows: files locked on one open on the other. The Linux app uses the desktop's own file dialogs
  (kdialog on KDE, zenity elsewhere), writes output files through an unnamed temporary file, and
  disables core dumps and debugger access. Built with CMake and tested in CI on Ubuntu 22.04.
- **Container formats 4, 5 and 6** (Argon2id, scrypt, Argon2id 1 GiB), the new default for locking. Every
  file is authenticated by two unrelated MACs, HMAC-SHA512 and keyed BLAKE2b-512: a forgery has to break
  both. Each format shares the key derivation of the older format with the same KDF, so a wrong passphrase
  costs no more than before. All older files open unchanged.
- **Compression**: data is compressed with DEFLATE before locking when that makes the locked file smaller
  (text, documents, databases); already compressed data is detected and stored as it is. On by default
  (*Compress* in Advanced options).
- **Shares**: when locking, the locked file can be written as 2 to 16 shares, any chosen number of which
  unlock it (with the passphrase); fewer reveal nothing (Shamir's secret sharing). Shares look like random
  data and the whole locked file never touches the disk, neither when locking nor when unlocking.
- Self test that the AVX2, SSE2 and plain ChaCha code paths give the same keystream (upstream vectors and an
  XChaCha20 case).
- The weekly dependency check also reports upstream Crypto++ and Argon2 commits that look like fixes.

## 2026.12.02

Hardening release: stronger protection of the running program, safer output files, an optional
1 GiB key derivation, and the first release built and attested by GitHub Actions. Files locked by
2026.12.01 open unchanged.

### Added
- Documentation website: [asulwer.github.io/ChaffVault](https://asulwer.github.io/ChaffVault/),
  including a design and threat-model page and a comparison with other tools.
- `SECURITY.md` (private vulnerability reporting) and this changelog.
- winget package manifest (`packaging/winget`).
- Reproducible builds: the same source and toolset give a byte-identical `ChaffVault.exe` and release zip.
- Releases are built by GitHub Actions from the tag and carry signed build provenance attestations
  (`gh attestation verify`); publishing a release submits it to winget automatically.
- Continuous integration (build and tests on every push and pull request), CodeQL scanning, Dependabot
  for workflow actions and a weekly check for new Crypto++ / Dear ImGui / Argon2 releases.
- **Argon2id 1 GiB** key derivation (container format 3), an optional stronger setting in Advanced options.
  Unlocking tries the default format first, so existing files open as fast as before.
- Hardening of the running program: keys in locked memory (never paged out), Dear ImGui buffers wiped on
  release, no crash dumps, DLLs loaded from System32 only, Control Flow Guard and CET shadow stacks,
  process mitigation policies.
- The window is hidden from screenshots, screen recording and screen sharing (About page or
  `--allow-capture` to turn it off).
- Copied text stays out of Windows clipboard history and cloud clipboard.
- Fuzz testing of the engine with libFuzzer and AddressSanitizer, in CI.

### Changed
- The README now covers only the basics and links to the documentation.
- Output files are written to a hidden temporary file that Windows deletes on failure, crash or cancel,
  then renamed over the destination when complete: an existing file is never damaged by a failed operation.
- Unlocking on a computer without enough free memory for a format now says so instead of only reporting a
  wrong passphrase.

## 2026.12.01

First public release.

### Added
- **Lock a file / Unlock a file / Fake container**: guided pages, drag and drop, suggested output names,
  overwrite confirmation, time estimate, *Open folder*.
- **Advanced options**: extra passwords B, C, D; keyfile; decoy file; cipher choice per layer;
  key derivation choice; noise level. When off, safe defaults are used and hidden settings are ignored.
- **Key derivation**: Argon2id (256 MiB, t = 4, p = 4, default) or scrypt (N = 2^17, r = 8); all
  passwords and the keyfile are hashed together.
- **Encryption**: cascade of 1–3 ciphers with independent keys among AES-256, Serpent-256, Twofish-256,
  Camellia-256, ARIA-256, CAST-256 (CTR) and XChaCha20, XSalsa20; HMAC-SHA512 authentication.
- **Noise layer**: scrambling, 960-byte noise blocks (300% to 5900%), chi-squared correction, random
  size tail; no header, no stored version.
- **Decoy**: second file in the same container with its own passwords (sharing password D); any decoy
  that fits is accepted, with a plausibility hint.
- **Passphrases**: strength meter (60-bit minimum to lock), six-word generator (EFF Large Wordlist),
  random generator.
- **Automatic detection** on unlock: cipher selection, noise level and container format.
- **Streaming**: no file size limit, constant memory.
- **Container formats**: format 2 (Argon2id) and format 1 (scrypt), with golden-file tests.
- Clipboard wiped 30 s after copying; partial outputs deleted on failure or cancel.
