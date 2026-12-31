---
title: Security
nav_order: 9
---

# Security
{: .no_toc }

1. TOC
{:toc}

## How a file is locked

1. **Keys.** All passwords (A, B, C, D) and the keyfile are hashed together by Argon2id or scrypt, with a
   random 48-byte salt that is different for every locked file. Password D is also hashed alone, for the
   noise layer it shares with the decoy. HKDF-SHA512 then derives a separate key for every purpose and
   every cipher layer.
2. **Encryption.** The file is compressed when that makes it smaller, then encrypted by a cascade of 1 to
   3 ciphers with independent keys (default AES-256, Serpent-256 and XChaCha20), then authenticated twice,
   with HMAC-SHA512 and with BLAKE2b (encrypt-then-MAC): a forgery would have to break two unrelated hash
   functions. The cipher choice is stored masked and authenticated.
3. **Scrambling.** The encrypted stream is shuffled by a keyed random permutation, piece by piece.
4. **Noise.** The scrambled data is scattered into 960-byte blocks full of random noise, each block
   permuted by a key derived from password D. One slot per block corrects the byte statistics so that the
   whole file passes randomness tests like real noise. A random tail of 0 to 959 bytes hides the block
   structure in the file size.
5. **Optional decoy.** A second file, with its own keys, takes the place of some of the noise.

The result has no header, no file name, no version number and no recognizable structure.

## What protects you

* **Your passphrase.** The ciphers and the 256-bit keys cannot be broken by trying keys. The realistic
  attack is guessing the passphrase, and each guess costs a full memory-hard derivation (hundreds of MB).
  A [generated passphrase]({% link passphrases.md %}) of seven words (about 90 bits) is far beyond any
  guessing effort.
* **Several independent ciphers.** Breaking one cipher of the cascade is not enough.
* **Authentication.** Any change to the encrypted content, or any wrong password, is detected. ChaffVault
  never outputs garbage or a partially verified file. (A change that touches only the noise around the
  content has no effect: the file still opens, with the right content.)
* **No metadata.** Nothing in the file reveals the original name, the size of the content (beyond a
  range), the cipher choice or the version.

## Weak points

The encryption itself is the strongest part of ChaffVault. Everything around it is weaker: the passphrase,
the computer, the copies of your file, and the people involved. An attacker goes for the weakest of these,
so they are listed here.

### The passphrase and keyfile

* **A weak, reused or guessable passphrase.** It is the only realistic way to break a locked file. Use a
  generated one (the **Words** button): your own choice is much weaker than it feels.
* **A passphrase written where it can be found**, typed where someone can watch, or stored in a password
  manager whose own security is weaker than the locked file.
* **A keyfile kept with the locked file.** Someone who gets both has only the passphrase left to guess.
  Keep the keyfile somewhere else.
* **A guessable keyfile.** A file that exists elsewhere (a download, a song, a system file, a shared photo)
  can be tried by an attacker. Use **Create…**.
* **Time.** A locked file may be kept, or copied by an attacker, for decades. Computers get faster: a
  passphrase that is safe today against a large attacker may not be in 30 or 50 years. Seven generated
  words or a keyfile leave a large margin.

### The computer

* **Malware and keyloggers.** Anything running on your account can record what you type, read
  ChaffVault's memory while it runs and copy the unlocked file. ChaffVault cannot protect a computer that
  is already under someone else's control. Lock and unlock only on a computer you trust.
* **Passwords and keys in memory.** While ChaffVault runs, your passwords and keys are in memory. They are
  wiped when no longer needed, and keys are kept out of the page file (see below), but:
  * **Hibernation and sleep** can save memory to disk. Shut down instead if that matters to you.
  * **Someone with physical access to a running or just-switched-off computer** can sometimes read its
    memory (by cold-boot attacks, or through Thunderbolt and similar ports). Turn the computer off and
    keep it in sight.
  * **Virtual machines and remote desktops.** The host or the remote machine can see everything.
  * **The operating system** makes its own copies of what you type (keyboard and input-method buffers),
    which ChaffVault cannot wipe.
* **Screen and clipboard.** On Windows, ChaffVault hides its window from screen capture and keeps copied
  text out of clipboard history. On Linux it cannot hide the window, and clipboard managers may keep their
  own history.

### The unlocked file and the original

These are outside ChaffVault's control, and they are the most common way encrypted data leaks.

* **The original file is still there** after locking: ChaffVault makes a locked copy and never changes the
  original. Delete it yourself if it should not stay.
* **Deleting is not erasing.** On SSDs and flash drives, a deleted file can often be recovered, and
  overwriting it does not reliably erase it. Full-disk encryption (BitLocker on Windows, LUKS on Linux)
  protects deleted data; ChaffVault does not.
* **Copies made by other programs.** The program you open an unlocked file with may save automatic
  backups, temporary files, previews, thumbnails and recent-file lists.
* **Backups and sync.** Cloud folders (OneDrive, Google Drive, Dropbox), File History, Time Machine and
  other backups copy the unlocked file, and the original, as soon as they appear. Unlock into a folder
  that is not synced or backed up. The Unlock page warns when the chosen folder is synced by a cloud
  service it recognises (OneDrive, iCloud, Dropbox, Google Drive and other clients that register with
  Windows, plus the default folders of common clients on Windows and Linux). It cannot recognise every
  sync or backup program, so no warning does not prove the folder stays on this computer.
* **Security software** with cloud scanning may upload files it considers suspicious.

### Traces outside the locked file

The locked file reveals nothing, but other things can:

* **Its name.** By default the locked file is named after the original (`report.pdf.locked`). Rename it if
  the name says too much.
* **Its size** reveals the approximate size of the content (for a given noise level), and its date shows
  when it was made.
* **Your computer's records.** Windows and Linux remember recently used files and folders, and file
  managers keep thumbnails. ChaffVault's own file dialogs on Windows leave no such record, but opening an
  unlocked file in another program, or browsing to it in a file manager, does.
* **ChaffVault itself.** The program on your computer, or files with a `.locked` name, suggest that you use
  encryption. Decoys and fake containers make it impossible to prove what is inside, not that encryption is
  used.

### The program you run

* **A tampered copy of ChaffVault** could steal your passphrase. Download it only from the
  [GitHub releases](https://github.com/asulwer/ChaffVault/releases) or install it from the
  [signed APT repository]({% link linux.md %}), and check the download (see
  [Getting started]({% link getting-started.md %})).
* **A library that computes wrong results on your processor.** Crypto++ picks faster code for each
  processor (AES-NI, SSE2, AVX2), and a fault in one of these paths shows up only on the processors that use
  it, as with the [ChaCha fault]({% link versions.md %}) fixed in 2026.12.02.1. Every time it starts,
  ChaffVault runs a self test of every algorithm against published test vectors, on your processor's own
  code paths, and refuses to lock or unlock if anything fails. The About page shows the result.
* **Bugs.** ChaffVault has not been audited by an independent security firm, and neither has every library
  it uses. Its tests, fuzzing and public source reduce the risk, not remove it.

### Volumes (experimental)

A [volume]({% link volumes.md %}) protects its contents while it is locked. While it is open, it is an
ordinary drive or folder:

* **Every program running on your account can read it**, including search indexers, antivirus,
  thumbnailers and cloud sync clients. Other user accounts are not given access. Lock a volume when you are
  not using it.
* **An older copy is not detected.** Every part of a volume is checked, but someone who can replace the
  whole volume (on a USB drive, in a cloud folder, from a backup) with a complete older copy of it can
  bring back that older state, and it opens without a warning.
* **SSDs and flash drives keep old data.** Encrypting a drive in place, deleting files from a volume and
  changing the volume key all overwrite the old data as far as the computer can, but the drive may keep
  old copies (including the original, unencrypted files) where nothing can reach them.
* **Quick create leaves old data on the drive.** A drive made into a volume with this option keeps the
  unencrypted files it held before, until new data replaces them. The default overwrites the whole drive.
* **Volumes rely on more software**: WinFsp, a driver installed for the whole computer, on Windows, and
  FUSE on Linux. Their format may still change.

### People

* **Coercion.** A decoy helps against someone who cannot prove that more is hidden. It is no protection
  against someone who keeps pressuring you, or who finds evidence (recent files, backups, the original)
  that the real file exists.
* **The law.** In some countries you can be legally required to reveal passwords.
* **Shares.** Shares kept together are no safer than a single file, and losing too many of them loses the
  file. Keep them in different places.

### Losing your own access

There is no recovery. A forgotten passphrase, a lost or modified keyfile, too few shares, or a damaged
locked file can mean the content is gone for good: one changed byte in the encrypted content makes the file
impossible to unlock.
Keep backups of the locked file and the keyfile, and write the passphrase down somewhere safe.

## Randomness

Salts, noise and generated passwords come from the operating system's cryptographic random generator
(Windows' system generator, `/dev/urandom` on Linux) mixed with the processor's hardware generator
(RDSEED/RDRAND) when available. They are stretched with two ciphers together, AES-256 and XChaCha20, each
with its own key: random keys stay secret even if one of the two is broken.

## Protection of the running program

* **Keys stay in RAM.** Encryption keys are kept in memory that Windows may not write to the page file,
  and are wiped as soon as they are no longer needed. Passwords are wiped when you leave a page or close
  the program. (Hibernation can still save memory to disk; shut down instead of hibernating if that
  matters to you.)
* **No crash dumps.** If ChaffVault ever crashes, it exits immediately instead of letting Windows save a
  copy of its memory.
* **Hidden from screen capture.** Screenshots, screen recordings, screen sharing and remote-viewing tools
  see a blank window. To take a screenshot of ChaffVault, turn this off on the About page (or start it
  with `ChaffVault.exe --allow-capture`).
* **Private clipboard.** Text you copy from ChaffVault is kept out of Windows clipboard history (Win+V)
  and cloud clipboard sync, and is wiped from the clipboard after 30 seconds.
* **No DLL planting.** ChaffVault loads system libraries from the Windows folder only, so a malicious
  DLL placed next to it (for example in your Downloads folder) is ignored. The only other library it
  loads is WinFsp's, from WinFsp's own installation folder, when a volume is opened. Control Flow Guard,
  CET shadow stacks and other Windows exploit protections are enabled.
* **Safe output files.** A locked or unlocked file appears only when it is complete. A failure, cancel,
  crash or power loss leaves no partial file and never damages an existing file you chose to replace.

On **Linux**, keys are likewise kept in locked memory (`mlock`, never swapped, left out of core dumps),
core dumps are disabled, other programs of your user cannot attach a debugger to ChaffVault or read its
memory, output files are created through an unnamed temporary file and are readable by your user only
(on FAT, exFAT and NTFS drives, which have no unnamed files, through a hidden temporary file that is
deleted on failure or cancel, but not if the program is killed), and the clipboard is wiped after 30
seconds. Since 2026.12.20 ChaffVault no longer blocks itself from gaining privileges ("no new
privileges"), because FUSE needs that to mount a volume; core dumps and debugging stay off. Linux desktops cannot hide a window from screen capture, and
clipboard managers may keep their own history: see [Install on Linux]({% link linux.md %}).

These measures make some local attacks harder, but none of them protects against malware that already
runs on your account (see above).

## Libraries

ChaffVault uses well-known, reviewed implementations: [Crypto++](https://www.cryptopp.com/) (8.9.0 with later upstream fixes) for the
ciphers, HMAC, HKDF and scrypt, and the [Argon2 reference implementation](https://github.com/P-H-C/phc-winner-argon2).
For public keys it uses [Monocypher](https://monocypher.org/) (X25519, Elligator 2) and
[mlkem-native](https://github.com/pq-code-package/mlkem-native) (ML-KEM-768); for security keys on Linux,
[libfido2](https://github.com/Yubico/libfido2); for volumes, [WinFsp](https://winfsp.dev/) on Windows and
[libfuse](https://github.com/libfuse/libfuse) 3 on Linux.
The source code is public: [github.com/asulwer/ChaffVault](https://github.com/asulwer/ChaffVault).

The libraries are used as published, at pinned commits, not as modified copies: upstream fixes can be
taken as they appear. At every start ChaffVault checks them on your computer with known-answer tests:
each of the nine block ciphers (one block, and CTR over 4 KiB in one call and in uneven pieces), XChaCha20
and XSalsa20 (including the counter carry of the ChaCha fault), SHA-512, HMAC-SHA512, HKDF-SHA512,
keyed BLAKE2b, Argon2id (RFC 9106), scrypt (RFC 7914), DEFLATE, ML-KEM-768 (FIPS 203), X25519
(RFC 7748) and Elligator 2. It takes about 50 ms.

ChaffVault has not been audited by an independent security firm. The full construction is described in
[Design and threat model]({% link design.md %}). To report a vulnerability privately, see the
[security policy](https://github.com/asulwer/ChaffVault/blob/main/SECURITY.md).
