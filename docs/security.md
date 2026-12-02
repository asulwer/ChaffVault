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
  A [generated passphrase]({% link passphrases.md %}) of six words is far beyond any guessing effort.
* **Several independent ciphers.** Breaking one cipher of the cascade is not enough.
* **Authentication.** Any change to a locked file, or any wrong password, is detected. ChaffVault never
  outputs garbage or a partially verified file.
* **No metadata.** Nothing in the file reveals the original name, the size of the content (beyond a
  range), the cipher choice or the version.

## What it does not protect against

* **A weak or reused passphrase**, or one that is written somewhere an attacker can find.
* **A compromised computer.** Malware or a keylogger can capture passphrases and unlocked files.
  ChaffVault cannot protect a system that is already under someone else's control.
* **Unencrypted copies.** The original file, the unlocked output, temporary copies made by other programs,
  backups and cloud sync folders are outside ChaffVault's control. Deleting a file on an SSD may not erase it.
* **Proof that ChaffVault is used.** The program on your computer, files of typical sizes or with a
  `.locked` name can suggest that you use encryption. Decoys and fake containers make it impossible to
  prove what is inside, not that encryption is used.
* **Coercion beyond the decoy.** A decoy helps against someone who cannot prove more is hidden; it is not a
  guarantee against someone who keeps pressuring you.
* **The size range.** The locked size reveals the approximate size of the content (for a given noise level).

## Randomness

Salts, noise and generated passwords come from the Windows cryptographic random generator mixed with the
processor's hardware generator (RDSEED/RDRAND) when available.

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
  DLL placed next to it (for example in your Downloads folder) is ignored. Control Flow Guard, CET shadow
  stacks and other Windows exploit protections are enabled.
* **Safe output files.** A locked or unlocked file appears only when it is complete. A failure, cancel,
  crash or power loss leaves no partial file and never damages an existing file you chose to replace.

On **Linux**, keys are likewise kept in locked memory (`mlock`, never swapped, left out of core dumps),
core dumps are disabled, other programs of your user cannot attach a debugger to ChaffVault or read its
memory, output files are created through an unnamed temporary file and are readable by your user only,
and the clipboard is wiped after 30 seconds. Linux desktops cannot hide a window from screen capture, and
clipboard managers may keep their own history: see [Install on Linux]({% link linux.md %}).

These measures make some local attacks harder, but none of them protects against malware that already
runs on your account (see above).

## Libraries

ChaffVault uses well-known, reviewed implementations: [Crypto++](https://www.cryptopp.com/) (8.9.0 with later upstream fixes) for the
ciphers, HMAC, HKDF and scrypt, and the [Argon2 reference implementation](https://github.com/P-H-C/phc-winner-argon2).
The source code is public: [github.com/asulwer/ChaffVault](https://github.com/asulwer/ChaffVault).

ChaffVault has not been audited by an independent security firm. The full construction is described in
[Design and threat model]({% link design.md %}). To report a vulnerability privately, see the
[security policy](https://github.com/asulwer/ChaffVault/blob/main/SECURITY.md).
