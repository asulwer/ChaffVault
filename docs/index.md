---
title: Home
nav_order: 1
permalink: /
---

# ChaffVault

Layered file encryption hidden in noise, with deniable decoys.
{: .fs-6 .fw-300 }

[Download for Windows](https://github.com/asulwer/ChaffVault/releases/latest){: .btn .btn-primary .fs-5 .mb-4 .mb-md-0 .mr-2 }
[Install on Linux]({% link linux.md %}){: .btn .btn-primary .fs-5 .mb-4 .mb-md-0 .mr-2 }
[Get started]({% link getting-started.md %}){: .btn .fs-5 .mb-4 .mb-md-0 }

---

ChaffVault locks a copy of any file or folder with a passphrase, or for someone's public key. The locked
file has no header, no name and no visible structure: it looks like random bytes. You can hide a second,
harmless **decoy** file in the same locked file, create **fake containers** that nobody can tell apart from
real ones, and write the locked file as **shares**, any few of which unlock it, even hidden inside your
own photos. **Volumes** (experimental) are encrypted containers that open as a drive. Free and open
source, for Windows and Linux.

![ChaffVault home screen]({{ '/images/home.jpg' | relative_url }})

## What it does

* **Lock a file or a folder**: choose it, type or generate a passphrase, save. Your original is never
  changed.
* **Unlock**: choose the locked file, type the passphrase. Everything else is detected.
* **Optionally, while locking**: hide a decoy, require a security key, write the locked file as shares,
  create fake containers.
* **Keys**: create your key pair, so people can lock files for you without a passphrase, and set up a
  security key.
* **Volumes (experimental)**: an encrypted container that opens as a drive on Windows (with WinFsp) or as
  a folder on Linux (FUSE), in a file, a cloud folder, a USB drive or a whole disk.
* **From a script**: `chaffvault-cli` locks and unlocks from a terminal.

## Why it is different

* **Strong by default**: the passphrase goes through Argon2id (256 MiB of memory per guess), then the
  file is encrypted by three independent ciphers (AES-256, Serpent-256, XChaCha20) and authenticated.
* **Hidden in noise**: encrypted data is shuffled and scattered among random noise; the result passes
  randomness tests like pure noise.
* **Deniable**: a decoy file can live in the same container, opened by different passwords.
* **Any size**: files are streamed with constant memory, with no size limit.
* **Public keys, safe against quantum computers**: lock a file for someone with no passphrase to share.
  The key exchange combines X25519 and ML-KEM-768 (the NIST post-quantum standard).
* **Security keys**: a YubiKey or another FIDO2 key can be required, as well as the passphrase.
* **Hidden shares**: the shares of a locked file can be hidden inside copies of your own photos (PNG, BMP)
  or recordings (WAV).
* **Easy**: one passphrase is enough; a button generates memorable random words.
* **Portable on Windows**: nothing to install, no registry keys, no settings files (volumes also need
  WinFsp, whose installer is in the zip). On Linux: a `.deb` and a signed APT repository.

## Can I trust it?

* **Open source** ([GPLv3 or later](https://github.com/asulwer/ChaffVault/blob/main/LICENSE)), built only from
  well-known libraries: Crypto++, Argon2, Monocypher, mlkem-native.
* **Reproducible builds**: anyone can rebuild a release and check that it is the published one, byte for
  byte (`packaging/verify_release.py`). Every change is built twice in CI to make sure.
* **Signed build provenance**: each release file is attested by GitHub to the exact commit and workflow
  that built it.
* **Tested hard**: hundreds of checks of the engine, known-answer tests of every algorithm at every start,
  and fuzzing (libFuzzer, AddressSanitizer) on every engine change and every night.
* **Honest about limits**: ChaffVault **has not been independently audited**. Read
  [Security]({% link security.md %}) for its weak points and [Design and threat model]({% link design.md %})
  for the full construction.

## Where to go next

| I want to… | Read |
|---|---|
| Download and run it | [Getting started]({% link getting-started.md %}) |
| Install it on Debian, Ubuntu or Kubuntu | [Install on Linux]({% link linux.md %}) |
| Lock my first file | [Lock a file]({% link lock.md %}) |
| Open a locked file | [Unlock a file]({% link unlock.md %}) |
| Choose a good passphrase, use extra passwords or a keyfile | [Passphrases and keyfiles]({% link passphrases.md %}) |
| Hide a decoy | [Decoys]({% link decoy.md %}) |
| Make fake containers | [Fake containers]({% link fake-containers.md %}) |
| Lock a file as shares (any k of n unlock it) | [Shares]({% link shares.md %}) |
| Hide the shares in my photos or recordings | [Hidden shares]({% link hidden-shares.md %}) |
| Lock a file for someone without sharing a passphrase | [Public keys]({% link public-keys.md %}) |
| Require a security key (YubiKey...) to unlock | [Security keys]({% link hardware-key.md %}) |
| Use an encrypted drive I can work in | [Volumes (experimental)]({% link volumes.md %}) |
| Lock and unlock from a terminal or a script | [Command line]({% link cli.md %}) |
| Pick ciphers, key derivation, noise | [Advanced options]({% link advanced.md %}) |
| Understand the protection and its limits | [Security]({% link security.md %}) |
| Review the cryptography in detail | [Design and threat model]({% link design.md %}) |
| Compare it with VeraCrypt, 7-Zip, age, Cryptomator | [Comparison]({% link compare.md %}) |
| Know whether old files still open | [Versions and compatibility]({% link versions.md %}) |
| Build it myself | [Building from source]({% link building.md %}) |
