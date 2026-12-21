<img src="docs/images/icon.png" alt="" width="96" align="right">

# ChaffVault

Layered file encryption hidden in noise, with deniable decoys. Windows and Linux (Debian, Ubuntu,
Kubuntu), any file or folder, any size. Free and open source.

**[Download](https://github.com/asulwer/ChaffVault/releases/latest)** ·
**[Documentation](https://asulwer.github.io/ChaffVault/)** ·
**[Can I trust it?](#can-i-trust-it)**

<img src="docs/images/home.jpg" alt="ChaffVault home screen" width="640">

## What it does

* **Locks any file or folder** with a passphrase. The locked file has no header, no name and no visible
  structure: it looks like random bytes. Files are streamed, so there is no size limit.
* **Strong by default**: Argon2id (256 MiB per guess), then a cascade of three ciphers with independent keys
  (AES-256, Serpent-256, XChaCha20), authenticated twice (HMAC-SHA512 and BLAKE2b).
* **Deniable**: a harmless decoy file can live in the same locked file, opened by other passwords, and fake
  containers cannot be told apart from real ones.
* **Public keys, safe against quantum computers**: lock a file for someone without sharing a passphrase
  (X25519 + ML-KEM-768).
* **Security keys**: require a YubiKey or another FIDO2 key as well as the passphrase.
* **Shares**: write a locked file as n shares, any k of which unlock it, even hidden inside copies of your
  photos or recordings.
* **Command line**: `chaffvault-cli` locks and unlocks from scripts.
* **Volumes (experimental)**: an encrypted container that opens as a drive, in a file, a cloud folder, a
  USB drive or a whole disk; every block checked, crash-safe, indistinguishable from random data
  (Windows, with [WinFsp](https://winfsp.dev), whose installer is in the zip; Linux, as a folder with FUSE,
  where folders of small files and whole drives are made from the command line).

## Can I trust it?

* Open source, built from well-known libraries (Crypto++, Argon2, Monocypher, mlkem-native).
* **Reproducible builds**: rebuild a release and check that it is byte for byte the published one with
  `python packaging/verify_release.py <version>`. CI builds every change twice to make sure.
* **Signed build provenance**: `gh attestation verify <file> --repo asulwer/ChaffVault` ties each release file
  to the commit and workflow that built it.
* Known-answer tests of every algorithm at every start, hundreds of engine tests, and fuzzing on every
  engine change and every night.
* **Not independently audited.** The weak points are listed in
  [Security](https://asulwer.github.io/ChaffVault/security.html) and the full construction in
  [Design and threat model](https://asulwer.github.io/ChaffVault/design.html).

## Use

1. Windows: run `ChaffVault.exe` (portable, nothing to install; volumes also need WinFsp, whose installer
   is in the zip). Linux: install the `.deb` or use the
   [APT repository](https://asulwer.github.io/ChaffVault/linux.html), then start *ChaffVault* from the menu.
2. **Lock a file**: choose a file or folder, type a passphrase (or press *Words*), press *Lock*.
3. **Unlock a file**: choose the locked file, type the passphrase, press *Unlock*.

Everything else is described in the [documentation](https://asulwer.github.io/ChaffVault/).

## Install on Linux

Debian 12+, Ubuntu 22.04+, Kubuntu (amd64): see
[Install on Linux](https://asulwer.github.io/ChaffVault/linux.html). The APT repository is signed with the
key *ChaffVault APT repository*, fingerprint `8FF5 B249 9486 36D8 44D4  4576 3478 B495 D288 CE19`.

## Build

Windows: Visual Studio 2026 with the *Desktop development with C++* workload, and WinFsp's developer files
for volumes (`python packaging/winfsp.py --install`). Linux: GCC 11+ and CMake.

```
git clone --recurse-submodules https://github.com/asulwer/ChaffVault.git
```

Open `ChaffVault.slnx`, choose `Release | x64`, build. On Linux: `sudo apt install build-essential cmake
libsdl2-dev libfido2-dev libfuse3-dev`, then `cmake -B build && cmake --build build -j`. Details:
[Building from source](https://asulwer.github.io/ChaffVault/building.html).

## License

ChaffVault is free software: you can redistribute it and/or modify it under the terms of the
[GNU General Public License](LICENSE) as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version (`GPL-3.0-or-later`). Versions up to 2026.12.19
were released under the MIT License. Third-party components: Dear ImGui (MIT), Crypto++ (Boost Software License 1.0),
Argon2 (CC0 / Apache 2.0), mlkem-native (Apache 2.0 / ISC / MIT), Monocypher (CC0 / BSD 2-clause),
SDL2, libfido2 and libfuse on Linux (zlib; BSD 2-clause; LGPL 2.1), the WinFsp installer in the Windows zip (GPLv3
with a FLOSS exception), EFF Large Wordlist (CC BY 3.0 US).
