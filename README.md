<img src="docs/images/icon.png" alt="" width="96" align="right">

# ChaffVault

Layered file encryption hidden in noise, with deniable decoys. Windows and Linux (Debian, Ubuntu,
Kubuntu), any file, any size.

**[Download](https://github.com/asulwer/ChaffVault/releases/latest)** ·
**[Documentation](https://asulwer.github.io/ChaffVault/)**

## Use

1. Windows: run `ChaffVault.exe` (portable, nothing to install). Linux: install the `.deb` or use the
   [APT repository](https://asulwer.github.io/ChaffVault/linux.html), then start *ChaffVault* from the menu.
2. **Lock a file**: choose a file, type a passphrase (or press *Words*), press *Lock*.
3. **Unlock a file**: choose the locked file, type the passphrase, press *Unlock*.

Public keys, security keys, decoys, fake containers, keyfiles, locking a file as shares (also hidden in
pictures) and advanced settings are described in the [documentation](https://asulwer.github.io/ChaffVault/).

## Install on Linux

Debian 12+, Ubuntu 22.04+, Kubuntu (amd64): see
[Install on Linux](https://asulwer.github.io/ChaffVault/linux.html). The APT repository is signed with the
key *ChaffVault APT repository*, fingerprint `8FF5 B249 9486 36D8 44D4  4576 3478 B495 D288 CE19`.

## Build

Windows: Visual Studio 2026 with the *Desktop development with C++* workload. Linux: GCC 11+ and CMake.

```
git clone --recurse-submodules https://github.com/asulwer/ChaffVault.git
```

Open `ChaffVault.slnx`, choose `Release | x64`, build. On Linux: `sudo apt install build-essential cmake
libsdl2-dev libfido2-dev`, then `cmake -B build && cmake --build build -j`. Details:
[Building from source](https://asulwer.github.io/ChaffVault/building.html).

## License

[MIT](LICENSE). Third-party components: Dear ImGui (MIT), Crypto++ (Boost Software License 1.0),
Argon2 (CC0 / Apache 2.0), mlkem-native (Apache 2.0 / ISC / MIT), Monocypher (CC0 / BSD 2-clause),
libfido2 on Linux (BSD 2-clause),
EFF Large Wordlist (CC BY 3.0 US).
