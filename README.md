# ChaffVault

Layered file encryption hidden in noise, with deniable decoys. Windows, any file, any size.

**[Download](https://github.com/asulwer/ChaffVault/releases/latest)** ·
**[Documentation](https://asulwer.github.io/ChaffVault/)**

## Use

1. Run `ChaffVault.exe` (portable, nothing to install).
2. **Lock a file**: choose a file, type a passphrase (or press *Words*), press *Lock*.
3. **Unlock a file**: choose the locked file, type the passphrase, press *Unlock*.

Decoys, fake containers, keyfiles, splitting a file into shares and advanced settings are described in the
[documentation](https://asulwer.github.io/ChaffVault/).

## Build

Requires Visual Studio 2026 with the *Desktop development with C++* workload.

```
git clone --recurse-submodules https://github.com/asulwer/ChaffVault.git
```

Open `ChaffVault.slnx`, choose `Release | x64`, build. Details:
[Building from source](https://asulwer.github.io/ChaffVault/building.html).

## License

[MIT](LICENSE). Third-party components: Dear ImGui (MIT), Crypto++ (Boost Software License 1.0),
Argon2 (CC0 / Apache 2.0), EFF Large Wordlist (CC BY 3.0 US).
