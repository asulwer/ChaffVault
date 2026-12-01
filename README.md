# ChaffVault

Layered file encryption hidden in noise, with deniable decoys. Any file, any size.
Windows, C++20, Visual Studio 2026, Dear ImGui, Crypto++, Argon2.

## Build

```
git clone --recurse-submodules <repository-url>
```

(or `git submodule update --init` in an existing clone), then open `ChaffVault.slnx` in
Visual Studio 2026 (toolset v145), pick `Release|x64`, build.
Outputs go to `bin\x64\<Config>\`:

| Project | Output | What |
|---|---|---|
| `src/ChaffCore` | `ChaffCore.lib` | The engine (no UI) |
| `src/ChaffVault` | `ChaffVault.exe` | Win32 + D3D11 + Dear ImGui app (portable, single exe, no .ini) |
| `tests/CoreTests` | `CoreTests.exe` | Self tests (`--quick` skips the 40 MB test) |
| `external/cryptopp/cryptlib.vcxproj` | `cryptlib.lib` | Crypto++ 8.9 (static, /MT) |

Third-party code, as unmodified git submodules in `external/`: Dear ImGui v1.93.1, Crypto++ 8.9
(tag `CRYPTOPP_8_9_0`) and the Argon2 reference implementation (tag `20190702`, CC0/Apache-2.0,
compiled into ChaffCore). Two forced-include shims in `build/` adapt them without patching:
`cryptopp_msvc_shim.h` (VS 2026 removed `stdext::make_checked_array_iterator`; applied to
`cryptlib` by `Directory.Build.props`) and `argon2_msvc_shim.h` (no `dllexport` from a static build).

## Versions

* **App version = build date** (`yyyy.MM.dd`), generated into `BuildInfo.h` by an MSBuild step and
  shown in the title bar, the About screen and the .exe Properties.
* **Files carry no version.** What matters for unlocking is the *container format*, listed in
  `Formats()` (`src/ChaffCore/Crypto.cpp`). Unlocking tries every format the build knows, newest first:
  * a new build opens files from every older build;
  * an old build cannot open a format added later (the error message says so).
* **Rule: a released format is never edited or removed** — add a new entry instead.
  `tests/CoreTests/golden/` holds one real container per format; every test run must open them
  (`CoreTests.exe --make-golden` regenerates them — only do that when adding a new format).

| Format | Key derivation | Since |
|---|---|---|
| 2 | Argon2id, 256 MiB, t = 4, p = 4 (default) | ChaffVault 2026.12.01 |
| 1 | scrypt, N = 2^17, r = 8 (128 MiB) | first release |

## Using it

The Home screen has three tasks, each a single guided page:

* **Lock a file** — choose the file, type (or press *Words* to generate) a passphrase, check the
  suggested output name, press *Lock*.
* **Unlock a file** — choose the locked file, type the passphrase, press *Unlock*. Encryption,
  noise level and format are detected automatically.
* **Fake container** — a file of pure noise the size of a locked copy of any file.

Drop a file on the window to start (a `.locked` file opens the Unlock page). Messages appear next
to the field they concern, `(?)` icons explain each section, existing files are never replaced
without asking, and finished operations offer *Open folder*.

**Advanced options** (checkbox on every page) reveals extra passwords B/C/D, keyfile, decoy file,
cipher layers, key derivation and noise level. When it is off, safe defaults are used and those
settings are ignored: one passphrase, AES-256 + Serpent-256 + XChaCha20, Argon2id, noise 300%.

## Features

* No size limit: files are streamed in segments of 65,536 blocks (~60 Mb); memory stays ~160 MB.
* Cascade of 1–3 chosen ciphers (AES-256, Serpent-256, Twofish-256, Camellia-256, ARIA-256, CAST-256,
  XChaCha20, XSalsa20), independent keys, HMAC-SHA512. Cipher choice and format are detected on unlock.
* 4 passwords (A, B, C, D) up to 256 chars, strength meter (>= 60 bits to lock), generator,
  optional keyfile, word passphrases (EFF Large Wordlist, CC BY 3.0 US). All passwords + keyfile
  feed one memory-hard derivation.
* Noise levels 300% (default) to 5900% (data hidden among noise blocks, chi-squared correction,
  random size tail). Not needed to unlock: every level is tried automatically.
* Decoy: a second file locked in the same container with other passwords (sharing password D).
  Any decoy up to the container's capacity works; one close to the secret's size is more believable.
* Fake containers of pure noise, indistinguishable from locked files.

## Container format

`[salt 48][blocks × 960][random tail 0..959]`, no header, no version field.
Logical stream (before scrambling): `[tag0 32][masked cipher descriptor 16][ciphertext][final tag 32]`.
Keys: `set = KDF(A‖B‖C‖D‖keyfile)`, `white = KDF(D)`, then HKDF-SHA512 per purpose and per layer,
all domain-separated by the format's label.
## License

ChaffVault is released under the [MIT License](LICENSE).

It builds on third-party work under its own licenses:

| Component | License |
|---|---|
| Dear ImGui (`external/imgui`) | MIT |
| Crypto++ (`external/cryptopp`) | Boost Software License 1.0 (library compilation) |
| Argon2 reference implementation (`external/argon2`) | CC0 1.0 or Apache 2.0 |
| EFF Large Wordlist (embedded in `src/ChaffCore/Wordlist.cpp`) | CC BY 3.0 US, Electronic Frontier Foundation |
