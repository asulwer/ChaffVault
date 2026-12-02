# Changelog

Versions are named after their build date (`yyyy.MM.dd`). Every version opens files locked by all
older versions; see [Versions and compatibility](https://asulwer.github.io/ChaffVault/versions.html).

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
