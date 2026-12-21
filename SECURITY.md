# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report them privately through GitHub:
**[Report a vulnerability](https://github.com/asulwer/ChaffVault/security/advisories/new)**
(Security tab → *Report a vulnerability*).

Useful information:

* the ChaffVault version (title bar or *About*; it is the build date),
* what you found and its impact (for example: recovering data without the passphrase, distinguishing a
  locked file from noise, detecting a decoy, a crash on a crafted file),
* steps or a file to reproduce it, if possible.

You will get an answer as soon as possible. Once a fix is released, the issue is disclosed in a GitHub
security advisory with credit to the reporter (unless you prefer to stay anonymous).

## Supported versions

Only the [latest release](https://github.com/asulwer/ChaffVault/releases/latest) receives fixes.
Updating never requires re-locking files: every version opens files from all older versions.
(Volumes are experimental: their format may still change.)

## Scope

In scope: the ChaffVault application, the command-line tool (`chaffvault-cli`), the ChaffCore engine and
the volume code (ChaffVolume) in this repository, the container and volume formats, the key derivation
and the cryptographic constructions.

Out of scope: vulnerabilities in the third-party libraries themselves (report them upstream:
[Crypto++](https://github.com/weidai11/cryptopp), [Argon2](https://github.com/P-H-C/phc-winner-argon2),
[Dear ImGui](https://github.com/ocornut/imgui), [Monocypher](https://github.com/LoupVaillant/Monocypher),
[mlkem-native](https://github.com/pq-code-package/mlkem-native), [libfido2](https://github.com/Yubico/libfido2),
[WinFsp](https://github.com/winfsp/winfsp), [libfuse](https://github.com/libfuse/libfuse)), and attacks that require control of the user's
computer (malware, keyloggers).

## Status

ChaffVault uses standard, well-reviewed primitives, but it **has not been independently audited**.
The design and threat model are documented at
[asulwer.github.io/ChaffVault/design.html](https://asulwer.github.io/ChaffVault/design.html).
Reviews and critique are welcome.
