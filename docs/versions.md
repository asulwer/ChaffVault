---
title: Versions and compatibility
nav_order: 12
---

# Versions and compatibility

## The version number is the build date

ChaffVault versions are named after the day they were built, for example **2026.12.01**. A further release
on the same day gets a number after the date: **2026.12.02.1** comes after **2026.12.02**. The version is
shown in the title bar, on the home screen and in **About**, and in the Properties of `ChaffVault.exe`.

## Can a new version open my old files?

**Yes, always.** Locked files contain no version number (that would make them recognizable). Instead,
every version of ChaffVault knows a list of **container formats** and tries all of them when unlocking
(the default first). A format, once released, is never changed or removed, so files locked by any older
version keep opening in every newer version.

| Format | Key derivation | Introduced |
|---|---|---|
| 7 | none: files locked for [public keys]({% link public-keys.md %}) (X25519 + ML-KEM-768), two MACs, compression | ChaffVault 2026.12.11 (public keys only) |
| 6 | Argon2id (1 GiB, 3 passes), two MACs, compression | ChaffVault 2026.12.02.1 (optional, *Argon2id 1 GiB*) |
| 5 | scrypt (128 MiB), two MACs, compression | ChaffVault 2026.12.02.1 (optional, *scrypt*) |
| 4 | Argon2id (256 MiB, 4 passes), two MACs, compression | ChaffVault 2026.12.02.1 (default) |
| 3 | Argon2id (1 GiB, 3 passes) | ChaffVault 2026.12.02 |
| 2 | Argon2id (256 MiB, 4 passes) | ChaffVault 2026.12.01 |
| 1 | scrypt (128 MiB) | first release |

Formats 4 to 6 authenticate every file with two unrelated MACs (HMAC-SHA512 and BLAKE2b) and can store the
data compressed. Each one shares its key derivation with the older format of the same key derivation, so a
wrong passphrase still costs three derivations, not six. Files locked by 2026.12.02.1 or later do not open in
2026.12.02 or earlier.

After unlocking, the summary tells you which format the file used.

{: .warning }
**XChaCha20 files locked on a computer without AVX2 by 2026.12.01 or 2026.12.02.** These versions used
Crypto++ 8.9.0, whose SSE2 ChaCha code sometimes produced a wrong 4-byte keystream word
([Crypto++ #1362](https://github.com/weidai11/cryptopp/issues/1362)). Computers with AVX2 (nearly all PCs
since 2013) were practically unaffected. On a computer without AVX2 (some Pentium, Celeron and Atom
processors, and some virtual machines), a file whose cipher selection includes XChaCha20, the default, has
about a 0.6% chance per GiB of containing such a word. Later versions compute the correct keystream on
every computer; for such a file they restore 4 wrong bytes of the original at each affected place, and the
MAC cannot detect it because it checks the encrypted data. If you locked large files with XChaCha20 on a
computer without AVX2, unlock them with the version and the computer that locked them, and lock them again
with the current version.

{: .note }
**Volumes are the exception.** [Volumes]({% link volumes.md %}) are experimental and have a format of
their own, which may still change: a later version may not open a volume made by an earlier one, and you
may have to copy its files into a new volume. Volumes need ChaffVault 2026.12.19 or later; opening them as
a drive on Windows works from 2026.12.20 (the Windows build of 2026.12.19 lacked WinFsp), and as a folder
on Linux from 2026.12.20.

## Can an old version open new files?

Not necessarily. If a newer version introduces a new format (for example to raise the security settings),
older versions do not know it and report *wrong passwords or keyfile, or not a locked container. The file
may also have been locked by a newer version of ChaffVault.* Update ChaffVault to open such files. The
same happens with a file whose cipher selection uses a cipher added later (Threefish-512, LEA-256 or
Kalyna-256/512).

A locked folder is an ordinary locked file to older versions: they unlock it as one file, a tar archive.
Add `.tar` to its name and open it with an archive tool (7-Zip on Windows, `tar -xf` on Linux and macOS)
to get the folder back. The `tar` built into Windows skips names that are not plain ASCII.

## Updating

* **Windows:** download the [latest release](https://github.com/asulwer/ChaffVault/releases/latest) and
  replace `ChaffVault.exe`, and `chaffvault-cli.exe` if you use the command-line tool. The WinFsp
  installer in the zip is needed only for volumes, and the app offers it when a volume is opened without
  WinFsp.
* **Linux:** `sudo apt update && sudo apt upgrade` with the [APT repository]({% link linux.md %}), or
  install the new `.deb`.

There is nothing else to migrate: no settings, no registry keys. Your locked files do not need to be
re-locked.
