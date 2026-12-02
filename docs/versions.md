---
title: Versions and compatibility
nav_order: 12
---

# Versions and compatibility

## The version number is the build date

ChaffVault versions are named after the day they were built, for example **2026.12.01**. The version is
shown in the title bar, on the home screen and in **About**, and in the Properties of `ChaffVault.exe`.

## Can a new version open my old files?

**Yes, always.** Locked files contain no version number (that would make them recognizable). Instead,
every version of ChaffVault knows a list of **container formats** and tries all of them when unlocking
(the default first). A format, once released, is never changed or removed, so files locked by any older
version keep opening in every newer version.

| Format | Key derivation | Introduced |
|---|---|---|
| 3 | Argon2id (1 GiB, 3 passes) | ChaffVault 2026.12.02 (optional, *Argon2id 1 GiB*) |
| 2 | Argon2id (256 MiB, 4 passes) | ChaffVault 2026.12.01 (default) |
| 1 | scrypt (128 MiB) | first release |

After unlocking, the summary tells you which format the file used.

## Can an old version open new files?

Not necessarily. If a newer version introduces a new format (for example to raise the security settings),
older versions do not know it and report *wrong passwords or keyfile, or not a locked container. The file
may also have been locked by a newer version of ChaffVault.* Update ChaffVault to open such files.

## Updating

Download the [latest release](https://github.com/asulwer/ChaffVault/releases/latest) and replace
`ChaffVault.exe`. There is nothing else to migrate: no settings, no registry keys. Your locked files do
not need to be re-locked.
