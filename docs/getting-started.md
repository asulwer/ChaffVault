---
title: Getting started
nav_order: 2
---

# Getting started
{: .no_toc }

1. TOC
{:toc}

## Requirements

* Windows 10 or 11, 64-bit, with Direct3D 11 (any graphics card of the last decade; a software fallback
  is used otherwise), **or** Debian 12+, Ubuntu 22.04+ or Kubuntu, 64-bit, with OpenGL 3: see
  [Install on Linux]({% link linux.md %}).
* Memory: about 200 MB while processing a file of any size, plus up to 512 MB (768 MB with a decoy)
  for a fraction of a second while the passphrase is hashed (this is deliberately memory-hungry). The
  optional *Argon2id 1 GiB* setting needs 1 GiB instead.
* Disk space for the output file (shown before you start).
* For [volumes]({% link volumes.md %}) (experimental) only: WinFsp on Windows (its installer is in the zip,
  and the app offers to run it), FUSE on Linux (installed with the `.deb`).

## Download

On Linux, see [Install on Linux]({% link linux.md %}). On Windows, go to the [latest release](https://github.com/asulwer/ChaffVault/releases/latest) and download either:

* **ChaffVault-…-win-x64.zip**: the app, the [command-line tool]({% link cli.md %}), the WinFsp installer
  (for volumes) and the license files (recommended), or
* **ChaffVault.exe**: the app alone, or
* **chaffvault-cli.exe**: the command-line tool alone.

ChaffVault itself needs no installation. Put `ChaffVault.exe` anywhere (a folder, a USB stick) and run it.
The WinFsp installer in the zip is only needed to open [volumes]({% link volumes.md %}) as drives.

### Check the download (optional)

Each release lists SHA-256 checksums. In PowerShell:

```powershell
Get-FileHash .\ChaffVault.exe -Algorithm SHA256
```

The result must match the value in the release notes (`SHA256SUMS.txt`).

A matching checksum shows the file arrived intact, but the checksum comes from the same page as the
file. To check that the file was built by this project's release workflow from the tagged source,
install the [GitHub CLI](https://cli.github.com/), sign in once (`gh auth login`), then:

```powershell
gh attestation verify .\ChaffVault.exe --repo asulwer/ChaffVault
```

It must end with `✓ Verification succeeded!` and name the release workflow and the commit it was built
from. The zip can be checked the same way. Any other result means the file did not come from this
project: do not run it. On Linux, see [Install on Linux]({% link linux.md %}) for the `.deb`.

## First start: "Windows protected your PC"

The executable is not code-signed, so Windows SmartScreen may block the first start. Click
**More info**, then **Run anyway**. If you prefer, [build it yourself]({% link building.md %}) from the source.

## The home screen

![Home screen]({{ '/images/home.jpg' | relative_url }})

| Button | What it does |
|---|---|
| **Lock a file** | Encrypts a copy of a file or folder, or creates a volume. See [Lock a file]({% link lock.md %}). |
| **Unlock a file** | Restores the original from a locked file, or opens a volume. See [Unlock a file]({% link unlock.md %}). |
| **Keys** | Create your key pair, check a public key, set up a security key. See [Public keys]({% link public-keys.md %}). |
| **Volumes** | The volumes open now: show, lock, change their keys (experimental). See [Volumes]({% link volumes.md %}). |
| **About** | Version, credits, the startup self test and (on Windows) the screen-capture setting. |

{: .tip }
Drop a file on the window to go straight to the right page: a `.locked` file opens **Unlock**, a `.cvol`
volume opens **Unlock** with **A volume** chosen, any other file or folder opens **Lock**.

### Advanced options

Every page has an **Advanced options** checkbox (top right; on the home screen, at the bottom). When it
is **off** (the default), ChaffVault uses one passphrase and safe defaults. When it is **on**, you can add
extra passwords, a keyfile, a security key, a decoy, shares and fake containers, and choose the ciphers,
key derivation, noise level and compression. See [Advanced options]({% link advanced.md %}).

{: .note }
Settings you change in Advanced mode are **ignored** when Advanced options is turned off. Nothing you
cannot see is ever applied.

## Removing ChaffVault

On Windows, delete `ChaffVault.exe` (and `chaffvault-cli.exe`). It writes nothing else to your computer:
no registry keys, no settings files. If you installed WinFsp for volumes, it is a separate program:
remove it from **Settings → Apps** if nothing else uses it.

On Linux: `sudo apt remove chaffvault`. Volumes opened by the app use folders under `~/ChaffVault`,
removed when they are locked.

{: .warning }
Deleting the program does not delete your locked files, and it does not affect them: any later version
of ChaffVault can open them. Keep your passphrases: without them, locked files cannot be opened by
anyone, including you.
