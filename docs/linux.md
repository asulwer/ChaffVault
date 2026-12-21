---
title: Install on Linux
nav_order: 2.5
---

# Install on Linux
{: .no_toc }

1. TOC
{:toc}

ChaffVault runs on **Debian 12 and later, Ubuntu 22.04 and later, Kubuntu**, and the distributions based on
them (Xubuntu, Linux Mint 21 and later…), on 64-bit PCs (amd64). It uses the same engine as the Windows
version: files locked on one open on the other.

## Install with APT (recommended)

The ChaffVault APT repository gives you the app and its updates together with the rest of the system
(`sudo apt upgrade`, or the Software Updater / Discover). Open a terminal and run:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
wget -qO- https://asulwer.github.io/ChaffVault/apt/chaffvault-archive-keyring.gpg | sudo tee /etc/apt/keyrings/chaffvault.gpg >/dev/null
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/chaffvault.gpg] https://asulwer.github.io/ChaffVault/apt stable main" | sudo tee /etc/apt/sources.list.d/chaffvault.list
sudo apt update
sudo apt install chaffvault
```

The first two lines install the key that signs the repository; APT then refuses any package that was
not signed with it. The `signed-by` option limits that key to this repository only. To check the key,
`gpg --show-keys /etc/apt/keyrings/chaffvault.gpg` must show the fingerprint

```
8FF5 B249 9486 36D8 44D4  4576 3478 B495 D288 CE19
```

(*ChaffVault APT repository*). The same fingerprint is in the project's
[README](https://github.com/asulwer/ChaffVault#install-on-linux), so a single compromised site cannot
substitute another key unnoticed.

## Install a single .deb

Download `chaffvault_<version>_amd64.deb` from the
[latest release](https://github.com/asulwer/ChaffVault/releases/latest) and install it:

```sh
sudo apt install ./chaffvault_*_amd64.deb
```

(or double-click it to open it in the Software app or Discover). A .deb installed this way is not updated
automatically: install the next one the same way, or use the APT repository.

Either way, the package also installs the command-line tool `chaffvault-cli` (`man chaffvault-cli`), and
pulls in `fuse3` for volumes.

To check that the file was built by this project's release workflow from the tagged source, with the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify chaffvault_*_amd64.deb --repo asulwer/ChaffVault
```

## Start ChaffVault

Find **ChaffVault** in the applications menu, or run `chaffvault` in a terminal. You can also right-click
a file in the file manager and choose *Open With → ChaffVault*: a `.locked` file opens on the Unlock page,
a `.cvol` volume on *Unlock a file → A volume*, any other file on the Lock page.

## Differences from Windows

* **Screen capture**: on Windows, ChaffVault hides its window from screenshots and screen sharing. Linux
  desktops (X11 and Wayland) give applications no way to do that, so the option is not shown.
* **Clipboard**: text ChaffVault copies is wiped after 30 seconds, but a clipboard manager (KDE's
  Klipper, GNOME clipboard extensions) may keep its own history. Disable the history, or clear it after
  copying a passphrase.
* **File dialogs** are the desktop's own: *kdialog* on KDE Plasma (Kubuntu), *zenity* elsewhere (both
  are installed on standard Ubuntu and Kubuntu systems).
* **Files ChaffVault creates** are readable by your user only (permissions `600`).
* **Crash safety**: output files are written to an unnamed temporary file that the system discards if
  locking fails or ChaffVault is killed, and replace the destination only when complete. On USB drives
  formatted FAT, exFAT or NTFS, a hidden `.name.xxxxxxxx.partial` file is used instead; it is deleted on
  failure or cancel, but can stay behind if ChaffVault is killed.
* **Volumes** (experimental) open as a folder, `~/ChaffVault/<name>`, through FUSE instead of as a drive
  letter. The folder is removed again when the volume is locked, and only you can use it. A volume on a
  partition or disk needs root: `sudo chaffvault-cli mount /dev/sdb1` (its folder still belongs to you).
  See [Volumes]({% link volumes.md %}).
* **Protection of the running program**: no core dumps, and other programs of your user cannot attach a
  debugger to ChaffVault or read its memory; keys stay in memory that is never swapped to disk.

## Uninstall

```sh
sudo apt remove chaffvault
```

To remove the APT repository too:

```sh
sudo rm /etc/apt/sources.list.d/chaffvault.list /etc/apt/keyrings/chaffvault.gpg
sudo apt update
```
