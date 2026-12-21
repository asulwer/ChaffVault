---
title: Lock a file
nav_order: 3
---

# Lock a file
{: .no_toc }

1. TOC
{:toc}

Locking creates a **new, encrypted copy** of a file. The original file is never modified or deleted.

![Lock a file]({{ '/images/lock.jpg' | relative_url }})

## Step 1: choose the file or folder

Under **1. What to lock**, keep **A file or folder** (choose **A volume (an encrypted drive)** to create a
volume instead: see [Volumes]({% link volumes.md %})). Click **File…** or **Folder…**, or drop a file or
folder on the window. Any file type and any size works.

A folder is locked as one file holding everything in it, subfolders included: names and contents, not
dates, owners or permissions. Links and shortcuts to other places (symbolic links, junctions) are skipped,
never followed; the line under the field says how many. The folder must not change while it is locked.
Every option works with folders: public keys, decoys, shares, hidden shares.

## Step 2: choose a passphrase

To lock the file for other people without sharing a passphrase, choose **Lock with: Public keys** instead
and add their public keys: see [Public keys]({% link public-keys.md %}).

Type a passphrase, or press:

* **Words**: seven random words, for example `conceal grimy alumni phantom lullaby retiree upstage`.
  About 90 bits of strength: easy to remember and to type, and far beyond guessing.
* **Random**: 20 random letters and digits (about 119 bits).

Turn on **Show** to see what you type. The message under the field tells you whether the passphrase is
strong enough. ChaffVault refuses to lock with a passphrase that is easy to guess (it requires an
estimated 75 bits, which six random words reach). See [Passphrases and keyfiles]({% link passphrases.md %}).

{: .warning }
**Write the passphrase down** and keep it somewhere safe. There is no recovery: a lost passphrase means
the file can never be opened, by anyone.

## Step 3: choose where to save

ChaffVault suggests the same folder and name with `.locked` added (for example `report.pdf.locked`).
You can type another name or click **Change…**.

* The name is **not stored** inside the locked file: you can rename locked files freely.
* If the file already exists, ChaffVault asks before replacing it.
* The expected size and the free space on the drive are shown. With the default settings the locked file
  is about **4 times** the original size (it contains a lot of noise; see
  [noise level]({% link advanced.md %}#noise-level)).

## Press Lock

A progress window shows what is happening and the remaining time. You can cancel at any moment; a
cancelled or failed operation never leaves a partial file behind, even if the computer crashes, and never
damages an existing file you chose to replace. While it runs, the data goes to a hidden temporary file
(`name.xxxxxxxx.partial`; on Linux `.name.xxxxxxxx.partial`) next to the output, which becomes the output only when it is complete.

When it is done, the summary shows the size, the encryption used and the noise level. **Open folder**
shows the new file in File Explorer (Windows) or your file manager (Linux).

## Good practice

* Keep the original only if you need it. ChaffVault does not delete it; deleting a file on an SSD may not
  erase it physically, so for sensitive files consider creating them inside an encrypted drive in the
  first place, such as a [volume]({% link volumes.md %}).
* Test once: unlock the locked file to a temporary place and check it before deleting the original.
* Keep a backup of important locked files. They are ordinary files: copy them anywhere, any name.
* Consider [fake containers]({% link fake-containers.md %}) and a [decoy]({% link decoy.md %}) if you
  may be forced to unlock.

## With Advanced options

Advanced mode adds extra passwords, a keyfile, a [security key]({% link hardware-key.md %}), a decoy file,
the cipher choice, the key derivation, the noise level and compression to this same page. See [Advanced options]({% link advanced.md %}).

![Lock with Advanced options]({{ '/images/lock-advanced.jpg' | relative_url }})

It also adds **Shares and fake containers**:

* **Write as shares**: the locked file is written as several files, any chosen number of
  which unlock it (with the passphrase); fewer reveal nothing. See [Shares]({% link shares.md %}). The
  shares can also be **hidden in pictures or sounds**: see [Hidden shares]({% link hidden-shares.md %}).
* **Fake containers**: files of pure noise, sized like the locked file and saved next to it, that nobody
  can tell apart from it. See [Fake containers]({% link fake-containers.md %}).

![Shares and fake containers]({{ '/images/lock-shares.jpg' | relative_url }})
