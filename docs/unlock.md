---
title: Unlock a file
nav_order: 4
---

# Unlock a file
{: .no_toc }

1. TOC
{:toc}

Unlocking creates a **new, decrypted copy** of a locked file. The locked file is not modified.

![Unlock a file]({{ '/images/unlock.jpg' | relative_url }})

## Step 1: choose the locked file

Click **Browse…** or drop it on the window. The name does not matter: locked files can be renamed.

If the file was locked as [shares]({% link shares.md %}), choose **Shares of a locked file** and add at
least as many shares as were needed, in any order. If the shares were hidden in pictures or sounds, choose
**Shares hidden in pictures or sounds** and the folder that holds them (subfolders are searched too): see
[Hidden shares]({% link hidden-shares.md %}).

To open a volume, choose **A volume**: see [Volumes]({% link volumes.md %}).

## Step 2: type the passphrase

Type the passphrase used when locking.

* **Nothing else to remember**: the ciphers, the key derivation, the noise level and the file format are
  all detected automatically.
* **Extra passwords, a keyfile or a security key?** If the file was locked with passwords B, C, D, a
  keyfile or a security key, turn on **Advanced options** and enter them exactly as when locking (same
  "Use" boxes, same keyfile; tick **It also needs my security key**).
* **Opening a decoy?** Enter the decoy passwords instead, together with the same password D.
  See [Decoys]({% link decoy.md %}).
* **Locked for your public key?** Choose **Unlock with: My private key**, select your private key file and
  type its passphrase. See [Public keys]({% link public-keys.md %}).

## Step 3: choose where to save

ChaffVault suggests the original name: `report.pdf.locked` becomes `report.pdf`. If a file with that name
already exists, a number is added (`report (2).pdf`). You can type another name or click **Change…**.

A locked folder comes back as a folder with that name (`Photos.locked` becomes `Photos`), with everything
that was in it. If a file or folder with that name already exists, a number is added (`Photos (2)`):
nothing is merged into or replaces an existing folder. The folder is built under a temporary name next
to it and appears only when unlocking succeeds.

If the folder is synced by a cloud service (OneDrive, iCloud, Dropbox, Google Drive and others), an amber
note says so: the unlocked copy would be uploaded as soon as it is written. Choose a folder that is not
synced, such as one outside your OneDrive or Dropbox folder.

## Press Unlock

When it is done, the summary shows the size and what was detected (encryption, noise level, format).
**Open folder** shows the file in File Explorer (Windows) or your file manager (Linux).

{: .warning }
The unlocked copy is **not encrypted**. Delete it when you no longer need it, and remember that deleting
a file on an SSD or a synced/backed-up folder may not erase it everywhere.

## If unlocking fails

The message is always the same: *wrong passwords or keyfile, or not a locked container*. It is
deliberately the same for every cause, so it reveals nothing to someone trying to guess. Check, in order:

1. **The passphrase**: spaces, capital letters, the keyboard layout. Turn on **Show**.
2. **Advanced settings**: were passwords B, C, D, a keyfile or a security key used when locking? The "Use"
   boxes must match.
   A disabled password is not the same as an empty one.
3. **The keyfile**: it must be the exact same file, byte for byte. An edited, re-saved or re-encoded copy
   (for example a photo re-compressed by a messaging app) does not work.
4. **The right file**: a [fake container]({% link fake-containers.md %}) can never be unlocked; a decoy
   opens only with the decoy passwords. With shares, ChaffVault says so when they do not rebuild the
   locked file (too few, or from different locks).
5. **A newer version**: a file locked by a newer ChaffVault may use a format this version does not know.
   Update ChaffVault. See [Versions and compatibility]({% link versions.md %}).

If the encrypted content was damaged or modified, ChaffVault detects it and refuses to produce output (no
partial file is left behind).
