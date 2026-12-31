---
title: Volumes (experimental)
nav_order: 7.95
---

# Volumes (experimental)
{: .no_toc }

1. TOC
{:toc}

{: .warning }
> Volumes are **experimental**: their format may still change before they are declared stable. Keep
> other copies of what you put in a volume.

A **volume** is an encrypted container that opens as a **drive** (on Linux, as a folder). While it is
open, you use it like any other drive: save, open, rename and delete files with any program. Everything
written to it is encrypted before it reaches the disk. When you **lock** it, the drive (or folder)
disappears and nothing on it can be read without your passphrase.

Locking a file ([Lock](lock.html)) is best for sending or archiving one file or folder. A volume is better
for files you work on every day.

## What you need

* **Windows**: [WinFsp](https://winfsp.dev/rel/) (free), which lets a program show a drive. Its installer
  comes in the release zip: when you open a volume and WinFsp is missing, the app offers **Install
  WinFsp** (Windows asks for administrator rights, since WinFsp adds a driver). It also warns when the
  installed WinFsp is older than 2.2, whose driver fixes security flaws, and offers to update it. ChaffVault works without
  it; only opening volumes needs it.
* **Linux**: FUSE, from the `fuse3` package (the `.deb` installs it). A volume opens as a folder,
  `~/ChaffVault/<its name>` (`Volume` if it has no name; ` 2` is added if the folder is taken), removed
  again when it is locked; `mount` also takes a folder of your own.
* **macOS**: not yet. The format is the same everywhere: a volume made on Windows opens on Linux and the
  other way round.

## Where a volume can live

| Kind | What it is | Good for |
|---|---|---|
| **A file** | One file of the size you choose (16 MB or more), for example `Vault.cvol` | Most uses; easy to copy and back up |
| **A folder of small files** | Files of 8 MB with random names, in a folder | A folder that OneDrive, Dropbox or another cloud service syncs: only the files that changed are uploaded |
| **A whole drive** | A partition, such as a USB drive (`E:`; on Linux `/dev/sdb1`) | A USB drive that is only a vault |
| **A whole disk** | A disk with no partitions left (`disk2`; on Linux `/dev/sdb`) | A second disk or a USB drive; Windows shows no drive letter for it |

Every kind is filled with random data when created (unless you choose [Quick create](#quick-create)).
Nobody can tell how much of it is used, and nothing in it says that it is a ChaffVault volume: no header,
no name, no marker.

{: .warning }
> **Drives and disks are erased** when a volume is created on them, unless you keep a partition's files
> (below). Windows asks for administrator rights each time one is opened; on Linux, run the command-line
> tool as root (`sudo`). Afterwards the system sees a partition as unformatted and may offer to format
> it, or offers to initialize (create a partition table on) a disk: **never accept**. Formatting erases
> the volume. A whole-disk volume keeps a backup copy of its keys away from the end of the disk, so it
> still opens if the disk is initialized by mistake.

## Create a volume

In the app: **Home → Lock a file → A volume (an encrypted drive)**.

![Lock a volume]({{ '/images/lock-volume.jpg' | relative_url }})

1. Choose **A new file**, **A folder of small files** or **A drive or disk**, and where. For a drive
   holding files, choose **Keep its files** or **Erase it** (below).
2. For a file or a folder, choose the size. A volume does not grow: pick room for what you will keep.
3. Optionally give the drive a name.
4. **Lock with**: the same choices as for a file. A passphrase (7 random words: press **Words**); with
   **Advanced options**, passwords **B, C and D**, a **keyfile** and a **security key** (and a backup
   key that can open it too), all of them needed to unlock. Also the ciphers, a stronger key
   derivation and a **decoy** ([below](#deniable-volumes-a-decoy)).
5. Keep **Make a recovery key** ticked: 12 words, shown once, that open the volume on their own if the
   passphrase is lost. Write them down and keep them apart from the volume. **Copy recovery key** puts
   them on the clipboard for a password manager (cleared after 30 seconds).
6. Press **Lock**. The space is filled with random data first. For a large drive this takes as long as
   writing all of it: about 3 hours for a 512 GB flash drive that writes 47 MB a second. It happens only
   once, and [Quick create](#quick-create) leaves it out.

On Linux the app creates a volume file. A folder of small files, a partition or a disk is created with
the [command-line tool](cli.html#volumes-experimental): `create-volume FOLDER --size 2G --split`,
`sudo chaffvault-cli create-volume /dev/sdb1 --erase`.

### Quick create

For a drive or a disk that you erase, **Advanced options** has **Quick create** (`--erase --quick` with the
command-line tool). It overwrites only the places where the old file system kept its headers, not the whole
drive, so it takes seconds instead of hours. What you put in the volume is encrypted in the same way. The
difference is what is around it:

* **Files that were on the drive before may be recovered** with special tools, until new data replaces them.
* Someone who examines the drive can see how much of the volume was used, and that the used part looks
  random.

Choose it for a new drive, or one that never held anything private. To overwrite the rest later, use
[Change the volume key](#change-the-volume-key): the drive stays usable meanwhile, and it can be stopped and
goes on the next time. It is not available with a decoy, which depends on the random data, nor when keeping a
drive's files.

### Deniable volumes (a decoy)

With **Advanced options**, tick **Hide this volume behind a decoy volume** and give the decoy its own
passphrase (and passwords B, C). The volume then holds two volumes in the same space:

* your passwords (and keyfile, security key, recovery key) open the **hidden volume**, the real one;
* the decoy's passwords open only the **decoy**. Put believable files in it, and use it now and then.

If you are forced to unlock, give the decoy's passwords: the decoy opens as an ordinary volume, and
nothing in it shows that a hidden volume exists. Both are opened the usual way, on the Unlock page:
the passwords decide which one opens.

**Copies taken at different times.** A hidden volume elsewhere (VeraCrypt's) can be found by comparing
two copies of the drive: blocks the decoy does not use have changed. Here, while either volume is open,
the volume writes random **chaff** every 5 seconds, in a sweep through its space, and the hidden
volume's changes travel inside it: two copies differ in the same way whether or not a hidden volume
exists or was used. **Chaff** (Low, Medium, High) sets how much: more carries hidden changes faster, but
writes more to the drive (the page shows both). The chaff slows down the longer the volume stays open:
the chosen amount for the first 5 minutes, then a half, a quarter, and an eighth from 15 minutes on (never
less than 128 KB, so every 5 seconds has room for a small hidden change), in
every session alike. Copy files into the hidden volume soon after opening it. What stays visible is
that the volume was made in this mode.

**The safe limit.** While the decoy is open on its own, its sweep moves towards the hidden volume's data
(the hidden volume keeps its data out of the way, but only while it is open). The page shows how long
the decoy can be used on its own before the sweep can reach hidden data: the sweep may cover a fifth of
the volume's space, so a larger volume or less chaff gives more time (at Medium, about 80 minutes for a
1 GB volume, about 6 days for 64 GB; very little for a volume of less than 100 MB). A deniable volume
needs at least 16 MB at Low, 41 MB at Medium and 161 MB at High. Opening the hidden volume
resets it (keep it open for a few minutes; it says how long). When the hidden volume opens it tells you
how much of the limit was used; past the limit, some hidden files can be lost.

**Keep the decoy believable without using up the limit.** While the hidden volume is open, **Show the
decoy** (next to it on the Volumes page, or `mount --with-decoy`) opens the decoy as a second drive.
Changes made to it there travel in the same chaff as the hidden volume's, so they use none of the safe
limit: update the decoy's files this way rather than by opening the decoy on its own.

Limits: writing to the hidden volume is slow (Medium: about 150 KB a second for the first 5 minutes open,
an eighth of that after 15; large hidden changes are saved over several cycles, each the same size as
any other), so it suits documents
rather than videos; the hidden volume and the decoy share about four fifths of the space; a drive's
files cannot be kept (choose **Erase it**). The hidden volume's keys (Keys, while it is open) work as
for any volume: passphrases, recovery keys, public keys and shares added there open only the hidden
volume, and the decoy cannot see them. Each takes two of the 48 key slots (a public key four), and the
decoy, which does not know they exist, may overwrite one copy when it adds keys of its own.

### Keep a drive's files (encrypt it in place)

For a USB drive or partition that already holds files, choose **Keep its files** (instead of **Erase it**).
This is on Windows only for now; on Linux a partition is always erased. A volume is a file system of its own, so the files cannot be encrypted where they lie: ChaffVault moves
them.

1. They are copied into a **temporary volume** on this computer, encrypted with the same passphrase:
   they are never written anywhere unencrypted. Choose its folder (**Temporary copy in**, on another
   drive); it needs about as much free space as the files.
2. The temporary volume is checked, and ChaffVault checks that nothing changed on the drive meanwhile.
3. The drive is erased and becomes the volume, the files are copied back, and every one of them is
   compared with what was read from the drive. The whole volume is checked.
4. The temporary volume is deleted.

Close every program and window using the drive first, and do not unplug it until it is done. If anything
fails before the drive is erased, nothing changed on it. If something fails after, the files are safe in the
temporary volume: it opens like any volume (**Unlock → A volume**) with the same passphrase. Links
(shortcuts to other places) cannot go into a volume: ChaffVault lists them and changes nothing until they
are moved. A whole disk is always erased.

## Open and lock

**Open a volume**: **Home → Unlock a file → A volume**. Choose the volume (a file, the folder of a split
volume, or, on Windows, a drive), then what opens it: **the passphrase** (with passwords B, C, D, keyfile
and security key under **Advanced options**, as it was locked), the **recovery key**, **your private
key** (if the volume was shared with your public key), or **shares**. Press **Unlock**: the drive
appears (on Linux, the folder `~/ChaffVault/<its name>`), the file manager opens it, and the app shows
the **Volumes** page, which lists the volumes open now. On Linux, a volume on a partition or disk is
opened with the command-line tool: `sudo chaffvault-cli mount /dev/sdb1`.

![Unlock a volume]({{ '/images/unlock-volume.jpg' | relative_url }})

* **Drive letter** (Windows): the next free letter, or one you choose.
* **Read-only**: files can be read and copied, but nothing can be changed.
* **Check for damage** reads every part of the volume and checks it, without changing anything.

![The Volumes page with one volume open]({{ '/images/volumes.jpg' | relative_url }})

**Lock** (Volumes page, under *Open now*) removes the drive. If programs still have files open on it, ChaffVault lists
them first: save and close them, or lock anyway. Quitting ChaffVault locks every open volume, and so does
logging off or shutting down Windows.

Changes are saved every few seconds, when a program asks for its data to be saved, and when you lock. A
power cut or a crash loses at most the last few seconds; the volume itself always stays intact.

## Passphrases, recovery keys, public keys and shares

Press **Keys** next to an open volume. Up to 48 ways to open it, each enough on its own:

![The keys of an open volume]({{ '/images/volume-keys.jpg' | relative_url }})

* **Change the passphrase**: the new one is added first, then the current one removed. With **Advanced
  options**, "passphrase" means the whole set: passwords B, C, D, keyfile and security key.
* **Add a passphrase**: for a second person, or a spare.
* **New recovery key**: 12 new words, shown once.
* **Add a public key**: the owner of that public key opens the volume with their private key file. Share
  a volume without sharing a passphrase (see [Public keys](public-keys.html)). Compare the six words with
  the owner's first.
* **Make shares**: any *k* of *n* share files open the volume, for example any 2 of 3 kept by different
  people. Fewer reveal nothing (see [Shares](shares.html)).
* **Remove one**: a passphrase, a recovery key, a public key or a set of shares. The last way in cannot be
  removed.
* **Change the volume key**: see below.

Changing these is immediate: the files are not encrypted again.

{: .note }
> A **copy** of the volume made before a change still opens with the keys it had then. Removing a
> passphrase does not protect old copies or backups.

### Change the volume key

Every passphrase, recovery key, public key or set of shares opens the same **volume key**, which
encrypts everything. Removing a way in removes its key slot, but someone who had it, kept an old copy
of the volume's header, or took the volume key from the memory of a computer while the volume was open
could still read the volume as it is today. **Change the volume key** (Keys) ends that:

* A new volume key is made, and only the passphrase you enter (with its keyfile and security key, and a
  backup key if you add one) and, if you choose, a **new recovery key** open the volume. Add other
  passphrases, public keys and shares again afterwards.
* Every block is then moved to the new key, and the **free space is overwritten** with random data, so
  nothing the old key sealed is left in the volume (deleted files included).
* It takes about as long as copying the volume's files. The drive stays usable meanwhile. It can be
  stopped at any time (or interrupted by a crash): it goes on the next time.
* You can change the ciphers at the same time (with **Advanced options**, or `rekey-volume --ciphers`).
* **Deniable volumes**: the key is changed from the hidden volume (opened with the decoy's passwords,
  it is refused), and only the hidden volume's key changes: the decoy, which never changes its key, shows
  no trace of it. The hidden files move to the new key inside the chaff, and there is no separate pass
  over the free space (it would show in copies taken before and after); old blocks there are overwritten
  as the chaff goes round.

Copies of the volume (or of its file) made before still open with the old keys: delete them.

## Cloud folders

Create the volume as **a folder of small files** inside the folder your cloud service syncs. The service
sees only files of 8 MB with random names and random-looking contents, and uploads only those that
change.

* Open the volume on **one computer at a time**, and let the service finish syncing before opening it
  elsewhere: files uploaded at different moments can mix two states of the volume. ChaffVault notices
  (every part is checked) but cannot repair it.
* Do not edit, rename or delete the files in that folder yourself.

## How it is built

* Every 4 KB block is encrypted with the same cascade of ciphers as files (by default AES-256, Serpent-256
  and XChaCha20), with a new random nonce each time it is written.
* Every block is checked twice, as files are: by HMAC-SHA512 and by keyed BLAKE2b, two unrelated MACs, so a
  forgery would have to break both. The tags of each block are kept in the block that points to it, up to
  a root record (a Merkle tree). A changed, moved or replaced block is detected when it is read, and
  **wrong data is never returned**. The root records and key slots carry both MACs too.
* Nothing is overwritten in place: changes go to free space and become visible all at once (copy-on-write),
  which is why a crash leaves the volume intact.
* The keys are made with Argon2id (256 MiB, or 1 GiB with Advanced options), as for files. The key slots
  and two copies of the header look like random data.
* Only you can open files on the drive while it is open (on Windows, also the system account; on Linux,
  only you, also when it was opened with `sudo`). On Windows, decrypted data is removed from the file
  cache when a file is closed.

## Limits

* Experimental (see the top of this page).
* On Linux, names ignore case as on Windows (`Notes.txt` and `notes.txt` are one file), so a volume
  opens the same everywhere. Files belong to you (the user who opened it, also with `sudo`); other
  owners and groups are not kept. A volume on a partition or disk (`/dev/sdb1`, `/dev/sdb`) needs root
  to open (`sudo chaffvault-cli mount /dev/sdb1`); its folder still belongs to you.
* Shortcuts and symbolic links made on other systems show as small files; Windows' alternate data
  streams, permissions (ACLs) and extended attributes are not kept. On Linux, permission bits (rwx) and
  symbolic links are kept; owners, groups and extended attributes are not.
* A deleted file's blocks are not overwritten at once on the disk below (an SSD may keep old copies of
  any data anyway); they are encrypted like everything else.
* A deleted file stays readable under the volume key until its blocks are reused; [changing the volume
  key](#change-the-volume-key) overwrites all free space.
* Deniable volumes: see [their limits](#deniable-volumes-a-decoy).

## Command line

`chaffvault-cli` creates, opens and checks volumes too (`create-volume`, `mount`, `check-volume`,
`list-drives`, `add-public-key`, `add-shares`...): see [Command line](cli.html#volumes-experimental).

## Credits

Volumes use **WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos**
([github.com/winfsp/winfsp](https://github.com/winfsp/winfsp)), under its free and open source software
exception, to appear as drives on Windows; the release zip includes its unmodified installer. On Linux
they use [FUSE](https://github.com/libfuse/libfuse) (libfuse 3, LGPL 2.1) from the distribution.
