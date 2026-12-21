---
title: Hidden shares
nav_order: 7.6
---

# Hidden shares
{: .no_toc }

1. TOC
{:toc}

When a file is locked as [shares]({% link shares.md %}), ChaffVault can hide each share inside a copy
of one of your **photos** (PNG or BMP) or **recordings** (WAV). The copies look and sound the same as the
originals, and nothing in them shows that they hold anything: no extra file, no marker, no header. Any
chosen number of them, with the passphrase, unlock the file; fewer reveal nothing.

Example: lock a file as 5 shares, any 3 needed, hidden in 5 holiday photos. Keep the photos among
hundreds of others, in different places. To unlock, choose a folder holding at least 3 of them: ChaffVault
finds the shares by itself, whatever the files are called and whatever else is in the folder.

## Lock into pictures or sounds

1. Put the pictures or sounds to use in one folder: PNG or BMP photos, or WAV recordings (see
   [Choosing the files](#choosing-the-files)).
2. On the **Lock a file** page, turn on **Advanced options**, tick **Write as shares**, and choose the
   number of **Shares** and how many are **Needed**.
3. Tick **Hide the shares in pictures or sounds** and **Browse** to the folder (only when locking with a
   passphrase: password D, or the passphrase, is what finds the shares). ChaffVault says how many usable
   files it found, how large each share is and whether the files are large enough.
4. Under **Save the pictures and sounds in**, choose another, preferably empty, folder. Copies of the
   chosen files, each holding one share, are written there under their original names, with the
   original's modification date. The originals are never changed.
5. Press **Lock**.
6. **Delete the originals**, or keep them where nobody can compare them with the copies (see
   [Limits](#limits)).

The largest files are used first. A file that cannot be used (damaged, or too flat, such as a drawing, a
screenshot or silence) is skipped and the next one is used.

{: .warning }
**Write down how many shares are needed**, and keep the copies **exactly as they are**: converting,
resizing, editing or re-saving a picture or sound erases what it hides.

## Unlock from pictures or sounds

1. On the **Unlock a file** page, choose **Shares hidden in pictures or sounds**.
2. **Browse** to a folder holding at least as many of the copies as were needed. Subfolders are searched
   too, and other files may be there: only the shares are used. The copies may have been renamed.
3. Type the passphrase (and the passwords used when locking), choose where to save and press **Unlock**.

ChaffVault stops looking as soon as it has found enough shares. If it finds none, or too few, it says how
many it found and creates nothing.

## Choosing the files

* **Your own photos or recordings, never shared.** If the original of a copy exists anywhere (online, in a
  backup, on someone else's phone), comparing the two shows exactly which pixels or samples changed.
* **Lossless formats only**: PNG (8 or 16 bits per channel, not interlaced, no palette), BMP (24 or 32
  bits, uncompressed) and WAV (PCM, 8, 16 or 24 bits). JPEG, MP3 and other compressed formats cannot be
  used: their compression would destroy the shares. A camera photo can be converted to PNG first.
* **Photos with texture and recordings with sound.** Changes hide in detail and noise. Drawings,
  screenshots, and recordings with long silences are refused.
* **Large enough.** At most one bit is hidden for every 4 samples (a sample is one colour of one pixel, or
  one channel of one sound sample). A 12-megapixel photo holds about 1.1 MB, one minute of CD-quality WAV
  about 165 KB. Each share is the locked data divided by the number needed, so a 3 MB file locked as
  "any 3 of 5" needs 5 files that can each hold about 1 MB. Noise is not added: the pictures take its
  place. Text and documents are compressed first, so they often need much less.

## Limits

* **Copies must stay unchanged.** Messengers, social networks, photo libraries that "optimize storage" and
  many cloud photo services re-compress pictures, which erases the shares. Copy the files as files (USB
  stick, email attachment, a cloud drive that keeps files as they are).
* **Originals give it away.** Keep originals and copies apart, or delete the originals.
* **Not proven undetectable.** The changes are small (±1 on one sample in about eight) and spread at
  pseudo-random places, which defeats simple statistical tests. Specialised steganalysis on many samples
  can still flag pictures as "possibly modified", without being able to read anything. Using large files,
  so each holds only a small share of its capacity, makes that harder.
* **Password D finds the shares.** The places where a share hides, and its encryption, come from password
  D alone (or the passphrase, when D is not used), through an Argon2id derivation. Without it the shares
  cannot even be found. With D but not the other passwords, the shares can be found, not opened.
* **In the app only.** The command-line tool cannot hide or find shares, and fake containers are not
  made with hidden shares.
* **Newer files.** Hidden shares need a version of ChaffVault released after 2026.12.06.3 to unlock.

## How it works

1. The file is locked as a *lean* container: the same encryption, authentication and key derivation as
   every locked file, without the noise layer (the pictures take its place).
2. The container is split by **information dispersal** (Rabin's scheme over GF(2^8)): any *needed* pieces
   rebuild it, and each piece is the container's size divided by *needed*. Because the container is
   encrypted first, fewer pieces reveal nothing readable.
3. Each piece is hidden in one file. A keyed pseudo-random permutation, derived from password D and the
   file's number of samples, gives the sample used by each bit. A sample whose lowest bit does not match is
   moved by +1 or −1 at random (*LSB matching*, much harder to detect than overwriting the bit).
4. What is hidden is a random nonce, then a 48-byte encrypted header (which lock, which piece, sizes and a
   keyed check), then the encrypted piece. Damaged or foreign pieces fail the check and are ignored.

See [Design and threat model]({% link design.md %}#hidden-shares) for the details.
