---
title: FAQ
nav_order: 14
---

# Frequently asked questions
{: .no_toc }

1. TOC
{:toc}

## I forgot my passphrase. Can it be recovered?

No. There is no back door, no reset and no recovery key: without the passphrase (and keyfile, if one was
used) the file cannot be opened by anyone. Keep passphrases in a safe place, for example a password
manager or on paper.

## Why is the locked file so much bigger than the original?

The encrypted data is hidden among random noise. With the default noise level (300%), a locked file is
about 4 times the original size. A lower size is not available, but higher noise levels make it bigger.
See [noise level]({% link advanced.md %}#noise-level).

## Is the original file deleted or changed?

No. Locking and unlocking always create a new file. The original and the locked file are never modified.

A [volume]({% link volumes.md %}) is different: it is a drive whose files you change in place, and making
one on a USB drive or partition encrypts it in place or erases it, as you choose.

## Can I rename locked files?

Yes. The name is not stored inside the file and has no effect on unlocking.

## Do I need to remember the cipher or noise level I used?

No. Only the passwords (and the keyfile, if any). Everything else is detected when unlocking.

## Unlocking says "wrong passwords or keyfile". What can I check?

See [If unlocking fails]({% link unlock.md %}#if-unlocking-fails).

## Why does Windows say "Windows protected your PC"?

The executable is not code-signed. Click **More info**, then **Run anyway**, or
[build it yourself]({% link building.md %}).

## Does ChaffVault send anything over the Internet?

No. It does not connect to the network.

## Does it install anything or leave traces?

It writes no registry keys and no settings files. [Volumes]({% link volumes.md %}) on Windows need
WinFsp, a driver installed separately (the app offers to run its installer, which comes in the zip); on
Linux a volume opens as a folder under `~/ChaffVault`, removed when it is locked. On Windows, its file dialogs also ask Windows not to
record the files you choose: they do not appear in Recent files, Quick access or the dialogs' history, and
the folder you last used is forgotten. Other traces are outside its control: see
[Weak points]({% link security.md %}#weak-points). On Linux, the desktop's file dialog (KDE or GNOME) may
remember recent folders.

## Can I work on my files without unlocking a copy each time?

Yes, with a [volume]({% link volumes.md %}) (experimental): an encrypted container that opens as a drive
on Windows (with WinFsp) or as a folder on Linux (FUSE). Save, open and edit files in it with any program;
lock it when you are done.

## How large can a file be?

There is no limit other than disk space. Files are processed piece by piece with constant memory.

## Can I lock a folder?

Yes: click **Folder…** on the Lock page, or drop the folder on the window. It is locked as one file and
comes back as a folder when unlocked. See [Lock a file]({% link lock.md %}).

## Can I use it from scripts?

Yes, with `chaffvault-cli`, which comes with the app on Windows and Linux. See
[Command line]({% link cli.md %}).

## Does it work on Linux or macOS?

**Linux: yes.** Debian 12 and later, Ubuntu 22.04 and later, and Kubuntu (64-bit) are supported, with a
`.deb` on every release and a signed APT repository for updates: see
[Install on Linux]({% link linux.md %}). Other distributions can [build it from source]({% link building.md %}#build-on-linux)
with CMake. It is the same engine and file format as on Windows: a file locked on one opens on the other.
Volumes open as a folder (FUSE) instead of a drive. The Linux app makes and opens volume files; folders
of small files and whole drives are made with [`chaffvault-cli`]({% link cli.md %}).

**macOS: no.** There is no macOS version.

## Is it safe?

It uses standard, well-reviewed algorithms with strong default settings, but it has not been audited by
an independent firm. Read [Security]({% link security.md %}) for what it protects against and what it
does not.
