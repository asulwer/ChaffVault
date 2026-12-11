---
title: Home
nav_order: 1
permalink: /
---

# ChaffVault

Layered file encryption hidden in noise, with deniable decoys.
{: .fs-6 .fw-300 }

[Download for Windows](https://github.com/asulwer/ChaffVault/releases/latest){: .btn .btn-primary .fs-5 .mb-4 .mb-md-0 .mr-2 }
[Install on Linux]({% link linux.md %}){: .btn .btn-primary .fs-5 .mb-4 .mb-md-0 .mr-2 }
[Get started]({% link getting-started.md %}){: .btn .fs-5 .mb-4 .mb-md-0 }

---

ChaffVault locks a copy of any file with a passphrase. The locked file has no header, no name and no
visible structure: it looks like random bytes. You can hide a second, harmless **decoy** file in the
same locked file, create **fake containers** that nobody can tell apart from real ones, and write the
locked file as **shares**, any few of which unlock it.

![ChaffVault home screen]({{ '/images/home.jpg' | relative_url }})

## What it does

* **Lock a file**: choose a file, type or generate a passphrase, save. Your original is never changed.
* **Unlock a file**: choose the locked file, type the passphrase. Everything else is detected.
* **Optionally, while locking**: hide a decoy, write the locked file as shares, create fake containers.

## Why it is different

* **Strong by default**: the passphrase goes through Argon2id (256 MiB of memory per guess), then the
  file is encrypted by three independent ciphers (AES-256, Serpent-256, XChaCha20) and authenticated.
* **Hidden in noise**: encrypted data is shuffled and scattered among random noise; the result passes
  randomness tests like pure noise.
* **Deniable**: a decoy file can live in the same container, opened by different passwords.
* **Any size**: files are streamed with constant memory, with no size limit.
* **Easy**: one passphrase is enough; a button generates six memorable random words.
* **Portable**: a single executable, no installation, no registry keys, no settings files.

## Where to go next

| I want to… | Read |
|---|---|
| Download and run it | [Getting started]({% link getting-started.md %}) |
| Install it on Debian, Ubuntu or Kubuntu | [Install on Linux]({% link linux.md %}) |
| Lock my first file | [Lock a file]({% link lock.md %}) |
| Open a locked file | [Unlock a file]({% link unlock.md %}) |
| Choose a good passphrase, use extra passwords or a keyfile | [Passphrases and keyfiles]({% link passphrases.md %}) |
| Hide a decoy | [Decoys]({% link decoy.md %}) |
| Make fake containers | [Fake containers]({% link fake-containers.md %}) |
| Lock a file as shares (any k of n unlock it) | [Shares]({% link shares.md %}) |
| Hide the shares in my photos or recordings | [Hidden shares]({% link hidden-shares.md %}) |
| Lock a file for someone without sharing a passphrase | [Public keys]({% link public-keys.md %}) |
| Require a security key (YubiKey...) to unlock | [Security keys]({% link hardware-key.md %}) |
| Lock and unlock from a terminal or a script | [Command line]({% link cli.md %}) |
| Pick ciphers, key derivation, noise | [Advanced options]({% link advanced.md %}) |
| Understand the protection and its limits | [Security]({% link security.md %}) |
| Review the cryptography in detail | [Design and threat model]({% link design.md %}) |
| Compare it with VeraCrypt, 7-Zip, age, Cryptomator | [Comparison]({% link compare.md %}) |
| Know whether old files still open | [Versions and compatibility]({% link versions.md %}) |
| Build it myself | [Building from source]({% link building.md %}) |
