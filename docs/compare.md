---
title: Comparison with other tools
nav_order: 11
---

# Comparison with other tools
{: .no_toc }

ChaffVault is not the right tool for every job. This page compares it, as fairly as possible, with
popular alternatives. Corrections are welcome through
[GitHub issues](https://github.com/asulwer/ChaffVault/issues).

1. TOC
{:toc}

## At a glance

| | ChaffVault | VeraCrypt | 7-Zip (AES-256) | age | Cryptomator |
|---|---|---|---|---|---|
| **What it protects** | Individual files and folders; volumes (experimental) that open as a drive | Volumes (container file or disk, mounted as a drive) | Archives | Individual files | Folders synced to the cloud |
| **Locked data recognizable?** | No: no header, random-looking, any size | No signature, but a fixed-size container | Yes (7z signature; file names visible unless "encrypt file names") | Yes (text header) | Yes (vault structure) |
| **Deniable hidden data** | Yes (decoy file, decoy volume) | Yes (hidden volumes) | No | No | No |
| **Key derivation** | Argon2id (default), Argon2id 1 GiB or scrypt | PBKDF2 (default), Argon2id optional in recent versions | Iterated SHA-256 | scrypt (passphrases) | scrypt |
| **Authenticated encryption** | Yes (HMAC-SHA512 and BLAKE2b) | Integrity not authenticated (disk-style encryption) | No (CRC only) | Yes | Yes |
| **Multiple ciphers** | 1–3 cascade, user choice | Cascades available | AES only | ChaCha20-Poly1305 | AES |
| **Public keys / sharing** | Yes (X25519 + ML-KEM-768, post-quantum hybrid) | No (passwords, keyfiles) | No | Yes (X25519, SSH keys; ML-KEM in recent versions) | No |
| **Independent audit** | **No** | Yes | No | — | Yes |
| **Platforms** | Windows, Linux | Windows, macOS, Linux | Windows (+ console versions elsewhere) | All (command line) | All, including mobile |
| **Size overhead** | ~4× and more (noise), of the compressed size | Container preallocated | Usually smaller (compression) | Tiny | Small |
| **Secret sharing (k of n)** | Yes (locked file as shares) | No | No | No | No |
| **Steganography** | Yes (shares hidden in PNG, BMP, WAV) | No | No | No | No |
| **Installation** | None on Windows (portable exe; volumes need WinFsp); `.deb` or APT on Linux | Installer + driver (admin rights to mount) | Installer | Single binary | Installer / app |

## When to choose ChaffVault

* You want **one locked file** that does not look like an encrypted file, with no header and no
  recognizable size.
* You may be **forced to reveal a password** and want a believable decoy inside the same file.
* You want **strong defaults without choices**: memory-hard Argon2id, three ciphers, authentication.
* You need **no installation and no admin rights**: a single portable executable (volumes need WinFsp,
  which needs admin rights to install).

## When to choose something else

* **You need a mature encrypted volume** to work on files in place: ChaffVault's volumes are
  experimental. **VeraCrypt**, or **Cryptomator** for cloud folders, are the established choices.
* **You need macOS or mobile access**: ChaffVault runs on Windows and Linux only.
* **You need a small, scriptable public-key tool with tiny output**: use **age** (or OpenPGP).
* **Size matters**: ChaffVault's noise makes locked files at least ~4× larger (of the compressed size, for
  data that compresses). **age** adds almost nothing.
* **You need an audited tool**: VeraCrypt and Cryptomator have had independent security audits;
  ChaffVault has not.

## Notes

* **Recognizability matters for deniability.** A file that is obviously encrypted invites the question
  "what is the password?". ChaffVault containers and [fake containers]({% link fake-containers.md %}) look
  like random data; VeraCrypt containers also have no signature.
* **Compression before encryption.** ChaffVault compresses data that compresses (text, documents,
  databases) before locking it, and stores already compressed data (photos, videos, archives) as it is. A
  folder is locked as one file, compressed the same way.
* **Combining tools** is possible: for example, keep ChaffVault-locked files inside a VeraCrypt volume or
  a Cryptomator vault.

See also: [Security]({% link security.md %}) · [Design and threat model]({% link design.md %})
