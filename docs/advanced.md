---
title: Advanced options
nav_order: 8
---

# Advanced options
{: .no_toc }

1. TOC
{:toc}

Tick **Advanced options** (top right of every page, at the bottom of the home screen) to show the
settings below. When it is off,
ChaffVault uses the defaults shown here and ignores anything changed in Advanced mode.

| Setting | Default |
|---|---|
| Passwords | Password A only |
| Keyfile | None |
| Security key | None |
| Decoy | None |
| Encryption | AES-256 + Serpent-256 + XChaCha20 |
| Key derivation | Argon2id |
| Noise | 300% |
| Compression | On (only when it makes the locked file smaller) |
| Shares | Off (one locked file) |
| Fake containers | None |

Unlocking detects the encryption, key derivation and noise level automatically. Only the passwords, the
keyfile and the security key (if one was required) must be provided.

With **Lock with: Public keys**, there is no decoy and no key derivation choice: each person's private
key protects the file.

## Extra passwords and keyfile

See [Passphrases and keyfiles]({% link passphrases.md %}).

## Security key

**Also require my security key**: a YubiKey or another FIDO2 key is needed as well as the passphrase.
See [Security keys]({% link hardware-key.md %}).

## Decoy

See [Decoys]({% link decoy.md %}).

## Encryption (cipher layers)

The file is encrypted by a **cascade** of 1 to 3 ciphers, one per layer, each with its own independent
key. With several layers, the data stays safe unless **every** chosen cipher is broken.

| Cipher | Design |
|---|---|
| AES-256 | SPN, counter mode (the worldwide standard) |
| Serpent-256 | SPN, counter mode (very conservative AES finalist) |
| Twofish-256 | Feistel, counter mode (AES finalist) |
| Camellia-256 | Feistel, counter mode (ISO/NESSIE/CRYPTREC standard) |
| ARIA-256 | SPN, counter mode (Korean standard) |
| CAST-256 | Feistel, counter mode (AES candidate) |
| XChaCha20 | ARX stream cipher (modern, fast) |
| XSalsa20 | ARX stream cipher |
| Threefish-512 | ARX, counter mode (the block cipher of Skein, SHA-3 finalist; 512-bit key and block) |
| LEA-256 | ARX, counter mode (Korean standard, ISO/IEC 29192-2) |
| Kalyna-256/512 | SPN, counter mode (Ukrainian standard DSTU 7624; 256-bit block, 512-bit key) |

* Layer 1 is required; layers 2 and 3 can be set to **(none)**.
* A cipher can be used only once (ciphers already used in another layer are greyed out).
* Mixing different designs (for example an SPN, a Feistel and an ARX cipher) gives the most independence.
* The choice does not need to be remembered: it is stored inside the locked file, hidden and authenticated.
* Every cipher offered has a key of at least 256 bits, a block of at least 128 bits and no known practical
  attack. As each layer has its own key, adding a cipher to the cascade never weakens it.
* Threefish-512, LEA-256 and Kalyna-256/512 arrived in a later version: files that use them need that
  version or later to unlock.

Whatever the choice, every locked file is also authenticated with HMAC-SHA512 and BLAKE2b: any modification is detected.

## Key derivation

The passwords and keyfile are turned into keys by a deliberately slow, memory-hungry function, which makes
every guess expensive for an attacker.

| Option | Cost per derivation | Notes |
|---|---|---|
| **Argon2id** (recommended) | 256 MiB of memory, 4 passes | Winner of the Password Hashing Competition, RFC 9106 |
| Argon2id 1 GiB (stronger) | 1 GiB of memory, 3 passes | About 4× the cost per guess; needs 1 GiB of free memory to lock **and to unlock** |
| scrypt | 128 MiB of memory | Older, widely used |

**Argon2id 1 GiB** makes every passphrase guess several times more expensive for an attacker. The price:
locking and unlocking take a second or two longer, and every computer that opens the file needs 1 GiB of
free memory. It is worth it for a passphrase you cannot make longer. A long generated passphrase is
already far beyond guessing with the default.

When unlocking, ChaffVault tries the default first and the 1 GiB setting last, so files locked with the
default open just as fast as before. If a computer does not have the memory, ChaffVault says so instead
of reporting a wrong passphrase.

## Noise level

The encrypted data is scattered among random noise inside fixed blocks of 960 bytes. More noise means
more possible hiding places in each block (and room for a decoy), but a larger locked file.

| Noise | Data bytes per block | Locked file size | Hiding places per block |
|---|---|---|---|
| **300%** (default) | 240 | about 4× | 3 |
| 400% | 192 | about 5× | 4 |
| 500% | 160 | about 6× | 5 |
| 900% | 96 | about 10× | 9 |
| 1100% | 80 | about 12× | 11 |
| 1400% | 64 | about 15× | 14 |
| 1900% | 48 | about 20× | 19 |
| 2900% | 32 | about 30× | 29 |
| 5900% | 16 | about 60× | 59 |

The noise level does not change the strength of the encryption. It changes how much the data is
"diluted" and how much room there is for a decoy. Unlocking finds the level automatically.

Example: a 10 MB file becomes about 40 MB at 300% and about 100 MB at 900%.

## Compression

**Compress** (on by default, next to the noise level) compresses the file with DEFLATE before it is encrypted, when
that makes the locked file smaller. Text, documents, spreadsheets and databases often shrink to a fraction
of their size, and the locked file shrinks with them. Photos, videos and archives are already compressed:
ChaffVault notices it (on the first 8 MiB) and stores them as they are.

Locking a file that compresses reads it twice: once to measure the compressed size, once to lock. Unlocking
detects compression by itself. A decoy is compressed the same way, separately.

Compression needs container format 4 or later. Files locked by earlier versions are never compressed.

## Shares and fake containers

* **Write as shares**, with the number of **Shares** (2 to 16) and how many are **Needed**:
  see [Shares]({% link shares.md %}).
* **Hide the shares in pictures or sounds** (with shares): each share goes into a copy of a photo or a
  recording from a folder you choose; the noise level is then not used. See
  [Hidden shares]({% link hidden-shares.md %}).
* **Fake containers** (0 to 10): noise files sized like the locked file, saved next to it: see
  [Fake containers]({% link fake-containers.md %}).

## Volumes

When locking a [volume]({% link volumes.md %}) (experimental), Advanced options adds:

* **Decoy (optional)**: **Hide this volume behind a decoy volume**, with the decoy's own passwords and
  the **Chaff** level (Low, **Medium**, the default, or High): how much random data is written every 5
  seconds while the volume is open. See [Deniable volumes]({% link volumes.md %}#deniable-volumes-a-decoy).
* **Quick create**, when erasing a drive or disk: seconds instead of hours, without overwriting what was on
  it. See [Quick create]({% link volumes.md %}#quick-create).
* **Encryption**: the cipher layers, as for files, and the key derivation: **Argon2id** (default) or
  **Argon2id 1 GiB**. There is no scrypt and no noise level for volumes.
