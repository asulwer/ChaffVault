---
title: Security keys
nav_order: 7.8
---

# Security keys
{: .no_toc }

1. TOC
{:toc}

A **FIDO2 security key** (YubiKey 5, Nitrokey 3, SoloKey, Google Titan and others) can be required, with
the passphrase, to open a locked file or a private key. It works like a [keyfile]({% link passphrases.md %}#keyfile-advanced-options)
that cannot be copied: the key keeps its secret on its own chip and never gives it out. Without the key
plugged in, its PIN and a touch, the file does not open, even with the right passphrase.

Nothing about the key is written in the locked file: like every ChaffVault file, it looks like random bytes.

## Set up the key once

On the **Keys** page, section *4. Security key*, press **Set up a security key…**. Windows (or, on Linux,
the PIN field) asks for the key's **PIN** (Windows offers to create one if the key has none) and to
**touch** the key. ChaffVault keeps one entry on the key: one of its passkey slots, named *ChaffVault*.

**Test it** asks the key for its answer, to check that it is set up and works.

{: .warning }
Setting up the same key again **replaces** its ChaffVault entry, and so does resetting the key: the files
locked with the old entry can no longer be opened.

## Use it

* **Lock a file:** turn on *Advanced options* and tick **Security key: Also require my security key**,
  under the keyfile. It can be combined with a keyfile; then both are needed.
* **Unlock it:** turn on *Advanced options* and tick **It also needs my security key**.
* **Private key:** on the Keys page, tick **Also require my security key** when creating your keys. Then
  tick **It also needs my security key** under your private key on the Unlock page (*Unlock with: My
  private key*) and in *Your public key again*.
* **Volume:** when creating a [volume]({% link volumes.md %}), or adding a passphrase to one, tick the
  security key under *Advanced options*, as for a file. A backup key works the same way.

Windows shows its own window to insert the key, enter the PIN and touch it. On Linux, ChaffVault asks for
the PIN, then shows *Touch your security key*.

The [command-line tool]({% link cli.md %}#security-keys) works with the same keys: `--security-key`,
`--backup-key`, `key-setup` and `key-test`.

## Backup key

A file can be locked so that **either of two security keys** opens it: if one is lost or breaks, the other
still works.

1. Set up both keys once on the Keys page (plug in one, press **Set up a security key…**, then the other).
2. When locking, tick **Also require my security key**, then **A backup key can open it too**.
3. ChaffVault asks you to touch your security key, then your backup key. With both plugged in, touch one
   when Windows asks the first time and the other the second time. On Linux, enter each key's PIN.

To unlock, tick **It also needs my security key** as usual and use either key. Private keys work the same
way: tick both when creating your keys.

Nothing in the file shows that it can be opened with two keys, or with any key at all. Each file has its
own random secret, which the file carries twice, once for each key; the keys' own secrets never leave them.

{: .note }
Versions of ChaffVault from before backup keys (2026.12.17) cannot open files locked with one. With a keyfile too, the
keyfile is still needed with either key.

## Do not lose the key

{: .warning }
A file locked with a security key **cannot be opened without that key** (or its backup key, if you added
one when locking). A new key does not replace a lost one: each key has its own secret, which cannot be
copied, and a key added later does not open files locked before. Lock with a backup key, or keep the
original file (or a copy locked without the security key) somewhere safe, if losing the key would be a
problem.

## Requirements

* A FIDO2 key that supports the **hmac-secret** extension (most FIDO2 keys do; U2F-only keys do not) and
  has a **PIN**.
* **Windows 11** (or Windows 10 with a recent update): Windows' own security-key support is used, nothing
  is installed.
* **Linux:** the *libfido2* library (installed with the ChaffVault package). If the key is not found while
  plugged in, install the package `libu2f-udev` and plug the key in again. To set a PIN on Linux:
  `fido2-token -S /dev/hidrawN` (package `fido2-tools`).

A file locked on Windows opens on Linux with the same key, and the other way round.

## How it works

ChaffVault asks the key for its **hmac-secret** answer: HMAC-SHA-256 of a secret that never leaves the key
and a fixed input, with the PIN verified. The input is the WebAuthn PRF value
`SHA-256("ChaffVault hardware key v1")`; Windows turns it into the salt
`SHA-256("WebAuthn PRF" || 0x00 || input)`, and ChaffVault does the same on Linux, so both systems get the
same 32-byte answer. It becomes `SHA-512("ChaffVault hardware key v1/answer" || answer)` and takes the
place of the keyfile digest in the [key schedule]({% link design.md %}#key-schedule); with a keyfile too,
the two are combined as `SHA-512("ChaffVault keyfile + hardware key v1" || keyfileDigest || hardwareDigest)`.
The file format does not change.

The key's entry is a discoverable credential (relying party `chaffvault`, a fixed user id), so the locked
file holds no credential id. Because the input is fixed, the answer is the same for every file: like a
keyfile, it is a second factor that only the key can produce, not a per-file secret.

**Backup key.** The file's key schedule uses a random 64-byte file secret in place of the key's digest.
The last 256 bytes of the container's random tail are two key slots of 128 bytes, in random order, one for
each key's digest `K`:

```
keys     = HKDF-SHA512(ikm = K, salt = nonce, info = "ChaffVault backup key slot v1")   -> 32 + 16 + 64 bytes
slot     = nonce[32] || (fileSecret XOR AES-256-CTR(key, iv))[64] || BLAKE2b-256_macKey(nonce || wrapped)
```

Unlock with a key tries both slots (two HKDFs and two MACs, before the memory-hard derivation); if neither
opens, the key's digest is used as for any other file. The slots are uniform bytes like the tail they
replace, which stays under one block, so the container size and layout do not change: a decoy still opens
without any key. The tail of such a file is at least 256 bytes long (any length from 0 otherwise).

**Volumes.** A volume's key slot uses the same key material as a file (the key's digest, combined with a
keyfile if there is one). A backup key gets a key slot of its own in the volume header, so either key
opens the volume; there is no per-file secret and nothing in a tail.
