---
title: Passphrases and keyfiles
nav_order: 5
---

# Passphrases and keyfiles
{: .no_toc }

1. TOC
{:toc}

## How strong is strong enough?

Someone who steals a locked file can only try passphrases one after another. ChaffVault makes every
guess expensive (each one costs hundreds of megabytes of memory and a fraction of a second), but a
passphrase that appears in a list of common passwords will still be found. What protects you is the
number of possibilities, measured in **bits**:

| Passphrase | About | Verdict |
|---|---|---|
| `Summer2024!`, `password1234` | under 30 bits | found in minutes: refused |
| 8 random lowercase letters | 37 bits | weak: refused |
| 4 random words | 52 bits | fair: refused alone |
| 5 random words | 65 bits | fair: refused alone |
| 6 random words | 77 bits | strong: the minimum |
| **7 random words** (the **Words** button) | **90 bits** | **very strong** |
| 20 random letters and digits (the **Random** button) | 119 bits | very strong |

ChaffVault estimates the strength as you type (*Very weak* to *Very strong*, hover to see the bits) and
requires **75 bits** for the whole set of passwords before it will lock. It looks for common words,
years, repeats, sequences (`abcd`, `4321`) and keyboard walks (`qwerty`).

{: .tip }
**Random** words are what matter. Seven words *you* pick ("I love my dog Max so much") are much weaker
than seven words chosen by the **Words** button.

The estimate is only a guide: it cannot know that a "random-looking" phrase is your pet's name and
birthday. Prefer generated passphrases.

## Rules

* 8 to 256 characters. Spaces and any characters are allowed.
* Unlocking never applies strength rules: an old file locked under older rules always opens.

## Extra passwords B, C and D (Advanced options)

With **Advanced options** on, the passphrase becomes **password A** and you can add up to three more.

| Password | Role |
|---|---|
| A | The passphrase. Always used. |
| B, C | Extra secrets. Each one must also be guessed, so the strengths add up. |
| D | Also protects the noise layer, and is **shared with the decoy** (see [Decoys]({% link decoy.md %})). |

* Turn a password on with its **Use** box. A password that is not used is replaced by password A.
* A, B and C must be clearly different from each other (at least 25% of their bits differ); the
  **Whole set** bar shows the combined strength.
* All of them are hashed **together**, so an attacker must guess the complete set at once.

To unlock, the same passwords must be entered with the same **Use** boxes.

## Keyfile (Advanced options)

A keyfile is any file whose exact content becomes part of the key, like a physical key next to the
passphrase: a photo, a document, a file of random bytes.

* **Create…** next to *Keyfile* makes a new keyfile of 64 random bytes, saves it where you choose and
  selects it. It never replaces an existing file.
* Or choose an existing file with **Browse…**: any file of **at least 16 bytes**, of any size. Smaller
  files are refused when locking. Files over 64 MB are read with a progress bar, and the reading can be
  cancelled.
* It adds 128 bits to the strength, so a weak passphrase plus a keyfile is accepted.
* To unlock, the **same file, byte for byte**, is required (unlocking accepts a keyfile of any size).

A keyfile's strength comes from being **hard to guess**, not from its size. Every keyfile is reduced to
the same 64-byte fingerprint (SHA-512), so a larger file is not stronger. To deserve its 128 bits, a
keyfile needs at least 16 bytes of truly random data, hence the minimum; Create uses 64, as many bits as
the fingerprint holds. ChaffVault can only count bytes, not judge how random they are, and warns when a
keyfile is smaller than 64 bytes. A file that exists elsewhere (a download, a song, a system file, a photo
you shared) is weak at any size, because an attacker can try it.

{: .warning }
Keep a backup of the keyfile and **never modify it**. Opening and re-saving a document, editing a photo,
or sending it through a service that re-compresses it produces a different file, and the locked file can
no longer be opened.

Good keyfiles: one made with **Create…** (or another file of random data made for this purpose), kept
on a USB stick and backed up.

## Security key (Advanced options)

A FIDO2 security key can be required too: it works like a keyfile that cannot be copied, and adds the same
128 bits. See [Security keys]({% link hardware-key.md %}).

## Clipboard

Text copied from ChaffVault is wiped from the clipboard after 30 seconds, on Windows and Linux (unless
you copied something else in the meantime). On Linux, a clipboard manager may keep its own copy. Password
fields cannot be copied while hidden.
