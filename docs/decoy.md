---
title: Decoys
nav_order: 6
---

# Decoys (deniable encryption)
{: .no_toc }

1. TOC
{:toc}

## The idea

A locked file can hold **two** files: your secret, and a harmless **decoy**, each opened by its own
passwords. If someone forces you to unlock, you give the decoy passwords: the decoy comes out, and
nothing in the file shows that anything else is inside. The rest of the container is indistinguishable
from the random noise that every locked file contains anyway.

Good decoys are files that you would plausibly want to keep private: personal finances, a diary, private
photos, so that revealing them looks like the end of the story.

## Set up a decoy

Turn on **Advanced options** on the **Lock a file** page.

![Decoy and encryption settings]({{ '/images/decoy-and-encryption.jpg' | relative_url }})

1. Choose the **secret** file and its passphrase (password A), as usual.
2. Turn on **Use D** and give password D. A decoy needs password D, because D protects the noise layer
   that the secret and the decoy share.
3. In **Decoy**, tick **Hide a decoy file in the same container** and choose the decoy file.
4. Enter the decoy's own **Passphrase** (and optionally **Password B**, **Password C**) in the Decoy
   section. They have the same names as on the Unlock page, and must be different from the secret's
   passwords.
5. Optionally choose a different encryption for the decoy (**Decoy encryption**).
6. Press **Lock**.

### Decoy size

The decoy must fit in the container: it can be at most about the size of the secret. ChaffVault shows:

* **Good size** (green): the decoy is close to the secret's size, so it fully explains the size of the
  locked file. This is the most believable setup.
* **Fits** (amber): a smaller decoy works too (the rest is padding), but someone who knows how ChaffVault
  works could wonder why the locked file is bigger than the decoy needs.
* **Too large** (red): choose a smaller decoy or a smaller noise level.

## Open the decoy

On **Unlock a file**, with **Advanced options** on:

* enter the decoy's passphrase as **Passphrase**, and its passwords B and C (if used) as **Password B**
  and **Password C**,
* enter the **same password D** as for the secret,
* no keyfile (a keyfile only ever protects the secret).

To open the secret, enter the secret's passwords (and keyfile) as usual.

## Limits — read this

* **Password D is shared.** Whoever gets the decoy passwords also gets password D. That reveals nothing
  about the secret (the secret also needs its own A, B, C and keyfile), but never reuse D elsewhere.
* **A decoy is not magic.** It defeats someone who cannot prove that more is hidden. Someone who knows
  ChaffVault knows that a decoy *may* exist and may keep pressuring you. Fake containers and the habit of
  always using a decoy make this ambiguity stronger.
* **Keep your story consistent**: one decoy per container, plausible content, a plausible reason to lock it.
* With a decoy, the error message cannot tell you whether you typed the secret's or the decoy's
  passwords wrong. Keep a private note of which set is which.
