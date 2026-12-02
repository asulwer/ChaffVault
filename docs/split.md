---
title: Split and join
nav_order: 7.5
---

# Split and join
{: .no_toc }

1. TOC
{:toc}

**Split** turns a file into several *shares*. You choose how many shares to make and how many are needed:
any that many shares rebuild the file, and fewer reveal nothing about it, not even a single byte.

Example: split a keyfile into 3 shares, any 2 of which rebuild it. Keep one at home, one at work and one
with someone you trust. Losing one share loses nothing; anyone who finds one share learns nothing.

## Split a file

1. On the home screen choose **Split or join**, then **Split a file into shares**.
2. Choose the file: a keyfile, a locked file, a document. Each share is as big as the file (plus 33 bytes).
3. Choose the number of **Shares** (2 to 16) and how many are **Needed** to rebuild the file (2 to the
   number of shares).
4. Check the name under **Save the shares as**: the shares get this name followed by `.1`, `.2`, and so on.
5. Press **Split**. The original file is not changed.

{: .warning }
**Write down how many shares are needed.** The shares do not say it. With fewer, the file cannot be
rebuilt, by anyone.

## Join shares

1. Choose **Split or join**, then **Join shares into the file**.
2. Add the shares with **Add a share** (or drop them on the window), in any order. At least the number
   that was needed; more do no harm.
3. Choose where to save the rebuilt file and press **Join**.

If the shares cannot rebuild the file (too few, from different splits, or one is damaged), ChaffVault says
so and creates nothing.

## How it works

ChaffVault uses Shamir's secret sharing, applied to every byte of the file: for each byte, a random
polynomial of degree *needed − 1* whose value at 0 is the byte, evaluated at one point per share
(arithmetic in GF(2^8)). Any *needed* points determine the polynomial and give back the byte; fewer points
are consistent with every possible byte, so they carry no information at all. This holds whatever the
attacker's computing power.

Each share is `[x: 1 byte][file bytes evaluated at x][32 check bytes evaluated at x]`. The point `x` is a
random nonzero byte, so a share is random-looking from its first byte to its last: like a locked file, it
has no header and does not say what it is. The 32 check bytes are part of the shared secret (a SHA-512 of
the file), so joining can tell whether the result is the original file.

## Good uses

* **A keyfile** for locked files: no single place holds the second factor.
* **A locked file**: split after locking, so that rebuilding it needs several shares *and* the passphrase.
* **Inheritance or backups**: give shares to several people, so that some of them together can recover a
  file, but none alone.
