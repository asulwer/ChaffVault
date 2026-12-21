---
title: Shares
nav_order: 7.5
---

# Shares
{: .no_toc }

1. TOC
{:toc}

When locking, ChaffVault can write the locked file as several **shares** instead of one file. You choose
how many shares to make and how many are needed: any that many shares, together with the passphrase (or
the private key, for a file locked for public keys), unlock the file, and fewer reveal nothing about it,
not even a single byte.

Example: lock a file as 3 shares, any 2 of which are needed. Keep one at home, one at work and one with
someone you trust. Losing one share loses nothing; anyone who finds one share learns nothing, and even
someone with enough shares still needs the passphrase.

![Shares and fake containers on the Lock page]({{ '/images/lock-shares.jpg' | relative_url }})

## Lock as shares

1. On the **Lock a file** page, turn on **Advanced options** (top right).
2. Under **Shares and fake containers**, tick **Write as shares**.
3. Choose the number of **Shares** (2 to 16) and how many are **Needed** (2 to the number of shares).
4. Under **Save the shares as**, check the name: the shares get this name followed by `.1`, `.2`, and so
   on. Each share is the size of the locked file plus 33 bytes.
5. Press **Lock**. The shares are written directly: the whole locked file never exists on disk.

{: .warning }
**Write down how many shares are needed.** The shares do not say it. With fewer, the file cannot be
unlocked, by anyone.

## Unlock from shares

1. On the **Unlock a file** page, choose **Shares of a locked file**.
2. Add the shares with **Add a share** (or drop them on the window), in any order: at least the number that
   was needed. More do no harm.
3. Type the passphrase (or choose **My private key**, for a file locked for public keys), choose where to
   save and press **Unlock**. The shares are combined while unlocking; the whole locked file is never
   written to disk.

If the shares cannot rebuild the locked file (too few, from different locks, or one is damaged),
ChaffVault says so and creates nothing.

## On the command line

```sh
chaffvault-cli lock report.pdf --shares 3 --needed 2     # report.pdf.locked.1 .. report.pdf.locked.3
chaffvault-cli unlock report.pdf.locked.1 report.pdf.locked.3
```

See [Command line]({% link cli.md %}).

## Hide the shares in pictures or sounds

Instead of share files, the shares can be hidden inside copies of your photos or recordings, so that
nothing shows they exist. See [Hidden shares]({% link hidden-shares.md %}).

## How it works

ChaffVault uses Shamir's secret sharing, applied to every byte of the locked file: for each byte, a random
polynomial of degree *needed − 1* whose value at 0 is the byte, evaluated at one point per share
(arithmetic in GF(2^8)). Any *needed* points determine the polynomial and give back the byte; fewer points
are consistent with every possible byte, so they carry no information at all, whatever the attacker's
computing power.

Each share is `[x: 1 byte][locked file evaluated at x][32 check bytes evaluated at x]`. The point `x` is a
random nonzero byte, so a share is random-looking from its first byte to its last: like a locked file, it
has no header and does not say what it is. The 32 check bytes are part of the shared secret (a SHA-512 of
the locked file), so unlocking can tell wrong shares apart from a wrong passphrase.
