---
title: Fake containers
nav_order: 7
---

# Fake containers

A fake container is a file of pure random noise, sized exactly like a real locked file would be. It has
no content and no password, yet nobody can tell it apart from a locked file, not even with special tools:
real locked files also look like random noise, with the same statistics and the same size patterns.

## Why use them?

* **Plausible deniability**: if you keep several files that might be locked containers, nobody can tell
  which ones hold something. "That file is just noise" cannot be disproved.
* **Cover**: alongside a real locked file, fakes waste the time of anyone trying to break in.
* **Keyfiles**: a fake container is a good random keyfile (keep a backup).

## Create one

Fake containers are created when you lock a file, next to the locked file:

1. On the **Lock a file** page, turn on **Advanced options** (top right).
2. Under **Shares and fake containers**, choose how many **Fake containers** to create (0 to 10).
3. Press **Lock**. The fakes are saved next to the locked file as `name (2).locked`, `name (3).locked`, …
   (rename them as you like). Each one has as many blocks as the locked file and its own random tail, so
   the sizes are close but never identical.

Fake containers are not offered when the shares are hidden in pictures or sounds, and the command-line
tool does not make them.

![Shares and fake containers on the Lock page]({{ '/images/lock-shares.jpg' | relative_url }})

The locked file and its fakes are kept only together: if locking fails or is cancelled, none of them is
left behind.

## What happens if someone tries to unlock it?

Unlocking a fake container fails with exactly the same message as a wrong passphrase:
*wrong passwords or keyfile, or not a locked container*. Nothing distinguishes the two cases.
