---
title: Fake containers
nav_order: 7
---

# Fake containers

A fake container is a file of pure random noise, sized exactly like a real locked file would be. It has
no content and no password, yet nobody can tell it apart from a locked file, not even with special tools:
real locked files also look like random noise, with the same statistics and the same size patterns.

![Create a fake container]({{ '/images/fake-container.jpg' | relative_url }})

## Why use them?

* **Plausible deniability**: if you keep several files that might be locked containers, nobody can tell
  which ones hold something. "That file is just noise" cannot be disproved.
* **Cover**: alongside a real locked file, fakes waste the time of anyone trying to break in.
* **Keyfiles**: a fake container is a good random keyfile (keep a backup).

## Create one

1. On the home screen choose **Fake container**.
2. **Make it as big as a locked copy of:** choose any file. The fake gets the size a locked copy of that
   file would have.
3. Choose the **Noise** level (it changes the size the same way it does for real locked files).
4. Check the name under **Save as** (a `.locked` name is suggested, like a real locked file) and press
   **Create**.

## What happens if someone tries to unlock it?

Unlocking a fake container fails with exactly the same message as a wrong passphrase:
*wrong passwords or keyfile, or not a locked container*. Nothing distinguishes the two cases.
