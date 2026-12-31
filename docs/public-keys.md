---
title: Public keys
nav_order: 7.7
---

# Public keys
{: .no_toc }

1. TOC
{:toc}

A passphrase has to be shared with everyone who may unlock a file. With **public keys** nothing secret
is shared: each person makes a key pair once, gives their **public key** to the people who will lock files
for them, and keeps their **private key**. A file locked for someone's public key opens only with their
private key and its passphrase.

Example: Alice wants to send Bob a contract. Bob creates his keys and sends Alice his public key by email.
Alice locks the contract for Bob's public key (and her own, to keep a copy she can open) and sends the
locked file. Only Bob's private key, or Alice's, can unlock it. No passphrase ever travels.

The keys combine two methods: **X25519**, the elliptic-curve method used by Signal and TLS, and
**ML-KEM-768**, the method standardised by NIST in 2024 (FIPS 203) to resist **quantum computers**. A file
stays safe as long as either one holds.

## Create your keys

![The Keys page]({{ '/images/keys.jpg' | relative_url }})

1. On the Home page, choose **Keys**.
2. Under **Create your keys**, type a **Name** (optional: it is shown to the people who add your public key)
   and a **Passphrase** for your private key, or press **Words**.
3. Choose where to save the **Private key** and the **Public key**, and press **Create**.

The message shows six words, the **fingerprint** of your public key. Keep them: the people who receive
your public key will check it against them.

{: .warning }
**Keep the private key file and its passphrase safe.** Anyone with both can open every file locked for
you. Without them, nobody can, not even you: losing either loses those files. Keep a copy of the private
key file in a second place; it is as safe as any locked file without its passphrase.

The private key file is itself a locked file: like every ChaffVault file, it looks like random bytes and
can have any name.

## Give your public key

The public key is a short text, safe to send by email or message:

```
-----BEGIN CHAFFVAULT PUBLIC KEY-----
Name: Bob
Q1Zwa...
-----END CHAFFVAULT PUBLIC KEY-----
```

Send the file, or open it in a text editor and paste the text. It cannot unlock anything. Lost it? Under
**Your public key again**, choose your private key, type its passphrase, and copy or save it again.

## Check a public key

Someone who can change your email could send you their own public key under Bob's name: files you lock
"for Bob" would then open for them. Before locking anything important, **check the key**: under **Check a
public key**, choose the file or paste the text, and compare the six words with Bob's, **by phone or in
person**, not by the same email.

## Lock for public keys

1. On the **Lock a file** page, choose the file, then **Lock with: Public keys**.
2. **Add a public key file...** or **Paste a public key**, once for each person (up to 8). To open the file
   yourself later, add your own public key too. Public key files can also be dropped on the window.
3. Choose where to save and press **Lock**.

With **Advanced options**, the encryption layers, noise level, compression, shares and fake containers work
as with a passphrase. A file locked for public keys has no decoy, and its shares cannot be hidden in
pictures (finding hidden shares takes password D).

## Unlock with your private key

1. On the **Unlock a file** page, choose the locked file (or its shares).
2. Under **Unlock with**, choose **My private key**, select your private key file and type its passphrase.
3. Choose where to save and press **Unlock**.

## What it protects, and what not

* **Each recipient opens the file alone**, with their own private key. Nothing in the file says who they
  are, how many they are, or that public keys were used: the file still looks like random bytes.
* **The file does not prove who locked it.** Anyone who has Bob's public key can lock a file for Bob.
  Confirm important files with the sender another way.
* **If X25519 is broken.** A future quantum computer could break it, and in December 2026 US agencies
  [advised moving away](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
  from elliptic curves of this size, after weaknesses were found that are not public yet. The file stays
  locked: opening it takes breaking ML-KEM-768 as well, which that advice does not affect. But someone who
  could break X25519 and has the recipient's public key could tell that a file was locked for it.
* **Removing a recipient** means locking the file again without them: copies already sent stay readable
  by everyone they were locked for.

## Volumes

A [volume]({% link volumes.md %}#passphrases-recovery-keys-public-keys-and-shares) can be opened with
your private key too: the volume's owner adds your public key (**Keys** next to the open volume, or
`chaffvault-cli add-public-key`), and you open it with **My private key** instead of a passphrase. Check
the six words before adding someone's key, as for a file.

The details are in [Design and threat model]({% link design.md %}#public-keys).
