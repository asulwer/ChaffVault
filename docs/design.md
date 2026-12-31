---
title: Design and threat model
nav_order: 10
---

# Design and threat model
{: .no_toc }

A technical description for reviewers. The user-level summary is on the [Security]({% link security.md %})
page. The implementation is in [`src/ChaffCore`](https://github.com/asulwer/ChaffVault/tree/main/src/ChaffCore)
(`Crypto.cpp`, `Engine.cpp`, `Whitening.cpp`), and volumes in
[`src/ChaffVolume`](https://github.com/asulwer/ChaffVault/tree/main/src/ChaffVolume) (see [Volumes](#volumes-experimental)). Critique is welcome; see the
[security policy](https://github.com/asulwer/ChaffVault/blob/main/SECURITY.md).

1. TOC
{:toc}

## Goals

1. **Confidentiality and integrity** of a file against an attacker who obtains the locked file.
2. **Indistinguishability**: a locked file should not be distinguishable from uniformly random data of
   the same length (no header, no version, no structure in the byte statistics or the size).
3. **Deniability**: a container may hold a second (decoy) payload; holding the decoy credentials should
   not reveal whether another payload exists.
4. **Usability**: one passphrase, no parameters to remember, any file size, constant memory.

Confidentiality and integrity rest **only** on standard primitives (memory-hard KDF, HKDF, stream
ciphers / CTR mode, HMAC). The noise and scrambling layers serve goals 2 and 3 and are not relied upon
for confidentiality.

## Primitives

| Purpose | Primitive |
|---|---|
| Password hashing | Argon2id (m = 256 MiB, t = 4, p = 4) — or Argon2id (m = 1 GiB, t = 3, p = 4), or scrypt (N = 2^17, r = 8, p = 1) |
| Key expansion | HKDF-SHA512 |
| Encryption | Cascade of 1–3 keystreams: AES-256, Serpent-256, Twofish-256, Camellia-256, ARIA-256, CAST-256, Threefish-512, LEA-256, Kalyna-256/512 in CTR mode; XChaCha20, XSalsa20 |
| Authentication | HMAC-SHA512 and keyed BLAKE2b-512, each truncated to 256 bits (formats 4–6); HMAC-SHA512 alone (formats 1–3) |
| Compression | DEFLATE (formats 4–6), only when it removes blocks |
| Shares (optional) | Shamir over GF(2^8), byte-wise over the container, with a SHA-512 check |
| Public keys (optional) | X25519 (Elligator 2 encoded) + ML-KEM-768, combined with HKDF-SHA512 |
| Keyed permutations / PRF | AES-256-CTR keystream |
| Randomness | Operating system generator (Windows system RNG, Linux `/dev/urandom`) mixed with RDSEED/RDRAND through SHA-512, expanded with AES-256-CTR XOR XChaCha20 (separate keys, by HKDF-SHA512) |

Libraries: Crypto++ 8.9.0 with later upstream fixes (commit `a0156e2`), Argon2 reference implementation (20190702),
Monocypher 4.0.3 with later upstream changes (commit `00264d3`) (X25519, Elligator 2) and mlkem-native v2.1.0 (ML-KEM-768), the last two for public keys only.

## Container layout

```
container = salt[48] || block[0] || ... || block[n-1] || tail[t]      t random in [0, 959]
block     = 960 bytes
```

There is no header and no version field. For a plaintext of `P` bytes at noise level with `d` data bytes
per block (d ∈ {240, 192, 160, 96, 80, 64, 48, 32, 16}):

```
n = ceil((P + 256) / d)
```

The random tail makes every container size from 1,968 bytes (the smallest container) upward possible; only the range of `P` for a
given `d` can be inferred from the size.

## Key schedule

```
secret  = LP(A) || LP(B) || LP(C) || LP(D) || LP(keyfileDigest)        LP = 4-byte length prefix
setKey  = KDF(secret, salt || kdfLabel || "/set/"    || kdfId)        -> 64 bytes
whiteKey= KDF(D,      salt || kdfLabel || "/whiten/" || kdfId)        -> 64 bytes
keyfileDigest = SHA-512(fixedLabel || keyfile contents)                 (empty if no keyfile)
```

With a [security key]({% link hardware-key.md %}), `keyfileDigest` is replaced by the digest of the key's
hmac-secret answer, or by both combined when a keyfile is used too; the format is unchanged. With a
[backup key]({% link hardware-key.md %}#backup-key), a random per-file secret takes the place of the key's
digest, and two key slots at the end of the tail carry it, one for each key.

Disabled passwords B, C, D are replaced by A. `label` and `id` identify the container format (see
[formats](#formats)); `kdfLabel` and `kdfId` are the format's own, except for formats 4–6, which reuse those
of formats 2, 1 and 3 so that one derivation tries both formats of a pair. From `setKey`, HKDF-SHA512
(salt = container salt, info = **this format's** label/id/purpose) derives: the layer seed (and from it one
key and IV per cascade layer, bound to the layer slot and cipher id: a 256-bit key and a 24-byte IV, of
which CTR uses one 16-byte block; Threefish-512 takes a 512-bit key and a 64-byte IV, Kalyna-256/512 a
512-bit key and a 32-byte IV, with a zero Threefish tweak), a 16-byte descriptor mask, the
64-byte HMAC key, the 64-byte BLAKE2b key (formats 4–6), and the scrambling key and IV. From `whiteKey`:
the whitening key and IV. Every key of format 4 is therefore independent of the keys of format 2, although
the memory-hard part is shared.

All passwords are hashed **in one derivation**, so independent passwords multiply the attacker's work
(no per-password precomputation). `whiteKey` depends on D alone because the secret and the decoy must
share the same whitening permutation.

## Payload stream

Each payload (secret or decoy) is encoded as a logical stream of `X = n·d` bytes. `T` is the tag size:
64 bytes in formats 4–6 (layout 2), 32 bytes in formats 1–3 (layout 1).

```
offset 0      tag0[T]
offset T      descriptor[16]                 = (count, id1, id2, id3, 0^12) XOR mask
offset T+16   ciphertext[X - 2T - 16]        = inner XOR K1 XOR K2 XOR K3
offset X-T    finalTag[T]

inner (layout 1) = magic[8] || LE64(P) || random[160] || plaintext[P] || random padding
inner (layout 2) = magic[8] || LE64(S) || flags[1] || LE64(P) || random[87] || stored[S] || random padding
magic = label[0..4] || 03 01 A5 3C
```

The overhead is 256 bytes in both layouts, so sizes do not depend on the format. In layout 2, `stored` is
the plaintext itself (`S = P`, flags 0) or its raw DEFLATE stream (flags bit 0). Lock compresses only when
that removes at least one block from the container; deciding takes a first pass that counts the compressed
bytes and gives up after 8 MiB if the data does not compress. The container fits the larger of the two
stored payloads (secret and decoy). Unlock inflates into the output and stops at `P` bytes.

* `K1..K3` are the keystreams of the selected ciphers, each with an independent key. XOR of independent
  keystreams is at least as strong as the strongest one.
* `finalTag = MAC(label||"/final"||LE64(X)||id || stream[T .. X-T))` (encrypt-then-MAC over the
  descriptor and all ciphertext).
* `tag0 = MAC(label||"/tag0"||LE64(X)||id || stream[T .. min(L0, X-T)))` authenticates the first segment,
  so a wrong password, aspect or noise level is rejected before any output, and the descriptor and the
  inner header are authenticated before use.
* `MAC` is HMAC-SHA512 truncated to 32 bytes; in layout 2 it is followed by keyed BLAKE2b-512 truncated to
  32 bytes, over the same input. HMAC-SHA512 (Merkle–Damgård, SHA-2) and BLAKE2b (ARX, derived from ChaCha)
  share no design: forging a tag requires breaking both, as the cipher cascade requires breaking every
  cipher.

## Segments, scrambling and noise

The stream is processed in segments of 65,536 blocks (`L = 65536·d` bytes, ≤ 15.7 MB), which bounds
memory regardless of the file size.

1. **Scrambling**: each segment is permuted by a keyed Fisher–Yates shuffle: step `i` swaps positions
   `i` and `PRF(i) mod (i+1)`, `PRF` being the AES-256-CTR keystream (scrambling key, IV tweaked with the
   segment index). Random access to the keystream makes the inverse exact.
2. **Slots**: each 960-byte block holds `N = 960/d` slots of `d` bytes. One randomly chosen slot (the
   *aspect*, fixed per container) carries the payload; for a decoy, a second distinct slot carries the
   decoy payload; slot `N-1` is the statistics correction slot; the others are CSPRNG noise.
3. **Chi-squared correction**: the correction slots of a segment are filled so that the segment's byte
   histogram has a chi-squared statistic equal to a value drawn from χ²(255), as for genuine noise.
4. **Whitening**: each block's 960 bytes are permuted by a Fisher–Yates permutation drawn from the
   whitening keystream.

The tag and descriptor bytes, the ciphertext and the noise are all pseudorandom; the permutations only
move bytes. The correction slot exists so that the container's statistics match those of random data
even for small files.

## Unlocking

For each known format (newest first): derive both keys, undo the whitening of segment 0, then for each
noise level (default first) and each aspect, gather the slot, unscramble it and check `tag0`. On success,
decode the descriptor, then stream all segments: unwhiten, gather, unscramble, accumulate the final MAC,
decrypt, write. The final tag is checked at the end; on mismatch the output file is deleted.

There is nothing to remember besides the credentials: format, noise level and cipher selection are found
by this search (at most 153 tag checks on one segment per format after the key derivation).

## Folders

A folder is locked as one stream, outside the format: the container does not change, so every option
works with folders and the engine does not know the difference. The stream is a POSIX tar archive in pax
format: a global header whose only record is `comment=ChaffVault folder 1`, then for each folder and
regular file (sorted by name, each folder before its contents) a ustar header, preceded by a pax header
for a name over 100 bytes or not plain ASCII (`path`, UTF-8) or a size of 8 GiB or more (`size`), the
contents padded to 512 bytes, and two zero blocks. Dates are 0, modes 0644 and 0755, no owners. Links and
special files are skipped.

After unlocking, data that starts with that exact global header (1,024 bytes, checksum included) is
rebuilt as a folder; anything else is written as a file. The reader accepts only what the writer produces
and refuses the whole stream on anything else: links, devices, a name twice, absolute paths, `.` or `..`
parts, `\` and the other characters Windows forbids, Windows device names (`CON`, `NUL`, `COM1`…), names
ending in a dot or space, a damaged header, data after the end. This matters because anyone with your
public key can lock a folder for you. The folder is built under a temporary name next to the destination
and renamed when the final tag has been checked; on failure, cancellation or a refused name it is removed.
An older version unlocks a locked folder as one file: a tar archive that any archive tool opens.

## Shares and fake containers

Both are optional and work on the finished container, outside the format:

* **Shares**: Lock streams the container into Shamir's scheme (K of N, 2 ≤ K ≤ N ≤ 16) over GF(2^8), byte by
  byte: share `i` = `x_i || p(x_i)` for every byte of `container || check`, with `x_i` a random distinct
  nonzero byte, `p` a fresh random polynomial of degree K−1 per byte and `check` = SHA-512(label ||
  container)[0..32]. Unlock interpolates at 0 while reading, so the container never exists on disk. Fewer
  than K shares are independent of the container (information-theoretic). The check distinguishes wrong
  shares from wrong credentials; it is verified after Unlock, which reads the whole container.
* **Fake containers**: `WhiteNoise` with the block count of the real container and an independent random
  tail.

## Hidden shares

Optional, with shares: the shares are hidden in lossless cover files instead of written as files.

* **Lean container.** Layers 1 and 2 and the key derivation are those of the chosen format; layer 3 has no
  noise and no chi-squared slot: each 960-byte block holds 960 stream bytes, or 480 + 480 with a decoy
  (two aspects, order random). Whitening is kept. No tail. `[salt 48][blocks × 960]`. Unlock tries the
  two geometries (1 or 2 aspects) like noise levels.
* **Dispersal.** Rabin's IDA over GF(2^8): for every group of K container bytes `d_0..d_(K-1)`, piece `x`
  (1..N) stores `d_0 + d_1 x + ... + d_(K-1) x^(K-1)`. Any K pieces give an invertible Vandermonde system.
  Pieces are `⌈size / K⌉` bytes. Fewer than K pieces leak linear relations of ciphertext only.
* **Hidden key.** `master = Argon2id(D)` with format 4's parameters and a fixed salt (SHA-512 of a label):
  the covers carry nothing in clear, so there is nothing to salt with. The decoy shares D, so both find the
  same pieces. HKDF-SHA512 expands it per cover (`positions`, salted with the cover's sample count), per
  nonce (`stream`: AES-256-CTR keystream) and for the check key (`check`).
* **Positions.** A cover of S samples (colour channels of pixels, alpha excluded; or PCM samples) has
  capacity `S / 4` bits. Bit i goes to sample `P(i)`, P a 4-round Feistel permutation over the smallest
  power of 4 ≥ S with cycle walking, rounds keyed SipHash-1-3. Bits: `[nonce 16][header 48][piece]`, the
  nonce in clear (random), the rest XORed with the keystream. Header: magic, lock id, index, K, N, container
  size, piece size, then a keyed BLAKE2b-128 of the first 32 header bytes and the piece.
* **Embedding.** LSB matching: a sample whose LSB differs from the bit moves by +1 or −1 at random (only
  the possible direction at the range ends). Expected change rate at full capacity: 1 sample in 8.
  Covers whose share of samples differing from their neighbour by 2 or more is under 35% are refused.
* **Files.** PNG is decoded (8/16-bit grey, grey+alpha, RGB, RGBA; no palette, no interlacing), changed
  and re-encoded (adaptive filters, DEFLATE), keeping every other chunk. BMP (24/32-bit BI_RGB) and WAV
  (PCM 8/16/24-bit) are changed in place. The copies get the original's modification time.
* **Unlock.** One derivation of D, then every PNG/BMP/WAV of the folder tree is read until K valid pieces
  of one lock id are found; gather, then Unlock of the lean container (to memory first).

## Public keys

Optional: a file locked for 1 to 8 public keys instead of passwords. Libraries: X25519 and Elligator 2 from
Monocypher 4.0.3 (at commit `00264d3`), ML-KEM-768 from mlkem-native v2.1.0 (portable C backend, no assembly).

* **Key pair.** A 64-byte random seed. HKDF-SHA512 (no salt) expands it: `x25519` → the X25519 secret
  key, `ml-kem-768` → the FIPS 203 key-generation seed `d || z`. Public key = X25519 public key (32) ||
  ML-KEM-768 encapsulation key (1184). The private key file is a format 4 container (or the KDF chosen)
  locked with the passphrase, holding `"CVkey" 01 00 00 || seed || name length || name`.
* **Public key text.** Base64 of `"CVpk" 01 || key || SHA-512(...)[0..4]` between armour lines, with an
  optional, unauthenticated `Name:` line. Decoding refuses an encapsulation key that fails the FIPS 203
  modulus check and an X25519 key of low order. Fingerprint: 128 bits of a labelled SHA-512 of the key,
  written as six words of the passphrase list (77.5 bits).
* **File.** `slot[0] || ... || slot[r-1] || container`, slots in random order, the container a format 7
  container (label `CHV7`) whose `setKey` and `whiteKey` are HKDF-SHA512 of a random 64-byte file key
  (salt = container salt). There is no memory-hard derivation: the file key is random.
* **Slot** (1,232 bytes), for public key `(X, EK)`, `id = SHA-512(label || X || EK)`:

  ```
  (hidden, e)  = Elligator 2 key pair (random)          hidden: 32 uniform bytes
  ss1          = X25519(e, X)                           refused if all zero
  (ct, ss2)    = ML-KEM-768.Encaps(EK)
  ct'          = ct XOR AES-256-CTR(HKDF(ss1, salt = hidden, "hide" || id))
  K, IV, M     = HKDF(ss1 || ss2, salt = hidden || X, "slot" || id || SHA-512(ct))
  wrapped      = (fileKey[64] || r || 0[15]) XOR AES-256-CTR(K, IV)
  slot         = hidden || ct' || wrapped || BLAKE2b-256_M(hidden || ct' || wrapped)
  ```

  The slot key depends on both shared secrets and binds the X25519 transcript (hidden, X) and the ML-KEM
  ciphertext: recovering it takes breaking X25519 **and** ML-KEM-768. ML-KEM ciphertexts are not uniform
  (rounding biases their compressed coefficients), so `ct` is encrypted under `ss1`: the slot is uniform
  to anyone who cannot break X25519. An attacker who can (a quantum computer, or a new attack on curves of
  this size) and has the recipient's public key sees `ct` and can tell the file was locked for that key, but
  still cannot open it.
* **Unlock.** For slot positions 0..7 (while the file is long enough): `ss1` from the representative,
  remove the ML-KEM layer, decapsulate (implicit rejection: a slot for someone else gives a pseudorandom
  secret), check the tag. The matching slot gives the file key and `r`, hence where the container starts;
  it is then opened like any container, format 7 only. At most 8 X25519 and 8 decapsulations.
* **Not provided:** sender authentication (anyone with a public key can lock for it), decoys, hidden
  shares. Fake containers get `r × 1232` random bytes in front.

## Formats

A format fixes the KDF parameters, the segment size and the domain-separation `label`. Formats are never
modified after release; new ones are added. Golden containers for each format are part of the test suite.

| id | KDF | label | layout | status |
|---|---|---|---|---|
| 4 | Argon2id 256 MiB, t = 4, p = 4 (derivation of format 2) | `CHV4` | 2 | default |
| 2 | Argon2id 256 MiB, t = 4, p = 4 | `CHV2` | 1 | supported |
| 5 | scrypt N = 2^17, r = 8 (derivation of format 1) | `CHV5` | 2 | optional |
| 1 | scrypt N = 2^17, r = 8 | frozen legacy bytes | 1 | supported |
| 6 | Argon2id 1 GiB, t = 3, p = 4 (derivation of format 3) | `CHV6` | 2 | optional |
| 7 | none: HKDF of the file key carried by the recipient slots | `CHV7` | 2 | public keys only |
| 3 | Argon2id 1 GiB, t = 3, p = 4 | `CHV3` | 1 | supported |

Lock uses the first format with the chosen KDF (4, 5 or 6). Unlock tries the formats in this order (default
first, most expensive last); each pair shares one derivation, so a wrong passphrase costs three derivations,
as before formats 4–6 existed. The 1 GiB formats derive their keys one after the other rather than in
parallel, so they never need more than 1 GiB at once; if that memory is not available, Unlock skips them
and says so.

## Volumes (experimental)

A volume is a container that opens as a drive (Windows, through WinFsp) or a folder (Linux, through
FUSE). It is separate from the file format above: its own layout, its own KDF labels, and a format that
may still change while volumes are experimental. User documentation: [Volumes]({% link volumes.md %}).

* **Layout.** A 64 KiB header area, a pool of 4,096-byte blocks, and a second copy of the header area
  right after the pool. Header area: `salt[48] || 48 key slots of 1,312 bytes || root record A || root
  record B || random`, the root records at offsets 63,488 and 64,000 (512 bytes each). Nothing is in
  clear; unused slots and filler are random bytes.
* **Keys.** A random 64-byte volume key. Each key slot (`nonce[32] || body[1,216] || tags[64]`) seals it
  for one set of credentials. Passwords, keyfile and security key go through the file engine's set
  derivation with the volume formats 101 (`CVV1`, Argon2id 256 MiB, t = 4, p = 4) and 102 (`CVV2`,
  Argon2id 1 GiB, t = 3, p = 4); no scrypt. Unlike files, an unused password B, C or D counts as empty,
  not as A. A 12-word recovery key and a set of shares are random secrets, expanded with HKDF-SHA512 (no
  memory-hard derivation). A public key gets a recipient slot as in [Public keys](#public-keys). A backup
  security key has its own key slot. Every volume key is expanded with HKDF-SHA512 under the prefix
  `ChaffVault volume v1/`.
* **Blocks.** Every write draws a fresh 16-byte random nonce. The IV of cipher `k` is
  `BLAKE2b(ivKey_k, nonce || addr || gen)`, cut to the cipher's IV size; the ciphertext is
  `plaintext XOR K1 XOR K2 [XOR K3]` with the same cipher cascade and independent keys as files. Tags:
  HMAC-SHA512 cut to 32 bytes, then keyed BLAKE2b-256, over `"CVB1" || type || addr || gen || nonce ||
  ciphertext`, so a block cannot be moved, replayed at another address or generation, or read as another
  kind of block.
* **Tree.** A block pointer (128 bytes: address, generation, nonce, tags, key epoch) lives in the node
  that points to the block, up to the root record (a Merkle tree). Root records and key slots carry both
  MACs too. Writes are copy-on-write: new blocks go to free space, then the root record (in the slot not
  holding the current commit, in both header copies) switches to them. Open takes the newest valid root
  record of either copy, so a crash leaves the last committed state.
* **Re-keying** moves every block to a new volume key (the epoch in each pointer says which key sealed
  it), erases the old key slots and overwrites the free space.
* **Creating** fills the store with random data (AES-256-CTR keystream). **Quick create** (drives only,
  never deniable) fills just the first and last 16 MiB and 1 MiB in the middle, where file systems and
  partition tables keep their headers and backups; the rest keeps its old contents until it is written
  or the volume is re-keyed, so the used blocks can be told from the unused ones.
* **Deniable volumes** hide a second volume key in slots the decoy counts as unused; a timer writes
  chaff every 5 seconds that carries the hidden volume's changes. See [Volumes]({% link volumes.md %}).

**Limits of the threat model:**

* **No rollback detection.** Every part of a volume is authenticated, but nothing outside the volume
  records its newest state. Someone who replaces the whole volume (header and pool) with a complete older
  copy of it is not detected: it opens as that older state. Mixing parts of two states is detected.
* **While it is open**, the volume is an ordinary drive or folder. On Windows every file gets one
  security descriptor: full access for the user who mounted it and SYSTEM, nobody else. On Linux it is
  mounted without `allow_other` and with `default_permissions`, so only that user gets in; mounted with
  `sudo` (a volume on a drive), `allow_other` is set and the permission bits, which name the user who ran
  `sudo`, keep other users out. Every program running as that user can read the files, including
  indexers, antivirus, thumbnailers and sync clients. Decrypted data may stay in the system's file cache:
  Windows removes it when the last handle to a file is closed (`FlushAndPurgeOnCleanup`).
* **Flash storage.** Encrypting a partition in place, deleting files and re-keying all write new data
  over old logically, but an SSD or flash drive may keep old copies (plaintext from before an in-place
  encryption, old header copies with removed key slots, old blocks) in cells the host cannot address.
* **Experimental.** The format may still change; the WinFsp driver (Windows) or FUSE (Linux) is part of
  what is trusted while a volume is open.

## Threat model

### Attacker with the locked file (offline)

* **Goal: recover the plaintext.** Requires the credentials: each candidate set of passwords costs one
  full memory-hard derivation (plus the white-key derivation). With the generated seven-word passphrase
  (≈ 90 bits) exhaustive search is infeasible. Weak passphrases are refused at lock time (estimated
  ≥ 75 bits for the set, which six generated words reach; the estimator is heuristic).
* **Goal: modify it undetectably.** Prevented by `tag0` and the final HMAC; the noise slots are not
  authenticated, but changing them does not change the payload.

### Attacker who wants to know whether a file is a container

* No header, magic, version or length field is visible; the magic is inside the ciphertext.
* Byte statistics match random data (pseudorandom content plus chi-squared correction).
* The size can be any value ≥ 1,968 bytes thanks to the random tail.
* *Residual*: context (the presence of ChaffVault, a `.locked` name, sizes that are plausible for
  documents). Fake containers exist to make such files ambiguous.

### Coercion (attacker obtains credentials from the user)

* The user can reveal the decoy credentials. The decoy holder learns `D` and can therefore undo the
  whitening and see the `N-1` candidate slots. Without the secret credentials, the secret's slot is
  pseudorandom like the noise slots, so a container with a decoy and a secret looks like one with a decoy
  only.
* *Residual*: an attacker aware of the design knows a second payload is *possible*. A decoy much smaller
  than the container capacity can look suspicious (the UI warns). The tool cannot prevent continued
  coercion.

### Out of scope

* A compromised endpoint (malware, keyloggers, memory forensics while the program runs). The hardening
  below raises the bar against some local attacks (screen capture, swap, crash dumps, DLL planting), but
  malware running as the user can still read the process.
* Plaintext copies outside ChaffVault (originals, unlocked outputs, backups, cloud sync, SSD remanence).
* Side channels (timing, power, cache) on the user's machine.

## Known limitations and open questions

* **Not independently audited.**
* **Release of unauthenticated plaintext**: for streaming, plaintext is written before the final MAC is
  checked. The first segment is authenticated before any output (`tag0`), and the output is deleted if the
  final check fails, but a tampered container can briefly produce unverified plaintext on disk.
* **Password strength estimation** is heuristic (pool size, length, repeats, sequences, keyboard walks,
  years, common words).
* **Unlock timing** depends on which aspect and noise level the payload uses (local information only).
* **Size overhead** is at least ~4× (by design of the noise layer), of the compressed size when the data
  compresses.
* **Compression and size**: the container size reflects the compressed size, so it says something about
  how compressible the data is (as it otherwise says something about its size).
* **Backup key and the tail**: the tail of a file locked with a backup key is 256 to 959 bytes long
  instead of 0 to 959, so a tail under 256 bytes shows that a file has no backup key (not the reverse).
* **Memory hygiene**: engine keys live in locked pages (never paged out) and are wiped on release, but
  cipher key schedules, the Argon2 work area and passphrase copies made by the operating system are only
  wiped, not locked. Hibernation can still write memory to disk.

## Hardening of the application

* **Keys in locked memory**: every master key and derived key is allocated in its own pages, locked into
  RAM with `VirtualLock` and wiped before release (`SecureMemory.cpp`). The password fields and every
  buffer Dear ImGui frees (its text-edit copies) are wiped too.
* **No crash dumps**: an unhandled exception terminates the process immediately instead of letting
  Windows Error Reporting write a memory dump.
* **DLL loading** from System32 only (`/DEPENDENTLOADFLAG:0x800`, `SetDefaultDllDirectories`): a DLL
  placed next to the executable, for example in a Downloads folder, is never loaded. The one exception is
  WinFsp's DLL (volumes), delay-loaded on first use from WinFsp's installation folder as recorded in HKLM
  (`FspLoad`), never from the application folder.
* **Exploit mitigations**: Control Flow Guard, CET shadow stacks, ASLR and DEP; process policies that
  refuse remote and low-integrity images, disable legacy extension points (AppInit DLLs, global hooks)
  and terminate on invalid handles.
* **Screen capture**: the window is excluded from screenshots, recordings and screen sharing
  (`WDA_EXCLUDEFROMCAPTURE`), unless turned off on the About page or with `--allow-capture`.
* **Clipboard**: copied text is marked to stay out of clipboard history and cloud clipboard, and is
  cleared after 30 seconds.
* **Outputs**: written to a hidden temporary file marked for deletion, then renamed over the destination
  only when complete. A failure, cancel, crash or killed process never leaves a partial file and never
  damages an existing file with the same name.
* **Linux** (`Hardening_linux.cpp`, `Platform_linux.cpp`): keys in `mmap` pages locked with `mlock` and
  marked `MADV_DONTDUMP` / `MADV_DONTFORK`; `RLIMIT_CORE` 0 and `PR_SET_DUMPABLE` 0 (no core dumps, no
  ptrace or `/proc/pid/mem` access by other processes of the user); since 2026.12.20 not
  `PR_SET_NO_NEW_PRIVS`, which kept FUSE's setuid `fusermount3` from mounting volumes; outputs written to
  an `O_TMPFILE` (mode 600) linked into place and renamed over the destination on commit (on file systems
  without `O_TMPFILE`, such as FAT, exFAT and NTFS drives, a hidden `.name.xxxxxxxx.partial` file, deleted
  on failure or cancel but left behind if the process is killed); built with stack protector, `_FORTIFY_SOURCE`, PIE, full RELRO and CET. No
  screen-capture protection exists on X11 or Wayland.
* **Fuzzing**: `tests/Fuzz` runs the engine under libFuzzer and AddressSanitizer with random, damaged and
  round-trip inputs: 5 minutes on every pull request that changes the engine or a library under
  `external/`, before it is merged, 15 minutes after it is merged, and 30 minutes every night. The volume
  code is not fuzzed; `tests/VolumeTests` checks it with random operations, crashes at every write and
  damaged blocks.
