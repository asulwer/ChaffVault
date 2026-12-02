---
title: Design and threat model
nav_order: 10
---

# Design and threat model
{: .no_toc }

A technical description for reviewers. The user-level summary is on the [Security]({% link security.md %})
page. The implementation is in [`src/ChaffCore`](https://github.com/asulwer/ChaffVault/tree/main/src/ChaffCore)
(`Crypto.cpp`, `Engine.cpp`, `Whitening.cpp`). Critique is welcome; see the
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
| Encryption | Cascade of 1–3 keystreams: AES-256, Serpent-256, Twofish-256, Camellia-256, ARIA-256, CAST-256 in CTR mode; XChaCha20, XSalsa20 |
| Authentication | HMAC-SHA512, truncated to 256 bits |
| Keyed permutations / PRF | AES-256-CTR keystream |
| Randomness | Windows system RNG mixed with RDSEED/RDRAND through SHA-512, expanded with AES-256-CTR |

Libraries: Crypto++ 8.9, Argon2 reference implementation (20190702).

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
setKey  = KDF(secret, salt || label || "/set/"    || id)                -> 64 bytes
whiteKey= KDF(D,      salt || label || "/whiten/" || id)                -> 64 bytes
keyfileDigest = SHA-512(fixedLabel || keyfile contents)                 (empty if no keyfile)
```

Disabled passwords B, C, D are replaced by A. `label` and `id` identify the container format (see
[formats](#formats)). From `setKey`, HKDF-SHA512 (salt = container salt, info = label/id/purpose)
derives: the layer seed (and from it one 256-bit key and IV per cascade layer, bound to the layer slot and
cipher id), a 16-byte descriptor mask, the 64-byte MAC key, and the scrambling key and IV. From
`whiteKey`: the whitening key and IV.

All passwords are hashed **in one derivation**, so independent passwords multiply the attacker's work
(no per-password precomputation). `whiteKey` depends on D alone because the secret and the decoy must
share the same whitening permutation.

## Payload stream

Each payload (secret or decoy) is encoded as a logical stream of `X = n·d` bytes:

```
offset 0      tag0[32]
offset 32     descriptor[16]                 = (count, id1, id2, id3, 0^12) XOR mask
offset 48     ciphertext[X - 80]             = inner XOR K1 XOR K2 XOR K3
offset X-32   finalTag[32]

inner = magic[8] || LE64(P) || random[160] || plaintext[P] || random padding
magic = label[0..4] || 03 01 A5 3C
```

* `K1..K3` are the keystreams of the selected ciphers, each with an independent key. XOR of independent
  keystreams is at least as strong as the strongest one.
* `finalTag = HMAC(macKey, label||"/final"||LE64(X)||id || stream[32 .. X-32))` (encrypt-then-MAC over the
  descriptor and all ciphertext).
* `tag0 = HMAC(macKey, label||"/tag0"||LE64(X)||id || stream[32 .. min(L0, X-32)))` authenticates the
  first segment, so a wrong password, aspect or noise level is rejected before any output, and the
  descriptor is authenticated before use.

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

## Formats

A format fixes the KDF parameters, the segment size and the domain-separation `label`. Formats are never
modified after release; new ones are added. Golden containers for each format are part of the test suite.

| id | KDF | label | status |
|---|---|---|---|
| 2 | Argon2id 256 MiB, t = 4, p = 4 | `CHV2` | default |
| 1 | scrypt N = 2^17, r = 8 | frozen legacy bytes | supported |
| 3 | Argon2id 1 GiB, t = 3, p = 4 | `CHV3` | optional |

Unlock tries the formats in this order (default first, most expensive last). Format 3 derives its keys
one after the other rather than in parallel, so it never needs more than 1 GiB at once; if that memory is
not available, Unlock skips the format and says so.

## Threat model

### Attacker with the locked file (offline)

* **Goal: recover the plaintext.** Requires the credentials: each candidate set of passwords costs one
  full memory-hard derivation (plus the white-key derivation). With the generated six-word passphrase
  (≈ 77 bits) exhaustive search is infeasible. Weak passphrases are refused at lock time (estimated
  ≥ 60 bits for the set; the estimator is heuristic).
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
* **Size overhead** is at least ~4× (by design of the noise layer).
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
  placed next to the executable, for example in a Downloads folder, is never loaded.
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
* **Fuzzing**: `tests/Fuzz` runs the engine under libFuzzer and AddressSanitizer with random, damaged and
  round-trip inputs, in CI on every engine change and weekly.
