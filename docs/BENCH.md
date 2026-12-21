# Construction A measurements

Local arm64 macOS, 2026-12-21, Rust 1.98.0-nightly, Criterion 0.8.2. Run
`cargo bench --locked -p pqtr-sched --bench schedule`. The workspace bench
profile uses thin LTO, one codegen unit and debug symbols. Times are Criterion
point estimates with 95% intervals from 10 flat samples, 300 ms warmup and a
1 s measurement target extended to fit at least 10 iterations. The machine was
shared (load average about 7 on 12 cores). Treat the last digits as descriptive.

## Per message

32 plaintext bytes and sender context `auction`. Threshold is floor(2n/3)+1.
Wire size is the length of the returned byte vector: header, all wraps, body
commitment and tags. For one roster it is 166 + 1120n + plaintext length
(previously 169 + 1140n). Each fixture checks a round trip and a refusal with
one release fewer.

| Members | t | Bytes | Before | Encrypt ms | Decrypt ms |
|---:|---:|---:|---:|---:|---:|
| 16 | 11 | 18,118 | 18,441 | 0.212 (0.210–0.214) | 0.563 (0.556–0.571) |
| 32 | 22 | 36,038 | 36,681 | 0.469 (0.462–0.476) | 1.140 (1.133–1.148) |
| 100 | 67 | 112,198 | 114,201 | 1.601 (1.596–1.608) | 3.665 (3.656–3.675) |
| 128 | 86 | 143,558 | 146,121 | 2.108 (2.094–2.125) | 4.798 (4.777–4.822) |
| 2,000 | 1,334 | 2,240,198 | 2,280,201 | 66.35 (66.08–66.70) | 192.5 (187.6–198.6)* |
| 2 of 3 guardians AND 67 of 100 | — | 115,598 | — | 1.690 (1.685–1.695) | 3.770 (3.761–3.779) |

\* Measured once, before a fix that removed a second key generation per
admitted release. That fix cut decryption by 12–21% at n = 16 to 128 (the
first-run figures were 0.637, 1.403, 4.609 and 5.827 ms), so expect roughly
150–170 ms at n = 2000; this row was not re-run.

Decryption is slower than before (2.27 ms at n = 100, 47 ms at n = 2000)
because it now re-encapsulates every wrap after reconstructing the key, so
that a malicious sender cannot make openers disagree. That costs one ML-KEM
encapsulation per leaf.

Both sides reuse an authenticated Access object. Key retrieval, key-path
checks, public key validation and release creation are setup. Encryption
includes OS randomness, derivation of all coefficients and coins, sharing,
all encapsulations and body sealing. Decryption uses the first qualified
releases from singleton epochs (zero siblings), and includes seed path
verification, key regeneration and comparison, decapsulation of the planned
leaves, interpolation, re-encryption of all wraps and body opening. No
network, consensus or on-chain costs.

## Per validator

Sorted inputs, two outcomes per round. Commit includes ordering, seed
derivation, all ML-KEM key generations, hashing, tree construction and drop.
Verification times one release against its trusted root using Keccak only.

| Slots | Commit ms | Depth | Release bytes | Verify µs |
|---:|---:|---:|---:|---:|
| 10,000 | 173.9 (159.2–197.3) | 14 | 593 | 4.32 (3.93–5.02) |
| 100,000 | 1,600.6 (1,582.6–1,626.9) | 17 | 689 | 4.68 (4.59–4.78) |

A release is 145 + 32d bytes: the seed, the key hash and the path. The key
hash adds 32 bytes over the previous format and binds seed and key in one
leaf. Raw public keys alone cost 11.84 MB and 118.4 MB per validator, before
paths and metadata.

## Shared randomness (not used)

One shared K-PKE "u" per slot plus 128 bytes of "v" per member would give
about 1,126 + 128n + 32 bytes: 3,206, 13,958 and 257,158 bytes at n = 16, 100
and 2,000. `crates/pqtr-sched/research/shared_randomness.py` shows why it is
not used: three rogue keys, or about 1,000 opened honest members, recover
the shared randomness and every other member's share.
