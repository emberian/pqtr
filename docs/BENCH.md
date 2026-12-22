# Construction A measurements

Local arm64 macOS, 2026-12-21, Rust 1.98.0-nightly, Criterion 0.8.2. Run
`cargo bench --locked -p pqtr-sched --bench schedule`. The workspace bench
profile uses thin LTO, one codegen unit and debug symbols. Times are Criterion
point estimates with 95% intervals from 10 flat samples, 300 ms warmup and a
1 s measurement target extended to fit at least 10 iterations. The machine was
shared (load average about 7 on 12 cores). Treat the last digits as descriptive.

**What stands.** Every byte count below was measured again at commit `2664a08` (2026-12-22) and is
unchanged (`cargo bench -p pqtr-sched --bench schedule -- --test` prints them). **Every time below
was measured at commit `4af7e14` (2026-12-21)** and is stale: later commits changed what each
bench calls. They wait for a quiet machine.

| Table | Commits since that changed what is timed |
|---|---|
| Per message | `8349f37` ticketed lanes, `0985c8c` a decapsulation key opens a roster position, `8ec0d39` context read from the header, `ef85f5a` ChaCha20 on NEON (seal and open), `9848907` cells of one size, `446d7ac` and `405902e` the GF(2^16) kernel (split and interpolation) |
| Per validator | `8349f37` ticketed lanes, `bde1f3f` ticket vector, `1b21b90` a member sums only its lane's batch |
| Extensions | as "Per message", and `8c42050` ticket rows |
| Linear release | `b47171a` a copied order no longer isolates an honest one, `3ed4f9d` the pad is added in the field, `1b21b90` a member signs its sum, `ef85f5a` ChaCha20 on NEON, wrong sums located by `pqtr_arith::rs` |
| Shared randomness (not used) | a calculation; unaffected |

## Per message

32 plaintext bytes and sender context `auction`. Threshold is floor(2n/3)+1.
Wire size is the length of the returned byte vector: header, all wraps, body
commitment and tags. For one roster it is 168 + 1120n + plaintext length
(169 + 1140n in the first version, 166 + 1120n before tags gained a kind
byte and the header a mode byte). The byte counts below are for the current
format; the times were measured on the 166 + 1120n format, which differs
only by those two bytes. A later re-run on a busier machine gave wider
intervals and is not used. Each fixture checks a round trip and a refusal with
one release fewer.

| Members | t | Bytes | Before | Encrypt ms | Decrypt ms |
|---:|---:|---:|---:|---:|---:|
| 16 | 11 | 18,120 | 18,441 | 0.212 (0.210–0.214) | 0.563 (0.556–0.571) |
| 32 | 22 | 36,040 | 36,681 | 0.469 (0.462–0.476) | 1.140 (1.133–1.148) |
| 100 | 67 | 112,200 | 114,201 | 1.601 (1.596–1.608) | 3.665 (3.656–3.675) |
| 128 | 86 | 143,560 | 146,121 | 2.108 (2.094–2.125) | 4.798 (4.777–4.822) |
| 2,000 | 1,334 | 2,240,200 | 2,280,201 | 66.35 (66.08–66.70) | 192.5 (187.6–198.6)* |
| 2 of 3 guardians AND 67 of 100 | — | 115,601 | — | 1.690 (1.685–1.695) | 3.770 (3.761–3.779) |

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
derivation through the GGM tree (232 levels per path, shared prefixes
derived once), all ML-KEM key generations, hashing, tree construction and
drop. Verification times one release against its trusted root using Keccak
only.

| Slots | Commit ms | Before GGM | Depth | Release bytes | Verify µs |
|---:|---:|---:|---:|---:|---:|
| 10,000 | 243.7 (242.5–245.0) | 173.9 | 14 | 594 | 4.32 (3.93–5.02)* |
| 100,000 | 4,092 (3,420–4,713)† | 1,600.6 | 17 | 690 | 4.60 (4.59–4.61) |

\* From the run before the GGM change; verification does not touch the
master. † Busy machine, wide interval.

A release is 146 + 32d bytes: the tag (kind byte included), the seed, the
key hash and the path. Raw public keys alone cost 11.84 MB and 118.4 MB per
validator, before paths and metadata.

Resolving a lane (`Master::resolve`: release, then puncture every outcome
of the lane) takes 0.315 ms (0.311–0.318), measured before the prefix field
grew from 29 to 33 bytes. After resolving 1,000 two-outcome lanes, in order
or in a scattered order, the master holds 192 subtree roots: 12,096 bytes
then, 12,864 bytes in the current 67-byte node format.

## Extensions (n = 100, t = 67, 32-byte plaintext)

| Operation | Bytes | Time |
|---|---:|---:|
| `encrypt_to` (to a recipient) | 113,288 | 1.647 ms (1.639–1.656) |
| `decrypt_as` | | 3.791 ms (3.782–3.799) |
| `seal_branches`, 3 outcomes | 112,205 each | 4.936 ms (4.925–4.947) for all three |

## Linear release (256 ticks of 32 bits, t = floor((n − 1)/3) + 1, batch of 100 orders)

| n | t | Order bytes | Seal ms | Member sum ms | Combine ms | Combine with (n − t)/2 wrong sums ms |
|---:|---:|---:|---:|---:|---:|---:|
| 16 | 6 | 34,935 | 0.354 (0.353–0.355) | 7.41 (7.35–7.46) | 5.68 (5.65–5.71) | 5.79 (5.69–5.95) |
| 100 | 34 | 212,343 | 8.63 (8.58–8.69) | 35.3 (35.2–35.5) | 36.6 (36.4–36.9) | 36.9 (36.5–37.2) |

A member's sum is one decapsulation and one 1 KB pad per order, plus key
regeneration and the puncture. Combining hashes every order for the batch
digest (21 MB at n = 100), interpolates once per tick and checks the other
sums; with wrong sums it locates them once on a random combination
of ticks. Each member sends 1,024 bytes per batch.

## Shared randomness (not used)

One shared K-PKE "u" per slot plus 128 bytes of "v" per member would give
about 1,126 + 128n + 32 bytes: 3,206, 13,958 and 257,158 bytes at n = 16, 100
and 2,000. `crates/pqtr-sched/research/shared_randomness.py` shows why it is
not used: three rogue keys, or about 1,000 opened honest members, recover
the shared randomness and every other member's share.
