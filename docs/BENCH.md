# Construction A measurements

One local arm64 macOS run on 2026-12-21, Rust 1.98.0-nightly, Criterion 0.8.2.
Run `cargo bench --locked -p pqtr-sched --bench schedule`. The workspace bench
profile uses thin LTO, one codegen unit and debug symbols. Times are Criterion
point estimates with 95% intervals from 10 flat samples, 300 ms warmup and
a 1 s measurement target extended to fit at least 10 iterations. The machine
was shared. Treat the last digits as descriptive.

## Per message

32 plaintext bytes and sender context `auction`. Threshold is floor(2n/3)+1.
Wire size is the length of the returned byte vector, including the entire
header, all wraps, body commitment and tags. General size is 169 + 1140n +
plaintext length. Each fixture checks a round trip and refusal at t−1.

| Members | t | Bytes | Encrypt ms | Decrypt ms |
|---:|---:|---:|---:|---:|
| 16 | 11 | 18,441 | 0.248 (0.235–0.266) | 0.332 (0.327–0.337) |
| 32 | 22 | 36,681 | 0.506 (0.500–0.513) | 0.715 (0.701–0.730) |
| 100 | 67 | 114,201 | 2.003 (1.897–2.105) | 2.267 (2.248–2.283) |
| 128 | 86 | 146,121 | 2.226 (2.215–2.237) | 2.932 (2.910–2.956) |
| 2,000 | 1,334 | 2,280,201 | 66.832 (66.608–67.095) | 47.055 (46.655–47.322) |

Both sides reuse an authenticated Access object. Key retrieval, key-path
checks, public key validation and release creation are setup. Encryption
includes OS randomness, sharing, all KEM/DEM wraps and body sealing.
Decryption uses the first t releases from singleton epochs (zero siblings),
including seed verification, key regeneration and comparison, private key
validation, decapsulation, interpolation and body opening. The next table
measures deeper paths separately. No network, consensus or on-chain costs.

## Per validator

Sorted inputs, two outcomes per round. The seed column includes ordering,
derivation, hashing, tree construction and drop. Both trees includes the same
work plus all ML-KEM key generations, public key storage and key commitments.
The full 100,000-slot measurement had two high outliers. The harness checks
the two ways of obtaining a seed root agree. Verification times one decoded
release against its trusted root using Keccak only.

| Slots | Seed tree ms | Both trees ms | Depth | Release bytes | Verify µs |
|---:|---:|---:|---:|---:|---:|
| 10,000 | 12.76 (12.38–13.13) | 163.36 (162.06–164.37) | 14 | 561 | 3.755 (3.742–3.769) |
| 100,000 | 121.39 (121.18–121.59) | 1,735.6 (1,617.3–1,904.7) | 17 | 657 | 4.452 (4.440–4.466) |

Raw public keys alone cost 11.84 MB and 118.4 MB per validator respectively,
before paths and metadata. Two independent releases take 1,122 or 1,314
bytes. A chain integration can stage the openings separately under one
registry record when transaction space is tight.
