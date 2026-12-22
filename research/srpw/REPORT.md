# S with ramp-packed sliced wraps

## 2026-12-21 · Rust implementation and measurements

### Result

The standalone crate implements the full honest-registration path for ranks 4 and 5. Ramp wraps cost 4 B per member. Exact128 costs 32 B per member and leaves 128 bits of key uncertainty at t − 1. At rank 5, ramp ciphertext overhead is 2,448 / 3,984 / 10,128 B at N = 128 / 512 / 2,048. The dominant fixed cost is still the directory. At N = 2,048 the rank-5 committee registers 17,039,360 B per slot before proofs.

### Using the crate

See [the measurement example](examples/measure.rs) for a complete call sequence. Each member independently calls `Setup::register` with the same public setup, slot and its own zero-based roster index. The sender calls `Setup::committee` with the ordered registration bytes, threshold and mode, then `Committee::encrypt` with the 32-byte block hash. A validator consumes its slot secret with `Secret::release`. Anyone can call `Committee::check` or pass releases directly to `Committee::combine`. Combination checks every supplied release, rejects duplicates and returns the first t verified keys, reusable through `Combined::decrypt` on the whole block. Invalid releases identify the offending roster index. A collector can discard them and retry.

The release check bounds both z and the centered residual u − Aᵀz by 2. The 9-bit SHAKE256 monomial challenge uses the reference encoding of member, slot and block hash. Individual challenges can coincide across blocks. The sibling-block test exercises the whole quorum. The roster digest, policy, slot and full block hash bind the coins and authenticated payload. Applications must authenticate registration and release metadata and enforce one release per pair across restarts.

### Choices and wire format

- [Construction S §4](../silent-tibe/REPORT.md) supplies the common matrix, ternary keys, full columns and flooding. [RPW §3](../ef-beyond/REPORT.md) supplies the evaluation points, bit order and sliced wraps. The matrix is in negacyclic NTT form. Wraps evaluate only the requested prefix by direct convolution. All packed fields start with the low bits. Coefficients of z are encoded as z + 2.
- For N up to 128, 256, 512, 1,024 and 2,048 respectively, use the next row of [the parameter table](../silent-tibe/out/params.json). Modulus bits are 24, 25, 25, 26, 26. The primes are 16,760,833, 33,550,337 and 67,104,769. Rank 4 uses 11 bits for c1 throughout. Rank 5 uses 12, 11, 12, 11, 12. The Python RPW run uses larger moduli at 128 and 512. The cross-check uses the common 25-bit row at 256.
- The sender draws the 32-byte key and independent uniform mask words directly. This random tape defines the polynomial values at N+1 through N+t. Members receive evaluations at 1 through N. After opening, interpolation recovers the **entire tape**. SHAKE256 over the tape and public context regenerates r, e1 and the flooding coins. This keeps the sharing rank argument valid and lets the opener require byte equality of all wraps, including absent members' wraps. Interpolation is quadratic at fixed quorum fraction.
- The ciphertext is compressed c1, two-bit wraps in roster order, then ChaCha20-Poly1305 ciphertext and a 16-byte tag. Each encryption uses a fresh single-use key and the zero nonce. Associated data commits to the context and entire header. The roster, mode, threshold, slot, member indices and block hash are supplied externally. No seed, proof, signatures or framing are counted.
- Ramp requires t ≥ 16. At N = 16 the only such policy is 16-of-16 with zero privacy against positive numbers of shares. Exact128 uses eight parallel GF(2¹⁶) polynomials with two key words each, equivalent to using an eight-dimensional symbol over the same base field at base-field points. It requires t ≥ 2. The perfectly private share counts are t − 16 and t − 2. At t − 1 the two modes leave 16 and 128 unknown key bits respectively. These counts apply to shares alone. “Exact” here has the report's classical key-search meaning. It does not promise perfect privacy at t − 1 or 128-bit quantum security.
- For any distinct t member points, interpolation is unique. For any m ≤ t − ℓ observed points and ℓ key points the evaluation map has rank m + ℓ by the Vandermonde determinant. Thus every observed tuple has the same number of completions for every key. Above this bound, each additional observation fixes one more symbol per polynomial. In the third/third policy t = N − floor((N−1)/3), the measured sizes give t = 86, 342, 1,366. The ramp perfectly hides the key from 70, 326, 1,350 shares, exceeding the respective fault counts 42, 170, 682.

### Measurements

Run `cargo run --locked --release --example measure` from this crate. All operations are single-threaded with the directory already decoded. Encrypt, combine and decrypt are wall-clock medians of seven runs after one warm-up, using a fresh ciphertext with 256 payload bytes each time. Release is the elapsed time to release all N secrets divided by N, shared across modes. Combine includes public verification of t keys once per block. Decrypt includes interpolation, full re-encryption and AEAD verification per transaction. Every timed opening checked the plaintext. CT is overhead in bytes, so add the payload length. Pair is per member per slot, release per member per block.

| K | N | Mode | CT B | Pair B | Release B | Encrypt ms | Release µs | Combine ms | Decrypt ms |
|---:|---:|:---|---:|---:|---:|---:|---:|---:|---:|
| 4 | 128 | Ramp | 1,936 | 6,144 | 384 | 1.679 | 4.607 | 11.233 | 6.144 |
| 4 | 128 | Exact128 | 5,520 | 6,144 | 384 | 11.474 | 4.607 | 7.811 | 19.271 |
| 4 | 512 | Ramp | 3,472 | 6,400 | 384 | 10.193 | 5.816 | 31.936 | 15.348 |
| 4 | 512 | Exact128 | 17,808 | 6,400 | 384 | 70.655 | 5.816 | 33.990 | 94.184 |
| 4 | 2,048 | Ramp | 9,616 | 6,656 | 384 | 53.106 | 8.529 | 107.398 | 71.466 |
| 4 | 2,048 | Exact128 | 66,960 | 6,656 | 384 | 279.123 | 8.529 | 112.470 | 416.544 |
| 5 | 128 | Ramp | 2,448 | 7,680 | 480 | 2.616 | 7.288 | 7.742 | 3.784 |
| 5 | 128 | Exact128 | 6,032 | 7,680 | 480 | 14.419 | 7.288 | 9.260 | 25.497 |
| 5 | 512 | Ramp | 3,984 | 8,000 | 480 | 12.474 | 6.982 | 36.883 | 21.072 |
| 5 | 512 | Exact128 | 18,320 | 8,000 | 480 | 57.738 | 6.982 | 29.854 | 88.454 |
| 5 | 2,048 | Ramp | 10,128 | 8,320 | 480 | 56.166 | 7.781 | 132.053 | 85.994 |
| 5 | 2,048 | Exact128 | 67,472 | 8,320 | 480 | 286.057 | 7.781 | 124.264 | 436.363 |

These are the final run's numbers. Shared-host scheduling matters. For example, rank-4 ramp combination at N = 2,048 took 230 ms in the earlier run and 107 ms here. Combination runs the same checks for either mode. Do not infer a mode advantage from small timing differences.

### Checks

Twelve tests passed, zero failed, including the normally ignored Python comparison. The command below requires Python 3 with NumPy (tested with 2.5.5). Clippy also passed with warnings denied.

```sh
cargo test --locked --lib -- --include-ignored tests::python_reference tests::release_mutations tests::ciphertext_mutations tests::round_trip tests::committee_limits field::every_seventeen field::tests ring::tests cipher::tests
cargo clippy --locked --all-targets -- -D warnings
```

| Test names | Count | Evidence |
|:---|---:|:---|
| `round_trip_16`, `round_trip_128`, `round_trip_512` | 3 | Both ranks and policies, forward, reversed and strided selections, sibling ciphertext rejection, t − 1 rejected. |
| `every_four_of_eight`, `every_seventeen_of_nineteen` | 2 | All 70 Exact128 and 171 ramp subsets recover all input words. |
| `privacy_rank` | 1 | Unit-mask images at N = 32. At 4, 5, 6, 7 observed shares, ranks are 4, 5, 5, 5 for t = 21 ramp and 32, 40, 40, 40 for t = 7 Exact128. |
| `negacyclic_products` | 1 | NTT and sliced products agree with direct signed convolution at all three primes. |
| `committee_limits`, `release_mutations` | 2 | Bounds, noncanonical pair, duplicate, wrong block, truncated, out-of-range and in-range changed releases. The error includes the member. |
| `ciphertext_mutations`, `reauthenticated_absent_wrap` | 2 | Changed c1, selected and absent wraps, body, tag, truncations. A sender-generated valid tag on an inconsistent absent wrap still fails. |
| `python_reference` | 1 | Fixed seeds at K = 4, N = 256, t = 171 ramp. All 1,638,400 registration bytes, 98,304 release bytes and 2,432 header bytes match. |

[The Python adapter](reference.py) runs the existing RPW ring, challenge, sharing, interpolation and rounding functions, checks all recovered shares and also checks the first member against the original S model. It supplies common SHAKE and Box–Muller coins and a byte encoding where the originals have arrays. The originals omit AEAD and full re-encryption. Their default random transcripts are not wire formats. The first comparison caught a threshold endianness mismatch in the adapter, corrected to big-endian before the passing run.

[Source mutation run](mutations.py) with `python3 mutations.py` in a scratch copy gave three passing baseline tests and **4/4 detected changes**. Disabling the residual check or the duplicate check independently failed `release_mutations`. Skipping header equality failed `reauthenticated_absent_wrap`. Suppressing the first mask point (49) in the ramp rank fixture failed `privacy_rank`. The runner requires the named test to fail, so a compilation failure cannot count as detection. The first scratch run reused the ordinary package name and left a stale mutant binary in the shared target. The runner now names the scratch package separately. All 12 original tests passed immediately after the isolated run.

### Registration proof budget and remaining work

**Honest registrations only.** The public release check happens after encryption. It cannot replace the missing admission proof before a sender shares randomness across recipients. Rank 5 is the higher-security candidate from the design reports. This implementation makes no ≥128-bit security claim.

For E slots, one extractable zero-knowledge proof per member per epoch must bind the member, epoch, ordered slot list, setup and every pair. Its witness is 4K·256·E ternary coefficients. Its relation checks two transposed matrix products per slot with ternary errors, or 2K·256·E scalar equalities modulo q plus ternary membership for all witnesses. Extraction has to cover concurrently registered members. A commitment to the directory can shorten the statement but validators still need the columns.

As a sizing target, allow a proof to add 10% of the pair stream. At K = 5 and N = 128 this gives the following budgets per member. Epoch lengths are illustrative.

| Slots | Ternary coefficients | Pair stream B | 10% proof budget B | 64 KiB proof amortized B/slot |
|---:|---:|---:|---:|---:|
| 32 | 163,840 | 245,760 | 24,576 | 2,048 |
| 256 | 1,310,720 | 1,966,080 | 196,608 | 256 |
| 1,024 | 5,242,880 | 7,864,320 | 786,432 | 64 |

At 256 slots a hypothetical 64 KiB batch proof adds 3.33% at rank 5 or 4.17% at rank 4 (N = 128). For comparison, the 26 KB per-key figure in [S §4.5](../silent-tibe/REPORT.md) would cost about 13.3 MB per member for 512 columns if paid separately. These are budgets and a baseline, **not measured batch proof sizes**. The next decision needs a concrete proof, its extraction argument, and prover and verifier costs for that million-coefficient witness. No proof was built.

Other open items are S's adaptive-release argument, a justified failure tail, and implementation hardening. The rounded floating-point normals, table-based field arithmetic and ordinary memory handling are research choices. No constant-time, secure erasure or crash-persistent one-use guarantee is provided. The measured round trips cannot establish a rare-event bound.
