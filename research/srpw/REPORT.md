# S with ramp-packed sliced wraps

The section of 2026-12-22 at the end adds the proof of well-formed keys and changes the registration calls. The section of 2026-12-21 is kept as written; where it says registrations are assumed honest, or treats rank 4 and rank 5 alike, the later section replaces it. **Rank 5 is the specified parameter set** (`Setup::new`); rank 4 is kept as a labelled comparison (`Setup::comparison_rank_4`). The proof system's specification and proofs are in [SOUNDNESS.md](SOUNDNESS.md).

## 2026-12-21 · Rust implementation and measurements

### Result

The standalone crate implements the full honest-registration path for ranks 4 and 5. Ramp wraps cost 4 B per member. Exact128 costs 32 B per member and leaves 128 bits of key uncertainty at t − 1. At rank 5, ramp ciphertext overhead is 2,448 / 3,984 / 10,128 B at N = 128 / 512 / 2,048. The dominant fixed cost is still the directory. At N = 2,048 the rank-5 committee registers 17,039,360 B per slot before proofs.

### Using the crate

See [the measurement example](examples/measure.rs) for a complete call sequence. Each member independently calls `Setup::register` with the same public setup, slot and its own zero-based roster index. The sender calls `Setup::committee` with the ordered registration bytes, threshold and mode, then `Committee::encrypt` with the 32-byte block hash. A validator consumes its slot secret with `Secret::release`. Anyone can call `Committee::check` or pass releases directly to `Committee::combine`. Combination checks every supplied release, rejects duplicates and returns the first t verified keys, reusable through `Combined::decrypt` on the whole block. Invalid releases identify the offending roster index. A collector can discard them and retry.

The release check bounds both z and the centered residual u − Aᵀz by 2. Member i's challenge for a block is the i-th symbol of a Reed–Solomon codeword of the block hash, read as one of the 512 signed monomials (`src/index.rs`): over GF(2^9) with k = 29 up to 512 members, so two different block hashes give the same challenge to at most 28 members; above 512 members over GF(2^10) or GF(2^11), keeping the low 9 bits of the symbol, with at most 50 or 92. The sibling-block tests search for the pair of block hashes with the most shared challenges at 128 members and build the worst pair at the boundary (`sibling_blocks_from_a_pair_search_stay_closed`, `sibling_blocks_open_exactly_below_f_plus_k`). The roster digest, policy, slot and full block hash bind the coins and authenticated payload. Applications must authenticate registration and release metadata and enforce one release per pair across restarts.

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

## 2026-12-22 · Proof that registered keys are well formed

Tags: [READ] read in this lane, [RAN] run in this lane on a shared Linux build host, [INFERRED] this lane's reasoning or arithmetic, checked by nobody.

### Result

A member now posts, for an epoch of up to 256 slots, its pairs and **one proof that every column is Āᵀx + x′ with x and x′ ternary**. `Setup::admit` checks it, and `Setup::committee` accepts only admitted registrations. The proof uses hashes only and adds no slack: the bound it proves is the bound honest keys satisfy. [SOUNDNESS.md](SOUNDNESS.md) specifies it and proves knowledge soundness (error at most Q·2^−128.88 + 3Q²·2^−256 for a prover with Q oracle queries), zero knowledge and binding to the member, epoch and pairs.

| | rank 5, the specified set | rank 4, for comparison |
|---|---|---|
| Proof, per member per epoch of 256 slots (N = 128 / 512 / 2,048) | 668 / 688 / 723 kB | 553 / 578 / 594 kB |
| Per slot | 2.6 to 2.8 kB | 2.2 to 2.3 kB |
| Added to the pair stream | 34 % | 35 % |
| Against the 64 KiB guess above | 10.2 to 11.0 times | 8.4 to 9.1 times |
| Prove, one thread (loaded host) | 1.7 to 2.2 s | 1.6 to 1.8 s |
| Verify, one thread | 73 to 102 ms | 63 to 85 ms |

Rank 5 is specified because of the last table of this section: a member may register keys of the largest norm the proof admits, and at rank 4 that member's own wrap can then fail to decode with a bound of 2⁻⁹⁸ per coefficient (at N = 128, 512, 2,048), short of the 2⁻¹²⁸ target. At rank 5 **with c1 at 12 bits for every N** the bound is 2⁻¹⁵⁸ or better at every committee size. A referee (REFEREE.md) found that the crate as first committed today kept 11 bits at rank 5 for N in 129–256 and 513–1,024, where the worst key had only 11.15 to 11.72 standard deviations (2⁻⁹³·⁵ to 2⁻¹⁰³), worse than rank 4 at the same N. That is fixed: `Setup` now uses 12 bits at rank 5 always, which costs 160 B per ciphertext in those two ranges.

The proof's size does not depend on the number of slots it covers [INFERRED from its layout; one size built]. It is 145 opened columns, each the size of one registered column, so a longer epoch amortises it further. That needs a change that is not built (below).

Not done: a run that shows a malformed key reading other members' wraps. The harm is argued below and not demonstrated; see "What is not done".

### The statement, and which bounds matter

For member i, epoch e, slots σ₀..σ₀+E−1 and posted pairs (a_s, b_s): **there are x_s, y_s with every coefficient of x_s, a_s − Āᵀx_s, y_s and b_s − Āᵀy_s in {−1, 0, 1}.** Exact, for all 2E columns at once.

Why these bounds [INFERRED, from silent-tibe §4.3 and §4.4, READ]:
- The sender's wrap for member i is ⟨u_i, r⟩ + noise + share, with one r for all members. If u_i = Āᵀz + z′, the wrap is ⟨z, c1⟩ plus the hint ⟨z′, r⟩ − ⟨z, e1⟩ plus flooding, and the flooding is sized for hints of l1 norm at most 512 per ring element: B = N·2K·L², L = 512.
- So **both** norms matter. A large z′ gives a large multiple of r. A large z gives a large multiple of e1, which with c1 is as good. A column that is not near the lattice at all (z′ arbitrary) is the same failure at full scale: the wrap of that member is then a rounded linear form in r chosen by the member, read through two bits per coefficient.
- Ternary x, x′, y, y′ give z = x + c·y and z′ = x′ + c·y′ with l1 norm at most 512, which is the L the flooding assumes. A proof with slack s in the infinity norm would multiply L, the flooding and so the modulus by s. This proof has s = 1.
- Knowledge matters beside the bound: the reduction needs the openings of the corrupt members' keys to write their hints. A key copied from an honest member has an opening its poster does not know. The proof is bound to the member and epoch, so it cannot be reposted, and a poster without the opening has no proof.
- What the proof does not show: that the keys are distributed as honest keys are. A member may post keys with every coefficient ±1. That is inside the flooding bound, and it costs correctness of that member's own wrap only (see "Parameters").

### The proof system

**Choice.** VOLE-in-the-head as in `sampled-dealing/slotkeys` commits every witness element once per repetition. Here the witness is 2·K·256·E elements of Z_q at 25 bits: 524,288 at rank 4. With 13 to 20 repetitions that is 21 to 33 MB per member per epoch, 13 to 20 times the pairs [INFERRED]. So the proof is sublinear instead: interleaved Reed–Solomon rows with Merkle-committed columns [READ eprint 2022/1608, §4.1–4.7 of the extracted text], with the row test taken at the unique decoding radius [READ eprint 2020/654, Theorems 1.2 and 1.6 and Remark 1.2].

**Layout.** This is where the statement's shape is used [INFERRED as a construction].
- Row r holds coefficient r of every secret column, as the values on a subgroup S of order ℓ = 512 of a polynomial p_r of degree below k = ℓ + t. The t extra coefficients are random.
- A column of the encoded matrix is then p(η) in Z_q^(256K), a ring vector. The matching column of the error rows is C(η) − Āᵀp(η), where C is the same encoding of the public columns. **The errors are never committed**, and the relation to Ā needs no separate test: the verifier applies Āᵀ to each opened column itself.
- The verifier draws α and γ in the degree-6 extension of Z_q and receives
  - w = B₀ + Σ α_r p_r + Σ α_{m+i} b_i, of degree below k;
  - g = (Σ γ_r (p_r³ − p_r) + Σ γ_{m+r} (e_r³ − e_r)) / (X^ℓ − 1) + b₁ + X^ℓ b₂ + X^{2ℓ} b₃.
- It opens t columns and checks both at each. Sending the quotient g forces the cubic sum to vanish on S, which says every coefficient is a root of v³ = v.
- B₀, b₁, b₂, b₃ are committed random rows over the extension. The b_i are rows of the tested code, so the mask of g is a polynomial wherever the rows agree with codewords. Ligero masks its quadratic test with an untested row of higher degree; with that, my count of passing columns was (1 + 3k/n)/2 of the columns, against (1 + k/n)/2 here, which is 192 queries against 145.
- Moduli: the three primes have 2-adicity 12 or 14, so the code lives on two cosets of the subgroup of order 4,096 (n = 8,192 columns) and S inside that subgroup. The extension is Z_q[T]/(T⁶ − T − a) with the least a that passes Rabin's test, checked at construction; T⁶ − a is reducible at the 25-bit prime.

**Parameters** (`Shape::standard`, the same for the three moduli): ℓ = 512, n = 8,192, t = 145, k = 657, g of 1,681 coefficients, 24 blinding rows beside the 256K witness rows. Hash: SHAKE256 with 32-byte digests, 16-byte salts on the leaves.

**Soundness against a grinding prover** [INFERRED; proved in SOUNDNESS.md §4, Theorem 1, which has the exact events and a first-stage error of n/q⁶, below the (2n + 1)/q⁶ quoted here; this is the lesson of the slotkeys proof, whose first parameters priced the stages as one].
- Challenges: ch1 = H(statement, Merkle root) gives α and γ. ch2 = H(ch1, w, g) gives the t columns. The statement digest holds the setup domain, member, epoch number, first slot, slot count, the shape and every pair.
- Stage 1, over α and γ. With e = ⌊(n − k − 1)/2⌋: a matrix more than e columns from the code yields a combination within e of a codeword with probability at most n/q⁶ (Theorem 1.6, extension field by Remark 1.2); a column off the decoded rows passes the first check against the honest w with probability 1/q⁶; rows that decode to a non-ternary witness or error give a sum vanishing on S with probability 1/q⁶. Total at most (2n + 1)/q⁶ = 2⁻¹³⁰ at the 24-bit prime, smaller at the others.
- Stage 2, over the columns. If no stage-1 event happened and the statement is false, at most max(n − e − 1, k − 1 + e, 4ℓ + t − 1) = 4,424 of 8,192 columns pass, whatever w and g are. 145 queries: 2⁻¹²⁸·⁹. One query fewer falls short [RAN `the_standard_shape_gives_128_bits_at_each_stage`].
- A prover that grinds retries stage 1 by changing the commitment and stage 2 by changing w or g. Each try at either stage succeeds with probability at most 2⁻¹²⁸, so the cost is the smaller of the two stage costs and not their product. Both are 2¹²⁸.
- **Grinding across the batch gains nothing** because there is no per-slot object to grind: one commitment, one α and γ, one set of columns for all 512 columns of keys. One false coefficient in one slot makes the one cubic sum false. Changing any pair changes the statement digest and so ch1; that is one more stage-1 try.
- Extraction: the witness is decoded from the committed columns, which the random oracle's queries fix, so it does not rewind and holds with many proofs open [INFERRED, not written out].
- Not analysed: the quantum random oracle model.

**Zero knowledge.** Honest-verifier, perfect for the algebraic view [RAN, exact]. `every_passing_view_comes_from_exactly_one_choice_of_coins` draws a view from public data alone (uniform opened columns, then w and g uniform among those that pass at them), computes the prover's coins that give exactly that view for the real witness, and runs the prover on them: the same view comes out. Coins and passing views have the same number of free field elements (asserted), so the prover's map is a bijection and its view is uniform whatever the witness. This is at 16 columns and 4 queries with the real ring and moduli. Outside the check: the Merkle root and closed leaves (hidden by salted hashes), and the step from chosen to hashed challenges. It needs ℓ + 2 ≥ 2t, which `Shape::check` asserts.

### Wiring

- `Setup::new(seed, n)` is the specified set, rank 5. `Setup::comparison_rank_4(seed, n)` is the comparison.
- `Setup::register(&Epoch, member)` returns a `Registration` (pairs in slot order, one proof) and one `Secret` per slot.
- `Setup::admit(&Epoch, member, &Registration)` returns `Admitted` or `Error::Registration(member)`. `Admitted` has no other constructor.
- `Setup::committee(slot, &[Admitted], t, mode)` requires seat i to hold member i's registration, one epoch for all, and the slot inside it.
- The pair bytes, releases and ciphertext header are unchanged: the Python comparison still matches byte for byte [RAN `python_reference`, with numpy supplied by `uv run --with numpy`].

### Tests

23 tests, 22 run by default [RAN with `--include-ignored` and numpy from uv: 22 passed before the c1 change; after it, a filtered run of 13 on a second build host passed (the proof tests, the margin test, malformed registrations, committee limits, the release and ciphertext mutations, the absent-wrap test and `round_trip_16`); the round trips at 128 and 512, the full epoch and the Python comparison were not rerun after it, and none of them is at a committee size where the c1 width changed; clippy with warnings denied passes]. The proof and registration tests run at rank 5; the round trips run both ranks; the Python comparison is at rank 4, as the models are.

| Test | What it shows |
|---|---|
| `tests::a_full_epoch_at_full_strength` | at rank 5, 16 members register 256 slots each at the standard shape and are admitted; a ciphertext for the last and for the first slot opens; a secret of another slot is refused; the 25- and 26-bit moduli and the rank 4 comparison admit an honest registration |
| `tests::malformed_registrations_name_their_member` | at 256 slots and the standard shape, each refused with `Registration(member)`: a secret coefficient of 2 with a consistent key; an error coefficient of 2, and of −40; a pair not under Ā; a pair written with one coefficient plus q; another member's pairs with that member's proof, and with a proof from one's own witness; one's own registration under another epoch number, first slot, slot count or identity; pairs or proof cut or changed |
| `tests::committee_limits` | a slot outside the epoch, a short or empty roster, a member admitted for another epoch, a registration in another member's seat |
| `proof::tests::every_part_of_a_proof_is_checked` | at the three moduli and both ranks: a flipped bit in the root, w, g, an opened column, its masks, its salt, its path, the next opening, the last byte; a cut or extended proof; another statement, public column or shape |
| `proof::tests::a_changed_combination_or_quotient_is_refused` | a prover that changes w or g before the queries are drawn, and is otherwise consistent |
| `proof::tests::a_second_encoding_of_a_proof_is_refused` | a prover that writes an element of w or g as itself plus q, or sets a padding bit, and is consistent from there on: refused, where the same run without the change is accepted |
| `proof::tests::a_witness_that_is_not_ternary_has_no_proof` | witness off by one, key off by three, secret 2 with its key, a column that is no key: the prover has no proof, and the proof it would send is refused |
| `proof::tests::every_passing_view_comes_from_exactly_one_choice_of_coins` | zero knowledge, as above |
| `zq::tests::*` | Barrett reduction, the transform against direct evaluation, the extension's modulus irreducible and two reducible ones refused |

The round-trip tests of the earlier section build their committees from admitted registrations too. They use a proof shape with four queries (`tests::quick`, test builds only), because they register up to 1,024 members and are about encryption.

**Mutations** [RAN `python3 mutations.py`]: ten baseline tests pass, then **23 of 23 source changes are detected**, each by the named test failing (a build failure cannot count). The four of the earlier section, and 19 new:
- `admit` without the proof check. This is the prototype's assumption, and `malformed_registrations_name_their_member` fails under it;
- the statement without the member, without the epoch number, without the first slot;
- pairs accepted with entries at or above q;
- `committee` without the seat check, without the epoch check, without the slot check;
- in the proof's verifier: no Merkle check, trailing bytes accepted, one query in place of t, no check of w, no check of g (two tests);
- in prover and verifier together: no range check on the errors, none on the secrets;
- g sent without its mask, which the zero-knowledge test catches;
- a field element at or above q accepted inside a proof; a set padding bit accepted.

After the c1 change one more case was added and run alone [RAN `python3 mutations.py worst`]: c1 back at 11 bits for every rank, which `the_worst_admitted_key_meets_the_failure_target` detects. The other 23 were not rerun after that change.

The refusal of a field element at or above q inside a proof, and of non-zero padding bits, had no observable mutation in the first run of this section: flipping bytes of a finished proof fails at the hash before it reaches them. They are observable against a prover that hashes the other encoding from the start, which a verifier without the check accepts; `a_second_encoding_of_a_proof_is_refused` is that prover. The checks stay: they make the proof's bytes a function of the proof. Soundness does not need them (SOUNDNESS.md §6).

### Measured

[RAN `cargo run --locked --release --example keyproof`; one thread; median of five; the host had a load average near 56 on 20 threads, so read times to one digit. Sizes are exact for the run; the count of distinct opened columns varies by one or two.]

Rank 5 rows are the specified set; rank 4 rows are the comparison. The run is from before `Setup::new` took rank 5 as its default; the proof code is unchanged since.

| K | N | pair B | pairs per epoch B | proof B | proof B per slot | register ms | of which keys ms | admit ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 128 | 6,144 | 1,572,864 | 553,484 | 2,162 | 1,766 | 46 | 85 |
| 4 | 512 | 6,400 | 1,638,400 | 577,678 | 2,257 | 1,595 | 52 | 65 |
| 4 | 2,048 | 6,656 | 1,703,936 | 594,458 | 2,322 | 1,577 | 42 | 63 |
| 5 | 128 | 7,680 | 1,966,080 | 667,652 | 2,608 | 1,718 | 83 | 73 |
| 5 | 512 | 8,000 | 2,048,000 | 688,371 | 2,689 | 1,793 | 64 | 80 |
| 5 | 2,048 | 8,320 | 2,129,920 | 722,774 | 2,823 | 2,206 | 97 | 102 |

- Where the bytes go, rank 4 at N = 128: 143 opened columns of 3,576 B (3,144 B of column, 16 B of salt, 13 hashes of path), 11.8 kB of w, 30.3 kB of g.
- A node that checks a whole committee's registrations spends 8 to 13 s per epoch at N = 128 and about 2 to 3.5 minutes at N = 2,048, on one thread [INFERRED from the admit column].
- The prover is 20 to 40 times key generation. It is unoptimised: 3,100 transforms of size 4,096, 657 applications of Āᵀ through the ring code's division-based reduction, and 27 MB of hashing.

**Per slot, whole committee**, ramp wraps, X encrypted transactions, proof amortised over 256 slots [INFERRED arithmetic from the measured sizes and the table of the earlier section].

| K | N | registration per member per slot | X = 10, no proof | X = 10, 64 KiB guess | X = 10, measured | X = 100, measured |
|---:|---:|---:|---:|---:|---:|---:|
| 4 | 128 | 8,306 B | 0.85 MB | 0.89 MB | 1.13 MB | 1.31 MB |
| 4 | 512 | 8,657 B | 3.51 MB | 3.64 MB | 4.66 MB | 4.98 MB |
| 4 | 2,048 | 8,978 B | 14.51 MB | 15.04 MB | 19.27 MB | 20.14 MB |
| 5 | 128 | 10,288 B | 1.07 MB | 1.10 MB | 1.40 MB | 1.62 MB |
| 5 | 512 | 10,689 B | 4.38 MB | 4.51 MB | 5.76 MB | 6.12 MB |
| 5 | 2,048 | 11,143 B | 18.12 MB | 18.65 MB | 23.91 MB | 24.82 MB |

- **Against the 64 KiB guess**: the proof is 8.4 to 11 times larger. It adds a third to registration where the guess added 3 to 4 %. By silent-tibe §4.5's own test ("tens of KB per member per epoch, S stands; per column, S falls back") this is neither: it is per epoch and constant in the epoch's length, at hundreds of kB.
- **Against construction A with private delivery** (ef-mempool-a §7.8 [READ]: 4.3 kB public ciphertext and 1.43 MB received per validator per slot at N = 128 with 64 transactions): S at the specified rank 5, with ramp wraps and the proof, is a 2.4 kB ciphertext and **1.53 MB per slot** (1.32 MB registration, 61 kB releases, 157 kB ciphertexts) [INFERRED]; without the proof it was 1.20 MB. So at rank 5 the proof puts S above A in bytes per slot by 7 %. At the rank 4 comparison it is 1.24 MB with the proof and 0.96 MB without. S keeps its smaller ciphertext, its per-identity release and no point-to-point messages.

### Parameters, and the margin with the worst admitted key

The design is specified at [READ silent-tibe §4.1, §4.3; `src/lib.rs`]: R = Z_q[X]/(X²⁵⁶ + 1); **rank 5** (rank 4 below is the comparison); q = 16,760,833, 33,550,337 or 67,104,769 for N up to 128, 512, 2,048; ternary key secrets and errors; sender r and e1 Gaussian of width 15.9; flooding of standard deviation (15.9/√2π)·√(2KN)·512; c1 at 11 bits (rank 4) or 12 bits (rank 5, every N; the parameter table of silent-tibe §4.3 and the earlier section have 11 bits at some N); wraps at 2 bits. Stated security: core-SVP 94 to 100 on the key side and 125 on the ciphertext side at rank 4; 126 to 133 and 158 to 167 at rank 5. Rank 4 is 128 bits only in the gate-count model. No modulus, width or distribution is changed here; the choice between the two ranks the design reports carried is now made, for rank 5.

**What the proof adds to the norm: nothing in range, a factor √3 in the worst case against the average.** The proof admits exactly the ternary keys. `silent-tibe/params.py` budgets the key at its average: z = x + c·y with variance 4/3 per coefficient. A member may post keys with every coefficient ±1. That alone does not give z coefficients of ±2: for x, y in {±1} each coefficient of z = x + c·y is ±2 for one sign of c and 0 for the other, so over a random challenge the variance is 2. Variance 4 needs x = c₀·y and a block whose challenge is c₀. The challenge has 512 values and is a hash of the block hash, so this happens once in 512 blocks unaided, and at will for whoever can grind a block hash. Variance 4 is therefore the worst case to budget for. The same Gaussian model [INFERRED; the script's formula with 4 in place of 4/3, at this crate's moduli, c1 widths and flooding; `tests::the_worst_admitted_key_meets_the_failure_target` asserts the rank 5 column at every N on either side of a change of modulus]:

| K | c1 bits | N | honest key | worst admitted key |
|---:|---:|---:|---|---|
| 5 | 12 | 128, 512, 2,048 (the largest N of each modulus) | 16.6 standard deviations to the threshold, tail 2⁻²⁰⁴ | 14.58 to 14.59, tail 2⁻¹⁵⁸ |
| 5 | 12 | 16, 129, 256, 257, 513, 1,024, 1,025 | 21.9 to 32.8 | 17.8 to 22.3 |
| 4 | 11 | 128, 512, 2,048 | 15.4, tail 2⁻¹⁷⁶ | 11.4, tail 2⁻⁹⁸ |
| 4 | 11 | 256, 1,024 | 18.4 | 12.5, tail 2⁻¹¹⁶ |
| 5 | 11, as first committed | 256, 1,024 | 16.4, tail 2⁻¹⁹⁹ | 11.15, tail 2⁻⁹³·⁵ |

**Ciphertext sizes where the c1 width changed** [RAN `--example measure 256 1024` on a second build host; every timed opening checked its plaintext, so decryption works at 12 bits at these sizes]:

| K | N | Mode | CT overhead B | with 11 bits of c1 |
|---:|---:|:---|---:|---:|
| 5 | 256 | Ramp | 2,960 | 2,800 |
| 5 | 256 | Exact128 | 10,128 | 9,968 |
| 5 | 1,024 | Ramp | 6,032 | 5,872 |
| 5 | 1,024 | Exact128 | 34,704 | 34,544 |
| 4 | 256 | Ramp | 2,448 | unchanged |
| 4 | 1,024 | Ramp | 5,520 | unchanged |

The sizes at N = 128, 512 and 2,048 in the tables above already had 12 bits at rank 5 and do not move.

- This is the decryption of **that member's own wrap**, per coefficient. No other member's wrap moves, and the secrecy argument already takes the worst ternary key (L = 512).
- What it can do: a quorum that includes the member's key rebuilds a wrong tape and refuses a valid ciphertext, while another quorum opens it. At rank 4 that is 2⁻⁹⁸ per wrap coefficient against a target of 13.1 standard deviations (2⁻¹²⁸): **short by 1.7 standard deviations, 30 bits**, at the largest N of each modulus. At rank 5 with 12 bits the target holds with at least 1.48 to spare at every N from 16 to 2,048.
- This is why rank 5 is the specified set. What would fix rank 4 without touching its lattice parameters: c1 at 12 bits in place of 11 (the c1 rounding term is what the key multiplies), 128 B more per ciphertext, giving 16.3 standard deviations for the worst key [INFERRED]. Not built.
- The tail figures are from a Gaussian model of a sum of uniform rounding errors, which silent-tibe §4.5 item 3 already lists as owed.

### What is not done

- **The bad case as a run.** The brief asked for a test, written first, in which a member with malformed keys learns from other members' ciphertexts. It is not in the crate. My turn was cut off by a safety stop when I was about to write it, and I did not try again. What stands in its place: the argument above [INFERRED], L17's earlier run of the rogue-key attack against mmCipher's parameters [READ via silent-tibe §4.4, not rerun], and the mutation that removes the proof check from `admit`, under which `malformed_registrations_name_their_member` fails: that is the prototype's behaviour, and the test's first failure.
- **A measured forging rate at toy parameters** (the analogue of slotkeys' test that a false claim passes exactly when the prover's bet is right). Not written, for the same reason. So the count of 4,424 passing columns is an argument, checked only as arithmetic.
- **Review.** SOUNDNESS.md now has the specification, the extractor, the simulator and the proofs, with the theorems cited by number. It is written by the lane that built the system and nobody else has read it. The masking of g by tested rows is the part that is not in Ligero (its Lemma B, case (ii)(b)). The quantum random oracle model is not covered.
- **Epochs longer than 256 slots.** The cubic sum is interpolated on one coset of order 4,096, which holds for ℓ = 512 only. Two cosets and a 2×2 solve would lift it. Until then a longer epoch is several proofs.
- **Smaller proofs.** A Merkle multiproof saves about 25 kB. A sumcheck over the same commitment with a free row layout would open columns of 256 to 512 entries, for about 300 kB [INFERRED, unsized beyond that], at the price of a zero-knowledge sumcheck. Below that needs a different commitment; these moduli rule out a plain FRI domain.
- **Prover speed**, threads, constant time, erasure of the witness and coins.
- The measurement example of the earlier section now registers through proofs, on all cores, and takes committee sizes as arguments. Rerun at N = 128 only: the sizes match the earlier table [RAN `--example measure 128`]. Its timings at 512 and 2,048 were not rerun.
