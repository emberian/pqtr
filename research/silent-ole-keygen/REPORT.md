# Silent-OLE key generation: exact ML-KEM-768 keys that stay private against 2f colluders

2026-12-21. A prototype of one idea: an additive committee generates the key with pairwise OLE correlations over GF(3329) that come from short seeds (quasi-abelian syndrome decoding, QA-SD), then hands the key to all validators as a degree-2f Shamir sharing. Tags: [READ] source and place, [RAN] command or file with the output, [INFERRED] reasoning only.

## 0. Verdict and costs

**The online protocol works and is built. The seed generation is a trusted-dealer stub, and it is where the remaining cost and risk are.**

What holds, with a test for each [RAN, §6]:
- Keys are exact: s and e are the centred binomial of FIPS 203 over shared signs, and stock libcrux accepts and uses the key pairs, at n = 100 with committees of 34, 67 and 100.
- A coalition of 2f validators learns nothing beyond the public key. Checked exactly at toy size (GF(5), n = 4, f = 1) by running the whole protocol for every value of the honest parties' randomness: 31,251,125 runs per configuration. This is in the model where the correlations and the commitments are ideal.
- Every failure of a check happens before any share of the public key is posted, and blames only validators that deviated, or the pair whose seeds were bad. After the checks nothing can abort while at most f validators deviate.
- A seed with one altered correction word is caught by the online checks and traced to its pair.

Costs at n = 100, per key [RAN `out/measure.txt`, an x86-64 workstation, one thread]:

| | committee 34 (f + 1) | committee 67 (2f + 1) | committee 100 |
|---|---|---|---|
| generation is private against | f colluders | **2f colluders** | 2f colluders (the stored sharing reconstructs at 2f + 1) |
| online traffic, committee member | 33.7 kB | 33.7 kB | 33.7 kB |
| online traffic, validator outside | 3.6 kB | 3.6 kB | — |
| online traffic, mean over validators | 13.8 kB | 23.8 kB | 33.7 kB |
| online compute, per party | 10–17 ms | 15 ms | 17 ms |
| seed expansion, per member | 4.3 s | 8.7 s | 13.0 s |
| seeds held per member, batch of 2^28 slots (43,480 keys) | 2.5 kB | 5.0 kB | 7.5 kB |
| seed generation traffic per member, same batch (**not built**, formula) | 24 kB | 47 kB | 71 kB |

- The honest-majority protocol in `crates/pqtr-mpc` costs 21.5 kB per validator per key and is private against f [READ `docs/reports/pqtr-mpc-improve.md` §0]. Neither figure counts message signatures.
- Expansion time is 0.13 s per key per partner and is not optimised. It uses one point function per pair of noise positions, which costs a factor t = 16 over multi-point function sharing [READ 2026/2298 §6.3 (a), (b)].
- Seeds only pay off in large batches. At one key per batch a pair's seed is 1.27 MB for 37 kB of correlation [RAN]. A batch is also the unit of abort (§4.6), so 43,480 keys are generated in one session.

**What blocks it, in order.**
1. **Dealer-free seed generation is not built.** §5 gives the design. It needs a two-party point-function setup with a consistency check run in the MAC field, and it rests on QA-SD with static leakage.
2. **The product check has soundness 2/3329 per attempt** in the built version (one mask per sign). Each failed attempt costs a validator, so a coalition of 2f = 66 succeeds at planting one invalid key with probability at most 4 %. At n = 2,000 the same bound is 80 %, which is not a bound. Four masks give 2^-43 and cost 83 kB per member per key [RAN `out/costs.txt`]; only the ideal-correlation path supports more than one mask.
3. **Parameters are re-derived with a crude estimator**, not the designers'. The 2025–2026 small-field attacks do not reach this instance (§3.2), but regular noise and the 23-bit field have no dedicated analysis.

## 1. Built, stubbed, designed

| Part | State | Where |
|---|---|---|
| QA-SD correlation generator over GF(3329²)[Z₂ⁿ]: seeds, expansion, programmable in each member's noise | built | `src/pcg.rs`, `src/dpf.rs` |
| Pairwise seed generation | **trusted-dealer stub** (`DealtPcg::deal`). Dealer-free: design only | `src/pcg.rs`; §5 |
| Square-and-open sign generation with a mask check | built | `src/protocol.rs` phase 1 |
| MACs in GF(3329¹³) on the signs, batched check | built | phase 3 |
| Conversion to degree-2f Shamir shares, pairwise-key shares for 2f positions | built | phases 2–3 |
| Commitments and fingerprints for release at degree 2f | built | phases 3–4, `Session::release` |
| Identifiable abort before the public key is visible | built for online deviations. For bad seeds the audit names the pair; splitting blame inside the pair needs the seed-generation transcript, which the stub does not have | `run`, `Blame` |
| Signed messages, a chain, real pairwise keys | not built: broadcasts are a shared log, pairwise keys are a hash of one master value | |

## 2. Setting

- n = 3f + 1 validators. A committee of m of them holds every secret additively during generation.
- **Colluders**: up to 2f validators pool everything they see. They follow the protocol. The privacy claim is against them.
- **Deviators**: up to f validators send arbitrary messages. Blame and output delivery are against them. A deviating coalition larger than f can stall the output (it is named when it does); it is outside the chain's own fault model.
- Broadcast is an ordered public log with authenticated authors. The network is synchronous, so silence is attributable.
- A committee of 2f + 1 contains a member outside every coalition of 2f. A committee of f + 1 only guarantees that against f.

## 3. The correlation generator

### 3.1 Construction

[READ 2023/845 §5.1 Fig. 3, Thm. 22–23, §5.2; built in `src/pcg.rs`]

- Ring: R = L[G] with L = GF(3329²) = GF(3329)[θ]/(θ² − 3) and G = Z₂ⁿ, N = 2ⁿ. The characters of G take values ±1, so R is N copies of L and the transform between coefficients and slots is the Walsh–Hadamard transform. The source paper states the construction for any group whose exponent divides the field's order minus one; it instantiates G = (Z/(q−1))ⁿ.
- Why the quadratic extension: one slot of ξ = Σᵢ ξᵢ is x + θ·m. x is the sign source and m is its one-time mask. Two shared products per pair of members, ξᵢ·ξⱼ and ξᵢ·conj(ξⱼ), give all three of x², m², x·m slot by slot:
  x² = (Re ξ² + ξ·conj ξ)/2, m² = (Re ξ² − ξ·conj ξ)/6, x·m = Im ξ²/2. [RAN `pcg::tests::expanded_seeds_are_valid_correlations`]
- Member i holds a noise vector eᵢ ∈ Rᶜ, regular: t non-zero coefficients per block, one per coset of size N/t. ξᵢ = ⟨a, eᵢ⟩ for public uniform a = (1, a₁, …, a_{c−1}). The same eᵢ is used with every partner (programmability).
- Each pair holds 2c²t² point functions for the two products and 2ct for the MACs: Δⱼ·Re ξᵢ with values in GF(3329¹³), where Δⱼ is member j's MAC key share.
- Point functions are the tree construction with a fixed-key AES generator. A leaf holds two positions.

### 3.2 Parameters against the small-field attacks

[READ 2025/892 abstract and §1.1; 2026/1126 abstract, §2.1, conclusion; 2026/2298 §6 "Security of the elementary abelian instantiations" and "Results at q = 16"; RAN `scripts/params.py`, output in `out/params.txt`]

The two attacks recover the noise from the syndrome's values at **isolating points**: characters at which every public multiplier a₁ … a_{c−1} vanishes, so that the syndrome's slot value is the noise's. Two quantities decide them:
- the expected number of isolating points, N·|field|^−(c−1);
- the number of evaluations needed to find an s-term piece by correlation, about ((|field|−1)²/|field|)^s, since the bias falls as (√|field|/(|field|−1))^s [READ 2026/1126 conclusion; 2026/2298 lines on the bias].

| instance | isolating points at N = 2²⁴ | evaluations needed per term | reaches |
|---|---|---|---|
| GF(3329), c = 2 | 2^12.3 | 2^11.7 | one-term pieces: **avoid** |
| GF(3329), c = 3 | 2^0.6 | 2^11.7 | nothing |
| GF(3329), c = 4 | 2^−11 | 2^11.7 | nothing |
| GF(3329²), c = 2 | 2^0.6 | 2^23.4 | nothing |
| **GF(3329²), c = 4 (built)** | 2^−46 | 2^23.4 | nothing |

- So the breaks of F₃, F₄ parameter sets do not transfer. Over GF(3329) directly, c = 2 is the one case to exclude.
- 2026/1126 leaves open whether evaluation points with coordinates in a very small multiplicative subgroup can be exploited otherwise [READ conclusion]. With G = Z₂ⁿ that is this instance. Open.

Generic decoding [RAN `scripts/params.py`]. The script minimises, over quotient groups of every size (folding, 2023/845 §6.1), the cost of Prange, low-weight parity checks, and Stern counted over GF(2), with the √|G/H| gain of decoding one out of many. Search attacks on a folded instance are counted only where the solution is unique.

| (c, t) | this script | where it stands |
|---|---|---|
| 2023/845 Table 1 points (total weight 152 at c = 2, 64 at c = 4) | 141, 117 | the designers call both 128 bits |
| (2, 64), (3, 32), (4, 16) | 113, 141, 117 | 2026/2298's working points, "at least 143 bits" in their model |
| **(4, 16), built** | 115–117 | a designers' working point; below 128 in this script |
| (5, 16) | 173 | clears 128 here; seeds × 1.56 |
| (4, 32) | 243 | seeds × 4 |
| (4, 64) | 490 | 2026/2298's conservative point (linear-test weights); seeds × 16 |

- The script is within about ±25 bits of the two published models and is not either of them. It does not model algebraic attacks on regular noise, which 2026/2298 names as the variant those attacks target [READ §6.3 (a)].
- Recommendation: (4, 16) for the prototype, (5, 16) or (4, 32) for anything that matters, after the designers' estimator has been run at |L| = 2^23.4 and G = Z₂ⁿ.

## 4. The online protocol

`src/protocol.rs`, generic over the field so that the toy check runs the same code. One session makes `keys` keys from one batch of correlations.

### 4.1 What a member holds

Per slot: xᵢ, mᵢ, and additive shares of x², m², x·m and of Δ·x (in GF(3329¹³)), with Δ = Σ Δᵢ. The last 26 slots per key are **blind slots**: only x and its MAC are used, and x is never squared.

### 4.2 Phase 1: products

1. Each member commits to its shares of x², m², x·m for every sign slot, then opens them. (27.7 kB per member per key: three elements per sign.)
2. Anyone sums them to y, μ, c and checks **c² = y·μ** per slot.
3. u = 1/√y (canonical root). The shared sign is u·x. Slots with y = 0 or μ = 0 are skipped.

- Who learns what: y, μ, c determine (x, m) up to a joint sign flip. The sign of x stays uniform. [RAN §6 exhaustive]
- Why the check: a member that shifts its share of x² does so before any honest share is open, so it does not know x or m. The shifted values pass for at most 2 of the 3329 values of m, whatever x is. [RAN `exhaustive_product_check_soundness`: worst case 56 of 343 at p = 7, bound 98; (2/p)² with two masks at p = 5]
- The pass/fail predicate depends only on the opened values and the shift, so a failure says nothing about the signs.
- No coin is needed. The alternative, sacrificing a second pair with a public random multiplier, costs two elements per sign but needs a coin drawn after the commitments; a 12-bit challenge cannot come from a hash, since the committer can retry.

### 4.3 Phase 2: double sharings

Every validator deals random values R, shared twice: at degree 2f among the validators, and additively in the committee. A Vandermonde matrix extracts n − 2f = f + 1 uniform outputs per n dealings.
- The additive shares and 2f of the Shamir shares are outputs of pairwise keys. The dealer sends only f explicit shares per dealing: 2.28 kB per validator per key. [RAN]
- f + 1 honest dealers are enough for uniform outputs against 2f colluders.

### 4.4 Phase 3: conversion, commitment, checks

1. Members open value − R for the 1,536 coefficients of s and e and for 26 blind elements (2.34 kB). CBD₂ and the number-theoretic transform are linear in the signs, so a validator's share of ŝ and of t̂ = Â∘ŝ + ê is a local computation.
2. Every validator commits (hash with a fresh nonce) to its share of ŝ and of t̂, each with a share of a blind in GF(3329¹³).
3. A challenge g is hashed from everything so far. Every validator posts two fingerprints, ⟨g, share⟩ + blind share.
4. The n fingerprints of each vector must lie on a polynomial of degree 2f. Its value at zero is ⟨g, vector⟩ + blind.
5. **MAC check**: each member commits to and opens σᵢ = (its MAC share of the same linear combination) − Δᵢ·(value at zero). The sum must be zero.

- What each check is for. The degree check binds every validator to one share of one polynomial. The MAC check binds that polynomial's secret to the signs the committee authenticated; without it a member could shift value − R, or a dealer could shift a secret, and get a wrong key accepted.
- Who learns what: the value at zero is masked by the blind. A member's σᵢ is masked by its own share of the blind. The blind is a sum of blind-slot values that are never opened.
- Soundness of the MAC check and of the fingerprint is about 1/|GF(3329¹³)| ≈ 2^−152 each. Challenges come from hashes of the transcript; at 152 bits that is safe against retrying.

### 4.5 Phase 4: output, and release

- Every validator posts its share of t̂ with the blind share and nonce. A post is valid when it opens the commitment and matches the fingerprint. Any 2f + 1 valid posts interpolate t̂. ek = ByteEncode₁₂(t̂) ‖ ρ.
- With at most f deviators there are 2f + 1 valid posts, so there is one attempt and one key: no choice among keys. [RAN `output_and_release_never_abort_and_cannot_be_steered`]
- Release is the same step on the other commitment: 1.2 kB per vote, checked per share, no error correction needed. z is derived from ek and ŝ as in `pqtr-mpc`.

### 4.6 Abort and blame

- A member that does not open what it committed to is blamed at once.
- Any other failure opens the batch: every party publishes its seeds and its inbox. Key generation has no private inputs and no public key is visible yet, so this costs only the batch. The replay names every party whose message differs from its program's output [READ L12 §4.3 item 6 for the idea]. A party that refuses to open is blamed for that.
- If the replay finds no deviation the seeds were bad, and the audit names the pair whose keys do not expand to a valid correlation.
- In the prototype the replay is the comparison of each sent message with the honest program's output on the same state, done inside the simulator, and the seed audit is recorded when the stub deals.
- **A batch is the unit of abort.** A slot value depends on every coefficient of the seeds through the transform, so one slot cannot be audited without opening the seeds, and opening the seeds exposes every key of the batch. All keys of a batch must pass phases 1–3 in one session before any is output.

## 5. Dealer-free seed generation (design; not built)

**Goal.** Replace `DealtPcg::deal`. For each pair (i, j) and batch, both members end with their halves of the pair's point-function keys, each member's noise is the same in all its pairs, nobody else learns anything, and a failure names a validator.

**Parties and trust.** Two members per run; up to 2f validators collude, so in a pair either member may be an adversary. Deviators are to be caught, not prevented.

**Steps.**
1. *Commit.* Each member publishes a hash of a batch seed. Its noise eᵢ, MAC key share Δᵢ and every random choice in every pairwise run are derived from it.
2. *Base correlations, once per pair.* Post-quantum base oblivious transfers, extended.
3. *Positions.* With G = Z₂ⁿ the position of a product term is the XOR of one position from each member. Each member already holds its share: nothing to compute. [READ 2026/2298 §6.3 (c)]
4. *Payloads.* Additive shares of vᵢ·vⱼ and vᵢ·conj(vⱼ) in GF(3329²), and of Δⱼ·vᵢ, by Gilboa products: one correlated transfer per bit of vᵢ. [READ 2026/2298 §6.3 (c)]
5. *Trees.* The Doerner–shelat point-function setup, per level, with the position bits taken from authenticated shares. [READ 2022/1035 §5.3]
6. *Consistency check.* The check of 2022/1035 Fig. 6: generate with a random payload β′, compare a random linear combination of the outputs against rα·β′, then correct to β. Its soundness is 1/|field of β′| ("guessing β′, which is random in a large field" [READ 2022/1035 §5.3]). **Over GF(3329) that is 1/3329. Run it with β′ in GF(3329¹³)** and embed the payload, as that paper's Remark 5.2 allows. This is the concrete form of the "malicious seed generation over a 12-bit field" obstacle.
7. *Cross-pair consistency.* A member that uses different noise with different partners produces shares that do not add up. Phase 1's check fails in essentially every slot, the batch is opened, and the replay of the committed seeds names it.
8. *Blame.* Every message is signed and derived from the committed seed, so an aborted batch is replayed pair by pair and the first differing message names its signer. A message only one side presents makes a disputed pair, as in `pqtr-mpc`.

**What the adversary gets.** The check in step 6 lets a deviating member test a guess about bits of the other's noise position; a wrong guess aborts. 2022/1035 states this as "leakage of only 1 bit on average" and assumes module-LPN with static leakage (Def. 6.2), with a loose reduction to the plain assumption at noise t + κ. Here a wrong guess also burns the batch and, through step 8, the validator. The assumption becomes QA-SD with static leakage over GF(3329²)[Z₂ⁿ].

**Cost** [INFERRED from the formula of 2023/845 Thm. 24, with the check's field taken as GF(3329¹³); RAN `scripts/costs.py`]: about 30 MB per member of a pair per batch for (4, 16), almost independent of N. Per key per member that is 364–1,091 kB at N = 2²⁴ and 24–71 kB at N = 2²⁸ for committees of 34–100. Computation is about that of two expansions.

**What would refute the design.** A deviation in steps 2–6 that changes neither the outputs nor the transcript's replay and yet teaches the deviator more than the guesses above. The replay catches what an honest program would not have sent; it does not catch a choice of committed seed made to bias one's own noise, which is why step 1 should take the seed from a hash of the member's commitment and a later common coin.

**Not designed.** Removing a named member and continuing with the same batch; pairwise setup at n = 2,000 (1,332 partners per member).

## 6. Tests

`cargo test --release --lib` in this directory: 14 passed, 2 ignored, about 7 s [RAN on a build server and on the workstation]. The two ignored tests are the exhaustive enumerations: `cargo test --release --lib exhaustive_privacy -- --ignored --nocapture`, 28 minutes on a loaded build server, output in `out/exhaustive-privacy.txt` [RAN].

| Test | What it shows |
|---|---|
| `honest_run_ideal_correlations_gives_valid_keys`, `honest_run_with_expanded_seeds_gives_a_valid_key` | For committees of 3–10 with ideal correlations, and of 4 with expanded seeds at (c, t) = (4, 16): the released dk passes `validate_dk_against_ek` of `pqtr-mpc`; libcrux validates both keys, encapsulates and decapsulates; s equals CBD₂ of the shared signs coefficient by coefficient. |
| `coefficients_follow_the_centred_binomial` | 6,144 coefficients of s and e against (1, 4, 6, 4, 1)/16, chi-square below the 0.1 % point. |
| `exhaustive_privacy_two_of_three_members_collude`, `…_member_and_outside_validator_collude` (ignored) | GF(5), n = 4, f = 1, one shared sign, colluders 0 and 2. Every value of the honest parties' randomness is run (11 field elements). For the one public output, the multiset of coalition views is identical for both signs, and the signs are equally likely. 31,251,125 runs and 625,000 distinct views per sign in each configuration. |
| `exhaustive_comparison_fails_for_a_full_quorum` | The same comparison reports a difference for 2f + 1 colluders. |
| `exhaustive_product_check_soundness` | Every shift of the opened product shares with a non-zero shift of x², against every (x, m): at most (2/p) of the cases pass at p = 5 and 7, and (2/p)² with two masks. |
| `each_deviation_aborts_before_the_public_key_and_blames_only_its_author` | Twelve deviations: shifted product shares (two forms), a wrong or withheld opening, a wrong dealt share, a dealer that moves a secret along a valid polynomial, a shifted conversion opening, a false fingerprint, a false, changed or withheld MAC value, a refusal to open seeds. Each aborts at the stated phase with no public-key share posted and blames exactly the deviator. Two members whose shifts cancel change nothing, and the key is valid. |
| `a_tampered_correlation_is_caught_and_traced_to_its_pair`, `pcg::…a_tampered_key_breaks_exactly_its_pair` | One correction word of one key altered, in each of the four key sets. Product sets fail phase 1, MAC sets fail the MAC check; no validator is blamed; the audit names the pair. |
| `output_and_release_never_abort_and_cannot_be_steered` | f = 3 of 10 validators withhold, corrupt or re-blind their output and release posts: one attempt, the same ek as the honest run, the posts are rejected one by one, the key releases. |
| `a_coalition_of_2f_can_stall_the_output_and_is_named` | 4 of 7 withhold the output: no key, all four named. |
| `fuzz_deviations_never_blame_an_honest_validator` | 40 runs, n ∈ {4, 7, 10}, 1 to 2f corrupt validators, random tampering in nine message kinds. Every abort names somebody, only corrupt validators, with no public-key share posted. Every run that completes gives a key that is valid when it releases; a release can lack valid shares only with more than f deviators. |

Limits of the privacy check:
- It is exact only in the hybrid model: uniform correlations from an ideal source, ideal commitments, pairwise keys as uniform values. With real seeds the claim is computational (QA-SD, the point functions, the hash).
- One sign, one public output that carries no information about it. Two signs with a public sum was written and not run (about 5·10⁸ runs).
- Colluders follow the protocol. Privacy against 2f colluders that also deviate rests on the argument of §4.2 and §4.4 that every abort predicate is a function of opened values; it has no test.
- The configuration with two honest committee members was not run (24 field elements of honest randomness).

No mutation runs were done.

## 7. Measurements

[RAN `cargo run --release --example measure`, `out/measure.txt`; x86-64 workstation, AMD Ryzen AI 9 HX 370, AES-NI]

**Generator, one pair, one thread.**

| (c, t) | N | keys per batch | seed per member of the pair | per key | expansion per member of the pair | per key |
|---|---|---|---|---|---|---|
| (4, 16) | 2¹³ | 1 | 1.27 MB | 1.27 MB | 0.21 s | 210 ms |
| (4, 16) | 2¹⁶ | 10 | 1.68 MB | 168 kB | 1.34 s | 135 ms |
| (4, 16) | 2¹⁸ | 42 | 1.95 MB | 46 kB | 6.58 s | 157 ms |
| (4, 16) | 2²⁰ | 169 | 2.22 MB | 13.1 kB | 22.2 s | 132 ms |
| (2, 64) | 2²⁰ | 169 | 7.72 MB | 45.7 kB | 19.6 s | 116 ms |

- Seed size grows with log N; expansion is linear in N. Larger batches were not run; `scripts/costs.py` extends the seed sizes by the key-size formula (3.30 MB per pair at 2²⁸).
- The table in §0 uses 132 ms per key per partner.

**One key at n = 100, kB sent per party.**

| stage | member | validator outside the committee |
|---|---|---|
| products (commit, open 3 elements per sign) | 27.74 | — |
| dealing (f explicit shares per dealing) | 2.28 | 2.28 |
| conversion opening | 2.34 | — |
| share commitments and fingerprints | 0.10 | 0.10 |
| MAC check | 0.05 | — |
| output (share of t̂) | 1.20 | 1.20 |
| **total** | **33.72** | **3.58** |

- The same for committees of 34, 67 and 100. Simulating all 100 parties takes 1.0–1.7 s.
**One key at n = 100, end to end with expanded seeds** (dealer stub, (4, 16), N = 2¹³, 10 threads). The key is checked with libcrux in each run.

| committee | pairs | seeds per member | expansion per member (thread time) | wall, all members |
|---|---|---|---|---|
| 34 | 561 | 42.0 MB | 16.6 s | 61 s |
| 67 | 2,211 | 84.1 MB | 43.3 s | 312 s |
| 100 | 4,950 | 126.1 MB | 65.6 s | 703 s |

- This is the worst case for seeds: one key per batch. It shows that the generator is not a way to make single keys.
- Expansion per pair is 0.5–0.66 s here against 0.21 s on one quiet thread; ten threads share four fast cores.
- At this size a batch has 8,166 sign slots for one key and all are opened, so the product stage is 36.8 kB.

## 8. Against the honest-majority protocol

| | `pqtr-mpc` today | this prototype, committee 67 |
|---|---|---|
| generation private against | f | 2f |
| stored sharing | degree f, error-corrected at release | degree 2f, per-share checks at release |
| traffic per key | 21.5 kB every validator | 33.7 kB member, 3.6 kB other, 23.8 kB mean |
| assumptions | none (statistical) | QA-SD with leakage, point functions from AES, hash |
| setup | none | pairwise seeds, 66 partners per member per batch |
| abort | identifiable; output guaranteed after checks | the same, at batch granularity |
| computation per key | milliseconds | seconds (expansion) |

The estimate of 41 kB per member that this lane started from [READ negatives-revisited §5] counted four elements per sign. The built protocol uses three, with no opening of x − a: the correlation's own x is the sign source.

## 9. Open

1. Build §5. The first experiment is the consistency check in GF(3329¹³) on one point function, with a deviating key holder.
2. More than one mask per sign in the generator. With L = GF(3329^d) the products ξ·σᵏ(ξ) for k ≤ d/2 give every pairwise product of the d limbs, so d − 1 masks cost about d(⌊d/2⌋ + 1)/4 times today's product keys [INFERRED].
3. Multi-point function sharing in place of t² point functions per block pair.
4. The designers' estimator at |L| = 2^23.4, G = Z₂ⁿ, regular noise; and the open question of 2026/1126 about small evaluation subgroups.
5. Privacy against 2f colluders that deviate: a proof, or at least an exhaustive check with one deviating message.
6. Signatures and a real chain, as in `pqtr-mpc`; the cost there was 44.8 kB per validator per session at n = 100, independent of the number of keys.
7. n = 2,000: 1,332 partners per member, and the burn accounting of §0 item 2 fails.

## 10. Read and not read

- **Read in full**: the workshop's note on its matrix-triple generator (129 lines); `pqtr-mpc-fix.md` §0–3; `pqtr-mpc-improve.md` §0–2.
- **Read in part**: 2023/845 §1.2, §2.1, §5, §6.1–6.6 (not §3–4, not the appendices). 2025/892 abstract and §1.1. 2026/1126 abstract, §1, §2.1, §5 opening, conclusion (not the attack's analysis). 2026/2298 §6 from "Security of the elementary abelian instantiations" to "Results at q = 16", §6.3 (not §3–5). 2022/1035 overview of the distributed setup, §5.3 intuition and Remark 5.2, §6.2 to Theorem 6.3 (not Fig. 6 itself, not §8.6 on attacks with leakage). The three lane reports this brief named: negatives-revisited §5 and §9, L25 §4.5 and §8, L12 §0–1 and §4.
- **Not read**: 2025/1223, the Doerner–shelat paper, the multi-point function sharing papers, any identifiable-abort protocol for dishonest majority, the workshop generator's code.
- **Not run**: the designers' estimator; batches above 2²⁰ slots; the two-sign exhaustive check; any mutation run.

## Files

- `src/field.rs`, `src/rng.rs`: fields and deterministic randomness. `src/dpf.rs`: point functions. `src/pcg.rs`: the generator and the dealer stub. `src/corr.rs`: the correlation interface and the ideal source. `src/protocol.rs`: the session. `src/mlkem.rs`: the ML-KEM-768 maps. `src/tests.rs`.
- `examples/measure.rs`; `scripts/params.py`, `scripts/costs.py`; their outputs in `out/`.

## 11. 2026-12-21 · Quartic masks and dealer-free pair setup

**Summary.** The generator now uses four mask limbs and pairwise DPF generation from ideal random OT. A replay identifies the first inconsistent sender in each pair. All 20 selected release tests passed. At 100 validators the online protocol sent 52,687–53,595 bytes per committee member per key. With 42 keys per batch, setup averaged 387,874 bytes per member per partner per key and expansion took 1.53 seconds on the same basis. Setup traffic excludes the OT service. The four-member run generated, released and used an ML-KEM-768 key.

### What changed

The following results supersede the implementation status in §§0–1 and the setup design in §5. The earlier measurements and scripts refer to the quadratic generator.

- **Step 2.** Each party commits once to its shares of y, the four limbs of c, the four limbs of the sum M and a Merkle root. The tree covers only non-blind μ shares. Each leaf binds a slot index, four limbs and a private salt. For y = 0 the verifier requires c = 0 and checks every member's opening against that slot and root. The sum of those openings and c²/y at all other slots must equal M. Zero masks and zero squares are skipped for sign selection after the check. The toy check keeps degree one.
- The generator uses GF(3329⁵) with modulus Y⁵ + 4Y + 1. For each pair the five products with Frobenius exponents 0 through 4 give both orders of the cross terms. A precomputed inverse recovers the 15 quadratic monomials from three five-limb products. The mask square uses Y⁴ = 3. The two directional MAC sets use 65-limb leaves.
- **Step 1.** `DealtPcg::from_seeds` accepts independent member seeds. `deal` supplies reproducible simulator inputs. Each member commits before setup, uses the same noise and MAC key across partners, and derives separate root randomness for each pair. Each side expands its own tree frontier. Two bit-times-string products per level select the seed correction from XOR-shared offsets. Gilboa products share payloads and the final correction with sign T₀ − T₁. One leaf holds one position. The old point generator is compiled only for reference tests.
- The only ideal service in pair setup supplies random OT and can reopen its tape for replay. The simulator records the bytes sent in a fixed order. On abort, it checks seed commitments, regenerates the message sequence, records the first difference per pair and maps each sender's committee index to its validator index. Online product and MAC checks trigger replay. There is no additional DPF consistency round.

### Release tests [RAN]

The Step 2 selection passed 16/16, including the original 14 cases. The standalone DPF selection passed 3/3, and integration passed 19/19. After restoring the original zero-mask skip, five focused checks and both expanded-seed integration tests passed, bringing the total to 20 distinct cases. The two ignored `exhaustive_privacy_*` enumerations were filtered out. The tests below are grouped by what they cover.

| Count | Test names |
|---|---|
| 4 | `quintic_is_irreducible`, `three_is_a_non_residue`, `exhaustive_product_check_soundness`, `zero_slots_require_bound_mask_openings` |
| 3 | `point_function_shares_sum_to_the_point`, `distributed_keys_match_reference`, `replay_identifies_first_changed_message` |
| 4 | `expanded_seeds_are_valid_correlations`, `seed_opening_and_pair_replay_are_independent`, `replay_blames_only_the_sender_in_every_set`, `a_tampered_correlation_is_caught_and_traced_to_its_sender` |
| 3 | `honest_run_ideal_correlations_gives_valid_keys`, `honest_run_with_expanded_seeds_gives_a_valid_key`, `coefficients_follow_the_centred_binomial` |
| 4 | `each_deviation_aborts_before_the_public_key_and_blames_only_its_author`, `fuzz_deviations_never_blame_an_honest_validator`, `output_and_release_never_abort_and_cannot_be_steered`, `a_coalition_of_2f_can_stall_the_output_and_is_named` |
| 2 | `exhaustive_comparison_fails_for_a_full_quorum`, `toy_slot_selection_preserves_the_enumeration` |

The reference comparison checks both keys with identical roots, position and payload at depths 0, 1, 4 and 9, including both signs of τ. Fault tests cover both senders, five message kinds, all seven DPF sets, and reordered committee membership. The zero-slot test changes the value, path or salt and also omits the proof. The exhaustive product test uses GF(5), GF(7) and GF(5²). The specified 2/q⁴ target for a modified slot remains a design bound. These runs do not measure a probability that small or establish security against arbitrary active behavior.

### Measurements [RAN]

`cargo run --release --example measure -- pcg short online full` and `-- pcg log_n=18`. Traffic counts packed message bits, with broadcasts counted once. Timings are single observations under shared load. Setup and online traffic are separate.

**One pair, one thread, c = 4, t = 16.** The key count is the estimated capacity from the slot budget. Each run checked the expanded correlations over every slot. Setup includes a 32-byte seed commitment per member. The lower-index member supplies the receiver bits for the five product sets, so its outgoing traffic is smaller. Storage counts the DPF keys on one side. Expansion is half the time for both pair sides, excluding setup, the member's own vector and the final local projection.

| Slots | Keys | DPF bytes/side/key | Setup bytes/key, lower | Setup bytes/key, higher | Setup seconds/pair/batch | Expansion ms/side/key |
|---:|---:|---:|---:|---:|---:|---:|
| 8,192 | 1 | 3,509,728 | 8,423,600 | 17,486,000 | 5.54 | 1,491.7 |
| 65,536 | 10 | 451,437 | 1,042,515 | 1,948,755 | 29.61 | 1,059.1 |
| 262,144 | 42 | 123,432 | 279,989 | 495,760 | 156.77 | 1,529.7 |

At 42 keys the mean over the two roles is 387,874 bytes per key. For a 67-member committee this implies 25,599,653 setup bytes per member per key on average, counting the commitment once across 66 partners. This is an extrapolation from one pair. The 42-key run experienced substantial CPU contention, so its timing is unsuitable for estimating a scaling trend.

Before the one-position switch, Step 2 with two positions per leaf took 1,181.3 and 999.2 ms per side per key at the first two sizes. The previous quadratic generator in §7 took 210 and 135 ms. The observed increase exceeded the 3–4× estimate.

**Online, n = 100, one key, ideal correlations.** The 6,158 sign candidates include 14 spare slots. Each zero costs 454 bytes per member for the four limbs, salt and 13 sibling hashes. Totals include the product stage and exclude release.

| Members | Zero slots | Product bytes/member | Online bytes/member | Mean kB/validator |
|---:|---:|---:|---:|---:|
| 34 | 1 | 46,709 | 52,687 | 20.28 |
| 67 | 2 | 47,163 | 53,141 | 36.79 |
| 100 | 3 | 47,617 | 53,595 | 53.59 |

**End to end, n = 7, four members, six pairs, one key.** Setup sent 25,270,736 / 34,333,136 / 43,395,536 / 52,457,936 bytes in member order, averaging 38,864,336 bytes. Setup and expansion together took 34 seconds wall time with ten workers. Expansion averaged 17.92 summed seconds per member across three partners. Opening all 8,166 non-blind slots cost 62,677 product bytes and 67,941 total online bytes per member. Key validation, encapsulation and decapsulation passed here and in the three online runs.

### Remaining work

Replace ideal OT with silent OT and account for its traffic and replay interface. The simulator assumes authenticated delivery and holds all byte transcripts in memory. The n = 100 end-to-end runs are opt-in with `full large` and were not repeated because of transcript memory use. Even 561 pairs at the smallest measured batch require over 14 GB just for packed setup traffic, before byte-aligned logs and working memory. Batches above 2¹⁸, the (2, 64) comparison, signatures and transport, and the two ignored exhaustive privacy runs remain outside these measurements.

## 12. 2026-12-21 to 2026-12-22 · Silent random OT, compact replay and signed messages

**Summary.** The real setup uses ML-KEM-768 base transfers and silent OT. The signed protocol sent **90,769–91,677 bytes per member per key** at n = 100 with ideal correlations. With 42 keys per batch, measured pair setup averaged **405,927 bytes and 1.254 CPU seconds per member per partner per key**, plus **0.766 CPU seconds** for expansion. The signed four-member run generated, released and used a key. Both exhaustive privacy enumerations passed and all three n = 100 expanded-seed baselines released valid keys. The release suite passed 26/26 and the mutation run detected 40/40 fail-closed mutants. The OT implementation targets semi-honest execution. Replay detects deviations in the simulated exchanges and does not establish malicious security.

### Rerunning the §11 protocol [RAN]

Both ignored tests passed (2/2, 20 filtered, 4,759.85 s elapsed). `exhaustive_privacy_two_of_three_members_collude` and `exhaustive_privacy_member_and_outside_validator_collude` each ran 31,251,125 protocol executions over GF(5) at d = 1. Each had 625,000 distinct coalition views per sign, with equal distributions and equally likely signs for the same public output. These tests used the pre-change protocol at `5676b4f`.

`measure full large` at the baseline commit `60a94ab` uses the §11 generator, ideal random OT, one key, (c, t) = (4, 16), N = 8,192 and 100 validators. The harness expanded each distinct pair once per completed run. A pair's noise, OT and DPF roots depend on its member indices and the input tapes, independently of the size of the committee. The ascending prefixes therefore give the same inputs as separate runs. The baseline discarded full byte logs as each pair finished to fit the memory budget. The later compact implementation retains replay capability for all prefixes. Each completed snapshot checked all slot correlations, ran the online protocol, released the key, checked key validity, then encapsulated and decapsulated with libcrux.

| Members | Pairs | Run wall s | Zero slots | Online bytes/member/key |
|---:|---:|---:|---:|---:|
| 34 | 561 | 1,627 | 3 | 68,655 |
| 67 | 2,211 | 5,885 | 3 | 68,655 |
| 100 | 4,950 | 9,197 | 2 | 68,201 |

The first two wall times are cumulative with 18 workers. The first large run stopped after the 67-member result, and a retry lost its process during a shared memory-limit event. The last row is a separate complete run with 14 workers using the same baseline crate, with a temporary harness checkpointing the accumulated shares and counters every 120 pairs. It ran from the beginning to completion without reloading a checkpoint. These elapsed times include contention and exclude the subsequent online simulation (1.8, 2.5 and 4.4 seconds respectively).

### What changed

- **Real random OT.** `src/ot.rs` uses the [Masny–Rindal base OT](https://eprint.iacr.org/2019/706) pattern with libcrux ML-KEM-768 and a SHAKE-derived mask in the public-key vector space. See also [CryProt’s ML-KEM instantiation](https://docs.rs/crate/cryprot-ot/0.3.2/source/docs/mlkem-ot-protocol.md). Each direction runs 128 base transfers, then IKNP extends them for the branch sums of 256 binary trees. Each receiver chooses one puncture per partition. The final XOR correction supplies the missing leaf offset by the sender's private delta. Both sides compress their blocks independently with [CryProt’s expand–convolute code](https://docs.rs/cryprot-codes/0.2.3/cryprot_codes/ex_conv/index.html), and the receiver compresses the indicator bits as well. Indexed SHAKE maps each side's blocks into the existing string and field pads. The construction follows [BCG+19](https://eprint.iacr.org/2019/1159) with [RRT23](https://eprint.iacr.org/2023/882) compression. This is a simulator implementation with separate local coins and explicit messages. No joint secret OT tape remains.
- **Replay.** The deterministic program predicts each message from the opened seeds and prior deliveries. The simulator records a stream hash and bit count per direction, plus 24 bytes per changed scalar for its index and replacement value. Replay applies the delivered replacements, compares against program output and checks both stream commitments before reporting the first differing sender. With no deviations, each pair needs 80 bytes of hashes and counts plus two 3,309-byte signatures. At 4,950 pairs that is 33,155,100 bytes before routing, OT context, member seeds, seed commitments, keys and allocation overhead. This is a storage calculation. The sparse encoding assumes the simulator can observe the sender's intended output. An independent implementation needs equivalent evidence from the endpoints.
- **Signatures.** `pqtr_core::sig` signs domain-separated digests with ML-DSA-65. Setup signs each seed commitment and each direction's transcript digest. The online simulator authenticates commitments, openings, conversion, fingerprints, output and release before accepting them. The session, sender, role and relevant index are bound. Signing keys are simulation identities independent of opened seeds. The exhaustive toy mode retains its original ideal authentication.
- **Private dealing.** At n = 100 the initial per-recipient implementation sent 78 signatures per dealer. The final implementation broadcasts a signed vector of salted commitments in schedule order. Each recipient receives only its own values and 32-byte salt and verifies the opening. This takes one signature and 78 × 64 bytes for the hashes and salts. The measured 67-member online cost fell from 341,024 to 91,223 bytes per member, a saving of 249,801 bytes.

### Tests and mutations [RAN]

The filtered release selection passed **26/26**. It includes all 20 tests named in §11 and these six additions.

| Test | Coverage |
|---|---|
| `silent_ot_matches_only_the_selected_pad` | 16,384 and 19,997 OTs in opposite directions. Selected pads agree, no repeats within each batch, and choice frequencies pass the test window. |
| `replay_attributes_silent_ot_messages` | A changed puncture correction in either direction is attributed to its sender. |
| `prefix_snapshot_matches_separate_committee_and_replays` | A two-member prefix matches an independent run on the same seeds. Both it and the larger committee replay. |
| `signatures_bind_route_session_and_body` | Changed author, key, recipient, message kind, session, payload and signature length are rejected. |
| `signed_envelopes_reject_mutations_at_every_stage` | Eleven message kinds, including exclusion of invalid output and release votes. |
| `private_deal_openings_bind_each_recipient` | Each of three altered private openings fails before conversion. Signature and proof costs match the count. |

`python3 scripts/mutate.py` compiled a temporary isolated copy and ran two unchanged controls, `zero_slots_require_bound_mask_openings` and `expanded_seeds_are_valid_correlations`. Both passed. **40/40 single-site fail-closed mutants were detected**. Each forced one validation predicate to reject. A detection required a reached-site marker and one failed test. The 31 online sites cover signature, product shape and commitment, opening count, Merkle path and width, zero cross terms, aggregate, usable slots, roots, private dealing, degree, MAC, output, release and quorums. Nine more cover OT key encoding, seed commitments, signatures at generation and replay, edit counts, stream lengths and hashes. These runs test that rejection propagates to observable behavior. Rejection of malformed input is exercised separately by message mutations.

After the concurrent workspace change in `f98527c`, the prototype retains its hash-derived z locally. The focused rerun of `honest_run_ideal_correlations_gives_valid_keys`, `honest_run_with_expanded_seeds_gives_a_valid_key` and `output_and_release_never_abort_and_cannot_be_steered` passed 3/3.

### Current costs [RAN]

`measure pcg sample` ran one pair on one thread, checked all correlations and divided by estimated capacity. The time columns are thread CPU time averaged over the two roles. Setup includes both OT directions, DPF generation, transcript hashing and pair signing. Expansion covers DPF evaluation, transforms and pair contributions. The times exclude per-member initialization and final local projection. Setup bytes count each endpoint's signed seed announcement once in this two-member experiment. In a larger committee the 3,341-byte announcement is shared across all partners.

| Slots | Keys | Setup B/key, low | Setup B/key, high | Mean setup B/key | Setup CPU ms/side/key | Expansion CPU ms/side/key |
|---:|---:|---:|---:|---:|---:|---:|
| 8,192 | 1 | 9,171,594 | 18,242,186 | 13,706,890 | 6,223 | 1,050 |
| 65,536 | 10 | 1,117,315 | 2,024,374 | 1,570,844 | 1,668 | 770 |
| 262,144 | 42 | 297,993 | 513,862 | 405,927 | 1,254 | 766 |

At 67 members and 42 keys, the mean across roles projects to **26.79 MB setup per member per key** and **133 CPU seconds** for pair setup and expansion together. This extrapolation counts the seed announcement once. The online table below measures a one-key session separately.

`measure online full` used signed generation and checked a released key in each run. Broadcasts are counted once. The release vote costs a further 4.51 kB. The first three rows use ideal correlations with 6,158 sign candidates. The last uses the new OT and generator with all 8,166 candidates.

| Validators | Members | Generation signatures, all validators | Online B/member/key | Mean kB/validator |
|---:|---:|---:|---:|---:|
| 100 | 34 | 604 | 90,769 | 45.26 |
| 100 | 67 | 802 | 91,223 | 68.32 |
| 100 | 100 | 1,000 | 91,677 | 91.68 |
| 7 | 4 | 52 | 101,415 | 65.02 |

The signed end-to-end run used six pairs, averaging 41,113,988 setup bytes per member. Setup and expansion together took 113 seconds wall time under shared load. Expansion used 3.27 CPU seconds per member across three partners.

### Remaining work

The n = 100 expanded benchmark uses the requested pre-change baseline. A signed n = 100 end-to-end run with real OT is still separate work. The prototype still uses in-process transport, simulated identity provisioning and pairwise coins. It does not implement a production network, a maliciously secure OT extension, or an active-security proof. The toy privacy checks apply to the ideal model only. These measurements leave pairwise setup as the dominant cost.
