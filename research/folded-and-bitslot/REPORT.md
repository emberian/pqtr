# Release by list decoding, and key generation from dealt bits: prototypes and measurements

2026-12-21. Tags: [READ] a source, with the lines read; [RAN] a script in this directory, with its output under `out/`; [INFERRED] reasoning only. Everything is Python over GF(3329) with full-size ML-KEM-768 keys (`mlkem.py`, checked against OpenSSL by `test_mlkem.py` [RAN]). Nothing here is constant time or a protocol implementation: messages are arrays and the coins are SHAKE-256 of the transcript.

## 0. Results

**Component 1, reconstruction of release shares with wrong shares among them.**

1. The candidates for the key form a coset of dimension at most ⌊e/(D+1)⌋, where e is the number of wrong shares and D = (shares present) − e − (degree + 1) is the number of spare right shares. This holds for every choice of the wrong shares, and I give a short proof (§1.2). It is slightly stronger than the bound the design note cites, and the cited decoder returns a coset that contains ours in 300 of 300 comparisons [RAN]. For n = 3f+1 at degree 2f − c with f wrong shares the bound is ⌊f/(c+1)⌋.
2. The public key then selects the key. For dimension up to 9 this is an exhaustive search over 5⁹ values, so the decoder provably returns the key: at f wrong shares it reaches **degree 63 of 66 at n = 100 and degree 1267 of 1333 at n = 2000** (1.90 f). Above that the selection is lattice reduction. It always returns either the right key or nothing, but whether it finds the key is measured, not proved: LLL to dimension 66, BKZ with block size up to 40 to dimension 120 on generic cosets, and BKZ-30 at dimension 95 on the structured ones (degree 1327 at n = 2000) (§1.3, §1.5).
3. Every run recovered the key: 372 of 372 at n = 100, 137 of 137 at n = 2000 (degrees 667 to 1327), 81 of 81 with silent validators (§1.5). The wrong shares included generic low rank at, above and below the bound, a second codeword through the wrong shares (same key and another key, full rank and rank 1), errors confined to few coordinates, and three families aimed at the selection step.
4. Packed shares, two variants. Interleaved packing with the same decoder recovered the key in 108 of 108 runs at n = 100 and 25 of 25 at n = 2000. At n = 2000 a 144-byte share has privacy 993 with exhaustive selection and 1253 with LLL, a 72-byte share 1185 with LLL, and a 36-byte share 970 with LLL or 1081 with BKZ-30 (§1.6). A folded sharing with a list decoder that needs no lattice step: at n = 100 it gives privacy 40 with a 108-byte share and privacy 49 with 288 bytes, lists of up to 3 polynomials, the key check picks the right one (§1.7). In the ML-KEM field the folded variant stops near n = 130 (bundles of 24); at n = 2000 it was **not run** (§1.7, last paragraph).
5. Times, numpy on a laptop under load, best of three (§1.8): at n = 100 the coset takes 3 ms and exhaustive selection 0.3 s (dimension 8) to 1.3 s (dimension 9); at n = 2000 the coset takes 0.3–0.7 s and selection 1.1 s (dimension 9, exhaustive) or 1.6 s (dimension 60, LLL). Folded decoding at n = 100 takes 0.2 s to 3.2 s.

**Component 2, keys from dealt bits.**

1. The prototype generates an ML-KEM-768 key pair with no product of shared values, at sharing degree 2f, and OpenSSL encapsulates to the result [RAN]. The bit proof rejected every cheating dealer in the tests, including two that fit their posted answers to 2f honest receivers (§2.2).
2. With S = 4 bits per coefficient the key has exactly the FIPS 203 distribution and failure rate (2⁻¹⁶⁵·², FIPS 203 Table 1: 2⁻¹⁶⁴·⁸). Larger S gives a wider centred binomial, a stronger key and a higher failure rate (§2.3, §2.5).
3. **S = 4 does not support a 2f collusion claim.** A coalition of 2f dealers knows 19.6% of the coefficients outright and all but one bit of half the rest. The estimator puts the remaining instance at 2¹⁰⁷·⁷ gates, Core-SVP 85.6 (ML-KEM-768: 196.4 and 182.2; ML-KEM-512: 139.7 and 118.5, same estimator). Against f dealers S = 4 loses 16 bits (§2.4).
4. Parameters (§2.6): **S = 8** gives failure 2⁻⁸³·⁷ per ciphertext, 2²¹⁴ against an outsider, 2²⁰²·⁵ against f dealers and 2¹⁷⁰·⁴ against 2f dealers. S = 12 gives 2⁻⁵⁵·⁷, and 2¹⁹⁰·⁸ against 2f dealers, which is ML-KEM-768 less 5.6 bits.
5. The sender needs the 1,184-byte encapsulation key and nothing else, and runs stock FIPS 203 encapsulation (§2.7).

**Should it move into a crate** (§3). The unpacked decoder with exhaustive selection: yes, into `pqtr-mpc` release. The lattice path, the packed decoders and the folded sharing: not yet. Bit-slot generation: yes, as its own prototype crate at S = 8, with the three items of §2.8 as its first work.

## 1. Component 1: robust reconstruction above degree f

### 1.1 Setting and files

Validators hold Shamir shares of the 768 NTT-domain coefficients ŝ of an ML-KEM-768 secret key, all sharings at the same points x_i = i and the same degree. A release publishes each validator's row of 768 values. Up to e rows are arbitrary. The reconstructor knows the encapsulation key ek.

| File | What |
|---|---|
| `gf.py` | GF(3329) linear algebra on numpy; elimination with BLAS row updates |
| `release_decode.py` | syndrome decoder (`candidate_coset`), the same per packing slot, key selection (`KeyTag.select`), wrong-share patterns |
| `fuzz_bound.py` | randomized test of the bound and of its tightness |
| `gx_check.py` | the cited interpolation decoder, run literally at interleaving order 2, 4, 8 |
| `folded.py`, `test_folded.py` | folded sharing and its list decoder |
| `run_release.py`, `run_folded.py`, `lattice_boundary.py`, `time_decode.py`, `tolerance.py`, `summarize.py` | experiments and tables |

The previous attempt at this lane left `gf.py`, `mlkem.py`, `release_decode.py`, `fuzz_bound.py` and a first `run_release.py`, with no report. I kept the syndrome decoder and its fuzz test, replaced the elimination (the n = 2000 coset took 106 s and takes 4 s), made the selection step draw its coordinates at random, and wrote the rest.

### 1.2 The bound, its source, and a tighter one

**The cited bound.** Guruswami and Xing, "Optimal rate list decoding over bounded alphabets using algebraic-geometric codes", arXiv 1708.01070v2, §7.1 [READ lines 540–600 and 1370–1580 of 2,884 of the text extraction: Definition 1, and §7.1 with Lemmas 7.1, 7.3, 7.4 and their proofs]. For the Reed–Solomon code over GF(q^m) with evaluation points in GF(q), which is m interleaved sharings read as one symbol:
- Lemma 7.1: for 1 ≤ s ≤ m and D′ = ⌊(n−k+1)/(s+1)⌋ there is a nonzero Q = A₀(X) + A₁(X)Y₁ + … + A_s(X)Y_s, deg A₀ ≤ D′+k−1, deg A_j ≤ D′, vanishing at every (x_i, y_i, y_i^q, …).
- Lemma 7.3: every f of degree < k with at most e ≤ (s/(s+1))(n−k) wrong positions satisfies A₀ + ΣA_j f^{σ^{j−1}} = 0.
- Lemma 7.4: the solutions form a periodic affine space. In particular the constant term lies in a coset of the kernel of B₀(X) = Σ a_{j,0} X^{q^{j−1}}, of dimension at most s−1 over GF(q).

With n = 3f+1, k = 2f−c+1 and e = f the condition is s ≥ f/c, so the dimension is at most ⌈f/c⌉ − 1. The design note's "at most ⌊f/c⌋" is correct and one unit loose when c divides f.

I implemented that decoder as written, for m ∈ {2, 4, 8} (`gx_check.py`: the interpolation system over GF(3329^m) is solved as a GF(3329) system, Frobenius is a diagonal map in the basis used). On 300 random instances, half with generic errors of the worst-case rank and half structured: a solution always exists, the true constant term is always in the coset, and the dimension never exceeds s−1 (it equals s−1 in 66) [RAN `gx_check.py 300 5`].

For m = 768 that decoder would work over GF(3329^768). The decoder used at full size is the syndrome form, over GF(3329) only.

**The decoder used.** With v_i the barycentric weights of the points, S[u] = Σ_i v_i x_i^u Y_i for u = −1, …, n−k−1 (each a 768-vector). Sums of this kind vanish on polynomials of degree < k for u ≥ 0, and S[−1] = −ŝ/Z(0) + T[−1], where T[u] = Σ_{i wrong} v_i x_i^u E_i depends on the errors only. The sequence T obeys the recurrence of the error locator Λ of degree e, and S[u] = T[u] for u ≥ 0. The decoder finds every g ∈ GF(3329)^e with S[u] = Σ_j g_j S[u+1+j] for u = 0, …, D−1 and extends each one step back to a candidate T[−1]. The true locator gives one such g, so the true ŝ is always among the candidates, and the candidates form a coset s₀ + W.

**Claim.** dim W ≤ min(r, ⌊(e−r)/D⌋) ≤ ⌊e/(D+1)⌋, with r the rank of the error matrix E (for D = 0: dim W ≤ r). [INFERRED]

*Proof.* A difference k of two solutions has Σ_i v_i x_i^d k(x_i) E_i = 0 for d = 1, …, D, where k(x) = Σ k_j x^j, and contributes the direction Σ_i v_i k(x_i) E_i. Put c_i = v_i k(x_i) on the wrong positions and X = diag(x_i). Then W = {cE : cX^d E = 0 for d = 1..D}. Let U be the left kernel of E, of dimension e − r, and take c₁, …, c_w with c_a E independent. The w(D+1) vectors c_a X^d, 0 ≤ d ≤ D, are independent: in a vanishing combination take the least d₀ that occurs and multiply by X^{−d₀} (the points are nonzero); every term with d > d₀ becomes c_a X^{d−d₀} ∈ U, so Σ_a μ_{a,d₀} c_a ∈ U, that is (Σ μ c_a)E = 0, so the μ_{a,d₀} vanish. Hence w(D+1) ≤ e. The wD of them with d ≥ 1 are independent inside U, so wD ≤ e − r. And W lies in the row space of E. ∎

This is at most the Guruswami–Xing figure (⌊e/(D+1)⌋ against ⌈e/D⌉ − 1; 8 against 10 at f = 33, c = 3), and it is attained: a generic error matrix of rank ⌊e/(D+1)⌋ gives a coset of exactly that dimension.

- `fuzz_bound.py 1500 11`: 1,500 random (n, k, e, width) with structured errors; the true secret is in the coset, the dimension equals the last step of the block-Hankel rank profile, and dim ≤ min(r, ⌊(e_actual − r)/D⌋) in all; the bound is attained in 260 of the 268 with positive dimension; generic rank ⌊e/(D+1)⌋ attains it in 177 of the 200 tightness trials [RAN].
- Against the cited decoder: the syndrome coset lies inside the Guruswami–Xing coset in 300 of 300, with strictly smaller dimension in 3 [RAN `gx_check.py 300 5`].

What the bound does not say: W is the affine hull of what the recurrences allow, not a list of codewords within distance e. That is all the selection step needs.

### 1.3 Selection by the public key

ŝ ↦ (s, e) = (NTT⁻¹ŝ, NTT⁻¹(t̂ − Â∘ŝ)) is affine, and the true key is the point of s₀ + W where all 1,536 coordinates are in [−2, 2]. Only one ŝ in the whole space has that property except with negligible probability over Â: a second one would differ by a nonzero Δs ∈ [−4,4]^768 with ÂΔs ∈ [−4,4]^768, and 9^768 · (9/3329)^768 = 2⁻⁴¹¹⁷ [INFERRED, treating ÂΔs as uniform, which holds when a component of Δs is invertible in the ring]. So a key that passes the check is the key, whatever the wrong shares were. Soundness does not depend on the decoder.

`KeyTag.select` puts the directions in reduced echelon form on (s | e), so that w coordinates of (s | e) are free parameters with values in [−2, 2].
- **Exhaustive, dimension ≤ 9** (5⁹ ≈ 1.95 million): every value of the w coordinates is tried, filtered on 64 further coordinates, and survivors are checked in full. This finds the key in every coset that contains it. The 64 coordinates are drawn at random among those that depend on the parameters, after the shares are fixed. With a fixed choice, an adversary can make its directions vanish on exactly those coordinates, and every candidate then goes to the full check (§1.4).
- **Lattice, above that**: Kannan embedding on the w free coordinates and about √(374w) more, drawn the same way; LLL, then BKZ 20, 30, 40. A vector is accepted only if the full key check passes.

Reach of the lattice step on generic cosets (the decoding part skipped; `lattice_boundary.py`):

**Selection step alone, generic cosets, first run (fixed choice of coordinates).**

| coset dimension | lattice dimension | recovered | reduction that found the key | seconds |
|---|---|---|---|---|
| 33 | 112 | 2 of 2 | LLL, LLL | 1.77, 0.95 |
| 50 | 137 | 2 of 2 | LLL, LLL | 1.76, 1.55 |
| 66 | 158 | 2 of 2 | LLL, LLL | 3.29, 5.57 |
| 80 | 173 | 2 of 2 | LLL, BKZ-20 | 6.35, 7.23 |
| 90 | 184 | 2 of 2 | BKZ-20, BKZ-20 | 11.61, 7.16 |
| 100 | 194 | 2 of 2 | BKZ-30, BKZ-30 | 15.08, 14.28 |
| 110 | 203 | 2 of 2 | BKZ-40, BKZ-40 | 452.29, 45.73 |
| 120 | 212 | 1 of 1 | BKZ-40 | 516.46 |

**Selection step alone, generic cosets, second run (random choice of coordinates).**

| coset dimension | lattice dimension | recovered | reduction that found the key | seconds |
|---|---|---|---|---|
| 50 | 137 | 2 of 2 | LLL, LLL | 1.86, 1.85 |
| 66 | 158 | 2 of 2 | LLL, LLL | 2.3, 2.29 |
| 80 | 173 | 2 of 2 | BKZ-20, BKZ-20 | 5.02, 4.62 |
| 90 | 184 | 2 of 2 | BKZ-20, BKZ-20 | 7.09, 5.68 |
| 100 | 194 | 1 of 1 | BKZ-30 | 252.46 |

So the selection has three regimes: proved to dimension 9, LLL in seconds to about 66, and BKZ beyond, with times that vary by a factor of ten or more between seeds (14 s to 252 s at dimension 100, 46 s to 452 s at 110). I did not find where it stops; 133 was not finished. The first run is from the laptop. The second ran on the build box to dimension 90, where its fpylll build crashed in BKZ-30; its dimension-100 row is from the laptop.

### 1.4 Wrong shares tested

`error_rows` in `release_decode.py`; e wrong rows at random positions.

| Pattern | What the wrong rows are | Why |
|---|---|---|
| garbage | independent uniform rows | rank e |
| rank r | generic rank r, for r = 1, w−1, w, w+1 (w the bound) | r = w attains the bound; r = w+1 falls under it |
| coords r | errors in r coordinates only | low rank with sparse support |
| mixed | half garbage, half one common direction | |
| poly | u_i·(g_l(x_i)) with g_l of degree below e − D − 2 | algebraic structure along the points |
| frame, frame_other | a second set of polynomials through the wrong rows and f+1 honest rows, with the same key or another one (L12 §2.1) | the shares cannot tell which codeword is true |
| frame_rank1, frame_other_rank1 | the same with a rank-1 difference | |
| short_s w | generic combinations of w directions whose s part is sparse and ternary | half of every direction looks like a key |
| vanish w | w directions that are all zero on the same 768 − w − 4 coordinates of (s \| e) | starves a fixed choice of check coordinates |
| split w | w directions, each zero on its own 700 coordinates | each parameter visible on a different half |

A direction is a codeword of the [1536, 768] code {(s, −As)}, so it can be made zero on at most 767 coordinates and cannot be made short on both halves without solving the key's own lattice problem. The last three rows are the structures that this leaves open. [INFERRED]

Not tested: an adversary that runs lattice reduction itself to make directions short on a few dozen chosen e coordinates in addition to the s half. Against the exhaustive regime this costs time only (more survivors of the filter); against the lattice regime I have no argument.

### 1.5 Where decoding succeeds

How many wrong shares are tolerated at each degree follows from the bound and the three regimes [RAN `tolerance.py`, `out/tolerance.txt`]:

| n (f) | selection | largest degree with f wrong shares | shares needed to reconstruct |
|---|---|---|---|
| 100 (33) | none needed (unique decoding) | 33 = 1.00 f | 34 |
| 100 | exhaustive (proved) | 63 = 1.91 f | 64 |
| 100 | LLL (measured) | 66 = 2f | 67 |
| 2000 (666) | none needed | 667 | 668 |
| 2000 | exhaustive (proved) | 1267 = 1.90 f | 1268 |
| 2000 | LLL, dimension ≤ 66 (measured) | 1324 = 1.99 f | 1325 |
| 2000 | BKZ, dimension ≤ 100 (measured: generic cosets, and at 95 with the wrong shares of §1.4) | 1327 = 1.99 f | 1328 |
| 2000 | (dimension 666 at degree 1333) | not reachable | |

Wrong shares tolerated at a fixed degree, all n shares present (the fault model stops at f; the rest is margin):

| n = 100, degree | 33 | 44 | 50 | 56 | 60 | 63 | 64 | 65 | 66 |
|---|---|---|---|---|---|---|---|---|---|
| unique | 33 | 27 | 24 | 21 | 19 | 18 | 17 | 17 | 16 |
| exhaustive | 60 | 50 | 45 | 39 | 36 | 33 | 32 | 31 | 30 |
| LLL | 66 | 55 | 49 | 43 | 39 | 36 | 35 | 34 | 33 |

| n = 2000, degree | 666 | 889 | 1000 | 1200 | 1267 | 1300 | 1324 | 1327 | 1333 |
|---|---|---|---|---|---|---|---|---|---|
| unique | 666 | 555 | 499 | 399 | 366 | 349 | 337 | 336 | 333 |
| exhaustive | 1212 | 1009 | 909 | 727 | 666 | 636 | 614 | 611 | 606 |
| LLL | 1314 | 1094 | 985 | 788 | 722 | 689 | 666 | 663 | 657 |

Silent validators count against the spare shares, not against e: with a honest validators silent and all f wrong shares present, degree 2f − c decodes while a ≤ c, in dimension ⌊f/(c−a+1)⌋.

Runs (each with a fresh key sharing, wrong rows at random positions, the decoder told only e):

**Unpacked, n = 100, f = 33, all shares present (372 runs, 372 recovered).**

| degree | silent | wrong | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|
| 66 | 0 | 33 | 0 | 33 | 33 | 45 | 45 | LLL 36, enumeration 9 |
| 65 | 0 | 33 | 1 | 16 | 16 | 45 | 45 | LLL 21, direct 3, enumeration 21 |
| 64 | 0 | 33 | 2 | 11 | 11 | 45 | 45 | LLL 18, direct 3, enumeration 24 |
| 63 | 0 | 33 | 3 | 8 | 8 | 45 | 45 | direct 3, enumeration 42 |
| 61 | 0 | 33 | 5 | 5 | 5 | 45 | 45 | direct 3, enumeration 42 |
| 56 | 0 | 33 | 10 | 3 | 3 | 45 | 45 | direct 6, enumeration 39 |
| 50 | 0 | 33 | 16 | 1 | 1 | 39 | 39 | direct 3, enumeration 36 |
| 34 | 0 | 33 | 32 | 1 | 1 | 39 | 39 | direct 6, enumeration 33 |
| 33 | 0 | 33 | 33 | 0 | 0 | 24 | 24 | direct 24 |

Runs per pattern (and how many of them reached the bound): garbage 27 (3), frame 27 (6), frame_other 27 (9), frame_rank1 27 (6), frame_other_rank1 27 (6), mixed 27 (3), rank 87 (36), poly 27 (6), coords 24 (24), short_s 24 (24), vanish 24 (24), split 24 (24).

**Unpacked, n = 2000, f = 666, all shares present (137 runs, 137 recovered).**

| degree | silent | wrong | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|
| 1323 | 0 | 666 | 10 | 60 | 60 | 22 | 22 | LLL 13, direct 2, enumeration 7 |
| 1267 | 0 | 666 | 66 | 9 | 9 | 22 | 22 | direct 2, enumeration 20 |
| 1222 | 0 | 666 | 111 | 5 | 5 | 22 | 22 | direct 4, enumeration 18 |
| 1111 | 0 | 666 | 222 | 2 | 2 | 22 | 22 | direct 4, enumeration 18 |
| 668 | 0 | 666 | 665 | 1 | 1 | 18 | 18 | direct 3, enumeration 15 |
| 667 | 0 | 666 | 666 | 0 | 0 | 9 | 9 | direct 9 |
| 1327 | 0 | 666 | 6 | 95 | 95 | 22 | 22 | BKZ-20 6, BKZ-30 7, direct 2, enumeration 7 |

Runs per pattern (and how many of them reached the bound): garbage 7 (0), frame 7 (1), frame_other 7 (0), frame_rank1 7 (1), frame_other_rank1 7 (1), mixed 7 (0), rank 46 (14), poly 7 (1), coords 6 (6), short_s 12 (12), vanish 12 (12), split 12 (12).

**Unpacked, n = 100, silent validators (81 runs, 81 recovered).**

| degree | silent | wrong | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|
| 63 | 5 | 28 | 3 | 7 | 7 | 24 | 24 | direct 6, enumeration 18 |
| 63 | 17 | 16 | 3 | 4 | 4 | 24 | 24 | direct 6, enumeration 18 |
| 63 | 33 | 0 | 3 | 0 | 0 | 1 | 1 | direct 1 |
| 56 | 0 | 33 | 10 | 3 | 3 | 8 | 8 | direct 2, enumeration 6 |
| 56 | 5 | 33 | 5 | 5 | 5 | 8 | 8 | direct 2, enumeration 6 |
| 56 | 9 | 33 | 1 | 16 | 16 | 8 | 8 | LLL 4, direct 2, enumeration 2 |
| 56 | 10 | 33 | 0 | 33 | 33 | 8 | 8 | LLL 6, enumeration 2 |

Runs per pattern (and how many of them reached the bound): garbage 13 (2), frame 4 (0), frame_other 4 (0), frame_rank1 12 (0), frame_other_rank1 4 (0), mixed 4 (0), rank 24 (12), poly 4 (0), coords 4 (4), short_s 8 (8).

### 1.6 Packed shares, first variant: interleaved packing, same decoder

768/ℓ polynomials of degree k−1, each carrying ℓ coefficients of ŝ at ℓ extra points; a share is 768/ℓ elements; privacy is k − ℓ. The decoder runs once per slot on the points shifted by that slot. The candidate set is contained in the product of the per-slot cosets, of dimension at most ℓ·⌊e/(D+1)⌋, and the key check selects in that product. L12 §3.1 has "packing defeats it" for zero spare shares; with spare shares it does not.

**Packed (interleaved), n = 100, 33 wrong shares (108 runs, 108 recovered).**

| secrets per polynomial | share (elements, bytes) | degree | privacy | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 384, 576 | 58 | 57 (1.73 f) | 8 | 6 | 6 | 12 | 12 | direct 2, enumeration 10 |
| 3 | 256, 384 | 56 | 54 (1.64 f) | 10 | 9 | 9 | 12 | 12 | direct 4, enumeration 8 |
| 4 | 192, 288 | 50 | 47 (1.42 f) | 16 | 4 | 4 | 12 | 12 | direct 2, enumeration 10 |
| 8 | 96, 144 | 50 | 43 (1.30 f) | 16 | 8 | 8 | 12 | 12 | direct 2, enumeration 10 |
| 4 | 192, 288 | 60 | 57 (1.73 f) | 6 | 16 | 16 | 12 | 12 | LLL 4, direct 2, enumeration 6 |
| 8 | 96, 144 | 63 | 56 (1.70 f) | 3 | 64 | 64 | 12 | 12 | LLL 4, direct 2, enumeration 6 |
| 16 | 48, 72 | 61 | 46 (1.39 f) | 5 | 80 | 80 | 12 | 12 | BKZ-20 2, LLL 8, direct 2 |
| 24 | 32, 48 | 60 | 37 (1.12 f) | 6 | 96 | 96 | 12 | 12 | BKZ-20 2, BKZ-30 2, LLL 6, direct 2 |
| 32 | 24, 36 | 56 | 25 (0.76 f) | 10 | 96 | 96 | 12 | 12 | BKZ-20 1, BKZ-30 1, LLL 6, direct 4 |

**Packed (interleaved), n = 2000, 666 wrong shares (25 runs, 25 recovered).**

| secrets per polynomial | share (elements, bytes) | degree | privacy | spare D | bound | largest dimension seen | runs | recovered | selection |
|---|---|---|---|---|---|---|---|---|---|
| 8 | 96, 144 | 1260 | 1253 (1.88 f) | 73 | 72 | 72 | 5 | 5 | LLL 1, direct 2, enumeration 2 |
| 16 | 48, 72 | 1200 | 1185 (1.78 f) | 133 | 64 | 64 | 5 | 5 | LLL 4, direct 1 |
| 32 | 24, 36 | 1001 | 970 (1.46 f) | 332 | 64 | 64 | 5 | 5 | LLL 3, direct 2 |
| 8 | 96, 144 | 1000 | 993 (1.49 f) | 333 | 8 | 8 | 5 | 5 | direct 3, enumeration 2 |
| 32 | 24, 36 | 1112 | 1081 (1.62 f) | 221 | 96 | 96 | 5 | 5 | BKZ-30 1, LLL 2, direct 2 |

The product is larger than the true candidate set: all slots share one family of locators, and the set is its image under a rational map [INFERRED]. I did not use that.

### 1.7 Packed shares, second variant: a folded sharing

**Layout.** One polynomial P of degree < K over GF(3329); validator j holds the bundle P(g^{jm}), …, P(g^{jm+m−1}), g a generator; w coefficients of ŝ sit at g^{nm}, …. Any c bundles with cm + w ≤ K are uniform given the secrets, so privacy is ⌊(K−w)/m⌋ [INFERRED: the points are distinct and at most K]. A key takes 768/w polynomials; the share is (768/w)·m elements. All points must be distinct nonzero elements: **nm + w ≤ 3328**.

**Sources.** Srivastava, "Improved list size for folded Reed–Solomon codes", arXiv 2410.09031 [READ lines 1–520, 560–660, 755–830 and 900–935 of 1,279]:
- Theorem 3.5 (Guruswami 2011): the polynomials within relative distance (s/(s+1))(1 − mR/(m−s+1)) lie in an affine space of dimension s−1.
- Theorem 2.2 / 5.4: within that distance there are at most (s−1)² + 1 of them. It needs a generator γ (Lemma 5.1).
- Lemma 4.3: for any linear code of distance Δ, an affine space of dimension d meets a ball of radius (s/(s+1))Δ in at most s(s+1)^{d−1} codewords.

Chen and Zhang (arXiv 2408.15925) improve (s−1)²+1 to s; I did not read past the abstract of that as quoted by Srivastava (lines 303–308).

**Decoder** (`folded.py`). (1) Interpolation: a nonzero Q = A₀(X) + Σ A_l(X) Y_l with deg A₀ ≤ D+K−1, deg A_l ≤ D, vanishing on the n(m−s+1) windows. (2) The equation A₀(X) + Σ A_l(X)P(g^{l−1}X) = 0 is solved coefficient by coefficient; the coefficient of X^d is free only when B(g^d) = 0 for a polynomial B of degree < s, so at most s−1 are free while K ≤ 3328. The consistency conditions at those d and at degrees ≥ K are kept (the first toy script dropped them). (3) Pruning: pin the space to the received word on one bundle, recurse on the smaller space, for every bundle on which the members do not all coincide.

*The pruning finds every polynomial with t right bundles.* [INFERRED] Members of a space of dimension ≥ 1 coincide on at most ⌊(K−1)/m⌋ bundles, and t > (K−1)/m by the decoding condition. So such a polynomial has a right bundle on which the members differ; pinning there keeps it and lowers the dimension. The toy script's version stopped when one bundle did not determine all parameters. `test_folded.py` compares with brute force over a one-dimensional space in 12 of 12 cases [RAN].

Layouts at n = 100, f = 33 wrong bundles [RAN `run_folded.py table`, `out/folded_layouts.txt`]; unique decoding gives privacy 33, Guruswami–Sudan 44:

| m | w | polynomials | K | s | privacy | share |
|---|---|---|---|---|---|---|
| 8 | 64 | 12 | 354 | 2 | 36 (1.09 f) | 96 elements, 144 B |
| 16 | 128 | 6 | 784 | 3 | 41 (1.24 f) | 96, 144 B |
| 24 | 256 | 3 | 1234 | 4 | 40 (1.21 f) | 72, 108 B |
| 24 | 128 | 6 | 1234 | 4 | 46 (1.39 f) | 144, 216 B |
| 32 | 128 | 6 | 1704 | 4 | 49 (1.48 f) | 192, 288 B |
| 24 | 768 | 1 | 1234 | 4 | 19 (0.58 f) | 24, 36 B |

K here is the largest degree bound the interpolation decodes. It can exceed the radius of Theorem 2.2 by a rounding unit: at m = 24 the theorem covers K ≤ 1233 and the decoder takes K = 1234. At K = 1234 the list bound I can cite is Lemma 4.3's.

**Folded, n = 100, 33 wrong bundles (38 runs, 38 recovered).**

| bundle m | slots w | share (elements, bytes) | K | privacy | s | list bound | polynomials listed, by pattern of the wrong bundles | largest space dimension | recovered |
|---|---|---|---|---|---|---|---|---|---|
| 24 | 256 | 72, 108 | 1234 | 40 (1.21 f) | 4 | 10 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 3, three 3 | 2 | 8 of 8 |
| 16 | 128 | 96, 144 | 784 | 41 (1.24 f) | 3 | 5 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 1, three not constructible | 2 | 7 of 7 |
| 32 | 128 | 192, 288 | 1704 | 49 (1.48 f) | 4 | 10 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 3, three 3 | 2 | 8 of 8 |
| 8 | 64 | 96, 144 | 354 | 36 (1.09 f) | 2 | 2 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 2 (1 secret), two 1, three not constructible | 1 | 7 of 7 |
| 24 | 768 | 24, 36 | 1234 | 19 (0.58 f) | 4 | 10 | garbage 1, one_position 1, constant 1, half 1, second 2, second_same_slots 1, two 3, three 3 | 2 | 8 of 8 |

Lists longer than one do occur, by construction: "second" plants one further polynomial with t right bundles, "two" and "three" plant two. The planted polynomials carry other secrets unless made to share the slots, and the key check rejects them.

**n = 2000: not run.** nm + w ≤ 3328 fails for every m ≥ 2, so the bundles need points in GF(3329²), with shares and polynomial over that field. The decoder is the same, but the interpolation system has n(m−s+1) equations over the extension: 14,000 at m = 8 (privacy about 830 = 1.24 f with a 24-byte share), 26,000 at m = 16 (about 920). With the dense elimination used here (cubic; 2.4 s at 2,100 equations over GF(3329), and an equation over the extension is two) that scales to about 1.6 hours and 10 hours, with 6 and 22 GB for the matrix [INFERRED]. Structured solvers exist (Goyal, Harsha, Kumar, Shankar, arXiv 2508.12548; not read). At n = 2000 the interleaved variant of §1.6 already gives more privacy per byte for an ML-KEM key, so I did not build the extension-field decoder. It remains the only variant that needs no lattice relation on the secret.

### 1.8 Times and sizes

One run of `time_decode.py` on an Apple-silicon laptop with two BLAS threads, while other work held the machine at a load of 30 to 90; best of three [RAN, `out/timing.jsonl`]. "Candidates" is the coset (or the interpolation, solution space and pruning for the folded decoder); "selection" is the key search (or erasure decoding plus the key check).

**Times, best of three.**

| decoder | case | dimension | candidates step, s | selection step, s | recovered |
|---|---|---|---|---|---|
| unpacked | n = 100, degree 2f - 3, rank 8 | 8 (enumeration) | 0.00 | 0.27 | True |
| unpacked | n = 100, degree 2f - 2, rank 12 | 9 (enumeration) | 0.00 | 1.32 | True |
| unpacked | n = 100, degree 2f - 0, garbage  | 33 (LLL) | 0.00 | 0.60 | True |
| unpacked | n = 2000, degree 2f - 65, rank 9 | 9 (enumeration) | 0.67 | 1.06 | True |
| unpacked | n = 2000, degree 2f - 9, garbage  | 0 (direct) | 0.46 | 0.00 | True |
| unpacked | n = 2000, degree 2f - 9, rank 60 | 60 (LLL) | 0.33 | 1.56 | True |
| packed | n = 100, 8 secrets per polynomial, D = 16, rank 1 | 8 (enumeration) | 0.01 | 0.24 | True |
| packed | n = 2000, 8 secrets per polynomial, D = 73, rank 9 | 72 (LLL) | 4.74 | 2.02 | True |
| folded | n = 100, m = 24, w = 256, garbage | 0 (list 1) | 2.41 | 0.75 | True |
| folded | n = 100, m = 16, w = 128, second | 1 (list 2) | 0.96 | 0.60 | True |
| folded | n = 100, m = 8, w = 64, garbage | 0 (list 1) | 0.15 | 0.06 | True |

The coset step solves the D shift constraints one at a time, each on the kernel left by the previous ones; built as one system it took 296 s at D = 74 on the build box.

Share sizes for one ML-KEM-768 secret key (12 bits per element):

| Sharing | Share | Privacy with f wrong shares, n = 100 | n = 2000 |
|---|---|---|---|
| unpacked, unique decoding | 768 elements, 1,152 B | 33 | 667 |
| unpacked, exhaustive selection | 1,152 B | 63 | 1267 |
| unpacked, LLL | 1,152 B | 66 | 1324 |
| interleaved ℓ = 8, exhaustive | 144 B | 43 | 993 |
| interleaved ℓ = 8, LLL | 144 B | 56 | 1253 |
| interleaved ℓ = 16, LLL (BKZ-20 at n = 100) | 72 B | 46 | 1185 |
| interleaved ℓ = 32, LLL | 36 B | | 970 |
| interleaved ℓ = 32, BKZ-30 | 36 B | 25 | 1081 |
| folded m = 24, w = 256 | 108 B | 40 | not available in GF(3329) |
| folded m = 32, w = 128 | 288 B | 49 | not available in GF(3329) |

### 1.9 Limits

- No attribution above degree f: the decoder finds the key and then knows which rows were wrong, but a third party needs the released key to check that, which it has.
- The lattice regime has no guarantee of finding the key. It was measured on generic cosets to dimension 120 and on the three aimed families to dimension 95. f validators can force that path at every release, at no cost to themselves.
- The exhaustive bound 5⁹ is a choice; meet-in-the-middle would roughly double the dimension. Not built.
- The decoder is told e. In use it is min(f, shares present − degree − 1).
- Packed generation is still open in `pqtr-mpc` (pqtr-mpc-fix §5 item 1); §1.6 and §1.7 are the release half only.

## 2. Component 2: keys from dealt bits

### 2.1 The protocol as implemented (`bitslot.py`)

1. Every dealer shares B = L·M random bits over GF(3329) at degree 2f (or 2f − c), with a commitment per receiver, and L masks z_l ∈ K = GF(3329^κ).
2. Bit proof (§2.2).
3. After the accepted dealers are fixed, a coin assigns to each of the 1,536 coefficients of (s, e) S bits from S distinct dealers, and S flip bits. Coefficient = Σ (bit ⊕ flip) − S/2, which is linear in the shares because the flips are public.
4. Each validator computes shares of ŝ, ê and t̂ = Â∘ŝ + ê locally; t̂ is opened; ek = ByteEncode₁₂(t̂) ‖ ρ.
5. Release is the release of any degree-2f sharing of ŝ; dk carries z = H(ek, ŝ) as in `pqtr-mpc`.

[RAN `test_bitslot.py`, `out/bitslot_test.log`]: at n = 10 and n = 100, S ∈ {4, 6, 12}, the shares interpolate to the plain key, every coefficient is within S/2, the key satisfies t̂ = Âŝ + ê, three OpenSSL 4.1 encapsulations to ek decapsulate with the released dk; a dealer who deals all ones is accepted and changes nothing in the distribution; a dealer who deals twos is rejected and the key is generated from the other nine. A bit-slot key dealt at degree 2f − 3 was released with 33 wrong shares of rank 8 through §1's decoder and recovered.

Not modelled: the dispute path when a wrong share of t̂ is posted (the opening checks that the shares lie on one polynomial and stops otherwise); complaint rounds as messages; the chain coin.

### 2.2 The bit proof

**Source.** Boneh, Boyle, Corrigan-Gibbs, Gilboa, Ishai, eprint 2019/188, Theorem 4.3 [READ lines 140–166, the statement of Theorem 4.3 with Fact 4.4, and Corollary 4.7, of 4,690]: a circuit of M gates G of arity L and degree deg G has a fully linear proof with strong zero knowledge of length L + M·deg G + 1, L + 2 queries, soundness error M·deg G/(|F| − M).

**Instance.** G(x₁..x_L) = Σ ρ_l x_l(x_l − 1), M gates, gate j reading bits (1, j), …, (L, j). f_l is the polynomial of degree ≤ M with f_l(0) = z_l and f_l(j) = bit (l, j). Because every gate output must be zero, the dealer shares the quotient h = Σ ρ_l f_l(f_l − 1)/Z, Z = Π(T − j), of degree ≤ M: M + 1 elements in place of 2M + 1.
1. Dealer commits the bit and mask shares. Coin ρ. Dealer shares h and commits. (`two_round=False`: one quotient per row and no ρ.)
2. Coin r ∈ K. f_l(r) and h(r) are linear in the dealt values with public coefficients, so every receiver holds a share of each.
3. Dealer posts a_l = f_l(r) and c = h(r). Everyone checks Σ ρ_l a_l(a_l − 1) = Z(r)·c.
4. Coin β. Dealer posts one polynomial Ū of degree 2f in the share variable, Ū = Σ β_l U_l + β′V, where U_l, V are the sharing polynomials of the answers. Everyone checks Ū(0) = Σ β_l a_l + β′c; receiver v checks Ū(x_v) against its own combination and, on a mismatch, opens its committed shares.

Step 4 is my change to the design note, which had the dealer post every answer polynomial: (L+1)(2f+1) elements of K become L + 1 + 2f + 1.

**Soundness** [INFERRED]. The 2f+1 honest receivers hold committed values before every coin. If their shares of some bit, mask or quotient value are not on a polynomial of degree 2f, the answer shares are off degree 2f except with probability M/|K| over r. Otherwise the honest shares define the bits, f_l, h and the true answers; a posted Ū that no honest receiver disputes agrees with the true combination at 2f+1 points, so it is the true one, and posted answers that differ from the true ones survive β with probability 1/|K|. If a dealt value is not a bit, Σρ_l f_l(f_l−1) is not divisible by Z except with probability 1/|K| over ρ, and the identity at r then holds with probability at most 2M/(|K| − 2M − 1). One attempt, with coins the dealer cannot choose: 2⁻⁴⁰ at κ = 4 for M ≤ 30, 2⁻⁸³ at κ = 8 for M ≈ 400. Fiat–Shamir coins would need κ = 12.

**Zero knowledge** [INFERRED]. a_l is masked by z_l (the Lagrange coefficient of node 0 at r is nonzero since r is not a node); c is determined by the a_l; every sharing polynomial of an answer is uniform given its constant term, because the mask's sharing polynomial is. A coalition of 2f receivers holds 2f points of each.

**Tests** [RAN `test_bitslot.py`], n = 10, f = 3, f receivers colluding with the dealer, K = GF(3329⁴), both variants:

| Dealer | Outcome |
|---|---|
| honest | accepted |
| one bit replaced by 2, by q−1, by (q+1)/2, by a random value; proof computed honestly | rejected, identity fails |
| non-bit; answer polynomials altered so that the identity holds, agreeing with 2f honest receivers | rejected: one honest receiver's point is off, complaint upheld |
| non-bit; false c posted; after β, Ū fitted to the constant term and to 2f honest receivers | rejected the same way |
| bits are bits, one honest receiver's share off the polynomial | rejected, complaint upheld |
| honest dealer, false complaint (opening does not match the commitment) | complaint dismissed |

Over GF(3329) itself (κ = 1) the acceptance probability of a dealing with one non-bit was counted over every challenge: 0 when the quotient is computed honestly, and (M+1)/|challenges| when the dealer forces the identity at M + 1 challenges of its choice, against the bound 2M/(q − 2M − 1): 9 of 3,312 at M = 8, 33 of 3,264 at M = 32, 65 of 3,200 at M = 64. The opened answer of an honest dealer over fresh masks is uniform (χ² = 3,350 on 3,328 degrees of freedom) and Ū at a point no receiver holds takes as many distinct values as a uniform variable.

### 2.3 The key distribution

FIPS 203 samples a coefficient as (b₁ + b₂) − (b₃ + b₄), which has the law of (sum of four uniform bits) − 2. A slot value bit ⊕ flip is a uniform bit whenever the flip is uniform and independent of the dealt bit, whoever dealt it. So, given an unbiased coin drawn after the dealings are fixed:
- **S = 4: every coefficient of s and e is exactly CBD₂, independent across coefficients (each dealt bit is used once), and ρ is uniform. The encapsulation key has exactly the distribution of FIPS 203 key generation** [INFERRED; RAN for the support]. The differences are outside the distribution: no seed d exists, and z is derived.
- **S > 4: centred binomial with S trials**, variance S/4, support [−S/2, S/2]. ek is a well-formed ML-KEM-768 key with a larger secret and error than FIPS 203 produces.
- The flips protect the distribution, not secrecy: a dealer knows its bits either way. Without flips a coalition dealing all ones would shift the key and raise the failure rate.
- A coin that f validators can grind over 2^g values shifts the number of coefficients a coalition knows by about √(2g ln 2) standard deviations (the ± column below).

### 2.4 Security estimates

Estimator: `malb/lattice-estimator` at commit `53da598` under SageMath 10.9, run through `docs/c1/scripts/rerun/est.py` (attack set of `LWE.estimate` in the MATZOV model, plus uSVP and dual-hybrid in Core-SVP), instances from `bitslot_security.py`, raw output `out/bitslot_estimates.jsonl` [RAN].

Three adversaries:
- **Outsider**: sees ek. LWE with n = m = 768, secret and error centred binomial(S).
- **f dealers** (the Byzantine bound) and **2f dealers** (the collusion that degree-2f sharing is meant to withstand). They know their own bits. A coefficient with j honest slots is known + centred binomial(j). Coefficients with j = 0 are known: a known coefficient of s removes an unknown, a known coefficient of e is an exact equation and removes another. What is left has n′ = 768 − k_s − k_e unknowns and 768 samples. The attacker knows each coordinate's variance and can rescale, so I enter the geometric mean of the standard deviations (Dachman-Soled, Ducas, Gong, Rossi, eprint 2020/292, cited from L12; not re-read) as a discrete Gaussian. This is a model, and the estimator does not see the mixture: as a lower bracket for guessing attacks I also enter every unknown coefficient as a single unknown bit.

Residual laws, 2,000 dealers [RAN `bitslot_security.py table 2000`, `out/bitslot_residual.txt`]:

| S | coalition | coefficients known (of 1,536) | share of the rest with one unknown bit | geometric-mean σ | n′ |
|---|---|---|---|---|---|
| 4 | f | 18.8 ± 4.3 | 10.0% | 0.794 | 749 |
| 4 | 2f | 301.7 ± 15.6 | 49.2% | 0.615 | 466 |
| 6 | 2f | 133.5 ± 11.0 | 28.8% | 0.700 | 634 |
| 8 | f | 0.2 | 0.2% | 1.134 | 768 |
| 8 | 2f | 59.0 ± 7.5 | 16.1% | 0.788 | 709 |
| 12 | 2f | 11.5 ± 3.4 | 4.6% | 0.959 | 756 |
| 16 | 2f | 2.2 ± 1.5 | 1.2% | 1.116 | 766 |

**Lattice estimator.**

| instance | unknowns | sigma | cheapest attack (MATZOV gates, log2) | primal uSVP | block size | Core-SVP uSVP | Core-SVP dual hybrid | attacks run |
|---|---|---|---|---|---|---|---|---|
| reference ML-KEM-512 key | 512 | D(σ=1.22) | 139.7 (dual_hybrid) | 143.8 | 406 | 118.5 | 115.5 | 10 |
| reference ML-KEM-1024 key | 1024 | D(σ=1.00) | 262.3 (dual_hybrid) | 275.1 | 874 | 255.2 | 241.8 | 10 |
| outsider S=4 | 768 | D(σ=1.00) | 196.4 (dual_hybrid) | 204.9 | 624 | 182.2 | 174.3 | 10 |
| outsider S=6 | 768 | D(σ=1.22) | 207.2 (dual_hybrid) | 215.0 | 660 | 192.7 | 184.9 | 10 |
| outsider S=8 | 768 | D(σ=1.41) | 214.3 (dual_hybrid) | 222.8 | 688 | 200.9 | 192.5 | 10 |
| outsider S=10 | 768 | D(σ=1.58) | 220.7 (dual_hybrid) | 228.9 | 710 | 207.3 | 212.0 | 10 |
| outsider S=12 | 768 | D(σ=1.73) | 229.9 (bdd) | 234.2 | 729 | 212.9 | 217.8 | 10 |
| outsider S=16 | 768 | D(σ=2.00) | 238.5 (bdd) | 243.1 | 761 | 222.2 | 252.3 | 10 |
| coalition f S=4 geo | 749 | D(σ=0.79) | 180.6 (dual_hybrid) | 189.3 | 568 | 165.9 | 157.7 | 10 |
| coalition f S=6 geo | 766 | D(σ=0.98) | 194.3 (dual_hybrid) | 203.2 | 618 | 180.5 | 172.3 | 10 |
| coalition f S=8 geo | 768 | D(σ=1.13) | 202.5 (dual_hybrid) | 211.1 | 646 | 188.6 | 181.2 | 10 |
| coalition f S=10 geo | 768 | D(σ=1.27) | 208.4 (dual_hybrid) | 217.2 | 668 | 195.1 | 187.0 | 10 |
| coalition f S=12 geo | 768 | D(σ=1.40) | 213.4 (dual_hybrid) | 222.2 | 686 | 200.3 | 191.9 | 10 |
| coalition f S=16 geo | 768 | D(σ=1.62) | 222.1 (dual_hybrid) | 230.3 | 715 | 208.8 | 200.6 | 10 |
| coalition f S=24 geo | 768 | D(σ=1.99) | 238.2 (bdd) | 242.8 | 760 | 221.9 | 250.4 | 10 |
| coalition 2f S=4 geo | 466 | D(σ=0.61) | 107.7 (dual_hybrid) | 112.3 | 293 | 85.6 | 83.0 | 10 |
| coalition 2f S=6 geo | 634 | D(σ=0.70) | 148.6 (dual_hybrid) | 155.7 | 448 | 130.8 | 125.0 | 10 |
| coalition 2f S=8 geo | 709 | D(σ=0.79) | 170.4 (dual_hybrid) | 178.9 | 531 | 155.1 | 147.8 | 10 |
| coalition 2f S=10 geo | 742 | D(σ=0.87) | 183.3 (dual_hybrid) | 191.8 | 577 | 168.5 | 160.9 | 10 |
| coalition 2f S=12 geo | 756 | D(σ=0.96) | 190.8 (dual_hybrid) | 199.6 | 605 | 176.7 | 168.5 | 10 |
| coalition 2f S=16 geo | 766 | D(σ=1.12) | 201.4 (dual_hybrid) | 209.7 | 641 | 187.2 | 179.9 | 10 |
| coalition 2f S=24 geo | 768 | D(σ=1.38) | 212.8 (dual_hybrid) | 221.6 | 684 | 199.7 | 191.4 | 10 |
| coalition 2f S=4 every unknown one bit | 466 | D(σ=0.50, μ=0.50) | 101.8 (dual_hybrid) | 107.6 | 276 | 80.6 |  | 6 |
| coalition 2f S=8 every unknown one bit | 709 | D(σ=0.50, μ=0.50) | 151.3 (dual_hybrid) | 161.4 | 468 | 136.7 |  | 6 |
| coalition 2f S=12 every unknown one bit | 756 | D(σ=0.50, μ=0.50) | 160.9 (dual_hybrid) | 172.3 | 507 | 148.0 |  | 6 |

Reading: log₂ of gates for the cheapest attack; Core-SVP in the last two columns. The first row reproduces the usual ML-KEM-768 figures (uSVP block size 624, Core-SVP 182).

### 2.5 Decryption failure

Exact convolution of the noise ⟨e, r⟩ − ⟨s, e₁ + c_u⟩ + e₂ + c_v for stock encapsulation (r, e₁, e₂ from CBD₂, d_u = 10, d_v = 4), union bound over 256 coefficients [RAN `bitslot_dfr.py`, `out/bitslot_dfr.txt`]:

| S | variance | failure per ciphertext |
|---|---|---|
| 4 | 1.0 | 2⁻¹⁶⁵·² (FIPS 203 Table 1: 2⁻¹⁶⁴·⁸ [READ, line 1005 of the text extraction]) |
| 6 | 1.5 | 2⁻¹¹¹·² |
| 8 | 2.0 | 2⁻⁸³·⁷ |
| 10 | 2.5 | 2⁻⁶⁷·⁰ |
| 12 | 3.0 | 2⁻⁵⁵·⁷ |
| 14 | 3.5 | 2⁻⁴⁷·⁵ |
| 16 | 4.0 | 2⁻⁴¹·³ |

These agree with the design note's figures. A failure here is a ciphertext that does not open at release: decapsulation runs once, after the key is public, so no decryption oracle exists to exploit failures. The FIPS 203 security argument does use the failure rate, and with S > 4 it is not the standardized one; anyone who needs the standard's bound as stated needs S = 4.

### 2.6 Parameters

| S | failure | outsider | f dealers | 2f dealers | per validator per key, n = 100 / 2000 (model, §2.8) |
|---|---|---|---|---|---|
| 4 | 2⁻¹⁶⁵ | 196.4 (= ML-KEM-768) | 180.6 | **107.7** | 12 kB / 30 kB |
| 6 | 2⁻¹¹¹ | 207.2 | 194.3 | 148.6 (ML-KEM-512: 139.7) | |
| 8 | 2⁻⁸⁴ | 214.3 | 202.5 | 170.4 | 24 kB / 41 kB |
| 12 | 2⁻⁵⁶ | 229.9 | 213.4 | 190.8 | 37 kB / 53 kB |
| 16 | 2⁻⁴¹ | 238.5 | 222.1 | 201.4 | |

- If the only adversaries are outsiders and up to f dealers, S = 4 is exact FIPS 203 at a 16-bit loss against the f dealers, and S = 6 removes the loss.
- If "any 2f validators learn nothing useful" is to be claimed, S = 4 is out. **S = 8** is my choice: the 2f coalition faces 2¹⁷⁰ (Core-SVP 155), which is 31 bits above an ML-KEM-512 key in the same estimator and 26 below ML-KEM-768, and one ciphertext in 2⁸⁴ fails to open. Under the one-bit lower bracket the figure is 2¹⁵¹.
- S = 12 brings the 2f coalition within 6 bits of ML-KEM-768 at a failure rate of 2⁻⁵⁶, which is acceptable only as a liveness figure.
- Proof field: K = GF(3329⁴) with rows of M ≤ 30 for 2⁻⁴⁰ per dealing under a chain coin, or GF(3329⁸).

### 2.7 What an encapsulating sender must know

The encapsulation key for the slot (1,184 bytes: t̂ and ρ), authenticated as the chain's key for that slot. It runs FIPS 203 ML-KEM-768 Encaps, including the standard's input check on ek. It does not need S, n, the dealers, the sharing degree or the proof. Ciphertext 1,088 bytes. What changes for it with S > 4 is only the probability that its ciphertext fails to open. The reconstructor needs S (the key check bound is S/2).

### 2.8 Cost model and what is missing

[INFERRED; `bitslot.py` prints `out/bitslot_cost.txt`.] A dealer sends each receiver B bit shares, L + M + 1 proof elements of K and two Merkle paths, and posts two roots, L + 1 answers and one polynomial of 2f + 1 elements of K. Per validator per key, with dealings that cover 1,000 keys and κ = 4: 11.8 kB (n = 100) and 29.7 kB (n = 2000) at S = 4; 24.4 and 41.3 kB at S = 8; 36.6 and 53.1 kB at S = 12. The bit shares are 1.5 B × 1,536 × S per key. At n = 2000 the posted polynomials (n dealers × 2f+1 elements) are 17 kB per key and shrink only with larger dealings. `pqtr-mpc` today: 21.5–38.5 kB at n = 100 [READ `docs/reports/pqtr-mpc-improve.md` §0].

Missing before this is a protocol:
1. The t̂ opening with wrong shares (Route F's fingerprints, or §1's decoder: t̂ has no validity tag of its own, so it needs the fingerprints).
2. A written proof of §2.2 against a dealer with f receivers, including the complaint round, and of privacy of everything an honest dealer posts.
3. The coin: three coins per dealing round, unbiased, after commitments. Grinding and the ± column of §2.4.

## 3. Crate recommendation

| Piece | Move? | Where, and what first |
|---|---|---|
| Syndrome coset + exhaustive selection (dimension ≤ 9) | **yes** | `pqtr-mpc/src/release.rs`: `sharing.rs` already has the parity checks and Berlekamp–Massey; add the block-Hankel solve and the 5⁹ search with `KeyValid`. It makes degree 2f − 3 at n = 100 and 2f − 65 at n = 2000 robust with no commitments, with attribution by comparison with the decoded key |
| Lattice selection | no | needs an LLL/BKZ dependency and has no guarantee; keep as a research fallback |
| Interleaved packed decoder | not yet | blocked on packed generation, not on the decoder |
| Folded sharing | no | n ≤ ~130 in GF(3329); n = 2000 needs an extension field and a structured solver |
| Bit-slot generation | **yes, as a prototype crate** | S = 8; the bit proof with one posted polynomial; then the three items of §2.8 |

## 4. Not read, not done

- Guruswami–Xing beyond §3 Definition 1 and §7.1; Srivastava §6 onward; Chen–Zhang 2408.15925; Goyal–Harsha–Kumar–Shankar 2508.12548; BBCGI 2019/188 beyond Theorem 4.3 and the introduction; 2020/292 (used for the rescaling argument from memory of L12's citation).
- Folded decoding at n = 2000 (§1.7). The lattice step at dimension 133. Adversaries that use lattice reduction against the selection step (§1.4).
- Runs were split between a shared build box and the laptop, both under heavy load, so the sweep tables carry no times; §1.8 is one separate run on the laptop. The build box's fpylll (a wheel without the BKZ strategies file) crashed in BKZ-30, so every case that needs BKZ was run on the laptop under SageMath.
- During the laptop's queue of lattice cases one "infinite loop in babai" abort from fplll appeared on standard error. Every record the queue was meant to produce is present; I did not find which process printed it.
- Two files of the earlier attempt (`out/release_n100.log`, `out/release_absent.log`) were removed; their runs are superseded by `out/release_n100.jsonl` and `out/release_absent.jsonl`.
- Semantic Scholar was unreachable in this session; no web search was used.

## 5. Rerunning

    python3 -I test_mlkem.py; python3 -I fuzz_bound.py 1500 11; python3 -I gx_check.py 300 5
    python3 -I test_folded.py 150 5; python3 -I test_bitslot.py
    sage -python run_release.py n100 > out/release_n100.jsonl        # also n2000, absent, packed100, packed2000
    python3 -I run_folded.py n100 1 > out/folded_n100.jsonl
    sage -python lattice_boundary.py 50,66,80,90,100,110 2 > out/lattice_boundary.jsonl
    python3 -I bitslot_dfr.py; python3 -I bitslot_security.py spec 2000 > spec.json
    sage -python ../../docs/c1/scripts/rerun/est.py spec.json out.jsonl <lattice-estimator checkout>
    python3 -I summarize.py

The lattice cases need fpylll (`sage -python`, or `uv run --with numpy --with fpylll --with cysignals python`).
