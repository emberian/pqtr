# C1 v2 — parameters (Profile R)

Tags: [READ]; [RAN]; [INFERRED].

The security figures below are **core-SVP (0.292·b, GSA primal uSVP) cross-checks** from a small Python model; when this file was written the lattice estimator could not be run. It has since been run on SageMath 10.9 (`docs/c1/scripts/ESTIMATES.md` §3, §7): for P-R4096, key 245.9 / ciphertext 229.8 / MSIS 308.7 bits in the MATZOV model; 222.8 / 207.3 / 287.0 bits Core-SVP (primal), 221.6 / 204.7 with dual-hybrid; for NTRU neither `primal_usvp` nor `primal_dsd` finds an attack below the estimator's ceiling. The cross-checks below, 223.4 and 287.6, are 0.6 bit above the estimator's 222.8 and 287.0.

Scripts in `docs/c1/v2/scripts/` (run `python3 v2.py .`; `msis.py` needs the CRYSTALS `security-estimates` scripts, path in `$SECEST`):
- `v2.py` — conditions C1–C4, noise, B_z, core-SVP;
- `fast.py` — core-SVP primal and dual;
- `msis.py` — MSIS via the CRYSTALS `MSIS_security.py`.

The v1 parameter scripts `c1_params.py` and `amber_sec.py`, cited as "[RAN …]" in `docs/reports/carbon-c1.md`, were not in the repository when this file was written. They have since been recovered into `docs/c1/scripts/`, and every v1 figure reproduces on SageMath 10.9 (`ESTIMATES.md` §1–§2).

## 1. Derivation (the binding conditions, in order)

1. **Hint bound.** M = ⌈(q−1)/(2β)⌉, so B_hint = Q·d·(2M+1)²/12·(1+o(1)). The concentration of the maximum over d embeddings for Q ≥ 2^30 is absorbed in o(1); the implementer must replace this with an explicit tail bound (tests.md R-14).
2. **Hint-RLWE (C4).** With σ0 = √2·η_ε(Z^d) and σ_{s,hon} = √(f+1)·σ′_s:

   σ̃_p ≥ (2·B_hint / (1/σ0² − 2/σ_{s,hon}²))^{1/2}.
3. **Identity smoothing (C2).** σ′_{p′} ≥ 1.17·√q·η_ε(Z^{2d}).
4. **Mask width (C3).** σ′_p = (σ̃_p² + σ′_{p′}²)^{1/2}; the convolution check holds.
5. **V3S leakage (C1).** σ_{x,deal} = √2.5·σ′_x. This uses ENP24's leakage factor with σ_y = 2·√(B_R)·σ_deal, as v1 used [READ v1 params.md §2(d)].
6. **Worst-case dealing (the decryption-noise driver).**
   - Committee of 2f+1 dealers (spec §5; f+1 in the first version of this file), at most f of them malicious, each passing V3S at up to γ times the honest norm, and up to f+1 honest. v1 used γ = 8 [READ v1 params.rs `gamma_v3s`]. The honest part grows from 1 to √(f+1) honest widths, against f·γ: under 1 % at f = 33.
   - ‖p0‖₂ ≤ (f·γ + √(#honest))·σ_p,deal·√d.
7. **Decryption noise.**
   - std ≈ σ_r·√(2·‖p0‖₂² + (β²/12)·d), covering the r·p0, e0·z1 and r·c1 terms.
   - Multiply by the tail factor √(2·ln(2^κ·d)), κ = 128.
   - Require (noise + bit-drop terms) < q/4.
   - The bit-drop terms are zero-mean only after the decryptor removes ½·(𝟙·(c0 + z3)) (spec §10). Their variance is then (2^(2ν) − 1)/12 per coefficient of the multiplier. Before the correction the u2 term has a mean of up to ½·d·‖z3‖∞ under malicious dealers [RAN R-13: −0.22 bits of margin at n = 2000 without it, +1.04 with it].
   - A profile's noise budget is for one (n, f). The implementation refuses a profile for a larger f (`Setup::try_new`), and each validator stops sending ζ after Q releases under one key.
8. **Key norm.** B_z ≈ √(2‖p0‖² + d·M² + ‖p3‖²), with 2B_z < q.

## 2. Why not d = 2048 (2026/021's degree)

[RAN `v2.py`, profile P-R2048]: d = 2048, Q = 2^40, M = 2^11, γ = 8 forces q = 2^60.

| Instance | core-SVP |
|---|---|
| ek (RLWE n = m = 2048, σ0 = 3.14) | 89.1 bits |
| ct (u0 only, σ_r = 1) | 81.8 bits |
| MSIS | 113.9 bits |

That is too weak.
- Relaxing γ to 2 (q = 2^59) gives only 92.0 and 84.7.
- 2026/021 reaches 128 bits at d = 2048 only with q ≈ 2^50 [READ 021 Table 1]. That rests on a single releaser's own perturbation, with no f-dealer slack, and on the B_hint discrepancy noted in §5.

## 3. Profile P-R4096 (recommended starting point)

Inputs: n = 100, f = 33, t = 34, |V_π| = 34, Q = 2^40 releases per epoch (one per height; about 35,000 years at 1/s), κ = 128.

| Item | Value | Source |
|---|---|---|
| d, k | 4096, 1 | decision (spec §2) |
| q | ≈ 2^61, prime, q ≡ 1 mod 8192, q < 2^62 | needs an implementer-chosen prime [INFERRED] |
| M, β | 2^11, 2^49 | [RAN v2.py] |
| B_hint | 2^72.42 | [RAN] |
| σ′_s (post-V3S), σ_s,deal | 4, 6.3 (= 4·√2.5) | choice; σ_{s,hon} = 23.3 |
| σ0 target | 3.147 (= √2·η_{2^-128}(Z^4096)) | [RAN] |
| σ̃_p | ≥ 2^38.39 | [RAN] |
| σ′_{p′} | ≥ 2^31.89; take 2^32 | [RAN] |
| σ_p,deal | 2^39.05 | [RAN] |
| σ_p′,deal | ≈ 2^32.7 (= 2^32·√2.5) | [INFERRED] |
| σ_r | 1.0 | choice |
| Decryption noise, worst-case dealers (γ = 8) | 2^57.73, against q/4 = 2^59: margin +1.27 bits before bit-dropping. With bit-dropping: +1.06 bits at γ = 8 and +0.08 bits at the proven slack 20.4 (§5 item 2) | [RAN; bit-dropping figures RAN R-13, `IMPLEMENTATION_NOTES.md` §2.2] |
| Decryption noise, honest dealers | 2^57.01 | [RAN] |
| ν_b | 0 | spec §0 #9 |
| ν_u1, ν_u2, ν_v | 33, 5, 56 (send 256 coefficients of v) | [INFERRED §4] |
| B_z (L2, worst) | ≈ 2^53.6; 2B_z < q | [RAN] |
| l_V3S | 384 | §4 |

**Core-SVP cross-checks** [RAN `v2.py`, `msis.py`]:
- ek (RLWE, n = m = 4096, σ0 = 3.15): 223.4 bits;
- ct (u0 only, n = m = 4096, σ_r = 1): 207.3 bits;
- MSIS on [1 | a | b − β] (h = 4096, w = 12288, 2B_z = 2^54.6): 287.6 bits.

These are far above 128 bits, so there is room to trade. Options to explore under the lattice estimator:
- raise Q, or lower γ through a better V3S slack analysis;
- shrink q by 1–2 bits;
- lower σ_r.

The ring degree must stay 4096, since 2048 fails (§2) and power-of-two cyclotomics have nothing in between.

**NTRU fatigue at d = 4096.** For Falcon-type secrets of total norm 1.17·√q, q/q_fatigue ≈ 1/(0.00274·d^{1.484}) ≈ 2^{-9.3} [INFERRED from the Ducas–van Woerden form quoted in v1 params.md §2.3, unchecked]. That is below the fatigue point, i.e. not overstretched. It must be checked with `NTRU.primal_usvp` in the estimator.

## 4. Sizes (P-R4096, q = 2^61) [INFERRED arithmetic: one ring element = 4096·61/8 = 31,232 B]

| Object | Bytes | v1 K10_ACTIVE (for comparison, v1 params.md) |
|---|---|---|
| mpk (two seeds + b, full precision) | 31,296 | 118,464 |
| ct header: u0 31,232 + u1 14,336 (28 bits) + u2 28,672 (56 bits) + v 160 (256 coefficients × 5 bits) | 74,400 (+ AEAD 16 B + tag/commit 32 B) | 47,232 |
| PreMsg ω_i | 31,232 + signature | 19,520 (+32 B commitment) |
| RelMsg compact (z1, z3) | 62,464 + signature | 39,040 |
| RelMsg full (z0, z1, z3), for optional VerParity | 93,696 | 58,560 |
| Pool share received per validator per dealer | 93,696 | 58,560 |
| Pool inbound per validator per height (34 dealers) | ≈ 3.19 MB (≈ 2.1 MB with PRG-seeded shares for f recipients) | ≈ 2.0 MB |

The ν choices come from bounding each bit-drop term at ≈ 2^55 against the main noise 2^57.7:
- u1 multiplies c0 (‖c0‖₂ ≈ 2^16.2), allowing ν_u1 ≤ 36;
- u2 multiplies z3 (worst ‖z3‖₂ ≈ 2^46.6), allowing ν_u2 ≤ 6;
- δ_v ≤ 2^{ν_v − 1}.

The sum 2^57.73 + 2^55 + 2^55 + 2^55 ≈ 2^58.5 < 2^59, a margin of about 0.5 bit [INFERRED]. The implementer must recompute this with the exact distributions (tests.md R-13).

**Cost of the v2 choices relative to v1:**
- ciphertext ≈ 1.6×;
- release share ≈ 1.6×;
- mpk 0.26×;
- one pool per height instead of one per (height, view).

## 5. Discrepancies to resolve before freezing parameters

1. **B_hint and the factor d.**
   - KLSS23 Thm 1 requires B ≥ Σ‖γ_j‖₁² [READ 2023/623 l.668-676]. ENP24 Thm 1 uses s₁(Σ M_iᵀM_i) [READ 2024/959 l.712-731]. For dense ring hints c with coefficient variance V, both give ≥ Q·d·V.
   - 2026/021 Lemma 10 prints B_hint = Q₁·M²/12 [READ 021 l.699-710].
   - Either 021's convention differs (Esgin et al. Lemma 2 was not read) or 021's parameters are optimistic by a factor d (11 bits in B, 5.5 bits in σ_p at d = 2048).
   - v2 uses the d-inclusive bound throughout.
   - **Resolved** (`docs/c1/scripts/ESTIMATES.md` §1, §9 item 4): 2026/021's parameters were computed with B_hint = Q·d·M²/12, as its §7 prints; the statement of Lemma 10 has a typo. 2026/021 reaches 128 bits at d = 2048 through σ0 ≈ 0.6–0.7, a 2^-30 correctness target and no dealer slack, not through a missing factor d. L22 §3.5 repeats the question and inherits the answer.
2. **The V3S slack γ** for 384 rows has not been derived; we kept v1's γ = 8 as a conservative value. ENP24 Lemma 2 gives a detection slack of √26/2 at 256 rows [READ 2024/959 l.1560-1566]. A smaller provable γ lowers q by up to 2 bits.
   - **Derived since** (`IMPLEMENTATION_NOTES.md` §2.2): the slack the check proves, from 2026/1920 Lemma 4.1 at 384 rows, is 15.6 at 2^-128 per challenge and 20.4 at 2^-192, not 8. With this file's widths the worst-case decryption margin at slack 20.4 is 0.08 bits. The implementation lowers the release budget Q from 2^40 to 2^36 (σ_p,deal 2^37.05), which restores 1.3 bits at slack 20.6 with unchanged sizes and q. The lemma's modulus condition is still not met for the mask dealing (`IMPLEMENTATION_NOTES.md` §2.1).
3. **l_V3S = 384.**
   - ENP24 gets failure < 2^{-128} for large-norm detection and ≤ 2^{-256} for separation at 256 rows [READ 2024/959 Lemmas 2–3]. Soundness is Q_R·(p1 + p2) [READ Thm 3].
   - For Q_R = 2^64 hash queries we need p2 ≤ 2^{-192}. Scaling the per-row exponent of Lemma 2 linearly gives 384 rows [INFERRED; must be checked against the proof in [Ngu22], which was not read].
   - Bind the Fiat–Shamir challenge to (domain, epoch, π, dealer, root) so grinding cannot be amortised across sessions.

## 6. Must be rerun with the lattice estimator

Done for P-R4096 except the two items under "Also required" (`docs/c1/scripts/ESTIMATES.md` §3, §7, and its "Not done"). The MSIS row was run at `2B_z = 2^54.6`; the implementation's B_z, which includes the c1 term, gives 2B_z = 2^55.54 (`IMPLEMENTATION_NOTES.md` §3 item 1).

| Instance | Parameters |
|---|---|
| RLWE ek | n = 4096, m = 4096, q, σ0 |
| RLWE ct | n = 4096, m = 3·4096 + 256: u0 at σ_r, u1 and u2 with rounding noise, v. Include hybrid and dual-hybrid attacks for σ_r = 1 |
| MSIS | [1 \| a \| b − β], ℓ2 bound 2B_z |
| NTRU | d = 4096, q, Falcon-type secret width 1.17·√(q/(2d)): `NTRU.primal_usvp`, plus the overstretched / dense-sublattice check |

Also required:
- an exact decryption-failure computation (convolution of the actual distributions) at κ = 128, including the worst-case malicious-dealer configuration;
- Falcon NTRUSolve at d = 4096: existence and quality of a basis with ‖T‖_GS ≤ 1.17·√q. The reduction needs it; the protocol does not.

## 7. The figures in force (2026-12-22)

Sections 1 to 6 are the derivation as first written and are kept for the record. Where they differ from this section, this section and `crates/pqtr-c1/src/params.rs` are right. Every figure below is computed from the constants of `params.rs` by code or by a script that reads them.

### 7.1 Widths and conditions [RAN `c1v2_theorem_conditions_hold_at_the_profiles`]

| | P-R4096 (n = 100, f = 33) | P-R4096-N2000 (n = 2000, f = 666) |
|---|---|---|
| q | 2^61 − 139263 | 2^62 − 65535 |
| β, M | 2^49, 2048 | 2^50, 2048 |
| release budget Q (pool indices below Q are released) | 2^36 | 2^30 |
| σ_s,deal; σ′_s | 6.32; 4 | 6.32; 4 |
| σ_p,deal; σ′_p | 142,401,000,000 = 2^37.05; 2^36.390 | 19,938,100,000 = 2^34.21; 2^33.554 |
| σ_p′,deal; σ′_p′ | 2^32.66; 2^32 | 2^33.16; 2^32.5 |
| σ̃_p | 2^36.389 | 2^33.363 |
| B_hint (theorem.md Lemma B, tail included) | 2^68.416 | 2^62.416 |
| (C4): σ₀, against √2·η̄(4096) = 3.146824 | 3.146834 | 3.146830 |
| (C2): σ′_p′ against γ_T·√q·η̄(8192), γ_T = 1.24 | holds; the largest γ_T it allows is 1.2666 | the same |
| (C1): σ′ against √2·η̄ = 3.158 | 4 | 4 |
| (C3): σ̃_p·σ′_p′/σ′_p against η̄(4096) = 2.225 | 2^32.0 | 2^32.3 |

σ_p,deal is the least width that meets (C4) with the tail of the hint bound; the values of §3 and of `IMPLEMENTATION_NOTES.md` §5 met it only without the tail and were 0.003 % and 0.016 % lower.

(C2) and the trapdoor. §1 item 3 wrote 1.17·√q; the reduction's generator at d = 4096 measures 1.1958·√q on its first candidate (1.1981 for the N2000 modulus), so 1.17 was never the constant. The reduction keeps a candidate only if its Gram–Schmidt norm is at most `NTRU_GS_BOUND` = 1.24 times √q, f is a unit and NTRUSolve succeeds. Of 40,000 sampled candidates per modulus 88.5 % and 88.1 % are within 1.24 (80 % within the old test's 1.2285, 96 % within 1.2666); about a quarter of the candidates have no NTRU completion (both resultants even); about 65 % are kept. [RAN `docs/c1/v2/scripts/ntru_gs.py`, outputs under `scripts/out/`; the first 200 candidates are the Rust generator's own stream, the 40,000 are rounded normals.] The NTRU assumption of Theorem 1 is about the law of the kept keys; the estimator row below is for independent Gaussian (f, g).

### 7.2 V3S [RAN `docs/c1/v2/scripts/detection.py`; theorem.md Lemmas R, L, D]

| | (s′, s) and (p₀, p₁), dimension 8192 | p₃, dimension 4096 |
|---|---|---|
| B_R (proved, fails with probability ≤ 2^-128) | 9602 | 6245 |
| measured s₁(RᵀR) | 5964 | 3451 |
| acceptance bound B′ | 6464·σ_deal | 5155·σ_deal |
| proved norm at 2^-192 per challenge; slack | 999.8·σ_deal; 11.05 | 797.3·σ_deal; 12.46 |
| at 2^-128 per challenge | slack 9.13 | slack 10.30 |
| modulus condition q ≥ 40·(proved norm): q over proved norm | 2^48.4 (s); 2^13.98 (masks, n = 100); 2^17.8 (n = 2000) | 2^18.7; 2^19.2 |
| honest dealer redraws its blinding | ≤ 2^-158 | ≤ 2^-132 |

`gamma_dec = gamma_key = 12.6` covers both blocks. A flat secret with zero blinding passes up to 5.25 times the honest norm without retrying [RAN R-13].

Since the small dealing proof (`small-dealing-proof.md` §10; `IMPLEMENTATION_NOTES.md` §9) every figure of this table is unchanged: the matrices, the blinding widths, B′ and the detection lemma are the same, and the lemma is now applied to a secret fixed before R for every schedule. The proof adds two integers [RAN `c1v2_dealproof_masked_combination_count_is_the_integer_rule`, `c1v2_dealing_message_sizes_at_n100_match_bounds_py`]:

| | P-R4096, n = 100, f = 33 | P-R4096-N2000, n = 2000, f = 666 |
|---|---|---|
| masked combinations t₁ (least t with C(n−1, f+2)·M^t·2^192 ≤ q^t; M = 13,056 for Prep, 8,576 for the DKG) | 6 | 42 |
| projected combinations t₂ per block | 4 | 4 |
| per hash query: inconsistent acceptors (Prep; DKG) | 2^-194.8; 2^-198.4 | 2^-198.1; 2^-223.6 |
| per hash query: a wrong norm vector | q⁻⁴ = 2^-244 | 2^-248 |

### 7.3 The key bound and decryption failure

- B_z (`Setup::b_z`, the triangle bound of theorem.md §7): 2^54.40 at (100, 33) and 2^55.53 at (2000, 666); 2·B_z/q = 0.021 and 0.023.
- **Decryption failure, proved** [RAN `docs/c1/v2/scripts/decfail.py`; the statement and proof are in its docstring and in `docs/c1/scripts/ESTIMATES.md` §10]. For every key with ‖z̄‖₂ ≤ B_z, ‖c₀‖∞ ≤ M and ‖z₃‖₂ ≤ B₃ := (f·γ + 1.5·√(f+1))·σ_p′,deal·√d, γ = 12.6, and every honest ciphertext whose coins are independent of the key, decryption fails with probability at most **2^-142.5 (P-R4096) and 2^-177.0 (P-R4096-N2000)**. The bound is a Chernoff bound on the exact noise expression of `ibe::kem_encrypt` / `kem_decaps_raw` / `rounding_bias`: the encryption sampler is 1.0000248-subgaussian (exact moment comparison), the rounding errors of u₁ and u₂ are treated as functions of the corresponding error term with no independence assumption, and the rounding of v and the residual means enter as a bounded shift. With the earlier, smaller B_z the same bound was 2^-159.9 and 2^-201.2. Under the usual heuristic that the rounding errors are uniform and independent the figures are 2^-369 and 2^-304.
- This replaces the extrapolation of §1 item 7 (a measured root-mean-square noise times 13.93). The measured margins remain as a cross-check [RAN R-13, 2^11 encryptions per case, 2026-12-22, with the widths before the 0.003 % change]: P-R4096 1.66, 1.61, 1.58, 1.52 bits at slack 5.25, 8, 9.13, 12.6; P-R4096-N2000 1.55, 1.50, 1.37 bits at 8, 9.13, 12.6.
- **What the bound is not.** (i) `KeyValid` checks only the total norm; it does not check ‖c₀‖∞ ≤ M or ‖z₃‖₂ ≤ B₃. Combined keys satisfy both (Decomp, and Corollary D), so the bound holds for every key the protocol produces, but not for every vector that passes `KeyValid` (`consistency-liveness.md` Proposition K3). Adding the two checks to `key_valid` would close that; it is not done. (ii) The key must be independent of the coins. Dealers who deal a pool after a ciphertext for its identity is public, and can predict the identity, can align their masks with the coins; no unconditional bound exists there (‖r‖·B_z ≈ 2^60.3 > q/4). Such a sender only makes its own ciphertext undecryptable for everyone.

### 7.4 Estimates [RAN on SageMath 10.9, lattice-estimator `6876cd0`; `docs/c1/scripts/ESTIMATES.md` §10; specs and logs under `docs/c1/scripts/rerun/`]

| Instance | P-R4096: MATZOV; Core-SVP (primal / dual-hybrid) | P-R4096-N2000 |
|---|---|---|
| key RLWE, n = m = 4096, σ₀ of (C4) | 245.9; 222.8 / 221.6 | 241.2; 218.1 / 217.0 |
| ciphertext RLWE, σ_r = 1, m = 4096 and m = 12544 (identical) | 229.8; 207.3 / 204.7 | 226.0; 203.2 / 200.6 |
| MSIS on [1 \| a \| b − β], ℓ₂ bound 2·B_z = 2^55.40 and 2^56.53 | 298.3; 276.2 | 289.9; 267.5 |
| NTRU, Gaussian (f, g) at 1.17·√(q/2d) | `primal_usvp` and the dense-sublattice attack find nothing below the estimator's ceiling (β ≤ 1754) | the same |

The MSIS row of §3 (308.7 / 287.0) was run at 2^54.6, below the code's bound. The n = 2000 column had no estimator run before; the hand figures of `IMPLEMENTATION_NOTES.md` §5 (219.0 / 204.4) were 0.9 and 1.2 bits high.

### 7.5 Still owed

- NTRU under the law the trapdoor generator actually outputs (after the three acceptance tests), and a quantum cost model for any row.
- The two extra checks in `key_valid` (7.3 (i)).
- Table 4 of the paper and the n = 2000 timings were taken before the blinding width rose by 12 to 15 % (B_R) and before the mask widths moved; sizes do not change (the proof polynomials are full field elements), times should be re-measured.


### 7.6 Small committees: P-R4096-N4 (n = 4, f = 1) and P-R4096-N7 (n = 7, f = 2) (2026-12-22)

For a devnet of four or seven seats. `params.rs` has the two profiles; the figures below are computed from its constants [RAN `docs/c1/v2/scripts/small_profiles.py` → `scripts/out/small_profiles.txt`, `decfail.py --check-params` → `scripts/out/decfail.txt`, `small-dealing-proof/bounds.py` § 8, and the tests named].

**What is fixed and what is derived.** Everything is P-R4096 (§7.1) except what depends on the committee:

- fixed as in P-R4096: d = 4096, q = 2^61 − 139263, β = 2^49 (M = 2048), the release budget Q = 2^36, σ′_s = 4, σ′_p′ = 2^32, σ_r = 1, ν_u1, ν_u2, ν_v = 33, 5, 56, γ_dec = γ_key = 12.6;
- derived: `max_f` = f; `min_honest_dkg_dealers` = n − 2f (2 and 3); σ_p,deal, the least width at six significant digits that meets (C4) with that many honest DKG dealers (the same rule that gives P-R4096's 142,401,000,000, which the script reproduces).

With fewer honest DKG dealers the trapdoor secret is narrower (σ_s,hon = √(n − 2f)·σ′_s = 5.66 and 6.93, against 23.3 at n = 100), so (C4) leaves less room for the hint term and the masks are wider: 2^37.72 and 2^37.41 against 2^37.05. q stays because the decryption noise is dominated by the c₁ term (β·√(d/12)), which does not depend on f, and M is tied to the hint bound; the noise margin that f = 1 or 2 frees is kept as margin, and the ciphertext format stays P-R4096's, so one sender code serves every committee size.

| | P-R4096-N4 (4, 1) | P-R4096-N7 (7, 2) |
|---|---|---|
| σ_p,deal; σ′_p | 226,279,000,000 = 2^37.719; 2^37.058 | 182,306,000,000 = 2^37.408; 2^36.747 |
| σ̃_p | 2^37.058 | 2^36.746 |
| B_hint (Lemma B, tail included) | 2^68.416 | 2^68.416 |
| (C4): σ₀ against 3.146824 | 3.146825 (0.995 × the width: 3.140795) | 3.146827 (0.995 ×: 3.137543) |
| (C1), (C2), (C3) | hold; (C2) admits a trapdoor up to 1.2666·√q; (C3) 2^32.0 | the same |
| B_z (`Setup::b_z`); 2·B_z/q | 2^54.04; 0.0164 | 2^54.05; 0.0166 |
| B₃ | 2^42.54 | 2^43.46 |
| decryption failure per ciphertext, proved (A) / under (H) | 2^-515.2 / 2^-613.3 | 2^-496.3 / 2^-602.8 |
| largest slack with failure ≤ 2^-128, (A) | 381 | 208 |
| masked combinations t₁, Prep and DKG (C(n−1, f+2) = 1 and 15) | 5 (2^-236.6, 2^-239.7 per query) | 5 (2^-232.7, 2^-235.8) |
| q over the proved mask norm (modulus condition, needs ≥ 40) | 2^13.32 | 2^13.63 |

The V3S table of §7.2 is unchanged (the matrices and the detection lemma do not depend on n); only the mask block's modulus ratio moves with σ_p,deal, as in the last row [RAN `detection.py`].

**Sizes** [RAN `c1v2_small_committee_sizes`, which builds a real dealing at each shape and compares with `bounds.py` § 8 byte for byte; with the key commitments and the DEM of `usable.md` E3, E4 since 2026-12-22, which add 32·n bytes to a header and 16 to an envelope]:

| | n = 4 | n = 7 |
|---|---|---|
| Prep committee (2f + 1) | 3 | 5 |
| Prep header / envelope | 9,560 / 99,857 B | 9,755 / 99,921 B |
| received per seat per pool (committee's headers and envelopes) | 328,251 B | 548,380 B |
| sent per committee member per pool | 408,988 B | 709,202 B |
| DKG header / envelope | 6,601 / 65,697 B | 6,766 / 65,761 B |
| DKG received per seat | 289,192 B | 507,689 B |
| mpk; ciphertext (KEM part) | 31,296; 74,400 B | the same |
| ω; echo; ζ (signature included) | 34,687; 3,423; 65,919 B | the same |

So a release costs a seat (n − 1)·(34,687 + 3,423 + 65,919) B received when every seat sends its own ω, echo and ζ: 312 kB at n = 4 and 624 kB at n = 7, plus one posted key (`Done`, 48.7 kB) in a block.

**Estimates** [RAN on SageMath 10.9, lattice-estimator `6876cd0`, `docs/c1/scripts/ESTIMATES.md` §11]. The key RLWE instance is at σ₀ of (C4), equal to P-R4096's to the sixth digit (3.146825 and 3.146827 against 3.146834); the ciphertext and NTRU instances are P-R4096's exactly (same q, σ_r, trapdoor width) and were not run again.

| Instance | P-R4096-N4: MATZOV; Core-SVP (primal / dual-hybrid) | P-R4096-N7 |
|---|---|---|
| key RLWE, n = m = 4096, σ₀ of (C4) | 245.9; 222.8 / 221.6 | 245.9; 222.8 / 221.6 |
| ciphertext RLWE (P-R4096's row, §7.4) | 229.8; 207.3 / 204.7 | the same |
| MSIS at 2·B_z = 2^55.04 and 2^55.05 | 303.1; 281.2 | 302.8; 280.9 |
| NTRU (P-R4096's row) | no attack below the estimator's ceiling | the same |
