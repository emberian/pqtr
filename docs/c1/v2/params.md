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
