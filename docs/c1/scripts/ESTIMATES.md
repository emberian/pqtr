# Lattice-estimator figures, rerun on real SageMath

2026-12-21. Every "real" number below was produced by `malb/lattice-estimator` under SageMath 10.9 (`sage -python`, Python 3.14.3). Raw outputs, instance lists and the scripts are in `rerun/`; provenance of the two recovered scripts is in [`README.md`](README.md).

## Verdict per scheme

| Scheme | Verdict |
|---|---|
| 2026/021 Table 1 | **Reproduced.** The unmodified `amber_sec.py` on real Sage gives the paper's κ_ek / κ_ct at both estimator commits (§1). |
| C1 v1 presets | **Reproduced to the printed digit.** `c1_params.py` prints the same output under real Sage as under the fake one, and the full attack set finds nothing cheaper. The figures are MATZOV gate counts; in Core-SVP the presets are at 100–108 bits (ciphertext) and 102–119 bits (key, column-hint convention) (§2). |
| C1 v2 P-R4096 | **Core-SVP cross-checks confirmed within 0.6 bit.** In the estimator's MATZOV model: key 245.9, ciphertext 229.8, MSIS 308.7 bits. No NTRU attack (uSVP or dense sublattice) is found below the estimator's ceiling (§3, §7). |
| L22 rank-1 profiles (degree 2304 / 2592) | **Core-SVP figures confirmed within 0.5 bit, as unstructured LWE.** The estimator knows nothing about the ring; see the caveat in §8. |
| TSKE (`pqtr-tske`, L6 spec) | **Primal uSVP block sizes confirmed** (six exact, one off by one). The dual-hybrid attack, which the hand formula does not model, is 2.5–9 Core-SVP bits cheaper on the crate's and the recommended spec row's instances; the crate's conservative "isotropic hint" key bound falls to 127.2 (§5). The crate has since changed parameters (q = 737281, σ_y = 40); every instance of the new set is at 129.9 Core-SVP bits or more with dual-hybrid counted (§5, rows "after the change"). |
| mmCipher-style compact wrap | **mmCipher-128 is not at 128 Core-SVP bits.** Its key MLWE is 126.4 bits in MATZOV and 99.9 in Core-SVP; at q ≈ 2^26 it is lower still (§6). |

## How to read the tables

- **MATZOV** is the estimator's default: `RC.MATZOV` gate count with the GSA basis-shape model. It is what `LWE.estimate` and `SIS.lattice` return, and what 2026/021 and C1 v1 report.
- **Core-SVP** is `RC.ADPS16`, i.e. 0.292·β classical. For LWE it is the attack set of `LWE.estimate.rough`: primal uSVP and dual-hybrid. It is what C1 v2, L22 and TSKE report from hand formulas (primal uSVP only).
- **Attack set.** Unless a cell says otherwise, each LWE instance was run through the attacks of the full `LWE.estimate`: `arora-gb`, `bkw` (coded-BKW), `usvp`, `bdd`, `bdd_hybrid`, `bdd_mitm_hybrid`, `dual`, `dual_hybrid`. "∞" is the estimator's answer; "n/a" means the estimator raised an exception for that attack on that instance (for `dual` at σ < 1 it is `NotImplementedError: Unknown how to exploit sparsity`, where `dual_hybrid` covers the same attack; for `bkw` on the v2 key it is `ValueError: Calling ceil() on infinity or NaN`); "not run" means I did not run it.
- **Δ** compares like with like: MATZOV minimum against a MATZOV claim, Core-SVP primal uSVP against a Core-SVP primal claim.
- All instances are estimated as **unstructured** LWE / SIS in dimension k·d. The estimator has no model of ring or module structure (§8).
- Estimator commit `6876cd0` (2026-12-17) throughout; §1 also uses `d2bf9ca`, the commit that the 2026/021 repository pins.

## 1. 2026/021 Table 1 (`amber_sec.py`, unmodified)

The script takes the minimum over the full `LWE.estimate` and truncates log2 to an integer.

| Table 1 row | Instance (as built by `amber_sec.py`) | Claimed (paper Table 1) | Real, estimator `d2bf9ca` (pinned by 2026/021) | Real, estimator `6876cd0` (HEAD) | Per attack, MATZOV gate count (HEAD) | Δ | Verdict |
|---|---|---|---|---|---|---|---|
| κ=128, non-robust (Q=2^46, d=2048, β=2^41) | ct: n=2048, m=6144, σ=1.00, q=2^50 | 133 | 133.17 (bdd) → **133** | 133.17 (bdd) → **133** | arora-gb ∞, bkw 371.9, usvp 134.2, bdd 133.2, bdd_hybrid 133.2, bdd_mitm_hybrid 249.7, dual 136.3, dual_hybrid 133.6 | +0 | reproduced |
| κ=128, non-robust (Q=2^46, d=2048, β=2^41) | ek: n=2048, m=2048, σ=0.61, q=2^50 | 128 | 128.89 (dual_hybrid) → **128** | 128.89 (dual_hybrid) → **128** | arora-gb ∞, bkw 370.5, usvp 130.3, bdd 129.3, bdd_hybrid 129.3, bdd_mitm_hybrid 238.8, dual_hybrid 128.9 | +0 | reproduced |
| κ=128, robust (Q=2^24, d=2048, β=2^37) | ct: n=2048, m=6144, σ=1.00, q=2^50 | 133 | 133.17 (bdd) → **133** | 133.17 (bdd) → **133** | arora-gb ∞, bkw 371.9, usvp 134.2, bdd 133.2, bdd_hybrid 133.2, bdd_mitm_hybrid 249.7, dual 136.3, dual_hybrid 133.6 | +0 | reproduced |
| κ=128, robust (Q=2^24, d=2048, β=2^37) | ek: n=2048, m=2048, σ=0.72, q=2^50 | 130 | 130.32 (dual_hybrid) → **130** | 130.32 (dual_hybrid) → **130** | arora-gb ∞, bkw 370.9, usvp 131.4, bdd 130.5, bdd_hybrid 130.5, bdd_mitm_hybrid 244.9, dual_hybrid 130.3 | +0 | reproduced |
| κ=256, non-robust (Q=2^44, d=4096, β=2^40) | ct: n=4096, m=12288, σ=0.50, q=2^50 | 267 | 267.18 (dual_hybrid) → **267** | 267.18 (dual_hybrid) → **267** | arora-gb ∞, bkw 622.5, usvp 276.5, bdd 275.1, bdd_hybrid 275.1, bdd_mitm_hybrid 496.2, dual_hybrid 267.2 | +0 | reproduced |
| κ=256, non-robust (Q=2^44, d=4096, β=2^40) | ek: n=4096, m=4096, σ=0.43, q=2^50 | 263 | 263.68 (dual_hybrid) → **263** | 263.68 (dual_hybrid) → **263** | arora-gb ∞, bkw 607.2, usvp 274.0, bdd 272.6, bdd_hybrid 272.6, bdd_mitm_hybrid 380.5, dual_hybrid 263.7 | +0 | reproduced |
| κ=256, robust (Q=2^22, d=4096, β=2^37) | ct: n=4096, m=12288, σ=0.50, q=2^50 | 267 | 267.18 (dual_hybrid) → **267** | 267.18 (dual_hybrid) → **267** | arora-gb ∞, bkw 622.5, usvp 276.5, bdd 275.1, bdd_hybrid 275.1, bdd_mitm_hybrid 496.2, dual_hybrid 267.2 | +0 | reproduced |
| κ=256, robust (Q=2^22, d=4096, β=2^37) | ek: n=4096, m=4096, σ=0.43, q=2^50 | 263 | 263.68 (dual_hybrid) → **263** | 263.68 (dual_hybrid) → **263** | arora-gb ∞, bkw 605.6, usvp 274.0, bdd 272.6, bdd_hybrid 272.6, bdd_mitm_hybrid 378.9, dual_hybrid 263.7 | +0 | reproduced |

Both runs finished all eight instances. The four rows the script prints (κ_ek / κ_ct, |ek| / |ct|) are the same at both commits and equal Table 1: 128 / 133 bits, 6,688 / 28,544 B; 130 / 133 bits, 8,224 / 30,368 B; 263 / 267 bits, 13,888 / 57,056 B; 263 / 267 bits, 16,448 / 61,696 B. The raw rows are in `rerun/out/amber.real-*.stdout`. Carbon reported rows 1 and 2 only.

Three things the rerun shows about this script:
- **It uses the hint bound with the factor d**: `B_hint = Q_dec * n * M**2 / 12`. §7 of the paper prints the same (Q·d·M²/12). Only the statement of Lemma 10 omits d. So Table 1 is not optimistic by a factor d, which `docs/c1/v2/params.md` §5.1 left open.
- **It reaches 128 bits at d = 2048 because σ0 is far below smoothing**: the reduced Hint-RLWE width that the script feeds to the estimator is σ0 = 0.61 (row 1), 0.72 (row 2) and 0.43 (rows 3 and 4). The paper drops the factor 2 in 1/σ0² and does not impose σ0 ≥ √2·η_ε.
- **Carbon's "reproduction" was not this run.** It ran four attacks on a fake Sage for rows 1 and 2 (see `README.md`). The minimum happens to lie among those four attacks, so its 128 / 133 and 130 / 133 were right.

## 2. C1 v1 presets

Source of the claims: `docs/c1/parameters.md` §3, `crates/pqtr-c1/src/params.rs` at commit `1c6e3e8` (before the v2 rewrite), and `c1_params.py`.

**Unmodified `c1_params.py` on real Sage** (four attacks: `usvp`, `bdd`, `dual`, `dual_hybrid`, and `SIS.lattice`): identical output to the fake-Sage run, for all four presets including K9. The 52 per-attack values agree to two decimals.

| Preset | ek, column hints | ek, matrix hints | ct | MSIS | real = claimed? |
|---|---|---|---|---|---|
| K8_TIGHT_128 | 129.3 (bdd) | 121.7 (dual_hybrid) | 128.3 (bdd) | 160.2 | yes |
| K9_PROVABLE_TIGHT_128 | 143.4 (bdd) | 134.9 (bdd) | 135.8 (bdd) | 172.3 | yes |
| K10_ACTIVE_V3S_128 | 146.1 (bdd) | 137.8 (bdd) | 136.3 (bdd) | 168.8 | yes |
| K10_ACTIVE_V3S_N2000 | 143.3 (bdd) | 135.2 (bdd) | 135.0 (bdd) | 167.7 | yes |

**Full attack set**, with the primes of `params.rs` (q ≡ 1 mod 4096; the script derives slightly different primes ≡ 1 mod 512, which changes nothing):

| Scheme | Instance | Claimed | Real, MATZOV min | Real, MATZOV per attack (bits) | Real Core-SVP: usvp / dual-hybrid | Δ (real − claimed, same metric) | Verdict |
|---|---|---|---|---|---|---|---|
| K8_TIGHT_128 | ek, column hints: n=m=2048, q≈2^53, σ0=1.731 | 129.3 | **129.4** (bdd) | usvp 130.3, bdd 129.4, bdd_hybrid 129.4, bdd_mitm_hybrid 239.7, dual 132.2, dual_hybrid 130.5, arora-gb ∞, bkw 416.5 | 101.6 / 101.6 | +0.1 | reproduced |
| K8_TIGHT_128 | ek, matrix hints: n=m=2048, σ0=0.612 | 121.7 | **121.7** (dual_hybrid) | usvp 122.8, bdd 121.9, bdd_hybrid 121.9, bdd_mitm_hybrid 225.2, dual n/a, dual_hybrid 121.7, arora-gb ∞, bkw 339.6 | 93.7 / 92.9 | 0.0 | reproduced |
| K8_TIGHT_128 | ct: n=2048, m=3n+256, σ_r=1.5 | 128.3 | **128.3** (bdd) | usvp 129.2, bdd 128.3, bdd_hybrid 128.3, bdd_mitm_hybrid 237.1, dual 131.1, dual_hybrid 129.4, arora-gb ∞, bkw 392.7 | 100.5 / 100.3 | 0.0 | reproduced |
| K8_TIGHT_128 | MSIS: n=2048, m=3n, ℓ2 bound 2B_z | 160.2 | **160.2** (SIS.lattice, β=455) | lattice 160.2 | 132.9 / — | 0.0 | reproduced |
| K10_ACTIVE_V3S_128 | ek, column hints: n=m=2560, q≈2^61, σ0=3.318 | 146.1 | **146.1** (bdd) | usvp 147.0, bdd 146.1, bdd_hybrid 146.1, bdd_mitm_hybrid 289.2, dual 149.1, dual_hybrid 147.6, arora-gb ∞, bkw not run | 118.8 / 118.8 | 0.0 | reproduced |
| K10_ACTIVE_V3S_128 | ek, matrix hints: n=m=2560, σ0=1.074 | 137.8 | **137.8** (bdd) | usvp 138.7, bdd 137.8, bdd_hybrid 137.8, bdd_mitm_hybrid 266.6, dual 140.5, dual_hybrid 138.6, arora-gb ∞, bkw not run | 110.1 / 109.5 | 0.0 | reproduced |
| K10_ACTIVE_V3S_128 | ct: n=2560, m=3n+256, σ_r=0.85 | 136.3 | **136.3** (bdd) | usvp 137.0, bdd 136.3, bdd_hybrid 136.3, bdd_mitm_hybrid 263.5, dual 138.9, dual_hybrid 136.4, arora-gb ∞, bkw not run | 108.3 / 107.5 | 0.0 | reproduced |
| K10_ACTIVE_V3S_128 | MSIS: n=2560, m=3n, ℓ2 bound 2B_z | 168.8 | **168.8** (SIS.lattice, β=485) | lattice 168.8 | 141.6 / — | 0.0 | reproduced |
| K10_ACTIVE_V3S_N2000 | ek, column hints: n=m=2560, q≈2^62, σ0=3.251 | 143.3 | **143.3** (bdd) | usvp 144.2, bdd 143.3, bdd_hybrid 143.3, bdd_mitm_hybrid 280.6, dual 146.1, dual_hybrid 144.7, arora-gb ∞, bkw not run | 115.9 / 115.9 | 0.0 | reproduced |
| K10_ACTIVE_V3S_N2000 | ek, matrix hints: n=m=2560, σ0=1.033 | 135.2 | **135.2** (bdd) | usvp 136.2, bdd 135.2, bdd_hybrid 135.2, bdd_mitm_hybrid 249.8, dual 138.1, dual_hybrid 135.8, arora-gb ∞, bkw not run | 107.5 / 106.9 | 0.0 | reproduced |
| K10_ACTIVE_V3S_N2000 | ct: n=2560, m=3n+256, σ_r=1.0 | 135.0 | **135.0** (bdd) | usvp 135.9, bdd 135.0, bdd_hybrid 135.0, bdd_mitm_hybrid 257.2, dual 137.8, dual_hybrid 135.5, arora-gb ∞, bkw not run | 107.2 / 106.6 | 0.0 | reproduced |
| K10_ACTIVE_V3S_N2000 | MSIS: n=2560, m=3n, ℓ2 bound 2B_z | 167.7 | **167.7** (SIS.lattice, β=481) | lattice 167.7 | 140.4 / — | 0.0 | reproduced |


Notes.
- The headline `ek_bitsec` of K8 (129.3) is the **column-by-column** hint convention (σ0 = 1.73). Under the simultaneous **matrix-hint** convention the same preset is at 121.7 bits MATZOV (σ0 = 0.61). `parameters.md` prints both; which one the proof needs is a proof question, not an estimator one.
- "128-bit" holds for these presets only in the MATZOV model. The Core-SVP column is the number comparable with ML-KEM's 118 / 182 / 256.
- `bkw` was not run to completion for K10 and K10N: the coded-BKW estimate had not returned after 20 minutes per instance, and I stopped it. Where it did run it is far from competitive (2^340–2^417 for K8, 2^371 for the 2026/021 instances).

## 3. C1 v2

Source of the claims: `docs/c1/v2/params.md` §2–3 (Core-SVP, primal uSVP, from `v2/scripts/v2.py` and `msis.py`). §6 of that file lists what must be rerun; this section is that rerun, except for the two items listed under "Not done".

| Scheme | Instance | Claimed | Real, MATZOV min | Real, MATZOV per attack (bits) | Real Core-SVP: usvp / dual-hybrid | Δ (real − claimed, same metric) | Verdict |
|---|---|---|---|---|---|---|---|
| v2 P-R4096 | ek: n=m=4096, q=0x1ffffffffffde001 (≈2^61), σ0=3.147 | 223.4 core-SVP | **245.9** (bdd) | usvp 246.9, bdd 245.9, bdd_hybrid 245.9, bdd_mitm_hybrid 585.8, dual 250.4, dual_hybrid 246.6, arora-gb ∞, bkw n/a | 222.8 / 221.6 | -0.6 | reproduced (within 1 bit) |
| v2 P-R4096 | ct, u0 only: n=m=4096, σ_r=1 | 207.3 core-SVP | **229.8** (dual_hybrid) | usvp 232.1, bdd 231.2, bdd_hybrid 231.2, bdd_mitm_hybrid 534.1, dual 235.3, dual_hybrid 229.8, arora-gb ∞, bkw 693.9 | 207.3 / 204.7 | 0.0 | reproduced |
| v2 P-R4096 | ct, all samples at σ_r=1: m=3·4096+256 | (not estimated; §6 asks) | **229.8** (dual_hybrid) | usvp 232.1, bdd 231.2, bdd_hybrid 231.2, bdd_mitm_hybrid 534.1, dual 235.3, dual_hybrid 229.8, arora-gb ∞, bkw 693.9 | 207.3 / 204.7 | — | new figure |
| v2 P-R4096 | MSIS on (1, a, b−β): h=4096, w=12288, 2B_z=2^54.6 | 287.6 core-SVP | **308.7** (SIS.lattice, β=983) | lattice 308.7 | 287.0 / — | -0.6 | reproduced (within 1 bit) |
| v2 P-R2048 (rejected) | ek: n=m=2048, q≈2^60, σ0=3.14 | 89.1 core-SVP | **116.9** (bdd) | usvp 117.9, bdd 116.9, bdd_hybrid 116.9, bdd_mitm_hybrid 210.1, dual 119.5, dual_hybrid 118.6, arora-gb ∞, bkw 441.6 | 88.5 / 88.8 | -0.6 | reproduced (within 1 bit) |
| v2 P-R2048 (rejected) | ct, u0 only: n=m=2048, σ_r=1 | 81.8 core-SVP | **110.4** (bdd) | usvp 111.2, bdd 110.4, bdd_hybrid 110.4, bdd_mitm_hybrid 192.9, dual 112.9, dual_hybrid 111.2, arora-gb ∞, bkw 381.3 | 81.5 / 81.2 | -0.3 | reproduced (within 1 bit) |
| v2 P-R2048 (rejected) | MSIS: h=2048, w=6144, 2B_z=2^53.6 | 113.9 core-SVP | **141.9** (SIS.lattice, β=389) | lattice 141.9 | 113.6 / — | -0.3 | reproduced (within 1 bit) |


Notes.
- q is the largest prime below 2^61 with q ≡ 1 mod 8192, `0x1ffffffffffde001`. v2 leaves the prime to the implementer; the estimate does not depend on the choice.
- **Ciphertext with all samples.** Giving the attacker all 3·4096 + 256 samples at the smallest width (σ_r = 1 instead of the larger rounding noise on u1, u2, v) changes nothing: the optimal attack uses fewer than 4096 samples. So the u0-only figure is the ciphertext figure.
- **Hybrid attacks at σ_r = 1**: `bdd_hybrid` 231.2, `bdd_mitm_hybrid` 534.1, `dual_hybrid` 229.8. Dual-hybrid is the cheapest attack on the ciphertext, by 1.4 bits (MATZOV) and 2.6 bits (Core-SVP) below primal.
- **P-R2048** stays rejected: 116.9 / 110.4 bits MATZOV, 88.5 / 81.5 Core-SVP.
- **NTRU**: §7.

## 4. L22 rank-1 profiles over 3-smooth degrees

Source of the claims: L22 `report.md` §3.4 and §5.1, `scripts/profile_t.py` (Core-SVP, primal uSVP, coarse model). Instances as that script builds them: key n = m = d with σ0 = 3.10; ciphertext n = d, m = 3d + 256, σ_r = 1; q = 2^log q.

| Scheme | Instance | Claimed | Real, MATZOV min | Real, MATZOV per attack (bits) | Real Core-SVP: usvp / dual-hybrid | Δ (real − claimed, same metric) | Verdict |
|---|---|---|---|---|---|---|---|
| L22 d=4096, q=2^62 (v2-like reference) | ek: n=m=4096, σ0=3.10 | 218 core-SVP | **241.1** (bdd) | usvp 242.2, bdd 241.1, bdd_hybrid 241.1, bdd_mitm_hybrid 561.0, dual 245.4, dual_hybrid 241.8, arora-gb ∞, bkw n/a | 217.8 / 216.7 | -0.2 | reproduced (within 1 bit) |
| L22 d=4096, q=2^62 | ct: n=4096, m=3d+256, σ_r=1 | 203 core-SVP | **226.0** (dual_hybrid) | usvp 228.2, bdd 227.1, bdd_hybrid 227.1, bdd_mitm_hybrid 515.6, dual 231.2, dual_hybrid 226.0, arora-gb ∞, bkw 704.7 | 203.2 / 200.6 | +0.2 | reproduced (within 1 bit) |
| L22 d=2592, q=2^61 (Q=2^40, f+1 dealers) | ek: n=m=2592, σ0=3.10 | 120 core-SVP | **147.5** (bdd) | usvp 148.4, bdd 147.5, bdd_hybrid 147.5, bdd_mitm_hybrid 287.8, dual 150.6, dual_hybrid 148.8, arora-gb ∞, bkw 570.5 | 120.3 / 120.3 | +0.3 | reproduced (within 1 bit) |
| L22 d=2592, q=2^61 | ct: n=2592, m=3d+256, σ_r=1 | 112 core-SVP | **139.2** (bdd) | usvp 140.1, bdd 139.2, bdd_hybrid 139.2, bdd_mitm_hybrid 262.6, dual 142.0, dual_hybrid 139.6, arora-gb ∞, bkw 449.3 | 111.5 / 111.0 | -0.5 | reproduced (within 1 bit) |
| L22 d=2592, q=2^59 (Q=2^40, extraction L=16) | ek: n=m=2592, σ0=3.10 | 126 core-SVP | **153.2** (bdd) | usvp 154.2, bdd 153.2, bdd_hybrid 153.2, bdd_mitm_hybrid 306.4, dual 156.4, dual_hybrid 154.4, arora-gb ∞, bkw 552.8 | 126.4 / 126.4 | +0.4 | reproduced (within 1 bit) |
| L22 d=2592, q=2^59 | ct: n=2592, m=3d+256, σ_r=1 | 117 core-SVP | **144.2** (bdd) | usvp 145.1, bdd 144.2, bdd_hybrid 144.2, bdd_mitm_hybrid 277.3, dual 147.0, dual_hybrid 144.4, arora-gb ∞, bkw 435.6 | 116.8 / 116.0 | -0.2 | reproduced (within 1 bit) |
| L22 d=2592, q=2^56 (Q=2^30, worst-case rows) | ek: n=m=2592, σ0=3.10 | 136 core-SVP | **162.4** (bdd) | usvp 163.4, bdd 162.4, bdd_hybrid 162.4, bdd_mitm_hybrid 331.4, dual 165.9, dual_hybrid 163.9, arora-gb ∞, bkw 581.3 | 136.1 / 136.1 | +0.1 | reproduced |
| L22 d=2592, q=2^56 | ct: n=2592, m=3d+256, σ_r=1 | 126 core-SVP | **152.4** (bdd) | usvp 153.4, bdd 152.4, bdd_hybrid 152.4, bdd_mitm_hybrid 299.2, dual 155.6, dual_hybrid 152.6, arora-gb ∞, bkw 469.8 | 125.6 / 124.4 | -0.4 | reproduced (within 1 bit) |
| L22 d=2592, q=2^54 (Q=2^30, extraction (Profile T)) | ek: n=m=2592, σ0=3.10 | 143 core-SVP | **169.3** (bdd) | usvp 170.4, bdd 169.3, bdd_hybrid 169.3, bdd_mitm_hybrid 356.2, dual 172.8, dual_hybrid 170.7, arora-gb ∞, bkw 614.9 | 143.4 / 143.1 | +0.4 | reproduced (within 1 bit) |
| L22 d=2592, q=2^54 | ct: n=2592, m=3d+256, σ_r=1 | 132 core-SVP | **158.3** (dual_hybrid) | usvp 159.5, bdd 158.3, bdd_hybrid 158.3, bdd_mitm_hybrid 315.3, dual 161.7, dual_hybrid 158.3, arora-gb ∞, bkw 454.1 | 132.0 / 130.6 | 0.0 | reproduced |
| L22 d=2304, q=2^54 (Q=2^30, extraction L=16) | ek: n=m=2304, σ0=3.10 | 122 core-SVP | **148.9** (bdd) | usvp 149.9, bdd 148.9, bdd_hybrid 148.9, bdd_mitm_hybrid 292.3, dual 152.0, dual_hybrid 150.1, arora-gb ∞, bkw 507.4 | 122.1 / 122.1 | +0.1 | reproduced |
| L22 d=2304, q=2^54 | ct: n=2304, m=3d+256, σ_r=1 | 112 core-SVP | **139.4** (bdd) | usvp 140.4, bdd 139.4, bdd_hybrid 139.4, bdd_mitm_hybrid 263.3, dual 142.3, dual_hybrid 139.5, arora-gb ∞, bkw 400.3 | 112.1 / 111.2 | +0.1 | reproduced |
| L22 d=2304, q=2^52 (Q=2^30, V3S slack 2) | ek: n=m=2304, σ0=3.10 | 129 core-SVP | **155.3** (bdd) | usvp 156.6, bdd 155.3, bdd_hybrid 155.3, bdd_mitm_hybrid 308.1, dual 158.6, dual_hybrid 156.8, arora-gb ∞, bkw 592.5 | 129.1 / 129.0 | +0.1 | reproduced |
| L22 d=2304, q=2^52 | ct: n=2304, m=3d+256, σ_r=1 | 118 core-SVP | **145.0** (bdd) | usvp 146.0, bdd 145.0, bdd_hybrid 145.0, bdd_mitm_hybrid 282.2, dual 148.2, dual_hybrid 145.2, arora-gb ∞, bkw 437.1 | 118.0 / 117.1 | 0.0 | reproduced |


These are estimates of **unstructured** LWE in dimension d. Read §8 before using them. L22 gives no key-norm bound for these rows, so there is no MSIS figure.

## 5. TSKE

Source of the claims: `crates/pqtr-tske/research/params.py` and `params.out` (crate parameters: N = 256, K = 4, q = 638977, CBD_2), and the instantiation table in L6 `spec.md` §7. Both are hand Core-SVP formulas for primal uSVP.

| Scheme | Instance | Claimed | Real, MATZOV min | Real, MATZOV per attack (bits) | Real Core-SVP: usvp / dual-hybrid | Δ (real − claimed, same metric) | Verdict |
|---|---|---|---|---|---|---|---|
| Kyber-768 sanity | n=m=768, q=3329, CBD2 | β=624 → 182 | **196.4** (dual_hybrid) | usvp 204.9, bdd 201.0, bdd_hybrid not run, bdd_mitm_hybrid not run, dual 214.3, dual_hybrid 196.4, arora-gb not run, bkw not run | 182.2 / 174.3 | 0.0 | reproduced |
| pqtr-tske crate, k=4, q=638977 | ct: n=1024, m=1280, CBD2 | β=500 → 146 | **166.6** (dual_hybrid) | usvp 171.2, bdd 168.6, bdd_hybrid 168.7, bdd_mitm_hybrid 291.9, dual 176.1, dual_hybrid 166.6, arora-gb ∞, bkw 268.1 | 146.0 / 141.9 | 0.0 | reproduced |
| pqtr-tske crate, k=4 | key, one honest dealer: n=m=1024, CBD2 | β=500 → 146 | **166.6** (dual_hybrid) | usvp 171.2, bdd 168.6, bdd_hybrid 168.7, bdd_mitm_hybrid 291.9, dual 176.1, dual_hybrid 166.6, arora-gb ∞, bkw 268.1 | 146.0 / 141.9 | 0.0 | reproduced |
| pqtr-tske crate, k=4 | key with hint, volume heuristic: σ=0.958 | β=496 → 144.8 | **165.3** (dual_hybrid) | usvp 170.1, bdd 167.5, bdd_hybrid 167.6, bdd_mitm_hybrid 357.2, dual 174.9, dual_hybrid 165.3, arora-gb ∞, bkw 258.7 | 144.8 / 140.8 | 0.0 | reproduced |
| pqtr-tske crate, k=4 | key with hint, isotropic bound: σ=0.594 | β=454 → 133 | **151.7** (dual_hybrid) | usvp 158.4, bdd 155.9, bdd_hybrid 155.9, bdd_mitm_hybrid 323.9, dual n/a, dual_hybrid 151.7, arora-gb ∞, bkw 229.7 | 132.6 / 127.2 | 0.0 | reproduced |
| pqtr-tske, k=5 alternative | ct: n=1280, m=1536, CBD2 | β=662 → 193 | **209.7** (dual_hybrid) | usvp 216.7, bdd 213.9, bdd_hybrid 213.9, bdd_mitm_hybrid 380.7, dual 223.2, dual_hybrid 209.7, arora-gb ∞, bkw 326.2 | 193.3 / 186.7 | 0.0 | reproduced |
| pqtr-tske, k=5 alternative | key with hint, isotropic: σ=0.594 | β=603 → 176 | **190.7** (dual_hybrid) | usvp 200.2, bdd 197.6, bdd_hybrid 197.6, bdd_mitm_hybrid 443.5, dual n/a, dual_hybrid 190.7, arora-gb n/a, bkw 269.1 | 176.1 / 167.1 | 0.0 | reproduced |
| pqtr-tske crate **after the change**, k=4, q=737281, σ_y=40 | ct: n=1024, m=1280, CBD2 | β=493 → 144 | **164.9** (dual_hybrid) | usvp 169.3, bdd 166.9, bdd_hybrid 166.9, bdd_mitm_hybrid 290.2, dual 174.1, dual_hybrid 164.9, arora-gb ∞, bkw 254.4 | 144.0 / 140.2 | 0.0 | reproduced |
| pqtr-tske crate after the change, k=4 | key, one honest dealer: n=m=1024, CBD2 | β=493 → 144 | **164.9** (dual_hybrid) | usvp 169.3, bdd 166.9, bdd_hybrid 166.9, bdd_mitm_hybrid 290.2, dual 174.1, dual_hybrid 164.9, arora-gb ∞, bkw 256.2 | 144.0 / 140.2 | 0.0 | reproduced |
| pqtr-tske crate after the change, k=4 | key with hint, volume heuristic: σ=0.970 | β=490 → 143.1 | **164.2** (dual_hybrid) | usvp 168.5, bdd 166.1, bdd_hybrid 166.1, bdd_mitm_hybrid 354.3, dual 173.4, dual_hybrid 164.2, arora-gb ∞, bkw 251.8 | 143.1 / 139.3 | 0.0 | reproduced |
| pqtr-tske crate after the change, k=4 | key with hint, isotropic bound: σ=0.678 | β=459 → 134 | **154.2** (dual_hybrid) | usvp 159.8, bdd 157.5, bdd_hybrid 157.5, bdd_mitm_hybrid 331.0, dual n/a, dual_hybrid 154.2, arora-gb ∞, bkw 232.2 | 134.0 / 129.9 | 0.0 | reproduced |
| pqtr-tske after the change, k=5 alternative | ct: n=1280, m=1536, CBD2 | β=654 → 191 | — | usvp not run, bdd not run, bdd_hybrid not run, bdd_mitm_hybrid not run, dual not run, dual_hybrid not run, arora-gb not run, bkw not run | 191.0 / 184.6 | 0.0 | reproduced |
| pqtr-tske after the change, k=5 alternative | key with hint, isotropic: σ=0.678 | β=610 → 178 | — | usvp not run, bdd not run, bdd_hybrid not run, bdd_mitm_hybrid not run, dual not run, dual_hybrid not run, arora-gb not run, bkw not run | 178.1 / 170.3 | 0.0 | reproduced |
| L6 spec row k=4, q=151553 (recommended) | ct: n=1024, m=1280, σ_r=1 | β_ct=573 → 167 | **185.4** (dual_hybrid) | usvp 191.4, bdd 188.6, bdd_hybrid 188.6, bdd_mitm_hybrid 332.8, dual 197.7, dual_hybrid 185.4, arora-gb ∞, bkw 275.2 | 167.3 / 161.8 | 0.0 | reproduced |
| L6 spec row k=4, q=151553 | key: n=m=1024, σ_h=8.2 | β_key=922 → 269 | **284.7** (bdd) | usvp 289.0, bdd 284.7, bdd_hybrid 284.7, bdd_mitm_hybrid 726.8, dual 302.8, dual_hybrid 285.3, arora-gb ∞, bkw 430.4 | 269.5 / 264.9 | +0.3 | reproduced (within 1 bit) |
| L6 spec row k=3, q=133121 | ct: n=768, m=1024, σ_r=1 | β_ct=403 → 118 ✗ | **140.3** (dual_hybrid) | usvp 143.8, bdd 141.2, bdd_hybrid 141.2, bdd_mitm_hybrid 240.6, dual 148.2, dual_hybrid 140.3, arora-gb ∞, bkw 204.3 | 117.7 / 115.2 | 0.0 | reproduced |
| L6 spec row k=3, q=394241 | ct: n=768, σ_r=3 | β_ct=452 → 132 | **155.0** (bdd) | usvp 157.8, bdd 155.0, bdd_hybrid 155.0, bdd_mitm_hybrid 324.5, dual 162.7, dual_hybrid 157.1, arora-gb ∞, bkw 258.6 | 132.3 / 132.3 | +0.3 | reproduced (within 1 bit) |
| L6 spec row k=3, q=310273 (randomized signs) | ct: n=768, σ_r=4 | β_ct=495 → 145 | **166.6** (bdd) | usvp 169.5, bdd 166.6, bdd_hybrid 166.6, bdd_mitm_hybrid 359.0, dual 175.2, dual_hybrid 169.4, arora-gb ∞, bkw 272.4 | 144.5 / 145.5 | 0.0 | reproduced |
| L6 spec row k=4, q=844289 (w=32) | ct: n=1024, σ_r=1 | β_ct=487 → 142 | **163.4** (dual_hybrid) | usvp 167.6, bdd 165.2, bdd_hybrid 165.2, bdd_mitm_hybrid 286.9, dual 172.5, dual_hybrid 163.4, arora-gb ∞, bkw 254.1 | 142.2 / 138.6 | 0.0 | reproduced |


Notes.
- The hand formula is accurate: its block sizes β = 500, 496, 454, 662, 603, 573 equal those of `primal_usvp` under ADPS16, and 922 is off by one (923).
- **Dual-hybrid is cheaper than primal on every instance except the two k = 3 rows with σ_r = 3 and 4**, and the hand formula has no dual attack. For the crate (k = 4, q = 638977): 141.9 Core-SVP bits instead of 146.0 on the ciphertext and on the one-honest-dealer key.
- **With the conservative isotropic hint bound (σ = 0.594) the k = 4 key is at 127.2 Core-SVP bits**, below 128, and 151.7 in MATZOV. With the volume heuristic (σ = 0.958) it is 140.8.
- **Follow-up, 2026-12-21, by the lane that changed the crate.** `pqtr-tske` now uses q = 737281 = 45·2^14 + 1 and a projection mask of σ_y = 40 (was 638977 and 32); the reasons and the alternatives tried are in `docs/reports/pqtr-tske.md`. The rows "after the change" are that parameter set: instance list `rerun/specs/tske_crate.json` (written by `research/params.py --estimator-spec`), raw output `rerun/out/tske_crate.jsonl`. The key under the isotropic hint bound (σ = 0.678) is at 129.9 Core-SVP bits by dual-hybrid; the ciphertext and the one-honest-dealer key drop from 141.9 to 140.2 because q grew. The k = 5 rows of the new set were run with the two Core-SVP attacks only. The key-uniqueness SIS instance of the report's §3 (n = 1024, m = 2048, norm 2·B_x = 24131) costs 391.9 Core-SVP bits.
- **Second follow-up, 2026-12-21 (night), by the lane that changed the crate's norm proof.** The modulus and rank are unchanged (q = 737281, k = 4); the projection mask is now σ_y = 47, and one projection matrix serves every dealer, from a seed that the last poster of a phase can redraw. Rows, all `LWE` with Gaussian width as tagged, Core-SVP usvp / dual-hybrid:
  - the crate's key with hint, isotropic bound, σ = 0.7354: 136.1 / **131.7**; MATZOV minimum 156.1 (dual-hybrid), full attack set. With the matrix taken as the worst of 2^64 (σ = 0.6851): 134.3 / 130.2. Volume heuristic σ = 0.9765: 143.4 / 139.6. Ciphertext and one-honest-dealer key: unchanged, 144.0 / 140.2.
  - the old mask σ_y = 40 with a matrix chosen among 2^64 (σ = 0.6249): 132.0 / 127.5, which is why the mask was widened.
  - key uniqueness, SIS at norm 2·12538 = 25076: 386.3 Core-SVP bits.
  - q = 557057 (carries 1000 validators all dealing): ciphertext 147.8 / 143.7; key with hint 139.6 / 134.6, with a chosen matrix 137.8 / 132.7.
  - q = 638977 (carries 2000 only with σ_y ≤ 37.7): ciphertext 146.0 / 141.9; key with hint 134.9 / 130.4, with a chosen matrix 132.9 / 127.7.
  - q = 786433: ciphertext 143.1 / 139.4; key with hint 135.2 / 131.1, with a chosen matrix 133.4 / 129.4.
  - what signs alone would need at 2000 validators, q = 3588097: k = 4 ciphertext 125.3 / 122.8 and key with hint 117.4 / 114.4; k = 5: 167.3 / 162.7 and 157.1 / 151.1. At 1000 validators, q = 2572289: k = 4: 129.1 / 126.1 and 120.6 / 116.9; k = 5: 171.7 / 166.8 and 161.2 / 155.1.
  Instance lists `rerun/specs/tske_crate.json` and `rerun/specs/tske_scale.json` (written by `research/params.py --estimator-spec` and `--scale-spec`); raw output `rerun/out/tske_crate.jsonl` (appended) and `rerun/out/tske_scale.jsonl`. All but the first sub-row were run with the two Core-SVP attacks only. The reasons are in `docs/reports/pqtr-tske.md`.
- The spec's quantum Core-SVP target (β ≥ 484 at 0.265·β) is met by primal uSVP on the crate ciphertext (β = 500). The dual-hybrid optimum has β = 486 with a guessing phase on top, so its quantum cost is not 0.265·486; I did not cost it quantumly.

## 6. mmCipher-style compact wraps (L17 §1.4)

Source: eprint 2025/1000 Table 3 and §5.3 (N = 2^10, ⌈log q⌉ = 25, d = 256, m = n = 4, ternary keys, σ0 = 15.9, σ1 = 368,459). L17 §1.4 asks for the same structure at N_max = 2,048 and expects q around 2^25–2^26. The paper sets its security level by root-Hermite factor ("around 1.0045" for 128-bit), on two instances: the recipients' key MLWE with ternary secrets, and the MLWE instance that Matrix Hint-MLWE reduces to (Theorem 5.2), with width σ = √2·√(ln(2d(m+n)(1+1/ε))/π) = 7.89 for ε = 2^-129 and (m + N)·d samples.

| Scheme | Instance | Claimed | Real, MATZOV min | Real, MATZOV per attack (bits) | Real Core-SVP: usvp / dual-hybrid | Δ (real − claimed, same metric) | Verdict |
|---|---|---|---|---|---|---|---|
| mmCipher-128 as published (N=2^10) | recipient keys: MLWE n=m=4·256, q=2^25−2^12+1, ternary secret and error | "128-bit" (RHF≈1.0045) | **126.4** (dual_hybrid) | usvp 128.9, bdd 127.2, bdd_hybrid 127.2, bdd_mitm_hybrid 184.0, dual 131.9, dual_hybrid 126.4, arora-gb ∞, bkw not run | 101.3 / 99.9 | -1.6 | below 128: MATZOV by 1.6 bits, Core-SVP ≈ 100 |
| mmCipher-128 as published (N=2^10) | hint-reduced MLWE (Thm 5.2): n=1024, m=(4+1024)·256, σ=7.888 | "128-bit" (RHF≈1.0045) | **169.0** (bdd) | usvp 171.2, bdd 169.0, bdd_hybrid 169.0, bdd_mitm_hybrid 363.5, dual 175.8, dual_hybrid 174.1, arora-gb ∞, bkw not run | 145.7 / 148.3 | +41.0 | above 128; not the binding instance |
| compact wrap, N_max=2,048, same q | hint-reduced MLWE: n=1024, m=(4+2048)·256, σ=7.888 | none (L17 asks for a run) | **169.0** (bdd) | usvp 171.2, bdd 169.0, bdd_hybrid 169.0, bdd_mitm_hybrid 363.5, dual 175.8, dual_hybrid 174.1, arora-gb ∞, bkw not run | 145.7 / 148.3 | — | new figure; same as N=2^10 |
| compact wrap, N_max=2,048, q≈2^26 | recipient keys: n=m=1024, q=67104769, ternary | none | **121.9** (dual_hybrid) | usvp 124.1, bdd 122.4, bdd_hybrid 122.5, bdd_mitm_hybrid 175.0, dual 126.9, dual_hybrid 121.9, arora-gb ∞, bkw not run | 96.4 / 95.2 | — | new figure; 4.5 bits below the q≈2^25 keys |
| compact wrap, N_max=2,048, q≈2^26 | hint-reduced MLWE: n=1024, m=(4+2048)·256, σ=7.888 | none | **160.8** (bdd) | usvp 162.8, bdd 160.8, bdd_hybrid 160.8, bdd_mitm_hybrid 338.8, dual 166.9, dual_hybrid 165.5, arora-gb ∞, bkw not run | 136.9 / 139.3 | — | new figure |
| what-if: rank 5 keys | recipient keys: n=m=5·256, q=2^25−2^12+1, ternary | none | **158.9** (dual_hybrid) | usvp 162.7, bdd 160.8, bdd_hybrid not run, bdd_mitm_hybrid not run, dual 166.6, dual_hybrid 158.9, arora-gb not run, bkw not run | 136.7 / 133.3 | — | new figure |
| what-if: rank 6 keys | recipient keys: n=m=6·256, q=2^25−2^12+1, ternary | none | **192.3** (dual_hybrid) | usvp 197.8, bdd 195.7, bdd_hybrid not run, bdd_mitm_hybrid not run, dual 202.9, dual_hybrid 192.3, arora-gb not run, bkw not run | 173.2 / 167.9 | — | new figure |

Notes.
- **The binding instance is the recipients' key MLWE, and it is at 126.4 bits (MATZOV), 99.9–101.3 bits (Core-SVP).** "128-bit" in mmCipher means RHF ≈ 1.0045 (β ≈ 340), which is below ML-KEM-512's Core-SVP level of 118.
- Doubling N to 2,048 does not change the hint-reduced instance (more samples do not help the attacker here). It changes σ1 (× √2) and hence correctness and possibly q. If q has to go to 2^26, the key MLWE drops further (row above).
- I did not redo the correctness bound for N_max = 2,048, so q for that mode is still undetermined. `bkw` was not run for these instances.
- **Rank 5 keys at the same q reach 133.3 Core-SVP bits** (158.9 MATZOV); rank 6 gives 167.9. So a compact-wrap mode at 128 Core-SVP bits needs m = n = 5, which makes keys and ct0 a quarter larger and changes the hint bound B and the correctness bound. I did not redo those.

## 7. NTRU: Falcon-type trapdoor keys at large q

`parameters.md` §2.3 (v1) and `v2/params.md` §3, §6 ask whether the identity trapdoors, with secrets of width 1.17·√(q/2n), are overstretched. `NTRU.primal_dsd` is the estimator's dense-sublattice attack, the one that exploits overstretching. Default models (MATZOV, GSA).

| Instance | n | log2 q | σ = 1.17·√(q/2n) | 0.0058·σ²·n^2.484 / q (2026/021 Eq. 33: overstretched when < 1) | `NTRU.primal_usvp` | `NTRU.primal_dsd` (dense sublattice) |
|---|---|---|---|---|---|---|
| v1 K8 kd=2048 | 2048 | 53 | 2^20.7 | 2^8.3 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |
| v1 K9 kd=2304 | 2304 | 56 | 2^22.1 | 2^8.6 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |
| v1 K10 kd=2560 | 2560 | 61 | 2^24.6 | 2^8.8 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |
| v1 K10N kd=2560 | 2560 | 62 | 2^25.1 | 2^8.8 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |
| v2 P-R4096 | 4096 | 61 | 2^24.2 | 2^9.8 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |
| 2026/021 d=2048 q=2^50 | 2048 | 50 | 2^19.2 | 2^8.3 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |
| L22 d=2592 q=2^54 | 2592 | 54 | 2^21.1 | 2^8.8 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |
| L22 d=2304 q=2^52 | 2304 | 52 | 2^20.1 | 2^8.6 | ∞ (no solution with β ≤ 1754) | ∞ (no solution with β ≤ 1754) |

- "∞" means the estimator finds no block size up to its cap β = 1754 (2^512 in Core-SVP) at which the attack succeeds. For these keys (f, g) is only 13 to 19 times shorter than the Gaussian heuristic in dimension 2n, so neither uSVP nor dense-sublattice discovery triggers.
- For v1 K8, `NTRU.primal_bdd` returns 2^512.4 with the enumeration dimension pinned at the cap, i.e. a ceiling artefact and not a cost. I did not run it for the others (15 minutes each).
- Passing `red_shape_model="zgsa"` (as `NTRU.estimate.rough` does) makes `primal_usvp` raise `KeyError: 'beta'` on these instances instead of returning ∞. That is an estimator bug on infeasible instances, not a result.
- The estimator's flag `possibly_overstretched` is true for every row because its fatigue lower bound `n^2.484 / e^6` assumes ternary-size secrets. With the actual σ, q is 2^8–2^10 below the fatigue point, as the fifth column shows. That is consistent with v1's "7.8–8.3 bits below" (v1 used the constant 0.004 where 2026/021 Eq. (33) has 0.0058).

## 8. What the estimator does not see: ring structure

Every figure above treats the instance as unstructured. Two things should be attached to any use of the rank-1 figures.

1. **A quasi-polynomial quantum attack on structured LWE now exists, and it covers 3-smooth degrees.**
   - Anthropic's manuscript of November 2026 gives a quantum algorithm for short-secret Ring-LWE and Module-LWE over power-of-two cyclotomics with running time n^(poly(k)·log n) for rank k and degree n [READ CIRG statement in `~/paperbin/2026-cirg-statement-1-initial-assessment-anthropic-lattice-findings.txt`; I did not find the manuscript itself in `~/paperbin`].
   - eprint 2026/3208 (Kim) extends it to every subfield of a cyclotomic field whose degree φ(M) is smooth, which includes the conductors 2^a·3^b behind degrees 2304, 2592 and 3072 [READ abstract, §1, Theorem 1 of `~/paperbin/2026-quasipolynomial-quantum-attack-rlwe-subfields-smooth-cyclotomic-2026-3208.txt`].
   - So moving from X^4096 + 1 to X^d − X^(d/2) + 1 neither escapes this line of attack nor is singled out by it.
2. **Its concrete cost today is galactic, and its stated modulus condition is not met by our rank-1 profiles.**
   - Theorem 1 of 2026/3208 needs a prime q ≥ 2^20·M^4·H² (M the conductor, H a bound on the error coefficients) and runs in exp(O(S²)) with S = b²·ln(2M) + b⁴, b the largest prime factor of φ(M). For b = 2, M = 8192 that is S ≈ 55; for b = 3, M = 7776 it is S ≈ 168.
   - CIRG's assessment of the power-of-two algorithm: more than 2^1000 quantum operations for ML-KEM-512.

| Ring | Conductor M | Theorem 1 needs q ≥ | Our q | Profiles |
|---|---|---|---|---|
| X^2048 + 1 | 4096 | 2^68·H² | 2^50 | 2026/021 |
| X^4096 + 1 | 8192 | 2^72·H² | 2^61 | C1 v2 P-R4096 |
| degree 2304 | 6912 | 2^71.0·H² | 2^52–2^54 | L22 |
| degree 2592 | 7776 | 2^71.7·H² | 2^54–2^61 | L22, Profile T |
| X^256 + 1, rank 8–10 | 512 | 2^56·H² (rank 1 only) | 2^53–2^62 | C1 v1; the module case is in the Anthropic manuscript, which I did not read |
| X^256 + 1, rank 4 | 512 | 2^56·H² (rank 1 only) | 2^19.3 | TSKE |

   - The threshold is a sufficient condition in a proof, not a known barrier for the attack.
   - The asymptotic speedup grows with the ring degree and not with the rank [READ CIRG statement, footnote 3]. C1 v2, the L22 profiles and 2026/021 put the whole dimension into one ring of degree 2048–4096 with a large modulus and narrow errors. That is the direction in which this attack scales best. C1 v1 (degree 256, rank 8–10) and TSKE (degree 256, rank 4) are at the other end.
   - None of this is a number. It is a reason not to read "246 bits" for P-R4096 as 246 bits of quantum security, and a reason to keep the rank-versus-degree choice open.

Separately, for the L22 profiles: the trinomial ring has a larger expansion factor than X^d + 1, which costs about one bit in the noise bounds [L22 §3.4, INFERRED there]. That affects q, not the estimates above.

## 9. Discrepancies to route

1. **`docs/c1/parameters.md` §1 and `docs/reports/carbon-c1.md`** ("`malb/lattice-estimator`-verified", "[RAN amber_sec.py via malb/lattice-estimator]"). The figures stand. The statements about how they were obtained do not: the estimator ran on a hand-written substitute for Sage, and `amber_sec.py` was run with its `LWE.estimate` replaced by four attacks, for two rows. Suggested wording: figures reproduced on SageMath 10.9 on 2026-12-21, scripts in `docs/c1/scripts/`.
2. **`docs/c1/v2/params.md`, header** ("the v1 parameter scripts … are not in the repository … No v1 estimator figure is reproducible from the artifacts"). They are now in `docs/c1/scripts/`, and every v1 figure reproduces.
3. **`docs/c1/v2/params.md`, header and §6** ("The lattice estimator could not be run here"). It now has been: key 245.9 / ciphertext 229.8 / MSIS 308.7 bits MATZOV; 222.8 / 207.3 / 287.0 Core-SVP (primal), 221.6 / 204.7 with dual-hybrid; NTRU: neither `primal_usvp` nor `primal_dsd` finds an attack below the estimator's ceiling. The stated cross-checks 223.4 and 287.6 are 0.6 bit above the estimator's 222.8 and 287.0.
4. **`docs/c1/v2/params.md` §5.1** (B_hint and the factor d). Resolved by the script: 2026/021's parameters were computed with B_hint = Q·d·M²/12. The Lemma 10 statement has a typo. 2026/021 reaches 128 bits at d = 2048 through σ0 ≈ 0.6–0.7, a 2^-30 correctness target and no dealer slack, not through a missing factor d. L22 §3.5 repeats the open question and inherits the answer.
5. **`docs/c1/parameters.md` §2.3** ("`NTRU.primal_usvp` cost exceeds 2^500"). On the fake Sage the dense-sublattice estimate crashed (`OverflowError`), so the overstretched check was never actually run. On real Sage `primal_usvp` and `primal_dsd` return ∞ (§7). The conclusion holds; the sentence should cite the dense-sublattice result.
6. **`docs/c1/parameters.md` §3, primes.** `c1_params.py` derives the largest primes ≡ 1 mod 512 (for example `0x1ffffffffffe01`); the table and `params.rs` list primes ≡ 1 mod 4096 (`0x1ffffffffe1001`). No effect on any estimate. The table's "primitive 512-th root ψ" values belong to whichever prime is kept.
7. **`docs/c1/parameters.md` §2, K8 at larger q** ("`ct_bitsec = 126.9` at σ_r = 2.5 while `margin = +1.27` bits"). The script does not contain that configuration, so I could not rerun it.
8. **TSKE (`research/params.py`, L6 spec §7, O9).** Add the dual-hybrid column. The crate's k = 4 key under the isotropic hint bound is at 127.2 Core-SVP bits. *Routed 2026-12-21 for the crate:* `params.py` prints the estimator's figures beside its hand formula, and the parameters were changed (§5, follow-up). The L6 spec's own table is unchanged.
9. **L17 §1.4.** A compact-wrap mode built on mmCipher-128's dimensions is a 100-bit Core-SVP design. The gate "run the lattice estimator" is now run for the two MLWE instances; the correctness re-derivation for N_max = 2,048 is not.

## Not done

- **Exact decryption-failure probabilities** (convolutions of the actual distributions) for v1, v2 and TSKE. The estimator does not do this.
- **Falcon NTRUSolve basis quality at d = 4096** (`v2/params.md` §6, last item).
- **`bkw`** for C1 v1 K10 / K10N and the mmCipher instances; **`bdd_mitm_hybrid`** where a cell says "not run".
- **Quantum cost models.** All figures are classical.
- **The ring-structured attacks of §8** are not costed for any instance.
- **mmCipher**: no correctness bound and no parameter search for N_max = 2,048.

## 10. C1 v2 at the constants of `params.rs` (2026-12-22)

Both profiles of `crates/pqtr-c1/src/params.rs` as of 2026-12-22 (`gamma_key = gamma_dec = 12.6`; `sigma_p_deal` = 142,401,000,000 for P-R4096 and 19,938,100,000 for P-R4096-N2000). Same estimator, commit and cost models as §3 and §7: SageMath 10.9, `malb/lattice-estimator` at `6876cd0`, `rerun/est.py` (MATZOV with the GSA shape; Core-SVP = `RC.ADPS16`), `rerun/ntru_gen.py` for NTRU. Instance lists are `rerun/specs/c1v2_*.json`, raw outputs `rerun/out/c1v2_*.jsonl`. For C1 v2 this section also covers the first two entries of "Not done" above. What replaces what:

- **MSIS.** §3 ran it at 2B_z = 2^54.6 (`v2/params.md`'s B_z). `KeyValid` enforces `Setup::b_z()`; the kernel vector has norm at most 2·`b_z()`. `v2/scripts/decfail.py` computes `b_z()` with the operations of `params.rs` (`key_norms`; `--check-params` compares its constants with the source): 2·b_z = 4.489198452098656·10^16 = 2^55.32 at (n, f) = (100, 33) and 9.75374285205942·10^16 = 2^56.44 at (2000, 666).
- **Key RLWE.** §3 ran it at σ0 = 3.147. `C1Params::hint_rlwe_sigma0()`, recomputed in Python with the formulas of `params.rs`, is 3.14683369 (P-R4096) and 3.14683008 (N2000), against the required √2·η̄(4096) = 3.14682371. The rows below are at those values; the figures equal the ones at 3.147 to two decimals.
- **Ciphertext RLWE, P-R4096.** §3's rows are at q = 2305843009213554689 = 2^61 − 139263 = `0x1fff_ffff_fffd_e001`, the code's modulus, and σ_r = 1. Not rerun; repeated here.
- **P-R4096-N2000** (q = 4611686018427322369 = 2^62 − 65535) had no run.

### P-R4096, (n, f) = (100, 33), q = 2305843009213554689

| Instance | Parameters as passed | MATZOV min | MATZOV per attack (bits) | Core-SVP: usvp / dual-hybrid | Raw output |
|---|---|---|---|---|---|
| key RLWE | `LWE.Parameters(n=4096, q, Xs=Xe=D(3.1468336926261036), m=4096)` | **245.88** (bdd) | usvp 246.94 (β=763), bdd 245.88 (β=758), bdd_hybrid 245.88, bdd_mitm_hybrid 585.73, dual 250.41, dual_hybrid 246.60, arora-gb ∞, bkw n/a | 222.80 (β=763) / 221.63 (β=759) | `c1v2_ek_sigma0.jsonl` |
| ciphertext RLWE, u0 only | `LWE.Parameters(n=4096, q, Xs=Xe=D(1.0), m=4096)` | **229.83** (dual_hybrid) | usvp 232.13 (β=710), bdd 231.16, bdd_hybrid 231.17, bdd_mitm_hybrid 534.14, dual 235.31, dual_hybrid 229.83 (β=698), arora-gb ∞, bkw 693.88 | 207.32 (β=710) / 204.74 (β=701) | `v2_ct_u0.jsonl` (§3) |
| ciphertext RLWE, all samples at σ_r | `LWE.Parameters(n=4096, q, Xs=Xe=D(1.0), m=12544)` | **229.83** (dual_hybrid) | as the row above | 207.32 / 204.74 | `v2_ct_full.jsonl` (§3) |
| MSIS on [1 \| a \| b − β] at 2·b_z | `SIS.Parameters(n=4096, q, length_bound=4.489198452098656e16, m=12288, norm=2)` | **299.42** (SIS.lattice, β=950, d=9033) | lattice 299.42 | 277.40 / — | `c1v2_msis_bz.jsonl` |
| NTRU, TrapGen's (f, g) | `NTRU.Parameters(n=4096, q, Xs=Xe=D(19629342.72))`, σ = 1.17·√(q/2n) | no attack found | `primal_usvp` ∞, `primal_dsd` ∞ (no solution with β ≤ 1754) | — | `ntru.jsonl` (§7) |

### P-R4096-N2000, (n, f) = (2000, 666), q = 4611686018427322369

| Instance | Parameters as passed | MATZOV min | MATZOV per attack (bits) | Core-SVP: usvp / dual-hybrid | Raw output |
|---|---|---|---|---|---|
| key RLWE | `LWE.Parameters(n=4096, q, Xs=Xe=D(3.146830075444105), m=4096)` | **241.24** (bdd) | usvp 242.45 (β=747), bdd 241.24 (β=742), bdd_hybrid 241.24, bdd_mitm_hybrid 566.95, dual 245.67, dual_hybrid 242.07, arora-gb ∞, bkw n/a | 218.12 (β=747) / 216.96 (β=743) | `c1v2_n2000_ek_sigma0.jsonl` (at 3.147: `c1v2_n2000_ek.jsonl`, same figures but bdd_mitm_hybrid 566.98) |
| ciphertext RLWE, u0 only | `LWE.Parameters(n=4096, q, Xs=Xe=D(1.0), m=4096)` | **226.03** (dual_hybrid) | usvp 228.18 (β=696), bdd 227.09 (β=691), bdd_hybrid 227.10, bdd_mitm_hybrid 515.57, dual 231.15, dual_hybrid 226.03 (β=684), arora-gb ∞, bkw 704.71 | 203.23 (β=696) / 200.60 (β=687) | `c1v2_n2000_ct_u0.jsonl` |
| ciphertext RLWE, all samples at σ_r | `LWE.Parameters(n=4096, q, Xs=Xe=D(1.0), m=12544)` | **226.03** (dual_hybrid) | identical to the row above, attack by attack | 203.23 / 200.60 | `c1v2_n2000_ct_full.jsonl` |
| MSIS on [1 \| a \| b − β] at 2·b_z | `SIS.Parameters(n=4096, q, length_bound=9.75374285205942e16, m=12288, norm=2)` | **291.29** (SIS.lattice, β=921, d=8999) | lattice 291.29 | 268.93 / — | `c1v2_msis_bz.jsonl` |
| NTRU, TrapGen's (f, g) | `NTRU.Parameters(n=4096, q, Xs=Xe=D(27760082.70))`, σ = 1.17·√(q/2n) | no attack found | `primal_usvp` ∞, `primal_dsd` ∞ (no solution with β ≤ 1754) | `primal_usvp` ∞, `primal_dsd` ∞ under ADPS16 | `c1v2_n2000_ntru.jsonl` |

Notes.
- **MSIS moved by 9.3 bits** for P-R4096 (308.68 → 299.42 MATZOV, 287.04 → 277.40 Core-SVP) because the bound went from 2^54.6 to 2^55.32. It is not the binding instance in either profile.
- The same SIS bound on four columns, [1 | a | b | h_id] with m = 16384, which is the instance behind "two different keys that pass `KeyValid` for one identity", gives the same figures (the optimal sublattice dimension is about 9000): `c1v2_msis_variants.jsonl`.
- `Setup::b_z()` adds the mask and the c1 term as 2·l_p² + 2·l_p·c1 + c1². With every malicious dealer's norm in p0 and c1 at ±β/2 in the direction of p0, the triangle inequality gives (√2·l_p + c1)², which is 4.6 % (n = 100) and 5.6 % (n = 2000) above `b_z()`. At twice that larger bound (2^55.40 and 2^56.53) MSIS is 298.29 / 276.23 and 289.89 / 267.47 bits (`c1v2_msis_variants.jsonl`).
- **NTRU.** The estimator's `possibly_overstretched` flag is set, as for every row of §7; with the actual width the ratio of 2026/021 Eq. (33) is 2^9.83 above 1 for both moduli. The estimate is for independent Gaussian (f, g) at TrapGen's width, not for the law after TrapGen's acceptance test (below).

### The trapdoor generator and condition (C2)

`v2/scripts/ntru_gs.py`; outputs in `v2/scripts/out/`.

- (C2) is σ′_{p′} ≥ γ_T·√q·η̄(8192) with η̄(8192) = 2.233017 and σ′_{p′} = `sigma_p_prime_deal`/√2.5 = 2^32 (2^32.5). The largest γ_T it admits is 1.266639 for both profiles.
- `ntru_gs.py replay` rebuilds the generator's SHAKE256 stream and table sampler. Its first candidate for P-R4096 is the basis of the recorded R-12 run (‖(f, g)‖ = 1.1687·√q, ‖T‖_GS = 1.1958·√q); for the N2000 modulus the first candidate has ‖T‖_GS = 1.1981·√q. Of the first 200 candidates of each stream, 177 and 185 are within 1.24·√q.
- Distribution over 2 × 20,000 candidates per modulus (`ntru_gs.py sample`, seeds 1 and 2, coefficients drawn as rounded normals): median 1.204·√q, 1 % quantile 1.170, 99 % quantile 1.30 to 1.32, largest 3.58.

  | bound on ‖T‖_GS / √q | within, P-R4096 modulus | within, N2000 modulus |
  |---|---|---|
  | 1.17 | 1.2 % | 1.2 % |
  | 1.2285 (= 1.17·1.05, the earlier acceptance rule) | 80.5 % | 80.1 % |
  | 1.24 (`NTRU_GS_BOUND`) | 88.5 % (35,398 of 40,000) | 88.1 % (35,245 of 40,000) |
  | 1.25 | 92.6 % | 92.5 % |
  | 1.2666 (the most (C2) admits) | 96.3 % | 96.2 % |

- NTRUSolve has no solution when the resultants of f and g share a prime. Both are even when f(1) and g(1) are even: one candidate in four (49 and 50 of the 200 replayed). A common odd prime needs a prime p ≡ 1 (mod 8192), the smallest being 40961; summing (1 − (1 − 1/p)^d)² over them gives 1.7 %. In 400 sampled candidates, 95 had both resultants even and 1 more shared an odd prime below 2^21 (`ntru_gs.py solvable`).
- So TrapGen with the rule "‖T‖_GS ≤ 1.24·√q, f a unit, NTRUSolve succeeds" keeps about 65 % of its candidates: 88.3 % pass the norm test and 73.7 % of those have coprime resultants.
- Wider secrets tighten the norm: at 1.19, 1.20 and 1.22 in place of 1.17 the share within 1.24·√q is 95.4 %, 97.0 % and 96.7 % (`out/ntru_gs_alpha*.txt`). Not adopted; it would change the width in the NTRU assumption.

### Decryption failure

`v2/scripts/decfail.py` (output `v2/scripts/out/decfail.txt`) replaces the extrapolated figure (root-mean-square noise times 13.93 plus 2^(ν_v − 1)) by a Chernoff bound on the laws the code samples from. For a key fixed independently of the encryption coins, with ‖z‖₂ ≤ `b_z()`, |c0|∞ ≤ M and ‖z3‖₂ ≤ (f·γ + 1.5·√(f+1))·σ_p′,deal·√d, the probability that an honestly made ciphertext decrypts wrongly is at most:

| | no assumption on the rounding errors | rounding errors independent and uniform (hypothesis (H) of the script) | largest slack γ with 2^-128 (no assumption / under (H)) |
|---|---|---|---|
| P-R4096, γ = 12.6 | 2^-159.9 | 2^-412.9 | 14.56 / 55.94 |
| P-R4096-N2000, γ = 12.6 | 2^-201.2 | 2^-346.4 | 17.64 / 37.90 |

The norm check alone gives no bound: a vector of norm `b_z()` concentrated in c0 or in z3 is multiplied by rounding errors of size 2^32 or 2^4 (2^1 at n = 2000). The statement and the steps of its proof are in the docstring of `decfail.py`; `decfail.py --selftest` checks the noise identity against a transcription of `kem_encrypt` and `kem_decaps_raw` at degree 32.

**Note added by the proof lane, 2026-12-22, after this section was written.** `Setup::b_z()` now is the triangle bound named above ((√2·l_p + c1)² in place of 2·l_p² + 2·l_p·c1 + c1²): b_z = 2^54.40 and 2^55.53. The rows in force are therefore the "triangle bound" variants of this section: MSIS 298.29 / 276.23 (P-R4096, 2·b_z = 2^55.40) and 289.89 / 267.47 (P-R4096-N2000, 2^56.53); decryption failure (A) 2^-142.5 and 2^-177.0. `docs/c1/v2/params.md` §7 carries them.

## 11. The small-committee profiles P-R4096-N4 and P-R4096-N7 (2026-12-22)

`crates/pqtr-c1/src/params.rs` as of commit `3e7d1e3`; derivation in `docs/c1/v2/params.md` §7.6. Same estimator, commit, runner and cost models as §10 (SageMath 10.9, `malb/lattice-estimator` at `6876cd0`, `rerun/est.py`). Instance list `rerun/specs/c1v2_small.json`, raw output `rerun/out/c1v2_small.jsonl`. Run on the Mac in a build slot.

Both profiles have P-R4096's modulus (q = 2305843009213554689), σ_r and trapdoor width, so the ciphertext and NTRU rows of §10's P-R4096 table are these profiles' rows as they stand; they were not run again. What differs:

| Instance | Parameters as passed | MATZOV min | MATZOV per attack (bits) | Core-SVP: usvp / dual-hybrid |
|---|---|---|---|---|
| N4 key RLWE | `LWE.Parameters(n=4096, q, Xs=Xe=D(3.14682459863248), m=4096)` | **245.88** (bdd) | usvp 246.94 (β=763), bdd 245.88 (β=758), bdd_hybrid 245.88, bdd_mitm_hybrid 585.73, dual 250.41, dual_hybrid 246.60, arora-gb ∞, bkw: error | 222.80 (β=763) / 221.63 (β=759) |
| N7 key RLWE | `LWE.Parameters(n=4096, q, Xs=Xe=D(3.146826648441102), m=4096)` | **245.88** (bdd) | identical to N4, attack by attack | 222.80 / 221.63 |
| N4 MSIS on [1 \| a \| b − β] at 2·b_z | `SIS.Parameters(n=4096, q, length_bound=3.699811538058865e16, m=12288, norm=2)` (2·b_z = 2^55.04) | **303.07** (SIS.lattice, β=963) | lattice 303.07 | 281.20 / — |
| N7 MSIS at 2·b_z | `length_bound=3.731562842893487e16` (2^55.05) | **302.79** (β=962) | lattice 302.79 | 280.90 / — |

Notes.
- σ₀ is (C4)'s value by construction in every profile, so the key instance is the same lattice problem to the sixth digit; the estimator gives the same figures as for P-R4096 (§10) to two decimals.
- `bkw` (coded BKW) stopped with `ValueError: Calling ceil() on infinity or NaN` in both runs; in §10 it is "n/a" for the same instance. It is far from the minimum wherever it runs (§10: 693.9 bits for the ciphertext instance).
- MSIS is 4.8 bits (MATZOV) above P-R4096's 298.29 because B_z is smaller: with f = 1 or 2 the masks' part of the key is small and B_z is dominated by the c₁ term.
