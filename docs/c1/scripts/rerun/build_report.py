#!/usr/bin/env python3
"""Assemble ESTIMATES.md from the raw outputs. Tables are generated; prose is here."""
import json, glob, math, sys
import gen_tables as g
import amber_table as at

import os
if os.path.isdir("amber_pinned"):   # run-directory layout
    ERR = {"pinned": "amber_pinned/job.err", "head": "amber_head/job.err"}
    LOG = {"pinned": "amber_pinned/job.log", "head": "amber_head/job.log"}
    NTRU_FILES = ("ntru/out.jsonl", "ntru2/out.jsonl")
else:                               # collected layout (rerun/out)
    ERR = {"pinned": "out/amber.real-d2bf9ca.stderr", "head": "out/amber.real-6876cd0.stderr"}
    LOG = {"pinned": "out/amber.real-d2bf9ca.stdout", "head": "out/amber.real-6876cd0.stdout"}
    NTRU_FILES = ("out/ntru.jsonl",)
amber = at.table(ERR)
amber_done = {k: len(at.parse(ERR[k])) for k in ("pinned", "head")}
amber_latex = {k: at.latex_rows(LOG[k]) for k in ("pinned", "head")}

# ---------- NTRU table ----------
ntru = {}
for f in NTRU_FILES:
    try:
        for l in open(f):
            r = json.loads(l); ntru.setdefault(r["tag"], {})[r["attack"]] = r
    except FileNotFoundError:
        pass
def ncell(r):
    if r is None: return "not finished"
    if "error" in r: return "error: " + r["error"][:40]
    if r["log2_rop"] is None: return "∞ (no solution with β ≤ 1754)"
    return f"2^{r['log2_rop']:.1f} (β={r.get('beta')})"
NT = ["| Instance | n | log2 q | σ = 1.17·√(q/2n) | 0.0058·σ²·n^2.484 / q (2026/021 Eq. 33: overstretched when < 1) | `NTRU.primal_usvp` | `NTRU.primal_dsd` (dense sublattice) |", "|---|---|---|---|---|---|---|"]
for tag, a in ntru.items():
    b = next(iter(a.values()))
    NT.append(f"| {tag} | {b['n']} | {b['log2_q']:.0f} | 2^{math.log2(b['sigma']):.1f} | 2^{b['log2_DvW_ratio_q_fatigue_over_q']:.1f} | {ncell(a.get('usvp'))} | {ncell(a.get('dsd'))} |")
NT = "\n".join(NT)

def _sizes(rows):
    out = []
    for r in rows:
        c = [x.strip() for x in r.split("&")]
        out.append(f"{c[15]} / {c[16]} bits, {int(c[17]):,} / {int(c[18][:c[18].index('$')] if '$' in c[18] else c[18]):,} B")
    return out
_s = {k: _sizes(v) for k, v in amber_latex.items()}
if _s["pinned"] and _s["pinned"] == _s["head"] and len(_s["head"]) == 4:
    amber_status = ("Both runs finished all eight instances. The four rows the script prints (κ_ek / κ_ct, |ek| / |ct|) are the same at both commits and equal Table 1: "
                    + "; ".join(_s["head"]) + ". The raw rows are in `rerun/out/amber.real-*.stdout`. Carbon reported rows 1 and 2 only.")
else:
    amber_status = f"Status of the two runs: {amber_done['pinned']} of 8 instances finished at `d2bf9ca`, {amber_done['head']} of 8 at `6876cd0`. Printed rows so far: {_s}."

_v2 = ntru.get("v2 P-R4096", {})
def _inf(r): return r is not None and "error" not in r and r["log2_rop"] is None
if _inf(_v2.get("usvp")) and _inf(_v2.get("dsd")):
    v2_ntru_short = "No NTRU attack (uSVP or dense sublattice) is found below the estimator's ceiling"
    v2_ntru_long = "NTRU: neither `primal_usvp` nor `primal_dsd` finds an attack below the estimator's ceiling."
elif _inf(_v2.get("usvp")) and _v2.get("dsd") is None:
    v2_ntru_short = "NTRU: no uSVP attack below the estimator's ceiling; the dense-sublattice estimate at n = 4096 did not finish in the time I gave it"
    v2_ntru_long = "NTRU: `primal_usvp` finds no attack below the estimator's ceiling; `primal_dsd` at n = 4096 did not finish (it returned infinity for all four v1 presets, which sit closer to the fatigue point)."
else:
    v2_ntru_short = "NTRU: see section 7"
    v2_ntru_long = "NTRU: see section 7."
# ---------- TSKE after its parameter change ----------
def _core(tag, att):
    v, _ = g.val(tag, att)
    return "not run" if v is None else f"{v:.1f}"
_new = [t for t in g.R if t.startswith("tske k=4 q=737281") and "SIS" not in t]
_low = [v for t in _new for v in (g.val(t, "rough_usvp")[0], g.val(t, "rough_dual_hybrid")[0])]
tske_new_low = "not run" if not _low or None in _low else f"{min(_low):.1f}"
tske_new_iso = _core("tske k=4 q=737281 key, hint isotropic sigma=0.6784", "rough_dual_hybrid")
tske_new_ct = _core("tske k=4 q=737281 ct (n=1024, m=1280, CBD2)", "rough_dual_hybrid")
tske_new_sis = _core("tske k=4 q=737281 key uniqueness, SIS (n=1024, m=2048, norm 2*B_x=24131)", "rough_lattice")

doc = f"""# Lattice-estimator figures, rerun on real SageMath

2026-12-21. Every "real" number below was produced by `malb/lattice-estimator` under SageMath 10.9 (`sage -python`, Python 3.14.3). Raw outputs, instance lists and the scripts are in `rerun/`; provenance of the two recovered scripts is in [`README.md`](README.md).

## Verdict per scheme

| Scheme | Verdict |
|---|---|
| 2026/021 Table 1 | **Reproduced.** The unmodified `amber_sec.py` on real Sage gives the paper's κ_ek / κ_ct at both estimator commits (§1). |
| C1 v1 presets | **Reproduced to the printed digit.** `c1_params.py` prints the same output under real Sage as under the fake one, and the full attack set finds nothing cheaper. The figures are MATZOV gate counts; in Core-SVP the presets are at 100–108 bits (ciphertext) and 102–119 bits (key, column-hint convention) (§2). |
| C1 v2 P-R4096 | **Core-SVP cross-checks confirmed within 0.6 bit.** In the estimator's MATZOV model: key 245.9, ciphertext 229.8, MSIS 308.7 bits. {v2_ntru_short} (§3, §7). |
| L22 rank-1 profiles (degree 2304 / 2592) | **Core-SVP figures confirmed within 0.5 bit, as unstructured LWE.** The estimator knows nothing about the ring; see the caveat in §8. |
| TSKE (`pqtr-tske`, L6 spec) | **Primal uSVP block sizes confirmed** (six exact, one off by one). The dual-hybrid attack, which the hand formula does not model, is 2.5–9 Core-SVP bits cheaper on the crate's and the recommended spec row's instances; the crate's conservative "isotropic hint" key bound falls to 127.2 (§5). The crate has since changed parameters (q = 737281, σ_y = 40); every instance of the new set is at {tske_new_low} Core-SVP bits or more with dual-hybrid counted (§5, rows "after the change"). |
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

{amber}

{amber_status}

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

{g.SECTIONS['c1_v1'].split(chr(10), 2)[2]}

Notes.
- The headline `ek_bitsec` of K8 (129.3) is the **column-by-column** hint convention (σ0 = 1.73). Under the simultaneous **matrix-hint** convention the same preset is at 121.7 bits MATZOV (σ0 = 0.61). `parameters.md` prints both; which one the proof needs is a proof question, not an estimator one.
- "128-bit" holds for these presets only in the MATZOV model. The Core-SVP column is the number comparable with ML-KEM's 118 / 182 / 256.
- `bkw` was not run to completion for K10 and K10N: the coded-BKW estimate had not returned after 20 minutes per instance, and I stopped it. Where it did run it is far from competitive (2^340–2^417 for K8, 2^371 for the 2026/021 instances).

## 3. C1 v2

Source of the claims: `docs/c1/v2/params.md` §2–3 (Core-SVP, primal uSVP, from `v2/scripts/v2.py` and `msis.py`). §6 of that file lists what must be rerun; this section is that rerun, except for the two items listed under "Not done".

{g.SECTIONS['c1_v2'].split(chr(10), 2)[2]}

Notes.
- q is the largest prime below 2^61 with q ≡ 1 mod 8192, `0x1ffffffffffde001`. v2 leaves the prime to the implementer; the estimate does not depend on the choice.
- **Ciphertext with all samples.** Giving the attacker all 3·4096 + 256 samples at the smallest width (σ_r = 1 instead of the larger rounding noise on u1, u2, v) changes nothing: the optimal attack uses fewer than 4096 samples. So the u0-only figure is the ciphertext figure.
- **Hybrid attacks at σ_r = 1**: `bdd_hybrid` 231.2, `bdd_mitm_hybrid` 534.1, `dual_hybrid` 229.8. Dual-hybrid is the cheapest attack on the ciphertext, by 1.4 bits (MATZOV) and 2.6 bits (Core-SVP) below primal.
- **P-R2048** stays rejected: 116.9 / 110.4 bits MATZOV, 88.5 / 81.5 Core-SVP.
- **NTRU**: §7.

## 4. L22 rank-1 profiles over 3-smooth degrees

Source of the claims: L22 `report.md` §3.4 and §5.1, `scripts/profile_t.py` (Core-SVP, primal uSVP, coarse model). Instances as that script builds them: key n = m = d with σ0 = 3.10; ciphertext n = d, m = 3d + 256, σ_r = 1; q = 2^log q.

{g.SECTIONS['l22'].split(chr(10), 2)[2]}

These are estimates of **unstructured** LWE in dimension d. Read §8 before using them. L22 gives no key-norm bound for these rows, so there is no MSIS figure.

## 5. TSKE

Source of the claims: `crates/pqtr-tske/research/params.py` and `params.out` (crate parameters: N = 256, K = 4, q = 638977, CBD_2), and the instantiation table in L6 `spec.md` §7. Both are hand Core-SVP formulas for primal uSVP.

{g.SECTIONS['tske'].split(chr(10), 2)[2]}

Notes.
- The hand formula is accurate: its block sizes β = 500, 496, 454, 662, 603, 573 equal those of `primal_usvp` under ADPS16, and 922 is off by one (923).
- **Dual-hybrid is cheaper than primal on every instance except the two k = 3 rows with σ_r = 3 and 4**, and the hand formula has no dual attack. For the crate (k = 4, q = 638977): 141.9 Core-SVP bits instead of 146.0 on the ciphertext and on the one-honest-dealer key.
- **With the conservative isotropic hint bound (σ = 0.594) the k = 4 key is at 127.2 Core-SVP bits**, below 128, and 151.7 in MATZOV. With the volume heuristic (σ = 0.958) it is 140.8.
- **Follow-up, 2026-12-21, by the lane that changed the crate.** `pqtr-tske` now uses q = 737281 = 45·2^14 + 1 and a projection mask of σ_y = 40 (was 638977 and 32); the reasons and the alternatives tried are in `docs/reports/pqtr-tske.md`. The rows "after the change" are that parameter set: instance list `rerun/specs/tske_crate.json` (written by `research/params.py --estimator-spec`), raw output `rerun/out/tske_crate.jsonl`. The key under the isotropic hint bound (σ = 0.678) is at {tske_new_iso} Core-SVP bits by dual-hybrid; the ciphertext and the one-honest-dealer key drop from 141.9 to {tske_new_ct} because q grew. The k = 5 rows of the new set were run with the two Core-SVP attacks only. The key-uniqueness SIS instance of the report's §3 (n = 1024, m = 2048, norm 2·B_x = 24131) costs {tske_new_sis} Core-SVP bits.
- The spec's quantum Core-SVP target (β ≥ 484 at 0.265·β) is met by primal uSVP on the crate ciphertext (β = 500). The dual-hybrid optimum has β = 486 with a guessing phase on top, so its quantum cost is not 0.265·486; I did not cost it quantumly.

## 6. mmCipher-style compact wraps (L17 §1.4)

Source: eprint 2025/1000 Table 3 and §5.3 (N = 2^10, ⌈log q⌉ = 25, d = 256, m = n = 4, ternary keys, σ0 = 15.9, σ1 = 368,459). L17 §1.4 asks for the same structure at N_max = 2,048 and expects q around 2^25–2^26. The paper sets its security level by root-Hermite factor ("around 1.0045" for 128-bit), on two instances: the recipients' key MLWE with ternary secrets, and the MLWE instance that Matrix Hint-MLWE reduces to (Theorem 5.2), with width σ = √2·√(ln(2d(m+n)(1+1/ε))/π) = 7.89 for ε = 2^-129 and (m + N)·d samples.

{g.SECTIONS['mmcipher'].split(chr(10), 2)[2]}

Notes.
- **The binding instance is the recipients' key MLWE, and it is at 126.4 bits (MATZOV), 99.9–101.3 bits (Core-SVP).** "128-bit" in mmCipher means RHF ≈ 1.0045 (β ≈ 340), which is below ML-KEM-512's Core-SVP level of 118.
- Doubling N to 2,048 does not change the hint-reduced instance (more samples do not help the attacker here). It changes σ1 (× √2) and hence correctness and possibly q. If q has to go to 2^26, the key MLWE drops further (row above).
- I did not redo the correctness bound for N_max = 2,048, so q for that mode is still undetermined. `bkw` was not run for these instances.
- **Rank 5 keys at the same q reach 133.3 Core-SVP bits** (158.9 MATZOV); rank 6 gives 167.9. So a compact-wrap mode at 128 Core-SVP bits needs m = n = 5, which makes keys and ct0 a quarter larger and changes the hint bound B and the correctness bound. I did not redo those.

## 7. NTRU: Falcon-type trapdoor keys at large q

`parameters.md` §2.3 (v1) and `v2/params.md` §3, §6 ask whether the identity trapdoors, with secrets of width 1.17·√(q/2n), are overstretched. `NTRU.primal_dsd` is the estimator's dense-sublattice attack, the one that exploits overstretching. Default models (MATZOV, GSA).

{NT}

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
3. **`docs/c1/v2/params.md`, header and §6** ("The lattice estimator could not be run here"). It now has been: key 245.9 / ciphertext 229.8 / MSIS 308.7 bits MATZOV; 222.8 / 207.3 / 287.0 Core-SVP (primal), 221.6 / 204.7 with dual-hybrid; {v2_ntru_long} The stated cross-checks 223.4 and 287.6 are 0.6 bit above the estimator's 222.8 and 287.0.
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
"""
out = sys.argv[1] if len(sys.argv) > 1 else "ESTIMATES.preview.md"
open(out, "w").write(doc)
print("wrote", out, len(doc))
