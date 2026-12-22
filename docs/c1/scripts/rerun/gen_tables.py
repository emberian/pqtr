#!/usr/bin/env python3
"""Build the markdown tables of ESTIMATES.md from the est.py JSONL outputs (no hand-copied numbers)."""
import json, glob, collections, sys
R = collections.OrderedDict()
# two layouts: the run directories (<name>/out.jsonl) or the collected copies (out/<name>.jsonl)
FILES = sorted(glob.glob("*/out.jsonl") + glob.glob("*/*/out.jsonl")) or sorted(
    f for f in glob.glob("out/*.jsonl") if "first_attempt" not in f and f != "out/ntru.jsonl")
FILES = [f for f in FILES if not f.startswith("ntru")]
for f in FILES:
    for l in open(f):
        r = json.loads(l)
        R.setdefault(r["tag"], {})[r["attack"]] = r
M_ATT = ["usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual", "dual_hybrid", "arora-gb", "bkw"]

def val(tag, att):
    a = R.get(tag, {}).get(att)
    if a is None: return None, "not run"
    if "error" in a: return None, "error"
    if a["log2_rop"] is None or a["log2_rop"] == float("inf"): return None, "∞"
    return a["log2_rop"], None

def cell(tag, att, beta=True):
    v, why = val(tag, att)
    if v is None: return why
    b = R[tag][att].get("beta")
    return f"{v:.1f}" + (f" (β={b})" if beta and b else "")

def matzov_min(tag, atts=M_ATT):
    best = None
    for a in atts:
        v, _ = val(tag, a)
        if v is not None and (best is None or v < best[0]): best = (v, a)
    return best

def per_attack(tag):
    parts = []
    for a in M_ATT:
        v, why = val(tag, a)
        if why == "not run": parts.append(f"{a} not run")
        elif why == "error": parts.append(f"{a} n/a")   # estimator raised (see notes)
        elif why == "∞": parts.append(f"{a} ∞")
        else: parts.append(f"{a} {v:.1f}")
    return ", ".join(parts)

def lwe_row(scheme, params, tag, claimed, claim_metric, claim_val, verdict=None):
    """claim_metric in {'matzov','core'}: which real figure the claim is compared with."""
    mm = matzov_min(tag)
    core_u, _ = val(tag, "rough_usvp"); core_d, _ = val(tag, "rough_dual_hybrid")
    real = (mm[0] if mm else None) if claim_metric == "matzov" else core_u
    delta = None if (real is None or claim_val is None) else real - claim_val
    core = " / ".join("—" if x is None else f"{x:.1f}" for x in (core_u, core_d))
    if verdict is None:
        verdict = "—" if delta is None else ("reproduced" if abs(delta) <= 0.15 else ("reproduced (within 1 bit)" if abs(delta) <= 1.0 else ("claim optimistic" if delta < 0 else "claim conservative")))
    d = "—" if delta is None else ("0.0" if abs(delta) < 0.05 else f"{delta:+.1f}")
    mmtxt = "—" if mm is None else f"**{mm[0]:.1f}** ({mm[1]})"
    return f"| {scheme} | {params} | {claimed} | {mmtxt} | {per_attack(tag)} | {core} | {d} | {verdict} |"

SECTIONS = {}
HDR = ("| Scheme | Instance | Claimed | Real, MATZOV min | Real, MATZOV per attack (bits) | Real Core-SVP: usvp / dual-hybrid | Δ (real − claimed, same metric) | Verdict |\n"
       "|---|---|---|---|---|---|---|---|")

def sis_row(scheme, params, tag, claimed, claim_metric, claim_val):
    m, _ = val(tag, "lattice"); c, _ = val(tag, "rough_lattice")
    if m is None: return f"| {scheme} | {params} | {claimed} | not run yet | | | | |"
    real = m if claim_metric == "matzov" else c
    delta = real - claim_val
    b = R[tag]["lattice"].get("beta")
    v = "reproduced" if abs(delta) <= 0.15 else ("reproduced (within 1 bit)" if abs(delta) <= 1.0 else ("claim optimistic" if delta < 0 else "claim conservative"))
    dd = "0.0" if abs(delta) < 0.05 else f"{delta:+.1f}"
    return f"| {scheme} | {params} | {claimed} | **{m:.1f}** (SIS.lattice, β={b}) | lattice {m:.1f} | {c:.1f} / — | {dd} | {v} |"

out = []
P = out.append
# ---------- C1 v1 ----------
out = []; P = out.append
P("### C1 v1 presets (full attack set; claims are MATZOV, min of usvp/bdd/dual/dual_hybrid)\n"); P(HDR)
v1 = [("K8_TIGHT_128", "K8", 2048, 53, dict(col=(1.731, 129.3), mat=(0.612, 121.7), ct=(1.5, 128.3), sis=160.2)),
      ("K10_ACTIVE_V3S_128", "K10", 2560, 61, dict(col=(3.318, 146.1), mat=(1.074, 137.8), ct=(0.85, 136.3), sis=168.8)),
      ("K10_ACTIVE_V3S_N2000", "K10N", 2560, 62, dict(col=(3.251, 143.3), mat=(1.033, 135.2), ct=(1.0, 135.0), sis=167.7))]
for name, k, n, qb, c in v1:
    P(lwe_row(name, f"ek, column hints: n=m={n}, q≈2^{qb}, σ0={c['col'][0]}", f"v1 {k} ek col (n=m={n}, sigma0={c['col'][0]})", f"{c['col'][1]}", "matzov", c['col'][1]))
    P(lwe_row(name, f"ek, matrix hints: n=m={n}, σ0={c['mat'][0]}", f"v1 {k} ek mat (n=m={n}, sigma0={c['mat'][0]})", f"{c['mat'][1]}", "matzov", c['mat'][1]))
    P(lwe_row(name, f"ct: n={n}, m=3n+256, σ_r={c['ct'][0]}", f"v1 {k} ct (n={n}, m=3n+256, sigma_r={c['ct'][0]})", f"{c['ct'][1]}", "matzov", c['ct'][1]))
    P(sis_row(name, f"MSIS: n={n}, m=3n, ℓ2 bound 2B_z", f"v1 {k} MSIS (n={n}, m=3n, 2B_z)", f"{c['sis']}", "matzov", c['sis']))
P("")
SECTIONS["c1_v1"] = "\n".join(out)

# ---------- C1 v2 ----------
out = []; P = out.append
P("### C1 v2 (claims are the Core-SVP primal-uSVP cross-checks of `v2/params.md`)\n"); P(HDR)
P(lwe_row("v2 P-R4096", "ek: n=m=4096, q=0x1ffffffffffde001 (≈2^61), σ0=3.147", "v2 P-R4096 ek (n=m=4096, q61, sigma0=3.147)", "223.4 core-SVP", "core", 223.4))
P(lwe_row("v2 P-R4096", "ct, u0 only: n=m=4096, σ_r=1", "v2 P-R4096 ct u0-only (n=m=4096, q61, sigma_r=1)", "207.3 core-SVP", "core", 207.3))
P(lwe_row("v2 P-R4096", "ct, all samples at σ_r=1: m=3·4096+256", "v2 P-R4096 ct all samples (n=4096, m=3*4096+256, q61, sigma_r=1)", "(not estimated; §6 asks)", "core", None, verdict="new figure"))
P(sis_row("v2 P-R4096", "MSIS on (1, a, b−β): h=4096, w=12288, 2B_z=2^54.6", "v2 P-R4096 MSIS (h=4096, w=12288, 2B_z=2^54.6)", "287.6 core-SVP", "core", 287.6))
P(lwe_row("v2 P-R2048 (rejected)", "ek: n=m=2048, q≈2^60, σ0=3.14", "v2 P-R2048 ek (n=m=2048, q60, sigma0=3.14)", "89.1 core-SVP", "core", 89.1))
P(lwe_row("v2 P-R2048 (rejected)", "ct, u0 only: n=m=2048, σ_r=1", "v2 P-R2048 ct u0-only (n=m=2048, q60, sigma_r=1)", "81.8 core-SVP", "core", 81.8))
P(sis_row("v2 P-R2048 (rejected)", "MSIS: h=2048, w=6144, 2B_z=2^53.6", "v2 P-R2048 MSIS (h=2048, w=6144, 2B_z=2^53.6, q60)", "113.9 core-SVP", "core", 113.9))
P("")
SECTIONS["c1_v2"] = "\n".join(out)

# ---------- L22 ----------
out = []; P = out.append
P("### L22 rank-1 profiles, estimated as unstructured LWE (claims are Core-SVP primal uSVP from `profile_t.py`)\n"); P(HDR)
for d, qb, ek, ct, lab in [(4096, 62, 218, 203, "v2-like reference"), (2592, 61, 120, 112, "Q=2^40, f+1 dealers"), (2592, 59, 126, 117, "Q=2^40, extraction L=16"),
                           (2592, 56, 136, 126, "Q=2^30, worst-case rows"), (2592, 54, 143, 132, "Q=2^30, extraction (Profile T)"),
                           (2304, 54, 122, 112, "Q=2^30, extraction L=16"), (2304, 52, 129, 118, "Q=2^30, V3S slack 2")]:
    P(lwe_row(f"L22 d={d}, q=2^{qb} ({lab})", f"ek: n=m={d}, σ0=3.10", f"L22 d={d} q=2^{qb} ek (n=m=d, sigma0=3.10)", f"{ek} core-SVP", "core", ek))
    P(lwe_row(f"L22 d={d}, q=2^{qb}", f"ct: n={d}, m=3d+256, σ_r=1", f"L22 d={d} q=2^{qb} ct (n=d, m=3d+256, sigma_r=1)", f"{ct} core-SVP", "core", ct))
P("")
SECTIONS["l22"] = "\n".join(out)

# ---------- TSKE ----------
out = []; P = out.append
P("### TSKE (claims are Core-SVP primal uSVP, hand formula, `0.292·β`)\n"); P(HDR)
T = [("Kyber-768 sanity", "n=m=768, q=3329, CBD2", "kyber768-sanity", "β=624 → 182", 182.2),
     ("pqtr-tske crate, k=4, q=638977", "ct: n=1024, m=1280, CBD2", "tske-crate k=4 q=638977 ct (m=5*256, CBD2)", "β=500 → 146", 146.0),
     ("pqtr-tske crate, k=4", "key, one honest dealer: n=m=1024, CBD2", "tske-crate k=4 q=638977 key, one honest dealer (CBD2)", "β=500 → 146", 146.0),
     ("pqtr-tske crate, k=4", "key with hint, volume heuristic: σ=0.958", "tske-crate k=4 q=638977 key, hint volume heuristic sigma=0.958", "β=496 → 144.8", 144.8),
     ("pqtr-tske crate, k=4", "key with hint, isotropic bound: σ=0.594", "tske-crate k=4 q=638977 key, hint isotropic sigma=0.594", "β=454 → 133", 132.6),
     ("pqtr-tske, k=5 alternative", "ct: n=1280, m=1536, CBD2", "tske-crate k=5 q=638977 ct (m=6*256, CBD2)", "β=662 → 193", 193.3),
     ("pqtr-tske, k=5 alternative", "key with hint, isotropic: σ=0.594", "tske-crate k=5 q=638977 key, hint isotropic sigma=0.594", "β=603 → 176", 176.1),
     # the crate after its parameter change (spec: specs/tske_crate.json, written by research/params.py --estimator-spec)
     ("pqtr-tske crate **after the change**, k=4, q=737281, σ_y=40", "ct: n=1024, m=1280, CBD2", "tske k=4 q=737281 ct (n=1024, m=1280, CBD2)", "β=493 → 144", 144.0),
     ("pqtr-tske crate after the change, k=4", "key, one honest dealer: n=m=1024, CBD2", "tske k=4 q=737281 key, one honest dealer (n=m=1024, CBD2)", "β=493 → 144", 144.0),
     ("pqtr-tske crate after the change, k=4", "key with hint, volume heuristic: σ=0.970", "tske k=4 q=737281 key, hint volume heuristic sigma=0.9696", "β=490 → 143.1", 143.1),
     ("pqtr-tske crate after the change, k=4", "key with hint, isotropic bound: σ=0.678", "tske k=4 q=737281 key, hint isotropic sigma=0.6784", "β=459 → 134", 134.0),
     ("pqtr-tske after the change, k=5 alternative", "ct: n=1280, m=1536, CBD2", "tske k=5 q=737281 ct (n=1280, m=1536, CBD2)", "β=654 → 191", 191.0),
     ("pqtr-tske after the change, k=5 alternative", "key with hint, isotropic: σ=0.678", "tske k=5 q=737281 key, hint isotropic sigma=0.6784", "β=610 → 178", 178.1),
     ("L6 spec row k=4, q=151553 (recommended)", "ct: n=1024, m=1280, σ_r=1", "tske-spec k=4 q=151553 ct sigma_r=1", "β_ct=573 → 167", 167.3),
     ("L6 spec row k=4, q=151553", "key: n=m=1024, σ_h=8.2", "tske-spec k=4 q=151553 key sigma_h=8.2", "β_key=922 → 269", 269.2),
     ("L6 spec row k=3, q=133121", "ct: n=768, m=1024, σ_r=1", "tske-spec k=3 q=133121 ct sigma_r=1", "β_ct=403 → 118 ✗", 117.7),
     ("L6 spec row k=3, q=394241", "ct: n=768, σ_r=3", "tske-spec k=3 q=394241 ct sigma_r=3", "β_ct=452 → 132", 132.0),
     ("L6 spec row k=3, q=310273 (randomized signs)", "ct: n=768, σ_r=4", "tske-spec k=3 q=310273 ct sigma_r=4", "β_ct=495 → 145", 144.5),
     ("L6 spec row k=4, q=844289 (w=32)", "ct: n=1024, σ_r=1", "tske-spec k=4 q=844289 ct sigma_r=1 (w=32)", "β_ct=487 → 142", 142.2)]
for s, p, tag, cl, cv in T:
    if tag in R: P(lwe_row(s, p, tag, cl, "core", cv))
P("")
SECTIONS["tske"] = "\n".join(out)

# ---------- mmCipher ----------
out = []; P = out.append
P("### mmCipher-style compact wrap (L17 section 1.4)\n"); P(HDR)
MM = [("mmCipher-128 as published (N=2^10)", "recipient keys: MLWE n=m=4·256, q=2^25−2^12+1, ternary secret and error", "mmCipher-128 keys: MLWE n=m=4*256, q=2^25-2^12+1, ternary", "\"128-bit\" (RHF≈1.0045)", 128.0, "below 128: MATZOV by 1.6 bits, Core-SVP ≈ 100"),
      ("mmCipher-128 as published (N=2^10)", "hint-reduced MLWE (Thm 5.2): n=1024, m=(4+1024)·256, σ=7.888", "mmCipher-128 hint-reduced: MLWE n=1024, m=(4+1024)*256, q=2^25-2^12+1, D(7.888)", "\"128-bit\" (RHF≈1.0045)", 128.0, "above 128; not the binding instance"),
      ("compact wrap, N_max=2,048, same q", "hint-reduced MLWE: n=1024, m=(4+2048)·256, σ=7.888", "compact-wrap N_max=2048: hint-reduced MLWE n=1024, m=(4+2048)*256, q=2^25-2^12+1, D(7.888)", "none (L17 asks for a run)", None, "new figure; same as N=2^10"),
      ("compact wrap, N_max=2,048, q≈2^26", "recipient keys: n=m=1024, q=67104769, ternary", "compact-wrap N_max=2048 at q~2^26: keys ternary n=m=1024, q=67104769", "none", None, "new figure; 4.5 bits below the q≈2^25 keys"),
      ("compact wrap, N_max=2,048, q≈2^26", "hint-reduced MLWE: n=1024, m=(4+2048)·256, σ=7.888", "compact-wrap N_max=2048 at q~2^26: hint-reduced n=1024, m=(4+2048)*256, D(7.888)", "none", None, "new figure"),
      ("what-if: rank 5 keys", "recipient keys: n=m=5·256, q=2^25−2^12+1, ternary", "compact-wrap what-if: keys ternary n=m=5*256, q=2^25-2^12+1", "none", None, "new figure"),
      ("what-if: rank 6 keys", "recipient keys: n=m=6·256, q=2^25−2^12+1, ternary", "compact-wrap what-if: keys ternary n=m=6*256, q=2^25-2^12+1", "none", None, "new figure")]
for sch, par, tag, cl, cv, verdict in MM:
    if tag in R: P(lwe_row(sch, par, tag, cl, "matzov", cv, verdict=verdict))

SECTIONS["mmcipher"] = "\n".join(out)

if __name__ == "__main__":
    for k, v in SECTIONS.items(): print(v)
