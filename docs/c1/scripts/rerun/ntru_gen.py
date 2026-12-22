"""NTRU estimate for the Falcon-type trapdoor generator of C1 v2 (test R-12, `ntru_trapdoor` in
crates/pqtr-c1/src/tests/numeric.rs): f and g have independent coefficients from D_{Z, sigma} with
sigma = alpha * sqrt(q / (2 n)), alpha = 1.17.

usage: sage -python ntru_gen.py <out.jsonl> <tag> <n> <q> [alpha]     (LATTICE_ESTIMATOR = estimator checkout)

Attacks, as in ntru_check.py (default models RC.MATZOV, GSA shape): NTRU.primal_usvp and NTRU.primal_dsd
(dense sublattice discovery, the attack on overstretched NTRU); then both under RC.ADPS16 (Core-SVP)."""
import sys, math, json, time, os
sys.path.insert(0, os.environ["LATTICE_ESTIMATOR"])
from functools import partial
from estimator import NTRU, ND, RC
from estimator.conf import ntru_fatigue_lb, max_beta
from sage.all import log, oo
out = open(sys.argv[1], "a")
tag, n, q = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
alpha = float(sys.argv[5]) if len(sys.argv) > 5 else 1.17
s = alpha * math.sqrt(q / (2 * n))
p = NTRU.Parameters(n=n, q=q, Xs=ND.DiscreteGaussian(s), Xe=ND.DiscreteGaussian(s))
dvw = 0.0058 * s * s * n ** 2.484 / q   # 2026/021 Eq. (33): overstretched when below 1
base = {"tag": tag, "n": n, "q": q, "log2_q": round(math.log2(q), 4), "alpha": alpha, "sigma": s, "params": repr(p),
        "possibly_overstretched_flag": bool(p.possibly_overstretched),
        "log2_estimator_fatigue_lb": round(math.log2(ntru_fatigue_lb(n)), 2),
        "log2_DvW_ratio_q_fatigue_over_q": round(math.log2(dvw), 2), "max_beta": max_beta}
attacks = (("usvp", NTRU.primal_usvp), ("rough_usvp", partial(NTRU.primal_usvp, red_cost_model=RC.ADPS16)),
           ("dsd", NTRU.primal_dsd), ("rough_dsd", partial(NTRU.primal_dsd, red_cost_model=RC.ADPS16)))
for name, f in attacks:
    t = time.time(); rec = dict(base, attack=name)
    try:
        r = f(p)
        rec["log2_rop"] = None if r["rop"] == oo else round(float(log(r["rop"], 2)), 2)
        for k in ("beta", "d"):
            if k in r: rec[k] = int(r[k])
    except Exception as e:
        rec["error"] = f"{type(e).__name__}: {e}"
    rec["seconds"] = round(time.time() - t, 1)
    out.write(json.dumps(rec) + "\n"); out.flush(); print(rec, flush=True)
