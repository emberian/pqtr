"""NTRU checks with the real estimator, default models (RC.MATZOV, GSA shape): primal_usvp and primal_dsd
(dense sublattice discovery, the overstretched-NTRU attack) for Falcon-type secrets sigma = 1.17*sqrt(q/(2n))."""
import sys, math, json, time, traceback
import os
sys.path.insert(0, os.environ["LATTICE_ESTIMATOR"])  # path of a malb/lattice-estimator checkout
from estimator import NTRU, ND
from estimator.conf import ntru_fatigue_lb, max_beta
from sage.all import log, oo
insts = [("v1 K8 kd=2048", 2048, 9007199254614017), ("v1 K9 kd=2304", 2304, 72057594037641217),
         ("v1 K10 kd=2560", 2560, 2305843009213616129), ("v1 K10N kd=2560", 2560, 4611686018427322369),
         ("v2 P-R4096", 4096, 2305843009213554689), ("2026/021 d=2048 q=2^50", 2048, 2**50),
         ("L22 d=2592 q=2^54", 2592, 2**54), ("L22 d=2304 q=2^52", 2304, 2**52)]
out = open("out.jsonl", "a")
for tag, n, q in insts:
    s = 1.17 * math.sqrt(q / (2 * n))
    p = NTRU.Parameters(n=n, q=q, Xs=ND.DiscreteGaussian(s), Xe=ND.DiscreteGaussian(s))
    # Ducas-van Woerden fatigue point as quoted in 2026/021 Eq. (33): overstretched when 0.0058*sigma^2*n^2.484/q < 1
    dvw = 0.0058 * s * s * n ** 2.484 / q
    base = {"tag": tag, "n": n, "log2_q": round(math.log2(q), 2), "sigma": s, "possibly_overstretched_flag": bool(p.possibly_overstretched),
            "log2_estimator_fatigue_lb": round(math.log2(ntru_fatigue_lb(n)), 2), "log2_DvW_ratio_q_fatigue_over_q": round(math.log2(dvw), 2), "max_beta": max_beta}
    for name, f in (("usvp", NTRU.primal_usvp), ("dsd", NTRU.primal_dsd)):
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
