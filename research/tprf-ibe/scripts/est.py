#!/usr/bin/env sage -python
"""Generic runner for malb/lattice-estimator under real SageMath.

usage: sage -python est.py <spec.json> <out.jsonl> [estimator-checkout]

spec.json: list of instances
  {"tag": str, "kind": "lwe"|"sis"|"ntru", "n": int, "q": int, "m": int,
   "Xs": ["D", sigma] | ["CBD", eta] | ["T"] | ["U", a, b], "Xe": ...,      (lwe, ntru)
   "length_bound": float, "norm": 2,                                       (sis)
   "attacks": optional list restricting the attacks}

For LWE it runs the same attack set as estimator.LWE.estimate (arora-gb, bkw, usvp, bdd, bdd_hybrid,
bdd_mitm_hybrid, dual, dual_hybrid; default cost model RC.MATZOV, shape GSA) and the two attacks of
LWE.estimate.rough (usvp and dual_hybrid under RC.ADPS16 = Core-SVP 0.292*beta), one attack at a time
so that a time limit leaves partial results. One JSON line per attack is appended to out.jsonl.
"""
import sys, json, time
from functools import partial
import os
EST = sys.argv[3] if len(sys.argv) > 3 else os.environ["LATTICE_ESTIMATOR"]  # path of a malb/lattice-estimator checkout
sys.path.insert(0, EST)
import sage.all
from sage.all import log, oo
import estimator
from estimator import LWE, SIS, NTRU, ND, RC
from estimator.lwe_guess import guess_composition
from estimator.gb import arora_gb
from estimator.lwe_bkw import coded_bkw

def dist(spec):
    k = spec[0]
    if k == "D":
        return ND.DiscreteGaussian(spec[1])
    if k == "CBD":
        return ND.CenteredBinomial(spec[1])
    if k == "T":
        return ND.Uniform(-1, 1)
    if k == "U":
        return ND.Uniform(spec[1], spec[2])
    raise ValueError(spec)

def lwe_attacks():
    a = {}
    a["usvp"] = partial(LWE.primal_usvp, red_cost_model=RC.MATZOV, red_shape_model="gsa")
    a["bdd"] = partial(LWE.primal_bdd, red_cost_model=RC.MATZOV, red_shape_model="gsa")
    a["dual"] = partial(LWE.dual, red_cost_model=RC.MATZOV)
    a["rough_usvp"] = partial(LWE.primal_usvp, red_cost_model=RC.ADPS16, red_shape_model="gsa")
    a["arora-gb"] = guess_composition(arora_gb)
    a["bkw"] = coded_bkw
    a["dual_hybrid"] = partial(LWE.dual_hybrid, red_cost_model=RC.MATZOV)
    a["rough_dual_hybrid"] = partial(LWE.dual_hybrid, red_cost_model=RC.ADPS16)
    a["bdd_hybrid"] = partial(LWE.primal_hybrid, mitm=False, babai=False, red_cost_model=RC.MATZOV, red_shape_model="gsa")
    a["bdd_mitm_hybrid"] = partial(LWE.primal_hybrid, mitm=True, babai=True, red_cost_model=RC.MATZOV, red_shape_model="gsa")
    return a

def sis_attacks(p):
    a = {}
    a["lattice"] = partial(SIS.lattice, red_cost_model=RC.MATZOV)
    a["rough_lattice"] = partial(SIS.lattice, red_cost_model=RC.ADPS16)
    return a

def ntru_attacks():
    a = {}
    a["usvp"] = partial(NTRU.primal_usvp, red_cost_model=RC.MATZOV, red_shape_model="zgsa")
    a["dsd"] = partial(NTRU.primal_dsd, red_cost_model=RC.MATZOV, red_shape_model="zgsa")
    a["bdd"] = partial(NTRU.primal_bdd, red_cost_model=RC.MATZOV, red_shape_model="zgsa")
    a["rough_usvp"] = partial(NTRU.primal_usvp, red_cost_model=RC.ADPS16, red_shape_model="zgsa")
    a["rough_dsd"] = partial(NTRU.primal_dsd, red_cost_model=RC.ADPS16, red_shape_model="zgsa")
    a["bdd_hybrid"] = partial(NTRU.primal_hybrid, mitm=False, babai=False, red_cost_model=RC.MATZOV, red_shape_model="zgsa")
    return a

def main():
    spec = json.load(open(sys.argv[1]))
    out = open(sys.argv[2], "a")
    print("sage.all:", sage.all.__file__, "| estimator:", estimator.__file__, file=sys.stderr, flush=True)
    for inst in spec:
        kind = inst["kind"]
        if kind == "lwe":
            p = LWE.Parameters(n=inst["n"], q=inst["q"], Xs=dist(inst["Xs"]), Xe=dist(inst["Xe"]), m=inst["m"], tag=inst["tag"]).normalize()
            attacks = lwe_attacks()
        elif kind == "sis":
            p = SIS.Parameters(n=inst["n"], q=inst["q"], length_bound=inst["length_bound"], m=inst["m"], norm=inst.get("norm", 2), tag=inst["tag"])
            attacks = sis_attacks(p)
        elif kind == "ntru":
            p = NTRU.Parameters(n=inst["n"], q=inst["q"], Xs=dist(inst["Xs"]), Xe=dist(inst["Xe"]), m=inst.get("m", inst["n"]), tag=inst["tag"])
            attacks = ntru_attacks()
        else:
            raise ValueError(kind)
        if "attacks" in inst:
            attacks = {k: v for k, v in attacks.items() if k in inst["attacks"]}
        for name, f in attacks.items():
            t = time.time()
            rec = {"tag": inst["tag"], "kind": kind, "attack": name, "params": repr(p)}
            try:
                r = f(p)
                rop = r["rop"]
                rec["log2_rop"] = None if rop == oo else round(float(log(rop, 2)), 2)
                for key in ("beta", "d", "zeta", "eta", "m", "t", "p", "beta_", "h1"):
                    if key in r:
                        try:
                            rec[key] = int(r[key])
                        except Exception:
                            rec[key] = str(r[key])
                for key in ("red", "svp", "guess", "mem", "prob", "repetitions"):
                    if key in r:
                        try:
                            rec["log2_" + key] = round(float(log(r[key], 2)), 2)
                        except Exception:
                            pass
            except Exception as e:
                rec["error"] = f"{type(e).__name__}: {e}"
            rec["seconds"] = round(time.time() - t, 1)
            out.write(json.dumps(rec) + "\n"); out.flush()
            print(json.dumps(rec), file=sys.stderr, flush=True)

if __name__ == "__main__":
    main()
