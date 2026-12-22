#!/usr/bin/env python3
"""Summarise est.py outputs: one row per instance."""
import json, glob, sys, collections
files = sys.argv[1:] or sorted(glob.glob("*/out.jsonl") + glob.glob("*/*/out.jsonl"))
MATZOV = ["usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual", "dual_hybrid", "arora-gb", "bkw", "lattice", "dsd"]
ROUGH = ["rough_usvp", "rough_dual_hybrid", "rough_lattice", "rough_dsd"]
for f in files:
    by = collections.OrderedDict()
    for l in open(f):
        r = json.loads(l)
        by.setdefault(r["tag"], {})[r["attack"]] = r
    print("##", f)
    for tag, a in by.items():
        def fmt(k):
            if k not in a: return f"{k}=…"
            r = a[k]
            if "error" in r: return f"{k}=ERR({r['error'][:40]})"
            if r["log2_rop"] is None: return f"{k}=inf"
            extra = f"[β={r['beta']}" + (f",ζ={r['zeta']}" if r.get("zeta") else "") + "]" if "beta" in r else ""
            return f"{k}={r['log2_rop']:.1f}{extra}"
        fin = {k: a[k]["log2_rop"] for k in MATZOV if k in a and a[k].get("log2_rop") is not None}
        best = min(fin, key=fin.get) if fin else None
        pending = [k for k in MATZOV[:8] if k not in a] if a and next(iter(a.values()))["kind"] == "lwe" else []
        print(f"- {tag}\n    MATZOV min = {fin[best]:.1f} ({best})" + (f"  [pending: {','.join(pending)}]" if pending else "") if best else f"- {tag}\n    no finite MATZOV result yet")
        print("    " + "  ".join(fmt(k) for k in MATZOV if k in a))
        print("    core-SVP: " + "  ".join(fmt(k) for k in ROUGH if k in a))
