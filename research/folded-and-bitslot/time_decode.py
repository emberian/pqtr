"""Decoding times for a fixed list of cases, best of the repeats, one JSON line per case.
Run under `sage -python` for the lattice cases. Usage: sage -python time_decode.py [repeats]"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
import release_decode as rd
import run_folded


def main():
    repeats = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    cases = [("unpacked", dict(n=100, c=3, pattern="rank", param=8)),
             ("unpacked", dict(n=100, c=2, pattern="rank", param=12)),          # dimension 9: 5^9 candidates
             ("unpacked", dict(n=100, c=0, pattern="garbage", param=None)),
             ("unpacked", dict(n=2000, c=65, pattern="rank", param=9)),          # dimension 9 at n = 2000
             ("unpacked", dict(n=2000, c=9, pattern="garbage", param=None)),
             ("unpacked", dict(n=2000, c=9, pattern="rank", param=60)),
             ("packed", dict(n=100, ell=8, D=16, pattern="rank", param=1)),
             ("packed", dict(n=2000, ell=8, D=73, pattern="rank", param=9)),
             ("folded", dict(n=100, m=24, w=256, kind="garbage")),
             ("folded", dict(n=100, m=16, w=128, kind="second")),
             ("folded", dict(n=100, m=8, w=64, kind="garbage"))]
    for kind, kw in cases:
        recs = []
        for i in range(repeats):
            if kind == "unpacked":
                r = rd.run_case(seed=1 + i, verbose=False, **kw)
                recs.append((r["coset_seconds"], r["tag_seconds"], r["recovered"], r["dim"], r["method"]))
            elif kind == "packed":
                r = rd.run_packed(seed=1 + i, verbose=False, **kw)
                recs.append((r["coset_seconds"], r["tag_seconds"], r["recovered"], r["dim"], r["method"]))
            else:
                r = run_folded.run(seed=1 + i, **kw)
                recs.append((r["seconds_interpolate"] + r["seconds_solve"] + r["seconds_prune"], r["seconds_erasure"] + r["seconds_tag"],
                             r["recovered"], r["space_dim"], f"list {r['list']}"))
        print(json.dumps(dict(kind=kind, case=kw, first_step_seconds=min(x[0] for x in recs), second_step_seconds=min(x[1] for x in recs),
                              recovered=all(x[2] for x in recs), dimension=max(x[3] for x in recs), method=recs[0][4])), flush=True)


if __name__ == "__main__":
    main()
