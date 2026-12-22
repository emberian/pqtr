"""Experiments for release decoder (a), unpacked and packed (interleaved). Run under `sage -python`
so that the lattice step is available.
Usage: sage -python run_release.py n100 | n2000 [c,c,...] | absent | packed100 [l:D,...] | packed2000 [l:D,...] > out/release_<name>.jsonl"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from release_decode import run_case, run_packed

def sweep(cases, fn=run_case):
    """One JSON record per line on standard output."""
    for kw in cases:
        print(json.dumps(fn(verbose=False, **kw)), flush=True)


def patterns(e, D, structured=True):
    w = e // (D + 1)
    ps = [("garbage", None), ("frame", None), ("frame_other", None), ("frame_rank1", None), ("frame_other_rank1", None),
          ("mixed", None), ("rank", 1), ("poly", max(1, e - D - 2))]
    if w >= 1:
        ps += [("rank", w), ("coords", w)]
        if structured:
            ps += [("short_s", w), ("vanish", w), ("split", w)]
    if w >= 2:
        ps += [("rank", w + 1), ("rank", max(1, w - 1))]
    return ps


which = sys.argv[1]
if which == "n100":
    sweep([dict(n=100, c=c, pattern=p, param=a, seed=sd)
                  for c in (0, 1, 2, 3, 5, 10, 16, 32, 33) for p, a in patterns(33, c) for sd in (1, 2, 3)])
elif which == "n2000":
    # n = 3f + 2: degree 2f - c leaves D = n - f - (2f - c + 1) = c + 1 spare shares; bounds 60, 9, 5, 3, 1, 0, 95
    sweep([dict(n=2000, c=c, pattern=p, param=a, seed=sd)
           for c in ([int(v) for v in sys.argv[2].split(",")] if len(sys.argv) > 2 else (9, 65, 110, 221, 664, 665, 5))
           for p, a in patterns(666, c + 1) for sd in ((1, 2) if p in ("rank", "short_s", "vanish", "split") else (1,))])
elif which == "absent":
    # (i) the silent validators are among the f faulty ones: e = f - absent wrong shares remain
    cases = [dict(n=100, c=3, pattern=p, param=a, seed=sd, absent=ab)
             for ab in (5, 17, 33) for p, a in patterns(33 - ab, 3, structured=False) if 33 - ab > 0 for sd in (1, 2)]
    cases += [dict(n=100, c=3, pattern="garbage", param=None, seed=1, absent=33, e=0)]
    # (ii) the silent validators are honest: all f wrong shares are present, the slack shrinks to c - absent
    cases += [dict(n=100, c=10, pattern=p, param=a, seed=sd, absent=ab, e=33)
              for ab in (0, 5, 9, 10) for p, a in (("garbage", None), ("frame_rank1", None), ("rank", 33 // (10 - ab + 1)), ("short_s", 33 // (10 - ab + 1)))
              for sd in (1, 2)]
    sweep(cases)
elif which == "packed100":
    cases = []
    layouts = ((2, 8), (3, 10), (4, 16), (8, 16), (4, 6), (8, 3), (16, 5), (24, 6), (32, 10))
    if len(sys.argv) > 2:                           # "16:5,24:6": a subset
        layouts = [tuple(int(v) for v in p.split(":")) for p in sys.argv[2].split(",")]
    for ell, D in layouts:
        w = 33 // (D + 1)
        for p, a in (("garbage", None), ("rank", 1), ("rank", w), ("rank", w + 1), ("mixed", None), ("frame_other_rank1", None)):
            for sd in (1, 2):
                cases.append(dict(n=100, ell=ell, D=D, pattern=p, param=a, seed=sd))
    sweep(cases, fn=run_packed)
elif which == "packed2000":
    cases = []
    layouts = ((8, 73), (8, 333), (16, 133), (32, 332), (32, 221), (64, 665))
    if len(sys.argv) > 2:
        layouts = [tuple(int(v) for v in p.split(":")) for p in sys.argv[2].split(",")]
    for ell, D in layouts:
        w = 666 // (D + 1)
        for p, a in (("garbage", None), ("rank", 1), ("rank", w), ("rank", w + 1), ("mixed", None)):
            cases.append(dict(n=2000, ell=ell, D=D, pattern=p, param=a, seed=1))
    sweep(cases, fn=run_packed)
