"""Where the selection step of the release decoder stops working: the valid key in a coset s0 + W
of dimension w, for random W, by LLL and then BKZ (release_decode.KeyTag.select). The decoding part
is skipped: the difficulty of this step depends on w only (REPORT.md section 1.3).
Usage: sage -python lattice_boundary.py w1,w2,... [seeds] [RD_BKZ list through the environment]"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from gf import Q, mm, rref
from release_decode import KeyTag, make_key


def main():
    ws = [int(x) for x in sys.argv[1].split(",")]
    seeds = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    tags = {}
    for w in ws:
        for sd in range(seeds):
            rng = np.random.default_rng(1000 * w + sd)
            ek, s_hat = make_key(sd % 4)
            if ek not in tags:
                tags[ek] = KeyTag(ek)
            W, _ = rref(rng.integers(0, Q, (w, 768), dtype=np.int64))
            s0 = (s_hat + mm(rng.integers(0, Q, (1, w), dtype=np.int64), W)[0]) % Q
            t = time.time()
            got, how = tags[ek].select(s0, W, enum_limit=0, rng=np.random.default_rng(sd))
            rec = dict(w=w, seed=sd, recovered=bool(got is not None and np.array_equal(got, s_hat)),
                       seconds=round(time.time() - t, 2), **how)
            print(json.dumps(rec), flush=True)


if __name__ == "__main__":
    main()
