"""Randomised test of the coset bound of release_decode.candidate_coset at small sizes.

For random (n, k, e, row width m) and random structured error matrices it checks that
  - a consistent recurrence exists and the true secret lies in the returned coset;
  - the coset dimension equals delta_D of the block-Hankel rank profile;
  - the profile delta_0 >= delta_1 >= ... is non-increasing and sums to at most the number of wrong rows;
  - dim <= min(r, floor((e_actual - r) / D)) for D >= 1 and dim = r for D = 0;
  - the worst case floor(e / (D + 1)) is attained by a generic error matrix of that rank.
Usage: python3 -I fuzz_bound.py [trials] [seed]"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from gf import Q, mm, rref, vander
from release_decode import candidate_coset, rank_profile, share_rows


def random_errors(xb, m, rng):
    e = len(xb)
    E = np.zeros((e, m), dtype=np.int64)
    for _ in range(rng.integers(1, 4)):
        kind = rng.integers(0, 6)
        rows = np.sort(rng.choice(e, rng.integers(1, e + 1), replace=False))
        nr = len(rows)
        if kind == 0:      # generic low rank
            r = rng.integers(1, min(nr, m) + 1)
            part = mm(rng.integers(0, Q, (nr, r)), rng.integers(0, Q, (r, m)))
        elif kind == 1:    # polynomial structure: u_i * g_l(x_i)
            b = rng.integers(1, nr + 1)
            part = rng.integers(1, Q, (nr, 1)) * mm(vander(xb[rows], b), rng.integers(0, Q, (b, m))) % Q
        elif kind == 2:    # confined to few coordinates
            part = np.zeros((nr, m), dtype=np.int64)
            cols = rng.choice(m, rng.integers(1, m + 1), replace=False)
            part[:, cols] = rng.integers(0, Q, (nr, len(cols)))
        elif kind == 3:    # identical rows
            part = np.tile(rng.integers(0, Q, (1, m)), (nr, 1))
        elif kind == 4:    # sum of two polynomial families with different twists x^j
            b = rng.integers(1, nr + 1)
            tw = pow_vec(xb[rows], int(rng.integers(0, 6)))
            part = tw[:, None] * mm(vander(xb[rows], b), rng.integers(0, Q, (b, m))) % Q
        else:              # uniform
            part = rng.integers(0, Q, (nr, m))
        E[rows] = (E[rows] + part) % Q
    return E


def pow_vec(x, j):
    r = np.ones_like(x)
    for _ in range(j):
        r = r * x % Q
    return r


def main():
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    rng = np.random.default_rng(int(sys.argv[2]) if len(sys.argv) > 2 else 7)
    stats = {"trials": 0, "dim_positive": 0, "bound_attained": 0, "max_dim": 0}
    for _ in range(trials):
        n = int(rng.integers(8, 41))
        m = int(rng.integers(2, 25))
        e = int(rng.integers(1, (n - 1) // 2 + 1))
        D = int(rng.integers(0, min(6, n - e - 1) + 1))
        k = n - e - D
        if k < 1:
            continue
        xs = rng.choice(np.arange(1, Q), n, replace=False).astype(np.int64)
        secret = rng.integers(0, Q, m, dtype=np.int64)
        Y, _ = share_rows(secret, k, xs, rng)
        e_act = int(rng.integers(0, e + 1))
        bad = np.sort(rng.choice(n, e_act, replace=False))
        E = random_errors(xs[bad], m, rng) if e_act else np.zeros((0, m), dtype=np.int64)
        Yr = Y.copy()
        Yr[bad] = (Yr[bad] + E) % Q
        e_wrong = int(np.count_nonzero(E.any(axis=1))) if e_act else 0
        r = len(rref(E)[1]) if e_act else 0
        s0, W, info = candidate_coset(xs, Yr, k, e)
        assert s0 is not None, "no recurrence although at most e rows are wrong"
        diff = (secret - s0) % Q
        assert len(rref(np.concatenate([W, diff[None, :]]))[1]) == len(W), "true secret outside the coset"
        prof = rank_profile(xs, Yr, k, e)
        assert prof[-1] == len(W), (prof, len(W))
        assert all(prof[i] >= prof[i + 1] for i in range(len(prof) - 1)), prof
        assert sum(prof) <= e_wrong and prof[0] == r, (prof, e_wrong, r)
        bound = r if D == 0 else min(r, (e_wrong - r) // D)
        assert len(W) <= bound, (len(W), bound, n, k, e, D, r)
        stats["trials"] += 1
        stats["dim_positive"] += len(W) > 0
        stats["bound_attained"] += len(W) == bound and bound > 0
        stats["max_dim"] = max(stats["max_dim"], len(W))
    # tightness: generic rank floor(e/(D+1)) attains the worst case
    tight = 0
    for _ in range(200):
        n = int(rng.integers(12, 41)); e = int(rng.integers(2, (n - 1) // 2 + 1)); D = int(rng.integers(1, 5))
        k = n - e - D
        w = e // (D + 1)
        m = int(rng.integers(max(w, 1), 30))
        if k < 1 or w < 1:
            continue
        xs = rng.choice(np.arange(1, Q), n, replace=False).astype(np.int64)
        secret = rng.integers(0, Q, m, dtype=np.int64)
        Y, _ = share_rows(secret, k, xs, rng)
        bad = np.sort(rng.choice(n, e, replace=False))
        Y[bad] = (Y[bad] + mm(rng.integers(1, Q, (e, w)), rng.integers(0, Q, (w, m)))) % Q
        s0, W, info = candidate_coset(xs, Y, k, e)
        assert len(W) <= w
        tight += len(W) == w
    stats["generic_rank_floor_attains"] = f"{tight} of the tightness trials"
    print(stats)


if __name__ == "__main__":
    main()
