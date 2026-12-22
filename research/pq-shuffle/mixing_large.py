#!/usr/bin/env python3
"""Lower bounds on the conditional distance at real sizes: the exact law of
where one item, or an ordered pair of items, ends up, for a fixed public
sequence of matchings, at M up to 4096 (one item) and 1024 (pairs).

TV of a marginal is a lower bound on TV of the permutation. The ratio of
full to marginal rates at M <= 8 (mixing_exact.py) is how these are read.

Run: python3 mixing_large.py > mixing_large.out
"""

import math
import random

import numpy as np

from mixing_exact import family


def pair_index(matching, m):
    a = np.array([p[0] for p in matching])
    b = np.array([p[1] for p in matching])
    return a, b


def avg1(v, a, b):
    s = 0.5 * (v[a] + v[b])
    v = v.copy()
    v[a] = s
    v[b] = s
    return v


def single(m, layers, name, rng, item=0):
    v = np.zeros(m)
    v[item] = 1.0
    seq = family(name, m, rng)
    out = []
    for _ in range(layers):
        a, b = pair_index(next(seq), m)
        v = avg1(v, a, b)
        out.append(0.5 * float(np.abs(v - 1.0 / m).sum()))
    return out


def pair(m, layers, name, rng):
    """Joint law of the positions of items 0 and 1 (start at positions 0, 1)."""
    P = np.zeros((m, m))
    P[0, 1] = 1.0
    seq = family(name, m, rng)
    u = 1.0 / (m * (m - 1))
    off = ~np.eye(m, dtype=bool)
    out = []
    for _ in range(layers):
        a, b = pair_index(next(seq), m)
        inblock = P[a, b] + P[b, a]
        # independent coins on rows and columns
        s = 0.5 * (P[a, :] + P[b, :]); P[a, :] = s; P[b, :] = s
        s = 0.5 * (P[:, a] + P[:, b]); P[:, a] = s; P[:, b] = s
        # both items in one matched pair share one coin
        P[a, a] = 0.0; P[b, b] = 0.0
        P[a, b] = 0.5 * inblock; P[b, a] = 0.5 * inblock
        out.append(0.5 * float(np.abs(P[off] - u).sum()))
    return out


def bits(x):
    return float("inf") if x <= 1e-300 else -math.log2(x)


def first_below(series, target):
    for r, v in enumerate(series, 1):
        if v <= target:
            return r
    return None


def main():
    rng = random.Random(7)
    print("One item, M = 4096: -log2 TV of its position after r layers")
    names = ("random", "relabelled-butterfly", "butterfly")
    res = {k: single(4096, 120, k, rng) for k in names}
    print("  r   " + "".join(f"{k:>22}" for k in names))
    for r in (6, 12, 18, 24, 36, 48, 60, 80, 100, 120):
        print(f"  {r:<4}" + "".join(f"{bits(res[k][r-1]):>22.2f}" for k in names))
    print("  layers to 2^-40:", {k: first_below(v, 2**-40) for k, v in res.items()})
    print()
    for m in (256, 1024):
        print(f"Ordered pair of items, M = {m}: -log2 TV of their joint position")
        res = {k: pair(m, 140, k, rng) for k in names}
        print("  r   " + "".join(f"{k:>22}" for k in names))
        for r in (8, 16, 24, 32, 40, 50, 60, 70, 80, 100, 120, 140):
            print(f"  {r:<4}" + "".join(f"{bits(res[k][r-1]):>22.2f}" for k in names))
        print("  layers to 2^-20 / 2^-40:",
              {k: (first_below(v, 2**-20), first_below(v, 2**-40)) for k, v in res.items()})
        print()


if __name__ == "__main__":
    main()
