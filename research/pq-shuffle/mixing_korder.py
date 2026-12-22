#!/usr/bin/env python3
"""Exact law of where k chosen items end up (k-wise marginal), for a fixed
public sequence of matchings, at M up to 128. Shows how the rate and the
burn-in depend on the order k; k = M is the full permutation.

Run: python3 mixing_korder.py > mixing_korder.out
"""

import itertools
import math
import random

import numpy as np

from mixing_exact import family


def korder(m, k, layers, name, rng):
    shape = (m,) * k
    size = m ** k
    # all ordered k-tuples of distinct positions, as coordinates
    coords = np.array(np.unravel_index(np.arange(size), shape)).T
    distinct = np.ones(size, bool)
    for i in range(k):
        for j in range(i + 1, k):
            distinct &= coords[:, i] != coords[:, j]
    states = coords[distinct]
    flat = np.ravel_multi_index(states.T, shape)
    pos_of = -np.ones(size, np.int64)
    pos_of[flat] = np.arange(len(states))
    P = np.zeros(len(states))
    P[pos_of[np.ravel_multi_index(tuple(range(k)), shape)]] = 1.0
    u = 1.0 / len(states)
    seq = family(name, m, rng)
    out = []
    coin_vectors = list(itertools.product((0, 1), repeat=k))
    for _ in range(layers):
        mt = next(seq)
        partner = np.empty(m, np.int64)
        pid = np.empty(m, np.int64)
        for t, (a, b) in enumerate(mt):
            partner[a], partner[b] = b, a
            pid[a] = pid[b] = t
        ids = pid[states]                       # (S, k)
        npairs = np.array([len(set(r)) for r in ids.tolist()]) if k > 1 else np.ones(len(states), int)
        w = P * 2.0 ** (-npairs)
        newP = np.zeros_like(P)
        for c in coin_vectors:
            ok = np.ones(len(states), bool)
            for i in range(k):
                for j in range(i + 1, k):
                    same = ids[:, i] == ids[:, j]
                    ok &= ~same | (c[i] == c[j])
            dest = states.copy()
            for i in range(k):
                if c[i]:
                    dest[:, i] = partner[states[:, i]]
            idx = pos_of[np.ravel_multi_index(dest[ok].T, shape)]
            np.add.at(newP, idx, w[ok])
        P = newP
        out.append(0.5 * float(np.abs(P - u).sum()))
    return out


def bits(x):
    return float("inf") if x <= 1e-300 else -math.log2(x)


def first_below(series, target):
    for r, v in enumerate(series, 1):
        if v <= target:
            return r
    return None


def main():
    rng = random.Random(11)
    for m, ks, layers in ((32, (1, 2, 3, 4), 70), (128, (2, 3), 70)):
        for name in ("relabelled-butterfly", "random"):
            print(f"M = {m}, {name}: -log2 TV of the k-item marginal")
            res = {k: korder(m, k, layers, name, rng) for k in ks}
            print("  r   " + "".join(f"{'k=%d' % k:>10}" for k in ks))
            for r in (5, 10, 15, 20, 25, 30, 40, 50, 60, 70):
                if r <= layers:
                    print(f"  {r:<4}" + "".join(f"{bits(res[k][r-1]):>10.2f}" for k in ks))
            print("  layers to 2^-20 / 2^-30:",
                  {k: (first_below(v, 2**-20), first_below(v, 2**-30)) for k, v in res.items()})
            print(flush=True)


if __name__ == "__main__":
    main()
