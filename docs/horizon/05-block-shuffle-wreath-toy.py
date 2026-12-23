#!/usr/bin/env python3
"""Toy evidence for Lemma W of 05-block-shuffle.md (section 7).

Blocks of 4 permuted by the dihedral group W = S_2 wr S_2 (order 8, three coins) against blocks
permuted by all of S_4 and against switches.  The number of W^m-invariants in rho_lam is the
coefficient of s_lam in (h_2[h_2])^m, and h_2[h_2] = s_4 + s_22 = h_4 + h_2^2 - h_3 h_1, so it is a
signed sum of Kostka numbers.  Prints the expected chi^2 after R layers on uniform public partitions
for the three block laws, and the largest ratio of invariants to those of S_4 by j = M - lam_1.

Run: python3 -I 05-block-shuffle-wreath-toy.py > 05-block-shuffle-wreath-toy.out
"""
import importlib.util
import math
import os
import sys
from fractions import Fraction

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ex", os.path.join(here, "05-block-shuffle-exact.py"))
ex = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ex)

def kostka(M, content):
    cur = {(): 1}
    for c in content:
        nxt = {}
        for lam, k in cur.items():
            for mu in ex.add_strips(lam, c):
                nxt[mu] = nxt.get(mu, 0) + k
        cur = nxt
    return cur

def wreath_dims(m):
    M = 4 * m
    tot = {}
    for a in range(m + 1):
        for b in range(m - a + 1):
            c = m - a - b
            coef = math.factorial(m) // (math.factorial(a) * math.factorial(b) * math.factorial(c)) * (-1) ** c
            K = kostka(M, [4] * a + [2] * (2 * b) + [3] * c + [1] * c)
            for lam, k in K.items():
                tot[lam] = tot.get(lam, 0) + coef * k
    return tot

for m in (2, 3, 4, 5, 6, 7):
    M = 4 * m
    W = wreath_dims(m)
    K4 = ex.kostka_rect(M, 4)
    K2 = ex.kostka_rect(M, 2)
    assert all(v >= 0 for v in W.values())
    worst = {}
    for lam in ex.partitions(M):
        w, k4, k2 = W.get(lam, 0), K4.get(lam, 0), K2.get(lam, 0)
        assert k4 <= w <= k2, lam
        j = M - lam[0]
        if 1 <= j <= 6 and k4 > 0:
            r = Fraction(w, k4)
            if j not in worst or r > worst[j][0]:
                worst[j] = (r, lam)
    # chi2 sums for R layers
    line = []
    for R in (4, 8):
        sW = sum(Fraction(W.get(l, 0), ex.dim(l)) ** R * ex.dim(l) ** 2 for l in ex.partitions(M) if l != (M,))
        s4 = sum(Fraction(K4.get(l, 0), ex.dim(l)) ** R * ex.dim(l) ** 2 for l in ex.partitions(M) if l != (M,))
        s2 = sum(Fraction(K2.get(l, 0), ex.dim(l)) ** R * ex.dim(l) ** 2 for l in ex.partitions(M) if l != (M,))
        line.append(f"R={R}: log2 chi2 wreath {math.log2(sW):.2f}, S_4 {math.log2(s4):.2f}, S_2 {math.log2(s2):.2f}")
    print(f"m = {m}, M = {M}: " + "; ".join(line))
    print("   max over shapes of dim(W-inv)/K_(4^m) by j: " + ", ".join(f"j={j}: {float(r):.3f} at {lam}" for j, (r, lam) in sorted(worst.items())))
    sys.stdout.flush()
