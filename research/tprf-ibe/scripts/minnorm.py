"""Smallest real reconstruction vector at 0 for degree-f Shamir, using ALL available honest points.

Lower bound on the amplification ||mu||_2 of any (integer or real) linear combination
sum_i mu_i y_i = P(0) valid for every degree-<=f polynomial P, when the adversary has withheld
the points 1..f (static corruption of the validators nearest the secret's point 0) and the
combiner may use every point f+1..n.  Exact rational arithmetic (min-norm solution of
V mu = e0, V the (f+1) x m Vandermonde).  Also: points placed symmetrically around 0
(alpha in {-n/2..n/2}\{0}) with the adversary withholding the f points nearest 0.
usage: python3 -I minnorm.py
"""
import math, sys
from fractions import Fraction

def solve(A, b):
    # Gaussian elimination over Q, square system
    n = len(A)
    M = [row[:] + [b[i]] for i, row in enumerate(A)]
    for c in range(n):
        p = next(r for r in range(c, n) if M[r][c] != 0)
        M[c], M[p] = M[p], M[c]
        inv = 1 / M[c][c]
        M[c] = [x * inv for x in M[c]]
        for r in range(n):
            if r != c and M[r][c] != 0:
                fct = M[r][c]
                M[r] = [x - fct * y for x, y in zip(M[r], M[c])]
    return [M[r][n] for r in range(n)]

def minnorm(points, f):
    V = [[Fraction(a) ** j for a in points] for j in range(f + 1)]
    G = [[sum(V[i][k] * V[j][k] for k in range(len(points))) for j in range(f + 1)] for i in range(f + 1)]
    e0 = [Fraction(1)] + [Fraction(0)] * f
    y = solve(G, e0)
    mu = [sum(V[j][k] * y[j] for j in range(f + 1)) for k in range(len(points))]
    n2 = sum(m * m for m in mu)
    return 0.5 * (math.log2(n2.numerator) - math.log2(n2.denominator))

for n in [int(x) for x in sys.argv[1:]] or (16, 100, 128):
    f = (n - 1) // 3
    a = minnorm(list(range(f + 1, n + 1)), f)
    half = n // 2
    sym = [x for x in range(-half, half + 1) if x != 0][:n]
    sym.sort(key=abs)
    b = minnorm(sym[f:], f)
    print(f"n={n} f={f}: min ||mu||_2 over all {n-f} honest points, points 1..n, adversary withholds 1..f: 2^{a:.1f};"
          f" symmetric points, adversary withholds the f nearest 0: 2^{b:.1f}", flush=True)
