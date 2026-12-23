#!/usr/bin/env python3
"""Lemma TAIL of docs/c1/v2/one-message.md: the least eigenvalue of the monomial extraction matrix.

Run: python3 -I tail.py > tail.out        (sections 1 and 2 standard library; section 3 needs numpy)

M is k x h, entries X^(e_rj) with e_rj = 2 e'_rj + eps_rj, e'_rj uniform in Z_d from the coin and eps_rj a
fixed parity (section 7.4), read in one embedding zeta: entries independent, each uniform on a coset of the
d-th roots of unity. G = M M^*. The bound proved in the document:

  Pr[lambda_min(G) < theta]  <=  (1 + 2/delta)^(2k) * exp(lambda t) * phi(lambda)^h,
  t = (sqrt(theta) + delta sqrt(h k))^2,
  phi(lambda) = min(1, max(exp(-lambda/(4k)), 1/d + 0.6267 sqrt(k/lambda))),

for every delta in (0, 1) and lambda > 0. With the union over the 2048 conjugate pairs of embeddings and
over Q_O + P coin evaluations (2^64), a session is good except with 2^-128 when the bound is <= 2^-203.

  1  The largest provable threshold theta for each (h, k), and the bits it costs (fresh width sqrt(theta/2)).
  2  The yield rule and its cost at n = 100 and n = 2000.
  3  Monte Carlo of lambda_min for comparison (the bound is far from tight; it is what is proved).
  4  The parity design of Lemma IMG: for each k, the largest class of v . eps over the functionals v with
     v . 1 = 0, hence the least number of qualified dealers q for which the image lattice is exactly L.
"""
import math
from math import exp, log, log2, sqrt

D = 4096
TARGET = -(128 + 11 + 64)          # log2 per embedding per coin evaluation


def log2_bound(h, k, theta):
    best = 0.0
    for di in range(1, 400):
        delta = 10 ** (-di / 40.0)          # 1 .. 1e-10
        t = (sqrt(theta) + delta * sqrt(h * k)) ** 2
        net = 2 * k * log2(1 + 2 / delta)
        # minimise over lambda on a log grid
        for li in range(0, 400):
            lam = 10 ** (li / 25.0 - 2)
            phi = min(1.0, max(exp(-lam / (4 * k)), 1 / D + 0.6267 * sqrt(k / lam)))
            v = net + (lam * t) / log(2) + h * log2(phi)
            if v < best:
                best = v
    return best


def max_theta(h, k):
    """Largest theta = 2^-x on a 1/4-bit grid with log2_bound <= TARGET."""
    for x4 in range(0, 4 * 60):
        theta = 2.0 ** (-x4 / 4.0)
        if log2_bound(h, k, theta) <= TARGET:
            return theta
    return None


print("== 1. Largest provable threshold (event lambda_min < theta has per-session probability <= 2^-128) ==")
print(f"{'h':>5} {'k':>4} {'log2 theta':>11} {'fresh width / sigma_dealer (log2)':>34} {'typical (sqrt h - sqrt k)^2':>28}")
RES = {}
for h, ks in ((34, (2, 4)), (50, (2, 4, 8)), (67, (2, 4, 8, 16)), (100, (4, 8, 16, 24)),
              (667, (64, 150, 250)), (1334, (150, 300, 500))):
    for k in ks:
        th = max_theta(h, k)
        RES[(h, k)] = th
        if th is None:
            print(f"{h:5d} {k:4d} {'none':>11}")
            continue
        fresh = 0.5 * log2(th / 2)          # remainder needs lambda_min - theta_fresh >= theta_fresh
        print(f"{h:5d} {k:4d} {log2(th):11.2f} {fresh:34.2f} {(sqrt(h) - sqrt(k)) ** 2:28.1f}")

print()
print("== 2. Yield and cost per pool ==")
print("A session's fresh width per output is sqrt(theta/2) sigma' where sigma' is one dealer's fresh width, so")
print("the dealt width grows by 0.5 log2(2/theta) bits when theta < 2, and the modulus by the same (section 4 of")
print("params.out: noise is linear in the dealt width). Dealing bytes per pool = dealers per session / k times one")
print("dealer's bytes. Relative to today's pool (67 dealers at n = 100, 1333 at n = 2000, one output).")
for label, dealers, base, hs in (("n = 100, committee of 67", 67, 67, (34,)), ("n = 100, all 100 deal", 100, 67, (50, 67)),
                                ("n = 2000, committee of 1333", 1333, 1333, (667,)), ("n = 2000, all 2000 deal", 2000, 1333, (1334,))):
    for h in hs:
        for (hh, k), th in sorted(RES.items()):
            if hh != h or th is None:
                continue
            bits = max(0.0, 0.5 * log2(2 / th))
            qbits = 61 if dealers <= 100 else 62
            byte_factor = (qbits + bits) / qbits
            per_pool = dealers / base / k * byte_factor
            print(f"  {label}, h >= {h}, k = {k:3d}: +{bits:.2f} bits of width and modulus; dealing per pool "
                  f"{per_pool:.3f} of today's (a factor {1 / per_pool:.1f})")

print()
print("== 3. Monte Carlo (numpy; 256 of the 2048 embeddings, 40 draws) ==")
try:
    import numpy as np
    rng = np.random.default_rng(7)
    for h, k in ((34, 4), (67, 8), (100, 16), (667, 150)):
        worst = math.inf
        trials = 40 if h < 200 else 3
        for _ in range(trials):
            e = rng.integers(0, 2 * D, size=(k, h))
            for m in range(0, D // 2, 8 if h < 200 else 64):
                Mx = np.exp(1j * math.pi * (2 * m + 1) * e / D)
                worst = min(worst, np.linalg.eigvalsh(Mx @ Mx.conj().T)[0])
        th = RES.get((h, k))
        print(f"  h = {h}, k = {k}: least eigenvalue seen {worst:.2f}; proved threshold "
              + (f"2^{log2(th):.2f}" if th else "none"))
except ImportError:
    print("  numpy not available: skipped")

print()
print("== 4. Parity design (Lemma IMG): eps_j = the j-th column of a simplex code on 1^perp ==")


def design(nc, k):
    """eps_j in F_2^k with B^T eps_j = the (j mod (2^(k-1)-1))-th nonzero vector of F_2^(k-1), B a basis of
    1^perp; returns the largest class size over all nonzero v in 1^perp."""
    if k == 1:
        return 0
    basis = [[1 if c in (0, i) else 0 for c in range(k)] for i in range(1, k)]   # e_0 + e_i span 1^perp (k even or odd)
    cols = []
    m = 2 ** (k - 1) - 1
    for j in range(nc):
        w = (j % m) + 1
        bits = [(w >> i) & 1 for i in range(k - 1)]
        # find eps with b_i . eps = bits_i: eps_0 = 0, eps_i = bits_i
        eps = [0] + bits
        cols.append(eps)
    worst = 0
    for vi in range(1, 2 ** (k - 1)):
        v = [0] * k
        for i in range(k - 1):
            if (vi >> i) & 1:
                v = [(a + b) % 2 for a, b in zip(v, basis[i])]
        ones = sum(sum(a * b for a, b in zip(v, e)) % 2 for e in cols)
        worst = max(worst, ones, nc - ones)
    return worst


for nc, f in ((100, 33), (67, 33), (2000, 666), (1333, 666)):
    for k in (2, 4, 8):
        mc = design(nc, k)
        qmin = mc + f + 1
        print(f"  committee {nc:5d}, f = {f}, k = {k}: largest class {mc}; image is L when q >= {qmin}"
              + ("" if qmin <= nc else "  (never: not available with this committee)"))
