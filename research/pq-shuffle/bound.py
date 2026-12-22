#!/usr/bin/env python3
"""Evaluates the bounds of PROOF.md at real sizes.

Schedules:
  U  R layers, each a uniformly random public matching (Theorem 2, part a);
  P  one relabelled butterfly pass (log2 M layers) and R' uniformly random
     matching layers (Theorem 2, part b).
Reports the least number of layers for which the theorem gives
E_m TV_m <= 2^-lambda, and which term binds.

Shapes are grouped by a = lambda_1 and, when a < M/2, by a bucket of
b = lambda_2. For each group: log2 of an upper bound on its mass
sum f_lambda^2 (Lemma 8) and the bits of the better of the two upper bounds
on c_lambda (Lemmas 4 and 5).

All arithmetic is float log2 through lgamma; the answers move by a whole
layer only when a sum changes by a factor near 4, so rounding is immaterial.
`spectrum.py` checks the lemmas themselves exactly at M <= 24.

Run: python3 -I bound.py > bound.out
"""

import math
import sys

import numpy as np
from math import lgamma

LN2 = math.log(2)
_TABLE = np.array([lgamma(k + 1) / LN2 for k in range(1 << 15 | 1)])


def lgfact(k):
    return _TABLE[np.asarray(k, dtype=np.int64)]


def lgcomb(n, k):
    n, k = np.asarray(n, dtype=np.int64), np.asarray(k, dtype=np.int64)
    ok = (k >= 0) & (k <= n)
    kk, nk = np.clip(k, 0, None), np.clip(n - k, 0, None)
    return np.where(ok, lgfact(np.clip(n, 0, None)) - lgfact(kk) - lgfact(nk), -np.inf)


def lgsum(v):
    v = np.asarray(v, float)
    top = v.max()
    if not np.isfinite(top):
        return top
    return float(top + np.log2(np.exp2(v - top).sum()))


def lg_trinomial(n, j):
    """log2 of the coefficient of x^j in (1 + x + x^2)^n."""
    j = min(j, 2 * n - j)
    d = np.arange(0, j // 2 + 1)
    return lgsum(lgcomb(n, d) + lgcomb(n - d, j - 2 * d))


def lg_ballot_sets(M, j, b):
    """log2 of N(M, j, b): j-subsets B of [M] whose c-th smallest element is
    at least 2c for c = 1..b."""
    a = M - j
    if b > a:
        return -math.inf
    k = np.arange(b, a + 1)
    ball = lgcomb(k + b - 1, b - 1) + np.log2(k - b + 2) - np.log2(k + 1)
    return lgsum(ball + lgcomb(M - k - b, a - k))


def seq_bits(M, a, b):
    """Bits of Lemma 5's bound for shapes with lambda_1 <= a, lambda_2 <= b."""
    m = np.arange(M, a, -2, dtype=float)
    if len(m) == 0:
        return 0.0
    rest = m - a
    q = np.floor(rest / b)
    rem = rest - q * b
    cont = a * (a - 1) / 2 + q * b * (b - 1) / 2 - b * q * (q + 1) / 2 + rem * (rem - 1) / 2 - (q + 1) * rem
    rho = cont / (m * (m - 1) / 2)
    return float(-np.log2(np.clip((1 + rho) / 2, 1e-300, 1)).sum())


def b_grid(a):
    g, x = [], 1.0
    while x < a:
        if not g or int(x) > g[-1]:
            g.append(int(x))
        x *= 1.08
    return g + [a]


class Instance:
    def __init__(self, M):
        self.M, self.n, self.L = M, M // 2, M.bit_length() - 1
        n = self.n
        lgMf = float(lgfact(M))
        self.lgMfact = lgMf
        self.groups = []         # (log2 mass, bits, label)
        self.by_a = {}
        for a in range(1, M - 2):                  # j >= 3
            j = M - a
            mass_a = min(lgMf, float(2 * lgcomb(M, a) + lgfact(j)))
            if a >= n:
                fb = float(np.log2(1 - j / (a + 1)) + lgcomb(M, j)) - lg_trinomial(n, j)
                sb = seq_bits(M, a, a)
                bits, tag = (fb, "first-row") if fb >= sb else (sb, "sequential")
                self.groups.append((mass_a, bits, f"lambda_1={a}, {tag}"))
                self.by_a[a] = (mass_a, bits, tag)
            else:
                lgT = lg_trinomial(n, j)
                lo = 0
                worst = None
                for hi in b_grid(a):
                    cut = lo + 1                    # lambda_2 >= cut in this bucket
                    mass = mass_a + min(0.0, float(lgcomb(j, cut) - lgfact(cut)))
                    fb = lg_ballot_sets(M, j, hi) - lgT
                    sb = seq_bits(M, a, hi)
                    bits, tag = (fb, "first-row") if fb >= sb else (sb, "sequential")
                    self.groups.append((mass, bits, f"lambda_1={a}, lambda_2 in [{cut},{hi}], {tag}"))
                    if worst is None or mass / bits > worst[0] / worst[1]:
                        worst = (mass, bits, tag + f", lambda_2<={hi}")
                    lo = hi
                self.by_a[a] = worst
        self.mass = np.array([g[0] for g in self.groups])
        self.bits = np.array([g[1] for g in self.groups])
        # exact values at j = 1, 2 (Lemma 3, Lemma 6)
        self.f1, self.c1 = M - 1, (n - 1) / (2 * n - 1)
        self.f2, self.c2 = M * (M - 3) // 2, (n - 1) / (2 * (2 * n - 3))
        self.f11, self.c11 = (M - 1) * (M - 2) // 2, (n - 2) / (2 * (2 * n - 1))
        self.b2 = 2 * (self.L - 1) / (M * M * (M - 3))

    def tail(self, reff):
        terms = self.mass - reff * self.bits
        i = int(terms.argmax())
        return lgsum(terms), self.groups[i][2]

    def chi2_U(self, R):
        l2 = math.log2
        parts = {"j=1": 2 * l2(self.f1) + R * l2(self.c1),
                 "j=2": lgsum([2 * l2(self.f2) + R * l2(self.c2), 2 * l2(self.f11) + R * l2(self.c11)])}
        t, lab = self.tail(R)
        parts[f"j>=3 ({lab})"] = t
        return parts

    def chi2_H(self, p):
        """All-butterfly schedule, p passes, IF b_lambda <= c_lambda^L (Conjecture 1)."""
        l2 = math.log2
        parts = {"j=2": 2 * l2(self.f2) + p * l2(self.b2)}
        t, lab = self.tail(p * self.L)
        parts[f"j>=3 ({lab})"] = t
        return parts

    def chi2_P(self, Rp):
        l2 = math.log2
        parts = {"j=2": 2 * l2(self.f2) + l2(self.b2) + Rp * l2(self.c2)}
        t, lab = self.tail(Rp + 1)
        parts[f"j>=3 ({lab})"] = t
        return parts


def total(parts):
    return lgsum(list(parts.values()))


def least(fn, lam):
    """Least R such that the bound holds at R and at every larger R (each term decreases in R)."""
    R = 1
    while (total(fn(R)) - 2) / 2 > -lam:           # TV <= sqrt(chi2)/2
        R += 1
    return R, fn(R)


def main():
    print("Least layers with E_m TV_m <= 2^-lambda, proved (PROOF.md Theorem 2).")
    print("chi2 = E_m M! ||P_m - U||^2;  TV <= sqrt(chi2)/2.")
    print()
    for M in (1024, 4096, 16384):
        inst = Instance(M)
        ent = inst.lgMfact / inst.n
        need = max(inst.by_a.items(), key=lambda kv: kv[1][0] / kv[1][1])
        print(f"M = {M}: entropy floor log2(M!)/(M/2) = {ent:.1f} layers")
        print("  bound on c for j >= 3 at the group of each lambda_1 that needs most layers:")
        for a in (M - 3, M - 8, M - 32, 3 * M // 4, M // 2, M // 2 - 1, 3 * M // 8, M // 4, M // 8, M // 16, 64, 8):
            mass, bits, tag = inst.by_a[a]
            print(f"    lambda_1 = {a:>6}: c <= 2^-{bits:.1f} ({tag}); log2 mass {mass:.0f}; mass/bits {mass/bits:.1f}")
        a, (mass, bits, tag) = need
        print(f"  largest mass/bits: {mass/bits:.1f} at lambda_1 = {a} ({tag})")
        for lam in (40, 64, 128):
            R, parts = least(inst.chi2_U, lam)
            Rp, parts_p = least(inst.chi2_P, lam)
            print(f"  lambda = {lam}:")
            print(f"    U: R = {R} (2 log2 M + 2 lambda = {2 * inst.L + 2 * lam}); binding: {max(parts, key=parts.get)}")
            print(f"    P: R = {inst.L} + {Rp} = {inst.L + Rp}; binding: {max(parts_p, key=parts_p.get)}")
            print("       log2 terms: " + "; ".join(f"{k}: {v:.1f}" for k, v in parts_p.items()))
            p, parts_h = least(inst.chi2_H, lam)
            print(f"    H (conditional on Conjecture 1, not proved): {p} passes = {p * inst.L} layers; "
                  f"binding: {max(parts_h, key=parts_h.get)}")
        print()
        sys.stdout.flush()


if __name__ == "__main__":
    main()
