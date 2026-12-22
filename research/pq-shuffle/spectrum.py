#!/usr/bin/env python3
"""Checks of PROOF.md at small M, exactly.

1. Theorem 1 (the identity). For rounds that are independent uniformly random
   conjugates of fixed coin gadgets, the expected chi-square distance given
   the public relabellings is  sum over irreps lambda != (M) of
   f_lambda^2 * prod_t beta_t(lambda).
   - uniform random matchings: beta = c_lambda = K_{lambda,(2^n)} / f_lambda.
     Checked against the exact two-copy operator on S_M, M = 4, 6, 8.
   - relabelled butterfly pass: beta = b_lambda = E chi_lambda(u u'^-1)/f_lambda.
     Computed from the exact law at M = 8; checked against sampled
     relabellings; the closed forms of Lemma 6 checked.
2. Lemmas 3-5 (bounds on c_lambda), checked on every partition of M <= 24.

Run: python3 spectrum.py > spectrum.out
"""

import itertools
import math
import random
from fractions import Fraction
from functools import lru_cache

import numpy as np


def partitions(m, cap=None):
    cap = m if cap is None else cap
    if m == 0:
        yield ()
        return
    for k in range(min(m, cap), 0, -1):
        for rest in partitions(m - k, k):
            yield (k,) + rest


def hooks_f(lam):
    m = sum(lam)
    conj = [sum(1 for r in lam if r > c) for c in range(lam[0])] if lam else []
    prod = 1
    for i, r in enumerate(lam):
        for c in range(r):
            prod *= (r - c - 1) + (conj[c] - i - 1) + 1
    return math.factorial(m) // prod


@lru_cache(maxsize=None)
def kostka2(lam):
    """K_{lam,(2^n)}: number of ways to peel horizontal 2-strips down to empty."""
    if not lam:
        return 1
    total = 0
    rows = len(lam)
    lam = list(lam)
    for i in range(rows):
        for j in range(i, rows):
            mu = lam[:]
            mu[i] -= 1
            mu[j] -= 1
            if min(mu) < 0:
                continue
            # partition, and horizontal strip: mu_i >= lam_{i+1}
            ok = all(mu[k] >= lam[k + 1] for k in range(rows - 1)) and \
                all(mu[k] >= mu[k + 1] for k in range(rows - 1))
            if ok:
                total += kostka2(tuple(x for x in mu if x))
    return total


def content_ratio(kappa):
    m = sum(kappa)
    s = sum(c - i for i, r in enumerate(kappa) for c in range(r))
    return Fraction(s, m * (m - 1) // 2)


def rho(a, m):
    """max of the transposition character ratio over kappa |- m with kappa_1 <= a."""
    if m <= a:
        return Fraction(1)
    q, rem = divmod(m, a)
    return content_ratio((a,) * q + ((rem,) if rem else ()))


def trinomial(n, j):
    return sum(math.comb(n, d) * math.comb(n - d, j - 2 * d) for d in range(j // 2 + 1))


def first_row_bound(M, j):
    n = M // 2
    return Fraction(trinomial(n, j), math.comb(M, j) - math.comb(M, j - 1))


def seq_bound(M, a):
    out = Fraction(1)
    for m in range(M, 1, -2):
        out *= (1 + rho(a, m)) / 2
    return out


def ballot_sets(M, j, b):
    """N(M, j, b): j-subsets of [M] whose c-th smallest element is >= 2c for c <= b."""
    a = M - j
    total = 0
    for k in range(b, a + 1):
        ball = math.comb(k + b - 1, b - 1) * (k - b + 2)
        assert ball % (k + 1) == 0
        total += ball // (k + 1) * math.comb(M - k - b, a - k)
    return total


def ballot_sets_brute(M, j, b):
    return sum(1 for B in itertools.combinations(range(1, M + 1), j)
               if all(B[c - 1] >= 2 * c for c in range(1, b + 1)))


def rho2(a, b, m):
    if m <= a:
        return Fraction(1)
    q, rem = divmod(m - a, b)
    return content_ratio((a,) + (b,) * q + ((rem,) if rem else ()))


def seq_bound2(M, a, b):
    out = Fraction(1)
    for m in range(M, 1, -2):
        out *= (1 + rho2(a, b, m)) / 2
    return out


def marginal_chi2(M, k, R):
    """Expected chi-square of the k-item marginal after R uniform matching layers:
    sum_{j<=k} C(k,j) sum_{mu |- j} f_mu f_lambda c_lambda^R, lambda = (M-j, mu)."""
    tot = 0.0
    for j in range(1, k + 1):
        for mu in partitions(j):
            lam = (M - j,) + mu
            fl = hooks_f(lam)
            c = Fraction(kostka2(lam), fl)
            if c:
                tot += math.comb(k, j) * hooks_f(mu) * fl * float(c) ** R
    return tot


@lru_cache(maxsize=None)
def mn_char(lam, mu):
    """Murnaghan-Nakayama: chi_lam at cycle type mu (mu a tuple, any order)."""
    if not mu:
        return 1 if not lam else 0
    r, rest = mu[0], mu[1:]
    # beta-numbers
    L = len(lam)
    beta = [lam[i] + (L - 1 - i) for i in range(L)]
    bset = set(beta)
    total = 0
    for idx, b in enumerate(beta):
        nb = b - r
        if nb < 0 or nb in bset:
            continue
        sign = (-1) ** sum(1 for x in beta if nb < x < b)
        new = sorted([x for k, x in enumerate(beta) if k != idx] + [nb], reverse=True)
        shape = tuple(v - (L - 1 - i) for i, v in enumerate(new))
        shape = tuple(x for x in shape if x)
        total += sign * mn_char(shape, rest)
    return total


# ---------------------------------------------------------------- S_M exact

class Sym:
    def __init__(self, m):
        self.m = m
        self.perms = np.array(list(itertools.permutations(range(m))), dtype=np.int64)
        self.n = len(self.perms)
        weights = m ** np.arange(m)
        self.key = lambda arr: arr @ weights
        keys = self.key(self.perms)
        self.lookup = np.full(int(keys.max()) + 1, -1, np.int64)
        self.lookup[keys] = np.arange(self.n)
        self.right, self.left = {}, {}
        for a in range(m):
            for b in range(a + 1, m):
                q = self.perms.copy()
                q[:, [a, b]] = q[:, [b, a]]                 # swap positions
                self.right[(a, b)] = self.lookup[self.key(q)]
                q = self.perms.copy()
                ia, ib = q == a, q == b                    # swap values
                q[ia], q[ib] = b, a
                self.left[(a, b)] = self.lookup[self.key(q)]
        self.identity = int(self.lookup[self.key(np.arange(m))])

    def idx(self, arr):
        return self.lookup[self.key(arr)]


def all_matchings(items):
    if not items:
        yield []
        return
    a = items[0]
    for j in range(1, len(items)):
        rest = items[1:j] + items[j + 1:]
        for mt in all_matchings(rest):
            yield [(a, items[j])] + mt


def two_copy_uniform_matchings(S, rounds):
    """chi-square after R layers, exactly: M! * (T^R delta_id)(id) - 1, where
    (T f)(g) = E_m E_{a,b in H_m} f(a g b)."""
    mts = list(all_matchings(list(range(S.m))))
    v = np.zeros(S.n)
    v[S.identity] = 1.0
    out = []
    for _ in range(rounds):
        acc = np.zeros(S.n)
        for mt in mts:
            w = v
            for pair in mt:
                w = 0.5 * (w + w[S.right[pair]])
                w = 0.5 * (w + w[S.left[pair]])
            acc += w
        v = acc / len(mts)
        out.append(S.n * v[S.identity] - 1.0)
    return out


def butterfly_law(S):
    """Law of the permutation of one butterfly pass in standard labelling."""
    m = S.m
    lg = m.bit_length() - 1
    d = np.zeros(S.n)
    d[S.identity] = 1.0
    for k in range(lg):
        for i in range(m):
            if not i & (1 << k):
                d = 0.5 * (d + d[S.right[(i, i | (1 << k))]])
    return d


def class_law_of_quotient(S, law):
    """Cycle-type law of u u'^-1 for u, u' independent with the given law."""
    support = np.nonzero(law)[0]
    P = S.perms[support]
    wts = law[support]
    hist = {}
    for u2, w2 in zip(P, wts):
        inv = np.argsort(u2)
        W = P[:, inv]                                   # u o u'^-1
        # cycle type from fixed points of powers
        types = cycle_types(W)
        for t, w1 in zip(types, wts):
            hist[t] = hist.get(t, 0.0) + w1 * w2
    return hist


def cycle_types(W):
    rows, m = W.shape
    seen = np.zeros((rows, m), bool)
    out = [[] for _ in range(rows)]
    ar = np.arange(rows)
    for start in range(m):
        cur = np.full(rows, start)
        length = np.zeros(rows, np.int64)
        active = ~seen[ar, start]
        while active.any():
            seen[ar[active], cur[active]] = True
            length[active] += 1
            cur = np.where(active, W[ar, cur], cur)
            active = active & ~seen[ar, cur]
        for r in np.nonzero(length)[0]:
            out[r].append(int(length[r]))
    return [tuple(sorted(t, reverse=True)) for t in out]


def sampled_butterfly_chi2(S, passes, samples, rng):
    m = S.m
    lg = m.bit_length() - 1
    acc = 0.0
    for _ in range(samples):
        d = np.zeros(S.n)
        d[S.identity] = 1.0
        for _ in range(passes):
            perm = list(range(m))
            rng.shuffle(perm)
            for k in range(lg):
                for i in range(m):
                    if not i & (1 << k):
                        a, b = sorted((perm[i], perm[i | (1 << k)]))
                        d = 0.5 * (d + d[S.right[(a, b)]])
        acc += S.n * float((d * d).sum()) - 1.0
    return acc / samples


def main():
    print("1a. Uniform random matchings: sum f^2 c^R against the exact two-copy operator")
    for M in (4, 6, 8):
        S = Sym(M)
        lams = [l for l in partitions(M)]
        f = {l: hooks_f(l) for l in lams}
        c = {l: Fraction(kostka2(l), f[l]) for l in lams}
        exact = two_copy_uniform_matchings(S, 24)
        worst = 0.0
        for R in range(1, 25):
            formula = float(sum(f[l] ** 2 * c[l] ** R for l in lams if l != (M,)))
            worst = max(worst, abs(formula - exact[R - 1]) / max(formula, 1e-300))
        R = 12
        formula = float(sum(f[l] ** 2 * c[l] ** R for l in lams if l != (M,)))
        print(f"  M = {M}: at R = 12 formula {formula:.6e}, exact {exact[R-1]:.6e}; "
              f"largest relative gap over R = 1..24: {worst:.1e}")
    print()

    print("1b. Relabelled butterfly pass at M = 8 (L = 3)")
    M, Lg = 8, 3
    S = Sym(M)
    law = butterfly_law(S)
    print(f"  support of one pass: {int((law > 0).sum())} permutations (2^12 = 4096: the coin map is injective)")
    hist = class_law_of_quotient(S, law)
    lams = list(partitions(M))
    f = {l: hooks_f(l) for l in lams}
    c = {l: Fraction(kostka2(l), f[l]) for l in lams}
    b = {l: sum(p * mn_char(l, mu) for mu, p in hist.items()) / f[l] for l in lams}
    print(f"  {'lambda':<22}{'f':>6}{'c (one matching layer)':>26}{'b (one pass, 3 layers)':>26}{'c^3':>12}")
    for l in lams:
        print(f"  {str(l):<22}{f[l]:>6}{float(c[l]):>26.6f}{b[l]:>26.6f}{float(c[l])**3:>12.6f}")
    pred = 2 * (Lg - 1) / (M * M * (M - 3))
    print(f"  Lemma 6: b(7,1) = 0, b(6,1,1) = 0, b(6,2) = 2(L-1)/(M^2 (M-3)) = {pred:.6f}")
    print(f"  largest b/c^L over lambda != (M) with c > 0: "
          f"{max(b[l] / float(c[l]) ** Lg for l in lams if l != (M,) and c[l] > 0):.4f} (Conjecture 1: at most 1)")
    print(f"  largest b/c over lambda != (M) with c > 0: "
          f"{max(b[l] / float(c[l]) for l in lams if l != (M,) and c[l] > 0):.4f} (Lemma 7: at most 1)")
    rng = random.Random(3)
    for p, samples in ((1, 200), (2, 400), (3, 400)):
        formula = sum(f[l] ** 2 * b[l] ** p for l in lams if l != (M,))
        mc = sampled_butterfly_chi2(S, p, samples, rng)
        print(f"  {p} pass(es): sum f^2 b^p = {formula:.6e}; mean over {samples} sampled relabellings {mc:.6e}")
    # hybrid: one pass then R' uniform matchings
    for Rp in (6, 12):
        formula = float(sum(f[l] ** 2 * b[l] * float(c[l]) ** Rp for l in lams if l != (M,)))
        bound = float(f[(6, 2)] ** 2 * pred * c[(6, 2)] ** Rp +
                      sum(f[l] ** 2 * c[l] ** (Rp + 1) for l in lams if l[0] <= M - 3))
        print(f"  one pass + {Rp} matching layers: exact {formula:.6e}; Theorem 2's bound {bound:.6e}")
    print()

    print("2. Bounds on c_lambda, every partition of M")
    for M in (8, 12, 16, 20, 24):
        n = M // 2
        worst_first, worst_seq, viol, count = 0.0, 0.0, 0, 0
        second = Fraction(0)
        for l in partitions(M):
            if l == (M,):
                continue
            count += 1
            cl = Fraction(kostka2(l), hooks_f(l))
            second = max(second, cl)
            j = M - l[0]
            sb = seq_bound(M, l[0])
            if cl > sb:
                viol += 1
            if cl:
                worst_seq = max(worst_seq, float(cl / sb))
            if j <= n:
                fb = first_row_bound(M, j)
                if cl > fb:
                    viol += 1
                if cl:
                    worst_first = max(worst_first, float(cl / fb))
        print(f"  M = {M}: {count} partitions, violations {viol}; largest c/bound: first-row {worst_first:.3f}, "
              f"sequential {worst_seq:.3f}; largest c is {second} = (n-1)/(2n-1): {second == Fraction(n-1, 2*n-1)}")

    print()
    print("3. Two-parameter forms (lambda_1 = a, lambda_2 = b), every partition of M")
    print(f"  ballot count formula against enumeration at M = 12: "
          f"{all(ballot_sets(12, j, b) == ballot_sets_brute(12, j, b) for j in range(1, 12) for b in range(1, min(j, 12 - j) + 1))}")
    for M in (8, 12, 16, 20):
        n = M // 2
        viol, worst_first, worst_seq = 0, 0.0, 0.0
        for l in partitions(M):
            if len(l) < 2:
                continue
            cl = Fraction(kostka2(l), hooks_f(l))
            a, b2, j = l[0], l[1], M - l[0]
            N = ballot_sets(M, j, b2)
            fb = Fraction(trinomial(n, min(j, M - j)), N)
            sb = seq_bound2(M, a, b2)
            viol += (cl > fb) + (cl > sb)
            if cl:
                worst_first = max(worst_first, float(cl / fb))
                worst_seq = max(worst_seq, float(cl / sb))
        print(f"  M = {M}: violations {viol}; largest c/bound: first-row {worst_first:.3f}, sequential {worst_seq:.3f}")
    print()
    print("4. k-item marginals under uniform matchings, exact expected chi-square (Corollary 1):")
    print("   layers until sqrt(chi2)/2 <= 2^-20 and 2^-40")
    import sys
    sys.setrecursionlimit(20000)
    for M in (256, 4096):
        row = []
        for k in (1, 2, 4, 6, 8):
            got = []
            for target in (20, 40):
                R = 1
                while math.sqrt(marginal_chi2(M, k, R)) / 2 > 2.0 ** -target:
                    R += 1
                got.append(R)
            row.append(f"k={k}: {got[0]}/{got[1]}")
        print(f"  M = {M}: " + ", ".join(row))
    for M, k, R, seen in ((128, 2, 50, 23.38), (128, 3, 50, 22.15), (32, 4, 60, 29.89)):
        bound = -math.log2(math.sqrt(marginal_chi2(M, k, R)) / 2)
        print(f"  check against mixing_korder.out (one sampled sequence): M = {M}, k = {k}, R = {R}: "
              f"measured -log2 TV {seen}, formula's -log2(sqrt(E chi2)/2) = {bound:.2f}")


if __name__ == "__main__":
    main()
