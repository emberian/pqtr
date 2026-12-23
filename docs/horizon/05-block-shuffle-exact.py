#!/usr/bin/env python3
"""Exact checks at small sizes for the block shuffle (05-block-shuffle.md).

1. Kostka numbers K_{lam,(B^m)} for every partition lam of M (by adding
   horizontal strips), dimensions by the hook formula, and on every shape:
   Lemma B2 (exact factors at j <= 2), B3 (first row), B4 (hook content),
   B5 (sequential), B6 (monotone in B), B7 (counting), all in exact integer
   arithmetic.  Before that, the two facts Lemma B5 rests on, on every shape
   up to 13 cells: the share of standard tableaux with 1..B in the first row
   is h*_B(kappa)/(n)_B (Okounkov and Olshanski), every non-zero term of
   h*_B is positive, and so the share is at most h_B(kappa)/(n)_B.
2. Theorem B1's identity E_tau chi2_tau = sum f^2 c^R against brute force:
   every sequence of R public partitions, the law of the product of the
   block permutations computed by convolution on S_M.
3. Lemma B8 (the radix pass on one item and on pairs) from the exact
   transition kernels on ordered and unordered pairs, for mixed radices.
4. The group-wise bound of 05-block-shuffle-bound.py against the exact sum at
   sizes where every shape can be listed.
5. The one-round block step over GF(2^8): the output sharings are sharings
   of Q x, and the opened vector is independent of Q and x (exhaustive at
   B = 3 over GF(4)).
6. The two exact samplers of the permutation matrix (section 4.3), exhaustively
   at B = 4 (affine) and B = 4, 5 (Fisher-Yates).

Run: python3 -I 05-block-shuffle-exact.py > 05-block-shuffle-exact.out
"""

import importlib.util
import itertools
import math
import os
import sys
from fractions import Fraction
from functools import lru_cache

import numpy as np


# ---------------------------------------------------------------- partitions

def partitions(n, maxpart=None):
    if maxpart is None:
        maxpart = n
    if n == 0:
        yield ()
        return
    for k in range(min(n, maxpart), 0, -1):
        for rest in partitions(n - k, k):
            yield (k,) + rest


def dim(lam):
    n = sum(lam)
    conj = [sum(1 for x in lam if x > c) for c in range(lam[0])] if lam else []
    h = 1
    for r, row in enumerate(lam):
        for c in range(row):
            h *= (row - c) + (conj[c] - r) - 1
    return math.factorial(n) // h


def content_product(lam, base):
    p = 1
    for r, row in enumerate(lam):
        for c in range(row):
            p *= base + c - r
    return p


def add_strips(lam, k):
    """All partitions obtained from lam by adding a horizontal strip of k cells."""
    lam = list(lam) + [0]
    out = []

    def rec(i, left, cur):
        if i == len(lam):
            if left == 0:
                out.append(tuple(x for x in cur if x))
            return
        cap = (lam[i - 1] - lam[i]) if i > 0 else left
        for add in range(min(cap, left) + 1):
            rec(i + 1, left - add, cur + [lam[i] + add])

    rec(0, k, [])
    return out


def kostka_rect(M, B):
    """K_{lam,(B^m)} for all lam of M, as a dict."""
    cur = {(): 1}
    for _ in range(M // B):
        nxt = {}
        for lam, k in cur.items():
            for mu in add_strips(lam, B):
                nxt[mu] = nxt.get(mu, 0) + k
        cur = nxt
    return cur


def capped(mm, B, j):
    """Coefficient of x^j in (1 + ... + x^B)^mm."""
    poly = [1] + [0] * j
    for _ in range(mm):
        new = [0] * (j + 1)
        for i, v in enumerate(poly):
            if v:
                for d in range(min(B, j - i) + 1):
                    new[i + d] += v
        poly = new
    return poly[j]


def ballot_sets(M, j, b):
    """N(M, j, b) by its formula (manuscript, Lemma 4)."""
    a = M - j
    tot = Fraction(0)
    for k in range(b, a + 1):
        tot += Fraction(k - b + 2, k + 1) * math.comb(k + b - 1, b - 1) * math.comb(M - k - b, a - k)
    assert tot.denominator == 1
    return int(tot)


def extremal(first, b, rest):
    """The shape (first, b, ..., b, s) with `rest` cells after the first row (first = 0: none)."""
    q, s = divmod(rest, b) if rest else (0, 0)
    return tuple(([first] if first else []) + [b] * q + ([s] if s else []))


def falling(n, k):
    out = 1
    for i in range(k):
        out *= n - i
    return out


@lru_cache(maxsize=None)
def first_row_count(kappa, B):
    """Standard tableaux of kappa with 1..B in the first row (= f of the skew shape kappa/(B))."""
    if not kappa or kappa[0] < B:
        return 0
    if sum(kappa) == B:
        return 1
    total = 0
    for r in range(len(kappa)):
        if r + 1 == len(kappa) or kappa[r + 1] < kappa[r]:
            if r == 0 and kappa[0] <= B:
                continue
            new = tuple(x for x in kappa[:r] + (kappa[r] - 1,) + kappa[r + 1:] if x)
            total += first_row_count(new, B)
    return total


def shifted_h(kappa, B):
    """h*_B(kappa) = sum over j_1 <= ... <= j_B of prod_s (kappa_{j_s} - B + s); also whether every
    non-zero term is positive."""
    tot, ok = 0, True
    for rows in itertools.combinations_with_replacement(range(len(kappa)), B):
        term = 1
        for s, j in enumerate(rows, start=1):
            term *= kappa[j] - B + s
        if term < 0:
            ok = False
        tot += term
    return tot, ok


def complete_h(parts, B):
    """Complete homogeneous symmetric polynomial of degree B at the integers `parts`."""
    poly = [1] + [0] * B
    for x in parts:
        for d in range(1, B + 1):
            poly[d] += x * poly[d - 1]
    return poly[B]


def check_first_row_share(nmax, Bs):
    count = 0
    for n in range(2, nmax + 1):
        for kappa in partitions(n):
            f = dim(kappa)
            for B in Bs:
                if B > n:
                    continue
                share_num = first_row_count(kappa, B)
                hs, ok = shifted_h(kappa, B)
                assert ok, ("negative term", kappa, B)
                assert share_num * falling(n, B) == hs * f, ("Okounkov-Olshanski", kappa, B)
                assert hs <= complete_h(kappa, B)
                count += 1
    return count


def sequential_bound(M, B, a, b):
    """Lemma B5 as a Fraction, for shapes with lam_1 <= a and later rows <= b."""
    out = Fraction(1)
    n = M
    while n > a:
        eps = extremal(a, b, n - a)
        out *= min(Fraction(1), Fraction(complete_h(eps, B), falling(n, B)))
        n -= B
    return out



def check_shapes(M, B):
    m = M // B
    K = kostka_rect(M, B)
    K2 = kostka_rect(M, 2) if (B % 2 == 0 and B > 2) else None
    Mf = math.factorial(M)
    X = Fraction(Mf, math.factorial(B) ** m)
    total_dim = 0
    worst = {"F": 0.0, "C": 0.0, "A": 0.0}
    n_shapes = 0
    for lam in partitions(M):
        f = dim(lam)
        k = K.get(lam, 0)
        n_shapes += 1
        total_dim += k * f
        j = M - lam[0]
        if j == 0:
            assert k == 1
            continue
        c = Fraction(k, f)
        # Lemma B2
        if lam == (M - 1, 1):
            assert c == Fraction(m - 1, M - 1), (lam, c)
        if lam == (M - 2, 2):
            assert c == Fraction(m * (m - 1), M * (M - 3)), (lam, c)
        if lam == (M - 2, 1, 1):
            assert c == Fraction((m - 1) * (m - 2), (M - 1) * (M - 2)), (lam, c)
        star = lam[1:]
        b = lam[1]
        # Lemma B3, per shape and at the group's extremal shape
        fstar = dim(star)
        N = ballot_sets(M, j, b)
        assert f >= fstar * N, ("denominator", lam)
        hc_shape = Fraction(content_product(star, m - 1), math.factorial(j))
        hc_group = Fraction(content_product(extremal(0, b, j), m - 1), math.factorial(j))
        assert 0 <= hc_shape <= hc_group or hc_shape <= 0, ("extremal", lam)
        boundF = min(Fraction(capped(m - 1, B, j)), max(hc_group, Fraction(0))) / N
        assert c <= boundF, ("F", lam, c, boundF)
        # Lemma B4
        boundC = Fraction(max(content_product(extremal(lam[0], b, j), m), 0), Mf)
        own = Fraction(max(content_product(lam, m), 0), Mf)
        assert c <= own <= boundC or (c == 0 and own <= boundC), ("C", lam, c, own, boundC)
        # Lemma B7 (counting)
        assert c <= X / (f * f), ("A", lam)
        # Lemma B5
        assert c <= sequential_bound(M, B, lam[0], b), ("Q", lam)
        # Lemma B6
        if K2 is not None:
            assert k <= K2.get(lam, 0), ("mono", lam)
        if c > 0:
            for tag, bd in (("F", boundF), ("C", boundC), ("A", X / (f * f))):
                if bd > 0:
                    worst[tag] = max(worst[tag], float(c / bd))
    assert total_dim * math.factorial(B) ** m == Mf
    return n_shapes, K


def exact_sum(M, B, R, K=None, pass_free=False):
    """sum over lam != (M) of f^2 c^R as a Fraction."""
    K = K or kostka_rect(M, B)
    s = Fraction(0)
    for lam, k in K.items():
        if lam == (M,):
            continue
        f = dim(lam)
        s += Fraction(k, f) ** R * f * f
    return s


# ------------------------------------------------------- brute force on S_M

def block_partitions(M, B):
    """All partitions of range(M) into blocks of size B."""
    def rec(items):
        if not items:
            yield []
            return
        first, rest = items[0], items[1:]
        for others in itertools.combinations(rest, B - 1):
            block = (first,) + others
            left = [x for x in rest if x not in others]
            for tail in rec(left):
                yield [block] + tail
    return list(rec(list(range(M))))


def young_elements(M, blocks):
    """All permutations (as tuples, i -> image) that preserve every block."""
    per_block = [list(itertools.permutations(b)) for b in blocks]
    out = []
    for choice in itertools.product(*per_block):
        p = list(range(M))
        for b, img in zip(blocks, choice):
            for x, y in zip(b, img):
                p[x] = y
        out.append(tuple(p))
    return np.array(out, dtype=np.int64)


def brute_chi2(M, B, R):
    """E over sequences of R partitions of chi2 of the product's law; the first partition is fixed
    (conjugating the whole sequence does not change chi2)."""
    parts = block_partitions(M, B)
    elems = [young_elements(M, p) for p in parts]
    weights = M ** np.arange(M, dtype=np.int64)
    Mf = math.factorial(M)
    hsize = elems[0].shape[0]
    total = Fraction(0)
    count = 0
    # law as (array of perms, integer multiplicities); probability = mult / hsize^layers
    def step(perms, mult, h):
        # left-multiply by every element of h: new = h[k] o perms[i]
        comp = h[:, perms]                         # (|h|, N, M): h[k][perms[i][x]]
        keys = (comp * weights).sum(axis=2).ravel()
        w = np.tile(mult, h.shape[0])
        uniq, first, inv = np.unique(keys, return_index=True, return_inverse=True)
        newmult = np.bincount(inv, weights=w.astype(np.float64), minlength=len(uniq))
        assert newmult.max() < 2 ** 52
        return comp.reshape(-1, M)[first], newmult.astype(np.int64)

    def rec(perms, mult, depth):
        nonlocal total, count
        if depth == R:
            sq = sum(int(x) * int(x) for x in mult)
            total += Fraction(sq * Mf, hsize ** (2 * R)) - 1
            count += 1
            return
        for h in elems:
            p2, m2 = step(perms, mult, h)
            rec(p2, m2, depth + 1)

    rec(elems[0], np.ones(hsize, dtype=np.int64), 1)
    return total / count, len(parts)


# ----------------------------------------------------------- the radix pass

def pass_pair_norms(digits):
    """Squared Frobenius norms of the pass's kernels on ordered and unordered pairs, exactly."""
    M = math.prod(digits)
    D = len(digits)

    def dig(x):
        out = []
        for B in digits:
            out.append(x % B)
            x //= B
        return out

    def undig(d):
        x, w = 0, 1
        for v, B in zip(d, digits):
            x += v * w
            w *= B
        return x

    # Digit-value permutations commute with the pass and act transitively on positions, so the
    # first item may start at 0. Probabilities are integers over den = prod_k B_k^2 (B_k - 1).
    den = math.prod(B * B * (B - 1) for B in digits)
    sq_ord = 0
    sq_un = 0
    x = 0
    for y in range(1, M):
        law = {(tuple(dig(x)), tuple(dig(y))): 1}
        for k, B in enumerate(digits):
            new = {}
            for (dx, dy), p in law.items():
                same = all(dx[i] == dy[i] for i in range(D) if i != k)
                q = p * B if same else p * (B - 1)
                for u in range(B):
                    ex = dx[:k] + (u,) + dx[k + 1:]
                    for v in range(B):
                        if same and u == v:
                            continue
                        ey = dy[:k] + (v,) + dy[k + 1:]
                        new[(ex, ey)] = new.get((ex, ey), 0) + q
            law = new
        assert sum(law.values()) == den
        sq_ord += sum(p * p for p in law.values())
        un = {}
        for (dx, dy), p in law.items():
            key = frozenset((undig(dx), undig(dy)))
            un[key] = un.get(key, 0) + p
        sq_un += sum(p * p for p in un.values())
    tot_ord = Fraction(M * sq_ord, den * den)
    tot_un = Fraction(M * sq_un, 2 * den * den)
    return M, D, tot_ord, tot_un


# ---------------------------------------------- the one-round block step

def gf_tables(poly, bits):
    size = 1 << bits
    exp, log = [0] * (2 * size), [0] * size
    x = 1
    for i in range(size - 1):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & size:
            x ^= poly
    for i in range(size - 1, 2 * size):
        exp[i] = exp[i - (size - 1)]
    return exp, log, size


class GF:
    def __init__(self, poly, bits):
        self.exp, self.log, self.size = gf_tables(poly, bits)

    def mul(self, a, b):
        if a == 0 or b == 0:
            return 0
        return self.exp[self.log[a] + self.log[b]]

    def inv(self, a):
        return self.exp[(self.size - 1) - self.log[a]]


def shamir_share(F, secret, coeffs, n):
    """Share with polynomial secret + c1 X + ...; point of party i is i+1."""
    out = []
    for i in range(1, n + 1):
        acc, xp = secret, 1
        for c in coeffs:
            xp = F.mul(xp, i)
            acc ^= F.mul(c, xp)
        out.append(acc)
    return out


def lagrange_at_zero(F, pts, vals):
    acc = 0
    for i, (xi, yi) in enumerate(zip(pts, vals)):
        num, den = 1, 1
        for k, xk in enumerate(pts):
            if k != i:
                num = F.mul(num, xk)
                den = F.mul(den, xi ^ xk)
        acc ^= F.mul(yi, F.mul(num, F.inv(den)))
    return acc


def block_step_checks(rng):
    """(a) correctness of the step over GF(2^8) with n = 7, t = 2, B = 16, item length 3;
    (b) at B = 3 over GF(4): the opened vector e has the same law for every (Q, x)."""
    F = GF(0x11D, 8)                                # x is primitive modulo x^8+x^4+x^3+x^2+1
    n, t, B, ell = 7, 2, 16, 3
    for trial in range(20):
        perm = rng.permutation(B)                      # output i takes input perm[i]
        Q = np.zeros((B, B), dtype=np.int64)
        Q[np.arange(B), perm] = 1
        x = rng.integers(0, 256, size=(B, ell))
        v = rng.integers(0, 256, size=(B, ell))
        v[0] = 0                                        # masks live on the differences d_j = x_j - x_0
        def sh(val):
            return shamir_share(F, int(val), [int(c) for c in rng.integers(0, 256, size=t)], n)
        shQ = [[sh(Q[i][j]) for j in range(B)] for i in range(B)]
        shx = [[sh(x[j][k]) for k in range(ell)] for j in range(B)]
        w = np.zeros((B, ell), dtype=np.int64)          # w_i = sum_j Q_ij v_j
        for i in range(B):
            w[i] = v[perm[i]]
        shw = [[sh(w[i][k]) for k in range(ell)] for i in range(B)]
        shv = [[sh(v[j][k]) for k in range(ell)] for j in range(B)]
        # opened: e_j = (x_j - x_0) - v_j, j >= 1 (reconstructed from the sharings)
        pts = list(range(1, n + 1))
        e = np.zeros((B, ell), dtype=np.int64)
        for j in range(1, B):
            for k in range(ell):
                shares = [shx[j][k][p] ^ shx[0][k][p] ^ shv[j][k][p] for p in range(n)]
                e[j][k] = lagrange_at_zero(F, pts[:t + 1], shares[:t + 1])
                assert e[j][k] == (x[j][k] ^ x[0][k] ^ v[j][k])
        # local: [y_i] = [x_0] + sum_{j>=1} e_j [Q_ij] + [w_i]
        for i in range(B):
            for k in range(ell):
                shares = []
                for p in range(n):
                    acc = shx[0][k][p] ^ shw[i][k][p]
                    for j in range(1, B):
                        acc ^= F.mul(int(e[j][k]), shQ[i][j][p])
                    shares.append(acc)
                got = lagrange_at_zero(F, pts[:t + 1], shares[:t + 1])
                assert got == x[perm[i]][k], "block step"
                # degree stays t: any other t+1 shares give the same value
                assert got == lagrange_at_zero(F, pts[-(t + 1):], shares[-(t + 1):])
    # (b) exhaustive law of e at B = 3 over GF(4), items of one element
    laws = set()
    for perm in itertools.permutations(range(3)):
        for x in itertools.product(range(4), repeat=3):
            law = {}
            for v1 in range(4):
                for v2 in range(4):
                    e = (x[1] ^ x[0] ^ v1, x[2] ^ x[0] ^ v2)
                    law[e] = law.get(e, 0) + 1
            laws.add(tuple(sorted(law.items())))
    assert len(laws) == 1
    return True


def sampler_checks():
    """(a) The affine sampler of section 4.3(i): the 24 outcomes of (column, coin, translation) give the 24
    permutation matrices of size 4, each once, with rows computed from one product of two label bits.
    (b) The inside-out Fisher-Yates walk of 4.3(ii) on labels in GF(2^8): every choice of indices gives a
    different arrangement (B = 4 and 5, exhaustively), and the Lagrange rows are its permutation matrix."""
    N = ((0, 1), (1, 1))                                     # order three on the non-zero vectors of GF(2)^2
    seen = set()
    for a1 in ((1, 0), (0, 1), (1, 1)):                      # the accepted first columns
        for s_ in (0, 1):
            na1 = (N[0][0] * a1[0] ^ N[0][1] * a1[1], N[1][0] * a1[0] ^ N[1][1] * a1[1])
            a2 = (na1[0] ^ (s_ & a1[0]), na1[1] ^ (s_ & a1[1]))
            assert a2 != (0, 0) and a2 != a1
            for c in ((0, 0), (0, 1), (1, 0), (1, 1)):
                rows = []
                for x in ((0, 0), (1, 0), (0, 1), (1, 1)):
                    y = (a1[0] & x[0] ^ a2[0] & x[1] ^ c[0], a1[1] & x[0] ^ a2[1] & x[1] ^ c[1])
                    p = y[0] & y[1]                          # the one product of the row
                    row = (1 ^ y[0] ^ y[1] ^ p, y[0] ^ p, y[1] ^ p, p)   # indicator of y among 00, 10, 01, 11
                    assert sum(row) == 1
                    rows.append(row)
                assert all(sum(r[k] for r in rows) == 1 for k in range(4))
                assert rows[3] == tuple(1 ^ rows[0][k] ^ rows[1][k] ^ rows[2][k] for k in range(4))
                seen.add(tuple(rows))
    assert len(seen) == 24
    F = GF(0x11D, 8)
    for B in (4, 5):
        alpha = list(range(1, B + 1))
        outs = set()
        for choice in itertools.product(*[range(i + 1) for i in range(1, B)]):
            y = [alpha[0]]
            for i, J in zip(range(1, B), choice):
                h = [1 if k == J else 0 for k in range(i + 1)]
                p = [F.mul(h[k], y[k]) for k in range(i)]
                new_i = F.mul(h[i], alpha[i])
                for v in p:
                    new_i ^= v
                y = [y[k] ^ p[k] ^ F.mul(h[k], alpha[i]) for k in range(i)] + [new_i]
            assert sorted(y) == alpha
            outs.add(tuple(y))
            for yi in y:                                     # Lagrange row: L_k(y_i) = [y_i = alpha_k]
                for k in range(B):
                    num, den = 1, 1
                    for l in range(B):
                        if l != k:
                            num = F.mul(num, yi ^ alpha[l])
                            den = F.mul(den, alpha[k] ^ alpha[l])
                    assert F.mul(num, F.inv(den)) == (1 if yi == alpha[k] else 0)
        assert len(outs) == math.factorial(B)
    return True


def main():
    print("1. Lemmas B2-B7 on every shape, exact arithmetic")
    cases = check_first_row_share(13, (2, 3, 4, 5))
    print(f"   share of tableaux with 1..B in the first row = h*_B/(n)_B <= h_B/(n)_B: "
          f"{cases} (shape, B) cases up to 13 cells, B = 2..5, no violation")
    for M, B in ((8, 2), (8, 4), (9, 3), (12, 2), (12, 3), (12, 4), (12, 6), (15, 3), (15, 5), (16, 2),
                 (16, 4), (16, 8), (18, 3), (18, 6), (20, 4), (20, 5), (20, 10), (24, 2), (24, 3), (24, 4),
                 (24, 6), (24, 8), (24, 12), (28, 4), (28, 7), (30, 5), (30, 6), (32, 4), (32, 8), (32, 16)):
        n_shapes, _ = check_shapes(M, B)
        print(f"   M = {M:>2}, B = {B:>2}: {n_shapes:>5} shapes, no violation")
        sys.stdout.flush()
    print()
    print("2. Theorem B1 identity against brute force over all sequences of public partitions")
    for M, B, Rs in ((4, 2, (1, 2, 3, 4)), (6, 2, (1, 2, 3)), (6, 3, (1, 2, 3, 4)), (8, 2, (1, 2)), (8, 4, (1, 2)),
                     (9, 3, (1, 2))):
        K = kostka_rect(M, B)
        for R in Rs:
            brute, nparts = brute_chi2(M, B, R)
            formula = exact_sum(M, B, R, K)
            assert brute == formula, (M, B, R, brute, formula)
            print(f"   M = {M}, B = {B}, R = {R}: {nparts} partitions; brute force = formula = "
                  f"{formula} ({float(formula):.6g})")
            sys.stdout.flush()
    print()
    print("3. Lemma B8: the radix pass on pairs; f2*b2 = (D-1)/M and b11 = 0")
    for digits in ((2, 2), (2, 2, 2), (3, 3), (4, 2), (2, 4), (4, 4), (3, 4), (2, 3, 2), (3, 3, 3), (2, 3, 4),
                   (5, 5), (4, 4, 2), (6, 6)):
        M, D, tot_ord, tot_un = pass_pair_norms(digits)
        want = Fraction(M - 1 + D, M)
        assert tot_ord == want and tot_un == want, (digits, tot_ord, tot_un, want)
        print(f"   digits {digits}: M = {M}; ordered = unordered = (M-1+D)/M = {want}")
        sys.stdout.flush()
    print()
    print("4. The group-wise bound against the exact sum over shapes")
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location("bound", os.path.join(here, "05-block-shuffle-bound.py"))
    bound = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bound)
    for M, B in ((16, 4), (24, 4), (32, 4), (32, 8), (32, 16), (36, 6), (40, 4), (40, 8)):
        K = kostka_rect(M, B)
        inst = bound.Instance(M, B)
        D = len(bound.radix_pass(M, B))
        for R in (2, 4, 8, 16):
            ex = Fraction(0)
            for lam, k in K.items():
                if M - lam[0] >= 3:
                    f = dim(lam)
                    ex += Fraction(k, f) ** R * f * f
            lg_exact = math.log2(ex) if ex > 0 else -math.inf
            lg_bound, _ = inst.tail(R)
            assert lg_bound >= lg_exact - 1e-6, (M, B, R, lg_bound, lg_exact)
            print(f"   M = {M}, B = {B}, R = {R:>2}: log2 sum over j >= 3 exact {lg_exact:9.2f}, bound {lg_bound:9.2f}")
        sys.stdout.flush()
    print()
    print("5. The one-round block step")
    rng = np.random.default_rng(5)
    assert block_step_checks(rng)
    print("   20 random blocks of 16 over GF(2^8), n = 7, t = 2: outputs are degree-t sharings of Q x")
    print("   B = 3 over GF(4): the opened differences have one law for all 6 permutations and 64 inputs")
    print()
    print("6. The samplers of the permutation matrix")
    assert sampler_checks()
    print("   affine sampler, B = 4: 24 outcomes, 24 distinct permutation matrices, rows from one product each")
    print("   inside-out Fisher-Yates on field labels, B = 4 and 5: B! outcomes, B! distinct arrangements; "
          "Lagrange rows are the matrix")


if __name__ == "__main__":
    main()
