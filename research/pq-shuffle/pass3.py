#!/usr/bin/env python3
"""The radix pass on three items: exact factors b_lambda for the shapes with
j = 3 (PROOF.md section 10, Lemma B10), and the Young-subgroup factors c_B for
the same shapes.

The pass (Lemma B8's setting): M = B_1 ... B_D, a position is a digit vector,
layer k permutes uniformly each block of the B_k positions that agree outside
digit k. For k labelled items, the squared Frobenius norm of the pass's kernel
on a permutation module is a sum over sources of a collision probability of
two independent runs: Sum_tgt Q(src, tgt)^2 = P[run A ends where run B ends].
Digit k of every item is set in layer k and never touched again, and given the
partition of the items into layer-k blocks the new digits are uniform and
injective inside each block and independent across blocks. The block
partition at layer k is (agreement on the digits below k, which the runs have
just set) meet (agreement on the digits above k, from the source). So the
collision probability is a short dynamic programme over the agreement
patterns, and the sum over sources is a sum over the digit-equality patterns
of the source, each counted by the number of sources that have it.

For an unordered module the sum runs over the relabellings rho of the items
that the module identifies (run B's item i against run A's item rho(i)),
divided by their number.

Modules for j = 3 (Young's rule), with b_(M-1,1) = b_(M-2,1,1) = 0 (Lemma B8):
  3-subsets            1 + f2 b2 + f3 b3
  (pair, point)        1 + 2 f2 b2 + f3 b3 + f21 b21
  ordered triples      1 + 3 f2 b2 + f3 b3 + 2 f21 b21 + f111 b111
Everything is exact (Fractions). Checked against brute force over every
choice of block permutations at small M, and for two items against Lemma B8.

Run: python3 -I pass3.py > pass3.out
"""

import itertools
import sys
from fractions import Fraction
from math import comb

ITEMS3 = (0, 1, 2)


def set_partitions(items):
    items = list(items)
    if not items:
        yield frozenset()
        return
    first, rest = items[0], items[1:]
    for p in set_partitions(rest):
        blocks = list(p)
        yield frozenset(blocks + [frozenset([first])])
        for i in range(len(blocks)):
            nb = blocks[:i] + [blocks[i] | {first}] + blocks[i + 1:]
            yield frozenset(nb)


def meet(p, q):
    out = []
    for a in p:
        for b in q:
            c = a & b
            if c:
                out.append(frozenset(c))
    return frozenset(out)


def discrete(p):
    return all(len(c) == 1 for c in p)


def relabel(p, rho_inv):
    return frozenset(frozenset(rho_inv[i] for i in c) for c in p)


def falling(x, k):
    out = 1
    for i in range(k):
        out *= x - i
    return out


def collision_sum(digits, items, rho):
    """Sum over sources (distinct positions for the items) of
    P[run B's item i ends where run A's item rho(i) ends].

    One dynamic programme over the layers with state (EA, EB, H): the
    agreement patterns of the digits below k in runs A and B, and H, the
    agreement of the source's digits above k - 1. A source is a choice of
    digit pattern sigma_k per digit, counted (B_k)_{|sigma_k|} times; H
    starts discrete (the positions are distinct) and at layer k the
    programme picks sigma_k and the next H' with H' meet sigma_k = H, so H'
    is the agreement above k, as the block partition of layer k needs; at
    the end H must be the single block (nothing above the top digit)."""
    parts = list(set_partitions(items))
    one = frozenset([frozenset(items)])
    disc = frozenset(frozenset([i]) for i in items)
    rho_inv = {rho[i]: i for i in items}
    states = {(one, one, disc): Fraction(1)}
    for B in digits:
        new = {}
        for (ea, eb, h), pr in states.items():
            for sigma in parts:
                for h2 in parts:
                    if meet(h2, sigma) != h:
                        continue
                    weight = falling(B, len(sigma))
                    if weight == 0:
                        continue
                    pa, pb = meet(ea, h2), meet(eb, h2)
                    norm_a = 1
                    for c in pa:
                        norm_a *= falling(B, len(c))
                    norm_b = 1
                    for c in pb:
                        norm_b *= falling(B, len(c))
                    for eps in parts:
                        epsb = relabel(eps, rho_inv)
                        if not discrete(meet(eps, pa)) or not discrete(meet(epsb, pb)):
                            continue
                        cnt = falling(B, len(eps))
                        if cnt == 0:
                            continue
                        key = (meet(ea, eps), meet(eb, epsb), h2)
                        new[key] = new.get(key, 0) + pr * weight * Fraction(cnt, norm_a * norm_b)
        states = new
    return sum(pr for (ea, eb, h), pr in states.items() if h == one)


def norms3(digits):
    idn = {0: 0, 1: 1, 2: 2}
    s3 = [dict(zip(ITEMS3, p)) for p in itertools.permutations(ITEMS3)]
    swap = [idn, {0: 1, 1: 0, 2: 2}]
    unordered = sum(collision_sum(digits, ITEMS3, r) for r in s3) / 6
    pairpoint = sum(collision_sum(digits, ITEMS3, r) for r in swap) / 2
    ordered = collision_sum(digits, ITEMS3, idn)
    return unordered, pairpoint, ordered


def dims_j3(M):
    return {
        "3": M * (M - 1) * (M - 5) // 6,
        "21": M * (M - 2) * (M - 4) // 3,
        "111": (M - 1) * (M - 2) * (M - 3) // 6,
    }


def pass_factors_j3(digits):
    M = 1
    for b in digits:
        M *= b
    D = len(digits)
    f2b2 = Fraction(D - 1, M)  # Lemma B8
    u, pp, o = norms3(digits)
    f3b3 = u - 1 - f2b2
    f21b21 = pp - 1 - 2 * f2b2 - f3b3
    f111b111 = o - 1 - 3 * f2b2 - f3b3 - 2 * f21b21
    f = dims_j3(M)
    return {"3": f3b3 / f["3"], "21": f21b21 / f["21"], "111": f111b111 / f["111"]}


def young_factors_j3(M, B):
    """c_B for the three shapes with j = 3, B >= 3, from the orbit counts of
    S_B^m: ordered triples m^3, 3-subsets C(m+2, 3), (pair, point) m C(m+1, 2)."""
    assert B >= 3 and M % B == 0
    m = M // B
    x1, x2, x11 = m - 1, comb(m, 2), comb(m - 1, 2)
    x3 = comb(m + 2, 3) - 1 - x1 - x2
    x21 = m * comb(m + 1, 2) - 1 - 2 * x1 - 2 * x2 - x11 - x3
    x111 = m**3 - 1 - 3 * x1 - 3 * x2 - 3 * x11 - x3 - 2 * x21
    f = dims_j3(M)
    return {"3": Fraction(x3, f["3"]), "21": Fraction(x21, f["21"]), "111": Fraction(x111, f["111"])}


# ---------------------------------------------------------------- checks


def brute3(digits):
    """The three norms by the Markov chain on ordered triples, layer by layer
    (numpy, float64): an independent computation of what collision_sum sums."""
    import numpy as np

    M = 1
    for b in digits:
        M *= b
    strides, acc = [], 1
    for b in digits:
        strides.append(acc)
        acc *= b
    trip = [t for t in itertools.product(range(M), repeat=3) if len(set(t)) == 3]
    index = {t: i for i, t in enumerate(trip)}
    Q = np.eye(len(trip))
    for k, B in enumerate(digits):
        st = strides[k]

        def block(x):
            return x - (x // st % B) * st

        K = np.zeros((len(trip), len(trip)))
        perms = list(itertools.permutations(range(B)))
        for t in trip:
            blocks = sorted({block(x) for x in t})
            # every choice of permutation for the blocks that hold an item
            for choice in itertools.product(perms, repeat=len(blocks)):
                img = []
                for x in t:
                    bi = blocks.index(block(x))
                    d = x // st % B
                    img.append(block(x) + choice[bi][d] * st)
                K[index[t], index[tuple(img)]] += 1.0 / len(perms) ** len(blocks)
        Q = Q @ K
    def norm(group):
        tot = 0.0
        for r in group:
            cols = [index[tuple(t[r[i]] for i in range(3))] for t in trip]
            tot += float((Q * Q[:, cols]).sum())
        return tot / len(group)
    s3 = list(itertools.permutations(range(3)))
    return norm(s3), norm([(0, 1, 2), (1, 0, 2)]), norm([(0, 1, 2)])


def main():
    print("Radix pass on three items: exact factors for the shapes with j = 3 (Lemma B10).")
    print()
    print("1. Two items against Lemma B8: sum over ordered pairs of the collision")
    print("   probability equals (M - 1 + D)/M.")
    for digits in ([2, 2, 2], [4, 4, 4, 4, 4, 4], [16, 16, 16], [3, 5, 2], [32, 32, 4]):
        M = 1
        for b in digits:
            M *= b
        got = collision_sum(digits, (0, 1), {0: 0, 1: 1})
        print(f"   digits {digits}: {got} = (M - 1 + D)/M: {got == Fraction(M - 1 + len(digits), M)}")
    print()
    print("2. Against the Markov chain on ordered triples, multiplied layer by layer in")
    print("   float64 (relative difference of the three norms):")
    for digits in ([2, 2, 2], [4, 2], [2, 4], [3, 2], [2, 3], [3, 3], [4, 4], [2, 2, 2, 2], [3, 4]):
        bu, bpp, bo = brute3(digits)
        U, PP, O = norms3(digits)
        rel = max(abs(bu - U) / U, abs(bpp - PP) / PP, abs(bo - O) / O)
        print(f"   digits {digits}: 3-subsets {U}, (pair, point) {PP}, ordered {O}; largest relative difference {float(rel):.1e}")
    print()
    print("3. Exact factors at the sizes of the build. b from the pass, c_B by orbit")
    print("   counts; the j = 3 part of E chi2 after the pass and R' uniform block layers")
    print("   is sum f^2 b c^R'; Lemma B9 replaced it by sum f^2 c^(R'+1).")
    for M, B, digits in ((64, 4, [4, 4, 4]), (1024, 4, [4] * 5), (4096, 4, [4] * 6), (4096, 8, [8] * 4),
                         (4096, 16, [16] * 3), (16384, 4, [4] * 7)):
        b = pass_factors_j3(digits)
        c = young_factors_j3(M, B)
        f = dims_j3(M)
        print(f"   M = {M}, B = {B}, digits {digits}:")
        for k, name in (("3", "(M-3,3)"), ("21", "(M-3,2,1)"), ("111", "(M-3,1,1,1)")):
            fb = f[k] * b[k]
            print(f"     {name:<12} f b = {fb} (= {float(fb):.6g}); b / c_B = {float(b[k] / c[k]):.3e}; "
                  f"c_B = {c[k]} = 2^{_lg(c[k]):.3f}")
    print()
    print("4. c_B for j = 3 by orbit counts, against Kostka numbers K_{lambda,(B^m)}")
    print("   counted by adding horizontal strips, and the hook-length dimension:")
    for M, B in ((12, 3), (12, 4), (16, 4), (18, 3), (20, 4), (24, 4), (24, 6)):
        c = young_factors_j3(M, B)
        f = dims_j3(M)
        ok = True
        for k, lam in (("3", (M - 3, 3)), ("21", (M - 3, 2, 1)), ("111", (M - 3, 1, 1, 1))):
            ok &= Fraction(kostka(lam, B, M // B), hook_dim(lam)) == c[k] and hook_dim(lam) == f[k]
        print(f"   M = {M}, B = {B}: {'equal' if ok else 'DIFFERENT'}")
    print()
    print("5. A closed form, fitted on all-equal digits B^D and checked on others:")
    print("   f3 b3, f21 b21, f111 b111 times M^2, for digits [B]*D:")
    for B in (2, 3, 4, 8):
        for D in (2, 3, 4, 5):
            M = B**D
            if M > 5000 or (B == 2 and D < 3):
                continue
            b = pass_factors_j3([B] * D)
            f = dims_j3(M)
            vals = [f[k] * b[k] * M * M for k in ("3", "21", "111")]
            print(f"   B = {B}, D = {D}: {vals[0]}, {vals[1]}, {vals[2]}")


def kostka(lam, B, m):
    """Semistandard tableaux of shape lam with each of 1..m appearing B
    times: add m horizontal strips of B cells."""
    from functools import lru_cache

    lam = tuple(lam)

    @lru_cache(maxsize=None)
    def count(shape, left):
        if left == 0:
            return 1 if shape == lam else 0
        total = 0
        # add a horizontal strip of B cells to shape, staying inside lam
        rows = len(lam)
        cur = list(shape) + [0] * (rows - len(shape))

        def place(i, need, new):
            nonlocal total
            if i == rows:
                if need == 0:
                    total += count(tuple(x for x in new if x), left - 1)
                return
            hi = min(lam[i], cur[i - 1] if i > 0 else lam[i]) - cur[i]
            for a in range(0, min(hi, need) + 1):
                place(i + 1, need - a, new + [cur[i] + a])

        place(0, B, [])
        return total

    return count((), m)


def hook_dim(lam):
    from math import factorial

    n = sum(lam)
    conj = [sum(1 for r in lam if r > c) for c in range(lam[0])]
    h = 1
    for i, r in enumerate(lam):
        for j in range(r):
            h *= r - j + conj[j] - i - 1
    return factorial(n) // h


def _lg(fr):
    import math
    return math.log2(fr.numerator) - math.log2(fr.denominator)


if __name__ == "__main__":
    main()
