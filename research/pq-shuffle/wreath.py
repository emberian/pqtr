#!/usr/bin/env python3
"""Lemma W of docs/horizon/05-block-shuffle.md, section 7: blocks of 16 permuted
by a uniform element of the wreath product G = S_4 wr S_4 (four affine samples
of S_4 on the sub-blocks and a fifth permuting the sub-blocks), against the
full S_16 and against S_4^4.

For a layer uniform on G^m (m blocks of 16, a uniform public relabelling),
Theorem B1 gives the factor beta_G(lambda) = mult_lambda / f_lambda, with
mult_lambda the multiplicity of the irreducible lambda in the permutation
representation of S_M on the cosets of G^m. Here mult_lambda is computed
exactly for every shape with j = M - lambda_1 <= 4, from orbit counts:

  * the number of G^m-orbits on the Young module M^mu, mu = (M - j, mu*),
    is sum_lambda K_{lambda,mu} mult_lambda (Frobenius reciprocity, Young's
    rule), so the twelve shapes with j <= 4 are a unitriangular system;
  * a point of M^mu is j distinct positions coloured by the parts of mu*
    (colour classes of sizes mu*_1, mu*_2, ...). The blocks are fixed by
    G^m, so an orbit is a choice, per block, of the G-orbit of what lies in
    it, and the count is the coefficient of x^mu* in (sum_c O_G(c) x^c)^m,
    with O_G(c) the number of G-orbits on coloured configurations of one
    block with colour counts c (computed by closing every configuration
    under the generators of G).

The same programme with S_16 (one orbit per colour count) gives c_16, and
with blocks of four (m' = 4m) gives c_4; both are checked against the
closed forms of Lemma B2 and pass3.py's young_factors_j3.

Run: python3 -I wreath.py > wreath.out
"""

import itertools
import os
import sys
from fractions import Fraction
from functools import lru_cache
from math import comb, factorial

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pass3  # noqa: E402


def partitions(n, top=None):
    if top is None:
        top = n
    if n == 0:
        yield ()
        return
    for k in range(min(n, top), 0, -1):
        for rest in partitions(n - k, k):
            yield (k,) + rest


def wreath_generators():
    """S_4 wr S_4 on points 4 s + o (sub-block s, offset o)."""
    def perm(f):
        return tuple(f(p) for p in range(16))
    swap_bottom = perm(lambda p: {0: 1, 1: 0}.get(p, p))
    cycle_bottom = perm(lambda p: (p + 1) % 4 if p < 4 else p)
    swap_top = perm(lambda p: (4 * {0: 1, 1: 0}.get(p // 4, p // 4) + p % 4))
    cycle_top = perm(lambda p: (4 * ((p // 4 + 1) % 4) + p % 4))
    return [swap_bottom, cycle_bottom, swap_top, cycle_top]


def group_order(gens, n):
    seen = {tuple(range(n))}
    frontier = [tuple(range(n))]
    while frontier:
        nxt = []
        for g in frontier:
            for h in gens:
                k = tuple(h[g[i]] for i in range(n))
                if k not in seen:
                    seen.add(k)
                    nxt.append(k)
        frontier = nxt
    return len(seen)


def orbit_count(gens, n, counts):
    """G-orbits on configurations of disjoint sets of points of sizes
    counts[0], counts[1], ... (labelled colours) in {0..n-1}."""
    total = sum(counts)
    if total > n:
        return 0
    configs = []

    def build(i, used, acc):
        if i == len(counts):
            configs.append(tuple(acc))
            return
        free = [p for p in range(n) if p not in used]
        for s in itertools.combinations(free, counts[i]):
            build(i + 1, used | set(s), acc + [frozenset(s)])

    build(0, set(), [])
    index = {c: i for i, c in enumerate(configs)}
    parent = list(range(len(configs)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for c in configs:
        a = index[c]
        for g in gens:
            img = tuple(frozenset(g[p] for p in s) for s in c)
            b = index[img]
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb
    return len({find(i) for i in range(len(configs))})


def block_poly(orbits, mu):
    """{c: O(c)} for all c <= mu componentwise (c a tuple)."""
    out = {}
    for c in itertools.product(*[range(k + 1) for k in mu]):
        out[c] = orbits(c)
    return out


def power_coeff(poly, mu, m):
    """Coefficient of x^mu in poly^m, poly a dict over tuples <= mu."""
    def mul(a, b):
        out = {}
        for ka, va in a.items():
            for kb, vb in b.items():
                k = tuple(x + y for x, y in zip(ka, kb))
                if all(x <= y for x, y in zip(k, mu)):
                    out[k] = out.get(k, 0) + va * vb
        return out

    result = {tuple(0 for _ in mu): 1}
    base = dict(poly)
    e = m
    while e:
        if e & 1:
            result = mul(result, base)
        base = mul(base, base)
        e >>= 1
    return result.get(tuple(mu), 0)


@lru_cache(maxsize=None)
def kostka_comp(shape, content):
    """Semistandard tableaux of `shape` with content the composition
    `content` (add horizontal strips of the given sizes in order)."""
    shape = tuple(shape)
    if not shape:
        return 1 if sum(content) == 0 else 0
    rows = len(shape)

    @lru_cache(maxsize=None)
    def count(cur, i):
        if i == len(content):
            return 1 if cur == shape else 0
        need = content[i]
        total = 0

        def place(r, need, new):
            nonlocal total
            if r == rows:
                if need == 0:
                    total += count(tuple(new), i + 1)
                return
            hi = min(shape[r], cur[r - 1] if r > 0 else shape[r]) - cur[r]
            for a in range(0, min(hi, need) + 1):
                place(r + 1, need - a, new + [cur[r] + a])

        place(0, need, [])
        return total

    return count(tuple(0 for _ in shape), 0)


def big_kostka(lam_star, jl, mu_star, jm):
    """K_{(M - jl, lam*), (M - jm, mu*)} for M large: the tail of the first
    row takes any multiset of the colours (one way per content alpha), and
    the rows below are a tableau of lam* with the rest."""
    if jl > jm:
        return 0
    r = jm - jl
    total = 0
    for alpha in itertools.product(*[range(k + 1) for k in mu_star]):
        if sum(alpha) != r:
            continue
        rest = tuple(k - a for k, a in zip(mu_star, alpha))
        total += kostka_comp(tuple(lam_star), rest)
    return total


def dim(M, lam_star):
    j = sum(lam_star)
    return pass3.hook_dim((M - j,) + tuple(lam_star))


def multiplicities(M, m, orbits, J=4):
    """mult_lambda for every lambda = (M - j, lam*) with j <= J, given the
    per-block orbit counter orbits(c)."""
    shapes = [(j, lam) for j in range(J + 1) for lam in partitions(j)]
    count = {}
    for j, mu in shapes:
        poly = block_poly(orbits, mu)
        count[(j, mu)] = power_coeff(poly, mu, m)
    mult = {}
    # unitriangular: process by j, and within j from the most dominant mu*
    for j, mu in shapes:
        rest = count[(j, mu)]
        for (jl, lam), v in mult.items():
            rest -= big_kostka(lam, jl, mu, j) * v
        mult[(j, mu)] = rest  # K_{mu, mu} = 1, and less dominant mu* come later
    return mult


def main():
    gens = wreath_generators()
    order = group_order(gens, 16)
    print("Lemma W: blocks of 16 under the wreath product S_4 wr S_4, against S_16 and S_4^4.")
    print(f"|G| = {order} = 24^5: {order == 24 ** 5}")
    cache = {}

    def wreath_orbits(c):
        key = tuple(c)
        if key not in cache:
            cache[key] = orbit_count(gens, 16, key)
        return cache[key]

    def full_orbits(c):
        return 1 if sum(c) <= 16 else 0

    def four_orbits(c):
        return 1 if sum(c) <= 4 else 0

    print("G-orbits on one block: ordered pairs", wreath_orbits((1, 1)), "unordered pairs", wreath_orbits((2,)),
          "3-subsets", wreath_orbits((3,)), "ordered triples", wreath_orbits((1, 1, 1)),
          "4-subsets", wreath_orbits((4,)), "ordered 4-tuples", wreath_orbits((1, 1, 1, 1)))
    print()
    names = lambda lam: "(M" + "".join(f",{k}" for k in lam) + ")" if lam else "(M)"
    for m in (16, 64, 256, 1024):
        M = 16 * m
        wr = multiplicities(M, m, wreath_orbits)
        fu = multiplicities(M, m, full_orbits)
        fo = multiplicities(M, 4 * m, four_orbits)
        # checks against the closed forms
        assert fu[(1, (1,))] == m - 1 and fu[(2, (2,))] == comb(m, 2) and fu[(2, (1, 1))] == comb(m - 1, 2)
        c3 = pass3.young_factors_j3(M, 16)
        f = pass3.dims_j3(M)
        assert Fraction(fu[(3, (3,))], f["3"]) == c3["3"] and Fraction(fu[(3, (2, 1))], f["21"]) == c3["21"]
        assert Fraction(fu[(3, (1, 1, 1))], f["111"]) == c3["111"]
        c34 = pass3.young_factors_j3(M, 4)
        assert Fraction(fo[(3, (3,))], f["3"]) == c34["3"]
        print(f"m = {m} blocks of 16 (M = {M}): beta_G / c_16 and beta_G / c_4, exact")
        for key in sorted(wr):
            j, lam = key
            if j == 0:
                continue
            r16 = Fraction(wr[key], fu[key]) if fu[key] else None
            r4 = Fraction(wr[key], fo[key]) if fo[key] else None
            s16 = f"{float(r16):.6f}" if r16 is not None else "  (c_16 = 0)"
            s4 = f"{float(r4):.6f}" if r4 is not None else "-"
            fit = f"; m (ratio - 1) / j^2 = {float((r16 - 1) * m / j ** 2):.3f}" if r16 not in (None, 1) else ""
            print(f"  {names(lam):<14} j = {j}: mult G {wr[key]}, S_16 {fu[key]}; beta_G/c_16 = {s16}, beta_G/c_4 = {s4}{fit}")
        print()


if __name__ == "__main__":
    main()
