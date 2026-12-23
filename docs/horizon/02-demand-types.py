#!/usr/bin/env python3
"""Checks for docs/horizon/02-multigood-clearing.md.  Standard library only.

Run:  python3 -I 02-demand-types.py > 02-demand-types.out

Parts
  1  unimodularity of the bid languages, and maximality of the interval language
  2  positive-dot books: least equilibrium price by steepest ascent, the
     certificate, and what the ascent path leaks beyond the price
  3  a non-unimodular language (either-or across outcomes + complete-set merge)
     with no integral equilibrium
  4  K one-good books coupled by a complete-set facility: the price found by a
     bisection on one scalar, checked against brute force
  5  the DC power-flow triangle: its demand-change vectors are not unimodular
"""
import random
from fractions import Fraction
from itertools import combinations, product

random.seed(2)


# ---------------------------------------------------------------- part 1
def det(rows):
    m = [[Fraction(x) for x in r] for r in rows]
    n, d = len(m), Fraction(1)
    for c in range(n):
        piv = next((r for r in range(c, n) if m[r][c] != 0), None)
        if piv is None:
            return 0
        if piv != c:
            m[c], m[piv] = m[piv], m[c]
            d = -d
        d *= m[c][c]
        for r in range(c + 1, n):
            f = m[r][c] / m[c][c]
            for k in range(c, n):
                m[r][k] -= f * m[c][k]
    return int(d)


def worst_det(vecs, n):
    """largest |det| over n-subsets (the vectors span, so <=1 means unimodular)"""
    return max(abs(det(s)) for s in combinations(vecs, n))


def unit(n, i):
    return tuple(1 if k == i else 0 for k in range(n))


def strong_subst(n):
    v = [unit(n, i) for i in range(n)]
    v += [tuple(a - b for a, b in zip(unit(n, i), unit(n, j)))
          for i in range(n) for j in range(i + 1, n)]
    return v


def intervals(n):
    return [tuple(1 if i <= k <= j else 0 for k in range(n))
            for i in range(n) for j in range(i, n)]


def primitive(v):
    from math import gcd
    g = 0
    for x in v:
        g = gcd(g, abs(x))
    return g == 1


def maximality(vecs, n, box):
    """every primitive vector in [-box,box]^n outside +-vecs breaks unimodularity?"""
    have = set(vecs) | {tuple(-x for x in v) for v in vecs}
    tried = broke = 0
    for v in product(range(-box, box + 1), repeat=n):
        if v in have or not primitive(v) or v < tuple(-x for x in v):
            continue
        tried += 1
        # only subsets containing v can be new
        if any(abs(det(s + (v,))) > 1 for s in combinations(vecs, n - 1)):
            broke += 1
    return tried, broke


print("== 1. unimodularity ==")
for n in (3, 4, 5, 6):
    ss, iv = strong_subst(n), intervals(n)
    print(f"n={n}: strong substitutes ({len(ss)} vectors) worst |det| = {worst_det(ss, n)};"
          f" intervals ({len(iv)} vectors, incl. singles and the complete set) worst |det| = {worst_det(iv, n)}")
for n, box in ((3, 3), (4, 2)):
    t, b = maximality(intervals(n), n, box)
    print(f"n={n}: of {t} other primitive vectors with entries in [-{box},{box}], {b} break unimodularity"
          f" when added to the interval set")
for n in (2, 3, 4):
    swaps = [unit(n, i) for i in range(n)] + \
            [tuple(a - b for a, b in zip(unit(n, i), unit(n, j))) for i in range(n) for j in range(i + 1, n)] + \
            [tuple([1] * n)]
    print(f"n={n}: singles + either-or swaps + complete set: worst |det| = {worst_det(swaps, n)}")
print("weighted basket (1,2,0),(0,1,2) with singles and the complete set, n=3: worst |det| =",
      worst_det([unit(3, i) for i in range(3)] + [(1, 1, 1), (1, 2, 0), (0, 1, 2)], 3))


# ---------------------------------------------------------------- part 2
def lyap(p, dots, s):
    """g(p) = p.s + sum_b max(0, max_i (b_i - p_i)); s = units for sale"""
    return sum(a * b for a, b in zip(p, s)) + sum(max(0, max(b[i] - p[i] for i in range(len(p)))) for b in dots)


def subsets(K):
    return [frozenset(i for i in range(K) if m >> i & 1) for m in range(1, 1 << K)]


def ascend(dots, s, K, start=None):
    """GreedyUpMinimal (Murota Thm 7.16/8.4): add the minimal minimiser X of g(p + chi_X)."""
    p = list(start) if start else [0] * K
    path = [tuple(p)]
    while True:
        g0 = lyap(p, dots, s)
        best, arg = g0, []
        for X in subsets(K):
            q = [p[i] + (i in X) for i in range(K)]
            v = lyap(q, dots, s)
            if v < best:
                best, arg = v, [X]
            elif v == best and v < g0:
                arg.append(X)
        if not arg:
            return tuple(p), path
        X = frozenset.intersection(*arg)          # minimisers form a lattice
        assert X in arg
        p = [p[i] + (i in X) for i in range(K)]
        path.append(tuple(p))


def demand(b, p):
    """demand set of a positive dot: goods (0 = reject) attaining max(0, b_i - p_i)"""
    vals = [0] + [b[i] - p[i] for i in range(len(p))]
    m = max(vals)
    return [i for i, v in enumerate(vals) if v == m]


def allocate(dots, s, p):
    """certificate: a choice in each dot's demand set that sells every good with p_i > 0
    exactly and no good beyond its supply.  Backtracking; books are tiny."""
    K = len(p)
    ds = [demand(b, p) for b in dots]
    left = list(s)

    def go(j):
        if j == len(dots):
            return [] if all(left[i] == 0 or p[i] == 0 for i in range(K)) else None
        for c in ds[j]:
            if c == 0:
                r = go(j + 1)
                if r is not None:
                    return [0] + r
            elif left[c - 1] > 0:
                left[c - 1] -= 1
                r = go(j + 1)
                left[c - 1] += 1
                if r is not None:
                    return [c] + r
        return None
    return go(0)


def grid_min(dots, s, K, T, cap=None):
    """all minimisers of g on {0..T}^K (optionally with every price <= cap)"""
    top = T if cap is None else min(T, cap)
    best, arg = None, []
    for p in product(range(top + 1), repeat=K):
        v = lyap(p, dots, s)
        if best is None or v < best:
            best, arg = v, [p]
        elif v == best:
            arg.append(p)
    return best, arg


print("\n== 2. positive-dot books, K = 3 goods, prices 0..8 ==")
K, T = 3, 8
dots = [(7, 2, 0), (6, 5, 1), (3, 6, 4), (5, 5, 5), (2, 1, 6), (4, 0, 3)]
s = (1, 2, 1)
pstar, path = ascend(dots, s, K)
best, arg = grid_min(dots, s, K, T)
least = tuple(min(q[i] for q in arg) for i in range(K))
alloc = allocate(dots, s, pstar)
print("dots (values for goods 1..3):", dots, " units for sale:", s)
print("ascent path from 0:", path)
print("least equilibrium price:", pstar, "| brute-force least minimiser:", least,
      "| steps:", len(path) - 1, "= max coordinate", max(pstar))
print("allocation (0 = unfilled):", alloc, "| welfare:",
      sum(dots[j][c - 1] for j, c in enumerate(alloc) if c), "| min of g:", best)

# statistics on random books
stats = dict(books=0, eq=0, least_ok=0, steps_ok=0, box_ok=0, proj_differs=0)
by_price = {}
for _ in range(400):
    nb = random.randint(3, 7)
    dts = [tuple(random.randint(0, T - 1) for _ in range(K)) for _ in range(nb)]
    sup = tuple(random.randint(0, 2) for _ in range(K))
    p, pth = ascend(dts, sup, K)
    bst, ar = grid_min(dts, sup, K, T)
    lst = tuple(min(q[i] for q in ar) for i in range(K))
    stats["books"] += 1
    stats["eq"] += allocate(dts, sup, p) is not None
    stats["least_ok"] += (p == lst)
    stats["steps_ok"] += (len(pth) - 1 == max(p))
    # is the k-th point of the path the least minimiser under the price cap k?
    ok = True
    for k, q in enumerate(pth):
        _, a = grid_min(dts, sup, K, T, cap=k)
        ok &= (q == tuple(min(x[i] for x in a) for i in range(K)))
    stats["box_ok"] += ok
    proj = [tuple(min(p[i], k) for i in range(K)) for k in range(len(pth))]
    stats["proj_differs"] += (proj != pth)
    by_price.setdefault((p, len(dts)), set()).add(tuple(pth))
print("random books:", stats)
multi = [(k, v) for k, v in by_price.items() if len(v) > 1]
print("price vectors reached by more than one ascent path (same price, same order count):", len(multi))
if multi:
    (p, nb), v = multi[0]
    v = sorted(v)
    print("  example: price", p, "with", nb, "orders;\n   path A:", v[0], "\n   path B:", v[1])


# ---------------------------------------------------------------- part 3
print("\n== 3. either-or across outcomes + complete-set merge: not unimodular (det 2) ==")
# goods: YES, NO.  Agent 1 wants one claim, either one: values 40 (YES) or 30 (NO).
# Agent 2 holds one complete set, worth 50 by merging, a half set is worth 0.
u1 = {(0, 0): 0, (1, 0): 40, (0, 1): 30, (1, 1): 40}
u2 = {(0, 0): 0, (1, 0): 0, (0, 1): 0, (1, 1): 50}
supply = (1, 1)


def dem(u, p):
    vals = {x: Fraction(v) - x[0] * p[0] - x[1] * p[1] for x, v in u.items()}
    m = max(vals.values())
    return {x for x, v in vals.items() if v == m}, m


found, lmin = [], None
for a in range(0, 241):
    for b in range(0, 241):
        p = (Fraction(a, 2), Fraction(b, 2))
        d1, m1 = dem(u1, p)
        d2, m2 = dem(u2, p)
        L = m1 + m2 + p[0] * supply[0] + p[1] * supply[1]
        if lmin is None or L < lmin[0]:
            lmin = (L, p)
        if any((supply[0] - x[0], supply[1] - x[1]) in d2 for x in d1):
            found.append(p)
welfare = max(u1[x] + u2[(1 - x[0], 1 - x[1])] for x in u1)
print("equilibrium prices on the half-integer grid [0,120]^2:", len(found))
print("minimum of the Lyapunov function:", lmin[0], "at", tuple(map(str, lmin[1])),
      "| best welfare of an integral allocation:", welfare, "(a gap means no equilibrium)")
u1b = {(0, 0): 0, (1, 0): 40, (0, 1): 30, (1, 1): 70}     # two separate single-claim bids instead
ok = 0
for a in range(0, 121):
    for b in range(0, 121):
        p = (Fraction(a), Fraction(b))
        d1, _ = dem(u1b, p)
        d2, _ = dem(u2, p)
        ok += any((1 - x[0], 1 - x[1]) in d2 for x in d1)
print("same book with the either-or bid replaced by two single-claim bids (40 and 30):",
      ok, "integer equilibrium prices")


# ---------------------------------------------------------------- part 4
print("\n== 4. K one-good books + one complete-set facility: bisection on the minted quantity ==")


def book_stats(orders, K, T):
    """orders: (good, limit, qty, side) with side 1 = seller (supplies qty, bids to buy back below limit)"""
    Dg = [[0] * (T + 1) for _ in range(K)]        # Dg[i][p] = units bid strictly above p
    S = [0] * K
    for g, L, q, side in orders:
        S[g] += q * side
        for p in range(L):
            Dg[g][p] += q
    return Dg, S


def lo(Dg_i, S_i, y, T):
    """least p with Dg(p) <= S_i + y ; T (a level above every limit) if none"""
    for p in range(T + 1):
        if Dg_i[p] <= S_i + y:
            return p
    return T              # no such level: more sets merged than units exist; T is the top level


def clear_sets(orders, K, T, R):
    """R = redemption value of a complete set.  Returns (y*, p*, flags, hidden comparisons, opened bits)."""
    Dg, S = book_stats(orders, K, T)
    ylo, yhi = -min(S), sum(q for _, _, q, _ in orders)
    hidden = 0
    bits = []

    def phi(y):
        nonlocal hidden
        hidden += K * T + 1           # K*T sign tests 1[E_i(m) > y], none opened, and the test Phi(y) > R
        return sum(lo(Dg[i], S[i], y, T) for i in range(K))

    a, b = ylo, yhi                   # invariant: answer in [a, b]; phi(yhi) = 0 <= R
    while a < b:
        mid = (a + b) // 2
        bit = phi(mid) > R            # the opened bit: 1[mid < y*]
        bits.append((mid, bit))
        if bit:
            a = mid + 1
        else:
            b = mid
    y = a
    base = [lo(Dg[i], S[i], y, T) for i in range(K)]
    slack = R - sum(base)
    p = list(base)
    # greatest price of good i that still supports y* is lo_i(y* - 1); a good with no unit left
    # (S_i + y* = 0) does not trade and may take any price up to the top level T
    up = [lo(Dg[i], S[i], y - 1, T) for i in range(K)]
    for i in range(K):                # public rule: spend the slack on goods in index order
        d = min(slack, up[i] - base[i])
        p[i] += d
        slack -= d
    hidden += 2 * K                   # two hidden comparisons per good for the min
    bound = slack > 0                 # no price vector sums to R: merging is profitable but no sets are left
    return y, tuple(p), bound, slack, hidden, bits


def is_equilibrium(orders, K, T, R, y, p, bound):
    Dg, S = book_stats(orders, K, T)
    for i in range(K):
        if S[i] + y < 0 or Dg[i][p[i]] > S[i] + y:
            return False
        # a good with a positive price must be sold out; at price 0 units may be left over
        # (free disposal: a claim that nobody wants is worth nothing and costs nothing to hold)
        if p[i] > 0 and Dg[i][p[i] - 1] < S[i] + y:
            return False
    return sum(p) == R or (bound and sum(p) < R)


K, T, R = 3, 12, 12
res = dict(books=0, equilibrium=0, at_merge_bound=0, least_y=0, bits_fn_of_y=0)
maxhidden = 0
for _ in range(300):
    orders = [(random.randrange(K), random.randint(1, T - 1), random.randint(1, 3), random.randint(0, 1))
              for _ in range(random.randint(4, 12))]
    y, p, bound, slack, hidden, bits = clear_sets(orders, K, T, R)
    res["books"] += 1
    res["equilibrium"] += is_equilibrium(orders, K, T, R, y, p, bound)
    res["at_merge_bound"] += bound
    res["bits_fn_of_y"] += all(bit == (mid < y) for mid, bit in bits)
    maxhidden = max(maxhidden, hidden)
    # brute force: no equilibrium with a smaller y
    Dg, S = book_stats(orders, K, T)
    smaller = False
    for yy in range(-min(S), y):
        for q in product(range(T + 1), repeat=K):
            if sum(q) == R and is_equilibrium(orders, K, T, R, yy, q, False):
                smaller = True
    res["least_y"] += (not smaller)
print(f"K={K}, T={T}, set value {R}: {res}; most hidden comparisons in a book: {maxhidden}")

# the identity behind the tiling: greatest price supporting y = least price supporting y-1
viol = 0
for _ in range(200):
    orders = [(0, random.randint(1, T - 1), random.randint(1, 3), random.randint(0, 1)) for _ in range(8)]
    Dg, S = book_stats(orders, 1, T)
    tot = sum(q for _, _, q, _ in orders)
    for y in range(-S[0] + 1, tot):
        hi = max((p for p in range(T + 1)
                  if (Dg[0][p - 1] if p > 0 else tot) >= S[0] + y), default=None)
        if hi is not None and hi != lo(Dg[0], S[0], y - 1, T):
            viol += 1
print("violations of hi(y) = lo(y-1) on 200 random one-good books:", viol)

# worked sizes
import math
for (K_, T_, units) in ((8, 256, 2000), (8, 64, 2000), (24, 256, 2000)):
    steps = math.ceil(math.log2(2 * units + 1))
    flat = steps * (K_ * T_ + 1) + 2 * K_
    digit = steps * (K_ * 12 + 1) + 2 * K_
    prods = steps * K_ * (12 + 16 + 48 + 64 + 192)
    print(f"K={K_}, T={T_}, up to {units} units a side: {steps} opened bits for y*; hidden comparisons"
          f" {flat:,} (all levels at once) or {digit:,} with {prods:,} products (4 two-bit digits)")


# ---------------------------------------------------------------- part 5
print("\n== 5. DC power flow, three buses, equal reactances ==")
# flows: f12 = (x1-x2)/3, f13 = (2x1+x2)/3, f23 = (x1+2x2)/3 with x3 = -x1-x2.
# Holding f13 fixed, injections move along (1,-2,1); holding f23: (-2,1,1); holding f12: (1,1,-2).
dc = [(1, -2, 1), (-2, 1, 1), (1, 1, -2)]
tr = [(1, -1, 0), (1, 0, -1), (0, 1, -1)]
units3 = [unit(3, i) for i in range(3)]
print("transport model: unit lots + moves e_a - e_b: worst |det| =", worst_det(units3 + tr, 3))
print("DC model: unit lots + constant-flow moves", dc, ": worst |det| =", worst_det(units3 + dc, 3))
