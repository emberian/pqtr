#!/usr/bin/env python3
"""Checks for part B of 02-multigood-clearing.md (the second pass).

Run: python3 -I 02-clearing-protocols.py > 02-clearing-protocols.out
Standard library only; everything is computed in the clear. Nothing here is a
secure computation: each part checks an identity or an algorithm that the note
proposes to run on shares, against brute force.

  A  multi-unit fills: the neighbour's-fill leak of the residual mode, the
     clamp as a telescoping difference, and the block search for the marginal
     slot (few comparisons, because the residual is monotone in the slot)
  B  the projection test: 1[h_i(m+1) < h_i(m)] = 1[m < p*_i] for L-natural
     convex functions and for dot books, and the nested search built on it
  C  the least price of good i is W(s + e_i) - W(s)
  D  one-good books on a tree of capacity-limited links: elimination by
     clamped staircases, prices, flows and fills, against brute force
  E  clamp-affine maps compose associatively (the prefix-scan algebra)
  F  a slot-priority tie rule for dots completes
"""
import itertools
import math
import random

rng = random.Random(20261222)


# ------------------------------------------------------------------ part A
def clear_one_good(orders, T):
    """orders: (limit, quantity, sells) in slot order; levels 0..T-1.
    Returns price, residual supply at the price, and rem_o for every slot."""
    S = sum(q for L, q, s in orders if s)
    Dg = lambda p: sum(q for L, q, s in orders if L > p)
    p = min(t for t in range(T) if Dg(t) <= S)
    left = S - Dg(p)
    rem, run = [], left
    for L, q, s in orders:
        rem.append(run)
        if L == p:
            run -= q
    return p, left, rem


def fills_paper(orders, p, rem):
    return [q if L > p else (min(max(r, 0), q) if L == p else 0)
            for (L, q, s), r in zip(orders, rem)]


def fills_telescoped(orders, p, rem):
    """x_o = q_o [L_o > p] + max(R_o, 0) - max(R_{o+1}, 0): one sign per slot."""
    R = rem + [rem[-1] - (orders[-1][1] if orders[-1][0] == p else 0)]
    M = [max(r, 0) for r in R]
    return [(q if L > p else 0) + M[i] - M[i + 1] for i, (L, q, s) in enumerate(orders)]


def block_search_signs(R, width):
    """t_o = [R_o > 0] for a non-increasing R, from comparisons at block ends
    and inside one selected block. Returns (signs, comparisons, products)."""
    B = len(R)
    blocks = [R[i:i + width] for i in range(0, B, width)]
    first = [int(b[0] > 0) for b in blocks]                 # hidden comparisons
    cmp_count = len(blocks)
    # the last block whose first entry is positive holds the switch
    onehot = [first[i] - (first[i + 1] if i + 1 < len(blocks) else 0) for i in range(len(blocks))]
    sel = [sum(onehot[b] * (blocks[b][i] if i < len(blocks[b]) else 0) for b in range(len(blocks)))
           for i in range(width)]                           # products on shares
    prod_count = sum(len(b) for b in blocks)
    inner = [int(v > 0) for v in sel]                       # hidden comparisons
    cmp_count += width
    signs = []
    for b in range(len(blocks)):
        after = first[b] - onehot[b]                        # block lies wholly before the switch
        for i in range(len(blocks[b])):
            signs.append(after + onehot[b] * inner[i])      # products on shares
            prod_count += 1
    return signs, cmp_count, prod_count


def part_a():
    print("== A. multi-unit fills ==")
    T, Q = 16, 9
    ok_tel = ok_blk = books = 0
    worst_cmp = 0
    for _ in range(3000):
        n = rng.randint(2, 40)
        orders = [(rng.randrange(T), rng.randint(0, Q), rng.random() < 0.45) for _ in range(n)]
        p, left, rem = clear_one_good(orders, T)
        a, b = fills_paper(orders, p, rem), fills_telescoped(orders, p, rem)
        books += 1
        ok_tel += a == b
        R = rem + [rem[-1] - (orders[-1][1] if orders[-1][0] == p else 0)]
        width = max(1, math.isqrt(len(R)))
        signs, c, _ = block_search_signs(R, width)
        ok_blk += signs == [int(r > 0) for r in R]
        worst_cmp = max(worst_cmp, c - len(R))
    print(f"books {books}: telescoped fill equals the paper's fill in {ok_tel}; "
          f"block search returns every sign in {ok_blk}")
    # the leak: a fixed book, the victim's quantity varied, two unit orders of the
    # adversary in the slots before and after the victim, all three at the price
    base = [(9, 3, False), (7, 4, True), (5, 6, True), (8, 2, False)]
    views_res, views_fill = {}, {}
    for qv in range(1, 16):
        orders = base + [(6, 1, False), (6, qv, False), (6, 1, False), (6, 12, True)]
        p, left, rem = clear_one_good(orders, T)
        x = fills_paper(orders, p, rem)
        views_res.setdefault((p, rem[4], rem[6]), []).append(qv)
        views_fill.setdefault((p, x[4], x[6]), []).append(qv)
        assert orders[5][0] == p
    print("victim quantities 1..15 at the price, adversary in the two neighbouring slots:")
    print(f"  residual mode: {len(views_res)} distinct adversary views "
          f"(rem_before - rem_after - 1 is the victim's quantity)")
    print(f"  fill computed inside (clamp): {len(views_fill)} distinct views: "
          + "; ".join(f"view {k[1:]} <- q in {v}" for k, v in sorted(views_fill.items())))
    for B in (1000, 4096):
        w = math.isqrt(B)
        print(f"  B = {B}: one comparison per order = {B}; block search = {B // w + 1 + w} comparisons "
              f"and {2 * B} products (two levels), or "
              f"{3 * round(B ** (1 / 3)) + 2} comparisons and {4 * B} products (three levels)")


# ------------------------------------------------------------------ part B
def grid(K, T):
    return itertools.product(range(T), repeat=K)


def least_min(g, K, T):
    best = min(g(p) for p in grid(K, T))
    mins = [p for p in grid(K, T) if g(p) == best]
    meet = tuple(min(p[i] for p in mins) for i in range(K))
    return meet, meet in mins, best


def random_lnat(K, T):
    """sum of convex functions of p_i and of p_i - p_j: an L-natural convex g."""
    terms = []
    for i in range(K):
        for _ in range(rng.randint(1, 3)):
            terms.append((i, None, rng.randrange(T), rng.randint(1, 4), rng.randint(1, 4)))
    for i, j in itertools.combinations(range(K), 2):
        for _ in range(rng.randint(0, 2)):
            terms.append((i, j, rng.randint(-T + 1, T - 1), rng.randint(0, 4), rng.randint(0, 4)))

    def g(p):
        tot = 0
        for i, j, c, up, dn in terms:
            x = p[i] - (p[j] if j is not None else 0) - c
            tot += up * x if x > 0 else -dn * x
        return tot
    return g


def random_dots(K, T, n):
    dots = [tuple(rng.randrange(T) for _ in range(K)) for _ in range(n)]
    s = tuple(rng.randint(0, max(1, n // K)) for _ in range(K))
    return dots, s


def dot_g(dots, s):
    return lambda p: sum(a * b for a, b in zip(p, s)) + sum(
        max(0, max(b[i] - p[i] for i in range(len(p)))) for b in dots)


def projection_test(g, K, T):
    """Search coordinate by coordinate. For coordinate i, with the earlier
    coordinates fixed at their found values, the opened bit at level m is
    [h(m+1) < h(m)], h(m) = min of g over the later coordinates. Returns the
    price found and whether every such bit equals [m < p*_i]."""
    pstar, has_least, _ = least_min(g, K, T)
    fixed, bits_ok = [], True
    for i in range(K):
        rest = K - i - 1

        def h(m):
            return min(g(tuple(fixed) + (m,) + q) for q in grid(rest, T))
        hs = [h(m) for m in range(T)]
        for m in range(T - 1):
            bits_ok &= (hs[m + 1] < hs[m]) == (m < pstar[i])
        fixed.append(min(m for m in range(T) if m == T - 1 or not hs[m + 1] < hs[m]))
    return tuple(fixed) == pstar, bits_ok, has_least


def local_forms(g, K, T):
    """Two ways to get the bit for coordinate 0 from the pegged equilibrium
    q(m) = least minimiser of g(m, .), without a second inner solve.
    naive: good 0 alone still short there, g(m+1, q) < g(m, q).
    sets:  some set of goods containing good 0 is over-demanded there,
           min over X of g((m, q) + chi_{0 and X}) < g(m, q)."""
    pstar, _, _ = least_min(g, K, T)
    naive = sets = True
    for m in range(T - 1):
        vals = {q: g((m,) + q) for q in grid(K - 1, T)}
        best = min(vals.values())
        mins = [q for q in vals if vals[q] == best]
        q = tuple(min(r[i] for r in mins) for i in range(K - 1))
        here = g((m,) + q)
        truth = m < pstar[0]
        naive &= (g((m + 1,) + q) < here) == truth
        moved = min(g((m + 1,) + tuple(min(T - 1, a + b) for a, b in zip(q, X)))
                    for X in itertools.product((0, 1), repeat=K - 1))
        sets &= (moved < here) == truth
    return naive, sets


def part_b():
    print("\n== B. the projection test and the nested search ==")
    for name, K, T, trials, make in (
        ("L-natural, sums of convex terms in p_i and p_i - p_j", 2, 9, 300, None),
        ("L-natural, sums of convex terms in p_i and p_i - p_j", 3, 6, 200, None),
        ("positive-dot books", 2, 9, 300, "dots"),
        ("positive-dot books", 3, 6, 200, "dots"),
    ):
        found = bits = least = naive = sets = 0
        for _ in range(trials):
            if make:
                dots, s = random_dots(K, T, rng.randint(3, 8))
                g = dot_g(dots, s)
            else:
                g = random_lnat(K, T)
            a, b, c = projection_test(g, K, T)
            found += a
            bits += b
            least += c
            x, y = local_forms(g, K, T)
            naive += x
            sets += y
        print(f"{name}, K={K}, T={T}: {trials} functions; a least minimiser exists in {least}; "
              f"nested search returns it in {found}; every opened bit equals [m < p*_i] in {bits}")
        print(f"    from the pegged equilibrium alone: 'good i still short' gives every bit in {naive}; "
              f"'some set containing good i over-demanded' gives every bit in {sets}")
    # the earlier pass's pair: same unit neighbourhood at the query point, different p*_2
    g1 = lambda p: abs(5 - p[0]) + 2 * abs(p[1] - p[0] + 4)
    g2 = lambda p: abs(4 - p[0]) + 2 * abs(p[1] - p[0] + 4)
    for g in (g1, g2):
        ps, _, _ = least_min(g, 2, 9)
        h2 = [min(g((a, m)) for a in range(9)) for m in range(9)]
        print(f"  pair of 2.2: p* = {ps}; projected bits on coordinate 2 at m = 0, 1: "
              f"{[int(h2[m + 1] < h2[m]) for m in (0, 1)]}")
    # how the count of hidden comparisons grows with nesting depth
    T, way = 256, 12   # 12 = four digits, three signs each, as in the paper's search
    # S(j): hidden sign tests to clear j coordinates entirely under shares, by
    # digit searches: one coordinate is the one-good search (12 tests); each
    # further one runs 12 tested levels, each a solve of the rest and 2^(j-1)
    # set tests. The opened search of a coordinate with j others free costs
    # 12 * (S(j) + 2^j) hidden tests.
    S = {0: 0, 1: way}
    for j in range(2, 5):
        S[j] = way * (S[j - 1] + 2 ** (j - 1))
    outer = lambda j: way * (S[j] + 2 ** j) if j else 0
    for free in (1, 2, 3, 4, 5):
        first = outer(free - 1)
        total = sum(outer(j) for j in range(free))
        print(f"  {free} price coordinate(s) free together: opened sign tests {way * free}; hidden sign tests "
              f"{first:,} for the first coordinate, {total:,} for all")


# ------------------------------------------------------------------ part C
def welfare(dots, s):
    K = len(s)
    best = {tuple(s): 0}
    for b in dots:
        nxt = {}
        for rem, w in best.items():
            if nxt.get(rem, -1) < w:
                nxt[rem] = w
            for i in range(K):
                if rem[i] > 0:
                    r2 = rem[:i] + (rem[i] - 1,) + rem[i + 1:]
                    if nxt.get(r2, -1) < w + b[i]:
                        nxt[r2] = w + b[i]
        best = nxt
    return max(best.values())


def part_c():
    print("\n== C. what a price is: the least price of good i is W(s + e_i) - W(s) ==")
    for K, T, trials in ((2, 9, 300), (3, 6, 200)):
        lo_ok = hi_ok = hi_n = 0
        for _ in range(trials):
            dots, s = random_dots(K, T, rng.randint(3, 8))
            g = dot_g(dots, s)
            best = min(g(p) for p in grid(K, T))
            mins = [p for p in grid(K, T) if g(p) == best]
            lo = tuple(min(p[i] for p in mins) for i in range(K))
            hi = tuple(max(p[i] for p in mins) for i in range(K))
            W = welfare(dots, s)
            e = lambda i, d: s[:i] + (s[i] + d,) + s[i + 1:]
            lo_ok += lo == tuple(welfare(dots, e(i, 1)) - W for i in range(K))
            for i in range(K):
                if s[i] > 0 and hi[i] < T - 1:
                    hi_n += 1
                    hi_ok += hi[i] == W - welfare(dots, e(i, -1))
        print(f"K={K}, T={T}: least price = marginal welfare of one more unit in {lo_ok} of {trials} books; "
              f"greatest price = welfare lost with one unit fewer in {hi_ok} of {hi_n} coordinates")


# ------------------------------------------------------------------ part D
def clamp(x, lo, hi):
    return max(lo, min(hi, x))


def make_tree(Z, T):
    parent = [None] + [rng.randrange(z) for z in range(1, Z)]
    # (a, b): the child's subtree may export up to a and import up to b; a store has a = 0 or b = 0
    cap = [None] + [(rng.randint(0, 4), rng.randint(0, 4)) if rng.random() < 0.5
                    else (lambda c: (c, c))(rng.randint(0, 4)) for _ in range(1, Z)]
    books = [[(rng.randrange(T), rng.randint(1, 4), rng.random() < 0.5)
              for _ in range(rng.randint(1, 5))] for _ in range(Z)]
    return parent, cap, books


def tree_clear(parent, cap, books, T):
    Z = len(parent)
    kids = [[c for c in range(Z) if parent[c] == z] for z in range(Z)]
    S = [sum(q for L, q, s in b if s) for b in books]
    E = [[sum(q for L, q, s in books[z] if L > t) - S[z] for t in range(T)] for z in range(Z)]
    # up pass: F_z(t) = E_z(t) + sum over children of clamp(F_c(t), -cap_c, cap_c)
    F = [None] * Z
    hidden = 0
    for z in reversed(range(Z)):
        F[z] = [E[z][t] + sum(clamp(F[c][t], -cap[c][0], cap[c][1]) for c in kids[z]) for t in range(T)]
        hidden += 2 * T * len(kids[z])
    # prices, root first; every opened bit is recorded with the level it tests
    price, bits = [None] * Z, []
    for z in range(Z):
        if parent[z] is None:
            test = lambda t: F[z][t] > 0
        else:
            pa, c = price[parent[z]], cap[z]
            test = lambda t, z=z, pa=pa, c=c: F[z][t] > (-c[0] if t < pa else c[1])
        price[z] = min(t for t in range(T) if not test(t))
        bits += [(z, t, test(t)) for t in range(T)]
    return price, bits, F, E, kids, hidden


def tree_g(parent, cap, books):
    Z = len(parent)
    S = [sum(q for L, q, s in b if s) for b in books]

    def g(p):
        tot = sum(p[z] * S[z] + sum(q * max(L - p[z], 0) for L, q, s in books[z]) for z in range(Z))
        return tot + sum(cap[z][1] * max(p[z] - p[parent[z]], 0) + cap[z][0] * max(p[parent[z]] - p[z], 0)
                         for z in range(1, Z))
    return g


def tree_fill(parent, cap, books, price, kids):
    """Flows and fills at the price vector, by clamps from the root down."""
    Z = len(parent)
    S = [sum(q for L, q, s in b if s) for b in books]
    A = [sum(q for L, q, s in books[z] if L > price[z]) - S[z] for z in range(Z)]
    U = [sum(q for L, q, s in books[z] if L == price[z]) for z in range(Z)]
    lo, hi = [0] * Z, [0] * Z            # the imports a subtree can absorb at these prices
    for z in reversed(range(Z)):
        l, h = A[z], A[z] + U[z]
        for c in kids[z]:
            l += lo[c]
            h += hi[c]
        if parent[z] is not None:
            pa = price[parent[z]]
            if price[z] > pa:
                l, h = max(l, cap[z][1]), min(h, cap[z][1])
            elif price[z] < pa:
                l, h = max(l, -cap[z][0]), min(h, -cap[z][0])
            else:
                l, h = max(l, -cap[z][0]), min(h, cap[z][1])
            if l > h:
                return None
        lo[z], hi[z] = l, h
    if not lo[0] <= 0 <= hi[0]:
        return None
    imp, atprice = [0] * Z, [0] * Z
    for z in range(Z):
        y = imp[z]
        spare = y - (A[z] + sum(lo[c] for c in kids[z]))
        atprice[z] = min(spare, U[z])
        spare -= atprice[z]
        for c in kids[z]:
            extra = min(spare, hi[c] - lo[c])
            imp[c] = lo[c] + extra
            spare -= extra
        if spare != 0:
            return None
    fills = []
    for z in range(Z):
        left, row = atprice[z], []
        for L, q, s in books[z]:
            if L > price[z]:
                row.append(q)
            elif L == price[z]:
                x = min(left, q)
                left -= x
                row.append(x)
            else:
                row.append(0)
        fills.append(row)
    return imp, fills


def part_d():
    print("\n== D. one-good books on a tree of capacity-limited links ==")
    print("(half the links have different capacities in the two directions, some of them zero in one)")
    for Z, T, trials in ((2, 8, 400), (3, 7, 400), (4, 6, 300), (5, 5, 200)):
        least = bits_ok = eq = welf = bands = 0
        for _ in range(trials):
            parent, cap, books = make_tree(Z, T)
            price, bits, F, E, kids, hidden = tree_clear(parent, cap, books, T)
            g = tree_g(parent, cap, books)
            pstar, has_least, best = least_min(g, Z, T)
            least += has_least and tuple(price) == pstar
            # the same prices as clamps: a child's price is its parent's price
            # clamped to the band [theta_hi, theta_lo] of the child's subtree
            band = True
            for z in range(1, Z):
                th_hi = min(t for t in range(T) if F[z][t] <= cap[z][1])
                th_lo = min([t for t in range(T) if F[z][t] <= -cap[z][0]] + [T - 1])
                band &= price[z] == clamp(price[parent[z]], th_hi, th_lo)
            bands += band
            bits_ok += all(b == (t < pstar[z]) for z, t, b in bits)
            out = tree_fill(parent, cap, books, price, kids)
            if out is None:
                continue
            imp, fills = out
            S = [sum(q for L, q, s in b if s) for b in books]
            ok = True
            for z in range(Z):
                net = imp[z] - sum(imp[c] for c in kids[z])
                ok &= sum(fills[z]) == S[z] + net
                if z:
                    ok &= -cap[z][0] <= imp[z] <= cap[z][1]
                    d = price[z] - price[parent[z]]
                    ok &= (d == 0) or (imp[z] == (cap[z][1] if d > 0 else -cap[z][0]))
                for (L, q, s), x in zip(books[z], fills[z]):
                    ok &= (x == q) if L > price[z] else (x == 0 if L < price[z] else 0 <= x <= q)
            eq += ok
            value = sum(L * x for z in range(Z) for (L, q, s), x in zip(books[z], fills[z]))
            welf += value == best
        print(f"Z={Z} zones, T={T}: {trials} networks; elimination gives the least minimiser in {least}; "
              f"all {Z}*{T} opened bits equal [m < p*_z] in {bits_ok}; "
              f"child price = clamp(parent price, band) in {bands}; "
              f"clamp allocation is an equilibrium in {eq}; its value equals min g in {welf}")
    # a worked example, three zones in a line
    parent, cap = [None, 0, 1], [None, (2, 2), (1, 1)]
    books = [[(6, 3, False), (4, 2, False), (2, 1, True)],
             [(5, 2, False), (1, 4, True)],
             [(7, 1, False), (0, 5, True)]]
    price, bits, F, E, kids, hidden = tree_clear(parent, cap, books, 8)
    imp, fills = tree_fill(parent, cap, books, price, kids)
    print("worked example (zone 0 - zone 1 - zone 2, capacities 2 and 1):")
    for z in range(3):
        print(f"  zone {z}: own excess E = {E[z]}  subtree staircase F = {F[z]}  price {price[z]}  "
              f"import {imp[z]}  fills {fills[z]}")
    for links, T in ((7, 256), (23, 256), (99, 256)):
        print(f"  {links} links, {T} levels: {2 * T * links:,} hidden sign tests if every level is clamped, "
              f"or {24 * links:,} with two digit searches per link and about {1250 * links:,} products")


# ------------------------------------------------------------------ part E
def compose(a, b):
    """clamp-affine maps x -> clamp(x + d, lo, hi), as (d, lo, hi); a then b."""
    d1, l1, h1 = a
    d2, l2, h2 = b
    return (d1 + d2, clamp(l1 + d2, l2, h2), clamp(h1 + d2, l2, h2))


def part_e():
    print("\n== E. clamp-affine maps ==")
    ap = lambda m, x: clamp(x + m[0], m[1], m[2])
    ok = assoc = n = 0
    for _ in range(20000):
        ms = []
        for _ in range(3):
            lo = rng.randint(-9, 9)
            ms.append((rng.randint(-9, 9), lo, lo + rng.randint(0, 9)))
        x = rng.randint(-30, 30)
        n += 1
        ok += ap(compose(ms[0], ms[1]), x) == ap(ms[1], ap(ms[0], x))
        assoc += compose(compose(ms[0], ms[1]), ms[2]) == compose(ms[0], compose(ms[1], ms[2]))
    print(f"{n} random triples: composition formula agrees with applying in turn in {ok}; associative in {assoc}")


# ------------------------------------------------------------------ part F
def part_f():
    print("\n== F. slot-priority tie rule for dots at the least price ==")
    for K, T, trials in ((2, 9, 300), (3, 6, 200)):
        done = tied = classes = 0
        for _ in range(trials):
            dots, s = random_dots(K, T, rng.randint(3, 8))
            # sellers as dots: one buy-back dot at 0 per unit, so every unit is allotted
            book = list(dots)
            for i in range(K):
                book += [tuple(0 if k == i else -T for k in range(K))] * s[i]
            g = dot_g(dots, s)
            p, _, best = least_min(g, K, T)
            opts = []
            for b in book:
                v = [0] + [b[i] - p[i] for i in range(K)]
                opts.append([i for i in range(K + 1) if v[i] == max(v)])
            tied += sum(len(o) > 1 for o in opts)
            classes += len({tuple(o) for o in opts if len(o) > 1})
            memo = {}

            def feas(j, rem):
                if j == len(book):
                    return not any(rem)
                key = (j, rem)
                if key not in memo:
                    memo[key] = any(
                        feas(j + 1, rem if i == 0 else rem[:i - 1] + (rem[i - 1] - 1,) + rem[i:])
                        for i in opts[j] if i == 0 or rem[i - 1] > 0)
                return memo[key]
            rem, ok, value = tuple(s), True, 0
            for j, b in enumerate(book):
                pick = None
                for i in sorted(opts[j], key=lambda i: (i == 0, i)):   # goods in index order, unfilled last
                    r2 = rem if i == 0 else rem[:i - 1] + (rem[i - 1] - 1,) + rem[i:]
                    if (i == 0 or rem[i - 1] > 0) and feas(j + 1, r2):
                        pick, rem = i, r2
                        break
                if pick is None:
                    ok = False
                    break
                value += b[pick - 1] if pick else 0
            done += ok and value == best
        print(f"K={K}: rule completes with value = min g in {done} of {trials} books; "
              f"tied orders per book {tied / trials:.1f}, distinct tie classes per book {classes / trials:.1f} "
              f"(at most {2 ** (K + 1) - K - 2})")


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d()
    part_e()
    part_f()
