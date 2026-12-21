#!/usr/bin/env python3
"""Two facts about packed sharings at n = 3f + 1 with f corrupt parties, checked over GF(3329).

A. Opening a degree-2D polynomial (D = f + w - 1) to check that it vanishes on the w slots is not
   sound for w >= 2: the honest parties hold only n - f = 2f + 1 points, so the f corrupt parties
   can post values that put all n points on a polynomial of degree <= 2D which vanishes on the
   slots, although the true polynomial does not. They need only their own shares and the slot
   errors (which a corrupt collector chose). For w = 1 the same attack is impossible.

B. Opening T(X) = A(X) S(X) + E(X) for packed S, E of degree D and a public interpolant A of degree
   w - 1, without a zero-on-slots mask, gives the corrupt parties more than the w slot values of T:
   2w - 1 independent linear combinations of the 2w slot secrets of (S, E) instead of w. (One
   coordinate and one polynomial S; a simplified model of the packed public-key opening.)
"""
import random
Q = 3329
def inv(a): return pow(a % Q, Q - 2, Q)
def interp_eval(xs, ys, x):
    tot = 0
    for i, (xi, yi) in enumerate(zip(xs, ys)):
        num = den = 1
        for j, xj in enumerate(xs):
            if i != j:
                num = num * (x - xj) % Q
                den = den * (xi - xj) % Q
        tot = (tot + yi * num * inv(den)) % Q
    return tot
def poly_eval(c, x):
    r = 0
    for a in reversed(c): r = (r * x + a) % Q
    return r
def solve(mat, rhs):
    """Gaussian elimination; returns (rank, one solution or None)."""
    m = [row[:] + [b] for row, b in zip(mat, rhs)]
    rows, cols = len(m), len(mat[0])
    piv, r = [], 0
    for c in range(cols):
        p = next((i for i in range(r, rows) if m[i][c] % Q), None)
        if p is None: continue
        m[r], m[p] = m[p], m[r]
        iv = inv(m[r][c]); m[r] = [v * iv % Q for v in m[r]]
        for i in range(rows):
            if i != r and m[i][c] % Q:
                fct = m[i][c]; m[i] = [(a - fct * b) % Q for a, b in zip(m[i], m[r])]
        piv.append(c); r += 1
    if any(all(v % Q == 0 for v in row[:-1]) and row[-1] % Q for row in m): return r, None
    sol = [0] * cols
    for i, c in enumerate(piv): sol[c] = m[i][-1]
    return r, sol

def attack_a(f, w, trials=20):
    n = 3 * f + 1; D = f + w - 1; deg = 2 * D
    assert deg < n
    pts = list(range(1, n + 1)); slots = [(-u) % Q for u in range(w)]
    honest, corrupt = pts[: n - f], pts[n - f :]
    ok = 0
    for _ in range(trials):
        g = [random.randrange(Q) for _ in range(deg + 1)]          # true polynomial, nonzero on slots
        if all(poly_eval(g, s) == 0 for s in slots): continue
        # Unknowns: the corrupt parties' posted values. Constraints: the interpolant through the
        # first deg + 1 points must (1) pass through the remaining points and (2) vanish on the slots.
        vals = {x: poly_eval(g, x) for x in honest}
        base_x = honest + corrupt
        def functional(target):
            """target value of the interpolant through the first deg+1 of base_x, as (const, coeffs on corrupt values)."""
            xs = base_x[: deg + 1]
            const, coef = 0, {c: 0 for c in corrupt}
            for i, xi in enumerate(xs):
                num = den = 1
                for j, xj in enumerate(xs):
                    if i != j:
                        num = num * (target - xj) % Q; den = den * (xi - xj) % Q
                l = num * inv(den) % Q
                if xi in vals: const = (const + l * vals[xi]) % Q
                else: coef[xi] = (coef[xi] + l) % Q
            return const, coef
        mat, rhs = [], []
        for s in slots:
            const, coef = functional(s); mat.append([coef[c] for c in corrupt]); rhs.append(-const % Q)
        for x in base_x[deg + 1 :]:
            const, coef = functional(x)
            row = [coef[c] for c in corrupt]
            if x in vals: rhs.append((vals[x] - const) % Q)
            else:
                row[corrupt.index(x)] = (row[corrupt.index(x)] - 1) % Q; rhs.append(-const % Q)
            mat.append(row)
        _, sol = solve(mat, rhs)
        if sol is None: continue
        posted = dict(vals); posted.update(zip(corrupt, sol))
        xs = pts[: deg + 1]; ys = [posted[x] for x in xs]
        assert all(interp_eval(xs, ys, x) == posted[x] for x in pts[deg + 1 :])   # one polynomial of degree <= 2D
        assert all(interp_eval(xs, ys, s) == 0 for s in slots)                    # which vanishes on the slots
        ok += 1
    return ok

def leak_b(f, w):
    """Dimension of what T(X) = A(X) S(X) + E(X) fixes about the 2w slot secrets, given f corrupt shares."""
    n = 3 * f + 1; D = f + w - 1
    pts = list(range(1, n + 1)); slots = [(-u) % Q for u in range(w)]
    corrupt = pts[:f]
    a_slots = [random.randrange(1, Q) for _ in slots]
    A = lambda x: interp_eval(slots, a_slots, x)
    # S and E are each determined by (slot values, corrupt shares). T at D + w points is linear in them.
    basis_x = slots + corrupt
    def lag(i, x):
        num = den = 1
        for j, xj in enumerate(basis_x):
            if i != j: num = num * (x - xj) % Q; den = den * (basis_x[i] - xj) % Q
        return num * inv(den) % Q
    rows = []
    for x in range(n + 1, n + 1 + D + w):       # T has degree D + w - 1: D + w evaluations fix it
        rows.append([A(x) * lag(i, x) % Q for i in range(w)] + [lag(i, x) for i in range(w)])   # coefficients on (S slots, E slots)
    rank, _ = solve(rows, [0] * len(rows))
    return rank

if __name__ == "__main__":
    random.seed(1)
    for f, w in [(3, 1), (3, 2), (5, 2), (5, 3), (10, 4), (10, 6)]:
        n = 3 * f + 1
        if 2 * (f + w - 1) >= n: continue
        print(f"A  n={n} f={f} w={w}: forged zero-on-slots openings {attack_a(f, w)}/20")
    for f, w in [(3, 1), (3, 2), (5, 3), (10, 4)]:
        print(f"B  n={3*f+1} f={f} w={w}: unmasked T fixes {leak_b(f, w)} of the {2*w} slot secrets of (S, E); a masked T fixes {w}")
