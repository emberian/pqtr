"""Toy checks of the algebra in docs/c1/v2/usable.md (small fields and a degree-8 ring).
Run: python3 -I toy.py   (seconds; prints one line per check and exits nonzero on a failure)."""
import itertools, random, sys
from math import comb

random.seed(20261222)
FAIL = []


def check(name, ok):
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        FAIL.append(name)


# ---------------------------------------------------------------- linear algebra over GF(p)
def rank(rows, p):
    m = [list(r) for r in rows]
    r = 0
    ncol = len(m[0]) if m else 0
    for c in range(ncol):
        piv = next((i for i in range(r, len(m)) if m[i][c] % p), None)
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        inv = pow(m[r][c], p - 2, p)
        m[r] = [x * inv % p for x in m[r]]
        for i in range(len(m)):
            if i != r and m[i][c] % p:
                k = m[i][c]
                m[i] = [(x - k * y) % p for x, y in zip(m[i], m[r])]
        r += 1
    return r


def in_span(cols, v, p):
    # is v in the column span of cols (list of column vectors)?
    if not cols:
        return all(x % p == 0 for x in v)
    a = [list(row) for row in zip(*cols)]
    b = [row + [x] for row, x in zip(a, v)]
    return rank(a, p) == rank(b, p)


def lagrange_zero_poly(B, alphas, p, f):
    """f_B: degree f, f_B(0) = 1, f_B(alpha_j) = 0 for j in B (|B| = f). Coefficients low first."""
    poly = [1]
    for j in B:
        a = alphas[j]
        inv = pow(-a % p, p - 2, p)          # factor (X - a)/(0 - a)
        new = [0] * (len(poly) + 1)
        for k, c in enumerate(poly):
            new[k] = (new[k] + c * (-a) * inv) % p
            new[k + 1] = (new[k + 1] + c * inv) % p
        poly = new
    return poly


def ev(poly, x, p):
    return sum(c * pow(x, k, p) for k, c in enumerate(poly)) % p


# ---------------------------------------------------------------- 1. PRSS pad: shape and secret
def prss_check(n, f, p):
    alphas = {i: i + 1 for i in range(n)}
    sets = list(itertools.combinations(range(n), f))
    X = {B: random.randrange(p) for B in sets}
    fB = {B: lagrange_zero_poly(B, alphas, p, f) for B in sets}
    E = [0] * (f + 1)
    for B in sets:
        for k, c in enumerate(fB[B]):
            E[k] = (E[k] + X[B] * c) % p
    ok = len(fB[sets[0]]) == f + 1 and E[0] == sum(X.values()) % p
    for i in range(n):  # seat i's share from the keys it holds (B not containing i)
        share = sum(X[B] * ev(fB[B], alphas[i], p) for B in sets if i not in B) % p
        ok &= share == ev(E, alphas[i], p)
    return ok


check("PRSS pad: shares from held keys lie on one degree-f polynomial, secret = sum of keys (n=4,f=1)",
      prss_check(4, 1, 13))
check("PRSS pad: same at n=7, f=2", prss_check(7, 2, 31))


# ---------------------------------------------------------------- 2. adaptive: view independent of the key
def prss_adaptive_view_independent(n, f, p, order):
    """Variables: z-polynomial Z (degree f: Z0 secret, Z1..Zf random) and the keys X_B.
    Public: Y = Z + E in full. After corrupting the seats in `order` one by one the adversary
    holds X_B for every B that misses a corrupted seat. Claim: the view is an affine function of
    (Z0, randomness) in which the Z0 column lies in the span of the randomness columns, so the
    view's law does not depend on Z0 (the pad hides the key) for every corruption order."""
    alphas = {i: i + 1 for i in range(n)}
    sets = list(itertools.combinations(range(n), f))
    fB = {B: lagrange_zero_poly(B, alphas, p, f) for B in sets}
    nz, nx = f, len(sets)               # randomness: Z1..Zf and X_B
    def view_rows(corrupt):
        rows = []                        # each row: (coef of Z0, coefs of randomness)
        for k in range(f + 1):           # Y_k = Z_k + sum_B X_B fB_k
            r = [1 if k == 0 else 0] + [1 if (k >= 1 and j == k - 1) else 0 for j in range(nz)] + \
                [fB[B][k] for B in sets]
            rows.append(r)
        for idx, B in enumerate(sets):
            if any(c not in B for c in corrupt):
                r = [0] + [0] * nz + [1 if j == idx else 0 for j in range(nx)]
                rows.append(r)
        return rows
    ok = True
    for t in range(1, len(order) + 1):
        rows = view_rows(order[:t])
        z0col = [r[0] for r in rows]
        rcols = [list(c) for c in zip(*[r[1:] for r in rows])]
        ok &= in_span(rcols, z0col, p)
    # and the converse: with f+1 corruptions the key is exposed (no B is unknown)
    rows = view_rows(list(range(f + 1)))
    z0col = [r[0] for r in rows]
    rcols = [list(c) for c in zip(*[r[1:] for r in rows])]
    exposed = not in_span(rcols, z0col, p)
    return ok, exposed


ok, exp = prss_adaptive_view_independent(4, 1, 13, [2])
check("PRSS pad, adaptive: Y and the revealed keys are independent of Z(0) after any f corruptions (n=4,f=1)", ok)
check("PRSS pad: f+1 corruptions expose Z(0) (the bound is tight)", exp)
for order in ([0, 5], [6, 1], [3, 4]):
    ok, exp = prss_adaptive_view_independent(7, 2, 31, order)
    check(f"PRSS pad, adaptive, n=7 f=2, corruption order {order}", ok and exp)


# ---------------------------------------------------------------- 3. the whole share system, field model
def share_system(n, f, p, padded, corrupt, z1_public=None):
    """Constants c = (s', s, p0, p1, p3, e1, e3) and higher coefficients (randomness) of the
    polynomials S', S, P0, P1, P3 and the pad E1, E3 (pad only if padded). Public: V = S'+aS,
    W = P0 + aP1 + hP3, and the release rows (Z1, Z3) = (P1 + c0 S, P3), or with the claimant's
    pad (Z1 + E1, Z3), all in full. Corrupted seats get every private polynomial at their point.
    Returns whether the view depends on the constants only through the aggregates
    (b' = s'+as, w, z3; and z1 unless padded). z3 = p3 is a mask value: no s in it."""
    a, h, c0 = 3, 5, 7
    names = ["Sp", "S", "P0", "P1", "P3"] + (["E1"] if padded else [])
    nc, nr = len(names), len(names) * f
    def poly_row(name, x):          # value of polynomial `name` at x as a row over (consts, rand)
        row = [0] * (nc + nr)
        i = names.index(name)
        row[i] = 1
        for k in range(1, f + 1):
            row[nc + i * f + (k - 1)] = pow(x, k, p)
        return row
    def coeff_row(name, k):
        row = [0] * (nc + nr)
        i = names.index(name)
        if k == 0:
            row[i] = 1
        else:
            row[nc + i * f + (k - 1)] = 1
        return row
    def lin(*terms):
        out = [0] * (nc + nr)
        for coef, row in terms:
            out = [(x + coef * y) % p for x, y in zip(out, row)]
        return out
    rows = []
    for k in range(f + 1):
        rows.append(lin((1, coeff_row("Sp", k)), (a, coeff_row("S", k))))
        rows.append(lin((1, coeff_row("P0", k)), (a, coeff_row("P1", k)), (h, coeff_row("P3", k))))
        z1 = [(1, coeff_row("P1", k)), (c0, coeff_row("S", k))]
        z3 = [(1, coeff_row("P3", k))]
        if padded:
            z1.append((1, coeff_row("E1", k)))
        rows.append(lin(*z1))
        rows.append(lin(*z3))
    for c in corrupt:
        for nm in names:
            rows.append(poly_row(nm, c + 1))
    # aggregates as linear forms on the constants
    agg = [[1, a, 0, 0, 0] + [0] * (nc - 5), [0, 0, 1, a, h] + [0] * (nc - 5),
           [0, 0, 0, 0, 1] + [0] * (nc - 5)]
    if (not padded) if z1_public is None else z1_public:
        agg += [[0, c0, 0, 1, 0] + [0] * (nc - 5)]
    # kernel of agg on constants: basis by brute force rank test over unit-ish vectors
    # check: for every vector u in ker(agg), M_c u in span(M_r)
    # the pad's constant term e1 is the claimant's uniform randomness, not a secret of the
    # scheme: it goes with the randomness columns
    secret = [i for i, nm in enumerate(names) if nm != "E1"]
    padc = [i for i, nm in enumerate(names) if nm == "E1"]
    Mc = [[r[i] for i in secret] for r in rows]
    Mr_cols = [list(col) for col in zip(*[[r[i] for i in padc] + r[nc:] for r in rows])]
    agg = [[row[i] for i in secret] for row in agg]
    nc = len(secret)
    # basis of ker(agg) via solving: enumerate standard construction
    import copy
    A = copy.deepcopy(agg)
    # row-reduce A to find free variables
    m = [r[:] for r in A]
    pivcols, r = [], 0
    for col in range(nc):
        piv = next((i for i in range(r, len(m)) if m[i][col] % p), None)
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        inv = pow(m[r][col], p - 2, p)
        m[r] = [x * inv % p for x in m[r]]
        for i in range(len(m)):
            if i != r and m[i][col] % p:
                k = m[i][col]
                m[i] = [(x - k * y) % p for x, y in zip(m[i], m[r])]
        pivcols.append(col)
        r += 1
    free = [c for c in range(nc) if c not in pivcols]
    ok = True
    for fc in free:
        u = [0] * nc
        u[fc] = 1
        for i, pc in enumerate(pivcols):
            u[pc] = (-m[i][fc]) % p
        v = [sum(x * y for x, y in zip(row, u)) % p for row in Mc]
        ok &= in_span(Mr_cols, v, p)
    return ok


for n, f in [(4, 1), (7, 2)]:
    allsets = list(itertools.combinations(range(n), f))
    check(f"share system, unpadded: view depends on the constants only through (b', w, z1, z3), every |C|=f (n={n})",
          all(share_system(n, f, 31, False, C) for C in allsets))
    check(f"share system, z1 padded: view depends on the constants only through (b', w, z3), every |C|=f (n={n})",
          all(share_system(n, f, 31, True, C) for C in allsets))
check("share system, padded, f+1 corrupted: the key is NOT hidden (sanity: the check can fail)",
      not share_system(4, 1, 31, True, (0, 1)))
check("share system, no pad: the view does depend on z1 beyond (b', w, z3) (the pad is what hides it)",
      not share_system(4, 1, 31, False, (0,), z1_public=False))






# ---------------------------------------------------------------- 4. toy ring: padded release recovers a valid key
q, d, beta = 97, 8, 16                 # q = 1 mod 2d
M = -(-(q - 1) // (2 * beta))
def rmul(x, y):
    out = [0] * d
    for i in range(d):
        for j in range(d):
            k = i + j
            if k < d:
                out[k] = (out[k] + x[i] * y[j]) % q
            else:
                out[k - d] = (out[k - d] - x[i] * y[j]) % q
    return out
def radd(*xs):
    return [sum(c) % q for c in zip(*xs)]
def rneg(x):
    return [(-c) % q for c in x]
def cen(c):
    c %= q
    return c - q if c > q // 2 else c
def decomp(c):
    c0, c1 = [], []
    for x in c:
        x = cen(x)
        h = (abs(x) + beta // 2) // beta * (1 if x >= 0 else -1)
        lo = x - beta * h
        if lo > beta // 2:
            h += 1; lo -= beta
        if lo < -beta // 2:
            h -= 1; lo += beta
        c0.append(h % q); c1.append(lo % q)
    return c0, c1
def small(width=2):
    return [random.randint(-width, width) % q for _ in range(d)]
def unif():
    return [random.randrange(q) for _ in range(d)]

n, f = 4, 1
alph = [1, 2, 3, 4]
def share(secret):  # degree-f sharing of a ring element, coefficient-wise
    coeffs = [secret] + [unif() for _ in range(f)]
    return [radd(*[[c * pow(x, k, q) % q for c in co] for k, co in enumerate(coeffs)]) for x in alph]
def interp0(points, xs):
    out = [0] * d
    for i, (y, xi) in enumerate(zip(points, xs)):
        lam = 1
        for j, xj in enumerate(xs):
            if j != i:
                lam = lam * xj * pow((xj - xi) % q, q - 2, q) % q
        out = radd(out, [c * lam % q for c in y])
    return out

a, t, hid = unif(), unif(), unif()
s, sp = small(1), small(1)
b = radd([beta] + [0] * (d - 1), rneg(radd(rmul(a, s), sp)))
p0, p1, p3 = small(3), small(3), small(3)
S, SP = share(s), share(sp)
P0, P1, P3 = share(p0), share(p1), share(p3)
omega = [radd(P0[i], rmul(a, P1[i]), rmul(hid, P3[i])) for i in range(n)]
w = interp0(omega[:f + 1], alph[:f + 1])
check("toy ring: certified w equals p0 + a p1 + h p3", w == radd(p0, rmul(a, p1), rmul(hid, p3)))
c0, c1 = decomp(radd(t, rneg(w)))
E1 = unif()                             # the claimant's pad of z1 (dealt as a degree-f sharing)
SE1 = share(E1)
Y1 = [radd(P1[i], rmul(S[i], c0), SE1[i]) for i in range(n)]
Y3 = [P3[i] for i in range(n)]          # z3 = p3 is sent unpadded
# all 2f+1 = 3 posted rows agree; a wrong fourth row is off the polynomial
y1, y3 = interp0(Y1[:3], alph[:3]), interp0(Y3[:3], alph[:3])
on_poly = all(interp0([Y1[0], Y1[1]], [alph[0], alph[1]]) == interp0([Y1[i], Y1[j]], [alph[i], alph[j]])
              for i, j in [(0, 2), (1, 2), (2, 3)])
bad = Y1[3][:]; bad[0] = (bad[0] + 1) % q
off = interp0([Y1[0], Y1[1]], [1, 2]) != interp0([Y1[0], bad], [1, 4])
check("toy ring: honest padded rows lie on one degree-f polynomial; a changed row is off it", on_poly and off)
z1, z3 = radd(y1, rneg(E1)), y3
z0 = radd(t, rneg(radd(rmul(a, z1), rmul(b, c0), rmul(hid, z3))))
F = radd(z0, rmul(a, z1), rmul(b, c0), rmul(hid, z3))
check("toy ring: unpadded key satisfies F_id z = t", F == t)
check("toy ring: unpadded key equals (p0 + s'c0 + c1, p1 + s c0, c0, p3)",
      z0 == radd(p0, rmul(sp, c0), c1) and z1 == radd(p1, rmul(s, c0)) and z3 == p3)
check("toy ring: the padded value alone does not give the key (z1 + E1 in place of z1 is not a key)",
      radd(t, rneg(radd(rmul(a, y1), rmul(b, c0), rmul(hid, y3)))) != z0)

# ---------------------------------------------------------------- 5. one echo per budget index
def budget_intersection(n, f):
    E = n - f
    ok = True
    for A in itertools.combinations(range(n), E):
        for B in itertools.combinations(range(n), E):
            ok &= len(set(A) & set(B)) >= f + 1
    return ok
check("two echo quorums of n-f share f+1 seats (n=4 f=1, n=7 f=2): one pool per budget index",
      budget_intersection(4, 1) and budget_intersection(7, 2))

sys.exit(1 if FAIL else 0)
