#!/usr/bin/env python3
"""Computations for 04-precoin-commitment.md.  Run: python3 -I 04-precoin-commitment.py

Sections
  A  the counterexample to the late-corruption term on a degree-2f check (n = 12, f = 4, e = 3)
  B  how many challenges an arbitrary blind error can reach (same size)
  C  exact pass probabilities in a toy field (n = 7, f = 2): the check as it is, the check with
     every value bound, and the check with a blind assembled from degree-f sharings
  D  which bound holds at which degree: unique decoding, Johnson (mutual correlated agreement),
     and the union over late sets; the release conditions
  E  sizes: the linear opening against a 32-byte root, pairwise one-time tags, release anchors
"""
import itertools, math, random
from fractions import Fraction

Q = 3329
LOGQ = math.log2(Q)


# ---------------------------------------------------------------- field helpers (prime p)
def inv(a, p):
    return pow(a % p, p - 2, p)


def lagrange_at(xs, t, p):
    """coefficients c_i with sum c_i f(xs[i]) = f(t) for deg f < len(xs)"""
    out = []
    for i, xi in enumerate(xs):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if i != j:
                num = num * (t - xj) % p
                den = den * (xi - xj) % p
        out.append(num * inv(den, p) % p)
    return out


def on_degree(xs, ys, d, p):
    """do the points lie on a polynomial of degree <= d?  returns (bool, value at 0)"""
    base = xs[: d + 1]
    c0 = lagrange_at(base, 0, p)
    at0 = sum(c * y for c, y in zip(c0, ys)) % p
    for k in range(d + 1, len(xs)):
        c = lagrange_at(base, xs[k], p)
        if sum(ci * y for ci, y in zip(c, ys)) % p != ys[k] % p:
            return False, at0
    return True, at0


def evalp(coef, x, p):
    r = 0
    for c in reversed(coef):
        r = (r * x + c) % p
    return r


# ---------------------------------------------------------------- A
def section_a():
    print("A. The counterexample (n = 12, f = 4, three late corruptions, GF(3329))")
    n, f, e, p = 12, 4, 3, Q
    pts = list(range(1, n + 1))
    vals = {}
    for S in itertools.combinations(range(n), e):
        T = [j for j in range(n) if j not in S]
        xs = [pts[j] for j in T]
        # blind error x^(2f+1) on every member; the announced square is wrong by 1.
        ys = [pow(x, 2 * f + 1, p) for x in xs]
        ok, at0 = on_degree(xs, ys, 2 * f, p)
        assert ok  # 2f+1 points always lie on a polynomial of degree 2f
        # closed form: x^(2f+1) - prod_{t in T}(x - x_t) has degree 2f and agrees on T
        prod = 1
        for x in xs:
            prod = prod * (-x) % p
        assert at0 == (-prod) % p
        vals.setdefault(at0, []).append(S)
    late_term = 3 * ((2 * e + f + 1) * e + 1) + e
    print(f"   late sets of size 3: {math.comb(n, e)}; distinct values at 0 of the degree-8 interpolant: {len(vals)}")
    print(f"   so the check passes at {len(vals)} challenges of 3329 per coordinate; eq:late allows {late_term}")
    print(f"   (the stopped worker's theory proves 126 > 105; reproduced: {len(vals) == 126 and late_term == 105})")
    return len(vals)


# ---------------------------------------------------------------- B
def section_b():
    print("B. An arbitrary blind error (same size): challenges reached, over all late sets of size <= 3")
    n, f, e, p = 12, 4, 3, Q
    pts = list(range(1, n + 1))
    rnd = random.Random(4)
    best = 0
    for trial in range(5):
        E = [rnd.randrange(p) for _ in range(n)]
        reach = set()
        for size in range(e + 1):
            for S in itertools.combinations(range(n), size):
                T = [j for j in range(n) if j not in S]
                ok, at0 = on_degree([pts[j] for j in T], [E[j] for j in T], 2 * f, p)
                if ok:
                    reach.add(at0)
        best = max(best, len(reach))
    nsets = sum(math.comb(n, s) for s in range(e + 1))
    print(f"   sets of at most 3 members: {nsets}; a random error is of degree 2f only on sets of exactly 2f+1 = 9,")
    print(f"   and reaches {best} distinct challenges of the {math.comb(n, e)} possible (5 trials)")


# ---------------------------------------------------------------- C
def section_c():
    print("C. Exact pass probabilities in GF(p), n = 7, f = 2, nobody corrupt before the coin, e = 2 late")
    n, f, e = 7, 2, 2
    pts = list(range(1, n + 1))
    late_sets = [S for s in range(e + 1) for S in itertools.combinations(range(n), s)]
    rnd = random.Random(7)

    def rand_poly(deg, p, zero_at_0=False):
        c = [rnd.randrange(p) for _ in range(deg + 1)]
        if zero_at_0:
            c[0] = 0
        return c

    # --- C1: the square check as it is: blind dealt at degree 2f, with an error on honest shares
    for p in (61, 251):
        x = rand_poly(f, p)
        xv = [evalp(x, t, p) for t in pts]
        y = (evalp(x, 0, p) ** 2 + 1) % p  # wrong square
        z = rand_poly(2 * f, p, zero_at_0=True)
        zv = [evalp(z, t, p) for t in pts]
        for name, err in (("x^(2f+1)", [pow(t, 2 * f + 1, p) for t in pts]),
                          ("random  ", [rnd.randrange(p) for _ in pts])):
            passing = 0
            for g in range(p):
                u = [(zv[j] + err[j] + g * (xv[j] * xv[j] - y)) % p for j in range(n)]
                hit = False
                for S in late_sets:
                    T = [j for j in range(n) if j not in S]
                    ok, at0 = on_degree([pts[j] for j in T], [u[j] for j in T], 2 * f, p)
                    if ok and at0 == 0:
                        hit = True
                        break
                passing += hit
            print(f"   p = {p:3d}  as it is, blind error {name}: wrong square passes at {passing:3d} of {p} challenges"
                  f"   (static bound 1; sets of exactly 2 late members: {math.comb(n, e)})")
        # --- C2: every value bound (all n values are the pre-coin ones): no late set to choose
        err = [pow(t, 2 * f + 1, p) for t in pts]
        passing = 0
        for g in range(p):
            u = [(zv[j] + err[j] + g * (xv[j] * xv[j] - y)) % p for j in range(n)]
            ok, at0 = on_degree(pts, u, 2 * f, p)
            passing += ok and at0 == 0
        print(f"   p = {p:3d}  every value bound, same error:        passes at {passing:3d} of {p}")

    # --- C3: blind assembled from f sharings of degree f, Z_j = sum_i pt_j^(i+1) b_i(pt_j).
    #     The adversary puts errors on the rows b_i (honest shares), the degree check C1 tests
    #     x, b_0, b_1 with its own blind, and the late set must make both checks pass.
    for p in (31, 61):
        print(f"   p = {p}: blind from degree-f rows; joint event (C1 passes on H-S and the square check passes on H-S),")
        print(f"           exact count over all {p}^3 challenges of C1 and {p} of the square check")
        x = rand_poly(f, p)
        xv = [evalp(x, t, p) for t in pts]
        y = (evalp(x, 0, p) ** 2 + 1) % p
        b = [rand_poly(f, p) for _ in range(f)]
        bl = rand_poly(f, p)
        blv = [evalp(bl, t, p) for t in pts]

        def joint(errs):
            bv = [[(evalp(b[i], t, p) + errs[i][j]) % p for j, t in enumerate(pts)] for i in range(f)]
            zv = [sum(pow(pts[j], i + 1, p) * bv[i][j] for i in range(f)) % p for j in range(n)]
            sq_ok, par = {}, {}
            for S in late_sets:
                T = [j for j in range(n) if j not in S]
                xs = [pts[j] for j in T]
                good = set()
                for g in range(p):
                    ok, at0 = on_degree(xs, [(zv[j] + g * (xv[j] * xv[j] - y)) % p for j in T], 2 * f, p)
                    if ok and at0 == 0:
                        good.add(g)
                sq_ok[S] = good
                rows = []
                for k in range(f + 1, len(T)):
                    c = lagrange_at(xs[: f + 1], xs[k], p)
                    row = [0] * n
                    for ci, j in zip(c, T[: f + 1]):
                        row[j] = ci
                    row[T[k]] = (row[T[k]] - 1) % p
                    rows.append(row)
                par[S] = [[sum(r[j] * v[j] for j in range(n)) % p for r in rows] for v in (blv, xv, bv[0], bv[1])]
            count = c1_bad = 0
            for g0 in range(p):
                for g1 in range(p):
                    for g2 in range(p):
                        reach, bad = set(), False
                        for S in late_sets:
                            s0, s1, s2, s3 = par[S]
                            if all((a + g0 * c + g1 * d + g2 * e_) % p == 0 for a, c, d, e_ in zip(s0, s1, s2, s3)):
                                reach |= sq_ok[S]
                                # C1 passed on H-S although a row is off degree f there
                                if any(any(v) for v in (s2, s3)):
                                    bad = True
                        count += len(reach)
                        c1_bad += bad
            return Fraction(count, p ** 4), Fraction(c1_bad, p ** 3)

        zero = [[0] * n for _ in range(f)]
        one_pos = [[0] * n for _ in range(f)]
        one_pos[0][0] = 1
        two_pos = [[0] * n for _ in range(f)]
        two_pos[0][0] = 1
        two_pos[1][1] = 1
        rnd_two = [[0] * n for _ in range(f)]
        for i in range(f):
            for j in (2, 5):
                rnd_two[i][j] = rnd.randrange(1, p)
        dense = [[rnd.randrange(p) for _ in range(n)] for _ in range(f)]
        for name, errs in (("no error on the blind rows      ", zero), ("one row wrong at one member     ", one_pos),
                           ("two rows wrong at two members   ", two_pos), ("both rows wrong at members 3, 6 ", rnd_two),
                           ("both rows wrong everywhere      ", dense)):
            pr, c1 = joint(errs)
            print(f"           {name}: {float(pr):.5f}  <=  1/p + Pr[C1 passes with a row off degree] = "
                  f"{1 / p:.5f} + {float(c1):.5f}")


# ---------------------------------------------------------------- D
def log2_binom_sum(n, e):
    return math.log2(sum(math.comb(n, s) for s in range(e + 1)))


def bchks_bad(N, k, E, M):
    """Ben-Sasson, Carmon, Haboeck, Kopparty, Saraf, ePrint 2025/2055, Theorem 4.6: number of bad z."""
    rho, gam = k / N, E / N
    eta = 1 - math.sqrt(rho) - gam
    if eta <= 0:
        return None
    m = max(math.ceil(math.sqrt(rho) / eta), 3)
    xb = m + 0.5
    return M * ((2 * xb ** 5 + 3 * xb * gam * rho) / (3 * rho ** 1.5) * N + xb / math.sqrt(rho))


def section_d():
    print("D. Which bound holds at which degree (challenge field 3329^13 = 2^%.1f)" % (13 * LOGQ))
    lk = 13 * LOGQ
    R = 6192
    for n, ell, ell_s in ((100, 12, 8), (2000, 192, 128)):
        f = (n - 1) // 3
        degs = {"f": f, "D": f + ell - 1, "Ds": f + ell_s - 1, "Dc": f + 2 * ell - 2, "2f": 2 * f}
        print(f"   n = {n}, f = {f}; sets of at most f late members: 2^{log2_binom_sum(n, f):.1f}")
        for name, k in degs.items():
            tol = 2 * f - k  # late corruptions inside the unique-decoding condition 2e + k + 1 <= n - a, a + e <= f
            # worst case over a (members corrupt before the coin), e = f - a
            worst, regime = -1e9, "unique"
            for a in range(f + 1):
                e, N = f - a, n - a
                if 2 * e + k + 1 <= N:
                    val = math.log2(2 * N) - lk  # BCIKS20 Theorem 3.1: n/q twice
                    reg = "unique"
                else:
                    bad = bchks_bad(N, k, e, R)
                    if bad is None:
                        val, reg = 0.0, "none"
                    else:
                        val, reg = math.log2(bad) - lk, "Johnson"
                if val > worst:
                    worst, regime = val, reg
            john = (2 * f + 1) ** 2 > n * k
            if regime == "none":
                # only the union over late sets is left
                u = log2_binom_sum(n, f) - lk
                txt = f"no theorem; union over late sets gives 2^{u:.0f}" + (" (void)" if u >= 0 else "")
            else:
                txt = f"2^{worst:.1f} ({regime})"
            print(f"      degree {name:>2} = {k:4d}: tolerates e <= {max(tol, 0):3d} late in the unique regime; "
                  f"(2f+1)^2 > n k: {str(john):5}; bound at e = f: {txt}")
    print("   release of packed blocks by list decoding: least m with (m - f)^2 > m Ds, f wrong votes among m present")
    for n, ds in ((100, 40), (100, 44), (2000, 793), (2000, 857)):
        f = (n - 1) // 3
        m = next((m for m in range(f + 1, n + 1) if (m - f) ** 2 > m * ds), None)
        print(f"      n = {n}, Ds = {ds}: m >= {m};   the count rule needs 2f+1 = {2 * f + 1} correct, so m = {min(n, 3 * f + 1)} when f are wrong")


# ---------------------------------------------------------------- E
def ligero_size(W, lam=128, honest_commit=True, ext=False, sym_bytes=1.5, kbytes=19.5):
    """Smallest linear opening (Ligero, ePrint 2022/1608, Fig. 3 / Lemma 4.8) of a committed vector
    of W elements of GF(3329).  Rows of l values, t pad values, code length N.
    honest_commit: the committer was honest when it encoded (e = 0, no proximity test, one combined row).
    otherwise: proximity test with distance e < (N - k)/3 as proved in that paper, two combined rows."""
    best = None
    nmax = 3328 if not ext else 1 << 16
    sb = sym_bytes if not ext else 2 * sym_bytes
    for logn in range(8, 17):
        N = min(1 << logn, nmax) if not ext else 1 << logn
        if N > nmax:
            break
        for l in range(16, N // 2, 8):
            for t in range(8, 400, 2):
                k = l + t
                if k + l >= N:
                    break
                if honest_commit:
                    if t * math.log2(N / (k + l - 2)) < lam:
                        continue
                    rows_sent = 1
                else:
                    e = (N - k) // 3 - 1
                    if e <= 0:
                        continue
                    s1 = t * math.log2(N / (e + k + l))
                    s2 = -t * math.log2(1 - e / N)
                    if min(s1, s2) < lam:
                        continue
                    rows_sent = 2
                m = math.ceil(W / l) + 1
                path = 32 * max(1, math.ceil(math.log2(N)) - int(math.log2(t)))  # multiproof, shared top
                size = rows_sent * (k + l - 1) * kbytes + t * (m * sb + 32 + path)
                if best is None or size < best[0]:
                    best = (size, N, l, t, m)
                break  # the smallest t for this l
        if not ext and N == 3328:
            break
    return best


def section_e():
    print("E. Sizes")
    print("   E1. linear opening against a 32-byte root, per validator and attempt (128-bit, Fiat-Shamir)")
    for W in (12_400, 50_000, 100_000, 150_000):
        a = ligero_size(W)
        b = ligero_size(W, ext=True)
        c = ligero_size(W, honest_commit=False, ext=True)
        print(f"       W = {W:7d} elements: committer honest when it committed: {a[0] / 1000:5.1f} kB "
              f"(N {a[1]}, row {a[2]}, {a[3]} columns of {a[4]}) over GF(3329); {b[0] / 1000:5.1f} kB over GF(3329^2) "
              f"(N {b[1]}, {b[3]} columns);  against any committer: {c[0] / 1000:5.1f} kB")
    print("   E2. pairwise one-time tags (erasure): bytes per validator and session")
    for n, vals in ((100, 2), (100, 10), (2000, 2), (2000, 10)):
        f = (n - 1) // 3
        # field of the tag key: smallest m with C(2f+1, f+1) * 3329^(-m (f+1)) <= 2^-128
        m = 1
        while math.log2(math.comb(2 * f + 1, f + 1)) - m * (f + 1) * LOGQ > -128:
            m += 1
        seed = 32 * (n - 1)
        tags = vals * 13 * m * 1.5 * (n - 1)
        print(f"       n = {n:4d}, {vals:2d} bound values: key field 3329^{m}; seeds {seed / 1000:6.1f} kB before the coin, "
              f"tags {tags / 1000:6.1f} kB after it, one bitmap of {math.ceil(n / 8)} B on the chain")
    print("   E3. release anchors: public record per key (fingerprint field 3329^m)")
    for n, ds, blocks in ((100, 40, 96), (100, 66, 768), (2000, 793, 6), (2000, 1332, 768)):
        for m in (2, 4, 11):
            pts_rec = n * m * 1.5
            poly_rec = (ds + 1) * m * 1.5
            print(f"       n = {n:4d}, stored degree {ds:4d}, m = {m:2d} (2^-{m * LOGQ:.0f} per wrong share): "
                  f"{pts_rec / 1000:6.2f} kB as n points, {poly_rec / 1000:6.2f} kB as a polynomial; "
                  f"vote = share + {m * 1.5 + 32:.0f} B (mask share, salt) + path")
    print("   E4. a blind for the unpacked square check from degree-f sharings: 13 f extracted rows per session")
    for n in (16, 100, 400):
        f = (n - 1) // 3
        rows = 13 * f
        sent = rows * n / (n - f) * 1.5  # each extracted row costs n/(n-f) dealt shares per validator
        print(f"       n = {n:4d}: {rows} rows, {sent:.0f} B sent per validator per session (the 26 rows of degree 2f and their check go)")


if __name__ == "__main__":
    section_a()
    section_b()
    section_c()
    section_d()
    section_e()
