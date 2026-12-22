#!/usr/bin/env python3
"""Constants of the norm-detection lemma behind the projection proof.
Run: python3 -I lemma.py > lemma.out        (standard library only)

Statement (report section "The detection lemma"). R has `rows` independent
rows of M entries, each 0 with probability 1/2 and +1 or -1 with probability
1/4. For every x in Z^M with centered entries, every shift y in Z^rows and
every beta with ||x|| >= beta and q >= 40 beta:

    Pr_R[ ||R x + y mod q||^2 <= rho * beta^2 ]  <=  exp(u rho) * (PHI(u) + eps_q)^rows

for every u > 0, where PHI(u) = sup over real unit vectors w of
E exp(-u <r, w>^2). The proof gives

    PHI(u) <= max( sup_{w0 <= w <= 1} LAM(w, u),  (1+u)^(-1/2) + erfc(g0/sqrt 2) )
    LAM(w, u) = E_G |cos(sqrt(u w / 2) G)|^(2/w),   g0 = pi / sqrt(2 u w0)

(G standard normal). LAM(1, u) = (1 + e^-u)/2 is the value of a vector with
one nonzero coordinate and LAM(0+, u) = (1+u)^(-1/2) that of a Gaussian row.

What this script does:
  1. evaluates LAM by its cosine series (exact up to rounding),
  2. bounds its supremum over [w0, 1] by subdivision with a Lipschitz constant,
  3. finds the largest rho for a given tail and number of rows,
  4. checks the bound against exact row distributions of sparse vectors,
  5. prints the constants params.py and the crate use.
"""
import sys
from math import (sqrt, log, log2, exp, pi, lgamma, sin, cos, erfc, comb, floor, ceil, e)

LN2 = log(2.0)

def lam(w, u, terms=400):
    """E_G |cos(sqrt(u w/2) G)|^(2/w) = sum_n a_n(m) exp(-n^2 u w), m = 1/w.

    |cos t|^(2m) = sum_{n>=0} a_n cos(2 n t) with a_0 = C(2m, m)/4^m and
    a_n = 2 C(2m, m+n)/4^m (generalised binomials), and E cos(2 n c G) =
    exp(-2 n^2 c^2) with c^2 = u w / 2.
    """
    m = 1.0 / w
    lead = lgamma(2 * m + 1) - 2 * m * LN2
    total = exp(lead - 2 * lgamma(m + 1))
    for n in range(1, terms):
        damp = n * n * u * w
        if damp > 745:
            break
        z = m - n + 1                      # argument of the second Gamma
        if z > 0:
            term = 2 * exp(lead - lgamma(m + n + 1) - lgamma(z) - damp)
        else:
            if abs(z - round(z)) < 1e-12:  # pole of Gamma: the coefficient is 0
                continue
            # 1/Gamma(z) = Gamma(1-z) sin(pi z)/pi
            term = 2 * exp(lead - lgamma(m + n + 1) + lgamma(1 - z) - damp) * sin(pi * z) / pi
        total += term
    return total

def lipschitz(w0, u):
    """|d LAM / d w| on [w0, 1]: with p = 2/w and t = sqrt(u w/2) G,
    |d/dw |cos t|^p| <= |cos|^p |ln|cos|| 2/w^2 + |cos|^(p-1) |sin| sqrt(u/2)|G| / w^(3/2)
                     <= 1/(e w) + sqrt(u/2) |G| / (sqrt(2) w),
    using x^p ln(1/x) <= 1/(e p) and cos^(p-1) sin <= p^(-1/2). E|G| = sqrt(2/pi)."""
    return (1 / e + sqrt(u / 2) * sqrt(2 / pi) / sqrt(2)) / w0

_PHI = {}

def phi_bound(u, w0=0.1, tol=1e-5, detail=False):
    """Upper bound on PHI(u). On [w0, 1] a cell [a, b] has
    LAM <= max(LAM(a), LAM(b)) + lipschitz(a) (b - a)/2; cells are halved
    until that is within `tol` of the largest value seen."""
    key = (u, w0, tol)
    if key not in _PHI:
        C = lipschitz(1.0, u)
        cells = [(w0 + i * (1 - w0) / 64, w0 + (i + 1) * (1 - w0) / 64) for i in range(64)]
        vals = {}
        def val(w):
            if w not in vals:
                vals[w] = lam(w, u)
            return vals[w]
        best, at = 0.0, None
        for a, b in cells:
            for w in (a, b):
                if val(w) > best:
                    best, at = val(w), w
        evals = 0
        while cells:
            a, b = cells.pop()
            cap = max(val(a), val(b)) + (C / a) * (b - a) / 2
            if cap <= best + tol:
                continue
            m = (a + b) / 2
            evals += 1
            if val(m) > best:
                best, at = val(m), m
            cells += [(a, m), (m, b)]
        g0 = pi / sqrt(2 * u * w0)
        small = (1 + u) ** -0.5 + erfc(g0 / sqrt(2))
        _PHI[key] = (max(best + tol, small),
                     dict(grid_max=best, at=at, slack=tol, evals=len(vals),
                          spike=(1 + exp(-u)) / 2, gauss=(1 + u) ** -0.5, small=small))
    out, d = _PHI[key]
    return (out, d) if detail else out

def eps_q(u, q_over_beta):
    """Wrap-around term of the modular statement (report, proof step 4)."""
    sq2 = u * q_over_beta ** 2            # s q^2 with s = u / beta^2
    d0 = 2 * sum(exp(-sq2 * k * k) for k in range(1, 4))
    d1 = 2 * sum(exp(-sq2 * (k - 0.5) ** 2) for k in range(1, 4))
    d2 = 2 * sum(exp(-sq2 * (k - 0.25) ** 2) for k in range(1, 4))
    hoeff = 2 * exp(-q_over_beta ** 2 / 64)
    return max((d0 + d1) / 2, d2 + (1 + d0) * hoeff)

def log2_tail(rho, u, rows, phi):
    return (u * rho + rows * log(phi)) / LN2

def best_rho(rows, bits, q_over_beta=40.0):
    """Largest rho (to 0.01) with a tail below 2^-bits, and the u that gives
    it; None if this many rows cannot reach the tail."""
    best = (0.0, None, None)
    for i in range(57):
        u = round(0.8 + 0.05 * i, 2)
        p = phi_bound(u) + eps_q(u, q_over_beta)
        rho = (-bits * LN2 - rows * log(p)) / u
        if rho > best[0]:
            best = (rho, u, p)
    if best[1] is None:
        return None
    return floor(best[0] * 100) / 100, best[1], best[2]

# ---- exact checks -----------------------------------------------------------

def row_dist(coords):
    """Exact distribution of <r, x> for a short integer vector x."""
    d = {0: 1.0}
    for c in coords:
        nd = {}
        for z, p in d.items():
            for dz, pp in ((0, 0.5), (c, 0.25), (-c, 0.25)):
                nd[z + dz] = nd.get(z + dz, 0.0) + p * pp
        d = nd
    return d

def exact_F(coords, s, shift=0.0):
    return sum(p * exp(-s * (z + shift) ** 2) for z, p in row_dist(coords).items())

def exact_tail_log2(coords, rows, rho, shift=0):
    """log2 Pr[sum over `rows` rows of (<r, x> + shift)^2 <= rho ||x||^2], exactly,
    for a short integer vector x and an integer shift: the distribution of a
    row's square is convolved with itself by squaring, keeping only sums
    within the bound. rows must be a power of two."""
    bound = int(rho * sum(c * c for c in coords))
    d = {}
    for z, p in row_dist(coords).items():
        w = (z + shift) ** 2
        if w <= bound:
            d[w] = d.get(w, 0.0) + p
    k = 1
    while k < rows:
        nd = {}
        items = sorted(d.items())
        for a, pa in items:
            for b, pb in items:
                if a + b > bound:
                    break
                nd[a + b] = nd.get(a + b, 0.0) + pa * pb
        d, k = nd, 2 * k
    total = sum(d.values())
    return log2(total) if total > 0 else float("-inf")

def binom_tail_log2(rows, m):
    """log2 Pr[Bin(rows, 1/2) <= m]."""
    return log2(sum(comb(rows, i) for i in range(m + 1))) - rows

def main():
    print("== LAM(w, u): the series against direct quadrature ==")
    def quad(w, u, h=2e-4, gmax=12.0):
        c, p = sqrt(u * w / 2), 2 / w
        tot, g = 0.0, -gmax
        n = int(2 * gmax / h)
        for i in range(n + 1):
            g = -gmax + i * h
            wt = 1 if i in (0, n) else (4 if i % 2 else 2)
            tot += wt * exp(-g * g / 2) * abs(cos(c * g)) ** p
        return tot * h / 3 / sqrt(2 * pi)
    for w, u in ((1.0, 2.4), (0.5, 2.4), (0.37, 2.0), (0.1, 3.0), (0.731, 2.6)):
        print(f"w={w:<6} u={u:<4} series {lam(w, u):.12f}  quadrature {quad(w, u):.12f}")
    print(f"w=1: (1+e^-u)/2 at u=2.4 is {(1 + exp(-2.4)) / 2:.12f};  w=0.001: {lam(0.001, 2.4):.9f} against (1+u)^-1/2 = {3.4 ** -0.5:.9f}")

    print("\n== sup over w of LAM(w, u), certified on [0.1, 1] by subdivision to within 1e-5 ==")
    for u in (1.8, 2.0, 2.2, 2.3, 2.4, 2.5, 2.6, 2.8, 3.0):
        b, d = phi_bound(u, detail=True)
        print(f"u={u:<4} PHI <= {b:.6f}  (largest value {d['grid_max']:.6f} at w={d['at']:.4f}, {d['evals']} evaluations; "
              f"one coordinate {d['spike']:.6f}; Gaussian {d['gauss']:.6f}; small-coordinate block {d['small']:.6f})")

    print("\n== largest rho with Pr[||Rx + y mod q||^2 <= rho ||x||^2] <= 2^-bits, q >= 40 beta ==")
    print("rows  bits   rho     u     PHI+eps    E||Rx||^2/||x||^2   norm slack sqrt(rows/2/rho)")
    table = {}
    for rows in (128, 192, 256, 384, 512):
        for bits in (128, 136, 144):
            got = best_rho(rows, bits)
            if got is None:
                print(f"{rows:<5} {bits:<5} none: a row is small with probability at least 1/2")
                continue
            rho, u, p = got
            table[(rows, bits)] = rho
            print(f"{rows:<5} {bits:<5} {rho:<7.2f} {u:<5} {p:.6f}   {rows / 2:<19.0f} {sqrt(rows / 2 / rho):.3f}")
    print("for comparison at 256 rows: ENP24 Lemma 2 (= LNP22 Lemma 2.9) has rho = 26/4 = 6.5; the heuristic")
    print("of GHL22 Fact 3.1 / LNP22 Lemma 2.8 (rows are Gaussian, no shift) has rho = 30.")
    print("a vector with one nonzero coordinate b passes iff at most T/b^2 rows are nonzero:")
    for m in (26, 27, 28, 29, 30):
        print(f"  Pr[Bin(256, 1/2) <= {m}] = 2^{binom_tail_log2(256, m):.1f}")
    print("so no rho of 30 or more holds at 2^-128, and the norm bound proved here is within "
          f"{100 * (sqrt(30 / table[(256, 128)]) - 1):.1f}% of the best possible.")

    print("\n== the modular term eps_q ==")
    for r in (30, 40, 58.8, 100):
        print(f"q/beta = {r:<5}: eps_q(u=2.4) = {eps_q(2.4, r):.2e}")

    print("\n== exact row values of sparse vectors against PHI (u = s ||x||^2), with and without a shift ==")
    worst = 0.0
    shapes = [("1 coordinate", [12]), ("2 equal", [8, 8]), ("3 equal", [7, 7, 7]), ("4 equal", [6] * 4),
              ("8 equal", [4] * 8), ("16 equal", [3] * 16), ("1 large + 8 small", [10] + [2] * 8),
              ("2 large + 4 small", [9, 9, 3, 3, 3, 3]), ("geometric", [16, 8, 4, 2, 1]),
              ("3:2:1", [9, 6, 3]), ("coprime pair", [7, 5]), ("coprime triple", [11, 7, 5])]
    for u in (2.0, 2.4, 2.8):
        bound = phi_bound(u)
        for name, x in shapes:
            n2 = sum(c * c for c in x)
            s = u / n2
            f0 = exact_F(x, s)
            fs = max(exact_F(x, s, sh) for sh in [i * 0.25 for i in range(1, 4 * max(x))])
            worst = max(worst, f0 / bound, fs / bound)
            assert f0 <= bound + 1e-12 and fs <= f0 + 1e-12, (name, u, f0, fs, bound)
        print(f"u={u}: all {len(shapes)} shapes at or below PHI <= {bound:.6f}; no shift beats shift 0")
    print(f"largest exact value over bound: {worst:.6f}")

    print("\n== the statement itself, exactly, for sparse vectors: log2 Pr[||Rx + y||^2 <= rho ||x||^2] at 256 rows ==")
    print("(columns: y = 0, then the same shift in every row, half the largest entry and the largest entry;")
    print(" the lemma says at most -128 at the first rho and -136 at the second)")
    small = [("1 coordinate", [2]), ("2 equal", [2, 2]), ("3 equal", [2] * 3), ("4 equal", [2] * 4), ("8 equal", [2] * 8),
             ("16 equal", [2] * 16), ("64 equal", [2] * 64), ("1 large + 8 small", [6] + [2] * 8),
             ("2 large + 4 small", [6, 6, 2, 2, 2, 2]), ("4:2:1", [4, 2, 1]), ("3:2:1", [6, 4, 2]), ("coprime pair", [7, 5])]
    for name, x in small:
        cells = []
        for rho, bits in ((table[(256, 128)], 128), (table[(256, 136)], 136)):
            vals = [exact_tail_log2(x, 256, rho, sh) for sh in (0, max(x) // 2, max(x))]
            assert max(vals) <= -bits, (name, rho, vals)
            cells.append("rho=%.2f: %s" % (rho, " ".join("%7.1f" % v for v in vals)))
        print(f"{name:<20} {'; '.join(cells)}")

    print("\n== constants for the crate (rows = 256) ==")
    rho128 = table[(256, 128)]
    rho136 = table[(256, 136)]
    print(f"RHO_128 = {rho128}   (one fixed vector)")
    print(f"RHO_136 = {rho136}   (128 sign candidates per slot and 2^-1 to spare)")

if __name__ == "__main__":
    main()
