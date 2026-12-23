#!/usr/bin/env python3
"""An independent recount of the block-layer bound (PROOF.md section 10,
Theorem B2; docs/horizon/05-block-shuffle.md section 2.6).

Written from the statements of the lemmas, not from the note's script. What
differs from that script:
  * every combinatorial quantity (factorials, binomials, the contents counts
    T_B, the ballot numbers, h_B of a row-length vector, falling factorials)
    is an exact integer; a logarithm is taken only of an exact integer, as
    (bit length - 64) + log2(top 64 bits), and every group's bound is then
    raised by a slack that covers the rounding of all those logarithms
    (SLACK below, far more than they can lose), so every printed count is a
    rigorous consequence of the lemmas;
  * no log-gamma anywhere; a different grid of lambda_2 (every value up to 40,
    then ratio 1.05); the sequential bound (Lemma B5) for every group, not
    only for the heavy ones;
  * N(M, j, b) of the first-row bound is the manuscript's sum, each term from
    the exact factorial logs, lowered by 1e-9 bits;
  * with --exact3 the three shapes with j = 3 enter with the exact factor of
    the radix pass (Lemma B10, computed by pass3.py) in place of Lemma B9.

Bounds on c_B(lambda) for a group (lambda_1 = a, lambda_2 in (b0, b]):
  F   c_B <= min(T_B(m-1, j), HC(j, b)) / N(M, j, b)          Lemma B3
  F2  the same at block size 2 (c_B <= c_2 for even B)        Lemmas B3, B6
  C   c_B <= prod_{u in (a, b^q, s)} (m + c(u)) / M!          Lemma B4
  Q   c_B <= prod_{n'} min(1, h_B(a, b^q', s') / (n')_B)      Lemma B5
  S   c_2 <= prod_{m'} (1 + r((a, b^q', s'))) / 2, even B     PROOF.md Lemma 5, Lemma B6
and a group contributes min(mass * Phi^r, p(j) X_B Phi^(r-1))   Lemma B7.

Run: python3 -I block_bound.py > block_bound.out
     python3 -I block_bound.py --exact3 > block_bound-exact3.out
"""

import math
import sys
from fractions import Fraction

import numpy as np

SLACK = 1e-6  # bits added to every group's log2 bound


def lg(x):
    """log2 of a positive integer or Fraction, to about 1e-15 relative."""
    if isinstance(x, Fraction):
        return lg(x.numerator) - lg(x.denominator)
    assert x > 0
    b = x.bit_length()
    if b <= 1000:
        return math.log2(x)
    return (b - 64) + math.log2(x >> (b - 64))


def lsum(v):
    v = np.asarray(v, float)
    top = v.max()
    if not np.isfinite(top):
        return float(top)
    return float(top + np.log2(np.exp2(v - top).sum()))


class Facts:
    def __init__(self, top):
        f = 1
        self.exact = [1]
        for k in range(1, top + 1):
            f *= k
            self.exact.append(f)
        self.lf = np.array([lg(x) for x in self.exact])

    def comb(self, n, k):
        if k < 0 or k > n:
            return 0
        e = self.exact
        return e[n] // (e[k] * e[n - k])

    def lcomb(self, n, k):
        return self.lf[n] - self.lf[k] - self.lf[n - k]


def capped(mm, B, top):
    """Exact coefficients of x^0..x^top in (1 + x + ... + x^B)^mm."""
    t = [1] + [0] * top
    for _ in range(mm):
        pre = [0]
        for c in t:
            pre.append(pre[-1] + c)
        t = [pre[i + 1] - pre[max(0, i - B)] for i in range(top + 1)]
    return t


def grid(top):
    """Upper ends of the lambda_2 intervals: 1..40, then ratio 1.05."""
    out = list(range(1, min(top, 40) + 1))
    while out[-1] < top:
        out.append(min(top, max(out[-1] + 1, math.ceil(out[-1] * 1.05))))
    return out


def falling(x, k):
    out = 1
    for i in range(k):
        out *= x - i
    return out


def h_lg(a, b, ns, B):
    """log2 h_B(a, b,...,b, s) for the partitions (a, b^q, s) of every n' in
    ns (numpy int array, n' > a). Exact in int64 for B <= 4 (every term is at
    most n'^B <= 2^56); above, each term is rounded in float64 (relative
    2^-52 per operation) and the result raised by 1e-12 bits."""
    rest = ns - a
    q, s = rest // b, rest % b
    exact = B <= 4
    total = np.zeros(len(ns), dtype=np.int64 if exact else float)
    for i in range(B + 1):
        for k in range(B + 1 - i):
            l = B - i - k
            # C(q + k - 1, k) b^k, which is zero when q = 0 < k.
            ck = np.ones(len(ns), dtype=np.int64 if exact else float)
            for u in range(k):
                ck = ck * (q + u)
            if exact:
                ck = ck // math.factorial(k)
                term = ck * (a**i) * (b**k) * (s**l if l else 1)
            else:
                ck = ck / math.factorial(k)
                term = ck * float(a) ** i * float(b) ** k * (s.astype(float) ** l if l else 1.0)
            total = total + term
    return np.log2(total.astype(float)) + (0.0 if exact else 1e-12)


def lfall(ns, B):
    v = np.ones(len(ns), dtype=float if B > 4 else np.int64)
    for i in range(B):
        v = v * ((ns - i) if B <= 4 else (ns - i).astype(float))
    return np.log2(v.astype(float))


def partitions_bound_lg(j):
    return math.pi * math.sqrt(2 * j / 3) / math.log(2)


def bound(M, B, digits, facts, exact3=None, kappas=(40, 64, 128)):
    m = M // B
    D = len(digits)
    lf = facts.lf
    LM = lf[M]
    lX = LM - m * lf[B]
    # Exact factors for j <= 2 (Lemma B2), as Fractions.
    c1 = Fraction(m - 1, M - 1)
    c2 = Fraction(m * (m - 1), M * (M - 3))
    c11 = Fraction((m - 1) * (m - 2), (M - 1) * (M - 2))
    f1, f2, f11 = M - 1, M * (M - 3) // 2, (M - 1) * (M - 2) // 2
    # T_B(m - 1, j) and T_2(M/2 - 1, j) for j <= M.
    T = [lg(x) if x > 0 else -np.inf for x in capped(m - 1, B, M)]
    T2 = [lg(x) if x > 0 else -np.inf for x in capped(M // 2 - 1, 2, M)] if B % 2 == 0 else None
    def lN(a, bs):
        """log2 N(M, M - a, b) for each b in bs (PROOF.md Lemma 4's count):
        sum_{k=b}^{a} (k-b+2)/(k+1) C(k+b-1, b-1) C(M-k-b, a-k), each term's
        log from the exact-integer factorial logs, lowered by 1e-9 bits."""
        out = []
        k = np.arange(0, a + 1)
        for b in bs:
            kk = k[b:]
            t = (np.log2(kk - b + 2) - np.log2(kk + 1) + lf[kk + b - 1] - lf[b - 1] - lf[kk]
                 + lf[M - kk - b] - lf[a - kk] - lf[M - a - b])
            out.append(lsum(t) - 1e-9)
        return out
    # Prefix sums of log2 prod_{col=1..b} (L + col - r) over rows r = 1, 2, ...
    cache = {}

    def rowsum(L, b):
        key = (L, b)
        if key not in cache:
            r = np.arange(1, L + 1)
            cache[key] = np.concatenate([[0.0], np.cumsum(lf[L - r + b] - lf[L - r])])
        return cache[key]

    groups = []  # (a, b, j, mass, phi, which)

    for a in range(1, M - 2):
        j = M - a
        top = min(a, j)
        prev = 0
        bs = grid(top)
        lNs = dict(zip(bs, lN(a, bs)))
        for b in bs:
            bp = prev + 1
            prev = b
            # Mass (PROOF.md Lemma 8).
            mass = 2 * facts.lcomb(M, a) + lf[j]
            if bp > 1:
                mass += min(0.0, facts.lcomb(j, bp) - lf[bp])
            mass = min(mass, LM)
            q, s = divmod(j, b)
            cands = {}
            # C: hook content on m letters over (a, b^q, s); zero beyond m rows.
            rows = 1 + q + (s > 0)
            if rows > m:
                cands["zero"] = -np.inf
            else:
                v = lf[m + a - 1] - lf[m - 1]
                cum = rowsum(m, b)
                v += cum[q + 1] - cum[1]
                if s:
                    r = q + 2
                    v += lf[m - r + s] - lf[m - r]
                cands["C"] = v - LM
            if "zero" not in cands:
                # F: first row, letters 2..m for the rows below.
                if True:
                    hrows = q + (s > 0)
                    if hrows > m - 1:
                        hc = -np.inf
                    else:
                        hc = rowsum(m - 1, b)[q]
                        if s:
                            r = q + 1
                            hc += lf[m - 1 - r + s] - lf[m - 1 - r]
                        hc -= lf[j]
                    cands["F"] = min(T[j], hc) - lNs[b]
                    if T2 is not None:
                        n2 = M // 2
                        if hrows > n2 - 1:
                            hc2 = -np.inf
                        else:
                            hc2 = rowsum(n2 - 1, b)[q]
                            if s:
                                r = q + 1
                                hc2 += lf[n2 - 1 - r + s] - lf[n2 - 1 - r]
                            hc2 -= lf[j]
                        cands["F2"] = min(T2[j], hc2) - lNs[b]
                # Q: sequential (Lemma B5).
                ns = np.arange(M, a, -B, dtype=np.int64)
                if len(ns):
                    fac = h_lg(a, b, ns, B) - lfall(ns, B)
                    cands["Q"] = float(np.minimum(fac, 0.0).sum())
                else:
                    cands["Q"] = 0.0
                # S: the manuscript's sequential bound for c_2.
                if B % 2 == 0:
                    ms = np.arange(M, a, -2, dtype=np.int64)
                    if len(ms):
                        rest = ms - a
                        qq, ss = rest // b, rest % b
                        content = a * (a - 1) // 2 + qq * (b * (b + 1) // 2) - b * ((qq + 1) * (qq + 2) // 2 - 1)
                        last = qq + 2
                        content = content + np.where(ss > 0, ss * (ss + 1) // 2 - last * ss, 0)
                        rho = content / (ms * (ms - 1) / 2)
                        with np.errstate(divide="ignore"):
                            cands["S"] = float(np.log2((1 + rho) / 2).sum())
                    else:
                        cands["S"] = 0.0
            which = min(cands, key=cands.get)
            groups.append((a, b, j, mass, cands[which] + SLACK if np.isfinite(cands[which]) else -np.inf, which))
    a_ = np.array([g[0] for g in groups])
    j_ = np.array([g[2] for g in groups])
    mass_ = np.array([g[3] for g in groups]) + SLACK
    phi_ = np.array([g[4] for g in groups])
    which_ = [g[5] for g in groups]
    lp_ = np.array([partitions_bound_lg(j) for j in j_])
    live = np.isfinite(phi_)
    if exact3 is not None:
        # The j = 3 groups enter separately with the exact pass factor.
        live &= j_ != 3

    def G(r, skip_pass_one=False):
        """log2 of the j >= 3 groups' sum at r layers' worth of c_B."""
        t1 = mass_[live] + r * phi_[live]
        t2 = lp_[live] + lX + (r - 1) * phi_[live]
        terms = np.minimum(t1, t2)
        k = int(np.argmax(terms))
        return lsum(terms), k

    def lpair_P(R):
        return lg(Fraction((M - 3) * (D - 1), 2) * c2**R)

    def lj3_exact(R):
        # sum over the three shapes of f^2 b c^R, b from Lemma B10, c exact.
        tot = Fraction(0)
        for (f, b, c) in exact3:
            tot += Fraction(f) ** 2 * b * c**R
        return lg(tot) if tot > 0 else -np.inf

    def lU(R):
        return lsum([lg(Fraction(f1) ** 2 * c1**R), lg(Fraction(f2) ** 2 * c2**R), lg(Fraction(f11) ** 2 * c11**R)])

    out = []
    idx = np.nonzero(live)[0]
    heavy = int(idx[np.argmax(mass_[live] / -phi_[live])])
    print(f"  B = {B}: m = {m}, digits {digits}; c1 = 2^{lg(c1):.3f}, c2 = 2^{lg(c2):.3f}, c11 = 2^{lg(c11):.3f}; "
          f"{len(groups)} groups; entropy floor {LM / (m * lf[B]):.2f} layers")
    print(f"    heaviest group: lam_1 = {a_[heavy]}, lam_2 <= {groups[heavy][1]}, mass 2^{mass_[heavy]:.0f}, "
          f"c <= 2^{phi_[heavy]:.1f} ({which_[heavy]}), mass/bits {mass_[heavy] / -phi_[heavy]:.2f}")
    for kappa in kappas:
        goal = 2 - 2 * kappa
        R = 0
        while True:
            g, k = G(R + 1)
            parts = [lpair_P(R), g]
            if exact3 is not None:
                parts.append(lj3_exact(R))
            tot = lsum(parts)
            if tot <= goal:
                break
            R += 1
        ii = idx[k]
        RU = 1
        while lsum([lU(RU), G(RU)[0]]) > goal:
            RU += 1
        names = ["pairs", "j>=3", "j=3 exact"]
        bind = names[int(np.argmax(parts))]
        # Margin, and what one layer fewer gives.
        g1, _ = G(R)
        less = [lpair_P(R - 1), g1] + ([lj3_exact(R - 1)] if exact3 is not None else [])
        print(f"    kappa = {kappa}: P_B = {D} + {R} = {D + R} layers; log2 E chi2 = {tot:.2f} (goal {goal}); "
              f"pairs {parts[0]:.2f}, j>=3 groups {parts[1]:.2f} (top: lam_1 = {a_[ii]}, lam_2 <= {groups[ii][1]}, {which_[ii]})"
              + (f", j=3 exact {parts[2]:.2f}" if exact3 is not None else "")
              + f"; with {D + R - 1}: {lsum(less):.2f} [binds: {bind}];  U_B = {RU}")
        out.append((kappa, D + R, RU))
    return out


def main():
    exact3_mode = "--exact3" in sys.argv
    print("Independent recount of Theorem B2 (block layers on uniform public partitions).")
    print("Least layers with E_tau TV_tau <= 2^-kappa, i.e. E chi2 <= 2^(2 - 2 kappa).")
    print("Exact integer combinatorics; logs of exact integers only; every group raised by", SLACK, "bits.")
    if exact3_mode:
        print("Shapes with j = 3 enter with the exact factor of the radix pass (Lemma B10, pass3.out).")
    print()
    runs = [
        (4096, [(2, [2] * 12), (4, [4] * 6), (8, [8] * 4), (16, [16] * 3), (32, [32, 32, 4]), (64, [64, 64])]),
        (1024, [(4, [4] * 5), (16, [16, 16, 4])]),
    ]
    if "--big" in sys.argv:
        runs.append((16384, [(4, [4] * 7)]))
    if exact3_mode:
        runs = [(4096, [(4, [4] * 6), (8, [8] * 4)]), (1024, [(4, [4] * 5)])]
        if "--big" in sys.argv:
            runs.append((16384, [(4, [4] * 7)]))
    for M, shapes in runs:
        facts = Facts(2 * M + 64)
        print(f"M = {M}: log2 M! = {facts.lf[M]:.1f}")
        for B, digits in shapes:
            ex = None
            if exact3_mode:
                ex = exact3_factors(M, B, digits)
            bound(M, B, digits, facts, ex)
        print()


def exact3_factors(M, B, digits):
    """(f_lambda, b_lambda, c_B(lambda)) for the three shapes with j = 3, with
    b from pass3.py's closed forms (Lemma B10) and c_B exact by orbit counts."""
    import os

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import pass3

    # Exact c_B for j = 3 from orbit counts of H_B on 3-subsets and 3-tuples.
    c = pass3.young_factors_j3(M, B)
    b = pass3.pass_factors_j3(digits)
    f = pass3.dims_j3(M)
    return [(f[k], b[k], c[k]) for k in ("3", "21", "111")]


if __name__ == "__main__":
    main()
