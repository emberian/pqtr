#!/usr/bin/env python3
"""Parameter derivation for the QA-SD correlation generator over GF(3329) and GF(3329^2).

Defensive estimate only: it reproduces the designers' own cost model (ePrint 2023/845 section 6:
folding to a quotient group, Prange, low-weight parity checks, an information-set lower bound taken
over GF(2), decoding-one-out-of-many) and adds the two counts that ePrint 2026/2298 section 6.2-6.4
uses to rule out the 2025 small-field attacks (isolating evaluation points; correlation sample
count). It is not a substitute for the authors' estimator, which was not available here.

Convention: c blocks, t noisy positions per block (regular noise), group Z_2^n with N = 2^n slots.
The syndrome-decoding instance has length c*N, N parity checks, weight c*t.
"""
from math import comb, log2, lgamma, log, exp
import sys

Q = 3329


def lg_comb(n, k):
    if k < 0 or k > n:
        return float("-inf")
    return (lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1)) / log(2)


def folded_weight(m, ell, field):
    """Expected number of nonzero coefficients of a sum of `ell` random monomials among `m`
    positions over a field of size `field` (2023/845 section 6.1)."""
    return m * (field - 1) / field * (1 - (1 - field / (m * (field - 1))) ** ell)


def prange_bits(n, kc, w):
    # All w errors must fall in the n - kc redundancy positions.
    return lg_comb(n, w) - lg_comb(n - kc, w) + 2 * log2(max(n - kc, 2))


def lwpc_bits(n, kc, w):
    # Parity checks of minimal weight kc + 1 that avoid every error position (exact count).
    avoid = lg_comb(n - w, kc + 1) - lg_comb(n, kc + 1)
    if avoid == float("-inf"):
        return float("inf")
    return -avoid + log2(n - kc)


def unique(n, kc, w, field):
    """Expected number of weight-w solutions of a uniform syndrome is below one. Search attacks on
    a folded instance are only counted when this holds: otherwise a solution cannot be told from
    the ones a uniform instance has."""
    return lg_comb(n, w) + w * log2(field - 1) < (n - kc) * log2(field)


def stern_bits(n, kc, w):
    """Stern/Dumer with parameters (p, l), counted over GF(2) (a lower bound for larger fields)."""
    best = float("inf")
    for p in range(0, min(w, 40) + 1, 2):
        for l in range(0, min(n - kc, 200) + 1, 2):
            lists = lg_comb((kc + l) // 2, p // 2)
            succ = lg_comb(kc + l, p) + lg_comb(n - kc - l, w - p) - lg_comb(n, w)
            if succ == float("-inf"):
                continue
            work = log2(2 ** min(lists, 1000) * 2 + 2 ** min(2 * lists - l, 1000)) if lists < 500 else 2 * lists - l
            best = min(best, work - succ)
    return best


def bjmm_lb_bits(n, kc, w):
    """The lower bound printed in 2023/845 section 6.2 (after HOSS18), written for a general rate:
    iterations C(n,w) / (C(n-kc-p2, w-p1) C(kc+p2, p1)), each costing at least the list size
    C((kc+p2)/2, p1/8) plus Gaussian elimination, plus the w(n-kc-p2)/2^p2 term."""
    best = float("inf")
    r = n - kc
    for p2 in range(0, min(r // 2, 120) + 1, 4):
        for p1 in range(0, min(w, kc + p2, 80) + 1, 2):
            a = lg_comb(r - p2, w - p1)
            b = lg_comb(kc + p2, p1)
            if a == float("-inf") or b == float("-inf"):
                continue
            k1 = 2 * log2(max(r - p2, 2)) + log2(max(log2(max(r - p2, 2)), 1))
            k2 = lg_comb((kc + p2) // 2, p1 // 8)
            inner_a = max(k1, k2) + 1 - b
            inner_b = log2(max(w * (r - p2), 1)) - p2
            inner = max(inner_a, inner_b) + 1
            total = min(lg_comb(n, w), r) * 0 + lg_comb(n, w) - a + inner
            best = min(best, total)
    return best


def estimate(c, t, n_log, field):
    """Minimum over quotient sizes 2^j of the cheapest modelled attack. Returns (bits, detail)."""
    best = (float("inf"), None)
    for j in range(3, n_log + 1):
        kq = 2 ** j
        tp = folded_weight(kq, t, field)
        w = max(1, round(c * tp))
        n = c * kq
        kc = (c - 1) * kq
        doom = 0.5 * j
        costs = {"lwpc": lwpc_bits(n, kc, w)}
        if unique(n, kc, w, field):
            costs["prange"] = prange_bits(n, kc, w) - doom
            costs["stern_f2"] = stern_bits(n, kc, w) - doom
        name = min(costs, key=costs.get)
        if unique(n, kc, w, field):
            # Printed, not used: on the designers' own 128-bit points this re-implementation gives
            # 88 and 118, so it is not their bound.
            costs["uncal_bjmm_lb_f2"] = bjmm_lb_bits(n, kc, w) - doom
        if costs[name] < best[0]:
            best = (costs[name], (j, w, name, {k: round(v, 1) for k, v in costs.items()}))
    return best


def small_field(c, t, n_log, field):
    """Counts used in 2026/2298 section 6.2 and 6.4 against the interpolation and correlation attacks.
    isolating: expected number of evaluation points at which every public multiplier vanishes.
    need(s): evaluations needed to see the correlation of an s-term sub-polynomial, ((F-1)^2/F)^s.
    """
    iso = n_log - (c - 1) * log2(field)
    per_term = log2((field - 1) ** 2 / field)
    # Largest s whose sample requirement fits in the isolating points.
    s_max = 0
    while (s_max + 1) * per_term <= iso:
        s_max += 1
    # Complete lines of two points (one coordinate flipped), both isolating.
    lines2 = n_log - 1 + log2(n_log) - 2 * (c - 1) * log2(field)
    return iso, per_term, s_max, lines2


def main():
    print("# calibration against 2023/845 Table 1 (total weights 152 at c=2 and 64 at c=4, T=2^25, field 3)")
    for c, t_total in ((2, 152), (4, 64)):
        bits, det = estimate(c, t_total // c, 25, 3)
        print(f"c={c} t_total={t_total}: {bits:.1f} bits  fold=2^{det[0]} w'={det[1]} by {det[2]} {det[3]}")
    print("# calibration against 2026/2298 working points (64-bit field, |G|=2^30): (2,64) (3,32) (4,16)")
    for c, t in ((2, 64), (3, 32), (4, 16), (2, 128), (3, 64), (4, 64)):
        bits, det = estimate(c, t, 30, 2 ** 64)
        print(f"c={c} t={t}: {bits:.1f} bits  fold=2^{det[0]} w'={det[1]} by {det[2]} {det[3]}")
    print()
    for name, field in (("GF(3329)", Q), ("GF(3329^2)", Q * Q)):
        print(f"# {name}")
        print("c  t  logN  bits  binding(fold,w',attack)  log2(isolating)  bits/term  s_max  log2(lines2)")
        for c, t in ((2, 64), (2, 128), (3, 32), (3, 64), (4, 16), (4, 32), (5, 16), (6, 8), (8, 8)):
            for n_log in (13, 20, 24, 28):
                bits, det = estimate(c, t, n_log, field)
                iso, per, s_max, lines2 = small_field(c, t, n_log, field)
                print(f"{c}  {t:3d}  {n_log}   {bits:6.1f}  (2^{det[0]},{det[1]},{det[2]})  {iso:7.1f}  {per:5.1f}  {s_max}  {lines2:7.1f}")
        print()


if __name__ == "__main__":
    main()
