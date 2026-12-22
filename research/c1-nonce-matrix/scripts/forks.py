#!/usr/bin/env python3
"""What K identities released on one C1'' pool give an adversary. Crude estimates.

Each release k gives   z1^(k) = p1^(0) + sum_j u_j^(k) p1^(j) + c0^(k) s   over the integers
(no reduction modulo q happens: every term is far below q). Subtracting the first release
removes the wide p1^(0):

    sum_j du_j^(k) p1^(j) + dc^(k) s = dz1^(k),   k = 1 .. K-1,

K-1 ring equations in the d_bar + 1 short unknowns (p1^(1..d_bar), s), with public
coefficients du ~ sigma_u sqrt2 and dc ~ M. (The z0 side gives the same equations for
(p0, s'); modulo q they follow from the z1 side and the public W, b.)

  K - 1 >= d_bar + 1   square system: s by linear algebra (test
                       c1nm_d_bar_plus_two_releases_on_one_pool_give_s_by_linear_algebra)
  K - 1  = d_bar       solutions form a rank-1 module with a huge generator: rounding finds
                       the short one
  K - 1  < d_bar       unique-shortest-vector problem in the kernel lattice of the system,
                       rank r = d_bar + 2 - K over R, optionally extended with the RLWE
                       relations w_j = p0^(j) + a p1^(j) and b = beta - (a s + s')

The last case is estimated with the usual primal-uSVP rule (GSA, 2016 estimate):
    sqrt(beta) * sigma <= delta(beta)^(2 beta - n - 1) * Vol^(1/n).
This ignores ring structure, hybrid and dual attacks, and treats the hints as exact. It is a
first look, not a security claim. A proof for K >= 2 does not exist (REPORT.md section 5).
"""
from math import log, log2, pi, e, sqrt

D = 4096
QB = 61
M = 2.0 ** 11
SIGMA_E = 2 * sqrt(2) * 2.2247          # fresh part of an honest dealer's narrow perturbation
SIGMA_S = sqrt(34) * 4.0                # fresh part of s (f + 1 honest DKG dealers)
SIGMA_TILDE_P = 2.0 ** 36.39            # hint mask of a normal release (Q = 2^36)


def log2_delta(beta):
    return log2((pi * beta) ** (1.0 / beta) * beta / (2 * pi * e)) / (2 * (beta - 1))


def min_beta(n_fn, logvol_fn, sigma, m_max):
    """Smallest block size for which the uSVP condition holds, over the number m of extra
    q-ary coordinates."""
    best = None
    for m in range(0, m_max + 1, 256):
        n = n_fn(m)
        lv = logvol_fn(m) / n
        lo, hi = 50, n
        if log2(sqrt(hi) * sigma) > (2 * hi - n - 1) * log2_delta(hi) + lv:
            continue
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if log2(sqrt(mid) * sigma) <= (2 * mid - n - 1) * log2_delta(mid) + lv:
                hi = mid
            else:
                lo = mid
        if best is None or hi < best[0]:
            best = (hi, m)
    return best


def plain_rlwe(sigma):
    """One RLWE instance at the profile's (d, q): the cost of ignoring the forks."""
    return min_beta(lambda m: D + m, lambda m: m * QB, sigma, D)


def fork_lattice(d_bar, k_forks, sigma_u):
    eqs = k_forks - 1
    r = d_bar + 1 - eqs
    if r <= 0:
        return None
    # one integer row of a ring equation has norm rho; the kernel lattice of (K-1) d such rows
    # has volume at most rho^((K-1) d)
    rho = sqrt(D * (2 * d_bar * sigma_u ** 2 + 2 * M * M / 3))
    # scale the s block by sigma_E / sigma_S so that the secret is isotropic at sigma_E
    base_logvol = eqs * D * log2(rho) + D * log2(SIGMA_E / SIGMA_S)
    return min_beta(lambda m: r * D + m, lambda m: base_logvol + m * QB, SIGMA_E, (d_bar + 1) * D)


def budget_equivalent(d_bar, sigma_u):
    """How many normal releases leak as much about s as one fork pair, if P du were a fresh
    Gaussian mask (it is not): sigma~_p^2 / (sigma_E^2 sigma_u^2 d d_bar)."""
    return SIGMA_TILDE_P ** 2 / (SIGMA_E ** 2 * sigma_u ** 2 * D * d_bar)


if __name__ == "__main__":
    p0 = plain_rlwe(SIGMA_E)
    print(f"plain RLWE on one column of W1 (sigma = {SIGMA_E:.2f}): beta = {p0[0]}, core-SVP 2^{0.292 * p0[0]:.0f}")
    ps = plain_rlwe(SIGMA_S)
    print(f"plain RLWE on b (sigma = {SIGMA_S:.1f}): beta = {ps[0]}, core-SVP 2^{0.292 * ps[0]:.0f}")
    for name, d_bar, sigma_u in (("G5", 5, 3_280_145.3), ("G6", 6, 888_970.7), ("G10", 10, 550_436.7),
                                 ("48 columns", 48, 2.0 ** 27.2)):
        print(f"\n{name}: d_bar = {d_bar}, log2 sigma_u = {log2(sigma_u):.2f}; one fork pair ~ "
              f"2^{log2(budget_equivalent(d_bar, sigma_u)):.1f} normal releases of hint budget")
        print(f"   {'K':>3s} {'rank r':>6s} {'beta':>7s} {'core-SVP':>9s}  note")
        ks = list(range(2, d_bar + 3)) if d_bar <= 10 else [2, 8, 16, 24, 32, 34, 40, 44, 46, 47, 48, 49, 50]
        for k in ks:
            r = d_bar + 2 - k
            if r <= 0:
                print(f"   {k:3d} {r:6d} {'-':>7s} {'-':>9s}  linear algebra over R_q")
                continue
            if r == 1:
                print(f"   {k:3d} {r:6d} {'-':>7s} {'-':>9s}  rank-1 module: rounding")
                continue
            got = fork_lattice(d_bar, k, sigma_u)
            if got is None:
                print(f"   {k:3d} {r:6d} {'> dim':>7s}")
                continue
            beta, m = got
            note = "no easier than plain RLWE" if beta >= p0[0] else ("BELOW 128 bits" if 0.292 * beta < 128 else "easier than plain RLWE")
            print(f"   {k:3d} {r:6d} {beta:7d} {'2^%.0f' % (0.292 * beta):>9s}  {note} (m = {m})")
