#!/usr/bin/env python3
"""Constants of the two V3S lemmas of docs/c1/v2/theorem.md at 384 rows.
Run from the repository root:  python3 -I docs/c1/v2/scripts/detection.py > docs/c1/v2/scripts/detection.out
(standard library only; it loads crates/pqtr-tske/research/lemma.py, which evaluates the
function PHI of the detection lemma and certifies its supremum by subdivision).

Lemma D (detection). R has `rows` independent rows of independent entries, 0 with probability
1/2 and +1, -1 with probability 1/4 each. For x in Z^M with centred entries, any y, and b > 0
with ||x|| >= b and q >= 40 b:   Pr_R[ ||R x + y mod q||^2 <= rho b^2 ] <= 2^-lambda.
This script finds the largest rho for (rows, lambda) and prints the slack the V3S check of
crates/pqtr-c1/src/v3s.rs proves with it.

Lemma R (spectral bound). s_1(R^T R) <= B_R except with probability 2^-128, with
B_R = min over delta of (M/2) r / (1 - delta)^2,  (M/2)(r - 1 - ln r) = 128 ln 2 + rows ln(1 + 2/delta).
"""
import importlib.util, os, sys
from math import log, sqrt, floor

HERE = os.path.dirname(os.path.abspath(__file__))
LEMMA = os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "crates", "pqtr-tske", "research", "lemma.py"))
spec = importlib.util.spec_from_file_location("lemma", LEMMA)
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)

ROWS = 384
Q_OVER_B = 40.0

def best_rho(rows, bits):
    best = (0.0, None, None)
    for i in range(105):
        u = round(0.8 + 0.05 * i, 2)
        p = L.phi_bound(u) + L.eps_q(u, Q_OVER_B)
        rho = (-bits * L.LN2 - rows * log(p)) / u
        if rho > best[0]:
            best = (rho, u, p)
    return floor(best[0] * 100) / 100, best[1], best[2]

def b_r(rows, dim, bits=128):
    half, best = dim / 2.0, None
    for i in range(10, 121):
        delta = i / 1000.0
        tau = bits * log(2) + rows * log(1 + 2 / delta)
        lo, hi = 1.0, 1e9
        for _ in range(200):
            mid = (lo + hi) / 2
            if half * (mid - 1 - log(mid)) < tau:
                lo = mid
            else:
                hi = mid
        v = half * hi / (1 - delta) ** 2
        if best is None or v < best[0]:
            best = (v, delta, hi)
    return best

def norm_bound(rows, dim):
    """B' of v3s.rs in units of sigma_deal."""
    return 1.6 * sqrt(rows * (dim / 2 + 4 * b_r(rows, dim)[0]))

def main():
    print("== Lemma R: B_R >= s_1(R^T R) except with probability 2^-128 ==")
    for dim in (8192, 4096, 512, 256):
        v, delta, r = b_r(ROWS, dim)
        gauss = (sqrt(dim) + sqrt(ROWS) + 13.32) ** 2 / 2
        print(f"rows {ROWS} dim {dim}: B_R = {v:.1f} (delta = {delta:.3f}, r = {r:.4f}); "
              f"the Gaussian-matrix formula used before gave {gauss:.1f}")
    print("\n== Lemma D at 384 rows, q >= 40 b ==")
    rho = {}
    for bits in (128, 192):
        r, u, p = best_rho(ROWS, bits)
        rho[bits] = r
        print(f"lambda = {bits}: rho = {r:.2f} (u = {u}, PHI + eps = {p:.6f}); "
              f"proved norm over typical projection: sqrt(rows/2/rho) = {sqrt(ROWS / 2 / r):.4f}")
    print("\n== what the V3S check proves: ||x|| < B'/sqrt(rho), in units of sigma_deal sqrt(dim) ==")
    for dim, name in ((8192, "(s', s) and (p0, p1)"), (4096, "p3")):
        bp = norm_bound(ROWS, dim)
        for bits in (128, 192):
            print(f"dim {dim} {name}: B' = {bp:.1f} sigma_deal; lambda = {bits}: "
                  f"slack {bp / sqrt(rho[bits]) / sqrt(dim):.3f}; proved norm {bp / sqrt(rho[bits]):.1f} sigma_deal; "
                  f"modulus condition q >= {40 * bp / sqrt(rho[bits]):.0f} sigma_deal")
    print("\n== the modulus condition for the profiles of params.rs (lambda = 192) ==")
    profiles = (("P-R4096", 2 ** 61 - 139263, 6.324555320336759, 142396757250.0, 6790939566.0),
                ("P-R4096-N2000", 2 ** 62 - 65535, 6.324555320336759, 19934814683.0, 9603838836.0),
                ("P-R4096-N4", 2 ** 61 - 139263, 6.324555320336759, 226279000000.0, 6790939566.0),
                ("P-R4096-N7", 2 ** 61 - 139263, 6.324555320336759, 182306000000.0, 6790939566.0))
    for name, q, ss, sp, spp in profiles:
        for label, dim, sigma in (("(s', s)", 8192, ss), ("(p0, p1)", 8192, sp), ("p3", 4096, spp)):
            b = norm_bound(ROWS, dim) / sqrt(rho[192]) * sigma
            print(f"{name} {label}: proved norm b = 2^{log(b, 2):.2f}; q / b = 2^{log(q / b, 2):.2f} (needs >= 40 = 2^5.32); "
                  f"eps_q(u = 2.3) at this ratio = {L.eps_q(2.3, min(q / b, 1e6)):.1e}")
    print("\n== honest dealer: Pr[own proof fails] (Lemma L step 3) ==")
    # ||R x + y||^2 has the upper tail of (||x||^2/2 + sigma_y^2) chi^2_rows, and ||x||^2 that of
    # sigma^2 chi^2_dim. Split at ||x||^2 = C sigma^2 dim.
    C = 1.33
    for dim in (8192, 4096):
        B = b_r(ROWS, dim)[0]
        c2 = norm_bound(ROWS, dim) ** 2 / (ROWS * (C * dim / 2 + 4 * B))
        ln_retry = (ROWS / 2) * (1 - c2 + log(c2))
        ln_long = (dim / 2) * (1 - C + log(C))
        print(f"dim {dim}: Pr[||x||^2 > {C} sigma^2 dim] <= 2^{ln_long / log(2):.1f}; below that, "
              f"B'^2 = {c2:.3f} x rows x ({C} dim/2 + 4 B_R) and Pr[retry] <= 2^{ln_retry / log(2):.1f}")

if __name__ == "__main__":
    main()
