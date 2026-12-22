#!/usr/bin/env python3
"""Widths of the small-committee profiles P-R4096-N4 (n = 4, f = 1) and P-R4096-N7 (n = 7, f = 2).

    python3 -I small_profiles.py > out/small_profiles.txt

Standard library only. The functions below are those of crates/pqtr-c1/src/params.rs, with the
same operations in the same order (`eta_zn`, `C1Params::b_hint`, `C1Params::hint_rlwe_sigma0`,
`C1Params::post_proof_width`), so the width printed is the one the Rust test
`c1v2_theorem_conditions_hold_at_the_profiles` checks.

What is fixed and what is derived (params.md section 7.6):
  fixed as in P-R4096: d = 4096, q = 2^61 - 139263, beta = 2^49 (M = 2048), the release budget
    Q = 2^36, sigma'_s = 4 (sigma_s,deal = 4 sqrt(2.5)), sigma'_p' = 2^32 (sigma_p',deal =
    2^32 sqrt(2.5)), sigma_r = 1, nu_u1, nu_u2, nu_v = 33, 5, 56, gamma_dec = gamma_key = 12.6;
  derived: min_honest_dkg_dealers = n - 2f (2 and 3), max_f = f, and sigma_p,deal, the least
    width at six significant digits for which (C4) holds with these widths and that many honest
    DKG dealers. With fewer honest DKG dealers the trapdoor secret is narrower (sigma_s,hon =
    sqrt(n - 2f) sigma'_s), so (C4) leaves less room for the hint term and the masks are wider
    than at n = 100.
The conditions (C1) to (C3) are printed as the test checks them.
"""
import math

Q61 = 0x1FFF_FFFF_FFFD_E001
D = 4096
BETA_BITS = 49
LOG2_RELEASES = 36
SIGMA_S_DEAL = 6.324_555_320_336_759
SIGMA_PP_DEAL = 6_790_939_566.0
NTRU_GS_BOUND = 1.24


def eta_zn(n):
    ln = math.log(2.0 * n) + 128.0 * math.log(2.0)
    return math.sqrt(ln / math.pi) / math.sqrt(2.0 * math.pi)


def m_decomp():
    return -((-(Q61 - 1)) // (2 << BETA_BITS))


def b_hint():
    q_rel = 2.0 ** LOG2_RELEASES
    target = 128.0 * math.log(2.0) + math.log(float(D))
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        if q_rel * (mid - math.log1p(mid)) < target:
            lo = mid
        else:
            hi = mid
    m = float(2 * m_decomp() + 1)
    return q_rel * D * m * m / 12.0 * (1.0 + hi)


def post(sigma_deal):
    return sigma_deal / math.sqrt(2.5)


def sigma0(sigma_p_deal, honest):
    s, p, pp = post(SIGMA_S_DEAL), post(sigma_p_deal), post(SIGMA_PP_DEAL)
    inv = 2.0 * (1.0 / (honest * s * s) + b_hint() / (p * p - pp * pp))
    return 1.0 / math.sqrt(inv)


def least_width(honest):
    """The least sigma_p,deal with six significant digits (like 142,401,000,000) that meets (C4)."""
    need = math.sqrt(2.0) * eta_zn(D)
    lo, hi = 1e9, 1e14
    for _ in range(300):
        mid = 0.5 * (lo + hi)
        if sigma0(mid, honest) >= need:
            hi = mid
        else:
            lo = mid
    e = 10 ** (math.floor(math.log10(hi)) - 5)
    w = math.ceil(hi / e) * e
    assert sigma0(w, honest) >= need and sigma0(w * 0.995, honest) < need
    return w, hi


def main():
    need = math.sqrt(2.0) * eta_zn(D)
    print(f"d = {D}, q = {Q61} = 2^{math.log2(Q61):.6f}, M = {m_decomp()}, Q = 2^{LOG2_RELEASES}")
    print(f"B_hint = 2^{math.log2(b_hint()):.4f}; (C4) needs sigma_0 >= sqrt(2) eta(Z^4096) = {need:.6f}")
    for name, n, f in (("P-R4096-N4", 4, 1), ("P-R4096-N7", 7, 2), ("P-R4096 (check)", 100, 33)):
        honest = n - 2 * f
        w, exact = least_width(honest)
        s, p, pp = post(SIGMA_S_DEAL), post(w), post(SIGMA_PP_DEAL)
        tilde = math.sqrt(p * p - pp * pp)
        c1 = min(s, p) >= math.sqrt(2) * eta_zn(2 * D) and pp >= math.sqrt(2) * eta_zn(D)
        c2 = pp / (math.sqrt(Q61) * eta_zn(2 * D))
        c3 = tilde * pp / p
        print(f"== {name}: n = {n}, f = {f}, honest DKG dealers n - 2f = {honest}")
        print(f"   sigma_p,deal = {w:,.0f} = 2^{math.log2(w):.4f} (exact least {exact:,.0f}); sigma'_p = 2^{math.log2(p):.4f}; sigma~_p = 2^{math.log2(tilde):.4f}")
        print(f"   (C4) sigma_0 = {sigma0(w, honest):.6f}; at 0.995 times the width {sigma0(0.995 * w, honest):.6f}")
        print(f"   (C1) {c1}; (C2) sigma'_p' allows a trapdoor up to {c2:.4f} sqrt(q) (needs >= {NTRU_GS_BOUND}); (C3) 2^{math.log2(c3):.2f} >= eta(Z^4096) = {eta_zn(D):.3f}")
        print(f"   sigma_s,hon = sqrt({honest}) * 4 = {math.sqrt(honest) * 4:.3f}")


if __name__ == "__main__":
    main()
