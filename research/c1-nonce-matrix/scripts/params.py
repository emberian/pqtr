#!/usr/bin/env python3
"""C1'' parameters over the C1 v2 ring (rank 1, d = 4096, q ~ 2^61).

Derives, for each choice of trapdoor that the *proof* plants in the nonce matrix W1:
  - the number of narrow perturbation pairs a pool must deal (d_bar),
  - the width sigma_u of the random-oracle vector u,
  - the width the wide perturbation must have: for the Hint-MLWE step on W1, and to absorb
    the error of an approximate trapdoor,
  - whether that exceeds the width C1 v2 already deals (if not, q does not move),
  - bytes per validator per pool and per release, against C1 v2.

All widths are standard deviations. Formulas and where they come from:
  eta(n)              smoothing parameter of Z^n at eps = 2^-128, in sigma units
                      (docs/c1/v2/scripts/v2.py uses the same function)
  sigma~_p            v2 condition C4 (docs/c1/v2/theorem.md, docs/c1/v2/params.md par. 1)
  gadget widths       Micciancio-Peikert 2011/501 Thm 4.1: Gram-Schmidt norm of the gadget
                      basis <= sqrt(b^2+1) for any modulus
  s1(T)               1.1 sigma_td (sqrt(2 m phi) + sqrt(m k phi) + 4.7), Ringtail 2024/1113
                      Remark 1 quoting Bert et al.
  sigma_u             > sqrt((sigma_g^2+1) s1(T)^2 + eta^2), Ringtail Thm 2.8
  approximate gadget  Chen-Genise-Mukherjee 2019/1029 Thm B.2: dropping the l low gadget
                      entries leaves an error of width sigma_g sqrt((b^2l-1)/(b^2-1))
  Hint-MLWE           1/sigma^2 = 2 (1/sigma_1^2 + B/sigma_2^2), sigma >= sqrt2 eta
                      (KLSS23 2023/623 Thm 1; spectral B as in ENP24 2024/959 Thm 1)
"""
from math import log, log2, sqrt, pi, ceil, exp

EPS = 2.0 ** -128


def eta(n):
    return sqrt(log(2 * n * (1 + 1 / EPS)) / pi) / sqrt(2 * pi)


# ---- the v2 profile these numbers sit on (crates/pqtr-c1/src/params.rs P_R4096) ----
D = 4096
QB = 61
Q = 2.0 ** 61 - 139263
MBITS = 11
M = 2.0 ** MBITS
BETA = 2.0 ** 49
N, F = 100, 33
DEALERS = 2 * F + 1                      # Prep committee; a pool needs f + 1 of them qualified
V3S_ROWS = 384
SIG_BYTES = 3309  # ML-DSA-65
GAMMA_DEC = 20.6
SIGMA_R = 1.0
KAPPA = 128


def sigma_tilde_p(qlog):
    """Fresh width the wide perturbation needs for the Hint-RLWE step on b (v2 C4)."""
    b_hint = 2.0 ** qlog * D * (2 * M + 1) ** 2 / 12
    s0 = sqrt(2) * eta(D)
    s_hon = sqrt(F + 1) * 4.0
    return sqrt(2 * b_hint / (1 / s0 ** 2 - 2 / s_hon ** 2))


SIGMA0 = sqrt(2) * eta(D)               # LWE width the reductions end in (3.147)
SIGMA_X = 1.17 * sqrt(Q) * eta(2 * D)    # public identity component (NTRU trapdoor on h_id)
SIGMA_E_POST = 2 * SIGMA0                # narrow perturbation after the V3S leak
SIGMA_E_DEAL = sqrt(2.5) * SIGMA_E_POST  # what a dealer samples
REHASH = 0.05                            # probability that a draw of u is over the cap


def gamma_tail(k, x):
    """P[Gamma(k, 1) > x] for integer k."""
    term, acc = exp(-x), 0.0
    for i in range(k):
        acc += term
        term *= x / (i + 1)
    return acc


def tau_joint(d_bar):
    """Cap on max_zeta sum_j |u_j(zeta)|^2 / (d sigma_u^2), enforced by re-hashing. Each term
    is Gamma(d_bar, 1); the cap is the point where one of the d/2 conjugate pairs exceeds it
    with probability REHASH."""
    lo, hi = float(d_bar), 200.0
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if D / 2 * gamma_tail(d_bar, mid) > REHASH:
            lo = mid
        else:
            hi = mid
    return hi


def hint_floor(sigma_u, tau):
    """Smallest fresh wide width for which (W1, hint p + P u) reduces to RLWE at width SIGMA0
    (ENP24 Thm 1 with the one matrix hint M = [M(u_1) | .. | M(u_dbar)] on the narrow secrets):
    B = s1(M M^T) = max_zeta sum_j |u_j(zeta)|^2 <= tau d sigma_u^2."""
    b_u = tau * D * sigma_u ** 2
    return sqrt(2 * b_u / (1 / SIGMA0 ** 2 - 2 / SIGMA_E_POST ** 2))


def gadget(b_bits, k, l):
    """Exact (l = 0) or approximate gadget trapdoor for a 1 x (2 + k - l) matrix over R_q:
    D' = [d1 | d2 | F - [d1 | d2] T], F = (b^l, .., b^(k-1)), T in R^(2 x (k-l)).
    A preimage u of a target y satisfies D' u = y + e; the error e (width sigma_err) is added
    to the simulated z0, i.e. it is part of the wide mask (REPORT.md section 3)."""
    b = 2.0 ** b_bits
    assert b ** k >= Q, (b_bits, k)
    cols = k - l
    d_bar = 2 + cols
    sigma_g = sqrt(b * b + 1) * eta(D * k)
    s1_t = 1.1 * SIGMA0 * (sqrt(2 * D) + sqrt(cols * D) + 4.7)
    sigma_u = sqrt((sigma_g ** 2 + 1) * s1_t ** 2 + eta(D * d_bar) ** 2)
    sigma_err = sigma_g * sqrt((b ** (2 * l) - 1) / (b * b - 1)) if l else 0.0
    return dict(name=f"gadget b=2^{b_bits:g} k={k} l={l}", d_bar=d_bar, sigma_u=sigma_u, sigma_err=sigma_err,
                assumption="RLWE")


def ntru_type(d_bar, sigma_err=0.0):
    """A basis of {(e, u) : e + D' u = 0 mod q}, D' in R_q^(1 x d_bar), with Gram-Schmidt norms
    1.17 times the balanced value (Falcon's quality), skewed so that the e block has width
    sigma_err. d_bar = 1 with sigma_err > 0 is ring NTRU with unbalanced secrets; d_bar >= 2 is
    a module-NTRU trapdoor. sigma_err = 0: exact trapdoor of Lambda^perp(D'), d_bar >= 2.
    None of these was built or estimated in this lane."""
    c = 1.17 * eta((1 + d_bar) * D)
    if sigma_err:
        sigma_u = (c ** (1 + d_bar) * Q / sigma_err) ** (1.0 / d_bar)
        name = f"NTRU-type, approximate, d_bar={d_bar}"
    else:
        sigma_u = c * Q ** (1.0 / d_bar)
        name = f"NTRU-type, exact, d_bar={d_bar}"
    return dict(name=name, d_bar=d_bar, sigma_u=sigma_u, sigma_err=sigma_err,
                assumption="NTRU / module-NTRU, unbalanced (not vetted)")


# ---- bytes ----
E = D * QB // 8                # one ring element


def opening_bytes(dim):
    depth = (N - 1).bit_length()
    return ((dim + V3S_ROWS) * QB + 7) // 8 + 32 + 32 * depth


def proof_bytes():
    return 32 + (V3S_ROWS * (F + 1) * QB + 7) // 8


def dealing_bytes(block_dims):
    """Per validator per pool: every dealer's broadcast header plus its envelope to this validator."""
    env = sum(opening_bytes(dim) for dim in block_dims) + 16 + 32 + 32 * (N - 1).bit_length() + 40
    hdr = len(block_dims) * proof_bytes() + 64 + SIG_BYTES
    return DEALERS * env, DEALERS * hdr


def narrow_blocks(d_bar, cap_pairs):
    """Dimensions of the narrow V3S blocks: one block, or blocks of at most cap_pairs pairs."""
    if not cap_pairs:
        return [2 * D * d_bar]
    out, left = [], d_bar
    while left:
        take = min(left, cap_pairs)
        out.append(2 * D * take)
        left -= take
    return out


def noise(l2_p, extra_l2=0.0, c1=True):
    """Decryption noise at tail 2^-KAPPA (docs/c1/v2/scripts/v2.py), plus a public offset term."""
    p = SIGMA_R * sqrt(2) * l2_p
    c = SIGMA_R * (BETA / sqrt(12)) * sqrt(D) if c1 else 0.0
    x = SIGMA_R * extra_l2
    return sqrt(p * p + c * c + x * x) * sqrt(2 * log(2.0 ** KAPPA * D))


VARIANTS = [
    lambda: gadget(8, 8, 0), lambda: gadget(6, 11, 0), lambda: gadget(12.2, 5, 0),
    lambda: gadget(9, 7, 3), lambda: gadget(13, 5, 2), lambda: gadget(11, 6, 3), lambda: gadget(15.25, 4, 2),
    lambda: ntru_type(2), lambda: ntru_type(3), lambda: ntru_type(1, 2.0 ** 34.4), lambda: ntru_type(2, 2.0 ** 34.4),
    lambda: dict(name="Ringtail 128-bit row carried over (48 cols)", d_bar=48, sigma_u=2.0 ** 27.2, sigma_err=0.0,
                 assumption="RLWE"),
]


def report(qlog, sigma_p_deal):
    st = sigma_tilde_p(qlog)
    post = sigma_p_deal / sqrt(2.5)
    print(f"\n== release budget Q = 2^{qlog}: v2 needs sigma~_p = 2^{log2(st):.2f}; "
          f"v2 deals 2^{log2(sigma_p_deal):.2f}, fresh after V3S 2^{log2(post):.2f}")
    l2_worst = (F * GAMMA_DEC + sqrt(F + 1)) * sigma_p_deal * sqrt(D)
    base_noise = noise(l2_worst)
    print(f"   v2 decryption noise, worst-case dealers: 2^{log2(base_noise):.2f} (q/4 = 2^{QB - 2})")
    print(f"   {'trapdoor in W1 (proof only)':44s} {'d_bar':>5s} {'tau':>5s} {'lg su':>6s} {'lg err':>6s} {'floor':>6s} "
          f"{'need':>6s} {'+mask':>6s} {'noise':>6s} {'narrow/wide':>11s}")
    rows = []
    for mk in VARIANTS:
        v = mk()
        tau = tau_joint(v["d_bar"])
        floor = hint_floor(v["sigma_u"], tau)
        # the fresh wide part must (a) flood P u in the Hint-MLWE step on W1 and
        # (b) split as sigma~_p (hint mask for b) convolved with the preimage error
        need = max(floor, sqrt(st ** 2 + v["sigma_err"] ** 2))
        grow = max(0.0, log2(need) - log2(post))
        scale = 2.0 ** grow
        # worst case, by Cauchy-Schwarz in every embedding: ||P u|| <= ||P||_F sqrt(tau d) sigma_u, with the
        # whole V3S-bounded block norm of every malicious dealer in one half and lined up
        narrow_l2 = (F * GAMMA_DEC + sqrt(F + 1)) * SIGMA_E_DEAL * sqrt(2 * D * v["d_bar"]) * sqrt(tau * D) \
            * v["sigma_u"]
        nz = noise(scale * l2_worst + narrow_l2)   # lined up with the wide part
        v["tau"] = tau
        print(f"   {v['name']:44s} {v['d_bar']:5d} {tau:5.1f} {log2(v['sigma_u']):6.2f} "
              f"{(log2(v['sigma_err']) if v['sigma_err'] else 0):6.2f} {log2(floor):6.2f} {log2(need):6.2f} "
              f"{grow:+6.2f} {log2(nz):6.2f} {log2(narrow_l2 / l2_worst):11.2f}")
        v["mask_scale"] = scale
        rows.append(v)
    return rows


def sizes(rows):
    print(f"\n== bytes per validator, n = {N}, f = {F}, {DEALERS} dealers per pool, explicit shares")
    env, hdr = dealing_bytes([2 * D, D])
    v2_total = env + hdr
    print(f"   ring element {E} B; V3S proof per block {proof_bytes()} B")
    print(f"   {'scheme':50s} {'envelopes':>10s} {'1 proof':>10s} {'x v2':>5s} {'as built':>10s} {'x v2':>5s} "
          f"{'W at deal':>9s} {'hot path':>8s} {'msgs':>4s}")
    print(f"   {'C1 v2 (p0,p1 | p3), omega then zeta':50s} {env:10d} {v2_total:10d} {1.0:5.2f} {v2_total:10d} {1.0:5.2f} "
          f"{0:9d} {3 * E + 2 * SIG_BYTES:8d} {2:4d}")
    for v in rows:
        e1, h1 = dealing_bytes([2 * D] + narrow_blocks(v["d_bar"], 0))
        e2, h2 = dealing_bytes([2 * D] + narrow_blocks(v["d_bar"], 2))
        w = (1 + v["d_bar"]) * E + SIG_BYTES
        print(f"   {'C1″ ' + v['name']:50s} {e1:10d} {e1 + h1:10d} {(e1 + h1) / v2_total:5.2f} {e2 + h2:10d} "
              f"{(e2 + h2) / v2_total:5.2f} {w:9d} {E + SIG_BYTES:8d} {1:4d}")
    print("   '1 proof': the narrow pairs in one V3S block. 'as built': blocks of two pairs, the most the v2")
    print("   challenge matrix supports at d = 4096 (16,384 coordinates), one proof of 99.6 kB each.")
    print("\n== per pool, received by one validator, everything counted (MiB); 'as built' dealing")
    rel_v2 = N * (3 * E + 2 * SIG_BYTES)
    print(f"   {'scheme':50s} {'dealing':>8s} {'W shares':>9s} {'W/dealer':>9s} {'release':>8s} {'total':>7s} {'x v2':>5s} "
          f"{'total*':>7s} {'x v2':>5s}")
    mib = 1024.0 * 1024.0
    print(f"   {'C1 v2':50s} {v2_total / mib:8.2f} {0:9.2f} {0:9.2f} {rel_v2 / mib:8.2f} {(v2_total + rel_v2) / mib:7.2f} "
          f"{1.0:5.2f} {(v2_total + rel_v2) / mib:7.2f} {1.0:5.2f}")
    for v in rows:
        e2, h2 = dealing_bytes([2 * D] + narrow_blocks(v["d_bar"], 2))
        w_shares = N * ((1 + v["d_bar"]) * E + SIG_BYTES)
        w_dealer = DEALERS * ((1 + v["d_bar"]) * E + (F + 1) * 24)
        rel = N * (E + SIG_BYTES)
        t1, t2 = e2 + h2 + w_shares + rel, e2 + h2 + w_dealer + rel
        print(f"   {'C1″ ' + v['name']:50s} {(e2 + h2) / mib:8.2f} {w_shares / mib:9.2f} {w_dealer / mib:9.2f} {rel / mib:8.2f} "
              f"{t1 / mib:7.2f} {t1 / (v2_total + rel_v2):5.2f} {t2 / mib:7.2f} {t2 / (v2_total + rel_v2):5.2f}")
    print("   'W shares': every validator broadcasts its share of the 1 + d_bar syndromes (built and measured).")
    print("   'W/dealer' and total*: each dealer publishes its own syndromes with a fingerprint polynomial (not built).")


def ciphertext():
    print("\n== ciphertext header (u0, u1, u2, v[0..256]); z3 is the public x_id in C1″")
    for name, nu2 in (("C1 v2, nu_u2 = 5 (z3 dealt, worst-case 2^46.6)", 5), ("C1″, nu_u2 = 13 (z3 = x_id, no dealer slack)", 13)):
        bits = D * QB + D * (QB - 33) + D * (QB - nu2) + 256 * (QB - 56)
        z3_l2 = SIGMA_X * sqrt(D)
        drop = 2.0 ** (nu2 - 1) / sqrt(3) * z3_l2 * sqrt(2 * log(2.0 ** KAPPA * D))
        print(f"   {name:52s} {bits // 8:6d} B   (rounding term at honest x_id: 2^{log2(drop):.1f})")


if __name__ == "__main__":
    print(f"eta(Z^d) = {eta(D):.3f}  sigma0 = {SIGMA0:.3f}  sigma_x = 2^{log2(SIGMA_X):.2f}  "
          f"sigma_E post/deal = {SIGMA_E_POST:.2f}/{SIGMA_E_DEAL:.2f}  re-hash probability {REHASH}")
    print("joint spectral cap tau(d_bar): " + ", ".join(f"{k}: {tau_joint(k):.1f}" for k in (1, 2, 3, 4, 5, 6, 10, 48)))
    print(f"Hint floor / sigma_u at d_bar = 5: 2^{log2(hint_floor(1.0, tau_joint(5))):.2f} with the cap")
    print("grinding: the best of 2^g candidate identities has |c0(zeta)|^2 about g ln 2 times the mean at a chosen "
          "embedding: " + ", ".join(f"g={g}: x{g * log(2):.1f} (mask +{0.5 * log2(g * log(2)):.2f} bits, "
                                    f"or budget -{log2(g * log(2)):.1f} bits)" for g in (32, 48, 64)))
    report(40, 2.0 ** 39.05)
    rows = report(36, 142_396_757_250.0)
    sizes(rows)
    ciphertext()
    print("\n== constants for src/lib.rs (Q = 2^36 profile)")
    for v in rows:
        print(f"   {v['name']:44s} d_bar={v['d_bar']:2d} tau={v['tau']:.2f} sigma_u={v['sigma_u']!r} mask_scale={v['mask_scale']!r}")
    print(f"   sigma_x={SIGMA_X!r} sigma_e_deal={SIGMA_E_DEAL!r}")
