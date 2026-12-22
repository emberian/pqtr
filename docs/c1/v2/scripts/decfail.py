#!/usr/bin/env python3
"""Decryption failure of C1 v2: a Chernoff bound on the laws the code samples from.

    python3 decfail.py                         both profiles at the slack of params.rs
    python3 decfail.py --slack 15.6            another slack (gamma_key = gamma_dec = the value)
    python3 decfail.py --check-params ../../../../crates/pqtr-c1/src/params.rs
                                               stop unless the constants below equal the code's
    python3 decfail.py --table                 also print the sampler law at sigma_r
    python3 decfail.py --selftest              check the noise identity on random small instances

Standard library only. The sampler table, its moments and the conditional means of the rounding
terms are computed in exact integer or rational arithmetic; the final exponents in double
precision.

THE NOISE.  Fix a key z = (z_full0, z1, c0, z3) with F_id z = t (centred representatives) and
encrypt as crates/pqtr-c1/src/ibe.rs does (sample_enc_randomness, kem_encrypt). Decapsulation
(kem_decaps_raw with rounding_bias) returns Encode(seed)_i + N_i mod q on message coefficient i,
and the coefficient decodes correctly whenever |N_i| < tau := (q - 1)/4, where

    N_i = (r*z_full0)_i + e'_i - (e0*z1)_i - (e1*c0)_i - (e2*z3)_i          (sampler part)
          + dv_i - ((d1 - 1/2)*c0)_i - ((d2 - 1/2)*z3)_i + fl_i             (rounding part)

    * is the product in Z[X]/(X^d + 1): coefficient i of x*y is sum_j (+-) x_j y_(i-j mod d),
      a linear form in the coordinates of x whose coefficients are those of y up to sign;
    r, e0, e1, e2, e' have 5 d independent coordinates with the law of the table sampler of
      gauss.rs at sigma_r (support |x| <= 15 at sigma_r = 1), given uniform sampler input;
    d1 = lift(drop(U1)) - U1 for U1 = b r + e1, d2 likewise for U2 = h_id r + e2, and dv for
      V = t r + e' + Encode; each coordinate lies in {-2^(nu-1) + 1, ..., 2^(nu-1)}
      (`ModCtx::bit_drop`, including the top bin that wraps to 0);
    fl_i in {0, -1/2} is the rounding of the bias correction to an integer.
`--selftest` checks this identity on random instances at degree 32 with the real moduli.

THE KEYS.  K(gamma) is the set of keys with ||z||_2 <= B_z, |c0|_inf <= M and ||z3||_2 <= B_3,
where B_z = `Setup::b_z()` and B_3 = (f gamma + 1.5 sqrt(f + 1)) sigma_p'_deal sqrt(d) is its
term `l_p3`. KeyValid checks the first inequality only. The other two hold for the key the
protocol combines: c0 = Decomp_0 has |c0|_inf <= M, and z3 is the sum of the dealt p3.

STATEMENT.  For every key of K(gamma) that is independent of the sampler input of the
encryption, Pr[some message coefficient has |N_i| >= tau] is at most 2^-x with x as printed:

(A) with no further assumption;
(B) under hypothesis (H): (U1, U2, V) is uniform on Z_q^(2d + 256) and independent of
    (r, e0, e1, e2, e'). (H) is exact for U1 and U2 if b and h_id are uniform and independent of
    the key and r is a unit; in the scheme the key depends on them through F_id z = t, so (H) is
    a hypothesis and (A) is the proved bound.

PROOF OF (A).
1. v-subgaussian means E exp(t X) <= exp(v t^2 / 2) for all real t. The sampler law is
   symmetric, and the comparison of moments m_2k <= v^k (2k - 1)!! for all k, done exactly in
   `subgaussian_proxy`, gives its proxy v (1.0000249 at sigma_r = 1; the variance is 0.9999998).
2. Given r, the value x_j = (b r)_j is fixed and d1_j is a function of e1_j, so the variables
   phi1_j = e1_j + d1_j - 1/2 are independent over j and of (e0, e2, e'); the same holds for
   phi3_j = e2_j + d2_j - 1/2 with x_j = (h_id r)_j.
3. For every x, phi_x(e) = e + D with D = lift(drop(x + e)) - (x + e) - 1/2 in an interval of
   length 2^nu - 1. So |E phi_x| <= mu, with mu = 2^(nu-1) - 1/2 in general and the exact
   maximum over all x in [0, q) when nu <= 8; and by Hoelder's inequality with exponents
   1 + R / sqrt(v) and its conjugate, R = (2^nu - 1)/2, together with Hoeffding's lemma for
   D - E D, the centred phi_x is w-subgaussian with w = (sqrt(v) + R)^2.
4. Hence N_i = G_i + S_i with
       |S_i| <= Lam := 2^(nu_v - 1) + mu_1 ||c0||_1 + mu_3 ||z3||_1 + 1
   (the rounding of v, the conditional means, and fl_i), and G_i, the sum of the sampler part of
   z_full0, z1 and e' and of the centred phi, W-subgaussian with
       W = v (||z||^2 + 1) + (w_1 - v) ||c0||^2 + (w_3 - v) ||z3||^2 :
   condition on r, multiply the generating functions of the independent terms, then integrate
   over r.
5. Pr[|N_i| >= tau] <= Pr[|G_i| >= tau - Lam] <= 2 exp(-(tau - Lam)^2 / (2 W)); union over the
   256 coefficients. On K(gamma): ||c0||_1 <= d M, ||c0||^2 <= d M^2, ||z3||_1 <= sqrt(d) B_3.

PROOF OF (B).  Under (H) the three rounding errors are independent of the sampler part and of
each other, with the law of lift(drop(U)) - U for uniform U, which is at most 1 + eps times the
uniform law on 2^nu consecutive integers (eps = ((k + 1) 2^nu - q)/q, k = floor(q / 2^nu)). The
uniform law on N centred points has generating function sinh(t N / 2) / (N sinh(t / 2))
<= exp(t^2 (N^2 - 1) / 24). So for s > 0
    log E exp(s N_i) <= s^2 W / 2 + log(sinh(s 2^nu_v / 2) / (s 2^nu_v / 2)) + s + eps_total,
    W = v (||z||^2 + 1) + (2^(2 nu_u1) - 1)/12 ||c0||^2 + (2^(2 nu_u2) - 1)/12 ||z3||^2,
and Pr[N_i >= tau] <= exp(-s tau) E exp(s N_i), minimised over s; the same for -N_i.

The last two lines of the output for a profile show what is left when a key is only known to
satisfy part of the definition of K(gamma).
"""
import argparse
import math
import re
import sys
from fractions import Fraction

KEM_MSG_BITS = 256

PROFILES = {
    "P_R4096": dict(n=100, f=33, d=4096, q=0x1FFF_FFFF_FFFD_E001, beta_bits=49,
                    sigma_p_deal=142_401_000_000.0, sigma_p_prime_deal=6_790_939_566.0,
                    sigma_r=1.0, nu_u1=33, nu_u2=5, nu_v=56, gamma_dec=12.6, gamma_key=12.6),
    "P_R4096_N2000": dict(n=2000, f=666, d=4096, q=0x3FFF_FFFF_FFFF_0001, beta_bits=50,
                          sigma_p_deal=19_938_100_000.0, sigma_p_prime_deal=9_603_838_836.0,
                          sigma_r=1.0, nu_u1=33, nu_u2=2, nu_v=57, gamma_dec=12.6, gamma_key=12.6),
    "P_R4096_N4": dict(n=4, f=1, d=4096, q=0x1FFF_FFFF_FFFD_E001, beta_bits=49,
                       sigma_p_deal=226_279_000_000.0, sigma_p_prime_deal=6_790_939_566.0,
                       sigma_r=1.0, nu_u1=33, nu_u2=5, nu_v=56, gamma_dec=12.6, gamma_key=12.6),
    "P_R4096_N7": dict(n=7, f=2, d=4096, q=0x1FFF_FFFF_FFFD_E001, beta_bits=49,
                       sigma_p_deal=182_306_000_000.0, sigma_p_prime_deal=6_790_939_566.0,
                       sigma_r=1.0, nu_u1=33, nu_u2=5, nu_v=56, gamma_dec=12.6, gamma_key=12.6),
}

# ---------------------------------------------------------------- the sampler of gauss.rs, exactly

MASK256 = (1 << 256) - 1
ONE = 1 << 192


def fx_mul(a, b):
    return ((a * b) >> 192) & MASK256


def fx_to_f64(a):
    v = 0.0
    for i in (3, 2, 1, 0):
        v = v * 18446744073709551616.0 + float((a >> (64 * i)) & 0xFFFF_FFFF_FFFF_FFFF)
    return v / 2.0 ** 192


def fx_exp_neg(x):
    pos, neg, term = ONE, 0, ONE
    for n in range(1, 61):
        term = fx_mul(term, x) // n
        if n % 2 == 1:
            neg = (neg + term) & MASK256
        else:
            pos = (pos + term) & MASK256
    return pos - neg


def fx_reciprocal(a):
    af = fx_to_f64(a)
    assert 1.0 <= af < 256.0
    x = int((1.0 / af) * 2.0 ** 64) << 128
    for _ in range(4):
        x = fx_mul(x, (2 * ONE - fx_mul(a, x)) & MASK256)
    return x


def inv_two_sigma_sq(sigma):
    assert math.isfinite(sigma) and sigma >= 0.75
    mant, exp = math.frexp(sigma)             # sigma = mant * 2^exp, 0.5 <= mant < 1
    mant = int(mant * (1 << 53))
    exp -= 53
    while mant % 2 == 0:
        mant //= 2
        exp += 1
    den = mant * mant
    assert den < (1 << 107)
    top = 192 + (-2 * exp - 1)
    assert 0 <= top <= 255 + 107
    return ((1 << top) // den) & MASK256


def narrow_cdt(sigma):
    """`NarrowCdt::new`: the thresholds, as integers below 2^192. Returns (tail, cdf)."""
    assert 0.75 <= sigma <= 40.0
    tail = math.ceil(14.2 * sigma)
    g = fx_exp_neg(inv_two_sigma_sq(sigma))
    g2 = fx_mul(g, g)
    rho, cur, step = [ONE], ONE, g
    for _ in range(tail):
        cur = fx_mul(cur, step)
        step = fx_mul(step, g2)
        rho.append(cur)
    total = rho[0]
    for r in rho[1:]:
        total = (total + 2 * r) & MASK256
    inv_total = fx_reciprocal(total)
    cdf, cum = [], 0
    for k, r in enumerate(rho):
        cum = (cum + (r if k == 0 else 2 * r)) & MASK256
        if k < tail:
            cdf.append(fx_mul(cum, inv_total) & (ONE - 1))
    return tail, cdf


def sampler_law(sigma):
    """Exact law of one coordinate: {x: numerator over 2^193}. `NarrowCdt::sample` counts the
    thresholds a uniform 192-bit value reaches and applies an independent sign bit."""
    tail, cdf = narrow_cdt(sigma)
    assert all(a < b for a, b in zip(cdf, cdf[1:])) and cdf[-1] < ONE
    edges = [0] + cdf + [ONE]
    law = {0: 2 * (edges[1] - edges[0])}
    for k in range(1, tail + 1):
        law[k] = law[-k] = edges[k + 1] - edges[k]
    assert sum(law.values()) == 2 * ONE
    return law


LAW_DEN = 2 * ONE


def odd_double_factorial(k):
    out = 1
    for j in range(1, 2 * k, 2):
        out *= j
    return out


def subgaussian_proxy(law, den):
    """A rational v with E exp(t X) <= exp(v t^2 / 2) for every real t, for a symmetric law on
    integers given as {x: weight}, weights summing to den.

    E exp(t X) = sum_k m_2k t^2k / (2k)! and exp(v t^2 / 2) = sum_k v^k (2k-1)!! t^2k / (2k)!,
    so it is enough that m_2k <= v^k (2k-1)!! for every k >= 1. With |X| <= T one has
    m_2k <= T^2k, and T^2k <= v^k (2k-1)!! for every k >= K as soon as it holds at K with
    (2K + 1) v >= T^2 (the ratio of the two sides then decreases). So the comparisons for
    k <= K, made in exact integer arithmetic, prove the bound."""
    assert all(law[x] == law.get(-x, 0) for x in law), "law must be symmetric"
    T = max(abs(x) for x in law)
    pos = [(x, 2 * w) for x, w in law.items() if x > 0]
    var = Fraction(sum(w * x * x for x, w in pos), den)
    # moments m_2k * den for k = 1 .. K, with K from the automatic condition at v = var <= final v
    moments, powers, df, k = [], [1] * len(pos), 1, 0
    while True:
        k += 1
        df *= 2 * k - 1
        powers = [pw * x * x for pw, (x, _) in zip(powers, pos)]
        moments.append((sum(pw * w for pw, (_, w) in zip(powers, pos)), df))
        if (2 * k + 1) * var >= T * T and T ** (2 * k) * var.denominator ** k <= var.numerator ** k * df:
            break
    # candidate from floating point, then the exact comparisons
    cand = max(math.exp((math.log(m) - math.log(den) - math.log(d)) / j)
               for j, (m, d) in enumerate(moments, start=1))
    v = Fraction(math.ceil(cand * (1 + 1e-12) * 10 ** 15), 10 ** 15)
    assert v >= var
    for j, (m, d) in enumerate(moments, start=1):
        assert m * v.denominator ** j <= v.numerator ** j * d * den, "moment comparison failed at k = %d" % j
    return v


# ---------------------------------------------------------------- the rounding of field.rs


def bit_drop_lift_error(c, nu, q):
    """lift(bit_drop(c)) - c as the integer in (-2^(nu-1), 2^(nu-1)] congruent to it mod q."""
    rounded = (c + (1 << (nu - 1))) >> nu
    lifted = rounded << nu
    if lifted >= q:
        return q - c            # the top bin wraps to 0
    return lifted - c


def rounding_law_under_uniform(nu, q):
    """For U uniform on [0, q): the count of U with each error delta is
    k + [-rho' < delta <= 0] + [1 <= delta <= rho - 2^(nu-1)], q = k 2^nu + rho,
    rho' = min(rho, 2^(nu-1)). Returns (k, rho, eps) with law <= (1 + eps) uniform."""
    k, rho = divmod(q, 1 << nu)
    eps = Fraction((k + 1) * (1 << nu) - q, q)
    return k, rho, eps


def conditional_rounding_term(nu, q, law, den, v, enumerate_up_to=8):
    """(mu, w): for every x in [0, q), phi_x(e) = e + delta((x + e) mod q) - 1/2 with e from the
    sampler has |E phi_x| <= mu and log E exp(t (phi_x - E phi_x)) <= w t^2 / 2 for all real t.

    w: phi_x - E phi_x = e + (D - E D) with D = delta - 1/2 in an interval of length 2^nu - 1.
    Hoelder with exponents p = 1 + R / sqrt(v) and p / (p - 1), R = (2^nu - 1) / 2, the proxy v
    of e and Hoeffding's lemma for D - E D give w = (sqrt(v) + R)^2, whatever x is.
    mu: |D| <= R and E e = 0 give mu <= R. For nu <= enumerate_up_to the mean is computed exactly
    for every x: phi_x depends on x mod 2^nu alone when T <= x < q - 2^(nu+1) - T - 1 (the window
    x - T .. x + T then stays where the grid is regular), and the other x are listed one by one."""
    T = max(abs(x) for x in law)
    N = 1 << nu
    R = Fraction(N - 1, 2)
    w = (math.sqrt(float(v)) + float(R)) ** 2 * (1 + 1e-12)
    if nu > enumerate_up_to:
        return R, w, "mu from |delta - 1/2| <= 2^(nu-1) - 1/2"
    base = 4 * N * (T // N + 2)                      # a stretch where the grid is regular
    assert T <= base and base + N <= q - 2 * N - T - 1
    xs = list(range(base, base + N)) + list(range(0, T)) + list(range(q - 2 * N - T - 1, q))
    mu, worst = Fraction(0), None
    for x in xs:
        mean2 = Fraction(sum((2 * (e + bit_drop_lift_error((x + e) % q, nu, q)) - 1) * we
                             for e, we in law.items()), den)                  # E 2 phi_x
        if abs(mean2) / 2 > mu:
            mu, worst = abs(mean2) / 2, x
    assert mu <= R
    return mu, w, "mu exact over all x; largest at x = %d mod 2^%d%s" % (
        worst % N, nu, "" if base <= worst < base + N else " (x = %d, at the edge of [0, q))" % worst)


# ---------------------------------------------------------------- norms of the key class


def m_decomp(p):
    return -((-(p["q"] - 1)) // (2 << p["beta_bits"]))


def key_norms(p, gamma):
    """B_z as `Setup::b_z` with gamma_key = gamma (same operations, in the same order), and the
    bound B_3 on ||z3||_2 that it contains (`l_p3`)."""
    d = float(p["d"])
    f = p["f"]
    worst = float(f) * gamma + 1.5 * math.sqrt(float(f + 1))
    l_p = worst * p["sigma_p_deal"] * math.sqrt(d)
    l_p3 = worst * p["sigma_p_prime_deal"] * math.sqrt(d)
    c1 = float(1 << p["beta_bits"]) * 0.5 * math.sqrt(d)
    c0 = float(m_decomp(p)) * math.sqrt(d)
    masks = math.sqrt(2.0) * l_p + c1
    b_z = 1.01 * math.sqrt(masks * masks + c0 * c0 + l_p3 * l_p3)
    return b_z, l_p3


# ---------------------------------------------------------------- the two bounds

LOG2E = 1.0 / math.log(2.0)


def bound_unconditional(p, norms, v, mu1, w1, mu3, w3):
    """(x, Lam, W, tau): Pr[some coefficient fails] <= 2^-x for every key with ||z||_2 <= b_z,
    ||c0||_1 <= c0_l1, ||c0||_2^2 <= c0_l2sq, ||z3||_2 <= b_3; norms = (b_z, b_3, c0_l1, c0_l2sq)."""
    d, q = p["d"], p["q"]
    b_z, b_3, c0_l1, c0_l2sq = norms
    tau = (q - 1) // 4
    z3_l1 = math.sqrt(d) * b_3                 # ||z3||_1 <= sqrt(d) ||z3||_2
    lam = float(1 << (p["nu_v"] - 1)) + float(mu1) * c0_l1 + float(mu3) * z3_l1 + 1.0
    W = float(v) * (b_z * b_z + 1.0) + (w1 - float(v)) * c0_l2sq + (w3 - float(v)) * b_3 * b_3
    if tau <= lam:
        return float("-inf"), lam, W, tau
    ln_p = math.log(2.0 * KEM_MSG_BITS) - (tau - lam) ** 2 / (2.0 * W)
    return -ln_p * LOG2E, lam, W, tau


def log_sinh_ratio(s, N):
    """An upper bound on log( sinh(s N / 2) / (N sinh(s / 2)) ), the log generating function of
    the uniform law on the N points -(N-1)/2, ..., (N-1)/2: log( sinh(a) / a ) with a = s N / 2,
    since N sinh(s / 2) >= a."""
    a = s * N / 2.0
    if a < 1e-4:
        return a * a / 6.0
    return a + math.log1p(-math.exp(-2.0 * a)) - math.log(2.0 * a)


def bound_under_h(p, norms, v):
    """(x, s, W, tau): the Chernoff bound with the exact generating functions under (H), for the
    same class of keys."""
    d, q = p["d"], p["q"]
    b_z, b_3, _, c0_l2sq = norms
    tau = float((q - 1) // 4)
    V1 = ((1 << (2 * p["nu_u1"])) - 1) / 12.0
    V2 = ((1 << (2 * p["nu_u2"])) - 1) / 12.0
    W = float(v) * (b_z * b_z + 1.0) + V1 * c0_l2sq + V2 * b_3 * b_3
    Nv = float(1 << p["nu_v"])
    eps = sum(float(rounding_law_under_uniform(nu, q)[2]) * cnt
              for nu, cnt in ((p["nu_u1"], d), (p["nu_u2"], d), (p["nu_v"], 1)))

    def log_bound(s):
        # log of exp(-s tau) E exp(s N_i), from: the sampler part (proxy v per unit of squared key
        # norm); the u1 and u2 rounding, uniform on 2^nu centred points, whose generating function
        # sinh(t N / 2) / (N sinh(t / 2)) is at most exp(t^2 (N^2 - 1) / 24); the exact generating
        # function of dv - 1/2; a shift of at most 1 (the mean 1/2 of dv, and fl_i); and the
        # factor (1 + eps) by which the rounding laws exceed the uniform ones.
        return -s * tau + s * s * W / 2.0 + log_sinh_ratio(s, Nv) + s + eps

    lo, hi = 0.0, 2.0 * tau / W
    for _ in range(200):                                   # the exponent is convex in s
        m1, m2 = lo + (hi - lo) / 3.0, hi - (hi - lo) / 3.0
        if log_bound(m1) < log_bound(m2):
            hi = m2
        else:
            lo = m1
    s = 0.5 * (lo + hi)
    ln_p = math.log(2.0 * KEM_MSG_BITS) + log_bound(s)
    return -ln_p * LOG2E, s, W, tau


def protocol_class(p, gamma):
    """Norms of the keys the protocol produces at slack gamma: (B_z, B_3, d M, d M^2)."""
    b_z, b_3 = key_norms(p, gamma)
    M = m_decomp(p)
    return b_z, b_3, p["d"] * M, p["d"] * M * M


def largest_slack(fn, lo=0.0, hi=4096.0, target=128.0):
    if fn(lo) < target:
        return None
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if fn(mid) >= target:
            lo = mid
        else:
            hi = mid
    return lo


# ---------------------------------------------------------------- checks of this script


def law_against_ideal(law, sigma):
    """Largest |Pr_table[x] - Pr_ideal[x]| over the support, as log2, against the discrete
    Gaussian D_{Z, sigma} computed with 80 decimal digits."""
    import decimal
    decimal.getcontext().prec = 80
    s2 = 2 * decimal.Decimal(repr(sigma)) ** 2
    rho = lambda x: (-(decimal.Decimal(x) ** 2) / s2).exp()
    total = rho(0) + 2 * sum(rho(x) for x in range(1, 200))
    worst = max(abs(decimal.Decimal(w) / decimal.Decimal(LAW_DEN) - rho(x) / total) for x, w in law.items())
    return float(worst.ln() / decimal.Decimal(2).ln()) if worst > 0 else float("-inf")


def selftest(trials=40, d=32, seed=1):
    """The identity of the docstring, on random instances over the real moduli and rounding
    widths at a small degree: build a key with F_id z = t, encrypt as `kem_encrypt`, decapsulate
    as `kem_decaps_raw` (with `rounding_bias`), and compare with N_i computed from the sampled
    (r, e) and the rounding errors, as exact rationals."""
    import random
    rnd = random.Random(seed)

    def mul(x, y, q):
        out = [0] * d
        for i, xi in enumerate(x):
            if xi:
                for j, yj in enumerate(y):
                    k = i + j
                    if k < d:
                        out[k] += xi * yj
                    else:
                        out[k - d] -= xi * yj
        return [c % q for c in out] if q else out

    def centred(c, q):
        return c - q if c > q // 2 else c

    def drop(c, nu, q):                                    # `ModCtx::bit_drop`
        rounded = (c + (1 << (nu - 1))) >> nu
        return rounded if (rounded << nu) < q else 0

    for name, p in PROFILES.items():
        q, M = p["q"], m_decomp(p)
        law = sampler_law(p["sigma_r"])
        xs, ws = zip(*law.items())
        nbits = min(KEM_MSG_BITS, d)
        for _ in range(trials):
            small = lambda b: [rnd.randint(-b, b) for _ in range(d)]
            a, b, h = ([rnd.randrange(q) for _ in range(d)] for _ in range(3))
            z0, z1, c0, z3 = small(1 << 50), small(1 << 40), small(M), small(1 << 36)
            t = [(x + y + u + w) % q for x, y, u, w in zip(z0, mul(a, z1, q), mul(b, c0, q), mul(h, z3, q))]
            r, e0, e1, e2, ep = ([rnd.choices(xs, ws)[0] for _ in range(d)] for _ in range(5))
            bits = [rnd.randint(0, 1) for _ in range(nbits)]
            u0 = [(x + y) % q for x, y in zip(mul(a, r, q), e0)]
            U1 = [(x + y) % q for x, y in zip(mul(b, r, q), e1)]
            U2 = [(x + y) % q for x, y in zip(mul(h, r, q), e2)]
            V = [(x + y + (q >> 1) * bit) % q for x, y, bit in zip(mul(t, r, q), ep, bits)]
            L1 = [drop(c, p["nu_u1"], q) << p["nu_u1"] for c in U1]
            L2 = [drop(c, p["nu_u2"], q) << p["nu_u2"] for c in U2]
            Lv = [drop(c, p["nu_v"], q) << p["nu_v"] for c in V]
            dot = [(x + y + w) % q for x, y, w in zip(mul(u0, z1, q), mul(L1, c0, q), mul(L2, z3, q))]
            y = [u + w for u, w in zip(c0, z3)]            # `rounding_bias`
            total, prefix = sum(y), 0
            for i in range(nbits):
                prefix += y[i]
                bias = (2 * prefix - total) // 2
                raw = centred((Lv[i] - dot[i] + bias) % q, q)
                noise = centred((raw - bits[i] * (q >> 1)) % q, q)
                # N_i from the docstring
                d1 = [bit_drop_lift_error(c, p["nu_u1"], q) for c in U1]
                d2 = [bit_drop_lift_error(c, p["nu_u2"], q) for c in U2]
                dv = bit_drop_lift_error(V[i], p["nu_v"], q)
                half = Fraction(1, 2)
                n_i = (mul(r, z0, 0)[i] + ep[i] - mul(e0, z1, 0)[i] - mul(e1, c0, 0)[i] - mul(e2, z3, 0)[i]
                       + dv - sum_signed([x - half for x in d1], c0, i, d) - sum_signed([x - half for x in d2], z3, i, d)
                       - Fraction(total % 2, 2))               # fl_i
                assert n_i.denominator == 1 and int(n_i) == noise, (name, i, n_i, noise)
                # decoding is right whenever |N_i| < (q - 1) / 4
                assert (abs(raw) > (q >> 2)) == bool(bits[i]) or abs(noise) >= (q - 1) // 4
        print("selftest %s: %d instances at degree %d, %d coefficients each: decapsulation noise equals N_i"
              % (name, trials, d, nbits))


def sum_signed(x, y, i, d):
    """Coefficient i of x * y in Q[X]/(X^d + 1)."""
    return sum(x[j] * y[i - j] if j <= i else -x[j] * y[i - j + d] for j in range(d))


# ---------------------------------------------------------------- params.rs cross-check


def check_params(path):
    src = open(path).read()
    ok = True
    def body_of(name):
        """The fields of a profile, with those of the profile it copies (`..Self::BASE`) after
        its own."""
        m = re.search(r"pub const %s: Self = Self \{(.*?)\n    \};" % name, src, re.S)
        if not m:
            return None
        body = m.group(1)
        base = re.search(r"\.\.Self::(\w+)", body)
        if base:
            rest = body_of(base.group(1))
            body = body + "\n" + (rest or "")
        return body

    for name, p in PROFILES.items():
        body = body_of(name)
        if body is None:
            print("params.rs: profile %s not found" % name)
            ok = False
            continue
        for key in ("d", "q", "beta_bits", "sigma_p_deal", "sigma_p_prime_deal", "sigma_r",
                    "nu_u1", "nu_u2", "nu_v", "gamma_dec", "gamma_key"):
            mm = re.search(r"\b%s:\s*([0-9a-fA-Fx_.]+)" % key, body)
            if not mm:
                print("params.rs: %s.%s not found" % (name, key))
                ok = False
                continue
            txt = mm.group(1).replace("_", "")
            val = int(txt, 16) if txt.startswith("0x") else float(txt)
            if float(val) != float(p[key]):
                print("MISMATCH %s.%s: params.rs has %s, this script has %s" % (name, key, txt, p[key]))
                ok = False
    print("params.rs agrees with this script" if ok else "params.rs DISAGREES with this script")
    return ok


# ---------------------------------------------------------------- report


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--slack", type=float, default=None, help="slack gamma (default: gamma_key of the profile)")
    ap.add_argument("--check-params", metavar="PARAMS_RS", default=None)
    ap.add_argument("--table", action="store_true", help="print the sampler law")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.check_params and not check_params(args.check_params):
        sys.exit(1)
    if args.selftest:
        selftest()
        return

    for name, p in PROFILES.items():
        q, d = p["q"], p["d"]
        law = sampler_law(p["sigma_r"])
        T = max(law)
        v = subgaussian_proxy(law, LAW_DEN)
        var = Fraction(sum(w * x * x for x, w in law.items()), LAW_DEN)
        mu1, w1, how1 = conditional_rounding_term(p["nu_u1"], q, law, LAW_DEN, v)
        mu3, w3, how3 = conditional_rounding_term(p["nu_u2"], q, law, LAW_DEN, v)
        gamma = p["gamma_key"] if args.slack is None else args.slack
        cls = protocol_class(p, gamma)
        b_z, b_3 = cls[0], cls[1]
        M = m_decomp(p)
        A = lambda norms: bound_unconditional(p, norms, v, mu1, w1, mu3, w3)
        B = lambda norms: bound_under_h(p, norms, v)
        print("== %s  (n = %d, f = %d, d = %d, q = %d = 2^%.6f)" % (name, p["n"], p["f"], d, q, math.log2(q)))
        if args.table:
            for x in range(0, T + 1):
                print("   Pr[X = %+3d] = %d / 2^193  (2^%.3f)" % (x, law[x], math.log2(law[x]) - 193))
        print("  sampler at sigma_r = %g: support |x| <= %d, variance %.12f, sub-Gaussian proxy v = %.12f; "
              "largest distance of a table entry from D_Z,sigma: 2^%.1f"
              % (p["sigma_r"], T, float(var), float(v), law_against_ideal(law, p["sigma_r"])))
        print("  slack gamma = %g: B_z = 2^%.4f (2 B_z = 2^%.4f), B_3 = 2^%.4f, M = %d, tau = (q-1)/4 = 2^%.4f"
              % (gamma, math.log2(b_z), math.log2(2 * b_z), math.log2(b_3), M, math.log2((q - 1) // 4)))
        print("  u1 rounding (nu = %d): mu_1 = %s, w_1 = %.6g  [%s]" % (p["nu_u1"], float(mu1), w1, how1))
        print("  u2 rounding (nu = %d): mu_3 = %.6f, w_3 = %.6f  [%s]" % (p["nu_u2"], float(mu3), w3, how3))
        xa, lam, W, tau = A(cls)
        print("  (A) no assumption: Lam = 2^%.4f = 2^%d + %.4g + %.4g + 1, sqrt(W) = 2^%.4f, (tau - Lam)/sqrt(W) = %.3f"
              % (math.log2(lam), p["nu_v"] - 1, float(mu1) * d * M, float(mu3) * math.sqrt(d) * b_3,
                 0.5 * math.log2(W), (tau - lam) / math.sqrt(W)))
        print("      failure probability per ciphertext <= 2^-%.1f" % xa if xa > 0 else
              "      NO BOUND: Lam >= tau (the worst-case rounding terms alone reach (q-1)/4)")
        xb, s, Wb, _ = B(cls)
        print("  (B) under (H):     sqrt(W) = 2^%.4f, tau/sqrt(W) = %.3f, optimal s = %.4g, failure probability per ciphertext <= 2^-%.1f"
              % (0.5 * math.log2(Wb), tau / math.sqrt(Wb), s, xb))
        ga = largest_slack(lambda g: A(protocol_class(p, g))[0])
        gb = largest_slack(lambda g: B(protocol_class(p, g))[0])
        print("  largest slack with x >= 128: (A) %s, (B) %s" %
              ("none" if ga is None else "%.2f" % ga, "none" if gb is None else "%.2f" % gb))
        for g in (4.75, 8.0, 9.13, 11.05, 12.46, 12.6, 15.64, 20.6):
            c = protocol_class(p, g)
            print("     gamma = %5.2f: (A) x = %7.1f   (B) x = %7.1f   B_z = 2^%.3f" % (g, A(c)[0], B(c)[0], math.log2(c[0])))
        # What the norm check alone gives: z3 or c0 may carry the whole norm.
        fmt = lambda x: "none" if x <= 0 else "2^-%.1f" % x
        only_z3 = (b_z, b_z, cls[2], cls[3])
        only_c0 = (b_z, b_3, math.sqrt(d) * b_z, b_z * b_z)
        print("  keys with ||z||_2 <= B_z and |c0|_inf <= M but no bound on z3:   (A) %s   (B) %s" % (fmt(A(only_z3)[0]), fmt(B(only_z3)[0])))
        print("  keys with ||z||_2 <= B_z and ||z3||_2 <= B_3 but no bound on c0: (A) %s   (B) %s" % (fmt(A(only_c0)[0]), fmt(B(only_c0)[0])))


if __name__ == "__main__":
    main()
