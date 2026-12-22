#!/usr/bin/env python3
"""Statistical distance of pqtr-c1's Gaussian samplers from the discrete Gaussian.

Standard library only. Rebuilds the threshold tables of `crates/pqtr-c1/src/gauss.rs`
(`NarrowCdt::new`: 256-bit fixed point with 192 fractional bits, truncated products, the
alternating series for exp, Newton reciprocal from an f64 seed) with Python integers, and
compares the law each table gives with D_{Z,sigma} computed at 420 fractional bits.

For a wide width the code adds L base samples with weights 1, 2, ..., 2^(L-1)
(`GaussianSampler::Wide`). The distance of that sum from D_{Z,sigma_hat},
sigma_hat = sigma_base * sqrt((4^L - 1)/3), is at most
    L * SD(base table, D_{Z,sigma_base}) + (L - 1) * eps_step / (1 - eps_step),
eps_step = 2 * sum_{k>=1} exp(-pi^2 * s3^2 * k^2 / 2), s3^2 = 4 sigma_base^2 / 5:
the convolution of D_{Z,s1} with D_{2Z,s2} (theorem.md Lemma C with the lattice 2Z, whose
dual is Z/2), at the smallest s3 of the chain.

Widths are those of `params.rs` and `v3s.rs` (`sigma_y = 2 sqrt(B_R) sigma_deal`, B_R of
theorem.md Lemma R). sigma_base is computed in f64 exactly as the code does.
"""
import math, struct
from fractions import Fraction

MASK = (1 << 256) - 1
F = 192

def fx_mul(a, b): return ((a * b) >> F) & MASK
def fx_exp_neg(x):
    pos, neg, term = 1 << F, 0, 1 << F
    for n in range(1, 61):
        term = fx_mul(term, x) // n
        if n % 2: neg = (neg + term) & MASK
        else: pos = (pos + term) & MASK
    return (pos - neg) & MASK
def inv_two_sigma_sq(sigma):
    bits = struct.unpack('<Q', struct.pack('<d', sigma))[0]
    exp = ((bits >> 52) & 0x7ff) - 1075
    mant = (bits & ((1 << 52) - 1)) | (1 << 52)
    tz = (mant & -mant).bit_length() - 1
    mant >>= tz; exp += tz
    top = F + (-2 * exp - 1)
    return ((1 << top) // (mant * mant)) & MASK
def fx_to_f64(a): return a / 2.0 ** F
def fx_reciprocal(a):
    seed = 1.0 / fx_to_f64(a)
    x = int(seed * 2.0 ** 64) << 128         # Fx([0, 0, scaled, 0])
    two = 2 << F
    for _ in range(4):
        x = fx_mul(x, (two - fx_mul(a, x)) & MASK)
    return x

def table_law(sigma):
    """Pr[|X| = k], k = 0..tail, as exact fractions over 2^192, as `NarrowCdt::sample` realises them."""
    tail = math.ceil(14.2 * sigma)
    g = fx_exp_neg(inv_two_sigma_sq(sigma)); g2 = fx_mul(g, g)
    rho, cur, step = [1 << F], 1 << F, g
    for _ in range(tail):
        cur = fx_mul(cur, step); step = fx_mul(step, g2); rho.append(cur)
    total = rho[0]
    for r in rho[1:]: total = (total + 2 * r) & MASK
    inv_total = fx_reciprocal(total)
    cdf, cum = [], 0
    for k, r in enumerate(rho):
        cum = (cum + (r if k == 0 else 2 * r)) & MASK
        if k < tail: cdf.append(fx_mul(cum, inv_total) & ((1 << F) - 1))
    assert all(a <= b for a, b in zip(cdf, cdf[1:])) and cdf[-1] < (1 << F)
    p = [cdf[0]] + [b - a for a, b in zip(cdf, cdf[1:])] + [(1 << F) - cdf[-1]]
    return tail, p

P = 420
def exp_neg_hp(num, den):
    """exp(-num/den) to P fractional bits (integers num >= 0, den > 0): series at x / 2^k, then k squarings."""
    W = P + 64
    x = (num << W) // den
    k = max(0, x.bit_length() - W + 8)
    y = x >> k
    s = term = 1 << W
    n = 0
    while term:
        n += 1
        term = (term * y >> W) // n
        s += -term if n % 2 else term
    for _ in range(k):
        s = s * s >> W
    return s >> 64

def true_law(sigma, upto):
    fr = Fraction(sigma)
    num, den = fr.denominator ** 2, 2 * fr.numerator ** 2      # 1/(2 sigma^2)
    rho = [exp_neg_hp(num * k * k, den) for k in range(upto + 1)]
    total = rho[0] + 2 * sum(rho[1:])
    return rho, total

def sd_table(sigma):
    tail, p = table_law(sigma)
    upto = math.ceil(40 * sigma)
    rho, total = true_law(sigma, upto)
    sd = Fraction(0)
    for k in range(upto + 1):
        q = Fraction(rho[k] * (1 if k == 0 else 2), total)
        pk = Fraction(p[k], 1 << F) if k <= tail else Fraction(0)
        sd += abs(pk - q)
    tailmass = Fraction(2 * sum(rho[tail + 1:]), total)
    return tail, sd / 2, tailmass

def lg(x): return math.log2(float(x)) if x > 0 else float('-inf')
def lg_fr(x):
    x = Fraction(x); return math.log2(x.numerator) - math.log2(x.denominator) if x > 0 else float('-inf')

def structure(sigma):
    if sigma < 11.2: return sigma, 1
    digits = 1
    while True:
        nxt = digits + 1
        if sigma / math.sqrt((4.0 ** nxt - 1.0) / 3.0) < 5.0: break
        digits = nxt
    return sigma / math.sqrt((4.0 ** digits - 1.0) / 3.0), digits

def eps_step(base):
    s3sq = 4 * base * base / 5
    return 2 * sum(math.exp(-math.pi ** 2 * s3sq * k * k / 2) for k in range(1, 6))

def sample_sd(sigma):
    base, L = structure(sigma)
    tail, sd, tm = sd_table(base)
    conv = (L - 1) * eps_step(base) if L > 1 else 0.0
    return base, L, tail, sd, tm, L * float(sd) + conv, conv

PROFILES = {
    'P-R4096':       dict(n=100,  f=33,  s=6.324555320336759, p=142_401_000_000.0, pp=6_790_939_566.0, logQ=36),
    'P-R4096-N2000': dict(n=2000, f=666, s=6.324555320336759, p=19_938_100_000.0,  pp=9_603_838_836.0, logQ=30),
}
B_R = {8192: 9602.03, 4096: 6244.78}     # theorem.md Lemma R; v3s::b_r

def main():
    print("base tables: sigma_base, cut, SD(table, D_Z,sigma_base), tail mass of D beyond the cut (log2)")
    for name, pr in PROFILES.items():
        print(f"\n{name}")
        widths = {
            "sigma_r (encryption)": 1.0,
            "sigma_s,deal": pr['s'],
            "sigma_p,deal": pr['p'],
            "sigma_p',deal": pr['pp'],
            "y of (s',s)": 2 * math.sqrt(B_R[8192]) * pr['s'],
            "y of (p0,p1)": 2 * math.sqrt(B_R[8192]) * pr['p'],
            "y of p3": 2 * math.sqrt(B_R[4096]) * pr['pp'],
        }
        per = {}
        for label, sig in widths.items():
            base, L, tail, sd, tm, tot, conv = sample_sd(sig)
            per[label] = tot
            print(f"  {label:22s} sigma = {sig:.6g}  base {base:.6f}  L {L:2d}  cut {tail:3d}"
                  f"  SD_base 2^{lg_fr(sd):.2f}  tail 2^{lg_fr(tm):.2f}  conv 2^{lg(conv):.2f}  per sample 2^{lg(tot):.2f}")
        dkg = 8192 * per["sigma_s,deal"] + 384 * per["y of (s',s)"]
        prep = 8192 * per["sigma_p,deal"] + 4096 * per["sigma_p',deal"] + 384 * per["y of (p0,p1)"] + 384 * per["y of p3"]
        enc = 5 * 4096 * per["sigma_r (encryption)"]
        n, f, Q = pr['n'], pr['f'], 2.0 ** pr['logQ']
        print(f"  eps_gauss per DKG dealing  2^{lg(dkg):.2f}")
        print(f"  eps_gauss per Prep dealing 2^{lg(prep):.2f}")
        print(f"  eps_gauss of one encryption (5d samples) 2^{lg(enc):.2f}")
        tot = n * dkg + Q * (2 * f + 1) * prep + enc
        print(f"  all honest dealings at the full budget, n DKG + Q(2f+1) Prep dealings, + the challenge: 2^{lg(tot):.2f}")

if __name__ == "__main__":
    main()
