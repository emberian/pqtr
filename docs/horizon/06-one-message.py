#!/usr/bin/env python3
"""Arithmetic and toy checks for docs/horizon/06-keygen-and-one-message.md, part (b): one message
after the decision for the threshold identity-based scheme (the nonce-matrix variant, "C1''").

Run: python3 -I 06-one-message.py > 06-one-message.out      (needs numpy and scipy)

Sections
  1  The cap on the challenge: how often a hashed challenge passes, and what the cap costs.
  2  Mask width and modulus under three ways of counting hints.
  3  The width at which a commitment [1 | a] f is uniform, two estimates.
  4  A toy instance of Lemma 1, computed exactly: one pool, two candidates, one opened.
  5  Bytes per validator per key at n = 100, against the scheme as built.

Constants marked PAPER are from papers/lattice-tibe/main.tex and appendix.tex; NM from
research/c1-nonce-matrix/REPORT.md; THM from docs/c1/v2/theorem.md.
"""
import math

import numpy as np
from scipy.signal import fftconvolve

rng = np.random.default_rng(606)
D = 4096
M = 2048                                  # PAPER: |c0| <= M
V = (2 * M + 1) ** 2 / 12                 # THM Lemma B: a coefficient of c0 is V-subgaussian

# ============================================================================== 1
print("== 1. The cap on the challenge ==")
print("c0 = Decomp_0(t - w_id) has 4096 coefficients, close to uniform on [-2048, 2048]. Its value at a")
print("root zeta of X^4096 + 1 has |c0(zeta)|^2 of mean d*V; the 4096 roots come in 2048 conjugate pairs.")
print("Rule: the hash that derives x_id carries a counter, and the first counter with")
print("max_zeta |c0(zeta)|^2 <= tau * d * V is used.")
trials = 400
mx = np.empty(trials)
for i in range(trials):
    c = rng.integers(-M, M + 1, size=D).astype(np.float64)
    # values at the roots exp(i*pi*(2m+1)/d): twist, then FFT
    tw = np.exp(1j * np.pi * np.arange(D) / D)
    ev = np.fft.fft(c * tw)
    mx[i] = np.max(np.abs(ev) ** 2) / (D * V)
print(f"measured over {trials} uniform challenges: median of the maximum {np.median(mx):.2f}, "
      f"5% and 95% quantiles {np.quantile(mx, 0.05):.2f} and {np.quantile(mx, 0.95):.2f}")
print(f"{'tau':>5} {'P[pass], model (1-e^-tau)^2048':>32} {'measured':>9} {'draws':>6} {'mask width':>11}")
for tau in (6, 7, 8, 9, 10, 12, 16):
    model = (1 - math.exp(-tau)) ** (D // 2)
    meas = float(np.mean(mx <= tau))
    print(f"{tau:5d} {model:32.4f} {meas:9.3f} {1 / model:6.1f} {'+' + format(0.5 * math.log2(tau), '.2f') + ' bits':>11}")
print("The mask-width column is log2 sqrt(tau): the factor by which the mask of Lemma 1 exceeds the mask")
print("that hides the same number of releases when the challenges cannot be selected (the scheme as built).")

# ============================================================================== 2
print()
print("== 2. Mask width under three ways of counting ==")
LOG_SIG_V2 = 36.39     # NM section 5.1 / THM (C4): fresh mask width needed at Q = 2^36, n = 100
LOG_Q_REL = 36
print(f"scheme as built (THM (C4), Q = 2^{LOG_Q_REL} releases, challenges not selectable): 2^{LOG_SIG_V2}")
rows = [
    ("one hint per hash query, Q_H = 2^64 (the reduction of NM section 3.2 as written)", 0.5 * (64 - LOG_Q_REL)),
    ("one hint per release, proposer searches 2^64 candidates (NM section 4.2, heuristic)", 0.5 * math.log2(64 * math.log(2))),
    ("Lemma 1: one base hint per pool, cap tau = 8", 0.5 * math.log2(8)),
    ("Lemma 1: one base hint per pool, cap tau = 12", 0.5 * math.log2(12)),
]
for name, extra in rows:
    print(f"  {name}: +{extra:.2f} bits -> 2^{LOG_SIG_V2 + extra:.2f}")
print("Half a bit of release budget per bit of mask: at an unchanged modulus the cap tau = 8 turns")
print(f"Q = 2^36 into Q = 2^{36 - math.log2(8):.0f} ({2 ** (36 - math.log2(8)) / (365.25 * 86400):.0f} years at one release per second).")

# ============================================================================== 3
print()
print("== 3. Width at which [1 | a] f is uniform (needed only on the statistical route of Lemma 1) ==")
LOGQ = 61
n2 = 2 * D


def eta_bar(n, log2_inv_eps):
    """sqrt(ln(2n(1+1/eps))/pi)/sqrt(2 pi): smoothing of Z^n in sigma units (THM section 0)."""
    return math.sqrt((math.log(2 * n) + log2_inv_eps * math.log(2)) / math.pi) / math.sqrt(2 * math.pi)


for le in (128, 192):
    # (i) direct count: the dual of the kernel lattice of [1 | a] is (1/q) * {(r, a r)}; if that
    # lattice has no nonzero vector of infinity norm below 0.49 sqrt(q), then
    # eta_eps <= sqrt(ln(2n(1+1/eps))/pi) * sqrt(q)/0.49 in s units
    s_direct = math.sqrt((math.log(2 * n2) + le * math.log(2)) / math.pi) / 0.49 * 2 ** (LOGQ / 2)
    # (ii) Stehle-Steinfeld, eprint 2013/004, Theorem 3.1 with m = 2: for all but a fraction
    # 2^(4mn) q^(-eps' m n) of a, width sqrt(ln(2mn(1+1/delta))/pi) * sqrt(n) * q^(1/m + eps') suffices
    # (their width is in s units); eps' is set so that the excluded fraction is 2^-128
    epsp = (4 * 2 * D + 128) / (2 * D * LOGQ)
    s_ss = math.sqrt(D * (math.log(2 * 2 * D) + le * math.log(2)) / math.pi) * 2 ** (LOGQ * (0.5 + epsp))
    print(f"  eps = 2^-{le}: direct count {math.log2(s_direct / math.sqrt(2 * math.pi)):.2f} bits; "
          f"published regularity bound {math.log2(s_ss / math.sqrt(2 * math.pi)):.2f} bits (sigma units, log2)")
print("Lemma 1 needs sigma_1^2 >= tau*d*V*sigma_y^2 + (that width)^2. With tau*d*V*sigma_y^2 = 2^(2*37.89):")
for w in (32.9, 41.7):
    tot = 0.5 * math.log2(2 ** (2 * 37.89) + 2 ** (2 * w))
    print(f"  width 2^{w}: sigma_1 = 2^{tot:.2f}  (+{tot - LOG_SIG_V2:.2f} bits over the scheme as built)")

# ============================================================================== 4
print()
print("== 4. Lemma 1 on a toy instance, exactly ==")
print("Integers in place of ring elements, q = 13, a = 5, kernel lattice {x0 + 5 x1 = 0 mod 13}. One pool")
print("with three candidates, challenges c = (2, 3, 1); the first is opened, the other two are not. The")
print("adversary sees the commitments K2, K3 of the unopened candidates and the mask part of the opened")
print("response (the response minus c1 times the secret, which is the same in both worlds).")
print("  real:      masks m1, m2, m3 ~ D_(Z^2, sigma1) independent; K_j = [1|a] m_j")
print("  simulated: one base mask y ~ D_(Z^2, sy) for the pool; f_j ~ D_(Z^2, sqrt(sigma1^2 - c_j^2 sy^2));")
print("             the mask of candidate j is c_j y + f_j, and K_j = [1|a](c_j y + f_j)")
q, a = 13, 5


def dgauss2(sigma, R):
    """pmf of D_(Z^2, sigma) on [-R, R]^2 (normalised on the box; R >= 8 sigma)."""
    x = np.arange(-R, R + 1)
    g = np.exp(-x ** 2 / (2 * sigma ** 2))
    g /= g.sum()
    return np.outer(g, g)


def syndrome_pmf(p, R):
    """law of x0 + a x1 mod q for (x0, x1) with pmf p on [-R, R]^2."""
    x = np.arange(-R, R + 1)
    syn = (x[:, None] + a * x[None, :]) % q
    return np.bincount(syn.ravel(), weights=p.ravel(), minlength=q)


def tv_real_sim(sy, sigma1, cs=(2, 3, 1), narrow=None):
    """Exact statistical distance between the two views. `narrow`, if given, replaces the widths of
    the unopened candidates' f_j (a wrong simulator, as a control)."""
    c1, c2, c3 = cs
    sf = [math.sqrt(sigma1 ** 2 - c ** 2 * sy ** 2) for c in cs]
    if narrow is not None:
        sf[1] = sf[2] = narrow
    Ry, Rf1, Rm = int(8 * sy) + 1, int(8 * sf[0]) + 1, int(8 * sigma1) + 1
    py, pf1, pm = dgauss2(sy, Ry), dgauss2(sf[0], Rf1), dgauss2(sigma1, Rm)
    S = [None] + [syndrome_pmf(dgauss2(s, int(8 * max(s, 1)) + 1), int(8 * max(s, 1)) + 1) for s in sf[1:]]
    S_m = syndrome_pmf(pm, Rm)
    yy = np.arange(-Ry, Ry + 1)
    ysyn = (yy[:, None] + a * yy[None, :]) % q
    R = c1 * Ry + Rf1                       # the opened mask c1*y + f1 lives on [-R, R]^2
    real_mask = np.zeros((2 * R + 1, 2 * R + 1))
    lo = R - Rm
    if lo >= 0:
        real_mask[lo:lo + 2 * Rm + 1, lo:lo + 2 * Rm + 1] = pm
    else:
        real_mask = pm[-lo:-lo + 2 * R + 1, -lo:-lo + 2 * R + 1].copy()
    tv = 0.0
    for k2 in range(q):
        for k3 in range(q):
            w = py * S[1][(k2 - c2 * ysyn) % q] * S[2][(k3 - c3 * ysyn) % q]
            up = np.zeros((2 * c1 * Ry + 1, 2 * c1 * Ry + 1))
            up[::c1, ::c1] = w
            sim = fftconvolve(up, pf1, mode="full")
            tv += 0.5 * np.abs(sim - S_m[k2] * S_m[k3] * real_mask).sum()
    off = max(abs(S[j][k] * q - 1) for j in (1, 2) for k in range(q))
    return tv, sf, off


for sy, s1 in ((3.0, 17.0), (5.0, 21.0)):
    tv, sf, off = tv_real_sim(sy, s1)
    print(f"  sy = {sy}, sigma1 = {s1}: widths of f = {sf[0]:.1f}, {sf[1]:.1f}, {sf[2]:.1f}; unopened commitments "
          f"off uniform by {off:.0e}; statistical distance of the views = {tv:.1e}")
for nw in (1.5, 1.0, 0.6):
    tv, sf, off = tv_real_sim(5.0, 21.0, narrow=nw)
    print(f"  control: unopened f_j of width {nw} (below the smoothing width of the kernel lattice): "
          f"commitments off uniform by {off:.2f}; statistical distance = {tv:.3f}")
print("With the widths of the lemma the two views agree to the precision of the arithmetic. In the")
print("controls the two unopened commitments are both functions of the base mask's syndrome and betray")
print("that they share it; this is the only place where the kernel lattice's smoothing width enters.")

# ============================================================================== 5
print()
print("== 5. Bytes per validator per key, n = 100, f = 33 ==")
MiB = 1 << 20
RING61 = D * 61 // 8                       # 31,232 B
SIG = 3309
# PAPER Table 'Sizes', n = 100
V2 = dict(header=12863, ct=100168, pool=7.22, sent_after=104041, recv_after=9.60, echoes=0.33)
committee, n = 67, 100
assert abs(committee * (V2["header"] + V2["ct"]) / MiB - V2["pool"]) < 0.01
# what a dealing ciphertext holds besides the mask shares (two proof blocks of 384 blinding
# elements, t1 = 6 mask elements, salts and the DEM): 100,168 - 3 ring elements
other_ct = V2["ct"] - 3 * RING61
per_block_ct = 384 * 61 / 8
fixed_ct = other_ct - 2 * per_block_ct
# header: signature, 32 n bytes of key commitments, t1 (f+1) elements of masked combinations, and
# per block the norm vector and four projected combinations; the per-block part is what is left
t1_v2, f = 6, 33
masked_v2 = t1_v2 * (f + 1) * 61 / 8
per_block_hdr = (V2["header"] - SIG - 32 * n - masked_v2) / 2


def nm_pool(dbar, bits=61, blocks=None, t1=7):
    ring = D * bits / 8
    elems = 2 + 2 * dbar                    # one wide pair and dbar narrow pairs; no p3
    if blocks is None:
        blocks = 1 + math.ceil(2 * dbar * D / 16384)   # NM: at most 16,384 coordinates per block
    ct = elems * ring + blocks * 384 * bits / 8 + fixed_ct
    hdr = SIG + 32 * n + t1 * (f + 1) * bits / 8 + blocks * per_block_hdr
    return ct, hdr, committee * (ct + hdr) / MiB


print(f"scheme as built: pool {V2['pool']} MiB received; after the decision {V2['sent_after']:,} B sent in three")
print(f"  messages and {V2['recv_after']} MiB received, plus {V2['echoes']} MiB of echoes: "
      f"{V2['pool'] + V2['recv_after'] + V2['echoes']:.2f} MiB per key in all")
print("nonce-matrix variant, estimated from the sizes above (ESTIMATE: no run with the present dealing proof):")
print(f"{'variant':>34} | {'dealing':>9} | {'certify W: as built / by one poster':>36} | {'after decision: sent, received':>30} | total")
for name, dbar, bits in (("G5, 61-bit modulus", 5, 61), ("G5, 63-bit modulus (cap tau = 8)", 5, 63),
                         ("G10, 63-bit modulus", 10, 63)):
    ct, hdr, pool = nm_pool(dbar, bits)
    ring = D * bits / 8
    cert_built = n * ((1 + dbar) * ring + SIG) / MiB
    # one poster publishes W (1 + dbar elements) and three fingerprint polynomials of degree f;
    # every validator sends its share of W to the poster and signs one acknowledgement
    cert_poster = ((1 + dbar) * ring + 3 * (f + 1) * bits / 8 + SIG + n * (SIG + 64)) / MiB
    sent = ring + SIG
    recv = n * sent / MiB
    print(f"{name:>34} | {pool:6.2f} MiB | {cert_built:14.2f} MiB / {cert_poster:5.2f} MiB {'':8s} | "
          f"{sent:9,.0f} B, {recv:5.2f} MiB {'':6s} | {pool + cert_poster + recv:.1f} to {pool + cert_built + recv:.1f} MiB")
ct, hdr, pool = nm_pool(5, 63)
print(f"  (G5 at 63 bits: ciphertext {ct:,.0f} B and header {hdr:,.0f} B per dealer)")
print("with k pools from one session (06-keygen-arith.py section 6; needs f + 4k of the 67 dealers qualified):")
for k in (1, 4, 8):
    built = V2["pool"] / k + V2["recv_after"] + V2["echoes"]
    nm = pool / k + 0.6 + n * (D * 63 / 8 + SIG) / MiB
    print(f"  k = {k}: as built {V2['pool'] / k:.2f} MiB of dealing, {built:.2f} MiB per key in all; "
          f"nonce matrix {pool / k:.2f} MiB of dealing, {nm:.2f} MiB in all")
print("On the path after the decision the nonce-matrix variant sends a third of the bytes in one message")
print("where the scheme as built sends three messages in sequence; before the decision it deals four times")
print("the ring elements (12 against 3).")
