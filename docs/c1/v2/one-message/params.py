#!/usr/bin/env python3
"""Parameters of the one-message release (C1'') with the cap on the challenge, for docs/c1/v2/one-message.md.

Run: python3 -I params.py > params.out        (standard library only)

Sections
  1  Smoothing constants at the three error levels the proof uses.
  2  Regularity of [1 | a]: the bound of Lemma REG, and the probability over a that it fails.
  3  The widths: base hint sigma_y, Lemma 1's mask sigma_1, the identity-steering and gadget errors,
     the narrow hint floor, and the dealt wide width; for the two profiles and three trapdoor shapes.
  4  Worst-case decryption noise and the modulus that keeps the margin of the scheme as built.
  5  Core-SVP (primal uSVP, GSA, 0.292 b) of every lattice instance the theorem names.
  6  The terms of Theorem OM at both profiles.

Widths are standard deviations; eta is the smoothing parameter in the same units (theorem.md section 0).
"""
import math
from math import comb, exp, lgamma, log, log2, pi, sqrt

D = 4096
MDEC = 2 ** 11                    # |c0| <= M at both profiles (beta = q / 2^12)
V = (2 * MDEC + 1) ** 2 / 12       # variance proxy of a coefficient of c0 (theorem.md Lemma B step 1)
LN2 = log(2)


def eta(n, le):
    """eta_eps(Z^n) <= sqrt(ln(2n(1+1/eps))/pi)/sqrt(2 pi), eps = 2^-le (sigma units)."""
    return sqrt((log(2 * n) + le * LN2) / pi) / sqrt(2 * pi)


def l2(x):
    return log2(x)


def l2sum(*xs):
    m = max(xs)
    return m + log2(sum(2.0 ** (x - m) for x in xs))


PROF = {
    "P-R4096": dict(n=100, f=33, logQ=36, qbits0=61, m_h=34, sig_s=4.0),
    "P-R4096-N2000": dict(n=2000, f=666, logQ=30, qbits0=62, m_h=667, sig_s=4.0),
}
LQH = 64.0                         # hash queries (H_u, H_x, H_id, ...) and oracle queries Q_O
EPS_OUT, EPS_CAND, EPS_IN = 128, 192, 256
TAU = 8.0                          # cap on max_zeta |c0(zeta)|^2 / (d V)

# ============================================================================== 1
print("== 1. Smoothing constants ==")
for le in (EPS_OUT, EPS_CAND, EPS_IN):
    print(f"  eps = 2^-{le}: eta(Z^4096) = {eta(D, le):.4f}, eta(Z^8192) = {eta(2 * D, le):.4f}")

# ============================================================================== 2
print()
print("== 2. Regularity of [1 | a] (Lemma REG) ==")
print("For uniform a, every nonzero (r, abar r) mod q with ||r||_inf, ||abar r||_inf < B is counted by the")
print("zero set S of r in the NTT domain: if |S| > s0 := d log(sqrt(d) B)/log q no such r exists (norm")
print("argument), otherwise there are at most (2B-1)^(d-|S|) of them and each is hit with probability")
print("(2B-1)^(d-|S|)/q^(d-|S|). Pr[bad a] <= sum over m = d - |S| >= d - s0 of C(d,m) ((2B-1)^2/q)^m.")


def log2_binom(n, k):
    return (lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1)) / LN2


def bad_a(qbits, log2B):
    """log2 of the union bound of Lemma REG for B = 2^log2B."""
    s0 = D * (0.5 * log2(D) + log2B) / qbits
    m0 = max(1, D - math.floor(s0))
    x = 2 * (log2B + 1) - qbits            # log2 ((2B)^2 / q) >= log2((2B-1)^2/q)
    terms = [log2_binom(D, m) + m * x for m in range(m0, D + 1)]
    return l2sum(*terms), m0


REG = {}
for qbits in (61, 62, 63, 64, 65):
    # largest B = c sqrt(q) with Pr[bad a] <= 2^-200
    lo, hi = -10.0, 0.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        p, _ = bad_a(qbits, qbits / 2 + mid)
        if p <= -200:
            lo = mid
        else:
            hi = mid
    lc = lo
    p, m0 = bad_a(qbits, qbits / 2 + lc)
    # eta_eps(Lambda_perp) <= sqrt(ln(2N(1+1/eps))/pi) q / B  (s units), N = 2d; sigma units: / sqrt(2 pi)
    row = {}
    for le in (EPS_CAND, EPS_IN):
        row[le] = eta(2 * D, le) * 2 ** (qbits / 2 - lc)
    REG[qbits] = row
    print(f"  q = 2^{qbits}: B = 2^{lc:.3f} sqrt(q) (Pr[bad a] = 2^{p:.1f}, smallest m = {m0}); "
          f"eta(Lambda_perp(a)) <= 2^{l2(row[EPS_CAND]):.2f} at 2^-192, 2^{l2(row[EPS_IN]):.2f} at 2^-256")
print("  (the note's 0.49 sqrt q was not proved; the count above gives B = 2^-2.2 sqrt q, about one bit of")
print("  width more than the note's 2^32.9, and nothing else in the proof moves: sigma_1 is 2^4 above it)")

# ============================================================================== 3
print()
print("== 3. Widths ==")


ABAR = 5                           # uniform columns of the trapdoor matrix (section 4.4: a unit among the first four)


def gadget(qbits, b_bits, k, l, le):
    """Gadget trapdoor D' = [Abar | G_l - Abar T], Abar in R_q^(1 x 5) uniform, T in R^(5 x (k - l)) (section
    4.4). Every column is a dealt narrow pair. Returns dealt pairs, sigma_u, preimage error. Formulas:
    research/c1-nonce-matrix/scripts/params.py (MP12 Gram-Schmidt sqrt(b^2+1), s1(T) per Ringtail Remark 1,
    approximate gadget error of 2019/1029 Thm B.2), with five rows in T."""
    b = 2.0 ** b_bits
    assert b_bits * k >= qbits
    cols = k - l
    sig0 = sqrt(2) * eta(D, le)
    sigma_g = sqrt(b * b + 1) * eta(D * k, le)
    s1_t = 1.1 * sig0 * (sqrt(ABAR * D) + sqrt(cols * D) + 4.7)
    d_bar = ABAR + cols
    sigma_u = sqrt((sigma_g ** 2 + 1) * s1_t ** 2 + eta(D * d_bar, le) ** 2)
    err = sigma_g * sqrt((b ** (2 * l) - 1) / (b * b - 1)) if l else 0.0
    return dict(name=f"b=2^{b_bits} k={k} l={l}", d_bar=d_bar, dealt=d_bar, sigma_u=sigma_u, err=err,
                sigma_td=sig0)


def gamma_tail(k, x):
    term, acc = exp(-x), 0.0
    for i in range(k):
        acc += term
        term *= x / (i + 1)
    return acc


def tau_u(d_bar, rehash=0.05):
    lo, hi = float(d_bar), 300.0
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if D / 2 * gamma_tail(d_bar, mid) > rehash:
            lo = mid
        else:
            hi = mid
    return hi


def widths(p, qbits, tr):
    Q = 2.0 ** p["logQ"]
    sig0 = sqrt(2) * eta(D, EPS_OUT)                       # Lemma 4 of 2026/1585, one instance
    s_hon2 = p["m_h"] * p["sig_s"] ** 2
    sigma_y = sqrt(Q / (1 / (2 * sig0 ** 2) - 1 / s_hon2))
    dy = (eta(D, EPS_CAND) / sigma_y) ** 2                 # Lemma 7 at 2^-192 per candidate
    reg = REG[qbits][EPS_CAND]
    s1_sq = TAU * D * V * sigma_y ** 2 / (1 - dy) + reg ** 2
    # the commitment in force carries the identity-steering error e (Lemma G width) and the gadget error
    q = 2.0 ** qbits
    sig_id = 1.24 * sqrt(q) * eta(2 * D, EPS_IN)
    fresh_sq = s1_sq + tr["err"] ** 2       # the identity pair (x', x) is hashed and public: it is not in the mask
    # narrow hint floor inside the guess (KLSS form, sigma_0 at 2^-256)
    sig0_in = sqrt(2) * eta(D, EPS_IN)
    sig_e = 2 * sig0_in                                    # fresh narrow width after the dealing proof
    tu = tau_u(tr["d_bar"])
    b_u = tu * D * tr["sigma_u"] ** 2
    floor = sqrt(2 * b_u / (1 / sig0_in ** 2 - 2 / sig_e ** 2))
    fresh = max(sqrt(fresh_sq), floor)
    return dict(sigma_y=sigma_y, sigma_1=sqrt(s1_sq), sig_id=sig_id, fresh=fresh, floor=floor,
                deal=sqrt(2.5) * fresh, sig_e_deal=sqrt(2.5) * sig_e, tau_u=tu, sig0_in=sig0_in)


TRAPS = lambda qbits: [gadget(qbits, 8, -(-qbits // 8), 0, EPS_IN), gadget(qbits, 11, -(-qbits // 11), 3, EPS_IN),
                       gadget(qbits, 16, -(-qbits // 16), 0, EPS_IN)]
GNAME = lambda qbits: f"b=2^11 k={-(-qbits // 11)} l=3"
V2_DEAL = {"P-R4096": 142_401_000_000.0, "P-R4096-N2000": 19_938_100_000.0}   # crates/pqtr-c1 params.rs
W = {}
for name, p in PROF.items():
    print(f"  {name}: Q = 2^{p['logQ']}, m_h = {p['m_h']}; the scheme as built deals sigma_p = 2^{l2(V2_DEAL[name]):.2f}")
    for qbits in range(p["qbits0"], p["qbits0"] + 4):
        for tr in TRAPS(qbits):
            w = widths(p, qbits, tr)
            W[(name, qbits, tr["name"])] = (w, tr)
            print(f"    q = 2^{qbits}, gadget {tr['name']:16s} dealt narrow pairs {tr['dealt']:2d}, sigma_u 2^{l2(tr['sigma_u']):.2f},"
                  f" tau_u {w['tau_u']:.1f}: sigma_y 2^{l2(w['sigma_y']):.2f}, sigma_1 2^{l2(w['sigma_1']):.3f},"
                  f" steering 2^{l2(w['sig_id']):.2f}, gadget err {('2^%.2f' % l2(tr['err'])) if tr['err'] else 'none':>8s},"
                  f" narrow floor 2^{l2(w['floor']):.2f} -> fresh 2^{l2(w['fresh']):.3f}, dealt 2^{l2(w['deal']):.3f}"
                  f" (+{l2(w['deal'] / V2_DEAL[name]):.2f} bits)")
print("  sigma_1^2 = tau d V sigma_y^2/(1 - delta_y) + eta(Lambda_perp)^2 (Lemma 1, statistical route);")
print("  fresh^2 >= sigma_1^2 + gadget^2 (the gadget error joins the mask), fresh >= narrow floor; 'steering' is the")
print("  width of the hashed identity pair (x', x), which adds sigma_x sqrt(d) to the first key block and nothing to the mask.")

# ============================================================================== 4
print()
print("== 4. Worst-case decryption noise (model of research/c1-nonce-matrix/scripts/params.py, gamma = 12.6) ==")
GAMMA, KAPPA, SIGMA_R = 12.6, 128, 1.0


def noise(p, qbits, deal, sig_e_deal=0.0, d_bar=0, sigma_u=0.0, tu=0.0):
    f = p["f"]
    beta = 2.0 ** (qbits - 12)
    worst = f * GAMMA + sqrt(f + 1)
    l2p = worst * deal * sqrt(D)
    l2p += 1.2 * 1.24 * sqrt(2.0 ** qbits) * eta(2 * D, EPS_IN) * sqrt(D) / sqrt(2) if d_bar else 0.0   # x' in z0
    if d_bar:
        l2p += worst * sig_e_deal * sqrt(2 * D * d_bar) * sqrt(tu * D) * sigma_u
    a = SIGMA_R * sqrt(2) * l2p
    c = SIGMA_R * beta / sqrt(12) * sqrt(D)
    return sqrt(a * a + c * c) * sqrt(2 * log(2.0 ** KAPPA * D))


QBITS = {}
for name, p in PROF.items():
    base = noise(p, p["qbits0"], V2_DEAL[name])
    margin0 = (p["qbits0"] - 2) - l2(base)
    print(f"  {name}: as built 2^{l2(base):.2f} against q/4 = 2^{p['qbits0'] - 2}: margin {margin0:.2f} bits")
    for qbits in range(p["qbits0"], p["qbits0"] + 4):
        for tr in TRAPS(qbits):
            w, _ = W[(name, qbits, tr["name"])]
            nz = noise(p, qbits, w["deal"], w["sig_e_deal"], tr["d_bar"], tr["sigma_u"], w["tau_u"])
            mg = (qbits - 2) - l2(nz)
            ok = "keeps" if mg >= margin0 - 0.05 else "short"
            print(f"    q = 2^{qbits}, {tr['name']:16s}: 2^{l2(nz):.2f}, margin {mg:.2f} bits ({ok} the margin)")
            if ok == "keeps" and (name, tr["name"]) not in QBITS:
                QBITS[(name, tr["name"])] = qbits
print("  chosen modulus per (profile, gadget): " + ", ".join(f"{k[0]} {k[1]}: 2^{v}" for k, v in QBITS.items()))

# ============================================================================== 5
print()
print("== 5. Core-SVP of the instances (primal uSVP, GSA, 0.292 b; docs/c1/v2/scripts/fast.py) ==")


def delta(b):
    return ((pi * b) ** (1 / b) * b / (2 * pi * math.e)) ** (1 / (2 * (b - 1)))


def primal(qbits, n, mmax, s):
    lq = qbits * LN2
    for b in range(60, 4000, 5):
        lb = log(delta(b))
        for m in range(max(50, b - n), mmax + 1, 32):
            d = n + m + 1
            if log(s) + 0.5 * log(b) <= (2 * b - d - 1) * lb + (m / d) * lq:
                return 0.292 * b
    return float("inf")


CS = {}
for qbits in range(61, 70):
    sig0 = sqrt(2) * eta(D, EPS_OUT)
    sig0_in = sqrt(2) * eta(D, EPS_IN)
    rows = [("key RLWE, sigma_0 (Lemma 4)", sig0), ("narrow MLWE / trapdoor RLWE, sigma at 2^-256", sig0_in),
            ("encryption RLWE, sigma_r = 1", 1.0)]
    out = []
    for lab, s in rows:
        c = primal(qbits, D, D, s)
        CS[(qbits, lab)] = c
        out.append(f"{lab}: {c:.1f}")
    print(f"  q = 2^{qbits}: " + "; ".join(out))
print("  (one sample, m <= d. The estimator of docs/c1/scripts/ESTIMATES.md was not run here; this model is")
print("  0.6 bit above it at the scheme's own instance.)")

# ============================================================================== 6
print()
print("== 6. Terms of Theorem OM at the full budget, Q_H = Q_O = 2^64 ==")
for name, p in PROF.items():
    qbits = min([v for (nm, g), v in QBITS.items() if nm == name and g.startswith("b=2^11")] or [p["qbits0"] + 3])
    tr_name = GNAME(qbits)
    w, tr = W[(name, qbits, tr_name)]
    n, f, lQ = p["n"], p["f"], p["logQ"]
    blocks = 1 + math.ceil(2 * D * tr["dealt"] / 16384)
    N_h = l2(n + 2 ** lQ * (2 * f + 1) * blocks)
    eps_L = l2sum(l2(n) + LQH - 256, -128, -130, -128)
    sumJ = l2sum(LQH, lQ)                                   # sum over pools of (J_pi + 1) <= Q_H + Q
    sumJ2 = 2 * sumJ                                        # sum of (J_pi + 1) J_pi <= (Q_H + Q)^2
    rows = [
        ("N_h eps_L (honest dealings, Lemma L; %d blocks per Prep dealing)" % blocks, N_h + eps_L),
        ("Lemma 1: 4 eps + 2(4 Q_c eps_cand + 2 Q_c eps_cand)  [statistical route]",
         l2sum(2 - EPS_OUT, 1 + l2sum(2 + LQH - EPS_CAND, 1 + LQH - EPS_CAND))),
        ("regularity of a fails (Lemma REG)", -200.0),
        ("inside the guesses: (Q_H + Q)^2 (eps_pre + eps_smp + 2 eps_conv + eps_reg) at 2^-256",
         sumJ2 + l2(6) - EPS_IN),
        ("inside the guesses: (Q_H + Q) 2(k+l) eps for the narrow Hint-MLWE", sumJ + l2(4 * tr["dealt"]) - EPS_IN),
        ("inside the guesses: (Q_H + Q) (d/q)^4, no unit among four uniform columns", sumJ + 4 * (12 - qbits)),
        ("early hash queries on a W not yet certified: Q_H^2 q^-d", 2 * LQH - D * qbits),
    ]
    tot = l2sum(*[r[1] for r in rows])
    print(f"  {name} (gadget {tr_name}, q = 2^{qbits}):")
    for lab, v in rows:
        print(f"    {lab}: 2^{v:.2f}")
    print(f"    statistical total 2^{tot:.2f}  (theorem.md's terms for signatures, envelopes, samplers, the decoder and")
    print(f"    the challenge are unchanged and below this)")
    c_key = CS[(qbits, "key RLWE, sigma_0 (Lemma 4)")]
    c_in = CS[(qbits, "narrow MLWE / trapdoor RLWE, sigma at 2^-256")]
    print(f"    computational: Adv^RLWE_sigma0 once (Core-SVP {c_key:.1f}); (Q_H + Q) = 2^{sumJ:.2f} times"
          f" [Adv^MLWE narrow ({tr['dealt']} samples) + {tr['d_bar'] - ABAR} Adv^RLWE trapdoor] (Core-SVP {c_in:.1f}),"
          f" reading 2^-{c_in - sumJ - l2(tr['dealt'] + tr['d_bar']):.1f} if Core-SVP bits were advantages")
