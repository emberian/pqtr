#!/usr/bin/env python3
"""The statistical terms of theorem.md Theorem 1 at the two profiles, at the full release budget.

Standard library only; imports gauss_tables.py (same directory) for the sampler terms.
Budgets used for the printed figures: Q_O = Q_H = 2^64 hash queries, N_dec = 2^64 decodings.
"""
import math
from math import comb, log2
import gauss_tables as G

def l2sum(*xs):
    m = max(xs); return m + log2(sum(2.0 ** (x - m) for x in xs))

PROF = {
    'P-R4096':       dict(n=100,  f=33,  logQ=36, qbits=61, q=0x1fff_ffff_fffd_e001, t1=6),
    'P-R4096-N2000': dict(n=2000, f=666, logQ=30, qbits=62, q=0x3fff_ffff_ffff_0001, t1=42),
}
EPS = -128.0
LQO = 64.0; LND = 64.0
M = 2 * 4096 + 384 + 4096 + 384     # coordinates of a Prep dealing: both blocks under one family (dealproof.rs)

for name, p in PROF.items():
    n, f, logQ, q, t1 = p['n'], p['f'], p['logQ'], p['q'], p['t1']
    lq = log2(q)
    eps_conv = EPS                       # eps/(1-eps)
    eps_smp = EPS + 2                    # 4 eps + 4 eps^2
    eps_L = l2sum(log2(n) + LQO - 256, -128, -130, eps_conv)
    P = logQ                             # one Prep session per budgeted pool
    N_h = log2(n + 2 * (2 ** P) * (2 * f + 1))
    N_e = log2((n + (2 ** P) * (2 * f + 1)) * n)
    widths = G.PROFILES[name]
    per = {}
    for label, sig in {"s": widths['s'], "p": widths['p'], "pp": widths['pp'],
                       "ys": 2 * math.sqrt(G.B_R[8192]) * widths['s'],
                       "yp": 2 * math.sqrt(G.B_R[8192]) * widths['p'],
                       "y3": 2 * math.sqrt(G.B_R[4096]) * widths['pp'], "r": 1.0}.items():
        per[label] = G.sample_sd(sig)[5]
    g_dkg = log2(8192 * per['s'] + 384 * per['ys'])
    g_prep = log2(8192 * per['p'] + 4096 * per['pp'] + 384 * per['yp'] + 384 * per['y3'])
    g_enc = log2(5 * 4096 * per['r'])
    g_all = l2sum(log2(n) + g_dkg, P + log2(2 * f + 1) + g_prep)
    lC = log2(comb(n - 1, f + 2))
    cons_A = l2sum(2 * LQO - 255, LQO + lC + t1 * (log2(M) - lq))
    cons_384 = l2sum(2 * LQO - 255, LQO + lC - 384)
    cons_sync = l2sum(2 * LQO - 255, LQO + log2(n - 2 * f - 1) - 384)
    dec3 = LND + log2(f) - 3 * lq
    dec4 = LND + log2(f) - 4 * lq
    rel = logQ + log2(6) + EPS           # Q (2 eps_conv + eps_smp), eps^2 dropped
    hint = log2(6) + EPS                 # 4 eps + 2 delta_hint
    mh = log2(2 * (n - 2 * f - 1)) + eps_conv
    env = N_e + LQO - 256
    print(f"{name}: n = {n}, f = {f}, Q = 2^{logQ}, log2 q = {lq:.4f}")
    print(f"  eps_L 2^{eps_L:.2f}; N_h 2^{N_h:.2f}; N_h eps_L 2^{N_h + eps_L:.2f}")
    print(f"  eps_gauss: DKG dealing 2^{g_dkg:.2f}, Prep dealing 2^{g_prep:.2f}, challenge 2^{g_enc:.2f}; all honest dealings 2^{g_all:.2f}")
    print(f"  releases Q(2 eps_conv + eps_smp) 2^{rel:.2f}; 4 eps + 2 delta_hint 2^{hint:.2f}; 2(m_h - 1) eps_conv 2^{mh:.2f}")
    print(f"  N_e 2^{N_e:.2f}; N_e Q_H 2^-256 2^{env:.2f}")
    print(f"  log2 C(n-1, f+2) = {lC:.1f}; combination term per query 2^{lC + t1 * (log2(M) - lq):.1f}")
    print(f"  eps_cons (masked combinations, t1 = {t1}) 2^{cons_A:.2f}")
    print(f"  eps_cons (384 rows, union over subsets) 2^{cons_384:.2f}   [per query 2^{lC - 384:.1f}]")
    print(f"  eps_cons (384 rows, Hold = H) 2^{cons_sync:.2f}")
    print(f"  eps_dec = N_dec f q^-3 2^{dec3:.2f}  (q^-4: 2^{dec4:.2f})")
    total = l2sum(N_h + eps_L, g_all, rel, hint, mh, env, cons_A, dec3, g_enc)
    print(f"  statistical total, new dealing proof: 2^{total:.2f}")
    total_i = l2sum(N_h + eps_L, g_all, rel, hint, mh, env, cons_384 if n == 100 else cons_sync, dec3, g_enc)
    print(f"  statistical total, echo only ({'every schedule' if n == 100 else 'Hold = H only'}): 2^{total_i:.2f}")
