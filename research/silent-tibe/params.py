#!/usr/bin/env python3
"""Sizes and noise budget of construction S (REPORT.md section 4), against the alternatives.

Flooding follows mmCipher (2025/1000) Theorem 5.2 with delta = 1:
  sigma_1 = sigma_0 * sqrt(B),  B = N * (2K) * L1^2,  L1 = l1 bound of one ring element of a member key.
  mmCipher: ternary keys, L1 = d = 256.  Here z = x + c*y with c = +-X^j, so L1 = 2d = 512.
Gaussian parameters in that paper are widths; std = width / sqrt(2 pi).
Correctness (2^-128 two-sided tail, 13.1 std): rounding of v to DV bits costs q/2^(DV+1) outright; the rest is
  flooding y, c1 compression times the key, column rounding times r, and the small cross terms.
Published columns are not rounded (DP = 0): see column_rounding_lsq.py.
"""
import math, json

D = 256
TAIL = 13.1
S0_W = 15.9
S0 = S0_W / math.sqrt(2 * math.pi)

def s_params(N, K, logq, DP=0, DV=2):
    q = 2 ** logq
    L1 = 2 * D
    s1 = S0 * math.sqrt(N * 2 * K) * L1                       # std of flooding
    best = None
    for DU in range(8, logq + 1):
        zvar = 4 / 3                                           # z = x + c*y, x and y ternary
        comp_c1 = q / 2 ** DU / math.sqrt(12) * math.sqrt(K * D * zvar)
        col = (2 ** DP) / math.sqrt(12) * math.sqrt(2) * S0 * math.sqrt(K * D) if DP else 0.0
        cross = math.sqrt(2 * K * D * zvar) * S0
        tot = math.sqrt(s1 ** 2 + comp_c1 ** 2 + col ** 2 + cross ** 2)
        used = (q / 2 ** (DV + 1) + TAIL * tot) / (q / 4)
        if used < 0.95:                                        # 5 % of the budget kept back: the terms are not exactly Gaussian
            best = dict(DU=DU, used=round(used, 3)); break
    if best is None: return None
    c1 = K * D * best["DU"] // 8
    return dict(N=N, K=K, logq=logq, sigma1_std=round(s1), DU=best["DU"], budget_used=best["used"],
                c1=c1, per_member=D * DV // 8, ct=c1 + N * D * DV // 8,
                column=math.ceil(K * D * (logq - DP) / 8), key=K * D * 3 // 8)

def pick(N, K):
    for logq in range(24, 34):
        p = s_params(N, K, logq)
        if p: return p

if __name__ == "__main__":
    rows = []
    for K in (4, 5):
        for N in (128, 256, 512, 1024, 2048):
            rows.append(pick(N, K))
    print("construction S: smallest power-of-two modulus that meets the noise budget")
    print("| rank K | N | log2 q | sigma_1 (std) | c1 bits | budget used | c1 B | ciphertext B | column B | pair B/member/slot | released key B |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for p in rows:
        print(f"| {p['K']} | {p['N']} | {p['logq']} | {p['sigma1_std']:,} | {p['DU']} | {p['budget_used']} | {p['c1']:,} | {p['ct']:,} | {p['column']:,} | {2*p['column']:,} | {p['key']} |")
    print()
    print("bytes per slot, whole committee, for X encrypted transactions in the slot (rank 4 for S)")
    print("| N | X | A: ML-KEM-768 per member | compact wrap, slot identity | S, block-hash identity | T: one lattice IBE per member | C1 v2 (not silent) |")
    print("|---|---|---|---|---|---|---|")
    for N in (128, 256, 1024, 2048):
        p = pick(N, 4)
        for X in (1, 10, 100):
            a = N * 1184 + X * (166 + 1120 * N) + N * 64
            cw = N * p["column"] + X * p["ct"] + N * 64
            s = N * 2 * p["column"] + X * p["ct"] + N * p["key"]
            t = X * (N * 3200) + N * 2944
            c1 = X * 74400 + N * 100314
            print(f"| {N} | {X} | {a:,} | {cw:,} | {s:,} | {t:,} | {c1:,} |")
    json.dump(rows, open("out/params.json", "w"), indent=1)
