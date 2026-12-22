#!/usr/bin/env python3
"""Sizes of ramp-packed sliced wraps (RPW) on construction S / the compact wrap, against the alternatives.

c1, modulus and column sizes come from ../silent-tibe/params.py unchanged (RPW does not touch keys or flooding).
Per-member wrap = f payload bits at DV = 2 bits each. kappa = 256 bits, ell = ceil(256/f) symbols per polynomial.
Privacy thresholds for reconstruction threshold t:
  information-theoretic : t - ell            (any t - ell shares are uniform)
  2^128 key search      : t - ceil(128/f)    (t - j shares leave j*f bits of kappa)
  2^256 key search      : t - ell            (Grover-safe reading of the same count)
Field: GF(2^f) needs N + ell + 1 <= 2^f, so f >= f_min(N).
Run: python3 rpw_params.py   (writes out/rpw_params.md)
"""
import math, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "silent-tibe"))
from params import pick                                   # noqa: E402

DV, AEAD = 2, 16
C1V2_CT, A_FIX, A_PER, T_PER = 74_400, 166, 1_120, 3_200

def f_min(N):
    f = 8
    while (1 << f) < N + math.ceil(256 / f) + 1: f += 1
    return f

def row(N, f, t):
    p = pick(N, 4); ell = math.ceil(256 / f)
    ct = p["c1"] + N * f * DV / 8 + AEAD
    return dict(N=N, f=f, ell=ell, t=t, priv_it=t - ell, priv_128=t - math.ceil(128 / f),
                per_member=f * DV / 8, ct=ct, S_ct=p["ct"] + AEAD, logq=p["logq"], column=p["column"], key=p["key"])

lines = []
P = lines.append
P("## RPW ciphertext against S, per transaction (t = 2N/3 rounded up)\n")
P("| N | share bits f | bytes per member | ciphertext | S ciphertext | privacy (info-theoretic) | privacy (2^128 search) | t |")
P("|---|---|---|---|---|---|---|---|")
for N in (128, 256, 512, 1024, 2048):
    t = math.ceil(2 * N / 3)
    for f in sorted({f_min(N), 16, 32, 128, 256}):
        r = row(N, f, t)
        P(f"| {N} | {f} | {r['per_member']:g} | {r['ct']:,.0f} | {r['S_ct']:,} | t-{r['ell']} = {r['priv_it']} | t-{t - r['priv_128']} = {r['priv_128']} | {t} |")
P("\nf = 256 is S itself. f = 128 is an exact threshold at a 2^128 key search (the level of S's rank-4 lattice side).\n")

P("## Where a linear ciphertext stops beating C1 v2 (74,400 B, n = 100, not silent)\n")
P("| bytes per member | crossover N |")
P("|---|---|")
for f in (12, 16, 32, 128, 256):
    P(f"| {f * DV / 8:g} (f = {f}) | {(C1V2_CT - 1408 - AEAD) / (f * DV / 8):,.0f} |")

P("\n## Whole committee, bytes per slot, X encrypted transactions\n")
P("Stream = registered columns (one per slot for the compact wrap, slot identity; a pair for S, block-hash identity). Release = N keys of 384 B.\n")
P("| N | X | compact wrap + RPW(f=16) | S + RPW(f=16) | S (64 B/member) | A (ML-KEM per member) | C1 v2 (release + ct only) |")
P("|---|---|---|---|---|---|---|")
for N in (128, 256, 1024, 2048):
    p = pick(N, 4); r = row(N, 16, math.ceil(2 * N / 3))
    for X in (1, 10, 100, 1000):
        cw = N * p["column"] + N * p["key"] + X * r["ct"]
        s_rpw = N * 2 * p["column"] + N * p["key"] + X * r["ct"]
        s = N * 2 * p["column"] + N * p["key"] + X * r["S_ct"]
        a = N * 1184 + X * (A_FIX + A_PER * N) + N * 64
        c1 = X * C1V2_CT + N * 100_314
        P(f"| {N} | {X} | {cw/1e6:.2f} MB | {s_rpw/1e6:.2f} MB | {s/1e6:.2f} MB | {a/1e6:.2f} MB | {c1/1e6:.2f} MB |")

P("\n## BFT reading: privacy against f_c = floor((N-1)/3), liveness with f_c absent (t = N - f_c), smallest field\n")
P("| N | t | f | bytes per member | ciphertext | privacy threshold (info-theoretic) | margin over f_c |")
P("|---|---|---|---|---|---|---|")
for N in (128, 256, 512, 1024, 2048):
    fc = (N - 1) // 3; t = N - fc; f = f_min(N); r = row(N, f, t)
    P(f"| {N} | {t} | {f} | {r['per_member']:g} | {r['ct']:,.0f} | {r['priv_it']} | {r['priv_it'] - fc} |")

txt = "\n".join(lines)
print(txt)
os.makedirs(os.path.join(HERE, "out"), exist_ok=True)
open(os.path.join(HERE, "out", "rpw_params.md"), "w").write(txt + "\n")
