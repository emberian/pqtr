#!/usr/bin/env python3
"""Crude sizes of signature-based witness encryption (SWE) over the Boneh-Chen-Datta synchronous signature
(eprint 2026/2121), used as a silent threshold IBE: release = the member's signature on (slot h, block hash),
ciphertext = one common dual-Regev part under A_h plus one small wrap per member carrying its Shamir share.

Formulas: 2026/2121 Theorem 4.1 eqs (10)-(11) and Section 8, with the paper's concrete choices
d = 128, q = 2^160, b = 2^40, gamma' = 5, gamma = 10 for the omega(sqrt(log)) terms. Module rank n = 28 is
inferred (not stated in the paper's Section 8): it makes the single opening proof match Table 2 within ~15 %.
  w = n*ceil(log_b q), m_bar = 2w, m = m_bar + w
  s' = gamma' * sqrt(d m) * sqrt(1 + b^2) * sqrt(log2 l)          s = gamma * sqrt(l d m) * s'
  release   = sigma in R_q + tau in R^m, tau Gaussian of width ~ s (rANS: m d log2(s) bits + d log2 q)
  ciphertext common part = A_h^T s + e in R_q^m, keeping log2(s sqrt(m d)) + 6 bits per coefficient
  per-member wrap = d coefficients at 2 bits (32 B), or 4 B with ramp-packed shares
  public key = two commitments in R_q^n;  CRS = T* in R^{(l m + w) x l w}, entries width ~ s'
Everything here is [INFERRED]; security of the encryption needs LWE for A_h with T* public (see REPORT.md).
"""
import math

d, logq, logb, n, gp, g = 128, 160, 40, 28, 5.0, 10.0
w = n * math.ceil(logq / logb); mbar = 2 * w; m = mbar + w
print(f"n = {n}, w = {w}, m = {m} ring elements of degree {d}, q = 2^{logq}")
print("| slots per key l | log2 s' | log2 s | release B | WE common part B | pk B (2 commitments) | CRS B |")
print("|---|---|---|---|---|---|---|")
for l in (32, 1024, 2 ** 12, 2 ** 24):
    lsp = math.log2(gp) + 0.5 * math.log2(d * m) + logb + 0.5 * math.log2(math.log2(l))
    ls = math.log2(g) + 0.5 * math.log2(l * d * m) + lsp
    release = (m * d * (ls + 0.5) + d * logq) / 8
    keep = ls + 0.5 * math.log2(m * d) + 6
    common = m * d * keep / 8
    pk = 2 * n * d * logq / 8
    crs = (l * m + w) * l * w * d * (lsp + 2) / 8
    print(f"| {l:,} | {lsp:.1f} | {ls:.1f} | {release:,.0f} | {common:,.0f} | {pk:,.0f} | {crs:.2e} |")
