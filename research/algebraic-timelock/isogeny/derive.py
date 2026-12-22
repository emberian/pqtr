#!/usr/bin/env python3
"""Arithmetic on the measurements in out/ and on Table 2 of eprint 2026/2306. No measurement here.

usage: python3 derive.py > out/derive.out
"""
from math import sqrt

U = 67  # degree-two steps per chunk of the public walk

# eprint 2026/2306, Table 2 (serial generation, Apple M3, SageMath): target solve time, T0, T1
TABLE2 = [
    ("1 min", 60, 201, 9),
    ("10 min", 600, 603, 28),
    ("1 h", 3600, 1340, 74),
    ("12 h", 43200, 4757, 239),
    ("1 d", 86400, 6767, 335),
    ("1 wk", 604800, 18090, 874),
    ("1 mo", 2592000, 37252, 1817),
    ("1 yr", 31536000, 129913, 6334),
]
PUZZLE_KB = 302.3 / 74  # size of one base puzzle, from the 1 h row of Table 2

# out/laptop_arm.out, out/desktop_x86.out: per-puzzle path of one full chunk, one core, minimum
CHUNK_MS = {"laptop (M2 Max)": 15.6, "desktop (i9-12900)": 15.1}
CHUNK_S = 0.015

# vectors/p6.txt (SageMath 10.9 on the same laptop, CPU seconds, 6 chunks)
SAGE_SETUP_PER_CHUNK = 41.4938 / 6
SAGE_PGEN = 1.7791
SAGE_SOLVE_PER_CHUNK = 22.1026 / 6
SAGE_E_SHARE = 13.0850 / 22.1026

# out/count_p6.out: GF(p) multiplications per chunk over critical-path depth, two depth models
WORK_OVER_DEPTH = (18.0, 25.0)


def fmt(seconds):
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            return f"{seconds / size:.1f} {unit}"
    return f"{seconds:.1f} s"


print("A. What the prototype's target delays are on one core with the Rust port")
print("   chunk-steps = (T0/67) * T1; paper s/step = target / chunk-steps; port = chunk-steps * 15 ms")
print(f"   {'target':>7} {'T0':>7} {'T1':>5} {'chunk-steps':>11} {'paper s/step':>12} {'port, 1 core':>13} {'ratio':>6}")
for name, target, t0, t1 in TABLE2:
    steps = (t0 // U) * t1
    port = steps * CHUNK_S
    print(f"   {name:>7} {t0:>7} {t1:>5} {steps:>11} {target / steps:>12.2f} {fmt(port):>13} {target / port:>6.0f}")
print(f"   SageMath on our laptop: {SAGE_SOLVE_PER_CHUNK:.2f} CPU s per chunk, of which {100 * SAGE_E_SHARE:.0f}% depends only on the public walk")
print(f"   ratio to the port's 15 ms: {SAGE_SOLVE_PER_CHUNK / CHUNK_S:.0f}")
print()

print("B. Maker cost for S seconds of real secrecy against a solver whose chunk latency is L")
print("   chunk-steps n = S / L = c * T1; maker = c * setup + T1 * pgen, minimal at c = sqrt(n * pgen / setup)")
print(f"   maker figures are the SageMath prototype's: setup {SAGE_SETUP_PER_CHUNK:.2f} CPU s per chunk, pgen {SAGE_PGEN:.2f} CPU s per puzzle")
print(f"   {'secrecy':>8} {'solver latency':>26} {'chunks':>7} {'T1':>7} {'maker (Sage)':>13} {'size':>9} {'1 laptop core opens in':>23}")
cases = [("one core, this port", CHUNK_S)]
for wd in WORK_OVER_DEPTH:
    cases.append((f"depth-limited, x{wd:.0f}", CHUNK_S / wd))
for mult in (10, 30):
    cases.append((f"x25 and multiplier x{mult}", CHUNK_S / 25 / mult))
for name, secrecy in (("1 h", 3600), ("1 d", 86400)):
    for label, latency in cases:
        n = secrecy / latency
        c = sqrt(n * SAGE_PGEN / SAGE_SETUP_PER_CHUNK)
        t1 = n / c
        maker = c * SAGE_SETUP_PER_CHUNK + t1 * SAGE_PGEN
        size_mb = t1 * PUZZLE_KB / 1024
        print(f"   {name:>8} {label:>26} {c:>7.0f} {t1:>7.0f} {fmt(maker):>13} {size_mb:>7.1f}MB {fmt(n * CHUNK_S):>23}")
print()

print("C. Hash-chain reference (leanSeal, as quoted in the timed-release design note)")
print("   maker 0.70 laptop-seconds per second of delay at an assumed 3.5 ns chip; one laptop core opens 6.6 delays late")
for name, secrecy in (("1 h", 3600), ("1 d", 86400)):
    print(f"   {name:>8}: maker {fmt(0.70 * secrecy)}, one core opens in {fmt(6.6 * secrecy)}")
