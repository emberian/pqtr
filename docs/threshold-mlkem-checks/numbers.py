"""Exact numbers of "Stock ML-KEM Keys Without a Dealer".

    python3 -I numbers.py

Sizes of shares, degrees and quorums of the parameter sets, the error terms of the checks, the bounds on a
failed packed release, the distance of z from uniform, and the ratios of the measured traffic. Measured bytes
are read from docs/MPC_BENCH.txt (written by crates/pqtr-mpc/research/bench.sh); the constant Z_ELEMS is read
from the source. Everything else is arithmetic on the parameters printed beside it.
"""
import re
from fractions import Fraction
from math import comb, log2
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
Q = 3329
EXT = 13                                       # K = GF(3329^13)


def const(name, file):
    m = re.search(rf"const {name}: \w+ = (\d+);", (REPO / "crates/pqtr-mpc/src" / file).read_text())
    return int(m[1])


def lg(x):
    """log2 of a positive fraction whose terms are too long for a float."""
    x = Fraction(x)
    s = x.numerator.bit_length() - x.denominator.bit_length()
    return s + log2(float(x / (Fraction(2) ** s)))


Z = const("Z_ELEMS", "release.rs")
COEFFS = 3 * 256                               # ML-KEM-768: k = 3 polynomials of 256 coefficients
K = Q ** EXT

print("== key and shares")
print(f"coefficients of s and e: 2 x {COEFFS} = {2 * COEFFS:,}; bits: 4 x {2 * COEFFS:,} = {4 * 2 * COEFFS:,}")
for label, ls in [("unpacked", 1), ("packed, stored width 2 (n = 31)", 2), ("packed, stored width 4 (n = 64)", 4),
                  ("packed, stored width 8 (n = 100)", 8), ("packed, stored width 128 (n = 2000)", 128)]:
    elems = COEFFS // ls + Z
    print(f"release share, {label}: {COEFFS}/{ls} + {Z} = {elems} field elements of 12 bits = {(12 * elems + 7) // 8:,} bytes")

print("== z")
N, M = Q ** Z, 2 ** 256
b = N % M
zeta = Fraction(b * (M - b), N * M)
print(f"N = {Q}^{Z}: log2 N = {lg(N):.1f}")
print(f"distance of (sum r_i q^i) mod 2^256 from uniform = b(2^256 - b)/(N 2^256), b = N mod 2^256: log2 = {lg(zeta):.2f}; below 2^-148: {zeta < Fraction(1, 2 ** 148)}")

print("== the challenge field")
print(f"|K| = {Q}^{EXT}: log2 = {lg(K):.2f}; 1/|K| below 2^-152: {Fraction(1, K) < Fraction(1, 2 ** 152)}; element size {(12 * EXT + 7) // 8} bytes")
print(f"salt space of the opening commitment, {Q}^22: log2 = {lg(Q ** 22):.1f}")

print("== parameter sets (f = (n - 1) div 3)")
for n, ell, ls in [(100, 12, 8), (2000, 192, 128)]:
    f = (n - 1) // 3
    D, Dc, Ds = f + ell - 1, f + 2 * ell - 2, f + ls - 1
    print(f"n = {n:,}, f = {f}, keys per sharing {ell}, stored width {ls}: D = {D:,}, D_c = {Dc:,}, D_s = {Ds}, 2f = {2 * f:,}")
    print(f"  members that send square shares, 2D + 1 = {2 * D + 1:,}; quorum of the opening, f + D_c + 1 = {f + Dc + 1:,}; members that may be missing from it, n - f - D_c - 1 = {n - f - Dc - 1}")
    print(f"  release: 2f + 1 = {2 * f + 1:,} agreeing votes; missing plus wrong voters tolerated, n - 2f - 1 = {n - 2 * f - 1}")
    a, d = 2 * f + 1, Ds
    p = Fraction(f, (a - d) * Q)
    print(f"  one draw loses the key with probability at most f/((2f + 1 - D_s) q) = {f}/({a - d} x {Q}): log2 = {lg(p):.2f}; eight draws: log2 = {8 * lg(p):.1f}; below 2^-91: {p ** 8 < Fraction(1, 2 ** 91)}")
print(f"basis of the unpacked square step at n = 100: 2f + 1 = {2 * 33 + 1}; honest members of a basis at least f + 1 = {33 + 1}")

print("== checks")
for label, levels in [("one chunk, 6,192 rows", [19, 19, 19]), ("eight chunks, 49,536 rows", [37, 37, 38])]:
    num = 1 + sum(2 * g - 2 for g in levels)
    print(f"square-check compression, {label}, groups per level {levels}: (1 + sum(2g - 2))/|K| = {num}/|K|: log2 = {lg(Fraction(num, K)):.1f}")
print(f"dead slots: C(6192, 49)/{Q}^49: log2 = {lg(Fraction(comb(6192, 49), Q ** 49)):.1f}")
for n, R in [(100, 6192), (2000, 6192), (2000, 8 * 6192)]:
    f = (n - 1) // 3
    e = f
    num = R * ((2 * e + f + 1) * e + 1) + e
    print(f"first check with corruption after the coin, n = {n:,}, e = f = {f}, R = {R:,} rows: (R((2e + f + 1)e + 1) + e)/|K|: numerator log2 = {lg(num):.1f}, bound log2 = {lg(Fraction(num, K)):.1f}")

print("== measured traffic (docs/MPC_BENCH.txt)")
rows = {}
for line in (REPO / "docs/MPC_BENCH.txt").read_text().split("$ mpc_bench --")[0].splitlines():
    c = [x.strip() for x in line.strip().strip("|").split("|")]
    if len(c) > 12 and c[0].isdigit():
        rows[(int(c[0]), int(c[2]), int(c[4]))] = {"sent": int(c[6]), "chain": int(c[10]), "vote": int(c[12]), "rounds": int(c[14])}
u, p = rows[(100, 1, 8)], rows[(100, 12, 96)]
print(f"n = 100, unpacked, 8 keys in the session: {u['sent']:,} bytes sent per validator per key ({u['sent'] / 1000:.1f} kB), {u['rounds']} rounds, vote {u['vote']:,} bytes")
print(f"n = 100, packed, 96 keys in the session: {p['sent']:,} bytes sent per validator per key ({p['sent'] / 1000:.1f} kB), {p['rounds']} rounds, vote {p['vote']} bytes, chain {p['chain']:,} bytes per key ({p['chain'] / 1000:.1f} kB)")
print(f"ratio of the two: {u['sent'] / p['sent']:.2f}; ratio of the votes: {u['vote'] / p['vote']:.2f}")
u1 = rows[(100, 1, 1)]
print(f"n = 100, unpacked, 1 key in the session: {u1['sent']:,} bytes ({u1['sent'] / 1000:.1f} kB)")
