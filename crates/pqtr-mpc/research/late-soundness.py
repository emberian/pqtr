#!/usr/bin/env python3
"""Soundness of the checks of pqtr-mpc's key generation when validators are corrupted after the
check coin, computed from the code's own parameters.

    python3 -I crates/pqtr-mpc/research/late-soundness.py     (from the repository root)

The constants are read from the sources (and the script stops if a formula it relies on is no
longer written there): EXT_DEG, Z_ELEMS, BITS_PER_KEY, main_rows_for, the rows of family 0 of
an unpacked key-generation session, the packed degrees and the default widths.

Notation: n validators, f = floor((n - 1) / 3), a corrupt from the start, e corrupted after the
coin, a + e <= f; K = GF(3329^13); R the rows combined by the degree check.

Unpacked, after the repair (every dealt row has degree f; the square check's blind assembled
from them; docs/horizon/04-precoin-commitment.md Theorem 2): per attempt
    eps <= (R ((2e + f + 1) e + 1) + e) / |K|      the degree check under late corruption
                                                    (c1_error_caught_late, machine-checked)
         + 1 / |K|                                 the square check, its polynomial then fixed
         + f * keys / |K|                          an anchored share committed wrong passes its
                                                    fingerprint (Theorem 4; plus hash collisions)
The worst case is a = 0, e = f. The literature's form of the first term is 2 (n - a) / |K| per
check (ePrint 2020/654, Theorem 3.1 and section 8.1).

Unpacked, before the repair (family 1 dealt at degree 2f, checked by C2): the two degree-2f
checks pass after a late corruption at a challenge pair of the late set's own, so the bound is a
union over the late sets: N / |K|^2 with N = sum_{i <= e} C(n - a, i) (C2 and the square check
are two independent conditions on the same set), and N / |K| for the model that has only the
square check (the stopped worker's theory).
"""
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "crates/pqtr-mpc/src"


def grab(file, pattern, what):
    text = (SRC / file).read_text()
    m = re.search(pattern, text)
    if not m:
        sys.exit(f"{file}: {what} is not written as this script expects; update the script")
    return m


EXT_DEG = int(grab("ext.rs", r"pub const EXT_DEG: usize = (\d+);", "EXT_DEG").group(1))
Z_ELEMS = int(grab("release.rs", r"pub const Z_ELEMS: usize = (\d+);", "Z_ELEMS").group(1))
a, b = grab("protocol.rs", r"pub const BITS_PER_KEY: usize = (\d+) \* (\d+);", "BITS_PER_KEY").groups()
BITS_PER_KEY = int(a) * int(b)
grab("protocol.rs", r"pub const BLIND: usize = EXT_DEG;", "BLIND")
BLIND = EXT_DEG
grab("lib.rs", r"need \+ \(mean \+ 10\.0 \* mean\.sqrt\(\)\)\.ceil\(\) as usize \+ 32", "main_rows_for")
grab("lib.rs", r"rows: BLIND \+ main_rows \+ rhos\.len\(\) \* release::Z_ELEMS \+ BLIND \* f \+ BLIND \* rhos\.len\(\)", "the rows of family 0")
grab("packed.rs", r"let \(d, dc, ds\) = \(tau \+ ell - 1, tau \+ 2 \* ell - 2, f \+ ell_s - 1\);", "the packed degrees")
grab("lib.rs", r"let widest = \(f / 3 \+ 1\)\.min\(3329usize\.saturating_sub\(n\)\);", "the default width")
grab("lib.rs", r"divisor_of_768_up_to\(2 \* ell / 3\)", "the default stored width")
grab("lib.rs", r"\(n - f\) \* \(n - f\) > n \* \(f \+ ell_s - 1\)", "the Johnson condition of with_widths")
Q = 3329
LOG_K = EXT_DEG * math.log2(Q)


def main_rows_for(k):
    need = k * BITS_PER_KEY
    mean = need / Q
    return need + math.ceil(mean + 10.0 * math.sqrt(mean)) + 32


def family0_rows(f, keys):
    return BLIND + main_rows_for(keys) + keys * Z_ELEMS + BLIND * f + BLIND * keys


def log2_sum_binom(m, e):
    # log2 of sum_{i <= e} C(m, i), by the largest term and the count (exact enough here)
    terms = [math.lgamma(m + 1) - math.lgamma(i + 1) - math.lgamma(m - i + 1) for i in range(e + 1)]
    top = max(terms)
    return (top + math.log(sum(math.exp(t - top) for t in terms))) / math.log(2)


def lg(x):
    return math.log2(x) if x > 0 else float("-inf")


def unpacked():
    print("A. Unpacked key generation (Params::new), per attempt, worst case a = 0, e = f")
    print(f"   |K| = 3329^{EXT_DEG} = 2^{LOG_K:.1f}")
    print("   |    n |   f | keys |     R | after: degree check | + square + anchors | literature 2n/|K| | before: N/|K|^2 (code) | N/|K| (model) |")
    print("   |-----:|----:|-----:|------:|----------:|----------:|-----------:|-----------:|-----------:|")
    for n in [16, 100, 400, 1000, 2000, 3328]:
        f = (n - 1) // 3
        for keys in [1, 8]:
            R = family0_rows(f, keys) - BLIND
            e = f
            deg = R * ((2 * e + f + 1) * e + 1) + e
            total = deg + 1 + f * keys
            lit = 2 * n + 1 + f * keys
            logN = log2_sum_binom(n, e)
            print(f"   | {n:4d} | {f:3d} | {keys:4d} | {R:5d} | 2^{lg(deg) - LOG_K:7.1f} | 2^{lg(total) - LOG_K:7.1f} | 2^{lg(lit) - LOG_K:7.1f} | 2^{logN - 2 * LOG_K:8.1f} | 2^{logN - LOG_K:8.1f} |")
    print("   (a value above 2^0 is no bound)")
    # Where the code before the repair stops being sound: the least n with N / |K|^2 above 2^-128,
    # and above 1.
    first = {}
    for n in range(4, 3329):
        f = (n - 1) // 3
        v = log2_sum_binom(n, f) - 2 * LOG_K
        for limit in (-128, 0):
            if v > limit and limit not in first:
                first[limit] = n
    print(f"   before the repair, N/|K|^2 first exceeds 2^-128 at n = {first[-128]} and 1 at n = {first[0]}")


def widths(n):
    f = (n - 1) // 3
    widest = min(f // 3 + 1, max(3329 - n, 0))
    for ell in range(max(widest, 1), 0, -1):
        if 768 % ell:
            continue
        ell_s = max(w for w in range(1, max(2 * ell // 3, 1) + 1) if 768 % w == 0)
        ok = (ell == 1 or 2 * ell <= f + 2) and n + ell <= 3329 and (768 // ell_s) % 2 == 0 and (n - f) ** 2 > n * (f + ell_s - 1)
        if ok:
            return ell, ell_s
    return 1, 1


def packed():
    print()
    print("B. Packed key generation (Params::packed, default widths), a = 0: late corruptions e tolerated")
    print("   by unique decoding (2e + k + 1 <= n - a, i.e. e <= 2f - k) and whether degree k is inside the")
    print("   Johnson radius ((n - f)^2 > n k), per degree of a check")
    for n in [100, 2000]:
        f = (n - 1) // 3
        ell, ell_s = widths(n)
        tau = max(f, ell - 1)
        d, dc, ds = tau + ell - 1, tau + 2 * ell - 2, f + ell_s - 1
        print(f"   n = {n}, f = {f}, ell = {ell}, ell_s = {ell_s}")
        for name, k in [("f (z rows)", f), ("Ds (stored blocks, the anchors)", ds), ("D (fresh sharings)", d), ("Dc (storage triples, t-hat)", dc), ("2f", 2 * f)]:
            print(f"      {name:34s} k = {k:5d}: unique for e <= {max(2 * f - k, 0):4d} of {f}; inside Johnson: {(n - f) ** 2 > n * k}")


def release():
    print()
    print("C. Release by anchors: c + e <= n - Ds - 1 (c missing, e wrong), against the count rule's c + e <= f")
    for n in [100, 2000]:
        f = (n - 1) // 3
        ell, ell_s = widths(n)
        for label, ds in [("unpacked", f), (f"packed, stored width {ell_s}", f + ell_s - 1)]:
            print(f"   n = {n:4d} {label:24s}: degree {ds:4d}, any {ds + 1:4d} valid votes release; tolerates c + e <= {n - ds - 1:4d} (count rule: {f})")


if __name__ == "__main__":
    unpacked()
    packed()
    release()
