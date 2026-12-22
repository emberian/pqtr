#!/usr/bin/env python3
"""Arithmetic of docs/c1/v2/small-dealing-proof.md: the number of masked combinations, the
error terms, the proven slack, wire sizes and operation counts.

Run from the repository root:  python3 -I docs/c1/v2/small-dealing-proof/bounds.py
(standard library only; it loads docs/c1/v2/scripts/detection.py for the constants of the
detection lemma, which loads crates/pqtr-tske/research/lemma.py).
"""
import importlib.util
import os
from math import ceil, comb, log2, sqrt

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("detection", os.path.join(HERE, "..", "scripts", "detection.py"))
DET = importlib.util.module_from_spec(spec)
spec.loader.exec_module(DET)

ROWS = 384                 # k: projections per block (params::V3S_ROWS)
D_RING = 4096
T2 = 4                     # projected combinations
SIG = 3309                 # ML-DSA-65 signature (pqtr_core::sig::SIG_LEN)
HEADER_FIXED = 25 + 8 + 64 + SIG      # sim::header_wire_bytes without the proofs
PROFILES = (               # name, q, q_bits, the largest f the profile's analysis covers, honest DKG dealers it needs
    ("P-R4096", 0x1FFF_FFFF_FFFD_E001, 61, 33, 34),
    ("P-R4096-spec-Q40", 0x1FFF_FFFF_FFFD_E001, 61, 33, 34),
    ("P-R4096-N2000", 0x3FFF_FFFF_FFFF_0001, 62, 666, 667),
)
SHAPES = ((100, 33), (1000, 333), (2000, 666))
PREP_BLOCKS = (2 * D_RING, D_RING)    # (p0, p1) and p3
DKG_BLOCKS = (2 * D_RING,)            # (s', s)
TAIL = 192                 # every per-query term is at most 2^-TAIL

def t_any(n, f, q, dim_max=2 * D_RING, tail=TAIL):
    """Least t with C(n-1, f+2) (M/q)^t <= 2^-tail, M = dim_max + ROWS."""
    m = dim_max + ROWS
    subsets = log2(comb(n - 1, f + 2))
    per = log2(q) - log2(m)
    t = ceil((subsets + tail) / per)
    # The definition, in integers: the least t with C(n-1, f+2) M^t 2^tail <= q^t.
    exact = 0
    while comb(n - 1, f + 2) * m ** exact * 2 ** tail > q ** exact:
        exact += 1
    assert t == exact, (n, f, t, exact)
    return t, subsets, per

def depth(n):
    return (n - 1).bit_length() if n > 1 else 0          # log2 of n rounded up to a power of two

def packed(count, q_bits):
    return (count * q_bits + 7) // 8

def sizes(n, f, q_bits, blocks, dealers, t1, old):
    dep = depth(n)
    header, env_pt = HEADER_FIXED, 0
    for dim in blocks:
        if old:
            header += 32 + packed(ROWS * (f + 1), q_bits)
            env_pt += packed(dim, q_bits) + packed(ROWS, q_bits) + 32 + 5 + 32 * dep
        else:
            header += 32 + packed(t1 * (f + 1) + ROWS + T2 * f, q_bits)
            env_pt += packed(dim, q_bits) + packed(ROWS, q_bits) + packed(t1, q_bits) + 32 + 5 + 32 * dep
    envelope = 25 + 8 + (env_pt + 48) + 4 + 32 * dep
    return header, envelope, dealers * (header + envelope), header + n * envelope

def fmt(b):
    if b >= 2 ** 30:
        return f"{b / 2 ** 30:.2f} GiB"
    if b >= 2 ** 20:
        return f"{b / 2 ** 20:.2f} MiB"
    return f"{b / 1000:.1f} kB"

def main():
    print("== 1. masked combinations t1 = least t with C(n-1, f+2) (M/q)^t <= 2^-192, M = 2d + 384 = 8576 ==")
    table = {}
    for name, q, q_bits, max_f, need in PROFILES:
        for n, f in SHAPES:
            t, subsets, per = t_any(n, f, q)
            table[(name, n)] = t
            covered = f <= max_f and n - 2 * f >= need
            print(f"{name:17s} n = {n:4d} f = {f:3d}: log2 C(n-1, f+2) = {subsets:7.1f}; bits per combination "
                  f"log2(q/M) = {per:.2f}; t1 = {t:2d}; term = 2^{subsets - t * per:.1f}"
                  f"{'' if covered else '   (Setup::try_new refuses this (n, f) for the profile)'}")
    print("for the block p3 (M = 4480) the same t1 gives a smaller term; one t1 per session is used")
    for n, f in SHAPES:
        t, subsets, per = t_any(n, f, PROFILES[2][1], tail=TAIL + 64)
        print(f"   (for 2^-256 per query at q of 62 bits: n = {n}: t1 = {t})")

    print("\n== 2. what the projected combinations alone leave open: subsets against q^(2 t2), t2 = 4 ==")
    for n, f in SHAPES:
        for q_bits in (61, 62):
            subsets = log2(comb(n - 1, f + 2))
            print(f"n = {n:4d}, q of {q_bits} bits: log2 of expected accepting inconsistent (f+2)-sets for arbitrary shares "
                  f"= {subsets:.1f} - {2 * T2 * q_bits} = {subsets - 2 * T2 * q_bits:.1f}")
    print("union over (f+2)-subsets against one separation event of probability 2^-384 (today's proof):")
    for n, f in SHAPES:
        print(f"n = {n:4d}: {log2(comb(n - 1, f + 2)):.1f} - 384 = {log2(comb(n - 1, f + 2)) - 384:.1f}")

    print("\n== 3. error terms per random-oracle query, and for Q queries ==")
    for name, q, q_bits, _, _ in PROFILES[::2]:
        lq = log2(q)
        proj = -T2 * lq
        print(f"{name}: combination term <= 2^-192 (by the choice of t1); detection 2^-192 (Lemma D, rho = 41.80); "
              f"projected combinations q^-{T2} = 2^{proj:.1f}; separation (only when t1 = 0) 2^-384")
        for lg in (64, 128):
            coll = 2 * lg - 255
            terms = [lg - 192, lg - 192, lg + proj]
            total = log2(sum(2.0 ** t for t in terms) + 2.0 ** coll)
            print(f"   Q = 2^{lg}: hash collisions Q^2/2^255 = 2^{coll}; combination 2^{terms[0]}; detection 2^{terms[1]}; "
                  f"projected 2^{terms[2]:.1f}; sum {'>= 1 (void)' if total >= 0 else f'2^{total:.1f}'}")

    print("\n== 4. proven slack (theorem.md Corollary D; one candidate per R-query, so no union) ==")
    for bits in (128, 192, 256):
        rho, u, _ = DET.best_rho(ROWS, bits)
        row = [f"lambda = {bits}: rho = {rho:.2f} (u = {u})"]
        for dim, label in ((8192, "(s', s), (p0, p1)"), (4096, "p3")):
            bp = DET.norm_bound(ROWS, dim)
            row.append(f"{label}: B' = {bp:.1f} sigma, slack {bp / sqrt(rho) / sqrt(dim):.3f}")
        print("; ".join(row))
    print("if the polynomial were not fixed before R, a union over C(n-1, f+1) candidates would ask for lambda =")
    for n, f in SHAPES:
        print(f"   n = {n}: 192 + {log2(comb(n - 1, f + 1)):.1f}")

    print("\n== 5. wire sizes (bytes): today, the design (t1 of section 1), projected combinations only (t1 = 0) ==")
    for name, q, q_bits, max_f, need in PROFILES:
        for n, f in SHAPES:
            t1 = table[(name, n)]
            for session, blocks, dealers in (("Prep", PREP_BLOCKS, 2 * f + 1), ("DKG", DKG_BLOCKS, n)):
                old = sizes(n, f, q_bits, blocks, dealers, 0, True)
                new = sizes(n, f, q_bits, blocks, dealers, t1, False)
                syn = sizes(n, f, q_bits, blocks, dealers, 0, False)
                print(f"{name:17s} n = {n:4d} {session:4s} ({dealers:4d} dealers, t1 = {t1:2d}): "
                      f"header {old[0]:>9,d} -> {new[0]:>8,d} ({old[0] / new[0]:.1f}x) | t1=0: {syn[0]:>7,d} ({old[0] / syn[0]:.0f}x); "
                      f"envelope {old[1]:,d} -> {new[1]:,d}; "
                      f"received per validator {fmt(old[2])} -> {fmt(new[2])} ({old[2] / new[2]:.2f}x) | t1=0: {fmt(syn[2])} ({old[2] / syn[2]:.1f}x); "
                      f"sent per dealer {fmt(old[3])} -> {fmt(new[3])}")

    print("\n== 6. operation counts against the measured kernels (docs/reports/pqtr-c1-v2.md section 9; batched-dealing.md section 4) ==")
    # hash and signature: 0.51 ms for the 202,574 B header, 8.14 ms for the 3,973,454 B header.
    h100 = sizes(100, 33, 61, PREP_BLOCKS, 67, 0, True)[0]
    h2000 = sizes(2000, 666, 62, PREP_BLOCKS, 1333, 0, True)[0]
    per_byte = (8.14 - 0.51) / (h2000 - h100)
    fixed = 0.51 - per_byte * h100
    muladd = 0.4 / (2 * ROWS * 667)          # ms per lazy multiply-add: 768 polynomials at one point in 0.4 ms
    print(f"hash of a header: {fixed:.3f} ms + {per_byte * 1e6:.3f} ms per MB; lazy multiply-add: {muladd * 1e6:.2f} ns")
    for (n, f, q_bits, name, expand, rest, measured) in ((100, 33, 61, "P-R4096", 1.25, None, 2.91), (2000, 666, 62, "P-R4096-N2000", 1.35, 0.5, 10.9)):
        dealers = 2 * f + 1
        old_h = sizes(n, f, q_bits, PREP_BLOCKS, dealers, 0, True)[0]
        old_eval = 2 * ROWS * (f + 1) * muladd
        if rest is None:
            rest = measured - (fixed + per_byte * old_h) - expand - 0.5 - old_eval
        for label, t1 in (("design", table[(name, n)]), ("t1 = 0", 0)):
            new_h = sizes(n, f, q_bits, PREP_BLOCKS, dealers, t1, False)[0]
            hash_ms = fixed + per_byte * new_h
            horner = t1 * sum(dim + ROWS for dim in PREP_BLOCKS) * muladd
            evals = 2 * (t1 + T2) * (f + 1) * muladd
            total = hash_ms + expand + 0.5 + horner + evals + rest
            print(f"n = {n} {label}: header hash {hash_ms:.2f} ms; matrices {expand:.2f}; projections 0.50; "
                  f"masked combinations {t1 * sum(dim + ROWS for dim in PREP_BLOCKS):,d} multiply-adds = {horner:.2f} ms; "
                  f"polynomials at the party's point {2 * (t1 + T2) * (f + 1):,d} = {evals:.3f} ms; rest {rest:.2f}; "
                  f"one dealing {total:.2f} ms (today {measured}); pool of {dealers}: {total * dealers / 1000:.2f} CPU-s "
                  f"(today {measured * dealers / 1000:.2f})")
        # dealer: the masked combinations of every coefficient vector, and u by (D R) x_l + D y_l.
        t1 = table[(name, n)]
        dealer_g = t1 * (f + 1) * sum(dim + ROWS for dim in PREP_BLOCKS)
        dealer_u = T2 * (f + 1) * sum(dim + ROWS for dim in PREP_BLOCKS)
        print(f"n = {n} dealer: g costs {dealer_g:,d} multiply-adds = {dealer_g * muladd / 1000:.3f} s; "
              f"u by (D R) x_l + D y_l costs {dealer_u:,d} = {dealer_u * muladd / 1000:.3f} s")

def sizes_built(n, f, q_bits, blocks, dealers, t1):
    """The sizes of crates/pqtr-c1 as built: one tree and one family of masked combinations per
    dealing. Header: the root and t1 (f+1) + B (ROWS + T2 f) elements in one packed run
    (v3s::proof_wire_bytes), and since usable.md E4 one 32-byte key commitment per party.
    Opening: each block's x and y shares packed separately, the mask share, one salt and one path
    (v3s::opening_wire_bytes, the length dealing::encode_openings writes), sealed since E3 by the
    hash-based DEM (64 bytes of overhead; the AEAD before it had 48)."""
    dep = depth(n)
    header = HEADER_FIXED + 32 + packed(t1 * (f + 1) + len(blocks) * (ROWS + T2 * f), q_bits) + 32 * n
    env_pt = sum(packed(dim, q_bits) + packed(ROWS, q_bits) for dim in blocks) + packed(t1, q_bits) + 32 + 5 + 32 * dep
    envelope = 25 + 8 + (env_pt + 64) + 4 + 32 * dep
    return header, envelope, dealers * (header + envelope), header + n * envelope

def as_built():
    """Section 7: the referee's item 8 as implemented. One family of masked combinations for
    the whole dealing, over the M = sum of (dim + ROWS) coordinates of all its blocks."""
    print("\n== 7. as built: one family of masked combinations per dealing (REFEREE.md section 10 item 8), one tree per dealing ==")
    print("t1 = least t with C(n-1, f+2) M^t 2^192 <= q^t, M = sum over the blocks of (dim + 384): 13,056 for Prep, 8,576 for the DKG")
    for name, q, q_bits, max_f, need in PROFILES:
        for n, f in SHAPES:
            covered = f <= max_f and n - 2 * f >= need
            for session, blocks, dealers in (("Prep", PREP_BLOCKS, 2 * f + 1), ("DKG", DKG_BLOCKS, n)):
                m = sum(dim + ROWS for dim in blocks)
                t1 = 0
                while comb(n - 1, f + 2) * m ** t1 * 2 ** TAIL > q ** t1:
                    t1 += 1
                term = log2(comb(n - 1, f + 2)) - t1 * (log2(q) - log2(m))
                old = sizes(n, f, q_bits, blocks, dealers, 0, True)
                new = sizes_built(n, f, q_bits, blocks, dealers, t1)
                print(f"{name:17s} n = {n:4d} {session:4s} ({dealers:4d} dealers): M = {m:6,d}; t1 = {t1:2d} (term 2^{term:.1f}); "
                      f"header {old[0]:>9,d} -> {new[0]:>8,d} ({old[0] / new[0]:.1f}x); envelope {old[1]:,d} -> {new[1]:,d}; "
                      f"received per validator {fmt(old[2])} -> {fmt(new[2])} ({old[2] / new[2]:.2f}x); "
                      f"sent per dealer {fmt(old[3])} -> {fmt(new[3])}"
                      f"{'' if covered else '   (outside the profile)'}")
    print("operation counts for one Prep dealing as built (multiply-adds):")
    for (n, f, name) in ((100, 33, "P-R4096"), (2000, 666, "P-R4096-N2000")):
        q = dict((p[0], p[1]) for p in PROFILES)[name]
        m = sum(dim + ROWS for dim in PREP_BLOCKS)
        t1 = 0
        while comb(n - 1, f + 2) * m ** t1 * 2 ** TAIL > q ** t1:
            t1 += 1
        print(f"n = {n}: receiver, masked combinations t1 M = {t1 * m:,d}; polynomials at its point t1 (f+1) + 2 T2 f = {t1 * (f + 1) + 2 * T2 * f:,d}; "
              f"dealer, g: t1 M (f+1) = {t1 * m * (f + 1):,d}; u: T2 M (f+1) = {T2 * m * (f + 1):,d}")

SMALL = (                  # name, q, q_bits, n, f: the small-committee profiles of params.rs at their own shapes
    ("P-R4096-N4", 0x1FFF_FFFF_FFFD_E001, 61, 4, 1),
    ("P-R4096-N7", 0x1FFF_FFFF_FFFD_E001, 61, 7, 2),
)

def small_committees():
    """The sizes of section 7 for the profiles P-R4096-N4 and P-R4096-N7 (params.md section 7.6)
    at the one shape each was derived for. Checked byte for byte by the Rust test
    c1v2_small_committee_sizes."""
    print("\n== 8. as built, small committees ==")
    for name, q, q_bits, n, f in SMALL:
        for session, blocks, dealers in (("Prep", PREP_BLOCKS, 2 * f + 1), ("DKG", DKG_BLOCKS, n)):
            m = sum(dim + ROWS for dim in blocks)
            t1 = 0
            while comb(n - 1, f + 2) * m ** t1 * 2 ** TAIL > q ** t1:
                t1 += 1
            term = log2(comb(n - 1, f + 2)) - t1 * (log2(q) - log2(m))
            header, envelope, received, sent = sizes_built(n, f, q_bits, blocks, dealers, t1)
            print(f"{name:11s} n = {n} f = {f} {session:4s} ({dealers} dealers): M = {m:6,d}; t1 = {t1} (term 2^{term:.1f}); "
                  f"header {header:,d}; envelope {envelope:,d}; received per validator {received:,d} B; sent per dealer {sent:,d} B")

if __name__ == "__main__":
    main()
    as_built()
    small_committees()
