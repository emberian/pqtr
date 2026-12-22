#!/usr/bin/env python3
"""Sizes for function release of a clearing price at n validators.
Run: python3 -I cost_model.py > numbers.out

Unit costs, per validator, in field elements sent inside the validators'
own preprocessing protocol (from the HSS/PCF note, section 3.4 and 4.1,
which reads them off the pqtr-mpc protocol):
  one random degree-f sharing            1.5
  one multiplication of shared values    2.2 (pairwise masks) to 4 (as built)
A table entry is charged one multiplication, as in that note. A triple is
two random sharings and one multiplication. Online, every opening is one
element per validator.
"""

import math

KEM = 1088            # ML-KEM-768 ciphertext, bytes
RAND = 1.5
MUL = (2.2, 4.0)


def triple():
    return tuple(2 * RAND + m for m in MUL)


def comparison(bits):
    """Two-digit table comparison in GF(2^bits - 1): tables of 2^ceil(bits/2)
    and 2^floor(bits/2) entries, two triples, one mask."""
    entries = (1 << math.ceil(bits / 2)) + (1 << (bits // 2))
    prep = tuple(entries * m + 2 * t + RAND for m, t in zip(MUL, triple()))
    online = 1 + 4          # the masked value, two products
    return entries, prep, online


def kb(elements, bits):
    return elements * bits / 8 / 1000


def span(lo, hi, unit="kB"):
    return f"{lo:,.1f}-{hi:,.1f} {unit}"


def order_bytes(n, N, bits, ext, kem=KEM, qbits=0):
    base = N + 2 + (1 + qbits if qbits else 0)   # limit vector, supply, pad; quantity and its bits
    proof = N + 5 + qbits         # two wire values at 0, degree mask, quotient (N + 2 + qbits)
    share = (base * bits + proof * bits * ext) / 8
    return share, n * (kem + share)


def batch(n, N, B, bits, ext, mode, arity=2, qbits=0):
    """Per validator and batch: preprocessing bytes, online bytes, rounds."""
    k = int(math.log2(N))
    _, cmp_prep, cmp_online = comparison(bits)
    steps = math.ceil(k / math.log2(arity))
    searches = steps * (arity - 1)
    prep = [searches * c for c in cmp_prep]
    online = B * (4 * ext + (2 if qbits else 1)) # validity: 4 extension values, 1 or 2 base values
    online += searches * (cmp_online + 1)
    rounds = 1 + 3 * steps
    if mode == "bit":
        prep = [p + B * c + 2 * B * t for p, c, t in zip(prep, cmp_prep, triple())]
        online += B * cmp_online + 2 * B + 2 * B + 1 + B
        rounds += 2 + 1 + 1 + 1 + 1
    elif mode == "value":
        prep = [p + B * t for p, t in zip(prep, triple())]
        online += 2 * B + B
        rounds += 1 + 1
    elif mode == "cutoff":
        more = math.ceil(math.log2(B))
        prep = [p + more * c for p, c in zip(prep, cmp_prep)]
        online += more * (cmp_online + 1)
        rounds += 3 * more
    return kb(prep[0], bits), kb(prep[1], bits), kb(online, bits), rounds


def main():
    n = 100
    print("Function release of a clearing price: sizes at n = 100, f = 33")
    print("Unit costs: random sharing 1.5 elements, multiplication 2.2-4 elements, per validator.")
    print()

    print("1. One comparison (two-digit tables, two triples, one mask)")
    print("   range of the compared value | field | table entries | preprocessing | online")
    for bits, rng in ((13, "+-4,095"), (17, "+-65,535"), (19, "+-262,143")):
        entries, prep, online = comparison(bits)
        print(f"   {rng:>10} | 2^{bits}-1 | {entries:5d} | {span(kb(prep[0], bits), kb(prep[1], bits))} | "
              f"{online * bits / 8:.0f} B (+{bits / 8:.1f} B if the bit is opened)")
    e, prep, _ = comparison(19)
    print(f"   check against the note's figure for +-262,143, 8 steps: "
          f"{span(8 * kb(prep[0], 19), 8 * kb(prep[1], 19))} (note: 64-117 kB)")
    print()

    print("2. One order (a unit dot) at n = 100: per-validator share and whole order")
    print("   levels | field, proof field | share | order | order with 186 B shared-matrix wraps | proof-point soundness")
    for N in (64, 256, 1024):
        for bits, ext in ((13, 3), (19, 2), (31, 1)):
            share, whole = order_bytes(n, N, bits, ext)
            _, compact = order_bytes(n, N, bits, ext, kem=186)
            sound = math.log2(2 * (N + 1)) - bits * ext
            print(f"   {N:5d} | 2^{bits}-1, degree {ext} | {share:7,.0f} B | {whole / 1000:7,.1f} kB | "
                  f"{compact / 1000:7,.1f} kB | 2^{sound:.1f}")
    plain = n * (KEM + 4 * 256)
    print(f"   for scale: a route M order of 256 ticks in the built 32-bit field is {plain / 1000:.1f} kB")
    print()

    print("3. One batch, per validator: B unit dots, 256 levels, field 2^13-1 (B <= 4,095), proof field degree 3")
    print("   B | tie rule | search | preprocessing | online posts | release rounds")
    for B in (100, 1000, 4000):
        for mode, name in (("value", "owner clamps (public: price)"),
                           ("bit", "hidden bit + certificate (public: price)"),
                           ("cutoff", "public cutoff ticket (public: price, one ticket)")):
            for arity, sname in ((2, "bisection"), (16, "16-way")):
                lo, hi, on, rounds = batch(n, 256, B, 13, 3, mode, arity)
                print(f"   {B:5d} | {name:48s} | {sname:9s} | {span(lo, hi)} | {on:6.1f} kB | {rounds}")
    lo, hi, on, rounds = batch(n, 256, 1000, 13, 3, "value", 256)
    print(f"   all 255 signs at once, B = 1,000, owner clamps: {span(lo, hi)}, {on:.1f} kB online, {rounds} rounds")
    print()

    print("4. Quantity blocks: B = 1,000 orders of up to 255 units, 256 levels, field 2^19-1")
    print("   (totals up to 262,143 units), proof field degree 2")
    share, whole = order_bytes(n, 256, 19, 2, qbits=8)
    _, compact = order_bytes(n, 256, 19, 2, kem=186, qbits=8)
    print(f"   order: {share:,.0f} B per validator, {whole / 1000:,.1f} kB in all ({compact / 1000:,.1f} kB with shared-matrix wraps)")
    print("   tie rule | search | preprocessing | online posts | release rounds")
    for mode, name in (("value", "owner clamps"), ("cutoff", "public cutoff ticket")):
        for arity, sname in ((2, "bisection"), (16, "16-way")):
            lo, hi, on, rounds = batch(n, 256, 1000, 19, 2, mode, arity, qbits=8)
            print(f"   {name:20s} | {sname:9s} | {span(lo, hi)} | {on:6.1f} kB | {rounds}")
    lo, hi, on, rounds = batch(n, 256, 1000, 19, 2, "bit", 2)
    print(f"   for scale, a hidden comparison per order in this field: {span(lo / 1000, hi / 1000, 'MB')}")
    print()

    print("5. Data the chain carries for one batch of B orders of 256 levels (field 2^13-1)")
    for B in (100, 1000):
        _, whole = order_bytes(n, 256, 13, 3)
        _, compact = order_bytes(n, 256, 13, 3, kem=186)
        print(f"   B = {B}: {B * whole / 1e6:,.1f} MB with ML-KEM-768 wraps, {B * compact / 1e6:,.1f} MB with shared-matrix wraps; "
              f"each validator needs {B * whole / n / 1e6:.2f} MB of it")
    print()

    print("6. Mask tickets (not built): the validators preprocess one random one-hot vector per order")
    for N in (64, 256, 1024):
        lo, hi = (kb(N * m, 13) for m in MUL)
        print(f"   {N:5d} levels, field 2^13-1: {span(lo, hi)} per validator per order; "
              f"{span(lo, hi, 'MB')} per 1,000 orders; the order itself is about 100 B")
    print()

    print("7. Thresholds at n = 100, f = 33")
    print("   read every order of a batch (pool shares)      : 34 validators, leaves no evidence")
    print("   change an opened value                         : 34 validators posting wrong shares")
    print("   stop a batch                                   : 34 validators silent")
    print("   decoding rule                                  : a degree-33 polynomial agreeing with 67 posts")


if __name__ == "__main__":
    main()
