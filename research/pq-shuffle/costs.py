#!/usr/bin/env python3
"""Per-validator bytes and rounds for the coin-matching mix (REPORT.md).

Layer counts come from bound.out (PROOF.md Theorem 2 and its corollaries):
  P  one relabelled butterfly pass + uniformly random matchings   proved
  U  uniformly random matchings only                             proved
  H  butterfly passes only                                        UNPROVED: needs Conjecture 1'
     (PROOF.md section 3.2; the first version's Conjecture 1 is false)

Unit costs, per validator, in field elements (pqtr-mpc unit costs as used by
research/function-release/cost_model.py):
  random degree-t sharing      1.5
  product of shared values     2.2 (pairwise masks) to 4.0 (as built)
  robust public opening        OPEN = 2n/(t+1) sent, as many received
                               (batches of n - 2t values for 2n elements each:
                               Beerliova-Trubiniova and Hirt 2008, ReconsPubl).
                               One opening is two message steps.
Per switch on an item of l elements:
  preprocessing  one coin (sharing + product + opening) and l bit-products
                 (sharing + product each)
  online         l openings

Fields. The mixing bound does not depend on the field. Shamir sharing needs
more than n points, so GF(2^8) serves n <= 255 and GF(2^10) n <= 1023; a
256-bit item is 32 or 26 elements. GF(2^61 - 1) is the first report's field.

Run: python3 -I costs.py > costs.out
"""

import math

RAND = 1.5
MUL = (2.2, 4.0)

# layers from bound.out: {(M, lambda): layers}
P_LAYERS = {(1024, 40): 56, (1024, 64): 80, (1024, 128): 144,
            (4096, 40): 61, (4096, 64): 83, (4096, 128): 147,
            (16384, 40): 68, (16384, 64): 86, (16384, 128): 150}
U_LAYERS = {(1024, 40): 98, (1024, 64): 146, (4096, 40): 102, (4096, 64): 150,
            (16384, 40): 106, (16384, 64): 154}
H_LAYERS = {(1024, 40): 50, (1024, 64): 70, (4096, 40): 60, (4096, 64): 72,
            (16384, 40): 56, (16384, 64): 70}


def field(name, n, item_bits):
    if name == "prime61":
        return 61, 8.0
    w = 8
    while (1 << w) <= n:
        w += 1
    w = 8 if w <= 8 else w
    return w, w / 8


def open_cost(n):
    return 2 * n / ((n - 1) // 3 + 1)


def mix(n, M, item_bytes, layers, fname, fused_layers=0, fuse=4):
    """Bytes per validator: (prep low, prep high, online sent)."""
    w, eb = field(fname, n, item_bytes * 8)
    l = math.ceil(item_bytes * 8 / w)
    O = open_cost(n)
    plain = layers - fused_layers
    out = []
    for mul in MUL:
        coin = RAND + mul + O
        prep = plain * (M / 2) * (coin + l * (RAND + mul))
        # fused: per position per `fuse` layers: coins as before, (fuse-1) 2^(fuse-1)
        # products for the block matrix, l sharings and (fuse/2) l products for Q v
        groups = fused_layers / fuse
        prep += groups * M * ((fuse / 2) * coin + (fuse - 1) * 2 ** (fuse - 1) * mul
                              + l * RAND + (fuse / 2) * l * mul)
        prep += M * l * RAND                       # input masks
        out.append(prep * eb)
    online = (plain * (M / 2) * l + (fused_layers / fuse) * M * l + M * l) * O + M * l
    rounds = plain + fused_layers // fuse + 2
    return out[0], out[1], online * eb, rounds, l, w


def silent(n, M, item_bytes, layers):
    """Preprocessing if every correlated value comes from a silent-OLE committee
    and is handed over through a double sharing: about 1.3 elements per value
    per validator, plus one opened square per coin (3 elements per committee
    member, 34 of 100). Elements of GF(3329), 1.5 bytes; an item is 22 of them."""
    l = math.ceil(item_bytes * 8 / 11.7)
    per_switch = (1 + 2 * l) * 1.3 + 3 * 0.34
    return layers * (M / 2) * per_switch * 1.5 + M * l * 1.3 * 1.5, l


def pit(n, M, item_bytes):
    """Construction B (REPORT section 4): verified permute-in-turn, t + 1 mixers;
    correlation ([a], [pi_j(a)]) by applying mixer j's dealt Benes bits to a
    random [a]. GF(2^61 - 1), as in the first report."""
    t = (n - 1) // 3
    k = t + 1
    l = math.ceil(item_bytes * 8 / 61)
    lg = int(math.log2(M))
    benes = (2 * lg - 1) * M // 2
    O = open_cost(n)
    out = []
    for mul in MUL:
        per_mixer = benes * (1 + l * (2 * RAND + mul + O)) + M * l * RAND
        out.append(k * per_mixer * 8)
    online = k * 2 * M * l + (n + (n - t)) * M * l + k * 2 * math.isqrt(benes * l)
    return out[0], out[1], online * 8, 3 * k


def mb(x):
    return x / 1e6


def row(label, n, M, lam, layers, res):
    lo, hi, on, rounds, l, w = res
    print(f"  {label:<44}{n:>6}{layers:>8}{rounds:>8}{mb(lo):>9.1f}-{mb(hi):<7.1f}{mb(on):>10.1f}")


def main():
    print("Coin-matching mix, per validator per shuffle. MB = 10^6 bytes.")
    print("rounds = batched openings (two message steps each), inputs and output included.")
    print()
    for item in (32,):
        for lam in (40, 64):
            print(f"M = 4096 items of {item} B, lambda = {lam}")
            print(f"  {'schedule, field':<44}{'n':>6}{'layers':>8}{'rounds':>8}{'prep MB':>17}{'online MB':>10}")
            for n in (100, 1000):
                M = 4096
                gf = "GF(2^8)" if n <= 255 else "GF(2^10)"
                Lg = 12
                R = P_LAYERS[(M, lam)]
                row(f"P proved, GF(2^61-1)", n, M, lam, R, mix(n, M, item, R, "prime61"))
                row(f"P proved, {gf}", n, M, lam, R, mix(n, M, item, R, "small"))
                row(f"P proved, {gf}, pass fused by 4", n, M, lam, R,
                    mix(n, M, item, R, "small", fused_layers=Lg))
                R = U_LAYERS[(M, lam)]
                row(f"U proved, {gf}", n, M, lam, R, mix(n, M, item, R, "small"))
                R = H_LAYERS[(M, lam)]
                row(f"H UNPROVED, {gf}, fused by 4", n, M, lam, R,
                    mix(n, M, item, R, "small", fused_layers=R))
            R = P_LAYERS[(4096, lam)]
            s, l = silent(100, 4096, item, R)
            print(f"  P with silent-OLE preprocessing (not built): about {mb(s):.1f} MB of preprocessing traffic, "
                  f"GF(3329), {l} elements per item; online unchanged")
            print()
    print("Other sizes, schedule P, small field, n = 100:")
    print(f"  {'M':>7}{'lambda':>8}{'layers':>8}{'prep MB':>17}{'online MB':>11}")
    for M in (1024, 4096, 16384):
        for lam in (40, 64, 128):
            R = P_LAYERS[(M, lam)]
            lo, hi, on, rounds, l, w = mix(100, M, 32, R, "small")
            print(f"  {M:>7}{lam:>8}{R:>8}{mb(lo):>9.1f}-{mb(hi):<7.1f}{mb(on):>11.1f}")
    print()
    print("Sealed cells of 1500 B, M = 4096, lambda = 40, schedule P, n = 100, GF(2^8):")
    lo, hi, on, rounds, l, w = mix(100, 4096, 1500, P_LAYERS[(4096, 40)], "small")
    print(f"  prep {mb(lo):.0f}-{mb(hi):.0f} MB, online {mb(on):.0f} MB")
    print()
    print("Construction B, verified permute-in-turn, M = 4096 items of 32 B:")
    for n in (100, 1000):
        lo, hi, on, rounds = pit(n, 4096, 32)
        print(f"  n = {n}: {(n - 1) // 3 + 1} mixers, {rounds} rounds, prep {mb(lo):.0f}-{mb(hi):.0f} MB, online {mb(on):.0f} MB")
    print()
    print("Packed sharing (schedule H only, so UNPROVED; design, not simulated): k items per sharing,")
    print("robust against t, private against t_p = n - 2t - 2k + 1; switch costs divide by about k.")
    for n in (100, 1000):
        t = (n - 1) // 3
        print(f"  n = {n}: " + ", ".join(f"k = {k}: t_p = {n - 2 * t - 2 * k + 1}"
                                         for k in (1, 2, 4, 8, 16, 32, 64) if n - 2 * t - 2 * k + 1 > 0))


if __name__ == "__main__":
    main()
