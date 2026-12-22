#!/usr/bin/env python3
"""Per-validator bytes and rounds for the two constructions of REPORT.md.

Unit costs, per validator, in field elements (pqtr-mpc unit costs as used by
research/function-release/cost_model.py):
  random degree-t sharing      1.5
  product of shared values     2.2 (pairwise masks) to 4.0 (as built)
  robust opening, batched      OPEN = 2n/(t+1) sent (about 6 at n = 3t+1);
                               the same again received. Every share goes to
                               one "king" per opening, kings' values are a
                               degree-t codeword that everyone decodes
                               (Damgard-Nielsen 2007 batch reconstruction).
Field GF(2^61 - 1), 8 bytes per element. An item of L bytes is
ceil(8L/61) elements.

Layers of construction A: measured rate 1.15 bits of total-variation distance
per layer after a burn-in of log2 M layers (mixing_exact.out, mixing_korder.out);
the design value used below is R = 2 log2 M + lambda, which leaves a margin of
log2 M layers plus 15 % on the rate.

Run: python3 -I costs.py > costs.out
"""

import math

RAND = 1.5
MUL = (2.2, 4.0)
EB = 8


def limbs(L):
    return math.ceil(8 * L / 61)


def open_cost(n):
    t = (n - 1) // 3
    return 2 * n / (t + 1)


def layers(M, lam, design=True):
    lg = int(math.log2(M))
    return 2 * lg + lam if design else lg + math.ceil(lam / 1.15)


def cmm(n, M, L, lam, fuse=1):
    """Construction A: coin-matching mix."""
    l = limbs(L)
    R = layers(M, lam)
    O = open_cost(n)
    sw = R * M // 2
    out = {}
    for tag, mul in zip(("lo", "hi"), MUL):
        bit = RAND + mul + O
        if fuse == 1:
            prep = sw * (bit + l * (RAND + mul))
            online_open = sw * l
        else:
            # f layers fused inside a pass: per block of 2^f positions, a shared
            # 2^f x 2^f permutation matrix Q (entries: products of coins) and Q v
            f = fuse
            blocks = (R // f) * (M >> f)
            q_entries = 4 ** f
            prep = (R * M // 2) * bit + blocks * (q_entries * mul + l * ((1 << f) * RAND + q_entries * mul))
            online_open = (R // f) * M * l
        inp = M * l * (RAND + 1)                 # masks, private opening to each sender
        outp = M * l
        out[tag] = dict(prep=prep * EB, online=(online_open + outp) * O * EB + inp * EB)
    rounds = math.ceil(R / fuse) + 3
    return out, rounds, R


def pit(n, M, L):
    """Construction B: verified permute-in-turn, t + 1 mixers; correlation
    ([a], [pi_j(a)]) by applying mixer j's dealt Benes bits to a random [a]."""
    t = (n - 1) // 3
    k = t + 1
    l = limbs(L)
    lg = int(math.log2(M))
    benes = (2 * lg - 1) * M // 2
    O = open_cost(n)
    out = {}
    for tag, mul in zip(("lo", "hi"), MUL):
        per_mixer = benes * (1 + l * (2 * RAND + mul + O)) + M * l * RAND
        prep = k * per_mixer
        # online, every validator: its share of x + a to each mixer, its share of each
        # dealt output; once, as a mixer: n shares in, (n - t) shares out
        online = k * 2 * M * l + (n + (n - t)) * M * l
        proof = k * 2 * math.isqrt(benes * l)
        out[tag] = dict(prep=prep * EB, online=(online + proof) * EB)
    rounds = 3 * k
    return out, rounds


def mb(x):
    return x / 1e6


def main():
    print("Per validator, per shuffle. MB = 10^6 bytes. prep = preprocessing (input-independent).")
    print()
    for L in (32, 1500):
        for lam in (40, 64):
            print(f"Items of {L} B ({limbs(L)} elements), lambda = {lam}")
            print(f"  {'construction':<34}{'n':>6}{'M':>7}{'rounds':>8}{'prep MB':>18}{'online MB':>14}")
            for n in (100, 1000):
                for M in (1024, 4096, 16384):
                    c, r, R = cmm(n, M, L, lam)
                    print(f"  {'A coin-matching, %d layers' % R:<34}{n:>6}{M:>7}{r:>8}"
                          f"{mb(c['lo']['prep']):>9.1f}-{mb(c['hi']['prep']):<8.1f}{mb(c['lo']['online']):>14.1f}")
                    if M == 4096:
                        c4, r4, _ = cmm(n, M, L, lam, fuse=4)
                        print(f"  {'A, 4 layers fused per round':<34}{n:>6}{M:>7}{r4:>8}"
                              f"{mb(c4['lo']['prep']):>9.1f}-{mb(c4['hi']['prep']):<8.1f}{mb(c4['lo']['online']):>14.1f}")
                if lam == 40:
                    for M in (4096,):
                        p, r = pit(n, M, L)
                        print(f"  {'B permute-in-turn, %d mixers' % ((n - 1) // 3 + 1):<34}{n:>6}{M:>7}{r:>8}"
                              f"{mb(p['lo']['prep']):>9.1f}-{mb(p['hi']['prep']):<8.1f}{mb(p['lo']['online']):>14.1f}")
            print()
    print("Reference [L24 via lane W]: AsynchroMix switching network, n = 100, 4,096 x 32 B:")
    print("  144 rounds, 113 MB sent per server per list, epsilon not stated.")
    print()
    print("Heuristic layer counts (log2 M + lambda/1.15) against the design value (2 log2 M + lambda):")
    for M in (1024, 4096, 16384):
        print(f"  M = {M}: " + ", ".join(f"lambda {lam}: {layers(M, lam, False)} vs {layers(M, lam)}"
                                         for lam in (40, 64, 128)))


if __name__ == "__main__":
    main()
