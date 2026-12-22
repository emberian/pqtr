#!/usr/bin/env python3
"""Layer counts that the card-shuffle literature proves for a whole permutation of M = 4,096 items.

Each construction below is a sequence of switching layers on public matchings, so it fits the paper's
setting: a round of swap-or-not on 2^L points pairs x with K XOR x for a round key K, and a secret bit per
pair decides the exchange; a round of the Thorp shuffle pairs x with x + N/2 and then applies a fixed
public permutation. The quantity bounded is the one the paper needs, the expected distance of the whole
permutation from uniform given the public randomness (the round keys):
  - Hoang, Morris and Rogaway (CRYPTO 2012, arXiv 1208.1176), Theorem 3: for q cards after r rounds
    of swap-or-not on N points, ||tau_r - pi|| <= (2 N^1.5 / (r + 2)) ((q + N) / (2N))^(r/2 + 1);
    its proof bounds E ||tau_r^K - pi||, the distance conditioned on the round keys K_1..K_r.
  - Morris, Rogaway and Stegers (CRYPTO 2009), Theorem 1: for q cards after r(2n - 1) rounds of the
    Thorp shuffle on N = 2^n points, ||tau - pi|| <= (q / (r + 1)) (4 n q / N)^r.
  - Ristenpart and Yilek (CRYPTO 2013), Theorem 5: mix-and-cut, swap-or-not with r rounds in each of
    the n stages (stage i acts on 2^(i-1) blocks of 2^(n-i+1) points at once), full permutation:
    advantage < (7 N^1.5 / (r + 2)) (3/4)^(r/2 + 1) with the round functions ideal.
  - Morris and Rogaway (EUROCRYPT 2014, ePrint 2013/560), Theorem 3 with equation (1): sometimes-recurse,
    stage i runs swap-or-not on the first N/2^i points only; the distance is at most the sum over the
    stages of the distance of the N_i/2 cards that the stage leaves in the second pile.
The bounds hold against an adversary that sees the round keys: each is an expectation of a conditional
distance (HMR's proof), and the compositions of RY13 and MR14 are hybrids over the stages in which the
other stages are simulated with keys the reduction chooses. That reading of the two compositions is ours.

A layer here is one sequential step of matching and exchange; its switches all run in parallel. In
mix-and-cut every layer has M/2 switches. In sometimes-recurse stage i has N_i/2 switches per layer,
so the work in opened vectors is counted separately, as layers of M/2 switches.

Run: python3 -I cardshuffles.py > cardshuffles.out
"""
from math import log2, ceil

L = 12
N = 2 ** L
P = {40: 61, 64: 83}   # schedule P, bound.out


def lg_sn(n_pts, q, r):
    """log2 of HMR12 Theorem 3 at q cards out of n_pts after r rounds."""
    return 1 + 1.5 * log2(n_pts) - log2(r + 2) + (r / 2 + 1) * log2((q + n_pts) / (2 * n_pts))


def least(f, target):
    """Least r >= 0 with f(r) <= target (f non-increasing in r)."""
    lo, hi = 0, 1
    while f(hi) > target:
        hi *= 2
    while lo < hi:
        mid = (lo + hi) // 2
        if f(mid) <= target:
            hi = mid
        else:
            lo = mid + 1
    return lo


def split(stage_lg, stages, lam):
    """Least total of per-stage round counts with sum_i 2^stage_lg(i, r_i) <= 2^-lam, by the greedy
    exchange: start where each stage alone meets 2^-lam and lower, one round at a time, the stage whose
    round costs least error, while the sum stays within the target. Returns the round counts."""
    r = [least(lambda x, i=i: stage_lg(i, x), -lam - log2(stages)) for i in range(stages)]
    total = lambda rr: sum(2.0 ** stage_lg(i, x) for i, x in enumerate(rr))
    while True:
        best = None
        for i in range(stages):
            if r[i] == 0:
                continue
            rr = r[:]
            rr[i] -= 1
            t = total(rr)
            if t <= 2.0 ** -lam and (best is None or t < best[0]):
                best = (t, rr)
        if best is None:
            return r
        r = best[1]


print(f"M = N = {N} items; schedule P: {P[40]} layers for 2^-40, {P[64]} for 2^-64, each of {N // 2} switches")
print()
for lam in (40, 64):
    print(f"===== target 2^-{lam}")
    # Swap-or-not alone at q = N: the factor ((q + N)/(2N))^(r/2 + 1) is 1.
    r = ceil(2 * N ** 1.5 * 2 ** lam) - 2
    print(f"swap-or-not alone, HMR12 Theorem 3 at q = N: the bound is 2 N^1.5 / (r + 2), below 2^-{lam} from r = {r:.3e} = 2^{log2(r):.1f} layers")
    # Thorp: (q / (r + 1)) (4 n q / N)^r at q = N and at q = N/2.
    for q, name in ((N, "N"), (N // 2, "N/2")):
        print(f"Thorp shuffle, MRS09 Theorem 1 at q = {name}: 4 n q / N = {4 * L * q / N:.0f} > 1, so the bound exceeds 1 for every r")
    print(f"  (it is below 1 only for q < N / (4n) = {N / (4 * L):.1f} cards, so it cannot serve as the inner shuffle of mix-and-cut or sometimes-recurse either)")
    # Mix-and-cut, RY13 Theorem 5, the same r in every stage.
    r = least(lambda x: log2(7) + 1.5 * L - log2(x + 2) + (x / 2 + 1) * log2(0.75), -lam)
    print(f"mix-and-cut, RY13 Theorem 5 (r rounds in each of {L} stages): r = {r}, {L * r} layers of {N // 2} switches; {L * r / P[lam]:.1f} times schedule P")
    # Mix-and-cut, the same per-stage bound (HMR12 at q = N_i/2, times the 2^(i-1) blocks) with the rounds
    # allotted to the stages as well as the greedy exchange can.
    stage = lambda i, x: i + lg_sn(N >> i, (N >> i) // 2, x)   # stage i = 0..L-1: 2^i blocks of N/2^i
    rs = split(stage, L, lam)
    print(f"mix-and-cut, RY13's per-stage bound with the rounds allotted to the stages: {sum(rs)} layers; {sum(rs) / P[lam]:.1f} times schedule P")
    print(f"  rounds per stage, 4096 points first: {rs}")
    # Sometimes-recurse, MR14 Theorem 3 with HMR12 at q = N_i/2 for stage i on N_i = N / 2^i points.
    stage = lambda i, x: lg_sn(N >> i, (N >> i) // 2, x)
    rs = split(stage, L, lam)
    work = sum(x / 2 ** i for i, x in enumerate(rs))
    print(f"sometimes-recurse, MR14 Theorem 3 with HMR12 per stage: {sum(rs)} layers in sequence; {sum(rs) / P[lam]:.1f} times schedule P")
    print(f"  switches: {work:.1f} layers' worth of {N // 2}, {work / P[lam]:.1f} times schedule P")
    print(f"  rounds per stage, 4096 points first: {rs}")
    # MR14's equation (2), the closed form for one stage: r >= 7.23 lg N - 4.82 lg eps.
    print(f"  MR14 equation (2) for the first stage alone at 2^-{lam}: r >= 7.23 x {L} + 4.82 x {lam} = {7.23 * L + 4.82 * lam:.1f}")
    print()
