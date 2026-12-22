#!/usr/bin/env python3
"""Verified permute-in-turn (construction B of REPORT.md): three toy checks.

1. Exact uniformity. t + 1 mixers in sequence, one of them corrupt with any
   fixed strategy; the composed permutation is uniform. Enumerated at M = 3, 4.
2. The multiset check catches a dropped item. A mixer that replaces one item
   by a copy of another passes  prod(rho - y_i) = prod(rho - x_i)  for at most
   M - 1 of the p values of rho. Counted exactly in a 97-element field.
3. Why each mixer's mask needs t contributors. With the mask of mixer 1
   supplied by a single helper, mixer 1 and its helper (two corruptions)
   read every input in sender order.

Run: python3 pit.py > pit.out
"""

import itertools
import random
from collections import Counter
from fractions import Fraction


def compose(p, q):            # apply q, then p
    return tuple(p[q[i]] for i in range(len(q)))


def uniformity(m, mixers, corrupt_at):
    perms = list(itertools.permutations(range(m)))
    worst = Fraction(0)
    for strategy in perms:                      # every fixed corrupt choice
        law = Counter()
        honest = [k for k in range(mixers) if k != corrupt_at]
        for choice in itertools.product(perms, repeat=len(honest)):
            seq = dict(zip(honest, choice))
            seq[corrupt_at] = strategy
            pi = tuple(range(m))
            for k in range(mixers):
                pi = compose(seq[k], pi)
            law[pi] += 1
        total = sum(law.values())
        tv = sum(abs(Fraction(law[p], total) - Fraction(1, len(perms))) for p in perms) / 2
        worst = max(worst, tv)
    return worst


def multiset_check(p=97, m=8, seed=5):
    rng = random.Random(seed)
    x = rng.sample(range(p), m)
    y = x[:]
    rng.shuffle(y)
    victim = 0
    y[y.index(x[victim])] = x[1]                # drop x[0], duplicate x[1]
    passes = 0
    for rho in range(p):
        lhs = rhs = 1
        for a, b in zip(x, y):
            lhs = lhs * (rho - a) % p
            rhs = rhs * (rho - b) % p
        passes += lhs == rhs
    return passes, p, m


def single_helper_leak(m=6, seed=9):
    """Mixer 1 is opened z = x + a where a was supplied by one helper Q.
    If mixer 1 and Q are both corrupt they compute x = z - a, in sender order."""
    rng = random.Random(seed)
    p = (1 << 61) - 1
    x = [rng.randrange(p) for _ in range(m)]       # senders' secret keys, in sender order
    a = [rng.randrange(p) for _ in range(m)]       # Q's mask
    z = [(xi + ai) % p for xi, ai in zip(x, a)]    # what mixer 1 receives
    recovered = [(zi - ai) % p for zi, ai in zip(z, a)]
    # with t contributors the mask has one honest summand the coalition lacks
    a_honest = [rng.randrange(p) for _ in range(m)]
    z2 = [(xi + ai + hi) % p for xi, ai, hi in zip(x, a, a_honest)]
    guess = [(zi - ai) % p for zi, ai in zip(z2, a)]
    return recovered == x, guess == x


def main():
    for m, mixers in ((3, 2), (3, 3), (4, 2)):
        for c in range(mixers):
            tv = uniformity(m, mixers, c)
            print(f"M = {m}, {mixers} mixers, corrupt mixer at step {c + 1}: "
                  f"worst TV from uniform over all corrupt strategies = {tv}")
    passes, p, m = multiset_check()
    print(f"dropped item: the product check passes for {passes} of {p} values of rho "
          f"(bound M - 1 = {m - 1})")
    leak, leak2 = single_helper_leak()
    print(f"single-helper mask: corrupt mixer 1 + helper read all inputs in sender order: {leak}")
    print(f"mask with one honest contributor: same coalition reads them: {leak2}")


if __name__ == "__main__":
    main()
