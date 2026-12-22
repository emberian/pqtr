#!/usr/bin/env python3
"""Coin-matching mix (construction A of REPORT.md), simulated share by share.

n validators, at most t < n/3 corrupt, Shamir degree t over GF(2^61 - 1).
An item is `limbs` field elements; the item space is all of GF(p)^limbs, so
every submission is a valid item (validity is vacuous; see REPORT.md, S7).

Phases:
  input   validator j hands sender i its share of a preprocessed random
          vector r_i; the sender decodes r_i (correcting up to t wrong
          shares) and publishes c_i = x_i - r_i; everyone sets [x_i] = c_i + [r_i].
  mix     R layers on public matchings from the beacon (schedule P of
          PROOF.md): one butterfly pass relabelled by a uniform public
          permutation, then uniformly random matchings. Each matched pair
          (a, b) is swapped by a preprocessed shared coin [s]:
              d = x_b - x_a;  open e = d - v  (Beaver, triple ([s],[v],[sv]));
              [s d] = e [s] + [s v];  x_a += s d;  x_b -= s d.
  output  every position is opened.
Every opening is a post of one share per validator, decoded by Berlekamp-Welch.
Preprocessing is an ideal dealer here, as in the function-release prototype.

Run: python3 cmm.py   (runs the adversarial tests and prints a summary)
"""

import math
import random

from field import P, share, decode, peval


class Dealer:
    """Ideal preprocessing: shared coins with bit-triples, input masks."""

    def __init__(self, n, t, rng):
        self.n, self.t, self.rng = n, t, rng
        self.coins = []          # clear values, kept by the simulator only

    def coin_triple(self, limbs):
        s = self.rng.randrange(2)
        self.coins.append(s)
        vs = [self.rng.randrange(P) for _ in range(limbs)]
        return (share(s, self.n, self.t, self.rng),
                [share(v, self.n, self.t, self.rng) for v in vs],
                [share(s * v % P, self.n, self.t, self.rng) for v in vs])

    def mask(self, limbs):
        rs = [self.rng.randrange(P) for _ in range(limbs)]
        return rs, [share(r, self.n, self.t, self.rng) for r in rs]


class Adversary:
    """Controls the posts of the corrupt validators."""

    def __init__(self, corrupt, mode, rng, target=None):
        self.corrupt, self.mode, self.rng, self.target = set(corrupt), mode, rng, target
        self.openings = 0

    def post(self, j, honest_value, tag):
        if j not in self.corrupt or self.mode == "honest":
            return honest_value
        if self.mode == "withhold":
            return None
        if self.mode == "targeted" and not tag[-1]:
            return honest_value
        return (honest_value + 1 + self.rng.randrange(P - 1)) % P


def schedule_p(m, layers, beacon):
    """Schedule P of PROOF.md: one butterfly pass relabelled by a public
    uniform permutation, then uniformly random public matchings."""
    lg = int(math.log2(m))
    perm = list(range(m))
    beacon.shuffle(perm)
    for l in range(layers):
        if l < lg:
            yield [(perm[i], perm[i ^ (1 << l)]) for i in range(m) if not i & (1 << l)]
        else:
            pos = list(range(m))
            beacon.shuffle(pos)
            yield [(pos[2 * i], pos[2 * i + 1]) for i in range(m // 2)]


def open_value(shares_by_party, adv, t, tag):
    posts = [(j + 1, adv.post(j, s, tag)) for j, s in enumerate(shares_by_party)]
    adv.openings += 1
    return decode(posts, t)


def run(n, t, m, limbs, layers, adv_mode="honest", seed=0, corrupt=None, inputs=None, target=0):
    """adv_mode "targeted": the corrupt validators are told, by the simulator,
    every opening that touches the target's item (more than they could know)
    and post garbage in exactly those; elsewhere they behave."""
    rng = random.Random(seed)
    beacon = random.Random(seed + 10_000)
    corrupt = corrupt if corrupt is not None else list(range(t))
    adv = Adversary(corrupt, adv_mode, random.Random(seed + 20_000))
    dealer = Dealer(n, t, rng)
    if inputs is None:
        inputs = [[rng.randrange(P) for _ in range(limbs)] for _ in range(m)]

    # input phase
    X = []   # X[pos][limb] = list of n shares
    for i, x in enumerate(inputs):
        rs, rsh = dealer.mask(limbs)
        item = []
        for l in range(limbs):
            # private opening of r to the sender: corrupt validators may lie
            r = open_value(rsh[l], adv, t, ("input", i, i == target))
            assert r == rs[l], "sender failed to decode its mask"
            c = (x[l] - r) % P                       # published by the sender
            item.append([(c + s) % P for s in rsh[l]])
        X.append(item)

    # mix phase; the simulator tracks the true permutation from the coins
    where = list(range(m))       # where[pos] = original index of the item at pos
    for matching in schedule_p(m, layers, beacon):
        for a, b in matching:
            ssh, vsh, svsh = dealer.coin_triple(limbs)
            s = dealer.coins[-1]
            for l in range(limbs):
                d = [(xb - xa) % P for xa, xb in zip(X[a][l], X[b][l])]
                hit = target in (where[a], where[b])
                e = open_value([(di - vi) % P for di, vi in zip(d, vsh[l])], adv, t, ("mix", a, b, hit))
                sd = [(e * si + svi) % P for si, svi in zip(ssh, svsh[l])]
                X[a][l] = [(xa + v) % P for xa, v in zip(X[a][l], sd)]
                X[b][l] = [(xb - v) % P for xb, v in zip(X[b][l], sd)]
            if s:
                where[a], where[b] = where[b], where[a]

    # output phase
    out = [[open_value(X[pos][l], adv, t, ("out", pos, where[pos] == target)) for l in range(limbs)]
           for pos in range(m)]
    return inputs, out, where, adv.openings


def check(inputs, out, where):
    same_multiset = sorted(map(tuple, inputs)) == sorted(map(tuple, out))
    exact = all(out[pos] == inputs[where[pos]] for pos in range(len(out)))
    return same_multiset, exact


def beyond_threshold(n, t, seed=3):
    """t + 1 validators posting a consistent shifted polynomial move an
    opened value: the threshold is tight."""
    rng = random.Random(seed)
    secret = 1234
    sh = share(secret, n, t, rng)
    shift = share(99, n, t, rng)                # a degree-t sharing of 99
    # the shifted codeword agrees with the true one nowhere; t + 1 bad posts
    bad = list(range(t + 1))
    zero_at_good = [0] * n
    # build a degree-t delta vanishing on t of the honest points, nonzero at 0
    honest_pts = [j + 1 for j in range(n) if j not in bad][:t]
    def delta(x):
        num = 1
        for h in honest_pts:
            num = num * (x - h) % P
        return num
    posts = [(j + 1, (sh[j] + (delta(j + 1) if j in bad else 0)) % P) for j in range(n)]
    try:
        got = decode(posts, t)
    except ValueError:
        return "undecodable"
    return got != secret


def main():
    n, t, m, limbs = 7, 2, 16, 2
    layers = 3 * int(math.log2(m))
    print(f"n = {n}, t = {t}, M = {m} items of {limbs} limbs, {layers} layers")
    for mode in ("honest", "garbage", "withhold", "targeted"):
        for seed in range(3):
            inp, out, where, opens = run(n, t, m, limbs, layers, mode, seed)
            ms, ex = check(inp, out, where)
            print(f"  adversary {mode:<9} seed {seed}: output is a permutation of the inputs: {ms}; "
                  f"equals the coin permutation: {ex}; openings {opens}")
            assert ms and ex
    r = beyond_threshold(n, t)
    print(f"  t + 1 = {t + 1} coordinated wrong posts change an opened value: {r}")


if __name__ == "__main__":
    main()
