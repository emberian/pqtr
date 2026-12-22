#!/usr/bin/env python3
"""Exact distance from uniform of coin-switch networks on M <= 8 items.

A layer is a perfect matching of the M positions; each matched pair is swapped
by an independent fair shared coin. The matching is public, the coins are not.
The adversary sees the matchings, so its advantage at distinguishing the
network's permutation from a uniform one is

    E_m TV_m  where TV_m = TV(law of the permutation | matchings m, uniform).

That is what "conditional" below reports. "Averaged" is TV of the law
averaged over random matchings, which is what an adversary who did not see
the matchings would face; it is a class function on S_M and is a lower bound
on E_m TV_m by convexity.

Run: python3 -I mixing_exact.py > mixing_exact.out
"""

import itertools
import math
import random
import sys

import numpy as np


class Sym:
    def __init__(self, m):
        self.m = m
        self.perms = list(itertools.permutations(range(m)))
        self.index = {p: i for i, p in enumerate(self.perms)}
        self.n = len(self.perms)
        self.swap = {}
        for a in range(m):
            for b in range(a + 1, m):
                mp = np.empty(self.n, dtype=np.int64)
                for i, p in enumerate(self.perms):
                    q = list(p)
                    q[a], q[b] = q[b], q[a]
                    mp[i] = self.index[tuple(q)]
                self.swap[(a, b)] = mp
        self.matchings = list(all_matchings(list(range(m))))

    def start(self):
        d = np.zeros(self.n)
        d[self.index[tuple(range(self.m))]] = 1.0
        return d

    def layer(self, d, matching):
        for pair in matching:
            d = 0.5 * d + 0.5 * d[self.swap[pair]]
        return d

    def averaged_layer(self, d):
        out = np.zeros_like(d)
        for mt in self.matchings:
            out += self.layer(d, mt)
        return out / len(self.matchings)

    def tv(self, d):
        return 0.5 * float(np.abs(d - 1.0 / self.n).sum())


def all_matchings(items):
    if not items:
        yield []
        return
    a = items[0]
    for j in range(1, len(items)):
        b = items[j]
        rest = items[1:j] + items[j + 1:]
        for mt in all_matchings(rest):
            yield [(min(a, b), max(a, b))] + mt


def xor_matching(m, k):
    return [(i, i ^ (1 << k)) for i in range(m) if not i & (1 << k)]


def relabel(matching, perm):
    return [tuple(sorted((perm[a], perm[b]))) for a, b in matching]


def family(name, m, rng):
    """Yield an infinite sequence of matchings for a network family."""
    lg = int(math.log2(m))
    r = 0
    perm = list(range(m))
    while True:
        if name == "random":
            pos = list(range(m))
            rng.shuffle(pos)
            yield [tuple(sorted((pos[2 * i], pos[2 * i + 1]))) for i in range(m // 2)]
        elif name == "butterfly":
            yield xor_matching(m, r % lg)
        elif name == "benes":
            pattern = list(range(lg)) + list(range(lg - 2, -1, -1))
            yield xor_matching(m, pattern[r % len(pattern)])
        elif name == "relabelled-butterfly":
            if r % lg == 0:
                perm = list(range(m))
                rng.shuffle(perm)
            yield relabel(xor_matching(m, r % lg), perm)
        r += 1


def bits(x):
    return float("inf") if x <= 0 else -math.log2(x)


def run(m, layers, samples, seed=1):
    S = Sym(m)
    rng = random.Random(seed)
    out = {}
    d = S.start()
    avg = []
    for _ in range(layers):
        d = S.averaged_layer(d)
        avg.append(S.tv(d))
    out["averaged"] = avg
    names = ["random"]
    if m & (m - 1) == 0:
        names += ["relabelled-butterfly", "butterfly", "benes"]
    for name in names:
        runs = samples if name in ("random", "relabelled-butterfly") else 1
        acc = np.zeros(layers)
        for _ in range(runs):
            seq = family(name, m, rng)
            d = S.start()
            for r in range(layers):
                d = S.layer(d, next(seq))
                acc[r] += S.tv(d)
        out[name] = list(acc / runs)
    return S, out


def first_below(series, target):
    for r, v in enumerate(series, 1):
        if v <= target:
            return r
    return None


def slope(series, lo_bits=8, hi_bits=40):
    """Bits of TV gained per layer, fitted where 8 <= -log2 TV <= 40."""
    pts = [(r, bits(v)) for r, v in enumerate(series, 1) if lo_bits <= bits(v) <= hi_bits]
    if len(pts) < 3:
        return None
    xs = np.array([p[0] for p in pts], float)
    ys = np.array([p[1] for p in pts], float)
    return float(np.polyfit(xs, ys, 1)[0])


def dyadic_obstruction(m_max=8):
    """No network of independent fair coins is exactly uniform for M >= 3:
    every probability is a multiple of 2^-k, and 1/M! is not, since 3 | M!."""
    rows = []
    for m in range(2, m_max + 1):
        f = math.factorial(m)
        odd = f
        while odd % 2 == 0:
            odd //= 2
        rows.append((m, f, odd, odd == 1))
    return rows


def main():
    print("Dyadic obstruction: exact uniformity from fair coins needs M! to be a power of two")
    for m, f, odd, ok in dyadic_obstruction():
        print(f"  M={m}: M!={f}, odd part {odd}, possible={ok}")
    print()
    for m, layers, samples in ((4, 40, 200), (6, 60, 100), (8, 60, 40)):
        S, out = run(m, layers, samples)
        print(f"M = {m}  ({S.n} permutations, {len(S.matchings)} perfect matchings)")
        print("  -log2 TV after r layers (conditional = mean over public matching sequences)")
        hdr = "  r  " + "".join(f"{k:>22}" for k in out)
        print(hdr)
        for r in list(range(1, 13)) + list(range(15, layers + 1, 5)):
            print(f"  {r:<3}" + "".join(f"{bits(out[k][r - 1]):>22.2f}" for k in out))
        print("  layers to reach TV <= 2^-20 / 2^-30, and fitted bits per layer:")
        for k, s in out.items():
            sl = slope(s)
            print(f"    {k:<22} {first_below(s, 2**-20)!s:>5} {first_below(s, 2**-30)!s:>5}"
                  f"   {('%.3f' % sl) if sl else '-':>6}")
        print()
        sys.stdout.flush()


if __name__ == "__main__":
    main()
