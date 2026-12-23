#!/usr/bin/env python3
"""Bytes and steps of the block shuffle against the measured shuffle (05-block-shuffle.md, section 5).

This is a model, not a measurement.  Its unit costs are the ones the Rust
build of the coin-matching mix measured at n = 100, t = 33, GF(2^8)
(research/pq-shuffle-rs/REPORT.md, "Preprocessing values"; measurements/table.out):

  a random degree-t sharing (a mask element v)         0.99 elements sent per validator
  a pair at degrees t and 2t                            1.49
  one value opened to a rotating opener and published   1.66
  a coin (pair and opening of r^2 + r)                  3.10
  online, per opened element, systematic reconstruction 2.052 (2 symbols and the rest of the framing)
  the check of a systematic reconstruction              (19 + 32) bytes to each of 99 validators
  a MAC'd message step                                  0.17 MB / 189 steps
  a signed root in a preprocessing round                0.755 MB / 7 rounds for the first seven;
                                                        608-byte one-time signature to 99 validators after

With B = 2 the model must return the measured 17.04 MB and 8.79 MB.

A product of two shared values costs a pair and an opened value (3.15).  An
inner product of two shared vectors costs the same: the local sum of products
of degree-t shares is one degree-2t share.

Samplers of the block permutation matrix [Q] (section 4.3):
  switch  B = 2: one coin.
  agl     B = 4: S_4 is the affine group of GF(2)^2.
  fy      any B: inside-out Fisher-Yates on field labels with one-hot selectors by rejection, then
          the powers of each label.
  wreath  B = 16: S_4 wr S_4 from five affine samples.  NOT uniform on S_16; what is proved for it is
          the layer count of B = 4 (30), so its row is conditional on Lemma W (section 7).

Run: python3 -I 05-block-shuffle-cost.py > 05-block-shuffle-cost.out
"""

import math

V, PAIR, OPEN, COIN = 0.99, 1.49, 1.66, 3.10
PROD = PAIR + OPEN
ONLINE = 2.052
N, T = 100, 33
CHECK = (19 + 32) * (N - 1)
MAC_STEP = 0.17e6 / 189
ROOT_EXTRA = 608 * (N - 1)
SETUP, SEALS, MASKS_SENT = 0.91e6, 0.92e6, 0.20e6
M = 4096


def ceil_lg(k):
    return (k - 1).bit_length()


def sampler(kind, b):
    """(coins, products, extra multiplicative levels) per block of size b."""
    if kind == "switch":
        assert b == 2
        return 1.0, 0.0, 0
    if kind == "agl":
        assert b == 4
        # first column: 2 coins, reject if zero (one opened product), 4/3 tries; second column:
        # one coin s and two products s*c1; translation: 2 coins; one-hot rows: 3 products.
        return 2 * 4 / 3 + 1 + 2, 4 / 3 + 2 + 3, 2
    if kind == "fy":
        coins = prods = 0.0
        for k in range(2, b + 1):                      # selector uniform on k values
            w = ceil_lg(k)
            tries = (1 << w) / k
            coins += w * tries
            prods += ((1 << w) - w - 1) * tries
        prods += b * (b - 1) / 2                       # label tracking
        prods += (b - 1) * (b - 2)                     # powers y^2..y^(b-1) for b - 1 rows
        levels = ceil_lg(ceil_lg(b)) + (b - 1) + ceil_lg(b - 1)
        return coins, prods, levels
    if kind == "wreath":
        assert b == 16
        c, p, _ = sampler("agl", 4)
        c, p = 5 * c, 5 * (p - 3)                      # five affine samples without their one-hot rows
        return c, p + 15 * 11, 2 + 2
    raise ValueError(kind)


def design(name, layers, ell=32, proved=True):
    """layers: list of (block size, sampler kind)."""
    opened = prep = 0.0
    extra_levels = 0
    for b, kind in layers:
        per_layer = M * ell * (1 - 1 / b)
        opened += per_layer
        coins, prods, lev = sampler(kind, b)
        blocks = M // b
        if kind == "switch":
            prep += per_layer * (V + PROD) + blocks * coins * COIN
        else:
            prep += per_layer * (V + PROD) + blocks * (coins * COIN + prods * PROD)
        extra_levels = max(extra_levels, lev)
    opened += M * ell                                  # the output
    prep += M * ell * V                                # input masks
    recons = len(layers) + 2
    steps = 3 * recons
    online = opened * ONLINE + recons * CHECK
    macs = steps * MAC_STEP
    roots = 2 * extra_levels * ROOT_EXTRA
    total = SETUP + prep + SEALS + roots + MASKS_SENT + online + macs
    return dict(name=name, layers=len(layers), prep=prep / 1e6, roots=roots / 1e6, online=online / 1e6,
                total=total / 1e6, steps=steps, prep_rounds=7 + 2 * extra_levels, proved=proved)


def schedule(B, kind, D_digits, Rp):
    out = []
    for d in D_digits:
        k = kind if d == B else ("agl" if d == 4 else "switch" if d == 2 else "fy")
        out.append((d, k))
    return out + [(B, kind)] * Rp


def show(rows):
    print(f"  {'design':<46}{'layers':>7}{'steps':>7}{'prep MB':>9}{'+roots':>8}{'online MB':>11}{'total MB':>10}"
          f"{'prep rounds':>13}")
    for r in rows:
        mark = "" if r["proved"] else "  (rate beyond pairs not proved)"
        print(f"  {r['name']:<46}{r['layers']:>7}{r['steps']:>7}{r['prep']:>9.2f}{r['roots']:>8.2f}"
              f"{r['online']:>11.2f}{r['total']:>10.1f}{r['prep_rounds']:>13}{mark}")


def main():
    print("Block shuffle, M = 4096, n = 100, t = 33, GF(2^8), systematic reconstruction. Model from measured unit costs.")
    print("MB sent per validator; steps = message steps after the input deadline; layer counts from")
    print("05-block-shuffle-bound.out. Measured today (B = 2): preprocessing values 17.04, online 8.79, total 28.0, 189 steps.")
    print()
    # (B, sampler, pass digits, R' at 2^-40, R' at 2^-64)
    table = [
        (2, "switch", [2] * 12, 49, 71),
        (4, "agl", [4] * 6, 24, 35),
        (8, "fy", [8] * 4, 16, 24),
        (16, "fy", [16] * 3, 12, 18),
        (32, "fy", [32, 32, 4], 10, 14),
        (64, "fy", [64, 64], 8, 12),
    ]
    for ell, label in ((32, "32-byte items"), (16, "16-byte items"), (1500, "1,500-byte cells")):
        for idx, lam in ((3, 40), (4, 64)):
            if ell != 32 and lam == 64:
                continue
            print(f"{label}, 2^-{lam}")
            rows = []
            for row in table:
                B, kind, digits = row[0], row[1], row[2]
                Rp = row[idx]
                tag = {"switch": "coin switches (today)", "agl": "affine sampler", "fy": "Fisher-Yates sampler"}[kind]
                rows.append(design(f"B = {B}, {tag}", schedule(B, kind, digits, Rp), ell))
            if lam == 40:
                rows.append(design("B = 16, wreath S_4 wr S_4, if 15 layers hold",
                                   schedule(16, "wreath", [16] * 3, 12), ell, proved=False))
            show(rows)
            print()
    print("Sampler cost per block (coins, products, extra multiplicative levels):")
    for kind, b in (("switch", 2), ("agl", 4), ("fy", 8), ("fy", 16), ("fy", 32), ("fy", 64), ("wreath", 16)):
        c, p, lev = sampler(kind, b)
        print(f"  {kind:<7} B = {b:>2}: {c:7.1f} coins, {p:8.1f} products, {lev:>2} levels; "
              f"per item {(c * COIN + p * PROD) / b:6.1f} elements, against {32 * (1 - 1 / b) * (V + PROD):6.1f} "
              f"for the masks and Q v at 32-byte items")


if __name__ == "__main__":
    main()
