#!/usr/bin/env python3
"""Cost model (bytes sent per validator per key) for two packed layouts of dealer-free ML-KEM-768
key generation, with the checks that packing needs at n = 3f + 1 (see docs/reports/pqtr-mpc-improve.md §5):

  P2  inter-key: one packed sharing holds one coefficient of w keys; transposed to per-key storage.
  P1  intra-key: one packed sharing holds w coefficients of one key (NTT fibres); no transpose,
      but a dealt linear-map pair per block for the last NTT layers, for s and for e.

Both include: dealt degree-2D square masks, a two-level inner-product compression of the square
relation with degree reduction through double sharings (the only openings are of degree <= 2f),
a zero-on-slots mask and a committed opening for the public key, and per-share release anchors.
Field elements are 12 bits, extension elements 17 bytes, hashes 32 bytes. This is arithmetic, not
a measurement.
"""
import math
Q = 3329

def model(n, w, keys, layout):
    f = (n - 1) // 3
    D = f + w - 1
    assert 2 * D + 1 <= n, "collectors need 2D + 1 members"
    top = f + (3 if layout == "P2" else 2) * (w - 1)        # degree of the opened public key
    assert top <= 2 * f, f"public-key opening of degree {top} exceeds 2f = {2*f}"
    if layout == "P1":
        assert 128 % w == 0
        gen = keys
    else:
        assert 768 % w == 0
        gen = math.ceil(keys / w) * w                        # chunks are filled with throwaway keys
    deal = lambda polys: math.ceil(polys / (n - f)) * n      # elements a party sends to deal `polys` extracted sharings
    need = gen * 6144 // w
    p_ok = (1 - 1 / Q) ** w                                  # a row is usable if no slot has y = 0
    M = math.ceil(need / p_ok + 10 * math.sqrt(need * (1 - p_ok)) / p_ok) + 8
    s = max(1, math.ceil(math.sqrt(M / 2))); k = math.ceil(M / s)
    R = (k - 1) + (2 * s + 1)                                # degree reductions of extension-field values
    t_rows = 768 * gen // w
    if layout == "P2":
        pair_polys = 2 * 768 * gen // w + 11 * 2 * w         # transpose tiles: 768/w per chunk, 2w sharings each
        opened = 768 * gen // w                              # masked opening of s
    else:
        pair_polys = 2 * 1536 * gen // w + 11 * 4            # block maps for s and e
        opened = 1536 * gen // w
    p2p = (deal(M + 33 + 11 * gen)                           # x: bits, blind, compression mask, anchor masks
           + deal(M)                                         # degree-2D square masks
           + 2 * deal(11 * R + 11)                           # double sharings
           + deal(t_rows + 11) + deal(11)                    # zero-on-slots mask and blind of the public-key opening
           + deal(pair_polys)
           + M * (2 * D + 1) / n                             # square shares to collectors
           + 11 * R * (2 * D + 1) / n)                       # products to collectors
    chain_el = M * w / n + opened + t_rows                   # y, masked opening, public-key opening
    chain_b = 96 + 32 + 32 * gen + 96 + 7 * 17 + 1 + R * w * 17 / n + 4 * 17 + 17 + 32
    total = (p2p + chain_el) * 1.5 + chain_b
    return {
        "f": f, "D": D, "rows": M, "reductions": R,
        "per_key": total / keys,
        "chain_per_key_all": n * (chain_el * 1.5 + chain_b) / keys,
        "vote": 1152 // w + 17 + 16,
    }

if __name__ == "__main__":
    print("| n | layout | w | keys | B per validator per key | chain B per key (all validators) | release vote B |")
    print("|---:|---|---:|---:|---:|---:|---:|")
    for n, cases in [(100, [("P2", 12), ("P1", 16)]), (2000, [("P2", 192), ("P1", 128)])]:
        for layout, w in cases:
            for keys in sorted({1, 16, w, 8 * w, 1536}):
                r = model(n, w, keys, layout)
                print(f"| {n} | {layout} | {w} | {keys} | {r['per_key']:,.0f} | {r['chain_per_key_all']:,.0f} | {r['vote']} |")
