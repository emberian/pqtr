#!/usr/bin/env python3
"""Cost model for the parts of the design that are not built or not run at full batch size.

Inputs that are measured elsewhere are passed on the command line or left at the defaults taken
from `out/measure.txt`. Everything printed here is arithmetic on stated formulas.
"""
from math import ceil, log2

LAMBDA = 128
Q_BITS = 12          # one element of GF(3329) on the wire
L_LIMBS = 2          # the generator's field GF(3329^2)
K_LIMBS = 13         # the MAC field of the workspace
SLOTS_PER_KEY = (6144 + 2 * K_LIMBS) / (1 - 2 / 3329)


def dpf_key_bits(domain_log, leaf_elems):
    """Tree DPF with a leaf of two positions: root seed, (seed + 2 bits) per level, leaf correction."""
    depth = domain_log - 1
    return LAMBDA + depth * (LAMBDA + 2) + 2 * leaf_elems * Q_BITS


def pair_side_seed_bits(c, t, log_n):
    coset_log = log_n - int(log2(t))
    products = 2 * (c * t) ** 2 * dpf_key_bits(coset_log, L_LIMBS)
    macs = 2 * c * t * dpf_key_bits(coset_log, 2 * K_LIMBS)
    return products + macs


def setup_bits_thm24(c, t, log_n, sets=2):
    """Communication per party of the malicious two-party seed generation, by the formula of
    ePrint 2023/845 Theorem 24 (taken from 2022/1035): (ct)^2 ((2 lambda + 3) log 2|G| +
    (9 t + 2) log(q - 1)), once per set of point functions. The consistency check has to run in
    the MAC field (2022/1035 Remark 5.2), so log(q - 1) is taken as the MAC field's size."""
    return sets * (c * t) ** 2 * ((2 * LAMBDA + 3) * (log_n + 1) + (9 * t + 2) * K_LIMBS * Q_BITS)


def main():
    print("# seeds and (unbuilt) seed generation, per member per key, by batch size")
    print("c t log2N keys/batch | seed/pair-side MB | seed per key per member kB (m=34, 67, 100) |"
          " seed-gen traffic/pair-side MB | per key per member kB (m=34, 67, 100)")
    for c, t in ((4, 16), (2, 64)):
        for log_n in (13, 20, 24, 28, 30):
            keys = max(1, int(2 ** log_n / SLOTS_PER_KEY))
            seed = pair_side_seed_bits(c, t, log_n)
            setup = setup_bits_thm24(c, t, log_n)
            per_key_seed = [seed * (m - 1) / keys / 8000 for m in (34, 67, 100)]
            per_key_setup = [setup * (m - 1) / keys / 8000 for m in (34, 67, 100)]
            print(f"{c} {t} {log_n} {keys} | {seed / 8e6:.2f} | "
                  + ", ".join(f"{v:.1f}" for v in per_key_seed)
                  + f" | {setup / 8e6:.2f} | " + ", ".join(f"{v:.1f}" for v in per_key_setup))
    print()
    print("# online traffic per key by product-check repetitions r (elements per sign: 1 + 2r)")
    for r in (1, 2, 4, 12):
        per_member = SLOTS_PER_KEY * (1 + 2 * r) * Q_BITS / 8000
        print(f"r={r}: products {per_member:.1f} kB per member per key; a shifted square passes with "
              f"probability at most 2^{r * log2(2 / 3329):.1f}")
    print()
    print("# burn accounting at r = 1: each attempt that fails costs a validator")
    for n in (100, 2000):
        f = (n - 1) // 3
        print(f"n={n}: 2f={2 * f} attempts at most, total success probability at most {2 * f * 2 / 3329:.3f}")


if __name__ == "__main__":
    main()
