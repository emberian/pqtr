#!/usr/bin/env python3
"""Size of a proof of knowledge of a well-formed PQ-WOMBAT tree.

Parameters of the main set of eprint 2026/3366 (worst-case, quantum-128):
k = 2, d = 256, r = 5, log q = 28, gadget base 2^8.  The witness is one short
vector x_v per internal node above the bottom level, with every coefficient in
[-(b/2+1), b/2+1], plus the leaf bits.  The relation is linear over R_q:
B x_root = root and B x_child = G x_parent[child slot].

Prover time and argument size are WHIR's published figures (eprint 2024/1586,
section 6.3, Goldilocks, 128 bits, rate 1/2) applied to the number of committed
field elements.  OVERHEAD is an assumption, not a measurement: one extra column
of the witness size for the range argument and the quotients of the equations
modulo q.  No prover was run.
"""
import math

K, D_RING, R, LOGQ, LOGB = 2, 256, 5, 28, 8
ELL = math.ceil(LOGQ / LOGB)
M = K * R * ELL                      # ring elements per node
PER_NODE = M * D_RING                # short coefficients per node
EQ_PER_NODE = R * D_RING             # equations modulo q per node
WHIR_US_PER_COEFF = (47 / 2**24 * 1e6, 890 / 2**28 * 1e6)   # single thread, 2^24 and 2^28
WHIR_32T_US = (3.9 / 2**24 * 1e6, 63 / 2**28 * 1e6)
OVERHEAD = 2.0
LOT_KB, ENC_MS, DIGEST_KB = 488, 14.75, 4.4


def row(depth):
    nodes = 2 ** (depth - 1) - 1
    coeffs = nodes * PER_NODE
    committed = OVERHEAD * coeffs
    return dict(N=2 ** depth, nodes=nodes, coeffs=coeffs, log2_committed=math.log2(committed),
                eqs=nodes * EQ_PER_NODE,
                t1=(committed * WHIR_US_PER_COEFF[0] / 1e6, committed * WHIR_US_PER_COEFF[1] / 1e6),
                t32=(committed * WHIR_32T_US[0] / 1e6, committed * WHIR_32T_US[1] / 1e6))


def main():
    print(f"per node: {M} ring elements = {PER_NODE} short coefficients, {EQ_PER_NODE} equations mod q")
    print(f"{'N':>9} {'nodes':>8} {'coefficients':>13} {'log2 committed':>14} {'1 thread s':>16} {'32 threads s':>14}")
    for depth in (7, 8, 10, 13, 16, 20):
        r = row(depth)
        print(f"{r['N']:>9} {r['nodes']:>8} {r['coeffs']:>13.3e} {r['log2_committed']:>14.1f} "
              f"{r['t1'][0]:>7.1f}-{r['t1'][1]:<8.1f} {r['t32'][0]:>6.1f}-{r['t32'][1]:<7.1f}")
    path = 2 * 19 * PER_NODE  # old and new path of one leaf at depth 20
    print(f"one-leaf update at N = 2^20: {path} coefficients, "
          f"{OVERHEAD * path * WHIR_US_PER_COEFF[0] / 1e6:.1f}-{OVERHEAD * path * WHIR_US_PER_COEFF[1] / 1e6:.1f} s on one thread")
    print("argument size (WHIR, 128 bits, rate 1/2): 120-187 KiB with conjectured list decoding, "
          "621-770 KiB at 2^24-2^28 with unique decoding")
    print(f"\nwhen is a digest worth it?  digest {DIGEST_KB} KB + proof 120-770 KiB, against one ~1.2 kB OT key per position:")
    for n in (128, 256, 1024, 65536, 2 ** 20):
        print(f"  N = {n:>8}: per-position keys {n * 1.2 / 1e3:>9.1f} MB posted once; "
              f"sender message {LOT_KB} KB per bit read with the digest")


if __name__ == "__main__":
    main()
