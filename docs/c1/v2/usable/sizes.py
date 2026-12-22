"""Counts and sizes used in docs/c1/v2/usable.md. Run: python3 -I sizes.py"""
from math import comb, log2, ceil

Q61 = 2**61 - 139263
Q62 = 2**62 - 65535
MLKEM768_EK, MLKEM768_CT = 1184, 1088
MLDSA65_SIG = 3309
D = 4096


def t1(n, f, q, coords, tail=192):
    # v3s::masked_combinations: least t with C(n-1, f+2) * coords^t * 2^tail <= q^t
    lhs = comb(n - 1, f + 2) << tail
    rhs, t = 1, 0
    while lhs > rhs:
        lhs *= coords
        rhs *= q
        t += 1
    return t


def packed(count, bits):
    return (count * bits + 7) // 8


print("# candidate corrupted sets (exactly f): C(n, f)")
for n, f in [(4, 1), (7, 2), (100, 33), (2000, 666)]:
    c = comb(n, f)
    le = sum(comb(n, k) for k in range(f + 1))
    show = (lambda x: str(x) if x < 10**6 else f"2^{log2(x):.1f}")
    print(f"n={n} f={f}: C(n,f) = {show(c)};  sets of size <= f: {show(le)}")

print("\n# PRSS pad (claims, small committees): per attempt C(n,f) key commitments; seat i holds C(n-1,f) keys")
K = 3
for n, f in [(4, 1), (7, 2), (10, 3), (13, 4)]:
    sets, per_seat = comb(n, f), comb(n - 1, f)
    commits = K * sets * 32
    body = K * per_seat * 32 + 64
    seat = MLKEM768_CT + body
    total = commits + n * seat
    print(f"n={n} f={f}: C(n,f)={sets}, keys per seat={per_seat}; K={K}: commitments {commits} B, per seat {seat} B, "
          f"claim pad material {total} B; XOF elements per seat per attempt {per_seat * D}")

print("\n# dealt pad (claims, any n): one dealing of d uniform coordinates (the pad of z1) per attempt")
for n, f, q, qb in [(4, 1, Q61, 61), (7, 2, Q61, 61), (100, 33, Q61, 61), (2000, 666, Q62, 62)]:
    tt = t1(n, f, q, D)
    header = 32 + packed(tt * (f + 1), qb) + MLDSA65_SIG
    env = packed(D + tt, qb) + 32 + MLKEM768_CT + 64
    print(f"n={n} f={f}: t1={tt}; header {header} B; envelope per seat {env} B; per attempt total {header + n * env} B "
          f"= {(header + n * env) / 2**20:.2f} MiB")

print("\n# t1 of a Prep dealing (13,056 coordinates), for reference")
for n, f, q in [(4, 1, Q61), (7, 2, Q61), (100, 33, Q61), (2000, 666, Q62)]:
    print(f"n={n} f={f}: t1 = {t1(n, f, q, 13056)}")

print("\n# per-receiver envelope-key commitments in a Prep header: 32 n bytes")
for n in [4, 7, 100, 2000]:
    print(f"n={n}: {32 * n} B")

print("\n# padded RelMsg body: same rows as RelMsg (z1 + E1, z3), plus claim id, attempt, assignment number")
for qb in (61, 62):
    print(f"q_bits={qb}: rows {packed(2 * D, qb)} B")
