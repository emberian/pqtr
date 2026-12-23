#!/usr/bin/env python3
"""Arithmetic behind 01-mempool.md.  Run: python3 -I 01-mempool-budget.py

Part 1: diverse-indexed key schedules.  Member i's leaf for identity id is
y_i(id) = H(i, slot, id) mod L (or the i-th symbol of a Reed-Solomon codeword
of H(slot, id)).  A release for one block hands the adversary one leaf seed
per honest member; it opens a share of a ciphertext for the twin block only
where the two blocks' indices agree.  We bound the agreement.

Part 2: bytes per slot for the constructions compared in the note.

Part 3: what a forced "this ciphertext is malformed" claim costs, and who pays.

Inputs that are measurements are quoted from the lane reports named in the
note; everything else is arithmetic done here.
"""
from math import lgamma, log, log2, exp, ceil, comb

def log2_binom_tail(n, p, a):
    """log2 Pr[Bin(n,p) >= a], exact sum in log space."""
    if a <= 0:
        return 0.0
    if a > n:
        return float("-inf")
    terms = []
    for j in range(a, n + 1):
        lt = (lgamma(n + 1) - lgamma(j + 1) - lgamma(n - j + 1)
              + j * log(p) + (n - j) * log(1 - p))
        terms.append(lt)
    m = max(terms)
    return (m + log(sum(exp(t - m) for t in terms))) / log(2)

print("PART 1. Agreement between two block hashes of one slot, among honest members")
print("  h = N - f honest members; under independent hashing each agrees with probability 1/L.")
print("  The twin opens when the agreement among honest members reaches a* = t - f (the f corrupt members")
print("  hold all their leaves).  Liveness with o honest members offline needs t <= N - f - o, so a* = N - 2f - o.")
print("  p = Pr[Bin(h, 1/L) >= a*] is the chance for ONE pair of block hashes.  An adversary that prepares Q")
print("  candidate blocks has Q^2/2 pairs, so the generic work to find an opening pair is about p^(-1/2):")
print("  'bits' below is -log2(p)/2.  (Finding the pair among Q candidates is a near-neighbour search and costs")
print("  more than Q; the figure is therefore a lower bound on the attack's work, in hash evaluations.)")
print()
KEY768, KEY512 = 1184, 800
Ls = [8, 16, 32, 64, 128, 256, 512, 1024, 4096]
for (N, f) in [(31, 10), (128, 42), (256, 85), (512, 170), (2000, 666)]:
    h = N - f
    for o in sorted({0, N // 10}):
        astar = N - 2 * f - o
        t = N - f - o
        print(f"  N = {N}, f = {f}, t = {t} ({o} honest members may be offline), a* = {astar} of h = {h}")
        line = "    L          : " + " ".join(f"{L:>7}" for L in Ls)
        bits = [(-log2_binom_tail(h, 1.0 / L, astar)) / 2 for L in Ls]
        print(line)
        print("    bits       : " + " ".join(f"{b:>7.0f}" for b in bits))
        ok128 = next((L for L, b in zip(Ls, bits) if b >= 128), None)
        ok80 = next((L for L, b in zip(Ls, bits) if b >= 80), None)
        def tab(L):
            return "none in range" if L is None else f"L = {L} ({L*KEY768/1000:.0f} kB of ML-KEM-768 keys per member per slot)"
        print(f"    smallest L for 128 bits: {tab(ok128)};  for 80 bits: {tab(ok80)}")
    # Reed-Solomon variant: alphabet q >= N, k symbols with k*log2(q) >= 256, hard cap k-1
    q0 = 1 << ceil(log2(N))
    for q in (q0, 2 * q0, 4 * q0):
        k = ceil(256 / log2(q))
        if k - 1 < h:
            tmin = f + (k - 1) + 1
            print(f"    Reed-Solomon over GF({q}), k = {k}: any two distinct codewords agree in <= {k-1} places, so under "
                  f"collision resistance of a 256-bit H the twin is closed for every t >= {tmin} "
                  f"(offline tolerance up to {N - f - tmin}); table {q*KEY768/1000:.0f} kB per member per slot")
        else:
            print(f"    Reed-Solomon over GF({q}) would need k = {k} >= h = {h}: no cap below the honest count")
    print()

print("  Check against the two figures of the lane audit (N=128: 44 of 86 at L=32; N=512: 172 of 342 at L=8):")
print(f"    log2 Pr[Bin(86,1/32) >= 44]  = {log2_binom_tail(86, 1/32, 44):.1f}   (audit: -139.5)")
print(f"    log2 Pr[Bin(342,1/8) >= 172] = {log2_binom_tail(342, 1/8, 172):.1f}   (audit: -211.1)")
print("  Both agree.  Read as work, they are 2^70 and 2^106: per-pair probability is not the security level.")
print()

print("PART 2. Bytes per slot, k = 64 encrypted transactions, every validator's view")
print("  A(b): public ML-KEM-768 wraps, 173 + 1120 N per transaction (measured, mempool lane report sec. 3.2).")
print("  S-RPW rank 5: ciphertext overhead 2448 / 3984 / 10128 B at N = 128 / 512 / 2048; pair 7680 / 8000 / 8320 B;")
print("    released key 480 B (measured, ramp-wrap lane report, table of measurements).")
print("  Lattice-SNARK proof size taken as 113.6 kB, the ML-DSA-65 row at 16,384 signatures of the aggregation paper's")
print("    Table 6; that system proves a different relation, so this is a size class, not a measurement of ours.")
SNARK = 113_552
rows = [(128, 86, 2448, 7680), (512, 342, 3984, 8000), (2048, 1366, 10128, 8320)]
k = 64
print(f"    {'N':>5} {'t':>5} | {'A(b) ct':>9} | {'S ct':>8} {'directory':>10} {'t keys':>8} {'t keys+silent u':>16} {'SNARK':>8}")
for N, t, ct, pair in rows:
    a_ct = k * (173 + 1120 * N + 32)
    s_ct = k * (ct + 32)
    directory = N * pair
    keys = t * 480
    # validators without the directory: releasers' (z, z') give u; silent members' u (one column) with a Merkle path
    col = pair // 2
    keys_silent = t * 960 + (N - t) * (col + 32 * 13)
    print(f"    {N:>5} {t:>5} | {a_ct/1e6:>7.2f}MB | {s_ct/1e3:>6.0f}kB {directory/1e6:>8.2f}MB {keys/1e3:>6.0f}kB {keys_silent/1e3:>14.0f}kB {SNARK/1e3:>6.0f}kB")
print("  The directory is per slot whether or not any transaction is encrypted; the other columns are per slot with at least one.")
print("  t keys exceed the proof once t * 480 > 113,552, i.e. t >= %d (N about %d at t = 2N/3)." % (ceil(SNARK/480), ceil(SNARK/480*3/2)))
print()

print("PART 3. A forced void")
print("  In S the release is per identity (per block hash), so ONE set of t keys is the evidence for every malformed")
print("  transaction of the slot.  With private delivery the evidence is per ticket (t keys with paths, 260 B each).")
GAS_PER_BYTE = 40        # calldata floor price for a non-zero byte (EIP-7623), from memory
BLOCK_GAS = 60_000_000   # gas limit, from memory; a parameter, not a claim
for N, t, ct, pair in rows:
    ev = t * 480
    print(f"    N = {N}: evidence {ev/1e3:.0f} kB once per slot = {ev*GAS_PER_BYTE/1e6:.2f} M gas "
          f"({100*ev*GAS_PER_BYTE/BLOCK_GAS:.1f}% of a {BLOCK_GAS//10**6} M block) however many tickets are malformed; "
          f"per-ticket evidence under private delivery: {t*260/1e3:.0f} kB each, {64*t*260/1e6:.2f} MB for 64")
print("  A proof of the SNARK size class would be %.2f M gas (%.1f%%) at every N." % (SNARK*GAS_PER_BYTE/1e6, 100*SNARK*GAS_PER_BYTE/BLOCK_GAS))
