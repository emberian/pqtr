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

print("PART 1. Agreement between two block hashes of one slot (Lemma 2 of the note)")
print("  Under independent hashing each member agrees with probability 1/L.  The adversary corrupts f members")
print("  AFTER it has seen the index vectors, so it spends no corruption on a member that agrees: the twin opens")
print("  when the agreement over all N members reaches a* = t - f.  (With the corrupt set fixed first, the count")
print("  is over the N - f others; the adaptive count is the one a theorem has to use.)")
print("  Liveness with o honest members offline needs t <= N - f - o, so a* = N - 2f - o.")
print("  p = Pr[Bin(N, 1/L) >= a*] is the chance for ONE pair of block hashes.  An adversary that prepares Q")
print("  candidate blocks has Q^2/2 pairs, so the generic work to find an opening pair is about p^(-1/2):")
print("  'bits' below is -log2(p)/2.  (Finding the pair among Q candidates is a near-neighbour search and costs")
print("  more than Q; the figure is a lower bound on the attack's work, in hash evaluations.)")
print()
KEY768, KEY512 = 1184, 800
Ls = [8, 16, 32, 64, 128, 256, 512, 1024, 4096]
for (N, f) in [(31, 10), (128, 42), (256, 85), (512, 170), (2000, 666)]:
    h = N - f
    for o in sorted({0, N // 10}):
        astar = N - 2 * f - o
        t = N - f - o
        print(f"  N = {N}, f = {f}, t = {t} ({o} honest members may be offline), a* = {astar}")
        line = "    L          : " + " ".join(f"{L:>7}" for L in Ls)
        bits = [(-log2_binom_tail(N, 1.0 / L, astar)) / 2 for L in Ls]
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

print("  The two figures of the lane audit (static count; N=128: 44 of 86 at L=32; N=512: 172 of 342 at L=8):")
print(f"    log2 Pr[Bin(86,1/32) >= 44]  = {log2_binom_tail(86, 1/32, 44):.1f}   (audit: -139.5)")
print(f"    log2 Pr[Bin(342,1/8) >= 172] = {log2_binom_tail(342, 1/8, 172):.1f}   (audit: -211.1)")
print("  Both reproduce.  As work they are 2^70 and 2^106 (pairs, not candidates); with adaptive corruption:")
print(f"    log2 Pr[Bin(128,1/32) >= 44] = {log2_binom_tail(128, 1/32, 44):.1f},  log2 Pr[Bin(512,1/8) >= 172] = {log2_binom_tail(512, 1/8, 172):.1f}")
print()
print("  Construction S: the challenge c of member i is one of 512 monomials (9 bits), or a product of two (17 bits).")
print("  With ramp wraps any t - 16 shares reveal nothing, so the twin is safe while f + agreement <= t - 16;")
print("  it starts to leak at agreement a* = t - 15 - f.")
for (N, f, t) in [(128, 42, 86), (256, 85, 171), (512, 170, 342), (2048, 682, 1366)]:
    astar = t - 15 - f
    b9 = -log2_binom_tail(N, 1 / 512, astar) / 2
    b17 = -log2_binom_tail(N, 1 / 2**17, astar) / 2
    k = ceil(256 / 9)
    rs = f"Reed-Solomon over GF(512), k = {k}: agreement <= {k-1}, allowed {t - 16 - f}: {'closed for certain' if k - 1 <= t - 16 - f else 'NOT enough'}" if N <= 512 else "Reed-Solomon needs a challenge set of at least N values"
    print(f"    N = {N}, t = {t}: a* = {astar}; bits with 9-bit challenges {b9:.0f}, with 17-bit challenges {b17:.0f}; {rs}")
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

print()
print("PART 4. End to end, against 1,120 bytes per member")
print("  What every validator receives per slot, divided by (members x encrypted transactions): the all-in")
print("  bytes per member per transaction.  Inputs (measured unless marked):")
print("   A  : 173 + 1120 N per transaction; one seed release with paths per member per slot, 704 B (lane figure);")
print("        keys of the N - t silent members, 1184 B each, once per slot under slot-level keys.")
print("   PD : private delivery: 161 + 32 N public per transaction; per member per slot a signed holding")
print("        (3345 + k/8 B) and a signed response (3357 + 32 k B) [fitted to the measured 3353 and 5405 at k = 64];")
print("        the N point-to-point deliveries of 2105 to 2233 B per transaction are NOT gossip and are listed apart.")
print("   S  : rank 5, ramp wraps: fixed part of the ciphertext + 4 B per member; pair per member per slot;")
print("        key proof per member, amortised over the 256 slots it covers; 480 B release per member per slot.")
S = {128: (2448, 7680, 667_652), 512: (3984, 8000, 688_371), 2048: (10128, 8320, 722_774)}
T = {128: 86, 512: 342, 2048: 1366}
PATH = {128: 224, 512: 288, 2048: 352}
print(f"    {'N':>5} {'k':>4} | {'A':>8} {'PD gossip':>10} {'PD p2p':>8} {'S':>8} | per slot, MB: {'A':>8} {'PD':>7} {'S':>7}")
for N in (128, 512, 2048):
    ct, pair, proof = S[N]
    t = T[N]
    for k in (1, 4, 10, 16, 64, 256):
        a = k * (173 + 1120 * N + 32) + N * 704 + (N - t) * 1184
        pd = k * (161 + 32 * N + 32) + N * (3345 + k / 8 + 3357 + 32 * k)
        p2p = k * N * (757 + 1124 + PATH[N])
        sr = k * (ct + 32) + N * (pair + proof / 256 + 480)
        print(f"    {N:>5} {k:>4} | {a/(N*k):>8.0f} {pd/(N*k):>10.0f} {p2p/(N*k):>8.0f} {sr/(N*k):>8.0f} |"
              f"               {a/1e6:>8.2f} {pd/1e6:>7.2f} {sr/1e6:>7.2f}")
    fixed_s = N * (pair + proof / 256 + 480)
    fixed_a = N * 704 + (N - t) * 1184
    per_tx_a = 173 + 1120 * N + 32
    per_tx_s = ct + 32
    print(f"      break-even of S against A at N = {N}: k = {(fixed_s - fixed_a)/(per_tx_a - per_tx_s):.1f} encrypted transactions per slot")
print("  In the block of slot n+2 (bytes), N = 128 / 512 / 2048:")
for label, fn in [("A: t seed releases with paths", lambda N: T[N] * 704),
                  ("PD: one 32 B key per seen ticket, k = 64", lambda N: 64 * 32),
                  ("S, good case: the tape of 2t B per transaction, k = 64", lambda N: 64 * 2 * T[N]),
                  ("S, any ticket spoiled: the t released keys, once, and the tapes", lambda N: T[N] * 480 + 64 * 2 * T[N]),
                  ("the post's design with S as its scheme: the t keys, always", lambda N: T[N] * 480)]:
    print(f"    {label:<62} {fn(128):>8,} {fn(512):>8,} {fn(2048):>9,}")

print()
print("PART 5. The registration proof, from the measured sizes (rank 5)")
print("  Built: one proof per member per 256 slots; 145 opened columns, each one registered column with salt and path;")
print("  the combination w and the quotient g (11.8 kB and 30.3 kB at rank 4, N = 128, per the lane report).")
for N in (128, 512, 2048):
    ct, pair, proof = S[N]
    col = pair // 2
    cols = 145 * (col + 16 + 13 * 32)
    wg = proof - cols
    print(f"    N = {N}: proof {proof:,} B = {proof/256:,.0f} B per slot = {100*proof/(256*pair):.0f}% of the pair stream; "
          f"columns about {cols:,} B, w and g about {wg:,} B; per slot for the committee: {N*proof/256/1e3:,.0f} kB")
print("  Extrapolated, NOT built: an epoch of 8,192 slots in one proof.  The opened columns do not grow (their paths")
print("  gain 5 hashes); w and g are polynomials over the slots and grow with them, here taken as 32 times.")
for N in (128, 512, 2048):
    ct, pair, proof = S[N]
    col = pair // 2
    cols = 145 * (col + 16 + 13 * 32)
    wg = proof - cols
    big = 145 * (col + 16 + 18 * 32) + 32 * wg
    print(f"    N = {N}: about {big/1e6:.2f} MB per member per 8,192 slots = {big/8192:,.0f} B per slot "
          f"= {100*big/(8192*pair):.1f}% of the pair stream  (the lane that proposed this registration wrote 111 kB)")
