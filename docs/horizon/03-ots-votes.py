"""One-time hash votes: what a double vote gives away, and what a vote costs.

Part 1. The one-time signature of crates/pqtr-sched/src/ots.rs is WOTS+C with
24 chains of length 256 and a digest whose 24 base-256 digits must sum to
3,060. A signature for digits d shows chain i at position d[i], and anyone can
walk a chain further. Two signatures under one key, for digits d and d', show
chain i at min(d[i], d'[i]). A third party can then sign every digest e with
e[i] >= min(d[i], d'[i]) for all i and digit sum 3,060. This script counts
those digests exactly (a convolution over the chains) for random pairs d, d'
and reports the expected number of salts an outsider must try before a message
of its choice has such a digest. With one signature the only such digest is d
itself, which is the fixed-sum argument of the source file.

Part 2. Bytes per decided height for three vote formats at n = 31, 100, 2,000,
and the hash calls to check a vote at Winternitz parameters 16, 32 and 256.
Every constant is named below with its source.

Run: python3 -I 03-ots-votes.py
"""
import math
import random

CHAINS, TOP, SUM = 24, 255, 3060      # pqtr-sched/src/ots.rs: CHAINS, TOP, SUM


def fixed_sum_vector(rng):
    """A uniform digit vector conditioned on the fixed sum: what a signer's
    salt grinding produces."""
    while True:
        d = [rng.randrange(256) for _ in range(CHAINS)]
        if sum(d) == SUM:
            return d


def count_at_least(low):
    """Number of digit vectors e with low[i] <= e[i] <= 255 and sum SUM."""
    ways = [0] * (SUM + 1)
    ways[0] = 1
    for lo in low:
        new = [0] * (SUM + 1)
        prefix = [0]
        for w in ways:
            prefix.append(prefix[-1] + w)
        for s in range(SUM + 1):
            # e in [lo, 255]: previous sum in [s - 255, s - lo]
            a, b = max(0, s - TOP), s - lo
            if b >= a:
                new[s] = prefix[b + 1] - prefix[a]
        ways = new
    return ways[SUM]


def part1():
    rng = random.Random(20261222)
    total = 256 ** CHAINS
    all_sum = count_at_least([0] * CHAINS)
    print("Part 1. WOTS+C, 24 chains, w = 256, digit sum 3,060")
    print(f"  a random salt has the fixed sum with probability 2^"
          f"{math.log2(all_sum / total):.2f} "
          f"(so signing grinds about {total // all_sum} salts)")
    one = fixed_sum_vector(rng)
    print(f"  digests signable from ONE signature: {count_at_least(one)} "
          f"(the signed one)")
    for sigs in (2, 3, 4):
        logs = []
        for _ in range(200):
            vs = [fixed_sum_vector(rng) for _ in range(sigs)]
            low = [min(v[i] for v in vs) for i in range(CHAINS)]
            logs.append(math.log2(total / count_at_least(low)))
        logs.sort()
        print(f"  after {sigs} signatures under one key: a chosen message "
              f"needs 2^{logs[len(logs) // 2]:.1f} salts (median of 200 "
              f"pairs; range 2^{logs[0]:.1f} to 2^{logs[-1]:.1f})")


# Sizes in bytes.
WOTS_256 = 608        # pqtr-sched ots.rs: OneTimeSignature::LEN (seed 24, salt 8, 24 x 24)
WOTS_32 = 952         # Alpenglow v1.2 Table 13, w = 32 (via pqois F-lit §1.3)
REVEAL = 32           # a seed-hash preimage; pqtr-sched leaves are 32-byte Keccak
MLDSA65 = 3309        # FIPS 204
MAC_MSG = 64          # pqois core-v3.md §1.5 (a guess there)
HDR_SIG = 84          # Alpenglow v1.2 Table 24: 1,036-byte packet for a 952-byte signature
HDR_REVEAL = 52       # same table: 76-byte packet for a 24-byte reveal
RATIFY = 3405         # pqois core-v3.md §1.5: signature + 64 header + one 32-byte share
DOVETAIL = {31: 107_461, 100: 107_468, 2000: 111_580}
# Dovetail proof bytes, ML-DSA-65 (pqois aggregation.md §1.3): the 256-record
# floor, the measured n = 100 certificate, and the 4,096-record size as an upper
# bound for the 1,334 signers of n = 2,000 (2,048 records; that size is not listed)
HEIGHTS = 1 << 14     # heights per epoch, an assumption: path of 14 hashes
SIBLINGS = 3 * 32     # the other holders in one height's leaf, an assumption


def part2():
    print("\nPart 2. Bytes per validator per decided height, inbound, good "
          "case (one vote that names a\n  digest and one that does not, from "
          "each of n - 1 peers)")
    print(f"  {'n':>6} {'one-time w=256':>15} {'one-time w=32':>14} "
          f"{'ML-DSA-65 x2':>13} {'MAC core + flat RATIFY':>23}")
    for n in (31, 100, 2000):
        peers = n - 1
        a = peers * (WOTS_256 + HDR_SIG + REVEAL + HDR_REVEAL)
        b = peers * (WOTS_32 + HDR_SIG + REVEAL + HDR_REVEAL)
        c = peers * 2 * (MLDSA65 + HDR_SIG)
        d = peers * (2 * MAC_MSG + RATIFY) + MAC_MSG   # PREPARE once, two votes, RATIFY
        print(f"  {n:>6} {a / 1e3:>13.1f}kB {b / 1e3:>12.1f}kB "
              f"{c / 1e3:>11.1f}kB {d / 1e3:>21.1f}kB")
    print("\n  A certificate that an outsider checks against one root per "
          "validator: q votes, each with\n  its reveal, the height's other "
          "holders and a path of log2(heights) hashes")
    print(f"  {'n':>6} {'q':>5} {'one-time list':>14} {'ML-DSA-65 list':>15} "
          f"{'Dovetail':>10}")
    for n in (31, 100, 2000):
        f = (n - 1) // 3
        q = n - f
        per = WOTS_256 + REVEAL + SIBLINGS + 32 * int(math.log2(HEIGHTS))
        print(f"  {n:>6} {q:>5} {q * per / 1e3:>12.1f}kB "
              f"{q * MLDSA65 / 1e3:>13.1f}kB {DOVETAIL[n] / 1e3:>8.1f}kB")
    print(f"  (one-time entry: {per} B per signer)")
    cut = 100 * 21
    print(f"\n  A cut of 100 instances of 31 (2,100 signers): one-time lists "
          f"{cut * per / 1e6:.2f} MB, ML-DSA-65 lists "
          f"{cut * MLDSA65 / 1e6:.2f} MB, one Dovetail proof 0.11 MB")

    print("\n  Hash calls to check one vote on a 24-byte digest (expected, "
          "fixed-sum encoding: the\n  walk from the signed digits to the "
          "chain ends is chains x (w - 1) / 2)")
    for w, bits in ((16, 4), (32, 5), (256, 8)):
        chains = math.ceil(192 / bits)
        print(f"    w = {w:>3}: {chains:>2} chains, signature "
              f"{chains * 24 + 32:>5} B, verify {chains * (w - 1) / 2:>6.0f}"
              f" calls, key generation {chains * (w - 1):>5} calls")
    print("    a vote that names no digest (finalize, skip): 1 call and a "
          "Merkle path")


if __name__ == "__main__":
    part1()
    part2()
