"""Arithmetic behind 03-pqois-layer.md. Nothing here is a measurement.

Part A  the roster identities at n = 3f + 2c + 1 and what counting crashes
        as Byzantine costs.
Part B  bytes per slot per validator, good case, for the core as it is
        (MAC'd agreement and one ML-DSA RATIFY) and for one-time votes with
        a one-time RATIFY, and the size of the three certificate forms.
Part C  the closed-epoch count: how many keys of an epoch an adversary can
        ever hold once a handover certificate exists, checked exhaustively.
Part D  quorums in which a convicted arbiter counts for every statement:
        exhaustive check that two such quorums for different outcomes share
        a safe arbiter when only unsafe arbiters can be convicted, and the
        smallest case in which they do not when a safe one can be.
Part E  what a later corruption needs in order to rewrite a closed height.
Part F  the recovery bound that core-v3.md section 3.3 takes from Orcaella,
        with and without evidence from the hot path.

Run: python3 -I 03-layer-budget.py
"""
from itertools import combinations, product

# ---- constants, each with its source -------------------------------------
OTS = 608            # pqtr-sched/src/ots.rs, OneTimeSignature::LEN
REVEAL = 32          # a preimage under a committed leaf (Keccak-256 leaves)
HDR_SIG = 84         # Alpenglow v1.2 Table 24: 1,036 B packet for a 952 B signature
HDR_REVEAL = 52      # same table: 76 B packet for a 24 B reveal
MLDSA = 3309         # FIPS 204, ML-DSA-65 signature
MLDSA_PK = 1952      # FIPS 204, ML-DSA-65 public key
MAC = 64             # pqois core-v3.md section 1.5 (a guess there)
RATIFY_HDR = 64      # core-v3.md section 1.5
SHARE = 32           # core-v3.md section 1.5
PATH = 14 * 32       # Merkle path for an epoch of 2^14 slots
OUTSIDER = OTS + REVEAL + 96 + PATH   # 03-ots-votes.py: one signer's entry, 1,184 B
DOVETAIL = {21: 107_461, 67: 107_468, 2100: 111_601}
# pqois aggregation.md section 1.3: 256 records ML-DSA-65; the n = 100
# certificate; the measured cut of 100 instances of 31.
KEYGEN = 6120        # chain steps to make one WOTS+C key (ots.rs, holder())
SLOTS = 1 << 14      # slots per epoch, an assumption


def part_a():
    print("A. Rosters. q = n - f - c; two quorums share 2q - n; counting "
          "crashes as Byzantine needs 3(f + c) + 1.")
    print(f"   {'f':>3} {'c':>3} {'n':>4} {'q':>4} {'2q-n':>5} "
          f"{'n if crashes count as Byzantine':>32}")
    for f, c in ((10, 0), (8, 3), (6, 6), (4, 9), (20, 19), (25, 11)):
        n = 3 * f + 2 * c + 1
        q = n - f - c
        print(f"   {f:>3} {c:>3} {n:>4} {q:>4} {2 * q - n:>5} "
              f"{3 * (f + c) + 1:>32}")


def part_b():
    print("\nB. Bytes per slot per validator, inbound, good case, "
          "payload excluded.")
    print(f"   {'n':>5} {'MAC core + ML-DSA RATIFY':>25} "
          f"{'one-time votes + one-time RATIFY':>33} {'ratio':>6}")
    for n in (31, 100, 1000):
        p = n - 1
        old = p * (2 * MAC + MLDSA + RATIFY_HDR + SHARE) + MAC
        new = p * (OTS + HDR_SIG + REVEAL + HDR_REVEAL
                   + OTS + RATIFY_HDR + SHARE)
        print(f"   {n:>5} {old / 1e3:>23.1f}kB {new / 1e3:>31.1f}kB "
              f"{new / old:>6.2f}")
    print("   (one-time side per peer: a notarize vote "
          f"{OTS + HDR_SIG} B, a finalize reveal {REVEAL + HDR_REVEAL} B, "
          f"a RATIFY {OTS + RATIFY_HDR + SHARE} B)")
    print("\n   A finality certificate of one instance of 31 (q = 21), "
          "and a cut of 100 such instances:")
    one = 21 * OUTSIDER
    print(f"     one-time list   {one / 1e3:7.1f} kB   cut "
          f"{100 * one / 1e6:5.2f} MB")
    print(f"     ML-DSA-65 list  {21 * MLDSA / 1e3:7.1f} kB   cut "
          f"{2100 * MLDSA / 1e6:5.2f} MB")
    print(f"     one aggregate   {DOVETAIL[21] / 1e3:7.1f} kB   cut "
          f"{DOVETAIL[2100] / 1e6:5.2f} MB (measured, 0.96 s)")
    print("\n   What a verifier holds per validator per epoch: a 32 B root "
          f"for the vote tree, and {MLDSA_PK} B\n   more if the instance "
          "also signs cut votes with ML-DSA-65.")
    for n in (31, 100):
        print(f"     n = {n:>3}: {n * 32 / 1e3:5.1f} kB hash-only, "
              f"{n * (32 + MLDSA_PK) / 1e3:6.1f} kB with ML-DSA keys")
    per_slot = 2 * KEYGEN + 2
    print(f"\n   Key generation: two one-time keys and two reveals per "
          f"slot are {per_slot:,} hash calls,\n   {per_slot * SLOTS:,} per "
          f"epoch of {SLOTS:,} slots. The table of leaves a member gives "
          f"its peers is\n   {4 * 32 * SLOTS / 1e6:.1f} MB per epoch "
          f"against {PATH} B of path per vote without it.")


def part_c():
    """A handover certificate has kappa signers. An honest signer erased
    every key of the epoch before its signature left. The adversary holds
    the keys of the b members corrupt while the set was active, and can
    later corrupt every member that did not erase. It needs kappa keys to
    certify anything the honest signers did not sign."""
    bad = 0
    cases = 0
    for n in range(4, 41):
        for kappa in range(n // 2 + 1, n + 1):
            for b in range(0, n + 1):
                # corrupt members that signed the handover: 0..min(b, kappa)
                for corrupt_signers in range(0, min(b, kappa) + 1):
                    honest_signers = kappa - corrupt_signers
                    if honest_signers > n - b:
                        continue
                    cases += 1
                    ever = n - honest_signers      # every key not erased
                    can_forge = ever >= kappa
                    safe = b <= 2 * kappa - n - 1
                    if safe and can_forge:
                        bad += 1
    print(f"\nC. Closed epochs. {cases:,} cases (n up to 40, every "
          f"threshold above n/2, every b, every split of the\n   signers): "
          f"{bad} in which b <= 2*kappa - n - 1 and the keys that were "
          f"never erased reach kappa.")
    for n, kappa in ((31, 21), (100, 67)):
        b = 2 * kappa - n - 1
        print(f"   n = {n}, kappa = {kappa}: with b = {b} the adversary "
              f"can ever hold at most {b + n - kappa} keys of the epoch; "
              f"with b = {b + 1}, {b + 1 + n - kappa}.")
    print("   A verifier's threshold kappa above the quorum q with which "
          "the set hands over: the handover has q\n   signers, so the "
          "keys never erased are at most b + n - q, and the bound is "
          "b <= kappa + q - n - 1.")
    for n, q, kappa in ((100, 67, 67), (100, 67, 75), (100, 67, 80),
                        (31, 21, 26)):
        print(f"     n = {n}, q = {q}, kappa = {kappa}: safe while active "
              f"up to b = {2 * kappa - n - 1}, closed for ever up to "
              f"b = {kappa + q - n - 1}")


def part_d():
    """Arbiters 0..m-1. An outcome certificate is a set of l arbiters, each
    of which certified the outcome or is convicted. A safe arbiter
    certifies one outcome. An unsafe one may certify both."""
    def violations(m, l, unsafe, convictable):
        safe = [a for a in range(m) if a not in unsafe]
        count = 0
        for word in product("CF", repeat=len(safe)):
            said = dict(zip(safe, word))
            def can(o):
                # arbiters usable in a certificate for o
                return {a for a in range(m)
                        if a in convictable or a in unsafe or said.get(a) == o}
            if len(can("C")) >= l and len(can("F")) >= l:
                count += 1
        return count

    total = fails = 0
    for m in range(1, 8):
        for l in range(m // 2 + 1, m + 1):
            s = 2 * (m - l) + 1
            if s > m:
                continue
            for u in range(0, m - s + 1):
                for unsafe in combinations(range(m), u):
                    total += 1
                    # every unsafe arbiter convicted, no safe one
                    fails += violations(m, l, set(unsafe), set(unsafe)) > 0
    print(f"\nD. Convicted arbiters as wildcards. {total:,} assignments "
          f"(m up to 7, every l > m/2, s = 2(m - l) + 1, at most\n   m - s "
          f"unsafe, all of them convicted): {fails} in which both outcomes "
          f"can be certified.")
    n_bad = violations(2, 2, {1}, {0, 1})
    print(f"   If a safe arbiter can be convicted (m = 2, l = 2, arbiter 1 "
          f"unsafe, arbiter 0 safe but\n   convictable): {n_bad} of 2 "
          f"choices of its outcome admit certificates for both. This is "
          f"the second world\n   of the paper's theorem on arbiters that "
          f"fork.")
    print("   Termination needs l arbiters that answer or are convicted: "
          "at s = 1, every arbiter.")


def part_e():
    print("\nE. Corruptions needed to rewrite a height that was certified "
          "at threshold kappa while at most\n   2*kappa - n - 1 members "
          "were corrupt.")
    print(f"   {'n':>4} {'kappa':>6} {'keys kept for ever':>19} "
          f"{'erased at handover':>19} {'punctured per height':>21}")
    for n, kappa in ((31, 21), (100, 67), (100, 80), (1000, 667)):
        print(f"   {n:>4} {kappa:>6} {2 * kappa - n:>19} "
              f"{str(2 * kappa - n) + ' before it':>19} "
              f"{str(kappa) + ' at once, or none':>21}")
    print("   Last column: a verifier that checks a certificate at every "
          "height cannot be shown a rewrite at\n   all; one that skips "
          "relies on one honest signer of the certificate it is shown.")


def part_f():
    print("\nF. Recovery after a fork (core-v3.md section 3.3: a prefix "
          "finalized at threshold k is kept when\n   2b < 2k - n - c + m, "
          "m the members that the fork evidence exposes). n = 100, "
          "(f, c) = (20, 19), q = 61.")
    n, f, c = 100, 20, 19
    q = n - f - c
    print(f"   {'k':>4} {'m = 0 (MAC core)':>17} "
          f"{'m = 2q - n = ' + str(2 * q - n) + ' (signed votes)':>30}")
    for k in (61, 67, 75, 80):
        row = []
        for m in (0, 2 * q - n):
            bound = 2 * k - n - c + m           # need 2b < bound
            row.append((bound - 1) // 2)
        print(f"   {k:>4} {'b <= ' + str(row[0]):>17} "
              f"{'b <= ' + str(row[1]):>30}")
    print("   A bound at or below f = 20 says nothing: below f the core "
          "does not fork.")


if __name__ == "__main__":
    part_a()
    part_b()
    part_c()
    part_d()
    part_e()
    part_f()
