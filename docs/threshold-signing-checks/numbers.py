"""Exact numbers of the sparse-dealing part of "When May a Committee Sign?".

    python3 -I numbers.py

The survivor tails of a dealer cohort (exact rationals), the expected cohort at the win threshold (binomial tail,
double precision, bisected), and the byte counts of one sparse and one dense pool ceremony. The byte formulas are
those of SparsePoolByteModel::analyze in crates/pqtr-sparse/src/pool.rs; the constants they use are read from the
sources and printed. Timings are not recomputed here: they are read from the saved run of the benchmark,
crates/pqtr-sparse/research/bench.out.
"""
import re
from fractions import Fraction
from math import comb, exp, lgamma, log, log2
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SIGN = (REPO / "crates/pqtr-sign/src/lattice.rs").read_text()
SORT = (REPO / "crates/pqtr-sparse/src/sortition.rs").read_text()
POOL = (REPO / "crates/pqtr-sparse/src/pool.rs").read_text()
OTS = (REPO / "crates/pqtr-sched/src/ots.rs").read_text()
BENCH = (REPO / "crates/pqtr-sparse/research/bench.out").read_text()
SEC = 128


def const(name, text):
    m = re.search(rf"const {name}: \w+ = ([\d_]+);", text)
    return int(m[1].replace("_", ""))


D, K, L, K0, Q, Q_BITS = (const(x, SIGN) for x in ("D", "K", "L", "K0", "Q", "Q_BITS"))
assert "pub const MR: usize = K0 + 2 * L;" in SIGN
MR = K0 + 2 * L
N_OTS = const("N", OTS)
assert "pub const TICKET_OTS: Winternitz = Winternitz::W16;" in SORT
assert "pub const DEAL_DIM: usize = L + K;" in POOL
assert "4 + 4 + 32 + 32 + 4 + 32 * merkle_depth + TICKET_SIG_BYTES" in SORT
TICKET_SIG = N_OTS + 8 + N_OTS * (192 // 4)      # Winternitz::signature_len at w = 16: seed, salt, 48 chains
POLY = D * Q_BITS // 8


def log2_frac(x):
    return log2(x.numerator) - log2(x.denominator) if x else float("-inf")


def none_honest(n, f, m):
    """Pr[a uniform m-subset of n seats lies inside a given f-subset]."""
    return Fraction(comb(f, m), comb(n, m))


def at_most_one_honest(n, f, m):
    return Fraction(comb(f, m) + (n - f) * comb(f, m - 1), comb(n, m))


def floor_for(n, f, survivors):
    tail = none_honest if survivors == 1 else at_most_one_honest
    m = survivors
    while log2_frac(tail(n, f, m)) > -SEC:
        m += 1
    return m, log2_frac(tail(n, f, m))


def log2_binom_below(trials, p, m):
    """log2 Pr[Bin(trials, p) < m]."""
    terms = [lgamma(trials + 1) - lgamma(k + 1) - lgamma(trials - k + 1) + k * log(p) + (trials - k) * log(1 - p)
             for k in range(m)]
    top = max(terms)
    return (top + log(sum(exp(t - top) for t in terms))) / log(2)


def win_probability(honest, m):
    """Least p with Pr[Bin(honest, p) < m] <= 2^-SEC."""
    lo, hi = m / honest, 1.0
    for _ in range(64):
        mid = (lo + hi) / 2
        lo, hi = (lo, mid) if log2_binom_below(honest, mid, m) <= -SEC else (mid, hi)
    return hi


def log2_binom_above(trials, p, m):
    """log2 Pr[Bin(trials, p) > m]."""
    last = min(trials, int(trials * p + 80 * (trials * p) ** 0.5 + 200))
    terms = [lgamma(trials + 1) - lgamma(k + 1) - lgamma(trials - k + 1) + k * log(p) + (trials - k) * log(1 - p)
             for k in range(m + 1, last + 1)]
    if not terms:
        return float("-inf")
    top = max(terms)
    return (top + log(sum(exp(t - top) for t in terms))) / log(2)


def cap(n, p, floor):
    """Least cap with Pr[Bin(n, p) > cap] <= 2^-SEC."""
    m = floor
    while log2_binom_above(n, p, m) > -SEC:
        m += 1
    return m


def depth(n):
    return (n - 1).bit_length()


def main():
    print("== constants read from the sources")
    print(f"d = {D}, (k, l) = ({K}, {L}), BDLOP (k0, m_r) = ({K0}, {MR}), q = {Q:,} at {Q_BITS} bits; "
          f"one ring element = {POLY} bytes")
    print(f"q - 1 = {(Q - 1) // 2**16} x 2^16: {Q - 1 == ((Q - 1) // 2**16) * 2**16}; 3 divides {(Q - 1) // 2**16}: "
          f"{(Q - 1) // 2**16 % 3 == 0}; seats on three cosets: {3 * 2**16:,}")
    print(f"ticket signature (WOTS+C, w = 16, {N_OTS}-byte chains): {TICKET_SIG:,} bytes")
    envelope = (L + K) * POLY + 32
    print(f"envelope from one dealer to one seat: ({L} + {K}) x {POLY} + 32 = {envelope:,} bytes")

    print("== survivor tails (exact)")
    print(f"3^81 > 2^128: {3**81 > 2**128}; log2 3^81 = {log2(3**81):.2f}")
    for n in (2_000, 4_096, 16_384, 65_536, 100_000):
        f = (n - 1) // 3
        m1, t1 = floor_for(n, f, 1)
        m2, t2 = floor_for(n, f, 2)
        print(f"n = {n:,}, f = {f:,}: least m with all-corrupt tail <= 2^-{SEC}: {m1} (2^{t1:.2f}); "
              f"with at most one honest: {m2} (2^{t2:.2f})")
    n, f = 100_000, 33_333
    print(f"n = {n:,}: 2^128 C({f}, 81) <= C({n}, 81): {2**128 * comb(f, 81) <= comb(n, 81)}; "
          f"at most one honest among 85: 2^{log2_frac(at_most_one_honest(n, f, 85)):.2f}")
    print(f"Horner multiplications for one polynomial at n = {n:,}: n f = {n * f:.2e}")

    print("== expected cohort, and bytes per validator and pool")
    print("     n      f  floor   cap   E[M]  E[M_hon]  header  sparse MiB  dense MiB  ratio  partial B")
    rows = {}
    for n in (2_000, 4_096, 16_384, 65_536, 100_000):
        f = (n - 1) // 3
        m, _ = floor_for(n, f, 1)
        p = win_probability(n - f, m)
        header = 4 + 4 + 32 + 32 + 4 + 32 * depth(n) + TICKET_SIG + 32
        sparse = n * p * (envelope + header) + K * POLY + 32
        dense = (2 * f + 1) * (L * POLY + 32) + n * (K0 + L) * POLY + K * POLY
        partial = 4 + 4 + 4 + 32 + L * POLY + MR * D * 3 + 2 * (K0 + L) * POLY + 2 * (4 + 32 * depth(n))
        rows[n] = (p, header, sparse, dense, partial)
        print(f"{n:>7,} {f:>6,} {m:>6} {cap(n, p, m):>5} {n * p:>6.1f} {(n - f) * p:>9.1f} {header:>7,} {sparse / 2**20:>11.2f} "
              f"{dense / 2**20:>10.2f} {dense / sparse:>6.1f} {partial:>10,}")
    n, f = 100_000, 33_333
    p, header, sparse, dense, partial = rows[n]
    print(f"n = {n:,}: one directory of n seat commitments = {n * (K0 + L) * POLY / 1e6:.0f} MB; "
          f"f + 1 = {f + 1:,} partial signatures = {(f + 1) * partial / 1e9:.2f} GB")
    row = re.search(r"^ *100000 +33333 \|.*\| +1389 +([\d.]+) \|", BENCH, re.M)
    censored = float(row[1])                     # expected cohort without dissemination, from the crate's benchmark
    print(f"n = {n:,}, no dissemination: expected cohort {censored:,} = {censored / (n * p):.1f} x; "
          f"{(censored * (envelope + header) + K * POLY + 32) / 2**20:.1f} MiB")
    row = re.search(r"^ *100000 +33333 +2 \| +([\d.]+) +([\d.]+) +([\d.]+) ", BENCH, re.M)
    one, dealing, horner = (float(x) for x in row.groups())
    print(f"one dealing: ({L} + {K}) x {D} = {(L + K) * D:,} polynomials; the saved benchmark run has {one} ms for one "
          f"and {dealing:,} ms for all, {dealing / one:,.0f} times as much; Horner's rule {horner / 1e3:.1f} s for one")
    print("== the share commitments")
    dense_partial = 2 + 4 + 4 + 32 + L * POLY + MR * D * 3
    print(f"rows of (B_0; B_1) = k0 + l = {K0 + L}, columns m_r = k0 + 2 l = {MR}: linear forms of a share left by a "
          f"commitment = {max(0, K0 + L - MR)} ({K0 + L - 8} at m_r = 8); unknowns beyond the equations = {MR - K0 - L}")
    print(f"dense partial signature: 42 + {L * POLY:,} + {MR * D * 3:,} = {dense_partial:,} bytes; "
          f"one seat commitment = {(K0 + L) * POLY:,} bytes")

if __name__ == "__main__":
    main()
