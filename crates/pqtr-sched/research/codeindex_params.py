#!/usr/bin/env python3
"""Parameters of the code index (src/index.rs) and of srpw's code-indexed challenge, recomputed
from their definitions, and the hash-form figures of docs/horizon/01-mempool.md §2.4 recomputed
independently of that note's script. Run: python3 -I crates/pqtr-sched/research/codeindex_params.py
Saved output: crates/pqtr-sched/research/out/codeindex_params.out

1. Code form, construction A (pqtr-sched). GF(2^m) with 2^m >= N and m >= 8; the 256 bits of the
   block hash are k = ceil(256/m) symbols. Two block hashes share at most k - 1 members' leaves
   (exact: a difference with k - 1 chosen roots exists). With f corrupt members and one twin
   released by every honest member the adversary holds f + k - 1 keys of the victim's ciphertext,
   so the twin is closed iff t >= f + k; with honest releases split over r other blocks of the
   slot, iff t > f + r(k - 1).
2. Code form, construction S (research/srpw). Challenge names are 9 bits (512 signed monomials);
   m = max(9, ceil(log2 N)); 9 bits of the hash in m_0, m bits in each further coefficient, so
   k = 1 + ceil(247/m); agreement <= 2^(m-9) (k - 1). Ramp wraps: t - 16 shares say nothing, so
   S's twin learns nothing iff f + agreement <= t - 16.
3. Hash form, for comparison: y_i = H(i, slot, id) mod L. The proposer picks the best of Q^2/2
   pairs and corrupts after seeing the vectors, so the level is half of -log2 Pr[Bin(N, 1/L) >=
   t - f] (work in hash evaluations); the note's figures and the audit's are recomputed.
"""
from math import ceil, comb, log2


def log2_tail(n, p, a):
    """log2 Pr[Bin(n, p) >= a], summed exactly with integers scaled by p = 1/L."""
    if a <= 0:
        return 0.0
    if a > n:
        return float("-inf")
    L = round(1 / p)
    # sum_j C(n,j) (L-1)^(n-j) / L^n, exact in integers
    num = sum(comb(n, j) * (L - 1) ** (n - j) for j in range(a, n + 1))
    return log2(num) - n * log2(L)


print("1. Code form for construction A (pqtr-sched CodeIndex)")
print(f"{'N':>6} {'f':>5} {'field':>9} {'k':>3} {'max agree':>9} {'closed from t':>13} "
      f"{'t = N - f':>9} {'offline at t_min':>16} {'r = 2 closed from':>17}")
for n in (128, 256, 512, 1024, 2000, 2048):
    f = (n - 1) // 3
    m = next(m for m in range(8, 12) if n <= 1 << m)
    k = ceil(256 / m)
    t_min = f + k
    print(f"{n:>6} {f:>5} {'GF(2^%d)' % m:>9} {k:>3} {k - 1:>9} {t_min:>13} {n - f:>9} "
          f"{n - f - t_min:>16} {f + 2 * (k - 1) + 1:>17}")
print("   The note's §2.4 column (every t >= 74 / 117 / 199 / 690; 12 / 54 / 143 / 644 offline)"
      " is reproduced.")
print()
print("2. Code form for construction S (srpw ChallengeCode), ramp wraps, t = ceil(2N/3)")
print(f"{'N':>6} {'f':>5} {'t':>5} {'m':>3} {'k':>3} {'max agree':>9} {'f + agree':>9} "
      f"{'t - 16':>6} {'learns nothing':>14}")
for n in (128, 256, 512, 1024, 2048):
    f = (n - 1) // 3
    t = ceil(2 * n / 3)
    m = next(m for m in range(9, 12) if n <= 1 << m)
    k = 1 + ceil(247 / m)
    agree = 2 ** (m - 9) * (k - 1)
    print(f"{n:>6} {f:>5} {t:>5} {m:>3} {k:>3} {agree:>9} {f + agree:>9} {t - 16:>6} "
          f"{str(f + agree <= t - 16):>14}")
print("   At N = 128 the margin is zero: 42 + 28 = 70 = t - 16. One more shared challenge and")
print("   the ramp's statistical secrecy is no longer complete; the bound says none exists.")
print()
print("3. Hash form, the pair count and adaptive corruption (bits = half of -log2 Pr[Bin(N,1/L) >= t-f])")
Ls = (8, 16, 32, 64, 128, 256, 512, 1024, 4096)
print(f"{'N':>6} {'f':>5} {'t':>5} " + " ".join(f"{L:>6}" for L in Ls))
for (n, f, t) in ((128, 42, 86), (128, 42, 74), (256, 85, 171), (256, 85, 146),
                  (512, 170, 342), (512, 170, 291), (2000, 666, 1334), (31, 10, 21)):
    bits = [-log2_tail(n, 1 / L, t - f) / 2 for L in Ls]
    print(f"{n:>6} {f:>5} {t:>5} " + " ".join(f"{b:>6.0f}" for b in bits))
print()
print("   The audit's per-pair figures (static count over the N - f honest members):")
print(f"     log2 Pr[Bin(86, 1/32) >= 44]  = {log2_tail(86, 1/32, 44):.1f}   (audit: -139.5)")
print(f"     log2 Pr[Bin(342, 1/8) >= 172] = {log2_tail(342, 1/8, 172):.1f}   (audit: -211.1)")
print(f"   As work against a pair search: 2^{-log2_tail(86, 1/32, 44)/2:.0f} and "
      f"2^{-log2_tail(342, 1/8, 172)/2:.0f};")
print(f"   with adaptive corruption (count over all N): 2^{-log2_tail(128, 1/32, 44)/2:.0f} and "
      f"2^{-log2_tail(512, 1/8, 172)/2:.0f}.")
print()
print("   S with its old 9-bit hash challenge at N = 128 (agreement that matters: t - 15 - f = 29):")
print(f"     2^{-log2_tail(128, 1/512, 29)/2:.0f}")
print()
print("4. What the prototype's pair search should find: the expected number of pairs among Q^2")
print("   (Q = 2048 shown blocks x 2048 winners) agreeing at >= a of 128 members, code form over")
print("   GF(2^8) (agreement of two random codewords is close to Bin(128, 1/256)):")
for a in range(4, 10):
    print(f"     a = {a}: {2 ** (22 + log2_tail(128, 1/256, a)):.3g}")
print("   srpw's search, 1024 hashes (Q^2/2 pairs), Bin(128, 1/512):")
for a in range(3, 7):
    print(f"     a = {a}: {2 ** (log2(1024 * 1023 / 2) + log2_tail(128, 1/512, a)):.3g}")
