#!/usr/bin/env python3
"""Toy-size checks of the agreement lemma of 01-mempool.md.  Run: python3 -I 01-twin-search.py

1. Reed-Solomon form, exhaustive: over GF(16), for k = 2 and 3, every pair of distinct codewords
   agrees in at most k - 1 of the 16 positions (all 256, resp. 4,096, codewords; all pairs).
2. Independent-hash form, measured: an adversary prepares Q candidate block hashes, each giving an
   index vector in [L]^N from SHAKE256, and takes the best pair.  We compare the best agreement it
   finds with what the pair-count bound predicts, to show that the right count is pairs (Q^2/2)
   and not candidates (Q).
3. The attack end to end, as share counting: with the best pair, corrupt f members that do NOT
   agree (adaptive corruption), let every other member release for the twin, and count the shares
   of the victim's ciphertext that are exposed, against t.
"""
import hashlib
from math import lgamma, log, exp, log2

# ---------- 1. Reed-Solomon over GF(16), exhaustive ----------
def gf16_mul(a, b):
    r = 0
    for _ in range(4):
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x10:
            a ^= 0x13          # x^4 + x + 1
    return r

MUL = [[gf16_mul(a, b) for b in range(16)] for a in range(16)]

def codeword(msg):             # evaluate the polynomial with coefficients msg at all 16 points
    out = []
    for x in range(16):
        acc = 0
        for c in reversed(msg):
            acc = MUL[acc][x] ^ c
        out.append(acc)
    return tuple(out)

print("1. Reed-Solomon over GF(16), all 16 points as members")
for k in (2, 3):
    words = []
    for m in range(16 ** k):
        msg = [(m >> (4 * i)) & 15 for i in range(k)]
        words.append(codeword(msg))
    worst = 0
    hist = {}
    for i in range(len(words)):
        wi = words[i]
        for j in range(i + 1, len(words)):
            a = sum(1 for u, v in zip(wi, words[j]) if u == v)
            hist[a] = hist.get(a, 0) + 1
            if a > worst:
                worst = a
    print(f"   k = {k}: {len(words)} codewords, {len(words)*(len(words)-1)//2} pairs, "
          f"largest agreement {worst} (bound k - 1 = {k-1}); pairs by agreement: {dict(sorted(hist.items()))}")

# ---------- 2 and 3. Independent hashing, searched ----------
def log2_tail(n, p, a):
    if a <= 0:
        return 0.0
    if a > n:
        return float("-inf")
    ts = [lgamma(n + 1) - lgamma(j + 1) - lgamma(n - j + 1) + j * log(p) + (n - j) * log(1 - p)
          for j in range(a, n + 1)]
    m = max(ts)
    return (m + log(sum(exp(t - m) for t in ts))) / log(2)

def index_vector(slot, block_id, N, bits):
    """y_i = H(i, slot, id) mod 2^bits, packed bits per member into one integer."""
    need = (N * bits + 7) // 8
    h = hashlib.shake_256(b"horizon-01-toy" + slot.to_bytes(4, "big") + block_id.to_bytes(8, "big")).digest(need)
    return int.from_bytes(h, "big") & ((1 << (N * bits)) - 1)

def agreement(a, b, N, bits, low):
    x = a ^ b
    m = x
    for s in range(1, bits):
        m |= x >> s
    return N - (m & low).bit_count()

def run(bits, Qs, N=24, f=7, t=17):
    L = 1 << bits
    low = sum(1 << (bits * i) for i in range(N))
    print()
    print(f"2. Independent hashing: best agreement among Q candidates (N = {N} members, L = {L})")
    print(f"   {'Q':>6} {'pairs':>10} {'best found':>10} {'predicted by pairs':>19} {'predicted by Q':>15}")
    best_pair = None
    for Q in Qs:
        vecs = [index_vector(1, b, N, bits) for b in range(Q)]
        best, arg = -1, None
        for i in range(Q):
            vi = vecs[i]
            for j in range(i + 1, Q):
                a = agreement(vi, vecs[j], N, bits, low)
                if a > best:
                    best, arg = a, (i, j)
        pairs = Q * (Q - 1) // 2
        # largest a with expected number of pairs at agreement >= a at least 1
        pred_pairs = max(a for a in range(N + 1) if log2(pairs) + log2_tail(N, 1 / L, a) >= 0)
        pred_q = max(a for a in range(N + 1) if log2(Q) + log2_tail(N, 1 / L, a) >= 0)
        print(f"   {Q:>6} {pairs:>10} {best:>10} {pred_pairs:>19} {pred_q:>15}")
        best_pair = (vecs[arg[0]], vecs[arg[1]], best, Q)
    print(f"3. The attack as share counting, with the best pair of the last row (L = {L})")
    v_star, v_twin, best, Q = best_pair
    agree = [((v_star >> (bits * i)) & (L - 1)) == ((v_twin >> (bits * i)) & (L - 1)) for i in range(N)]
    A = sum(agree)
    # adaptive corruption: corrupt f members among those that do not agree
    corrupt = [i for i in range(N) if not agree[i]][:f]
    exposed_adaptive = len(corrupt) + A
    # static corruption: the first f members, fixed before any hash
    exposed_static = f + sum(1 for i in range(f, N) if agree[i])
    print(f"   N = {N}, f = {f}, t = {t}; agreement of the pair over all members: {A}")
    print(f"   exposed shares of the victim's ciphertext: adaptive corruption {exposed_adaptive}, "
          f"static corruption of members 0..{f-1}: {exposed_static}; opens iff >= t = {t}")
    print(f"   adaptive: {'OPENS' if exposed_adaptive >= t else 'stays closed'};  "
          f"static: {'OPENS' if exposed_static >= t else 'stays closed'}")
    a_star = t - f
    print(f"   bound on the chance that some pair opens: Q^2/2 * Pr[Bin(N, 1/L) >= t - f = {a_star}] = "
          f"2^{log2(Q*Q/2) + log2_tail(N, 1/L, a_star):.1f} (adaptive); "
          f"with Bin(N - f, 1/L): 2^{log2(Q*Q/2) + log2_tail(N - f, 1/L, a_star):.1f} (static)")

run(2, (64, 256, 1024, 4096))     # a table too small for these N, t: the search opens the twin
run(6, (1024, 4096))              # a table large enough: the same search does not
