#!/usr/bin/env python3
"""Arithmetic for docs/horizon/06-keygen-and-one-message.md, part (a): key generation below
quadratic cost.

Run: python3 -I 06-keygen-arith.py > 06-keygen-arith.out

Sections
  1  The model behind "220 B at 10,000 validators and 48 B at 100,000", recomputed term by term.
  2  The dealer lottery, exactly: the bound t_D on corrupt winners, at 2^-40, 2^-64 and 2^-128.
  3  What the sample is worth to a buyer: sellers needed, against the sellers the sharing needs.
  4  The classical alternatives inside the same model: fewer all-to-all rounds, batches that grow
     with n, one fetch per recipient.
  5  The two schemes whose cost per key is linear in n per validator (slot keys, pools): all
     validators deal / sampled dealers / several outputs per session.
  6  Several outputs per session for short secrets: conditioning of a monomial extraction matrix.

Every constant marked MODEL is an unmeasured constant of the L14 lane's packed model
(cost_beyond_n2.py), kept as given so that the published figures can be reproduced. Constants
marked PAPER are read from papers/*/main.tex of this repository.
"""
import math

Q = 3329
# ----------------------------------------------------------------------------- MODEL constants
BITS_PER_KEY = 6400      # shared random bits per ML-KEM-768 key (4 per coefficient, 1536 coeffs, + z)
IN_PER_KEY = 1568        # packed inputs of the linear transform
STORE_PER_KEY = 800      # stored elements per key (s-hat and z)
TPUB_PER_KEY = 768       # t-hat
ACTIVE = 2.0             # factor charged for active security
ROUNDS = 12              # rounds per batch
HDR = 32                 # bytes of framing per link per round
K_DAY = 7200             # keys per batch: one day of 12 s slots


def lchoose(n, k):
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def log2sum(terms):
    m = max(terms)
    return (m + math.log(sum(math.exp(t - m) for t in terms))) / math.log(2)


def binom_upper(n, p, k):
    """log2 P[Bin(n, p) >= k], summed until the terms stop mattering."""
    if k <= 0:
        return 0.0
    terms, top = [], -math.inf
    for i in range(k, n + 1):
        t = lchoose(n, i) + i * math.log(p) + (n - i) * math.log1p(-p)
        terms.append(t)
        top = max(top, t)
        if i > n * p and t < top - 90:
            break
    return log2sum(terms)


def binom_lower(n, p, k):
    """log2 P[Bin(n, p) <= k]."""
    if k < 0:
        return -math.inf
    terms, top = [], -math.inf
    for i in range(min(k, n), -1, -1):
        t = lchoose(n, i) + i * math.log(p) + (n - i) * math.log1p(-p)
        terms.append(t)
        top = max(top, t)
        if i < n * p and t < top - 90:
            break
    return log2sum(terms)


def fmt(x):
    if x >= 1e9:
        return f"{x / 1e9:.2f} GB"
    if x >= 1e6:
        return f"{x / 1e6:.2f} MB"
    if x >= 1e3:
        return f"{x / 1e3:.2f} kB"
    return f"{x:.0f} B"


def field_bits(n, l):
    return 12 if n + l <= Q - 1 else 24


# ============================================================================== 1
def counts(n, K):
    t = (n - 1) // 3
    l = max((n - 2 * t + 1) // 2, 1)          # packing: 2D + 1 <= n with D = t + l - 1
    ls = min(l, STORE_PER_KEY)
    Nx = math.ceil(BITS_PER_KEY * K / l)      # packed random sharings to be squared
    Nin = math.ceil(IN_PER_KEY * K / l)
    Nst = K * math.ceil(STORE_PER_KEY / ls)
    Nt = math.ceil(TPUB_PER_KEY * K / l)
    return t, l, Nx, Nin, Nst, Nt


def flat(n, K, rounds_all_to_all=ROUNDS):
    """Every validator deals. Returns bytes per validator per key, by term."""
    t, l, Nx, Nin, Nst, Nt = counts(n, K)
    bits = field_bits(n, l)
    need = 2 * Nx + Nin + Nst + Nt            # sharings wanted from extraction
    # each run: n dealers, one element to each of n - 1 others, n - t sharings out
    runs = sum(math.ceil(c / (n - t)) for c in (Nx, Nx, Nin, Nst + Nt))
    deal = runs * n * (n - 1)
    king = Nx * (n - 1) * 3 + (Nin + Nst + Nt) * (n - 1) + Nt * (n - 1)
    chk = 22 * n * (n - 1)                    # one all-to-all check per batch
    per = lambda el: el * ACTIVE * bits / 8 / n / K
    links = rounds_all_to_all * n * (n - 1) * HDR / n / K
    return dict(l=l, bits=bits, need=need, deal=per(deal), king=per(king), chk=per(chk), links=links,
                total=per(deal + king + chk) + links, dealings_per_output=runs * n / need)


def sparse_nr(n, K, g=400, sec=40, phi=1 / 3):
    """The sparse column of the negatives-revisited lane: g dealers per run, bound from Bin(g, phi)."""
    t, l, Nx, Nin, Nst, Nt = counts(n, K)
    bits = field_bits(n, l)
    tD = next(k for k in range(g + 1) if binom_upper(g, phi, k + 1) <= -sec)
    out = g - tD
    need = 2 * Nx + Nin + Nst + Nt
    runs = math.ceil(need / out)
    deal = runs * g * (n - 1)
    king = Nx * (n - 1) * 3 + (Nin + Nst + Nt) * (n - 1) + Nt * (n - 1)
    chk = 22 * g * (n - 1)
    per = lambda el: el * ACTIVE * bits / 8 / n / K
    links = (2 * g * (n - 1) * HDR + (ROUNDS - 2) * 2 * (n - 1) * HDR) / n / K
    return dict(tD=tD, out=out, deal=per(deal), king=per(king), chk=per(chk), links=links,
                total=per(deal + king + chk) + links, dealings_per_output=runs * g / need)


print("== 1. The model behind the quoted figures (bytes sent per validator per key, K = 7,200) ==")
print("all MODEL: active factor 2, 12 rounds, 32 B of framing per link per round, no signatures,")
print("no Merkle paths, no chain reading. 'deal' is share payload, 'king' the star rounds, 'check' the")
print("one all-to-all check per batch, 'links' the framing.")
print(f"{'n':>7} | {'flat: deal':>10} {'king':>7} {'check':>7} {'links':>8} {'TOTAL':>8} | "
      f"{'sparse: deal':>12} {'king':>7} {'check':>6} {'links':>6} {'TOTAL':>7} | t_D, outputs")
for n in (100, 2000, 4000, 10 ** 4, 10 ** 5):
    a = flat(n, K_DAY)
    if n <= 400:
        print(f"{n:7d} | {fmt(a['deal']):>10} {fmt(a['king']):>7} {fmt(a['chk']):>7} {fmt(a['links']):>8} "
              f"{fmt(a['total']):>8} | 400 dealers would be everyone")
        continue
    s = sparse_nr(n, K_DAY)
    print(f"{n:7d} | {fmt(a['deal']):>10} {fmt(a['king']):>7} {fmt(a['chk']):>7} {fmt(a['links']):>8} "
          f"{fmt(a['total']):>8} | {fmt(s['deal']):>12} {fmt(s['king']):>7} {fmt(s['chk']):>6} "
          f"{fmt(s['links']):>6} {fmt(s['total']):>7} | {s['tD']}, {s['out']}")
a4, s4 = flat(10 ** 4, K_DAY), sparse_nr(10 ** 4, K_DAY)
a5, s5 = flat(10 ** 5, K_DAY), sparse_nr(10 ** 5, K_DAY)
assert round(s4['total']) == 220 and round(s5['total']) == 48, (s4['total'], s5['total'])
assert round(a4['total']) == 920 and abs(a5['total'] - 7514) < 1
print("reproduced: 920 B and 220 B at n = 10,000; 7,514 B and 48 B at n = 100,000.")
print(f"dealings per extracted sharing: flat {a4['dealings_per_output']:.3f}, sparse {s4['dealings_per_output']:.3f}")
print("(flat is 1.50 in the limit; at this batch size its few runs are rounded up.) The sparse column pays")
print("more share payload per output, not less; all of its advantage is the two terms that are quadratic")
print("per batch: 'links' and 'check'.")
print()
print("The same sparse design with the corrections of the prototype lane (research/sampled-dealing/sparse,")
print("model/cost.out section 4; exact lottery tail, 404 to 436 B per sealed and Merkle-pathed link as built):")
print("  n = 2,000: 538 B if every winner posts, 904 B if the corrupt winners stay silent   (flat 553 B)")
print("  n = 10^4 : 250 B / 449 B                                                           (flat 920 B)")
print("  n = 10^5 :  74 B / 105 B                                                           (flat 7,514 B)")
print("  (copied from that file, which this script does not recompute; `python3 -I cost.py` reproduces it)")
print()
print("Calibration against the built protocol (PAPER threshold-mlkem, Table 'Bytes sent per validator per key'):")
for n, K, meas in ((100, 96, 4617), (2000, 1536, 943)):
    a = flat(n, K)
    print(f"  n = {n}, {K} keys per session: measured {meas} B sent; this model {fmt(a['total'])} "
          f"(deal {fmt(a['deal'])}, king {fmt(a['king'])}, check {fmt(a['chk'])}, links {fmt(a['links'])})")
print("  The built protocol packs 12 (n = 100) and 192 (n = 2,000) secrets per sharing; the model assumes 17 and 334.")
print("  It also reads 25.3 kB of chain per key at n = 100, mostly signed round roots, which the model omits.")

# ============================================================================== 2
print()
print("== 2. The lottery, exactly ==")
print("Each validator wins independently with probability g/n. The corrupt winners are Bin(f, g/n),")
print("f = floor((n-1)/3). t_D is the least t with P[corrupt winners > t] <= 2^-sec. Honest winners are")
print("Bin(n-f, g/n). Outputs of a run = (dealings accepted) - t_D.")
print(f"{'n':>7} {'E[g]':>5} | {'sec':>4} {'t_D':>5} {'t_D/E[g]':>8} | outputs: all post (mean) / corrupt silent (mean) | "
      f"P[no output | silent]")


def lottery(n, g, sec):
    f = (n - 1) // 3
    p = g / n
    tD = next(t for t in range(f + 1) if binom_upper(f, p, t + 1) <= -sec)
    mean_h = (n - f) * p
    mean_c = f * p
    return f, p, tD, mean_h, mean_c


for n in (2000, 10 ** 4, 10 ** 5):
    for g in (400, 800, 1600, 3200):
        if g >= n:
            continue
        for sec in (40, 64, 128):
            f, p, tD, mh, mc = lottery(n, g, sec)
            none = binom_lower(n - f, p, tD)
            print(f"{n:7d} {g:5d} | {sec:4d} {tD:5d} {tD / g:8.3f} | {mh + mc - tD:8.1f} / {mh - tD:8.1f}"
                  f"{'':24s} | 2^{none:.1f}")
print("Reading: at 2^-128 an expected 400 dealers give no yield at all once the corrupt winners are silent;")
print("an expected 1,600 to 3,200 are needed, and the dealer set is then 16 to 32 % of 10,000 validators.")

# ============================================================================== 3
print()
print("== 3. What the sample is worth to a buyer ==")
print("A buyer who can reach lottery winners before they erase needs (t_D + 1 - corrupt winners) sellers")
print("among the honest winners of one batch. Breaking the stored sharing needs (f + 1 - corrupt) sellers")
print("among all validators. phi = corrupt share of all validators.")
print(f"{'n':>7} {'E[g]':>5} {'t_D(2^-40)':>10} | phi = 0.20: sample / sharing | phi = 0.30: sample / sharing | phi = 1/3")
for n in (2000, 10 ** 4, 10 ** 5):
    for g in (400, 1600):
        f, p, tD, _, _ = lottery(n, g, 40)
        row = []
        for phi in (0.20, 0.30, 1 / 3):
            c = int(phi * n)
            row.append((max(tD + 1 - round(c * p), 0), max(f + 1 - c, 0)))
        print(f"{n:7d} {g:5d} {tD:10d} | {row[0][0]:17d} / {row[0][1]:<7d} | {row[1][0]:17d} / {row[1][1]:<7d} | "
              f"{row[2][0]} / {row[2][1]}")
print("A coalition formed BEFORE the lottery needs c members with P[Bin(c, g/n) > t_D] noticeable:")
for n, g in ((10 ** 4, 400), (10 ** 4, 1600), (10 ** 5, 400)):
    f, p, tD, _, _ = lottery(n, g, 40)
    c = next(c for c in range(f, n, max(n // 2000, 1)) if binom_upper(c, p, tD + 1) >= -1)
    print(f"  n = {n}, E[g] = {g}: t_D = {tD}; a blind coalition wins the batch with probability 1/2 at "
          f"about {c} members ({c / n:.2f} n)")

# ============================================================================== 4
print()
print("== 4. Classical alternatives in the same model (every validator deals; no sample) ==")
print("(a) only the dealing rounds are all-to-all (2 of the 12); the others are star-shaped")
print("(b) the batch grows with n: K = 7,200 * n / 10,000 for n > 10,000")
print("(c) one fetch per recipient: dealers post one blob each, a recipient reads its row of all blobs and")
print("    checks nothing per slice (the batched degree check catches a wrong slice; paths are fetched only")
print("    on failure). Fixed cost per validator per batch: n roots of 32 B, and the dealers' signatures:")
print("    ML-DSA-65 3,309 B each, a hash-based one-time signature 608 B each (pqtr-sched's WOTS+C), or")
print("    one aggregate proof per batch (pqois aggregation note: 111.6 kB for 2,100 signatures). Two")
print("    readings of the aggregate, both GUESSES: 53 B per signature (that figure scaled linearly) and")
print("    one 300 kB proof per batch whatever n is.")
print(f"{'n':>7} | {'flat as modelled':>16} | {'(a)':>8} | {'(a)+(b)':>8} K | "
      f"(c): payload + roots + [ML-DSA | one-time | aggregate, linear | aggregate, fixed]")
for n in (2000, 10 ** 4, 10 ** 5):
    a = flat(n, K_DAY)
    a2 = flat(n, K_DAY, rounds_all_to_all=2)
    star = (ROUNDS - 2) * 2 * (n - 1) * HDR / n / K_DAY
    Kb = K_DAY if n <= 10 ** 4 else K_DAY * n // 10 ** 4
    ab = flat(n, Kb, rounds_all_to_all=2)
    payload = a['deal'] + a['king']
    chk_star = 22 * 2 * (n - 1) * ACTIVE * a['bits'] / 8 / n / K_DAY   # the check through a collector
    roots = n * 32 / K_DAY
    sig = [n * s / K_DAY for s in (3309, 608, 53)] + [300e3 / K_DAY]
    print(f"{n:7d} | {fmt(a['total']):>16} | {fmt(a2['total'] + star):>8} | {fmt(ab['total']):>8} {Kb:6d} | "
          f"{fmt(payload + chk_star)} + {fmt(roots)} + [{fmt(sig[0])} | {fmt(sig[1])} | {fmt(sig[2])} | {fmt(sig[3])}]"
          f" = {fmt(payload + chk_star + roots + sig[3])} to {fmt(payload + chk_star + roots + sig[2])} with an aggregate")
print("Reading: with the per-link framing gone, what a full dealer set costs per validator per batch is n")
print("roots and n authentications. Up to n = 10,000 that is of the order of the share payload if the")
print("authentications are aggregated or one-time; at n = 100,000 the total is 0.8 to 1.5 kB per key, eight to")
print("twenty times the sampled design, or 0.3 kB if the batch is also ten times longer (column (a)+(b)).")

# ============================================================================== 5
print()
print("== 5. Schemes whose key is a sum of short contributions: cost per key is linear in n per validator ==")
# PAPER tske: every validator sends every other validator 6.8 kB per key.
# PAPER lattice-tibe Table 'Sizes': pool header 12,863 / 267,791 B; ciphertext 100,168 / 102,336 B;
#   committee 2f+1; received per validator per pool 7.22 MiB (n = 100) and 470.5 MiB (n = 2000).
MiB = 1 << 20
print("pools of the identity-based scheme (received per validator per pool):")
for n, hdr, ct, pub in ((100, 12863, 100168, 7.22), (2000, 267791, 102336, 470.5)):
    f = (n - 1) // 3
    com = 2 * f + 1
    built = com * (hdr + ct) / MiB
    print(f"  n = {n}: committee {com}: {built:.2f} MiB (paper: {pub} MiB)")
    for k in (1, 4, 8, 32, 150):
        h = 4 * k                      # honest qualified dealers asked for (see section 6)
        if f + h > com:
            continue
        print(f"     {k:3d} pools per session (needs {f + h} of {com} dealers qualified): {built / k:.2f} MiB per pool")
    # sampled dealers: under an adversarial schedule a pool needs more qualified dealers than the
    # corrupt winners can number, so the dealer set is a threshold sample, not an any-trust one
    for g in (400,):
        if g < com:
            _, _, tD, mh, _ = lottery(n, g, 40)
            # header grows with f, not with the dealer count; ciphertext is per dealer
            print(f"     sampled dealers, expected {g}, pool needs {tD + 1} qualified: "
                  f"{g * (hdr + ct) / MiB:.1f} MiB per pool")
print("slot keys at degree 2f (PAPER tske: 6.8 kB to every other validator per key):")
for n in (100, 1000, 2000):
    print(f"  n = {n}: every validator deals: {fmt(6800 * (n - 1))} sent per validator per key; "
          f"400 sampled dealers: {fmt(6800 * (n - 1) * min(400, n) / n)} (average)")

# ============================================================================== 6
print()
print("== 6. Several outputs from one session of short dealings ==")
print("Outputs o_r = sum_j X^(e_rj) * x_j over the qualified dealers j, exponents e_rj from a public coin")
print("drawn after the qualified set is final. A monomial is an isometry, so every output has the norm of")
print("the plain sum that a pool is today. The honest dealers' fresh parts contribute covariance")
print("sigma'^2 * M_H M_H^*; if its least eigenvalue over all embeddings is >= 1, every output keeps an")
print("independent fresh part of the full width sigma'. Least eigenvalue of M_H M_H^* for k outputs and h")
print("honest qualified dealers, minimum over the embeddings tested and over trials:")
try:
    import numpy as np
    rng = np.random.default_rng(6)
    d = 4096
    emb = np.arange(0, d, 16)                 # 256 of the 4096 embeddings
    for (k, h, trials) in ((2, 8, 40), (4, 16, 40), (4, 32, 40), (8, 32, 40), (8, 34, 40), (16, 64, 20),
                           (150, 600, 2)):
        worst, med = math.inf, []
        for _ in range(trials):
            e = rng.integers(0, 2 * d, size=(k, h))
            lo = math.inf
            for m in emb[:: (8 if k > 100 else 1)]:
                M = np.exp(1j * math.pi * (2 * m + 1) * e / d)
                lo = min(lo, np.linalg.eigvalsh(M @ M.conj().T)[0])
            worst = min(worst, lo)
            med.append(lo)
        print(f"  k = {k:3d}, h = {h:3d}: worst {worst:8.2f}, median over trials {sorted(med)[len(med) // 2]:8.2f}; "
              f"(sqrt h - sqrt k)^2 = {(math.sqrt(h) - math.sqrt(k)) ** 2:.2f}")
    print("  The tail at h - k of a few dozen is not 2^-128 (for Gaussian entries P[least eigenvalue < x]")
    print("  falls like x^(h-k+1)); at n = 100 this supports about 4 to 8 pools per session with a margin")
    print("  to be proved, at n = 2,000 about 150.")
except ImportError:
    print("  numpy not available: skipped")
