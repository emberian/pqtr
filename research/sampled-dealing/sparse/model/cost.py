#!/usr/bin/env python3
"""Cost of sparse one-shot dealing against all-validator dealing. A model, with two calibrations:
the unpacked protocol's payload terms reproduce the measured figures of docs/MPC_BENCH.txt, and the
sparse dealing terms reproduce the bytes the `sparse` crate counts at n = 2,000 and 4,000.

Run: python3 -I cost.py > cost.out

Metric, unless a line says otherwise: bytes SENT, averaged per validator, per key. This is the
metric of docs/MPC_BENCH.md. Chain posts are counted once (as sent); what every validator must
download from the chain is reported separately in section 5.

Labels on constants:
  MEASURED  a figure the code counts, checked below against a run
  BUILT     read from the pqtr-mpc source (working tree), not in the measured figures
  L14       an unmeasured constant of the L14 packed model (cost_beyond_n2.py), kept as given
"""
import math
from functools import lru_cache

Q = 3329
SEC = 40

# ---------------------------------------------------------------- tails
def lchoose(n, k):
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)

def log2sum(terms):
    terms = list(terms)
    if not terms:
        return -math.inf
    m = max(terms)
    return (m + math.log(sum(math.exp(t - m) for t in terms))) / math.log(2)

def lbinom_pmf(n, p, i):
    return lchoose(n, i) + i * math.log(p) + (n - i) * math.log1p(-p)

def binom_upper(n, p, k):
    """log2 P[Bin(n,p) >= k]. Terms past the mode fall at least geometrically; stop when they no
    longer change the sum in double precision."""
    if k <= 0:
        return 0.0
    terms, top = [], -math.inf
    for i in range(k, n + 1):
        t = lbinom_pmf(n, p, i)
        terms.append(t)
        top = max(top, t)
        if i > n * p and t < top - 80:
            break
    return log2sum(terms)

def binom_lower(n, p, k):
    """log2 P[Bin(n,p) <= k]"""
    if k < 0:
        return -math.inf
    terms, top = [], -math.inf
    for i in range(min(k, n), -1, -1):
        t = lbinom_pmf(n, p, i)
        terms.append(t)
        top = max(top, t)
        if i < n * p and t < top - 80:
            break
    return log2sum(terms)

def hyper_upper(total, marked, draws, k):
    """log2 P[X >= k], X marked items among `draws` without replacement"""
    if k <= 0:
        return 0.0
    lo, hi = max(k, draws - (total - marked)), min(marked, draws)
    return log2sum(lchoose(marked, i) + lchoose(total - marked, draws - i) - lchoose(total, draws) for i in range(lo, hi + 1))

@lru_cache(maxsize=None)
def td_public(n, f, g, sec=SEC):
    """Exactly g seats drawn without replacement from n validators, f corrupt."""
    return next(t for t in range(g + 1) if hyper_upper(n, f, g, t + 1) <= -sec)

@lru_cache(maxsize=None)
def td_private(f, p, sec=SEC):
    """Each validator wins independently with probability p: corrupt winners ~ Bin(f, p)."""
    return next(t for t in range(f + 1) if binom_upper(f, p, t + 1) <= -sec)

def quantile_low(n, p, sec):
    """largest k with P[Bin(n,p) < k] <= 2^-sec"""
    k = 0
    while binom_lower(n, p, k) <= -sec:
        k += 1
    return k

def fmt(x):
    for u, s in ((1e12, "TB"), (1e9, "GB"), (1e6, "MB"), (1e3, "kB")):
        if x >= u:
            return f"{x / u:.2f} {s}"
    return f"{x:.0f} B"

NS = (100, 2000, 4000, 10**4, 10**5)

# ---------------------------------------------------------------- 1. the sample
print("== 1. The dealer sample, exactly (corrupt validators f = floor((n-1)/3), failure 2^-40) ==")
print("public sortition: exactly g seats, hypergeometric.  private lottery: Bernoulli tickets, the number of dealers is random.")
print("negatives-revisited used Bin(g, 1/3): t_D = 202 of 400, 198 outputs, at every n.")
print()
print("     n     g | public: t_D  outputs  dealt/output | private (expected g): t_D   E[outputs] all present   E[outputs] corrupt silent   P[run yields nothing | corrupt silent]")
SAMPLE = {}
for n in NS:
    f = (n - 1) // 3
    for g in (200, 400, 800):
        if g >= n:
            if g == 400:
                print(f"{n:6d} {g:5d} | g >= n: everyone deals; this is the flat design (t_D = f = {f}, {n - f} outputs per {n})")
            continue
        p = g / n
        tpub = td_public(n, f, g)
        tpri = td_private(f, p)
        e_h, e_c = (n - f) * p, f * p
        nothing = binom_lower(n - f, p, tpri)          # honest winners <= t_D
        SAMPLE[(n, g)] = dict(tpub=tpub, tpri=tpri, e_h=e_h, e_c=e_c)
        print(f"{n:6d} {g:5d} | {tpub:11d} {g - tpub:8d} {g / (g - tpub):13.3f} | {tpri:26d} {e_h + e_c - tpri:24.1f} {e_h - tpri:27.1f} {'2^%.1f' % nothing:>20s}")
print()
print("Reading. With a private lottery the count of dealers is random, and t_D must cover the upper tail of the corrupt winners alone")
print("(Bin(f, g/n), about Poisson(g/3)): 210-222 at an expected 400 dealers against 194-202 for exact seats. Nothing breaks: privacy needs")
print("only (corrupt dealings accepted) <= t_D, whatever the honest count is. What the randomness costs is yield, and silence costs more:")
print("silent winners of a private lottery are invisible, so they cannot be removed from the bound as proven faults.")

def yield_table(n, g):
    f = (n - 1) // 3
    p = g / n
    t = td_private(f, p)
    rows = []
    for sec in (10, 20, 40):
        lo_h = quantile_low(n - f, p, sec)
        rows.append((sec, lo_h - t))
    return t, rows

print()
print("Yield of one run under the private lottery, corrupt winners silent (outputs = honest winners - t_D), lower quantiles:")
for n in (2000, 4000, 10**5):
    for g in (400, 800, 1600):
        if g >= n:
            continue
        t, rows = yield_table(n, g)
        f = (n - 1) // 3
        mean = (n - f) * g / n - t
        all_present = g / (g - t) if t < g else float("inf")
        silent = ((n - f) * g / n) / mean if mean > 0 else float("inf")
        print(f"  n={n:6d} expected g={g:5d}: t_D={t:4d}  mean {mean:7.1f}  " + "  ".join(f"P[< {max(y, 0):4d}] <= 2^-{s}" for s, y in rows)
              + f"   elements per validator per output: {all_present:.2f} all present, {silent:.2f} corrupt silent")

print()
print("A tempting repair, and why not: bound the corrupt posters by (posts seen) - (2^-40 lower quantile of honest winners).")
for n in (2000, 4000, 10**5):
    f = (n - 1) // 3
    for g in (400, 800):
        p = g / n
        t = td_private(f, p)
        h_lo = quantile_low(n - f, p, SEC)
        e_h = (n - f) * p
        seen_silent = round(e_h)
        t_obs = min(t, max(seen_silent - h_lo, 0))
        print(f"  n={n:6d} g={g}: honest winners >= {h_lo} except 2^-40; corrupt winners silent: {seen_silent} posts, bound {t_obs} in place of {t}, outputs {seen_silent - t_obs} in place of {seen_silent - t}")
print("  It triples the yield under silence, and it makes privacy depend on every honest winner's post being counted: each honest post that is")
print("  delayed past the window or left out by a block proposer lowers the bound by one while the corrupt count stays. Not used.")

print()
print("Grinding. If the adversary can choose among 2^b beacon values (last revealer of a commit-reveal beacon: one bit per withheld reveal),")
print("t_D must hold at 2^-(40+b):")
for n in (2000, 4000):
    f = (n - 1) // 3
    print(f"  n={n}: private lottery, expected 400: " + ", ".join(f"b={b}: t_D={td_private(f, 400 / n, SEC + b)}" for b in (0, 10, 20, 40))
          + " | public, 400 seats: " + ", ".join(f"b={b}: t_D={td_public(n, f, 400, SEC + b)}" for b in (0, 10, 20, 40)))

print()
print("Two-stage lottery of eprint 2026/919 (private tickets for a pre-committee of expected alpha*g, then a later beacon value keeps exactly g):")
print("if every winner's post is counted, the kept set is a uniform g-subset of all validators, so t_D is the public-sortition bound; every pre-committee member has already dealt,")
print("so alpha*g dealings are sent for g that count.")
for n in (2000, 4000):
    f = (n - 1) // 3
    g = 400
    t = td_public(n, f, g)
    for alpha in (1.25, 1.5, 2.0):
        short_all = binom_lower(n, alpha * g / n, g - 1)
        short_hon = binom_lower(n - f, alpha * g / n, g - 1)
        print(f"  n={n} alpha={alpha}: t_D={t}, outputs {g - t}, elements per validator per output {alpha * g / (g - t):.2f};"
              f" P[fewer than g posted] = 2^{short_all:.1f} if all winners post, 2^{short_hon:.1f} if the corrupt abstain")

# ---------------------------------------------------------------- 2. unpacked, as built
print()
print("== 2. The unpacked protocol as built (crates/pqtr-mpc), flat, per validator per key ==")
BITS_PER_KEY = 6144
BLIND = 11
PAIR_SEED = 22
EXT_BYTES = 17
ROOT_POST = 36 + 3309          # BUILT: round root and its ML-DSA-65 signature, per sender per p2p round

def el_bytes(count, limbs=1):
    """12 bits per GF(3329) coefficient, as the code packs them."""
    return math.ceil(12 * count * limbs / 8)

def main_rows(keys):
    need = keys * BITS_PER_KEY
    mean = need / Q
    return need + math.ceil(mean + 10 * math.sqrt(mean)) + 32

def depth(count):
    return 0 if count <= 1 else math.ceil(math.log2(count))

def flat_unpacked(n, keys, limbs=1, auth=True):
    """Payload terms follow protocol.rs line by line (MEASURED against MPC_BENCH.txt below).
    limbs = 2 models shares in GF(3329^2), which the crate does not implement (it caps n at 3,328)."""
    f = (n - 1) // 3
    rows = main_rows(keys)
    chunks = math.ceil((BLIND + rows) / (n - f)) + math.ceil(2 * BLIND / (n - f))
    deal = n * el_bytes(chunks, limbs)                                  # one message to each member, self included
    seeds = (n - 1) / 2 * (el_bytes(chunks + PAIR_SEED) - el_bytes(chunks)) if limbs == 1 else (n - 1) / 2 * 33
    square = rows * (2 * f + 1) / n * 1.5 * limbs                        # one element per basis member per row
    announce = rows * 1.5 * limbs / n
    coins = 64
    check = 3 * EXT_BYTES * limbs + 1
    opening = keys * 1152 * limbs
    p2p, chain = deal + seeds + square, announce + coins + check + opening
    out = dict(p2p=p2p / keys, chain=chain / keys, payload=(p2p + chain) / keys, seeds=seeds / keys)
    if auth:
        # BUILT: every p2p message carries a 4-byte index and a Merkle path; each sender posts one signed root per p2p round.
        collectors = min(n, rows)
        a = n * (4 + 32 * depth(n)) + collectors * (2 * f + 1) / n * (4 + 32 * depth(collectors * (2 * f + 1) / n)) + 2 * ROOT_POST
        out["auth"] = a / keys
    else:
        out["auth"] = 0.0
    out["total"] = out["payload"] + out["auth"]
    return out

BENCH = [  # docs/MPC_BENCH.txt: n, keys, B/party/key total, p2p, chain (payload only; measured before the round-root signatures)
    (4, 1, 23062, 19472, 3590), (7, 1, 22413, 19818, 2595), (16, 1, 22072, 20222, 1849), (16, 8, 21562, 19818, 1744),
    (31, 1, 22214, 20647, 1568), (64, 1, 22726, 21312, 1414), (100, 1, 23320, 21959, 1361), (100, 8, 21475, 20216, 1259),
]
print("calibration against docs/MPC_BENCH.txt (payload only):")
worst = 0.0
for n, keys, total, p2p, chain in BENCH:
    m = flat_unpacked(n, keys, auth=False)
    err = (m["payload"] - total) / total
    worst = max(worst, abs(err))
    print(f"  n={n:3d} keys={keys}: measured {total} (p2p {p2p}, chain {chain}); model {m['payload']:.0f} (p2p {m['p2p']:.0f}, chain {m['chain']:.0f}); {100 * err:+.2f}%")
assert worst < 0.01, worst
print(f"  worst deviation {100 * worst:.2f}%  -> the payload model is MEASURED-calibrated; the authentication term below is BUILT, not measured.")

# ---------------------------------------------------------------- 3. unpacked, sparse
# MEASURED in the sparse crate (tests real_size_*): a sealed body costs 48 bytes over its payload
# (32-byte key commitment, 16-byte tag); a message carries a 4-byte index and one 32-byte hash per
# tree level; a dealer's post is ticket + root + one-time signature.
SEAL = 48
OTS = 67 * 32
def ticket_bytes(indices_log2):
    return 4 + 1 + 32 + 64 + 4 + 32 * indices_log2
def dealer_post(indices_log2=18):
    return 4 + ticket_bytes(indices_log2) + 32 + OTS
def reps(limbs):
    return math.ceil(128 / (limbs * math.log2(Q)))
KEM_CT = 1088

def sparse_dealing(n, g, k, rows, limbs, transport="pair", indices_log2=18, messages_per_dealer=1):
    """Bytes per validator of one batch of dealing that yields `rows` extracted degree-f sharings:
    g dealers, k outputs per chunk. Returns (payload, overhead, chain)."""
    chunks = math.ceil(rows / k)
    r = reps(limbs)
    body = el_bytes(chunks + r, limbs)
    link = SEAL + 4 + 32 * depth(n) + (KEM_CT if transport == "kem" else 0)
    payload = g * body
    overhead = g * link * messages_per_dealer
    chain = g * dealer_post(indices_log2) * messages_per_dealer / n + el_bytes(r, limbs) + 1
    return payload, overhead, chain

def sparse_unpacked(n, keys, g, t_d, limbs=1, transport="pair", zero_blind="local", collectors=None, fresh_set_per_chunk=False):
    """The same protocol with the Deal round replaced by sparse one-shot dealing.
    zero_blind: the degree-2f zero-secret blind of the square check. 'local' builds each of its `reps`
    rows from f extracted degree-f sharings (rank-tested in the crate); 'dealt' deals it at degree 2f
    (designed in PART2, not built)."""
    f = (n - 1) // 3
    k = g - t_d
    r = reps(limbs)
    rows = main_rows(keys) + (r * f if zero_blind == "local" else 0)
    chunks = math.ceil(rows / k)
    payload, overhead, chain_deal = sparse_dealing(n, g, k, rows, limbs, transport, messages_per_dealer=chunks if fresh_set_per_chunk else 1)
    if fresh_set_per_chunk:
        payload = g * chunks * el_bytes(1 + r, limbs)
    c = min(n, g) if collectors is None else collectors
    mrows = main_rows(keys)
    square = mrows * (2 * f + 1) / n * 1.5 * limbs
    # Square round: every basis member sends each of c collectors one message; roots are signed once per sender.
    square_auth = c * (2 * f + 1) / n * (4 + 32 * depth(c)) + ROOT_POST
    announce = mrows * 1.5 * limbs / n
    check = el_bytes(r, limbs) + 1                 # the square check; the dealing check is in chain_deal
    opening = keys * 1152 * limbs
    total = payload + overhead + chain_deal + square + square_auth + announce + check + opening
    return dict(total=total / keys, dealing=payload / keys, overhead=(overhead + square_auth + chain_deal) / keys,
                square=square / keys, opening=opening / keys, chunks=chunks, rows=rows, dealer_upload=n * (el_bytes(chunks + r, limbs) + SEAL + 4 + 32 * depth(n)))

# Calibration against the crate's counters (tests real_size_bytes_per_validator_do_not_rise_with_n):
# 400 dealers, 198 outputs per chunk, 8 chunks; per validator per extracted sharing.
MEASURED_SPARSE = {  # (n, limbs): (total, sealed shares, Merkle paths, dealer posts, check posts); from results/real_size.out
    (2000, 1): (109.643, 19.444, 89.899, 0.289, 0.011),
    (2000, 2): (112.927, 22.727, 89.899, 0.289, 0.012),
    (4000, 2): (120.863, 22.727, 97.980, 0.144, 0.012),
}

print()
print("== 3. Unpacked, sparse dealing, per validator per key (sent) ==")
print("dealers: private lottery, expected g = 400, t_D from section 1, all winners present (corrupt-silent in the last column).")
print("field: GF(3329) while n <= 3,328; GF(3329^2) beyond (twice the bytes per share, for the flat design too).")
print()
hdr = "     n  keys | flat: payload  +auth(BUILT) = total | sparse: dealing  squares  opening  per-batch terms = total | ratio | sparse, corrupt winners silent | sparse, zero blind dealt at degree 2f (not built)"
print(hdr)
UNPACKED = {}
for n in NS:
    f = (n - 1) // 3
    limbs = 1 if n <= Q - 1 else 2
    for keys in (8, 64, 1536, 7200):
        fl = flat_unpacked(n, keys, limbs)
        if n <= 400:
            print(f"{n:6d} {keys:5d} | {fl['payload']:13.0f} {fl['auth']:12.0f} {fl['total']:8.0f} | g >= n/4: sparse dealing is the flat design")
            continue
        g = 400
        t = td_private(f, g / n)
        e_g = g
        sp = sparse_unpacked(n, keys, e_g, t, limbs)
        e_h = (n - f) * g / n
        silent = sparse_unpacked(n, keys, round(e_h), t, limbs)
        dealt = sparse_unpacked(n, keys, e_g, t, limbs, zero_blind="dealt")
        UNPACKED[(n, keys)] = (fl["total"], sp["total"])
        print(f"{n:6d} {keys:5d} | {fl['payload']:13.0f} {fl['auth']:12.0f} {fl['total']:8.0f} | {sp['dealing']:15.0f} {sp['square']:8.0f} {sp['opening']:8.0f} {sp['overhead']:16.0f} {sp['total']:8.0f} | {sp['total'] / fl['total']:5.2f} | {silent['total']:8.0f} | {dealt['total']:8.0f}")
print()
print("Reading. Unpacked, the dealing payload is g/(g - t_D) = 2.0-2.2 elements per extracted sharing against n/(n - f) = 1.5 flat, so sparse dealing")
print("costs about a quarter more per key in payload. It wins where the flat design's per-session terms dominate: every validator's n Merkle-pathed")
print("deal messages and n/2 pair seeds. That is small batches at large n. For day-sized batches the unpacked flat design is cheaper.")

print()
print("crossover batch size (keys per session below which sparse is cheaper, unpacked):")
for n in (2000, 4000, 10**4, 10**5):
    f = (n - 1) // 3
    limbs = 1 if n <= Q - 1 else 2
    t = td_private(f, 400 / n)
    best = None
    for keys in (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 65536):
        if sparse_unpacked(n, keys, 400, t, limbs)["total"] < flat_unpacked(n, keys, limbs)["total"]:
            best = keys
    print(f"  n={n}: sparse cheaper up to about {best} keys per session")

print()
print("one dealer set per batch against a fresh set per chunk (n = 4,000, unpacked):")
for keys in (8, 64, 1536):
    f = 1333
    t = td_private(f, 0.1)
    one = sparse_unpacked(4000, keys, 400, t, 2)
    fresh = sparse_unpacked(4000, keys, 400, t, 2, fresh_set_per_chunk=True)
    print(f"  keys={keys:5d}: one set: {one['total']:9.0f} B per validator per key ({one['chunks']} chunks in one message; a dealer uploads {fmt(one['dealer_upload'])});"
          f" fresh set per chunk: {fresh['total']:11.0f} B ({fresh['chunks']} lotteries, each message carrying one share and its own seal, path and post)")
print("  both are one message per dealer, so the adaptive adversary learns a dealer's identity at the same moment in both. They differ in three ways:")
print("  cost (above); blast radius (one bad sample, probability 2^-40, exposes a batch against one chunk); and the length of the one message")
print("  (a dealer must erase before the first byte leaves, and a day-sized unpacked batch is a multi-gigabyte upload).")

print()
print("transport of the sealed shares (per validator per batch, n = 4,000, g = 400):")
for label, tr, note in (("pair keys committed at epoch setup", "pair", "0 B per link; every complaint is decided by hashes; setup is one handshake per pair per epoch"),
                        ("fresh ML-KEM-768 encapsulation per link", "kem", "1,088 B per link; flat in n; an invalid ciphertext needs a proof of decryption to attribute")):
    _, ovh, _ = sparse_dealing(4000, 400, 183, 1000, 2, tr)
    print(f"  {label:42s}: {fmt(ovh):>10s} of per-link overhead  ({note})")
print(f"  epoch setup for pair keys: n handshakes per validator per epoch = {fmt(4000 * (KEM_CT + 32 + 4 + 32 * 12))} at n = 4,000, {fmt(10**5 * (KEM_CT + 32 + 4 + 32 * 17))} at n = 10^5")

# ---------------------------------------------------------------- 4. packed (L14)
print()
print("== 4. L14's packed model (cost_beyond_n2.py design A, abort regime), flat against sparse ==")
BITS = 6400; INK = 1568; STORE = 800; TPUB = 768; ACTIVE = 2.0; ROUNDS = 12; HDR = 32      # L14, all unmeasured

def fbits(n, l):
    return 12 if n + l <= Q - 1 else 24

def packed_counts(n, K):
    t = (n - 1) // 3
    l = max((n - 2 * t + 1) // 2, 1)
    ls = min(l, STORE)
    Nx = math.ceil(BITS * K / l); Nin = math.ceil(INK * K / l); Nst = K * math.ceil(STORE / ls); Nt = math.ceil(TPUB * K / l)
    return t, l, Nx, Nin, Nst, Nt

def packed_flat(n, K):
    """L14 design A as written."""
    t, l, Nx, Nin, Nst, Nt = packed_counts(n, K)
    bits = fbits(n, l)
    him = lambda count: math.ceil(count / (n - t)) * n * (n - 1)
    deal = 2 * him(Nx) + him(Nin) + him(Nst + Nt)
    king = Nx * (n - 1) * 3 + (Nin + Nst + Nt) * (n - 1) + Nt * (n - 1)
    chk = 22 * n * (n - 1)
    payload = (deal + king + chk) * ACTIVE * bits / 8
    links = ROUNDS * n * (n - 1) * HDR
    return dict(per_val=(payload + links) / n / K, links=links / n / K, deal=deal * ACTIVE * bits / 8 / n / K, bits=bits, l=l)

def packed_sparse_nr(n, K, g=400):
    """negatives-revisited model.py section 3 as written: Bin(g, 1/3) tail, HDR = 32."""
    t, l, Nx, Nin, Nst, Nt = packed_counts(n, K)
    bits = fbits(n, l)
    g = min(n, g)
    tD = next(k for k in range(g + 1) if binom_upper(g, 1 / 3, k + 1) <= -SEC)
    out = g - tD
    runs = math.ceil((2 * Nx + Nin + Nst + Nt) / out)
    deal = runs * g * (n - 1)
    king = Nx * (n - 1) * 3 + (Nin + Nst + Nt) * (n - 1) + Nt * (n - 1)
    chk = 22 * g * (n - 1)
    payload = (deal + king + chk) * ACTIVE * bits / 8
    links = 2 * g * (n - 1) * HDR + (ROUNDS - 2) * 2 * (n - 1) * HDR
    return dict(per_val=(payload + links) / n / K, links=links / n / K)

def packed_sparse(n, K, g, t_d, link="measured", present=None, fresh_set_per_run=False, active_on_dealing=True):
    """The same, with: the exact t_D; each dealer's dealings for the batch in one message with the
    per-link overhead the sparse crate counts (or L14's HDR); a dealer post per dealer; check values
    posted once per validator; the king terms as L14 has them."""
    t, l, Nx, Nin, Nst, Nt = packed_counts(n, K)
    bits = fbits(n, l)
    present = g if present is None else present
    out = present - t_d
    need = 2 * Nx + Nin + Nst + Nt
    runs = math.ceil(need / out)
    limbs = bits // 12
    r = reps(limbs)
    deal = runs * present * n                                    # elements, one per dealer per recipient per run
    king = Nx * (n - 1) * 3 + (Nin + Nst + Nt) * (n - 1) + Nt * (n - 1)
    # L14's factor ACTIVE = 2 is kept on the dealing although the built check costs only the blinds.
    payload = (deal * (ACTIVE if active_on_dealing else 1.0) + king * ACTIVE) * bits / 8 + present * n * r * bits / 8
    per_link = (SEAL + 4 + 32 * depth(n)) if link == "measured" else HDR
    messages = runs if fresh_set_per_run else 1
    links = present * n * per_link * messages + (ROUNDS - 2) * 2 * (n - 1) * HDR
    chain = present * dealer_post() * messages + n * (el_bytes(r, limbs) + 1)
    return dict(per_val=(payload + links + chain) / n / K, links=(links + chain) / n / K, deal=deal * ACTIVE * bits / 8 / n / K, runs=runs, out=out, bits=bits)

print("check of this script against the two earlier models (K = 7,200):")
NR = {100: (8.2e3, 12.8e3), 2000: (553, 509), 10**4: (920, 220), 10**5: (7.5e3, 48)}
for n, (a_want, s_want) in NR.items():
    a, s = packed_flat(n, 7200)["per_val"], packed_sparse_nr(n, 7200)["per_val"]
    print(f"  n={n:6d}: flat {a:8.0f} B (L14/NR report {a_want:g}), sparse as in NR {s:8.0f} B (NR reports {s_want:g})")
    assert abs(a - a_want) / a_want < 0.05 and abs(s - s_want) / s_want < 0.05

print()
print("per validator per key, K = 7,200 keys per batch:")
print("     n  field | flat (of which link overhead) | sparse, NR's model | sparse, exact public seats, HDR=32 | sparse, private lottery, measured per-link overhead: all present / corrupt silent | fresh set per run")
PACKED = {}
for n in NS:
    f = (n - 1) // 3
    fl = packed_flat(n, 7200)
    if n <= 400:
        print(f"{n:6d} {fl['bits']:5d}b | {fl['per_val']:8.0f} ({fl['links']:6.0f}) | sparse dealing is pointless: 400 dealers would be everyone")
        continue
    g = 400
    nr = packed_sparse_nr(n, 7200)
    pub = packed_sparse(n, 7200, g, td_public(n, f, g), link="hdr")
    t = td_private(f, g / n)
    pri = packed_sparse(n, 7200, g, t)
    sil = packed_sparse(n, 7200, g, t, present=round((n - f) * g / n))
    fresh = packed_sparse(n, 7200, g, t, fresh_set_per_run=True)
    PACKED[n] = dict(flat=fl["per_val"], pub=pub["per_val"], pri=pri["per_val"], sil=sil["per_val"])
    print(f"{n:6d} {fl['bits']:5d}b | {fl['per_val']:8.0f} ({fl['links']:6.0f}) | {nr['per_val']:18.0f} | {pub['per_val']:34.0f} | {pri['per_val']:20.0f} / {sil['per_val']:8.0f}  ({pri['runs']} runs, {pri['out']} outputs each) | {fresh['per_val']:10.0f}")

print()
print("batch size (private lottery, all present, measured per-link overhead):")
print("     n |" + "".join(f"  K={K:>5d}: flat / sparse |" for K in (64, 1536, 7200)))
for n in NS[1:]:
    f = (n - 1) // 3
    t = td_private(f, 400 / n)
    print(f"{n:6d} |" + "".join(f"  {packed_flat(n, K)['per_val']:9.0f} / {packed_sparse(n, K, 400, t)['per_val']:9.0f} |" for K in (64, 1536, 7200)))

print()
print("expected number of dealers (private lottery, K = 7,200): per validator per key, all present / corrupt winners silent")
print("     n |   flat |" + "".join(f"        g={g:<5d}      |" for g in (200, 400, 800, 1600)))
for n in NS[1:]:
    f = (n - 1) // 3
    cells = []
    for g in (200, 400, 800, 1600):
        if g >= n:
            cells.append("         -          |")
            continue
        t = td_private(f, g / n)
        present = packed_sparse(n, 7200, g, t)["per_val"]
        h = round((n - f) * g / n)
        silent = packed_sparse(n, 7200, g, t, present=h)["per_val"] if h > t else float("inf")
        cells.append(f"  {present:7.0f} / {silent:7.0f}  |")
    print(f"{n:6d} | {packed_flat(n, 7200)['per_val']:6.0f} |" + "".join(cells))
print("the flat design does not have the silent column's problem: a validator that does not deal is seen not to, and is removed from the bound.")

print()
print("without L14's factor 2 on the dealing payload (the dealing check as built costs the blinds and the per-link overhead, both already counted):")
for n in NS[1:]:
    f = (n - 1) // 3
    t = td_private(f, 800 / n)
    a = packed_sparse(n, 7200, 800, t, active_on_dealing=False)["per_val"]
    h = round((n - f) * 800 / n)
    b = packed_sparse(n, 7200, 800, t, present=h, active_on_dealing=False)["per_val"]
    print(f"  n={n:6d} g=800: {a:6.0f} B all present, {b:6.0f} B corrupt winners silent (flat {packed_flat(n, 7200)['per_val']:.0f} B)")

# ---------------------------------------------------------------- 5. what is still n^2
print()
print("== 5. Terms that are still n^2 per session after dealing goes sparse (unpacked protocol as built) ==")
print("bytes per validator per session; 'down' is what a validator must download from the chain to follow the session.")
def n2_terms(n):
    f = (n - 1) // 3
    limbs = 1 if n <= Q - 1 else 2
    r = reps(limbs)
    return [
        ("deal messages (paths, seals)", n * (4 + 32 * depth(n)), 400 * (SEAL + 4 + 32 * depth(n)), "gone: g dealers"),
        ("pairwise mask seeds for the squares", (n - 1) / 2 * 33, 0, "from the epoch pair keys: 0 B per session, one handshake per pair per epoch"),
        ("square messages to collectors (paths)", (2 * f + 1) * (4 + 32 * depth(n)), min(n, 400) * (2 * f + 1) / n * (4 + 32 * depth(400)), "yes: 400 public collectors; they see only masked shares"),
        ("coin (commit, reveal): sent / down", 64, 0, "yes: the chain's beacon, fixed after the roots; down falls from 64n to 0"),
        ("check openings: sent", 3 * EXT_BYTES * limbs + 1, 2 * (el_bytes(r, limbs) + 1), "no: every validator posts its value"),
        ("check openings: down", n * (3 * EXT_BYTES * limbs + 1), n * 2 * (el_bytes(r, limbs) + 1), "no, but it is n small posts per session, not per key"),
        ("t-hat opening: down, PER KEY", n * 1152 * limbs, n * 1152 * limbs, "not by sampling dealers; per key and linear in n in both designs (see PART2)"),
    ]
for n in (2000, 4000, 10**5):
    print(f"  n = {n}:")
    for name, flat, sparse, can in n2_terms(n):
        print(f"    {name:40s} flat {fmt(flat):>10s}   sparse {fmt(sparse):>10s}   {can}")

# ---------------------------------------------------------------- 6. control
print()
print("== 6. Control: bytes per validator per key do not rise from n = 2,000 to n = 4,000 ==")
def unpacked_sparse_at(n, keys, limbs=None, t_d=None):
    f = (n - 1) // 3
    limbs = (1 if n <= Q - 1 else 2) if limbs is None else limbs
    t_d = td_private(f, 400 / n) if t_d is None else t_d
    return sparse_unpacked(n, keys, 400, t_d, limbs)

print("(b) packed model, K = 7,200. Shares are 12 bits while n + l <= 3,328 (n <= 2,851) and 24 bits beyond.")
print("       n  field |   flat | sparse, public seats | sparse, private lottery | the same, corrupt winners silent")
SWEEP = {}
for n in (2000, 2800, 2900, 4000, 8000, 10**4):
    f = (n - 1) // 3
    fl = packed_flat(n, 7200)
    pub = packed_sparse(n, 7200, 400, td_public(n, f, 400), link="hdr")["per_val"]
    t = td_private(f, 400 / n)
    pri = packed_sparse(n, 7200, 400, t)["per_val"]
    sil = packed_sparse(n, 7200, 400, t, present=round((n - f) * 400 / n))["per_val"]
    SWEEP[n] = dict(flat=fl["per_val"], pub=pub, pri=pri, sil=sil)
    print(f"  {n:6d} {fl['bits']:5d}b | {fl['per_val']:6.0f} | {pub:20.0f} | {pri:23.0f} | {sil:8.0f}")
back = next(n for n in range(2900, 8000, 20) if packed_sparse(n, 7200, 400, td_private((n - 1) // 3, 400 / n))["per_val"] <= SWEEP[2000]["pri"])
print(f"  in 24-bit shares, sparse with the private lottery is back at or below its n = 2,000 figure from n = {back}")
for label, key in (("flat", "flat"), ("sparse, public seats", "pub"), ("sparse, private lottery", "pri"), ("sparse, private lottery, corrupt silent", "sil")):
    a, b = SWEEP[2000][key], SWEEP[4000][key]
    print(f"  CONTROL as written, {label:40s}: n=2000 {a:6.0f} B, n=4000 {b:6.0f} B  -> {'PASS' if b <= a else 'FAIL'} ({100 * (b / a - 1):+.1f}%)")
print("  The control as written fails for sparse dealing by 3-5 % (and for the flat design by 31 %). The cause is the share field, which changes")
print("  once between the two sizes; on each side of the change the sparse figures fall as n grows. Asserted:")
for key in ("pub", "pri"):
    assert SWEEP[2800][key] <= SWEEP[2000][key] and SWEEP[8000][key] <= SWEEP[4000][key] and SWEEP[10**4][key] <= SWEEP[8000][key]
    assert SWEEP[4000][key] <= 1.05 * SWEEP[2000][key]
assert SWEEP[4000]["flat"] > 1.25 * SWEEP[2000]["flat"]
# The control as written is false for this design; if a change makes it true these lines will say so.
assert SWEEP[4000]["pri"] > SWEEP[2000]["pri"] and SWEEP[4000]["pub"] > SWEEP[2000]["pub"]
print("    sparse(2,800) <= sparse(2,000); sparse(10,000) <= sparse(8,000) <= sparse(4,000); sparse(4,000) <= 1.05 * sparse(2,000);")
print("    flat(4,000) > 1.25 * flat(2,000).")

print()
print("(a) unpacked protocol, sparse dealing:")
for keys in (8, 64, 1536):
    a, b = unpacked_sparse_at(2000, keys)["total"], unpacked_sparse_at(4000, keys)["total"]
    b12 = unpacked_sparse_at(4000, keys, limbs=1)["total"]
    a24, b24 = unpacked_sparse_at(2000, keys, limbs=2)["total"], unpacked_sparse_at(8000, keys)["total"]
    assert b > a and a24 <= b <= 1.08 * a24 and b24 <= 1.10 * b
    print(f"  CONTROL as written, keys={keys:5d}: n=2000 {a:8.0f} B, n=4000 {b:8.0f} B -> {'PASS' if b <= a else 'FAIL'};"
          f" at equal share width: n=4000 would be {b12:8.0f} B in 12-bit shares; in GF(3329^2) n=2000 {a24:8.0f}, n=4000 {b:8.0f}, n=8000 {b24:8.0f}")
print("  The control as written fails: a validator set above 3,328 needs shares in GF(3329^2), which doubles every share of the unpacked protocol,")
print("  flat or sparse (flat: " + ", ".join(f"keys={k}: {flat_unpacked(2000, k)['total']:.0f} -> {flat_unpacked(4000, k, 2)['total']:.0f}" for k in (8, 64, 1536)) + ").")
print("  With the share width held fixed, what still rises with n is the lottery's t_D (210 -> 217: the corrupt winners' count has more variance in a")
print("  larger pool), one Merkle level per message, and the f rows per repetition of the locally built square-check blind.")
T_LIMIT = td_private(10**7 // 3, 400 / 10**7)
for keys in (8, 64, 1536):
    for lo, hi in ((2000, 4000), (4000, 8000)):
        a = sparse_unpacked(lo, keys, 400, T_LIMIT, 2, zero_blind="dealt")
        b = sparse_unpacked(hi, keys, 400, T_LIMIT, 2, zero_blind="dealt")
        one_level = 400 * 32 / keys
        assert b["dealing"] <= a["dealing"] + 1e-9, (keys, lo, hi, a["dealing"], b["dealing"])
        assert b["total"] <= a["total"] + one_level + 1.0, (keys, lo, hi, a["total"], b["total"], one_level)
print(f"  asserted (t_D = {T_LIMIT}, GF(3329^2), dealt zero blind): dealing bytes per validator per key equal at n = 2,000, 4,000 and 8,000; total within one Merkle level.")

# ---------------------------------------------------------------- 7. the sparse crate's counters
print()
print("== 7. Calibration of the sparse dealing terms against the crate's counters ==")
def crate_model(n, limbs, chunks=8, g=400, k=198, indices_log2=0):
    r = reps(limbs)
    body = el_bytes(chunks + r, limbs) + SEAL
    path = 4 + 32 * depth(n)
    sharings = chunks * k
    posts = g * dealer_post(indices_log2) / n
    checks = el_bytes(r, limbs) + 1
    return dict(shares=g * body / sharings, paths=g * path / sharings, posts=posts / sharings, checks=checks / sharings,
                total=(g * (body + path) + posts + checks) / sharings)
for (n, limbs), got in sorted(MEASURED_SPARSE.items()):
    m = crate_model(n, limbs)
    print(f"  n={n} limbs={limbs}: crate total {got[0]:.3f} (shares {got[1]:.3f}, paths {got[2]:.3f}, posts {got[3]:.3f}, checks {got[4]:.3f});"
          f" model {m['total']:.3f} ({m['shares']:.3f}, {m['paths']:.3f}, {m['posts']:.3f}, {m['checks']:.3f})")
    for a, b in zip(got, (m["total"], m["shares"], m["paths"], m["posts"], m["checks"])):
        assert abs(a - b) <= 0.002, (n, limbs, a, b)
if not MEASURED_SPARSE:
    print("  (no measured figures pasted in yet)")
