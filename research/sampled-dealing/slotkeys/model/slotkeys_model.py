#!/usr/bin/env python3
"""Dealer-sampled slot keys: exact arithmetic for the sender's sample, the holder
body, the dealing parameters and the byte counts. A model, not a measurement;
the byte formulas are the encodings of `slotkeys/src` and are checked against
the bench output there. Run: python3 -I slotkeys_model.py > slotkeys_model.out
"""
import math

LOG2 = math.log(2)

def lchoose(n, k):
    if k < 0 or k > n:
        return float("-inf")
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)

def logsumexp(xs):
    xs = [x for x in xs if x != float("-inf")]
    if not xs:
        return float("-inf")
    m = max(xs)
    return m + math.log(sum(math.exp(x - m) for x in xs))

def lg(x):
    """natural log -> log2, printable"""
    return x / LOG2

def lbinom_pmf(n, p, k):
    if p <= 0:
        return 0.0 if k == 0 else float("-inf")
    if p >= 1:
        return 0.0 if k == n else float("-inf")
    return lchoose(n, k) + k * math.log(p) + (n - k) * math.log1p(-p)

def lbinom_ge(n, p, k):
    return logsumexp([lbinom_pmf(n, p, i) for i in range(max(k, 0), n + 1)])

def lbinom_lt(n, p, k):
    return logsumexp([lbinom_pmf(n, p, i) for i in range(0, min(k, n + 1))])

def lhyper_pmf(N, K, n, k):
    """k marked among n drawn without replacement from N with K marked"""
    return lchoose(K, k) + lchoose(N - K, n - k) - lchoose(N, n)

def lhyper_ge(N, K, n, k):
    return logsumexp([lhyper_pmf(N, K, n, i) for i in range(max(k, 0), min(K, n) + 1)])

def fmt(b):
    for u, s in ((1e9, "GB"), (1e6, "MB"), (1e3, "kB")):
        if b >= u:
            return f"{b/u:.2f} {s}"
    return f"{b:.0f} B"

# ---------------------------------------------------------------------------
print("== 1. The sender's sample: `need` of k keys, all from one slot's makers ==")
print("Makers per slot by lottery. Private tickets: each of n validators wins with probability H/n,")
print("so corrupt makers ~ Bin(phi n, H/n) and honest ~ Bin((1-phi) n, H/n). Public sortition: exactly H seats,")
print("corrupt ~ Hypergeometric(n, phi n, H). The sender draws k of the usable keys uniformly, without")
print("replacement. Broken: at least `need` of its k keys are corrupt-made. lg = log2 of the probability.")

def sample_broken(n, phi, H, k, need, lottery, tail=1e-18):
    f = round(phi * n)
    p = H / n
    out = []
    if lottery == "private":
        # truncate both binomials where the pmf is below `tail`
        cs = [(c, lbinom_pmf(f, p, c)) for c in range(0, min(f, 6 * H) + 1)]
        gs = [(g, lbinom_pmf(n - f, p, g)) for g in range(0, min(n - f, 6 * H) + 1)]
        cs = [(c, l) for c, l in cs if l > math.log(tail)]
        gs = [(g, l) for g, l in gs if l > math.log(tail)]
        for c, lc in cs:
            for g, lgp in gs:
                if c + g < k:
                    continue          # the sender cannot seal at k; counted separately
                out.append(lc + lgp + lhyper_ge(c + g, c, k, need))
    else:
        for c in range(0, min(f, H) + 1):
            lc = lhyper_pmf(n, f, H, c)
            if lc < math.log(tail):
                continue
            out.append(lc + lhyper_ge(H, c, k, need))
    return logsumexp(out)

def too_few_keys(n, phi, H, k, lottery, corrupt_show):
    """P[fewer than k usable keys]"""
    f = round(phi * n)
    p = H / n
    if lottery == "private":
        if corrupt_show:
            return lbinom_lt(n, p, k)
        return lbinom_lt(n - f, p, k)
    if corrupt_show:
        return float("-inf") if H >= k else 0.0
    # honest seats among exactly H
    return logsumexp([lhyper_pmf(n, n - f, H, g) for g in range(0, min(k, H + 1))])

print(f"{'n':>6} {'phi':>5} {'H':>4} {'k':>3} {'need':>4} | {'lg broken, i.i.d. model':>23} | {'private lottery':>15} | {'exact H seats':>13} | lg P[<k usable] private (corrupt show / abstain) | exact seats, abstain")
for n in (2000, 10**4):
    for phi in (1 / 3, 0.4, 0.5):
        for H, k, need in ((64, 28, 26), (96, 28, 26), (128, 28, 26), (96, 42, 40), (128, 42, 40), (128, 71, 69), (192, 71, 69)):
            iid = lbinom_ge(k, phi, need)
            pr = sample_broken(n, phi, H, k, need, "private")
            pu = sample_broken(n, phi, H, k, need, "public")
            t1 = too_few_keys(n, phi, H, k, "private", True)
            t2 = too_few_keys(n, phi, H, k, "private", False)
            t3 = too_few_keys(n, phi, H, k, "public", False)
            print(f"{n:6d} {phi:5.2f} {H:4d} {k:3d} {need:4d} | {lg(iid):23.1f} | {lg(pr):15.1f} | {lg(pu):13.1f} | {lg(t1):8.1f} / {lg(t2):8.1f} | {lg(t3):8.1f}")

# ---------------------------------------------------------------------------
print()
print("== 2. Liveness of one ciphertext if dealings are NOT verified before use ==")
print("A fraction phi of makers is corrupt and each corrupt maker's key is dead with probability 1/M")
print("(M = 1: no check; M > 1: cut-and-choose over M candidates, the unopened one is used).")
print("The ciphertext is lost if more than k - need of its keys are dead. lg P[lost].")
print(f"{'k':>3} {'need':>4} {'phi':>5} | " + " | ".join(f"M={M:<4d}" for M in (1, 2, 8, 64)) + " | verified dealing")
for k, need in ((28, 26), (42, 40), (71, 69), (28, 20)):
    for phi in (1 / 3, 0.1):
        row = [lg(lbinom_ge(k, phi / M, k - need + 1)) for M in (1, 2, 8, 64)]
        print(f"{k:3d} {need:4d} {phi:5.2f} | " + " | ".join(f"{r:6.1f}" for r in row) + " | none lost; a forged proof costs 2^bits hashes and names its maker at release")

# ---------------------------------------------------------------------------
print()
print("== 3. Holder body: c holders, r rebuild (degree r-1) ==")
print("broken: at least r of c seats collude (seats i.i.d. corrupt with probability phi).")
print("dead: fewer than r seats answer (each silent with probability a). Every published share is checked")
print("alone, so a wrong share is an erasure: p + s = c - 1 with no decoding term.")
print(f"{'c':>5} {'r':>5} | lg broken phi=1/3 | 0.40 | 0.50 | lg dead a=5% | 10% | 15%")
for c, r in ((26, 26), (63, 49), (111, 92), (171, 137), (232, 202), (800, 363)):
    b = [lg(lbinom_ge(c, phi, r)) for phi in (1 / 3, 0.4, 0.5)]
    d = [lg(lbinom_ge(c, a, c - r + 1)) for a in (0.05, 0.10, 0.15)]
    print(f"{c:5d} {r:5d} | {b[0]:9.1f} | {b[1]:7.1f} | {b[2]:7.1f} | {d[0]:8.1f} | {d[1]:7.1f} | {d[2]:7.1f}")

# ---------------------------------------------------------------------------
print()
print("== 4. Dealing parameters and bytes (formulas of slotkeys/src/deal.rs) ==")
Q = 3329
LQ = math.log2(Q)

def packed(n):
    return (3 * n + 1) // 2

def params(c, r, bits, log_n):
    per_rep = math.log2(2 ** log_n / 5)
    tau = math.ceil(bits / per_rep)
    tickets = lg(lchoose(c, r)) + math.log2(tau)
    rho = math.ceil((bits + tickets) / LQ)
    return dict(c=c, r=r, bits=bits, log_n=log_n, tau=tau, rho=rho, rho_gamma=math.ceil(bits / LQ))

def sizes(P):
    c, r, tau, rho, rg, log_n = P["c"], P["r"], P["tau"], P["rho"], P["rho_gamma"], P["log_n"]
    share = packed(154 + rho) + 16
    envelope = share + 48
    proof = 64 + tau * (packed(768 + rho) + packed(4 * rg) + 16 * log_n + 32)
    combos = rho * packed(r)
    commitments = 32 * c
    dealing = commitments + combos + proof
    public = 1184 + dealing + (c - r + 1) * envelope   # holders 0..r-1 derive their shares
    return dict(share=share, envelope=envelope, proof=proof, combos=combos, commitments=commitments,
                dealing=dealing, public=public)

print("Envelopes: only the c - r + 1 holders that cannot derive their share from the pair key get one.")
print(f"{'c':>5} {'r':>5} {'bits':>4} {'N':>5} | {'tau':>3} {'rho':>3} | {'proof':>9} | {'combos':>8} | {'commit':>8} | {'share':>6} | {'envelopes':>9} | {'posted per key':>14}")
for c, r in ((63, 49), (111, 92), (171, 137), (232, 202), (800, 363), (2000, 1334)):
    for bits, log_n in ((64, 8), (64, 11), (128, 8), (128, 11)):
        P = params(c, r, bits, log_n)
        S = sizes(P)
        print(f"{c:5d} {r:5d} {bits:4d} {2**log_n:5d} | {P['tau']:3d} {P['rho']:3d} | {fmt(S['proof']):>9s} | {fmt(S['combos']):>8s} | {fmt(S['commitments']):>8s} | {S['share']:4d} B | {fmt((c-r+1)*S['envelope']):>9s} | {fmt(S['public']):>14s}")

print()
print("rho by adversary: every threshold-subset at once (a maker that picks the silent holders after the")
print("challenge) against one fixed honest set (holders corrupted before the challenge, c + 2 events):")
for c, r in ((63, 49), (111, 92), (171, 137), (232, 202), (800, 363), (2000, 1334)):
    for bits in (64, 128):
        adaptive = params(c, r, bits, 8)["rho"]
        static = math.ceil((bits + math.log2(c + 2)) / LQ)
        print(f"  ({c}, {r}) {bits}-bit: rho = {adaptive} / {static}; combinations {fmt(adaptive*packed(r))} / {fmt(static*packed(r))}; share {packed(154+adaptive)+16} B / {packed(154+static)+16} B")

print()
print("Two-stage grinding against the range combinations (rho_gamma per repetition, tau = 12, N = 256):")
print("grind challenge 2 until j repetitions' combinations vanish, then challenge 3 for the other tau - j.")
for rg in (1, 2, 3, 6):
    best = None
    for j in range(0, 13):
        first = max(0.0, rg * LQ * j - lg(lchoose(12, j)))
        second = (12 - j) * math.log2(256 / 5)
        cost = max(first, second) + (1 if abs(first - second) < 1 else 0)
        if best is None or cost < best[0]:
            best = (cost, j, first, second)
    print(f"  rho_gamma = {rg}: cheapest at j = {best[1]}: 2^{best[2]:.1f} + 2^{best[3]:.1f} hash calls (single-stage: 2^{12*math.log2(256/5):.1f})")

print()
print("Per slot, H makers, O outcomes each, holder body (171, 137), 64-bit, N = 256:")
P = params(171, 137, 64, 8); S = sizes(P)
SIG = 3309
for H in (64, 96, 128):
    for O in (1, 2):
        posted = H * (O * S["public"] + SIG)
        holder_in = H * O * S["envelope"] * (171 - 137 + 1) / 171   # its own envelopes (explicit holders only), on average
        holder_out = H * S["share"]                   # shares of the admitted outcome only
        release_total = 171 * holder_out
        print(f"  H={H:3d} O={O}: posted {fmt(posted)} per slot (of which envelopes {fmt(H*O*(171-137+1)*S['envelope'])}, proofs {fmt(H*O*S['proof'])});"
              f" a holder opens {fmt(holder_in)} and publishes {fmt(holder_out)}; all holders publish {fmt(release_total)}")
print("Ciphertext: 127 + 41 + 1120 k + plaintext, plus 4 k + 2 for the makers' names:")
for k in (28, 42, 71):
    print(f"  k={k}: {fmt(127 + 41 + 1120*k + 4*k + 2)} + plaintext")

# ---------------------------------------------------------------------------
print()
print("== 5. What a proof of key generation FROM THE SEED would cost (not built; arithmetic) ==")
print("FIPS 203 KeyGen_internal(d): (rho, sigma) = SHA3-512(d || 3): 1 Keccak-f; s and e from six")
print("SHAKE256(sigma || i) calls of 128 bytes each: 6 Keccak-f. 7 permutations x 24 rounds x 1600 AND")
print("gates (chi) = 268,800 AND gates before the mod-q part. A VOLE-in-the-head proof over GF(2) carries")
print("about one bit per AND gate per repetition (degree-2 constraints; committing every second or")
print("fourth round and checking degree-4 or degree-16 constraints divides this by 2 or 4).")
for bits, tau in ((64, 9), (128, 16)):
    for every in (1, 2, 4):
        wit = 268800 // every + 512
        print(f"  {bits}-bit, tau={tau}, state committed every {every} round(s): {fmt(tau * wit / 8)} + the mod-q relation; holder share 64 B")
print("  against this lane's proof, which shares s itself and has no hash in the statement:")
for bits, log_n in ((64, 8), (128, 8)):
    P = params(171, 137, bits, log_n); S = sizes(P)
    print(f"  {bits}-bit, N=256: proof {fmt(S['proof'])}; holder share {S['share']} B")
print("Per key at (171, 137), shares plus proof: seed route about", fmt(171 * (64 + 16 + 48) + 9 * 268800 / 8), "to", fmt(171 * (64 + 16 + 48) + 9 * 67712 / 8),
      "; this route", fmt(171 * sizes(params(171, 137, 64, 8))["envelope"] + sizes(params(171, 137, 64, 8))["proof"]))

# ---------------------------------------------------------------------------
print()
print("== 6. Cutting A-prime: per key, per slot, ciphertext, and what each cut costs ==")
SIG = 3309
def key_bytes(c, r, bits=64, log_n=8, derived=True, p2p=False, batch=1, commit_bytes=32):
    P = params(c, r, bits, log_n); S = sizes(P)
    tau, rho, rg = P["tau"], P["rho"], P["rho_gamma"]
    if batch == 1:
        proof = S["proof"]; combos = S["combos"]
    else:
        # one proof over `batch` keys: the s-corrections are per key, the rest per batch
        per_rep_batch = packed(rho) + packed(4 * rg) + 16 * log_n + 32
        proof = tau * packed(768) + (tau * per_rep_batch + 64) / batch
        combos = S["combos"] / batch          # the link is a random combination over all keys' elements
    commitments = commit_bytes * c
    explicit = (c - r + 1) if derived else c
    envelopes = 0 if p2p else explicit * S["envelope"]
    return dict(total=1184 + proof + combos + commitments + envelopes, proof=proof, p2p=explicit * S["envelope"] if p2p else 0)

def need_H(k, phi=1/3, n=2000, target=-40):
    f = round(phi * n)
    for H in range(k, 6 * k):
        if lg(lbinom_lt(n - f, H / n, k)) <= target:
            return H
lw = lambda k, need, phi=1/3: lg(lbinom_ge(k, phi, need))
rows = [
    ("baseline (commit 7718848)", dict(derived=False)),
    ("A: derived shares (built)", dict()),
    ("A + B: explicit shares point to point", dict(p2p=True)),
    ("A + C: one proof per maker over 64 keys", dict(batch=64)),
    ("A + B + C", dict(p2p=True, batch=64)),
    ("A + B + C, N = 2048", dict(p2p=True, batch=64, log_n=11)),
    ("A + B + C, 16-byte share commitments", dict(p2p=True, batch=64, commit_bytes=16)),
]
print("Holders (171, 137), 64-bit. 'p2p' is sent privately and posted only on a complaint.")
print(f"{'cut':44s} | {'posted/key':>10s} | {'p2p/key':>8s} | {'proof/key':>9s}")
for name, kw in rows:
    b = key_bytes(171, 137, **kw)
    print(f"{name:44s} | {fmt(b['total']):>10s} | {fmt(b['p2p']):>8s} | {fmt(b['proof']):>9s}")
print("Smaller holder body, same cuts A + B + C:")
for c, r in ((111, 92), (63, 49)):
    b = key_bytes(c, r, p2p=True, batch=64)
    print(f"  ({c}, {r}): posted {fmt(b['total'])} per key; lg broken phi=1/3 {lg(lbinom_ge(c, 1/3, r)):.1f}, phi=0.4 {lg(lbinom_ge(c, 0.4, r)):.1f}; lg dead at 5% silent {lg(lbinom_ge(c, 0.05, c - r + 1)):.1f}")

print()
print("Ramp sharing in the body (171, 137): privacy p < r - 1, gap g = r - 1 - p, g + 1 secrets per polynomial.")
for target in (-40, -64):
    p_ = next(p_ for p_ in range(171) if lg(lbinom_ge(171, 1/3, p_ + 1)) <= target)
    g = 136 - p_
    share_el = math.ceil((154 + 16) / (g + 1)) + 16 // (g + 1) + 1
    print(f"  privacy at 2^{target} against phi=1/3: p = {p_}, gap {g}, about {share_el} field elements per share "
          f"({packed(share_el) + 16} B with salt) against 271 B; lg broken at phi=0.4: {lg(lbinom_ge(171, 0.4, p_ + 1)):.1f} "
          f"(unramped {lg(lbinom_ge(171, 0.4, 137)):.1f}); explicit holders {171 - 137 + g + 1} in place of 35")

print()
print("Ciphertext: k encapsulations, need of k open (127 + 41 + 1120 k + 4 k + 2 B + plaintext).")
print("With every dealing verified, a key dies only by a 2^64 forgery or by the holders, who stop all keys alike,")
print("so need = k loses no liveness that k - need bought. H = makers per slot so that k usable keys exist")
print("except with 2^-40 when corrupt winners abstain (private lottery, n = 2,000).")
for k, need, phi in ((28, 26, 1/3), (26, 26, 1/3), (22, 22, 1/3), (36, 36, 1/3), (18, 18, 0.2), (14, 14, 0.1)):
    ct = 127 + 41 + 1120 * k + 4 * k + 2
    print(f"  k={k:2d} need={need:2d} makers' pool phi={phi:.2f}: {fmt(ct)}, lg broken {lw(k, need, phi):6.1f}, H = {need_H(k, phi)}")
print("Shared structure across the k wraps (one u for all, a common matrix): broken. After release, or for")
print("corrupt makers before it, each known (s_i, e_i) turns v_i - s_i.u into 256 equations e_i.r - s_i.e1 + noise")
print("over the integers (|signal| ~ 80 << q/2, noise ~ 2 after doubling away the message bit): 6 corrupt keys")
print("give 1,536 equations in the 1,536 short unknowns (r, e1). Expected corrupt among 22 at phi = 1/3: 7.3.")

print()
print("Per slot, O = 1 outcome, holders (171, 137); signatures amortized over 64 keys in the batched rows:")
for name, kw, k, need in (("baseline, k=28/26", dict(derived=False), 28, 26),
                           ("A, k=28/26", dict(), 28, 26),
                           ("A, k=22/22", dict(), 22, 22),
                           ("A + B + C, k=22/22", dict(p2p=True, batch=64), 22, 22),
                           ("A + B + C, (63,49), k=22/22", dict(p2p=True, batch=64), 22, 22)):
    c, r = (63, 49) if "(63" in name else (171, 137)
    H = need_H(k)
    b = key_bytes(c, r, **kw)
    sig = SIG if kw.get("batch", 1) == 1 else SIG / 64
    print(f"  {name:30s}: H = {H:3d}, posted {fmt(H * (b['total'] + sig))} per slot, p2p {fmt(H * b['p2p'])}, ciphertext {fmt(127 + 41 + 1124 * k + 2)}")
