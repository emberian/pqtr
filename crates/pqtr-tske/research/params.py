#!/usr/bin/env python3
"""Parameter derivation for pqtr-tske. Run: python3 -I params.py > params.out

The constant of the detection lemma comes from lemma.py (lemma.out). The hand
hardness numbers are primal-uSVP Core-SVP under the GSA ("2016 estimate"),
which has no dual attack, and the dual-hybrid attack is the cheaper one on
these instances. The estimator columns come from malb/lattice-estimator on
SageMath:

    python3 -I params.py --estimator-spec > ../../../docs/c1/scripts/rerun/specs/tske_crate.json
    python3 -I params.py --scale-spec     > ../../../docs/c1/scripts/rerun/specs/tske_scale.json
    python3 -I params.py --passes-spec    > ../../../docs/c1/scripts/rerun/specs/tske_passes.json
    sage -python ../../../docs/c1/scripts/rerun/est.py <spec> <out.jsonl> <estimator checkout>

with outputs docs/c1/scripts/rerun/out/tske_crate.jsonl, tske_scale.jsonl and
tske_passes.jsonl.
This script reads them and prints "not run" for any instance whose tag (which
carries q and the widths) is in neither.
"""
import json, os, sys
from math import sqrt, log, log2, pi, e, exp, lgamma, comb, ceil

HERE = os.path.dirname(os.path.abspath(__file__))
RERUN_OUT = os.path.join(HERE, "..", "..", "..", "docs", "c1", "scripts", "rerun", "out")
ESTIMATOR_OUTS = [os.path.join(RERUN_OUT, f) for f in ("tske_crate.jsonl", "tske_scale.jsonl", "tske_passes.jsonl")]
SPEC_ONLY = "--estimator-spec" in sys.argv[1:]
SCALE_SPEC = "--scale-spec" in sys.argv[1:]
PASSES_SPEC = "--passes-spec" in sys.argv[1:]
if SPEC_ONLY or SCALE_SPEC or PASSES_SPEC:
    sys.stdout = open(os.devnull, "w")

N = 256

def is_prime(x):
    if x < 2: return False
    i = 2
    while i * i <= x:
        if x % i == 0: return False
        i += 1
    return True

def delta(beta):
    return ((pi * beta) ** (1 / beta) * beta / (2 * pi * e)) ** (1 / (2 * (beta - 1)))

def usvp_beta(n, m, q, sig_s, sig_e):
    """Smallest BKZ block size for primal uSVP, secret rescaled to the error width."""
    nu = sig_e / sig_s
    best = None
    for beta in range(60, 1400):
        d0 = delta(beta)
        ok = False
        for mm in range(max(1, m - 1200), m + 1, 16):
            d = mm + n + 1
            logvol = mm * log(q) + n * log(nu)
            lhs = log(sig_e) + 0.5 * log(beta)
            rhs = (2 * beta - d - 1) * log(d0) + logvol / d
            if lhs <= rhs:
                ok = True
                break
        if ok:
            best = beta
            break
    return best

def bits(beta):
    return (0.292 * beta, 0.265 * beta)

def tau(delta_log2, n_coeff=N):
    # union bound over n_coeff coefficients of a sub-Gaussian
    return sqrt(2 * log(2 * n_coeff) + 2 * delta_log2 * log(2))

def binom_tail_log2(n_, k, upper=False):
    # log2 Pr[Bin(n_, 1/2) <= k], or >= k
    rng_ = range(k, n_ + 1) if upper else range(k + 1)
    s = sum(comb(n_, i) for i in rng_)
    return log2(s) - n_ if s else float('-inf')

print("== sanity: Kyber-768 (published primal Core-SVP block size about 625) ==")
b = usvp_beta(768, 768, 3329, 1.0, 1.0)
print("usvp beta =", b, "bits classical/quantum = %.0f / %.0f" % bits(b))


print()
print("== the projection of one contribution ==")
ROWS = 256
K = 4
m = 2 * K * N                # coordinates of one dealer contribution (s, e)
sigma_d = 1.0                # CBD_2
# sigma_y / sigma_d: the width of the mask on v = R x + y. A wider mask leaks
# less of (s_i, e_i) through v and makes every projection longer, so that q
# carries fewer dealers. The crate draws the mask as a centered binomial
# from whole bytes, so its variance is a multiple of 4: 2208 (ETA_Y = 4416),
# the widest such mask that leaves room for n = 2000. 2209 = 47^2, which this
# script and the crate's constants had before, is not one the sampler draws.
ETA_Y = 4416
lam = sqrt(ETA_Y / 2)
def ev2(lam_=lam, rows=ROWS):
    return rows * (m * sigma_d ** 2 / 2 + (lam_ * sigma_d) ** 2)
Ev2 = ev2()
C_OWN = 2.5                  # a projection over C_OWN * E||v||^2 names its dealer
BV2 = C_OWN * Ev2
hon = sigma_d * sqrt(m)
print("m = %d, sigma_d = %.2f, sigma_y = %.2f, rows = %d, E||v||^2 = %.0f" % (m, sigma_d, lam * sigma_d, ROWS, Ev2))
print("a dealer is named above ||v||^2 = %.1f * E = %.0f (entries below %.0f: 12 bits)" % (C_OWN, BV2, sqrt(BV2)))
# An honest dealer cannot resample: R is drawn after it committed. Each entry
# of v is sub-Gaussian with variance proxy V = ||x||^2/2 + sigma_y^2 (lazy
# signs and centered binomials have proxy = variance), so ||v||^2 is dominated
# in moment generating function by V chi^2_rows:
#   Pr[||v||^2 > (1+t) rows V] <= exp(-rows/2 (t - ln(1+t))).
# ||x||^2 is a sum of m squares of CBD_2, each in [0,4] with mean 1 and
# variance 3/2: Bernstein.
def x2_tail_log2(excess):
    return -(excess ** 2 / (2 * (1.5 * m + 3 * excess / 3))) / log(2)
x2 = m + 0.0
while x2_tail_log2(x2 - m) > -81:
    x2 += 1
Vmax = x2 / 2 + lam ** 2
t_ = BV2 / (ROWS * Vmax) - 1
blame = -(ROWS / 2) * (t_ - log(1 + t_)) / log(2)
print("honest dealer named: Pr[||x||^2 > %.0f] <= 2^%.0f, then Pr[||v||^2 > %.0f] <= 2^%.1f" % (
    x2, x2_tail_log2(x2 - m), BV2, blame))
s1 = (sqrt(ROWS) + sqrt(m)) ** 2 / 2
ISO = (1 + s1 / lam ** 2) ** -0.5
print("hint leakage: s1(R^T R) about %.0f; isotropic width factor (1 + s1/lam^2)^-1/2 = %.4f" % (s1, ISO))
post = 1 / (1 + (m / 2) / lam ** 2)   # posterior variance factor along one row direction
VOL = post ** (ROWS / (2 * m))
print("volume heuristic: %d of %d directions shrink by sqrt(%.3f); geometric-mean width factor %.4f" % (ROWS, m, post, VOL))
# R is now one matrix for all dealers, from a seed the last poster of phase 4
# can redraw. For a Gaussian matrix sqrt(s1) <= (sqrt(rows) + sqrt(m) + u)/sqrt(2)
# except with probability exp(-u^2/2); I use that figure for this matrix
# without having proved it for its entries. 2^64 tries reach
# u = sqrt(2 ln 2 * 64). The largest of 300 sampled matrices in the audit had
# s1 = 1918, so the true effect of grinding is likely much smaller.
u64 = sqrt(2 * log(2) * 64)
s1g = (sqrt(ROWS) + sqrt(m) + u64) ** 2 / 2
ISO_G = (1 + s1g / lam ** 2) ** -0.5
print("with a matrix chosen among 2^64: s1 up to about %.0f; isotropic width factor %.4f" % (s1g, ISO_G))

print()
print("== the detection lemma (lemma.py) and the acceptance bound of a sign candidate ==")
RHO, RHO_ONE = 25.46, 27.86   # 256 rows: tail 2^-136 and 2^-128
lemma_out = os.path.join(HERE, "lemma.out")
if os.path.exists(lemma_out):
    got = {l.split("=")[0].strip(): float(l.split("=")[1].split()[0]) for l in open(lemma_out) if l.startswith("RHO_")}
    assert got == {"RHO_128": RHO_ONE, "RHO_136": RHO}, got
    print("lemma.out: RHO_128 = %.2f, RHO_136 = %.2f (read and compared)" % (RHO_ONE, RHO))
else:
    print("lemma.out not found; using RHO_128 = %.2f, RHO_136 = %.2f" % (RHO_ONE, RHO))
print("Pr[||R x + y mod q||^2 <= %.2f b^2] <= 2^-136 for every fixed x with ||x|| >= b and every shift y, q >= 40 b" % RHO)
print("for one contribution alone that is ||x|| <= sqrt(B/%.2f): %.1f at the old acceptance bound 806092 (ENP24 Lemma 2: 352.2)" % (
    RHO_ONE, sqrt(806092 / RHO_ONE)))
TAU = tau(128)
sigma_r = 1.0
dv = 5
CAP_PER_Q = (0.25 - 2.0 ** -(dv + 1)) / (TAU * sigma_r)
CANDIDATES = 128
MARGIN = 1.5                  # AGG2 >= MARGIN * (largest sum of ||v_j||^2)
HONEST_SUM = 1.15
def budget(dealers, f, c_own=C_OWN):
    bad = min(f, dealers)
    return HONEST_SUM * (dealers - bad) + c_own * bad      # in units of E||v||^2
def carried(q_, lam_=lam, rho=RHO, margin=MARGIN):
    """Largest budget, in units of E||v||^2, that q carries."""
    cap_ = int(CAP_PER_Q * q_)
    return rho * cap_ * cap_ / (margin * ev2(lam_))
def all_deal_ceiling(q_, lam_=lam):
    n_ = 4
    while budget(n_ + 1, n_ // 3) <= carried(q_, lam_):
        n_ += 1
    return n_
def full_threshold_ceiling(q_, lam_=lam):
    n_ = 4
    while budget(2 * (n_ // 3) + 1, n_ // 3) <= carried(q_, lam_):
        n_ += 1
    return n_
print("tau(2^-128) = %.2f; noise capacity = %.6f q" % (TAU, CAP_PER_Q))
print("a candidate is accepted iff ||sum of signed v_j mod q||^2 <= AGG2 = RHO * capacity^2; then ||key|| <= capacity")
print("%d candidates per slot; each is accepted with probability >= 1 - 1/%.1f when AGG2 >= %.1f * sum ||v_j||^2 (Markov)" % (
    CANDIDATES, MARGIN, MARGIN))
print("  no candidate accepted: at most 2^%.1f per slot, whatever the corrupt dealers committed" % (CANDIDATES * log2(1 / MARGIN)))
print("largest sum of ||v_j||^2: %.2f E per honest dealer (their sum), %.1f E per corrupt dealer" % (HONEST_SUM, C_OWN))
# When does the honest part stay within HONEST_SUM of its mean? If every one
# of the D dealers is within the per-dealer bound, the sum is at most D * BV2,
# and for D up to D0 that alone is within the budget. Above D0 a pool with
# the full threshold has D >= 2f+1, hence at least (D+1)/2 honest dealers.
# Given ||x_j||^2 <= x2 for each (2^-81 each), their sum is dominated by
# Vmax chi^2 with 256 h degrees of freedom.
D0 = int(RHO * (int(CAP_PER_Q * 737281)) ** 2 / (MARGIN * BV2))
h0 = (D0 + 2) // 2
t_ = HONEST_SUM * (m / 2 + lam ** 2) / Vmax - 1
hs = -(ROWS * h0 / 2) * (t_ - log(1 + t_)) / log(2)
print("  up to %d dealers the budget holds with every dealer at the bound; above, a full-threshold pool has >= %d honest" % (D0, h0))
print("  dealers, and their sum exceeds %.2f of its mean with probability <= 2^%.0f + %d * 2^-81 = 2^%.1f" % (
    HONEST_SUM, hs, h0, log2(2.0 ** hs + h0 * 2.0 ** -81)))

print()
print("== modulus: primes c * 2^14 + 1 (512 | q-1 for the ring, share domains of up to 2^14 seats) ==")
STEP = 1 << 14
primes = [c * STEP + 1 for c in range(20, 60) if is_prime(c * STEP + 1)]
print("q        log2    capacity  AGG2          every validator deals up to   full threshold up to")
for q_ in primes:
    cap_ = int(CAP_PER_Q * q_)
    print("%-8d %.3f  %-8d  %-12d  n = %-24d  n = %d" % (
        q_, log2(q_), cap_, int(RHO * cap_ * cap_), all_deal_ceiling(q_), full_threshold_ceiling(q_)))
def smallest_q(n_, lam_=lam):
    return next(q_ for q_ in primes if all_deal_ceiling(q_, lam_) >= n_)
q = smallest_q(2000)
cap = int(CAP_PER_Q * q)
AGG2 = int(RHO * cap * cap)
print("chosen q = %d (2^%.3f), q-1 = 2^%d * %d: the smallest that carries n = 2000 with every validator dealing" % (
    q, log2(q), (q - 1 & -(q - 1)).bit_length() - 1, (q - 1) // (q - 1 & -(q - 1))))
print("params.rs: Q = %d, ETA_Y = %d, EV2 = %d, BV2 = %d, NOISE_CAP = %d (floor), RHO = %.2f, AGG2 = %d (floor)" % (
    q, round(2 * (lam * sigma_d) ** 2), Ev2, BV2, cap, RHO, AGG2))
print("lemma range: q / capacity = %.1f >= 40" % (q / cap))
for n_ in (16, 100, 1000, 2000, all_deal_ceiling(q)):
    f_ = (n_ - 1) // 3
    print("n=%-5d f=%-4d budget %.1f%% of what q carries; a wider mask would still fit up to sigma_y = %.1f" % (
        n_, f_, 100 * budget(n_, f_) / carried(q),
        sqrt(max(0.0, (lam ** 2 + m / 2) * carried(q) / budget(n_, f_) - m / 2))))
print("smallest q of the family by roster, every validator dealing, sigma_y = %.2f: " % lam + ", ".join(
    "n=%d: %d" % (n_, smallest_q(n_)) for n_ in (100, 500, 1000, 1500, 2000)))

print()
print("== the worst case for the choice of signs: every corrupt dealer at the bound, all projections equal ==")
# Then ||sum||^2 = (honest part) + S^2 * BV2 with S a sum of f signs, and the
# honest part is about (n - f) E. A candidate is accepted iff S^2 <= s2max.
for n_ in (100, 1000, 2000, all_deal_ceiling(q)):
    f_ = (n_ - 1) // 3
    s2max = (AGG2 - HONEST_SUM * (n_ - f_) * Ev2) / BV2
    smax = int(sqrt(s2max))
    # S = 2 Bin(f, 1/2) - f
    lo = (f_ - smax + 1) // 2
    ok = sum(comb(f_, i) for i in range(max(lo, 0), f_ - max(lo, 0) + 1)) / 2 ** f_
    print("n=%-5d f=%-4d accepted iff |S| <= %-4d: probability %.6f per candidate (Markov promises %.3f); all %d refused: 2^%.0f" % (
        n_, f_, smax, ok, 1 - 1 / MARGIN, CANDIDATES, CANDIDATES * log2(max(1 - ok, 1e-300))))

print()
print("== what signs alone would give, without the projection of the sum ==")
# Key = sum of signed contributions, each proven below beta alone (own
# projection, resampled, accepted up to 1.2 E), and nothing checked about the
# sum. The corrupt part is then at most min(c, t sqrt(c)) beta, where
# Pr[||sum of c signed vectors of norm <= beta|| > t sqrt(c) beta] <= 2 exp(-t^2/2)
# (Pinelis 1994, martingales in Hilbert space).
# For this comparison the mask is the one the crate had with its own
# projections, sigma_y = 40.
beta_old = 2 * sqrt(1.2 * ev2(40.0)) / sqrt(26)
beta_new = sqrt(1.2 * ev2(40.0) / RHO_ONE)
t128 = sqrt(2 * log(2) * 129)
t40 = sqrt(2 * log(2) * 41)
print("one contribution alone: ||x|| <= %.1f by ENP24 Lemma 2, %.1f by the lemma here" % (beta_old, beta_new))
print("signs help only when t sqrt(c) < c: c > %.0f at a tail of 2^-128 (t = %.2f), c > %.0f at 2^-40 (t = %.2f)" % (
    t128 ** 2, t128, t40 ** 2, t40))
print("a beacon the adversary can grind by k bits moves the tail to 2^-(128+k): t grows by sqrt((129+k)/129), %.0f%% at k = 40" % (
    100 * (sqrt(169 / 129) - 1)))
def q_needed(cap_):
    q0 = cap_ / CAP_PER_Q
    c = int(q0) // STEP + 1
    while not is_prime(c * STEP + 1):
        c += 1
    return c * STEP + 1
SIGN_ONLY = {}
print("n      f     aligned, beta=%.0f   aligned, beta=%.0f   signs at 2^-128     proved sum (this crate)" % (beta_old, beta_new))
for n_ in (100, 1000, 2000):
    f_ = (n_ - 1) // 3
    h_ = 1.2 * sqrt((n_ - f_) * m)
    a_old = h_ + f_ * beta_old
    a_new = h_ + f_ * beta_new
    sg = h_ + min(f_, t128 * sqrt(f_)) * beta_new
    SIGN_ONLY[n_] = q_needed(sg)
    print("%-6d %-5d %-8.0f q>=%-9d %-8.0f q>=%-9d %-8.0f q>=%-9d %-6d q=%d" % (
        n_, f_, a_old, q_needed(a_old), a_new, q_needed(a_new), sg, SIGN_ONLY[n_],
        int(CAP_PER_Q * smallest_q(n_)), smallest_q(n_)))
print("(key norm the modulus must carry, and the smallest prime of the family that carries it)")

def lwe(tag, n, mm, dist, q_, rough_only=False):
    inst = {"tag": tag, "kind": "lwe", "n": n, "q": q_, "m": mm, "Xs": dist, "Xe": dist}
    if rough_only:
        inst["attacks"] = ["rough_usvp", "rough_dual_hybrid"]
    return inst

def instances(k, q_=None, iso=None, rough=None):
    q_ = q if q_ is None else q_
    iso = ISO if iso is None else iso
    rough = (k != K) if rough is None else rough
    n = k * N
    head = "tske k=%d q=%d " % (k, q_)
    return [
        lwe(head + "ct (n=%d, m=%d, CBD2)" % (n, (k + 1) * N), n, (k + 1) * N, ["CBD", 2], q_, rough),
        lwe(head + "key, one honest dealer (n=m=%d, CBD2)" % n, n, n, ["CBD", 2], q_, rough),
        lwe(head + "key, hint volume heuristic sigma=%.4f" % VOL, n, n, ["D", round(VOL, 4)], q_, rough),
        lwe(head + "key, hint isotropic sigma=%.4f" % iso, n, n, ["D", round(iso, 4)], q_, rough),
    ]

# The released key is unique only computationally: a second key gives a vector
# of norm at most twice the capacity in the q-ary lattice {(ds, de): A ds + de = 0}.
UNIQUE = {"tag": "tske k=%d q=%d key uniqueness, SIS (n=%d, m=%d, norm 2*B_x=%d)" % (K, q, K * N, m, 2 * cap),
          "kind": "sis", "n": K * N, "q": q, "m": m, "length_bound": 2 * cap, "norm": 2}

def iso_of(lam_, s1_=s1):
    return (1 + s1_ / lam_ ** 2) ** -0.5

# Instances beyond the crate's own: the ground matrix, the widest mask that
# n = 2000 leaves room for, the n = 1000 modulus, and the moduli that signs
# alone would need. Core-SVP attacks only.
Q1000 = smallest_q(1000)
LAM1000 = int(sqrt((lam ** 2 + m / 2) * carried(Q1000) / budget(1000, 333) - m / 2))
ISO_40, ISO_40G = iso_of(40.0), iso_of(40.0, s1g)
Q_BELOW, Q_ABOVE = primes[primes.index(q) - 1], primes[primes.index(q) + 1]
LAM_BELOW = int(10 * sqrt((lam ** 2 + m / 2) * carried(Q_BELOW) / budget(2000, 666) - m / 2)) / 10
def scale_instances():
    # this q: the ground matrix at this mask; the mask of 40 with and without grinding
    out = [instances(4, q, x_, True)[3] for x_ in (ISO_G, ISO_40, ISO_40G)]
    # the n = 1000 modulus at this mask, at the widest it carries, and each with a ground matrix
    out += instances(4, Q1000, ISO, True)[:2]
    out += [instances(4, Q1000, x_, True)[3] for x_ in (ISO, ISO_G, iso_of(LAM1000), iso_of(LAM1000, s1g))]
    # the neighbouring primes at n = 2000: the one below with the widest mask it carries, the one above with this mask
    out += [instances(4, Q_BELOW, ISO, True)[0]] + [instances(4, Q_BELOW, x_, True)[3] for x_ in (
        iso_of(LAM_BELOW), iso_of(LAM_BELOW, s1g), ISO, ISO_G)]
    out += [instances(4, Q_ABOVE, ISO, True)[0]] + [instances(4, Q_ABOVE, x_, True)[3] for x_ in (ISO, ISO_G)]
    # the moduli that signs alone would need
    for n_ in (1000, 2000):
        for k in (4, 5):
            got = instances(k, SIGN_ONLY[n_], ISO_40, True)
            out += [got[0], got[3]]
    return out

# A pool makes up to three projection passes, each under its own matrix and
# mask, and a dealer corrupted after its phase-6 post gives up the hints of
# all of them. p sets of ROWS hints are one matrix of p * ROWS rows.
def pass_iso(p, ground=False, k=K):
    m_ = 2 * k * N
    s1_ = (sqrt(p * ROWS) + sqrt(m_) + (u64 if ground else 0)) ** 2 / 2
    return iso_of(lam, s1_)
def pass_instances(k=K):
    out = []
    for p in (1, 2, 3):
        for ground in (False, True):
            x_ = round(pass_iso(p, ground, k), 4)
            tag = "tske k=%d q=%d key, %d hint set%s%s, isotropic sigma=%.4f" % (
                k, q, p, "s" if p > 1 else "", ", matrices chosen among 2^64" if ground else "", x_)
            out.append(lwe(tag, k * N, k * N, ["D", x_], q, True))
    return out

if SPEC_ONLY or SCALE_SPEC or PASSES_SPEC:
    sys.stdout = sys.__stdout__
    json.dump(pass_instances(4) + pass_instances(5) if PASSES_SPEC else scale_instances() if SCALE_SPEC else instances(4) + [UNIQUE] + instances(5),
              sys.stdout, indent=1)
    print()
    sys.exit(0)

def estimator_rows():
    rows = {}
    for path in ESTIMATOR_OUTS:
        if os.path.exists(path):
            for line in open(path):
                r = json.loads(line)
                rows.setdefault(r["tag"], {})[r["attack"]] = r
    return rows

MATZOV = ["usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual", "dual_hybrid", "arora-gb", "bkw", "lattice"]

def estimated(rows, tag):
    a = rows.get(tag)
    if not a:
        return "not run"
    def val(name):
        r = a.get(name)
        return None if r is None or r.get("log2_rop") is None else r["log2_rop"]
    def qval(name):
        r = a.get(name)
        return None if r is None or r.get("beta") is None else bits(r["beta"])[1]
    parts = []
    for name, label in (("rough_usvp", "usvp"), ("rough_dual_hybrid", "dual-hybrid"), ("rough_lattice", "lattice")):
        if name in a:
            v, qv = val(name), qval(name)
            if v is None:
                parts.append("%s none found" % label)
            elif qv is not None:
                parts.append("%s %.1f (quantum %.1f)" % (label, v, qv))
            else:
                parts.append("%s %.1f" % (label, v))
    out = "Core-SVP " + " / ".join(parts)
    finite = {k: val(k) for k in MATZOV if val(k) is not None}
    if finite:
        best = min(finite, key=finite.get)
        out += "; MATZOV min %.1f (%s, of %d attacks that returned)" % (
            finite[best], best, sum(k in a and "error" not in a[k] for k in MATZOV))
    return out

def core_svp(rows, tag):
    a = rows.get(tag, {})
    vals = [a[x]["log2_rop"] for x in ("rough_usvp", "rough_dual_hybrid") if x in a and a[x].get("log2_rop") is not None]
    return min(vals) if len(vals) == 2 else None

def quantum_core_svp(rows, tag):
    a = rows.get(tag, {})
    vals = [bits(a[x]["beta"])[1] for x in ("rough_usvp", "rough_dual_hybrid") if x in a and a[x].get("beta") is not None]
    return min(vals) if len(vals) == 2 else None

print()
print("== Core-SVP for the chosen q: hand formula (primal uSVP only), then the lattice estimator ==")
rows = estimator_rows()
print("estimator output: %s" % ("docs/c1/scripts/rerun/out/tske_crate.jsonl, tske_scale.jsonl, tske_passes.jsonl" if rows else "not found"))
worst, qworst = {}, {}
for k in (4, 5):
    n = k * N
    hand = [usvp_beta(n, (k + 1) * N, q, sigma_r, sigma_r), usvp_beta(n, n, q, 1.0, 1.0),
            usvp_beta(n, n, q, VOL, VOL), usvp_beta(n, n, q, ISO, ISO)]
    print("k=%d:" % k)
    for inst, beta in zip(instances(k), hand):
        est = estimated(rows, inst["tag"])
        print("  %-52s hand beta=%d (%.0f/%.0f) | %s" % (inst["tag"].split("q=%d " % q)[1], beta, *bits(beta), est))
        c_, qc_ = core_svp(rows, inst["tag"]), quantum_core_svp(rows, inst["tag"])
        if c_ is not None:
            worst[k] = c_ if k not in worst else min(worst[k], c_)
        if qc_ is not None:
            qworst[k] = qc_ if k not in qworst else min(qworst[k], qc_)
    logq = ceil(log2(q))
    print("     share = %d B, ciphertext KEM part = %d B (u at %d bits, v at %d bits)" % (
        k * N * logq // 8, (k * N * logq + N * dv) // 8, logq, dv))
for k in (4, 5):
    print("k=%d, lowest Core-SVP over the four instances, estimator: %s classical / %s quantum" % (
        k, "%.1f" % worst[k] if k in worst else "not run", "%.1f" % qworst[k] if k in qworst else "not run"))
print("  %s | %s" % (UNIQUE["tag"].split("q=%d " % q)[1], estimated(rows, UNIQUE["tag"])))

print()
print("== a contribution with the hints of 1, 2 and 3 projection passes (Core-SVP attacks only: classical 0.292*beta / quantum 0.265*beta) ==")
for inst in pass_instances(4):
    print("  %-78s | %s" % (inst["tag"].split("key, ")[1], estimated(rows, inst["tag"])))
print("k=4 target: 128.0 classical bits on the right-hand rows (matrices chosen among 2^64), the lower of the two attacks (TARGET_BITS, HINT_BITS; quantum HINT_QUANTUM_BITS is 117.9 / 116.9 / 115.8)")
print("the crate's default is k=4 with 2 passes (MASKS); the protocol has phases for 3 (MAX_MASKS), and Setup refuses 3 at k=4 as under 128.0 classical bits")
print("k=5 quantum-parity profile (Rank::K5, >= 150.0 quantum Core-SVP bits = ML-KEM-768 parity):")
ev2_k5 = ROWS * (5 * N + ETA_Y // 2)
bv2_k5 = int(C_OWN * ev2_k5)
carried_k5 = RHO * cap * cap / (MARGIN * ev2_k5)
all_k5 = max(n_ for n_ in range(4, 3000) if budget(n_, (n_ - 1) // 3) <= carried_k5)
full_k5 = max(n_ for n_ in range(4, 3500) if budget(2 * ((n_ - 1) // 3) + 1, (n_ - 1) // 3) <= carried_k5)
print("  m = %d, E||v||^2 = %d, BV2 = %d; q = %d carries every validator dealing up to n = %d, full 2f threshold up to n = %d" % (
    2 * 5 * N, ev2_k5, bv2_k5, q, all_k5, full_k5))
for inst in pass_instances(5):
    print("  k=5, %-73s | %s" % (inst["tag"].split("key, ")[1], estimated(rows, inst["tag"])))

print()
print("== other parameter points (Core-SVP attacks only) ==")
for inst in scale_instances():
    beta = usvp_beta(inst["n"], inst["m"], inst["q"], *(2 * [1.0 if inst["Xs"][0] == "CBD" else inst["Xs"][1]]))
    print("  %-62s hand beta=%d (%.0f/%.0f) | %s" % (inst["tag"][5:], beta, *bits(beta), estimated(rows, inst["tag"])))
print("first three rows: this mask with a matrix chosen among 2^64 (sigma=%.4f); a mask of 40 (%.4f), and it with such a matrix (%.4f)" % (
    ISO_G, ISO_40, ISO_40G))
print("q = %d carries n = 1000 with every validator dealing, at sigma_y up to %d (sigma=%.4f, ground %.4f)" % (
    Q1000, LAM1000, iso_of(LAM1000), iso_of(LAM1000, s1g)))
print("q = %d carries n = 2000 only with a mask of sigma_y <= %.1f (sigma=%.4f, ground %.4f), and n = %d at this mask; q = %d carries n = %d at this mask" % (
    Q_BELOW, LAM_BELOW, iso_of(LAM_BELOW), iso_of(LAM_BELOW, s1g), all_deal_ceiling(Q_BELOW), Q_ABOVE, all_deal_ceiling(Q_ABOVE)))
print("q = %d and %d are what signs alone, bounded by their 2^-128 tail, would need at n = 1000 and 2000" % (
    SIGN_ONLY[1000], SIGN_ONLY[2000]))

print()
print("== sizes per key by roster (bytes; every validator deals; one slot of a large pool) ==")
SLOT_COORDS = 2 * K * N + ROWS + 16
def sizes(n_, q_, k=K):
    f_ = (n_ - 1) // 3
    logq = ceil(log2(q_))
    coords = 2 * k * N + ROWS + 16
    share = 8 + (coords * logq + 7) // 8 + 32 + 5 + 32 * ceil(log2(n_)) # opening: header, shares, salt, path
    board = (k * N * logq + 7) // 8 + 32 + (2 * f_ + 1) * (8 * logq) // 8 + (ROWS * 12) // 8   # t, root, h, v
    release = 32 + 4 + 2 + 64 + (k * N * logq + 7) // 8 + 5 + 32 * 7    # plus log2(slots) siblings
    ct = (k * N * logq + N * dv) // 8 + 48 + 40
    return share, board, release, ct
print("n      q        k  dealer sends each receiver   dealer sends in all   dealer posts   release share   ciphertext")
for n_, q_, k in ((100, q, 4), (100, q, 5), (1000, Q1000, 4), (1000, q, 4), (1000, q, 5), (1868, q, 5), (2000, q, 4), (2000, SIGN_ONLY[2000], 5)):
    sh, bd, rel, ct = sizes(n_, q_, k)
    print("%-6d %-8d %d  %-27d  %-20s  %-13d  %-14d  %d" % (
        n_, q_, k, sh, "%.2f MB" % (sh * n_ / 1e6), bd, rel, ct))
print("(dealer posts: t, a root, the release fingerprint of 2f+1 elements of Z_q^8 and the projection; the three polynomials")
print(" per pool and the signatures are not counted. release share: plus 32 B per level of the pool's slot tree and a")
print(" signature unless it rides in a vote. every validator also receives what one dealer sends in all, and reads n posts.)")

print()
print("== KeyValid uniqueness: expected number of (ds, de) of norm <= 2 capacity with A ds + de = 0 ==")
Bx = cap
dim = m
logV = (dim / 2) * log2(pi) - lgamma(dim / 2 + 1) / log(2)
print("log2(count) about %.0f (positive: KeyValid alone does not make the key unique)" % (dim * log2(2 * Bx) + logV - (dim / 2) * log2(q)))
gh = sqrt(dim / (2 * pi * e)) * sqrt(q)
print("Gaussian heuristic of the q-ary lattice: %.0f; a second key needs a vector of norm <= %.0f = %.2f GH" % (gh, 2 * Bx, 2 * Bx / gh))

print()
print("== dealer sets and the collusion threshold at this q ==")
# A coalition holds an unreleased key when it has 2f+1 shares or when it
# contains every dealer. The largest coalition that learns nothing is
# therefore min(2f, D - 1) for D dealers, whoever picks the coalition and
# whenever. params.rs refuses D <= f (the f Byzantine seats could be all of
# the dealers) and any D whose threshold is below what the caller asks for.
print("every validator deals (threshold 2f): admitted up to n = %d" % all_deal_ceiling(q))
print("some dealer set of 2f+1 or more fits (threshold 2f): up to n = %d" % full_threshold_ceiling(q))
A_, F_ = all_deal_ceiling(q), full_threshold_ceiling(q)
L_ = max(n_ for n_ in range(4, 6000) if budget((n_ - 1) // 3 + 1, (n_ - 1) // 3) <= carried(q))
for n_ in (16, 100, 1000, 2000, A_, A_ + 1, F_, F_ + 1, L_, L_ + 1):
    f_ = (n_ - 1) // 3
    fits = [d for d in range(f_ + 1, n_ + 1) if budget(d, f_) <= carried(q)]
    if not fits:
        print("n=%-5d f=%-4d no dealer set of more than f seats fits the noise capacity: refused" % (n_, f_))
    else:
        d = max(fits)
        print("n=%-5d f=%-4d largest admitted dealer set %-4d threshold min(2f, D-1) = %-4d of 2f = %d%s" % (
            n_, f_, d, min(2 * f_, d - 1), 2 * f_, "" if d > 2 * f_ else "  (the dealers together hold every key)"))

print()
print("== a random dealer committee against a fixed coalition (f or fewer dealers: refused; up to 2f: lower threshold) ==")
# Kept for the figures the report's earlier sections quote. Nothing in the
# crate samples a committee by default.
def inside(n_, coalition, c_):
    p = 1.0
    for i in range(c_):
        p *= max(coalition - i, 0) / (n_ - i)
    return log2(p) if p > 0 else float('-inf')
for (n_, c_) in [(100, 34), (200, 36), (1000, 36), (2000, 34), (2000, 36)]:
    f_ = (n_ - 1) // 3
    print("n=%d f=%d committee=%d: Pr[all dealers among f fixed seats] = 2^%.1f; among 2f fixed seats = 2^%.1f; "
          "a coalition chosen after the committee is public: certain from %d seats" % (
              n_, f_, c_, inside(n_, f_, c_), inside(n_, 2 * f_, c_), c_))
