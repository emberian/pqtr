#!/usr/bin/env python3
"""Parameter derivation for pqtr-tske. Run: python3 -I params.py > params.out

The derivation is by hand formula. The hand hardness numbers are primal-uSVP
Core-SVP under the GSA ("2016 estimate"), which has no dual attack, and the
dual-hybrid attack is the cheaper one on these instances. The last column of
the Core-SVP section therefore comes from malb/lattice-estimator on SageMath:

    python3 -I params.py --estimator-spec > ../../../docs/c1/scripts/rerun/specs/tske_crate.json
    sage -python ../../../docs/c1/scripts/rerun/est.py <that spec> <ESTIMATOR_OUT below> <estimator checkout>

This script reads the raw output and prints "not run" for any instance whose
tag (which carries q and the widths) is not in it.
"""
import json, os, sys
from math import sqrt, log, log2, pi, e, exp, lgamma, comb, ceil

ESTIMATOR_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "..", "..", "docs", "c1", "scripts", "rerun", "out", "tske_crate.jsonl")
SPEC_ONLY = "--estimator-spec" in sys.argv[1:]
if SPEC_ONLY:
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

def binom_lower_tail_log2(nrows, k):
    # log2 Pr[Bin(nrows, 1/2) < k]
    s = sum(comb(nrows, i) for i in range(k))
    return log2(s) - nrows if s else float('-inf')

print("== sanity: Kyber-768 (published primal Core-SVP block size about 625) ==")
b = usvp_beta(768, 768, 3329, 1.0, 1.0)
print("usvp beta =", b, "bits classical/quantum = %.0f / %.0f" % bits(b))

print()
print("== shortness proof (random projection, ENP24 Lemma 2 constants) ==")
ROWS = 256
print("log2 Pr[Bin(256,1/2) < 26] = %.1f" % binom_lower_tail_log2(256, 26))
K = 4
m = 2 * K * N                # coordinates of one dealer contribution (s, e)
sigma_d = 1.0                # CBD_2
# sigma_y / sigma_d. A wider mask leaks less of (s_i, e_i) through the hint
# v = R x + y but lengthens the proven bound beta_d, hence q. 32 (each hint
# halves the variance along its row) left the key under the isotropic hint
# bound at 127.2 Core-SVP bits once dual-hybrid is counted; at 32.9, the most
# the old q = 638977 carries, it is 127.7. 40 with the next q gives 129.9.
lam = 40.0
c_acc = 1.2                  # honest acceptance slack on E||v||^2
Ev2 = ROWS * (m * sigma_d ** 2 / 2 + (lam * sigma_d) ** 2)
Bv = sqrt(c_acc * Ev2)       # accept iff ||v||_2 <= Bv
beta_d = 2 * Bv / sqrt(26)   # proven bound on ||(s_i, e_i)||_2
hon = sigma_d * sqrt(m)
print("m = %d, sigma_d = %.2f, sigma_y = %.1f, E||v||^2 = %.0f" % (m, sigma_d, lam * sigma_d, Ev2))
print("accept bound B_v = %.1f (B_v^2 = %.0f)" % (Bv, Bv * Bv))
print("proven bound beta_d = 2 B_v / sqrt(26) = %.1f; honest norm %.1f; slack gamma = %.2f" % (beta_d, hon, beta_d / hon))
# honest rejection probability, chi-square with ROWS dof, normal approximation
z = (c_acc - 1) / sqrt(2 / ROWS)
print("honest dealer resample probability about Q(%.2f) = %.3f" % (z, 0.5 * (1 - __import__('math').erf(z / sqrt(2)))))
print("ENP24 Lemma 2 stated range needs q >= 41*m*beta_d = %.0f (2^%.1f); see report for the gap" % (41 * m * beta_d, log2(41 * m * beta_d)))
s1 = (sqrt(ROWS) + sqrt(m)) ** 2 / 2
ISO = (1 + s1 / lam ** 2) ** -0.5
print("hint leakage: s1(R^T R) about %.0f; isotropic width factor (1 + s1/lam^2)^-1/2 = %.4f" % (s1, ISO))
post = 1 / (1 + (m / 2) / lam ** 2)   # posterior variance factor along one row direction
VOL = post ** (ROWS / (2 * m))
print("volume heuristic: %d of %d directions shrink by sqrt(%.3f); geometric-mean width factor %.4f" % (ROWS, m, post, VOL))

print()
print("== inflation bound and modulus ==")
TAU = tau(128)
print("tau(2^-128) = %.2f" % TAU)
sigma_r = 1.0
dv = 5
def need_q(honest, bad):
    Bx = 1.2 * sqrt(honest * m) * sigma_d + bad * beta_d
    q = TAU * sigma_r * sqrt(Bx * Bx + 1) / (0.25 - 2.0 ** -(dv + 1))
    return Bx, q
for (label, honest, bad) in [("n=16 all deal (f=5)", 11, 5), ("n=100 all deal (f=33)", 67, 33),
                             ("committee of 34, 33 bad", 1, 33),
                             ("n=2000 all deal (f=666)", 1334, 666), ("committee of 81, 80 bad", 1, 80)]:
    Bx, q = need_q(honest, bad)
    print("%-28s B_x = %8.0f   q > %9.0f (2^%.2f)" % (label, Bx, q, log2(q)))

# 512 | q - 1 for the ring transform; 2^14 | q - 1 for share domains of up to
# 2^14 seats (params.rs admits rosters that large).
Bx, qmin = need_q(67, 33)
STEP = 1 << 14
q = (int(qmin) // STEP + 1) * STEP + 1
while not is_prime(q):
    q += STEP
print("chosen q = %d (2^%.3f), q-1 = 2^%d * %d" % (q, log2(q), (q - 1 & -(q - 1)).bit_length() - 1, (q - 1) // (q - 1 & -(q - 1))))
cap = (0.25 - 2.0 ** -(dv + 1)) * q / (TAU * sigma_r)
print("noise capacity of q: B_x <= %.0f; corrupt dealers supported with 1 honest: %d, with 67 honest: %d" % (
    cap, int((cap - 1.2 * sqrt(m)) / beta_d), int((cap - 1.2 * sqrt(67 * m)) / beta_d)))
print("params.rs: Q = %d, ETA_Y = %d, BV2 = %d (floor), BETA_D = %.1f (rounded up), NOISE_CAP = %d (floor)" % (
    q, round(2 * (lam * sigma_d) ** 2), int(Bv * Bv), ceil(10 * beta_d) / 10, int(cap)))

def lwe(tag, n, mm, dist, rough_only=False):
    inst = {"tag": tag, "kind": "lwe", "n": n, "q": q, "m": mm, "Xs": dist, "Xe": dist}
    if rough_only:
        inst["attacks"] = ["rough_usvp", "rough_dual_hybrid"]
    return inst

def instances(k):
    n = k * N
    head = "tske k=%d q=%d " % (k, q)
    return [
        lwe(head + "ct (n=%d, m=%d, CBD2)" % (n, (k + 1) * N), n, (k + 1) * N, ["CBD", 2], k != K),
        lwe(head + "key, one honest dealer (n=m=%d, CBD2)" % n, n, n, ["CBD", 2], k != K),
        lwe(head + "key, hint volume heuristic sigma=%.4f" % VOL, n, n, ["D", round(VOL, 4)], k != K),
        lwe(head + "key, hint isotropic sigma=%.4f" % ISO, n, n, ["D", round(ISO, 4)], k != K),
    ]

# The released key is unique only computationally: a second key gives a vector
# of norm at most 2 B_x in the q-ary lattice {(ds, de): A ds + de = 0}.
UNIQUE = {"tag": "tske k=%d q=%d key uniqueness, SIS (n=%d, m=%d, norm 2*B_x=%d)" % (K, q, K * N, m, round(2 * Bx)),
          "kind": "sis", "n": K * N, "q": q, "m": m, "length_bound": round(2 * Bx), "norm": 2}

if SPEC_ONLY:
    sys.stdout = sys.__stdout__
    json.dump(instances(4) + [UNIQUE] + instances(5), sys.stdout, indent=1)
    print()
    sys.exit(0)

def estimator_rows():
    rows = {}
    if os.path.exists(ESTIMATOR_OUT):
        for line in open(ESTIMATOR_OUT):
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
    parts = []
    for name, label in (("rough_usvp", "usvp"), ("rough_dual_hybrid", "dual-hybrid"), ("rough_lattice", "lattice")):
        if name in a:
            parts.append("%s %s" % (label, "%.1f" % val(name) if val(name) is not None else "none found"))
    out = "Core-SVP " + " / ".join(parts)
    finite = {k: val(k) for k in MATZOV if val(k) is not None}
    if finite:
        best = min(finite, key=finite.get)
        out += "; MATZOV min %.1f (%s, of %d attacks that returned)" % (
            finite[best], best, sum(k in a and "error" not in a[k] for k in MATZOV))
    return out

print()
print("== Core-SVP for the chosen q: hand formula (primal uSVP only), then the lattice estimator ==")
rows = estimator_rows()
print("estimator output: %s" % ("docs/c1/scripts/rerun/out/tske_crate.jsonl" if rows else "not found"))
worst = None
for k in (4, 5):
    n = k * N
    hand = [usvp_beta(n, (k + 1) * N, q, sigma_r, sigma_r), usvp_beta(n, n, q, 1.0, 1.0),
            usvp_beta(n, n, q, VOL, VOL), usvp_beta(n, n, q, ISO, ISO)]
    print("k=%d:" % k)
    for inst, beta in zip(instances(k), hand):
        est = estimated(rows, inst["tag"])
        print("  %-52s hand beta=%d (%.0f/%.0f) | %s" % (inst["tag"].split("q=%d " % q)[1], beta, *bits(beta), est))
        dh = rows.get(inst["tag"], {}).get("rough_dual_hybrid", {}).get("log2_rop")
        us = rows.get(inst["tag"], {}).get("rough_usvp", {}).get("log2_rop")
        if k == K and dh is not None and us is not None:
            worst = min(x for x in (worst, dh, us) if x is not None)
    logq = ceil(log2(q))
    print("     share = %d B, ciphertext KEM part = %d B (u at %d bits, v at %d bits)" % (
        k * N * logq // 8, (k * N * logq + N * dv) // 8, logq, dv))
print("k=%d, lowest Core-SVP over the four instances, estimator: %s" % (K, "%.1f" % worst if worst is not None else "not run"))
print("  %s | %s" % (UNIQUE["tag"].split("q=%d " % q)[1], estimated(rows, UNIQUE["tag"])))

print()
print("== KeyValid uniqueness: expected number of (ds, de) of norm <= 2 B_x with A ds + de = 0 ==")
Bx, _ = need_q(67, 33)
dim = m
logV = (dim / 2) * log2(pi) - lgamma(dim / 2 + 1) / log(2)
print("log2(count) about %.0f (positive: KeyValid alone does not make the key unique)" % (dim * log2(2 * Bx) + logV - (dim / 2) * log2(q)))
gh = sqrt(dim / (2 * pi * e)) * sqrt(q)
print("Gaussian heuristic of the q-ary lattice: %.0f; a second key needs a vector of norm <= %.0f = %.2f GH" % (gh, 2 * Bx, 2 * Bx / gh))

print()
print("== dealer sampling ==")
for (n_, f_, c_) in [(100, 33, 34), (2000, 666, 34), (2000, 666, 81)]:
    p = 1.0
    for i in range(c_):
        p *= max(f_ - i, 0) / (n_ - i)
    print("n=%d f=%d committee=%d: Pr[no honest dealer] = 2^%.1f" % (n_, f_, c_, log2(p) if p > 0 else float('-inf')))
print("sign trick: tau*sqrt(c) beats c only when c > tau^2; tau(2^-40 one-shot) = %.1f -> c > %.0f; tau(2^-128) = %.1f -> c > %.0f" % (
    sqrt(2 * log(2) * 41), 2 * log(2) * 41, sqrt(2 * log(2) * 129), 2 * log(2) * 129))
