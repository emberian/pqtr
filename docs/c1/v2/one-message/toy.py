#!/usr/bin/env python3
"""Toy-size checks for docs/c1/v2/one-message.md.  Run: python3 -I toy.py > toy.out   (standard library)

  1  The exact dependence of monomial extraction: every output has the same coefficient-sum parity, for
     every exponent matrix, and also for Galois automorphisms in place of monomials (Proposition PAR).
  2  The leak it gives: two released pools of one session with challenges of different parity give
     s(1) mod 2 with certainty; independently dealt pools give a fair coin; with the parity-fixed
     challenges of section 7.3 the attacker's statistic is a fair coin again.
  3  Lemma 7 on the sublattice, in one dimension: c y + f with c even, f on 2Z, against D_(2Z, sigma1),
     exactly; and the control in which f is on Z.
  4  The two audited holes of usable.md section 1.4 executed at n = 4, f = 1 over GF(97), and the same
     executions under the repaired rules of section 9.
"""
import math
import random

rnd = random.Random(20261222)


# ----------------------------------------------------------------------------- ring helpers (Z[X]/(X^d+1))
def mono(e, x, d):
    """X^e * x in Z[X]/(X^d + 1)."""
    e %= 2 * d
    out = [0] * d
    for i, c in enumerate(x):
        j = i + e
        sgn = 1
        while j >= d:
            j -= d
            sgn = -sgn
        out[j] += sgn * c
    return out


def galois(g, x, d):
    """x(X^g) for odd g."""
    out = [0] * d
    for i, c in enumerate(x):
        j = (i * g) % (2 * d)
        if j >= d:
            out[j - d] -= c
        else:
            out[j] += c
    return out


def mul(a, b, d):
    out = [0] * d
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                k = i + j
                if k >= d:
                    out[k - d] -= ai * bj
                else:
                    out[k] += ai * bj
    return out


def add(a, b):
    return [x + y for x, y in zip(a, b)]


def gauss(d, s):
    return [round(rnd.gauss(0, s)) for _ in range(d)]


# ============================================================================== 1
print("== 1. Every isometric extraction fixes the coefficient-sum parity ==")
d, k, h = 8, 4, 6
viol = 0
for trial in range(2000):
    xs = [gauss(d, 5) for _ in range(h)]
    use_galois = trial % 2
    outs = []
    for r in range(k):
        acc = [0] * d
        for j in range(h):
            if use_galois:
                acc = add(acc, mono(rnd.randrange(2 * d), galois(2 * rnd.randrange(d) + 1, xs[j], d), d))
            else:
                acc = add(acc, mono(rnd.randrange(2 * d), xs[j], d))
        outs.append(acc)
    par = {sum(o) % 2 for o in outs}
    viol += len(par) != 1
print(f"  {2000} sessions (half with Galois automorphisms composed): sessions with outputs of different parity: {viol}")
print("  (a signed permutation of coefficients never changes the parity of their sum, so o_r(1) = sum_j x_j(1) mod 2)")

# ============================================================================== 2
print()
print("== 2. The leak, and the parity-fixed challenge ==")


def trial_leak(mode):
    d = 8
    s = gauss(d, 2)
    while True:
        c1, c2 = [rnd.randrange(-4, 5) for _ in range(d)], [rnd.randrange(-4, 5) for _ in range(d)]
        if mode == "fixed":
            # section 7.3: c0 is moved by one unit in its constant coefficient when its sum is odd
            for c in (c1, c2):
                if sum(c) % 2:
                    c[0] += 1
            break
        if (sum(c1) - sum(c2)) % 2:
            break
    if mode == "independent":
        o1 = add(gauss(d, 50), gauss(d, 50))
        o2 = add(gauss(d, 50), gauss(d, 50))
    else:
        xs = [gauss(d, 50) for _ in range(3)]
        o1 = [0] * d
        o2 = [0] * d
        for x in xs:
            o1 = add(o1, mono(rnd.randrange(16), x, d))
            o2 = add(o2, mono(rnd.randrange(16), x, d))
    z1, z2 = add(o1, mul(s, c1, d)), add(o2, mul(s, c2, d))
    guess = (sum(z1) - sum(z2)) % 2            # = s(1)(c1(1) - c2(1)) mod 2 = s(1) mod 2 when the difference is odd
    return guess == sum(s) % 2


for mode in ("monomial", "independent", "fixed"):
    n = 4000
    ok = sum(trial_leak(mode) for _ in range(n))
    print(f"  {mode:11s}: the attacker's guess of s(1) mod 2 is right in {ok} of {n} runs ({ok / n:.3f})")

# ============================================================================== 3
print()
print("== 3. Lemma 7 on the sublattice 2Z, one dimension, exactly ==")


def dg(lat_step, sigma, R, offset=0):
    """pmf of D_(lat_step Z + offset, sigma) on [-R, R]."""
    xs = [x for x in range(-R, R + 1) if (x - offset) % lat_step == 0]
    w = [math.exp(-x * x / (2 * sigma * sigma)) for x in xs]
    t = sum(w)
    return {x: wi / t for x, wi in zip(xs, w)}


for (c, sy, s1, fstep) in ((2, 3.0, 20.0, 2), (4, 2.5, 30.0, 2), (2, 3.0, 20.0, 1)):
    sf = math.sqrt(s1 * s1 - c * c * sy * sy)
    R = int(12 * s1)
    py = dg(1, sy, int(12 * sy) + 1)
    pf = dg(fstep, sf, R)
    out = {}
    for y, a in py.items():
        for f, b in pf.items():
            v = c * y + f
            out[v] = out.get(v, 0.0) + a * b
    target = dg(2, s1, R + c * len(py))
    keys = set(out) | set(target)
    tv = 0.5 * sum(abs(out.get(v, 0.0) - target.get(v, 0.0)) for v in keys)
    lab = "f on 2Z" if fstep == 2 else "f on Z (control: the output leaves 2Z)"
    print(f"  c = {c}, sigma_y = {sy}, sigma_1 = {s1}, {lab}: statistical distance from D_(2Z, sigma_1) = {tv:.2e}")

# ============================================================================== 4
print()
print("== 4. The claimant holes at n = 4, f = 1 (GF(97), degree-1 sharings) ==")
P = 97
ALPHA = [1, 2, 3, 4]


def share(secret):
    a1 = rnd.randrange(P)
    return [(secret + a1 * x) % P for x in ALPHA]


def interp0(points):
    tot = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = num * (-xj) % P
                den = den * (xi - xj) % P
        tot = (tot + yi * num * pow(den, P - 2, P)) % P
    return tot


def decode_public(rows, need):
    """Anyone's combine: a degree-1 polynomial agreeing with >= need rows, else None."""
    pts = list(rows.items())
    for a in range(len(pts)):
        for b in range(a + 1, len(pts)):
            (xa, ya), (xb, yb) = pts[a], pts[b]
            slope = (yb - ya) * pow(xb - xa, P - 2, P) % P
            c0 = (ya - slope * xa) % P
            agree = sum(1 for x, y in pts if (c0 + slope * x) % P == y)
            if agree >= need:
                return c0
    return None


def run(rules, scenario):
    """One claim by a corrupt claimant R with corrupt seat 4. Returns what the board records and what R holds."""
    z1 = rnd.randrange(P)                         # the key part of the incarnation's identity
    Z = share(z1)
    E0 = rnd.randrange(P)
    E = share(E0)
    honest = [0, 1, 2]
    corrupt = 3
    board = dict(incarnation=0, pools_used=0, completed=False, voided=False)
    if rules == "repaired":
        board["incarnation"] = 1                  # approval advances k
    for attempt in range(3):                      # K = 3 attempts
        bad_seats = {2} if scenario == "extract" else set(honest)
        # the pre-assignment window: a seat with a bad pad envelope reveals its one-time key (PadFault)
        if rules == "repaired" and bad_seats:
            board["voided"] = True
            break
        board["pools_used"] += 1                  # assignment of a pool and a budget number u
        rows = {}
        for i in honest:
            if i not in bad_seats:
                rows[ALPHA[i]] = (Z[i] + E[i]) % P   # PadRelMsg
        # the corrupt seat withholds its row
        if decode_public(rows, need=3) is not None:
            board["completed"] = True
            if rules == "as-written":
                board["incarnation"] = 1
            break
    # what R can compute: it holds every honest padded row that was sent, and E(0)
    held = None
    if len(rows if not board["voided"] else {}) >= 2:
        pts = list(rows.items())[:2]
        held = (interp0(pts) - E0) % P
    return board, held == z1


for rules in ("as-written", "repaired"):
    for scenario in ("extract", "burn"):
        board, has_key = run(rules, scenario)
        print(f"  {rules:10s} {scenario:7s}: board incarnation {board['incarnation']}, pools assigned {board['pools_used']}, "
              f"completed {board['completed']}, voided before assignment {board['voided']}; R holds the key: {has_key}")
print("  'extract' = finding 5: valid pads to two honest seats, a bad one to the third, the corrupt seat withholds.")
print("  'burn'    = finding 6: garbage pads to every seat, no corrupt seat needed.")
print("  As written: R decrypts with the key of incarnation 0 while the board still lists 0 as unclaimed (the next")
print("  approved claimant of incarnation 0 receives a key R already has), and each garbage claim burns K = 3 pools.")
