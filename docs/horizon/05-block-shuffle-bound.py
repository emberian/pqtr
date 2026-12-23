#!/usr/bin/env python3
"""Layer counts for the block shuffle (05-block-shuffle.md, Theorem B2).

A block layer partitions the M positions into m = M/B blocks of B and applies
to each block an independent uniform secret permutation of S_B.  With the
partition conjugated by a uniform public permutation, Theorem 1 of the proof
manuscript (research/pq-shuffle/PROOF.md) gives one factor per layer and shape:

    c_B(lam) = K_{lam,(B^m)} / f_lam        (Kostka number over dimension).

Schedules:
  U_B  R uniform block layers;
  P_B  one relabelled radix pass (D layers, digit sizes B_1..B_D with product M)
       and R' uniform block layers of size B.

Shapes with j = M - lam_1 <= 2 are exact (Lemma B2).  Shapes with j >= 3 are
grouped by a = lam_1 and a bucket of b = lam_2; for each group the script takes
log2 of an upper bound on the mass sum f^2 (Lemma 8 of the manuscript) and the
best of these upper bounds on c_B (bits = -log2):

  F  first row:    c <= min(T_B(m-1,j), HC_b(j)) / N(M,j,b)           (Lemma B3)
  C  hook content: c <= prod_{u in shape}(m + content(u)) / M!         (Lemma B4)
  Q  sequential:   c <= prod_{n'} h_B(a,b,..,b,s) / (n')_B             (Lemma B5)
  S  the manuscript's sequential bound for B = 2, valid for every even B
     because K_{lam,(B^m)} <= K_{lam,(2^(M/2))}                       (Lemma B6)

and the interpolation with the counting bound c <= X/f^2, X = M!/(B!)^m:
  a group contributes at most min(mass * Phi^R, p(j) * X * Phi^(R-1))  (Lemma B7).

Q is evaluated only for groups whose mass/bits under F, C, S exceeds seq_from
(it costs the most time and can only matter there); this makes the bound no
less valid, since every candidate is an upper bound.

All arithmetic is float log2 through lgamma, as in the manuscript's bound.py.
With B = 2 and paper=True the script uses the manuscript's bounds only and
reproduces its counts (61, 83, 147 at M = 4096).

Run: python3 -I 05-block-shuffle-bound.py > 05-block-shuffle-bound.out            (M = 4096)
     python3 -I 05-block-shuffle-bound.py more > 05-block-shuffle-bound-more.out  (which bounds matter; other M)
"""

import math
import sys
from math import lgamma

import numpy as np

LN2 = math.log(2)
_TABLE = np.array([lgamma(k + 1) / LN2 for k in range((1 << 15) + 2)])


def lgfact(k):
    return _TABLE[np.asarray(k, dtype=np.int64)]


def lgcomb(n, k):
    n, k = np.asarray(n, dtype=np.int64), np.asarray(k, dtype=np.int64)
    ok = (k >= 0) & (k <= n)
    kk, nk = np.clip(k, 0, None), np.clip(n - k, 0, None)
    return np.where(ok, lgfact(np.clip(n, 0, None)) - lgfact(kk) - lgfact(nk), -np.inf)


def lgsum(v):
    v = np.asarray(v, float)
    top = v.max()
    if not np.isfinite(top):
        return float(top)
    return float(top + np.log2(np.exp2(v - top).sum()))


def lg_capped(mm, B, top):
    """log2 of the coefficients of x^0..x^top in (1 + x + ... + x^B)^mm."""
    t = np.full(top + 1, -np.inf)
    t[0] = 0.0
    for _ in range(mm):
        acc = t.copy()
        for i in range(1, B + 1):
            acc[i:] = np.logaddexp2(acc[i:], t[:-i])
        t = acc
    return t


def lg_ballot_sets(M, j, b):
    """log2 N(M, j, b): j-subsets of [M] whose c-th smallest element is >= 2c, c = 1..b."""
    a = M - j
    if b > a:
        return -math.inf
    k = np.arange(b, a + 1)
    ball = lgcomb(k + b - 1, b - 1) + np.log2(k - b + 2) - np.log2(k + 1)
    return lgsum(ball + lgcomb(M - k - b, a - k))


def seq_bits(M, a, b):
    """Bits of the manuscript's Lemma 5 (B = 2) for lam_1 <= a, lam_2 <= b."""
    m = np.arange(M, a, -2, dtype=float)
    if len(m) == 0:
        return 0.0
    rest = m - a
    q = np.floor(rest / b)
    rem = rest - q * b
    cont = a * (a - 1) / 2 + q * b * (b - 1) / 2 - b * q * (q + 1) / 2 + rem * (rem - 1) / 2 - (q + 1) * rem
    rho = cont / (m * (m - 1) / 2)
    return float(-np.log2(np.clip((1 + rho) / 2, 1e-300, 1)).sum())


def seq_bits_general(M, B, a, b):
    """Bits of Lemma B5 for lam_1 <= a and lam_i <= b (i >= 2), blocks of B:
    product over n' = M, M-B, ... > a of min(1, h_B(a, b, ..., b, s) / (n')_B),
    h_B the complete homogeneous symmetric polynomial of degree B in the row lengths."""
    n = np.arange(M, a, -B, dtype=np.int64)
    if len(n) == 0:
        return 0.0
    rest = n - a
    q = rest // b
    s = rest - q * b
    nf = n.astype(float)
    la, lb = math.log2(a) - np.log2(nf), math.log2(b) - np.log2(nf)
    with np.errstate(divide="ignore"):
        ls = np.where(s > 0, np.log2(np.maximum(s, 1)) - np.log2(nf), -np.inf)
    # h_B(a, b^q, s) / n'^B = sum over i + k + l = B of a^i * C(q+k-1, k) b^k * s^l, each over n'.
    # First the two-variable part g[d] = sum_{k+l=d} C(q+k-1,k) b^k s^l, then convolve with powers of a.
    kk = np.arange(B + 1)[:, None]                                   # (B+1, 1)
    with np.errstate(invalid="ignore"):
        mono = np.where(kk == 0, 0.0, np.where(q[None, :] >= 1, lgcomb(q[None, :] + kk - 1, kk), -np.inf))
        bk = mono + kk * lb[None, :]                                 # log2 of C(q+k-1,k) (b/n')^k
        sl = np.where(kk == 0, 0.0, kk * ls[None, :])                # log2 of (s/n')^l
    g = np.full((B + 1, len(n)), -np.inf)
    for d in range(B + 1):
        for k in range(d + 1):
            g[d] = np.logaddexp2(g[d], bk[k] + sl[d - k])
    acc = np.full(len(n), -np.inf)
    for i in range(B + 1):
        acc = np.logaddexp2(acc, i * la + g[B - i])
    fall = sum(np.log2(1 - t / nf) for t in range(B))                # (n')_B / n'^B
    bits = -(acc - fall)
    return float(np.clip(bits, 0, None).sum())


def lg_rising(x, k):
    """log2 of x (x+1) ... (x+k-1) for integer x >= 1; -inf if x <= 0 and k > 0."""
    if k == 0:
        return 0.0
    if x <= 0:
        return -math.inf
    return (lgamma(x + k) - lgamma(x)) / LN2


def lg_hook_content(first, b, rest, base):
    """log2 prod over the cells u of the shape (first, b, ..., b, s) of (base + content(u)),
    where the rows after the first hold `rest` cells; first = 0 means the shape (b, ..., b, s).
    -inf if a factor is <= 0 (the shape has more rows than letters)."""
    total = 0.0
    row = 0
    if first:
        total += lg_rising(base, first)
        row = 1
    q, s = divmod(rest, b) if rest else (0, 0)
    if q:
        r = np.arange(row, row + q)
        x = base - r
        if x.min() <= 0:
            return -math.inf
        total += float(sum((lgamma(v + b) - lgamma(v)) / LN2 for v in x))
    if s:
        total += lg_rising(base - row - q, s)
    return total


def b_grid(top, ratio=1.08):
    g, x = [], 1.0
    while x < top:
        if not g or int(x) > g[-1]:
            g.append(int(x))
        x *= ratio
    return g + [top]


def lg_partitions_upper(j):
    """log2 of exp(pi sqrt(2j/3)) >= p(j)."""
    return math.pi * math.sqrt(2 * j / 3) / LN2


class Instance:
    def __init__(self, M, B, paper=False, ratio=1.08, use=("F", "C", "S", "Q", "A"), seq_from=None):
        assert M % B == 0 and B >= 2
        self.M, self.B, self.m = M, B, M // B
        m = self.m
        self.lgMfact = float(lgfact(M))
        self.lgX = self.lgMfact - m * float(lgfact(B))          # M!/(B!)^m
        self.use = use
        # Q is tried where F, C, S leave mass/bits above this; default: 0.55 of what the pair term needs
        self.seq_from = seq_from if seq_from is not None else max(3.0, 0.55 * pair_floor(M, B, 40))
        self.paper = paper
        if paper:
            assert B == 2
            capped = lg_capped(m, 2, M)                           # the manuscript's T(n, j)
        else:
            capped = lg_capped(m - 1, B, M) if m > 1 else None
        self.groups = []            # (lg mass, bits, lg count of shapes, label)
        self.by_a = {}
        even = (B % 2 == 0)
        for a in range(1, M - 2):                                  # j >= 3
            j = M - a
            mass_a = min(self.lgMfact, float(2 * lgcomb(M, a) + lgfact(j)))
            lgp = lg_partitions_upper(j)
            if paper and a >= M // 2:
                fb = float(np.log2(1 - j / (a + 1)) + lgcomb(M, j)) - capped[j]
                sb = seq_bits(M, a, a)
                bits, tag = (fb, "F") if fb >= sb else (sb, "S")
                self.groups.append((mass_a, bits, lgp, f"lam_1={a}, {tag}"))
                self.by_a[a] = (mass_a, bits, tag)
                continue
            lo, worst = 0, None
            for hi in b_grid(min(a, j), ratio):
                cut = lo + 1
                mass = mass_a + min(0.0, float(lgcomb(j, cut) - lgfact(cut)))
                cands = {}
                if "F" in self.use or paper:
                    num = capped[j] if capped is not None else -math.inf
                    if not paper:
                        num = min(num, lg_hook_content(0, hi, j, m - 1) - float(lgfact(j)))
                    cands["F"] = lg_ballot_sets(M, j, hi) - num
                if "C" in self.use and not paper:
                    cands["C"] = self.lgMfact - lg_hook_content(a, hi, j, m)
                if ("S" in self.use and even) or paper:
                    cands["S"] = seq_bits(M, a, hi)
                if "Q" in self.use and not paper and B > 2:
                    best = max(cands.values())
                    if best <= 0 or mass / best > self.seq_from:
                        cands["Q"] = seq_bits_general(M, B, a, hi)
                tag = max(cands, key=cands.get)
                bits = cands[tag]
                self.groups.append((mass, bits, lgp, f"lam_1={a}, lam_2 in [{cut},{hi}], {tag}"))
                if bits > 0 and (worst is None or mass / bits > worst[0] / worst[1]):
                    worst = (mass, bits, tag + f", lam_2<={hi}")
                lo = hi
            self.by_a[a] = worst
        self.mass = np.array([g[0] for g in self.groups])
        self.bits = np.array([g[1] for g in self.groups])
        self.lgp = np.array([g[2] for g in self.groups])
        # exact values at j = 1, 2 (Lemma B2)
        self.f1, self.c1 = M - 1, (m - 1) / (M - 1)
        self.f2, self.c2 = M * (M - 3) // 2, m * (m - 1) / (M * (M - 3))
        self.f11, self.c11 = (M - 1) * (M - 2) // 2, (m - 1) * (m - 2) / ((M - 1) * (M - 2))

    def tail(self, r):
        """log2 of the bound on the sum over j >= 3 of f^2 c^r, and the binding group."""
        with np.errstate(invalid="ignore"):
            plain = self.mass - r * self.bits
            if "A" in self.use and not self.paper:
                inter = self.lgp + self.lgX - (r - 1) * self.bits
                terms = np.minimum(plain, inter)
            else:
                terms = plain
        terms = np.where(np.isnan(terms), -np.inf, terms)
        i = int(terms.argmax())
        return lgsum(terms), self.groups[i][3]

    def chi2_U(self, R):
        l2 = math.log2
        parts = {"j=1": 2 * l2(self.f1) + R * l2(self.c1) if self.c1 > 0 else -math.inf,
                 "j=2": lgsum([2 * l2(self.f2) + R * l2(self.c2),
                               (2 * l2(self.f11) + R * l2(self.c11)) if self.c11 > 0 else -math.inf])}
        t, lab = self.tail(R)
        parts[f"j>=3 ({lab})"] = t
        return parts

    def chi2_P(self, Rp, D):
        """One relabelled radix pass of D layers, then Rp uniform block layers."""
        l2 = math.log2
        parts = {"j=2": l2((self.M - 3) * (D - 1) / 2) + Rp * l2(self.c2) if D > 1 else -math.inf}
        t, lab = self.tail(Rp + 1)
        parts[f"j>=3 ({lab})"] = t
        return parts


def total(parts):
    return lgsum(list(parts.values()))


def least(fn, lam, start=1):
    R = start
    while (total(fn(R)) - 2) / 2 > -lam:
        R += 1
        if R > 2000:
            return None, None
    return R, fn(R)


def radix_pass(M, B):
    """Digit sizes of a pass with blocks of at most B: as many digits of B as divide M, then the rest."""
    digits, rest = [], M
    while rest % B == 0 and rest > 1:
        digits.append(B)
        rest //= B
    if rest > 1:
        digits.append(rest)
    return digits


def report(M, Bs, lams, paper_check=True):
    lgMf = float(lgfact(M))
    print(f"M = {M}: log2 M! = {lgMf:.0f}")
    if paper_check:
        inst = Instance(M, 2, paper=True)
        got = []
        for lam in lams:
            Rp, _ = least(lambda r: inst.chi2_P(r, M.bit_length() - 1), lam)
            R, _ = least(inst.chi2_U, lam)
            got.append(f"lambda={lam}: P {M.bit_length() - 1}+{Rp}={M.bit_length() - 1 + Rp}, U {R}")
        print("  B = 2 with the manuscript's bounds only (regression): " + "; ".join(got))
    for B in Bs:
        if M % B:
            continue
        inst = Instance(M, B)
        m = M // B
        digits = radix_pass(M, B)
        D = len(digits)
        ent = lgMf / (m * float(lgfact(B)))
        print(f"  B = {B}: m = {m} blocks; exact factors c1 = 2^{math.log2(inst.c1):.3f}, "
              f"c2 = 2^{math.log2(inst.c2):.3f}, c11 = 2^{math.log2(inst.c11):.3f}; "
              f"entropy floor {ent:.2f} layers; pass digits {digits}")
        hard = max(((a, v) for a, v in inst.by_a.items() if v), key=lambda kv: kv[1][0] / kv[1][1])
        a, (mass, bits, tag) = hard
        print(f"    j >= 3 group with the largest mass/bits: lam_1 = {a} ({tag}), "
              f"mass 2^{mass:.0f}, c <= 2^-{bits:.0f}, ratio {mass / bits:.2f}")
        for lam in lams:
            R, parts = least(inst.chi2_U, lam)
            Rp, parts_p = least(lambda r: inst.chi2_P(r, D), lam)
            print(f"    lambda = {lam}: P_B = {D} + {Rp} = {D + Rp} layers "
                  f"[binding: {max(parts_p, key=parts_p.get)}; "
                  + "; ".join(f"{k.split(' ')[0]}: {v:.1f}" for k, v in parts_p.items()) + "]"
                  f"   U_B = {R} layers [binding: {max(parts, key=parts.get).split(' ')[0]}]")
        sys.stdout.flush()
    print()


def pair_floor(M, B, lam):
    m = M // B
    D = len(radix_pass(M, B))
    c2 = m * (m - 1) / (M * (M - 3))
    need = (2 * lam - 2) + math.log2((M - 3) * (D - 1) / 2)
    return math.ceil(need / -math.log2(c2))


def ablation(M, B, lam):
    print(f"Which bounds matter, M = {M}, B = {B}, lambda = {lam} (schedule P_B, layers after the pass; "
          "the pair term alone needs " + str(pair_floor(M, B, lam)) + "):")
    D = len(radix_pass(M, B))
    for use in (("F", "C"), ("F", "C", "S"), ("F", "C", "S", "A"), ("F", "C", "S", "Q")):
        inst = Instance(M, B, use=use)
        Rp, parts = least(lambda r: inst.chi2_P(r, D), lam)
        print(f"  {'+'.join(use):<8} R' = {Rp}; binding {max(parts, key=parts.get) if parts else '-'}")
    print()


def main():
    part = sys.argv[1] if len(sys.argv) > 1 else "main"
    print("Least layers with E TV <= 2^-lambda for block layers of size B (05-block-shuffle.md, Theorem B2).")
    print("chi2 = E_tau M! ||P_tau - U||^2; TV <= sqrt(chi2)/2. Float log2 arithmetic.")
    print()
    if part == "main":
        report(4096, (2, 4, 8, 16, 32, 64), (40, 64, 128))
    elif part == "more":
        ablation(4096, 4, 40)
        report(1024, (2, 4, 8, 16, 32), (40, 64, 128))
        report(16384, (16,), (40, 64), paper_check=False)
    else:
        raise SystemExit("usage: 05-block-shuffle-bound.py [main|more]")


if __name__ == "__main__":
    main()
