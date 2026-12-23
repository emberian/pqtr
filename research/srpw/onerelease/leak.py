"""What one release of a slot pair gives away under the sum-of-3-ternaries mask,
computed on the reference model.

The scheme as coded (src/lib.rs, reference.py): per slot a member registers
  a = A^T x + x',  b = A^T y + y'      (x, x' sum of 3 independent ternaries;
                                        y, y' ternary; rank K, ring Z_q[X]/(X^256 + 1))
and for a block hash id with challenge c = +-X^s (src/index.rs) releases
  z = x + c*y.
Every verifier computes z' = u - A^T z (u = a + c*b) and accepts if |z|, |z'| <= 4,
so z' = x' + c*y' is public too. The sibling block of the same slot has challenge
c* != c at that member, and its key is
  z* = x + c*y = z + (c* - c)*y,
so the sibling's secrecy at that member is the secrecy of y (equivalently of the
sample b) given z and z'.

With a sum-of-3-ternaries mask x in {-3..3} (probs 1, 3, 6, 7, 6, 3, 1 over 27)
and uniform ternary y in {-1, 0, 1}:
  * |z| = 4 occurs with probability 2/81 = 2.47 % -> y known exactly (about 31.6
    of 1,280 coefficients at rank 5, down from 2/9 = 22.22 % = 284.4);
  * |z| = 3 occurs with probability 8/81 = 9.88 % -> y in a 2-value set (posterior 3:1);
  * |z| <= 2 occurs with probability 71/81 = 87.65 % -> y has full 3-value support {-1, 0, 1}.
Post-release conditional entropy is 1.3655 bits/coeff (out of log2(3) = 1.5850),
posterior std on unknown coordinates is 0.7160, and rank-5 post-1-release Core-SVP
is 125.3 bits at N = 128 (25-bit q) and 119.1 bits at N = 512 (26-bit q).

This script samples members exactly as reference.py and the crate do (same SHAKE
streams, same matrix expansion, same Reed-Solomon challenge), checks byte-for-byte
equality with reference.py, plays the adversary that holds the public directory and
one release per pair, checks every posterior support and exact equation against the
true secrets, and computes primal uSVP Core-SVP bits.

  python3 -I onerelease/leak.py            (from research/srpw; numpy)
"""
import hashlib
import math
import struct
import sys
from pathlib import Path

import numpy as np

here = Path(__file__).resolve().parent
srpw = here.parent
sys.path[:0] = [str(srpw.parent / "ef-beyond")]
import rpw

D = 256
MASK_LAW = {-3: 1 / 27, -2: 3 / 27, -1: 6 / 27, 0: 7 / 27, 1: 6 / 27, 2: 3 / 27, 3: 1 / 27}


def setup(n, k, bits, du, seed=bytes([2]) * 32):
    """Setup::with_rank: q, domain and matrix, as src/lib.rs and reference.py derive them."""
    q = {24: 16760833, 25: 33550337, 26: 67104769, 27: 134176769}[bits]
    domain = hashlib.shake_256(b"srpw/1/setup" + seed + struct.pack("<IBBB", n, k, bits, du)).digest(32)
    data = hashlib.shake_256(b"srpw/1/matrix" + domain).digest(8 * k * k * D)
    a = np.frombuffer(data, dtype="<u4").astype(np.int64) >> (32 - bits)
    A = a[a < q][: k * k * D].reshape(k, k, D)
    rpw.K, rpw.Q = k, q
    return q, domain, A


def gf512_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x200:
            a ^= 0x211
    return r


def challenge(i, ident):
    """src/index.rs for n <= 512: (shift, sign) and c as a polynomial."""
    bits = int.from_bytes(ident, "little")
    msg = [(bits >> (9 * s)) & 511 for s in range(29)]
    y = 0
    for coeff in reversed(msg):
        y = gf512_mul(y, i) ^ coeff
    shift, sign = y & 255, (1 if y >> 8 else -1)
    c = np.zeros(D, dtype=np.int64)
    c[shift] = sign
    return shift, sign, c


def samples(domain, k, slot, i, seed=bytes([3]) * 32):
    """Setup::samples: x_1..x_3, x'_1..x'_3, y, y' from one SHAKE stream."""
    data = hashlib.shake_256(b"srpw/1/register" + domain + struct.pack(">QI", slot, i) + seed).digest(16 * k * D)
    s = np.frombuffer(data, dtype=np.uint8).astype(np.int64)
    x1, x2, x3, e1, e2, e3, y, y1 = (s[s < 255][: 8 * k * D] % 3 - 1).reshape(8, k, D)
    return x1 + x2 + x3, e1 + e2 + e3, y, y1


def times_c(v, shift, sign):
    h = np.arange(D)
    w = v[..., (D + h - shift) % D] * sign
    return np.where(h < shift, -w, w)


def index_map(shift, sign):
    h = np.arange(D)
    return (D + h - shift) % D, np.where(h < shift, -sign, sign)


def member_view(q, A, k, domain, slot, i, ident):
    x, x1, y, y1 = samples(domain, k, slot, i)
    a = (rpw.mat_T_vec(A, x) + x1) % q
    b = (rpw.mat_T_vec(A, y) + y1) % q
    shift, sign, c = challenge(i, ident)
    z = x + times_c(y, shift, sign)                                     # Secret::release
    u = (a + np.array([rpw.rmul(b[j], c) for j in range(k)])) % q      # Committee::public_key
    z1 = rpw.cen(u - rpw.mat_T_vec(A, z))                               # what Committee::check computes
    assert np.abs(z).max() <= 4 and np.abs(z1).max() <= 4               # passes ||z||, ||z'|| <= 4
    return dict(secret=(x, x1, y, y1), a=a, b=b, c=(shift, sign, c), z=z, z1=z1, u=u)


def posterior(zv, shift, sign):
    """From z = x + c*y with x sum-of-3-ternaries (|x| <= 3) and y ternary,
    return class (2: known, 1: 2-value support, 0: 3-value support) and allowed values."""
    p, s = index_map(shift, sign)
    cls = np.empty(zv.shape, dtype=np.int64)
    sets = np.empty(zv.shape, dtype=object)
    for j in range(zv.shape[0]):
        for h in range(D):
            zz, pos = zv[j, h], p[h]
            ys = [yy for yy in (-1, 0, 1) if abs(zz - s[h] * yy) <= 3]
            cls[j, pos] = {1: 2, 2: 1, 3: 0}[len(ys)]
            sets[j, pos] = ys
    return cls, sets


def delta_root(b):
    return ((math.pi * b) ** (1.0 / b) * b / (2 * math.pi * math.e)) ** (1.0 / (2 * (b - 1)))


def usvp_core_svp(rank, logq):
    """Primal uSVP Core-SVP (0.292 * beta) before and after one release of a 3-ternary-mask pair."""
    n = rank * D
    known = 0.0
    var_acc = 0.0
    ent = 0.0
    for z in range(-4, 5):
        post = {y: MASK_LAW.get(z - y, 0.0) / 3.0 for y in (-1, 0, 1)}
        pz = sum(post.values())
        if pz == 0:
            continue
        post = {y: p / pz for y, p in post.items() if p > 0}
        if len(post) == 1:
            known += pz
            continue
        mean = sum(y * p for y, p in post.items())
        var = sum((y - mean) ** 2 * p for y, p in post.items())
        var_acc += pz * var
        ent += pz * sum(-p * math.log2(p) for p in post.values())

    def solve(n_sec, m_max, sd_s, sd_e, exact=0):
        best = None
        for m in range(max(50, n_sec // 4), m_max + 1, 8):
            d = n_sec + m + 1
            logvol = (m + exact) * logq * math.log(2) + n_sec * math.log(sd_e / sd_s)
            for b in range(60, d, 1):
                lhs = math.log(sd_e) + 0.5 * math.log(b)
                rhs = (2 * b - d - 1) * math.log(delta_root(b)) + logvol / d
                if lhs <= rhs:
                    if best is None or b < best[0]:
                        best = (b, m)
                    break
        return best

    b_pre, _ = solve(n, n, math.sqrt(2 / 3), math.sqrt(2 / 3))
    kn = round(n * known)
    n_u = n - kn
    sd = math.sqrt(var_acc / (1.0 - known))
    b_post, _ = solve(n_u, n_u, sd, sd, exact=kn)
    return 0.292 * b_pre, 0.292 * b_post, b_post, sd, ent


def analyse(n, k, bits, du, members, slot=4242, ident=bytes([7]) * 32, sibling=bytes([9]) * 32):
    q, domain, A = setup(n, k, bits, du)
    tot = dict(coeffs=0, y_known=0, y_two=0, y_three=0, e_known=0, e_two=0, e_three=0)
    agree = 0
    for i in range(members):
        v = member_view(q, A, k, domain, slot, i, ident)
        x, x1, y, y1 = v["secret"]
        shift, sign, _ = v["c"]
        cy, sy = posterior(v["z"], shift, sign)
        ce, se = posterior(v["z1"], shift, sign)
        for cls, sets, truth in ((cy, sy, y), (ce, se, y1)):
            for j in range(k):
                for h in range(D):
                    assert truth[j, h] in sets[j, h]
        tot["coeffs"] += k * D
        for name, cls in (("y", cy), ("e", ce)):
            tot[name + "_known"] += int((cls == 2).sum())
            tot[name + "_two"] += int((cls == 1).sum())
            tot[name + "_three"] += int((cls == 0).sum())
        known_e = ce == 2
        lhs = (v["b"] - np.where(known_e, y1, 0)) % q
        rhs = rpw.mat_T_vec(A, y) % q
        assert np.array_equal(lhs[known_e], rhs[known_e])
        s2, g2, c2 = challenge(i, sibling)
        u2 = (v["a"] + np.array([rpw.rmul(v["b"][j], c2) for j in range(k)])) % q
        z2 = v["z"] + times_c(y, s2, g2) - times_c(y, shift, sign)
        assert np.array_equal(z2, x + times_c(y, s2, g2))
        ok2 = np.abs(z2).max() <= 4 and np.abs(rpw.cen(u2 - rpw.mat_T_vec(A, z2))).max() <= 4
        assert ok2
        if (s2, g2) == (shift, sign):
            agree += 1
        else:
            # Verify that the released key z for `ident` is NOT valid for `sibling`!
            bad = np.abs(rpw.cen(u2 - rpw.mat_T_vec(A, v["z"]))).max()
            assert bad > 4
    return q, tot, agree


def two_releases(n=128, k=5, bits=25, du=13):
    """A pair released under two different challenges still gives y outright: z1 - z2 = (c1 - c2)*y."""
    q, domain, A = setup(n, k, bits, du)
    x, x1, y, y1 = samples(domain, k, 4242, 0)
    (s1, g1, _), (s2, g2, _) = challenge(0, bytes([7]) * 32), challenge(0, bytes([9]) * 32)
    assert (s1, g1) != (s2, g2)
    d = (x + times_c(y, s1, g1)) - (x + times_c(y, s2, g2))
    M = np.zeros((D, D))
    for col in range(D):
        e = np.zeros(D, dtype=np.int64)
        e[col] = 1
        M[:, col] = times_c(e, s1, g1) - times_c(e, s2, g2)
    rec = np.rint(np.linalg.solve(M, d.T.astype(float))).astype(np.int64).T
    return np.array_equal(rec, y)


def same_as_reference():
    """This file's sampler against reference.py's bytes (rank 4, n = 256, bits = 26, du = 12):
    every pair and every release of its 256 members."""
    import subprocess
    raw = subprocess.run([sys.executable, "-I", str(srpw / "reference.py")], capture_output=True, check=True).stdout
    n, k, T, bits = 256, 4, 171, 26
    q, domain, A = setup(n, k, bits, 12)
    pair_len, rel_len = 2 * k * D * bits // 8, k * D * 4 // 8
    pairs = raw[2 * T : 2 * T + n * pair_len]
    rels = raw[2 * T + n * pair_len : 2 * T + n * (pair_len + rel_len)]
    pack = lambda vals, w: np.packbits(
        ((np.asarray(vals).reshape(-1)[:, None] >> np.arange(w)) & 1).astype(np.uint8),
        bitorder="little",
    ).tobytes()
    for i in range(n):
        v = member_view(q, A, k, domain, 4242, i, bytes([7]) * 32)
        if pack(np.array([v["a"], v["b"]]), bits) != pairs[i * pair_len : (i + 1) * pair_len]:
            return False
        if pack(v["z"] + 4, 4) != rels[i * rel_len : (i + 1) * rel_len]:
            return False
    return True


def main():
    out = []
    p = lambda s="": (print(s), out.append(s))
    p("this file's sampler gives reference.py's 256 pairs and 256 releases byte for byte: %s" % same_as_reference())
    p()
    p("One release per slot pair (sum-of-3-ternaries mask x, x'; ternary secret y, y')")
    p("(every posterior set below was checked to contain the true coefficient; every known value equals it;")
    p(" every exact equation holds on the true y; for every member the sibling key z + (c* - c) y passes")
    p(" Committee::check (||z||, ||z'|| <= 4) under the sibling's public key, and the released z fails it wherever c* != c)")
    p()
    p("| rank | n | q (bits) | members | y known (|z|=4) | y two-value (|z|=3) | y full ternary (|z|<=2) | y' known (exact eqs) | pre-rel Core-SVP | post-1-rel Core-SVP |")
    p("|---:|---:|---|---:|---|---|---|---|---:|---:|")
    for (n, k, bits, du, members) in (
        (128, 5, 25, 13, 128),
        (512, 5, 26, 13, 128),
        (2048, 5, 27, 13, 128),
        (256, 4, 26, 12, 128),
    ):
        q, t, agree = analyse(n, k, bits, du, members)
        pre_svp, post_svp, beta_post, sd, ent = usvp_core_svp(k, bits)
        f = lambda key: "%d (%.2f %%)" % (t[key], 100 * t[key] / t["coeffs"])
        p("| %d | %d | %d (%d) | %d | %s | %s | %s | %s | %.1f b | %.1f b (beta=%d) |" % (
            k, n, q, bits, members, f("y_known"), f("y_two"), f("y_three"), f("e_known"), pre_svp, post_svp, beta_post))
        assert agree < members
    _, _, _, sd5, ent5 = usvp_core_svp(5, 25)
    p()
    p("expected fractions for sum-of-3-ternaries x and ternary y: known 2/81 = 2.47 %, two-value 8/81 = 9.88 %, full ternary 71/81 = 87.65 %")
    p("per member at rank 5 (1,280 coefficients): %.1f known coefficients of y and %.1f exact equations (down from 284.4)" % (1280 * 2 / 81, 1280 * 2 / 81))
    p("residual posterior entropy: %.4f bits/coeff, posterior std on unknown coordinates: %.4f" % (ent5, sd5))
    p()
    p("two releases of one pair under different challenges recover y exactly: %s" % two_releases())
    (here / "out").mkdir(exist_ok=True)
    (here / "out" / "leak.out").write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
