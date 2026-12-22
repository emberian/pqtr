#!/usr/bin/env sage -python
"""Toy check of the C1'' release simulator (REPORT.md section 3).

Run:  sage -python scripts/sim_toy.py [samples]

Ring Z_q[X]/(X^16 + 1), q ~ 2^40. No security: at this size LLL finds a short basis of any
public lattice, and that basis stands in for the two trapdoors the proof plants
(one in the nonce matrix W1, one in the identity element h_id).

The nonce trapdoor is used in its approximate form: a preimage u of a target y satisfies
W1' u = y - e for a short e, and e goes into the simulated z0 (it is part of the wide mask).

It checks, for the simulated release of several identities on one pool, made without the
master trapdoor except through one hint (c, m + c s) per identity:
  1. the relation with the pre-published syndromes:  z0 + a z1 + (b - beta) c0 = w0 + W1 u
  2. the public challenge:  Decomp(t - w_id) = (c0, c1), with c0 the hint's own c
  3. the key equation:  (z0 + c1) + a z1 + b c0 + h_id x_id = t, with a short key
  4. that different identities on one pool get different c0
and compares marginal statistics with the real protocol. It also runs the simulator of the
first sketch (trapdoor in W1 only, "solve z0 from the key relation") and prints the norm of
the z0 it produces.
"""
import math
import random
import sys

import numpy as np
from sage.all import ZZ, matrix

D = 16
Q = next(p for p in range(2 ** 40 + 1, 2 ** 40 + 10 ** 6, 2 * D) if ZZ(p).is_prime())
BETA = 2 ** 32
M = -(-(Q - 1) // (2 * BETA))
D_BAR = 2
SIGMA_S = 4.0
SIGMA_E = 4.0        # narrow perturbations
SIGMA_WIDE = 2.0 ** 24
SMOOTH = 2.5         # sampling width over the largest Gram-Schmidt norm
TAU_BOX = 8.0
rnd = random.Random(20261221)


def center(x):
    x %= Q
    return x - Q if x > Q // 2 else x


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def mul(a, b):
    out = [0] * D
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                k = i + j
                if k < D:
                    out[k] += x * y
                else:
                    out[k - D] -= x * y
    return [v % Q for v in out]


def scal(c, a):
    return [(c * x) % Q for x in a]


def uniform():
    return [rnd.randrange(Q) for _ in range(D)]


def dgauss(sigma, c=0.0):
    """Discrete Gaussian over Z of standard deviation sigma centred at c, by rejection."""
    lo, hi = math.floor(c - 12 * sigma), math.ceil(c + 12 * sigma)
    while True:
        z = rnd.randint(lo, hi)
        if rnd.random() < math.exp(-((z - c) ** 2) / (2 * sigma * sigma)):
            return z


def gauss_poly(sigma):
    return [dgauss(sigma) % Q for _ in range(D)]


def decomp(c):
    c0, c1 = [], []
    for x in c:
        v = center(x)
        s = -1 if v < 0 else 1
        hi = s * ((abs(v) + BETA // 2) // BETA)
        c0.append(hi % Q)
        c1.append((v - hi * BETA) % Q)
    return c0, c1


def norm_inf(a):
    return max(abs(center(x)) for x in a)


def rot_rows(a):
    """Rows j = coefficients of a * X^j."""
    rows, cur = [], list(a)
    for _ in range(D):
        rows.append(list(cur))
        cur = [(-cur[-1]) % Q] + cur[:-1]
    return rows


class Trapdoor:
    """A short basis of {x in R^(k+1) : x_0 + sum_i a_i x_i = 0 mod q} and a Gaussian sampler."""

    def __init__(self, cols):
        k = len(cols)
        n = (k + 1) * D
        rows = []
        for j in range(D):
            r = [0] * n
            r[j] = Q
            rows.append(r)
        for i, a in enumerate(cols):
            for j, ra in enumerate(rot_rows(a)):
                r = [0] * n
                for t in range(D):
                    r[t] = -center(ra[t])
                r[(i + 1) * D + j] = 1
                rows.append(r)
        red = matrix(ZZ, rows).BKZ(block_size=20)
        self.basis = [[int(v) for v in row] for row in red.rows()]
        b = np.array(self.basis, dtype=np.float64)
        # Gram-Schmidt of the rows.
        qmat, rmat = np.linalg.qr(b.T)
        # row i of gs_dir is the unit Gram-Schmidt direction, with the sign that makes
        # <b_i, gs_dir[i]> = gs_norm[i] > 0
        signs = np.sign(np.diag(rmat))
        self.gs_dir = qmat.T * signs[:, None]
        self.gs_norm = np.abs(np.diag(rmat))
        self.sigma = SMOOTH * float(self.gs_norm.max())
        self.cols = cols
        self.k = k

    def sample(self, y):
        """(x_0, .., x_k) of width self.sigma with x_0 + sum_i a_i x_i = y."""
        n = (self.k + 1) * D
        t0 = [center(v) for v in y] + [0] * (n - D)
        c = np.array(t0, dtype=np.float64)
        v = [0] * n
        for i in range(n - 1, -1, -1):
            cp = float(np.dot(c, self.gs_dir[i])) / self.gs_norm[i]
            z = dgauss(self.sigma / self.gs_norm[i], cp)
            if z:
                bi = self.basis[i]
                c -= z * np.array(bi, dtype=np.float64)
                for j in range(n):
                    v[j] += z * bi[j]
        x = [t0[j] - v[j] for j in range(n)]
        parts = [[u % Q for u in x[i * D:(i + 1) * D]] for i in range(self.k + 1)]
        chk = parts[0]
        for a, p in zip(self.cols, parts[1:]):
            chk = add(chk, mul(a, p))
        assert chk == [u % Q for u in y], "preimage"
        return parts


def lin(a, p0, p1):
    return add(p0, mul(a, p1))


class Pool:
    pass


def setup():
    g = Pool()
    g.a, g.t = uniform(), uniform()
    g.s, g.sp = gauss_poly(SIGMA_S), gauss_poly(SIGMA_S)
    beta = [BETA] + [0] * (D - 1)
    g.b = sub(beta, lin(g.a, g.sp, g.s))
    g.b_minus_beta = sub(g.b, beta)
    return g


def w_of_id(g, pool, u, h, x_id):
    w = pool.w0
    for wj, uj in zip(pool.w1, u):
        w = add(w, mul(wj, uj))
    return add(w, mul(h, x_id))


def real_pool(g):
    p = Pool()
    p.p0, p.p1 = gauss_poly(SIGMA_WIDE), gauss_poly(SIGMA_WIDE)
    p.P0 = [gauss_poly(SIGMA_E) for _ in range(D_BAR)]
    p.P1 = [gauss_poly(SIGMA_E) for _ in range(D_BAR)]
    p.w0 = lin(g.a, p.p0, p.p1)
    p.w1 = [lin(g.a, x, y) for x, y in zip(p.P0, p.P1)]
    return p


def real_release(g, pool, h, sigma_u, sigma_x):
    u = [gauss_poly(sigma_u) for _ in range(D_BAR)]
    x_id = gauss_poly(sigma_x)
    c0, c1 = decomp(sub(g.t, w_of_id(g, pool, u, h, x_id)))
    z0 = add(pool.p0, mul(g.sp, c0))
    z1 = add(pool.p1, mul(g.s, c0))
    for j in range(D_BAR):
        z0 = add(z0, mul(pool.P0[j], u[j]))
        z1 = add(z1, mul(pool.P1[j], u[j]))
    return dict(u=u, x_id=x_id, c0=c0, c1=c1, z0=z0, z1=z1)


def hint(g, sigma_hint0):
    """What a Hint-RLWE challenger for (s', s) hands out: c ~ Decomp0(uniform), and m + c s."""
    c, _ = decomp(uniform())
    m0, m1 = gauss_poly(sigma_hint0), gauss_poly(SIGMA_WIDE)
    return c, add(m0, mul(g.sp, c)), add(m1, mul(g.s, c))


def sim_pool(g):
    """No perturbation is dealt for the trapdoored dealer. W1 = D' + [1 | a] S, S known."""
    p = Pool()
    p.dprime = [uniform() for _ in range(D_BAR)]
    p.td = Trapdoor(p.dprime)            # short basis of {(e, u) : e + D' u = 0}
    return sp_reuse(g, p)


def sp_reuse(g, sp):
    """A new pool that reuses the reduced basis: fresh shift S and w0, same D'."""
    p = Pool()
    p.dprime, p.td = sp.dprime, sp.td
    p.S0 = [gauss_poly(SIGMA_E) for _ in range(D_BAR)]
    p.S1 = [gauss_poly(SIGMA_E) for _ in range(D_BAR)]
    p.w0 = uniform()
    p.w1 = [add(dp, lin(g.a, x, y)) for dp, x, y in zip(p.dprime, p.S0, p.S1)]
    return p


def sim_release(g, pool, h, td_h, counters):
    # the hint mask is narrower than the real wide mask by the preimage error e (convolution)
    sigma_hint0 = math.sqrt(SIGMA_WIDE ** 2 - pool.td.sigma ** 2)
    c, zh0, zh1 = hint(g, sigma_hint0)
    # (1) the nonce trapdoor makes the pre-published syndromes agree with this hint's mask:
    #     zh0 + a zh1 = m0 + a m1 + c (beta - b), and we need D' u = m0 + a m1 - w0 (up to e)
    y = sub(add(lin(g.a, zh0, zh1), mul(g.b_minus_beta, c)), pool.w0)
    e, *u = pool.td.sample(y)            # e + D' u = y
    z0, z1 = sub(zh0, e), zh1
    for j in range(D_BAR):
        z0 = add(z0, mul(pool.S0[j], u[j]))
        z1 = add(z1, mul(pool.S1[j], u[j]))
    # (2) the identity trapdoor steers the public challenge to the hint's c
    v = sub(sub(g.t, w_of_id(g, pool, u, h, [0] * D)), scal(BETA, c))
    slack = int(TAU_BOX * td_h.sigma)
    while True:
        counters["box_tries"] += 1
        c1p = [rnd.randint(-(BETA // 2) - slack, BETA // 2 + slack) % Q for _ in range(D)]
        x, x_id = td_h.sample(sub(v, c1p))
        c1 = add(c1p, x)
        c0_pub, c1_pub = decomp(sub(g.t, w_of_id(g, pool, u, h, x_id)))
        if c0_pub == c and c1_pub == c1:
            break
    return dict(u=u, x_id=x_id, c0=c, c1=c1, z0=z0, z1=z1)


def check(g, pool, h, r):
    lhs = add(lin(g.a, r["z0"], r["z1"]), mul(g.b_minus_beta, r["c0"]))
    rhs = pool.w0
    for wj, uj in zip(pool.w1, r["u"]):
        rhs = add(rhs, mul(wj, uj))
    assert lhs == rhs, "relation with the pre-published syndromes"
    c0, c1 = decomp(sub(g.t, w_of_id(g, pool, r["u"], h, r["x_id"])))
    assert (c0, c1) == (r["c0"], r["c1"]), "public challenge"
    key = add(add(add(r["z0"], r["c1"]), mul(g.a, r["z1"])), add(mul(g.b, r["c0"]), mul(h, r["x_id"])))
    assert key == g.t, "key equation"


def stats(rs):
    def sd(vals):
        a = np.array([center(x) for v in vals for x in v], dtype=np.float64)
        return float(a.std()), float(np.abs(a).max())
    out = {}
    out["u_j"] = sd([uj for r in rs for uj in r["u"]])
    out["x_id"] = sd([r["x_id"] for r in rs])
    out["c0"] = sd([r["c0"] for r in rs])
    out["c1"] = sd([r["c1"] for r in rs])
    out["z0"] = sd([r["z0"] for r in rs])
    out["z1"] = sd([r["z1"] for r in rs])
    return out


def main():
    samples = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    g = setup()
    print(f"d = {D}, q = {Q} (2^{math.log2(Q):.2f}), beta = 2^{int(math.log2(BETA))}, M = {M}, d_bar = {D_BAR}")
    ids = [uniform() for _ in range(3)]              # h_id for three identities
    td_ids = [Trapdoor([h]) for h in ids]
    pool0 = sim_pool(g)
    sigma_u, sigma_x = pool0.td.sigma, max(t.sigma for t in td_ids)
    for t in td_ids:
        t.sigma = sigma_x
    print(f"trapdoor quality: nonce matrix max GS 2^{math.log2(pool0.td.gs_norm.max()):.2f} -> sigma_u = 2^{math.log2(sigma_u):.2f}; "
          f"identity max GS 2^{math.log2(max(t.gs_norm.max() for t in td_ids)):.2f} -> sigma_x = 2^{math.log2(sigma_x):.2f}")
    print(f"wide mask 2^{math.log2(SIGMA_WIDE):.0f}; narrow part sigma_E sigma_u sqrt(d d_bar) = 2^{math.log2(SIGMA_E * sigma_u * math.sqrt(D * D_BAR)):.2f}")

    counters = {"box_tries": 0}
    # --- several identities on ONE simulated pool: every relation holds, challenges differ
    rel = [sim_release(g, pool0, h, td, counters) for h, td in zip(ids, td_ids)]
    for h, r in zip(ids, rel):
        check(g, pool0, h, r)
    assert len({tuple(r["c0"]) for r in rel}) == len(rel)
    print(f"one simulated pool, {len(rel)} identities: relation with W, public challenge and key equation hold for each; "
          f"the {len(rel)} values of c0 are pairwise different")

    # --- marginals, one release per pool, real against simulated
    real, sim = [], []
    for i in range(samples):
        h, td = ids[i % 3], td_ids[i % 3]
        rp = real_pool(g)
        r = real_release(g, rp, h, sigma_u, sigma_x)
        check(g, rp, h, r)
        real.append(r)
        sp = sim_pool(g) if i % 25 == 0 else sp_reuse(g, sp)
        r = sim_release(g, sp, h, td, counters)
        check(g, sp, h, r)
        sim.append(r)
    a, b = stats(real), stats(sim)
    print(f"\n{samples} releases each (one per pool); per-coefficient standard deviation and maximum, as log2")
    print(f"   {'':8s} {'real sd':>8s} {'sim sd':>8s} {'real max':>9s} {'sim max':>9s}")
    for k in a:
        print(f"   {k:8s} {math.log2(a[k][0]):8.2f} {math.log2(b[k][0]):8.2f} {math.log2(a[k][1]):9.2f} {math.log2(b[k][1]):9.2f}")
    print(f"   identity-trapdoor draws per release (box rejection): {counters['box_tries'] / (samples + 3):.2f}")

    # --- the first sketch: trapdoor in W1 only, x_id honest, z0 solved from the key relation
    h = ids[0]
    c0, c1 = decomp(uniform())
    z1 = gauss_poly(SIGMA_WIDE)
    x_id = gauss_poly(sigma_x)
    z0 = sub(sub(sub(sub(g.t, mul(h, x_id)), c1), mul(g.a, z1)), mul(g.b, c0))
    print(f"\nfirst sketch (sample c0, c1, z1; solve z0 from the key relation): |z0|_inf = 2^{math.log2(norm_inf(z0)):.2f}; "
          f"a real z0 is below 2^{math.log2(a['z0'][1]) + 1:.1f}; q/2 = 2^{math.log2(Q) - 1:.2f}")


if __name__ == "__main__":
    main()
