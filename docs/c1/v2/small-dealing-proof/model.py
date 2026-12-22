#!/usr/bin/env python3
"""Toy-size model of the small dealing proof of docs/c1/v2/small-dealing-proof.md.

Run from anywhere:  python3 -I model.py > model.out      (standard library only)

It is a model of the proof system, not of the crate: SHA3-256 and SHAKE256 from hashlib stand
for the crate's Keccak-256 and its SHAKE256 streams, the evaluation points are 1..n in place
of powers of a root of unity, and the sizes are small. The algebra (what is committed, what
each challenge is derived from, what is published, what a party checks) is the document's §1.

Section numbers in the test names refer to the document.
"""
import hashlib
import itertools
import random
import sys
from math import comb, log2

# ------------------------------------------------------------------ field and polynomials

def inv(a, q):
    return pow(a % q, q - 2, q)

def poly_eval(coeffs, x, q):
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % q
    return acc

def interpolate(xs, ys, q):
    """Coefficients (lowest first) of the polynomial of degree < len(xs) through the points."""
    k = len(xs)
    out = [0] * k
    for i in range(k):
        num = [1]
        den = 1
        for j in range(k):
            if i == j:
                continue
            nxt = [0] * (len(num) + 1)
            for d, c in enumerate(num):
                nxt[d] = (nxt[d] - c * xs[j]) % q
                nxt[d + 1] = (nxt[d + 1] + c) % q
            num = nxt
            den = den * (xs[i] - xs[j]) % q
        scale = ys[i] * inv(den, q) % q
        for d, c in enumerate(num):
            out[d] = (out[d] + scale * c) % q
    return out

def on_one_polynomial(xs, ys, degree, q):
    """Whether the points lie on one polynomial of degree <= degree."""
    if len(xs) <= degree + 1:
        return True
    p = interpolate(xs[: degree + 1], ys[: degree + 1], q)
    return all(poly_eval(p, x, q) == y for x, y in zip(xs[degree + 1:], ys[degree + 1:]))

def centred(v, q):
    return v - q if v > q // 2 else v

# ------------------------------------------------------------------ hashing

def H(tag, *parts):
    h = hashlib.sha3_256()
    h.update(len(tag).to_bytes(2, "little") + tag)
    for p in parts:
        h.update(len(p).to_bytes(8, "little") + p)
    return h.digest()

def enc(values):
    return b"".join(int(v).to_bytes(8, "little") for v in values)

def u32(v):
    return int(v).to_bytes(4, "little")

class Stream:
    """A SHAKE256 stream read in fixed pieces."""
    def __init__(self, seed):
        self.seed, self.buf, self.at = seed, b"", 0

    def take(self, nbytes):
        while len(self.buf) - self.at < nbytes:
            grow = max(4096, 2 * len(self.buf))
            self.buf = hashlib.shake_256(self.seed).digest(grow)
        out = self.buf[self.at: self.at + nbytes]
        self.at += nbytes
        return out

    def mod_q(self, q):
        bits = q.bit_length()
        nbytes = (bits + 7) // 8
        while True:
            v = int.from_bytes(self.take(nbytes), "little") & ((1 << bits) - 1)
            if v < q:
                return v

def ternary_matrix(seed, rows, dim):
    """Two bits per entry: 00 -> +1, 01 -> -1, 1x -> 0 (the crate's convention)."""
    s = Stream(seed)
    out = []
    for _ in range(rows):
        packed = s.take((dim + 3) // 4)
        row = []
        for c in range(dim):
            two = (packed[c // 4] >> (2 * (c % 4))) & 3
            row.append(1 if two == 0 else -1 if two == 1 else 0)
        out.append(row)
    return out

# ------------------------------------------------------------------ Merkle tree

def merkle(leaves):
    """Root and the co-path of every leaf, for a tree padded to a power of two."""
    size = 1
    while size < len(leaves):
        size *= 2
    level = list(leaves) + [H(b"pad")] * (size - len(leaves))
    levels = [level]
    while len(level) > 1:
        level = [H(b"node", level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    paths = []
    for i in range(len(leaves)):
        path, at = [], i
        for lvl in levels[:-1]:
            path.append(lvl[at ^ 1])
            at //= 2
        paths.append(path)
    return levels[-1][0], paths

def merkle_verify(root, index, leaf, path):
    node, at = leaf, index
    for sib in path:
        node = H(b"node", node, sib) if at % 2 == 0 else H(b"node", sib, node)
        at //= 2
    return node == root

# ------------------------------------------------------------------ the proof system (§1)

class Params:
    def __init__(self, q, n, f, dim, rows, t1, t2, bound):
        self.q, self.n, self.f = q, n, f
        self.dim, self.rows = dim, rows          # N and k
        self.t1, self.t2 = t1, t2                # masked combinations; projected combinations
        self.bound = bound                       # B' on ||v0||_2
        self.alpha = [i + 1 for i in range(n)]   # party i evaluates at alpha[i]
        assert n < q and dim + rows < q

    def shape(self):
        return b"".join(u32(v) for v in (self.n, self.f, self.dim, self.rows, self.t1, self.t2))

def leaf_hash(p, session, block, dealer, party, salt, x, y, m):
    return H(b"leaf", session, u32(block), u32(dealer), u32(party), salt, enc(x), enc(y), enc(m))

def challenge_gamma(p, session, block, dealer, root):
    s = Stream(H(b"H_G", session, u32(block), u32(dealer), p.shape(), root))
    return [s.mod_q(p.q) for _ in range(p.t1)]

def digest_g(p, g):
    return H(b"g", *[enc(poly) for poly in g])

def challenge_R(p, session, block, dealer, root, dg):
    return ternary_matrix(H(b"H_R", session, u32(block), u32(dealer), p.shape(), root, dg), p.rows, p.dim)

def challenge_D(p, session, block, dealer, root, dg, v0):
    s = Stream(H(b"H_D", session, u32(block), u32(dealer), p.shape(), root, dg, enc(v0)))
    return [[s.mod_q(p.q) for _ in range(p.rows)] for _ in range(p.t2)]

def masked_combination(p, gamma_c, x, y, m_c):
    """m_c + sum_{j=1..M} gamma_c^j z_j, z = (x || y): Horner from the last coordinate."""
    acc = 0
    for v in reversed(list(x) + list(y)):
        acc = (acc + v) * gamma_c % p.q
    return (acc + m_c) % p.q

def project(p, R, x, y):
    return [(sum(r * v for r, v in zip(row, x)) + yy) % p.q for row, yy in zip(R, y)]

def share(p, secrets, rng):
    """Degree-f sharings of every coordinate: coefficient lists and the parties' values."""
    coeffs = [[s % p.q] + [rng.randrange(p.q) for _ in range(p.f)] for s in secrets]
    shares = [[poly_eval(c, a, p.q) for c in coeffs] for a in p.alpha]
    return coeffs, shares

def deal(p, session, block, dealer, x, y, rng, tamper=None, claim_v0=None):
    """The dealer of §1.2. `tamper(xs, ys, ms)` rewrites the parties' values before they are
    committed; `claim_v0` replaces the published norm vector. Returns (proof, openings)."""
    q = p.q
    xc, xs = share(p, x, rng)
    yc, ys = share(p, y, rng)
    mu = [rng.randrange(q) for _ in range(p.t1)]
    mc, ms = share(p, mu, rng)
    if tamper:
        tamper(xs, ys, ms)
    salts = [rng.randbytes(32) for _ in range(p.n)]
    leaves = [leaf_hash(p, session, block, dealer, i, salts[i], xs[i], ys[i], ms[i]) for i in range(p.n)]
    root, paths = merkle(leaves)
    gamma = challenge_gamma(p, session, block, dealer, root)
    # g_c(X) = m_c(X) + sum_j gamma_c^j z_j(X), coefficient by coefficient.
    g = []
    for c in range(p.t1):
        poly = []
        for l in range(p.f + 1):
            zl = [co[l] for co in xc] + [co[l] for co in yc]
            poly.append(masked_combination(p, gamma[c], zl[: p.dim], zl[p.dim:], mc[c][l]))
        g.append(poly)
    dg = digest_g(p, g)
    R = challenge_R(p, session, block, dealer, root, dg)
    # v(X) = R x(X) + y(X), coefficient by coefficient; v0 is its constant term.
    v = [project(p, R, [co[l] for co in xc], [co[l] for co in yc]) for l in range(p.f + 1)]
    v0 = list(claim_v0) if claim_v0 is not None else v[0]
    D = challenge_D(p, session, block, dealer, root, dg, v0)
    # u_c(X) = D_c v(X); the coefficients of X^1 .. X^f are published.
    u = [[sum(d * vv for d, vv in zip(D[c], v[l])) % q for l in range(1, p.f + 1)] for c in range(p.t2)]
    proof = {"root": root, "g": g, "v0": v0, "u": u}
    openings = [{"x": xs[i], "y": ys[i], "m": ms[i], "salt": salts[i], "path": paths[i]} for i in range(p.n)]
    return proof, openings

def verify_public(p, proof):
    q = p.q
    if len(proof["g"]) != p.t1 or any(len(poly) != p.f + 1 for poly in proof["g"]):
        return "Malformed"
    if len(proof["u"]) != p.t2 or any(len(poly) != p.f for poly in proof["u"]):
        return "Malformed"
    if len(proof["v0"]) != p.rows:
        return "Malformed"
    flat = proof["v0"] + [c for poly in proof["g"] for c in poly] + [c for poly in proof["u"] for c in poly]
    if any(not (0 <= c < q) for c in flat):
        return "Malformed"
    if sum(centred(c, q) ** 2 for c in proof["v0"]) > p.bound ** 2:
        return "NormBoundExceeded"
    return None

def verify_share(p, session, block, dealer, party, proof, o):
    """The private check of §1.3 for a proof that passed `verify_public`."""
    q = p.q
    if len(o["x"]) != p.dim or len(o["y"]) != p.rows or len(o["m"]) != p.t1:
        return "Malformed"
    if any(not (0 <= c < q) for c in o["x"] + o["y"] + o["m"]):
        return "Malformed"
    leaf = leaf_hash(p, session, block, dealer, party, o["salt"], o["x"], o["y"], o["m"])
    if not merkle_verify(proof["root"], party, leaf, o["path"]):
        return "InvalidMerkleOpening"
    a = p.alpha[party]
    gamma = challenge_gamma(p, session, block, dealer, proof["root"])
    for c in range(p.t1):
        if masked_combination(p, gamma[c], o["x"], o["y"], o["m"][c]) != poly_eval(proof["g"][c], a, q):
            return "CombinationMismatch"
    dg = digest_g(p, proof["g"])
    R = challenge_R(p, session, block, dealer, proof["root"], dg)
    D = challenge_D(p, session, block, dealer, proof["root"], dg, proof["v0"])
    w = project(p, R, o["x"], o["y"])
    for c in range(p.t2):
        const = sum(d * v for d, v in zip(D[c], proof["v0"])) % q
        if sum(d * v for d, v in zip(D[c], w)) % q != poly_eval([const] + proof["u"][c], a, q):
            return "ProjectionMismatch"
    return None

def verdicts(p, session, block, dealer, proof, openings):
    pub = verify_public(p, proof)
    if pub:
        return [pub] * p.n
    return [verify_share(p, session, block, dealer, i, proof, openings[i]) for i in range(p.n)]

# ------------------------------------------------------------------ tests

Q61 = 0x1fff_ffff_fffd_e001          # the modulus of P-R4096
SESSION = b"model/prep/pool-7"

def toy(t1=3, t2=2, n=7, f=2, dim=24, rows=16, sigma=8.0):
    # B' as in v3s::norm_bound with the crude B_R = rows * dim (the Frobenius norm squared).
    b_r = rows * dim
    bound = 1.6 * (rows * (dim / 2 + 4 * b_r)) ** 0.5 * sigma
    return Params(Q61, n, f, dim, rows, t1, t2, bound), sigma, 2 * b_r ** 0.5 * sigma

def gauss_vec(rng, count, sigma, q):
    return [round(rng.gauss(0, sigma)) % q for _ in range(count)]

def honest(p, sigma, sigma_y, rng):
    while True:
        x = gauss_vec(rng, p.dim, sigma, p.q)
        y = gauss_vec(rng, p.rows, sigma_y, p.q)
        proof, openings = deal(p, SESSION, 0, 3, x, y, rng)
        if verify_public(p, proof) is None:
            return x, y, proof, openings

def test_completeness():
    """§6 (a): an honest dealing passes every check; the published polynomials are the stated
    linear functions of the sharing polynomials."""
    rng = random.Random(1)
    for t1, t2 in ((3, 2), (0, 2), (5, 4)):
        p, sigma, sigma_y = toy(t1, t2)
        for _ in range(20):
            x, y, proof, openings = honest(p, sigma, sigma_y, rng)
            assert verdicts(p, SESSION, 0, 3, proof, openings) == [None] * p.n
            # The algebra, directly: g_c and u_c at every party's point, and u_c at 0.
            gamma = challenge_gamma(p, SESSION, 0, 3, proof["root"])
            dg = digest_g(p, proof["g"])
            R = challenge_R(p, SESSION, 0, 3, proof["root"], dg)
            D = challenge_D(p, SESSION, 0, 3, proof["root"], dg, proof["v0"])
            assert proof["v0"] == project(p, R, x, y)
            for i, o in enumerate(openings):
                w = project(p, R, o["x"], o["y"])
                for c in range(p.t1):
                    assert poly_eval(proof["g"][c], p.alpha[i], p.q) == masked_combination(p, gamma[c], o["x"], o["y"], o["m"][c])
                for c in range(p.t2):
                    const = sum(d * v for d, v in zip(D[c], proof["v0"])) % p.q
                    assert poly_eval([const] + proof["u"][c], p.alpha[i], p.q) == sum(d * v for d, v in zip(D[c], w)) % p.q
            # u_c computed the other way: (D R) x(X) + D y(X) gives the same values at 0.
            for c in range(p.t2):
                dr = [sum(D[c][j] * R[j][col] for j in range(p.rows)) % p.q for col in range(p.dim)]
                lhs = (sum(a * b for a, b in zip(dr, x)) + sum(a * b for a, b in zip(D[c], y))) % p.q
                assert lhs == sum(d * v for d, v in zip(D[c], proof["v0"])) % p.q
    print("completeness: 60 honest dealings (t1, t2) in {(3,2), (0,2), (5,4)}: every party accepts; "
          "g_c(alpha_i), u_c(alpha_i), u_c(0) = D_c v0 and (D R) x + D y = D v0 hold exactly")

def test_malformed():
    """§6 (b): each kind of malformed dealing, who rejects it and with which verdict."""
    rng = random.Random(2)
    p, sigma, sigma_y = toy()
    q = p.q
    rows_out = []

    def run(name, expect, tamper=None, claim=None, post=None, secret=None, blinding=None, opening_edit=None):
        x = secret if secret is not None else gauss_vec(rng, p.dim, sigma, q)
        y = blinding if blinding is not None else gauss_vec(rng, p.rows, sigma_y, q)
        proof, openings = deal(p, SESSION, 0, 3, x, y, rng, tamper=tamper, claim_v0=claim)
        if post:
            post(proof)
        if opening_edit:
            opening_edit(openings)
        got = verdicts(p, SESSION, 0, 3, proof, openings)
        ok = expect(got)
        rows_out.append((name, got, ok))
        assert ok, (name, got)

    def only(party, verdict):
        return lambda got: got[party] == verdict and all(v is None for i, v in enumerate(got) if i != party)

    def everyone(verdict):
        return lambda got: all(v == verdict for v in got)

    def bump(field, party, coord):
        def t(xs, ys, ms):
            {"x": xs, "y": ys, "m": ms}[field][party][coord] = ({"x": xs, "y": ys, "m": ms}[field][party][coord] + 1) % q
        return t

    run("one party's x-share off the polynomial", only(4, "CombinationMismatch"), tamper=bump("x", 4, 5))
    run("one party's y-share off the polynomial", only(1, "CombinationMismatch"), tamper=bump("y", 1, 0))
    run("one party's mask share off the polynomial", only(6, "CombinationMismatch"), tamper=bump("m", 6, 2))

    def degree_too_high(xs, ys, ms):
        for i in range(p.n):                      # add c * alpha^(f+1) to coordinate 0 of x
            xs[i][0] = (xs[i][0] + 7 * pow(p.alpha[i], p.f + 1, q)) % q
    run("x shared at degree f + 1", lambda got: sum(v == "CombinationMismatch" for v in got) >= p.n - p.f - 1,
        tamper=degree_too_high)

    def g_coeff(proof):
        proof["g"][1][2] = (proof["g"][1][2] + 1) % q
    run("a coefficient of g changed after R was derived", everyone("CombinationMismatch"), post=g_coeff)

    def u_coeff(proof):
        proof["u"][0][1] = (proof["u"][0][1] + 1) % q
    run("a coefficient of u changed", everyone("ProjectionMismatch"), post=u_coeff)

    def v0_after(proof):
        proof["v0"][3] = (proof["v0"][3] + 1) % q
    run("v0 changed after D was derived", everyone("ProjectionMismatch"), post=v0_after)

    # The dealer shares a large secret and claims the norm vector of a short one, before D.
    big = [(1000 * centred(v, q)) % q for v in gauss_vec(rng, p.dim, sigma, q)]
    run("large secret, claimed v0 short and fixed before D", everyone("ProjectionMismatch"),
        secret=big, claim=gauss_vec(rng, p.rows, sigma_y, q))
    run("large secret, true v0", everyone("NormBoundExceeded"), secret=big)
    run("norm vector with an entry >= q", everyone("Malformed"), post=lambda pr: pr["v0"].__setitem__(0, q))
    run("g with a missing coefficient", everyone("Malformed"), post=lambda pr: pr["g"][0].pop())
    run("u with a constant term added", everyone("Malformed"), post=lambda pr: pr["u"][0].append(0))

    def wrong_leaf(openings):
        openings[2]["x"][0] = (openings[2]["x"][0] + 1) % q
    run("an opening that is not the committed one", only(2, "InvalidMerkleOpening"), opening_edit=wrong_leaf)

    def swapped(openings):
        openings[0], openings[1] = openings[1], openings[0]
    run("two parties' openings swapped", lambda got: got[0] == got[1] == "InvalidMerkleOpening" and all(v is None for v in got[2:]),
        opening_edit=swapped)

    # Two polynomials: parties 0..3 hold shares of one secret, parties 4..6 of another.
    other_c = [[rng.randrange(q) for _ in range(p.f + 1)] for _ in range(p.dim)]
    def two_polys(xs, ys, ms):
        for i in range(4, p.n):
            xs[i] = [poly_eval(c, p.alpha[i], q) for c in other_c]
    run("two sharings, one for parties 0-3 and one for 4-6", lambda got: got[:4] == [None] * 4 and all(v == "CombinationMismatch" for v in got[4:]),
        tamper=two_polys)

    for name, got, ok in rows_out:
        shown = ", ".join("ok" if v is None else v for v in got)
        print(f"malformed: {name}: [{shown}]")
    print(f"malformed: {len(rows_out)} kinds, each rejected as expected")

def test_binding_of_session():
    """A proof and its openings are bound to (session, block, dealer, party)."""
    rng = random.Random(3)
    p, sigma, sigma_y = toy()
    x, y, proof, openings = honest(p, sigma, sigma_y, rng)
    assert verify_share(p, SESSION, 0, 3, 5, proof, openings[5]) is None
    assert verify_share(p, b"model/prep/pool-8", 0, 3, 5, proof, openings[5]) == "InvalidMerkleOpening"
    assert verify_share(p, SESSION, 1, 3, 5, proof, openings[5]) == "InvalidMerkleOpening"
    assert verify_share(p, SESSION, 0, 2, 5, proof, openings[5]) == "InvalidMerkleOpening"
    assert verify_share(p, SESSION, 0, 3, 4, proof, openings[5]) == "InvalidMerkleOpening"
    print("binding: an opening verifies only under its own session, block, dealer and party")

def accepting_inconsistent_set(p, f, honest_ids, words, zero_values):
    """A set S of f + 2 honest parties on which every published word has degree <= f together
    with its value at 0, while the parties' committed shares are not on one polynomial; None if
    there is none. `words[c][i]` is the value party i compares with the c-th polynomial."""
    for S in itertools.combinations(honest_ids, f + 2):
        xs = [0] + [p.alpha[i] for i in S]
        if all(on_one_polynomial(xs, [zero_values[c]] + [words[c][i] for i in S], f, p.q) for c in range(len(words))):
            return S
    return None

def test_adversarial_accepting_set():
    """§2.5 and §6 (c): with projected combinations only (t1 = 0), a dealer that commits
    arbitrary shares and looks at D before choosing who receives an envelope finds f + 2 honest
    parties that accept shares of no single polynomial, at a rate #subsets / q^(2 t2). With
    the masked combinations at the count of §2.4 the same search finds nothing."""
    q, n, f, dim, rows = 31, 10, 3, 4, 3
    honest_ids = list(range(1, n))            # the dealer, party 0, is the one corrupt party
    subsets = comb(len(honest_ids), f + 2)
    rng = random.Random(4)
    trials = 3000

    def garbage(xs, ys, ms):
        for i in range(n):
            xs[i] = [rng.randrange(q) for _ in range(dim)]
            ys[i] = [rng.randrange(q) for _ in range(rows)]

    # (i) t1 = 0, t2 = 1: the dealer publishes v0 = 0 (it passes any norm bound) and afterwards
    # looks for a set and a polynomial u through D w_i on it with u(0) = D v0 = 0.
    p0 = Params(q, n, f, dim, rows, 0, 1, float("inf"))
    found, example = 0, None
    for _ in range(trials):
        proof, openings = deal(p0, SESSION, 0, 0, [0] * dim, [0] * rows, rng, tamper=garbage, claim_v0=[0] * rows)
        dg = digest_g(p0, proof["g"])
        R = challenge_R(p0, SESSION, 0, 0, proof["root"], dg)
        D = challenge_D(p0, SESSION, 0, 0, proof["root"], dg, proof["v0"])
        word = {i: sum(d * v for d, v in zip(D[0], project(p0, R, openings[i]["x"], openings[i]["y"]))) % q for i in honest_ids}
        S = accepting_inconsistent_set(p0, f, honest_ids, [word], [0])
        if S is None:
            continue
        # The dealer now publishes the polynomial through those points and delivers to S only.
        xs = [0] + [p0.alpha[i] for i in S]
        ucoef = interpolate(xs[: f + 1], [0] + [word[i] for i in S][: f], q)
        proof["u"] = [ucoef[1:] + [0] * (f - len(ucoef[1:]))]
        accept = [i for i in S if verify_share(p0, SESSION, 0, 0, i, proof, openings[i]) is None]
        assert accept == list(S)
        inconsistent = any(not on_one_polynomial([p0.alpha[i] for i in S], [openings[i]["x"][c] for i in S], f, q) for c in range(dim))
        if inconsistent:
            found += 1
            example = example or (S, proof, openings)
    rate = found / trials
    print(f"adversarial set, projected combinations only (q = {q}, n = {n}, f = {f}, t2 = 1): "
          f"{found} of {trials} dealings of arbitrary shares have {f + 2} honest parties that accept shares of no one polynomial "
          f"(rate {rate:.3f}; subsets / q^2 = {subsets}/{q * q} = {subsets / (q * q):.3f})")
    assert found > 0.05 * trials

    # (ii) the same dealer against the masked combinations: t1 with subsets * (M/q)^t1 small.
    M = dim + rows
    t1 = 1
    while subsets * (M / q) ** t1 > 2 ** -10:
        t1 += 1
    p1 = Params(q, n, f, dim, rows, t1, 1, float("inf"))
    found1 = 0
    for _ in range(trials):
        proof, openings = deal(p1, SESSION, 0, 0, [0] * dim, [0] * rows, rng, tamper=garbage, claim_v0=[0] * rows)
        gamma = challenge_gamma(p1, SESSION, 0, 0, proof["root"])
        words = [{i: masked_combination(p1, gamma[c], openings[i]["x"], openings[i]["y"], openings[i]["m"][c]) for i in honest_ids}
                 for c in range(t1)]
        # g is free at 0 (masked), so the test is degree <= f on the set alone.
        for S in itertools.combinations(honest_ids, f + 2):
            xs = [p1.alpha[i] for i in S]
            if all(on_one_polynomial(xs, [words[c][i] for i in S], f, q) for c in range(t1)):
                if any(not on_one_polynomial(xs, [openings[i]["x"][c] for i in S], f, q) for c in range(dim)):
                    found1 += 1
                    break
    bound = subsets * (M / q) ** t1
    print(f"adversarial set, masked combinations (t1 = {t1}, bound {subsets} (M/q)^t1 = {bound:.1e} per dealing): "
          f"{found1} of {trials} dealings")
    assert found1 == 0
    return q, n, f, example

def test_two_certificates_give_the_key(q, n, f, example):
    """§2.5: what f + 2 honest holders of inconsistent shares cost. Scalars stand for ring
    elements; the algebra is the release path's (omega_i, a W-certificate from any f + 1 honest
    omega and the f corrupt ones, zeta_i = [p1]_i + [s]_i c0)."""
    S, proof, openings = example
    rng = random.Random(5)
    alpha = [i + 1 for i in range(n)]
    corrupt = [0] + [i for i in range(1, n) if i not in S][: f - 1]      # f corrupt validators
    assert len(corrupt) == f and not set(corrupt) & set(S)
    s_poly = [rng.randrange(q) for _ in range(f + 1)]                     # the long-term secret s
    pw = [rng.randrange(q) for _ in range(f + 1)]                         # honest dealers: the omega mask
    p1 = [rng.randrange(q) for _ in range(f + 1)]                         # honest dealers: p1
    junk_w = {i: openings[i]["x"][0] for i in S}                          # the corrupt dealer's shares
    junk_1 = {i: openings[i]["x"][1] for i in S}
    omega = {i: (poly_eval(pw, alpha[i], q) + junk_w[i]) % q for i in S}
    # Two certificates: the first f + 1 and the last f + 1 of S; the corrupt validators sign the
    # values of each polynomial at their own points.
    S1, S2 = list(S[: f + 1]), list(S[1:])
    w = []
    for part in (S1, S2):
        poly = interpolate([alpha[i] for i in part], [omega[i] for i in part], q)
        points = len(part) + len(corrupt)                                 # 2f + 1 signed values on it
        assert points == 2 * f + 1
        w.append(poly[0])
    if w[0] == w[1]:
        print("two certificates: the two interpolants agree at 0 for this dealing; take another example")
        return
    c0 = [(5 * wi + 3) % q for wi in w]                                   # stands for Decomp(t - w)
    i1 = [i for i in S1 if i not in S2][0]
    i2 = [i for i in S2 if i not in S1][0]
    z = []
    for i, c in ((i1, c0[0]), (i2, c0[1])):
        zeta = (poly_eval(p1, alpha[i], q) + junk_1[i] + poly_eval(s_poly, alpha[i], q) * c) % q
        # The adversary: its own f evaluations of p1 + s c0, and one honest zeta less its junk.
        xs = [alpha[j] for j in corrupt] + [alpha[i]]
        ys = [(poly_eval(p1, alpha[j], q) + poly_eval(s_poly, alpha[j], q) * c) % q for j in corrupt] + [(zeta - junk_1[i]) % q]
        z.append(interpolate(xs, ys, q)[0])
    recovered = (z[0] - z[1]) * inv(c0[0] - c0[1], q) % q
    assert recovered == s_poly[0]
    print(f"two certificates: holders {S} of the dealing found above give w = {w[0]} and w' = {w[1]}; "
          f"one honest zeta under each and the f = {f} corrupt points give s = {recovered} (true s = {s_poly[0]})")

def test_agreement_set_is_one_polynomial():
    """§2.4: for arbitrary committed shares and any published polynomials, the parties whose
    checks pass hold shares of one polynomial (here: exhaustive over what the dealer can still
    choose after the challenges, at toy size)."""
    rng = random.Random(6)
    p, sigma, sigma_y = toy(t1=3, t2=2, n=7, f=2, dim=6, rows=4)
    q = p.q
    checked = 0
    for trial in range(40):
        # Shares from three polynomials, assigned to the parties at random.
        polys = [[[rng.randrange(q) for _ in range(p.f + 1)] for _ in range(p.dim)] for _ in range(3)]
        owner = [rng.randrange(3) for _ in range(p.n)]
        def mixed(xs, ys, ms):
            for i in range(p.n):
                xs[i] = [poly_eval(c, p.alpha[i], q) for c in polys[owner[i]]]
        proof, openings = deal(p, SESSION, 0, 3, [0] * p.dim, [0] * p.rows, rng, tamper=mixed)
        gamma = challenge_gamma(p, SESSION, 0, 3, proof["root"])
        # After gamma the dealer may publish any g: through any f + 1 parties' values.
        tau = [[masked_combination(p, gamma[c], o["x"], o["y"], o["m"][c]) for o in openings] for c in range(p.t1)]
        for T in itertools.combinations(range(p.n), p.f + 1):
            g = [interpolate([p.alpha[i] for i in T], [tau[c][i] for i in T], q) for c in range(p.t1)]
            agree = [i for i in range(p.n) if all(poly_eval(g[c], p.alpha[i], q) == tau[c][i] for c in range(p.t1))]
            xs = [p.alpha[i] for i in agree]
            for coord in range(p.dim):
                assert on_one_polynomial(xs, [openings[i]["x"][coord] for i in agree], p.f, q)
            checked += 1
    print(f"agreement set: {checked} published g over 40 dealings of mixed shares: every agreement set holds shares of one polynomial")

def main():
    test_completeness()
    test_malformed()
    test_binding_of_session()
    q, n, f, example = test_adversarial_accepting_set()
    test_two_certificates_give_the_key(q, n, f, example)
    test_agreement_set_is_one_polynomial()
    print("all checks passed")

if __name__ == "__main__":
    main()
