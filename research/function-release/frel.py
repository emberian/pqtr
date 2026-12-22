#!/usr/bin/env python3
"""Function release of a clearing price: a toy end-to-end model.

n validators hold degree-f Shamir shares of every order. After the batch is
fixed they post linear functions of their shares, one field element per
opening, and anyone decodes. The public transcript is meant to depend on the
book only through the clearing price; each owner unpads its own result.

An order is a block of positive dots: q units at one limit, and q units of
supply if it sells. `qbits = 0` fixes q = 1 (unit dots).

What is modelled: the sharing, every posted value, decoding with wrong and
missing posts, the validity proof and degree check, the price search, two
tie rules, the clearing certificate, the padded results.

What is not modelled: transport (ML-KEM wraps, tickets, signatures), the
consensus that orders the posts, settlement, and the validators' own
preprocessing protocol. `Engine.rand`, `Engine.share` and the triples and
tables built from them stand for a trusted test dealer. The field is a
small prime; a deployment would put the proof in an extension field.

A sharing is built from its secret and its values at a fixed set C of f
validators. That is the same distribution as random coefficients, and it
lets a second run keep the shares at C while the secrets change (`forced`),
which is how the tests compare the views of two books exactly.

Run the tests with `python3 -I test_frel.py`.
"""

import itertools
import random


class ForcingFailed(Exception):
    """A value opened without a fresh mask differs between two books."""


class Undecodable(Exception):
    """No polynomial of degree f agrees with 2f + 1 posted values."""


class Sh:
    """A shared value: a polynomial of degree at most f, plus, for a sharing
    dealt inconsistently, what each validator holds beyond that polynomial."""

    __slots__ = ("E", "poly", "off", "pos")

    def __init__(self, E, poly, off=None):
        self.E, self.poly, self.off, self.pos = E, poly, off, None

    @property
    def secret(self):
        return self.poly[0]

    def eval(self, i):
        P, acc = self.E.P, 0
        for c in reversed(self.poly):
            acc = (acc * i + c) % P
        if self.off is not None:
            acc = (acc + self.off[i - 1]) % P
        return acc

    def _off(self, other, sign):
        if self.off is None and other.off is None:
            return None
        P, n = self.E.P, self.E.n
        a = self.off or [0] * n
        b = other.off or [0] * n
        return [(x + sign * y) % P for x, y in zip(a, b)]

    def __add__(self, o):
        P = self.E.P
        if isinstance(o, int):
            return Sh(self.E, [(self.poly[0] + o) % P] + self.poly[1:], self.off)
        return Sh(self.E, [(x + y) % P for x, y in zip(self.poly, o.poly)], self._off(o, 1))

    __radd__ = __add__

    def __neg__(self):
        return self * (self.E.P - 1)

    def __sub__(self, o):
        P = self.E.P
        if isinstance(o, int):
            return self + (-o % P)
        return Sh(self.E, [(x - y) % P for x, y in zip(self.poly, o.poly)], self._off(o, -1))

    def __rsub__(self, o):
        return (-self) + o

    def __mul__(self, c):
        P = self.E.P
        off = None if self.off is None else [x * c % P for x in self.off]
        return Sh(self.E, [x * c % P for x in self.poly], off)

    __rmul__ = __mul__

    def shift(self, delta):
        """Change the secret by delta and keep the shares at C."""
        P = self.E.P
        self.poly = [(x + delta * b) % P for x, b in zip(self.poly, self.E.basis[0])]


# ---------------------------------------------------------------- polynomials

def poly_mul(a, b, P):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = (out[i + j] + x * y) % P
    return out


def poly_eval(a, x, P):
    acc = 0
    for c in reversed(a):
        acc = (acc * x + c) % P
    return acc


def lagrange_basis(xs, P):
    """Coefficient vectors of the Lagrange basis on the nodes xs."""
    out = []
    for j, xj in enumerate(xs):
        num, den = [1], 1
        for m, xm in enumerate(xs):
            if m != j:
                num = poly_mul(num, [-xm % P, 1], P)
                den = den * (xj - xm) % P
        iv = pow(den, P - 2, P)
        out.append([c * iv % P for c in num])
    return out


def lagrange_at(xs, t, P):
    """Values at t of the Lagrange basis on the nodes xs."""
    out = []
    for j, xj in enumerate(xs):
        num, den = 1, 1
        for m, xm in enumerate(xs):
            if m != j:
                num = num * (t - xm) % P
                den = den * (xj - xm) % P
        out.append(num * pow(den, P - 2, P) % P)
    return out


def poly_from_points(xs, ys, P):
    basis = lagrange_basis(xs, P)
    out = [0] * len(xs)
    for y, b in zip(ys, basis):
        for i, c in enumerate(b):
            out[i] = (out[i] + y * c) % P
    return out


def poly_divmod_monic(a, z, P):
    """Quotient and remainder of a by the monic polynomial z."""
    a = a[:]
    dz = len(z) - 1
    q = [0] * max(len(a) - dz, 1)
    for d in range(len(a) - 1, dz - 1, -1):
        c = a[d]
        if c:
            q[d - dz] = c
            for i, zc in enumerate(z):
                a[d - dz + i] = (a[d - dz + i] - c * zc) % P
    return q, a[:dz]


# ---------------------------------------------------------------- orders

class Dot:
    """A block of `qty` positive dots at one limit in 0..N-1: a bid for qty
    units, and qty units of supply if `sell`. A sell order is its units plus
    the bids that buy them back at prices below the limit. With qty = 1 this
    is one dot."""

    def __init__(self, limit, sell=False, qty=1, mine=False):
        self.limit, self.sell, self.qty = limit, sell, qty
        self.mine = mine          # placed by the adversary, who knows its masks

    def clear(self, N, qbits):
        w = [self.qty if k == self.limit else 0 for k in range(N)]
        bits = [(self.qty >> j) & 1 for j in range(qbits)]
        return w, self.qty if self.sell else 0, self.qty, bits


class Raw:
    """An order given by its shared values, valid or not. `split` deals a
    second polynomial to the listed validators (an inconsistent sharing).
    `cheat` lists proof points at which a false proof is made to pass."""

    def __init__(self, e, s, q=1, bits=(), split=None, alt=None, cheat=None):
        self.e, self.s, self.q, self.bits, self.split, self.alt = e, s, q, bits, split, alt
        self.cheat = cheat

    def clear(self, N, qbits):
        return list(self.e), self.s, self.q, list(self.bits)


class Dealt:
    __slots__ = ("idx", "e", "s", "qty", "bits", "rho", "sigma", "sigma2", "mu", "q", "vals",
                 "src", "rho_coef")


class Result:
    def __init__(self):
        self.price = None
        self.fills = {}
        self.rejected = {}
        self.exposed = []
        self.cert = None
        self.aborted = None


# ---------------------------------------------------------------- the model

class Engine:
    def __init__(self, n, f, P, k, seed=0, corrupt=None, Ll=None, forced=None, replay=None,
                 qbits=0):
        assert n >= 3 * f + 1
        self.n, self.f, self.P, self.k = n, f, P, k
        self.N = 1 << k
        self.qbits = qbits                       # 0: unit dots; else quantities below 2^qbits
        self.qmax = (1 << qbits) - 1 if qbits else 1
        self.M = self.N + 1 + qbits              # gates of the validity proof
        assert P > self.M + 1
        self.C = tuple(corrupt) if corrupt is not None else tuple(range(n - f + 1, n + 1))
        assert len(self.C) == f
        self.basis = lagrange_basis((0,) + self.C, P)
        self.rng = random.Random(seed)
        self.beacon = random.Random(seed ^ 0x5EED)
        self.fault_rng = random.Random(seed ^ 0xBAD)
        self.Ll = Ll if Ll is not None else max(2, int(P ** 0.5) + 1)
        self.Lh = -(-P // self.Ll)
        self.transcript = []      # (label, posted values, decoded value)
        self.cshares = []         # shares at C of each opened sharing
        self.forced, self.ptr = forced, 0
        self.replay, self.tape = replay, []   # every private draw, in order
        self.held = []            # what the validators in C hold of each dealt sharing
        self.pinned = set()       # masks the adversary chose: a forced run may not move them
        self.faults = {}          # validator -> "garbage" | "silent" | function
        self.counts = {"open": 0, "mul": 0, "cmp": 0, "table": 0, "rand": 0}
        self.leak_excess = False  # mutation: open the excess demand itself
        self.no_pad = False       # mutation: open fills without the pad
        self.skip_validity = False
        self.skip_degree_check = False

    # ---- sharings

    def const(self, c):
        return Sh(self, [c % self.P] + [0] * self.f)

    def _draw(self):
        v = self.replay[len(self.tape)] if self.replay is not None else self.rng.randrange(self.P)
        self.tape.append(v)
        return v

    def share(self, secret):
        P = self.P
        ys = [secret % P] + [self._draw() for _ in self.C]
        self.held.append(tuple(ys[1:]))
        poly = [0] * (self.f + 1)
        for y, b in zip(ys, self.basis):
            for i, c in enumerate(b):
                poly[i] = (poly[i] + y * c) % P
        return Sh(self, poly)

    def rand(self):
        self.counts["rand"] += 1
        pos = len(self.tape)
        sh = self.share(self._draw())
        sh.pos = pos
        return sh

    def _retune(self, mask, adj):
        """In a forced run: move a mask that nothing else depends on yet."""
        mask.shift(adj)
        self.tape[mask.pos] = mask.secret

    def total(self, terms):
        acc = self.const(0)
        for t in terms:
            acc = acc + t
        return acc

    # ---- posting and decoding

    def decode(self, posted):
        """The polynomial of degree at most f that agrees with at least
        2f + 1 posted values: its value at 0 and who disagrees."""
        P, f = self.P, self.f
        pts = [(i + 1, v) for i, v in enumerate(posted) if v is not None]
        if len(pts) < 2 * f + 1:
            raise Undecodable
        for sub in itertools.combinations(pts, f + 1):
            xs = [x for x, _ in sub]
            ys = [y for _, y in sub]
            bad = []
            for x, y in pts:
                w = lagrange_at(xs, x, P)
                if sum(a * b for a, b in zip(w, ys)) % P != y:
                    bad.append(x)
            if len(pts) - len(bad) >= 2 * f + 1:
                w = lagrange_at(xs, 0, P)
                return sum(a * b for a, b in zip(w, ys)) % P, bad
        raise Undecodable

    def open_full(self, label, sh, free=None, also=()):
        """Post and decode one value. `free` names a mask inside `sh` that
        nothing else depends on yet, with its coefficient; `also` lists
        masks of values opened earlier that contain it. A forced run moves
        them so that the opened values equal the recorded ones."""
        P = self.P
        if self.forced is not None:
            if self.ptr >= len(self.forced) or self.forced[self.ptr][0] != label:
                raise ForcingFailed(label)
            want = self.forced[self.ptr][1]
            delta = 0 if want is None else (want - sh.secret) % P
            if delta:
                if free is None or id(free[0]) in self.pinned:
                    raise ForcingFailed(label)
                mask, coeff = free
                adj = delta * pow(coeff, P - 2, P) % P
                self._retune(mask, adj)
                for other, c in also:
                    self._retune(other, adj * c % P)
                sh = Sh(self, sh.poly[:], sh.off)
                sh.shift(delta)
        posted = []
        for i in range(1, self.n + 1):
            how = self.faults.get(i)
            if how is None:
                posted.append(sh.eval(i))
            elif how == "silent":
                posted.append(None)
            elif how == "garbage":
                posted.append(self.fault_rng.randrange(P))
            else:
                posted.append(how(label, i, sh))
        self.ptr += 1
        self.counts["open"] += 1
        try:
            value, bad = self.decode(posted)
        except Undecodable:
            self.transcript.append((label, tuple(posted), None))
            self.cshares.append(tuple(sh.eval(c) for c in self.C))
            raise
        self.transcript.append((label, tuple(posted), value))
        self.cshares.append(tuple(sh.eval(c) for c in self.C))
        return value, bad

    def open(self, label, sh, free=None, also=()):
        return self.open_full(label, sh, free, also)[0]

    # ---- gadgets

    def mul(self, label, x, y):
        """Product of two shared values with one dealt triple. Opens two
        uniform values."""
        self.counts["mul"] += 1
        a, b = self.rand(), self.rand()
        d = self.open((label, "d"), x - a, free=(a, self.P - 1))
        e = self.open((label, "e"), y - b, free=(b, self.P - 1))
        c = self.share(a.secret * b.secret)
        return c + d * b + e * a + d * e % self.P

    def gt0(self, label, v, bound):
        """A sharing of [v > 0] for -bound <= v <= bound, 2*bound + 1 <= P.
        Opens v + r for a dealt uniform r, then works on dealt one-hot tables
        of the two digits of r; the answer stays shared."""
        P, Ll, Lh = self.P, self.Ll, self.Lh
        assert 2 * bound + 1 <= P
        self.counts["cmp"] += 1
        r = self.rand()
        c = self.open((label, "c"), v + r, free=(r, 1))
        rh, rl = divmod(r.secret, Ll)
        oh = [self.share(int(j == rh)) for j in range(Lh)]
        ol = [self.share(int(j == rl)) for j in range(Ll)]
        self.counts["table"] += Lh + Ll

        def below(a, tag):           # a sharing of [r < a], 0 <= a <= P
            if a <= 0:
                return self.const(0)
            if a >= P:
                return self.const(1)
            if Lh == 1:                  # one digit: the table answers directly
                return self.total(ol[:a])
            ah, al = divmod(a, Ll)
            out = self.total(oh[:ah])
            if al:
                out = out + self.mul((label, tag), oh[ah], self.total(ol[:al]))
            return out

        lo, hi = (c - bound) % P, (c - 1) % P    # v in 1..bound iff r in [lo, hi] cyclically
        bit = below(hi + 1, "hi") - below(lo, "lo")
        return bit + 1 if lo > hi else bit

    # ---- orders

    def deal(self, idx, order, masks=True):
        d = Dealt()
        d.idx, d.src = idx, order
        w, s_val, q, bits = d.vals = order.clear(self.N, self.qbits)
        d.e = [self.share(v) for v in w]
        d.s = self.share(s_val)
        d.qty = self.share(q) if self.qbits else None
        d.bits = [self.share(v) for v in bits] if self.qbits else []
        d.rho = self.rand() if masks else None      # the owner's pad for its fill
        d.sigma = self.rand() if masks else None    # the proof's random values at 0,
        d.sigma2 = self.rand() if masks else None   # one per wire
        d.mu = self.rand() if masks else None       # the mask of the degree check
        d.q, d.rho_coef = None, 0
        if masks and getattr(order, "mine", False):
            self.pinned.update(id(m) for m in (d.rho, d.sigma, d.sigma2, d.mu))
        split = getattr(order, "split", None)
        if split:
            # validators in `split` are dealt another polynomial, which
            # agrees with the first one at validator order.alt[1]
            e2, pin = order.alt
            lam = lagrange_basis((0, pin) + tuple(self.C[: self.f - 1]), self.P)[0]
            for k, sh in enumerate(d.e):
                diff = (e2[k] - w[k]) % self.P
                sh.off = [0] * self.n
                for i in split:
                    sh.off[i - 1] = diff * poly_eval(lam, i, self.P) % self.P
        return d

    def _prove(self, d):
        """The owner's quotient. Gate j multiplies x_j by x_j - q for the
        limit vector and the supply (q is 1 for unit dots), and b by b - 1
        for each bit of q. f and g run through the two inputs of the gates
        at 1..M and through random values at 0; the proof is (f g) / Z."""
        P, M = self.P, self.M
        w, s_val, q, bits = d.vals
        left = w + [s_val] + bits
        right = [x - q for x in w] + [s_val - q] + [b - 1 for b in bits]
        xs = list(range(M + 1))
        fpoly = poly_from_points(xs, [d.sigma.secret] + [x % P for x in left], P)
        gpoly = poly_from_points(xs, [d.sigma2.secret] + [x % P for x in right], P)
        prod = poly_mul(fpoly, gpoly, P)
        cheat = getattr(d.src, "cheat", None)
        if cheat:
            # a false proof: the quotient that is right at M + 1 chosen points
            ys = [poly_eval(prod, t, P) * pow(poly_eval(self.Z, t, P), P - 2, P) % P for t in cheat]
            quo = poly_from_points(list(cheat), ys, P)
        else:
            quo, _rem = poly_divmod_monic(prod, self.Z, P)
        quo = (quo + [0] * (M + 1))[: M + 1]
        return [self.share(c) for c in quo]

    @property
    def Z(self):
        if not hasattr(self, "_Z"):
            z = [1]
            for j in range(1, self.M + 1):
                z = poly_mul(z, [-j % self.P, 1], self.P)
            self._Z = z
        return self._Z

    def _check_posts(self, res, d, label, sh, free=None):
        """Open one of an order's validity values. A validator whose post is
        off the decoded polynomial must show what it was dealt for this
        order (its ticket key). An honest one does, which convicts the
        owner; a faulty one is ignored."""
        try:
            value, bad = self.open_full(label, sh, free)
        except Undecodable:
            return None, "undecodable sharing"
        blame = None
        for i in bad:
            if i in self.faults:
                continue
            res.exposed.append((d.idx, i))
            blame = "inconsistent sharing"
        return value, blame

    def validity(self, res, d):
        """Degree check and fully linear proof for one order. Returns None
        or the reason it is rejected. For a valid order the opened values
        are: two uniform values, their product over Z(t), zeros, and one
        more uniform value."""
        P, M = self.P, self.M
        t = self.beacon.randrange(M + 1, P)
        lam = self.beacon.randrange(1, P)
        if self.skip_validity:
            return None
        lag = lagrange_at(list(range(M + 1)), t, P)
        qty = d.qty if self.qbits else 1
        left = d.e + [d.s] + d.bits
        right = [x - qty for x in d.e] + [d.s - qty] + [b - 1 for b in d.bits]
        f_sh = lag[0] * d.sigma + self.total(l * x for l, x in zip(lag[1:], left))
        g_sh = lag[0] * d.sigma2 + self.total(l * x for l, x in zip(lag[1:], right))
        reasons = []

        def post(name, sh, free=None):
            value, why = self._check_posts(res, d, (name, d.idx), sh, free)
            reasons.append(why)
            return value

        ft = post("flp_f", f_sh, (d.sigma, lag[0]))
        gt = post("flp_g", g_sh, (d.sigma2, lag[0]))
        d.q = self._prove(d)
        tp, q_sh = 1, self.const(0)
        for c in d.q:
            q_sh = q_sh + tp * c
            tp = tp * t % P
        qt = post("flp_q", q_sh)
        zeros = [post("flp_sum", self.total(d.e) - qty)]
        if self.qbits:
            zeros.append(post("flp_bits", d.qty - self.total((1 << j) * b for j, b in enumerate(d.bits))))
        if not self.skip_degree_check:
            coords = d.e + [d.s, d.rho, d.sigma, d.sigma2] + ([d.qty] if self.qbits else []) + d.bits + d.q
            lp, deg_sh = lam, d.mu
            for c in coords:
                if c is d.rho:
                    d.rho_coef = lp
                deg_sh = deg_sh + lp * c
                lp = lp * lam % P
            post("deg", deg_sh, (d.mu, 1))
        for why in reasons:
            if why:
                return why
        if any(zeros) or poly_eval(self.Z, t, P) * qt % P != ft * gt % P:
            return "proof fails"
        return None

    # ---- clearing

    def run(self, orders, mode="bit"):
        """One batch. mode "bit" (unit dots): every owner learns one bit, its
        fill, and a certificate is opened. mode "value": an owner whose
        limit is the price learns the supply left when its turn came and
        works out its own fill."""
        assert mode == "value" or not self.qbits
        res = Result()
        dealt = [self.deal(i, o) for i, o in enumerate(orders)]
        live = []
        for d in dealt:
            why = self.validity(res, d)
            if why:
                res.rejected[d.idx] = why
            else:
                live.append(d)
        if self.search(res, live) is not None:
            self.allocate(res, live, mode)
        return res

    def excess(self, live, p):
        """Strict demand minus supply at price p, shared."""
        return self.total(self.total(d.e[p + 1:]) for d in live) - self.total(d.s for d in live)

    def search(self, res, live):
        """Bisection on the sign of the excess. Opens k sign bits."""
        P, B = self.P, max(len(live), 1) * self.qmax
        lo, hi = 0, self.N - 1
        for step in range(self.k):
            mid = (lo + hi) // 2
            ex = self.excess(live, mid)
            if self.leak_excess:
                bit = int(0 < self.open(("excess", step), ex) <= P // 2)
            else:
                bit = self.open(("sign", step), self.gt0(("cmp", step), ex, B))
            if bit not in (0, 1):
                res.aborted = "sign bit out of range"
                return None
            lo, hi = (mid + 1, hi) if bit else (lo, mid)
        res.price = lo
        return lo

    def allocate(self, res, live, mode):
        P, B, p = self.P, max(len(live), 1) * self.qmax, res.price
        supply = self.total(d.s for d in live)
        left = -self.excess(live, p)    # units left for the dots whose limit is p
        prefix = self.const(0)
        out = []
        for d in live:
            strict, marg = self.total(d.e[p + 1:]), d.e[p]
            turn = left - prefix
            if mode == "bit":
                first = self.gt0(("turn", d.idx), turn, B)
                fill = strict + self.mul(("take", d.idx), marg, first)
            else:
                fill = self.mul(("take", d.idx), marg, turn)
            out.append((d, strict, marg, fill))
            prefix = prefix + marg

        if mode == "bit":
            # one argmax per dot, and conservation, as one zero test
            g = self.beacon.randrange(1, P)
            acc = g * (self.total(fill for _, _, _, fill in out) - supply)
            for d, strict, marg, fill in out:
                g = self.beacon.randrange(1, P)
                acc = acc + g * self.mul(("arg", d.idx), fill - strict, strict + marg - fill)
            res.cert = self.open(("cert",), acc)
            if res.cert != 0:
                res.aborted = "certificate fails"
                return res

        for d, strict, marg, fill in out:
            if self.no_pad:
                z, pad = self.open(("fill", d.idx), fill), 0
            else:
                z = self.open(("fill", d.idx), fill + d.rho, free=(d.rho, 1),
                              also=[(d.mu, -d.rho_coef % P)])
                pad = d.rho.secret
            v = (z - pad) % P            # the owner's own computation
            if mode == "bit":
                res.fills[d.idx] = v
            else:
                # v = (own units at the price) * (units left at its turn)
                w, _, q, _ = d.vals
                limit = w.index(q) if q else -1
                turn = v * pow(q, P - 2, P) % P if q else 0
                turn = turn if turn <= P // 2 else turn - P
                res.fills[d.idx] = q if limit > p else min(max(turn, 0), q) if limit == p else 0
        return res


# ---------------------------------------------------------------- reference

def reference(dots, N):
    """Clearing in the clear. The price is the least p with strict demand at
    most supply; blocks above it are filled, blocks at it are filled in
    batch order while units last."""
    supply = sum(d.qty for d in dots if d.sell)
    price = next(p for p in range(N) if sum(d.qty for d in dots if d.limit > p) <= supply)
    left = supply - sum(d.qty for d in dots if d.limit > price)
    fills = []
    for d in dots:
        if d.limit > price:
            fills.append(d.qty)
        elif d.limit == price:
            fills.append(min(d.qty, left))
            left -= fills[-1]
        else:
            fills.append(0)
    return price, fills
