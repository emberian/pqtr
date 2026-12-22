"""Toy ring R_q = Z_q[X]/(X^d+1), C1's key relation and encryption, hash/PRF helpers.

Same shapes as pqtr-c1 (docs/c1/v2/spec.md section 2 and 10) at small degree:
  A = [1 | a | b], b = beta - (a*s + s'), F_id = [1 | a | b | h_id],
  key zbar = (z0full, z1, c0, z3) with z0full + a*z1 + b*c0 + h_id*z3 = t,
  ct = (u0, u1, u2, v) = (a r + e0, b r + e1, h r + e2, t r + e' + floor(q/2)*m),
  Dec: v - (u0 z1 + u1 c0 + u2 z3) = z0full*r + small + floor(q/2)*m.
No bit dropping, no FO; this is a correctness and distribution prototype.
"""
import hashlib, math, random

Q61 = 2305843009213554689  # the prime pqtr-c1 v2 uses (2^61 - 2^...; q = 1 mod 8192)


class Ring:
    def __init__(self, d, q):
        self.d, self.q = d, q

    def c(self, x):  # centered representative
        x %= self.q
        return x - self.q if x > self.q // 2 else x

    def add(self, a, b):
        return [(x + y) % self.q for x, y in zip(a, b)]

    def sub(self, a, b):
        return [(x - y) % self.q for x, y in zip(a, b)]

    def neg(self, a):
        return [(-x) % self.q for x in a]

    def smul(self, k, a):
        return [(k * x) % self.q for x in a]

    def mul(self, a, b):
        d, q = self.d, self.q
        out = [0] * d
        for i, x in enumerate(a):
            if x == 0:
                continue
            for j, y in enumerate(b):
                k = i + j
                if k < d:
                    out[k] += x * y
                else:
                    out[k - d] -= x * y
        return [v % q for v in out]

    def zero(self):
        return [0] * self.d

    def center(self, a):
        return [self.c(x) for x in a]

    def linf(self, a):
        return max(abs(self.c(x)) for x in a)

    def l2(self, a):
        return math.sqrt(sum(self.c(x) ** 2 for x in a))


def xof(*parts, n):
    h = hashlib.shake_256()
    for p in parts:
        b = p if isinstance(p, bytes) else repr(p).encode()
        h.update(len(b).to_bytes(4, "little") + b)
    return h.digest(n)


def hash_uniform(R, *parts):
    nb = (R.q.bit_length() + 7) // 8 + 8
    raw = xof(*parts, n=nb * R.d)
    return [int.from_bytes(raw[i * nb:(i + 1) * nb], "little") % R.q for i in range(R.d)]


def hash_gauss(R, sigma, *parts):
    """PRF-driven rounded Gaussian (Box-Muller on PRF bytes). Toy stand-in for a discrete Gaussian sampler."""
    raw = xof(*parts, n=16 * R.d)
    out = []
    for i in range(R.d):
        u1 = (int.from_bytes(raw[16 * i:16 * i + 8], "little") + 1) / 2.0 ** 64
        u2 = int.from_bytes(raw[16 * i + 8:16 * i + 16], "little") / 2.0 ** 64
        g = math.sqrt(-2 * math.log(u1)) * math.cos(2 * math.pi * u2)
        out.append(round(g * sigma) % R.q)
    return out


def gauss(R, sigma, rng):
    return [round(rng.gauss(0, sigma)) % R.q for _ in range(R.d)]


class C1Key:
    """Master key of C1's shape, sampled centrally (the DKG is not the object of this prototype)."""

    def __init__(self, R, beta, sigma_s, rng):
        self.R, self.beta = R, beta
        self.a = [rng.randrange(R.q) for _ in range(R.d)]
        self.t = [rng.randrange(R.q) for _ in range(R.d)]
        self.s = gauss(R, sigma_s, rng)
        self.sp = gauss(R, sigma_s, rng)
        beta_poly = [beta % R.q] + [0] * (R.d - 1)
        self.b = R.sub(beta_poly, R.add(R.mul(self.a, self.s), self.sp))

    def h(self, ident):
        return hash_uniform(self.R, b"c1/hid", ident)

    def decomp(self, x):
        """Decomp_beta coefficient-wise: x = beta*c0 + c1, |c1| <= beta/2."""
        R, B = self.R, self.beta
        c0, c1 = [], []
        for v in x:
            v = R.c(v)
            hi = (v + B // 2) // B
            lo = v - hi * B
            c0.append(hi % R.q)
            c1.append(lo % R.q)
        return c0, c1

    def complete(self, ident, z1, c0, z3):
        R = self.R
        z0 = R.sub(self.t, R.add(R.add(R.mul(self.a, z1), R.mul(self.b, c0)), R.mul(self.h(ident), z3)))
        return z0

    def key_relation_holds(self, ident, zbar):
        R = self.R
        z0, z1, c0, z3 = zbar
        lhs = R.add(R.add(z0, R.mul(self.a, z1)), R.add(R.mul(self.b, c0), R.mul(self.h(ident), z3)))
        return lhs == [x % R.q for x in self.t]

    def encrypt(self, ident, bits, rng, sigma_r=1.0, sigma_e=3.2):
        R = self.R
        r = gauss(R, sigma_r, rng)
        e = [gauss(R, sigma_e, rng) for _ in range(4)]
        h = self.h(ident)
        msg = [(R.q // 2) * bt for bt in bits] + [0] * (R.d - len(bits))
        return (R.add(R.mul(self.a, r), e[0]), R.add(R.mul(self.b, r), e[1]),
                R.add(R.mul(h, r), e[2]), R.add(R.add(R.mul(self.t, r), e[3]), msg))

    def decrypt(self, zbar, ct, nbits):
        R = self.R
        z0, z1, c0, z3 = zbar
        u0, u1, u2, v = ct
        x = R.sub(v, R.add(R.add(R.mul(u0, z1), R.mul(u1, c0)), R.mul(u2, z3)))
        bits = [1 if abs(R.c(xi)) > R.q // 4 else 0 for xi in x[:nbits]]
        noise = max(abs(R.c(xi - (R.q // 2) * bt)) for xi, bt in zip(x[:nbits], bits))
        return bits, noise


def lagrange_at0(points, q):
    lam = []
    for i in points:
        num = den = 1
        for j in points:
            if j != i:
                num = num * j % q
                den = den * (j - i) % q
        lam.append(num * pow(den, -1, q) % q)
    return lam


def shamir(R, secret, f, points, rng):
    """Degree-f Shamir sharing over Z_q, coefficient-wise. Returns ({point: share}, coeff polys)."""
    coeffs = [secret] + [[rng.randrange(R.q) for _ in range(R.d)] for _ in range(f)]
    shares = {}
    for x in points:
        acc = R.zero()
        for c in reversed(coeffs):
            acc = R.add(R.smul(x, acc), c)
        shares[x] = acc
    return shares
