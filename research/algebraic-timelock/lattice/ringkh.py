"""Leveled key-homomorphic (BGG+ style) encodings over R_q = Z_q[X]/(X^N+1), and the
delay-encryption / time-lock puzzle built on them.

Research prototype for measurement. Not constant time, not a proof-driven parameterisation
(no noise flooding, error width 3.2 everywhere, one shared secret per ciphertext).

Ring elements are kept in the NTT domain as uint64 arrays of shape (k, N): one row per RNS
prime. q is the product of k primes p_j = 1 mod 2N below 2^pbits, so every product of two
residues fits a 64-bit word.

Gadget. The decomposition is per RNS residue ("RNS gadget"): for prime j and digit i,
    g_(j,i) = (q/p_j) * [(q/p_j)^-1 mod p_j] * B^i   (mod q),      B = 2^w,
which is B^i modulo p_j and 0 modulo every other prime. G^-1(a) writes each coefficient of
the centred residue (a mod p_j) in balanced base-B digits with a symmetric digit set (see
Ring.digits). Zero-mean digits matter: with residues in [0, p) (top digit of non-zero mean)
the measured error growth at N = 1024, w = 8 was 16.6 bits per round against 13.9 for
independent digits, and with the half-open digit set [-B/2, B/2) it was 14.1 against 11.0
at N = 4096, w = 4. ell = k * L1 digits, L1 = ceil((pbits+1)/w).

Encoding of a small integer x under the public row vector A in R_q^ell and secret s:
    c = s * (A + x*g) + e.
Linear maps act on (A, c, x) alike. Multiplication of wires a, b (x_b small):
    D    = G^-1(A_a)                (ell x ell small ring elements, g*D = A_a)
    A_ab = -A_b * D
    c_ab = x_b * c_a - c_b * D      = s*(A_ab + x_a x_b g) + (x_b e_a - e_b D).
"""
import hashlib
import math
import time

import numpy as np

U64 = np.uint64


def _is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _bitrev(i, bits):
    r = 0
    for _ in range(bits):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


class Counter:
    """Counts word operations of the homomorphic layer."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.pointwise = 0   # modular multiplications of two residues (NTT-domain products)
        self.butterfly = 0   # NTT butterflies (one modular multiplication each)
        self.decomp = 0      # residues decomposed into digits
        self.gates = 0       # multiplication gates

    def snapshot(self):
        return dict(pointwise=self.pointwise, butterfly=self.butterfly, decomp=self.decomp, gates=self.gates)


class Ring:
    def __init__(self, N, k, w, pbits=30):
        assert N & (N - 1) == 0
        self.N, self.k, self.w, self.pbits = N, k, w, pbits
        self.logN = N.bit_length() - 1
        self.B = 1 << w
        self.L1 = -(-(pbits + 1) // w)
        self.ell = k * self.L1
        self.primes = []
        c = ((1 << pbits) - 1) // (2 * N)
        while len(self.primes) < k:
            p = c * 2 * N + 1
            if p < (1 << pbits) and _is_prime(p):
                self.primes.append(p)
            c -= 1
        self.q = math.prod(self.primes)
        self.logq = math.log2(self.q)
        self.cnt = Counter()
        self._ties = {}
        self._fw, self._inv, self._ninv = [], [], []
        for p in self.primes:
            g = 2
            while True:
                psi = pow(g, (p - 1) // (2 * N), p)
                if pow(psi, N, p) == p - 1:
                    break
                g += 1
            ipsi = pow(psi, p - 2, p)
            fw = np.array([pow(psi, _bitrev(i, self.logN), p) for i in range(N)], dtype=U64)
            iv = np.array([pow(ipsi, _bitrev(i, self.logN), p) for i in range(N)], dtype=U64)
            self._fw.append(fw)
            self._inv.append(iv)
            self._ninv.append(U64(pow(N, p - 2, p)))
        # gadget g in the NTT domain: entry (j, i) is the constant B^i mod p_j on row j, zero elsewhere
        self.g = np.zeros((self.ell, k, N), dtype=U64)
        for j, p in enumerate(self.primes):
            for i in range(self.L1):
                self.g[j * self.L1 + i, j, :] = pow(self.B, i, p)
        # CRT constants
        self._crt = [(self.q // p) * pow(self.q // p, p - 2, p) for p in self.primes]

    # ---- transforms (one prime, leading batch dimensions allowed) ----
    def _ntt1(self, a, j):
        p = U64(self.primes[j])
        fw = self._fw[j]
        lead = a.shape[:-1]
        N = self.N
        t, m = N, 1
        while m < N:
            t >>= 1
            a = a.reshape(lead + (m, 2, t))
            S = fw[m:2 * m].reshape(m, 1)
            Uu = a[..., 0, :]
            V = (a[..., 1, :] * S) % p
            a = np.stack(((Uu + V) % p, (Uu + p - V) % p), axis=-2)
            m <<= 1
        self.cnt.butterfly += int(np.prod(lead, dtype=np.int64)) * (N // 2) * self.logN
        return a.reshape(lead + (N,))

    def _intt1(self, a, j):
        p = U64(self.primes[j])
        iv = self._inv[j]
        lead = a.shape[:-1]
        N = self.N
        t, m = 1, N
        while m > 1:
            h = m >> 1
            a = a.reshape(lead + (h, 2, t))
            S = iv[h:2 * h].reshape(h, 1)
            Uu = a[..., 0, :]
            V = a[..., 1, :]
            a = np.stack(((Uu + V) % p, ((Uu + p - V) * S) % p), axis=-2)
            t <<= 1
            m = h
        self.cnt.butterfly += int(np.prod(lead, dtype=np.int64)) * (N // 2) * self.logN
        return (a.reshape(lead + (N,)) * self._ninv[j]) % p

    def small_to_ntt(self, x):
        """x: signed integer coefficients, shape (..., N). Returns (..., k, N)."""
        out = np.empty(x.shape[:-1] + (self.k, self.N), dtype=U64)
        for j, p in enumerate(self.primes):
            out[..., j, :] = self._ntt1(np.mod(x, p).astype(U64), j)
        return out

    def to_coeff(self, a):
        """(..., k, N) NTT domain -> residues of the coefficients, same shape."""
        out = np.empty_like(a)
        for j in range(self.k):
            out[..., j, :] = self._intt1(a[..., j, :], j)
        return out

    def centered(self, a):
        """NTT-domain element(s) (..., k, N) -> Python-int coefficients centred mod q, object array (..., N)."""
        co = self.to_coeff(a)
        acc = np.zeros(co.shape[:-2] + (self.N,), dtype=object)
        for j in range(self.k):
            acc = acc + co[..., j, :].astype(object) * self._crt[j]
        acc = acc % self.q
        half = self.q // 2
        return np.where(acc > half, acc - self.q, acc)

    # ---- arithmetic ----
    def add(self, a, b):
        return (a + b) % self._pcol()

    def sub(self, a, b):
        pc = self._pcol()
        return (a + pc - b) % pc

    def neg(self, a):
        pc = self._pcol()
        return (pc - a) % pc

    def scal(self, x, a):
        """small signed integer times element(s)."""
        pc = self._pcol()
        if x >= 0:
            return (a * U64(x)) % pc
        return (pc - (a * U64(-x)) % pc) % pc

    def mul(self, a, b):
        self.cnt.pointwise += int(np.prod(np.broadcast_shapes(a.shape, b.shape), dtype=np.int64))
        return (a * b) % self._pcol()

    def _pcol(self):
        return np.array(self.primes, dtype=U64).reshape(self.k, 1)

    # ---- sampling ----
    def uniform(self, rng, lead=()):
        out = np.empty(lead + (self.k, self.N), dtype=U64)
        for j, p in enumerate(self.primes):
            out[..., j, :] = rng.integers(0, p, size=lead + (self.N,), dtype=np.int64).astype(U64)
        return out

    def ternary(self, rng, lead=()):
        return self.small_to_ntt(rng.integers(-1, 2, size=lead + (self.N,), dtype=np.int64))

    def gauss(self, rng, sigma, lead=()):
        return self.small_to_ntt(np.rint(rng.normal(0.0, sigma, size=lead + (self.N,))).astype(np.int64))

    # ---- gadget ----
    def digits(self, a, col=0):
        """a: one ring element (k, N), NTT domain. Returns balanced digits, int64 (ell, N),
        row j*L1+i = digit i of the centred residue modulo p_j.

        The digit set is [-B/2, B/2]: a digit congruent to B/2 is written as -B/2 or +B/2
        according to a fixed public pseudo-random bit indexed by (col, row, coefficient). With
        the half-open set [-B/2, B/2) every digit polynomial has mean -1/2 on every coefficient,
        i.e. a multiple of 1 + X + ... + X^(N-1), whose embedding at the root nearest 1 is about
        2N/pi instead of sqrt(N); the error then grows coherently in that slot. Measured at
        N = 4096, w = 4: 14.1 bits per round against 11.0 for independent digits."""
        co = self.to_coeff(a).astype(np.int64)
        out = np.empty((self.ell, self.N), dtype=np.int64)
        B, w, half = self.B, self.w, self.B >> 1
        tie = self._tie(col)
        for j, p in enumerate(self.primes):
            r = co[j].copy()
            r = r - (r > p // 2) * p                 # centred residue: the top digit is sign-symmetric
            for i in range(self.L1):
                row = j * self.L1 + i
                d = ((r + half) & (B - 1)) - half    # in [-B/2, B/2)
                d = d + B * ((d == -half) & tie[row])
                r = (r - d) >> w
                out[row] = d
            assert not r.any()
        self.cnt.decomp += self.k * self.N
        return out

    def _tie(self, col):
        t = self._ties.get(col)
        if t is None:
            t = np.random.default_rng(0x7163 + col).integers(0, 2, size=(self.ell, self.N), dtype=np.int64).astype(bool)
            self._ties[col] = t
        return t

    def digits_ntt(self, a, col=0):
        """G^-1 of one ring element, as (ell, k, N) in the NTT domain."""
        return self.small_to_ntt(self.digits(a, col))

    def vecs_times_ginv(self, vs, A):
        """vs: list of row vectors (ell, k, N). A: row vector (ell, k, N).
        Returns [v * G^-1(A) for v in vs], each (ell, k, N). Column by column to bound memory."""
        outs = [np.empty_like(A) for _ in vs]
        pc = self._pcol()
        for col in range(self.ell):
            Dn = self.digits_ntt(A[col], col)         # (ell, k, N): column `col` of D
            for o, v in zip(outs, vs):
                o[col] = ((v * Dn) % pc).sum(axis=0) % pc
                self.cnt.pointwise += v.size
        return outs

    def vec_times_col(self, v, u):
        """v: (ell, k, N); u: one ring element. Returns the ring element v * G^-1(u)."""
        Dn = self.digits_ntt(u)
        pc = self._pcol()
        self.cnt.pointwise += v.size
        return ((v * Dn) % pc).sum(axis=0) % pc


class Wire:
    __slots__ = ("A", "c", "x")

    def __init__(self, A, c=None, x=None):
        self.A, self.c, self.x = A, c, x


class KH:
    """Key-homomorphic evaluation. Works on public matrices alone (c is None) or on encodings."""

    def __init__(self, R):
        self.R = R

    def lin(self, terms):
        """terms: list of (small int, Wire)."""
        R = self.R
        A = None
        c = None
        x = 0
        have_c = all(w.c is not None for _, w in terms)
        have_x = all(w.x is not None for _, w in terms)
        for co, w in terms:
            A = R.scal(co, w.A) if A is None else R.add(A, R.scal(co, w.A))
            if have_c:
                c = R.scal(co, w.c) if c is None else R.add(c, R.scal(co, w.c))
            if have_x:
                x += co * w.x
        return Wire(A, c if have_c else None, x if have_x else None)

    def mul(self, a, b):
        """a*b; the error of b is multiplied by G^-1(A_a), the error of a by x_b only."""
        R = self.R
        R.cnt.gates += 1
        if b.c is not None:
            AD, cD = R.vecs_times_ginv([b.A, b.c], a.A)
            c = R.sub(R.scal(b.x, a.c), cD)
            return Wire(R.neg(AD), c, a.x * b.x)
        (AD,) = R.vecs_times_ginv([b.A], a.A)
        return Wire(R.neg(AD), None, None)


# ---------------------------------------------------------------------------------------
# A toy iterated function on d bits. One round is one multiplicative level:
#     y_i = mux(x_{i+1}; x_{i+2}, x_i) = x_i + x_{i+1} * (x_{i+2} - x_i),
# then a rotation by `rot` positions and a complement on the positions where the round
# constant has a one. It stands in for the transition circuit of a sequential function;
# nothing here claims that this particular function is sequential.
# ---------------------------------------------------------------------------------------
def round_consts(d, T, tag=b"atl-toy-rc"):
    out = []
    for r in range(T):
        h = hashlib.shake_256(tag + r.to_bytes(4, "big")).digest((d + 7) // 8)
        out.append([(h[i // 8] >> (i % 8)) & 1 for i in range(d)])
    return out


def f_plain(x, T, rot=3):
    d = len(x)
    rcs = round_consts(d, T)
    trace = [list(x)]
    for r in range(T):
        y = [x[i] + x[(i + 1) % d] * (x[(i + 2) % d] - x[i]) for i in range(d)]
        x = [y[(i + rot) % d] ^ rcs[r][i] for i in range(d)]
        trace.append(list(x))
    return x, trace


def f_wires(kh, one, wires, T, rot=3, on_round=None):
    d = len(wires)
    rcs = round_consts(d, T)
    for r in range(T):
        ys = []
        for i in range(d):
            a = wires[(i + 1) % d]
            L = kh.lin([(1, wires[(i + 2) % d]), (-1, wires[i])])
            ys.append(kh.lin([(1, wires[i]), (1, kh.mul(a, L))]))
        new = []
        for i in range(d):
            w = ys[(i + rot) % d]
            new.append(kh.lin([(1, one), (-1, w)]) if rcs[r][i] else w)
        wires = new
        if on_round is not None:
            on_round(r + 1, wires)
    return wires


# ---------------------------------------------------------------------------------------
# Delay encryption with a public session identifier alpha (the structure of Abram-Malavolta-
# Roy 2026/2094 section 4.3, on leveled encodings): the sender encrypts message bit i under
# both possible values of output bit i of f^T(alpha); only the branch that matches opens.
# ---------------------------------------------------------------------------------------
class DelayEnc:
    def __init__(self, R, d, T, seed=b"atl-pp", sigma=3.2, mbits=1):
        assert mbits <= R.N
        self.R, self.d, self.T, self.sigma, self.mbits = R, d, T, sigma, mbits
        self.kh = KH(R)
        rng = np.random.default_rng(int.from_bytes(hashlib.sha256(seed).digest()[:8], "big"))
        self.A_one = R.uniform(rng, (R.ell,))
        self.A_in = [R.uniform(rng, (R.ell,)) for _ in range(d)]
        self.A_out = None

    def setup(self):
        """Public, input independent: the output matrices of the T-round circuit."""
        outs = f_wires(self.kh, Wire(self.A_one), [Wire(A) for A in self.A_in], self.T)
        self.A_out = [w.A for w in outs]

    def encrypt(self, alpha, mu, rng, keep_secret=False, per_branch=False, useed=None):
        """mu: d rows of mbits bits, recovered from output position i (both branches of the
        position carry the same row). With per_branch, mu[i] = (row for output bit 0, row for
        output bit 1): two independent labels, of which the solver learns the one selected by
        output bit i. The payload masks u are expanded from the 32-byte useed."""
        R, d = self.R, self.d
        if useed is None:
            useed = bytes(rng.integers(0, 256, size=32, dtype=np.uint8))
        s = R.ternary(rng)
        e = R.gauss(rng, self.sigma, (d + 1, R.ell))
        c_one = R.add(R.mul(s, R.add(self.A_one, R.g)), e[0])
        c_in = []
        for j in range(d):
            A = R.add(self.A_in[j], R.g) if alpha[j] else self.A_in[j]
            c_in.append(R.add(R.mul(s, A), e[j + 1]))
        pay = []
        for i in range(d):
            row = []
            for b in (0, 1):
                u = self._u(useed, i, b)
                h = R.vec_times_col(self.A_out[i], u)
                if b:
                    h = R.add(h, u)
                m = self._msg_poly(mu[i][b] if per_branch else mu[i])
                row.append(R.add(R.add(R.mul(s, h), R.gauss(rng, self.sigma)), m))
            pay.append(row)
        ct = dict(c_one=c_one, c_in=c_in, pay=pay, useed=useed)
        if keep_secret:
            ct["_s"] = s
        return ct

    def _u(self, useed, i, b):
        h = hashlib.shake_256(b"atl-u" + useed + i.to_bytes(4, "big") + bytes([b])).digest(8)
        return self.R.uniform(np.random.default_rng(int.from_bytes(h, "big")))

    def _msg_poly(self, bits):
        """floor(q/2) * sum_n bits[n] X^n, NTT domain."""
        R = self.R
        bits = np.atleast_1d(np.asarray(bits, dtype=np.int64))
        co = np.zeros(R.N, dtype=np.int64)
        co[:len(bits)] = bits
        out = np.empty((R.k, R.N), dtype=U64)
        for j, p in enumerate(R.primes):
            out[j] = R._ntt1((co * ((R.q // 2) % p)).astype(U64), j)
        return out

    def extract(self, alpha, ct, on_round=None):
        """The long computation: the plain chain, and the encodings of its output bits."""
        one = Wire(self.A_one, ct["c_one"], 1)
        ins = [Wire(self.A_in[j], ct["c_in"][j], int(alpha[j])) for j in range(self.d)]
        return f_wires(self.kh, one, ins, self.T, on_round=on_round)

    def decrypt(self, outs, ct):
        """Returns (d rows of mbits bits, largest distance of a coefficient from its codeword)."""
        R = self.R
        mu, worst = [], 0
        for i, w in enumerate(outs):
            p = ct["pay"][i][w.x]
            v = R.sub(p, R.vec_times_col(w.c, self._u(ct["useed"], i, w.x)))
            co = R.centered(v)[:self.mbits]
            row = []
            for c0 in co:
                c0 = int(c0)
                dist0, dist1 = abs(c0), abs(abs(c0) - R.q // 2)
                row.append(1 if dist1 < dist0 else 0)
                worst = max(worst, min(dist0, dist1))
            mu.append(row)
        return mu, worst

    def noise(self, w, s):
        """Error of an encoding, first entry of the row vector: (max |e|, rms) as floats."""
        R = self.R
        A0 = w.A[0]
        if w.x:
            A0 = R.add(A0, R.scal(w.x, R.g[0]))
        e = R.centered(R.sub(w.c[0], R.mul(s, A0)))
        mx = max(abs(int(v)) for v in e)
        rms = math.sqrt(sum(int(v) * int(v) for v in e) / len(e))
        return mx, rms

    def ct_bytes(self):
        """bit-packed size: (d+1)*ell encoding entries and 2d payload elements, plus the seed."""
        R = self.R
        return ((self.d + 1) * R.ell + 2 * self.d) * R.N * math.ceil(R.logq) // 8 + 32


def noise_bits_per_round(N, ell, w):
    """Model: rms growth factor of one round of the toy function, in bits.
    New error = e_i + L*e_a - (e_{i+2} - e_i)*D with D balanced base-2^w digits."""
    F = math.sqrt(ell * N * (2 ** (2 * w)) / 12.0)
    return math.log2(math.sqrt(2.0) * F)


if __name__ == "__main__":
    # self-test at toy size
    R = Ring(N=64, k=3, w=8)
    rng = np.random.default_rng(1)
    a = R.uniform(rng)
    D = R.digits_ntt(a)
    back = (R.mul(R.g, D)).sum(axis=0) % R._pcol()
    assert (back == a).all(), "gadget identity g*G^-1(a) = a"
    d, T = 5, 3
    de = DelayEnc(R, d, T)
    t = time.time(); de.setup(); t_setup = time.time() - t
    alpha = [1, 0, 1, 1, 0]
    mu = [[0], [1], [1], [0], [1]]
    ct = de.encrypt(alpha, mu, rng, keep_secret=True)
    y, _ = f_plain(alpha, T)
    outs = de.extract(alpha, ct)
    assert [w.x for w in outs] == y
    assert all((w.A == A).all() for w, A in zip(outs, de.A_out)), "public matrices of setup and extraction agree"
    got, margin = de.decrypt(outs, ct)
    assert got == mu, (got, mu)
    print("self-test ok: N=64 k=3 w=8 d=5 T=3, log2 q = %.1f, decryption margin 2^%.1f of q/4 = 2^%.1f"
          % (R.logq, math.log2(max(margin, 1)), R.logq - 2))
