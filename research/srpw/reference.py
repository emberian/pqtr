"""Binary oracle for the Rust test. Use the original ring, challenge,
sharing, interpolation and rounding routines, with matching coin streams
and the sum-of-3-ternaries mask distribution.
Run through cargo test with NumPy available to python3.
"""
import hashlib
import math
from pathlib import Path
import struct
import sys

import numpy as np

research = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(research / name) for name in ("ef-beyond", "silent-tibe")]
import rpw
import stibe

N, T, K, D, Q = 256, 171, 4, 256, 67104769
BITS, DU = 26, 12
rpw.K, rpw.D, rpw.Q = K, D, Q
stibe.K, stibe.D, stibe.Q = K, D, Q
slot, ident = 4242, bytes([7]) * 32
seed = bytes([2]) * 32
domain = hashlib.shake_256(b"srpw/1/setup" + seed + struct.pack("<IBBB", N, K, BITS, DU)).digest(32)


def pack(values, width):
    values = np.asarray(values, dtype=np.int64).reshape(-1)
    assert np.all((0 <= values) & (values < 1 << width))
    bits = (values[:, None] >> np.arange(width)) & 1
    return np.packbits(bits.astype(np.uint8), bitorder="little").tobytes()


def matrix():
    data = hashlib.shake_256(b"srpw/1/matrix" + domain).digest(8 * K * K * D)
    a = np.frombuffer(data, dtype="<u4").astype(np.int64) >> (32 - BITS)
    return a[a < Q][: K * K * D].reshape(K, K, D)


def gf512_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x200:
            a ^= 0x211          # x^9 + x^4 + 1
    return r


def challenge(i, ident):
    """Member i's challenge: the i-th symbol of the Reed-Solomon codeword of the
    block hash over GF(2^9), k = 29, read as the signed monomial +-X^(y mod 256),
    sign + when bit 8 of y is set (src/index.rs, n <= 512)."""
    bits = int.from_bytes(ident, "little")
    msg = [(bits >> (9 * s)) & 511 for s in range(29)]
    y = 0
    for coeff in reversed(msg):
        y = gf512_mul(y, i) ^ coeff
    c = np.zeros(D, dtype=np.int64)
    c[y & 255] = 1 if y >> 8 else -1
    return c


def member(i):
    data = hashlib.shake_256(b"srpw/1/register" + domain + struct.pack(">QI", slot, i)
                             + bytes([3]) * 32).digest(16 * K * D)
    samples = np.frombuffer(data, dtype=np.uint8).astype(np.int64)
    x1, x2, x3, e1, e2, e3, y, f = (samples[samples < 255][: 8 * K * D] % 3 - 1).reshape(8, K, D)
    x = x1 + x2 + x3
    e = e1 + e2 + e3
    pk = ((rpw.mat_T_vec(A, x) + e) % Q, (rpw.mat_T_vec(A, y) + f) % Q)
    c = challenge(i, ident)
    z = rpw.id_sec((x, y), c)
    u = rpw.id_pub(pk, c) % Q
    if i == 0:
        assert np.array_equal(z, stibe.id_sec((x, y), c))
        assert np.array_equal(u, stibe.id_pub(pk, c) % Q)
        assert np.abs(z).max() <= 4 and np.abs(rpw.cen(u - rpw.mat_T_vec(A, z))).max() <= 4
    return pack(pk, BITS), pack(z + 4, 4), u, z


A = matrix()
pairs, releases, pubs, zs = zip(*(member(i) for i in range(N)))
directory = b"".join(pairs)
u_packed = b"".join(pack(u, BITS) for u in pubs)
roster = hashlib.shake_256(b"srpw/1/roster" + domain + struct.pack(">QIB", slot, T, 1)
                           + ident + u_packed).digest(32)
rpw.rng = np.random.default_rng(20261222)
key = rpw.rng.integers(0, 65536, 16).tolist()
shares = rpw.packed_share(key, N, T)
points = list(range(1, T + 1))
assert rpw.packed_open(list(zip(points, shares)), N) == key
values = rpw.interp_eval(points, shares[:T], range(N + 1, N + T + 1))
tape = np.array(values, dtype="<u2").tobytes()
coins = hashlib.shake_256(b"srpw/1/coins" + roster + ident + tape).digest(8 * (2 * K * D + 16 * N))
stream = iter(struct.iter_unpack("<QQ", coins))


def normals(count, std):
    out = []
    for _ in range(count // 2):
        a, b = ((v >> 12) + .5 for v in next(stream))
        radius = math.sqrt(-2 * math.log(a / 2**52)) * std
        angle = math.tau * (b / 2**52)
        out.extend([round(radius * math.cos(angle)), round(radius * math.sin(angle))])
    return np.array(out, dtype=np.int64)


r, e = (normals(K * D, rpw.S0).reshape(K, D) for _ in range(2))
c1 = rpw.comp((rpw.mat_vec(A, r) + e) % Q, DU)
c1d = rpw.decomp(c1, DU)
wraps = []
for u, z, share in zip(pubs, zs, shares):
    y = normals(16, rpw.S0 * math.sqrt(N * 2 * K) * (4 * D))
    bits = (share >> np.arange(16)) & 1
    v = rpw.comp((rpw.inner(u, r)[:16] + y + (Q // 2) * bits) % Q, 2)
    w = rpw.cen(rpw.decomp(v, 2) - rpw.inner(c1d, z)[:16])
    assert np.array_equal(np.rint(w * 2 / Q).astype(np.int64) % 2, bits)
    wraps.append(v)
sys.stdout.buffer.write(tape + directory + b"".join(releases) + pack(c1, DU) + pack(wraps, 2))
