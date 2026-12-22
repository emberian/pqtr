"""ML-KEM-768 (FIPS 203) in plain Python: enough of K-PKE and the KEM to generate keys, encapsulate
and decapsulate, and to check a secret vector against an encapsulation key. Checked against OpenSSL
by test_mlkem.py. Not constant time; research use only."""
import hashlib

Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4


def _brv7(i):
    return int(format(i, "07b")[::-1], 2)


ZETAS = [pow(17, _brv7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _brv7(i) + 1, Q) for i in range(128)]


def ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            z = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = z * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def intt(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            z = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = z * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def mul_ntt(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 % Q * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def sample_ntt(seed34):
    xof = hashlib.shake_128(seed34).digest(3 * 512)
    out = []
    pos = 0
    while len(out) < 256:
        if pos + 3 > len(xof):
            xof = hashlib.shake_128(seed34).digest(2 * len(xof))
        d1 = xof[pos] + 256 * (xof[pos + 1] % 16)
        d2 = xof[pos + 1] // 16 + 16 * xof[pos + 2]
        pos += 3
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < 256:
            out.append(d2)
    return out


def expand_matrix(rho):
    """A_hat[i][j] as in FIPS 203 Algorithm 13: XOF(rho || j || i)."""
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def cbd(buf, eta):
    bits = []
    for b in buf:
        for k in range(8):
            bits.append((b >> k) & 1)
    return [(sum(bits[2 * i * eta + j] for j in range(eta)) - sum(bits[2 * i * eta + eta + j] for j in range(eta))) % Q
            for i in range(256)]


def prf(eta, s, n):
    return hashlib.shake_256(s + bytes([n])).digest(64 * eta)


def byte_encode(f, d):
    acc = 0
    nbits = 0
    out = bytearray()
    for x in f:
        acc |= x << nbits
        nbits += d
        while nbits >= 8:
            out.append(acc & 255)
            acc >>= 8
            nbits -= 8
    return bytes(out)


def byte_decode(b, d):
    acc = int.from_bytes(b, "little")
    mask = (1 << d) - 1
    return [(acc >> (d * i)) & mask for i in range(256)]


def compress(x, d):
    return ((x << d) + Q // 2) // Q % (1 << d)


def decompress(y, d):
    return (y * Q + (1 << (d - 1))) >> d


def matvec(A, v):
    out = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = add(acc, mul_ntt(A[i][j], v[j]))
        out.append(acc)
    return out


def matTvec(A, v):
    out = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = add(acc, mul_ntt(A[j][i], v[j]))
        out.append(acc)
    return out


def pke_keygen(d):
    g = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = g[:32], g[32:]
    A = expand_matrix(rho)
    s = [cbd(prf(ETA1, sigma, i), ETA1) for i in range(K)]
    e = [cbd(prf(ETA1, sigma, K + i), ETA1) for i in range(K)]
    return ek_from_secret(rho, s, e), b"".join(byte_encode(ntt(x), 12) for x in s)


def ek_from_secret(rho, s, e):
    """ek = ByteEncode12(A_hat o NTT(s) + NTT(e)) || rho for coefficient-domain s, e (3 x 256)."""
    A = expand_matrix(rho)
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = [add(a, b) for a, b in zip(matvec(A, s_hat), e_hat)]
    return b"".join(byte_encode(x, 12) for x in t_hat) + rho


def pke_encrypt(ek, m, r):
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K:]
    A = expand_matrix(rho)
    y = [cbd(prf(ETA1, r, i), ETA1) for i in range(K)]
    e1 = [cbd(prf(ETA2, r, K + i), ETA2) for i in range(K)]
    e2 = cbd(prf(ETA2, r, 2 * K), ETA2)
    y_hat = [ntt(x) for x in y]
    u = [add(intt(x), e) for x, e in zip(matTvec(A, y_hat), e1)]
    mu = [decompress(b, 1) for b in byte_decode(m, 1)]
    acc = [0] * 256
    for j in range(K):
        acc = add(acc, mul_ntt(t_hat[j], y_hat[j]))
    v = add(add(intt(acc), e2), mu)
    c1 = b"".join(byte_encode([compress(x, DU) for x in p], DU) for p in u)
    c2 = byte_encode([compress(x, DV) for x in v], DV)
    return c1 + c2


def pke_decrypt(dk_pke, c):
    u = [[decompress(x, DU) for x in byte_decode(c[320 * i:320 * (i + 1)], DU)] for i in range(K)]
    v = [decompress(x, DV) for x in byte_decode(c[320 * K:], DV)]
    s_hat = [byte_decode(dk_pke[384 * i:384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * 256
    for j in range(K):
        acc = add(acc, mul_ntt(s_hat[j], ntt(u[j])))
    w = sub(v, intt(acc))
    return byte_encode([compress(x, 1) for x in w], 1)


def keygen(d, z):
    ek, dk_pke = pke_keygen(d)
    return ek, dk_pke + ek + hashlib.sha3_256(ek).digest() + z


def encaps(ek, m):
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    return g[:32], pke_encrypt(ek, m, g[32:])


def decaps(dk, c):
    dk_pke, ek, h, z = dk[:1152], dk[1152:2336], dk[2336:2368], dk[2368:]
    m = pke_decrypt(dk_pke, c)
    g = hashlib.sha3_512(m + h).digest()
    kbar = hashlib.shake_256(z + c).digest(32)
    return g[:32] if pke_encrypt(ek, m, g[32:]) == c else kbar


def key_residual(ek, s_hat):
    """Coefficient-domain (s, e) with e = NTT^-1(t_hat - A_hat o s_hat), entries centred mod Q."""
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    A = expand_matrix(ek[384 * K:])
    e_hat = [sub(a, b) for a, b in zip(t_hat, matvec(A, s_hat))]
    c = lambda p: [x - Q if x > Q // 2 else x for x in p]
    return [c(intt(x)) for x in s_hat], [c(intt(x)) for x in e_hat]


def key_valid(ek, s_hat, bound=2):
    s, e = key_residual(ek, s_hat)
    return all(abs(x) <= bound for p in s + e for x in p)


SPKI_PREFIX = bytes.fromhex("308204b2300b0609608648016503040402038204a100")
