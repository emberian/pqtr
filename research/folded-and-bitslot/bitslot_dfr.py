"""Decryption failure probability of stock ML-KEM-768 encapsulation (FIPS 203: r, e1, e2 from CBD_2,
d_u = 10, d_v = 4) against a key whose (s, e) coefficients are independent centred Binomial(S, 1/2),
the law bit-slot key generation produces. S = 4 is CBD_2, the FIPS 203 key.

The failure event for one message coefficient is |<e, r> - <s, e1 + c_u> + e2 + c_v| > q/4, with
c_u, c_v the rounding errors of Compress_{d_u}, Compress_{d_v} on a uniform input. The law of the
sum is computed exactly by convolution (the method of the Kyber team's failure script), and the
per-ciphertext figure is the union bound over 256 coefficients.
Usage: python3 -I bitslot_dfr.py"""
import math
import numpy as np

Q, N, K = 3329, 256, 3


def binom_centered(S):
    return {i - S // 2: math.comb(S, i) / 2 ** S for i in range(S + 1)}


def conv(a, b):
    r = {}
    for x, px in a.items():
        for y, py in b.items():
            r[x + y] = r.get(x + y, 0.0) + px * py
    return r


def prod(a, b):
    r = {}
    for x, px in a.items():
        for y, py in b.items():
            r[x * y] = r.get(x * y, 0.0) + px * py
    return r


def to_arr(d):
    lo, hi = min(d), max(d)
    a = np.zeros(hi - lo + 1)
    for x, p in d.items():
        a[x - lo] = p
    return a, lo


def conv_pow(d, e):
    a, lo = to_arr(d)
    res, rlo = np.array([1.0]), 0
    while e:
        if e & 1:
            res, rlo = np.convolve(res, a), rlo + lo
        a, lo = np.convolve(a, a), 2 * lo
        e >>= 1
    return res, rlo


def rounding_error(d):
    """Law of Decompress_d(Compress_d(x)) - x mod q, centred, for uniform x."""
    r = {}
    for x in range(Q):
        y = ((x << d) + Q // 2) // Q % (1 << d)
        z = (y * Q + (1 << (d - 1))) >> d
        e = (z - x + Q // 2) % Q - Q // 2
        r[e] = r.get(e, 0.0) + 1 / Q
    return r


def failure(key_law, eta=2, du=10, dv=4):
    r_law = binom_centered(2 * eta)
    e1 = conv(binom_centered(2 * eta), rounding_error(du))
    e2 = conv(binom_centered(2 * eta), rounding_error(dv))
    A, la = conv_pow(prod(key_law, r_law), N * K)              # <e, r>
    B, lb = conv_pow(prod(key_law, e1), N * K)                 # <s, e1 + c_u>
    C, lc = to_arr(e2)
    T = np.convolve(np.convolve(A, B), C)
    xs = np.arange(len(T)) + la + lb + lc
    return float(T[np.abs(xs) > Q / 4].sum()) * N, float((T * xs * xs).sum())


if __name__ == "__main__":
    print("S   key law                 variance  noise sd   failure per ciphertext")
    for S in (4, 6, 8, 10, 12, 14, 16):
        p, var = failure(binom_centered(S))
        print(f"{S:2d}  centred Binomial({S},1/2)  {S / 4:4.2f}      {var ** 0.5:6.1f}     2^{math.log2(p):.1f}"
              + ("   (FIPS 203 Table 1: 2^-164.8)" if S == 4 else ""))
