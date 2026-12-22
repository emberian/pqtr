#!/usr/bin/env python3
"""Reference model of the anticipated-key threshold IBE (construction S of REPORT.md).

Not constant time, not a secure implementation: floating-point Gaussians, no FO re-encryption check,
no key proofs. It exists to check correctness, noise margins and the two algebraic failure modes
(two releases on one pair; wrong identity) at the real ring and modulus.

Ring R_q = Z_q[X]/(X^256+1), q = 2^25 - 2^12 + 1 (the mmCipher-128 modulus), module rank K.
  pp            : Abar in R_q^{K x K}
  slot key pair : a = Abar^T x + x',  b = Abar^T y + y'          (x, x', y, y' ternary)
  identity key  : u = a + c*b,  c = +-X^j derived from H(member, slot, id)
  released key  : z = x + c*y   (then u - Abar^T z = x' + c*y' is short: anyone can check it)
  ciphertext    : c1 = Abar r + e1 (compressed to DU bits),
                  v_i = <u_i, r> + y_i + (q/2) share_i (compressed to DV bits), y_i flooding noise
Run:  python3 stibe.py [N] [t]        (plain python3 + numpy)
      sage -python stibe.py gamma     (dense small-coefficient layer; needs fpylll)
"""
import sys, hashlib, json
import numpy as np

D = 256
Q = 33550337
K = 4
DU, DV, DP = 11, 2, 0           # bits kept: c1 -> DU, v_i -> DV; DP = low bits dropped from published columns.
                                # DP must stay 0: a rounded column makes the rounding error a known hint coefficient
                                # on r that the flooding does not cover (column_rounding_lsq.py, REPORT.md section 4.3)
S0 = 15.9 / np.sqrt(2 * np.pi)  # std of r, e1 (mmCipher gives Gaussian width 15.9)
rng = np.random.default_rng(20261221)

def rmul(f, g):
    """negacyclic product in Z[X]/(X^D+1), exact in int64 for |f| < 2^25, |g| small or one reduction step"""
    full = np.convolve(f.astype(object), g.astype(object))
    res = full[:D].copy(); res[:D - 1] -= full[D:]
    return np.array([int(v) % Q for v in res], dtype=np.int64)

def cen(f):
    f = np.mod(f, Q); return np.where(f > Q // 2, f - Q, f)

def mat_T_vec(A, v):   # A^T v, A: K x K x D
    return np.array([sum(rmul(A[i][j], v[i]) for i in range(K)) % Q for j in range(K)])

def mat_vec(A, v):
    return np.array([sum(rmul(A[i][j], v[j]) for j in range(K)) % Q for i in range(K)])

def inner(u, v):
    return sum(rmul(u[i], v[i]) for i in range(K)) % Q

def ternary(shape): return rng.integers(-1, 2, size=shape).astype(np.int64)
def gauss(shape, std): return np.rint(rng.normal(0, std, size=shape)).astype(np.int64)

def challenge(member, slot, ident):
    h = hashlib.shake_256(b"stibe-c" + member.to_bytes(4, "big") + slot.to_bytes(8, "big") + ident).digest(2)
    j = h[0]; sign = 1 if h[1] & 1 else -1
    c = np.zeros(D, dtype=np.int64); c[j] = sign
    return c

def drop_bits(col, bits):
    """publish a column with its low bits dropped (rounded); the rounding error joins the key error"""
    if bits == 0: return col % Q
    return (np.rint(col / (1 << bits)).astype(np.int64) << bits) % Q

def slot_keygen(Abar):
    x, x1, y, y1 = (ternary((K, D)) for _ in range(4))
    a = drop_bits((mat_T_vec(Abar, x) + x1) % Q, DP)
    b = drop_bits((mat_T_vec(Abar, y) + y1) % Q, DP)
    return (a, b), (x, y)

def id_pub(pk, c): return np.array([(pk[0][i] + rmul(pk[1][i], c)) % Q for i in range(K)])
def id_sec(sk, c): return np.array([sk[0][i] + cen(rmul(sk[1][i], c)) for i in range(K)])

def release_ok(Abar, u, z, bound):
    return np.abs(z).max() <= 2 and np.abs(cen(u - mat_T_vec(Abar, z % Q))).max() <= bound

def comp(v, bits): return np.rint(v * (1 << bits) / Q).astype(np.int64) % (1 << bits)
def decomp(v, bits): return np.rint(v * Q / (1 << bits)).astype(np.int64) % Q

# GF(2^8) Shamir, bytewise
EXP = [0] * 512; LOG = [0] * 256
_x = 1
for _i in range(255):          # powers of the generator 3 in GF(2^8) mod x^8+x^4+x^3+x+1
    EXP[_i] = _x; LOG[_x] = _i
    _x ^= _x << 1
    if _x & 0x100: _x ^= 0x11b
for _i in range(255, 512): EXP[_i] = EXP[_i - 255]
def gmul(a, b): return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]
def gdiv(a, b): return 0 if a == 0 else EXP[(LOG[a] - LOG[b]) % 255]
def shamir_share(secret, n, t):
    coeffs = [list(secret)] + [list(rng.integers(0, 256, size=len(secret))) for _ in range(t - 1)]
    out = []
    for i in range(1, n + 1):
        acc = [0] * len(secret)
        for cf in reversed(coeffs):
            acc = [gmul(v, i) ^ int(w) for v, w in zip(acc, cf)]
        out.append(bytes(acc))
    return out
def shamir_open(points):
    xs = [p[0] for p in points]; res = [0] * len(points[0][1])
    for xi, yi in points:
        lam = 1
        for xj in xs:
            if xj != xi: lam = gmul(lam, gdiv(xj, xi ^ xj))
        res = [r ^ gmul(lam, v) for r, v in zip(res, yi)]
    return bytes(res)

def bits_of(b): return np.unpackbits(np.frombuffer(b, dtype=np.uint8)).astype(np.int64)
def bytes_of(bits): return np.packbits(bits.astype(np.uint8)).tobytes()

def encrypt(Abar, upubs, shares, s1_std):
    r = gauss((K, D), S0); e1 = gauss((K, D), S0)
    c1 = comp((mat_vec(Abar, r) + e1) % Q, DU)
    vs = []
    for u, sh in zip(upubs, shares):
        y = gauss(D, s1_std)
        vs.append(comp((inner(u, r) + y + (Q // 2) * bits_of(sh)) % Q, DV))
    return c1, vs

def decrypt_share(c1, v, z):
    w = cen(decomp(v, DV) - inner(decomp(c1, DU), z % Q))
    return bytes_of((np.rint(w * 2 / Q).astype(np.int64)) % 2), w

def run_basic(N, t):
    out = {}
    Abar = rng.integers(0, Q, size=(K, K, D)).astype(np.int64)
    slot, ident = 4242, hashlib.sha256(b"block B[n]").digest()
    s1_std = 15.9 * np.sqrt(N * 2 * K) * (2 * D) / np.sqrt(2 * np.pi)   # sigma_1 = sigma_0 sqrt(B), B = N(2K)(2D)^2
    out["sigma1_std"] = float(s1_std); out["N"] = N; out["t"] = t
    keys = [slot_keygen(Abar) for _ in range(N)]
    cs = [challenge(i, slot, ident) for i in range(N)]
    upubs = [id_pub(keys[i][0], cs[i]) for i in range(N)]
    secret = bytes(rng.integers(0, 256, size=32).astype(np.uint8))
    shares = shamir_share(secret, N, t)
    c1, vs = encrypt(Abar, upubs, shares, s1_std)
    zs = [id_sec(keys[i][1], cs[i]) for i in range(N)]
    bound = 2 + (2 * (1 << (DP - 1)) if DP else 0)
    out["release_checks_pass"] = all(release_ok(Abar, upubs[i], zs[i], bound) for i in range(N))
    opened, worst = [], 0
    bad = 0
    for i in range(N):
        sh, w = decrypt_share(c1, vs[i], zs[i])
        # distance of the decryption value from the nearest multiple of q/2, relative to q/4
        dist = np.abs(((w + Q // 4) % (Q // 2)) - Q // 4).max(); worst = max(worst, int(dist))
        bad += sh != shares[i]; opened.append((i + 1, sh))
    out["wrong_shares"] = int(bad); out["worst_noise_over_q4"] = worst / (Q / 4)
    pick = [opened[i] for i in rng.choice(N, size=t, replace=False)]
    out["secret_recovered_from_t"] = shamir_open(pick) == secret
    out["secret_from_t_minus_1_matches"] = shamir_open(pick[:-1]) == secret
    # a key for another identity at the same slot does not open the share
    other = hashlib.sha256(b"block B'[n], equivocated").digest()
    c_other = challenge(0, slot, other)
    if not np.array_equal(c_other, cs[0]):
        z_other = id_sec(keys[0][1], c_other)
        sh, _ = decrypt_share(c1, vs[0], z_other)
        out["other_identity_key_opens_share"] = sh == shares[0]
        out["other_identity_key_passes_check"] = bool(release_ok(Abar, upubs[0], z_other, bound))
        # two releases on one pair: y = (z - z')/(c - c') over Q[X]/(X^D+1), then every identity of the slot opens
        dz = (zs[0] - z_other).astype(float); dc = (cs[0] - c_other).astype(float)
        tw = np.exp(1j * np.pi * np.arange(D) / D)
        fy = np.fft.fft(dz * tw, axis=1) / np.fft.fft(dc * tw)
        y_rec = np.rint((np.fft.ifft(fy, axis=1) / tw).real).astype(np.int64)
        out["two_releases_recover_y"] = bool(np.array_equal(y_rec, keys[0][1][1]))
    sizes = {"c1_bytes": K * D * DU // 8, "per_member_bytes": D * DV // 8,
             "column_bytes": K * D * (25 - DP) // 8, "pair_bytes": 2 * K * D * (25 - DP) // 8, "released_key_bytes": K * D * 3 // 8}
    sizes["ciphertext_bytes"] = sizes["c1_bytes"] + N * sizes["per_member_bytes"]
    out["sizes"] = sizes
    return out

def run_gamma():
    """Dense small-coefficient layer: J components v_j = <sum_i G[j,i] u_i, r> + y_j + (q/2) kappa.
    For an absent set T find short lam with lam^T G[:,T] = 0 and sum(lam) odd; the single combined key
    Z = sum_i (lam^T G)_i z_i opens sum_j lam_j v_j.  Measures the size of lam and of lam^T G."""
    from fpylll import IntegerMatrix, LLL
    res = []
    N = 128
    for a, mult in [(6, 2.0), (13, 2.0), (13, 1.5), (26, 2.0), (26, 1.5), (42, 2.0), (42, 1.5), (42, 1.25)]:
        J = int(round(mult * a))
        G = rng.integers(-1, 2, size=(J, N)).astype(np.int64)
        T = rng.choice(N, size=a, replace=False)
        W = 1 << 20
        B = IntegerMatrix(J, J + a)
        for j in range(J):
            B[j, j] = 1
            for k, i in enumerate(T): B[j, J + k] = int(W * G[j, i])
        LLL.reduction(B)
        best = None
        for j in range(J):
            row = [B[j, k] for k in range(J + a)]
            if any(row[J:]): continue
            lam = np.array(row[:J], dtype=np.int64)
            if int(lam.sum()) % 2 == 0: continue
            if best is None or (lam @ lam) < (best @ best): best = lam
        if best is None:
            res.append({"N": N, "absent": a, "J": J, "found": False}); continue
        coef = best @ G
        res.append({"N": N, "absent": a, "J": J, "found": True, "lam_l2": float(np.sqrt(best @ best)),
                    "lam_l1": int(np.abs(best).sum()), "max_coef": int(np.abs(coef).max()),
                    "coef_l2": float(np.sqrt(coef @ coef)), "zero_on_absent": bool((coef[T] == 0).all())})
    return res

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "gamma":
        print(json.dumps(run_gamma(), indent=1))
    else:
        N = int(sys.argv[1]) if len(sys.argv) > 1 else 128
        t = int(sys.argv[2]) if len(sys.argv) > 2 else (2 * N) // 3 + 1
        print(json.dumps(run_basic(N, t), indent=1))
