#!/usr/bin/env python3
"""Ramp-packed sliced wraps (RPW): reference model at the real ring and modulus.

Construction S of ../silent-tibe (same keys, same c1, same flooding), with one change on the sender side:
  * the payload key kappa (256 bits) is split by PACKED Shamir sharing over GF(2^16): one polynomial of
    degree t-1 carries ell = 16 secret symbols, so each member's share is ONE 16-bit symbol;
  * member i's wrap v_i carries those 16 bits in coefficients 0..15 of <u_i, r> + y_i + (q/2) bits and nothing
    else is sent: 16 coefficients at DV = 2 bits, i.e. 4 bytes instead of 64.
Privacy: any t - ell shares are uniform whatever the secret (checked below by rank). t - j shares leave
  j*16 bits of kappa undetermined, so the brute-force privacy threshold for a 2^128 search is t - 8.
Reconstruction: any t shares.

Run:  python3 rpw.py [N] [t]      (numpy only; about a minute at N = 128)
"""
import sys, os, json, hashlib
import numpy as np

D, Q, K = 256, 33550337, 4
DU, DV = 11, 2
F_BITS = 16                       # share = one GF(2^16) symbol
ELL = 256 // F_BITS               # 16 secret symbols = 256-bit kappa
S0 = 15.9 / np.sqrt(2 * np.pi)
rng = np.random.default_rng(20261222)

# ---------- ring arithmetic: one operand is always small, so int64 convolution is exact ----------
def rmul(f, g):
    f = np.asarray(f, dtype=np.int64); g = np.asarray(g, dtype=np.int64)
    assert min(np.abs(f).max(initial=0), np.abs(g).max(initial=0)) < 1 << 12, "both operands large"
    full = np.convolve(f, g)
    res = full[:D].copy(); res[:D - 1] -= full[D:]
    return res % Q
def cen(f): f = np.mod(f, Q); return np.where(f > Q // 2, f - Q, f)
def mat_T_vec(A, v): return np.array([sum(rmul(A[i][j], v[i]) for i in range(K)) % Q for j in range(K)])
def mat_vec(A, v): return np.array([sum(rmul(A[i][j], v[j]) for j in range(K)) % Q for i in range(K)])
def inner(u, v): return sum(rmul(u[i], v[i]) for i in range(K)) % Q
def ternary(shape): return rng.integers(-1, 2, size=shape).astype(np.int64)
def gauss(shape, std): return np.rint(rng.normal(0, std, size=shape)).astype(np.int64)
def comp(v, bits): return np.rint(v * (1 << bits) / Q).astype(np.int64) % (1 << bits)
def decomp(v, bits): return np.rint(v * Q / (1 << bits)).astype(np.int64) % Q

def challenge(member, slot, ident):
    h = hashlib.shake_256(b"stibe-c" + member.to_bytes(4, "big") + slot.to_bytes(8, "big") + ident).digest(2)
    c = np.zeros(D, dtype=np.int64); c[h[0]] = 1 if h[1] & 1 else -1
    return c
def slot_keygen(A):
    x, x1, y, y1 = (ternary((K, D)) for _ in range(4))
    return ((mat_T_vec(A, x) + x1) % Q, (mat_T_vec(A, y) + y1) % Q), (x, y)
def id_pub(pk, c): return np.array([(pk[0][i] + rmul(pk[1][i], c)) % Q for i in range(K)])
def id_sec(sk, c): return np.array([sk[0][i] + cen(rmul(sk[1][i], c)) for i in range(K)])

# ---------- GF(2^16), primitive polynomial x^16 + x^12 + x^3 + x + 1 ----------
POLY, ORD = 0x1100B, (1 << 16) - 1
EXP = np.zeros(2 * ORD, dtype=np.int64); LOG = np.zeros(1 << 16, dtype=np.int64)
_x = 1
for _i in range(ORD):
    EXP[_i] = _x; LOG[_x] = _i
    _x <<= 1
    if _x & 0x10000: _x ^= POLY
assert _x == 1 and len(set(EXP[:ORD].tolist())) == ORD, "not primitive"
EXP[ORD:] = EXP[:ORD]
def gmul(a, b): return 0 if a == 0 or b == 0 else int(EXP[LOG[a] + LOG[b]])
def ginv(a): return int(EXP[(ORD - LOG[a]) % ORD])

def interp_eval(xs, ys, targets):
    """evaluate at each target the unique polynomial of degree < len(xs) through (xs, ys); barycentric"""
    w = []
    for k, xk in enumerate(xs):
        d = 1
        for m, xm in enumerate(xs):
            if m != k: d = gmul(d, xk ^ xm)
        w.append(ginv(d))
    out = []
    for x in targets:
        if x in xs: out.append(ys[xs.index(x)]); continue
        ell_x, acc = 1, 0
        for xk, yk, wk in zip(xs, ys, w):
            ell_x = gmul(ell_x, x ^ xk)
            acc ^= gmul(gmul(yk, wk), ginv(x ^ xk))
        out.append(gmul(ell_x, acc))
    return out

def secret_points(N): return [N + 1 + j for j in range(ELL)]
def packed_share(secret_syms, N, t):
    """degree t-1; values: secret at N+1..N+ELL, uniform at t-ELL fresh points; shares at 1..N"""
    sp = secret_points(N)
    rp = [N + ELL + 1 + k for k in range(t - ELL)]
    ys = list(secret_syms) + [int(v) for v in rng.integers(0, 1 << 16, size=t - ELL)]
    return interp_eval(sp + rp, ys, list(range(1, N + 1)))
def packed_open(points, N):
    xs = [p[0] for p in points]; ys = [p[1] for p in points]
    return interp_eval(xs, ys, secret_points(N))

def gf_rank(M):
    M = [list(r) for r in M]; rank, cols = 0, len(M[0]) if M else 0
    for c in range(cols):
        piv = next((r for r in range(rank, len(M)) if M[r][c]), None)
        if piv is None: continue
        M[rank], M[piv] = M[piv], M[rank]; inv = ginv(M[rank][c])
        M[rank] = [gmul(v, inv) for v in M[rank]]
        for r in range(len(M)):
            if r != rank and M[r][c]:
                f = M[r][c]; M[r] = [a ^ gmul(f, b) for a, b in zip(M[r], M[rank])]
        rank += 1
    return rank

def privacy_rank(N, t, T):
    """rank of the map (t-ELL random values) -> shares on T. Full rank |T| <=> shares on T are uniform for every secret."""
    sp = secret_points(N); rp = [N + ELL + 1 + k for k in range(t - ELL)]
    cols = []
    for k in range(t - ELL):                       # image of the k-th unit random value with secret 0
        ys = [0] * ELL + [1 if j == k else 0 for j in range(t - ELL)]
        cols.append(interp_eval(sp + rp, ys, [i + 1 for i in T]))
    M = [[cols[k][r] for k in range(t - ELL)] for r in range(len(T))]
    return gf_rank(M)

def run(N, t):
    global Q
    Q = 33550337 if N <= 256 else 67104769        # S's moduli: 2^25 - 2^12 + 1 up to N = 256, 2^26 - 2^12 + 1 above
    out = {"log2_q": round(float(np.log2(Q)), 2), "N": N, "t": t, "field_bits": F_BITS, "ell": ELL, "privacy_threshold_information_theoretic": t - ELL,
           "privacy_threshold_2^128_search": t - 128 // F_BITS}
    A = rng.integers(0, Q, size=(K, K, D)).astype(np.int64)
    slot, ident = 4242, hashlib.sha256(b"block B[n]").digest()
    s1_std = S0 * np.sqrt(N * 2 * K) * (2 * D)            # S's flooding (mmCipher Thm 5.2, L1 = 2d), kept unchanged
    keys = [slot_keygen(A) for _ in range(N)]
    cs = [challenge(i, slot, ident) for i in range(N)]
    ups = [id_pub(keys[i][0], cs[i]) for i in range(N)]
    zs = [id_sec(keys[i][1], cs[i]) for i in range(N)]
    kappa = [int(v) for v in rng.integers(0, 1 << 16, size=ELL)]
    shares = packed_share(kappa, N, t)
    # encrypt: one c1 shared by all, 16 coefficients per member
    r = gauss((K, D), S0); e1 = gauss((K, D), S0)
    c1 = comp((mat_vec(A, r) + e1) % Q, DU)
    vs = []
    for u, sh in zip(ups, shares):
        bits = np.array([(sh >> b) & 1 for b in range(F_BITS)], dtype=np.int64)
        y = gauss(F_BITS, s1_std)
        vs.append(comp((inner(u, r)[:F_BITS] + y + (Q // 2) * bits) % Q, DV))
    # decrypt each member's share with its released key
    c1d = decomp(c1, DU)
    got, worst, wrong = [], 0.0, 0
    for i in range(N):
        w = cen(decomp(vs[i], DV) - inner(c1d, zs[i])[:F_BITS])
        bits = (np.rint(w * 2 / Q).astype(np.int64)) % 2
        sh = int(sum(int(b) << j for j, b in enumerate(bits)))
        worst = max(worst, float(np.abs(((w + Q // 4) % (Q // 2)) - Q // 4).max()) / (Q / 4))
        wrong += sh != shares[i]; got.append((i + 1, sh))
    out["wrong_shares"] = int(wrong); out["worst_noise_over_q4"] = round(worst, 3)
    picks = [rng.choice(N, size=t, replace=False) for _ in range(3)]
    out["kappa_from_t_random_sets"] = [packed_open([got[j] for j in p], N) == kappa for p in picks]
    # t-1 shares: a second polynomial agrees on them (add c * Z_T) and gives another kappa
    T = list(picks[0][:t - 1]); xs = [got[j][0] for j in T]
    zT = interp_eval(xs + [N + 1], [0] * (t - 1) + [1], secret_points(N))     # Z_T scaled, value 1 at first secret point
    alt = [a ^ b for a, b in zip(kappa, zT)]
    out["t_minus_1_shares_consistent_with_other_kappa"] = alt != kappa and \
        packed_open([got[j] for j in T] + [(N + 1, alt[0])], N) == alt
    # privacy by rank: t - ELL shares uniform; t - ELL + 1 shares are not (they pin one symbol-combination)
    Tp = list(rng.choice(N, size=t - ELL + 1, replace=False))
    if N <= 256:                                   # cubic in t in pure Python; skipped above 256
        out["rank_on_t_minus_ell_shares"] = [privacy_rank(N, t, Tp[:t - ELL]), t - ELL]
        out["rank_on_t_minus_ell_plus_1_shares"] = [privacy_rank(N, t, Tp), t - ELL]
    # a key for another block hash of the same slot does not open the 16 bits
    c_o = challenge(0, slot, hashlib.sha256(b"equivocated sibling").digest())
    if not np.array_equal(c_o, cs[0]):
        w = cen(decomp(vs[0], DV) - inner(c1d, id_sec(keys[0][1], c_o))[:F_BITS])
        sh = int(sum(int(b) << j for j, b in enumerate((np.rint(w * 2 / Q).astype(np.int64)) % 2)))
        out["other_identity_key_opens_share"] = sh == shares[0]
    c1_bytes = K * D * DU // 8; pm = F_BITS * DV / 8
    out["sizes"] = {"c1_bytes": c1_bytes, "per_member_bytes": pm, "ciphertext_bytes_without_aead": c1_bytes + N * pm,
                    "S_per_member_bytes": D * DV // 8, "S_ciphertext_bytes": c1_bytes + N * D * DV // 8}
    return out

if __name__ == "__main__":
    N = int(sys.argv[1]) if len(sys.argv) > 1 else 128
    t = int(sys.argv[2]) if len(sys.argv) > 2 else (2 * N) // 3 + 1
    res = run(N, t)
    print(json.dumps(res, indent=1))
    os.makedirs(os.path.join(os.path.dirname(os.path.abspath(__file__)), "out"), exist_ok=True)
    json.dump(res, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", f"rpw-n{N}-t{t}.json"), "w"), indent=1)
