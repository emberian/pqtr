"""Shared-randomness multi-recipient K-PKE at ML-KEM-768 parameters, and two
insider attacks on it in the threshold setting.

The construction: one public matrix A per slot (A = ExpandA(rho_slot)), keys
t_i = A s_i + e_i, and for a vector of messages m_i one shared
(r, e1): u = A^T r + e1 is sent once, v_i = t_i^T r + e2_i + round(q/2) m_i
per recipient. Compression as ML-KEM-768 (du = 10, dv = 4, eta = 2, k = 3).

Run: python3 -I shared_randomness.py [--seed N] [--quick]

Attack 1 (rogue keys). A recipient that registers t = (c, 0, 0) learns
c r_0 + noise from its own v and decodes r_0 exactly. Three such keys give
r, after which every other recipient's v_i opens.

Attack 2 (honest keys, opened recipients). A recipient whose seed is known
(released or corrupted) learns
    v_j' - s_j^T u' - round(q/2) m_j = e_j^T r - s_j^T e1' + e2_j + err_j
with no reduction mod q: an integer-LWE sample in the shared (r, e1').
Least squares over enough opened recipients recovers (r, e1') exactly.

This is research code. It uses numpy's generator, not a CSPRNG, and
schoolbook negacyclic products in place of the NTT; the arithmetic is the
same ring R_q = Z_q[X]/(X^256 + 1).
"""

import argparse
import sys

import numpy as np

Q, N, K, ETA, DU, DV = 3329, 256, 3, 2, 10, 4
HALF = (Q + 1) // 2


def cbd(rng, shape):
    bits = rng.integers(0, 2, size=shape + (2 * ETA,))
    return bits[..., :ETA].sum(-1) - bits[..., ETA:].sum(-1)


def negacyclic(a):
    """Matrix M with M @ b == a * b mod (X^256 + 1), over the integers."""
    m = np.empty((N, N), dtype=np.int64)
    for i in range(N):
        col = np.roll(a, i)
        col[:i] *= -1
        m[:, i] = col
    return m


def mul(a, b):
    full = np.convolve(a, b)
    out = full[:N].copy()
    out[: len(full) - N] -= full[N:]
    return out


def centered(x):
    x = np.mod(x, Q)
    return np.where(x > Q // 2, x - Q, x)


def compress(x, d):
    return np.mod(np.floor((np.mod(x, Q) * (1 << d)) / Q + 0.5).astype(np.int64), 1 << d)


def decompress(y, d):
    return np.floor(y * Q / (1 << d) + 0.5).astype(np.int64)


def matvec_t(A, r):
    """A^T r for A a K x K matrix of polynomials."""
    return np.array([sum(mul(A[i][j], r[i]) for i in range(K)) for j in range(K)])


def keygen(rng, A):
    s = cbd(rng, (K, N))
    e = cbd(rng, (K, N))
    t = np.array([np.mod(sum(mul(A[i][j], s[j]) for j in range(K)) + e[i], Q) for i in range(K)])
    return t, s, e


def encrypt(rng, A, keys, messages):
    r = cbd(rng, (K, N))
    e1 = cbd(rng, (K, N))
    u = np.mod(matvec_t(A, r) + e1, Q)
    vs = []
    for t, m in zip(keys, messages):
        e2 = cbd(rng, (N,))
        v = np.mod(sum(mul(t[i], r[i]) for i in range(K)) + e2 + HALF * m, Q)
        vs.append(compress(v, DV))
    return compress(u, DU), vs, r


def decrypt(s, cu, cv):
    u = decompress(cu, DU)
    v = decompress(cv, DV)
    w = centered(v - sum(mul(s[i], u[i]) for i in range(K)))
    return (np.abs(w) > Q // 4).astype(np.int64)


def open_with_r(t, r, cv):
    v = decompress(cv, DV)
    w = centered(v - sum(mul(t[i], r[i]) for i in range(K)))
    return (np.abs(w) > Q // 4).astype(np.int64)


def rogue_key_attack(rng, A, honest):
    """Three rogue recipients recover r; then every honest share opens."""
    c = 333
    rogue = []
    for i in range(K):
        t = np.zeros((K, N), dtype=np.int64)
        t[i, 0] = c
        rogue.append(t)
    keys = [h[0] for h in honest] + rogue
    messages = [rng.integers(0, 2, N) for _ in keys]
    cu, vs, r_true = encrypt(rng, A, keys, messages)
    # Candidate values c*x + HALF*b for x in [-2, 2], b in {0, 1}.
    cands = [(x, b, (c * x + HALF * b) % Q) for x in range(-ETA, ETA + 1) for b in (0, 1)]
    r_hat = np.zeros((K, N), dtype=np.int64)
    for i in range(K):
        v = decompress(vs[len(honest) + i], DV)
        for k in range(N):
            dist = [abs(centered(v[k] - val)) for (_, _, val) in cands]
            r_hat[i, k] = cands[int(np.argmin(dist))][0]
    recovered_r = bool((r_hat == r_true).all())
    opened = [
        bool((open_with_r(h[0], r_hat, vs[j]) == messages[j]).all()) for j, h in enumerate(honest)
    ]
    return recovered_r, opened


def ilwe_attack(rng, A, n_open, n_honest=4):
    """Opened recipients (seeds known) recover the shared (r, e1') by least squares."""
    opened = [keygen(rng, A) for _ in range(n_open)]
    honest = [keygen(rng, A) for _ in range(n_honest)]
    keys = [o[0] for o in opened] + [h[0] for h in honest]
    messages = [rng.integers(0, 2, N) for _ in keys]
    cu, vs, r_true = encrypt(rng, A, keys, messages)
    u_dec = decompress(cu, DU)
    e1p_true = centered(u_dec - matvec_t(A, r_true))
    dim = 2 * K * N
    xtx = np.zeros((dim, dim))
    xty = np.zeros(dim)
    for j, (t, s, e) in enumerate(opened):
        m = decrypt(s, cu, vs[j])
        if not (m == messages[j]).all():
            raise RuntimeError("honest decryption failed")
        v = decompress(vs[j], DV)
        y = centered(v - sum(mul(s[i], u_dec[i]) for i in range(K)) - HALF * m)
        X = np.hstack([negacyclic(e[i]) for i in range(K)] + [-negacyclic(s[i]) for i in range(K)])
        xtx += X.T.astype(float) @ X.astype(float)
        xty += X.T.astype(float) @ y.astype(float)
    w = np.linalg.solve(xtx, xty)
    w_round = np.rint(w).astype(np.int64)
    truth = np.concatenate([r_true.reshape(-1), e1p_true.reshape(-1)])
    r_ok = int((w_round[: K * N] == truth[: K * N]).sum())
    shares = 0
    if r_ok == K * N:
        r_hat = w_round[: K * N].reshape(K, N)
        shares = sum(
            bool((open_with_r(h[0], r_hat, vs[n_open + j]) == messages[n_open + j]).all())
            for j, h in enumerate(honest)
        )
    return r_ok, float(np.abs(w - truth).max()), shares, n_honest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()
    rng = np.random.default_rng(args.seed)
    A = rng.integers(0, Q, size=(K, K, N))

    honest = [keygen(rng, A) for _ in range(5)]
    messages = [rng.integers(0, 2, N) for _ in honest]
    cu, vs, _ = encrypt(rng, A, [h[0] for h in honest], messages)
    ok = all((decrypt(h[1], cu, vs[j]) == messages[j]).all() for j, h in enumerate(honest))
    print(f"correctness: 5 recipients decrypt their own message: {ok}")
    print(f"sizes: u = {K * N * DU // 8} B once per matrix, v = {N * DV // 8} B per recipient")

    recovered, opened = rogue_key_attack(rng, A, honest)
    print(f"rogue keys: 3 keys t=(333,0,0)-shaped recover r exactly: {recovered}; "
          f"honest recipients opened: {sum(opened)}/{len(opened)}")

    sizes = [64, 128] if args.quick else [64, 128, 256, 384, 512, 1024]
    for n_open in sizes:
        r_ok, max_err, shares, n_h = ilwe_attack(rng, A, n_open)
        print(f"honest keys, {n_open:4d} opened: r coefficients recovered {r_ok}/{K * N}, "
              f"max |w - truth| {max_err:.3f}, unopened recipients decrypted {shares}/{n_h}")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
