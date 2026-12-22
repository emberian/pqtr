"""The interpolation decoder of Guruswami and Xing (arXiv 1708.01070, section 7.1) for a Reed-Solomon
code over K = GF(3329^kappa) with evaluation points in GF(3329), run literally, and compared with the
syndrome decoder of release_decode.py on the same received words.

A row of kappa interleaved shares is one element of K = GF(3329)[u] / (u^kappa - 3). For s <= kappa and
e <= s (n - k) / (s + 1) wrong positions:
  Lemma 7.1  a nonzero Q = A_0(X) + A_1(X) Y_1 + ... + A_s(X) Y_s with deg A_0 <= D + k - 1,
             deg A_j <= D, D = floor((n - k + 1) / (s + 1)), and Q(x_i, y_i, y_i^q, ..., y_i^(q^(s-1))) = 0;
  Lemma 7.3  every f of degree < k within distance e satisfies A_0 + sum_j A_j f^(sigma^(j-1)) = 0;
  Lemma 7.4  so its constant term lies in a coset of ker B_0, B_0(X) = sum_j a_{j,0} X^(q^(j-1)), of
             dimension at most s - 1 over GF(3329).
The script checks the three statements on random structured errors and reports how the coset compares
with the one release_decode.candidate_coset returns (bound floor(e / (n - e - k + 1))).
Usage: python3 -I gx_check.py [trials] [seed]"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from gf import Q, mm, rref, kernel, affine_solve, vander
from release_decode import candidate_coset, share_rows
from fuzz_bound import random_errors
from bitslot import emul, NR


def mulmat(c):
    """kappa x kappa matrix over GF(q) of x -> c x on K."""
    kappa = len(c)
    M = np.zeros((kappa, kappa), dtype=np.int64)
    for i in range(kappa):
        unit = np.zeros(kappa, dtype=np.int64)
        unit[i] = 1
        M[:, i] = emul(c, unit)
    return M


def frob(y, j, kappa):
    """y^(q^j): coordinate i is multiplied by zeta^(i j), zeta = NR^((q-1)/kappa)."""
    zeta = pow(NR, (Q - 1) // kappa, Q)
    return y * np.array([pow(zeta, i * j, Q) for i in range(kappa)], dtype=np.int64) % Q


def gx_coset(xs, Y, k, s):
    """Y: n x kappa. Returns (f0, basis of ker B_0) for the constant term, following section 7.1."""
    n, kappa = Y.shape
    D = (n - k + 1) // (s + 1)
    nun = (D + k) + s * (D + 1)
    assert nun > n
    pw = vander(xs, D + k)
    M = np.zeros((n * kappa, nun * kappa), dtype=np.int64)
    I = np.eye(kappa, dtype=np.int64)
    for i in range(n):
        for d in range(D + k):
            M[i * kappa:(i + 1) * kappa, d * kappa:(d + 1) * kappa] = pw[i, d] * I
        for j in range(s):
            Mj = mulmat(frob(Y[i], j, kappa))
            for d in range(D + 1):
                c = (D + k + j * (D + 1) + d) * kappa
                M[i * kappa:(i + 1) * kappa, c:c + kappa] = pw[i, d] * Mj % Q
    ker = kernel(M)
    assert len(ker) >= kappa                                  # a K-subspace of dimension >= 1
    q = ker[0].reshape(nun, kappa)
    A0, A = q[:D + k], q[D + k:].reshape(s, D + 1, kappa)
    v = 0
    while not A0[v].any() and not (v <= D and A[:, v].any()):
        v += 1
    if v > D or not A[:, v].any():
        return None, None, D                                   # the lowest coefficient would force a_0 = 0
    zeta = pow(NR, (Q - 1) // kappa, Q)
    B0 = np.zeros((kappa, kappa), dtype=np.int64)
    for j in range(s):
        B0 = (B0 + mulmat(A[j, v]) * np.array([pow(zeta, i * j, Q) for i in range(kappa)], dtype=np.int64)[None, :]) % Q
    f0, N = affine_solve(B0.T, (-A0[v]) % Q)
    return f0, N, D


def main():
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    rng = np.random.default_rng(int(sys.argv[2]) if len(sys.argv) > 2 else 5)
    st = dict(trials=0, gx_dim_max=0, gx_bound_attained=0, syndrome_smaller=0, equal_dim=0, gx_smaller=0,
              syndrome_inside_gx=0, max_syndrome_dim=0)
    while st["trials"] < trials:
        kappa = int(rng.choice([2, 4, 8]))
        n = int(rng.integers(8, 31))
        e = int(rng.integers(1, (n - 1) // 2 + 1))
        Dsl = int(rng.integers(1, 5))                          # n - e - k
        k = n - e - Dsl
        if k < 1:
            continue
        s = next((s for s in range(1, kappa + 1) if e * (s + 1) <= s * (n - k)), None)
        if s is None:
            continue
        xs = rng.choice(np.arange(1, Q), n, replace=False).astype(np.int64)
        secret = rng.integers(0, Q, kappa, dtype=np.int64)
        Y, _ = share_rows(secret, k, xs, rng)
        bad = np.sort(rng.choice(n, e, replace=False))
        if rng.random() < 0.5:                                  # generic rank floor(e / (D + 1)): the worst case
            w = max(1, min(kappa, e // (Dsl + 1)))
            Y[bad] = (Y[bad] + mm(rng.integers(1, Q, (e, w)), rng.integers(0, Q, (w, kappa)))) % Q
        else:
            Y[bad] = (Y[bad] + random_errors(xs[bad], kappa, rng)) % Q
        f0, N, D = gx_coset(xs, Y, k, s)
        assert f0 is not None, "Lemma 7.4: no solution although the true polynomial is within distance e"
        diff = (secret - f0) % Q
        assert len(N) <= s - 1, ("Lemma 7.4: dimension above s - 1", len(N), s)
        assert len(rref(np.concatenate([N, diff[None, :]]))[1]) == len(N), "Lemma 7.3: true constant term outside the coset"
        s0, W, info = candidate_coset(xs, Y, k, e)
        assert len(rref(np.concatenate([W, ((secret - s0) % Q)[None, :]]))[1]) == len(W)
        assert len(W) <= e // (Dsl + 1)
        st["trials"] += 1
        st["gx_dim_max"] = max(st["gx_dim_max"], len(N))
        st["max_syndrome_dim"] = max(st["max_syndrome_dim"], len(W))
        st["gx_bound_attained"] += len(N) == s - 1 and s > 1
        st["syndrome_smaller"] += len(W) < len(N)
        st["equal_dim"] += len(W) == len(N)
        st["gx_smaller"] += len(N) < len(W)
        both = np.concatenate([N, W, ((s0 - f0) % Q)[None, :]])
        st["syndrome_inside_gx"] += len(rref(both)[1]) == len(N)
    print(st)


if __name__ == "__main__":
    main()
