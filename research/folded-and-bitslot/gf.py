"""GF(3329) linear algebra on numpy arrays. Matrix products go through float64 BLAS (exact: every
partial sum stays below 2^53); elimination is int64."""
import numpy as np

Q = 3329


def mm(A, B):
    """(A @ B) mod Q for integer arrays with entries in [0, Q)."""
    A = np.asarray(A, dtype=np.float64)
    B = np.asarray(B, dtype=np.float64)
    assert A.shape[-1] < 8e8
    return np.rint(A @ B).astype(np.int64) % Q


def inv(a):
    return pow(int(a) % Q, Q - 2, Q)


def inv_vec(a):
    """Elementwise inverse mod Q (a nonzero)."""
    a = np.asarray(a, dtype=np.int64) % Q
    r = np.ones_like(a)
    e = Q - 2
    b = a.copy()
    while e:
        if e & 1:
            r = r * b % Q
        b = b * b % Q
        e >>= 1
    return r


def rref(M, ncols=None):
    """Reduced row echelon form mod Q, pivoting only in the first `ncols` columns.
    Returns (R, pivots) with R of shape (rank, C)."""
    M = np.array(M, dtype=np.int64) % Q
    R_, C = M.shape
    ncols = C if ncols is None else ncols
    piv = []
    r = 0
    for col in range(ncols):
        if r == R_:
            break
        nz = np.nonzero(M[r:, col])[0]
        if len(nz) == 0:
            continue
        k = r + int(nz[0])
        if k != r:
            M[[r, k]] = M[[k, r]]
        M[r] = M[r] * inv(M[r, col]) % Q
        fac = M[:, col].copy()
        fac[r] = 0
        idx = np.nonzero(fac)[0]
        if len(idx):
            M[idx] = (M[idx] - fac[idx, None] * M[r][None, :]) % Q
        piv.append(col)
        r += 1
    return M[:r], piv


def rank(M):
    return len(rref(M)[1])


def inv_mat(M):
    n = len(M)
    R, piv = rref(np.concatenate([M % Q, np.eye(n, dtype=np.int64)], axis=1), ncols=n)
    assert piv == list(range(n))
    return R[:, n:]


def rref_blocked(M, ncols=None, block=48):
    """Reduced row echelon form mod Q with the row updates done by BLAS (mm). Same result as rref:
    (R of shape (rank, C), pivot columns)."""
    M = np.array(M, dtype=np.int64) % Q
    R_, C = M.shape
    ncols = C if ncols is None else ncols
    piv = []
    r = 0
    for c0 in range(0, ncols, block):
        if r == R_:
            break
        c1 = min(c0 + block, ncols)
        panel = M[r:, c0:c1].copy()
        perm = np.arange(R_ - r)
        rk = 0
        pc = []
        for c in range(c1 - c0):
            nz = np.nonzero(panel[rk:, c])[0]
            if len(nz) == 0:
                continue
            k = rk + int(nz[0])
            if k != rk:
                panel[[rk, k]] = panel[[k, rk]]
                perm[[rk, k]] = perm[[k, rk]]
            panel[rk] = panel[rk] * inv(panel[rk, c]) % Q
            fac = panel[:, c].copy()
            fac[rk] = 0
            idx = np.nonzero(fac)[0]
            if len(idx):
                panel[idx] = (panel[idx] - fac[idx, None] * panel[rk][None, :]) % Q
            pc.append(c)
            rk += 1
            if rk == R_ - r:
                break
        if rk == 0:
            continue
        rows1 = r + perm[:rk]
        cols = c0 + np.array(pc)
        N1 = mm(inv_mat(M[np.ix_(rows1, cols)]), M[rows1])
        F = M[:, cols].copy()
        F[rows1] = 0
        M = (M - mm(F, N1)) % Q
        M[rows1] = N1
        rest = np.setdiff1d(np.arange(r, R_), rows1, assume_unique=True)
        M[r:] = M[np.concatenate([rows1, rest])]
        piv += [int(c) for c in cols]
        r += rk
    return M[:r], piv


def kernel(M):
    """Basis (rows) of {v : M v = 0}."""
    R, piv = rref_blocked(M)
    C = M.shape[1]
    free = np.setdiff1d(np.arange(C), piv)
    out = np.zeros((len(free), C), dtype=np.int64)
    out[np.arange(len(free)), free] = 1
    if len(piv):
        out[:, piv] = (-R[:, free].T) % Q
    return out


def affine_solve(A, b):
    """All x with x @ A = b: (x0, N) with N a basis of the left kernel of A, or (None, None)."""
    d = len(A)
    aug = np.concatenate([A.T % Q, (b % Q)[:, None]], axis=1)          # columns of A as equations
    R, piv = rref_blocked(aug) if aug.size > 40000 else rref(aug)
    if d in piv:
        return None, None
    x0 = np.zeros(d, dtype=np.int64)
    free = [c for c in range(d) if c not in piv]
    for i, c in enumerate(piv):
        x0[c] = R[i, d]
    N = np.zeros((len(free), d), dtype=np.int64)
    for a, c in enumerate(free):
        N[a, c] = 1
        for i, pcol in enumerate(piv):
            N[a, pcol] = (-R[i, c]) % Q
    return x0, N


def vander(xs, k, start=0):
    """Rows i, columns j: xs[i]^(start + j), j < k. start may be -1."""
    xs = np.asarray(xs, dtype=np.int64) % Q
    out = np.empty((len(xs), k), dtype=np.int64)
    cur = inv_vec(xs) if start == -1 else np.ones_like(xs)
    assert start in (0, -1)
    for j in range(k):
        out[:, j] = cur
        cur = cur * xs % Q
    return out


def bary_weights(xs):
    """v_i = 1 / prod_{j != i} (x_i - x_j)."""
    xs = np.asarray(xs, dtype=np.int64) % Q
    v = np.ones(len(xs), dtype=np.int64)
    for j in range(len(xs)):
        d = (xs - xs[j]) % Q
        d[j] = 1
        v = v * d % Q
    return inv_vec(v)


def lagrange_at(xs, x0):
    """Row vector L with L @ y = P(x0) for the interpolant P of (xs, y)."""
    xs = np.asarray(xs, dtype=np.int64) % Q
    v = bary_weights(xs)
    d = (x0 - xs) % Q
    assert np.all(d != 0)
    full = 1
    for t in d:
        full = full * int(t) % Q
    return v * full % Q * inv_vec(d) % Q


def centered(a):
    a = np.asarray(a, dtype=np.int64) % Q
    return np.where(a > Q // 2, a - Q, a)
