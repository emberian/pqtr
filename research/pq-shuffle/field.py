"""GF(p), p = 2^61 - 1; Shamir sharing at degree t on points 1..n;
Berlekamp-Welch decoding of up to t wrong or missing posts when n >= 3t + 1."""

import random

P = (1 << 61) - 1


def inv(a):
    return pow(a % P, P - 2, P)


def share(secret, n, t, rng):
    coeffs = [secret % P] + [rng.randrange(P) for _ in range(t)]
    return [peval(coeffs, i) for i in range(1, n + 1)]


def peval(coeffs, x):
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % P
    return acc


def solve(A, b):
    """Gaussian elimination mod P; returns one solution or None."""
    rows, cols = len(A), len(A[0])
    M = [row[:] + [bv] for row, bv in zip(A, b)]
    piv_cols, r = [], 0
    for c in range(cols):
        pr = next((i for i in range(r, rows) if M[i][c] % P), None)
        if pr is None:
            continue
        M[r], M[pr] = M[pr], M[r]
        iv = inv(M[r][c])
        M[r] = [v * iv % P for v in M[r]]
        for i in range(rows):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(vi - f * vr) % P for vi, vr in zip(M[i], M[r])]
        piv_cols.append(c)
        r += 1
        if r == rows:
            break
    for i in range(r, rows):
        if M[i][cols] % P:
            return None
    x = [0] * cols
    for i, c in enumerate(piv_cols):
        x[c] = M[i][cols]
    return x


def polydiv(num, den):
    num = num[:]
    out = [0] * (len(num) - len(den) + 1)
    iv = inv(den[-1])
    for i in range(len(out) - 1, -1, -1):
        q = num[i + len(den) - 1] * iv % P
        out[i] = q
        for j, d in enumerate(den):
            num[i + j] = (num[i + j] - q * d) % P
    return out, num[:len(den) - 1]


def decode(posts, t):
    """posts: list of (x, y) with y None for a missing post. Returns the
    secret (value at 0) if at most t posts are wrong or missing among
    n >= 3t + 1, and raises ValueError otherwise when that is detectable."""
    pts = [(x, y % P) for x, y in posts if y is not None]
    missing = len(posts) - len(pts)
    e = (len(pts) - t - 1) // 2          # errors we can still correct
    if e < 0:
        raise ValueError("too few posts")
    for e in range(e, -1, -1):
        # unknowns: Q (deg t+e, t+e+1 coeffs), E monic deg e (e coeffs)
        A, b = [], []
        for x, y in pts:
            row = [pow(x, j, P) for j in range(t + e + 1)]
            row += [(-y * pow(x, j, P)) % P for j in range(e)]
            A.append(row)
            b.append(y * pow(x, e, P) % P)
        sol = solve(A, b)
        if sol is None:
            continue
        Q = sol[:t + e + 1]
        E = sol[t + e + 1:] + [1]
        f, rem = polydiv(Q, E)
        if any(rem):
            continue
        f = (f + [0] * (t + 1))[:t + 1]
        agree = sum(1 for x, y in pts if peval(f, x) == y)
        if agree >= len(pts) - e and len(posts) - agree <= t + 0 * missing:
            return f[0]
    raise ValueError("undecodable")


def reconstruct(shares):
    """Plain Lagrange interpolation at 0 from (x, y) pairs."""
    acc = 0
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = num * (-xj) % P
                den = den * (xi - xj) % P
        acc = (acc + yi * num * inv(den)) % P
    return acc
