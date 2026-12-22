"""Release decoder (a): robust reconstruction of an ML-KEM-768 secret from Shamir shares of degree
above f, with no per-share verification.

Each validator i holds a row Y[i] in GF(3329)^768: the values at x_i of 768 polynomials of degree
< k whose values at 0 are the NTT-domain secret. Up to e rows are arbitrary. The decoder

  1. computes the syndrome sequence S[u] = sum_i v_i x_i^u Y[i], u = -1 .. n-k-1 (a 768-vector per u).
     For u >= 0 it depends on the wrong rows only; S[-1] = -secret/Z(0) + (wrong rows' term T[-1]);
  2. finds every length-e linear recurrence consistent with the known window S[0 .. n-k-1], taken
     D+1 = n-e-k+1 shifts at a time, and extrapolates it one step back to T[-1]. All candidates for
     the secret form a coset s0 + W; the true secret is in it for every error pattern;
  3. selects the point of the coset that is a valid key for ek (small s and small e): exhaustive
     for dim W <= 8, a lattice step (LLL, then BKZ, through fpylll when importable) above that.

With D = 0 (degree 2f) step 2 is the syndrome row space of L12 Route D. For D >= 1 the dimension
obeys dim W <= min(r, floor((e - r) / D)) <= floor(e / (D + 1)), r the rank of the error matrix
(REPORT.md section 1.2 has the argument; fuzz_bound.py tests it)."""
import itertools, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I drops the script directory
import numpy as np
from gf import Q, mm, inv, rref, rref_blocked, affine_solve, inv_mat, kernel, vander, bary_weights, centered
import mlkem


# ---------------------------------------------------------------- coding part (any row width)

def syndromes(xs, Y, k):
    """(n-k+1) x m matrix; row j is S[j-1]."""
    n = len(xs)
    Wt = vander(xs, n - k + 1, start=-1) * bary_weights(xs)[:, None] % Q
    return mm(Wt.T, Y)


def candidate_coset(xs, Y, k, e):
    """All candidates for the row vector of values at 0, given at most e wrong rows.
    Returns (s0, W, info): W is a reduced basis (rows) of the direction space, or s0 None if no
    recurrence fits (more than e wrong rows)."""
    xs = np.asarray(xs, dtype=np.int64)
    n, m = Y.shape
    D = n - e - k
    assert D >= 0 and e >= 0, "need n - e - k >= 0"
    S = syndromes(xs, Y, k)
    Sm1, Sp = S[0], S[1:]                     # Sp[u] = S[u], u = 0 .. n-k-1 = e+D-1
    z0 = 1
    for x in xs:
        z0 = z0 * (-int(x)) % Q
    # every row of Sp lies in the row space of the error matrix: work on pivot columns only
    Rb, piv = rref_blocked(Sp)
    r = len(piv)
    C = Sp[:, piv]                            # (e+D) x r, Sp = C @ Rb
    info = {"D": D, "rank_syndrome": r}
    if r == 0:
        return (-z0 * Sm1) % Q, np.zeros((0, m), dtype=np.int64), dict(info, dim=0)
    # all g with g @ C[d : d+e] = C[d-1] for d = 1 .. D, one shift at a time: g = g0 + y @ Kl
    g0, Kl = np.zeros(e, dtype=np.int64), np.eye(e, dtype=np.int64)
    for d in range(1, D + 1):
        Md = C[d:d + e]
        rhs = (C[d - 1] - mm(g0[None, :], Md)[0]) % Q
        if len(Kl) == 0:
            if rhs.any():
                return None, None, dict(info, dim=None)
            continue
        y0, N = affine_solve(mm(Kl, Md), rhs)
        if y0 is None:
            return None, None, dict(info, dim=None)
        g0 = (g0 + mm(y0[None, :], Kl)[0]) % Q
        Kl = mm(N, Kl) if len(N) else np.zeros((0, e), dtype=np.int64)
    t0 = mm(mm(g0[None, :], C[:e]), Rb)[0]
    Wc = mm(Kl, C[:e]) if len(Kl) else np.zeros((0, r), dtype=np.int64)
    Wc, _ = rref(Wc) if len(Wc) else (Wc, [])
    W = mm(Wc, Rb) if len(Wc) else np.zeros((0, m), dtype=np.int64)
    s0 = (-z0 * (Sm1 - t0)) % Q
    return s0, W, dict(info, dim=len(W))


def rank_profile(xs, Y, k, e):
    """delta_d = rank_d - rank_{d-1} for d = 0 .. D, where rank_d is the rank of the block-Hankel
    matrix [S[t+j]]_{t < n-d-k, j <= d}. delta_D is the coset dimension."""
    n = len(xs)
    D = n - e - k
    Sp = syndromes(xs, Y, k)[1:]
    Rb, piv = rref(Sp)
    C = Sp[:, piv]
    ranks = []
    for d in range(D + 1):
        rows = n - d - k
        H = np.concatenate([C[j:j + rows] for j in range(d + 1)], axis=1)
        ranks.append(len(rref(H)[1]))
    return [ranks[0]] + [ranks[d] - ranks[d - 1] for d in range(1, D + 1)]


def candidate_coset_packed(xs, Y, k, e, slots):
    """Packed sharing: each of the m columns is a polynomial of degree < k that carries len(slots)
    secrets, at the points `slots`. Runs candidate_coset once per slot on the shifted points x - slot.
    Returns (s0, W, info) for the concatenation over slots (slot-major order): the candidate set is
    the product of the per-slot cosets."""
    xs = np.asarray(xs, dtype=np.int64)
    n, m = Y.shape
    s0s, Ws, dims = [], [], []
    for b in slots:
        s0, W, info = candidate_coset((xs - int(b)) % Q, Y, k, e)
        if s0 is None:
            return None, None, dict(info, dim=None)
        s0s.append(s0); Ws.append(W); dims.append(len(W))
    L = len(slots)
    Wfull = np.zeros((sum(dims), L * m), dtype=np.int64)
    r = 0
    for p_, W in enumerate(Ws):
        Wfull[r:r + len(W), p_ * m:(p_ + 1) * m] = W
        r += len(W)
    return np.concatenate(s0s), Wfull, dict(info, dim=int(sum(dims)), per_slot_dims=dims)


def share_rows_packed(secret, k, xs, slots, rng):
    """secret: len(slots) x m array (row p = values at slots[p]). Returns the n x m share rows of
    polynomials of degree < k with those values; the other k - len(slots) degrees of freedom are uniform."""
    xs = np.asarray(xs, dtype=np.int64)
    slots = np.asarray(slots, dtype=np.int64)
    L, m = secret.shape
    v = bary_weights(slots)
    Zx = np.ones(len(xs), dtype=np.int64)
    for b in slots:
        Zx = Zx * ((xs - b) % Q) % Q
    from gf import inv_vec
    Lag = Zx[:, None] * v[None, :] % Q * inv_vec((xs[:, None] - slots[None, :]) % Q) % Q      # n x L
    R = mm(vander(xs, k - L), rng.integers(0, Q, (k - L, m), dtype=np.int64))
    return (mm(Lag, secret) + Zx[:, None] * R) % Q


# ---------------------------------------------------------------- ML-KEM tag

class KeyTag:
    """The validity relation of an ML-KEM-768 encapsulation key as linear maps on the NTT-domain
    secret: s = Ninv s_hat and e = Ninv (t_hat - A s_hat) must have entries in [-bound, bound]."""

    def __init__(self, ek, bound=2):
        self.ek = ek
        self.bound = bound
        self.t_hat = np.array([x for i in range(3) for x in mlkem.byte_decode(ek[384 * i:384 * (i + 1)], 12)], dtype=np.int64)
        A = mlkem.expand_matrix(ek[1152:])
        unit = [0] * 256
        Ninv = np.zeros((256, 256), dtype=np.int64)
        for j in range(256):
            unit[j] = 1
            Ninv[:, j] = mlkem.intt(unit)
            unit[j] = 0
        self.Ninv = np.kron(np.eye(3, dtype=np.int64), Ninv)
        Am = np.zeros((768, 768), dtype=np.int64)
        for j in range(3):
            for c in range(256):
                unit[c] = 1
                for i in range(3):
                    Am[256 * i:256 * (i + 1), 256 * j + c] = mlkem.mul_ntt(A[i][j], unit)
                unit[c] = 0
        self.A = Am
        self.NA = mm(self.Ninv, Am)

    def residual(self, s_hat):
        """Row(s) of s_hat -> rows (s | e), 1536 wide, not centred."""
        s_hat = np.atleast_2d(s_hat)
        s = mm(s_hat, self.Ninv.T)
        e = (mm(self.t_hat[None, :], self.Ninv.T) - mm(s_hat, self.NA.T)) % Q
        return np.concatenate([s, e], axis=1)

    def direction(self, W):
        """Rows of W (directions of s_hat) -> directions of (s | e)."""
        return np.concatenate([mm(W, self.Ninv.T), (-mm(W, self.NA.T)) % Q], axis=1)

    def valid(self, s_hat):
        return bool(np.all(np.abs(centered(self.residual(s_hat))) <= self.bound))

    def select(self, s0, W, enum_limit=2_000_000, coords=None, rng=None):
        """The point of s0 + rowspace(W) that is a valid key, or None. Returns (s_hat, how).
        Exhaustive over the (2 bound + 1)^w values of w coordinates of (s | e) when that is at most
        enum_limit; lattice reduction otherwise. A returned key always passes `valid`.
        The coordinates used for filtering and for the lattice are drawn from `rng` (fresh by
        default), after the shares are fixed: whoever chose the wrong shares cannot aim at them."""
        rng = rng or np.random.default_rng()
        w = len(W)
        if w == 0:
            return (s0 if self.valid(s0) else None), {"method": "direct"}
        tau = self.residual(s0)[0]
        Dm = self.direction(W)
        G, piv = rref(Dm)
        assert len(piv) == w
        b = self.bound
        informative = np.setdiff1d(np.nonzero(G.any(axis=0))[0], piv)     # coordinates that depend on the unknowns
        back = mm(mm(G[:, piv], inv_mat(Dm[:, piv])), W)                  # U @ W with U @ Dm = G
        if (2 * b + 1) ** w <= enum_limit:
            # (s | e) on the pivot coordinates is tau_P + x with entries in [-b, b]
            others = rng.choice(informative, min(len(informative), 64), replace=False)
            vals = np.arange(-b, b + 1, dtype=np.int64)
            grids = np.stack(np.meshgrid(*([vals] * w), indexing="ij"), axis=-1).reshape(-1, w)
            hits = []
            for part in np.array_split(grids, max(1, len(grids) // 100000)):
                X = (part - tau[piv][None, :]) % Q
                chk = np.abs(centered(tau[others][None, :] + mm(X, G[:, others]))).max(axis=1) <= b
                hits += [x for x in X[chk]]
            good = [(s0 + mm(x[None, :], back)[0]) % Q for x in hits]
            good = [g for g in good if self.valid(g)]
            return (good[0] if len(good) == 1 else None), {"method": "enumeration", "tried": (2 * b + 1) ** w,
                                                           "passed_filter": len(hits), "valid": len(good)}
        return self._lattice(s0, tau, G, piv, back, informative, coords, rng)

    def _lattice(self, s0, tau, G, piv, back, informative, coords, rng):
        try:
            from fpylll import IntegerMatrix, LLL
        except Exception:
            return None, {"method": "lattice", "error": "fpylll not importable (run under sage -python)"}
        w = len(G)
        # number of coordinates of (s|e) kept: the 2016 uSVP balance point for LLL, sqrt(w ln q / ln 1.0219)
        nc = coords or int(os.environ.get("RD_NC", 0)) or min(1536, max(w + 48, int((374 * w) ** 0.5)))
        take = min(len(informative), nc - w)
        cols = list(piv) + sorted(int(c) for c in rng.choice(informative, take, replace=False))
        nc = len(cols)
        Gc = G[:, cols]                       # [I_w | R]
        B = np.zeros((nc + 1, nc + 1), dtype=np.int64)
        B[:w, :nc] = centered(Gc)
        for i in range(w, nc):
            B[i, i] = Q
        B[nc, :nc] = centered(tau[cols])
        B[nc, nc] = 1
        Mx = IntegerMatrix.from_matrix(B.tolist())
        how = {"method": "LLL", "lattice_dim": nc + 1}

        def found():
            for i in range(nc + 1):
                row = np.array([Mx[i, j] for j in range(nc + 1)], dtype=np.int64)
                if abs(row[nc]) != 1 or np.abs(row[:nc]).max() > self.bound:
                    continue
                sig = row[:nc] * row[nc]                           # (s|e) on the chosen coordinates
                x = (sig[:w] - tau[piv]) % Q
                cand = (s0 + mm(x[None, :], back)[0]) % Q
                if self.valid(cand):
                    return cand
            return None

        t = time.time()
        LLL.reduction(Mx)
        how["lll_seconds"] = round(time.time() - t, 2)
        cand = found()
        if cand is not None:
            return cand, how
        from fpylll import BKZ
        for beta in [int(b) for b in os.environ.get("RD_BKZ", "20,30").split(",") if b]:
            t = time.time()
            try:
                par = BKZ.Param(beta, strategies=BKZ.DEFAULT_STRATEGY, max_loops=8)
            except RuntimeError:               # an fpylll build without the strategies file: no pruning
                par = BKZ.Param(beta, max_loops=8)
                how["bkz_strategies"] = "none"
            saved = IntegerMatrix(Mx)
            try:
                BKZ.reduction(Mx, par)
                how["method"] = f"BKZ-{beta}"
            except RuntimeError:               # fplll: "infinite loop in babai" with doubles
                Mx = IntegerMatrix(saved)
                BKZ.reduction(Mx, par, float_type="mpfr", precision=160)
                how["method"] = f"BKZ-{beta} (mpfr)"
            how[f"bkz{beta}_seconds"] = round(time.time() - t, 2)
            cand = found()
            if cand is not None:
                return cand, how
        return None, dict(how, error="no valid short vector in the reduced basis")

    def adversarial_basis(self, kind, w, rng):
        """w directions of s_hat chosen against the selection step (REPORT.md section 1.4):
        short_s  the s part of every direction is sparse and ternary
        vanish   every direction is zero on the same 768 - w - 4 coordinates of (s | e)
        split    direction a is zero on its own set of 700 coordinates"""
        full = np.concatenate([self.Ninv, (-self.NA) % Q], axis=0)                 # 1536 x 768: s_hat -> (s | e)
        if kind == "short_s":
            s = np.zeros((w, 768), dtype=np.int64)
            for a in range(w):
                pos = rng.choice(768, 64, replace=False)
                s[a, pos] = rng.choice([1, Q - 1], 64)
            return mm(s, inv_mat(self.Ninv).T)
        if kind == "vanish":
            ker = kernel(full[rng.choice(1536, 768 - w - 4, replace=False)])
            return mm(rng.integers(0, Q, (w, len(ker)), dtype=np.int64), ker)
        if kind == "split":
            out = []
            for a in range(w):
                ker = kernel(full[rng.choice(1536, 700, replace=False)])
                out.append(mm(rng.integers(0, Q, (1, len(ker)), dtype=np.int64), ker)[0])
            return np.array(out)
        raise ValueError(kind)


def decode_release(ek, xs, Y, k, e, tag=None, enum_limit=2_000_000, slots=None, rng=None):
    """Full decoder. Returns (s_hat or None, info). With `slots`, Y is a packed sharing and the
    NTT-domain secret is the slot-major concatenation of the values at the slots."""
    tag = tag or KeyTag(ek)
    t = time.time()
    s0, W, info = candidate_coset(xs, Y, k, e) if slots is None else candidate_coset_packed(xs, Y, k, e, slots)
    info["coset_seconds"] = round(time.time() - t, 3)
    if s0 is None:
        return None, dict(info, error="more than e wrong rows")
    t = time.time()
    s_hat, how = tag.select(s0, W, enum_limit=enum_limit, rng=rng)
    info.update(how)
    info["tag_seconds"] = round(time.time() - t, 3)
    return s_hat, info


# ---------------------------------------------------------------- sharing and error patterns

def share_rows(secret, k, xs, rng):
    """n x m rows of independent degree-(k-1) sharings of the row vector `secret`."""
    m = len(secret)
    coef = rng.integers(0, Q, (k, m), dtype=np.int64)
    coef[0] = secret
    return mm(vander(xs, k), coef), coef


def error_rows(pattern, xs, bad, honest, k, rng, m=768, param=None, tag=None):
    """An |bad| x m error matrix E (added to the true rows of the wrong validators).
    Every row is forced nonzero so that exactly |bad| rows are wrong."""
    xs = np.asarray(xs, dtype=np.int64)
    e = len(bad)
    xb = xs[bad]
    if pattern == "garbage":                       # independent uniform rows (rank e)
        E = rng.integers(0, Q, (e, m), dtype=np.int64)
    elif pattern == "rank":                        # generic rank-`param`
        r = int(param)
        E = mm(rng.integers(1, Q, (e, r), dtype=np.int64), rng.integers(0, Q, (r, m), dtype=np.int64))
    elif pattern in ("short_s", "vanish", "split"):  # generic combinations of `param` chosen directions (needs the key's tag)
        E = mm(rng.integers(1, Q, (e, int(param)), dtype=np.int64), tag.adversarial_basis(pattern, int(param), rng))
    elif pattern == "coords":                      # errors confined to `param` coordinates
        E = np.zeros((e, m), dtype=np.int64)
        cols = rng.choice(m, int(param), replace=False)
        E[:, cols] = rng.integers(1, Q, (e, len(cols)), dtype=np.int64)
    elif pattern in ("frame", "frame_other", "frame_rank1", "frame_other_rank1"):
        # L12 2.1: a second set of polynomials of degree < k that agrees with the wrong rows and with
        # a set H1 of honest rows. Delta_l(x) = [x] * Z_H1(x) * g_l(x); with the factor x the second
        # codeword has the same secret. H1 is as large as the degree allows.
        samesecret = pattern in ("frame", "frame_rank1")
        h1 = honest[: (e + 1) if param is None else int(param)]          # L12: |H1| = f + 1
        h1 = h1[: max(0, k - 1 - (1 if samesecret else 0))]              # as many as the degree allows
        z = np.ones(e, dtype=np.int64)
        for a in xs[h1]:
            z = z * ((xb - a) % Q) % Q
        if samesecret:
            z = z * xb % Q
        gdeg = k - 1 - len(h1) - (1 if samesecret else 0)          # deg g <= gdeg
        if pattern.endswith("rank1"):
            g = mm(vander(xb, gdeg + 1), rng.integers(0, Q, (gdeg + 1, 1), dtype=np.int64))
            E = mm(z[:, None] * g % Q, rng.integers(1, Q, (1, m), dtype=np.int64))
        else:
            g = mm(vander(xb, gdeg + 1), rng.integers(0, Q, (gdeg + 1, m), dtype=np.int64))
            E = z[:, None] * g % Q
    elif pattern == "mixed":                       # half garbage, half one common direction
        E = rng.integers(0, Q, (e, m), dtype=np.int64)
        h = e // 2
        E[h:] = mm(rng.integers(1, Q, (e - h, 1), dtype=np.int64), rng.integers(0, Q, (1, m), dtype=np.int64))
    elif pattern == "poly":                        # E[i] = u_i * (g_l(x_i))_l, deg g_l < param
        b = int(param)
        E = rng.integers(1, Q, (e, 1), dtype=np.int64) * mm(vander(xb, b), rng.integers(0, Q, (b, m), dtype=np.int64)) % Q
    else:
        raise ValueError(pattern)
    for i in range(e):
        if not E[i].any():
            E[i, rng.integers(0, m)] = 1
    return E


def make_key(seed):
    import hashlib
    d = hashlib.sha3_256(b"release_decode key" + bytes([seed % 256, seed // 256 % 256])).digest()
    ek, dk_pke = mlkem.pke_keygen(d)
    s_hat = np.array([x for i in range(3) for x in mlkem.byte_decode(dk_pke[384 * i:384 * (i + 1)], 12)], dtype=np.int64)
    return ek, s_hat


def run_packed(n, ell, D, pattern, param, seed, tag_cache={}, verbose=True):
    """Packed release: ell secrets per polynomial (768/ell polynomials), f wrong rows, degree
    n - f - D - 1, privacy degree - ell + 1."""
    f = (n - 1) // 3
    e = f
    k = n - e - D
    m = 768 // ell
    assert m * ell == 768
    rng = np.random.default_rng(seed)
    ek, s_hat = make_key(seed % 4)
    if ek not in tag_cache:
        tag_cache[ek] = KeyTag(ek)
    xs = np.arange(1, n + 1, dtype=np.int64)
    slots = np.array([Q - 1 - p_ for p_ in range(ell)], dtype=np.int64)
    Y = share_rows_packed(s_hat.reshape(ell, m), k, xs, slots, rng)
    perm = rng.permutation(n)
    bad, honest = np.sort(perm[:e]), np.sort(perm[e:])
    E = error_rows(pattern, xs, bad, honest, k, rng, m=m, param=param)
    Yr = Y.copy()
    Yr[bad] = (Yr[bad] + E) % Q
    t = time.time()
    got, info = decode_release(ek, xs, Yr, k, e, tag=tag_cache[ek], slots=slots, rng=np.random.default_rng(seed + 12345))
    rE = int(len(rref(E)[1]))
    rec = {"n": n, "f": f, "ell": ell, "share_elements": m, "degree": k - 1, "privacy": k - ell, "wrong": e,
           "pattern": pattern, "param": param, "seed": seed, "rank_E": rE, "worst_case_bound": ell * (e // (D + 1))}
    rec.update(info)
    rec.pop("per_slot_dims", None)
    rec["recovered"] = bool(got is not None and np.array_equal(got, s_hat))
    rec["total_seconds"] = round(time.time() - t, 2)
    if verbose:
        print(rec, flush=True)
    return rec


def run_case(n, c, pattern, param, seed, tag_cache={}, enum_limit=2_000_000, e=None, absent=0, verbose=True):
    """n validators, degree 2f - c, `absent` validators silent and e (default f - absent) wrong."""
    f = (n - 1) // 3
    e = f - absent if e is None else e
    k = 2 * f - c + 1                               # degree 2f - c
    rng = np.random.default_rng(seed)
    ek, s_hat = make_key(seed % 4)
    if ek not in tag_cache:
        tag_cache[ek] = KeyTag(ek)
    tag = tag_cache[ek]
    xs = np.arange(1, n + 1, dtype=np.int64)
    Y, _ = share_rows(s_hat, k, xs, rng)
    if absent:
        keep = np.sort(rng.permutation(n)[absent:])
        xs, Y = xs[keep], Y[keep]
        n = len(xs)
    perm = rng.permutation(n)
    bad, honest = np.sort(perm[:e]), np.sort(perm[e:])
    E = error_rows(pattern, xs, bad, honest, k, rng, param=param, tag=tag)
    Yr = Y.copy()
    Yr[bad] = (Yr[bad] + E) % Q
    t = time.time()
    got, info = decode_release(ek, xs, Yr, k, e, tag=tag, enum_limit=enum_limit, rng=np.random.default_rng(seed + 12345))
    rE = int(len(rref(E)[1]))
    D = n - e - k
    rec = {"n": n + absent, "absent": absent, "f": f, "degree": k - 1, "c": c, "wrong": e, "pattern": pattern, "param": param, "seed": seed,
           "rank_E": rE, "bound": min(rE, (e - rE) // D) if D else rE, "worst_case_bound": e // (D + 1), "privacy": k - 1}
    rec.update(info)
    rec["recovered"] = bool(got is not None and np.array_equal(got, s_hat))
    rec["total_seconds"] = round(time.time() - t, 2)
    if verbose:
        print(rec, flush=True)
    return rec


if __name__ == "__main__":
    import json
    if sys.argv[1] == "packed":      # packed n ell D pattern param seed
        run_packed(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5],
                   int(sys.argv[6]) if sys.argv[6] != "-" else None, int(sys.argv[7]) if len(sys.argv) > 7 else 1)
        sys.exit(0)
    n = int(sys.argv[1]); c = int(sys.argv[2]); pattern = sys.argv[3]
    param = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] != "-" else None
    seeds = [int(x) for x in sys.argv[5].split(",")] if len(sys.argv) > 5 else [1]
    for sd in seeds:
        run_case(n, c, pattern, param, sd)
