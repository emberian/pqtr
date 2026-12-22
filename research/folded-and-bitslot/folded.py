"""Release decoder (b): a folded Reed-Solomon sharing over GF(3329) and its list decoder.

Sharing. One polynomial P of degree < K carries w secret values at the points g^(n m + a), a < w.
Validator j holds the bundle (P(g^(j m)), ..., P(g^(j m + m - 1))), g a generator of GF(3329)^*.
Any c validators with c m + w <= K see uniform values: privacy floor((K - w) / m).

Decoder, for at most e wrong bundles (t = n - e right ones):
  1. interpolation (Guruswami, "Linear-algebraic list decoding of folded Reed-Solomon codes"; as
     stated in Srivastava, arXiv 2410.09031, Theorem 3.5): a nonzero
         Q = A_0(X) + A_1(X) Y_1 + ... + A_s(X) Y_s,  deg A_0 <= D + K - 1,  deg A_l <= D,
     vanishing on every window (x, y_i, ..., y_{i+s-1}) of every bundle. Every P with t right bundles
     satisfies A_0(X) + sum_l A_l(X) P(g^(l-1) X) = 0 when t (m - s + 1) > D + K - 1.
  2. the solutions of that equation form an affine space of dimension at most s - 1 (K <= 3328, the
     order of g); it is computed coefficient by coefficient, with every consistency condition kept.
  3. pruning: a member with t right bundles agrees with the received word on a bundle where the
     members of the space do not all coincide, so pinning the space to one bundle at a time,
     recursively, reaches every such member (REPORT.md section 1.5). The number of members with
     t right bundles is at most (s - 1)^2 + 1 (Srivastava, Theorem 2.2).
Several polynomials with the same wrong bundles (an ML-KEM key in 768 / w polynomials): one random
combination is list-decoded, and each candidate's set of right bundles is used to interpolate all
of them; a bundle that is wrong but cancels in the combination is detected and the combination redrawn."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I drops the script directory
import numpy as np
from gf import Q, mm, inv, inv_vec, rref, rref_blocked, kernel, affine_solve, inv_mat as _inv_small

GEN = next(x for x in range(2, Q) if all(pow(x, (Q - 1) // r, Q) != 1 for r in (2, 13)))   # 3328 = 2^8 * 13


def gpow(e):
    """g^e for an integer array e."""
    e = np.asarray(e, dtype=np.int64) % (Q - 1)
    tab = getattr(gpow, "tab", None)
    if tab is None:
        tab = np.ones(Q - 1, dtype=np.int64)
        for i in range(1, Q - 1):
            tab[i] = tab[i - 1] * GEN % Q
        gpow.tab = tab
    return tab[e]


# ---------------------------------------------------------------- the code

def decoding_parameters(n, e, m, K, s_max=None):
    """Smallest s (and its D) for which every polynomial of degree < K with n - e right bundles is
    found, or None."""
    t = n - e
    for s in range(1, min(m, s_max or m) + 1):
        eqs = n * (m - s + 1)
        D = max(0, (eqs - K + 1) // (s + 1))
        if (D + 1) * (s + 1) + K - 1 > eqs and t * (m - s + 1) > D + K - 1:
            return s, D
    return None


def max_degree_bound(n, e, m, s_max=None):
    """Largest K decodable with e wrong bundles of n, with the s that gives it."""
    lo, hi = 0, (n - e) * m
    best = None
    for K in range(hi, 0, -1):                      # decodability is not monotone in K for a fixed s; scan
        p = decoding_parameters(n, e, m, K, s_max)
        if p:
            return K, p[0], p[1]
    return best


class Folded:
    def __init__(self, n, m, K, w):
        assert n * m + w <= Q - 1, "points must be distinct elements of GF(3329)^*"
        assert w <= K <= Q - 1
        self.n, self.m, self.K, self.w = n, m, K, w
        self.pts = gpow(np.arange(n * m)).reshape(n, m)
        self.slots = gpow(n * m + np.arange(w))
        self.privacy = (K - w) // m

    def vand(self, xs, k):
        xs = np.asarray(xs, dtype=np.int64).ravel()
        out = np.empty((len(xs), k), dtype=np.int64)
        cur = np.ones_like(xs)
        for j in range(k):
            out[:, j] = cur
            cur = cur * xs % Q
        return out

    def share(self, secrets, rng):
        """secrets: P x w. Returns (bundles n x P x m, coefficients P x K)."""
        secrets = np.atleast_2d(secrets)
        Pn = len(secrets)
        # degree < K with the given values at the slots: fix w coefficients from K - w uniform ones
        Vs = self.vand(self.slots, self.K)                                  # w x K
        free = rng.integers(0, Q, (Pn, self.K - self.w), dtype=np.int64)
        rhs = (secrets - mm(free, Vs[:, self.w:].T)) % Q                    # P x w
        head = mm(rhs, _inv_small(Vs[:, :self.w]).T)
        coef = np.concatenate([head, free], axis=1)
        Y = mm(self.vand(self.pts, self.K), coef.T).reshape(self.n, self.m, Pn).transpose(0, 2, 1)
        return Y, coef

    # ---- step 1
    def interpolate(self, y, s, D):
        """y: n x m received word of one polynomial. Returns A_0 (D + K coefficients) and A (s x (D+1))."""
        n, m, K = self.n, self.m, self.K
        win = m - s + 1
        xs = self.pts[:, :win].ravel()
        pw = self.vand(xs, D + K)
        blocks = [pw] + [pw[:, :D + 1] * y[:, l:l + win].ravel()[:, None] % Q for l in range(s)]
        ker = kernel(np.concatenate(blocks, axis=1))
        assert len(ker), "no interpolation polynomial (parameters)"
        q = ker[0]
        return q[:D + K], q[D + K:].reshape(s, D + 1), len(ker)

    # ---- step 2
    def solution_space(self, A0, A):
        """All polynomials p of degree < K with A_0(X) + sum_l A_l(X) p(g^l X) = 0.
        Returns (c0, Bas): p = c0 + theta @ Bas, or (None, None) if there is none."""
        K = self.K
        s, D1 = A.shape
        nzA = np.nonzero(A.any(axis=0))[0]
        nz0 = np.nonzero(A0)[0]
        if len(nzA) == 0 or (len(nz0) and nz0[0] < nzA[0]):
            return None, None                         # the lowest coefficient of the identity is a nonzero constant
        v = int(nzA[0])                               # common power of X
        A0, A = A0[v:], A[:, v:]
        D1 = A.shape[1]
        total = len(A0)                               # coefficients of the identity to satisfy
        gl = gpow(np.arange(s))                       # g^l
        aff = np.zeros((K, s), dtype=np.int64)        # column 0 constant, columns 1 .. free parameters
        nfree = 0
        cons = []
        for d in range(total):
            jmax = min(d, D1 - 1)
            js = np.arange(1, jmax + 1)
            js = js[d - js < K]
            rhs = np.zeros(s, dtype=np.int64)
            rhs[0] = (-int(A0[d])) % Q if d < total else 0
            if len(js):
                # sum_l a_{l,j} g^(l (d - j)) for each j
                wj = (A[:, js] * gpow(np.arange(s)[:, None] * (d - js)[None, :])).sum(axis=0) % Q
                rhs = (rhs - mm(wj[None, :], aff[d - js])[0]) % Q
            if d >= K:
                if rhs.any():
                    cons.append(rhs)
                continue
            Bd = int((A[:, 0] * gpow(np.arange(s) * d)).sum() % Q)
            if Bd == 0:
                if rhs.any():
                    cons.append(rhs)
                nfree += 1
                assert nfree < s, "more than s - 1 free coefficients"
                aff[d, nfree] = 1
            else:
                aff[d] = rhs * inv(Bd) % Q
        aff = aff[:, :nfree + 1]
        c0, Bas = aff[:, 0].copy(), aff[:, 1:].T.copy()
        if cons:                                      # rhs[0] + theta . rhs[1:] = 0
            Cm = np.array(cons, dtype=np.int64)[:, :nfree + 1]
            th0, N = affine_solve(Cm[:, 1:].T, (-Cm[:, 0]) % Q)
            if th0 is None:
                return None, None
            c0 = (c0 + mm(th0[None, :], Bas)[0]) % Q if nfree else c0
            Bas = mm(N, Bas) if len(N) else np.zeros((0, K), dtype=np.int64)
        return c0, Bas

    # ---- step 3
    def prune(self, y, c0, Bas, t):
        """Members of c0 + rowspace(Bas) that agree with y on at least t bundles: list of (coef, agreement mask)."""
        n, m = self.n, self.m
        V = self.vand(self.pts, self.K)
        E0 = mm(V, c0[:, None])[:, 0].reshape(n, m)
        EB = mm(Bas, V.T).reshape(len(Bas), n, m) if len(Bas) else np.zeros((0, n, m), dtype=np.int64)
        found = {}
        seen = set()
        stats = {"nodes": 0}

        def rec(th0, T):
            stats["nodes"] += 1
            if len(T) == 0:
                key = th0.tobytes()
                if key not in found:
                    val = (E0 + np.tensordot(th0, EB, axes=1)) % Q if len(EB) else E0
                    agree = np.all(val == y, axis=1)
                    found[key] = (th0, agree)
                return
            base = (E0 + np.tensordot(th0, EB, axes=1)) % Q
            dirs = mm(T, EB.reshape(len(EB), -1)).reshape(len(T), n, m)
            for j in range(n):
                if not dirs[:, j].any():
                    continue                           # all members coincide on bundle j
                x0, N = affine_solve(dirs[:, j], (y[j] - base[j]) % Q)
                if x0 is None:
                    continue
                th1 = (th0 + mm(x0[None, :], T)[0]) % Q
                T1 = mm(N, T) if len(N) else np.zeros((0, T.shape[1]), dtype=np.int64)
                if len(T1):
                    T1, pv = rref(T1)
                    th1 = (th1 - mm(th1[None, pv], T1)[0]) % Q
                key = (th1.tobytes(), T1.tobytes())
                if key in seen:
                    continue
                seen.add(key)
                rec(th1, T1)

        d = len(Bas)
        rec(np.zeros(d, dtype=np.int64), np.eye(d, dtype=np.int64))
        out = []
        for th, agree in found.values():
            if int(agree.sum()) >= t:
                coef = (c0 + mm(th[None, :], Bas)[0]) % Q if d else c0
                out.append((coef, agree))
        return out, stats["nodes"]

    def list_decode(self, y, e, s_max=None):
        """All polynomials of degree < K with at most e wrong bundles in y (n x m)."""
        par = decoding_parameters(self.n, e, self.m, self.K, s_max)
        assert par, "K is above the decodable degree bound for this many wrong bundles"
        s, D = par
        info = {"s": s, "D": D, "system": (self.n * (self.m - s + 1), D + self.K + s * (D + 1))}
        t0 = time.time()
        A0, A, nk = self.interpolate(y, s, D)
        t1 = time.time()
        c0, Bas = self.solution_space(A0, A)
        t2 = time.time()
        if c0 is None:
            lst, nodes = [], 0
        else:
            lst, nodes = self.prune(y, c0, Bas, self.n - e)
        t3 = time.time()
        info.update(interpolation_kernel=nk, space_dim=None if c0 is None else len(Bas), prune_nodes=nodes, list=len(lst),
                    list_bound=(s - 1) ** 2 + 1, seconds_interpolate=round(t1 - t0, 2), seconds_solve=round(t2 - t1, 2),
                    seconds_prune=round(t3 - t2, 2))
        return lst, info

    def erasure_decode(self, Y, agree):
        """Y: n x P x m. Polynomials through the bundles in `agree`; None if they are not all of degree < K."""
        idx = np.nonzero(agree)[0]
        xs = self.pts[idx].ravel()
        vals = Y[idx].transpose(0, 2, 1).reshape(len(xs), -1)                # points x P
        full, piv = rref_blocked(np.concatenate([self.vand(xs, self.K), vals], axis=1))
        if len(piv) != self.K or piv[-1] >= self.K:
            return None                                                      # too few points, or inconsistent
        return full[:, self.K:].T                                            # P x K

    def decode(self, Y, e, rng, valid=None, tries=3):
        """Y: n x P x m with at most e wrong bundles. Returns (list of P x w secret arrays, info); with
        `valid` (a predicate on the P x w array) only the candidates that pass."""
        Pn = Y.shape[1]
        info = {}
        for attempt in range(tries):
            rho = rng.integers(1, Q, Pn, dtype=np.int64)
            y = np.tensordot(Y, rho, axes=([1], [0])) % Q                    # n x m
            lst, info = self.list_decode(y, e)
            info["attempt"] = attempt + 1
            t0 = time.time()
            out, ok = [], True
            Vs = self.vand(self.slots, self.K)
            for coef, agree in lst:
                polys = self.erasure_decode(Y, agree)
                if polys is None:                      # a wrong bundle cancelled in the combination
                    ok = False
                    break
                out.append(mm(polys, Vs.T))
            info["seconds_erasure"] = round(time.time() - t0, 2)
            if ok:
                info["candidates"] = len(out)
                if valid is not None:
                    out = [c for c in out if valid(c)]
                return out, info
        return [], dict(info, error="combination kept cancelling")
