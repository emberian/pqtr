"""Bit-slot key generation: an ML-KEM-768 key pair from dealt bits, with no product of shared values.

  1. Every dealer shares B random bits over GF(3329) at degree `deg` (2f, or 2f - c), one hash
     commitment per receiver, together with masks for the proof below.
  2. A linear proof that every dealt value is a bit. The bits are laid out in L rows of M; row l is
     the polynomial f_l of degree <= M over K = GF(3329^kappa) with f_l(0) = z_l (a uniform mask) and
     f_l(j) = bit (l, j). The dealer shares the values of
         h = sum_l rho_l f_l (f_l - 1) / Z,   Z(T) = (T - 1) ... (T - M),
     (degree <= M) at M + 1 nodes. For a public coin r the answers f_l(r) and h(r) are linear in the
     dealt values, so every receiver holds a share of each answer. The dealer posts the answers
     a_l = f_l(r) and c = h(r); everybody checks  sum_l rho_l a_l (a_l - 1) = Z(r) c.  A third coin
     beta then combines the answers, and the dealer posts the one polynomial (degree `deg` in the
     share variable) on which every receiver's combination of answer shares must lie; each receiver
     checks its own point, everybody checks the constant term.
     `two_round=True`: rho is a coin drawn after the bits are committed and h is dealt after it
     (proof of L + M + 1 elements of K). `two_round=False`: one h per row, nothing depends on a coin
     before r (L (M + 2) elements).
  3. A second coin, drawn after the set of accepted dealers is final, assigns to each of the 1536
     coefficients of (s, e) S dealt bits of S distinct dealers and S flip bits:
         coefficient = sum (bit XOR flip) - S/2.
     All of it is linear in the shares. NTT and t_hat = A_hat o s_hat + e_hat are linear as well.
  4. t_hat is opened; ek = ByteEncode12(t_hat) || rho_A is a stock FIPS 203 encapsulation key.

This is a single-process model of the protocol: messages are arrays, the coins are SHAKE-256 of the
public transcript, and complaint handling is the opening of one committed share vector.
Research code, not constant time."""
import hashlib, math, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I drops the script directory
import numpy as np
from gf import Q, mm, inv, inv_vec, inv_mat, vander, lagrange_at
import mlkem

NR = 3          # a non-square mod Q: u^kappa - NR is irreducible over GF(Q) for kappa in {2, 4, 8}
assert pow(NR, (Q - 1) // 2, Q) == Q - 1 and Q % 4 == 1


# ---------------------------------------------------------------- K = GF(Q)[u] / (u^kappa - NR)

def emul(a, b):
    """Product in K of arrays whose last axis has length kappa (broadcast over the others)."""
    a = np.asarray(a, dtype=np.int64)
    b = np.asarray(b, dtype=np.int64)
    kappa = a.shape[-1]
    out = np.zeros(np.broadcast_shapes(a.shape, b.shape), dtype=np.int64)
    for i in range(kappa):
        for j in range(kappa):
            t = a[..., i] * b[..., j] % Q
            if i + j >= kappa:
                out[..., i + j - kappa] += t * NR
            else:
                out[..., i + j] += t
    return out % Q


def eone(kappa):
    o = np.zeros(kappa, dtype=np.int64)
    o[0] = 1
    return o


def efrom(x, kappa):
    """Base-field array -> K."""
    x = np.asarray(x, dtype=np.int64) % Q
    out = np.zeros(x.shape + (kappa,), dtype=np.int64)
    out[..., 0] = x
    return out


def einv(a):
    kappa = len(a)
    e = Q ** kappa - 2
    r, b = eone(kappa), np.asarray(a, dtype=np.int64)
    while e:
        if e & 1:
            r = emul(r, b)
        b = emul(b, b)
        e >>= 1
    return r


def lagrange_ext(nodes, r):
    """lam[t] in K with sum_t lam[t] g(nodes[t]) = g(r) for deg g < len(nodes). nodes in GF(Q), r in K
    and different from every node."""
    kappa = len(r)
    nodes = [int(x) % Q for x in nodes]
    m = len(nodes)
    diffs = np.tile(np.asarray(r, dtype=np.int64), (m, 1))
    diffs[:, 0] = (diffs[:, 0] - np.array(nodes)) % Q            # r - node_t
    pre = np.zeros((m + 1, kappa), dtype=np.int64)
    suf = np.zeros((m + 1, kappa), dtype=np.int64)
    pre[0] = eone(kappa)
    suf[m] = eone(kappa)
    for t in range(m):
        pre[t + 1] = emul(pre[t], diffs[t])
    for t in range(m - 1, -1, -1):
        suf[t] = emul(suf[t + 1], diffs[t])
    num = emul(pre[:m], suf[1:])                                 # prod_{i != t} (r - node_i)
    den = np.ones(m, dtype=np.int64)
    arr = np.array(nodes, dtype=np.int64)
    for i in range(m):
        d = (arr - nodes[i]) % Q
        d[i] = 1
        den = den * d % Q
    return num * inv_vec(den)[:, None] % Q


def coin(label, transcript, count, kappa):
    """`count` elements of K from SHAKE-256(label || transcript), uniform by rejection."""
    need = count * kappa
    out = []
    ctr = 0
    while len(out) < need:
        buf = hashlib.shake_256(label + ctr.to_bytes(4, "little") + transcript).digest(4 * need + 64)
        v = np.frombuffer(buf, dtype="<u2")
        out += [int(x) % Q for x in v if x < 19 * Q]              # 19 * 3329 = 63251 <= 65535
        ctr += 1
    return np.array(out[:need], dtype=np.int64).reshape(count, kappa)


# ---------------------------------------------------------------- parameters

class Params:
    def __init__(self, n, S=4, deg=None, L=8, M=8, kappa=4, two_round=True, coeffs=1536):
        self.n = n
        self.f = (n - 1) // 3
        self.deg = 2 * self.f if deg is None else deg
        assert self.deg <= n - self.f - 1, "the honest receivers must determine a polynomial of degree deg"
        self.S, self.L, self.M, self.kappa, self.two_round = S, L, M, kappa, two_round
        assert S % 2 == 0 and M + 1 < Q and kappa in (1, 2, 4, 8)
        self.B = L * M
        self.coeffs = coeffs
        self.xs = np.arange(1, n + 1, dtype=np.int64)
        self.V = vander(self.xs, self.deg + 1)                   # n x (deg + 1)
        self.G = 1 if two_round else L                           # number of quotient polynomials
        self.hnodes = [0] + list(range(M + 1, 2 * M + 1))        # M + 1 nodes where h is given
        # f_l at the nodes of h, from its values at 0 .. M (base-field Lagrange matrix)
        self.ext_rows = np.stack([lagrange_at(np.arange(M + 1), t) for t in self.hnodes[1:]]) if M else None
        zn = np.ones(len(self.hnodes), dtype=np.int64)
        for j in range(1, M + 1):
            zn = zn * ((np.array(self.hnodes) - j) % Q) % Q
        self.Z_at_hnodes_inv = inv_vec(zn)

    def bits_needed(self, qualified=None):
        """Bits of each dealer used by one key when `qualified` dealers were accepted."""
        nq = self.n if qualified is None else qualified
        per_round = self.S * (nq // self.S)
        return -(-self.coeffs * self.S // per_round)

    def proof_elements(self):
        return self.L + self.G * (self.M + 1)

    def bytes_per_dealer(self):
        """(sent privately to each receiver, posted) for one dealing of B bits; 12 bits per element of
        GF(3329). The two commitments per receiver are counted as leaves of two Merkle trees: the roots
        are posted and each receiver gets its two paths (this module keeps the flat list)."""
        el = 1.5
        private = self.B * el + self.proof_elements() * self.kappa * el + 2 * 32 * math.ceil(math.log2(self.n))
        posted = (self.L + self.G + self.deg + 1) * self.kappa * el + 64
        return private, posted

    def soundness_bits(self):
        """-log2 of the probability that a dealing with a non-bit is accepted (one attempt)."""
        k = Q ** self.kappa
        err = 2 * self.M / (k - 2 * self.M - 1)                  # the identity at r
        err += self.M / k                                        # a dealing off degree `deg` that looks on it at r
        err += 1 / k                                             # beta
        if self.two_round:
            err += 1 / k                                         # rho
        return -math.log2(err)


# ---------------------------------------------------------------- dealer

class Dealer:
    """One dealer's secret state. `values` overrides the dealt values (to model a cheating dealer)."""

    def __init__(self, P, index, rng, values=None):
        self.P, self.index, self.rng = P, index, rng
        k = P.kappa
        self.bits = rng.integers(0, 2, P.B, dtype=np.int64) if values is None else np.asarray(values, dtype=np.int64) % Q
        self.z = rng.integers(0, Q, (P.L, k), dtype=np.int64)
        self.coefF = rng.integers(0, Q, (P.deg + 1, P.B), dtype=np.int64)
        self.coefF[0] = self.bits
        self.coefZ = rng.integers(0, Q, (P.deg + 1, P.L, k), dtype=np.int64)
        self.coefZ[0] = self.z
        self.salt = rng.bytes(16 * P.n)
        self.h = None
        self.coefH = None

    # round 1: bit shares, mask shares, one commitment per receiver
    def shares_round1(self):
        P = self.P
        bit_sh = mm(P.V, self.coefF)                                             # n x B
        z_sh = mm(P.V, self.coefZ.reshape(P.deg + 1, -1)).reshape(P.n, P.L, P.kappa)
        return bit_sh, z_sh

    def commitments(self, *arrays):
        return [commit(self.salt[16 * v:16 * v + 16], self.index, v, [a[v] for a in arrays]) for v in range(self.P.n)]

    # round 2 (or still round 1 when not two_round): the quotient
    def quotient(self, rho, h_override=None):
        """rho: G x L x kappa weights. Sets self.h (G x (M+1) x kappa) and returns its shares."""
        P = self.P
        k = P.kappa
        vals = np.zeros((P.L, P.M + 1, k), dtype=np.int64)                        # f_l at 0 .. M
        vals[:, 0] = self.z
        vals[:, 1:, 0] = self.bits.reshape(P.L, P.M)
        at = np.zeros((P.L, P.M + 1, k), dtype=np.int64)                          # f_l at the nodes of h
        at[:, 0] = self.z
        for c in range(k):
            at[:, 1:, c] = mm(vals[:, :, c], P.ext_rows.T)
        g = emul(at, (at - efrom(1, k)) % Q)                                      # f (f - 1)
        p = np.zeros((P.G, P.M + 1, k), dtype=np.int64)
        for gi in range(P.G):
            p[gi] = emul(rho[gi][:, None, :], g).sum(axis=0) % Q
        self.h = p * P.Z_at_hnodes_inv[None, :, None] % Q if h_override is None else h_override
        self.coefH = self.rng.integers(0, Q, (P.deg + 1, P.G, P.M + 1, k), dtype=np.int64)
        self.coefH[0] = self.h
        return mm(P.V, self.coefH.reshape(P.deg + 1, -1)).reshape(P.n, P.G, P.M + 1, k)

    # after the coin r: the answer polynomials, coefficient form in the share variable
    def answers(self, lam, mu):
        P = self.P
        k = P.kappa
        U = np.zeros((P.deg + 1, P.L, k), dtype=np.int64)
        cf = self.coefF.reshape(P.deg + 1, P.L, P.M)
        for c in range(k):
            U[:, :, c] = mm(cf.reshape(-1, P.M), lam[1:, c:c + 1]).reshape(P.deg + 1, P.L)
        U = (U + emul(lam[0], self.coefZ)) % Q
        Vh = emul(mu[None, None, :, :], self.coefH).sum(axis=2) % Q               # (deg+1) x G x kappa
        return U, Vh


def commit(salt, dealer, receiver, arrays):
    h = hashlib.sha3_256(salt + dealer.to_bytes(4, "little") + receiver.to_bytes(4, "little"))
    for a in arrays:
        h.update(np.ascontiguousarray(a, dtype="<u2").tobytes())
    return h.digest()


# ---------------------------------------------------------------- verification

def weights(P, transcript):
    """The G x L x kappa weights of the rows in the quotients."""
    k = P.kappa
    if P.two_round:
        return coin(b"bitslot rho", transcript, P.L, k)[None, :, :]
    w = np.zeros((P.L, P.L, k), dtype=np.int64)
    w[np.arange(P.L), np.arange(P.L), 0] = 1
    return w


def challenge(P, transcript):
    """r in K outside the nodes {0 .. 2M}, with the Lagrange coefficients of both node sets at r."""
    ctr = 0
    while True:
        r = coin(b"bitslot r" + bytes([ctr]), transcript, 1, P.kappa)[0]
        if np.any(r[1:]) or r[0] > 2 * P.M:                       # not one of the nodes 0 .. 2M
            break
        ctr += 1
    return r, lagrange_ext(range(P.M + 1), r), lagrange_ext(P.hnodes, r)


def z_at(P, r):
    out = eone(P.kappa)
    for j in range(1, P.M + 1):
        d = r.copy()
        d[0] = (d[0] - j) % Q
        out = emul(out, d)
    return out


def receiver_answers(P, lam, mu, bit_sh, z_sh, h_sh):
    """Every receiver's share of every answer, from what it was dealt: (n x L x kappa, n x G x kappa)."""
    k = P.kappa
    a = np.zeros((P.n, P.L, k), dtype=np.int64)
    for c in range(k):
        a[:, :, c] = mm(bit_sh.reshape(-1, P.M), lam[1:, c:c + 1]).reshape(P.n, P.L)
    a = (a + emul(lam[0], z_sh)) % Q
    cc = emul(mu[None, None, :, :], h_sh).sum(axis=2) % Q
    return a, cc


def aggregate(beta, U, Vh):
    """sum_l beta_l U_l + sum_g beta_{L+g} V_g: one polynomial of degree deg in the share variable."""
    L = U.shape[1]
    return (emul(beta[None, :L, :], U).sum(axis=1) + emul(beta[None, L:, :], Vh).sum(axis=1)) % Q


def verify(P, rho, r, lam, mu, a, c, beta, Ubar, bit_sh, z_sh, h_sh, honest=None):
    """Returns (public_ok, complaints). Public: the identity on the posted values a (L of them) and
    c (G), and the constant term of the posted polynomial Ubar. Per receiver (restricted to `honest`
    when given): its own combination of answer shares is the value of Ubar at its point."""
    k = P.kappa
    assert a.shape == (P.L, k) and c.shape == (P.G, k) and Ubar.shape == (P.deg + 1, k)      # degree by format
    lhs = np.stack([emul(rho[g], emul(a, (a - efrom(1, k)) % Q)).sum(axis=0) % Q for g in range(P.G)])
    ok = bool(np.array_equal(lhs, emul(z_at(P, r), c)))
    ok = ok and bool(np.array_equal(Ubar[0], (emul(beta[:P.L], a).sum(axis=0) + emul(beta[P.L:], c).sum(axis=0)) % Q))
    mine_a, mine_c = receiver_answers(P, lam, mu, bit_sh, z_sh, h_sh)
    mine = (emul(beta[None, :P.L, :], mine_a).sum(axis=1) + emul(beta[None, P.L:, :], mine_c).sum(axis=1)) % Q
    bad = np.any(mine != mm(P.V, Ubar), axis=1)
    who = [v for v in range(P.n) if bad[v] and (honest is None or v in honest)]
    return ok, who


def run_dealer(P, index, rng, transcript=b"", values=None, tamper=None, honest=None):
    """One dealer through the proof. `tamper(stage, dealer, data)` lets a test replace what the dealer
    sends. Returns a dict with the verdict and the dealt shares."""
    d = Dealer(P, index, rng, values=values)
    bit_sh, z_sh = d.shares_round1()
    if tamper:
        bit_sh, z_sh = tamper("round1", d, (bit_sh, z_sh))
    com1 = d.commitments(bit_sh, z_sh)
    t1 = transcript + index.to_bytes(4, "little") + b"".join(com1)
    rho = weights(P, t1)
    h_sh = d.quotient(rho)
    if tamper:
        h_sh = tamper("round2", d, (rho, h_sh))
    com2 = d.commitments(h_sh)
    t2 = t1 + b"".join(com2)
    r, lam, mu = challenge(P, t2)
    U, Vh = d.answers(lam, mu)
    if tamper:
        U, Vh = tamper("answers", d, (r, lam, mu, U, Vh))
    a, c = U[0].copy(), Vh[0].copy()                              # posted: L + G elements of K
    t3 = t2 + np.concatenate([a, c]).astype("<u2").tobytes()
    beta = coin(b"bitslot beta", t3, P.L + P.G, P.kappa)
    Ubar = aggregate(beta, U, Vh)                                 # posted: deg + 1 elements of K
    if tamper:
        Ubar = tamper("aggregate", d, (beta, a, c, Ubar))
    ok, complaints = verify(P, rho, r, lam, mu, a, c, beta, Ubar, bit_sh, z_sh, h_sh, honest=honest)
    upheld = [v for v in complaints if resolve_complaint(P, d, v, (com1, com2), lam, mu, beta, Ubar, bit_sh, z_sh, h_sh)]
    return dict(index=index, accepted=ok and not upheld, identity_ok=ok, complaints=complaints, upheld=upheld,
                bit_sh=bit_sh, bits=d.bits, transcript=t3, r=r, dealer=d)


def resolve_complaint(P, d, v, coms, lam, mu, beta, Ubar, bit_sh, z_sh, h_sh):
    """Receiver v opens what it was sent. The complaint is upheld when the opening matches the
    dealer's commitments and its combination of answers is not on the posted polynomial."""
    salt = d.salt[16 * v:16 * v + 16]
    if commit(salt, d.index, v, [bit_sh[v], z_sh[v]]) != coms[0][v] or commit(salt, d.index, v, [h_sh[v]]) != coms[1][v]:
        return False
    k = P.kappa
    a = np.zeros((P.L, k), dtype=np.int64)
    for c in range(k):
        a[:, c] = mm(bit_sh[v].reshape(P.L, P.M), lam[1:, c:c + 1])[:, 0]
    a = (a + emul(lam[0], z_sh[v])) % Q
    cc = emul(mu[None, :, :], h_sh[v]).sum(axis=1) % Q
    mine = (emul(beta[:P.L], a).sum(axis=0) + emul(beta[P.L:], cc).sum(axis=0)) % Q
    return not np.array_equal(mine, mm(P.V[v][None, :], Ubar)[0])


# ---------------------------------------------------------------- slot assignment and the key

def assignment(P, qualified, seed):
    """For each coefficient: S (dealer, bit index) pairs of S distinct dealers, and S flip bits.
    Rounds: a random order of the qualified dealers, cut into groups of S; every dealer is used at
    most once per round, with its next unused bit."""
    rng = np.random.default_rng(int.from_bytes(hashlib.shake_256(b"bitslot assign" + seed).digest(32), "little"))
    q = list(qualified)
    assert len(q) >= P.S
    dealer = np.zeros((P.coeffs, P.S), dtype=np.int64)
    bit = np.zeros((P.coeffs, P.S), dtype=np.int64)
    used = {i: 0 for i in q}
    c = 0
    while c < P.coeffs:
        order = [q[i] for i in rng.permutation(len(q))]
        for g in range(len(q) // P.S):
            if c == P.coeffs:
                break
            for j, i in enumerate(order[g * P.S:(g + 1) * P.S]):
                dealer[c, j] = i
                bit[c, j] = used[i]
                used[i] += 1
            c += 1
    assert max(used.values()) <= P.B, "dealers' pools are too small for this many coefficients"
    flips = rng.integers(0, 2, (P.coeffs, P.S), dtype=np.int64)
    return dealer, bit, flips


def coefficients(P, dealer, bit, flips, values):
    """values[i]: array of dealer i's dealt values (plain bits, or one receiver's shares).
    sum over the S slots of (value XOR flip) - S/2, with XOR written linearly: flip + (1 - 2 flip) value."""
    out = np.zeros(P.coeffs, dtype=np.int64)
    for j in range(P.S):
        v = np.array([values[int(i)][int(b)] for i, b in zip(dealer[:, j], bit[:, j])], dtype=np.int64)
        out += flips[:, j] + (1 - 2 * flips[:, j]) * v
    return (out - P.S // 2) % Q


def ntt_matrices():
    unit = [0] * 256
    N = np.zeros((256, 256), dtype=np.int64)
    for j in range(256):
        unit[j] = 1
        N[:, j] = mlkem.ntt(unit)
        unit[j] = 0
    return np.kron(np.eye(3, dtype=np.int64), N)


def module_matrix(rho_a):
    """768 x 768 matrix of s_hat -> A_hat o s_hat."""
    A = mlkem.expand_matrix(rho_a)
    unit = [0] * 256
    Am = np.zeros((768, 768), dtype=np.int64)
    for j in range(3):
        for c in range(256):
            unit[c] = 1
            for i in range(3):
                Am[256 * i:256 * (i + 1), 256 * j + c] = mlkem.mul_ntt(A[i][j], unit)
            unit[c] = 0
    return Am


def keygen(P, seed=1, cheaters=None, verbose=False):
    """All n dealers deal and prove; the accepted ones feed one key. `cheaters`: {index: values}
    replaces a dealer's values (bits chosen by the adversary, or non-bits).
    Returns a dict with ek, every validator's share of s_hat, and the plain key for checking."""
    assert P.coeffs == 1536
    rng = np.random.default_rng(seed)
    cheaters = cheaters or {}
    runs = [run_dealer(P, i, rng, values=cheaters.get(i)) for i in range(P.n)]
    qualified = [d["index"] for d in runs if d["accepted"]]
    transcript = hashlib.sha3_256(b"".join(d["transcript"] for d in runs)).digest()
    dealer, bit, flips = assignment(P, qualified, transcript)
    rho_a = hashlib.shake_256(b"bitslot rho_A" + transcript).digest(32)
    N3, Am = ntt_matrices(), module_matrix(rho_a)
    # every validator's shares of the 1536 coefficients, then of s_hat, e_hat and t_hat
    sh = np.zeros((P.n, 1536), dtype=np.int64)
    stack = np.stack([d["bit_sh"] for d in runs])                 # dealer x n x B
    for j in range(P.S):
        v = stack[dealer[:, j], :, bit[:, j]].T                   # n x 1536
        sh += flips[None, :, j] + (1 - 2 * flips[None, :, j]) * v
    sh = (sh - P.S // 2) % Q
    s_hat_sh = mm(sh[:, :768], N3.T)
    e_hat_sh = mm(sh[:, 768:], N3.T)
    t_hat_sh = (mm(s_hat_sh, Am.T) + e_hat_sh) % Q
    # open t_hat: the n posted shares must lie on polynomials of degree deg (detection only; a wrong
    # share at this step goes to the dispute path of the verified-share design, which is not modelled)
    t_hat = open_checked(P, t_hat_sh)
    ek = b"".join(mlkem.byte_encode([int(x) for x in t_hat[256 * i:256 * (i + 1)]], 12) for i in range(3)) + rho_a
    plain = coefficients(P, dealer, bit, flips, [d["bits"] for d in runs])
    return dict(ek=ek, s_hat_shares=s_hat_sh, t_hat_shares=t_hat_sh, plain=plain, qualified=qualified, runs=runs,
                assignment=(dealer, bit, flips), rho_a=rho_a)


def open_checked(P, shares):
    """Values at 0 of the columns of `shares` (n x m), or None if they are not all of degree <= deg."""
    head = np.arange(P.deg + 1)
    coef = mm(inv_mat(P.V[head]), shares[head])
    if not np.array_equal(mm(P.V, coef), shares % Q):
        return None
    return coef[0]


def release(P, ek, s_hat_shares, who=None):
    """Interpolate s_hat from deg + 1 shares and form dk as pqtr-mpc does (z derived, not shared)."""
    who = list(range(P.deg + 1)) if who is None else list(who)[:P.deg + 1]
    lag0 = lagrange_at(P.xs[who], 0)
    s_hat = mm(lag0[None, :], s_hat_shares[who])[0]
    dk_pke = b"".join(mlkem.byte_encode([int(x) for x in s_hat[256 * i:256 * (i + 1)]], 12) for i in range(3))
    z = hashlib.shake_256(b"pqtr/mpc/v2/z" + ek + dk_pke).digest(32)
    return s_hat, dk_pke + ek + hashlib.sha3_256(ek).digest() + z


def cost_table():
    """Bytes per validator per key (model, from Params.bytes_per_dealer): each validator receives the
    private part from every dealer and downloads what every dealer posts. A dealing covers `keys` keys."""
    print("n     S   keys  kappa  L     M      soundness  bits/dealer  private kB/key  posted kB/key  total kB/key")
    for n in (100, 2000):
        for S in (4, 8, 12):
            for keys in (1, 100, 1000):
                need = -(-1536 * S * keys // (S * (n // S)))
                for kappa in (4, 8):
                    if kappa == 4:
                        M = min(need, 30)                       # 2^-40 with one attempt
                    else:
                        M = max(1, int(need ** 0.5))
                    L = -(-need // M)
                    P = Params(n, S=S, L=L, M=M, kappa=kappa)
                    priv, post = P.bytes_per_dealer()
                    print(f"{n:5d} {S:2d}  {keys:5d}  {kappa}      {L:4d}  {M:5d}  2^-{P.soundness_bits():5.1f}   {P.B:8d}     "
                          f"{n * priv / keys / 1000:10.1f}     {n * post / keys / 1000:10.1f}    {n * (priv + post) / keys / 1000:10.1f}")


if __name__ == "__main__":
    cost_table()
