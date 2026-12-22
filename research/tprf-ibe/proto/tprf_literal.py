"""The threshold-PRF perturbation, as proposed, and the attack that kills it.

Proposal: each validator holds a degree-f Shamir share [k]_i of an LWR PRF key and a share
[S]_i = ([s']_i, [s]_i) of C1's trapdoor. For any identity id it derives, alone,
    [p]_i = (F0_i, F1_i, F3_i),  Fj_i = round((P/Qk) * (a_{id,j} * [k]_i mod Qk))   (box of width P)
and releases zeta_i = ([p1]_i + [s]_i*c0, [p3]_i)  (compact format; z0 is completed algebraically).

Part 1 (correctness). C1's challenge c0 = Decomp(t - w) needs the syndrome w = A_id*p before
anyone can release, and p is known to nobody. The cheapest repair is a first round
omega_i = F0_i + a*F1_i + h_id*F3_i, a release set T fixed after it, and integer
reconstruction coefficients mu = Delta_T * lambda^T (T consecutive gives Delta_T = 1).
Then w = sum mu_i omega_i, and z = sum mu_i zeta_i is a valid short key. This part shows that
the shares are non-interactive for arbitrary identities, combine, and decrypt, and measures the
combined perturbation against a fresh box of the same width.

Part 2 (attack). The honest zeta_i are, coefficient by coefficient, a Shamir codeword whose value
at 0 is s*c0, plus a residual F1_i of size P. With the f corrupt shares the codeword has one
unknown per coefficient, and m >= 2 honest observations make it a bounded-distance decoding
problem in dimension m+1 with determinant q^(m-1). For P well below q^((m-1)/m) it decodes:
the attacker gets s*c0 exactly, and s = (s*c0)*c0^{-1}. One release suffices.

usage: sage -python tprf_literal.py [n f d logP]
"""
import sys, os, random, math, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ring import Ring, Q61, C1Key, hash_uniform, lagrange_at0, shamir

try:
    from fpylll import IntegerMatrix, LLL, CVP
    HAVE_FPYLLL = True
except ImportError:
    HAVE_FPYLLL = False

QK = (1 << 89) - 1  # Mersenne prime modulus for the PRF key (Shamir field of the key)


def prf_box(R, k_share, ident, slot, P):
    """LWR PRF on a key share: round((P/QK) * (a * k mod QK)), centred box of width P, lifted to Z_q."""
    Rk = Ring(R.d, QK)
    a = hash_uniform(Rk, b"tprf/a", ident, slot)
    y = Rk.mul(a, k_share)
    out = []
    for v in y:
        o = (v * P + QK // 2) // QK  # in [0, P]
        o = o % P
        if o >= P // 2:
            o -= P
        out.append(o % R.q)
    return out


def invert(R, c):
    """Inverse of c in R_q by Gaussian elimination on the negacyclic matrix (toy degree only)."""
    d, q = R.d, R.q
    M = []
    for i in range(d):
        row = [0] * d
        for j in range(d):
            k = i - j
            row[j] = c[k] if k >= 0 else (-c[k + d]) % q
        M.append(row)
    rhs = [1] + [0] * (d - 1)
    A = [M[i][:] + [rhs[i]] for i in range(d)]
    for col in range(d):
        p = next((r for r in range(col, d) if A[r][col] % q), None)
        if p is None:
            return None
        A[col], A[p] = A[p], A[col]
        inv = pow(A[col][col], -1, q)
        A[col] = [x * inv % q for x in A[col]]
        for r in range(d):
            if r != col and A[r][col]:
                f = A[r][col]
                A[r] = [(x - f * y) % q for x, y in zip(A[r], A[col])]
    return [A[i][d] for i in range(d)]


def decode_one_coefficient(q, ell, y):
    """Given y = u*ell + small (mod q), find u. Kannan embedding + LLL (fpylll)."""
    m = len(ell)
    B = IntegerMatrix(m + 1, m + 1)
    for j in range(m):
        B[0, j] = ell[j]
    for i in range(1, m):
        B[i, i] = q
    # row m is the target; the first row and q-rows span u*ell + qZ^m
    # (we drop the qZ row of coordinate 0 since ell[0] is made 1 by scaling)
    for j in range(m):
        B[m, j] = y[j]
    B[m, m] = 1
    LLL.reduction(B)
    for i in range(m + 1):
        if abs(B[i, m]) == 1:
            e = [B[i, j] * B[i, m] for j in range(m)]  # e = +-(y - u*ell)
            u = (y[0] - e[0]) % q
            return u
    return None


def attack(R, key, honest_pts, corrupt_pts, zeta1, s_shares, c0, f):
    """Recover s*c0 coefficient-wise from the honest release shares of one identity, then s."""
    q = R.q
    # polynomial through the corrupt shares with value 0 at 0 (known to the attacker), and the
    # degree-f polynomial ell vanishing on the corrupt points with ell(0)=1
    lam_c = {}
    def ell_at(x):
        v = 1
        for j in corrupt_pts:
            v = v * (j - x) % q * pow(j, -1, q) % q
        return v
    def known_at(x, coeff):
        # interpolate the corrupt values (with value 0 at 0) at x: Lagrange on points {0} u C
        pts = [0] + corrupt_pts
        vals = [0] + [R.mul(s_shares[j], c0)[coeff] for j in corrupt_pts]
        acc = 0
        for a_, va in zip(pts, vals):
            if va == 0:
                continue
            num = den = 1
            for b_ in pts:
                if b_ != a_:
                    num = num * (x - b_) % q
                    den = den * (a_ - b_) % q
            acc = (acc + va * num * pow(den, -1, q)) % q
        return acc
    ell = [ell_at(x) for x in honest_pts]
    inv0 = pow(ell[0], -1, q)
    ell_n = [e * inv0 % q for e in ell]  # scale so ell_n[0] = 1 (u' = u*ell[0])
    sc0 = []
    for co in range(R.d):
        y = [(zeta1[x][co] - known_at(x, co)) % q for x in honest_pts]
        u_scaled = decode_one_coefficient(q, ell_n, y)
        if u_scaled is None:
            return None
        sc0.append(u_scaled * inv0 % q)
    ci = invert(R, c0)
    if ci is None:
        return None
    return R.mul(sc0, ci)


def main():
    n, f, d, logP = (int(x) for x in (sys.argv[1:] + ["7", "2", "32", "30"][len(sys.argv) - 1:]))
    rng = random.Random(20261221)
    R = Ring(d, Q61)
    beta = 1 << 49
    key = C1Key(R, beta, 4.0, rng)
    P = 1 << logP
    pts = list(range(1, n + 1))
    print(f"n={n} f={f} d={d} q~2^61 P=2^{logP} beta=2^49")

    # long-term state: shares of s (Shamir over Z_q) and of the PRF key (Shamir over Z_QK)
    s_sh = shamir(R, key.s, f, pts, rng)
    Rk = Ring(d, QK)
    k = [rng.randrange(QK) for _ in range(d)]
    k_sh = shamir(Rk, k, f, pts, rng)

    # ---- Part 1: correctness with a first round and a fixed consecutive T ----
    T = list(range(f + 1, 2 * f + 2))  # adversary withholds 1..f; best consecutive honest set
    from fractions import Fraction
    mu = []
    for i in T:  # exact integer Lagrange coefficients (T consecutive => integers)
        v = Fraction(1)
        for j in T:
            if j != i:
                v *= Fraction(j, j - i)
        assert v.denominator == 1
        mu.append(int(v))
    assert all(m_ % R.q == l for m_, l in zip(mu, lagrange_at0(T, R.q)))
    print(f"Part 1: T={T[0]}..{T[-1]}, integer coefficients mu (Delta_T=1), ||mu||_2=2^{0.5*math.log2(sum(x*x for x in mu)):.1f}")
    widths, ok_all = [], True
    for trial in range(8):
        ident = f"block-{trial}-{rng.random()}"
        h = key.h(ident)
        F = {i: [prf_box(R, k_sh[i], ident, j, P) for j in (0, 1, 3)] for i in pts}
        omega = {i: R.add(R.add(F[i][0], R.mul(key.a, F[i][1])), R.mul(h, F[i][2])) for i in pts}
        w = R.zero()
        for i, m_ in zip(T, mu):
            w = R.add(w, R.smul(m_ % R.q, omega[i]))
        c0, c1 = key.decomp(R.sub(key.t, w))
        zeta1 = {i: R.add(F[i][1], R.mul(s_sh[i], c0)) for i in pts}
        z1, z3 = R.zero(), R.zero()
        for i, m_ in zip(T, mu):
            z1 = R.add(z1, R.smul(m_ % R.q, zeta1[i]))
            z3 = R.add(z3, R.smul(m_ % R.q, F[i][2]))
        z0 = key.complete(ident, z1, c0, z3)
        zbar = (z0, z1, c0, z3)
        bits = [rng.randrange(2) for _ in range(d)]
        ct = key.encrypt(ident, bits, rng)
        dec, noise = key.decrypt(zbar, ct, d)
        p1 = R.center(R.sub(z1, R.mul(key.s, c0)))
        widths.append(math.sqrt(sum(x * x for x in p1) / d))
        ok = key.key_relation_holds(ident, zbar) and dec == bits
        ok_all &= ok
        if trial < 3:
            print(f"  id {trial}: relation {key.key_relation_holds(ident, zbar)}, decrypts {dec == bits}, "
                  f"noise 2^{math.log2(noise+1):.1f} (q/4=2^59), ||z1||_inf 2^{math.log2(R.linf(z1)):.1f}")
    expect = math.sqrt(sum(x * x for x in mu)) * P / math.sqrt(12)
    print(f"  all 8 identities valid and decrypt: {ok_all}")
    print(f"  combined perturbation p1 = z1 - s*c0: rms 2^{math.log2(sum(widths)/len(widths)):.2f}; "
          f"a sum of independent boxes with these coefficients would have 2^{math.log2(expect):.2f}")

    # ---- Part 2: the attack on one release ----
    if not HAVE_FPYLLL:
        print("Part 2 needs fpylll (run under sage -python)")
        return
    corrupt = list(range(1, f + 1))
    honest = [i for i in pts if i not in corrupt]
    ident = "attack-target"
    h = key.h(ident)
    F = {i: [prf_box(R, k_sh[i], ident, j, P) for j in (0, 1, 3)] for i in pts}
    c0 = key.decomp(R.sub(key.t, R.zero()))[0]  # any public c0; the attack does not use how c0 arose
    zeta1 = {i: R.add(F[i][1], R.mul(s_sh[i], c0)) for i in honest}
    t0 = time.time()
    s_rec = attack(R, key, honest, corrupt, zeta1, s_sh, c0, f)
    print(f"Part 2: attacker holds the {f} corrupt shares of s and sees the {len(honest)} honest release shares of ONE identity")
    print(f"  recovered s exactly: {s_rec == key.s}   ({time.time()-t0:.1f}s; BDD in dimension {len(honest)+1}, "
          f"residual 2^{logP} against q^((m-1)/m) = 2^{61*(len(honest)-1)/len(honest):.1f})")


if __name__ == "__main__":
    main()
