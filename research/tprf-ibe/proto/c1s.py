"""C1-S: C1's key relation, released per identity with no Prep, no pools and no state.

The perturbation of each release comes from each member's own PRF key; the partial releases
are masked with pairwise PRF zero-shares for a release set T fixed after round 1
(the masking of Colin de Verdiere-Passelegue-Stehle 2026 and Threshold Raccoon).

After the decision of identity x, attempt a:
  R1  every member i:  r_i = (r0, r1, r3) = Gauss(sigma_r; PRF(kappa_i, x, a))
                       omega_i = r0 + a*r1 + h_x*r3                         (one ring element)
  T   = the members whose omega arrived (a public rule; here: all who sent)
  c0, c1 = Decomp(t - sum_{i in T} omega_i)
  R2  every i in T:    zeta_i = ( lambda_i^T [s]_i c0 + r1 + m1_i,  r3 + m3_i ),
                       m_i = sum_{j in T, j != i} (PRF(k_ij, x, a, T) - PRF(k_ji, x, a, T))  (sums to 0 over T)
  Comb: z1 = sum zeta_i[0], z3 = sum zeta_i[1], z0 = t - a z1 - b c0 - h z3.
A member of T that sends omega and withholds zeta forces attempt a+1 with fresh r, m and T.

Checks printed:
  * correctness, KeyValid and decryption for many identities, and one churn (withholding) event;
  * the combined key's perturbation against the intended distribution (sum of |T| independent
    Gaussians of width sigma_r): mean, std ratio, Kolmogorov-Smirnov distance per block;
  * the honest partial releases are uniform mod q (chi-square on the top 4 bits);
  * the decoding attack that breaks the literal proposal returns garbage here.
usage: sage -python c1s.py [n f d ids]
"""
import sys, os, math, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ring import Ring, Q61, C1Key, hash_gauss, hash_uniform, lagrange_at0, shamir
import tprf_literal as TL


class Member:
    def __init__(self, i, s_share, kappa, pair_keys):
        self.i, self.s, self.kappa, self.pk = i, s_share, kappa, pair_keys  # pk[j] = (k_ij, k_ji)


def setup(R, key, n, f, rng):
    pts = list(range(1, n + 1))
    s_sh = shamir(R, key.s, f, pts, rng)
    K = {(i, j): rng.getrandbits(128).to_bytes(16, "little") for i in pts for j in pts if i != j}
    members = {i: Member(i, s_sh[i], rng.getrandbits(128).to_bytes(16, "little"),
                         {j: (K[(i, j)], K[(j, i)]) for j in pts if j != i}) for i in pts}
    return pts, members


def perturb(R, m, x, att, sigma):
    return [hash_gauss(R, sigma, b"c1s/r", m.kappa, x, att, blk) for blk in (0, 1, 3)]


def mask(R, m, x, att, T, blk):
    acc = R.zero()
    for j in T:
        if j == m.i:
            continue
        kij, kji = m.pk[j]
        acc = R.add(acc, R.sub(hash_uniform(R, b"c1s/m", kij, x, att, tuple(T), blk),
                               hash_uniform(R, b"c1s/m", kji, x, att, tuple(T), blk)))
    return acc


def release(R, key, members, x, sigma, withhold=(), rng=None):
    """Runs attempts until one completes. Returns (zbar, T, attempts, partials of the last attempt, c0)."""
    h = key.h(x)
    excluded = set()
    att = 0
    while True:
        att += 1
        rs = {i: perturb(R, m, x, att, sigma) for i, m in members.items() if i not in excluded}
        omega = {i: R.add(R.add(r[0], R.mul(key.a, r[1])), R.mul(h, r[2])) for i, r in rs.items()}
        T = sorted(omega)
        w = R.zero()
        for i in T:
            w = R.add(w, omega[i])
        c0, c1 = key.decomp(R.sub(key.t, w))
        lam = dict(zip(T, lagrange_at0(T, R.q)))
        zeta = {}
        for i in T:
            if i in withhold and att == 1:
                continue  # sends omega, withholds zeta
            m = members[i]
            z1 = R.add(R.add(R.smul(lam[i], R.mul(m.s, c0)), rs[i][1]), mask(R, m, x, att, T, 1))
            z3 = R.add(rs[i][2], mask(R, m, x, att, T, 3))
            zeta[i] = (z1, z3)
        if set(zeta) != set(T):
            excluded |= set(T) - set(zeta)
            continue
        z1, z3 = R.zero(), R.zero()
        for i in T:
            z1 = R.add(z1, zeta[i][0])
            z3 = R.add(z3, zeta[i][1])
        z0 = key.complete(x, z1, c0, z3)
        return (z0, z1, c0, z3), T, att, zeta, c0, rs, c1


def ks_normal(xs, sd):
    xs = sorted(xs)
    n = len(xs)
    dmax = 0.0
    for k, v in enumerate(xs):
        cdf = 0.5 * (1 + math.erf(v / (sd * math.sqrt(2))))
        dmax = max(dmax, abs(cdf - (k + 1) / n), abs(cdf - k / n))
    return dmax


def main():
    n, f, d, ids = (int(x) for x in (sys.argv[1:] + ["7", "2", "32", "60"][len(sys.argv) - 1:]))
    rng = random.Random(7)
    R = Ring(d, Q61)
    key = C1Key(R, 1 << 49, 4.0, rng)
    sigma = float(1 << 30)
    pts, members = setup(R, key, n, f, rng)
    print(f"C1-S toy: n={n} f={f} d={d} q~2^61 sigma_r=2^30 per member; {ids} identities")

    zbar, T, att, zeta, c0, rs, c1 = release(R, key, members, "churn-test", sigma, withhold=(1,))
    bits = [rng.randrange(2) for _ in range(d)]
    dec, noise = key.decrypt(zbar, key.encrypt("churn-test", bits, rng), d)
    print(f"churn: member 1 withholds zeta in attempt 1 -> released in attempt {att} with |T|={len(T)}; "
          f"relation {key.key_relation_holds('churn-test', zbar)}, decrypts {dec == bits}")

    ok = True
    dev1, dev3, dev0 = [], [], []
    chi = [0] * 16
    nT = None
    for k in range(ids):
        x = f"block-{k}"
        zbar, T, att, zeta, c0, rs, c1 = release(R, key, members, x, sigma)
        nT = len(T)
        z0, z1, c0, z3 = zbar
        bits = [rng.randrange(2) for _ in range(d)]
        dec, noise = key.decrypt(zbar, key.encrypt(x, bits, rng), d)
        ok &= key.key_relation_holds(x, zbar) and dec == bits
        # perturbation actually carried by the key, against the per-member draws
        p1 = R.center(R.sub(z1, R.mul(key.s, c0)))
        p0 = R.center(R.sub(R.sub(z0, R.mul(key.sp, c0)), c1))
        dev1 += p1
        dev3 += R.center(z3)
        dev0 += p0
        for i in T[f:]:  # honest members' partials
            for v in zeta[i][0][:8]:
                chi[v * 16 // R.q] += 1
    sd = math.sqrt(nT) * sigma
    print(f"{ids} identities: relation and decryption all hold: {ok}")
    for name, xs in (("z1 - s c0", dev1), ("z0 - s' c0 - c1", dev0), ("z3", dev3)):
        mu = sum(xs) / len(xs)
        sdev = math.sqrt(sum(v * v for v in xs) / len(xs) - mu * mu)
        print(f"  {name:16s}: mean/sd {mu/sd:+.4f}, sd ratio {sdev/sd:.4f}, KS distance to N(0, |T| sigma^2) "
              f"{ks_normal(xs, sd):.4f} over {len(xs)} coefficients (KS 1% critical {1.63/math.sqrt(len(xs)):.4f})")
    tot = sum(chi)
    stat = sum((c - tot / 16) ** 2 / (tot / 16) for c in chi)
    print(f"  honest partial zeta_i[0], top 4 bits: chi^2 = {stat:.1f} on 15 dof (1% critical 30.6), {tot} samples")

    # the literal proposal's attack, aimed at C1-S
    corrupt = list(range(1, f + 1))
    honest = [i for i in pts if i not in corrupt]
    x = "attack-target"
    zbar, T, att, zeta, c0, rs, c1 = release(R, key, members, x, sigma)
    lam = dict(zip(T, lagrange_at0(T, R.q)))
    # attacker removes its own contributions: zeta_i - lambda_i [s]_i c0 for corrupt i is known; feed
    # honest zeta_i[0] scaled back by lambda_i^{-1} as "shares of s c0"
    z_h = {i: R.smul(pow(lam[i], -1, R.q), zeta[i][0]) for i in honest}
    s_sh = {i: members[i].s for i in pts}
    try:
        s_rec = TL.attack(R, key, honest, corrupt, z_h, s_sh, c0, f)
    except Exception as e:
        s_rec = None
    print(f"  decoding attack of tprf_literal on C1-S partials recovers s: {s_rec == key.s}")


if __name__ == "__main__":
    main()
