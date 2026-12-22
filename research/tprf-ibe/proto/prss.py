"""C1-R: exact non-interactive sharing of fresh perturbations by replicated PRF keys (CDI05 PRSS).

For every f-subset A of the members there is a PRF key k_A, held by the members outside A.
For identity x member i computes, alone,
    [p]_i = sum_{A not containing i} G(k_A, x) * f_A(alpha_i),   f_A(X) = prod_{j in A} (1 - X/alpha_j),
an EXACT degree-f Shamir share of p = sum_A G(k_A, x) (f_A(0) = 1, f_A vanishes on A).
Because the shares are an exact codeword, v2's agreement rule works unchanged:
  R1 omega_i = [p0]_i + a [p1]_i + h_x [p3]_i, W certified by >= 2f+1 agreeing points;
  R2 zeta_i = ([p1]_i + [s]_i c0, [p3]_i), decoded with up to f wrong shares.
For any corrupt set C of size f, G(k_C, x) is unknown to the adversary: one fresh summand.
The cost: C(n, f) keys and a perturbation that is a sum of C(n, f) Gaussians.
usage: sage -python prss.py [n f d ids]
"""
import sys, os, math, random, itertools
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ring import Ring, Q61, C1Key, hash_gauss, lagrange_at0, shamir
import tprf_literal as TL


def fA_at(A, x, q):
    v = 1
    for j in A:
        v = v * (j - x) % q * pow(j, -1, q) % q
    return v


def share(R, keys, i, x, blk, sigma):
    acc = R.zero()
    for A, k in keys.items():
        if i in A:
            continue
        acc = R.add(acc, R.smul(fA_at(A, i, R.q), hash_gauss(R, sigma, b"prss", k, x, blk)))
    return acc


def decode_agree(R, vals, f):
    """Value at 0 of the degree-f polynomial on which >= 2f+1 of the received points lie (brute force)."""
    pts = sorted(vals)
    for S in itertools.combinations(pts, f + 1):
        lam = lagrange_at0(list(S), R.q)
        # check agreement at every point: interpolate at y
        agree = 0
        for y in pts:
            acc = R.zero()
            for a_ in S:
                num = den = 1
                for b_ in S:
                    if b_ != a_:
                        num = num * (y - b_) % R.q
                        den = den * (a_ - b_) % R.q
                acc = R.add(acc, R.smul(num * pow(den, -1, R.q) % R.q, vals[a_]))
            agree += acc == vals[y]
        if agree >= 2 * f + 1:
            out = R.zero()
            for a_, l in zip(S, lam):
                out = R.add(out, R.smul(l, vals[a_]))
            return out
    return None


def main():
    n, f, d, ids = (int(x) for x in (sys.argv[1:] + ["7", "2", "32", "10"][len(sys.argv) - 1:]))
    rng = random.Random(11)
    R = Ring(d, Q61)
    key = C1Key(R, 1 << 49, 4.0, rng)
    pts = list(range(1, n + 1))
    s_sh = shamir(R, key.s, f, pts, rng)
    subsets = list(itertools.combinations(pts, f))
    keys = {A: rng.getrandbits(128).to_bytes(16, "little") for A in subsets}
    sigma = float(1 << 30)
    corrupt = list(range(1, f + 1))
    print(f"C1-R (PRSS) toy: n={n} f={f}: {len(subsets)} keys in all, {math.comb(n-1, f)} per member")
    ok = True
    dev = []
    for k in range(ids):
        x = f"block-{k}"
        h = key.h(x)
        sh = {i: [share(R, keys, i, x, blk, sigma) for blk in (0, 1, 3)] for i in pts}
        omega = {i: R.add(R.add(sh[i][0], R.mul(key.a, sh[i][1])), R.mul(h, sh[i][2])) for i in pts}
        for i in corrupt:
            omega[i] = [rng.randrange(R.q) for _ in range(d)]  # corrupt members send garbage
        w = decode_agree(R, omega, f)
        c0, c1 = key.decomp(R.sub(key.t, w))
        z1s = {i: R.add(sh[i][1], R.mul(s_sh[i], c0)) for i in pts}
        z3s = {i: sh[i][2] for i in pts}
        for i in corrupt:
            z1s[i] = [rng.randrange(R.q) for _ in range(d)]
        z1, z3 = decode_agree(R, z1s, f), decode_agree(R, z3s, f)
        z0 = key.complete(x, z1, c0, z3)
        bits = [rng.randrange(2) for _ in range(d)]
        dec, noise = key.decrypt((z0, z1, c0, z3), key.encrypt(x, bits, rng), d)
        ok &= key.key_relation_holds(x, (z0, z1, c0, z3)) and dec == bits
        dev += R.center(R.sub(z1, R.mul(key.s, c0)))
        if k == 0:
            honest = [i for i in pts if i not in corrupt]
            zh = {i: R.add(sh[i][1], R.mul(s_sh[i], c0)) for i in honest}
            try:
                s_rec = TL.attack(R, key, honest, corrupt, zh, s_sh, c0, f)
            except Exception:
                s_rec = None
            print(f"  decoding attack on honest partials recovers s: {s_rec == key.s}")
    sd = math.sqrt(len(subsets)) * sigma
    sdev = math.sqrt(sum(v * v for v in dev) / len(dev))
    print(f"  {ids} identities, {f} members sending garbage in both rounds: relation and decryption hold: {ok}")
    print(f"  z1 - s c0: sd ratio to sqrt(C(n,f))*sigma = {sdev/sd:.3f}  (the key carries all {len(subsets)} summands)")
    for N in (16, 22, 100, 128, 256, 1000):
        F = (N - 1) // 3
        print(f"  n={N:5d}: keys per member C(n-1,f) = 2^{math.log2(math.comb(N-1, F)):.1f}; perturbation growth sqrt(C(n,f)) = 2^{0.5*math.log2(math.comb(N, F)):.1f}")


if __name__ == "__main__":
    main()
