"""Experiments for release decoder (b), the folded sharing of an ML-KEM-768 secret key.
Usage: python3 -I run_folded.py table            largest decodable degree and privacy per layout
       python3 -I run_folded.py n100 [seeds]     full-size decoding, n = 100, f = 33 wrong bundles; JSON lines"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from gf import Q, mm, kernel
import folded as fo
from test_folded import structured_errors, second_codeword


def layouts(n, f):
    rows = []
    for m in (4, 8, 12, 16, 24, 32):
        for w in (32, 64, 128, 256, 384, 768):
            if n * m + w > Q - 1:
                continue
            kb = fo.max_degree_bound(n, f, m)
            if not kb or kb[0] <= w:
                continue
            K, s, D = kb
            rows.append(dict(n=n, f=f, m=m, w=w, polys=768 // w, K=K, s=s, D=D, privacy=(K - w) // m,
                             share_elements=768 // w * m, share_bytes=768 // w * m * 12 / 8,
                             system=n * (m - s + 1), list_bound=(s - 1) ** 2 + 1))
    return rows


def three_list(F, coef, bad, honest, rng):
    """Two further polynomials, each with t right bundles, when the degree allows it: P_i = P + Z_{H_i} g_i
    with the wrong bundles split into those carrying P_1, those carrying P_2 and those where P_1 = P_2."""
    n, m, K = F.n, F.m, F.K
    e, t = len(bad), n - len(bad)
    for a in range(min(len(honest), (K - 1) // m), (t + 1) // 2 - 1, -1):
        b = t - a
        b12, c0 = 2 * b - e, 2 * a - len(honest)
        if b > e or b12 < 0 or c0 < 0:
            continue
        H1, H2 = honest[:a], honest[len(honest) - a:]
        B12 = bad[:b12]
        deg = K - a * m                                     # g_i has `deg` coefficients
        if 2 * deg <= b12 * m:
            continue
        x = F.pts[B12].ravel()
        z1, z2 = np.ones(len(x), dtype=np.int64), np.ones(len(x), dtype=np.int64)
        for r in F.pts[H1].ravel():
            z1 = z1 * ((x - r) % Q) % Q
        for r in F.pts[H2].ravel():
            z2 = z2 * ((x - r) % Q) % Q
        V = F.vand(x, deg)
        ker = kernel(np.concatenate([V * z1[:, None] % Q, (-(V * z2[:, None])) % Q], axis=1))
        if len(ker) == 0:
            continue
        sol = mm(rng.integers(1, Q, (1, len(ker)), dtype=np.int64), ker)[0]
        alts = []
        for g, H in ((sol[:deg], H1), (sol[deg:], H2)):
            z = np.array([1], dtype=np.int64)
            for r in F.pts[H].ravel():
                z = (np.concatenate([[0], z]) - int(r) * np.concatenate([z, [0]])) % Q
            prod = np.zeros(K, dtype=np.int64)
            for i, gi in enumerate(g):
                if gi:
                    prod[i:i + len(z)] = (prod[i:i + len(z)] + int(gi) * z) % Q
            alts.append((coef + prod) % Q)
        V = F.vand(F.pts, K)
        y = mm(V, coef[:, None])[:, 0].reshape(n, m)
        v1 = mm(V, alts[0][:, None])[:, 0].reshape(n, m)
        v2 = mm(V, alts[1][:, None])[:, 0].reshape(n, m)
        only = e - b12
        y[bad[:b12 + only // 2 + only % 2]] = v1[bad[:b12 + only // 2 + only % 2]]
        y[bad[b12 + only // 2 + only % 2:]] = v2[bad[b12 + only // 2 + only % 2:]]
        return y, alts
    return None, []


def run(n, m, w, kind, seed, K=None, tag_cache={}):
    import release_decode as rd
    f = (n - 1) // 3
    Kmax, s, D = fo.max_degree_bound(n, f, m)
    K = K or Kmax
    F = fo.Folded(n, m, K, w)
    rng = np.random.default_rng(seed)
    ek, s_hat = rd.make_key(seed % 4)
    if ek not in tag_cache:
        tag_cache[ek] = rd.KeyTag(ek)
    tag = tag_cache[ek]
    Pn = 768 // w
    secret = s_hat.reshape(Pn, w)
    Y, coef = F.share(secret, rng)
    perm = rng.permutation(n)
    bad, honest = np.sort(perm[:f]), np.sort(perm[f:])
    alt_count = 0
    for p in range(Pn):
        r2 = np.random.default_rng(1000 * seed + (0 if kind in ("second", "second_same_slots", "two", "three") else p))
        if kind == "three":
            y, alts = three_list(F, coef[p], bad, honest, r2)
            if y is None:
                return None
        else:
            y, alts = structured_errors(F, coef[p], bad, honest, r2, kind)
        Y[:, p, :] = y
        alt_count = len(alts)
    t0 = time.time()
    out, info = F.decode(Y, f, np.random.default_rng(seed + 999))
    t1 = time.time()
    secrets = {c.tobytes(): c for c in out}                 # candidates with the same secret slots are one key
    valid = [c for c in secrets.values() if tag.valid(c.reshape(-1))]
    rec = dict(n=n, f=f, m=m, w=w, polys=Pn, K=K, privacy=F.privacy, share_elements=Pn * m, kind=kind, seed=seed,
               planted_alternatives=alt_count, candidates=len(out), distinct_secrets=len(secrets), valid=len(valid),
               recovered=bool(len(valid) == 1 and np.array_equal(valid[0].reshape(-1), s_hat)),
               seconds_decode=round(t1 - t0, 2), seconds_tag=round(time.time() - t1, 2))
    rec.update(info)
    return rec


if __name__ == "__main__":
    which = sys.argv[1]
    if which == "table":
        for n in (100,):
            f = (n - 1) // 3
            print(f"n = {n}, f = {f} wrong bundles; points in GF(3329)^* (n m + w <= 3328); unique decoding {f}, Guruswami-Sudan {((n - f) ** 2 - 1) // n}, 2f = {2 * f}")
            print("m    w    polys  K     s  list<=  privacy  share (elements, bytes)  interpolation system")
            for r in layouts(n, f):
                print(f"{r['m']:2d}  {r['w']:4d}  {r['polys']:3d}   {r['K']:5d}  {r['s']:2d}  {r['list_bound']:3d}     {r['privacy']:3d}      {r['share_elements']:4d}  {r['share_bytes']:6.0f}          {r['system']}")
    elif which == "n100":
        seeds = [int(x) for x in sys.argv[2].split(",")] if len(sys.argv) > 2 else [1, 2]
        for m, w in ((24, 256), (16, 128), (32, 128), (8, 64), (24, 768)):
            for kind in ("garbage", "one_position", "constant", "half", "second", "second_same_slots", "two", "three"):
                for sd in seeds:
                    rec = run(100, m, w, kind, sd)
                    if rec is None:
                        rec = dict(n=100, m=m, w=w, kind=kind, seed=sd, skipped="construction not possible at this degree")
                    print(json.dumps(rec), flush=True)
