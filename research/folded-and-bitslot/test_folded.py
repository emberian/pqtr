"""Tests of folded.py at small sizes. Usage: python3 -I test_folded.py [trials] [seed]

  - rref_blocked equals gf.rref
  - random codes and random structured wrong bundles: the true polynomial is in the list, every
    listed polynomial has at least t right bundles, the list is within (s-1)^2 + 1, and the list
    equals the brute-force list when the solution space is small enough to enumerate
  - a wrong bundle that cancels in the combination is detected"""
import itertools, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from gf import Q, mm, rref
import folded as fo


def structured_errors(F, coef, bad, honest, rng, kind):
    """Received word (n x m) for one polynomial with the bundles in `bad` wrong. Returns (y, alternatives)."""
    n, m, K = F.n, F.m, F.K
    V = F.vand(F.pts, K)
    y = mm(V, coef[:, None])[:, 0].reshape(n, m)
    alts = []
    if kind == "garbage":
        y[bad] = rng.integers(0, Q, (len(bad), m))
    elif kind == "one_position":
        for j in bad:
            y[j, rng.integers(0, m)] += 1 + rng.integers(0, Q - 1)
    elif kind == "constant":
        y[bad] = (y[bad] + rng.integers(1, Q, m)[None, :]) % Q
    elif kind in ("second", "second_same_slots"):
        # another polynomial agreeing with all wrong bundles and with as many right ones as the degree allows
        extra = min(F.w, K - 1) if kind == "second_same_slots" else 0
        a = max(0, min(len(honest), (K - 1 - extra) // m))
        roots = list(F.pts[honest[:a]].ravel()) + list(F.slots[:extra])
        alt = second_codeword(coef, roots, K, rng)
        y[bad] = mm(F.vand(F.pts[bad], K), alt[:, None])[:, 0].reshape(len(bad), m)
        alts.append(alt)
    elif kind == "two":
        # two further polynomials; the wrong bundles are split between them
        a = min(len(honest), (K - 1) // m)
        h = len(bad) // 2
        for part, hs in ((bad[:h], honest[:a]), (bad[h:], honest[len(honest) - a:])):
            alt = second_codeword(coef, list(F.pts[hs].ravel()), K, rng)
            y[part] = mm(F.vand(F.pts[part], K), alt[:, None])[:, 0].reshape(len(part), m)
            alts.append(alt)
    elif kind == "half":
        h = len(bad) // 2
        y[bad[:h]] = rng.integers(0, Q, (h, m))
        y[bad[h:]] = (y[bad[h:]] + 7) % Q
    else:
        raise ValueError(kind)
    return y % Q, alts


def second_codeword(coef, roots, K, rng):
    z = np.array([1], dtype=np.int64)
    for r in roots:
        z = (np.concatenate([[0], z]) - int(r) * np.concatenate([z, [0]])) % Q
    assert len(z) <= K
    g = rng.integers(0, Q, K - len(z) + 1, dtype=np.int64)
    g[0] = 1 + rng.integers(0, Q - 1)
    prod = np.zeros(K, dtype=np.int64)
    for i, gi in enumerate(g):
        prod[i:i + len(z)] = (prod[i:i + len(z)] + int(gi) * z) % Q
    return (coef + prod) % Q


KINDS = ("garbage", "one_position", "constant", "second", "second_same_slots", "two", "half")


def main():
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 150
    rng = np.random.default_rng(int(sys.argv[2]) if len(sys.argv) > 2 else 3)
    for _ in range(30):
        R_, C = int(rng.integers(1, 90)), int(rng.integers(1, 90))
        M = rng.integers(0, Q, (R_, C)) * (rng.random((R_, C)) < 0.7)
        if rng.random() < 0.5:
            M = mm(rng.integers(0, Q, (R_, 3)), rng.integers(0, Q, (3, C)))
        a, pa = rref(M)
        b, pb = fo.rref_blocked(M, block=int(rng.integers(1, 20)))
        assert pa == pb and np.array_equal(a, b)
    print("rref_blocked equals gf.rref on 30 random matrices")
    stats = dict(trials=0, max_list=0, lists_gt1=0, max_dim=0, planted_in_list=0, by_kind={})
    while stats["trials"] < trials:
        n = int(rng.integers(6, 15))
        m = int(rng.integers(3, 9))
        e = int(rng.integers(1, (n - 1) // 2 + 1))
        w = int(rng.integers(1, m + 1))
        kb = fo.max_degree_bound(n, e, m)
        if not kb or kb[0] <= w:
            continue
        K = kb[0] if rng.random() < 0.5 else int(rng.integers(max(w, kb[0] // 2), kb[0] + 1))
        if not fo.decoding_parameters(n, e, m, K):
            continue
        F = fo.Folded(n, m, K, w)
        secret = rng.integers(0, Q, (1, w), dtype=np.int64)
        Y, coef = F.share(secret, rng)
        assert np.array_equal(mm(F.vand(F.slots, K), coef.T).T, secret)
        e_act = e if rng.random() < 0.7 else int(rng.integers(0, e + 1))
        perm = rng.permutation(n)
        bad, honest = np.sort(perm[:e_act]), np.sort(perm[e_act:])
        kind = KINDS[int(rng.integers(0, len(KINDS)))]
        y, alts = structured_errors(F, coef[0], bad, honest, rng, kind) if e_act else (Y[:, 0, :].copy(), [])
        lst, info = F.list_decode(y, e)
        t = n - e
        V = F.vand(F.pts, K)
        got = {c.tobytes() for c, _ in lst}
        assert coef[0].tobytes() in got, ("true polynomial missing", n, m, e, K, kind, info)
        for c, agree in lst:
            val = mm(V, c[:, None])[:, 0].reshape(n, m)
            assert int(np.all(val == y, axis=1).sum()) >= t and np.array_equal(np.all(val == y, axis=1), agree)
        for alt in alts:
            val = mm(V, alt[:, None])[:, 0].reshape(n, m)
            if int(np.all(val == y, axis=1).sum()) >= t:
                assert alt.tobytes() in got, ("an alternative with t right bundles is missing", kind, info)
                stats["planted_in_list"] += 1
        assert len(lst) <= info["list_bound"], (len(lst), info)
        stats["trials"] += 1
        stats["max_list"] = max(stats["max_list"], len(lst))
        stats["lists_gt1"] += len(lst) > 1
        stats["max_dim"] = max(stats["max_dim"], info["space_dim"])
        k = stats["by_kind"].setdefault(kind, [0, 0])
        k[0] += 1
        k[1] = max(k[1], len(lst))
    print(stats)
    # exhaustive comparison over a small field is not available (the field is fixed); instead compare with
    # brute force over the solution space when its dimension is 1: all q members are evaluated
    checked = 0
    while checked < 12:
        n, m, e = 9, 4, 3
        K = fo.max_degree_bound(n, e, m)[0]
        F = fo.Folded(n, m, K, 2)
        Y, coef = F.share(rng.integers(0, Q, (1, 2), dtype=np.int64), rng)
        perm = rng.permutation(n)
        bad, honest = np.sort(perm[:e]), np.sort(perm[e:])
        y, alts = structured_errors(F, coef[0], bad, honest, rng, ("second", "two", "half")[checked % 3])
        s, D = fo.decoding_parameters(n, e, m, K)
        A0, A, _ = F.interpolate(y, s, D)
        c0, Bas = F.solution_space(A0, A)
        if c0 is None or len(Bas) != 1:
            continue
        V = F.vand(F.pts, K)
        vals = (mm(V, c0[:, None])[:, 0][None, :] + np.arange(Q)[:, None] * mm(V, Bas.T)[:, 0][None, :]) % Q
        agree = np.all(vals.reshape(Q, n, m) == y[None], axis=2).sum(axis=1)
        brute = {((c0 + th * Bas[0]) % Q).tobytes() for th in np.nonzero(agree >= n - e)[0]}
        lst, _ = F.prune(y, c0, Bas, n - e)
        assert brute == {c.tobytes() for c, _ in lst}
        checked += 1
    print("pruned list equals the brute-force list over a one-dimensional solution space: 12 of 12")
    # cancellation in the combination
    F = fo.Folded(9, 4, 14, 2)
    sec = rng.integers(0, Q, (2, 2), dtype=np.int64)
    Y, coef = F.share(sec, rng)
    rr = np.random.default_rng(77)
    rho = np.random.default_rng(77).integers(1, Q, 2)
    err = rng.integers(1, Q, 4)
    Y[3, 0] = (Y[3, 0] + err * int(rho[1])) % Q
    Y[3, 1] = (Y[3, 1] - err * int(rho[0])) % Q                       # rho . error = 0 for the first combination
    out, info = F.decode(Y, 2, rr)
    assert info["attempt"] == 2 and len(out) == 1 and np.array_equal(out[0], sec), info
    print("a wrong bundle that cancels in the first combination is detected; second combination decodes")


if __name__ == "__main__":
    main()
