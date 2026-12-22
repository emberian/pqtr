import random, sys, time
from gf import *
random.seed(20261221)
def packed_poly(xs, sl, d):
    """random degree-d polynomial, returned as evaluations at xs."""
    co = [random.randrange(Q) for _ in range(d + 1)]
    return [horner(co, x) for x in xs], [horner(co, b) for b in sl]
# --- Carbon's own (never run) test, sharing.rs:709: n=31 f=10 w=4 D=13, 12 rows, 10 errors > radius 8
n, f, w = 31, 10, 4; d = f + w - 1; xs = parties(n); sl = slots(w); rows = 12
true = [packed_poly(xs, sl, d)[0] for _ in range(rows)]
cols = [[true[r][i] for r in range(rows)] for i in range(n)]
bad = [0, 3, 5, 8, 11, 14, 17, 21, 25, 29]
noisy = [c[:] for c in cols]
for ci, i in enumerate(bad):
    for r in range(rows): noisy[i][r] = (noisy[i][r] + (ci * 53 + r * 97 + 13) % (Q - 1) + 1) % Q
sus = rs_locate_interleaved(xs, d + 1, f, noisy)
print("T1a stacked-Hankel, full-rank errors, e=10 > unique radius 8:", "located exactly" if sus == bad else ("superset" if sus and set(bad) <= set(sus) else f"FAIL {sus}"))
row0 = [cols[i][0] for i in range(n)]
r1 = row0[:]
for ci, i in enumerate(bad): r1[i] = (r1[i] + (ci + 1) * 41) % Q
t = time.time(); lst = gs_list_decode(xs, d, n - f, r1)
print("T1b GS (Koetter+RR), one row, 10 errors:", "truth in list" if row0 in lst else "FAIL", f"list size {len(lst)}, params (s,c_max,l_max)={gs_params(n, d, n - f)}, {time.time()-t:.1f}s")
# --- rank-r adversarial errors against the stacked-Hankel locator (claim: r/(r+1)*(n-k) >= e suffices)
def rank_r_errors(rank, e):
    pos = random.sample(range(n), e)
    basis = [[random.randrange(1, Q) for _ in range(rows)] for _ in range(rank)]
    nz = [c[:] for c in cols]
    for j, i in enumerate(pos):
        # every corrupt column is a nonzero combination of `rank` fixed directions
        co = [random.randrange(1, Q) if (b == j % rank or random.random() < .5) else 0 for b in range(rank)]
        for r in range(rows): nz[i][r] = (nz[i][r] + sum(c * bv[r] for c, bv in zip(co, basis))) % Q
    return sorted(pos), nz
print("T2 stacked-Hankel vs error rank at n=31,k=14,e=10 (n-k=17; unique radius 8); 20 trials each")
for rank in [1, 2, 3, 4, 5, 10]:
    ok = 0
    for _ in range(20):
        pos, nz = rank_r_errors(rank, 10)
        s = rs_locate_interleaved(xs, d + 1, f, nz)
        ok += (s is not None and set(pos) <= set(s) and n - len(s) >= d + 1)
    claim = rank / (rank + 1) * (n - d - 1) >= 10
    guaranteed = 2 * 10 - rank <= n - (d + 1) - 1
    print(f"   rank {rank:2d}: located {ok}/20   Carbon's stated condition holds: {claim}   2e-r<=n-k-1: {guaranteed}")
