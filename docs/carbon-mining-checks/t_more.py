import itertools, random
from gf import *
random.seed(11)
i4 = pow(17, 64, Q)
print("T5 sqrt(-1) mod 3329: 17^64 =", i4, "and", Q - i4, "; check", i4 * i4 % Q == Q - 1, "; Carbon's 1834^2 =", 1834 * 1834 % Q, "order of 1834:", next(k for k in range(1, Q) if pow(1834, k, Q) == 1))
mu4 = [1, i4, Q - 1, Q - i4]
maps = set(itertools.permutations([-1, 0, 0, 1]))
print("   maps mu_4 -> {-1,0,0,1} with no u^3 term:", sum(sum(v * pow(u, 1, Q) for v, u in zip(p, mu4)) % Q == 0 for p in maps), "of", len(maps))
# structured low-rank errors against the stacked-Hankel locator: rank 2, but 9 of 10 wrong columns collinear
n, f, w = 31, 10, 4; d = f + w - 1; xs = parties(n); rows = 12
def poly_evals():
    co = [random.randrange(Q) for _ in range(d + 1)]; return [horner(co, x) for x in xs]
true = [poly_evals() for _ in range(rows)]
cols = [[true[r][i] for r in range(rows)] for i in range(n)]
for split in [(9, 1), (8, 2), (7, 3), (5, 5)]:
    ok = 0
    for _ in range(20):
        pos = random.sample(range(n), 10)
        b1 = [random.randrange(1, Q) for _ in range(rows)]; b2 = [random.randrange(1, Q) for _ in range(rows)]
        nz = [c[:] for c in cols]
        for j, i in enumerate(pos):
            b = b1 if j < split[0] else b2; s = random.randrange(1, Q)
            for r in range(rows): nz[i][r] = (nz[i][r] + s * b[r]) % Q
        sus = rs_locate_interleaved(xs, d + 1, f, nz)
        ok += (sus is not None and set(pos) <= set(sus))
    print(f"T8 rank-2 errors, {split[0]} columns along b1 and {split[1]} along b2 (e=10, n-k=17): located {ok}/20")
# list decoding needs almost every honest vote. Some multiplicity works iff (m-f)^2 > m*D
# (the monomial count over the condition count tends to agree^2/(m*D) as s grows).
print("T9 votes needed for list decoding when f of the m votes present are wrong")
for n, ws in [(100, [8, 10, 12]), (2000, [128, 160, 192])]:
    f = (n - 1) // 3
    for w in ws:
        D = f + w - 1
        m_min = next(m for m in range(f + D + 1, n + 1) if (m - f) ** 2 > m * D)
        p = gs_params(m_min, D, m_min - f, smax=5000)
        print(f"   n={n} w={w}: m >= {m_min} of {n} votes (at most {n - m_min} honest votes missing; multiplicity {p[0] if p else '>5000'} at that edge); with anchors any {D+1} valid votes do")
