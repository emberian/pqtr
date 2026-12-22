import math, random
from gf import *
random.seed(7)
print("T3 minimal Guruswami-Sudan multiplicity s (exact monomial count, as sharing.rs:434) for f wrong votes among all n")
print("   n     w    D   agree  unique-radius  s_min  l_max  unknowns(=monomials)  Carbon cap s<=18")
for n, ws in [(16, [3]), (31, [4, 6]), (100, [8, 10, 12, 16]), (2000, [128, 160, 192, 223])]:
    f = (n - 1) // 3
    for w in ws:
        D = f + w - 1; agree = n - f
        p = gs_params(n, D, agree, smax=2000)
        if p is None: print(f"{n:5d} {w:5d} {D:5d} {agree:5d} {(n-D-1)//2:8d}        impossible (agree^2 <= n*D: {agree*agree} vs {n*D})"); continue
        s, c, l = p
        mons = sum(c - j * D + 1 for j in range(l + 1))
        print(f"{n:5d} {w:5d} {D:5d} {agree:5d} {(n-D-1)//2:8d} {s:10d} {l:6d} {mons:12d}        {'ok' if s <= 18 else 'returns empty list'}")
# spare rows: PACKED_SPARES_PER_CHUNK = 48, claim Pr[Bin(6192, 1/3329) > 48] < 2^-150
from fractions import Fraction
def binom_tail(N, p, k):  # Pr[X > k]
    t = 0.0
    for j in range(k + 1, k + 400):
        t += math.exp(math.lgamma(N + 1) - math.lgamma(j + 1) - math.lgamma(N - j + 1) + j * math.log(p) + (N - j) * math.log1p(-p))
    return t
for k in [8, 16, 24, 32, 48]:
    print(f"T4 Pr[Bin(6192,1/3329) > {k}] = 2^{math.log2(binom_tail(6192, 1/3329, k)):.1f}")
# i = 1834 and the mu_4 argument
print("T5 1834^2 mod 3329 =", 1834 * 1834 % Q, "(= -1:", 1834 * 1834 % Q == Q - 1, ")")
import itertools
i4 = 1834; mu4 = [1, i4, Q - 1, Q - i4]
bad = 0
for perm in set(itertools.permutations([-1, 0, 0, 1])):
    # coefficient of u^3 in the interpolant of f on mu_4
    c3 = sum(v * pow(u, -3 % 4, Q) for v, u in zip(perm, mu4)) * inv(4) % Q
    bad += (c3 == 0)
print("   maps mu_4 -> {-1,0,0,1} whose interpolant has no u^3 term:", bad, "of", len(set(itertools.permutations([-1, 0, 0, 1]))))
# zero-slot refill (protocol.rs:1336-1343): delta = (u_inv*e_u(X)*x_s(X) + e_u(X))/2
n, f, w = 31, 10, 4; D = f + w - 1; xs = parties(n); sl = slots(w)
def canonical_root_inv(y):
    for c in range(1, (Q + 1) // 2):
        if c * c % Q == y: return inv(c)
    return None
ok = True
for trial in range(200):
    co = [random.randrange(Q) for _ in range(D + 1)]             # spare row x_s, degree D
    u = random.randrange(w)
    xu = horner(co, sl[u])
    if xu == 0: continue
    u_inv = canonical_root_inv(xu * xu % Q)
    e_u = interpolate(sl, xs)                                    # rows over slot basis
    shares = []
    for j, a in enumerate(xs):
        eu = e_u[j][u]
        shares.append((u_inv * eu % Q * horner(co, a) + eu) * inv(2) % Q)
    # degree <= D + w - 1 and slot values: bit at slot u, zero elsewhere
    k = D + w
    lag = interpolate(xs[:k], xs[k:] + sl)
    vals = [dot(r, shares[:k]) for r in lag]
    deg_ok = vals[:n - k] == shares[k:]
    slotv = vals[n - k:]
    bit = slotv[u]
    ok &= deg_ok and bit in (0, 1) and all(v == 0 for i, v in enumerate(slotv) if i != u)
print("T6 refill polynomial has degree <= D+w-1, a bit at slot u and zero at the other slots:", ok)
# widths
for n in (100, 2000):
    f = (n - 1) // 3
    print(f"T7 n={n}: P2/PK open degree f+3w-3<=2f -> w<={f//3+1}; P1 open degree f+2w-2<=2f -> w<={f//2+1}; b(b-1) direct 2f+4w-4<=n-1 -> w<={(n-1-2*f+4)//4}; 2D<n -> w<={(n-1)//2-f+1}")
