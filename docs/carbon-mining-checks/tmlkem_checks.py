# Checks for the carbon-tmlkem mining lane. python3 -I tmlkem_checks.py
import math, random
from math import comb, log2
q = 3329

print("== 1. zero-slack inequalities (IDEAS §2), brute force 4<=n<=3328")
bad1 = bad2 = cnt = 0; viol2f = 0
for n in range(4, 3329):
    f = (n - 1) // 3
    w = 1
    while 2 * (f + w - 1) < n and n + w <= q:
        D = f + w - 1
        cnt += 1
        if not (D + w - 1 + 1 <= n - f): bad1 += 1
        if not (2 * (w - 1) <= D): bad2 += 1
        w += 1
print(f"  cases={cnt}  violations of (D+w-1)+1<=n-f: {bad1};  of 2(w-1)<=D: {bad2}")
for n, w in [(16, 3), (100, 12), (100, 16), (2000, 192), (2000, 223), (2000, 256)]:
    f = (n - 1) // 3; D = f + w - 1
    print(f"  n={n} w={w} f={f} D={D} 2D<n:{2*D<n} | honest-determined bound n-f-1={n-f-1}"
          f" | D+w-1={D+w-1} | 2D={2*D} (slack over bound {2*D-(n-f-1)}; claimed 2w-2={2*w-2})"
          f" | f+3w-3={f+3*w-3}")

print("== 2. z-forgery / unique-RS hijack arithmetic (IDEAS §1)")
for n, w in [(16, 3), (100, 12), (2000, 223), (13, 3), (16, 2), (100, 2)]:
    f = (n - 1) // 3; D = f + w - 1
    forged, honest = D + f, n - f
    framed, radius = n - f - D, (n - D - 1) // 2
    print(f"  n={n} w={w}: forged agreement D+f={forged} vs honest n-f={honest} -> {'>' if forged>honest else '<='};"
          f" hijack needs n-f-D={framed} <= floor((n-D-1)/2)={radius}: {framed<=radius}")
print("  for n=3f+1: hijack iff w>=3:", all(((3*f+1) - f - (f+w-1) <= ((3*f+1) - (f+w-1) - 1)//2) == (w >= 3)
      for f in range(1, 700) for w in range(1, f//2 + 2)))
print(f"  (256/3329)^2 = {(256/q)**2:.5f}; valid scalars c per root set ~ {3328*(256/q)**2:.1f}")
print(f"  second dkPKE: log2(5^1536/3329^768) = {1536*log2(5)-768*log2(q):.1f}; log2((5/3329)^768) = {768*(log2(5)-log2(q)):.1f}")
print(f"  ZTag binding: log2(10^256/3329^256) = {256*(log2(10)-log2(q)):.1f}")

print("== 3. evidence boundary (IDEAS §4): fake agreement (D-w)+f vs n-f")
for n, w, D in [(16, 3, None), (100, 12, None), (2000, 223, None), (100, 1, 66), (4, 1, 2), (7, 1, 4)]:
    f = (n - 1) // 3
    if D is None: D = f + w - 1
    print(f"  n={n} f={f} w={w} D={D}: (D-w)+f={D-w+f} < n-f={n-f}: {D-w+f < n-f};  witnesses max(D+1,2f)={max(D+1,2*f)} <= n-f: {max(D+1,2*f)<=n-f}")
# constructive demo over F_q: n=10,f=3,w=2,D=4
def interp_eval(xs, ys, x):
    s = 0
    for i, (xi, yi) in enumerate(zip(xs, ys)):
        num = den = 1
        for j, xj in enumerate(xs):
            if j != i:
                num = num * (x - xj) % q; den = den * (xi - xj) % q
        s = (s + yi * num * pow(den, q - 2, q)) % q
    return s
n, f, w = 10, 3, 2; D = f + w - 1
parties = list(range(1, n + 1)); slots = [(q - i) % q for i in range(w)]
rnd = random.Random(1)
base_x = slots + parties[:D + 1 - w]; base_y = [rnd.randrange(q) for _ in base_x]
P = [interp_eval(base_x, base_y, a) for a in parties]
honest = parties[:n - f]; byz = parties[n - f:]
roots = slots + honest[:D - w]           # D roots -> Q of degree D, nonzero elsewhere
Qv = lambda x: math.prod((x - r) % q for r in roots) % q
Pf = [(P[i] + Qv(a)) % q for i, a in enumerate(parties)]
agree_fake = sum(1 for i, a in enumerate(parties) if (a in byz) or Pf[i] == P[i])
print(f"  demo n=10,f=3,w=2,D=4: fake poly keeps both slots, agreeing voters = {agree_fake} (= D-w+f = {D-w+f}), honest = {n-f}")

print("== 4. Carbon GS decoder limits (release.rs find_gs_params, max_mult=6, assert weight<64)")
def find_gs(nv, D, agree, max_mult):
    for s in range(1, max_mult + 1):
        W = s * agree - 1; L = W // D if D else W
        if L == 0: continue
        mon = sum(W - D * j + 1 for j in range(L + 1)); eqs = nv * s * (s + 1) // 2
        if mon > eqs: return s, L, W, mon, eqs
    return None
for n, w in [(13, 3), (16, 3), (23, 5), (31, 5), (64, 8), (100, 1), (100, 8), (100, 12), (139, 24), (2000, 128), (2000, 192), (2000, 223)]:
    f = (n - 1) // 3; D = f + w - 1; agree = n - f
    c = find_gs(n, D, agree, 6); full = find_gs(n, D, agree, 2000)
    note = ""
    if c: note = "RUNS" if c[2] < 64 and c[1] < 64 else "PANICS (assert weight<64)"
    else: note = "returns None -> Uncorrectable"
    print(f"  n={n} w={w} D={D} agree={agree} johnson:{agree*agree>n*D} | cap6: {c} {note} | min multiplicity any: {full[0] if full else None}"
          + (f" (system {full[4]}x{full[3]})" if full else ""))

print("== 5. refill probability with +8 spare rows")
def p_ge(k, rows):  # P[Bin(rows,1/q) >= k]
    p = 1 / q
    return 1 - sum(comb(rows, i) * p**i * (1 - p)**(rows - i) for i in range(k))
for rows, w in [(6400, 223), (6400, 12), (8 * 6400, 12), (8 * 6400, 223)]:
    ps = p_ge(9, rows)
    print(f"  rows={rows} w={w}: mean zeros/slot={rows/q:.2f}; P[slot needs >8 spares]={ps:.3e}; P[some slot of w]={1-(1-ps)**w:.4f}")
print(f"  drop-whole-row loss at width l: l=12 {1-(1-1/q)**12:.4f}, l=192 {1-(1-1/q)**192:.4f}, l=223 {1-(1-1/q)**223:.4f}")

print("== 6. subgroup structure (IDEAS §7)")
def factor(m):
    out = {}; d = 2
    while d * d <= m:
        while m % d == 0: out[d] = out.get(d, 0) + 1; m //= d
        d += 1
    if m > 1: out[m] = out.get(m, 0) + 1
    return out
print("  q-1 =", q - 1, factor(q - 1), "| q^2-1 =", q * q - 1, factor(q * q - 1))
for w in (12, 16, 192, 208, 223, 256, 768):
    print(f"  w={w}: divides q-1: {(q-1)%w==0}; divides q^2-1: {(q*q-1)%w==0}")

print("== 7. field constants")
ok = all(((a*b) - (((a*b)*5039) >> 24)*q) % q == (a*b) % q and 0 <= (a*b) - (((a*b)*5039) >> 24)*q < 2*q
         for a in range(0, q, 7) for b in range(0, q, 11))
print("  Barrett 5039>>24 (sampled grid) remainder in [0,2q):", ok, "| 2^44//q =", (1 << 44)//q, "| 2^32 mod q =", (1 << 32) % q)
# Rabin: X^11+X+10 irreducible over F_q
MOD = [10, 1] + [0]*9 + [1]
def pmul(a, b):
    c = [0]*(len(a)+len(b)-1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b): c[i+j] = (c[i+j] + x*y) % q
    for k in range(len(c)-1, 10, -1):
        h = c[k]
        if h:
            c[k] = 0; c[k-10] = (c[k-10] - h) % q; c[k-11] = (c[k-11] - 10*h) % q
    return (c + [0]*11)[:11]
def ppow(a, e):
    r = [1]+[0]*10
    while e:
        if e & 1: r = pmul(r, a)
        a = pmul(a, a); e >>= 1
    return r
X = [0, 1]+[0]*9
xq = ppow(X, q); cur = X
for _ in range(11): cur = ppow(cur, q)
# gcd(X^q - X, MOD) == 1  <=> (X^q - X) invertible; test via a^(q^11-1) == 1
d = [(a - b) % q for a, b in zip(xq, X)]
print("  X^(q^11)==X:", cur == X, "| (X^q-X)^(q^11-1)==1:", ppow(d, q**11 - 1) == [1]+[0]*10, "| log2 q^11 =", round(11*log2(q), 2))

print("== 8. two-opening bilinear transpose check (active.rs:2143-2205 form), end-to-end variant")
def share(slot_vals, deg, g, n, w):
    xs = [(q - i) % q for i in range(w)] + list(range(1, deg + 2 - w))
    ys = list(slot_vals) + [g.randrange(q) for _ in range(deg + 1 - w)]
    return [interp_eval(xs, ys, a) for a in range(1, n + 1)]
def degree_ok(sh, deg):
    xs = list(range(1, deg + 2)); ys = sh[:deg + 1]
    return all(interp_eval(xs, ys, a) == sh[a - 1] for a in range(deg + 2, len(sh) + 1))
def slots_of(sh, deg, w):
    xs = list(range(1, deg + 2)); ys = sh[:deg + 1]
    return [interp_eval(xs, ys, (q - i) % q) for i in range(w)]
def run(n, f, w, tiles, cheat, blind_cancel, weighted, seed):
    g = random.Random(seed); D = f + w - 1; Dc = D + w - 1
    M = [[[g.randrange(q) for _ in range(w)] for _ in range(w)] for _ in range(tiles)]     # M[t][r][k]
    rows = [[share(M[t][r], Dc, g, n, w) for r in range(w)] for t in range(tiles)]         # slot k of row r
    E = [[[0]*w for _ in range(w)] for _ in range(tiles)]
    if cheat: E[0][1][2] = 77
    stored = [[share([(M[t][r][k] + E[t][r][k]) % q for r in range(w)], D, g, n, w) for k in range(w)] for t in range(tiles)]
    B = [[g.randrange(q) for _ in range(w)] for _ in range(w)]
    EB = [[0]*w for _ in range(w)]
    if blind_cancel:   # adversarial blind pair, fixed before coins: E_B = -(sum of tile errors)
        for r in range(w):
            for k in range(w): EB[r][k] = (-sum(E[t][r][k] for t in range(tiles))) % q
    Brow = [share(B[r], Dc, g, n, w) for r in range(w)]
    Bst = [share([(B[r][k] - EB[r][k]) % q for r in range(w)], D, g, n, w) for k in range(w)]
    # coins after everything is fixed
    th = [g.randrange(q) for _ in range(w)]; ps = [g.randrange(q) for _ in range(w)]
    tw = [g.randrange(1, q) if weighted else 1 for _ in range(tiles)]
    phi_r = [(sum(th[r]*Brow[r][i] for r in range(w)) + sum(tw[t]*th[r]*rows[t][r][i] for t in range(tiles) for r in range(w))) % q for i in range(n)]
    phi_s = [(sum(ps[k]*Bst[k][i] for k in range(w)) + sum(tw[t]*ps[k]*stored[t][k][i] for t in range(tiles) for k in range(w))) % q for i in range(n)]
    dr, ds = degree_ok(phi_r, Dc), degree_ok(phi_s, D)
    sr, ss = slots_of(phi_r, Dc, w), slots_of(phi_s, D, w)
    lhs = sum(ps[k]*sr[k] for k in range(w)) % q; rhs = sum(th[r]*ss[r] for r in range(w)) % q
    return dr and ds and lhs == rhs, Dc, D, n - f - 1
n, f, w = 31, 10, 6
for label, kw in [("honest", dict(cheat=False, blind_cancel=False, weighted=True)),
                  ("stored error", dict(cheat=True, blind_cancel=False, weighted=True)),
                  ("stored error + cancelling blind, NO per-tile weights", dict(cheat=True, blind_cancel=True, weighted=False)),
                  ("stored error + cancelling blind, per-tile weights", dict(cheat=True, blind_cancel=True, weighted=True))]:
    res = [run(n, f, w, 3, seed=s, **kw) for s in range(6)]
    print(f"  n={n} f={f} w={w}: {label}: accepted {sum(r[0] for r in res)}/6; opened degrees {res[0][1]} and {res[0][2]} (honest-determined bound {res[0][3]}; contracted-in-sharing form would be f+3w-3={f+3*w-3})")

print("== 9. widths available")
for n in (100, 2000):
    f = (n - 1)//3
    w3 = f//3 + 1; w2 = f//2 + 1
    d3 = max(d for d in range(1, w3 + 1) if 768 % d == 0); d2 = max(d for d in range(1, w2 + 1) if 768 % d == 0)
    print(f"  n={n}: t-hat at f+3w-3<=2f -> w<={w3} (divisor of 768: {d3});  at f+2w-2<=2f -> w<={w2} (divisor: {d2}); list-decodable storage needs D<=(n-f)^2/n={(n-f)**2/n:.1f} -> w<={int((n-f)**2/n)-f+1}")
