# Shared helpers: GF(3329) arithmetic and a line-by-line port of the decoding
# routines in carbon-mpc-improve-tree/sharing.rs (Carbon's uncompiled rewrite).
Q = 3329
def inv(a): return pow(a % Q, Q - 2, Q)
def parties(n): return list(range(1, n + 1))
def slots(w): return [0] + [Q - u for u in range(1, w)]
def weights(xs):
    out = []
    for x in xs:
        p = 1
        for y in xs:
            if y != x: p = p * (x - y) % Q
        out.append(inv(p))
    return out
def interpolate(xs, ys):
    """rows: for each target y, the Lagrange row over xs (sharing.rs:35)."""
    w = weights(xs); rows = []
    for y in ys:
        if y in xs:
            rows.append([1 if x == y else 0 for x in xs]); continue
        full = 1
        for x in xs: full = full * (y - x) % Q
        rows.append([full * inv(y - x) % Q * w[j] % Q for j, x in enumerate(xs)])
    return rows
def dot(a, b): return sum(x * y for x, y in zip(a, b)) % Q
def horner(coeffs_low_first, x):
    acc = 0
    for c in reversed(coeffs_low_first): acc = (acc * x + c) % Q
    return acc
def rs_parity_checks(xs, k):
    row = weights(xs); checks = []
    for _ in range(k, len(xs)):
        checks.append(row[:]); row = [v * x % Q for v, x in zip(row, xs)]
    return checks
def berlekamp_massey(s):
    c = [0] * (len(s) + 1); c[0] = 1; old = c[:]
    ln, shift, last = 0, 1, 1
    for i in range(len(s)):
        d = sum(c[j] * s[i - j] for j in range(ln + 1)) % Q
        if d == 0: shift += 1; continue
        before = c[:]; scale = d * inv(last) % Q
        for j in range(shift, len(c)): c[j] = (c[j] - scale * old[j - shift]) % Q
        if 2 * ln <= i: old = before; last = d; ln = i + 1 - ln; shift = 1
        else: shift += 1
    return c[:ln + 1]
def rs_locate_interleaved(xs, k, max_errors, cols, cap=True):
    """sharing.rs:324 rs_locate_interleaved_f (stacked Hankel)."""
    n = len(xs); rows = len(cols[0])
    if n <= k or max_errors == 0: return None
    rho = n - k; e_max = min(max_errors, rho - 1)
    if e_max == 0 or n - e_max < k: return None
    checks = rs_parity_checks(xs, k)
    synd = [[dot(chk, [cols[i][r] for i in range(n)]) for chk in checks] for r in range(rows)]
    if not any(any(s) for s in synd): return []
    win = rho - e_max; width = e_max + 1
    max_eqs = max(4 * width, 64) if cap else 10**9
    mat = []
    for t in range(win):
        for s_r in synd:
            mat.append(s_r[t:t + width][:])
            if len(mat) >= max_eqs: break
        if len(mat) >= max_eqs: break
    m_eqs = len(mat); piv = [None] * width; cur = 0
    for col in range(width):
        pr = next((rr for rr in range(cur, m_eqs) if mat[rr][col]), None)
        if pr is None: continue
        mat[cur], mat[pr] = mat[pr], mat[cur]
        iv = inv(mat[cur][col]); mat[cur] = [v * iv % Q for v in mat[cur]]
        for rr in range(m_eqs):
            if rr != cur and mat[rr][col]:
                f = mat[rr][col]; mat[rr] = [(a - f * b) % Q for a, b in zip(mat[rr], mat[cur])]
        piv[col] = cur; cur += 1
        if cur == m_eqs: break
    d_loc = next((c for c in range(1, width) if piv[c] is None), None)
    if d_loc is None: return None
    poly = [0] * (d_loc + 1); poly[d_loc] = 1
    for c in range(d_loc):
        if piv[c] is not None: poly[c] = (-mat[piv[c]][d_loc]) % Q
    suspect = [i for i, x in enumerate(xs) if horner(poly, x) == 0]
    return suspect if n - len(suspect) >= k else None
def gs_params(n, d, min_agree, smax=18):
    for s in range(1, smax + 1):
        c_max = min_agree * s - 1; l_max = c_max // d
        mons = sum(c_max - j * d + 1 for j in range(l_max + 1))
        if mons > n * s * (s + 1) // 2: return s, c_max, l_max
    return None
def gs_list_decode(xs, d, min_agree, ys, smax=18):
    """sharing.rs:428 gs_list_decode_f (Koetter interpolation + Roth-Ruckenstein)."""
    n = len(xs)
    if n == 0 or min_agree <= d or min_agree > n: return []
    par = gs_params(n, d, min_agree, smax)
    if par is None: return []
    s, c_max, l_max = par
    binom = [[0] * s for _ in range(c_max + 1)]
    for a in range(c_max + 1):
        binom[a][0] = 1
        for r in range(1, min(s, a + 1)): binom[a][r] = (binom[a - 1][r - 1] + binom[a - 1][r]) % Q
    polys = []
    for k in range(l_max + 1):
        q = [[0] * (c_max - j * d + 1) for j in range(l_max + 1)]; q[k][0] = 1; polys.append(q)
    wdeg = [k * d for k in range(l_max + 1)]
    for xi, yi in zip(xs, ys):
        xp = [1] * (c_max + 1)
        for a in range(1, c_max + 1): xp[a] = xp[a - 1] * xi % Q
        yp = [1] * (l_max + 1)
        for b in range(1, l_max + 1): yp[b] = yp[b - 1] * yi % Q
        for rx in range(s):
            for ry in range(s - rx):
                deltas = [0] * (l_max + 1); best = None
                for k in range(l_max + 1):
                    if wdeg[k] > c_max: continue
                    sy = 0
                    for b in range(ry, l_max + 1):
                        qb = polys[k][b]
                        if wdeg[k] < b * d: max_a = 0
                        else: max_a = min(wdeg[k] - b * d, len(qb) - 1)
                        if max_a < rx: continue
                        sx = 0
                        for a in range(rx, max_a + 1):
                            if qb[a]: sx += qb[a] * binom[a][rx] * xp[a - rx]
                        sx %= Q
                        if sx: sy += sx * binom[b][ry] * yp[b - ry]
                    deltas[k] = sy % Q
                    if deltas[k] and (best is None or (wdeg[k], k) < (wdeg[best], best)): best = k
                if best is None: continue
                iv = inv(deltas[best]); star = [r[:] for r in polys[best]]; sw = wdeg[best]
                for k in range(l_max + 1):
                    if k != best and deltas[k] and wdeg[k] <= c_max:
                        sc = deltas[k] * iv % Q
                        for b in range(l_max + 1):
                            max_a = min(max(sw - b * d, 0), len(star[b]) - 1)
                            if max_a < len(polys[k][b]):
                                for a in range(max_a + 1):
                                    polys[k][b][a] = (polys[k][b][a] - star[b][a] * sc) % Q
                wdeg[best] += 1
                if wdeg[best] <= c_max:
                    for b in range(l_max + 1):
                        prev = 0
                        for a in range(len(polys[best][b])):
                            cur = polys[best][b][a]
                            polys[best][b][a] = (prev - cur * xi) % Q; prev = cur
    cands = [k for k in range(l_max + 1) if wdeg[k] <= c_max]
    if not cands: return []
    kb = min(cands, key=lambda k: (wdeg[k], k))
    out = []
    rr_roots(polys[kb], d, 0, [0] * (d + 1), out)
    valid = []
    for fc in out:
        ev = [horner(fc, x) for x in xs]
        if sum(a == b for a, b in zip(ev, ys)) >= min_agree and ev not in valid: valid.append(ev)
    return valid
def rr_roots(q, d, lvl, fco, out):
    l_max = len(q) - 1
    firsts = [next((i for i, c in enumerate(row) if c), None) for row in q]
    firsts = [f for f in firsts if f is not None]
    if not firsts:
        for i in range(lvl, d + 1): fco[i] = 0
        out.append(fco[:]); return
    mv = min(firsts)
    g = [row[mv] if mv < len(row) else 0 for row in q]
    roots = []
    if all(c == 0 for c in g[2:]):
        if len(g) > 1 and g[1]: roots.append((-g[0]) * inv(g[1]) % Q)
        elif g[0] == 0: roots.append(0)
    else:
        roots = [r for r in range(Q) if horner(g, r) == 0]
    for root in roots:
        fco[lvl] = root
        if lvl == d: out.append(fco[:]); continue
        max_len = max(max(len(row) - mv, 0) for row in q)
        nq = [[0] * (max_len + j) for j in range(l_max + 1)]
        for a_rel in range(max_len):
            a = mv + a_rel
            col = [q[j][a] if a < len(q[j]) else 0 for j in range(l_max + 1)]
            if root:
                for k in range(l_max + 1):
                    for j in range(l_max, k, -1): col[j - 1] = (col[j - 1] + root * col[j]) % Q
            for j in range(l_max + 1): nq[j][a_rel + j] = col[j]
        rr_roots(nq, d, lvl + 1, fco, out)
