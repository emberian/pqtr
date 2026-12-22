#!/usr/bin/env python3
"""A tropical clear as a Boolean circuit: gate counts, a working half-gates
garbling, and a cost model for n-party garbling and for GMW.

Two clearing functions, both from the dark-coordination paper:

  scan     section 5.1: a queue of n signed requests moves one integer cut,
           x_i = max(L_i, min(H_i, x_{i-1} + d_i)).  Each block is a clamp map;
           blocks compose as (dA + dB, B(LA), B(HA)), which is associative, so
           all prefixes can be computed by a parallel prefix network.
  uniform  section 7.1: n unit orders (side, limit) on a T-tick grid; order the
           units by limit (asks before bids at a tie), give the first K = #bids
           units cash and the rest the asset; the limit of the first unit that
           keeps the asset is the price.  The price is the (K+1)-th smallest
           limit, an order statistic (a difference of two values of the min-plus
           convolution of the n unit curves).  Computed by bisection on the
           tick, plus the fill bit of every order with the paper's tie order.

What is run here:
  * every circuit is built gate by gate, evaluated in the clear and checked
    against an independent reference on random inputs;
  * every circuit is garbled and evaluated with a real two-party half-gates
    scheme (free XOR, point and permute, two ciphertexts per AND; SHA-256 as the
    hash), and the garbled output is checked against the clear evaluation.

What is modelled, from cited per-gate costs (see REPORT.md for the sources):
  * authenticated garbling among s parties, all but one malicious;
  * GMW on authenticated shares among s parties (rounds = AND depth);
  * the model is checked against the totals the Triptych paper measured.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import secrets
import time
from collections import deque

ZERO, ONE = 0, 1  # constant wires; real wires start at 2


class Circuit:
    def __init__(self):
        self.gates = []  # (op, a, b, out); op in "X", "A", "N"
        self.depth = [0, 0]  # AND depth per wire
        self.inputs = []
        self.ands = 0

    def _new(self, d):
        self.depth.append(d)
        return len(self.depth) - 1

    def inp(self):
        w = self._new(0)
        self.inputs.append(w)
        return w

    def inps(self, k):
        return [self.inp() for _ in range(k)]

    def inv(self, a):
        if a == ZERO:
            return ONE
        if a == ONE:
            return ZERO
        o = self._new(self.depth[a])
        self.gates.append(("N", a, a, o))
        return o

    def xor(self, a, b):
        if a == ZERO:
            return b
        if b == ZERO:
            return a
        if a == ONE:
            return self.inv(b)
        if b == ONE:
            return self.inv(a)
        if a == b:
            return ZERO
        o = self._new(max(self.depth[a], self.depth[b]))
        self.gates.append(("X", a, b, o))
        return o

    def and_(self, a, b):
        if a == ZERO or b == ZERO:
            return ZERO
        if a == ONE:
            return b
        if b == ONE:
            return a
        if a == b:
            return a
        o = self._new(max(self.depth[a], self.depth[b]) + 1)
        self.gates.append(("A", a, b, o))
        self.ands += 1
        return o

    def or_(self, a, b):
        return self.xor(self.xor(a, b), self.and_(a, b))

    def evaluate(self, assignment):
        v = [0] * len(self.depth)
        v[ONE] = 1
        for w, bit in assignment.items():
            v[w] = bit
        for op, a, b, o in self.gates:
            if op == "X":
                v[o] = v[a] ^ v[b]
            elif op == "A":
                v[o] = v[a] & v[b]
            else:
                v[o] = 1 - v[a]
        return v

    def and_depth(self, outs):
        return max((self.depth[w] for w in outs), default=0)


# ---------------------------------------------------------------- arithmetic
# Bit vectors are little-endian lists of wires.  "size" style minimises AND
# gates (ripple carry, one AND per bit); "depth" style minimises AND depth
# (prefix adders and tree comparators).

def const(value, w):
    return [ONE if (value >> i) & 1 else ZERO for i in range(w)]


def sext(a, w):
    return a + [a[-1]] * (w - len(a))


def _carry(c, a, b, cin):
    return c.xor(cin, c.and_(c.xor(a, cin), c.xor(b, cin)))


def add(c, a, b, style, cin=ZERO):
    w = len(a)
    if style == "size":
        out, cy = [], cin
        for i in range(w):
            out.append(c.xor(c.xor(a[i], b[i]), cy))
            if i < w - 1:
                cy = _carry(c, a[i], b[i], cy)
        return out
    g = [c.and_(a[i], b[i]) for i in range(w)]
    p = [c.xor(a[i], b[i]) for i in range(w)]
    if cin != ZERO:
        g[0] = c.xor(g[0], c.and_(p[0], cin))
    G, P = g[:], p[:]
    k = 1
    while k < w:  # Sklansky prefix
        for i in range(w):
            if i & k:
                j = ((i >> (k.bit_length() - 1)) << (k.bit_length() - 1)) - 1
                G[i] = c.xor(G[i], c.and_(P[i], G[j]))
                P[i] = c.and_(P[i], P[j])
        k <<= 1
    out = [c.xor(p[0], cin)]
    for i in range(1, w):
        out.append(c.xor(p[i], G[i - 1]))
    return out


def sub(c, a, b, style):
    return add(c, a, [c.inv(x) for x in b], style, cin=ONE)


def lt_u(c, a, b, style):
    """a < b, unsigned."""
    w = len(a)
    if style == "size":
        cy = ONE  # carry of a + ~b + 1; a < b iff the final carry is 0
        for i in range(w):
            cy = _carry(c, a[i], c.inv(b[i]), cy)
        return c.inv(cy)
    lt = [c.and_(c.inv(a[i]), b[i]) for i in range(w)]
    eq = [c.inv(c.xor(a[i], b[i])) for i in range(w)]
    while len(lt) > 1:
        nlt, neq = [], []
        for i in range(0, len(lt) - 1, 2):  # i is the low half, i + 1 the high half
            nlt.append(c.xor(lt[i + 1], c.and_(eq[i + 1], lt[i])))
            neq.append(c.and_(eq[i + 1], eq[i]))
        if len(lt) % 2:
            nlt.append(lt[-1])
            neq.append(eq[-1])
        lt, eq = nlt, neq
    return lt[0]


def lt_s(c, a, b, style):
    """a < b, two's complement."""
    return lt_u(c, a[:-1] + [c.inv(a[-1])], b[:-1] + [c.inv(b[-1])], style)


def mux(c, s, a, b):
    """a if s else b."""
    return [c.xor(b[i], c.and_(s, c.xor(a[i], b[i]))) for i in range(len(a))]


def clamp(c, x, d, lo, hi, style):
    y = add(c, x, d, style)
    y = mux(c, lt_s(c, hi, y, style), hi, y)  # min(hi, y)
    y = mux(c, lt_s(c, y, lo, style), lo, y)  # max(lo, y)
    return y


def popcount(c, bits, width):
    """Sum of bits as a `width`-bit number, by 3:2 compressors (one AND each).

    Each column is a queue, so the compressor tree is balanced.
    """
    cols = [deque(bits)] + [deque() for _ in range(width)]
    out = []
    for k in range(width):
        col = cols[k]
        while len(col) >= 3:
            a, b, d = col.popleft(), col.popleft(), col.popleft()
            col.append(c.xor(c.xor(a, b), d))
            cols[k + 1].append(_carry(c, a, b, d))
        if len(col) == 2:
            a, b = col.popleft(), col.popleft()
            col.append(c.xor(a, b))
            cols[k + 1].append(c.and_(a, b))
        out.append(col[0] if col else ZERO)
    return out


# ------------------------------------------------------------------ circuits

def build_scan_seq(n, w, style, x0, fills=True):
    c = Circuit()
    orders = [(c.inps(w), c.inps(w), c.inps(w)) for _ in range(n)]  # d, L, H
    x = const(x0, w)
    outs_f = []
    for d, lo, hi in orders:
        nx = clamp(c, x, d, lo, hi, style)
        if fills:
            outs_f.append(sub(c, nx, x, style))
        x = nx
    return c, orders, x, outs_f


def build_scan_prefix(n, w, style, x0, all_prefixes=True):
    """Parallel prefix over clamp maps.  Sums of d need log2(n) more bits."""
    W = w + max(1, math.ceil(math.log2(n))) + 1
    c = Circuit()
    orders = [(c.inps(w), c.inps(w), c.inps(w)) for _ in range(n)]
    T = [(sext(d, W), sext(lo, W), sext(hi, W)) for d, lo, hi in orders]

    def compose(A, B):  # A first, then B
        dA, lA, hA = A
        dB, lB, hB = B
        return (add(c, dA, dB, style), clamp(c, lA, dB, lB, hB, style), clamp(c, hA, dB, lB, hB, style))

    if all_prefixes:
        k = 1
        while k < n:  # Sklansky
            sh = k.bit_length() - 1
            for i in range(n):
                if i & k:
                    j = ((i >> sh) << sh) - 1
                    T[i] = compose(T[j], T[i])
            k <<= 1
        X0 = const(x0, W)
        xs = [clamp(c, X0, d, lo, hi, style) for d, lo, hi in T]
        fills = [sub(c, xs[i], xs[i - 1] if i else X0, style)[:w] for i in range(n)]
        return c, orders, xs[-1][:w], fills
    layer = T
    while len(layer) > 1:
        nxt = [compose(layer[i], layer[i + 1]) for i in range(0, len(layer) - 1, 2)]
        if len(layer) % 2:
            nxt.append(layer[-1])
        layer = nxt
    d, lo, hi = layer[0]
    return c, orders, clamp(c, const(x0, W), d, lo, hi, style)[:w], []


def ref_scan(vals, x0):
    x, xs = x0, []
    for d, lo, hi in vals:
        x = max(lo, min(hi, x + d))
        xs.append(x)
    return xs


def build_uniform(n, logT, style="size", fills=True):
    c = Circuit()
    orders = [(c.inp(), c.inps(logT)) for _ in range(n)]  # side (1 = bid), limit
    cw = (n + 1).bit_length()
    K = popcount(c, [s for s, _ in orders], cw)
    lt = [ZERO] * n  # limit < the tick prefix chosen so far
    eq = [ONE] * n
    price = [ZERO] * logT
    for j in reversed(range(logT)):
        # candidate tick: prefix, then 0 at bit j, then all ones
        le = [c.xor(lt[i], c.and_(eq[i], c.inv(orders[i][1][j]))) for i in range(n)]
        cnt = popcount(c, le, cw)
        bit = c.inv(lt_u(c, K, cnt, style))  # bit j of the price is 0 iff count > K
        price[j] = bit
        for i in range(n):
            lim = orders[i][1][j]
            below = c.and_(eq[i], c.and_(c.inv(lim), bit))
            lt[i] = c.xor(lt[i], below)
            eq[i] = c.and_(eq[i], c.inv(c.xor(lim, bit)))
    fill = []
    if fills:
        nlt = popcount(c, lt, cw)
        bud = sub(c, K, nlt, style)  # cash left for the units at the price tick
        tie_ask = [c.and_(eq[i], c.inv(orders[i][0])) for i in range(n)]
        tie_bid = [c.and_(eq[i], orders[i][0]) for i in range(n)]
        a_tot = popcount(c, tie_ask, cw)
        bud_bid = sub(c, sext(bud + [ZERO], cw + 2), sext(a_tot + [ZERO], cw + 2), style)

        def inc(cnt, bit):
            out, cy = [], bit
            for x in cnt:
                out.append(c.xor(x, cy))
                cy = c.and_(x, cy)
            return out

        ask_in, cnt = [], [ZERO] * cw
        for i in range(n):  # asks: oldest first
            ask_in.append(lt_u(c, cnt, bud, style))
            cnt = inc(cnt, tie_ask[i])
        bid_in, cnt = [ZERO] * n, [ZERO] * cw
        for i in reversed(range(n)):  # bids: newest first, after every ask
            bid_in[i] = lt_s(c, sext(cnt + [ZERO], cw + 2), bud_bid, style)
            cnt = inc(cnt, tie_bid[i])
        for i in range(n):
            side = orders[i][0]
            in_tie = c.xor(ask_in[i], c.and_(side, c.xor(ask_in[i], bid_in[i])))
            in_cash = c.xor(lt[i], c.and_(eq[i], in_tie))
            fill.append(c.xor(in_cash, side))  # ask fills with cash, bid fills with the asset
    return c, orders, price, fill


def ref_uniform(vals, T):
    n = len(vals)
    K = sum(s for s, _ in vals)
    key = lambda i: (vals[i][1], vals[i][0], -i if vals[i][0] else i)
    order = sorted(range(n), key=key)
    price = vals[order[K]][1] if K < n else T - 1
    cash = set(order[:K])
    fills = [int((i in cash) != bool(vals[i][0])) for i in range(n)]
    return price, fills


# ------------------------------------------------------- half-gates garbling

LAM = 128
MASK = (1 << LAM) - 1


def _h(x, j):
    return int.from_bytes(hashlib.sha256(x.to_bytes(16, "little") + j.to_bytes(8, "little")).digest()[:16], "little")


def garble(c: Circuit):
    """Zahur-Rosulek-Evans half gates.  Returns (zero labels, delta, tables)."""
    delta = secrets.randbits(LAM) | 1
    lab = [0] * len(c.depth)
    lab[ZERO] = secrets.randbits(LAM)
    lab[ONE] = lab[ZERO] ^ delta  # so that the active label of both constants is lab[ZERO]
    for w in c.inputs:
        lab[w] = secrets.randbits(LAM)
    tables, j = [], 0
    for op, a, b, o in c.gates:
        if op == "X":
            lab[o] = lab[a] ^ lab[b]
        elif op == "N":
            lab[o] = lab[a] ^ delta
        else:
            a0, b0 = lab[a], lab[b]
            pa, pb = a0 & 1, b0 & 1
            ha0, ha1 = _h(a0, 2 * j), _h(a0 ^ delta, 2 * j)
            hb0, hb1 = _h(b0, 2 * j + 1), _h(b0 ^ delta, 2 * j + 1)
            tg = ha0 ^ ha1 ^ (delta if pb else 0)
            wg = ha0 ^ (tg if pa else 0)
            te = hb0 ^ hb1 ^ a0
            we = hb0 ^ ((te ^ a0) if pb else 0)
            lab[o] = wg ^ we
            tables.append((tg, te))
            j += 1
    return lab, delta, tables


def evaluate_garbled(c: Circuit, active, tables):
    """`active` maps input and constant wires to the label of their actual value."""
    lab = [0] * len(c.depth)
    for w, x in active.items():
        lab[w] = x
    j = 0
    for op, a, b, o in c.gates:
        if op == "X":
            lab[o] = lab[a] ^ lab[b]
        elif op == "N":
            lab[o] = lab[a]
        else:
            wa, wb = lab[a], lab[b]
            tg, te = tables[j]
            wg = _h(wa, 2 * j) ^ (tg if wa & 1 else 0)
            we = _h(wb, 2 * j + 1) ^ ((te ^ wa) if wb & 1 else 0)
            lab[o] = wg ^ we
            j += 1
    return lab


def garbled_run(c, assignment, outs):
    t0 = time.perf_counter()
    lab, delta, tables = garble(c)
    t1 = time.perf_counter()
    active = {ZERO: lab[ZERO], ONE: lab[ZERO]}
    for w in c.inputs:
        active[w] = lab[w] ^ (delta if assignment[w] else 0)
    got = evaluate_garbled(c, active, tables)
    t2 = time.perf_counter()
    bits = []
    for w in outs:
        if w in (ZERO, ONE):
            bits.append(w)
        else:
            bits.append((got[w] & 1) ^ (lab[w] & 1))
    return bits, dict(table_bytes=len(tables) * 2 * LAM // 8, garble_s=t1 - t0, eval_s=t2 - t1)


# ---------------------------------------------------------------- cost model
# Per-gate costs of the authenticated garbling and GMW used by Triptych
# (eprint 2026/3084, appendix 8.1), with s parties, lambda = 128, MAC digest 80 bits.

DMAC = 80
COT_BITS = 0.2  # one correlated OT from Ferret, as charged in 2026/3084
COT_SETUP_BYTES = 247.5e3  # one-time, per ordered pair


def triple_bits(s):
    """One authenticated AND triple among s parties (bucket size 3)."""
    return s * (s - 1) * (18 + 27 * COT_BITS) + 14 * 2 * (s - 1)


def abit_bits(s):
    return s * (s - 1) * COT_BITS


def garbling_cost(s, G, I, O_pub, O_priv=0):
    """All-but-one malicious authenticated garbling; P1 evaluates.  Bits, summed over senders."""
    g = s - 1
    off = dict(
        triples=G * triple_bits(s),
        mask_bits=(G + I) * abit_bits(s),
        mask_products=s * g * (2 * G + 2 * DMAC),
        tables=g * 4 * G * (8 + s * LAM),
        input_masks_to_owner=I * g * (1 + LAM),  # shares and MACs of the mask of each input wire
    )
    on = dict(
        masked_inputs=I * g,  # owner broadcasts input xor mask
        input_labels=I * g * LAM,  # every garbler sends one label to P1
        outputs=(O_pub + O_priv) * g * LAM + O_priv * g * (1 + LAM),
    )
    return dict(offline_bits=sum(off.values()), online_bits=sum(on.values()),
                offline=off, online=on, online_rounds=3,
                setup_bits=s * g * COT_SETUP_BYTES * 8)


def gmw_cost(s, G, depth, I, O):
    """GMW on authenticated shares: preprocessing as above, two opened bits per AND and pair."""
    g = s - 1
    off = G * triple_bits(s) + I * abit_bits(s) + I * g * (1 + LAM)
    on = s * g * (2 * G + (depth + 1) * DMAC) + I * g + O * s * g * (1 + LAM)
    return dict(offline_bits=off, online_bits=on, online_rounds=depth + 2,
                setup_bits=s * g * COT_SETUP_BYTES * 8)


def halfgates_cost(G, I):
    """Two semi-honest servers; each input bit is XOR-shared between them by its owner."""
    return dict(bits=G * 2 * LAM + I * LAM + I * 2 * LAM, rounds=2)


def triptych_check():
    """Predict Triptych's measured offline totals (its Figure 11c) from the model."""
    G1, D1, G2 = 302_080, 97, 18_431
    nz = nw = 1024
    aq, b = 23, 8
    rows = []
    for s, measured_mb in ((2, 5.9), (8, 135), (16, 555), (64, 9047)):
        g = s - 1
        phase1 = s * g * (math.ceil(nw * aq / 8) + math.ceil(2 * G1 / 8) + (D1 + 1) * DMAC / 8)
        phase2 = (s * g * (math.ceil(2 * G2 / 8) + 2 * DMAC / 8)
                  + s * g * math.ceil((2 * (nz + nw) * (b + 1) + 1) / 8)
                  + g * (4 * G2 * (1 + s * LAM / 8) + (nz + nw) * (b + 1) * LAM / 8))
        prep = ((G1 + G2) * triple_bits(s) + (G2 + 2 * (nz + nw) * (b + 1)) * abit_bits(s)) / 8
        rows.append(dict(s=s, model_mb=(phase1 + phase2 + prep) / 1e6, measured_mb=measured_mb,
                         garble_share=phase2 / (phase1 + phase2 + prep)))
    return rows


# ---------------------------------------------------------------------- main

def rand_scan(n, w, rng):
    top = 1 << (w - 2)
    vals = []
    for _ in range(n):
        lo = rng.randrange(top)
        hi = rng.randrange(lo, top)
        vals.append((rng.randrange(-top + 1, top), lo, hi))
    return vals


def assign_scan(orders, vals, w):
    a = {}
    for (d, lo, hi), (vd, vl, vh) in zip(orders, vals):
        for wires, v in ((d, vd), (lo, vl), (hi, vh)):
            for i, wire in enumerate(wires):
                a[wire] = (v >> i) & 1  # Python's >> on negatives is two's complement
    return a


def to_int(v, wires, signed=False):
    x = sum(v[wire] << i for i, wire in enumerate(wires))
    if signed and v[wires[-1]]:
        x -= 1 << len(wires)
    return x


def check_scan(builder, n, w, rng, trials, **kw):
    x0 = rng.randrange(1 << (w - 2))
    c, orders, xn, fills = builder(n, w, x0=x0, **kw)
    for _ in range(trials):
        vals = rand_scan(n, w, rng)
        a = assign_scan(orders, vals, w)
        v = c.evaluate(a)
        xs = ref_scan(vals, x0)
        assert to_int(v, xn) == xs[-1], "final cut"
        for i, f in enumerate(fills):
            assert to_int(v, f, signed=True) == xs[i] - (xs[i - 1] if i else x0), "fill"
    vals = rand_scan(n, w, rng)
    a = assign_scan(orders, vals, w)
    outs = xn + [x for f in fills for x in f]
    bits, g = garbled_run(c, a, outs)
    v = c.evaluate(a)
    assert bits == [v[o] for o in outs], "garbled evaluation"
    return c, outs, 3 * w * n, g


def check_uniform(n, logT, rng, trials, style="size", fills=True):
    c, orders, price, fill = build_uniform(n, logT, style, fills)
    T = 1 << logT

    def assign(vals):
        a = {}
        for (s, lim), (vs, vl) in zip(orders, vals):
            a[s] = vs
            for i, wire in enumerate(lim):
                a[wire] = (vl >> i) & 1
        return a

    for t in range(trials):
        spread = T if t % 3 else 4  # every third trial forces many ties
        vals = [(rng.randrange(2), rng.randrange(spread)) for _ in range(n)]
        if t == 1:
            vals = [(1, v) for _, v in vals]  # all bids: nothing keeps the asset
        if t == 2:
            vals = [(0, v) for _, v in vals]
        v = c.evaluate(assign(vals))
        p, f = ref_uniform(vals, T)
        assert to_int(v, price) == p, ("price", vals)
        if fills:
            assert [v[x] for x in fill] == f, ("fills", vals)
    vals = [(rng.randrange(2), rng.randrange(T)) for _ in range(n)]
    a = assign(vals)
    outs = price + fill
    bits, g = garbled_run(c, a, outs)
    v = c.evaluate(a)
    assert bits == [v[o] for o in outs], "garbled evaluation"
    return c, outs, (1 + logT) * n, g, logT, n


def mb(bits):
    return bits / 8e6


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--w", type=int, default=16, help="bits of a cut position (scan)")
    ap.add_argument("--logT", type=int, default=8, help="log2 of the tick grid (uniform)")
    ap.add_argument("--sizes", default="8,64,256")
    ap.add_argument("--trials", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    w = args.w
    out = dict(circuits=[], model=[], triptych_check=triptych_check())

    print("## model check against Triptych's measured offline totals (2026/3084, Fig. 11c)")
    for r in out["triptych_check"]:
        print(f"  s={r['s']:>3}  model {r['model_mb']:>9.1f} MB   measured {r['measured_mb']:>7} MB"
              f"   garbling share {100 * r['garble_share']:.0f}%")

    print("\n## circuits (checked against a reference, then garbled and evaluated)")
    print(f"{'circuit':>26} {'n':>4} {'ANDs':>9} {'depth':>6} {'in bits':>8} {'out bits':>8} "
          f"{'tables B':>10} {'garble s':>9} {'eval s':>7}")
    circuits = {}
    for n in [int(x) for x in args.sizes.split(",")]:
        specs = [
            ("scan seq, size", lambda: check_scan(build_scan_seq, n, w, rng, args.trials, style="size")),
            ("scan seq, depth", lambda: check_scan(build_scan_seq, n, w, rng, args.trials, style="depth")),
            ("scan prefix, depth", lambda: check_scan(build_scan_prefix, n, w, rng, max(2, args.trials // 4),
                                                      style="depth")),
            ("scan tree (final only)", lambda: check_scan(build_scan_prefix, n, w, rng, max(2, args.trials // 4),
                                                          style="depth", all_prefixes=False)),
            ("uniform price + fills", lambda: check_uniform(n, args.logT, rng, args.trials)[:4]),
            ("uniform price only, depth", lambda: check_uniform(n, args.logT, rng, max(3, args.trials // 4),
                                                                style="depth", fills=False)[:4]),
        ]
        for name, run in specs:
            c, outs, in_bits, g = run()
            row = dict(circuit=name, n=n, ands=c.ands, depth=c.and_depth(outs), in_bits=in_bits,
                       out_bits=len(outs), **g)
            circuits[(name, n)] = row
            out["circuits"].append(row)
            print(f"{name:>26} {n:>4} {c.ands:>9} {row['depth']:>6} {in_bits:>8} {len(outs):>8} "
                  f"{g['table_bytes']:>10} {g['garble_s']:>9.2f} {g['eval_s']:>7.2f}")

    print("\n## cost among s computing parties (MB, summed over all senders; per party = total / s)")
    print(f"{'circuit':>26} {'n':>4} {'protocol':>22} {'s':>4} {'rounds':>7} "
          f"{'offline MB':>12} {'online MB':>10} {'per party MB':>13}")
    for (name, n), row in circuits.items():
        G, I, O, D = row["ands"], row["in_bits"], row["out_bits"], row["depth"]
        opts = []
        if name in ("scan seq, size", "uniform price + fills"):
            hg = halfgates_cost(G, I)
            opts.append(("half gates, 2 servers", 2, hg["rounds"], 0.0, mb(hg["bits"])))
            for s in sorted({4, 16, n}):
                gc = garbling_cost(s, G, I, O)
                opts.append(("auth. garbling", s, gc["online_rounds"], mb(gc["offline_bits"]), mb(gc["online_bits"])))
        if name in ("scan prefix, depth", "scan tree (final only)", "scan seq, depth", "uniform price only, depth",
                    "scan seq, size"):
            for s in sorted({4, 16, n}):
                gm = gmw_cost(s, G, D, I, O)
                opts.append(("GMW, auth. shares", s, gm["online_rounds"], mb(gm["offline_bits"]), mb(gm["online_bits"])))
        for proto, s, rounds, off, on in opts:
            out["model"].append(dict(circuit=name, n=n, protocol=proto, s=s, rounds=rounds,
                                     offline_mb=off, online_mb=on, per_party_mb=(off + on) / s))
            print(f"{name:>26} {n:>4} {proto:>22} {s:>4} {rounds:>7} {off:>12.2f} {on:>10.3f} {(off + on) / s:>13.3f}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
