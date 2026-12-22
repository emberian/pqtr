#!/usr/bin/env python3
"""Value of the abort option in a two-seat sealed batch.

Fixture (rebuilt from the description in the dark-coordination paper, sections 6
and 7.1; nothing is imported from the workshop code):

  * tick grid 0..G-1; seat S holds one unit and asks a, seat B bids b;
  * units are ordered by limit, asks before bids at a tie; the first K = 1 unit
    keeps cash and the next keeps the asset; the limit of the first unit that
    keeps the asset is the printed price.  For two seats that is
        fill  <=>  b >= a,      printed price = max(a, b),
    so a fill trades at the bid, and a no-fill print shows the ask.
    (bid 3 / ask 4 -> price 4, no fill;  bid 4 / ask 4 -> price 4, fill.)

Private values: seller cost c and buyer value v, independent and uniform on the
grid.  Between admission and the moment the first learner sees the output, a
common shock s moves both values (cost c+s, value v+s).

Honest play is the Bayes-Nash equilibrium of this auction without aborts: the
seller asks its cost (the trade price does not depend on the ask), the buyer
bids b*(v) = argmax_b (v-b) Pr[c <= b].

One seat, L, learns the output first and may abort.  Regimes:

  F    fills fixed at admission.  The book is frozen; an abort cancels the
       batch and refunds both seats.  L completes or aborts after seeing its
       fill, the printed price and s.
  N_r  book not fixed.  After an abort L may resubmit a different order against
       the same counterparty order, up to r times, and may walk away at the end.
       L chooses its first order knowing this.
  X    fills fixed at admission and discharged without L (the trade is executed
       from escrow once anyone can compute it).  An abort changes no payoff, so
       the option is worth 0 by construction; it is listed, not computed.

A deposit D is forfeited to the counterparty on every abort.  The counterparty
plays its honest order throughout and never reacts (partial equilibrium).
Where L is indifferent it completes rather than aborts, and among equally good
orders it takes the one that aborts least.

Everything is exact enumeration; there is no sampling.
"""
from __future__ import annotations

import argparse
import json
import math
from functools import lru_cache
from itertools import product

NULL = -1  # "no order"


def binom_shock(n):
    """Centred Binomial(n, 1/2): standard deviation sqrt(n)/2 ticks."""
    if n == 0:
        return {0: 1.0}
    return {k - n // 2: math.comb(n, k) / 2 ** n for k in range(n + 1)}


def buyer_bid(G):
    """Equilibrium bid for each value: argmax_b (v - b) * Pr[c <= b], lowest b at ties."""
    out = []
    for v in range(G):
        best, arg = 0.0, NULL
        for b in range(G):
            u = (v - b) * (b + 1) / G
            if u > best + 1e-12:
                best, arg = u, b
        out.append(arg)
    return out


class Fixture:
    def __init__(self, G, shock, learner, obs="price"):
        self.G, self.shock, self.learner, self.obs = G, shock, learner, obs
        self.bid = buyer_bid(G)
        # counterparty order as a function of its type
        if learner == "buyer":
            self.cp_order = list(range(G))  # seller asks its cost
        else:
            self.cp_order = self.bid  # buyer bids b*(v)
        self.types = tuple(range(G))

    # --- one clearing run -------------------------------------------------
    def fill(self, y, t):
        """L's order y against the counterparty of type t."""
        x = self.cp_order[t]
        if y == NULL or x == NULL:
            return False
        return (y >= x) if self.learner == "buyer" else (x >= y)

    def price(self, y, t):
        x = self.cp_order[t]
        return max(y, x)

    def observe(self, y, t):
        f = self.fill(y, t)
        if self.obs == "fill":
            return (f,)
        return (f, self.price(y, t))

    def u_L(self, y, t, vL, s):
        """L's payoff if the run completes; vL is L's pre-shock value or cost."""
        if not self.fill(y, t):
            return 0.0
        p = self.price(y, t)
        return (vL + s - p) if self.learner == "buyer" else (p - vL - s)

    def u_C(self, y, t, s):
        if not self.fill(y, t):
            return 0.0
        p = self.price(y, t)
        return (p - t - s) if self.learner == "buyer" else (t + s - p)

    # --- honest baseline ----------------------------------------------------
    def honest_order(self, vL):
        return self.bid[vL] if self.learner == "buyer" else vL

    def honest(self):
        G = self.G
        uL = uC = fills = 0.0
        for vL, t in product(range(G), range(G)):
            y = self.honest_order(vL)
            for s, ps in self.shock.items():
                w = ps / G / G
                uL += w * self.u_L(y, t, vL, s)
                uC += w * self.u_C(y, t, s)
                fills += w * self.fill(y, t)
        return uL, uC, fills

    # --- optimal play with an abort right ---------------------------------
    def play(self, r, D, first="optimal"):
        """L's best policy with r reruns and a deposit D per abort.

        Returns expected (u_L, u_C, aborts, completed fills) over types and shocks,
        where u_L is net of forfeited deposits and u_C includes received ones.
        `first` = "optimal": L picks its admission order knowing the regime;
        `first` = "honest":  L's admission order is the honest one.
        """
        fx = self
        orders = [NULL] + list(range(self.G))

        def outcome(y, t, vL, s, S, rr):
            """Best continuation after L sees the output of a run with order y."""
            done = (fx.u_L(y, t, vL, s), fx.u_C(y, t, s), 0.0, float(fx.fill(y, t)))
            walk = (-D, D, 1.0, 0.0)
            best = done if done[0] >= walk[0] - 1e-12 else walk
            if rr > 0:
                S2 = frozenset(tt for tt in S if fx.observe(y, tt) == fx.observe(y, t))
                c = rerun(rr - 1, S2, vL, s)
                cont_t = c[1][t]
                again = (-D + c[0][t], D + cont_t[0], 1.0 + cont_t[1], cont_t[2])
                # L does not know t, only that it is in S2; what it has in
                # hand (done or walk) is the same for all of S2.  So it
                # decides on the expectation over S2.
                if -D + sum(c[0].values()) / len(S2) > best[0] + 1e-12:
                    best = again
            return best

        @lru_cache(maxsize=None)
        def rerun(rr, S, vL, s):
            """L picks the next order for belief S (uniform), with s known.

            Returns (per-type u_L, per-type (u_C, aborts, fills)) under the
            order that maximises L's expected payoff over S.
            """
            best_val, best_ab, best = -1e18, 0.0, None
            for y in orders:
                res = {t: outcome(y, t, vL, s, S, rr) for t in S}
                val = sum(v[0] for v in res.values()) / len(S)
                ab = sum(v[2] for v in res.values()) / len(S)
                # among equally good orders, prefer the one that aborts least
                if val > best_val + 1e-12 or (val > best_val - 1e-12 and ab < best_ab - 1e-12):
                    best_val, best_ab, best = val, ab, res
            return ({t: v[0] for t, v in best.items()},
                    {t: (v[1], v[2], v[3]) for t, v in best.items()})

        G = self.G
        S0 = frozenset(self.types)
        tot = [0.0, 0.0, 0.0, 0.0]
        for vL in range(G):
            cands = orders if first == "optimal" else [self.honest_order(vL)]
            best_val, best = -1e18, None
            for y0 in cands:
                acc = [0.0, 0.0, 0.0, 0.0]
                for s, ps in self.shock.items():
                    for t in self.types:
                        o = outcome(y0, t, vL, s, S0, r)
                        for i in range(4):
                            acc[i] += ps / G * o[i]
                if best is None or acc[0] > best_val + 1e-12 or (acc[0] > best_val - 1e-12 and acc[2] < best[2] - 1e-12):
                    best_val, best = acc[0], acc
            for i in range(4):
                tot[i] += best[i] / G
        return tuple(tot)

    def deposit_to_stop_aborts(self, r, first="optimal", step=0.25):
        """Smallest D on a grid of `step` at which the optimal policy never aborts.

        Bisection; the endpoints are checked (aborts at D - step, none at D).
        """
        aborts = lambda D: self.play(r, D, first)[2] > 1e-12
        if not aborts(0.0):
            return 0.0
        hi = 1
        while aborts(hi * step):
            hi *= 2
            if hi * step > 64 * self.G:
                return float("inf")
        lo = hi // 2  # aborts at lo*step (or lo == 0), none at hi*step
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if aborts(mid * step):
                lo = mid
            else:
                hi = mid
        return hi * step


def table(G, shocks, reruns, obs_modes, first):
    rows = []
    for obs in obs_modes:
        for name, shock in shocks:
            for learner in ("buyer", "seller"):
                fx = Fixture(G, shock, learner, obs)
                hL, hC, hfill = fx.honest()
                for r in reruns:
                    uL, uC, ab, fills = fx.play(r, 0.0, first)
                    Dstar = fx.deposit_to_stop_aborts(r, first)
                    uLd, uCd, abd, fillsd = fx.play(r, Dstar, first)
                    rows.append(dict(
                        G=G, obs=obs, shock=name, learner=learner,
                        regime="F" if r == 0 else f"N_{r}",
                        honest_L=hL, honest_C=hC, honest_fill=hfill,
                        option_value=uL - hL, counterparty_loss=hC - uC,
                        abort_rate=ab, fill_rate=fills,
                        deposit=Dstar,
                        L_gain_at_deposit=uLd - hL, C_loss_at_deposit=hC - uCd,
                    ))
    return rows


def fmt(rows):
    hdr = ("G obs shock learner regime honest_L honest_C option_value "
           "counterparty_loss abort_rate deposit L_gain_at_deposit C_loss_at_deposit").split()
    lines = [" ".join(f"{h:>10}" if i > 4 else f"{h:>7}" for i, h in enumerate(hdr))]
    for r in rows:
        cells = []
        for i, h in enumerate(hdr):
            v = r[h]
            s = f"{v:.4f}" if isinstance(v, float) else str(v)
            cells.append(f"{s:>10}" if i > 4 else f"{s:>7}")
        lines.append(" ".join(cells))
    return "\n".join(lines)


def calibration():
    """Regime F in price units: the option is a free option on the move over the window.

    With a zero margin its value is sigma_w * phi(0) (Bachelier, at the money),
    and the deposit that leaves an abort unprofitable except with probability
    eps is the (1 - eps) quantile of the move.
    """
    year = 365 * 24 * 3600
    z = {"1e-3": 3.0902, "1e-6": 4.7534, "1e-9": 5.9978}
    out = []
    for vol in (0.5, 1.0):
        for window in (1, 12, 60, 600, 3600):
            sw = vol * math.sqrt(window / year)
            row = dict(annual_vol=vol, window_s=window, sigma_bp=1e4 * sw,
                       option_bp=1e4 * sw / math.sqrt(2 * math.pi))
            for k, q in z.items():
                row[f"deposit_bp_eps_{k}"] = 1e4 * sw * q
            out.append(row)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    ap.add_argument("--big", type=int, default=0, metavar="G", help="also run a G-tick grid (slow above 16)")
    args = ap.parse_args()

    shocks = [("none", binom_shock(0)), ("sd0.71", binom_shock(2)),
              ("sd1.00", binom_shock(4)), ("sd2.00", binom_shock(16))]
    out = {}

    print("# honest bids on the 6-tick grid:", buyer_bid(6))
    rows6 = table(6, shocks, [0, 1, 2, 3], ["price", "fill"], "optimal")
    print("\n## 6 ticks, L picks its admission order knowing the regime")
    print(fmt(rows6), flush=True)
    out["G6_optimal"] = rows6

    rows6h = table(6, shocks, [0, 1, 3], ["price", "fill"], "honest")
    print("\n## 6 ticks, L's admission order is the honest one")
    print(fmt(rows6h), flush=True)
    out["G6_honest_first"] = rows6h

    if args.big:
        sh = [("none", binom_shock(0)), ("sd1.00", binom_shock(4))]
        rowsb = table(args.big, sh, [0, 1, args.big.bit_length()], ["price", "fill"], "honest")
        print(f"\n## {args.big} ticks, honest admission order", flush=True)
        print(fmt(rowsb), flush=True)
        out[f"G{args.big}_honest_first"] = rowsb

    print("\n## 6 ticks, fills fixed at admission (F), honest admission order: a deposit below the full one")
    print(f"{'shock':>7} {'learner':>7} {'deposit':>8} {'L gain':>8} {'abort_rate':>10} {'C net loss':>10}")
    curve = []
    for name, shock in shocks[1:]:
        for learner in ("buyer", "seller"):
            fx = Fixture(6, shock, learner, "price")
            hL, hC, _ = fx.honest()
            top = fx.deposit_to_stop_aborts(0, "honest")
            D = 0.0
            while D <= top + 1e-9:
                uL, uC, ab, _ = fx.play(0, D, "honest")
                curve.append(dict(shock=name, learner=learner, deposit=D, L_gain=uL - hL,
                                  abort_rate=ab, C_net_loss=hC - uC))
                print(f"{name:>7} {learner:>7} {D:>8.2f} {uL - hL:>8.4f} {ab:>10.4f} {hC - uC:>10.4f}")
                D += 1.0 if top > 4 else 0.5
    out["F_deposit_curve"] = curve

    cal = calibration()
    print("\n## regime F in basis points of notional (free option on the move over the window)")
    print(f"{'vol/yr':>7} {'window_s':>9} {'sigma_bp':>9} {'option_bp':>10} "
          f"{'D(1e-3)':>9} {'D(1e-6)':>9} {'D(1e-9)':>9}")
    for c in cal:
        print(f"{c['annual_vol']:>7.2f} {c['window_s']:>9d} {c['sigma_bp']:>9.2f} {c['option_bp']:>10.2f} "
              f"{c['deposit_bp_eps_1e-3']:>9.2f} {c['deposit_bp_eps_1e-6']:>9.2f} {c['deposit_bp_eps_1e-9']:>9.2f}")
    out["calibration"] = cal

    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
