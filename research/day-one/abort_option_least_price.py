#!/usr/bin/env python3
"""The abort option of abort_option.py under the price rule of the clearing-price paper.

Same grid, types, shocks, regimes, deposits and exact enumeration; only the clearing
changes.  It is the paper's, computed from its definition for the two seats:

    p* = min{p >= 0 : #units with limit > p is at most the supply},
    limits above p* are filled, limits at p* in ticket order from what is left,
    a seller's lot is a bid at its limit like any other.

With one lot for sale and one bid that gives p* = min(ask, bid).  A trade is at the
ask.  At a tie the seat whose ticket comes first gets the unit, so both ticket orders
are run.  With no bid the price is 0; with no lot for sale it is the bid.

Honest play is again the equilibrium without aborts: the buyer bids its value, because
the trade price does not depend on its bid, and the seller asks
argmax_a (a - c) Pr[trade at a], the highest such a at ties, or posts nothing if no ask
gains.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Isolated mode leaves the script's own directory off the path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from abort_option import NULL, Fixture, binom_shock, buyer_bid, fmt


def clear(ask, bid, buyer_first):
    """(price, trade) from the definition."""
    seats = [("sell", ask), ("buy", bid)]
    if buyer_first:
        seats.reverse()
    seats = [(who, limit) for who, limit in seats if limit != NULL]
    supply = sum(who == "sell" for who, _ in seats)
    p = 0
    while sum(limit > p for _, limit in seats) > supply:
        p += 1
    left = supply - sum(limit > p for _, limit in seats)
    holds = set()
    for who, limit in seats:
        if limit > p or (limit == p and left > 0):
            left -= limit == p
            holds.add(who)
    return p, "buy" in holds and "sell" not in holds and supply == 1


class Least(Fixture):
    buyer_first = True

    def __init__(self, G, shock, learner, obs="price"):
        super().__init__(G, shock, learner, obs)
        self.ask = []
        for c in range(G):
            best, arg = 0.0, NULL
            for a in range(G):
                u = (a - c) * sum(clear(a, v, self.buyer_first)[1] for v in range(G)) / G
                if u > best - 1e-12 and u > 1e-12:
                    best, arg = u, a
            self.ask.append(arg)
        self.cp_order = self.ask if learner == "buyer" else list(range(G))

    def run(self, y, t):
        x = self.cp_order[t]
        ask, bid = (x, y) if self.learner == "buyer" else (y, x)
        price, trade = clear(ask, bid, self.buyer_first)
        assert not trade or price == ask <= bid
        return price, trade

    def fill(self, y, t):
        return self.run(y, t)[1]

    def price(self, y, t):
        return self.run(y, t)[0]

    def honest_order(self, vL):
        return vL if self.learner == "buyer" else self.ask[vL]


class SellerFirst(Least):
    buyer_first = False


def rows(cls, G, reruns):
    out = []
    shocks = [("none", binom_shock(0)), ("sd0.71", binom_shock(2)),
              ("sd1.00", binom_shock(4)), ("sd2.00", binom_shock(16))]
    for name, shock in shocks:
        for learner in ("buyer", "seller"):
            fx = cls(G, shock, learner)
            hL, hC, hfill = fx.honest()
            for r in reruns:
                uL, uC, ab, fills = fx.play(r, 0.0, "honest")
                D = fx.deposit_to_stop_aborts(r, "honest")
                uLd, uCd, _, _ = fx.play(r, D, "honest")
                out.append(dict(G=G, obs="price", shock=name, learner=learner,
                                regime="F" if r == 0 else f"N_{r}", honest_L=hL, honest_C=hC,
                                honest_fill=hfill, option_value=uL - hL, counterparty_loss=hC - uC,
                                abort_rate=ab, fill_rate=fills, deposit=D,
                                L_gain_at_deposit=uLd - hL, C_loss_at_deposit=hC - uCd))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    out = {}
    for cls, name in ((Least, "buyer's ticket first"), (SellerFirst, "seller's ticket first")):
        table = rows(cls, 6, [0, 1, 3])
        out[name] = table
        print(f"## 6 ticks, {name}; honest asks {cls(6, binom_shock(0), 'buyer').ask}; "
              f"a trade in {table[0]['honest_fill']:.4f} of batches")
        print(fmt(table), "\n")

    # Check: with the buyer first a trade happens when bid >= ask, at the ask.  Reversing
    # the grid and exchanging the seats turns that into the other fixture's rule, so every
    # number has to be that fixture's with the seats exchanged.
    G = 6
    assert Least(G, binom_shock(0), "buyer").ask == [NULL if b == NULL else G - 1 - b for b in reversed(buyer_bid(G))]
    n = 0
    for row in out["buyer's ticket first"]:
        other = "seller" if row["learner"] == "buyer" else "buyer"
        shock = {"none": 0, "sd0.71": 2, "sd1.00": 4, "sd2.00": 16}[row["shock"]]
        fx = Fixture(G, binom_shock(shock), other)
        r = 0 if row["regime"] == "F" else int(row["regime"][2:])
        assert abs(fx.play(r, 0.0, "honest")[0] - fx.honest()[0] - row["option_value"]) < 1e-9, row
        assert fx.deposit_to_stop_aborts(r, "honest") == row["deposit"], row
        n += 1
    print(f"with the buyer's ticket first, {n} of {n} rows are abort_option.py's with the seats exchanged")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
