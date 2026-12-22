"""What the exclusion rule does not cover when the synchrony bound fails
during validity (PROOF.md section 7, Proposition 10).

n = 4, f = 1, GF(31), four levels. Validators 1-3 are honest, 4 is corrupt.
A validator whose validity posts miss the close is excluded, so "late" here
is "silent in the validity round".

1. The adversary picks the late honest validator after the beacon. A dealing
   to the three honest validators holds three different orders, one per pair.
   Each pair, with validator 4 posting on the line through the pair's posts,
   gives 2f + 1 agreeing posts and nobody to blame. The order is accepted
   when the pair's order passes the proof at the beacon's point.
2. An honest order is rejected when one honest post is late and validator 4
   posts garbage for it.

Run: python3 -I exclusion.py"""
import sys; sys.dont_write_bytecode = True
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fractions import Fraction
from frel import *

P, K = 31, 2
N = 1 << K
M = N + 1
POINTS = list(range(M + 1, P))


class Script:
    def __init__(self, values): self.values = list(values)
    def randrange(self, *_): return self.values.pop(0)


class Faced(Engine):
    """Validators 1 and 2 hold shares of order A, with A's proof. Validator 3
    holds what makes the line through 1 and 3 a sharing of order B, with B's
    proof: its share is A's plus 2 (A - B), coordinate by coordinate. The
    random values at 0 and the pads are common to both."""

    def offset(self, sh, a, b):
        sh.off = [0] * self.n
        sh.off[2] = 2 * (a - b) % self.P

    def deal2(self, A, B):
        d = self.deal(0, A)
        self.other = B
        for sh, a, b in zip(d.e, A.e, B.e):
            self.offset(sh, a, b)
        self.offset(d.s, A.s, B.s)
        return d

    def _prove(self, d):
        qa = Engine._prove(self, d)
        src, vals = d.src, d.vals
        d.src, d.vals = self.other, self.other.clear(self.N, self.qbits)
        qb = Engine._prove(self, d)
        d.src, d.vals = src, vals
        for a, b in zip(qa, qb):
            self.offset(a, a.secret, b.secret)
        return qa


def on_the_line(pair):
    """Validator 4 posts the value at 4 of the line through the pair's posts."""
    def post(label, i, sh):
        w = lagrange_at(list(pair), i, P)
        return sum(c * sh.eval(j) for c, j in zip(w, pair)) % P
    return post


def accepted(A, B, t, lam, late):
    E = Faced(4, 1, P, K, seed=5)
    E.beacon = Script([t, lam])
    d = E.deal2(A, B)
    if late is None:
        E.faults = {4: on_the_line((1, 2))}
    else:
        E.faults = {late: "silent", 4: on_the_line(tuple(j for j in (1, 2, 3) if j != late))}
    return E.validity(Result(), d) is None


def choice_after_the_beacon():
    # Two malformed orders, each summing to one unit, each with a quotient
    # fitted to pass at M + 1 proof points of its own.
    A = Raw([2, P - 1, 0, 0], 0, cheat=POINTS[:M + 1])
    B = Raw([0, 0, 3, P - 2], 0, cheat=POINTS[M + 1:2 * (M + 1)])
    per = {late: [t for t in POINTS if accepted(A, B, t, 1, late)] for late in (3, 2, 1)}
    some = sorted(set().union(*per.values()))
    on_time = sum(accepted(A, B, t, lam, None) for t in POINTS for lam in range(1, P))
    bound = Fraction(2 * M, len(POINTS))
    assert Fraction(len(some), len(POINTS)) > bound and on_time == 0
    return (f"malformed order accepted at {len(some)} of {len(POINTS)} proof points when the "
            f"late validator is chosen after the beacon (late 3: {len(per[3])}, late 2: "
            f"{len(per[2])}, late 1: {len(per[1])}); bound for a fixed honest set "
            f"{bound.numerator}/{bound.denominator}; with every post on time, "
            f"{on_time} of {len(POINTS) * (P - 1)} beacons")


def honest_order_rejected():
    out = []
    for faults in ({}, {3: "silent"}, {4: "garbage"}, {3: "silent", 4: "garbage"}):
        E = Engine(4, 1, P, K, seed=7)
        E.faults = dict(faults)
        why = E.validity(Result(), E.deal(0, Dot(1)))
        out.append((faults, why))
    assert [w for _, w in out] == [None, None, None, "undecodable sharing"]
    return "honest order: " + "; ".join(f"{f or 'no fault'} -> {w or 'accepted'}" for f, w in out)


if __name__ == "__main__":
    print(choice_after_the_beacon())
    print(honest_order_rejected())
