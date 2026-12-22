#!/usr/bin/env python3
"""Two goods: the per-dot argmax as products of table lookups.
Run: python3 -I dots2.py > dots2.out

A positive dot (b1, b2) with a reject option demands the goods in
argmax(0, b1 - p1, b2 - p2). The owner would share three 0/1 step vectors,
one per facet direction of the strong-substitutes type:
    A1[x] = [b1 >= x],  A2[x] = [b2 >= x],  D[y] = [b1 - b2 >= y].
At a public price every comparison the argmax needs is one entry of one
vector, so membership of each option in the demand set is a product of two
entries, and "the chosen option is demanded" is a zero test of degree 3 in
the shares. This script checks the identities in the clear, exhaustively on
a small grid. It runs no protocol.
"""

import itertools

T = 7          # prices and bids in 0..T-1


def encode(b1, b2):
    A1 = [int(b1 >= x) for x in range(T + 1)]
    A2 = [int(b2 >= x) for x in range(T + 1)]
    D = {y: int(b1 - b2 >= y) for y in range(-T, T + 1)}
    return A1, A2, D


def member(enc, p1, p2):
    """W[i] = 1 iff option i (0 = reject) is in the demand set at (p1, p2)."""
    A1, A2, D = enc
    ge10, gt10 = A1[p1], A1[p1 + 1]
    ge20, gt20 = A2[p2], A2[p2 + 1]
    ge12, gt12 = D[p1 - p2], D[p1 - p2 + 1]
    return [(1 - gt10) * (1 - gt20), ge10 * ge12, ge20 * (1 - gt12)]


def main():
    cases = 0
    for b1, b2, p1, p2 in itertools.product(range(T), repeat=4):
        u = [0, b1 - p1, b2 - p2]
        want = [int(x == max(u)) for x in u]
        assert member(encode(b1, b2), p1, p2) == want
        cases += 1
    print(f"membership by lookups equals the argmax on all {cases} (dot, price) pairs, T = {T}")

    # the difference vector is tied to the other two by one linear equation
    for b1, b2 in itertools.product(range(T), repeat=2):
        A1, A2, D = encode(b1, b2)
        lhs = sum(A1[1:]) - sum(A2[1:])
        rhs = sum(D[y] for y in range(1, T + 1)) - sum(1 - D[y] for y in range(-T + 1, 1))
        assert lhs == rhs == b1 - b2
    print("b1 - b2 read from D equals b1 - b2 read from A1 and A2 on all dots (one linear check)")

    # certificate: a one-hot choice c passes sum_i c_i (1 - W_i) = 0 iff it is demanded
    ok = 0
    for b1, b2, p1, p2 in itertools.product(range(T), repeat=4):
        W = member(encode(b1, b2), p1, p2)
        for i in range(3):
            c = [int(j == i) for j in range(3)]
            assert (sum(cj * (1 - wj) for cj, wj in zip(c, W)) == 0) == bool(W[i])
            ok += 1
    print(f"the zero test accepts exactly the demanded options: {ok} (dot, price, choice) triples")
    print(f"entries per dot: {2 * (T + 1) + 2 * T + 1} for T = {T}; "
          f"{2 * 257 + 2 * 256 + 1} for 256 levels (a table over the price grid has 65,536)")


if __name__ == "__main__":
    main()
