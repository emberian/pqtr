#!/usr/bin/env python3
"""Tests for frel.py. Run: python3 -I test_frel.py

"Exact" below means one of two things, both without sampling error:
- exhaustive: every value of every private draw is enumerated in a small
  field, and two distributions of opened values are compared as fractions;
- forced: for two books with the same price, the second run is given the
  first run's shares at the corrupted validators and has its fresh masks
  moved until every opened value matches. The moved draws are then replayed
  through an ordinary run. Equal transcripts show a draw tape for the second
  book with the first book's view; the map between tapes is a translation of
  mask values, hence a bijection.
"""

import itertools
import os
import random
import sys
import time
from fractions import Fraction

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from frel import (Dot, Engine, ForcingFailed, Raw, Undecodable, lagrange_at,
                  lagrange_basis, poly_eval, reference)


class Script:
    """A beacon that returns listed values."""

    def __init__(self, values):
        self.values = list(values)

    def randrange(self, *_):
        return self.values.pop(0)


class Odometer:
    """Enumerates every sequence of private draws a run asks for."""

    def __init__(self, P):
        self.P, self.digits, self.used = P, [], 0

    def __getitem__(self, i):
        while i >= len(self.digits):
            self.digits.append(0)
        self.used = max(self.used, i + 1)
        return self.digits[i]

    def advance(self):
        self.digits = self.digits[: self.used]
        while self.digits and self.digits[-1] == self.P - 1:
            self.digits.pop()
        if not self.digits:
            return False
        self.digits[-1] += 1
        self.used = 0
        return True


def exact_dist(P, run):
    """The exact distribution of run(tape) over uniform draws."""
    odo, dist = Odometer(P), {}
    while True:
        key = run(odo)
        dist[key] = dist.get(key, 0) + Fraction(1, P ** odo.used)
        if not odo.advance():
            break
    assert sum(dist.values()) == 1
    return dist


def view(E):
    """Everything the public and the validators in C see: every posted
    value, and what C holds of every dealt and every opened sharing."""
    return tuple(E.transcript), tuple(E.cshares), tuple(E.held)


def opened(E):
    return tuple((label, value) for label, _, value in E.transcript)


def all_books(N, B, qtys=(1,)):
    kinds = [(l, s, q) for l in range(N) for s in (False, True) for q in qtys]
    for combo in itertools.product(kinds, repeat=B):
        yield [Dot(l, s, q) for l, s, q in combo]


def by_price(books, N):
    classes = {}
    for dots in books:
        classes.setdefault(reference(dots, N)[0], []).append(dots)
    return classes


def check(dots, res, N):
    price, fills = reference(dots, N)
    assert res.aborted is None and res.rejected == {}
    assert res.price == price
    assert [res.fills[i] for i in range(len(dots))] == fills


# ---------------------------------------------------------------- correctness

def test_matches_reference_random():
    rng = random.Random(7)
    for trial in range(200):
        k = rng.choice([1, 2, 3, 4])
        dots = [Dot(rng.randrange(1 << k), rng.random() < 0.5) for _ in range(rng.randrange(1, 9))]
        for mode in ("bit", "value"):
            n, f, P = rng.choice([(4, 1, 127), (7, 2, 8191)])
            E = Engine(n, f, P, k, seed=trial)
            check(dots, E.run(dots, mode), 1 << k)
    return "200 random books, both modes"


def test_matches_reference_exhaustive():
    count = 0
    for B in (1, 2, 3):
        for dots in all_books(4, B):
            for mode in ("bit", "value"):
                check(dots, Engine(4, 1, 31, 2, seed=count).run(dots, mode), 4)
                count += 1
            # a price above the floor is always some dot's limit
            price = reference(dots, 4)[0]
            assert price == 0 or any(d.limit == price for d in dots)
    return f"{count} runs: every book of up to 3 dots on 4 price levels"


def test_blocks_match_reference():
    rng = random.Random(17)
    for trial in range(150):
        k, qbits = rng.choice([1, 2, 3, 4]), rng.choice([1, 2, 4])
        dots = [Dot(rng.randrange(1 << k), rng.random() < 0.5, rng.randrange(1 << qbits))
                for _ in range(rng.randrange(1, 8))]
        n, f, P = rng.choice([(4, 1, 251), (7, 2, 8191)])
        check(dots, Engine(n, f, P, k, seed=trial, qbits=qbits).run(dots, "value"), 1 << k)
    count = 0
    for dots in all_books(4, 2, qtys=(0, 1, 2, 3)):
        check(dots, Engine(4, 1, 31, 2, seed=count, qbits=2).run(dots, "value"), 4)
        count += 1
    return f"150 random books of quantity blocks; all {count} books of 2 blocks of 0..3 units on 4 levels"


def test_wrong_and_missing_posts():
    rng = random.Random(3)
    for trial in range(40):
        dots = [Dot(rng.randrange(8), rng.random() < 0.5) for _ in range(5)]
        for how in ("garbage", "silent"):
            E = Engine(7, 2, 8191, 3, seed=trial)
            E.faults = {6: how, 7: how}
            check(dots, E.run(dots, "bit"), 8)
    E = Engine(7, 2, 8191, 3, seed=1)
    E.faults = {5: "garbage", 6: "garbage", 7: "garbage"}
    try:
        E.run([Dot(3), Dot(2, True)], "bit")
    except Undecodable:
        pass
    else:
        res = None
        assert False, "f + 1 wrong posts must not decode"
    return "f wrong or f silent posts in every opening change nothing; f + 1 wrong posts stop the batch"


def test_adversary_recomputes_honest_posts():
    """Each posted vector is determined by the opened value and the f
    shares the adversary holds, so the posts carry nothing else."""
    rng = random.Random(5)
    dots = [Dot(rng.randrange(16), rng.random() < 0.5) for _ in range(10)]
    E = Engine(7, 2, 8191, 4, seed=11)
    check(dots, E.run(dots, "bit"), 16)
    xs = (0,) + E.C
    for (label, posted, value), cs in zip(E.transcript, E.cshares):
        ys = (value,) + cs
        for i in range(1, E.n + 1):
            w = lagrange_at(xs, i, E.P)
            assert sum(a * b for a, b in zip(w, ys)) % E.P == posted[i - 1], label
    return f"{len(E.transcript)} openings at n = 7: every honest post follows from the value and 2 held shares"


# ---------------------------------------------------------------- validity

MALFORMED = [
    Raw([0, 2, 0, 0], 0),          # two units in one dot
    Raw([0, 1, 1, 0], 0),          # two limits
    Raw([0, 0, 0, 0], 1),          # no limit at all
    Raw([2, 0, 0, -1], 0),         # sums to one, not bits
    Raw([0, 0, 1, 0], 2),          # two units of supply
    Raw([0, 0, 1, 0], -1),         # negative supply
    Raw([0, 0, 0, 3], 0),          # three units at the top
]

MALFORMED_BLOCKS = [               # quantities below 4: two bits
    Raw([0, 3, 3, 0], 0, q=3, bits=[1, 1]),     # two limits
    Raw([0, 2, 0, 0], 0, q=3, bits=[1, 1]),     # an entry that is neither 0 nor q
    Raw([1, 2, 0, 0], 0, q=3, bits=[1, 1]),     # sums to q, entries are not 0 or q
    Raw([0, 5, 0, 0], 0, q=5, bits=[1, 0]),     # q out of range, bits of another number
    Raw([0, 5, 0, 0], 0, q=5, bits=[1, 2]),     # q out of range, a "bit" equal to 2
    Raw([0, 3, 0, 0], 1, q=3, bits=[1, 1]),     # supply that is neither 0 nor q
    Raw([0, -1, 0, 0], 0, q=-1, bits=[1, 1]),   # a negative quantity
]


def test_malformed_orders_are_rejected():
    rng = random.Random(9)
    for trial in range(60):
        good = [Dot(rng.randrange(4), rng.random() < 0.5) for _ in range(4)]
        bad = rng.choice(MALFORMED)
        at = rng.randrange(5)
        batch = good[:at] + [bad] + good[at:]
        for mode in ("bit", "value"):
            E = Engine(4, 1, 8191, 2, seed=trial)
            res = E.run(batch, mode)
            assert res.rejected == {at: "proof fails"}, res.rejected
            assert res.exposed == []
            price, fills = reference(good, 4)
            assert res.price == price and res.aborted is None
            got = [res.fills[i] for i in range(5) if i != at]
            assert got == fills
    return "60 batches with one malformed order each: it is rejected and the rest clears as if it were absent"


def test_malformed_blocks_are_rejected():
    rng = random.Random(19)
    for trial in range(60):
        good = [Dot(rng.randrange(4), rng.random() < 0.5, rng.randrange(4)) for _ in range(3)]
        bad = MALFORMED_BLOCKS[trial % len(MALFORMED_BLOCKS)]
        at = rng.randrange(4)
        res = Engine(4, 1, 8191, 2, seed=trial, qbits=2).run(good[:at] + [bad] + good[at:], "value")
        assert res.rejected == {at: "proof fails"} and res.exposed == [] and res.aborted is None
        price, fills = reference(good, 4)
        assert res.price == price and [res.fills[i] for i in range(4) if i != at] == fills
    return "60 batches of blocks with one malformed block each (7 kinds): rejected, the rest clears"


def test_soundness_error_exhaustive():
    """Acceptance probability of malformed orders over every proof point t,
    for a prover that drops the remainder and for one that makes the
    quotient right at M + 1 points, against the bound 2M / (P - M - 1)."""
    P, k = 31, 2
    M = (1 << k) + 1
    points = list(range(M + 1, P))
    worst = {False: Fraction(0), True: Fraction(0)}
    for bad in MALFORMED:
        for cheat in (False, True):
            for seed in range(4):
                order = Raw(bad.e, bad.s, cheat=points[seed: seed + M + 1] if cheat else None)
                hits = 0
                for t in points:
                    E = Engine(1, 0, P, k, seed=seed)
                    E.beacon = Script([t, 1])
                    res = type("R", (), {"exposed": []})()
                    hits += E.validity(res, E.deal(0, order)) is None
                worst[cheat] = max(worst[cheat], Fraction(hits, len(points)))
    bound = Fraction(2 * M, len(points))
    assert worst[False] <= bound and Fraction(M + 1, len(points)) <= worst[True] <= bound
    return (f"GF(31), M = {M}: acceptance {worst[False]} dropping the remainder, {worst[True]} "
            f"fitting M + 1 points; bound {bound}")


def test_valid_order_validity_view_exhaustive():
    """The values opened for a valid order have one distribution, whatever
    the order: enumerated over every draw and proof point in GF(7), for
    unit dots and for one-bit quantities."""
    P, k = 7, 1
    notes = []
    for qbits in (0, 1):
        M = (1 << k) + 1 + qbits
        orders = [Dot(l, s, q) for l in range(1 << k) for s in (False, True)
                  for q in ((0, 1) if qbits else (1,))]
        for t in range(M + 1, P):
            for lam in (1, 3):
                dists = []
                for order in orders:
                    def run(tape):
                        E = Engine(1, 0, P, k, replay=tape, qbits=qbits)
                        E.beacon = Script([t, lam])
                        res = type("R", (), {"exposed": []})()
                        assert E.validity(res, E.deal(0, order)) is None
                        return opened(E)
                    dists.append(exact_dist(P, run))
                assert all(d == dists[0] for d in dists)
                # two uniform values, one determined by them, zeros, one more uniform value
                assert len(dists[0]) == P ** 3
                for key in dists[0]:
                    assert all(value == 0 for (name, _), value in key if name in ("flp_sum", "flp_bits"))
        notes.append(f"{len(orders)} valid {'blocks' if qbits else 'dots'}")
    return "identical validity views for " + " and ".join(notes) + ", at every proof point"


# ---------------------------------------------------------------- gadgets

def test_gadgets_exhaustive():
    P, bound = 7, 3
    total = 0
    for Ll in (2, 3, 4, 7):
        hidden, shown = [], {0: [], 1: []}
        for v in range(-bound, bound + 1):
            def run_hidden(tape):
                E = Engine(1, 0, P, 1, replay=tape, Ll=Ll)
                bit = E.gt0("g", E.const(v), bound)
                assert bit.secret == int(v > 0)
                return opened(E)

            def run_shown(tape):
                E = Engine(1, 0, P, 1, replay=tape, Ll=Ll)
                E.open("bit", E.gt0("g", E.const(v), bound))
                return opened(E)

            hidden.append(exact_dist(P, run_hidden))
            shown[int(v > 0)].append(exact_dist(P, run_shown))
            total += 1
        assert all(d == hidden[0] for d in hidden)
        for dists in shown.values():
            assert all(d == dists[0] for d in dists)
        assert shown[0][0] != shown[1][0]
    prods = []
    for x in range(P):
        for y in range(P):
            def run_mul(tape):
                E = Engine(1, 0, P, 1, replay=tape)
                assert E.mul("m", E.const(x), E.const(y)).secret == x * y % P
                return opened(E)
            prods.append(exact_dist(P, run_mul))
    assert all(d == prods[0] for d in prods) and len(prods[0]) == P * P
    return "comparison (4 digit shapes) and product: opened values are independent of the inputs, exactly"


def test_price_search_exhaustive():
    """Every book of up to 3 dots on 4 levels, every draw: the distribution
    of what the search opens is a function of the price alone."""
    P, k = 7, 2
    by_price, books = {}, 0
    for B in (1, 2, 3):
        for dots in all_books(4, B):
            def run(tape):
                E = Engine(1, 0, P, k, replay=tape, Ll=P)
                live = [E.deal(i, d, masks=False) for i, d in enumerate(dots)]
                res = type("R", (), {})()
                assert E.search(res, live) == reference(dots, 4)[0]
                return opened(E)
            by_price.setdefault((B, reference(dots, 4)[0]), []).append(exact_dist(P, run))
            books += 1
    for dists in by_price.values():
        assert all(d == dists[0] for d in dists)
    for B in (1, 2, 3):
        firsts = [by_price[(B, p)][0] for p in range(4) if (B, p) in by_price]
        assert all(a != b for a, b in itertools.combinations(firsts, 2))
    return f"{books} books, {len(by_price)} (size, price) classes"


# ---------------------------------------------------------------- the view

def forced_pair(ref_dots, dots, mode, seed, corrupt, flags=(), n=4, f=1, P=31, k=2, qbits=0):
    """Run ref_dots; force dots onto its view; replay the forced draws."""
    def engine(**kw):
        E = Engine(n, f, P, k, seed=seed, corrupt=corrupt, qbits=qbits, **kw)
        for name in flags:
            setattr(E, name, True)
        return E
    A = engine()
    A.run(ref_dots, mode)
    Bf = engine(forced=opened(A))
    Bf.run(dots, mode)
    Br = engine(replay=Bf.tape)
    res = Br.run(dots, mode)
    assert view(Bf) == view(A) and view(Br) == view(A) and Br.tape == Bf.tape
    return res


def test_view_depends_only_on_the_price():
    """All 512 books of 3 dots on 4 levels. Books with the same price give
    the same posted values at all validators and the same shares at the
    corrupted one. Books with different prices cannot be forced together."""
    N = 4
    classes = by_price(all_books(N, 3), N)
    same = cross = 0
    for mode in ("bit", "value"):
        for seed, corrupt in ((1, (4,)), (2, (1,))):
            for price, members in classes.items():
                ref = members[seed % len(members)]
                for dots in members:
                    check(dots, forced_pair(ref, dots, mode, seed, corrupt), N)
                    same += 1
                for other, others in classes.items():
                    if other != price:
                        try:
                            forced_pair(ref, others[0], mode, seed, corrupt)
                        except ForcingFailed:
                            cross += 1
                        else:
                            assert False, "books with different prices gave one view"
    return f"{same} same-price pairs give identical views; {cross} cross-price pairs cannot"


def test_view_of_blocks_depends_only_on_the_price():
    """All 1,024 books of 2 blocks of 0..3 units on 4 levels, owners
    working out their own fills."""
    N = 4
    classes = by_price(all_books(N, 2, qtys=(0, 1, 2, 3)), N)
    same = cross = 0
    for seed, corrupt in ((1, (4,)), (2, (2,))):
        for price, members in classes.items():
            ref = members[seed % len(members)]
            for dots in members:
                check(dots, forced_pair(ref, dots, "value", seed, corrupt, qbits=2), N)
                same += 1
            for other, others in classes.items():
                if other != price:
                    try:
                        forced_pair(ref, others[0], "value", seed, corrupt, qbits=2)
                    except ForcingFailed:
                        cross += 1
                    else:
                        assert False
    return f"{same} same-price pairs give identical views; {cross} cross-price pairs cannot"


def test_view_with_the_adversarys_own_orders():
    """The adversary also places a valid order, first in the batch, and
    knows that order's masks, so a forced run may not move them. Its view
    then depends on the price and on what its own order is told: its fill,
    or, when owners work out their fills, the units left at its turn if its
    limit is the price."""
    N, mine = 4, Dot(2, False, mine=True)
    out = []
    for mode in ("bit", "value"):
        classes = {}
        for rest in all_books(N, 2):
            dots = [mine] + rest
            price, fills = reference(dots, N)
            left = sum(d.sell for d in dots) - sum(d.limit > price for d in dots)
            told = fills[0] if mode == "bit" else (left if mine.limit == price else None)
            classes.setdefault((price, told), []).append(dots)
        same = split = 0
        for key, members in classes.items():
            for dots in members:
                check(dots, forced_pair(members[0], dots, mode, 3, (4,)), N)
                same += 1
            for other, others in classes.items():
                if other != key and other[0] == key[0]:
                    try:
                        forced_pair(members[0], others[0], mode, 3, (4,))
                    except ForcingFailed:
                        split += 1
                    else:
                        assert False
        out.append(f"{mode}: {len(classes)} classes, {same} pairs inside a class agree, "
                   f"{split} same-price pairs across classes differ")
    return "; ".join(out)


def test_view_with_a_malformed_order_in_the_batch():
    """The same, with a malformed order from the adversary in the batch.
    Its rejection opens nothing that depends on the other orders."""
    N = 4
    classes = by_price(all_books(N, 3), N)
    pairs = 0
    for bad in (MALFORMED[0], MALFORMED[3]):
        for price, members in classes.items():
            ref = members[0][:1] + [bad] + members[0][1:]
            for dots in members[::5]:
                res = forced_pair(ref, dots[:1] + [bad] + dots[1:], "bit", 4, (4,))
                assert res.rejected == {1: "proof fails"} and res.price == price
                pairs += 1
    return f"{pairs} same-price pairs with a rejected order in the batch give identical views"


def test_mutations_change_the_view():
    """The forced comparison is not vacuous: opening the excess demand
    itself, or a fill without its pad, makes same-price books differ."""
    N = 4
    classes = by_price(all_books(N, 3), N)
    out = []
    for flag in ("leak_excess", "no_pad"):
        failed = total = 0
        for price, members in classes.items():
            for dots in members:
                total += 1
                try:
                    forced_pair(members[0], dots, "bit", 1, (4,), flags=(flag,))
                except ForcingFailed:
                    failed += 1
        assert failed > 0
        out.append(f"{flag}: {failed} of {total} same-price pairs differ")
    return "; ".join(out)


# ---------------------------------------------------------------- sharing

def split_order(P, corrupt_too):
    """A dot at limit 1 dealt to most validators and a dot at limit 3 dealt
    to validator 3 (and to validator 4 if corrupt_too); the two sharings
    agree at validator 2."""
    return Raw([0, 1, 0, 0], 0, split=(3, 4) if corrupt_too else (3,), alt=([0, 0, 0, 1], 2))


def test_inconsistent_sharing_is_rejected():
    rng = random.Random(13)
    for trial in range(30):
        good = [Dot(rng.randrange(4), rng.random() < 0.5) for _ in range(3)]
        for corrupt_too in (False, True):
            E = Engine(4, 1, 8191, 2, seed=trial)
            res = E.run(good[:2] + [split_order(8191, corrupt_too)] + good[2:], "bit")
            assert res.rejected == {2: "inconsistent sharing"}, res.rejected
            # only honest holders of the bad order showed anything, and only for it
            assert res.exposed and all(o == 2 and i in (1, 2, 3) for o, i in res.exposed)
            price, fills = reference(good, 4)
            assert res.price == price and [res.fills[i] for i in (0, 1, 3)] == fills
        # the corrupt validator posts noise instead: no polynomial has 2f + 1 posts
        E = Engine(4, 1, 8191, 2, seed=trial)
        E.faults = {4: "garbage"}
        res = E.run(good[:2] + [split_order(8191, False)] + good[2:], "bit")
        assert res.rejected == {2: "undecodable sharing"} and res.exposed == []
        assert res.price == price and [res.fills[i] for i in (0, 1, 3)] == fills
    return ("an order dealt on two polynomials is rejected whichever one the corrupt validator backs, "
            "and when it backs neither")


def test_two_polynomials_decode_two_ways():
    """Why the degree check is needed: with a two-polynomial sharing, the
    corrupt validator decides at each opening which order is decoded."""
    P = 8191
    E = Engine(4, 1, P, 2, seed=3)
    d = E.deal(0, split_order(P, False))
    lam = lagrange_basis((0, 2), P)[0]
    ratio = poly_eval(lam, 4, P) * pow(poly_eval(lam, 3, P), P - 2, P) % P
    back_second = lambda label, i, sh: (sh.eval(i) + sh.off[2] * ratio) % P
    values = []
    for label, how in (("first", None), ("second", back_second)):
        E.faults = {4: how} if how else {}
        values.append([E.open_full((label, k), d.e[k])[0] for k in range(4)])
    assert values == [[0, 1, 0, 0], [0, 0, 0, 1]]
    return "the same dealt order opens as limit 1 or as limit 3, each with 2f + 1 agreeing posts"


def test_without_validity_a_bad_order_gets_through():
    bad = Raw([0, 0, 0, 3], 0)
    # four sellers at the floor: the bad dot is strictly above the price
    good = [Dot(0, True)] * 4
    E = Engine(4, 1, 8191, 2, seed=1)
    E.skip_validity = True
    res = E.run(good + [bad], "bit")
    assert res.aborted is None and res.cert == 0 and res.fills[4] == 3
    # a book where the bad dot is at the price: the certificate catches it,
    # and the abort is a signal that depends on the book
    other = [Dot(2, True), Dot(1, True), Dot(0, True), Dot(3)]
    E = Engine(4, 1, 8191, 2, seed=1)
    E.skip_validity = True
    assert E.run(other + [bad], "bit").aborted == "certificate fails"
    for book in (good, other):
        res = Engine(4, 1, 8191, 2, seed=1).run(book + [bad], "bit")
        assert res.rejected == {4: "proof fails"} and res.aborted is None
    return ("unchecked, a dot carrying 3 units takes 3 fills in one book and aborts the batch in another; "
            "checked, it is rejected in both")


# ---------------------------------------------------------------- sizes

def test_counts():
    rng = random.Random(21)
    lines = []
    for n, f, P, k, B, qbits in ((7, 2, 8191, 4, 10, 0), (10, 3, 8191, 4, 12, 0), (10, 3, 8191, 4, 12, 6)):
        dots = [Dot(rng.randrange(1 << k), rng.random() < 0.5, rng.randrange(1 << qbits) if qbits else 1)
                for _ in range(B)]
        for mode in ("bit", "value") if not qbits else ("value",):
            E = Engine(n, f, P, k, seed=2, qbits=qbits)
            t0 = time.time()
            check(dots, E.run(dots, mode), 1 << k)
            lines.append(f"n={n} f={f} levels={1 << k} orders={B} quantity bits={qbits} mode={mode}: "
                         f"{E.counts['open']} openings, {E.counts['cmp']} comparisons, "
                         f"{E.counts['mul']} products, {E.counts['table']} table entries, "
                         f"{time.time() - t0:.2f} s")
    return "\n    " + "\n    ".join(lines)


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    start = time.time()
    for t in tests:
        t0 = time.time()
        note = t()
        print(f"ok  {t.__name__} ({time.time() - t0:.1f} s): {note}", flush=True)
    print(f"{len(tests)} tests passed in {time.time() - start:.1f} s")
