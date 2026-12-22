"""Numbers of "A Clearing Price Without a Book" that are arithmetic on parameters or
on the measured traffic.

Usage: python3 -I paper_numbers.py > paper_numbers.out

Sizes and counts follow research/function-release-rs: `Params::shape`, `spares` and
`check_plan` in prep.rs, `Shape::products` in mask.rs, `Config::comparisons` and
`triples` in lib.rs. The traffic is read from ../function-release-rs/traffic.out, that of
the variant in which each trader shares its order from owner-dealt.out beside it.
"""
import re
from math import ceil, exp, floor, log, log2
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "function-release-rs"
P = 2**13 - 1
F = 33
N = 3 * F + 1
SIGNATURE = 3309


def split(bits, width):
    out = [width] * (bits // width)
    return out + ([bits % width] if bits % width else [])


def tail(n, q, s):
    """P[more than s of n independent trials fail, each with probability q]."""
    term, total = n * log(1 - q), 0.0
    for i in range(1, n + 1):
        term += log((n - i + 1) / i) + log(q / (1 - q))
        if i > s:
            total += exp(term)
            if i > n * q and exp(term) < total * 1e-15:
                break
    return total


def spares(need, q, bound):
    s = 0
    while tail(need + s, q, s) > bound * (1 - 1e-3):
        s += 1
    return s


class Batch:
    """An attempt of the preprocessing for unit orders."""

    def __init__(self, orders, level_bits, fill_only, digit=2, fan=2):
        digits = split(level_bits, digit)
        search = sum(2**s - 1 for w in digits for s in split(w, fan))
        comparisons = search + (orders if fill_only else 0)
        triples = 2 * comparisons + (2 if fill_only else 1) * orders
        bits = P.bit_length()
        bound = 2.0**-25
        self.masks = comparisons
        self.spare_masks = spares(comparisons, 2.0**-bits, bound)
        masks = comparisons + self.spare_masks
        self.squares = bits * masks + orders * (level_bits + 1)
        self.spare_squares = spares(self.squares, 1 / P, bound)
        draws = self.squares + self.spare_squares
        half = (bits + 1) // 2
        table = 2**half + 2**(bits - half) - bits - 1
        self.products = (triples + draws + masks * table
                         + orders * slot_products(digits))
        self.honest = (tail(masks, 2.0**-bits, self.spare_masks)
                       + tail(draws, 1 / P, self.spare_squares))
        self.forced = tail(draws, 2 / P, self.spare_squares)


def slot_products(digits):
    """Secret products behind one slot of unit orders."""
    return sum(2**w - 1 - w + (2**w - 1 if j else 0) for j, w in enumerate(digits))


def check_levels(products, fold=16):
    levels, m = [min(fold, products)], ceil(products / min(fold, products))
    while m >= fold:
        levels.append(fold)
        m = ceil(m / fold)
    return levels + [m + 1]


def security():
    print("Products per slot, 256 levels")
    for w in (8, 4, 2):
        print(f"  digits of {w} bits: {slot_products(split(8, w))}")
    print("Rounds of comparisons at 256 levels")
    for name, w, fan in (("bisection", 1, 1), ("4-way", 2, 2), ("16-way", 4, 4)):
        print(f"  {name}: {3 * len(split(8, fan))}")
    print(f"Largest batch of unit orders, 2 beta + 1 <= {P}: {(P - 1) // 2:,}")

    b = Batch(1000, 8, False)
    levels = check_levels(b.products)
    theta, d = ceil(128 / floor(log2(P))), 13
    attempts = F * (F + 1) + 1
    check = (1 + 2 * sum(c - 1 for c in levels)) / (P**d - P)
    audit = F * P**-theta
    print("Preprocessing, 1,000 unit orders, 2-bit digits, residual mode, f = 33")
    print(f"  products {b.products:,}; levels of the check {levels}; "
          f"audits {theta}; degree of the extension {d}")
    print(f"  check, per attempt: 2^{log2(check):.1f}")
    print(f"  attempts f(f + 1) + 1 = {attempts:,}; audits over all: "
          f"2^{log2(attempts * audit):.1f}")
    print(f"  guessing a challenge: q * 2^{log2((len(levels) + 1) * P**-float(theta)):.1f}")
    print("Random bits run out, per attempt: everybody honest; zero squares at twice "
          "the rate")
    for orders, bits, fill in ((1000, 8, False), (4095, 8, True), (4095, 16, True),
                               (4095, 24, True)):
        x = Batch(orders, bits, fill)
        print(f"  {orders:,} orders, 2^{bits} levels, "
              f"{'fill-only' if fill else 'residual'}: spare masks {x.spare_masks}, "
              f"spare squares {x.spare_squares}; 2^{log2(x.honest):.1f}; "
              f"{x.forced:.1g}")
    print(f"Certificate passes with a wrong allocation: at most 1/{P - 1}")


def traffic():
    rows = {}
    for block in re.split(r"\n(?=\w+ b=)", (HERE / "traffic.out").read_text().strip()):
        head = re.match(r"(\w+) b=(\d+) fan=(\d+) digit=(\d+) .* rounds=(\d+)", block)
        num = lambda pattern: float(re.search(pattern, block)[1])
        rows[head[1], int(head[2]), int(head[3]), int(head[4])] = dict(
            rounds=int(head[5]),
            on=num(r"online per validator: values ([\d.]+)"),
            on_signed=num(r"answers', signed ([\d.]+)"),
            on_vote=num(r"answers', signed [\d.]+ kB, in votes ([\d.]+)"),
            off=num(r"offline per validator: values ([\d.]+)"),
            off_rounds=int(num(r"\), (\d+) rounds")),
            off_signed=num(r"rounds, signed ([\d.]+) kB, in votes [\d.]+ kB, deal"),
            paths=num(r"deal paths ([\d.]+)"),
            total=num(r"total per validator: signed ([\d.]+)"),
            votes=num(r"total per validator: signed [\d.]+ kB, in votes ([\d.]+)"),
            to_traders=num(r"gets [\d.]+ kB, sends ([\d.]+) kB"),
            from_traders=num(r"per batch: gets ([\d.]+)"),
            order=int(num(r"order (\d+), cell")), cell=int(num(r"cell (\d+)")),
            request=int(num(r"request (\d+)")),
            receipts=int(num(r"\((\d+) in all")),
            sends=int(num(r"sends (\d+), gets")), gets=int(num(r"sends \d+, gets (\d+)")))

    print("\nTraffic per validator and batch, kB: rounds; clearing values, signed "
          "roots; preprocessing values, signed roots, paths; total; roots in votes")
    for (mode, b, fan, digit), r in sorted(rows.items(), key=lambda x: (
            x[0][1], x[0][0] == "Bit", x[0][2], -x[0][3])):
        name = "multi-unit" if b else "fill-only" if mode == "Bit" else "residual"
        print(f"  {name}, {2**fan}-way, {digit}-bit digits: {r['rounds']}; {r['on']:.1f}, "
              f"{r['on_signed']:.1f}; {r['off']:,.1f}, {r['off_signed']:.1f}, "
              f"{r['paths']:.1f}; {r['total']:,.1f}; {r['votes']:,.1f}")
    print("Signed messages (roots of both phases and paths), 2-bit digits, 4-way")
    for name, key in (("unit, residual", ("Value", 0, 2, 2)),
                      ("multi-unit, residual", ("Value", 8, 2, 2)),
                      ("unit, fill-only", ("Bit", 0, 2, 2))):
        r = rows[key]
        print(f"  {name}: {r['on_signed'] + r['off_signed'] + r['paths']:.1f} kB")
    r, bit, block = rows["Value", 0, 2, 2], rows["Bit", 0, 2, 2], rows["Value", 8, 2, 2]
    print("Unit orders in the residual mode")
    print(f"  sent per validator, replies of {r['to_traders']:.0f} kB included: "
          f"{(r['total'] + r['to_traders']) / 1000:.2f} MB; received from traders "
          f"{r['from_traders'] / 1000:.2f} MB")
    print(f"  signatures of the clearing over its values: {r['on_signed'] / r['on']:.1f}; "
          f"fill-only over residual: {bit['total'] / r['total']:.1f}")
    print(f"  clearing written to the chain by {N} validators: "
          f"{N * (r['on'] + r['on_signed']) / 1000:.1f} MB, with roots in votes "
          f"{N * (r['on'] + r['on_vote']) / 1000:.2f} MB")
    print(f"  one signed root: 76 + {SIGNATURE:,} = {76 + SIGNATURE:,} bytes; rounds of "
          f"preprocessing over all settings: {min(x['off_rounds'] for x in rows.values())} "
          f"to {max(x['off_rounds'] for x in rows.values())}")
    print("Bytes per order, unit and multi-unit")
    for key, name in (("order", "masked order with header"), ("cell", "with reservation "
                      "and one-time signature"), ("request", "reservation request"),
                      ("receipts", "share of the receipt")):
        each = 1000 if key == "receipts" else 1
        print(f"  {name}: {r[key] / each:.0f}, {block[key] / each:.0f}")
    print(f"  trader sends {r['sends'] / 1000:.1f}, {block['sends'] / 1000:.1f} kB; "
          f"receives {r['gets'] / 1000:.1f}, {block['gets'] / 1000:.1f} kB, "
          f"{r['gets'] // N} bytes from each validator")
    chain = 1000 * (r["cell"] + r["request"]) + r["receipts"]
    print(f"  on the chain for 1,000 orders: {chain / 1e6:.2f} MB")
    quorum = N // 2 + 1
    fixed = 14 + quorum * (SIGNATURE + 2)
    print(f"  receipt: {quorum} signatures, {fixed / 1000:.1f} kB for each block and "
          f"{(r['receipts'] - fixed) // 1000} bytes for each request; at 100 requests in "
          f"a block {(fixed + 100 * 110) / 100 / 1000:.1f} kB each")
    print(f"  rounds at 1 to 3 s: {r['rounds']} to {3 * r['rounds']} s")


def owner_dealt():
    text = (HERE / "owner-dealt.out").read_text()
    print("\nThe variant in which each trader shares its order, unit orders")
    totals = []
    for block in re.split(r"\n(?=\w+ b=)", text.strip()):
        mode, b, fan = re.match(r"(\w+) b=(\d+) fan=(\d+)", block).groups()
        sums = [float(x) for x in re.findall(r"(?:values|roots\+sigs|deal paths) ([\d.]+) kB", block)]
        assert len(sums) == 5
        totals.append((sum(sums), mode, b, fan))
        if b == "0" and mode == "Value" and fan == "1":
            size = float(re.search(r"([\d.]+) MB sealed orders", block)[1])
            print(f"  an order on the chain: {size:.1f} kB")
    for total, mode, b, fan in totals:
        name = "multi-unit" if b != "0" else "fill-only" if mode == "Bit" else "residual"
        print(f"  {name}, {2**int(fan)}-way: {total:,.1f} kB per validator and batch")
    print(f"  least: {min(totals)[0]:.0f} kB")


if __name__ == "__main__":
    security()
    traffic()
    owner_dealt()
