"""Tables and derived figures of "Slot Keys That 2f Validators Cannot Read" from the saved measurements.

    python3 -I tables.py > tables.out

It measures nothing: it reads the outputs of the measurement tests beside it (measure-*.out) and prints
the sums and differences that the paper's tables hold.
"""
import re
from math import comb, log2
from pathlib import Path

HERE = Path(__file__).resolve().parent


def wall(text, start):
    """Wall seconds of the line that begins with `start`."""
    m = re.search(r"^\s*" + re.escape(start) + r".*?([\d.]+) s wall", text, re.M)
    assert m, start
    return float(m[1])


def seat(name):
    return (HERE / name).read_text()


print("1. One validator's work per key by part, seconds of wall time (measure-seat-n*.out)")
PARTS = [("sample, share, commit, post (phases 1, 2)", ["phase 1:", "phase 2:"]),
         ("checks of the posts of phases 2, 5, 6", ["verdict on phase 2", "verdict on phase 5", "verdict on phase 6"]),
         ("check n share vectors (phase 3)", ["phase 3:"]),
         ("signed sums, commitments (phase 5)", ["phase 5:"]),
         ("own phase-6 post", ["phase 6:"]),
         ("check n dealers at its point (phase 7)", ["phase 7:"]),
         ("matrix, signs, key shares, erasure", ["verdict on phase 4", "verdict on phase 8", "at the verdict"])]
ns = (100, 1000, 2000)
texts = {n: seat(f"measure-seat-n{n}.out") for n in ns}
for label, lines in PARTS:
    print(f"   {label:<45}" + "".join(f"{sum(wall(texts[n], l) for l in lines):>8.3f}" for n in ns))
print(f"   {'in all':<45}" + "".join(f"{wall(texts[n], 'in all:'):>8.3f}" for n in ns))
print(f"   {'of which degree-test functionals':<45}" + "".join(f"{wall(texts[n], 'verdict on phase 2'):>8.3f}" for n in ns))
for n in ns:
    t = texts[n]
    board = float(re.search(r"reads from the board\s+([\d.]+) kB", t)[1])
    private = int(re.search(r"\((\d+) B to each seat\)", t)[1])
    print(f"   n = {n}: reads {board / 1000:.2f} MB from the board; private share vector {private:,} B; "
          f"private traffic of the network per key {n * n * private / 1e9:.1f} GB; "
          f"signed sum {re.search(r'signed sum ([\d.]+)%', t)[1]}% of what is accepted")

print("\n2. One iteration provided for (measure-seat-one-pass-n*.out)")
for n in (100, 1000):
    one = seat(f"measure-seat-one-pass-n{n}.out")
    short = int(re.search(r"\((\d+) B to each seat\)", texts[n])[1]) - int(re.search(r"\((\d+) B to each seat\)", one)[1])
    print(f"   n = {n}: work {wall(one, 'in all:'):.3f} s; private share vector {short} B shorter (256 coordinates of 20 bits = {256 * 20 // 8} B)")

print("\n3. A second iteration after one excluded dealer (measure-seat-named-n*.out)")
for name in ("measure-seat-named-n1000.out", "measure-seat-named-n2000.out", "measure-seat-named-n2000-repeat.out"):
    t = seat(name)
    added = wall(t, "in all:") - wall(t, "first pass, in all:")
    hint, row, more = re.search(r"second pass: posts (\d+) B \(hint\) and (\d+) B .*reads ([\d.]+) kB more", t).groups()
    print(f"   {name}: adds {added:.3f} s, of which the check of n second projections at its point "
          f"{wall(t, 'second pass: check n hints'):.3f} s; posts {int(hint):,} B and {int(row):,} B; reads {float(more) / 1000:.1f} MB more")

print("\n4. The per-round layer (measure-layer-n*.out), bytes")
layer = {}
for n in (100, 2000):
    t = seat(f"measure-layer-n{n}.out")
    first = t[t.index("layer with 1 slot share"):t.index("layer with 2 slot share")]
    seed, corr, tags, part = map(int, re.search(r"seed and path (\d+) B, corrections (\d+) B, tags (\d+) B: round-key part (\d+) B", first).groups())
    vote = int(re.search(r"the precommit is (\d+) B", first)[1])
    bare, rel = map(int, re.search(r"bare precommit: (\d+) B; release after decision: (\d+) B", t).groups())
    grants = re.search(r"pad grants per validator per epoch: ([\d.]+) MB", t)[1]
    layer[n] = (seed, corr, tags, part, vote, bare, rel)
    print(f"   n = {n}: seed and path {seed}, corrections {corr:,}, tags {tags:,}, round-key part {part:,}; precommit with layer {vote:,}; "
          f"bare {bare:,}; bare and a signed release {bare + rel + 3309:,}, {bare + rel + 3309 - vote:,} more; ratio to bare {vote / bare:.1f}; pad grants {grants} MB per epoch")
seed, corr, tags, part, vote, bare, rel = layer[100]
fixed = vote - part


def with_layer(n):
    f = (n - 1) // 3
    return fixed + seed + 52 * (n - 2 * f - 1) + 8 + 8 * n + 8


assert with_layer(100) == vote and with_layer(2000) == layer[2000][4]
cross = next(n for n in range(4, 3000) if with_layer(n) > bare + rel + 3309)
print(f"   a precommit with its layer is the larger from n = {cross} (corrections 52 B per validator past 2f + 1, tags 8 B per validator)")

print("\n5. Constants")
src = (HERE.parent / "src/params.rs").read_text()
var = int(re.search(r"variance (\d+)", src)[1])
print(f"   projection mask: variance {var}, standard deviation {var ** 0.5:.2f}")
tail = lambda k: sum(comb(256, i) for i in range(k + 1)) / 2 ** 256
a2 = max(k for k in range(1, 128) if tail(k - 1) <= 2 ** -128)
print(f"   256 rows: Pr[Bin(256, 1/2) < {a2}] = 2^{log2(tail(a2 - 1)):.1f}, Pr[Bin(256, 1/2) < {a2 + 1}] = 2^{log2(tail(a2)):.1f}; "
      f"a bound of the form ||Ax||^2 > (alpha^2 / 4m) ||x||^2 holds at 2^-128 with alpha^2 = {a2}: {a2 / 4} / m")
