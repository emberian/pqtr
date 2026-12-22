"""Arithmetic behind "Threshold Release Without a Ceremony". It measures nothing.

    python3 -I paper_numbers.py > out/paper_numbers.out

Lengths are read from the sources of this crate where they are constants there; the two
ML-KEM-768 lengths and the two ML-DSA-65 lengths are those of FIPS 203 and FIPS 204. Measured
values are read from the saved outputs in out/.
"""
import re
from math import comb, log2
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"
OUT = HERE / "out"


def const(file, struct):
    """`pub const LEN` inside `impl <struct>`, with the names it is made of resolved."""
    text = (SRC / file).read_text()
    body = text[text.index(f"impl {struct}"):]
    expr = re.search(r"pub const LEN: usize = ([^;]+);", body)[1]
    known = {"Slot::LEN": 40, "Tag::LEN": 41, "Ticket::LEN": 46, "Reservation::LEN": 78}
    for name, value in known.items():
        expr = expr.replace(name, str(value))
    assert re.fullmatch(r"[\d +]+", expr), expr
    return sum(int(x) for x in expr.split("+"))


def kb(x):
    return f"{x / 1000:,.1f} kB" if x < 1e6 else (f"{x / 1e6:,.2f} MB" if x < 1e9 else f"{x / 1e9:,.2f} GB")


EK, CT, SHARE = 1184, 1088, 32          # FIPS 203, ML-KEM-768; a share of 16 elements of GF(2^16)
SIG, VK = 3309, 1952                    # FIPS 204, ML-DSA-65
assert (const("tag.rs", "Tag"), const("tickets.rs", "Ticket"), const("reservation.rs", "Reservation")) == (41, 46, 78)
GRANT = const("reservation.rs", "Grant")
WRAP = CT + SHARE

print("1. Ciphertext of one committee with a 32-byte plaintext")
print(f"   encrypted share: {CT:,} + {SHARE} = {WRAP:,} bytes; ciphertext 168 + {WRAP:,} n + 32")
for n in (128, 256, 2000, 10 ** 6):
    print(f"   n = {n:>9,}: {200 + WRAP * n:>13,} B = {kb(200 + WRAP * n)}")
example = int(re.search(r"(\d+) B beside the plaintext", (OUT / "worked_example.out").read_text())[1])
print(f"   two rosters, 7 members: measured {example:,} B (worked_example.out)")
print(f"   public keys of 10,000 tags: {kb(10_000 * EK)}; of 4,096 tickets: {kb(4096 * EK)}")
print(f"   shared randomness, not used: 1,126 + 128 n + 32 = {kb(1126 + 128 * 2000 + 32)} at n = 2,000 against {kb(168 + WRAP * 2000)}")

print("\n2. Against two ciphertexts that do not grow with the committee (sizes as their papers report them)")
for name, size in (("sampled committee, 500 entries of 860 bytes", 500 * 860), ("lattice threshold IBE of the companion paper", 74_400)):
    last = max(n for n in range(1, 1000) if 168 + WRAP * n <= size)
    print(f"   {name}: {kb(size)}; public encrypted shares are no larger up to n = {last}, larger from n = {last + 1}")

print("\n3. Tickets")
print(f"   a submission signed with ML-DSA-65 would add {78} + {VK} + {SIG} = {78 + VK + SIG:,} bytes")
print(f"   grant certificate: 14 + {GRANT} R + {2 + SIG:,} a bytes; a = 51: {kb(14 + (2 + SIG) * 51)} and {GRANT} bytes per reservation")
sizes = (OUT / "ticket_sizes.out").read_text()
rnd = float(re.search(r"random 1024 of 4,096 .*bytes\s+\d+ /\s+(\d+) /", sizes)[1])
pre = float(re.search(r"prefix of 1,024 .*bytes\s+\d+ /\s+(\d+) /", sizes)[1])
hole = float(re.search(r"prefix, 1 holes .*bytes\s+\d+ /\s+(\d+) /", sizes)[1])
print(f"   1,024 random tickets against a prefix: {rnd:,.0f} / {pre:,.0f} B = {rnd / pre:.0f} times; over 100 members {kb(100 * rnd)}")
print(f"   one omitted order adds {hole - pre:,.0f} B to a member's release")
check = float(re.search(r"check a cell: ([\d.]+) ms", sizes)[1])
print(f"   checking 1,024 submissions: 1,024 x {check} ms = {1024 * check / 1000:.1f} s of one core")
band = (OUT / "ticket_bandwidth.out").read_text()
row = int(re.search(r"row, 67 of 100: fetch (\d+) B", band)[1])
print(f"   keys of one ticket from 100 members: by paths {kb(int(re.search(r'fetch by member paths: (\d+) B', band)[1]))}, by a row {kb(row)}, of which keys {kb(100 * EK)}")

print("\n4. Two block hashes that select the same key at t - f honest members (hashed slot keys, L keys per slot)")
for n, t, f, L in ((128, 86, 42, 32), (512, 342, 170, 8)):
    honest, need = n - f, t - f
    p = sum(comb(honest, k) * (1 / L) ** k * (1 - 1 / L) ** (honest - k) for k in range(need, honest + 1))
    print(f"   n = {n}, t = {t}, f = {f}, L = {L}: at least {need} of {honest} positions, probability 2^{log2(p):.1f}; after 2^80 pairs 2^{log2(p) + 80:.1f}")

print("\n5. The benchmark's medians in milliseconds (out/schedule-bench.out)")
bench = (OUT / "schedule-bench.out").read_text()
unit = {"ns": 1e-6, "µs": 1e-3, "us": 1e-3, "ms": 1.0, "s": 1000.0}
for name, lo, mid, u in re.findall(r"^(\S+)\s*\n?\s*time:\s+\[([\d.]+) \S+ ([\d.]+) (\S+) [\d.]+ \S+\]", bench, re.M):
    ms = float(mid) * unit[u]
    print(f"   {name:<45} {ms:.2f} ms" if ms < 10 else f"   {name:<45} {ms:.1f} ms")
