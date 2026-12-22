#!/usr/bin/env python3
"""Arithmetic on sizes for REPORT.md section 3. No measurement here: the
formulas are those of the pqtr-sched wire contract, checked against the
sizes that examples/sizes.rs measures (out/sizes.txt). The one time used,
KEYGEN_S, is taken from a saved measurement of pqtr-sched.

Run: python3 -I scripts/costs.py > out/costs.txt
"""

WRAP = 1120            # ML-KEM-768 ciphertext 1088 + masked share 32
HEADER = 127 + 46      # one ticket-named roster
KEY = 32               # the post's key encapsulation: the threshold layer carries a key
BLOB = 131072
SLOT_S = 12
# Time per ticket key, from crates/pqtr-sched/research/out/ticket_sizes.out:
# "commit one ticketed tag: 74.4 ms per member (4096 key generations, two trees)".
KEYGEN_S = 74.4e-3 / 4096


def etx(n, wrap=WRAP):
    return HEADER + wrap * n + KEY


def cover(nodes, hashes, depth):
    return 91 + 37 * nodes + 32 * (hashes + depth)


def prefix_shape(k, bits):
    """Cover nodes and multiproof hashes for the tickets 0..k-1 of 2^bits."""
    nodes = bin(k).count("1")
    known, hashes = set(range(k)), 0
    for _ in range(bits):
        hashes += sum(1 for i in known if i ^ 1 not in known)
        known = {i >> 1 for i in known}
    return nodes, hashes


def kb(x):
    return f"{x / 1000:,.1f} kB" if x < 1e6 else f"{x / 1e6:,.2f} MB"


print("1. One encrypted transaction (threshold layer only, 32-byte payload)")
print("| N | t = ceil(2N/3) | to stall: N-t+1 | ML-KEM-768 wraps | in blobs | ML-KEM-512 wraps | compact wraps, static | compact wraps, two keys | C1 v2 IBE (n = 100 profile) |")
print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for n in (100, 128, 256, 512, 1024, 2000):
    t = -(-2 * n // 3)
    c768 = etx(n)
    c512 = etx(n, 768 + 32)
    static = 166 + 1280 + 64 * n
    two = 166 + 1280 + 128 * n
    print(f"| {n} | {t} | {n - t + 1} | {kb(c768)} | {c768 / BLOB:.2f} | {kb(c512)} | {kb(static)} | {kb(two)} | 74.4 kB |")

print()
print("2. Per slot, k seen tickets: bytes that every validator must receive")
print("| N | k | encrypted transactions | Mbit/s over a 12 s slot | cover releases, all N (prefix, d = 13) | pad or seed releases, all N (32 B each) | ticket keys of the N-t members that may stay silent |")
print("|---:|---:|---:|---:|---:|---:|---:|")
for n in (128, 256, 512):
    t = -(-2 * n // 3)
    for k in (16, 64, 256):
        e = k * etx(n)
        nodes, hashes = prefix_shape(k, 8)
        rel = n * cover(nodes, hashes, 13)
        pads = n * k * 32
        keys = (n - t) * k * 1184
        print(f"| {n} | {k} | {kb(e)} | {8 * e / SLOT_S / 1e6:.1f} | {kb(rel)} | {kb(pads)} | {kb(keys)} |")

print()
print("3. What a sender fetches before it can seal one ticket")
print("| N | slot keys with paths (1,271 + 32(bits + d), bits = 8, d = 13) | stamps, ML-DSA-65 signed | stamps, signature amortised over a batch (key 1,330 + 10 hashes) |")
print("|---:|---:|---:|---:|")
for n in (128, 256, 512):
    print(f"| {n} | {kb(n * (1271 + 32 * 21))} | {kb(n * (1330 + 96 + 3309))} | {kb(n * (1330 + 96 + 320))} |")

print()
print("4. What a member computes and publishes alone, per period of 8,192 slots")
print(f"| tickets per slot | ML-KEM key generations | at {KEYGEN_S * 1e6:.1f} us each (both trees) | one slot's table | registry record | key table if materialised |")
print("|---:|---:|---:|---:|---:|---:|")
for bits in (6, 8, 10):
    gens = 8192 * 2 ** bits
    print(f"| {2 ** bits} | {gens:,} | {gens * KEYGEN_S:,.0f} s | {2 ** bits * KEYGEN_S * 1e3:.1f} ms | 56 B | {gens * 1184 / 1e9:,.2f} GB |")

# ---------------------------------------------------------------------------
# Private key delivery, public symmetric wraps (src/private.rs). The formulas
# are the encodings of that module, checked against examples/private.rs
# (out/private.txt).

P_HEAD = 13 + 32 + 2 + 2 + 32   # magic, label, t, n, root
BODY = 48                       # body overhead
OTS = 608                       # the ticket key's one-time signature
SIG = 3309                      # ML-DSA-65
CELL = 686                      # what a pqtr-sched cell adds to its ciphertext
WARRANT = 32 + 4 + P_HEAD + 32 + OTS
STIBE = {128: 9600, 256: 17800, 2048: 132500}   # construction S, silent-tibe REPORT section 0


def depth(n):
    return (n - 1).bit_length()


def p_public(n):
    return P_HEAD + 32 * n + BODY + KEY


def p_etx(n):
    return 32 + 4 + OTS + p_public(n)


def p_delivery(n, warrant=True):
    return (WARRANT if warrant else 0) + 4 + 1088 + 32 + 32 * depth(n)


def p_state(n):
    return 64 + 32 * depth(n)


def p_holding(k):
    return 4 + 32 + -(-k // 8) + SIG


def p_response(k):
    return 4 + 32 + 4 + -(-k // 8) + 32 * k + SIG


print()
print("5. Private delivery: one encrypted transaction")
print("| N | t | public ciphertext | against 1,120 B per member | delivery, one member | sender upstream, N deliveries | the same without the signed header | member state per ticket | proved key (key and path) |")
print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for n in (128, 256, 512, 2048):
    t = -(-2 * n // 3)
    print(f"| {n} | {t} | {kb(p_public(n))} | {etx(n) / p_public(n):.1f}x | {p_delivery(n):,} B | {kb(n * p_delivery(n))} | {kb(n * p_delivery(n, False))} | {p_state(n)} B | {32 + 32 * depth(n)} B |")

print()
print("6. Private delivery: per slot, k seen tickets, every member answers")
print("| N | k | gossip: encrypted transactions | gossip: N signed holdings | gossip: N signed responses | gossip, total | of it ML-DSA signatures | original (b): cells and N covers | ratio | point to point, all senders together | one member receives point to point | one member's state | keys in the block |")
print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for n in (128, 256, 512, 2048):
    for k in (16, 64, 256):
        e = k * p_etx(n)
        h = n * p_holding(k)
        r = n * p_response(k)
        total = e + h + r
        nodes, hashes = prefix_shape(k, 8)
        b = k * (etx(n) + CELL) + n * cover(nodes, hashes, 13)
        print(f"| {n} | {k} | {kb(e)} | {kb(h)} | {kb(r)} | {kb(total)} | {kb(2 * n * SIG)} | {kb(b)} | {b / total:.1f}x | {kb(k * n * p_delivery(n))} | {kb(k * p_delivery(n))} | {kb(k * p_state(n))} | {kb(32 * k)} |")

print()
print("7. Where the per-member check value lives: per slot at k = 64, all N answer, without the two signatures per member")
print("| N | root in the header, paths only on demand (built) | root in the header, a path with every key | a 16 B check value per member in the ciphertext | a 32 B hash per member in the ciphertext |")
print("|---:|---:|---:|---:|---:|")
for n in (128, 256, 512, 2048):
    k = 64
    base = k * (32 + 4 + OTS + P_HEAD + BODY + KEY)
    built = base + k * 32 * n + n * k * 32
    paths = base + k * 32 * n + n * k * (32 + 32 * depth(n))
    tag16 = base - 32 * k + k * 48 * n + n * k * 32
    tag32 = base - 32 * k + k * 64 * n + n * k * 32
    print(f"| {n} | {kb(built)} | {kb(paths)} | {kb(tag16)} | {kb(tag32)} |")

print()
print("8. One encrypted transaction, threshold layer, across constructions")
print("| N | (b) slot keys, public ML-KEM wraps | private delivery | construction S (silent-tibe) | C1 v2 (n = 100 profile) |")
print("|---:|---:|---:|---:|---:|")
for n in (128, 256, 512, 2048):
    s_ct = kb(STIBE[n]) if n in STIBE else "-"
    print(f"| {n} | {kb(etx(n))} | {kb(p_public(n))} | {s_ct} | 74.4 kB |")
