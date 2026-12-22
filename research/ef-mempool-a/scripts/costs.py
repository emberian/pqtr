#!/usr/bin/env python3
"""Arithmetic on sizes for REPORT.md section 3. No measurement here: the
formulas are those of the pqtr-sched wire contract, checked against the
sizes that examples/sizes.rs measures (out/sizes.txt).

Run: python3 -I scripts/costs.py > out/costs.txt
"""

WRAP = 1120            # ML-KEM-768 ciphertext 1088 + masked share 32
HEADER = 127 + 46      # one ticket-named roster
KEY = 32               # the post's key encapsulation: the threshold layer carries a key
BLOB = 131072
SLOT_S = 12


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
print("| tickets per slot | ML-KEM key generations | at 40 us each | registry record | key table if materialised |")
print("|---:|---:|---:|---:|---:|")
for bits in (6, 8, 10):
    gens = 8192 * 2 ** bits
    print(f"| {2 ** bits} | {gens:,} | {gens * 40e-6:,.0f} s | 56 B | {gens * 1184 / 1e9:,.2f} GB |")
