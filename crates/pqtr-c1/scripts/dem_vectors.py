#!/usr/bin/env python3
"""Fixed vectors for `src/dem.rs` from Python's own SHAKE256 (hashlib), written from the
description in docs/c1/v2/usable.md section 1.4.1 and not from the Rust code: each input absorbed
as its length (u64, little-endian) and its bytes, the label first.

    python3 -I crates/pqtr-c1/scripts/dem_vectors.py

prints the sealed bodies that `c1u_dem_vectors` compares with."""
import hashlib
import struct


def shake(parts, n):
    h = hashlib.shake_256()
    for p in parts:
        h.update(struct.pack('<Q', len(p)))
        h.update(p)
    return h.digest(n)


def seal(key, ctx, m):
    kc = shake([b"c1u/dem-kc", key], 32)
    pad = shake([b"c1u/dem-pad", key, ctx], len(m))
    c = bytes(a ^ b for a, b in zip(m, pad))
    return kc + c + shake([b"c1u/dem-tag", key, ctx, c], 32)


CASES = [
    (bytes(32), b"", b""),
    (bytes(range(32)), b"ctx", b"hello"),
    (bytes([0xA5] * 32), b"c1a/envelope", bytes(i % 251 for i in range(300))),
]

if __name__ == "__main__":
    for key, ctx, m in CASES:
        print(seal(key, ctx, m).hex())
