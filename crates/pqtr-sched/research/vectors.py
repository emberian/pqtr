"""Independent generator for the equivocation test vector in tests/protocol.rs.

Uses hashlib SHAKE256 (including the GGM seed tree), PyCryptodome original Keccak-256 and kyber-py ML-KEM
key derivation, none of which share code with the Rust implementation.

Run: uv run --with pycryptodome --with kyber-py python3 -I vectors.py
"""

import hashlib
import struct

from Crypto.Hash import keccak as _keccak
from kyber_py.ml_kem import ML_KEM_768


def keccak(*parts):
    h = _keccak.new(digest_bits=256)
    for p in parts:
        h.update(p)
    return h.digest()


KIND_OWN_CHAIN = 0


def tag(chain, epoch, lane, outcome, kind=KIND_OWN_CHAIN):
    """(encoding, GGM path) of a tag."""
    enc = bytes([kind]) + b"pqtr/v1/slot" + struct.pack("<QQQI", chain, epoch, lane, outcome)
    path = struct.pack(">QQ", chain, epoch) + bytes([kind]) + struct.pack(">QI", lane, outcome)
    return enc, path


def ggm_leaf(master, path):
    v = master
    for byte in path:
        for i in range(8):
            b = (byte >> (7 - i)) & 1
            v = hashlib.shake_256(b"pqtr/v2/ggm" + v).digest(64)[32 * b: 32 * (b + 1)]
    return v


def seed(master, member, t):
    enc, path = t
    return hashlib.shake_256(b"pqtr/v2/seed" + ggm_leaf(master, path) + struct.pack("<I", member) + enc).digest(64)


def leaf(member, s, seed_hash, key_hash):
    return keccak(b"pqtr/v2/slot-leaf", struct.pack("<I", member), s, seed_hash, key_hash)


def node(a, b):
    return keccak(b"pqtr/v1/node", a, b)


def tree(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        lv = levels[-1]
        levels.append([node(lv[i], lv[i + 1] if i + 1 < len(lv) else lv[i]) for i in range(0, len(lv), 2)])
    return levels


def path(levels, index):
    sib, i = [], index
    for lv in levels[:-1]:
        sib.append(lv[i ^ 1] if (i ^ 1) < len(lv) else lv[i])
        i >>= 1
    return sib


def main():
    master, member = bytes([0x31]) * 32, 10
    # Canonical order: (round, outcome) ascending.
    slots = [tag(42, 7, 100, 0), tag(42, 7, 100, 1), tag(42, 7, 101, 1)]
    seeds = [seed(master, member, s) for s in slots]
    keys = [ML_KEM_768.key_derive(sd)[0] for sd in seeds]
    assert all(len(k) == 1184 for k in keys)
    leaves = [leaf(member, s[0], keccak(sd), keccak(k)) for s, sd, k in zip(slots, seeds, keys)]
    levels = tree(leaves)
    root = levels[-1][0]

    def release(i):
        sib = path(levels, i)
        return (struct.pack("<I", member) + slots[i][0] + seeds[i] + keccak(keys[i])
                + struct.pack("<I", i) + bytes([len(sib)]) + b"".join(sib))

    wire = release(0) + release(1)
    print("root", root.hex())
    print("equivocation bytes", len(wire))
    print("keccak(equivocation)", keccak(wire).hex())


if __name__ == "__main__":
    main()
