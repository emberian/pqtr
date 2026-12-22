"""Independent generator for the equivocation test vector in tests/protocol.rs and the ticket
vector in tests/tickets.rs.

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
    tickets(master, member, slots)


def shake(data):
    return hashlib.shake_256(data).digest(64)


def below(node, depth, index):
    """The GGM node `depth` levels under `node`, `index`-th from the left."""
    v = node
    for d in range(depth):
        b = (index >> (depth - 1 - d)) & 1
        v = shake(b"pqtr/v2/ggm" + v)[32 * b: 32 * (b + 1)]
    return v


def cover(included, start, size, depth):
    inside = [j for j in included if start <= j < start + size]
    if not inside:
        return []
    if len(inside) == size:
        return [(depth, start // size)]
    half = size // 2
    return cover(included, start, half, depth + 1) + cover(included, start + half, half, depth + 1)


def multiproof(levels, included):
    known, out = set(included), []
    for lv in levels[:-1]:
        out += [lv[i ^ 1] for i in sorted(known) if (i ^ 1) not in known and (i ^ 1) < len(lv)]
        known = {i >> 1 for i in known}
    return out


def tickets(master, member, slots):
    """The same schedule with its middle tag ticketed, 8 tickets; tickets 2, 3 and 5 included."""
    bits, at, included = 3, 1, [2, 3, 5]
    enc, tag_path = slots[at]
    top = ggm_leaf(master, tag_path)
    seeds = [shake(b"pqtr/v2/ticket-seed" + below(top, bits, j) + struct.pack("<I", member) + enc
                   + bytes([bits]) + struct.pack("<I", j)) for j in range(1 << bits)]
    keys = [ML_KEM_768.key_derive(sd)[0] for sd in seeds]
    seed_levels = tree([keccak(b"pqtr/v2/ticket-seed-leaf", struct.pack("<I", j), sd) for j, sd in enumerate(seeds)])
    key_levels = tree([keccak(b"pqtr/v2/ticket-key-leaf", struct.pack("<I", j), keccak(k)) for j, k in enumerate(keys)])
    seeds_field = keccak(b"pqtr/v2/ticket-seeds", bytes([bits]), seed_levels[-1][0])
    keys_field = keccak(b"pqtr/v2/ticket-keys", bytes([bits]), key_levels[-1][0])

    plain = [(i, s, seed(master, member, s)) for i, s in enumerate(slots) if i != at]
    leaves = {i: leaf(member, s[0], keccak(sd), keccak(ML_KEM_768.key_derive(sd)[0])) for i, s, sd in plain}
    leaves[at] = leaf(member, enc, seeds_field, keys_field)
    levels = tree([leaves[i] for i in range(len(slots))])
    sib = path(levels, at)
    slot_path = struct.pack("<I", at) + bytes([len(sib)]) + b"".join(sib)
    head = struct.pack("<I", member)

    nodes = cover(included, 0, 1 << bits, 0)
    proof = multiproof(seed_levels, included)
    release = (head + enc + bytes([bits]) + struct.pack("<I", len(nodes))
               + b"".join(bytes([d]) + struct.pack("<I", i) + below(top, d, i) for d, i in nodes)
               + struct.pack("<I", len(proof)) + b"".join(proof) + keys_field + slot_path)

    j = 5
    name = bytes([0x80 | enc[0]]) + enc[1:] + bytes([bits]) + struct.pack("<I", j)
    opening = head + name + seeds[j] + keys_field + b"".join(path(seed_levels, j)) + slot_path
    published = head + name + keys[j] + seeds_field + b"".join(path(key_levels, j)) + slot_path
    print("ticketed root", levels[-1][0].hex())
    print("cover", nodes, "proof hashes", len(proof))
    print("ticket release bytes", len(release), "keccak", keccak(release).hex())
    print("ticket opening bytes", len(opening), "keccak", keccak(opening).hex())
    print("published ticket key bytes", len(published), "keccak", keccak(published).hex())


if __name__ == "__main__":
    main()
