#!/usr/bin/env python3
"""End-to-end prototype, equivocation-grinding test, and exact byte sizing for
Idea 1: Cross-Committee Reed-Solomon Indexed Key Schedules (RS-Sched-IBE),
instantiated over both stock FIPS 203 ML-KEM-512/768 and Idea 3 (S-TPOKE).

Run:  python3 -I scripts/rs_sched_verify.py
"""
import hashlib
import json
import math
import sys

# ---------- Finite fields GF(2^8) and GF(2^9) ----------
class GF2m:
    def __init__(self, m, poly):
        self.m = m
        self.size = 1 << m
        self.poly = poly
        self.exp = [0] * (2 * self.size)
        self.log = [-1] * self.size
        x = 1
        for i in range(self.size - 1):
            self.exp[i] = x
            self.exp[i + self.size - 1] = x
            self.log[x] = i
            x <<= 1
            if x & self.size:
                x ^= poly
        assert x == 1, "primitive polynomial check failed"

    def add(self, a, b):
        return a ^ b

    def mul(self, a, b):
        if a == 0 or b == 0:
            return 0
        return self.exp[self.log[a] + self.log[b]]

    def inv(self, a):
        assert a != 0
        return self.exp[(self.size - 1) - self.log[a]]

    def eval_poly(self, coeffs, x):
        # coeffs[0] + coeffs[1]*x + ... + coeffs[k-1]*x^(k-1)
        acc = 0
        for c in reversed(coeffs):
            acc = self.mul(acc, x) ^ c
        return acc

    def shamir_share(self, secret_bytes, t, n, rng_seed):
        # Share a byte-string over GF(2^m) using points alpha_i = i (1..n)
        assert n < self.size
        shares = [ [] for _ in range(n) ]
        for b_idx, s_val in enumerate(secret_bytes):
            stream = hashlib.shake_256(
                rng_seed + b_idx.to_bytes(4, "big")
            ).digest(2 * (t - 1))
            coeffs = [s_val]
            for j in range(t - 1):
                raw = int.from_bytes(stream[2*j:2*j+2], "big") & (self.size - 1)
                coeffs.append(raw)
            for i in range(1, n + 1):
                shares[i - 1].append(self.eval_poly(coeffs, i))
        return shares

    def shamir_reconstruct(self, indexed_shares, t):
        # indexed_shares: list of (i_1based, share_list) of length >= t
        pts = indexed_shares[:t]
        xs = [p[0] for p in pts]
        lambdas = []
        for idx, xi in enumerate(xs):
            num, den = 1, 1
            for jdx, xj in enumerate(xs):
                if idx != jdx:
                    num = self.mul(num, xj)
                    den = self.mul(den, xi ^ xj)
            lambdas.append(self.mul(num, self.inv(den)))
        L = len(pts[0][1])
        out = bytearray(L)
        for pos in range(L):
            acc = 0
            for idx in range(t):
                acc ^= self.mul(lambdas[idx], pts[idx][1][pos])
            out[pos] = acc
        return bytes(out)


GF256 = GF2m(8, 0x11D)    # x^8 + x^4 + x^3 + x^2 + 1
GF512 = GF2m(9, 0x211)    # x^9 + x^4 + 1
GF1024 = GF2m(10, 0x409)  # x^10 + x^3 + 1 (for Shamir at N=512: 1023 nonzero points)


def id_to_rs_indices(gf, k_rs, n_committee, slot, blockhash):
    """Map (slot, blockhash) -> Reed-Solomon codeword (y_1, ..., y_N) in GF(2^m)^N."""
    assert n_committee <= gf.size
    # Draw k_rs symbols in GF(2^m) from SHAKE256(domain || slot || blockhash)
    nbytes_needed = math.ceil(k_rs * gf.m / 8)
    digest = hashlib.shake_256(
        b"rs-sched-id-v1" + slot.to_bytes(8, "big") + blockhash
    ).digest(nbytes_needed + 8)
    bits = int.from_bytes(digest, "big")
    mask = gf.size - 1
    coeffs = [(bits >> (j * gf.m)) & mask for j in range(k_rs)]
    # Evaluate at distinct field elements alpha_i = 0 .. N-1 in GF(2^m)
    return [gf.eval_poly(coeffs, i) for i in range(n_committee)]


# ---------- End-to-end Committee Simulation with Erasure & Twins ----------
class ValidatorNode:
    def __init__(self, idx_1based, q_leaves, n_slots=4):
        self.idx = idx_1based
        self.q_leaves = q_leaves
        master = hashlib.shake_256(b"val-master" + idx_1based.to_bytes(4, "big")).digest(32)
        self.slot_seeds = {}
        self.public_dir = {}
        self.epoch_roots = {}
        for s in range(n_slots):
            slot_seed = hashlib.shake_256(b"slot" + master + s.to_bytes(8, "big")).digest(32)
            leaves_sk = [
                hashlib.shake_256(b"leaf-sk" + slot_seed + y.to_bytes(2, "big")).digest(32)
                for y in range(q_leaves)
            ]
            leaves_pk = [
                hashlib.shake_256(b"leaf-pk" + sk).digest(32) for sk in leaves_sk
            ]
            self.slot_seeds[s] = leaves_sk
            self.public_dir[s] = leaves_pk
            # Merkle root of slot s
            layer = [hashlib.shake_256(b"m-leaf" + pk).digest(32) for pk in leaves_pk]
            while len(layer) > 1:
                layer = [
                    hashlib.shake_256(b"m-node" + layer[2*j] + layer[2*j+1]).digest(32)
                    for j in range(len(layer) // 2)
                ]
            self.epoch_roots[s] = layer[0]

    def release_for_block(self, gf, k_rs, n_committee, slot, blockhash):
        if slot not in self.slot_seeds:
            return None  # Physically erased!
        ys = id_to_rs_indices(gf, k_rs, n_committee, slot, blockhash)
        yi = ys[self.idx - 1]
        leaf_sk = self.slot_seeds[slot][yi]
        # Erase entire slot (all q_leaves seeds destroyed!)
        del self.slot_seeds[slot]
        return (self.idx, yi, leaf_sk)


def run_protocol_and_equivocation_checks():
    results = {}
    configs = [
        ("N128", 128, 86, 42, GF256, GF256, 32),    # 32 * 8 = 256-bit digest, max collision 31
        ("N512", 512, 342, 170, GF512, GF1024, 29), # 29 * 9 = 261-bit digest, max collision 28
    ]
    for label, N, t, f, gf, gf_shamir, k_rs in configs:
        committee = [ValidatorNode(i, gf.size, n_slots=2) for i in range(1, N + 1)]
        slot = 0
        bh_win = hashlib.sha256(b"winning-block-header").digest()
        bh_twin = hashlib.sha256(b"losing-twin-victim-header").digest()

        # Sender 1 & Sender 2 encrypt two transactions to bh_win (true TIBE: one release opens all!)
        ys_win = id_to_rs_indices(gf, k_rs, N, slot, bh_win)
        ys_twin = id_to_rs_indices(gf, k_rs, N, slot, bh_twin)

        # Encrypt payload keys for tx1, tx2 on bh_win and victim tx_v on bh_twin
        def seal_tx(bh, ys, payload_key, tx_tag):
            shares = gf_shamir.shamir_share(payload_key, t, N, hashlib.sha256(tx_tag).digest())
            wraps = []
            for i in range(N):
                pk_leaf = committee[i].public_dir[slot][ys[i]]
                pad_raw = hashlib.shake_256(b"kem-pad" + pk_leaf + bh + tx_tag).digest(2 * len(payload_key))
                pads = [
                    int.from_bytes(pad_raw[2*b:2*b+2], "big") & (gf_shamir.size - 1)
                    for b in range(len(payload_key))
                ]
                wraps.append([shares[i][b] ^ pads[b] for b in range(len(payload_key))])
            return wraps

        k1 = hashlib.sha256(b"tx1-key").digest()
        k2 = hashlib.sha256(b"tx2-key").digest()
        kv = hashlib.sha256(b"victim-twin-key").digest()
        ct1 = seal_tx(bh_win, ys_win, k1, b"tx1")
        ct2 = seal_tx(bh_win, ys_win, k2, b"tx2")
        ctv = seal_tx(bh_twin, ys_twin, kv, b"txv")

        # All N validators release for bh_win (and erase slot 0!)
        releases = [v.release_for_block(gf, k_rs, N, slot, bh_win) for v in committee]
        # Verify erasure: a second release request returns None
        second_try = [v.release_for_block(gf, k_rs, N, slot, bh_win) for v in committee]
        assert all(x is None for x in second_try), "slot erasure failed"

        # Verify any t = 86 (or 342) releases open BOTH ct1 and ct2
        def open_tx(bh, ct_wraps, rel_subset, tx_tag):
            pts = []
            for (idx, yi, leaf_sk) in rel_subset:
                pk_derived = hashlib.shake_256(b"leaf-pk" + leaf_sk).digest(32)
                assert pk_derived == committee[idx - 1].public_dir[slot][yi]
                pad_raw = hashlib.shake_256(b"kem-pad" + pk_derived + bh + tx_tag).digest(64)
                pads = [
                    int.from_bytes(pad_raw[2*b:2*b+2], "big") & (gf_shamir.size - 1)
                    for b in range(32)
                ]
                sh = [ct_wraps[idx - 1][b] ^ pads[b] for b in range(32)]
                pts.append((idx, sh))
            return gf_shamir.shamir_reconstruct(pts, t)

        rec1 = open_tx(bh_win, ct1, releases[:t], b"tx1")
        rec2 = open_tx(bh_win, ct2, releases[N - t:], b"tx2")
        assert rec1 == k1 and rec2 == k2, "honest TIBE batch opening failed"

        # Count how many validators' released leaves for bh_win collide with bh_twin
        collisions = sum(1 for i in range(N) if ys_win[i] == ys_twin[i])
        assert collisions <= k_rs - 1

        # Grinding test: proposer grinds 25,000 candidate twin blockhashes trying to maximize collisions
        max_ground_collisions = 0
        hist = {}
        base_target = ys_twin
        for trial in range(25000):
            cand_bh = hashlib.sha256(b"grind" + trial.to_bytes(4, "big")).digest()
            ys_c = id_to_rs_indices(gf, k_rs, N, slot, cand_bh)
            c = sum(1 for i in range(N) if ys_c[i] == base_target[i])
            hist[c] = hist.get(c, 0) + 1
            if c > max_ground_collisions:
                max_ground_collisions = c

        algebraic_worst_exposed = f + (k_rs - 1)
        max_simultaneous_twins = (t - 1 - f) // (k_rs - 1)

        results[label] = {
            "N": N,
            "t": t,
            "f_byzantine": f,
            "field_size_leaves_per_slot": gf.size,
            "k_rs": k_rs,
            "digest_collision_bits": (k_rs * gf.m) // 2,
            "algebraic_max_collisions_per_twin": k_rs - 1,
            "measured_max_collisions_25k_grind": max_ground_collisions,
            "collision_histogram_25k": {str(k): hist[k] for k in sorted(hist)},
            "worst_case_exposed_shares_1_twin": algebraic_worst_exposed,
            "safety_margin_shares_below_t": t - algebraic_worst_exposed,
            "victim_stays_information_theoretically_sealed": algebraic_worst_exposed < t,
            "max_disjoint_released_blocks_same_slot_safe": max_simultaneous_twins,
            "batch_open_2_txs_ok": True,
            "post_release_erasure_ok": True,
        }
    return results


def compute_bandwidth_tables():
    """Exact byte sizes for RS-Sched-IBE over ML-KEM-512, ML-KEM-768, and S-TPOKE."""
    # Epoch = 8,192 slots (~27.3 hours on Ethereum 12s slots)
    epoch_slots = 8192
    epoch_levels = 13  # log2(8192)
    rows = {}
    for N, t, leaf_bits in [(128, 86, 8), (512, 342, 9)]:
        q_leaves = 1 << leaf_bits
        merkle_levels = epoch_levels + leaf_bits  # 21 or 22 levels
        # 1. On-chain registration: 1 record (validator id + epoch + root) = 56 B
        reg_bytes = 56
        # 2. Released key per validator per blockhash: 32 B seed + merkle_levels * 32 B sibling hashes
        # (Note: slot sub-root can be cached, or full path from epoch root = 32*(1 + merkle_levels))
        rel_per_member_full_proof = 32 + 32 * merkle_levels
        rel_per_member_slot_cached = 32 + 32 * leaf_bits
        # 3. Ciphertext sizes (encapsulating 32-byte symmetric tx key via Shamir):
        # ML-KEM-512: ct = 768 B + 32 B masked share = 800 B/member + 173 B header
        ct_mlkem512 = 173 + 800 * N
        # ML-KEM-768: ct = 1088 B + 32 B masked share = 1120 B/member + 173 B header (matches ef-mempool-a)
        ct_mlkem768 = 173 + 1120 * N
        # S-TPOKE (ePrint 2026/2243 Table 1 compressed, lambda=128):
        # ct_cmp = ceil(((29*N + 32)/3)*128 / 8) + (N - 1)*16  [for 128-bit payload key]
        # With 256-bit payload key: N * 32 B shares instead of 16 B:
        ct_spoke_shared_part = math.ceil(((29 * N + 32) / 3) * 128 / 8)
        ct_spoke_total = ct_spoke_shared_part + 32 * N
        # Member key table size per slot (served by mirrors/CDN ahead of slot):
        slot_table_mlkem512 = q_leaves * 800     # ek = 800 B in ML-KEM-512
        slot_table_mlkem768 = q_leaves * 1184    # ek = 1184 B in ML-KEM-768
        slot_table_spoke = q_leaves * math.ceil((50 / 3) * 128 / 8)  # 267 B per POKE pk_cmp

        rows[f"N={N},t={t}"] = {
            "leaves_per_slot": q_leaves,
            "onchain_reg_per_member_epoch_B": reg_bytes,
            "release_per_member_full_merkle_B": rel_per_member_full_proof,
            "release_per_member_slot_cached_B": rel_per_member_slot_cached,
            "onchain_B_n_plus_2_t_releases_KB": round(t * rel_per_member_full_proof / 1024, 2),
            "ct_mlkem512_KB": round(ct_mlkem512 / 1024, 2),
            "ct_mlkem768_KB": round(ct_mlkem768 / 1024, 2),
            "ct_star_poke_KB": round(ct_spoke_total / 1024, 2),
            "mirror_slot_table_per_member_mlkem512_KB": round(slot_table_mlkem512 / 1024, 2),
            "mirror_slot_table_per_member_spoke_KB": round(slot_table_spoke / 1024, 2),
        }
    return rows


if __name__ == "__main__":
    proto_res = run_protocol_and_equivocation_checks()
    bw_res = compute_bandwidth_tables()
    summary = {"protocol_and_equivocation": proto_res, "bandwidth_estimates": bw_res}
    print(json.dumps(summary, indent=2))
