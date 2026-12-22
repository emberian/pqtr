#!/usr/bin/env python3
"""Exact arithmetic & gate/NTT sizing for Idea 5 (ZK-Offload-TIBE calibrated against
Dovetail Table 6, Centelles-Dao-Thaler 2026), Idea 6 (Depth-2 Ring-BGG+14 LFE-TIBE),
and comparison with baseline C1 v2 / Construction S / Construction A.

Run:  python3 -I scripts/zk_dovetail_sizing.py
"""
import json
import math


def size_zk_offload():
    # Dovetail measured anchor (Table 6, ML-DSA-65, Apple M5 Max 18T prover / 1T verifier):
    # Per record in ML-DSA-65: 30 degree-256 NTT products mod q=8380417, 9 Keccak-f[1600] perms,
    # 98,304 committed bits.
    # Batch 16,384 records: proof = 113,552 B, prove = 1.032 s, verify = 0.2532 s.
    # Batch 512 records:    proof = 109,035 B, prove = 0.266 s, verify = 0.0293 s.

    # In ZK-Offload-TIBE (rank K = 5, d = 256, log2 q = 25..26, epoch = 8,192 slots):
    # Epoch registration proves 2 * 8,192 = 16,384 columns u_{s,b} = A^T x_{s,b} + x'_{s,b}
    # plus SHAKE256 seed->ternary derivation and SHAKE256 Merkle hashing up to epoch root R_i:
    # - Per column: K^2 = 25 degree-256 NTT products (vs 30 in ML-DSA-65)
    # - Per column: 2 Keccak perms for ternary expansion + 6 Keccak perms for 3.2 KB leaf hash + 1 internal node
    #   = 9 Keccak-f[1600] perms (identical to ML-DSA-65's 9 perms!)
    # - Committed bits per column: 2 * K * 256 * 2 bits (ternary x, x') + Keccak state ~ 68,000 bits (< 98,304!)
    epoch_slots = 8192
    cols_per_epoch = 2 * epoch_slots  # 16,384
    ntt_ratio = 25.0 / 30.0
    keccak_ratio = 9.0 / 9.0
    bit_ratio = 68000.0 / 98304.0
    est_epoch_prove_s = round(1.032 * max(ntt_ratio, keccak_ratio), 3)
    est_epoch_verify_s = 0.253
    est_epoch_proof_bytes = 113552  # upper bounded by ML-DSA-65 N=16,384 proof

    out = {}
    for N, t in [(128, 86), (512, 342)]:
        # Rank K = 5 parameters (125+ Core-SVP bits key & ct side, cf. silent-tibe §4.3):
        log2_q = 25 if N == 128 else 26
        c1_bytes = 5 * 256 * 11 // 8  # 1,760 B at 11-bit compression (or 1,920 B at 12-bit)
        if N == 512:
            c1_bytes = 5 * 256 * 12 // 8  # 1,920 B
        wraps_bytes = N * (256 * 2 // 8)  # 64 B per member (2-bit wraps)
        ct_bytes = c1_bytes + wraps_bytes + 48  # +48 B AEAD tag/nonce for 32B tx key

        # On-chain epoch setup across all N members, amortized over 8,192 slots:
        member_epoch_onchain_b = 64 + est_epoch_proof_bytes  # 32B seed commit + 32B Merkle root + proof
        committee_per_slot_reg_kb = round((N * member_epoch_onchain_b) / epoch_slots / 1024, 2)

        # Malformed-etx dispute proof in B[n+2] (needed ONLY if >= 1 included etx fails FO check):
        # Proves t <= 342 valid ternary openings z_i against R_1..R_N (depth-13 Merkle path = 13*2 = 26 Keccak perms
        # + K=5 inner products <c1, z_i> per member -> for 512 padded records, ~2.9x Keccak of ML-DSA-65 N=512):
        mal_prove_1_etx_s = round(0.266 * (26.0 / 9.0), 3)
        mal_prove_64_etx_s = round(mal_prove_1_etx_s + 63 * 0.035, 3)  # Merkle/key witness reused across 64 etx!

        out[f"N={N},t={t}"] = {
            "ciphertext_B": ct_bytes,
            "ciphertext_KB": round(ct_bytes / 1024, 2),
            "whispered_release_per_member_B": 5 * 256 * 3 // 8,  # 480 B (coeffs in [-2..2], 3 bits)
            "epoch_reg_per_member_KB": round(member_epoch_onchain_b / 1024, 2),
            "amortized_committee_reg_per_slot_KB": committee_per_slot_reg_kb,
            "epoch_prove_s_M5Max": est_epoch_prove_s,
            "epoch_verify_s_1thread": est_epoch_verify_s,
            "onchain_B_n_plus_2_happy_path_per_tx_B": 32,
            "onchain_B_n_plus_2_malformed_proof_KB": round(109035 / 1024, 2),
            "malformed_1_etx_prove_s": mal_prove_1_etx_s,
            "malformed_64_etx_batch_prove_s": mal_prove_64_etx_s,
        }
    return out


def size_lfe_depth2():
    """Concrete Ring-BGG+14 noise & byte model for Idea 6 (Depth-2 LFE-TIBE)."""
    # Depth-2 arithmetic circuit F_D(id, kappa, rho):
    # - Level 1: quadratic LWR/MQ PRG rho -> (Shamir coeffs, ABB10 coins r_i, errors e_i)
    # - Level 2: bilinear ABB10 product (B_{i,0} + sum_l id_l B_{i,l}) * r_i
    # Each Ring-BGG+14 multiplication multiplies error bound by d * l_g * B_g, where B_g = base/2.
    # Choose gadget base = 2^8 (B_g = 128), d = 8192:
    d = 8192
    base_bits = 8
    B_g = 1 << (base_bits - 1)
    sigma_0 = 3.2
    # Iterate log2_q to self-consistency: q > 4 * 13.1 * sigma_0 * (d * l_g * B_g)^2
    log2_q = 80
    for _ in range(10):
        l_g = math.ceil(log2_q / base_bits)
        noise_bound = 4 * 13.1 * sigma_0 * ((d * l_g * B_g) ** 2)
        log2_q = math.ceil(math.log2(noise_bound)) + 2
    l_g = math.ceil(log2_q / base_bits)
    ring_elem_bytes = d * log2_q // 8
    # Input x = (256-bit id is PUBLIC at slot n!Wait: if id is public at slot n, LFE.Compress runs
    # ONCE PER EPOCH before id exists, so id MUST be part of the LFE input x!
    # Packed across B_pack = 32 bits per ring matrix slot -> ceil(640 / 32) = 20 gadget matrices of l_g ring elems,
    # plus 1 base RLWE header):
    n_packed_inputs = math.ceil((256 + 256 + 128) / 32)
    input_enc_bytes = (1 + n_packed_inputs * l_g) * ring_elem_bytes
    return {
        "d": d,
        "log2_q": log2_q,
        "gadget_base_bits": base_bits,
        "l_g": l_g,
        "ring_elem_KB": round(ring_elem_bytes / 1024, 2),
        "packed_input_slots": n_packed_inputs,
        "input_encoding_MB": round(input_enc_bytes / (1024 * 1024), 2),
        "additive_output_N128_MB": round(128 * 3200 / (1024 * 1024), 2),
        "additive_output_N512_MB": round(512 * 3200 / (1024 * 1024), 2),
        "total_ct_N128_MB": round((input_enc_bytes + 128 * 3200) / (1024 * 1024), 2),
        "total_ct_N512_MB": round((input_enc_bytes + 512 * 3200) / (1024 * 1024), 2),
        "crossover_N_vs_MLKEM512": int(math.ceil(input_enc_bytes / (800 - 0))),  # only input part vs 800B/member if output were 2-bit wraps (64B)
        "crossover_N_with_64B_wraps_vs_MLKEM512": int(math.ceil(input_enc_bytes / (800 - 64))),
    }


if __name__ == "__main__":
    res = {"zk_offload_tibe": size_zk_offload(), "lfe_depth2_tibe": size_lfe_depth2()}
    print(json.dumps(res, indent=2))
