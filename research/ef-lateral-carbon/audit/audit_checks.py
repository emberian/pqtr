#!/usr/bin/env python3
"""Cold-audit checks for ef-lateral-carbon RS-Sched-IBE.
1. The prototype's 'KEM' pad is derived from the PUBLIC leaf key: anyone opens every wrap.
2. The losing-twin ciphertext the prototype seals is never tested; test it here.
3. Agreement tails: RS codewords vs independent per-member hashing, with grinding.
4. Liveness/privacy window at the classical f.
5. Key-table, mirror and sender-fetch volumes the report does not multiply out.
"""
import hashlib, importlib.util, json, math, sys

spec = importlib.util.spec_from_file_location("rs", sys.argv[1])
rs = importlib.util.module_from_spec(spec); spec.loader.exec_module(rs)
out = {}

# ---- 1 & 2: small instance of the prototype's own code ----
N, t, k, gf, gfs = 128, 86, 32, rs.GF256, rs.GF256
committee = [rs.ValidatorNode(i, gf.size, n_slots=1) for i in range(1, N + 1)]
slot = 0
bh_win = hashlib.sha256(b"winning-block-header").digest()
bh_twin = hashlib.sha256(b"losing-twin-victim-header").digest()
ys_win = rs.id_to_rs_indices(gf, k, N, slot, bh_win)
ys_twin = rs.id_to_rs_indices(gf, k, N, slot, bh_twin)
def seal(bh, ys, key, tag):
    shares = gfs.shamir_share(key, t, N, hashlib.sha256(tag).digest())
    w = []
    for i in range(N):
        pk = committee[i].public_dir[slot][ys[i]]
        raw = hashlib.shake_256(b"kem-pad" + pk + bh + tag).digest(64)
        pads = [int.from_bytes(raw[2*b:2*b+2], "big") & (gfs.size - 1) for b in range(32)]
        w.append([shares[i][b] ^ pads[b] for b in range(32)])
    return w
kv = hashlib.sha256(b"victim-twin-key").digest()
ctv = seal(bh_twin, ys_twin, kv, b"txv")
# outsider: public directory only, no release at all
pts = []
for i in range(t):
    pk = committee[i].public_dir[slot][ys_twin[i]]
    raw = hashlib.shake_256(b"kem-pad" + pk + bh_twin + b"txv").digest(64)
    pads = [int.from_bytes(raw[2*b:2*b+2], "big") & (gfs.size - 1) for b in range(32)]
    pts.append((i + 1, [ctv[i][b] ^ pads[b] for b in range(32)]))
out["outsider_opens_victim_from_public_directory_only"] = gfs.shamir_reconstruct(pts, t) == kv
# twin test with winning releases (what the prototype should have tested)
rel = [v.release_for_block(gf, k, N, slot, bh_win) for v in committee]
coll = [i for i in range(N) if ys_win[i] == ys_twin[i]]
out["twin_collisions_this_pair"] = len(coll)
# ---- 3: agreement tails ----
def log2_tail(n, j, p):
    # log2 Pr[Bin(n,p) >= j]
    s = 0.0
    for m in range(j, n + 1):
        s += math.comb(n, m) * p**m * (1 - p)**(n - m)
    return math.log2(s) if s > 0 else -float("inf")
tails = {}
for (N_, f_, q_, k_) in [(128, 42, 256, 32), (512, 170, 512, 29)]:
    h = N_ - f_
    row = {}
    for j in [8, 10, 12, 14, 16, 20, k_ - 1]:
        row[f"j={j}"] = round(log2_tail(h, j, 1 / q_), 1)
    tails[f"RS N={N_} q={q_} (honest positions {h})"] = row
out["log2_Pr_honest_agreements_ge_j_per_pair"] = tails
# Max agreement j an adversary reaches with 2^G candidate PAIRS (prob ~ 1/2)
def reach(h, q, G):
    j = 0
    while log2_tail(h, j + 1, 1 / q) + G >= -1: j += 1
    return j
out["agreements_reachable_with_2^G_pairs"] = {
    f"N=128,q=256,G={G}": reach(86, 256, G) for G in (40, 64, 80, 128)} | {
    f"N=512,q=512,G={G}": reach(342, 512, G) for G in (40, 64, 80, 128)}
# Independent per-member hashing into L leaves: Pr[>= t-f honest collisions]
ind = {}
for (N_, t_, f_) in [(128, 86, 42), (512, 342, 170)]:
    for L in (8, 16, 32, 64, 256):
        ind[f"N={N_} t-f={t_-f_} L={L}"] = round(log2_tail(N_ - f_, t_ - f_, 1 / L), 1)
out["independent_hash_log2_Pr_twin_opens_per_pair"] = ind
# ---- 4: liveness window: t must satisfy f + cap < t <= N - f - offline ----
win = {}
for (N_, f_, cap_alg, label) in [(128, 42, 31, "N=128"), (512, 170, 28, "N=512")]:
    cap_real = reach(N_ - f_, 256 if N_ == 128 else 512, 80)
    win[label] = {
        "offline_honest_tolerated_with_algebraic_cap": N_ - f_ - (f_ + cap_alg + 1),
        "offline_honest_tolerated_with_2^80_pair_grinding_bound": N_ - f_ - (f_ + cap_real + 1),
        "offline_honest_tolerated_by_plain_threshold_(cap=0)": N_ - f_ - (f_ + 1),
    }
out["offline_tolerance"] = win
# ---- 5: volumes ----
S = 8192
vol = {}
for (N_, q_, ek, ct, lbl) in [(128, 256, 800, 768, "N=128 ML-KEM-512"), (512, 512, 800, 768, "N=512 ML-KEM-512"),
                              (128, 256, 1184, 1088, "N=128 ML-KEM-768"), (512, 512, 1184, 1088, "N=512 ML-KEM-768")]:
    lv = int(math.log2(q_))
    vol[lbl] = {
        "member_table_per_slot_KB": q_ * ek / 1000,
        "member_table_per_epoch_GB": round(q_ * ek * S / 1e9, 2),
        "committee_tables_per_slot_MB": round(N_ * q_ * ek / 1e6, 1),
        "committee_tables_per_epoch_TB": round(N_ * q_ * ek * S / 1e12, 3),
        "sender_fetch_per_tx_KB_(ek+slot path+slot root path)": round(N_ * (ek + 32 * lv + 32 * 14) / 1000, 1),
        "ciphertext_KB": round((173 + N_ * (ct + 32)) / 1000, 1),
        "keygens_per_member_per_epoch": q_ * S,
    }
    # with the report's 64-ticket refinement
    vol[lbl]["with_64_ticket_leaves_member_table_per_slot_MB"] = round(64 * q_ * ek / 1e6, 1)
out["volumes"] = vol
print(json.dumps(out, indent=1))
