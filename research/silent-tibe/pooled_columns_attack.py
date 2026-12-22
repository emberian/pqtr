#!/usr/bin/env sage -python
"""Direction 3 kill-check: derive every identity's key linearly from a pool of D pre-published columns.

Model (one coordinate of one key row, ring degree 1; the ring only adds structure for the attacker):
  secret kappa in {-1,0,1}^D (one row of the pool matrix K), public short vectors m_1..m_Q = H(id_j),
  released z_j = <kappa, m_j> exactly (released keys must be exact short preimages, so no noise can be added).
Attack: kappa is a short vector of the coset {v : M^T v = z}; Kannan embedding + LLL/BKZ.
Output: for each (D, Q) the fraction of trials in which kappa is recovered, and the predicted gap
  lambda_1(kernel lattice) / |kappa|.
Run: sage -python pooled_columns_attack.py
"""
import json, math, sys
import numpy as np
from fpylll import IntegerMatrix, LLL, BKZ

rng = np.random.default_rng(7)

def trial(D, Q, block):
    kappa = rng.integers(-1, 2, size=D)
    M = rng.integers(-1, 2, size=(D, Q))           # ternary identity vectors
    z = kappa @ M
    W = 1 << 12
    B = IntegerMatrix(D + 1, D + Q + 1)
    for i in range(D):
        B[i, i] = 1
        for j in range(Q): B[i, D + j] = int(W * M[i, j])
    for j in range(Q): B[D, D + j] = int(-W * z[j])
    B[D, D + Q] = 1
    LLL.reduction(B)
    if block: BKZ.reduction(B, BKZ.Param(block_size=block))
    for i in range(D + 1):
        row = [B[i, k] for k in range(D + Q + 1)]
        if any(row[D:D + Q]) or abs(row[D + Q]) != 1: continue
        cand = np.array(row[:D]) * row[D + Q]
        if np.array_equal(cand, kappa): return True
    return False

def gap(D, Q):
    # Gaussian heuristic for the kernel lattice of a ternary D x Q matrix, against |kappa| = sqrt(2D/3)
    logdet = Q * 0.5 * math.log(2 * D / 3)
    r = D - Q
    lam1 = math.exp(logdet / r) * math.sqrt(r / (2 * math.pi * math.e))
    return lam1 / math.sqrt(2 * D / 3)

if __name__ == "__main__":
    D, trials = 60, 8
    rows = []
    for Q in (20, 30, 36, 40, 44, 48, 52, 56, 58):
        ok_lll = sum(trial(D, Q, 0) for _ in range(trials))
        ok_bkz = sum(trial(D, Q, 20) for _ in range(trials))
        rows.append({"D": D, "Q": Q, "columns_per_release": round(D / Q, 2), "predicted_gap": round(gap(D, Q), 2),
                     "recovered_LLL": f"{ok_lll}/{trials}", "recovered_BKZ20": f"{ok_bkz}/{trials}"})
        print(json.dumps(rows[-1]), flush=True)
