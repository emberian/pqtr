#!/usr/bin/env python3
"""The binding term of Theorem B2 at the real size, computed directly (05-block-shuffle.md, section 3).

For two items the theorem says that after one relabelled radix pass and R' block layers on uniform
public partitions the expected chi^2 of their joint position, given the schedule, is exactly

    ((D - 1) / M) * c2^R',     c2 = m (m - 1) / (M (M - 3)).

Here the law of the ordered pair of positions is pushed through the layers as an M x M array, with
no representation theory: a block layer spreads the mass of each pair of blocks uniformly, and the
mass inside one block uniformly over its ordered pairs of distinct positions.  The pass is taken on
the identity labelling, which is the relabelled pass with the start pair drawn at random; the start
pairs are stratified by their highest differing digit h and weighted by its exact probability.  The
uniform layers are sampled, and the mean over samples estimates the expectation.

Run: python3 -I 05-block-shuffle-pairs.py > 05-block-shuffle-pairs.out
"""

import math
import sys

import numpy as np


def block_layer(P, block_of, B):
    """Apply a layer whose blocks are the classes of block_of (each of size B) to the pair law P."""
    M = P.shape[0]
    m = M // B
    idx = np.argsort(block_of, kind="stable")
    inv = np.empty(M, dtype=np.int64)
    inv[idx] = np.arange(M)
    S = P[np.ix_(idx, idx)].reshape(m, B, m, B).sum(axis=(1, 3))
    out = np.repeat(np.repeat(S / (B * B), B, axis=0), B, axis=1)
    inside = np.full((B, B), 1.0 / (B * (B - 1)))
    np.fill_diagonal(inside, 0.0)
    for i in range(m):
        out[i * B:(i + 1) * B, i * B:(i + 1) * B] = S[i, i] * inside
    return out[np.ix_(inv, inv)]


def chi2(P):
    M = P.shape[0]
    return M * (M - 1) * float((P * P).sum()) - 1.0


def run(digits, B, layers, samples, rng):
    M = math.prod(digits)
    D = len(digits)
    m = M // B
    c2 = m * (m - 1) / (M * (M - 3))
    pos = np.arange(M)
    weights, place = [], 1
    after = []
    for h, Bh in enumerate(digits):
        weights.append((Bh - 1) * place / (M - 1))            # P(highest differing digit = h)
        P = np.zeros((M, M))
        P[0, place] = 1.0                                     # items at 0 and at the unit of digit h
        w = 1
        for k, Bk in enumerate(digits):
            block_of = pos - ((pos // w) % Bk) * w             # the position with digit k set to zero
            _, block_id = np.unique(block_of, return_inverse=True)
            P = block_layer(P, block_id, Bk)
            w *= Bk
        after.append(P)
        place *= Bh
    exact0 = sum(wt * chi2(P) for wt, P in zip(weights, after))
    print(f"M = {M}, digits {digits}, uniform layers of B = {B}")
    print(f"  after the pass:  computed {exact0:.6e}   theorem (D-1)/M = {(D - 1) / M:.6e}")
    sums = np.zeros(layers)
    sq = np.zeros(layers)
    for _ in range(samples):
        cur = [P.copy() for P in after]
        for r in range(layers):
            block_id = np.empty(M, dtype=np.int64)
            block_id[rng.permutation(M)] = np.arange(M) // B
            cur = [block_layer(P, block_id, B) for P in cur]
            val = sum(wt * chi2(P) for wt, P in zip(weights, cur))
            sums[r] += val
            sq[r] += val * val
    for r in range(layers):
        mean = sums[r] / samples
        sd = math.sqrt(max(sq[r] / samples - mean * mean, 0.0))
        want = (D - 1) / M * c2 ** (r + 1)
        print(f"  after R' = {r + 1}:   mean of {samples} schedules {mean:.6e} (spread {sd:.1e})   "
              f"theorem {want:.6e}   ratio {mean / want:.4f}")
    sys.stdout.flush()


def main():
    rng = np.random.default_rng(20261222)
    run([4, 4, 4], 4, 3, 2000, rng)
    run([16, 16], 16, 3, 2000, rng)
    run([16, 16, 4], 16, 3, 60, rng)
    run([16, 16, 16], 16, 3, 10, rng)


if __name__ == "__main__":
    main()
