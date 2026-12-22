"""The encoded evaluation is not on the solver's critical path.

usage: sage -python prefix_attack.py [N k w d T]

One round of the leveled evaluation is a linear map on the vector of encodings,
    c' = c * M_r,
and M_r depends only on public digit matrices and on the plain state x_r. So a solver with
enough processors can
  1. run the plain chain (T plain rounds: the only sequential part),
  2. build all M_r at once,
  3. multiply them in a balanced tree (ceil(log2 T) matrix products deep),
  4. apply the product to the encodings of the puzzle.
This script does exactly that at a toy size and checks that the result equals the round by
round extraction of ringkh.DelayEnc. It also prints the depth of both evaluation orders in
units of one modular multiplication plus an adder tree.
"""
import math
import sys
import time

import numpy as np

from ringkh import DelayEnc, KH, Ring, Wire, f_plain, round_consts

U64 = np.uint64


def matmul(R, X, Y):
    """X: (a, b, k, N), Y: (b, c, k, N) -> (a, c, k, N), entries multiplied slot-wise."""
    pc = R._pcol()
    out = np.empty((X.shape[0], Y.shape[1], R.k, R.N), dtype=U64)
    for i in range(X.shape[0]):
        acc = np.zeros((Y.shape[1], R.k, R.N), dtype=U64)
        for j in range(X.shape[1]):
            if X[i, j].any():
                acc = (acc + (X[i, j] * Y[j]) % pc) % pc
        out[i] = acc
    return out


def round_matrix(R, d, A_wires, x, rc, rot=3):
    """M with c' = c * M for one round. Blocks of size ell: block 0 is the encoding of 1,
    block 1 + j the encoding of state bit j. A_wires: public matrices of the d input wires."""
    ell = R.ell
    n = (d + 1) * ell
    pc = R._pcol()
    one = np.ones((R.k, R.N), dtype=U64)
    # D[j][row, col] = digit matrix of input wire j
    D = []
    for j in range(d):
        Dj = np.empty((ell, ell, R.k, R.N), dtype=U64)
        for col in range(ell):
            Dj[:, col] = R.digits_ntt(A_wires[j][col], col)
        D.append(Dj)
    Y = np.zeros((n, d * ell, R.k, R.N), dtype=U64)      # y_i as a function of the inputs

    def blk(j):
        return slice((1 + j) * ell, (2 + j) * ell)

    for i in range(d):
        a, b2 = (i + 1) % d, (i + 2) % d
        xL = x[b2] - x[i]
        cols = slice(i * ell, (i + 1) * ell)
        Y[blk(i), cols] = (Y[blk(i), cols] + D[a]) % pc                      # + c_i * D
        Y[blk(b2), cols] = (Y[blk(b2), cols] + pc - D[a]) % pc               # - c_{i+2} * D
        for t in range(ell):
            Y[(1 + i) * ell + t, i * ell + t] = (Y[(1 + i) * ell + t, i * ell + t] + one) % pc      # + c_i
            if xL:
                v = one if xL > 0 else (pc - one) % pc
                Y[(1 + a) * ell + t, i * ell + t] = (Y[(1 + a) * ell + t, i * ell + t] + v) % pc    # + xL * c_{i+1}
    M = np.zeros((n, n, R.k, R.N), dtype=U64)
    for t in range(ell):
        M[t, t] = one                                                        # the encoding of 1 is carried along
    for i in range(d):
        src = slice(((i + rot) % d) * ell, ((i + rot) % d + 1) * ell)
        dst = slice((1 + i) * ell, (2 + i) * ell)
        if rc[i]:
            M[:, dst] = (pc - Y[:, src]) % pc
            for t in range(ell):
                M[t, (1 + i) * ell + t] = (M[t, (1 + i) * ell + t] + one) % pc
        else:
            M[:, dst] = Y[:, src]
    return M


def main():
    a = [int(v) for v in sys.argv[1:6]] if len(sys.argv) > 5 else [128, 4, 8, 6, 8]
    N, k, w, d, T = a
    R = Ring(N, k, w)
    rng = np.random.default_rng(5)
    de = DelayEnc(R, d, T)
    de.setup()
    alpha = [int(b) for b in rng.integers(0, 2, size=d)]
    mu = [[int(b)] for b in rng.integers(0, 2, size=d)]
    ct = de.encrypt(alpha, mu, rng)

    # the honest order
    t = time.time()
    outs = de.extract(alpha, ct)
    t_seq = time.time() - t

    # public: the matrices of every wire of every round (independent of the puzzle)
    A_rounds = [[A for A in de.A_in]]
    from ringkh import f_wires
    f_wires(KH(R), Wire(de.A_one), [Wire(A) for A in de.A_in], T, on_round=lambda r, ws: A_rounds.append([w_.A for w_ in ws]))

    # 1. plain chain
    y, trace = f_plain(alpha, T)
    rcs = round_consts(d, T)
    # 2. all round matrices (independent of each other)
    t = time.time()
    Ms = [round_matrix(R, d, A_rounds[r], trace[r], rcs[r]) for r in range(T)]
    # 3. balanced product tree
    levels = 0
    while len(Ms) > 1:
        Ms = [matmul(R, Ms[i], Ms[i + 1]) if i + 1 < len(Ms) else Ms[i] for i in range(0, len(Ms), 2)]
        levels += 1
    # 4. apply to the puzzle's encodings
    c = np.concatenate([ct["c_one"]] + ct["c_in"], axis=0)               # ((d+1)*ell, k, N)
    res = matmul(R, c[None], Ms[0])[0]
    t_tree = time.time() - t
    ok = all((res[(1 + i) * R.ell:(2 + i) * R.ell] == outs[i].c).all() for i in range(d))
    got, _ = de.decrypt([Wire(outs[i].A, res[(1 + i) * R.ell:(2 + i) * R.ell], y[i]) for i in range(d)], ct)
    n = (d + 1) * R.ell
    adds_gate = math.ceil(math.log2(R.ell)) + 3
    adds_tree = math.ceil(math.log2(n))
    print("N=%d k=%d w=%d d=%d T=%d  (toy size; structure only)" % (N, k, w, d, T))
    print("tree result equals the round-by-round encodings: %s; decrypts correctly: %s" % (ok, got == mu))
    print("round by round: depth T * (1 mulmod + %d adds) = %d mulmods + %d adds on the critical path" % (adds_gate, T, T * adds_gate))
    print("product tree:   depth T plain rounds, then (ceil(log2 T) + 1) * (1 mulmod + %d adds) = %d mulmods + %d adds"
          % (adds_tree, levels + 1, (levels + 1) * adds_tree))
    print("work: round by round %.3g slot products; tree %.3g slot products (matrix side %d)"
          % (T * d * R.ell ** 2 * R.k * R.N, (T - 1) * n ** 3 * R.k * R.N, n))
    print("wall time here (one core, numpy): round by round %.2f s, tree %.2f s" % (t_seq, t_tree))


if __name__ == "__main__":
    main()
