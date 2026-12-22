"""A plain (no external setup) lattice time-lock puzzle, end to end:

  base scheme   leveled key-homomorphic delay encryption of ringkh.py, depth T0, with a fresh
                random session identifier alpha per puzzle and two independent 128-bit labels
                per output bit; the puzzle key is a hash of the d selected labels;
  compiler      the random-oracle chain of eprint 2026/2306 section 4.2: T1 base puzzles from
                one setup, puzzle i+1 masked by a hash of the solution of puzzle i.

usage: sage -python puzzle.py <N> <k> <w> <d> <T0> <T1> <out.json>

The maker runs setup (the public matrices of the depth-T0 circuit) and T1 encryptions. The
solver runs T0*T1 rounds under encodings. Sequential depth for an adversary is T0*T1 rounds
of the plain function (see NOTES.md section 4 for why nothing more is forced).
"""
import hashlib
import json
import math
import sys
import time

import numpy as np

from ringkh import DelayEnc, Ring, f_plain

LABEL_BITS = 128
KEY_BYTES = 16


def shake(tag, data, n):
    return hashlib.shake_256(tag + data).digest(n)


def bits_of(b, n):
    return [(b[i // 8] >> (i % 8)) & 1 for i in range(n)]


def bytes_of(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, v in enumerate(bits):
        out[i // 8] |= int(v) << (i % 8)
    return bytes(out)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


class BaseTLP:
    def __init__(self, R, d, T0, seed):
        self.R, self.d, self.T0 = R, d, T0
        self.de = DelayEnc(R, d, T0, seed=seed, mbits=LABEL_BITS)

    def setup(self):
        self.de.setup()

    def pgen(self, s, rng):
        d = self.d
        alpha = [int(b) for b in rng.integers(0, 2, size=d)]
        labels = [[[int(b) for b in rng.integers(0, 2, size=LABEL_BITS)] for _ in (0, 1)] for _ in range(d)]
        ct = self.de.encrypt(alpha, labels, rng, per_branch=True)
        # the maker never learns which labels are selected, so it cannot hash "the selected
        # ones"; it binds the key to every position by a one-time pad per position instead:
        #   pad_i = H(i, label)          for each of the two labels of position i,
        #   share_i random, sum of shares = s (xor),  publish share_i xor pad_i for both labels.
        shares = [bytes(rng.integers(0, 256, size=KEY_BYTES, dtype=np.uint8)) for _ in range(d - 1)]
        last = s
        for sh in shares:
            last = xor(last, sh)
        shares.append(last)
        table = []
        for i in range(d):
            table.append([xor(shares[i], shake(b"atl-pad" + i.to_bytes(4, "big"), bytes_of(labels[i][b]), KEY_BYTES)) for b in (0, 1)])
        return dict(alpha=alpha, ct=ct, table=table)

    def psolve(self, Z):
        outs = self.de.extract(Z["alpha"], Z["ct"])
        got, worst = self.de.decrypt(outs, Z["ct"])
        s = bytes(KEY_BYTES)
        for i, w in enumerate(outs):
            pad = shake(b"atl-pad" + i.to_bytes(4, "big"), bytes_of(got[i]), KEY_BYTES)
            s = xor(s, xor(Z["table"][i][w.x], pad))
        return s, worst

    # ---- serialisation (fixed length; ring elements as k*N little-endian uint32) ----
    def encode(self, Z):
        ct = Z["ct"]
        parts = [bytes_of(Z["alpha"]), ct["useed"], ct["c_one"].astype(np.uint32).tobytes()]
        parts += [c.astype(np.uint32).tobytes() for c in ct["c_in"]]
        for row in ct["pay"]:
            parts += [p.astype(np.uint32).tobytes() for p in row]
        for row in Z["table"]:
            parts += row
        return b"".join(parts)

    def decode(self, buf):
        R, d = self.R, self.d
        o = 0

        def take(n):
            nonlocal o
            o += n
            return buf[o - n:o]

        alpha = bits_of(take((d + 7) // 8), d)
        useed = take(32)
        vec = R.ell * R.k * R.N * 4
        el = R.k * R.N * 4
        c_one = np.frombuffer(take(vec), dtype=np.uint32).astype(np.uint64).reshape(R.ell, R.k, R.N)
        c_in = [np.frombuffer(take(vec), dtype=np.uint32).astype(np.uint64).reshape(R.ell, R.k, R.N) for _ in range(d)]
        pay = [[np.frombuffer(take(el), dtype=np.uint32).astype(np.uint64).reshape(R.k, R.N) for _ in (0, 1)] for _ in range(d)]
        table = [[take(KEY_BYTES) for _ in (0, 1)] for _ in range(d)]
        assert o == len(buf)
        return dict(alpha=alpha, ct=dict(c_one=c_one, c_in=c_in, pay=pay, useed=useed), table=table)

    def packed_bytes(self):
        """size with ring elements bit-packed at ceil(log2 q) bits per coefficient."""
        return (self.d + 7) // 8 + self.de.ct_bytes() + 2 * self.d * KEY_BYTES


def pgen(R, d, T0, T1, s, rng, timing):
    seed = bytes(rng.integers(0, 256, size=32, dtype=np.uint8))
    base = BaseTLP(R, d, T0, seed)
    t, c = time.time(), time.process_time(); base.setup()
    timing["setup_seconds"], timing["setup_cpu_seconds"] = round(time.time() - t, 3), round(time.process_time() - c, 3)
    t, c = time.time(), time.process_time()
    keys = [bytes(rng.integers(0, 256, size=KEY_BYTES, dtype=np.uint8)) for _ in range(T1 - 1)]
    sols = keys + [s]
    Zs = [base.encode(base.pgen(si, rng)) for si in sols]
    out = [Zs[0]] + [xor(Zs[i], shake(b"atl-chain", keys[i - 1], len(Zs[i]))) for i in range(1, T1)]
    timing["pgen_seconds"], timing["pgen_cpu_seconds"] = round(time.time() - t, 3), round(time.process_time() - c, 3)
    return dict(seed=seed, d=d, T0=T0, parts=out), base


def psolve(R, puzzle, timing):
    base = BaseTLP(R, puzzle["d"], puzzle["T0"], puzzle["seed"])
    # the solver needs the public matrices of every wire; it recomputes them (setup is public coin)
    t, c = time.time(), time.process_time(); base.setup()
    timing["solver_public_matrices_seconds"], timing["solver_public_matrices_cpu_seconds"] = round(time.time() - t, 3), round(time.process_time() - c, 3)
    t, c = time.time(), time.process_time()
    cur = puzzle["parts"][0]
    worst = 0
    for nxt in puzzle["parts"][1:]:
        k, wst = base.psolve(base.decode(cur))
        worst = max(worst, wst)
        cur = xor(nxt, shake(b"atl-chain", k, len(nxt)))
    s, wst = base.psolve(base.decode(cur))
    timing["solve_seconds"], timing["solve_cpu_seconds"] = round(time.time() - t, 3), round(time.process_time() - c, 3)
    return s, max(worst, wst)


def main():
    N, k, w, d, T0, T1 = map(int, sys.argv[1:7])
    out = sys.argv[7]
    R = Ring(N, k, w)
    rng = np.random.default_rng(77)
    s = bytes(rng.integers(0, 256, size=KEY_BYTES, dtype=np.uint8))
    res = dict(N=N, k=k, w=w, d=d, T0=T0, T1=T1, ell=R.ell, log2_q=round(R.logq, 2))
    R.cnt.reset()
    puzzle, base = pgen(R, d, T0, T1, s, rng, res)
    res["maker_words"] = R.cnt.pointwise + R.cnt.butterfly
    res["puzzle_bytes_serialised"] = sum(len(p) for p in puzzle["parts"]) + 32
    res["puzzle_bytes_packed"] = T1 * base.packed_bytes() + 32
    R.cnt.reset()
    got, worst = psolve(R, puzzle, res)
    res["solver_words"] = R.cnt.pointwise + R.cnt.butterfly
    res["correct"] = got == s
    res["log2_worst_decrypt_noise"] = round(math.log2(max(worst, 1)), 2)
    res["log2_q_over_4"] = round(R.logq - 2, 2)
    t = time.time()
    x = [0] * d
    for _ in range(T1):
        x, _ = f_plain(x, T0)
    res["plain_chain_seconds_python"] = round(time.time() - t, 6)
    res["rounds_total"] = T0 * T1
    res["maker_seconds"] = round(res["setup_seconds"] + res["pgen_seconds"], 3)
    res["maker_cpu_seconds"] = round(res["setup_cpu_seconds"] + res["pgen_cpu_seconds"], 3)
    res["solve_cpu_seconds_per_round"] = round(res["solve_cpu_seconds"] / (T0 * T1), 3)
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
