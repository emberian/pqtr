"""Measure the leveled key-homomorphic delay encryption of ringkh.py.

usage: sage -python bench.py <N> <k> <w> <d> <T> <out.json>

Reports, for one parameter set: times and word-operation counts of setup, encryption,
extraction and decryption; ciphertext size; the error of the state encodings after every
round (max and rms, against the model); and the decryption noise against q/4.
"""
import json
import math
import sys
import time

import numpy as np

from ringkh import DelayEnc, Ring, f_plain, noise_bits_per_round


def main():
    N, k, w, d, T = map(int, sys.argv[1:6])
    out = sys.argv[6]
    R = Ring(N, k, w)
    rng = np.random.default_rng(2026)
    de = DelayEnc(R, d, T)
    res = dict(N=N, k=k, w=w, d=d, T=T, ell=R.ell, log2_q=round(R.logq, 2), primes=R.primes,
               model_bits_per_round=round(noise_bits_per_round(N, R.ell, w), 2))

    def phase(name, fn):
        R.cnt.reset()
        t, c = time.time(), time.process_time()
        r = fn()
        res[name] = dict(seconds=round(time.time() - t, 3), cpu_seconds=round(time.process_time() - c, 3), **R.cnt.snapshot())
        return r

    phase("setup", de.setup)
    alpha = [int(b) for b in rng.integers(0, 2, size=d)]
    mu = [[int(b)] for b in rng.integers(0, 2, size=d)]
    ct = phase("encrypt", lambda: de.encrypt(alpha, mu, rng, keep_secret=True))
    s = ct["_s"]

    t = time.time()
    y, _ = f_plain(alpha, T)
    res["plain_chain_seconds"] = round(time.time() - t, 6)

    noise = []
    snap = {}

    def on_round(r, wires):
        # measured outside the operation counts: save and restore them around the measurement
        saved = R.cnt.snapshot()
        mx, rms = de.noise(wires[0], s)
        noise.append(dict(round=r, log2_max=round(math.log2(max(mx, 1)), 2), log2_rms=round(math.log2(max(rms, 1e-9)), 2)))
        R.cnt.pointwise, R.cnt.butterfly, R.cnt.decomp, R.cnt.gates = (saved[x] for x in ("pointwise", "butterfly", "decomp", "gates"))
        snap["t_noise"] = snap.get("t_noise", 0.0)

    outs = phase("extract", lambda: de.extract(alpha, ct, on_round=on_round))
    assert [wv.x for wv in outs] == y
    got, dec_noise = phase("decrypt", lambda: de.decrypt(outs, ct))
    res["correct"] = got == mu
    res["noise_per_round"] = noise
    if len(noise) >= 2:
        res["measured_bits_per_round_rms"] = round((noise[-1]["log2_rms"] - noise[0]["log2_rms"]) / (len(noise) - 1), 2)
    res["log2_decrypt_noise_max"] = round(math.log2(max(dec_noise, 1)), 2)
    res["log2_q_over_4"] = round(R.logq - 2, 2)
    res["ciphertext_bytes"] = de.ct_bytes()
    ex = res["extract"]
    res["extract_words_per_gate"] = (ex["pointwise"] + ex["butterfly"]) // max(ex["gates"], 1)
    # one round of extraction: d independent gates; the encodings are touched by one layer of
    # pointwise products (depth 1) followed by an adder tree of depth ceil(log2 ell). The digit
    # decompositions and their transforms depend on public matrices only.
    res["round_pointwise_on_encodings"] = d * R.ell * R.ell * R.k * R.N
    res["round_depth_mulmods"] = 1
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps({x: res[x] for x in res if x not in ("primes", "noise_per_round")}, indent=1))
    print("noise:", " ".join("%d:%.1f/%.1f" % (n["round"], n["log2_rms"], n["log2_max"]) for n in noise))


if __name__ == "__main__":
    main()
