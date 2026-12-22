"""Parameters and costs of the leveled key-homomorphic delay encryption as a function of depth.

usage: python3 depth_model.py [table | compile | others | spec <out.json>]

Depth T = number of rounds of the iterated function = multiplicative levels (ringkh.py: one
multiplication gate per state bit per round). The modulus must cover T rounds of error growth,
one more gadget product in decryption, and a margin:

    log2 q >= T * bpr(N, ell, w) + log2 F(N, ell, w) + log2(sigma) + MARGIN + 2,
    F = sqrt(ell * N * 4^w / 12),   bpr = log2(sqrt(2) * F),   ell = k * ceil(31/w),   k = ceil(log2 q / 30).

bpr is checked against measured growth by bench.py (out/bench_*.json). The ring dimension is
the smallest power of two whose modulus cap CAP[N] (128-bit, ternary secret, error 3.2) admits
log2 q. CAP holds moduli that were run through the estimator (out/est_*.jsonl, NOTES.md section 5).

Word-operation counts per gate, checked against the counters of bench.py:
    pointwise on the encoding    ell^2 * k * N
    pointwise on the matrix      ell^2 * k * N
    butterflies (digit NTTs)     (ell^2 * k + ell * k) * (N/2) * log2 N
"""
import json
import math
import sys

SIGMA = 3.2
MARGIN = 6          # bits between the rms of the final noise and q/4: a tail of 64 standard deviations
PBITS = 30
# Largest log2 q that was run through the estimator with a MATZOV minimum of at least 128 bits
# (ternary secret, error 3.2), per ring dimension: out/est_small.jsonl, out/est_large.jsonl,
# table in NOTES.md section 5. For N >= 16384 only usvp, bdd and dual were run.
CAP = {1024: 26, 2048: 52, 4096: 104, 8192: 210, 16384: 430, 32768: 868, 65536: 1740, 131072: 3500}


def params(T, w, N):
    """smallest k for depth T at digit width w and ring dimension N; None if the cap is exceeded."""
    L1 = -(-(PBITS + 1) // w)
    for k in range(1, 4000):
        ell = k * L1
        F = math.sqrt(ell * N * 4.0 ** w / 12.0)
        need = T * math.log2(math.sqrt(2) * F) + math.log2(F) + math.log2(SIGMA) + MARGIN + 2
        if k * PBITS - 0.01 >= need:
            return dict(T=T, w=w, N=N, k=k, ell=ell, logq=k * PBITS, bpr=math.log2(math.sqrt(2) * F), need=need) if k * PBITS <= CAP.get(N, 0) else None
    return None


def costs(p, d):
    N, k, ell, logq, T = p["N"], p["k"], p["ell"], p["logq"], p["T"]
    logN = int(math.log2(N))
    gate_pw_enc = ell * ell * k * N
    gate_pw_mat = ell * ell * k * N
    gate_bf = (ell * ell * k + ell * k) * (N // 2) * logN
    return dict(
        ct_bytes=((d + 1) * ell + 2 * d) * N * logq // 8,
        enc_words=(d + 1) * ell * k * N * (1 + logN // 2) + 2 * d * ell * k * N * (2 + logN // 2),
        gate_words=gate_pw_enc + gate_pw_mat + gate_bf,
        round_words=d * (gate_pw_enc + gate_pw_mat + gate_bf),
        round_pointwise_on_encodings=d * gate_pw_enc,
        setup_words=T * d * (gate_pw_mat + gate_bf),
        extract_words=T * d * (gate_pw_enc + gate_pw_mat + gate_bf),
    )


def best(T, d=128, key="ct_bytes"):
    """cheapest (w, N) for depth T by ciphertext size."""
    cands = []
    for N in sorted(CAP):
        for w in (2, 3, 4, 5, 6, 8, 10, 12, 16):
            p = params(T, w, N)
            if p:
                c = costs(p, d)
                cands.append((c[key], p, c))
        if cands:
            break   # the smallest admissible ring dimension
    if not cands:
        return None
    cands.sort(key=lambda t: t[0])
    return cands[0][1], cands[0][2]


def human(b):
    for u in ("B", "kB", "MB", "GB", "TB", "PB", "EB"):
        if b < 1000:
            return "%.3g %s" % (b, u)
        b /= 1000.0
    return "%.3g ZB" % b


DEPTHS = (1, 2, 4, 8, 16, 32, 64, 128, 256, 512)


def table(d=128):
    print("d = %d state bits. One round = one multiplicative level." % d)
    print("%6s %7s %3s %4s %5s %6s %7s %10s %11s %12s %12s" % ("T", "N", "w", "k", "ell", "log2q", "bits/rd", "ciphertext", "enc words", "round words", "extract wds"))
    rows = []
    for T in DEPTHS:
        r = best(T, d)
        if r is None:
            print("%6d  no ring dimension up to %d admits the modulus" % (T, max(CAP)))
            continue
        p, c = r
        rows.append((p, c))
        print("%6d %7d %3d %4d %5d %6d %7.2f %10s %11.3g %12.3g %12.3g" % (
            T, p["N"], p["w"], p["k"], p["ell"], p["logq"], p["bpr"], human(c["ct_bytes"]), c["enc_words"], c["round_words"], c["extract_words"]))
    return rows


def compile_table(d=128):
    """Maker cost of the chain compiler (2026/2306 section 4.2) on this base scheme: one setup
    of depth T0 and T1 encryptions, for total depth T = T0*T1. Sublinear generation needs the
    cost to fall as T0 grows; it rises."""
    print("maker cost in word operations for total depth T = T0 * T1 (d = %d): setup(T0) + T1 * enc(T0); bytes = T1 * ct" % d)
    for T in (64, 256, 1024, 4096):
        line = []
        for T0 in (1, 2, 4, 8, 16, 32, 64, 128, 256):
            if T % T0 or T0 > T:
                continue
            r = best(T0, d)
            if r is None:
                continue
            p, c = r
            T1 = T // T0
            line.append("T0=%d: %.2g wds, %s" % (T0, c["setup_words"] + T1 * c["enc_words"], human(T1 * c["ct_bytes"])))
        print("T=%5d  " % T + " | ".join(line))


def spec(out):
    """Instances for the estimator: the caps, and the rows of the table."""
    inst = []
    seen = set()

    def add(tag, N, logq, d, ell, attacks=None):
        if (N, logq) in seen:
            return
        seen.add((N, logq))
        m = ((d + 1) * ell + 2 * d) * N
        e = dict(tag=tag, kind="lwe", n=N, q=2 ** logq, m=m, Xs=["T"], Xe=["D", SIGMA])
        if attacks:
            e["attacks"] = attacks
        inst.append(e)

    full_to = 4096
    light = ["usvp", "rough_usvp", "dual", "bdd"]
    for T in DEPTHS:
        r = best(T)
        if r:
            p, _ = r
            add("depth%d_N%d_logq%d" % (T, p["N"], p["logq"]), p["N"], p["logq"], 128, p["ell"], None if p["N"] <= full_to else light)
    json.dump(inst, open(out, "w"), indent=1)
    print(len(inst), "instances ->", out)


def others():
    """Operation counts for the constructions that cannot be run. Inputs are quoted figures
    (sources in NOTES.md) and the one-core throughput measured by microbench/."""
    thr = 3.0e9                      # 30-bit modular multiplications per second, one laptop core (out/microbench.txt)
    year = 365.25 * 86400
    print("-- bootstrapped encodings (HLL23; AMZ24 with preprocessing) --")
    mul = 2.32e30                    # 64-bit multiplications for ONE Ring-GSW multiplication over BGG+ encodings (eprint 2026/2539, Table 1)
    print("one GSW multiplication over BGG+ encodings: %.3g multiplications = %.3g core-years at %.1e per second" % (mul, mul / thr / year, thr))
    print("  per attribute bit: mpk 139.24 EB, ciphertext 69.62 EB, modulus 8,184 bits, ring dimension 2^19 (same table)")
    print("  a refresh of one gate evaluates RndPad under GSW: at least one such multiplication, so this is a lower bound per gate of f")
    print("-- tree encodings (eprint 2026/2094, eq. (4)): log2 ||H|| <= c * log2(lambda*sigma) * (d*delta + d*log2(d+1)*log2(T+1)) --")
    lam, sigma = 128, 1.0
    for d, delta, logT in ((128, 7, 20), (128, 7, 30), (256, 8, 20)):
        bits = math.log2(lam * sigma) * (d * delta + d * math.log2(d + 1) * logT)
        k = bits * 38            # LWE dimension per modulus bit at 128 bits, from the caps in CAP (N / log2 q is about 38)
        n = k * bits
        t = 2 * (2 * n) * n          # t = 2mn with m >= 2 k log q = 2n (eprint 2026/1140, parameter line of its section 5)
        print("  d=%d delta=%d T=2^%d, c=1: log2 q >= %.3g bits; LWE dimension k ~ %.2g; n = k log q ~ %.2g; t = 2mn >= 4n^2 ~ %.2g; Z has n t^2 ~ %.2g columns"
              % (d, delta, logT, bits, k, n, t, n * t * t))
    print("-- the runnable leveled scheme as a plain puzzle (T0 = 1 is its cheapest point) --")
    p, c = best(1, 128)
    for name, lat in (("custom parallel chip, about 2 ns per round", 2e-9), ("one GPU, about 0.2 ms per round", 2e-4), ("one laptop core, measured 5 ms per round", 5e-3)):
        rounds = 1.0 / lat
        print("  1 s of secrecy against %s: %.2g rounds, puzzle %s, maker %.2g word operations = %.2g core-s"
              % (name, rounds, human(rounds * c["ct_bytes"]), rounds * c["enc_words"], rounds * c["enc_words"] / thr))
    print("  hash chain for comparison (leanSeal figures quoted in the timed-release note): 2.9e8 hashes, 452 B, 0.70 laptop-s per second of delay")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "table"
    if cmd == "table":
        table()
    elif cmd == "compile":
        compile_table()
    elif cmd == "others":
        others()
    elif cmd == "spec":
        spec(sys.argv[2])
