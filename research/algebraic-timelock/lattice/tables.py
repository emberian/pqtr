"""Print the measurement tables of NOTES.md from out/*.json and out/est_*.jsonl.

usage: python3 tables.py
"""
import collections
import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def bench():
    print("### bench.py: one ciphertext, depth T (state d bits)\n")
    print("| N | log2 q | w | ell | d | T | bits/round model | measured (rms) | final noise / (q/4), log2 | words per gate | extract words | setup words | encrypt words | ciphertext | extract CPU s | correct |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for f in sorted(glob.glob(os.path.join(HERE, "out", "bench_*.json")), key=lambda p: json.load(open(p))["N"]):
        r = json.load(open(f))
        w = lambda ph: r[ph]["pointwise"] + r[ph]["butterfly"]
        print("| %d | %d | %d | %d | %d | %d | %.2f | %s | %.1f / %.1f | %.3g | %.3g | %.3g | %.3g | %.3g MB | %s | %s |" % (
            r["N"], round(r["log2_q"]), r["w"], r["ell"], r["d"], r["T"], r["model_bits_per_round"],
            ("%.2f" % r["measured_bits_per_round_rms"]) if "measured_bits_per_round_rms" in r else "n/a (T=1)",
            r["log2_decrypt_noise_max"], r["log2_q_over_4"], r["extract_words_per_gate"], w("extract"), w("setup"), w("encrypt"),
            r["ciphertext_bytes"] / 1e6, r["extract"].get("cpu_seconds", "(wall %s)" % r["extract"]["seconds"]), r["correct"]))
    print()


def puzzles():
    print("### puzzle.py: compiled plain puzzle, T0*T1 = 8 rounds, d = 128\n")
    print("| N | log2 q | T0 | T1 | maker CPU s (setup + T1 encryptions) | maker words | puzzle (bit-packed) | solver CPU s | solver words | solver's public matrices CPU s | correct |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for f in sorted(glob.glob(os.path.join(HERE, "out", "puzzle_*.json")), key=lambda p: json.load(open(p))["T0"]):
        r = json.load(open(f))
        if "maker_cpu_seconds" not in r:
            continue
        print("| %d | %d | %d | %d | %.1f (%.1f + %.1f) | %.3g | %.1f MB | %.1f | %.3g | %.1f | %s |" % (
            r["N"], round(r["log2_q"]), r["T0"], r["T1"], r["maker_cpu_seconds"], r["setup_cpu_seconds"], r["pgen_cpu_seconds"],
            r["maker_words"], r["puzzle_bytes_packed"] / 1e6, r["solve_cpu_seconds"], r["solver_words"],
            r["solver_public_matrices_cpu_seconds"], r["correct"]))
    print()


def est():
    print("### lattice-estimator: log2 of the cost, ternary secret, error width 3.2, 2^25 samples\n")
    print("| n | log2 q | usvp | bdd | dual | dual_hybrid | bdd_hybrid | MATZOV min | Core-SVP usvp | Core-SVP dual_hybrid |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    by = collections.OrderedDict()
    for f in ("est_small.jsonl", "est_large.jsonl"):
        p = os.path.join(HERE, "out", f)
        if not os.path.exists(p):
            continue
        for line in open(p):
            r = json.loads(line)
            by.setdefault(r["tag"], {})[r["attack"]] = r
    rows = []
    for tag, a in by.items():
        n, lq = tag[1:].split("_logq")

        def g(k):
            r = a.get(k)
            if r is None:
                return "not run"
            if "error" in r:
                return "error"
            return "%.1f" % r["log2_rop"] if r["log2_rop"] is not None else "inf"
        fin = [a[k]["log2_rop"] for k in ("usvp", "bdd", "dual", "dual_hybrid", "bdd_hybrid") if k in a and a[k].get("log2_rop") is not None]
        rows.append((int(n), int(lq), "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            n, lq, g("usvp"), g("bdd"), g("dual"), g("dual_hybrid"), g("bdd_hybrid"), ("%.1f" % min(fin)) if fin else "-", g("rough_usvp"), g("rough_dual_hybrid"))))
    for _, _, line in sorted(rows):
        print(line)
    print()


if __name__ == "__main__":
    bench()
    puzzles()
    est()
