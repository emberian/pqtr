"""The cohort sizes and modelled bytes of sparse dealing in "Stock ML-KEM Keys Without a Dealer" (Appendix B.2).

    python3 -I sparse_kem.py

The dealer cohort of a sparse packed session (the least sortition probability at which, except with probability
2^-128 each, at most t winners are corrupt and at least t + yield honest validators win) and the bytes per
validator per key of the cost model. Both follow, line by line, vandermonde_cohort_params in
crates/pqtr-sparse/src/sortition.rs and SparsePackedKemCost::analyze in crates/pqtr-sparse/src/packed_kem.rs; the
constants are read from the sources, and the lines of the model that carry numbers of their own are checked to
be in the source as they are written here. The binomial tails are summed here in double precision from the
boundary outwards, without the outward rounding of the crate. Timings are not recomputed: they are printed by
the benchmark of the crate (examples/sparse_bench.rs).
"""
import re
from math import ceil, exp, lgamma, log
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
KEM = (REPO / "crates/pqtr-sparse/src/packed_kem.rs").read_text()
SORT = (REPO / "crates/pqtr-sparse/src/sortition.rs").read_text()
LIGERO = (REPO / "crates/pqtr-mpc/src/ligero.rs").read_text()
EXT = (REPO / "crates/pqtr-mpc/src/ext.rs").read_text()
OTS = (REPO / "crates/pqtr-sched/src/ots.rs").read_text()
SEC = 128
BATCH = 7_680
ML_DSA_65_SIG = 3_309                          # FIPS 204, ML-DSA-65 signature; pqtr_core::sig::SIG_LEN


def const(name, text):
    m = re.search(rf"const {name}: \w+ = ([\d_]+);", text)
    return int(m[1].replace("_", ""))


L_SLOTS, T_COLS, COL_SALT = (const(x, LIGERO) for x in ("L_SLOTS", "T_COLS", "COL_SALT"))
assert "pub const K_DEG: usize = L_SLOTS + T_COLS;" in LIGERO and "pub const Q_LEN: usize = L_SLOTS + K_DEG - 1;" in LIGERO
Q_LEN = L_SLOTS + (L_SLOTS + T_COLS) - 1
EXT_DEG, EXT_BYTES = const("EXT_DEG", EXT), const("EXT_BYTES", EXT)
N_OTS = const("N", OTS)
Q_KEM = 3329
assert "pub const TICKET_OTS: Winternitz = Winternitz::W16;" in SORT
assert "4 + 4 + 32 + 32 + 4 + 32 * merkle_depth + TICKET_SIG_BYTES" in SORT
TICKET_SIG = N_OTS + 8 + N_OTS * (192 // 4)    # Winternitz::signature_len at w = 16: seed, salt, 48 chains
for line in ("let max_ell = ((f + 2) / 2).clamp(1, 384);",
             "let max_safe_yield = (n - 2 * f).div_ceil(2).max(1);",
             "let vand = vandermonde_cohort_params(n, f, 64.min(max_safe_yield), target_sec_bits)?;",
             "let sharings_needed = chunks * (6192 + 192 + 768 + 34 * ell_pack + 180);",
             "let link_framing = (32 * merkle_depth + 32 + 16) as f64;",
             "let multiproof_nodes = ligero::T_COLS * 7;",
             "let online_bytes_per_batch = (chunks as f64) * (3.0 * 6192.0 + 2.0 * 768.0) * elem_bytes",
             "((n.saturating_sub(f + ell_pack)) as f64 / (n as f64)).clamp(0.34, 0.70);",
             "let dense_root_chain_bytes = (n as f64) * ((32 + 4 + pqtr_core::sig::SIG_LEN) as f64);"):
    assert line in KEM, line


def log2_tail(trials, p, start, step):
    """log2 of the sum of Pr[Bin(trials, p) = k] over k = start, start + step, ... (step = 1 or -1)."""
    if not 0 <= start <= trials:
        return float("-inf")
    if p >= 1.0:
        return 0.0 if step == 1 else float("-inf")
    lp, lq, mode = log(p), log(1 - p), (trials + 1) * p
    term = lambda k: lgamma(trials + 1) - lgamma(k + 1) - lgamma(trials - k + 1) + k * lp + (trials - k) * lq
    top = term(min(max(round(mode), start), trials) if step == 1 else max(min(round(mode), start), 0))
    total, k = 0.0, start
    while 0 <= k <= trials:
        t = exp(term(k) - top)
        total += t
        if t < total * 2.0 ** -70 and (k - mode) * step > 0:
            break
        k += step
    return (top + log(total)) / log(2)


def cohort(n, f, min_yield):
    """(p, t, m_min): vandermonde_cohort_params."""
    hon = n - f

    def feasible(p):
        lo, hi = 0, f                          # least t with Pr[Bin(f, p) > t] <= 2^-SEC
        while lo < hi:
            mid = (lo + hi) // 2
            lo, hi = (lo, mid) if log2_tail(f, p, mid + 1, 1) <= -SEC else (mid + 1, hi)
        m_min = lo + min_yield
        if m_min <= hon and log2_tail(hon, p, m_min - 1, -1) <= -SEC:
            return lo, m_min
        return None

    lo_p, hi_p = min(min_yield / hon, 1.0), 1.0
    for _ in range(60):
        mid = 0.5 * (lo_p + hi_p)
        lo_p, hi_p = (lo_p, mid) if feasible(mid) else (mid, hi_p)
    return (hi_p, *feasible(hi_p))


def model(n):
    """SparsePackedKemCost::analyze(n, BATCH, SEC)."""
    f = (n - 1) // 3
    ell = next(w for w in range(min(max((f + 2) // 2, 1), 384), 0, -1) if 768 % w == 0)
    bits = 12 if n + ell <= Q_KEM else 24
    min_yield = min(64, max(-(-(n - 2 * f) // 2), 1))
    p, t, m_min = cohort(n, f, min_yield)
    dealers = n * p
    expected_yield, worst_yield = max(dealers - t, min_yield), m_min - t
    chunks = -(-BATCH // ell)
    keys = chunks * ell
    sharings = chunks * (6192 + 192 + 768 + 34 * ell + 180)
    rounds, rounds_silent, rounds_dense = (ceil(sharings / y) for y in (expected_yield, worst_yield, n - f))
    elem = bits / 8
    depth = (n - 1).bit_length()
    link = 32 * depth + 32 + 16
    witness = max(rounds * ceil(dealers) * (bits // 12), 128)
    column = -(-witness // L_SLOTS) + EXT_DEG
    opening = (2 * EXT_BYTES + Q_LEN * EXT_BYTES + 2 * T_COLS + COL_SALT * T_COLS + T_COLS * -(-12 * column // 8)
               + 2 + 32 * T_COLS * 7)
    online = chunks * (3 * 6192 + 2 * 768) * elem / max(n / min(2 * (f + ell), n), 1.0)
    tickets = dealers * (4 + 4 + 32 + 32 + 4 + 32 * depth + TICKET_SIG + 32)
    explicit = min(max((n - (f + ell)) / n, 0.34), 0.70)
    overhead = online + tickets + opening
    sparse = (dealers * (rounds * explicit * elem + link) + overhead) / keys
    silent = (m_min * (rounds_silent * explicit * elem + link) + overhead) / keys
    dense = (n * (rounds_dense * explicit * elem + link) + n * (32 + 4 + ML_DSA_65_SIG) + online + opening) / keys
    return dict(f=f, ell=ell, bits=bits, dealers=dealers, t=t, m_min=m_min, expected_yield=expected_yield,
                worst_yield=worst_yield, opening=opening, sparse=sparse, silent=silent, dense=dense)


def main():
    print("== constants read from the sources")
    print(f"pre-coin opening: {L_SLOTS} slots, {T_COLS} columns, {COL_SALT}-byte column salts, q(Y) of {Q_LEN} "
          f"coefficients; K = GF(3329^{EXT_DEG}) in {EXT_BYTES} bytes")
    print(f"ticket signature (WOTS+C, w = 16, {N_OTS}-byte chains): {TICKET_SIG:,} bytes; "
          f"ML-DSA-65 signature: {ML_DSA_65_SIG:,} bytes")
    print(f"GF(3329^2): {Q_KEM**2 - 1:,} nonzero elements = 2^9 x 3^2 x 5 x 13 x 37: "
          f"{Q_KEM**2 - 1 == 2**9 * 3**2 * 5 * 13 * 37}")
    print(f"== dealer cohort at 2^-{SEC}, and bytes per validator per key in a batch of {BATCH:,} keys (model)")
    print("      n      f  ell bits  dealers      t  m_min  E[yield]  yield>=  opening B   sparse   silent    dense  ratio")
    rows = {}
    for n in (100, 2_000, 4_096, 16_384, 32_768, 65_536, 100_000):
        r = rows[n] = model(n)
        print(f"{n:>7,} {r['f']:>6,} {r['ell']:>4} {r['bits']:>4} {r['dealers']:>8.1f} {r['t']:>6,} {r['m_min']:>6,} "
              f"{r['expected_yield']:>9.1f} {r['worst_yield']:>8} {r['opening']:>10,} {r['sparse']:>8.1f} "
              f"{r['silent']:>8.1f} {r['dense']:>8.1f} {r['dense'] / r['sparse']:>6.1f}")
    # what the benchmark of the crate printed on 23 December (HANDOFF-SPARSE.md, sections 2.1 and 5.4)
    for n, dealers, t in ((2_000, 1323.5, 587), (16_384, 2819.9, 1_321), (100_000, 3242.0, 1_528)):
        assert (round(rows[n]["dealers"], 1), rows[n]["t"]) == (dealers, t), n
    for n, sparse, ratio in ((4_096, 921.6, 2.6), (16_384, 1220.4, 7.0), (100_000, 1424.7, 36.2)):
        assert (round(rows[n]["sparse"], 1), round(rows[n]["dense"] / rows[n]["sparse"], 1)) == (sparse, ratio), n
    print("the cohorts at n = 2,000, 16,384 and 100,000 and the sparse bytes and ratios at n = 4,096, 16,384 and "
          "100,000 equal those printed by the benchmark of the crate")


if __name__ == "__main__":
    main()
