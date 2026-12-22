#!/usr/bin/env python3
"""Numbers of "One Master Key for Every Future Block", from their sources.

    python3 -I numbers.py > numbers.out          (run in this directory, inside the repository)

Reads the constants of crates/pqtr-c1/src/params.rs, the two saved measurements beside this file
(bench-n100.out: one run of the example c1v2_bench; prof-pool.out: pqtr-prof on reserved cores; each file names
its commands), docs/c1/v2/small-dealing-proof/bounds.out (sizes by the implementation's formulas) and
docs/c1/v2/scripts/bound_terms.out (the statistical terms of the secrecy bound) and the saved outputs of the
lattice estimator under docs/c1/scripts/rerun/out/. Everything else is arithmetic on those values, written out
below. Standard library only.
"""
import json
import math
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))


def read(*parts):
    with open(os.path.join(ROOT, *parts)) as fh:
        return fh.read()


def c(n):
    return f"{n:,}"


def mib(b):
    return b / 2**20


# ---- parameter sets, from params.rs ------------------------------------------------------------
src = read("crates", "pqtr-c1", "src", "params.rs")


def profile(name):
    body = src.split(f"pub const {name}: Self = Self {{")[1].split("};")[0]
    out = {}
    for key, val in re.findall(r"(\w+):\s*([0-9a-fx_.]+)", body):
        val = val.replace("_", "")
        out[key] = int(val, 16) if val.startswith("0x") else (float(val) if "." in val else int(val))
    return out


P = {"P-R4096": profile("P_R4096"), "P-R4096-N2000": profile("P_R4096_N2000")}
for k in ("d", "sigma_s_deal", "sigma_r", "nu_u1"):
    P["P-R4096-N2000"].setdefault(k, P["P-R4096"][k])
SETS = {"P-R4096": (100, 33), "P-R4096-N2000": (2000, 666)}

print("== parameter sets (crates/pqtr-c1/src/params.rs)")
for name, p in P.items():
    n, f = SETS[name]
    qb = p["q_bits"]
    q = p["q"]
    beta = 1 << p["beta_bits"]
    M = -((-(q - 1)) // (2 * beta))
    print(f"{name}: n = {n}, f = {f}, committee 2f + 1 = {2*f+1}, echo quorum n - f = {n-f}, n - 2f = {n-2*f}")
    print(f"  d = {p['d']}; q = 2^{qb} - {2**qb - q}; q mod 2d = {q % (2*p['d'])}; beta = 2^{p['beta_bits']}; M = {M}")
    print(f"  Q = 2^{p['log2_releases']}; sigma_s = {p['sigma_s_deal']:.2f}; sigma_p = 2^{math.log2(p['sigma_p_deal']):.2f};"
          f" sigma_p' = 2^{math.log2(p['sigma_p_prime_deal']):.2f}; sigma_r = {p['sigma_r']:g}")
    print(f"  bits dropped: {p['nu_u1']}, {p['nu_u2']}, {p['nu_v']}; slack covered {p['gamma_dec']}; m_h = {p['min_honest_dkg_dealers']}")
    elem = p["d"] * qb // 8
    mpk = 64 + elem
    u1 = p["d"] * (qb - p["nu_u1"]) // 8
    u2 = p["d"] * (qb - p["nu_u2"]) // 8
    v = 256 * (qb - p["nu_v"]) // 8
    print(f"  one ring element {c(elem)} B; three mask shares {c(3*elem)} B; master public key 64 + {c(elem)} = {c(mpk)} B")
    print(f"  ciphertext, key part: u0 {c(elem)} + u1 {c(u1)} + u2 {c(u2)} + v {v} = {c(elem+u1+u2+v)} B")
    years = 2 ** p["log2_releases"] / (365.25 * 86400)
    print(f"  budget at one assignment per second: {years:,.0f} years")
    p.update(n=n, f=f, mpk=mpk, kem=elem + u1 + u2 + v)

# ---- combinatorics -----------------------------------------------------------------------------
print("== counts")
for name, p in P.items():
    n, f, q = p["n"], p["f"], p["q"]
    sets = math.comb(n - 1, f + 2)
    line = f"{name}: log2 C(n-1, f+2) = {math.log2(sets):.1f}"
    for label, L in (("pool", 13056), ("key generation", 8576)):
        t = 1
        while sets * L**t * 2**192 > q**t:
            t += 1
        line += f"; t1 ({label}, L = {c(L)}) = {t}"
    print(line)
    print(f"  two sets of 2f + 1 = {2*f+1} among {n} share at least {2*(2*f+1)-n} (f = {f});"
          f" two sets of n - f = {n-f} share at least {2*(n-f)-n} = n - 2f")
print(f"replicated sharing at n = 100: C(99, 33) = 2^{math.log2(math.comb(99, 33)):.1f} keys per validator")
print(f"sets of f + 2 accepting four projected combinations at n = 2000: 2^(1831.6 - 8 * 62) = 2^{math.log2(math.comb(1999, 668)) - 496:.0f}")

# ---- the run at n = 100 ------------------------------------------------------------------------
b = read("docs", "lattice-tibe-checks", "bench-n100.out")


def val(key, cast=float):
    m = re.search(re.escape(key) + r"\s*[=~]\s*([0-9.]+)", b)
    assert m, key
    return cast(m.group(1))


def traffic(kind):
    m = re.search(rf"^\s*{kind}: (\d+) x (\d+)", b, re.M)
    return int(m.group(2))


print("== sizes at n = 100 (bench-n100.out)")
assert val("mpk_bytes", int) == P["P-R4096"]["mpk"]
kem = int(re.search(r"KEM (\d+)", b).group(1))
assert kem == P["P-R4096"]["kem"]
print(f"master public key {c(val('mpk_bytes', int))} B; ciphertext, key part {c(kem)} B (both equal to the formulas above)")
pre, echo, rel = traffic("pre"), traffic("echo"), traffic("rel")
print(f"signed messages: syndrome share {c(pre)} B, echo {c(echo)} B, key share {c(rel)} B; sent after the decision {c(pre+echo+rel)} B")
print(f"signature {c(int(re.search(r'pre_msg_bytes = \d+ \(\+ (\d+) signature', b).group(1)))} B")
print(f"posted key {c(val('posted_key_bytes', int))} B; transaction that records it {c(val('tx_done_bytes', int))} B;"
      f" decision certificate {c(val('decision_cert_bytes', int))} B")
kh, ke, kr = val("dkg.header_bytes", int), val("dkg.envelope_bytes", int), val("dkg.received_per_validator", int)
print(f"key generation: header {c(kh)} B, ciphertext {c(ke)} B, received per validator 100 x ({c(kh)} + {c(ke)}) = {c(kr)} B = {mib(kr):.2f} MiB")
assert kr == 100 * (kh + ke)
ph, pe, pr, ps = (val("prep.header_bytes", int), val("prep.envelope_bytes", int),
                  val("prep.received_per_validator", int), val("prep.sent_per_dealer", int))
assert pr == 67 * (ph + pe)
print(f"pool: header {c(ph)} B, ciphertext {c(pe)} B, received per validator 67 x ({c(ph)} + {c(pe)}) = {c(pr)} B = {mib(pr):.2f} MiB;"
      f" sent per committee member {mib(ps):.2f} MiB")
print(f"extraction: syndrome and key shares received per validator {val('release.received_per_validator_all_shares')} MiB;"
      f" echoes received 100 x {c(echo)} B = {mib(100*echo):.2f} MiB (2000 x {c(echo)} B = {mib(2000*echo):.2f} MiB)")
print("== times of the run at n = 100, shared machine (bench-n100.out)")
print(f"key generation, all validators {val('dkg.wall_s')} s; one pool, all validators {val('prep.wall_s')} s")
m = re.search(r"op.certify_w_ms = ([0-9.]+) \((\d+) messages, (\d+) off", b)
print(f"certify w {m.group(1)} ms ({m.group(2)} shares, {m.group(3)} wrong); combine {val('op.combine_ms')} ms")
print(f"check of a recorded key {val('posted_key.verify_ms_per_validator'):.2f} ms; encrypt {val('op.encrypt_ms'):.2f} ms;"
      f" decrypt {val('op.decrypt_ms'):.2f} ms; evidence {val('evidence.verify_ms_each')} ms")
m = re.search(r"op.mldsa65_sign_ms = ([0-9.]+), verify_ms = ([0-9.]+)", b)
print(f"ML-DSA-65 sign {m.group(1)} ms, verify {m.group(2)} ms")

# ---- reserved cores ----------------------------------------------------------------------------
pp = read("docs", "lattice-tibe-checks", "prof-pool.out")
print("== times on one reserved core (prof-pool.out)")


def pool(n, threads):
    rows = re.findall(rf"n={n} dealings=(\d+) threads={threads}: ([0-9.]+) s wall, ([0-9.]+) CPU-s, ([0-9.]+) ms CPU per dealing", pp)
    return [(int(a), float(w), float(cpu), float(ms)) for a, w, cpu, ms in rows]


r1, r3 = pool(100, 1), pool(100, 3)
print(f"n = 100, pool of {r1[0][0]} dealings, one core: {', '.join(f'{w:.3f}' for _, w, _, _ in r1)} s;"
      f" per dealing {sum(ms for *_, ms in r1)/len(r1):.2f} ms; three cores, elapsed: {sum(w for _, w, _, _ in r3)/len(r3):.3f} s")
hd = [float(x) for x in re.findall(r"n=100 dealings=67: hashing the headers .*?, ([0-9.]+) ms per dealing", pp)]
print(f"  of which header digest and signature {sum(hd)/len(hd):.2f} ms per dealing")
d100 = float(re.search(r"c1-prep-deal P-R4096 n=100: ([0-9.]+) CPU-s per call", pp).group(1))
print(f"  one dealing, dealer: {d100:.3f} s")
(k, w, cpu, ms), = pool(2000, 1)
h2000 = float(re.search(r"n=2000 dealings=96: hashing the headers .*?, ([0-9.]+) ms per dealing", pp).group(1))
d2000 = float(re.search(r"c1-prep-deal P-R4096-N2000 n=2000: ([0-9.]+) CPU-s per call", pp).group(1))
print(f"n = 2000, {k} dealings of one pool, one core: {ms:.2f} ms per dealing, of which header digest and signature {h2000:.2f} ms;"
      f" 1333 x {ms:.2f} ms = {1333*ms/1000:.1f} s; one dealing, dealer: {d2000:.2f} s")

# ---- sizes by formula --------------------------------------------------------------------------
bo = read("docs", "c1", "v2", "small-dealing-proof", "bounds.out")
print("== sizes by formula (docs/c1/v2/small-dealing-proof/bounds.out, the lines of the proof as built)")


def built(tag):
    line = [l for l in bo.splitlines() if tag in l and "M = " in l][0]
    g = re.search(r"header\s+([\d,]+) ->\s+([\d,]+).*?envelope ([\d,]+) -> ([\d,]+); received per validator ([\d.]+ \w+) -> ([\d.]+ \w+).*?sent per dealer ([\d.]+ \w+) -> ([\d.]+ \w+)", line)
    return g.groups()


for tag, label in (("P-R4096           n =  100 Prep", "pool, n = 100"), ("P-R4096-N2000     n = 2000 Prep", "pool, n = 2000"),
                   ("P-R4096-N2000     n = 2000 DKG", "key generation, n = 2000")):
    h0, h1, e0, e1, r0, r1_, s0, s1 = built(tag)
    print(f"{label}: header {h1} B, ciphertext {e1} B, received per validator {r1_}, sent per dealer {s1};"
          f" with 384 polynomials per block: header {h0} B, received {r0};"
          f" header ratio {int(h0.replace(',', ''))/int(h1.replace(',', '')):.1f}")
h, e = 267791, 102336
assert c(h) in bo and c(e) in bo
print(f"n = 2000: 1333 x ({c(h)} + {c(e)}) = {c(1333*(h+e))} B = {mib(1333*(h+e)):.1f} MiB")
g = 42 * 667 * 62 / 8
print(f"n = 2000: masked combinations 42 x 667 elements of 62 bits = {g/1000:.0f} kB of a header of {h/1000:.0f} kB;"
      f" 1333 x that = {mib(1333*g):.1f} MiB")
print(f"n = 2000 (formulas above): master public key {c(P['P-R4096-N2000']['mpk'])} B; ciphertext, key part {c(P['P-R4096-N2000']['kem'])} B")

# ---- the bound ---------------------------------------------------------------------------------
bt = read("docs", "c1", "v2", "scripts", "bound_terms.out")
print("== statistical terms (docs/c1/v2/scripts/bound_terms.out)")
for name in P:
    blk = bt.split(name + ":")[1].split("P-R4096-N2000:")[0] if name == "P-R4096" else bt.split(name + ":")[1]
    tot = re.search(r"statistical total, new dealing proof: 2\^(-[0-9.]+)", blk).group(1)
    nh = re.search(r"N_h 2\^([0-9.]+); N_h eps_L 2\^(-[0-9.]+)", blk).groups()
    el = re.search(r"eps_L 2\^(-[0-9.]+)", blk).group(1)
    print(f"{name}: total 2^{tot} (2^{float(tot):.1f}); honest proofs 2^{nh[0]} (2^{float(nh[0]):.0f}) at 2^{el} (2^{float(el):.1f}) each: 2^{nh[1]}")

# ---- hardness estimates ------------------------------------------------------------------------
print("== lattice estimator, saved outputs (docs/c1/scripts/rerun/out/): lowest estimate over the attacks, in bits")


def est(fname, want):
    rows = [json.loads(l) for l in read("docs", "c1", "scripts", "rerun", "out", fname).splitlines() if l.strip()]
    rows = [r for r in rows if want in r["tag"] and r.get("log2_rop") is not None]
    full = min(r["log2_rop"] for r in rows if not r["attack"].startswith("rough"))
    rough = {r["attack"]: r["log2_rop"] for r in rows if r["attack"].startswith("rough")}
    return full, min(rough.values()), rough


for label, items in (
    ("key: RLWE, dimension 4096, width sigma_0", (("c1v2_ek_sigma0.jsonl", "P-R4096 ek"), ("c1v2_n2000_ek_sigma0.jsonl", "P-R4096-N2000 ek"))),
    ("ciphertext: RLWE, width 1", (("v2_ct_full.jsonl", "P-R4096 ct"), ("c1v2_n2000_ct_full.jsonl", "P-R4096-N2000 ct"))),
    ("short kernel vector of [1 | a | b - beta] at norm 2 B_z", (("c1v2_msis_variants.jsonl", "P-R4096 MSIS at twice"), ("c1v2_msis_variants.jsonl", "P-R4096-N2000 MSIS at twice"))),
):
    parts = []
    for fname, want in items:
        full, rough, each = est(fname, want)
        parts.append(f"default model {full:.1f}, Core-SVP {rough:.1f} (" + ", ".join(f"{k[6:]} {v:.1f}" for k, v in each.items()) + ")")
    print(f"{label}: n = 100: {parts[0]}; n = 2000: {parts[1]}")
full, rough, _ = est("v2_r2048.jsonl", "")
tags = sorted({json.loads(l)["tag"] for l in read("docs", "c1", "scripts", "rerun", "out", "v2_r2048.jsonl").splitlines() if l.strip()})
for t in tags:
    f2, r2, _ = est("v2_r2048.jsonl", t)
    print(f"degree 2048: {t}: default model {f2:.1f}, Core-SVP {r2:.1f}")
