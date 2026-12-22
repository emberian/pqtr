#!/usr/bin/env python3
"""Every figure of the paper's cost table and of its appendix on other settings, from the saved runs.

Reads n100.out, n100-silent.out and n1000.out beside this file and prints each figure with the lines it
is taken from. Sums are sums of the megabytes the runs print (three decimals), rounded half up.
Run: python3 -I table.py > table.out
"""
import math, pathlib, re
from decimal import Decimal as D, ROUND_HALF_UP

here = pathlib.Path(__file__).resolve().parent

def runs(name):
    out = {}
    for block in (here / name).read_text().split("$ pq-shuffle ")[1:]:
        cmd, body = block.split("\n", 1)
        r = {}
        for phase, rest in re.findall(r"MB\s+(\w+)\s+total\s+(.*)", body):
            total, fields = re.match(r"([\d.]+) \(mean\s+[\d.]+\)(.*)", rest).groups()
            r[phase] = {"total": D(total)}
            for k, v in re.findall(r"(board values|\w+)\s+([\d.]+)", fields):
                r[phase][k] = D(v)
        r["steps"] = int(re.search(r"online (\d+) message steps", body).group(1))
        r["fallbacks"] = int(re.search(r"(\d+) openings needed", body).group(1))
        r["chain"] = D(re.search(r"chain, posted by all senders: ([\d.]+)", body).group(1))
        r["asks"] = D(re.search(r"off the chain: ([\d.]+)", body).group(1))
        out[cmd.strip()] = r
    return out

def q(x, places="0.01"):
    return D(x).quantize(D(places), rounding=ROUND_HALF_UP)

a, s, k = runs("n100.out"), runs("n100-silent.out"), runs("n1000.out")

print("TABLE 2: MB sent by one validator, M = 4,096, n = 100, t = 33 (n100.out)")
cols = [("full", "100 4096 40 mac 1"), ("on n - t", "100 4096 40 mac 1 majority"),
        ("systematic", "100 4096 40 mac 1 systematic"), ("16-byte items", "100 4096 40 mac 1 16 systematic"),
        ("2^-64", "100 4096 64 mac 1 systematic")]
rows = [
    ("setup: keys, MAC keys", lambda r: r["setup"]["total"]),
    ("preprocessing: shares and opened values (values + board values)", lambda r: r["prep"]["values"] + r["prep"]["board values"]),
    ("preprocessing: seals, paths, signed roots", lambda r: r["prep"]["sealing"] + r["prep"]["paths"] + r["prep"]["roots"]),
    ("masks to senders, sent", lambda r: r["masks"]["total"]),
    ("online: shares and symbols", lambda r: r["online"]["values"]),
    ("online: MACs", lambda r: r["online"]["macs"]),
    ("sent, total (setup + preprocessing + masks + online)", lambda r: sum(r[p]["total"] for p in ("setup", "prep", "masks", "online"))),
    ("received from senders", lambda r: r["asks"]),
]
for name, f in rows:
    places = "0.1" if name.startswith("sent, total") else "0.01"
    print(f"  {name:<66}" + "  ".join(f"{q(f(a[c]), places):>7}" for _, c in cols))
print(f"  {'message steps after the input deadline':<66}" + "  ".join(f"{a[c]['steps']:>7}" for _, c in cols))
print("  columns: " + ", ".join(n for n, _ in cols))
full = a["100 4096 40 mac 1"]
print("\nIF t VALIDATORS WITHHOLD (n100-silent.out; full reconstruction has nothing to fall back to)")
print("  A reconstruction that falls back starts with a request for the remaining symbols, from each validator")
print("  whose timer has expired to all. The single process does not send it (src/online.rs, after the first")
print("  wave), so the run's step count lacks it; each fallback adds one message step here.")
for name, c in (("on n - t", "100 4096 40 mac 1 majority withhold"), ("systematic", "100 4096 40 mac 1 systematic withhold")):
    r = s[c]
    print(f"  {name:<12} online {q(r['online']['total'])} MB, {r['fallbacks']} of 63 reconstructions fell back; message steps:"
          f" {r['steps']} measured + {r['fallbacks']} requests = {r['steps'] + r['fallbacks']}")
print(f"  {'full':<12} online {q(full['online']['total'])} MB, {full['steps']} message steps (the run without withholding)")
print("  per reconstruction that falls back: the optimistic steps (2 on n - t symbols, 3 on the systematic symbols),")
print("  then the request, the remaining shares and the remaining symbols")
print(f"  on n - t symbols, at most 63 x (2 + 3) = {63 * 5} steps; on the systematic symbols, if wrong symbols force the check")
print(f"  as well, at most 63 x (3 + 3) = {63 * 6} steps; if the systematic positions withhold, no check is sent: 63 x (2 + 3) = {63 * 5}")

sysr = a["100 4096 40 mac 1 systematic"]
print("\nTEXT, n = 100")
print(f"  total, systematic: {q(sum(sysr[p]['total'] for p in ('setup', 'prep', 'masks', 'online')), '0.1')} MB; preprocessing {q(sysr['prep']['total'], '0.1')} MB; online {q(sysr['online']['total'], '0.1')} MB; online, full {q(full['online']['total'])} MB")
print(f"  signed roots in preprocessing: {q(sysr['prep']['roots'])} MB; received from senders {q(sysr['asks'], '0.1')} MB")
opened = 61 * 2048 * 32
print(f"  one opened element per exchanged element: 61 layers x 2,048 switches x 32 B = {opened:,} B = {q(D(opened) / 10**6, '0.1')} MB")
n, t = 100, 33
print(f"  elements sent per opened value: full 2n/(n-2t) = {2 * n / (n - 2 * t):.1f}, on n - t symbols 2(n-t)/(n-2t) = {2 * (n - t) / (n - 2 * t):.1f}, systematic 2")
pv = sysr["prep"]["values"] + sysr["prep"]["board values"]
print(f"  preprocessing per switch and element: {q(pv)} MB / {q(D(opened) / 10**6, '0.001')} MB = {q(pv * 10**6 / opened)} elements; online, systematic: {q(sysr['online']['values'] * 10**6 / opened)}")
print(f"  steps: (61 layers + public randomness + output) = 63 reconstructions; x 2 = {63 * 2}, x 3 = {63 * 3}; 83 layers: {85 * 3}")
print(f"  a validator's answer to a sender: 32-byte share + 16-byte tag = {32 + 16} bytes; an ML-KEM-768 ciphertext is 1,088 bytes")
print(f"  16-byte items: second preimage among 4,096 targets of a 128-bit hash: 2^{128 - 12}")
print("\nAPPENDIX, other settings at n = 100 (n100.out)")
r = a["100 4096 40 mac 1 24 systematic"]
print(f"  24-byte items, total: {q(sum(r[p]['total'] for p in ('setup', 'prep', 'masks', 'online')), '0.1')} MB")
r = a["100 4096 40 signed 1"]
print(f"  signed online messages, full reconstruction: online {q(r['online']['total'], '0.1')} MB, of which signed roots {q(r['online']['roots'], '0.1')} MB")
r = a["100 4096 40 mac 1 fault systematic"]
print(f"  one identified fault in preprocessing: {q(r['prep']['total'], '0.1')} MB of preprocessing in place of {q(sysr['prep']['total'], '0.1')} MB")
print(f"  senders publish on the log, all together: {q(sysr['chain'], '0.1')} MB = 4,096 x (68 + 644) B = {4096 * (68 + 644):,} B")
print("    a reservation: 4-byte slot + 32-byte root + 32-byte key commitment = 68 B; a masked input: 4 + 608 (one-time signature) + 32 = 644 B")

print("\nAPPENDIX, n = 1,000, t = 333, GF(2^10), 26 elements per item (n1000.out)")
r = k["1000 4096 40 mac 12 systematic"]
six = k["1000 4096 6x mac 1 systematic"]
vals = r["prep"]["values"] + r["prep"]["board values"]
over12 = r["prep"]["sealing"] + r["prep"]["paths"] + r["prep"]["roots"]
over1 = six["prep"]["sealing"] + six["prep"]["paths"] + six["prep"]["roots"]
print(f"  online {q(r['online']['total'], '0.1')} MB in {r['steps']} steps; preprocessing shares and opened values {q(vals, '0.1')} MB")
print(f"  seals, paths and signed roots of twelve parts: {q(over12, '0.1')} MB; one twelfth: {q(over12 / 12, '0.1')} MB; the same three in the 6-layer run in one part: {q(over1, '0.1')} MB")
prep1 = vals + over12 / 12
total = r["setup"]["total"] + prep1 + r["masks"]["total"] + r["online"]["total"]
print(f"  preprocessing restated for one part: {q(prep1, '0.1')} MB; setup {q(r['setup']['total'], '0.1')} MB; total {q(total, '0.1')} MB")
check = math.ceil((15 + math.ceil(256 / 10)) * 10 / 8)
print(f"  the check: 15 combinations and a 256-bit hash are {15 + math.ceil(256 / 10)} elements of 10 bits, {check} B, to 999 validators in 63 reconstructions: {q(D(check * 999 * 63) / 10**6, '0.1')} MB")
print(f"  one ML-DSA-65 signature (3,309 B) to 999 validators: {q(D(3309 * 999) / 10**6, '0.1')} MB; signed roots in setup and preprocessing (one part): {q(r['setup']['roots'] + six['prep']['roots'], '0.1')} MB, {q((r['setup']['roots'] + six['prep']['roots']) / total * 100, '1')} % of the total")
n, t = 1000, 333
elements = (61 * 2048 + 4096) * 26 + 26
by = D(elements) * 10 / 8 * D(2 * n) / (n - 2 * t)
macs = D(16 * 999 * 2 * 63)
print(f"  full reconstruction, computed and not measured: {elements:,} opened elements x 10/8 B x 2n/(n-2t) = {q(by / 10**6, '0.1')} MB, and MACs {q(macs / 10**6, '0.1')} MB: about {q((by + macs) / 10**6, '1')} MB")

print("\nTABLE 1, floor: ceil(log2(M!) / (M/2))")
for m in (1024, 4096, 16384):
    f = math.lgamma(m + 1) / math.log(2) / (m / 2)
    print(f"  M = {m}: {f:.2f} -> {math.ceil(f)}")
