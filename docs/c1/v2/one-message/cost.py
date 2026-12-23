#!/usr/bin/env python3
"""Bytes per validator per key for docs/c1/v2/one-message.md section 8.  Run: python3 -I cost.py > cost.out

The size model is fitted to the measured messages of the scheme as built (papers/lattice-tibe/main.tex,
table "Sizes and times"): at n = 100 a header of 12,863 B and an envelope of 100,168 B per dealer, 7.22 MiB
per pool; at n = 2000, 267,791 B and 102,336 B, 470.5 MiB. Those figures predate the 32 n bytes of key
commitments of usable.md E4; they are left out here so that every row is comparable with 7.22 MiB, and the
last line says what E4 adds. Every row other than the first is an ESTIMATE from this model, not a run.

  header   = SIG + t1 (f+1) qb + blocks (384 + 4 f) qb + 130
  envelope = elems ring + blocks 384 qb + fixed(n)        (fixed = 616 B at n = 100, 1,152 B at n = 2000)
"""
import math

MiB = float(1 << 20)
D = 4096
SIG = 3309


def ring(qbits):
    return D * qbits / 8


PROF = {
    100: dict(f=33, t1=6, qbits=61, fixed=616, committee=67, after_sent=104041, after_recv=9.60 + 0.33),
    2000: dict(f=666, t1=42, qbits=62, fixed=1152, committee=1333),
}


def header(n, qbits, blocks):
    p = PROF[n]
    qb = qbits / 8
    return SIG + p["t1"] * (p["f"] + 1) * qb + blocks * (384 + 4 * p["f"]) * qb + 130


def envelope(n, qbits, elems, blocks):
    return elems * ring(qbits) + blocks * 384 * qbits / 8 + PROF[n]["fixed"]


for n in (100, 2000):
    p = PROF[n]
    h, e = header(n, p["qbits"], 2), envelope(n, p["qbits"], 3, 2)
    print(f"model check n = {n}: header {h:,.0f} B, envelope {e:,.0f} B, pool {p['committee'] * (h + e) / MiB:.2f} MiB")


def v2_after(n, qbits):
    """omega, echo and zeta, as built: 34,691 + 3,427 + 65,923 B at n = 100, 61 bits."""
    om = ring(qbits) + SIG + 150
    ec = 3427
    ze = 2 * ring(qbits) + SIG + 126
    return om + ec + ze, (n - 1) * (om + ze) / MiB + (n - 1) * ec / MiB


def c1pp_after(n, qbits):
    msg = ring(qbits) + SIG
    return msg, (n - 1) * msg / MiB


ROWS = []
QN = {100: 63, 2000: 65}           # params.out section 4


def row(label, n, qbits, elems, blocks, dealers, k, after, cert_built=0.0, cert_poster=0.0, msgs=3):
    h, e = header(n, qbits, blocks), envelope(n, qbits, elems, blocks)
    deal = dealers * (h + e) / MiB / k
    sent, recv = after
    ROWS.append((label, n, qbits, deal, cert_built, cert_poster, sent, recv, msgs))


for n in (100, 2000):
    p = PROF[n]
    q0 = p["qbits"]
    c = p["committee"]
    # 1. the scheme as built
    row("as built (C1 v2)", n, q0, 3, 2, c, 1, v2_after(n, q0))
    # 2. as built with several pools per session (tail.out section 2); the identity block needs one more
    #    bit of its own width (Lemma G on the index-2 sublattice), which moves no modulus bit
    if n == 100:
        cfgs = [(100, 4, 3.62), (100, 8, 6.00)]
    else:
        cfgs = [(1333, 64, 2.50), (2000, 150, 3.25)]
    for dealers, k, bits in cfgs:
        qb = q0 + math.ceil(bits)
        row(f"as built, {k} pools per session ({dealers} dealers)", n, qb, 3, 2, dealers, k, v2_after(n, qb))
    # 3. the one-message variant: wide pair + 8 dealt narrow pairs (params.out: gadget b = 2^11, l = 3,
    #    five uniform columns), narrow pairs two per proof block
    qn = QN[n]
    elems, blocks, wcols = 2 + 2 * 8, 1 + 4, 1 + 8
    cert_b = n * (wcols * ring(qn) + SIG) / MiB
    cert_p = (n * wcols * ring(qn) / n + wcols * ring(qn) + 3 * (p["f"] + 1) * qn / 8 + n * (SIG + 64)) / MiB
    row("one message (C1'')", n, qn, elems, blocks, c, 1, c1pp_after(n, qn), cert_b, cert_p, 1)
    for dealers, k, bits in cfgs:
        qb = qn + math.ceil(bits)
        cert_b = n * (wcols * ring(qb) + SIG) / MiB
        cert_p = (wcols * ring(qb) * 2 + 3 * (p["f"] + 1) * qb / 8 + n * (SIG + 64)) / MiB
        row(f"one message, {k} pools per session ({dealers} dealers)", n, qb, elems, blocks, dealers, k,
            c1pp_after(n, qb), cert_b, cert_p, 1)

print()
print("Per validator per key. 'certify W': the one-message variant certifies its syndromes before the decision,")
print("either as the prototype does (every validator broadcasts its shares) or by one poster with a fingerprint")
print("(section 6.6). 'after': what follows the decision. 'total' uses the poster form; in brackets, as built.")
hdr = f"{'':58s} {'q':>3s} {'dealing':>9s} {'certify W':>17s} {'after: sent':>12s} {'received':>9s} {'msgs':>4s} {'total':>18s}"
for n in (100, 2000):
    print(f"\nn = {n}")
    print(hdr)
    for label, nn, qb, deal, cb, cp, sent, recv, msgs in ROWS:
        if nn != n:
            continue
        tot_p = deal + cp + recv
        tot_b = deal + cb + recv
        cert = f"{cb:6.2f} / {cp:5.2f}" if cb else f"{'-':>15s}"
        print(f"{label:58s} {qb:3d} {deal:8.3f}M {cert:>17s} {sent:11,.0f}B {recv:8.2f}M {msgs:4d} "
              f"{tot_p:8.2f}M [{tot_b:7.2f}]")
print()
for n in (100, 2000):
    p = PROF[n]
    print(f"usable.md E4 key commitments add {p['committee'] * 32 * n / MiB:.2f} MiB to each pool of the scheme as built at n = {n}"
          f" ({32 * n} B per header), divided by k like the rest of the dealing.")
