#!/usr/bin/env python3
"""Prior committee shuffles at M = 4,096 items of 32 bytes, n = 100 and 1,000.

Each line evaluates a formula or a description from the paper named. None of
these figures is the authors' own unless the line says "measured". Sources:
  AsynchroMix, PowerMix   IACR ePrint 2019/883: Fig. 2, Fig. 6, Tables 2 and 3, section 6.2
  SLIDE                   arXiv 2608.27129: Algorithms 11 and 12, Theorem 5.2
  RPM                     IACR ePrint 2022/1037: sections 4.6, 4.7, Tables 4 to 7
  DumboMix                IACR ePrint 2026/1699: Table 1, Table 4, section 5.1
  Blinder                 IACR ePrint 2020/248: Table 1, sections 3.2.3 and 4.1
  Karuta                  IACR ePrint 2026/3154: Tables 1 and 2
Assumptions that are ours: 9.8 elements sent per random double sharing in
AsynchroMix's offline phase (5.9 without its check); 6.5 elements per
multiplication and 8-byte extension elements in SLIDE's offline phase;
batched public reconstruction where a paper opens values plainly.

Run: python3 -I compare.py > compare.out
"""
from math import log2, sqrt, ceil
M = 4096; ITEM = 32
MB = 1e6
def brp(n, t): return 2*n/(t+1)          # BatchRecPub elements sent per server per opened element (hbMPC Fig. 2)
for n, t in ((100, 33), (1000, 333)):
    print(f"===== n={n} t={t}  2n/(t+1)={brp(n,t):.3f}  2n/(n-2t)={2*n/(n-2*t):.3f}")
    L = int(log2(M))**2
    opens = L*M
    b = opens*ITEM*brp(n, t)
    print(f"AsynchroMix switch: layers={L} openings={opens} online={b/MB:.1f} MB (+output {M*ITEM*brp(n,t)/MB:.2f} MB); dashed-line formula 32*6*log^2k*k={32*6*L*M/MB:.1f} MB; measured ~30KB*k={30e3*M/MB:.0f} MB (n=100 only)")
    rds = 1.75*M*L; brs = M*L
    per_rds = (2*n + 2*(2*t+1))/(t+1)
    print(f"  offline: RanDouSha outputs={rds:.0f} BatchRecPub={brs} ; est elements/RanDouSha output={per_rds:.2f} -> {rds*per_rds*ITEM/MB:.0f} MB + {brs*brp(n,t)*ITEM/MB:.0f} MB = {(rds*per_rds+brs*brp(n,t))*ITEM/MB:.0f} MB")
    print(f"PowerMix: online 2 opens/input = {2*M*ITEM*brp(n,t)/MB:.2f} MB; measured 400B*k={400*M/MB:.2f} MB; local k^3/2={M**3/2:.3g} mults; offline k^2={M*M} RanDouSha+BatchRecPub -> {(M*M*(per_rds+brp(n,t)))*ITEM/1e9:.2f} GB")
    P = M*ITEM
    c = t+1
    print(f"SLIDE: payload P={P} B; ordinary party 2P (open z1 to P1)={2*P/MB:.3f} MB; permuter +2P; last permuter broadcast 2P*(n-1)={2*P*(n-1)/MB:.1f} MB; total/n approx={(n*2*P+(c-1)*2*P+(n-1)*2*P)/n/MB:.3f} MB; hops: all-n={n}, t+1={c}")
    for k, s, Mk in ((2, 23, 0), (16, 6, 24), (64, 4, 88)):
        l = 4; e = 8
        mats = s*M//k
        mults = mats*k*Mk
        ips = 3*l*s*M
        lo = (mults*1 + ips*e)*6.5; hi = (mults*e + ips*e)*6.5
        print(f"  SLIDE offline k={k}: s={s} matrices={mats} demux mults={mults} inner products={ips}; per permuter per party {lo/MB:.1f}-{hi/MB:.1f} MB; x{c} permuters = {lo*c/1e9:.2f}-{hi*c/1e9:.2f} GB")
    q = 15
    o3 = (q+1)*M
    print(f"RPM V3: openings={(q+1)*M}; naive (n-1) fanout={o3*ITEM*(n-1)/MB:.1f} MB; batched={o3*ITEM*brp(n,t)/MB:.1f} MB; offline elements 2*q*k^1.5*t={2*q*M**1.5*t:.4g} -> {2*q*M**1.5*t*16/1e9:.2f} GB @16B, {2*q*M**1.5*t/1e9:.3f} GB @1B; local offline q*t*k^2={q*t*M*M:.3g}; local online q*k^1.5={q*M**1.5:.3g}/element")
    print(f"RPM V2: openings={2*M}; naive={2*M*ITEM*(n-1)/MB:.1f} MB; batched={2*M*ITEM*brp(n,t)/MB:.2f} MB; offline 2*t*k^2={2*t*M*M:.4g} elements = {2*t*M*M*16/1e9:.1f} GB @16B; local offline t*k^3={t*M**3:.3g}")
    Lb = 2.75*M
    for name, opens in (("DumboMix2* (3L + 3N)", 3*Lb+3*M), ("DumboMix2 (2L)", 2*Lb)):
        print(f"{name}: openings~{opens:.0f} -> {opens*ITEM*brp(n,t)/MB:.1f} MB; measured 2.5KB/input -> {2.5e3*M/MB:.1f} MB")
    print(f"  DumboMix2* triples={8.285*M*M+M+M*14:.4g} rand={0.016*M*M+2*M+M*14:.4g}; DumboMix1* triples={0.035*M*M+3*M:.4g} rand={8.266*M*M+1:.4g}; SwitchNet triples={M*L} rand={M+M*L/2:.0f}")
    print(f"  local scalar mults N*L per vector={M*Lb:.3g}")
    tb = (n-1)//4
    for Lf in (8, 9):
        ent = 2*2.7*M*Lf
        print(f"Blinder (t<n/4: t<={tb}) L={Lf}: opened entries={ent:.0f}; naive bytes={ent*4*(n-1)/MB:.1f} MB; client vec len={sqrt(2.7*M*Lf):.1f}; client->server {3*ceil(sqrt(2.7*M*Lf))*4} B; local mults={ent*M:.3g}")
    mix = t+1
    print(f"Karuta: per mixer per item 34.8 KB -> {34.8e3*M/MB:.1f} MB per mixer; {mix} mixers -> {34.8e3*M*mix/1e9:.2f} GB; prove {0.132*M:.0f} s/mixer (1 core), verify {0.059*M:.0f} s/mixer; chain prove {0.132*M*mix/3600:.1f} h; verify all {0.059*M*mix/3600:.1f} core-h")
    print(f"2025/658 extrapolated proof per item over {mix} layers (70 + 27*r KB): {sum(70+27*r for r in range(mix))/1e3:.1f} MB; ciphertext in {(768+2304*mix)/1e3:.1f} KB")
print("checks: RPM T7 k=1e4: ", 2*15*1e4**1.5*16/1e6, "MB (paper 480); k=4e4:", 2*15*4e4**1.5*16/1e6, "(3840); k=9e4:", 2*15*9e4**1.5*16/1e6, "(12960)")
print("RPM T4 k=1e4 n=3:", 16*1e4*16*2/1e6, "MB (paper 5.12); n=5:", 16*1e4*16*4/1e6, "(10.2); n=7:", 16*1e4*16*6/1e6, "(15.3); k=160000:", 16*160000*16*2/1e6, "(87.92)")
print("RPM T6 k=1000:", 2*1e6*16/1e6, "(32); k=10000:", 2*1e8*16/1e6, "(3200)")
print("Hastad bound as quoted by SLIDE, q=15, m=4096: m^(1-5/4)*(log2 m)^5 =", 4096**(-0.25)*12**5)
print("for orientation only: 61 layers x M/2 swaps x 32 B x 2n/(n-2t) [1 opened value/swap], n=100:", 61*2048*32*200/34/1e6, "MB")
