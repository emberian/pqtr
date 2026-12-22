#!/usr/bin/env python3
"""Committee shuffles at M = 4,096 items of 32 bytes, n = 100 (t = 33) and n = 1,000 (t = 333).

Every figure that the paper's comparison gives for another design is printed here with its derivation.
Each line says what kind of figure it is:
  [MEASURED]  the cited paper's own measurement, at its own parameters (multiplied by M where it is per item)
  [FORMULA]   a formula or count stated in the cited paper, evaluated by us at our parameters
  [ESTIMATE]  our own count from the cited paper's description of its protocol; not the authors' figure
Page numbers are those of the PDF of the cited version (IACR ePrint or arXiv).

Run: python3 -I compare.py > compare.out
"""
from math import ceil, log2, sqrt

M, ITEM = 4096, 32          # items, bytes per item
MB, GB = 1e6, 1e9
SIZES = ((100, 33), (1000, 333))


def asynchromix(n, t):
    """HoneyBadgerMPC and AsynchroMix, IACR ePrint 2019/883 (CCS 2019)."""
    print("AsynchroMix, switching network [2019/883]")
    # p. 8, Figure 6: "for each of log^2 k iterations, evaluate a switch layer"; p. 8, Table 2: rounds log^2 k.
    # p. 10, section 5.4, of k = 4096: "144x batch reconstructions".
    layers = int(log2(M)) ** 2
    # p. 10, Table 3: a switch needs one Beaver triple and one random bit; the total 1.75 k log^2 k RanDouSha
    # is 3.5 per switch, so there are (k/2) log^2 k switches.
    switches = layers * M // 2
    # p. 8, Figure 6: [c] := [b] * ([i1] - [i2]), one multiplication per switch.
    # p. 3, section 2.2: "Each multiplication then requires the public opening of (a - x) and (b - y)".
    openings = 2 * switches
    # p. 3, Figure 2 (BatchRecPub): for t + 1 values a server sends one share to each P_j (round 1) and its
    # decoded y_i to each P_j (round 2): 2n elements for t + 1 values. p. 11: "6 is the overhead for each
    # batch reconstruction (the limit approached by 2n/(t+1))".
    per_open = 2 * n / (t + 1)
    online = openings * ITEM * per_open
    output = M * ITEM * per_open
    print(f"  layers log2(M)^2 = {layers}; switches = {switches}; opened elements online = {openings}")
    print(f"  message steps: 2 per batch reconstruction (Figure 2): {2 * layers} for the layers, {2 * layers + 2} with the output")
    print(f"  [FORMULA]  online = {openings} x {ITEM} B x 2n/(t+1) = {online / MB:.0f} MB (and {output / MB:.2f} MB for the output)")
    # p. 11, of Figure 12: "The dashed line here is y = 32 * 6 * log^2 k".
    print(f"  [FORMULA]  the authors' predicted limit, 32 x 6 x log^2 k per input: {32 * 6 * layers} B per input, {32 * 6 * layers * M / MB:.0f} MB")
    if n == 100:
        # p. 11, section 6.2: "For k = 4096 client inputs with n = 100 servers, each input requires each server
        # to transmit nearly 30 kilobytes."
        print(f"  [MEASURED] 'nearly 30 kilobytes' per input and server at k = 4096, n = 100: at most {30e3 * M / MB:.0f} MB")
    # Offline. p. 10, Table 3, per epoch: 1.75 k log^2 k RanDouSha and k log^2 k BatchRecPub.
    rds, brs = 1.75 * M * layers, M * layers
    # p. 3, Figure 3 (RanDouSha): each server deals a t-sharing and a 2t-sharing (2n elements); of the n
    # resulting pairs t + 1 are output and 2t + 1 are reconstructed "by one server each" as a check, to
    # which a server sends its two shares (2(2t + 1) elements). Per output pair, per server:
    with_check = (2 * n + 2 * (2 * t + 1)) / (t + 1)
    without = 2 * n / (t + 1)
    off_hi = (rds * with_check + brs * per_open) * ITEM
    off_lo = (rds * without + brs * per_open) * ITEM
    print(f"  offline counts (Table 3): {rds:.0f} random double sharings, {brs} opened elements")
    print(f"  [ESTIMATE] offline = {rds:.0f} x {with_check:.2f} elements x {ITEM} B + {brs} x {per_open:.2f} x {ITEM} B = {off_hi / MB:.0f} MB")
    print(f"  [ESTIMATE] the same without the degree check of Figure 3 ({without:.2f} elements per double sharing), a lower limit: {off_lo / MB:.0f} MB")
    lo, hi = online + off_lo, (30e3 * M if n == 100 else online) + off_hi
    print(f"  total, online + offline: {lo / MB:.0f} to {hi / MB:.0f} MB")
    # p. 7, section 4.4: the offline phase "makes progress only when all n nodes are responsive".
    # p. 8, section 5.1: "the combined permutation is nearly uniform"; no bound is stated.
    return layers, online, off_lo, off_hi, lo, hi


def powermix(n, t):
    print("PowerMix [2019/883]")
    per_open = 2 * n / (t + 1)
    # p. 11, section 6.2: "PowerMix requires two batch reconstructions of k shares each".
    print(f"  [FORMULA]  online = 2 x {M} x {ITEM} B x 2n/(t+1) = {2 * M * ITEM * per_open / MB:.1f} MB, in 2 batch reconstructions")
    if n == 100:
        # p. 11: "even at n = 100, only around 400 bytes are needed to mix each 32-byte message with k = 512 or higher".
        print(f"  [MEASURED] 'around 400 bytes' per message at n = 100, k >= 512: {400 * M / MB:.1f} MB")
    # p. 10, Table 3: k^2 RanDouSha and k^2 BatchRecPub per epoch. Elements per double sharing as for AsynchroMix.
    with_check = (2 * n + 2 * (2 * t + 1)) / (t + 1)
    print(f"  [ESTIMATE] offline = M^2 x ({with_check:.2f} + {per_open:.2f}) elements x {ITEM} B = {M * M * (with_check + per_open) * ITEM / GB:.1f} GB")
    # p. 8, Table 2: compute O(n + k^2) per input; p. 9: "a total of k^2/2 multiplications" per input.
    print(f"  local work: M^3/2 = {M ** 3 / 2:.2g} multiplications")


def dumbomix(n, t):
    """DumboMix, IACR ePrint 2026/1699."""
    print("DumboMix2* [2026/1699]")
    # p. 7: "the adversary is allowed to statically corrupt up to t = floor((n - 1)/3) of the n servers".
    # p. 13, section 5.1, of Figure 4 (N = 512, n in {4, ..., 31}): DumboMix1* and DumboMix2* require
    # "2.8 KB and 2.5 KB per server per input, respectively".
    print(f"  [MEASURED] 2.5 kB per server and input at N = 512 and n <= 31; times M: {2.5e3 * M / MB:.0f} MB (not measured at n = {n})")
    # p. 35, Table 4, DumboMix2*: 8.285 N^2 + N + N log L triples, 0.016 N^2 + 2N + N log L random values; L = 2.75 N.
    L = 2.75 * M
    triples = 8.285 * M * M + M + M * log2(L)
    rand = 0.016 * M * M + 2 * M + M * log2(L)
    print(f"  [FORMULA]  preprocessing: 8.285 N^2 + N + N log2 L = {triples:.2g} triples and {rand:.2g} random sharings (Table 4)")
    # p. 48, appendix K.4: communication per triple is reported in Figure 15 only (about 4 group elements and
    # 7 field elements per triple for the proofs); no byte count is stated in the text.
    print("  bytes per triple: given in a figure only (Figure 15)")
    # p. 28, appendix D.7, Algorithm 5 (AsyTriGen), lines 5 to 7 and 12: for every triple k each server i computes
    # the Pedersen commitments Ped^i_ak, Ped^i_bk, Ped^i_ck and disseminates them by reliable broadcast, which
    # sends at least the message once. Section 5, footnote 6: the evaluation uses BLS12-381 throughout; a
    # compressed point of its group G1 is 48 bytes. This counts nothing else: not the resharing of the product
    # share to every other server (line 8), not the proofs, not the shared randomness.
    low = triples * 3 * 48
    print(f"  [ESTIMATE] preprocessing, a lower limit: {triples:.2g} triples x 3 commitments x 48 B, each sent at least once by each server = {low / GB:.0f} GB")


def rpm(n, t):
    """RPM: Robust Anonymity at Scale, IACR ePrint 2022/1037."""
    print("RPM, variant 3 [2022/1037]")
    q = 15  # p. 10, section 5.2: "we implement the square network with q = 15 layers and each permutation node is initialized by Variant 2"
    # p. 10, Table 4 (three parties, 16-byte elements, MB sent per party): 5.12 at k = 10^4, 20.48 at 4 x 10^4,
    # 46.08 at 9 x 10^4. These equal (q + 1) k elements, each sent to the n - 1 other parties:
    for k, paper in ((10**4, 5.12), (4 * 10**4, 20.48), (9 * 10**4, 46.08)):
        assert abs((q + 1) * k * 16 * 2 / MB - paper) < 0.005
    # p. 10, Table 5 (k = 10^4): 10.2 MB at n = 5.
    assert abs((q + 1) * 10**4 * 16 * 4 / MB - 10.2) < 0.05
    opened = (q + 1) * M
    print(f"  opened elements: (q + 1) M = {opened} with q = {q} layers")
    print(f"  [FORMULA]  online as built, every share to every party (fits its Tables 4 and 5): {opened} x {ITEM} B x (n - 1) = {opened * ITEM * (n - 1) / MB:.0f} MB")
    print(f"  [ESTIMATE] online with batch reconstruction at 2n/(t+1) elements per value: {opened * ITEM * 2 * n / (t + 1) / MB:.0f} MB")
    # p. 10, Table 7 (three parties, t = 1, MB per server): 480 at k = 10^4, 3840 at 4 x 10^4, 12960 at 9 x 10^4:
    # exactly 2 q k^1.5 elements of 16 bytes.
    for k, paper in ((10**4, 480), (4 * 10**4, 3840), (9 * 10**4, 12960)):
        assert abs(2 * q * k**1.5 * 16 / MB - paper) < 0.5
    # p. 7, section 4.7: "the offline phase requires ... O(n k^1.5) communication". We scale Table 7 by t.
    print(f"  [ESTIMATE] offline, Table 7's 2 q k^1.5 elements of 16 B per server at t = 1, times t: {2 * q * M**1.5 * t * 16 / GB:.1f} GB")
    # p. 3: static adversary. p. 11, section 5.4: robust online phase "in a synchronous setting" with n >= 3t + 1;
    # the offline phase aborts on a failed check (Algorithm 2). p. 8, Table 1: server rounds q.


def slide(n, t):
    """SLIDE, arXiv 2608.27129."""
    print("SLIDE [arXiv 2608.27129]")
    P = M * ITEM
    # p. 9: malicious adversary, t < n/2, static, secure pairwise channels and a broadcast channel.
    # p. 11: "the computation will be rolled back at most O(n^2) times".
    # p. 26, Algorithm 12 (online): [z_1], two vectors of the payload's length, is opened to P_1; for i = 1..n,
    # P_i sends y_i (two vectors) to P_{i+1}; P_n broadcasts y_n. Every party is a permuter.
    # p. 26, Theorem 5.2: online communication O(nm + n^2), O(n) rounds.
    ordinary = 2 * P + 2 * P
    last = 2 * P * (n - 1)
    print(f"  payload M x {ITEM} B = {P} B; online rounds O(n): {n} hops")
    print("  stated without constants: Theorem 5.2, online communication O(nm + n^2) in O(n) rounds; Corollary 5.3, offline communication O(((k + l)/log k) n^2 m log m)")
    print(f"  [ESTIMATE] online, a party other than the last: shares of z_1 ({2 * P} B) and y_i ({2 * P} B) = {ordinary / MB:.1f} MB, plus one multiplication of a vector by a shared scalar and the checks")
    print(f"  [ESTIMATE] online, the last party, if its broadcast is n - 1 sends: {last / MB:.0f} MB")
    # p. 27, Corollary 5.3: offline O(((k + l)/log k) n^2 m log m) communication in total; no constants are given.
    # The count per permuter and per party is the first evaluation's reading of Algorithm 11 (p. 24 to 25) for
    # radix k = 16 and was not derived again: s = 6 rounds of M/k demultiplexers with 24 multiplications per
    # input, and 3 x 4 x s x M inner products over an 8-byte extension field, at 6.5 elements per
    # multiplication. Algorithm 11 takes a permutation from every party, so the count is times n (the first
    # evaluation multiplied by t + 1). This is the least certain figure of the comparison.
    k, s, mk, l, e = 16, 6, 24, 4, 8
    mults, ips = s * (M // k) * k * mk, 3 * l * s * M
    lo, hi = (mults * 1 + ips * e) * 6.5, (mults * e + ips * e) * 6.5
    print(f"  [ESTIMATE] offline, radix 16: {lo / MB:.0f} to {hi / MB:.0f} MB per permuter and party; times n permuters: {lo * n / GB:.1f} to {hi * n / GB:.1f} GB")
    # p. 28: "All protocols are implemented in C++ ... in the semi-honest security model."


def blinder(n, t):
    """Blinder, IACR ePrint 2020/248."""
    print("Blinder [2020/248]")
    # p. 4: t < n/4. p. 12: c1 = 2.7, c2 = 2. p. 15: with 2.7 N cells "at least 95% of the messages will be
    # successfully broadcast". p. 16, Output: the servers reconstruct two matrices A and A-hat of c1 N cells.
    # p. 12, Reconstruct: the servers "broadcast their shares". p. 42: Mersenne31, 31-bit elements (4 bytes).
    elems = ceil(ITEM * 8 / 31)
    cells = 2 * 2.7 * M * elems
    print(f"  t <= {(n - 1) // 4}; a {ITEM}-byte message is {elems} elements of 31 bits")
    print(f"  [ESTIMATE] online: 2 x 2.7 M x {elems} = {cells:.0f} opened elements x 4 B x (n - 1) = {cells * 4 * (n - 1) / MB:.0f} MB")
    print(f"  local work: {cells * M:.2g} multiplications; a client sends vectors of length sqrt(2.7 M x {elems}) = {sqrt(2.7 * M * elems):.0f}")


def karuta(n, t):
    """Karuta, IACR ePrint 2026/3154."""
    print("Karuta, a verifiable mix-net [2026/3154]")
    # p. 12, Table 1, per ballot and server, in kB: ciphertext 11.8, shuffle proof 23.0.
    per = 11.8e3 + 23.0e3
    print(f"  [MEASURED] {per / 1e3:.1f} kB per item and mix server (Table 1): {per * M / MB:.0f} MB per server for M items")
    print(f"  [ESTIMATE] privacy against t corrupt servers needs t + 1 = {t + 1} servers in sequence: {per * M * (t + 1) / GB:.1f} GB of public data")


for n, t in SIZES:
    print(f"===== n = {n}, t = {t}; 2n/(t+1) = {2 * n / (t + 1):.2f}; 2n/(n-2t) = {2 * n / (n - 2 * t):.2f}")
    res = asynchromix(n, t)
    powermix(n, t)
    dumbomix(n, t)
    rpm(n, t)
    slide(n, t)
    blinder(n, t)
    karuta(n, t)
    if n == 100:
        layers, online, off_lo, off_hi, lo, hi = res
        ours_online = 61 * (M // 2) * ITEM * 2
        print("  the three factors between AsynchroMix's online formula and ours (61 layers, one opening per switch, systematic symbols):")
        print(f"    {layers}/61 = {layers / 61:.2f}; 2 openings for 1; 2n/(t+1) = {2 * n / (t + 1):.2f} elements per value for 2: {2 * n / (t + 1) / 2:.2f}; product {layers / 61 * 2 * n / (t + 1):.1f}")
        print(f"    {online / MB:.0f} MB / {layers / 61 * 2 * n / (t + 1):.1f} = {ours_online / MB:.1f} MB of shares and symbols for the layers (measured, with the output, the public randomness and the check: 8.79 MB)")
        # This work's message steps: 61 layers, the public randomness and the output are 63 reconstructions. A
        # reconstruction on the systematic symbols takes 3 steps; one that falls back adds the request for the
        # remaining symbols and the two steps that send them (2 + 3 when the systematic positions withhold, since
        # then no check is sent; 3 + 3 when wrong symbols force the check first).
        rec = 61 + 2
        print("  this work, message steps after the input deadline (systematic symbols, 61 layers):")
        print(f"    {rec} reconstructions x 3 = {rec * 3}; if t validators withhold, {rec} x (2 + 1 + 2) = {rec * 5} with {rec} timers; at most {rec} x (3 + 1 + 2) = {rec * 6}")
    print()
