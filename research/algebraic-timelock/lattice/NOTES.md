# Lattice time-lock puzzles: what exists, why none is implemented, and a measured prototype

Lane notes, 21 December 2026. Question: can a lattice puzzle give a maker cost sublinear in the delay, and is it fairer to ordinary hardware than a hash chain?

Tags. `[READ id, lines a–b of N]`: I read those lines of the extracted text of the paper with that ePrint id. `[RAN script]`: output of a script in this directory (raw outputs in `out/`). `[INFERRED]`: my reasoning. `[RECALL]`: from memory, unchecked. Wall-clock figures were taken on a twelve-core Apple M2 Max laptop that other jobs were loading to a load average of 55 to 250, so I report CPU seconds and operation counts and treat wall time as unusable.

---

## 0. Verdict

1. **No lattice puzzle with a sublinear maker can be run, and the gap is not small.** Sublinear generation needs key-homomorphic evaluation of unbounded depth with encodings whose size does not grow with depth. Two ways to get that exist on paper. Refreshing encodings by evaluating FHE over them costs at least 2.3 × 10³⁰ word multiplications per gate, with 70 exabytes of ciphertext per input bit (§2.1). Tree encodings avoid the refresh and give no parameters; their own bound gives a modulus above 10⁵ bits and a public matrix with about 10⁶⁰ columns (§2.2).
2. **The variant that does run has a linear maker, and a link of it costs megabytes where a hash chain's costs one hash.** I built it: leveled key-homomorphic delay encryption over a ring, compiled to a plain puzzle with the hash chain of eprint 2026/2306. At parameters the lattice estimator puts at 128 bits it is correct and its noise follows the model within 0.2 bits per level (§4). Its ciphertext grows faster than the square of the depth (about T^2.4 from depth 1 to 64), so the cheapest choice is depth one per link, and then a link costs the maker 9.9 MB and 4 × 10⁷ word operations (§4.3). Measured on the same eight rounds, the maker's CPU time is 9.3 s with eight links of depth one, 25 s with four of depth two and 61 s with two of depth four (§4.2). Against an adversary with a parallel chip, one second of secrecy would take about 5 PB and 7 × 10⁶ core-seconds to make, where a hash chain takes 452 B and 0.70 laptop-seconds; the chip latency in that figure is my guess (§6.4).
3. **It is the least fair family, and this is structural.** In every lattice construction the delay is the depth of a plain function f that is assumed sequential; the lattice part makes the solver evaluate f under encodings, which is 10⁶ to 10³⁰ times more work per step and is wide, not deep. I checked this on the prototype: a solver that runs the plain chain and then multiplies the per-round matrices in a balanced tree obtains bit-identical encodings (§6.2). On one core the encoded round is 7 × 10⁵ times slower than the plain round at depth one and 6 × 10⁹ times at depth sixteen (§6.3). A hash chain's honest step is its sequential step; its gap is the chip gap alone (6.6 assumed).
4. **There is no known lattice route that avoids homomorphic evaluation** (§7). A maker's shortcut for an iterated map has only ever come from a hidden group order (quantum-broken for every group with unique encodings), from an endomorphism-ring trapdoor (the isogeny puzzle), or from evaluating the map under an encoding.
5. **What lattices offer that nothing else post-quantum does is delay encryption**: one long public computation per session opens every ciphertext addressed to that session, and a maker pays one encryption whatever the delay (§8). That needs a party who runs the session computation, and the unbounded-depth encodings of point 1.

---

## 1. The constructions

Notation: f is a public function on d bits with step circuit of size |f| and depth δ; f^T is its T-fold iterate; T is the delay in steps of f. In all of them the sequentiality assumption is about the plain f.

| Construction | Maker | Solver, per step of f | Lattice assumption | Sequentiality assumption |
|---|---|---|---|---|
| AMZ, preprocessing model | one input encoding of a reusable garbled circuit, poly(λ)·\|x\|·\|y\| | one gate-by-gate key-homomorphic evaluation with a refresh after every gate | circular small-secret LWE | "any sequential function f" |
| AMZ, plain model | √T blocks: a garbling of a circuit that runs FHE.Eval of f^√T, √T FHE key pairs and partial encodings | FHE evaluation of f^√T, and the key-homomorphic evaluation of that FHE evaluation | the same, plus LWE | the same |
| Bitansky–Garg | T^ε·s: LFE keys for (garble ∘ f^(T^(1−ε))), T^ε Yao garbled circuits, recursively | LFE decryption of each block | circular LWE through any depth-independent LFE | a worst-case non-parallelisable language in bounded space |
| Tree encodings (AMR 2025/339; III; IV) | delay encryption: poly(λ, d, \|f\|, log T) | EvalH: T steps over iterated encodings, no refresh | decomposed LWE | "a space-bounded iterative sequential function"; or small-secret circular decomposed LWE |
| Abram–Roy–Simkin | delay encryption from BGG+ ABE: ciphertext linear in the depth | BGG+ evaluation; then every ciphertext of the session opens in NC¹ | LWE, sub-exponential modulus-to-noise ratio | a delay function |
| This lane's prototype (§3) | √T is not reached: T1 ciphertexts of depth T0, cost rising in T0 | d·ℓ²·k·N slot products per round | Ring-LWE with a modulus that grows by 10 to 15 bits per level | the plain f |

Sources and exact statements.

- **AMZ compiler.** PSetup garbles C^T, where C(b, x, m, z, i) returns (b, f(x), m, z, i+1) until i = T+1 and then m or x ⊕ z. PGen encodes (0, x, m, 0, 1) for random x, m and publishes (x̃, r, ⟨r, m⟩ ⊕ s). PSolve evaluates the garbled circuit `[READ 2025/047, lines 686–766 of 1,493]`. Its Theorem 4.1 reduces an adversary of depth o(T) to computing f^T(x) in depth o(T): the delay is the depth of f^T and nothing else. Reusable security is Definition 3.6: the adversary's first phase sees pp, the second has depth o(T) `[READ 2025/047, lines 432–445]`.
- **The reusable garbled circuit** is Hsieh–Lin–Luo, used through its Theorem 3.10 as restated by AMZ: |C̃| = poly(λ)·|y|, |x̃| = poly(λ)·|x|·|y|, |rGC.Eval| = poly(λ)·|C| `[READ 2025/047, lines 500–512]`; in HLL it is Corollary 20 `[READ 2023/1716, lines 2449–2475 of 3,079]`. HLL's evaluation (Construction 2) does, for each gate, one BGG+ gate evaluation, RemoveNoise (round away the error), and a bootstrapping term c_circ·H where H = EvalRndPad(A_circ, A′_i, S) is the BGG+ evaluation, on the bits of the circular GSW ciphertext S, of the GSW evaluation of the rounding function `[READ 2023/1716, lines 447–720, 1642–1665, 1749–1770, 1845–1912]`.
- **AMZ plain model** (their Section 6): the garbled circuit C itself contains "c ← FHE.Eval(pk_i, Γ_i, c_i)" where Γ_i computes f^√T, and the solver alternates FHE.Eval with rGC.Eval `[READ 2025/047, lines 905–1010]`. So the unbounded-depth machinery is applied to an FHE evaluation of f, not to f.
- **Bitansky–Garg**: LFE key for f = E ∘ S_M^√t (run √t steps, output a garbling of the state), √t Yao gadgets converting a garbled state into the next LFE ciphertext; composing the encoding with itself gives t^ε `[READ 2024/1815, lines 1–30, 60–235 of 1,638]`. Cost per step is at least that of the depth-independent LFE, which is HLL's.
- **Tree encodings.** Iterated key equation: G·M_{f_i}·P_x + Z·H_{f_i,x} = f^(T)(x)_i·G, with EvalM in poly(λ, |f|, d, log T), EvalH in poly(λ, |f|, d, T), and ‖H‖ ≤ (λσ)^O(dδ + d·log(d+1)·log(T+1)) `[READ 2026/2094, lines 487–520 of 1,851]`. Delay encryption (Section 4.3): setup publishes {M_{f_i}}; a ciphertext for session α carries, for each output bit i and each b, z_{i,b} ≈ s_{i,b}ᵀZ and c_{i,b} ≈ s_{i,b}ᵀG(M_{f_i}P_α − bI)G⁻¹(U_{i,b}) + (q/2)L_{i,b}, and a garbling of the constant function; extraction is EvalH `[READ 2026/2094, lines 945–1075]`. No bootstrapping: "does not impose a bound on the circuit depth and is not based on bootstrapping" `[READ 2026/2093, lines 1–20 and 108–113 of 1,538]`.
- **Its security statement is about running time, not depth.** Definition 4.1 quantifies over adversaries "whose online running time is at most T", and Theorem 4.6 reduces to that `[READ 2026/2094, lines 887–903, 1124–1158]`. As written, nothing is claimed against a parallel solver.
- **Abram–Roy–Simkin**: in BGG+ the evaluation on ciphertexts is a linear map M that depends only on (mpk, f, x), so a per-session fast key fsk = sk_fᵀ·M exists; "their ciphertext scales linearly with the depth of the delay function", and for HLL "their construction does not allow for the type of quick decryption we need" `[READ 2024/769, lines 484–520, 1755–1870 of 3,276]`. The prototype below is this route with leveled ring encodings.
- **Sequential functions on offer.** A hash; f_A(x) = G⁻¹(Ax) of Lai–Malavolta; the universal function of Jaques–Montgomery–Rosie–Roy `[READ 2025/047, lines 584–622]`. The bounded-norm form of the Lai–Malavolta assumption is broken: solutions of norm O(√m)^(log_k T) in depth Õ(k·log_k T), i.e. polylogarithmic depth for quasi-polynomial norm `[READ 2023/1880, lines 8–24 of 416]`; the exact (binary) form is not attacked `[READ 2024/540, lines 116–185 of 1,630]`. JMRR is "theoretical in nature and not competitive" by its own abstract `[READ 2020/755, lines 8–30 of 2,142]`. Tree Encodings IV builds one from circular decomposed LWE, with hardness "running for T/O(log λ) steps" `[READ 2026/2094, lines 143–160]`.
- **The 2026/2306 compiler applies to a lattice puzzle with public setup** `[INFERRED]`. It needs a symmetric puzzle with setup that is reusable-secure against an adversary with a generation oracle (its Definition 7), and gives generation (T0 + T1)·poly and solving T0·T1·poly in the QROM (Theorem 6) `[READ 2026/2306, lines 918–1010 and 2390–2402 of 3,139]`. AMZ's Definition 3.6 hands the adversary pp itself, which is stronger than an oracle; AMZ encrypts one bit, so λ instances or a hash of λ solutions are needed. The compiled maker then runs the T0-step setup itself, which for HLL is T0·|f| refreshes (§2.1).

---

## 2. Why nothing is implemented

### 2.1 Refreshing encodings (HLL; AMZ; Bitansky–Garg)

The one published cost of "FHE evaluated over BGG+ encodings" is the baseline in Suegami's implementation paper: **a single Ring-GSW multiplication, as a Boolean circuit over BGG+ encodings, at 128 bits: modulus 8,184 bits, ring dimension 2¹⁹, 139.24 EB of public key and 69.62 EB of ciphertext per attribute bit, 2.32 × 10³⁰ 64-bit multiplications and 1.54 × 10²⁵ digit decompositions to evaluate.** "The baseline is implemented but cannot be run end to end at these parameters" `[READ 2026/2539, lines 96–118 and 1764–1842 of 2,937]`. The GSW side of that estimate is deliberately small (ring dimension 2,048, one 44-bit prime).

- An HLL refresh of one gate evaluates the rounding function under GSW, so it contains at least one such multiplication. **2.32 × 10³⁰ multiplications per gate of f is a lower bound**; at the 3 × 10⁹ modular multiplications per second I measured on one core that is 2.5 × 10¹³ core-years `[RAN depth_model.py others]`, `[INFERRED]`.
- The maker's input encoding contains the encoding of the circular ciphertext S, so "encryption time log T" is at least tens of exabytes per input bit `[INFERRED from the same table]`.
- In AMZ's plain model the circuit being refreshed gate by gate is an FHE evaluation of f, a further factor of the size of a bootstrapped FHE gate as a Boolean circuit.
- A lookup-table method for BGG+ encodings cuts the Boolean simulation by poly(log B) at a poly(B) larger key, "without resorting to bootstrapping" `[READ 2025/1870, lines 1–45, 66–104 of 3,770]`; the branching-program scheme of 2026/2539 avoids FHE and is leveled, "our modulus bit size grows linearly in T" `[READ 2026/2539, lines 280–287]`. Neither removes the depth dependence.
- The depth-unbounded ABE of HLL rests on evasive circular LWE, which has counterexamples `[READ 2026/2094, lines 64–72]`. The garbling and LFE used for puzzles need only circular small-secret LWE.

### 2.2 Tree encodings

No parameters are given. Putting d = 128, δ = 7, T = 2²⁰ and λσ = 128 into the bound on ‖H‖ with the hidden constant set to one gives log₂ q ≥ 1.3 × 10⁵. An LWE dimension k near 38 per modulus bit (the ratio my estimator runs give at 128 bits, §5) is 5 × 10⁶; n = k·log q ≈ 7 × 10¹¹; and with m ≥ 2k·log q `[READ 2026/1140, line 1296 of 1,672]`, t = 2mn ≥ 4n² ≈ 2 × 10²⁴, so Z ∈ Z_q^(k × nt²) has about 2 × 10⁶⁰ columns `[RAN depth_model.py others]`, `[INFERRED]`. The constants are surely loose. The shape is not: the encoding dimension is a polynomial of degree five in n. A serious estimate needs the authors' concrete analysis, which does not exist yet.

### 2.3 What can be run

Leveled encodings, where the modulus pays for every level. §3–§4 build and measure them; they cannot give a sublinear maker (§4.3).

---

## 3. What I built

`ringkh.py` (about 430 lines, numpy under `sage -python`):

- R_q = Z_q[X]/(X^N + 1), q a product of k primes below 2³⁰, elements kept in the NTT domain; an RNS gadget with balanced base-2^w digits, ℓ = k·⌈31/w⌉.
- Encodings c = s·(A + x·g) + e of a small integer x. Linear maps are free. A multiplication a·b is c_ab = x_b·c_a − c_b·G⁻¹(A_a), with public matrix A_ab = −A_b·G⁻¹(A_a).
- A toy round function on d bits, one multiplication per bit per round: y_i = mux(x_{i+1}; x_{i+2}, x_i), a rotation by three, and a round constant. **It stands in for a sequential function. I make no claim that it is one.** It is close to the cheapest possible round (one multiplication per state bit), so every cost below is a lower bound for a real f.
- Delay encryption in the shape of Tree Encodings IV §4.3: for output bit i and each b the ciphertext carries s·(A_out,i·G⁻¹(u) + b·u) + e + (q/2)·label_{i,b} for fresh uniform u; the evaluated encoding of output bit i removes the first term exactly when b equals the output bit.
- `puzzle.py`: the base puzzle draws a fresh 128-bit α, two independent 128-bit labels per output bit, and binds the 16-byte solution to all d selected labels by one hashed pad per position; then the chain compiler of 2026/2306 §4.2 (puzzle i+1 masked by a hash of solution i).
- `bench.py` (noise per round, operation counters), `prefix_attack.py` (§6.2), `depth_model.py` (parameters and costs by depth, estimator instances, costs of what cannot be run), `tables.py`, and `microbench/` (Rust, the solver's inner loop on one core).

Two things the build taught, both about digits `[RAN bench.py]`:

- Decomposing residues in [0, p) gives a top digit of non-zero mean; measured growth was 16.6 bits per round against 13.9 expected (N = 1024, w = 8), and decryption failed.
- The half-open digit set [−B/2, B/2) gives every digit polynomial a mean of −1/2, a multiple of 1 + X + … + X^(N−1); the error grows coherently in the slot nearest X = 1. Measured 14.1 against 11.0 (N = 4096, w = 4), and decryption failed. A symmetric digit set with public pseudo-random tie-breaks restores 10.9.

What it is not: there is no written security proof (§9), no noise flooding, one error width (3.2) everywhere, no constant-time code, and the wire format is fixed-width words.

---

## 4. Measurements

### 4.1 One ciphertext

`[RAN bench.py; python3 tables.py]`. "Words" are modular multiplications of 30-bit residues: slot products plus NTT butterflies. CPU seconds are of the numpy prototype; the n = 8192 row was run before CPU time was recorded and shows wall time under load.

<!-- BENCH:BEGIN -->
| N | log2 q | w | ell | d | T | bits/round model | measured (rms) | final noise / (q/4), log2 | words per gate | extract words | setup words | encrypt words | ciphertext | extract CPU s | correct |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1024 | 150 | 8 | 20 | 8 | 8 | 13.87 | 13.68 | 124.4 / 148.0 | 1.48e+07 | 9.5e+08 | 8.19e+08 | 1.67e+07 | 3.76 MB | 8.627 | True |
| 2048 | 30 | 4 | 8 | 128 | 1 | 9.71 | n/a (T=1) | 22.2 / 28.0 | 1.07e+06 | 1.37e+08 | 1.21e+08 | 5.02e+07 | 9.89 MB | 1.198 | True |
| 4096 | 90 | 4 | 24 | 8 | 6 | 11.00 | 10.92 | 77.4 / 88.0 | 5.84e+07 | 2.8e+09 | 2.46e+09 | 5.54e+07 | 10.7 MB | 20.068 | True |
| 8192 | 180 | 6 | 36 | 8 | 10 | 13.79 | 13.66 | 152.6 / 178.0 | 5.53e+08 | 4.42e+10 | 3.91e+10 | 3.43e+08 | 65.6 MB | (wall 969.913) | True |
<!-- BENCH:END -->

- **Noise growth per round**: 13.68, 10.92 and 13.66 bits measured against 13.87, 11.00 and 13.79 from the model log₂(√2·√(ℓ·N·4^w/12)). The model is what `depth_model.py` uses.
- **Work per multiplication gate**, counted and matching the formula 2ℓ²kN + (ℓ²k + ℓk)(N/2)·log₂N: 1.1 × 10⁶ at depth one, 5.5 × 10⁸ at depth ten.
- **Work and depth of one solver round** (d gates, independent of each other). On the encodings: d·ℓ²·k·N slot products, all at depth one, then an adder tree of depth ⌈log₂ ℓ⌉ + 3. The digit matrices G⁻¹(A) and their transforms depend on public matrices only and are computed once for all puzzles. At the depth-one parameters with d = 128 that is **1.7 × 10⁷ multiplications at multiplicative depth one**.

### 4.2 The compiled puzzle, eight rounds in total

`[RAN puzzle.py]`, d = 128, parameters at or above 128 bits by §5.

<!-- PUZZLE:BEGIN -->
| N | log2 q | T0 | T1 | maker CPU s (setup + T1 encryptions) | maker words | puzzle (bit-packed) | solver CPU s | solver words | solver's public matrices CPU s | correct |
|---|---|---|---|---|---|---|---|---|---|---|
| 2048 | 30 | 1 | 8 | 9.3 (1.3 + 8.0) | 5.22e+08 | 79.2 MB | 16.2 | 1.35e+09 | 1.1 | True |
| 4096 | 60 | 2 | 4 | 25.2 (9.7 + 15.5) | 1.91e+09 | 158.3 MB | 49.0 | 6.02e+09 | 9.5 | True |
| 4096 | 90 | 4 | 2 | 61.2 (50.4 + 10.7) | 7.71e+09 | 166.3 MB | 103.5 | 2.25e+10 | 46.8 | True |
<!-- PUZZLE:END -->

- **The maker's cost rises with the depth of a link**: 9.3, 25.2 and 61.2 CPU seconds for the same eight rounds. The puzzle doubles in size from T0 = 1 to T0 = 2.
- The operation counts agree with `depth_model.py` within 15% (for example 7.7 × 10⁹ counted against 7.6 × 10⁹ modelled at T0 = 4), so the table of §4.3 extrapolates a checked model.
- The Python prototype is slow in absolute terms; the Rust inner loop does a depth-one round in 5 ms on one core (§6.3). The plain eight-round chain takes 0.2 ms in pure Python.
- The solver also needs the public matrices of every wire (last column), computed once per setup.

### 4.3 Cost against depth: there is no sublinear regime

`[RAN depth_model.py table]`, d = 128, smallest ring dimension that the estimator caps of §5 allow, digit width chosen for the smallest ciphertext.

<!-- DEPTH:BEGIN -->
    d = 128 state bits. One round = one multiplicative level.
         T       N   w    k   ell  log2q bits/rd ciphertext   enc words  round words  extract wds
         1    2048   4    1     8     30    9.71    9.89 MB     4.2e+07     1.37e+08     1.37e+08
         2    4096   8    2     8     60   14.21    39.6 MB    1.93e+08     5.87e+08     1.17e+09
         4    4096   8    3    12     90   14.50    83.1 MB    4.35e+08     1.93e+09      7.7e+09
         8    8192   8    5    20    150   15.37     436 MB    2.42e+09     1.85e+10     1.48e+11
        16    8192   3    7    77    210   11.34    2.19 GB     1.3e+10     3.74e+11     5.98e+12
        32   16384   3   14   154    420   12.34    17.3 GB    1.18e+11      6.3e+12     2.02e+14
        64   32768   2   28   448    840   12.61     200 GB    1.37e+12     2.24e+14     1.44e+16
       128  131072   8   84   336   2520   19.40     1.8 TB    1.38e+13     1.67e+15     2.14e+17
       256  no ring dimension up to 131072 admits the modulus
       512  no ring dimension up to 131072 admits the modulus
<!-- DEPTH:END -->

Ciphertext and encryption cost grow by a factor of 2 to 12 per doubling of the depth, 2 × 10⁴ from depth 1 to depth 64 (log q, ℓ and N each grow with it). Depth 256 needs a ring dimension above 131,072. So in the chain compiler, raising the depth T0 of a link always costs the maker more than adding links `[RAN depth_model.py compile]`:

<!-- COMPILE:BEGIN -->
    maker cost in word operations for total depth T = T0 * T1 (d = 128): setup(T0) + T1 * enc(T0); bytes = T1 * ct
    T=   64  T0=1: 2.8e+09 wds, 633 MB | T0=2: 7.2e+09 wds, 1.27 GB | T0=4: 1.4e+10 wds, 1.33 GB | T0=8: 1.5e+11 wds, 3.48 GB | T0=16: 5.3e+12 wds, 8.76 GB | T0=32: 1.8e+14 wds, 34.6 GB | T0=64: 1.3e+16 wds, 200 GB
    T=  256  T0=1: 1.1e+10 wds, 2.53 GB | T0=2: 2.6e+10 wds, 5.06 GB | T0=4: 3.5e+10 wds, 5.32 GB | T0=8: 2.1e+11 wds, 13.9 GB | T0=16: 5.5e+12 wds, 35.1 GB | T0=32: 1.8e+14 wds, 138 GB | T0=64: 1.3e+16 wds, 799 GB | T0=128: 1.9e+17 wds, 3.6 TB
    T= 1024  T0=1: 4.3e+10 wds, 10.1 GB | T0=2: 1e+11 wds, 20.3 GB | T0=4: 1.2e+11 wds, 21.3 GB | T0=8: 4.4e+11 wds, 55.8 GB | T0=16: 6.1e+12 wds, 140 GB | T0=32: 1.8e+14 wds, 554 GB | T0=64: 1.3e+16 wds, 3.2 TB | T0=128: 1.9e+17 wds, 14.4 TB
    T= 4096  T0=1: 1.7e+11 wds, 40.5 GB | T0=2: 4e+11 wds, 81 GB | T0=4: 4.5e+11 wds, 85.1 GB | T0=8: 1.4e+12 wds, 223 GB | T0=16: 8.6e+12 wds, 561 GB | T0=32: 1.9e+14 wds, 2.22 TB | T0=64: 1.3e+16 wds, 12.8 TB | T0=128: 1.9e+17 wds, 57.6 TB
<!-- COMPILE:END -->

The cheapest lattice puzzle of this kind is T0 = 1: a hash chain whose every link carries a 9.9 MB lattice ciphertext. The lattice contributes nothing a link of plain hashing would not.

---

## 5. Security estimates

`[RAN ../../../docs/c1/scripts/rerun/est.py]` on malb/lattice-estimator (commit 6876cd0) under SageMath 10.9; instances in `out/est_spec_*.json`, raw output in `out/est_*.jsonl`. LWE with ternary secret, error width 3.2, 2²⁵ samples, dimension n equal to the ring dimension. MATZOV cost model for the five attack columns and their minimum, Core-SVP (0.292β) for the last two. For n ≥ 16384 only usvp, bdd and dual were run; the meet-in-the-middle hybrid, Arora–Ge and BKW were not run at any size. Where the hybrids were run they change the minimum by less than one bit.

<!-- EST:BEGIN -->
| n | log2 q | usvp | bdd | dual | dual_hybrid | bdd_hybrid | MATZOV min | Core-SVP usvp | Core-SVP dual_hybrid |
|---|---|---|---|---|---|---|---|---|---|
| 1024 | 25 | 139.7 | 137.7 | 143.2 | 136.8 | 137.8 | 136.8 | 112.7 | 110.6 |
| 1024 | 26 | 134.1 | 132.2 | 137.2 | 131.3 | 132.2 | 131.3 | 106.9 | 104.8 |
| 1024 | 27 | 128.8 | 127.0 | 131.9 | 126.2 | 127.0 | 126.2 | 101.3 | 99.8 |
| 1024 | 28 | 123.9 | 122.3 | 126.6 | 121.8 | 122.3 | 121.8 | 96.1 | 95.2 |
| 2048 | 52 | 132.5 | 131.5 | 134.5 | 131.3 | 131.5 | 131.3 | 104.0 | 102.8 |
| 2048 | 54 | 127.2 | 126.3 | 129.2 | 126.3 | 126.3 | 126.3 | 98.4 | 97.8 |
| 2048 | 56 | 122.5 | 121.5 | 124.2 | 121.8 | 121.5 | 121.5 | 93.4 | 92.9 |
| 4096 | 90 | 154.4 | 153.8 | 156.2 | 153.9 | 153.8 | 153.8 | 125.8 | 125.0 |
| 4096 | 104 | 132.2 | 131.5 | 133.4 | 132.0 | 131.5 | 131.5 | 102.5 | 101.9 |
| 4096 | 107 | 128.1 | 127.6 | 129.6 | 128.2 | 127.6 | 127.6 | 98.1 | 97.8 |
| 4096 | 110 | 124.4 | 123.9 | 125.7 | 124.5 | 124.0 | 123.9 | 94.3 | 94.0 |
| 8192 | 180 | 154.8 | 154.4 | 156.2 | 155.0 | 154.4 | 154.4 | 125.3 | 124.7 |
| 8192 | 210 | 131.0 | 130.8 | 132.4 | 131.6 | 130.8 | 130.8 | 100.2 | 100.1 |
| 8192 | 216 | 127.1 | 126.9 | 128.4 | 127.7 | 126.9 | 126.9 | 96.1 | 96.1 |
| 8192 | 222 | 123.5 | 123.3 | 124.8 | 124.0 | 123.3 | 123.3 | 92.3 | 92.3 |
| 16384 | 420 | 131.7 | 131.5 | 132.8 | not run | not run | 131.5 | 99.9 | not run |
| 16384 | 430 | 128.4 | 128.4 | 129.4 | not run | not run | 128.4 | 96.4 | not run |
| 16384 | 440 | 125.4 | 125.2 | 126.3 | not run | not run | 125.2 | 93.2 | not run |
| 16384 | 450 | 122.6 | 122.3 | 123.6 | not run | not run | 122.3 | 90.2 | not run |
| 32768 | 840 | 132.5 | 132.5 | 133.6 | not run | not run | 132.5 | 99.6 | not run |
| 32768 | 868 | 128.0 | 128.0 | 129.2 | not run | not run | 128.0 | 94.9 | not run |
| 32768 | 885 | 125.5 | 125.3 | 126.6 | not run | not run | 125.3 | 92.3 | not run |
| 32768 | 900 | 123.3 | 123.3 | 124.4 | not run | not run | 123.3 | 89.9 | not run |
| 65536 | 1740 | 128.8 | 128.5 | 129.7 | not run | not run | 128.5 | 94.6 | not run |
| 65536 | 1780 | 125.7 | 125.7 | 126.6 | not run | not run | 125.7 | 91.4 | not run |
| 65536 | 1820 | 122.9 | 122.7 | 123.6 | not run | not run | 122.7 | 88.5 | not run |
| 131072 | 2520 | 182.8 | 190.2 | 183.7 | not run | not run | 182.8 | 150.4 | not run |
| 131072 | 3500 | 128.9 | 132.4 | 129.3 | not run | not run | 128.9 | 93.7 | not run |
| 131072 | 3600 | 125.1 | 125.1 | 125.7 | not run | not run | 125.1 | 89.6 | not run |
<!-- EST:END -->

- The largest moduli run that keep a MATZOV minimum of at least 128 bits: log₂ q = 26 at n = 1024, 52 at 2048, 104 at 4096, 210 at 8192, 430 at 16384, 868 at 32768, 1740 at 65536, 3500 at 131072. These are the caps in `depth_model.py`; the crossing points lie at most 3% above them. The ratio n / log₂ q is 37 to 39 throughout.
- **In Core-SVP the instances at the caps are 94 to 105 bits.** 128 bits of Core-SVP allows about a fifth less modulus per dimension (n = 4096 reaches 125.0 at log₂ q = 90).
- The prototype's runs: n = 2048 with log₂ q = 30, n = 4096 with 60 and 90, n = 8192 with 180 are all inside the caps (n = 4096, log₂ q = 90 is 153.8 bits). n = 1024 with log₂ q = 150 is a noise experiment and has no security.
- These are estimates for Ring-LWE as plain LWE. The ciphertexts publish many samples under one secret with public coefficient vectors derived from each other; I did not analyse that structure.

---

## 6. Where the delay comes from, and what it means for fairness

### 6.1 The claim

In every construction of §1 the security theorem bounds the solver's depth by the depth of the plain f^T. The honest solver does that work multiplied by the cost of one encoded gate. The multiplier is wide: it is linear algebra with no dependence between its parts beyond a logarithmic adder tree `[INFERRED]`.

- **Leveled encodings.** One round is c′ = c·M_r with M_r determined by public digit matrices and the plain state x_r.
- **HLL.** The refresh term of gate i is c_circ·H(A_circ, A′_i, S): it depends on the public matrix of the gate and on the circular ciphertext, and not on any earlier encoding `[READ 2023/1716, lines 1880–1912]`. All T·|f| refreshes can be computed at once as soon as the puzzle is seen. What remains in sequence per gate is one BGG+ gate, a digit decomposition, a rounding and an addition.
- **Tree encodings.** The theorem is about running time (§1).

### 6.2 Checked on the prototype

`[RAN prefix_attack.py]` (N = 128, k = 4, d = 6, T = 8; toy size, structure only): run the plain chain, build the eight round matrices independently, multiply them in a balanced tree, apply the product to the puzzle's encodings.

- The result **equals the round-by-round encodings bit for bit**, and decrypts.
- Critical path: round by round, 8 multiplications and 56 additions; tree, the 8 plain rounds and then 4 multiplications and 28 additions. For T rounds the tree is ⌈log₂ T⌉ + 1 matrix products deep.
- The tree costs more work (5.0 × 10⁹ slot products against 6.3 × 10⁶): it trades hardware for depth, which is what the adversary of a time lock does.
- The product matrix is the per-session fast key of Abram–Roy–Simkin: whoever holds it opens any ciphertext for the same α with one product.

So the time a secret is safe is T·(delay of one plain round) plus a logarithmic term. Everything else is work the honest solver must do and a parallel solver need not wait for.

### 6.3 Size of the gap

`[RAN microbench]`, one core, d = 128. The inner loop is the solver's online work with the public digit matrices already computed (Shoup multiplications, lazily accumulated).

| parameters (depth) | slot products per round | one core per round | plain round | ratio |
|---|---|---|---|---|
| N = 2048, k = 1, ℓ = 8 (1) | 1.7 × 10⁷ | 4.9 ms | 7.4 ns | 6.6 × 10⁵ |
| N = 4096, k = 2, ℓ = 8 (2) | 6.7 × 10⁷ | 47 ms | 6.3 ns | 7.4 × 10⁶ |
| N = 4096, k = 3, ℓ = 12 (4) | 2.3 × 10⁸ | 80 ms | 6.3 ns | 1.3 × 10⁷ |
| N = 8192, k = 5, ℓ = 20 (8) | 2.1 × 10⁹ | 0.70 s | 4.4 ns | 1.6 × 10⁸ |
| N = 8192, k = 7, ℓ = 77 (16) | 4.4 × 10¹⁰ | 37 s | 5.7 ns | 6.5 × 10⁹ |

- Throughput: 1.2 to 3.5 × 10⁹ modular multiplications per second per core (`out/microbench.txt`). An earlier run of the same binary gave 25 ms and 30 s on rows two and five; the machine was not idle, and both columns suffer alike. I expect the plain round nearer 2 ns on an idle machine `[INFERRED]`.
- The public digit matrices of one round are 0.13 GB at depth one and 17 GB at depth eight; the benchmark reuses one gate's matrices, so it understates memory traffic.
- **Reading.** A laptop with ten cores solves the depth-one puzzle about 7 × 10⁴ times slower than one of its own cores runs the function whose depth is the security. Against a chip that does the plain round in a few gate delays and the encoded step in one multiplier delay plus an adder tree, the factor is larger by the usual chip gap again. For a hash chain the corresponding factor is 1 on the same machine and 6.6 against the assumed chip `[READ via the timed-release note §3.1]`.
- With T0 = 1 each link also needs one decryption (a product and an inverse transform, about log₂ N multiplications deep) and hashes; a parallel solver's link is then tens of multiplier delays, still about 10⁵ below one core's 5 ms `[INFERRED]`.
- The native lattice sequential function has the same shape with a smaller factor. Papercraft's evaluation step of f_A takes 0.86 to 1.15 ms `[READ 2025/879, lines 1363–1383 of 1,710]`; it is a 14 × 868 matrix over a degree-8 ring times a binary vector, about 8 × 10⁵ additions of 62-bit numbers with an adder-tree depth near 13 `[INFERRED from n′ = 14, ⌊log q⌋ = 62, φ = 8 in the same tables]`. I could not tell from the text whether that timing is single-threaded.

### 6.4 What one second of secrecy costs the maker

`[RAN depth_model.py others]`, depth-one links, 4.2 × 10⁷ word operations and 9.9 MB each.

| if a round is worth | rounds per second of secrecy | puzzle | maker |
|---|---|---|---|
| 2 ns (a chip with 1.7 × 10⁷ multipliers) `[INFERRED]` | 5 × 10⁸ | 5 PB | 7 × 10⁶ core-s |
| 0.2 ms (one GPU) `[INFERRED]` | 5 × 10³ | 50 GB | 70 core-s |
| 5 ms (one laptop core, measured) | 2 × 10² | 2 GB | 2.8 core-s |
| hash chain at 3.5 ns per step, for comparison | 2.9 × 10⁸ hashes | 452 B | 0.70 s of a ten-core laptop |

The 2 ns and 0.2 ms rows are my guesses at latency; the multiplier is smaller than the 256-bit modular squarer reported at 0.9 ns in a 12 nm process `[READ via the timed-release note §3.4]`. Whatever the right figure is, the maker pays megabytes per round where a hash chain pays one hash.

---

## 7. Is there a lattice route without homomorphic evaluation?

A sublinear maker needs a pair (instance, f^T(instance)) produced in time o(T). Three sources of such a shortcut are known `[INFERRED]`:

1. **A hidden group order** (repeated squaring in Z_N or a class group). The maker reduces 2^T modulo the order. For any group with unique efficiently computable encodings, a quantum computer finds the order of an element by period finding, and with it the shortcut. This includes class groups of number fields, which is where "squaring an ideal and reducing it" lives `[RECALL]` for degrees above two. Over a ring with public structure, such as (Z_q[X]/(φ))^×, the order is public and the shortcut is everyone's.
2. **A trapdoor that replaces a long map by a short equivalent one** (the endomorphism ring in the isogeny puzzle). Commutative isogeny actions do not qualify: F_p-isogenies of any degree can now be evaluated efficiently, which "has broken several timed constructions" `[READ 2026/2306, lines 414–425]`.
3. **Evaluation under an encoding**: the subject of §1 to §6.

For lattices proper:

- **Linear iterations** x ↦ Ax over Z_q are computed in depth log T by powering the matrix. Sequentiality has to come from a non-linear step (rounding, bit decomposition).
- **A lattice trapdoor inverts; it does not power.** With a trapdoor for A the maker can sample a short preimage of f_A(x) = G⁻¹(Ax), i.e. walk the chain backwards one step at a time. That is T steps. No trapdoor is known to commute with rounding, which a shortcut for f_A^T would need.
- **Relaxing exactness is fatal**: the bounded-norm chain is solved in polylogarithmic depth by sampling with a trapdoor of the staircase matrix (Peikert–Tang, §1).

I found no proposal of any other kind in 14 searches and the reference lists of the papers above. This is an absence of candidates, not a proof.

---

## 8. Use for the deadline fallback

- **As a per-secret puzzle: no.** Against the timed-release recommendation it is dominated on every axis: megabytes and seconds of maker work per link, an opener's gap of 10⁵ or more, and assumptions (Ring-LWE at a modulus growing with depth, plus the sequentiality of an unanalysed f) on top of the hash's.
- **Where the family could earn a place: delay encryption.** A public session identifier, one public extraction per session, and after it every ciphertext for that session opens with one product (§6.2). The maker's cost is one encryption and does not grow with the delay. From hashes alone this is impossible with a cheap setup `[READ via the timed-release note §2]`.
- **What that needs.** (a) Encodings whose size does not grow with depth, so §2: tree encodings with real parameters, or a refresh that is 10²⁰ times cheaper. (b) Someone to run the extraction, whose work is the plain chain plus T·|f| wide gate evaluations that parallelise freely: a public-solver role, which the timed-release note declines to design for. (c) A session identifier that nobody can start on early, which means a beacon or a chain, and then the clock lane already does the job with authorities.
- **Assumptions it would add**: decomposed LWE (equivalent to succinct LWE, a 2024 assumption) or circular small-secret LWE; the sequentiality of the chosen f; and for tree encodings a security statement in running time that would have to be redone for parallel time.

---

## 9. What a reviewer would demand

1. **A proof for the base puzzle of §3.** Sketch `[INFERRED]`: program the input matrices as A_j = a·R_j − α_j·g for the challenge α (the challenger picks α, so selective security suffices); then A_out,i = a·R′_i − y_i·g, the unselected payload is an RLWE sample with the fresh coefficient ±u, and the selected labels are learned only by an algorithm that has y = f^T0(α). The pad table turns a correct solution into the labels of all d positions. None of this is written out, and the leftover-hash and flooding terms are not in the parameters.
2. **The delay stated in gate delays of f**, with the encoded work stated separately as parallel work. "o(T)" hides the factor that §6.3 measures.
3. **A sequential function.** The toy round is not one. A real choice (a hash round, f_A with exact binary outputs) changes |f| and therefore every cost here, upwards.
4. **Parameters with flooding, a failure probability, Core-SVP figures**, and an analysis of many samples under related public vectors.
5. **For tree encodings**: concrete parameters, and one-wayness against bounded depth instead of bounded running time.
6. **For circular assumptions**: cryptanalysis at concrete sizes. Evasive circular LWE already has counterexamples.
7. **A measurement on an idle machine**, and an optimised solver (the digit transforms, not only the inner loop).

---

## 10. Read, not read, open

**Read** (lines of extracted text). 2025/047 (AMZ): 1–330, 384–530, 584–766, 905–1010 of 1,493; not the proofs of §5–6 or §7. 2023/1716 (HLL): 1–60, 447–720, 1158–1210, 1642–1665, 1749–1770, 1845–1935, 2301–2330, 2449–2475 of 3,079; not its parameter section or proofs. 2024/1815 (Bitansky–Garg): 1–30, 60–235 of 1,638. 2026/2093 (Tree Encodings III): 1–330 of 1,538. 2026/2094 (IV): 1–330, 365–387, 447–520, 580–640, 887–903, 945–1075, 1124–1158 of 1,851; not §5. 2024/540 (Lai–Malavolta): 8–40, 106–200 of 1,630. 2023/1880 (Peikert–Tang): 8–30 of 416. 2025/879 (Papercraft): 8–26, 86–104, 1355–1545 of 1,710. 2024/769 (Abram–Roy–Simkin): 1–60, 484–520, 1755–1870 of 3,276. 2026/2539: 1–40, 84–160, 280–292, 1640–1850 of 2,937. 2025/1870: 1–45, 66–104, 446–500 of 3,770. 2026/2306: 918–1010, 1981–1997, 2390–2404 of 3,139 (the compiler; the rest was read by the isogeny lane). Abstracts only: 2025/339, 2020/755, 2025/1567, 2023/1582 (its puzzles rest on repeated squaring; LWE supplies a puncturable PRF). One line: 2026/1140.

**Not read.** Any security proof in full. HLL's parameter choices. Tree Encodings I and II. The construction sections of 2025/339. Agrawal–Kumari–Yamada and the other Turing-machine ABE papers. Papercraft's repository (to settle the threading question).

**Searches.** 14 Kagi queries (2024–2026: lattice puzzles, lattice delay encryption, implementations of laconic function evaluation and of key-homomorphic evaluation, refreshing BGG+ encodings). No implementation of any lattice time-lock puzzle or delay encryption turned up, and no construction beyond those above.

**Open.**
- Real parameters for tree encodings. This decides whether lattice delay encryption is out of reach or merely expensive.
- Whether any encoding has a per-gate evaluation that is narrow. I see no reason one should exist.
- The estimator on the actual sample structure, and the hybrid attacks at n ≥ 16384.
- All wall-clock figures, on an idle machine.

## Files

- `NOTES.md` (this file), `ringkh.py`, `puzzle.py`, `bench.py`, `prefix_attack.py`, `depth_model.py`, `tables.py`, `microbench/` (`Cargo.toml`, `src/main.rs`; its `target/` is ignored).
- `out/`: `bench_*.json`, `puzzle_*.json`, `microbench.txt`, `prefix_attack.txt`, `est_spec_*.json`, `est_*.jsonl`.

Reproduce, from this directory:

    sage -python ringkh.py                                   # self-test
    sage -python bench.py 4096 3 4 8 6 out/bench.json        # N k w d T
    sage -python puzzle.py 2048 1 4 128 1 8 out/puzzle.json  # N k w d T0 T1
    sage -python prefix_attack.py
    python3 depth_model.py table; python3 depth_model.py compile; python3 depth_model.py others
    (cd microbench && cargo build --release && ./target/release/atl-lattice-microbench 2048 1 8 128 20)
    git clone https://github.com/malb/lattice-estimator
    sage -python ../../../docs/c1/scripts/rerun/est.py out/est_spec_small.json out/est_small.jsonl lattice-estimator
    python3 tables.py
