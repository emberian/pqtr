# Isogeny time-lock puzzles: the construction, its conjecture, and a measured solver

21 December 2026. Subject: Agrawal, Basso, Patranabis, "Post-Quantum Time-Lock Puzzle from Isogenies" (eprint 2026/2306, "the paper") and its SageMath prototype pqTLP ("the prototype").

Tags. `[READ f, a–b of N]`: I read those lines of the extracted text of f. `[RAN x]`: output of a script or binary in this directory, saved under `out/`. `[INFERRED]`: my reasoning. `[SNIPPET]`: a search excerpt only.

## 1. Result in brief

1. **The prototype's delays are SageMath delays.** A plain Rust port of the solver's per-puzzle path takes 15 ms per chunk on one core, where the prototype's calibration takes 2.4 to 2.6 s. The "one hour" puzzle of the paper's Table 2 solves in 22 s on one laptop core, the "one day" puzzle in 8.5 minutes, the "one year" puzzle in 2.1 days `[RAN derive.py §A]`. The port's output equals the prototype's on two puzzles, at every intermediate curve and at the final j-invariant `[RAN]`.
2. **59% of the prototype's solving time does not depend on the puzzle.** It recomputes the public walk for each of the T₁ base puzzles of a compiled puzzle, although all of them share one walk. The security definition gives the solver that work as preprocessing; the calibration counts it as delay `[RAN export_puzzle.py]`, `[READ paper 1502–1536 of 3,139]`.
3. **One chunk is wide.** It is 365,000 to 381,000 multiplications in GF(p) on a critical path of 14,500 to 21,200: a ratio of 18 to 25, before any faster multiplier `[RAN count]`. Of the roughly 1,300 chained steps on that path, 67 are the walk steps the conjecture is about; the rest refresh torsion information `[INFERRED from the phase table]`.
4. **So the puzzle is less fair to ordinary hardware than a hash chain, not more.** A hash chain concedes an assumed 6.6 to a custom chip. This construction concedes its width (18 to 25) times the latency ratio of a 326-bit modular multiplier (10 to 30 by analogy with published figures, none for this field): a few hundred to several hundred `[INFERRED]`.
5. **The maker's side is as the paper says: √T.** With the prototype's SageMath maker, one hour of secrecy against a one-core solver costs about an hour to build and 3.9 MB; one day costs 4.7 hours and 19 MB `[RAN derive.py §B]`. The maker is unported and should speed up by a similar factor to the solver `[INFERRED]`.
6. **The conjecture is untested, and narrower than the delay it is used for.** I found no cryptanalysis of it. It is stated asymptotically in walk steps. What a deployment needs is a lower bound on the depth of one chunk in field multiplications, and nobody has one.

## 2. The construction

`[READ paper 1–700, 700–950, 1290–1790 of 3,139]`

Parameters: λ = 128, p = 3·2³²⁴ − 1, q the next prime after 2²⁵⁶, N = q(2²⁵⁷ − q), ℓ = 2, chunk size u = 67 = 324 − 257.

**Symmetric puzzle with setup.**
- *Setup(T₀)*: take a random supersingular curve E/GF(p²) by a walk from a curve of known endomorphism ring, and keep End(E). Draw a seed. The seed and E determine a non-backtracking 2-isogeny walk ϕ: E → E′ of length T₀ (Algorithm 1; each step's kernel is a hash of the seed and the current curve). Using End(E), compute a short isogeny ϕ_short: E → E′ that acts on E[N] as ϕ does up to a scalar (Algorithm 2: an element α of small norm in I_ϕ ∩ (ℤ + N·O)). Its degree is O(√p·N^{3/2}), independent of T₀. Public: (p, N, E, E′, seed, T₀). Secret: (End(E), ϕ_short). Cost: O(T₀).
- *Gen(s)*: with End(E), sample a random isogeny ψ: E → F of degree N. Compute F′, the codomain of the pushforward [ϕ_short]_*ψ. Output (ψ, H(j(F′)) ⊕ s), where ψ is given by its action on E[2²⁵⁷] (a two-dimensional representation). Cost independent of T₀.
- *Solve*: recompute ϕ from the seed, push ψ through it step by step, obtain F′ as the codomain of [ϕ]_*ψ, unmask s. Cost O(T₀).

**Compiler to a plain puzzle (§4.2).** Run Setup(T₀) once inside generation. Generate T₁ base puzzles Z₁, …, Z_{T₁} under it, the first T₁ − 1 hiding random keys kᵢ and the last hiding s. Publish Z₁ and ctᵢ₊₁ = Zᵢ₊₁ ⊕ H(kᵢ). The solver must solve them in order. Generation costs T₀ + T₁, solving T₀·T₁; balanced, that is √T against T.

**How the solver advances one chunk** `[READ prototype pqtlp/curves.py, pqtlp/protocol.py in full]`. The state is (Fᵢ, ψᵢ on Eᵢ[2²⁵⁷]), where ψᵢ: Eᵢ → Fᵢ is ψ pushed through the first i chunks. To cross chunk ϕᵢ: Eᵢ → Eᵢ₊₁ of degree 2⁶⁷ it needs ψᵢ on a larger torsion group than it holds, because pushing through ϕᵢ loses 67 bits of torsion. So it (a) builds the two-dimensional isogeny of degree 2²⁵⁷ on Eᵢ × Fᵢ that embeds ψᵢ, (b) uses it to evaluate ψᵢ on a basis of Eᵢ[2³²⁴], which takes pairings and discrete logarithms of order 2³²⁴ to read off, (c) computes the pushed chunk ϕ′ᵢ: Fᵢ → Fᵢ₊₁ from the kernel ψᵢ(ker ϕᵢ), and (d) pushes the images through ϕ′ᵢ. The walk-side data (Eᵢ, its torsion bases, ϕᵢ and its dual, a 2×2 change-of-basis matrix) depends only on the seed.

## 3. The conjecture

**Assumption 1 (sequentiality of pushforward isogeny computations)** `[READ paper 1502–1536]`. p = Θ(2^{3λ}) and N = Θ(2^{2λ}) primes, ℓ = O(1), E/GF(p²) supersingular with unknown endomorphism ring. The adversary's first phase runs in time poly(λ, T) and receives ϕ: E → E′, a uniform non-backtracking ℓ-walk of length T given by its steps, and q uniform N-isogenies ψᵢ from E in higher-dimensional representation. It outputs a state. Its second phase receives a fresh uniform N-isogeny ψ and runs in parallel time o(T). The assumption: it outputs the codomain of [ϕ]_*ψ with negligible probability. It is stated for quantum adversaries.

**The paper's justification** `[READ paper 1538–1600]`: four ways to compute a pushforward, each argued sequential or infeasible. (1) Push the kernel of ψ: its points are not rational, and with the kernel in hand the prime-degree isogeny costs Õ(√N) = Õ(2^λ). (2) Push ϕ through ψ step by step (the SIDH ladder): T steps. (3) One higher-dimensional isogeny: its degree exceeds 2^T + N, so more than T steps. (4) A shorter isogeny E → E′, or the ideal side: both give an endomorphism of E, so they solve the endomorphism ring problem. Precomputed pushforwards of other ψᵢ are argued useless because ψ "acts as a randomizer".

**What is known around it.**
- *Shortcuts are the endomorphism ring problem.* The maker's trapdoor is End(E), so this is by design. Best classical attack: p^{1/3+o(1)} time and memory, heuristic; for log p ≈ 256 at least 2^{106.5} operations with 2^{92.5} memory, for 384 at least 2^{157.5} and 2^{138.6}; "quantum computation may only be advantageous to reduce the amount of memory" `[READ eprint 2026/1486, 1–45, 60–78, 392–415 of 700]`. The prototype's p has 326 bits, between those two rows; the paper says its choice follows the round-3 SQIsign analysis "including the recent endomorphism-ring attack" `[READ paper 1718–1722, 1746–1747]`. A fresh E is drawn per compiled puzzle, so the attack is per puzzle and its cost does not depend on T `[INFERRED]`.
- *The commutative variant is broken as a delay.* GF(p)-rational isogenies can be evaluated efficiently "regardless of the degree" (Clapoti, PEGASIS), which "has broken several timed constructions", and the same holds for ordinary curves `[READ paper 414–425]`. So no class-group-action (CSIDH-style) time lock: the paper's design is forced into the GF(p²) graph.
- *Sequentiality of a 2-isogeny walk* has been an assumption since De Feo–Masson–Petit–Sanso: "All known algorithms require to go through each of the T intermediate curves"; "it thus seems believable"; "the newest and most unusual problem in the area … the one that needs more investigation" `[READ eprint 2019/166, 776–850 of 1,482]`. The same paper: comparing evaluation speed in software is "mostly meaningless"; "the meaningful comparison is on circuit surface and clock frequency for a single step" `[READ same, 1145–1195]`.
- *Pushforward oracles can leak.* Maino–Petit recover a secret isogeny from a pushforward oracle when the domain curve has suitable endomorphisms, and recommend hiding the endomorphism ring of the domain `[READ eprint 2026/1030, 1–200 and 1607–1633 of 2,173]`. Here ϕ is public and End(E) is hidden from the solver, and everything the maker publishes can be recomputed slowly from public data (the reduction in the proof of Theorem 4 does exactly that `[READ paper 1628–1646]`), so I see no oracle the maker hands out `[INFERRED]`. What remains is the PRISM-type assumption that random N-isogenies sampled with End(E) do not reveal it.
- *Other isogeny delays.* Prime-degree isogeny delays parallelise: "an increase in parallelism will always improve its performance", so Chen–Meers fix a bound on the solver's processors in advance (their example: delay 2³², parallelism 2¹⁶) `[READ eprint 2026/057, 104–176 of 2,033]`. Gordias (Richelot chains in genus two) is verified by Weil pairings, lists itself as not post-quantum, needs a trusted setup, and "provide[s] defenses against known shortcuts" in place of a sequentiality proof `[READ eprint 2026/3346, abstract and grep hits of 2,323]`.
- *Cryptanalysis of Assumption 1 itself*: none found `[SNIPPET kagi q02, q07]`. The paper is from 2026 and I did not check whether it is peer reviewed.

**Quantum status of the sequentiality claim** `[INFERRED]`. Three separate things. (i) The compiler and the base puzzle are proved in the QROM assuming Assumption 1 for quantum adversaries (Theorems 5 and 6; I read the overview at 296–321 and 616–729, not Appendix A). (ii) The trapdoor rests on the endomorphism ring problem, for which no quantum algorithm beats the classical one by more than memory. (iii) That no quantum circuit of depth o(T) computes the pushforward is conjecture, with no argument beyond "no known algorithm". There is no reduction from a studied problem to depth.

**Where the conjecture and the deployed delay part ways** `[INFERRED]`, from §4.
- The assumption counts walk steps; a chunk of 67 steps costs the solver about 1,300 chained operations (257 two-dimensional steps, two Miller loops of 324, a 324-bit discrete logarithm, a 324-bit double scalar multiplication, 67 one-dimensional steps). Only the last 67 are the walk. The refresh is forced by this representation of ψ, and nothing in the assumption says it cannot be done in less depth.
- The assumption allows preprocessing on ϕ. The prototype's calibration does not subtract it.
- The assumption is asymptotic: o(T). A deployment needs a constant.

## 4. Measurements

### 4.1 What was built

- `export_puzzle.py`: generates one base puzzle with the prototype, solves it with the prototype's own functions (its solve loop unrolled, each call timed and classed as walk-only or puzzle-dependent), and writes the puzzle, the walk data and the expected intermediate curves to a text file. `vectors/p3.txt` and `vectors/p6.txt` are two such files (3 and 6 chunks, different seeds).
- `solver-rs/`: a Rust program with three modes. `time` checks the port against the export and times the per-puzzle path by phase. `count` runs the same code over a field type that counts operations and carries the depth of every value. `field` times chained field operations.
  - `src/theta_rs/` is vendored from the Theta-Rust code of Dartois–Maino–Pope–Robert (MIT; commit in `src/theta_rs/mod.rs`), with the field for this prime added.
  - `src/solver_gen.rs` is new: x-only isogeny chains, a three-point ladder, torsion bases, Tate pairings of order 2³²⁴, Pohlig–Hellman logarithms, and the chunk step.
  - Added to the vendored code: `product_isogeny_sqrt`, the chain for a kernel with no torsion above it (ported from the upstream SageMath classes).
  - **A defect found in the vendored code**: one of the ten splitting matrices in upstream `theta.rs` (the case where the zero even theta constant has index (0,0)) differs from the SageMath version in six signs and is singular. The port matched the prototype only after replacing it with the SageMath matrix. Upstream's own chains may never reach that case; the square-root variant does. Worth reporting upstream.

Run:

```sh
sage -python export_puzzle.py <pqTLP checkout> 6 vectors/p6.txt <seed-hex>
cd solver-rs && cargo build --release
./target/release/pqtlp-solver time ../vectors/p6.txt 30
./target/release/pqtlp-solver count ../vectors/p6.txt
./target/release/pqtlp-solver field
python3 ../derive.py
```

The prototype is at the anonymous link in the paper (§6); it is not copied here.

### 4.2 Correctness

`time` asserts j(Fᵢ) against the prototype before every chunk and the final j-invariant at the end. Both vectors: `MATCH` `[RAN out/laptop_arm.out, out/desktop_x86.out]`.

### 4.3 The prototype, on our laptop

SageMath 10.9, Apple M2 Max, CPU seconds, machine heavily loaded `[RAN export_puzzle.py; the lines are at the end of vectors/p3.txt and p6.txt]`.

| | 3 chunks | 6 chunks |
|---|---|---|
| setup | 20.7 s | 41.5 s |
| generation of one base puzzle | 2.44 s | 1.78 s |
| solve | 9.76 s | 22.1 s |
| of which walk-only | 5.58 s (57%) | 13.1 s (59%) |
| of which puzzle-dependent | 4.17 s | 9.01 s |

The paper's own profile (Apple M3, SageMath 10.8): base solve 164.2 s for 64 chunks, 2.57 s per chunk; setup 4.06 s per chunk; generation 1.05 to 1.38 s `[READ prototype pqtlp/calibration.py 1–60 of 112]`. The projected solve time is T₁ times the full base solve, walk included.

### 4.4 The port, one core

Per-puzzle path of one full chunk, release build `[RAN]`.

| machine | minimum | median (CPU) | samples |
|---|---|---|---|
| laptop, Apple M2 Max (load average above 150) | 15.6 ms | 18.4 ms | 150 |
| desktop, Intel i9-12900 (load average 27) | 15.1 ms | 30.9 ms | 80 |

Both machines were busy with other jobs, so the minimum is the figure to use; an earlier build with thin optimisation gave 13.2 ms on the laptop. Phases (laptop minimum, ms): two-dimensional isogeny with six images 8.60; pairings 3.02; double scalar multiplications 1.84; discrete logarithms 0.95; basis of Fᵢ[2³²⁴] 0.50; pushed chunk with three images 0.42; pushed kernel 0.21. The last chunk of a base puzzle, which needs only a codomain, takes 0.46 ms.

Chained field operations on the desktop: GF(p) multiplication 40 ns, GF(p²) multiplication 122 ns, squaring 66 ns, inversion 3.7 µs, square root 46 µs. The field code is the vendored generic Rust with 64-bit limbs, no assembly. Hand-written six-limb Montgomery multiplication is commonly around half that `[INFERRED, unmeasured]`.

Against the prototype: 2.43 to 2.57 s per chunk in the paper's tables against 15 ms, a factor of 150 to 170; against our own SageMath run, 246 `[RAN derive.py §A]`.

Not ported: the walk side (read from the export) and the maker. The walk side is an ordinary isogeny walk with a dual and two discrete logarithms per chunk, paid once per compiled puzzle; at the port's speeds it would be a few milliseconds per chunk `[INFERRED]`.

### 4.5 Width of one chunk

`count` over `vectors/p6.txt`, five full chunks `[RAN out/count_p6.out]`.

- Per chunk: 81,300 to 85,300 multiplications and 60,600 to 62,600 squarings in GF(p²), 36 or 37 inversions, 21 to 26 square roots, 3 to 7 Legendre symbols.
- Work, counting 3 GF(p) multiplications per multiplication and 2 per squaring, outside inversions and roots: 365,000 to 381,000.
- Critical path from the chunk's input state to its output state, in GF(p) multiplications: 19,700 to 21,200 if an inversion is charged 330 and a square root 660 (they are exponentiations here); 14,500 to 15,600 if both are charged nothing.
- Work over depth: 18.0 to 18.6, or 24.4 to 25.3.

The depth model. One GF(p²) multiplication or squaring is depth 1 (its GF(p) multiplications are independent); additions are depth 0. Values that pass through integers (the discrete logarithms, which become scalars) carry the depth of everything that had reached control flow by then, which over-counts. The depth is that of this program. A wider machine could restructure it (compute all multiples of a kernel point at once, replace double-and-add), so the ratio is a lower bound on the parallel speed-up available `[INFERRED]`.

### 4.6 What this says about hardware

`[INFERRED]` throughout; the two measured inputs are the chunk time and the width.

Let A be the factor by which the best hardware finishes a chunk sooner than one ordinary core running this port. It has two parts.

- *Width*: 18 to 25, from §4.5, available to anything with that many multipliers. A many-core CPU gets part of it; I did not measure how much.
- *Multiplier latency*: a 326-bit Montgomery multiplication is 40 ns here. For comparison, from the timed-release design note: a 256-bit field squaring in 0.9 ns on a 12 nm chip (MinRoot), RSA-2048 squaring 19 times faster on an FPGA than on a CPU, class-group squaring 4 to 7 times faster on Chia's chip. Nobody has published a low-latency multiplier for this prime. A range of 10 to 30 is a guess by analogy.

So A is plausibly a few hundred to several hundred, against 6.6 assumed (2.4 to 18 possible) for chained SHA-256. Two reasons the gap is structural: a CPU already has SHA-256 rounds in silicon and has no wide multiplier array; and an isogeny step is several independent field multiplications by construction (coordinates, and GF(p²) over GF(p)).

Consequences, with the SageMath maker's costs `[RAN derive.py §B]`:

| real secrecy | against | build (SageMath maker) | size | one laptop core opens in |
|---|---|---|---|---|
| 1 h | one core, this port | 57 min | 3.9 MB | 1 h |
| 1 h | width 25 | 4.8 h | 19 MB | 1 d |
| 1 h | width 25, multiplier ×10 | 15 h | 61 MB | 10 d |
| 1 h | width 25, multiplier ×30 | 1.1 d | 106 MB | 31 d |
| 1 d | one core, this port | 4.7 h | 19 MB | 1 d |
| 1 d | width 25, multiplier ×10 | 3.1 d | 299 MB | 250 d |

For reference, the hash chain at its assumed chip: 42 minutes to build one hour, opened by one laptop core in 6.6 hours.

The build column would shrink with a ported maker, by a factor I did not measure. The last column would not: it is A.

## 5. What would ground it

In the order a reviewer would ask `[INFERRED]`.

1. **A concrete statement.** Replace "o(T)" by: no circuit of depth less than c·T field multiplications computes the pushforward codomain, for a stated c per walk step, with the refresh either inside the statement or removed from the design.
2. **A design whose critical path is its work.** Either a representation of ψ that does not need a refresh every 67 steps (more rational torsion: a prime with a larger power of two, at the cost of a larger field), or an argument that the refresh is itself sequential. The target is work over depth near the floor that isogeny formulas allow, which is about 6 to 12 `[INFERRED]`.
3. **Calibration in field multiplications on a stated machine**, with the walk-side work excluded, and a tuned solver as the baseline. This port is a first baseline; assembly arithmetic and a parallel schedule would lower it further.
4. **A hardware estimate**: critical path of a 326-bit modular multiplier and of one two-dimensional step, from people who design such circuits. This is the same open question leanSeal has for SHA-256, with a larger unknown.
5. **Cryptanalysis of Assumption 1**: parallel evaluation of two-dimensional chains; whether pushforwards of related ψ help; whether the composite N = q(2²⁵⁷ − q) of the implementation (the assumption says prime N) matters. The two-dimensional representation hands the solver the intermediate curve of the degree-q factor of ψ.
6. **A ported maker**, to turn the √T claim into seconds.

## 6. Not done

- The maker and the walk side are not ported; every maker figure is SageMath's.
- No multi-core solver: the width in §4.5 is a count, not a measured speed-up.
- No hardware figure for this field: §4.6's multiplier range is by analogy.
- Timings were taken on two busy machines; minima are reported.
- Not read: the paper's Appendix A (QROM proof of the compiler) and Appendix B (the classical variant); the proofs of eprint 2026/1486; eprint 2026/1030 between lines 200 and 1,607; Gordias beyond its abstract, comparison table and grep hits; Chávez-Saab et al. and Decru–Maino–Sanso beyond what the papers above say of them.
- No attempt to break the conjecture.
