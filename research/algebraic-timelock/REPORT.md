# Algebraic post-quantum time locks: can the maker pay less than the delay, and is it fairer to ordinary hardware?

21 December 2026. Two families, each with its own notes, code and raw outputs: [`isogeny/NOTES.md`](isogeny/NOTES.md), [`lattice/NOTES.md`](lattice/NOTES.md). This file is the verdict, the comparison with the timed-release recommendation, and the reading ledger.

Tags. `[READ]`: lines of extracted text read, against the total. `[RAN]`: output of code in this directory. `[INFERRED]`: reasoning.

## 1. Answer

**Sublinear maker: yes for isogenies, no for anything from lattices that can be run. Fairer than a hash chain: no, for both, and for a reason that looks structural.**

| | Isogeny puzzle (eprint 2026/2306) | Lattice puzzles |
|---|---|---|
| Maker | √T, real: one hour against a one-core solver costs about an hour of the SageMath maker and 3.9 MB; a day costs 4.7 h and 19 MB `[RAN]` | Sublinear only on paper. What runs is linear and costs 9.9 MB per round `[RAN]` |
| Solver, one ordinary core | 15 ms per chunk in Rust, against 2.4 to 2.6 s in the prototype's calibration `[RAN]` | 4.9 ms per round at depth one, 7 × 10⁵ times the plain round `[RAN]` |
| Width of the solver's step | 18 to 25 (field multiplications over critical path) `[RAN]` | about 10⁷ multiplications at depth one `[RAN]` |
| Gap to custom hardware | width times the latency ratio of a 326-bit multiplier: a few hundred to several hundred `[INFERRED]` | 10⁵ or more `[INFERRED]` |
| Assumption added | sequentiality of pushforward computations (2026, no cryptanalysis found, asymptotic); the endomorphism ring problem at a 326-bit prime | circular small-secret or decomposed LWE; a sequential function; for tree encodings a security statement in running time, not depth |
| State | prototype in SageMath; its solver now also in Rust | a leveled prototype built here; the sublinear constructions are 10³⁰ operations per gate or have no parameters |

For comparison, chained SHA-256: maker 0.70 laptop-seconds per second of delay, gap 6.6 assumed and 2.4 to 18 possible (from the timed-release design note).

**Why neither is fair** `[INFERRED]`. A hash chain's honest step is its sequential step, and an ordinary CPU already has that step in silicon. A maker's shortcut has only ever come from a hidden group order (broken by quantum period finding), an endomorphism-ring trapdoor, or evaluation under an encoding. The last two put the delay inside wide big-number or lattice arithmetic. Width is what an ordinary core lacks and a chip has.

## 2. Isogenies

Detail and sources: [`isogeny/NOTES.md`](isogeny/NOTES.md).

- **Construction.** The maker draws a random supersingular curve E, keeps End(E), and fixes a public 2-isogeny walk ϕ of length T₀ from a seed. With End(E) it computes a short isogeny that acts as ϕ on E[N]. A puzzle is a random N-isogeny ψ from E and a mask derived from the codomain of ψ pushed through ϕ. The maker pushes through the short isogeny; the solver must push through the walk. A hash chain of T₁ such puzzles under one setup gives √T generation.
- **Conjecture.** Given ϕ in full, any polynomial preprocessing, and polynomially many other pushforwards, no quantum algorithm of parallel time o(T) finds the pushforward codomain of a fresh ψ.
- **Measured** `[RAN]`:
  - The Rust port's output equals the prototype's on two puzzles, at every intermediate curve.
  - One chunk (67 walk steps), per-puzzle path, one core: 15.6 ms on an Apple M2 Max, 15.1 ms on an Intel i9-12900 (minima; both machines were busy).
  - The paper's "one hour" puzzle: 22 s on one core. "One day": 8.5 min. "One year": 2.1 days. Ratio to the prototype's calibration: 150 to 170.
  - 59% of the prototype's solving time is walk work shared by all T₁ base puzzles, which the security definition gives away as preprocessing.
  - One chunk: 365,000 to 381,000 GF(p) multiplications on a critical path of 14,500 to 21,200.
  - SageMath maker on our laptop: setup 6.9 CPU s per chunk, 1.8 to 2.4 CPU s per base puzzle. A base puzzle is 4.1 kB (the paper's Table 2).
- **Conjecture analysis.**
  - The trapdoor is the endomorphism ring problem: best classical attack p^{1/3+o(1)} time and memory (2026), no quantum gain beyond memory.
  - The commutative (CSIDH-style) variant is already broken as a delay, so the design cannot use a class-group action.
  - Sequentiality itself has no reduction and no quantum-specific analysis.
  - Of about 1,300 chained operations per chunk, 67 are walk steps. The rest refresh torsion and are outside what the conjecture argues.
- **A defect found in the upstream Rust theta library**: one of its ten splitting matrices is singular. Fixed in the vendored copy; worth reporting.

**Verdict.** The √T maker is real and the prototype works. Its delays are artefacts of SageMath, and the hardware gap is far wider than a hash chain's. Worth grounding as research; not usable as a pad.

## 3. Lattices

Detail and sources: [`lattice/NOTES.md`](lattice/NOTES.md).

- **Constructions.** Agrawal–Malavolta–Zhang (reusable garbled circuits of Hsieh–Lin–Luo; in the plain model, FHE evaluation inside them), Bitansky–Garg (recursive laconic function evaluation), tree encodings (delay encryption without bootstrapping), Abram–Roy–Simkin (leveled, ciphertext linear in depth). In all of them the delay is the depth of a plain function f assumed sequential, and the solver evaluates f under encodings.
- **Obstacle.** A sublinear maker needs encodings that do not grow with depth.
  - Refreshing by FHE over key-homomorphic encodings: at least 2.3 × 10³⁰ word multiplications per gate and 70 EB of ciphertext per input bit (figures from the one implementation paper that costs it, eprint 2026/2539).
  - Tree encodings: no parameters. Their own bound gives a modulus above 10⁵ bits.
- **Built** `[RAN]`: leveled ring key-homomorphic delay encryption, compiled with the 2026/2306 hash chain.
  - Correct at parameters the lattice estimator puts at 128 bits (MATZOV model; 94 to 105 bits in Core-SVP at the caps). Noise within 0.2 bits per level of the model.
  - Ciphertext 9.9 MB at depth 1, 436 MB at depth 8, 200 GB at depth 64. The cheapest compiled puzzle is depth one per link: a hash chain with 9.9 MB of lattice per link.
  - Eight rounds: maker 9.3 CPU s at depth one per link, 25 s at depth two, 61 s at depth four.
  - A solver that runs the plain chain first and multiplies the round matrices in a tree gets bit-identical encodings. So the delay is the plain chain's.
  - One core, Rust inner loop: 4.9 ms per round at depth one against 7.4 ns for the plain round.
- **No route without homomorphic evaluation** was found: linear iterations power in logarithmic depth, lattice trapdoors invert and do not power, and the relaxed (bounded-norm) lattice chain is broken.

**Verdict.** Not a puzzle family for our use. Its one distinct offering is delay encryption: a maker's cost independent of the delay, with one public computation per session opening everything addressed to it. That needs the unbounded-depth encodings above and someone to run the session.

## 4. Against the timed-release recommendation

The recommendation (timed-release design note §6): clock lanes with chosen authorities for the deadline fallback; hash pads of a second or two for blind simultaneous release; an opt-in hash pad up to about a minute for participants who will name nobody. The use here is a deadline fallback that opens a secret when holders withhold.

**Nothing here changes it** `[INFERRED]`.

- *As the deadline mechanism.* A pad's defect in that position is not its maker's cost. It cannot be conditional, it cannot be checked, and an early open by faster hardware lowers the threshold silently. Both families keep all three and widen the hardware gap.
- *Where an isogeny pad would earn a place.* A no-authority template whose delay is hours to days, where a hash pad's linear maker (17 laptop-hours per day of delay) is the binding cost. The isogeny maker pays √T. The price is the opener: to hold a day against hardware with width 25 and a multiplier ten times faster, the pad must be sized so that one laptop core opens it in 250 days. So the template only fits a deadline that is loose by that factor (secret for a day, open within a year), or it needs a party with fast hardware to open and publish. The second is a public-solver role, which the recommendation declines.
- *Where lattice delay encryption would earn a place.* Many makers, one session, one long public computation. That is the shape of an encrypted mempool, not of a per-secret fallback, and its session identifier needs a beacon, at which point the clock lane already does the job.
- *What each adds to the assumptions.* Isogeny: Assumption 1, the endomorphism ring problem at this prime, that sampled N-isogenies do not leak End(E), and the random-oracle chain. Lattice: circular or decomposed LWE and a sequential function. The hash pad adds only sequential hashing and a guess at one chip. The clock lane adds no hardware bet.
- *Watch list.* Entry (c) of the design note, "the isogeny puzzle, if its conjecture gets cryptanalysis and a tuned solver", now has the tuned solver's first figure: F ≈ 160 from software alone, before width and before any multiplier.

## 5. What a reviewer would demand, and what we could do ourselves

In order of what would change the verdict.

1. **A concrete sequentiality statement for one chunk**, in field multiplications, with the torsion refresh inside it or designed out. Then attack it: parallel schedules for two-dimensional chains, reuse across ψ.
2. **A chunk whose critical path is its work.** Width near 6 to 12 is the floor isogeny formulas allow; the prototype is at 18 to 25 and can be restructured to more.
3. **A circuit estimate** for a 326-bit modular multiplier and one two-dimensional step. This is the number the fairness verdict rests on and the one we guessed.
4. **The maker and the walk side in Rust**, and a multi-core solver, on an idle machine.
5. **For lattices**: real parameters for tree encodings, and their security restated for parallel time.
6. **A different question worth more than any of these** `[INFERRED]`: is there a sequential step that an ordinary CPU already implements at close to the best possible latency and that admits a maker's shortcut? Every shortcut known lives in arithmetic where it does not.

## 6. Reading ledger

Lines read against the total of the extracted text. Per-claim line ranges are in the two notes.

**Isogeny lane.** eprint 2026/2306: 1–950, 1290–1960 of 3,139 (not Appendices A, B). Its prototype pqTLP: `protocol.py`, `curves.py`, `backend/ec.py`, `backend/hd.py`, `crypto.py`, `parameters.py`, `backend/params.py`, the square-root and plain theta isogeny classes, `calibration.py` 1–60 of 112, the README; not `ideals.py`, `delay.py`, the quaternion backend. Theta-Rust: `theta.rs` 142–262, 380–545, 540–1287 of 1,287; `eccore.rs` 18–80, 148–212, 300–500, 655–708 of 794. eprint 2026/1486: 1–45, 60–78, 392–432 of 700. eprint 2019/166: 776–850, 1105–1215 of 1,482. eprint 2026/1030: 1–200, 1607–1640 of 2,173. eprint 2026/057: 104–112, 145–180 of 2,033 and grep hits. eprint 2026/3346 (Gordias): abstract and introduction to line 140 of the web text, grep hits of 2,323. The timed-release design note: 303 of 303.

**Lattice lane.** As listed in `lattice/NOTES.md` §10: eprint 2025/047, 2023/1716, 2024/1815, 2026/2093, 2026/2094, 2024/540, 2023/1880, 2025/879, 2024/769, 2026/2539, 2025/1870, parts of each; abstracts of four more.

**Searches.** Isogeny lane: 7 Kagi queries. Lattice lane: 14.

**Added to the paper library** (PDF and text). Isogeny lane: eprint 2026/3346 (Gordias, from the opencryptology.org copy), 2026/1486, 2026/1030, 2019/166, 2023/1747. Lattice lane: 2023/1716, 2024/1815, 2026/2093, 2024/540, 2023/1880, 2026/2539, 2025/1870, 2025/339, 2020/755, 2024/769. Nothing is outstanding on the wanted list from this work.

**Not done.** No cryptanalysis of either assumption. No hardware measurement: the multiplier latency ratio is by analogy. No idle-machine timing: every wall-clock figure was taken under load, and minima or CPU seconds are reported. The isogeny maker is unported. No peer-review status was checked for any 2026 paper.

## 7. Files

- `REPORT.md`: this file.
- `isogeny/`: `NOTES.md`; `export_puzzle.py`; `derive.py`; `solver-rs/` (Rust; `src/solver_gen.rs`, `src/counted.rs`, `src/run.rs`, vendored `src/theta_rs/`); `vectors/p3.txt`, `vectors/p6.txt`; `out/`.
- `lattice/`: `NOTES.md`; `ringkh.py`, `puzzle.py`, `bench.py`, `prefix_attack.py`, `depth_model.py`, `tables.py`; `microbench/` (Rust); `out/`.
