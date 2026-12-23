# Deposit description

**Title.** Shuffling Shamir Shares with Public Matchings
**Subtitle.** Conditioned mixing of switching and block-permutation networks, optimistic reconstruction, and accountable carrier eviction
**Author.** Ember Arlynx
**Series and version.** Draft: Release 1 (v0.1.0), 23 December 2026
**Type.** Preprint, with a companion archive (archive name `shuffle`)

## Abstract

A committee of n validators holding Shamir shares of M items can shuffle them with guaranteed output delivery for t < n/3 corruptions by applying secret permutations along a public network of matchings or B-element block partitions. Because the partitions are public, the output permutation must be near uniform conditioned on them; at M = 4,096 and total variation error 2^-40, explicit conditioned bounds from swap-or-not under mix-and-cut or sometimes-recurse need at least 2,668 layers. We study a schedule consisting of one radix-B pass conjugated by a public random permutation followed by public uniform block partitions, and prove by Fourier analysis over Young subgroups S_B^(M/B) <= S_M that 61 layers suffice for pairwise switches (B = 2), 29 layers for 4 x 4 blocks (B = 4), and 15 layers for 16 x 16 blocks (B = 16). Online, each block opens B - 1 masked differences without multiplications; history-hashed systematic Reed-Solomon reconstruction sends parity symbols only on fallback; and one-time signature authentication with accountable eviction prevents corrupt systematic carriers from forcing fallback more than t times in total. Assuming ideal preprocessing, the online phase realises an ideal shuffle against an adaptive adversary without erasures (with a random-oracle KEM channel to senders), whereas the implemented preprocessing is claimed against static corruption. In Isabelle/CryptHOL we machine-check the conditioned chi-square product identity, pair and pass decay, the 15-layer B = 16 bound from explicit Hook-Content premises, per-layer Shamir simulation, the AGL(2, F_2) = S_4 sampler, reconstruction soundness, and the <= t eviction bound; symmetric-group representation bounds and multi-layer composition are proved on paper. For n = 100 and 32-byte items, a validator sends 28.0 MB in 189 online message steps at B = 2 and 23.1 MB in 93 steps at B = 4 (51 steps and 22.9 MB modeled at B = 16), against over 400 MB for prior switching-network committee shuffles.

## Keywords

secret-shared shuffle; switching network; block-permutation network; Young subgroup; butterfly network; Thorp shuffle; mixing time; representation theory of the symmetric group; Shamir secret sharing; robust reconstruction; guaranteed output delivery; accountable eviction; adaptive corruption; non-committing encryption; ML-KEM; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

None. The implementation uses the one-time signatures of the series' scheduling crate (`crates/pqtr-sched`), which the archive includes.

## Licence

Text: Creative Commons Attribution 4.0 International. The software in the archive is under the GNU General Public
License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the LaTeX source (`main.tex`, `appendix.tex`, `refs.bib`) and compiled `main.pdf`
- `isabelle/`: the Isabelle2026/CryptHOL theories of session `Shuffle_Security` (`Shuffle_Mixing.thy`, `Shuffle_Protocol.thy`) and imported library session, `ROOT`, and build records
- `code/research/pq-shuffle/`: the proof manuscript (`PROOF.md`, including section 10 on B-block permutation layers and concordance with the paper), internal referee reports (`REFEREE.md`, `SECOND-READER.md`, `READER-3.md`, `REFEREE-2.md`), notes on prior art (`PRIOR-ART.md`), and verification/comparison scripts with saved outputs: `bound.py`, `block_bound.py` (`block_bound-exact3.out`), `pass3.py` (`pass3.out`), `wreath.py` (`wreath.out`), `spectrum.py`, `compare.py`, `cardshuffles.py`
- `code/docs/horizon/`: the block-shuffle derivation note (`05-block-shuffle.md`) and unit-cost model outputs (`05-block-shuffle-bound.out`, `05-block-shuffle-cost.out`)
- `code/research/pq-shuffle-rs/`: the Rust implementation (`B in {2, 4, 16}`, optimistic reconstruction, WOTS+C carrier eviction) with its unit and exact-view tests, saved measurements (`measurements/n100.out`, `measurements/n100-blocks.out`, `measurements/n100-silent.out`, `measurements/n1000.out`), `measurements/table.py`, and mutation suite
- `code/crates/`: the crates the implementation depends on (`pqtr-core`, `pqtr-sched`)
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- In session `Shuffle_Security`, general-M symmetric-group irrep completeness, Frobenius reciprocity / Young's rule, RSK mass, Stanley's Hook-Content formula (captured as explicit premises of locale `block_16_4096_spectrum`), and Okounkov-Olshanski shifted-Schur bounds are proved on paper rather than derived inside Isabelle; layer counts for B in {2, 4, 8} are evaluated by exact-integer logarithm scripts (`block_bound.py`, `pass3.py`) with 10^-6-bit slack per group, while the 15-layer M = 4,096, B = 16 bound from the locale premises is verified in exact rational arithmetic inside Isabelle. No exported-code conformance test runs Isabelle definitions directly beside the Rust crate.
- The preprocessing (including the B = 4 affine rejection sampler and B = 16 Fisher-Yates + Lagrange sampler) has no complete written or mechanized security proof and is claimed against static corruption only: each validator keeps the pairwise seeds and polynomials it dealt for dispute replay, so a validator corrupted after the shuffle hands them over. Composition with the online phase is argued and checked by exhaustive toy-size view bijections (`M = 4`, `B in {2, 4}`), not proved.
- Validator-to-validator channels are ideal in every theorem; the implementation authenticates them with MACs under ML-KEM keys exchanged at setup (plus WOTS+C one-time signatures on Step-2 carrier broadcasts), and neither MAC/WOTS+C forgery nor setup key-exchange security under adaptive corruption enters the theorem error terms.
- Reaching the <= t fallback cap under WOTS+C carrier eviction in an asynchronous deployment requires honest validators to agree on which assigned carriers failed Step 2 (for instance by recording fallback triggers on the public log); without agreement, selective carrier delays across local timers can transiently diverge local eviction sets. Under pairwise MACs, wrong Step-1 or Step-3 shares leave no third-party transferable evidence.
- With the real channel to senders, and for optimistic reconstruction on the systematic symbols, security holds in the classical random-oracle model only; quantum random-oracle reprogramming is not proved, and SHAKE256 schedule expansion is treated as a random oracle.
- The bound covers schedule P_B (one relabelled radix-B pass followed by uniform block partitions). Schedules of radix passes alone remain conditional on an unproved conjecture.
- Cumulative validator corruptions over the lifetime of un-deleted shares must not exceed t < n/3.
- Costs are measured in one process without a network (steps counted, not timed; one fallback request step added per fallback in `table.py`). Full M = 4,096, n = 100 runs are measured for B = 2 and B = 4 (`n100.out`, `n100-blocks.out`), while B = 16 figures at M = 4,096, n = 100 come from the measured unit-cost model (`05-block-shuffle-cost.out`; B = 16 is executed end-to-end in the test suite at M = 256).
- Competitor preprocessing figures in the comparison table are our estimates from published protocol descriptions (SLIDE's the least certain; DumboMix's a lower bound of three 48-byte commitments per triple), and the conditioned reading of mix-and-cut / sometimes-recurse hybrid arguments has not been confirmed with their authors.
- No external peer review or production security audit has taken place.
