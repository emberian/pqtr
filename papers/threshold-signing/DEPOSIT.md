# Deposit description

**Title.** When May a Committee Sign?
**Subtitle.** Post-quantum threshold and durable-puncture quorum signatures on the outcome of BFT consensus
**Author.** Ember Arlynx
**Series and version.** Draft: Release 1 (v0.1.0), 23 December 2026
**Type.** Preprint, with a companion archive
**IACR AI Policy.** Predominantly AI-generated work

## Abstract

A Byzantine-fault-tolerant committee of n = 3f + 1 validators often signs consensus outcomes for external verifiers that hold only the committee's verification key. We determine when an honest validator may emit a partial signature and present two post-quantum signing constructions meeting that bound. First, attaching partial signatures of an un-rounded outcome to Tendermint precommits is insecure at every reconstruction threshold k <= 3f + 1: in a six-round execution, an adversary controlling f validators obtains all 3f + 1 valid shares and reconstructs a verifiable signature on an outcome that is never decided, while even round-bound precommit signing at k = 2f + 1 yields a valid signature before any validator decides. External verifiers without consensus finality state therefore require the decision rule, under which multi-slot unforgeability across M slots and f adaptive corruptions reduces in Isabelle/CryptHOL with loss M to single-key EUF-CMA security. Second, we construct a one-post-decision-message Module-LWE threshold signature scheme with durable pre-sign lock quorums, an exact integer cyclotomic-trace challenge cap, BDLOP share attribution, and erasure-free adaptive dealer simulation; signatures are 9,256 bytes at every committee size and verify in 0.233 ms. For committees beyond n = 2,000, a cohort of about 390 dealers drawn by anonymous sortition replaces all-validator dealing, which lowers the dealing messages a validator receives per pool at n = 100,000 from 1,198 to 4.70 MiB; the cohort's 2^-128 survivor bound, erasure-free exchangeability, and number-theoretic transform share evaluation are machine-checked in Lean 4. Third, for committees avoiding distributed key generation and lattice assumptions, durable-puncture WOTS+C quorum signatures over 56-byte epoch roots sign at 2,606 bytes for n = 4.

## Keywords

post-quantum threshold signatures; BFT consensus; Tendermint; Module-LWE; Hint-MLWE; adaptive corruption; cryptographic sortition; sparse dealing; number-theoretic transform; WOTS+C; puncturable GGM trees; Isabelle/HOL; CryptHOL; Lean 4; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (doi:10.5281/zenodo.25568603; threshold decryption timing on BFT consensus outcomes)
- Threshold Release Without a Ceremony (doi:10.5281/zenodo.25568605; committed GGM/WOTS+C schedules and durable puncturing)
- Stock ML-KEM Keys Without a Dealer (doi:10.5281/zenodo.25568610; honest-majority distributed key generation)
- One Master Key for Every Future Block (doi:10.5281/zenodo.25568614; adaptive lattice release and forked-board guards)
- Shuffling Shamir Shares with Public Matchings (doi:10.5281/zenodo.25568669; the verifiable shuffle that the anonymous ticket board of sparse dealing assumes)

## Licence

Text: Creative Commons Attribution 4.0 International. The software in the archive is under the GNU General Public License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: LaTeX sources (`main.tex`, `appendix.tex`, `refs.bib`, `figures/`) and `main.pdf`
- `isabelle/`: `isabelle/signing/Threshold_Signing.thy` and its parent sessions in `ROOT`
- `code/docs/threshold-signing-checks/`: `numbers.py` and its saved output, the arithmetic behind the cohort and byte figures of sparse dealing; `commitment.py` and its saved output, the lattice-estimator run behind the block sizes of Regime A and of its share commitments
- `code/`: `crates/pqtr-sign` (Regime A Module-LWE threshold signing, Regime B durable-puncture WOTS+C quorum signing, `pqtr-bft` coupling, unit and adversarial tests, `examples/sign_bench.rs`, and `research/bench.out`) and `crates/pqtr-sparse` (anonymous-ticket sortition and rank-closed cuts, transform-based Shamir evaluation and fast Lagrange interpolation over Z_268369921, the sparse key and pool ceremonies, their byte model, tests, `examples/sparse_bench.rs`, and `research/bench.out`), with the crates they depend on
- `evidence/panzk/lean/PanZk/Bushel/`: the Lean 4 modules `SparseDealing.lean` (Result 7) and `WalletAuthority.lean` (the custody state machine named in Section 7). They are single files of a larger Lean project and are archived as source, without that project's build files

## Known limitations of this draft

- Regime A uses a standalone 5,416-byte Module-LWE verification key and 9,256-byte signature format rather than FIPS 204 ML-DSA.
- Regime A consumes one pre-dealt signing pool per signed decision (up to 2,796,202 pools per epoch key), and Regime B fixes the epoch slot count in each 56-byte `EpochRoot` at epoch start.
- At Shamir degree f, any f + 1 colluding validators can sign off-chain without detection.
- Single-use pool consumption and Rule P puncturing rely on `Durable` writes not retaining overwritten blocks on copy-on-write storage media.
- Sparse dealing: the anonymity of the dealer cohort rests on a verifiable shuffle of ticket leaves and on envelopes that do not identify their sender, neither of which the implementation supplies (its tests and benchmark use a permutation known to the caller and run a ceremony in one process, at n <= 256; the shuffle and the signature scheme of the votes on a cut are interfaces). The cohort floor of 81 requires honest winners' tickets to reach every honest validator before the vote on a cut; without that the floor is 1,389 and the expected cohort 2,889 at n = 100,000. The cohort is sized for one uncorrupted honest dealer, for which the Hint-MLWE residual width is 1/2 rather than 1/sqrt(2) and no lattice estimate is given. Reconstruction still takes f + 1 partial signatures (33,334 of 36,724 bytes at n = 100,000). A dealer does not prove to the seats that its shares lie on one degree-f polynomial or open to A s + e with short s and e, so a bad dealer makes signing fail on the norm check and is not identified. The Merkle root over the seat commitments is computed in one process; a deployment needs the seats to agree on it. Evidence of two tickets excludes a slot and does not name a seat. The per-validator megabytes at n = 100,000 are computed from message encodings; no ceremony was run at that size. The binomial tails that fix the win threshold and the cap on a cut are computed in floating point; Lean certifies the cap's tail at n = 100,000 to 2^-123.
- Binding of the share commitments: the rank k0 = 4 that binds a seat to its share gives 149.8 classical Core-SVP bits at n = 4 but 115.6 at n = 100, 96.4 for the largest sparse cut (674 dealers) and 91.1 at n = 2,000, because the bound on an opening grows with the number of dealers. A seat that finds a short kernel vector can send wrong shares that pass the share check; signing then fails on the norm check and no seat is blamed. Unforgeability does not depend on it. k0 = 6 with m_r = 18 gives 162.1 bits at n = 2,000 for a 19,242-byte partial signature; the implementation and all measurements are at (k0, m_r) = (4, 16).
- The Lean 4 module `PanZk.Bushel.SparseDealing` proves the transform identity, the conditional exchangeability for a fixed cohort and corruption set, the counting bound 2^128 C(f, m) <= C(n, m) and the closure of a certified cut. That the lowest-ranked seats are uniformly distributed to an adaptive adversary, and the composition with the Isabelle Lemma X simulation, are argued on paper.
- Session `Threshold_Signing` mechanizes the consensus timing lower bounds, the multi-slot EUF-CMA reduction against an ideal Shamir functionality, durable lock fork prevention, Lemma X exchangeability, trace positivity, and Rule P accountability; the concrete Hint-MLWE, Module-SIS and QROM arguments for Regime A, and the hiding and binding of its share commitments, are paper proofs; their block sizes are outputs of the lattice estimator.
- No external review has taken place.
