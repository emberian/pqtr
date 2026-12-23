# Deposit description

**Title.** One Master Key for Every Future Block
**Subtitle.** Erasure-free adaptive lattice threshold identity-based encryption, arbitrary-board safety, and private claimant release
**Author.** Ember Arlynx
**Series and version.** Draft: Release 1 (v0.1.0), 23 December 2026
**Type.** Preprint, with a companion archive (archive name `lattice-tibe`)

## Abstract

With threshold identity-based encryption and a consensus outcome or gate predicate as the identity, a validator set publishes one constant-size public key for an epoch and later extracts a decryption key either publicly for a decided block or privately for one authorized claimant. Pairing-based constructions are not post-quantum, and prior concrete lattice constructions assume a trusted dealer, static corruptions, or an agreed active set. We present a dealer-free lattice threshold identity-based encryption scheme for n >= 3f + 1 validators tolerating f Byzantine faults, with robust degree-f key extraction and publicly verifiable evidence against every incorrect share. First, we prove adaptive-identity IND-CPA security against f adaptive corruptions at every n >= 3f + 1 in the random-oracle model under Ring-LWE and decisional NTRU assumptions with zero randomness erasure: because dealing headers are statistically independent of their fresh Gaussian parts and public messages depend only on qualified sums, unrevealed honest contributions are exchangeable given their sum. Second, we show that on an untrusted or forked log, exposing two syndromes of one mask pool lets an adversary solve for the identity mask component and select high-norm challenges; adding one pre-syndrome quorum lock restores exact secrecy bounds on arbitrary boards at zero extra messages on the committee's own BFT log. Third, we give a private claimant-release protocol binding a fresh 1.2 kB ML-KEM-768 encapsulation key into the gate witness with approve-time incarnation advance and post-sweep public attribution. Finally, we prove a regularity-backed one-message post-decision variant, expose and repair on an index-2 sublattice an exact mod-2 parity leak in monomial multi-pool extraction, and map quantum random-oracle bounds. Algebraic invariants, quorum and decoder bounds, arbitrary-board lock safety, approve-time incarnation exclusivity, exchangeable adaptive simulation, and aggregate game hops are machine-checked in Isabelle/CryptHOL; lattice reductions are proved on paper. Each extracted key consumes a dealt Gaussian mask of 7.22 MiB received per validator at n = 100 (7.43 MiB with per-receiver key commitments).

## Keywords

threshold identity-based encryption; lattice-based cryptography; adaptive corruption; BFT consensus; Tendermint; distributed key generation; verifiable secret sharing; Hint-RLWE; NTRU; private claimant release; quantum random-oracle model; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (doi:10.5281/zenodo.25568603; consensus-coupled release timing and BFT execution models)
- Threshold Release Without a Ceremony (doi:10.5281/zenodo.25568605; silent ML-KEM schedules and Construction S common-matrix Module-LWE mempool release)
- Stock ML-KEM Keys Without a Dealer (doi:10.5281/zenodo.25568610; dealer-free threshold ML-KEM and linear Module-LWE slot keys for enumerable outcomes)

## Licence

Text: Creative Commons Attribution 4.0 International. The software in the archive is under the GNU General Public
License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the LaTeX source (`main.tex`, `appendix.tex`, `refs.bib`, `figures/`) and compiled `main.pdf`
- `isabelle/`: the theories of session `C1_Release` (including `C1_Usable.thy` mechanizing `lock_quorum_unique_syndrome`, `no_pad_on_two_pools`, `arbitrary_board_budget_bound`, `approve_time_incarnation_exclusive`, and `exchangeable_sum_lazy_designation`) and imported sessions, `ROOT`, and build records
- `code/`: the implementation (`crates/pqtr-c1` with hash-based DEM `E3`, header key commitments `E4`, single-envelope complaints `E5`, durable crash-recovery stores, and 135-site mutation suite), measurement binaries, conformance tests, and Python verification scripts with saved outputs (`docs/lattice-tibe-checks/`, `docs/c1/v2/scripts/`, `docs/c1/v2/usable/`, `docs/c1/v2/one-message/`)
- `code/crates/pqtr-sparse`: the sortition dealer cohort for committees above n = 2000 (anonymous one-time tickets, cuts closed under ticket rank, cohort sizing to 2^-128, and a Module-LWE signing pool dealt by the cohort); `evidence/panzk/lean/PanZk/Bushel/SparseDealing.lean`: its Lean 4 module (`rank_closed_cut_128bit_survivor`, `anonymous_sortition_128bit_survivor_bound`, `sparse_sum_exchangeable`)
- `evidence/`, `reports/`: full paper-proof notes (`theorem.md`, `usable.md`, `one-message.md`, `small-dealing-proof.md`, `consistency-liveness.md`, `qrom.md`, `reeval/lattice-tier.md`), referee reports, and implementation reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- Any f + 1 colluding validators hold the master trapdoor (s', s) and can extract keys undetected, below the 2f + 1 consensus quorum.
- Against quantum random-oracle queries to the identity hash H_id, known reductions incur Zhandry's small-range and Q_id^4 semi-constant losses and are vacuous for Q_id >= 2^20; a tight QROM threshold-IBE proof remains open, and explicit round-by-round BCS constants for the dealing proof are not derived.
- The end-to-end adaptive secrecy theorem (`Theorem A-large'`, `Theorem P`, `Theorem B(5)`) and one-message theorem (`Theorem OM`) are paper proofs composing machine-checked Isabelle/CryptHOL components (`C1_Release`) with paper lattice lemmas (convolution, GPV preimage sampling, Hint-RLWE, dealing leakage, and `[1 | a]` regularity).
- No full-committee execution was run at n = 2000: wire sizes there are exact formulas checked by unit tests, and timings are single-operation measurements (pool verification scaled from 96 of 1,333 dealings at 3.76 ms each).
- Dense pool dealing is quadratic in total (470.5 MiB received per validator per pool at n = 2000). Above n = 2000 it is to be replaced by a sortition cohort of dealers, to which Lemma X applies because it needs only one uncorrupted honestly dealt dealer: `crates/pqtr-sparse` implements the cohort (at least 81 and at most 674 dealers of an expected 390 at n = 100,000, cut by ticket rank) and its Lean 4 survivor bound, for Module-LWE signing pools. No Gaussian pool of this paper has been dealt by a cohort, `Theorem A-large'` is not re-proved for anonymous dealers, and a dealing header still grows linearly in n. The cohort's secrecy assumes a ticket shuffle whose order no party knows, delivery of dealings that hides the dealer, and tickets that reach the validators before they vote (2,889 expected dealers at n = 100,000 otherwise); the crate provides none of the three.
- Once the release budget Q of a master key (2^36 pool assignments at n = 100; 2^30 at n = 2000) is spent, requests wait; epoch master-key rotation is not automated.
- In the one-message variant (`Theorem OM`), computational narrow-MLWE and trapdoor-RLWE terms carry Ringtail's per-pool query guess factor (Q_H + Q), and consensus agreement (or a pre-decision Lock for claims) is required; multi-pool monomial extraction on p = (2, X - 1) requires dealer randomness erasure (E1) under adaptive corruption and has proved eigenvalue tail bounds up to k <= 12 outputs per session.
- Classical hardness estimates evaluate unstructured RLWE/MSIS and Gaussian NTRU rather than TrapGen's rejection-conditioned distribution, and do not model announced quasi-polynomial quantum algorithms on small-rank power-of-two cyclotomic lattices.
- The Rust implementation has not been hardened for constant-time execution or externally audited.
