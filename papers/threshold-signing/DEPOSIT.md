# Deposit description

**Title.** When May a Committee Sign?
**Subtitle.** Post-quantum threshold and durable-puncture quorum signatures on the outcome of BFT consensus
**Author.** Ember Arlynx
**Series and version.** Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive
**IACR AI Policy.** Predominantly AI-generated work

## Abstract

A Byzantine-fault-tolerant committee of n = 3f + 1 validators often signs consensus outcomes for external verifiers that hold only the committee's verification key. We determine when an honest validator may emit a partial signature and present two post-quantum signing constructions meeting that bound. First, attaching partial signatures of an un-rounded outcome to Tendermint precommits is insecure at every reconstruction threshold k <= 3f + 1: in a six-round execution, an adversary controlling f validators obtains all 3f + 1 valid shares and reconstructs a verifiable signature on an outcome that is never decided, while even round-bound precommit signing at k = 2f + 1 yields a valid signature before any validator decides. External verifiers without consensus finality state therefore require the decision rule, under which multi-slot unforgeability across M slots and f adaptive corruptions reduces in Isabelle/CryptHOL with loss M to single-key EUF-CMA security. Second, we construct a one-post-decision-message Module-LWE threshold signature scheme with durable pre-sign lock quorums, an exact integer cyclotomic-trace challenge cap, BDLOP share attribution, and erasure-free adaptive dealer simulation; signatures are 9,256 bytes and verify in 0.266 ms independently of n up to n = 2,000. Third, for committees avoiding distributed key generation and lattice assumptions, durable-puncture WOTS+C quorum signatures over 56-byte epoch roots sign at 2,606 bytes for n = 4.

## Keywords

post-quantum threshold signatures; BFT consensus; Tendermint; Module-LWE; Hint-MLWE; adaptive corruption; WOTS+C; puncturable GGM trees; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (doi:10.5281/zenodo.25568603; threshold decryption timing on BFT consensus outcomes)
- Threshold Release Without a Ceremony (doi:10.5281/zenodo.25568605; committed GGM/WOTS+C schedules and durable puncturing)
- Stock ML-KEM Keys Without a Dealer (doi:10.5281/zenodo.25568610; honest-majority distributed key generation)
- One Master Key for Every Future Block (doi:10.5281/zenodo.25568614; adaptive lattice release and forked-board guards)

## Licence

Text: Creative Commons Attribution 4.0 International. The software in the archive is under the GNU General Public License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: LaTeX sources (`main.tex`, `appendix.tex`, `refs.bib`, `figures/`) and `main.pdf`
- `isabelle/`: `isabelle/signing/Threshold_Signing.thy` and its parent sessions in `ROOT`
- `code/`: `crates/pqtr-sign` (Regime A Module-LWE threshold signing, Regime B durable-puncture WOTS+C quorum signing, `pqtr-bft` coupling, unit and adversarial tests, `examples/sign_bench.rs`, and `research/bench.out`)

## Known limitations of this draft

- Regime A uses a standalone 5,416-byte Module-LWE verification key and 9,256-byte signature format rather than FIPS 204 ML-DSA.
- Regime A consumes one pre-dealt signing pool per signed decision (up to 2,796,202 pools per epoch key), and Regime B fixes the epoch slot count in each 56-byte `EpochRoot` at epoch start.
- At Shamir degree f, any f + 1 colluding validators can sign off-chain without detection.
- Single-use pool consumption and Rule P puncturing rely on `Durable` writes not retaining overwritten blocks on copy-on-write storage media.
- Session `Threshold_Signing` mechanizes the consensus timing lower bounds, the multi-slot EUF-CMA reduction against an ideal Shamir functionality, durable lock fork prevention, Lemma X exchangeability, trace positivity, and Rule P accountability; the concrete Hint-MLWE, Module-SIS, BDLOP binding, and QROM arguments for Regime A are paper proofs.
- No external review has taken place.
