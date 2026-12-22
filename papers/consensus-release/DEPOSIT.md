# Deposit description

**Title.** When May a Validator Release Its Share?
**Subtitle.** Threshold key release on the outcome of BFT consensus
**Author.** Ember Arlynx
**Series and version.** Dregg Winter Workshop, Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

A BFT blockchain can hold a threshold decryption key for each future outcome and release it once that outcome is decided. We study when a validator may safely publish its key share. We show that the natural rule, attaching the share to a Tendermint precommit under a key indexed by height and value, is insecure for every reconstruction threshold: in a six-round execution, an adversary controlling f of n = 3f+1 validators and the message schedule obtains the shares of all honest validators for a value that is never decided, while they follow the protocol. We then identify two safe rules. A share may accompany a vote if the key is bound to the round and the block, the vote is the precommit of a locked validator, and the reconstruction threshold is exactly 2f+1; otherwise a validator must release only after it has itself decided. Both rules are machine-checked in Isabelle/CryptHOL for models of Tendermint and of CometBFT's locking rule under adaptive corruption. For release after decision we reduce security to the IND-CCA security of an abstract KEM with the interface of ML-KEM: for M keys the adversary's advantage is at most M times the sum of the KEM advantage and 2^-147.

## Keywords

threshold decryption; BFT consensus; Tendermint; CometBFT; key release; adaptive corruption; ML-KEM; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- Stock ML-KEM Keys Without a Dealer (key generation without a dealer)
- Threshold Release Without a Ceremony (release with no shared key)
- Slot Keys That 2f Validators Cannot Read (release at threshold 2f + 1, and the per-round layer)

## Licence

The earlier preprint (v0.3.0, doi:10.5281/zenodo.25318967) prints no licence line, so the licence of the paper is to be
chosen at the deposit. The software in the archive is under the GNU General Public License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `isabelle/`: the theories, the session file and the build record
- `code/`: the release and key-generation code, the two consensus harnesses, the conformance tests, the script for the numbers in the text
- `evidence/`: the scripts for the Tendermint and AptosBFT executions, with their saved outputs
- `reports/`: internal review reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- The KEM in the bounds is abstract: nothing links it to FIPS 203 or to its mechanized security proof.
- In the line-by-line model the six-round execution is machine-checked with adaptive corruption only: at f = 1 that model has no run of the schedule with the corrupt validator fixed from the start.
- Keys from the modelled key-generation session are treated for the decision rule only, with validators that follow the protocol during generation and all keys made before consensus starts.
- Nothing shows that a decided slot's key becomes available: no model has a clock.
- Under the vote rule a key can be reconstructed before any validator has decided.
- At degree f, any f + 1 validators can reconstruct a key without detection.
- The table of other protocols is argued or replayed, not proved.
- The CometBFT model is a reading of the Go source, and the conformance tests cover the abstract model only.
- No external review has taken place.
