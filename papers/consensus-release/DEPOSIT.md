# Deposit description

**Title.** When May a Validator Release Its Share?
**Subtitle.** Threshold key release on the outcome of BFT consensus
**Author.** Ember Arlynx
**Series and version.** Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

A BFT blockchain can hold a threshold decryption key for each future outcome and release it once that outcome is decided. We ask when a validator may publish its key share. Attaching the share to a Tendermint precommit under a key indexed by height and outcome is insecure for every reconstruction threshold: in a six-round execution, an adversary controlling f of n = 3f+1 validators and the message schedule obtains every honest validator's share for an outcome that is never decided, although each follows the protocol. We identify two safe rules. First, a share may accompany a Tendermint precommit if the key is bound to the height, round and block and the reconstruction threshold is 2f+1; because a sender encrypting before consensus cannot predict the deciding round, this rule serves per-block decryption contexts unless paired with per-round layered keys, and f+1 honest precommits let the adversary reconstruct the key before any validator decides, though no conflicting block can thereafter be decided. Second, a validator can release after its own decision at any threshold above f. Both rules are machine-checked in Isabelle/CryptHOL for models of Tendermint and of CometBFT's locking rule under adaptive corruption; for M keys drawn by an ideal dealer, post-decision security reduces to M times the IND-CCA advantage of an abstract ML-KEM-interface KEM plus 2^-147.

## Keywords

threshold decryption; BFT consensus; Tendermint; CometBFT; key release; adaptive corruption; ML-KEM; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- Stock ML-KEM Keys Without a Dealer (doi:10.5281/zenodo.25568610; key generation without a dealer)
- Threshold Release Without a Ceremony (doi:10.5281/zenodo.25568605; release with no shared key)
- Slot Keys That 2f Validators Cannot Read (doi:10.5281/zenodo.25568610; release at threshold 2f + 1, and the per-round layer)

## Licence

Text: Creative Commons Attribution 4.0 International. The software in the archive is under the GNU General Public
License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `isabelle/`: the theories, the session file, and the build record of every session at the committed tree
- `code/`: the release and key-generation code, the two consensus harnesses, the conformance tests, the script for the numbers in the text
- `evidence/`: the scripts for the Tendermint and AptosBFT executions, with their saved outputs
- `reports/`: internal review reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- The KEM in the bounds is abstract: nothing links it to FIPS 203 or to its mechanized security proof. No running time is stated for any reduction.
- The seed-expansion term of the bounds is not bounded; the abstract's bound is the instance with fair bits, where it is zero.
- Keys from the modelled key-generation session are treated for the decision rule in the abstract model only, with validators that follow the protocol during generation and all keys made before consensus starts.
- Nothing shows that a decided slot's key becomes available: no model has a clock.
- Under the vote rule a key can be reconstructed before any validator has decided, and the bound covers only a challenge issued after a conflicting decision.
- Under the vote rule each key index of a list fixed before the game has its own key; deployed encrypted mempools use one long-term key with a context per block.
- The end-to-end theorems cover one height, and in them a slot is a block.
- At degree f, any f + 1 validators can reconstruct a key without detection.
- The table of other protocols is argued or replayed, not proved.
- The CometBFT model is a reading of the Go source, and the conformance tests cover the abstract model only.
- No audit theory checks the cited theorems for oracles outside the session `Consensus_Coupling`.
- No external review has taken place.
