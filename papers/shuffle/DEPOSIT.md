# Deposit description

**Title.** Shuffling Shamir Shares with Public Matchings
**Subtitle.** A switching network with a proved mixing bound and optimistic reconstruction
**Author.** Ember Arlynx
**Series and version.** Dregg Winter Workshop, Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

A committee of n validators holding Shamir shares of M items can shuffle them with a switching network controlled by secret shared bits, with guaranteed output delivery for t < n/3 corruptions. The matchings of such a network are public, and no bound on the distance of its output from uniform, conditioned on the matchings, was known at concrete sizes. We present a schedule, one butterfly pass conjugated by a public random permutation followed by public uniform perfect matchings, and prove by Fourier analysis on the symmetric group that 61 layers bring the expected total variation distance below 2^-40 for M = 4,096. We present a protocol that opens one vector per switch and reconstructs optimistically, sending the redundancy of a Reed-Solomon codeword only on fallback. We prove that its online phase realises an ideal shuffle against an adaptive adversary without erasures, assuming ideal preprocessing, and in the random-oracle model with a KEM-based channel to the senders. All proofs are on paper. In a single-process implementation with 100 validators and 32-byte items, each validator sends 28 MB including preprocessing, in 189 message rounds; the published design in this model requires over 400 MB by our evaluation.

## Keywords

secret-shared shuffle; switching network; butterfly network; Thorp shuffle; mixing time; representation theory of the symmetric group; Shamir secret sharing; robust reconstruction; guaranteed output delivery; adaptive corruption; non-committing encryption; ML-KEM; anonymous broadcast

## Companion papers cited

None. The implementation uses the one-time signatures of the series' scheduling crate (`crates/pqtr-sched`), which the archive includes.

## Licence

The earlier preprint (v0.3.0, doi:10.5281/zenodo.25318967) prints no licence line, so the licence of the paper is to be
chosen at the deposit. The software in the archive is under the GNU General Public License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `code/research/pq-shuffle/`: the proof manuscript (`PROOF.md`), the readers' reports (`REFEREE.md`, `SECOND-READER.md`, `READER-3.md`, `REFEREE-2.md`), the notes on prior art, and the scripts with their saved outputs: `bound.py` (layer counts), `spectrum.py` (exact checks of the identity and the lemmas at small sizes), `compare.py` (every figure of the comparison with its source)
- `code/research/pq-shuffle-rs/`: the Rust implementation with its tests, the saved measurements (`measurements/*.out`), `measurements/table.py` (every figure of the cost table from the saved runs), and the mutation list with its runner
- `code/crates/`: the crates the implementation depends on
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- Nothing is machine-checked. The layer counts are floating-point evaluations of the proved bound.
- The preprocessing has no written proof, is claimed for a static adversary, and its composition with the online phase is not proved; the online result assumes ideal preprocessing.
- With the real channel to senders the result is in the random-oracle model with classical queries only.
- The reconstruction lemma for the optimistic variants and the channel corollary were read once and repaired; the repairs have had no second reader.
- The bound covers the schedule with one relabelled butterfly pass. For butterfly passes only it is conditional on a conjecture checked at M = 8 and partly at M = 16.
- Costs are measured in one process without a network: message steps are counted, not timed, and no timing is reported.
- The optimistic reconstruction saves communication only while the validators at the systematic positions respond; t corrupt validators can force the fallback in almost every reconstruction, and no rule excludes them. A wrong symbol in the optimistic part leaves no evidence for third parties.
- The threshold t counts corruptions over the whole lifetime of the shares.
- In the comparison, the preprocessing figures for the other designs are our estimates from their descriptions; their authors have not been asked. SLIDE's is the least certain.
- The statement that almost every network of logarithmic depth mixes all elements follows from published work; no author of that work has been asked whether it is known.
- No external review has taken place.
