# Deposit description

**Title.** Shuffling Shamir Shares with Public Matchings
**Subtitle.** A switching network with a proved mixing bound and optimistic reconstruction
**Author.** Ember Arlynx
**Series and version.** Dregg Winter Workshop, Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

A committee of n validators holding Shamir shares of M items can shuffle them with a switching network controlled by secret shared bits, with guaranteed output delivery for t < n/3 corruptions. The matchings are public, so the output must be near uniform given them; the explicit bounds from swap-or-not under mix-and-cut or sometimes-recurse need at least 2,668 layers for M = 4,096 and 2^-40. We present a schedule, one butterfly pass conjugated by a public random permutation followed by public uniform matchings, and prove by Fourier analysis on the symmetric group that 61 layers suffice. Our protocol opens one vector per switch and sends the redundancy of a Reed-Solomon codeword only on fallback. We prove that its online phase realises an ideal shuffle against an adaptive adversary without erasures, assuming ideal preprocessing, and with a KEM-based channel to the senders in the random-oracle model; the implemented preprocessing is claimed against static corruption only. All proofs are on paper. In a single-process implementation with 100 validators and 32-byte items, each validator sends 28 MB including preprocessing, in 189 message steps after the input deadline; the published switching-network design would send over 400 MB by its formulas and our estimate of its preprocessing.

## Keywords

secret-shared shuffle; switching network; butterfly network; Thorp shuffle; mixing time; representation theory of the symmetric group; Shamir secret sharing; robust reconstruction; guaranteed output delivery; adaptive corruption; non-committing encryption; ML-KEM; anonymous broadcast

## Companion papers cited

None. The implementation uses the one-time signatures of the series' scheduling crate (`crates/pqtr-sched`), which the archive includes.

## Licence

Text: Creative Commons Attribution 4.0 International. The software in the archive is under the GNU General Public
License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `code/research/pq-shuffle/`: the proof manuscript (`PROOF.md`, with a concordance of its numbering and vocabulary with the paper's), the readers' reports (`REFEREE.md`, `SECOND-READER.md`, `READER-3.md`, `REFEREE-2.md`), the notes on prior art, and the scripts with their saved outputs: `bound.py` (layer counts), `spectrum.py` (exact checks of the identity and the lemmas at small sizes), `compare.py` (every figure of the comparison with its source), `cardshuffles.py` (the layer counts that swap-or-not, mix-and-cut, sometimes-recurse and the Thorp shuffle bounds give at 4,096 items)
- `code/research/pq-shuffle-rs/`: the Rust implementation with its tests, the saved measurements (`measurements/*.out`), `measurements/table.py` (every figure of the cost table from the saved runs), and the mutation list with its runner
- `code/crates/`: the crates the implementation depends on
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- Nothing is machine-checked. The layer counts are floating-point evaluations of the proved bound.
- The preprocessing has no written proof and is claimed for a static adversary: each validator keeps the seeds and polynomials it dealt, so a validator corrupted after the shuffle hands them over. Its composition with the online phase is not proved; the adaptive, erasure-free result is for the online phase with ideal preprocessing.
- The channels between validators are ideal in every result. The implementation authenticates them with MACs under keys exchanged with ML-KEM at setup; neither a forgery nor that key exchange under adaptive corruption is in any error term.
- With the real channel to senders, and for the optimistic reconstruction on the systematic symbols, the result is in the random-oracle model with classical queries only. The schedule's expansion by SHAKE256 is treated as a random oracle.
- The reconstruction lemma for the optimistic variants and the channel corollary were read once and repaired; the repairs have had no second reader. The mixing appendix was rewritten from the manuscript and has not been compared with it line by line.
- The bound covers the schedule with one relabelled butterfly pass. For butterfly passes only it is conditional on a conjecture checked at M = 8 and partly at M = 16.
- Costs are measured in one process without a network: message steps are counted, not timed, and no timing is reported. The process does not send the fallback's request for the remaining symbols; the step counts under withholding (315, at most 378) add one step per fallback to the measured 252, by arithmetic in `measurements/table.py`.
- The optimistic reconstruction saves communication only while the validators at the systematic positions respond; t corrupt validators can force the fallback in almost every reconstruction, and no rule excludes them. A wrong symbol in the optimistic part leaves no evidence for third parties.
- The exhaustive comparison of views runs at four items, with seed-derived shares replaced by uniform ones and ciphertexts between honest parties omitted, for static corrupt sets.
- The threshold t counts corruptions over the whole lifetime of the shares.
- In the comparison, the preprocessing figures for the other designs are our estimates from their descriptions; their authors have not been asked. SLIDE's is the least certain; DumboMix's is a lower limit of ours (three commitments per triple), since its paper gives bytes per triple in a figure only.
- The layer counts for mix-and-cut and sometimes-recurse rest on our reading that their hybrid arguments hold conditioned on the round keys; the authors have not been asked.
- The statement that almost every network of logarithmic depth mixes all elements follows from published work, through an inequality inside the proof of Bernstein's Theorem 17, which was read and not re-derived; no author of that work has been asked whether it is known.
- The paper says the archive is reached by the identifier on its first page; that DOI is put in the title block when the deposit draft is created.
- No external review has taken place.
