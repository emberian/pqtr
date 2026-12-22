# Deposit description

**Title.** A Clearing Price Without a Book
**Subtitle.** A committee protocol for uniform-price batch auctions, and what an exact price reveals
**Author.** Ember Arlynx
**Series and version.** Dregg Winter Workshop, Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

A uniform-price batch auction that computes its clearing price from published aggregate demand and supply reveals the order book, since the curves' increments are the quantities resting at each level. We present a clearing protocol whose only public outputs are the price and the number of orders. A committee of n = 3f+1 validators holds Shamir shares of sealed orders, computes the least equilibrium price by a search that opens only comparison results, and returns to each trader its own fill; every opened value is either uniformly distributed or determined by the public output. We prove that a static malicious adversary corrupting up to f validators and any set of traders learns only the price, the number of orders, which reserved order slots went unused, and the corrupted traders' own results, assuming ideal preprocessing and private channels. Privacy and correctness are machine-checked in Isabelle/CryptHOL; the preprocessing and adaptive corruption are analyzed on paper. We characterize what the price itself reveals: when no bid exceeds any ask, it equals the highest bid. In a single-process implementation with 100 validators, 1,000 unit orders and 256 price levels, each validator sends 0.78 MB per batch and an order occupies 94 bytes on chain.

## Keywords

batch auction; uniform price; secure multiparty computation; Shamir secret sharing; private order matching; market design; information leakage; ML-KEM; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (when a validator may publish a key share)
- What Can a Dark Market Leave Undecided? (doi:10.5281/zenodo.25310948; the earlier histogram construction)

## Licence

Text: Creative Commons Attribution 4.0, as in the record of the earlier preprint (doi:10.5281/zenodo.25318967). The PDF prints no licence line. Software in the archive: GNU General Public License, version 3 (`code/LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `isabelle/`: the theories of the session `Function_Release` and those it builds on, the session file and the build record
- `code/`: the Rust simulator with its tests, the saved traffic measurement and test outputs, the crates it uses, the demonstration that runs in a browser, the proof manuscript, and the scripts for the computed figures, the abort option and several goods, each with its saved output
- `pqois/`: the hosting cost model with its saved output
- `reports/`: internal review reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- Any f + 1 validators that pool their shares can read every order, before the batch closes and without leaving evidence.
- Privacy and correctness are machine-checked for ideal preprocessing and ideal private channels. The preprocessing, the channel and adaptive corruption are proved on paper.
- That the code follows the machine-checked model was established by reading. The conformance test covers the openings of the residual mode, through an older model.
- The batch is sure to end only if 2f + 1 honest validators hold shares; at n = 3f + 1, one honest validator excluded as late in the preprocessing is enough to lose this.
- The exact price itself reveals information: with no crossing orders it is the highest bid.
- The results are for one batch. Funding an order on a transparent chain reveals its side and size, and settlement is not treated.
- All parties run in one process. The traffic is counted, not observed on a network, and the hosting costs are a model at the prices of one day.
- The novelty statements rest on a literature search with the gaps listed in the paper's notes.
- No external review has taken place.
