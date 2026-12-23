# Deposit description

**Title.** A Clearing Price Without a Book
**Subtitle.** Leak-free batch auctions across single and coupled markets, inside-MPC fill clamping, and shielded settlement
**Author.** Ember Arlynx
**Series and version.** Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

A uniform-price batch auction that computes its clearing price from published aggregate demand and supply reveals its order book, because finite differences of those curves equal the quantities resting at each price level. We present a clearing protocol for a committee of n = 3f+1 validators holding degree-f Shamir shares of pre-masked sealed orders whose only public market outputs are the least equilibrium price and the order count. Crossing priority at the clearing price is ordered by side so active buyers execute ahead of seller buy-backs, maximizing traded volume min(B_>=(p*), A_<=(p*)), while an inside-MPC O(sqrt(B)) block search over the monotone residual sequence clamps every fill before opening and closes multi-unit sandwich leakage; in certified unit-order mode, pre-committed beacon sharings weight an F_{8191^13} equilibrium check (2^-169 soundness error, 22 B per validator). Extending to multiple goods on Baldwin and Klemperer's unimodular demand boundary, we clear K conversion-coupled books by a scalar threshold search over minted complete sets whose counterfactual base prices are counted under shares, and design a shielded JoinSplit settlement protocol with recursive Legendre-Fenchel duality certificates. Price optimality, side-aware volume maximization, telescoped clamping, and single-good protocol security are machine-checked in Isabelle/CryptHOL, with coupled markets, preprocessing, adaptive corruption, quantum random-oracle bounds, and settlement proved on paper. At n = 100, 1,000 unit orders, and 256 levels, each validator sends 539.7 kB (561.4 kB certified) for one good and 7.1-9.5 MB across 8 coupled goods, with 94 B per order on chain.

## Keywords

batch auction; uniform price; unimodular demand types; product-mix auction; secure multiparty computation; Shamir secret sharing; private order matching; shielded settlement; ML-KEM; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (doi:10.5281/zenodo.25568603; threshold key release timing on BFT consensus outcomes)
- Threshold Release Without a Ceremony (doi:10.5281/zenodo.25568605; committed ML-KEM key schedules and QROM selective-opening security)
- What Can a Dark Market Leave Undecided? (doi:10.5281/zenodo.25310948; the earlier histogram construction)

## Licence

Text: Creative Commons Attribution 4.0, as in the record of the earlier preprint (doi:10.5281/zenodo.25318967). The PDF prints no licence line. Software in the archive: GNU General Public License, version 3 (`code/LICENSE`).

## Contents of the archive

- `paper/`: the LaTeX source, computed TikZ figures, bibliography, and compiled `main.pdf`
- `isabelle/`: the 18 theories of the session `Function_Release` (including `Function_Release_Clamp`) and parent sessions, the session `ROOT` file, and the build record
- `code/`: the Rust simulator (`research/function-release-rs`, including `clear.rs`, `turning.rs`, and `goods.rs`) with its 66 library tests, heap-wiping erasure test, and 68-entry mutation suite, saved traffic and coupled-book measurements (`traffic.out`, `coupled.out`, `goods-tests.out`, `clamp-mutations.out`), the browser demonstration, the paper proof manuscript (`PROOF.md`), and the multi-good, abort-option, and settlement design specifications
- `pqois/`: the hosting cost model with its saved output and the recursive proving-machine duality analysis
- `reports/`: internal review and audit reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- Any f + 1 validators that pool their shares can read every order before the batch closes without leaving evidence, can alter openings if f honest shares are delayed, and can break pool solvency in the market's two assets unless paired with recursive duality proofs.
- In Isabelle/CryptHOL, price optimality, side-aware volume maximization (`side_aware_maximizes_crossing_trade`), telescoped clamping (`fills_telescoped`, `nothing_left_at_equilibrium`, `falling.clip`), product-check soundness, and the pre-clamp active round programs (`malicious_private`, `malicious_correct`) are machine-checked; restating the active round programs over the inside-MPC clamp combinators is pending, and coupled markets, preprocessing composition, post-preprocessing adaptive corruption, QROM bounds, and settlement are proved on paper.
- The batch is guaranteed to terminate without abort only if 2f + 1 honest validators hold preprocessed shares; at n = 3f + 1, one honest validator excluded for lateness during offline preprocessing allows an all-or-nothing abort.
- The exact clearing price itself reveals mathematical properties of the book (with no crossing orders it equals the highest buyer bid), deterministic slot priority leaves a 1-bit rationing-boundary residue to a trailing marginal order, and in coupled books y* reveals a cross-book aggregate when nonzero.
- The shielded JoinSplit settlement circuits (`BIND`, `SETTLE`, and signature bridge) and recursive Legendre-Fenchel duality books are formal designs proved on paper and are neither implemented nor measured end-to-end.
- All clearing parties run in one process; traffic is counted accurately from real serialized messages rather than observed over a wide-area network, and hosting fees are modeled at one day's market prices.
- No external peer review or production security audit has taken place.
