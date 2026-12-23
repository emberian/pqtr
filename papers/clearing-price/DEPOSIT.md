# Deposit description

**Title.** A Clearing Price Without a Book
**Subtitle.** Leak-free batch auctions across single and coupled markets, inside-MPC fill clamping, and shielded settlement
**Author.** Ember Arlynx
**Series and version.** Draft: Release 1 (v0.1.0), 23 December 2026
**Type.** Preprint, with a companion archive

## Abstract

A uniform-price batch auction that computes its clearing price from published aggregate demand and supply reveals its order book, because finite differences of those curves equal the quantities resting at each price level. We present a clearing protocol for a committee of n = 3f+1 validators holding degree-f Shamir shares of pre-masked sealed orders whose only public market outputs are the least equilibrium price and the order count. Crossing priority at the clearing price is ordered by side so active buyers execute ahead of seller buy-backs, maximizing traded volume min(B_>=(p*), A_<=(p*)), while an inside-MPC O(sqrt(B)) block search over the monotone residual sequence clamps every fill before opening and closes multi-unit sandwich leakage; in certified unit-order mode, pre-committed beacon sharings weight an F_{8191^13} equilibrium check (2^-169 soundness error, 22 B per validator). Extending to multiple goods on Baldwin and Klemperer's unimodular demand boundary, we clear K conversion-coupled books by a scalar threshold search over minted complete sets whose counterfactual base prices are counted under shares. For settlement we give a shielded JoinSplit ledger and a Legendre-Fenchel duality certificate that is verified in time linear in the number of orders and goods, so that neither the solver nor the committee is trusted for the optimality of prices and fills. Price optimality, side-aware volume maximization, telescoped clamping, and single-good protocol security are machine-checked in Isabelle/CryptHOL. Total unimodularity of single-good, interval, and complete-set orders, soundness and welfare optimality of the certificate, and per-asset vault conservation of the settlement ledger are machine-checked in Lean 4 and implemented; coupled-market privacy, preprocessing, adaptive corruption, quantum random-oracle bounds, and settlement privacy are proved on paper. At n = 100, 1,000 unit orders, and 256 levels, each validator sends 539.7 kB (561.4 kB certified) for one good and 7.1-9.5 MB across 8 coupled goods, with 94 B per order on chain; the equilibrium of 4,000 orders over 32 goods is solved in 50 ms and its certificate verified in 0.1 ms.

## Keywords

batch auction; uniform price; unimodular demand types; total unimodularity; Walrasian equilibrium certificate; product-mix auction; secure multiparty computation; Shamir secret sharing; private order matching; shielded settlement; ML-KEM; Isabelle/HOL; CryptHOL; Lean 4; machine-checked proof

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
- `pqois/`: the Rust crate `pqois-clearing` (`crates/pqois-clearing`: the exact equilibrium solver on the prefix network, the linear-time Legendre-Fenchel certificate verifier with its least-prefix price witness, the exact-determinant unimodularity checker, and the settlement ledger with the `BIND`, `SETTLE` and `REFUND` relations as executable predicates, with their tests) and the workspace files it builds under; the workspace's other crate, `pqois-witness`, is included so that the workspace resolves and belongs to the companion paper on atomic commit; also the hosting cost model with its saved output and the recursive proving-machine duality analysis
- `evidence/panzk/lean/PanZk/Bushel/UnimodularClearing.lean`: the Lean 4 module with the statements and proofs of Theorems A19 to A21 (total unimodularity of interval and complete-set baskets, certificate soundness and welfare optimality, equilibrium exchange and least-prefix prices, ledger conservation, exits, and the boundary above f corrupt validators). The file is written against Lean 4.37.0-rc2 without Mathlib and imports one helper module for its closing axiom check that is not in the archive; the archive holds no Lean build record
- `reports/`: internal review and audit reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- Any f + 1 validators that pool their shares can read every order before the batch closes without leaving evidence, can alter openings if f honest shares are delayed, and can break pool solvency in the market's two assets unless paired with recursive duality proofs.
- In Isabelle/CryptHOL, price optimality, side-aware volume maximization (`side_aware_maximizes_crossing_trade`), telescoped clamping (`fills_telescoped`, `nothing_left_at_equilibrium`, `falling.clip`), product-check soundness, and the pre-clamp active round programs (`malicious_private`, `malicious_correct`) are machine-checked; restating the active round programs over the inside-MPC clamp combinators is pending, and coupled-market privacy, preprocessing composition, post-preprocessing adaptive corruption, QROM bounds, and settlement privacy and share binding are proved on paper.
- In Lean 4, total unimodularity of the interval-basket order language (`interval_complete_set_tu`), soundness and welfare optimality of the equilibrium certificate (`walrasian_certificate_sound`, `walrasian_welfare_optimal`), and conservation, exits and the above-f boundary of the settlement ledger model (`settle_refund_conserves_value`, `cs1_no_refund_or_settle_minting`, `cs2_squatter_cannot_block_honest_holder`, `cs3_no_dead_batch_lockup`, `corrupt_committee_individual_trader_safe`) are machine-checked. Existence of an equilibrium for every such book is on paper; the Lean ledger model names notes by position, without hash commitments; and the Rust verifier and ledger are tested against the Lean definitions, not proved to refine them.
- The batch is guaranteed to terminate without abort only if 2f + 1 honest validators hold preprocessed shares; at n = 3f + 1, one honest validator excluded for lateness during offline preprocessing allows an all-or-nothing abort.
- The exact clearing price itself reveals mathematical properties of the book (with no crossing orders it equals the highest buyer bid), deterministic slot priority leaves a 1-bit rationing-boundary residue to a trailing marginal order, and in coupled books y* reveals a cross-book aggregate when nonzero.
- The settlement ledger, the `BIND`, `SETTLE` and `REFUND` relations, the equilibrium solver and the certificate verifier are implemented as ordinary programs over opened values. The relations are not compiled into zero-knowledge circuits, so `BIND` and `SETTLE` proof sizes are estimates; the signature bridge and the recursive duality books are designs; and the leak-free protocols for interval baskets, tree-linked zones and two-good either-or bids are derived, not implemented. The solver and certificate times (48-52 ms and 90-98 microseconds for 4,000 orders over 32 goods) are ranges over repeated runs of one timed test on an Apple Silicon laptop, not benchmark medians, and no output of that test is saved in the archive.
- All clearing parties run in one process; traffic is counted accurately from real serialized messages rather than observed over a wide-area network, and hosting fees are modeled at one day's market prices.
- No external peer review or production security audit has taken place.
