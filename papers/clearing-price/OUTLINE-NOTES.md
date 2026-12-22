# Paper 4: claims, evidence, pending

"A Clearing Price Without a Book" (`main.tex`, `refs.bib`, `main.pdf`), preprint v0.1.0, revised 22 December 2026 for mask tickets.
A working note, not part of the paper. The notes on the owner-dealt version, the editorial pass and the critiques applied then are in
this file's history (35ed3ac and before).

Roots: `FR/` = `research/function-release/`, `RS/` = `research/function-release-rs/`, `D1/` = `research/day-one/`, all in this repository.
`HOST` = `docs/design/venue-hosting.md` in the pqois repository. `L18` = `docs/papers/consensus-release/lanes/L18-demand-types/report.md`
in dregg-winter-workshop. `DARK` = the dark-coordination preprint v0.3.0.

Tags: **RAN** a lane's script or test produced it (not rerun for the paper). **PROOF** proved in a manuscript or in the paper. **SKETCH** argued
only. **MODEL** computed from unit costs or prices. **ARITH** arithmetic for the paper. **READ** source read for the paper. **MEMORY** not opened.

The code described is 9f79875 and 74fa155 (receipts: 7949932). Figures are from the last section of `RS/REPORT.md`.

## Pending before deposit

1. **Privacy and correctness are Claims, not Theorems.** `FR/PROOF.md` §11 marks Theorem 1' and Proposition 11 as sketches; only Lemma 10
   (the paper's Lemma 1) has a proof there. Write the full proof for the protocol as built: the digit openings, the wide search, blank tickets,
   the honest owner's channel, both fill modes. Then a cold review.
2. **Proof and code differ in Isabelle.** `Function_Release.thy` models one digit over all levels and a bisection. The code's cheapest
   settings use four 2-bit digits and a 4-way search. The theory should gain the digit openings, the wide search and the tickets. It is
   uncommitted; commit it and record a build at that commit.
3. **Preprocessing.** (a) No simulation proof. (b) Products are checked only by words of degree 2f, so well-formed tickets need that no honest
   validator is excluded at n = 3f + 1; a check with degree-f openings would remove this. Not built. (c) The exact view tests deal ideal tickets.
4. **Errors of the real channel and preprocessing are not bounded** (ML-KEM, SHAKE256, SHA3-256, the audits, commit-reveal bias (f + 1)^2).
5. **Tests.** All 48 passed in one run. After it a redundant check was deleted and 11 affected tests were rerun, not the exhaustive view tests.
   Run all 48 once at the archived commit.
6. **Runs.** One run per row, on a machine under load. The times in 6.2 should be repeated on a quiet machine or dropped.
7. **Related work is not surveyed.** To read and cite: Jutla, ePrint 2015/550; Arote, Saiz, Kiffer, SoK arXiv:2610.12535; Arote et al. on
   Renegade, arXiv:2609.27100; Ferreira, arXiv:2609.27402; Cartlidge et al. (AsiaCCS 2019, FC 2022); FuturesMEX (S&P 2018); P2DEX (ACNS 2021);
   Zahedani et al. (ARES 2023); Penumbra; Budish, Cramton, Shim. None verified. The paper makes no priority claim.
8. **Bogetoft et al.** §3 of the source says the quantities at the price are "made public"; §5 only says they were computed. One critique
   reads the deployment as opening them to the servers alone. The paper says "made public"; settle it, and cite the FC 2009 venue.
9. **Table 6 is for another price rule** (it prints max(ask, bid)). The paper says so. Recompute under rule (1) or drop the table.
10. **References.** From MEMORY: Beaver 1991, Shamir 1979, Han, Lin, Yu 2019. Chiang et al. is described from DARK. Read only in part:
    HoneyBadgerMPC (title page and overview, for masked inputs), Polychroniadou et al., Hsu et al., Budish et al. In `refs.bib` and not cited:
    Canetti 2000, `arlynx2026ceremony`. Check the DOI of `arlynx2026dark` (25310948 against the local file's 25318967). The companion has no DOI yet.
11. **Ticket kind.** The ticketing library has no kind whose keys are never released, so the simulator replaces the release rule of a timed one.
12. **Archive** not assembled. It should include `demo/clearing-price`, which the disclosure paragraph now mentions.
13. **Hosting.** Fees are models at one day's prices, with all requests in one block. No contract there can check the ML-DSA receipt.
14. **For ember:** title and subtitle; whether 7.2 and its dated fees stay.

## Claims

| Paper | Claim | Evidence |
|---|---|---|
| 1, 5.1(d) | Two batches at price 4, one trades | ARITH; same pattern as `no_trade_example`, `tie_order_example` |
| 1 | 33,076 to 1,036 bytes; histogram; quotations | READ DARK §9 |
| 1, 8 | 1,229 bidders, 4,000 prices, three servers, public comparisons, no protection against cheating bidders | READ ePrint 2008/068 §3, §5; see pending 8 |
| 2 | Dots, price, tie rule, not volume-maximal | FR/REPORT.md 2.1, 2.4; FR/PROOF.md 1.1, 3 |
| 3.1 | Decoding rule, tightness, no waiting | PROOF PROOF.md Lemma 3; SKETCH Proposition 11(b); RAN `wrong_and_missing_posts`, `late_posts_change_nothing` |
| 3.2 | What a ticket holds; handing out; 9 and 17 bits | READ `mask.rs`, `clear.rs`; RS/REPORT.md "What an order is" |
| 3.2, Lemma 1 | Every string is one well-formed order | PROOF PROOF.md Lemma 10, repeated in the paper; RAN `every_payload_is_a_well_formed_order`, `every_honest_subset_reads_the_same_order` |
| 3.2, 6.2 | The owner-dealt version: 278 kB; needs every honest post in time; 195 kB per validator | RAN RS/REPORT.md, previous section (measured at 0e6c2c7; that code is deleted); `FR/late_posts.py` |
| 3.3 | Digit openings; signs; 2^s-way search | READ `clear.rs` `reach`, `search`; PROOF.md 11.1; Lemmas 7, 8 for one digit and bisection; RAN `digit_search_exhaustive`, `wide_search_matches_and_opens_only_the_price` |
| 3.4 | Fill modes; certificate; 1/8190; coins opened when fills are fixed | READ `clear.rs` `allocate`; PROOF.md 7; RAN `weights_follow_the_opened_coins` |
| 3.5 | No time bound after the decision; two places before it; n >= 3f + 1 + e | SKETCH PROOF.md 11.5; RAN `late_honest_post_does_not_admit_a_two_faced_order`, `frel_two_faced_dealer_and_a_late_audit` |
| 4.1 | Claims 2 and 3 | SKETCH PROOF.md 11.4 to 11.6 |
| 4.2 | Shift lemma, masked transcript | PROOF PROOF.md Lemmas 1, 2, 9; the string row is PROOF.md 11.4; RAN `published_order_view_exhaustive` |
| 4.3 | What Isabelle checks | `Function_Release.thy`: `bisect_threshold`, `search_finds_price`, `run_orders`, `search_view_depends_only_on_price`, `equilibrium_iff_interval`, `price_least_equilibrium`, `price_equilibrium`, `order_at_price`, `price_is_highest_bid`, `price_no_buyer`, `no_trade_when_separated`, the two examples; build record PROOF.md 10.2 |
| 4.3 | Keys erased at the decision; adaptive open | PROOF.md 11.6; RAN `keys_are_erased_at_the_decision` |
| Thm 6 | What the price says | PROOF PROOF.md Theorem 2; proof repeated in the paper |
| 5.1 | Differences of E give units per level; mixed difference gives the dots | ARITH; RAN L18 3.1 (one to four goods) |
| 5.2 | Owner's view in each mode | PROOF PROOF.md Proposition 2'; RAN `view_with_the_adversarys_own_orders` |
| 5.3 | 34 read, 34 change, 34 stop | FR/REPORT.md 6 |
| 6.1 | What is real and what is modelled | RS/REPORT.md, last two sections |
| Table 3; 6.2 | All rows; 247, 37 and 13 products; times | RAN RS/REPORT.md "Measured costs", "Digits". Three measured rows are left out: units, bisection, 4-bit digits (27 rounds, 563.6 kB); hidden bit, bisection, 4-bit (31, 1,957.4); and blocks, bisection, 4-bit (28, 1,198.8). "327 kB" in the abstract is the sum of three columns |
| Table 4; 6.3 | Sizes; 1.20 MB; 1.31 MB; 1.8 kB at 100 per block | RAN RS/REPORT.md per-order table and text |
| 6.4, Table 5 | Exact checks; 48 tests; 48 of 50 mutations | RAN RS/REPORT.md "What this deletes", "Mutations", "Tests"; counts asserted in `frel_tests.rs` |
| 7.1, Table 6 | Abort option and deposits | RAN D1/REPORT.md 1.2, 1.3 |
| 7.2 | 10 blobs of 21; about 2, 9 and 38 cents | MODEL HOST 0, 2, 3 |
| 7.2 | 17 to 51 s, 9 to 27 s | ARITH at 1 to 3 s per height |
| 7.3 | Escrow discloses side and size | HOST 1 (reasoning) |
| 9 | Two goods | RAN `FR/dots2.py`; FR/REPORT.md 8 |
