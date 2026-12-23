# A Clearing Price Without a Book: claims, evidence, pending

The paper is `main.tex` with `appendix.tex`, `refs.bib` and `figures/`, preprint v0.1.0. It was written from a blank page on 22 December 2026 (`PLAN.md`,
`COMPARE.md`, `NOTES.md`, `TERMS.md`). The draft before it is `old/main-2026-12-22.tex`, with its notes in `old/OUTLINE-NOTES-2026-12-22.md`; they are kept for
their record of sources and of what changed, and nothing in them is current. This file is a working note, not part of the paper.

Roots: `FR/` = `research/function-release/`, `RS/` = `research/function-release-rs/`, `D1/` = `research/day-one/`, all in this repository.
`CR/` = `docs/papers/consensus-release/` in dregg-winter-workshop. `HOST` = `docs/design/venue-hosting.md` in the pqois repository.

Tags: **RAN** a script or test prints it and its output is saved. **MECH** a theorem of the session `Function_Release` in `CR/isabelle/function_release/`, committed at
bb29f66bf. **PAPER** proved in the appendix or in `FR/PROOF.md`. **READ** the cited part of the source was read.

## Pending before deposit

1. **The paper proofs of Results 5 and 6 have had one cold review** (`FR/REFEREE.md`). Its repairs were applied and have not been reviewed again.
2. **The code's rounds follow the machine-checked model by reading.** The conformance test covers the openings of the residual mode, through the older model. The paper says so (Section 7, A.7). A test
   that compares the rounds of `malicious_private` with the code, and one for the fill-only mode, would close it. The unpacking of the replies and the folding of the product check are the other two gaps named there.
3. **No test stops a batch in the last round with some results decoded.** One would bind the statement in A.1 that an aborted batch gives no trader a fill. It was read in the code (`old/OUTLINE-NOTES-2026-12-22.md`,
   "What the code does when a batch aborts").
4. **No test in which the replay of a shortage names a party that added an error to a square** (`FR/PROOF.md` 8.5). A.5 states it from the proof.
5. **One run for each row of the traffic tables.** The counts do not depend on timing: a second run at a later commit gave the same counts. No running time is stated in the paper.
6. **Hosting costs (B.6)** are a model with the prices of one day. Some fee constants in the script are marked as recalled, not read (`[RECALL]` in `venue_costs.py`): Solana's base fee and rent, Sui's storage unit and transaction fee.
   The paper calls the figures illustrative and gives the inputs. No contract on those chains can check the receipt.
7. **Related work.** The priority claim of Section 9 rests on the search in `RELATED-WORK-NOTES.md`. Not read and not cited: Arote et al. on Renegade (arXiv:2609.27100), Ferreira (arXiv:2609.27402), Cartlidge et al. FC 2022,
   FuturesMEX, P2DEX, Zahedani et al., Jutla and Mishra (ePrint 2022/451), da Gama et al. "15 of 22 families" is from the text of the survey; its Table 6 was not re-derived. The literature on table lookup by one-time truth tables was not surveyed,
   so the paper claims the mask that is an order for auctions only.
8. **References known by metadata only:** Beaver 1991 and Shamir 1979 (standard, not opened), FIPS 204 (no local copy). Budish, Cramton and Shim is cited as the working paper of 17 September 2013, which was read.
9. **For ember:** whether B.6 stays with its dated figures.

## Numbers and the scripts that print them

| Numbers | Script, saved output |
|---|---|
| Tables 4, 6 and 7; 0.78 MB, 1.31 MB, 373 kB, 94 bytes, 131 and 37 kB, 168.9 kB | `RS/src/main.rs` (`cargo run --release --locked -- 1000 33`), `RS/traffic.out` |
| Signed messages of Table 4 (164.5, 178.0, 184.8); the sums and ratios of Section 8 and B.4; 1.20 MB, 7.1 and 1.04 MB, 110 bytes and 1.8 kB; 17 to 51 s; 22 to 27 rounds | `FR/paper_numbers.py`, `FR/paper_numbers.out`, which reads `RS/traffic.out` |
| 4,095 orders; theta, d and the levels of the product check; 2^-162, 2^-127.8, 2^-140.7; 2^-24, 4e-6 and 0.07; 247, 37 and 13 products; 24, 12 and 6 rounds; 1/8190 | `FR/paper_numbers.py`, `FR/paper_numbers.out` |
| 278 kB and 195 kB of the owner-dealt variant (B.4) | that variant's driver at 0e6c2c7, `RS/owner-dealt.out`; the code is no longer in the tree |
| 54 sets of orders (Section 7) | `openings_are_the_models` and the other tests of `RS/tests/conformance.rs`, `RS/conformance.out` |
| 4,096 pairs, 284 of 512 (Section 7) | `RS/src/frel_tests.rs`: `view_depends_only_on_the_price`, `view_of_blocks_depends_only_on_the_price`, `mutations_change_the_view`, `RS/view-tests.out`; the counts are asserted in the tests |
| Table 8; 0.361 and 0.194 | `D1/abort_option_least_price.py`, `D1/abort_option_least_price.out` |
| 19, 37, 43 and 83 basis points (B.5) | `D1/abort_option.py`, `D1/abort_option.out`, last table |
| 10 blobs of 21, 2, 9 and 38 cents (B.6) | `docs/design/scripts/venue-hosting/venue_costs.py` in pqois, `venue_costs.out` |
| One to four goods, 7 levels (B.8) | `FR/dots2.py`, `FR/dots2.out`; the identity for aggregates: `CR/lanes/L18-demand-types/report.md` 3.1 |

## Claims

| Paper | Claim | Evidence |
|---|---|---|
| 1, Table 1, Figure 1 | Two auctions with price 4, of which one trades | MECH `no_trade_example`, `tie_order_example` (the same pattern) |
| Result 1, A1 | The price and the priority rule | MECH `equilibrium_iff_interval`, `price_least_equilibrium`, `price_equilibrium`, `fills_demand`, `sum_fills`, `order_at_price`, `price_is_highest_bid`, `price_no_buyer`, `no_trade_when_separated` |
| Result 2, A6 | Privacy against malicious adversaries, both modes | MECH `malicious_private`; its assumptions hold: `ex_certificate`, `ex_clamp`; `FR/PROOF.md` 5 |
| Result 3 | Distribution of the view, residual mode | MECH `clearing_view`, `opened_simulated`; instance `ex_units`, `ex_blocks`, `ex_same_view` |
| Result 4, A7 | Correctness and robustness | MECH `malicious_correct`, `decoded_right`, `cadd_bij`, `place_rl`, `owner_reads_fill`, `coded_search_finds_price`; (f) PAPER |
| Result 5, A8 to A10 | The implemented protocol and its error | PAPER `FR/PROOF.md` 8 and 9; MECH `product_check_sound`, `word_exact` |
| Result 6, A11, A12 | Adaptive corruption after the preprocessing; the simulator gets a corrupted trader's result also after an abort | PAPER `FR/PROOF.md` 10 (42c8d85), 10.1 for the functionality |
| A.1 | What parties output after an abort | READ `RS/src/lib.rs`, `RS/src/clear.rs`; the machine-checked functionality agrees (`opn`, `mapf`); `FR/PROOF.md` 3 says the same since 42c8d85 |
| A2 to A5 | Lemmas | MECH `dealt_shift`, `blk_bij`, `csub_uniform`, `sign_value`, `cmp_out`, `masked_transcript_view`; PAPER in the appendix |
| A.6 | Erasures | RAN `keys_are_erased_at_the_decision`, `the_stock_goes_with_the_batch`; `RS/tests/erasure.rs` |
| 4, B.1 | Digits and multi-way search | MECH `wsearch_threshold`, `coded_search_forms`; RAN `digit_search_exhaustive`, `wide_search_matches_and_opens_only_the_price` |
| B.2 | The fill-only mode and its check | `RS/src/clear.rs`, `FR/PROOF.md` 7; RAN `weights_follow_the_opened_coins` |
| 5 | Honest validators excluded as late | RAN `frel_products_are_checked_at_degree_f`, `view_without_a_late_validator_and_with_two_digits` |
| 9 | Related work | READ as recorded in `RELATED-WORK-NOTES.md` |
| 10, B.7 | Funding reveals side and size | HOST 1, reasoning |
| Disclosure | The demonstration builds from the committed sources and its check passes | `demo/clearing-price/build.sh`, `demo/clearing-price/check.mjs`, `demo/clearing-price/check.out` |

## Dry run of the archive, 22 December 2026

Every rerun gives the saved output (`traffic`, `numbers`, `views`, `abort`, `hosting`, `dots`). What the tool still lists: the number 3329 in Table 5 and A.7, found in no output. It is the size of the field in which the Isabelle instances are stated, a parameter and not a measurement.
Not rerun by the tool, but run by hand with their outputs saved: `conformance` (needs Isabelle), `demo` (needs Chromium). `moves` runs for eight minutes; its last table was reproduced without the larger grid.

## After 23 December 2026: the fill computed inside, coupled books, settlement repaired

From `research/function-release-rs/REPORT.md`, section of 23 December, and PROOF.md §§2, 3, 7.2, 11.6, 13.
What the paper may then state, and what it must stop stating.

**Must change.**
- *Section "Fill computation" (main.tex 254–270), "Information revealed to traders" (339–341), the
  functionality (appendix.tex 17), Table "openings" (275).* The residual mode no longer exists in the
  code. Both modes compute the fill inside: `x_o = q_o[L_o > p*] + max(R_o,0) − max(R_{o+1},0)`, the
  sign `[R_o > 0]` found by a hidden block search (about `2√B` comparisons, `3B` products, six rounds,
  nothing opened but masked values), and the trader decodes its fill. The paper may state: *each trader
  learns its fill and nothing else, in both modes* (PROOF.md §3, §5.1 rows 7–9, Lemmas 13 and 14), and
  give the sandwich as the reason: two one-unit orders in the tickets around a victim's read its
  quantity exactly in the old residual mode (`sandwich.out`: decoded 7 and `6 − q` for `q = 1..7`), and
  read only their own two fills now. What remains is the rule's: a later ticket's fill says whether
  the units ran out before it.
- *Results table (main.tex 357, 376, 387–391, 425; appendix.tex 100–101, 222–233).* `malicious_private`,
  `malicious_correct`, `clearing_view` and `simout_opens` are about the old fill computation (PROOF.md
  §11.6 lists every definition and theorem). The two clear lemmas the new fills rest on are
  machine-checked (`Function_Release_Clamp`: `fills_telescoped`, `nothing_left_at_equilibrium`,
  `falling.clip`) and may be cited as such once that theory is in the tree's `ROOT`; the programs and
  the view theorems are not restated. Until they are restated the paper may cite them only for
  the protocol as it was before 23 December, and must say that for the code as built Results 2 to 4 are
  proved on paper (PROOF.md §§5, 6 with Lemmas 13, 14) and tested by exact views
  (`view_around_a_victim_depends_only_on_its_own_fills`, `view_with_the_adversarys_own_orders`: 5
  classes `(p*, fill)` in both modes). The conformance test of the openings fails against the current
  model when its runner is built; the paper must not say the openings are the model's.
- *Traffic table.* From `research/function-release-rs/traffic.out` (23 December). Unit orders pay
  about 130 B per order per validator more (539.7 kB at fan 2, two-bit digits, against 409.9); the
  certified mode is 1.2 kB per order cheaper (561.4 against 1,762.9); blocks pay about 980 B per order
  more (1,843.1 against 858.7), because a comparison's table at 19 bits has 1,536 entries. Five more
  rounds in both modes.

**May add.**
- *Several books tied by one conversion* (PROOF.md §13, `src/goods.rs`). K books and a venue that
  converts `set` money into one unit of every good and back. With free disposal at price 0 (stated as
  part of the rule; without it some books have no equilibrium), the venue's minted quantity y* is found
  by a search whose every opened bit is `[y < y*]`, the books' counterfactual prices are counted under
  shares and never opened, and the prices are raised to add up to `set` by the same telescoped clamp.
  Public: y*, the prices, the count per book. Tested against a brute-force solver on 120 books and by
  exact views (`coupled_view_depends_only_on_the_outputs`). Measured at n = 100, 1,000 orders
  (`coupled.out`): 3 goods at 64 levels, 1.95 MB per validator in 104 rounds; 8 goods at 256 levels,
  7.1 MB in 96 rounds or 9.5 MB in 64. Privacy is proved on paper (Theorem 6), not mechanized. What the
  outputs say beyond one good (y* aggregates every book; a trader in one book moves the others' prices)
  belongs in the body, not in a limitations list.
- *Settlement* (`docs/clearing-settlement.md`, revised, §6). Still a design that is not built; the
  proposed text of its §4.2 stands. Its first version had three holes found by the 23 December audit (a
  refund that minted value, deposits anyone could squat on, a result post that froze every deposit);
  they are repaired in the design, and conservation is stated as an invariant with its argument. The
  paper may say no more than that a design exists.
