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
7. **Related work: surveyed by the literature lane (`RELATED-WORK-NOTES.md`), applied to the paper on 22 Dec.** The paper now makes one
   priority claim, in §1 and §9: to our knowledge the first clearing of a batch double auction whose only public outputs about the book are
   the exact uniform price and the order count. Evidence: the lane's title search of the ePrint index for auction and dark-pool terms, the
   works cited in §9, and the SoK's account of the outputs of its 22 families; I re-read Chiang et al. §4.2, Jutla §2 with Remarks 1–4,
   Bogetoft et al. §2–§3 with Fig. 3, Budish–Cramton–Shim §7.1, and the SoK's Table 6 notes. I did not re-derive "none of the 22 publishes an
   exact price alone" from the SoK's table, whose text extraction is unreadable; a reader should check it against the PDF. Still unread and
   uncited: Arote et al. on Renegade (arXiv:2609.27100), Ferreira (arXiv:2609.27402), Cartlidge et al. FC 2022, FuturesMEX, P2DEX, Zahedani
   et al., Jutla–Mishra (ePrint 2022/451), da Gama et al. Penumbra's swap specification is known only from a web fetch and is not cited.
   **Unverified scope of contribution (i):** a rotated random one-hot vector is how table lookups are done in MPC (one-time truth tables and
   later work); that literature was not surveyed, so the paper claims the order-as-mask device only against auction protocols.
   **Budish–Cramton–Shim** is cited as the 17 September 2013 working paper, which is on disk; the published version (Quarterly Journal of
   Economics, 2015) was not opened, so whether the announcement passage survived is unchecked.
8. **Bogetoft et al.: settled.** §3 says the quantities are "made public"; the ideal functionality (Fig. 3) sends every `Open` and `Compare`
   result "to all servers" and has no other output. The paper now says the three computing parties (Danisco, DKS, SIMAP) saw each bidder's
   quantity at the price, and no longer says "publishes". The FC 2009 venue is still cited as the ePrint only.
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
| 1, 9 | Bogetoft et al.: openings go to all servers; the three parties are Danisco (the only processor), DKS and SIMAP | READ ePrint 2008/068 §1, §3, Fig. 3 |
| 1, 5.1, 9 | Budish–Cramton–Shim: "the exchange announces the aggregate supply and demand functions at the conclusion of each batch interval", likened to announcing the limit order book | READ paperbin copy of the 17 Sep 2013 draft, §7.1 |
| 1, 9 | Jutla: functionality outputs order counts, price, filled orders with allotments; Remark 2 (price and volume only, fills encrypted to brokers); Remark 4 (rationing fraction leaks) | READ ePrint 2015/550 §2 |
| 1, 9 | Chiang et al. §4.2: clearing price by exponential mechanism over a discrete range with utility the number of matched pairs, "publicly" released; unit orders with one willingness bit per price; trade outputs private; liquidity provider; honest-majority Shamir MPC with abort | READ ePrint 2023/943 §2, §4.1–4.2, §5 opening |
| 9 | Cartlidge et al.: three mechanisms, two- and three-party MPC; COMMON: committee decrypts aggregated amounts; SoK: 22 families, 15 deliver output at least partly in plaintext; Polychroniadou et al. describe Asharov et al. as threshold FHE | READ ePrint 2018/1045 abstract and §1; ePrint 2023/1868 abstract and §1; SoK abstract and §6 text; arXiv:2502.13415 abstract and §1 |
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

## What the proofs now support (proof lane, 22 December 2026, second pass)

`FR/PROOF.md` is restructured: the protocol as built comes first, the owner-dealt one is Appendix A. `main.tex` is not edited. Section numbers below are PROOF.md's.

**The paper may now state**
- Claim 2 as a **theorem** (Theorem 1, §5): perfect simulation against a static malicious adversary with at most f validators and any owners, given ideal preprocessing and private authenticated channels, for every search form and both fill modes. Two additions to the statement: the functionality lets the adversary blank an honest ticket without seeing its order (the paper assumes this away by "honest owners receive their answers and post before the batch closes"), and in the clamp mode the result is y_o = [L_o = p*] q_o turn_o.
- Claim 3 as a **theorem** (Theorem 3, §6). The end of the batch needs 2f + 1 honest validators that hold shares, so at n = 3f + 1 none excluded in preprocessing.
- A theorem for the preprocessing (Theorem 4, §8) and one for the channel (Lemma 11, §9), with explicit errors, so "which we have not bounded" in 4.1 can go. Corollary 1 is the statement for the protocol as built.
- Adaptive corruption (Theorem 5, §10): any owners at any time and at most f validators in all, from the hand-out on, in the random-oracle model for the answers' keystream. Corruption during preprocessing is not covered.
- All of these are paper proofs that nobody else has read. Item 1's cold review is still owed.

**Section 3.5 and the paragraph "Synchrony before the batch" are out of date.** The products are now checked with openings of degree f and the extraction counts the active dealers (734c8a1). A stock that is output is well formed and secret even if honest validators were excluded as late. Synchrony is needed for preprocessing to end with everybody in. At 8263fd2 secrecy also needs private deals between honest validators to arrive in their round; the repair (relayed deals encrypted) is written and not committed.

**Mechanisation (4.3).** The paragraph's list of what is not covered shrinks. `clearing_view`: for the clamp mode, any digit sizes, any steps, units and blocks, the joint distribution of the shares of fewer than t members, every post and every opened value (digit openings, masked excesses, the products inside the comparisons, signs, fills) is the same for two books with the same number of orders, price, and orders and results of the corrupted owners. `string_uniform`: the published string. Still on paper: the certificate mode, deviating parties and the simulator against them, decoding with wrong posts, preprocessing, channel, adaptive corruption. "No machine-checked theorem states Claim 2" stays true as worded; a fair sentence is that one states its clamp mode for a coalition that follows the protocol.

**A condition to add.** The comparison in 3.3 needs the bound beta to be at least 1 (the paper says only 2 beta + 1 <= P). With beta = 0 the empty interval reads as the whole cycle.

**Model and code.** `openings_are_the_models` compares every post of 54 clamp-mode runs with the list the theorem is about; D2 and D3 in `docs/CONFORMANCE.md` are closed.

**Pending items above.** 1: proof written, cold review open. 2: closed except for committing the theories (the workshop tree is not committed by this lane). 3(a), 3(b): closed as above; 3(c): see the code lane's 2cbe59d. 4: bounded, §§8, 9. 9: nothing from this lane. 11: the lane kind exists (a63548f). Figures in Table 3 predate the product check.

## New numbers from the code, 22 December (build lane; main.tex not edited)

Costs were measured at e3a8102; later commits change tests and the decoder of openings. Source: last section of `RS/REPORT.md`.

**Pending items this settles.** 3(b): built, products are checked at degree f. 3(c): the exact view tests run on the validators' own tickets.
9: recomputed, table below. 11: pqtr-sched has `Kind::Sealed`. 6: not settled, the machine was under heavy load, so drop the times. 5: all 59
unit tests passed in one run on the sources of 5a3afb6; 49 of 53 new mutations fail a test. 2 and 3(a) are the proof lane's.

**What the text has to change.**
- 3.5: the place "preprocessing" where synchrony entered is gone for well-formedness and privacy. What is left: a late honest validator is out
  of the batch, which then tolerates one faulty validator fewer. n >= 3f + 1 + e is needed only to keep the full f. Preprocessing needs
  2f + 1 active.
- 3.2: an owner accepts only answers under the validator's signed statement of a round and can show a wrong one to anybody. If it has posted,
  showing wrong values shows its order. It gets 37.3 kB, not 2.0 kB, and waits one block for the statements.
- 6.1: one signed statement per validator per round over all it sent; roots in votes are an assumption, no vote is implemented.
- 6.4, Table 5: the caption's "ideal dealer" goes. Pairs: 2,048 + 48 units, 2,048 + 24 blocks, 128 with a corrupt trader, 208 with a malformed
  order, and new 256 (honest validator late), 128 (honest deal lost), 256 (two digits). Roots, paths and ciphertexts between honest parties are
  not compared.
- The preprocessing's product check follows Goyal and Song, ePrint 2020/134, §5: cite it. Error below 2^-160 per attempt.

**Table 3** (kB per validator per batch: rounds; online values; online signed; offline values; offline signed; deal paths; total; total with roots
in votes). Preprocessing takes 22 to 27 rounds.

| Mode, search ways, digit bits | R | on | on sig | off | off sig | paths | total | in votes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| units, 2, 8 | 26 | 5.0 | 91.4 | 1,729.3 | 84.6 | 29.1 | 1,939.4 | 1,765.0 |
| units, 2, 4 | 27 | 6.6 | 94.8 | 380.7 | 74.5 | 29.1 | 585.6 | 418.0 |
| units, 2, 2 | 29 | 9.8 | 101.5 | 230.5 | 74.5 | 29.1 | 445.4 | 271.0 |
| units, 4, 2 | 17 | 9.9 | 60.9 | 235.5 | 74.5 | 29.1 | 409.9 | 275.7 |
| units, 16, 4 | 9 | 6.8 | 33.9 | 409.7 | 74.5 | 29.1 | 553.9 | 446.6 |
| hidden bit, 2, 4 | 31 | 17.9 | 108.3 | 1,701.2 | 81.2 | 29.1 | 1,937.8 | 1,750.0 |
| hidden bit, 4, 2 | 21 | 21.2 | 74.5 | 1,556.9 | 81.2 | 29.1 | 1,762.9 | 1,608.6 |
| hidden bit, 16, 4 | 13 | 18.1 | 47.4 | 1,729.7 | 81.2 | 29.1 | 1,905.5 | 1,778.1 |
| blocks, 2, 4 | 28 | 12.0 | 98.2 | 937.1 | 91.4 | 29.1 | 1,167.8 | 980.0 |
| blocks, 2, 2 | 30 | 16.7 | 104.9 | 605.5 | 84.6 | 29.1 | 840.9 | 653.1 |
| blocks, 4, 2 | 18 | 16.8 | 64.3 | 663.8 | 84.6 | 29.1 | 858.7 | 711.1 |
| blocks, 16, 4 | 10 | 12.3 | 37.2 | 1,257.6 | 91.4 | 29.1 | 1,427.6 | 1,300.2 |

**Table 4.** On chain unchanged. Owner sends 131.2 kB, gets 37.3 kB (37.4 blocks). Each validator gets 1.31 MB and sends 373 kB of answers.

**Table 6, under rule (1)** (RAN `D1/abort_option_least_price.py`; value and deposit in ticks; both ticket orders):

| Shock | First learner | Fixed, buyer's ticket first | Rerun | Fixed, seller's first | Rerun |
|---|---|---:|---:|---:|---:|
| none | buyer | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| none | seller | 0 / 0 | 0.222 / 2 | 0 / 0 | 0.139 / 2 |
| 1.00, ±2 | buyer | 0.057 / 2 | 0.066 / 2 | 0.007 / 1 | 0.056 / 1 |
| 1.00, ±2 | seller | 0.002 / 1 | 0.306 / 4 | 0.002 / 1 | 0.208 / 4 |
| 2.00, ±8 | buyer | 0.145 / 8 | 0.229 / 8 | 0.051 / 7 | 0.205 / 7 |
| 2.00, ±8 | seller | 0.031 / 7 | 0.524 / 10 | 0.027 / 7 | 0.392 / 10 |

The sentence on three reruns with no move becomes: the seller gains 0.361 with the buyer's ticket first, which is all the surplus it did not have,
and 0.194 with its own first. In the table as printed, 0.330 and 0.546 are wrong for their own rule too (a defect in the script, fixed): 0.306 and
0.524.

## Instruction for the next revision, from the referee (22 December 2026)

The cold review is `FR/REFEREE.md`; its repairs are in `FR/PROOF.md`, whose sections are cited here. Where this section and "What the proofs now support" differ, this one holds. `main.tex` is not edited.

**May state, as proved on paper**
- *Privacy, a theorem* (Theorem 1). Perfect simulation against a static malicious adversary with up to f of n >= 3f + 1 validators and any traders, given ideal preprocessing and private authenticated channels, in both fill modes and for every search form. The statement has to say: the reservations and the times of the strings are public before the decision; the adversary can blank an honest ticket without seeing its order; the number of tickets is capped by the field condition.
- *Correctness, a theorem* (Theorem 3). The batch is sure to end only if 2f + 1 honest validators hold shares. At n = 3f + 1 with f corrupt, that means none was excluded in preprocessing.
- *Preprocessing* (Theorem 4). A stock that is output is well formed and secret with error eps_prep, even if honest validators were excluded as late. At a7ef8dd this needs no bound on private deals; a KEM term replaces it. If all honest messages are in time, the adversary forces at most f(f + 1) failed attempts.
- *Channel* (Lemma 11) and *the protocol as built, static* (Corollary 1).
- *Adaptive corruption* (Theorem 5, Corollary 2). Static during the preprocessing and adaptive from the hand-out on, at most f validators in all while the batch's shares exist, any traders, random-oracle model, with the erasures of §10.4. Error at most eps_prep + eps_ch.
- *Machine-checked*: the view in the clamp mode, for units and blocks, any digits and steps, for a coalition of at most f that follows the protocol, with ideal sharings. Cite a commit of the theories and a build at that commit; they are not committed yet.

**Must not state**
- that the batch always ends or never aborts, without the hypothesis above;
- security against adaptive corruption during the preprocessing;
- "128-bit security" for the preprocessing or the protocol. 2^-128 (about 2^-162 as provisioned) is the product check's error per attempt. At f = 33 and P = 8191 the audits' term over all attempts is 2^-127.8, and each oracle query adds about 2^-140.7. Give the formula;
- that validators could force a shortage of random bits, or that settling shortages by replay closed a hole;
- that a shortage has probability below 10^-7 for every batch: at 4,095 tickets in the hidden-bit mode it is up to 2 in 1,000 per attempt with 2^24 levels;
- that Isabelle covers malicious validators, the certificate mode, decoding, the preprocessing, the channel or adaptive corruption;
- that anything here bounds what a sequence of batches reveals.

**Passages of `main.tex` to change**
- 3.3: the comparison needs beta >= 1.
- 3.5, "Every ticket is a well-formed random order": it no longer needs the bound on delay. The bound is needed for ending with everybody in.
- 4.1: Claims 2 and 3 become theorems with the additions above; "which we have not bounded" goes. Claim 3's last sentence, "once all honest posts have arrived", needs "and no honest validator was excluded in preprocessing".
- 4.3: the list of what is on paper only; "Adaptive corruption is open".
- 8: "The security argument", including "Shares, used preprocessing ... are not erased"; "Synchrony before the batch"; "Adaptive corruption".
- An owner that publishes evidence of a wrong answer publishes its mask, and with its posted string its order. One sentence.

**Still open in the code** (asked of the code lane): the deal round's public items read as a whole, so that no validator can commit several coins under one root (Theorem 4 assumes one value per place); spare squares that grow with the batch. Until the first lands, Corollaries 1 and 2 are about the code plus that assumption.

**Update, 2664a08 and e3a8102** (read by the referee; PROOF.md §§8.2, 8.5, 12). Both items just above landed: one value per place is now a property of the code, so Theorem 4 and Corollaries 1 and 2 no longer assume it, and a chance shortage has probability at most 2^-24 per attempt at every accepted batch size; this replaces the two "must not state" bullets on shortages. In their place: do not state that a shortage could never be forced. With an honest validator excluded the adversary can double the rate of zero squares; before a7ef8dd that could stall the largest hidden-bit batches with nobody blamed, and now the replay names whoever does it. In `rewrite/appendix.tex` A.5, "the adversary cannot force it" has to become "whoever forces it is named and excluded"; its other figures there stand.

## What is machine-checked now (lane frel-isabelle, 22 December 2026)

This replaces the "Machine-checked" lines above and the line that Isabelle covers neither malicious validators nor the certificate mode nor decoding. Names and limits: `dregg-winter-workshop/docs/papers/consensus-release/lanes/L4-crypthol-games/report-isa-frel-3.md`.

**May state**
- *Privacy* (`malicious_private`). With ideal preprocessing and private authenticated channels, for any at most f of n >= 3f + 1 validators and any traders, fixed in advance and deviating in any way, the adversary's view together with the honest traders' outputs has exactly the distribution of an ideal execution. There the honest orders go only to a functionality that returns the price and the corrupted traders' results, and to each honest trader its fill. Both fill modes, units and blocks (blocks in the clamp mode), any digit sizes and steps.
- *Correctness* (`malicious_correct`). No deviation of f validators makes the batch end in an error or with another price. Every honest trader whose order is in the batch reads the fill of the tie rule. The batch ends if 2f + 1 honest posts are there whenever a round is read.
- *Orders* (`cadd_bij`). For every mask, strings of the right form and well-formed orders correspond one to one. Nothing about an order has to be proved by its owner.
- *Openings* (`decoded_right`). At any time, 2f + 1 agreeing posts give the right value, whoever is late.
- *The preprocessing's product check* (`product_check_sound`). A wrong product passes with probability at most 1/|E| + sum of 2(c_i - 1)/|R|, also against an adversary that sees every earlier challenge.

**Must still say**
- The rest of the preprocessing, the channel, adaptive corruption and the composed statements for the protocol as built are proved on paper only.
- The machine-checked model follows the code's rounds by reading. The conformance test covers the clamp mode's openings through an older model of the same clearing.
- The theories are not committed. Cite a commit and a build at that commit.

## What the code does when a batch aborts (22 December 2026)

Read in `RS/src` (`lib.rs` `open_round`, `close`, `open_all`, `open_one`, `simulate`; `clear.rs` `run`, `batch`, `search`, `allocate`; `trial.rs`) at 5a3afb6 and in the browser demo's `wasm/src/lib.rs`. Read, not run.

| Where it stops | Error | Reachable with at most f corrupt validators and correct preprocessing | Honest outputs, both modes |
|---|---|---|---|
| before any opening: parameters, the chain refuses, too little stock | `Invalid`, `Admission`, `Offline` | outside the clearing | none |
| a round of the search | `Undecodable` | only if fewer than 2f + 1 honest shares arrive | none |
| signs that no price explains | `Sign` | no (`malicious_correct`) | none |
| a round of the fills before the last | `Undecodable` | as above | none |
| the certificate is not 0 (`Mode::Bit` only) | `Certificate` | no (`malicious_correct`) | none |
| the last round, some results decode and others do not | `Undecodable` | as above | none: `padded` is filled only after `open_all` has decoded the whole round |

- `Config::simulate` returns the error and nothing else. A validator erases its stock and all computed shares (`run`), so an aborted batch cannot be resumed. A trader keeps its order and its pad.
- `Config::trial`, the step-by-step interface for the demo, also returns the record of the run: the published shares, and in `public.price` the price if the search had ended (0 if it had not).
  The demo shows no price and no fill for a stopped batch. This is a display of the public record, not an output of a party.
- **The machine-checked functionality matches the code.** `opn` decodes a round only if every opening does, `Stall` carries no value, and `mapf` leaves it without price or fills, in both modes.
  There is no defect of the model here. The paper adopts it (Appendix A.1), and says separately what an observer can still decode from the published shares.
- **PROOF.md section 3, "With a stop", differs from the code** and should be changed by its owner: it gives honest parties the decoded signs and gives a set of owners their results. Corollaries 1 and 2 carry over to the paper's
  functionality, because its honest outputs are those of section 3 with the partial results dropped, and dropping them cannot increase a distance.
- No test stops a batch in the last round with some results decoded. One would bind the last row of the table.

**The abort-option table** (Appendix B) was compared with `D1/REPORT.md` 1.5 and `D1/abort_option_least_price.out`, both priorities, all 24 pairs of value and deposit: all agree. It has 0.306 and 0.524, not the
0.330 and 0.546 of the old draft. The gains with three reruns, 0.361 and 0.194, agree too.
