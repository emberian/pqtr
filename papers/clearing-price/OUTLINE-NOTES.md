# Paper 4: claims, evidence, pending

Draft v0.1.0 of "A Clearing Price Without a Book" (`main.tex`, `refs.bib`, `main.pdf`), 22 December 2026. A working note, not part of the paper.

Roots: `FR/` = `research/function-release/`, `RS/` = `research/function-release-rs/`, `D1/` = `research/day-one/`, all in this repository.
`HOST` = `docs/design/venue-hosting.md` in the pqois repository. `L18` = `docs/papers/consensus-release/lanes/L18-demand-types/report.md`
in dregg-winter-workshop. `DARK` = the dark-coordination preprint v0.3.0.

Tags: **RAN** a lane's script or test produced it (I did not rerun it). **PAPER-PROOF** proved in a manuscript. **MODEL** computed from
unit costs. **ARITH** my arithmetic for this draft. **READ-ME** I read the source for this draft. **READ-LANE** a lane read it.
**RAN-ME** I ran it for this draft. **MEMORY** not opened by anyone in this project, as far as I know.

Implementation figures are from `RS/REPORT.md`, section "2026-12-22" (98edf79, caf32e2), measured at code revision 0e6c2c7. The 2026-12-21 section (6567189) is superseded for costs.

## Claims

| Paper | Claim | Evidence |
|---|---|---|
| Intro, 5.1(d) | Two batches at price 4, one trades | direct computation from the definitions (ARITH); same pattern as `no_trade_example` and `tie_order_example` in FR/PROOF.md 6.1 |
| Intro | 33,076 to 1,036 bytes; histogram; quotations | READ-ME DARK section 9 |
| Intro, 8 | Sugar-beet auction: 1,229 bidders, 4,000 prices, three servers, public comparisons, public quantities at the price, no protection against cheating bidders | READ-ME in part (located by search in ePrint 2008/068, not read whole); READ-LANE FR/REPORT.md 1 |
| 2 | Dots, price, tie rule, not volume-maximal | FR/REPORT.md 2.1, 2.4; FR/PROOF.md 1.1, 3 |
| 3.1 | Decoding rule, tightness | PAPER-PROOF Lemma 3; RAN `wrong_and_missing_posts` |
| 3.2 | Tickets required | FR/REPORT.md 0 finding 2, 2.2, 7 |
| 3.3 | Validity proof, degree check, blame | FR/REPORT.md 2.2; PAPER-PROOF Lemmas 4, 5; RAN `inconsistent_sharing_is_rejected`, `two_polynomials_decode_two_ways` |
| 3.3 | "about fourfold" with the cubic extension | ARITH from `FR/cost_model.py:order_bytes`: 419 B of coordinates, 1,692 B in all. FR/REPORT.md says "doubles", which counts elements, not bytes |
| 3.4 | Comparison, search, 16-way variant | FR/REPORT.md 2.3; PAPER-PROOF Lemmas 7, 8 (bisection only); the 16-way search is built: RS/REPORT.md "Fewer rounds", RAN `wide_search_matches_and_opens_only_the_price` |
| 3.5 | Two fill modes; certificate; error 1/(P-1) = 1/8190 | FR/REPORT.md 2.4; PROOF.md 7; RS/REPORT.md "What runs" |
| Thm 1, 2 | Simulation bound; correctness | PAPER-PROOF FR/PROOF.md Theorems 1 and 3 at 420e1bc |
| 4.3 | 13% if the challenge were in the base field | PROOF.md 1.1 at 420e1bc: D = 1,038 with cubic proof limbs, over 8,190. The first draft's 6% (D = 518) was for a proof living in the base field too |
| 4.3 | 9.4e-10 and 1.9e-9 | RS/REPORT.md (first figure; D = 1,038); second is ARITH 1,038/(8191^3 - 1); PROOF.md 5.3 gives 2^-30 and 2^-29 |
| 4.1 | Field conditions | PROOF.md 1.1 (F1) to (F4) at 420e1bc; the paper folds (F3) into its last condition |
| 3.3 | Synchrony essential in the validity round | PROOF.md 7 "Late posts"; RAN-ME `FR/late_posts.py` (n = 4): on time rejected, late accepted and opened as limit 1 or 3 |
| 3.3, 6.4 | Late-post rule as built: wait for all posts or delta; exclude whoever is missing | RS/REPORT.md item 6 (corrected with this revision); RAN `late_honest_post_does_not_admit_a_two_faced_order` |
| 3.3, 4.1, 9 | Within delta nothing changes; past it one thing is kept and three are lost | PAPER-PROOF PROOF.md 7, Proposition 10 (ee34b77); RAN-ME `FR/exclusion.py`. "About 2^66" and "142 bits, three times the coordinates" are PROOF.md's figures; an attack at f = 33 was not run |
| 4.3 | Adaptive corruption open; key must outlive the validity check | PROOF.md 8 at 420e1bc (conjecture with a sketch) |
| 4.3 | What Isabelle checks | `Function_Release.thy` (READ-ME, every statement cited): `bisect_threshold`, `search_finds_price`, `run_orders`; `search_view_depends_only_on_price`; `equilibrium_iff_interval`, `price_least_equilibrium`, `price_equilibrium`, `order_at_price`, `price_is_highest_bid`, `price_no_buyer`, `separated_no_trade`, `no_trade_when_separated`; `no_trade_example`, `tie_order_example` |
| 4.3 | One recorded clean build, no audit | PROOF.md 10.2 at ee34b77. The theory is still untracked in dregg-winter-workshop. I did not rebuild. The record names no file hash; the file I read has sha256 13850ca8... |
| 4.3 | On paper only | PROOF.md 10.1 |
| Thm 5(a), (b), (d) | Equilibrium interval, someone's limit, trade not visible | PAPER-PROOF PROOF.md Theorem 2(a) to (d); proof repeated in the paper |
| Thm 5(c) | No bid above any ask: price is the highest bid; strictly below: no trade | PAPER-PROOF PROOF.md Theorem 2(e). The proof lane reports an enumeration of 11,592 non-crossing books (no script at 420e1bc). RAN-ME a separate throwaway enumeration of 5,095 (up to four orders of 1 or 2 units on 5 levels); the paper cites neither |
| 5.1 | Posterior given the price | PAPER-PROOF PROOF.md Theorem 2(f) |
| 5.1 | Differences of E give units per level; mixed difference gives the dots | first: ARITH; second: RAN L18 3.1 (K = 1 to 4) |
| 5.2 | Owner's view in each mode | PAPER-PROOF Prop. 2'; RAN `view_with_the_adversarys_own_orders` |
| 5.3 | 34 read, 34 change, 34 stop; no evidence | FR/REPORT.md 6 |
| 6.1 | What is real and what is modelled | RS/REPORT.md "What is now real" 1 to 6, "What is still ideal or modelled" |
| Table 3 | All rows | RAN RS/REPORT.md "Measured costs"; the Preprocessing column is ARITH, the sum of its three offline columns; totals agree |
| 6.2 | 170 to 237 s and 4 to 44 s; 51,000 receipt signatures | RS/REPORT.md, below the on-chain table |
| 6.2 | Roots in votes: 32 B per round, bisection then cheaper | RS/REPORT.md; not built |
| 6.2 | Preprocessed values 11 to 76% over the model's upper estimates | ARITH: offline values against FR/numbers.out 3, 4, over all six rows (lowest: blocks 16-way, 505.7 against 455.5; highest: units bisection, 38.0 against 21.6) |
| 6.3 | 278.8, 300.8 and 168.8 kB; 279 MB | RAN RS/REPORT.md on-chain table (the receipt row counts signature bytes only). Smaller formats: MODEL FR/numbers.out 2, 6; "about 4 kB" is HOST 0 item 3 |
| 6.4, Table 4 | Exact checks | RAN FR/run.out; RS tests assert the same counts (2,048 and 48; 2,048 and 24; 208), now over real delivery and signed rounds |
| 6.4 | 47 tests, 46 in one run; 33 of 34 mutations | RS/REPORT.md "Tests and mutations"; I counted 47 `#[test]` attributes and 34 table rows and reran nothing |
| 7.1, Table 5 | Abort option and deposits | RAN D1/REPORT.md 1.2, 1.3 |
| 7.2 | Committee per market, blob capacity, 104 blocks, 1 to 40 cents | MODEL HOST 0, 2, 3 (Solana, Ethereum blobs, Sui); capacity from its live query on 22 Dec. HOST's fees leave out reservation receipts, which the paper now says |
| 7.2 | 28 to 84 s, 10 to 30 s | ARITH: rounds at 1 to 3 s per height |
| 7.3 | Escrow discloses side and size | HOST 1 (reasoning) |
| 9 | Two goods | RAN `FR/dots2.py` for the identities; FR/REPORT.md 8 |

Sources known only from MEMORY: Canetti 2000 (in `refs.bib`, not cited), Beaver 1991, Han-Lin-Yu 2019, Shamir 1979. Chiang et al. is described from DARK's use of it.
Polychroniadou et al., Hsu et al.: abstract and introduction only (READ-ME). Budish et al.: abstract only.

## Pending before Zenodo

1. **Tests at one commit.** Run all 47 tests in one run at the archived commit. Repeat the cost runs if one run per row is not enough.
2. **Proof.** PROOF.md is committed at ee34b77. Theorem 1 and Proposition 10 still need a cold review.
3. **Isabelle theory.** Commit it and record a build at that commit. Audit the statements against the protocol. The paper says there has been no audit.
4. **Synchrony.** Decide on the two unbuilt changes (a proof field of about 142 bits; no key forfeiture for an order rejected as undecodable while a validator was missing). Adaptive corruption stays open.
5. **Preprocessing.** No simulation proof, and no exact view test on real preprocessing. Its commit-reveal challenge lets f corrupt parties see at most (f + 1)^2 challenges (RS/REPORT.md item 5).
6. **Literature.** Double auctions by multiparty computation were not surveyed (Zahedani et al., ARES 2023, is known from a search result only). Do this
   before any novelty claim. Open Beaver, Han-Lin-Yu and Chiang et al.
7. **Companion citation.** Paper 1 is cited as a preprint v0.1.0 without a DOI.
8. **Archive.** The paper refers to a companion archive that has not been assembled.
9. **Hosting.** Redo HOST's fees with receipts, or with a certificate per block of reservations.
10. **For ember:** title and subtitle; the disclosure wording (names Claude, Gemini and Codex since 3d2c0af); whether to keep the dated chain
   figures in 7.2; whether the browser demonstration should exist before publication.
