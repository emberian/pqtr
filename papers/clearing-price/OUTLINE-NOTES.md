# Paper 4: claims, evidence, pending

Draft v0.1.0 of "A Clearing Price Without a Book" (`main.tex`, `refs.bib`, `main.pdf`), 22 December 2026. A working note, not part of the paper.

Roots: `FR/` = `research/function-release/`, `RS/` = `research/function-release-rs/`, `D1/` = `research/day-one/`, all in this repository.
`HOST` = `docs/design/venue-hosting.md` in the pqois repository. `L18` = `docs/papers/consensus-release/lanes/L18-demand-types/report.md`
in dregg-winter-workshop. `DARK` = the dark-coordination preprint v0.3.0.

Tags: **RAN** a lane's script or test produced it (I did not rerun it). **PAPER-PROOF** proved in a manuscript. **MODEL** computed from
unit costs. **ARITH** my arithmetic for this draft. **READ-ME** I read the source for this draft. **READ-LANE** a lane read it.
**RAN-ME** I ran it for this draft. **MEMORY** not opened by anyone in this project, as far as I know.

"Measured revision" = 6567189 (code and `RS/REPORT.md`). "Later revision" = 2713488.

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
| 3.4 | Comparison, search, 16-way variant | FR/REPORT.md 2.3; PAPER-PROOF Lemmas 7, 8; the 16-way search is costed and not built |
| 3.5 | Two fill modes; certificate; error 1/(P-1) = 1/8190 | FR/REPORT.md 2.4; PROOF.md 7; RS/REPORT.md "What runs" |
| Thm 1, 2 | Simulation bound; correctness | PAPER-PROOF FR/PROOF.md Theorems 1 and 3 at 420e1bc |
| 4.3 | 13% if the challenge were in the base field | PROOF.md 1.1 at 420e1bc: D = 1,038 with cubic proof limbs, over 8,190. The first draft's 6% (D = 518) was for a proof living in the base field too |
| 4.3 | 9.4e-10 and 1.9e-9 | RS/REPORT.md (first figure; D = 1,038); second is ARITH 1,038/(8191^3 - 1); PROOF.md 5.3 gives 2^-30 and 2^-29 |
| 4.1 | Field conditions | PROOF.md 1.1 (F1) to (F4) at 420e1bc; the paper folds (F3) into its last condition |
| 3.3 | Synchrony essential in the validity round | PROOF.md 7 "Late posts"; RAN-ME `FR/late_posts.py` (n = 4): on time rejected, late accepted and opened as limit 1 or 3. The "known bound on delay" is my wording of the synchrony assumption |
| 4.3 | Adaptive corruption open; key must outlive the validity check | PROOF.md 8 at 420e1bc (conjecture with a sketch) |
| 4.3 | What Isabelle checks | `Function_Release.thy` (READ-ME, every statement): `bisect_threshold`, `search_finds_price`, `run_orders`; `search_view_depends_only_on_price`; `price_least_equilibrium`, `price_equilibrium`, `order_at_price`, `price_is_highest_bid`, `price_no_buyer`; `no_trade_example`, `tie_order_example` |
| 4.3 | One recorded clean build, no audit | PROOF.md 10.2 (`Finished Function_Release`, after four failed runs). That section is uncommitted in this repository, and the theory is untracked in dregg-winter-workshop. I did not rebuild. The record names no file hash; the file I read has sha256 0060ff22... (mtime 00:32:29, 22 Dec) |
| 4.3 | On paper only | PROOF.md 10.1; and from my reading: `equilibrium_interval` is one direction, and no lemma says that strictly separated books never trade (only the two-order example) |
| Thm 5(a), (b), (d) | Equilibrium interval, someone's limit, trade not visible | PAPER-PROOF PROOF.md Theorem 2(a) to (d); proof repeated in the paper |
| Thm 5(c) | No bid above any ask: price is the highest bid; strictly below: no trade | PAPER-PROOF PROOF.md Theorem 2(e). The proof lane reports an enumeration of 11,592 non-crossing books (no script at 420e1bc). RAN-ME a separate throwaway enumeration of 5,095 (up to four orders of 1 or 2 units on 5 levels); the paper cites neither |
| 5.1 | Posterior given the price | PAPER-PROOF PROOF.md Theorem 2(f) |
| 5.1 | Differences of E give units per level; mixed difference gives the dots | first: ARITH; second: RAN L18 3.1 (K = 1 to 4) |
| 5.2 | Owner's view in each mode | PAPER-PROOF Prop. 2'; RAN `view_with_the_adversarys_own_orders` |
| 5.3 | 34 read, 34 change, 34 stop; no evidence | FR/REPORT.md 6 |
| 6.1 | What the two revisions contain | RS/REPORT.md; 2713488 commit message and module comments |
| Table 3 | All rows | RAN RS/REPORT.md rows 1 to 3; MODEL FR/numbers.out 3, 4 |
| 6.2 | 7.1, 25.9, 5.9 s | sums of the offline and rest columns in RS/REPORT.md |
| 6.2 | 3.35 kB per signed round, 90 kB over 27 | ARITH: 3,309 + 44 bytes, constants in RS/src/main.rs; not measured |
| 6.3 | Order sizes | MODEL FR/numbers.out 2, 4 to 6; "about 4 kB" is HOST 0 item 3 |
| 6.4, Table 4 | Exact checks | RAN FR/run.out and RS/REPORT.md |
| 6.4 | 43 tests in the later revision | I counted 43 `#[test]` attributes; "pass" is the commit message only |
| 7.1, Table 5 | Abort option and deposits | RAN D1/REPORT.md 1.2, 1.3 |
| 7.2 | Committee per market, blob capacity, 104 blocks, 1 to 40 cents, 27 to 81 s | MODEL HOST 0, 2, 3 (Solana, Ethereum blobs, Sui); capacity from its live query on 22 Dec |
| 7.3 | Escrow discloses side and size | HOST 1 (reasoning) |
| 9 | Two goods | RAN `FR/dots2.py` for the identities; FR/REPORT.md 8 |

Sources known only from MEMORY: Canetti 2000 (in `refs.bib`, not cited), Beaver 1991, Han-Lin-Yu 2019, Shamir 1979. Chiang et al. is described from DARK's use of it.
Polychroniadou et al., Hsu et al.: abstract and introduction only (READ-ME). Budish et al.: abstract only.

## Pending before Zenodo

1. **Later revision's costs.** Table 3 is from the measured revision. When the implementation lane reports, replace the table and the
   signature arithmetic in 6.2, and rerun the 43 tests at one named commit.
2. **Proof.** PROOF.md is committed at 420e1bc. Theorem 1 still needs a cold review.
3. **Isabelle theory.** Commit it, with PROOF.md 10.2, and record a build at that commit. Audit the statements against the protocol. The paper says there has been no audit.
4. **Synchrony.** The later revision must wait for all honest posts in the validity round, not for 2f + 1. Not checked in the Rust code. Adaptive corruption stays open.
5. **Preprocessing.** No simulation proof for the implemented protocol. The later revision's challenge has commit-reveal bias (factor f + 1, per `prep.rs`).
6. **Literature.** Double auctions by multiparty computation were not surveyed (Zahedani et al., ARES 2023, is known from a search result only). Do this
   before any novelty claim. Open Beaver, Han-Lin-Yu and Chiang et al.
7. **Companion citation.** Paper 1 is cited as a preprint v0.1.0 without a DOI.
8. **Archive.** The paper refers to a companion archive that has not been assembled.
9. **For ember:** title and subtitle; the disclosure wording (it names Claude; check whether other agents worked on these lanes); whether to keep the dated chain
   figures in 7.2; whether the browser demonstration should exist before publication.
