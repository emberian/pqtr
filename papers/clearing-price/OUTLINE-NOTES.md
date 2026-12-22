# Paper 4: claims, evidence, pending

Draft v0.1.0 of "A Clearing Price Without a Book" (`main.tex`, `refs.bib`, `main.pdf`), 22 December 2026. A working note, not part of the paper.

Roots: `FR/` = `research/function-release/`, `RS/` = `research/function-release-rs/`, `D1/` = `research/day-one/`, all in this repository.
`HOST` = `docs/design/venue-hosting.md` in the pqois repository. `L18` = `docs/papers/consensus-release/lanes/L18-demand-types/report.md`
in dregg-winter-workshop. `DARK` = the dark-coordination preprint v0.3.0.

Tags: **RAN** a lane's script or test produced it (I did not rerun it). **PAPER-PROOF** proved in a manuscript. **MODEL** computed from
unit costs. **ARITH** my arithmetic for this draft. **READ-ME** I read the source for this draft. **READ-LANE** a lane read it.
**RAN-ME** I ran it for this draft. **MEMORY** not opened by anyone in this project, as far as I know.

Implementation figures are from `RS/REPORT.md`, section "2026-12-22" (98edf79, caf32e2), measured at code revision 0e6c2c7. The 2026-12-21 section (6567189) is superseded for costs.

## Editorial pass (22 December 2026, after `8c070a0`)

ember's instruction: process narration comes out of the paper. Where this section and an older one disagree about
what the paper says, this section is current. 10 pages before and after. Inputs besides the paper: the two outside
critiques (`papers/critiques/carbon.md` Report 2, `glm.md` Paper 2), audit-4 §5 and its second reading (`CP`
table, P2-6), and the coordinator's note on the late-corruption theorem of paper 3.

### Pending before deposit

1. **Related work is not surveyed** (old item 6; both critiques call it blocking). The sentence "We have not
   surveyed double auctions by multiparty computation" is out of the paper; "We make no claim to be the first to
   release only a price" stays. To read and cite: Jutla, ePrint 2015/550 (a call market by MPC that reveals only
   price and volume); Arote, Saiz, Kiffer, SoK arXiv:2610.12535; Arote et al. on Renegade, arXiv:2609.27100
   (selective abort); Ferreira, arXiv:2609.27402 (bounding leakage under abort); Cartlidge et al. (AsiaCCS 2019,
   FC 2022); FuturesMEX (S&P 2018); P2DEX (ACNS 2021); Zahedani et al. (ARES 2023); Penumbra; Budish–Cramton–Shim.
   Then state the delta in one paragraph. Not done in this pass: I verified none of these.
2. **Bogetoft et al.: the two critiques disagree.** Carbon says the quantities at the clearing price were opened
   to the three servers and not to the public, and that the paper designed an input check it did not switch on;
   GLM says the paper's description is accurate. Check `paperbin/bogetoft2009-secure-mpc-goes-live` §3–§5 and fix
   §1 and §8 if carbon is right. Cite the FC 2009 venue. Six other entries are cited as preprints (carbon §3).
3. **Table 5 is for another price rule.** The abort fixture prints max(ask, bid) (`research/day-one/REPORT.md`
   line 35, verified); this paper's rule (1) gives min for one buyer and one seller. The paper now says so in the
   text, the caption and §9. Recompute under rule (1) or drop the table.
4. **Proof**: on paper (`research/function-release/PROOF.md`); Theorem 1 and Proposition 10 want a cold review
   (old item 2). The manuscript cross-references ("manuscript Theorem 1/2/3", "2(f)", "Proposition 2'") are out
   of the paper: its Theorems 1, 2, 3 are the paper's Privacy, Price, Correctness; its Lemmas 1, 2 and 9 are the
   paper's two lemmas; its Proposition 10 is the exclusion rule.
5. **Isabelle theory** (old item 3): one recorded clean build within the project; uncommitted; audit-4 and its
   second reading found the paper accurate on it, with the qualifications now in §4.3 (static passive coalition,
   ideal sharings and masks, books within the bounds, a buyer of positive quantity for the highest-bid claim).
6. **Tests and runs** (old item 1): 46 of the 47 tests passed in one run and the last was added afterwards and
   passed separately; one of the 34 mutations needed that last test; the cost rows are one run each at revision
   `0e6c2c7` on a shared machine. All of that is out of the paper.
7. **Adaptive corruption**: the paper now says that construction A's wraps give the non-committing channel
   (paper 3, Theorem on late corruption; `docs/reports/pqtr-a-late-corruption.md` §6, Lemmas A and B, a paper
   argument) and that the adaptive privacy theorem of this paper is open. "We have a sketch and no proof" is out.
8. **Browser demonstration.** The paragraph ("A demonstration needs no operator ... It has not been built.") is
   out. `demo/clearing-price` exists since `8c2fc75`; say so in the archive, not the paper.
9. **Synchrony, preprocessing, archive, hosting, DOI**: old items 4, 5, 7, 8, 9 stand. The DOI of
   `arlynx2026dark` (zenodo 25310948 against the local file's 25318967) should be checked.
10. **The ticket kind** (GLM item 4): the simulator still overrides the release rule of a timed-release ticket;
    a never-released kind in the ticketing library would remove the footgun. The paper keeps the sentence.

### Critiques: applied, after checking

| Point | Check | Change |
|---|---|---|
| both: Table 5 under max(ask, bid) | `research/day-one/REPORT.md` line 35 | §7.1, caption, §9 say the rule; the claim about which seat gains is no longer generalised |
| carbon 2.2(1): "the bits sum to q" | `frel.py` line 513 | "the bits weighted by powers of two sum to q" |
| carbon 2.2(2), (3): u(0), v(0), μ in K; degrees | by argument (t and λ are in K) | §3.3 types them in K, bounds deg u, v by M, M+1 coefficients of Q |
| carbon 2.3: q = 0 | by argument (unit dots have Σw = 1) | §3.2: only a block can be null; §4.2 no longer claims q ≠ 0 |
| carbon 2.5(2): simulator and corrupt traders' orders | by argument | §4.2: honest posts of a corrupt trader's order come from the shares it dealt |
| GLM 3: the late-post attack belongs in the abstract | §3.3 of the paper | one sentence in the abstract |
| GLM 6: the leak analysis is one-sided | by computing rule (1) on bid 5, ask 2 | §5.1: the seller's ask is printed when it is crossed |
| GLM 10: "An implementation" | | contribution (iv) is "A simulator and its costs" |
| second audit: positive price; buyer of positive quantity | Theorem 5(b), (c) | abstract, contribution (iii), §4.3 |
| both: the browser paragraph | `demo/clearing-price` exists | cut |

Rejected or left, one line each:

- carbon 2.4 (late validators must be excluded): already in §3.3 since `8c070a0`.
- carbon 2.5(1) (the wire format is a KEM ciphertext plus a padded share column, with no public masked order): not checked against `seal.rs`; left.
- carbon §3, Boneh et al.'s shorter proofs; carbon §6, a 128-bit proof field and γ from K: design changes, not editorial; the paper already says its error rates are not cryptographic.
- carbon §5, cut the Isabelle paragraph: it has a clean build; kept, reworded.
- GLM 4 (ticket kind), 5 (measure a 128-bit field), 11 (a coalition can signal by aborting): not addressed; pending 10 for the first.
- GLM 7 (the decoding rule with f+1 wrong posts): the paper states the limit; left.
- GLM §5 ("dots", the companion sentence, §7.2 hosting): left; ember to decide whether §7.2 stays.
- both, dated fee figures: kept with their date.

### Text moved out of the paper, verbatim

- "manuscript Theorem 1", "manuscript Theorem 3", "manuscript Theorem 2", "(manuscript Theorem 2(f))",
  "(manuscript Proposition 2')".
- §4.3: "The proof is a manuscript in the companion archive and nobody outside the project has reviewed it. Its
  Proposition 10 treats the exclusion rule ... Its Theorems 1, 2 and 3 are our Theorems ..., and its Lemmas 1, 2
  and 9 are our Lemmas ..."; "The theory has one recorded clean build, made within the project. It has had no
  audit, so nobody has independently compared its definitions with the protocol."; "We have a sketch and no proof."
- Table 3 caption: "at revision 0e6c2c7, on a shared machine"; §6.2: "The machine was shared."; §6.3: "Our
  earlier cost model had left it out."; §6.4: "Of these, 46 passed in one run and the last was added afterwards
  and passed separately."; "One of these needed the test that was added last."
- §7.2: "A demonstration needs no operator. The simulator could be compiled for a browser, where one page would
  play the validators, traders and chain. It would show the protocol, its transcript and its fault tolerance, and
  not independent trust or network timing. It has not been built."
- §8: "We have not surveyed double auctions by multiparty computation"; §9: "on a shared machine".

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

## Changed after the draft: mask tickets and block receipts (22 December 2026)

For the editor of `main.tex`. The implementation no longer works as sections 3.2, 3.3, 3.5, 4.1, 4.3, 6.1 to 6.4 and 7.2 describe. Source: `RS/REPORT.md`, last section; `FR/PROOF.md` §11 (a sketch); `HOST` (revised). All figures n = 100, 1,000 orders, 256 levels, RAN by the driver unless marked.

| Paper | Was | Is |
|---|---|---|
| 3.2, 3.3 | Owner deals Shamir shares, one ML-KEM wrap per validator on chain, a validity proof, a degree check, blame by showing a key | Validators preprocess a random order per ticket. The owner learns it privately and posts the difference. No proof, no check, no blame: every string of the right length is a well-formed order (PROOF.md Lemma 10; RAN `every_payload_is_a_well_formed_order`) |
| 3.3, 4.1, 6.4, 9 | Synchrony essential in the validity round; exclusion rule; "about 2^66", "142 bits" | There is no validity round. After the decision nothing depends on when a post arrives, and nobody is excluded (Proposition 11). Synchrony remains in preprocessing, where a late honest validator can cost the products their correctness but not the sharings their consistency, and in getting an order on chain before the deadline |
| Thm 1, 4.3 | Error 9.4e-10 per corrupted order (units), 1.9e-9 (degree check) | No error term from orders: perfect in the hybrid model. What remains is preprocessing and the owner's channel. SKETCH |
| 4.3 | Ticket key must outlive the validity check | Erased at the decision, before the first opening. Adaptive corruption is still open |
| 3.4 | Search over a vector of 256 sharings | The same search, digit by digit. One more round and one more post per order for each further digit |
| 3.5 | Beacon opened first | Coins for the certificate only, opened with the fills. Cheap mode uses no beacon |
| 6.3 | Order 278.8 kB (300.8), receipt 168.8 kB, batch 279 MB without receipts | Order 94 B (95), cell 780 B (781), request 142 B, receipt 168.9 kB per block of requests plus 110 B each. Batch 1.20 MB, all in; 448 MB before, receipts included (ARITH) |
| 6.3 | – | Owner's private traffic: sends 131.2 kB, gets 2.0 kB (2.1) |
| 6.2, Table 3 | Units 224.2 kB (bisection) and 195.3 kB (16-way) per validator; hidden bit 1,688.9; blocks 381.5 | New rows in `RS/REPORT.md`, by digit size. Units: 394.1 kB with the 4-way search on 2-bit digits (17 rounds), 429.1 with bisection (29), 533.1 with the 16-way search on 4-bit digits (9). Blocks 886.4 (30 rounds) and 1,460.9 (10). Hidden bit 1,787.8 (21 rounds) and 1,926.8 (13). Preprocessing is the difference. Online values fall from 26.1 to 9.8 or 6.6 kB |
| 6.4 | 47 tests, 33 of 34 mutations | See `RS/REPORT.md`: tests and mutations rerun on the new code |
| 7.2 | 104 blocks of blob capacity; 1 to 40 cents; fees leave out receipts | 10 blobs; Solana $0.09 packed, Ethereum blobs $0.38, Sui $0.02 (MODEL); requests and one receipt included. No contract on these hosts can check the ML-DSA receipt itself |

Worth saying in the paper: what the traders no longer publish, the validators now prepare. On-chain bytes fall about 370 times, each validator sends about twice as much per batch in the cheap mode, and an order stops being something that can be wrong.
