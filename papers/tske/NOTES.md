# Notes for the rewrite of "Slot Keys That 2f Validators Cannot Read"

Working notes, not part of the paper. "Old draft" is `old/main-2026-12-22.tex`, the text as it stood when the rewrite was made (22 pages);
it is untouched and still holds the full text of everything listed in section 4. "Theories" are the Isabelle
theories of the consensus-release research directory (`isabelle/tske`, `tske_compose`, `fo`, `tske_cca`,
`tske_e2e`, `lattice`, `coupling/Round_Key.thy`, `Round_Pad.thy`, `Round_Layer.thy`). "isa-3", "isa-4", "isa-fo",
"rk-1", "rk-2" are the proof reports `report-isa-tske-3.md`, `report-isa-tske-4.md`, `report-isa-fo.md`,
`report-isa-consA-sync.rk.md`, `report-isa-consA-rest.rk.md`. "Report" is `docs/reports/pqtr-tske.md`, newest
section first; "layer report" is `docs/reports/pqtr-roundkey.md`. `OUTLINE-NOTES.md` keeps the old draft's map of
claims to evidence; this file records what the rewrite checked again and what changed. The rewrite is now the paper
(`main.tex`); what changed after it was written is under Revision 2 of `OUTLINE-NOTES.md`.

## 1. How each statement of the new paper was checked

Read for this rewrite (nothing was rebuilt; no cargo, no Isabelle; `latexmk` only):

| Paper | Source |
|---|---|
| Result 1, Section 6 | each step of the proof derived again while writing (Steps 1 to 5, both cases of Step 5 and the two remainders); the corollary's arithmetic recomputed by hand (-128.03 and -136.03 bits); constants and the binomial tails from `research/lemma.out`; `lemma.py` header and `lipschitz` read. `lemma.py` was not rerun |
| Result 2 | `TSKE_Signs.thy` (header, `long_key_passes_bound`, `selected_key_short`, `selected_key_short_tries`), `TSKE_E2E_Signs.thy` (header, locale, `key_norm_signs`), `TSKE_E2E_Grind.thy` in full; `dkg.rs` `conclude`, `Projection::derive`, `Signs::derive`, the three seeds |
| Result 3 | statement of `decryption_failure`, `tail_union`, `ct_spread_max`; the paper proof recomputed (13.782 against 13.781; 13.782 sqrt(B^2 + 1) < (1/4 - 1/64) q); isa-4 section 4 |
| Result 4 | statements of `wrong_share_detected_checked` and `slot_key_available` in `TSKE_Avail.thy`; `share_leaf` in `dkg.rs` |
| Result 5 | isa-3 section 3 (locale, the three theorems, instances) and the design note `docs/tske-composable-generation.md` in full; statement of `tske_2f_generation_release_is_ideal`, `mask_pad` in the theory |
| Result 6 | `TSKE_E2E.thy`: header, locale `tske_e2e`, `cca_bound`, both theorems and their text; isa-4 and isa-fo in full; `TSKE_E2E_Dealers.thy` (`pick`, `least_dealer`, `least_dealer_adv`) |
| Every theory and theorem name in the paper (81) | each is a theory file, or a `theorem`, `lemma` or `corollary` of the theory tree, by a search over the tree run on the finished text |
| Table 1 and the four rules | `dkg.rs` module comment, `Body`, `TieOpening`, `tie_leaf`, `tie_commitment`, `deal_challenge`, `t_coeffs`, `proj_coeffs`, the derivations of `seed1`, `seed_signs`, `seed2`, `rho2`; `validator.rs` module comment; report sections of 22 December (both) |
| Parameters, ceilings, budget | `params.rs` in full; `research/params.out` in full |
| Table 2 | `params.out`, "what signs alone would give" |
| Figure 1 and "40", "97%" | `params.out` and `params.py` "the worst case for the choice of signs" (n = 1000: accepted iff \|S\| <= 40, probability 0.971771); 244 = 13.37 sqrt(333) |
| Table 5 | `params.out`, hint sets of 1, 2, 3 passes; `HINT_BITS` in `params.rs` |
| Tables 6 and 10, measured sentences | `research/measure-seat-n100.out`, `-n1000.out`, `-n2000.out`, `measure-seat-named-n1000.out` as on disk; report 22 December (later) section 5 |
| Models and code | `docs/CONFORMANCE.md`, TSKE and consensus rows |
| Appendix B.1 | layer report in full; rk-1 and rk-2 in full; header of `roundkey.rs`; statements in `Round_Key.thy`, `Round_Pad.thy`, `Round_Layer.thy` |
| References | first page of every ePrint entry cited, from the local mirror (title and authors); FIPS 203 and Ball 1986 from paperbin; FIPS 204 and Shamir 1979 fetched and read at the first page (3,309 bytes for ML-DSA-65 confirmed in FIPS 204). Quoted or paraphrased statements read at the source for this rewrite: Gentry et al. Corollaries 3.2, 3.3; Lyubashevsky et al. Lemma 2.9 and the paragraph before it; Espitau et al. Lemma 2, Definition 3, Theorem 1, the leakage paragraph; Jeudy and Sanders Lemma 4.1 and the paragraph on its constants; Beullens and Seiler Lemma 4.2; Wang and Xiang Theorem 4.2; Das et al. abstract and first column; Hirt et al. Theorem 1; the first pages of Pilvi, Lapiha and Prest, Boudgoust et al., Abraham et al., Squirrel |

Taken from the old draft or its notes and not read again at the source: Pinelis 1994 Theorem 3.5 (page images,
read by the literature lane); the description of Ball's proof (read by the literature lane); CryptHOL, EasyCrypt
ML-KEM, Kreuzer, tlock, Shutter, FairyRing, TrX, Kim et al., the five threshold-decryption papers beyond their
titles; that the per-dealer bound was 352 and the ceiling 105 (report, "Parameter change"); "about 210" with the
new lemma; the 2^2892 kernel pairs and 386 bits; 2^-81 + 2^-83 for an honest dealer named.

## 2. Where the old draft and a source disagree, or where the new paper says something the old one did not

1. **Stale figures.** Roster ceiling 2016 (old 2015); full threshold up to 2652 (2649); mask variance 2208,
   standard deviation 46.99, `ETA_Y` = 4416 (47); E = 827,392 (827,648); 2.5 E = 2,068,480; neighbouring ceilings
   1151, 1514, 2293 (each was one lower); one pass with a chosen matrix 129.9 (130.2).
2. **Passes.** The old draft has one to three passes and "f/3 with three". The set-up admits one or two; three are
   under the target of 128 bits on the pessimistic column and are refused. The estimator was run for two and three
   hint sets: 130.5 / 128.8 and 129.7 / 127.8 (the old draft interpolated 130.6 / 129.1 and 129.7 / 128.3).
3. **Phases 5 and 6.** The old draft has a hash of the posted t_j and v_j give each dealer its own c_t and c_v. The
   code has each qualified dealer commit, in phase 5 under a salt, to t_j and to its projection of every pass;
   c_t and c_v are drawn once for all dealers after phase 5; the phase-6 post opens the commitment, and a post that
   does not open it is treated as missing. Table 1 and rule 1 follow the code.
4. **What is proved.** The old draft says there is no end-to-end theorem, that Fujisaki-Okamoto is not
   formalized, that the key-norm bound stands beside the composed theorem, and that the checked instance at the
   protocol's shape is on paper. All four are superseded: `tske_e2e_sealed_*`, `fo_cca`, `key_norm_signs` inside
   the same key generation (and `grinding_bound`), `shape_tske` green (isa-3, build d2).
5. **Measurements.** The old tables are of the protocol before its posts were reordered, on a machine under load
   (4.7 s per key at n = 2000; 6,197 bytes per seat). The new table is from the outputs on disk for the code with
   the common challenge, on an idle core: 0.064 / 0.60 / 1.31 s; 6,709 / 6,805 / 6,837 bytes per seat; release
   verification 0.13 to 0.17 ms (old 0.26 ms).
6. **1,088 bytes** for an ML-KEM-768 ciphertext is now read from FIPS 203 (the old notes had it from memory) and
   FIPS 203 is cited (its entry is in `refs.bib` now).
7. **The collusion threshold with the layer on** is stated outright as f (Section 7, Appendix B.1, Limits). The
   old draft says the curious validators "do not fit under degree 2f as well". The reason given in the new text is
   derived here, not taken from a report: a curious seat hands over its seeds of every round, so 2f seeds of every
   round are known from the start and one honest precommit opens that round's layers; equally, f + 1 passive
   colluders read a slot that loses once f other validators precommit it in one round. Marked "argued" in B.1.
8. **Table 2** compares four rules. Its first three columns are the parameter script's, which for them uses the
   earlier design's mask (standard deviation 40) and acceptance at 1.2 times the mean; the caption says so.
9. **The example's "at most 40"** is the script's model: the honest part at 1.15 times its mean, the corrupt
   projections equal and at the bound, cross terms ignored. The caption of Figure 1 says so.
10. **"A model of generation as implemented"** in Section 1 and "generated as the protocol generates it around one
    honest dealer" in Result 6 replace the reports' "generation as coded"; what the model leaves out is in "does
    not cover".
11. **Instances.** The old draft says every machine-checked statement has an instance over GF(3329). The new text
    claims instances for Results 5 and 6 only, which is what the reports I read show (`toy_tske`, `shape_tske`,
    `toy_e2e`, `toy_sign_rule`, `toy_fo`, `toy_kem`).
12. **Wiping.** The old draft says the implementation drops some temporary copies without overwriting them. The
    report (22 December, section 7) says those are now wiped; what is left is copies the compiler makes on the
    stack and the caller's copy of the seed. Limits says the first.
13. **Bounded stores.** The old draft says a node's stored releases, evidence and votes are unbounded. They are
    bounded since `d13297e`. The new paper says nothing about it.
14. **Names.** Release challenge Theta (code `rho2`; the old draft's rho clashed with the lemma's constant);
    psi_j and Psi (code `h`, `psi`); ties tau_j and nu_j (code `wt`, `w`); key share kappa_i, mask share lambda_i;
    signs eta; rows l of the projection; gamma_0 in the lemma, so that gamma is only the ciphertext spread;
    ciphertext (c_1, c_2), so that v is only a projection; bold lower case for a dealer's sharing polynomials. In
    Appendix B.1 a round is written with a variant rho.
15. **Subtitle.** "Linear key generation for Module-LWE slot keys at Shamir degree 2f". The main title, which the
    other papers cite, is unchanged.
16. **Two claims about others' work were dropped as unverified here:** that the two IND-CCA threshold KEMs need a
    trusted set-up, and that Ta et al. start from a trusted dealer.

## 3. Sentences that depended on work in flight (settled or carried over: Revision 2 of `OUTLINE-NOTES.md`)

| Sentence | Depends on | When it lands |
|---|---|---|
| B.1 "What is proved, and what is not": "No theorem says ... the step that replaces one layer's payload is not proved" | rk-2: `Round_Joint.thy` (`gate`, `dummy_is_inner`, `round_key_release`, `layer_hop_steps`) is built green under private session names and is not in the theory tree; the one-layer step is not written | add the joint game and its two proved steps to Appendix A and replace the sentence by the text of rk-2 section 6 |
| B.1 "a rule the code does not have: a validator must destroy its pads of a round when it sends its layer" | requested of the code lane (rk-2 section 4); `roundkey.rs` has uncommitted edits by other lanes and no such change | drop the clause, and say the layer step holds for the code |
| B.1 "What it costs": no byte count | the layer's encoding changed (lengths in 8 bytes, limbs in 4; uncommitted `wire_len`) and its table is being measured again; the old figures (8,437 and 3,357 bytes; 3.3 MB of grants) are not cited anywhere | add a small table to B.1 |
| Table 1 "for each dealer a functional c_g"; Section 9 "Half of the work is deriving each dealer's degree-test functional, which is still drawn per dealer" | the code lane asked the proof lane whether one functional can serve all dealers (report, section 8) | Table 1, rule 1, Table 6 and Table 10 |
| Section 8 "Models and code" | `CONFORMANCE.md` rows were last run at an earlier commit with the crate's uncommitted edits in the tree, and not after the common challenge (`9c7077f`); the report says the conformance tests were not run | run them, or state the commit in the archive |
| Result 6 "are not yet joined to it" (delta, eps_k, gamma) | isa-4 section 7: the locale with the three constants discharged is not written | drop the bullet |
| Result 6 "we expect no loss; that argument is not machine-checked" | isa-4 section 6.1: a game with every dealer | replace by the theorem |
| Tables 6 and 10 | the report's cells for one pass at n = 2000 and a second pass at n = 2000 were pending; the paper cites neither | nothing to change unless they are wanted |
| B.2 "Early release" | the mutation run stopped at 30 of 144 with one survivor, "EarlyRelease accepts a release carried one height later" (report, section 7) | if the rule changed with `d13297e`, B.2's wording follows the code |

Builds the paper relies on and what is owed (not in the paper): `TSKE_E2E` and `TSKE_Compose` are green under
their own session names against parent theories as they were at 04:25 on 22 December; `Release_E2E` changed
afterwards and they were not rebuilt on it (isa-4 section 5). The workshop tree is not committed.
`Round_Layer` and `Round_Key` are green under private session names (rk-1 section 8).

## 4. True, in the old draft, and not in the new paper

Nothing was deleted from the repository. Each item is in the old draft at the place given.

- **Tests and the mutation run** (old 10.3): the eight groups of tests, 86 of 86 mutations for an earlier state.
  Archive material; the report has the current state (85 tests; mutation list of 144, unfinished).
- **Defects that left no rule in the design** (old 11): no dual attack in the first estimate; test suites that
  stayed green on eight of nine broken evidence checks; decisions acted on every pool at a height; two errors in
  the consensus harness; the layer's digest that let an honest vote be turned into a double vote, and the mask
  parameter the sampler did not draw (both in the crate report of 22 December, section 7).
- **Exact distributions of twelve sparse vectors** as a check of the lemma and its script (old 6, "The constants";
  `lemma.out`). The proof is in the paper.
- **The volume-heuristic row** of the Core-SVP table (143.4 / 139.6), and the estimate's typical s_1 (1876; mean
  1857 and maximum 1918 in 300 sampled matrices).
- **Signatures read per pool** (1.3, 13.2, 26.5 MB) and the split of a post into its polynomials.
- **Implementation rules**: a receiver keeps up to four rows per dealer and uses the first that the dealer's roots
  commit to; a post longer than the longest honest post of its phase is refused; a pool is accepted only for the
  validator's own chain and roster and only if its heights do not meet those of a held pool of another epoch.
- **The earlier form of the release statement** with a term that is not a Hint-MLWE advantage (old 8.4, last
  paragraph).
- **The beacon**: that with a predictable value no matrix can be predicted at commitment time, because the seed
  takes in the honest posts of phases 2 to 4; and that a hash of a released "any" key is a public random value in
  its own right (old 7.4).
- **Griefing at scale**: f silent dealers together cost every validator f rows on the board per key (4.5 MB at
  n = 2000).
- **A committee of dealers** lowers the traffic and the threshold with it; the measured committee run (34 dealers at
  n = 100).
- **Stock senders at privacy 2f** would need a generation that samples the standard's distribution at degree 2f
  (old 13, last paragraph).
- **Of the layer report**: every byte count; the tests and the mutation table; the alternatives not built (public-key
  wraps, pairwise keys per epoch, verified grants); the remark that the Commit Inclusion Condition of Boneh et al.
  holds in Tendermint only per round and block, which belongs to the companion paper on release; other protocols.
- **The conclusion** (old 14).

## 5. Pending before deposit (superseded by the one list under Revision 2 of `OUTLINE-NOTES.md`)

1. The lemma has had no reader besides the lanes that wrote and rewrote it. An independent reading of Step 5 and
   an interval-arithmetic run for Phi(2.3) and Phi(2.35) are owed (old notes, item 7).
2. Espitau et al. credit their Lemma 2 to Nguyen's thesis (Lemma 3.2.5), which was not opened; the paper cites
   the lemma through Lyubashevsky et al. and Espitau et al. A search of the small-ball literature (Haagerup 1982
   first) was not done; the paper says so.
3. The "we found no ..." sentences rest on the literature lane's title search of the ePrint index through
   2026/3410.
4. The companion paper on release changed its subtitle in its own rewrite; `refs.bib` still has the old one.
   The companion paper on key generation is cited for "squares a shared value" and "privacy below a third" from
   the old draft.
5. Title: "2f validators" is f adaptive corruptions plus f curious seats fixed in advance, and with the layer on
   it is f. ember to decide whether the title stands.
6. The disclosure paragraph is copied exactly from the old draft.
7. A second bibliography file held the one entry the old bibliography lacked (FIPS 203); it is merged.

## 6. Register pass (22 December, after the abstracts)

The body and both appendices were put into the field's vocabulary; `TERMS.md` has the table. Structure, claims and
numbers are those of the rewrite (the numeric tokens of `main.tex` were compared before and after: none is lost).
Changes that are more than wording:

1. **The per-round layer and honest-but-curious validators** (Section 7, Limitations, Appendix A, Appendix B.1).
   The sentence marked "argued" is replaced by the verdict in `OUTLINE-NOTES.md` ("The per-round layer and curious
   seats: verdict"): with the layer enabled a slot with a conflicting decision is secret against f colluding
   validators and not against f + 1; the count of known seeds is machine-checked for f = 1
   (`one_curious_seat_reaches_the_threshold`) and the bound 2f + c for every f (`losing_layer_with_curious`), both
   in theory `Round_Curious`, whose header and two statements were read for this pass. The variant with n >= 4f + 1
   stays "argued".
2. **Prior art for the lemma** (`PRIOR-ART.md`), each source opened in a local copy for this pass. "The first
   proved bound we found that allows a shift" now says "in the Euclidean norm": Baum and Lyubashevsky (ePrint
   2017/759, Lemma 2.3 and its statement read) have a shift and a modulus in the infinity norm. Klooss et al. (ePrint
   2025/1220, Lemmas 4 and 5 and the paragraph before them read) are cited as an earlier bound without a heuristic,
   which loses a factor 2 sqrt(m); the condition on x in their Lemma 4 is damaged in the text extraction, so the
   lemma is not added to Table 9. Tao and Vu (arXiv math/0511215v2, equations (7) and (8) read) are cited in Step 1
   of the proof and in the related work for the positivity of the characteristic function.
3. **Mechanized Fujisaki-Okamoto proofs** (`../PRIOR-ART-MECHANIZED.md`, section 3). The sentence "no
   machine-checked Fujisaki-Okamoto proof in Isabelle" was wrong as worded: Unruh (ePrint 2020/962, abstract and
   introduction read) has one in the qrhl-tool, whose ambient logic is Isabelle/HOL. The paragraph now says that we
   know of none in CryptHOL, and states what Kreuzer's CryptHOL development covers (ePrint 2023/087: abstract, and
   "A formalization of the FO variant is out of scope for this work").
4. **Definitions added:** when a decision conflicts with a slot (Section 1), as in the companion paper; "share
   vector" for what the rewrite called a row; "iteration" for a pass of the projection test; "excluded" for a named
   dealer.

Not done by this pass: the items of sections 3 and 5 above. In particular Table 9 still lacks the two earlier
lemmas of item 2, and the title's "2f" was not changed.
