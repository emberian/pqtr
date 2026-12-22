# Cold review: "When May a Validator Release Its Share?" (Preprint v0.1.0, draft of 22 December 2026)

Reviewer: independent, headless, with the artifact at hand. Read: `main.tex`, `appendix.tex`, `main.pdf` (16 pp.,
built 17:05 from the 17:04 sources), `figures/`, `NOTES.md`, `TERMS.md`, `DEPOSIT.md`, `../PRIOR-ART-MECHANIZED.md`,
and the relevant parts of `OUTLINE-NOTES.md`. Theories, read as statements and not rebuilt: `coupling/{Consensus_Coupling,
Tendermint_Model, Coupled_Release, Coupling_Audit}`, `consensus_models/{CometBFT_Model, Tendermint_Alg1,
Tendermint_Weighted, Runs_Results, Runs_Four, Runs_Lift}`, `threshold_mlkem/{Threshold_Release, GF3329}`,
`e2e/{Shared_Z, Coupled_Shared_Z, Composed_Shared_Z, Release_Decoder}`, `consensus_models_e2e/Int_Z_Models`.
Code and outputs: `docs/consensus-release-checks/{numbers.py, numbers.out, harness.out, harness-2.out}`,
`docs/CONFORMANCE.md`, `crates/pqtr-mpc/src/{release.rs, lib.rs}`, `crates/pqtr-bft/tests/schedules.rs`, the L19 lane
scripts `tendermint_six_rounds.out` and `aptosbft_exposure.out`, and `tendermint` 0.40.4 `src/block/header.rs`.
Literature, from local copies: Xiang et al. (arXiv 2407.12172v3), Boneh et al. (ePrint 2025/279, §7.1), Lie and Marsh
(arXiv 2608.18605, theorem headers only).

Every theorem name cited in the paper (159 names) exists in the theory tree. A grep finds no `sorry`, `oops` or
`axiomatization` in the sessions the paper uses. The proofs of the four-validator runs use `code_simp`, which is
simplification in the kernel and not an oracle.

## Verdict per check

| Check | Verdict |
|---|---|
| 1. Formal claims against sources | **Faithful, with exceptions.** Results 1–6 and Theorems A.1–A.14 match their Isabelle statements premise by premise, and the locales are stated correctly as locales. The exceptions: the definition of exposure in §1 and "e ≤ f" in §4 do not hold as written (W2). Two sentences claim that no bound with an earlier challenge "can hold" or "is true", which the theory does not show (O3). A few hypotheses are left out (C10). The one paper argument in the body, the locking sketch in §4, is a correct proof sketch and matches the invariant `inv_switch`. Nothing in the current text is labelled "proved on paper". |
| 2. Numbers against scripts | **All checked numbers reproduce.** No discrepancy (list below). |
| 3. Abstract and introduction against the body | **Mostly holds, with three problems.** "Must" in the abstract overstates what is shown (O2). The abstract's bound leaves out a term that the body's bound has for the three models (O4). The novelty paragraph and the related work leave out that Boneh et al. §7.1.2 already state condition C2 and the exposure argument (O1). |
| 4. Internal consistency | **Good in the paper, but DEPOSIT.md contradicts it (W1).** The Limitations section is much thinner than the "Does not cover" paragraphs (C8). Leftover terms from TERMS.md: none in the body beyond typewriter theorem names. Cross-references resolve; there is no `??` in the PDF. |
| 5. Readability for an outsider | **Exact but dense.** A handful of places need the appendix or the notes to follow (C1–C7, C14, C16). |
| 6. Hostile reviewer | Three objections are given below. The paper partly answers each one, and none is answered in full. |

## Numbers verified

- Share size: 768 + 34 = 802 elements of 12 bits = 9,624 bits = 1,203 bytes. Same in `numbers.out`, in
  `Params::release_bytes` (`share_len * 3/2`) and in `Z_ELEMS = 34` (release.rs:115).
- ζ₃₄ = b(2²⁵⁶ − b)/(N·2²⁵⁶) with N = 3329³⁴ gives log₂ = −148.57 (recomputed with `python3 -I` in exact fractions). So
  ζ < 2⁻¹⁴⁸ and 2ζ < 2⁻¹⁴⁷ (`z_eps_34`; `numbers.out`). The code's map `z_from_shared` is Horner over the reversed list,
  which equals Σ tᵢ qⁱ mod 2²⁵⁶, i.e. eq. (2).
- The points 1..n are distinct and nonzero for n ≤ 3328 (`gf_points`, `n_le`).
- Event lists: `six_rounds` has 45 listed events plus 5 × 3 round changes, 60 in all; `csix_rounds` has 62
  (`numbers.out`, recounted from the definition). `ssix_length` = 273 and `asix_length` = 299 (Runs_Four.thy:222, :136).
- Figure 1, cell by cell against `six_rounds`: all 24 prevote and precommit cells agree, as do the locks (validator 0
  at round 0, validator 1 at 2, validator 2 at 4, validators 0 and 1 relock on w at 5) and the row "Adversary's
  shares" (2, 2, 3, 3, 4, 4).
- Table 1, both columns, against `table1_rows`, `six_prevotes`, `six_precommits` and `six_cumulative` (Runs_Results.thy
  316–344): 3f+1, 3f, 2f and f, which give 4, 3, 2 and 1 at f = 1. The "Thresholds" column follows from the
  definition (row 2: 3f ≥ 2f+1, so no threshold is left).
- §2 running text: "2f after round 0, 3f after round 2 and 3f+1 after round 4" is f plus `six_cumulative`.
  "Every quorum … contains at least three of the four": checked on every polka, decision and strict guard of the
  list. "Any three stand for at least 2f+1": the smallest triple gives f + f + 1.
- Proposers: rounds 0–5 are led by 0,1,2,3,0,1 (f = 1) and 0–5 (f ≥ 2), seats G0, G1, Z, G2, G0, G1 (`leaders`). In the
  figure's numbering these are the groups of 0, 1, 3, 2, 0, 1, as §2 says.
- Table 3, row 2, "no, up to k = 3f": `aptosbft_exposure.out` gives 3 of 4, 6 of 7, …, 1998 of 1999 shares held,
  i.e. 3f. Row 1, "a replay attains exposure f": the same output gives at most f honest order votes per block.
- Harness counts: n = 4 and 7 (`harness-2.out`, `schedules.rs`; CONFORMANCE rows 76–77). "4 validators and one key; 7
  and two keys" and "share width of 802, n = 4 and 7" match CONFORMANCE rows 132 and 59.
- Footnote on the header hash: `header.rs` hashes 14 fields and none of them is a round. The bib note lists only 12
  of them (K1).

Not checked: the Alpenglow percentages, and the deployed Aptos thresholds (as read on 21 December), for which I had no
local source.

---

## Findings, by severity

### Wrong

**W1. DEPOSIT.md contradicts the paper on the line-by-line model.** DEPOSIT.md, "Known limitations", bullet 2, says the
six-round execution is checked in that model "with adaptive corruption only: at f = 1 that model has no run of the
schedule with the corrupt validator fixed from the start." The paper (Result 1, Theorem A.4(iii), Table 2 row 3) says
the opposite, and the theory supports the paper: `alg1_round_free_binding_exposes_all_general` starts its run with
`map ACorrupt Z @ rest`, and `ssix_many_from_start` shows no later corruption. The lane report
`report-isa-runs.md` §1 says the earlier "obstruction" was an artifact of how the run was built, and that
`static_four_obstruction` has been deleted. The deposit description is what an outside reader sees first.
*Correction:* replace the bullet with "In the line-by-line model the execution is machine-checked with the f validators
corrupt from the start and, in a second theorem, with corruption during the execution", or delete it.

**W2. The exposure inequality (1) and "e ≤ f" do not hold as defined** (main.tex:98–103, 277–279). Section 1 defines e as
"the number of honest validators that publish a share" and then says that "secrecy is the inequality f + e < k".
Read literally, a validator that publishes while honest and is corrupted later is counted twice, once in f and once
in e. Under that reading, §4's "e ≤ f" is false for the vote rule. Counterexample in the abstract model, f = 1, with
no corruption at the start. Round r: A, B and C prevote u, and A precommits u. The adversary corrupts A. B
precommits u. In a later round A, C and D prevote and precommit w, and C decides w. (C and D are unlocked; B is locked
on u, but one honest precommitter is not more than f.) Now A and B both published while honest, so e = 2 = 2f, and
f + e = 3 = k. Yet the adversary holds only 2 shares, so secrecy holds. The theorems count correctly, because they use
the set `exposed` = corrupt ∪ published and the set `honest_shares` of validators not corrupt *now*. Only the prose
is wrong.
*Correction:* define secrecy directly as |corrupt ∪ published| < k, or define e as the number of validators that have
published a share and are not corrupt in the state considered. Then say "(1) is sufficient", not "secrecy is the
inequality".

### Overclaimed

**O1. The novelty and related work omit Boneh et al.'s Commit Inclusion Condition** (main.tex:464–471, 511–520).
Boneh et al., ePrint 2025/279 §7.1.1–7.1.2 (local copy, text lines 1448–1550), contain the following.
- **Condition C2 as an assumption.** "Commit Inclusion Condition: if at least n − f − f′ honest parties vote to
  commit a block B, then B must eventually be included on the path of committed blocks", where f′ is the number of
  parties actually corrupt.
- **The release rule.** A share is published with the commit vote or once the block is committed, at threshold
  n − f, which is the vote rule with C3.
- **The exposure argument.** Their "Confidentiality" paragraph considers the moment at which the last honest share
  was generated. That is the argument of §4, "No conflicting decision after 2f+1 shares".
- **Why the context matters.** Their "need for a decryption context" paragraph explains that shares from different
  blocks must not combine.
- **A claim about Tendermint.** They say the framework "applies to … Tendermint" and that a context "is readily at
  hand in the form of a 'block hash'".

The paper credits Boneh et al. only for decryption contexts and footnotes that their construction "is unaffected".
That misplaces both the credit and the paper's own contribution, for three reasons.
- Novelty item 2 ("the form of the locking property … with its consequence that no decision can conflict with a key
  index once 2f+1 shares … are published") is, as a consequence, Boneh et al.'s argument. What is new is the
  state-local formulation over the validators still honest, the counterexample to the "ever" form, and the
  machine-checked proof.
- The six-round execution refutes the Commit Inclusion Condition for Tendermint under the natural mapping (commit
  vote = precommit, block = block hash). In the execution, 2f+1 honest validators precommit u and u is never
  committed, and the footnote's own fact (the header hash has no round field) shows that the "block hash" at hand
  does not separate re-proposals. Stated precisely, this is a sharper and more citable result than "unaffected".
- The earlier critiques (`critiques/carbon.md` item 1, `critiques/glm.md` item 5) and OUTLINE-NOTES (lines 431,
  699) record that this was known to the project and was lost in the rewrite.

*Correction:* in "Decryption contexts", quote the Commit Inclusion Condition and the confidentiality argument. State
that under commit vote = precommit and context = block hash, Tendermint violates the condition (Result 1), and that
"any other necessary data" must include the round. Reword novelty item 2 to "the state-local form of the locking
property under adaptive corruption, which is the form the exposure argument of [Boneh et al., §7.1.2] needs, and its
machine-checked proof". List the refutation as a contribution.

**O2. "Must" and "two rules remain" claim exhaustiveness that is not shown** (abstract, main.tex:68–69; main.tex:207;
DEPOSIT.md abstract). "Otherwise a validator must release only after it has itself decided" and "Two rules remain"
present the pair as the only safe rules. What is shown is that, in one execution, dropping C1, C2 or C3 from the vote
rule breaks secrecy, and that the decision rule is safe. Other rules are not excluded, for example release on a
later height's vote, release on f+1 commit certificates, or a different vote type in another protocol.
*Correction:* abstract: "otherwise a validator can release after it has itself decided". §3: "Of the four rules of
Table 1, two are safe:".

**O3. "No such bound can hold" and "none is true" overstate what is known** (main.tex:430; appendix.tex:494). For the
*unchecked* game with a challenge on an undecided index, a bound fails trivially: the adversary waits for 2f+1
shares. But the claim as written is not shown and is not true. Take a checked game whose freshness predicate is "at
most 2f validators exposed", which refuses steps that would exceed it. It satisfies `coupled_release` by definition,
so `coupled_secure` gives the bound. A game that counts only executions ending in a conflicting decision is not shown
false either. This matters because in the applications the paper names, the ciphertext exists before the decision.
*Correction:* "A challenge issued before a conflicting decision, in a game that refuses nothing, for which no bound of
this form holds", and drop "and none is true".

**O4. The abstract's bound leaves out a term that the body's bound has** (abstract, main.tex:70–72). The abstract gives
"at most M times the sum of the KEM advantage and 2⁻¹⁴⁷". Result 5's bound for the three models is
M(Adv_KG + δ + 2ζ), where δ is two seed-expansion distinguishing advantages that "nothing bounds". The δ-free form is
proved for keys from the modelled key-generation session, for the abstract model and the decision rule only
(Theorem A.12(iii)), with passive validators. NOTES.md §2 item 5 concedes that this is the bound the abstract
quotes. A δ-free form for all three models does follow from Theorems A.11/A.13 when the bits are fair (take the
expansion to be the identity, so δ = 0), but the paper never states that instance. "The KEM advantage" is also the
advantage against the KEM with uniform z kept in the key and fair bits, not against the KEM whose z is computed from
the shared t.
*Correction:* add to Result 5: "When the bits are drawn fair (no seed expansion), δ = 0, and the bound is
M(Adv_KG + 2ζ) < M(Adv_KG + 2⁻¹⁴⁷), where KG draws fair bits and a uniform z." Then the abstract holds as written, for
the ideal functionality. Otherwise, qualify the abstract.

### Unsupported (not verified at the source by the paper's own notes or by me)

**U1. Credit for the layering to `hvanz/consensus-proofs`** (main.tex:338–339; appendix.tex:125). NOTES.md §1 says that
the README "does not name the layering" and that the credit comes from the header of `Tendermint_Alg1.thy`. Verify
it in that repository's sources and cite a file. If it cannot be found, write "a similar layering is used in".

**U2. "Relative to these two developments, our models add adaptive corruption"** (main.tex:500). The fault model of
neither the Galois Ivy development nor `hvanz/consensus-proofs` is stated on the pages read
(PRIOR-ART-MECHANIZED.md §2, items 1–2: "not verified"). *Correction:* verify, or write "Neither development, as
described in its published materials, models corruption during the run".

**U3. Which CometBFT branches have which lock rule** (main.tex:340–343, 368–370; refs.bib:195). NOTES.md §1 lists this
among the claims "taken from the old draft … and not re-read at the source". The theory header also says that v1.x is
"covered by theory Tendermint_Weighted", while Result 2 says v1.x "has no model of its own". Re-read `state.go` on the
five branches, record the commit hashes in the bib entry, and say in Result 2 whether the weighted model is meant to
cover v1.x (argued) or not.

**U4. The tree carries no build record or oracle audit for the headline theorems outside `Consensus_Coupling`.**
`Coupling_Audit.thy` checks for oracles only in that session. No audit covers `Runs_Results` (Result 1 for every f),
`Int_Z_Models`, `Coupled_Shared_Z`, `Composed_*` or `Release_Decoder`. The only builds on record are the lane reports
(`report-isa-runs.md`: `Consensus_Models` built once in 8 min 45 s; `report-isa-mpc-4.md`: "real build 1 … rc 0").
DEPOSIT.md promises "the build record". *Correction:* before deposit, run one clean build of every session the paper
cites, with an audit theory that lists the theorems named in Table 2 and fails on any oracle, and archive its log.

### Unclear

**C1. Xiang et al.'s "round" is not Tendermint's round** (main.tex:219–220, 454). In Xiang et al. (§2.1, text lines
246–263, 513–514), r indexes the instances of a multi-shot broadcast, which is a height for a chain. A reader of
"release a share for a round and a message" will take it to be Tendermint's r, and the vote rule then looks like a
verbatim copy of their construction. The paper's actual point, which the related work makes and §3 does not, is that
their construction with r a height is the natural rule and is insecure on Tendermint. *Correction:* "for a position r
of their multi-shot broadcast (a height, on a chain) and a message"; in §3, "with the position read as (height,
round)".

**C2. Result 1, "Assumes"** (main.tex:355–357). "In the first two models the timeout guards are enforced: a nil
precommit needs 2f+1 prevotes …, and a round change 2f+1 precommits." Result 1 lists four models and §6 lists three
in a different order, so "first two" is ambiguous. The CometBFT run is also strict, with different guards (A.1), and
the line-by-line model has timers rather than a strict mode. In addition, "the corrupt validators are corrupt from
the start" sits in "Assumes", while the result's own text includes a run with corruption during the execution.
*Correction:* "In the main run the f validators are corrupt from the start. The timeout guards are enforced in every
model: by the strict mode in the abstract, weighted and CometBFT models (Appendix A.1), and by the algorithm's timers
in the line-by-line model."

**C3. "The squares that the companion protocol opens"** (main.tex:412) is undefined in the body. It is explained only in
Appendix A.6, "Three steps". Add one clause: "(the protocol obtains each key bit by opening the square of a shared
uniform nonzero value; the squares are independent of the keys)".

**C4. "The abstract model with voting powers"** (main.tex:338, 350) is the weighted model, which the body never
introduces ("three models"). Add a sentence to the list in §6.

**C5. The conformance difference D1** (main.tex:439–441). "A node that refuses a step the model allows is not detected.
One such difference is known" reads as if the harness found D1. It was found by a separate test at the quorum
boundary (CONFORMANCE.md row 80). *Correction:* "…is not detected by the harness. One such difference is known from a
separate test at the quorum boundary: …".

**C6. Table 3's "Secure?" column means secrecy only** (appendix.tex:575–597). It reports "yes, at k ≥ 2/3 of stake"
and "yes, at k ≥ 60%", while C3 says "exactly 2f+1", and availability bounds k from above. Say in the caption that
"Secure?" is secrecy, and give the availability bound in each row.

**C7. Where §4's S-form is proved** (main.tex:268–275). "No conflicting decision after 2f+1 shares" is proved in that
form for the abstract model only (Theorem A.7). For the other models it is proved in the generic form, Result 3(ii)
(NOTES.md §2 item 3). §4 does not say which. Add "(Theorem A.7, abstract model; Result 3(ii) for all three)".

**C8. The Limitations section omits much of what the body admits elsewhere** (main.tex:522–533). It has three
paragraphs. Not there, though admitted in the Results or in DEPOSIT.md:
- the KEM is abstract and not linked to FIPS 203;
- δ is unbounded, and the running time of the reduction is not stated;
- key generation is modelled with passive validators, before consensus, for the decision rule and the abstract model
  only;
- the end-to-end theorems cover one height, with a slot being a block;
- the vote-rule keys are independent keys for a fixed list of indices (C9);
- the CometBFT model is a hand reading of the Go code, and conformance covers only the abstract model against an
  in-house node;
- Table 3 is not proved.

A reader of §8 alone gets a rosier picture than a reader of §6. Add one paragraph, "Scope of the formal results",
that collects these with pointers.

**C9. The vote rule's game is not the deployment it is said to apply to** (main.tex:234–236, 422–432; appendix.tex:494–496).
The game gives each index (r, v) an independent key from a list fixed before the game. The deployments the paper
names (per-block decryption contexts in Boneh et al. and TrX) use one long-term key with context binding, because
blocks are not known in advance. Result 6 should say this under "Does not cover".

**C10. Unstated hypotheses.**
- Results 5 and 6 omit 3f+1 ≤ 3328, which Theorems A.11 and A.13 assume.
- Result 4 says "Nothing is assumed of the KEM", but `threshold_release` assumes that `keygen` is lossless.
- Theorem A.8 omits the assumptions of a finite share space and a nonempty, distinct slot list.
- Result 4 also states equality of the absolute advantages, which follows from `release_exact` (correct, but say so).

**C11. Collusion** (main.tex:528). Only degree f is discussed. Under the vote rule the degree is 2f. Add that degree 2f
needs 2f+1 colluders, so collusion is not easier there.

**C14. §5, "First, by Section 4 …"** (main.tex:310). Section 4 treats only conflicting decisions. The undecided-slot
condition rests on Result 3(i). Write "by Result 3".

**C15. The Boneh footnote** (main.tex:467–471). "Unaffected" is accurate about their construction's wording ("any other
necessary data") but understates the case: they name Tendermint and the block hash explicitly. See O1.

**C16. "The vote is the precommit of a locked validator"** (abstract, main.tex:68). In Tendermint every honest precommit
*makes* its sender locked. The phrase reads as if the validator had to be locked beforehand. *Correction:* "the vote is
the precommit, by which a validator locks the block".

### Cosmetic

- **K1.** The refs.bib note on `tendermintrs2026header` lists only 12 of the 14 hashed fields. It omits
  `last_commit_hash` and `next_validators_hash`.
- **K2.** main.tex:199: "one honest validator and the corrupt one have published shares". A corrupt validator's share
  is held, not published. Write "the adversary holds the shares of one honest validator and of the corrupt one".
- **K3.** main.tex:136: "Alice's four validators". They are the chain's validators.
- **K4.** DEPOSIT.md:25, "The earlier preprint (v0.3.0, doi:10.5281/zenodo.25318967)", reads as an earlier version of
  *this* paper, which is numbered v0.1.0. It is another work (the dark-market preprint, per
  `clearing-price/old/OUTLINE-NOTES-2026-12-22.md`), and its DOI is disputed (`critiques/glm.md` item 9: 25310948 vs
  25318967). `clearing-price/DEPOSIT.md` says that record carries CC BY 4.0, which contradicts "prints no licence
  line". Name the work, settle the DOI and choose the licence.
- **K5.** The archive will ship stale comments that contradict the paper. `release.rs:114` says "within `2^-143`" and
  `release.rs:122` says "`2^-143.8`", against ζ < 2⁻¹⁴⁸. The header of `Coupled_Release.thy` (around line 389) and a
  comment in `Threshold_Release.thy` (around line 47) say that z is derived from (ek, ŝ) by a hash, against §5's "No
  hash is involved" (NOTES.md §2 item 6).
- **K6.** NOTES.md §5 item 1 still describes Result 1 for f > 1 as "proved on paper". This is superseded by the
  `Runs_*` theories and harmless, because the notes are not deposited.

---

## What a hostile reviewer would say

**H1. "The rule and its proof are already in the literature; the attack is folklore."** Boneh et al. §7.1.2 have the
vote rule, a C2-style condition and the exposure argument. Xiang et al. have the construction and note that
Ferveo's single-round assumption is insecure. That an honest Tendermint validator may precommit different values in
different rounds is basic to the protocol. *Does the paper answer it?* In part. It credits Xiang et al. and Boneh et
al. for the rule and the context, and claims as new the all-honest execution, the state-local locking and the
mechanization. But it omits the Commit Inclusion Condition (O1), and so misses its strongest reply: that Boneh et
al.'s framework, as they instantiate it for Tendermint with a block hash, is refuted by the execution. It also
claims novelty for an argument Boneh et al. give.

**H2. "The models are not the systems."** In the "CometBFT" result, the model is hand-written at the level of sent
messages. Conformance relates the abstract model to the project's own node (pqtr-tske), not to CometBFT or
tendermint-rs. The vote rule's game gives independent keys to a fixed list of (round, block) indices, which no
deployment can generate in advance. *Does the paper answer it?* In part. Result 2 "Does not cover" and Table 2 are
candid about the CometBFT model, and A.7 says that the list is fixed. The mismatch with context-based deployments (C9)
is not stated, and none of this reaches §8 (C8).

**H3. "The cryptographic end is thin, and the vote-rule bound has the wrong quantifier order."** The KEM is abstract.
δ is unbounded. The running time of the reduction is not stated. Key generation is passive and happens before
consensus. The vote-rule bound covers only challenges issued after the conflicting decision, while the ciphertexts of
the use cases exist before it. *Does the paper answer it?* The first four points are disclosed honestly in the
"Does not cover" paragraphs, but not in §8 or in the abstract's bound (O4). The fifth is defended with a claim that is
too strong (O3), when the honest answer is either a game that counts only executions ending in a conflicting
decision, or a statement that this case is open.

---

## Must fix before deposit

1. **DEPOSIT.md, Known limitations, bullet 2:** delete it or reverse it. The line-by-line run with corruption from the
   start is machine-checked (W1).
2. **Related work and Novelty:** credit Boneh et al.'s Commit Inclusion Condition and confidentiality argument (§7.1.2),
   state the refutation of that condition for Tendermint with the block hash as context, and narrow novelty item 2
   (O1, C15).
3. **Abstract and §3:** change "must" to "can", and "Two rules remain" to "of the four rules, two are safe" (O2).
4. **Abstract's bound:** add the fair-bits instance (δ = 0) to Result 5 and name the KEM whose advantage appears, or
   qualify the abstract (O4).
5. **§1 and §4:** fix the definition of exposure, so that (1) and "e ≤ f" are true as written (W2).
6. **Result 6 and A.7:** replace "no such bound can hold" and "none is true" with the precise statement about the
   unchecked game (O3).
7. **§8:** add a scope paragraph that collects the formal-scope limits now scattered in "Does not cover", including the
   fixed-list, independent-key model of the vote rule (C8, C9).
8. **Unverified credits and comparisons:** the hvanz layering, "our models add adaptive corruption" and the CometBFT
   branch list. Verify each at its source or soften it (U1–U3).
9. **Archive:** one clean build of every cited session, with an oracle audit of the Table 2 theorems and its log (U4).
   Fix the stale z comments in `release.rs` and in the two theory headers (K5).
10. **DEPOSIT.md:** choose the licence, and fix the "earlier preprint" sentence and its DOI (K4).
11. **Result 1, "Assumes":** resolve "the first two models" and the clash between "corrupt from the start" and the
    adaptive run (C2).

## Overall judgement

A careful, honest paper whose formal claims match the theories and whose numbers all reproduce. The attack is real,
machine-checked for every f in three models, and stated at the right strength. The problems are positioning and a few
overstatements, not correctness of the mathematics. The biggest of these is the uncredited overlap with Boneh et al.
§7.1.2, which is also the paper's most quotable result left unstated. Together with the stale DEPOSIT.md bullet,
fixing the list above is about a day's editing and needs no new proof. After that, it is ready for a first deposit.

---

## Resolution

Applied 22 December 2026 by the editor, headless. Each finding was checked at the source it cites before the paper
was changed. Sources read for this pass: Boneh et al., ePrint 2025/279 (mirror copy, Sections 7.1.1 and 7.1.2);
Xiang et al., arXiv 2407.12172v3 (Definition 4, Algorithm 2); the theories `Int_Z_Models`, `Coupled_Shared_Z`,
`Shared_Z` (`std_keygen`, `int_bound`, `ideal0`), `KEM_Steps` (`dist_adv_same`), `Threshold_Release` (locale
`threshold_release`), `Runs_Results`, `Runs_Transfer`, `Tendermint_Alg1`, `CometBFT_Model`, `Coupled_Release`;
`hvanz/consensus-proofs` at commit 0ea8437 (`Refinement/AsyncToByzantine.lean`, `Byzantine/Model.lean`) and the
TLA+ it includes (`circlefin/formal-tendermint` 0d8a39e, `TendermintByzantine.tla`); the Ivy sources of the Galois
work (CometBFT `spec/ivy-proofs`, commit 3cab722); CometBFT `state.go` on `main` 3cab722, `v0.38.x` 4c3d0ad,
`v0.37.x` aa3ef7b, `v0.34.x` 6b5d260 and `internal/consensus/state.go` on `v1.x` e069791; `tendermint` 0.40.4
`src/block/header.rs`; `docs/CONFORMANCE.md` (D1 row). No build of the theories was run, and no number changed, so
no script was rerun. The paper was rebuilt (17 pages, no warnings); the abstract has 199 words.

### Must fix before deposit

1. **W1, DEPOSIT.md bullet 2.** Fixed (the bullet was removed in commit 087770f, before this pass; confirmed against
   `alg1_round_free_binding_exposes_all_general`, whose run is `map ACorrupt Z @ rest`, and `ssix_many_from_start`).
   Before: "In the line-by-line model the six-round execution is machine-checked with adaptive corruption only: at
   f = 1 that model has no run of the schedule with the corrupt validator fixed from the start." After: (deleted).
2. **O1, C15, credit to Boneh et al.** Fixed: credit and novelty. The review is right that §7.1.1 states the commit
   inclusion condition, §7.1.2 the release rule at n − f and the confidentiality argument from the last honest share.
   Related work, before: "In their atomic broadcast a party sends its share, under a context derived from a block,
   when it casts a commit vote for the block, at threshold n − f." After: "In their framework for leader-based atomic
   broadcast a party sends its share, under a context derived from a block, when it casts a commit vote for the block
   or once the block is committed, at threshold n − f. They assume a commit inclusion condition: if at least
   n − f − f′ honest parties vote to commit a block, where f′ is the number of parties actually corrupt, the block is
   eventually committed. From it they prove confidentiality by considering the moment at which the last honest share
   is generated, and they explain that shares made for different blocks must not combine. That is the argument of
   Section 4 after 2f+1 shares. C2 is a state-local form of their condition: … What we add is that the precommit of
   Tendermint and of CometBFT's lock rule satisfies it under adaptive corruption when the block is taken together
   with its round, with machine-checked proofs." Novelty item 2, before: "the form of the locking property that holds
   under adaptive corruption, with its consequence that no decision can conflict with a key index once 2f+1 shares of
   the key are published". After: "the form of the locking property that holds under adaptive corruption, stated in
   one state over the validators still honest, which is the form of the commit inclusion condition that the
   confidentiality argument of [Boneh et al.] needs, together with the execution that refutes the form quantified
   over all later states"; and the known list now ends "the commit inclusion condition and the confidentiality
   argument that rests on it are known". One-sentence credits were added where C2 is defined (§3) and after the
   argument in §4. Not done, by the author's earlier decision: the refutation of the condition for Tendermint is not
   stated and not listed as a contribution. The footnote headed "For implementers" is unchanged and still says their
   construction is unaffected; their §7.1.2 derives the context from the payload "and any other necessary data to
   distinguish that block from other blocks in the tree", so with the round included the condition is not refuted.
3. **O2, "must" and "two rules remain".** Fixed. Abstract, before: "otherwise a validator must release only after it
   has itself decided". After: "otherwise a validator can release after its own decision". §3, before: "Two rules
   remain." After: "Of the four rules of Table 1, two are safe. In general form they are these." The decision rule's
   bullet no longer opens with "Otherwise".
4. **O4, the abstract's bound.** Fixed. The fair-bits instance holds: `int_bound` is universal in `seed_gen` and
   `expand`, and with `seed_gen = ideal0`, `expand = id` both seed terms are `dist_adv ideal0 ideal0 _ = 0`
   (`dist_adv_same`). Result 5, added: "When the seed is the public seed together with fair bits and the expansion is
   the identity, each distinguisher compares a distribution with itself, so δ = 0 and the bound is
   M(Adv_KG(B) + 2ζ) < M(Adv_KG(B) + 2⁻¹⁴⁷), where KG computes (ek, ŝ) from fair bits and draws z uniformly."
   Appendix A.6 has the same after Theorem A.11, with the remark that the instance is not a separate theorem. Abstract,
   before: "for M keys the adversary's advantage is at most M times the sum of the KEM advantage and 2⁻¹⁴⁷". After: "for
   M keys drawn by an ideal dealer, the adversary's advantage is at most M times the sum of the KEM advantage and
   2⁻¹⁴⁷".
5. **W2, exposure.** Fixed; the review's counterexample is right for the old wording. §1, before: "Let the exposure e
   of a key be the number of honest validators that publish a share of it in an execution in which the block decided
   at h does not realize a. Then secrecy is the inequality f + e < k." After: "Consider an execution in which the block
   decided at h does not realize a. The exposure e of the key in a state of that execution is the number of validators
   that have published a share of it and are not corrupt in that state. The adversary then holds at most f + e
   shares, so secrecy holds if in every state of the execution f + e < k." §4, before: "e ≤ f, and (1) holds at
   k = 2f+1". After: "in every state with a conflicting decision e ≤ f, and (1) holds at k = 2f+1" (this e is the
   `honest_shares` count of Theorem A.6(i)). §2, before: "The exposure is 2f+1, so (1) fails for every k up to n".
   After: "The exposure is 2f+1 and the adversary holds all 3f+1 shares, so secrecy fails for every k up to n".
6. **O3, "no such bound can hold" / "none is true".** Fixed. Result 6, before: "A challenge before a conflicting
   decision, for which no such bound can hold." After: "A challenge issued before a conflicting decision: the
   adversary can then obtain 2f+1 shares of the challenge index before any validator decides, unless the game refuses
   the steps that give them (Section 8)." Appendix A.7, before: "There is no form with the challenge before a
   conflicting decision, and none is true." After: "No form with the challenge before a conflicting decision is
   stated. In a game that refuses only decisions of the challenge index, the adversary obtains 2f+1 shares of an
   undecided index from f+1 honest precommits and its own f, and so the key."
7. **C8, C9, scope in §8.** Fixed. Before: §8 had no such paragraph. After: a paragraph "Scope of the formal
   results" (abstract KEM, no running time, δ bounded only with fair bits, generated keys for the decision rule in the
   abstract model with passive validators and keys before consensus, one height and a slot being a block, the
   fixed-list independent-key model of the vote rule against one long-term key with contexts, the CometBFT model as a
   reading and conformance for the abstract model only against the archive's implementation, Table 3 argued). Result 6
   gained under "Assumes" "The M indices form a list fixed before the game" and under "Does not cover" "Deployments
   with one long-term key and a decryption context per block, as in [Boneh et al., TrX]".
8. **U1–U3, unverified credits.** Fixed by verification at the source; the bib entries carry the commits.
   U1: the layering is the refinement `Async` → `Byzantine` in `tendermint/lean/Refinement/AsyncToByzantine.lean`
   ("`Async` is `Byzantine` with a per-validator received pool"). Before: "The layering follows [hvanz]." After: "The
   layering, a log of received messages below the set of sent ones, follows [hvanz]." U2: in both developments the
   faulty set is fixed (Lean `FaultModel.faulty`, "a prophecy constant"; TLA+ constant `Faulty`; Ivy `well_behaved`,
   assigned by no action). Before: "Relative to these two developments, our models add adaptive corruption, …" After:
   "In both, the set of faulty validators is fixed for the whole execution. Relative to these two developments, our
   models add adaptive corruption, …". U3: on the four branches `defaultDoPrevote` prevotes the locked block and
   `addVote` unlocks on a later polka for nil or another block; `v1.x` follows lines 22–33 and has no unlock. Result 2,
   before: "CometBFT's branch v1.x, whose prevote rule is the algorithm's, has no model of its own." After: "CometBFT's
   branch v1.x, whose prevote rule is the algorithm's and which has no unlock, has no model of its own; that the
   weighted model covers it is a reading of the source and is not mechanized."
9. **U4, K5, archive build and stale comments.** Open in part. The build record of all sessions at the committed tree
   is being regenerated for the archive by another worker; DEPOSIT.md now says the archive carries it ("the build
   record of every session at the committed tree"). No oracle audit of the Table 2 theorems outside
   `Consensus_Coupling` was written (it needs an Isabelle build, which this pass may not run); it is in DEPOSIT.md's
   limitations and OUTLINE-NOTES pending item 9. `release.rs` fixed: before "within `2^-143` of uniform" and
   "at statistical distance at most `2^256 / (4 N)` from uniform: `2^-143.8` for `k = 34`"; after "within `2^-148`"
   and "at statistical distance exactly `b (2^256 - b) / (N 2^256)` from uniform, with `b = N mod 2^256`: below
   `2^-148` for `k = 34` (`z_eps_34`; the cruder bound `2^256 / (4 N)` gives `2^-143.8`)" (the old 2⁻¹⁴³·⁸ was a valid
   but weaker bound, recomputed: −143.83; exact ζ₃₄: −148.57). Not fixed, other repository: the header of
   `coupling/Coupled_Release.thy` (lines 389–391, "derives z = SHAKE256(tag, ek, ByteEncode12(s))") and the comment in
   `threshold_mlkem/Threshold_Release.thy` (lines 47–49); listed in DEPOSIT.md's limitations.
10. **K4, licence and "earlier preprint".** Fixed in commit 087770f, before this pass. Before: "The earlier preprint
    (v0.3.0, doi:10.5281/zenodo.25318967) prints no licence line, so the licence of the paper is to be chosen at the
    deposit." After: "Text: Creative Commons Attribution 4.0 International."
11. **C2, Result 1 "Assumes".** Fixed. Before: "The corrupt validators are corrupt from the start. In the first two
    models the timeout guards are enforced: a nil precommit needs 2f+1 prevotes of the round, and a round change
    2f+1 precommits." After: "In the main run the f validators are corrupt from the start. The timeout guards are
    enforced in every model: by the strict mode in the abstract, weighted and CometBFT models (Appendix A.1), and by
    the algorithm's own rules and timeouts in the line-by-line model."

### Other findings

- C1: fixed. §3 now reads "a position r of a multi-shot broadcast (on a chain, a height) … In Tendermint the position
  must be read as the pair of height and round"; related work "for a position of a multi-shot broadcast and a message"
  (Definition 4 of Xiang et al.: r indexes the instances, at most one m per r).
- C3: fixed (the clause on opened squares added to Result 5, "Assumes").
- C4: fixed (a sentence after the list of §6 introduces the weighted model; "the abstract model with voting powers"
  replaced by "the weighted model" in the line-by-line bullet and in Result 1).
- C5: fixed ("is not detected by the harness. One such difference is known from a separate test at the quorum
  boundary"; CONFORMANCE.md D1 row confirms).
- C6: fixed in the caption ("'Secure?' concerns secrecy only. Availability bounds k from above in every row: k may not
  exceed the stake of the correct validators."). Not fixed: per-row availability values, because the Alpenglow fault
  model was not re-read; OUTLINE-NOTES pending item 10.
- C7: fixed ("This statement is proved in this form for the abstract model (Theorem A.7) and in the generic form of
  Result 3(ii) for all three models.").
- C10: fixed. Results 5 and 6 say n = 3f+1 ≤ 3328. Result 4: "Nothing is assumed of the KEM beyond termination of its
  key generation. The equality holds for the signed differences of the two games' probabilities (Theorem A.8), and so
  for the advantages." Theorem A.8 lists the finite share space and the nonempty list of distinct slots (locale
  `threshold_release`: `finite_shares`, `slots_nonempty`, `distinct_slots`).
- C11: fixed ("Under the vote rule the degree is 2f, and 2f+1 validators are needed.").
- C14: fixed ("by Result 3").
- C15: see must-fix 2; the footnote is kept as it was, by the author's decision.
- C16: fixed with must-fix 3 ("the vote is the precommit, which locks the block").
- K1: fixed (the bib note lists the fourteen fields, with the last-commit and next-validator hashes; checked in
  `header.rs` 0.40.4).
- K2: fixed ("the adversary holds the shares of (100, 0, u) of one honest validator and of the corrupt one").
- K3: fixed ("Of the four validators").
- K5: see must-fix 9.
- K6: fixed (NOTES.md §5 item 1 marked superseded; item 3 records the fault models read at the source).
- H1–H3: answered through O1, O3, O4 and C8/C9 above; nothing further changed.

MUST-FIX OPEN: 1
