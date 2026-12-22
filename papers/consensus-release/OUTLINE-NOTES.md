# Paper 1: claims, evidence, pending

Draft v0.1.0 of "When May a Validator Release Its Share?", written 21 December 2026, revised the same night after
the second Isabelle audit ("Revision 2"), rebuilt on 22 December as paper 1 of two ("Revision 3"), and written
again from a blank page the same day ("Revision 5", with "Revision 6" on top of it; they are current wherever it disagrees with anything below it:
`main.tex`, `appendix.tex`, `refs.bib`, `main.pdf`; the earlier text is `old/main-2026-12-22.tex`).
This file lists every claim in the draft with where its evidence is, then everything still pending. It is a working
note for going through the draft, not part of the paper. `PLAN.md`, `COMPARE.md` and `NOTES.md` beside it belong to
Revision 5.

Roots used below:
- `CR/` = the consensus-release research directory: `docs/papers/consensus-release/` in the dregg-winter-workshop repository.
- `PQTR/` = this repository.
- `mirror` = the local IACR ePrint mirror; `paperbin` = the local paper library.

Tags: **RAN** a script, test or build produced it. **PROVED** an Isabelle theorem of that name exists in the sessions (I
grepped every name cited in the paper against the `.thy` files on 21 Dec; I did not rebuild the sessions). **READ-ME** I read
the primary source for this draft. **READ-LANE** a research lane read it and I rely on its report. **ARGUED** reasoning
only. **MEMORY** from my own recall, not checked against a source in this session.

## Revision 5 (22 December 2026: the paper is the rewrite; one pending list)

Current wherever it disagrees with a section below. `main.tex` with `appendix.tex` is now the paper written from a
blank page (`PLAN.md` is its one-page plan, `COMPARE.md` sets it against the old draft, `NOTES.md` says how each
statement was checked, what differs from the old draft, what is true and not placed, and which sentences depend on
work in flight). The text that every section below this one describes is `old/main-2026-12-22.tex`, with its PDF
and its two figures under `old/`; it reads the bibliography and the figure preamble from the paper's directory and
builds in place. Section, theorem and table numbers below are those of the old draft.

What the paper is now: 15 pages. Body of 6 with the references: the problem, six rounds, what they force, why
the two rules suffice, from exposure to the KEM, what is proved (six results), related work, limits. Appendix A,
full statements: the four transition systems, thirteen theorems with their names and theories, the statements
with a random oracle, the release function, one status table with the ties to code. Appendix B, other protocols,
argued. The per-round key layer is no longer in this paper: one sentence in Section 3 points to the companion
paper on slot keys (`papers/tske`), and that paper's `OUTLINE-NOTES.md` has the note on what moved. Subtitle:
"Threshold key release on the outcome of BFT consensus".

Citations of this paper elsewhere. The bibliography entries `arlynx2026when` of `papers/threshold-mlkem`,
`papers/silent-release` and `papers/tske` now carry the new subtitle; their texts were not touched and their PDFs
not rebuilt. `papers/lattice-tibe` (`arlynx2026when`) and `papers/clearing-price` (`arlynx2026release`) still
carry an old subtitle. Sentences in the companions that describe this paper and no longer hold: `papers/tske`
`main.tex`, "That paper also builds a hash-based second key layer per round" and the subsection "A share inside
the precommit" (the layer is that paper's now); `papers/threshold-mlkem` `main.tex`, the clause that cites this
paper for a "key-recovery event" (the term is in Appendix A.7 only, for a key format the code no longer has).

## Revision 6 (22 December 2026: finished for deposit)

**The end-to-end results now cover the code's key for both rules and all three models.** Read as statements in the
committed theories:

| Paper | Theorems |
|---|---|
| Result 5, first bound; Theorem "both rules, ideal key generation" | `tendermint_sealed_while_undecided_int_z`, `tendermint_sealed_once_decided_otherwise_int_z` (`Coupled_Shared_Z`); `cometbft_sealed_while_undecided_int_z`, `cometbft_sealed_once_decided_otherwise_int_z`, `alg1_sealed_while_undecided_int_z`, `alg1_sealed_once_decided_otherwise_int_z` (`Int_Z_Models`, session `Consensus_Models_E2E`) |
| Result 5, keys from the modelled session, with seed expansion | `core_tendermint_int_z_seeded_while_undecided`, `core_tendermint_int_z_seeded_once_decided_otherwise`, `ciz_bound_seeded` (`Composed_Seeded_Z`) |
| Theorem "generated keys", part (iv), the members deal | `dealt_tendermint_int_z_while_undecided`, `dealt_tendermint_int_z_once_decided_otherwise` (`Composed_Dealt`); `dealt_ext` (`Dealt_Session`) |
| Result 6 | `tendermint_locked_vote_sealed_once_decided_otherwise_int_z`, `cometbft_locked_vote_sealed_once_decided_otherwise_int_z`, `alg1_locked_vote_sealed_once_decided_otherwise_int_z` (`Int_Z_Models`) |

**Out of the paper:** the statements with a random oracle (`Coupled_ROM.thy`, `Consensus_Models_ROM.thy`). They are for a
key format with z = H(ek, s-hat) that the code no longer has, and the table above replaces every one of them except the
termination corollaries, which had no counterpart to need: the new bounds have no term for non-termination.

**Numbers and the script that prints each.**

| Number | Script, saved output |
|---|---|
| 802 elements, 1,203 bytes; n at most 3328; zeta below 2^-148, twice zeta below 2^-147; 60 and 62 events | `docs/consensus-release-checks/numbers.py`, `docs/consensus-release-checks/numbers.out`. The 1,203 bytes are also a column of `docs/MPC_BENCH.txt`, measured |
| Table 1, every row, at f = 1, 2, 5, 33, 666 | `CR/lanes/L19-timing-bribery/scripts/release_rules_table.py`, `CR/lanes/L19-timing-bribery/scripts/release_rules_table.out` |
| 2f, 3f, 3f + 1 shares after rounds 0, 2, 4 | `CR/lanes/L19-timing-bribery/scripts/tendermint_six_rounds.py`, `CR/lanes/L19-timing-bribery/scripts/tendermint_six_rounds.out` |

**The certificate difference (D1), read in the code on 22 December.** Still true of the code the conformance tests bind:
`Cert::verify` in `crates/pqtr-tske/src/bft.rs` asks every vote to belong, and so does `CommitCertificate::verify` in
`crates/pqtr-mpc/src/bft.rs`. Not true of the shared harness: `Subject::quorum` in `crates/pqtr-bft/src/msg.rs` passes over
a vote that does not belong. The paper says both. The shared harness also replays the six rounds
(`crates/pqtr-bft/tests/schedules.rs`, `six_rounds`, `six_rounds_comet`), and no test binds it to a model.

**Bibliography.** Reduced to the entries the paper cites. The seven ePrint entries were compared with the first page of
the mirror's copy, the arXiv and report entries with the library's.

### Pending before deposit (the one list; every item still open, once)

1. **The general-f executions: closed.** They are built in the archive's all-sessions record, made from workshop commit
   `103ef9ef3` (session `Consensus_Models`, `consensus_models/Runs_General.thy` to `consensus_models/Runs_Results.thy`).
   The run with corruption from the start exists in all three models; the names are in the section "General-f
   executions: machine-checked" at the end of this file.
2. **Restrictions of the theorem on generated keys** that are the key-generation paper's to close: a passive first phase; all
   sessions before consensus; the model's view of a corrupted validator; packed sessions.
3. **Release function: what is assumed.** `rd_exact`, `rd_complete` (Berlekamp-Massey), "zero syndromes iff codeword" in
   `row_decode`, the key-validity predicate as a parameter. No lemma exhibits a reachable state that meets the hypothesis of
   `tendermint_key_released`.
4. **Conformance.** The shared harness is bound to no model; `export_code` of `astep`, `wtstep`, `cstep` passes and no test
   runs them against code.
5. **Sources read on the web and not pinned to a commit:** aptos-core, AIP-144, FairyRing, the ABCI specification.
   (CometBFT `state.go` on the five branches, the hvanz development and the Ivy sources of the Galois work are pinned
   in the bibliography since the cold review.)
6. **Reading owed.** Boneh et al. in the ASIACRYPT text; Lie and Marsh beyond the abstract, Theorem 3 and Corollary 2; the
   specifications behind Table 3 were read by one reader.
7. **A cold reader** for Appendix A against the theories, and one of the Tendermint and encrypted-mempool literature for
   "Novelty".
8. **DOI line** once the deposit exists.
9. **From the cold review (`REVIEW-COLD.md`, section "Resolution"), owed outside this repository:** an audit theory
   that fails on any oracle for the theorems of Table 2 outside `Consensus_Coupling` (the archive's build record
   covers the build, not an oracle audit); the stale z comments in the header of `coupling/Coupled_Release.thy` and in
   `threshold_mlkem/Threshold_Release.thy` of the workshop repository. Both are in the deposit's known limitations
   until fixed.
10. **Per-row availability bounds for Table 3** (cold review C6): the caption states the bound in general; the
    per-row values wait on a re-read of the Alpenglow fault model.

## Revision 4 (22 December 2026: the paper follows the code's key and the theories as they now stand)

Current wherever it disagrees with a section below. Sources read for it, in the CryptHOL lane's directory:
`report-isa-mpc-sync.md`, `report-isa-small.md`, `report-isa-consensus-2.md`, `report-isa-consA-sync.rk.md`,
`audit/audit-4.md`, `audit/audit-4-astra.md`; `PQTR/docs/CONFORMANCE.md`; and the theory files named below, in which
every theorem name the paper cites was read as a statement (not rebuilt by this pass).

### What changed in the paper

- **Key.** z is no longer H(ek, ŝ). The shared vector is (ŝ, r), r of 34 field elements, z = int(r) mod 2^256
  (`PQTR/crates/pqtr-mpc/src/release.rs`, `z_from_shared`, `Z_ELEMS = 34`). Share: 802 elements, 1,203 bytes
  (computed from `Share::payload`, 12 bits an element, and the assertion `768 + Z_ELEMS` in `tests.rs`; not a
  measurement of a run). §2 Keys, Release; eq. (1) is the definition of z.
- **Headline.** Theorem 10 (`thm:e2e`) = `core_tendermint_int_z_while_undecided`,
  `core_tendermint_int_z_once_decided_otherwise` (`e2e/Composed_Shared_Z.thy`): key generation by the modelled core
  session, then the abstract Tendermint model, bound M(IND-CCA of the KEM with keys `keys0c` and uniform z + 2 z_eps k).
  Theorem 9 (`thm:ideal`) = `tendermint_sealed_while_undecided_int_z`, `tendermint_sealed_once_decided_otherwise_int_z`
  (`e2e/Coupled_Shared_Z.thy`): ideal key generation, bound M(IND-CCA of the seeded KEM + two seed terms + 2 z_eps k).
  Lemma 8 (`lem:zdist`) = `z_of_uniform`, `z_eps_34` (`e2e/Shared_Z.thy`); the single-key step is `shared_z_step`,
  `int_z_cca`. `core_r_indep` is the lemma that r is independent in the session's key law.
- **Random oracle.** Out of the main theorems, the abstract and contribution (iv). §4.6 keeps the statements that
  still use one and says why: rule (b) end to end (`tendermint_locked_vote_sealed_once_decided_otherwise`, with
  Corollary 13 `tendermint_locked_vote_sealed_lossless`), rule (a) in the old key format, and both rules with the
  CometBFT and line-by-line models (`consensus_models/Consensus_Models_ROM.thy`). All are for the key format with
  z = H(ek, ŝ), which the code no longer has. The oracle-free statement for rule (b) that the paper cites is the generic
  `release_on_locked_vote_mlkem.sealed_once_decided_otherwise` (`coupling/Coupled_Release.thy`).
- **Consensus.** §3.3 "CometBFT's lock rule", §4.3 "Four models", Theorems 5 to 7, "Heights": from
  `consensus_models/` (`CometBFT_Model`, `Tendermint_Weighted`, `Tendermint_Alg1`, `Weighted`, `Heights_Instances`).
  The six items of the consensus lane's section at the end of this file are applied.
- **Release function.** §4.5, Theorem 11 = `release_unpacked_sound`, `no_release_below_quorum`,
  `release_unpacked_available` (with `release_unpacked_names_the_wrong`), `below_quorum_the_decoders_differ`,
  `tendermint_key_released` (`e2e/Release_Decoder.thy`).
- **Per-round layer.** §3.4 "What is proved" and "Limits" follow `report-isa-consA-sync.rk.md` §7: `layer_secrecy`
  (`Round_Layer.thy`), `losing_layer_below_threshold` (`coupling/Round_Key.thy`), the two erasures at decision.
- **Model and code.** §4.3 last paragraph, from `PQTR/docs/CONFORMANCE.md`: `tstep` against the harness nodes
  (tests `tendermint`), `release_unpacked` against `Params::release_attributed` (test `release_rule`, width 802,
  n = 4 and 7), `zint`/`z_of` against `z_from_shared` (tests `keybits_z`, `keybits_session`).
- **Second audit's wording items for this paper, applied:** the rule is presented as sufficient for the exposure
  argument (abstract, contribution (ii), §3.2 last paragraph, §3.3 first paragraph), with attainment (search) and
  availability (k ≤ n − f) kept apart from the proved upper bound; "still honest" where the count needs it (§3.3
  "What sealed means", the limits of Theorem 12); Lemma 3 cites `history_agrees`; `losing_layers_sealed` is worded as a
  count of seats; a layer is "for a dealer that is honest", a slot is distinguished from a block (§3.4); "no enabled
  consensus step is refused" (§4.3, Theorem 12); the seed terms "nothing here bounds them" in place of "small only
  if ρ is close to uniform"; the conclusion no longer says the assumption is that of the standard KEM; the quantum
  paragraph says "advantages" and "expect", not equality of games throughout.
- **Bibliography.** `cometbft2026state` now names the file path per branch and the five branches. I fetched
  `state.go` of `main`, `v0.38.x`, `v0.37.x`, `v0.34.x` (`consensus/`) and `v1.x` (`internal/consensus/`) on
  22 December and checked only this: the first four contain the unlock code (`LockedBlock = nil` in `addVote` and
  `enterPrecommit`), `v1.x` does not and its `defaultDoPrevote` quotes lines 22 to 33. No other reference changed.
  `arlynx2026keygen` carries the companion's current title.
- Abstract: 150 words. PDF: 19 pages.

### Pending before deposit (Revision 4; superseded by the one list under Revision 5)

1. **Own-name builds.** `Release_E2E`, `Consensus_Models`, `Consensus_Coupling` (with `Round_Key`'s new theorem) and
   `Consensus_Release_A` (with `Round_Layer`) have been built only under lane-private session names. The whole
   `ROOT` (fifteen sessions) built green under private names on the tree of 22 Dec 04:48 (`report-isa-mpc-sync.md`
   §7). Build under the real names from the tree that goes in the archive.
2. **No cold reader for what is new here.** Audit-4 and its second reading predate: the integer-z chain
   (`Shared_Z` from `z_of` on, `Coupled_Shared_Z` last section, `Composed_Shared_Z` as rewritten),
   `Release_Decoder`, all of `consensus_models/`, `Round_Layer`, `losing_layer_below_threshold`, `Dealt_Rows`.
3. **Defect: rule (b) and the two other consensus models have no end-to-end theorem for the code's key.** The
   oracle-free chain is instantiated at `tstep` and rule (a) only. To fix by moving the proof, not the text:
   instantiate `mpc_int_z` with `cstep` and `astep` (the consensus premise is `cbu_release_after_decision`,
   `a1u_release_after_decision`), and write the rule (b) locale over `mpc_release` keys with (ŝ, r) at degree 2f.
   Until then §4.6 stands as written.
4. **Seed expansion in the composed statement.** `uz_seeded` is proved in `mpc_shared_z`; `tendermint_core_int_z`
   stops at `keys0c` (ideal randomness). One instantiation closes it. The paper says "not instantiated".
5. **Restrictions of Theorem 10 that are the companion paper's to close** (`report-isa-mpc-sync.md` gap 2, audit-4
   P1-3): passive first phase (`core_active_secure` is not composed with consensus); all sessions before consensus;
   the `Full_State` view has no dealt polynomials, per-dealer inbox or pair seeds, and has dealt masks where the code
   has pair streams; x uniform nonzero by assumption (`Row_Select` not wired in); `Dealt_Rows` not joined to the
   session; packed sessions are not an instance.
6. **Per-round layer: the hybrid to the consensus statement is open** (a lane is working on it). `Round_Layer`
   (session `Consensus_Release_A`) and `Round_Key` (session `Consensus_Coupling`) are in different sessions; the
   identification of the game's limit with `losing_layer_below_threshold` is by inspection. `Round_Pad.thy`'s
   closing text is out of date. The inner shares of a layer are those of another threshold scheme whose own release
   statement has a different shape (audit-4 P1-9). The code fixes that the layer statement relies on are
   `eb32b79`, `ed7b89f` (pads and stand-in seeds erased at decision).
7. **Release function: what is assumed.** `rd_exact`, `rd_complete` (Berlekamp–Massey), "zero syndromes iff
   codeword" in `row_decode`, `KeyValid` as a predicate parameter, `sharing::interpolate` taken as the Lagrange
   interpolant. `tendermint_key_released` is for the ideal key table and has no lemma that exhibits a reachable
   state meeting its hypothesis. The packed release (soundness proved, availability not provable for the code as
   it is: `report-isa-mpc-sync.md` gap 3, finding 1) is paper 2's and is not mentioned in this paper.
8. **Conformance, as cited.** Last run at `89dae4d` with uncommitted edits of the crate owners in the tree
   (`CONFORMANCE.md` footnote). The harness bound to `tstep` is `pqtr-tske`'s `bft::Node`. Since then `pqtr-bft`
   (`73aeb4b`, one harness, Algorithm 1 rule by rule, CometBFT's lock rules on request) has landed and is not bound
   to any model. Not in the paper and to recheck: difference D1 (the certificate check refused 2f+1 valid votes
   plus one foreign vote; the `pqtr-bft` commit message says a certificate now passes over votes that do not belong);
   the third evidence item of §3.1 and its two narrowings describe the `pqtr-tske` harness and were not rechecked
   against `pqtr-bft`. `export_code` of `astep`, `wtstep`, `cstep` passes; no test runs them against code.
9. **CometBFT.** The model is a reading of `state.go` (theory header lists it rule by rule). Pin commits for the
   five branches in the reference. `v1.x` is covered by argument only.
10. **Attribution of the layering** to `hvanz/consensus-proofs` (`AsyncToByzantine`) is taken from the consensus
    lane's report and the header of `Tendermint_Alg1.thy`; I did not read that development (READ-LANE; old item 10).
11. **The six rounds as a run of the line-by-line model** are not built; the paper says so.
12. **Cross-paper consistency.** Paper 2's text still describes a derived z (its line 201 on 22 Dec). This paper's
    sentences about r in the session come from the code and `report-isa-mpc-sync.md`, not from paper 2's text.
13. **Code comment.** `release.rs` states the cruder bound 2^-143.8 for z; the paper states the proved 2^-148
    (`z_eps_34`; the exact value 2^-148.57 was computed outside Isabelle and is not in the paper).
14. **Quantum paragraph (§5.1)** is an expectation about a restatement, not a result.
15. Carried over unchanged from the list below: 6 to 12 and 14 to 16 (search limit, layer measurements, reviews,
    reading owed, Aptos commit, novelty sentence, honest-proposer variant, subtitle, DOI) and 1 to 4 (archive).

## Editorial pass (22 December 2026, after Revision 3c)

ember's instruction: process narration comes out of the paper; the paper states results (machine-checked in
Isabelle/CryptHOL, or proved or argued on paper), real limits, and nothing about who checked what or when. Every
item removed from `main.tex` is listed here. Where this section and an older section disagree about what the paper
says, this section is current. The PDF has 15 pages before and after.

### Pending before deposit (Editorial pass; superseded by the one list under Revision 5)

Process items that the paper no longer mentions. Each is to be finished or consciously waived before the deposit.

1. **Rebuild `Consensus_Coupling` under its own name with `Round_Key`** (old item 3). The two layer theories
   (`Round_Key.thy`, `Round_Pad.thy`, 322 + 287 = 609 lines) were built without error under private session names
   only, from files identical to the local ones. `Round_Pad` is listed in paper 3's session.
2. **Cold reader for the statements newer than every review** (old item 16). *Closed for the statements, 22 Dec:*
   `CR/lanes/L4-crypthol-games/audit/audit-4.md` §3–§5 read them with no finding above P2 and found the paper
   accurate on what it cites; its wording items P2-1 (the `six_w_cannot_lose` instance), P2-2 (dealer still
   honest) and P2-3 (erasure not used by the checked statements) are applied. What they were: `tm_exposed_binding_cannot_lose`
   (Proposition 2), Theorem 8 (`tendermint_locked_vote_sealed_once_decided_otherwise`), Corollary 9 with the changed
   termination hypothesis of `rom_red_lossless`, and the four layer statements of §3.4. The paper used to say so in
   the abstract, §3.4, §4.5 and §6; it now calls them machine-checked and says nothing else.
3. **Commit the two sessions as built** (old item 17) and assemble the companion archive (old item 2): theories
   with `ROOT`, the Tendermint and AptosBFT scripts with outputs, the Rust harness, the review reports after a pass
   for machine names and local paths. The reproducibility paragraph describes this archive and is unchanged.
4. **Session sizes and build record, for the archive README and not the paper**: Release 11 theories, 4,629 lines
   (game, Shamir, key distribution, oracle steps); Coupling 6 theories, 2,799 lines (Tendermint model, rules,
   end-to-end bound; it also holds the dispute theory of paper 2). Last own-name build of both with paper 2's
   key-generation sessions: 2 min 5 s and 51 s elapsed, six threads, shared server, Isabelle2026 with the AFP.
5. **Pseudocode-to-model refinement is a paper argument** (old item 6), and so is the claim that the 60 events are
   a run of the pseudocode. The paper says "argued on paper" and "checked on paper". The cross-check that did the
   reading (lines 1–67 rule by rule, ten invariant clauses against the pseudocode, the f = 1 run through lines
   11–67 with timers, receipt and round-robin proposers) is no longer described in the text; its report goes in the
   archive. The CometBFT transfer is still only a reading; the paper now says it "is not established".
6. **Search limit.** The seven-round search for f = 2 did not finish in 600 seconds. Table 2 shows what was
   searched; the sentence is out.
7. **Layer measurements** (old item 9): not repeated; timings were single runs and are not reported (sentence
   removed). The inner share measured is the 2,794-byte share of the other scheme (still in the caption).
8. **Three internal reviews** (the old §4.5): release theorem, six theories, rebuilt, no error, two limits and
   eight smaller points of which seven addressed; the statements of §4.2–4.4 with the code and an earlier draft,
   "no term hides an advantage", remaining finding the missing composition with key generation; the Tendermint
   model against the pseudocode and CometBFT, which found the false "ever" in a draft of Proposition 1. All by AI
   agents within the project; none external. The reports go in the archive.
9. **"Produced in a few days"; no outside review** (the old §6 "Review" paragraph). Out of the paper; the
   disclosure paragraph still says the preprint has had no external peer review.
10. **Reading owed** (old item 13): the Ivy and TLA+ Tendermint developments (summaries only); the hvanz proofs
    beyond the README (its README says AI tools generated the proofs and that the TLA+ part clones
    `circlefin/formal-tendermint`: decide whether the citation should say so and pin a commit); the ASIACRYPT 2025
    text of Boneh et al.; Lie–Marsh, ABC++, Orcaella, Lewis-Pye–Roughgarden and Fast Tendermint were read by the
    related-work lane only. The sentences "We have read only its abstract" (Ladon), "We have not read those
    developments beyond their summaries" and "we have not compared the two models line by line" are out of the
    paper.
11. **Aptos snapshot** (old item 12): the paper now says "As of 21 December 2026". Pin a commit in the reference.
12. **Novelty sentence** (old item 11) still wants a reader of the Tendermint and encrypted-mempool literature.
13. **The `e2e/` results** (items 18–20 of the Revision 3 list), after audit-4:
    - *Composition with key generation: now cited.* §1, §4.2 and §6 state `composed_is_ideal` and the two
      `core_tendermint_sealed_*` theorems at the strength audit-4 P1-3 gives: two phases in order, a passive
      key-generation phase, rule (a), at most f corruptions in total, a fixed decapsulation function, no
      random-oracle step. **`Release_E2E` has not been built under its own name**, nor together with `MPC_Active`
      and `Consensus_Coupling`; do that before the deposit.
    - *z = G(r) without a random oracle: not cited*, on the coordinator's instruction: the code and the proof do not
      agree on how r is generated (audit-4 P1-1, P1-2), and the uncommitted `pqtr-mpc` tree is changing how z is
      made. The paper describes the committed code, z = H(ek, ŝ). (That change is committed since: `f98527c`,
      22 Dec. The committed code is now z = `z_from_shared(r)`; the paper text has not followed.)
    - *Availability: not cited.* Audit-4 P1-4: it is determinacy of the decoder's output under a state condition
      with no reachable witness. "This paper proves nothing about when a decided slot's key becomes available"
      stays true.
14. **The honest-proposer variant.** The second critique's Appendix B (`papers/critiques/glm.md`) is an independent
    event-driven simulation of Algorithm 1 in which, at f = 1, all six proposals of Table 1 come from honest
    proposers (table rounds placed at rounds 0, 1, 3, 5, 8, 11). I ran it; its assertions pass. The paper used to
    say the execution "needs the corrupt validators' prevotes and at least two corrupt proposals"; it now says only
    that it uses the corrupt prevotes. To state the stronger fact, put the script in the archive, test larger f,
    and add one sentence to §3.1.
15. **Subtitle.** "a machine-checked reduction to ML-KEM" while the KEM is abstract in the theorems (second
    critique, item 1). The abstract, contribution (iv) and §4.4 say so. ember to decide whether the subtitle
    changes; papers 2 and 3 cite this title.
16. **DOI line** once the deposit exists (old item 15).

### Text moved out of the paper, verbatim

- Abstract: "The latest of them have had no independent reader."
- §3.1 Evidence: "The seven-round search for $f=2$ did not finish in 600 seconds." and the fourth item, "An
  internal cross-check stepped the $f = 1$ run by hand through lines 11--67 of the algorithm, including timer
  scheduling, receipt of each proposal and round-robin proposers with honest-led rounds inserted. This check is a
  reading and not a proof."
- §3.4 Cost: "That variant is arithmetic and is not built. Timings were single runs and are not reported."
- §3.4 What is proved: "The two theories were built without error under private session names. One of them has
  since been added to the coupling session, and that session has not been rebuilt under its own name with it."
- §3.4 Limits: "Writing the statements also found something in the code that the earlier argument had not
  considered." (the finding itself, the published tags, stays.)
- §4 head: "The statements of this section are in two Isabelle sessions built on CryptHOL (Table 5). Every
  statement cited in this section by a name in typewriter is proved in full in those sessions." and Table 5
  (sessions, theories, lines; item 4 above has the numbers).
- §4.1: "An internal audit of these theories ranked it as the first of two findings that limit the theorem's
  meaning ... The second was ideal key generation".
- §4.3: "An internal cross-check went through lines 1--67 rule by rule on that basis and checked the ten clauses of
  the invariant against the pseudocode directly. It found nothing narrower than the algorithm." and "The strict
  guards are necessary conditions too." (the second was also wrong: see the critiques below.)
- §4.5 "Trust in the development", whole subsection. Its first two sentences (small instances with an insecure toy
  KEM show the locale assumptions are satisfiable) are now in the first caveat after Theorem 7. The rest:
  "Three internal reviews by cold readers have examined the statements. The first read the six theories behind
  Theorem 4 before reading any report, and rebuilt them. It found no error in the release theorem. It raised the
  two limits named in Section 4.1 and eight smaller points, of which seven were then addressed and the eighth is
  the scope of the game listed in Section 6. The second read the statements of Sections 4.2 to 4.4, the code they
  describe and an earlier version of this paper. It found that the theorems mean what their names say and that no
  term on the right-hand side of Theorem 7 hides an advantage. Its corrections to the text are applied, and its
  remaining finding for this paper is the missing composition with a key-generation protocol. The third compared
  the Tendermint model with the pseudocode and with CometBFT. It found the model no narrower than the pseudocode,
  found that a draft of this paper stated Proposition 1 with "ever", which is false, and found that the model does
  not cover CometBFT's lock rule. All three are reflected above. The reviews were carried out by AI agents within
  the project, and none is an external review.
  Three statements are newer than every review: the theorem behind Proposition 2, Theorem 8, and Corollary 9 with
  the changed termination hypothesis it depends on. No cold reader has examined them. They are checked by the
  prover, and we compared the wording here with the theory text.
  The sessions were built with Isabelle2026 and the Archive of Formal Proofs. The last build covered both sessions
  as described here, under their own names, together with the key-generation sessions of the companion paper, and
  completed without error. It took 2 minutes 5 seconds for the release session and 51 seconds for the coupling
  session, elapsed, with six threads on a shared server. The statements about the per-round layer (Section 3.4)
  are in two further theories of 609 lines, which are not counted in Table 5. One is now listed in the coupling
  session, and the other in the session of the companion paper on committed key schedules. Both were built without
  error under private session names, from files identical to the released ones. The coupling session has not been
  rebuilt under its own name since the theory was added. No cold reader has examined these statements either."
- §5: "We have read only its abstract." (Ladon); "We have not read those developments beyond their summaries.";
  "and we have not compared the two models line by line"; "We have not modelled or tested any of this." (now "None
  of this is modelled or tested.")
- §5.1, cut as a repetition of Table 7 (content, not process): "What each covers that the other does not. Theirs
  covers quantum adversaries with state kept across cuts, concrete lifetime bounds, multi-user hybrids under
  adaptive corruption, and integrity. Ours covers thresholds and the exact quorum condition, the consensus protocol
  under adversarial scheduling with adaptive corruption, secrecy, and an execution that shows the binding is
  necessary, with machine-checked statements. Censorship is explicit in their game. In ours it is included, because
  the adversary may delay any message forever and no liveness is assumed. Neither paper proves liveness for
  release. They state completeness separately under explicit bounds on inclusion and finalization delays."
- §6 Model and pseudocode: "An internal reading suggests that both the conclusions and the six-round execution
  transfer to it by a separate argument. That reading is unchecked."
- §6 Review: "The code and proofs were produced in a few days. Apart from the internal reviews described, nothing
  here has been reviewed by anyone outside the project, and the newest statements have had no reviewer at all."

### The two outside critiques (`papers/critiques/carbon.md`, `glm.md`)

Both read an earlier revision; several of their points (the Boneh et al. sentences in the abstract, Proposition 2
not a theorem, rule (b) not lifted, the non-termination terms) were already closed by Revisions 3b and 3c.

Applied, each after checking it:

| Point | Check | Change |
|---|---|---|
| carbon 1.1: E(β) and equation (1) are wrong as defined ("never decided"; adaptive double count) | by argument: under rule (b) all 2f+1 honest validators can release with nothing decided, and 2f can release while honest when f of them are corrupted afterwards | §2: E(β) counts validators that release and stay honest, in an execution that decides something conflicting; "stays sealed for bindings that lose". §3.2 follows. |
| carbon 1.2: the Alpenglow notarization row is wrong at 80% | read the v1.2 white paper, Table 6 (fast-finalization certificate: NotarVote, 80%), Definition 16 and Lemma 23 | row now "no at k = 60%; yes at k = 80%", reason cites the fast-finalization lemma; still "argued" |
| carbon 1.3: the rule (b) theorem admits the challenge only after a conflicting decision | `Coupled_Release.thy`: "The challenge is allowed only for a slot such that a conflicting slot has been decided" | said in the abstract, §4.3 "Two forms", after Theorem 8 and in §6 "Rule (b)" |
| carbon 1.4 (parts): field of the layer polynomial unstated; "32.5 per seat" mislabelled; factor 13 not derivable from Table 3; single-round cost framing; no per-share check for §2's shares | `roundkey.rs` (`LIMBS = 13`), `params.rs` (`Q_BITS = 20`), `pqtr-roundkey.md` (bare precommit 3,357 B), `bft.rs` (`verify_share` on the fast path) | §3.4: pad is 13 elements of a 20-bit prime field; label "per seat past 2f+1"; new row "Bare precommit 3,357"; one sentence on layers in every locked round plus a release when the fast path fails; one sentence that a wrong sealed share in a 2f+1 certificate forces the slow path unless shares verify one by one |
| carbon 1.5(2): M multiplies every term, the abstract read otherwise | Theorem 7 | abstract and contribution (iv): "the number of slots times the sum of ..." |
| carbon §3: Ladon described from its abstract | paperbin text: a TEE combines the partial results; public key 5.66 KB, ciphertext 5.97 KB | one sentence replaces "We have read only its abstract" |
| carbon §3 and glm §3: missing lattice threshold KEMs, Shutter, batched threshold encryption, slashing proposals | bib entries marked VERIFIED in `CR/refs-notes.md`; the lattice sentence is paper 2's | `lapiha2025lattice`, `boudgoust2026indcca` (related work, threshold ML-KEM); `dziembowski2024shutter` (introduction, related work); `agarwal2025batched`, `agarwal2026btx` (related work); `luhn2022removing`, `wu2026slashable` (§6 Collusion) |
| glm 1 (part): contribution (iv) says "ML-KEM key generation" for an abstract KEM | Theorem 7's first caveat | (iv) reworded as the abstract; the subtitle is left for ember (pending 15) |
| glm 2: the conflict relation and the two example predicates | reading | §2: an outcome is the value of one fixed function X of the block; no block realizes two outcomes |
| glm 3: "needs ... at least two corrupt proposals" is false | ran the referee's simulation (pending 14) | §1 and §3.1 no longer claim it |
| glm 5: "The strict guards are necessary conditions too" is false | `Tendermint_Model.thy` header, lines 16–19 | replaced by what the strict mode requires |
| glm 6: Proposition 1's sketch contradicts the wrong sentence | reading | "For r' = r this is impossible, because round r has 2f+1 prevotes for v" |
| glm 9: "Four rounds expose 2f" has no general-f row in Table 2 | Table 2 | the sentence now names the rows |
| glm 10: "stock FIPS 203 key pairs" with a derived z | §4.4 | §2: "key pairs in the FIPS 203 format" |
| glm 11: "commits to A"; TrX is not deployed | reading | "precommits"; the sentence names the four systems and no longer says "deployed" |
| glm §5 and carbon §5: §4.5 and the paragraph of §5.1 that repeats Table 7 | | removed (above) |

Rejected or left, one line each:

- carbon 1.2(2), "k ≥ 60%" and "k ≥ 2/3" violate condition 4: the rows give the secrecy condition; condition 4 and §3.2 already say the threshold must equal the quorum for the honest validators to open. Not changed.
- carbon 1.2(3), binding to "slot" omits the block: a finalization vote follows the voter's notarization of one block; the row is an argued sketch and says so. Not changed.
- carbon 1.4(4) Guruswami–Sudan arithmetic: not needed; the plain statement (2f+1 points, degree 2f, no redundancy) is in.
- carbon 1.5(1), (3): already fixed before this pass (footnote only; companion title in the bib).
- carbon §3, ABC versus ABC++: the paper attributes to ABC++ the remark that the unsampled ratifier is one all-to-all round, which is what the critique itself quotes from ABC++. No error.
- carbon §3: Brzuska–Klooß–Woo, Quantum Cadence, Choudhuri et al., BEAT-MEV, Boneh–Laufer–Tas: not read by me; not added.
- carbon §4.1, multi-challenge hybrid, and §4.2 / glm §4, a concrete bound on the key-recovery terms through trial decryption: new claims, not editorial. Left as limits (one challenge; key recovery unbounded).
- carbon §5: cut the opened-squares step. It is the interface to paper 2 and is machine-checked. Kept.
- carbon §5 and glm §5: move the per-round layer out, cut Table 7 and "Toward a quantum statement". Kept; ember has set no page limit. I cut only the paragraph that repeated Table 7. **ember to decide** whether §5.1 stays at this length.
- glm 7, 8: closed by Revision 3b.
- glm 12 (the archive does not exist): pending 3; the paragraph is ember's wording and unchanged.
- glm 13 (hvanz citation): pending 10.
- glm §3: Herold's design note, the FairyRing architecture page, Choudhuri et al. 2017, AIP-144's rejection of height keys: not checked by me; not added.
- glm §5 "vocabulary" and "how a sender learns which slots have keys": not addressed.

## Revision 3 (22 December 2026: the paper is split; this is paper 1)

**Read this section first. It supersedes every older row that it contradicts.** Paper 1 now keeps the timing and binding
rule, the six-round execution, the per-round key layer, the Isabelle coupling and the end-to-end chain. The dealer-free
key-generation protocol, packing, the adaptive key-generation proofs, the dispute model and all key-generation
measurements moved to paper 2 (`PQTR/papers/threshold-mlkem/`, another lane). The older sections below headed
"Section 5", "Section 6", "Measurements" and "Packed protocol" describe text that is no longer in this paper; they are
kept for paper 2's lane. 14 pages.

New section and table numbers: §3.1 six rounds (Tables 1, 2), §3.2 binding (Propositions 1, 2), §3.3 the rule,
§3.4 per-round key layer (Lemma 3, Table 3), §3.5 other protocols (Table 4), §3.6 earlier statements, §4 proofs
(Table 5 sessions, Table 6 chain; Theorems 4 release, 5 Tendermint, 6 counterexample, 7 end-to-end for rule (a),
8 end-to-end for rule (b), Corollary 9 termination), §5 related work
(§5.1 comparison, Table 7), §6 limits, §7 conclusion.

Inputs: `CR/lanes/L4-crypthol-games/audit/tendermint-crosscheck.md` (P0 0, P1 1, P2 5), `audit-3.md` §6 (build),
`PQTR/docs/reports/pqtr-roundkey.md`, `related-work-draft.tex` at `87cb9fb`, `CR/isabelle/coupling/Round_Key.thy` and
`Round_Pad.thy`, `report-isa-adaptive-2.md` (§0 only; paper 2 material).

### Corrections applied

"Revision 3b" below supersedes three rows of this table: Proposition 2 is now an Isabelle theorem, rule (b) is lifted
to the random oracle, and the build cited in §4.5 is the later one.

| Source | Change |
|---|---|
| crosscheck P1-1 | Proposition 1 now says "every value decided so far at that height is v" (state-local, as `tm_locking`). The text gives the f = 1 run that refutes "ever" (crosscheck §6 P1-1, four steps). New Proposition 2: once the adversary holds 2f+1 shares of (h, r, v), every decision is v in that and every later state; proof is the crosscheck's count (2f+1−c honest lockers, at most f−c further corruptions). The paper says Proposition 2 is **argued** on top of the machine-checked theorem and is not an Isabelle theorem. Rule condition 2 and the rule (b) locale description are reworded state-locally. "The value can no longer lose" now cites Proposition 2. |
| crosscheck P2-1 | §4.3: guards are modelled "as necessary conditions"; the step from pseudocode to model "is argued and not mechanized", with the reason (no negative guard), the hand cross-check, and citations of the 2026 mechanized development (`hvanz2026consensus`) and of the Fast Tendermint failure (`ranchalpedrosa2026revisiting`). Abstract, introduction and §6 say the same. |
| crosscheck P2-2 | §3.3: one sentence that CometBFT's lock rule differs (unlock on a later polka for nil or another block), new reference `cometbft2026state`; §6 "Model and pseudocode" says the transfer to CometBFT is an unchecked reading. I confirmed the unlock code myself in the saved `state-v0.38.x.go` (lines 1482–1493, 1538–1552, 2251–2267). |
| crosscheck P2-3 | §4.3 after Theorem 6: the strict guards are necessary conditions; that the 60 events are a run of the pseudocode is the hand check. |
| crosscheck P2-5 | Related work "Models of Tendermint" cites `hvanz2026consensus`; says its reported false statements concern termination. |
| crosscheck §3 | §3.1 "Evidence" lists four checks and says the hand check "is a reading and not a proof". The Rust run with honest proposers in rounds 0, 1, 2, 4 is cited; the open question now says the execution needs the corrupt prevotes and at least two corrupt proposals. P2-4 (harness narrower at lines 36, 49, 55) is one clause. |
| audit-3 §6 | §4.5: the single-revision build of the three sessions completed without error (7:38 release, 2:17 coupling, 1:30 adaptive; total 13:34, six threads). The paper gives the two times for its own sessions. The old "queued and not completed" sentence is gone. Old pending item 2 is closed. |
| audit-3 (Revision 2) | All kept where the text survived the split: P2-4 (ρ a public draw; distinguishing terms absorb the distance) in §4.2; P2-3 (abstract KEM, toy instances) in the caveats; P2-7 in the abstract. P1-1 (erasure Δ) and P2-6 (row 6 of the chain) left with the text that moved to paper 2. |
| rule (b) ROM lift | Not closed: `Coupled_ROM.thy` is unchanged since 20:11 on 21 Dec and has no rule (b) statement. §4.4 says: consensus side proved; coupled game proved for a fixed decapsulation function ("sealed once decided otherwise", `release_on_locked_vote_mlkem`); the random-oracle step not written for rule (b). Table 6 caption says steps 1–3 hold for rule (b) and 4–5 do not. |

### Claims new in this revision, and their evidence

| Claim | Evidence |
|---|---|
| ePrint 2025/279: the revision of 9 September 2025 is the latest; neither version mentions rounds in §7.1 | RAN by me 22 Dec: fetched the ePrint page, "History: 2025-09-09: last of 2 revisions; 2025-02-18: received". READ-ME §7.1.1–7.1.2 of the September text (the Commit Inclusion Condition, "block hash", the confidentiality proof paragraph, the latency paragraph naming Tendermint). READ-LANE (related-work lane) for the comparison of the two versions. **The ASIACRYPT 2025 proceedings text was not read.** |
| The header hash has no round field | READ-LANE: related-work lane read `tendermint-rs 0.40.4 src/block/header.rs` (reference note lists the hashed fields). Closes old pending item 9. |
| Rust run at n = 7: honest proposers in rounds 0, 1, 2, 4; corrupt in 3 and 5 | `pqtr-roundkey.md` §5 "About the six-round script" (RAN there); crosscheck §3 "Independent confirmation". Code `PQTR/crates/pqtr-tske/src/tests_roundkey.rs` `six_rounds` at `f268eb5`. Not re-run by me. |
| Hand check of the f = 1 run through lines 11–67 | crosscheck §3 (READ-LANE) |
| "Ever" counter-run, f = 1 | crosscheck §6 P1-1; I re-derived each step against the guards |
| Per-round layer: construction (seeds in a Merkle tree, pad grants, degree-2f polynomial through the first 2f+1 pads, corrections, 8-byte tags, sealing key from P(0), associated data, signature covers the layer, erasure at decision) | `pqtr-roundkey.md` §2 (READ-ME the report, not the code) |
| Lemma 3 (honest precommits of one round agree) and its proof | Paper proof is elementary (ARGUED). Isabelle `honest_precommits_agree`, `history_agrees` in `Round_Key.thy`: **written, not checked by a build** (see pending 3) |
| Layer tests: 2 shares where 5 are needed; per-height seed opens; fast path with no release message; 12 random schedules; 23 of 23 mutations killed | `pqtr-roundkey.md` §0 items 2–4, §5, §6 (RAN there). Not re-run by me: the `pqtr-tske` tree had uncommitted edits by another lane when I looked. |
| Table 3 bytes; 3.3 MB and 66.5 MB of grants; crossover near n = 155; factor 13 at n = 2000 | `pqtr-roundkey.md` §7 table (RAN there); crossover and factor are INFERRED there from the measured sizes (44,242 / 3,357 = 13.2). The inner share is the 2,794 B share of the `pqtr-tske` scheme; the table caption says so. |
| Layer limits: early opening; false pads not attributable; private channel assumed; erasure in memory only; static test adversary | `pqtr-roundkey.md` §0 item 8, §5 last paragraph, §9 items 1–6 |
| Three Isabelle statements about the layer exist, unbuilt; the hash-to-uniform step, tags and hybrid are not written | READ-ME `Round_Key.thy` (`round_key_rule_b`, `losing_layers_sealed`, `height_seed_exposes_losing_layer`), `Round_Pad.thy` (`pad_sharing_hides_secret` and its closing text). Build state: pending 3. |
| CometBFT unlock rule | crosscheck P2-2; READ-ME the three `state.go` copies' unlock sites |
| hvanz/consensus-proofs: TLAPS and Lean 4, agreement and termination, refinement chain, corrections concern termination | READ-ME its README (first 40 lines); READ-LANE crosscheck §5 for the refinement chain and the list of repairs |
| Related work on Lie–Marsh, ABC++, Orcaella, Lewis-Pye–Roughgarden, Fast Tendermint, and §5.1 | Pasted from `related-work-draft.tex` (READ-LANE; that file's header lists what was read). My edits: citations of Proposition 2 where the draft cited Proposition 1 for a later-state claim; the Boneh et al. paragraph now uses "by the count in the proof of Proposition 2"; the ABC++ sampled-committee sentence is shortened; "Models of Tendermint" merged with the Ivy/TLA+ sentences and hvanz. |
| Ladon: threshold KEM for key management in confidential computing | READ-ME the abstract in paperbin (old row said nobody had read it) |
| SHAKE256 input lengths 33 and 1,120 bytes in ML-KEM-768 | READ-ME FIPS 203 eqs. (4.3), (4.4) and the decapsulation line `K̄ ← J(z‖c)` (32 + 1,088). Closes that part of old pending item 11. |
| Session sizes; layer theories | Superseded by Revision 3b (4,629 and 2,799 lines). The layer theories are now 322 + 287 lines; the paper says "about 600". |

Unchanged claims (six rounds, Tables 1, 2, 4, Theorems 4–7 and their caveats, Xiang et al., TrX, Aptos, FairyRing) keep
their rows in the sections below.

### Pending before Zenodo (superseded by the one list under Revision 5)

1. **Companion references are set; the companions' references to this paper are stale.** See "Revision 3a" below.
2. **Companion archive does not exist.** The two sessions are committed in the workshop repository; `Round_Key.thy` and
   `Round_Pad.thy` are untracked there; the scripts are in lane directories; the review reports contain machine names
   and local paths and need a pass.
3. **Rebuild `Consensus_Coupling` under its own name with `Round_Key`.** Both layer theories now build clean under
   lane-private session names and are in `ROOT` (Revision 3c). The paper says the coupling session "has not been
   rebuilt under its own name" with the added theory; change that sentence in §3.4 and §4.5 when it has, and recount
   Table 5 (the session would then have 7 theories and 3,121 lines).
4. *Closed (Revision 3b).* Rule (b) is lifted to the random oracle.
5. *Closed (Revision 3b).* Proposition 2 is an Isabelle theorem.
6. **Pseudocode-to-model refinement is by hand** (crosscheck P2-1), and so is the claim that the 60 events are a run of
   the pseudocode (P2-3). The CometBFT transfer is an unchecked reading (P2-2).
7. *Closed (Revision 3c).* ember's decision: the point about Boneh et al. is one footnote for implementers, and
   nobody is contacted before the deposit.
8. **No composed statement with key generation** (audit-3 P1-3). Key-recovery terms are unbounded. No
   ML-KEM-768-shaped instance of the oracle and Tendermint locales. All stated. (The non-termination terms are closed,
   Revision 3b.)
9. **Per-round layer figures were not repeated by me**, and its inner share in the measurement is not the ML-KEM share.
   The layer is not wired to the key generation of paper 2.
10. **Table 4 rows outside Tendermint are unchecked arguments**, for static corruption. MonadBFT is left out.
11. **Novelty sentence in §3.6** needs a reader who knows the Tendermint and encrypted-mempool literature.
12. **Aptos statements are a snapshot** of 21 December 2026; consider pinning a commit hash.
13. **Not read by me**: the Ivy and TLA+ Tendermint developments (summaries only); Lie–Marsh, ABC++, Orcaella,
    Lewis-Pye–Roughgarden and Fast Tendermint (read by the related-work lane); the hvanz proofs beyond the README.
15. **DOI line** under the affiliation once the deposit exists. The disclosure paragraph names Claude, Gemini and
    Codex since `3d2c0af`; kept as it is.
16. **No cold reader for the Revision 3b statements, or for the per-round layer's theories**: `tm_exposed_binding_cannot_lose` (is the hypothesis on S the
    paper's "holds 2f+1 shares"?), `release_on_locked_vote_rom` and its Tendermint instance, and the changed
    hypothesis of `rom_red_lossless`. The paper says so in §4.5, §6 and the abstract.
17. **The two sessions are uncommitted in their current form.** `threshold_mlkem/` and `coupling/` differ from
    `273000b4d` by the proof lane's additions. The paper's Table 5 has the new counts and names no revision. The
    companion archive (item 2) must take the theories as built on 22 Dec at 01:15, or a later build.
18. *Closed in Isabelle, paper text not yet changed (22 Dec, lane `isa-noroacle`, `CR/lanes/L4-crypthol-games/report-isa-noroacle.md` §1).* The end-to-end bound without a random oracle, for z = G(r) with r a second shared vector: `tendermint_sealed_while_undecided_seeded`, `tendermint_sealed_once_decided_otherwise_seeded` (session `Release_E2E`, `e2e/Coupled_Shared_Z.thy`). Right-hand side M·(IND-CCA of seeded uniform-z key generation + 2 seed terms + 2 PRG terms for G); no key-recovery or non-termination term, no finite-ek restriction. Applies to the paper once the code derives z this way; r is modelled as further square-root bits.
19. *Closed in Isabelle, paper text not yet changed (same report §2).* Item 8's "no composed statement with key generation": `core_tendermint_sealed_while_undecided`, `core_tendermint_sealed_once_decided_otherwise` (`e2e/Composed_Keygen.thy`) compose the adaptive core session (erasure, `Full_State` view, aborts) with the Tendermint model; restrictions listed in the report §2.5 (passive before the opening, all sessions open before consensus starts, total corruptions at most f). With z = G(r): `core_tendermint_shared_z_*`, whose only instance publishes one unrelated bit per coordinate of r (report §2.4).
20. *Closed in Isabelle, paper text not yet changed (same report §3).* §8 "No theorem says that a decided slot's key becomes available": conditional robustness `released_key_available`, `tendermint_key_available` (`e2e/Availability.thy`). Conditional on the consensus state; no termination claim; the decoder is specified, not computed. `Release_E2E` is built under lane-private names only and has no cold reader.

### Revision 3c (per-round layer built; Boneh et al. reduced to a footnote)

**Per-round layer.** Input: `CR/lanes/L4-crypthol-games/report-isa-consA3.md` §4 and "Build". Checked by me on
22 Dec: I read the statements in `CR/isabelle/coupling/Round_Key.thy` (322 lines) and `CR/isabelle/Round_Pad.thy`
(287 lines); read the build log lines `A3F_A.Round_Pad 100%`, `Finished A3F_A`, `A3F_Coupling.Round_Key 100%`,
`Finished A3F_Coupling` (01:23:23); and compared the checksums of both files on the build machine with the local
tree: identical. `ROOT` lists `Round_Key` in `Consensus_Coupling` and `Round_Pad` in `Consensus_Release_A` (paper 3's
session). Neither session was rebuilt under its own name by that lane, and the last own-name build of
`Consensus_Coupling` (Revision 3b) predates the `ROOT` change.

| Paper (§3.4 "What is proved", §4.5, §6 "Rule (b)") | Theory statement (READ-ME) |
|---|---|
| Lemma 3 carries `honest_precommits_agree`; "also for precommits sent while honest by a validator that was corrupted later" | `honest_precommits_agree`: reachable `st`, `i, j ∉ corr st`, both have a non-nil precommit of round r, so the values are equal. `history_agrees`: the same over the history `snd x` of precommits sent while honest. |
| "an instance of the rule (b) locale … a round seed is modelled as a share toward every layer of its round" | `round_key_rule_b`: `release_on_locked_vote hinit (hstep f) f (λx. corr (fst x)) rk_decided rk_conflict rk_shared rk_lvoted`. `rk_shared x = {(j, (i, r, v)). seed_out x j r ∧ (i, r, v) ∈ snd x}` does not mention the value j voted for. |
| "the seeds that are out are exactly the locked votes" | `seed_exposure_is_locked_vote`: `rk_shared x = rk_lvoted x` for reachable x |
| "once w is decided, at most 2f seats' shares of any honest layer for another value can be computed" | `losing_layers_sealed`: second conclusion, `card {j. j < 3*f+1 ∧ (j ∈ corr (fst x) ∨ seed_out x j r)} ≤ 2*f`, for a layer `(i, r, v) ∈ snd x` with `v ≠ w` |
| "with the pads of fewer than t seats known and the others uniform, the value at zero is uniform and independent of the corrections" | `pad_sharing_hides_secret` in locale `round_pad` (any finite field, `t ≤ n`): `K ⊆ {..<n}`, `card K < t`; the pair (corrections, secret) equals the corrections paired with an independent uniform value |
| Not done: random-oracle step for pads, adaptively growing known set, hybrid to the release game | report §4 "Not proved"; closing text of `Round_Pad.thy` |
| The tags: a hash of every seat's share under a salt public once the layer is sent; not modelled | report §4 "Found in the code"; closing text of `Round_Pad.thy`. I did not read `roundkey.rs` for this; `pqtr-roundkey.md` §2 says the tags "are keyed by a hash of i's own seed", and the seed is in the vote. |
| Abstract and contribution (iii): "its security is proved only in part" | the rows above |

`height_seed_exposes_losing_layer` (the per-height-seed counterexample in the model) is built too and is not cited in
the paper; the Rust test of the same fact is.

**Boneh et al. (ePrint 2025/279).** At ember's direction the point is no longer a result of the paper. Removed: the
two sentences in the abstract, the sentence in contribution (i), and the long paragraph of §3.6 with the Commit
Inclusion Condition, the reading of both versions and "the condition fails". Added: one footnote at condition 3 of
§3.3, worded for implementers (a block-hash context is not enough in Tendermint because a re-proposed block keeps its
hash; the context must include the round; their construction is unaffected; their text allows "any other necessary
data"). §3.6 keeps a short paragraph on what their paper contributes (contexts, release with the commit vote, the
pooling argument, the layered compiler). Evidence for the footnote is unchanged: the header-hash row and the §7.1.2
quote in the table above ("Claims new in this revision"). The six-round execution stays in the abstract as our own
result. `related-work-draft.tex` still holds the long paragraph; it is not input by `main.tex`.

The length item is dropped from the pending list: ember set no page limit. The PDF has 15 pages.

### Revision 3b (four proof items closed; paper updated)

Input: `CR/lanes/L4-crypthol-games/report-isa-small.md` (lane `isa-small`). It appended a note here saying the paper
text was not yet changed; this section replaces that note. **What I checked myself:** I read each statement below in
the theory files on 22 Dec, read the `Finished` lines of the lane's build log (`Finished Threshold_MLKEM_Release`,
`Finished Consensus_Coupling`, `Finished MPC_Adaptive`, `Finished MPC_Active`, 01:15:56), and compared checksums of
`Coupled_ROM.thy`, `Tendermint_Model.thy`, `Consensus_Coupling.thy`, `ROM_Release.thy` and `Random_Function.thy` on the
build machine with the local tree: identical. I did not rebuild.

| Paper | Theory statement (READ-ME) |
|---|---|
| Proposition 2, restated: S a set of 2f+1 validators, each corrupted, or having precommitted (r, v), or having decided v, in some state; every decision in that or any later state is v | `tm_exposed_binding_cannot_lose` (`Tendermint_Model.thy`): `S ⊆ {..<n}`, `2*f+1 ≤ card S`, the three-way disjunction per member with "decided v" in any round, `later st st'` (reflexive), `dec (ps st' q) = Some (r', w)` gives `w = v`. The paper's proof sketch follows the Isabelle proof (stability by `later_mono`; decided case by `tm_agreement`; otherwise `honest_part` and `tm_locking`). |
| "a form of it for any protocol with the state-local locking property" | `exposed_binding_cannot_lose` in locale `release_on_locked_vote` (`Consensus_Coupling.thy`): `2*f < card (exposed st s)`, `later st st'`, `s' ∈ decided st' i` give `¬ conflict s s'`. Also cited in §4.3. |
| "The hypothesis is met in a reachable state: … three shares of (round 5, w)" | `six_w_cannot_lose`, with `S = {0, 1, 3}`, `r = 5`, from `six_round5` (parties 0 and 1 precommitted True in round 5) and party 3 corrupted |
| The sentence "not itself a theorem of the Isabelle development" | removed. Table 4's Tendermint row was already "checked". |
| Theorem 8 (rule (b) in the random-oracle model) | `tendermint_locked_vote_sealed_once_decided_otherwise` in locale `tendermint_locked_vote_rom` (`Coupled_ROM.thy`): `rom_release` at n = 3f+1 and degree `2*f`; slots `(nat × 'v) list`; decided = `{(r, v). dec = Some (r, v)}`; conflict = values differ; shared = lvoted = the precommits. Bound `length slot_list * rom_bound …`, the same `rom_bound` as rule (a). The paper says "readable once the party has precommitted v in round r or is corrupted": that is this instance (no release after a decision in another round). |
| "no sealed-while-undecided form, and none is true" | the theory text of the section "Rule (b) and a BFT consensus" says so, with the f+1 honest precommits reason; the paper repeats the reason |
| "The list of bindings that have keys is fixed before the game" | `slot_list` is a locale parameter; report §2 "Limits" |
| "assumes nothing beyond the release game at degree 2f and the rule (b) locale" | `release_on_locked_vote_rom = rom_release … + release_on_locked_vote …` with no `assumes`; the sublocale proof discharges `coupled_rom_stable` from `locked_vote_exposure(2)` |
| Corollary 9 (termination) | `tendermint_sealed_lossless` (both forms of rule (a)) and `tendermint_locked_vote_sealed_lossless`, with `rom_bound0` = `rom_bound` without the two `1 − weight_spmf` terms (`ROM_Release.thy`). Hypotheses: `plossless_gpv (ℐ_full ⊕ ℐ_full) (𝒜 sqs)`, `lossless_spmf (encaps ek)` on `set_spmf keys`, `lossless_spmf kem_key_gen`. Paper wording: "terminates with probability one whenever its protocol queries receive protocol answers and its hash queries receive hash values", "encapsulation terminates on honestly generated keys", "the session-key distribution is lossless". |
| "rests on … ends with probability one" | `prot_red_lossless` |
| Key-recovery terms remain unbounded | `rom_bound0` keeps both `kz.kr_adv` terms |
| Table 5 counts: 4,629 lines in 11 theories; 2,799 in 6 | RAN `wc -l` on 22 Dec 01:19 over the theories of the two sessions as listed in `ROOT` (the same files the build checked). The earlier 4,569 / 2,438 were at `273000b4d`. |
| Table 6 caption and row 4 | caption now: steps 1–5 compose into Theorem 7 (rule (a)) and Theorem 8 (rule (b), bindings, degree 2f, second form only); row 4's cost names Corollary 9 |
| §4.5 build sentence: 2 min 5 s and 51 s elapsed, six threads | build log lines quoted in the report §5 and read by me. The earlier build (7:38, 2:17) is no longer cited. |
| §4.5: "Three statements are newer than every review … No cold reader has examined them" | report §0 last paragraph |
| Abstract, introduction, §6 "Rule (b)" and "Review" | reworded to match: the bound holds for both rules for a terminating adversary; rule (b) keys are named by round and value; nothing holds before a decision; the newest statements are unreviewed |

Not taken into the paper: the report's item 1 (`Core_Active`, paper 2), and `tm_exposed_precommits_cannot_lose`
(the same statement with the set written out).

### Revision 3a (companion papers exist)

Paper 2 is "Stock ML-KEM Keys Without a Dealer" (`PQTR/papers/threshold-mlkem/main.tex`, `7c907c0`); paper 3 is
"Threshold Release Without a Ceremony" (`PQTR/papers/silent-release/main.tex`, `7689fc5`). `arlynx2026keygen` now
carries paper 2's title and subtitle; new entry `arlynx2026ceremony` for paper 3.

What paper 1 attributes to paper 2, checked against its text (READ-ME abstract, §1–§3, §5 "Blame by replay", §7.1
"Unpacked", §8 "What is proved" with its theorem table, first paragraph of §11):

| Paper 1 says | Paper 2 |
|---|---|
| dealer-free protocol, stock FIPS 203 key pairs | abstract; §3 "What stock means" (passes the input checks; not the standard's KeyGen; no seed form) |
| each bit from the opened square of a shared uniform nonzero value | §3 "Bits", Lemma `square_and_bit` |
| blame by replay | §5; Theorem "dispute rules" (the dispute theory is in the coupling session, as Table 5's caption says) |
| functionality: public ρ, exact centred-binomial secret, Shamir sharing, opened squares in the view | table rows 1–3 (`mpc_pool_exact`, `mpc_release_secure`); sharing degree is f there, d in our game |
| perfect simulation under adaptive corruption with erasures, with stated limits | rows 4–6. **Wording changed in §4.2**: it is "a model of its core session", "including aborted attempts and blinded check values", and "no finished proof against parties that deviate" (row 10: the instance failed its build). |
| not composed with the consensus model or the oracle step | §8.5 "What the statements do not add up to" says the same |
| built together at one revision | §8.5 last paragraph (13.5 minutes) |
| degree f; two prototypes aiming at 2f | §2 "Goals", §11. Cited in §6 "Rule (b)". |

Paper 3 is cited twice. Related work, new paragraph "Release without a shared key": per-member committed key
schedules, one share per member, release is a seed, linear ciphertexts, sender-chosen threshold and committee, and its
members release only after their own decision (READ-ME its abstract, §1, and the lines that cite this paper: 141,
165–170, 836, 1126–1130). §3.4 "Cost": wrapping under a per-round ML-KEM key from a committed schedule would remove the
pad grants at 1,120 B per recipient per vote, 112 kB per vote at n = 100. That figure is INFERRED in
`pqtr-roundkey.md` §0 item 6 and §8 from the wire contract; the paper says "arithmetic and is not built". Paper 1 has
no other mention of construction A or of sender-chosen release.

**For the other two lanes (I did not edit their files):**
- Paper 2's `arlynx2026when` entry has this paper's old subtitle ("... vote timing, a machine-checked reduction to
  ML-KEM, and dealer-free key generation"). It is now "Post-quantum release on consensus outcomes: vote timing,
  binding, and a machine-checked reduction to ML-KEM".
- Paper 2 §1 says this paper "gives a short account of the protocol"; it now gives one paragraph (§2) and no account
  of rounds. Paper 2 §8 says "Three sessions are described in the companion paper" (two are; the third is mentioned)
  and "The companion paper states this theorem with five limits" (the adaptive theorem and its limits are no longer
  in paper 1). "Row 3 is the companion paper's first theorem" is still right (Theorem 4, the first theorem
  environment). Its sentence that paper 1 proves the derived-z step in the random-oracle model is right
  (`derived_z_cca`).
- Paper 3's uses of this paper (rule (a); precommits in different rounds; "the conditions of the companion paper")
  all hold against the current text.

## Revision 2 (after `a6daaa5`)

Inputs: `CR/lanes/L4-crypthol-games/audit/audit-3.md` (cold audit of the ROM, key-generation and adaptive statements and of
the paper at `a6daaa5`: P0 0, P1 3, P2 10) and `PQTR/docs/reports/pqtr-mpc-pk.md` (packed protocol built and measured).
Table numbers below are the revised paper's: 1 six rounds, 2 search, 3 protocols, 4 sessions, 5 chain, 6 unpacked traffic,
7 packed traffic. The audit calls the chain table "Table 2".

### Audit corrections made

| Audit item | Change in the paper |
|---|---|
| P1-2, line 121 | Contribution (ii) now says "exact given every square that the key-generation protocol opens" and lists what else is opened and not covered (blinded check values, coins, a discarded batch). |
| P1-1, lines 655–659 | §4.5 now says the per-party rule "erase on seeing finality, then post" does **not** give the theorem's hypothesis, and states a synchrony bound Δ as an explicit assumption: once the first honest party observes the check round final, every honest party observes it and erases within Δ; nobody posts a share of t̂ until Δ after its own observation. Says the bound is assumed, adds Δ per session, and is not implemented. The test is described as checking the lockstep driver, and the code's adversary as static. |
| P2-6, chain table row 6 | Row now lists: all honest parties erased before any t̂ share is visible; passive before the opening; pre-opening corruption yields shares of x only; no abort or retry; x uniform nonzero by assumption; all sessions open before any release. Caption says step 6 is not joined to the consensus game or the oracle. |
| P2-4, lines 501–503 | Now "when both its hash G and its PRF are replaced": ρ from a separate public distribution per slot; the distinguishing terms absorb the distance between the beacon-derived ρ and FIPS 203's; small only if that ρ is near uniform; beacon bootstrap biasable by withholding and unmodelled. |
| P2-7, line 66 | Abstract: "proves the consensus side of both rules ... composes one of them, release after decision, ... into one bound". §3.5's novelty sentence now says "machine-checked consensus statements for both rules". |
| P2-3 | Abstract: "a KEM with the shape of uniform-z ML-KEM key generation ... its ML-KEM algorithms are abstract functions". §4.4 first caveat: the ML-KEM-768 shape is instantiated only for the §4.2 statements; no instance of the random-oracle or Tendermint locales at that shape exists; existing instances are one-bit toys. |
| P2-8, lines 690–694 | Trust paragraph rewritten: two internal audits, what the second found, which two of its three P1s are corrected here and that the third (no composed statement) stands; both audits by AI agents within the project. The single-revision build is described as queued by the second audit and not completed. |
| P2-5 | §4.5 limitations: "five ways" now, adding that all sessions finish and open before the release game starts (pools interleaved with releases are not covered). |
| P1-3 | Already disclosed; no new text beyond the table caption and the trust paragraph. |
| P2-1, P2-2 | No change (audit: accurate as written). |

Also added to §4.5: one sentence that theories for aborts, an active adversary under a hypothesis on the checks, more
pre-opening state and row selection are being written, are unaudited, and that the paper claims nothing from them
(`CR/isabelle/mpc_active/`, audit-3 §5). No report from that lane existed when I finished.

Not changed although the audit mentions it: `Coupled_ROM.thy` stale scope text (P2-9) and the lemma name in P2-10 are
theory edits for the Isabelle lane, not paper edits.

### Packed protocol (new §5.6, §6.3, Table 7, abstract, intro (iii), §8 "Measurement")

Every packed figure is from `PQTR/docs/reports/pqtr-mpc-pk.md` (tagged RAN there). **I did not re-run any of them**: the
`crates/pqtr-mpc` tree had uncommitted edits (`packed.rs`, `protocol.rs`, `tests_packed.rs`) both times I looked, so a run of
mine would not have been at a commit. The report itself still had unfilled placeholders (mutation table, commit list, a
3,840-key column) when I read it. The paper says the figures "come from the packed protocol's own measurement report",
"were not independently repeated", and that "the code was still changing".

| Claim | Evidence (sections of `pqtr-mpc-pk.md`) |
|---|---|
| Widths (12, 8) at n = 100 and (192, 128) at n = 2000; 22 rounds against 7 | §0 item 1, §1.1 |
| Degree-2f rule; forged unpacked check on packed rows 20/20 at w ≥ 2, 0/20 at w = 1 | `pqtr-mpc-improve.md` §5.1; packing study §1 |
| Three-level compressed square check through level kings; re-randomisation; one storage check; committed opening with fingerprint and chain fallback; no padding slots | §1.1, §1.2, §1.3 items 1–5 |
| Release by Guruswami–Sudan list decoding with the key check as selector; needs (m − f)² > m·D_s; 95 of 100 and 1,891 of 2,000 | §0 item 2, §5.4 (the two thresholds are INFERRED there from the inequality; tested at n = 16) |
| Two defects in the unpacked protocol found by the packed tests (late-delivered committed message; attribution with few honest votes, hence "named only when 2f votes agree") | §3.3 items 1–2 |
| Two defects in the packed protocol (privacy 0 after exclusions; refresh destroying keys) | §3.3 items 3–4 |
| Nothing proved; Theorem 8 does not cover the packed session; mutation runs not reported | §7 item 1; §2.3 last line; the ⟨MUTTABLE⟩ placeholder |
| Table 7 rows | §0 table, §5.1, §5.2, §5.3 (192- and 1,536-key columns). The n = 16 row's "other posts" is my subtraction. |
| Bodies 3.9 kB measured against 3.7 kB modelled at n = 100, 96 keys; packing does not pay at n = 16 | §5.1, §5.2 |
| Per-session transport: 33.5 / 22.5 kB (n = 100) and 717 / 20 kB (n = 2000) sent; 2.25 MB and 39.9 MB of signed roots downloaded | §6 table |
| Storage triples 195 of 456 B per key at n = 2000, 1,536 keys, against 10 in the model; largest sender 13.7 kB per key | §5.3 |
| 215 s / 6.7 GB and 378 s / 11.7 GB, about 1.7 cores; release 14–29 ms and 3.6 s with f wrong votes; dispute 33.2 kB per validator per key | §5.3, §5.4, §5.1 |
| 66 tests; crate about 10,000 lines | §0 item 5 and `grep -c '#[test]'` (66) / `wc -l` (9,995) on the working tree at 22:35, which was dirty |

Unpacked figures (Table 6) are unchanged and still mine, at `7718848`. The working-tree `docs/MPC_BENCH.md` now shows the
same unpacked numbers (30,686 / 21,399 / 67,405 / 26,784), so the stale-doc note in "Measurements" below is resolved once
that file is committed.

## Title, style, build

- Title is new ("When May a Validator Release Its Share?"); the working title became the subtitle's first clause. Open to change.
- Style follows the dark-coordination preprint v0.3.0: two-column letter, newtx fonts, pdfTeX + hyperref, same title block
  and affiliation line, limits in the abstract, a "Reproducibility and disclosure" paragraph. 15 pages after revision 2.
- References are numbered in order of first citation, as in that preprint. `abbrvunsrt.bst` is the standard `abbrv.bst`
  with its `SORT` line removed.
- Build: `latexmk -pdf main.tex` in this directory (TeX Live 2022, pdfTeX).

## Section 1–2 (introduction, setting)

| Claim | Evidence |
|---|---|
| Four-validator opening example: one corrupt validator, six rounds, all four shares, nothing slashable, two honest validators later precommit the winner | f = 1 case of `CR/lanes/L19-timing-bribery/scripts/tendermint_six_rounds.py` (RAN by L19; READ-ME the script). Groups G0, G1 precommit w in round 5; G2 does not. |
| Deployed quorum-release systems use pairings (tlock, FairyRing, TrX) | READ-LANE `CR/lanes/L16-landscape/report.md` §4, §11, §19 |
| drand documentation: no widespread quantum-resistant threshold IBE | READ-LANE L16 §19 quotes the timelock doc ("Currently, no widespread quantum-resistant schemes exist for threshold identity-based encryption"), accessed 2026-12-20. I did not re-fetch the page. |
| Three motivating uses (sealed bids, fallback, last-round MPC messages) | `CR/OUTLINE.md` "Applications". Stated as motivation; "None of these is built here." |
| Share size 1,152 B; z = H(ek, ŝ); secret is 768 coefficients mod 3329 | READ-ME `PQTR/crates/pqtr-mpc/src/release.rs` (`derive_z`, `parse_share`); `PQTR/docs/MPC_BENCH.md`. **Stale since `f98527c` (22 Dec):** `derive_z` is deleted. The code has `release::z_from_shared(r)` with r 34 shared field elements per key (z = Σ r_i q^i mod 2^256, no hash), a share is `Params::share_len()` = 768 + 34 elements = 1,203 B, and a release needs 2f + 1 agreeing votes (`Params::release_quorum`; `PQTR/docs/reports/pqtr-mpc-improve.md` §11.1, §12.1). |
| Exposure condition f + E < k; k ≤ 2f+1 for honest-only opening | L19 report notation paragraph (ARGUED; elementary) |
| ML-KEM-768 SHAKE256 input lengths 33 and 1,120 bytes (used in §4.4) | MEMORY of FIPS 203 (PRF input 32+1; J input 32+1088). The chain lane also had it from memory. **Check against the FIPS 203 text.** |

## Section 3 (timing and binding)

| Claim | Evidence |
|---|---|
| Tendermint guards, line numbers 22–33, 36–43, 49 | READ-LANE L12 §1.3 and L19 §1 (both read arXiv 1807.04938 Alg. 1); modelled in `CR/isabelle/coupling/Tendermint_Model.thy`. I did not re-read the arXiv paper. |
| Table 1 (six rounds) | READ-ME `tendermint_six_rounds.py` lines 77–82 and the guard assertions; RAN by L19 (`.out`: "n=100 f=33: decided=w; honest that precommitted u: 67 of 67; ... max honest u-precommits in one round: 33") |
| Table 2 (search and replay) | `CR/lanes/L19-timing-bribery/report.md` §1 table (RAN `tendermint_search.py`: f=1 at 4/6/8 rounds: 2/3/3 exposed, 1 per round; f=2 at 5 rounds: 4, 2 per round; f=2 7 rounds did not finish in 600 s). Replay rows f = 33 and 666 from the `.out`. The "1,333 of 1,333" entry is 2f+1 at f = 666 from the script's assertion `len(exposed) == 2f+1`; I did not re-read that line of the `.out`. |
| Four rounds expose 2f (the first execution) | `CR/lanes/L12-full-quorum/report.md` §1.3 (RAN `tendermint_exposure.py`) |
| 60-event f = 1 execution checked in Isabelle under strict timeouts | PROVED `six_some`, `round_free_binding_exposes_all`, `round_free_binding_not_locking` (`Tendermint_Model.thy`); `CR/lanes/L4-crypthol-games/report-isa-coupling.md` §2.5 |
| Evidence rule "two outcomes at one height" would slash honest validators; height-only keys have a milder problem | L12 §1.3 consequences (ARGUED) |
| Open: network-only adversary | L19 §1 "What does not follow", §7 |
| Proposition 1 (locking) and proof sketch | PROVED `tm_locking` for every f; the four-step sketch is `report-isa-coupling.md` §2.3 |
| Count over currently honest validators | `report-isa-coupling.md` §2.3 "Why the count is over currently honest parties" |
| E(h, r, v) ≤ f attained; safe at exactly k = 2f+1 | L19 §1 (search column), §2 table row 2 (ARGUED + RAN) |
| The five-condition rule | L19 §2.1 (ARGUED, generalising Xiang et al. Def. 4 / Alg. 2) |
| CometBFT vote extension of h+1; REJECT discards the precommit | READ-LANE L12 §1.3 (ABCI++ spec). Not re-read. |
| "Sealed" under rule (b) opens before any decision | `report-isa-coupling.md` §2.3 "What rule (b) does not give"; `PQTR/docs/reports/pqtr-roundkey.md` §0 item 8 |
| Second key layer: built, 7-validator harness, six rounds leave 2 shares, per-height seed opens; 3.3 MB per validator per 1,024 rounds at n = 100; no proof | `PQTR/docs/reports/pqtr-roundkey.md` §0 items 2, 3, 6, 10 (RAN there). BBNRS §6 as the source of the two-layer idea: READ-LANE same report §4. |
| Table 3 rows, Tendermint | checked/replayed as above; prevote row: L19 §2 ("RAN search, prevote sets") |
| Table 3 rows, AptosBFT | L19 §2 rows 5–7 (`aptosbft_exposure.py` RAN for the round-free row and for "attains f"; the rest ARGUED from `safety_rules_2chain.rs` as read by L19) |
| Table 3 rows, HotStuff-2, Alpenglow | L19 §2 (ARGUED from ePrint 2023/397 and the Alpenglow v1.2 white paper as read by L19). The paper says these "should be read as conjectures". MonadBFT and Cadence rows of L19 are left out of the table. |
| Xiang et al.: Alg. 2, Thm 1, Def. 4, "or can be easily adapted", the Ferveo remark | READ-ME arXiv 2407.12172v3 (fetched from arXiv for this draft): Def. 4 p. 6, examples paragraph, §4, Thm 1, §7 related work; ref. [17] is Ferveo |
| Ferveo puts shares in the vote | READ-ME paperbin Ferveo text, protocol box ("Vj includes all Di,j in its vote for block B") |
| BBNRS §7.1: Commit Inclusion Condition, "applies to Tendermint", block hash as context | READ-ME mirror 2025/279 (first version) §7.1.1–7.1.2 |
| BBNRS revision of September 2025 says nothing about rounds | READ-LANE `pqtr-roundkey.md` §4 (it read §7.1 of the revision from a web archive capture). **I did not read the revision.** ASIACRYPT 2025 status is also from that report. |
| A re-proposed Tendermint block keeps its hash | MEMORY of the CometBFT header (no round field). **Worth one line of confirmation from the CometBFT spec.** |
| TrX: optimistic release with the final vote, cites Xiang et al., one context per block | READ-ME mirror 2025/2032 (lines on fast-path decryption, context per block) |
| AIP-144 requires no combining across rounds; title "Encrypted Mempool" | READ-LANE L19 §2 notes (quote); title from a web search for this draft |
| Aptos deployed: share broadcast after ordering; mainnet secrecy 1/2, reconstruction 2/3 | READ-LANE L19 §0 item 3, §3 (`secret_share_manager.rs`, mainnet JSON fetched 2026-12-21) |
| FairyRing: per-height shares in vote extensions | READ-LANE L16 §4 and the L2 report. Timing not analysed. |
| Novelty sentence ("to our knowledge ...") | Limited to what the lanes and I read. Xiang et al. name the error class without an execution; BBNRS do not discuss rounds. **A reader of the Tendermint literature should check this sentence.** |

## Section 4 (machine-checked security)

Theories: `CR/isabelle/threshold_mlkem/` (11 theories, 4,569 lines), `CR/isabelle/coupling/` (6, 2,438), `CR/isabelle/mpc_adaptive/` (5, 2,213). Line counts by `wc -l` on 21 Dec at about 20:30. Reports: `CR/lanes/L4-crypthol-games/report-tmlkem.md`, `report-tmlkem-2.md`, `report-isa-wire.md`, `report-isa-coupling.md`, `report-isa-chain.md`, `report-isa-adaptive.md`; audit `CR/lanes/L4-crypthol-games/audit/audit.md`.

| Claim | Evidence |
|---|---|
| Release game queries and the budget of d openings | `audit.md` §2 table; `report-tmlkem.md` §4 |
| Theorem 2: Adv_rel = M · Adv_cca(R(A)), no assumption on the KEM | PROVED `release_exact`, `gf3329_release_secure`; audit §0, §3 ("the proof gives equality") |
| Why guessing and not a hybrid; reduction never holds the guessed secret; lazy sampling exact; adaptive corruption free | `report-tmlkem.md` §0 item 1, §4; `report-tmlkem-2.md` §1–2; audit §3 |
| Shamir privacy from root counting; field constructed; 3329 prime in the kernel | PROVED `shamir_shares_uniform`; `report-tmlkem-2.md` §3–4; `report-tmlkem.md` §1 |
| Audit: budget is the first of two limiting findings; ideal key generation the second | audit §7 P1-1, P1-2 |
| Lemma 3 and the i.i.d. extension; 6,144 bits, 1,536 CBD_2 coefficients | PROVED `square_and_bit`, `squares_and_bits`, `mpc_keygen_exact`, `mlkem768_secret_and_error_exact`; audit §4 |
| Theorem 4 (pool exact; release theorem with all squares in the view) | PROVED `mpc_pool_exact`, `mpc_release_secure`; `report-isa-wire.md` §6 |
| mk abstract; ρ a public independent draw; seeded step with two explicit distinguishers | `report-isa-wire.md` §6 scope list, §7 6a (PROVED `seeded_keygen_step`) |
| Abstract consensus locales, agreement over decisions taken while honest, rule (a) and (b) exposure theorems | PROVED `undecided_sealed`, `conflicting_decision_seals`, `locked_vote_exposure`; `report-isa-coupling.md` §2.1–2.3 |
| Tendermint model: events, guards modelled, abstractions, two timeout modes | `report-isa-coupling.md` §2.4 |
| Theorem 5 | PROVED `tm_agreement`, `tm_locking`; ten-clause invariant per the report |
| Model is an instance of both locales for every f | PROVED `tm_release_after_decision`, `tm_release_on_locked_vote` (names from the report; the first two I grepped, these two I did not) |
| Theorem 6 (counterexample, f = 1) | PROVED `round_free_binding_exposes_all`; READ-ME its statement in the theory |
| Coupled game equals release game; two forms; rule (b) only "once decided otherwise" with d = 2f | PROVED `prot_game_is_release_game`, `sealed_while_undecided`, `sealed_once_decided_otherwise` (both locales); `report-isa-coupling.md` §2.6 |
| Derived-z method (averaging over a random function; three new facts) | `report-isa-chain.md` §2 |
| Theorem 7 and the shape of the bound | PROVED `tendermint_sealed_while_undecided`, `tendermint_sealed_once_decided_otherwise`; READ-ME the definition of `rom_bound` in `ROM_Release.thy` (IND-CCA term + 2 distinguishing terms + 2 × (key-recovery + non-termination)) |
| Caveats: abstract KEM; key recovery unbounded and includes key collisions across slots; ν = 0 only at release level; H independent by modelling; terms measured with ideal randomness; finite ek type; rule (b) not lifted | `report-isa-chain.md` §5 items 2–7 |
| SHAKE256 tag and lengths 13 + 1,184 + 1,152 | READ-ME `release.rs` `derive_z`; lengths as in `report-isa-chain.md` §5.4. **Stale since `f98527c`:** there is no `derive_z` and no SHAKE256 call in the making of z any more (`release::z_from_shared`); these lengths describe the code before that commit. |
| Theorem 8 (adaptive, perfect simulation, core session) | PROVED `real_is_ideal`, `core_real_is_ideal`, `adaptive_keygen_secure`; `report-isa-adaptive.md` §0, §3 |
| Not composed with the consensus model or the oracle | `report-isa-adaptive.md` §3 (it composes with `release_game` / `leak_game`). ARGUED from that; no statement in the theories says otherwise. |
| Ordering condition on erasure and the failing schedule | `report-isa-adaptive.md` §1 (E1) |
| Implementation now erases in that order | RAN/READ-ME: PQTR commit `f06459b`, test `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible` (I read the test and `Party::erase`; I did not run the test) |
| Four gaps of the adaptive model | `report-isa-adaptive.md` §0 "What this does not yet cover", §5 |
| Dispute theorems and the relay defect found by stating the hypothesis | PROVED `honest_never_blamed`, `pair_has_corrupt`, `failed_check_names_someone`, `stale_view_blames_honest` (`coupling/Dispute.thy`; the names of the model of the present rules). Not in this paper any more: the key-generation paper's |
| Instances with an insecure toy KEM | `report-isa-wire.md` §3; `report-isa-chain.md` (`toy_rr`, `toy_tm`); `report-isa-adaptive.md` (`toy_core`) |
| Audit: no error in the release theorem; two limits and eight smaller points, seven addressed | audit §7 (P0 none; P1-1, P1-2; P2-1…P2-8); `report-isa-wire.md` §9 (P2-1…7 closed, P2-8 unchanged) |
| No independent reader for §4.2–4.5 statements beyond the squares lemma | `report-isa-wire.md` §0 last bullet; `report-isa-chain.md` §0; the audit predates them |
| Last two additions built under temporary session names | `report-isa-chain.md` §0; `report-isa-adaptive.md` §6 |
| Build times 48, 17, 10 s; Tendermint theory about one minute of CPU | `report-isa-chain.md` §0 (48 s, 17 s), `report-isa-adaptive.md` §6 (10 s, on top of a 29 s base copy), `report-isa-coupling.md` §1 (66 s cumulated for `Tendermint_Model`) |

Per ember's standing note (no axiom rituals), the paper says once that the cited statements are proved in full and does not narrate oracle checks.

## Section 5 (key generation)

Code: `PQTR/crates/pqtr-mpc`. Reports: `PQTR/docs/reports/pqtr-mpc-fix.md`, `pqtr-mpc-improve.md`; audit `CR/lanes/L21-tmlkem-audit/audit.md`; prior-art reading `CR/lanes/L9-mlkem-dkg/report.md`; packing study `CR/lanes/packing-study/report.md`.

| Claim | Evidence |
|---|---|
| Square-root bit trick and its origin; Rotaru et al. (BGV, dishonest majority); Bootland et al. (robust honest majority) | READ-LANE L9 §1.1 (read 2019/1300 in full; 2025/699 §§1–2.3, 7.1.5, 9.6.14). Not re-read by me. |
| 6,144 squarings; everything else linear and local | L9 §0; `pqtr-mpc-fix.md` §1 |
| No earlier dealer-free exact FIPS 203 key generation found; nearest is 2026/2220 (trusted dealer) | READ-LANE L9 §1.2 (mirror scan of 2025 and 2026 first pages, crates, one journal paper). The paper states the scope of the search. |
| ek and dk formats, key checks pass, not an implementation of KeyGen, no seed form | L9 §3.1–3.2 (FIPS 203 read there) |
| Every generated key validated, encapsulated to and decapsulated with an independent implementation (libcrux) | `pqtr-mpc-fix.md` §4 item 2 (`assert_key_ok`) |
| ρ derived from a beacon value and the slot | READ-ME `beacon.rs` `derive_rho` |
| Session rounds: deal with Vandermonde extraction, pairwise seeds, basis of 2f+1, collector posts the sum, commit-reveal coin, three checks, open with Reed–Solomon decoding | `pqtr-mpc-fix.md` §1; `pqtr-mpc-improve.md` §3 |
| Extension field GF(3329^13); error 3329^-13 ≈ 2^-152 per check | READ-ME `ext.rs` header; PQTR commit `17b7f34`. The bound is ARGUED (`pqtr-mpc-fix.md` §3, there for degree 11). |
| Masks hide under a PRF assumption; a basis has ≥ f+1 honest members | `pqtr-mpc-improve.md` §3 (ARGUED) |
| No abort after t̂; aborts cannot choose the key; first version allowed a choice among f+1 | `pqtr-mpc-fix.md` §3 "Why aborting cannot bias the key" (ARGUED); audit P1-1 |
| Blame rules, disputed pairs, exclusion, bound (f+1)(f+2)+8 | `pqtr-mpc-fix.md` §1 item 6, §3, §5 item 3 |
| One reading predicate; Merkle roots signed with ML-DSA-65 | `pqtr-mpc-improve.md` §7, §9 |
| Release: RS decoding with f wrong votes, coefficient range check on s and e, derived z | READ-ME `release.rs` `validate_dk_against_ek`, `validate_short_s_and_e`; `MPC_BENCH.md`. **Since `f98527c`:** z is not derived from ŝ; `validate_dk_against_ek` checks everything but z, and the release gives a key only on 2f + 1 agreeing votes. |
| Degree f, coalition of f+1 opens silently, rule (b) needs 2f | `pqtr-mpc-fix.md` §5 item 4; L12 §0 item 4; L19 §5 last paragraph |
| First version: 7.9 kB at n = 2000, 8 B release; five breaks with passing tests; 6 P1, 8 P2 | L21 audit §0–1 (RAN there); `pqtr-mpc-fix.md` §3.1 |
| Break 4 numbers: n = 139 run, 34 honest attributed, key unchanged; 555 at n = 2000 by formula | L21 audit P0-4 (the n = 139 run is RAN; 555 is "RAN python, formula") |
| Relay defect and two more; non-canonical field elements; one-time signer state; unverified signatures caught by one test | `pqtr-mpc-improve.md` §7, §8 |
| Packing needs: degree ≤ 2f rule, forged square check 20/20 at w ≥ 2 and 0/20 at w = 1, re-randomisation, committed opening, release anchors | `pqtr-mpc-improve.md` §5.1 (RAN `packed_degree_attack.py`); packing study §1 |
| Packing cost model figures (3.5–5.3 kB at n = 100, w = 12; 0.2–0.3 kB at n = 2000, w = 192; votes 96 B and 6 B; batch ≈ 7,200 keys) | packing study §0 table (model, `proto/cost.py`). Labelled as a model in the paper. `pqtr-mpc-improve.md` §5.4 has a second, different model; the paper uses the study's. |

## Section 6 (evaluation)

| Claim | Evidence |
|---|---|
| Table 6 (traffic) | RAN by me: see "Measurements" below |
| Payload about 21.5 kB per key, flat in n; 2.2 elements per bit | `pqtr-mpc-improve.md` §3 table (21,475–21,562 in batches of 8); 1.5 + 0.67 is my arithmetic from n/(n−f) and (2f+1)/n |
| 37.7–38.6 kB before the pairwise masks | `pqtr-mpc-fix.md` §3.1 table |
| Authentication 10.3 kB (n = 16) and 44.8 kB (n = 100) per session; 6.7 kB roots, 167 paths; seeds 1.6 kB at n = 100 | `pqtr-mpc-improve.md` §9, §3 (run at commit `cf77693`, before the field change). The paper says so. |
| Dispute cost | RAN by me (below) |
| Release vote 4,593 B with signature | `pqtr-mpc-improve.md` §8 (INFERRED there from field lengths) |
| Simulation time 0.13–0.21 s per key at n = 100; "tens of minutes" for one key at n = 2000 | my run at `7718848` (below); the n = 2000 figure is 8,000 × that by the cubic growth stated in `pqtr-mpc-fix.md` §3.1 (17–28 min). Arithmetic only. |
| n = 2000 extrapolations: seeds 33 kB, paths about 1.2 MB per session | seeds: `pqtr-mpc-improve.md` §3. Paths: my arithmetic, (n + 2f + 1) ≈ 3,333 messages × (4 + 32·11) B. **Arithmetic only.** |
| Test count, fuzz test shape, regression, distribution and transcript tests | `tests.rs` (`grep -c '#[test]'`), `pqtr-mpc-fix.md` §2, `pqtr-mpc-improve.md` §2, §9 |
| 35 single mutations, 33 caught, 2 redundant; the C3-blind mutation was uncaught before | Counted from the mutation tables in `pqtr-mpc-fix.md` §2.3 (8) and `pqtr-mpc-improve.md` §2 (5 + 6), §7 (6), §8 (3), §9 (7). Some rows repeat across runs; the paper says so. |
| Proof effort: 9,220 lines, 22 theories; two steps were unproved on the way and then proved without changing a statement | `wc -l`; `report-tmlkem.md` §5 and its status note; `report-tmlkem-2.md` |

### Measurements

All byte figures in Table 6 and the dispute figures are from one run by me at PQTR commit `7718848` (pqtr-mpc last
changed in `f06459b`), with a clean `crates/pqtr-mpc` tree before and after the run, on an Apple M2 Max under other load:

```
cargo run --release -p pqtr-mpc --example mpc_bench
| n | f | keys | trials | B/party/key total | p2p | chain | ... | gen ms/key | release ms |
| 4 | 1 | 1 | 5 | 24674 | 14384 | 10289 | ... | 11.60 | 0.14 |
| 7 | 2 | 1 | 5 | 26928 | 17634 | 9294 | ... | 18.27 | 0.17 |
| 16 | 5 | 1 | 5 | 30686 | 22138 | 8548 | ... | 85.00 | 0.35 |
| 16 | 5 | 8 | 3 | 21399 | 18818 | 2581 | ... | 60.88 | 0.27 |
| 31 | 10 | 1 | 3 | 36367 | 28100 | 8267 | ... | 253.31 | 0.80 |
| 64 | 21 | 1 | 2 | 49640 | 41528 | 8112 | ... | 141.18 | 1.80 |
| 100 | 33 | 1 | 2 | 67405 | 59345 | 8060 | ... | 210.41 | 2.74 |
| 100 | 33 | 8 | 1 | 26784 | 24688 | 2096 | ... | 130.57 | 1.35 |
mpc_bench --cheat:          n=31:  attempts 2, excluded {1}, mean B/party total 129218
mpc_bench --cheat --n 100:  n=100: attempts 2, excluded {1}, mean B/party total 255455
```

- These differ from `PQTR/docs/MPC_BENCH.md` / `MPC_BENCH.txt` (commit `cf77693`: 32,326 / 22,844 / 68,086 / 27,071), because
  `17b7f34` widened the challenge field (17 B to 20 B per extension element) and `f06459b` stopped counting a party's messages
  to itself. **`MPC_BENCH.md` and `MPC_BENCH.txt` are stale and still say GF(3329^11).** I did not edit them; the lane that owns
  pqtr-mpc should.
- Per-key and per-session costs in §6.2 are derived by subtraction from the rows above: S = (single − batch)·8/7, P = single − S.
  n = 100: S = 46,424, P = 20,981. n = 16: S = 10,614, P = 20,072.
- A first run of mine at 20:41 compiled the working tree while the pqtr-mpc lane had uncommitted edits (its commit landed at
  20:49). I discarded those numbers (30,248 … 27,072) and they are not in the paper.
- Timing: 0.13–0.21 s per key at n = 100 with the new multi-threaded runner, wall clock, loaded machine. Reported only as context.
- Test count 33 and 6,444 lines are from `grep -c '#[test]'` and `wc -l` over `src/*.rs examples/*.rs` at the same commit.
  I did not run the test suite.

## Section 7 (related work)

| Claim | Evidence |
|---|---|
| Rabin–Thorpe: per-time ElGamal keys by Pedersen DKG, private key published at the time | READ-ME paperbin text, abstract and §1 lines only |
| tlock, McFly, Delorean prototype | READ-LANE `CR/OUTLINE.md` table, L16 §19, L2 report |
| Cadence: slot key at the deadline, threshold f+1, not outcome-conditional | READ-LANE L16 §9, L19 §2 last row |
| Slot keys open non-included ciphertexts; mempool systems do not | L16 §0.1, §11 |
| Ta et al.: trusted dealer, semi-honest, 217 rounds for ML-KEM-768 | READ-LANE L9 §1.2 |
| Ladon | Abstract-level only, via `CR/OUTLINE.md`. The paper says "We have read only its abstract." **I have not read even the abstract myself.** |
| Rotaru et al. correction (J. Cryptology 2026) not checked against our use | `CR/refs-notes.md` (the DOI is verified there); nobody read the correction |
| Chida et al., Goyal–Song as the source of the check technique; TurboPack, SuperPack, GPS22 for packing | `CR/refs-notes.md` (bibliographic data verified); technique attributions READ-LANE (packing study, carbon notes). Not re-read by me. |
| Damgård–Nielsen 2007 for Vandermonde extraction; Ishai–Ostrovsky–Zikas 2014 for identifiable abort; Damgård et al. ESORICS 2013 for the bit trick | MEMORY for the first two (bibliographic data and attribution); the third via L9 §1.1. **Check the first two.** |
| Tendermint fork accountability proved in Ivy (Galois, July 2021); agreement and accountability model-checked in TLA+ for n = 4..6 (Konnov, Milosevic, Widder, CPP 2021 lightning talk) | Found by web search for this draft; titles, authors, date and the one-paragraph summaries read from the two pages. **Developments not read.** |
| EasyCrypt ML-KEM (Almeida et al.), Kyber in Isabelle (Kreuzer) | `CR/refs.bib` entries (verified there); not read by me |

## Section 8 and disclosure

- Every item of "What is not established" restates a gap already cited above.
- "The code and proofs were produced in a few days": commit dates of PQTR (first commit 21 Dec 13:22) and the report dates (20–21 Dec).
- Disclosure paragraph names "Anthropic Claude, Google Gemini and collaborating AI agents". The first, broken version of the key generation and a design note came from a Gemini lane; everything else cited here from Claude lanes. **ember to set this wording**, including whether Codex should be named.

## Pending (superseded)

**Superseded by the list in "Revision 3" above.** Kept for paper 2's lane: items 4, 5 and 13 concern key generation.
Closed since: 2 (build), 9 (header hash), and the FIPS 203 lengths and Ladon in 11.

1. **Companion archive does not exist yet.** The paper says it contains the Rust workspace, 22 theories with the session
   file, the timing and packing scripts with outputs, and the audit reports. The theories are uncommitted in `CR/isabelle/`;
   the scripts are in lane directories; the reports contain machine names and local paths and need a pass before release.
2. **One build of all three Isabelle sessions under their real names at one revision.** Queued by the second audit on the
   build server (lane `isa-audit3`); at 22:40 on 21 Dec it was still waiting for a slot. The paper says it "had not
   completed when this version was written". When it is green, change that sentence in §4.7.
3. **Done: cold audit of `MLKEM_Keygen`, `KEM_Steps`, `Random_Function`, `ROM_Release`, `Coupled_ROM`, `mpc_adaptive/`** (audit-3).
   Its paper corrections are in (Revision 2). Still open from it: P1-3 (no composed theorem), P2-1 (ν terms over a typed
   interface), P2-3 (an ML-KEM-768-shaped instance of the ROM/Tendermint locales), P2-9 and P2-10 (theory text).
   The Δ rule of §4.5 is an assumption I wrote to satisfy P1-1; the auditor's alternative (erase on committing to the check
   values, if the dispute path can do without the seed afterwards) is not explored. **ember or the proof lane should
   confirm the Δ statement implies the hypothesis as worded.**
4. **`report-isa-adaptive-2.md` had not appeared** when this draft was finished (theories exist in `CR/isabelle/mpc_active/`,
   in progress, unaudited; the paper mentions them in one sentence and claims nothing from them). If the active-adversary, full-state,
   abort-retry and x = 0 gaps close, §4.5 (the "four ways" paragraph), Table 5 row 6, the abstract's "only observes" clause
   and §8 "End-to-end security" all change.
5. **Packing (PK) has landed and is in the paper from its report, unrepeated by me.** Before v0.1.0: re-run
   `mpc_bench --n 100 --packed --keys 96 --detail` (seconds) at a clean commit and compare with Table 7; fill in the
   mutation count and the 3,840-key row once the report has them; decide whether the abstract should carry the packed
   figures at all while that protocol has no proof and no cold audit. **The packed protocol has not been audited.**
6. **Rule (b) is not lifted to the random-oracle model**, and no single theorem composes key generation (Theorem 8) with the
   consensus model and the oracle (Theorem 7). Stated in the paper.
7. **Key-recovery and non-termination terms** are unbounded / not shown zero at protocol level. Stated in the paper.
8. **BBNRS revision.** I read only the first version. The sentence "found no statement about rounds in either" rests on
   another lane's reading of the September 2025 revision. Someone should read §7.1 of the current ePrint version (and the
   ASIACRYPT text if it differs) before this sentence is published. If ember can download the current 2025/279 PDF, I can
   check it in minutes. (blocks v0.1.0, in my view: it is a claim about named authors' text)
9. **Block hash has no round in CometBFT**: from memory. One line from the CometBFT data-structures spec would settle it.
10. **Aptos statements are a snapshot** (source and mainnet configuration as read on 21 Dec 2026 by another lane). Consider
    pinning a commit hash in the reference.
11. **Citations from memory or search, not read**: Damgård–Nielsen 2007, Ishai–Ostrovsky–Zikas 2014, the two Tendermint
    verification references, Ladon, the FIPS 203 SHAKE256 input lengths. The J. Cryptology correction to Rotaru et al. is unread.
12. **Novelty sentence in §3.5** needs a reader who knows the Tendermint and encrypted-mempool literature.
13. **Unpacked: n above 100 and sessions above eight keys were not run.** Packed: n = 2000 ran once per size. No session was
    large enough for per-session transport to fall below the protocol's bodies; the PK report lists two transport changes
    (unsigned roots, messages without paths) as ember's decisions, and the paper does not discuss them.
14. **Table 3 rows outside Tendermint are unchecked arguments.** A model check for AptosBFT order votes and HotStuff-2 would
    turn "argued" into "checked". MonadBFT was left out.
15. **Second and third papers.** Left out of this one on purpose: construction A (per-operator ML-KEM calendars), the
    identity-based construction, the per-round key layer (one paragraph here), bribery and evidence (one sentence),
    function release, resolution lanes.
16. **DOI line.** The previous preprint carries a Zenodo DOI line under the affiliation; this draft has none until the deposit exists.

## Consensus side, second pass (22 December 2026, lane `consensus-model`; main.tex not edited)

Source: `dregg-winter-workshop/docs/papers/consensus-release/lanes/L4-crypthol-games/report-isa-consensus-2.md`.
Theories: `isabelle/consensus_models/` (session `Consensus_Models`): `Weighted`, `CometBFT_Model`, `Tendermint_Weighted`,
`Tendermint_Alg1`, `Heights_Instances`, `Consensus_Models_ROM`.

**What the paper may now state.**

1. **CometBFT's lock rule (§3.3 "The rule", §4.3, "What is not established").** Agreement and the state-local locking
   property are machine-checked for the lock rule of CometBFT's branches up to v0.38 (a locked validator prevotes its
   locked block; it unlocks on a later +2/3 of prevotes for nil or another block, in `addVote` and in `enterPrecommit`;
   relock; precommit from the propose step) (`cb_agreement`, `cb_locking`). Release on the precommit with the binding
   (height, round, block) is safe there in the same form as for the algorithm of the Tendermint paper: at most f honest
   shares of a binding that loses, and an exposed binding cannot lose. Rule (a) too. The end-to-end theorems hold with
   that model in place of the Tendermint model (`cometbft_sealed_while_undecided`,
   `cometbft_sealed_once_decided_otherwise`, `cometbft_locked_vote_sealed_once_decided_otherwise`). The sentences "Our
   model does not cover that rule" and "Whether the conclusions and the six-round execution transfer to it is not
   established" can go. What remains true: the CometBFT model is read off `state.go` by hand, at the level of sent
   messages; it is not a line-by-line model of the Go code.
2. **CometBFT versions.** The unlock rule is in `v0.34.x`, `v0.37.x`, `v0.38.x` and `main`. The branch `v1.x` has no
   unlock and prevotes by lines 22–33 of the algorithm. Say which branches, or say "CometBFT up to v0.38". Cite
   `state.go` per branch.
3. **Six rounds under CometBFT's rule (§3.1).** The round-free binding is exposed by all n validators under CometBFT's
   rule as well (`cb_round_free_binding_exposes_all`, f = 1, 62 events, under the strict timeout guards). The schedule
   is not the paper's: a locked validator prevotes its locked block instead of nil, and it switches only after it has
   unlocked on the earlier opposite quorum (validator 0 in round 3 on round 1's prevotes, validator 1 in round 5 on
   round 3's). One sentence suffices.
4. **Model and pseudocode (§4.3, "Model and pseudocode").** The step from the pseudocode to the model is mechanized.
   A second model follows Algorithm 1 line by line: per-process variables, logs of received messages, proposals from
   the proposer of the round, the validity predicate, the valid pair, scheduled timeouts, one event per `upon` rule,
   delivery in any order. Every step of it is a step of the abstract model on the abstract states or leaves them
   unchanged (`astep_simulates`), so agreement and locking are theorems about the line-by-line system
   (`alg1_agreement`, `alg1_locking`), and it is itself an instance of both rule locales and of the end-to-end theorems.
   "Argued on paper and not mechanized" and "Our model is not connected to it" should be replaced; the layering is that
   of `AsyncToByzantine` in hvanz/consensus-proofs, which should be cited for it.
5. **Scope of the consensus results ("What is not established").** "One height, n = 3f+1 exactly, no stake weights,
   environment-supplied proposals" becomes: the consensus results hold for any n and voting powers with corrupted power
   F and 3F below the total, quorums of power at least total − F (more than two thirds at the largest F), exposure
   measured in power, and for a chain of heights with per-height validator sets under one corruption budget; a share
   released at one height adds nothing to what the adversary holds of a slot of another
   (`share_of_another_height_does_not_help`). Proposals are no longer environment-supplied in the line-by-line model.
   The Setting may keep n = 3f+1 for the key side and say the consensus side is general.
6. **Theorem `thm:tm`** can be stated for the weighted model and both lock rules: for every n, weights and F with
   3F < total, in every reachable state any two decisions agree, and if the honest parties that precommitted (r, v)
   have power above F every decision is for v.

**What it still may not state.**

- That the cryptographic bounds hold with stake weights. The release game has one share per validator and n = 3f+1.
  The weighted statements are about exposure only. Condition 4 of the rule (a second sharing when secrecy and
  reconstruction thresholds differ) is unchanged.
- That deployed CometBFT code satisfies the model's guards: read, not proved.
- That the six-round execution is a run of the line-by-line model with proposers in turn: the machine-checked runs are
  at the abstract level; the hand check of the cross-check covers the rest.
- Liveness, for any model.
- Heights are composed as a product (any interleaving, any validator sets); the reset between heights and validator-set
  changes driven by decisions are restrictions of it and are not modelled as transitions.

**Harness.** `pqtr-tske/src/bft.rs` is narrower than Algorithm 1 in two places (first proposal per round only; the f+1
round skip ignores proposers). If the paper says the Rust run "is a run of the pseudocode", that stays true (narrower
code has fewer runs). It should not say the harness explores the algorithm's Byzantine-proposer schedules until the
fixes or the shared harness (`crates/pqtr-bft`) land.

## mpc-proof4: dispute theorem names (what the text may cite)

22 December 2026, fork `mpc-proof4-disp`. Four theorem names cited in `papers/threshold-mlkem/main.tex` (lines 411, 421, 806) and in `papers/consensus-release/OUTLINE-NOTES.md` (the row "Dispute theorems and the relay defect…") exist in no theory. They are from the dispute model of the rules before complaints and answers (`coupling/Dispute.thy` as committed in dregg-winter-workshop `273000b4d`; `abort_names_corrupt` was never committed, its statement is in `lanes/L4-crypthol-games/report-isa-adaptive-2.md` §3.4). The model was rewritten for the code's rules of `2c69eea` by `mpc-proof-sync` and brought to `13cf42d` by this lane (`coupling/Dispute.thy`, `mpc_active/Abort_Blame.thy`, `mpc_adaptive/Replay_Read.thy`). No old name is kept as an alias: none of the four statements survives unchanged. The names in the right column exist in the model as this lane leaves it (theories in the workshop tree, uncommitted there).

| Cited name | What it stated (old model) | Now | Cite instead |
|---|---|---|---|
| `unverified_relay_blames_honest` | An instance: on a relayed link, a party that reads a relay post without checking that it verifies, and follows its program on that inbox, is in `blamed`, because the resolver replays it on verified relays only. | **Does not exist.** The defect it showed was fixed in the code before `f98527c`, and since then the party and the resolver read through one rule (`inbox_map`, `Chain::relay`: only a readable relay posted in its round is read), so the model has one reading rule and no "unverified inbox" to state the instance about. | For "an unreadable relay is read by nobody": `reading.unreadable_or_late_relay_ignored` (`Replay_Read.thy`): `(⋀q m. q ∈ set posts ⟹ pfrom q = a ⟹ pbody q = Relay m ⟹ mto m = p ⟹ pround q ≠ r ∨ mround m ≠ r ∨ ¬ readable posts m) ⟹ crelay posts r a p = None`. For "the resolver replays a party on what it read": `dispute_rules.read_is_rinbox`: `honest_run C p s held ⟹ expects r a p ⟹ reading C (held r) p r a = rinbox C p r a`. For a theorem of the same kind about the current rules (an honest party is blamed when a hypothesis about what it saw fails): `stale_view_blames_honest` (`Dispute.thy`): `toy.honest_late stale_chain stale_view True True (λ_. [])`, `¬ toy.view_current stale_chain stale_view True`, `toy.post_differs stale_chain True`, `toy.blamed stale_chain True` (a party stepped on a chain that lacks a later-final answer round; true of the code up to `cc352b8`, excluded by `Party::step` since `13cf42d`: `stale_view_is_not_final`). The sentence of main.tex line 410–411 can only cite the old theory at its commit. |
| `disputed_pair_not_delivered` | `disputed C p q ⟹ ¬ (delivered C p q ∧ delivered C q p)`: a pair made by a message that only its sender presents has an undelivered direction. | **Does not exist; its rule left the code.** `DisputeReveal` has no outbox since `9838691`, a sender's copy is never presented, and a pair is now the two members of a complaint on the chain (`Plan::complaint_pairs`, from `14dae8e`). The old kind of pair cannot arise: `dispute_rules.no_pair_from_a_replay`: `¬ odd_pair C p q`. | `dispute_rules.no_complaint_about_a_delivered_message`: `honest_live C b s held ⟹ (expects r a b ⟹ ¬ relayed a b ⟹ pick (held r) r a b ≠ None) ⟹ ¬ complained C r a b` (a party in time does not complain about a message it holds). |
| `disputed_pair_has_corrupt` | `disputed C p q ⟹ (⋀a b. a ∈ H ⟹ b ∈ H ⟹ delivered C a b) ⟹ p ∉ H ∨ q ∉ H`. | **Replaced** (different notion of pair, and H is now "honest and in time", so the member outside H is corrupt or late). | `dispute_rules.pair_has_corrupt`: `(⋀p. p ∈ H ⟹ honest_live C p (sd p) (held p)) ⟹ (⋀a b r. a ∈ H ⟹ b ∈ H ⟹ expects r a b ⟹ ¬ relayed a b ⟹ pick (held b r) r a b ≠ None) ⟹ cpair C a b ⟹ a ∉ H ∨ b ∉ H`. Also `dispute_rules.complaint_has_corrupt_end` (same for one complaint) and `dispute.abort_pairs_have_corrupt` (for the pairs an abort reports). |
| `abort_names_corrupt` | `check_fails (posts C) ⟹ (⋀p. p ∈ H ⟹ honest_view C p) ⟹ (⋀a b. a ∈ H ⟹ b ∈ H ⟹ delivered C a b) ⟹ (∃p. blamed C p ∧ p ∉ H) ∨ (∃p q. disputed C p q ∧ (p ∉ H ∨ q ∉ H))`. | **Replaced** (renamed and restated by `mpc-proof-sync` for the two sets `blamed`/`silent` of `9838691` and the three aborts). An abort now always names a party; a pair is never the only outcome. | `dispute.abort_names_faulty` (`Abort_Blame.thy`): `abort_fires w C ⟹ (⋀p. p ∈ H ⟹ honest_live_view C p) ⟹ (w = ACheck ⟹ (⋀p. p ∈ H ⟹ honest_view C p)) ⟹ abort_excluded w C ≠ {}` and `… ⟹ abort_excluded w C ∩ H = {}` (H = honest and in time; for `ACheck` the first conclusion rests on the locale hypothesis `complete`). That only corrupt parties are *blamed*: `dispute.abort_blames_corrupt`: `(⋀p. p ∈ Hl ⟹ late_live_view C p) ⟹ (w = ACheck ⟹ (⋀p. p ∈ Hl ⟹ late_view C p)) ⟹ abort_blamed w C ∩ Hl = {}`, and under the finality rule of `13cf42d` `dispute_ordered.abort_blames_corrupt_final`: `(⋀p. p ∈ Hl ⟹ final_view C p) ⟹ abort_blamed w C ∩ Hl = {}`. |

Still valid names cited beside them: `honest_never_blamed` (`honest_view C p ⟹ ¬ blamed C p`; the party is honest and in time), `failed_check_names_someone` (now `check_fails (posts C) ⟹ ∃p. blamed C p ∨ silent C p`, under `complete`), `abort_spares_honest` (for `abort_excluded`, with the pair count).

What the text can no longer say with these: Theorem "dispute rules" of main.tex (lines 414–419) and the sentence at 805–807 describe the earlier rules ("blames a party or yields a disputed pair"). For the rules as coded the three parts are: an honest party in time is in neither `blamed` nor `silent` (`honest_never_blamed`, `honest_never_silent`); no honest party, late ones included, is in `blamed` (`final_never_blamed`, for a party that acts only on final rounds, which `Party::step` enforces since `13cf42d`); every pair has a member that is corrupt or late (`pair_has_corrupt`); a failed check puts somebody into `blamed` or `silent` (`failed_check_names_someone`, given `complete`). The run: `run_of_sessions` (at most Σf sessions aborted for a reason, no honest party in time excluded, no honest party slashed).

## The per-round layer's sizes, corrected (22 December 2026, code lane `tske-finish`)

The layer is the slot-key paper's now (`papers/tske`, Revision 5 above), and the same note is in its `OUTLINE-NOTES.md`. The sizes that Table 3 of the earlier draft (`old/main-2026-12-22.tex`) quotes for the layer cannot be reproduced and were too small. `Layer::wire_len` counted correction limbs at 20 bits and list lengths in 2 and 4 bytes; since `0f19a09` the encoding a vote signs (`Layer::encode`) writes each limb in 4 bytes and each length in 8, and that encoding is the only one the crate has. The two measurements assert that the two agree and panicked. `wire_len` is now the length of `encode` (test `a_layers_wire_length_is_the_length_of_its_encoding`), and the measurements are re-run: `crates/pqtr-tske/research/measure-layer-n100.out`, `-n2000.out`. [RAN] Two errors of the measurement itself are corrected with it: the sealed share carries the 32-byte salt of its leaf, and its Merkle path in a 64-slot pool has 13 siblings (64 × 128 leaves), not 6. Account: `docs/reports/pqtr-tske.md`, top section, §5.

Epoch of 1,024 enumerated rounds, ML-DSA-65 signatures, one slot share of the slot-key scheme (3,050 B with its path and salt).

| bytes | n = 100 | n = 2000 | was |
|---|---|---|---|
| Seed and Merkle path | 364 | 364 | 357 |
| Corrections, 52 per seat past 2f+1, and 8 | 1,724 | 34,692 | 1,075; 21,680 ("32.5 per seat") |
| Tags, 8 per seat, and 8 | 808 | 16,008 | 802; 16,002 |
| Round-key part of a precommit | 2,896 | 51,064 | 2,234; 38,039 |
| Precommit with layer | 9,359 | 57,527 | 8,437; 44,242 |
| Bare precommit | 3,357 | 3,357 | 3,357 |
| Bare precommit plus signed release | 9,781 | 9,781 | 9,525 |
| Pad grants sent per validator per epoch | 3.3 MB | 66.5 MB | the same |

What a sentence may say now. [INFERRED from the table]
- The cost per validator per epoch, the pad grants, is unchanged: 32.5 B per pair and enumerated round (13 limbs of 20 bits, sent once, in no vote), 3.3 MB at n = 100 and 66.5 MB at n = 2000.
- At n = 100 a precommit with its layer is 9,359 B against 3,357 B bare, and still smaller than a bare precommit followed by a signed release (by 422 B, not 1,088).
- The two are equal near n = 115, not 155.
- At n = 2000 a precommit with its layer is about 17 times a bare one, not 13.
- "32.5 per seat past 2f+1" is no longer the size of a correction on a vote: it is 52 B (13 limbs of 4 bytes). 32.5 B remains the size of a pad in a grant.
- The sealed share is 3,050 B (2,794 was without the salt and with a path of 6).

Lines that quote the old figures: `papers/tske/main.tex`, the paragraph "Release after the decision costs one message…" ("a precommit at n = 100 is 8,437 bytes against 3,357 bytes bare"); the row "per-round layer figures (8,437 and 3,357 B; 3.3 MB)" of the claims table in `papers/tske/OUTLINE-NOTES.md`; `papers/consensus-release/old/main-2026-12-22.tex`, Table 3 with its caption and the paragraph "Cost" after it; `docs/reports/pqtr-roundkey.md` §0 item 5 and §7.

## mpc-proof4: what the papers may state (22 December 2026, close of the lane)

Source: `CR/lanes/L4-crypthol-games/report-isa-mpc-4.md` (sections 0–5 by the lane, then one section per fork with every statement in full). Code: `crates/pqtr-mpc`, last source commit `6f4ec59` (rules of `13cf42d` finality, release acceptance and opening quorum; `615b990` draws per multiplicity and the abort on an exposing fold challenge; `6f4ec59` when a pass of the list decoder is repeated). Theories: `CR/isabelle/`, tree commit `bb29f66bf` plus two uncommitted files (`e2e/Release_Packed_Avail.thy`, `mpc_adaptive/Packed_Storage.thy`) and their two `ROOT` lines.

Three levels, used in every row below:
- **MC** = machine-checked: the theorem is in a session that built under its real name on 22 December (`MPC_Adaptive`, `Consensus_Coupling`, `MPC_Active`, `Release_E2E`, `Consensus_Models_E2E`; logs `CR/lanes/L4-crypthol-games/isa-mpc-4-logs/real-1.log`, `real-2.log`).
- **PAPER** = proved on paper, or written in Isabelle and not checked; not to be called machine-checked.
- **NOT** = not proved.
A name in backticks is a theorem that exists under that name in the tree. A statement without a name is not to be given one.

### A. Unpacked mode (one key per session)

| The paper may state | Level | Where |
|---|---|---|
| The predecessor's theorems for the unpacked session stand unchanged and were rebuilt today: `core_real_is_ideal`, `core_adaptive_secure`, `attempts_real_is_ideal`, `full_state_real_is_ideal`, `select_bits_fair`, `degree_check_sound`, `active_secure` | MC | `mpc_adaptive/`, `mpc_active/` (rows of §8 above; `Core_Active` now builds, so row 10's "build 8 failed" is history) |
| With deviating parties and attempts: advantage ≤ (number of keys)·(IND-CCA advantage of the reduction) + 2·M·(κ+1)/3329¹³. The deviations now include errors on honest members' shares of the rows of r (a fifth component). **Scope: the deviating set is fixed before the attempt** (see F below). | MC | `core_active_secure`, `valid_honest_r_share`, `r_stays_uniform` (`mpc_active/Core_Active.thy`) |
| Posted check vectors that pass both checks imply the model's pass predicate; corrupted members' posts are arbitrary | MC | `accepted_only_if_apass`, `c1_accept_only_if`, `c3_accept_only_if` (`Core_Active.thy`) |
| The dealers are parties of the session: with every member dealing (a corrupted dealer's sharings in the view), the bit candidates are the selected extracted rows and the session is the ideal one. For dealers that follow the protocol. The blinds and masks are still drawn, not dealt. | MC | `dealt_ext`, `dealt_real_is_ideal`, `dealt_secure`, `dealt_base_shape` (`mpc_active/Dealt_Session.thy`); with consensus and the code's z: `e2e/Composed_Dealt.thy` |
| Deal round, on messages: a deal message on degree is an input choice (the dealt randomness keeps its law), one off degree is caught by the first check except with probability 1/3329¹³; late dealers are dealt honestly | MC | `wire_valid_rows`, `wsh_measure`, `wire_invalid_caught`, `late_dealers_dealt_honestly` (`mpc_active/Wire_Active.thy`); `wire_row`, `wire_on_degree`, `wire_comb` (`Wire_Errors.thy`) |
| Square and announce rounds with the code's pair masks: the announced value is the square plus the sum of the deviating members' errors | MC | `announce_is_square_plus_error` (`Wire_Active.thy`) |
| These per-round facts as one theorem about messages (the `active_checks` instance on the session with dealers) | NOT | needs the dealt session with the code's first check over every extracted row |
| The opening decodes to the key with wrong posts: with 2d + 1 honest posts and at most d others the decoder returns the key's t̂ and names no honest poster (the row decoder's locator is a parameter) | MC | `opening_decodes_to_the_key`, `opening_with_honest_quorum` (`e2e/Open_Wrong_Posts.thy`) |
| Oracle-free chain (z = int(r) mod 2²⁵⁶, no random oracle) for rule (a) at Tendermint, CometBFT and Algorithm 1, and for rule (b) at all three, with ideal key generation: advantage ≤ (keys)·`int_bound` | MC | `sealed_while_undecided_int_z`, `sealed_once_decided_otherwise_int_z`, `locked_vote_sealed_once_decided_otherwise_int_z` and the nine instances (`consensus_models_e2e/Int_Z_Models.thy`, session `Consensus_Models_E2E`) |
| Session key generation composed with Tendermint and rule (a), with seed expansion in the bound | MC | `core_tendermint_int_z_seeded_while_undecided`, `core_tendermint_int_z_seeded_once_decided_otherwise` (`e2e/Composed_Seeded_Z.thy`) |
| Session key generation composed with rule (b), or with the CometBFT or Algorithm 1 models; rule (b) with keys at degree 2f produced by the committee (the code shares at degree f; rule (b) takes a degree-2f sharing from the ideal functionality) | NOT | |

### B. Packed mode (ℓ keys per session), round by round

There is **no machine-checked security theorem for the packed mode as a whole.** What exists is the generic theorem for sessions that yield ℓ keys, the session-level fact for the packed session, and a law for most rounds. The paper may state each row at its level and must not join them into "the packed mode is proved secure".

| The paper may state | Level | Where |
|---|---|---|
| For any session that yields ℓ keys and meets `pre_open_chunk`: the real game with adaptive corruptions, erasures and up to κ + 1 attempts per session is the release game run by a simulator; advantage ≤ (keys)·(IND-CCA advantage). With checks: + 2·S·(κ+1)·ε, ε paid once per attempt of a session, not per key. The one-key theorems are the case ℓ = 1. | MC | `chunk_real_is_ideal`, `chunk_secure` (`mpc_active/Chunk_Keygen.thy`), `chunk_active_secure` (`Chunk_Ext.thy`), `session_leak_ext`, `session_active`, `pool_close` (`Session_Pool.thy`); instance with two linked keys `toy_chunk`, `toy_chunk_keys_linked` (`Chunk_Instances.thy`) |
| The packed session, for a fixed set of at most f corrupted members: the seeds, the set's view before the opening, the opening, the ℓ keys and everybody's stored blocks are distributed as an independent run's view with ℓ independent ideal keys whose sharings are moved onto what the set holds. For the secret-vector part of a key; the session's sharings drawn as uniform sharings; no checks; the opening as its largest disclosure (every member's share of the public vector). | MC, in a locale without a checked instance | `packed_static` (`mpc_adaptive/Packed_Session.thy`, locale `packed_session`) |
| That the packed session is an instance of the ℓ-key theorem (so that the adaptive theorem holds for it) | MC (session `MPC_Active`) | `packed_chunk_real_is_ideal`, `packed_chunk_secure` (`mpc_active/Packed_Chunk.thy`) |
| That the code's squaring step meets the three assumptions of `packed_session` | MC (session `MPC_Active`), for the model of the squaring step | `code_squaring`, `code_packed_real_is_ideal` (`mpc_active/Packed_Code_Session.thy`), from `refill_S1_lists`, `refill_S2`, `bsh_slot` (`mpc_active/Packed_Refill.thy`) |
| One packed sharing: the shares of any set of as many members as the sharing has free values are uniform whatever the slot values; the same law whichever members' values are drawn; kept shares of a fixed secret can be exchanged for those of another secret plus a translation | MC | `fsh_at_uniform`, `fsh_recoord`, `packed_kept_static` (`mpc_adaptive/Packed_Sharing.thy`) |
| **Dealing** (linked families, seeded dealing): the triple a dealer deals is, to at most t members, independent fresh sharings linked only through their slot values | NOT (argument: `Packed::deal` draws a fresh stream value for every free member of every component) | |
| **Squaring step and dead-slot refill** (collector honest, column sufficient): the public squares and the bits of the ℓ keys are independent and the bits are fair coins; the bit rows are polynomials of degree τ + 2ℓ − 2 whose value at slot u is key u's bit vector | MC | `refill_bits_fair`, `refill_fair_cond`, `refill_S1_lists`, `refill_S2` (`Packed_Refill.thy`) |
| Probability that a column is insufficient | PAPER: union bound C(6192, 49)/3329⁴⁹ ≈ 2⁻¹⁶⁵ per column (the code comment says 2⁻¹⁶⁷) | no theorem |
| Public-data check (values 0, 1): complete; a wrong degree or a wrong product is caught | MC | `public_data_complete`, `public_data_degree_caught`, `public_data_product_caught` (`Packed_Refill.thy`) |
| **Square-check compression** (values 6, 7, 8): if some row's square is wrong on a slot the check passes with probability at most (1 + Σ over levels of (2·total − 2))/\|K\|, whatever the kings return and whatever members outside the honest set post after seeing everything; 109/3329¹³ < 2⁻¹⁴⁵ at one chunk (6,192 rows, three levels). For rows and the random pair of degree ≤ D on the honest set. | MC | `packed_square_sound`, `square_bound_6192`, `gs_shape_6192` (`mpc_active/Packed_Square.thy`) |
| Square check, completeness: all rows right and honest reduced shares at every level ⟹ it passes | MC (the per-level step for a concrete run, `king_reduced`, is proved; a whole concrete run is not instantiated) | `packed_square_complete` |
| Square check, what is seen: each mask is uniform, the random pair is a pad, the opened pair is unblinded exactly on a challenge of weight zero, which has probability ≤ n_in/\|K\| and on which the code aborts since `615b990` | MC per message; not one view statement | `mask_uniform`, `random_pair_pad`, `exposing_iff_weight_zero`, `exposing_prob` |
| Square check against off-degree rows of FX | NOT | |
| **Storage step (transpose)**, kings following the step: what the king reads, the reduced rows and the stored blocks are independent: a uniform polynomial, a fresh degree-D sharing of the rows' slot values, a fresh degree-D_s sharing of the columns. The view of a set that contains the king is a function of the ideal step's outputs. For at most τ and at most f members the view has the same law for any two rows of which they hold the same shares. | MC | `storage_step_law`, `storage_values_uniform`, `storage_sim`, `storage_view_law`, `storage_view_private` (`mpc_adaptive/Packed_Storage.thy`); the halves `king_reads_uniform`, `fresh_from_masked` (`Packed_Sharing.thy`) |
| Storage step, its three check values (2, 3, 4): complete, two soundness bounds on opened slot values; and they show nothing: blinded by a triple of the same linked shape | MC | `storage_complete` and the two bounds (`mpc_active/Packed_Checks.thy`); `blinded_triple_law`, `blinded_view`, `blinded_view_private` (`Packed_Storage.thy`) |
| Storage step against a deviating king (privacy) | NOT | |
| Randomness behind z (value 9) | MC | `Packed_Checks.thy` |
| **Re-randomisation before the opening**: t̂ + Z·r with r uniform is a fresh sharing of the slot values of t̂: the opened row shows the public keys and nothing else | MC | `rerand_opened` (`Packed_Sharing.thy`) |
| **King opening** (as coded at `13cf42d`): the king's post is the interpolant of any D_c + 1 openings on the row polynomials; the fingerprint (value 5) binds an authentic opening except with probability 3329⁻¹³ per member | MC | `king_post_correct`, `authentic_opening_bound` (`mpc_active/Packed_Open.thy`) |
| Opening quorum and claim: a claim is accepted only if more than t take part and they plus benched members' authentic chain openings are ≥ t + D_c + 1; a wrong claim is accepted with probability ≤ 3329⁻¹³ (|K|⁻¹ in the model's K), with **no hypothesis on late honest members** | MC; "every authentic chain opening is on the row polynomials" is a hypothesis (the union over members of `authentic_opening_bound` is not assembled) | `opening_quorum`, `claim_accepted_complete`, `claim_accepted_sound` |
| Fallback (`chain_open`): its value; an honest member is not slashed; who is benched, including: when too few take part, a late honest member not yet benched is benched | MC | `chain_open_value`, `chain_open_spares_honest`, `chain_open_benched`, `chain_open_present_not_benched`, `chain_open_stayed_out_benched`, `chain_open_late_not_benched` |
| **Programmed commitment** (the game hop of the predecessor): the hit event has probability ≤ q/(number of salts): q/3329²² for the opening commitment, q/2²⁵⁶ for the coin and the salted Merkle leaf | MC | `commit_hit_bound`, `commit_program_bound` (`mpc_active/Commit_Hit.thy`) |
| The checks in the ℓ-key theorem's form (`cext`, `csound`), the king's view composed with `packed_static`, one view statement for a whole packed session | NOT | |
| Check values 0–9 pass on honest polynomials (the algebraic half of `complete`) | MC: 0, 1, 2–4, 5, 9 in `mpc_active/Check_Complete.thy`; 6–8 = `packed_square_complete`, outside the exposing challenge | |

### C. Release

| The paper may state | Level | Where |
|---|---|---|
| Unpacked release as coded (`release_attributed`, `decode_columns`), soundness and availability with 2f + 1 true shares | MC (predecessor; `Release_Decoder.thy` moved in place to the rule of `13cf42d`, every theorem name kept) | `e2e/Release_Decoder.thy` |
| Packed release, acceptance on 2f + 1 agreeing columns is a property of the function, not a hypothesis | MC | `list_decode_columns_Some`, `list_decode_columns_available` |
| **Packed release availability.** With at least 2f + 1 votes present that are true shares and at most f that are not, a stage the right votes reach, and weights that do not hide too many wrong columns in any draw: the release returns the key, names exactly the wrong voters and counts the right ones. At the default widths of n = 100 and n = 2000 the hypothesis on the stages is discharged. | MC, with two assumptions: the list decoder returns every polynomial with the asked agreement (Guruswami–Sudan, locale `list_decoder`) and the row decoder decodes within the unique radius (Berlekamp–Massey, locale `row_decoder`). Both locales have instances (`ld_spec`, `rd_spec`, `found`). | `release_packed_available`, `release_available_100`, `release_available_2000` (`e2e/Release_Packed_Avail.thy`) |
| The draws: one draw loses the true candidate with probability ≤ e/((a − d)·3329) (e wrong block columns, a right votes, d = f + ℓ_s − 1). With eight fresh draws at each multiplicity the right votes reach (the loop of `6f4ec59`), the release fails with probability ≤ that bound to the eighth power: ≤ (33/(27·3329))⁸ at n = 100 and ≤ (666/(540·3329))⁸ at n = 2000, both < 2⁻⁹¹. For weights uniform and independent between draws. Liveness only. | MC | `not_hid_prob`, `ldc_loop_fail_prob`, `release_packed_fails_rarely`, `release_packed_fails_at_most_eight_draws`, `release_fails_rarely_100`, `release_fails_rarely_2000`, `eight_draws_100`, `eight_draws_2000` |
| **Do not state** C(e, 14)·3329⁻¹⁴ per draw: false against chosen votes (wrong votes that are multiples of one vector hide together with probability 1/3329) | MC countermodel | `parallel_errors_hide_together`, `parallel_errors_defeat_one_draw`; corrected in `docs/reports/pqtr-mpc-pk.md` §9.1 (`3f95e3f`) |
| The release linked to the consensus model (a decided value releases); zero syndromes ⟺ codeword for `rs_parity_checks`; a concrete board on which the acceptance rule before `13cf42d` fails | NOT | |
| Idealised in C: the weights of a draw and the opening salt are SHAKE expansions of the party seed, taken as independent randomness; classical adversary | | |

### D. Dispute and blame (rules of `13cf42d`)

The mapping for the four dead theorem names is the section "mpc-proof4: dispute theorem names" above; it stands. In addition:

| The paper may state | Level | Where |
|---|---|---|
| An honest party in time is in neither `blamed` nor `silent` | MC | `honest_never_blamed`, `honest_never_silent` (`coupling/Dispute.thy`) |
| No honest party, late ones included, is blamed, for a party that acts only on final rounds, which `Party::step` enforces since `13cf42d` | MC, under two assumptions on the programs (`causal_posts`, `causal_msgs`: the output of a round reads earlier rounds only; read off the code, proved for the toy instance only) | `final_never_blamed`, `final_reads_the_chain` (locale `dispute_final`) |
| A party handed a chain that is not final can be blamed, and such a party breaks the finality rule | MC | `stale_view_blames_honest`, `stale_view_is_not_final` |
| Complaint lists as posted (a list that is not strictly increasing counts as empty); the bounded inbox (`Party::receive` line by line); a final round reads the same on every later chain | MC | `malformed_complaint_run` (`Dispute.thy`); `party_run_bounded`, `two_versions_kept`, `closed_round_kept`, `final_round_read`, `guarded_reads_final` (`mpc_adaptive/Replay_Read.thy`) |
| The run: at most Σf sessions abort for a reason, no honest party in time is excluded, no honest party is slashed, no committee goes over its threshold; the old hypothesis `ok_run` is derived from the sessions | MC | `run_of_sessions`, `sessions_ok_run`, `good_session_outcome`, `abort_blames_corrupt_final` (`mpc_active/Abort_Blame.thy`) |
| A failed check names somebody | MC **given `complete`** (an honest run passes the checks) | `failed_check_names_someone` |
| `complete` itself, for either mode | NOT. The algebraic half exists (B, last row; `unpacked_checks_complete`). The programs as functions are not modelled. For the packed mode it can hold only outside the exposing fold challenge. | |
| The model's `blamed` and `silent` are executable: exported SML answers worked requests as computed by hand | MC for the export theory under a lane-private session name; **not bound to the code**: no Rust test runs both sides, `docs/CONFORMANCE.md` has no row for it | `export/coupling/Conf_Dispute.thy` |
| The abort `ExposingChallenge` of `615b990` names nobody; the model's nobody-named abort covers it | read, not a theorem | |

### E. The active bound and its scope (F1)

- `core_active_secure`: … + 2·M·(κ+1)/3329¹³, **for a deviating set fixed before the attempt.** MC.
- The code allows a member to be corrupted between the check coin (`Reveal`) and the check posts (`Check`). For that adversary the term 1/3329¹³ per first check is **false**: MC countermodel `late_corruption_second_shot` (two rows wrong at one honest position each; corrupt one of the two positions according to which row's challenge vanishes). MC upper bound: (number of sets still reachable)/3329¹³, `c1_error_caught_later_sets`, a binomial, not usable at real sizes.
- The bound that covers it: (R·((2e + f + 1)·e + 1) + e)/3329¹³ per first check, R the rows of the check and e the corruptions left; below 2⁻¹¹⁸ at n = 2000. **MC** (session `MPC_Active`): `c1_error_caught_late_3329` (`mpc_active/Late_Check.thy`), from a proximity gap for Reed–Solomon codes inside the unique-decoding radius (`mpc_active/Proximity_Gap.thy`; the argument in prose is `CR/lanes/L4-crypthol-games/isa-mpc-4-logs/unfinished/late-corruption-proof.md`). Not compared line by line with Ben-Sasson et al. (ePrint 2020/654, Theorem 4.1). The staged game it would plug into is not built; the lift lemma for it is MC (`staged_from_static`, `sview_res`, `staged_coincide`, `mpc_adaptive/Staged_Index.thy`).
- Wording that is exact: "The active-security theorem is machine-checked for a deviating set fixed before an attempt. A member corrupted between the check coin and the check posts is not covered by it; for that case we have a proof on paper with a term larger by a factor polynomial in n, not machine-checked." No protocol change is proposed: binding the check inputs by signed roots does not help while nothing is opened on a passing check.
- The same scope applies to `chunk_active_secure` (its ε is a parameter; the packed checks are not instantiated in it).

### F. Sentences to change or avoid

- §8 row 10 above ("build 8 FAILED"): `Core_Active` and `active_secure` are built under `MPC_Active` (real build 2).
- "The packed mode is proved" in any form: see B. The headline numbers are for the packed mode; its proof status is: generic ℓ-key theorem MC, session-level fact MC in a locale, instance not checked, most rounds' laws MC, dealing and `insufficient` not.
- "Guruswami–Sudan as the one assumption" for the packed release: there are two (list decoder, row decoder).
- "An honest run passes the checks" as a theorem: it is the hypothesis `complete`.
- Any per-draw figure of the form C(e, 14)·3329⁻¹⁴.
- Rule (b) at privacy 2f as something the committee produces: the code shares at degree f.

## General-f executions: machine-checked

22 December 2026. Isabelle session `Consensus_Models` of the workshop tree (`docs/papers/consensus-release/isabelle/consensus_models/Runs_*.thy`, top-level theorems in `Runs_Results.thy`). Full statements are in `docs/papers/consensus-release/lanes/L4-crypthol-games/report-isa-runs.md` there. The changes listed below have been made in main.tex and appendix.tex.

**The obstruction was not real.** The appendix (text of Theorem `thm:sixgeneral`), Table `tab:status` row 3 and Result `res:six` ("Does not cover") say that the line-by-line model has no run with the corrupt validators fixed from the start, citing `static_four_obstruction`. That is false and the theorem is deleted. In that model a corrupt validator sends any proposal, prevote or precommit (`AByzProposal`, `AByzPrevote`, `AByzPrecommit`). A correct validator accepts a proposal for round r exactly when its sender is the proposer of round r, whether or not that proposer is correct. A corrupt validator keeps no log and takes no honest step, so it never needs to receive its own proposal. The earlier run only let the future corrupt proposer behave honestly up to its proposal. A run with corruption from the start now exists, and the adaptive run is kept as a second theorem.

### Proposer placement and schedule (all three models)

Validators 0–3 are the seats G0, G1, Z, G2, and the validators from 4 on are assigned to G0, G1, Z in turn. So G0, G1 and Z have f members each, G2 = {3} (`sizeG`), and Z is the corrupt group. The proposer of round r is r mod (3f+1). Rounds 0–5 have proposers 0,1,2,3,0,1 for f = 1 and 0,1,2,3,4,5 for f ≥ 2, which are always in G0, G1, Z, G2, G0, G1 (`leaders`). In the numbering of Figure 1 (validator 3 corrupt) these are the groups of validators 0, 1, 3, 2, 0, 1, as main.tex already says. The proposer of round 2 is corrupt from the start. It sends u with valid round 0, which a correct proposer holding that valid pair would send. The correct proposers propose what the algorithm prescribes, and each has its own proposal in its log (`alg1_static_proposers`).

| Round | Proposer | Proposal | Correct prevoters of u | Correct precommitters of u | Correct u-precommitters in rounds ≤ r | Shares of (h, a) held, f + previous column |
|---:|---|---|---:|---:|---:|---:|
| 0 | G0 | u, none | 2f | f | f | 2f |
| 1 | G1 | w, none | 0 | 0 | f | 2f |
| 2 | Z | u, 0 | 2f | f | 2f | 3f |
| 3 | G2 | w, 1 | 0 | 0 | 2f | 3f |
| 4 | G0 | u, 2 | 2f | 1 | 2f + 1 | 3f + 1 |
| 5 | G1 | w, 3 | 0 | 0 | 2f + 1 | 3f + 1 |

These are theorems for the abstract model and both line-by-line runs (`six_cumulative`, `six_prevotes`, `six_precommits`, `six_maxima`, `alg1_static_counts`, `alg1_adaptive_counts`). Under CometBFT's rule the precommit columns are the same and the locked validators also prevote u in rounds 1, 3 and 5 (f, f and 1 of them). The maximum over rounds stays 2f (`cb_counts`).

### Rows of the status table (appendix.tex, `tab:status`)

- **Row "Six-round execution, $f = 1$".** Unchanged. The theorems below at f = 1 give the same states with seats 2 and 3 exchanged, but the row may keep citing `round_free_binding_exposes_all` and `cb_round_free_binding_exposes_all`.
- **Row "Six-round execution, every $f$, with the counts behind rows 2 and 3 of Table 1".** The status "checked, both lock rules, corruption from the start" is correct and can be widened. The run is now proved in the abstract model `tstep` itself, not only in its form with voting powers, and the counts cover all four rows of Table 1, not only rows 2 and 3.
  - `round_free_binding_exposes_all_general` (abstract model, assumes 0 < f). There is a list of events of the abstract model with 3f + 1 validators, each event accepted in strict mode (`run f True`). Its first f events corrupt f distinct validators and no later event corrupts anyone. Its final state is reachable (`execution.reach tinit (tstep f False)`). In that state the corrupt validators are exactly those f, all below 3f + 1. A correct validator has decided w. Every correct validator (there are 2f + 1) has sent a precommit for u in some round. So the validators that are corrupt or have precommitted u are all 3f + 1.
  - `cb_round_free_binding_exposes_all_general` (CometBFT model, unit powers, F = f, assumes 0 < f). The same, for `crun (3f+1) (λ_.1) f True` and `cstep … False`.
  - `strict_outcome` (the same run in the model with powers, strict mode, at unit powers), with `six_runs_every_f` and `six_reach_every_f` giving the run in `tstep f`.
- **Row "Six-round execution in the line-by-line model with round-robin proposers, every $f$".** The status should read "checked, corruption from the start; also checked with corruption during the execution".
  - `alg1_round_free_binding_exposes_all_general` (assumes 0 < f). This is the same statement for the line-by-line model `astep (3f+1) (λ_.1) f (λr. r mod (3f+1)) (λ_. True)` from `ainit`, through the session's `arun`. The list of events begins with the corruption of the f validators of Z and no later event corrupts anyone. Every message a correct validator acts on is delivered under the model's rules, and timeouts fire only where the model allows. At four seats the list has 273 events (`ssix_length`).
  - `alg1_static_agrees`. The run sends exactly the prevotes and precommits of the strict abstract run, so every count holds of it. `alg1_static_projection` shows its image under the simulation (Theorem `thm:sim`) is a run of the model with powers.
  - `alg1_adaptive_round_free_binding_exposes_all_general`. The second run, in which Z follows the algorithm through rounds 0 and 1, makes and receives the round-2 proposal as a correct proposer, and is corrupted after that (299 events at four seats, `asix_length`). Its votes are those of the static run plus the nil precommits of rounds 0 and 1 from Z's members while correct (`alg1_adaptive_agrees`).

### Cells of Table 1 (main.tex, `tab:rules`), "any $f$" column

The "Shares held" entry is the number of validators that are corrupt or are correct and have sent the vote, for a key whose index conflicts with the decision w. With two blocks every conflicting key is a key for u. The f = 1 column is the same theorems at f = 1. Each cell is proved for the abstract model (`table1_rows`) and for the CometBFT model (`cb_table1_rows`). For the two line-by-line runs the first three rows follow from `alg1_static_counts` and `alg1_adaptive_counts` and the equal corrupt sets. The fourth is not stated for them separately and follows from `alg1_agreement`.

| Row | Cell | Theorem | Statement |
|---|---|---|---|
| precommit, (h, a) | 3f+1 | `table1_rows(1)` | the corrupt validators together with those that have precommitted u in some round number 3f + 1 |
| prevote, (h, r, v) | 3f | `table1_rows(2,3)` | for every round r the corrupt validators together with the correct prevoters of u in round r number at most 3f, and exactly 3f in round 0 |
| precommit, (h, r, v) | 2f | `table1_rows(4,5)` | the same for precommits: at most 2f, exactly 2f in round 0 |
| own decision, (h, a) | f | `table1_rows(6)` | the corrupt validators together with the correct validators that have decided u number f, because no correct validator has decided u (`strict_no_u_decision`, from `tm_agreement`) |

The column "Thresholds" follows from these numbers and condition (1), f + e < k with k ≤ 2f + 1, by arithmetic outside Isabelle. The sentence "the adversary holds 2f shares after round 0, 3f after round 2 and 3f + 1 after round 4" (main.tex, after Figure 1) is f plus `six_cumulative`.

### What the paper must say about static and adaptive corruption

- In all three models there is a run with the f validators corrupt from the start: the first f events corrupt them and nothing else is corrupted later. The proposer of round 2 is one of them.
- The "Does not cover" paragraph of Result `res:six` is false. It says "A run of the line-by-line model in which the corrupt validators are corrupt from the start … that model refuses the step in which a validator that is already corrupt receives its own proposal … open". It should go, with the "Assumes" sentence "In the line-by-line model the adversary corrupts the $f$ validators during the execution". The Assumes part becomes "The models only. The corrupt validators are corrupt from the start, and the timeout guards are enforced (in the line-by-line model by its timers)".
- main.tex lines 151–153 ("… propose what the algorithm prescribes, while the adversary schedules deliveries and timeouts and corrupts the $f$ validators during the execution") should say that the f validators are corrupt from the start and that the proposer of round 2 is one of them. The correct proposers propose what the algorithm prescribes.
- In appendix.tex, after Theorem `thm:sixgeneral`, the sentences from "The validators of the third seat follow the algorithm through rounds 0 and 1 …" to "… no counterpart with the corrupt validator fixed from the start" should be replaced. The four-validator run of (iii) is a list of 273 events (`ssix_length`) whose first event corrupts the third seat. That seat sends the round-2 proposal as a corrupt validator. A second run (299 events, `asix_length`) corrupts it after it has made that proposal as a correct validator. The theorem's item (i) may name the abstract model `tstep` itself.
- If the paper wants a single sentence: "In each of the three models the execution exists with the $f$ corrupt validators corrupt from the start; in the line-by-line model it exists also with corruption during the execution."

### Theorem names that changed (for the `\isa{}` citations)

| Cited now in appendix.tex | Use instead |
|---|---|
| `alg1_round_free_binding_exposes_all_general` (was the adaptive run) | same name, now the run with corruption from the start; adaptive: `alg1_adaptive_round_free_binding_exposes_all_general` |
| `round_free_binding_exposes_all_general` (was the image of the adaptive run in the model with powers) | same name, now the abstract model `tstep`; the images are `alg1_static_projection`, `alg1_adaptive_projection` |
| `cb_round_free_binding_exposes_all_general` | same name, now stated at top level with the run and the corruption from the start |
| `strict_outcome`, `strict_runs_general`, `csix_runs_general`, `sizeG`, `leaders`, `asix_length`, `six_cumulative`, `six_prevotes`, `six_precommits`, `six_maxima` | unchanged names; the counts are now of the strict abstract run, which both line-by-line runs match |
| `asix_runs_general` | `alg1_adaptive_runs_general`; static: `alg1_static_runs_general`, `ssix_length` |
| `strict_counts_agree` | `alg1_static_counts`, `alg1_adaptive_counts` |
| `static_four_obstruction` | deleted |
| new | `six_runs_every_f`, `six_reach_every_f`, `table1_rows`, `cb_table1_rows`, `cb_counts`, `alg1_static_proposers`, `alg1_static_agrees`, `alg1_adaptive_agrees` |
