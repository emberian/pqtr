# Notes for the rewrite of "When May a Validator Release Its Share?"

Working notes, not part of the paper. "Old draft" is `old/main-2026-12-22.tex` (19 pages), the text as it stood
when the rewrite was made; it still holds the full text of everything listed in section 3. The paper is `main.tex`
with `appendix.tex`. "Theories" are the Isabelle
theories of the consensus-release research directory (`isabelle/coupling`, `consensus_models`, `e2e`,
`threshold_mlkem`). Lane reports are `report-isa-*.md` of the CryptHOL lane; `CONFORMANCE.md` is in `docs/` of
this repository.

## 1. How each statement of the new paper was checked

Read as statements in the theory files for this rewrite (not rebuilt):

| Paper | Theorem, file |
|---|---|
| Result 1 | `round_free_binding_exposes_all` and the event list `six_rounds` (60 events, `run 1 True`), `coupling/Tendermint_Model.thy`; `cb_round_free_binding_exposes_all`, `csix_rounds` (62 events), `consensus_models/CometBFT_Model.thy` |
| Result 2 | `tm_agreement`, `tm_locking` (`Tendermint_Model`); `alg1_agreement`, `alg1_locking`, `astep_simulates` (`Tendermint_Alg1`); `cb_agreement`, `cb_locking` (`CometBFT_Model`) |
| Result 3 | `undecided_sealed`, `conflicting_decision_seals`, `locked_vote_exposure`, `exposed_binding_cannot_lose` (`Consensus_Coupling`); `tm_exposed_binding_cannot_lose`, `six_w_cannot_lose` (`Tendermint_Model`); instances `tm_release_*`, `a1u_release_*`, `cbu_release_*`; weights and heights from the consensus lane's second report (`Weighted`, `Heights_Instances`), statements read in the report only |
| Result 4 | `release_exact`, `release_secure`, the oracle `game_oracle` (`Threshold_Release`); `gf3329_release_secure` (`GF3329`) |
| Result 5 | `tendermint_sealed_while_undecided_int_z`, `tendermint_sealed_once_decided_otherwise_int_z`, `int_bound` (`Coupled_Shared_Z`, `Shared_Z`); `core_tendermint_int_z_while_undecided`, `core_tendermint_int_z_once_decided_otherwise`, `keys0c`, `iz_bound` (`Composed_Shared_Z`); `z_of_uniform`, `z_eps_34` (`Shared_Z`) |
| Result 6 | `sealed_once_decided_otherwise` in `release_on_locked_vote_mlkem`, and `tm_release_on_locked_vote` (`Coupled_Release`, `Tendermint_Model`) |
| The game and its two placements | `prot_oracle`, `prot_game_is_release_game`, `unchecked_game`, the two `fresh` predicates of `release_after_decision_mlkem` (`Coupled_Release`) |
| Figure 1 | cell by cell against `six_rounds` and against the saved output of the replay script at f = 1 |
| Tendermint's rules, line numbers | Algorithm 1 of arXiv:1807.04938v3, read for this rewrite |
| Xiang et al. | arXiv:2407.12172v3, Definition 4, Section 4 and the related-work paragraph on Ferveo, read for this rewrite |
| Share size, z | `Z_ELEMS = 34`, `z_from_shared`, the assertion `768 + Z_ELEMS` in the key-generation crate; 802 x 12 bits = 1,203 bytes |
| Models and code | `CONFORMANCE.md`, rows `tstep`, `rule_a`, GF3329, Shamir, `zint`/`z_of`, and difference D1 |

### Appendix A (22 December, second pass)

Every statement of Appendix A was written from the theory file, with the old draft consulted afterwards. Read as
statements and definitions, not rebuilt:

| Appendix | Read |
|---|---|
| A.1 | `tstep`, `strict_step` (`Tendermint_Model`); `wtstep`, `tstep_is_wtstep`, `reach_tstep_wtstep` (`Tendermint_Weighted`); `cstep` and the theory header's reading of `state.go` (`CometBFT_Model`); `astep`, the state records and the event type (`Tendermint_Alg1`) |
| A.2 | the eight agreement and locking theorems; `astep_simulates`, `amap`, `aabs`, `RI`, `areach_abs` |
| A.3 | `round_free_binding_exposes_all`, `cb_round_free_binding_exposes_all`, `round_free_binding_not_locking`, `six_w_cannot_lose`, `csix_w_cannot_lose`; the proofs of `six_some` and `csix_some` are `code_simp`, hence "rewriting inside the logic" |
| A.4 | locales `bft`, `bft_release`, `release_after_decision`, `release_on_locked_vote` and their four theorems (`Consensus_Coupling`); `tm_exposed_binding_cannot_lose`; the instance lemmas; `Weighted` in full (locales `wbft`, `wrelease_*`, `heights`, `heights_a`, `heights_b`, `threshold_window`, `honest_weight`, `share_of_another_height_does_not_help`, the `unit_*` lemmas); `Heights_Instances` |
| A.5 | `game_oracle`, `opened`, `chal_ok`, `release_exact`, `release_secure`, locale `threshold_release` (`Threshold_Release`); `shamir_shares_uniform`; `gf3329_release`; `prot_oracle`, locale `coupled_release`, `prot_game_is_release_game`, `unchecked_game`, the two `*_mlkem` locales and their three theorems (`Coupled_Release`) |
| A.6 | `zint`, `z_of`, `z_eps`, `z_of_uniform`, `z_eps_34`, `shared_z_step`, `int_z_cca`, `uz_seeded`, `int_bound`, `iz_bound`, `std_keygen` (`Shared_Z`); `mpc_pool_exact`, `mpc_release_secure` (`MLKEM_Keygen`); `Coupled_Shared_Z` in full; `Composed_Keygen` (the game `comp_game`, `tm_start`, `composed_is_ideal`, `core_tendermint_is_ideal`, `tm_start_total`); `Composed_Shared_Z` in full; `key_of` and the locale `core_session` (`Core_Protocol`, for the key map only) |
| A.7 | `Coupled_ROM` (locales, `rom_bound`, the three Tendermint theorems and the two corollaries), `Consensus_Models_ROM` in full, `derived_z_cca`, `kr_adv` |
| A.8 | `release_unpacked`, `vote_check`, `decode_columns`, `slow_path`, locales `row_decoder_checked`, `row_decoder`, `locator`, `row_decode_checked`, the three theorems, `below_quorum_the_decoders_differ`, `tendermint_key_released` (`Release_Decoder`); `board_ok` (`Availability`) |
| Table 2, last column | `docs/CONFORMANCE.md`, sections on threshold release, consensus and key bits, and difference D1 |

Not read for the appendix, and taken from the old draft: the restrictions of the modelled session beyond what
`Composed_Keygen` states (the model's view of a corrupted validator, squares uniform and nonzero, one uniform
sharing of t), that the toy instances "show the assumptions can be met without forcing any advantage to zero", and
that the reduction's uniform answers are proved "by conditioning the sharing on the shares read so far".

### Section 7 and Appendix B

Read from a local copy for this pass: Xiang et al. (Definition 4, the list of protocols, Section 5.1 with
Theorem 1, the description of Algorithm 2, the related-work remark on Ferveo); Boneh et al., ePrint 2025/279
(introduction, Section 7.1.2: commit vote, threshold n - f, "any other necessary data"); TrX, ePrint 2025/2032
(the fast-path paragraph, "final vote", AptosBFT, a context per block); Rabin and Thorpe (Pedersen key generation,
ElGamal); tlock (abstract); Lie and Marsh (abstract, the definition of finalized prefixes, Theorem 3, Corollary
2); Almeida et al. (title page); `tendermint` 0.40.4 `src/block/header.rs` (the fourteen hashed fields, no
round); Alpenglow v1.2 (Assumption 1 and the table of certificates: 80, 60, 60, 60 per cent); HotStuff-2
(abstract). Read on the web on 22 December: the README of `hvanz/consensus-proofs` (agreement and termination of
Tendermint, Simplex and Fast Tendermint, in TLA+ with TLAPS and in Lean 4; it says that AI tools generated the
proofs and that the TLA+ part is a clone of `circlefin/formal-tendermint`; it does not name the layering), and
the Galois article (fork accountability, in Ivy).

Taken from the old draft or a lane report and not re-read at the source: every row of Table 3 (the timing
lane's report and its replay script; only the references were spot-checked as above); the snapshot of what Aptos
deploys and the proposal's requirement; the CometBFT vote-extension path and the sentence on FairyRing; the
layering credit to the hvanz development (it is in the header of `Tendermint_Alg1.thy`); which CometBFT branches have the unlock rule; that the Tendermint header hash covers no
round field; that TrX binds shares to a context per block; the restrictions of the modelled key-generation session
(passive parties, sessions before consensus, one corruption budget), which are those the old draft lists.

## 2. Where the old draft and a source disagree, or where the new paper says something the old one did not

1. **The lock in the proof sketch.** The old sketch of Proposition 1 argues about "a validator locked on v at a
   round at least r". A validator can relock, so the sketch does not cover the validator that precommitted v in
   round r and now holds a later lock. The theory's invariant (`inv_switch`) is about a validator that *has
   precommitted* (r, v): it prevotes w != v in r' > r only if a round from r to r' - 1 has a quorum for w. The new
   text follows the invariant.
2. **A slot is a block in the model.** The paper's slots are (height, outcome). In every instance of the theories a
   slot is a value (rule a) or a (round, value) pair (rule b), and two slots conflict when the values differ. An
   outcome that several blocks realize is an easy instance of the locales but is not made. The old draft mentions "a
   slot being a value" in passing; the new paper lists it under "does not cover" of Result 5.
3. **The form "S of 2f + 1 validators, each corrupt, precommitted or decided"** (`tm_exposed_binding_cannot_lose`)
   is proved for the abstract model only. For the other two models what is proved is the generic form of the
   locale (`exposed_binding_cannot_lose`). Result 3 states the generic form; Section 4 gives the S form "in
   Tendermint".
4. **Rows 2 and 3 of the new Table 1** (prevote with a round-bound key: 3f shares; precommit with a round-bound
   key: 2f shares) are read off the checked run's event list. The old draft took the second from a search script
   and the first from a separate replay ("replayed (f = 1)" in its protocol table). Neither is a named theorem.
5. **The session bound** is stated with `keys0c` (public seed and fair bits) and no seed-expansion term, the ideal
   bound with `std_keygen` and the two `dist_adv` terms, as in the theories. The abstract's "number of keys times
   (2^-147 plus an IND-CCA advantage)" is the session bound; with the ideal key generation there are two more
   terms unless the bits are taken fair.
6. **Stale comments in the theories and the code**, for their owners: the header of `Coupled_Release.thy` and a
   comment in `Threshold_Release.thy` still describe z as derived from (ek, s-hat) by a hash; `release.rs` states
   2^-143.8 for the distance of z where `z_eps_34` proves 2^-148.
7. **Subtitle.** "a machine-checked reduction to ML-KEM" is gone (the KEM is abstract; pending item 15 of the
   outline notes). The main title, which the other papers cite, is unchanged.
8. **Names.** The theories' r (34 field elements) is t in the paper, so that r is only a round. Rule (a) is the
   decision rule, rule (b) the vote rule.
9. **The disclosure paragraph.** Its first sentence now lists what this paper contains: the theories, the scripts
   for the Tendermint and AptosBFT executions (Appendix B rests on them), the consensus harness with the tests
   that tie it to the models, the review reports. The per-round layer is out. The sentence that names the
   assistants and the sentence on review are word for word those of the other drafts.
10. **"Proved on paper" for Result 1 beyond f = 1.** The old draft said "argued" and "checked on paper". The
    substitution of Section 2 (groups of f for validators 0 and 1, the f corrupt for validator 3) keeps every
    quorum at 2f + 1 or more and every guard as it is, so the text now says "proved on paper". The step to
    proposers in turn and to the line-by-line model is two sentences in the same section and has no more than that
    behind it in this paper; the old draft's fuller check (lines 11 to 67, with timers and receipt) is not in the
    text.
11. **The weighted model.** The body names three models. The theories have a fourth, the weighted model, which is
    what the line-by-line model is simulated by and what covers CometBFT's branch `v1.x` by its early precommit.
    Appendix A.1 has it; the body's "three models" are the ones a reader would name.
12. **A release counts "bad" votes, not wrong ones.** The old draft says the release function "releases only if
    at least 2f + 1 votes lie on the decoded polynomials". In `release_unpacked` the test is on the votes outside
    the set that the decoder returns, which on the slow path is the union of what the row decoder lists and may
    hold positions that are not errors unless the row decoder is correct. Appendix A.8 says "bad".
13. **CometBFT chains under the decision rule** have no instance lemma (`Heights_Instances` has
    `cometbft_heights_b`, `alg1_heights_a`, `alg1_heights_b`). The appendix lists the three that exist.
14. **The termination corollaries** exist for the abstract model only (`tendermint_sealed_lossless`,
    `tendermint_locked_vote_sealed_lossless`). The old draft's "with the same corollary" read as if the other
    two models had one.
15. **Dropped as unverified by this pass:** that two of the ten invariant clauses fail under CometBFT's rule and
    one clause replaces them; the TLA+ model checking of Tendermint (the reference is a lightning talk with no
    local copy).

## 3. True, in the old draft, and not in the paper

Each item is in `old/main-2026-12-22.tex` at the place given; nothing was deleted from the repository.

- **Per-round key layer** (old 3.4, Table 3, Figure 2 row c): construction, tests, byte counts, five statements,
  limits. It now belongs to the companion paper on slot keys, whose code it shares; a note in that paper's
  `OUTLINE-NOTES.md` says what moved and that the size table has to be measured again. This paper has one
  sentence, in Section 3.
- **Evidence beside the proof** (old 3.1): replay script for f = 1, 2, 5, 33, 666 with saved output; exhaustive
  search over schedules (old Table 2); the Rust state machine at n = 7; the variant in which honest proposers make
  all six proposals. The argument is in the paper; the tests are in the archive.
- **Consequences of the six rounds** (old 3.1): an evidence rule on shares for two outcomes would slash honest
  validators; a key named by height alone opens while the adversary can still steer the block; the corrupt
  validator signs nothing punishable; the open question whether an adversary that corrupts nobody can expose
  everyone.
- **CometBFT detail** (old 3.3): the step-by-step text of the variant of the six rounds (Appendix A.3 has it in
  two sentences); branch `v1.x` covered by argument.
- **Related work not carried over** (old 5 and 5.1): the ABC++ ratifier as a carrier for shares; client-chosen
  finality and rollback (Orcaella, Lewis-Pye and Roughgarden) and what a released key means above f corruptions;
  the table that sets this paper beside Lie and Marsh, "how the two compose" and the sketch of a quantum
  restatement; Fast Tendermint and its agreement violation; threshold ML-KEM by other routes (Ta et al., Ladon,
  lattice threshold IBE); Shutter, batched threshold encryption, McFly, Cadence, the drand statement on
  quantum-resistant threshold IBE; slashing for early release; the details of Definition 4 of Xiang et al.
- **Proof technique** (old 4.1, 4.3): why a hybrid over slots would be wrong, the fixpoint induction, the field
  as a type with a kernel proof that 3329 is prime, the ten invariant clauses.
- **Motivation** (old 1): the three uses of an outcome as a condition (sealed bids, a fallback instruction, the
  last messages of a multiparty computation).
- **Limits that are about using slot keys, not about release timing**: slashing and bribery; rollback above f
  corruptions; the vote rule needs degree 2f while the companion protocol produces degree f.

## 4. Sentences that depend on work in flight

- **Result 6, Appendix A.7 and the two "none" rows of Table 2 for the vote rule.** They say that the steps to a
  uniform z and to seeded keys are not instantiated for the vote rule or for the other two models. That is
  pending item 4 of the outline notes; when the instantiation lands these sentences and the oracle subsection
  change.
- **Theorem A.11, "the session is a model".** A theory `Composed_Dealt.thy` (theorems
  `dealt_tendermint_int_z_while_undecided` and `..._once_decided_otherwise`: the same bound when the randomness of
  an attempt is what the members deal) is on disk in the session `Release_E2E` since 22 December. No lane report
  describes it and this pass did not read its parent `Dealt_Session`. The paper does not cite it. If it is built
  and reported, the last restriction but one of Theorem A.11 changes.
- **Section 6 "Models and code", Table 2 and the paragraph after it** state difference D1 (the code refuses a
  certificate with 2f + 1 valid votes and one foreign vote) as `docs/CONFORMANCE.md` has it, from a run at an
  earlier commit. A later commit of the shared consensus harness says that a certificate now passes over votes
  that do not belong, and that harness is not yet bound to any model. Recheck before deposit (outline notes,
  pending item 9).
- **Section 3, the pointer to the per-round layer.** "What is proved of it" is, today, one layer secret in the
  random-oracle model and a joint game whose hybrid is split and not bounded (the proof lane's report of 22
  December). The sentence does not say how much is proved, so it survives either outcome; the companion paper's
  text has to carry the statement.
- **The companion titles in the bibliography** are today's. Two of the companions are being rewritten.

## 5. Register pass (22 December, after the abstracts)

The body and both appendices were put into the field's vocabulary; `TERMS.md` has the table. Structure, claims and
numbers are those of the rewrite. Four changes are more than wording.

1. **Result 1 beyond f = 1.** The text said "proved on paper beyond it" for three things at once. Read against the
   abstract model of Appendix A.1: the substitution of Section 2 (groups of f for validators 0 and 1, the f corrupt
   for validator 3) is a proof for f > 1, because every guard of the model is either a condition on one validator's
   own state, which replication keeps, or a count of senders, and any three of the four validators of the figure stand
   for at least 2f + 1. The sentence that says so was made explicit. The step to round-robin proposers and to the
   line-by-line model is two sentences (delay the proposal of an honest-led round until every validator has voted
   nil) and treats neither timers, nor receipt, nor a proposer that receives its own proposal. That is an argument.
   Section 6, Result 1 and Table 2 now say "proved on paper" for f > 1 and "argued" for the other two; Table 2 has a
   row for each and its caption defines "argued".
2. **Restored from the old draft (its 3.1, consequences):** an evidence rule that treats shares for two outcomes of
   one height as proof of misbehaviour would slash honest validators. It follows from the figure: validators 0 and 1
   precommit both u and w.
3. **Mechanized prior art** (from `../PRIOR-ART-MECHANIZED.md`, section 2). Added: the Coq model of Algorand
   (arXiv 1907.05523v2; abstract, the adversary paragraph, the user state with its `corrupt` field and the theorem
   `asynchronous_safety` read in a local copy) as an earlier mechanized agreement proof with corruption in the state;
   the EasyCrypt proofs for stake-based threshold multisignatures (ePrint 2026/3186; abstract and index terms read in
   the local mirror) as the nearest machine-checked cryptographic proof with adaptive corruption. "Our models add
   adaptive corruption" is now relative to the two Tendermint developments, and the novelty paragraph lists adaptive
   corruption as new in this setting. Still unverified: the fault model of the `hvanz/consensus-proofs` development,
   which its front page does not state.
4. **A definition was added** in Section 3: when a decision conflicts with a slot and with a key index. The text
   used "loses" for this without defining it.
