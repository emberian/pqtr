# Notes for the rewrite of "When May a Validator Release Its Share?"

Working notes, not part of the paper. "Old draft" is `../main.tex` as it stood when the rewrite was made (19 pages);
it is untouched and still holds the full text of everything listed in section 3. "Theories" are the Isabelle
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

Taken from the old draft or a lane report and not re-read at the source by this rewrite: the layering credit to
the hvanz development; which CometBFT branches have the unlock rule; that the Tendermint header hash covers no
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
9. **The disclosure paragraph** is copied exactly, as instructed. Its first sentence lists the AptosBFT scripts
   and the per-round layer, which the new paper no longer discusses.

## 3. True, in the old draft, and not in the new paper

Each item is in the old draft at the place given; nothing was deleted from the repository.

- **Per-round key layer** (old 3.4, Table 3, Figure 2 row c): construction, tests, byte counts, five statements,
  limits. A second result. It wants its own short note; the new paper gives the pointer that a sender-named slot
  follows the decision rule.
- **Other protocols** (old 3.5, Table 4): AptosBFT, HotStuff-2, Alpenglow. Paper arguments and conjectures.
- **Evidence beside the proof** (old 3.1): replay script for f = 1, 2, 5, 33, 666 with saved output; exhaustive
  search over schedules (old Table 2); the Rust state machine at n = 7; the variant in which honest proposers make
  all six proposals. The argument is in the paper; the tests are in the archive.
- **Consequences of the six rounds** (old 3.1): an evidence rule on shares for two outcomes would slash honest
  validators; a key named by height alone; the corrupt validator signs nothing punishable; the open question
  whether an adversary that corrupts nobody can expose everyone.
- **CometBFT detail** (old 3.3): the vote-extension path at height h + 1; the step-by-step variant of the six
  rounds; branch v1.x covered by argument.
- **Release function** (old 4.5, Theorem 11): soundness, no release below quorum, availability given a correct row
  decoder, and why r forces the quorum of 2f + 1 in the decoder. Belongs with the key's share format, in the
  key-generation paper.
- **Random-oracle statements** (old 4.6, Theorem 12, Corollary 13): rule (b) and both rules in the other two models,
  for the key format with a hash-derived z.
- **Key generation** (old 4.2): the ideal functionality in detail, opened squares, seed expansion as a separate
  step, the modelled session. Result 5 keeps the bounds and their restrictions.
- **Model detail** (old 4.3): the weighted model, the ten invariant clauses and the one that replaces two of them,
  heights as a product, `share_of_another_height_does_not_help`.
- **Related work** (old 5 and 5.1): time-lapse cryptography and tlock, encrypted mempools and batched threshold
  encryption, threshold ML-KEM, release without a shared key, Lie and Marsh with the comparison table, the ABC++
  ratifier, flexible consensus and rollback, models of Tendermint, mechanized cryptography, the quantum
  restatement. Also the positioning against pairing-based quorum release and the Ferveo design.
- **Limits that are about using slot keys, not about release timing**: a slot key opens everything sealed to the
  slot; slashing and bribery; rollback above f corruptions; no public value binds the 34 extra elements; rule (b)
  needs degree 2f while the companion protocol produces degree f.
