# Lane `substrate`: a green tree, the audit's substrate findings, a durable puncture

22–23 December 2026. Brief: make the tree green by triaging the uncommitted work of two stopped
lanes (`migrate`, `conformance2`); fix the audit's findings in the shared code (each reproduced by
a test that fails first); build one facility that makes a puncture durable before the message that
depends on it leaves, and fix the C1 ratchet that restarts at index zero with it. The audit is
`carbon-xray-pqtr-2026-12-23.md`, section 2C (and 2B item 4 for C1-1).

This file is written as the work goes. A section marked *in progress* is not finished.

## 1. The tree

### What was in the working tree

- **pqtr-tske**: byte for byte the `migrate` branch's commit 0c7e5ec (release on pqtr-bft,
  generation posts under `pqtr_core::auth`), plus its measurements and README. Its tests passed
  (82).
- **pqtr-mpc**: a migration onto pqtr-bft that the lane's report called "not started", in fact
  written and compiling, with two failing tests. Both failures were defects of the code, not of
  the tests (below).
- **pqtr-conformance**: new bindings for pqtr-bft (`bft_machine`, `bft_cert`), the dispute, Route
  M and C1 decoding, all compiling; the bindings of the deleted pqtr-tske node and of pqtr-mpc's
  deleted certificate types no longer compiled.
- A warning in committed pqtr-c1 (five fields of the corruption view never read) that failed the
  `check` stage by itself.

### What was done

1. **pqtr-mpc's harness started too early.** `Harness::new` started the nodes, and a node that
   starts proposes at once: height 1 was proposed with outcome 0 before `finalize_outcome` set the
   winner. The test whose winner was 0 passed by luck; the one whose winner was 1 failed. The
   nodes now start on the first `finalize_outcome`.
2. **pqtr-mpc named no corrupt seat whose number was high.** `Releaser` opened a slot as soon as
   it had read 2f + 1 RATIFYs of a block. A block's record is in seat order, so with five corrupt
   seats numbered 11 to 15 out of 16, the key opened on seats 0 to 10 and the rest were never
   looked at. It now reads a block's whole record before opening, keeps the RATIFYs that opened
   the key, and judges any share of that slot recorded later against them. New test:
   `a_bad_share_recorded_after_the_key_opened_is_evidence` (a seat silent at its height signs a
   shifted share later; every honest node names it; its true share names nobody).
3. **Conformance.** `tendermint`, `tm/`, `coupling_cert` and `coupling_release` bound code that
   no longer exists and are removed; `bft_machine` and `bft_cert` bind pqtr-bft in their place.
   `tske_share` and `tske_util` were ported to `ShareBook::take`. `docs/CONFORMANCE.md` says row by
   row what is bound now: nothing in the consensus section compares yet, because the tree holds no
   exported model (`model/` has only its manifests; the export of 22 December failed for want of a
   HOL-Analysis heap). The release-rule binding (`coupling_release`) is not yet ported onto
   pqtr-bft.
4. **pqtr-c1.** `c1a_view_after_a_session_holds_its_pool_share_only` reads every field of the
   corruption view after a Prep session.
5. Lock files: pqtr-bft added to its new dependents, offline, nothing else moved.

Commits: `fd9d8a3` (the migration), `045775c` (conformance), and the stopped `mpc-proof5` lane's
paper notes. **Gate:** `scripts/check-all.sh check lints mutations` on a `git archive` of HEAD,
on the build box: 37 of 37 rows ok.

Left in the working tree on purpose: `crates/pqtr-conformance/model/` (manifests of an export
that produced no files; committing them would describe files that do not exist).

## 2. The audit's findings in the shared code (*in progress*)

Every finding below was first reproduced by a test that fails on the code before the fix; the
test names are given. Mutation entries were added for every new check and run on the build box.

### pqtr-tske's release on the harness (MIG-1, 2, 3, 5; commit `7b0f8e3`)

- **MIG-1, shares dropped by age.** The application dropped the shares it had read for a slot
  `late` heights after the slot's height. But a validator that receives a pool after the slot's
  height was decided releases its share in its *next* RATIFY, whatever the height, so one slot's
  shares can go on record any distance apart, and the dropped ones never come back. Test
  `shares_recorded_far_apart_in_height_still_open_the_slot`: four seats release at height 2,
  three after height 8; before, the slot never opened. The shares now stay until the slot opens.
  Memory is bounded by the pools held (at most one share per seat and slot).
- **MIG-2, a RATIFY of another chain read too early.** A RATIFY that carries a share and states
  another digest is evidence only with a certificate of its height on record, and the RATIFYs
  that make that certificate can be recorded after it. It was judged once, when read. Test
  `a_ratify_of_another_chain_recorded_before_the_certificate_is_evidence`. It is now held until the
  certificate is on record at quorum, or until block h + `late`, after which no RATIFY of height h
  can be recorded.
- **MIG-3, a bad share inside a layer.** A precommit's layer that opened with a share that is not
  the committed one was passed over. New evidence `BadLayer` (the vote, the block, the sealing
  key, which share): the key opens the layer for anyone, the share fails `verify_share` with
  `ReleaseError::Share`, the vote's signature is its seat's. In
  `the_slow_path_releases_after_the_decision_when_too_few_layers_are_valid`, every honest node now
  convicts the corrupt seat, and an honest seat's layer opened with its own key, or the corrupt
  seat's evidence with a broken signature, convicts nobody.
- **MIG-5, a tag used twice.** The board transcript's seed in `sim.rs` used the round keys' tag.
  There is no observable effect (that seed salts nothing for broadcasts, and the inputs differ in
  length), so no test can fail first; it has its own tag now, and the generation digest is
  unchanged.
- **MIG-4** (the release state is not durable) is taken up with the durable puncture, section 3.

### Authentication layer and rounds (AUTH-1, AUTH-2, NET-1; commit `21400a9`)

- **AUTH-1, two groups for one recipient.** The group node did not name its recipient and the top
  tree did not order recipients, so a sender could put two groups for Bob under one signed root:
  deliver one as everything it sent Bob, and later open a message of the other to a judge, with
  no two statements and no two bodies at one address. Test
  `auth_one_group_per_recipient_under_a_root`, written with the old hash functions, failed. Now
  the group node names its recipient, and each node of the top tree names the least and greatest
  recipient below it; a path checks at every node that the left side's recipients are below the
  right side's. Working out the mutation list showed that this order check is not enough by
  itself. A sibling's least recipient must also be checked to be no greater than its greatest,
  on both sides. Otherwise a path's own interval can stop containing its recipient, and two
  groups of one recipient fit under one root. `auth_malformed_sibling_bounds_are_refused` builds,
  for each of the two bounds checks, a root that only that check refuses. The cost is 8 bytes per
  sibling of a group's path. An opening now also shows a third party the bounding recipients of
  its path's siblings; `docs/authentication-layer.md` says so.
- **AUTH-2, a signature thrown away.** A statement first admitted from a certificate has no
  signature; when the signed statement came later, `admit` answered "known" and kept nothing, so
  no proof or `DoubleRoot` evidence could ever be made for it
  (`auth_a_signature_shown_after_a_certificate_is_kept`). It now keeps the verified signature. The
  only production caller, pqtr-net's rounds, held the RATIFY's signature and discarded it by
  calling `admit_attested`; it now calls `admit_checked` (the block's validity has verified it),
  and its committee test checks that every message read is a proof that verifies.
- **NET-1, a round erased by one proposer.** A round ended at block r + 2 whatever it recorded,
  and its early frames were purged there. A corrupt proposer that recorded no RATIFY erased the
  round for everybody. The test
  `a_proposer_that_records_nothing_or_some_does_not_end_a_round`, on pqtr-bft's simulator with
  seat 2 corrupt as proposer of height 2, showed that every honest seat read nothing. The rule
  now lives in one place, `pqtr_bft::chain::Chain::closed(h)`: the RATIFYs of height h are closed
  once every seat's are on record, or once a quorum's are and the chain is two blocks past h, or
  once no later block can record one. A round ends at the first block at which its height is
  closed, and rounds end in order. With honest proposers (who wait for all RATIFYs) that is still
  block r + 2. Leaving out an honest seat now takes the proposers of both r + 2 and r + 3, and
  leaves out at most the seats outside a quorum. I did not find a deterministic rule that
  excludes nobody without letting f silent seats stretch every round to `late` heights. The
  quorum-from-the-second-block rule is the one I would defend: its worst case is the f-crash case
  that protocols on rounds must tolerate anyway. pqtr-tske's generation simulator had the same
  one-block read and uses the same rule now.

Mutation runs: pqtr-core's auth list 58 of 58 killed (its runner had been broken by the workspace
lint table and is fixed); pqtr-bft's four entries for `Chain::closed` killed, after a fifth that
survived exposed an early return that could never change the answer, which is removed; pqtr-tske's
six new entries killed.

## 3. A puncture that is durable before the message leaves (*in progress*)
