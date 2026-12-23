#!/usr/bin/env python3
"""Source mutations of the prototype: each one removes a mechanism, and a
named test must then fail.

Run from the crate directory:
    python3 -I scripts/mutate.py [--only NAME,...] [--release]
Each mutation edits one file in place, runs `cargo test` with the named
test as filter, and restores the file (compared byte for byte). The test
profile is the default because it rebuilds in seconds; --release uses the
profile of the other runs. A
mutation whose text is not found exactly once is reported STALE; one that
does not compile is reported BROKEN; neither counts as killed. When the
run ends this crate's build products are removed, so that no mutant's
binary is taken for a fresh one.
"""
import argparse
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

M = [
    # Construction S (`srpw`) mempool binding (`src/srpw_mempool.rs`).
    ("srpw-empty-slot-consumes-batch", "src/srpw_mempool.rs",
     "        if included.is_empty() {\n            // Non-empty batch indexing: 0 seen tickets -> 0 consumed pairs, 0 bytes!\n            return Ok(SrpwAction::Empty);\n        }",
     "        if included.is_empty() {\n            self.secrets.remove(&view.next_batch);\n            return Ok(SrpwAction::Empty);\n        }",
     "empty_slots_consume_zero_pairs_and_carry_zero_bytes_in_row_ii",
     "an empty slot consumes zero registered pairs"),
    ("srpw-accept-unverified-release", "src/srpw_mempool.rs",
     "                && sr.verify(&self.verifiers[sr.position].1)",
     "",
     "searched_twin_block_stays_closed_and_member_restart_is_durable",
     "only releases signed for the block and batch count"),
    ("srpw-skip-etx-signature", "src/srpw_mempool.rs",
     "            if etx.block != block || etx.index != j || !etx.valid(chain) {\n                return Err(VerifyBlockError::InvalidEtx(j));\n            }",
     "            if false {\n                return Err(VerifyBlockError::InvalidEtx(j));\n            }",
     "buy_every_ticket_and_spoil_all_ciphertexts",
     "the validator checks every seen ticket's one-time signature"),
    ("srpw-late-bitfield-opens", "src/srpw_mempool.rs",
     "        Some(Succession::VoidRefunded { .. }) => Err(VerifyBlockError::NotAdjacent),\n        Some(Succession::Pending) | None => Err(VerifyBlockError::Chain),\n    }\n}\n\n/// Every ticket",
     "        Some(Succession::VoidRefunded { child }) => chain\n            .get(&child)\n            .and_then(|c| c.seen.as_ref())\n            .filter(|s| s.block == block)\n            .ok_or(VerifyBlockError::NotAdjacent),\n        Some(Succession::Pending) | None => Err(VerifyBlockError::Chain),\n    }\n}\n\n/// Every ticket",
     "a_late_bitfield_voids_and_refunds_so_a_reader_of_the_plaintext_cannot_front_run",
     "a bitfield that skipped a slot opens nothing"),
    ("srpw-void-keeps-the-pair", "src/srpw_mempool.rs",
     "            if !b.tickets.is_empty() && self.secrets.remove(&view.next_batch).is_some() {",
     "            if !b.tickets.is_empty() && self.secrets.contains_key(&view.next_batch) && false {",
     "a_late_bitfield_voids_and_refunds_so_a_reader_of_the_plaintext_cannot_front_run",
     "a member erases the pair of a batch voided at consensus"),
    ("srpw-evidence-over-the-reservation", "src/srpw_mempool.rs",
     "        if bytes > self.evidence_cap {",
     "        if false {",
     "rom_compact_opens_under_both_validators_with_a_key_set_or_a_proof",
     "a key set or proof longer than every ticket reserved is refused"),
    ("srpw-statement-of-another-slot", "src/srpw_mempool.rs",
     "            || st.slot != b.slot\n",
     "",
     "rom_compact_opens_under_both_validators_with_a_key_set_or_a_proof",
     "the opening's statement names the ticket block's slot"),
    ("srpw-ordinary-before-a-due-batch", "src/srpw_rules.rs",
     "                if let Some(missing) = dues.get(next) {\n                    return Err(OrderError::Missing(*missing));\n                }",
     "                let _ = dues.get(next);",
     "after_a_rejected_payload_the_next_one_executes_both_batches_first",
     "no ordinary transaction runs ahead of a due batch"),
    ("srpw-rejected-payload-drops-its-batch", "src/srpw_rules.rs",
     "                    _ => BTreeSet::new(),\n                };",
     "                    _ => due(chain, ledger, p.parent).into_iter().collect(),\n                };",
     "after_a_rejected_payload_the_next_one_executes_both_batches_first",
     "the batch a rejected payload was to execute stays due"),
    ("srpw-refusal-shown-again", "src/srpw_rules.rs",
     "                    .find(|r| r.anchor != parent || r.block != *block)",
     "                    .find(|r| r.block != *block)",
     "after_a_rejected_payload_the_next_one_executes_both_batches_first",
     "a refusal counts only in a block built on the block it was made at"),
    # The code-indexed binding.
    ("indexed-member-releases-a-cover", "src/slot.rs",
     "        if let Some((code, position)) = self.index {\n",
     "        if let Some((code, position)) = None::<(CodeIndex, usize)> {\n",
     "a_restarted_member_does_not_release_twice",
     "a member of the code-indexed binding releases its one leaf for the block"),
    ("indexed-committee-seals-to-a-ticket", "src/slot.rs",
     "            Some(code) => Access::indexed_threshold(lane(slot), code, block, self.t, &pairs),\n",
     "            Some(_) => Access::ticket_threshold(Ticket::new(lane(slot), self.bits, index)?, self.t, &pairs),\n",
     "the_searched_twin_stays_closed_under_the_code_index",
     "a sender under the code index seals to each member's own leaf"),
    ("indexed-releasers-take-a-cover", "src/slot.rs",
     "                        Some(code) => vec![code.index(block, i)],\n",
     "                        Some(_) => included.clone(),\n",
     "a_restarted_member_does_not_release_twice",
     "the key part counts a member's release only if it is the member's leaf for the block"),
    ("indexed-committee-any-order", "src/slot.rs",
     "                .any(|(i, m)| m.index != Some((code, i)))\n",
     "                .any(|(_, m)| m.index.is_none())\n",
     "an_indexed_committee_is_in_position_order",
     "the committee's order is the members' positions"),
    ("indexed-empty-slot-kept", "src/slot.rs",
     "            if seen.included().is_empty() {\n                self.master.puncture_lane(self.tag(slot));\n",
     "            if seen.included().is_empty() {\n",
     "an_indexed_committee_is_in_position_order",
     "a slot with nothing seen is erased all the same"),
    ("admit-without-context", "src/slot.rs",
     "        && cell.verify().is_ok()\n        && sealed_under(&cell.ciphertext, &context(&block, j, &ticket.id())) == Ok(true)",
     "        && cell.verify().is_ok()",
     "a_cell_counts_only_for_the_block_its_context_names",
     "a cell is admitted only under the context of its block"),
    ("admit-any-holder", "src/slot.rs",
     "    reservation(b.slot, bits, j, ticket.holder) == Ok(cell.reservation)\n        && cell.verify().is_ok()",
     "    let _ = (bits, ticket.holder);\n    cell.verify().is_ok()",
     "a_cell_counts_only_for_the_block_its_context_names",
     "a cell is admitted only for the holder the block lists"),
    ("release-on-any-cell", "src/slot.rs",
     "                .filter(|c| admits(view.chain, bits, block, c))\n",
     "",
     "a_member_releases_only_with_a_valid_cell_for_every_seen_ticket",
     "a member releases only on cells that are valid for this block"),
    ("release-without-a-cell", "src/slot.rs",
     "                return Ok(None);",
     "                continue;",
     "a_member_releases_only_with_a_valid_cell_for_every_seen_ticket",
     "a member releases only if it holds a cell for every seen ticket"),
    ("no-twin-rule", "src/slot.rs",
     "if self.refuse_twins && self.equivocation(slot).is_some() {",
     "if false && self.equivocation(slot).is_some() {",
     "members_that_hold_both_blocks_of_a_slot_refuse_it_for_good",
     "a member with two headers of a slot refuses the slot"),
    ("release-unconfirmed", "src/slot.rs",
     "if !view.confirmed.contains(&child) {",
     "if false {",
     "three_blocks_open_the_seen_tickets_in_ticket_order",
     "no release before the child is confirmed"),
    ("accept-any-bitfield", "src/slot.rs",
     "if !seen_valid(&seen.bits, &allowed) {",
     "if false {",
     "a_ticket_that_was_not_seen_stays_sealed",
     "no release for a bitfield the member's votes do not allow"),
    ("release-off-chain", "src/slot.rs",
     "if !view.chain.contains(view.head, block) {",
     "if false {",
     "a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed",
     "no release for a block that is not on the member's chain"),
    ("keep-orphaned-lanes", "src/slot.rs",
     "if chain.at_slot(finalized, slot).is_none() {",
     "if false {",
     "a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed",
     "finality erases the lane of an empty slot"),
    ("count-any-cover", "src/slot.rs",
     "&& r.verify_exact(c, lane(slot), self.bits, &expected).is_ok()",
     "&& r.verify(c, lane(slot), self.bits).is_ok() && !expected.is_empty()",
     "withholding_is_tolerated_up_to_m_minus_t",
     "only the exact cover of the bitfield counts toward t"),
    ("refused-at-m-minus-t", "src/slot.rs",
     "signers.len() > self.size() - self.t",
     "signers.len() >= self.size() - self.t",
     "withholding_is_tolerated_up_to_m_minus_t",
     "a key-refused block needs more than m - t refusals"),
    ("release-without-erasure", "src/slot.rs",
     "match self.master.resolve_tickets(&self.epoch, &decision)? {",
     "match self.master.ticket_release(&self.epoch, decision.tag(), decision.included().unwrap()).map(Some)? {",
     "three_blocks_open_the_seen_tickets_in_ticket_order",
     "a member erases the lane when it releases"),
    ("void-keeps-lane", "src/slot.rs",
     "pub fn void(&mut self, slot: u64) {\n        self.master.puncture_lane(self.tag(slot));",
     "pub fn void(&mut self, slot: u64) {\n        let _ = slot;",
     "the_circuit_breaker_voids_pending_tickets",
     "the circuit breaker erases the lane"),
    ("rejected-keeps-lane", "src/slot.rs",
     "                self.master.puncture_lane(self.tag(slot));\n                return Ok(Action::Empty);",
     "                let _ = slot;\n                return Ok(Action::Empty);",
     "a_rejected_payload_voids_its_tickets",
     "a rejected payload erases the lane"),
    ("vote-bound-must", "src/chain.rs",
     "if 5 * seen > 4 * committee {",
     "if 5 * seen >= 4 * committee {",
     "vote_bounds_at_the_edges",
     "more than 80% for a forced bit"),
    ("vote-bound-must-not", "src/chain.rs",
     "} else if 5 * seen < 2 * committee {",
     "} else if 5 * seen <= 2 * committee {",
     "vote_bounds_at_the_edges",
     "fewer than 40% for a forbidden bit"),
    ("etx-signature-without-block", "src/chain.rs",
     "            ETX,\n            &context(block, index, ticket),",
     "            ETX,\n            ticket,\n            &[(block[0] & 0) | (index as u8 & 0)],",
     "the_winning_twin_does_not_open_the_ticket_of_the_losing_one",
     "the spending key signs the block and the index"),
    ("pad-without-label-check", "src/shares.rs",
     "if head[MAGIC.len()..MAGIC.len() + 32] != *label {",
     "if false {",
     "a_pad_for_one_block_opens_nothing_sealed_for_its_twin",
     "a member refuses a ciphertext under another label"),
    ("pad-ignores-header", "src/shares.rs",
     'x(&[b"ef/pad", ss, head, &(position as u32).to_le_bytes()])',
     'x(&[b"ef/pad", ss, &[head[0] & 0], &(position as u32).to_le_bytes()])',
     "a_pad_for_one_block_opens_nothing_sealed_for_its_twin",
     "the pad is a function of the header"),
    ("open-without-reencryption", "src/shares.rs",
     "if again != ciphertext {",
     "if false {",
     "a_sender_cannot_split_openers",
     "an opener rebuilds the ciphertext from K"),
    ("pad-hash-unchecked", "src/shares.rs",
     "if pad_hash(&pad, &head, i) != w[KEM + 32..] || points",
     "if points",
     "t_pads_open_and_a_wrong_pad_names_its_member",
     "a pad counts only if it matches its hash"),
    ("ticket-key-ignores-ticket", "src/ticketbound.rs",
     'shake256(&[b"ef/ticket-key", &lane.seed, ticket], &mut *secret);',
     'shake256(&[b"ef/ticket-key", &lane.seed, &[ticket[0] & 0]], &mut *secret);',
     "the_winning_twin_does_not_open_the_ticket_of_the_losing_one",
     "a ticket's key is a function of the ticket"),
    ("stamp-for-any-ticket", "src/ticketbound.rs",
     "            || self.ticket != *ticket\n",
     "",
     "a_stamp_is_checked_and_a_losing_release_names_its_member",
     "a stamp is for the ticket it is used with"),
    ("stamp-unsigned", "src/ticketbound.rs",
     "            || !signer.verify(\n                STAMP,\n                &Self::digest(self.window, &self.ticket, &self.commitment),\n                &self.signature,\n            )\n",
     "            || signer.bytes().is_empty()\n",
     "a_stamp_is_checked_and_a_losing_release_names_its_member",
     "a stamp is signed by its member"),
    ("losing-release-ignores-seen", "src/ticketbound.rs",
     "        if seen {\n            return Err(Error::NotExcluded);",
     "        if false && seen {\n            return Err(Error::NotExcluded);",
     "a_stamp_is_checked_and_a_losing_release_names_its_member",
     "a release for a seen ticket is no evidence"),
    ("window-not-erased", "src/ticketbound.rs",
     "pub fn close(&mut self, w: u64) {\n        self.master.puncture_lane(window(w));",
     "pub fn close(&mut self, w: u64) {\n        let _ = w;",
     "the_winning_twin_does_not_open_the_ticket_of_the_losing_one",
     "closing a window erases its secret"),
    # private: delivery
    ("pk-pad-ignores-header", "src/private.rs",
     '        b"ef/private/transport",\n        ss,\n        head,',
     '        b"ef/private/transport",\n        ss,\n        &[head[0] & 0],',
     "the_transport_pad_is_bound_to_the_header",
     "the transport pad is a function of the signed header"),
    ("pk-pad-ignores-position", "src/private.rs",
     "        &le(position),\n        &sha3_256(&[ct]),",
     "        &le(position * 0),\n        &sha3_256(&[ct]),",
     "the_transport_pad_is_bound_to_the_header",
     "the transport pad is a function of the position"),
    ("pk-accept-any-position", "src/private.rs",
     "if d.part.position as usize != self.position {",
     "if false {",
     "a_bad_delivery_is_rejected_before_anything_is_stored",
     "a member takes only a delivery for its own position"),
    ("pk-header-any-label", "src/private.rs",
     "if self.head[..PRE] != prefix(&label, t, n)[..] {",
     "if false {",
     "a_bad_delivery_is_rejected_before_anything_is_stored",
     "the signed header names the context of its block, index and ticket, and the committee's (t, n)"),
    ("pk-header-unsigned", "src/private.rs",
     "        if !self\n            .signature\n            .verify(&ticket.holder, &etx_digest(&self.head, &self.rest))\n        {",
     "        if false {",
     "a_bad_delivery_is_rejected_before_anything_is_stored",
     "a delivery counts only under the ticket holder's signature"),
    ("pk-signature-without-header", "src/private.rs",
     "sha3_256(&[ETX, &sha3_256(&[head]), rest])",
     "sha3_256(&[ETX, &[head[0] & 0], rest])",
     "a_bad_delivery_is_rejected_before_anything_is_stored",
     "the holder signs the header, and with it the root"),
    ("pk-signature-without-rest", "src/private.rs",
     "sha3_256(&[ETX, &sha3_256(&[head]), rest])",
     "sha3_256(&[ETX, &sha3_256(&[head]), &[rest[0] & 0]])",
     "a_bad_delivery_is_rejected_before_anything_is_stored",
     "the holder signs the wraps and the body"),
    ("pk-store-unchecked-key", "src/private.rs",
     "if !on_path(&head[PRE..], n, self.position, leaf, &d.part.path) {",
     "if false && !on_path(&head[PRE..], n, self.position, leaf, &d.part.path) {",
     "a_bad_delivery_is_rejected_before_anything_is_stored",
     "a member stores a key only if its path leads to the signed root"),
    ("pk-store-unchecked-key-twin", "src/private.rs",
     "if !on_path(&head[PRE..], n, self.position, leaf, &d.part.path) {",
     "if false && !on_path(&head[PRE..], n, self.position, leaf, &d.part.path) {",
     "the_block_that_wins_a_slot_does_not_open_its_twin",
     "a delivery replayed under another header is not stored"),
    ("pk-accept-duplicate", "src/private.rs",
     "if self.held.contains_key(&label) {",
     "if false {",
     "a_bad_delivery_is_rejected_before_anything_is_stored",
     "one key per context: a second delivery does not replace the first"),
    # private: release
    ("pk-release-off-chain", "src/slot.rs",
     "if !view.chain.contains(view.head, block) {",
     "if false {",
     "the_block_that_wins_a_slot_does_not_open_its_twin",
     "no answer for a block that is not on the member's chain"),
    ("pk-release-unconfirmed", "src/slot.rs",
     "if !view.confirmed.contains(&child) {",
     "if false {",
     "seen_tickets_open_with_t_of_n_and_the_block_carries_one_key",
     "no answer before the child is confirmed"),
    ("pk-accept-any-bitfield", "src/slot.rs",
     "if !seen_valid(&seen.bits, &allowed) {",
     "if false {",
     "a_ticket_that_was_not_seen_is_never_answered",
     "no answer for a bitfield the member's votes do not allow"),
    ("pk-hold-unchecked", "src/private.rs",
     "if have < panel.hold {",
     "if false && have < panel.hold {",
     "members_without_their_delivery_are_tolerated_up_to_n_minus_t",
     "a ticket that fewer than `hold` members hold must not be seen"),
    ("pk-holding-unsigned", "src/private.rs",
     "if h.block == *block && h.held.len() == tickets && self.holding_valid(h) {",
     "if h.block == *block && h.held.len() == tickets {",
     "members_without_their_delivery_are_tolerated_up_to_n_minus_t",
     "a holding counts only under its member's signature"),
    ("pk-answer-unseen-tickets", "src/private.rs",
     "        for &j in &included {\n            let label = Self::label(view.chain, &block, j).ok_or(Error::Unknown)?;",
     "        for j in 0..seen.bits.len() as u32 {\n            let label = Self::label(view.chain, &block, j).ok_or(Error::Unknown)?;",
     "a_ticket_that_was_not_seen_is_never_answered",
     "a member signs the keys of the seen tickets only"),
    ("pk-answer-keeps-keys", "src/private.rs",
     "        self.held.retain(|_, h| h.slot != slot);\n        self.member.void(slot);",
     "        self.member.void(slot);",
     "the_block_that_wins_a_slot_does_not_open_its_twin",
     "answering erases every other key of the slot"),
    ("pk-answer-keeps-lane", "src/private.rs",
     "        self.held.retain(|_, h| h.slot != slot);\n        self.member.void(slot);",
     "        self.held.retain(|_, h| h.slot != slot);",
     "the_block_that_wins_a_slot_does_not_open_its_twin",
     "answering erases the lane that could decapsulate a delivery again"),
    ("pk-finality-keeps-keys", "src/private.rs",
     ".retain(|_, h| h.slot > last || chain.contains(finalized, h.block));",
     ".retain(|_, h| h.slot > last || chain.contains(finalized, h.block) || true);",
     "finality_a_void_and_a_rejected_payload_erase_what_was_delivered",
     "finality erases the keys of blocks that lost"),
    # private: opening
    ("pk-open-without-rebuild", "src/private.rs",
     "if d.public != public {",
     "if false {",
     "a_sender_cannot_split_openers",
     "whoever holds K rebuilds the ciphertext and compares"),
    ("pk-open-any-path", "src/private.rs",
     "on_path(root, n, *i, leaf(&pre, *i, key), path)",
     "*i < n && path.len() == depth(n)",
     "a_wrong_key_is_skipped_by_its_path",
     "a proved key counts only if its path leads to the root"),
    ("pk-open-counts-a-member-twice", "src/private.rs",
     "if i >= n || points.iter().any(|p| p.0 == (i + 1) as u16) {",
     "if i >= n {",
     "a_wrong_key_is_skipped_by_its_path",
     "t keys are keys of t members"),
    ("pk-key-under-any-name", "src/private.rs",
     ".filter(|r| r.block == *block && self.response_valid(r))",
     ".filter(|r| r.block == *block)",
     "a_signed_key_for_a_block_that_lost_names_its_member_and_no_honest_one",
     "a key is taken only under its member's signature"),
    # private: evidence
    ("pk-evidence-ignores-seen", "src/private.rs",
     "        if seen {\n            return Err(Error::NotExcluded);\n        }\n        Ok(self.response.member)",
     "        if false && seen {\n            return Err(Error::NotExcluded);\n        }\n        Ok(self.response.member)",
     "a_signed_key_for_a_block_that_lost_names_its_member_and_no_honest_one",
     "a key for a seen ticket is no evidence"),
    ("pk-evidence-unsigned", "src/private.rs",
     "if !panel.response_valid(&self.response) {",
     "if false {",
     "a_signed_key_for_a_block_that_lost_names_its_member_and_no_honest_one",
     "a key names a member only under that member's signature"),
    ("pk-evidence-any-key", "src/private.rs",
     "if !on_path(&head[PRE..], n, position, leaf, &self.path) {",
     "if false && !on_path(&head[PRE..], n, position, leaf, &self.path) {",
     "a_signed_key_for_a_block_that_lost_names_its_member_and_no_honest_one",
     "the signed key is the one the ticket's header commits to for that member"),
    ("pk-withheld-ignores-holding", "src/private.rs",
     ".find(|&&j| h.held.get(j as usize) == Some(&true) && r.key(j).is_none())",
     ".find(|&&j| r.key(j).is_none())",
     "members_without_their_delivery_are_tolerated_up_to_n_minus_t",
     "a member is named for a missing key only if it said it held it"),
    # keys that decapsulate are keys of sealed lanes
    ("sealed-member-commits-seeds", "src/slot.rs",
     "        Self::of_kind(Kind::Sealed, id, slots, bits)",
     "        Self::of_kind(Kind::OwnChain, id, slots, bits)",
     "pad_keys_commit_no_seed_and_released_keys_answer_no_pad",
     "the lanes whose keys answer pads and deliveries commit no seed"),
    ("pad-from-a-released-lane", "src/slot.rs",
     "        self.master\n            .sealed_seed(&self.epoch, Ticket::new(tag, bits, index)?)",
     "        if tag.kind != Kind::Sealed {\n"
     "            return self.leak(slot, &[index])?.seed(index).ok_or(Error::NotIncluded);\n        }\n"
     "        self.master\n            .sealed_seed(&self.epoch, Ticket::new(tag, bits, index)?)",
     "pad_keys_commit_no_seed_and_released_keys_answer_no_pad",
     "a key whose seed is committed and may be released answers no decapsulation"),
    ("keeper-of-released-lanes", "src/private.rs",
     "        assert!(member.is_sealed(), \"a keeper's lanes are sealed\");\n",
     "",
     "a_keeper_of_released_lanes_is_refused",
     "a keeper's lanes are sealed"),
    ("pk-bad-without-proof", "src/private.rs",
     "            Outcome::Bad(keys) => match open_proved(&etx.ciphertext, &label, t, n, keys) {",
     "            Outcome::Bad(keys) => match open(&etx.ciphertext, &label, t, n, &keys.iter().map(|(i, k, _)| (*i, *k)).collect::<Vec<_>>()) {",
     "seen_tickets_open_with_t_of_n_and_the_block_carries_one_key",
     "a ciphertext is held to be badly made only on t keys with paths"),
]


def run(test, release):
    cmd = ["cargo", "test", "--lib", "--tests"] + (["--release"] if release else []) + [test]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if "could not compile" in out or "error[" in out or "error:" in out and "test failed" not in out:
        return "BROKEN", out
    if p.returncode != 0 and "FAILED" in out:
        failed = sorted({l.split()[1] for l in out.splitlines()
                         if l.startswith("test ") and l.rstrip().endswith("FAILED")})
        return "KILLED", ", ".join(failed)
    if "1 passed" in out or " passed" in out:
        return "SURVIVED", ""
    return "BROKEN", out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--release", action="store_true")
    args = ap.parse_args()
    only = set(filter(None, args.only.split(",")))
    killed = total = 0
    for name, rel, old, new, test, what in M:
        if only and name not in only:
            continue
        total += 1
        path = ROOT / rel
        original = path.read_bytes()
        text = original.decode()
        if text.count(old) != 1:
            print(f"{name}: STALE ({text.count(old)} matches) ({what})", flush=True)
            continue
        try:
            path.write_text(text.replace(old, new))
            verdict, detail = run(test, args.release)
        finally:
            path.write_bytes(original)
        assert path.read_bytes() == original
        if verdict == "KILLED":
            killed += 1
            print(f"{name}: KILLED by {detail} ({what})", flush=True)
        elif verdict == "SURVIVED":
            print(f"{name}: SURVIVED {test} ({what})", flush=True)
        else:
            print(f"{name}: BROKEN ({what})\n{detail[-1500:]}", flush=True)
    # The last build is a mutant's. A restored file is newer than it, so
    # cargo rebuilds; but a tool that copies the sources back with their
    # old times (rsync -a) makes the mutant look fresh. Remove it.
    subprocess.run(["cargo", "clean", "-p", "ef-mempool-a"], cwd=ROOT, capture_output=True)
    print(f"summary: {killed} of {total} mutations killed", flush=True)
    sys.exit(0 if killed == total else 1)


if __name__ == "__main__":
    main()
