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
does not compile is reported BROKEN; neither counts as killed.
"""
import argparse
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

M = [
    ("admit-without-context", "src/slot.rs",
     "    book.admit(cell).is_ok()\n        && sealed_under(&cell.ciphertext, &context(&block, j, &ticket.id())) == Ok(true)",
     "    let _ = ticket;\n    book.admit(cell).is_ok()",
     "a_cell_counts_only_for_the_block_its_context_names",
     "a cell is admitted only under the context of its block"),
    ("no-twin-rule", "src/slot.rs",
     "if self.refuse_twins && self.equivocation(b.slot).is_some() {",
     "if false && self.equivocation(b.slot).is_some() {",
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
     "&& r.verify_exact(c, lane(slot), self.bits, &included).is_ok()",
     "&& r.verify(c, lane(slot), self.bits).is_ok() && !included.is_empty()",
     "withholding_is_tolerated_up_to_m_minus_t",
     "only the exact cover of the bitfield counts toward t"),
    ("refused-at-m-minus-t", "src/slot.rs",
     "signers.len() > self.size() - self.t",
     "signers.len() >= self.size() - self.t",
     "withholding_is_tolerated_up_to_m_minus_t",
     "a key-refused block needs more than m - t refusals"),
    ("release-without-erasure", "src/slot.rs",
     ".resolve_tickets(&self.epoch, tag, &seen.included())?",
     ".ticket_release(&self.epoch, tag, &seen.included()).map(Some)?",
     "three_blocks_open_the_seen_tickets_in_ticket_order",
     "a member erases the lane when it releases"),
    ("void-keeps-lane", "src/slot.rs",
     "pub fn void(&mut self, slot: u64) {\n        self.master.puncture_lane(lane(slot));",
     "pub fn void(&mut self, slot: u64) {\n        let _ = slot;",
     "the_circuit_breaker_voids_pending_tickets",
     "the circuit breaker erases the lane"),
    ("rejected-keeps-lane", "src/slot.rs",
     "self.master.puncture_lane(tag);\n            return Ok(Action::Empty);",
     "return Ok(Action::Empty);",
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
]


def run(test, release):
    cmd = ["cargo", "test"] + (["--release"] if release else []) + [test]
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
    print(f"summary: {killed} of {total} mutations killed", flush=True)
    sys.exit(0 if killed == total else 1)


if __name__ == "__main__":
    main()
