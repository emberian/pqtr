#!/usr/bin/env python3
"""Source-level mutation runs for the code index (src/index.rs, Roster::indexed,
Master::release_indexed, IndexedEquivocation), the Winternitz parameters of src/ots.rs, and
the one-time votes of src/vote.rs. The runner is mutate_tickets.py; this file is the list and
the test targets: the unit tests, tests/indexed.rs and tests/votes.rs.

Usage, in a private copy of the tree with a build directory of its own (see the runner):
    python3 crates/pqtr-sched/research/mutate_codeindex.py [--only NAME[,NAME...]] [--out FILE]
"""
import mutate_tickets as runner

runner.TEST = ["cargo", "test", "--release", "-p", "pqtr-sched", "--lib", "--test", "indexed",
               "--test", "votes", "--no-fail-fast"]
runner.TARGETS = 3

RELEASE = ("        let mut release = self.ticket_release(epoch, tag, &[code.index(id, position)])?;\n"
           "        self.puncture_lane(tag);\n"
           "        if store.persist(&self.export()).is_err() {\n")
VOTE_ERASE = ("        master.puncture(tag);\n"
              "        if position == Position::HANDOVER {\n"
              "            master.puncture_kind(l.chain_id, l.epoch, Kind::Vote);\n"
              "        }\n"
              "        store\n"
              "            .persist(&master.export())\n"
              "            .map_err(|_| Error::NotDurable)?;\n")

# (name, file, old text, new text, what the mutation removes)
runner.MUTATIONS = [
    # The index.
    ("index-points-repeat", "index.rs",
     "            .map(|i| u32::from(evaluate(self.bits, &message, i as u16)))\n",
     "            .map(|i| u32::from(evaluate(self.bits, &message, (i % 16) as u16)))\n",
     "every member has its own point of the field"),
    ("index-closes-at-equality", "index.rs",
     "        self.exposure(corrupt, 1) < t\n",
     "        self.exposure(corrupt, 1) <= t\n",
     "the twin is closed only when the exposed keys are fewer than t"),
    ("index-drops-the-last-symbol", "index.rs",
     "        256usize.div_ceil(usize::from(self.bits))\n",
     "        256 / usize::from(self.bits)\n",
     "the message holds all 256 bits of the identity (the map is injective)"),
    # The roster and the opener.
    ("roster-one-leaf-for-all", "policy.rs",
     "        let checked = members.iter().zip(vector).map(|((c, p), y)| {\n",
     "        let first = vector[0];\n"
     "        let checked = members.iter().zip(vector).map(|((c, p), _)| {\n"
     "            let y = first;\n",
     "each member's key is checked at its own position's leaf"),
    ("roster-indexed-unchecked", "policy.rs",
     "            let ticket = Ticket::new(tag, code.bits(), y)?;\n            p.verify(c, ticket)?;\n",
     "            let ticket = Ticket::new(tag, code.bits(), y)?;\n",
     "every key of an indexed roster is checked against its member's record"),
    ("opener-checks-one-ticket", "envelope.rs",
     "            if let Err(e) = r.check_at(&m.commitment, roster.tag, m.ticket) {\n",
     "            if let Err(e) = r.check_at(&m.commitment, roster.tag, roster.members[0].ticket) {\n",
     "the opener checks a release against the ticket of its own position"),
    # Release with erasure.
    ("indexed-release-no-erasure", "master.rs",
     RELEASE,
     "        let mut release = self.ticket_release(epoch, tag, &[code.index(id, position)])?;\n"
     "        if store.persist(&self.export()).is_err() {\n",
     "the slot's lane is erased when its one leaf is released"),
    ("indexed-release-persists-first", "master.rs",
     RELEASE,
     "        let mut release = self.ticket_release(epoch, tag, &[code.index(id, position)])?;\n"
     "        let durable = store.persist(&self.export());\n"
     "        self.puncture_lane(tag);\n"
     "        if durable.is_err() {\n",
     "the state persisted is the state after the erasure"),
    ("indexed-release-not-persisted", "master.rs",
     "        if store.persist(&self.export()).is_err() {\n            release.cover",
     "        if false {\n            release.cover",
     "a release leaves only once the store confirms the erased state"),
    ("indexed-equivocation-one-leaf", "tickets.rs",
     "        if self.0.ticket.bits != self.1.ticket.bits || self.0.ticket.index == self.1.ticket.index {\n",
     "        if self.0.ticket.bits != self.1.ticket.bits {\n",
     "two openings of one leaf are no evidence"),
    ("cell-indexed-any-space", "reservation.rs",
     "                    RosterName::Indexed { bits, .. } if bits == ticket.bits => {}\n",
     "                    RosterName::Indexed { .. } => {}\n",
     "a cell names the indexed keys of its own ticket space"),
    # Winternitz parameters.
    ("ots-parameter-not-in-seed", "ots.rs",
     "                &[b\"pqtr/v2/ots-public-seed\", &*seed, &[w.log_w() as u8]],\n",
     "                &[b\"pqtr/v2/ots-public-seed\", &*seed],\n",
     "keys of different parameters from one seed have different public seeds"),
    ("ots-chain-count-unchecked", "ots.rs",
     "        if self.chains.len() != self.w.chains() {\n            return None;\n        }\n",
     "",
     "a signature has exactly one value per chain"),
    # Votes.
    ("vote-no-erasure", "vote.rs",
     VOTE_ERASE,
     "        if position == Position::HANDOVER {\n"
     "            master.puncture_kind(l.chain_id, l.epoch, Kind::Vote);\n"
     "        }\n"
     "        store\n"
     "            .persist(&master.export())\n"
     "            .map_err(|_| Error::NotDurable)?;\n",
     "voting at a position erases it"),
    ("vote-not-persisted", "vote.rs",
     VOTE_ERASE,
     "        master.puncture(tag);\n"
     "        if position == Position::HANDOVER {\n"
     "            master.puncture_kind(l.chain_id, l.epoch, Kind::Vote);\n"
     "        }\n"
     "        let _ = &store;\n",
     "a vote leaves only once the erased state is durable"),
    ("handover-keeps-the-epoch", "vote.rs",
     VOTE_ERASE,
     "        master.puncture(tag);\n"
     "        store\n"
     "            .persist(&master.export())\n"
     "            .map_err(|_| Error::NotDurable)?;\n",
     "the handover erases every vote position of the epoch"),
    ("decide-erases-one-position", "vote.rs",
     "        master.puncture_lane(l.tag(any));\n",
     "        master.puncture(l.tag(any));\n",
     "a decided height is erased whole, views never voted in included"),
    ("double-vote-same-digest", "vote.rs",
     "            (Some(a), Some(b)) if a != b => Ok(()),\n",
     "            (Some(_), Some(_)) => Ok(()),\n",
     "two votes on one digest are no evidence"),
    ("vote-body-of-any-kind", "vote.rs",
     "            (Body::Seed(seed), false) => (seed_hash(seed), None),\n",
     "            (Body::Seed(seed), _) => (seed_hash(seed), None),\n",
     "a position takes the body of its own kind"),
    ("vote-parameter-unchecked", "vote.rs",
     "                if signature.w != l.w {\n",
     "                if false {\n",
     "a signed vote is under the layout's Winternitz parameter"),
    ("layout-without-views", "vote.rs",
     "        (1..=MAX_VIEWS).contains(&self.views)\n",
     "        self.views <= MAX_VIEWS\n",
     "a layout has at least one view per height"),
    ("vote-lane-founded", "lanes.rs",
     "            // Vote positions are no lane's outcomes.\n            Kind::Vote => false,\n",
     "",
     "no resolver lane is of the vote kind"),
    ("vote-tags-committed", "master.rs",
     "        if tags.iter().any(|t| t.kind == Kind::Vote) {\n",
     "        if false {\n",
     "the schedule commits no vote position as a slot key"),
    ("vote-tickets-committed", "master.rs",
     "matches!(t.kind, Kind::Aggregate | Kind::Vote)",
     "t.kind == Kind::Aggregate",
     "the schedule commits no ticket space under a vote position"),
    ("vote-tickets", "tickets.rs",
     "            && !matches!(self.tag.kind, Kind::Aggregate | Kind::Vote)\n",
     "            && self.tag.kind != Kind::Aggregate\n",
     "no ticket names a vote position"),
]

if __name__ == "__main__":
    runner.main()
