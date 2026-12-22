#!/usr/bin/env python3
"""Remove one security mechanism at a time and run the tests meant to notice.

Run from the workspace root: python3 -I crates/pqtr-tske/research/mutations.py
Arguments that do not start with "--" select entries whose name contains one
of them. --shard=I/N runs every Nth entry starting at the Ith, so that N
copies of the tree, each with its own target directory, share the list.
Each entry is (name, file, text to replace, replacement, test filters). The
source file is restored after every run, also on error. A mutation is
"killed" when at least one of its tests fails. A run in which no test ran
(cargo could not start, or no test matched) is reported as NO RUN, never as
survived.
"""
import subprocess, sys, re, os

SRC = "crates/pqtr-tske/src/"

RELEASE_ON_PRECOMMIT = """                        self.vote_with_layer(VoteKind::Precommit, Some(id), layer, out);
                        let voted = p.block.clone();
                        let mut books = std::mem::take(&mut self.books);
                        for book in &mut books {
                            let slots: Vec<(usize, u32)> =
                                book.setup.slots_of_round(voted.height).map(|(i, s)| (i, s.outcome)).collect();
                            for (i, outcome) in slots {
                                if outcome == voted.outcome {
                                    if let Some(r) = book.release(&self.key, i, id, [0; 32]) {
                                        out.push(Msg::Release(r));
                                    }
                                }
                            }
                        }
                        self.books = books;
"""

MUTATIONS = [
    ("projection norm bound not checked", "dkg.rs", ".sum::<u64>() > BV2)", ".sum::<u64>() > u64::MAX)",
     ["oversized_contribution"]),
    ("public constant of w not checked against (t, v)", "dkg.rs", "if deal.w[0] != w0 {", "if false && deal.w[0] != w0 {",
     ["rushing_dealer", "oversized_contribution", "shifting_t"]),
    ("receivers do not check their point of w", "dkg.rs",
     "        fp_dot(&self.ww, &o.shares) == fp_poly_eval(&self.deal.w, point(setup, o.to))",
     "        let _ = (setup, o);\n        true",
     ["rushing_dealer", "oversized_contribution"]),
    ("degree test g not checked", "dkg.rs",
     "        fp_dot(&self.wg, &o.shares) == fp_poly_eval(&self.deal.g, point(setup, o.to))",
     "        let _ = (setup, o);\n        true",
     ["wrong_or_missing_release_fingerprints", "never_blamed"]),
    ("fingerprint challenge does not depend on the posted (t, v)", "dkg.rs",
     "    for t in &deal.t {\n        pack_bits(flat(t), 32, &mut enc);\n    }\n    for v in &deal.v {\n        v.iter().for_each(|x| enc.extend(x.to_le_bytes()));\n    }\n    keccak(&[\n        b\"pqtr/tske/v1/deal-challenge\"",
     "    keccak(&[\n        b\"pqtr/tske/v1/deal-challenge\"",
     ["shifting_t"]),
    ("projection does not depend on the committed shares", "dkg.rs",
     "            slot_root,\n        ]);", "            &[0u8; 32],\n        ]);",
     ["committing_a_kernel_vector"]),
    ("phase-2 post not checked against the phase-1 commitment", "dkg.rs",
     "if commit_root(setup, i, &deal.slot_roots) != *root {", "if false && commit_root(setup, i, &deal.slot_roots) != *root {",
     ["dealing_changed"]),
    ("a complaint with any committed opening convicts the dealer", "dkg.rs",
     "if committed && !(dp.degree_ok(setup, o) && dp.value_ok(setup, o)) {", "if committed {",
     ["false_complaints", "never_blamed"]),
    ("an answer to a missing-share complaint is accepted unchecked", "dkg.rs",
     "Some(o) if self.opening_correct(setup, i, j, o) => {", "Some(o) if o.to == j => {",
     ["withheld_shares", "never_blamed"]),
    ("openings not checked against the dealer's Merkle roots", "dkg.rs",
     "        o.paths[b].index == o.to as u32\n            && o.paths[b].verify(&deal.slot_roots[b], setup.n as u32, leaf)",
     "        let _ = &leaf;\n        true",
     ["false_complaints", "never_blamed"]),
    ("release challenge fixed before the share commitments", "dkg.rs",
     "&board.digest(Phase::ShareCommit),", "&board.digest(Phase::Answer),",
     ["guessed_release_challenge"]),
    ("a refuted release fingerprint is not rebuilt", "dkg.rs",
     "                    self.rebuild.insert(o.dealer);\n", "",
     ["wrong_or_missing_release_fingerprints"]),
    ("board admits posts without a valid signature", "dkg.rs",
     "        if !setup.roster[post.from as usize].verify(&digest, &post.sig) {", "        if false {",
     ["board_admits"]),
    ("release share not checked against the share commitment", "release.rs",
     "    if path.index != slot as u32 || !path.verify(root, setup.slots.len() as u32, leaf) {", "    if false && leaf == *root {",
     ["corrupt_release_shares"]),
    ("release signature not checked", "release.rs",
     "    if !setup.roster[rel.seat as usize].verify(&rel.digest(), &r.sig) {", "    if false {",
     ["corrupt_release_shares"]),
    ("shares dealt at degree f instead of 2f", "params.rs", "            d: 2 * f,", "            d: f,",
     ["pooled_view", "collusion_threshold"]),
    ("release fingerprint not masked", "validator.rs",
     "                        acc[l][a] += x as u64;", "                        let _ = x;",
     ["pooled_view"]),
    ("degree test not masked", "dkg.rs", "(a == a2) as u32;", "0;",
     ["pooled_view"]),
    ("share released with the precommit instead of after the decision", "bft.rs",
     "                        self.vote_with_layer(VoteKind::Precommit, Some(id), layer, out);\n", RELEASE_ON_PRECOMMIT,
     ["precommitted_block", "six_rounds_without_round_keys"]),
    ("shares of losing outcomes not erased at decision", "bft.rs",
     "                book.erase(i);", "                let _ = i;",
     ["precommitted_block", "six_rounds_of_relocking"]),
    ("a certificate needs only one precommit", "bft.rs",
     "        }) && seats.len() >= chain.quorum()", "        }) && !seats.is_empty()",
     ["certificate_below_quorum"]),
    ("LosingRelease accepts a release of the decided outcome", "bft.rs",
     "                    && (release.rel.block != cert.block || !realised))", "                    && (release.rel.block != cert.block || !realised || true))",
     ["losing_and_early"]),
    ("EarlyRelease accepts a release carried one height later", "bft.rs",
     "                    && block.height <= slot.round\n", "                    && block.height <= slot.round + 1\n",
     ["random_byzantine", "losing_and_early"]),
    ("decryption skips the re-encryption check", "kem.rs", "    if u != ct.u || v != ct.v {", "    if false {",
     ["honest_generation"]),
    ("a locked node prevotes any fresh proposal", "bft.rs",
     "                    let vote = ok && self.locked.is_none_or(|(_, b)| b == id);", "                    let vote = ok;",
     ["random_byzantine", "precommitted_block"]),
    # The per-round two-layer key (roundkey.rs and its wiring in bft.rs).
    ("round seed does not depend on the round", "roundkey.rs",
     ".then(|| h as u32 * self.rounds + round)", ".then(|| h as u32 * self.rounds)",
     ["six_rounds_of_relocking", "a_layer_is_bound", "random_byzantine_schedules_with"]),
    ("sealing keys shared at threshold 2f", "roundkey.rs",
     "    2 * f + 1\n}", "    2 * f\n}",
     ["six_rounds_of_relocking", "a_layer_opens_with_any"]),
    ("layer rides on the prevote of a fresh proposal as well", "bft.rs",
     "                    let vote = ok && self.locked.is_none_or(|(_, b)| b == id);\n                    self.vote(VoteKind::Prevote, vote.then_some(id), out);",
     "                    let vote = ok && self.locked.is_none_or(|(_, b)| b == id);\n                    let layer = if vote { self.layer_for(&p.block) } else { None };\n                    self.vote_with_layer(VoteKind::Prevote, vote.then_some(id), layer, out);",
     ["six_rounds_of_relocking", "random_byzantine_schedules_with"]),
    ("seed opening not checked against the commitment", "roundkey.rs",
     "        o.path.index == index\n            && o.path.verify(", "        o.path.index == index\n            || o.path.verify(",
     ["a_layer_is_bound", "six_rounds_of_relocking"]),
    ("share tags not checked", "roundkey.rs",
     "            if setup.tag(&salt, index, bind.seat, m, &share) == layer.tags[m as usize] {", "            if true {",
     ["a_false_or_missing", "a_layer_is_bound"]),
    ("pads do not depend on the dealer", "roundkey.rs",
     "            &holder.to_le_bytes(),\n            &dealer.to_le_bytes(),\n            &index.to_le_bytes(),\n        ]);\n        std::array::from_fn(|_| x.fq())",
     "            &holder.to_le_bytes(),\n            &index.to_le_bytes(),\n        ]);\n        let _ = dealer;\n        std::array::from_fn(|_| x.fq())",
     ["a_layer_opens_with_any"]),
    ("an absent holder's pad derives from the released seed", "roundkey.rs",
     "None => setup.pad(&self.seeds.spare, m, bind.seat, index),", "None => setup.pad(&opening.seed, m, bind.seat, index),",
     ["a_false_or_missing"]),
    ("layer payload not bound to the block", "roundkey.rs",
     "        out.extend(self.block);\n", "",
     ["a_layer_is_bound", "layers_for_two_values"]),
    ("shares in a layer not checked against the pool commitment", "bft.rs",
     "                Some(_) if verify_share(&pools[p], slot, seat, &s.share, &s.path).is_ok() => {", "                Some(_) => {",
     ["the_slow_path"]),
    ("vote signature does not cover the layer", "bft.rs",
     "            &[kind as u8, block.is_some() as u8, layer.is_some() as u8],\n            &height.to_le_bytes(),\n            &round.to_le_bytes(),\n            &block.unwrap_or_default(),\n            &layer.as_ref().map(Layer::digest).unwrap_or_default(),\n",
     "            &[kind as u8, block.is_some() as u8, layer.is_none() as u8 & 0],\n            &height.to_le_bytes(),\n            &round.to_le_bytes(),\n            &block.unwrap_or_default(),\n",
     ["the_fast_path"]),
    ("no release after the decision when the certificate does not open the slot", "bft.rs",
     "                } else if realises(&block, &slot) {", "                } else if false {",
     ["the_slow_path", "a_round_without_a_round_key"]),
    ("round seeds of a decided height are kept", "bft.rs",
     "            rb.seeds.erase_height(block.height);", "            let _ = rb;",
     ["six_rounds_of_relocking"]),
    ("WrongLayer accepts a share of a realised slot", "bft.rs",
     "                        .is_some_and(|slot| !realises(block, slot))", "                        .is_some()",
     ["layers_for_two_values", "six_rounds_of_relocking"]),
    ("WrongLayer does not check the vote's signature", "bft.rs",
     "                    && vote.verify(chain)\n                    && shares.iter().any(foreign))", "                    && shares.iter().any(foreign))",
     ["layers_for_two_values"]),
    ("DoubleVote accepts votes of different rounds", "bft.rs",
     "                && a.round == b.round\n", "",
     ["six_rounds_of_relocking"]),
    # The first cold audit's mutations (its M1, M2, M5, M6, M11-M14, M18).
    ("release signature does not cover the block", "release.rs",
     "        enc.extend(self.block);\n", "",
     ["relabelled_honest_release"]),
    ("release signature does not cover the slot", "release.rs",
     "        enc.extend(self.slot.to_le_bytes());\n", "",
     ["relabelled_honest_release"]),
    ("a certificate counts one seat's vote repeated", "bft.rs",
     "                && seats.insert(v.seat)\n        }) && seats.len() >= chain.quorum()",
     "                && { seats.insert(v.seat); true }\n        }) && self.votes.len() >= chain.quorum()",
     ["certificate_of_one_seats_vote"]),
    ("vote signature does not cover the round", "bft.rs",
     "            &height.to_le_bytes(),\n            &round.to_le_bytes(),\n            &block.unwrap_or_default(),",
     "            &height.to_le_bytes(),\n            &block.unwrap_or_default(),",
     ["votes_bind_the_round"]),
    ("LosingRelease accepts a block without a certificate", "bft.rs",
     "                    && cert.decides(chain, block)\n                    && block.height == slot.round",
     "                    && block.height == slot.round",
     ["relabelled_honest_release"]),
    ("EarlyRelease accepts a block without a certificate", "bft.rs",
     "                    && cert.decides(chain, block)\n                    && block.height <= slot.round",
     "                    && block.height <= slot.round",
     ["votes_bind_the_round"]),
    ("interpolation skips the key check", "release.rs",
     "if key_valid(&pp.public_key(slot), &s) {", "if true {",
     ["interpolation_refuses"]),
    ("Setup skips the inflation check", "params.rs",
     "if inflation_bound(dealers.len(), f) > NOISE_CAP {", "if false {",
     ["setup_admits_every_validator"]),
    ("rebuild interpolates openings without the degree test", "dkg.rs",
     "                        && dp.degree_ok(setup, o)\n                    {\n                        found.entry(from).or_insert(o);",
     "                    {\n                        found.entry(from).or_insert(o);",
     ["wrong_or_missing"]),
    # The fixes made after that audit.
    ("Setup admits f or fewer dealers", "params.rs",
     "        if dealers.len() <= f {\n            return Err(SetupError::NoHonestDealer);\n        }\n", "",
     ["setup_refuses_dealer_sets", "setup_admits_every_validator"]),
    ("Setup ignores the threshold asked for", "params.rs",
     "        if have < privacy {", "        if false {",
     ["setup_refuses_dealer_sets", "setup_admits_every_validator"]),
    ("the inflation bound assumes an honest dealer", "params.rs",
     "    let bad = f.min(dealers);", "    let bad = f.min(dealers.saturating_sub(1));",
     ["inflation_bound_assumes"]),
    ("an opening is taken from any channel", "validator.rs",
     "        if o.dealer != from || o.to != self.seat || !self.setup.is_dealer(from) {",
     "        let from = o.dealer;\n        if o.to != self.seat || !self.setup.is_dealer(from) {",
     ["another_seats_channel", "forged_openings_ahead"]),
    ("the first opening counts, committed or not", "validator.rs",
     "                held.iter().position(|o| {\n                    opening_shape_ok(&self.setup, o) && opening_committed(&self.setup, &dp.deal, o)\n                })",
     "                (!held.is_empty()).then_some(0)",
     ["uncommitted_opening_does_not", "false_complaints", "honest_validators_are_never"]),
    ("no allowance on a dealer's channel", "validator.rs",
     "        if held.len() < INBOX_PER_DEALER && !held.contains(&o) {", "        if !held.contains(&o) {",
     ["uncommitted_opening_does_not"]),
    ("the board admits posts of any length", "dkg.rs",
     "            || !post.body.bounded(setup)\n", "",
     ["board_refuses_posts"]),
    ("a decision settles the books of other chains", "bft.rs",
     "            if book.setup.chain_id != self.chain.chain_id {\n                continue;\n            }\n", "",
     ["takes_only_its_chains_pools"]),
    ("add_pool ignores the pool's chain", "bft.rs",
     "        let why = if setup.chain_id != self.chain.chain_id || !same_roster {", "        let why = if !same_roster {",
     ["takes_only_its_chains_pools"]),
    ("add_pool ignores the pool's roster", "bft.rs",
     "        let why = if setup.chain_id != self.chain.chain_id || !same_roster {",
     "        let why = if setup.chain_id != self.chain.chain_id {",
     ["takes_only_its_chains_pools"]),
    ("add_pool takes another seat's book", "bft.rs",
     "        } else if book.setup.id != setup.id || book.seat != self.seat {", "        } else if false {",
     ["takes_only_its_chains_pools"]),
    ("add_pool takes a pool of another epoch at a held height", "bft.rs",
     "        } else if self.pools.iter().any(other_epoch) {", "        } else if false {",
     ["takes_only_its_chains_pools"]),
    ("add_pool keeps the shares of decided heights", "bft.rs",
     "                _ => book.erase(i),\n            }\n        }\n        self.pools.push(pool);",
     "                _ => {}\n            }\n        }\n        self.pools.push(pool);",
     ["takes_only_its_chains_pools"]),
    ("add_pool does not release the realised slot of a decided height", "bft.rs",
     "                Some((block, cert)) if realises(block, &slot) => {\n                    if let Some(r) = book.release(&self.key, i, cert.block, cert.digest()) {",
     "                Some((block, cert)) if false && realises(block, &slot) => {\n                    if let Some(r) = book.release(&self.key, i, cert.block, cert.digest()) {",
     ["takes_only_its_chains_pools"]),
    ("a proposer carries releases whose share does not verify", "bft.rs",
     "                        pool_of(&self.pools, r).is_some_and(|p| verify_release(p, r).is_ok())\n                            && first.insert((r.rel.pool, r.rel.slot, r.rel.seat))", "                        first.insert((r.rel.pool, r.rel.slot, r.rel.seat))",
     ["proposer_carries_one"]),
    ("a proposer carries every release of a seat for a slot", "bft.rs",
     "                            && first.insert((r.rel.pool, r.rel.slot, r.rel.seat))",
     "                            && (first.insert((r.rel.pool, r.rel.slot, r.rel.seat)) || true)",
     ["proposer_carries_one"]),
]

def run(filters):
    cmd = ["cargo", "test", "--release", "-p", "pqtr-tske", "--lib", "--"] + filters
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if "could not compile" in out:
        return None, out
    if not re.search(r"^test \S+ \.\.\. (?:ok|FAILED)", out, re.M):
        return "no run", out
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)))
    ran = len(re.findall(r"^test \S+ \.\.\. (?:ok|FAILED)", out, re.M))
    return (failed, ran), out

def main():
    only = [a for a in sys.argv[1:] if not a.startswith("--")]
    shard = next((a[8:].split("/") for a in sys.argv[1:] if a.startswith("--shard=")), None)
    killed = 0
    total = 0
    for index, (name, file, old, new, filters) in enumerate(MUTATIONS):
        if only and not any(o in name for o in only):
            continue
        if shard and index % int(shard[1]) != int(shard[0]):
            continue
        total += 1
        path = SRC + file
        original = open(path).read()
        if original.count(old) != 1:
            print(f"SKIPPED  {name}: anchor found {original.count(old)} times in {file}")
            continue
        try:
            open(path, "w").write(original.replace(old, new))
            res, out = run(filters)
        finally:
            open(path, "w").write(original)
        if res is None or res == "no run":
            err = [l for l in out.splitlines() if l.startswith("error")][:2]
            print(f"{'NO BUILD' if res is None else 'NO RUN  '} {name}: {err}")
            continue
        failed, ran = res
        if failed:
            killed += 1
            print(f"KILLED   {name}\n           {file}; ran {ran}, failed: {', '.join(f.split('::')[-1] for f in failed)}")
        else:
            print(f"SURVIVED {name}\n           {file}; ran {ran} tests of {filters}, none failed")
        sys.stdout.flush()
    print(f"{killed} of {total} mutations killed")
    res, _ = run(["honest_generation"])
    ok = isinstance(res, tuple) and not res[0]
    print("source restored; control run:", "ok" if ok else "FAILED")

main()
