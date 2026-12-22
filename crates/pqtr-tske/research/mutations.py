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
    ("a projection over the per-dealer bound names nobody", "dkg.rs", "norm2(&v[b]) > BV2)", "norm2(&v[b]) > u64::MAX)",
     ["oversized_contribution", "committing_a_kernel_vector"]),
    ("the constant of the tie of t is not checked against the posted t", "dkg.rs",
     "            if wt[0] != t_functional(&ct, t) {", "            if false && wt[0] != t_functional(&ct, t) {",
     ["rushing_dealer", "shifting_t"]),
    ("receivers do not check their point of the tie of t", "dkg.rs",
     "            && fp_poly_eval(&self.wt, x) == fp_dot(&self.ww, &o.shares)\n", "",
     ["rushing_dealer"]),
    ("degree test g not checked", "dkg.rs",
     "        fp_dot(&self.wg, &o.shares) == fp_poly_eval(&self.deal.g, point(setup, o.to))",
     "        let _ = (setup, o);\n        true",
     ["wrong_or_missing_release_fingerprints", "never_blamed"]),
    ("the challenge of the ties does not depend on the posted t", "dkg.rs",
     "    for t in t {\n        pack_bits(flat(t), 32, &mut enc);\n    }\n    for v in v {",
     "    let _ = t;\n    for v in v {",
     ["shifting_t"]),
    ("projection and signs known before the shares are committed", "dkg.rs",
     "            &self.seed1,\n            &board.digest(Phase::Answer),\n            &board.beacon_signs,\n", "",
     ["committing_a_kernel_vector", "the_signs_depend"]),
    ("phase-2 post not checked against the phase-1 commitment", "dkg.rs",
     "if commit_root(setup, i, &deal.slot_roots) != *root {", "if false && commit_root(setup, i, &deal.slot_roots) != *root {",
     ["dealing_changed"]),
    ("a complaint with any committed opening convicts the dealer", "dkg.rs",
     "if committed && !dp.degree_ok(setup, o) {", "if committed {",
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
     "        for i in refuted {\n            self.fps.remove(&i);\n            self.rebuild.insert(i);", "        for i in refuted {\n            let _ = i;",
     ["wrong_or_missing_release_fingerprints"]),
    ("board admits posts without a valid signature", "dkg.rs",
     "        if !setup.roster[post.from as usize].verify(&digest, &post.sig) {", "        if false {",
     ["board_admits"]),
    ("release share not checked against the share commitment", "release.rs",
     "    if path.index != share_leaf_index(slot, cand) || !path.verify(root, leaves, leaf) {", "    if false && leaf == *root && leaves == 0 {",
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
     "None => self.seeds.stand_in(m, index),", "None => Some(setup.pad(&opening.seed, m, bind.seat, index)),",
     ["a_false_or_missing"]),
    ("layer payload not bound to the block", "roundkey.rs",
     "        out.extend(self.block);\n", "",
     ["a_layer_is_bound", "layers_for_two_values"]),
    ("shares in a layer not checked against the pool commitment", "bft.rs",
     "                Some(_) if verify_share(&pools[p], slot, seat, &s.share, &s.salt, &s.path).is_ok() => {", "                Some(_) => {",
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
    ("Setup skips the capacity check", "params.rs",
     "if ACCEPT_MARGIN * projection_budget(dealers.len(), f) > AGG2 as f64 {", "if false {",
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
    ("the projection budget assumes an honest dealer", "params.rs",
     "    let bad = f.min(dealers);", "    let bad = f.min(dealers.saturating_sub(1));",
     ["projection_budget_assumes"]),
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
    # Signs and the projection of the summed key.
    ("every sign is plus", "dkg.rs",
     "        self.0[seat as usize / 64] >> (seat % 64) & 1 == 1", "        let _ = seat;\n        false",
     ["honest_generation", "aligned_contributions"]),
    ("signs not applied to the summed release fingerprint", "dkg.rs",
     "                    true => fp_poly_sub(&mut psi, &self.hs[&i][b]),", "                    true => fp_poly_add(&mut psi, &self.hs[&i][b]),",
     ["honest_generation"]),
    ("signs not applied to the public key", "dkg.rs",
     "                    true => std::array::from_fn(|k| poly_sub(&t[k], &ti[k])),", "                    true => vec_add(&t, ti),",
     ["honest_generation", "a_dealer_silent"]),
    ("signs not applied in the validators' committed sums", "validator.rs",
     ".map(|(t, m)| from_i64(*t as i64 - 2 * *m as i64))", ".map(|(t, m)| from_i64(*t as i64 + 0 * *m as i64))",
     ["honest_generation"]),
    ("signs not applied in the validators' key shares", "validator.rs",
     "                *acc = match signs.negative(*i) {", "                *acc = match false && signs.negative(*i) {",
     ["honest_generation"]),
    ("a sign candidate is accepted without the test", "dkg.rs",
     "        (signed_norm2(&signs, projections) <= AGG2).then_some((cand, signs))", "        Some((cand, signs))",
     ["aligned_contributions"]),
    ("the candidate test adds the projections up without the signs", "dkg.rs",
     "            *acc += if negative { -(*x as i64) } else { *x as i64 };", "            *acc += if false && negative { -(*x as i64) } else { *x as i64 };",
     ["aligned_contributions"]),
    ("every sign candidate of a slot is the same", "dkg.rs",
     "            &(slot as u32).to_le_bytes(),\n            &(cand as u32).to_le_bytes(),\n        ]);\n        Self(",
     "            &(slot as u32).to_le_bytes(),\n        ]);\n        let _ = cand;\n        Self(",
     ["aligned_contributions", "the_signs_depend"]),
    ("one sign candidate per slot", "params.rs",
     "pub const CANDIDATES: usize = 128;", "pub const CANDIDATES: usize = 1;",
     ["aligned_contributions"]),
    ("the sign seed ignores the posts of phases 2 to 4", "dkg.rs",
     "            &board.digest(Phase::Answer),\n            &board.beacon_signs,", "            &board.digest(Phase::Commit),\n            &board.beacon_signs,",
     ["the_signs_depend"]),
    ("the sign seed ignores the beacon", "dkg.rs",
     "            &board.digest(Phase::Answer),\n            &board.beacon_signs,", "            &board.digest(Phase::Answer),",
     ["the_signs_depend"]),
    ("a dealer silent after the signs is dropped from the key", "dkg.rs",
     "            else {\n                self.rebuild.insert(i);\n                continue;\n            };", "            else {\n                self.qualified.retain(|q| *q != i);\n                self.active.retain(|q| *q != i);\n                continue;\n            };",
     ["a_dealer_silent", "wrong_or_missing_release_fingerprints"]),
    ("a rebuilt dealer's projection is taken as zero", "dkg.rs",
     "                    *acc = add(*acc, mul(*l, x));", "                    let _ = (l, x, &acc);",
     ["oversized_contribution"]),
    ("the projection fingerprint's constant is not checked", "dkg.rs",
     "            if w[0] != p0 {\n                self.fault(i, Fault::ProjectionConstant);\n                self.rebuild.insert(i);\n                continue;\n            }\n            self.fps.insert(",
     "            if false && w[0] != p0 {\n                self.fault(i, Fault::ProjectionConstant);\n                self.rebuild.insert(i);\n                continue;\n            }\n            self.fps.insert(",
     ["oversized_contribution"]),
    ("receivers do not check their point of the projection fingerprint", "dkg.rs",
     "            && fp_poly_eval(&self.w, x)\n                == fp_dot(\n                    &self.cv,\n                    &Zeroizing::new(opening_projection(setup, projs, o, 0)),\n                )", "            && (true || projs.is_empty())",
     ["oversized_contribution"]),
    ("projection challenge does not depend on the posted projection", "dkg.rs",
     "        seed2,\n        &dealer.to_le_bytes(),\n        &enc,\n    ])", "        seed2,\n        &dealer.to_le_bytes(),\n        &[enc.len() as u8 * 0],\n    ])",
     ["projection_challenge_binds"]),
    ("a release fingerprint is not checked by its receivers", "dkg.rs",
     "            .all(|b| fp_poly_eval(&self.h[b], x) == opening_fingerprint(setup, &rho2[b], o, b))", "            .all(|b| b < rho2.len())",
     ["wrong_or_missing_release_fingerprints"]),
    # Composition with adaptive release: erase before t is posted, salted leaves.
    ("a dealer keeps its dealing after its phase-6 post", "validator.rs",
     "        let dealing = self.dealing.take()?;\n        if !public.qualified.contains(&self.seat) {\n            return None;\n        }\n        let (body, spare) = dealing.into_fingerprint(&self.setup, self.seat, public);",
     "        let dealing = self.dealing.as_ref()?;\n        if !public.qualified.contains(&self.seat) {\n            return None;\n        }\n        let body = dealing.fingerprint_body(&self.setup, self.seat, public);\n        let spare = (1..self.setup.masks)\n            .map(|pass| dealing.hint_body(&self.setup, self.seat, public, pass))\n            .collect();",
     ["erases_before_its_t"]),
    ("the seed outlives the dealing", "validator.rs",
     "            // The dealing is all that the seed was for.\n            self.seed.zeroize();\n", "",
     ["erases_before_its_t"]),
    ("the verdict does not erase the openings", "validator.rs",
     "        self.pending.clear();\n        self.inbox.clear();\n", "",
     ["erases_before_its_t"]),
    ("the verdict does not erase the copies of shares and the tree", "validator.rs",
     "        self.rows.clear();\n        self.tree = None;\n", "",
     ["erases_before_its_t"]),
    ("the verdict does not erase the key of the leaf salts", "validator.rs",
     "        self.seed.zeroize();\n        self.salt_key.zeroize();\n", "        self.seed.zeroize();\n",
     ["erases_before_its_t"]),
    ("an erased seat still acts in phase 1", "validator.rs",
     "        if !self.generating() || !self.setup.is_dealer(self.seat) {", "        if !self.setup.is_dealer(self.seat) {",
     ["erases_before_its_t"]),
    ("share leaves are not salted", "dkg.rs",
     "        &packed,\n        salt,\n    ])\n}\n\n/// Index of the leaf", "        &packed,\n        &[salt.len() as u8],\n    ])\n}\n\n/// Index of the leaf",
     ["another_sign_candidate"]),
    ("a rebuilt dealer's t is taken as zero", "dkg.rs",
     "                        *acc = add(*acc, mul(*l, ts));", "                        let _ = (l, ts, &acc);",
     ["a_dealer_silent", "rushing_dealer"]),
    ("a dropped dealing keeps its shares", "validator.rs",
     "        self.coef.as_mut_slice().zeroize();\n        self.shares.as_mut_slice().zeroize();\n", "        self.coef.as_mut_slice().zeroize();\n",
     ["wiped_dealing"]),
    ("a dropped opening keeps its shares", "dkg.rs",
     "        WIPES.with(|c| c.set(c.get() + 1));\n        self.shares.zeroize();\n", "        WIPES.with(|c| c.set(c.get() + 1));\n",
     ["wiped_dealing"]),
    ("a dropped opening is not wiped", "dkg.rs",
     "impl Drop for Opening {\n    fn drop(&mut self) {\n        self.wipe();", "impl Drop for Opening {\n    fn drop(&mut self) {",
     ["wiped_dealing"]),
    ("a dropped dealing is not wiped", "validator.rs",
     "impl Drop for Dealing {\n    fn drop(&mut self) {\n        self.wipe();", "impl Drop for Dealing {\n    fn drop(&mut self) {",
     ["wiped_dealing"]),
    ("a vote is verified without range-checking its layer", "bft.rs",
     "            && self.layer.as_ref().is_none_or(Layer::well_formed)\n", "",
     ["layers_that_differ"]),
    ("a layer's digest packs its limbs at 20 bits", "roundkey.rs",
     "        pack_bits(self.corrections.iter().flatten().copied(), 32, &mut out);",
     "        pack_bits(self.corrections.iter().flatten().copied(), Q_BITS, &mut out);",
     ["layers_that_differ"]),
    ("a layer with an unreduced limb is well formed", "roundkey.rs",
     "            && self.corrections.iter().flatten().all(|&c| c < Q)\n", "",
     ["layers_that_differ"]),
    ("the binomial sampler takes any parameter", "field.rs",
     "        if eta == 2 || (eta > 0 && eta % 8 == 0) {", "        if eta > 0 {",
     ["samplers_have_the_stated_widths"]),
    # A named dealer leaves the key and the pool completes.
    ("a named dealer stays in the key", "dkg.rs",
     "            self.active.retain(|i| !self.named.contains(i));\n", "",
     ["oversized_contribution", "named_in_turn"]),
    ("the pool is lost as soon as a dealer is named", "dkg.rs",
     "            if self.pass + 1 >= setup.masks {", "            if true {",
     ["oversized_contribution", "named_in_turn"]),
    ("a later pass tests under the first matrix", "dkg.rs",
     "                .map(|b| Projection::derive(setup, &self.seed_signs, b, self.pass))", "                .map(|b| Projection::derive(setup, &self.seed_signs, b, 0))",
     ["oversized_contribution", "named_in_turn"]),
    ("a later pass reuses the first mask", "params.rs",
     "            _ => SLOT_BASE + (pass - 1) * ROWS,", "            _ => OFF_Y,",
     ["named_in_turn"]),
    ("the named dealers' part is not taken out of the combined key", "release.rs",
     "    for (acc, x) in s.iter_mut().zip(&pp.correction[slot]) {\n        *acc = crate::field::sub(*acc, *x);", "    for (acc, x) in s.iter_mut().zip(&pp.correction[slot]) {\n        let _ = (&acc, x);",
     ["oversized_contribution", "named_in_turn"]),
    # Constants of the new norm bound, one at a time.
    ("ETA_Y back to 3200", "params.rs", "pub const ETA_Y: Cbd = Cbd::fixed(4416);", "pub const ETA_Y: Cbd = Cbd::fixed(3200);",
     ["parameter_constants"]),
    ("the per-dealer bound at 3 EV2", "params.rs", "pub const BV2: u64 = 5 * EV2 / 2;", "pub const BV2: u64 = 3 * EV2;",
     ["parameter_constants"]),
    ("the lemma's constant at its one-vector value", "params.rs", "pub const RHO: f64 = 25.46;", "pub const RHO: f64 = 27.86;",
     ["parameter_constants"]),
    ("the acceptance bound ten times larger", "params.rs", "pub const AGG2: u64 = 4_002_348_764;", "pub const AGG2: u64 = 40_023_487_640;",
     ["parameter_constants"]),
    ("the acceptance margin at 1", "params.rs", "pub const ACCEPT_MARGIN: f64 = 1.5;", "pub const ACCEPT_MARGIN: f64 = 1.0;",
     ["parameter_constants", "setup_admits_every_validator"]),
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
