#!/usr/bin/env python3
"""Remove one security mechanism at a time and run the tests meant to notice.

Run from the workspace root: python3 -I crates/pqtr-tske/research/mutations.py
Arguments that do not start with "--" select entries whose name contains one
of them. --shard=I/N runs every Nth entry starting at the Ith, so that N
copies of the tree, each with its own target directory, share the list.
Each entry is (name, file, text to replace, replacement, test filters). An
entry that changes several places gives a list of (text, replacement) pairs
and None for the replacement. A sixth element "debug" runs the tests in the
debug profile, for a mutation that only an overflow check notices; they are
run there without the mutation first. The
source file is restored after every run, also on error. A mutation is
"killed" when at least one of its tests fails, or when the test process dies
on a signal (a stack overflow does that). A run in which no test ran (cargo
could not start, or no test matched) is reported as NO RUN, never as
survived.
"""
import subprocess, sys, re, os

SRC = "crates/pqtr-tske/src/"

MUTATIONS = [
    ("a projection over the per-dealer bound names nobody", "dkg.rs", "norm2(&v[b]) > bv2)", "norm2(&v[b]) > u64::MAX)",
     ["oversized_contribution", "committing_a_kernel_vector"]),
    ('the constant of the tie of t is not checked against the posted t', 'dkg.rs',
     '            if wt[0] != t_functional(&self.ct, t) {',
     '            if false && wt[0] != t_functional(&self.ct, t) {',
     ['rushing_dealer']),
    ('receivers do not check their point of the tie of t', 'dkg.rs',
     ' && fp_poly_eval(&self.wt, x) == fp_dot(&public.ww, &o.shares)',
     '',
     ['rushing_dealer']),
    ("degree test g not checked", "dkg.rs",
     "        fp_dot(&self.wg, &o.shares) == fp_poly_eval(&self.deal.g, point(setup, o.to))",
     "        let _ = (setup, o);\n        true",
     ["wrong_or_missing_release_fingerprints", "never_blamed"]),
    ('the commitment of phase 5 does not cover t', 'dkg.rs',
     '    for t in t {\n        pack_bits(flat(t), 32, &mut enc);\n    }\n    enc.extend((v.len() as u32).to_le_bytes());',
     '    enc.extend((v.len() as u32).to_le_bytes());',
     ['shifting_t', 'tie_commitment_binds']),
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
    ("release share not checked against the share commitment", "release.rs",
     "    if path.index != share_leaf_index(slot, cand) || !path.verify(root, leaves, leaf) {", "    if false && leaf == *root && leaves == 0 {",
     ["corrupt_release_shares"]),
    ("shares dealt at degree f instead of 2f", "params.rs", "            d: 2 * f,", "            d: f,",
     ["pooled_view", "collusion_threshold"]),
    ('release fingerprint not masked', 'validator.rs',
     '                        *sum += x as u64;',
     '                        let _ = (sum, x);',
     ['pooled_view']),
    ("degree test not masked", "dkg.rs", "(a == a2) as u32;", "0;",
     ["pooled_view"]),
    ("decryption skips the re-encryption check", "kem.rs", "    if u != ct.u || v != ct.v {", "    if false {",
     ["honest_generation"]),
    ("round seed does not depend on the round", "roundkey.rs",
     ".then(|| h as u32 * self.rounds + round)", ".then(|| h as u32 * self.rounds)",
     ["six_rounds_of_relocking", "a_layer_is_bound", "random_byzantine_schedules_with"]),
    ("sealing keys shared at threshold 2f", "roundkey.rs",
     "    2 * f + 1\n}", "    2 * f\n}",
     ["six_rounds_of_relocking", "a_layer_opens_with_any"]),
    ("seed opening not checked against the commitment", "roundkey.rs",
     "        o.path.index == index\n            && o.path.verify(", "        o.path.index == index\n            || o.path.verify(",
     ["a_layer_is_bound", "six_rounds_of_relocking"]),
    ("share tags not checked", "roundkey.rs",
     "            if setup.tag(&salt, index, bind.seat, m, &share) == layer.tags[m as usize] {", "            if true {",
     ["a_false_or_missing", "a_layer_is_bound"]),
    ("pads do not depend on the dealer", "roundkey.rs",
     "        let parts: [&[u8]; 6] = [PAD, &self.id, seed, &holder, &dealer, &index];",
     "        let parts: [&[u8]; 5] = [PAD, &self.id, seed, &holder, &index];\n        let _ = dealer;",
     ["a_layer_opens_with_any"]),
    ("an absent holder's pad derives from the released seed", "roundkey.rs",
     "                None => self.seeds.stand_in(m, index)?,",
     "                None => setup.pad(&opening.seed, m, bind.seat, index),",
     ["a_false_or_missing"]),
    ("layer payload not bound to the block", "roundkey.rs",
     "        out.extend(self.block);\n", "",
     ["a_layer_is_bound", "layers_for_two_values"]),
    ("erasing a height leaves the granted pads", "roundkey.rs",
     "                self.spend(index);\n", "                self.seeds.spend(index);\n",
     ["seeds_are_erased_by_height", "six_rounds_of_relocking"]),
    ("erasing a height leaves the stand-in seeds", "roundkey.rs",
     "                self.spend(index);\n",
     "                for grant in self.pads.values_mut() {\n                    grant[index as usize].zeroize();\n                }\n                self.seeds.seeds[index as usize].zeroize();\n",
     ["stand_in_pads_are_erased"]),
    ("one stand-in seed for every round", "roundkey.rs",
     "                        &setup.id,\n                        &index.to_le_bytes(),\n                    ])\n                    .bytes(),\n                )\n            })\n            .collect();\n        Self {",
     "                        &setup.id,\n                    ])\n                    .bytes(),\n                )\n            })\n            .collect();\n        Self {",
     ["stand_in_pads_are_erased"]),
    ("erasing a height leaves the seeds", "roundkey.rs",
     "                self.spend(index);\n",
     "                for grant in self.pads.values_mut() {\n                    grant[index as usize].zeroize();\n                }\n                self.seeds.spares[index as usize].zeroize();\n",
     ["seeds_are_erased_by_height", "six_rounds_of_relocking"]),
    # A round is spent when its layer is made (RoundBook::layer), not only
    # at the decision: what each part of that keeps, and all of it.
    ("making a layer leaves the round's pads", "roundkey.rs",
     "        self.spend(index);\n        layer\n", "        self.seeds.spend(index);\n        layer\n",
     ["a_validator_that_made_its_layer", "seeds_are_erased_by_height", "six_rounds_of_relocking"]),
    ("making a layer leaves the round's stand-in seed", "roundkey.rs",
     "        self.spend(index);\n        layer\n",
     "        for grant in self.pads.values_mut() {\n            grant[index as usize].zeroize();\n        }\n        self.seeds.seeds[index as usize].zeroize();\n        layer\n",
     ["stand_in_pads_are_erased"]),
    # The seed is kept: the second layer is sealed under the key of the
    # wiped pads, which anyone computes.
    ("a second layer for a round is made again", "roundkey.rs",
     "        self.spend(index);\n        layer\n",
     "        for grant in self.pads.values_mut() {\n            grant[index as usize].zeroize();\n        }\n        self.seeds.spares[index as usize].zeroize();\n        layer\n",
     ["a_validator_that_made_its_layer", "seeds_are_erased_by_height"]),
    ("making a layer destroys nothing of the round", "roundkey.rs",
     "        self.spend(index);\n        layer\n", "        layer\n",
     ["a_validator_that_made_its_layer", "stand_in_pads_are_erased", "six_rounds_of_relocking"]),
    ("interpolation skips the key check", "release.rs",
     "if key_valid(&pp.public_key(slot), &s) {", "if true {",
     ["interpolation_refuses"]),
    ("Setup skips the capacity check", "params.rs",
     "if ACCEPT_MARGIN * rank.projection_budget(dealers.len(), f) > AGG2 as f64 {", "if false {",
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
    ("no allowance on a dealer's channel", 'validator.rs',
     '        if held.len() >= INBOX_PER_DEALER {\n            return Err(OpeningRefused::Full);\n        }\n',
     '',
     ['uncommitted_opening_does_not', 'wrong_shape_is_refused']),
    ("the board admits posts of any length", "dkg.rs",
     "            || !post.body.bounded(setup)\n", "",
     ["board_refuses_posts"]),
    ("every sign is plus", "dkg.rs",
     "        self.0[seat as usize / 64] >> (seat % 64) & 1 == 1", "        let _ = seat;\n        false",
     ["honest_generation", "aligned_contributions"]),
    ("signs not applied to the summed release fingerprint", "dkg.rs",
     "                    true => fp_poly_sub(&mut psi, &self.hs[&i][b]),", "                    true => fp_poly_add(&mut psi, &self.hs[&i][b]),",
     ["honest_generation"]),
    ("signs not applied to the public key", "dkg.rs",
     "                    true => vec_sub(&t, ti),", "                    true => vec_add(&t, ti),",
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
    ("the projection fingerprint's constant is not checked", 'dkg.rs',
     '            if w[0] != proj_value(&self.cv, v) {\n                self.fault(i, Fault::ProjectionConstant);\n                self.rebuild.insert(i);\n                continue;\n            }\n            self.fps.insert(',
     '            if false && w[0] != proj_value(&self.cv, v) {\n                self.fault(i, Fault::ProjectionConstant);\n                self.rebuild.insert(i);\n                continue;\n            }\n            self.fps.insert(',
     ['oversized_contribution']),
    ('receivers do not check their point of the projection fingerprint', 'dkg.rs',
     '\n            && fp_poly_eval(&self.w, x) == fp_dot(&public.pw, &o.shares)',
     '',
     ['oversized_contribution']),
    ('the commitment of phase 5 does not cover the projection', 'dkg.rs',
     '        v.iter().for_each(|x| enc.extend(x.to_le_bytes()));\n    }\n    keccak(&[\n        b"pqtr/tske/v1/tie-leaf",',
     '    }\n    keccak(&[\n        b"pqtr/tske/v1/tie-leaf",',
     ['tie_commitment_binds']),
    ('a release fingerprint is not checked by its receivers', 'dkg.rs',
     '            fp_poly_eval(&self.h[b], x) == opening_fingerprint(setup, &public.rho2[b], o, b)',
     '            b < public.rho2.len()',
     ['wrong_or_missing_release_fingerprints']),
    # Composition with adaptive release: erase before t is posted, salted leaves.
    ("a dealer keeps its dealing after its phase-6 post", "validator.rs",
     "        let dealing = self.dealing.take()?;\n        if !public.qualified.contains(&self.seat) {\n            return None;\n        }\n        let (body, spare) = dealing.into_fingerprint(&self.setup, self.seat, public);",
     "        let dealing = self.dealing.as_ref()?;\n        if !public.qualified.contains(&self.seat) {\n            return None;\n        }\n        let leaves = dealing.tie_leaves(&self.setup, self.seat, &public.seed_signs);\n        let body = dealing.fingerprint_body(&self.setup, public, &leaves);\n        let spare = (1..self.setup.masks)\n            .map(|pass| dealing.hint_body(&self.setup, public, pass, &leaves))\n            .collect();",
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
    ('an erased seat still acts in phase 1', 'validator.rs',
     '        if !self.generating() {\n            return None;\n        }\n        if !self.setup.is_dealer(self.seat) {\n            // A seat that does not deal',
     '        if !self.setup.is_dealer(self.seat) {\n            // A seat that does not deal',
     ['erases_before_its_t']),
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
    ("a layer's digest packs its limbs at 20 bits", "roundkey.rs",
     "        pack_bits(self.corrections.iter().flatten().copied(), 32, &mut out);",
     "        pack_bits(self.corrections.iter().flatten().copied(), Q_BITS, &mut out);",
     ["layers_that_differ"]),
    ("a layer with an unreduced limb is well formed", "roundkey.rs",
     "            && self.corrections.iter().flatten().all(|&c| c < Q)\n", "",
     ["layers_that_differ"]),
    ("the binomial sampler takes any parameter", "field.rs",
     "        if eta == 2 || (eta > 0 && eta.is_multiple_of(8)) {", "        if eta > 0 {",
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
     "            _ => self.slot_base() + (pass - 1) * ROWS,", "            _ => self.off_y0(),",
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
    # The target, the common tie challenge in commit-then-open form, receipt of openings, the kernels.
    ('a setup under the target is admitted', 'params.rs',
     '        if bits < target {',
     '        if false && bits < target {',
     ['setup_refuses_a_pass_count']),
    ('the phase-6 post is not checked against the phase-5 commitment', 'dkg.rs',
     '            if !open.opens(setup, i, 0, self.ties.get(&i), t, v) {',
     '            if false && !open.opens(setup, i, 0, self.ties.get(&i), t, v) {',
     ['shifting_t', 'rushing_dealer']),
    ('a hint is not checked against the phase-5 commitment', 'dkg.rs',
     '            if !open.opens(setup, i, self.pass, self.ties.get(&i), &[], v) {',
     '            if false && !open.opens(setup, i, self.pass, self.ties.get(&i), &[], v) {',
     ['a_false_hint']),
    ('an opening need not hash to the commitment', 'dkg.rs',
     '            && commitment == Some(&tie_commitment(setup, dealer, &self.leaves))\n',
     '',
     ['tie_commitment_binds']),
    ("the constant of a hint's tie is not checked", 'dkg.rs',
     '            if w[0] != proj_value(&self.cv, v) {\n                self.fault(i, Fault::ProjectionConstant);\n                self.rebuild.insert(i);\n                continue;\n            }\n            let (v, w) = (v.clone(), w.clone());',
     '            let (v, w) = (v.clone(), w.clone());',
     ['a_false_hint']),
    ('receivers do not check their point of a hint', 'dkg.rs',
     '        fp_poly_eval(&hint.w, point(setup, o.to)) == fp_dot(&self.pw, &o.shares)',
     '        let _ = (setup, hint, o);\n        true',
     ['a_false_hint']),
    ("a later pass answers the first pass's functional", 'dkg.rs',
     '            self.pass_challenge(setup);\n            self.v.clear();',
     '            self.v.clear();',
     ['an_oversized_contribution', 'a_false_hint', 'dealers_named_in_turn']),
    ('an opening is not checked for shape on receipt', 'validator.rs',
     '        if !opening_shape_ok(&self.setup, &o) || !o.bounded(&self.setup) {\n            return Err(OpeningRefused::Shape);\n        }\n',
     '',
     ['wrong_shape_is_refused']),
    ('a path of any depth passes the receipt check', 'validator.rs',
     ' || !o.bounded(&self.setup)',
     '',
     ['wrong_shape_is_refused']),
    ('the transpose of the projection skips a row', 'dkg.rs',
     '        for r in 0..ROWS {\n            let values: [u64; FP]',
     '        for r in 1..ROWS {\n            let values: [u64; FP]',
     ['the_projection_is_the_old_one']),
    ('the tie salts are not wiped with the dealing', 'validator.rs',
     '        self.tie_salts.iter_mut().for_each(|s| s.zeroize());\n',
     '',
     ['a_wiped_dealing']),
    ("interpolate takes a share of a seat outside the roster", "release.rs",
     "    if let Some(&seat) = valid.keys().find(|s| **s as usize >= setup.n) {",
     "    if let Some(&seat) = valid.keys().find(|_| false) {",
     ["public_functions_refuse"]),
    ("a pool is made of a generation without a verdict", "pool.rs",
     "        if lens != [slots; 6] {",
     "        if false {",
     ["public_functions_refuse"]),
    ("256 vote shares are encoded with a count of 0", "release.rs",
     "    let count = u8::try_from(shares.len()).map_err(|_| TooManyShares)?;",
     "    let count = shares.len() as u8;",
     ["vote_shares_round_trip"]),
    ("compress rounds down", "kem.rs",
     "    let y = ((x as u64) << DV) + Q as u64 / 2;",
     "    let y = (x as u64) << DV;",
     ["compress_is_the_rounded", "honest_generation_release_and_decryption"]),
    ("the multiplied quotient of compress is not corrected", "kem.rs",
     "    let quot = quot + (y - quot * Q as u64 >= Q as u64) as u64;\n",
     "",
     ["compress_is_the_rounded"]),
    # The audit's rows B2 to B7 once more: what each fix replaced, put back.
    ("a layer's corrections are counted at 20 bits a limb", "roundkey.rs",
     "            8 + 4 * LIMBS * self.corrections.len(),",
     "            8 + packed_len(self.corrections.len() * LIMBS, Q_BITS),",
     ["a_layers_wire_length"]),
    # The committee's fault record across pools (src/faults.rs).
    ("a named dealer deals in the next pool", "faults.rs",
     "            .filter(|s| !self.excluded.contains(s))", "            .filter(|_| true)",
     ["colluding_dealers_cannot_abandon"]),
    ("a generation's faults are not recorded", "faults.rs",
     "                .filter(|(_, f)| !f.is_empty())",
     "                .filter(|_| false)",
     ["colluding_dealers_cannot_abandon"]),
    ("a record of another length is read", "faults.rs",
     "        if rest.len() != 4 * len {", "        if rest.len() < 4 * len {",
     ["colluding_dealers_cannot_abandon"]),
    # Release on the shared harness (src/app.rs). The old node's entries on
    # its own consensus code went with src/bft.rs; pqtr-bft's list covers
    # the harness.
    ("share released bare with the precommit instead of after the decision", "app.rs",
     "            data: layer.map(|l| l.encode()).unwrap_or_default(),",
     "            data: encode_vote_shares(&shares).unwrap_or_default(),",
     ["a_precommitted_block_that_loses_stays_sealed", "six_rounds_without_round_keys"]),
    ("every slot of a decided height is due, not only the realised ones", "app.rs",
     "                } else if realises(&d.block, &slot) {\n                    self.due.push((book.setup.id, i));",
     "                } else if true {\n                    self.due.push((book.setup.id, i));",
     ["a_precommitted_block_that_loses_stays_sealed", "six_rounds_without_round_keys"]),
    ("shares of losing outcomes not erased at decision", "app.rs",
     "                    continue;\n                }\n                book.erase(i);\n            }",
     "                    continue;\n                }\n            }",
     ["a_precommitted_block_that_loses_stays_sealed", "six_rounds_of_relocking"]),
    ("no release after the decision when the commit does not open the slot", "app.rs",
     "                    self.due.push((book.setup.id, i));\n                    continue;",
     "                    continue;",
     ["the_slow_path_releases", "a_round_without_a_round_key", "six_rounds_without_round_keys"]),
    ("round seeds of a decided height are kept", "app.rs",
     "            rb.erase_height(height);", "            let _ = height;",
     ["six_rounds_of_relocking"]),
    ("a node does not read the deciding layers on record", "app.rs",
     "        self.open_recorded(chain);", "",
     ["a_node_whose_commit_lacks_layers"]),
    ("shares in a layer not checked against the pool commitment", "app.rs",
     "                Some(_) => match verify_share(&pools[p], slot, seat, &s.share, &s.salt, &s.path) {",
     "                Some(_) => match Ok::<(), ReleaseError>(()) {",
     ["the_slow_path_releases"]),
    ("a bad share in a layer is no evidence", "app.rs",
     "        if let Some(share) = bad {", "        if let Some(share) = None::<usize> {",
     ["the_slow_path_releases"]),
    ("a RATIFY of another chain is judged only by the certificate on record when it is read", "app.rs",
     "                None if h + late > height => {", "                None if false => {",
     ["a_ratify_of_another_chain_recorded_before_the_certificate"]),
    ("shares read off the record are dropped `late` heights after their slot", "app.rs",
     "        self.settle_other_chains(chain);\n    }",
     "        self.settle_other_chains(chain);\n        let (late, pools) = (cfg.late, &self.pools);\n        self.read.retain(|(pool, i), _| pools.iter().find(|p| p.setup.id == *pool).and_then(|p| p.setup.slots.get(*i)).is_some_and(|s| s.round + late >= height));\n    }",
     ["shares_recorded_far_apart_in_height"]),
    ("a block with any items is valid", "app.rs",
     "        outcome(block).is_some()", "        true",
     ["a_block_realises_its_outcome"]),
    ("realises ignores the chain", "app.rs",
     "    h.instance == instance(slot.chain_id)\n        && ", "    ",
     ["a_block_realises_its_outcome"]),
    ("a share in a RATIFY of a lower height is read as a release", "app.rs",
     "            if r.height < slot.round {", "            if false {",
     ["losing_and_early_releases"]),
    ("a recorded share is not checked against the commitment", "app.rs",
     "            match verify_share(&pool, index, seat, &s.share, &s.salt, &s.path) {",
     "            match Ok::<(), ReleaseError>(()) {",
     ["losing_and_early_releases"]),
    ("a RATIFY of another chain counts toward a key", "app.rs",
     "            if chain.digest(r.height) != Some(r.digest) {", "            if false {",
     ["losing_and_early_releases"]),
    ("a share of a slot its block does not realise counts toward a key", "app.rs",
     "            if !realises(&d.block, &slot) {", "            if false {",
     ["losing_and_early_releases"]),
    ("a decision settles the books of other chains", "app.rs",
     "            if book.setup.chain_id != self.chain_id {\n                continue;\n            }", "",
     ["takes_only_its_chains_pools"]),
    ("add_pool ignores the pool's chain", "app.rs",
     "        let why = if setup.chain_id != self.chain_id || !heights.iter().all(|h| same_roster(*h)) {",
     "        let why = if !heights.iter().all(|h| same_roster(*h)) {",
     ["takes_only_its_chains_pools"]),
    ("add_pool ignores the pool's roster", "app.rs",
     "                        .all(|(a, b)| a.bytes() == b.bytes())", "                        .all(|_| true)",
     ["takes_only_its_chains_pools"]),
    ("add_pool takes another seat's book", "app.rs",
     "        } else if book.setup.id != setup.id || book.seat != self.seat {",
     "        } else if book.setup.id != setup.id {",
     ["takes_only_its_chains_pools"]),
    ("add_pool takes a pool of another epoch at a held height", "app.rs",
     "        } else if self.pools.iter().any(other_epoch) {", "        } else if false {",
     ["takes_only_its_chains_pools"]),
    ("add_pool takes a pool dealt by an excluded seat", "app.rs",
     "            .any(|s| self.faults.excluded.contains(s))", "            .any(|_| false)",
     ["releaser_excludes_faulted_dealers_across_pools"]),
    ("add_pool keeps the shares of decided heights", "app.rs",
     "                Some(_) => book.erase(i),", "                Some(_) => {}",
     ["takes_only_its_chains_pools"]),
    ("add_pool does not release the realised slot of a decided height", "app.rs",
     "                Some(d) if realises(&d.block, slot) => self.due.push((setup.id, i)),",
     "                Some(d) if realises(&d.block, slot) => {}",
     ["takes_only_its_chains_pools"]),
    # Evidence over RATIFYs and precommits (src/evidence.rs).
    ("WrongLayer accepts a share of a realised slot", "evidence.rs",
     "                    .any(|slot| !realises(block, &slot));", "                    .any(|_| true);",
     ["layers_for_two_values"]),
    ("WrongLayer does not check the vote's signature", "evidence.rs",
     "                (foreign && vote.verify(roster))", "                (foreign && roster.powers().n() > 0)",
     ["layers_for_two_values"]),
    ("BadLayer convicts on a share that verifies", "evidence.rs",
     "(committed == Err(ReleaseError::Share) && vote.verify(roster))", "(vote.verify(roster))",
     ["the_slow_path_releases"]),
    ("BadLayer does not check the vote's signature", "evidence.rs",
     "(committed == Err(ReleaseError::Share) && vote.verify(roster))", "(committed == Err(ReleaseError::Share))",
     ["the_slow_path_releases"]),
    ("OtherChain accepts a certificate of the RATIFY's own chain", "evidence.rs",
     "                    && cert.digest != ratify.digest;", ";",
     ["losing_and_early_releases"]),
    ("OtherChain accepts a certificate below quorum", "evidence.rs",
     "cert.verify(roster, roster.powers().quorum())", "cert.verify(roster, 0)",
     ["losing_and_early_releases"]),
    ("NotRealised accepts a realised slot", "evidence.rs",
     "                    && !realises(block, &slot)\n", "\n",
     ["losing_and_early_releases", "takes_only_its_chains_pools"]),
    ("NotRealised accepts a block its RATIFY's chain does not hold", "evidence.rs",
     '&& at.holds(\n'
     '                        &ratify.instance,\n'
     '                        &ratify.digest,\n'
     '                        ratify.height,\n'
     '                        block.leaf(),\n'
     '                    );',
     "                    && at.height() > 0;",
     ["losing_and_early_releases"]),
    ("EarlyRelease accepts a RATIFY of the slot's own height", "evidence.rs",
     "ratify.height < slot.round;", "ratify.height <= slot.round;",
     ["losing_and_early_releases", "takes_only_its_chains_pools"]),
    ("BadRelease accepts a share that verifies", "evidence.rs",
     "                    == Err(ReleaseError::Share);", "                    != Err(ReleaseError::Shape);",
     ["losing_and_early_releases", "corrupt_release_shares"]),
    ("evidence over a RATIFY does not check its signature", "evidence.rs",
     "        r.instance == cfg.instance && r.epoch == epoch && r.verify(roster)",
     "        r.instance == cfg.instance && r.epoch == epoch && roster.powers().n() > 0",
     ["an_altered_ratify", "corrupt_release_shares"]),
    # The board under statements (src/dkg.rs) and a precommit's layer
    # (src/roundkey.rs).
    ("the board reads a post that opens under no statement", "dkg.rs",
     "            || !self.roots.readable(", "            || !true || !self.roots.readable(",
     ["board_admits"]),
    ("a phase is read in the round its board numbers it, not the chain's", "dkg.rs",
     "        self.rounds[phase as usize] = round;", "        let _ = (phase, round);",
     ["honest_generation"]),
    ("a layer is read with bytes after it", "roundkey.rs",
     "        if input.len() != inner_len {", "        if input.len() < inner_len {",
     ["layers_that_differ"]),
    ("a layer with an unreduced limb is read", "roundkey.rs",
     "        layer.well_formed().then_some(layer)", "        Some(layer)",
     ["layers_that_differ"]),
    ("a layer with more corrections than seats is read", "roundkey.rs",
     "        let count = len(&mut input, n)?;\n        let mut corrections",
     "        let count = len(&mut input, usize::MAX)?;\n        let mut corrections",
     ["layers_that_differ", "public_functions_refuse"]),
]

def run(filters, debug=False):
    profile = [] if debug else ["--release"]
    cmd = ["cargo", "test"] + profile + ["-p", "pqtr-tske", "--lib", "--"] + filters
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if "could not compile" in out:
        return None, out
    died = re.search(r"\(signal: \d+, ([^)]*)\)", out)
    if died and re.search(r"^running [1-9]\d* tests?$", out, re.M):
        overflow = "; stack overflow" if "has overflowed its stack" in out else ""
        return ("died", died.group(1) + overflow), out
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
    for index, (name, file, old, new, filters, *options) in enumerate(MUTATIONS):
        if only and not any(o in name for o in only):
            continue
        if shard and index % int(shard[1]) != int(shard[0]):
            continue
        total += 1
        path = SRC + file
        original = open(path).read()
        pairs = old if isinstance(old, list) else [(old, new)]
        counts = [original.count(o) for o, _ in pairs]
        if counts != [1] * len(pairs):
            print(f"SKIPPED  {name}: anchor found {counts} times in {file}")
            continue
        mutated = original
        for o, n in pairs:
            mutated = mutated.replace(o, n)
        if "debug" in options:
            # The other entries have their control in every release run of the tests.
            res, _ = run(filters, True)
            if not (isinstance(res, tuple) and res[0] == []):
                print(f"NO RUN   {name}: its tests do not pass in the debug profile without the mutation")
                continue
        try:
            open(path, "w").write(mutated)
            res, out = run(filters, "debug" in options)
        finally:
            open(path, "w").write(original)
        if res is None or res == "no run":
            err = [l for l in out.splitlines() if l.startswith("error")][:2]
            print(f"{'NO BUILD' if res is None else 'NO RUN  '} {name}: {err}")
            sys.stdout.flush()
            continue
        if res[0] == "died":
            killed += 1
            print(f"KILLED   {name}\n           {file}; the test process died ({res[1]}) in {filters}")
            sys.stdout.flush()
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
