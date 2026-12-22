#!/usr/bin/env python3
"""Source-level mutation runs for pqtr-c1.

Each mutation removes one mechanism of the C1 v2 design by editing one source line, runs the
one regression test that guards it, and expects that test to FAIL. The source file is restored
after every run, whatever happens.

Usage (from the workspace root):
    python3 crates/pqtr-c1/scripts/mutate.py [--only NAME[,NAME...]] [--backup-dir DIR]

Exit status 0 if every mutation is killed (its test fails), 1 otherwise. Do not run other
cargo commands on this crate while it runs: the working tree is temporarily mutated.

The runner refuses to start while another copy holds its lock, or while the crate's sources
differ from git (a mutation left behind by a run that was killed with SIGKILL). On SIGTERM or
SIGINT it restores the file before exiting.

It is meant to run on a build machine, in a synced copy of the workspace, so that the working
tree people edit is never the one being mutated. Such a copy has no .git; the clean-tree check
is then skipped, and the copy is expected to be fresh. Extra cargo arguments (for example
--offline) come from the environment variable MUTATE_CARGO_ARGS.
"""
import argparse
import fcntl
import os
import shutil
import signal
import subprocess
import sys
import tempfile

SRC = os.path.join("crates", "pqtr-c1", "src")

# (name, file, old text, new text, test filter, what the mutation removes)
MUTATIONS = [
    ("seeds-unbound-roster", "validator.rs",
     '.hash(&roster.id)\n'
     '        .finish();\n'
     '    (\n'
     '        rho,\n'
     '        keccak(&[b"c1v2/rho_a", &rho]),\n'
     '        keccak(&[b"c1v2/rho_t", &rho]),\n'
     '    )',
     "        .finish();\n    (rho, keccak(&[b\"c1v2/rho_a\", &rho]), keccak(&[b\"c1v2/rho_t\", &rho]))",
     "c1v2_dkg_seeds_are_public_and_fixed_before_dealing",
     "the public seeds of a and t bind the roster"),
    ("vk-from-open-transcript", "validator.rs",
     'state\n'
     '            .has_open_verdicts()\n'
     '        {\n'
     '            return Err(DkgError::SessionOpen);',
     "state.has_open_verdicts() && false {\n            return Err(DkgError::SessionOpen);",
     "c1v2_dkg_vk_only_from_a_closed_transcript",
     "vk is made only after every accepted dealing has its verdict"),
    ("rel-without-key-check", "validator.rs",
     "        if self.mpk.is_none() || self.sk.is_none() {\n            return Err(PoolError::NoMasterKey);",
     "        if false {\n            return Err(PoolError::NoMasterKey);",
     "c1v2_validator_without_dkg_output_refuses_rel",
     "a validator without DKG output refuses zeta before it touches the pool"),
    ("evidence-trusts-sender-spec", "validator.rs",
     "                *spec == local && e.verify(&local, shamir, roster)",
     "                e.verify(spec, shamir, roster)",
     "c1v2_dealing_evidence_is_checked_against_the_local_spec",
     "dealing evidence is judged under the locally derived spec"),
    ("future-rounds-unbounded", "consensus.rs",
     "        if !self.admit_round(v.signer, b.round) {",
     "        if false && !self.admit_round(v.signer, b.round) {",
     "c1v2_future_round_state_is_bounded_per_signer",
     "at most one future round per signer is stored"),
    ("modulus-range-unchecked", "params.rs",
     "        if !params.modulus_covers_dealings() {",
     "        if false && !params.modulus_covers_dealings() {",
     "c1v2_profile_must_cover_n_and_f",
     "a profile whose modulus is below the range of the detection lemma is refused"),
    ("agreement-2f", "params.rs",
     "            2 * self.f + 1\n        } else {\n            2 * self.f\n",
     "            2 * self.f\n        } else {\n            2 * self.f\n",
     "c1v2_w_certificate_agreement_rule",
     "certificates need 2f + 1 agreeing points"),
    ("degree-2f", "params.rs",
     "        if self.mech.on(Mechanism::DegreeF) {\n            self.f\n",
     "        if self.mech.on(Mechanism::DegreeF) {\n            2 * self.f\n",
     "c1v2_release_robust_to_f_kernel_preserving_shares",
     "sharing degree f (t = f + 1)"),
    ("mpk-first-t", "validator.rs",
     "let pb0 = if self.setup.mech.on(Mechanism::MpkDecode) {",
     "let pb0 = if false {",
     "c1v2_dkg_single_corrupt_vk_cannot_set_mpk",
     "master key from the decoded polynomial"),
    ("dc-unverified", "validator.rs",
     "|| dc.verify(&self.setup, &self.roster);",
     "|| true;",
     "c1v2_release_rejects_unauthenticated_or_forged_decision",
     "decision certificates are verified"),
    ("dc-any-count", "consensus.rs",
     "        count >= setup.quorum()\n",
     "        count >= 1\n",
     "c1v2_release_rejects_unauthenticated_or_forged_decision",
     "a decision certificate needs a quorum of signatures"),
    ("wcert-unverified", "validator.rs",
     "let w = if self.setup.mech.on(Mechanism::VerifyWCert) {",
     "let w = if false {",
     "c1v2_release_rejects_unauthenticated_or_forged_decision",
     "W-certificates are verified"),
    ("pool-relock", "validator.rs",
     "let relock = !self.setup.mech.on(Mechanism::OneIdentityPerPool);",
     "let relock = true;",
     "c1v2_no_fork2_path_and_one_identity_per_pool",
     "one identity per pool"),
    ("erase-on-timeout", "validator.rs",
     "if !self.setup.mech.on(Mechanism::KeepPoolOnTimeout) {",
     "if true {",
     "c1v2_pool_survives_late_round_decision",
     "pools are kept across round timeouts"),
    ("omega-on-precommit", "validator.rs",
     "if !self.setup.mech.on(Mechanism::PreAfterDecision)\n",
     "if true\n",
     "c1v2_no_key_material_or_omega_before_decision",
     "omega only after local decision"),
    ("omega-on-precommit-l12", "validator.rs",
     "if !self.setup.mech.on(Mechanism::PreAfterDecision)\n",
     "if true\n",
     "c1v2_l12_four_round_schedule_exposes_nothing",
     "omega only after local decision (L12 schedule)"),
    ("extension-invalidates-vote", "validator.rs",
     "if !self.setup.mech.on(Mechanism::VoteIgnoresExtension) {",
     "if true {",
     "c1v2_vote_validity_independent_of_extensions",
     "vote validity independent of extensions"),
    ("v3s-64-rows", "params.rs",
     "pub const V3S_ROWS: usize = 384;",
     "pub const V3S_ROWS: usize = 64;",
     "c1v2_v3s_384_rows_and_fs_binding",
     "384 V3S projections"),
    ("v3s-unbound-challenge", "v3s.rs",
     "            .bytes(self.session.domain())\n            .bytes(&self.session.bytes())\n            .u64(dealer as u64)\n            .u64(shamir.n as u64)\n",
     "            .u64(shamir.n as u64)\n",
     "c1v2_v3s_384_rows_and_fs_binding",
     "every challenge of a dealing is bound to its session and dealer"),
    ("v3s-no-norm-check", "v3s.rs",
     "        if projection_norm(m, &part.v0) > norm_bound(block.rows, block.dim, block.sigma_deal) {",
     "        if false && projection_norm(m, &part.v0) > norm_bound(block.rows, block.dim, block.sigma_deal) {",
     "c1v2_v3s_384_rows_and_fs_binding",
     "the norm check on the norm vector"),
    ("v3s-no-combination-check", "v3s.rs",
     "            ok &= zq.add(csub(a, zq.q), mask) == at_point;",
     "            ok &= true || zq.add(csub(a, zq.q), mask) == at_point;",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "check (b): the masked combinations of a party's values against g"),
    ("v3s-no-projection-check", "v3s.rs",
     "                    ok[at + l] &= lhs == rhs;",
     "                    ok[at + l] &= true || lhs == rhs;",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "check (c): the projected combinations against D v0 + u"),
    ("v3s-no-check-b-in-session", "v3s.rs",
     "            ok &= zq.add(csub(a, zq.q), mask) == at_point;",
     "            ok &= true || zq.add(csub(a, zq.q), mask) == at_point;",
     "c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations",
     "without check (b) the dealer of the two-certificate schedule is accepted at a zero column"),
    ("v3s-no-checks-blame", "v3s.rs",
     "                    ok[at + l] &= lhs == rhs;",
     "                    ok[at + l] &= true || lhs == rhs;",
     "c1v2_dealing_malformed_proofs_blame_the_dealer_and_only_the_dealer",
     "a norm vector that is not the projection is the dealer's fault"),
    ("v3s-gamma-without-root", "v3s.rs",
     "            .u64s(&dims)\n            .hash(root)\n            .finish()",
     "            .u64s(&dims)\n            .finish()",
     "c1v2_dealproof_challenges_are_bound_to_what_precedes_them",
     "gamma is derived from the root"),
    ("v3s-statement-without-shape", "v3s.rs",
     "            .u64(self.masked as u64)\n            .u64(self.projected as u64)\n            .u64s(&dims)\n",
     "",
     "c1v2_dealproof_challenges_are_bound_to_what_precedes_them",
     "the challenges are bound to the shape of the proof"),
    ("v3s-matrix-without-g", "v3s.rs",
     "    Hasher::new(b\"c1v3/H_R\")\n        .hash(statement)\n        .hash(g_digest)\n",
     "    Hasher::new(b\"c1v3/H_R\")\n        .hash(statement)\n",
     "c1v2_dealproof_challenges_are_bound_to_what_precedes_them",
     "R is derived after g, from its digest"),
    ("v3s-d-without-g", "v3s.rs",
     "    let seed = Hasher::new(b\"c1v3/H_D\")\n        .hash(statement)\n        .hash(g_digest)\n",
     "    let seed = Hasher::new(b\"c1v3/H_D\")\n        .hash(statement)\n",
     "c1v2_dealproof_challenges_are_bound_to_what_precedes_them",
     "D is derived from the digest of g"),
    ("v3s-d-without-v0", "v3s.rs",
     "        .u64(block as u64)\n        .u64s(v0)\n        .finish();",
     "        .u64(block as u64)\n        .finish();",
     "c1v2_dealproof_challenges_are_bound_to_what_precedes_them",
     "D is derived after the norm vector"),
    ("v3s-mask-not-committed", "v3s.rs",
     "    h.u64s(m_share).finish()",
     "    h.finish()",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "the mask share is in the leaf"),
    ("v3s-leaf-unbound-session", "v3s.rs",
     "    let mut h = Hasher::new(b\"c1v3/leaf\")\n        .bytes(&session.bytes())\n",
     "    let mut h = Hasher::new(b\"c1v3/leaf\")\n",
     "c1v2_dealproof_challenges_are_bound_to_what_precedes_them",
     "a leaf is bound to its session"),
    ("v3s-merkle-unchecked", "v3s.rs",
     "    if opening.path.index != party as u32\n        || !opening.path.verify(&proof.root, shamir.n as u32, leaf)\n    {",
     "    if false\n        && (opening.path.index != party as u32\n            || !opening.path.verify(&proof.root, shamir.n as u32, leaf))\n    {",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "an opening is the committed one"),
    ("v3s-combination-powers-from-zero", "v3s.rs",
     "    zq.mul_lazy(gamma, acc + z)",
     "    csub(zq.mul_lazy(gamma, acc) + z, zq.two_q)",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "the coordinates enter a masked combination with gamma^j, j >= 1: a mask cannot cancel one"),
    ("v3s-one-combination-fewer", "v3s.rs",
     "        t += 1;\n    }\n    t\n}",
     "        t += 1;\n    }\n    t.saturating_sub(1)\n}",
     "c1v2_dealproof_masked_combination_count_is_the_integer_rule",
     "t1 is the least t that meets the integer inequality"),
    ("v3s-one-combination-fewer-in-session", "v3s.rs",
     "        t += 1;\n    }\n    t\n}",
     "        t += 1;\n    }\n    t.saturating_sub(1)\n}",
     "c1v2_dealing_message_sizes_at_n100_match_bounds_py",
     "a session's t1 is the tabulated one (6 at n = 100, 42 at n = 2000)"),
    ("v3s-g-range-unchecked", "v3s.rs",
     "        || proof.blocks.len() != shape.blocks.len()\n        || proof.g.iter().any(|&c| c >= m.q)\n",
     "        || proof.blocks.len() != shape.blocks.len()\n",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "every coefficient of g is below q"),
    ("v3s-v0-u-range-unchecked", "v3s.rs",
     "            && part.v0.iter().chain(&part.u).all(|&c| c < m.q)\n",
     "",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "every element of v0 and u is below q"),
    ("v3s-opening-range-unchecked", "v3s.rs",
     "            .chain(&opening.m_share)\n            .any(|&c| c >= m.q)",
     "            .chain(&opening.m_share)\n            .any(|_| false)",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "every element of an opening is below q"),
    ("v3s-public-shape-unchecked", "v3s.rs",
     "    if !proof_in_shape(m, shape, proof) {\n        return Err(V3sError::Malformed);\n    }\n    for (block, part) in",
     "    for (block, part) in",
     "c1v2_dealing_malformed_proofs_blame_the_dealer_and_only_the_dealer",
     "the public check refuses a proof of the wrong shape or range: such a header is invalid for everyone"),
    ("v3s-share-shape-unchecked", "v3s.rs",
     "    // The receiver's own check does not rely on the public check having run before it.\n    if !proof_in_shape(m, shape, proof) {",
     "    if false {",
     "c1v2_dealproof_malformed_dealings_are_rejected",
     "the receiver's check refuses a proof of the wrong shape without the public check before it"),
    ("masked-combinations-off", "params.rs",
     "        if !self.mech.on(Mechanism::MaskedCombinations) {\n            return 0;",
     "        if true {\n            return 0;",
     "c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations",
     "a session's dealing proofs have the masked combinations"),
    ("header-digest-without-g", "dealing.rs",
     "            .hash(&self.proof.root)\n            .u64s(&self.proof.g)\n",
     "            .hash(&self.proof.root)\n",
     "c1v2_dealing_header_digest_covers_the_proof",
     "the dealer's signature covers g"),
    ("header-digest-without-u", "dealing.rs",
     "            h = h.u64s(&part.v0).u64s(&part.u);",
     "            h = h.u64s(&part.v0);",
     "c1v2_dealing_header_digest_covers_the_proof",
     "the dealer's signature covers u"),
    ("header-public-check-skipped", "dealing.rs",
     "        && v3s::verify_public(shamir.m, &spec.shape(), &h.proof).is_ok()",
     "        && (true || v3s::verify_public(shamir.m, &spec.shape(), &h.proof).is_ok())",
     "c1v2_dealing_malformed_proofs_blame_the_dealer_and_only_the_dealer",
     "a header whose proof fails the public check is invalid for everyone"),
    ("complaint-always-blames-dealer", "dealing.rs",
     "        if open_envelope(spec, shamir, &header.body, c.complainer, &key, ct).is_some() {\n            OpenVerdict::ComplainerFault\n        } else {\n            OpenVerdict::DealerFault\n        },",
     "        if open_envelope(spec, shamir, &header.body, c.complainer, &key, ct).is_some() {\n            OpenVerdict::DealerFault\n        } else {\n            OpenVerdict::DealerFault\n        },",
     "c1v2_dealing_complaints_blame_only_the_guilty",
     "an Open complaint is judged, not believed"),
    ("complaint-key-unsigned", "dealing.rs",
     "    if !committed || !key_is_dealers {",
     "    if !committed {",
     "c1v2_dealing_complaints_blame_only_the_guilty",
     "the key in an Open complaint carries the dealer's signature"),
    ("answer-any-envelope", "dealing.rs",
     '&& a.body\n'
     '            .envelope\n'
     '            .committed_under(&header.body, complainer, shamir.n)',
     "",
     "c1v2_prep_under_delays_exposes_no_share_and_blames_nobody",
     "an answer must carry the committed envelope"),
    ("prep-one-dealer-enough", "params.rs",
     "        if self.mech.on(Mechanism::PrepHonestDealerQuorum) {\n            self.f + 1\n",
     "        if self.mech.on(Mechanism::PrepHonestDealerQuorum) {\n            1\n",
     "c1v2_prep_pool_needs_an_honest_qualified_dealer",
     "a pool needs f + 1 qualified dealers"),
    ("prep-overwrites-pool", "validator.rs",
     "        let refusal = if self.pools.contains_key(&pool) || self.pool_records.contains_key(&pool) {",
     "        let refusal = if false {",
     "c1v2_prep_never_replaces_a_pool",
     "a pool is never replaced"),
    ("buffer-before-verify", "validator.rs",
     "            && m.body.omega.0.len() == self.ring.d\n            && (!self.setup.mech.on(Mechanism::VerifyBeforeBuffer) || m.verify(&self.roster))",
     "            && m.body.omega.0.len() == self.ring.d",
     "c1v2_forged_early_messages_do_not_block_release",
     "early omega is verified before it is buffered"),
    ("omega-only-at-decision", "validator.rs",
     "        if self.setup.mech.on(Mechanism::LateOmega) && !self.config.slot_bound {",
     "        if false {",
     "c1v2_omega_is_sent_when_the_pool_arrives_after_the_decision",
     "omega is sent when the pool arrives after the decision"),
    ("dc-domain-unchecked", "consensus.rs",
     "                || v.domain != domain\n",
     "",
     "c1v2_certificates_are_bound_to_chain_epoch_and_roster",
     "certificates are bound to chain, epoch and roster"),
    ("profile-unchecked", "params.rs",
     "        if f > params.max_f {",
     "        if false && f > params.max_f {",
     "c1v2_profile_must_cover_n_and_f",
     "a profile covers only the f it was derived for"),
    ("no-release-budget", "validator.rs",
     "        if !self.setup.pool_within_budget(pool) {",
     "        if false && !self.setup.pool_within_budget(pool) {",
     "c1v2_release_budget_is_enforced",
     "the release budget is enforced"),
    ("release-budget-per-validator", "validator.rs",
     "        if !self.setup.pool_within_budget(pool) {",
     "        if self.releases >= self.setup.release_budget() {",
     "c1v2_release_budget_is_enforced",
     "the release budget bounds the pools released, not each validator's count"),
    ("encrypt-fixed-seed", "ibe.rs",
     "    getrandom::fill(&mut *seed).expect(\"operating system randomness\");\n    encrypt_with_seed",
     "    encrypt_with_seed",
     "c1v2_encrypt_draws_a_fresh_seed",
     "encrypt draws a fresh seed"),
    ("two-combinations", "shamir.rs",
     "pub const COMBINATIONS: usize = 3;",
     "pub const COMBINATIONS: usize = 2;",
     "c1v2_decoder_combinations_need_a_bound_seed",
     "three random column combinations"),
    ("combination-seed-unbound", "release.rs",
     "        h = h.hash(d);",
     "        let _ = d;",
     "c1v2_combination_seed_binds_every_digest",
     "the combination seed hashes every signed digest"),
    ("no-dealer-minimum", "validator.rs",
     "        if qualified.len() < need {\n",
     "        if false && qualified.len() < need {\n",
     "c1v2_dkg_needs_n_minus_f_qualified_dealers",
     "DKG aborts below n - f qualified dealers"),
    ("no-late-attribution", "validator.rs",
     'if release::on_certified_polynomial(\n'
     '                &self.setup,\n'
     '                &self.shamir,\n'
     '                &self.roster,\n'
     '                &wc.pres,\n'
     '                &m,\n'
     '            ) == Some(false)\n'
     '            {',
     "            if false && release::on_certified_polynomial(&self.setup, &self.shamir, &self.roster, &wc.pres, &m) == Some(false) {",
     "c1v2_attribution_of_off_polynomial_shares",
     "values arriving after the certificate are still attributed"),
    ("no-fo-check", "ibe.rs",
     "    if fo_check {\n",
     "    if false && fo_check {\n",
     "c1v2_releaser_oblivious_and_subset_agreement",
     "FO re-encryption check"),
    ("first-t-combiner", "release.rs",
     "    let (value, certificate, off) = if setup.mech.on(Mechanism::RobustCombine) {",
     "    let (value, certificate, off) = if false {",
     "c1v2_release_robust_to_f_kernel_preserving_shares",
     "the combiner decodes instead of interpolating the first t"),
    ("floor-decomp", "field.rs",
     "        let c0_abs = (abs + half_beta) >> beta_bits;\n        let c0 = (c0_abs ^ sign_mask) - sign_mask;",
     "        let c0 = (centered + half_beta) >> beta_bits;",
     "c1v2_decomp_ties_follow_algorithm_1",
     "Decomp ties round away from zero"),
    ("cdt-53-bits", "gauss.rs",
     "                cdf.push((hi, p.0[0]));",
     "                cdf.push(((hi >> 75) << 75, 0));",
     "c1v2_gaussian_sampler_precision",
     "192-bit CDT thresholds (v1 had 53 bits)"),
    ("no-rounding-bias-correction", "ibe.rs",
     "            .map(|i| m.to_centered(m.add(m.sub(v[i] << p.nu_v, dot.0[i]), bias[i])))",
     "            .map(|i| m.to_centered(m.sub(v[i] << p.nu_v, dot.0[i]) + 0 * bias[i]))",
     "c1v2_decryption_noise_worst_case_dealers",
     "the mean of the rounding terms is removed at decryption"),
    ("ungated-rel", "validator.rs",
     "            if let (Some(dc), Some(w)) = (hr.dc.clone(), hr.agreed_w.clone()) {",
     "            if let (Some(dc), Some(w)) = (hr.dc.clone().or_else(|| self.tm.decisions.values().next().cloned()), hr.agreed_w.clone()) {",
     "c1v2_slot_bound_release_is_one_message_after_decision",
     "zeta needs the decision of its own height"),
    ("zeta-without-echo-quorum", "validator.rs",
     "        if !self.setup.mech.on(Mechanism::EchoQuorum) {",
     "        if true {",
     "c1v2_shares_on_two_polynomials_release_under_one_w",
     "zeta only under a w that n - f validators echoed"),
    ("echo-quorum-below-n-minus-f", "params.rs",
     "    pub fn echo_quorum(&self) -> usize {\n        self.n - self.f\n",
     "    pub fn echo_quorum(&self) -> usize {\n        self.n - self.f - 1\n",
     "c1v2_shares_on_two_polynomials_release_under_one_w",
     "the echo quorum is n - f: two quorums share an honest validator"),
    ("echo-quorum-above-n-minus-f", "params.rs",
     "    pub fn echo_quorum(&self) -> usize {\n        self.n - self.f\n",
     "    pub fn echo_quorum(&self) -> usize {\n        self.n - self.f + 1\n",
     "c1v2_release_completes_on_the_echoes_of_the_honest_validators",
     "the echo quorum is n - f: the honest validators reach it alone"),
    ("echo-unverified", "validator.rs",
     "        if !m.verify(&self.roster) {\n            return;\n        }\n        hr.echoes.insert(m.signer, m);",
     "        hr.echoes.insert(m.signer, m);",
     "c1v2_shares_on_two_polynomials_release_under_one_w",
     "an echo counts only with its signer's signature"),
    ("echo-more-than-once", "validator.rs",
     "        if self.echoed.contains_key(&pool) {\n            return;\n        }",
     "        if false && self.echoed.contains_key(&pool) {\n            return;\n        }",
     "c1v2_shares_on_two_polynomials_release_under_one_w",
     "one echo per pool"),
    ("echo-equivocation-unpunished", "validator.rs",
     'if first.body != m.body\n'
     '                && !hr.echo_convicted.contains(&m.signer)\n'
     '                && m.verify(&self.roster)\n'
     '            {',
     "            if false && first.body != m.body && !hr.echo_convicted.contains(&m.signer) && m.verify(&self.roster) {",
     "c1v2_shares_on_two_polynomials_release_under_one_w",
     "two different echoes of one signer for one pool are evidence"),
    ("echo-evidence-any-pair", "validator.rs",
     "                    && a.body != b.body\n",
     "",
     "c1v2_shares_on_two_polynomials_release_under_one_w",
     "echo evidence needs two different echoes"),
    ("decoder-seed-without-salt", "release.rs",
     'let mut h = Hasher::new(b"c1v2/certify-seed")\n'
     '        .hash(salt)\n'
     '        .u64(digests.len() as u64);',
     "    let mut h = Hasher::new(b\"c1v2/certify-seed\").u64(digests.len() as u64);",
     "c1v2_combination_seed_binds_every_digest",
     "the decoder's combinations depend on a salt the signers do not know"),
    ("decoder-salt-public", "validator.rs",
     "            decode_salt: keccak(&[b\"c1v2/decode-salt\", &seed]),",
     "            decode_salt: [0u8; 32],",
     "c1v2_combination_seed_binds_every_digest",
     "each validator decodes under its own private salt"),
    ("offpolynomial-evidence-on-polynomial", "release.rs",
     "            && on_certified_polynomial(setup, shamir, roster, basis, &self.bad) == Some(false)",
     "            && on_certified_polynomial(setup, shamir, roster, basis, &self.bad).is_some()",
     "c1v2_attribution_of_off_polynomial_shares",
     "evidence needs the accused value off the certified polynomial, column by column"),
    ("echo-quorum-2f-plus-1", "params.rs",
     "    pub fn echo_quorum(&self) -> usize {\n        self.n - self.f\n",
     "    pub fn echo_quorum(&self) -> usize {\n        2 * self.f + 1\n",
     "c1v2_echo_quorum_is_n_minus_f",
     "the echo quorum is n - f, not 2f + 1, when n > 3f + 1"),
    ("key-valid-no-high-part-bound", "ibe.rs",
     'if key\n'
     '        .c0\n'
     '        .0\n'
     '        .iter()\n'
     '        .any(|&c| ring.m.to_centered(c).unsigned_abs() > bounds.c0_inf)\n'
     '    {',
     "    if false && key.c0.0.iter().any(|&c| ring.m.to_centered(c).unsigned_abs() > bounds.c0_inf) {",
     "c1v2_key_valid_bounds_the_high_part_and_the_identity_block",
     "KeyValid bounds every coefficient of c0 by M"),
    ("key-valid-no-identity-block-bound", "ibe.rs",
     "    if ring.norm_sq(&[&key.z3]).sqrt() > bounds.b_3 {",
     "    if false && ring.norm_sq(&[&key.z3]).sqrt() > bounds.b_3 {",
     "c1v2_key_valid_bounds_the_high_part_and_the_identity_block",
     "KeyValid bounds the norm of z3 by B_3"),
    ("no-retransmission", "validator.rs",
     "        if !self.setup.mech.on(Mechanism::Retransmit) {\n            return out;",
     "        if true {\n            return out;",
     "c1v2_a_validator_that_was_behind_gets_the_messages_again",
     "omega, echo and zeta are sent again while the validator has no key"),
    ("repeated-omega-unanswered", "validator.rs",
     "        hr.replied.push(m.signer);\n        out.push(Out::Send { to: m.signer, msg });",
     "        hr.replied.push(m.signer);",
     "c1v2_a_repeated_omega_is_answered_with_the_key",
     "a repeated omega is answered with the key or the W-certificate"),
    ("repeated-omega-answered-every-time", "validator.rs",
     'if hr.replied.contains(&m.signer)\n'
     '            || !hr\n'
     '                .pres',
     "        if !hr.pres",
     "c1v2_a_repeated_omega_is_answered_with_the_key",
     "one answer per signer between two ticks"),
    ("v3s-shape-product-wraps", "v3s.rs",
     "        let g_len = self.masked.checked_mul(degree.checked_add(1)?)?;\n        Some((g_len, self.projected.checked_mul(degree)?))",
     "        Some((self.masked.wrapping_mul(degree.wrapping_add(1)), self.projected.wrapping_mul(degree)))",
     "c1v2_v3s_refuses_a_shape_before_it_allocates",
     "masked * (degree + 1) and projected * degree are computed without wrapping"),
    ("v3s-point-any-degree", "v3s.rs",
     "    if !shape.well_formed(shamir.n) || point.powers.len() != degree + 1 {",
     "    if false {",
     "c1v2_v3s_refuses_a_shape_before_it_allocates",
     "a point that does not fit the spec's degree is refused"),
]


def run_test(test_filter):
    extra = os.environ.get("MUTATE_CARGO_ARGS", "").split()
    cmd = ["cargo", "test", "--release", *extra, "-p", "pqtr-c1", test_filter]
    # cargo runs in its own process group so that a SIGTERM to this runner can stop it and its
    # compilers before the source file is restored.
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            start_new_session=True)
    try:
        out, _ = proc.communicate()
    except BaseException:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait()
        raise
    compiled = "error: could not compile" not in out and "error[E" not in out
    ran = "running 0 tests" not in out and "test result" in out
    failed = proc.returncode != 0 and "FAILED" in out
    return compiled, ran, failed, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="comma-separated mutation names")
    ap.add_argument("--backup-dir")
    args = ap.parse_args()
    # One runner at a time: two runners mutating the same files corrupt each other's results
    # and can write a mutation back as the "original".
    lock = open(__file__, "rb")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("another mutate.py run holds the lock")
    in_git = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if in_git and subprocess.run(["git", "diff", "--quiet", "HEAD", "--", SRC]).returncode != 0:
        sys.exit(f"{SRC} differs from HEAD (a leftover mutation, or uncommitted work); not starting")
    # Turn SIGTERM into an exception so that the `finally` below restores the source file.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    backup_dir = args.backup_dir or tempfile.mkdtemp(prefix="pqtr-c1-mutate-")
    os.makedirs(backup_dir, exist_ok=True)
    only = set(args.only.split(",")) if args.only else None
    unknown = (only or set()) - {m[0] for m in MUTATIONS}
    if unknown:
        ap.error(f"unknown mutation(s): {', '.join(sorted(unknown))}")
    results = []
    for name, rel, old, new, test_filter, what in MUTATIONS:
        if only and name not in only:
            continue
        path = os.path.join(SRC, rel)
        with open(path) as fh:
            original = fh.read()
        if original.count(old) != 1:
            results.append((name, "STALE", what, test_filter))
            print(f"{name}: STALE (pattern found {original.count(old)} times in {rel})", flush=True)
            continue
        backup = os.path.join(backup_dir, f"{name}--{rel}")
        shutil.copyfile(path, backup)
        try:
            with open(path, "w") as fh:
                fh.write(original.replace(old, new))
            compiled, ran, failed, out = run_test(test_filter)
        finally:
            with open(path, "w") as fh:
                fh.write(original)
        if not compiled:
            verdict = "DOES-NOT-COMPILE"
        elif not ran:
            verdict = "NO-TEST-RAN"
        elif failed:
            verdict = "KILLED"
        else:
            verdict = "SURVIVED"
        results.append((name, verdict, what, test_filter))
        detail = ""
        if verdict == "KILLED":
            lines = [l.strip() for l in out.splitlines() if "panicked at" in l or l.strip().startswith("mutation") or "assertion" in l]
            detail = " | " + " ".join(lines[:2])[:220]
        print(f"{name}: {verdict} by {test_filter} ({what}){detail}", flush=True)
    killed = sum(1 for r in results if r[1] == "KILLED")
    print(f"summary: {killed} of {len(results)} mutations killed", flush=True)
    return 0 if killed == len(results) and results else 1


if __name__ == "__main__":
    sys.exit(main())
