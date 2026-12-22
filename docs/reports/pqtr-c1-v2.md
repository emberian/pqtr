# pqtr-c1 v2: implementation report

Lane: build of the corrected C1 design (`docs/c1/v2/`), 2026-12-21.
Tags: [READ] file or source location; [RAN] command and result; [INFERRED] our own reasoning.
Test names are in `crates/pqtr-c1/src/tests/`; `cargo test --release -p pqtr-c1 <name>` runs one.

## 0. The question

*With f arbitrary Byzantine validators, can any finalized identity fail to decrypt, can one corrupt validator plant a trapdoor in the master key, and can an honest validator be blamed?*

**Can a finalized identity fail to decrypt? Not in any execution we could construct, under two conditions that are assumptions and one that is not proved.**

- What was attacked, each with f corrupt validators and each ending with every honest validator holding the same `KeyValid` key that opens an honest ciphertext:
  - f shifted ζ, delivered before the honest ones; f silent validators; e wrong and f − e silent. [RAN `c1v2_release_robust_to_f_kernel_preserving_shares`, n = 10; `…_n100` at n = 100, f = 33 with the real parameter set, 33 shifted shares, where v1 stopped at 16]
  - f forged ω on a polynomial through f honest points with a chosen value at 0. No validator certifies it; the honest w is certified once the honest ω arrive. [RAN `c1v2_w_certificate_agreement_rule`, f = 3 and f = 33]
  - A height decided on round 0's precommits after every honest validator had timed out to round 1 (the schedule that made v1 erase its pool). [RAN `c1v2_pool_survives_late_round_decision`]
  - The four-round schedule of L12 §1.3, in which 2f honest validators precommit a value that loses. [RAN `c1v2_l12_four_round_schedule_exposes_nothing`]
  - Garbage vote extensions in the pipelined mode. [RAN `c1v2_vote_validity_independent_of_extensions`]
  - Forged or replayed decision certificates and W-certificates: no ω or ζ is produced and the pool is not consumed. [RAN `c1v2_release_rejects_unauthenticated_or_forged_decision`]
  - All f corrupt members of a Prep committee disqualified; the pool is the one honest dealing. [RAN `c1v2_prep_committee_has_f_plus_1_and_needs_one_qualified`]
- Assumption 1: the complaint rounds of the DKG and of Prep are synchronous, so every honest validator ends with a share from every qualified dealer (ENP24's model; `IMPLEMENTATION_NOTES.md` §2.3). The spec's alternative, a qualified set fixed by 2f + 1 acknowledgements, does not give this and is not implemented.
- Assumption 2: every honest ω and ζ is eventually delivered, and the pool for the height was dealt before the decision.
- **Not proved: that f malicious Prep dealers cannot push the decryption noise above q/4.** The parameters were changed so that the margin is there if the dealing proof is sound; the soundness of the dealing proof for wide masks modulo q is open.
  - The V3S check proves that an accepted mask is at most 15.6 times the honest norm (2^-128 per challenge) or 20.4 times (2^-192), not the 8 that `params.md` budgets. I derived this from 2026/1920 Lemma 4.1 after the prior-constructs review reported 15.6; the two agree. [RAN `v3s::proven_slack`, asserted in R-13]
  - With `params.md`'s widths, 33 dealers at slack 20.4 leave 0.09 bits of margin at the 2^-128 tail. [RAN R-13: `P-R4096-spec-Q40 … gamma = 20.43 … margin +0.09 bits`]
  - `P_R4096` now uses a release budget of 2^36 instead of 2^40. Margin: 1.44 bits at slack 15.6 and 1.33 bits at 20.6. The bound is the 2^-128 tail of the root-mean-square noise measured over 2^16 encryptions per case; no encryption failed. Sizes and q are unchanged. [RAN R-13, §4.3]
  - What a dealer actually gets past the check without retrying is about 5 times the honest norm. [RAN R-13]
  - Open: the projection lemma needs the proved bound to be below q/(563·√M) = 2^45.4; the mask dealing needs 2^47.5. ENP24 uses a larger dealing modulus for this; the crate does not. (`IMPLEMENTATION_NOTES.md` §2.1.)
  - At n = 2000 `params.md`'s profile misses the budget by 2 to 4 bits. `P_R4096_N2000` (q = 2^62, budget 2^30) measures 1.54, 1.25 and 1.04 bits at slacks 8, 15.6 and 20.6 with 666 malicious dealers. [RAN R-13, 2^16 encryptions per case]
  - **A bug this exposed, now fixed.** The rounding of u1 and u2 has mean ½ per coefficient, not 0. Malicious dealers can give z3 a sign pattern that makes that mean add up over all 4096 coefficients: about 2^57.9 at n = 2000 and slack 20.6, where q/4 = 2^60. Before the fix R-13 measured −0.22 bits there. The decryptor now adds the known mean back (`ibe::rounding_bias`, no format change), and R-13's dealers use the worst sign pattern. Neither `spec.md` nor `params.md` has this; their noise analyses treat rounding as zero-mean. (`IMPLEMENTATION_NOTES.md` §2.5.)

**Can one corrupt validator plant a trapdoor in the master key? No.**

- The v1 attack is replayed: validator j waits for the honest vk_i and rewrites vk_j so that the first t interpolate to a·T + T′ for its own (T′, T). Result: every honest validator derives b = β − (a·s + s′) for the secret its honest peers' shares encode; each holds signed evidence against j; a key extracted with the adversary's T fails `KeyValid`. [RAN `c1v2_dkg_single_corrupt_vk_cannot_set_mpk`, part A]
- With f corrupt validators placing their vk on a second polynomial through f honest points: all n delivered gives the true polynomial and evidence against all f; partial deliveries give "not yet decodable", never the forged polynomial. [RAN same test, part B]
- The test is not vacuous: with the master key interpolated from the first t values (v1), the same run ends with the adversary's mpk and its key decrypts; with the acceptance count lowered to 2f, the forged polynomial is accepted. [RAN same test, mutation branches; `mutate.py` `mpk-first-t`, `agreement-2f`]
- What a corrupt dealer can do: contribute its own dealt secret (which it knows), and choose whether its dealing and its salt count. That is the bias ENP24's DKG allows; the theorem's C4 counts only the f + 1 honest dealers.
- The limit of this profile: any f + 1 validators who pool their long-term shares hold the trapdoor. [RAN `c1v2_f_plus_1_long_term_shares_are_the_trapdoor`; spec §1]

**Can an honest validator be blamed? No evidence object names one, and the ways we tried to frame one fail.**

- Blame exists only as `Evidence`: a signed dealing header with a signed complaint that shows a bad committed envelope; a signed `Open` complaint that shows nothing; a signed vk, ω or ζ off a polynomial that 2f + 1 other signed values lie on. Each is re-checked from public data by `Evidence::verify`.
- After every adversarial run above, every evidence object held by an honest validator names a corrupt validator and verifies. [RAN: `assert_no_honest_blamed` in `c1v2_dealing_complaints_blame_only_the_guilty`, `c1v2_dkg_single_corrupt_vk_cannot_set_mpk`, `c1v2_w_certificate_agreement_rule`, `c1v2_release_robust_to_f_kernel_preserving_shares`, `c1v2_attribution_of_off_polynomial_shares`, `c1v2_no_key_material_or_omega_before_decision`]
- Framing attempts that fail: a corrupt recipient opens a good envelope from an honest dealer (it becomes evidence against the recipient); a corrupt recipient claims it got nothing (the honest dealer answers in public and stays qualified); an honest ω presented as "off the polynomial"; a certificate of fewer than 2f + 1 values; a fabricated value under an honest name. [RAN `c1v2_dealing_complaints_blame_only_the_guilty`, `c1v2_attribution_of_off_polynomial_shares`]
- An honest dealer can be dropped without evidence only by failing to answer a `Missing` complaint in its round, which under the synchrony assumption it never does. A drop is not blame: no evidence object exists for it.
- In the L12 schedule the honest validators who precommit two different values in two rounds are not accused of anything: precommits carry nothing.

## 1. What was built

`crates/pqtr-c1` was rewritten in place. The v1 modules are gone.

| Module | Content |
|---|---|
| `params` | `C1Params` (degree and modulus are fields), profiles P-R4096, P-R4096-N2000, a degree-256 test profile; `Setup` (n, f, degree, quorum, committee, B_z) |
| `field`, `ring` | Barrett arithmetic; negacyclic NTT for X^d + 1; `Decomp_β` as 2026/021 Algorithm 1 |
| `gauss` | 192-bit table sampler; radix-2 convolution for wide widths |
| `shamir` | Shamir sharing on a radix-2 domain; Gao decoder with an agreement threshold; interleaved decoding |
| `v3s` | ENP24 V3S, 384 rows, challenge bound to (domain, chain, epoch, pool, block, dealer, root) |
| `dealing` | A dealing session: headers, envelopes, `Open` and `Missing` complaints, answers, the verdict |
| `consensus` | Tendermint (arXiv:1807.04938 Alg. 1), one state machine per validator; decision certificates |
| `release` | PreMsg, RelMsg, VkMsg; certificates; off-polynomial evidence; the combiner; posted keys |
| `validator` | One validator: keys, shares, pools, consensus, release rules |
| `ibe` | Encrypt, `KeyValid`, decrypt with the FO check |
| `sim` | The harness: broadcast rounds for dealing, a message queue with caller-controlled order, the adversary interface |
| `msg` | `Signed<T>` with ML-DSA-65 (`pqtr_core::sig`), roster, setup |

How the brief's four requirements are met:

- **Each validator an object with only its own state.** `Validator` holds its keys, shares and message logs. It learns everything else through `deal_round*` (broadcast rounds) and `handle` (network).
- **The adversary controls corrupt validators' messages arbitrarily.** Corrupt validators are also `Validator` objects whose every output passes through test-supplied hooks; the test signs anything with corrupt keys (`Sim::adv_sign`, which refuses honest indices) and injects any message. Delivery order is the test's.
- **Blame only from signed messages.** See §0, third answer.
- **Challenges from coins drawn after commitments.** The V3S matrix is a hash of the Merkle root that commits to every share, bound to the session. The DKG seeds come from salts committed in round 1 and revealed in round 2. The coefficients that combine share columns in the decoder are a hash of all the signed messages being decoded.

Flow of one height: Tendermint decides h → each validator, on its own verified decision, binds pool π(h) to id_h and broadcasts ω → 2f + 1 ω on one polynomial fix w_h → each validator broadcasts ζ and erases its pool share → anyone decodes (z1, z3) from 2f + 1 agreeing ζ, rebuilds the first block and checks `KeyValid`.

## 2. Deviations from the specification

Listed with reasons in `docs/c1/v2/IMPLEMENTATION_NOTES.md` §1. In short:

- Complaints: pairwise envelopes under a signed Merkle commitment, per-session keys, `Open` and `Missing` complaints. ENP24's own algorithms broadcast ciphertexts and reveal long-term keys.
- A dealer that withholds its salt contributes a zero salt instead of being disqualified.
- `digest(DC_h)` is the sender's own certificate; `digest(WC_h)` is H(h, id_h, w_h).
- Consensus quorum ⌈(n + f + 1)/2⌉ when n > 3f + 1.
- The DKG aborts below n − f qualified dealers.
- Late values are still attributed.
- Not built: VerParity and the full release format, PRG-seeded shares, on-demand Prep, the acknowledgement variant of the Prep qualified set, resharing, re-keying.
- Added on the coordinator's request after L22: degree and modulus as parameters; posted keys; slot-bound identities (off by default).
- **Parameters.** `P_R4096` has the release budget 2^36 and mask width 2^37.05, where `params.md` §3 has 2^40 and 2^39.05 (§0, first answer). `params.md`'s values are `P_R4096_SPEC_Q40`. `P_R4096_N2000` is new.

## 3. Tests

[RAN `cargo test --release -p pqtr-c1 c1v2_ -- --skip n100`: 30 passed, 0 failed, 2 ignored, with the rounding-mean fix; the n = 100 test and the ignored d = 4096 test were run separately, §4.3.]

| tests.md | Test | Mutation shown inside the test |
|---|---|---|
| R-1 | `c1v2_dkg_single_corrupt_vk_cannot_set_mpk` | first-t interpolation: adversary's mpk; 2f acceptance: forged polynomial |
| R-2 | `c1v2_release_rejects_unauthenticated_or_forged_decision` | unverified DC: ω for a forged block; unverified WC: release with c0 = 1 |
| R-3 | `c1v2_no_fork2_path_and_one_identity_per_pool` | re-lockable pool: ω for two identities |
| R-4 | `c1v2_w_certificate_agreement_rule` (f = 3, 33) | 2f acceptance: forged w certified and released on |
| R-5 | `c1v2_release_robust_to_f_kernel_preserving_shares`, `…_n100` | degree 2f: no key; first-t combiner: key fails the norm |
| R-6 | `c1v2_attribution_of_off_polynomial_shares` (ω, ζ); R-1 (vk) | — |
| R-7 | `c1v2_pool_survives_late_round_decision` | erase on timeout: decided height unreleasable |
| R-8 | `c1v2_no_key_material_or_omega_before_decision` (12 random schedules, standalone and pipelined); `c1v2_l12_four_round_schedule_exposes_nothing` | ω on the precommit: early ω detected; 2f honest ω for the losing outcome and no release of the decided one |
| R-9 | `c1v2_vote_validity_independent_of_extensions` | bad extension invalidates the vote: no decision while one honest validator is slow |
| R-10 | `c1v2_v3s_384_rows_and_fs_binding`, `c1v2_v3s_64_rows_is_grindable` | 64 rows: oversized dealing accepted after 1080 tries |
| R-11 | `c1v2_dkg_rank1_mpk_full_precision` | — |
| R-12 | `c1v2_ntru_trapdoor_small_degree`; `c1v2_ntru_trapdoor_d4096_reduction_object` (ignored, recorded in §4.3) | — |
| R-13 | `c1v2_decryption_noise_worst_case_dealers` (slack measured, 8, 15.6, 20.6; `P_R4096`, `params.md`'s widths, `P_R4096_N2000` with 666 dealers) | `params.md`'s widths: 0.09 bits at the proven slack; rounding mean not removed: fails at n = 2000 |
| R-14 | `c1v2_hint_bound_tail` | — |
| R-15 | `c1v2_releaser_oblivious_and_subset_agreement` | no FO check: a ciphertext with foreign coins opens |
| R-16 | `c1v2_gaussian_sampler_precision` | — |

Tests beyond tests.md: `c1v2_dealing_complaints_blame_only_the_guilty`; `c1v2_f_plus_1_long_term_shares_are_the_trapdoor`; `c1v2_honest_end_to_end` and `…_p_r4096_n10`; `c1v2_rs_decoder_radius_and_agreement`; `c1v2_v3s_spectral_bound`; `c1v2_ring_ntt_matches_schoolbook`; `c1v2_ibe_roundtrip_with_central_trapdoor`; and the regressions for the v1 conformance failures (`c1v2_decomp_ties_follow_algorithm_1`, `c1v2_dkg_needs_n_minus_f_qualified_dealers`, `c1v2_prep_committee_has_f_plus_1_and_needs_one_qualified`; the missed-Pre case is in R-15, the timeout case is R-7, the Gaussian-width case is in R-16), `c1v2_slot_bound_release_is_one_message_after_decision`.

The three audit attacks (R-1, R-2, R-3) are ported as attacks: the adversary does what the audit's tests did, and the assertions are that it fails.

R-8 is checked from outside the validators: the event log is replayed, and every ω or ζ an honest validator puts on the wire must be preceded, at that validator, by a block with the right outcome and a quorum of valid precommits for it in one round (and, for ζ, by 2f + 1 ω).

### 3.1 Source-level mutation runs

`crates/pqtr-c1/scripts/mutate.py` edits one line, runs one test, expects it to fail, and restores the file. [RAN at commit `6e3af93` in two parts (the first 11 in one run, the other 12 with `--only` after an interruption), and the mutation added with the rounding-mean fix at `cace86c`; output below, one line per mutation.]

- In the first full run (commit `800a455`) `ungated-rel` survived: `c1v2_slot_bound_release_is_one_message_after_decision` did not try to release before the height's own decision. The test now does, and the mutation is killed.
- A run interrupted by a session restart kept running unseen, and a second run overlapped it. Both mutated the same files, and three mutations were left in the tree. The tree was restored to the commit and both runs' later results were discarded. The runner now holds a lock, refuses to start when the crate's sources differ from git, and restores the file and stops cargo on SIGTERM.

```
agreement-2f: KILLED by c1v2_w_certificate_agreement_rule (certificates need 2f + 1 agreeing points)
degree-2f: KILLED by c1v2_release_robust_to_f_kernel_preserving_shares (sharing degree f (t = f + 1))
mpk-first-t: KILLED by c1v2_dkg_single_corrupt_vk_cannot_set_mpk (master key from the decoded polynomial)
dc-unverified: KILLED by c1v2_release_rejects_unauthenticated_or_forged_decision (decision certificates are verified)
dc-any-count: KILLED by c1v2_release_rejects_unauthenticated_or_forged_decision (a decision certificate needs a quorum of signatures)
wcert-unverified: KILLED by c1v2_release_rejects_unauthenticated_or_forged_decision (W-certificates are verified)
pool-relock: KILLED by c1v2_no_fork2_path_and_one_identity_per_pool (one identity per pool)
erase-on-timeout: KILLED by c1v2_pool_survives_late_round_decision (pools are kept across round timeouts)
omega-on-precommit: KILLED by c1v2_no_key_material_or_omega_before_decision (omega only after local decision)
omega-on-precommit-l12: KILLED by c1v2_l12_four_round_schedule_exposes_nothing (omega only after local decision (L12 schedule))
extension-invalidates-vote: KILLED by c1v2_vote_validity_independent_of_extensions (vote validity independent of extensions)
v3s-64-rows: KILLED by c1v2_v3s_384_rows_and_fs_binding (384 V3S projections)
v3s-unbound-challenge: KILLED by c1v2_v3s_384_rows_and_fs_binding (Fiat-Shamir challenge bound to the session)
v3s-no-norm-check: KILLED by c1v2_v3s_384_rows_and_fs_binding (V3S norm check)
v3s-no-projection-check: KILLED by c1v2_dealing_complaints_blame_only_the_guilty (V3S share consistency check)
complaint-always-blames-dealer: KILLED by c1v2_dealing_complaints_blame_only_the_guilty (an Open complaint is judged, not believed)
no-dealer-minimum: KILLED by c1v2_dkg_needs_n_minus_f_qualified_dealers (DKG aborts below n - f qualified dealers)
no-late-attribution: KILLED by c1v2_attribution_of_off_polynomial_shares (values arriving after the certificate are still attributed)
no-fo-check: KILLED by c1v2_releaser_oblivious_and_subset_agreement (FO re-encryption check)
first-t-combiner: KILLED by c1v2_release_robust_to_f_kernel_preserving_shares (the combiner decodes instead of interpolating the first t)
floor-decomp: KILLED by c1v2_decomp_ties_follow_algorithm_1 (Decomp ties round away from zero)
cdt-53-bits: KILLED by c1v2_gaussian_sampler_precision (192-bit CDT thresholds (v1 had 53 bits))
ungated-rel: KILLED by c1v2_slot_bound_release_is_one_message_after_decision (zeta needs the decision of its own height)
no-rounding-bias-correction: KILLED by c1v2_decryption_noise_worst_case_dealers (the mean of the rounding terms is removed at decryption)
summary: 24 of 24 mutations killed (11 in the first part, 12 in the second at 6e3af93; the last at cace86c, where no-fo-check was rerun and killed)
```

## 4. Measurements

All on one 12-core laptop that other jobs kept at a load average above 100, so times are upper bounds and vary by a factor of two between runs. Sizes are exact: ring elements packed at ⌈log₂ q⌉ bits, ML-DSA-65 signatures (3309 B).

### 4.1 n = 100, f = 33, P-R4096

[RAN `c1v2_bench --n 100 --f 33 --params r4096 --threads 4` at commit `6e3af93`; all 100 validators run every step; 33 corrupt validators follow the dealing protocols, then 4 send an off-polynomial ω, 4 a shifted ζ, 29 are silent. Two earlier runs at `params.md`'s widths gave the same sizes except the posted key, and times up to twice these.]

| Object | Bytes |
|---|---|
| mpk | 31,296 |
| ciphertext (KEM part) | 74,400 (+ 65 B AEAD body for a 17-byte message) |
| PreMsg (ω) | 31,346 + 3,309 signature |
| RelMsg (ζ, compact) | 62,602 + 3,309 |
| posted key | 48,131 (49,667 at `params.md`'s widths) |
| decision certificate (67 precommits) | 222,015 |
| DKG: header / envelope | 102,990 / 65,994 |
| DKG: received per validator | 16.1 MiB (+ 3.3 MiB of vk messages) |
| DKG: sent per dealer | 6.39 MiB |
| Prep: header / envelope | 202,574 / 100,415 |
| Prep: received per validator per pool | 9.82 MiB |
| Prep: sent per committee member per pool | 9.77 MiB |
| release: received per validator, all shares | 9.59 MiB (ω and ζ from 100) |
| release: received per validator, posted key | 3.35 MiB (ω from 100, one key) |

`params.md` §4 lists 3.19 MB for "pool inbound per validator per height". The measured 9.82 MiB includes the V3S proofs every validator must receive (34 headers of 203 KB), which that table omits.

| Step | Time |
|---|---|
| DKG, whole network | 9.1 s wall on 4 threads |
| Prep of one pool, whole network | 6.9 s wall |
| one DKG dealing / one Prep dealing (dealer, one thread) | 0.12 / 0.33 s |
| check one DKG / Prep dealing (one validator) | 1.5 / 5.2 ms, plus 5.2 / 11.2 ms once per dealing to expand the challenge |
| consensus, one round, 100 validators | 0.2 s wall |
| ω phase, all validators certify w | 0.9 s wall |
| certify w (71 messages, 4 off) | 4.5 ms |
| combine (71 messages, 4 off) | 9.3 ms |
| check a posted key | 1.2 ms |
| encrypt / decrypt / KeyValid | 2.4 / 5.6 / 0.8 ms |
| check one evidence object | 7.9 ms |
| ML-DSA-65 sign / verify | 0.43 / 0.11 ms |
| whole run | 18 s wall (0.87 GiB peak in an earlier run under `/usr/bin/time`) |

The harness memoises signature verification per message object: 75,255 verifications were requested by validators and 1,281 were computed. A deployment computes each one; at 0.11 ms that is 0.08 s per validator for the whole run.

### 4.2 n = 2000, f = 666, P-R4096-N2000 (one run)

[RAN `c1v2_bench --n 2000 --f 666 --params n2000 --threads 6 --verify-sample 200 --share-verdicts` at commit `6e3af93`, P-R4096-N2000 at its current widths. The run did not finish in this lane: at a load average of 100–135 it got about 2.3 cores, and the whole network's work is about 41,000 CPU-seconds (below). The per-operation figures it printed first are these.]

| Operation (one thread) | Time |
|---|---|
| one DKG dealing (dealer: 2000 shares, V3S proof) | 7.07 s |
| check one DKG dealing (one validator) | 11.9 ms, plus 9.2 ms once per dealing to expand the challenge |
| one Prep dealing (committee member) | 12.1 s |
| check one Prep dealing (one validator) | 29.4 ms, plus 48.2 ms once per dealing to expand the challenge |
| ML-DSA-65 sign / verify | 0.46 / 0.116 ms |
| setup: 2000 signing keys and pairwise keys | 39.1 s wall |

What follows from them [INFERRED arithmetic]:
- **Prep is the cost at this size.** Each validator checks 667 Prep dealings per pool: 667 × 77.6 ms = 52 CPU-seconds per pool, one pool per height. Each committee member spends 12 s per pool dealing. At one height per second a validator needs about 50 cores for Prep checking alone, or pools dealt well ahead and checking spread over time. The DKG is a one-time 42 CPU-seconds per validator (2000 × 21.1 ms) and 7 s per dealer.
- The whole simulated network: DKG 2000 × 7.07 s of dealing plus 200 × 2000 × 21.1 ms of checking (with `--verify-sample 200`), about 22,600 CPU-seconds; Prep 667 × 12.1 s plus 200 × 667 × 77.6 ms, about 18,400.
- Sizes are not from this run. The dealing traffic per validator scales as in `IMPLEMENTATION_NOTES.md` §4 (about 2.7 GiB per pool at n = 2000).

The two shortcuts, used only here: `--verify-sample 200` lets validators 200–1999 take shares without checking them (the first 200 check everything, so the per-validator figures above are real); `--share-verdicts` computes each complaint verdict once and gives it to every validator, where a deployment has each validator compute it.

The run was stopped after 50 minutes (about 6,500 CPU-seconds, inside the DKG): at that rate it would not have finished within its 4-hour limit. Its whole-network figures are not in this report.

### 4.3 Recorded heavy runs

R-12 and R-5 at commit `6e3af93`, R-13 at `cace86c` (the test binary of `cargo test --release`, run one test at a time). R-12 took over 18 minutes with the earlier one-bit-per-round Babai reduction and was stopped; the reduction that takes up to 25 quotient bits per round finishes in 16 s.

```
== R-12 NTRU trapdoor at d = 4096
test tests::numeric::c1v2_ntru_trapdoor_d4096_reduction_object ... d = 4096, q = 2305843009213554689: ||(f,g)|| = 1.1687 sqrt(q), ||T||_GS = 1.1958 sqrt(q), ||(F,G)|| = 21.60 sqrt(q), 1 attempt(s), 15.91529875s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 32 filtered out; finished in 15.92s
== R-13 with 2^16 encryptions per case (commit cace86c, with the rounding-mean fix)
proven slack of the mask dealing: 15.64 at 2^-128 per challenge, 20.43 at 2^-192
largest flat secret accepted by V3S with zero blinding: 5.00 x honest norm
P-R4096 f = 33 gamma = 5.00: 65536 encryptions: max |noise| = 2^56.42, rms = 2^54.37; bound 13.93 x 2^53.24 + 2^55 = 2^57.35; q/4 = 2^59.00; margin +1.65 bits; 13.93 x rms = 2^58.17; key norm 2^53.24 (B_z 2^54.54)
P-R4096 f = 33 gamma = 8.00: 65536 encryptions: max |noise| = 2^56.27, rms = 2^54.39; bound 13.93 x 2^53.31 + 2^55 = 2^57.41; q/4 = 2^59.00; margin +1.59 bits; 13.93 x rms = 2^58.19; key norm 2^53.30 (B_z 2^54.54)
P-R4096 f = 33 gamma = 15.64: 65536 encryptions: max |noise| = 2^56.38, rms = 2^54.43; bound 13.93 x 2^53.49 + 2^55 = 2^57.56; q/4 = 2^59.00; margin +1.44 bits; 13.93 x rms = 2^58.23; key norm 2^53.47 (B_z 2^54.54)
P-R4096 f = 33 gamma = 20.60: 65536 encryptions: max |noise| = 2^56.52, rms = 2^54.47; bound 13.93 x 2^53.62 + 2^55 = 2^57.67; q/4 = 2^59.00; margin +1.33 bits; 13.93 x rms = 2^58.27; key norm 2^53.59 (B_z 2^54.54)
P-R4096-spec-Q40 f = 33 gamma = 8.00: 65536 encryptions: max |noise| = 2^56.72, rms = 2^54.58; bound 13.93 x 2^53.93 + 2^55 = 2^57.93; q/4 = 2^59.00; margin +1.07 bits; 13.93 x rms = 2^58.38; key norm 2^53.92 (B_z 2^55.58)
P-R4096-spec-Q40 f = 33 gamma = 20.43: 65536 encryptions: max |noise| = 2^57.51, rms = 2^55.22; bound 13.93 x 2^55.01 + 2^55 = 2^58.91; q/4 = 2^59.00; margin +0.09 bits; 13.93 x rms = 2^59.02; key norm 2^55.00 (B_z 2^55.58)
P-R4096-N2000 f = 666 gamma = 8.00: 65536 encryptions: max |noise| = 2^57.41, rms = 2^55.40; bound 13.93 x 2^54.37 + 2^56 = 2^58.46; q/4 = 2^60.00; margin +1.54 bits; 13.93 x rms = 2^59.20; key norm 2^54.35 (B_z 2^55.74)
P-R4096-N2000 f = 666 gamma = 15.64: 65536 encryptions: max |noise| = 2^57.55, rms = 2^55.50; bound 13.93 x 2^54.72 + 2^56 = 2^58.75; q/4 = 2^60.00; margin +1.25 bits; 13.93 x rms = 2^59.30; key norm 2^54.67 (B_z 2^55.74)
P-R4096-N2000 f = 666 gamma = 20.60: 65536 encryptions: max |noise| = 2^57.82, rms = 2^55.59; bound 13.93 x 2^54.96 + 2^56 = 2^58.96; q/4 = 2^60.00; margin +1.04 bits; 13.93 x rms = 2^59.39; key norm 2^54.90 (B_z 2^55.74)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 32 filtered out; finished in 702.75s
== R-5 at n = 100, P-R4096
test tests::release_tests::c1v2_release_robust_to_f_kernel_preserving_shares_n100 ... n = 100 DKG + one Prep: 17.160913209s
total 126.586374542s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 32 filtered out; finished in 126.59s
== R-14 with 2^20 samples (commit 800a455; the test's computation is unchanged since)
test tests::numeric::c1v2_hint_bound_tail ... Q' = 2^20: max_j sum |c_i(zeta_j)|^2 / (Q' d (2M+1)^2 / 12) = 1.00312; tail allowance 1 + 0.01360
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 32 filtered out; finished in 94.23s
```

## 5. Unproven or unchecked

1. **The V3S norm bound for mask dealings.** The proofs run modulo q, where the range condition of the projection lemma fails by about 2 bits with the new widths (5 with `params.md`'s); ENP24 uses a larger dealing modulus for this. No attack known. (`IMPLEMENTATION_NOTES.md` §2.1)
2. **The slack and the lemma's model.** The slack figures (15.6, 20.4) use the χ² model of the projection that 2026/1920 and LNP22 use; the prior-constructs review reports that the intermediate claim of LNP22's lemma fails for 1-sparse vectors. With item 1, decryption correctness against malicious dealers is measured and budgeted, not proved.
3. **B_R**, the bound on s₁(RᵀR): a Gaussian-matrix formula, checked on three matrices per shape.
4. **Theorem 1** is a proof sketch in `theorem.md`. Nothing here mechanises it. The code matches its game in these points: one identity per pool, ω and ζ only for decided identities, certificates verified.
5. **The decoder's three random combinations**: a wrong row survives with probability q⁻³ per hash query [INFERRED]. Not written up as a lemma.
6. **Hardness estimates.** The estimator lane's rerun on SageMath (`docs/c1/scripts/ESTIMATES.md` §3, §7) gives, for P-R4096 in the MATZOV model: key 245.9, ciphertext 229.8, MSIS 308.7 bits; no NTRU attack below the estimator's ceiling. The mask widths do not enter the key or ciphertext instances. The MSIS figure was computed at 2B_z = 2^54.6 (`params.md`'s B_z); the code's B_z is 2^54.54, so 2B_z = 2^55.54, about one bit larger (`IMPLEMENTATION_NOTES.md` §3 item 1). Not rerun at that bound. P-R4096-N2000 (q ≈ 2^62) is not in that table; the nearest row, L22's d = 4096, q = 2^62 profile, gives key 241.1 and ciphertext 226.0 bits [READ ESTIMATES.md §4; a similar instance, not ours].
7. **The hint-bound tail** uses an exponential model of |c(ζ)|².
8. **Profile P-R4096-N2000** was derived with the v2 script's formulas; its worst-case noise is measured in R-13 (2^11 encryptions per case, not 2^16). Its MSIS and lattice-estimator figures are not computed.
9. **Tendermint.** The state machine follows Algorithm 1 line by line and reproduces L12's execution, but it is tested, not verified. Votes do not carry the chain identifier or the epoch; a deployment that reuses signing keys across chains must add them.
10. **Prep under partial synchrony**: the complaint window is assumed.
11. **Timing side channels**: the samplers scan whole tables; nothing else was written or checked for constant time.
12. **The setup** (pairwise keys) is assumed, as in ENP24.

## 6. What I did not read, and did not do

- Not read: [Ngu22] and LNP22 (source of the large-norm lemma); 2026/1920 beyond Lemma 4.1 and the two pages around it; 2026/2898; the prior-constructs review beyond §1.2, §1.3 and §3.5; the proofs in ENP24's appendices; KLSS23; 2025/1958; 2026/1585; the Falcon specification (the NTRUSolve in the test follows the field-norm recursion from memory); 2020/337 (the linear-image theorem is cited as L22 and the v1 notes describe it); 2021/1486; L19 beyond the lines `spec.md` quotes; L22 beyond §2.3 and §3.1–§3.6; `docs/c1/proof_and_attacks.md` and `docs/reports/carbon-c1.md`; `docs/c1/v2-2f/` (the sibling lane's work).
- Not done: a lattice-estimator run of my own (§5 item 6); whether 2026/021's analysis has the rounding-mean issue of §0; a q_V3S modulus; VerParity; PRG-seeded shares; a 3-smooth ring; on-demand Prep; state sync for late validators.
- The n = 2000 run uses two shortcuts that the n = 100 run and the tests do not; they are stated in §4.2.

## 7. Reproduce

```
cargo test --release -p pqtr-c1 c1v2_ -- --skip n100
cargo test --release -p pqtr-c1 c1v2_release_robust_to_f_kernel_preserving_shares_n100
cargo test --release -p pqtr-c1 c1v2_ntru_trapdoor_d4096_reduction_object -- --ignored --nocapture
C1_NOISE_ENC_LOG2=16 cargo test --release -p pqtr-c1 c1v2_decryption_noise_worst_case_dealers -- --nocapture
C1_HINT_SAMPLES_LOG2=20 cargo test --release -p pqtr-c1 c1v2_hint_bound_tail -- --nocapture
python3 crates/pqtr-c1/scripts/mutate.py            # or --only NAME[,NAME...]
cargo run --release -p pqtr-c1 --example c1v2_bench -- --n 100 --f 33 --params r4096
cargo run --release -p pqtr-c1 --example c1v2_bench -- --n 2000 --f 666 --params n2000 --verify-sample 200 --share-verdicts
```
