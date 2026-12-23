# pqtr-c1 v2: implementation report

Lane: build of the corrected C1 design (`docs/c1/v2/`), 2026-12-21. Revised the same day after a cold audit of commit `bffd646` (§8); §0 states the position after those fixes.
Tags: [READ] file or source location; [RAN] command and result; [INFERRED] our own reasoning.
Test names are in `crates/pqtr-c1/src/tests/`; `cargo test --release -p pqtr-c1 <name>` runs one.

## 14. 2026-12-22, evening: usable by a small committee (lane `c1-usable`)

This section is placed first because it is the newest; §0 to §13 follow in the order they were written. Tags as above.

### 14.1 Small-committee profiles [commit `3e7d1e3`]

- `P_R4096_N4` (n = 4, f = 1) and `P_R4096_N7` (n = 7, f = 2), derived as `params.md` §7 derives P-R4096 and written up in its §7.6. Only three figures differ from P-R4096: `max_f`, `min_honest_dkg_dealers` = n − 2f (2 and 3), and σ_p,deal, the least width meeting (C4) with that many honest DKG dealers: 2^37.72 and 2^37.41 against 2^37.05. Fewer honest DKG dealers make the trapdoor secret narrower, which costs the masks width; q, β, the release budget 2^36 and the ciphertext format are P-R4096's.
- Decryption failure, proved bound (A) of `decfail.py`: 2^-515.2 and 2^-496.3 per ciphertext (P-R4096: 2^-142.5). B_z = 2^54.04 and 2^54.05.
- t₁ = 5 masked combinations for Prep and the DKG at both shapes (C(3, 3) = 1 and C(6, 4) = 15 subsets).
- Sizes [RAN `c1v2_small_committee_sizes`, a real dealing at each shape, byte for byte against `bounds.py` §8]: Prep header 9,432 / 9,531 B, envelope 99,841 / 99,905 B; a seat receives 327,819 B (n = 4) and 547,180 B (n = 7) per pool; DKG header 6,473 / 6,542 B. Since §14.5 item 3 (key commitments, DEM): headers 9,560 / 9,755 B, envelopes 99,857 / 99,921 B, 328,251 / 548,380 B per pool. Ciphertext (KEM part) 74,400 B, ω 34,687 B, echo 3,423 B, ζ 65,919 B with signatures, as for P-R4096.
- Tests [RAN on the build host]: `c1v2_theorem_conditions_hold_at_the_profiles` (now all four profiles), `c1v2_profile_must_cover_n_and_f` (the small shapes added), `c1v2_small_committee_sizes` (new), `c1v2_dealing_message_sizes_at_n100_match_bounds_py`: 4 passed. Mutations `honest-dealers-unchecked`, `n4-mask-width-of-n100`, `n7-mask-width-one-percent-less`: 3 of 3 killed.
- Estimates [RAN on the Mac in a build slot, SageMath 10.9, lattice-estimator `6876cd0`, commit `e019ecb`, `docs/c1/scripts/ESTIMATES.md` §11]: key RLWE at (C4)'s σ₀ 245.88 bits MATZOV (Core-SVP 222.80 primal, 221.63 dual-hybrid) for both, as for P-R4096; MSIS at 2·B_z 303.07 and 302.79 (281.20 and 280.90 Core-SVP). The ciphertext and NTRU instances are P-R4096's and were not run again.

### 14.2 Durable state [commit `0afed09`]

Answers first.
1. **A restarted seat resumes and neither echoes twice nor loses the height.** Its records go to a store the deployment implements (`store::Store`; `MemStore`, `FileStore` here), each written before the message it protects is returned; a failed write stops the seat. `Validator::recover` rebuilds it and holds every signature until f + 1 others have answered its `Sync`. [RAN `c1v2_a_seat_killed_at_each_point_of_a_release_resumes` and `_d4096`: killed after ω, after its echo, after its ζ; died right after the record of its ω, echo, ζ, the pool's erasure, its consensus state, a block. In every case it echoes one value for the pool, holds the chain's key of the height, decides the later heights with the others, never signs two votes or two proposals in one round, and its pool record is consumed.]
2. **A seat started from an older copy of its state is detected and stops; it does not abstain and go on.** An answer to its sync request that holds a message it signed and its records lack (a vote or precommit beyond its consensus record or in its round and not in it, an echo it has no record of) stops it for good, before it signs anything. [RAN `c1v2_a_seat_restarted_from_an_older_copy_stops`, four ways: by its echo, by its precommits in decisions, by a precommit of the record's own round, and with a corrupt validator answering first with nothing.] Why not abstain: a seat cannot tell an older copy from its current state, and the earlier rule (abstain for the pools assigned at the restart) applied only when it knew its record was gone. The limit: detection needs the missing message to be in one of the f + 1 answers (it is not if it was an echo for a height already done, or was still on its way); a deployment never restores a seat's state from a backup, and a backup of it holds shares that should be erased.
3. **Two faults the restart tests found in the first design, fixed before the commit**: resuming in the round after the record's deadlocks when the others wait in that round for the seat's precommit (the record now keeps the round's own votes and the seat continues in it); and a seat rejoining mid-height needs the earlier rounds' prevotes to accept a re-proposed value (answers carry every vote the replier holds for its height). [RAN `c1v2_a_restarted_seat_votes_once_per_round`]

Tests and mutations [RAN on the build hosts, each in a build slot]:
- New in `tests/durable.rs`: 13 tests (the two above, `c1v2_a_seat_whose_blocks_are_lost_waits_for_the_decisions`, `c1v2_a_failed_write_stops_the_seat`, `c1v2_a_seat_restarts_from_its_files`, `c1v2_every_validator_keeps_its_records`, `c1v2_codec_round_trips_every_message_of_a_run`, `c1v2_codec_rejects_what_is_not_an_encoding`, `c1v2_file_store_keeps_records_and_refuses_damaged_ones`, `c1v2_seat_secrets_are_the_trusted_setup`, and the restart test at degree 4096). The durable, chain-rule, liveness and release modules together: 39 passed after the last change to the validator.
- Mutations: 20 new entries (records not written, erasure after ζ, the recovery's erasure repair, the rollback checks, f + 1 answers, the resumed round, what an answer carries, waiting for decisions, the stall rule, storage failure, the codec, the file store). First run 17 of 20 killed; the three survivors exposed tests that could not fail (the same-round rollback case was decided by other evidence; the lost-blocks case did not exceed the 64 decisions one answer carries). Those tests were rebuilt; then 3 of 3 killed. `restart-forgets-echoes` and `restart-ignores-the-record` were removed with the API they tested; `pools-kept-after-done` was re-pointed at the new code. `mutate.py` has 129 entries, none stale.
- The workspace, `research/c1-nonce-matrix` and `pqtr-bench`'s equivalence tests (13 passed; no pinned digest moved) build against the changed `Validator::new`.

Sizes [READ `codec.rs`; RAN `c1v2_codec_rejects_what_is_not_an_encoding`]: an encoded ω, echo or ζ is the simulator's counted size plus one tag byte; a vote plus two. What a seat stores, measured on the node runs below: 80 to 220 records, 5 to 15 MB after 25 to 51 heights (each decision certificate with its block, 13 kB to 150 kB, is kept; nothing is pruned).

### 14.3 Separate processes [crate `pqtr-c1-node`]

The chain-rule tests at degree 4096 first: the A7, A8, `Done`, late-envelope, Rule 8, session-round, no-master-key and stabilisation tests each have a `_d4096` twin with P-R4096-N7 [RAN: 20 passed, the nine twins and their degree-256 originals, 51 s wall for all]. The split-echo test stays at degree 256 (it needs test-only switches that weaken the dealing proof).

Then one seat per process over `pqtr-net`'s links on one host (loopback), each seat with its own key file and its own directory of records [RAN `sh crates/pqtr-c1-node/runs.sh`, all five runs passed `c1-node check`: one master key; every seat that speaks, the restarted one included, holds the same chain key for heights 1 to 8, and each opens a ciphertext]. Key generation in six rounds of 2.5 s; pools from sessions the chain opens (R = 4, W = 6, m = 2, T = 12), none at genesis; tick 1 s; timeouts 1.5/1/1 s plus 0.5 s per round. The build host was running other lanes' builds (load average 29 to 58 on 24 threads during the runs), so times are upper bounds; byte counts are exact.

| Run | Heights decided / released | Pool assigned → key held, median / max | Release traffic received per seat per released height | ω, echo, ζ frames sent per seat per released height | Prep received per seat per pool | Consensus received per seat per decided height |
|---|---|---|---|---|---|---|
| n = 4, all | 25 / 14 | 684 / 3,951 ms | 0.88–0.93 MB | 18–19 | 0.59–0.60 MB | 96–113 kB |
| n = 4, seat 3 silent | 29 / 18 | 331 / 5,313 ms | 0.48–0.50 MB | 15–16 | 0.36–0.37 MB | 47–105 kB |
| n = 4, seat 2 killed at 17 s, restarted at 25 s | 39 / 28 | 227 / 1,163 ms | 0.41–0.45 MB (restarted seat 0.23) | 10–11 (3.6) | 0.48–0.50 MB | 163–181 kB |
| n = 7, all | 51 / 40 | 147 / 570 ms | 0.91–0.98 MB | 20–21 | 0.67–0.69 MB | 188–198 kB |
| n = 7, seat 6 silent, seat 2 killed at 17 s and restarted at 25 s | 24 / 13 | 1,101 / 8,427 ms | 1.79–1.98 MB (restarted 1.10) | 35–42 (18) | 1.72–1.78 MB | 244–332 kB |

- What one transmission costs: (n − 1)·(ω 34,688 + echo 3,424 + ζ 65,920 B) = 312 kB at n = 4 and 624 kB at n = 7 received per seat, in 3·(n − 1) frames (9 and 18). The runs send 10 to 21 frames per seat and height when no seat is down: Rule 8 sends ω, echo and ζ again on each tick while a seat lacks the key, and answers a repeated ω with the key or a W-certificate (2f + 1 ω, 104 kB at n = 4). With a seat down or restarting, heights wait and the retransmissions double the traffic.
- Prep per pool: the committee's 2f + 1 headers and envelopes are 328 kB (n = 4) and 547 kB (n = 7) by `bounds.py`; the runs add complaints, answers and the header transactions sent again on ticks until a block counts them.
- Decision to key, median, 3.6 s (n = 7, all) to 21.6 s (n = 7, faults): this includes the wait for the first pools, which the chain deals only from the first block on (4R = 16 blocks per session).
- Key generation: 320 kB received per seat at n = 4, 641 kB at n = 7; its 12.5 to 13.9 s are the six fixed rounds, not work.
- The restarted seat (both restart runs) resumed from its files without a key generation, caught up by sync answers (2.9 and 4.2 MB received), released every later height with the others, and never halted. Its CPU was 2.3 and 3.4 s against 4.7 to 5.9 s for the seats that ran throughout.
- Not run: wide-area emulation, more than one host, a seat killed during key generation (it would have no key: key generation is not resumable), a restart while one of the chain's sessions is in its round 3 with this seat's answers outstanding.

### 14.4 Not done

- Items 4 to 12 of `usable.md` §4 (§14.5).
- Pruning: a seat keeps every decided block; its store grows by 13 to 150 kB per height.
- The Prep sessions a restarted seat was in: its received shares are lost and come back through Rule 7 (late envelopes); its complaints of round 2 are not made again. `redo_open_sessions` (header again in round 1, answers again in round 3) has no test that fails without it, and no mutation entry.
- Timings on isolated cores, and a run with more heights than the 8 measured.

### 14.5 `usable.md` §4, the implementer's list: items 1 to 3 [commits `119e23a`, `c0c0afa`, `b76ae82`]

The design lane's list appeared while items 1 to 3 of this lane were in progress; it was taken in its order. Details with tests and mutations: `IMPLEMENTATION_NOTES.md` §11.

1. **Hash-based DEM** (`src/dem.rs`), with vectors computed by Python's SHAKE256 from the description (`scripts/dem_vectors.py`). 3 tests, 1 mutation.
2. **E1**: dealings draw fresh randomness (seeded only in the crate's own tests); a dealer keeps its header and committed envelopes (a durable record for Prep) and nothing from which the dealing follows; round 3 answers and Rule 7 resends come from that copy byte for byte, and a restarted dealer resends its header from it instead of dealing a second one. `Validator::corruption_view()` (test-only). 2 tests, 1 new and 1 re-pointed mutation.
3. **E2 to E5**: envelope keys from a ratchet per ordered pair, erased by the dealer when a session's answer round is over; κ for every receiver in the signed header; envelopes sealed with the DEM; `KeyMismatch` answered by publishing one key; `Open` judged against κ; the setup signature over pairwise keys is gone. 6 tests, 4 new mutations, 1 removed, 2 re-pointed. The 12 `dealing/` digests of `pqtr-bench`'s equivalence test were recorded again in the same commit (13 passed; the `challenge/` and `v3s/` digests and the table of verdicts did not move). Headers grew by 32·n bytes and envelopes by 16. A consequence: a dealer deals sessions in increasing order, which the chain's numbering gives; one test that ran pre-chain sessions out of order now runs them in order.
   - Found while testing: closing a window first advanced the ratchet to the lowest open window even when that was above the closed session, erasing keys of sessions not yet dealt. Fixed (never past the next session) before the commit, with `c1a_closing_a_window_keeps_the_later_sessions_keys` and mutation `window-skips-undealt-sessions`.

Not done, in the list's order: 4 (G3, echo digest with the assignment number u, echo record by pool and by u), 5 (G4, `RecordEcho` before vk), 6 (G1, G2, G5: the guards durable and a contradicting view stopping the seat), 7 (seat ML-KEM keys), 8 (requests, attempts, incarnations and approval in the chain state), 9 (pads, modes P and D), 10 (padded release), 11 (the recipient library), 12 (the Solana board crate). Items 4 and 5 need views that contradict each other, which this crate's own consensus never produces: their tests (`c1b_*`) need either a board adapter (item 12) or a test harness that gives seats different genesis or assignments, not built.

## 0. The question

*With f arbitrary Byzantine validators, can any finalized identity fail to decrypt, can one corrupt validator plant a trapdoor in the master key, and can an honest validator be blamed?*

**Can a finalized identity fail to decrypt? Yes, in two situations that are open, both about Prep under partial synchrony; otherwise not in any execution we could construct, and one bound behind that is not proved.**

- What was attacked, each with f corrupt validators and each ending with every honest validator holding the same `KeyValid` key that opens an honest ciphertext:
  - f shifted ζ, delivered before the honest ones; f silent validators; e wrong and f − e silent. [RAN `c1v2_release_robust_to_f_kernel_preserving_shares`, n = 10; `…_n100` at n = 100, f = 33 with the real parameter set, 33 shifted shares, where v1 stopped at 16]
  - f forged ω on a polynomial through f honest points with a chosen value at 0. No validator certifies it; the honest w is certified once the honest ω arrive. [RAN `c1v2_w_certificate_agreement_rule`, f = 3 and f = 33]
  - A height decided on round 0's precommits after every honest validator had timed out to round 1 (the schedule that made v1 erase its pool). [RAN `c1v2_pool_survives_late_round_decision`]
  - The four-round schedule of L12 §1.3, in which 2f honest validators precommit a value that loses. [RAN `c1v2_l12_four_round_schedule_exposes_nothing`]
  - Garbage vote extensions in the pipelined mode. [RAN `c1v2_vote_validity_independent_of_extensions`]
  - Forged or replayed decision certificates and W-certificates: no ω or ζ is produced and the pool is not consumed. [RAN `c1v2_release_rejects_unauthenticated_or_forged_decision`]
  - All f corrupt members of a Prep committee disqualified; the pool is the f + 1 honest dealings. [RAN `c1v2_prep_committee_and_qualified_minimum`]
- **Open, found by the cold audit's line of attack (liveness, not secrecy).**
  - A corrupt qualified dealer withholds one honest validator's envelope and the network delays that validator's complaint past the close of the Prep session. The validator has no share of the pool; with the f corrupt validators silent the height has 2f ω and is never released. [RAN `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`, case 4, which asserts the height is not released.] (`IMPLEMENTATION_NOTES.md` A7.)
  - A Prep session that closes with fewer than f + 1 qualified dealers gives no pool, and the height has no other. [RAN `c1v2_prep_pool_needs_an_honest_qualified_dealer`, case (a).] (A8.)
  - Both disappear if every Prep session runs its rounds under synchrony, which is ENP24's model and what the DKG assumes.
- Fixed after the audit: a junk-signed ω under an honest index no longer blocks release (P1-1), and a validator whose pool arrives after the decision now sends ω (P1-2). [RAN `c1v2_forged_early_messages_do_not_block_release`, `c1v2_omega_is_sent_when_the_pool_arrives_after_the_decision`; each also shows the block with the fix switched off.]
- Assumption: every honest ω and ζ is eventually delivered.
- **Not proved: that f malicious Prep dealers cannot push the decryption noise above q/4.** The parameters were changed so that the margin is there if the dealing proof is sound; the soundness of the dealing proof for wide masks modulo q is open.
  - The V3S check proves that an accepted mask is at most 15.6 times the honest norm (2^-128 per challenge) or 20.4 times (2^-192), not the 8 that `params.md` budgets. I derived this from 2026/1920 Lemma 4.1 after the prior-constructs review reported 15.6; the two agree. [RAN `v3s::proven_slack`, asserted in R-13]
  - With `params.md`'s widths, 33 dealers at slack 20.4 leave 0.09 bits of margin at the 2^-128 tail. [RAN R-13: `P-R4096-spec-Q40 … gamma = 20.43 … margin +0.09 bits`]
  - `P_R4096` now uses a release budget of 2^36 instead of 2^40. Margin: 1.44 bits at slack 15.6 and 1.33 bits at 20.6. The bound is the 2^-128 tail of the root-mean-square noise measured over 2^16 encryptions per case; no encryption failed. Sizes and q are unchanged. [RAN R-13, §4.3]
  - What a dealer actually gets past the check without retrying is about 5 times the honest norm. [RAN R-13]
  - Open: the projection lemma needs the proved bound to be below q/(563·√M) = 2^45.4; the mask dealing needs 2^47.5. ENP24 uses a larger dealing modulus for this; the crate does not. (`IMPLEMENTATION_NOTES.md` §2.1.)
  - At n = 2000 `params.md`'s profile misses the budget by 2 to 4 bits. `P_R4096_N2000` (q = 2^62, budget 2^30) measures 1.54, 1.25 and 1.06 bits at slacks 8, 15.6 and 20.6 with 666 malicious dealers. [RAN R-13, 2^14 encryptions per case, commit `bd3400f`]
  - **A bug this exposed, now fixed.** The rounding of u1 and u2 has mean ½ per coefficient, not 0. Malicious dealers can give z3 a sign pattern that makes that mean add up over all 4096 coefficients: about 2^57.9 at n = 2000 and slack 20.6, where q/4 = 2^60. Before the fix R-13 measured −0.22 bits there. The decryptor now adds the known mean back (`ibe::rounding_bias`, no format change), and R-13's dealers use the worst sign pattern. Neither `spec.md` nor `params.md` has this; their noise analyses treat rounding as zero-mean. (`IMPLEMENTATION_NOTES.md` §2.5.)

**Can f validators learn the master secret some other way? At `bffd646` yes, through Prep; now no path is known.**

- The cold audit showed it [RAN there, and here as the mutation branch of `c1v2_prep_pool_needs_an_honest_qualified_dealer`]: a pool was accepted with one qualified dealer out of a committee of f + 1. If the honest member's dealing missed the session, the pool was the corrupt dealers' masks alone, and one release gave them s = (z1 − Σ p1_j)/c0, then every identity of the epoch.
- Now the committee has 2f + 1 members and a pool exists only with f + 1 qualified dealers, so one is honest under any schedule (theorem.md Lemma P). The same computation on a released pool returns a value that is not s and yields no valid key. [RAN same test, case (b)]
- A second path of the same kind was mine and not in the audit: a dealer answered a `Missing` complaint by opening the share in public, so one late envelope made an honest dealer publish a share of its dealing, the (f+1)-th point for the adversary. Answers now carry the committed ciphertext. [RAN `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`; theorem.md Lemma S]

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

Flow of one height: Tendermint decides h → each validator, once it holds its own verified decision and the pool, binds pool π(h) to id_h and broadcasts ω → 2f + 1 ω on one polynomial fix w_h → each validator broadcasts ζ and erases its pool share → anyone decodes (z1, z3) from 2f + 1 agreeing ζ, rebuilds the first block and checks `KeyValid`.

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

[RAN `cargo test --release -p pqtr-c1 c1v2_ -- --skip n100 --skip worst_case_dealers --skip hint_bound_tail` at commit `bd3400f`: 40 passed, 0 failed, 2 ignored. The three skipped tests and the ignored d = 4096 test were run one at a time, §4.3.]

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

Tests beyond tests.md: `c1v2_dealing_complaints_blame_only_the_guilty`; `c1v2_f_plus_1_long_term_shares_are_the_trapdoor`; `c1v2_honest_end_to_end` and `…_p_r4096_n10`; `c1v2_rs_decoder_radius_and_agreement`; `c1v2_decoder_catches_a_single_bad_column`, `c1v2_decoder_combinations_need_a_bound_seed`, `c1v2_combination_seed_binds_every_digest`, `c1v2_combination_count_meets_2_128`; `c1v2_v3s_spectral_bound`; `c1v2_ring_ntt_matches_schoolbook`; `c1v2_ibe_roundtrip_with_central_trapdoor`; and the regressions for the v1 conformance failures (`c1v2_decomp_ties_follow_algorithm_1`, `c1v2_dkg_needs_n_minus_f_qualified_dealers`, `c1v2_prep_committee_has_f_plus_1_and_needs_one_qualified`; the missed-Pre case is in R-15, the timeout case is R-7, the Gaussian-width case is in R-16), `c1v2_slot_bound_release_is_one_message_after_decision`.

The three audit attacks (R-1, R-2, R-3) are ported as attacks: the adversary does what the audit's tests did, and the assertions are that it fails.

R-8 is checked from outside the validators: the event log is replayed, and every ω or ζ an honest validator puts on the wire must be preceded, at that validator, by a block with the right outcome and a quorum of valid precommits for it in one round (and, for ζ, by 2f + 1 ω).

### 3.1 Source-level mutation runs

`crates/pqtr-c1/scripts/mutate.py` edits one line, runs one test, expects it to fail, and restores the file. [RAN at commit `bd3400f` in one run on a 24-thread host, in a copy of the tree synced from git; the crate's source digest was `f109cceeefe6dc5e` before and after the run, the same as the tree's. Output below, one line per mutation. The eleven mutations added since the previous run cover the audit fixes. At `19ebaa3` the decoder's exact column check was replaced by bound random combinations (§4.1), and the two mutations of the new check were run.]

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
complaint-key-unsigned: KILLED by c1v2_dealing_complaints_blame_only_the_guilty (the key in an Open complaint carries the dealer's signature)
answer-any-envelope: KILLED by c1v2_prep_under_delays_exposes_no_share_and_blames_nobody (an answer must carry the committed envelope)
prep-one-dealer-enough: KILLED by c1v2_prep_pool_needs_an_honest_qualified_dealer (a pool needs f + 1 qualified dealers)
prep-overwrites-pool: KILLED by c1v2_prep_never_replaces_a_pool (a pool is never replaced)
buffer-before-verify: KILLED by c1v2_forged_early_messages_do_not_block_release (early omega is verified before it is buffered)
omega-only-at-decision: KILLED by c1v2_omega_is_sent_when_the_pool_arrives_after_the_decision (omega is sent when the pool arrives after the decision)
dc-domain-unchecked: KILLED by c1v2_certificates_are_bound_to_chain_epoch_and_roster (certificates are bound to chain, epoch and roster)
profile-unchecked: KILLED by c1v2_profile_must_cover_n_and_f (a profile covers only the f it was derived for)
no-release-budget: KILLED by c1v2_release_budget_is_enforced (the release budget is enforced)
encrypt-fixed-seed: KILLED by c1v2_encrypt_draws_a_fresh_seed (encrypt draws a fresh seed)
decoder-no-column-check: KILLED by c1v2_decoder_checks_every_column (the decoder checks every column; replaced at 19ebaa3, below)
no-dealer-minimum: KILLED by c1v2_dkg_needs_n_minus_f_qualified_dealers (DKG aborts below n - f qualified dealers)
no-late-attribution: KILLED by c1v2_attribution_of_off_polynomial_shares (values arriving after the certificate are still attributed)
no-fo-check: KILLED by c1v2_releaser_oblivious_and_subset_agreement (FO re-encryption check)
first-t-combiner: KILLED by c1v2_release_robust_to_f_kernel_preserving_shares (the combiner decodes instead of interpolating the first t)
floor-decomp: KILLED by c1v2_decomp_ties_follow_algorithm_1 (Decomp ties round away from zero)
cdt-53-bits: KILLED by c1v2_gaussian_sampler_precision (192-bit CDT thresholds (v1 had 53 bits))
no-rounding-bias-correction: KILLED by c1v2_decryption_noise_worst_case_dealers (the mean of the rounding terms is removed at decryption)
ungated-rel: KILLED by c1v2_slot_bound_release_is_one_message_after_decision (zeta needs the decision of its own height)
summary: 35 of 35 mutations killed
== at 19ebaa3 (source digest 0eb2567b57a87add), --only the two that replace decoder-no-column-check
two-combinations: KILLED by c1v2_decoder_combinations_need_a_bound_seed (three random column combinations)
combination-seed-unbound: KILLED by c1v2_combination_seed_binds_every_digest (the combination seed hashes every signed digest)
summary: 2 of 2 mutations killed
```

## 4. Measurements

Sizes are exact: ring elements packed at ⌈log₂ q⌉ bits, ML-DSA-65 signatures (3309 B). Times are not: §4.1 and §4.3 ran on 24-thread hosts at load averages of 60–125 from other jobs, §4.2 on a 12-core laptop at 100–135. They are upper bounds, and single-thread figures differ by up to a factor of three between runs at the same commit.

### 4.1 n = 100, f = 33, P-R4096

[RAN `c1v2_bench --n 100 --f 33 --params r4096 --threads 8` at commit `bd3400f` (source digest `f109cceeefe6dc5e`), Prep committee 2f + 1 = 67; all 100 validators run every step; 33 corrupt validators follow the dealing protocols, then 4 send an off-polynomial ω, 4 a shifted ζ, 29 are silent.]

| Object | Bytes |
|---|---|
| mpk | 31,296 |
| ciphertext (KEM part) | 74,400 (+ 65 B AEAD body for a 17-byte message) |
| PreMsg (ω) | 31,378 + 3,309 signature |
| RelMsg (ζ, compact) | 62,602 + 3,309 |
| posted key | 49,155 |
| decision certificate (67 precommits) | 222,015 |
| DKG: header / envelope | 102,990 / 65,962 |
| DKG: received per validator | 16.1 MiB (+ 3.3 MiB of vk messages) |
| DKG: sent per dealer | 6.39 MiB |
| Prep: header / envelope | 202,574 / 100,383 |
| Prep: received per validator per pool | 19.36 MiB (67 headers + 67 envelopes) |
| Prep: sent per committee member per pool | 9.77 MiB |
| release: received per validator, all shares | 9.59 MiB (ω and ζ from 100) |
| release: received per validator, posted key | 3.36 MiB (ω from 100, one key) |

`params.md` §4 lists 3.19 MB for "pool inbound per validator per height". The measured 19.36 MiB includes the V3S proofs every validator must receive (67 headers of 203 KB), which that table omits, and the committee is 2f + 1 where `params.md` has f + 1.

| Step | Time |
|---|---|
| DKG, whole network | 86.5 s wall on 8 threads |
| Prep of one pool, whole network | 91.5 s wall |
| one DKG dealing / one Prep dealing (dealer, one thread) | 0.35 / 0.96 s |
| check one DKG / Prep dealing (one validator) | 5.5 / 10.7 ms, plus 9.3 / 15.9 ms once per dealing to expand the challenge |
| consensus, one round, 100 validators | 0.7 s wall |
| ω phase, all validators certify w | 10.8 s wall (2.8 s at `19ebaa3`) |
| certify w (71 messages, 4 off) | 69.6 ms (17.9 ms at `19ebaa3`) |
| combine (71 messages, 4 off) | 215.2 ms (61.9 ms at `19ebaa3`) |
| check a posted key | 9.8 ms |
| encrypt / decrypt / KeyValid | 7.0 / 13.0 / 4.4 ms |
| check one evidence object | 351 ms (35.5 ms at `19ebaa3`) |
| ML-DSA-65 sign / verify | 0.54 / 0.29 ms |
| whole run | 209 s wall |

At `bd3400f` the decoder checked every agreeing row in every column (audit P2-2): about (m − k)·k·d multiply-adds per decoding, 1.8 × 10⁹ per ω certification at n = 2000 [INFERRED arithmetic]. Certify and combine took 15 and 23 times as long as at `6e3af93`, against about three times for the single-thread dealing figures. At `19ebaa3` the decoder compares rows on three random linear combinations of the columns, with coefficients from a hash of the signed digest of every message decoded, so they are fixed only after the rows; with at most f rows off the honest polynomial a decoding goes wrong with probability at most m·q⁻³ (below 2⁻¹²⁸ for every profile up to 2¹⁶ rows). [RAN `c1v2_bench`, same arguments, at `19ebaa3` on the second 24-thread host at a load average of 65–110: certify 17.9 ms, combine 61.9 ms, evidence check 35.5 ms, ω phase 2.8 s wall; the dealing figures, 0.44 / 0.70 s, are close to the `bd3400f` run's.] The two runs were on different hosts, so the factor of 3.5–4 is approximate. The exact check is kept as a test-only function; `c1v2_decoder_catches_a_single_bad_column` checks the combinations' verdict against it.

The harness memoises signature verification per message object: 78,588 verifications were requested by validators and 1,035 were computed. A deployment computes each one; at 0.29 ms that is 0.23 s per validator for the whole run.

### 4.2 n = 2000, f = 666, P-R4096-N2000 (one run)

[RAN `c1v2_bench --n 2000 --f 666 --params n2000 --threads 6 --verify-sample 200 --share-verdicts` at commit `6e3af93` (Prep committee f + 1 then; the per-operation figures do not depend on it), P-R4096-N2000 at its current widths. The run did not finish in this lane: at a load average of 100–135 it got about 2.3 cores, and the whole network's work is about 59,000 CPU-seconds with the 2f + 1 committee (below). The per-operation figures it printed first are these.]

| Operation (one thread) | Time |
|---|---|
| one DKG dealing (dealer: 2000 shares, V3S proof) | 7.07 s |
| check one DKG dealing (one validator) | 11.9 ms, plus 9.2 ms once per dealing to expand the challenge |
| one Prep dealing (committee member) | 12.1 s |
| check one Prep dealing (one validator) | 29.4 ms, plus 48.2 ms once per dealing to expand the challenge |
| ML-DSA-65 sign / verify | 0.46 / 0.116 ms |
| setup: 2000 signing keys and pairwise keys | 39.1 s wall |

What follows from them [INFERRED arithmetic]:
- **Prep is the cost at this size.** With the 2f + 1 committee each validator checks 1333 Prep dealings per pool: 1333 × 77.6 ms = 103 CPU-seconds per pool, one pool per height. Each committee member spends 12 s per pool dealing. At one height per second a validator needs about 100 cores for Prep checking alone, or pools dealt well ahead and checking spread over time. The DKG is a one-time 42 CPU-seconds per validator (2000 × 21.1 ms) and 7 s per dealer.
- The whole simulated network: DKG 2000 × 7.07 s of dealing plus 200 × 2000 × 21.1 ms of checking (with `--verify-sample 200`), about 22,600 CPU-seconds; Prep 1333 × 12.1 s plus 200 × 1333 × 77.6 ms, about 36,800.
- Sizes are not from this run. The dealing traffic per validator scales as in `IMPLEMENTATION_NOTES.md` §4 (about 5.1 GiB per pool at n = 2000).

The two shortcuts, used only here: `--verify-sample 200` lets validators 200–1999 take shares without checking them (the first 200 check everything, so the per-validator figures above are real); `--share-verdicts` computes each complaint verdict once and gives it to every validator, where a deployment has each validator compute it.

The run was stopped after 50 minutes (about 6,500 CPU-seconds, inside the DKG): at that rate it would not have finished within its 4-hour limit. Its whole-network figures are not in this report.

### 4.3 Recorded heavy runs

All at commit `bd3400f` (source digest `f109cceeefe6dc5e` in every log), the test binary of `cargo test --release`, one test at a time. R-12, R-14 and R-5 ran on one 24-thread host; R-13 on another, after its connection to the first was dropped twice while that host was short of memory. R-12 took over 18 minutes with the earlier one-bit-per-round Babai reduction and was stopped; the reduction that takes up to 25 quotient bits per round finishes in 11 s.

```
== R-12 NTRU trapdoor at d = 4096
d = 4096, q = 2305843009213554689: ||(f,g)|| = 1.1687 sqrt(q), ||T||_GS = 1.1958 sqrt(q), ||(F,G)|| = 21.60 sqrt(q), 1 attempt(s), 10.71s
test result: ok. 1 passed; finished in 10.71s
== R-13 with 2^14 encryptions per case
proven slack of the mask dealing: 15.64 at 2^-128 per challenge, 20.43 at 2^-192
largest flat secret accepted by V3S with zero blinding: 5.00 x honest norm
P-R4096 f = 33 gamma = 5.00: 16384 encryptions: max |noise| = 2^56.29, rms = 2^54.37; bound 13.93 x 2^53.24 + 2^55 = 2^57.35; q/4 = 2^59.00; margin +1.65 bits; 13.93 x rms = 2^58.17; key norm 2^53.24 (B_z 2^54.54)
P-R4096 f = 33 gamma = 8.00: 16384 encryptions: max |noise| = 2^56.22, rms = 2^54.38; bound 13.93 x 2^53.28 + 2^55 = 2^57.38; q/4 = 2^59.00; margin +1.62 bits; 13.93 x rms = 2^58.18; key norm 2^53.27 (B_z 2^54.54)
P-R4096 f = 33 gamma = 15.64: 16384 encryptions: max |noise| = 2^56.45, rms = 2^54.43; bound 13.93 x 2^53.49 + 2^55 = 2^57.56; q/4 = 2^59.00; margin +1.44 bits; 13.93 x rms = 2^58.23; key norm 2^53.47 (B_z 2^54.54)
P-R4096 f = 33 gamma = 20.60: 16384 encryptions: max |noise| = 2^56.46, rms = 2^54.47; bound 13.93 x 2^53.62 + 2^55 = 2^57.67; q/4 = 2^59.00; margin +1.33 bits; 13.93 x rms = 2^58.27; key norm 2^53.59 (B_z 2^54.54)
P-R4096-spec-Q40 f = 33 gamma = 8.00: 16384 encryptions: max |noise| = 2^56.76, rms = 2^54.58; bound 13.93 x 2^53.93 + 2^55 = 2^57.93; q/4 = 2^59.00; margin +1.07 bits; 13.93 x rms = 2^58.38; key norm 2^53.92 (B_z 2^55.59)
P-R4096-spec-Q40 f = 33 gamma = 20.43: 16384 encryptions: max |noise| = 2^57.46, rms = 2^55.22; bound 13.93 x 2^55.02 + 2^55 = 2^58.92; q/4 = 2^59.00; margin +0.08 bits; 13.93 x rms = 2^59.02; key norm 2^55.01 (B_z 2^55.59)
P-R4096-N2000 f = 666 gamma = 8.00: 16384 encryptions: max |noise| = 2^57.25, rms = 2^55.40; bound 13.93 x 2^54.37 + 2^56 = 2^58.46; q/4 = 2^60.00; margin +1.54 bits; 13.93 x rms = 2^59.20; key norm 2^54.35 (B_z 2^55.74)
P-R4096-N2000 f = 666 gamma = 15.64: 16384 encryptions: max |noise| = 2^57.46, rms = 2^55.50; bound 13.93 x 2^54.72 + 2^56 = 2^58.75; q/4 = 2^60.00; margin +1.25 bits; 13.93 x rms = 2^59.30; key norm 2^54.68 (B_z 2^55.74)
P-R4096-N2000 f = 666 gamma = 20.60: 16384 encryptions: max |noise| = 2^57.66, rms = 2^55.58; bound 13.93 x 2^54.94 + 2^56 = 2^58.94; q/4 = 2^60.00; margin +1.06 bits; 13.93 x rms = 2^59.38; key norm 2^54.88 (B_z 2^55.74)
test result: ok. 1 passed; finished in 1895.02s
== R-5 at n = 100, P-R4096
n = 100 DKG + one Prep: 181.96s
total 1290.07s
test result: ok. 1 passed; finished in 1290.08s
== R-14 with 2^20 samples
Q' = 2^20: max_j sum |c_i(zeta_j)|^2 / (Q' d (2M+1)^2 / 12) = 1.00329; tail allowance 1 + 0.01360
test result: ok. 1 passed; finished in 168.04s
```

R-13 ran 2^14 encryptions per case here, against 2^16 at `cace86c`; the margins agree with that run to within 0.05 bits, and the smallest is still +0.08 bits at `params.md`'s widths and the 2^-192 slack.

## 5. Unproven or unchecked

1. **The V3S norm bound for mask dealings.** The proofs run modulo q, where the range condition of the projection lemma fails by about 2 bits with the new widths (5 with `params.md`'s); ENP24 uses a larger dealing modulus for this. No attack known. (`IMPLEMENTATION_NOTES.md` §2.1)
2. **The slack and the lemma's model.** The slack figures (15.6, 20.4) use the χ² model of the projection that 2026/1920 and LNP22 use; the prior-constructs review reports that the intermediate claim of LNP22's lemma fails for 1-sparse vectors. With item 1, decryption correctness against malicious dealers is measured and budgeted, not proved.
3. **B_R**, the bound on s₁(RᵀR): a Gaussian-matrix formula, checked on three matrices per shape.
4. **Theorem 1** is a proof sketch in `theorem.md`. Nothing here mechanises it. The code matches its game in these points: one identity per pool, ω and ζ only for decided identities, certificates verified.
5. **The decoder's three random combinations**: a wrong row survives with probability q⁻³ per hash query [INFERRED]. Not written up as a lemma.
6. **Hardness estimates.** The estimator lane's rerun on SageMath (`docs/c1/scripts/ESTIMATES.md` §3, §7) gives, for P-R4096 in the MATZOV model: key 245.9, ciphertext 229.8, MSIS 308.7 bits; no NTRU attack below the estimator's ceiling. The mask widths do not enter the key or ciphertext instances. The MSIS figure was computed at 2B_z = 2^54.6 (`params.md`'s B_z); the code's B_z is 2^54.54, so 2B_z = 2^55.54, about one bit larger (`IMPLEMENTATION_NOTES.md` §3 item 1). Not rerun at that bound. P-R4096-N2000 (q ≈ 2^62) is not in that table; the nearest row, L22's d = 4096, q = 2^62 profile, gives key 241.1 and ciphertext 226.0 bits [READ ESTIMATES.md §4; a similar instance, not ours].
7. **The hint-bound tail** uses an exponential model of |c(ζ)|².
8. **Profile P-R4096-N2000** was derived with the v2 script's formulas; its worst-case noise is measured in R-13 (2^14 encryptions per case). Its MSIS and lattice-estimator figures are not computed.
9. **Tendermint.** The state machine follows Algorithm 1 line by line and reproduces L12's execution, but it is tested, not verified. There is no gossip or state sync.
10. **Prep under partial synchrony**: secrecy no longer depends on it (Lemmas P and S are proof sketches, with tests). Release does: A7 and A8 are open.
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

## 8. The cold audit of `bffd646` and what changed

Audit: `c1v2-audit/audit.md` in the consensus-release lanes, with four tests written against this crate. Counts: P0 1, P1 2, P2 11. The table of findings, what each showed about the design, the change and the test is `IMPLEMENTATION_NOTES.md` §2.6. In short:

- **P0-1** (Prep pool without an honest dealer reveals s): committee 2f + 1, f + 1 qualified dealers required, qualified set recorded and named in ω. The dealing protocol no longer opens any share in public.
- **P1-1** (forged early messages block release): verify before buffering.
- **P1-2** (ω only at the moment of decision): ω when decision and pool are both present.
- **P2**, fixed: certificate domain (chain, epoch, roster); profile tied to (n, f); release counter; `encrypt` draws the seed; a pool is never replaced; the decoder checks every column (exactly at `bd3400f`, on bound random combinations from `19ebaa3`); a per-signer cap on buffered future votes; the rounding correction is now in spec.md §10, params.md §1 and theorem.md C5.
- **P2**, not changed: the V3S modulus (A1), memoised verification on objects with public fields, DKG seed selection, the slot-bound mode's proof status, zeroization of aggregates.
- **Open after the fixes**: A7 and A8 (§0, first answer).

The audit's four tests are ported in `tests/audit_v2.rs`. Three are attacks and now assert that the attack fails; each also runs with its mechanism switched off and asserts that it succeeds, which is the audit's original assertion. The fourth (the rounding mean) is kept as written.

| Audit test | Port | With the fix | With the mechanism off |
|---|---|---|---|
| `audit_v2_prep_without_honest_dealer_leaks_master_secret` | `c1v2_prep_pool_needs_an_honest_qualified_dealer` | no pool (no honest dealing), or a pool whose release does not give s | s recovered exactly; an undecided identity decrypts |
| `audit_v2_forged_early_pre_blocks_release` | `c1v2_forged_early_messages_do_not_block_release` | released | W certified at validator 0 only; never released |
| `audit_v2_forged_early_rel_blocks_combine_at_late_validator` | `c1v2_forged_early_rel_does_not_block_a_late_validator` (extended to a validator that has not decided, and to vote extensions) | released | — |
| `audit_v2_rounding_bias_is_the_mean` | `c1v2_rounding_bias_is_the_mean` | corrected noise has zero mean | — |

Cost of the P0-1 fix: a Prep committee of 2f + 1 instead of f + 1, so Prep traffic and checking per pool double (§4.1).

## 9. 2026-12-22: the crate on the shared kernels, and a pool checked on all cores

Commits `1e168a6` (the old code's outputs fixed by digest), `b886610` (the switch), `cd42b48` (the pool measurement) and the one that adds this section. Everything below is for the crate at `b886610`; the proof lane's changes to the dealing (the DKG seeds, the detection lemma behind `proven_slack`) came after it and are not in these figures. The question of one shared challenge per pool is answered in `docs/c1/v2/batched-dealing.md`; §9.4 has the verdict.

### 9.1 What changed

- `ring`: the transform is `pqtr_arith::zq62::Ntt62`. `shamir`: one `Fft62` evaluation per coordinate. `v3s`: the dealer accumulates its projections column by column (`ternary::Accumulator`); a party's check is dot products on byte planes (`ternary::row_dot`) and a table of the powers of its point. The process-wide memo of challenge matrices is gone. `pqtr-bench/src/fast_v3s.rs` is deleted: it is the crate's code now.
- `v3s::verify_shares` checks the shares several dealers gave one party and reads their challenge matrices side by side from four-way SHAKE256 (`pqtr_core::shake_lanes`). `dealing::receive_many`, `DealingState::on_dealings` and `Validator::deal_round2_many` take the dealings of a session together, a few at a time, on a given number of threads (`std::thread::scope`; the workspace has no rayon). The result for each dealing is the one it gets alone; complaints are signed and the state changes in the order of the input, so nothing depends on the thread count. Blame is untouched: `judge_open` runs the same check on one dealing.
- The old projection branched on the sign of a sum of secret values; the new code has no branch or index that depends on a share or a coefficient. [READ the new `v3s.rs` and the kernels' module comments]
- **Same outputs.** [RAN] `crates/pqtr-bench/tests/equivalence.rs` holds 34 digests that the old code produced at `1e168a6` and the new code reproduces at `b886610`: transforms; challenge matrices; sharings with the position the dealer leaves its random stream at; V3S proofs with every opening and the verdicts on nine kinds of bad opening or proof, for an honest dealer and one that commits to a wrong share, up to one block at n = 2000; whole DKG and Prep dealings (signed header, every envelope, what each recipient makes of them), for TOY-D256, P-R4096 and P-R4096-N2000. `dealings_checked_together_match_one_at_a_time` compares a session of honest dealers and seven kinds of faulty ones checked together on 1, 2, 3 and 16 threads, and in reverse order, with the same dealings checked one at a time: shares, complaints with their signatures, aggregates. 14 tests in that file pass at both commits.
- One difference, outside what the protocol can reach: `v3s::verify_share` called on a proof with a coefficient ≥ q evaluated its polynomial with unreduced values before; now it evaluates it modulo q. Every caller checks the header first (`verify_public` rejects such a proof). [READ `dealing.rs`: `header_valid` precedes each call]
- **Tests** [RAN on the sources of `b886610`, and again from a clean export of `ed7b89f`]: `cargo test --release -p pqtr-c1 -- --skip n100`: 46 passed, 2 ignored, 1 filtered out, both times (the second on another x86 machine, an Intel one, where the same 34 digests come out). By name, once, on the sources of `b886610`: `c1v2_release_robust_to_f_kernel_preserving_shares_n100` passed (418 s on the loaded host); the two ignored tests (`c1v2_ntru_trapdoor_d4096_reduction_object`, `c1v2_profile_decode`) passed.
- **Mutations** [RAN `mutate.py` in a synced copy whose sources were checked by digest against `b886610`]: 36 of 36 killed, each by the test the list names (the list has had 36 entries since `19ebaa3`; §3.1 shows the run of 35). The `v3s-no-projection-check` mutation was rewritten for the new comparison line; the other patterns are unchanged.

### 9.2 Measurements

[RAN] One isolated x86 core (Zen 5, pinned at 4.0 GHz, the machine busy on its other cores at a load average of 45 to 150), CPU time, `pqtr-prof` and the `c1` benchmark of `crates/pqtr-bench`. "Before" is `1e168a6` built in its own target directory; "after" is `b886610`. P-R4096 at n = 100 (f = 33, committee 67); P-R4096-N2000 at n = 2000 (f = 666, committee 1333).

| | n = 100 before | after | n = 2000 before | after |
|---|---:|---:|---:|---:|
| Prep: one dealing, dealer | 265 ms | 122 ms | 5.54 s | 1.86 s |
| Prep: check one dealing, header digest and signature kept by the harness (what §4 and docs/perf measured) | 4.36 + 7.01 = 11.4 ms | 4.00 ms | 8.65 + 6.71 = 15.4 ms | 4.26 ms |
| the same inside a pool (four challenges side by side) | | 2.40 ms | | 2.77 ms |
| hash the header and verify its signature (same code before and after) | 0.51 ms | 0.51 ms | 8.14 ms | 8.14 ms |
| **Prep: one dealing as it comes from the network** | 11.9 ms | **2.91 ms** | 23.5 ms | **10.9 ms** |
| **Prep: one pool, one thread** | 0.80 s | **0.196 s** | 31.3 s | **14.5 s** |
| **Prep: one pool, three threads, wall** | | **0.074 s** | | **5.15 s** |
| DKG: one dealing, dealer | 172 ms | 80 ms | | |
| DKG: check one dealing inside the session, from the network | | 1.87 ms | | |
| ring product | 461 us | 45.8 us | 457 us | 45.3 us |
| release: encrypt / decrypt | 3.15 / 6.97 ms | 1.87 / 2.44 ms | | |
| release: `key_valid` / check a posted key | 1.59 / 1.63 ms | 0.225 / 0.268 ms | | |

- "Before" figures in the two bold rows are sums: the check with the challenge memoised, the expansion (`c1-challenge`), and the header line. The "after" pools are measured whole (67 and 1333 dealings, each from its own dealer); the "before" pools are 67 and 1333 times the per-dealing sum.
- The release rows are from the benchmark's P-R4096 group; the ring is the same size in both profiles. What a validator computes at release (one ring product for ζ, `key_valid` for a posted or combined key) is transforms, so it follows these rows. The decoder (certify, combine) is not changed by this work.
- `RingCtx::new` went from 0.09 to 1.8 ms (the transform's tables hold a precomputed quotient per root); it runs once per process.

**A pool on several cores** [RAN `pqtr-prof c1-prep-pool --pin 1,2,3` at `cd42b48`: wall time of `dealing::receive_many` for one validator, on the three isolated cores, one thread pinned to each (the scheduler does not balance those cores). The one-thread and three-thread figures are each two runs, which agree to 1%; the two-thread figures are one run. The machine's other 12 cores were held at a load average of 100 to 150 by other jobs throughout. A run on them gave 0.29 to 0.78 s for the n = 100 pool with no pattern in the thread count, and the n = 2000 run there was stopped; neither is in the table.]

| | 1 thread | 2 threads | 3 threads | 3 against 1 |
|---|---:|---:|---:|---:|
| n = 100: the pool of 67 dealings | 0.196 s | 0.105 s | 0.074 s | 2.6 |
| n = 2000: 96 dealings of a pool | 1.05 s | 0.53 s | 0.37 s | 2.8 |
| n = 2000: the pool of 1333 dealings | 14.54 s | | 5.15 s | 2.8 |

- CPU time per dealing rises 5% from one thread to three (10.9 to 11.5 ms at n = 2000). Not investigated; the three cores share one cache, and most of the work is hashing 4 MB per dealing. [INFERRED]
- The shares accepted are the same bytes for every thread count (the profiler compares a digest of them between runs; the equivalence test compares complaints and aggregates as well).
- Not measured: more than three cores. `Validator::deal_round2_many` takes the thread count from its caller; `par::available_threads()` gives the machine's.

### 9.3 Found while measuring

- **The earlier per-dealing figures leave out hashing the header.** A signed message keeps its digest and the verdict on its signature (`msg::Signed`), and the harness and the profiler check the object the dealer signed. A validator that receives a header hashes it: 8.14 ms at n = 2000 for a 3.97 MB header, more than everything else in the check after this change (2.77 ms). The pool figures above include it. The measurements in §4 and in docs/perf/PROFILE.md ("check one dealing") do not.
- With it, a validator's CPU time per Prep pool at n = 2000 is 14.5 s (31.3 s before), not the 4.9 s docs/perf projected from the parts it measured; the parts themselves came out as projected or better (3.7 ms projected without the header, 2.77 ms measured).

### 9.4 One shared challenge per pool: verdict

- One random combination of the dealings in place of a check per dealing is not sound: the norm test is not linear, a sum hides large values that cancel, and a failed combination blames nobody.
- One shared matrix with per-dealer projection polynomials and norm tests is sound by the same lemma, given a matrix fixed after every commitment. It saves about 17% of a pool's CPU time at n = 2000 (about 60% at n = 100), costs a round in Prep, and needs either an unbiasable beacon or 10 more bits of soundness per challenge (at `b886610`: slack 21.3 against `gamma_dec` = 20.6). **Not implemented.**
- The larger saving is in the proof itself (one norm vector and four combined polynomials per block in place of 384 polynomials, after lane report L22 §3.2(a)): an estimated 10.9 to 2.5 ms per dealing and 5.3 GB to 63 MB of headers per pool at n = 2000, with no new round. It changes the header format and one term of the theorem; the soundness argument is written out in the note and has not been audited. **Not implemented; needs a decision.**

### 9.5 Not done

- The dealer still runs on one thread (docs/perf/ROUND2.md item 4, second half).
- Hashing four headers side by side (a Keccak-256 entry in `pqtr_core::shake_lanes`), which would cut the 8 ms without a protocol change.
- docs/perf/ROUND2.md items 6 to 8 (envelopes and bit packing, Gaussian sampling, decoding).
- No measurement on aarch64: everything above is x86 with AVX2 found at run time. The kernels' portable and NEON paths are covered by `pqtr-arith`'s own tests, not by a run of this crate's suite on that target.
- The whole-network `c1v2_bench` runs of §4.1 and §4.2 were not repeated.
- A pool on more than three quiet cores. The three-core figure is 2.8 times the one-core figure; what twelve give was not measurable on the machine as loaded.
- Two findings of a read-only audit of this crate, reported to this lane while it was finishing: `make_rel` panics (`expect("DKG finished")`) at a validator whose DKG ended in an error, and `consensus` keeps a `RoundState` for every round number a signer of the current height votes in. Both are in the code [READ]; neither is touched here. Who fixes them is being settled with the proof lane.

## 10. 2026-12-22: the secrecy proof written out, and what it changed

Lane `c1-proof`. The proof is `docs/c1/v2/theorem.md`; the figures in force are `docs/c1/v2/params.md` §7; the list of code changes with their tests and mutations is `docs/c1/v2/IMPLEMENTATION_NOTES.md` §7; the consistency and liveness statements are `docs/c1/v2/consistency-liveness.md`; the Isabelle side is `report-isa-c1-2.md` in the consensus-release lanes.

### 10.1 Answers first

1. **Secrecy is proved on paper in full, for the code as it now is.** Every hybrid is written out and each cited lemma was read against its source. Machine-checked on top of the earlier order-change theorem: the Hint-RLWE hop and the RLWE hop as equalities with the games of the shared lattice theories, the NTRU hops, and their composition in the aggregate game. Paper-only: the setup hybrid, the programmed H_id with its factor Q_id, the G_fo and AEAD steps, and the lattice facts themselves.
2. **Four things in the code could not be proved as they were, and were changed.**
   - The DKG's seeds came from the dealers' salts: a corrupt dealer chose among up to 3^f seeds after the honest dealings, and an honest validator with a different view of the reveals gave its share away. Now a and t come from H(chain, epoch, roster), and vk is made only from a closed transcript.
   - The V3S norm proof ran outside its lemma's modulus range for the masks. Now it rests on a detection lemma whose condition is q ≥ 40·b (no dimension), which every dealing of both profiles meets by a factor 2^14 or more; the proven slack is 11.05 and 12.46 instead of 20.4 and 22.4, and B_R is a proved bound.
   - The release budget was a count per validator; the adversary gets a hint for every pool in which one honest validator releases, up to (n − f)·Q of them. Now the budget bounds the pool index.
   - `b_z` was below the worst combined key by 4.6 % (5.6 % at n = 2000). Now it is the triangle bound.
3. **Parameters agree across code, estimates and documents**, with one residue: timings (§4) are not re-measured after the blinding width rose 12 to 15 %.
4. **Not closed.** `KeyValid` bounds only the total norm, so "every vector that passes decrypts" is false and two holders of different valid keys can disagree on accept or reject; guaranteed release under partial synchrony (A7, A8) has schedules that defeat it and rules that would restore it, not implemented.

### 10.2 Tests and mutations at this state [RAN on the build host, 2026-12-22]

- `cargo test --release -p pqtr-c1 --lib c1v2_ -- --skip n100 --skip c1v2_decryption_noise_worst_case_dealers`: 50 passed, 2 ignored, 3 filtered out (55 tests in the library).
- By name: `c1v2_decryption_noise_worst_case_dealers` and `c1v2_release_robust_to_f_kernel_preserving_shares_n100`: 2 passed. Margins at 2^11 encryptions per case: P-R4096 1.64, 1.61, 1.59, 1.53 bits at slack 5.25, 8, 9.13, 12.6; P-R4096-N2000 1.54, 1.49, 1.38 at 8, 9.13, 12.6; the Q = 2^40 profile 1.06 and 0.76 at 8 and 11.05.
- `c1v2_ntru_trapdoor_d4096_reduction_object` (ignored by default), run once on the bench host before the last two code changes, which do not touch it: ‖T‖_GS = 1.1958·√q, first candidate, 12.9 s.
- `cargo test --release -p pqtr-bench --test equivalence -- c1_ dealings_checked_together`: 6 passed. The 12 `dealing/…` digests were re-recorded in this commit (the header digest lost the salt commitment, the blinding width follows B_R, the mask widths moved); the transform, challenge, sharing and V3S digests are unchanged.
- `mutate.py` in a synced copy: the full run, **39 of 39 killed**; then the four mutations added after it (`vk-from-open-transcript`, `rel-without-key-check`, `evidence-trusts-sender-spec`, `future-rounds-unbounded`) with `--only`, **4 of 4 killed**. 43 mutations in all.
- New tests: `c1v2_dkg_seeds_are_public_and_fixed_before_dealing`, `c1v2_dkg_vk_only_from_a_closed_transcript`, `c1v2_theorem_conditions_hold_at_the_profiles`, `c1v2_validator_without_dkg_output_refuses_rel`, `c1v2_dealing_evidence_is_checked_against_the_local_spec`, `c1v2_future_round_state_is_bounded_per_signer`. Changed: `c1v2_release_budget_is_enforced` (pool index), `c1v2_profile_must_cover_n_and_f` (modulus range), `c1v2_v3s_64_rows_is_grindable` (it ground at a ratio where success in 6000 tries was a matter of the seed).

### 10.3 Sizes

A DKG header is 32 bytes smaller and the salt reveal (one signed broadcast per dealer) is gone. Nothing else changes in size: the proof polynomials are full field elements whatever the blinding width.

### 10.4 Not done

- The two extra checks in `key_valid`; a certificate or an agreed place for a posted key.
- The liveness rules of `consistency-liveness.md` §2.7, and tests for the two adversary-only-release schedules found there.
- Timings after the width changes; NTRU estimated under the generator's output law.
- A cold reading of `theorem.md` and of the new Isabelle statements by a reader who did not write them.

## 11. 2026-12-22, later: one w per pool, `KeyValid`, retransmission (lane `c1-fix`)

Commits `e199a06` to `ccfca9b`; the list with tests is `docs/c1/v2/IMPLEMENTATION_NOTES.md` §8.

### 11.1 Answers first

1. **A key-recovery path in the release code, confirmed and closed.** Two W-certificates with different w on one pool, one honest ζ under each, give the master secret. It needed a dealing whose inconsistent shares pass the 384-row proof (2^-384 per try; proved impossible for every schedule at n = 100, not proved at n = 2000). ζ now waits for n − f signed echoes of one digest of w.
2. **Of the two schedules in which the adversary alone obtains a key, one is closed.** The validator that was behind gets the messages again (Rule 8). The other (one honest validator without the pool, corrupt validators withhold ζ) still ends with the adversary as the only holder of the key of a decided identity; it needs a second pool for the height, which needs the chain rules. **Those rules are not implemented.**
3. **`KeyValid` bounds c₀ and z₃**; the second valid-looking key of Proposition K3 (b) is refused. Where posted keys are agreed is not decided in code (it is Rule 5).

### 11.2 Cost of the echo

- Bytes [READ `EchoMsg::wire_bytes`, ML-DSA-65 signature]: 114 + 3,313 = 3,427 B per validator per height. Received per validator per height: 0.34 MB at n = 100, 6.9 MB at n = 2000. RelMsg grows by 8 B (the pool number).
- Delay: one message delay. Release is at decision + 3 delays in the standalone carriage (was 2). In the pipelined carriage ω rides on the prevotes of h+1 and the echo on the precommits; ζ is one standalone message per validator where it rode on the precommit before.
- Work per validator per height [INFERRED]: one signature and n − 1 signature checks.

### 11.3 Tests, mutations and timings of that state, as far as they ran

[READ, 2026-12-22, the two logs the lane left running when it stopped; both runs were of the tree of `ccfca9b` on the build host.]

- Mutations: the run of the eleven entries that were still open (`ungated-rel`, `echo-more-than-once`, `offpolynomial-evidence-on-polynomial`, `echo-quorum-2f-plus-1`, the two `key-valid-*`, `no-retransmission`, the two `repeated-omega-*`, the two `v3s-*`) ended with "11 of 11 mutations killed".
- The two slow tests by name (`c1v2_decryption_noise_worst_case_dealers`, `c1v2_release_robust_to_f_kernel_preserving_shares_n100`): 2 passed, 502.98 s.
- `c1v2_bench --n 100 --f 33 --params r4096 --threads 8` in a build slot (not on isolated cores): ω phase 3.9 s wall for all validators, echo phase 0.23 s (every validator checks n − f signed echoes), ζ phase 0.2 s with three combiners; echo message 114 B + 3,309 B signature; 67 of 67 honest validators with the key.
- Not run in that state: the full mutation list in one run, and n = 2000.

## 12. 2026-12-22, later still: the small dealing proof (lane `c1-dealproof`)

Commits `19c0c89` (the proof as a module with its tests), **`acc1c61` (the switch: dealings use it; the 384-polynomial proof is deleted; pinned digests recorded again)**, `d168f68` (notes), `cdc1ad6` (one type annotation, for two mutations). The design, its proof, the referee's report and the proof as built: `docs/c1/v2/small-dealing-proof.md` (§10 is the code) and `small-dealing-proof/REFEREE.md`. The list of changes with tests and mutations: `docs/c1/v2/IMPLEMENTATION_NOTES.md` §9. Tags: [RAN] run here; [READ]; [INFERRED].

### 12.1 Answers first

1. **Built as designed, with masked combinations and every change the referee asked for.** A dealer publishes t₁ masked combinations of all its committed coordinates before the matrices exist, then per block a norm vector and four projected combinations without their constant terms. t₁ comes from an integer inequality (6 at n = 100, 42 at n = 2000). g is fixed by its digest in every later challenge.
2. **The referee's option of one family of masked combinations per dealing is taken**, and its condition holds by construction: a dealing has one Merkle tree, every challenge is derived from one statement digest that holds its root, and every matrix also from the digest of g. So there is no second root to change after a matrix is seen (`small-dealing-proof.md` §10.2).
3. **What it proves**, for every schedule and every n: all honest validators that ever accept under one header hold shares of one polynomial of degree ≤ f, fixed by the root and g before any matrix; the published norm vector is its projection; its secret has norm below `v3s::proven_norm`. Error Q²/2^255 + Q·(2^-191 + q⁻⁴) for Q hash queries. The proof it replaces had this for an adversarially chosen set of acceptors only at n = 100.
4. **Sizes at n = 2000**: Prep header 3.97 MB → 268 kB; a validator receives 5.06 GiB → 470.5 MiB per pool. At n = 100: 202.6 kB → 12.9 kB and 19.36 → 7.22 MiB.
5. **Times** (§12.3): a pool at n = 2000 is checked in 5.12 CPU-seconds on one core in place of 14.4, and in 1.79 s on three in place of 5.15; at n = 100 in 0.172 s in place of 0.186. The dealer's time is unchanged within 1 % at n = 2000 and 6 % lower at n = 100. The design's estimates were 5.2 CPU-seconds, 0.17 s and "about 1.9 s" for the dealer.
6. **Not built here**: anything in the release path. `shamir::COMBINATIONS` is 3 with the fix lane's private decoding salt, which is its answer to the referee's item 3.

### 12.2 Tests and mutations

- [RAN on the x86 build host at `acc1c61`, under a load average of 40 to 60] `cargo test --release -p pqtr-c1 --lib -- c1v2_`: **72 passed, 3 ignored, 1 filtered out**, in 688 s. This run includes the two slow tests (`c1v2_decryption_noise_worst_case_dealers`, `c1v2_release_robust_to_f_kernel_preserving_shares_n100`). By name: `c1v2_dealproof_n2000_dealing_is_accepted` (ignored by default): passed.
- [RAN there] `cargo test --release -p pqtr-bench --test equivalence`: **13 passed**. 26 of the 34 pinned digests (`challenge/`, `v3s/`, `dealing/`) were recorded again in `acc1c61`: every byte of a proof, an opening and a header digest changed. The same digests come out on aarch64. The table of expected verdicts in `dealings_checked_together_match_one_at_a_time` (accepted, missing, open, header-invalid for eleven kinds of dealer; together and alone; 1 to 16 threads) is unchanged and passes: that is the equivalence with the old proof's verdicts.
- [RAN on an aarch64 laptop before the commit, the build hosts' slots being full] the fast suite, 69 passed with the two slow tests skipped, and the 13 equivalence tests.
- New tests, all in `src/tests/dealproof.rs` except the last: completeness; 34 kinds of malformed dealing at three shapes; what each challenge is bound to; verdicts together and alone; t₁ against a second big-integer library; sizes against `bounds.py` byte for byte at n = 100, 1000, 2000 for both moduli; agreement sets for every g a dealer could publish (420 at n = 7, 2574 at n = 13); the toy search for an accepting inconsistent set (268 of 3000 dealings without masked combinations, a shape no session has; 0 of 3000 with them); blame in a session; the header digest; real messages at n = 100; and in `unique_w.rs` the dealer of the two-certificate schedule, refused in all 1469 valid tries, 6 of them with the zero column the old attack waited for.
- Mutations: `mutate.py` has 84 entries, none stale (`scripts/mutation-sites.py`). 27 are for the new checks and derivations (each check; each challenge input; the mask in the leaf; the opening's place in the tree; every range and length; the powers of γ starting at 1; t₁ one less; the signature's coverage; the public check in `header_valid`; masked combinations present in a session). The run: 84 of 84 killed (§12.5).

### 12.3 Measurements

[RAN] One isolated x86 core (Zen 5, pinned at 4.0 GHz; the bench host's `bench-mode exec`), CPU time, `pqtr-prof`. "Before" and "built" were run in turn on the same core in one job, two rounds each; the two rounds agree to 2 % except where noted. The machine's other cores were at a load average of 43 to 103. "Before" is the tree as it stood just before the switch: `19c0c89` with the fix lane's changes that became `779c4ca` and `ccfca9b`, that is, the 384-polynomial proof. "Built" is `acc1c61`. P-R4096 at n = 100 (f = 33, committee 67); P-R4096-N2000 at n = 2000 (f = 666, committee 1333).

| | n = 100 before | built | design's estimate | n = 2000 before | built | design's estimate |
|---|---:|---:|---:|---:|---:|---:|
| Prep header | 202,574 B | 12,863 B | 14,450 | 3,973,454 B | 267,791 B | 484,932; about 267,800 with the referee's item 8 |
| Prep envelope | 100,383 B | 100,168 B | 100,475 | 102,399 B | 102,336 B | 103,051 |
| received per validator per pool | 19.36 MiB | 7.22 MiB | 7.34 | 5.06 GiB | 470.5 MiB | 747.5; about 471 |
| Prep: one dealing, dealer | 128.6 ms | 121.3 ms | lower by the accumulator's cost | 1.839 s | 1.843 s | about 1.9 s |
| Prep: check one dealing as it comes from the network, inside a pool | 2.78 ms | 2.57 ms | 2.6 | 10.82 ms | 3.85 ms | 3.9 |
| of which the header's digest and signature | 0.52 ms | 0.13 ms | 0.13 | 8.12 ms | 0.64 ms | 1.08 (for 485 kB) |
| of which the rest | 2.26 ms | 2.44 ms | 2.44 | 2.70 ms | 3.20 ms | 2.83 |
| Prep: check one dealing alone, header digest kept by the harness | 3.76 ms | 3.92 ms | | 4.14 ms | 4.73 ms | |
| **Prep: one pool, one thread** | 0.186 s | **0.172 s** | 0.17 | 14.42 s | **5.12 s** | 5.2 |
| **Prep: one pool, three threads, wall** | 0.071 s | **0.067 s** | | 5.15 s | **1.79 s** | |
| DKG: one dealing, dealer | 84.1 ms | 78.0 ms | | | | |
| DKG: check one dealing from the network, inside the session | 1.82 ms | 1.75 ms | | | | |
| DKG header | 102,990 B | 8,928 B | 8,928 | 1,988,430 B | 244,169 B | 244,169 |

- The n = 2000 pool on one thread: the built figure is the whole pool of 1333 dealings, measured twice (5.129 and 5.117 s, 3.85 ms per dealing; 96 dealings in the single-core job gave 3.845 ms). The "before" figure is 1333 times the 10.817 ms measured on 96 dealings in the same job; §9.2 measured the whole pool at 14.54 s.
- Three threads [RAN `pqtr-prof c1-prep-pool --pin 1,2,3`, one thread on each of the three isolated cores]: n = 100 built 0.069 and 0.065 s, before 0.071 s in the same job (§9.2: 0.074 s); n = 2000 built 1.785 and 1.802 s. The n = 2000 "before" is §9.2's 5.15 s, not run again. CPU time per dealing rises 4 to 7 % from one thread to three, as before.
- The check apart from the header costs more than before: 0.18 ms more at n = 100 and 0.50 ms at n = 2000. That is the masked combinations (t₁·13,056 multiply-adds) and one more pass of Keccak over g, less the evaluation of 768 polynomials that is gone. The design's estimate of this part was right at n = 100 and 0.37 ms low at n = 2000: it did not count the second hashing of g (224 kB at n = 2000; `IMPLEMENTATION_NOTES.md` §9, "not done"). The header's digest costs less than estimated because the header is smaller than the design's.
- So a dealing checked alone, with its header digest already known, is slower than before (3.92 against 3.76 ms, 4.73 against 4.14 ms). What a validator does is the row "from the network".
- The dealer: g costs 366 million multiply-adds at n = 2000 and the projected combinations 35 million, against the 0.25 s the old dealer spent projecting every coefficient vector; the sum is unchanged. One "before" round of the single-dealing check at n = 100 read 10.5 ms (another process on the core); the other round and the pool rows are used.
- After the change, at n = 2000 the challenge matrices and the projections are about half of the 3.85 ms, the header's digest and signature a sixth.

### 12.4 What of the design did not survive implementation

1. **Per-block commitments and combinations** (design §1): one tree, one opening and one family of masked combinations per dealing, by the referee's item 8. The Prep header is 217 kB smaller at n = 2000 than the design's and the envelope is smaller than the old proof's.
2. **"The block is started again"** (§1.1 step 5): the whole dealing is, since the blocks share the root and g. Each block's published (R, v₀) has the law Lemma L uses.
3. **`masked_combinations` by logarithms in f64 with a test beside it** (§8): integers only.
4. **The cost table** (§5): right for the pool to 2 % at both sizes; the per-part estimate missed the second hashing of g.
5. **§2.7's alternative** (t₁ = 0 with an echo) is not offered by the code: no profile and no switch outside `cfg(test)` gives a session without masked combinations.
6. **Test vectors**: `model.py` shares no byte format with the crate (as the design says); the crate's tests compare against term-by-term arithmetic in Rust, not against the model.
7. **The mutation "the constant term of u read from the proof"** has no site: the proof holds no such element.

### 12.5 The mutation run [RAN on the x86 build host, in a copy made from the commit by `git archive`, `MUTATE_CARGO_ARGS=--lib`]

- At `acc1c61`, the 34 entries in `v3s.rs` and `dealing.rs` and the four others this change touches: **32 killed, 2 did not compile** (`v3s-one-combination-fewer` and its twin in a session: the mutated line called a method on an integer whose type was still open). `cdc1ad6` names the type; at `cdc1ad6` both are **killed**, by the tests they name.
- At `acc1c61`, the other 50 entries (consensus, release, echo, keys, samplers): **50 of 50 killed**. They were run because every one of their tests now goes through the new dealing proof.
- So all **84 of 84** entries are killed, 82 at `acc1c61` and 2 at `cdc1ad6`, which differs from `acc1c61` in one type annotation. The first run took 43 minutes for the 34 and 56 minutes for the 50.

### 12.6 Not done

- The release path: nothing there was changed or measured by this lane. Release timings (§4, §9.2's release rows) are as old as they were.
- A cap on how many certificates a validator decodes per height (`Validator::on_wcert`; asked for by the proof lane): it is in `validator.rs`, which the rules lane holds. Left for that lane.
- `c1v2_ntru_trapdoor_d4096_reduction_object` and `c1v2_profile_decode` (ignored by default) were not run: neither touches a dealing.
- The ideas of `IMPLEMENTATION_NOTES.md` §9, "not done" (one hashing of g instead of two; a matrix shared by a pool; g in the envelopes).
- A cold reading of `v3s.rs` against `small-dealing-proof.md` §10 by a reader who did not write either.


## 13. 2026-12-22, after the dealing proof: the chain rules (lane `c1-rules`)

Commit `b87366f`, on top of `e877728` (the dealing proof with masked combinations and the crate's reformatting, other lanes'). The rules, as built, are in `docs/c1/v2/consistency-liveness.md` §2.7.1; `spec.md` §0.4 lists what changed in the protocol.

### 13.1 Answers first

1. **The last schedule in which the adversary alone held the key of a decided identity is closed.** In the A7 schedule (one withheld envelope, one delayed complaint, ζ withheld) the adversary still computes a key from the height's first pool. The chain then gives the height another pool, the honest validators release on it alone, and the key is recorded on chain. The adversary is first by T blocks and the time of one release; it is no longer the only holder. With no pool at all (A8) the chain opens a session and the height is released 4R blocks later.
2. **One key per identity.** The first valid `Done(h, key)` in a decided block is the key of id_h; every validator replaces whatever key it held by that one. Before `Done` two honest validators can hold different valid keys for one identity (two pools give two keys).
3. **The release budget is the chain's count of assignments**, not a pool index and not a count per validator.
4. **A pool whose echoes split** releases under one w or not at all, and the height gets another pool. This needs a dealing whose accepted shares are not on one polynomial, which the dealing proof now excludes at both validator counts.
5. **Slot-bound mode** no longer sends ω before the decision. Slot identities remain as an identity function.
6. **An honest validator is blamed for an ω, ζ or vk off a certified polynomial only if the dealing proof failed** (or the decoder's q⁻³ event). The argument is `consistency-liveness.md` §2.7.1 (d). In the one test where the proof is weakened to plant inconsistent shares, the honest validators on the smaller polynomial are blamed and the evidence verifies: the release layer cannot tell them from corrupt ones, because dealings commit to shares by hash. That is stated, not fixed.
7. **The echo record across a restart.** The crate has no storage layer, so keeping the record is the deployment's obligation: each entry is made before its echo is signed and must be on stable storage before the echo is sent (`Validator::echo_record`). `Validator::restart` takes the record as read back. A validator that restarts without it abstains, for good, from echoing for every pool its chain state had assigned by then, and echoes for pools assigned later; the pools it abstains for can lose their quorum, and their heights are then given other pools. This is sound only if the chain state at the restart holds every block the validator had applied before; a deployment that restores an older chain state must replay to that block first, and the crate cannot check it.
8. **Certificates decoded per height are bounded.** A validator decodes at most 8 W-certificates from others per height (`MAX_WCERT_DECODINGS`); with the n − 2f decodings of its own ω and of its own ζ per attempt, the number of decodings per validator and height no longer depends on how many messages it is sent.

### 13.2 What was built

| Rule | Where | Test |
|---|---|---|
| 1, 2: numbered sessions, rounds of R blocks, record final at the close | `chain.rs` `apply_tx`, `close`; `validator.rs` `session_round1`, `session_rounds`, `session_close` | `c1v2_chain_session_rounds_and_final_record` |
| 3, 4: demands, assignment, retry, budget, supply | `chain.rs` `apply` | `c1v2_chain_assigns_pools_once_in_order_and_within_the_budget`, `c1v2_release_budget_is_enforced` |
| 5: `Done` | `chain.rs` `apply_tx`; `validator.rs` `key_obtained`, `submit_done`, `on_done`, `agreed_key` | `c1v2_the_chain_fixes_one_key_per_identity` |
| 6: ω and ζ per (height, pool) | `validator.rs` `Attempt`, `open_attempt`, `send_pre`, `progress` | the A7 and A8 tests below |
| 7: late envelopes | `validator.rs` `PartialPool`, `on_resend`, `on_envelope`, `try_late_envelopes` | `c1v2_a_late_envelope_completes_the_pool` |
| A7 | | `c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool` (replaces `c1v2_adversary_alone_obtains_a_key_when_one_validator_lacks_the_pool`, whose ending is now the branch with the retry switched off) |
| A8 | | `c1v2_a_height_without_a_pool_is_given_one_by_the_chain` |
| split echoes | | `c1v2_a_pool_whose_echoes_split_is_followed_by_another` |
| no mpk, no block | `validator.rs` `apply_block` | `c1v2_a_validator_without_the_master_key_applies_no_block` |
| all three failures, a random schedule, then order | | `c1v2_decided_heights_are_released_after_stabilisation` |
| echo record and restart | `validator.rs` `echo_record`, `restart`, `send_echo` | `c1v2_a_restarted_validator_echoes_only_for_pools_it_can_account_for` |
| cap on certificate decodings | `validator.rs` `on_wcert` | `c1v2_certificates_decoded_for_a_height_are_bounded` |

The pool-machine statements of `C1_Pool.thy` (`honest_only_decided`, `one_identity_per_pool`, `one_release_per_pool`, `undecided_sealed`) are checked on the wire of three of these runs by `assert_pool_machine` (`tests/chain_rules.rs`), with the pool map read as the chain's assignment. The theory itself still has the map as an injective function of the height; whether its theorems survive the change is the proof lane's.

Removed: `Setup::pool_of_height`, `Setup::pool_within_budget`, `PoolError::BudgetExhausted`, `Validator::slot_pre`, the per-height fields of `HeightRelease` (now per `Attempt`). `Validator::handle` takes the sender.

### 13.3 Tests and mutations [RAN on the build hosts, each in a build slot]

- Fast suite at `b87366f` (`cargo test --release -p pqtr-c1 --lib -- --skip n100 --skip c1v2_decryption_noise_worst_case_dealers --skip hint_bound_tail`): 79 passed, 0 failed, 3 ignored, 4 filtered out, 33.5 s. The library has 86 tests; eleven are this lane's, and `c1v2_release_budget_is_enforced` and the slot test were rewritten for the rules.
- The two slow tests by name at `b87366f` (`c1v2_decryption_noise_worst_case_dealers`, `c1v2_release_robust_to_f_kernel_preserving_shares_n100`): 2 passed, 317.4 s.
- `cargo check --release --workspace --all-targets`, and the same in `research/c1-nonce-matrix`: no error. `cargo fmt -p pqtr-c1 --check`: clean. `cargo clippy -p pqtr-c1 --all-targets`: 13 warnings, none in `chain.rs`; one is in `accept_pre` of `validator.rs`, a nested `if` kept as it was, the others are in files or functions this lane did not write. [RAN on the tree that was then committed; the check and the lints were not run again at the commit.]
- `cc5496b`, the commit with the change, does not build: its two new files are one directory too deep. `b87366f` moves them and changes nothing else. Every figure here is of `b87366f`.
- Mutations: `scripts/mutate.py` has 109 entries, none stale (`scripts/mutation-sites.py`). 28 are new: 25 for the chain rules and three for the cap and the restart. Six were re-pointed at the code as it now is. Two were dropped: `release-budget-per-validator` (a validator keeps no count any more; `no-release-budget` now removes the chain's bound) and `ungated-rel` (release state exists only for a height the validator has decided, so there is no line whose removal sends ζ before the decision). The whole list at `b87366f`, in one run in a copy made from the commit by `git archive` (`MUTATE_CARGO_ARGS=--lib`): 109 of 109 mutations killed, 94 minutes.

### 13.4 Measurements

`c1v2_bench --n 100 --f 33 --params r4096 --threads 8` at `b87366f` [RAN once, in a build slot on a shared host that was running other lanes' builds, not on isolated cores]:

| | |
|---|---|
| ω phase: all 100 validators certify w | 1.4 s wall |
| echo phase: every validator checks n − f echoes | 0.08 s wall |
| ζ phase, three combiners | 0.1 s wall |
| one validator certifies w from 71 ω, 4 of them off the polynomial | 8.2 ms |
| one validator combines from 71 ζ, 4 off | 16.9 ms |
| ML-DSA-65: sign, verify | 0.58 ms, 0.134 ms |
| `KeyValid` on a posted key | 0.57 ms |
| applying a block that carries `Done` | 0.58 ms |
| applying an empty block | 1.7 µs |
| `Done` transaction | 48,717 B |
| echo message | 114 B + 3,309 B signature |
| Prep traffic received per validator for one pool | 7.22 MiB |

- **The echo's added delay** is one message delay. Its work per validator and height is one signature and n − 1 verifications: 13.8 ms at n = 100 from the two figures above [INFERRED: the harness checks each signed message once for all validators, so its 0.08 s is not the work of 100 validators].
- **What the chain rules add to the release path** of a height whose first pool is usable: the application of the block (microseconds) before ω, and afterwards one `Done` of 48.7 KB in a block and one `KeyValid` per validator. No message is added before the key exists.
- The run of `ccfca9b` in §11.3 gave 3.9 s, 0.23 s and 0.2 s for the three phases. The two runs were on different hosts under different load; the difference is not a measurement of any change.
- **n = 2000 was not run**, and nothing was run on isolated cores.

### 13.5 Not done

- n = 2000, and timings on isolated cores.
- A session opened by the chain at degree 4096: the benchmark's pool comes from the stock dealt before the first block. The rules' tests are at degree 256 with seven validators (four for the budget).
- A late envelope that is the committed one and fails the share check (Rule 7's evidence path) has no test, and so no mutation entry.
- The pipelined carriage with a second attempt.
- The form of `Done` with f + 1 signatures; replacing the master key when the budget is spent; storage for the chain state. The echo record is handed to the deployment (§13.1 item 7), not stored.
- A dealer computes its whole dealing again to resend one envelope.
- `C1_Pool.thy` still has the pool of a height as an injective function; the proof lane has the rules as built.
- R, W, m, T and the tick are parameters, not derived from measured delays.
- Two synced copies of the tree and their target directories from this lane's first builds are still on one build host, under the lane's name.
