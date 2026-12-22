# pqtr-tske: threshold slot-key encryption

21 December 2026. Crate `crates/pqtr-tske`. Nothing here is audited or proved.

Tags: **[READ]** I read it at the place named. **[RAN]** I ran the command and the output is quoted or saved next to it. **[INFERRED]** my own derivation or arithmetic, not checked by anyone else.

Sources are named by lane: "L6 spec" is the TSKE specification, "L12", "L19" the full-quorum and timing reports, "L20", "L21" the two cold audits. ENP24 is Espitau–Niot–Prest, eprint 2024/959.

## Cold audit and fixes, 21 December 2026 (evening)

Added by the lane that made the parameter change. A cold audit of the crate at commit 0788746 (lane report `tske-audit/audit.md`, with five probe tests and its own mutation logs) found no P0, one P1 and eight P2. This section says what each finding was and what the code does now. The sections below it are the first report, unchanged apart from pointers here.

### The P1: which dealer sets a pool may have, and what each one protects against

**What was wrong.** [READ `params.rs` at 0788746; RAN the audit's probe]
- `Setup::new` took any non-empty dealer list that fitted the noise capacity, down to one dealer.
- A coalition holds a slot key once it has 2f+1 shares, or once it contains every dealer, because the dealers know all the contributions between them. So the largest coalition that learns nothing is min(2f, D − 1) for D dealers. It does not matter how or when the coalition forms, and a dealer committee is public before generation.
- At q = 737281 every validator may deal only up to n = 105. Above that the noise capacity admitted committees of at most 50 (n = 106 to 108) and at most 36 (from n = 109), always fewer than 2f+1, and from n = 109 no more than f: there the Byzantine seats themselves could be the whole committee.
- The first report's answer in §0 led with "up to 2f colluders learn nothing" and did not say that this is unavailable above n = 105, nor that its own n = 2000 measurement (34 dealers, f = 666) had neither property.

**What the code does now.** [READ `params.rs`; RAN `setup_refuses_dealer_sets_below_the_threshold_asked_for`, `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109`]
- `privacy_threshold(n, dealers)` = min(2f, dealers − 1), and every `Setup` carries it as `Setup::privacy`.
- `Setup::new` requires the full 2f, hence at least 2f+1 dealers.
- `Setup::with_privacy(.., privacy)` admits a smaller dealer set only if its threshold is at least what the caller asks for; otherwise `SetupError::Privacy { have, asked }`.
- f or fewer dealers are refused whatever is asked: `SetupError::NoHonestDealer`.
- `inflation_bound` no longer assumes one honest dealer (it took min(f, D − 1) corrupt ones; now min(f, D)). With D > f, which `Setup` enforces, the value is the same as before.
- The setup id is unchanged: it already binds n and the dealer list, which determine the threshold.

**What each configuration gives at this parameter set.** [RAN `research/params.py`, section "dealer sets and the collusion threshold"; the same figures are asserted by the second test above]

| validators | dealer sets admitted | collusion threshold (largest coalition that learns nothing) |
|---|---|---|
| n ≤ 105 | every validator dealing; any set of at least 2f+1 | 2f |
| n ≤ 105, on request | sets of f+1 to 2f dealers | D − 1, between f and 2f − 1 |
| n = 106 to 108 (f = 35) | only on request: 36 to 50 dealers | 35 to 49, against 2f = 70 |
| n ≥ 109 | none | the crate does not generate keys at this size |

- The threshold counts seats and assumes two things that are not proved: the private openings arrive in time (below, P2-2), and one honest dealer's Module-LWE instance with its 256 projection hints is hard (the parameter note's 129.9 Core-SVP bits, a heuristic).
- 2f+1 colluders always hold the key: they can combine their shares.
- **n = 2000 is gone.** `measure_n2000` and `research/measure-n2000.out` are removed, because the configuration is refused. Its column in §4 stays as traffic figures of a configuration the crate no longer builds. A random committee of 34 at n = 2000 lies inside a fixed coalition of 2f seats with probability 2^-20.1 and inside f fixed seats with 2^-54.8; a coalition chosen after the committee is public needs 34 seats. [RAN `params.py`]

**What would raise the ceiling: scoped, not claimed.** [RAN `params.py`, section "what a sharper norm bound would buy"; INFERRED]
- The ceiling comes from the proven contribution norm 352.2. The lemma behind it counts only rows above ‖x‖/2; the acceptance test is on the whole of ‖Rx + y‖².
- The audit estimated that a dealer who resamples its projection can get a contribution of norm about 110 accepted with 2^32 tries. That is a statement about an attacker's cost, and a bound for parameters has to hold at 2^-128.
- For x with k equal coordinates and y = 0, a Chernoff bound on the exact row distribution puts the pass probability below 2^-128 from norm 159 to 169, depending on k (single coordinates are the worst case). So over these shapes a proven bound could not sit below about 170.
- At a bound of 170 every validator could deal up to n = 210 at this q; at 250, up to 146. The audit's hope of "well above 105" is about a factor of two.
- None of this is a lemma: it covers a family of shapes over the integers, not every x and not reduction mod q. Reaching n in the thousands with the full threshold needs something else: a larger modulus with k = 5, or a different way to bound contributions.

### The P2s

**Tests that would have passed on broken evidence checks (P2-1).** The audit removed nine checks one at a time; the crate's tests noticed one. The checks were right; the tests did not pin them. The audit's probes are now in the crate as `src/tests_audit.rs`, with assertions in place of its printouts, and each now also shows the rule firing in the positive case. A test for the `combine` key check, which the probes missed as well, is added (`interpolation_refuses_shares_that_do_not_give_the_slot_key`). The table at the end has all nine.

**A forged or late private opening published an honest share (P2-2).** [READ `validator.rs`; RAN]
- Before: `Validator::receive` kept the first opening per dealer and believed its `dealer` field. One garbled opening delivered first in an honest dealer's name made the receiver report the dealer missing, and the honest dealer then posted that receiver's shares on the board.
- Now: `receive(from, opening)` takes the seat the private channel names as its sender and drops an opening in another dealer's name. What arrives is kept (at most four per dealer) and judged when the Deal phase has closed: the validator uses the first opening that the dealer's posted roots commit to. A leaf binds dealer, receiver and slot, so only the dealer's own opening for that seat is committed.
- The harness now delivers the adversary's private messages before the honest dealers', and gives a forged opening the channel of a corrupt seat, so the validator's own check is what stops it. Before, the harness filtered such openings out itself.
- **What remains, by design of the protocol.** An honest opening that has not arrived when the Complain phase opens is reported missing and opened on the board (`an_opening_that_misses_the_deal_phase_is_opened_on_the_board` pins this). One such share per honest dealer gives 2f colluders their last point on every contribution. So the collusion threshold holds for private channels that are confidential, name their sender and deliver within the Deal phase. §7 item 6 named synchrony as a liveness risk only; it is a secrecy condition too. The remedy is the one §7 item 4 already names, shares encrypted on the board in phase 1. It is not built.

**`decide` and `add_pool` (P2-3).** [READ `bft.rs`; RAN `a_node_takes_only_its_chains_pools_and_settles_late_ones`]
- By the time of this fix the release half of the finding was already closed by the per-round-key work (`realises` compares the slot's chain with the block's). What remained: a decision erased the shares of any held book with a slot at that height, including another chain's, and nothing tied a pool to an epoch.
- `decide` now skips books of other chains.
- `Node::add_pool` returns a `Result`. It refuses a pool of another chain or another roster, a book that is not this seat's book of that pool, and a pool whose heights meet those of a held pool of another epoch. A block names a height and no epoch, so the node cannot check an epoch at decision time; the rule makes a height belong to one epoch among the pools it holds. A refused book is handed back with its shares.
- A pool added after one of its heights was decided is settled on arrival, as `decide` would have: the share of the slot the decided block realises is released, bound to that block and certificate, and the height's other shares are destroyed. Before, they were kept indefinitely.

**The `beacon` comment (P2-5).** It said the dealers fixed their contributions before any saw another's. Contributions are fixed in phase 1, but a corrupt dealer chooses whether its own stays in after phase 2 has shown it the honest ones. The comment now says so: the corrupt dealers pick one of up to 2^(their number) keys per pool, and cannot compute the beacon of any, because each key also holds the honest dealers' secrets. This is §0's "residual bias", per pool and not per slot.

**Unbounded lists (P2-7).** [READ `dkg.rs`, `bft.rs`; RAN `board_refuses_posts_longer_than_any_honest_one`, `a_proposer_carries_one_verified_release_per_seat_and_slot`]
- The board admits a post only if no list in it is longer than in the longest honest post of that phase (`Body::bounded`): one opening per dealer in a complaint or reveal, one per receiver in an answer, and every opening, deal and fingerprint within its well-formed size.
- An honest proposer carries at most one release per seat and slot, and only one whose share verifies.
- Not bounded, still: the digests a Byzantine proposer puts in its own block (validators cannot judge digests without the releases), the releases and evidence a node stores, and the votes of an equivocating seat (§7 item 7).

**The inflation bound's assumption (P2-8).** Covered under the P1 above.

**Findings with no code change.**
- *P2-4, the lemma's range.* The audit reached the three-case argument of §7 item 1 independently and closes its third case: once every coordinate is at most 2·898 in absolute value, a row wraps mod q with probability at most 2^-58.3 (Hoeffding), so wrap-around cannot supply the small rows an oversized x needs and the integer lemma governs. It also notes that for spread-out x a row exceeds ‖x‖/2 with probability about 0.48, not 1/2, which makes the tail `params.py` prints as 2^-141.3 about 2^-129.4. Both are the auditor's [RAN `num.py`] and [INFERRED]; I did not re-derive them, and neither of us read the proof of the underlying lemma.
- *P2-6, the hint figure.* The isotropic width uses a typical-case largest singular value (1876). The audit sampled 300 projections: mean 1857, maximum 1918; even 2190 would give width 0.650 against 0.678, about one bit. An honest dealer could resample a projection whose singular value is over a threshold and make the bound hold by construction. Not built.

### Tests and mutations after the fixes

`cargo test --release -p pqtr-tske --lib -- --skip measure`: 54 pass, which is every test of the crate except the five measurements [RAN on a build box, in a tree and target directory of this lane's own]. `src/tests_audit.rs` has 14 tests.

`research/mutations.py` now has 65 entries: the first report's 25, the per-round-key work's 15, the audit's nine, and 16 for these fixes. All 65 were run after the fixes [RAN, same conditions; output in `research/mutations.out`]: **65 of 65 killed.**

The audit's nine, which the crate's tests had met with one kill:

| mutation | tests that fail now |
|---|---|
| release signature does not cover the block | `a_relabelled_honest_release_is_not_evidence` |
| release signature does not cover the slot | `a_relabelled_honest_release_is_not_evidence` |
| a certificate counts one seat's vote repeated | `a_certificate_of_one_seats_vote_repeated_is_rejected` |
| vote signature does not cover the round | `votes_bind_the_round_and_early_release_needs_a_certificate` |
| LosingRelease accepts a block without a certificate | `a_relabelled_honest_release_is_not_evidence` |
| EarlyRelease accepts a block without a certificate | `votes_bind_the_round_and_early_release_needs_a_certificate` |
| interpolation skips the key check | `interpolation_refuses_shares_that_do_not_give_the_slot_key` |
| Setup skips the inflation check | `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109` |
| rebuild interpolates openings without the degree test | `wrong_or_missing_release_fingerprints_are_rebuilt` |

The fixes:

| mutation | tests that fail |
|---|---|
| Setup admits f or fewer dealers | `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109`, `setup_refuses_dealer_sets_below_the_threshold_asked_for` |
| Setup ignores the threshold asked for | `setup_admits_every_validator_dealing_up_to_105_and_nothing_from_109`, `setup_refuses_dealer_sets_below_the_threshold_asked_for` |
| the inflation bound assumes an honest dealer | `inflation_bound_assumes_no_honest_dealer` |
| an opening is taken from any channel | `an_opening_on_another_seats_channel_is_dropped`, `forged_openings_ahead_of_the_honest_ones_change_nothing` |
| the first opening counts, committed or not | `an_uncommitted_opening_does_not_displace_the_dealers_own`, `honest_validators_are_never_blamed_under_random_misbehaviour` |
| no allowance on a dealer's channel | `an_uncommitted_opening_does_not_displace_the_dealers_own` |
| the board admits posts of any length | `board_refuses_posts_longer_than_any_honest_one` |
| a decision settles the books of other chains | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool ignores the pool's chain | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool ignores the pool's roster | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool takes another seat's book | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool takes a pool of another epoch at a held height | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool keeps the shares of decided heights | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| add_pool does not release the realised slot of a decided height | `a_node_takes_only_its_chains_pools_and_settles_late_ones` |
| a proposer carries releases whose share does not verify | `a_proposer_carries_one_verified_release_per_seat_and_slot` |
| a proposer carries every release of a seat for a slot | `a_proposer_carries_one_verified_release_per_seat_and_slot` |

What the tables do not show: [RAN, same output]
- Seven of the fixes' entries are killed by one test, `a_node_takes_only_its_chains_pools_and_settles_late_ones`. It is one scenario with an assertion per rule. The runner records which test failed, not which assertion, so I have not confirmed that each entry trips its own.
- Eight of the audit's nine survived the crate's own tests before these were added (the audit's run); the last was already killed.
- One entry ("a proposer carries every release of a seat for a slot") did not compile as first written, and the runner reported it as not built. I corrected its replacement text and ran it alone.
- The 40 older entries were re-run because the fixes touch the files under them. All are still killed. For the first report's 25 the failing tests are the same as in the committed output, with one more test failing in three cases; for the 15 of the per-round-key work there was no committed output to compare with.

**A note on how these were run.** The first remote run of the new tests came back green with no test executed: a target directory shared between lanes on the build box had served a test binary built from another lane's tree. Every figure here is from a run with a target directory of this lane's own, and I checked the number of tests run each time.

### Not done

- No encrypted share delivery in phase 1, so the timing condition above stands.
- No sharper norm lemma; no parameter set for n above 105 with the full threshold.
- Stored releases, evidence and a Byzantine proposer's carried list are unbounded.
- The measurement outputs `research/measure-n16.out` and `measure-n100.out` were regenerated (they now print the threshold). Their byte counts are identical to the earlier ones; their timings are from a different, shared machine and are not comparable with §4's.
- The L6 specification still describes an f+1 dealer committee as an option at n = 100 without the threshold it costs (33 instead of 66).

## Parameter change, 21 December 2026 (later the same day): q = 737281, σ_y = 40

Added by a later lane. The sections below describe the first parameter set and are unchanged apart from pointers to this note; where a number below disagrees with this note, this note describes the code.

**Why.** The lattice estimator was run on real SageMath for the first time (`docs/c1/scripts/ESTIMATES.md` §5; raw rows in `docs/c1/scripts/rerun/out/tske.jsonl`) [READ]. It confirms the hand formula's primal block sizes and adds the dual-hybrid attack, which the hand formula does not have and which is cheaper on these instances. With it, the key under the isotropic hint bound of §7 item 2 was at 127.2 Core-SVP bits, and the ciphertext at 141.9 instead of 146.

**What changed.** Two parameters, and the constants that follow from them. [RAN `research/params.py`; output in `research/params.out`]

| | before | now |
|---|---|---|
| q | 638977 = 39·2^14 + 1 (2^19.29) | 737281 = 45·2^14 + 1 (2^19.49) |
| projection mask σ_y (`ETA_Y`) | 32 (2048) | 40 (3200) |
| accept ‖v‖² ≤ (`BV2`) | 629146 | 806092 |
| proven contribution norm (`BETA_D`) | 311.1 | 352.2 |
| slack against an honest contribution (45.3) | 6.87 | 7.78 |
| key norm capacity (`NOISE_CAP`) | 10867 | 12538 |
| worst case at n = 100, all dealing | 10711 | 12067 |
| worst case for a committee of 34 | 10321 | 11677 |
| isotropic hint width factor | 0.594 | 0.678 |
| ENP24 Lemma 2 stated range (§7 item 1) | q ≥ 2^24.6 | q ≥ 2^24.8 |

N, k, the secret and coin distributions, the 256 projection rows, the 5-bit v and the 20-bit packing of Z_q are unchanged.

**Why these two.** A wider mask leaks less of (s_i, e_i) through the published projection, and it also lengthens the proven norm bound, so q has to carry more. [INFERRED] The first set used all the capacity of its q, and the primes of the form c·2^14 + 1 are sparse (557057, 638977, 737281, 786433), so the mask cannot move far without the modulus. What I tried, with the two Core-SVP attacks only [RAN on SageMath 10.9, estimator commit `6876cd0`; these exploratory rows are not in the repository]:

| candidate | key, isotropic hint bound: primal / dual-hybrid | ciphertext, dual-hybrid | cost |
|---|---|---|---|
| first set: q = 638977, σ_y = 32 | 132.6 / 127.2 | 141.9 | |
| same q, the widest mask it carries (σ_y = 32.9) | 132.9 / 127.7 | 141.9 | still below 128 |
| q = 557057, σ_y = 32 | 134.0 / 128.6 | 143.7 | carries 29 aligned contributions, not 33: all-validator dealing only up to n = 90 |
| q = 667649 = 163·2^12 + 1, σ_y = 35.8 | 133.7 / 129.4 | not run | share domains of at most 2^12 seats instead of 2^14 |
| q = 737281, σ_y = 37.9 | 133.4 / 129.1 | 140.2 | |
| **q = 737281, σ_y = 40** | **134.0 / 129.9** | **140.2** | **chosen** |
| q = 737281, the widest mask it carries (σ_y = 42.3) | 134.9 / 130.5 | 140.2 | slack 8.06, 0.4% of the capacity left |
| q = 786433, σ_y = 45.6 | 134.9 / 130.8 | 139.4 | |
| k = 5 at the first set's q and σ_y | 176.1 / 167.1 | 186.7 | every share and ciphertext 25% larger (ESTIMATES.md §5) |

q = 737281 is the nearest modulus that keeps the roster limit, the n = 100 capacity and every size. At it, σ_y = 40 leaves 1.9 bits above 128 and 3.8% of the capacity. A narrower mask would also pass (129.1 at σ_y = 37.9), but the dual-hybrid figures move by a few tenths of a bit with the optimiser's choice of guessing dimension, so I did not cut it closer.

**The slack is not 6.87 any more.** The slack is 2·√(1.2·256/26)·√(1/2 + σ_y²/2048), a function of the mask width alone, so no change of the mask keeps it. [INFERRED] It is 7.78 now. What is kept is the correctness condition at the proven slack: q carries 33 aligned contributions of norm 352.2 beside 67 honest ones (12067 of 12538), at the same 2^-128 tail factor τ = 13.78 and with v at 5 bits. [RAN `params.py`; test `parameter_constants_follow_from_each_other`] Keeping 6.87 exactly would mean k = 5.

**The new set on the estimator.** Full attack set of `LWE.estimate` for the four k = 4 instances. Instance list `docs/c1/scripts/rerun/specs/tske_crate.json`, written by `params.py --estimator-spec`; raw output `docs/c1/scripts/rerun/out/tske_crate.jsonl`; `params.py` prints these beside its hand numbers, and `ESTIMATES.md` §5 has the per-attack rows. [RAN]

| instance (k = 4, q = 737281) | hand formula, primal | estimator Core-SVP: primal / dual-hybrid | estimator, MATZOV minimum |
|---|---|---|---|
| ciphertext: n = 1024, m = 1280, CBD_2 | β = 493, 144 | 144.0 / 140.2 | 164.9 (dual-hybrid) |
| key, one honest dealer: n = m = 1024, CBD_2 | β = 493, 144 | 144.0 / 140.2 | 164.9 (dual-hybrid) |
| key with hint, volume heuristic: σ = 0.970 | β = 490, 143 | 143.1 / 139.3 | 164.2 (dual-hybrid) |
| key with hint, isotropic bound: σ = 0.678 | β = 459, 134 | 134.0 / 129.9 | 154.2 (dual-hybrid) |

- The lowest Core-SVP figure is 129.9, on the key under the isotropic hint bound.
- The ciphertext and the one-honest-dealer key lose 1.7 bits to the larger q (141.9 to 140.2). The ciphertext's primal block size is 493, still above the spec's 484 for 128 quantum bits; the dual-hybrid optimum is not costed quantumly, as before.
- Key uniqueness (§3, §7 item 9): a second valid key is a vector of norm at most 2·12066 = 24131 in the q-ary lattice of dimension 2048. `SIS.lattice` costs that at 391.9 Core-SVP bits (399.2 for the first set, which had never been run).
- With k = 5 at this q the four instances are at 170.3 to 184.6 Core-SVP bits (the two Core-SVP attacks only).

**Sizes.** Nothing changes: q is still below 2^20. Every byte count of the four measurement runs is identical to the earlier output: board traffic, private shares, the 2667–2731 B release, the 2808 B ciphertext. [RAN `measure_n16`, `measure_n100`, `measure_n100_committee`, `measure_n2000`; outputs in `research/measure-*.out`] The timings in those files moved (generation 1.5 s to 2.1 s at n = 100) on a machine that other builds were using; I did not separate the wider mask's sampling cost from that.

**Tests.** [RAN]
- `cargo test --release -p pqtr-tske -- tests_bft tests_dkg tests_release tests:: --skip measure`: 27 pass. That is every test of the crate except the four measurements, because the modulus is under all of them.
- New: `parameter_constants_follow_from_each_other` recomputes `BV2`, `BETA_D` and `NOISE_CAP` from the formulas of `params.py`, checks the two roster shapes the crate is measured at, and checks that q is the smallest prime of its family that carries them. `field_and_roots` now also checks that q is prime, below 2^20, and that roots of unity have exactly their order.
- `decryption_survives_a_key_at_the_inflation_bound` builds its 33 aligned contributions from `BETA_D` (norm 352.19 each) instead of a fixed coefficient. Key norm 11624; over 300 ciphertexts the largest decoding noise was 0.303 of q/4 (0.329 before). As before, that is consistent with the budget and is not evidence for it.
- The generator of Z_q^* is now found from the factorisation of q − 1 computed at start-up. It was a hard-coded list of the primes of 638976.

Each constant put back to its old value, one at a time [RAN; applied in place, tests `tests::`, `decryption_survives`, `oversized_contribution`, `wraparound_vectors`, restored, sources compared byte for byte]:

| mutation | tests that failed |
|---|---|
| q back to 638977 | `parameter_constants_follow_from_each_other` |
| q = 786433, the next prime of the family | same |
| `ETA_Y` back to 2048 | same |
| `BV2` back to 629146 | same |
| `BETA_D` back to 311.1 | same |
| `NOISE_CAP` back to 10867 | same, and `decryption_survives_a_key_at_the_inflation_bound` |
| generator search ignores the prime 5 (on the hard-coded list, before it was replaced) | none: the element found is the same one |

Only the new test separates the two parameter sets. Nothing else in the suite depends on which consistent set is in force, which is what one would want, and it means the suite says nothing about hardness.

**Not done, and unchanged caveats.**
- The isotropic bound and the volume heuristic are still not proofs (§7 item 2), and no estimate treats the 256 projections as hints. 129.9 is the estimator's figure for a plain LWE instance at the narrowed width.
- No exact decryption-failure probability (§7 item 5). No quantum costing of dual-hybrid.
- §7 item 1 stands with new numbers: the lemma's stated range needs q ≥ 2^24.8 and q is 2^19.5. In its sketch the window is 898 instead of 793, and the third case starts at about 205 coordinates and norm above 8100.
- The 25 mutations of §5 were not re-run. None of their source patterns is on a changed line.
- The L6 specification's own instantiation table (other moduli, slack 1.5) is not touched. Its rows with dual-hybrid are in `ESTIMATES.md` §5.

## 0. The question, answered first

> Can f+1 colluding validators who pool everything they saw during generation learn anything about an unreleased slot key, and can one corrupt dealer bias or trapdoor the key without being identified?

**Pooling.**
- With every validator dealing (the default, and what the parameter set admits up to n = 100): up to 2f colluders learn nothing beyond each dealer's public contribution (t_i, v_i). f+1 is inside that range. *(The ceiling is n = 105 at the current modulus. Above it this answer is not available, and from n = 109 the crate generates no keys: audit section at the top. The answer also needs private openings that arrive in time.)*
  - What is tested: for an honest dealer and a coalition of 2f receivers, a second dealing with a different secret and the same (t_i, v_i) gives the coalition identical shares, identical phase-2 fingerprint polynomials and identical release fingerprints. Test `pooled_view_of_2f_colluders_fits_every_key_with_the_same_public_key`. [RAN]
  - What is not tested and rests on assumptions: the hashes of other receivers' salted leaves hide their preimages (random oracle), and (A, t_i) with the 256 noisy projections v_i is a hard Module-LWE instance with hints (§7, items 1–3). [INFERRED]
  - 2f+1 colluders hold the key: they can combine their shares. Test `collusion_threshold_is_2f_plus_one_...`. [RAN]
- With a dealer committee smaller than 2f+1: the committee members know every contribution, so a coalition containing all qualified dealers holds the key whatever its size. With 3 dealers at n = 7, the f+1 = 3 dealers reconstruct the key from their own secrets. Same test, second half. [RAN] The committee is public, so it is also the bribery target. *(`Setup` now refuses dealer sets of f or fewer, and admits f+1 to 2f dealers only when the caller asks for that lower threshold.)*

**One corrupt dealer.**
- Trapdoor: no. A dealer that moves last in phase 2, sees every honest t and posts the contribution that would make the slot key one it knows is excluded and named, in both ways of dressing the false post. Test `rushing_dealer_cannot_plant_a_trapdoor`. [RAN]
- Norm: a contribution longer than the proven bound is excluded and named, whether the dealer posts the true projection, a false one, or a false one with a matching public constant. Tests `oversized_contribution_is_excluded_and_blamed`, `committing_a_kernel_vector_of_a_guessed_projection_is_caught`, `shifting_t_in_the_kernel_of_a_stale_challenge_is_caught`. [RAN] The bound itself rests on a lemma used outside its stated range (§7 item 1).
- Choice after seeing others: a dealer cannot change its dealing after phase 1. Test `dealing_changed_after_commitment_is_rejected`. [RAN]
- **Residual bias, not closed:** a corrupt dealer that has seen the honest t values can still withdraw its own committed contribution (post nothing in phase 2, or fail to answer a complaint). It is then excluded, and the board shows it as absent, but absence is not transferable evidence. Each corrupt dealer therefore has one bit of influence: the key is the honest sum plus a subset of the corrupt contributions fixed in phase 1, at most 2^f candidates, each within the norm bound. [INFERRED] The exclusion path is exercised by `withheld_shares_must_be_opened_correctly_on_the_board` (variant 2). [RAN]

## 1. What I built

`crates/pqtr-tske/src/`:

| file | contents |
|---|---|
| `params.rs` | the one parameter set, `Setup` (roster, dealers, slots), the inflation bound, dealer sampling |
| `field.rs`, `ring.rs`, `shamir.rs` | Z_q, R_q = Z_q[X]/(X^256+1) with its transform and the transform's transpose, a share domain of roots of unity (dealing is one transform per coordinate), interpolation |
| `dkg.rs` | message types, the broadcast board, the projection, the fingerprint challenges and weights, and `Public`: the verdict every validator computes from the board (qualified set, public keys, faults) |
| `validator.rs` | one validator's side of generation: its dealing, the shares it received, its posts |
| `pool.rs` | `PoolPublic` (keys and release-verification data of one pool), `PublicKey`, `Directory` of pools by slot |
| `kem.rs` | encryption to a slot (FO-style KEM with re-encryption check, key-committing AEAD from `pqtr-core`), decryption, `key_valid` |
| `release.rs` | signed release bound to (pool, slot, block hash, certificate digest), public verification, combination, beacon |
| `bft.rs` | Tendermint-style nodes that release after their own decision, the message log, evidence types |
| `sim.rs` | runs generation among validator objects with an adversary that moves last in every phase |
| `tests*.rs` | 26 fast tests and 4 ignored measurements |
| `research/params.py`, `mutations.py` | parameter derivation; mutation runner; their saved outputs |

Also `crates/pqtr-core/src/sig.rs`: an ML-DSA-65 wrapper (fips204) shared with the other crates, at the coordinator's request.

Each validator is an object with its own signing key and state. In generation the adversary receives the board, including the honest posts of the current phase, and the private messages addressed to corrupt seats, and returns arbitrary typed messages (any field, any length, any subset). In consensus the test driver chooses every delivery and timeout and may log any message for a corrupt seat. Blame in generation is a pure function of the signed posts on the board (`Public`); blame at release and in consensus is an `Evidence` value with a `verify` that takes only public data.

## 2. Design decisions

### 2.1 Threshold: degree 2f, release at 2f+1, shares verified one by one

- Chosen: Shamir degree d = 2f. Any 2f shares are independent of the key; 2f+1 reconstruct.
- Reason: a linear generation has no multiplication of secrets, so the privacy of generation is the privacy of the sharing. Degree f would cap the collusion threshold at f+1 for no gain in generation cost. [INFERRED from L12 §4, which shows the cap comes from multiplications]
- Price, compared with degree f and Reed–Solomon decoding at radius f:
  - At degree 2f the 2f+1 honest shares carry no redundancy, so a wrong share can be neither located nor attributed from shares alone [READ L12 §2.1]. Each share must be checked against data fixed at generation. That costs phases 5–8 of generation (one 32-byte commitment per validator per pool, one polynomial of 2f+1 fingerprints per dealer per key) and a Merkle path in each release.
  - Release needs 2f+1 valid shares. With f validators silent, every honest validator's release is needed.
- Combination is therefore "verify each share, interpolate any 2f+1, check the key norm". There is no Reed–Solomon decoder in the crate.

### 2.2 Verification route

Phases (`dkg.rs` module comment): 1 Commit, 2 Deal, 3 Complain, 4 Answer, 5 ShareCommit, 6 Fingerprint, 7 FpComplain, 8 Reveal.

- **Per slot, a dealer shares** s and e (2·1024 coordinates), a projection mask y (256), a release mask mu (8) and a degree-test mask z (8): 2320 field elements per receiver per slot, each on its own degree-2f polynomial. e is shared at the same degree as s, as L12 §2.3 requires for opening anything linear in the shares.
- **Commitment.** One Merkle tree per slot over the receivers' salted share vectors; phase 1 posts a hash of the slot roots.
- **Norm.** v = R·(s, e) + y with R in {0, ±1}^(256×2048), accepted iff ‖v‖² ≤ 629146 [READ ENP24 §2.1, §4.2 Fig. 4, §6 Lemma 2]. R is derived from the dealer's own slot root, so the dealer can resample y until its proof passes (about 1.2% of slots need a retry [INFERRED, `params.out`]) and nobody can know R before the shares are committed.
- **Consistency.** Two polynomials over Z_q^8 per dealer per pool:
  - g(Y) = ⟨c, X(Y)⟩ + Z(Y) for a random functional c of every shared coordinate. A receiver checks its point. This is the degree test; the mask z keeps g(0) uniform.
  - w(Y) = the functional whose value at the secret is ⟨c_t, t⟩ + ⟨c_v, v⟩. A receiver checks its point; everyone checks w(0) against the posted (t, v). It needs no mask: w is determined by w(0) and the coalition's own points.
  - The challenge for c, c_t, c_v is a hash of every dealer's commitment, a beacon published after phase 1, and the dealer's posted (t, v). This is the fix for L21 P0-1: no checked value can be chosen after its challenge.
- **Public key.** t_slot = Σ over qualified dealers of t_i. It is never interpolated from validators' broadcasts, which is the L20 P0-1 hole.
- **Deviation from the L6 spec:** the spec publishes only the sum t (§3.1 step 5). I publish each t_i, because that lets every t_i be checked against the dealer's own committed shares with one polynomial. Cost: the key side rests on one honest dealer's instance (A, t_i) with its hint v_i, and not on the wider sum. `params.out` puts that at Core-SVP block size 496 (volume heuristic for the hint) or 454 (isotropic bound), against 500 for the ciphertext side. [RAN `params.py`; hand formulas]
- **Complaints.** A receiver with committed but wrong shares posts them: the Merkle paths tie them to the dealer's signed root, so the complaint is checkable by everyone and no signature on private messages is needed. A receiver with missing or uncommitted shares can prove nothing and says so; the dealer must open that receiver's shares on the board or is excluded. A complaint whose opening is uncommitted or correct turns on the complainer.
- **Release verification (L12 route F, adapted).** After the qualified set is fixed, every validator commits to its summed shares (leaf = hash of share and summed mask, per slot). Then the challenge rho is drawn, and each qualified dealer posts h_i(Y) = ⟨rho, S_i(Y)⟩ + M_i(Y) per slot. Psi = Σ h_i is public. A release carries the share and a Merkle path; the verifier computes the mask as Psi(x_j) − ⟨rho, share⟩ and checks the leaf. Soundness: the leaf was fixed before rho.
  - Difference from L12 §3.2: there the validators post their fingerprints and dealers open only on dispute. Here the dealers always post (L12's dispute path). That is simpler and always attributable; it costs (2f+1)·20 B per dealer per key on the board (§4).
  - A dealer whose h_i is missing, malformed or refuted is not removed (the keys are already fixed). Every validator opens its shares from that dealer, and h_i is rebuilt from 2f+1 openings that are committed and pass the degree test. This reveals that dealer's contribution, which is the adversary's own.

### 2.3 Dealing

- **Default: all validators deal.** At least n − f ≥ 2f+1 dealers are honest and every honest dealer is qualified, so no coalition of 2f contains every qualified dealer.
- **Capacity.** A contribution is proven to have norm at most 311.1 against 45.3 for an honest one (slack 6.87; the spec's 1.5 was a placeholder). q = 638977 carries 33 aligned corrupt contributions. `Setup::new` rejects rosters whose worst case exceeds that: all-validator dealing is admitted up to n = 100. [RAN `params.py`] *(First parameter set; now see the parameter change note at the top.)*
- **Committee dealing** (`sample_dealers`): at most 34 dealers at this q, at any n. *(Superseded: a committee must have more than f seats, which fits only up to n = 108, and its threshold is its size less one. Audit section at the top.)* Trade-off, stated plainly: the collusion threshold drops to the committee's qualified size; a public committee is a bribery target; with a corrupt fraction of 1/3 the committee has no honest member with probability 2^-54.8 at n = 2000. [RAN `params.py`]
- **Beacon signs (O3): analysed, not built.** Random ±1 signs replace the aligned term c·γ by τ·√c·γ, where τ is the tail factor of the sign sum. That is smaller only when c > τ²: more than 57 corrupt dealers at a one-shot failure probability of 2^-40, more than 179 at 2^-128. At capacity 33 it does nothing. [INFERRED; `params.out` last line]
- **Batching.** Slots are generated in pools. Signatures, g and w are per dealer per pool; the share commitment is per validator per pool. The norm proof is per slot and cannot be batched across slots: one projection over K slots proves only the total norm, so a dealer could put √K times the bound into one slot. The spec's "the shortness proofs can be batched across the slots of an epoch" (§3.1) is wrong for the ℓ2 proof. [INFERRED]

### 2.4 Release timing and evidence

- A node sends its share of (height, outcome) only inside `Node::decide`, after it holds the block and a quorum certificate, and the release names the block hash and certificate digest [READ L19 §2.1, §6 item 1; L12 §1.3 V6]. A precommit carries nothing.
- At the same moment the node destroys its shares of the height's other outcomes (spec O8).
- A slot with outcome `OUTCOME_ANY` is released when its height decides anything. Its key gives the beacon (`release::beacon`).
- Evidence (`bft::Evidence`), each with a public `verify` [READ L19 §6 item 3]:
  - `LosingRelease`: a signed release whose slot the decided block of that height does not realise, or that names a block other than the decided one. The signature alone suffices; the share need not be valid.
  - `EarlyRelease`: a signed release whose digest is carried by a decided block at or below the slot's own height.
  - `BadRelease`: a signed release whose share fails verification against the generation commitments.
  - `DoubleVote`.
- Riding on a vote with a (round, digest) binding (L19 §2.1) is not built. Slot keys are named by (height, outcome), for which L19 says to release after local decision.

## 3. Parameters

All numbers are those of the first parameter set, from `research/params.py` as it then was; q, the projection mask and the four constants that follow have changed since (note at the top). [RAN] The script reproduces Kyber-768's primal block size (624 against a published 625) as a check of the formula.

| | value | reason |
|---|---|---|
| ring | N = 256, k = 4 | spec §7 |
| q | 638977 = 39·2^14 + 1 (19.29 bits) | smallest prime ≡ 1 mod 4096 that carries 33 aligned contributions at slack 6.87 with v at 5 bits; the spec's 151553 assumed slack 1.5 |
| dealer secret, sender coins | centered binomial, σ = 1 | spec §7 row 3 |
| projection | 256 rows, mask σ_y = 32, accept ‖v‖² ≤ 1.2·E | ENP24 §6; σ_y chosen so each hint halves the variance along its row |
| proven contribution norm | 311.1 = 2·793.2/√26 | ENP24 Lemma 2 constant |
| key norm capacity | 10867 | τ(2^-128) = 13.78, condition (C) of the spec with the joint norm of (s, e) |
| fingerprints | 8 elements of Z_q | q^-8 < 2^-154 per attempt |
| ciphertext | 2720 B KEM part (u at 20 bits, v at 5), +48 B AEAD, +40 B slot | measured 2808 B for an empty message [RAN] |
| release | 2560 B share + path, + 3309 B signature if not carried in a signed vote | measured 2667–2731 B [RAN] |
| Core-SVP, hand formula | ciphertext side 500 (146 classical / 132 quantum bits); key side 496 or 454 as above | must be rerun |

**To rerun with the lattice estimator before any use:** [INFERRED] *(The first and third items have now been run, for both parameter sets: note at the top. The second and fourth have not.)*
- MLWE with n = 1024, q = 638977, secret and error σ = 1, with 1024 samples (one dealer's key) and with 1280 (ciphertext), including dual and hybrid attacks, with the binomial distributions.
- The same key instance with 256 approximate hints of noise σ_y = 32 on (s, e) (an LWE-with-hints estimate).
- MSIS at norm 2·10711 in the q-ary lattice of dimension 2048 (2.45 times the Gaussian heuristic): `key_valid` does not make the key unique by counting (about 2^2638 short pairs are expected to exist), so uniqueness of a released key is computational.
- Condition (C) with the exact distributions instead of the sub-Gaussian bound.

## 4. Measurements

Honest executions, one process, 12 cores. Commands: `cargo test --release -p pqtr-tske measure_n16 -- --ignored --nocapture` and likewise `measure_n100` (two tests), `measure_n2000` (run once). Outputs: `research/measure-n16.out`, `measure-n100.out`, `measure-n2000.out`. [RAN]

*(The n = 2000 column is a configuration the crate now refuses, with no honest dealer guaranteed; its test is removed. The n = 100 committee column has a collusion threshold of 33, not 66.)*

| | n = 16 | n = 100 | n = 100 | n = 2000 |
|---|---|---|---|---|
| dealers | 16 (all) | 100 (all) | 34 | 34 |
| slots in the pool | 4 | 2 | 2 | 1 |
| generation, whole network, wall | 0.5 s | 1.5 s | 0.6 s | 2.6 s |
| a dealer sends privately, per key | 95.5 kB | 606.5 kB | 606.5 kB | 12,394 kB |
| a dealer posts, per key | 5.77 kB | 10.61 kB | 10.61 kB | 92.9 kB |
| average sent per validator, per key | 102.1 kB | 618.8 kB | 211.5 kB | 215.6 kB |
| a validator receives privately, per key | 95.5 kB | 606.5 kB | 206.2 kB | 210.7 kB |
| a validator reads from the board, per key | 105.6 kB | 1,228 kB | 527.9 kB | 9,846 kB |
| release share | 2731 B | 2699 B | 2699 B | 2667 B |
| verify one release | 0.12 ms | 0.12 ms | 0.12 ms | 0.14 ms |
| verify all and combine | < 0.01 s | 0.01 s | 0.01 s | 0.26 s |

What the board figures contain: [INFERRED from the encodings in `dkg.rs`; the totals are RAN]
- Per dealer per key: t 2560 B, v 352 B, slot root 32 B, release fingerprint (2f+1)·20 B (220 B, 1340 B, 26,660 B at n = 16, 100, 2000).
- Per dealer per pool: g and w, 2·(2f+1)·20 B; three signatures of 3309 B.
- Per validator per pool: a 32 B share commitment and its signature.
- The measured pools are small, so the per-pool parts weigh heavily. At n = 2000, 6,688 kB of the 9,846 kB is the 2000 share-commitment signatures. In a large pool the board per key tends to 34 × 29.6 kB ≈ 1.0 MB, of which 0.9 MB is release fingerprints. L12's optimistic variant (validators post 20 B each, dealers open on dispute) would bring that to about 40 kB; it is not built.
- A private share vector is 5800 B per key per receiver, 2.3 times a key share, because e, y and the masks are shared too.

Against the spec's O1: its lower bound of n² key shares is 21 MB per slot at n = 100. This protocol sends 60.7 MB privately per slot with all 100 dealing, 20.6 MB with 34. [RAN]

Decryption at the worst key norm: a key of norm 10457 (67 honest contributions plus 33 aligned ones of norm 317 each) decrypted 300 ciphertexts; the largest decoding noise over 76,800 coefficients was 0.329 of q/4. Test `decryption_survives_a_key_at_the_inflation_bound`. [RAN] That is consistent with a 2^-128 budget at 13.78 standard deviations, and is not evidence for it. *(First parameter set; now see the parameter change note at the top.)*

## 5. Tests and mutations

`cargo test --release -p pqtr-tske`: 26 passed, 4 ignored. [RAN]

`python3 -I crates/pqtr-tske/research/mutations.py` removes one mechanism at a time, runs the named tests, and restores the file. Output: `research/mutations.out`. **25 of 25 mutations made at least one test fail.** [RAN]

| mechanism removed | file | tests that failed |
|---|---|---|
| projection norm bound not checked | `dkg.rs` | `oversized_contribution_is_excluded_and_blamed` |
| public constant of w not checked against (t, v) | `dkg.rs` | `oversized_…`, `rushing_dealer_cannot_plant_a_trapdoor`, `shifting_t_in_the_kernel_of_a_stale_challenge_is_caught` |
| receivers do not check their point of w | `dkg.rs` | `oversized_…`, `rushing_dealer_…` |
| degree test g not checked | `dkg.rs` | `wrong_or_missing_release_fingerprints_are_rebuilt` |
| fingerprint challenge does not depend on the posted (t, v) | `dkg.rs` | `shifting_t_…` |
| projection does not depend on the committed shares | `dkg.rs` | `committing_a_kernel_vector_of_a_guessed_projection_is_caught` |
| phase-2 post not checked against the phase-1 commitment | `dkg.rs` | `dealing_changed_after_commitment_is_rejected` |
| a complaint with any committed opening convicts the dealer | `dkg.rs` | `false_complaints_blame_the_complainer`, `honest_validators_are_never_blamed_under_random_misbehaviour` |
| an answer to a missing-share complaint is accepted unchecked | `dkg.rs` | `withheld_shares_must_be_opened_correctly_on_the_board`, `honest_validators_are_never_blamed_…` |
| openings not checked against the dealer's Merkle roots | `dkg.rs` | `false_complaints_blame_the_complainer` |
| release challenge fixed before the share commitments | `dkg.rs` | `a_share_committed_against_a_guessed_release_challenge_is_rejected` |
| a refuted release fingerprint is not rebuilt | `dkg.rs` | `wrong_or_missing_release_fingerprints_are_rebuilt` |
| board admits posts without a valid signature | `dkg.rs` | `board_admits_one_signed_post_per_seat_and_phase` |
| release share not checked against the share commitment | `release.rs` | `corrupt_release_shares_are_rejected_and_attributed` |
| release signature not checked | `release.rs` | `corrupt_release_shares_…` |
| shares dealt at degree f instead of 2f | `params.rs` | `pooled_view_…`, `collusion_threshold_…` |
| release fingerprint not masked | `validator.rs` | `pooled_view_…` |
| degree test not masked | `dkg.rs` | `pooled_view_…` |
| share released with the precommit instead of after the decision | `bft.rs` | `a_precommitted_block_that_loses_stays_sealed` |
| shares of losing outcomes not erased at decision | `bft.rs` | `a_precommitted_block_…` |
| a certificate needs only one precommit | `bft.rs` | `a_certificate_below_quorum_releases_nothing` |
| LosingRelease accepts a release of the decided outcome | `bft.rs` | `losing_and_early_releases_are_evidence_and_honest_releases_are_not` |
| EarlyRelease accepts a release carried one height later | `bft.rs` | `random_byzantine_schedules_never_open_a_losing_slot` |
| decryption skips the re-encryption check | `kem.rs` | `honest_generation_release_and_decryption` |
| a locked node prevotes any fresh proposal | `bft.rs` | `a_precommitted_block_…` |

What the table does not show: [RAN, same output]
- The random-misbehaviour test did **not** fail when the degree test or the Merkle check was removed; the targeted tests did. Its 24 seeds are a smoke test, not coverage.
- The last row is killed because the scripted schedule's premise breaks, not because a safety violation was found. The random-schedule test did not catch it.
- The mutations for predictable challenges are killed by adversaries written for exactly that weakness: each computes the challenge the mutated protocol would use. They show the mechanism is necessary; they do not bound an adversary who grinds.

The four requirements of the brief:
- *t−1 colluders' pooled views independent of the key*: `pooled_view_…` (§0).
- *A corrupt dealer cannot plant a trapdoor or bias the key past the inflation bound*: `rushing_dealer_…`, `oversized_…`, the two predicted-challenge tests, `dealing_changed_…`. Every adversarial run also passes through `assert_honest_outcome` (`tests.rs`), which checks the reconstructed key norm against `inflation_bound`.
- *An honest validator is never blamed*: `assert_honest_outcome` checks that every blamed, excluded or rebuilt seat is corrupt and that every honest release verifies, in the nine adversarial generation tests that run to a pool; `assert_evidence_names_only` does the same for consensus evidence; `losing_and_early_…` tries every honest release against every decided block under both release rules.
- *Losing outcomes stay sealed*: `a_precommitted_block_that_loses_stays_sealed` replays the four-round execution of L12 §1.3 against the real nodes: 2f honest validators precommit v, v′ is decided, no share of v's slot is sent, none is left, and the adversary holds 2 of the 5 it needs. `random_byzantine_schedules_never_open_a_losing_slot` checks the same over 12 random schedules of two heights.

## 6. Consensus harness

- Vote rules follow arXiv:1807.04938, Algorithm 1, lines 11–67; the comments in `bft.rs` give the line numbers. [READ the algorithm listing, fetched from arXiv]
- Two things the first version got wrong and the random-schedule test found: [RAN]
  - A node that kept only the first vote per seat could be locked on a value whose 2f+1 prevotes no other node counted, after a corrupt seat signed two values. Nodes now count a seat for every value it signed, as the algorithm's message sets do, and record the pair as evidence.
  - Messages for a height a node had not reached were dropped. They are now kept.
- Quorum is n − f, not 2f+1: at n = 3f+2 two sets of 2f+1 share only f seats. [INFERRED]

## 7. What is unproven

1. **The norm proof at this modulus.** *(Numbers of the first parameter set; the new ones are in the note at the top.)* ENP24 Lemma 2 is stated for bounds b ≤ q/(82n), which for 2048 coordinates and b = 311 needs q ≥ 2^24.6. Here q = 2^19.3. [READ ENP24 §6 Lemma 2; RAN `params.py`] My argument for why detection still holds: [INFERRED, not a proof]
   - If some coordinate exceeds 2·793 in absolute value, each row lands within 793 of zero with probability at most 1/2, independently, by conditioning on the other entries of the row: 2^-256.
   - Otherwise, if ‖x‖₁ < q/2 − 793 there is no wrap-around and the integer lemma applies.
   - Otherwise x has at least about 200 coordinates and norm above 7000, and I only sketch that each row then lands in the window with probability below 1/2 (an anti-concentration bound with explicit constants is missing).
   - `wraparound_vectors_fail_the_projection` checks five wrap-around shapes over 200 projections each. That is a sanity check.
   - The conservative alternatives are q ≥ 2^24.6, which needs a larger module rank and ciphertext that I did not size, or one projection per ring element (8 times the projection and mask traffic, and q ≥ 41·256·110 ≈ 2^20.1 by the same arithmetic).
2. **Hint leakage.** Each honest dealer publishes 256 noisy linear functions of (s_i, e_i). ENP24's reduction needs Gaussian secrets above smoothing; I use a centered binomial of σ = 1. The isotropic bound gives width 0.59 and block size 454; a volume heuristic gives 496. Neither is a proof for these distributions. [INFERRED] *(First parameter set; now see the parameter change note at the top.)*
3. **No security reduction is written.** Not for slot secrecy with this generation protocol, not for the simulation of the eight phases, not for adaptive corruption, not in the QROM. The Fiat–Shamir challenges are argued per attempt (2^-128 for the projection under item 1, q^-8 for fingerprints) with no grinding analysis beyond that.
4. **The residual bias of §0.** Closing it needs the shares to be delivered, encrypted, in phase 1, so that a withdrawn contribution can be reconstructed.
5. **Correctness** uses the sub-Gaussian bound of the spec. I argue but do not prove that the worst-case δ matters less here than in the spec's P8: nothing is decrypted before the key is public, so a decryption failure can leak nothing about a key that is still secret. [INFERRED]
6. **Synchrony.** *(Also a secrecy condition for the private openings: audit section at the top, P2-2.)* Generation assumes every honest post reaches the board in its phase. An honest dealer whose post is missing would be excluded, and if its phase-6 post is missing its contribution would be rebuilt in public.
7. **Consensus.** The nodes are tested, not proved. Vote storage per equivocating seat is unbounded. Liveness is exercised only by the random-schedule test.
8. **Griefing costs** are not bounded in the code: f corrupt receivers can make every honest dealer open f share vectors on the board (about 6 kB each per key).
9. **Uniqueness of the released key** is computational (§3).

## 8. What I did not do

- No lattice-estimator run; no Sage. *(Done since: note at the top.)*
- No optimistic release-fingerprint path; no beacon signs; no cover-free extension (spec §3.5); no stock ML-KEM compatibility (O3); no compression of u.
- No resharing to a new validator set, no weighted stake, no proactive refresh.
- No encryption of private messages: the harness delivers them point to point and treats the channel as confidential and authenticated.
- No wire decoders. Messages are typed values; the encoders exist for signing and for byte counts, and every received value is shape-checked before use.
- No n = 2000 run with all validators dealing: the parameter set does not admit it (the worst-case norm would be 209,185 against a capacity of 10,867).
- No release riding on a vote; no HotStuff-family or Alpenglow rules.
- No constant-time review. Dealer secrets and received shares are zeroised on drop; nothing else was checked.
- No integration with `pqtr-mpc` or `pqtr-c1`.
- Coordination: the edits to `crates/pqtr-core/Cargo.toml` and `src/lib.rs` (one added line each) were made without the file lock I meant to hold. The lock command failed on a shell quoting error and I noticed only afterwards. I checked the diffs; nothing else had changed in those files. The `Cargo.lock` lock for the first build was held.

## 9. What I did not read

- ENP24: I read §2, §4.1–4.3, §5.1 with Fig. 5, and §6 (Lemmas 2–4 and the slack and leakage paragraphs). Not the proofs in the appendices, not §5.2–5.3, not Theorems 4–7 beyond their statements.
- The source of Lemma 2 (Nguyen's thesis, LNP22). The constants are taken from ENP24's statement.
- eprint 2026/1585, 2023/623, 2023/404 and the other papers the spec cites.
- The spec's scripts (`inst*.py`, `est.py`). My estimator is written from the standard formula.
- The existing `pqtr-mpc` and `pqtr-c1` crates, beyond their manifests and one grep for a signature scheme.
- arXiv:1807.04938 beyond Algorithm 1 and the paragraph after it.

I read the L6 spec, L12, L19, and the L20 and L21 audits in full.

## 10. Reproduce

```
cargo test --release -p pqtr-tske --lib -- --skip measure
cargo test --release -p pqtr-tske --lib measure_n -- --ignored --nocapture --test-threads=1
python3 -I crates/pqtr-tske/research/params.py
python3 -I crates/pqtr-tske/research/mutations.py
```
