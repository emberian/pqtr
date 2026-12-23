# Notes for "When May a Committee Sign?"

Working notes, not part of the paper. `PQTR/` is this repository; `CR/` is `docs/papers/consensus-release/` of the
workshop repository, whose theory `CR/isabelle/signing/Threshold_Signing.thy` is the session `Threshold_Signing`.
SPARSE = `crates/pqtr-sparse/HANDOFF-SPARSE.md`, the report of the sparse crate; its section 5 is the final state and
supersedes sections 1 to 4 where they differ.
LEAN = `panzk/lean/PanZk/Bushel/SparseDealing.lean` of the workshop repository (module `PanZk.Bushel.SparseDealing`);
WALLET = `panzk/lean/PanZk/Bushel/WalletAuthority.lean` beside it. NUM = `docs/threshold-signing-checks/numbers.py`
with its saved output `docs/threshold-signing-checks/numbers.out`.

## 1. Claims and their evidence

### Timing of vote-attached signatures (Section 2, Result 1)

| Claim | Evidence |
|---|---|
| Six-round forgery on an undecided outcome at every threshold k <= 4 of four validators | `precommit_signing_forges_undecided` in `CR/isabelle/signing/Threshold_Signing.thy` |
| A valid signature before any decision with round-bound payloads at k = 2f + 1, every f >= 1 | `round_bound_precommit_signs_before_decision` |
| Table 1, rows of exposed shares | the two theorems above for rows 1 and 3; rows 2 and 4 by the counting argument of Section 2 and `decision_rule_undecided_share_bound` |
| The Rust replay of the six-round execution under both signing rules | `crates/pqtr-sign/src/bft_coupling.rs`, `crates/pqtr-sign/src/tests.rs` |

### Consensus-coupled unforgeability (Section 5, Results 2 to 6)

| Claim | Evidence |
|---|---|
| Undecided outcomes have no honest share and at most f exposed shares | `decision_rule_undecided_share_bound`, `decision_rule_conflicting_share_bound` |
| Coupled advantage = M times single-key EUF-CMA advantage | `decision_rule_threshold_euf_cma` |
| Two lock quorums name one digest; one digest per pool is ever signed by honest seats | `lock_quorums_unique_digest`, `lock_prevents_two_challenge_pool_fork` |
| Lemma X, the erasure-free dealer simulation | `lemma_x_signing_sim` |
| A bound on a power sum bounds each term | `trace_pow_bounds_max_sq` |
| Rule P: no double signature by an honest seat; a closed epoch holds no leaf | `durable_puncture_no_double_sign`, `closed_epoch_erases_unused_slots` |
| The four locale instances | `threshold_sig_scheme_4_instance`, `consensus_threshold_signing_tm_instance`, `durable_pool_locks_board_instance`, `durable_puncture_quorum_instance` |
| Hint-MLWE, Module-SIS and BDLOP bounds; epoch capacity 2,796,202; Core-SVP block sizes | paper argument of Section 5; parameters in `crates/pqtr-sign/src/lattice.rs` |

### Sizes and times of both regimes (Section 7, Tables 2, 4, 6, 7)

| Claim | Evidence |
|---|---|
| Regime A: 5,416 B key, 11,562 B partial signature, 9,256 B signature; sign, combine and verify times at n = 4, 16, 100, 2,000 | `crates/pqtr-sign/research/bench.out`, written by `crates/pqtr-sign/examples/sign_bench.rs` |
| Regime B: 56 B epoch root; 2,606 B and 4,334 B at n = 4; sizes and times to n = 2,000 | `crates/pqtr-sign/research/bench.out`; `crates/pqtr-sign/src/quorum_ots.rs` |
| Durable writes before a signature leaves, at every crash point | `every_crash_point` in `crates/pqtr-core/src/durable.rs`; `crates/pqtr-sign/src/tests.rs` |

### Sparse dealing (Section 3, Result 7, Section 7, Tables 5 and 8)

| Claim | Evidence |
|---|---|
| The iterative transform equals Shamir evaluation at every seat, and its scaled form on a coset | LEAN: `iterative_fft_eq_shamir_eval`, `coset_ntt_eval_eq_shamir_eval` |
| An element of order 2^16 in Z_268369921 | LEAN: `omega65536_isRadix2Root`, `qSign_factorizations`; `root_of_unity` in `crates/pqtr-sparse/src/ntt_shamir.rs` |
| Up to 196,608 seats on three cosets; seat points equal those of the dense crate for n <= 16,384 | `crates/pqtr-sparse/src/ntt_shamir.rs`, test `subgroup_2_pow_15_and_3coset_100k_points_are_distinct_and_nonzero`; NUM |
| Two uncorrupted dealers have the same conditional law given the sum and the revealed parts | LEAN: `sparse_sum_exchangeable`, with `sparse_sum_pointwise_exchangeable` and the instance `witness_sparse_sum_exchangeable_lopsided` |
| One uncorrupted dealer absorbs the sum | LEAN: `lazy_designation_survivor_absorbs` |
| 2^128 C(f, m) <= C(n, m) for 3f < n and 81 <= m <= n; the instance at n = 100,000 | LEAN: `anonymous_sortition_128bit_survivor_bound`, `anonymous_sortition_honest_survivor_bound`, `pow2_128_le_pow3_81`, `witness_128bit_cohort_100k`; NUM (exact tails 2^-128.48 at 81) |
| A certified cut is closed downward over disseminated tickets and contains an honest seat | LEAN: `certified_cut_rank_closed`, `rank_prefix_cut_contains_lowest_honest`, `rank_closed_cut_128bit_survivor`; the rule itself is `vote_on` in `crates/pqtr-sparse/src/sortition.rs`, test `rank_prefix_rule_defeats_a_censoring_proposer_over_every_cut` |
| Floor 81, cap 674, expected cohort 390.1 and 260.0 honest at n = 100,000; Table 8 | `cohort_params` in `crates/pqtr-sparse/src/sortition.rs`, test `exact_tails_and_128bit_cohort_scaling_to_100k`; SPARSE sections 2.1 and 5.4; recomputed in NUM (floors exactly, caps and expectations in double precision) |
| The cap's tail at n = 100,000 is certified to 2^-123, not 2^-128 | LEAN: `witness_dealer_cap_tail_100k`, by `binTailW_tail_of_certificate`; SPARSE section 5.3 |
| Floor 1,389 and expected cohort 2,888.5 without dissemination | `cohort_params_censored_leader`; SPARSE sections 2.1 and 5.4; LEAN: `witness_censored_leader_corrupt_tail_100k` (2^-123). NUM does not recompute these two numbers, it only takes their ratio |
| A ticket names a slot, never a seat; nothing is erased; one digest per ticket key; two tickets of a slot are evidence | `crates/pqtr-sparse/src/sortition.rs`, test `anon_tickets_are_self_generated_one_shot_and_double_signing_is_evidence`; SPARSE sections 5.1 (items 3, 4) and 5.2 |
| 0.579 ms per polynomial at n = 100,000; Horner 23.2 s by extrapolation from 32 seats; 77.95 ms for 33,334 Lagrange coefficients; the time columns of Table 5 | SPARSE section 2.2, a run of `crates/pqtr-sparse/examples/sparse_bench.rs`; `evaluate_scalar_into` and `lagrange_at_zero_fast` in `crates/pqtr-sparse/src/ntt_shamir.rs` |
| 1.74 s for one dealing; per-polynomial times reproduced within 4%; the machine | SPARSE section 5.4 (1,738.8 ms; "the same Mac", other jobs running). The benchmark multiplies its time for one polynomial by 3,072; NUM: 0.566 ms each, 2.2% below 0.579 |
| Ceremonies at n = 64 and 256 for 2^-40: cuts 57, 104 and 53, 90; 238, 1,753, 257, 1,798 ms; partial signatures 29,876 and 30,004 B, 0.10, 0.12 ms to sign and 0.15, 0.16 ms to check | SPARSE section 5.4, measured runs |
| 10,784 B envelope, 1,836 B header, 4.70 MiB sparse against 1,198.33 MiB dense, 30,580 B partial signature, 1.02 GB at the combiner, 896 MB for a directory of seat commitments | SPARSE section 5.4; NUM, which evaluates the formulas of `crates/pqtr-sparse/src/pool.rs` (test `byte_model_stays_flat_in_n`) on constants read from the sources |
| A sparse partial signature is checked by the dense scheme's two equations and norm bound against commitments under a Merkle root | `verify_sparse_partial` in `crates/pqtr-sparse/src/pool.rs`; SPARSE section 5.1, item 1 |
| A published commitment at m_r = 8 leaves two linear forms of its share; 17,706 B partial signature at m_r = 16 | NUM (rows and columns of the commitment matrix, read from `crates/pqtr-sign/src/lattice.rs`); argument in Section 8 |
| A floor of 86 leaves two uncorrupted honest dealers at n = 100,000 (2^-128.98) | NUM |
| Key ceremony, pool ceremony, signing, blame and combination end to end at n = 16, accepted by the dense verifier | test `sparse_anon_zero_erasure_pool_signs_verifies_blames_and_bridges_to_pqtr_sign` in `crates/pqtr-sparse/src/pool.rs` |
| One shared eight-point transform in Lean and in Rust | LEAN: `witness_fft8_known_answer`, `fftLayer_twiddle_eq_fft32_table`; test `fft32_matches_the_mechanized_transform_on_the_shared_known_answer` in `crates/pqtr-sparse/src/ntt_shamir.rs` |

### Custody (Section 7)

| Claim | Evidence |
|---|---|
| Caps hold along every run; no state is a dead end | WALLET: `wallet_vault_safe`, `wallet_vault_live` |
| Both regimes are the threshold schemes of the wallet | the crate `wallet-authority` of the workshop repository, outside the trees these tools read; not archived with this paper |

## 2. Which numbers of SPARSE the paper uses

Sections 2.3 and 3 of SPARSE describe the crate before its revision (15,264 B envelope, 2,828 B header, 6.74 MiB and a
factor of 177.9 at n = 100,000, share blame by masked anchors). Section 5 replaces them: 10,784 B, 1,836 B, 4.70 MiB,
255.0, and share blame by per-seat commitments under a Merkle root. The paper and NUM agree with section 5.4 in every
figure the two share. The cohort table of section 2.1 is unchanged by the revision. The time columns of Table 5 are
those of section 2.2; section 5.4 reports a second run on the same machine within 4% and gives the dealer time the
paper quotes.

## 3. What the paper states on paper only

- That the lowest-ranked seats are a uniformly random subset to an adversary that corrupts adaptively. LEAN counts
  subsets inside a fixed corrupt set; the step from a fixed to an adaptively chosen set uses the hiding of the shuffle
  and is Section 3's argument.
- The composition of the conditional exchangeability in LEAN (one cohort, one corruption set) with the adaptive
  simulation `lemma_x_signing_sim` in Isabelle (a fixed number of dealers).
- The binomial tails that fix the win threshold and the cap on a cut: computed in double precision with outward
  rounding by `log2_binomial_lower_lt` and `log2_binomial_upper_gt`. LEAN certifies the cap's tail at n = 100,000 to
  2^-123 (`binTailW_chernoff`, `witness_dealer_cap_tail_100k`); the last five bits and the tail of too few honest
  winners are not proved.
- Hint-MLWE with one uncorrupted honest dealer (residual width 1/2). No estimate was made; Section 8 says so.

## 4. Open when this text was written

- The Lean modules were read, not rebuilt, for this text; SPARSE section 5 and the wallet report record their builds.
  LEAN ends in a list of 41 names under `#assert_std_axioms` that contains every theorem of it the paper cites.
- The share commitments do not hide at m_r = 8 (Section 8, "Hiding of the share commitments"). The same finding was
  made and repaired (m_r = 16) in the wallet crate's copy of Regime A; `crates/pqtr-sign` and `crates/pqtr-sparse`
  are still at `MR = 8`, and every size and time of Regime A in the paper is at that value. Repairing it means changing
  `MR`, rerunning `crates/pqtr-sign/examples/sign_bench.rs` and `crates/pqtr-sparse/examples/sparse_bench.rs`, and then
  replacing that paragraph of Section 8, the 11,562 and 30,580 B figures, Table 6 and the estimate for the commitment's
  binding in Section 5.
- The wallet report also notes that the Euclidean bound of Regime A nears q at about two thousand dealers. The dense
  row at n = 2,000 (1,333 dealers) is the nearest the paper comes; a sparse cut has at most 674. The paper does not
  discuss it.
- SPARSE section 5.5 lists what the sparse construction still owes; Section 8 carries items 1, 2, 3, 5 and 6 of that
  list (item 4 concerns the packed key-generation session, which is another paper's).
