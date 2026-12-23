# Notes for "When May a Committee Sign?"

Working notes, not part of the paper. `PQTR/` is this repository; `CR/` is `docs/papers/consensus-release/` of the
workshop repository, whose theory `CR/isabelle/signing/Threshold_Signing.thy` is the session `Threshold_Signing`.
SPARSE = `crates/pqtr-sparse/HANDOFF-SPARSE.md`, the report of the sparse crate; its section 5 is the final state and
supersedes sections 1 to 4 where they differ.
LEAN = `panzk/lean/PanZk/Bushel/SparseDealing.lean` of the workshop repository (module `PanZk.Bushel.SparseDealing`);
WALLET = `panzk/lean/PanZk/Bushel/WalletAuthority.lean` beside it. NUM = `docs/threshold-signing-checks/numbers.py`
with its saved output `docs/threshold-signing-checks/numbers.out`. EST = `docs/threshold-signing-checks/commitment.py`
with its saved output `docs/threshold-signing-checks/commitment.out`: a run of the lattice estimator
(`malb/lattice-estimator` at the commit its first line names, SageMath 10.9, cost model ADPS16) on the Module-LWE and Module-SIS
instances of Regime A, with the shape of the commitment read from `crates/pqtr-sign/src/lattice.rs`. SBENCH =
`crates/pqtr-sparse/research/bench.out`, a saved run of `crates/pqtr-sparse/examples/sparse_bench.rs`.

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
| Hint-MLWE and Module-SIS reductions; epoch capacity 2,796,202 | paper argument of Section 5; parameters in `crates/pqtr-sign/src/lattice.rs` |
| Block sizes and Core-SVP bits of the key (493 and 507 at n = 4, 608 at n = 100, 462 for one uncorrupted dealer) and of a forgery (928 at n = 4 to 571 at n = 2,000) | EST, sections "hiding" (rows "verification key") and "the forgery relation" |
| The commitment has k0 + l = 10 rows and m_r = k0 + 2 l = 16 columns; with fewer columns than rows it leaves linear forms of the share (two at m_r = 8) | `K0`, `L`, `MR` in `crates/pqtr-sign/src/lattice.rs` and the argument in the comment of `MR`; test `a_seat_commitment_gives_no_linear_form_of_its_share` in `crates/pqtr-sign/src/tests.rs` (the stacked matrix has rank 10 at every NTT slot; it fails with rank 8 at m_r = 8); EST, section "shape"; NUM |
| Hiding of a commitment: Module-LWE of rank 6 with 10 rows, the same block sizes as the key | EST, section "hiding" (rows "share commitment"); the reduction is the paper argument of Section 5 |
| Binding of a commitment: block sizes 513, 459, 396, 312 at n = 4, 16, 100, 2,000 and 330 for a cut of 674 dealers; 555 at n = 2,000 for k0 = 6, m_r = 18 | EST, section "binding"; the norm bound is `bdlop_norm_bound_sq` in `crates/pqtr-sign/src/lattice.rs` |
| A partial signature of 19,242 B at k0 = 6, m_r = 18 | arithmetic: 42 + 5,376 + 18 x 768 |

### Sizes and times of both regimes (Section 7, Tables 2, 4, 6, 7)

| Claim | Evidence |
|---|---|
| Regime A: 5,416 B key, 17,706 B partial signature, 9,256 B signature; sign, combine and verify times at n = 4, 16, 100, 2,000; the machine | `crates/pqtr-sign/research/bench.out`, one run of `crates/pqtr-sign/examples/sign_bench.rs` (its header lines give the machine, the build and the commitment's shape) |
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
| Floor 81, cap 674, expected cohort 390.1 and 260.0 honest at n = 100,000; Table 8 | `cohort_params` in `crates/pqtr-sparse/src/sortition.rs`, test `exact_tails_and_128bit_cohort_scaling_to_100k`; SBENCH, section 1; SPARSE sections 2.1 and 5.4; recomputed in NUM (floors exactly, caps and expectations in double precision) |
| The cap's tail at n = 100,000 is certified to 2^-123, not 2^-128 | LEAN: `witness_dealer_cap_tail_100k`, by `binTailW_tail_of_certificate`; SPARSE section 5.3 |
| Floor 1,389 and expected cohort 2,888.5 without dissemination | `cohort_params_censored_leader`; SBENCH, section 1 (columns `cl_min`, `cl_E[M]`); LEAN: `witness_censored_leader_corrupt_tail_100k` (2^-123). NUM does not recompute these two numbers: it reads the expected cohort from SBENCH and takes its ratio to 390.1 |
| A ticket names a slot, never a seat; nothing is erased; one digest per ticket key; two tickets of a slot are evidence | `crates/pqtr-sparse/src/sortition.rs`, test `anon_tickets_are_self_generated_one_shot_and_double_signing_is_evidence`; SPARSE sections 5.1 (items 3, 4) and 5.2 |
| 0.62 ms per polynomial at n = 100,000 (0.6225); Horner 20.8 s by extrapolation from 32 seats, 33,438 times as long; 73.48 ms for 33,334 Lagrange coefficients; the time columns of Table 5 | SBENCH, section 2; `evaluate_scalar_into` and `lagrange_at_zero_fast` in `crates/pqtr-sparse/src/ntt_shamir.rs` |
| 1.91 s for one dealing; the machine | SBENCH, section 2, column `12*256(ms)` (1,912.4 ms: the benchmark multiplies its time for one polynomial by 3,072; NUM prints the same) and its header lines |
| Ceremonies at n = 64 and 256 for 2^-40: cuts 57, 104 and 53, 90; 360, 2,428, 423, 2,685 ms; partial signatures 36,020 and 36,148 B, 0.114, 0.115 ms to sign and 0.169, 0.172 ms to check | SBENCH, section 6 |
| 10,784 B envelope, 1,836 B header, 4.70 MiB sparse against 1,198.33 MiB dense, 36,724 B partial signature, 1.22 GB at the combiner, 896 MB for a directory of seat commitments | SBENCH, section 4; NUM, which evaluates the formulas of `crates/pqtr-sparse/src/pool.rs` (test `byte_model_stays_flat_in_n`) on constants read from the sources |
| A sparse partial signature is checked by the dense scheme's two equations and norm bound against commitments under a Merkle root | `verify_sparse_partial` in `crates/pqtr-sparse/src/pool.rs`; SPARSE section 5.1, item 1 |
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
figure the two share. The cohort table of section 2.1 is unchanged by the revision. Every time the paper gives for
sparse dealing is from SBENCH, which section 5.4 of SPARSE reads as well; the times of section 2.2 are an earlier run
on another machine, and the paper uses none of them.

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
- Binding of the share commitments at k0 = 4 is below 128 Core-SVP bits from n = 100 (Section 8, "Binding of the
  share commitments"; EST). Raising it means `K0 = 6` in `crates/pqtr-sign/src/lattice.rs` (`MR` follows as
  `K0 + 2 * L`), a rerun of both benchmarks, NUM and EST, and new sizes throughout: 19,242 B for a dense partial
  signature, twelve ring elements for a commitment, and with them the dense megabytes per pool and their ratio to the
  sparse ones. The wallet crate has its own copy of these constants, at (k0, m_r) = (4, 16).
- The Euclidean bounds of Regime A approach q as the dealers grow: at 1,333 dealers twice the bound is 2^27.69 for
  a signature and 2^27.90 for an opening, against q = 2^28.00 (EST). Section 5 now gives the block sizes at both ends
  of the range.
- SPARSE section 5.5 lists what the sparse construction still owes; Section 8 carries items 1, 2, 3, 5 and 6 of that
  list (item 4 concerns the packed key-generation session, which is another paper's).
