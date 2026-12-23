# Conformance: model definitions against the code

The Isabelle models of the consensus-release protocols were written by reading the Rust.
This table lists, definition by definition, what now ties the two together: the model
definition is exported from Isabelle as SML, run on the same inputs as the Rust function, and
the outputs are compared exactly. A row is one of:

- **bound**: a test of this crate runs both sides and fails if either moves.
- **differs**: both sides run and disagree on a stated input. A `differs_*` test asserts the
  disagreement as it is, so it fails when either side moves, and the owner has the input.
- **not bound**: both sides are functions and no test compares them yet.
- **not executable**: the definition has no function to run (a game over an adversary, a
  locale parameter, a distribution with no sampler of its own) or the code has no function
  that it describes. The reason is given.
- **assumption**: a locale assumption or a theorem, not a definition. What is checked of it
  on executions is said.

The gap between the proofs and the code is the rows that are not **bound**.

## How to run

    ISABELLE=<isabelle executable> CONSENSUS_RELEASE_THEORIES=<the theories' isabelle/ directory> \
      crates/pqtr-conformance/scripts/build-runner.sh        # every export session; or name some
    crates/pqtr-conformance/scripts/test.sh                  # every test of this crate
    crates/pqtr-conformance/scripts/test.sh <file> [filter]  # one file of tests/
    crates/pqtr-conformance/scripts/test.sh frel             # function release (tests live in that crate)

`build-runner.sh` copies the theory tree, renames every session with a private prefix,
builds the export sessions (`isabelle/export/<area>/`), and loads the exported SML with the
drivers of `runner/` into a saved Poly/ML state, `generated/runner`. A test starts that
runner as a subprocess (one request per line, see `runner/00_lib.sml`). Without a runner a
test prints `SKIPPED` and passes; with `PQTR_CONFORMANCE_REQUIRE=1` it fails instead.
`generated/MANIFEST.theories` records the digest of every theory the runner was built from.

Three rules hold for every export theory (`isabelle/export/README.md`): an entry point calls
the model constant and does not restate it; a constant that is not executable as written
gets a code equation that is proved about that constant; where the model definition is a
distribution, the entry point is the function of explicit random inputs and a lemma states
that the distribution is that function applied to uniform inputs.

Crate-private Rust functions are reached through a `conformance` cargo feature of their
crate, which gives them public names and changes nothing else. A caller that bypassed such
a function would not be seen by these tests.

## Threshold release over GF(3329): field, Shamir, decoders, release (pqtr-mpc)

Theories: `threshold_mlkem/{GF3329, Shamir}`, `e2e/{Availability, Release_Decoder}`.
Exports: `export/threshold`, `export/e2e`. Tests: `gf3329`, `shamir`, `decode`, `release_rule`.

| Model definition | Rust function | Status | Checked at | What the test would miss |
|---|---|---|---|---|
| GF3329: type `gf3329`, `+ - * uminus inverse`, powers | `pqtr_mpc::field::F` (`Add`, `Sub`, `Mul`, `pow`, `inv`), `reduce_u32`, `reduce_u64` | bound by `gf3329` (negation and inverse on all 3329 elements; 49 edge pairs and 2000 seeded pairs; 1000 wide reductions) | 89dae4d | a product wrong only on pairs outside the sample |
| GF3329: `gf_points` | `sharing::parties` | bound by `shamir::evaluation_points_agree` (n = 0 … 3328) | 89dae4d | nothing in the model's range n ≤ 3328 |
| Shamir: `shamir_eval`; `shamir_share` is its image of uniform coefficient lists (`shamir_share_is_eval_of_uniform`) | `sharing::shamir_shares`, once per coordinate | bound by `shamir` (fixed shapes; 300 seeded sharings, n ≤ 13, width ≤ 4) | 89dae4d | how `protocol.rs` draws the coefficients and which points it passes; degrees above 12 |
| Polynomial_Interpolation: `lagrange_interpolation_poly` (the interpolation of `Release_Decoder`) | `sharing::interpolate` with `sharing::dot` | bound by `decode::interpolation_agrees` (targets 0, a source point, any) | 89dae4d | more than 11 points |
| Availability: `rs_err`, `rs_ok`, `rs_decode` (a definite description; computed by `rs_search`, proved equal to it by `rs_search_sound`, `rs_search_complete`) | `sharing::rs_decode_row_f` (Berlekamp–Massey) | bound by `decode` (errors and erasures around the radius; the radius exactly for every n ≤ 10 and d; wrong values on a second codeword): same values, same positions, failure on the same boards | 89dae4d | n above 12; repeated points and values ≥ q, which the model excludes |
| Availability: `vec_decode` (by `vec_decode_search`) | `release::decode_columns` | bound by `decode::vector_boards_agree` (whole votes wrong; each coordinate wrong at its own positions; one coordinate past the radius) | 89dae4d | an error hidden from the joint locator (probability 3329⁻¹³ a case): the slow path is reached only through boards past the joint radius |
| Release_Decoder: `decode_columns`, `slow_path`, `interp_rows`, `col_bad`, with the row decoder `rd_search` (proved in locale `row_decoder`) and the located set as an argument | `release::decode_columns` | bound by `decode::joint_decoder_agrees_with_its_model` (nothing, the wrong columns, an arbitrary set located) | 89dae4d | the locator itself (`rs_locate_errors_ext`, the hashed weights): the model takes its output as a parameter and proves it does not matter |
| Release_Decoder: `release_unpacked`, `vote_check`, `release_error` | `Params::release_attributed`, `ell_s = 1` | bound by `release_rule` at the share width 802, n = 4 and 7: the released vector, validators named, agreeing count, and each error in the code's order | 89dae4d | `KeyValid` (next row); a share of the wrong length or with an element ≥ q (the model has these by typing) |
| Release_Decoder: `kv` (a predicate parameter) | `release::validate_short_s_and_e` | not executable: the model has no definition. The test instantiates it as "is the generated key" | | what `KeyValid` computes |
| Release_Decoder: `gs_monomials`, `gs_fits`, `gs_params` | `gs::gs_params` | bound by `release_rule::list_decoding_parameters_agree` (the code's own uses at n = 10 … 2000 and 400 seeded cases) | 89dae4d | agreement 0, where the code's `min_agree * s - 1` underflows and the model's truncates (no caller passes it) |
| Release_Decoder: `bsearch`, `smallest_agreement` | `gs::smallest_agreement` | bound by the same test, floors from 1 to past m | 89dae4d | floor 0 (as above) |
| Release_Decoder: `stages`, `release_stages`, `release_floor` | the loop and the floor inside `release::list_decode_columns` and `release_attributed` | not bound: the code has no function that returns the stages; the model side is exported (`release_stages`, `release_floor`) | | |
| Release_Decoder: `release_packed`, `list_decode_columns`, `decode_agreeing`, `packed_blocks`, locale `list_decoder` | `release_attributed` for `ell_s > 1`, `gs::list_decode` | not executable: the list decoder is a locale parameter (Guruswami–Sudan is not formalized) | | |
| Release_Decoder: `row_decode`, `row_tail`, locale `locator` | `sharing::rs_decode_row_f` | not bound as a model of the code path (the locator is a parameter); the function's output is bound two rows up | | |
| Threshold_Release, ROM_Release, Random_Function, KEM_Steps, Checks, Exec_Stop: games, oracles, reductions | — | not executable: games over an adversary and an abstract KEM | | |

## Consensus and the release rules (pqtr-bft; pqtr-tske `app.rs`, pqtr-mpc `bft.rs`)

Theories: `coupling/{Tendermint_Model, Consensus_Coupling, Coupled_Release, Round_Key, Dispute}`,
`consensus_models/{Tendermint_Alg1, Tendermint_Weighted, CometBFT_Model}`,
`mpc_active/{Abort_Blame, Active_Checks}`. Exports: `export/coupling`, `export/models`. Tests:
`bft_machine`, `bft_cert`.

Since the pqtr-tske and pqtr-mpc nodes were replaced by `pqtr-bft` (commit "pqtr-tske and pqtr-mpc
release on pqtr-bft"), consensus is bound once, in `pqtr-bft`: `bft_machine` runs its `Machine`
against the Algorithm 1 model (variables, log, timers and guards, both ways) and the weighted and
CometBFT models, and `bft_cert` its certificate rule against the `Decide` guard. Both compile;
neither has compared anything yet, because the tree holds no exported model (`model/` has only
its manifests: the export of 22 December failed for want of a HOL-Analysis heap). The tests
`tendermint`, `coupling_cert` and `coupling_release` bound the deleted nodes and are gone with
them; the rows they bound are marked below.

| Model definition | Rust function | Status | Checked at | What the test would miss |
|---|---|---|---|---|
| Tendermint_Alg1: `astep` (Algorithm 1 line by line, every process variable, log, timers, first-time records) | `pqtr_bft::machine::Machine` with `LockRule::Algorithm1` (`receive_*`, `guard`, `apply`, `timeout`) | written, not run (`bft_machine`): n = 4, 7 and powers [3, 1, 2, 1, 1] under a seeded scheduler with adaptive corruption; the whole state equal after every action and every rule's guard asked of both sides | | everything until it runs; `Limits` other than `NONE` |
| Tendermint_Weighted: `wtstep`; CometBFT_Model: `cstep` | `Machine` with `LockRule::{Algorithm1, CometV1, CometV038}` | written, not run (`bft_machine`): round, step, lock and decision equal; the strict model beside the loose one | | as above |
| Tendermint_Model: the `Decide` guard | `pqtr_bft::msg::Subject::quorum`, `Commit::decides` | written, not run (`bft_cert`): the code counts the votes that belong and passes over the rest, as the model counts senders (D1 does not hold for pqtr-bft); a list of more than four entries per seat is refused unread (`differs_a_long_list_is_refused_unread`) | | |
| Tendermint_Model: `tstep`, `tinit`, `strict = False` and `True`; `ByzPrevote`, `ByzPrecommit` | pqtr-tske `bft::Node` (deleted) | not bound: the node is gone; pqtr-bft is bound against the finer `astep` instead | 89dae4d† | |
| Tendermint_Model: `six_rounds`, `run` | — | not bound (the self-check lived in `tendermint`); pqtr-bft's own fixture plays the six rounds (`pqtr_bft::script`) | 89dae4d† | |
| Tendermint_Model: valid value and the proposer's rule (Algorithm 1, lines 14–19, 42–43) | `Machine` (valid value, proposer) | covered by `astep`, which has them | | |
| Round_Key: `hstep`, `hpc`, `seed_out` | `app::Releaser::precommit`, `RoundKeys::seeds` | not bound since the binding of the old node (`coupling_release`) went with it; to be ported onto pqtr-bft | 89dae4d† | |
| Round_Key: `rk_shared`, `rk_lvoted`, `rk_decided`; `exposed` of the instance | `RoundKeys::open` | not bound (as above) | 89dae4d† | |
| Consensus_Coupling: `rule_a` of `release_after_decision` | `app::Releaser::{decided, ratify, add_pool}`, `ShareBook::{take, erase}` | assumption. Was checked on executions of the old node; pqtr-tske's own `shares_leave_after_the_decision_and_open_from_the_record` checks the order on pqtr-bft without the model | 89dae4d† | |
| Consensus_Coupling: `shared_mono`, `corrupted_mono`, `decided_stable`; `locking`, `rule_b` | the append-only log; `Node.decided`; the layer on a non-nil precommit | assumption; nothing to export | | |
| Round_Key: `honest_precommits_agree`; Tendermint_Model: `inv_uniq` | `pqtr_bft::evidence::Evidence::DoubleVote`; pqtr-tske `evidence::Evidence` | assumption (a theorem). Was checked on executions of the old node; pqtr-tske's `assert_evidence_names_only` checks it on pqtr-bft without the model | 89dae4d† | |
| Coupled_Release, Coupled_ROM: `prot_oracle`, `prot_game`, `conv`, `couple` | — | not executable: games | | |
| Dispute: `blamed`, `unanswered`, `no_reveal`, `double_out`, `double_in`, `copies_differ`, `replay_differs`, `withheld_copy`, `post_differs`, `coin_blamed`, `reading`; Abort_Blame: its blame sets | pqtr-mpc `protocol::{resolve_dispute, replay}`, `Net::settle`, `faults.rs` | **not bound**. Both sides are functions. A binding needs the locale's `prog`, `valid`, `expects`, `relayed` as finite tables, `replay` and `readable` behind the `conformance` feature, and sessions that end in each abort | | everything: who is blamed |
| Active_Checks, Core_Active, Full_State, Degree_Check, Row_Select, Attempts; mpc_adaptive/* | pqtr-mpc `protocol.rs` | not bound and not classified definition by definition: read only as lists of definitions over abstract distributions | | |

## Construction A and function release (pqtr-sched, research/function-release-rs)

Theories: `Formula_Sharing`, `Construction_A`, `GGM`, `Tickets`, `Linear_Release`, `Route_M`,
`function_release/Function_Release`. Exports: `export/consA`, `export/frel`. Tests:
`consa_field`, `consa_sharing`, `consa_tickets`, and `frel`.

The model's theorems are stated for any finite field and instantiated at GF(3329); the code's
field is GF(2¹⁶) modulo X¹⁶ + X¹² + X³ + X + 1. `export/consA/Conf_GF65536.thy` constructs that
field as a type (the inverse law by exhaustive evaluation) and interprets `formula_sharing`
at it with the code's points.

| Model definition | Rust function | Status | Checked at | What the test would miss |
|---|---|---|---|---|
| the field `gf16` (new, export theory) | `sharing::{mul, inverse}` | bound by `consa_field` (inverse on all 65536 elements; 81 edge and 4000 seeded products) | 89dae4d | a product wrong only outside the sample |
| Shamir: `shamir_eval`, `shamir_share` | `sharing::{evaluate, split}` | bound by `consa_field::evaluation_agrees` (threshold ≤ 9) | 89dae4d | thresholds above 9; timing |
| Formula_Sharing: `interp` | `sharing::reconstruct` | bound on distinct nonzero coordinates (`reconstruction_agrees`, up to 10 points). The code also refuses a zero or repeated coordinate past the first t points, where `interp` has a value (pinned; outside the theorems' hypotheses) | 89dae4d | more than 10 points |
| Formula_Sharing: `formula_sharing.wf` | `policy::Compiled::new` | bound by `consa_sharing::structure_agrees`. The code also refuses nesting over 32 gates and a member outside its roster (pinned) | 89dae4d | |
| Formula_Sharing: `leaf_paths`, `atom_at` | `Compiled.leaves` (preorder) | bound by `structure_agrees` | 89dae4d | |
| Formula_Sharing: `formula_sharing.dist`; `rcoef` is the coefficient assignment of uniform inputs (`rcoef_is_assign_of_uniform`) | `Compiled::distribute` | bound by `consa_sharing::distribution_agrees` (fixed shapes, a chain of depth 32, 120 seeded formulas) | 89dae4d | how the envelope derives the coefficients from the message key (`Derived::coefficients`); fan-out above 5 |
| Formula_Sharing: `sat`, `formula_sharing.recon` | `Compiled::{plan, reconstruct}` | bound by `consa_sharing::{opening_agrees, threshold_edge_and_child_order}` (exactly k against k − 1 satisfied children; the first k in order) | 89dae4d | |
| GGM: `punct` | `Master::{puncture_prefix, puncture, puncture_lane}` | bound by `consa_tickets::puncture_keeps_the_co_path` | 89dae4d | a second puncture; `puncture_epoch` |
| Tickets: `diverge`, `bitsof`, `cover` | `Master::node` after a puncture; `tickets::{position, cover}` | bound by `consa_tickets` (every set to depth 3, 300 sampled to depth 10) | 89dae4d | depths 11 to 20 |
| Construction_A: `canon_wrap`, `unwrap`, `opened_key`, `open_ct`, `admit`, `decrypt`, `outcome`; Scheme: `wire`, `unwire`, `open_wire` | `envelope.rs`: `Access::{wraps_for, unwrap, open, admit, decrypt}` | **not bound**. The locale's KEM, hash and AEAD are parameters and the code's are fixed; a binding records the real primitives' values and hands them to the model as tables | | the order of checks, that every leaf's wrap is compared, first-come admission |
| Linear_Release: `share`, `masked`, `msum`, `accepts`, `contrib`, `member_sum` (the route M pad and batch rule) | `linear.rs`: `share`, `mask`, `accumulate`, `LinearPolicy::{digests, member_sum}` | **not bound**: needs the field of p = 2³² − 5 as a type | | all of it |
| Evidence: `mroot`, `verify_path`, `verify_opening`, `valid_evidence`; Modes: `frame`, `unframe` | pqtr-core `merkle.rs`; pqtr-sched `opening.rs`, `lanes.rs`, `schedule.rs` | **not bound**: the hash is a locale parameter (same route as for construction A) | | all of it |
| Round_Pad: `dpoly`, `secret`, `share`, `corrections` | pqtr-tske `roundkey.rs` (`RoundBook::layer`) | **not bound** | | all of it |
| Route_M, Route_M_CCA, Secrecy*, Framing_GGM, the game parts of Tickets and Linear_Release | — | not executable: games | | |
| Function_Release: `price`, `fills` | `Config::simulate` (`Outcome.price`), `Order::read` | bound by `frel::price_and_fills_agree` (40 books, 8 configurations) | 89dae4d† | faults, late posts, certificate mode, levels ≠ 16, more than 6 orders |
| Function_Release: `bisect`, `excess` | the sign posts of `Engine::search` at `fan = 1` | bound by `frel::two_way_search_opens_the_bisections_signs` | 89dae4d† | the levels tested (only the signs are posted) |
| Function_Release_Openings: `opens` (by `simout_opens` the openings of `clearing_view`), with `Function_Release_Coded`'s `tests`, `kstep`, `dsearch`, `csplit` | every post of a clamp-mode run: `Engine::{reach, search, gts, below, allocate}` | bound by `frel::openings_are_the_models` (fan 1, 2, 4; digits of 1 to 4 bits; units and blocks; 54 books) | 49566aa‡ | certificate mode; the values of masked openings; the order of posts inside a round; levels ≠ 16 |
| Function_Release: `search_release.run`, `sview`, `block_release.enc` | — | the one-digit bisection, superseded for the code by the row above | | |

## Key bits and the shared `z` (pqtr-mpc)

Theories: `threshold_mlkem/{Sqrt_Bits, Sqrt_Bits_3329, MLKEM_Keygen, KEM_Steps}`, `e2e/Shared_Z`.
Exports: `export/keybits`, `export/sharedz`. Tests: `keybits_roots`, `keybits_session`, `keybits_z`.

| Model definition | Rust function | Status | Checked at | What the test would miss |
|---|---|---|---|---|
| Sqrt_Bits: `croot`, `squares`, `half` at 3329 | `canonical_root_inv`, `ROOT_INV` | bound by `keybits_roots` (all 3329 residues) | 89dae4d | nothing on this domain |
| Sqrt_Bits: `sq`, `bit`; MLKEM_Keygen: `gf_bit`, `gf_res` | `F` products; the root the collector publishes | bound by `keybits_roots` (all 3328 units) | 89dae4d | the share formula (x u + 1)/2, reached only in the next row |
| MLKEM_Keygen: `mpc_key`, `sq_gen`, `bits_keygen`; Sqrt_Bits: `cbd2`, `cbd_coeffs` (each the image of uniform inputs: `mpc_key_of_uniform`, `sq_gen_of_uniform`, `bits_keygen_of_uniform`, `cbd2_of_uniform_bits`) | `protocol::Party::step` to `keygen_output`, `select_rows`, in an unpacked honest session (4 parties and 1 key; 7 parties and 2 keys) | bound by `keybits_session` | 89dae4d | a change that shows only when the square check fails or a party deviates; a change to the matrix map that stays invertible (the coefficients are recovered by inverting it) |
| Shared_Z: `zint`, `z_of` | `release::z_from_shared` | bound by `keybits_z`, `keybits_session` | 89dae4d | where `z` sits in a released key (bound by `release_rule`) |
| — (`mpc_key_exact` assumes units) | `protocol::select_rows`: the first rows with a nonzero square | not executable: no model definition. The test fixes this reading of the theorem | | |
| `mk` of locale `mpc_release` (NTT order, zetas, matrix expansion, encodings) | `ring.rs` | not executable: a locale parameter. `mlkem768_mpc_release_secure` depends on it without saying which map it is | | every transform convention |
| the packed bit path | `packed.rs` | not bound (only `canonical_root_inv`, which it shares) | | |

## TSKE (pqtr-tske)

Theories: `tske/*`. Export: `export/tske` (with the field of q = 737281 as a type,
`Conf_Zq.thy`). Tests: `tske_field`, `tske_signs`, `tske_share`.

| Model definition | Rust function | Status | Checked at | What the test would miss |
|---|---|---|---|---|
| the field `zq` (new, export theory) | `field::{add, sub, mul, neg, inv, pow}` | bound by `tske_field` (edges and about 3000 pairs) | 89dae4d† | values off the sample |
| TSKE_Dealers: `privacy_threshold` | `params::privacy_threshold` | bound by `tske_signs` | 89dae4d† | n from 41 to 16384 beyond three samples |
| TSKE_Signs: `sg`, `ssum`, `passes`, `chosen` | `dkg::{signed_norm2, choose_signs}` | bound by `tske_signs` at one instance of the model's abstract `proj` and `small` (identity; centred squared norm ≤ `AGG2`), which the export theory defines | 89dae4d† | a wrong `Projection::apply` or `Signs::derive`: the model leaves both abstract |
| TSKE_DKG: `dot`, `fp`; TSKE_Verify: `fpr`, `mask_of` | `field::{fp_dot, fp_add, fp_sub}`, `release::verify_share`, `Dealing::combine` | bound by `tske_share` on a generated pool | 89dae4d† | the salt, candidate and Merkle path of the code's leaf (the model's has none); `Dealing::fingerprints` |
| TSKE_Avail: `rebuild`; Shamir: `shamir_eval` at `zq` | `release::interpolate`; `shamir::{lagrange_at_zero, eval_all, poly_eval, fp_interpolate}` | bound by `tske_share` | 89dae4d† | the correction for a named dealer (none was named); the `key_valid` gate |
| TSKE_Verify: `realises`, `names`, `decides` | `bft::Evidence::verify` | **not bound**: needs the hash and the signature and certificate predicates as data | | who the evidence names |
| TSKE_DKG `deal`, `view`, `sim`; TSKE_Release; TSKE_KEM `enc`, `dec`; TSKE_Generation; TSKE_FO; tske_compose/* | `validator.rs`, `kem.rs`, `dkg.rs` | not bound (`enc`, `dec` need R_q as a type) and otherwise not executable: abstract weight and challenge functions, games | | |

## C1 (pqtr-c1)

Theories: `c1/*`. Export: `export/c1` (with the field of q = 2⁶¹ − 139263 as a type, primality
by a Pratt certificate). Tests: `c1_decomp`, `c1_quorum`.

| Model definition | Rust function | Status | Checked at | What the test would miss |
|---|---|---|---|---|
| C1_Algebra: `decomp0`, `decomp1`, `M_decomp` | `field::{decomp_beta, to_centered}`, `ring::decomp`, `params::m_decomp` | bound by `c1_decomp` (boundaries and 300 seeded residues per (q, β)) | 89dae4d | |
| C1_Algebra: `syn`, `pk_b`, `Fid` | `ModCtx::{add, sub, mul, inv}` | bound at one scalar coordinate only; the test restates the formula on the Rust side | 89dae4d | the expressions as `make_pre` and `make_rel` compute them on ring elements |
| C1_Quorum: `agreeing` and the premises of `certified_is_honest` | `shamir::{decode_interleaved, interpolate_poly, eval_poly}` | **differs** in kind (D4); bound by `c1_quorum` for rows of at most 3 columns | 89dae4d | `release::certify`'s filtering of signatures, repeated signers and instances |
| C1_Pool: `pstep`, `wcert` | `validator::{make_pre, make_rel, prep_finish}` | **not bound**: needs an instance of locale `bft`, and the functions are crate-private | | the pool state machine |
| C1_Hybrid, C1_Shamir_Sim, C1_Instances | — | not classified (not read) | | |

## Differences

Each was sent to the owning lane with its input.

- **D1, certificates (pqtr-tske, pqtr-mpc): gone with the code.** `Cert::verify` and
  `CommitCertificate::verify` refused a certificate that held 2f + 1 valid votes and one that did
  not belong, where the model's `Decide` decides. Both are deleted; pqtr-bft's
  `Subject::quorum` passes over the votes that do not belong (`bft_cert`), and its one
  difference left is pinned there: a list of more than four entries per seat is refused unread.
- **D2 and D3, function release: closed.** The theory's search was a bisection over one digit;
  the code opens 2^fan − 1 signs a step and one value per order before each further digit.
  `Function_Release_Clearing.clearing_view` is now about the clearing as coded, and
  `openings_are_the_models` binds every opening, on the input that pinned the difference too.
- **D4, C1 agreement.** `C1_Quorum.agreeing` counts rows on which the polynomial equals the
  share exactly; `shamir::agreeing_rows` counts rows that agree on three random combinations
  of the columns. With more than three columns a row in the kernel of the combinations counts
  as agreeing: with the seed bound to the digests, a term of about m·q⁻³ per attempt that
  `certified_is_honest` does not carry. No input of this crate's own: the one built by
  pqtr-c1's `c1v2_decoder_combinations_need_a_bound_seed`. No `differs_*` test yet.

Places where the code refuses and the model function has a value, outside the theorems'
hypotheses (pinned by tests, sent as information): `sharing::reconstruct` on a zero or
repeated coordinate past the first t points; `Compiled::new` on nesting over 32 gates or a
member outside its roster; `gs::gs_params` at agreement 0 (not pinned).

One difference found on the way is closed. Availability's decoder (`vec_decode`) has a value
on every board with f + 2e < m, and `release_attributed` also needs 2f + 1 votes and 2f + 1 of
them on the decoding. `Release_Decoder.thy` now models the function as coded
(`release_unpacked`, with `below_quorum_the_decoders_differ`), and `release_rule` binds it.

## Summary

66 rows. Last run of every test: 22 December 2026, pqtr `89dae4d` (76 tests in 19 files,
all passing, with `PQTR_CONFORMANCE_REQUIRE=1`), against the theory tree as it was on disk
at that time (digests in `generated/MANIFEST.theories` of that build).
† The tree then held uncommitted edits by the crate's owners (pqtr-tske: `dkg.rs`, `field.rs`,
`ring.rs`, `shamir.rs`, `validator.rs`; function-release-rs: `clear.rs`, `lib.rs`, `prep.rs`,
`trial.rs`), and the tests ran on the tree.

‡ Run on 22 December 2026 with three function-release tests passing, on a tree with uncommitted
edits to that crate's `prep.rs`, `net.rs` and tests; the runner was built from the frel export alone.

| Status | Rows |
|---|---|
| bound | 39 |
| differs | 2 (D1 and D4) |
| not bound (both sides are functions) | 12 |
| not executable | 8 |
| assumption (checked on executions where it says so) | 3 |
| superseded | 1 |
| not classified | 1 |

What is not bound, in the order of what it carries: the dispute and blame judgment
(Dispute, Abort_Blame against `resolve_dispute`); construction A's opening (`open_ct`,
`admit`, `decrypt`); the route M pad and batch rule (Linear_Release against `linear.rs`); the
C1 pool state machine; the evidence and Merkle definitions; TSKE's evidence judgment; the
round pad; the packed paths of pqtr-mpc; the protocol steps of mpc_adaptive and mpc_active,
which are not yet classified definition by definition. The transform conventions of
`ring.rs` and `KeyValid` have no model definition to bind to.
