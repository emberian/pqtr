# Integration pass over the whole tree, 22 December 2026

For two days the crates in this repository were changed in parallel, each by its own line of work
and each checked alone. This pass built, linted and tested every crate together at one commit,
measured each against one standard, fixed what had no owner, and sent the rest to the owners.

Tags: [RAN] a command run in this pass, with the place its output is described; [READ] read in
the source or document named; [INFERRED] reasoning, checked by nobody. "The build box" is an
x86-64 Linux machine with AVX2 (rustc 1.100.0-nightly of 2026-08-31); "the laptop" is an Apple
aarch64 machine (rustc 1.98.0-nightly of 2026-06-21). The tree has no `rust-toolchain.toml`, so
these two toolchains are what the crates are in fact built with, and their lints differ (§7).

## 1. Whole-tree result

`scripts/check-all.sh` (new) does all of this for every Cargo workspace in the tree, one cargo
process at a time: `cargo check --all-targets`, `cargo clippy --all-targets`, `cargo fmt --check`,
the browser demo for `wasm32-unknown-unknown`, and each package's fast tests. The heavy tests it
skips are named in the script: in pqtr-c1 the tests matching `n100`, `worst_case_dealers` and
`hint_bound_tail`; in pqtr-mpc `n_2000`; everywhere the tests marked `#[ignore]` (measurements,
real sizes, exhaustive enumerations). Mutation runners are not run.

Two runs were made on exported copies of a commit, so that no uncommitted edit of anyone is in
them [RAN, build box, `scripts/check-all.sh check clippy fmt wasm test` in a tree made by
`git archive`].

### At `cedb0c4`, before the fixes of this pass

| Crate | check | clippy | rustfmt | fast tests |
|---|---|---|---|---|
| pqtr-arith | clean | 13 warnings | 61 files differ (workspace) | 15 pass |
| pqtr-bench | clean | 7 warnings | 61 files differ (workspace) | 14 pass |
| pqtr-c1 | clean | 60 warnings | 61 files differ (workspace) | 44 pass, 2 ignored, 3 skipped by name |
| pqtr-core | clean | 8 warnings | 61 files differ (workspace) | 17 pass |
| pqtr-mpc | clean | 81 warnings | 61 files differ (workspace) | 100 pass, 1 skipped by name |
| pqtr-tske | clean | 26 warnings | 61 files differ (workspace) | 66 pass, 8 ignored |
| pqtr-conformance | clean | 2 warnings | 61 files differ (workspace) | 3 pass |
| pqtr-sched | clean | 4 warnings | 61 files differ (workspace) | 92 pass |
| clearing-price-demo (`demo/clearing-price/wasm`) | clean | clean | 1 files differ | 0 pass |
| pqtlp-solver (`research/algebraic-timelock/isogeny/solver-rs`) | clean | clean | clean | 2 pass |
| atl-lattice-microbench (`research/algebraic-timelock/lattice/microbench`) | clean | clean | clean | 0 pass |
| bitslot-keygen (`research/bitslot-keygen`) | clean | 15 warnings | clean | 20 pass, 1 ignored |
| c1-nonce-matrix (`research/c1-nonce-matrix`) | clean | 6 warnings | 3 files differ | 4 pass |
| ef-mempool-a (`research/ef-mempool-a`) | clean | 4 warnings | 4 files differ | 34 pass |
| function-release (`research/function-release-rs`) | clean | 9 warnings | 10 files differ | 48 pass |
| pq-shuffle (`research/pq-shuffle-rs`) | clean | 19 warnings | 10 files differ | 30 pass |
| slotkeys (`research/sampled-dealing`) | clean | 5 warnings | 15 files differ | 16 pass |
| sparse (`research/sampled-dealing`) | clean | 8 warnings | 15 files differ | 22 pass, 3 ignored |
| silent-ole-keygen (`research/silent-ole-keygen`) | clean | 14 warnings | 12 files differ | 26 pass, 2 ignored |
| srpw (`research/srpw`) | clean | clean | 7 files differ | 22 pass, 1 ignored |

demo/clearing-price/wasm: wasm32 check rc 0.

research/silent-ole-keygen: clippy stopped at a compile error (rc 101).

### At `a63548f`, after them

| Crate | check | clippy | rustfmt | fast tests |
|---|---|---|---|---|
| pqtr-arith | clean | 10 warnings | 67 files differ (workspace) | 27 pass |
| pqtr-bench | clean | 4 warnings | 67 files differ (workspace) | 14 pass |
| pqtr-c1 | clean | 60 warnings | 67 files differ (workspace) | 44 pass, 2 ignored, 3 skipped by name |
| pqtr-core | clean | clean | 67 files differ (workspace) | 17 pass |
| pqtr-mpc | clean | 82 warnings | 67 files differ (workspace) | 103 pass, 1 skipped by name |
| pqtr-tske | clean | 28 warnings | 67 files differ (workspace) | 67 pass, 8 ignored |
| pqtr-conformance | clean | 10 warnings | 67 files differ (workspace) | 48 pass |
| pqtr-sched | clean | 4 warnings | 67 files differ (workspace) | 96 pass |
| clearing-price-demo (`demo/clearing-price/wasm`) | not reached (a dependency failed) | not reached (a dependency failed) | 1 files differ | did not build |
| pqtlp-solver (`research/algebraic-timelock/isogeny/solver-rs`) | clean | clean | clean | 2 pass |
| atl-lattice-microbench (`research/algebraic-timelock/lattice/microbench`) | clean | clean | clean | 0 pass |
| bitslot-keygen (`research/bitslot-keygen`) | clean | 10 warnings | clean | 26 pass, 2 ignored |
| c1-nonce-matrix (`research/c1-nonce-matrix`) | clean | 6 warnings | clean | 4 pass |
| ef-mempool-a (`research/ef-mempool-a`) | clean | clean | clean | 37 pass |
| function-release (`research/function-release-rs`) | 2 warnings | 20 warnings | 12 files differ | 54 pass |
| pq-shuffle (`research/pq-shuffle-rs`) | clean | 19 warnings | 10 files differ | 30 pass |
| slotkeys (`research/sampled-dealing`) | clean | 5 warnings | clean | 17 pass |
| sparse (`research/sampled-dealing`) | clean | 5 warnings | clean | 24 pass, 3 ignored |
| silent-ole-keygen (`research/silent-ole-keygen`) | clean | 8 warnings | clean | 36 pass, 2 ignored |
| srpw (`research/srpw`) | clean | clean | 7 files differ | 22 pass, 1 ignored |

demo/clearing-price/wasm: check stopped at a compile error (rc 101).

demo/clearing-price/wasm: clippy stopped at a compile error (rc 101).

demo/clearing-price/wasm: wasm stopped at a compile error (rc 101).

demo/clearing-price/wasm: wasm32 check rc 101.

What the tables say, in words:

- **Everything compiled and every fast test passed at the first commit.** The failures seen on
  the laptop earlier the same hour were in uncommitted work (§4).
- **At the second commit one crate does not compile: the browser demo.** A variant added to an
  enum of function-release-rs between the two commits (`Failure::Check`) is not covered by a
  match at `demo/clearing-price/wasm/src/lib.rs:198`; `cargo check`, clippy and the wasm32 check
  of the demo stop there. Both crates have the same owner, who has the error. function-release-rs
  also gained two dead-code warnings under `cargo check`. Every other crate compiles, and every
  fast test of every crate that builds passes.
- **Clippy.** The counts are what cargo prints per target, so a warning in library code is
  counted once for the library and once for its test build. Clean at the second commit:
  pqtr-core (its owner fixed the warnings that arrived with `auth.rs`), ef-mempool-a, srpw and
  the two time-lock crates. The crates this pass holds that still warn (pqtr-arith,
  silent-ole-keygen, sampled-dealing, c1-nonce-matrix) do so on index loops and on a lint that
  only the newer toolchain has (§7).
- **rustfmt.** Clean in every crate this pass holds. The root workspace differs in the files of
  the owned crates (pqtr-mpc, pqtr-c1, pqtr-tske, pqtr-sched, pqtr-bench, pqtr-conformance and
  one file of pqtr-core), and the owned standalone crates differ; see §7 for why this pass did
  not format them.
- Tests that changed in number between the two tables are tests added between the commits, by
  this pass (pqtr-arith, ef-mempool-a, silent-ole-keygen, sampled-dealing) or by the owners.

Runs on the laptop against the working tree, uncommitted edits of other work included, were made
first (03:26 to 03:48 EST) and are how the owners got their first results [RAN]. They found
what the one-commit runs could not: a consumer broken by a change that was not yet committed
(§4, pqtr-c1), and a crate that did not compile for some minutes while its owner was editing it.
A working tree shared by many hands is green only at commits.

## 2. The standard, crate by crate

The standard: builds with no warnings; fast tests pass; a README at the crate root that says
what the crate is, what it backs, what is real and what is assumed, and how to run its tests and
its mutation list; no `unsafe` outside pqtr-arith's simd module; no panic on another party's
input; no secret-dependent branching visible in paths meant to be constant-time; consistent
domain-separation tags. Build and test state is in §1. "Input" and "timing" refer to
`docs/reports/input-audit-2026-12-22.md`, a read of every crate (not a run); B rows are panics,
unbounded loops and resource exhaustion reachable from another party, C rows are timing and
wiping suspects.

| Crate | README | `unsafe` | Another party's input | Timing and wiping suspects | With |
|---|---|---|---|---|---|
| pqtr-core | written here | two blocks in `shake_lanes.rs` (x86-64), not removable without losing the vector path: decision in §7 | no panic found | none listed beyond its dependencies | this pass; `auth.rs` is another line of work's |
| pqtr-arith | written here | all in `src/simd`, as the standard allows | fixed here: no safe call reaches outside a slice (§3) | accumulator now wiped on drop | this pass |
| pqtr-sched | has one | none | no panic found; four resource rows (B1 to B4) | C1: `puncture_prefix` leaves punctured nodes in the freed buffer, against the forward-secrecy claim; C2 to C14 | its owner |
| pqtr-mpc | **none** | none | no remote panic found; B1 unbounded inbox, B2 repeated root verification, B3 complaint lists | C5 to C7 unwiped shares; C1, C3, C9 | its owner |
| pqtr-tske | **none** | none | B1 double-vote framing through `Layer::encode`; B2 to B8 resource rows; `ETA_Y` not a multiple of 4 | C7 to C13 wiping; C1 to C6 | its owner |
| pqtr-c1 | **none** | none | B1 `make_rel` expects a finished DKG; B2 unbounded rounds; B3 a sender-chosen dealing shape; B4, B5 | C1 to C13 | its owners |
| pqtr-bench | written here | none of its own | not applicable | not applicable | this pass; three files carry pqtr-c1's work |
| pqtr-conformance | **none** | none | not applicable (test harness) | not applicable | its owner (new during this pass) |
| function-release-rs | **none** | none; no `forbid` attribute | B1 to B3: lengths and slot of a corrupt party's leaves are unchecked (reachable once leaves are not engine-built) | authenticator compared with `!=`; field arithmetic branches | its owner |
| clearing-price demo (wasm) | has one (parent directory) | one `extern` import rewritten by wasm-bindgen | local caller only (JavaScript on the page); B1 to B4 | out of scope by its own README | its owner |
| pq-shuffle-rs | **none** | SIMD kernels in `src/field.rs` and a libc call in `src/main.rs`; no `forbid` attribute | B1 a 2^32-step loop; B2 and B3: by reading, `judge` can be made to convict an honest validator | `gao` uses log tables on shares, against the crate's own claim | its owner |
| srpw | **none** | none; no `forbid` attribute | no remote panic found; two local overflows | out of scope by its report | its owner |
| ef-mempool-a | written here | none | fixed here (§3) | listed (GF(2^16) tables indexed by secrets: §5) | this pass |
| bitslot-keygen | written here | none | B1 fixed, B2 fixed without a test (§3) | listed | another line of work took it over during this pass |
| silent-ole-keygen | written here | none | fixed here (§3); B3 to B5 remain, local caller only | listed; no constant-time intent stated | this pass (its builder finished during it) |
| sampled-dealing (slotkeys, sparse) | written here | none | fixed here (§3); one decision left (§7) | listed | this pass |
| c1-nonce-matrix | written here | none | B1 **not fixed**: shares reach the decoder without a shape or range check | none in its own code | this pass, waiting on pqtr-c1 (§4) |
| algebraic-timelock (solver-rs, microbench) | written here | only the vendored field code, now behind an explicit `allow` | no network input | not applicable | this pass |

Domain-separation tags are in `docs/DOMAINS.md`, generated by `scripts/domain-tags.py`, with
seven findings. The two that cross crates: one tag (`pqtr/mpc/v2/z`) is written in three
prototypes and in none of the crate it names, and pqtr-sched's private tag `pqtr/v2/sched` is
repeated as a literal in function-release-rs.

## 3. What this pass fixed

Each item is a commit of its own on `dev`.

- **pqtr-arith: memory safety of the vector kernels.** The safe wrappers around the AVX2 and NEON
  kernels checked the CPU feature and table lengths and took a power-of-two length on trust,
  while the transform types' shape fields were public. The fields are private behind accessors
  and each wrapper checks, beside its `unsafe` call, everything its kernel uses to bound a
  pointer. Found on the way and fixed: the AVX2 small layer of `Ntt32` read two table entries
  past the end for any transform that stops at blocks of four (for example
  `Ntt32::new(3329, 64, 4, root)`), with no tampering [RAN: reproduced with a bound assertion on
  the old code, build box]. `Accumulator` wipes its sums on drop. Tests: 18 unit, 4 doc and 5
  `compile_fail` tests pass in debug and release on the build box and on the laptop, so the
  bound assertions of both kernel sets have run [RAN]. No Miri or sanitizer was used.
- **silent-ole-keygen: a corrupt committee member could panic every honest process, in release
  builds.** Field elements arrived as raw integers and nothing checked that they were reduced; a
  value of 3329 or more in a product share passed the aggregate check and then indexed a
  3329-entry table. A test now does exactly that; before the fix it panicked with `index out of
  bounds: the len is 3329 but the index is 4020` [RAN, build box]. Every message kind is now
  checked where it is accepted and its sender blamed; an output or release share in a second
  encoding is rejected; `Session::release` returns `None` for a session that stored nothing. Ten
  tests, all ten failing before and passing after [RAN]. The crate's mutation list was rerun
  after the change and after formatting: 40 of 40 detected [RAN, build box].
- **ef-mempool-a.** `Chain::add` returns an error for a block with an unknown parent or a slot not
  after its parent's (it panicked). A member's `finalize` walks only to the last slot the member
  committed, whatever slot number the finalized block carries (it looped over the block's slot
  number, and each step grew the master's node list). A member keeps two headers of a slot and
  no more. Its private Merkle tree is replaced by pqtr-core's (§5). 37 tests pass; all 54
  mutation entries still match their text [RAN for the tests; the mutation run itself was not
  repeated].
- **sampled-dealing.** slotkeys refuses a post with no keys before hashing anything for it;
  sparse returns `None` or an error where it asserted on a body outside its root and on too few
  check values. Three tests [RAN].
- **bitslot-keygen.** A coin dated `u64::MAX` no longer overflows the chain height (test); a
  sender with too few slices no longer indexes out of range (no test: §4).
- **algebraic-timelock.** `unsafe` is confined to the vendored field code by `deny` at the root
  and an `allow` on that module; the CPU clock is read through a safe call.
- **Formatting and lints** of the crates this pass holds: ef-mempool-a, silent-ole-keygen,
  sampled-dealing, c1-nonce-matrix, algebraic-timelock are `rustfmt`-clean; pqtr-arith and
  bitslot-keygen were already. Lints that were simplifications are fixed; index loops over
  several parallel arrays are left (§7).
- **Documents.** Twelve READMEs; `docs/DOMAINS.md`; `docs/perf/GF16.md`; the top-level
  README's crate table; staleness notes in `docs/BENCH.md` (all four measured tables are stale
  against the current sources) and `docs/MPC_BENCH.md` (stands, except the n = 2000 row);
  `docs/reports/input-audit-2026-12-22.md`.
- **Repository.** `scripts/check-all.sh`; `.gitignore` for every workspace's target, per-lane
  targets, Python caches and LaTeX auxiliary files; finished documents that tracked files cited
  but that were untracked (`papers/critiques/`, `docs/carbon-mining.md` and its checks,
  `docs/hss-pcf-research-note.md` and its scripts, the report and scripts of
  `research/ef-lateral-carbon`), with their local paths replaced by descriptions. After those
  commits no tracked file names a local path.

## 4. What is with which owner

Sent to each owner with file and line; the full text is in the input audit.

- **pqtr-c1.** (1) An uncommitted change that removes `salt_commit` from `dealing::deal` breaks
  `research/c1-nonce-matrix` (`src/lib.rs:317`, one argument too many) and moves the twelve
  pinned dealing digests of `crates/pqtr-bench/tests/equivalence.rs`; both sides agree at every
  commit so far, and the owner was asked to land the consumer line and the pins in the same
  commit. (2) With the same uncommitted change in the tree,
  `tests::dkg::c1v2_v3s_64_rows_is_grindable` failed on the laptop [RAN, twice]; at the commits
  of §1 it passes. (3) Audit B1 to B5. One owner has answered: B1 and B2 confirmed by its own reading, a third path of B3 found
  and a fix planned.
- **pqtr-tske.** B1 (double-vote framing) and `ETA_Y` were sent earlier by the coordinator; this
  pass sent B2 to B8 and the wiping list.
- **pqtr-mpc.** B1 to B3, C5 to C7.
- **pqtr-sched.** C1 first (`puncture_prefix`), then B1 to B4; also the request to export the
  `pqtr/v2/sched` tag, and the GF(2^16) kernel (§5).
- **function-release-rs and the demo.** B1 to B10 and the demo's B1 to B4.
- **pq-shuffle-rs.** A test that failed on the laptop with the owner's uncommitted edits in the
  tree (`online::tests::output_is_the_coin_permutation_whatever_t_validators_do`; it passes at
  the commits of §1), B1 to B4, the `unsafe` sites, the timing rows. B2 and
  B3 are claims that `judge` convicts an honest validator; they come from reading and need a
  test from the owner either way.
- **srpw.** Two local overflows and two notes on what `combine` reports.
- **pqtr-core's `auth` module and bitslot-keygen** (the line of work that is moving
  bitslot-keygen onto round transcripts): the four uncommitted edits of this pass in
  bitslot-keygen's working files, and the three lines of the test that pins the slice fix.

Two of the owners (pq-shuffle-rs, srpw) have never posted on the message bus, so their notes
went out as broadcasts that begin with their names. Whether they were read is not known.

## 5. One implementation of each thing

Removed here:

- ef-mempool-a's own binary hash tree, in favour of `pqtr_core::merkle` (same path length, so the
  measured sizes stand; roots differ).
- silent-ole-keygen's own SHA3-256 helper, in favour of `pqtr_core::sha3_256`.
- The stray copy `research/silent-ole-keygen/baseline-round2.*` was a temporary directory of that
  crate's mutation runner; its builder was still running when this pass began and removed it
  itself before finishing. Nothing was deleted by this pass.

Remaining, with who must act:

| What is duplicated | Where | Shared home | With |
|---|---|---|---|
| GF(2^16) with reduction `0x100b`, and Shamir over it | `crates/pqtr-sched/src/sharing.rs` (constant-time), `research/ef-mempool-a/src/private.rs` and `research/srpw/src/field.rs` (tables indexed by secrets) | a kernel in pqtr-arith, specified in `docs/perf/GF16.md`, not built: pqtr-sched was being changed throughout this pass | pqtr-sched's owner, then this pass's successor |
| The earlier `derive_z` (z as a hash of the key) | bitslot-keygen `src/key.rs`, slotkeys `src/slot.rs`, silent-ole-keygen `src/mlkem.rs` | `pqtr_mpc::release::z_from_shared` needs 34 shared field elements per key, which none of the three generates | each crate now says at its top that it describes the earlier scheme; moving them changes their dealings and every size in their reports |
| A board of signed Merkle roots per round, with openings | `crates/pqtr-mpc/src/protocol.rs`, `research/function-release-rs/src/net.rs`, `research/pq-shuffle-rs/src/net.rs`, `research/bitslot-keygen/src/wire.rs` | `pqtr_core::auth` (round transcripts), new during this pass; bitslot-keygen is being moved onto it | the `auth` line of work and each owner |
| NTT over a small prime, and Shamir evaluation by Horner | `crates/pqtr-mpc/src/{ring,sharing}.rs`, `crates/pqtr-tske/src/{ring,shamir,field}.rs`, `research/srpw/src/ring.rs` | `pqtr_arith::{Ntt32, Fft32, Zq32}`; `docs/perf/ROUND2.md` gives the call for each | owners of pqtr-mpc and pqtr-tske; today only pqtr-c1 uses the kernels |
| Reed-Solomon decoding with errors | pqtr-mpc (`gs.rs`, `sharing.rs`), pqtr-c1 (`shamir.rs`), pqtr-sched (`linear.rs`), function-release-rs (`field.rs`), sparse (`code.rs`), pq-shuffle-rs (`code.rs`) | none exists; six fields and four algorithms | a design question, not a cleanup: listed for ember |
| Sampling GF(3329) from SHAKE, and 12-bit packing | pqtr-mpc (`Tape::field`, `ring::encode`), slotkeys (`fq.rs`), sparse (`field.rs`), silent-ole-keygen (`rng.rs`) | pqtr-mpc's are public; the streams are framed differently, so a swap changes bytes | listed |
| Nibble-table multiply for GF(2^8) and GF(2^10), with `unsafe` | `research/pq-shuffle-rs/src/field.rs` | `pqtr-arith::simd`, beside the GF(2^16) kernel | pq-shuffle-rs's owner |
| ML-DSA wrapper with a fixed context | `crates/pqtr-tske/src/sig.rs` | it is a 33-line wrapper over `pqtr_core::sig`; not a copy | nobody |

## 6. Hygiene

- **Untracked and left alone** (work in progress of other lines): `docs/c1/v2-2f/`,
  `docs/c1/v2/batched-dealing.md` and other new files under `docs/c1/`, `papers/shuffle/` (a
  bibliography and a style file, no text yet), `docs/authentication-layer-checks/`.
- **Ignored now:** `papers/critiques/glm.log` and `glm.pid` (the run's log and a stale PID file;
  the process is gone), all `__pycache__` directories, every `target/`.
- **Stale generated documents:** marked, not re-measured (§3). `docs/perf/PROFILE.md` and
  `docs/perf/ROUND2.md` still mention `pqtr-bench/src/fast_v3s.rs`, which no longer exists, and
  PROFILE.md's summary still says nothing in pqtr-c1 calls the kernels [READ by the README
  pass]; ROUND2.md carries another line of work's uncommitted edits and was not touched.
- **A paper says something the code no longer does:** `papers/threshold-mlkem/main.tex` line 218
  writes z as SHAKE256(tag, ek, s-hat) [READ by the README pass]. Papers were not edited.
- **Names in tracked text:** `research/sampled-dealing/REPORT.md` §1.11 and
  `docs/perf/ROUND2.md` name a person; `research/algebraic-timelock/isogeny/NOTES.md` and some
  saved outputs name machine models. Not changed.

## 7. Decisions for ember

1. **The two `unsafe` blocks in pqtr-core's `shake_lanes.rs`.** They call safe functions that
   carry `#[target_feature(enable = "avx2")]` after a run-time check; no pointer, no length.
   libcrux-sha3's four-way Keccak is vector code only when inlined into a function compiled for
   AVX2, and entering such a function from ordinary code is `unsafe` in Rust. Measured on the
   build box, per block of one lane: scalar 646 ns; four-way inside an AVX2 function (today)
   165 ns; four-way called from ordinary code, no `unsafe`, 3,748 ns [RAN, scratch crate].
   Options: (a) write this exception into the standard; (b) move the module into pqtr-arith's
   simd module, which gives pqtr-arith a dependency on libcrux-sha3 and pqtr-core one on
   pqtr-arith; (c) compile the path only in builds made with AVX2 switched on; (d) drop the
   x86-64 vector path, 3.9 times slower per lane. Recommendation: (a). Left as it was.
2. **`rustfmt` and the mutation lists.** With the default configuration every owned crate fails
   `cargo fmt --check` (pqtr-mpc alone in 16 files: its lines are longer than the default
   width). Formatting moves text that the mutation lists match exactly: in silent-ole-keygen it
   made 4 of 40 entries stale, which this pass rewrote and reran. So formatting an owned crate
   is its owner's commit, with its mutation list checked in the same commit. Choose: the default
   width, or a `rustfmt.toml` with the width the crates were written to.
3. **One toolchain.** The two machines lint differently (the newer clippy reports about twice
   as many warnings in pqtr-mpc, and lints the older does not have). A `rust-toolchain.toml`
   would make "no warnings" mean one thing.
4. **Index loops.** Most remaining clippy warnings in the arithmetic crates are
   `needless_range_loop` on loops that index several arrays by one variable. Rewriting them as
   iterator chains is churn with a risk of error; allowing that one lint for the workspace is
   the honest alternative. Not done: it edits every owner's manifest.
5. **slotkeys: a complaint that does not verify names the holder it claims to come from**, and a
   complaint carries no signature, so anyone can have any holder recorded. A test asserts this
   behaviour (`slotkeys/tests/protocol.rs`). Left as it is.
6. **The build box is short of disk.** It had 57 GB free of 455 GB at 04:02 EST and 41 GB at
   05:05 [RAN `df`]. This pass's own trees and build outputs there (five, 10.7 GB together) were
   removed when it ended, which left 52 GB free; the other 5 GB of that hour's loss belongs to
   other work. Nothing else was removed.

## 8. A mistake of this pass

At 04:17:31 EST `cargo fmt --all` was run by hand on `research/sampled-dealing`. `--all` follows
path dependencies, so rustfmt rewrote 66 Rust files of the root workspace in the shared working
tree, files that other lines of work were editing. No token changed, only layout. Every file was
back to its exact earlier bytes by 04:23: 44 restored to the committed version; 21 restored from
a copy of the working tree that another line of work had synced to the build box 47 seconds
before the format, each accepted only because rustfmt of that copy equalled the file on disk
byte for byte, and each compared with the copy afterwards; one file that its owner had edited in
between was rebuilt as the earlier text plus that two-line edit and checked the same way. New
test files of pqtr-conformance were committed by their owner in formatted form before the
restore; they were new, so nothing was lost. Every lane was told, with the window in which a
synced build or a mutation run could have seen formatted sources. `scripts/check-all.sh` names
the workspace's own packages to rustfmt for exactly this reason; the mistake was doing by hand
what the script avoids.

## 9. Not done, not checked

- pqtr-sched's GF(2^16) kernel is specified, not built (§5).
- c1-nonce-matrix's missing shape and range check on shares (audit B1) is not fixed: the crate
  could not be built in the working tree while pqtr-c1's change was in flight.
- No benchmark was run. No table of `docs/BENCH.md` was re-measured.
- The mutation lists of the owned crates were not run. Of the lists this pass touched,
  silent-ole-keygen's was rerun; ef-mempool-a's was checked only for stale entries.
- The input audit is a read. Its findings in owned crates were not reproduced by this pass,
  except where an owner answered.
- The heavy tests named in §1 were not run.
- Constant-time claims were not tested by any tool; the audit lists suspects.
