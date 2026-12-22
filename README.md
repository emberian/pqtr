# pqtr

Post-quantum threshold release: secrets sealed to a future decision of a BFT chain
(a slot and its outcome) and opened when that outcome is final. Validators release
their shares only after they have decided, or bound to the protocol's own decision
unit on a locked vote; a share carried on a precommit for a key named only by
(height, outcome) can be collected for an outcome that loses.

## How to work in this repository

Several lines of work edit the tree at once, so what one leaves behind is what the next builds on.

- **Commit small and green, by named paths** (`git commit -- <paths>`). Never stage everything, and
  never stash or restore a file that somebody else may be editing.
- **The Mac takes no lane builds.** Every `cargo check`, `clippy`, `test`, benchmark, mutation run and
  `scripts/check-all.sh` goes to the shared Linux build box through the remote runner, on a clean
  export of a commit (`git archive`), one at a time per line of work. If the box is busy, wait; do not
  fall back to the Mac. Isabelle's launcher on the Mac refuses `build`. Editing, `rustfmt` and the two
  Python checks below are fine there.
- **Before a commit that changes a public type or function, run `scripts/check-all.sh check wasm`**,
  and `test` for the crates that use it. The crates under `research/` and `demo/` are workspaces of
  their own: `cargo check --workspace` at the root does not see that they broke.
- **Before a crate is called finished**: `scripts/check-all.sh --only . clippy fmt` (or its own
  directory in place of `.`) without warnings, and `scripts/check-all.sh lints mutations`. The
  toolchain is pinned in `rust-toolchain.toml`, so a warning is the same everywhere.
- **Test the narrowest thing that could refute the change.** The heavy tests are named in
  `heavy_skips` of `scripts/check-all.sh`; mark a measurement `#[ignore]`.
- **A check that no test misses is not known to be tested.** Each crate has a mutation list that
  removes one mechanism at a time. A list matches source text exactly, so after an edit or a format
  run `python3 scripts/mutation-sites.py` (`--repair` for what moved by layout alone) and commit the
  list with the source.
- **One implementation of each thing.** Field arithmetic, transforms, GF(2^16) sharing and
  Reed-Solomon error location are in `pqtr-arith`; hashing, Merkle trees, sealing, signatures and
  signed round transcripts in `pqtr-core`. A replacement is compared with the old code, byte for
  byte, before the old code is deleted in the same commit.
- **Proofs and papers describe the code as built.** Where the two differ, change the code or the
  proof, not the wording of the claim.
- No machine names, local paths or names of people in tracked files.

### The standard for a crate

Builds without warnings; fast tests pass; formatted with the default `rustfmt`; the lint table of the
root `Cargo.toml` (`scripts/lint-table.py` compares the copies); a README that says what the crate is,
what it backs, what is real and what is assumed, and how to run its tests and its mutation list; no
panic on another party's input; no secret-dependent branch or memory index where the crate claims
constant time, and a sentence where it does not; every hash and signature under a tag listed in
`docs/DOMAINS.md`.

**`unsafe`** is allowed in two library modules, `pqtr-arith`'s `simd` and the batched Keccak of
`pqtr-core` (`shake_lanes`), where each kernel runs behind a run-time check of the CPU feature, and in
no other library code. The lint table denies it, and `scripts/lint-table.py` lists the few programs
outside any library that call the operating system or implement a test's allocator.

## Crates

The workspace is `crates/*`. Each crate under `research/` and `demo/` is a workspace of its own
that nothing in `crates/` depends on. "Paper" is the draft under `papers/` that describes the
code; a crate's own README says what in it is real and what is assumed.

| Crate | What | Paper | Status |
|---|---|---|---|
| `crates/pqtr-core` | Shared hashing, Merkle trees and multiproofs, body encryption, ML-DSA-65 signatures, batched SHAKE256, round transcripts | used by all | library |
| `crates/pqtr-arith` | Modular and binary-field arithmetic, transforms, ternary projections and Reed-Solomon error location, with AVX2 and NEON kernels chosen at run time | `docs/perf/` | library; `docs/perf/ROUND2.md` says who uses what and what is left |
| `crates/pqtr-sched` | Construction A: per-operator committed per-slot ML-KEM keys, sender-chosen access structures, ticketed lanes, recipient release, branch sealing, linear (sum-only) release | `papers/silent-release` | library; `docs/reports/pqtr-a*.md`, `pqtr-tickets*.md` |
| `crates/pqtr-mpc` | Dealer-free exact threshold ML-KEM-768 key generation with replay-based identifiable abort, and release | `papers/threshold-mlkem`, `papers/consensus-release` | library; `docs/reports/pqtr-mpc-*.md` |
| `crates/pqtr-tske` | Per-slot Module-LWE keys from a linear DKG, decryptable by 2f+1. Fewer colluders learn nothing only while at least 2f+1 validators deal; its parameters let every validator deal up to 2,016 | `papers/tske` | library; `docs/reports/pqtr-tske.md`, `pqtr-roundkey.md` |
| `crates/pqtr-c1` | Threshold identity-based release for arbitrary identities (C1 v2) | `papers/lattice-tibe` | library; `docs/reports/pqtr-c1-v2.md`, `docs/c1/v2/` |
| `crates/pqtr-bft` | One consensus harness for every protocol here: Tendermint's Algorithm 1 rule by rule, signed votes that carry a round's transcript root, evidence, schedules read from text | `papers/consensus-release` | library, no network of its own |
| `crates/pqtr-net` | The same committee as separate processes over TCP, on one or several hosts | none | testbed |
| `crates/pqtr-bench` | Criterion benchmarks, the profiling driver, and the byte-for-byte comparisons of the shared kernels with the code they replace | none | measurement; `docs/perf/` |
| `crates/pqtr-conformance` | Runs the Rust code against code exported from the Isabelle models, input for input | none | test harness |
| `research/function-release-rs` | A clearing price computed by a committee that opens only the price and each owner's fill | `papers/clearing-price` | prototype, one process |
| `demo/clearing-price` | The same in a browser tab (wasm) | `papers/clearing-price` | demonstration; one tab plays every party |
| `research/pq-shuffle-rs` | The coin-matching mix: a committee permutes sealed inputs by a permutation none of them chooses, with preprocessing that blames and evidence against a validator that lies | none yet (`research/pq-shuffle/PROOF.md`) | prototype, one process |
| `research/srpw` | Construction S with ramp-packed sliced wraps: release to a committee of registered keys, with a proof that every registered key is well formed | `papers/silent-release` | prototype |
| `research/ef-mempool-a` | An encrypted mempool in the shape of the ethresear.ch sketch, on committed ML-KEM schedules | `papers/silent-release` | prototype, toy chain |
| `research/bitslot-keygen` | ML-KEM key generation from dealt bits, private against 2f | `papers/threshold-mlkem` | prototype; describes the earlier `z` |
| `research/silent-ole-keygen` | ML-KEM key generation from silent pairwise OLE correlations | `papers/threshold-mlkem` | prototype; describes the earlier `z` |
| `research/sampled-dealing` | Slot keys dealt by a sampled maker (`slotkeys`) and sparse dealing with a hash lottery (`sparse`) | none | prototype; `slotkeys` describes the earlier `z` |
| `research/c1-nonce-matrix` | C1'': one post-decision message for any identity | `papers/lattice-tibe` (variants) | prototype of the release path |
| `research/algebraic-timelock` | A port of an isogeny time-lock solver and a lattice microbenchmark | none | measurement |

"The earlier `z`": the crate derives ML-KEM's implicit-rejection value by hashing the key, as
`pqtr-mpc` did before it took `z` from shared randomness; each such crate says so at its top.
The other directories under `research/` are notes and scripts without a crate; each has a
`REPORT.md`.

`scripts/check-all.sh` builds, lints and runs the fast tests of every crate above, one at a time; its
header describes the stages.
`docs/reports/integration-2026-12-22.md` records what that found at one commit and where each
crate stands against the tree's standard; `docs/reports/input-audit-2026-12-22.md` is a read of
every crate's handling of another party's input; `docs/DOMAINS.md` lists every
domain-separation tag.

Reports for each piece, including the attacks found on earlier versions, are in
`docs/reports/`. This is research code: nothing here is audited, and several
earlier versions were found broken (see the reports).

Licensed under the GNU General Public License, version 3 or later.
