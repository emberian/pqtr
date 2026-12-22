# pqtr

Post-quantum threshold release: secrets sealed to a future decision of a BFT chain
(a slot and its outcome) and opened when that outcome is final. Validators release
their shares only after they have decided, or bound to the protocol's own decision
unit on a locked vote; a share carried on a precommit for a key named only by
(height, outcome) can be collected for an outcome that loses.

## Crates

The workspace is `crates/*`. Each crate under `research/` and `demo/` is a workspace of its own
that nothing in `crates/` depends on. "Paper" is the draft under `papers/` that describes the
code; a crate's own README says what in it is real and what is assumed.

| Crate | What | Paper | Status |
|---|---|---|---|
| `crates/pqtr-core` | Shared hashing, Merkle trees and multiproofs, body encryption, ML-DSA-65 signatures, batched SHAKE256, round transcripts | used by all | library |
| `crates/pqtr-arith` | Modular arithmetic, transforms and ternary projections, with AVX2 and NEON kernels chosen at run time | `docs/perf/` | library; used by `pqtr-c1` so far (`docs/perf/ROUND2.md` lists the rest) |
| `crates/pqtr-sched` | Construction A: per-operator committed per-slot ML-KEM keys, sender-chosen access structures, ticketed lanes, recipient release, branch sealing, linear (sum-only) release | `papers/silent-release` | library; `docs/reports/pqtr-a*.md`, `pqtr-tickets*.md` |
| `crates/pqtr-mpc` | Dealer-free exact threshold ML-KEM-768 key generation with replay-based identifiable abort, and release | `papers/threshold-mlkem`, `papers/consensus-release` | library; `docs/reports/pqtr-mpc-*.md` |
| `crates/pqtr-tske` | Per-slot Module-LWE keys from a linear DKG, decryptable by 2f+1. Fewer colluders learn nothing only while at least 2f+1 validators deal, which its parameters allow up to 105 validators | `papers/tske` | library; `docs/reports/pqtr-tske.md`, `pqtr-roundkey.md` |
| `crates/pqtr-c1` | Threshold identity-based release for arbitrary identities (C1 v2) | `papers/lattice-tibe` | library; `docs/reports/pqtr-c1-v2.md`, `docs/c1/v2/` |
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

`scripts/check-all.sh` builds, lints and runs the fast tests of every crate above, one at a time.
`docs/reports/integration-2026-12-22.md` records what that found at one commit and where each
crate stands against the tree's standard; `docs/reports/input-audit-2026-12-22.md` is a read of
every crate's handling of another party's input; `docs/DOMAINS.md` lists every
domain-separation tag.

Reports for each piece, including the attacks found on earlier versions, are in
`docs/reports/`. This is research code: nothing here is audited, and several
earlier versions were found broken (see the reports).

Licensed under the GNU General Public License, version 3 or later.
