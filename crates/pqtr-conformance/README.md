# pqtr-conformance

## What it is

A test harness. It runs the Rust code of the protocol crates beside code exported from the Isabelle
models of the same protocols, on the same inputs, and compares the answers exactly. Nothing depends
on it, and it has no protocol of its own.

**Without the runner the tests pass and compare nothing.** The model side is a separate program, the
runner, which is not in the repository and has to be built (see "How to run"). A test that finds no
runner, or one that lacks a command it needs, returns early. It prints a line starting with
`SKIPPED`, which `cargo test` hides for a passing test unless it is given `-- --nocapture`. So a plain
`cargo test` that reports every test ok says nothing about conformance. With
`PQTR_CONFORMANCE_REQUIRE` set in the environment, to any value, those tests fail instead.

| Path | Holds |
|---|---|
| `src/lib.rs` | starts the runner as a subprocess, encodes requests, reads replies; seeded inputs |
| `runner/00_lib.sml` | the runner's request loop: one request a line, one reply a line |
| `runner/*.sml` | one driver per exported model: it registers the commands the tests call |
| `scripts/build-runner.sh` | exports the models with Isabelle and loads them with the drivers into a saved Poly/ML state |
| `scripts/prep_tree.py` | copies the theory tree and gives every session a private prefix |
| `scripts/test.sh` | builds and runs the tests, one cargo process at a time |
| `tests/tm/`, `tests/tske_util/`, `tests/consa_util/` | shared parts of the tests; `tm` drives consensus nodes and names their actions as model events |

The tests, by the crate they run:

| Crate | Test files |
|---|---|
| `pqtr-mpc` | `gf3329`, `shamir`, `decode`, `keybits_roots`, `keybits_session`, `keybits_z`; part of `coupling_cert` (the anchored release is not bound yet) |
| `pqtr-tske` | `tendermint`, `coupling_release`, `coupling_cert`, `tske_field`, `tske_signs`, `tske_share` |
| `pqtr-sched` | `consa_field`, `consa_sharing`, `consa_tickets` |
| `pqtr-c1` | `c1_decomp`, `c1_quorum` |

`research/function-release-rs/tests/conformance.rs` is a test target of the same kind. It lives in
that crate, uses this crate's harness and `runner/frel.sml`, and passes without comparing anything
under the same conditions.

## What it backs

`docs/CONFORMANCE.md` is the account of it: one row per model definition, with the Rust function it
is compared with, whether the two are bound by a test, and what the test would miss. The theorems
about those definitions belong to the papers of the crates under test (`papers/threshold-mlkem`,
`papers/consensus-release`, `papers/silent-release`, `papers/tske`, `papers/lattice-tibe`,
`papers/clearing-price`). This crate proves nothing. It checks on sampled or, for small domains,
all inputs that the definitions in the theorems and the functions in the code agree.

## What is real and what is assumed

Real:

- The model's answer and the code's are compared exactly. Many files also hold a control: a changed
  input or rule that must make the two disagree.
- Where the model is a distribution, the exported function takes the random values as arguments, and
  the test passes both sides the same ones.
- The consensus tests run real nodes under a seeded scheduler with late and repeated messages,
  timeouts and a corrupt seat, and ask the model to accept every action.

Assumed, or not covered:

- Agreement holds for the inputs tried. The last column of the table in `docs/CONFORMANCE.md` says
  what lies outside them.
- Not every definition is bound. That document lists the ones that are not. Among them are who is
  blamed in a dispute of `pqtr-mpc`, the opening of a `pqtr-sched` ciphertext, linear release, the
  pool of `pqtr-c1` and the evidence judgment of `pqtr-tske`.
- Two rows differ. The certificate checks of `pqtr-tske` and `pqtr-mpc` refuse a certificate that
  holds a quorum and one vote that does not belong, where the model decides; `coupling_cert` asserts
  that difference. The agreement rule of `pqtr-c1` compares rows on random combinations of their
  columns, where the model compares them exactly; `c1_quorum` covers rows of at most three columns.
- The Isabelle code generator, Poly/ML and the hand-written drivers are trusted.
- **A runner can be older than the theories.** `generated/MANIFEST.theories` and
  `generated/MANIFEST.drivers` record the digests of what it was built from. No test reads them.
- Crate-private functions are reached through a `conformance` feature of `pqtr-mpc`, `pqtr-tske` and
  `pqtr-sched`. A caller in those crates that went around such a function would not be noticed.

## How to run

Build the runner. This needs Isabelle and the theory tree of the consensus-release models, neither of
which is in this repository, and the `lockf` command:

```sh
ISABELLE=<isabelle executable> CONSENSUS_RELEASE_THEORIES=<the theories' isabelle/ directory> \
  crates/pqtr-conformance/scripts/build-runner.sh          # every export session, or name some
```

It works on a copy of the theories and writes only under `generated/`, which git ignores. A driver
that does not load is reported and left out, so read the output: the tests that need it then skip.
`PQTR_CONFORMANCE_RUNNER` names a runner somewhere else.

Then, from the repository root:

```sh
PQTR_CONFORMANCE_REQUIRE=1 crates/pqtr-conformance/scripts/test.sh                  # every test here
PQTR_CONFORMANCE_REQUIRE=1 crates/pqtr-conformance/scripts/test.sh decode [filter]  # one file
PQTR_CONFORMANCE_REQUIRE=1 crates/pqtr-conformance/scripts/test.sh frel             # function release
scripts/check-all.sh conformance
```

`scripts/check-all.sh conformance` sets the variable itself, runs this crate and the
function-release target in release mode, and records "not run" when there is no runner. The `test`
stage of the same script does not set it, so there these tests can pass without comparing anything.

There are 73 tests in 18 files here and three in `function-release-rs`. None is marked `#[ignore]`,
and `heavy_skips` in `scripts/check-all.sh` has no entry for this crate. There are no examples, no
benches and no mutation list; the controls inside the tests take that place.
