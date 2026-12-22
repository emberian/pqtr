# silent-ole-keygen

## What it is

A prototype of ML-KEM-768 key generation that stays private against 2f colluding validators out
of n = 3f + 1. A committee of m validators (2f + 1 for that privacy) holds every secret
additively. The products that the centred binomial needs come from pairwise oblivious linear
evaluation correlations over GF(3329), expanded from short seeds by a pseudorandom correlation
generator based on quasi-abelian syndrome decoding. The committee checks the products on opened
values, authenticates the signs with MACs in an extension field, converts the key to a
degree-2f Shamir sharing among all validators, and commits to it so that a release checks each
share without decoding. Every check that can fail does so before any share of the public key is
posted, and names the validators that deviated or the pair whose seeds were bad.

A separate workspace: nothing in `crates/` depends on it. It uses `pqtr-mpc` (the field
GF(3329), its extension, the ring transform and the key check `validate_dk_against_ek`) and
`pqtr-core` (hashing, ML-DSA-65 signatures) by path (`Cargo.toml`).

## What it backs

- Report: `research/silent-ole-keygen/REPORT.md`. §0 to §10 describe the first version; §11
  (quartic masks, pair setup from random OT) and §12 (silent random OT, replay, signed messages)
  supersede the implementation status of §0 and §1 and the setup design of §5.
  `NEXT-STEPS.md` lists what the last round was asked to do.
- Paper: `papers/threshold-mlkem/main.tex`, section "Toward privacy 2f", subsection "Pairwise
  correlations from short seeds".
- A read of the crate's handling of another party's input is in
  `docs/reports/input-audit-2026-12-22.md`, section `research/silent-ole-keygen`.

## What is real and what is assumed

Real (computed and checked by this code):

- The correlation generator: seeds, their expansion, point functions, and pair setup from
  ML-KEM-768 base transfers extended to silent random OT (`src/pcg.rs`, `src/dpf.rs`,
  `src/ot.rs`, `src/setup.rs`; REPORT.md §11, §12).
- The online protocol: square-and-open sign generation with a mask check, MACs and their batched
  check, dealt double sharings, conversion to degree 2f, commitments and fingerprints, output and
  release (`src/protocol.rs`).
- The released decapsulation key passes `pqtr-mpc`'s key check, and libcrux validates the key
  pair, encapsulates to it and decapsulates (tests `honest_run_*`).
- Messages are signed with ML-DSA-65 over digests that bind session, sender, role and index
  (`src/auth.rs`; REPORT.md §12).
- A field element that arrives in a message is accepted only in its canonical encoding
  (`Field::is_canonical`, checked where each message is accepted in `src/protocol.rs`).
- Blame: each of the listed deviations aborts before the public key is visible and names only
  its author; a bad seed is traced to its pair by replaying the setup messages (tests
  `each_deviation_aborts_*`, `a_tampered_correlation_*`, `replay_attributes_*`).
- Privacy against 2f colluders that follow the protocol, checked exactly at toy size by running
  every value of the honest parties' randomness (GF(5), n = 4, f = 1; the two ignored tests).

Assumed, left out or known to be open:

- One process plays every party. Broadcast is a shared ordered log, the network is synchronous,
  and the pairwise keys and signing identities are provisioned by the simulator (REPORT.md §2,
  §12 "Remaining work").
- The OT extension is written for semi-honest parties. Replay detects deviations in the
  simulated exchanges; it is not a proof of security against a malicious party (REPORT.md §12).
- There is no proof of security with deviating parties. The exact privacy check holds in the
  model with ideal correlations and ideal commitments, for one shared sign, and for colluders
  that follow the protocol (REPORT.md §6 "Limits of the privacy check").
- With real seeds the privacy claim is computational: quasi-abelian syndrome decoding at the
  parameters of REPORT.md §3.2, the point functions and the hash.
- No run at n = 100 has used signed messages and real OT end to end; the n = 100 runs with
  expanded seeds use the generator of §11 with ideal random OT (REPORT.md §12).
- A batch of keys is the unit of abort, and seeds pay off only in large batches (REPORT.md §0).
- No constant-time claim and no wiping of secrets: the crate depends on neither `subtle` nor
  `zeroize`, and the audit lists the branches and indices on secret values.
- `Session::debug_signs` and `debug_stored_shares` expose reconstructed secrets to a caller of
  the library; they exist for the tests.

## Whether it describes the current scheme

No. The decapsulation key it assembles takes ML-KEM's implicit-rejection value as
`z = SHAKE256("pqtr/mpc/v2/z", ek, s-hat)` (`mlkem::derive_z`), as `pqtr-mpc` did before it took
`z` from shared randomness (`pqtr_mpc::release::z_from_shared`). The committee generates no such
randomness. The top of `src/lib.rs` says the same.

## How to run

From the repository root:

```sh
cargo test --manifest-path research/silent-ole-keygen/Cargo.toml --lib
```

The test profile is optimised (`[profile.test]` in `Cargo.toml`). Two tests are ignored because
they take minutes of CPU each, the exhaustive privacy enumerations:

```sh
cargo test --manifest-path research/silent-ole-keygen/Cargo.toml --release --lib exhaustive_privacy -- --ignored --nocapture
```

Their saved output is `out/exhaustive-privacy.txt`.

`examples/measure.rs` prints traffic and time for the generator and the online protocol
(`cargo run --release --example measure`, with the selections `pcg`, `short`, `online`, `full`,
`large` and `log_n=<k>` described in REPORT.md §7, §11 and §12); saved outputs are in `out/`.

Mutation list: `scripts/mutate.py`, run as `python3 scripts/mutate.py` from the crate directory.
It copies the crate to a temporary directory, rewrites each listed validation predicate so that
one environment variable can force it to reject, builds the test binary once, and counts a
mutant as detected when its site was reached and the designated test failed. REPORT.md §12
records 40 of 40 detected. These mutants force a check to reject; they do not test that a check
which was removed is missed.
