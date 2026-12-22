# pqtr-mpc

## What it is

Key generation for ML-KEM-768 with no dealer, among `n` validators of whom at most
`f = floor((n - 1) / 3)` are corrupt or late, and release of a decapsulation key by signed votes
after a decision. The keys are ordinary ML-KEM-768 keys: a sender uses stock encapsulation, and
nobody holds the secret before the release.

A session deals random sharings over GF(3329), turns them into the secret bits by opening masked
squares, computes the rest of the key on shares, and checks every step with coins drawn after the
checked values are fixed. If a check fails, every member publishes its seed and inbox, everyone
replays everyone, and the member whose posts or messages were wrong is named. Then the session runs again
without it. After the checks pass, each member erases its session state, and only then is the public key
opened. That phase does not abort.

What comes out: per key the encapsulation key `ek`, and for each validator a share of the
NTT-domain secret `ŝ` and of 34 random field elements `r` from which ML-KEM's
implicit-rejection value `z` is computed at release. A release takes at least `2f + 1` votes that
lie on the decoded polynomials.

Two generation protocols share one engine:

- unpacked (`Params::new`): one value per sharing, degree `f`; a vote's share is 1,203 bytes;
- packed (`Params::packed`, `Params::with_widths`): one sharing holds a value of several keys, a
  stored block holds several coefficients of one key; a vote's share is 195 bytes at `n = 100`
  and 60 bytes at `n = 2000` (`Params::release_bytes`).

Source files:

- `src/lib.rs`: `Params`, the entry points `generate_keys*`, and the loop that re-runs a session
  without the members an abort excluded.
- `src/protocol.rs`: the engine: rounds, messages under signed Merkle roots, the chain, complaints
  and answers, a party's program, dispute replay, the adversary interface.
- `src/packed.rs`: the packed protocol.
- `src/release.rs`: decoding of shares, the check of the key against `ek`, `z`, attribution.
- `src/bft.rs`: signed release votes, commit certificates, evidence, and a harness that plays one
  decided round.
- `src/pool.rs`: a pool of keys by slot, its Merkle registry, erasure of the losing outcomes,
  proactive refresh, resharing to another committee.
- `src/guard.rs`: a write-ahead log so that a validator signs one release per height.
- `src/faults.rs`: a committee's record of its members between sessions. `src/beacon.rs`: public
  randomness for the matrix seed `rho`.
- `src/field.rs`, `src/ext.rs`, `src/ring.rs`: GF(3329), its extension of degree 13, the ML-KEM
  transform and encodings.
- `src/sharing.rs`, `src/gs.rs`: Shamir sharing, unique decoding, list decoding.

## What it backs

- Papers: `papers/threshold-mlkem` (the generation), `papers/consensus-release` (when a share may
  leave, and the release).
- Reports: `docs/reports/pqtr-mpc-improve.md` (section 12 gives the release rule, silence, fault
  records and message bounds), `docs/reports/pqtr-mpc-pk.md` (packed protocol),
  `docs/reports/pqtr-mpc-fix.md` (unpacked protocol). Measurements: `docs/MPC_BENCH.md`.
- Machine-checked statements, listed with their assumptions in the section "What is proved" of
  `papers/threshold-mlkem/main.tex`: the exact key distribution given every opened square
  (`mpc_pool_exact`), the release game (`mpc_release_secure`), adaptive corruption with erasures
  for a core session (`core_real_is_ideal`), and a bound for a family of deviations
  (`active_secure`). They are about models of the unpacked protocol. The Isabelle theories are
  not in this repository. `docs/CONFORMANCE.md` lists which model definitions are run against
  this code; the dispute rules are not among them.

## What is real and what is assumed

Real (computed and checked by this code):

- Both generation protocols, with corrupt parties whose traffic a test replaces arbitrarily.
- Message authentication: each sender signs one ML-DSA-65 Merkle root per round, and each message
  carries its path and a salt. A party stores a message only if it opens under that root, fits a
  slot of the plan and has the planned length, at most two per slot.
- A message that does not arrive is asked for on the chain and answered there. Silence excludes a
  member and lists it as absent; only a post that the chain shows to be wrong is slashable.
- A released key is checked against `ek` before it is given out; the tests also encapsulate and
  decapsulate with libcrux's ML-KEM.
- A release vote is made only from a valid commit certificate (`SignedReleaseVote::sign_after_decision`).

Played by the harness, or left to a deployment:

- All parties run in one process. The network is function calls and synchronous; the chain is a
  shared log that attributes posts other than round roots to their author.
- Point-to-point messages are not encrypted here: private channels are assumed.
- `KeyPool` holds every validator's shares in one object. The session's signing keys are made by
  the simulator, and `BftHarness` derives its vote keys from public values.
- The wait `Δ` before the opening must be longer than finality takes to reach every honest party;
  the driver counts it as one round.
- `FaultStore` needs durable storage from the deployment (`MemoryFaults` is in memory).
  `ReleaseGuard` writes to disk, but `BftHarness` does not use it.

The security claim rests on: at most `f` members corrupt or late; the security of ML-KEM-768 and
ML-DSA-65; hash commitments; and SHAKE256 as a pseudorandom function for mask streams and seeded
dealing. `z` needs no assumption: it is within 2^-143 of uniform to a holder of at most `f`
shares (`z_from_shared`).

Open or not covered:

- Nothing is proved about the packed protocol, and no theorem covers every deviation in the
  unpacked one. The adversary in the tests is static.
- Privacy is `f`: any `f + 1` validators can read an unpacked key before its release.
- The king's claim of the public key in a packed session is safe only while corrupt and late
  members together number at most `f`. With more late members, corrupt ones can have a made-up key
  accepted (`docs/reports/pqtr-mpc-improve.md` section 12.4).
- Packed shares cannot be reshared to another committee (`GenError::PackedReshare`), and
  resharing keeps no fault record after the run.
- A dispute replays from seeds, so a seed cannot be erased before the checks pass.
- The commit-reveal beacon can be biased by withholding; the iterated hash is a delay that a
  verifier recomputes in full.
- Not constant-time as a whole. Field and extension arithmetic are written without branches on
  values, but sampling, the root table of the packed collector and the decoders depend on secret
  or not yet public values. Erasure is in memory; some temporary copies are dropped without being
  overwritten (rows C5, C7 and C8 of the crate's section in
  `docs/reports/input-audit-2026-12-22.md`).
- The crate has not had an outside audit.

## How to run

From the repository root:

```sh
cargo test --release -p pqtr-mpc --lib -- --skip n_2000
```

No test is marked `#[ignore]`. The one heavy test, skipped above and by `scripts/check-all.sh`, is
`release_at_n_2000_against_f_wrong_votes_and_against_silent_plus_wrong`; run it by name.

```sh
cargo run --release -p pqtr-mpc --example mpc_bench -- --n 100 --packed --keys 96 --detail
sh crates/pqtr-mpc/research/bench.sh       # the tables of docs/MPC_BENCH.txt
cargo bench -p pqtr-bench --bench mpc
cargo test --release -p pqtr-conformance   # needs the runner described in docs/CONFORMANCE.md
```

Mutation list: `crates/pqtr-mpc/research/mutations.py`. It edits the sources in place, runs the
whole library suite once per entry and puts the file back, so run it in a private copy of the tree:

```sh
python3 crates/pqtr-mpc/research/mutations.py            # all, or name some: M05 M29
python3 scripts/mutation-sites.py crates/pqtr-mpc/research/mutations.py
```

The second command only checks that every entry still names one place in the sources.
