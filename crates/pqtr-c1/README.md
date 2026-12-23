# pqtr-c1

## What it is

Identity-based encryption whose master key is shared among the validators of a chain. A sender
encrypts to an identity made from chain, epoch, height and block outcome, with one master public
key and nothing prepared for that identity. After a height is decided, the validators release the
key of the decided identity, and only that one. The construction is over a ring of rank 1 and
degree 4096 with a modulus of 61 or 62 bits. There are `n >= 3f + 1` validators, `f` of them
Byzantine, and the master secret is shared at degree `f`.

One epoch:

1. Key generation. Every validator deals short secrets with a proof of shortness (V3S);
   complaints and answers settle which dealers count; the public key is decoded from values that
   `2f + 1` validators must agree on.
2. Prep. In numbered sessions that the chain opens, a committee of `2f + 1` validators deals
   fresh masks, a *pool*. A session has four rounds of blocks; its headers, complaints and
   answers are transactions. A pool exists only if `f + 1` of its dealers qualify, so one of them
   is honest.
3. Consensus decides the height. The chain's state, a function of the decided blocks, assigns
   the height the next ready pool.
4. Each validator sends ω, its share of a value `w` that depends on the pool and the identity.
   `2f + 1` signed ω on one polynomial certify `w`.
5. Each validator signs an echo of the first `w` it certified, once per pool. When `n - f` echo
   the same `w`, each validator sends ζ, its share of the key, and erases its pool share.
6. Anyone decodes the key from `2f + 1` agreeing ζ and checks it (`key_valid`). A signed value off
   the polynomial is evidence against its signer.
7. A validator that holds the key puts it in a block (`Done`). The first valid one is the key of
   that identity for everyone. A height whose key is not on chain some blocks after its pool was
   assigned is given another pool.

Source files:

- `src/params.rs`: parameter profiles (`P_R4096_N4` and `P_R4096_N7` for committees of four
  and seven, `P_R4096` for 100, `P_R4096_N2000` for 2000; `docs/c1/v2/params.md` §7), `Setup`,
  and the switches that tests use to turn one mechanism off (always on outside tests).
- `src/dealing.rs`: a dealing session: headers, sealed envelopes, complaints, answers, verdict.
- `src/v3s.rs`: the proof of a dealing: one commitment to every share, masked combinations fixed
  before the challenge matrices, a norm vector and four projected combinations per block (384 rows).
  All honest validators that accept hold shares of one short polynomial, whatever messages are late.
- `src/chain.rs`: the chain's state: sessions and their rounds, pools, their assignment to
  heights, the release budget, the agreed keys.
- `src/validator.rs`: one validator: keys, shares, pools, consensus state, its copy of the chain's
  state, release rules, evidence.
- `src/consensus.rs`: Tendermint; a block carries transactions that consensus does not read.
  `src/release.rs`: ω, echo, ζ, certificates, the combiner.
- `src/ibe.rs`: encryption, key check, decryption with a re-encryption check.
- `src/shamir.rs`: sharing and decoding with errors. `src/gauss.rs`: discrete Gaussian samplers.
- `src/field.rs`, `src/ring.rs`, `src/pack.rs`: arithmetic (transforms from `pqtr-arith`) and
  packing. `src/par.rs`: threads.
- `src/msg.rs`: signed messages, the roster, the trusted setup of keys.
- `src/codec.rs`: byte encodings of every message and every stored record, strict on input.
- `src/dem.rs`: the hash-based DEM of `docs/c1/v2/usable.md` §1.4.1.
- `src/store.rs`: what a validator keeps on stable storage, the `Store` interface, `MemStore`
  and `FileStore`.
- `src/sim.rs`: the harness: dealing rounds, a message queue in any order, the adversary.

## What it backs

- Paper: `papers/lattice-tibe`.
- Specification and proofs: `docs/c1/v2/` (`spec.md`, `theorem.md`, `params.md` section 7 for the
  figures in force, `consistency-liveness.md`, `IMPLEMENTATION_NOTES.md`) and the referee's
  report on them, `REFEREE.md`. Report: `docs/reports/pqtr-c1-v2.md`. The other files directly
  under `docs/c1/` describe an earlier scheme.
- Machine-checked, as listed in `docs/c1/v2/theorem.md` section 9: the algebra of keys and
  releases, the quorum facts, the pool rules, the simulation of shares, and a chain of game steps
  down to named lattice assumptions (`scheme_to_hyb6`). They are not composed into one theorem
  about the scheme; the rest of the secrecy proof is on paper. The Isabelle theories are not in
  this repository; `docs/CONFORMANCE.md` lists which definitions are run against this code.

## What is real and what is assumed

Real (computed and checked by this code):

- Every step above, by validator objects that hold only their own state, against corrupt
  validators that sign and send anything under their own keys.
- Decision and `w` certificates are verified; votes count whatever their extension holds.
- No timeout erases a pool. A pool is assigned to one height and bound to one identity. The chain
  assigns at most as many pools as the release budget of the master key (2^36 for `P_R4096`,
  2^30 for `P_R4096_N2000`), and validators release only on assigned pools.
- The Prep sessions that the chain opens, with deadlines counted in blocks, and the key of each
  identity as the chain records it (`Validator::agreed_key`).
- A share of an honest dealer is never opened in public: an answer to a complaint is the
  committed ciphertext.
- On `Validator::on_tick` a validator sends again what it sent for a decided height for which it
  has no key and the chain has none, its transactions that no block has counted, and its
  requests for an envelope it lacks; calling it is the driver's task.

Played by the harness, or left to a deployment:

- One process plays all validators. For key generation, and for the Prep sessions a test runs
  before the first block, the caller decides which dealing messages made the transcript; the
  pools of those sessions are given to every validator as the chain's starting stock.
- The chain's parameters (blocks per round, pools kept ready, sessions per block, blocks before a
  second pool, the tick) are set by the caller and are not derived from measured delays.
- `trusted_setup` derives signing keys and pairwise roots from one seed and gives them out.
  Envelope keys come from a ratchet per ordered pair; a dealer erases its states of a session
  when the session's answer round is over, and its header commits to every envelope key
  (`docs/c1/v2/usable.md` E2 to E5). The ratchet states are a record (`Key::Ratchets`):
  written at the first start (`Validator::ingest_keys`, after which the deployment destroys
  its copy of the roots, as `pqtr-c1-node` does) and whenever they move, before anything after
  it leaves; a restart resumes from it, never from the roots (audit C1-1).
- Every protocol message has a byte encoding (`src/codec.rs`); the simulator still passes Rust
  values.
- Durable state is written through `store::Store`, `pqtr_core::durable`'s (the one facility
  for records that are on storage before the message they protect leaves); `MemStore` and
  `FileStore` (one file per record, write to a temporary file, sync, rename, sync the
  directory, then scrub the old copy) are its. A record is written before the message it protects is returned to the
  driver, and a failed write stops the validator. `Validator::recover` rebuilds a validator
  from its store; it then signs nothing until `f + 1` others have answered its `NetMsg::Sync`,
  and stops for good if an answer holds a message it signed that its records lack (a restore
  from an older copy). That detection needs such a message to be in an answer.
- Erasure on disk: a consumed pool's record no longer holds the share, and `FileStore`
  overwrites a record's file before replacing it. On a copy-on-write file system or behind a
  flash translation layer the old blocks remain until reused.

The security claim rests on Ring-LWE with hints, NTRU keys, hashes as random oracles, ML-DSA-65,
the pairwise keys, consensus safety, and at most `f` corruptions fixed in advance. The hardness
figures (`docs/c1/v2/params.md` section 7.4) are classical estimates.

Open or not covered:

- Any `f + 1` validators who pool their long-term shares can open every identity of the epoch.
- Key generation assumes synchrony.
- If a Prep session is not synchronous, the height that draws its pool is not released by that
  pool: a validator can lack its share, or the session can close with too few qualified
  dealers. In the first case the corrupt validators can compute a key of the decided identity
  before any honest validator holds one
  (`c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool`); the height is then
  given another pool. That every decided height is released once the network is synchronous is
  proved on paper (`docs/c1/v2/consistency-liveness.md`, Theorem R), under assumptions on the
  chain that this crate's consensus does not provide, and only while the release budget lasts.
- Between combining a key and reading `Done` from the chain, two honest validators can hold
  different valid keys for one identity.
- When the release budget is spent, decided heights wait; nothing here replaces the master key.
- With `Config::slot_bound` (off by default) the identity is the height alone. The security game
  does not cover identities that are known before the pools are dealt.
- `TOY_D256` and `Setup::outside_profile` carry no security claim; most protocol tests use
  `TOY_D256`.
- The library exports functions that only tests and measurements should call, such as
  `extract_with_trapdoor`, `decrypt_with` and `receive_without_share_check`.
- Not reviewed for constant time. The samplers scan whole tables and the V3S code does not branch
  on shares. The decoder branches on its inputs, which are broadcast values. Some copies of
  shares are dropped without being overwritten (audit rows C1 to C6 in
  `docs/reports/input-audit-2026-12-22.md`).
- The crate has not had an outside audit.

## How to run

From the repository root, the fast tests as `scripts/check-all.sh` runs them:

```sh
cargo test --release -p pqtr-c1 -- --skip n100 --skip worst_case_dealers --skip hint_bound_tail
```

Heavy tests, by name:

- `c1v2_release_robust_to_f_kernel_preserving_shares_n100`: full parameters, 33 wrong shares;
- `c1v2_decryption_noise_worst_case_dealers` (`C1_NOISE_ENC_LOG2` sets the number of encryptions);
- `c1v2_hint_bound_tail` (`C1_HINT_SAMPLES_LOG2` sets the number of samples);
- ignored: `c1v2_ntru_trapdoor_d4096_reduction_object`, `c1v2_profile_decode`
  (add `-- --ignored --nocapture`).

```sh
cargo run --release -p pqtr-c1 --example c1v2_bench -- --n 100 --f 33 --params r4096
cargo bench -p pqtr-bench --bench c1
cargo test --release -p pqtr-conformance    # needs the runner described in docs/CONFORMANCE.md
```

Mutation list: `crates/pqtr-c1/scripts/mutate.py`. It edits the sources in place, one entry at a
time, and restores them; it refuses to start if they differ from git. Run it in a fresh copy of
the tree:

```sh
python3 crates/pqtr-c1/scripts/mutate.py            # or --only NAME[,NAME...]
python3 scripts/mutation-sites.py crates/pqtr-c1/scripts/mutate.py
```

The second command only checks that every entry still names one place in the sources.
