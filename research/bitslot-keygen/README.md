# bitslot-keygen

## What it is

A prototype of threshold ML-KEM-768 key generation in which no shared values are multiplied. The
goal is a key whose secret is shared at degree 2f among n validators (f = floor((n - 1) / 3)),
where the sharings of `crates/pqtr-mpc` are private against f validators and no more
(`papers/threshold-mlkem/main.tex`, "Toward privacy 2f").

Every validator deals Shamir sharings of random bits and proves that they are bits. Once the
accepted dealers are fixed, a coin assigns to each of the 1,536 coefficients of the key (768 of
the secret s, 768 of the error e) eight unused bits from eight different dealers and eight public
flips; the coefficient is the sum of the flipped bits minus four. Each validator then computes its
share of the key locally, and the public part of the key is opened with a check that names a
validator who posts a wrong share. A sender needs only the resulting 1,184-byte encapsulation key
and runs stock ML-KEM-768 encapsulation.

The parties are the n validators (11 to 3,328), a chain that finalizes their posts and supplies
coins, and a sender. A separate workspace: nothing in `crates/` depends on it.

## What it backs

- Report: `research/bitslot-keygen/REPORT.md` (four dated sections: the single-key prototype,
  "Round 2", batching across a session of up to 96 keys, and "Round 3", one signed statement per
  validator per chain round for all sessions, and "Round 4", the same on a consensus harness).
- Design study it implements: `research/folded-and-bitslot/REPORT.md` §2.
- Paper: `papers/threshold-mlkem/main.tex`, section "Toward privacy 2f", subsection "Dealt bits".
  Its paragraphs "Status" and "Gaps" describe this crate; `papers/threshold-mlkem/OUTLINE-NOTES.md`
  names this report as the source of those figures.

It uses `pqtr-bft` (the chain), `pqtr-core` (ML-DSA-65 signatures, Merkle trees, hashes) and `pqtr-mpc` (the field
GF(3329), its extension GF(3329^13), interpolation, the ML-KEM ring and matrix), and libcrux
ML-KEM 0.0.13 (`Cargo.toml`).

## What is real and what is assumed

Real (computed and checked by this code):

- Messages are bytes. Each validator signs one statement per chain round with ML-DSA-65 over a
  root of everything it sent in that round, in every session running on the chain
  (`pqtr_core::auth`), as part of its RATIFY (`crates/pqtr-bft`); a message carries an opening under that root; a reader accepts a message
  only against the statement on record for its sender in the round of the message's kind
  (`src/wire.rs`, REPORT.md Rounds 3 and 4, `docs/authentication-layer.md`).
- Each party's private randomness is drawn from the operating system (`wire::fresh` here and
  `pqtr_mpc::sharing::random`).
- The proof that the dealt values are bits is computed and verified: the gate identity at a random
  point, the length and constant of the combined polynomial, and every receiver's evaluation
  (`src/proof.rs`, `src/dealing.rs`).
- A complaint is signed and opens the two committed packets at the complainant's index; the
  resolver recomputes the mismatch from those openings, so a false complaint does not disqualify a
  dealer. A missing packet is repaired in public against the signed root, and a failed repair
  excludes the dealer (`src/dealing.rs`).
- The opening of the public key: every validator commits to its share before the coin that fixes
  the projection, each dealer posts a masked projection polynomial, and a judge that holds only
  posted, signed data names the signer of an inconsistent opening and nobody for an invalid
  signature (`src/opening.rs`, `src/stripes.rs`).
- The output is used by an independent implementation: libcrux validates the encapsulation key and
  encapsulates to it, and the decapsulation key assembled at release decapsulates
  (`Output::encapsulate` in `src/lib.rs`; REPORT.md, test table: three round trips per key).
- Release interpolates from k = 2f + 1 shares, checks every further share against the polynomial,
  and checks that the coefficients of s and of e lie in [-4, 4] (`src/key.rs`).
- Byte counts are the lengths of the messages built, and the sweep asserts that they equal the
  formula `batch_bytes` (`src/integration.rs`, `bitslot_measure`).
- A validator runs as a program of its own. `bitslot-node` (`src/node.rs`,
  `src/bin/bitslot-node.rs`) plays one seat over `crates/pqtr-net`: it holds that seat's signing
  key, randomness, inbox and share and nobody else's, and runs the same `session` as the simulation
  on a board of one party (`Board::party` in `src/wire.rs`). Its broadcasts ride in its RATIFY, its
  private messages go over its encrypted links, and both are read against the statement on record.
  `tests/party.rs` runs 13 such validators as threads over TCP on loopback (honest, with stripes,
  and with one silent) and checks that the shares they report lie on one polynomial and give a key
  that decapsulates (`node::check`). Runs as separate processes on several machines are in
  `docs/reports/pqtr-net.md`.

Assumed, simulated or left out:

- In the simulation, which every test under `src/` and every figure of REPORT.md uses, one process
  holds every validator: all signing keys, all inboxes and all shares (`setup` and
  `Output::shares` in `src/lib.rs`). `bitslot-node` holds one validator's. It writes that
  validator's share of the first key into its report so that a run can be checked, which a
  validator that means it would not do.
- Consensus is `pqtr_bft`. In the simulation every validator runs a node on a simulated network
  that delivers within three time units, a statement is the RATIFY of a height, and it counts when
  the next block has it on record. All nodes are honest in consensus here, and message bodies
  travel beside the chain in memory. The coin is still a callback of a model with heights of its own
  that "must supply truthful availability data and fresh unpredictable randomness"; a dishonest
  provider can relabel an old value. The provider used in the tests draws operating-system
  randomness on demand (`src/coin.rs`; REPORT.md, "Coin interface"). In `bitslot-node` the coin of
  a round is derived from the digest of the block that records the round's statements
  (`node::provider`). The proposer of that block has some influence on it: it stands in for a
  randomness beacon and is not one.
- Private channels are in memory in the simulation, and private packets are not encrypted there
  (REPORT.md, "What remains"). Between `bitslot-node` processes they travel on the links of
  `pqtr-net`, which encrypt; a validator whose request for a missing row is not on record in time
  ends without a share (`Error::Unheard`), and the others go on without it.
- `bitslot-node` keeps no protocol state on disk: a validator that is restarted during a session
  follows the chain and has no share.
- Release is for honest shares only: there is no decoder against wrong secret shares
  (`src/key.rs`, comment on `release`; REPORT.md, "What remains").
- The key is not distributed as FIPS 203 key generation prescribes: its coefficients are sums of
  eight bits minus four. The decryption-failure rate and the estimates against coalitions of
  dealers come from the design study and were not re-estimated for this crate's assignment rule
  (REPORT.md, "Sender and release"; the paper's "Gaps").
- There is no proof of privacy or soundness for the whole transcript, including repairs,
  projection blinds and selective aborts (REPORT.md, "What remains").
- The 2f seeded rows of each sharing rely on SHAKE as a pseudorandom generator
  (REPORT.md Round 2, item 5; `src/seeded.rs`).
- No secret is erased, an abort before the opening is not retried, and dispute evidence is not
  stored (REPORT.md, "What remains").
- A session makes at most 96 keys. The measurements are of honest sessions; the cost of a
  worst-case replay is not measured (REPORT.md, "Remaining work").

## Whether it describes the current scheme

No, in two respects. It is a different generation from the one in `crates/pqtr-mpc` (dealt bits at
degree 2f, eight bits per coefficient). And `key::release` derives the implicit-rejection value z
as SHAKE256 of a tag, the encapsulation key and the encoded secret (`src/key.rs`), which is the
derivation `pqtr-mpc` used before it took z from shared randomness
(`pqtr_mpc::release::z_from_shared`).

## How to run

From the repository root:

```sh
cargo test --manifest-path research/bitslot-keygen/Cargo.toml --release --locked --lib bitslot_ -- --test-threads=1
```

The validators over TCP on loopback are an integration test of their own (about a minute):

```sh
cargo test --manifest-path research/bitslot-keygen/Cargo.toml --release --locked --test party
```

Every test name starts with `bitslot_`. `Cargo.toml` sets `opt-level = 3` for the test profile as
well. Two tests are marked `#[ignore]`. `bitslot_measure` is the bandwidth sweep over six sessions
(n = 16 and 100, each with 1, 8 and 96 keys), which prints bytes per key and seconds per session.
`bitslot_measure_sessions` runs 2, 4 and 8 sessions side by side on one chain, at the size given
by `BITSLOT_N` and `BITSLOT_KEYS` (16 and 96 if unset), up to `BITSLOT_SESSIONS`:

```sh
cargo test --manifest-path research/bitslot-keygen/Cargo.toml --release --locked --lib -- --ignored --nocapture --test-threads=1 --exact integration::bitslot_measure
BITSLOT_N=100 BITSLOT_SESSIONS=4 cargo test --manifest-path research/bitslot-keygen/Cargo.toml --release --locked --lib -- --ignored --nocapture --test-threads=1 --exact integration::bitslot_measure_sessions
```

Of the others, `bitslot_honest_100` runs a full session at n = 100; REPORT.md gives 42.5 s for the
100-validator, 96-key session of the sweep as a single sample. There are no examples.

Mutation list: `research/bitslot-keygen/mutate.py`, 57 selected omissions of a check. Run it from
the crate directory:

```sh
cd research/bitslot-keygen && python3 mutate.py
```

It copies `src/` into a temporary directory inside the crate, rewrites each listed check so that
an environment variable can switch it off, builds that copy once, runs each named test without a
mutation, and then runs one test per omission in its own process. It prints `killed` or `SURVIVED`
for each and exits with the list of survivors if there are any. It does not edit the real sources
and does not mutate the dependencies (the signature check and the trees are `pqtr-core`'s, with a
list of their own in `crates/pqtr-core/research/mutate_auth.py`). REPORT.md records 57 of 57
killed.
