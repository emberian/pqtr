# pq-shuffle

## What it is

A prototype of a committee that shuffles a list. M senders each hide one item. n validators, of which
at most t < n/3 are corrupt, publish the items in an order that nobody chose and that no t of them can
link to the senders.

1. **Preprocessing.** The validators make Shamir sharings of a mask per slot, and of a secret coin and
   its products per switch. A fault names its author and costs one retry, at most t in all.
2. **Masks.** A sender encapsulates to every validator's ML-KEM-768 key and asks for a slot. Each
   validator answers with its share of the slot's mask.
3. **Inputs.** The sender posts its item plus the mask, signed with a one-time key.
4. **Mix.** Once the inputs are closed a beacon fixes public matchings of the positions. In each layer
   every matched pair is swapped on its secret coin, at the cost of one opened vector per pair.
5. **Output.** Every position is opened. The report names the empty slots and holds evidence against
   validators that signed a wrong post.

The crate is a workspace of its own. It uses `pqtr-core` (hashes, Merkle trees, ML-DSA-65),
`pqtr-sched` (one-time signatures, the `Mint` trait) and libcrux's ML-KEM-768.

| File | Holds |
|---|---|
| `src/field.rs` | GF(2^8) for n up to 255, GF(2^10) up to 1,023, GF(2^3) for exhaustive tests; vector kernels |
| `src/code.rs` | Shamir sharing as Reed-Solomon coding; decoding a batch of words |
| `src/schedule.rs` | the matchings, and the layer counts that have a proof |
| `src/prep.rs` | preprocessing with blame and retry |
| `src/online.rs` | masks, inputs, layers, output, and `judge` for evidence |
| `src/net.rs` | signed round roots, sealing, pairwise MACs, byte counts |
| `src/mint.rs` | the shuffle as `pqtr-sched`'s `Mint` |
| `src/draw.rs`, `src/par.rs` | streams from SHAKE256; a parallel map over the parties |
| `src/main.rs` | the measurement program |

## What it backs

- Paper: `papers/shuffle`.
- Proofs: `research/pq-shuffle/PROOF.md`. Theorem 2 bounds the distance from a uniform order, Theorem 3
  is the security of the online phase, Corollary 4 and Lemma 9 cover the channel to senders and the
  cheaper openings; `REFEREE-2.md` there is a reading of the last two against this code. All of it is on
  paper; nothing is machine-checked.
- Design and comparison: `research/pq-shuffle/REPORT.md`. Readers' reports: `REFEREE.md`,
  `SECOND-READER.md` and `READER-3.md` there. PROOF.md says which parts no second person has read.
- Measurements and tests: `REPORT.md` beside this file; saved runs in `measurements/`.

## What is real and what is assumed

Real:

- Preprocessing, masks, inputs, layers and output run as messages that are signed or carry a MAC,
  checked and counted. The output is the permutation given by the coins, whatever t validators do.
- `Schedule::proved` gives only the sizes and targets at which Theorem 2 was evaluated, for example
  61 layers for 4,096 items at 2^-40. `Schedule::custom` and `Schedule::unproved_butterfly_only`
  carry no claim.
- `t_validators_view_is_the_same_for_every_coin_vector` checks at toy size, exactly, that the joint
  view of any t validators is the same for every choice of coins.

Assumed or left to the caller:

- One process plays every party and derives all secrets from one seed. The network is a function call.
- Preprocessing and the input phase are synchronous, with a board everybody reads alike. Agreement on
  the posted inputs, who may ask for a slot, and payment are the caller's.
- The online claim covers corruption at any time, with ideal preprocessing. The preprocessing is
  claimed for corruption fixed in advance, and its composition with the online phase is argued, not
  proved. With the real channel to senders the claim is in the random-oracle model.
- t counts over all time. Shares are not wiped, so t + 1 members corrupted later can recompute a batch's
  permutation.
- Posts under MACs (`Auth::Mac`) leave no evidence. With signed posts, evidence is complete only for
  `Opening::Full`: a wrong symbol in the first part of a cheaper opening is corrected but not recorded.

Open defects, found by reading and not demonstrated by a run
(`docs/reports/input-audit-2026-12-22.md`):

- **`judge` can be made to convict an honest validator.** It takes the session from the evidence and
  compares it with nothing, and preprocessing roots are signed in the same context as online ones.
  The leaf hash also cuts a recipient's number to 32 bits, so a message to everybody can be relabelled
  as one to a single reader. Do not act on its verdict without checking the session and the recipient.
- `Board::chained` searches back from a round number that the poster chose, up to 2^32 steps.
- **Not constant-time.** Products of two shares are computed without secret branches or indices. But
  decoding a word with an error uses logarithm tables on shares, and the vector kernels look up the
  last few elements of a row in memory (all of them on x86-64 without AVX2).

## How to run

From this directory:

```sh
cargo test                                               # 37 tests; the test profile is optimised
cargo run --release -- 100 4096 40 mac 1 systematic      # the measurement program
```

Its arguments are `N M LAMBDA|LAYERSx signed|mac PARTS [fault] [BYTES] [majority|systematic]
[withhold]`; the head of `src/main.rs` explains them. A run at n = 100 and M = 4,096 holds about 4 GB
(`REPORT.md`). `SHUFFLE_THREADS` sets the number of threads and must not be 0.

No test is ignored and `scripts/check-all.sh` skips none. The slow ones are
`t_validators_view_is_the_same_for_every_coin_vector`, `prep_random_deviations_never_name_an_honest_party`
and `output_is_the_coin_permutation_whatever_t_validators_do`. There are no examples and no benches.

Mutation list: `mutations/list.txt`, 68 entries. The runner applies each one to private copies of the
crate under WORKDIR and leaves the sources here alone. It replaces the `copy<i>` directories there:

```sh
python3 mutations/run.py WORKDIR [WORKERS] [NAME-REGEX | @FILE of names]
```

`mutations/result.txt` is the last run of the whole list (22 December 2026: 67 of 68 fail a test, one survives and
`REPORT.md` explains it). Whether
every entry still names one place in the sources, from the repository root:
`python3 scripts/mutation-sites.py research/pq-shuffle-rs/mutations/list.txt`.
