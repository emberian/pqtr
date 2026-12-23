# function-release

## What it is

A prototype of price-only batch clearing. Traders post limit orders to a sealed batch; n = 3f + 1
validators compute the clearing price and each trader's fill. At most f validators, acting together
with any traders, learn the price, their own orders' results, the number of orders and which tickets
stayed blank, and nothing else about the book.

1. **Preprocessing.** Before any order exists the validators make Shamir sharings of a random order
   behind every ticket, and of the masks and products the clearing will use. A validator that
   deviates is named and the attempt is repeated without it.
2. **Tickets.** A trader reserves a ticket on the chain, with the Merkle root of one ML-KEM-768
   ciphertext per validator. Each validator answers with its shares of the ticket's random order.
3. **Orders.** The trader posts the difference between its order and the random one: 94 bytes for a
   unit order at 256 levels (`REPORT.md`). Every string of the right form is some order, so there is
   nothing to prove about it.
4. **Clearing.** The validators erase the ticket keys, rotate their shares by the posted difference,
   and search the price by opening signs that depend on the price alone.
5. **Fills.** Each fill is computed under the shares (a hidden block search finds where the units
   run out, so no sign of it is opened) and opened under a pad that only its owner knows. An owner
   learns its fill and nothing else, in both modes.

Several books can be tied by one conversion (`Config::coupling`): K goods, and a venue that converts a
set price of money into one unit of every good and back. The validators find the number of sets the
venue mints, the K prices and each fill, and open only the number of sets and the prices.

The crate is a workspace of its own. It uses `pqtr-core` (round transcripts, ML-DSA-65, hashes),
`pqtr-sched` (tickets, reservations, admission, the sealed lane) and libcrux's ML-KEM-768.

| File | Holds |
|---|---|
| `src/lib.rs` | configuration, rounds of openings, comparisons, Beaver products |
| `src/clear.rs` | one batch: tickets, answers, orders, price search, fills (`clamp`), certificate |
| `src/turning.rs` | the hidden search for where a falling sequence of shared values stops being positive |
| `src/goods.rs` | several books tied by one conversion: the search over the sets minted, the prices |
| `src/mask.rs` | what a ticket holds, the owner's channel, evidence of a wrong answer |
| `src/prep.rs` | preprocessing with identifiable abort and the check of its products |
| `src/prep/couple.rs`, `src/view.rs` | private coins under which a second book gives the same view |
| `src/net.rs`, `src/world.rs` | messages under signed statements; the chain and the validators' keys |
| `src/field.rs`, `src/draw.rs` | prime fields, an extension field, Shamir decoding; streams from SHAKE256 |
| `src/trial.rs` | a batch step by step with chosen faults, for the browser page |
| `src/wipe.rs` | an allocator that zeroes what it frees |
| `src/main.rs` | the measurement program |

## What it backs

- Paper: `papers/clearing-price`. Design and cost model: `research/function-release/REPORT.md`.
- Proof: `research/function-release/PROOF.md`, about the protocol of this crate.
- Machine-checked in Isabelle, in theories outside this repository, for the fill computation this
  crate had before 23 December 2026 (owners clamped a residual in `Mode::Value`; one comparison per
  order in `Mode::Bit`): `malicious_private`, `malicious_correct`, `clearing_view`. They have to be
  restated for the fill computed inside (PROOF.md §11.6 lists which); until then the code as built
  rests on PROOF.md §§5, 6 and 13 on paper and on the exact view tests. Coupled books are on paper
  only (PROOF.md §13).
- `REPORT.md` beside this file has dated measurements and test accounts.
- `demo/clearing-price` runs this crate in a browser.

## What is real and what is assumed

Real:

- Every message between parties is made, signed or encrypted, checked and counted, in
  preprocessing and in the batch. Openings correct up to f wrong or missing posts.
- An owner can prove to anybody that a validator answered it wrongly. The proof may show its order.
- Products of the preprocessing are checked again with openings of degree f, so they hold when an
  honest validator was left out as late. A deal that the network lost is sent again over the board,
  encrypted to a key made for that attempt.
- The view tests clear one book, compute coins of the honest validators under which another book
  with the same price gives the same view, and run the whole protocol on them. They leave out the
  hashes that commit to deals between honest validators, and ciphertexts between them.

Assumed, modelled or open:

- All parties run in one process. The network is a function call, and the adversary does what the
  tests' fixtures say.
- Preprocessing is synchronous: a party with no post in time is left out, which uses up fault
  tolerance. Below 2f + 1 validators it stops. After the decision no result depends on timing.
- Privacy rests on ML-KEM-768 and on SHA3-256 and SHAKE256 as random oracles (PROOF.md, Corollary 1).
- Randomness, keys included, is expanded from fixed seeds so that runs repeat. The `seed` argument
  is not a secret of the protocol; a deployment draws every party's randomness itself.
- No consensus runs here. Each validator signs one statement a round on its own; a deployment puts
  the root into its vote. Ticket payments are a counter, and nothing settles.
- **Not constant-time.** Field addition and subtraction branch on their operands, and the owner's
  decoding of its own mask has data-dependent steps.
- Erasure holds only in a program that installs the allocator of `src/wipe.rs`. The simulation keeps
  the validators' master secrets and signing seeds in process-wide caches, which are never erased.
- `Config::trial` does not check that a `Stock` was prepared under the same `Config`, and the
  measurement program panics on arguments out of range.

## How to run

From this directory:

```sh
cargo run --release -- 1000 33      # f = 33 (n = 100), 1,000 orders, every setting; a third argument picks one
cargo test --release                # everything
cargo test --release --lib prep::   # preprocessing alone
```

There are 66 library tests, `tests/erasure.rs` with one, and `tests/conformance.rs` with three. None is
ignored and `scripts/check-all.sh` skips none. The exact view tests (`view_*`,
`mutations_change_the_view`) take most of the time; `hundred_validator_faults` prepares at n = 100.

**`tests/conformance.rs` compares batches with code exported from the Isabelle model, and passes
without comparing anything when that runner is not built.** Against the model as it is,
`openings_are_the_models` fails at the first opening of the fills' block search, which the model does
not have yet (PROOF.md §11.6). `PQTR_CONFORMANCE_REQUIRE=1` makes it
fail instead; `crates/pqtr-conformance/README.md` says how to build the runner. There are no
examples and no benches.

Mutation list: `scripts/mutate.py`, 68 entries, six of them expected to survive for the reason
written there. **It edits the sources in place** and restores each file afterwards, so run it from this
directory in a copy of the repository:

```sh
python3 scripts/mutate.py [--check] [--only NAME[,NAME...]]
```

Whether every entry still names one place in the sources, from the repository root:
`python3 scripts/mutation-sites.py research/function-release-rs/scripts/mutate.py`.
