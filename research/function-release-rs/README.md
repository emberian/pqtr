# function-release

## What it is

A prototype of price-only batch clearing. Traders post limit orders to a sealed batch; n = 3f + 1
validators compute the clearing price and each trader's fill, and at most f of them, acting
together with any traders, learn the price, their own fills and nothing else about the book.

Before any order exists the validators prepare a random order behind every ticket. A trader
reserves a ticket, learns its random order privately from the validators, and posts the difference
to its own order: 94 bytes for a unit order. The validators then hold shares of the order without
anybody having dealt them, search the price by opening signs that depend on the price alone, and
open each fill under a pad that its owner knows.

The crate is a workspace of its own. It uses `pqtr-core` (round transcripts, ML-DSA-65, hashes),
`pqtr-sched` (tickets, reservations, admission, the sealed lane) and libcrux ML-KEM-768.

| File | Holds |
|---|---|
| `src/lib.rs` | configuration, rounds of openings, comparisons, Beaver products |
| `src/clear.rs` | one batch: tickets, answers, orders, price search, fills, certificate |
| `src/mask.rs` | what a ticket holds, the owner's channel, evidence of a wrong answer |
| `src/prep.rs` | preprocessing with identifiable abort and the check of its products |
| `src/prep/couple.rs`, `src/view.rs` | the exact comparison of views on two books |
| `src/net.rs`, `src/world.rs` | messages under signed statements; the chain and the validators' keys |
| `src/wipe.rs` | an allocator that zeroes what it frees |

## What it backs

- Report: `REPORT.md`, dated sections; the last one describes the code as it is.
- Proof: `research/function-release/PROOF.md`. Paper: `papers/clearing-price`.
- The page in `demo/clearing-price` runs this crate in a browser.

## What is real and what is assumed

Real: every message between parties is made, signed or encrypted, checked and counted as the
protocol says, in preprocessing and in the batch. Assumed or modelled:

- All parties run in one process. The network is a function call, and the adversary does what the
  tests' fixtures say.
- Rounds of preprocessing are synchronous: a party with no post in time is left out. That costs
  the batch fault tolerance; it does not cost correct tickets or privacy.
- Randomness is expanded from a seed so that runs repeat. A deployment draws it.
- No consensus runs here. Each validator signs one statement a round on its own; a deployment puts
  the root into its vote.
- Payments for tickets are a counter and nothing settles.

## Running it

    cargo run --release -- 1000 33        # n = 100, 1,000 orders, every setting; a third argument picks one
    cargo test --release                  # about ten minutes; the exact view tests are most of it
    python3 scripts/mutate.py             # in a copy of the repository: it edits the sources

`tests/conformance.rs` compares runs with code generated from the Isabelle model and skips itself
when that runner is not built (`crates/pqtr-conformance`).
