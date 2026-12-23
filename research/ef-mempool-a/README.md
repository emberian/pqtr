# ef-mempool-a

## What it is

A prototype of an encrypted mempool in the shape of G. Herold's sketch for Ethereum (ethresear.ch
topic 26040), with the committed ML-KEM-768 key schedules of `crates/pqtr-sched` (construction A)
in place of the threshold identity-based encryption the sketch assumes.

In the sketch a ticket lands in block B[n]; only then does the sender encrypt, to the hash of
B[n]; a timeliness committee votes per ticket on whether it saw the encrypted transaction; B[n+1]
commits the bitfield `etx_seen`; a release committee then gives out a key, and B[n+2] carries the
key and the decrypted transactions. Here each committee member commits, alone and ahead of time,
one ML-KEM key per (slot, ticket index). The sender seals a 32-byte key to t of the N members
under those keys, and a member releases for the seen tickets once it holds B[n+1] as confirmed,
then erases what it held for the slot.

Keys fixed before a block exists are shared by two blocks of one proposer in one slot. The crate
builds six ways to bind a ciphertext to a fork (`src/lib.rs`): keys per slot with a refusal rule
(`slot`), keys per ticket fetched from each member (`ticketbound`), a pad per ciphertext
(`shares`), private delivery of a symmetric key per member with 32 bytes per member in the
public ciphertext (`private`), code-indexed slot keys (`slot`, `Member::indexed`), in which
each member's key for a block is the symbol of a Reed–Solomon codeword of the block hash at the
member's position, so that two blocks of one slot share at most k − 1 members' keys and the twin
stays closed for every t ≥ f + k (REPORT.md §2.7), and Construction S lattice TIBE
(`srpw_mempool`, `tests/srpw.rs`) with sum-of-3-ternaries mask, Reed–Solomon challenge indexing,
Row (ii) directory-free validator verification (32-byte per-validator epoch roots, 0 bytes and
0 consumed pairs on empty slots), and the prepaid-gas 1-keyset-per-slot `Void` dispute rule. In the first two a member releases seeds, and its leaves commit a
hash of each seed. In the last two a member decapsulates what senders chose and never releases a
seed; its lanes are of `pqtr-sched`'s sealed kind, whose leaves commit the keys and no function
of a seed (`Member::sealed`; REPORT.md §8).

The parties are the N committee members, senders who hold tickets, block proposers, the
timeliness committee, and validators who check a block's keys. A separate workspace: nothing in
`crates/` depends on it.

## What it backs

- Report: `research/ef-mempool-a/REPORT.md` (§1 to §6: the mapping and the first three bindings;
  §7: private delivery).
- Paper: `papers/silent-release/main.tex`, section "An encrypted mempool for Ethereum", and the
  row "Mempool prototype, all bindings" of its table of tests.
  `papers/silent-release/OUTLINE-NOTES.md` ("§5 Encrypted mempool") maps each claim of that
  section to a section of the report.

It uses `pqtr-sched` (masters, commitments, rosters, the envelope, ticketed lanes, one-time ticket
keys, `Resolver`) and `pqtr-core` (hashes, Merkle trees, body encryption, ML-DSA-65)
(`Cargo.toml`).

## What is real and what is assumed

Real (computed and checked by this code):

- Every member's keys are ML-KEM-768 keys from libcrux, generated and committed through
  `pqtr-sched`; senders encapsulate and members decapsulate with them. Members sign refusals,
  pads, stamps, holdings and responses with ML-DSA-65, proposers sign block headers with it, and a
  ticket's holder signs with the one-time hash-based key of `pqtr-sched`.
- The release predicate of a member and the erasure that follows a release, a void, a rejected
  payload and finality (`Member::act`, `Member::judge` in `src/slot.rs`; REPORT.md §1.3).
- A ticket whose bit is not set stays sealed, and after the release no member can derive its key
  (REPORT.md §0 item 2; tests `a_ticket_that_was_not_seen_stays_sealed`,
  `a_ticket_that_was_not_seen_is_never_answered`).
- An opener rebuilds the ciphertext from the recovered key and compares, so a sender cannot make
  openers disagree (`a_sender_cannot_split_openers`).
- In `private`: the six checks a member makes before it stores a delivered key (REPORT.md §7.2),
  the rule that a bit may be set only for a ticket that enough members signed as held (§7.4),
  opening with and without Merkle paths (§7.5), and the evidence objects with their verification
  (§7.6).
- The twin-block leak under slot keys is shown, not hidden
  (`two_blocks_in_one_slot_share_their_keys`), and each of the other bindings is tested against it.
  The code-indexed binding is tested at N = 128 against a proposer that searches 2048 × 2048
  candidate pairs for the most agreement and corrupts f = 42 members after seeing them
  (`tests/indexed.rs`); the same adversary opens the twin under slot keys.
- Sizes are lengths of encoded messages from runs in which every member commits, seals and
  releases (`examples/sizes.rs`, `examples/private.rs`; `out/sizes.txt`, `out/private.txt`).

Assumed, simulated or left out:

- The chain is a toy. "Nothing here is consensus: a test decides which blocks exist, which head
  each party follows and which blocks it holds as confirmed" (`src/chain.rs`). There is no fork
  choice, attestation, gossip, gas or opening of a ticket commitment, and "confirmed" is an input
  (REPORT.md §5.1, §6).
- Test sizes are m = 7 members, t = 5, a timeliness committee of 10 and a 4-ticket space
  (REPORT.md §5.1). Figures at N = 128 that are not in `out/` are arithmetic
  (`scripts/costs.py`) or inferred, and the report tags them so.
- Nothing is proved (REPORT.md §6, §7.10). The pads and private delivery need IND-CCA security of
  ML-KEM, because a member decapsulates what a sender chose; that is argued, not proved (§2.5,
  §7.2).
- Under slot keys the twin block is closed by a rule, not by cryptography, and the rule holds only
  if N - t + 1 members learn of both blocks before they release (REPORT.md §2.3).
- Before a member erases, every sealed-ticket claim rests on members not giving out what they
  hold: copies of t members' states open the ticket (REPORT.md §5.2, §7.3). Erasure is what an
  honest member does; nothing attests it.
- Evidence against a member that released for a losing block is only as final as the confirmation
  the member acted on (REPORT.md §4.4, §4.5).
- Key availability is not built: who serves N keys per ticket to a sender within half a slot, and
  for slot keys the keys of silent members to validators (REPORT.md §6, §7.10). Nor are the N
  point-to-point deliveries per transaction, rate limits for failed deliveries, a margin for
  differing views of the holdings, or two valid encrypted transactions for one ticket (§7.10).
- The envelope of `shares` is a toy of its own (bytewise Shamir over GF(2^8), at most 255
  members), and the envelope of `private` is this crate's, not `pqtr-sched`'s
  (`src/shares.rs`; REPORT.md §7.10). In `ticketbound` the window's secret is the ML-KEM seed of
  the window's tag used as a hash key (REPORT.md §5.1).
- Times in the report are from one run on a loaded machine and are upper bounds (REPORT.md §6).

## Whether it describes the current scheme

It is an application built on construction A as `pqtr-sched` has it, through a path dependency; it
generates no threshold key and derives no z. REPORT.md records its tests and mutations against
`pqtr-sched` at commits `9e8804f` and `af18f17` (§7). `src/slot.rs` was changed once after that to
follow `pqtr-sched`, and the report records no run since. The fifth binding (code-indexed slot keys,
REPORT.md §2.7) was added on 2026-12-22 against `pqtr-sched` at `caab329`; its tests, sizes and the
full mutation run of that day are in `tests/indexed.rs`, `out/sizes.txt` and `out/mutations.txt`.

## How to run

From the repository root:

```sh
cargo test --manifest-path research/ef-mempool-a/Cargo.toml --release
```

Unit tests in `src/`, and `tests/flow.rs` (slot keys), `tests/indexed.rs` (code-indexed slot keys,
at N = 128), `tests/private.rs`, `tests/shares.rs`, `tests/ticketbound.rs`. All but
`tests/indexed.rs` run at the toy sizes above; none is marked `#[ignore]`.

Examples:

```sh
cargo run --manifest-path research/ef-mempool-a/Cargo.toml --release --example sizes
cargo run --manifest-path research/ef-mempool-a/Cargo.toml --release --example private -- 16 128
```

`sizes` prints a table of encoded sizes for the slot, ticket-bound and pad bindings at 16 to 512
members, with a line of times per size, then one for the code-indexed binding at 128, 256 and 512. `private` prints the sizes and times of the
private-delivery variant; without arguments N is 16, 128, 256 and 512, and its header warns that
2048 takes about t times N signature checks. `python3 -I scripts/costs.py` (from the crate
directory) is arithmetic on those sizes; its saved output is `out/costs.txt`.

Mutation list: `research/ef-mempool-a/scripts/mutate.py`, 62 mutations, each of which removes one
mechanism and names the test that must then fail. Run it from the crate directory:

```sh
cd research/ef-mempool-a && python3 -I scripts/mutate.py [--only NAME,...] [--release]
```

It edits one source file in place per mutation, runs `cargo test` filtered to the named test,
restores the file and compares it byte for byte. A mutation whose text is not found exactly once
is reported `STALE` and one that does not compile `BROKEN`; neither counts as killed. When it ends
it removes this crate's build products. Do not edit the sources while it runs. The saved output of
the last recorded run is `out/mutations.txt` (62 of 62 killed).
