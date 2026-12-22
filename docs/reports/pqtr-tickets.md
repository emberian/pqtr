# pqtr-tickets: ticketed lanes for construction A

2026-12-21. Scope: `crates/pqtr-sched`, plus two additive changes in
`crates/pqtr-core` (Merkle multiproofs; a verification key from bytes).
`Cargo.toml` and `Cargo.lock` are unchanged. Tags:
- [READ]: source read;
- [RAN]: command run, with its result;
- [INFERRED]: my reasoning, not checked by running anything.

This builds the remedy of the L17 report §2.3: non-inclusion privacy for
construction A without identity-based encryption.

## Summary

- **What it does.** A ticketed tag has 2^bits ML-KEM keys per member, one
  per ticket, derived below the tag's node in the member's GGM tree. A
  sender reserves a ticket before the block and seals to that ticket's
  keys. A member releases the minimal set of tree nodes whose leaves are
  the tickets the finalized block lists, then erases the lane. An order
  that was sealed and left out stays sealed, also after every member is
  corrupted [RAN `excluded_tickets_stay_sealed_after_full_corruption`].
- **Release size at 4,096 tickets, 1,024 included, n = 100** [RAN]. A
  prefix: 192 B per member, 19.2 kB for all. A random set: 82.5 kB per
  member on average, 8.2 MB for all. The numbers of nodes and hashes match
  the L17 estimates (§4).
- **Checked without ML-KEM.** A release is verified by hashing alone. The
  unit of evidence, one ticket's seed with its path, is verified with
  bits + d + 3 Keccak-256 calls: 15 at 12 bits in a one-tag schedule.
- **Evidence.** A cover that reaches past the finalized list, a release
  under two outcomes of one lane, a ticket given to two holders, a seed
  that misses its key, and two leaves for one tag are each evidence. Two
  different covers under one tag are *not* evidence, and cannot be (§0.5).
- **Tests.** 12 integration tests and 4 unit tests are new, and one unit
  test in `pqtr-core`. The wire formats are checked against an independent
  Python implementation. 29 mutations, one per mechanism, are all killed on
  the final source; one survived a first pass and is now pinned by the
  test vector (§3).
- **Not built.** The anonymity layer (unlinkable admission keys, anonymous
  reservation, private key fetch), payment for reservations, quorum
  receipts, and any proof (§6).

## 0. Design decisions, and where they leave the L17 short spec

### 0.1 The ticket space is fixed in the tag's leaf, not in `Commitment`

The short spec adds `Commitment.ticket_bits`. I put the space into the
tag's leaf instead, and verifiers take the expected value from the lane's
founding record [READ `src/tickets.rs`, `TicketRelease::verify`].
- One schedule holds ticketed and plain tags. Aggregate tags and clock
  lanes have no use for tickets.
- The registry record, the policy encoding and every existing release are
  byte-identical. The test vector of `tests/protocol.rs` still passes
  [RAN].
- A release claims its space, and a verifier must not derive 2^bits seeds
  on a claim. So `verify` takes the expected space and compares first. The
  space is capped at 2^20.

### 0.2 Two trees per ticketed tag, not one tree over Keccak(ek)

The short spec commits one Merkle root over Keccak(ek_j). With that
layout a verifier who holds a cover node can check it against the root
only by regenerating every key below it, or by being handed one key hash
per released ticket. A prefix of 1,024 tickets would cost 1,024 key
generations per member to check, or 32 kB of hashes in the release
[INFERRED].

So the tag's leaf commits two roots [READ `TicketTable`]:
- a tree over seed leaves H(`ticket-seed-leaf` ‖ j ‖ seed_j);
- a tree over key leaves H(`ticket-key-leaf` ‖ j ‖ H(ek_j)).

A release is checked against the seed tree: derive the released seeds,
fold their leaves with the multiproof. A sender's key is checked against
the key tree. Whether seed_j generates ek_j is the `TicketFraud` question,
which needs key generation, exactly as `FraudProof` does for plain tags.

### 0.3 The leaf format is the plain one

The tag's leaf is the ordinary `slot_leaf(member, tag, x, y)` with
x = H(`ticket-seeds` ‖ bits ‖ seed root) and y = H(`ticket-keys` ‖ bits ‖
key root). `DuplicateSlot` therefore covers ticketed leaves with no
change: a member that publishes keys from one leaf and releases from
another is caught by the existing evidence [RAN
`two_ticket_leaves_for_one_tag_are_evidence`]. A plain `Release` cannot
open a ticketed leaf, because a slot seed is 64 bytes and the preimage of
x is not [INFERRED; RAN: the end-to-end test refuses `publish` and
`release` on a ticketed tag].

### 0.4 `Release` is not folded into `TicketRelease`

The short spec makes `Release` the special case cover = {root}. I kept
`Release` as it is: folding it would change the wire format and the test
vector of every plain release. The two meet at the opening interface
instead. `Access::decrypt`, `decrypt_as`, `check` and `open_branch` take
any `Disclosure`, which a slot seed and a ticket cover both are; a policy
that mixes a ticketed roster with plain ones opens with a list of
`&dyn Disclosure` [RAN `release_is_admitted_only_if_it_regenerates_the_key`].
Releasing a whole space does give the one-node cover [RAN
`release_all_and_release_nothing`].

### 0.5 What "inconsistent covers" can soundly mean

The brief asks for evidence for two inconsistent covers, Keccak-only, like
`Equivocation`. Two different covers under one tag cannot be that
evidence. Anyone who holds an honest release can cut a smaller cover out
of it (`TicketRelease::opening` does, for one ticket), so every honest
member has "released two covers" in the eyes of a verifier who sees only
messages [INFERRED]. Covers are not signed, and signing them would make
the check an ML-DSA verification, not Keccak.

What is sound, and built [READ `src/tickets.rs`]:
- **`TicketOpening`**: one ticket's seed, the sibling path of its seed
  leaf, and the tag's leaf path. Keccak-256 only. It shows that this
  member's key for this ticket is public. Nobody without the seed can make
  one.
- **`ExcludedTicket`**: one opening of a ticket that the finalized list of
  its tag does not contain. This is "a cover inconsistent with the
  finalized list". The verifier supplies the list.
- **`TicketEquivocation`**: two disclosures of one member under two
  outcomes of one lane, each a ticket opening or a plain `Release`. This is
  "two covers for two forks" and needs no chain state.

Both are sound only under the crate's timing rule (release after the local
commit), as `Equivocation` is.

### 0.6 Erasure takes the whole lane

`resolve_tickets` releases the cover and then punctures the lane: every
outcome, hence every ticket node, included ones too (they are public by
then). The short spec keeps ancestors of released nodes; there is no later
use for them here, and the stolen state is then simply empty for the lane
[READ `Master::resolve_tickets`].

### 0.7 An opener does not check the multiproof

An opener admits a member's release for ticket j only if a cover node
reaches j and the seed it derives regenerates the exact key in the policy,
which the sender checked against the member's root. That comparison is the
binding check, and it is the short spec's item 4. The multiproof is for
whoever must judge a release without the keys: a validator counting
releases, and anyone extracting evidence [READ `Disclosure for
TicketRelease`, `Access::admit`].

A sibling lane added `Disclosure::pair_at` to `admit` while this lane ran
(a disclosure that carries a decapsulation key). The byte comparison
against the policy's key is unchanged and is what mutation
`admit-without-key-match` removes.

### 0.8 Reservation

[READ `src/reservation.rs`]
- A ticket is held by the Keccak hash of an admission key, not by an
  account. Admission keys are ML-DSA-65 from `pqtr_core::sig`, the only
  signature in the workspace. A one-time hash-based key fits the same
  32-byte holder.
- `TicketBook` is a model of the chain's state for one ticketed tag, in
  the way `Resolver` is for lanes. It assigns the lowest free ticket,
  refuses a second assignment, admits a cell only under the reservation on
  record, and admits one cell per ticket.
- A `Cell` is valid if its key hashes to the holder, the key signed
  (reservation, ciphertext), and every roster of the ciphertext with the
  reservation's tag names that ticket.
- A `Receipt` is an assigner's signature on a reservation. Two receipts
  for one ticket with different holders are `DoubleAssignment`.

### 0.9 Changes outside the crate

`pqtr_core::merkle` gained `Tree::multiproof`, `multiproof_root` and
`multiproof_path`, and `pqtr_core::sig::VerifyKey` gained `from_bytes`.
Both are additive, and each file was edited under the lanes' file lock.

## 1. What was built

| Mechanism | Where |
|---|---|
| Ticket commitments | `Master::commit_ticketed`, `TicketTable`, `Epoch::publish_ticket` |
| Sealing to ticket keys | `Roster::ticketed`, `Access::ticket_threshold`, `sealed_to` |
| Release | `cover`, `Master::ticket_release`, `TicketRelease::{verify, verify_exact}` |
| Opening | `Disclosure`, `TicketRelease::seed`, `Access::admit` |
| Erasure | `Master::resolve_tickets` |
| Evidence | `TicketOpening`, `ExcludedTicket`, `TicketEquivocation`, `TicketFraud`; `DuplicateSlot` unchanged |
| Reservation | `Reservation`, `Receipt`, `DoubleAssignment`, `Cell`, `TicketBook` |

The wire contract is in the crate README under "Tickets". The README also
gains a section on what ticketed lanes rest on and do not give, with a
compiled example [RAN `cargo test --release -p pqtr-sched --doc`: 2 pass].

**Cross-implementation check** [RAN]. `research/vectors.py` derives a
schedule with a ticketed tag (8 tickets), a release for tickets {2, 3, 5},
an opening and a published key, using hashlib, PyCryptodome and kyber-py.
I wrote it from the README text. The Rust bytes matched on the first run:
root, 325-byte release, 311-byte opening, 1,431-byte key. The test
`ticket_vector` pins the four hashes and checks that no single changed
byte of the release or the opening verifies.

## 2. Tests

[RAN `cargo test --release -p pqtr-sched --lib --test tickets --test
protocol --test extensions` on the final source on x86-64 Linux: 29 unit
tests (one of them a sibling lane's, for its decapsulation-key opening),
12 in `tickets`, 11 in `protocol`, 9 in `extensions`. Each count is the
number of tests the target holds. The unit tests and `tickets` also pass
on arm64 macOS; there `protocol` and `extensions` were last run before the
release speed-up, which they do not exercise.]

Integration, `tests/tickets.rs`:
- `ticketed_lane_end_to_end`. Three orders, the block takes two. Releases
  verify, round-trip, and open exactly the included orders with any 3 of
  4 members.
- `excluded_tickets_stay_sealed_after_full_corruption`. See §5.
- `cover_never_derives_a_non_included_ticket`. 45 sets in a 64-ticket
  space (40 pseudorandom with 3 to 58 tickets, 5 structured) against a
  real master. For every ticket, a seed follows from the
  release if and only if the ticket is included, and each such seed
  regenerates the published key.
- `release_is_admitted_only_if_it_regenerates_the_key`. A changed node,
  another member's release under this member's name and another lane's
  release are skipped; the good ones still open. A mixed policy opens with
  a ticket cover and a slot seed together.
- `marked_key_is_refused`. A key of the server's own making, another
  ticket's key, another member's key, and a changed path, seed commitment
  or ticket space each refuse the roster.
- `cell_admission_binds_holder_ticket_and_ciphertext`. Eleven ways to
  enter a block under a ticket one does not hold, or with a ciphertext
  that is not the ticket's, are refused.
- `double_assignment_is_evidence`. The book refuses a second holder. Two
  signed receipts are evidence. The test then shows the harm on a chain
  that honoured the second receipt: the first holder's excluded order
  opens.
- `over_release_and_fork_release_are_evidence`. A cover that reaches one
  extra ticket gives an `ExcludedTicket`; openings under two outcomes give
  a `TicketEquivocation`, ticket against ticket and ticket against seed.
- `honest_member_is_never_framed`. From an honest member's release and
  keys: every opening that exists is of an included ticket; an opening
  relabelled as any excluded ticket fails (each of 7 openings against each
  of 9 excluded tickets); changed seeds, paths, key commitments and spaces
  fail; openings under one tag or two lanes are not an equivocation; no
  fraud proof and no duplicate leaf can be made.
- `release_all_and_release_nothing`, `default_space_prefix_and_scattered`
  (4,096 tickets), `ticket_vector`.

Unit, `src/tickets.rs`:
- `cover_is_exact_minimal_and_canonical`. All 65,535 non-empty subsets of
  a 16-ticket space. The cover reaches exactly the subset, has the fewest
  nodes possible (counted by a separate recursion), and is the one
  accepted form; a split node, a repeated node and two swapped nodes are
  refused.
- `seeds_that_miss_their_keys_are_fraud`,
  `two_ticket_leaves_for_one_tag_are_evidence`,
  `ticket_names_are_canonical`.

`pqtr-core`: `multiproof_matches_paths` checks multiproofs against single
paths for trees of 1 to 33 leaves, including odd widths [RAN].

I ran the crate's other test targets because the opening path and `Epoch`
changed under them. I did not run the benches.

## 3. Mutations

`research/mutate_tickets.py` applies each mutation in place, runs the unit
tests and `tests/tickets.rs`, lists the failing tests, restores the file
and compares it byte for byte. In a git tree it refuses to start if the
sources differ from git.

**Result** [RAN]. All 29 mutations are killed on the final source
(commit 42b148e), in one pass run in a synced copy of the tree with a
build directory of its own.

| Mutation | Removes | Killed by |
|---|---|---|
| `no-erasure` | resolve_tickets erases the lane after releasing | `excluded_tickets_stay_sealed_after_full_corruption`, `release_all_and_release_nothing` |
| `erase-tag-only` | the erasure takes the lane's other outcomes with it | `excluded_tickets_stay_sealed_after_full_corruption` |
| `cover-half-full` | a cover node is emitted only for a fully included subtree | `cover_never_derives_a_non_included_ticket`, `default_space_prefix_and_scattered`, `honest_member_is_never_framed`, `master::tests::ticket_cover_and_puncture`, and 2 more |
| `cover-root` | the cover is minimal (here: the whole space whenever anything is included) | `cell_admission_binds_holder_ticket_and_ciphertext`, `cover_never_derives_a_non_included_ticket`, `default_space_prefix_and_scattered`, `double_assignment_is_evidence`, and 10 more |
| `release-unchecked-master` | a master checks its cover against the schedule before publishing | `release_all_and_release_nothing` |
| `release-verify-no-proof` | a release is checked against the committed seed tree | `release_all_and_release_nothing`, `release_is_admitted_only_if_it_regenerates_the_key`, `ticket_vector` |
| `release-verify-claimed-space` | a release is checked in the lane's ticket space, not the one it claims | `ticketed_lane_end_to_end` |
| `release-verify-any-cover` | verify_exact requires the cover of the finalized list | `over_release_and_fork_release_are_evidence`, `ticketed_lane_end_to_end` |
| `cover-not-canonical` | a cover with two nodes their parent would replace is refused | `tickets::tests::cover_is_exact_minimal_and_canonical` |
| `key-fetch-no-path` | a fetched ticket key is checked against the member's root | `marked_key_is_refused` |
| `key-fetch-any-ticket` | a fetched key must be the key of the ticket asked for | `marked_key_is_refused` |
| `admit-without-key-match` | a disclosure is admitted only if its seed regenerates the policy's key | `envelope::tests::mismatched_leaf_is_fraud`, `opening::tests::a_decapsulation_key_opens_its_position_and_no_other`, `release_is_admitted_only_if_it_regenerates_the_key`, `tickets::tests::seeds_that_miss_their_keys_are_fraud`, and 1 more |
| `header-omits-ticket` | the policy and the header name the ticket | `cell_admission_binds_holder_ticket_and_ciphertext`, `double_assignment_is_evidence`, `excluded_tickets_stay_sealed_after_full_corruption`, `release_is_admitted_only_if_it_regenerates_the_key`, and 1 more |
| `opening-no-path` | a ticket opening is checked against the member's root | `honest_member_is_never_framed`, `ticket_vector` |
| `seed-leaf-unbound` | a seed leaf names its ticket (the path position still binds it) | `ticket_vector` |
| `excluded-any-opening` | over-release evidence needs a verified opening | `honest_member_is_never_framed`, `over_release_and_fork_release_are_evidence` |
| `excluded-any-ticket` | over-release evidence needs a ticket outside the finalized list | `cover_never_derives_a_non_included_ticket`, `honest_member_is_never_framed`, `over_release_and_fork_release_are_evidence` |
| `equivocation-any-tags` | fork evidence needs two outcomes of one lane | `honest_member_is_never_framed`, `over_release_and_fork_release_are_evidence` |
| `fraud-any-key` | a fraud proof's key hash is the one committed for the ticket | `honest_member_is_never_framed`, `tickets::tests::seeds_that_miss_their_keys_are_fraud`, `tickets::tests::two_ticket_leaves_for_one_tag_are_evidence` |
| `double-reserve` | a ticket has one holder | `double_assignment_is_evidence` |
| `admit-any-holder` | a cell enters only under the reservation on record | `cell_admission_binds_holder_ticket_and_ciphertext`, `double_assignment_is_evidence` |
| `cell-unsigned` | the holder's key signs the ciphertext | `cell_admission_binds_holder_ticket_and_ciphertext` |
| `cell-any-key` | the signing key is the reservation's holder | `cell_admission_binds_holder_ticket_and_ciphertext` |
| `cell-other-ticket` | the ciphertext names the cell's ticket and no other of the tag | `cell_admission_binds_holder_ticket_and_ciphertext` |
| `cell-unnamed` | the ciphertext names the cell's tag at all | `cell_admission_binds_holder_ticket_and_ciphertext` |
| `two-cells-one-ticket` | one cell per ticket | `cell_admission_binds_holder_ticket_and_ciphertext` |
| `admit-after-close` | no cell enters after the block is closed | `cell_admission_binds_holder_ticket_and_ciphertext` |
| `double-assignment-same-holder` | double assignment needs two holders | `double_assignment_is_evidence` |
| `double-assignment-one-signature` | both receipts carry the assigner's signature | `double_assignment_is_evidence` |

**How the four required properties map onto it.**
- *Excluded tickets stay sealed after a full corruption:* `no-erasure`,
  `erase-tag-only`.
- *A cover never derives a non-included ticket:* `cover-half-full`,
  `cover-root`.
- *An honest member is never framed:* `opening-no-path`,
  `excluded-any-opening`, `excluded-any-ticket`, `equivocation-any-tags`,
  `fraud-any-key`.
- *Double assignment is evidence:* `double-reserve`,
  `double-assignment-same-holder`, `double-assignment-one-signature`.

**What the runs taught.**
- *One survivor on the first pass.* `seed-leaf-unbound` survived a first
  pass of 27 mutations: no test noticed a seed leaf that does not name its
  ticket. The index in the leaf is redundant for soundness, because the
  leaf's position in the tree already fixes the ticket [INFERRED]. It is
  now pinned by `ticket_vector` alone, as a wire-format fact. I kept the
  field, as `slot_leaf` keeps the member and the tag.
- *Two added afterwards.* `release-verify-claimed-space` and
  `admit-after-close` were written after the first pass, for checks the
  first list had no mutation for.
- *Two false survivors, and the runner fix.* A rerun reported
  `seed-leaf-unbound` and `admit-after-close` as survived. Both runs fell
  in three minutes in which another crate's manifest was broken and no
  cargo command in the workspace loaded; cargo ran nothing, and the runner
  took "no failed test" for a pass. The runner now calls a mutation
  survived only if cargo succeeded and both test targets reported a
  passing result, and reports a cargo failure or a stale test binary as
  such.
- *Where to run it.* Mutating the shared working tree needs every other
  lane to stay out of the crate, and a build directory shared with other
  trees hands them mutant artifacts. Two of my probe runs did exactly
  that for about twenty minutes before I rebuilt the crate there. The
  runner's header now says to run it in a private copy, which is what the
  final pass did.

## 4. Measurements

[RAN `cargo run --release -p pqtr-sched --example ticket_sizes`.] M = 4,096
tickets, n = 100 members, threshold 67. Every member really commits and
releases; sizes are lengths of encoded messages and are identical for all
members. A release is 91 + 37·nodes + 32·(hashes + d) bytes, with d = 0
here because each schedule holds one tag.

**Shape over 1,000 random draws** (min / mean / max):

| Included set | Cover nodes | Proof hashes | Bytes per member |
|---|---|---|---|
| prefix of 1,024 | 1 | 2 | 192 |
| prefix with 1 hole | 1 / 11.0 / 11 | 2 / 12.0 / 12 | 192 / 881 / 882 |
| prefix with 8 holes | 36 / 50.7 / 57 | 15 / 16.0 / 16 | 1,903 / 2,479 / 2,712 |
| prefix with 32 holes | 115 / 136.6 / 153 | 35 / 37.5 / 38 | 5,466 / 6,346 / 6,968 |
| random 256 of 4,096 | 236 / 248.1 / 255 | 779 / 836.0 / 881 | 33,862 / 36,024 / 37,681 |
| random 1,024 of 4,096 | 866 / 892.3 / 927 | 1,487 / 1,543.0 / 1,607 | 79,877 / 82,483 / 85,590 |
| random 2,048 of 4,096 | 1,420 / 1,470.7 / 1,511 | 1,418 / 1,470.2 / 1,521 | 98,266 / 101,555 / 104,337 |

A "prefix with h holes" is the first 1,024 + h tickets with h of them left
out at random, so 1,024 are included.

**One draw, all 100 members:**

| Included set | Nodes | Hashes | B per member | B at n = 100 | Release ms | Verify ms |
|---|---:|---:|---:|---:|---:|---:|
| prefix of 1,024 | 1 | 2 | 192 | 19,200 | 4.2 | 3.9 |
| prefix, 1 hole | 11 | 12 | 882 | 88,200 | 4.3 | 3.8 |
| prefix, 8 holes | 53 | 16 | 2,564 | 256,400 | 4.7 | 4.0 |
| prefix, 32 holes | 136 | 38 | 6,339 | 633,900 | 5.9 | 4.0 |
| random 1,024 of 4,096 | 883 | 1,546 | 82,234 | 8,223,400 | 17.7 | 4.1 |
| random 256 of 4,096 | 248 | 810 | 35,187 | 3,518,700 | 5.2 | 1.4 |
| random 2,048 of 4,096 | 1,455 | 1,472 | 101,030 | 10,103,000 | 29.4 | 7.3 |
| all 4,096 | 1 | 0 | 128 | 12,800 | 16.0 | 15.5 |

The two time columns are per member and come from the third run described
under "Timings". The byte columns were identical in all three runs.

**Contiguous against random.** For the same 1,024 included tickets a
random set costs 430 times the bytes of a prefix. Tickets are therefore
issued lowest first (`TicketBook::reserve`), so that a block which takes
what was reserved releases a prefix. One order left out of it adds ten
nodes and ten hashes, 0.7 kB, to every member's release; with 32 left out
the cost per order falls to 0.2 kB.

**Against the L17 estimates.**
- Random: L17 has "about 892 nodes (28.5 KB) plus about 49 KB of
  multiproof". Measured: 892.3 nodes and 1,543 hashes on average, which is
  28.6 kB of node values and 49.4 kB of hashes. The encoding adds 5 bytes
  of position per node (4.5 kB), which a verifier who holds the ticket
  list could recompute. I kept them so that a release stands alone.
- Prefix: one node and two hashes, as estimated.
- Holes: 11, 50.7 and 136.6 nodes against L17's "about 11, 50 or 137".
- Ciphertext: 112,205 B for 32 B of plaintext, 5 B more than a plain tag's
  112,200 B (the ticket's bits and index in the header).

**Other sizes.**
- A ticket key with its paths: 1,655 B, so a sender fetches 165.5 kB for
  n = 100.
- A cell adds 5,339 B to its ciphertext: the reservation (78), the
  ML-DSA-65 key (1,952) and the signature (3,309) [READ; not measured].
- A ticket opening: 535 B.
- A member's public table for one ticketed tag: 4,096 keys, 4.85 MB
  [INFERRED from 1,184 B per key].
- Master state: 67 B before the slot, 13.4 kB after `resolve_tickets` (200
  co-path nodes from puncturing one lane, as for plain lanes).

**Timings.** Three single runs of the example, none on a quiet machine:
two on an arm64 laptop at a load average near 90 on 12 cores, and one on
an x86-64 machine (Ryzen AI 9 HX 370, 24 threads) at a load average near
48. Read them as upper bounds of unknown slack; the last digits mean
nothing.

| Step | arm64, two runs | x86-64 |
|---|---|---|
| Commit one ticketed tag (4,096 key generations, two trees), per member | 144 ms, 212 ms | 152 ms |
| Check 100 fetched ticket keys | 2.5 ms, 8.1 ms | 1.6 ms |
| Seal 32 B to 100 members | 2.9 ms, 2.2 ms | 4.6 ms |
| Open with 67 ticket releases | 5.5 ms, 4.3 ms | 8.4 ms |
| Release 1,024 random tickets, per member | 222 ms, 24 ms | 17.7 ms |
| Verify that release, per member | 3.7 ms, 4.1 ms | 4.1 ms |

The first arm64 run walked from the master root for every cover node,
which is the 222 ms; the release now walks from the tag's node. Verifying
a release costs one SHAKE256 call per internal node below the cover and
two hash calls per released ticket, so it grows with the number of
tickets released and not with the number of nodes: 15.5 ms for all 4,096.
L17 assumed 25 µs per key generation, 0.1 s per member and slot; the
commit above, which also builds two trees, is 35 to 52 µs per ticket.

## 5. The cold question

*An order was sealed to a reserved ticket and the block left it out. What
does an adversary learn, and when?*

**From what is public.** The releases contain the cover of the included
set. No cover node is an ancestor of the excluded ticket's leaf, so no
release derives its seed [RAN: exhaustively for the cover function on 16
tickets, and against a real master on 64]. The multiproof holds hashes of
hashes of excluded seeds. The public tables hold the excluded ticket's
encapsulation keys and seed-leaf hashes. Secrecy then rests on GGM
pseudorandomness from SHAKE256, preimage resistance of Keccak-256 on a
64-byte pseudorandom seed, ML-KEM-768 and the threshold [INFERRED].

**After corrupting every member, post-finality** [RAN]. The test takes
every master's exported state after `resolve_tickets` and tries four
releases with each: the excluded ticket, the included set again, the whole
space, and the excluded ticket's index on the lane's other outcome. All
return `Punctured`. The excluded order does not open with everything the
adversary then holds. The next lane's tickets are still derivable: the
stolen state opens the future, not the resolved past.

**Before the erasure.** Copies of T masters taken before the release open
the excluded order; T − 1 do not [RAN, same test]. A member that never
erases is in this case for ever.

**Through the chain.**
- A ticket listed with someone else's cell releases its keys. The
  admission rule prevents it; a double assignment defeats the rule and is
  evidence [RAN].
- A member whose cover reaches past the list publishes its own share of
  the excluded order's secrecy, and with it an `ExcludedTicket` [RAN].
  T such members open the order. That is the threshold assumption, now
  with evidence attached.

**What everyone learns regardless.** Which tickets were reserved, by which
admission keys, which were included, and that a ciphertext for an excluded
ticket existed if it was ever broadcast.

## 6. What is open

**Unproven.**
- There is no proof. The claim to prove is selective-opening flavoured:
  the adversary sees all keys, chooses the included set adaptively, gets
  the cover and later every punctured state. GGM gives this with a loss of
  the ticket-space size per member by guessing the challenge ticket
  [INFERRED]. The seed-leaf hashes need a random-oracle or
  one-wayness-on-pseudorandom-input argument that I have not written.
- Soundness of the evidence rests on the timing rule, which the library
  cannot enforce.

**Not built.**
- **Sender anonymity** (L24 §1.1 channel 6, §5.4). The reservation, the
  ticket in the header and the admission key are public and linkable.
  Unlinkable admission keys, reservations that travel as anonymously as
  the cell, and a private fetch of one ticket's keys are not here. L24
  sizes the private fetch as workable to about a thousand tickets per slot
  and too heavy at four thousand; nothing in this lane changes that.
- **Paying for a reservation.** `TicketBook::reserve` charges nothing, so
  anyone can exhaust a slot's tickets. The transcript audit's S12 records
  the answer (the receipt is funded); the charge belongs where the chain
  calls `reserve`.
- **Quorum receipts.** A `Receipt` has one signer. The early admission
  rule ("a receipt from an acknowledgment quorum before the freeze") needs
  a set of them and a freeze height. `DoubleAssignment` already names each
  signer that signs both sides.
- **A small admission signature.** ML-DSA-65 costs 5.3 kB per cell. L24
  §5.2 prices a one-time hash-based key at 0.3 to 2.1 kB.
- **Key-table availability.** Senders and openers need the n keys of a
  ticket with paths; an opener needs all n to re-encrypt the wraps, also
  for members that did not release. Who serves 4.85 MB per member and tag
  is not addressed.
- **Mixed evidence at the chain.** `ExcludedTicket` needs the finalized
  list; the `Resolver` model does not carry ticket lists, and `TicketBook`
  is not wired into it.
- **Compact wraps** (L17 §1.4). A per-key well-formedness proof times
  4,096 keys per tag is not sized.

**Smaller points.**
- `Release` and `TicketRelease` stay two wire types (§0.4).
- Cover positions could be dropped from the release for 13% of a random
  release's bytes, at the price of a release that cannot be read without
  the ticket list.
- A policy that names two tickets of one tag for one member opens only the
  first with one release in the list; I know no use for such a policy.
- `mutate_tickets.py` pattern-matches source text. It reports a mutation
  whose text has moved as stale and does not guess.
- Rogue keys are untouched, as L17 says: a member can still commit a copy
  of another member's key and make `Access::new` refuse the pair.

## Commits

On `dev`, unsigned, not pushed:
- `83ae944` pqtr-core: Merkle multiproofs
- `8583983` pqtr-core: verification keys from bytes
- `8349f37` pqtr-sched: ticketed lanes
- `bde1f3f` pqtr-sched: ticket vector, mutation runner, measurements, README
- `42b148e` pqtr-sched: the ticket mutation runner needs positive evidence
  for a survival
- this report
