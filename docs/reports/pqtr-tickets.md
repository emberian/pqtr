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

## Round 2, 2026-12-21: the lane, the admission rule, one-time keys

Items 1 to 3 of the coordinator's list after ember's "good start, need to
improve". Items 4 to 6 (bandwidth, anonymity, proof sketch) belong to a
parallel lane. Tags as above.

### R2.1 Release only on a committed decision, and the book in the lane

**What changed** [READ `src/lanes.rs`, `src/master.rs`].
- `Resolver` separates applying a block (`submit`, `tick`, and the new
  `request`, `acknowledge`, `admit_cell`) from committing it (`commit`).
  A block at a committed height is refused, and commits only move forward.
- `Resolver::decision(kind, lane)` returns a `Decision` only for an
  outcome whose admitting block is committed locally, and `NotDecided`
  while that block is still being voted on.
- `Master::resolve` and `Master::resolve_tickets` take a `&Decision` and
  nothing else. The timing rule of §0.6 and the README is now enforced by
  the lane. `Master::release` and `Master::ticket_release` stay public as
  the primitives (what a holder of the state can publish); the release
  rule is the `resolve` pair.
- A ticketed lane is founded with `Resolver::found_ticketed(lane,
  resolution, bits, admission)`; the founding digest covers all three.
  The book is the lane's state: tickets per (outcome, index), cells per
  ticket, no cell or reservation once the outcome is admitted. The
  standalone `TicketBook` is gone.
- The decision carries the admitted outcome's ticket list.
  `Resolver::verify_excluded` checks over-release evidence against it end
  to end. It also takes an opening of any ticket of an outcome that lost,
  which is evidence by itself: an honest member releases only the decided
  tag.

**Tests** [RAN]. `resolution_lanes` gains the commit gate (no decision
before the commit, none for an uncommitted later block, no block at a
committed height, no backwards commit). `excluded_ticket_end_to_end`:
evidence refused before the decision, accepted after it for a reserved
ticket without a cell and for a ticket of the losing outcome, refused
against another member's record, for listed tickets, for an unknown lane
and for a plain lane. Every other ticket test now gets its list from a
decision.

### R2.2 The admission rule: funded, signed, quorum receipt before the freeze

**Order.** request, then receipt, then cell [READ `src/reservation.rs`].
1. `Resolver::request(height, reservation, reference, funding)`: before
   the freeze, for a ticket nobody holds, the chain charges the reference
   through the `Funding` trait (the chain implements it) and then holds
   the ticket. A refused request is not charged. `Resolver::next_free`
   gives the lowest free ticket, so tickets still go out in order.
2. `Resolver::acknowledge(height, receipt)`: a `Receipt` of at least t of
   the lane's m acknowledgers (2t > m, required at founding), ML-DSA-65
   signatures in ascending signer order over (reservation, funding
   reference, height), dated before the freeze and no later than the block
   that records it, for the holder and the funding on record.
3. `Resolver::admit_cell(height, cell)`: only for an acknowledged hold.

**The first ordering was wrong, and the tests showed it.** I first had
acknowledgers sign before the chain charged. An honest acknowledger
refuses a second holder for a ticket it has acknowledged, so an
acknowledgment that costs nothing locks the ticket in that acknowledger's
view: anyone could freeze a lane's tickets without paying. Charging at the
request closes it: everything that holds a ticket has paid, and
exhausting a lane costs 2^bits charges [RAN
`reservations_cost_their_tickets`].

**Double assignment.** Two receipts for one ticket and two holders each
hold a quorum, and quorums intersect, so some acknowledger signed both.
`DoubleAssignment::verify` returns exactly those acknowledgers [RAN: with
acknowledgers 1, 2, 3 signing a second holder after 0, 1, 2 signed the
first, it names 1 and 2]. The harm is still shown: on a chain view that
holds the second reservation, the first holder's excluded order opens.

**Tests** [RAN]. `admission_rule_quorum_freeze_funding`: unpaid, reused
and already-held requests; a held but unacknowledged ticket admits no
cell; receipts that are short, repeat a signer, are unsorted, name a
signer outside the roster, carry a bad signature, another date or another
funding reference; a valid receipt for another holder or funding; a
receipt dated after its block; at the freeze, an honest acknowledgment, a
receipt dated at the freeze, and any request or receipt in a block at the
freeze; and founding records whose quorums need not meet.

### R2.3 One-time hash-based admission keys

**Construction** [READ `src/ots.rs`; grounded in Hülsing, Kudinov, Ronen,
Yogev, SPHINCS+C, §3 (WOTS+C), paperbin copy]. WOTS+C with 24-byte chain
values, w = 256, 24 chains, and digest digits whose sum is fixed at 3,060.
The fixed sum is what replaces the checksum: among digit vectors with one
sum, the only one that is at least d everywhere is d itself, so a forger
needs a second (salt, message) with the same digest or a chain inversion.
Every chain step is tweaked by the key's public seed, the chain and the
position. The holder is a Keccak commitment to the public seed and the 24
chain ends, and the verifier rebuilds it, so no public key travels. A
`OneTimeKey` is consumed by signing. pqtr-tickets-2 builds its admission
spend (`mint.rs`) on the same primitive.

**Security level** [INFERRED]. 24-byte values: chain inversion costs
2^192 classically, about 2^96 with Grover. The digest's 192 bits lose
log2(907) to the fixed sum, so a second preimage of the digit vector
costs about 2^182 classically, 2^91 with Grover. That is the SLH-DSA-192
category, beside ML-KEM-768 and ML-DSA-65 elsewhere in the crate. The
tight proof is the paper's (WOTS+C EU-CMA from WOTS+ and the digest's
target-collision resistance); I did not redo it for these tweaks.

**Measured** [RAN on an x86-64 build machine at a load average of about 49 to 66,
so upper bounds; 200 keys].

| | ML-DSA-65 (round 1) | WOTS+C (now) |
|---|---|---|
| Cell overhead beside the ciphertext | 5,339 B | **686 B** |
| Key and holder | not measured | 7.0 ms |
| Sign, with the signer's own check | not measured | 8.8 ms |
| Check a cell | not measured | 4.0 ms |

**The cost this moves to validators.** Checking a cell is 3,060 SHAKE256
calls, about 4 ms here, so a block of 1,024 cells costs each validator
about 4 s of CPU. w = 16 would cost 48 chains: 1,184-byte signatures
(1,262-byte cells) and about 360 steps to check, roughly an eighth of the
time [INFERRED from the step counts, not measured]. I kept w = 256 because
the brief asked for hundreds of bytes; the choice is one constant pair in
`ots.rs` and is open (R2.6).

### R2.4 Tests and mutations

[RAN on the committed tree, on a build machine, with a target directory of its own] unit 31
(29 + 2 for `ots`), `tickets` 15 (12 + 3 new), `extensions` 9,
`protocol` 11, doc tests 2. Counts are the number of tests each target
holds.

**Mutations** [RAN]. `research/mutate_tickets.py` holds 48 mutations,
one per mechanism: the 29 of round 1, rewritten where the code moved, and
19 new ones for this round's mechanisms. Each run applies one mutation, runs the unit tests,
`tickets` and `extensions`, lists the failing tests, restores the file
and compares it byte for byte. A survival needs positive evidence (cargo
succeeded and all three targets reported a pass). The pass ran on an
archive of fcefc0e in synced copies with target directories of their own:
11 on one build machine and 37 on another, because the first was at a load average near 150.
The runner's lock is now per tree, so copies on one host do not block
each other.

**48 of 48 killed.** "And N more" counts further failing tests.

| Mutation | Removes | Killed by |
|---|---|---|
| no-erasure | resolve_tickets erases the lane after releasing | `excluded_tickets_stay_sealed_after_full_corruption`, `release_all_and_release_nothing` |
| erase-tag-only | the erasure takes the lane's other outcomes with it | `excluded_tickets_stay_sealed_after_full_corruption` |
| cover-half-full | a cover node is emitted only for a fully included subtree | `cover_never_derives_a_non_included_ticket`, `default_space_prefix_and_scattered`, `excluded_ticket_end_to_end` and 4 more |
| cover-root | the cover is minimal (here: the whole space whenever anything is included) | `cell_admission_binds_holder_ticket_and_ciphertext`, `cover_never_derives_a_non_included_ticket`, `default_space_prefix_and_scattered` and 12 more |
| release-unchecked-master | a master checks its cover against the schedule before publishing | `release_all_and_release_nothing` |
| release-verify-no-proof | a release is checked against the committed seed tree | `release_all_and_release_nothing`, `release_is_admitted_only_if_it_regenerates_the_key`, `ticket_vector` |
| release-verify-claimed-space | a release is checked in the lane's ticket space, not the one it claims | `ticketed_lane_end_to_end` |
| release-verify-any-cover | verify_exact requires the cover of the finalized list | `over_release_and_fork_release_are_evidence`, `ticketed_lane_end_to_end` |
| cover-not-canonical | a cover with two nodes their parent would replace is refused | `cover_is_exact_minimal_and_canonical` |
| key-fetch-no-path | a fetched ticket key is checked against the member's root | `marked_key_is_refused` |
| key-fetch-any-ticket | a fetched key must be the key of the ticket asked for | `marked_key_is_refused` |
| admit-without-key-match | a disclosure is admitted only if its seed regenerates the policy's key | `mismatched_leaf_is_fraud`, `a_decapsulation_key_opens_its_position_and_no_other`, `release_is_admitted_only_if_it_regenerates_the_key` and 2 more |
| header-omits-ticket | the policy and the header name the ticket | `admission_rule_quorum_freeze_funding`, `cell_admission_binds_holder_ticket_and_ciphertext`, `double_assignment_is_evidence` and 5 more |
| opening-no-path | a ticket opening is checked against the member's root | `honest_member_is_never_framed`, `ticket_vector` |
| seed-leaf-unbound | a seed leaf names its ticket (the path position still binds it) | `ticket_vector` |
| excluded-any-opening | over-release evidence needs a verified opening | `excluded_ticket_end_to_end`, `honest_member_is_never_framed`, `over_release_and_fork_release_are_evidence` |
| excluded-any-ticket | over-release evidence needs a ticket outside the finalized list | `cover_never_derives_a_non_included_ticket`, `excluded_ticket_end_to_end`, `honest_member_is_never_framed` and 1 more |
| equivocation-any-tags | fork evidence needs two outcomes of one lane | `honest_member_is_never_framed`, `over_release_and_fork_release_are_evidence` |
| fraud-any-key | a fraud proof's key hash is the one committed for the ticket | `honest_member_is_never_framed`, `seeds_that_miss_their_keys_are_fraud`, `two_ticket_leaves_for_one_tag_are_evidence` |
| double-reserve | a ticket has one holder | `admission_rule_quorum_freeze_funding`, `double_assignment_is_evidence` |
| admit-any-holder | a cell enters only under the reservation on record | `cell_admission_binds_holder_ticket_and_ciphertext`, `double_assignment_is_evidence` |
| admit-unacknowledged | a cell enters only once a quorum receipt for its ticket is on record | `admission_rule_quorum_freeze_funding` |
| cell-unsigned | the holder's one-time key signs the cell | `cell_admission_binds_holder_ticket_and_ciphertext` |
| cell-other-ticket | the ciphertext names the cell's ticket and no other of the tag | `cell_admission_binds_holder_ticket_and_ciphertext` |
| cell-unnamed | the ciphertext names the cell's tag at all | `cell_admission_binds_holder_ticket_and_ciphertext` |
| two-cells-one-ticket | one cell per ticket | `cell_admission_binds_holder_ticket_and_ciphertext` |
| request-unfunded | a request holds a ticket only if the chain charged it | `admission_rule_quorum_freeze_funding`, `reservations_cost_their_tickets` |
| request-after-freeze | no request at or after the freeze | `admission_rule_quorum_freeze_funding` |
| receipt-in-block-after-freeze | no receipt is recorded at or after the freeze | `admission_rule_quorum_freeze_funding` |
| receipt-from-the-future | a receipt is dated no later than the block that records it | `admission_rule_quorum_freeze_funding` |
| receipt-dated-after-freeze | no acknowledgment dated at or after the freeze counts | `admission_rule_quorum_freeze_funding` |
| receipt-short-quorum | a receipt needs threshold acknowledgments | `admission_rule_quorum_freeze_funding` |
| receipt-repeated-signer | a receipt's acknowledgers are distinct | `admission_rule_quorum_freeze_funding` |
| receipt-other-holder | a receipt counts only for the holder on record | `admission_rule_quorum_freeze_funding` |
| receipt-other-funding | a receipt counts only for the funding that was charged | `admission_rule_quorum_freeze_funding` |
| honest-ack-reassigns | an honest acknowledger acknowledges a ticket for one holder | `double_assignment_is_evidence` |
| honest-ack-after-freeze | an honest acknowledger stops at the freeze | `admission_rule_quorum_freeze_funding` |
| quorums-need-not-meet | quorums intersect (2t > m) | `admission_rule_quorum_freeze_funding` |
| double-assignment-same-holder | double assignment needs two holders | `double_assignment_is_evidence` |
| double-assignment-one-quorum | both receipts carry a quorum | `double_assignment_is_evidence` |
| decision-before-commit | a decision exists only after the local commit of the admitting block | `branch_sealing_and_forward_secrecy`, `double_assignment_is_evidence`, `excluded_ticket_end_to_end` and 7 more |
| committed-height-reopened | no block is applied at a committed height | `resolution_lanes` |
| commit-backwards | commits only move forward | `resolution_lanes` |
| lane-open-after-admission | no reservation or cell once the outcome is admitted | `cell_admission_binds_holder_ticket_and_ciphertext` |
| lost-outcome-is-no-evidence | an opening of a ticket of an outcome that lost is evidence | `excluded_ticket_end_to_end` |
| excluded-against-any-list | over-release is judged against the decided list | `excluded_ticket_end_to_end` |
| ots-any-sum | a one-time signature's digest has the fixed digit sum | `digit_sum_is_enforced` |
| ots-chain-start | a verifier walks each chain from the digit the digest names | `admission_rule_quorum_freeze_funding`, `cell_admission_binds_holder_ticket_and_ciphertext`, `double_assignment_is_evidence` and 7 more |

How the mutations map onto this round's three items:
- *Release only on a committed decision:* decision-before-commit (killed
  by ten tests, every test that releases), committed-height-reopened,
  commit-backwards, lane-open-after-admission.
- *Over-release checked end to end:* lost-outcome-is-no-evidence,
  excluded-against-any-list.
- *Funded:* request-unfunded. *Quorum:* receipt-short-quorum,
  receipt-repeated-signer, quorums-need-not-meet, honest-ack-reassigns,
  double-assignment-one-quorum. *Freeze:* request-after-freeze,
  receipt-in-block-after-freeze, receipt-dated-after-freeze,
  honest-ack-after-freeze, receipt-from-the-future. *Bound to the
  record:* receipt-other-holder, receipt-other-funding,
  admit-unacknowledged.
- *One-time keys:* ots-any-sum (killed only by the unit test that has the
  key's owner sign with a salt whose digits miss the sum), ots-chain-start,
  cell-unsigned.

### R2.5 Process: two commits that are not what their messages say

- **Round 2's first commit is 4c3a27d**, whose message is about
  docs/perf. I had staged my files in the shared git index while I
  verified a snapshot of it; another lane's plain `git commit` took the
  whole index. The content is exactly the tree I had verified (unit 29,
  `tickets` 15, `extensions` 9, `protocol` 11, doc tests 2 on that
  snapshot), so I did not rewrite a commit other lanes had built on.
- **4dffc93 took another lane's README sections** with mine: I committed
  the working-tree README after it had changed beside my verified
  snapshot. 937a210 takes them back out; that lane's working tree keeps
  them.
- Since then I commit through a private `GIT_INDEX_FILE` built on the
  current HEAD, compare every file against the verified snapshot, and
  stop on any difference.

Round 2 commits, on `dev`, unsigned, not pushed:
- `4c3a27d` (another lane's message): ticketed lanes in the resolver,
  decision-gated release, funded and quorum-acknowledged reservations;
- `4dffc93` one-time hash-based admission keys (WOTS+C), cells of 686
  bytes, the mutation runner for this round;
- `937a210` takes another lane's README sections back out of 4dffc93;
- `fcefc0e` the size example measures cells; the runner locks per tree;
- this report section.

### R2.6 What is open after round 2

- **Validator cost of one-time keys** (R2.3): w = 256 costs about 4 ms of
  hashing per cell; w = 16 doubles the bytes and cuts the time by about
  eight. Measure both on a quiet core and choose.
- **Receipts are ML-DSA-65.** A receipt of t acknowledgers is t × 3,311
  bytes on chain per reservation (not per cell). An aggregate or a
  single quorum certificate per block of reservations would cut it.
- **The acknowledger model is local.** `Acknowledger` keeps its own
  memory of what it signed; an honest one should acknowledge only what the
  chain holds. Wiring it to the resolver it runs beside is not done.
- **Refunds and deposits** are the chain's business through `Funding`;
  nothing here returns a deposit when a cell comes.
- From round 1, still open and now in the parallel lane: anonymity,
  bandwidth, the proof sketch.

## Round 2, parallel lane (2026-12-21), items 4 to 6: bandwidth, unlinkable admission, proof sketch

A second lane, in the same tree and at the same time as the lane that did
items 1 to 3. Scope: new `src/rows.rs`, `src/mint.rs`, `tests/rows.rs`,
`tests/anon.rs`, `examples/ticket_bandwidth.rs`,
`research/mutate_admission.py`, and `docs/reports/pqtr-tickets-proof.md`.
In shared files: `Access::sealed_len`, six helpers of `tickets.rs` and
`Roster::build` made visible in the crate, two error values, two README
sections. Tags as above.

### P0 Summary

- **Sender fetch: 165,500 B to 118,836 B** at n = 100, 4,096 tickets
  [RAN]. A ticket row commits all members' key hashes of one ticket, so
  the sender needs one path of 12 hashes in place of 100. What is left is
  100 keys and 436 B. The cost: the row root is a registry record that the
  registry derives, where a member's own root is one the member posts
  (P1).
- **Ciphertext: 112,205 B, unchanged for 67 of 100.** 1,088 of the 1,120
  bytes per member are one ML-KEM ciphertext, and nothing in the remaining
  32 can be shared without sharing encapsulation randomness, which L17 §1
  rules out at q = 3329. A roster of fewer members is smaller and weaker:
  93,165 B for 50 of 83, 75,245 B for 34 of 67 (P2).
- **Key table: 4.85 MB per member and tag, unchanged.** What shrinks is
  who must hold it: the registry needs 131,155 B of key hashes per member,
  not the keys (P2).
- **Unlinkable admission is built up to the network.** Keys are bought in
  public, listed by a mint in an order that says nothing, and spent to
  fund a reservation; cells have one length per class. The mint that the
  exact test uses is a stub; a cascade of ML-KEM mixers is also there
  (P3).
- **The anonymity test is exact** at four keys and three accounts: under a
  bijection of the pads, the whole public view is byte for byte the same
  for all 24 ways of giving the keys to the buyers (P4).
- **The proof sketch** is `docs/reports/pqtr-tickets-proof.md`. The
  adaptive choice of the challenge ticket costs a sum over the tickets
  (a factor of at most 4,096); the adaptive choice of the included set
  costs nothing more; corruption of everyone after resolution is an
  instance of `puncture_forward_secure`. It also finds that the Isabelle
  secrecy game gives the adversary no seed hash, for plain tags too (P6).
- **Tests.** 5 unit tests and 4 integration tests are new. 27 mutations
  (P5).

### P1 Ticket rows

[READ `src/rows.rs`]

**Mechanism.** For a ticketed tag and members m_0 < m_1 < …:
- a *column* is one member's 2^bits key hashes with the tag's leaf path.
  It is checked against the member's registry record with Keccak alone;
- *row* j is a tree over the entries H(member ‖ H(key of that member for
  ticket j)), and one tree holds the rows;
- the *row record* is (tag, bits, members, rows root). `TicketRows::derive`
  computes it from checked columns;
- a *row opening* is the keys of some or all members for one ticket, one
  multiproof inside the row and the row's path.
  `Roster::ticketed_row` checks it and builds the roster.

**Same ciphertext.** A roster from a row opening and a roster from the
members' own paths give one policy digest: a ciphertext sealed by either
opens under the other [RAN `a_row_gives_the_roster_that_the_members_paths_give`].
A ciphertext does not say how its sender checked the keys.

**The security cost, stated.**
- A sender that checks each key against its member's tree trusts the
  registry for the members' records. A sender that uses a row trusts the
  registry also to carry the *derived* row record.
- A wrong row record is worse than a wrong fetch answer: a record that
  names a key of the attacker's for a member gives the attacker that
  member's share in every ciphertext sealed by it
  [RAN `a_record_that_is_not_derived_is_refuted`, first half].
- The check is cheap and public. Deriving needs 131 kB per member and no
  key. A record that is not the derived one is refuted by `RowFraud`: the
  record's entry against the member's own key path, 1,142 B, Keccak only
  [RAN, same test]. Every member can check its own column of the record.
- The marked-key attack is refused in a row as it is on a path: a key of
  the server's making, another member's key, another ticket's row, a
  changed proof, a record with other members
  [RAN `a_marked_key_in_a_row_is_refused`].

I did not find a way to shorten the 100 paths without a second commitment
that someone other than the member computes. Truncating the path hashes
is not one: a member that can find collisions in its own key tree can show
two keys for one ticket, which is the marked-key attack [INFERRED].

### P2 Measurements: before and after

[RAN `cargo run --release -p pqtr-sched --example ticket_bandwidth` on an
x86-64 machine at a load average near 70; byte counts are lengths of
encoded messages, times are upper bounds of unknown slack.]
n = 100 members, 4,096 tickets, 32 B of plaintext.

| Roster | Fetch before | Fetch after | Ciphertext | Colluders needed to open | Silent members tolerated |
|---|---:|---:|---:|---|---|
| 67 of 100 | 165,500 B | 118,836 B | 112,205 B | 67 | 33 |
| 50 of the first 83 | 137,365 B | 99,002 B | 93,165 B | 50 | 33 |
| 34 of the first 67 | 110,885 B | 80,058 B | 75,245 B | 34 | 33 |

- "Before" is one `PublishedTicketKey` per roster member (1,655 B each;
  the 83 and 67 rows are that figure times the roster size [INFERRED]).
  "After" is one `RowOpening`.
- The smaller rosters are a parameter, not a technique. Against 33 corrupt
  members out of 100 all three rows keep secrecy and liveness. What the
  smaller ones give up is the margin: 67 of 100 stays sealed against 66
  colluders, 34 of 67 against 33 and no more. The roster must then be a
  fixed public rule of the lane (the example takes the first m; a rule
  that rotates with the ticket spreads the load), never the sender's
  choice, which would mark the cell. It is not a sampled committee, but it
  is a step towards one, and I would not take it without a reason.

| Other quantities | |
|---|---:|
| checking 100 fetched keys, by paths / by a row | 1.60 ms / 1.58 ms |
| column, per member | 131,155 B |
| key table, per member | 4,849,664 B |
| row record | 476 B |
| deriving the record from 100 columns | 2.96 s |
| row fraud proof | 1,142 B |

**What did not shrink.**
- *The ciphertext.* The envelope already has the shared structure: one
  body, coefficients derived from K, and per member one KEM ciphertext
  (1,088 B) and one masked share (32 B). The masked share could be saved
  for a pure threshold by letting the KEM secrets define the polynomial
  and publishing n − k + 1 values: 2.1 kB of 112 kB, and nothing for
  formulas [INFERRED; not built]. Sharing the 960-byte first component
  across members is the shared-randomness scheme that L17 §1 broke and
  could not repair at q = 3329 [READ].
- *The key table.* 2^bits independent ML-KEM-768 keys are 1,184 B each,
  and 1,152 of those encode a vector that is pseudorandom modulo q, so
  they do not compress [INFERRED]. One
  matrix seed per member would save 32 B per key (2.7%) and leave FIPS 203
  key generation; I did not build it. Deriving ticket keys from one base
  key by a public offset would make one released key reveal the others.
- *What can change instead is who holds what* [INFERRED]. The registry
  holds columns: 13.1 MB for 100 members in place of 485 MB. Keys are
  needed one row at a time, by the sender and the opener of that ticket.
  With tickets issued lowest first, a member (or anyone it gave the table
  to) need serve only the rows of reserved tickets. A member that
  withholds a row after the reservation blocks that sender, so the first
  rows should be published eagerly.

**The strongest variant I found, not built** [INFERRED throughout].
The reservation is already an interaction. If the claim carries a
one-time ML-KEM key of the sender's, each member can answer it with its
*symmetric* ticket key (a hash of the ticket's GGM leaf), encapsulated to
that key. The sender then wraps each share under a 32-byte key:
- cell ciphertext about 6.6 kB at n = 100 (a share and a share commitment
  per member) in place of 112 kB;
- no ticket key table and no 4,096 key generations per member and tag;
  the member commits hashes;
- the 112 kB do not vanish: they become the members' answers to the
  reservation, sent to the holder and not carried in the block.
Costs: members act once per reservation; the opener can no longer
re-encrypt the wraps of members that did not release, so "every qualified
set opens the same thing or fails the same way" weakens to "everyone who
opens gets the same plaintext" unless shares are committed and the chain
fixes the release set; the holder must still receive its answers without
showing which ticket it holds. It is a different construction and needs
its own analysis before any code.

### P3 Unlinkable admission

[READ `src/mint.rs`; L24 §5.2 to §5.5 for the design it follows]

| Step | What is public | Built |
|---|---|---|
| Buy | account, class, epoch, one hidden value per key (`Purchase`) | yes; payment is the chain's |
| Mint | per class and epoch one list of key commitments, ascending (`KeyList::mint`) | yes |
| Spend | a listed key's one-time signature naming a tag and a second key, the cell's holder (`Spend`, 691 B) | yes |
| Reserve | the lane's request charges the list through `Funding`; the key is spent when the charge succeeds | yes, on the other lane's `Resolver` |
| Fetch | the keys of the ticket, checked against the row record | check yes, private fetch no |
| Cell | reservation, one-time signature, ciphertext of the class's one length (`Class`) | yes |

- **Two keys, one primitive.** A one-time key signs once. The listed key
  signs the spend; the spend names the holder, a second one-time key, which
  signs the cell. Both are the other lane's `OneTimeKey`. No tree of
  one-time keys is needed.
- **The list is sorted.** Its order is a function of the set, so a mint has
  nothing to randomize and nothing to prove about a permutation. What a
  mint must hide is which hidden value opened to which commitment.
- **Refused actions cost nothing.** A spend is posted first and charged
  when the chain records the reservation. A reservation for another holder
  or tag is `Unfunded` and leaves the key unspent
  [RAN `a_listed_key_pays_once_and_for_what_it_signed`].
- **Uniform cells.** A class pads the payload to its length. Every
  ciphertext of a class under one policy has one length, and one of
  another length is not a cell of it: 112,433 B for the class of 256-byte
  payloads at 67 of 100 [RAN `a_class_fixes_the_length_of_a_cell`].

**The two mints.**
- `PadMint` is a **stub**. One party holds a one-time pad per key and
  knows every link. It stands for the mint of L24 §5.2, in which the
  validators hold the pad in shared form and open the list jointly. It is
  exact towards everyone but itself, which is what the test needs.
- `Cascade` is a chain of mixers. A buyer wraps the commitment in one
  ML-KEM layer per mixer; each mixer peels its layer from the whole batch,
  drops what does not open or is repeated, sorts, and erases its key.
  - With one mixer that follows the protocol and erases, no one else links
    a listed key to its purchase [INFERRED: the layers are ML-KEM with a
    key-committing one-time body; no proof written].
  - A mixer that drops or replaces items is noticed by the buyers whose
    keys are missing [RAN `a_mint_lists_each_key_once_and_in_order`]. The
    complaint can be public at no cost to the buyer: the commitment and
    the coins reproduce the hidden value, and the key was never used. The
    list must then be discarded and bought again. That procedure is not
    built.
  - It is not robust: any mixer can stop it. A hidden value is 3,440 B
    with three mixers; a list of 4,096 keys is minted in 0.9 s [RAN].
- The interface for a real mint is the trait `Mint` (`hide`, `open`), with
  the four properties it must state. Both mints implement it, and
  `KeyList::mint` sorts whatever a mint returns.

**How it fits the other lane's work** [RAN
`a_listed_key_reserves_a_ticket_and_its_cell_is_uniform`]. `KeyList`
implements `Funding`, and `Spend::reference` is the funding reference that
the acknowledgers sign. The test buys three keys through a cascade, has
the resolver charge the list for three reservations, admits two cells of
equal length, and opens those two after `resolve_tickets`; the third
stays sealed. A key that was never listed, a spent key and a spend used
for another holder reserve nothing.

**What stays linkable.**
- *The network.* A spend, a request and a cell that reach the chain from
  the buyer's address are linked by that address. Nothing here carries
  them (L24 §5.3).
- *The fetch.* Whoever serves a row learns that the asking address holds
  that ticket. A row is one record of fixed size, which is the shape a
  private fetch needs; the fetch itself is not built, and L24 sizes it as
  heavy at 4,096 tickets.
- *Counts and timing.* How many keys an account bought is public, and so
  is every opened payload. The anonymity set of a spend is the unspent
  keys of its class and epoch.
- *The mint.* The stub knows everything. Against the cascade, every mixer
  colluding links everything.
- *The sender context.* It is in the header in digest form. A lane should
  fix it; a context of the sender's choosing is a fingerprint.

### P4 The anonymity test

[RAN `mint::tests::a_cell_and_its_reservation_do_not_reveal_the_buyer`]

- **Setting.** Three accounts post four hidden keys (the first buys two).
  Four orders each have a listed key, a holder key, a payload of its own
  length and its own sealing randomness. Three members, four tickets.
- **View.** Every public byte: the purchases, the key list, the four
  spends, the funding references, and the four cells with their
  reservations, signatures and ciphertexts.
- **Statement.** For uniform pads the view has the same distribution for
  all 24 assignments of the orders' keys to the purchase slots.
- **Check.** For each assignment the map pad[s] → pad[s] ⊕ c[s] ⊕
  c[owner(s)] is a bijection of the pad space (the test checks that it is
  its own inverse), and under it the view equals the view of the identity
  assignment byte for byte. All 24 are run.
- **That it can fail.** With keys posted in the clear the 24 views are
  pairwise different, while their cells are the same bytes: the purchases
  are the only place where the buyer shows.
- **What it does not say.** It is exact for the pad mint and for the code
  that follows it. It says nothing of a mint that is not a one-time pad,
  of the network, or of the fetch.

### P5 Tests and mutations

[RAN `cargo test --release -p pqtr-sched --lib --test tickets --test anon
--test rows --test protocol --test extensions` on x86-64 Linux: 36 unit tests, 15 in `tickets`, 11 in `protocol`, 9 in `extensions`, 3 in `rows`,
1 in `anon`; each count is the number of tests the target holds. `--doc`:
2 pass. `cargo clippy -p pqtr-sched --all-targets`: no warning.]

New tests:
- `rows::tests::a_record_that_is_not_derived_is_refuted` (unit),
  `a_row_gives_the_roster_that_the_members_paths_give`,
  `a_marked_key_in_a_row_is_refused`,
  `rows_are_derived_from_checked_columns_only`.
- `mint::tests::` `a_cell_and_its_reservation_do_not_reveal_the_buyer`,
  `a_class_fixes_the_length_of_a_cell`,
  `a_listed_key_pays_once_and_for_what_it_signed`,
  `a_mint_lists_each_key_once_and_in_order` (unit),
  and `a_listed_key_reserves_a_ticket_and_its_cell_is_uniform`.

**Mutations.** `research/mutate_admission.py` is a list for the runner of
§3, with the unit tests, `tests/rows.rs` and `tests/anon.rs` as targets.
Run in a synced copy of the tree with a build directory of its own.

**Result** [RAN]. All 27 mutations are killed, each on the runner's
positive evidence (three fresh test binaries ran and a named test failed).
- The run was split over two machines because both were heavily loaded:
  12 mutations on one, 14 on the other, and `mint-keeps-duplicates` on both.
- The source was commit `5958741`, except for the last two runs
  (`mint-keeps-duplicates`, `pad-identity`), which had `9e8804f`. That
  commit changes one derivation line that no mutation touches.

| Mutation | Removes | Killed by |
|---|---|---|
| `row-open-any-root` | a row opening is checked against the pinned record | `a_marked_key_in_a_row_is_refused`, `rows::tests::a_record_that_is_not_derived_is_refuted` |
| `row-entry-unbound-member` | a row entry names its member | `a_marked_key_in_a_row_is_refused` |
| `row-roster-any-member` | a row roster takes each key with the registry record of the row's member | `a_marked_key_in_a_row_is_refused` |
| `row-roster-any-epoch` | a row roster takes registry records of the ticket's chain and epoch only | `a_marked_key_in_a_row_is_refused` |
| `row-open-unvalidated-key` | a key from a row is validated as an ML-KEM key | `rows::tests::a_record_that_is_not_derived_is_refuted` |
| `column-unchecked` | the registry derives rows from columns it checked against the members' records | `rows_are_derived_from_checked_columns_only` |
| `column-any-order` | a row record's members are ascending and distinct | `rows_are_derived_from_checked_columns_only` |
| `row-fraud-same-hash` | a row is refuted only by a key hash that differs from its entry | `rows::tests::a_record_that_is_not_derived_is_refuted` |
| `row-fraud-any-member` | a row entry is refuted only by the key path of the member it names | `rows::tests::a_record_that_is_not_derived_is_refuted` |
| `row-fraud-any-entry` | the refuted entry is in the record | `rows::tests::a_record_that_is_not_derived_is_refuted` |
| `mint-unsorted` | the key list is in ascending order, not in the order of the purchases | `mint::tests::a_cell_and_its_reservation_do_not_reveal_the_buyer`, `mint::tests::a_listed_key_pays_once_and_for_what_it_signed`, `mint::tests::a_mint_lists_each_key_once_and_in_order` |
| `mint-keeps-duplicates` | a commitment that opens twice is one key | `mint::tests::a_mint_lists_each_key_once_and_in_order` |
| `pad-identity` | a purchase posts its keys under a pad | `mint::tests::a_cell_and_its_reservation_do_not_reveal_the_buyer`, `mint::tests::a_mint_lists_each_key_once_and_in_order` |
| `pad-reusable` | a hidden value opens once | `mint::tests::a_mint_lists_each_key_once_and_in_order` |
| `mixer-keeps-key` | a mixer erases its key after one batch | `mint::tests::a_mint_lists_each_key_once_and_in_order` |
| `mixer-unsorted` | a mixer hands on its batch sorted | `mint::tests::a_mint_lists_each_key_once_and_in_order` |
| `class-no-pad` | a cell's payload is padded to its class | `a_listed_key_reserves_a_ticket_and_its_cell_is_uniform`, `mint::tests::a_class_fixes_the_length_of_a_cell` |
| `class-any-length` | a ciphertext of another length is not a cell of the class | `mint::tests::a_class_fixes_the_length_of_a_cell` |
| `unpad-any-fill` | the fill of a padded payload is zero | `mint::tests::a_class_fixes_the_length_of_a_cell` |
| `spend-any-holder` | a spend pays for the holder it names | `a_listed_key_reserves_a_ticket_and_its_cell_is_uniform`, `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |
| `spend-any-tag` | a spend pays for the tag it names | `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |
| `spend-twice` | a key with two posted spends pays for one | `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |
| `post-spent-key` | a spent key posts no further spend | `a_listed_key_reserves_a_ticket_and_its_cell_is_uniform`, `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |
| `post-unlisted` | a spend is signed by a key of the list | `a_listed_key_reserves_a_ticket_and_its_cell_is_uniform`, `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |
| `post-any-list` | a spend names the list's class and epoch | `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |
| `spend-digest-omits-holder` | the listed key signs the holder it pays for | `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |
| `spend-digest-omits-tag` | the listed key signs the tag it pays for | `mint::tests::a_listed_key_pays_once_and_for_what_it_signed` |

**How the properties map onto it.**
- *A fetched key is checked against commitments:* `row-open-any-root`,
  `row-entry-unbound-member`, `row-roster-any-member`,
  `row-roster-any-epoch`, `row-open-unvalidated-key`.
- *The row record is the derived one, or is refuted:* `column-unchecked`,
  `column-any-order`, `row-fraud-same-hash`, `row-fraud-any-member`,
  `row-fraud-any-entry`.
- *The view does not reveal the buyer:* `mint-unsorted` and `pad-identity`
  (both fail the exact test), `mint-keeps-duplicates`, `pad-reusable`,
  `mixer-keeps-key`, `mixer-unsorted`.
- *Uniform cells:* `class-no-pad`, `class-any-length`, `unpad-any-fill`.
- *A listed key pays once, for what it signed:* the eight `spend-` and
  `post-` mutations.

**What the runs taught.**
- *Three assertions were written for the list.* While writing the list I
  found no test for a mixer's sorted output, for a duplicate that a mint
  itself returns, or for another member's genuine key path used against a
  row entry. `mixer-unsorted`, `mint-keeps-duplicates` and
  `row-fraud-any-member` are killed by the assertions added then
  [INFERRED that they would have survived: I did not run the list against
  the earlier tests].
- *A lock that times out returns success.* I chained an edit of `lib.rs`
  on the lanes' file lock. The lock timed out, the chain went on, and the
  edit landed while the other lane held the lock. It was additive and
  nothing was lost. I check the lock's printed result since.
- *A build directory must see one tree.* I checked the first commit's
  exported tree in this lane's build directory. The next sync brought
  source times older than the library built in between, cargo took the
  library for fresh, and one test target failed to compile against it.
  Touching the sources fixed it; a lane of its own for each tree avoids
  it.

### P6 The proof sketch

`docs/reports/pqtr-tickets-proof.md`, written against theories `GGM`,
`Secrecy_GGM` and `Secrecy_ROM`. Nothing in it is machine-checked.

- **Game.** Static corruption of members; all ticket keys and seed-leaf
  hashes public; the challenge ticket and the included set chosen after
  that, the set also after the ciphertext; every honest release; then
  every honest member's kept state.
- **Result.** The advantage is at most the sum, over the tickets, of the
  static advantage with that ticket fixed. No guess is sampled. With the
  ticket fixed the adversary may be handed the cuts beside the path to it;
  every cover that omits the ticket, every other seed and the kept state
  are public functions of those cuts (two facts about covers, both
  deterministic). So the adaptive included set costs nothing.
- **After resolution.** For a fixed included set, the kept state, the
  release and the seeds of all excluded tickets are jointly an instance of
  `puncture_forward_secure`, with a shape whose cuts are the cover.
- **A gap it finds in the existing theory.** The Isabelle secrecy game
  shows the adversary public keys only. The code publishes a hash of every
  unopened seed (`seed_hash`, and the seed leaves here). The repair is a
  KEM whose public key carries the hash, one lemma, and a hiding
  assumption that holds in the random-oracle model with a bound of
  q / 2^256, because half of an ML-KEM seed never enters the public key.
- **Not covered.** Corruption between the ciphertext and the resolution;
  that the challenge ticket is in fact left out (the admission rule);
  quantum queries.

### P7 What is open

- A robust mint with a threshold of honest parties, and the complaint
  procedure for the cascade.
- How spends, requests and cells travel, and a private fetch of one row.
- The interactive variant of P2.
- A rule that fixes the roster of a lane, if smaller rosters are wanted.
- The formalization of P6; items 1 to 4 of its plan are small.
- `Class` is checked by whoever calls `Class::check`. The resolver does
  not know classes; a lane's founding record should name its class,
  policy shape and context.

### Commits of this section

On `dev`, unsigned, not pushed:
- `8c42050` pqtr-sched: ticket rows, one path for all members' keys of a
  ticket
- `7def9b0` docs: the selective-opening argument for ticketed lanes
- `9848907` pqtr-sched: unlinkable admission keys and cells of one size
- `5958741` pqtr-sched: bandwidth example and mutation list for rows and
  admission
- `9e8804f` pqtr-sched: a mint layer's coins depend on the commitment
- this section

## 2026-12-22: the secrecy argument, checked against the code (lane consA-sync)

No code changed in this round. The proof side did: the Isabelle game for ticketed lanes was missing three things
the code does, and the adaptive bound is now a theorem. Details and corrections to the sketch:
`pqtr-tickets-proof.md`, section of the same date.

| Code | Was in the game | Now |
|---|---|---|
| `seed_leaf(j, seed)` hashes the index with the seed (`src/tickets.rs`) | one label function for every ticket | a label per index |
| a member commits every tag of an epoch from one master (`Master::commit_ticketed`) | only the tag's tables shown | also any function of the nodes beside the tag's path |
| `Master::resolve_tickets` releases the cover for the decided outcome, then punctures the lane | the adversary named a set for the challenge's tag | it names the outcome and the set; stage 3 gets each release and kept state |

Machine-checked, for corruption fixed before the keys and of everyone after the resolution:
- the challenge ticket chosen after all tables are seen, at the sum over the 2^bits tickets
  (`ticket_adaptive_secrecy`);
- n + 1 ciphertexts to tickets of one tag, at the factor n + 1 (`ticket_multi_secrecy`).

§6 says "There is no proof" and expects a loss of the ticket-space size "by guessing the challenge ticket".
There is now a checked proof for the adversary described there, and the loss is a sum over the tickets with no
guess. The random-oracle argument for the seed-leaf hashes that §6 asks for is written and checked for plain
tags in the same lane; it is not yet part of the ticket theorems, which keep the hiding term as a named
quantity. Still open: corruption between ciphertext and resolution, and policies that differ between
challenges.
