# Code-indexed key schedules, the twin-block binding, and one-time votes on the same tree

22 December 2026. Lane `codeindex`. What was asked: the index function of
`docs/horizon/01-mempool.md` §2 in `crates/pqtr-sched`; a fifth binding in the mempool prototype
(`research/ef-mempool-a`) with the note's pair-search adversary and a control; the same index on
the challenge of `research/srpw`; the malformed-ciphertext path of §3.4 with its worst case; and a
vote kind at positions (epoch, height, view, kind) of the same tree, from
`docs/horizon/03-pqois-consensus.md` §2 and §4. Everything below is built, tested and measured, with
the exceptions named in the last section.

Commits: `caab329` (pqtr-sched, pqtr-arith), `3a5880a` (srpw), and the prototype and documentation
commits that follow them.

## 1. The index

### 1.1 What it is

A slot lane with a ticket space of 2^m keys already existed (`Master::commit_ticketed`). The index
says which of those keys a member uses for a block. Member i of an N-member committee uses, for a
block hash id, the leaf

    y_i(id) = P_id(α_i),   P_id(X) = m_0 + m_1 X + … + m_{k−1} X^{k−1} over GF(2^m),

where m_0, …, m_{k−1} are the 256 bits of id cut into k = ⌈256/m⌉ symbols, and α_i is the field
element whose bits are i (`crates/pqtr-sched/src/index.rs`, `CodeIndex`). The field arithmetic is
`pqtr_arith::gf2m`, shared with srpw.

The agreement lemma: two different block hashes give the same leaf to at most k − 1 members. The
difference P_id − P_id′ is a nonzero polynomial of degree below k, member i shares its leaf exactly
when α_i is a root, and there are at most k − 1 roots.

One change from the note. The note hashes (slot, id) into the message, which makes the lemma hold
"under collision resistance of a 256-bit hash". Here the message is the block hash itself, read bit
for bit, so the map from block hash to codeword is injective and the lemma needs nothing: two
blocks with the same hash are the same identity, and that is a collision of the chain's own hash,
which every binding already assumes away. The slot is not needed in the message, because each slot
is a lane of its own.

### 1.2 The parameters, recomputed

`crates/pqtr-sched/research/codeindex_params.py` (output in `research/out/codeindex_params.out`)
computes them from the definitions above and not from the note's script.

| N | f | field, k | most shared leaves | twin closed for t ≥ | honest members that may be offline at that t |
|---|---|---|---|---|---|
| 128 | 42 | GF(2^8), 32 | 31 | 74 | 12 |
| 256 | 85 | GF(2^8), 32 | 31 | 117 | 54 |
| 512 | 170 | GF(2^9), 29 | 28 | 199 | 143 |
| 2,000 | 666 | GF(2^11), 24 | 23 | 690 | 644 |

These are the note's figures; they reproduce. The same script recomputes the hash-form figures the
note corrected (the audit's per-pair probabilities 2^−139.5 and 2^−211.1 reproduce; as the work of a
pair search they are 2^70 and 2^106, and with corruption after the vectors are seen, 2^54 and 2^57),
and srpw's old 9-bit hash challenge at N = 128 (2^83). The note's corrections stand.

What the note says in passing and the numbers make concrete: the closing threshold assumes that
honest members release for one other block of the slot. If they are split across r blocks (the
confirmation rule failed), the adversary holds f + r(k − 1) keys. At N = 128 with r = 2 that is
104, so t = 86 no longer closes the twin; t ≥ 105 would. `CodeIndex::exposure` gives the count.

### 1.3 Release and erasure

`Master::release_indexed` publishes the member's one leaf of the slot for the decided block,
erases the slot's lane, and hands the erased state to a `Durable` store before the release is
returned; if the store refuses, nothing is returned. A second call finds the lane punctured, and a
copy of the state taken afterwards derives no leaf of the slot. `Roster::indexed` and
`Access::indexed_threshold` seal to each member's own leaf, with each published key checked against
its member's record for that leaf; the header names the roster `RosterName::Indexed { tag, bits,
id }`, so a ciphertext for one block is never opened as one for another. `sealed_to` now returns
`RosterName`; its one caller outside the crate, a test in `research/function-release-rs`, was moved
with it. `IndexedEquivocation` is the evidence for two leaves of one indexed slot from one member.

### 1.4 Tests

In `src/index.rs`: the lemma checked pairwise for every pair of codewords over GF(16) with all 16
points at k = 2 and 3 (32,640 and 8,386,560 pairs; the largest agreement is k − 1), and over GF(2^8)
and GF(2^9) at k = 2 for every nonzero difference (by linearity, which a further check confirms on
the implemented map); pairs that meet the bound exactly at N = 128, 256, 512 and 2,000; the inverse of
the message map; the parameters at their boundaries (2^m members and not one more; closed at t = f + k
and not at f + k − 1).

In `tests/indexed.rs`, at the real size N = 128, f = 42: an adversary that picks both identities
freely (stronger than one that must find them as block hashes) makes them agree at 31 members of its
choice, corrupts 42 others after seeing the vectors, and receives every honest member's release for
the twin. At t = 74 the victim's ciphertext stays closed; at t = 73 the same attack opens it. Also: a
release leaves only after its erasure is durable, and a node restarted from its disk cannot release
again; two leaves of one slot convict and an honest release gives no such pair; an indexed roster
takes each member's own leaf and refuses a swapped or foreign key; a cell may be sealed to the
indexed keys of its own lane and ticket space only.

## 2. The fifth binding in the mempool prototype

`Member::indexed` and `Committee::indexed` (`research/ef-mempool-a/src/slot.rs`) reuse the slot
binding's judgement of a block (on the member's chain, child confirmed, bitfield allowed by the
votes, a valid cell for every seen ticket) and replace its release: the member releases its one leaf
for the block and erases the slot. It has no refusal rule.

**The adversary.** The proposer prepares 2,048 blocks it could show the victim (the victim's ticket
at index 0 and a filler of its own that it varies) and 2,048 blocks it could make win (its own ticket
at index 0), computes every block's index vector, and takes the pair that agrees at the most members:
4.2 million pairs. It corrupts the 42 members at which that pair differs, after seeing it, shows one
block to the victim, makes the other win, and lets every honest member release for the winner.

**Result.** The best pair found agreed at 7 of 128 members (the arithmetic of the script's part 4
predicts 3.6 pairs at 7 or more and 0.2 at 8 or more). The adversary holds 49 keys of the victim's
ciphertext, which stays closed (`the_searched_twin_stays_closed_under_the_code_index`). The control
runs the same adversary against slot keys with the refusal rule off: the winner's release opens the
victim's transaction (`the_same_adversary_opens_the_twin_under_slot_keys`). Under the code index the
key part of B[n+2] counts exactly the 86 honest releases; under slot keys the corrupt members' leaks
are the same leaf as the honest releases and all 128 count.

**Sizes**, against the 1,120 bytes per member of construction A (`examples/sizes.rs`,
`out/sizes.txt`; every member commits, seals and releases):

| N | t | ciphertext | per member | keys per member per slot | key table per member per slot | N selected keys with paths (the sender's fetch) | one release | t releases (in B[n+2]) |
|---|---|---|---|---|---|---|---|---|
| 128 | 86 | 143,593 B | 1,121.8 B | 256 | 303 kB | 195 kB | 384 B | 33.0 kB |
| 256 | 171 | 286,953 B | 1,120.9 B | 256 | 303 kB | 391 kB | 384 B | 65.7 kB |
| 512 | 342 | 573,673 B | 1,120.5 B | 512 | 606 kB | 798 kB | 416 B | 142 kB |

The ciphertext is the slot binding's plus 28 bytes, the longer roster name in the header. The note's
estimate for the fetch, about 250 kB at N = 128, was high: it is 195 kB. A release is one leaf with
its eight-level multiproof (384 B), where the slot binding's release of four tickets was 128 B; per
slot that is still one message per member. The table is 256 keys per member per slot, the size of the
ticket spaces the ticketed lanes already generate, and is public: any mirror can serve it.

What it gives up, as the note says: one release opens every ciphertext addressed to the block,
including those of tickets the bitfield left out. Nesting the ticket below the symbol would keep
both properties at a table larger by the number of tickets per slot; it is not built.

The prototype's report (`research/ef-mempool-a/REPORT.md` §0 item 4 and §2.2) argued that keys fixed
before the block, no message from a member, a release blind to the ciphertext and a cryptographic
binding cannot be had together. That is withdrawn there, with the reason: the argument counts the
keys of one member, and opening needs t − f members at once.

## 3. The index on srpw's challenge

Construction S derives member i's key for a block as a + c·b, with c one of 512 signed monomials.
The challenge is now the i-th symbol of a Reed–Solomon codeword of the block hash, read as a
monomial (`research/srpw/src/index.rs`, `ChallengeCode`): over GF(2^9) with k = 29 up to 512 members,
at most 28 shared challenges. The Python oracle (`reference.py`) computes the same challenge
independently, and `python_reference` (pairs, releases and header byte for byte at N = 256) passes.

The note says that beyond 512 members "a larger challenge set is needed". It is not: the field can be
GF(2^10) or GF(2^11), for distinct points, with the low 9 bits of the symbol as the challenge. Two
block hashes then share a challenge at member i exactly when the difference polynomial takes a value
of the kernel of that projection at α_i. If the constant coefficient carries only 9 bits of the hash,
the difference is never a nonzero constant of the kernel, so for each of the 2^(m−9) kernel values the
equation has at most k − 1 roots: at most 50 shared challenges at m = 10 (k = 26) and 92 at m = 11
(k = 24). At N = 2,048, f = 682, t = 1,366 that is 774 keys against the ramp's 1,350. The test
`the_bound_is_met` builds a difference that takes a kernel value at 23 members and 0 at one more, so
the folded case really exceeds k − 1, and stays under 92.

**Margins**, with t = ⌈2N/3⌉ and the ramp's t − 16 shares that say nothing: 70 of 70 at N = 128, 113
of 155 at 256, 198 of 326 at 512, 391 of 667 at 1,024, 774 of 1,350 at 2,048. At N = 128 the margin is
zero, as the note says (42 + 28 = 70 = t − 16).

**The sibling-block tests**, rerun with the new challenge. `sibling_blocks_from_a_pair_search_stay_closed`:
the best of 1,024 block hashes (523,776 pairs) shares 4 challenges at N = 128; the adversary, with 42
members corrupted outside those, holds 46 valid keys for the victim's block, and `combine` refuses.
The expected number of pairs at 5 or more was 3.2; a separate Python computation of the same search
gives the same maximum and the same histogram (61 pairs at 4, none at 5), so this is the draw, not a
fault. `sibling_blocks_open_exactly_below_f_plus_k`: the worst pair, built by choosing the hashes,
shares exactly 28 challenges; in exact mode the victim's ciphertext opens at t = f + 28 = 70 and does
not at 71.

What the index does not touch: S's twin statement also needs that a released key for one block says
nothing about the unreleased key for the other when the challenges differ (the one-release lemma for
ternary pairs, `research/silent-tibe/REPORT.md` §4.5 item 5), and S's secrecy with keys released
after the ciphertext. Both remain open.

## 4. The malformed-ciphertext path

**Where it lives.** The note puts it "in the mempool prototype as a binding for S". It is in srpw
(`src/block.rs`), next to the construction whose ciphertexts it judges: the rule needs the tapes, the
key check and the re-encryption, and nothing of the prototype's chain. The prototype has no
dependency on srpw, and adding one would have bought only the toy chain.

**The rule**, as the note specifies it. For each seen ticket the key part of B[n+2] carries either
the ciphertext's tape (2t bytes), from which every validator rebuilds the whole ciphertext with no
key (`Committee::reopen`), or a void mark. A key part with any void also carries, once, the slot's
key set: exactly t valid, distinct releases for the block. A validator checks the key set against the
committee, decrypts every voided ciphertext with it and requires that it fail. A void the key set
opens makes the key part invalid, so a builder cannot pass a good ciphertext off as bad; a key set
without a void, or with more or fewer than t keys, is refused too, so the bytes of a key set are
always attributable to some voided ticket. The verdict is a function of the ciphertext
(`Combined::open`): a ciphertext some tape re-encrypts to is the honest encryption of that tape,
which any t valid keys recover; any other fails under any keys. So the key set the builder chose
decides nothing, and the test checks that two builders with disjoint releases make the same entries.

**Who pays** (`settle`). Every ticket reserves the key set's gas at the calldata price. In B[n+2] the
voided tickets pay it in equal parts (the remainder one unit each to the lowest), and every other
reservation is returned whole.

**The adversary that forces it in every slot** (`a_spoiler_in_every_slot_pays_for_its_key_set`). Four
slots of one registration epoch, eight tickets each; in each slot, a spoiler holding every ticket
with a malformed ciphertext in each (bytes of the right length, a consistent header with a body that
does not open, a ciphertext for another block, a truncated one), then one spoiler among seven honest
senders, then three. In every case the key part carries one key set of the same size, every void is
confirmed, the spoilers together are charged exactly the key set's gas, and every honest ticket is
charged nothing.

**Worst-case bytes per slot** (`void_bytes_per_slot`, `research/srpw/out/void-bytes.txt`; t = ⌈2N/3⌉,
64 tickets, gas at 40 per byte, EIP-7623's calldata floor, which is an assumption of this table):

| N | t | tape | key set | key part, all 64 open | key part, all 64 void | key-set gas | of a 60 M block |
|---|---|---|---|---|---|---|---|
| 128 | 86 | 172 B | 41,452 B | 11,334 B | 41,778 B | 1.66 M | 2.8 % |
| 512 | 342 | 684 B | 164,844 B | 44,102 B | 165,170 B | 6.59 M | 11.0 % |
| 2,048 | 1,366 | 2,732 B | 658,412 B | 175,174 B | 658,738 B | 26.3 M | 43.9 % |

The worst case per slot is the key set plus five bytes per ticket: 41.8 kB at N = 128, whatever the
number of tickets spoiled. These are the note's figures (41 kB, 1.65 M gas, 2.8 %; 6.6 M and 26 M);
they reproduce as measured lengths. The note's point about capacity stands and is not answered by
any of this: an attacker willing to pay can demand the key set in every slot, so every slot must have
room for it, and above a few hundred members the reservation is more gas than most transactions use.

For construction A with code-indexed keys the analogue is simpler: B[n+2] always carries the t seed
releases (33.0 kB at N = 128, table above), and a malformed ciphertext opens to nothing for every
opener alike. There is no separate bad case to pay for.

## 5. One-time votes on the same tree

### 5.1 The Winternitz parameter

`ots.rs` was WOTS+C at w = 256, chosen to minimise bytes on a chain. It now takes w = 16, 32 or 256
(`Winternitz`) in one implementation: 48, 39 or 24 chains, digit sums 360, 604 and 3,060,
signatures of 1,184, 968 and 608 bytes. The w = 256 admission keys are byte for byte as before (their
public seed is derived as before, and a test compares). A key's public seed carries its parameter,
so keys of different parameters from one seed share no chain value.

### 5.2 Positions and erasure

A position (epoch, height, view, kind) is a tag of a new `Kind::Vote`, with the height as the lane and
view·4 + kind as the outcome, in the member's one master, beside its slot keys (`src/vote.rs`). A
`Voter` derives every position's leaf of an epoch's `Layout` and commits one `VoteRecord` root,
which is what a handover lists. Notarize votes and the epoch's single Handover are signatures on a
digest; Finalize and Skip release the position's seed. The rules: voting erases the position;
`decide` erases the height's lane, the views never voted in included; the handover erases the epoch's
whole vote subtree (`Master::puncture_kind`) and leaves the slot keys alone. Each erasure goes to the
`Durable` store before the vote leaves. The schedule refuses to commit or ticket a vote position, and
the resolver refuses a lane of that kind, so vote positions can be given out only by these rules.
`DoubleVote` is two signatures at one position on different digests.

The voter borrows the master instead of owning it: votes and slot keys are positions of one tree, and
one state must record every erasure, since that state is what a restart reads.

### 5.3 Tests

`tests/votes.rs`: a vote verifies at its own position, under its own record, kind and parameter
only; a position is used once; after `decide` a copy of the state forges no vote at that height, in a
view voted in or skipped, while later heights stay usable; after the handover nothing of the epoch is
derivable and no second handover exists; two signatures at one position convict and nothing else
does. The restart test runs a plan of six votes, kills the node at each step either before the
durable write or between the write and the send, restarts it from its disk and has it try every
position again with other digests: no position is ever sent twice. The same test restores a node
from a copy of its disk older than its last vote: it signs that position again and `DoubleVote`
convicts it. That is the hazard the store's contract (keep no older copy) exists for.

### 5.4 Measured

`benches/schedule.rs`, group `votes`, run on one isolated core of the bench host at a pinned 4.0 GHz
(`research/out/votes-bench.out`, with its environment stamp). An epoch of 64 heights and 4 views has
769 leaves and a path of 10.

| | w = 16 | w = 32 | w = 256 | ML-DSA-65 (pqtr-core, same binary) |
|---|---|---|---|---|
| signature | 1,184 B | 968 B | 608 B | 3,309 B |
| vote with position and path | 1,559 B | 1,343 B | 983 B | |
| verify one vote | 209 µs | 352 µs | 1.73 ms | 95 µs |
| verify 100 votes (one height at n = 100) | 20.7 ms | 34.5 ms | 172 ms | |
| verify 2,000 votes (n = 2,000) | 0.42 s | 0.69 s | 3.45 s | |
| key generation per digest-naming position | 436 µs | 707 µs | 3.46 ms | |

A digest-free vote is 375 bytes and verifies in 3.5 µs.

**What the note had wrong.** It placed a digest-naming vote "between 2.5 times slower and 2.3 times
faster than ML-DSA-65", from Alpenglow's optimised implementation (7.5 µs at w = 32) against a native
ML-DSA-65 at 17.6 µs. With this crate's hash, on one core, a vote is 2.2 times slower than this
crate's ML-DSA-65 at w = 16, 3.7 times at w = 32 and 18 times at w = 256. The chain step, this crate's
SHAKE256 with a domain string, costs about 0.57 µs; Alpenglow's figure implies about 0.01 µs per step.
The note's warning about w = 256 at large n is confirmed: 3.45 s per height at n = 2,000. Its choice of
w = 16 or 32 for votes is right, and its claim that this is "the cheapest post-quantum vote
available below a few hundred validators" holds for bytes (1,559 against 3,309) and not, with this
hash, for time. Generating an epoch of 16,384 heights with four views (65,537 digest-naming
positions) takes 28.6 s at w = 16, 46 s at w = 32 and 3.8 minutes at w = 256 on one core.

## 6. Counts

New tests: pqtr-arith 2 (`gf2m`); pqtr-sched 5 in `index.rs`, 2 in `ots.rs`, 5 in `tests/indexed.rs`,
6 in `tests/votes.rs`; ef-mempool-a 4 in `tests/indexed.rs`; srpw 3 in `index.rs` and 6 in
`tests.rs` (one of them the ignored measurement). The crates' fast suites pass: pqtr-sched 115 in the
final run of the crate (unit 55, integration 58, doc 2), ef-mempool-a 44, srpw 30 run and 2
ignored, with `python_reference` passing when run with NumPy.

Mutations: `crates/pqtr-sched/research/mutate_codeindex.py`, 25 mutations of the index, the indexed
roster and opener, the release with erasure, the evidence, the Winternitz parameters and the votes,
25 killed (`research/out/mutate_codeindex.out`). `research/srpw/mutations.py`: 10 new cases (the
challenge map, the folding, the void rule, the key-set count, the ticket order, the settlement) and
one moved with the code it names; 34 of 34 killed (`out/mutations.txt`).
`research/ef-mempool-a/scripts/mutate.py`: 5 new entries for the fifth binding and one moved; the
full run of all 62 is recorded in `out/mutations.txt`.

## 7. What remains

- **The theorem is not machine-checked.** The twin's secrecy rests on the argued form of the
  silent-release paper's adaptive result, a sum over (key, position) pairs (note §2.3). The statement
  to check is that one; nothing of it was done here.
- **Split views.** The closing threshold assumes one canonical twin. With honest releases for r
  other blocks of the slot it is t > f + r(k − 1); at N = 128, t = 86 does not cover r = 2.
- **Construction S's own gaps**, untouched by the index: the one-release lemma for ternary pairs and
  secrecy with keys released after the ciphertext. And the availability rule for S's key directory
  (note §3.3), which decides whether S is deployable without a succinct proof.
- **Votes are not in a consensus protocol.** `pqtr-bft` does not use them; the epoch ML-DSA key that
  the note would erase at the handover does not exist in `pqtr-sched`; the two forward-security lemmas
  are not written. The hash is the thing to change before votes are used at hundreds per height: a
  tweakable hash in the SPHINCS+ form over a faster permutation, measured the same way.
- **Durability is new only where it was added.** `Master::release_indexed` and the voting rules
  persist before anything leaves. The older release rules (`Master::resolve`,
  `Master::resolve_tickets`) and the ratchet that restarts at zero (another crate) still leave it to
  the caller.
- **Ticket-level keys under the symbol** (keeping unseen tickets sealed under the code index) are not
  built.
