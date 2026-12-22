# An encrypted mempool in the shape of Herold's sketch, on committed ML-KEM schedules

21 December 2026. Design and prototype lane. The prototype is the crate beside this file; it depends on `pqtr-sched` and `pqtr-core`. One additive change was made in `pqtr-sched` (`sealed_under`, commit `8ec0d39`). Nothing here is audited or proved.

**Tags.**
- [READ source, place]: I read it there in this lane.
- [RAN command or test]: run in this lane, on a snapshot of commit `8ec0d39` plus this crate (the working tree held another lane's unfinished changes to `pqtr-sched`); outputs are in `out/`.
- [INFERRED]: my own reasoning or arithmetic, checked by nobody.

**Sources.** "The post" is G. Herold, *Towards Encrypted Mempools from Threshold IBE without Batching*, ethresear.ch topic 26040, 18 September 2026, read in full from the text saved in the consensus-release lanes. Ethereum facts come from the `ethereum/consensus-specs` repository at `master`, fetched on the day: `specs/gloas/{beacon-chain,validator,fork-choice}.md`, `specs/electra/beacon-chain.md`, `specs/phase0/{beacon-chain,fast-confirmation}.md`. 3SF is arXiv 2411.00558. L17 and L19 are the remedies and timing reports of the consensus-release lanes. Construction A is `crates/pqtr-sched` with `docs/reports/pqtr-a.md`, `pqtr-a-2.md` and `pqtr-tickets.md`.

**Notation.** N committee members, threshold t, k encrypted transactions per slot. B[n] carries tickets, B[n+1] is the next block on the same chain and carries `etx_seen` for B[n], B[n+2] carries the keys and the decrypted transactions. PTC is the payload timeliness committee. Failure cases A to D are the post's: A revealed early and executed, B revealed and not executed, C neither, D the success.

---

## 0. Answers in brief

1. **The flow maps onto construction A with ticketed lanes, step for step, and runs** [RAN, 18 tests]. The identity "blockhash of B[n]" becomes the pair (slot of B[n], ticket index). The sender seals to the members' committed keys for that pair. `etx_seen` is the lane's outcome. A member releases the cover of the seen tickets once it holds B[n+1] as confirmed, and erases the lane.
2. **It does two things the post's IBE does not.**
   - A ticket whose bit is not set stays sealed. In the post one key sk_id opens every ciphertext under the blockhash, so an encrypted transaction that reached too few of the PTC is read without being executed (the post says so in its section on nonces). Here its key is never released, and after the release no member can derive it [RAN `a_ticket_that_was_not_seen_stays_sealed`].
   - Erasure. A voided, refused or orphaned ticket cannot be opened later by any number of corrupted members [RAN, three tests]. An IBE master key share opens every identity for as long as it exists.
3. **Fork binding.** Keys bound to the slot give the post's property for every reorg except one: two blocks of one proposer in one slot share their keys, and the block that wins opens the tickets of the block that lost [RAN `two_blocks_in_one_slot_share_their_keys`]. That needs a slashable proposer equivocation, whose initial penalty is 1/4096 of the effective balance [READ electra `MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA`]. Three answers are built (§2):
   - a release rule: a member that holds two signed blocks for a slot refuses the slot for good. Not cryptographic; it holds if N − t + 1 members learn of both blocks before they release;
   - keys per ticket, fetched from each member when the ticket is made. Cryptographic; costs one signed answer per member per ticket and a release per ticket;
   - the committed slot keys, opened by a pad per ciphertext. Cryptographic and without any fetch; the member reads the ciphertext, and the release is per ticket.
4. **What cannot be had** [INFERRED, §2.2]: keys fixed before the block exists, no message from a member between the block and the encryption, a release that does not read the ciphertext, and a cryptographic binding to the blockhash. All four together are a threshold IBE. Each of the three answers gives up one.
5. **Requirements of the post** (§3): post-quantum yes; silent setup yes; non-interactive partial decryption yes; public combination yes; threshold a parameter yes; **bandwidth no**. One encrypted transaction is 1,120 B per member: 143.6 kB at N = 128 and 286.9 kB at N = 256 [RAN `examples/sizes.rs`], on the critical path between the block and the PTC deadline. The release is small: one cover of 128 to 229 B per member per slot in the measured cases, whatever k is.
6. **Against the one post-quantum threshold IBE we have numbers for** (C1 v2, n = 100): its ciphertext is 74.4 kB whatever N is, against 112.2 kB here, but each slot costs each validator about 19 MiB of interactive preparation and release traffic. In total bytes per slot construction A is the lighter one up to about 540 encrypted transactions per slot at n = 100, or 265 if a third of the committee stays silent [INFERRED from the two reports, §3.3].
7. **Timing.** Gasper has no decision short of finality (two epochs). The post releases on a fast confirmation, which holds under synchrony and at most 25% Byzantine stake and can be reorged "without any adversarial behavior and without slashing" otherwise [READ fast-confirmation.md]. L19's rule for riding on votes is not met by attestations. So evidence against a member that released for a losing block is slashing-grade only if release waits for finality: about two more slots under 3SF, not available under Gasper (§4.5).

---

## 1. The mapping

### 1.1 Who holds what

| Party | Holds | From when |
|---|---|---|
| Committee member | A 32-byte master (a GGM tree). Per slot of its period, one ticketed tag: 2^bits ML-KEM-768 keys below the slot's node | Before the period. Computed alone [RAN `Member::new`] |
| Chain | Per member one record (member, chain, epoch, count, root), 56 B | Before the period |
| Anyone | The members' key tables (public; 1,184 B per key) | Before the period, if a member or a mirror serves them |
| Sender | The preimage of the ticket commitment, the ticket spending key | Before B[n] |
| Member, after it releases | Nothing of the slot's lane | After B[n+1] is confirmed for it |

### 1.2 Step by step

| # | The post | Here | Built |
|---|---|---|---|
| 0 | Setup of a threshold IBE committee (assumed) | Each member commits its schedule alone and posts one record. No message between members | `slot::Member::new`, `Committee::of` |
| 1 | The ticket: commitment, gas, fee, spending key | Unchanged. Nothing of the scheme enters the ticket | `chain::TicketTx` |
| 2 | B[n] lists tickets in order | The ticket at index j of the block of slot s is ticket j of the lane of slot s. The block's list is the book: one holder per ticket | `slot::lane`, `TicketBook::reserve_at` |
| 3 | The sender encrypts to id = blockhash(B[n]) and signs with the spending key | The sender fetches the N keys for (s, j), checks each against its member's record, seals a 32-byte key to "t of N" under the context H(blockhash, j, ticket), and signs the cell with the spending key | `Committee::access`, `Cell::new` |
| 4 | Each PTC member votes per ticket whether it saw a valid etx | A cell is valid for B[n] if the book admits it (the holder's key signed this ciphertext, the ciphertext names ticket (s, j)) and the ciphertext is sealed under the context of this block | `slot::admits` |
| 5 | B[n+1] commits `etx_seen` within the bounds of the votes | Unchanged. The bitfield is the lane's outcome | `chain::bounds`, `seen_valid` |
| 6 | Each member releases its share of sk_id, or a signed refusal | Each member releases the cover of the set bits, with its multiproof, and erases the lane; or signs a refusal and keeps the lane | `Member::act` |
| 7 | B[n+2] carries sk_id and the decrypted transactions in ticket order, or enough refusals | B[n+2] carries t releases that are exactly the cover of the bitfield and the decrypted transactions in ticket order; or more than N − t refusals | `Committee::key_part`, `refused` |
| 8 | Execution checks the opening of the commitment, the nonce reference, the signature | Unchanged. A ciphertext that is not well formed fails the same way for every opener and is not executed | `KeyPart::Opened` holds `None` for it |

### 1.3 The release condition as a lane predicate

The lane of slot s has one tag and a ticket space; its outcome is a set of tickets. In a member's own view, the lane resolves to the set S when all of these hold [READ `Member::act`]:

1. the block B of slot s is on the chain the member follows, and its payload was not rejected;
2. the child C of B on that chain carries `etx_seen` = S for B (by B's hash);
3. S is within the bounds that the member's own view of the PTC votes allows (more than 80% forces a bit, fewer than 40% forbids it);
4. C is confirmed for the member (§4.5 says what that can mean);
5. the member holds no second signed block for slot s (§2.3).

The lane resolves to the empty set, and is erased, when the payload of B is rejected, when a chain without a block in slot s is finalized, or when the circuit breaker voids the slot. A member that finds 1, 3 or 4 false signs a refusal and keeps the lane: a refusal means "not now" [RAN `three_blocks_open_the_seen_tickets_in_ticket_order`, first part; `withholding_is_tolerated_up_to_m_minus_t`, where a member that refused releases one block later].

### 1.4 Three points where the mapping needed something

- **A cell does not name a block.** `pqtr-sched`'s `Cell` is signed over the reservation and the ciphertext. Two blocks of one slot that list the same ticket at the same index have the same reservation, so the book of either admits the cell [RAN `a_cell_counts_only_for_the_block_its_context_names`]. What names the block is the sender context inside the ciphertext's header. `sealed_under(ciphertext, ctx)` reads it without any release; I added it to `pqtr-sched` for this (commit `8ec0d39`; `cargo test --release -p pqtr-sched --test tickets`: 12 passed [RAN]).
- **The threshold is the protocol's, not the sender's.** Construction A lets a sender pick any policy. Here the chain must open what it promised to execute, so the policy is "t of the committee" for every ticket. A ciphertext under another policy fails with the same error for every opener, and its ticket is not executed [READ `Access::open`: `WrongPolicy`].
- **Validators need keys to check B[n+2].** An opener rebuilds every wrap from the recovered key and compares, also the wraps of members that did not release (that is what stops a sender from splitting openers, and with it any choice for the proposer after it has read the content). The keys of releasing members regenerate from their seeds. For each silent member a validator needs the published key, 1,184 B per ticket: up to 3.2 MB per slot at N = 128 and k = 64 if N − t members stay silent [INFERRED, `out/costs.txt` table 2].

---

## 2. Fork binding

### 2.1 What the slot binding gives

The post uses the blockhash so that "a reorg invalidates that encrypted transaction". With keys per (slot, index):

| Reorg | The post | Here, keys bound to the slot |
|---|---|---|
| B[n] replaced by a block of **another slot**, before any release | C | C. Lane s gets no release; the winning block's tickets are in another lane. After finality every member erases lane s [RAN `a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed`] |
| The same, after the release | B | B for the seen tickets only. Unseen tickets of B[n] stay sealed |
| B[n] replaced by a block of the **same slot** (the proposer equivocated), before any release | C | **B**, unless §2.3 [RAN `two_blocks_in_one_slot_share_their_keys`: all seven members release for the winning block and the losing block's ticket opens] |
| Same B[n], two different `etx_seen` (the next proposer equivocated) | A | A, narrowed: a member releases one cover and erases, so the other fork can only use a bitfield that is a subset of the released one (anyone can cut a smaller cover from a release [READ pqtr-tickets §0.5]). A fork that adds a ticket cannot be opened by honest members [INFERRED, not tested] |
| Same B[n], different numbers of missed slots before `etx_seen` | A | A, the same |

One proposer per slot is what makes the slot a good stand-in for the blockhash: a second block in the same slot is a proposer slashing [READ phase0 `process_proposer_slashing`: two different signed headers, same slot, same proposer]. The penalty is small: effective balance / 4096 at once, about 0.008 ETH on 32 ETH, plus the correlation penalty and the exit [READ electra `slash_validator`; the correlation penalty and exit are from memory]. A proposer that gains from reading one transaction may pay it [INFERRED].

**The attack, concretely** [INFERRED]. The proposer of slot s shows block B, with the victim's ticket at index j, to the victim alone. The victim seals to the keys (s, j) and broadcasts. The proposer publishes B′ with a ticket of its own at index j and broadcasts an encrypted transaction for it. B′ becomes canonical, its bit j is set, and the members release (s, j). The victim's transaction is read and not executed: case B. If the victim's ticket is included again later and the victim's wallet seals the same transaction again, it is case A; a wallet that has sealed for a block that lost its slot must treat the content as public.

### 2.2 What cannot be had

Suppose all of these [INFERRED]:
- the sender computes the ciphertext from data that was public before the block existed, plus the block's hash;
- no member sends anything between the block and the encryption;
- a member's release does not depend on the ciphertext;
- a release for one block opens nothing sealed for another block of the same slot.

Then the scheme is a threshold IBE with the blockhash as identity: fixed public parameters, encryption to any identity, a key share per identity from each member's secret. With per-member ML-KEM keys the public parameters are a finite list of keys, two identities must share a key once there are more identities than keys, and the equivocating proposer chooses both identities. So a construction from committed ML-KEM keys gives up one of the four:

| Gives up | Construction | Section |
|---|---|---|
| the cryptographic binding (keeps it for all reorgs but twins, and adds a rule for twins) | slot keys, refusal rule | §2.3 |
| "no message from a member" (but moves the message before the block, off the critical path) | keys per ticket, fetched | §2.4 |
| "the release does not read the ciphertext" | slot keys, pad per ciphertext | §2.5 |

### 2.3 Slot keys with a refusal rule

A member that holds two signed headers for slot s refuses the slot for good and erases its lane [READ `Member::act`, `refuse_twins`]. The victim's encrypted transaction travels with the signed header of the block it names, so every node that relays it and also knows the winning block holds the proposer's equivocation.

- With N − t + 1 members informed, fewer than t release, and the informed ones can never release: the losing block's ticket stays sealed, and each informed member holds a proof that verifies against the proposer's key [RAN `members_that_hold_both_blocks_of_a_slot_refuse_it_for_good`: m = 7, t = 5, three informed, four releases].
- With only N − t informed, t release and the ticket opens [RAN, same test, second part]. This is the limit of the rule.
- The slot's own tickets are lost with it (case C for them). A proposer can already drop them by not including them, so this adds no power, but it is collateral [INFERRED].
- The binding is therefore: the victim's broadcast must reach N − t + 1 members between the PTC deadline of slot s and their release a block later. The post already assumes that an honest sender's broadcast reaches more than 80% of the PTC by the deadline. An eclipsed victim is not protected; with the blockhash identity of the post it would be [INFERRED].
- A sender can raise the bar: seal only after it has seen attestations for B from a good part of the slot's committee. Attestations are due at 25% of the slot and the PTC votes at 75% [READ gloas `ATTESTATION_DUE_BPS_GLOAS`, `PAYLOAD_ATTESTATION_DUE_BPS`], so the window exists but is a few seconds [INFERRED, not built].
- A refinement that keeps the slot alive: an informed member releases pads (§2.5) for the winning block's ciphertexts instead of refusing. Seeds and pads combine at the opener. The twin stays sealed if N − t + 1 members used pads [INFERRED, not built].

### 2.4 Keys per ticket, fetched when the ticket is made

[READ `src/ticketbound.rs`; RAN `tests/ticketbound.rs`.]

- A member derives a key for the ticket itself: X(seed of a committed window lane, ticket hash) is the master of a one-leaf schedule. The sender asks each member for it before it submits the ticket and gets a signed stamp (the schedule's record, the key with its path, a signature).
- A member releases the ticket's seed only when that ticket is on the chain it follows with its bit set in a confirmed child. The bit can only be set through an encrypted transaction that the victim's spending key signed for that block.
- Two blocks of one slot share nothing: all seven members release for the attacker's ticket in the winning block, and the victim's ciphertext is as sealed as before. No member had to notice the twin [RAN `the_winning_twin_does_not_open_the_ticket_of_the_losing_one`, which also lists the victim's ticket in the winning block and checks that a replay of the victim's signature under the other block or index is invalid].
- A stamp for another ticket, under another member's name, with another signature, or with a changed key is refused before anything is sealed. A member that publishes the seed of a ticket that was never seen is named by its own stamp [RAN `a_stamp_is_checked_and_a_losing_release_names_its_member`].

This is the brief's "hash of the ticket into the GGM path": the member can derive the secret at any path, but the public key at a 256-bit path cannot be committed ahead, so the sender has to get it from the member. A hash step replaces 256 tree levels, and erasure is by window.

**Costs against slot keys.**
- Interaction: every sender reaches every member before it can seal. It is before the ticket lands, so it is not on the critical path, which slot keys cannot say: their key fetch falls between B[n] and the PTC deadline (§3.2).
- A stamp is 4,671 B, of which 3,309 B is the ML-DSA-65 signature [RAN sizes]. A member that signs one Merkle root over the stamps of a short interval brings it near 1.7 kB [INFERRED].
- A member that does not answer is a member the sender cannot seal to. The policy must then be "t of those that answered" with the protocol's absolute t, and the ticket must list them. The prototype uses all N.
- The release is one seed per seen ticket per member: 146 B as `pqtr-sched` encodes a release, 32 B is enough [INFERRED]. There is no cover.
- A ticket is valid in one window, and is erased with the window, not alone [RAN: after `close`, `Punctured`, and the next window still stamps].

**Fetch privacy** [INFERRED].
- At fetch time the ticket is not public yet. Each member learns the ticket's hash and the requester's network address, and can later link that address to the ticket's paying address. First-hop mempool peers learn the same when the ticket is submitted; here all N members do.
- The stamp is not bound to the requester, so a relay, an RPC provider or an anonymous channel can fetch it. A private information retrieval does not apply: the key does not exist before the request. Hiding the ticket hash from the member would take an oblivious evaluation of the derivation, which I did not look for.
- A member can refuse stamps by requester address. It cannot refuse by content or by sender account: the ticket hash shows neither.

**The two other variants in the brief.**
- *Ticket-commitment-indexed leaves* in a committed space of 2^b keys, with the index taken from a hash of the ticket. It needs no fetch from the member, but it does not stop a twin: the proposer grinds a ticket of its own onto the victim's index with 2^b hashes, and b is at most 20 [READ `MAX_TICKET_BITS`]. It also loses the prefix covers (a random set of 1,024 in 4,096 costs 82 kB per member [READ pqtr-tickets §4]) and makes honest tickets collide (about 3% of blocks with 256 tickets at b = 20) [INFERRED].
- *A subtree per (slot, blockhash)*, published by each member when it sees the block. The release is a cover again. But the member's signed root and the sender's fetch both fall on the critical path, after B[n] and before the PTC deadline. Not built.

### 2.5 Slot keys, opened by a pad per ciphertext

[READ `src/shares.rs`; RAN `tests/shares.rs` and the unit test.]

- The member keeps the seed. For each seen ticket it decapsulates its own wrap of the one encrypted transaction on record and publishes the 32-byte pad X(shared secret, header, position). The header holds a label that the member computes from its own chain: H(blockhash, index, ticket). This is the partial decryption the post asks for: each member alone, from the ciphertext, its key and public data.
- The victim's ciphertext copied whole into the winning block's slot: every member refuses it, because its label is not the member's [RAN `a_pad_for_one_block_opens_nothing_sealed_for_its_twin`, part 1].
- A ciphertext under the attacker's label that carries the victim's ML-KEM ciphertexts: every member decapsulates the victim's own ciphertext with the key the victim sealed to, and signs the result. No pad equals the victim's, and the seven answers open nothing of the victim's ciphertext [RAN, part 2].
- After the members erase the slot, all seven states together derive no key of it [RAN, part 3].
- t pads open; a pad that is not the member's is skipped, and once the ciphertext is open a signed wrong pad is evidence; a sender that gives one member a bad share cannot make two sets of openers disagree [RAN `t_pads_open_and_a_wrong_pad_names_its_member`, `a_sender_cannot_split_openers`].

**Costs against slot keys.**
- The member reads ciphertexts. The post counts it as a property of IBE that members need only the identity.
- It relies on IND-CCA security of ML-KEM, because the member decapsulates what a sender chose and publishes a function of the result. Seed release needs IND-CPA only [READ `pqtr-sched` README].
- The release is 32 B per member per seen ticket: 262 kB per slot at N = 128, k = 64. That is 2.9% of the ciphertext bytes the same slot carries [INFERRED: 32 / 1,120].
- A pad is not secret from the sender, so it names a member only under a signature. A cover is checked against the member's committed root with hashes alone and needs none.
- A sender whose pad hashes are wrong leaves fewer than t matching pads. Nobody can then tell the sender's fault from the members' silence without a seed, and seeds must never be shown (that would reopen the twin). The ticket fails; nobody is blamed [INFERRED].

The envelope in `shares.rs` is a toy (bytewise Shamir over GF(2^8), at most 255 members). `pqtr-sched`'s wrap already uses the same pad, X(`pqtr/v2/wrap` ‖ ss ‖ h ‖ l) with the context inside h. What that crate lacks is an opening by pads.

### 2.6 Which one

My recommendation [INFERRED]: slot keys with the refusal rule as the base, because it keeps the one-cover release and needs nothing new from anyone; pads where the twin must be closed cryptographically, because they need no interaction and their release is 3% of bytes the design pays anyway. Keys per ticket buy the same binding and are the only variant whose key fetch is off the critical path; they cost a signed answer from every member to every sender.

---

## 3. The post's requirements, and costs

### 3.1 Requirement by requirement

| Requirement in the post | Verdict | Remarks |
|---|---|---|
| Post-quantum | **Yes** | ML-KEM-768, SHAKE256, Keccak-256. Signatures only on cells, refusals, stamps and pads. There is no proof for the scheme, and no bound for keys opened after the ciphertext is made [READ `pqtr-sched` README, pqtr-tickets §6] |
| Silent setup, so the committee can rotate | **Yes, among members.** | One 56-byte record per member per period, computed alone [RAN]. But members or mirrors must serve keys to senders: N keys per ticket after B[n] for slot keys, or one stamp per member per ticket before it. "Silent" does not mean "offline until release" |
| Non-interactive partial decryption | **Yes** | A cover from the member's own state and the chain; or a pad from the ciphertext, the key and the chain |
| Public combination | **Yes** | Counting releases is hashing only (`verify_exact`). Opening is t key generations and N encapsulations per ticket: 12 ms at N = 128, 163 ms at N = 512, on a loaded machine [RAN sizes] |
| Threshold t a parameter | **Yes** | Any 1 ≤ t ≤ N, exact, no gap between secrecy and reconstruction. Fixed by the protocol in this flow (§1.4) |
| Efficiency, bandwidth | **No, at the post's N** | §3.2. The release is small; the ciphertext is linear in N at 1,120 B per member |
| No batch decryption needed | **Yes**, and more | One cover per member opens the slot's seen tickets and no others |

What the post's IBE has and this does not: a ciphertext that does not grow with N; a sender that needs only the committee's public key; a twin closed with no rule and no extra message.

### 3.2 Bandwidth

**Measured** [RAN `cargo run --release --example sizes`, `out/sizes.txt`; a 4-ticket space, one slot in the schedule]:

| N | t | Encrypted transaction, 32-byte payload | Cell adds | Cover, all seen | Cover, half | Cover, {0, 2} | Stamp | Seed release | Pad, signed |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 11 | 18,125 | 5,339 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |
| 128 | 86 | 143,565 | 5,339 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |
| 256 | 171 | 286,925 | 5,339 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |
| 512 | 342 | 573,645 | 5,339 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |

- The encrypted transaction is 173 + 1,120·N + payload bytes. The payload is 32 B because of the post's key encapsulation: the transaction itself travels ahead under a symmetric key, and only that key goes through the threshold layer.
- The cell's 5,339 B is an ML-DSA-65 key and signature. The post wants a one-time signature there; the ticketed-lanes lane is replacing it with a hash-based one.
- A cover grows by 32 B per level of the member's schedule: 13 levels for a period of 8,192 slots. With a 256-ticket space, a prefix of 64 seen tickets is 608 B per member [INFERRED, `out/costs.txt`].

**Per transaction, by committee size** [INFERRED, `scripts/costs.py`]:

| N | t | To stall, N − t + 1 | ML-KEM-768 wraps | In 128 KiB blobs | ML-KEM-512 wraps | Compact wraps, static | Compact wraps, two keys |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 128 | 86 | 43 | 143.6 kB | 1.10 | 102.6 kB | 9.6 kB | 17.8 kB |
| 256 | 171 | 86 | 286.9 kB | 2.19 | 205.0 kB | 17.8 kB | 34.2 kB |
| 512 | 342 | 171 | 573.6 kB | 4.38 | 409.8 kB | 34.2 kB | 67.0 kB |
| 2,000 | 1,334 | 667 | 2.24 MB | 17.09 | 1.60 MB | 129.4 kB | 257.4 kB |

Reading a transaction early takes t colluding members; stopping the keys takes N − t + 1. Both are over the whole committee in every column. As in any threshold scheme, t members that pool their masters read every ticket of the period as it is broadcast, and nothing surfaces [READ L19 §5 for the general point].

**Per slot** [INFERRED, same script; what every validator receives]:

| N | k | Encrypted transactions | Over a 12 s slot | Covers from all N | Pads or seeds from all N | Keys of N − t silent members |
|---:|---:|---:|---:|---:|---:|---:|
| 128 | 16 | 2.30 MB | 1.5 Mbit/s | 86.0 kB | 65.5 kB | 0.80 MB |
| 128 | 64 | 9.19 MB | 6.1 Mbit/s | 77.8 kB | 262.1 kB | 3.18 MB |
| 128 | 256 | 36.75 MB | 24.5 Mbit/s | 69.6 kB | 1.05 MB | 12.73 MB |
| 256 | 64 | 18.36 MB | 12.2 Mbit/s | 155.6 kB | 524.3 kB | 6.44 MB |
| 512 | 64 | 36.71 MB | 24.5 Mbit/s | 311.3 kB | 1.05 MB | 12.88 MB |

**Where the cost lands.**
- On the critical path. The PTC votes at 75% of the slot and attestations are due at 25% [READ gloas `validator.md`], so a sender has about half a slot to fetch N keys (249 kB at N = 128 with paths, `out/costs.txt` table 3), seal, and get about one blob's worth of bytes to the PTC. The post's key encapsulation takes the transaction off that path; here the threshold layer itself is the large object.
- In the mempool, not on the chain. Encrypted transactions are gossip that every validator must hold until B[n+2]. What goes into B[n+2] is t covers (52 kB at N = 128: 86 covers of 608 B) and the decrypted transactions.
- At the member: 2^bits key generations per slot, 84 s per period of 8,192 slots with 256 tickets per slot, and one 56-byte record [INFERRED from 40 µs per key generation, pqtr-tickets §4]. The key table is 2.5 GB per member per period if anyone materialises it; a member can regenerate one slot's table in about 10 ms instead.
- "The whole validator set" as committee is out of reach: at 10^6 members one encrypted transaction is 1.1 GB.

**Constructions over the full committee that would shrink it.**
- *ML-KEM-512 wraps*: 800 B per member, 29% less, security category 1, still FIPS 203 [INFERRED].
- *Compact wraps* (one shared ciphertext part and 64 or 128 B per member, after mmCipher, ePrint 2025/1000): 8 to 15 times smaller, exact threshold kept. Gated on four open items [READ L17 §1.2 to §1.4]: a well-formedness proof for every key (26 kB each as published, so a batched proof over a member's whole schedule is needed, and ticketed lanes multiply the keys: 2.1 million per member per period at 256 tickets); parameters for the committee size; an exact, portable discrete Gaussian sampler, because openers rebuild the ciphertext; and a proof for keys opened after encryption. Not FIPS 203. Shared randomness without both flooding and key proofs is broken [RAN in pqtr-a §3 and L17 §1.2, not rerun here].
- *A jointly generated key* (one ML-KEM key per slot whose secret the whole committee shares: `pqtr-tske`, `pqtr-mpc`, the silent-OLE prototype): a 1,088 B or 2,808 B ciphertext, threshold kept, but an interactive generation per key at 21.5 to 33.7 kB per member, private against f colluders in `pqtr-mpc` and against 2f in the silent-OLE prototype [READ pqtr-mpc-improve §0, silent-ole-keygen §0]. That is not a silent setup, and at f the collusion threshold is half of t. A key per slot also returns to the post's sk_id: it opens unseen tickets, and it is bound to the slot only. A key per ticket costs more bytes in generation than it saves in ciphertext [INFERRED: 128 × 21.5 kB = 2.8 MB per key against 142 kB saved].
- A *hybrid* that seals to construction A and to a compact layer together does not shrink anything: it still carries A's N wraps. A compact layer saves bytes only in place of A [INFERRED].

### 3.3 Against a threshold IBE

The only post-quantum threshold IBE with measured sizes in this workspace is C1 v2, at n = 100, f = 33, and its one-message variant C1″ [READ `docs/reports/pqtr-c1-v2.md` §4.1; `research/c1-nonce-matrix/REPORT.md` §0]. One identity is one slot, as in the post.

| | Construction A, slot keys, n = 100 | C1 v2 | C1″ (d̄ = 5) |
|---|---|---|---|
| Ciphertext, threshold part | 112.2 kB, linear in n | 74.4 kB, flat in n | 70.3 kB |
| Setup among members | none | DKG: 16.1 MiB received per validator, once per committee | the same |
| Per slot, before the block | none | one pool: 9.82 MiB received per validator, interactive | 50.5 MiB dealing and 18.2 MiB certification |
| Per slot, after the decision: sent | 128 to 608 B, one message | 100.3 kB in two messages | 34.5 kB in one message |
| Per slot, after the decision: received | 12.8 to 61 kB | 9.57 MiB | 3.29 MiB |
| The key in B[n+2] | t covers, 8.6 to 41 kB | one posted key, 48.1 kB | one key |
| Opens unseen tickets of the block | no | yes | yes |
| Twin blocks in one slot | need §2.3, §2.4 or §2.5 | closed by the identity | closed |
| Members erase per slot | yes | pool shares yes; the long-term trapdoor shares no | the same |
| Colluders that read every transaction | t = 67 | f + 1 = 34: their long-term shares are the trapdoor [READ pqtr-c1-v2 §0] | the same |

- C1 v2's release is two message rounds after the decision, which is not the post's non-interactive partial decryption. C1″ is one, with a proof that has an open hole [READ c1-nonce-matrix §0 item 6].
- Both need an interactive DKG and an interactive pool per identity. Neither is a silent setup.
- **Total bytes per slot at n = 100, per validator** [INFERRED]: A costs k × 112.2 kB plus under 0.1 MB when every member releases, and up to 39 kB more per transaction when 33 members stay silent (their ticket keys, §1.4). C1 v2 costs k × 74.4 kB plus about 19.4 MiB (pool and release). A is lighter while k < 540 in the first case and k < 265 in the second.
- At larger n the ciphertext gap grows with n, and so does C1's dealing traffic; I have no C1 numbers above n = 100 except one unfinished run at n = 2,000.

So neither meets the post's bandwidth goal. A fails it in the ciphertext, C1 in everything around the ciphertext.

---

## 4. Rotation, liveness, the circuit breaker, evidence, timing

### 4.1 Rotation

- A member joins by computing its schedule and posting one record. It needs no other member and no ceremony [RAN: every test builds its committee this way].
- A committee chosen one period ahead, as Ethereum's sync committee is, gives each new member the period's lead to compute 2^bits keys per slot (table in `out/costs.txt` §4) [INFERRED; the sync committee's schedule is from memory, not re-read].
- A member that posts no record is absent. N is then smaller and t must be defined over the records that exist.
- Leaving needs nothing: a member has erased every lane it resolved, and its remaining state opens only lanes that will never resolve.
- Open, as in pqtr-tickets §6: a member can commit a copy of another member's key. `Access::new` then refuses the pair, and the sender must drop one of the two without knowing which copied.

### 4.2 Liveness and withholding

- N − t members may withhold for good: t covers open every seen ticket [RAN `withholding_is_tolerated_up_to_m_minus_t`].
- Only a release that is exactly the cover of the bitfield counts toward t [RAN, same test: a cover of one of the two seen tickets is not counted]. A member therefore cannot open some seen tickets and withhold others while being counted. With keys per ticket or pads it can; what it sees of the ticket is its paying address, not its content.
- More than N − t signed refusals let the next block go without a key. Fewer do not [RAN]. A refusal keeps the lane, so the key can follow in a later block, as in the post's section on refusal.
- If neither t covers nor N − t + 1 refusals arrive, no valid B[n+2] exists; the slots count as missed and the circuit breaker ends it. This is the post's situation exactly.

### 4.3 Circuit breaker and dynamic availability

- The breaker stops new tickets after too many bad slots in a window, and voids pending tickets after too many in a row [RAN `the_circuit_breaker_voids_pending_tickets`; the two thresholds are parameters of the toy].
- Voiding erases the lanes. After it no member can release, whoever asks and whenever [RAN: `act` returns `Punctured`]. The post lands in case C "and/or B" here; with erasure it is C unless t members had already published their covers. With IBE the key shares for the voided identity exist for as long as the master key does [INFERRED].
- A rejected payload voids its block's tickets the same way [RAN `a_rejected_payload_voids_its_tickets`].
- The chain itself never waits for the committee longer than the breaker allows, so dynamic availability is the post's.

### 4.4 Evidence

| What happened | Object | Checked with | Sound when |
|---|---|---|---|
| A member's seed for a ticket outside the final bitfield (a cover that reaches too far, or a release for a block that lost) | `ExcludedTicket`: one ticket opening against the final ticket list of the slot | Keccak-256 only; the member is named by its committed tree, with no signature [RAN `a_release_for_a_ticket_that_was_not_included_names_its_member`] | Only if honest members release after finality. An honest member that released on a confirmed block that is then reorged is hit by the same object [RAN `the_evidence_is_only_as_final_as_the_confirmation`] |
| The same with keys per ticket | `LosingRelease`: the member's stamp and its seed | One signature, hashes [RAN] | The same |
| A wrong pad | A signed pad, after the ciphertext is open | One signature [RAN] | Always |
| Two blocks in one slot | Ethereum's proposer slashing | Two signatures [RAN in the toy] | Always |
| A release before B[n+1] | Datable only if the release itself lands on the chain before that block [READ L19 §6 item 3] | | Private early release by t members is invisible, as in every threshold scheme |
| Two covers of one member for one slot | Not evidence: anyone can cut a smaller cover from a release [READ pqtr-tickets §0.5] | | |

Under a fast confirmation rule the first two rows can only be an accusation that the member answers: it shows the signed child block with that bitfield and attestations of confirming weight for it. Without such an answer the release had no basis [INFERRED, not built].

### 4.5 When may a member release?

**The rule** [READ L19 §2.1]: a share may ride on a vote only if an honest validator casts that vote for one binding per context, f + 1 honest votes make the binding univalent (the vote of a locked validator), the binding names the decision unit, and the threshold equals the finalization quorum. Otherwise release after local decision.

**What "decision" is in Ethereum.**
- *Gasper today.* The only decision is finality, two epochs after the fact. An LMD-GHOST attestation is not the vote of a locked validator: a later attestation replaces it, and no number of them makes a block univalent without synchrony. So no attestation can carry a share under L19's rule, and release after decision means a delay of minutes [INFERRED from the rule].
- *The fast confirmation rule.* A block is confirmed if, under synchrony ("attestations created by honest validators in any slot are received by the end of that slot") and at most 25% Byzantine stake, it will stay canonical. "If this assumption is broken, confirmed blocks can be reorged without any adversarial behavior and without slashing" [READ `fast-confirmation.md`, introduction and `CONFIRMATION_BYZANTINE_THRESHOLD`].
- *The post.* A member releases if B[n] is in its preferred fork, B[n+1] "has sufficiently many attestation votes (essentially looking at some form of fast confirmation rule)", and it deems the bitfield valid. The post knows the consequence and lists it: its four reorg cases, and "once sk_id has been released, it is not tied to the fork". Its mitigation is to have the committee attest every slot and to require a committee supermajority on the block that carries the key.
- *3SF.* A chain proposed by an honest validator in slot t is finalized by the end of slot t + 2 under synchrony with two thirds honest and active [READ 2411.00558, introduction]. Release after local finality of B[n+1] then costs about two slots more than a fast confirmation: keys in the fourth or fifth block after the ticket instead of the second [INFERRED].

**What that means here.**
- In L19's terms the exposure under a fast confirmation is not bounded by f: without synchrony every honest member can release for a block that loses, and the threshold does not help. That is the post's accepted risk, not something this construction changes [INFERRED].
- Erasure gives L19's first condition for free: a member releases one cover per slot and cannot release a second [RAN: `Punctured` after `act`]. It does not give the second.
- With release gated on finality (3SF), the reorg rows of §2.1 need one third of the stake to be slashable, every row of §4.4 is sound, and the committee needs no attestation duty of its own. When finality stalls, no member releases, the breaker voids, and the chain continues without the encrypted mempool [INFERRED].
- The prototype takes "confirmed" as an input: the test decides which blocks a member holds as confirmed. Nothing here models fork choice.

---

## 5. The prototype

### 5.1 What was built

| File | Content |
|---|---|
| `src/chain.rs` | A block tree, tickets, the bitfield, the key part of a block, signed headers and proposer equivocation, the vote bounds, the circuit breaker, an encrypted transaction whose signature names the block |
| `src/slot.rs` | The committee member with slot lanes (`act`, `finalize`, `void`), refusals, the cell admission rule, the committee's checks (`releasers`, `refused`, `key_part`) |
| `src/ticketbound.rs` | Stamps, the per-ticket schedule, release, window erasure, `LosingRelease` |
| `src/shares.rs` | The pad envelope: sealing, a member's partial decryption, opening with the rebuild check, signed pads |
| `examples/sizes.rs`, `scripts/costs.py` | Measured sizes; arithmetic |
| `scripts/mutate.py` | Source mutations |

It is a toy in these ways: m = 7, t = 5, a PTC of 10, a 4-ticket space; no fork choice, no gossip, no gas, no commitment opening; two valid cells for one ticket are not treated; `Committee::key_part` takes the encrypted transactions and keys as arguments where a block would carry or reference them; in `ticketbound` the window's secret is the ML-KEM seed of the window's tag used as a hash key, where a real build would take a node of its own.

### 5.2 Tests

[RAN `cargo test --release` in this crate, on a snapshot of commit `8ec0d39` plus this crate: 18 passed (3 unit, 11 in `tests/flow.rs`, 2 in `tests/shares.rs`, 2 in `tests/ticketbound.rs`).]

The five tests the brief asks for, slot keys:
- *A reorged ticket stays sealed*: `a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed`. It also shows what the claim rests on before finality: copies of t members' states taken while the losing fork was alive open the ticket, t − 1 do not; after `finalize` no state does. For twins: `two_blocks_in_one_slot_share_their_keys` (the leak), `members_that_hold_both_blocks_of_a_slot_refuse_it_for_good` (the rule and its limit).
- *A ticket not seen stays sealed*: `a_ticket_that_was_not_seen_stays_sealed`. A bitfield that sets a forbidden bit gets seven refusals and no erasure.
- *Included tickets open with t of m*: `three_blocks_open_the_seen_tickets_in_ticket_order`, from any five releases, in ticket order, and not from four.
- *Withholding up to m − t*: `withholding_is_tolerated_up_to_m_minus_t`.
- *Evidence names the member*: `a_release_for_a_ticket_that_was_not_included_names_its_member`; it verifies against that member's record and no other, and no honest release yields it.

Beyond the brief: `a_cell_counts_only_for_the_block_its_context_names`, `the_evidence_is_only_as_final_as_the_confirmation`, `the_circuit_breaker_voids_pending_tickets`, `a_rejected_payload_voids_its_tickets`, the two `ticketbound` tests, the two `shares` tests, and the unit tests `vote_bounds_at_the_edges` and `a_sender_cannot_split_openers`.

### 5.3 Mutations

[RAN `python3 -I scripts/mutate.py`, test profile, on the same snapshot; output in `out/mutations.txt`.] Each mutation removes one mechanism in this crate's sources; a named test must then fail. The runner restores each file and compares it byte for byte; a mutation that does not compile is reported as broken, not as killed.

Before the first run I read the tests against the list and found that five mutations would survive. I changed the tests first: `vote_bounds_at_the_edges` and `a_sender_cannot_split_openers` are new for three of them, the count of refusals in the reorg test is for `release-off-chain`, and the stamp with another signature is for `stamp-unsigned`. The run below is the first and only full run.

```
admit-without-context: KILLED by a_cell_counts_only_for_the_block_its_context_names (a cell is admitted only under the context of its block)
no-twin-rule: KILLED by members_that_hold_both_blocks_of_a_slot_refuse_it_for_good (a member with two headers of a slot refuses the slot)
release-unconfirmed: KILLED by three_blocks_open_the_seen_tickets_in_ticket_order (no release before the child is confirmed)
accept-any-bitfield: KILLED by a_ticket_that_was_not_seen_stays_sealed (no release for a bitfield the member's votes do not allow)
release-off-chain: KILLED by a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed (no release for a block that is not on the member's chain)
keep-orphaned-lanes: KILLED by a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed (finality erases the lane of an empty slot)
count-any-cover: KILLED by withholding_is_tolerated_up_to_m_minus_t (only the exact cover of the bitfield counts toward t)
refused-at-m-minus-t: KILLED by withholding_is_tolerated_up_to_m_minus_t (a key-refused block needs more than m - t refusals)
release-without-erasure: KILLED by three_blocks_open_the_seen_tickets_in_ticket_order (a member erases the lane when it releases)
void-keeps-lane: KILLED by the_circuit_breaker_voids_pending_tickets (the circuit breaker erases the lane)
rejected-keeps-lane: KILLED by a_rejected_payload_voids_its_tickets (a rejected payload erases the lane)
vote-bound-must: KILLED by chain::tests::vote_bounds_at_the_edges (more than 80% for a forced bit)
vote-bound-must-not: KILLED by chain::tests::vote_bounds_at_the_edges (fewer than 40% for a forbidden bit)
etx-signature-without-block: KILLED by the_winning_twin_does_not_open_the_ticket_of_the_losing_one (the spending key signs the block and the index)
pad-without-label-check: KILLED by a_pad_for_one_block_opens_nothing_sealed_for_its_twin (a member refuses a ciphertext under another label)
pad-ignores-header: KILLED by a_pad_for_one_block_opens_nothing_sealed_for_its_twin (the pad is a function of the header)
open-without-reencryption: KILLED by shares::tests::a_sender_cannot_split_openers (an opener rebuilds the ciphertext from K)
pad-hash-unchecked: KILLED by t_pads_open_and_a_wrong_pad_names_its_member (a pad counts only if it matches its hash)
ticket-key-ignores-ticket: KILLED by the_winning_twin_does_not_open_the_ticket_of_the_losing_one (a ticket's key is a function of the ticket)
stamp-for-any-ticket: KILLED by a_stamp_is_checked_and_a_losing_release_names_its_member (a stamp is for the ticket it is used with)
stamp-unsigned: KILLED by a_stamp_is_checked_and_a_losing_release_names_its_member (a stamp is signed by its member)
losing-release-ignores-seen: KILLED by a_stamp_is_checked_and_a_losing_release_names_its_member (a release for a seen ticket is no evidence)
window-not-erased: KILLED by the_winning_twin_does_not_open_the_ticket_of_the_losing_one (closing a window erases its secret)
summary: 23 of 23 mutations killed
```

Not mutated: `pqtr-sched` itself (its ticket mechanisms have their own runner, pqtr-tickets §3), the `Refusal` and `SignedHeader` signature checks, and `LosingRelease`'s key-hash comparison.

---

## 6. Open, not done, not read

**Open.**
- No proof of anything. The secrecy claim for unseen tickets is pqtr-tickets §6's open statement with the bitfield as the adaptively chosen set. The pad envelope needs a statement of its own: a labelled, IND-CCA-based threshold decryption with erasure.
- The twin under slot keys is closed by a rule, not by cryptography, unless pads or per-ticket keys are used.
- Key availability on the critical path: who serves N keys per ticket to senders within half a slot, and the keys of silent members to validators.
- The compact-wrap gates of L17 §1.4, which decide whether the factor 8 to 15 is real.
- An opening by pads inside `pqtr-sched`'s envelope, in place of the toy.
- Evidence under a fast confirmation rule: the accusation-and-answer form of §4.4 is not specified.

**Not done.**
- No fork choice, attestations or confirmation rule in the prototype; "confirmed" is an input.
- The subtree-per-blockhash variant, the pads-on-equivocation refinement and the sender's attestation wait are described, not built.
- The post's treatment of two valid encrypted transactions for one ticket, its gas accounting and its missed-slot bookkeeping are not modelled beyond the key part of a block.
- The ticketed-lanes lane is changing `Cell` to a one-time hash-based key and `Master::resolve_tickets` to take a decision issued by the `Resolver`. This crate builds against `pqtr-sched` at commit `8ec0d39` and will need both changes; the second is the right home for `Member::act`'s conditions.
- Timings are from one run on a heavily loaded 24-thread machine and are upper bounds.

**Not read.**
- LUCID and the FOCIL specification beyond what the post says of them (the search service was unavailable; EIP-7805 was fetched and not read). The FCR paper (arXiv 2405.00549): only the specification's introduction and configuration. 3SF beyond its introduction. EIP-7732's own text beyond the constants and data structures in the specification files. The papers the post cites on threshold encryption (ePrint 2025/1665 was read by L17, not by me).
- mmCipher and HSW25 at first hand: §3.2 relies on L17's reading.

## Reproduce

```
cargo test --release                              # in this directory
cargo run --release --example sizes               # out/sizes.txt
python3 -I scripts/costs.py                       # out/costs.txt
python3 -I scripts/mutate.py                      # out/mutations.txt
cargo test --release -p pqtr-sched --test tickets # at the workspace root, for sealed_under
```
