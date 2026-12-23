# An encrypted mempool in the shape of Herold's sketch, on committed ML-KEM schedules

21 December 2026. Design and prototype lane. The prototype is the crate beside this file; it depends on `pqtr-sched` and `pqtr-core`. One additive change was made in `pqtr-sched` (`sealed_under`, commit `8ec0d39`). Nothing here is audited or proved. §7 was added later the same day: a fourth binding (private key delivery, 32 B per member in the public ciphertext), and the port of this crate to the current `pqtr-sched`.

**Tags.**
- [READ source, place]: I read it there in this lane.
- [RAN command or test]: run in this lane, on a snapshot of commit `8ec0d39` plus this crate (the working tree held another lane's unfinished changes to `pqtr-sched`); outputs are in `out/`. In §7, and where §3.2 and §5.2 say so, it means the working tree late on the same day, after the port (§7.9): `pqtr-sched` at commit `9e8804f`, and the tests run once more at commit `af18f17`. The sizes of §3.2 were measured again there, and one of them changed: what a cell adds.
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
4. **What cannot be had** [INFERRED, §2.2]: keys fixed before the block exists, no message from a member between the block and the encryption, a release that does not read the ciphertext, and a cryptographic binding to the blockhash. All four together are a threshold IBE. Each of the three answers gives up one. *Withdrawn 2026-12-22* (§2.7): the argument counts keys of one member, and the binding needs t − f members at once; a fifth binding, code-indexed slot keys, has all four, closes the twin for every t ≥ f + k (74 at N = 128), and is built and tested.
5. **Requirements of the post** (§3): post-quantum yes; silent setup yes; non-interactive partial decryption yes; public combination yes; threshold a parameter yes; **bandwidth no**. One encrypted transaction is 1,120 B per member: 143.6 kB at N = 128 and 286.9 kB at N = 256 [RAN `examples/sizes.rs`], on the critical path between the block and the PTC deadline. The release is small: one cover of 128 to 229 B per member per slot in the measured cases, whatever k is.
6. **Against the one post-quantum threshold IBE we have numbers for** (C1 v2, n = 100): its ciphertext is 74.4 kB whatever N is, against 112.2 kB here, but each slot costs each validator about 19 MiB of interactive preparation and release traffic. In total bytes per slot construction A is the lighter one up to about 540 encrypted transactions per slot at n = 100, or 265 if a third of the committee stays silent [INFERRED from the two reports, §3.3].
7. **Timing.** Gasper has no decision short of finality (two epochs). The post releases on a fast confirmation, which holds under synchrony and at most 25% Byzantine stake and can be reorged "without any adversarial behavior and without slashing" otherwise [READ fast-confirmation.md]. L19's rule for riding on votes is not met by attestations. So evidence against a member that released for a losing block is slashing-grade only if release waits for finality: about two more slots under 3SF, not available under Gasper (§4.5).
8. **A fourth binding, added later (§7).** The members' committed keys carry a symmetric key per member and context, point to point, and the public ciphertext holds 32 B per member: 4.3 kB at N = 128. The twin is closed without a rule, a block carries one 32-byte key per ticket, and gossip per slot falls 6.5 times. It costs N point-to-point messages per transaction, two signed messages per member per slot, and a split of the tolerance for silent members (§7.4). It is what I would now build on, if N point-to-point messages inside half a slot are acceptable [INFERRED].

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
| the same item, in another way: the release is a secret per ciphertext that the sender sent the member beforehand; the member reads no public ciphertext | slot keys that carry a symmetric key per member and context | §7 |

*Correction, 2026-12-22.* The last step is wrong. Two identities share a key of one member once there are more identities than keys, but a release opens a ciphertext only from t shares, and an adversary with f corrupt members needs two identities that share keys at t − f honest members at once. If each member's key for an identity is the symbol of a Reed–Solomon codeword of the identity at the member's position, two identities share at most k − 1 members' keys, whatever they are (§2.7). The four properties above hold together for every threshold t ≥ f + k.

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

§7 adds a fourth binding and changes this recommendation (§0 item 8).

---

### 2.7 Code-indexed slot keys (added 2026-12-22)

The fifth binding (`Member::indexed`, `Committee::indexed` in `src/slot.rs`, on `pqtr-sched`'s `CodeIndex`; design and proof in `docs/horizon/01-mempool.md` §2; report `docs/reports/pqtr-codeindex.md`). Each member commits one ticketed lane per slot with 2^m keys (256 over GF(2^8) at N = 128). For a block of hash id, member i's key is the leaf P_id(α_i), the i-th symbol of the Reed–Solomon codeword whose k = 32 coefficients are the bits of id. A sender fetches the N selected keys once the block is known and seals to them; a member that holds the block's child as confirmed releases its one leaf, erases the slot and persists the erasure before the release leaves. No member refuses anything: two blocks of one slot share at most k − 1 = 31 members' keys, so a proposer that equivocates, corrupts f = 42 members after seeing both blocks and gets every honest member's release for the winner holds at most 73 keys of the victim's ciphertext, short of t = 74 or the post's 86 [RAN `tests/indexed.rs`, `the_searched_twin_stays_closed_under_the_code_index`: 128 members, 2048 × 2048 candidate pairs searched, best agreement 7]. The same adversary against slot keys opens the victim's transaction [RAN `the_same_adversary_opens_the_twin_under_slot_keys`]. Sizes [RAN `examples/sizes.rs`, `out/sizes.txt`]: the ciphertext is 143,593 B at N = 128, 1,121.8 B per member (the roster name in the header is 28 B longer than the slot binding's); a member's table is 303 kB per slot, served by anyone; the N selected keys with paths are 195 kB, fetched between the block and the deadline; a release is one leaf, 384 B, and B[n+2] carries t of them, 33 kB at t = 86. What it gives up: one release opens every ciphertext addressed to the block, also those of tickets that the bitfield left out (§0 item 2 does not hold for this binding).

## 3. The post's requirements, and costs

### 3.1 Requirement by requirement

| Requirement in the post | Verdict | Remarks |
|---|---|---|
| Post-quantum | **Yes** | ML-KEM-768, SHAKE256, Keccak-256. Signatures only on cells, refusals, stamps and pads. There is no proof for the scheme, and no bound for keys opened after the ciphertext is made [READ `pqtr-sched` README, pqtr-tickets §6] |
| Silent setup, so the committee can rotate | **Yes, among members.** | One 56-byte record per member per period, computed alone [RAN]. But members or mirrors must serve keys to senders: N keys per ticket after B[n] for slot keys, or one stamp per member per ticket before it. "Silent" does not mean "offline until release" |
| Non-interactive partial decryption | **Yes** | A cover from the member's own state and the chain; or a pad from the ciphertext, the key and the chain |
| Public combination | **Yes** | Counting releases is hashing only (`verify_exact`). Opening is t key generations and N encapsulations per ticket: 11 ms at N = 128, 89 ms at N = 512, on a loaded machine [RAN sizes] |
| Threshold t a parameter | **Yes** | Any 1 ≤ t ≤ N, exact, no gap between secrecy and reconstruction. Fixed by the protocol in this flow (§1.4) |
| Efficiency, bandwidth | **No, at the post's N** | §3.2. The release is small; the ciphertext is linear in N at 1,120 B per member. With §7 it is 32 B per member in public; §7.7 says what remains |
| No batch decryption needed | **Yes**, and more | One cover per member opens the slot's seen tickets and no others |

What the post's IBE has and this does not: a ciphertext that does not grow with N; a sender that needs only the committee's public key; a twin closed with no rule and no extra message.

### 3.2 Bandwidth

**Measured** [RAN `cargo run --release --example sizes`, `out/sizes.txt`, measured again after the port; a 4-ticket space, one slot in the schedule]:

| N | t | Encrypted transaction, 32-byte payload | Cell adds | Cover, all seen | Cover, half | Cover, {0, 2} | Stamp | Seed release | Pad, signed |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 11 | 18,125 | 686 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |
| 128 | 86 | 143,565 | 686 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |
| 256 | 171 | 286,925 | 686 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |
| 512 | 342 | 573,645 | 686 | 128 | 160 | 229 | 4,671 | 146 | 3,381 |

- The encrypted transaction is 173 + 1,120·N + payload bytes. The payload is 32 B because of the post's key encapsulation: the transaction itself travels ahead under a symmetric key, and only that key goes through the threshold layer.
- The cell's 686 B is the reservation and a one-time hash-based signature of 608 B, as the post wants. It was 5,339 B, an ML-DSA-65 key and signature, when this section was first measured; the ticketed-lanes lane replaced it.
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
- At the member: 2^bits key generations per slot, 38 s per period of 8,192 slots with 256 tickets per slot, and one 56-byte record [INFERRED from 18.2 µs per ticket key with both trees, the measured 74.4 ms for 4,096 in `crates/pqtr-sched/research/out/ticket_sizes.out`; `scripts/costs.py` §4. Correction, 22 December 2026: an earlier text used 40 µs per key and gave 84 s and 10 ms]. The key table is 2.5 GB per member per period if anyone materialises it; a member can regenerate one slot's table in about 5 ms instead.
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
| `src/private.rs` | §7: the envelope over GF(2^16), deliveries, the member's store, holdings, responses, opening with and without paths, the block's key part, evidence |
| `examples/sizes.rs`, `examples/private.rs`, `scripts/costs.py` | Measured sizes; arithmetic |
| `scripts/mutate.py` | Source mutations |

It is a toy in these ways: m = 7, t = 5, a PTC of 10, a 4-ticket space; no fork choice, no gossip, no gas, no commitment opening; two valid cells for one ticket are not treated; `Committee::key_part` takes the encrypted transactions and keys as arguments where a block would carry or reference them; in `ticketbound` the window's secret is the ML-KEM seed of the window's tag used as a hash key, where a real build would take a node of its own.

### 5.2 Tests

[RAN `cargo test --release` in this crate, on a snapshot of commit `8ec0d39` plus this crate: 18 passed (3 unit, 11 in `tests/flow.rs`, 2 in `tests/shares.rs`, 2 in `tests/ticketbound.rs`). After the port and §7: 34 passed, the same 18 among them (§7.9).]

The five tests the brief asks for, slot keys:
- *A reorged ticket stays sealed*: `a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed`. It also shows what the claim rests on before finality: copies of t members' states taken while the losing fork was alive open the ticket, t − 1 do not; after `finalize` no state does. For twins: `two_blocks_in_one_slot_share_their_keys` (the leak), `members_that_hold_both_blocks_of_a_slot_refuse_it_for_good` (the rule and its limit).
- *A ticket not seen stays sealed*: `a_ticket_that_was_not_seen_stays_sealed`. A bitfield that sets a forbidden bit gets seven refusals and no erasure.
- *Included tickets open with t of m*: `three_blocks_open_the_seen_tickets_in_ticket_order`, from any five releases, in ticket order, and not from four.
- *Withholding up to m − t*: `withholding_is_tolerated_up_to_m_minus_t`.
- *Evidence names the member*: `a_release_for_a_ticket_that_was_not_included_names_its_member`; it verifies against that member's record and no other, and no honest release yields it.

Beyond the brief: `a_cell_counts_only_for_the_block_its_context_names`, `the_evidence_is_only_as_final_as_the_confirmation`, `the_circuit_breaker_voids_pending_tickets`, `a_rejected_payload_voids_its_tickets`, the two `ticketbound` tests, the two `shares` tests, and the unit tests `vote_bounds_at_the_edges` and `a_sender_cannot_split_openers`.

### 5.3 Mutations

[RAN `python3 -I scripts/mutate.py`, test profile, on the same snapshot.] The list has since grown to 54 and `out/mutations.txt` holds the later run (§7.9); the output below is the first run's. Each mutation removes one mechanism in this crate's sources; a named test must then fail. The runner restores each file and compares it byte for byte; a mutation that does not compile is reported as broken, not as killed.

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
- The twin under slot keys is closed by a rule, not by cryptography, unless pads, per-ticket keys or private delivery (§7) are used.
- Key availability on the critical path: who serves N keys per ticket to senders within half a slot, and the keys of silent members to validators.
- The compact-wrap gates of L17 §1.4, which decide whether the factor 8 to 15 is real.
- An opening by pads inside `pqtr-sched`'s envelope, in place of the toy.
- Evidence under a fast confirmation rule: the accusation-and-answer form of §4.4 is not specified.

**Not done.**
- No fork choice, attestations or confirmation rule in the prototype; "confirmed" is an input.
- The subtree-per-blockhash variant, the pads-on-equivocation refinement and the sender's attestation wait are described, not built.
- The post's treatment of two valid encrypted transactions for one ticket, its gas accounting and its missed-slot bookkeeping are not modelled beyond the key part of a block.
- Done since (§7.9): the port to `pqtr-sched`'s one-time ticket keys and `Resolver` decisions.
- Timings are from one run on a heavily loaded 24-thread machine and are upper bounds.

**Not read.**
- LUCID and the FOCIL specification beyond what the post says of them (the search service was unavailable; EIP-7805 was fetched and not read). The FCR paper (arXiv 2405.00549): only the specification's introduction and configuration. 3SF beyond its introduction. EIP-7732's own text beyond the constants and data structures in the specification files. The papers the post cites on threshold encryption (ePrint 2025/1665 was read by L17, not by me).
- mmCipher and HSW25 at first hand: §3.2 relies on L17's reading.

## 7. Private key delivery, public symmetric wraps

Added late on 21 December 2026. Built in `src/private.rs`, tested in `tests/private.rs`. In this section [RAN] means run on the working tree late that day, with `pqtr-sched` at commit `9e8804f` (one-time ticket keys, `Resolver` decisions); the whole crate was ported to it first (§7.9). The tests were run once more at commit `af18f17`; the mutations and measurements are from the hour before. "(b)" is the construction of §1 to §3: slot keys, one public ML-KEM wrap per member.

### 7.0 In brief

1. **The public ciphertext is 161 + 32·N bytes**: 4,257 B at N = 128, 8,353 B at 256, 16,545 B at 512, 65,697 B at 2,048 [RAN `examples/private.rs`]. That is 33.7 to 34.9 times below (b).
2. **A twin block opens nothing of its twin, with no rule and no fetch** [RAN `the_block_that_wins_a_slot_does_not_open_its_twin`]. Each member holds a symmetric key per sender context. All seven members answer for the block that won, and the losing block's ticket stays sealed. The seed of the committed ML-KEM key is never published.
3. **A block carries one 32-byte key per seen ticket, and a validator checks it with hashes alone** [RAN `seen_tickets_open_with_t_of_n_and_the_block_carries_one_key`]. No validator needs a member's ML-KEM key. §1.4's third point (up to 3.2 MB of silent members' keys per slot) is gone.
4. **Gossip per slot falls 6.5 times, not 34 times** [INFERRED, `out/costs.txt` table 6]: 1.43 MB against 9.31 MB at N = 128 and 64 tickets. Of the 1.43 MB, 0.85 MB is two ML-DSA-65 signatures per member per slot.
5. **Surprise: delivery is a second availability problem** (§7.4). The timeliness committee sees the public ciphertext and cannot see whether the members got their keys. Without a rule, a sender that delivers to t − 1 members and one silent member leave a seen ticket that can neither be opened nor refused. The rule built here: each member signs which tickets it holds a key for, and a bit must not be set for a ticket that fewer than `hold` members hold. (b)'s one tolerance, N − t silent members, splits into two that add up to it: N − hold members without a delivery, and hold − t holders that withhold.
6. **Surprise: a released key names nobody** (§7.6). k_i is the sender's own value, so the sender can publish it too. A key is evidence against a member only under that member's signature. In (b) a published seed names its member through the committed tree, with no signature.
7. **The sender pays**: N point-to-point messages of 2,105 to 2,233 B per transaction, 269 kB at N = 128 and 1.11 MB at 512 [RAN sizes; INFERRED totals]. In (b) the sender publishes 144 kB once.
8. **IND-CCA security of ML-KEM is required** (§7.2), as in §2.5.

### 7.1 The construction

[READ `src/private.rs`.] The sender's ticket is at index j of block B of slot s; label = H(blockhash(B), j, ticket).

| Step | Who | What |
|---|---|---|
| 1 | Sender | Draw K. Everything public is a function of K, the label and (t, N): a key k_i = X(K, label, t, N, i) per member; a Merkle root over H(k_i); a polynomial of degree t − 1 over GF(2^16)^16 with K as constant term and the other coefficients derived from K; the wrap of member i, its share XOR X(k_i); the body under X(K, header) |
| 2 | Sender | Public encrypted transaction: header (label, t, N, root; 81 B), N wraps of 32 B, body. Signed by the ticket's one-time key, over the header and over the rest apart |
| 3 | Sender to member i, point to point | A delivery: the signed header (757 B with the signature), an ML-KEM-768 encapsulation to member i's committed key for (s, j) with fresh coins (1,088 B), k_i masked by X(shared secret, header, i, H(ML-KEM ciphertext)) (32 B), and the path of H(k_i) to the root (32·⌈log2 N⌉ B) |
| 4 | Member | Checks (§7.2), stores (label → k_i, path) |
| 5 | Member, before the bitfield | Signs which tickets of B it holds a key for |
| 6 | Member, when §1.3's predicate resolves B | Signs the k_i of the seen tickets it holds, then erases every key of slot s and the lane of slot s |
| 7 | Anyone | t keys give t shares, the shares give K, and K rebuilds the whole public ciphertext, which must match byte for byte |

- No member's ML-KEM key enters the public ciphertext. The ML-KEM ciphertext only carries k_i, so its coins need not come from K, and nobody ever rebuilds it.
- Against §2.2's list: the sender still computes from data fixed before the block plus the blockhash, and no member sends the sender anything. What is given up is the third item. A member's release is a per-ciphertext secret, so the member must take a per-ticket message from the sender before it can release. Unlike §2.5 the member never reads the public ciphertext: it reads 2.1 kB addressed to it.
- The envelope shares over GF(2^16), so N goes to 65,535. `shares.rs` stops at 255.

### 7.2 What a member checks before it stores, and griefing a member

[READ `Keeper::accept`; RAN `a_bad_delivery_is_rejected_before_anything_is_stored`, 17 cases.] In order:

1. The delivery names this member's position.
2. The block is known and has a ticket at that index; the header's label is the context of that block, index and ticket, and its (t, N) are the committee's.
3. The ticket's holder signed the header.
4. No key is held for this context yet.
5. The lane of the slot still exists.
6. The member decapsulates, takes the mask off, and the result hashes to the leaf that the path and the signed root name.

Only then is anything stored. Every failing case in the test leaves no state and no holding bit.

- **Who can make a member store a key**: only the holder of a ticket that a known block lists, once per context. Anyone can encapsulate to a member's public key, so check 3 is what stops a stranger from occupying the victim's context with a key of its own [RAN: "a delivery that the ticket's holder did not sign"].
- **What a bogus delivery costs the member**: one one-time-signature check (3,060 hash-chain steps) if a stranger made it, and a decapsulation more if the holder made it. Taking one delivery took about 5 ms at every N [RAN, loaded machine, not profiled].
- **State**: label, key and path, 288 B per held ticket at N = 128 and 416 B at 2,048 [RAN]. Bounded by the tickets of the blocks a member knows; two blocks in one slot double it for that slot.
- **A holder that sends bad deliveries** loses its own ticket: the members it cheated do not hold a key, and §7.4 decides whether the ticket can be seen.
- **A holder that signs two ciphertexts** (and so gives up its one-time key) cannot replace a key a member already holds [RAN]. Members may then hold keys for different ciphertexts of one ticket; which ciphertext counts is the post's open case of two valid encrypted transactions, not treated here.
- **Why IND-CCA**: a member decapsulates what a sender chose, and its holding bit says in public whether the result matched. The same committed key decapsulates the deliveries of both tickets at index j of a twin pair. An attacker can therefore submit the victim's ML-KEM ciphertext, or variations of it, under a header of its own and watch the bit. Under IND-CCA this tells it nothing [INFERRED; no proof].
- **The replay is tested both ways** [RAN]. The victim's ML-KEM ciphertext and masked key under the attacker's signed header give the member a key that the attacker's root does not hold; the delivery is refused. The mask alone would also stop it: it is a function of the signed header [RAN unit test `the_transport_pad_is_bound_to_the_header`].
- A delivery is an IND-CCA ciphertext and a signed header. It needs no private channel, and anyone can relay it. Members learn the network address a delivery came from, unless it is relayed [INFERRED].

### 7.3 Release, erasure, twins

- The release predicate is §1.3's, shared in code (`Member::judge`). The twin rule (§2.3) is not used.
- **Twin** [RAN]. Victim's ticket at index 0 of B, attacker's at index 0 of B′, same slot, same proposer. All seven members hold a key for each context. B′ wins and its bit is set. Seven answers open the attacker's transaction. Against the victim's ciphertext they give `Inconsistent` without paths and `Insufficient` with paths. Asked about B, a member on the chain of B′ refuses and keeps its keys.
- **Erasure** [RAN]. Answering for B′ erases the victim's key and the lane, so the victim's delivery can not be decapsulated again by anything the member holds (`accept` returns `Erased`). A ticket whose bit is not set is never answered and its keys are erased in the same step [RAN `a_ticket_that_was_not_seen_is_never_answered`]. Finality erases the keys of blocks that lost; a void and a rejected payload erase the slot [RAN `finality_a_void_and_a_rejected_payload_erase_what_was_delivered`].
- **Before erasure the claim rests on silence**, as in §5.2: the keys of t members, taken while they still hold them, open the victim's ticket, and t − 1 do not [RAN, same twin test].
- No ML-KEM secret is ever published. The open point of pqtr-tickets §6 (keys opened after the ciphertext is made) therefore does not arise for ML-KEM. What is opened is k_i, a hash output; the statement to prove changes accordingly and is not written [INFERRED].

### 7.4 Holdings: the availability of deliveries

**The problem** [INFERRED]. In (b) the public ciphertext is all a member needs. A ticket that the timeliness committee saw is a ticket every member can open. Here a sender can broadcast the public ciphertext to everyone and deliver keys to d members. Count a member without a key as a refusal. The block that should carry the key then has neither t keys nor more than N − t refusals whenever b members are silent and t − b ≤ d ≤ t + b − 1: below t, the silent ones are b of the members without a key; from t on, they are b of the holders. For b = 1 that is d = t − 1 or d = t. One ticket fee and one offline member would stall a slot. In (b) it takes N − t + 1 silent members.

**The rule** [READ `Keeper::holding`, `Keeper::act`, `Panel::holders`]. Before the bitfield is made, each member signs one bitfield per block: the tickets it holds a verified key for. A bit of `etx_seen` must not be set for a ticket that fewer than `hold` members hold, whatever the timeliness votes say. Members enforce it in the release predicate. The post's attesters would enforce it as they enforce "must not attest to a block if its etx_seen bitfield includes a ticket for which V has not seen a valid etx" [READ the post, section on the bitfield].

**What it gives** [INFERRED from the rule; RAN at N = 7, t = 5 in `members_without_their_delivery_are_tolerated_up_to_n_minus_t` and `a_holder_that_withholds_is_named_and_hold_bounds_the_damage`].
- A seen ticket has `hold` signed holders. It opens if at most hold − t of them withhold.
- An honest sender's ticket can be seen while at most N − hold members are without its key.
- `hold` = t gives the brief's claim: N − t members may miss their delivery [RAN: five of seven hold, the ticket opens]. It leaves no margin: one holder that withholds makes a seen ticket unopenable [RAN: four keys, `Insufficient`].
- `hold` = t + 1 in the same test: the five holders do not get the bit, and with a sixth claim the five real keys still open.
- At N = 128, t = 86: `hold` = 107 tolerates 21 members without a delivery and 21 withholding holders. (b) tolerates 42 silent members of either kind. The split is the price of taking the wraps out of the public ciphertext.
- A sender that delivers to fewer than `hold` members gets no bit. Its transaction is neither revealed nor executed (case C), its keys are erased with the slot, and the chain does not wait.

**Costs.** One signed message per member per slot, due with the timeliness votes: 3,353 B at 64 tickets [RAN], 429 kB per slot at N = 128. It is on the critical path.

**Not built.**
- A margin for views. Different validators see different sets of holdings. The post gives its timeliness rule two thresholds for this reason; here there is one.
- A fallback to public delivery. A member that lacks a delivery says so; whoever has it (the sender) gossips those 2.1 kB. That would restore N − t for an honest sender at any `hold`, at the cost of a second message before the bitfield.

### 7.5 Opening, and what the block carries

[READ `open`, `open_proved`, `check`, `Panel::settle`.]

- **Without paths.** A member's answer is 32 B per seen ticket under one signature per block. The opener takes t signed keys, interpolates K and checks it. If every member was truthful this is all.
- **With paths.** If the check fails, the opener asks for paths (public once the member has answered). A key whose path does not lead to the root in the header is skipped, and its signature is evidence [RAN `wrong_key`]. So an exact t still opens against N − t liars [RAN: one wrong key among five, and one among seven, is skipped; with three wrong among five the two good ones do not open].
- **A sender that seals wrongly.** t keys with paths that do not open the ciphertext prove it to every validator; the ticket is not executed and no member is blamed [RAN `a_sender_that_seals_wrongly_is_shown_by_t_proved_keys`]. §2.5 could not tell this case from members' silence.
- **No choice for the proposer.** The root fixes every k_i, the wraps then fix every share, and the check rebuilds everything from K. Either every t proved keys give the K that rebuilds the ciphertext or none do [INFERRED; RAN on one fixture, `a_sender_cannot_split_openers`]. A proposer cannot pass a good ciphertext off as bad, with real keys or with junk [RAN].
- **In the block**: K per seen ticket, 32 B. Or, for a badly sealed ticket, t proved keys: 86 × 260 B = 22 kB at N = 128 [INFERRED]. Or more than N − t refusals, as before. (b) carries t covers, 52 kB at N = 128.
- **A validator's work per ticket**: one body decryption, about 2N SHAKE calls, a Merkle tree over N leaves, and a polynomial of degree t − 1 at N points. 0.9 ms at N = 128, 18 ms at 512, 110 ms at 2,048 [RAN, loaded machine]. (b) needs t key generations and N encapsulations, 11 ms at N = 128.

### 7.6 Evidence, and what is slashable

| What happened | Object | Checked with | Sound when |
|---|---|---|---|
| A member signs its key for a ticket that the final chain does not show as seen (its block lost, or its bit is not set) | `Unseen`: the signed response, the ticket's signed header, the key's path | One ML-DSA signature, one one-time signature, ⌈log2 N⌉ hashes; whether the ticket was seen is the verifier's fact | Only if honest members answer after finality. The same object names an honest member that answered a confirmed block that is then reorged [RAN, in `a_signed_key_for_a_block_that_lost_names_its_member_and_no_honest_one`] |
| A key is published without a signature | None | | Never. The sender holds every k_i and its path [RAN: the victim's knowledge of member 4's key and path gives no evidence against member 4] |
| A member says it holds a key, then answers the bitfield that shows the ticket as seen without that key | `Withheld`: its holding and its response | Two ML-DSA signatures | Always [RAN] |
| A member signs a key that is not its key | The response, once the ciphertext is open | One signature and K | Always [RAN] |
| A member that holds a key is silent | Not evidence by itself | | Its signed holding is on record; an inclusion deadline for responses would make silence datable. Not built |
| A sender seals wrongly | t proved keys (§7.5) | Hashes | Always. The cost to the sender is the ticket |
| A sender delivers to too few | No bit (§7.4) | Signed holdings | Under the same assumption on views as the timeliness votes |

- **The cover the signature gives is narrow.** A member that wants to help open a losing ticket leaks its key unsigned, and nothing names it. `Unseen` catches a member that signs. In (b) any seed that becomes public names its member. This is a loss [INFERRED].
- **Why it cannot be had here** [INFERRED]. With no message from a member to the sender, the sender can compute everything a member's release contributes to opening the sender's own ciphertext. A release the sender cannot compute is a release at the level of keys, as a seed is, and that opens the twin. Twin binding by the ciphertext and naming without a signature exclude each other unless the member talks to the sender (§2.4 has both).
- **A corrupt member cannot hide behind the block's name** [RAN]. Signing the victim's key in a response that names the winning block is still `Unseen`: the path shows which ticket the key belongs to.
- **What a member keeps.** Until it answers: label, key and path per held ticket. After it answers, until the key-carrying block is final: the paths, which are public by then. To answer an accusation under a fast confirmation rule: the child block and the attestations that made it confirmed (§4.4, not built). What others keep against it: its signed holding and its signed response.

### 7.7 Measured

[RAN `cargo run --release --example private`, `out/private.txt`. One ticket, every member commits and takes its delivery, t members answer. Bytes.]

| N | t | Public encrypted transaction, 32-byte payload | Delivery to one member | Of it: signed header | ML-KEM part | Path | Member state per ticket | Holding, 64 tickets | Response, 64 keys | Key with path | Key in the block |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 128 | 86 | 4,257 | 2,105 | 757 | 1,124 | 224 | 288 | 3,353 | 5,405 | 256 | 32 |
| 256 | 171 | 8,353 | 2,137 | 757 | 1,124 | 256 | 320 | 3,353 | 5,405 | 288 | 32 |
| 512 | 342 | 16,545 | 2,169 | 757 | 1,124 | 288 | 352 | 3,353 | 5,405 | 320 | 32 |
| 2,048 | 1,366 | 65,697 | 2,233 | 757 | 1,124 | 352 | 416 | 3,353 | 5,405 | 384 | 32 |

- The public encrypted transaction is 81 + 32·N + 48 + payload. Its signature and its block and index add 644 B (a `pqtr-sched` cell adds 686 B).
- The delivery is 757 + 1,124 + 32·⌈log2 N⌉. A member that already holds the public ciphertext does not need the 757 B; a member that does not can still check the delivery.
- Times [RAN, one run per row, on a 24-thread machine that was running this crate's mutation tests at the time; upper bounds, and noisy]:

  | N | Seal, N encapsulations | A member takes one delivery | A member's answer, with its check of N signed holdings | Checking t signed responses | Open with t keys | Check against K |
  |---:|---:|---:|---:|---:|---:|---:|
  | 128 | 7 ms | 4.9 ms | 44 ms | 19 ms | 1.7 ms | 0.9 ms |
  | 256 | 25 ms | 6.3 ms | 86 ms | 86 ms | 3.7 ms | 5.7 ms |
  | 512 | 45 ms | 7.9 ms | 185 ms | 112 ms | 44 ms | 18 ms |
  | 2,048 | 167 ms | 5.2 ms | 605 ms | 354 ms | 162 ms | 110 ms |

  Signature checks dominate what a member and a collector do. Taking a delivery is about 5 ms at every N and was not profiled; it includes the one-time-signature check and the toy's derivation of the ticket's seed from the member's master.

**Per slot** [INFERRED, `scripts/costs.py`, `out/costs.txt` tables 5 and 6; "gossip" is what every validator receives when every member answers].

| N | k | Gossip: encrypted transactions | Gossip: N holdings | Gossip: N responses | Gossip, total | (b): cells and covers | Ratio | Sender upstream per transaction | A member receives point to point | A member's state | Keys in the block |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 128 | 16 | 78.4 kB | 428.4 kB | 494.5 kB | 1.00 MB | 2.39 MB | 2.4 | 269.4 kB | 33.7 kB | 4.6 kB | 0.5 kB |
| 128 | 64 | 313.7 kB | 429.2 kB | 691.8 kB | 1.43 MB | 9.31 MB | 6.5 | 269.4 kB | 134.7 kB | 18.4 kB | 2.0 kB |
| 128 | 256 | 1.25 MB | 432.3 kB | 1.48 MB | 3.17 MB | 37.00 MB | 11.7 | 269.4 kB | 538.9 kB | 73.7 kB | 8.2 kB |
| 256 | 64 | 575.8 kB | 858.4 kB | 1.38 MB | 2.82 MB | 18.56 MB | 6.6 | 547.1 kB | 136.8 kB | 20.5 kB | 2.0 kB |
| 512 | 64 | 1.10 MB | 1.72 MB | 2.77 MB | 5.58 MB | 37.07 MB | 6.6 | 1.11 MB | 138.8 kB | 22.5 kB | 2.0 kB |
| 2,048 | 64 | 4.25 MB | 6.87 MB | 11.07 MB | 22.18 MB | 148.10 MB | 6.7 | 4.57 MB | 142.9 kB | 26.6 kB | 2.0 kB |

**Where the cost went.**
- *Signatures.* Two ML-DSA-65 signatures per member per slot are 847 kB at N = 128: 59% of the gossip at 64 tickets and 85% at 16. With a 666-byte signature the total would be about 0.76 MB at N = 128 and 64 tickets, 12 times below (b) [INFERRED; no such scheme is in this workspace]. (b)'s covers need no signature.
- *The sender.* 269 kB in 128 messages to 128 peers, against 144 kB in one publication. With the key fetch (249 kB, §3.2) a sender moves about 0.52 MB per transaction between the block and the deadline. Reaching N peers in half a slot is a networking question this lane did not study.
- *The members.* 2.1 kB and one decapsulation per ticket, 288 B of state until release.
- *Everyone else.* 4.9 kB per encrypted transaction instead of 144 kB. A validator that is not a member receives 1.43 MB per slot instead of 9.31 MB and holds no keys.
- *Not counted in "gossip"*: the deliveries, 17.2 MB per slot in total at N = 128 and 64 tickets. Each crosses the network once, to one member; a gossiped byte reaches every validator.
- *The release is per ciphertext.* The post asks that the cost of collecting shares be paid per identity and not per ciphertext. Here it is 32 B per member per seen ticket, as in §2.5. (b) pays one cover per member per slot.

**Where the check value lives** [INFERRED, `out/costs.txt` table 7; per slot at k = 64, signatures left out]. The built form keeps a root in the header and sends paths only when an opening fails.

| N | Built: root, paths on demand | Root, a path with every key | 16 B check value per member in the ciphertext | 32 B hash per member in the ciphertext |
|---:|---:|---:|---:|---:|
| 128 | 575.8 kB | 2.41 MB | 704.8 kB | 835.9 kB |
| 256 | 1.10 MB | 5.29 MB | 1.36 MB | 1.62 MB |
| 512 | 2.15 MB | 11.59 MB | 2.67 MB | 3.20 MB |

Sending a path with every key would cost more than it saves. A check value in the ciphertext (48 or 64 B per member) removes paths from deliveries, state and the bad-sender proof, and removes the second round when a member lies. It costs 22% to 49% more gossip in the case where nobody lies.

### 7.8 Against (b), construction S and C1 v2

S is the silent-setup threshold IBE of `research/silent-tibe/REPORT.md` §0 and §4; C1 v2 is as in §3.3. Per-slot figures are for 64 encrypted transactions.

| | (b) slot keys, public wraps | Private delivery (§7) | Construction S | C1 v2, n = 100 |
|---|---|---|---|---|
| Public ciphertext, N = 128 | 143.6 kB | 4.3 kB | 9.6 kB | 74.4 kB |
| N = 256 | 286.9 kB | 8.4 kB | 17.8 kB | 74.4 kB |
| N = 2,048 | 2.29 MB | 65.7 kB | 132.5 kB | not measured |
| Per member in the ciphertext | 1,120 B | 32 B | 64 B | flat |
| What each validator receives per slot, N = 128 | 9.31 MB | 1.43 MB | 1.46 MB: 614 kB of ciphertexts, 0.8 MB of registration, 49 kB of released keys | 4.76 MB of ciphertexts and about 19.4 MiB of pool and release traffic |
| N = 256 | 18.56 MB | 2.82 MB | 2.84 MB | |
| Beside gossip | sender fetches N keys per ticket | the same fetch; N point-to-point deliveries per transaction | sender fetches the N pairs of the slot (0.8 MB at N = 128) | none |
| Setup | one record per member per period | the same | one pair per member per slot, 6.1 kB, each with a proof of good form (not sized) | DKG and a pool per slot, interactive |
| Assumption | ML-KEM-768 (IND-CPA), hashes | ML-KEM-768 (IND-CCA), hashes | module-LWE with a hint per released key, key proofs; not FIPS 203 | lattice trapdoors |
| Release per member | one cover per slot, 128 to 608 B | 32 B per seen ticket and one signature per block; one more signed message before the bitfield | 384 B per identity | 100.3 kB in two rounds |
| In the key-carrying block | t covers, 52 kB at N = 128 | 32 B per ticket | t member keys | one key, 48.1 kB |
| Opens unseen tickets of the block | no | no | yes | yes |
| Twin blocks | rule (§2.3) | closed | closed | closed |
| Silent members tolerated | N − t | N − hold without a delivery, hold − t that withhold | N − t | f |
| Leaked share names its member without a signature | yes | no | yes: the released secret matches the member's registered pair [INFERRED] | not looked at |
| Colluders that read every transaction | t | t | t | f + 1 |

- Private delivery and S land on the same gossip per slot at N = 128 and 256. S spends it on registration, private delivery on signatures. S has no per-ticket message to members and no signatures; it needs key proofs that nobody has sized, and a plain module-LWE argument that is a sketch. Private delivery uses FIPS 203 and hashes only.
- S's release is per identity: one key per member opens every ticket of the block, seen or not. Private delivery's is per ticket and opens seen tickets only.
- Against C1 v2 the public ciphertext is smaller up to N of about 2,300 [INFERRED: 161 + 32·N = 74,400], and nothing is interactive.

### 7.9 Tests, mutations, the port

**The port.** `pqtr-sched` changed under this crate: a cell is signed by a one-time hash-based key, and `Master::resolve_tickets` takes a `Decision` that only a `Resolver` issues. `slot.rs` now builds, per decision, the lane of the block's slot in a `Resolver` from the member's own chain: the block's ticket list holds the tickets, the member is the lane's one acknowledger (the post has no acknowledgment quorum; the block assigns tickets), the cells of the seen tickets are admitted at the child's height, the child is committed, and the decision's ticket list is the bitfield. A member therefore needs a cell that is valid for this block for every seen ticket before it releases, and refuses with `Reason::NoCell` otherwise [RAN `a_member_releases_only_with_a_valid_cell_for_every_seen_ticket`, new in `tests/flow.rs`]. That is a sixth condition beside the five of §1.3. `Member::judge` is the release predicate apart from it, shared with `private.rs`.

**Tests** [RAN `cargo test` and `cargo test --release` in this directory: 34 passed (9 unit, 12 in `tests/flow.rs`, 9 in `tests/private.rs`, 2 in `tests/shares.rs`, 2 in `tests/ticketbound.rs`)].

| Asked for | Test in `tests/private.rs` |
|---|---|
| A twin block's ticket stays sealed when the other twin wins | `the_block_that_wins_a_slot_does_not_open_its_twin` |
| Unseen tickets stay sealed | `a_ticket_that_was_not_seen_is_never_answered` |
| Included tickets open with t of N | `seen_tickets_open_with_t_of_n_and_the_block_carries_one_key` |
| A member missing its delivery is tolerated up to N − t | `members_without_their_delivery_are_tolerated_up_to_n_minus_t`; the limit in `a_holder_that_withholds_is_named_and_hold_bounds_the_damage` |
| Evidence names a member releasing for a non-canonical context and never an honest one | `a_signed_key_for_a_block_that_lost_names_its_member_and_no_honest_one` |
| A member rejects bad deliveries before storing | `a_bad_delivery_is_rejected_before_anything_is_stored` |

Beyond the brief: `a_sender_that_seals_wrongly_is_shown_by_t_proved_keys`, `finality_a_void_and_a_rejected_payload_erase_what_was_delivered`, and six unit tests in `src/private.rs`.

**Mutations** [RAN `python3 -I scripts/mutate.py`, test profile, on the final sources; full output in `out/mutations.txt`]. 54 of 54 killed: the 23 of §5.3, 3 for the port (`admit-any-holder`, `release-on-any-cell`, `release-without-a-cell`), and 28 for §7. Of the 28: 10 on delivery (the transport pad's header and position, the member's position, the header's label, the holder's signature, what it covers, the path check twice, the duplicate), 9 on release (off chain, unconfirmed, a bitfield the votes forbid, the `hold` limit, unsigned holdings, answering unseen tickets, keeping keys, keeping the lane, finality), 4 on opening (the rebuild, the path, a member counted twice, a key under a name that did not sign), and 5 on evidence (seen, unsigned, any key, a missing key without a holding, a bad-ciphertext claim without paths).

Before the first run I read the tests against the list and changed four things: a forged holding is now placed before the honest one (a later duplicate was dropped by the one-per-member rule and would have hidden a missing signature check); a response under a name that did not sign it is now tested; junk keys offered as proof of a bad ciphertext are now tested; and in `tests/flow.rs` a cell that another ticket's key signed is now tested, for the holder check that the port moved into `admits`. Two checks were removed as redundant instead of being given tests: the context in the one-time signature's digest (the signed header holds the label), and the comparison of block names in `Unseen` (it made the evidence weaker).

One false alarm on the way: the build box copy is synced with the sources' old modification times, so after a mutation run the last mutant's binary looked fresh and the next `cargo test` ran it. The runner now removes this crate's build products when it ends.

Not mutated: the one-per-member rule in `Panel::holders`, the threshold count in `open`, `wrong_key`'s signature check.

### 7.10 Open, not done

- **No proof.** The statement needed: a labelled threshold scheme in the random oracle model, with ML-KEM as an IND-CCA transport, a decapsulation-check oracle (the holding bit), adaptive release of the k_i of seen tickets, and erasure.
- **Holdings**: no margin for views, no fallback to public delivery, and two ML-DSA signatures per member per slot where one smaller signature would do.
- **Networking**: N point-to-point messages per transaction inside half a slot; whether they go direct or through relays; what the members learn about the sender's address either way. The anonymity work of the ticketed-lanes lane applies and was not read against this.
- **Rate limits** for deliveries that fail under a valid header (each costs the member a decapsulation).
- **Two valid encrypted transactions for one ticket**: a member keeps the first key it is given.
- **The key fetch** before sealing is unchanged from (b): N keys with paths, 249 kB at N = 128, on the critical path.
- **The envelope is this crate's own.** `pqtr-sched` has no opening by symmetric keys.
- **Silence after a signed holding** is not datable without an inclusion rule for responses.
- **Not read**: the post's own text on how key shares travel beyond its sentences on bandwidth and the timeliness votes; construction S beyond §0 and §4 of its report.

## Reproduce

```
cargo test --release                              # in this directory
cargo run --release --example sizes               # out/sizes.txt
cargo run --release --example private             # out/private.txt; append "-- 2048" for that row
python3 -I scripts/costs.py                       # out/costs.txt
python3 -I scripts/mutate.py                      # out/mutations.txt
cargo test --release -p pqtr-sched --test tickets # at the workspace root, for sealed_under
```

## 8. Keys that decapsulate are keys of sealed lanes (22 December 2026)

[READ `src/slot.rs`, `src/shares.rs`, `src/private.rs`, `pqtr-sched` `tickets.rs`, `master.rs`; RAN the tests named below.]

**What was wrong.** `shares` (§2.5) and `private` (§7) used the committed keys of `slot`: ticketed own-chain lanes, whose leaf commits a hash of every ticket's 64-byte seed, and `Member::seed` took a ticket's seed out of a ticket release that the member built and kept. In `slot` nobody decapsulates with a ticket's key before its seed is public, and the argument that the seed hash hides the key's secret is about such keys. In `shares` and `private` a member decapsulates ciphertexts that senders chose and publishes a function of the result (a pad; whether it accepted a delivery). Half of an ML-KEM seed is the value z that decapsulation hashes with a malformed ciphertext, so with a hash of the seed in the leaf these keys had a published function of z beside a decapsulation oracle, which no statement about the scheme covers. Summed release in `pqtr-sched` had the same shape and dropped the hash from its leaf.

**What changed.** No honest member of `shares` or `private` ever releases a seed (a pad or a symmetric key is released, then the lane is erased), so the two uses separate cleanly:
- `Member::new` commits released lanes, as before (`lane(slot)`, kind own-chain): `slot`'s binding, `Member::act`, the cover.
- `Member::sealed` commits lanes of `pqtr-sched`'s sealed kind (`sealed_lane(slot)`): the leaf commits the ticket keys and one fixed value in place of the seed commitment, no tree over the seeds is built, and nothing of the lane can be released (`Master::ticket_release` refuses). `Member::seed` is `Master::sealed_seed` and exists for such a member only; `Member::pad` and `private::Keeper` need it. A keeper is built from a sealed member or not at all.
- The sealed kind is used at the level of the schedule and the master. The lane's life is still the chain rule of §1.3 (`Member::judge`), not a `Resolver` lane closed by a clock.
- Wire: a published ticket key has the same format; for a sealed lane its seed field is the fixed value and a sender's check refuses anything else.

**What it costs.** The members of `shares` or `private` cannot also release covers for the same slots: a deployment chooses the binding per lane. The refinement at the end of §2.3 (an informed member answers with pads instead of refusing, "seeds and pads combine at the opener") would use one key both ways and is no longer expressible; it would need the hiding statement for a key with a decapsulation oracle, which is not a consequence of IND-CCA of ML-KEM taken as a black box. `Master::sealed_seed` checks the master against the schedule by generating the key pair, one ML-KEM key generation more per pad or delivery.

**Tests.** `pad_keys_commit_no_seed_and_released_keys_answer_no_pad` (`tests/shares.rs`), `delivery_keys_commit_no_seed` and `a_keeper_of_released_lanes_is_refused` (`tests/private.rs`); every earlier test of the two bindings runs on sealed members. Mutations `sealed-member-commits-seeds`, `pad-from-a-released-lane`, `keeper-of-released-lanes` are added to `scripts/mutate.py`; two older entries (`void-keeps-lane`, `rejected-keeps-lane`) were re-anchored. [RAN on the final sources: `cargo test --release`, 12 unit, 12 flow, 11 private, 3 shares, 2 ticketbound, none failed; `python3 -I scripts/mutate.py`, 57 of 57 killed, `out/mutations.txt`.]
