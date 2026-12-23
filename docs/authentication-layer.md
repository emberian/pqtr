# One authentication layer for every protocol

2026-12-22. Design and build lane. The component is `crates/pqtr-core/src/auth.rs`; it is applied end to end in `research/bitslot-keygen`. The arithmetic of §8 and §9 is `docs/authentication-layer-checks/costs.py` with its output beside it.

**Tags.** `[READ x]`: I read it at the place named. `[RAN x]`: output of that command or script. `[INFERRED]`: my reasoning or arithmetic on the numbers named, checked by nobody else. `[MEMORY]`: recalled, not checked against a source in this lane.

## 0. In brief

**The problem.** Every protocol in this workspace authenticates by ML-DSA-65, 3,309 bytes a signature, and in almost every measurement the signatures now outweigh what they protect:

| Protocol | Configuration | Signatures | Beside them |
|---|---|---:|---:|
| function release | n = 100, 1,000 orders, per validator per batch, sent | 100.6 kB (30 signed roots) | 9.9 kB of online values; 394.1 kB in all `[READ research/function-release-rs/REPORT.md, mask tickets, fan 2, digit 2]` |
| the same, received | every other validator's roots | 9.96 MB | `[INFERRED 99 × 30 × 3,353]` |
| bit-slot key generation | n = 100, 96 keys, per key | 31.0 kB | 19.9 kB `[READ research/bitslot-keygen/REPORT.md round 2]` |
| encrypted mempool, private delivery | N = 128, 64 tickets, gossip per slot | 0.85 MB | 0.59 MB `[READ research/ef-mempool-a/REPORT.md §7]` |
| coin-matching mix, signed online | n = 100, per validator | 43 MB online | 24 MB of values `[READ research/pq-shuffle-rs/REPORT.md]` |
| packed key generation | n = 2,000, per session, received | 40 MB of signed roots | 0.43 MB if they were bare roots `[READ docs/reports/pqtr-mpc-pk.md §6]` |
| slot-key pools | n = 2,000, per pool, read | 26.5 MB | `[READ docs/reports/pqtr-tske.md]` |

**The answer.** A validator signs once per consensus round, and that signature is the one it makes anyway: its vote. The vote carries a 32-byte root over every message the validator sent in the round, private or broadcast, in every sub-protocol session. A message is authenticated by an opening under that root in place of a signature. Everything else in this note is a qualification of that sentence.

1. **(a) is the base, everywhere a signed vote per validator per round exists.** Marginal cost: 32 bytes per validator per round, whatever the number of sessions. A message's opening costs its recipient one salt and one path per sender and round (256 B at n = 100, 384 B at n = 2,000), again whatever the number of sessions. Third-party evidence, the `readable` rule and every blame rule we have carry over unchanged; two new things convict (two roots for one round, two bodies at one address).
2. **(e) on top where the votes are aggregated anyway** (n above about 33 for this use). The component signs with the empty FIPS 204 context and puts the domain in the signed bytes so that one Dovetail proof can cover a round's statements, each with its own root.
3. **(b) for steps faster than a height, and only where reads are error-corrected.** Messages travel under pairwise tags and are registered in the same transcript; the next vote's root makes every committed message attributable after the fact. This is the mix's online phase and function release's online openings.
4. **(c) is not a separate mechanism.** Signing at the end of a window is (b) with the vote as the close. Signing at the start (a hash chain revealed round by round) needs a timing witness, loses the evidence for two roots, and saves nothing over (a).
5. **(d) stays where it is: one-time client keys.** A validator's stand-alone signature could be 928 bytes from a one-time key per round under a per-epoch tree, at the price of a key that anyone can forge with once its holder signs twice for a round. With (a) no stand-alone validator signature is left on a hot path, so I do not recommend it.

**Built** `[RAN]`. `pqtr_core::auth`: 9 tests, 50 of 50 planted omissions caught. `research/bitslot-keygen` moved onto it, with sessions running side by side on one chain: 26 tests, 59 of 59 omissions caught (§7).

**Measured on bit-slot key generation, n = 100, 96 keys a session** `[RAN, §7]`: 50,958 B per key before. With the statements riding in votes: 20,213 B per key for one session and 19,388 for four sessions side by side, 2.5 and 2.6 times less. With each statement carrying a signature of its own: 51,235 B per key for one session (0.5% *more* than before), 35,174 for two, 27,143 for four. The signature bytes a validator downloads per session fall from 2.98 MB to 28.8 kB of roots.

**What the saving depends on.** The vote's signature is still 3,309 bytes per validator per height, paid by consensus. Where no signed vote per round exists the saving is the sharing among concurrent sessions and the certificate of (e), not the factor of a hundred.

## 1. The object

`[READ crates/pqtr-core/src/auth.rs; RAN its tests]`

```text
statement = (validator, round, root, context)      signed once; in a deployment, the vote
root      = H(half(broadcasts), half(private))
half      = H(side, count, Merkle root)
private   : one group per recipient, ascending; group = H(recipient, count, Merkle root of its leaves)
top       = H(lmin, lmax, rmin, rmax, left, right) with lmax < rmin: each node names the least
            and greatest recipient below it
leaf      = H(salt, sender, session, kind, recipient, index, body)
```

- **Register, close, sign.** `Transcript::register(address, body)` commits to one message. An address is (session, kind, recipient, index) and holds one message of its sender for all time; a second registration at one address is refused. `close(context)` ends the round. `Closed::sign` signs the statement; `context` is the digest of whatever else the same signature says (the instance, the chain digest, release shares).
- **Open.** `Closed::opening(handle)` is what one message needs: the leaf's salt, its path in its recipient's group, the group's path among the recipients, and the hash of the other half. `Closed::delivery(to)` is what a recipient needs for *all* its messages of the round from this sender: one salt and the group's path. The recipient rebuilds the group from the messages it holds (`Delivery::openings`) and obtains an opening for each.
- **Read.** `Roots::admit` verifies a statement once and keeps the first per validator and round; a signature shown for a statement first recorded from a certificate is kept (proofs and evidence need it). `Roots::admit_checked` is the same for a signature the caller has verified, as a block's validity does for the RATIFYs it records (`pqtr-net`'s rounds admit those, with their signatures). `Roots::readable(sender, round, address, body, opening)` is the one predicate for parties and judges: the message opens under the root on record. Nothing is ever checked against a root that arrives with a message.
- **Show.** `Roots::proof` packages a readable message with the signed statement. `Proof::verify(key)` needs the sender's key and nothing else.
- **Convict.** `Evidence::DoubleRoot`: two different statements one validator signed for one round. `Evidence::DoubleMessage`: two different bodies at one address, each a valid `Proof`, in the same round or not. `Evidence::convicts(keys)` checks either with no other input.
- **Tags.** `Channel::tag` and `check`: a keyed hash under a pairwise key, binding direction, address and body. A message can travel under a tag before the round closes; the delivery that follows turns it into a message with an opening.
- **Certificates.** `Roots::admit_attested(statement)` records a statement whose signature the caller checked through an aggregate. A raw statement that contradicts such a record is reported (`Admission::Contradicts`).
- **Wire.** `Opening::encode` and `decode`: flags, index and count per tree, hashes, and two recipients per sibling of the group's path; one form.

**Why a group names its recipient, and the top tree its recipients' range.** A delivery is all its sender sent its recipient in the round only if no other group under the same root is for that recipient. Without the recipient in the group node, a sender could place two groups for Bob under one signed root, deliver one to Bob as everything, and open a message of the other to a judge later, with no two statements and no two bodies at one address (audit AUTH-1; test `auth_one_group_per_recipient_under_a_root`). Each node of the top tree names the least and greatest recipient below it, and a path checks at each node that the left side's recipients are below the right side's and that each side's least is not above its greatest. Two paths to groups of one recipient under one root would meet at a node whose two sides both hold that recipient. Both bounds checks are needed: with either one left out there is a root with two groups for one recipient (`auth_malformed_sibling_bounds_are_refused`). The cost is 8 bytes per sibling of a group's path: 16 bytes per delivery at four recipients, 56 at a hundred.

**Why the private half is grouped by recipient.** A recipient holds everything its sender sent it in the round, so it can rebuild its own group and needs only the group's path. The number of sessions then does not enter what the recipient is sent. A flat tree over all of a sender's messages would cost every message its own path of ⌈log₂(sessions × recipients)⌉ hashes.

**Why private leaves are salted, and how.** A path shows hashes of other leaves, and a body of one field element has 3,329 values `[READ crates/pqtr-mpc/src/protocol.rs, the comment on Msg]`. The sender derives a salt per recipient from one round seed and a salt per leaf from that. A recipient receives its group's salt (32 bytes for the round); a third party is shown one leaf's salt. A party that must erase a message expands the group salt into leaf salts on receipt, drops the group salt, and erases the leaf salt with the message; the sender drops the closed round, which holds the seed, once it has sent the deliveries.

**What an opening shows a third party beyond its message**: how many messages the sender sent that recipient in the round, how many recipients it wrote to, for each sibling of the group's path the least and greatest recipient below it, and whether it broadcast anything. Not their content, session or kind.

## 2. (a) The root rides in the vote

### 2.1 What it requires of the consensus harness

`[INFERRED, from the readers' rules of §3 and from pqois core-v3 §1.2–1.6, which I read]`

1. **A 32-byte field in the signed bytes of one designated vote per validator per slot.** In core v3 that is RATIFY (one signed message per validator per height). In a Tendermint-shaped harness (`pqtr-tske/src/bft.rs`, `pqtr-c1/src/consensus.rs`) it is the precommit, and the slot is (height, consensus round): the `round` of a statement is the harness's number for that slot. Consensus does not interpret the root. A nil vote carries one too.
2. **The record is every validator's vote, not a quorum's.** A commit certificate of 2f + 1 precommits leaves up to f honest validators without a statement on record, and with (a) that silences each of them in every session of the round. The proposer or collector must include every vote it holds (core v3 §1.3 already asks that of the collector), and a vote that missed its block must be admissible in the next few. A validator still absent at the protocol's deadline is silent, as a root posted late is today.
3. **One record for parties and judges.** A party acts on a message only when its sender's statement is on the chain's record, not when it has merely seen the signed vote. Otherwise a party can act on a message that a judge will not read, which is the defect pqtr-mpc fixed in its §7 `[READ docs/reports/pqtr-mpc-improve.md §7]`. So one protocol round takes one height. All our models already assume this ("a block height window per round").
4. **The transcript is durable before the vote is signed.** The root goes into the write-ahead record with the vote. A validator that restarts and signs an empty root for the slot has merely been silent. One that signs a different root is convicted by the same pair that consensus would call a double vote.
5. **For aggregation: no context string.** Dovetail proves FIPS 204 verification in pure mode with the empty context `[READ pqois aggregation.md §1.1]`. The statement's digest starts with `pqtr/auth/v1/round`; every other signature in the workspace uses a non-empty context, so the two families cannot meet.

### 2.2 Cost

| | Bytes |
|---|---|
| per validator per round, beyond the vote | 32 (zero where a harness lets an empty round omit the field) |
| per sender and recipient per round, for all sessions together | 32 × (1 + ⌈log₂ recipients⌉): 256 at n = 100, 384 at n = 2,000; 32 more if the sender also broadcast in the round |
| a broadcast, read by someone who holds all of the sender's broadcasts of the round | 0; 32 if the sender also sent private messages |
| one message shown to a third party | the above and 32 × ⌈log₂(messages to that recipient)⌉, and the signed statement (3,309 + 76 B) or a reference to the height |

Today a private message costs 4 + 32 × ⌈log₂ n⌉ of path and 32 of salt each `[READ pqtr-mpc-improve §9]`. Within one session with one message per recipient per round nothing changes: the saving in paths is among sessions that share a round.

### 2.3 Blame and `readable` when the root covers many sessions

`[RAN: the tests named are in crates/pqtr-core/src/auth.rs and research/bitslot-keygen/src]`

- **`readable` is unchanged in form**: canonical body, and opens under the root its sender signed for the message's round. The round of a message is the one the protocol's schedule assigns to its kind; the address carries the session, so a message of another session, kind, recipient or sender does not open (`auth_one_signature_covers_every_session`, `bitslot_statements`).
- **A forged message under another's name is unreadable and blames nobody.** A forger can build any tree; it cannot make the named sender's statement carry its root. Signed by the forger in the victim's name: not admitted. Under the forger's own name: says nothing about the victim. Beside the victim's real message it is no evidence of two bodies (`auth_forged_message_is_unreadable_and_blames_nobody`, `bitslot_forged_message_blames_nobody`).
- **Two roots for one round convict**, and the first on record stands, so readers are not split (`auth_two_roots_for_one_round_convict`). This is the object consensus already calls a double vote.
- **Two bodies at one address convict**, under one root or under the roots of two rounds (`auth_two_bodies_at_one_address_convict`). This is pqtr-mpc's `equivocation_in_dispute_is_blamed` and function release's `equivocation_is_evidence`.
- **A withheld opening is silence.** The recipient holds the body and cannot show it; no opening it holds or can assemble makes it readable; it complains, and the sender answers in the open or counts as not having sent (`auth_withheld_path`). The existing complaint and relay rules cover this case and need no change.
- **A dispute publishes a message with its opening**, 32 × (2 + ⌈log₂ messages⌉ + ⌈log₂ recipients⌉) bytes, and reveals nothing of the other sessions.
- **Evidence is per message.** A judge of session A reads no message of session B.

### 2.4 The failures it introduces

1. **One missing statement silences a validator in every session of the round** (`bitslot_round_without_statement`: a validator whose statement of the answers round is unsigned in one session is excluded as a dealer in the session beside it). Today a missing root post silences one session. Any rule that *slashes* silence becomes more expensive to trip by accident; pqtr-mpc already records silence in the abortable phase as absence.
2. **Sessions cannot be isolated by key.** One signing key and one vote per round cover all of them. A protocol that wanted a separate key for a separate risk loses that.
3. **A restart that re-runs a step with fresh randomness is an equivocation** (two bodies at one address). A validator must either persist what it registered or stay silent for that step. The per-round signed roots have the same property wherever two posts under one root are treated as evidence.
4. **A protocol round cannot be shorter than a height** (§2.1 item 3), except under (b).
5. **Votes grow by 32 bytes** whether or not the validator sent anything, unless the harness lets the field be absent.

## 3. (b) Tags first, the statement after

`[RAN auth_tags_then_a_signed_close; the rest INFERRED]`

A pairwise key per pair of validators comes from one ML-KEM encapsulation per pair per epoch, the ciphertexts being messages of a setup round and so covered by its statement. A tag is 32 bytes per message, or per recipient per step if a step's messages are tagged together. The mix measured 0.20 MB of tags against 43.15 MB of signed roots and paths online `[READ pq-shuffle-rs REPORT]`.

**What a tag gives.** The recipient knows the message is from the other holder of the key. Nobody else learns anything, since the recipient could have computed the tag.

**What the close gives back.** The sender registers every tagged message in its transcript. When its next vote is on record, a recipient that kept what it received rebuilds its group and compares with the root. If they agree, every message it holds is attributable from then on, with the same evidence as under (a). If they do not, the recipient holds no evidence, and knows only that this sender showed it something it did not commit to; the committed version, opened by the sender, is the readable one.

**Which of our blame rules survive.**

| Rule | Under tags, before the close | After the close |
|---|---|---|
| a forged message under another's name is unreadable | holds (the forger lacks the key) | holds |
| a wrong message convicts its sender | no | yes, if it was committed and its recipient kept it |
| a sender that shows two recipients two values is convicted | no | only if both were committed (two bodies at one address); a value shown under a tag and never committed leaves nothing |
| a party is judged by replay on the messages it read | **unsound**: a party that acted on a tagged message whose committed version differs cannot explain what it did | sound for messages read after the close |
| a missing message is answered on the chain or its sender blamed | holds, and is what restores attribution: the complaint is a committed message, the answer opens under the root | holds |
| silence | no evidence | no evidence |

**So tags are safe where the reader does not depend on any single message**: openings that decode through f wrong symbols, where a wrong or two-faced post is one more error at whoever received it. That is the mix's online phase ("openings correct wrong posts without knowing who can prove what") and function release's online openings. There (b) buys steps at network speed instead of one per height, and one statement per height instead of one per step. It is not safe for dealing rounds, complaints, or anything a replay judges.

**Broadcast under tags is not broadcast.** Nothing makes two recipients see the same value until the close. Agreement has to come from decoding, as above.

## 4. (c) Batching across time

`[INFERRED]`

**Signing at the end of a window** is (b): messages of several steps, one root, one signature. With a vote per height the window is a height and nothing is gained by making it longer. Without any vote (a committee running a protocol off chain) one signature at the end of a session over a chain of step roots is the right form, with the caveats of §3: a validator that stops before it signs leaves nothing attributable.

**Signing at the start of an epoch** means committing to future authenticators: a hash chain x_T ← … ← x_0 whose end is signed once, with round r's root authenticated by a keyed hash under a link revealed in round r + 1. Per round: 32 bytes of root, 32 of tag, 32 of revealed link.

- A third party can verify it only with a witness that the tagged root existed before its key was revealed. The chain's finalized order can be that witness; then attribution rests on finality as well as on the signature.
- Once a link is revealed anyone can make a second tagged root for its round. Two roots are therefore no evidence, and "first on the chain stands" is the only rule left.
- It needs the root to be a chain post in round r and the link in round r + 1.

It costs three times what (a) costs per round and gives strictly weaker evidence. I see one use: a core whose votes are not signed individually at all. That is not any harness here.

**A tree of one-time keys signed once per epoch** is the stateful scheme of §5.

## 5. (d) Smaller signatures that stand alone

`[READ crates/pqtr-sched/src/ots.rs and docs/reports/pqtr-tickets.md R2.3 for WOTS+C; the other sizes are MEMORY of the standards and submissions]`

| Scheme | Signature | Key | Level | State |
|---|---:|---:|---|---|
| ML-DSA-65 (in use) | 3,309 | 1,952 | category 3 | none |
| ML-DSA-44 | 2,420 | 1,312 | category 2 | none |
| FN-DSA-512 (Falcon) | about 666 | 897 | category 1 | none; signing samples Gaussians in floating point, hard to make constant-time; no aggregate exists for it |
| WOTS+C, w = 256, 24-byte values (pqtr-sched admission keys) | 608 | 32 (a hash) | 2^182 classical, about 2^91 with Grover, the SLH-DSA-192 category `[READ pqtr-tickets R2.3, itself INFERRED]` | one message per key |
| the same, one key per round under a tree of 1,024 | 928 | 32 per epoch | the same | one message per leaf |
| WOTS+C, w = 16 | 1,184 | 32 | the same | one message per key; about an eighth of the 3,060 hash steps to verify |
| SLH-DSA-128s | 7,856 | 32 | category 1 | none |

**Where a signature must stand alone.** A client's one authorization (an admission key, a ticket spend, a mix input): there is no vote to ride in and no second message. These already use WOTS+C at 608 bytes, and a key that signs once has no state to lose. Keep them.

**A validator's stand-alone signature, honestly.** One WOTS+C key per round, the leaf index *being* the round number, under a tree whose root the validator signs with ML-DSA once per epoch: 928 bytes per statement at 1,024 rounds an epoch, 3.6 times smaller.

- The state is not a counter. pqtr-mpc deleted its one-time vote signer because a restarted signer began again at leaf 0 `[READ pqtr-mpc-improve §8]`. With leaf = round the chain supplies the index, and a restart cannot reuse a leaf for another round.
- What remains is the duty not to sign two statements for one round, which consensus imposes anyway. The penalty for breaking it changes. With ML-DSA two statements convict their signer and nothing else follows. With a one-time key two signatures under one leaf let *anyone* produce further statements for that round in the validator's name. The first on record still stands, and the validator is convicted by its own two; but evidence of the form "this validator signed this root" stops being sound for that round.
- Key generation is about 7 ms a leaf `[READ pqtr-tickets R2.3]`, so 7 s per 1,024 rounds; checking is 3,060 hash steps, about 4 ms, against about 0.09 ms for ML-DSA `[READ pq-shuffle-rs REPORT]`. At n = 2,000 that is 8 s of one core per round to check everyone's statement.
- No aggregate of ML-DSA signatures can absorb them. A hash-signature aggregate (leanVM) is 252 KiB per 1,300 signatures against Dovetail's 109 kB `[READ pqois aggregation.md §8.4]`.

With (a) the validator's only signature per round is its vote, so the question of a smaller stand-alone validator signature is the consensus layer's question about its vote. I do not recommend one-time validator keys for the authentication layer.

## 6. (e) A collector aggregates the round's statements

`[READ pqois aggregation.md §0, §1, §7.2; INFERRED for the application to statements]`

Each record of a Dovetail proof has its own message, so one proof covers n statements with n different roots. A round's certificate is a bitmap, 32 bytes of root per signer and the proof: 110.7 kB at n = 100, 141.4 kB at n = 1,000, 175.8 kB at n = 2,000, against 334 kB, 3.34 MB and 6.68 MB of signed roots. It is smaller than the list from n = 33 `[RAN costs.py §1]`. `Roots::admit_attested` is the entry for a statement read from a certificate.

- **A third party verifies** the proof against the registry of keys (1,952 bytes each) in 37 ms to about 250 ms, then an opening. It cannot extract one validator's signature.
- **A dispute needs** the round's certificate, by reference when it is on the chain, and the opening.
- **Two roots**: two certificates that name one signer with different roots, or a certificate and a raw statement (`Admission::Contradicts`).
- **Failures it introduces.** (1) Attribution now rests on the proof system: knowledge soundness in the classical random-oracle model under Module-SIS, unaudited code. A break frames validators. (2) The collector can leave a validator's statement out, which under §2.4 item 1 silences it in every session. So a validator left out must be able to post its own raw statement in the following rounds, and no rule may slash silence in a round whose record is a certificate. (3) 0.2 to 0.8 s of proving per round.

Whether the votes are aggregated is the consensus design's decision (core v3: a list below about 50 members, a certificate above). The authentication layer is the same either way.

## 7. Applied: bit-slot key generation

`[RAN on an Apple laptop under load; byte counts are exact and asserted against formulas, times are not measurements of anything but that machine]`

`research/bitslot-keygen` had one signed root per (round, sender): seven signatures per validator per session, nine with striped openings. It now has one statement per validator per chain round. `wire.rs` holds a `Net`, the part of the chain all sessions of a run share (rounds, the validators' open transcripts, the record of statements; a statement's context is the chain head it extends), and a `Board`, one session's view. Sessions are tasks that wait at the end of each round, so several run side by side and their messages of one round fall under one statement (`generate_sessions`).

What changed in the protocol's bytes, beside the signatures:
- A dealing row no longer carries its own 32-byte salt and a path. Its receiver gets one salt and one path per dealer and round for all sessions.
- A broadcast no longer derives its root from its body: the statement carries 32 bytes of root in every round.
- Carried evidence (a repair, a complaint) holds the original message with its opening in the wire form.

Per receiver (the busiest one), bytes. "Own" is one session's message bodies. "Shared" is per run, whatever the number of sessions: 32 bytes of root per statement, and one salt and one path per sender per private round. "Before" is the peak per key of REPORT.md round 2.

| n | Keys per session | Sessions | Own, posted | Own, private | Shared, posted | Shared, private | Statements | B per key, own signatures | B per key, in votes | Before |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 1 | 1 | 37,376 | 24,304 | 3,584 | 5,120 | 112 | 440,992 | 70,384 | 437,792 |
| 16 | 8 | 1 | 43,328 | 149,696 | 4,608 | 7,680 | 144 | 85,226 | 25,664 | 84,698 |
| 16 | 96 | 1 | 210,944 | 1,535,408 | 4,608 | 7,680 | 144 | 23,283 | 18,319 | 23,239 |
| 16 | 96 | 2 | | | | | 144 | 20,737 | 18,255 | |
| 16 | 96 | 4 | | | | | 144 | 19,464 | 18,223 | |
| 16 | 96 | 8 | | | | | 144 | 18,828 | 18,207 | |
| 100 | 1 | 1 | 417,600 | 34,416 | 22,400 | 51,200 | 700 | 2,841,916 | 525,616 | 2,821,692 |
| 100 | 8 | 1 | 348,416 | 152,520 | 28,800 | 76,800 | 900 | 448,080 | 75,817 | 444,752 |
| 100 | 96 | 1 | 577,792 | 1,257,056 | 28,800 | 76,800 | 900 | 51,235 | 20,213 | 50,958 |
| 100 | 96 | 2 | | | | | 900 | 35,174 | 19,663 | |
| 100 | 96 | 4 | | | | | 900 | 27,143 | 19,388 | |

Every run asserts that each session's bytes equal `batch_bytes` and that the shared counts equal `shared_bytes`, which does not take the number of sessions; every key of every session is distinct, opens under two threshold subsets and the whole committee, and passes three libcrux round trips. The n = 100, 96-key runs took 20.6 s, 34.8 s and 74.2 s for one, two and four sessions, all validators in one process on a loaded laptop.

**Reading.**
- **In votes: 2.5 times less per key** at n = 100 with 96 keys (50,958 → 20,213), and 2.6 times with four sessions. What is left is the protocol: 19,113 B per key of bodies, and 1,100 B per key of roots, salts and paths that further sessions share.
- **With a signature of its own on every statement, one session costs slightly more than before**: 277 B per key at n = 100 with 96 keys, 0.5%. The statement carries a root in the six broadcast rounds where the old board derived it from the body (19.2 kB), and a receiver gets a salt with the seeded rows and the slices, which had none (7.4 kB). So without a vote to ride in, the layer saves nothing for a single session. It saves when sessions share rounds: 31% at two sessions and 47% at four, because nine signatures per validator then cover every session.
- **With a certificate per round in place of the list** (§6) a single session at n = 100 would cost 30.3 kB per key: nine certificates of 110.7 kB against 2.98 MB of signatures `[INFERRED from the measured bodies and costs.py §1]`.
- The session limit of 96 keys is the proof's, not the transport's. Sessions side by side are the "larger streamed session" that REPORT.md round 2 asked for as its next experiment.

**Tests** `[RAN cargo test --release --locked --lib bitslot_ -- --test-threads=1: 26 passed, 2 measurement tests ignored]`. The 20 earlier tests pass; their assertions about who is rejected and who is blamed are unchanged. One of the 26 is the integration lane's test of a coin dated at the last height. New with this change:

| Test | What it shows |
|---|---|
| `bitslot_statements` | A statement is admitted only as a vote of the open round on this chain's head by the validator it names; the first stands; a message does not open under another kind, session, receiver, sender, index or round, including another kind with the same body to the same receiver in the same round. |
| `bitslot_missing_round_signature` | A validator whose statement has no signature is unreadable in what it broadcast and in what it sent privately; the other fifteen are counted. |
| `bitslot_sessions_share_statements` | One and three sessions, with and without stripes: what the sessions share is the same (7 or 9 statements per validator), every key is distinct and opens. |
| `bitslot_sessions_fail_apart` | A clean session, one with a lost packet, a false complaint and a wrong committed share, and one that ends for lack of dealers, on one chain: each has its own outcome. |
| `bitslot_unsigned_validator_is_silent_in_every_session` | A validator that never signs is no dealer in either session, its opening counts for nothing, nobody is blamed, every key opens. |
| `bitslot_round_without_statement` | An unsigned statement in each round of the protocol: the dealer is excluded, or the opening ignored, or the projection aborts naming its dealer, or the striped opening falls back; a false claim or confirmation that nobody can read names nobody; the validator is silent in the session beside it. |

**Mutations** `[RAN python3 mutate.py: 59 of 59 killed]`. The list keeps the earlier omissions that still exist as code and adds: an unsigned statement admitted; a statement of another round or another chain head; the address without its session, kind, receiver, index or sender; a row read without its opening or without its statement; a carried message with bytes after it; each of the six "no statement" checks; a missing claim. The signature check itself and the tree are `pqtr-core`'s, whose own list has 50 (`crates/pqtr-core/research/mutate_auth.py`).

**Not done there.** The chain of `Net` is a hash chain of statements, not a consensus protocol: it has no proposer, no quorum and no late vote. Tags are not used; every round waits for its statements. `stripes::use_stripes` still prices a round at one signature of its own. An honest session takes 13 chain rounds, 15 with stripes, of which 7 and 9 carry statements; the others are the windows for requests, repairs and complaints, empty when nobody deviates.

## 8. Recommendation per protocol

Costs from `costs.py` `[RAN]`, on inputs read from the reports named in §0. "In votes" means (a) with a signed vote per validator per round.

| Protocol | Use | Signature bytes now | With the layer | What else changes |
|---|---|---:|---:|---|
| **function release** | (a) for preprocessing; (a), or (b) for the online openings | 100.6 kB sent per validator per batch; 9.96 MB received | 0.96 kB sent; 95 kB received. Sent total 394.1 → 294.5 kB | Under (b) the 17 online rounds run at network speed. Two posts for one slot under one root is `DoubleMessage`. |
| its receipts (pqtr-sched) | the acknowledgment is a broadcast leaf of the acknowledger's vote | 168.8 kB per block of requests | 2 to 5 kB of openings, and the height | Needs acknowledgers to be the validators, as they are in the model. |
| **bit-slot key generation** | (a) | 2.98 MB per session received, 31.0 kB per key | 28.8 kB per session, 0.3 kB per key | Measured, §7. |
| **encrypted mempool, private delivery** | (a): holding and response are leaves of two consecutive attestations | 847 kB of 1.43 MB per slot at N = 128; 13.55 of 22.18 MB at N = 2,048 | 8.2 kB (total 0.60 MB); 131 kB (total 8.76 MB) | `Withheld` is two proofs in place of two signatures. If members do not vote every slot: two certificates, 0.81 MB and 8.98 MB in total. |
| **coin-matching mix** | (b) online, closed by the votes of the heights the steps span; (a) for preprocessing and masks | 2.65 MB of 51.4 MB with MACs online; 43 MB more if every online step were signed | 25 kB; and 3.2 kB per height online | Regains what "anything sent under a MAC leaves no proof" gave up, for committed posts: the bad message and 2t + 1 that agree are evidence once the statement is on record. At n = 1,000 the report estimates 24 of 43 MB of preprocessing as signatures; they become 0.26 MB. |
| **pqtr-mpc** (packed and unpacked) | (a) | 673 signed roots, 2.25 MB received per session at n = 100; 11,974 and 40.05 MB at n = 2,000 | 21.5 kB; 383 kB | This is decision 1 of pqtr-mpc-pk §6 (roots as bare chain posts) without giving up a signature on them. Paths fall only among sessions that share rounds. |
| **pqtr-tske** | (a); release shares in the vote, as its report already assumes | four signed posts per seat per pool: 1.32 MB at n = 100, 26.5 MB at n = 2,000 | 12.8 kB; 256 kB. **Measured** (moved, `docs/reports/migrate-2026-12-22.md`): 16.4 kB; 328 kB, with the openings | "One signed post per seat and phase" is one statement per round. Releases ride in the RATIFY's data and its signature; generation runs one phase per height. |
| **pqtr-sched** admission keys, cells, spends | (d), as now | 608 B each | unchanged | A client has no vote. |

### 8.1 Adoption steps

`[READ the files named, at the lines my searches found; the lanes that own them know them better]`

**pqtr-mpc** (`crates/pqtr-mpc/src/protocol.rs`).
1. `Msg { .., salt, path }` becomes `Msg { .., opening: auth::Opening }`. `Msg::leaf_bytes` goes; the address is `Address { session, kind: round.code() as u32, to, index: 0 }` and the body is the same little-endian bytes.
2. `commit_round` goes. The engine holds one `auth::Transcript` per party per chain round, shared by every session in flight; each entry is registered; relays (`PostBody::Relay`) are registered as broadcasts.
3. `PostBody::Root { root, count, sig }` goes. The vote of `bft.rs` gains a 32-byte root, and the statement's `context` is the digest the vote signs today. `Chain::signed_root`, `Pki::sign_root`, `verify_root`, `root_digest`, the `accepted` cache and `ROOT_SIG_CONTEXT` are replaced by `auth::Roots`.
4. `readable` keeps its two other conditions and ends in `roots.readable(m.from, slot, &address, &body, &m.opening)`.
5. Erasure: the sender drops `Closed` after sending deliveries. The recipient calls `Delivery::openings`, keeps one `Opening` per message and drops the delivery; where it zeroizes `m.salt` today it zeroizes `m.opening.salt`.
6. `equivocation_in_dispute_is_blamed` becomes `Evidence::DoubleMessage`. `RoundTraffic` counts deliveries in place of `salts`, `paths` and `roots`.
7. The Isabelle model of `readable` (a path under the root the sender signed for the round) keeps its shape.
8. A statement is verified once, when it is admitted, and never again per message. That is the remedy the input audit proposes for its finding B2 on `Pki::verify_root` `[READ docs/reports/input-audit-2026-12-22.md, pqtr-mpc B2]`.

**pqtr-tske**: done (`docs/reports/migrate-2026-12-22.md`). As built: (1) a board post is a broadcast leaf at `Address { session: pool, kind: phase, to: PUBLIC, index: 0 }` and the board reads it with `Roots::readable` (`dkg::seal`, `Board::admit`, `Board::post`); (2) a release is not a leaf: its share rides in the RATIFY's `Extension::data`, which the RATIFY signs, and the evidence holds the RATIFY (`evidence.rs`); (3) the vote is pqtr-bft's; (4) `sig.rs` is gone, since nothing in the crate signs any more.

**pqtr-sched** (`reservation.rs`).
1. `Acknowledger::ack` (signs the grants' root, count and height near line 216) registers them as a broadcast leaf in the acknowledger's transcript of that height. A `Receipt` holds, per acknowledger, an opening and a reference to the statement (or the signed statement, 3,309 bytes as now, for a reader without the chain).
2. `Excerpt` and double-assignment evidence keep their form.
3. Cells and spends keep their one-time keys.

**function-release-rs** (`net.rs`, `prep.rs`).
1. The per-round tree of openings becomes the validator's transcript: one broadcast leaf per opening. An address has one 32-bit kind and one index, so fold the slot into the session hash and put round and label into the kind.
2. A reader of whole vectors rebuilds the root (`Delivery::openings` with `PUBLIC`); an owner reading its own fill takes one `Opening`.
3. `prep.rs`: a dealer's deals are private leaves and its coin commitment a broadcast of the same round.
4. The board's "first validly signed root per sender and round" is `Roots::admit`.

**pq-shuffle-rs** (`net.rs`).
1. Keep the pairwise MACs online. Register every online post in the sender's transcript of the current height; close at the vote.
2. `judge`'s evidence takes `auth::Proof`s, and applies to posts sent under MACs once their statement is on record.
3. Preprocessing and mask rounds: `Roots` in place of the signed round roots.
4. The input audit found that a deal root verifies as an opening root there, since both are signed under one context `[READ docs/reports/input-audit-2026-12-22.md, pq-shuffle-rs B3; not re-checked by me]`. A statement's root has no purpose of its own: each leaf names its session and kind, so that confusion has no counterpart.

**ef-mempool-a** (`src/private.rs`). The signed holding and the signed response become broadcast leaves of the member's attestations of two consecutive slots; `Unseen` and `Withheld` hold proofs.

## 9. Projected totals

`[RAN costs.py; INFERRED from the reports' counts]`

Signature bytes a validator handles, now and with roots in votes:

| | Now | In votes, projected | Measured | Factor |
|---|---:|---:|---:|---:|
| function release, per batch, received | 9.96 MB | 95 kB | | 105 |
| function release receipts, per block | 168.8 kB | 2 to 5 kB of openings (51 of 41 to 105 B) | | 30 to 80 |
| bit-slot key generation, per session, n = 100 | 2.98 MB | 28.8 kB | 28.8 kB (§7) | 103 |
| encrypted mempool, per slot, N = 128 | 847 kB | 8.2 kB | | 103 |
| mix preprocessing and masks, n = 100, sent to all | 2.65 MB | 25 kB | | 105 |
| pqtr-mpc packed session, n = 100 / 2,000 | 2.25 MB / 40.05 MB | 21.5 kB / 383 kB | | 105 |
| pqtr-tske pool, n = 100 / 2,000 | 1.32 MB / 26.5 MB | 12.8 kB / 256 kB | 16.4 kB / 328 kB: the roots as projected and 3.6 kB / 72 kB of openings, 9 B per post | 81 |

"Measured" is the code moved onto the layer, run (`docs/reports/migrate-2026-12-22.md`). For
pqtr-tske the projection had left out the openings: a reader of a seat's posts gets, beside the
root, what places the post in the seat's tree of the round, 9 bytes for a seat that sent one
broadcast in the round.

Every factor but the receipts' is 3,309 + 32 or 36 over 32, because every one of these signatures was a signature on one root. The whole-protocol effect is smaller and differs by protocol: function release sends 25% less; a bit-slot key costs 2.5 times less; mempool gossip per slot falls 2.4 times; a packed pqtr-mpc session at n = 2,000 downloads 40 MB less against bodies of a few kB per key.

**What consensus pays.** One vote per validator per height: 331 kB per height at n = 100 as a list, 110.7 kB as a certificate; 6.6 MB or 175.8 kB at n = 2,000. A protocol of R rounds occupies R heights of that whether or not it is the only user. At n = 100 a height's votes are five times what all validators together send in one online round of function release (58 kB of values), so the number of rounds a protocol takes is now what its authentication costs. That is an argument for (b) wherever reads are error-corrected.

## 10. Open

1. **The root rides on a real harness in one protocol.** `crates/pqtr-bft` carries it in the precommit or in the RATIFY of a height, records every validator's vote and takes late ones for some heights; bit-slot key generation runs on it (`research/bitslot-keygen/REPORT.md`, round 4). In a chain of the Tendermint shape the root belongs in the RATIFY: a round then takes one height. A root in the precommit of height h is on record in block h + 1, and by the time that block is decided the precommit of h + 1 is signed, so the answer waits for h + 2. A validator with no RATIFY pays two heights a round. pqtr-tske runs on it now (generation one phase per height, releases in RATIFYs; `docs/reports/migrate-2026-12-22.md`); pqtr-mpc and pqtr-c1 still use their own harnesses.
2. **Is a second body at one address slashable, or only blame?** The evidence exists either way. A restarted validator can produce it honestly (§2.4 item 3).
3. **Tags are built and tested in the component and used by no protocol yet.** The mix is the first candidate.
4. **Certificates**: `admit_attested` takes the caller's word that the aggregate verified. No Dovetail verifier is linked.
5. **The cross-session leak of an opening** (counts, §1) is small and is not analysed against any of the simulation arguments.
6. **`Closed` keeps the round seed** until dropped. A sender that must open messages later and also erase needs to keep leaf salts and drop the seed; there is no call for that yet.
