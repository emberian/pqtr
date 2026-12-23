# 1. An answer to the Ethereum encrypted-mempool problem

22 December 2026. One of six notes that take the ideas of a cold audit of this repository and look for the
setting in which each is true and worth having. This one covers two of them: key schedules indexed by a code
over stock ML-KEM ("RS-Sched-IBE"), and common-matrix schedules with one proof per epoch and no decryption key
on chain in the good case ("ZK-Offload-TIBE"). Arithmetic is in `01-mempool-budget.py` beside this file
(`python3 -I 01-mempool-budget.py`, output saved as `01-mempool-budget.out`).

Tags: [READ file, place] means I read it there for this note. [RAN] means the script beside this file.
[INFERRED] is my own reasoning, checked by nobody. [MEMORY] is a fact I did not re-read.

## 0. What the two ideas are, and what I found

Herold's sketch for Ethereum asks for a threshold identity-based encryption scheme with the hash of a block as
the identity, post-quantum, with a setup in which no member talks to another, one message per member per
identity, public combination, any threshold, and small bandwidth [READ the saved text of ethresear.ch topic
26040 in the workshop repository's consensus-release lanes, `lanes/L1-trapdoor-ibe/`, bytes 8,300–14,000 and
27,300–32,500 of 52,263]. The post says no known scheme meets the list.

This repository has three partial answers, each with a lane report and code: construction A (one committed
ML-KEM key per member per slot and ticket; `crates/pqtr-sched`, `research/ef-mempool-a`), construction S (a pair
of module-LWE columns per member per slot under one common matrix; `research/silent-tibe`), and S with
ramp-packed wraps and a proof that registered keys are well formed (`research/srpw`). A later lane
(`research/ef-lateral-carbon/REPORT.md`) proposed seven more constructions, and a cold audit of that lane
(`research/ef-lateral-carbon/AUDIT.md`) kept one and a half of them. Neither the lane's survivor nor the audit's
corrections reached a crate or a paper: `papers/silent-release/main.tex` names private delivery and three other
countermeasures against an equivocating proposer (lines 580–596) and the code-indexed one is not among them;
`crates/pqtr-sched` has no such index function.

Read with the audit and with a recomputation, the two ideas come out as follows.

1. **Code-indexed schedules are real, they are ours to claim, and the Reed–Solomon form that the audit set
   aside is the right one at the committee size Ethereum has in mind.** The twin block of an equivocating
   proposer is closed with keys committed before the block, no member message, a release that reads no
   ciphertext, and stock ML-KEM under IND-CPA. That contradicts an impossibility argument we wrote ourselves. It
   needs one new lemma on top of a secrecy theorem the silent-release paper already states. It does nothing for
   ciphertext size.
2. **"No key on chain" is a statement about who holds the key directory, and the question it raises has a
   clean answer.** The good-case saving is a fee saving, not a capacity saving: the chain must be provisioned
   for the bad case in every slot. What makes that acceptable is a structural fact about S (one release per
   identity serves every ciphertext of the block, so the evidence for any number of malformed ciphertexts is
   one set of keys) and a mechanism the post already has (the ticket prepays the gas, so whoever forces the
   evidence pays for it, with no stake). A lattice SNARK earns its place in two spots that are not the one the
   lane named: it makes a validator's bytes per slot independent of the committee size, and it replaces the
   key set as evidence once the committee is larger than about 350 members.

## 1. The setting in one page

A ticket lands in block B[n]. The sender then encrypts to id = hash of B[n] and broadcasts before a deadline in
the same slot. A timeliness committee votes per ticket on whether it saw the ciphertext, B[n+1] commits the
bitfield of seen tickets, the threshold committee releases, and B[n+2] carries the key and the decrypted
transactions in ticket order.

The hash is the identity for one reason: a ciphertext made for a block that does not become canonical must stay
closed. Keys that are fixed before the block exists can be bound to the slot, and one slot has one proposer, so
this fails in exactly one case. A proposer that signs two blocks for its slot shows the first to a victim, lets
the victim encrypt, publishes the second, and the release for the second opens the victim's transaction, which
is then read and never executed. The prototype shows this leak with all seven members releasing
[READ `research/ef-mempool-a/REPORT.md` §2.1, lines 82–96].

Our own lane then argued that the leak cannot be closed for free. If (1) the sender encrypts from data public
before the block plus the block's hash, (2) no member sends anything between the block and the encryption, (3)
a release does not depend on the ciphertext, and (4) a release for one block opens nothing sealed for its twin,
then "the scheme is a threshold IBE with the blockhash as identity ... with per-member ML-KEM keys the public
parameters are a finite list of keys, two identities must share a key once there are more identities than
keys, and the equivocating proposer chooses both identities" [READ the same report, §2.2, lines 98–113]. Each
countermeasure we built gives up one of the four.

## 2. Code-indexed key schedules

### 2.1 The claim in its strongest true form

*Setting.* A committee of N members, of which at most f are corrupted, adaptively. Before an epoch each member
alone derives, for every slot s and every symbol y of an alphabet of size L, an ML-KEM key pair from a leaf of
its seed tree, and posts one 56-byte record with the root of the tree of public keys, exactly as construction A
does today. For an identity id in slot s, member i's key is the leaf y_i(id), where either (a) the vector
(y_1(id), …, y_N(id)) is the Reed–Solomon codeword of dimension k over GF(q), q ≥ N, whose message is a
collision-resistant hash of (s, id) of at least 256 bits, or (b) y_i(id) = H(i, s, id) mod L for a random
oracle H. The sender shares a key at threshold t and encrypts share i to leaf y_i(id), with every coin derived
from the key, as in construction A. A member releases the seed of its one leaf for the block it holds as
decided, and erases the slot's node, so it releases at most one leaf per slot.

*Achieved.* For any two block hashes id ≠ id′ of one slot, a release by every honest member for id′ gives the
adversary the share of at most a(id, id′) honest members of a ciphertext for id, where a is the number of
honest positions in which the two index vectors agree. With (a), a ≤ k − 1 for every pair unless the hash
collides, so the ciphertext for id stays secret whenever t > f + k − 1; this uses collision resistance and
nothing else about the hash. With (b), a is binomial with mean (N − f)/L for each pair, and an adversary that
prepares Q candidate blocks reaches agreement t − f with probability at most Q²·Pr[Bin(N − f, 1/L) ≥ t − f]/2.
Secrecy of what stays unopened is the adaptive-opening result the silent-release paper already has for
construction A (IND-CPA of ML-KEM in the random-oracle model; `papers/silent-release/main.tex`, section
"Secrecy under adaptive corruption after the ciphertext", lines 290–330), applied to the set of opened leaves.

*At what cost.* The ciphertext, the record, the release and the opening are construction A's: 173 + 1,120·N
bytes per encrypted transaction with ML-KEM-768 (143.6 kB at N = 128), one seed with its path per member per
slot, IND-CPA only [READ `research/ef-mempool-a/REPORT.md` §3.2, lines 196–219]. What is added is the table: L
keys per member per slot where slot keys need one. The table is not a consensus object; a member regenerates a
slot's table from its seed, and mirrors serve it.

*The numbers* [RAN, part 1]. "Bits" is the work, in hash evaluations, of the generic attack on form (b): the
adversary has Q²/2 pairs among Q candidates, so it needs Q ≈ p^(−1/2).

| N, f | t | honest offline tolerated | (b): smallest L for 128 bits / 80 bits | (a): field, k, condition on t |
|---|---|---|---|---|
| 128, 42 | 86 | 0 | 256 / 64 | GF(256), k = 32: any t ≥ 74, up to 12 offline |
| 128, 42 | 74 | 12 | 4,096 / 256 | the same |
| 256, 85 | 171 | 0 | 32 / 16 | GF(256), k = 32: any t ≥ 117, up to 54 offline |
| 256, 85 | 146 | 25 | 128 / 64 | the same |
| 512, 170 | 342 | 0 | 16 / 8 | GF(512), k = 29: any t ≥ 199, up to 143 offline |
| 512, 170 | 291 | 51 | 32 / 16 | the same |
| 2,000, 666 | 1,334 | 0 | 8 / 8 | GF(2,048), k = 24: any t ≥ 690, up to 644 offline |
| 31, 10 | 21 | 0 | none up to 4,096 (57 bits there) | none: k would exceed the honest count |

A table of L ML-KEM-768 keys is 1,184·L bytes per member per slot: 303 kB at L = 256, 38 kB at L = 32, 9.5 kB
at L = 8.

Three things in this table differ from what was on file.

- The lane's audit recommends form (b) with "L = 32 at N = 128 and L = 8 at N = 512" and reports per-pair
  probabilities 2^−139.5 and 2^−211.1 [READ `AUDIT.md` §1.3, lines 68–81]. The probabilities are right [RAN:
  both reproduce]. They are not security levels. The proposer chooses both blocks, so the count that matters
  is pairs, and the generic work is the square root: 2^70 and 2^106. The audit's own grinding table stops at
  "2^128 pairs", which is 2^64 work.
- At N = 128, the size the post assumes, form (b) needs L = 256 for a 128-bit bound, which is the Reed–Solomon
  alphabet, and the Reed–Solomon form then gives more: the bound holds for every t down to 74, so twelve honest
  members may be offline, where form (b) at L = 256 has no room for any. So the audit's conclusion "Reed–Solomon
  is not needed" holds from N = 256 upward and is wrong at 128.
- Form (a) has the better assumption at every size. Its bound is a statement about polynomials and needs only
  that the 256-bit hash has no collision. Form (b) needs the hash to behave as a random oracle on a
  near-collision property that is not a standard one.

The grinding has a deadline that the bound does not use: the hash of B[n] contains the hash of its parent, so a
proposer that does not also hold the previous slot has about one slot to search [INFERRED]. That is a reason
to accept the 80-bit column in practice. I would still publish the 128-bit column as the parameter.

### 2.2 Why it works

The impossibility argument counts keys. It is a pigeonhole on one member: a member has L keys in a slot and
there are 2^256 block hashes, so two hashes share that member's key. That is true and harmless, because one
member's key opens one share and opening needs t of them. What the adversary needs is two hashes that share a
key at t − f honest members at once. The step from "share a key" to "the release opens the other block" is the
one that fails [READ `AUDIT.md` §1.2, lines 59–66, which says this]. The earlier attempt in the mempool lane,
leaves indexed by a hash of the ticket, failed for a reason that now reads as the hint: every member used the
same index, so one collision was a collision everywhere [READ `research/ef-mempool-a/REPORT.md` §2.4, line
150].

The Reed–Solomon form makes the count visible. Take seven members with points α_1, …, α_7 in GF(8) and k = 2.
The hash of a block gives two field elements (h_0, h_1), and member i uses leaf h_0 + h_1·α_i: the block hash
is a line, and each member reads the line at its own point. Two different lines meet in at most one point. So
whatever two blocks the proposer signs, the release for one of them hands over the right leaf for the other at
no more than one member. With f = 2 and t = 5 the adversary holds at most 2 + 1 = 3 shares of the victim's
ciphertext, and the ciphertext stays closed. Nothing was assumed about how the two blocks were chosen. With
degree k − 1 in place of lines the count is k − 1, and the general statement is the distance of the code: the
index vectors of distinct identities are distinct codewords, and codewords of an [N, k] Reed–Solomon code agree
in at most k − 1 places.

Erasure does the rest. An honest member releases one leaf per slot and destroys the node above the other L − 1,
so no later corruption brings them back. A second released block in the same slot (a split view among honest
members) adds another k − 1 at most, from members that released for it, and those members released nothing
else [READ `REPORT.md` §3.1, lines 169–177; the audit checks the count, `AUDIT.md` §1.1].

*Prior work, and what is new* [MEMORY for the first two; READ via the silent-tibe lane for the third].
Encrypting to an identity by selecting a subset of a fixed list of ordinary public keys, with the subsets
drawn from a cover-free family built from polynomials, is the construction of key-insulated encryption (Dodis,
Katz, Xu and Yung, 2002) and of bounded-collusion identity-based encryption from public-key encryption; the
key-homomorphic variants are Goldwasser–Lewko–Wilson and Tessaro–Wilson (ePrint 2014/061). Those schemes have
one key holder and want no t identities to cover another. Here the code runs across the committee: each
member holds one coordinate, the release budget is one identity per slot and is enforced by erasure, and the
threshold of the secret sharing takes the place of cover-freeness, so a code of rate k/N with k − 1 < t − f is
enough. I did not find this arrangement in the literature I could search (the searches are listed at the end;
the bibliographic index I had returned almost nothing for these terms, so this is a weak negative). The honest
description is: a one-time, per-slot, threshold identity-based encryption from any IND-CPA KEM, with the
committee index as the code position.

### 2.3 What stands between it and a result

1. **The agreement lemma, both forms, written once.** Form (a) is three lines. Form (b) is the binomial tail
   with the pair count stated. The same lemma is what construction S needs for collisions of its challenge c
   (a hash of (i, slot, id) into 512 monomials, [READ `research/silent-tibe/REPORT.md` §4.2]), so it is shared
   between the two constructions. *Could turn out false:* not the lemma. The parameter claims of form (b) were
   already wrong once by a square root.
2. **The twin theorem as a corollary.** State the opened set of a ciphertext for id after any pattern of
   corruption and release in slot s, show it has fewer than t members by the lemma, and invoke the paper's
   adaptive secrecy result. *Could turn out false:* if that result's proof uses that a slot has one key per
   member. From its text it does not: it argues leaf by leaf [READ lines 306–330]. The Isabelle statement
   behind it has to be checked for the same.
3. **The index function in `pqtr-sched`,** which the audit describes as "an index function over the existing
   GGM schedule" [READ `AUDIT.md` §4 item 1]. A slot's lane has 2^bits leaves already (the ticket index); the
   change is which leaf an identity selects, and a field multiplication per member for form (a).
4. **A real test of the twin,** which the lane's script does not contain: its pad is a hash of public data,
   so "an outsider with the public directory alone opens the victim's ciphertext", and the twin ciphertext is
   built and never attacked [READ `AUDIT.md` §1.6]. The mempool prototype already has the failing test
   (`two_blocks_in_one_slot_share_their_keys`); the new binding should make its mirror image pass and should
   include an adversary that searches for agreeing pairs at toy sizes, where the bound can be met and measured.
5. **Measure the fetch.** The N selected keys are known only once B[n] is known: about 250 kB at N = 128 with
   paths, between the block and the deadline. Construction A has this cost already. Slot-level keys make it
   one bundle per slot that a mirror can broadcast to every sender, which is better for the sender's privacy
   than a fetch that names a ticket [READ `AUDIT.md` §1.4].

The cheapest decisive experiment is item 4 at toy sizes; nothing in it needs a new idea.

*What it gives up, stated once.* One seed release opens every ciphertext addressed to the block, also one that
missed the bitfield. Construction A's ticketed lanes keep unseen tickets sealed. Nesting the ticket index
below the symbol keeps both properties and multiplies the table by the number of tickets per slot [READ
`AUDIT.md` §1.7]. A deployment chooses.

*A variant I have not checked* [INFERRED]. A member could hold two tables of √L keys each, generated under one
matrix seed, and use as its key for symbol (y′, y″) the sum of the two public keys. The table shrinks from L
to 2√L keys. The sum is not a FIPS 203 key (its secret is a sum of two), which is the reason not to lead with
it; it is construction S's two-column idea at ML-KEM's modulus, without shared randomness.

### 2.4 What it would change, and what it serves

- `crates/pqtr-sched`: the index function and its tests. `research/ef-mempool-a`: a fifth binding, the first
  that is cryptographic, non-interactive, blind to ciphertexts and IND-CPA at once.
- `papers/silent-release/main.tex`: the paragraph on equivocating proposers gains a fourth countermeasure with
  a theorem, and the sentence "what cannot be had" in the mempool lane's report (§0 item 4, §2.2) has to be
  withdrawn: three of its four premises plus the binding are achieved together.
- It serves the aim of a better answer to the Ethereum mempool problem on one axis only. The post's bandwidth
  requirement stays unmet: the ciphertext is still 1,120 bytes per member.

**Judgement: real and ready to build.** One lemma, one corollary, one index function, one test. It is a small
result with a clean statement, and it corrects a claim of impossibility that we made.

## 3. No key on chain in the good case

### 3.1 What the lane claimed and what the audit left standing

The lane's fifth construction registers, per member per epoch, a seed commitment, a Merkle root over 8,192
slots of key pairs, and one succinct lattice proof that every column has a ternary secret. Members hand their
released keys to builders off chain. B[n+2] carries a 32-byte seed per transaction, from which anyone rebuilds
the ciphertext and compares, and a proof only when a builder claims that an included ciphertext is malformed
[READ `REPORT.md` §2.5, lines 124–135].

The audit's objections [READ `AUDIT.md` §2, lines 132–159], which I checked against the sources and agree
with:

- The proof system the sizes were scaled from proves one relation, batch verification of ML-DSA signatures,
  and is not zero-knowledge: "adding zero knowledge with Whiteout is future work" [READ the aggregation paper
  in the paper library, Remark 4.1, line 2,011 of the extracted text, and the future-work paragraph, lines
  2,678–2,684]. A proof about secret keys must be zero-knowledge.
- "1.73 kB per slot of registration" moves the key pairs off the chain. They are 7.7 to 8.3 kB per member per
  slot and every validator needs all N of them to rebuild a ciphertext from its seed.
- A seed in the block checked by re-encryption needs no proof system and is already how construction A's
  private-delivery binding carries its keys.
- The evidence for a malformed ciphertext can be the released keys themselves.

Since then one of the two things the audit said would survive has been built. `research/srpw` implements S
with ramp-packed wraps and a hash-based zero-knowledge proof, one per member per epoch of 256 slots, that
every registered column is Āᵀx + x′ with x and x′ ternary, with no slack: 668 to 723 kB per member per epoch,
1.7 to 2.2 s to prove and 73 to 102 ms to verify on one thread, and a size that its layout makes independent
of the number of slots covered [READ `research/srpw/REPORT.md`, lines 88–107 and 189–206; "one size built"].
The ciphertext overhead is 2,448 bytes at N = 128 and 10,128 at N = 2,048 [READ the same report, lines 30–43].

So the construction to judge is not the lane's. It is S with ramp wraps and the built key proof, with seeds in
the block, and the question is what a succinct proof adds to it.

### 3.2 The claim in its strongest true form

*Setting.* Construction S at rank 5 with ramp-packed wraps and admitted registrations. Committee of N, any t
decrypt, fewer than t − 16 learn nothing [READ `research/srpw/REPORT.md` line 23]. Tickets as in the post.

*Achieved, with what exists today.* A public ciphertext of 2.4 kB at N = 128 (4.0 kB at 512, 10.1 kB at
2,048). One 480-byte message per member per block hash, a function of the identity only. In the good case
B[n+2] carries 32 bytes per transaction and every validator checks it by re-encryption. In the bad case, a
ciphertext that some seen ticket's sender made inconsistent, B[n+2] carries the t released keys of the slot
once, whatever the number of bad ciphertexts: 41 kB at N = 128, 164 kB at 512, 656 kB at 2,048 [RAN, part 3].
The ticket's prepaid gas covers that evidence.

*Not achieved.* The key directory: 7,680 to 8,320 bytes per member per slot, 0.98 MB per slot at N = 128 and
17 MB at 2,048 [RAN, part 2], which senders need in order to encrypt and validators need in order to check.
And a proof of S's secrecy with keys released after the ciphertext, which is a sketch with a named gap [READ
`research/silent-tibe/REPORT.md` §4.4].

*Achieved if a succinct argument for these relations exists at the size of the published signature
aggregator (about 110 kB, verified in a quarter of a second).* A validator's bytes per slot no longer grow with
the committee: it holds a root and a proof per member per epoch, and one proof per block that the listed
transactions are the decryptions of the seen ciphertexts under the registered keys. The directory moves to a
data-availability layer that validators sample. This is the form in which "a lattice SNARK changes the
asymptotics" is a true sentence. It is not built, and the published system does not provide it.

### 3.3 Why the directory is the whole question

A wrap in S is v_i = ⟨u_i, r⟩ + noise + share, with one r for all members and u_i = a_i + c·b_i computed from
member i's registered pair. A validator that is handed the seed of a transaction can rebuild r and every share,
and it must then compare all N wraps, also those of members that released nothing. That comparison is what
stops a sender from making a ciphertext that opens to one transaction under one set of t keys and to another,
or to nothing, under a different set. Without it a sender that colludes with the builder of B[n+2] holds an
option on its own transaction that the builder exercises after reading everyone else's, which is the thing an
encrypted mempool exists to prevent [INFERRED; the prototype's test for the property is
`a_sender_cannot_split_openers`]. Comparing all N wraps needs all N of the u_i.

There are three ways to give a validator what the comparison needs [RAN, part 2, per slot with at least one
encrypted transaction].

| | N = 128 | N = 512 | N = 2,048 | Who must have the full directory |
|---|---|---|---|---|
| (i) Every validator holds the directory; the block carries seeds | 0.98 MB per slot, always | 4.10 MB | 17.0 MB | everyone |
| (ii) The block carries the t released keys with their error parts, and the columns of the silent members with paths | 261 kB | 1.08 MB | 4.43 MB | senders and builders |
| (iii) The block carries one proof that each listed transaction is the decryption | about 114 kB, if such a proof exists | the same | the same | senders and builders |

Row (ii) rests on a small observation [INFERRED]: a released key z determines its public key up to the short
error z′ = u − Āᵀz, which is public anyway once z is, so a member that releases (z, z′) lets every validator
recompute u without the directory, the way a released seed regenerates a key in construction A. Only the
members that stayed silent need their column supplied.

Row (iii) is where a succinct argument does something no rearrangement does. Its witness is public by the time
it is made (the transactions, the seeds, the released keys, the columns), so **it needs no zero knowledge**,
which is the obstacle the audit raised against the registration proof and which does not apply here. In the
units of the published benchmark, re-encrypting one transaction at N = 128 and rank 5 is 25 ring products for
the common part and 640 for the wraps, against 30 for one ML-DSA-65 verification, so 64 transactions are about
1,400 signature-equivalents of ring arithmetic, where the published prover handles 16,384 signatures in about a
second [READ the aggregation paper, Table 6, lines 2,470–2,482; the count of ring products is INFERRED and is
not a timing]. This is a reason to think the builder can prove inside its slot. It is not evidence that it
can: the relation is different (rounding to two bits, a Shamir interpolation, an AEAD), and nobody has written
it down.

The registration proof is the other place. The built proof takes the member's pairs as public input, so a
validator must download them to verify it. A proof whose statement is a commitment to the pairs would let the
pairs live in the availability layer. That one does need zero knowledge, and needs the argument to work over
committed data; it is the piece furthest from existing.

### 3.4 The objection: a forced dispute is not rare

ember's objection to the lane's design: "a malicious participant can force a malformed-ciphertext dispute often
so the expense being rare doesn't seem to be reassuring". It is correct against the design as the lane wrote
it, where every malformed ciphertext cost the builder a proof (the lane's own figure was 2.97 s for 64 of
them, from constants the audit calls invented). Here is the version in which it is answered.

**The expense is bounded per slot, not per malformed ciphertext.** In S a member's release is one key per
block hash, and that key decrypts the member's wrap in every ciphertext of the block. The t released keys of
the slot are therefore complete evidence about every seen ticket at once: anyone decrypts each ciphertext with
them, rebuilds it, and sees for itself which are consistent. A sender that buys all 64 tickets of a block and
fills them with junk forces the same 41 kB (at N = 128) as a sender that spoils one. This is a property of
per-identity release and is lost by the bindings whose release is per ciphertext: with private delivery the
evidence is t keys with paths *per ticket*, 22 kB each at N = 128 and 1.43 MB for 64 [RAN, part 3; the 260
bytes per key are from `research/ef-mempool-a/REPORT.md` §7.5]. For this objection S is the better base.

**The bound is the post's own baseline.** In the post B[n+2] always carries the identity key. A slot with
forced evidence costs what every slot costs in the post's design; the good case is a discount on it.

**Whoever forces it has paid for it, without a stake.** The post charges, when the ticket is included, "the gas
for the eventual execution + calldata cost + decryption cost, an amount that we dub reserved_gas", and "the gas
used for executing raw_tx (including cost for calldata and decryption) was already paid for by the ticket"
[READ the post, bytes 28,800–30,300]. Put the evidence into that reservation: a ticket reserves gas for the
slot's key set, the reservation is returned through the post's own refund path when the ticket's ciphertext
turns out consistent, and it is consumed, first spoiled ticket first, when the key set has to be published. At
the calldata floor price this is 1.65 M gas at N = 128, 2.8 % of a 60 M block [RAN; both constants MEMORY]. A
griefer then buys block space at the price everyone pays for block space, which is the definition of not being
a grief. Nothing is bonded beyond the transaction's own fee, nothing is slashed, and no token is involved.

**What the answer does not do.** It does not make the bad case free for the chain. Capacity has to exist for
the evidence in every slot, because an attacker willing to pay can demand it in every slot; the good case
saves fees and bytes on average and nothing at the peak. That is the true content of the objection, and no
fee mechanism removes it. Two things do reduce the peak itself:

- *At committee sizes above about 350, a proof instead of the keys.* The key set outgrows a 114 kB proof once
  t ≥ 237 [RAN]. The proof is the one of row (iii), without zero knowledge. At N = 128 the audit is right that
  it is pointless; at N = 2,048 it is 114 kB against 656 kB.
- *No dispute at all.* If the block always carries the proof of row (iii), there is no separate bad case: one
  proof says of each seen ticket either that its seed rebuilds its ciphertext or that decryption under the
  released keys fails the rebuild. A malformed ciphertext then costs the builder some extra proving for that
  ticket and the chain nothing extra, and the ticket has prepaid it. This is the version that needs no dispute
  and it costs a proof in every block that carries encrypted transactions, plus the open question of proving
  time above.

There is also a cheaper form of the always-on idea that I did not pursue far: S's dense layer gives one
aggregated key of about 1 kB for whatever set of members responded, which is the post's sk_id and could simply
always be on chain. It costs about 320 bytes per tolerated absentee in every ciphertext and has no proof at a
usable modulus [READ `research/silent-tibe/REPORT.md` §5.2], so it buys a 1 kB key with a 20 kB ciphertext at
N = 128; that is the wrong trade when the alternative is 41 kB once per slot.

### 3.5 What stands between it and a result

1. **The adaptive secrecy proof of S,** in one game, with keys released after the challenge. This is owed
   whatever else happens, and it is the first thing that could turn out false: the lane names three repairs
   of the gap and has checked none against the matrix form of adaptive Hint-MLWE [READ
   `research/silent-tibe/REPORT.md` §4.4, steps 2 and 3].
2. **Where the directory lives.** Decide between rows (i) and (ii) and write the availability rule: a member
   whose columns cannot be fetched must count as absent before the slot, not after a sender has failed to
   encrypt. This is a design decision and a paragraph, and it settles whether S is deployable without any
   succinct proof. At N = 128 row (i) is about one megabyte per slot, of the order of what the chain's blobs
   carry [MEMORY]; I would not call that acceptable or unacceptable without the people who own that budget.
3. **The void rule with prepaid evidence,** specified against the post's gas accounting, and built into the
   mempool prototype for S the way `a_sender_that_seals_wrongly_is_shown_by_t_proved_keys` is for private
   delivery. Cheap, and it turns the objection into a test.
4. **The relation of row (iii) written as constraints,** and a count of its size in the units of the
   aggregator's benchmark. This is the cheapest decisive step for the succinct-proof half: it needs no prover,
   and if the rounding and the interpolation make the witness ten times the ring arithmetic, the proving-time
   argument above is gone.
5. **Only then** a prover for it, and only after that the zero-knowledge registration proof over committed
   pairs. The hash-based proof we have already makes registration sound; the succinct one is an optimisation
   of who downloads what.

### 3.6 What it would change, and what it serves

- `research/srpw` becomes the candidate construction for the mempool section of the silent-release paper, or
  for a paper of its own on encrypted mempools with construction A as the conservative alternative. Today the
  paper's mempool section is built on construction A with private delivery and does not mention S's ramp
  wraps or the built key proof.
- The mempool prototype gains a binding for S, the void rule, and the row (ii) check.
- It serves the mempool aim directly, and it is the first of these constructions in which a full committee of
  some hundreds is cheap for the sender (a few kB) without a sampled sub-committee.

**Judgement: real if one named thing holds, and the thing is not the SNARK.** S with ramp wraps, the built key
proof, seeds in the block and prepaid key-set evidence is a complete design whose bad case is bounded and paid
for; it stands or falls on S's adaptive secrecy proof and on whether a megabyte of directory per slot is
acceptable at N = 128. The succinct-proof layer is an interesting and correct reformulation of where the
directory has to be, real if a non-zero-knowledge argument for re-encryption proves in a slot, and unsized.

## 4. The two together

They answer different halves of the post's list and should be presented as one answer with two tiers
[INFERRED].

| | A, code-indexed (§2) | S, ramp wraps (§3) |
|---|---|---|
| Assumption | ML-KEM IND-CPA, hashes | module-LWE with hints, a hash-based key proof |
| Standard | FIPS 203 primitives | not FIPS 203 |
| Ciphertext, N = 128 | 143.6 kB | 2.4 kB |
| Per slot beside ciphertexts | nothing on chain; tables on mirrors | 0.98 MB of directory |
| Twin block | closed by the code, under collision resistance | closed by the second column, same agreement lemma for c |
| Release | one seed per member per slot | one 480 B key per member per block |
| Threshold | exact | ramp: t open, t − 16 learn nothing |
| Erasure of the slot | yes | yes: there is no long-term secret |
| Proof state | one lemma from a theorem we have | sketch with a named gap |

What neither gives is the post's ideal of one short master key and a ciphertext independent of N. The
three-way trade in the silent-tibe report says why this family will not give it, and its open problem 4 is the
statement to prove if we want that as a theorem instead of an observation.

## 5. What I read and did not read

Read in full: `research/ef-lateral-carbon/REPORT.md` and `AUDIT.md`; `research/ef-mempool-a/REPORT.md` and
`README.md`; `research/srpw/REPORT.md`; the mempool section of `papers/silent-release/main.tex` and the opening
of its adaptive-secrecy section. Read in part: `research/silent-tibe/REPORT.md` (§0, §2 to §5, §8);
`research/ef-beyond/REPORT.md` (§0); the post (the requirement list, the gas accounting, the key and refusal
rules, the circuit breaker: about 20 of 52 kB); the aggregation paper (abstract, Table 6, Remark 4.1, future
work). Not read: `research/srpw/SOUNDNESS.md`; the Isabelle statement behind the paper's adaptive result; the
lattice commitment papers in the library that the aggregator compiles with; the Whiteout paper (cited as in
submission, not in the library).

Searches: the bibliographic index reached through `research.py` returned one unrelated paper for
"encrypted mempool" and nothing for cover-free or bounded-collusion identity-based encryption; a web search
for post-quantum silent threshold encryption returned ePrint 2026/1547 and 2026/1716 (silent threshold
encryption from lattices, asymptotic, under decomposed or succinct LWE), which the silent-tibe lane had
already placed. Neither search is a basis for a novelty claim about §2.
