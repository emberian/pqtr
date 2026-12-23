# 1. An answer to the Ethereum encrypted-mempool problem

22 December 2026. One of six notes that take the ideas of a cold audit of this repository and look for the
setting in which each is true and worth having. This one covers two of them: key schedules indexed by a code
over stock ML-KEM ("RS-Sched-IBE"), and common-matrix schedules with one proof per epoch and no decryption key
on chain in the good case ("ZK-Offload-TIBE"), with ember's objection to the second answered.

Beside this file: `01-mempool-budget.py` (all arithmetic; output in `01-mempool-budget.out`) and
`01-twin-search.py` (an exhaustive check and a search at toy size; output in `01-twin-search.out`). Both run
with `python3 -I`.

Tags: [READ file, place] means I read it there for this note. [RAN] means one of the two scripts. [INFERRED]
is my own reasoning, checked by nobody. [MEMORY] is a fact I did not re-read.

## 0. Summary

Herold's sketch for Ethereum asks for a threshold identity-based encryption scheme with the hash of a block as
the identity, post-quantum, with a setup in which no member talks to another, one message per member per
identity, public combination, any threshold, and small bandwidth [READ the saved text of ethresear.ch topic
26040 in the workshop repository's consensus-release lanes, `lanes/L1-trapdoor-ibe/`, bytes 8,300–14,000 and
27,300–32,500 of 52,263]. The post says no known scheme meets the list.

This repository has three partial answers with lane reports and code: construction A (one committed ML-KEM key
per member per slot and ticket; `crates/pqtr-sched`, `research/ef-mempool-a`), construction S (a pair of
module-LWE columns per member per slot under one common matrix; `research/silent-tibe`), and S with ramp-packed
wraps and a proof that registered keys are well formed (`research/srpw`). A later lane
(`research/ef-lateral-carbon/REPORT.md`) proposed seven more constructions and a cold audit of it
(`research/ef-lateral-carbon/AUDIT.md`) kept one and a half. Neither the survivor nor the corrections reached a
crate or a paper: `papers/silent-release/main.tex` names private delivery and three other countermeasures
against an equivocating proposer (lines 580–596) and the code-indexed one is not among them, and
`crates/pqtr-sched` has no such index function.

What this note establishes.

1. **Code-indexed schedules close the twin block with stock ML-KEM, and the proof is short** (§2). A lemma on
   the agreement of two index vectors, in a deterministic form and a random-oracle form, with proofs; a
   theorem that follows from it and from a secrecy result the silent-release paper already states. This
   contradicts an impossibility argument of our own. It does nothing for ciphertext size.
2. **Two numbers on file were wrong, in the direction that matters** (§2.4). The audit's parameters for
   per-member hashing (32 keys per slot at 128 members) read a per-pair probability as a security level; the
   proposer chooses both blocks, so the level is half of it, and adaptive corruption lowers it again: 54 bits,
   not 139. At 128 members the Reed–Solomon form that the audit set aside is the one that works, and it works
   under collision resistance alone.
3. **The same lemma repairs construction S** (§2.4, §3.2). With ramp wraps and its 9-bit challenge, S at 128
   members has an 83-bit bound against a proposer that searches for a twin. Taking the challenge from a
   Reed–Solomon codeword closes it for certain, at no cost in bytes.
4. **"No key on chain" is a statement about who holds the key directory** (§3.3). The registration proof the
   lane sized at 111 kB by analogy exists, hash-based and refereed: 668 kB per member per 256 slots, a third of
   the key stream, and about 3.5 % of it if one proof covered 8,192 slots. The proof is not where the bytes
   are. The directory is: about a megabyte per slot at 128 members.
5. **A forced dispute is bounded per slot and paid by whoever forces it, with no stake** (§3.4). In S one set
   of t released keys is the evidence for every malformed ciphertext of the block, the block that carries it
   costs what every block costs in the post's own design, and the ticket's prepaid gas covers it. What no fee
   removes is that the chain must have room for the evidence in every slot.
6. **A succinct lattice argument has two real jobs here, and neither is the one the lane gave it** (§3.5): it
   makes a validator's bytes per slot independent of the committee size, with a witness that is public and so
   needs no zero knowledge; and it replaces the key set as evidence above about 350 members.

Against the 1,120 bytes per member per transaction of construction A, S with ramp wraps costs every validator
less from nine encrypted transactions per slot upward, and 188 bytes per member per transaction all-in at 64
(§4).

## 1. The setting

A ticket lands in block B[n]. The sender then encrypts to id = hash of B[n] and broadcasts before a deadline in
the same slot. A timeliness committee votes per ticket on whether it saw the ciphertext, B[n+1] commits the
bitfield of seen tickets, the threshold committee releases, and B[n+2] carries the key and the decrypted
transactions in ticket order.

The hash is the identity for one reason: a ciphertext made for a block that does not become canonical must stay
closed. Keys fixed before the block exists can be bound to the slot, and a slot has one proposer, so this fails
in exactly one case. A proposer that signs two blocks for its slot shows the first to a victim, lets the victim
encrypt, publishes the second, and the release for the second opens the victim's transaction, which is read and
never executed. The prototype shows the leak with all seven members releasing [READ
`research/ef-mempool-a/REPORT.md` §2.1, lines 82–96].

Our own lane argued that the leak cannot be closed for free. If (1) the sender encrypts from data public before
the block plus the block's hash, (2) no member sends anything between the block and the encryption, (3) a
release does not depend on the ciphertext, and (4) a release for one block opens nothing sealed for its twin,
then "the scheme is a threshold IBE with the blockhash as identity ... with per-member ML-KEM keys the public
parameters are a finite list of keys, two identities must share a key once there are more identities than
keys, and the equivocating proposer chooses both identities" [READ the same report, §2.2, lines 98–113]. Each
countermeasure we built gives up one of the four.

## 2. Code-indexed key schedules

### 2.1 The construction

A committee of N members with distinct public points α_1, …, α_N; at most f are corrupted. An alphabet of L
symbols. Before an epoch each member alone derives, for every slot s and every symbol y, an ML-KEM key pair
from a leaf of its seed tree, the L leaves of a slot hanging below one node, and posts one 56-byte record with
the root of the tree of public keys. This is construction A's schedule with the ticket index read as a symbol
[READ `research/ef-mempool-a/REPORT.md` §1.1].

An *index map* sends an identity (s, id) to a vector y(s, id) in [L]^N. Member i's key for the identity is its
leaf (s, y_i(s, id)). Two maps:

- **Code form.** L = q ≥ N, a prime power. H maps (s, id) to GF(q)^k with k·log2 q ≥ 256. The vector is the
  Reed–Solomon codeword of the message: y_i = P_m(α_i), where m = H(s, id) and P_m(X) = m_0 + m_1 X + … +
  m_{k−1} X^{k−1}.
- **Hash form.** y_i = H(i, s, id) mod L.

The sender shares a key at threshold t and encrypts share i to leaf y_i(s, id), every coin derived from the
key, so that an opener rebuilds and compares all N encrypted shares, as in construction A. A member that holds
a block of slot s as decided publishes the seed of its one leaf for that block, with its path, and destroys
the slot's node. It therefore releases at most one leaf per slot, and no later corruption returns the others.

### 2.2 The agreement lemma

For two identities of one slot write Agr(id, id′) for the set of members i with y_i(s, id) = y_i(s, id′).

**Lemma 1 (code form).** If H(s, id) ≠ H(s, id′) then |Agr(id, id′)| ≤ k − 1.

*Proof.* P_m − P_m′ is a nonzero polynomial of degree at most k − 1 over GF(q), where m and m′ are the two
hash values. A member i is in Agr exactly when α_i is a root of it. It has at most k − 1 roots and the α_i are
distinct. ∎

So an adversary that exhibits two identities of a slot agreeing at k or more members has exhibited a collision
of H. Nothing else is assumed about H, and nothing about how the two identities were chosen. [RAN
`01-twin-search.py` part 1: over GF(16) with all 16 points, all 32,640 pairs of codewords at k = 2 agree in at
most 1 place and all 8,386,560 pairs at k = 3 in at most 2.]

**Lemma 2 (hash form).** Let H be a random oracle with independent uniform values in [L]. An adversary that
queries H on at most Q identities of slot s outputs two of them with |Agr| ≥ a with probability at most

    Q(Q − 1)/2 · β(N, L, a),    β(N, L, a) = Pr[Bin(N, 1/L) ≥ a] ≤ C(N, a)·L^(−a).

*Proof.* Fix two distinct queried identities. Their index vectors are independent and uniform on [L]^N, so
each member agrees independently with probability 1/L and |Agr| is binomial. Take the union over the at most
Q(Q − 1)/2 pairs. An output identity that was never queried has a vector independent of the adversary's view,
which is the case of one more query. ∎

The count is over *pairs*, and it is over all N members. Both points matter and both were missed on file.

- *Pairs.* The proposer signs both blocks, so it may prepare Q candidates and use the best two. The bound is
  tight for that adversary up to a constant: in a search at toy size the best agreement found among Q
  candidates is the one predicted from Q²/2 pairs, and three to four more than a count over Q candidates
  predicts [RAN part 2: N = 24, L = 4; found 14, 15, 17, 18 at Q = 64, 256, 1,024, 4,096; predicted by pairs
  14, 15, 17, 18; by candidates 11, 12, 13, 14]. The work to reach agreement a is therefore about β^(−1/2)
  hash evaluations, and a per-pair probability of 2^−139 is a 70-bit bound.
- *All N members.* The adversary corrupts after it has seen the vectors, so it spends no corruption on a
  member that already agrees. In the same search the best pair agrees at 18 of 24 members; corrupting the
  other 6 exposes all 24 shares, where a corrupt set of 7 fixed in advance exposes 20 [RAN part 3]. A theorem for
  adaptive corruption has to take the binomial over N, not over the N − f honest members.

Lemma 1 has neither issue: its bound holds for every pair and at every position.

**Lemma 3 (what a slot's releases expose).** Fix a slot s and an identity id* of it. Let C be the set of
members ever corrupted, |C| ≤ f, and suppose every member outside C releases at most one leaf of slot s, for an
identity among id_1, …, id_r, or for id* itself, which h* of them do. Then the members whose leaf
(s, y_i(s, id*)) the adversary holds number at most

    f + h* + Σ_u |Agr(id*, id_u)|  ≤  f + h* + r·a_max,

where a_max bounds the agreement of id* with any other identity of the slot.

*Proof.* A member outside C gave out one seed, of leaf y_i(s, id_u) for the identity it released for, and
erased the node above the rest. That seed is the seed of leaf y_i(s, id*) only if the two indices are equal,
that is, if i is in Agr(id*, id_u) or released for id* itself. ∎

With one canonical twin (r = 1, h* = 0) this is f + a_max. The term r·a_max is the price of a split view, in
which honest members release for different blocks of one slot; it needs the confirmation rule to fail, and it
is where this scheme is weaker than a true identity-based key, whose share for one identity says nothing about
another [READ `AUDIT.md` §1.1].

### 2.3 The theorem

**Theorem (the twin stays closed).** Consider the secrecy game of the silent-release paper for corruption
after the ciphertext [READ `papers/silent-release/main.tex`, Result "corruption after the ciphertext", lines
717–733]: a challenge ciphertext for a policy over committed keys, an opening oracle for seeds and tree nodes,
and the restriction that the opened atoms never satisfy the policy. Take the policy "t of N" over the leaves
(i, s, y_i(s, id*)). Let the adversary instead play the mempool game: it chooses id*, corrupts at most f
members adaptively after the ciphertext, and honest members release as in Lemma 3 with h* + r·a_max + f < t.
Then its advantage is at most the bound of that result plus ε_agr, where ε_agr is the probability of a hash
collision (code form, a_max = k − 1) or the bound of Lemma 2 at a = a_max + 1 (hash form).

*Proof.* Answer a release of leaf (i, s, y) by the opening oracle on that atom and a corruption of member i by
the oracle on the nodes i still holds. By Lemma 3, unless the agreement of id* with some released identity
exceeds a_max, the opened atoms of the policy number fewer than t at every moment, so every query is one the
oracle allows and the restricted game's bound applies. The excluded event has probability ε_agr by Lemma 1 or
Lemma 2. ∎

What this inherits, exactly.

- The assumptions of that result: IND-CPA of ML-KEM, three random oracles, an erased node is gone, classical
  queries.
- Its limits: corruptions before the ciphertext must be a set fixed before key generation, and the policy
  here is chosen by the adversary after the keys exist (it picks the block). For a policy chosen after the
  keys the paper has a machine-checked statement only for a choice among a listed family, with the bound
  summed over the family, and an argued statement with "one term for each pair of an honest committed key in
  scope and a leaf at which a policy may hold it" [READ lines 737–747]. The family here has up to L^N members,
  so the first is useless and the theorem above rests on the argued form, with N·L terms. **The statement to
  machine-check is that one**, a sum over (key, position) pairs. The ticketed statements that are already
  machine-checked (a ticket named after the keys are seen) are the special case in which all members use the
  same index.

### 2.4 Parameters

[RAN `01-mempool-budget.py` part 1.] "Bits" is half of −log2 β(N, L, t − f): the work in hash evaluations of
the pair search against the hash form, under adaptive corruption. A table of L ML-KEM-768 keys is 1,184·L
bytes per member per slot.

| N, f | t | honest members that may be offline | hash form: smallest L for 128 bits / 80 bits | code form |
|---|---|---|---|---|
| 128, 42 | 86 | 0 | 512 / 128 | GF(256), k = 32: every t ≥ 74, up to 12 offline |
| 128, 42 | 74 | 12 | 4,096 / 512 | the same |
| 256, 85 | 171 | 0 | 64 / 32 | GF(256), k = 32: every t ≥ 117, up to 54 offline |
| 256, 85 | 146 | 25 | 256 / 64 | the same |
| 512, 170 | 342 | 0 | 32 / 16 | GF(512), k = 29: every t ≥ 199, up to 143 offline |
| 512, 170 | 291 | 51 | 64 / 32 | the same |
| 2,000, 666 | 1,334 | 0 | 8 / 8 | GF(2,048), k = 24: every t ≥ 690, up to 644 offline |
| 31, 10 | 21 | 0 | none up to 4,096 (53 bits there) | none: k exceeds the member count |

Reading it.

- **At 128 members the code form is the construction.** The hash form needs 512 keys per slot for a 128-bit
  bound and then leaves no honest member free to be offline. The code form with 256 keys per slot (303 kB of
  table per member per slot, the number of keys construction A's ticketed lanes already generate per slot)
  closes the twin for every threshold from 74 up, so twelve honest members may be offline, under collision
  resistance of a 256-bit hash.
- **From 256 members up the hash form has the smaller table,** 64 keys at 256 and 32 at 512, and both forms
  have room. The code form keeps the better assumption at every size.
- **The audit's parameters are too small.** It recommends the hash form with "L = 32 at N = 128 and L = 8 at
  N = 512" on per-pair probabilities 2^−139.5 and 2^−211.1 [READ `AUDIT.md` §1.3, lines 68–81]. Both
  probabilities reproduce [RAN]. As work they are 2^70 and 2^106, and with adaptive corruption 2^54 and 2^57.
  Its conclusion "Reed–Solomon is not needed" holds for the table size from 256 members up and is wrong at
  128.
- **Small committees get nothing from this.** At 31 members no table of reasonable size reaches 60 bits. A
  committee of that size should use keys per ticket or private delivery.
- The search has a deadline that the bound does not use: the hash of B[n] contains its parent's, so a proposer
  that does not also hold the previous slot has about one slot to search [INFERRED]. That argues for
  accepting the 80-bit column in practice. I would publish the code form and not need the argument.

**Construction S has the same exposure, and the same lemma closes it.** S derives member i's key for an
identity as a + c·b with c one of 512 signed monomials taken from a hash of (i, slot, id), and a member's
released key for the twin is its key for the victim's block exactly when the two challenges are equal [READ
`research/silent-tibe/REPORT.md` §4.2; `research/srpw/REPORT.md` line 15: "Individual challenges can coincide
across blocks"]. That is the hash form with L = 512. With ramp wraps the secret is exposed from t − 15 shares
on, so the agreement that matters is t − 15 − f, which is 29 at N = 128: an 83-bit bound [RAN]. The lane's own
estimate was "at most 13 of 128 members" after 2^64 hash evaluations, which counts candidates. Two fixes: a
challenge of two monomials (199 bits, and a key norm larger by a half, so a wider flooding), or **the code
form on the challenge**: read the i-th symbol of a Reed–Solomon codeword over GF(512) with k = 29 as the
signed monomial. Any two blocks then share at most 28 challenges, 42 + 28 = 70 = t − 16 shares reveal nothing,
and the bound is deterministic at N = 128, 256 and 512, with no change to keys, ciphertext or modulus [RAN].
Beyond 512 members a larger challenge set is needed and the hash form's bound is already beyond 400 bits. S's
twin statement also needs that the unreleased direction of a pair stays hidden after one release, which the
silent-tibe report lists as open for ternary secrets (§4.5 item 5); the agreement lemma does not touch that.

### 2.5 Why it works, and what is new

The impossibility argument counts keys. It is a pigeonhole on one member: a member has L keys in a slot and
there are 2^256 block hashes, so two hashes share that member's key. That is true and harmless, because one
member's key opens one share and opening takes t of them. The adversary needs two hashes that share a key at
t − f members at once, and the step from "share a key" to "the release opens the other block" is the one that
fails [READ `AUDIT.md` §1.2, which says this]. The earlier attempt in the mempool lane, leaves indexed by a
hash of the ticket, failed for a reason that now reads as the hint: every member used the same index, so one
collision was a collision everywhere [READ `research/ef-mempool-a/REPORT.md` §2.4, line 150].

The code form makes the count visible. Take seven members with points in GF(8) and k = 2. The hash of a block
gives two field elements (h_0, h_1), and member i uses leaf h_0 + h_1·α_i: the block hash is a line, and each
member reads the line at its own point. Two different lines meet in at most one point. So whatever two blocks
the proposer signs, the release for one hands over the right leaf for the other at no more than one member.
With f = 2 and t = 5 the adversary holds at most 2 + 1 = 3 shares of the victim's ciphertext. Nothing was
assumed about how the blocks were chosen. With degree k − 1 in place of lines the count is k − 1, and the
general statement is the distance of the code: the index vectors of distinct identities are distinct
codewords.

*Prior work* [MEMORY for the first sentence; READ through the silent-tibe lane for the second]. Encrypting to
an identity by selecting a subset of a fixed list of ordinary public keys, the subsets drawn from a cover-free
family built from polynomials, is the construction of key-insulated encryption (Dodis, Katz, Xu and Yung,
2002) and of bounded-collusion identity-based encryption from public-key encryption; the key-homomorphic
variants are Goldwasser–Lewko–Wilson and Tessaro–Wilson (ePrint 2014/061). Those schemes have one key holder
and need that no t identities cover another. Here the code runs across the committee: each member holds one
coordinate, the budget is one identity per slot and is enforced by erasure, and the threshold of the secret
sharing takes the place of cover-freeness, so any code with k − 1 < t − f will do. I did not find this
arrangement in what I could search (listed in §6; the bibliographic index returned almost nothing for these
terms, so this is a weak negative). The accurate description: a one-time, per-slot threshold identity-based
encryption from any IND-CPA KEM, with the committee index as the code position.

### 2.6 What stands between it and a result

1. **Machine-check the theorem's two parts.** Lemma 1 is three lines in any prover. The secrecy half needs the
   statement over (key, position) pairs named in §2.3. *How it could turn out false:* if the argued form of the
   paper's result hides a dependence on all members using one index. Its text argues leaf by leaf, so I expect
   not.
2. **The index function in `pqtr-sched`,** which the audit describes as "an index function over the existing
   GGM schedule" [READ `AUDIT.md` §4 item 1]: a slot's lane already has 2^bits leaves, the change is which
   leaf an identity selects, and for the code form one polynomial evaluation per member. Concretely [READ
   `crates/pqtr-sched/src/policy.rs` lines 48–60 and `research/ef-mempool-a/src/slot.rs` line 571]:
   `Policy::ticketed` takes one `Ticket` and checks every member's published key against it, and the
   prototype's `Committee::access(slot, index, keys)` passes one index for the whole committee. The binding
   needs the per-member form of both, a ticket per member whose index is y_i(s, id), with the identity (and
   so the index vector) inside the digest that the header already carries.
3. **A real test of the twin.** The lane's script has no encryption: its pad is a hash of public data, "an
   outsider with the public directory alone opens the victim's ciphertext", and the twin ciphertext is built
   and never attacked [READ `AUDIT.md` §1.6]. The mempool prototype has the failing test
   (`two_blocks_in_one_slot_share_their_keys`); the new binding should make its mirror image pass, with the
   pair search of `01-twin-search.py` as the adversary at a size where the bound can be met.
4. **The same index on S's challenge** in `research/srpw`, and its sibling-block test rerun against a
   searched pair.
5. **Measure the fetch.** The N selected keys are known only once B[n] is known: about 250 kB at N = 128 with
   paths, between the block and the deadline, as in construction A today. Slot-level keys make it one bundle
   per slot that a mirror can broadcast, which is better for the sender's privacy than a fetch that names a
   ticket [READ `AUDIT.md` §1.4].

The cheapest decisive step is item 3.

*What it gives up.* One seed release opens every ciphertext addressed to the block, also one that missed the
bitfield. Construction A's ticketed lanes keep unseen tickets sealed. Nesting the ticket index below the
symbol keeps both and multiplies the table by the tickets per slot [READ `AUDIT.md` §1.7]. A deployment
chooses.

### 2.7 What it would change, and what it serves

- `crates/pqtr-sched`: the index function and its tests. `research/ef-mempool-a`: a fifth binding, the first
  that is cryptographic, non-interactive, blind to ciphertexts and IND-CPA at once. `research/srpw`: the
  challenge.
- `papers/silent-release/main.tex`: the paragraph on equivocating proposers gains a countermeasure with a
  theorem; the claim "what cannot be had" in the mempool lane's report (§0 item 4, §2.2) is withdrawn.
- It serves the aim of a better answer to the Ethereum mempool problem on one axis. The post's bandwidth
  requirement stays unmet by A: the ciphertext is still 1,120 bytes per member.

**Judgement: real and ready to build.** Two lemmas with proofs above, a theorem that is a corollary of one we
have, one index function, one test. It corrects a claim of impossibility that we made, and it corrects the
parameters of the lane that found it.

## 3. No key on chain in the good case

### 3.1 What the lane claimed and what the audit left standing

The lane's fifth construction registers, per member per epoch, a seed commitment, a Merkle root over 8,192
slots of key pairs, and one succinct lattice proof that every column has a ternary secret. Members hand
released keys to builders off chain. B[n+2] carries a 32-byte seed per transaction, from which anyone rebuilds
the ciphertext, and a proof only when a builder claims an included ciphertext is malformed [READ `REPORT.md`
§2.5, lines 124–135].

The audit's objections [READ `AUDIT.md` §2, lines 132–159], checked against the sources:

- The proof system the sizes were scaled from proves one relation, batch verification of ML-DSA signatures,
  and has no zero knowledge: adding it "is future work" [READ the aggregation paper in the paper library,
  Remark 4.1 and the future-work paragraph, lines 2,011 and 2,678–2,684 of the extracted text]. A proof about
  secret keys must be zero-knowledge.
- "1.73 kB per slot of registration" moves the key pairs off the chain. They are 7.7 to 8.3 kB per member per
  slot and every validator needs all N to rebuild a ciphertext.
- A value in the block checked by re-encryption needs no proof system.
- The evidence for a malformed ciphertext can be the released keys themselves.
- Keys whispered to builders name nobody and guarantee nothing about liveness.

So the construction to judge is S with ramp wraps and a real key proof, releases gossiped in public as in
every other variant, and the opened value in the block. The questions are what the proof costs, where the
directory lives, what a malformed ciphertext costs and whom, and what a succinct argument adds.

### 3.2 The construction as it stands, and the registration proof

[READ `research/srpw/REPORT.md` in full; `research/silent-tibe/REPORT.md` §4.1.] Ring Z_q[X]/(X^256 + 1),
rank 5, q of 24 to 26 bits, one public matrix Ā. Per slot each member registers a pair a = Āᵀx + x′,
b = Āᵀy + y′ with ternary x, x′, y, y′. Its key for a block hash is u = a + c·b and the secret it releases is
z = x + c·y, 480 bytes, checked by anyone: z and u − Āᵀz have coefficients in {−2, …, 2}. The sender draws a
32-byte key and t − 16 mask words (the *tape*, 2t bytes), packs them into polynomials whose values at the
members' points are 16-bit shares, and sends c1 = Ār + e1 and for each member 16 coefficients at 2 bits of
⟨u_i, r⟩ + flooding + share: 4 bytes per member. Any t released keys give t shares, the shares give the whole
tape, the tape regenerates r, e1 and the flooding, and the opener requires the rebuilt ciphertext to equal the
received one byte for byte, absent members' wraps included. Measured overhead: 2,448 bytes at N = 128, 3,984
at 512, 10,128 at 2,048 (lines 30–43).

**The registration proof** (lines 88–147; `research/srpw/SOUNDNESS.md`, theorem statements; `REFEREE.md`,
outcome).

- *Statement.* "For member i, epoch e, slots σ₀..σ₀+E−1 and posted pairs (a_s, b_s): there are x_s, y_s with
  every coefficient of x_s, a_s − Āᵀx_s, y_s and b_s − Āᵀy_s in {−1, 0, 1}", for all 2E columns at once, with
  no slack: the bound proved is the bound honest keys meet. The absence of slack is what keeps the flooding
  where the lane sized it.
- *System.* Interleaved Reed–Solomon rows with Merkle-committed columns, after Ligero, hashes only. The error
  rows are never committed: the verifier applies Āᵀ to each opened column itself.
- *Bounds.* Knowledge soundness Q·2^−128.88 + 3Q²·2^−256 for a prover with Q oracle queries (Theorem 1), zero
  knowledge against an honest verifier (Theorem 3), a proof is useless under another member, epoch or key
  (Theorem 4). A separate referee recomputed every number and found the system "meets every bound the note
  claims for it", with five repairs to the text and one correction to a parameter of the scheme (12 bits for
  c1 at rank 5 at every N, since applied). The quantum random-oracle model is not covered.
- *Size, measured.* 667,652 / 688,371 / 722,774 bytes per member per 256 slots at N = 128 / 512 / 2,048: 2.6
  to 2.8 kB per slot, 34 % on top of the pair stream. Prove 1.7 to 2.2 s, verify 73 to 102 ms, one thread.
- *Size, one proof per 8,192 slots, not built* [INFERRED; RAN part 5 for the arithmetic]. The 145 opened
  columns are 93 % of the proof and do not grow with the number of slots; the two polynomials sent in the
  clear do. Scaling those by 32 gives about 2.2 MB per member per epoch, 267 bytes per slot, 3.5 % of the pair
  stream. The lane's "111 kB" was a guess from another relation; the real figure is twenty times that and it
  does not matter, because per slot it is a thirtieth of the pairs it certifies. The report's sentence that
  the size "does not depend on the number of slots" is true of the columns only.

So the proof that S's own report called "the first thing that could kill S in practice" is built, sound on
paper, refereed, and cheap next to what it certifies.

*Not established.* S's secrecy with keys released after the ciphertext: a sketch through Hint-MLWE with a
named gap and three candidate repairs, none checked [READ `research/silent-tibe/REPORT.md` §4.4]. And the
twin bound of §2.4 above, until the challenge is changed.

### 3.3 Why the directory is the whole question

A validator that is handed the tape of a transaction rebuilds r and every share, and must then compare all N
wraps, also those of members that released nothing. That comparison is what stops a sender from making a
ciphertext that opens to one transaction under one set of t keys and to another, or to nothing, under a
different set. Without it a sender that colludes with the builder of B[n+2] holds an option on its own
transaction that the builder exercises after reading everyone else's, which is what an encrypted mempool
exists to prevent [INFERRED; the crate's test is `reauthenticated_absent_wrap`]. Comparing all N wraps needs
all N of the u_i.

Three ways to give a validator what the comparison needs [RAN part 2, per slot].

| | N = 128 | N = 512 | N = 2,048 | Who must hold the full directory |
|---|---|---|---|---|
| (i) Every validator holds the directory; the block carries tapes | 0.98 MB, every slot | 4.10 MB | 17.0 MB | everyone |
| (ii) The block carries the t released keys with their error parts and the columns of the silent members with paths | 261 kB, slots with encrypted transactions | 1.08 MB | 4.43 MB | senders and builders |
| (iii) The block carries one proof that each listed transaction is the decryption | about 114 kB, if such a proof exists | the same | the same | senders and builders |

Row (ii) rests on a small observation [INFERRED]: a released key z determines its public key up to the short
error z′ = u − Āᵀz, which is public once z is, so a member that releases (z, z′) lets every validator
recompute u without the directory, the way a released seed regenerates a key in construction A. Only silent
members need their column supplied.

Under row (ii) or (iii) the directory can live in a data-availability layer that validators sample. Under any
row a member whose columns cannot be fetched must count as absent *before* the slot, since a sender cannot
form a valid ciphertext without all N keys; that rule is not written anywhere yet.

### 3.4 A malformed ciphertext: the path, the bound, and who pays

ember's objection to the lane's design: "a malicious participant can force a malformed-ciphertext dispute
often so the expense being rare doesn't seem to be reassuring". It is correct against the design as written
there, where each malformed ciphertext cost the builder a proof (the lane's figure was 2.97 s for 64, from
constants the audit calls invented). The version in which it is answered follows.

**The verdict is a function of the ciphertext.** For a ciphertext C addressed to a block, say C is
*consistent* if some tape re-encrypts to exactly C. If it is, C is the honest encryption of that tape, and by
correctness every set of t valid released keys recovers that tape (up to the decryption failure of a wrap,
below 2^−158 per coefficient for the worst key the registration proof admits; lines 222–250). If it is not,
no set of keys can pass the comparison. So all honest openers agree, with any keys.

**The path.** Releases are gossiped; the builder of B[n+2] holds at least t valid ones or the slot follows the
post's refusal rule. For each seen ticket the block carries one of two things.

- *Opened:* the tape, 2t bytes (172 at N = 128; 32 if the mask words are derived from a seed, which makes the
  ramp's privacy computational instead of statistical). A validator rebuilds C from it and compares.
- *Void:* a mark. A block with any void also carries, once, the slot's key set: t valid released keys, 480
  bytes each. A validator checks each key against the directory, decrypts every voided ciphertext with them,
  and requires that the rebuilt ciphertext differ. A void the key set does not confirm makes the block
  invalid, so a builder cannot pass a good ciphertext off as bad. The key check is exact, with no norm slack,
  so there is no relaxed key that would let it.

**The bound is per slot.** A member's release is one key per block hash, and it decrypts that member's wrap in
every ciphertext of the block. One key set is therefore the evidence for every seen ticket at once. A sender
that buys all the tickets of a block and fills them with junk forces the same 41 kB (N = 128) as a sender that
spoils one [RAN part 3]. This is a property of per-identity release. With private delivery the evidence is t
keys with paths *per ticket*, 22 kB each at N = 128 and 1.43 MB for 64 [RAN; 260 bytes per key from
`research/ef-mempool-a/REPORT.md` §7.5]. For this objection S is the better base.

**The bound is the post's baseline.** In the post B[n+2] always carries the identity key. A slot with forced
evidence carries what every slot carries in the post's own design; the good case is a discount on it [RAN
part 4, last table: 52 kB against 41 kB at N = 128 with 64 transactions, the difference being the tapes].

**Who pays.** The post charges, when the ticket is included, "the gas for the eventual execution + calldata
cost + decryption cost, an amount that we dub reserved_gas", and "the gas used for executing raw_tx (including
cost for calldata and decryption) was already paid for by the ticket" [READ the post, bytes 28,800–30,300].
Add one line to that reservation and one rule to its settlement:

- every ticket reserves gas for one key set;
- in B[n+2], the key set's gas is taken from the reservations of the voided tickets, in equal parts, and every
  other reservation is returned through the post's refund path.

A lone spoiler pays for the whole key set; a hundred spoilers pay a hundredth each; a sender whose ciphertext
is consistent pays nothing, whatever the others did. The amplification of the attack is one: to put 41 kB into
a block this way costs what 41 kB of calldata costs. At the calldata floor price that is 1.65 M gas at
N = 128, 2.8 % of a 60 M block [RAN; both constants MEMORY]. Nothing is bonded beyond the transaction's own
fee, nothing is slashed, no token is involved.

Two costs remain and should be said.

- *The reservation is locked for two slots.* It grows with t: 6.6 M gas at N = 512, more than most
  transactions use, and 26 M at 2,048. Above a few hundred members the key set is the wrong evidence.
- *Capacity.* An attacker willing to pay can demand the evidence in every slot, so every slot must have room
  for it. The good case saves fees and average bytes and nothing at the peak. This is the true content of the
  objection, and no fee mechanism removes it.

What does lower the peak:

- *A proof in place of the key set above about 350 members.* The key set outgrows 114 kB once t ≥ 237 [RAN].
  The proof is the one of row (iii) and needs no zero knowledge. At N = 128 the audit is right that it is
  pointless; at N = 2,048 it is 114 kB against 656 kB.
- *No dispute at all.* If the block always carries the proof of row (iii), there is no separate bad case: one
  proof says of each seen ticket either that its tape rebuilds its ciphertext or that decryption under the
  released keys fails the rebuild. A malformed ciphertext then costs the builder some extra proving for that
  ticket and the chain no extra bytes, and its ticket prepaid it. This costs a proof in every block that
  carries encrypted transactions.
- *One short key, always on chain.* S's dense layer gives one aggregated key of about 1 kB for whatever set
  responded, which is the post's sk_id. It costs about 320 bytes per tolerated absentee in every ciphertext
  and has no proof at a usable modulus [READ `research/silent-tibe/REPORT.md` §5.2]: a 1 kB key for a 20 kB
  ciphertext at N = 128. The wrong trade while the alternative is 41 kB once per slot.

### 3.5 What a succinct lattice argument is for

Two jobs, in order of how near they are.

*The opening proof of row (iii).* Its witness is public when it is made (the transactions, the tapes, the
released keys, the columns), so **it needs no zero knowledge**, which is the obstacle the audit raised against
the registration proof and which does not apply here. In the units of the published benchmark, re-encrypting
one transaction at N = 128 and rank 5 is 25 ring products for the common part and 640 for the wraps, against
30 for one ML-DSA-65 verification, so 64 transactions are about 1,400 signature-equivalents of ring
arithmetic, where the published prover handles 16,384 signatures in about a second into 113.6 kB [READ the
aggregation paper, Table 6, lines 2,470–2,482; the count of ring products is INFERRED and is not a timing].
This is a reason to think a builder can prove inside its slot. It is not evidence: the relation is different
(rounding to two bits, an interpolation, an AEAD), and nobody has written it down. What it would buy is the
sentence the lane wanted: a validator's bytes per slot do not grow with the committee.

*A registration proof over committed pairs.* The built proof takes the member's pairs as public input, so
whoever verifies it downloads them. A proof whose statement is a commitment to the pairs would let the pairs
live in the availability layer from the start. That one needs zero knowledge and an argument over committed
data, and is the piece furthest from existing. Until then validators download each member's pairs once per
epoch to admit it, which is row (i)'s traffic at admission time.

### 3.6 What stands between it and a result

1. **The adaptive secrecy proof of S,** one game, keys released after the challenge. Owed whatever else
   happens, and the first thing that could turn out false: none of the three repairs of the gap has been
   checked against the matrix form of adaptive Hint-MLWE [READ `research/silent-tibe/REPORT.md` §4.4].
2. **The challenge from a codeword** (§2.4), a few lines in `research/srpw`, and the one-release lemma for
   ternary pairs.
3. **The void rule with prepaid evidence,** written against the post's gas accounting and built into the
   mempool prototype as a binding for S, the way `a_sender_that_seals_wrongly_is_shown_by_t_proved_keys` is
   for private delivery. Cheap, and it turns the objection into a test: buy every ticket, spoil each, and
   assert one key set in the block and every honest reservation returned.
4. **Where the directory lives:** choose between rows (i) and (ii), and write the availability rule. This
   decides whether S is deployable with no succinct proof at all. At N = 128 row (i) is about a megabyte per
   slot, the order of what the chain's blobs carry [MEMORY]; I would not call that acceptable or unacceptable
   without the people who own that budget.
5. **The relation of row (iii) as constraints,** with its witness size counted in the benchmark's units. This
   is the cheapest decisive step for the succinct half: it needs no prover, and if rounding and interpolation
   make the witness ten times the ring arithmetic, the proving-time argument is gone.
6. Only then a prover for it, and after that the registration proof over committed pairs.

### 3.7 What it would change, and what it serves

- `research/srpw` becomes the candidate construction for the mempool section of the silent-release paper, or
  for a paper on encrypted mempools with construction A as the conservative tier. Today that section is built
  on construction A with private delivery and mentions neither the ramp wraps nor the built key proof.
- The mempool prototype gains a binding for S, the void rule and the row (ii) check.
- It is the first of these constructions in which a full committee of some hundreds costs the sender a few
  kilobytes, without a sampled sub-committee.

**Judgement: real if one named thing holds, and the thing is not the SNARK.** S with ramp wraps, the built key
proof, the code-indexed challenge, tapes in the block and prepaid key-set evidence is a complete design whose
bad case is bounded per slot and paid for by its author. It stands or falls on S's adaptive secrecy proof, and
its deployability on whether a megabyte of directory per slot is acceptable at 128 members. The succinct layer
is a correct reformulation of where the directory has to be: real if an argument without zero knowledge proves
re-encryption inside a slot, and unsized.

## 4. End to end, against 1,120 bytes per member

[RAN part 4.] What every validator receives per slot (ciphertexts, releases, registration, proofs, the keys of
silent members where needed), divided by members times encrypted transactions. A is construction A with slot
keys, code-indexed or not: the bytes are the same. PD is A with private delivery; its N point-to-point
deliveries per transaction reach one member each and are shown apart. S is rank 5 with ramp wraps and the
built proof amortised over 256 slots.

| N | encrypted transactions per slot | A | PD, gossip | PD, sender to members | S |
|---|---|---|---|---|---|
| 128 | 1 | 2,214 | 6,768 | 2,105 | 10,787 |
| 128 | 4 | 1,395 | 1,741 | 2,105 | 2,711 |
| 128 | 10 | 1,231 | 736 | 2,105 | 1,096 |
| 128 | 16 | 1,190 | 485 | 2,105 | 692 |
| 128 | 64 | 1,139 | 170 | 2,105 | 188 |
| 128 | 256 | 1,126 | 92 | 2,105 | 61 |
| 512 | 64 | 1,138 | 169 | 2,169 | 182 |
| 2,048 | 64 | 1,137 | 169 | 2,233 | 187 |

Per slot at N = 128 and 64 transactions that is 9.33 MB for A, 1.40 MB for private delivery and 1.54 MB for
S; at 256 transactions 36.9, 3.0 and 2.0 MB. S passes A at 8.8 transactions per slot (9.1 at N = 512, 9.4 at
2,048). Below that A is the cheaper scheme, because S pays its directory whether or not anything is
encrypted: with one transaction in the slot S costs five times A.

In the block of slot n + 2, at N = 128 / 512 / 2,048 with 64 transactions: A carries t seed releases with
paths (60.5 / 241 / 962 kB); private delivery one 32-byte key per ticket (2 kB); S the tapes (11 / 44 /
175 kB) and, if any ticket was spoiled, the key set once (41 / 164 / 656 kB more).

The two columns that are not bytes: private delivery needs N messages from the sender to N members inside
half a slot, IND-CCA of ML-KEM, and two signed messages per member per slot; S needs module-LWE with hints, a
key that is not FIPS 203, and a megabyte of registration per slot at 128 members that exists before any
transaction does.

## 5. The two together

They answer different halves of the post's list and are one answer in two tiers [INFERRED].

| | A, code-indexed (§2) | S, ramp wraps, code-indexed challenge (§3) |
|---|---|---|
| Assumption | ML-KEM IND-CPA, hashes | module-LWE with hints, a hash-based key proof |
| Standard | FIPS 203 primitives | not FIPS 203 |
| Ciphertext, N = 128 | 143.6 kB | 2.4 kB |
| Per slot beside ciphertexts | nothing on chain; tables on mirrors | 0.98 MB of directory, 0.33 MB of proofs |
| Twin block | closed by Lemma 1, under collision resistance | closed by Lemma 1 on the challenge, given the one-release lemma |
| Release | one seed per member per slot | one 480 B key per member per block |
| Threshold | exact | ramp: t open, t − 16 learn nothing |
| Malformed ciphertext | fails for every opener alike; no evidence beyond the releases in the block | one key set per slot, prepaid |
| Erasure of the slot | yes | yes: there is no long-term secret |
| Opens a ciphertext that missed the bitfield | yes with slot-level keys; no with nested ticket leaves | yes |
| Proof state | a corollary of a result we have, to be machine-checked in its (key, position) form | sketch with a named gap; key proof done |

Neither gives the post's ideal of one short master key and a ciphertext independent of N. The three-way trade
in the silent-tibe report says why this family will not, and its open problem 4 is the statement to prove if
we want that as a theorem instead of an observation.

## 6. What I read and did not read

Read in full: `research/ef-lateral-carbon/REPORT.md` and `AUDIT.md`; `research/ef-mempool-a/REPORT.md` and
`README.md`; `research/srpw/REPORT.md`; the mempool section of `papers/silent-release/main.tex`, the opening of
its adaptive-secrecy section and its result on corruption after the ciphertext. Read in part:
`research/silent-tibe/REPORT.md` (§0, §2 to §5, §8); `research/ef-beyond/REPORT.md` (§0);
`research/srpw/SOUNDNESS.md` (the four theorem statements and the list of what is not covered) and
`REFEREE.md` (the outcome table); the post (requirements, gas accounting, key and refusal rules, circuit
breaker: about 20 of 52 kB); the aggregation paper (abstract, Table 6, Remark 4.1, future work). Not read: the
Isabelle theories behind the paper's result; the lemmas of `SOUNDNESS.md`; the code of `research/srpw` and
`crates/pqtr-sched` (I rely on the reports for what they do); the lattice commitment papers in the library
that the aggregator compiles with; the zero-knowledge layer the aggregation paper cites as in submission.

Searches: the bibliographic index reached through `research.py` returned one unrelated paper for "encrypted
mempool" and nothing for cover-free or bounded-collusion identity-based encryption, only the 2002
key-insulated paper by title; one web search for post-quantum silent threshold encryption returned ePrint
2026/1547 and 2026/1716 (asymptotic, under decomposed or succinct LWE), which the silent-tibe lane had already
placed, and a 2026 systematisation of encrypted mempools (ePrint 2026/1643) that I did not open. None of this
is a basis for a novelty claim about §2.
