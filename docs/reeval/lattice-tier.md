# The lattice tier, read again from the start

22 December 2026. A second reading, by a reader who wrote none of it, of the three hardest pieces of lattice
work in this repository: the changes that are meant to make the threshold identity-based scheme usable
(`docs/c1/v2/usable.md`), the one-message release and the several-pools-per-session rule
(`docs/horizon/06-keygen-and-one-message.md`), and the small-ciphertext mempool scheme, construction S
(`research/silent-tibe/REPORT.md`, `research/srpw`, `docs/horizon/01-mempool.md` §3). Each was written by
one worker in one sitting. The question put to me was whether the designs are right, whether the proofs are
proofs, whether this is the right approach at all, and what I would do instead.

Tags, where a reader could not otherwise tell: **[read]** I opened the source and read the part named;
**[ran]** a script beside this file computed it (`lattice-tier/`, both run with `python3 -I`, outputs
saved); **[proved]** proved in this file; **[mine]** my reasoning, checked by nobody else. §8 lists what I
read and what I did not. Everything marked [proved] is one reader's paper proof. It deserves the same second
reading that it gives the documents it judges.

## 0. Verdicts

| Claim | Where | Verdict |
|---|---|---|
| Theorem P, secrecy with claims | usable §1.5 | **Gap, repaired here** (§1.2): the game allows a recipient to be corrupted after its key was released; the simulator of the proof has no key to hand over. The repair costs one extra hybrid and no parameter. |
| Proposition P-rob | usable §1.5 | Holds. |
| Release to one claimant, as a protocol | usable §1.4 | **Wrong in three places** (§1.1): the record does not advance when a claimant takes its key quietly (the audit's finding 5, replayed); a claim with unreadable pads burns pools (finding 6, replayed); and, new, one pad can be added to two pools on a board that shows a seat two assignments. Repairs given, and a simpler design (§1.3). |
| Theorem A-small, adaptive with a factor C(n, f) | usable §2.2 | Holds. |
| Theorem A-large, adaptive at every n with changes E1 to E5 | usable §2.3 | Holds as stated, as far as I can check it. **But the erasures it rests on are not needed** (§2, Lemma X, proved): the same bound holds with nothing erased, given the hash-based envelope cipher. The audit's finding 4 (the ratchet is not durable) is then a gap between the code and a proof that can be replaced, not a hole in the scheme. |
| Theorem B items 1 to 4, safety on any board | usable §3.5 | Hold. |
| Theorem B item 5, the secrecy bounds on any board | usable §3.5 | **Wrong** (§3): on a board that shows two seats two assignments of one pool, the adversary learns the pool's syndrome under two identities, solves for p₃, and then chooses the identity that is released knowing its challenge. No master secret is lost. The stated bound is, and by the paper's own barrier theorem no black-box proof can give it. Repair: one more echo, before ω. |
| Lemma 1, only releases count | horizon/06 §B4 | Holds (§4.1), with one hypothesis that must be moved from "in addition" into the statement. I restate and reprove it in the general form of §5. |
| The cap on the challenge's spectral norm | horizon/06 §B2 | Right, and necessary. It is the same quantity that goes wrong in Theorem B item 5. |
| The unwritten hybrids from the scheme to the game | horizon/06 §B5 | Step 3 as sketched (a rejection) is wrong; a version without rejection is given (§4.2). The step that makes the nonce matrix uniform keeps a guess per pool, as in Ringtail, and I could not remove it (§4.3). The variant also gives up safety on any board (§4.4). |
| Several pools per session by a matrix of monomials | horizon/06 §A6.2 | Plausible for a set of honest dealers fixed before the coin. Not for a set chosen after it, which is what Lemma X's erasure-free argument allows; so this rule needs E1's erasure (§4.5). |
| Construction S, secrecy of the other block of an equivocation | silent-tibe §3, §4.4 | **Wrong at the stated strength** (§6.1) [ran]: after one release of a ternary pair, two ninths of the coefficients of the unreleased secret are known exactly, and so are two ninths of the error's, which turns as many samples into exact equations. The unreleased key stands at about 58 bits of core-SVP at rank 5 and 41 at rank 4, against the 126 and 94 the report states. A mask that is a sum of three ternaries restores about 119. |
| Construction S, secrecy with keys released after the ciphertext | silent-tibe §4.4 | **Gap, stated as a lemma** (§6.3). It is a selective-opening question, and none of the three listed repairs closes it at 4 bytes per member. What is provable today is stated (§6.2). |
| "The S proof and the one-message release are the same technique" | exploration notes | Half true (§5.3). There is one lemma, and it serves the one-message release and the ciphertext side of S. The key side of S and the forked-board case of the scheme as built are *outside* it for the same reason: their commitment cannot be reopened. |

What I would stop or change is in §7, and what was sent to the builders while they could use it is in §7.3.

---

## 1. Release to one claimant

### 1.0 The scheme in the five lines the rest needs

The master key is b = β − (a·s + s′) with short (s′, s) shared at degree f. A *pool* is a sharing of fresh
Gaussian masks (p₀, p₁, p₃), the sum of what a committee of 2f + 1 dealers dealt. For an identity with hash
h, the seats publish shares of the syndrome w = p₀ + a·p₁ + h·p₃ (message ω), agree on w by an echo, set
(c₀, c₁) = Decomp_β(t − w), and publish shares of z₁ = p₁ + s·c₀ and z₃ = p₃ (message ζ). The key is
(z₀, z₁, c₀, z₃) with z₀ fixed by the key equation. Each released pool is one noisy hint on s with challenge
c₀, and the secrecy proof rests on c₀ being the high part of a value nobody steers
(`theorem.md`, "What Proposition U does not give") [read, whole file].

For a claim, `usable.md` §1 has the claimant R deal a one-time pad E to the seats, and the seats publish
z₁ᵢ + E(αᵢ). The padded rows are a codeword, so decoding and blame work in public; only R can remove E(0).

### 1.1 Three executions against the protocol of usable.md §1.4

**(a) The key leaves and the record stays** (the audit's finding 5; I replayed it against §1.4.5 and it
holds as the audit states it). R is corrupt and holds one seat. R sends good pad envelopes to 2f honest
seats and an unreadable one to the last. The 2f honest seats and the f corrupt ones certify w and echo, so
the 2f honest seats publish padded rows. Public decoding needs 2f + 1 agreeing rows and the corrupt seats
publish none, so no honest seat can post `Decoded`; R does not post `Accept`. R knows E, subtracts it from
the 2f ≥ f + 1 honest rows and interpolates z₁. After K such attempts the claim lapses and the board still
shows incarnation k as unclaimed. Senders keep encrypting to (gate, k), and R reads them without passing the
gate again.

What this breaks is the purpose of the incarnation counter, which is forward secrecy for the gate: a
claimant that once passed should have to pass again for later deposits. The general rule it violates is
worth stating because it is the rule any redesign has to meet:

> *The record must move no later than the first moment at which any party could hold the key.*

Completion is the wrong moment because the adversary controls whether completion is visible. Approval is
the right one: it is on the board before any seat acts.

**(b) Pools burned by a claim nobody can serve** (finding 6; holds). `PadRefused` carries no proof and the
state function of §3.3 does not read it. A claim whose envelopes are garbage, from anyone who passes a gate
of their own making, is approved, is assigned a pool and a budget unit K times, and releases nothing.

**(c) One pad on two pools** [mine; not in the audit]. Guard G3 records pool ↦ digest and assignment number
↦ digest. It does not record (request, attempt) ↦ digest, and §1.4.5 does not say that a seat destroys its
pad share when it uses it. Theorem B is stated for boards that show a seat inconsistent views over time.
Such a board can show a seat attempt a of a claim on pool σ with number u, and later the same attempt on
pool σ′ with number u′. Nothing in G1 to G5 objects (G5 lists a second record for a closed session, a second
assignment of a locked *pool*, a reused u). Two echo quorums share an honest seat, and that seat publishes
z₁ᵢ + E(αᵢ) and z₁ᵢ′ + E(αᵢ). The difference at f + 1 points gives (p₁ − p₁′) + s·(c₀ − c₀′), a hint on s
that the proof of Theorem P cannot produce for an honest claim (it sampled those masks itself and holds no
hint with challenge c₀ − c₀′). `usable.md` §1.4.1 names this very quantity as the reason a pad is never used
twice, and then leaves the rule unenforced on the boards Theorem B is about.

**Repairs, if the pad design is kept.**
1. The incarnation of a gate is the number of claims of it that the board has *approved*. An approved claim
   takes identity (gate, k) and the counter moves at once. An older incarnation stays claimable by whoever
   passes the gate, without moving the counter, so a claim that failed is repeated and nothing is stranded.
2. A claim reaches the queue only after n − f seats have posted `PadOk(claim)`. An honest claimant gets
   them from the honest seats alone. A claim with unreadable pads is never assigned anything, and
   `PadRefused` is deleted. (This does not prevent (a); rule 1 makes (a) harmless.)
3. The echo record gains the key (request, attempt), and a seat erases its pad share for an attempt in the
   same durable step in which it records the echo.
4. Retries are the claimant's to ask and to pay for. A corrupt claimant can always make an attempt look
   failed, so K attempts per claim is K pools for one fee unless each attempt is charged.

### 1.2 Theorem P: the gap, and its repair

The game G-ID-CPA-C has an oracle `CorruptRecipient(claim)` that hands over an honest claim's pads, and
restricts it only for claims of the challenge identity. The proof (usable §1.6) simulates the attempts of
*every* honest claim without a hint: "the simulator samples their masks itself … no preimage is sampled and
no hint is produced for them", and Hyb5 "has at most Q hints, one per released attempt of a height or a
corrupt claim". Take an honest claim of an identity other than the challenge, let one attempt be released,
then corrupt the recipient. The adversary subtracts E(0) from the public Y₁(0), which the simulator drew
uniformly, completes z₀ from the key equation and runs `KeyValid`. In the real game it passes. In Hyb5 it
fails with overwhelming probability, because producing a short key there needs p₁ + s·c₀ for an s the
reduction does not hold and a c₀ that its own masks fixed. So the hop to Hyb5 is not justified for this
adversary.

*Repair* [proved, as a change to the hybrid order; the lemmas used are those of `theorem.md`].
- In Hyb4 change **every** attempt, honest claims included, to the trapdoor order (uniform u, w = t − u,
  (x, p₃) by SamplePre, hint masks y). All identity blocks are trapdoored at that point, the challenge one
  included, which is what `theorem.md` already uses ("Hyb4 for an arbitrary law of the challenge identity
  block"). The count of hints stays at most Q because the budget counts assignments, not kinds of request.
- In Hyb5 every released attempt therefore has a hint, and `CorruptRecipient` is answered by
  E(0) := Y₁(0) − z̃₁ with z̃₁ from the hint: the key is valid.
- After the guess of the challenge identity (Hyb6) and before its block loses its trapdoor (Hyb7), insert
  Hyb6′: for attempts of honest claims of the guessed identity, publish p₃ ← D_{σ′_{p′}} and a uniform w,
  independent of each other, and a uniform Y₁(0). The view of such an attempt in Hyb6 is
  (w, p₃) with (x, p₃) ← SamplePre(h, T, w − known − ψ), ψ = y₀ + a·(y₁ + x₁), and x, ψ and the pad never
  shown (the restriction forbids corrupting this recipient). By Lemma G the triple (target, x, p₃) is within
  ε_smp of (x + h·p₃, x, p₃) for fresh Gaussians, so the view is (x + ψ + h·p₃ + known, p₃), and
  x + ψ = p₀ + a·p₁ for fresh p₀, p₁ of width σ′_p. That is one RLWE sample with a public a and an error of
  width 2^36, uniform given p₃ under RLWE at that width (or statistically, if σ′_p exceeds the smoothing
  width of the kernel lattice of [1 | a]).
- Cost: inside the bracket that Q_id multiplies, Q*·(ε_smp + Adv^RLWE at width σ′_p), Q* the number of
  attempts of the challenge identity. No width changes.

Proposition P-rob I checked and it holds: it uses only that honest rows lie on one polynomial and the
decoder lemmas. Proposition P-dec I read and did not re-derive (its term (ii) depends on a density bound I
did not check).

### 1.3 Is a pad dealt by the claimant the right design? No, for any committee beyond a handful

`usable.md` §1.3 rejects "encrypt each row to R" because blame then costs R its key: to show a row is off
the polynomial R must publish the polynomial. That is true and it does not matter in the use this was built
for, where the payload is a spend key and R sweeps the note the moment it has the key
(`usable.md` §0.1). After the sweep the identity key protects nothing. So:

**Mode E (recommended at every n)** [mine]. The claim carries one fresh ML-KEM key ek_R, bound into the
value rb that the gate's witness states. A seat seals ζᵢ to ek_R, signs the ciphertext with the request it
answers, and sends it to R. R decodes with up to
f errors and erasures, uses the key, and, if some row was wrong and it wants the seat blamed, publishes the
decapsulation key of that one claim: everyone opens the signed ciphertexts and checks them against the
polynomial exactly as for a public release. Against the pad design:

| | pad dealt by R (usable §1.4) | mode E |
|---|---|---|
| R sends, per attempt | 6 kB (n = 4) to 63.6 MiB (n = 2000) | 1.2 kB once per claim |
| a claim that no seat can serve | possible; needs `PadOk` | impossible: R sends the seats nothing to check |
| one pad on two pools | needs the guard of §1.1 (c) | no pad |
| blame for a wrong row | at once, key stays private | when R chooses, after it has used the key |
| R takes the key quietly | possible in both; made harmless by rule 1 of §1.1 | the same |

The secrecy argument is that of Theorem P with HybP1 applied to the seats' ciphertexts to R (IND-CCA of
ML-KEM under a key used for one claim) and the repair of §1.2 for `CorruptRecipient`. Rules 1 and 4 of §1.1
are needed in both designs.

There is a stronger alternative for this use, which is not to use this scheme for it: §7.1.

---

## 2. Adaptive corruption: the theorem stands, and it does not need the erasures

### 2.1 What usable.md proves

Theorem A-small is the guessing argument and is correct, with the factor C(n, f) on every term.

Theorem A-large designates, per pool, the least-numbered qualified dealer that is not corrupted before the
end of its dealing window, puts the pool's hint mask in that dealer's fresh part, and has every dealer erase
its dealing randomness after round 1 (E1) and its envelope keys after round 3 (E2), so that a later
corruption of the designated dealer has nothing to reveal. I followed the proof (Lemmas LS, E, D′, L′, S′
and the table of what a corruption is handed) and found no step that fails. Two remarks on its statement.
The model is "secure erasure", and the audit's finding 4 is that the built ratchet does not erase durably
(the epoch root stays in the key file and the ratchet restarts at index 0). And the document says the proof
"breaks at the Hint-RLWE step" without the erasure because "re-designating another honest qualified dealer
D′ does not help: revealing D_σ's part then needs y − (D′'s part), which needs y".

That last sentence considers keeping D′'s value in place and computing D_σ's as a remainder. There is a
third move, and it works: **give the corrupted dealer the value that had been prepared for D′, and let D′
become the dealer whose value is unknown.** The sum does not change, and nothing the adversary has seen
tells the two apart, because this scheme never publishes anything that binds an individual dealer to its
contribution: a dealing's header is statistically independent of its fresh part (`theorem.md` Lemma L), and
vk, ω and ζ are functions of sums. Schemes whose dealers publish their own a·sⱼ + s′ⱼ do not have this
freedom, which is why adaptive security is usually hard; this one has it by construction.

### 2.2 Lemma X (lazy designation) [proved]

**Setting.** Work in the game after Hyb1 (a) to (d) of `theorem.md` §4, in the random-oracle model, with the
hash-based envelope cipher (E3) and salted Merkle leaves. Call a dealing *honestly dealt* if its header was
produced by the honest algorithm. By Lemma L, for every honestly dealt dealing j the secret is
x_j = κ_j + φ_j, where κ_j (the "known part") is a function of the header and of coins independent of φ_j,
and the *fresh parts* φ_j are independent draws from one law Φ that depends only on the kind of session
(for a pool, D_{σ′_p}² × D_{σ′_{p′}}; for the key generation, D_{σ′_s}²). Fix a session with qualified set
Qual, a function of its transcript. Everything the honest seats ever publish about the session's dealings
(vk, ω, ζ, padded rows, keys) is a function of S = Σ_{j ∈ Qual, honestly dealt} φ_j, of the κ_j, of the
corrupt dealers' polynomials, and of independent uniform values (the Shamir simulation,
`pool_view_from_aggregates`).

A corruption of seat j at any time hands over **everything it ever held**: for each dealing it made, the
secret x_j, the blinding vector, every polynomial coefficient, the masks μ, the salts and the envelope
keys; and as a receiver, its share of every dealing. Nothing is assumed erased.

**Statement.** Let m be the number of honestly dealt qualified dealings of the session, and suppose at most
m − r of their dealers are ever corrupted, r ≥ 1. Let a simulator hold m − r known samples v₁, v₂, … from Φ
and access to U, the sum of r further samples that it does not know, only through the public functions
above evaluated at S := U + Σ v_k. Let it answer the k-th corruption of an honestly dealt qualified dealer
j by: fresh part v_k; secret κ_j + v_k; blinding vector v₀,ⱼ − R_j·(κ_j + v_k); polynomial coefficients
uniform among those consistent with these constants, with the shares already handed to corrupted receivers,
with the published combinations g and u of the header (g fixes the masks μ); leaves and envelopes opened by
programming the oracles. Let it answer a corrupted receiver by sampling its aggregate shares uniformly
among those consistent with the public polynomials (Lemma LS of `usable.md`) and splitting them uniformly
among the dealers not yet corrupted. Then the adversary's view has exactly the law it has in the real game,
up to the oracle-programming terms already counted in ε_L and in Lemma E of `usable.md`.

**Proof.** *The fresh parts.* Let the adversary's view after t corruptions of honestly dealt qualified
dealers be V_t. It is a function of S, of the revealed pairs (j₁, φ_{j₁}), …, (j_t, φ_{j_t}), and of
randomness independent of the fresh parts; this is where "only the sum is public" is used. In the real
game, conditioned on V_t, the fresh parts not yet revealed are distributed as m − t independent draws of Φ
conditioned on their sum being S − Σ φ_{j_i}. That law is invariant under permuting the m − t coordinates.
The next index j_{t+1} is a function of V_t. So the conditional law of φ_{j_{t+1}} given V_t is the law of
*a* coordinate of an exchangeable vector with a given sum, the same whichever index is chosen. In the
simulation the unrevealed values are v_{t+1}, …, v_{m−r} and the r summands of U, again m − t independent
draws of Φ, and V_t depends on them only through their sum; so v_{t+1} given V_t has that same law. By
induction on t the joint law of (S, the revealed pairs) is the same in both games, for every adaptive
strategy. The simulator runs out of known samples only after m − r such corruptions.

*The rest of a revealed dealing.* In the real game, given the header, the secret x_j and the shares at the
points already corrupted, the remaining coefficients of the dealer's polynomials are uniform on the affine
set cut out by the published g and u: they were drawn uniformly, and the header and those shares are affine
functions of them (the direct computation is in the note below). The blinding vector is determined by v₀,
R and x. The simulator samples from that affine set. The set is not empty and has the right dimension
because at most f − 1 other seats are corrupt when j is: a polynomial of degree f with its constant and at
most f − 1 values prescribed is still free.

*No aggregate pins an individual.* The honest seats' public values at every point αᵢ (ωᵢ, ζᵢ, vkᵢ) are sums
over all qualified dealers. Since r ≥ 1 honestly dealt dealers remain whose polynomials the simulator has
never fixed, any polynomial for the revealed dealer is consistent with every public value: the unrevealed
ones absorb the difference. The same holds for a corrupted receiver's individual shares, which are uniform
given their sum.

*Hash and cipher openings.* A leaf of the revealed dealing for a seat not yet corrupted was published as a
uniform string; its preimage contains a 256-bit salt, so the oracle can be programmed at it unless it was
queried, n·Q_O·2⁻²⁵⁶ per dealing as in ε_L. The envelope bodies are opened by programming the DEM's
expansion as in Lemma E. ∎

*Note (the header and f shares say nothing more about x than (R, v₀)).* Write the dealt polynomial as
x(X) = x + Σ_{l=1..f} a_l X^l with uniform a_l, and likewise y(X) with coefficients b_l. For a fixed x the
map (a_l)_l ↦ (x(αᵢ) − x)_{i ∈ C} is a bijection for |C| = f, since its matrix is a Vandermonde matrix
times diag(αᵢ). So f shares are uniform and independent of x, and they determine a_l, b_l given (x, y);
then the published u_l = D·(R·a_l + b_l) equal Σᵢ M_{l,i}·(D·(R·xᵢ + yᵢ) − D·v₀) with M the inverse matrix:
a function of the shares and of v₀ = R·x + y alone. The combinations g are uniform because μ is.

**Check by computation** [ran `lattice-tier/lazy-designation-toy.py`]. m ∈ {2, 3, 4} dealers with a lopsided
four-point law, a public function of the sum, up to m − 1 adaptive corruptions with a further observation
after each: for 40 random adaptive strategies the real and simulated views have identical laws in exact
rational arithmetic. A control that answers corruptions with a value that is not exchangeable is detected.

### 2.3 Theorem A-large′ (adaptive, every n, nothing erased) [proved, from Lemma X]

For the protocol with E3, E4 and E5, in the random-oracle model, with **no erasure of dealing randomness
and no ratchet** (a dealer may derive its randomness from a long-term seed, as the code did before E1),
every adversary with at most f adaptive corruptions has advantage at most the bound of Theorem A-large.

*Proof.* Follow `usable.md` §2.4 with two replacements. For a pool, replace "D_σ, the least-numbered
qualified dealer honest for σ" by the unknown summand of Lemma X with r = 1: a pool has at least f + 1
qualified dealings; those not honestly dealt and those whose dealers are corrupted later number at most f
together, so m − 1 known samples suffice. The unknown summand is what Hyb4 writes as (y₀ + x, y₁ + x₁, p₃)
with hint masks y; its joint law with w is within 2ε_conv + ε_smp of a draw of Φ and the real syndrome,
which is the cost Hyb4 already pays, and which is all that exchangeability with the known samples needs.
For the key generation, take r = m_h: at least n − f dealings qualify, so the honestly dealt qualified
ones that are never corrupted number at least n − 2f ≥ m_h; the sum U of m_h fresh parts is the Hint-RLWE
secret of width √m_h·σ′_s exactly as in Hyb1 (e), and condition (C4) is unchanged. The order of the key
generation (`theorem.md` §5) is untouched: nothing depends on U before the transcript closes. Receivers are
answered as in `usable.md` Lemma LS. The reductions of Hyb5 and Hyb8 never need a hint mask or s, because
no answer to a corruption contains U. ∎

**What follows.**
- The theorem no longer rests on secure erasure. That removes the assumption most likely to be false in
  operation (backups, restarts, copied disks) and with it the dependence on the audit's finding 4.
- E3 is still needed: the proof opens envelopes it wrote before it knew their contents. E4 and E5 are a
  better complaint than the old one (they publish the key of one envelope where the old `Open` published a
  pairwise key) and I would keep them. E1 and E2 as built do no harm and are defence in depth; they are no
  longer what the paper's theorem should assume. One exception: §4.5.
- What remains safety-critical in a seat's storage is what Proposition U and the budget rest on: the echo
  record, the lock, the pool's consumption. Those must be durable before anything leaves. The envelope
  ratchet is not in that class.
- This is the property Bendlin, Krehbiel and Peikert have for their shared trapdoor (statistical security
  under adaptive corruption at the optimal threshold, per the related-work notes; I did not re-read their
  proof), and the paper can now say that the scheme shares it, with the reason.

---

## 3. The board on a public chain: what fails, and the echo that repairs it

Items 1 to 4 of Theorem B are quorum-intersection facts and hold. Item 5 says the secrecy theorems hold
"with the same bounds" on a board that shows seats inconsistent views. Its proof observes that honest seats
in different views may send ω for one pool under two identities, and argues that the simulator can compute
the second syndrome. It can. What the argument misses is the order of events.

**Execution** [mine]. Let f ≥ 2. The board shows seat A that pool σ is assigned to identity id₁ and seat B
that it is assigned to id₂. Each checks its own state function and its own lock (G2 is per seat) and sends
ω. A syndrome is shared at degree f and the adversary holds f points, so one honest ω per identity gives
it w₁ = w₀₁ + h₁·p₃ and w₂ = w₀₁ + h₂·p₃, hence

  p₃ = (w₁ − w₂)/(h₁ − h₂),  w₀₁ = p₀ + a·p₁,

h₁ − h₂ being a unit except with probability d/q. It can now compute, for any identity y, the challenge
c₀(y) = Decomp₀(t − w₀₁ − h_y·p₃) that a release under y would have. It searches the identities it can get
approved (gates of its own making, or public requests) for a c₀ it likes, shows the remaining 2f − 1 ≥ f + 1
honest seats that assignment, and they echo and release. G3 holds throughout: one echo per pool, per
number. One pool, one release, and a challenge chosen among as many candidates as the adversary cared to
hash, with full knowledge of each. (With f = 1 the same board gives it one look at c₀ and the choice to
keep it or draw again blind.)

**What it costs.** Not the master secret: there is still one release per pool. It costs the theorem.
Lemma B bounds the spectral norm of the sum of *unselected* challenges, and the Hint-RLWE game hands out
its challenges before the adversary moves. Among J candidates the largest value of |c₀(ζ)|² at a root of
the adversary's choice is about ln J times the mean, so the hint bound B_hint that sets the mask width is
exceeded by that factor (28 at J = 2⁴⁰), and σ₀ falls below the smoothing width that the reduction needs. I
know no attack that turns this into a key; the masks are wide and the excess is a small multiple. But it
is not "the same bounds".

**No black-box proof can restore them.** After the two ω, the pool's (w₀₁, p₃) are fixed and public, and
every valid key for an identity y satisfies z₀ + a·z₁ + (b − β)·c₀ = w₀₁ + c₁ with a public right side.
That is relation (⋆) of `theorem.md` §8 with x_id replaced by the fixed p₃. Its Theorem 2′ then applies
word for word: a simulator that keeps (a, b) uniform and can answer the release for an identity drawn from
L candidates, from one saved state, yields a short kernel vector of [1 | a | b − β]. So the gap is of the
kind the paper already proves cannot be closed by a reduction of this shape.

**Repair: lock before ω** [mine]. Add a signed message `Lock(σ, u, request, attempt, digest of the record)`.
A seat signs at most one per pool, one per assignment number and one per (request, attempt), recorded
durably before it leaves, and sends ω for a pool only after n − f Locks of one tuple. Two tuples for one
pool would need two quorums, which share an honest seat. So on every board all honest ω of a pool are for
one identity, the adversary sees one syndrome per pool before the release, and the order of Hyb4 is
restored. The existing echo of w stays (it protects against dealings that are not on one polynomial, which
is a different failure). Cost: one signed digest per seat per release and one message delay, on the public
board only; where the log is the committee's own consensus, agreement gives the same thing for nothing.
With the Lock, item 5 of Theorem B holds by the argument of `usable.md`, and (c) of §1.1 is covered by the
third key of the Lock.

The sentence of `usable.md` §3.4 that a seat reading a third party's RPC "trusts that RPC with its liveness
(with the guards below, not with secrecy)" is true of the master secret and false of the theorem's bound
until the Lock exists: two seats that read one dishonest RPC are the board of the execution above.

---

## 4. The one-message release (horizon/06, part B)

### 4.1 Lemma 1 holds; one hypothesis has to move

I checked §B4 line by line against section 3 of the adaptive Hint-MLWE paper (eprint 2026/1585:
Definition 8, Lemmas 6 and 7, Theorem 1 and its proof) [read, in full for that section] and against
Ringtail's proof overview and Appendix A (eprint 2024/1113: §3.2, §3.3, the statements of Lemmas A.1 to
A.6 and the guess in sub-hybrids s,5 and s,16) [read].

- *Step 1 (i), one candidate.* With Σ_f = σ₁²·I − σ_y²·M Mᵀ, the sum M·y + f has probability proportional to
  ρ_{σ₁}(x)·ρ_{√Σ₃}(Zⁿ − μ(x)) with Σ₃ = (σ_y⁻²·I + MᵀΣ_f⁻¹M)⁻¹ = σ_y²·I − (σ_y⁴/σ₁²)·MᵀM (Woodbury), so
  Σ₃ ⪰ σ_y²·(1 − σ_y²·s₁(M)²/σ₁²)·I and the note's condition σ₁² ≥ τ d V σ_y²/(1 − δ_y) is exactly
  √Σ₃ ≥ η_ε. Correct, with distance ε/(1 − ε) by the computation of `theorem.md` Lemma C; the 4ε quoted from
  the paper is safe.
- *Step 1 (ii), one base mask per pool.* The transcript formula is right and the adaptive choice of which
  candidate to open changes nothing, because the factors for unopened candidates are within 1 ± 2ε′ of a
  constant whatever the base mask is.
- *Step 2.* The reduction holds a valid response for every candidate from one identity hint per pool. Correct.

*The hypothesis to move.* The statistical route needs the covariance of f to dominate the squared
smoothing width of the kernel lattice of [1 | a]. At the least σ₁ the lemma allows, what is left for f is
only σ₁² − τ d V σ_y² = τ d V η²/(1 − δ_y), about 2^37.7, while that squared smoothing width is about 2^65.8
by the note's own count (2^83 by the published bound it cites). So the lemma's two conditions are not one
condition with a remark; the statement must read

  σ₁² ≥ τ d V σ_y²/(1 − δ_y) + η_{ε′}(Λ⊥(a))².

With the note's count this raises σ₁² by a factor 1 + 2⁻¹⁰. With the published bound it cannot be met at
these widths at all, so the "direct count" of §B4's remark is not optional for the statistical route: it is
the lemma that route stands on, and it is not written.

### 4.2 Hybrid step 3 without rejection

§B5 step 3 proposes to draw the challenge first, sample (x, x_id) as a preimage that makes Decomp return
it, and reject "at the edges of the Decomp box". That cannot be right as it stands: in the real protocol
the low part c₁ of t − K − h_id·x_id is whatever the hash gave, spread over the whole box, while a preimage
sampler's first component is a Gaussian of width about 2^32, and truncating a Gaussian to the box does not
make it flat. The step works without rejection, the way Hyb4 of `theorem.md` works [mine]:

1. draw the whole target u uniformly, set (c₀, c₁) = Decomp(u), and redraw only while c₀ fails the cap, as
   the real counter does;
2. form the candidate's response ẑ and commitment K from the pool's hint as in Lemma 1;
3. sample (e, x_id) ← SamplePre_{[1 | h_id]}(t − u − K);
4. move e into the wide mask: K′ = K + e and ẑ₀′ = ẑ₀ + e, so that t − K′ − h_id·x_id = u exactly;
5. only now sample the nonce coefficients as the preimage, under the matrix's trapdoor, of K′ − w₀.

By Lemma G the pair (e, x_id) is within ε_smp of independent Gaussians, so x_id has its hashed law, and e is
absorbed into the mask by one convolution, which is the role x plays in Hyb4. The covariance that Lemma 1
leaves for f has to cover e's width as well; that is another additive term of about 2^64 next to the one of
§4.1.

### 4.3 The guess that stays

Lemma 1 removes the hint *count* per hash query. It does not remove the *guess* in the step that makes
the nonce matrix W₁ = [1 | a]·P uniform. That step treats the narrow pairs P as a secret and the release
p + P·u as a hint with noise p. The noise is committed in w₀ = [1 | a]·p when the pool is dealt, before the
opened u exists. A reduction without a trapdoor for [1 | a] cannot fit a hint's noise to a commitment made
earlier, an adaptive-hint oracle draws its noise when asked, and holding responses for two candidates u is
holding P. I tried the rerandomization of Lemma 1 here and it fails for exactly that reason: in Lemma 1 the
commitment is produced *with* the challenge, here it precedes it. So the bound of the finished theorem will
carry a factor Q·J on these RLWE terms, J the number of hash queries that name one pool, as Ringtail's
carries Q·Q_u [read, its theorem and sub-hybrids s,4 to s,16]. Ringtail sets parameters "ignoring the
polynomial loss factors"; a theorem here should print the factor in its statement and say that the concrete
security claim is made for the underlying problems.

### 4.4 What one message gives up

In the scheme as built, the echo comes after the identity is known, and Proposition U gives one release per
pool on any board. With one message there is no round left for it. One release per pool then rests on the
log alone: a board that shows two seats two identities for one pool gets two openings, each p + P·u + c·v
at f + 1 points, and d̄ + 2 of them give s (the note's own fork statement). So Theorem B does not carry
over at all, and here the loss is the master secret. Either the variant is stated for a log whose safety is
assumed for secrecy (the committee's own consensus), or a Lock as in §3 is taken at assignment time, which
keeps the path after the decision at one message whenever the assignment precedes the decision.

### 4.5 Several pools per session (part A6.2)

The rule o_r = Σ_j X^{e_rj}·x_j with exponents from a coin drawn after the qualified set is final gives each
output its own fresh mask if the least eigenvalue of M_H·M_H* is at least 1 at every embedding, M_H the
columns of the dealers whose fresh parts stay unknown. For a set H fixed before the coin this is a
random-matrix tail, not yet derived at the sizes that matter, as the note says. Under adaptive corruption
the set is chosen *after* the coin, by an adversary that has seen the matrix, and Lemma X hands it every
corrupted dealer's fresh part. The condition then has to hold for every admissible subset, and the union
over C(q, f) subsets (2⁶² at 65 qualified dealers and f = 33) is far out of reach of a tail that falls like
x^{h−k+1} with h − k = 24. With E1's erasure the set is fixed at the close, before the coin, and the
question is the static one again. So if this rule is adopted, E1 becomes load-bearing for it, and a pool
made this way does not inherit Theorem A-large′.

---

## 5. One lemma for both: commit, select, respond

The exploration read the one-message release and the secrecy of S as one technique, "both facing a party
who searches for a favourable challenge". The part of that which is true can be written once.

### 5.1 The game

Fix R of degree d, a module-LWE shape [I_k | A], a secret v ∈ R^{k+ℓ} with Gaussian coordinates of width
σ_s, and b = [I_k | A]·v (real) or b uniform (random). The adversary gets (A, b) and two oracles over
groups π = 1, …, Q.

- Cand(π, C, F): C is a matrix over R with rows in R^{k+ℓ} whose integer matrix M(C) satisfies
  s₁(M(C))² ≤ B; F is any efficiently computable function, possibly randomized, possibly depending on
  (A, b). The challenger draws a mask m with Gaussian coordinates of width σ₁, stores the response
  ẑ = m + C·v, and returns F(ẑ).
- Open(π, j): at most once per group; returns the stored ẑ of candidate j of group π.

C and F may depend on everything seen so far. Call F *base-hiding at ε′* for a covariance Σ if for f of
that covariance the laws of F(x + f) and F(x′ + f) are within ε′ for all x, x′ (the constant function is,
at ε′ = 0; so is x ↦ [1 | a]·x when √Σ exceeds the smoothing width of the kernel lattice, at 2ε′).

**Lemma CSR** [proved]. Let σ_y ≥ η_ε(Z^{(k+ℓ)d}), δ_y = (η_ε/σ_y)², and suppose every F asked in a group
with more than one candidate is base-hiding at ε′ for a covariance Σ_h, and

  σ₁² ≥ B·σ_y²/(1 − δ_y) + ‖Σ_h‖  (the last term only if some group has two candidates).

Let 1/σ₀² = 2·(1/σ_s² + Q/σ_y²) with σ₀ ≥ √2·η_ε. Then for an adversary creating Q_c candidates, Q_c′ of
them in groups with more than one,

  Adv ≤ Adv^{MLWE}_{σ₀} + 2(k + ℓ)·ε + 2·(4·Q_c·ε + Q_c′·ε′).

*Proof.* It is the proof of horizon/06 §B4 with a matrix for the challenge and an arbitrary F for the
commitment. Game G′: per group one base mask y_π with coordinates of width σ_y; candidate masks
m = C·y_π + f + f_h with f of covariance σ₁²·I − σ_y²·M(C)M(C)ᵀ − Σ_h and f_h of covariance Σ_h. (1) Each
mask alone is within 4ε of the spherical law of width σ₁ (the computation of §4.1, which nowhere uses that
M is square or normal), so a game with an independent base per candidate is within 4·Q_c·ε of the real
one. (2) Within a group, at most one candidate is opened; for each other candidate the adversary holds
F(C·(v + y_π) + f + f_h), which by base-hiding is within ε′ of a law that does not depend on y_π. Writing
the probability of a transcript as a sum over y_π, every unopened factor is a constant up to 1 ± ε′, and
the opened candidate's mask has its single-candidate law; the choice of which to open is a function of the
transcript. So sharing the base costs Q_c′·ε′. Groups with one candidate need no such step: there the base
is the candidate's own. (3) G′ is simulated from Q identity hints z_π = v + y_π: ẑ = C·z_π + f + f_h, and
F(ẑ) is computed from ẑ. Identity-hint MLWE with Q hints is as hard as MLWE at σ₀ with loss 2(k + ℓ)ε
(2026/1585 Lemma 4, from Kim, Lee, Seo and Song). The factor 2 is for the two games. ∎

What makes it work is one sentence: *the reduction holds a response for every candidate, so anything the
protocol publishes about an unopened candidate can be computed from a response it will never have to
reveal.* The cap B is per candidate and worst-case because the adversary chooses among candidates it can
see. Where an average-case bound is used instead (Lemma B of `theorem.md`), the proof is only valid while
nobody chooses.

### 5.2 Its two uses

**The one-message release.** v = (s′, s), C = c·I₂ for the capped challenge, B = τ d V,
F(ẑ) = [1 | a]·ẑ − c·b′, which is base-hiding by regularity. This is Lemma 1 with the hypothesis of §4.1 in
its statement. The preimage error e of §4.2 is one more summand of f_h.

**The ciphertext side of S.** v = (e₁, r), the sender's error and randomness; b is the header
c₁ = Ā·r + e₁, together with the wraps of any members whose keys an earlier hybrid has made uniform (more
rows of the same sample, with wider errors). One group per member whose key can be opened, one candidate
each: C_i = (−z_i, z_i′), the member's key for the challenge identity and its error, with
s₁(M(C_i))² ≤ 2K·L² for L the bound on the l₁ norm of a key's ring element; the mask is the flooding noise;
F_i(ẑ) = ẑ + ⟨z_i, c₁⟩ + the encoded share, rounded, which is the wrap v_i; Open is the release of z_i. No
base-hiding is needed. The lemma says that b may be replaced by uniform values in the presence of the
wraps and of any released keys, at flooding width σ₁² ≥ 2K·L²·σ_y²/(1 − δ_y) and
1/σ₀² = 2(1/σ_r² + N/σ_y²): the scaling of mmCipher's Theorem 5.2 as the S report quotes it (I did not
compare constants with that paper). It also shows the hint coefficients are **not** adaptive here, contrary
to the report's §4.4 step 2: a member's key for the challenge identity is fixed when the ciphertext is
made, the reduction for this step knows every member's key (honest ones because it made them, corrupt ones
by extraction from the registration proof), and the adversary's only choice is which to open.

### 5.3 What is outside it, and why the reading was half true

- *The key side of S.* A member's pair (a, b) commits to mask and secret at registration, before any
  challenge. Two valid responses for two challenges give the secret, so no reduction holds responses for
  two candidates; the commitment cannot be reopened. But S does not need that: the reduction knows every
  honest pair except the one in which it has embedded its instance, and for that one it guesses the
  challenge of the single release, a factor 512 once, not per slot (§6.2). A proposer's search buys
  nothing on this side by way of leakage, because a monomial has absolute value 1 at every root: the cap
  holds with τ = 1 for every challenge. Its search matters elsewhere, for agreements between two blocks'
  challenges, which the code-indexed challenge already bounds.
- *The scheme as built on a forked board* (§3). One syndrome, fixed before the identity: the same
  obstruction, and there the paper's barrier theorem says so.

So: the two proofs share a lemma exactly where the commitment is made with or after the challenge. Where
the commitment comes first, both fall back on something else: a guess for S's key side, a protocol
change (the Lock, or the nonce matrix) for the threshold scheme.

---

## 6. Construction S

### 6.1 The second column gives the other block about 58 bits, not 126 [ran]

The pair exists for one purpose: after an equivocation (or a reorganisation), releases for one block of a
slot must not open ciphertexts addressed to the other. The reports argue that after releasing
z = x + c·y the direction a + c*·b is still a fresh module-LWE instance, exactly for Gaussians, and for the
ternary keys of the specification by a count of 0.97 bits of entropy per coefficient, modelled in the
estimator as a binary secret (126 bits of core-SVP at rank 5, 94 at rank 4).

The count is right and the model is not. With x, y uniform ternary and c a signed monomial, a coefficient
of z is ±2 with probability 2/9, and then both of the coefficients it adds are known exactly. The released
key also makes z′ = u − Āᵀz public, and z′ = x′ + c·y′, so the same holds for the errors. For the sample
b = Āᵀy + y′ the adversary therefore knows two ninths of the coordinates of the secret, and for two ninths
of the samples it knows the error, which makes them exact linear equations. What is left at rank 5 is 996
unknown coordinates, 284 exact equations and 996 noisy samples whose errors are confined to two or three
known values.

`lattice-tier/s-keyside.py` costs the primal attack with the usual geometric-series model and the 0.292·β
rule. On the instances the report ran through the lattice estimator it reads 136.7, 101.3 and 131.7 where
the report has 133.3, 99.9 and 125.6, so it is a few bits generous to the defender. With the side
information:

| | no release | the report's stand-in | after one release |
|---|---|---|---|
| rank 5 | 136.7 | 131.7 | **58.4** (β = 200) |
| rank 4 | 101.3 | — | **41.2** (β = 141) |

Recovering y recovers x and every key of that pair. An adversary that wants the sibling block's
ciphertexts needs this for enough members to reach the threshold, each an independent instance of the same
size. A block size of 200 is not a security level. The main path is untouched: a pair is used once, and
if only one block of a slot ever exists there is nothing left to protect. What fails is the one property
the second column is paid for (0.4 to 0.8 MB of registration per slot).

*The strongest variant, before anyone concludes the pair is dead.* The leak comes from a mask no wider
than the secret. Keep y, y′ ternary (so the b column's proof is unchanged) and draw the mask x, x′ as a sum
of k ternaries:

| mask | coefficients known exactly | key coefficients | core-SVP after one release, rank 5 |
|---|---|---|---|
| ternary (as specified) | 22.2 % | ≤ 2 | 58 |
| sum of 2 | 7.4 % | ≤ 3 | 103 |
| sum of 3 | 2.5 % | ≤ 4 | 119 |
| sum of 6 | 0.1 % | ≤ 7 | 122 |

[ran; the modulus is raised by the bit or two that the larger key norm costs the flooding, and the soft
information on the remaining coefficients is costed as a narrower error.] At k = 3 the registration proof
has to show that the a column opens to a sum of three ternaries, which is three witness columns under the
cubic test it already has, and the key check becomes |z| ≤ 4; the noise budget and modulus have to be
redone with L doubled. Gaussian pairs of standard deviation about 1.2 do the same more cleanly in the
analysis (the conditional law is a Gaussian of 0.85 with no coefficient known) and less cleanly in the
proof, which would need a range test. Either way the statement "one-time pair" becomes a lemma with a
number behind it, which is what kill check 5 of the S report asked for.

### 6.2 What can be proved today [mine; an outline with every loss named, not a written proof]

Game: members register pairs with proofs; the adversary corrupts at most f members, names a slot and an
identity id*, receives a ciphertext, and obtains releases, at most one per honest pair; the set O of honest
members whose key for id* it obtains (by a release for id*, or for a sibling whose challenge agrees with
id*'s at that member) satisfies |O| + f ≤ t − 16 in ramp mode.

*If O is fixed before the ciphertext* (static corruption and a schedule of releases that does not depend on
the ciphertext), the hybrids are: (1) the tape's hash is consulted only at the tape, so until the adversary
asks it the sender's coins are independent of the shares; (2) for each honest member outside O in turn, its
key for id* becomes uniform, by the one-time-pair lemma of §6.1 at the repaired distribution, the reduction
guessing the challenge of that member's one release (a factor 512 at a signed monomial; it knows every
other pair, and the sender's side needs no secret key); (3) Lemma CSR as in §5.2: the header and the wraps
of the members outside O, which are now samples under uniform rows, become uniform in the presence of the
keys of O and of the corrupt members, so those wraps hide their shares; (4) at most t − 16 shares say
nothing about the key (the rank argument of the srpw report). Loss: N·512 one-time-pair advantages, one CSR
term, the AEAD.

*If O is chosen after the ciphertext,* step (3) does not know which members to switch, and switching one
that is later opened cannot be undone.

### 6.3 The gap, as a lemma

**Missing lemma (threshold selective opening).** *N public keys under one matrix; the wraps of a
Reed–Solomon codeword of dimension t, one symbol to each key, under shared randomness; an adversary that
opens keys of its choice after seeing the wraps, at most t − 16 in all. Its view is indistinguishable
from one in which the wraps hold independent uniform symbols.*

The simulated side is easy to believe: opened symbols are uniform and independent in both worlds, so
nothing ever needs to be equivocated. The difficulty is only in the reduction, and it is circular: to
switch member i's wrap when i ends up *opened*, one needs the wraps of all members that end up *unopened*
to hide their contents already, and to switch those one needs to know who they are. I worked through the
orderings I could think of (a fixed order with abort; switching the polynomial behind the later wraps; one
inconsistent member in the style of threshold signatures) and each returns to the same statement for fewer
members.

The S report lists three repairs. Against this lemma:
- *Guess the opened set.* A factor C(N, |O|). Even when no honest member releases for id*, O contains the
  members whose challenges agree between the two blocks, up to 28 of them chosen by the proposer's search
  after the ciphertext: 2⁹⁴ at N = 128.
- *A key per wrap through the random oracle, guessing one member and one query.* Sound when a wrap carries
  a key of at least 128 bits, that is, in the 32-byte mode with about 16 more bytes per member for the
  masked share. In ramp mode a wrap carries 16 bits and there is nothing to hash that the adversary cannot
  enumerate. So this repair proves a 48-byte-per-member scheme, not the 4-byte one.
- *Two keys per member, one never released.* 128 bytes per member; the same remark.

So the honest position is: the 4-byte ramp wraps have a proof against a schedule of releases fixed before
the ciphertext, and against an adaptive one only with the C(N, |O|) factor; the 48-byte mode has a proof
against adaptive openings in the random-oracle model with loss N·q_H. Whether the lemma holds for the ramp
at no loss is an open problem that is worth stating in the paper as one. Hall-Andersen, Simkin and Wagner
(eprint 2025/1384), which the related-work notes describe as "one-shot adaptive security" for threshold
encryption from black-box public-key encryption, is the first thing I would read for it; I did not.

---

## 7. Is this the right approach, and what should change

### 7.1 For claims, S is the better scheme, and that should be tested before more is built on the other

Put the two schemes side by side for the use `usable.md` was written for: a key for an identity that does
not exist at setup, released to one claimant, by a committee of any size, under adaptive corruption, on a
board the committee does not run.

| | the threshold identity-based scheme, with everything in `usable.md` | construction S with one pair per identity [mine] |
|---|---|---|
| per identity, before | a pool: 7.2 MiB received per seat at n = 100, 470 MiB at n = 2000; four rounds with complaints | each member alone derives a pair; about 8 kB each, plus its share of a registration proof |
| long-term secret | (s′, s); any f + 1 seats hold it; a budget Q of releases under it | none |
| release | ω, echo, ζ: three messages, 104 kB per seat; plus a Lock on a public board (§3) | one message of 480 B |
| to one claimant | pads or mode E; blame costs the claimant its key or 31.7 kB per seat | each member seals its 480 B to the claimant; **a released key is checked alone against the member's registered pair**, so a wrong one is shown by itself and reveals nothing else |
| a board that forks | master secret safe by the echo; the bound needs the Lock | a member that releases twice loses that pair only; no quorum rule is needed for secrecy |
| adaptive corruption | Lemma X | no shared state to protect; the open question is §6.3 |
| ciphertext | 74 kB, independent of n | 2.4 kB (n = 128) to 10 kB (n = 2048) in ramp mode; 6 to 67 kB in the 32-byte mode |
| what the sender needs | the master key | the members' pairs for one index: n × 8 kB, and an index reserved on the board for the identity |

The identity-based scheme's one structural advantage is a ciphertext and a key whose size does not depend
on n. At the present parameters that ciphertext is larger than S's at every committee size in the table.
Its other advantage is real: its secrecy theorem is written, refereed and partly machine-checked, and S's
is §6. And S needs something the other does not: the sender must fix the pair index when it encrypts, so
identities must reserve an index on the board before the first deposit (one record per (gate, incarnation);
later deposits to the same identity reuse it).

My recommendation, as one opinion to be argued with:
1. **Close S's two gaps first** (§6.1's distribution and its lemma; §6.3's lemma or the 48-byte mode). They
   decide whether S can carry the mempool use *and* the claim use. Both are a few days of the right work.
2. **Stop adding protocol surface to the identity-based scheme until that is known**: no pads, no board
   adapter, no one-message variant in the crate. Publish it as it is, with Theorem A-large′ and the Lock:
   an expensive scheme with proofs, which is worth a deposit by this project's own standard.
3. If S's gaps do not close, the identity-based scheme with mode E, the Lock and rule 1 of §1.1 is the
   fallback for claims, and §4 says what the one-message variant still owes.

### 7.2 What each document should change

- `usable.md` §1: rules 1 to 4 of §1.1; Theorem P's proof as in §1.2; state mode E beside the pads.
- `usable.md` §2: add Lemma X and Theorem A-large′; correct the sentence that re-designation does not help;
  keep E1 and E2 as built, described as defence in depth and as what §A6.2 of horizon/06 would need.
- `usable.md` §3: Theorem B item 5 is withdrawn as stated; add the Lock (a sixth guard) and restate item 5
  with it; correct the sentence about a third party's RPC.
- `theorem.md`: say in "What Proposition U does not give" that the same failure arises from two identities
  on one pool, not only from inconsistent shares, and that agreement of the log (or the Lock) is what
  excludes it. The game of §1 assumes it silently through the chain's state.
- `papers/lattice-tibe`: adaptive security without erasure, with the reason (§2.1's last paragraph); the
  comparison with Bendlin, Krehbiel and Peikert can then say the scheme shares their adaptive property.
- horizon/06 and the one-message note being written: §4.1 to §4.4.
- `research/silent-tibe`, `research/srpw`, horizon/01 §3: the table of §6.1 in place of the binary
  stand-in; the pair's distribution changed and the registration proof with it; §6.3's lemma named as the
  open step, with which mode has a proof.

### 7.3 Sent to the builders while they could use it

- To `substrate` (C1 crate and the durable-storage facility), 22 December: the two chain rules of §1.1;
  the (request, attempt) key of the echo record and the erasure of a used pad share; the Lock; and that the
  envelope ratchet's durability is not on the theorem's critical path while the echo, lock and
  pool-consumption records are.
- To `c1onemsg` (writing the one-message note), 22 December: §4.1's hypothesis; §4.2's step without
  rejection; §4.3's factor in the statement; §4.4's loss of Theorem B; and that with the cap the
  average-case hint bound is no longer used in that variant. Its note did not exist yet when this file was
  committed, so I have not read it. The directory `docs/c1/v2/one-message/` held a parameter script and
  its output, which I looked at and did not check: it already puts the regularity term of §4.1 and the
  preimage error of §4.2 ("steering") into σ₁, and replaces the horizon note's sketched regularity width of
  2^32.9 by a counted 2^34.1. So on those two points the builder and this file agree independently.
- To `codeindex` (research/srpw), 22 December: §6.1 and §6.3.

---

## 8. What I read, and what I did not

Read in full: `docs/c1/v2/usable.md`, `spec.md`, `theorem.md`; `docs/horizon/06-keygen-and-one-message.md`
§0, §A6.2, §A7, §A8 and all of part B; `research/silent-tibe/REPORT.md`; `docs/horizon/01-mempool.md` §2.1
to §2.3 and §3; `research/srpw/README.md`; the cold audit's section on this scheme and its diagnosis.
Read in part: `research/srpw/REPORT.md` (results, wire format, parameters and margins; not the proof-system
sections); `research/srpw/SOUNDNESS.md` (§1 and §2, the statement and the system; not the proofs);
`papers/lattice-tibe/RELATED-WORK-NOTES.md` (the entries on adaptive security).
Papers, from the local ePrint mirror: 2026/1585, section 3 whole (definition, lemmas, theorem, proof) and
nothing after; 2024/1113, §3.2 and §3.3 and the statements and guesses of Appendix A, not its algorithms.

Not read: `consistency-liveness.md`, `small-dealing-proof.md` and `params.md` (I took the dealing proof's
Theorem A and the chain rules as `theorem.md` and `spec.md` state them); `research/srpw/REFEREE.md`; the
c1-nonce-matrix report; any Rust; mmCipher; Kim, Lee, Seo and Song beyond what `theorem.md` quotes;
Bendlin, Krehbiel and Peikert; Hall-Andersen, Simkin and Wagner. Not done: no lattice estimator was run
(§6.1 uses a forty-line model calibrated on three of the report's own figures); no hybrid of the
one-message variant was written beyond §4.2; the proof of §6.2 is an outline; Proposition P-dec and the
liveness theorem on the board were not re-derived; nothing here is machine-checked.
