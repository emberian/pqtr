# 06. Key generation below quadratic cost, and one message after the decision

22 December 2026. One of the horizon notes on the ideas that the Carbon audit said we walked past
(its "Bush 6"). Two ideas share this file because the audit listed them together; they are
independent, and their verdicts differ.

Scripts beside this file, both run with `python3 -I`, outputs saved:
`06-keygen-arith.py` → `06-keygen-arith.out` (part A) and `06-one-message.py` →
`06-one-message.out` (part B; needs numpy and scipy).

Tags, used where a reader could otherwise not tell: **[read]** I opened the source and read the part
named; **[ran]** a script here computed it; **[mine]** my own reasoning, checked by nobody;
**[recalled]** from memory, not opened. Section C lists what I read and how much.

## 0. The two verdicts

**A. Key generation by a few hundred self-selected one-shot dealers.** It is a sampled committee, in
the sense ember objects to, for one role: the privacy of a batch of keys *while it is being
generated* rests on a random set of 400 to 3,200 dealers and no longer on all validators. What it
is not: nobody in the sample holds anything after speaking, every validator receives and stores
every key, and the stored key keeps the classical threshold of f + 1 of all n. The byte figures
Carbon quotes are reproduced exactly from the model they came from, and the model shows what they
measure: the sampled design pays *more* share payload per key than the design in which everyone
deals, and wins only on two terms that are quadratic per batch, link framing and one all-to-all
check. Those two terms can be removed without sampling up to about 10,000 validators. So for
uniform sharings (threshold ML-KEM) I would not build the lottery; I would build the classical
changes of §A6.1. For the two schemes whose key is a *sum of short contributions* (the pools of the
identity-based scheme, the degree-2f slot keys) the cost per key really is linear in n per
validator, and there the idea worth having is a different one that came out of looking for the
non-sampled form: several keys from one dealing session, by a public matrix of monomials. It is
deterministic, uses the committee we already have, and is worth a factor of 4 to 8 at n = 100 and
about 150 at n = 2,000 on the 7.22 MiB and 470.5 MiB that a pool costs today. It is not proved.

**B. One message after the decision for the threshold identity-based scheme.** Real, and the open
proof step closes. The step is the one the prototype report names: its reduction consumes one
Hint-RLWE hint per hash query where it should consume one per release. I state it as a lemma about
a small game (§B2), show that the same artifact is acknowledged in Ringtail and was removed this
year for threshold Regev encryption by a rerandomization argument (§B3), and prove the lemma by one
observation on top of that argument: the candidates of one pool can share a single base hint,
because at most one of them is ever opened and an unopened one shows only a commitment (§B4). The
price is a cap on the spectral norm of the hashed challenge, which the proof needs because the
adversary may choose among public challenges: 1.5 bits of mask width, so a 63-bit modulus in place
of 61 bits, or the present modulus with a release budget of 2^33 in place of 2^36. The same cap
settles the second objection of the prototype report (a proposer that searches block contents for a
favourable challenge). What is still unwritten is the transposition of Ringtail's hybrids that
leads from the scheme to the game; I checked its shape against Ringtail's appendix and found no
obstacle, and I did not write it out. Cost at n = 100: one message of 35.6 kB after the decision in
place of three messages of 104 kB, 3.4 MiB received in place of 9.9 MiB, and before the decision a
dealing of about 26.7 MiB per key in place of 7.22 MiB (estimated, not run).

---

# Part A. Key generation below quadratic cost

## A1. The claim in its strongest true form

*Setting.* n validators, of which an adversary corrupts at most f < n/3, adaptively, learning the
state of a validator when it corrupts it; validators can erase; a chain orders posts; a beacon value
that is unpredictable when lottery keys are registered and over which the adversary has at most b
bits of choice. A batch of random sharings (the raw material of threshold ML-KEM key generation) is
dealt by the winners of a private lottery in which each validator wins independently with
probability g/n; a winner sends every validator its shares, posts one Merkle root under its lottery
ticket and a one-time signature, and erases everything before the first byte leaves.

*Claim.* Except with probability 2^-(sec) per batch over the lottery, at most t_D of the accepted
dealings were made by validators that were corrupt when they posted, where t_D is the upper
quantile of Bin(f, g/n) at 2^-(sec+b). Given that event the sharings extracted by a fixed
(m − t_D) × m Vandermonde matrix are uniform and independent of everything the adversary sees,
including the state of every dealer it corrupts after that dealer's post. Every validator holds a
share of every output, and the stored keys are shared at degree f among all n as today.

*Cost.* In the model of the L14 lane with the corrections of the prototype lane, per validator per
key in a batch of 7,200 keys: 538 B at n = 2,000, 250 B at 10,000 and 74 B at 100,000 if every
winner posts, and 904 B, 449 B and 105 B if the corrupt winners stay silent, against 553 B, 920 B
and 7,514 B for the modelled design in which everyone deals
(`research/sampled-dealing/sparse/model/cost.out` §4, re-run here with identical output). At
sec = 40 an expected 400 dealers suffice (t_D = 210 to 222); at sec = 128 they yield nothing once
corrupt winners are silent, and an expected 1,600 to 3,200 are needed (section 2 of
`06-keygen-arith.out`).

*What the claim does not say.* It is a statement about the dealing step alone. The squares, the
checks and the opening of the public key still involve every validator; the packed protocol the
byte figures assume was a model when they were computed; and the argument for the adaptive
adversary is §A4 below, an argument and not a proof.

## A2. Where the quadratic term is

The two figures in the audit, 220 B per validator per key at 10,000 validators and 48 B at 100,000,
come from the negatives-revisited lane's `model.py` §3, which is the L14 lane's packed cost model
with one change. I rewrote that model term by term and it reproduces both [ran, section 1 of
`06-keygen-arith.out`]:

| n | everyone deals: share payload | star rounds | all-to-all check | link framing | total | sampled dealers: share payload | star | check | framing | total |
|---|---|---|---|---|---|---|---|---|---|---|
| 2,000 | 219 B | 209 B | 18 B | 107 B | 553 B | 293 B | 209 B | 4 B | 4 B | 509 B |
| 10,000 | 117 B | 86 B | 183 B | 533 B | 920 B | 122 B | 86 B | 7 B | 4 B | 220 B |
| 100,000 | 333 B | 14 B | 1.83 kB | 5.33 kB | 7.51 kB | 23 B | 14 B | 7 B | 4 B | 48 B |

Three things are visible in it.

*The share payload is not what is saved.* When all n validators deal, extraction keeps n − f of
every n dealings, 1.5 dealings per output. When 400 deal and 202 must be discarded, it is 2.02.
Per-validator payload per key is constant in n in both designs, because packing puts about n/6
secrets in each sharing: this is the L14 result that the "n² barrier" is a term per batch and not
per key. (The payload column for n = 100,000 rises to 333 B because the batch of 7,200 keys no
longer fills one extraction run of 66,667 outputs.)

*What is saved is two terms that are quadratic per batch.* "Link framing" is 12 rounds × n links ×
32 B per validator per batch: every validator talks to every other in every round. "Check" is one
all-to-all exchange of 22 extension-field elements per pair per batch. At 100,000 validators these
are 7.2 kB of the 7.5 kB.

*The constants are the model's.* Twelve rounds, 32 B per link, an active-security factor of 2, no
signatures, no Merkle paths, no chain reading: none was measured. The prototype lane replaced the
32 B by what a sealed, Merkle-pathed message costs as built (404 to 436 B per link per batch), took
the lottery's tail exactly, and separated the case in which corrupt winners are silent. Its figures
are the ones in §A1, and they move the crossover: "below flat packing from about 2,000" holds only
if every winner posts; with silent corrupt winners the crossover is between 4,000 and 10,000.
Against the protocol as built the model is within a factor of two: 8.67 kB modelled against 4,617 B
measured at n = 100 with 96 keys, 1.03 kB against 943 B at n = 2,000 with 1,536 keys
(`papers/threshold-mlkem/main.tex`, the cost table). The built protocol also has every validator
read 25.3 kB of chain per key at n = 100, most of it signed round roots; that term is linear in n
per round per validator, it is in neither column of the model, and dealer sampling does not touch
it.

## A3. The protocol

As built in `research/sampled-dealing/sparse` (dealing, checks and attribution run at n = 2,000 and
4,000 with a real lottery draw; pair keys, chain and beacon are stand-ins) [read: its `PART2.md`
in full].

1. *Per epoch.* Each validator registers the root of a hash-based indexed VRF (eprint 2022/993),
   one leaf per batch index, before any beacon value it will be used with. Each ordered pair of
   validators shares a key per batch.
2. *Lottery.* A beacon value fixes the input of batch β. Validator v wins if the hash of its
   ticket and the input is below a threshold set for an expected g winners. Nobody else can tell.
3. *Deal.* A winner evaluates its random degree-f polynomials at every validator's point, seals
   each validator's values under the pair key, posts (ticket, Merkle root, one-time signature) and
   sends the sealed bodies. Before the first byte leaves it erases polynomials, pair keys of the
   batch and the signing seed.
4. *Close.* The chain's posting window closes. The accepted dealings are the first valid post of
   each validator in the window.
5. *Check.* A later beacon value fixes coins. Each validator posts one blinded random combination
   of its shares over all dealers; the posted values must lie on a polynomial of degree f. On
   failure the per-dealer values are posted once, each dealer's vector is decoded, and each wrong
   position is settled by the recipient revealing one pair key. A dealer is never asked anything
   after its post.
6. *Extract.* With m dealings left and the bound t_D, every validator applies the (m − t_D) × m
   matrix M[r][j] = (j+1)^r to its column of shares.

A fault proved from an opened commitment removes the dealer from both the set and the bound. A
dealing that is merely unavailable is dropped and leaves the bound where it was, because against an
adversary that removes messages the silent dealer may have been honest.

## A4. The security statement against an adaptive adversary, and its argument

**Statement.** In the setting of §A1, let C_post be the set of accepted dealers that were corrupt at
the moment of their post. Then |C_post| ≤ t_D except with probability 2^-(sec), and conditioned on
|C_post| ≤ t_D the extracted sharings are uniform given the adversary's view.

**Argument** [mine, following `PART2.md` §7; not a proof].

- *The adversary cannot aim.* A ticket is a function of the validator's secret chain and the beacon
  input. By the pseudorandomness of the indexed VRF at indices not yet used, a validator the
  adversary has not corrupted is, from the adversary's side, a winner with probability g/n
  independently of everything it has seen. Corrupting validators one at a time and looking at their
  tickets is therefore f draws of a g/n coin, in whatever order and on whatever information: the
  number of winners among validators corrupted *before they post* is dominated by Bin(f, g/n). If
  the adversary can choose among 2^b beacon values the tail is taken at 2^-(sec+b); 20 bits move
  t_D from 210 to 230 at n = 2,000.
- *A dealer that has posted has nothing left.* Corrupting it afterwards yields sealed bodies that
  anyone may see. The one-time signing seed is gone, so it cannot post a second root for the batch.
  What the adversary learns of its dealing is the shares of the at most f recipients it corrupts,
  at any time, and a degree-f sharing hides its secret from f shares.
- *Extraction.* Any m − t_D columns of a Vandermonde matrix on distinct points are independent,
  so the honest dealers' columns have full row rank whatever the others chose, including after
  seeing honest roots. The prototype checks the joint rank with recipients' shares included,
  exhaustively at small sizes and for sampled corrupt sets at 400 dealers.
- *The count of dealers is random, and privacy does not care.* No threshold is compared with the
  number of dealers. Delaying or censoring honest posts lowers the yield and leaves the inequality
  |C_post| ≤ t_D untouched, because t_D is an absolute number.

**What is not covered.** The later rounds of key generation; they are proved under adaptive
corruption only for the protocol in which every validator deals (`papers/threshold-mlkem`, the
section on adaptive corruption). Pair keys are a stand-in in the prototype. The indexed VRF's
theorems are stated for its own corruption model, which I did not check against this use beyond
their statements. A mobile adversary is not analysed.

**What a corrupt minority of the whole set can do.**

- *To privacy,* at most f and no bribes: nothing beyond the 2^-(sec) tail. Above f the sample
  degrades gracefully (2^-17 at a corrupt share of 0.40 for the parameters of n = 2,000), which is
  beside the point since the stored sharing is open there.
- *To liveness:* corrupt winners that stay silent cannot be seen, so they stay in the bound and the
  yield of a run falls from 190 to 57 outputs at n = 2,000 with an expected 400 dealers (443 to 177
  with 800). An adversary that corrupts a dealer on sight and removes its message spends one
  corruption per output and can stop about eleven runs in all.

## A5. Is it a sampled committee? Who selects, when, with what threshold

Yes, for the dealer role. The four questions, plainly.

*Who selects the dealers, and when.* A hash decides, per batch, after lottery keys are registered;
each validator learns its own result and nobody else's until it posts. "Self-selected" in the
audit's phrase means that winners reveal themselves by dealing; it does not mean that a validator
may choose to deal.

*Can every validator still deal if it wishes?* No, and this is not an accident of the design. If
volunteers count, all f corrupt validators volunteer, the bound on corrupt dealings is f, and a run
needs more than f dealers to yield anything: that is the classical design with a smaller quorum of
dealers, f + k of them for k outputs, and its fan-in is again a third of the validator set. The
sparse design is sparse exactly because the lottery excludes most validators from each batch.

*What is the privacy threshold.* Two different ones. A stored key: f + 1 of all n, unchanged.
A batch during generation: t_D + 1 of that batch's winners, about 0.55 g. Against a coalition
formed before the lottery these are comparable: a coalition needs about 0.55 n members to win a
batch with probability one half [ran, section 3 of `06-keygen-arith.out`]. Against anyone who can
reach winners between their win and their erasure they are not. A winner can prove its win and
hand over its polynomials, leaving no trace, and the number of honest winners that must do so is

| n | expected dealers | corrupt share 0.20: sample / sharing | corrupt share 0.30: sample / sharing |
|---|---|---|---|
| 2,000 | 400 | 131 / 267 | 91 / 67 |
| 10,000 | 400 | 141 / 1,334 | 101 / 334 |
| 10,000 | 1,600 | 369 / 1,334 | 209 / 334 |
| 100,000 | 400 | 143 / 13,334 | 103 / 3,334 |

The left number is honest winners that must sell their dealing; the right number is validators that
must sell their share to break the stored sharing instead. At 10,000 validators the sample is three
to ten times cheaper to buy than the sharing, and it does not grow with n. This is the "small
bribable set" of ember's objection in exact form.

*What is probabilistic.* The bound on corrupt winners, and nothing else. It can be made 2^-128, at
four to eight times the dealers (§A1).

**So what would have to be true for ember to accept it.** (i) That a key's secrecy during
its generation may rest on a random 4 to 30 % of the validators, with a threshold of
about half of them, while its secrecy afterwards rests on all. (ii) That validators are honest or
corrupt and not for sale in the window between winning and erasing; under bribery the design is
weaker than the classical one by the table above. (iii) That the lottery's tail is set at 2^-128
and the adaptive argument of §A4 is proved together with the later rounds. (iv) That n is large
enough for it to matter, which §A6.1 puts above 10,000. I do not think (i) and (ii) are consistent
with "classical consensus standards", and I would not present this as the answer to scale. It is
the right tool for one narrower thing: if a chain ever has 100,000 validators and wants day-sized
batches, nothing classical removes the term that is linear in n per validator per batch.

## A6. The forms that are not a sampled committee

### A6.1 Uniform sharings: remove the two quadratic terms instead of the dealers

Deterministic privacy against every set of f forces every output to depend on at least f + 1
dealings, so a classical design has at least (f + 1)(n − f) dealer-to-recipient shares per batch.
That is share *payload*, and §A2 shows payload is constant per key. What the model charges
quadratically is overhead per link and one check, and both yield to engineering [mine; model
arithmetic ran, section 4 of `06-keygen-arith.out`]:

- *Framing.* Only the dealing is all-to-all. The other rounds are star-shaped through a collector
  per row, which is how the packed protocol is built. With 2 all-to-all rounds of the 12, the
  modelled total at 10,000 validators falls from 920 B to 475 B.
- *One fetch per recipient.* A dealer posts one blob holding every recipient's slice, masked by the
  pair key, and signs its root. A recipient reads its own row across all blobs and checks nothing
  per slice: the batched degree check already catches a wrong slice with overwhelming probability,
  and Merkle paths are fetched only when it fails. The cost that remains per validator per batch is
  n roots of 32 B and n authentications of dealers.
- *Authentication.* n ML-DSA signatures per batch are 4.6 kB per key at 10,000 validators, which is
  worse than everything else together. Hash-based one-time signatures (the 608 B of `pqtr-sched`)
  make it 844 B; one aggregate proof over the batch's dealer signatures, as in the pqois
  aggregation note, makes it tens of bytes.
- *Longer batches* amortize whatever is left: ten days of slots in a batch at 100,000 validators
  gives 328 B per key in the model.

| n | everyone deals, as modelled | two all-to-all rounds | one fetch per recipient, aggregated dealer signatures | sampled dealers (§A1) |
|---|---|---|---|---|
| 2,000 | 553 B | 464 B | 450 to 480 B | 538 / 904 B |
| 10,000 | 920 B | 475 B | 290 to 320 B | 250 / 449 B |
| 100,000 | 7.51 kB | 3.07 kB | 0.83 to 1.5 kB | 74 / 105 B |

Up to 10,000 validators the classical design with these changes costs what the sampled one does. At
100,000 it is eight to twenty times dearer, or four times with a ten-day batch. All four columns
are model output; the aggregate proof's size at 10,000 or more signatures is a guess between two
readings, both stated in the script.

### A6.2 Sums of short contributions: several keys from one session

For two of our three schemes the cost per key is linear in n per validator, not per batch. A pool
of the identity-based scheme is the sum of the Gaussian masks dealt by a committee of 2f + 1, and
each of the 2f + 1 dealings is sent to every validator: 7.22 MiB per validator per pool at n = 100
and 470.5 MiB at n = 2,000. A degree-2f slot key is a signed sum of one short contribution from
every validator: 6.8 kB to each other validator per key, 13.6 MB per validator per key at
n = 2,000. Uniform sharings escape this by extraction: n dealings give n − f outputs. Short secrets
cannot use a Vandermonde matrix over Z_q, because a combination with large coefficients is not
short. They can use a matrix of *monomials* [mine]:

  o_r = Σ_j X^(e_rj) · x_j,  r = 1 … k,  over the qualified dealers j,

with exponents from a public coin drawn after the qualified set is final. Multiplication by a
monomial is an isometry of the ring, so every output has exactly the norm of the plain sum that a
pool is today, the decryption-noise budget is unchanged, and each dealer's shortness proof serves
all k outputs. The honest dealers' fresh parts enter the k outputs with covariance σ′²·M_H M_H*,
where M_H is the k × h matrix of the honest columns. If the least eigenvalue of M_H M_H* is at least
1 in every embedding, a Gaussian with that covariance is an independent Gaussian of the full width
σ′ in each output plus an independent remainder, so each output has what the secrecy proof needs of
a pool: its own fresh mask, unknown to the adversary. The honest set is fixed before the coin
(static corruption; the adversary chooses by scheduling which honest dealers qualify, also before
the coin), so the condition is a statement about a random matrix: least eigenvalue about
(√h − √k)², measured 5.9 at the worst of 256 embeddings and 40 draws for k = 8, h = 32, and 147
for k = 150, h = 600 in a smaller test [ran, section 6 of `06-keygen-arith.out`].

The rule would be: a session with q qualified dealers yields k = ⌊(q − f)/4⌋ pools (at least one,
as today). At n = 100 a session in which 65 of the 67 committee members qualify gives 8 pools,
0.90 MiB per pool; one with 49 gives 4, 1.81 MiB. At n = 2,000 a session with 1,266 of 1,333 gives
150 pools at 3.1 MiB each. No validator is sampled, the committee and its counting argument are the
ones of the paper, and every dealing is by a validator that the public rule names.

What is not established: the tail of the least eigenvalue at h − k of a few dozen is not 2^-128
(for Gaussian entries it falls like x^(h−k+1)), so at n = 100 the yield per session and the margin
have to be derived, not read off 40 draws; the decomposition needs the linear-image lemma for
discrete Gaussians on the kernel lattice of M_H; and the Hint-RLWE step then runs with correlated
masks, which is harmless if the remainder can be added by the reduction itself. The paper lists
"pools expanded from fewer dealings by a public coin" as not built and credits the L22 lane; this
is that item with the matrix named and the condition stated.

## A7. Which of the three key-generation schemes

| Scheme | What is dealt | Sampled one-shot dealers | The non-sampled counterpart |
|---|---|---|---|
| `pqtr-mpc`, threshold ML-KEM | uniform sharings over GF(3329), extracted | applies to the dealing step as designed; removes link and check terms only; no gain inside the crate's range n ≤ 3,328 | §A6.1 |
| `pqtr-tske`, slot keys at degree 2f | one short contribution per validator, signed sum | would cut 13.6 MB to 2.7 MB per key at n = 2,000; privacy then rests on one dealer outside the coalition among the sample; under an adversarial schedule it needs a counting rule like the pool's | §A6.2, with the paper's sign test per output; the released keys are exact linear functions of the same contributions, which needs its own argument |
| `pqtr-c1`, pools and master key | Gaussian masks with shortness proofs, committee of 2f + 1 | a pool must have more qualified dealers than there can be corrupt winners, so the sample is a threshold sample of about 400 with 211 qualified: larger than the committee at n = 100, 3.3 times smaller at n = 2,000 (141 MiB) | §A6.2: 0.9 to 1.8 MiB at n = 100, 3.1 MiB at n = 2,000 |

## A8. What stands between it and a result, cheapest first

1. For §A6.2, the tail bound: the least singular value of a k × h matrix of independent uniform
   2d-th roots of unity, at k = 4 to 8 and h = 17 to 34, to 2^-128 with the union over 4,096
   embeddings. If it fails at these sizes, deal wider by the missing factor and count the modulus
   bits. A day.
2. The pool invariant with k outputs per session restated (one honest fresh mask per output), and
   the linear-image lemma. Then `pqtr-c1` can take it as a change to how a session's dealings
   become pools, with nothing else touched.
3. For §A6.1, measure the built packed protocol's fixed costs per batch (signed roots, paths) at
   n = 2,000 and say which of the three changes each needs.
4. Only if a use at n ≥ 10^5 appears: prove §A4 together with the later rounds, at 2^-128.

---

# Part B. One message after the decision

## B1. The claim in its strongest true form

*Setting.* The scheme of `papers/lattice-tibe`: n ≥ 3f + 1 validators, at most f corrupt and fixed
in advance, Tendermint under partial synchrony, the adversary schedules every message; ring
R_q of degree 4096, master key b = β − (a·s + s′), key equation [1 | a | b | h_id]·z̄ = t.

*Variant* (the prototype of `research/c1-nonce-matrix`, with one change, the cap). A pool is one
wide pair of masks p = (p₀, p₁) and d̄ narrow pairs P, dealt and proved short as today, with no
identity block. When the pool's dealer set is final the validators certify the syndromes
W = [w₀ | W₁] = [1 | a]·[p | P]. For a decided identity everyone computes
(u, x_id) = H(pool, id, W, counter), short Gaussians, with the first counter for which u is under
its spectral cap and the challenge is under the cap max_ζ |c₀(ζ)|² ≤ τ·d·V, where
(c₀, c₁) = Decomp_β(t − w₀ − W₁u − h_id·x_id). Each validator sends one message, its share of
p₁ + P₁u + s·c₀. The key is (z₀, z₁, c₀, x_id) as today.

*Claim.* The view of the adversary in the secrecy game reduces, by hybrids that follow Ringtail's
proof (unwritten here), to the game Γ of §B2; and for Γ the advantage is at most that of Hint-RLWE
with Q hints, Q the number of *released pools*, at mask width √(τ d V) times the hint noise
(Lemma 1, proved in §B4). With τ = 8, which half of all hashed challenges pass, the mask is 1.5 bits
wider than the mask of the scheme as built: 2^37.89 against 2^36.39 at Q = 2^36 [ran].

*Cost at n = 100* (§B5): after the decision one message of 35,565 B per validator and 3.39 MiB
received, against three messages totalling 104,041 B and 9.60 + 0.33 MiB; before the decision a
dealing of about 26.7 MiB per key against 7.22 MiB, and a certification of W that costs 18.8 MiB as
built in the prototype and can be about 0.5 MiB.

## B2. The picture, and the step that was open

**Why one syndrome is not enough.** Write v = (s′, s) and let the mask of a release be m. The
released vector is ẑ = m + c·v for a public challenge c, and it satisfies [1 | a]·ẑ = K + c·b′ with
K = [1 | a]·m and b′ = s′ + a·s = β − b. If K is published when the pool is dealt and c depends on
an identity chosen later, this is a Schnorr response on a nonce committed before the message: two
challenges on one K give the secret, and a simulator that could answer for two identities on one K
without knowing v would output a short kernel vector of [1 | a | b − β]. That is the barrier of the
paper (`two_openings_kernel` and the barrier proposition of its appendix). A simulator without v
therefore has to fix the identity when it publishes K, and guessing it costs a factor per pool.

**Why a matrix is.** Publish W = [w₀ | W₁] and let the commitment in force for an identity be
K_id = w₀ + W₁·u_id, with u_id short and hashed from the identity. In the real protocol this is
[1 | a] applied to the mask p + P·u_id, so nothing changes for honest parties. In the proof, W₁ is
first made uniform (it is a row of RLWE samples with the narrow pairs as secrets) and then replaced
by a matrix with a gadget trapdoor. With the trapdoor the simulator can find, for *any* target K, a
short u with w₀ + W₁u = K, and program the oracle to return it. The commitment in force is now
chosen per identity, after the pool is dealt: the simulator takes a hint ẑ = m + c·v for a fresh
mask, sets K = [1 | a]ẑ − c·b′, opens the pool to K through u, and steers the public challenge to c
through the hashed x_id with the NTRU trapdoor of h_id. Two identities on one pool have two
different K, and no kernel vector appears. This is Ringtail's technique [read: eprint 2024/1113
§3.2 and Appendix A]; at module rank 1 the matrix needs 5 to 10 columns, not Ringtail's 48
(prototype report §0).

**The step.** The simulator does not know which identity of a pool will be decided, so it prepares
every hash query (pool, id) as above: one hint per query. The hint bound that sets the mask width
is then counted over Q_H = 2^64 hash queries and not over Q = 2^36 releases, which is 14 bits of
mask [ran]. Unreleased queries show the adversary only (u, x_id), a function of (c, K), and K is a
commitment to a mask that is never opened. The prototype report says: "I believe the count that
matters is the number of releases. Proving it is a selective-opening question for RLWE commitments,
and I do not know a proof."

**The game Γ.** Parameters: widths σ_s, σ₁; a cap τ; the budget Q; pools are numbered 1 to Q.
The challenger draws a uniform a ∈ R_q and v = (s′, s) from D_{σ_s}², and sets b′ = s′ + a·s in the
real game and b′ uniform in the random game. The adversary receives (a, b′) and two oracles.

- Cand(π), for π ≤ Q: draws a challenge c with max_ζ |c(ζ)|² ≤ τ d V (from any fixed
  distribution with that support) and a mask m from D_{σ₁}², stores them as candidate (π, j), and
  returns c and K = [1 | a]·(m + c·v) − c·b′. In the real game K = [1 | a]·m.
- Open(π, j): at most once per pool; returns ẑ = m + c·v.

The pools of Γ are the pools that can ever release. In the scheme the chain assigns existing pools
in order and makes at most Q assignments, so these are the first Q that exist; a pool beyond them
is left as dealt, nothing is released on it, and hash queries that name it are answered honestly.

The adversary outputs a bit. Every opened candidate satisfies the public relation
[1 | a]·ẑ = K + c·b′ in both games.

**Lemma 1 (only releases count).** Let σ_y be above the smoothing width η_ε of Z^{2d} and
σ₁² ≥ τ·d·V·σ_y² / (1 − δ_y), with δ_y = (η_ε/σ_y)² negligible. Let σ₀ be given by
1/σ₀² = 2·(1/σ_s² + Q/σ_y²) with σ₀ ≥ √2·η_ε(Z^d) (the units of `theorem.md` §0). Then for every
adversary A against Γ that creates Q_c candidates, at most J per pool, there are adversaries B, B′
of about the same running time with

  Adv_Γ(A) ≤ Adv^RLWE_{σ₀}(B) + 4ε + 2·(4·Q_c·ε + Δ),

where Δ is either of two terms: Δ_stat = 2·Q_c·ε′ if in addition
σ₁² − τ d V σ_y² ≥ η_{ε′}(Λ⊥(a))², the smoothing width of the kernel lattice of [1 | a]; or
Δ_comp = 2·Q·J²·Adv^RLWE_{wide}(B′) for RLWE with secret and error of width at least
(σ₁² − τ d V σ_y²)^{1/2}, with no further condition.

In the terms of the scheme's theorem, condition (C4) keeps its form with the hint bound
B_hint = Q·d·V·(1 + δ) replaced by Q·d·V·τ.

## B3. What is known toward it

*Ringtail has the same step and leaves it.* Its second Hint-LWE instance is parametrised by the
number Q_u of queries to H_u (Lemma A.3), and the parameters are set with Q_u = Q with the remark
that the reduction "only reveals at most Q leakage vectors to a forger" and that the dependence on
Q_u "seems to be an artifact of the security proof" [read: eprint 2024/1113 §3.3, and Appendix A
through Lemma A.6 with the sub-hybrids s,0 to s,16]. No argument is given.

*The same artifact in threshold Regev encryption, and its removal.* Hwang, Katsumata, Min, Niot and
Song (eprint 2026/1585) point out that in Pilvi the modulus scales with the number of encryption
queries "even if the adversary does not obtain any partial decryption", call the bound "artificial"
and "unobservable in the real world", and remove it [read: §1, §1.3, §3 with Definition 8, Lemma 7
and Theorem 1 and its proof; not the scheme's proof in §4]. Their tool is *adaptive* Hint-MLWE: the
adversary asks for hints v·x + y with coefficients it chooses after seeing the LWE sample. They
reduce it tightly to plain Hint-MLWE with *identity* hints x + y′: by the Gaussian rerandomization
lemma of Katsumata and Yamada, from x + y′ one computes M·(x + y′) + f = M·x + (M·y′ + f), and for
f a Gaussian of covariance σ²·I − σ′²·M Mᵀ the noise M·y′ + f is a fresh spherical Gaussian. The
bound on the coefficients is per query and worst-case, which is why Lemma 1 needs the cap. Zhang,
Zhou, Han and Huang (eprint 2026/1627) use the same assumption for their second scheme [read: the
passages that define and cite it]. I did not read Pilvi (eprint 2025/1691) and take its property
from 2026/1585.

*What adaptive Hint-MLWE does not give by itself.* Its oracle draws the noise when the hint is
asked for. Our masks are committed before: K is fixed at the hash query, by the oracle's answer u,
and the release must open exactly that K. A reduction without a trapdoor for [1 | a] cannot sample
a mask in a prescribed coset, so it has to hold the response of every candidate from the moment of
the query. That is the reason the count was per query, and it is a real constraint on reductions
and not only on this one. In the Gaussian picture: if a simulator fixes all candidates' responses
given only the part t of the secret that it knows, and any two of them may both be opened, their
conditional covariances given t must be −γ·c_i c_j* off the diagonal for a fixed γ > 0, and the
matrix σ₁²·I − γ·C C* over *all* candidates must be positive semidefinite, which is the per-query
budget [mine; continuous Gaussians]. The way out is that two candidates of one pool are never both
opened, so their joint law is free.

*Other successors.* I searched the local ePrint index for titles and read the relevant passages of
Oriole (2026/793), which reaches a message-independent first round with a single commitment per
signer by hash-and-sign, simulating with Rényi divergence; for an encryption scheme that route
would go through one-wayness in the random-oracle model and costs several more bits of mask than
Hint-RLWE [mine], so I did not pursue it. TalonG (2026/303), Tweed (2026/417), Hermine (2026/419)
and Olingo (2025/1789) I searched for the hint count only; none discusses it. I found no paper that
states Lemma 1 or closes Ringtail's Q_u.

## B4. Proof of Lemma 1

**The simulated game Γ′.** As Γ, except for how masks are made. For each pool π the challenger
draws one *base mask* y_π from D_{σ_y}². For candidate (π, j) with challenge c it draws f from the
discrete Gaussian on Z^{2d} with covariance σ₁²·I − σ_y²·M(c)M(c)ᵀ on each of the two coordinates
(M(c) the negacyclic matrix of c; the covariance is positive definite by the cap and the condition
on σ₁), and sets m = c·y_π + f.

**Step 1: Γ and Γ′ are close.** Two facts.

(i) *One candidate alone.* By the rerandomization lemma (2026/1585 Lemma 7, with M = M(c),
‖M‖₂² = max_ζ |c(ζ)|² ≤ τ d V), c·y_π + f is within 4ε of D_{σ₁}². So a game Γ″ in which every
candidate has its own independent base mask is within 4·Q_c·ε of Γ.

(ii) *Sharing the base mask within a pool.* Γ″ and Γ′ differ only in the joint law of the masks of
one pool's candidates. At most one of them is opened. For the others the adversary sees
K = [1 | a]·(c·y + f) plus a public term, and nothing else that depends on f.

- *Statistical route.* If the covariance of f dominates η_{ε′}(Λ⊥(a))², then [1 | a]·f is within
  2ε′ of uniform given everything else, in particular given y_π. So every unopened K is uniform
  and independent of the base mask it was built from, in Γ″ and in Γ′ alike, and the opened
  candidate's mask has the same law in both. Formally, for a transcript in which candidate j* of
  the pool is opened, the probability of the transcript is the sum over y of
  P(y)·P(f_{j*} = m* − c_{j*}·y)·Π_{j ≠ j*} P([1 | a]f_j = K_j − [1 | a]c_j y), and each factor of
  the product is within (1 ± 2ε′) of q^{-d} whatever y is. The adversary's choice of j*, which may
  depend on all the K, is a function of the transcript and changes nothing. Total 2·Q_c·ε′.
- *Computational route.* For one pool, split the game by which candidate j* is opened (the sum of
  the J + 1 restricted games is the game). In the game restricted to j*, the other candidates are
  never opened, so each of their K can be replaced by a uniform element (it is an RLWE sample with
  secret and error the two halves of the mask; the reduction outputs 0 if that candidate is
  opened, as the restricted game does) and then by [1 | a]·(c_j·y + f_j) with y the base mask of
  j* (an RLWE sample with a known shift). After that all candidates are treated alike and the
  restriction is dropped. This is the guess-and-restore pattern of Ringtail's sub-hybrids s,5 to
  s,16, and it costs 2·J RLWE steps for each of J guesses per pool.

**Step 2: Γ′ real and Γ′ random.** A reduction B is given a Hint-RLWE instance with Q identity
hints: (a, b′) and z_π = v + y_π for π ≤ Q with y_π from D_{σ_y}². Pool π uses hint π. For
candidate (π, j) with challenge c it draws f and sets ẑ = c·z_π + f, which is c·v + (c·y_π + f),
and K = [1 | a]·ẑ − c·b′. It answers Open(π, j) with ẑ. This is Γ′ exactly, real if b′ = [1 | a]·v
and random otherwise. B never needs to know which candidate will be opened: it holds a valid
response for each. By the theorem of Kim,
Lee, Seo and Song in the form of 2026/1585 Lemma 4, Hint-RLWE with Q identity hints of noise σ_y is
as hard as RLWE at σ₀, with loss 4ε. ∎

**Remarks.**

- *Why the cap, and what it also settles.* The adversary sees every candidate's challenge before
  it chooses which to open. In the scheme as built the challenge of a release is hidden until the
  decision, and the hint bound is an average: Q·d·V·(1 + δ) with δ = 5·10^-5. Here it must hold for
  every selection, and the rerandomization needs it per candidate: Q·d·V·τ. The prototype report's
  second open point, a proposer that searches 2^64 block contents for a challenge with a large
  value at one root (it estimated 2.7 bits), is this same quantity; under the cap no search helps.
  The cap is a counter in the hash: with τ = 8 half of all draws pass, with τ = 12, 99 %
  [ran: the maximum of |c₀(ζ)|²/(dV) over the 4,096 roots has median 7.99 over 400 uniform
  challenges, and its law is that of the maximum of 2,048 exponentials]. Only x_id is drawn again,
  and every validator finds the same first counter by itself. A much smaller τ would need many
  draws (161 at τ = 6) or a counter agreed on the chain; any agreed counter that passes is as good
  as the first, since Γ lets the adversary choose among candidates anyway.
- *Which route.* The computational route adds no condition and multiplies an RLWE advantage (at an
  error width of 2^37, a far stronger instance than the scheme's) by 2·Q·J². Ringtail accounts for
  its own guess the same way, and with Q = 2^36 pools and J up to 2^64 the factor is only meaningful
  under that convention. The statistical route is tighter but needs a regularity statement for
  [1 | a] with a uniform a and a fully splitting modulus. A direct count of short vectors in the
  dual gives a width of about 2^32.9, far below the 2^37.4 available [mine, sketched: the dual is
  {(r, a·r)}/q, and a union bound over r with a given number of vanishing NTT coordinates shows no
  nonzero vector of infinity norm below 0.49·√q except with probability 2^-128]; the published
  bound for this setting (Stehlé and Steinfeld, eprint 2013/004, Theorem 3.1) gives 2^41.7, which
  would cost 5.3 bits [ran, section 3 of `06-one-message.out`; I read the theorem's statement
  only]. I would use the computational route in a first write-up and prove the count later.
- *Toy check* [ran, section 4 of `06-one-message.out`]. With integers for ring elements, q = 13
  and a = 5, one pool with three candidates of which the first is opened: the exact statistical distance
  between the adversary's view in Γ and in Γ′ is 3·10^-15 and 6·10^-15 for two parameter choices
  that meet the lemma's conditions, that is, zero to the precision of the arithmetic. When the
  unopened candidates' f is made narrower than the kernel lattice's smoothing width the distance
  rises to 0.009 and 0.15: the two unopened commitments then betray that they share a base mask.
  This checks the algebra of Step 1 and shows where the width condition bites. It is not evidence
  about the ring case beyond that.

## B5. From the scheme to the game, parameters, and cost

**What remains to be written** [mine; the shape was checked against Ringtail's Appendix A and the
prototype report's §2 to §3, the hybrids were not written out].

1. Setup, as steps 1 and 2 of the scheme's proof: dealings simulated, corrupt dealers' sharings
   extracted, the view expressed through aggregates. New: W is public from certification on. The
   honest part of a pool is a fresh wide pair and fresh narrow pairs; everything else of the pool
   is a short shift S that the simulator knows.
2. Per pool, in order: guess the hash query that will be decided; make the columns of W₁ uniform by
   Hint-RLWE with one hint per column, the wide mask as its noise and the capped u as its
   coefficient; rerandomize W₁ = D′ + [1 | a]·P̃ with a known P̃ so that w₀ no longer depends on
   u; give D′ a gadget trapdoor; sample u as a preimage; restore the other queries to the same form
   (one wide RLWE sample each) and drop the guess. This is Ringtail's s,5 to s,16 with three
   simplifications the prototype report found: no signing coalition, no rank condition, and a
   known shift in place of a trapdoor for a sum.
3. Identity trapdoors and the order change: every h_id an NTRU key; the challenge c is drawn first
   (from the capped law) and (x, x_id) sampled as a preimage that makes Decomp return it, with a
   rejection at the edges of the Decomp box. The simulator then holds, per candidate, exactly
   (c, K) and on release ẑ: the game Γ, with the short shift S·u and the approximate trapdoor's
   error added by a public map.
4. Lemma 1, then the challenge ciphertext as today.

The places where this could still fail, in the order I would test them: the rejection step of 3
(the simulated (c₀, c₁, x_id) must have the law of the real hash output under both caps); the
approximate gadget's error, which is subtracted from the wide mask and must be covered by a
convolution lemma with a non-spherical remainder; and the first Hint-RLWE use in 2, whose mask is
the wide pair before it is spent in Lemma 1 (the prototype report argues the two requirements are
a maximum and not a sum because they sit in different hybrids; with the guess in place I agree).

**Parameters.** The mask width for Q = 2^36 releases goes from 2^36.39 to 2^37.89 at τ = 8. Keeping
the decryption margin costs the same 1.5 bits of modulus: 63 bits in place of 61, ring elements of
32,256 B in place of 31,232 B. Alternatively keep 61 bits and a budget of 2^33 releases, 272 years
at one per second. The other counts of the prototype report stand: 5 columns with an approximate
gadget, no identity block in the dealing, ciphertext header 70,304 B at 61 bits. No estimator was
run for any of this, here or there.

**Cost at n = 100 against the scheme as built** [ran, section 5 of `06-one-message.out`; the nonce-matrix rows
are estimates built from the paper's size table and the prototype's element counts, since the
prototype was measured with the older and larger dealing proof].

| per validator per key | as built | nonce matrix, 5 columns, 63 bits |
|---|---|---|
| dealing received | 7.22 MiB (3 ring elements per dealer per validator) | about 26.7 MiB (12 ring elements) |
| certifying W, before the decision | none | 18.8 MiB as the prototype does it; about 0.5 MiB if one validator posts W with three fingerprint polynomials and the others acknowledge [mine, not built] |
| after the decision: sent | 104,041 B in three messages, in sequence | 35,565 B in one message |
| after the decision: received | 9.60 MiB and 0.33 MiB of echoes | 3.39 MiB |
| message delays after the decision | 3 | 1 |
| total | 17.2 MiB | 30.6 MiB (48.9 MiB with the prototype's certification) |

So it holds against the 7 MiB figure as follows: the pool becomes 3.7 times larger and everything
after the decision becomes three times smaller and two message delays shorter. The whole key costs
1.8 times as much, all of the excess before the decision. If the pools-per-session rule of §A6.2 is
taken as well, with 8 pools per session the nonce-matrix key costs 7.3 MiB in all against 10.8 MiB
for the scheme as built with the same rule, because the dealing stops dominating and the path
after the decision is what is left.

The narrow pairs cannot be shared across pools to save their dealing: making W₁ uniform then needs
all of those pools' released challenges guessed at once [mine].

## B6. What it would change, and which aims it serves

- `papers/lattice-tibe`, §"Limits of exact linear release": the sentence that the one variant with
  a single extraction message has no proof by a reduction of this kind is true of one syndrome and
  should say so; the matrix variant has a proof outline whose hint count is per pool. The appendix
  item "its security argument needs one hint for each hash query" is superseded by Lemma 1.
  The fork statement (d̄ + 2 identities on one pool give s) stands.
- `research/c1-nonce-matrix`: add the counter and the cap to `derive`; replace §4.1 and §4.2 of its
  report by the lemma; re-measure with the present dealing proof.
- `crates/pqtr-c1`: nothing until the hybrids of §B5 are written. Then the change is confined to
  Prep (more elements, certification of W, the echo moved to dealing time) and to release (one
  message).
- Aims: an identity that does not exist when keys are made, released one message after its block
  is decided, is what the Ethereum-mempool comparison and the claim-release use both wanted from
  this scheme; and §A6.2 is a full-committee answer to its cost that asks for no sampling.

## B7. First week

1. Day 1: the tail bound of §A8 item 1, and a re-run of the prototype's `params.py` with the cap.
2. Days 2 to 3: write hybrid step 3 of §B5 (identity trapdoor, capped challenge, rejection) and
   check its marginals in the prototype's toy simulator, which already has both trapdoors.
3. Days 3 to 5: write step 2 in full against Ringtail's s,5 to s,16, with the approximate gadget.
4. In parallel: the direct count for the regularity of [1 | a], to make the statistical route of
   Lemma 1 available.
5. Then decide: the lemma and the hybrids as a section of the lattice paper, with the pools-per-
   session rule as the cost answer.

## C. What I read, and what I did not

Read in full: the Carbon report; the negatives-revisited report; `research/sampled-dealing`
`README.md`, `REPORT.md` and `sparse/PART2.md`; `research/c1-nonce-matrix` `README.md` and
`REPORT.md`; the L14 report and its `cost_beyond_n2.py`; the body of `papers/lattice-tibe/main.tex`
and the structure, sizes and variants parts of its appendix; `docs/c1/v2/usable.md` §0 and Part 2;
`docs/c1/v2/theorem.md` §0 to §4 and §8. Read in part: `papers/threshold-mlkem/main.tex`
(introduction, packing, cost table); `papers/tske/main.tex` (introduction, key generation,
parameters); `docs/c1/v2/batched-dealing.md` (§0 to §3). Scripts re-run: `sparse/model/cost.py`
(identical output).

Papers, from the local ePrint mirror: 2024/1113 (§2.5, §3, Appendix A through Lemma A.6 and the
sub-hybrids; not Algorithms 3 to 11); 2026/1585 (§1, §3 in full; not §4 onward); 2026/793 (§1, §2);
2026/1627 (passages on Hint-MLWE only); 2013/004 (Theorem 3.1 and the paragraph before it). Title
search of the mirror's index for 2024 to 2026, and keyword search inside 2026/303, 2026/417,
2026/419, 2025/1789, 2025/872, 2026/814.

Not read: Katsumata and Yamada 2016 (the rerandomization lemma is taken from 2026/1585); Kim, Lee,
Seo and Song 2023/623 beyond what `theorem.md` quotes; Pilvi; eprint 2019/1029 on approximate
trapdoors; the code of either prototype; the crates. Not done: no proof of §A6.2; no hybrids for
§B5; no lattice estimator; no run of any Rust code.
