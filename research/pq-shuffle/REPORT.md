# A fair post-quantum shuffle among a committee

Design-and-prototype lane, 21 December 2026. Nothing here changes a crate. The prototype is Python: exact mixing computations, a share-by-share simulation of construction A with an ideal preprocessing dealer, toy checks of construction B, and a cost model. There is no transport, consensus or preprocessing protocol.

Tags. [READ source, place] = read in this lane. [RAN] = run here; scripts and outputs are in this directory. [INFERRED] = my reasoning or arithmetic, checked by nobody else. [MEMORY] = recalled, not re-read.

Names. n validators, at most t corrupt, n = 3t + 1 (n = 100, t = 33; n = 1,000, t = 333). M items of L bytes; M = 4,096, L = 32 B unless stated. Field GF(2⁶¹ − 1), 8 bytes per element, an item is ⌈8L/61⌉ elements (5 at 32 B). A *layer* is one perfect matching of the M positions with a secret fair coin per matched pair. A *round* is one opening per validator. "The question" is problem C of pqois `docs/design/open-problems.md`, properties S1–S7.

## 0. Answers in brief

**Recommended: construction A, the coin-matching mix.** [INFERRED design; RAN simulation and mixing measurements]

1. Items enter as Shamir sharings at degree t through preprocessed masks: each sender decodes its mask r from the validators' shares (correcting up to t wrong ones) and publishes x − r.
2. The validators run R layers. Layer l pairs positions by bit (l mod log₂M) of a butterfly, relabelled by a fresh public random permutation at the start of each pass of log₂M layers. Relabelling is renaming shares; it costs nothing.
3. Each matched pair (a, b) is swapped by a preprocessed shared coin s: open e = (x_b − x_a) − v with a bit-triple ([s], [v], [sv]), then x_a += s·d, x_b −= s·d. One opening per element of the item per pair per layer.
4. The matchings come from the beacon, drawn after the inputs are fixed. The coins are jointly generated shared bits that no validator knows.
5. After R layers every position is opened. The output is published.
6. No validator ever knows any part of the permutation: there is no mixer, dealer or king holding a secret.
7. Every opened value is a degree-t codeword decoded with up to t wrong or missing posts. The output is therefore a fixed function of the inputs, the coins and the matchings. No coalition of t can remove, replace or duplicate an item, or stop the run.
8. The output is not exactly uniform. No network of fair coins can be, because M! is not a power of two (§2.1). It is 2^−λ-close. The layer count is R = 2·log₂M + λ, which is 64 at λ = 40 and 88 at λ = 64. It rests on measurements, not a proof (§3.4).
9. The item space is all of GF(p)⁵, so every submission is a valid item. A garbage submission is a key nobody can spend. Nothing is ever rejected, so a rejection can reveal nothing (S7).
10. Everything is information-theoretic except the private channels (ML-KEM) and the beacon.

**Costs at M = 4,096, L = 32 B, λ = 40.** [RAN `costs.out`, on the pqtr-mpc unit costs used by function-release]

| | n | rounds | preprocessing per validator | online sent per validator |
|---|---|---|---|---|
| A, 64 layers | 100 | 67 | 29–41 MB | 32 MB |
| A, 4 layers fused per round | 100 | 19 | 125–217 MB | 17 MB |
| A, 64 layers | 1,000 | 67 | 30–41 MB | 33 MB |
| B, verified permute-in-turn, 34 mixers | 100 | 102 | 731–846 MB | 39 MB |
| B, 334 mixers | 1,000 | 1,002 | 7.2–8.4 GB | 385 MB |
| AsynchroMix switching network [READ via L24 §5.2] | 100 | 144 | — | 113 MB, ε not stated |

Per-validator cost in A does not depend on n, because batched robust openings cost about 2n/(t + 1) ≈ 6 elements per opening per validator. At λ = 64, A takes 88 layers, 91 rounds, 41–56 MB of preprocessing and 44 MB online.

**The first thing that could kill A.** The layer count. I measured exact distances for the full permutation only at M ≤ 8, and for 2-, 3- and 4-item marginals at M ≤ 128 (single items at 4,096, pairs at 1,024). The proven explicit bounds in the literature are Θ(log²M) layers (Czumaj; Morris–Rogaway mix-and-cut, §3.4). If high-order correlations at M = 4,096 decay much more slowly than the low-order ones measured here, R grows towards log²M ≈ 144. That is AsynchroMix's depth, about 2.2 times the bytes. The construction survives that, but the claimed ε would then be unproven, not merely loose. The decisive next experiment is a rigorous bound for the relabelled butterfly (§7).

**Exact uniformity is available, at a price: construction B.** t + 1 mixers apply secret permutations in turn, each verified by a fully linear proof on the shared data and skipped if it fails. It is exact, but each mixer knows its permutation (it needs erasure and holds only against a static adversary), it takes Ω(t) sequential steps, and it costs 20 to 200 times A (§4). §2.2 shows that Ω(t) sequential steps are forced for any composition of known permutations.

## 1. The question

The question is problem C of pqois open-problems: S1 privacy against t validators together with any senders; S2 a uniform, unbiasable permutation; S3 no selective failure; S4 correctness; S5 post-quantum assumptions; S6 O(M·L) up to polylog per validator, with few rounds; S7 valid inputs. The setting is t = f < n/3, all validators counted, and no sampled committees. The use is admission keys once per epoch (M ≈ 4,096) and, ideally, sealed cells per batch [READ open-problems.md §C.1–C.2].

The constructs that are excluded, and why [READ open-problems.md §C.3; L24 §2]:
- discrete-log verifiable shuffles are not post-quantum;
- lattice mix-nets are any-trust with abort and need about 100 kB or more per item;
- the published Shamir shuffles are AsynchroMix (log²M rounds, no stated ε), SLIDE (O(n) rounds, a static adversary, a heavy offline phase), RPM and DumboMix (quadratic local work, not post-quantum as built) and Blinder (t < n/4).

## 2. Three structural facts

### 2.1 Fair coins cannot give exact uniformity [RAN `mixing_exact.out`, first block]

In any protocol whose randomness is a fixed number of independent fair bits, every probability is a multiple of 2^−k. 1/M! is not such a multiple for M ≥ 3, because 3 divides M!. The same holds for boxes of size k < M with uniform independent choices: their probabilities have only prime factors ≤ k, and M! has primes between k and M. So the only routes to exact uniformity are:
- someone knows each factor: dealers, as in permute-in-turn;
- rejection sampling whose rejections are independent of the data, for example sorting by random keys and retrying on a tie, which needs secure comparisons (§5.3);
- one-hot choices over ranges up to M, as in Fisher–Yates, which is quadratic.

A dealer-free network is statistical by necessity. "Uniform" in S2 must then mean 2^−λ-close.

### 2.2 Known factors need t + 1 sequential steps [INFERRED]

Suppose the permutation is a composition π_k ∘ ⋯ ∘ π_1 and each π_j is known in the clear to a group G_j of validators. Privacy needs some G_j to be entirely honest for every corruption set C with |C| ≤ t.
- **Singleton groups.** k ≥ t + 1 is necessary and sufficient, since the adversary needs one corruption per group to break every factor.
- **Larger groups.** These are needed if the data is held only by G_j, as additive shares, while G_j permutes it. A group needs t + 1 members so that it is never wholly corrupt and the data never leaks. It must also be wholly honest for some C.
- **The count.** Then every (n − t)-subset must contain a group. By counting, the family has at least C(n, t+1)/C(n−t, t+1) members, which is about 2²⁵ at n = 100 [RAN, one line of arithmetic].

So any replicated or CNF "groups permute in turn" design is exponential, and permute-in-turn with single mixers and masked openings, which is SLIDE's shape and construction B's, is the only polynomial way to compose known factors. Ω(t) sequential steps and Ω(t·M·log M) total work come with it, because each mixer's permutation must be applied to a vector it cannot see. A network in which nobody knows anything (A) is the only way below t sequential steps.

### 2.3 Public matchings cost rate [RAN `mixing_exact.out`, `mixing_large.out`]

The matchings are public, so the adversary's advantage is E_m TV(permutation | matchings m). That is not the distance of the law averaged over matchings, which is only a lower bound by convexity. The averaged law is a class function on S_M and is easy to bound by characters (Diaconis–Shahshahani), but that bound answers the wrong question.

The gap is large for uniformly random matchings. One item's position loses half its squared L2 distance per layer, so it gains only 0.5 bits of TV per layer. At M = 4,096 it needs 90 layers to reach 2^−40 for a single item. The averaged chain gets about 1.2 bits per layer.

A butterfly pass spreads every item exactly uniformly over its block in log₂M layers. Relabelling between passes keeps the butterfly's fixed structure from repeating. Together they close most of the gap, as the table shows.

Fitted bits of TV gained per layer, full permutation, exact [RAN `mixing_exact.out`]:

| family | M = 4 | M = 8 | layers to 2^−30 at M = 8 |
|---|---|---|---|
| averaged (matchings hidden) | 1.00 | 1.22 | 26 |
| relabelled butterfly | 0.79 | 1.12 | 30 |
| fixed butterfly, repeated | 1.00 | 1.00 | 34 |
| uniformly random public matchings | 0.58 | 0.66 | 47 |
| Beneš pattern, repeated | 0.67 | 0.60 | 53 |

## 3. Construction A: the coin-matching mix

### 3.1 Protocol

Preprocessing, input-independent, for each epoch:
- M·ℓ random sharings [r] to serve as input masks, with ℓ elements per item;
- R·M/2 shared fair coins [s], each with ℓ bit-triples ([s], [v_k], [s·v_k]).

A coin is produced in the standard way: open r² for a random [r] and set s = (r/√(r²) + 1)/2 [MEMORY: Damgård et al. random bits]. The robust generation of all of it at t < n/3 is the pqtr-mpc preprocessing; its unit costs are what §3.5 uses.

Input: as in §0 step 1. This is the AsynchroMix input method [READ via L24 §5.2, quoting eprint 2019/883]. A sender who does not publish is absent by its own choice. A validator cannot make an honest sender's input fail, because the sender corrects up to t wrong shares.

Mixing: R layers on the beacon's matchings (§0 steps 2–4). Each layer is one round of openings. The bit-triples are consumed once.

Output: M·ℓ openings, published as the list.

### 3.2 The seven properties

- **S1 privacy.** A coalition of t validators sees its shares and every opened value. The opened values are e = d − v with v uniform and unseen, c = x − r with r uniform and unseen, and the output. Everything except the output is uniform and independent of the coins. The coalition's knowledge of the permutation is therefore the prior of the coin network given the public matchings, and the network is 2^−λ-close to uniform with R layers (§3.4). This is information-theoretic given private channels. Against an adversary that records ML-KEM traffic, it is as strong as ML-KEM, as L24 noted for the same channels [READ L24 §5.2].
- **Adaptive corruption, without erasure.** No validator ever holds a coin, a permutation or a mask in the clear. Corrupting any t validators during or after the run yields t shares, which reveal nothing. That is the gap open-problems lists for keys that outlive an epoch [READ §C.2], and A closes it within the threshold. Construction B and SLIDE do not: their honest mixer knows its permutation.
- **S2 fairness.** The coins are jointly random shared bits; at most t validators cannot bias them. The matchings come from the beacon, drawn after the inputs are fixed. A beacon whose last revealer can choose among k values multiplies the adversary's advantage by at most k [INFERRED], which the margin in R covers for small k.
- **S3 no selective failure.** Every opening is decoded correcting t wrong or withheld posts. The output is then exactly the coin network applied to the published inputs. [RAN `cmm.out`: n = 7, t = 2, M = 16, two-element items, 12 layers. Corrupt validators posted garbage, withheld, or were told by the simulator every opening touching a chosen victim's item and corrupted exactly those. In all twelve runs the output was the inputs under the coin permutation.] t + 1 coordinated wrong posts can move an opened value [RAN, same file]. The threshold is exactly t, as in function release [READ research/function-release/REPORT.md §0].
- **S4 correctness** follows from at most t misbehaving. It is not publicly verifiable to outsiders beyond the posts being decodable.
- **S5.** Shamir sharing and the coin network are information-theoretic. The channels use ML-KEM. The beacon comes from the chain.
- **S6.** §3.5.
- **S7.** The item space is GF(p)^ℓ. An admission-key commitment is a hash of the one-time verification key mapped into that space, so there is no invalid submission and nothing to reject or reveal. A payload that has structure (a sealed cell) would take function release's fully linear validity proof [READ research/function-release/REPORT.md §0 step 2].

### 3.3 Liveness and timing

Each layer is one opening round and needs posts from n − t validators. The validators wait for n − t posts and decode, which tolerates t silent validators, so no layer needs a timeout [INFERRED]. The rest of the protocol is the same asynchronous pattern AsynchroMix runs online [READ via L24 §2.1]. If a round is one chain height (posts ride on votes, as in function release), 67 rounds are 67 heights after the inputs close.

### 3.4 How many layers

Measured rates of TV decay [RAN `mixing_exact.out`, `mixing_large.out`, `mixing_korder.out`]:

| statistic | M | layers to 2^−20 | layers to 2^−30 | layers to 2^−40 |
|---|---|---|---|---|
| full permutation | 8 | 21 | 30 | 37 (extrapolated) |
| 2-item marginal | 32 / 128 / 256 / 1,024 | 19 / 21 / 21 / 20 | 27 / 30 / — / — | — / — / 35 / 38 |
| 3-item marginal | 32 / 128 | 21 / 22 | 29 / 30 | — |
| 4-item marginal | 32 | 21 | 28 | — |
| one item | 4,096 | exactly uniform after 12 | | |

The pattern is a burn-in of about log₂M layers followed by 1.15–1.25 bits per layer. The rate hardly depends on the order k of the marginal or on M. A fit of log₂M + λ/1.15 is at most one layer below any measured point. It runs up to four layers above most of them, and seven to eight above the pair marginals at M = 256 and 1,024. For M = 4,096 it gives 47 layers at λ = 40, 68 at λ = 64 and 124 at λ = 128.

The design value R = 2·log₂M + λ adds a margin of log₂M layers and 15 % on the rate: 64, 88 and 152 layers.

What is proven, for comparison:
- Czumaj: almost all log-depth switching networks give almost (1 − ε)M-wise independence, with TV O(M^−c), and there is an explicit O(log²M) network for the full permutation [READ via search snippets of STOC 2015; full paper not read].
- Swap-or-not: TV ≤ M^{3/2}·(3/4)^{r/2} for half the deck, and mix-and-cut reaches full security in Θ(log²M − log M·log ε) rounds [READ eprint 2013/560 §2, eqs. (1)–(2)].

At λ = 40 and M = 4,096, mix-and-cut's own constant gives 14.46·144 + 4.82·12·(log₂12 + 40) ≈ 4,600 rounds. That is a proof's slack, not a design.

### 3.5 Cost

Unit costs per validator, in field elements [READ research/function-release/cost_model.py header]:
- random sharing: 1.5;
- product: 2.2–4.0;
- robust batched opening: 2n/(t + 1) ≈ 6 sent and as many received (Damgård–Nielsen batch reconstruction [MEMORY]).

Per switch with ℓ elements:
- preprocessing: one coin (1.5 + product + 6) plus ℓ bit-triples (1.5 + product each);
- online: ℓ openings.

All rows at M = 4,096 [RAN `costs.out`]:

| L | λ | n | layers | rounds | preprocessing | online |
|---|---|---|---|---|---|---|
| 32 B | 40 | 100 / 1,000 | 64 | 67 | 29–41 MB | 32–33 MB |
| 32 B | 64 | 100 / 1,000 | 88 | 91 | 41–56 MB | 44–45 MB |
| 32 B | 40, 4 fused | 100 | 64 | 19 | 125–217 MB | 17 MB |
| 1.5 kB | 40 | 100 | 64 | 67 | 0.77–1.15 GB | 1.27 GB |

**Layer fusion.** Four layers inside a pass act on closed blocks of 16 positions as one 16 × 16 permutation matrix Q whose entries are products of coins. Preprocess [Q] and [Q·v]; online, open x − v once per element and compute Q(x − v) + Qv. That is one round per four layers and half the online openings, for 4–5 times the preprocessing.

Local work is O(R·M·ℓ) field operations, a few million at M = 4,096: negligible.

### 3.6 Relation to AsynchroMix

The arithmetic shape is the same: Shamir at t < n/3, coin switches, robust openings, asynchronous online. There are four differences.
1. The network is a relabelled butterfly with public random relabellings from the beacon, not a fixed log²M butterfly, and its depth is tied to a stated λ.
2. The substrate is information-theoretic post-quantum (the pqtr-mpc preprocessing). AsynchroMix's as built uses pairing or discrete-log commitments [READ via L24 §5.2].
3. Validity is made vacuous by the choice of item space.
4. The analysis separates the conditional distance (the one that matters) from the averaged one. It also shows that "random switching networks" with public uniformly random matchings are the slow choice, by about a factor of two.

## 4. Construction B: verified permute-in-turn

B is the exact alternative. It is SLIDE's shape [READ 2608.27129, abstract and contributions], with the verification done differently and costed at our n.

Preprocessing, for each of k = t + 1 designated mixers P_j:
- P_j deals Beneš switch bits for a uniform π_j that it knows: (2·log₂M − 1)·M/2 = 47,104 bits at M = 4,096;
- P_j proves that they are bits with a fully linear proof of O(√size) [READ via function-release REPORT §0, eprint 2019/188];
- the validators apply the network in MPC to a random shared [a_j], which yields the correlation ([a_j], [π_j(a_j)]).

Online, for j = 1, …, k:
1. Open x + a_j to P_j alone. The opening is robust, since P_j decodes.
2. P_j deals [y] = [π_j(x + a_j)], together with a fully linear proof that y is the dealt Beneš network applied to x + a_j. P_j knows x + a_j, the bits and y, so this is a degree-2 circuit of about 47,104·ℓ gates and a proof of about 2·√(47,104·ℓ) elements.
3. The validators set [x] ← [y] − [π_j(a_j)].
4. If the proof fails or P_j is silent, P_j is skipped. [x] is untouched, and the skipped mixer gains nothing it can use.

The properties:
- **S2 exact uniformity** follows because at least one of the t + 1 mixers is honest and composition with a uniform permutation is uniform. [RAN `pit.out`: worst TV over every fixed corrupt strategy is exactly 0 at M = 3 with 2 and 3 mixers, and at M = 4 with 2.]
- **S3.** A mixer's proof binds y to its committed π_j. A simpler multiset check, ∏(ρ − x′ᵢ) = ∏(ρ − xᵢ) at a public random ρ, catches a dropped item except with probability (M − 1)/p. [RAN `pit.out`: a dropped item passes for 7 of 97 values of ρ at M = 8.] Over a field this check is sound; Neff's identity fails only over rings that are not unique factorisation domains [READ via open-problems §C.3, Karuta §1.2].
- **Each mixer's mask needs t contributors.** With a mask from one helper, the mixer and its helper (two corruptions) read every input in sender order [RAN `pit.out`]. This is why the correlation must come from the full committee (MPC on [a]) or from t two-party permute-and-share runs per mixer [READ eprint 2019/1340 abstract]. Both cost Ω(t·M·log M).
- **Costs.** 102 sequential rounds at n = 100 and 1,002 at n = 1,000. Preprocessing is 0.73–0.85 GB per validator at n = 100 and 7.2–8.4 GB at n = 1,000 [RAN `costs.out`].
- **Static adversary.** An honest mixer's π_j must be erased. An adversary that corrupts it later learns everything that mixer hid.
- **Synchrony.** Skipping a silent mixer needs a timeout, so its liveness assumption is synchrony.

Use B where exactness is required and n is small. Do not use it for the validator set.

## 5. Other directions, with verdicts

1. **Set reveal without a shuffle.** The output list may be published sorted, so only the multiset must come out. All variants are quadratic somewhere, so the verdict is no for M = 4,096 [INFERRED].
   - *Power sums, DiceMix in shares* [READ eprint 2016/824 abstract via L24]: each sender shares (x, x², …, x^M), the validators add and reveal, and Newton's identities give the set. Each sender uploads M elements per validator, which is M² per validator: 670 MB at 32 B.
   - *Tensor one-hot write*: the sender shares e₂ ⊗ x with √M′ entries, and the validators compute Σᵢ e₁ᵢ·(e₂ ⊗ x)ᵢ as one matrix Beaver product. That is O(M^{1.5}·ℓ) communication (about 21 MB) in two rounds, with O(M²·ℓ) local work. Sender-chosen slots collide, though, and every remedy reintroduces what L24 rejects: retries are linkable, and content-addressed slots can be flooded by the adversary [READ L24 §2.2 items 4, 6].
   - The public symmetric-polynomial shuffle of Kim–Kim–Cheon (eprint 2012/301) is the encrypted cousin [READ abstract].
2. **Sort by value (canonical order).** An oblivious sort of the items themselves reveals exactly the multiset: there is no randomness and no uniformity question, S2 is vacuous and S3 is trivial. But it needs 64-bit secure comparisons in an odd–even merge network, about 139,000 comparators at M = 4,096. That is about 36·10⁶ products and 500 rounds, roughly 24 times A [INFERRED]. Senders can also grind their own position, which matters for cells and not for keys. Verdict: no.
3. **Sort by random keys.** This is exact with rejection on ties (§2.1), at the same comparison cost as item 2. Verdict: no.
4. **Replicated or CNF groups permuting in turn.** Exponential, by §2.2. Verdict: no.
5. **Commutative masks, SRA-style.** The mask must be a keyed pseudorandom permutation applied pointwise, so that it commutes with the permutation. MPC evaluation of one costs tens of rounds per mixer. A group action (CSIDH) gives the 1979 mental-poker shape, but its quantum security is disputed and its correctness proofs are cut-and-choose [MEMORY]. Verdict: no.
6. **A STARK-verified decryption mix-net.** This is where the 2018-era verifiable-shuffle line survives with hashes only. Each validator is a hop; items are onions of ML-KEM layers; each hop proves "outputs are a permutation of my decryptions" in a STARK, whose grand product over a field is sound.
   - *What it gains:* privacy holds against n − 1 if every validator is a hop, and correctness is publicly verifiable.
   - *What it costs:* 1,088 B per layer per item (about 109 kB per item with 100 hops) [READ via L24 §2.1, Outfox]; n sequential hops, each proving about 4,096 decryptions; and guaranteed output needs every hop's key escrowed at threshold for the case it goes silent.
   - *Verdict:* a different point, privacy beyond the threshold at about a hundred times the bytes. Worth keeping as the option above the threshold, not as the mint.
7. **Sender-chosen chains of instances** (open-problems C.4 item 2). Unchanged. A is what each instance would run.

## 6. Sealed cells per batch

A and B both cost in proportion to L. At L = 1.5 kB, A at M = 4,096 is 0.8–1.1 GB of preprocessing and 1.3 GB online per validator per batch [RAN `costs.out`]. I found no way to move the payload outside the shuffle that does not link it to its sender: a public ciphertext with only its key shuffled is linked by the ciphertext itself [INFERRED]. So open-problems' item 5, "shuffle less", stands. Shuffle 32-byte admission keys once per epoch with A, and admit cells under them [READ L24 §5.2–5.3].

## 7. Open problems and next experiments

1. **A bound for the relabelled butterfly.** The quantity to bound is E_m TV. The L2 version is the collision probability of two coin runs on shared matchings. Its Fourier form is a product of projectors (each layer's transform on an irrep ρ is the projector onto ρ's invariants under that matching's transpositions). The averaged two-copy operator E[Π_m ⊗ Π̄_m] has structure I did not work out. Failing a proof, the next measurements are the 6- and 8-item marginals at M = 256 (feasible in Rust), and whether the rate stays at 1.15.
2. **The preprocessing at n = 100 with GOD**: coins, bit-triples, masks. The unit costs are assumed from pqtr-mpc, not measured for this use.
3. **A Rust prototype** of A on the pqtr-mpc substrate at n = 100, M = 4,096: measure bytes and wall time against the model's 67 rounds and roughly 70 MB.
4. **Beacon grinding**: what a last-revealer's choice among matching sequences is worth, computed exactly at M = 8.
5. **Whether the 2-item marginal suffices for the key mint's privacy statement.** An adversary that owns A of the senders and wants to distinguish two honest senders needs the (A + 2)-wise law, so in general it does not.

## 8. What I read and what I did not

Read:
- open-problems.md §C in full;
- L24 §2, §5.2;
- SLIDE: abstract, introduction, contributions;
- the shuffle survey 2507.01487, by grep only;
- Morris–Rogaway eprint 2013/560 §2;
- Chase–Ghosh–Poburinnaya eprint 2019/1340, abstract and introduction lines;
- Kim–Kim–Cheon eprint 2012/301, abstract;
- function-release REPORT §0 and cost_model.py.

Not read: Czumaj STOC 2015 (search snippets only), Czumaj–Kutyłowski 2000, Hoang–Morris–Rogaway (swap-or-not), Beerliová-Trubíniová–Hirt 2008, Damgård–Nielsen 2007, and Karuta beyond what open-problems quotes. The missing ones are listed in the session's WANTED file.

## Files

- `mixing_exact.py`, `.out`: exact TV over S_M, M ≤ 8, for five network families; the dyadic obstruction.
- `mixing_large.py`, `.out`: one-item marginals at M = 4,096 and pair marginals at M = 256 and 1,024, for fixed public matchings.
- `mixing_korder.py`, `.out`: k-item marginals, k ≤ 4 at M = 32, k ≤ 3 at M = 128.
- `field.py`: GF(2⁶¹ − 1), Shamir, Berlekamp–Welch.
- `cmm.py`, `.out`: construction A share by share, with four adversaries and the threshold-tightness check.
- `pit.py`, `.out`: construction B's exact uniformity, the multiset check, and the single-helper leak.
- `costs.py`, `.out`: the cost model.
