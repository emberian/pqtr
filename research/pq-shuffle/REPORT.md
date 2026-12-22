# A fair post-quantum shuffle among a committee

Design-and-prototype lane, 21–22 December 2026. Nothing here changes a crate. The prototype is Python: exact mixing computations, a share-by-share simulation of construction A with an ideal preprocessing dealer, toy checks of construction B, and a cost model. There is no transport, consensus or preprocessing protocol. The mixing bound and the security statement are in `PROOF.md`; this report gives the design, the costs and the verdicts.

**Later (22 December):** the costs in this report are the model's. The Rust build measures them and has since lowered them: 28.0 MB sent per validator at n = 100 for the whole shuffle, with openings that send the values first (`../pq-shuffle-rs/REPORT.md`, second pass; `PROOF.md` §7.4). The comparison with prior designs at the same size is `compare.py` and the paper draft in `papers/shuffle`.

Tags. [READ source, place] = read in this lane. [RAN] = run here; scripts and outputs are in this directory. [INFERRED] = my reasoning or arithmetic, checked by nobody else. [MEMORY] = recalled, not re-read. [PROVED n] = proved in PROOF.md, statement n. [REFEREE] = from the referee's report, `REFEREE.md`, whose corrections are folded in here.

Names. n validators, at most t corrupt, n = 3t + 1 (n = 100, t = 33; n = 1,000, t = 333). M items of L bytes; M = 4,096, L = 32 B unless stated. F is the field of the sharing, with more than n elements; an item is ℓ elements of F. A *layer* is one perfect matching of the M positions with a secret fair coin per matched pair. A *round* is one batched robust opening, which is two message steps. "The question" is problem C of pqois `docs/design/open-problems.md`, properties S1–S7.

## 0. Answers in brief

**Recommended: construction A, the coin-matching mix.**

1. Items enter as Shamir sharings at degree t through preprocessed masks: each sender decodes its mask r from the validators' shares (correcting up to t wrong ones) and publishes x − r.
2. The validators run R layers. A layer is a public perfect matching of the positions, drawn by the beacon after the inputs are fixed. Choosing a matching is renaming shares; it costs nothing.
3. The schedule (schedule P): one butterfly pass relabelled by a uniform public permutation, which is log₂M layers, then R′ layers each on a fresh uniformly random matching.
4. Each matched pair (a, b) is swapped by a preprocessed shared coin s: open e = (x_b − x_a) − v with a bit-triple ([s], [v], [sv]), then x_a += s·d, x_b −= s·d. One opening per element of the item per pair per layer.
5. After R layers every position is opened. The output is published.
6. No validator ever knows any coin or any part of the permutation: there is no mixer, dealer or king holding a secret.
7. Every opened value is a degree-t codeword decoded with up to t wrong or missing posts. The output is therefore a fixed function of the inputs, the coins and the matchings. No coalition of t can remove, replace or duplicate an item, or stop the run.
8. The output is not exactly uniform; no network of fair coins can be (§2.1). It is 2^−λ-close given everything public, and that is a theorem.
9. The item space is all of F^ℓ, so every submission is a valid item. Nothing is ever rejected, so a rejection can reveal nothing (S7).
10. Online, everything is information-theoretic. The assumptions are the preprocessing functionality, the beacon, agreement on the posted inputs, a synchronous input phase, and the channels that carry masks to senders.

**The mixing theorem.** [PROVED Theorems 1, 2] For rounds that are independent uniformly random relabellings of fixed coin gadgets, the expected χ² distance from uniform, given the public relabellings, is exactly Σ_λ f_λ²·Π_t β_t(λ) over the non-trivial irreducible representations of S_M, where β_t(λ) is the squared Frobenius norm of the gadget's transform divided by the dimension f_λ. A uniform matching layer has β = K_{λ,(2^n)}/f_λ, a ratio of Kostka numbers. A butterfly pass has β = 0 on single items and on the antisymmetric pair representation, and 2(log₂M − 1)/(M²(M − 3)) on the symmetric one. With bounds on the Kostka ratios for every shape:

| M = 4,096 | λ = 40 | λ = 64 | λ = 128 |
|---|---|---|---|
| schedule P, proved | **61 layers** | **83** | 147 |
| uniform matchings only, proved | 102 | 150 | 278 |
| butterfly passes only (the first version of this report), **not proved** | 60 if Conjecture 1′ holds; 64 was the design value | 72; 88 | 120; 152 |

At M = 4,096, R = log₂M + λ + 7 for λ ≥ 45; at λ = 42, 43 and 44 it is 62, 63 and 64. The term that sets the count is the pair representation's exact contribution to the expected χ² of the full permutation. So no bound that goes through that χ² can do better for schedule P; other routes are not excluded.

**Costs at M = 4,096, 32-byte items, λ = 40, per validator.** [RAN `costs.out`, on the pqtr-mpc unit costs used by function-release]

| | n | layers | rounds | preprocessing | online sent |
|---|---|---|---|---|---|
| A, schedule P, GF(2⁸) | 100 | 61 | 63 | 16–24 MB | 24 MB |
| A, schedule P, GF(2¹⁰) | 1,000 | 61 | 63 | 17–24 MB | 25 MB |
| A, schedule P, GF(2⁶¹ − 1) (the first version's field) | 100 | 61 | 63 | 28–39 MB | 31 MB |
| A, butterfly passes only, four layers per round, GF(2⁸); **unproved**, needs Conjecture 1′ | 100 | 60 | 17 | 16–26 MB | 12.5 MB |
| B, verified permute-in-turn, 34 mixers | 100 | — | 102 | 731–846 MB | 39 MB |
| B, 334 mixers | 1,000 | — | 1,002 | 7.2–8.4 GB | 385 MB |
| AsynchroMix switching network [READ via L24 §5.2] | 100 | 144 | 144 | — | 113 MB, ε not stated |

At λ = 64, schedule P takes 83 layers, 85 rounds, 22–32 MB of preprocessing and 33 MB online. Per-validator cost does not depend on n, because a batched robust opening costs 2n/(t + 1) ≈ 6 elements per value per validator.

**What is still open.**
- **The preprocessing is assumed, not built.** Coins, bit-products and masks at n = 100 with guaranteed output are costed with pqtr-mpc's unit costs. This is now the largest unknown.
- **Rounds.** The proved schedule needs 63 sequential rounds, because uniform matchings cannot be fused into multi-layer rounds. The 17-round, 12.5 MB version uses butterfly passes only and is unproved. The conjecture it first rested on, b_λ ≤ c_λ^L, is **false** from M = 16 on [REFEREE §3]. It now rests on the weaker Conjecture 1′, b_λ ≤ max(c_λ, 2^{−M/2})^L, which would give the same counts. That is open, tested on every shape at M = 8 and on some at M = 16.
- **The channel to senders.** Theorem 3 assumes ideal channels. Ordinary ML-KEM encryption without erasure does not give adaptive security for a sender corrupted after it posts. The repair is to seal each mask share with a random-oracle pad of the KEM secret, with no tag inside; the prototype in `../pq-shuffle-rs` does this. PROOF Corollary 4 proves it in the random-oracle model, for classical queries only. That proof has had no second reader. The prototype still claims static corruption for the whole protocol, because of its preprocessing.
- **Readers.** `REFEREE.md` read the mixing bound and the protocol theorem, `SECOND-READER.md` the elementary proof in PROOF §9, `READER-3.md` the protocol theorem and the prior art. Their corrections are folded in.

**What is new here,** as far as the readers' searches show [REFEREE §6; READER-3 §1; PROOF §8]:
- the hybrid schedule, one relabelled butterfly pass followed by uniform public matchings, with its table of explicit layer counts;
- writing down that almost every perfect-matching network of logarithmic depth mixes all items, which follows from published work;
- an elementary proof of that for every even M ≥ 8.

What is not new: the architecture is AsynchroMix's (eprint 2019/883). Butterfly passes are the Thorp shuffle, studied by Morris and others. The Fourier identity for public projector layers is in Anari (arXiv 2605.29566) and Mironov (arXiv 2611.03959). The factors of a matching layer, with bounds for every shape, are in Bernstein (EJP 2018, arXiv 1606.09588).

**Czumaj's open problem.** The asymptotic statement he conjectured in 2015 follows from Bernstein's analysis and the identity for public matchings. PROOF §9 records the deduction. Nothing in this report depends on it, and nobody in the field has been asked yet.

**Exact uniformity is available, at a price: construction B.** t + 1 mixers apply secret permutations in turn, each verified by a fully linear proof on the shared data and skipped if it fails. It is exact, but each mixer knows its permutation (it needs erasure and holds only against a static adversary), it takes Ω(t) sequential steps, and its preprocessing is about 30 times A's at n = 100 and over 300 times at n = 1,000 (§4). §2.2 shows that Ω(t) sequential steps are forced for any composition of known permutations.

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

**Why the factor is two.** [PROVED Theorem 1, remark 2] On each representation a matching layer acts as a projector. Given the matchings, the expected squared norm falls by the projector's normalised rank per layer. For the averaged chain it falls by the square of that. A projector is its own square, so revealing the matchings halves the exponent exactly. A butterfly pass escapes this on single items because its product of projectors is zero there, not a projector of smaller rank.

## 3. Construction A: the coin-matching mix

### 3.1 Protocol

Preprocessing, input-independent, for each epoch:
- M·ℓ random sharings [r] to serve as input masks;
- R·M/2 shared fair coins [s], each with ℓ bit-triples ([s], [v_k], [s·v_k]).

A coin costs one product and one opening. In odd characteristic: open r² for a random [r] and set s = (r/√(r²) + 1)/2 [MEMORY: Damgård et al.]. In characteristic 2: open a = r² + r and set s = r + ρ(a) for a fixed choice ρ of root [INFERRED]. The robust generation of all of it at t < n/3 is the pqtr-mpc preprocessing; its unit costs are what §3.5 uses.

Input: as in §0 step 1. This is the AsynchroMix input method [READ via L24 §5.2, quoting eprint 2019/883] and the input gate of Beerliová-Trubíniová and Hirt [READ their protocol ComputationPhase]. A sender who does not publish is absent by its own choice. A validator cannot make an honest sender's input fail, because the sender corrects up to t wrong shares, if the input phase is synchronous. An empty slot enters as a public zero, and which slots were filled is public.

Mixing: schedule P of §0 on the beacon's output: one permutation of the positions for the butterfly pass and R′ matchings. Each layer is one round of openings. The bit-triples are consumed once.

Output: M·ℓ openings, published as the list.

### 3.2 The seven properties

[PROVED Theorem 3, relative to ideal preprocessing and an ideal beacon]

- **S1 privacy.** The adversary's view is the published masked inputs, the beacon output, the posts of every opening (so the whole polynomials of the values e = d − v and of the output list) and at most t validators' shares. Given the beacon output and the list, the rest is uniform and independent of the coins. So its knowledge of the permutation is the law of the coin network given the public matchings, which is within 2^−λ of uniform on average over the beacon.
- **Adaptive corruption, without erasing shares.** No validator ever holds a coin, a permutation or a mask in the clear. A validator's whole state is shares, and the shares of any t validators can be explained for any permutation. This is the gap open-problems lists for keys that outlive an epoch [READ §C.2]; A closes it within the threshold, and *the threshold counts corruptions over all time*: if more than t members of one validator set are ever corrupted while its shares exist, that epoch's permutation is lost. Erasing used shares is a cheap further defence. Construction B and SLIDE do not close the gap: their honest mixer knows its permutation.
- **Senders corrupted after they post** are covered only with a non-committing channel for the masks. Here that is a pad H(ss, context, ct) of the KEM secret XORed to the share, with H a random oracle (PROOF Corollary 4). With it nothing is erased, and the claim is in the **random-oracle model**, against classical queries. Quantum queries are open.
- **S2 fairness.** No party influences the coins or the matchings. A beacon whose last revealer can choose among k values multiplies the advantage by at most k.
- **S3 no selective failure.** An opening is accepted when 2t + 1 posts agree on one polynomial of degree t, so t wrong or withheld posts can neither change it nor stop it. The output is exactly the coin network applied to the published inputs. [RAN `cmm.out`: n = 7, t = 2, M = 16, two-element items, 12 layers of schedule P. Corrupt validators posted garbage, withheld, or were told by the simulator every opening touching a chosen victim's item and corrupted exactly those. In all twelve runs the output was the inputs under the coin permutation.] t + 1 coordinated wrong posts can move an opened value [RAN, same file]. The threshold is exactly t, as in function release [READ research/function-release/REPORT.md §0].
- **S4 correctness** follows from at most t misbehaving. It is not publicly verifiable to outsiders beyond the posts being decodable.
- **S5.** Online there is no computational assumption. Masks reach senders over ML-KEM channels, so against an adversary that records traffic the inputs are as private as ML-KEM [READ L24 §5.2 for the same caveat]. Confidentiality of the channel is not enough for adaptively corrupted senders; see above. No other message needs a private channel: every other online message is a share of a value about to be public.
- **S6.** §3.5.
- **S7.** The item space is F^ℓ. An admission-key commitment is a 32-byte hash, so there is no invalid submission and nothing to reject. A payload that has structure (a sealed cell) would take function release's fully linear validity proof [READ research/function-release/REPORT.md §0 step 2].

Theorem 3 assumes the preprocessing. Beerliová-Trubíniová and Hirt give one with perfect security against an adaptive adversary at t < n/3 and O(n) elements per multiplication, synchronous with broadcast [READ their abstract and §2]. It was not instantiated here.

### 3.3 Liveness and timing

Each layer is one batched opening. In the batch, n − 2t values are expanded to n by a public matrix, validator i collects the shares of the i-th combination and decodes it, then sends the result to all, and everyone decodes the n results [READ Beerliová-Trubíniová–Hirt, ReconsPubl as used in ComputationPhase]. That is two message steps. In the first, validator i accepts its value when 2t + 1 of the received shares lie on one polynomial of degree t; at least t + 1 of those are honest, so it is the right one. In the second, a validator accepts the batch when n − t of the received results lie on one polynomial of degree n − 2t − 1; n − 2t of those are honest, one more than the degree. At n = 3t + 1 both thresholds are 2t + 1. The first posts to arrive may include t wrong ones and then do not decode, so a validator goes on collecting, and corrects up to a errors once it has a posts more than the threshold (PROOF §7.1). It always ends once the honest posts have arrived, so no layer needs a timeout [PROVED Theorem 3]. The simulation in `cmm.py` decodes from all n posts at once and does not exercise late honest posts. Schedule P at λ = 40 is 63 rounds, 126 message steps, after the inputs close.

### 3.4 How many layers

**Proved.** [PROVED Theorem 2 and its corollary; RAN `bound.out`]

| M | λ = 40 | λ = 64 | λ = 128 | what binds |
|---|---|---|---|---|
| 1,024 | 10 + 46 = 56 | 10 + 70 = 80 | 144 | pairs |
| 4,096 | 12 + 49 = 61 | 12 + 71 = 83 | 147 | shapes with three cells below the first row at λ = 40; pairs above |
| 16,384 | 14 + 54 = 68 | 14 + 72 = 86 | 150 | bulk shapes at λ = 40; pairs above |

- After the butterfly pass every single item is exactly uniform, and the expected χ² of a pair's positions is exactly (log₂M − 1)/M. Each uniform matching layer then multiplies it by a factor just above ¼. In the full-permutation χ², which sets the count, the pair representation's term is larger by M(M − 3)/2. That is one bit of distance per layer, and gives R′ = λ + 7 at M = 4,096 for λ ≥ 45.
- With uniform matchings only, a single item gains half a bit per layer and the count is 2·log₂M + 2λ − 2. This is tight: the formula gives 90 layers for one item to reach 2^−40 at M = 4,096, the number measured in the first version [RAN `mixing_large.out`, `spectrum.out` §4].
- The entropy floor is log₂(M!)/(M/2) layers: 21.1 at M = 4,096.
- For the order of the marginal: with uniform matchings, 1, 2, 4, 6 and 8 items need 90, 91, 92, 93 and 93 layers for 2^−40 at M = 4,096, exactly in expected χ² [RAN `spectrum.out` §4]. Order costs about one layer per doubling.

**Measured, and what the proof says about it.** [RAN `mixing_exact.out`, `mixing_large.out`, `mixing_korder.out`] The first version used butterfly passes only and measured a burn-in of log₂M layers followed by 1.15–1.25 bits per layer on marginals of up to four items, fitted as log₂M + λ/1.15: 47 layers at λ = 40 and 68 at λ = 64. The exact pair term for that schedule gives 48 and 66 layers, so the fit was measuring pairs correctly. Beyond pairs the proof credits a whole butterfly pass with one layer (Lemma 7), which is why it cannot cover that schedule. Conjecture 1′, which is open, would give 60 and 72 layers.

**The literature.**
- Czumaj: almost every switching network of depth c·log n almost randomly permutes any (1 − ε)n elements, with distance O(n^−c₁) and unspecified constants; an explicit network of depth O(log²n) for all n elements; the case ε = 0 at logarithmic depth is his central open problem (PROOF §9 says what follows from published work) [READ STOC 2015, Theorems 3.5, 3.6, 1.1 and conclusion; proofs not read].
- Bernstein (EJP 2018, arXiv 1606.09588): the same layer with the matching hidden; mixing in at most log_{4/3}M steps for large M, and bounds on every factor c_λ [READER-3: read].
- Swap-or-not: with the round keys revealed, q of N cards are within (2N^{3/2}/(r+2))·((q+N)/2N)^{r/2+1} after r rounds [READ Hoang–Morris–Rogaway, Theorem 3 and its proof]. The proof conditions each card on the trajectories of the earlier ones, which is why it gives nothing at q = N. Mix-and-cut repairs that at Θ(log²N − log N·log ε) rounds [READ eprint 2013/560 §2]; its constants give about 4,600 rounds at N = 4,096 and ε = 2^−40.
- Delayed path coupling (Czumaj, Kanarek, Kutyłowski, Loryś, SODA 1999) [REFEREE: statements read]: O(log n) layers when the matchings are hidden randomness (Theorem 2.1); for almost every fixed sequence of matchings, 0–1 inputs only (Theorem 2.3).
- The Thorp shuffle, which is butterfly passes without relabelling: O(log³M) steps (Morris 2013, arXiv 0912.2759), and Θ(log M) with constant 1,600 in an OpenAI preprint of 26 September 2026 [REFEREE: abstract and introduction read, proof not checked]. Neither gives an explicit error at our sizes. Partial decks: Morris, Rogaway and Stegers, CRYPTO 2009, Theorem 1.
- Random public pairs instead of matchings: Anari (arXiv 2605.29566) and Mironov (arXiv 2611.03959), who proves 2M·ln M + O(M) switches for the full permutation given the public schedule. The identity of our Theorem 1 for projector layers is in both.

### 3.5 Cost and optimisation

Unit costs per validator, in field elements [READ research/function-release/cost_model.py header]: random sharing 1.5; product 2.2–4.0; robust batched opening 2n/(t + 1) ≈ 6 sent and as many received [READ Beerliová-Trubíniová–Hirt: "opening ℓ = n − (2t + 1) values is O(n²)"].

Per switch on an item of ℓ elements: preprocessing is one coin (sharing, product, opening) and ℓ bit-products (sharing and product each); online is ℓ openings.

**1. The field.** The mixing bound and the security proof do not depend on the field. Shamir sharing needs more than n points. So GF(2⁸) serves n ≤ 255 and GF(2¹⁰) n ≤ 1,023, and a 256-bit item is 32 or 26 elements. Bytes follow the item's bits, not the element size; what a small field saves is the coin, which is one element instead of eight bytes, and the padding of 256 bits to five 61-bit elements. Schedule P at λ = 40 goes from 28–39 MB of preprocessing and 31 MB online to 16–24 MB and 24 MB [RAN `costs.out`]. The preprocessing's own consistency checks must then run in an extension field; that is not costed. The simulation still uses GF(2⁶¹ − 1).

**2. Layers per round.** [INFERRED; not simulated] s consecutive butterfly layers act on closed blocks of 2^s positions as one permutation matrix Q whose entries are products of coins. Preprocess [Q] and [Q·v]; online, open x − v once per element and compute Q(x − v) + [Q·v]. Per position per s layers this costs (s − 1)·2^{s−1} extra products for Q, independent of the item length, and the same bit-products as before; online openings fall by s/2. The first version of this report charged 4^s·ℓ products for Q·v, which was wrong by a large factor. With s = 4: one round per four layers, half the online bytes, at most 13 % more preprocessing.
- Uniform matchings do not fuse: the union of a few random matchings is connected. So schedule P fuses only its pass (54 rounds instead of 63).
- Butterfly passes only, fused by four, is 17 rounds and 12.5 MB online at λ = 40. The layer count is unproved and needs Conjecture 1′.

**3. Silent-OLE preprocessing.** [READ research/silent-ole-keygen/REPORT.md §0, §4.3–4.4; arithmetic INFERRED] That prototype makes products inside an additive committee from short seeds and hands values to all validators through double sharings, at about 1.3 elements per value per validator. Used here, every correlated value (the coin, each v, each s·v) would be handed over that way, with no product protocol among the validators.
- Preprocessing traffic for schedule P at λ = 40 would be about 11 MB, against 16–24 MB: a third to a half less.
- The price: the preprocessing is no longer information-theoretic (quasi-abelian syndrome decoding); seed generation without a dealer is not built there; the expansion is 0.13 s per key per partner unoptimised, and a shuffle needs the correlations of roughly 470 keys, which is about half an hour per committee member; its hand-over is at degree 2f, and ours must be at degree f.
- Verdict: a real but secondary saving. The small field gives the same order of saving with no new assumption. Not adopted.

**4. Packed sharing.** [INFERRED; design only] Pack k items per sharing at degree t_p + k − 1. A switch multiplies a packed coin by a public vector slot by slot, which raises the degree to t_p + 2k − 2, and decoding with t errors needs n ≥ t_p + 2k − 1 + 2t. So t_p = n − 2t − 2k + 1, and switch costs divide by about k.
- n = 100: k = 2 gives privacy against 31, k = 4 against 27, k = 8 against 19.
- n = 1,000: k = 8 gives 319, k = 16 gives 303, k = 32 gives 271.
- Slots must stay aligned between the two sharings a layer pairs. A butterfly pass can be laid out so (two repackings per pass). A uniform matching cannot without repacking every layer, which costs more than it saves.
- Verdict: usable only with butterfly passes, so only under the unproved Conjecture 1′, and it trades privacy threshold for bytes. At n = 1,000 the trade is mild (303 of 1,000 for a sixteenth of the bytes). Not adopted in the proved design.

**Costs, per validator, M = 4,096, 32-byte items.** [RAN `costs.out`]

| schedule | n, field | λ | layers | rounds | preprocessing | online |
|---|---|---|---|---|---|---|
| P, proved | 100, GF(2⁸) | 40 | 61 | 63 | 16–24 MB | 24 MB |
| P, proved | 100, GF(2⁸) | 64 | 83 | 85 | 22–32 MB | 33 MB |
| P, proved | 1,000, GF(2¹⁰) | 40 | 61 | 63 | 17–24 MB | 25 MB |
| P, proved | 1,000, GF(2¹⁰) | 64 | 83 | 85 | 23–33 MB | 34 MB |
| P, pass fused by 4 | 100, GF(2⁸) | 40 | 61 | 54 | 16–24 MB | 22 MB |
| U, proved | 100, GF(2⁸) | 40 | 102 | 104 | 27–39 MB | 40 MB |
| H, unproved (needs Conjecture 1′), fused by 4 | 100, GF(2⁸) | 40 | 60 | 17 | 16–26 MB | 12.5 MB |
| H, unproved (needs Conjecture 1′), fused by 4 | 100, GF(2⁸) | 64 | 72 | 20 | 19–31 MB | 15 MB |
| H, unproved (needs Conjecture 1′), fused by 4 | 1,000, GF(2¹⁰) | 40 | 60 | 17 | 18–28 MB | 13 MB |

Other sizes for schedule P at n = 100: M = 1,024 is 4–5 MB and 6 MB at λ = 40; M = 16,384 is 72–105 MB and 109 MB.

Local work is O(R·M·ℓ) field operations: negligible.

### 3.6 Relation to AsynchroMix

The architecture is AsynchroMix's: Lu et al., "HoneyBadgerMPC and AsynchroMix", CCS 2019, eprint 2019/883.

The arithmetic shape is the same: Shamir at t < n/3, coin switches, robust openings, asynchronous online. There are four differences.
1. The network is one relabelled butterfly pass followed by uniformly random matchings, all public and from the beacon, not a fixed log²M butterfly. Its depth is 61 layers for a proved 2^−40 at M = 4,096, and log₂M + λ + 7 for λ ≥ 45, against log₂²M = 144 with no stated error.
2. The substrate is information-theoretic post-quantum (the pqtr-mpc preprocessing). AsynchroMix's as built uses pairing or discrete-log commitments [READ via L24 §5.2].
3. Validity is made vacuous by the choice of item space.
4. The analysis is of the distance given the public matchings, which is the one that matters, and its single-item and pair terms are exact.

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
- **Costs.** 102 sequential rounds at n = 100 and 1,002 at n = 1,000. Preprocessing is 0.73–0.85 GB per validator at n = 100 and 7.2–8.4 GB at n = 1,000, in GF(2⁶¹ − 1) [RAN `costs.out`].
- **Static adversary.** An honest mixer's π_j must be erased. An adversary that corrupts it later learns everything that mixer hid.
- **Synchrony.** Skipping a silent mixer needs a timeout, so its liveness assumption is synchrony.

Use B where exactness is required and n is small. Do not use it for the validator set.

## 5. Other directions, with verdicts

1. **Set reveal without a shuffle.** The output list may be published sorted, so only the multiset must come out. All variants are quadratic somewhere, so the verdict is no for M = 4,096 [INFERRED].
   - *Power sums, DiceMix in shares* [READ eprint 2016/824 abstract via L24]: each sender shares (x, x², …, x^M), the validators add and reveal, and Newton's identities give the set. Each sender uploads M elements per validator, which is M² per validator: 670 MB at 32 B.
   - *Tensor one-hot write*: the sender shares e₂ ⊗ x with √M′ entries, and the validators compute Σᵢ e₁ᵢ·(e₂ ⊗ x)ᵢ as one matrix Beaver product. That is O(M^{1.5}·ℓ) communication (about 21 MB) in two rounds, with O(M²·ℓ) local work. Sender-chosen slots collide, though, and every remedy reintroduces what L24 rejects: retries are linkable, and content-addressed slots can be flooded by the adversary [READ L24 §2.2 items 4, 6].
   - The public symmetric-polynomial shuffle of Kim–Kim–Cheon (eprint 2012/301) is the encrypted cousin [READ abstract].
2. **Sort by value (canonical order).** An oblivious sort of the items themselves reveals exactly the multiset: there is no randomness and no uniformity question, S2 is vacuous and S3 is trivial. But it needs 64-bit secure comparisons in an odd–even merge network, about 139,000 comparators at M = 4,096. That is about 36·10⁶ products and 500 rounds, more than twenty times A [INFERRED]. Senders can also grind their own position, which matters for cells and not for keys. Verdict: no.
3. **Sort by random keys.** This is exact with rejection on ties (§2.1), at the same comparison cost as item 2. Verdict: no.
4. **Replicated or CNF groups permuting in turn.** Exponential, by §2.2. Verdict: no.
5. **Commutative masks, SRA-style.** The mask must be a keyed pseudorandom permutation applied pointwise, so that it commutes with the permutation. MPC evaluation of one costs tens of rounds per mixer. A group action (CSIDH) gives the 1979 mental-poker shape, but its quantum security is disputed and its correctness proofs are cut-and-choose [MEMORY]. Verdict: no.
6. **A STARK-verified decryption mix-net.** This is where the 2018-era verifiable-shuffle line survives with hashes only. Each validator is a hop; items are onions of ML-KEM layers; each hop proves "outputs are a permutation of my decryptions" in a STARK, whose grand product over a field is sound.
   - *What it gains:* privacy holds against n − 1 if every validator is a hop, and correctness is publicly verifiable.
   - *What it costs:* 1,088 B per layer per item (about 109 kB per item with 100 hops) [READ via L24 §2.1, Outfox]; n sequential hops, each proving about 4,096 decryptions; and guaranteed output needs every hop's key escrowed at threshold for the case it goes silent.
   - *Verdict:* a different point, privacy beyond the threshold at about a hundred times the bytes. Worth keeping as the option above the threshold, not as the mint.
7. **Sender-chosen chains of instances** (open-problems C.4 item 2). Unchanged. A is what each instance would run.

## 6. Sealed cells per batch

A and B both cost in proportion to L. At L = 1.5 kB, schedule P at M = 4,096 and λ = 40 is 0.7–1.0 GB of preprocessing and 1.1 GB online per validator per batch [RAN `costs.out`]. I found no way to move the payload outside the shuffle that does not link it to its sender: a public ciphertext with only its key shuffled is linked by the ciphertext itself [INFERRED]. So open-problems' item 5, "shuffle less", stands. Shuffle 32-byte admission keys once per epoch with A, and admit cells under them [READ L24 §5.2–5.3].

## 7. Open problems and next experiments

1. **Conjecture 1′**: b_λ ≤ max(c_λ, 2^{−M/2})^L for a butterfly pass, in PROOF's notation. The stronger b_λ ≤ c_λ^L of the first version is false from M = 16 on. Conjecture 1′ is what separates 63 rounds from 17, and it would allow packed sharing. First steps: every shape at M = 16; a proof at three items, where the values are known numerically (PROOF §5).
2. **The preprocessing at n = 100 with guaranteed output**: coins, bit-products, masks, in GF(2⁸) with checks in an extension. The unit costs are assumed from pqtr-mpc, not measured for this use. This is now the main gap between the design and a system.
3. **A second reader for PROOF Corollary 4** (the pad channel), and its version for quantum queries. Then ask Czumaj, Bernstein and Mironov about PROOF §9.
4. **A Rust prototype** of A on the pqtr-mpc substrate at n = 100, M = 4,096: measure bytes and wall time against the model's 63 rounds and roughly 45 MB.
5. **The asymptotic form of Theorem 2.** The bound is evaluated numerically at three sizes. The worst counting term needs about 43, 49 and 55 layers at M = 1,024, 4,096 and 16,384, which is growth like 3·log₂M; a closed form was not derived. PROOF §9 has asymptotic statements, with constants too large for these sizes.
6. **Beacon grinding**: the factor k of §3.2 is a worst case; what a last revealer's choice is really worth was not computed.

## 8. What I read and what I did not

Read:
- open-problems.md §C in full; L24 §2, §5.2;
- SLIDE: abstract, introduction, contributions;
- the shuffle survey 2507.01487, by grep only;
- Hoang–Morris–Rogaway (swap-or-not), Theorem 3 and its proof in full;
- Morris–Rogaway eprint 2013/560 §2;
- Czumaj STOC 2015: abstract, the statements of Theorems 1.1, 3.4–3.7 and the conclusion; no proofs;
- Beerliová-Trubíniová–Hirt 2008: abstract, model, and the computation phase;
- Chase–Ghosh–Poburinnaya eprint 2019/1340, abstract and introduction lines;
- Kim–Kim–Cheon eprint 2012/301, abstract;
- function-release REPORT §0 and cost_model.py; silent-ole-keygen REPORT §0–§4.4.

Not read by this lane: the delayed path coupling paper beyond its abstract; Damgård–Nielsen 2007; Karuta beyond what open-problems quotes; anything after 2015 on Czumaj's open problem. The referee read some of the later work; `REFEREE.md` §6 and `READER-3.md` §1.7 say what and how far.

## Files

- `PROOF.md`: the identity, the lemmas, the bound, the withdrawn and the open conjecture, the protocol theorem, what is new, and the asymptotic statement for almost every network.
- `REFEREE.md`, `SECOND-READER.md`, `READER-3.md`: the three readings. Each describes the version it read; where they differ from `PROOF.md`, `PROOF.md` is later.
- `spectrum.py`, `.out`: exact checks of PROOF.md at small M (identity at M = 4, 6, 8; butterfly factors at M = 8; every lemma on every partition of M ≤ 20 or 24; marginals by formula at M = 256 and 4,096).
- `bound.py`, `.out`: the layer counts of Theorem 2 at M = 1,024, 4,096, 16,384.
- `costs.py`, `.out`: the cost model.
- `cmm.py`, `.out`: construction A share by share on schedule P, with four adversaries and the threshold-tightness check.
- `field.py`: GF(2⁶¹ − 1), Shamir, Berlekamp–Welch.
- `mixing_exact.py`, `.out`: exact TV over S_M, M ≤ 8, for five network families; the dyadic obstruction.
- `mixing_large.py`, `.out`: one-item marginals at M = 4,096 and pair marginals at M = 256 and 1,024, for fixed public matchings.
- `mixing_korder.py`, `.out`: k-item marginals, k ≤ 4 at M = 32, k ≤ 3 at M = 128.
- `pit.py`, `.out`: construction B's exact uniformity, the multiset check, and the single-helper leak.
