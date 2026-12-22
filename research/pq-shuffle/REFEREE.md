# Referee report on PROOF.md (coin-matching mix)

22 December 2026. Referees `PROOF.md` at commit 91bb93c. I read the proof first and formed the checks below before reading `REPORT.md` or any script. All numbers marked [RAN] come from my own scripts, which share no code with the lane's; the one exception is stated. Tags: [READ] read in the source, [ABS] abstract, introduction or documentation only.

## 0. Verdict

- **Theorem 1, Lemmas 2–8 and Theorem 2 are correct.** The tabulated layer counts are right: 56/80/144, 61/83/147 and 68/86/150 for schedule P, and 98/146/274, 102/150/278 and 106/154/282 for uniform matchings.
- **Conjecture 1 is false**, first at M = 16, on the shape (2⁸), by a factor of 174. The factor grows without bound. Every entry labelled "if Conjecture 1 holds" is therefore unsupported as stated. A weaker conjecture, which survives my tests, would give the same counts (§3).
- **Three statements need correcting.**
  1. "R = log₂M + λ + 7 for λ ≥ 43" holds only for λ ≥ 45. At 43 and 44 the bound needs one layer more.
  2. The pair *marginal* does not have the χ² that the text gives it. The conclusion about χ² arguments survives, for another reason.
  3. In Theorem 3, "wait for n − t posts" does not allow decoding against t wrong posts at n = 3t + 1.
- **The method is not new. The matching-layer evaluation probably is.** For projector layers, Theorem 1 is already in Anari (May 2026) and, in collision form, in Mironov (November 2026).
- **The lane undersells one thing.** Its Lemmas 4, 5 and 8 imply that uniformly random perfect-matching networks of depth O(log M) mix the *whole* permutation for almost every network. That is the statement Czumaj conjectured in 2015. A short derivation is in §5. It needs its own independent reader before anyone claims it.

## 1. Claim by claim

| Claim | Verdict |
|---|---|
| Security quantity E_τ TV_τ, Jensen direction, χ² → TV | correct |
| Theorem 1 (identity) | correct |
| Equation (2), k-item marginals | correct |
| "The pair marginal has exactly this expected χ²" (§4, Pairs) | **incorrect**; conclusion survives |
| Lemma 2 (Kostka), projector remark | correct |
| Lemma 3 | correct |
| Lemma 4 (first-row bound) | correct for every shape |
| Lemma 5 (sequential bound) | correct for every shape |
| Lemma 6 (butterfly on items and pairs) | correct, exact |
| Lemma 7 | correct |
| Lemma 8 | correct |
| Theorem 2 (a), (b) | correct |
| Corollary table | correct, all 18 counts |
| "R = log₂M + λ + 7 for λ ≥ 43" | **incorrect** at λ = 43 and 44; true from 45 |
| U = 2·log₂M + 2λ − 2 | correct at the nine tabulated points; not a formula for all M (§2) |
| U tight for single items | correct, in TV as well as in χ² |
| Conjecture 1 | **false** |
| "61 to about 59" with exact three-cell factors (§5 item 2) | 60 by my computation, not 59 |
| Czumaj remark | right to be cautious; the model is his exactly (§5) |
| Theorem 3 | correct in the synchronous reading; one incorrect step and one gap (§4) |

### Theorem 1
- **Conditioning.** τ is independent of the coins, so given τ the law is a product of fixed transforms. The adversary sees τ, so its advantage is at most E_τ TV_τ. Averaging the *law* over τ first would give a smaller number and answer a different question. The text says so.
- **Schur step.** E_τ[ρ(τ)Aρ(τ)*] is scalar with trace tr A. Peeling rounds from the inside is valid because the τ_t are independent. After T rounds, E tr(P̂P̂*) = f_λ·Πβ_t, and Plancherel supplies the second f_λ.
- **First power.** For a projector Π, ‖Π‖²_F = rank Π, so β = rank/f_λ, once per layer. The matching-averaged chain has transform β·I and χ² with β².
- **Brute force** [RAN], exact integers, all matchings and all coins. The formula equals the enumerated E χ² *as a rational number* in every case:

| schedule | M | cases | last case: E χ² | E TV | ½√(E χ²) |
|---|---|---|---|---|---|
| matchings only | 4 | R = 1..6, all 3^(R−1) sequences | 0.07485 | 0.0885 | 0.1368 |
| matchings only | 6 | R = 1..4, all 15^(R−1) | 1.7925 | 0.4136 | 0.6694 |
| matchings only | 8 | R = 1..3, all 105^(R−1) | 43.914 | 0.9569 | 3.3134 |
| pass + R′ matchings | 4 | R′ = 0, 1, 2 | 0.125 | 0.1481 | 0.1768 |
| pass + R′ matchings | 8 | R′ = 0, 1, 2 | 0.54445 | 0.2481 | 0.3689 |

(The first matching, or the pass, is fixed by symmetry. The butterfly β's at M = 8 come from my own Murnaghan–Nakayama code.)

### The pair sentence
By (2) the pair marginal has E χ² = f₂·b₂·c₂^{R′} = ((L−1)/M)·c₂^{R′}. The quantity in the text, ((M−3)(L−1)/2)·c₂^{R′}, is f₂²·b₂·c₂^{R′}: the exact contribution of the representation (M−2, 2) to the χ² of the *full permutation*. It is larger by f₂ = M(M−3)/2, about 2²³ at M = 4,096.

**Fix:** "This is an exact term of the full expected χ², and all terms are non-negative. So no bound of the form ½√(E χ²) for the full permutation can go below it." This does not rule out a better bound on TV by another route, for example a truncated χ² or an L1 argument. "No χ² argument can do better" should be narrowed to this one.

### Lemmas 4 and 5, extreme shapes
- *One column:* Lemma 5 has a = b = 1 and content ratio −1, so the bound is 0, which is the true value.
- *Hooks:* b = 1, and N counts sets with b₁ ≥ 2. Fine.
- *Two rows, near-rectangular:* for (n, n), a = b = j, and N is the ballot number. Fine.
- *Lemma 4 for a ≥ n* uses N(M, j, j) ≤ N(M, j, b), in the right direction.
- *Lemma 5:* every κ with c^λ_{νκ} ≠ 0 is dominated by the shape named, and content sum is monotone in dominance. The product includes the factor at m = M. Correct.
- *Lemma 4's count formula* is a correct split at the b-th B step.

### Lemma 6
I re-derived it: the law q_D, Σq² = (1 + 2^−h)/M, and the count M·2^h of ordered pairs. The result b_{(M−2,2)} = 2(L−1)/(M²(M−3)) and the two zeros agree with exact values at M = 4 (1/8) and M = 8 (1/80), and with matrix computations at M = 16.

**New exact data for three cells** [RAN]. With b the pass factor:

| shape | f_λ·b_λ·M² | checked at |
|---|---|---|
| (M−3, 3) | 2L(L−3) | M = 8, 16, 32, 64 |
| (M−3, 2, 1) | (L−1)(L−2)/2 | M = 8, 16, 32 |
| (M−3, 1, 1, 1) | 0 | M = 8, 16, 32 |

These are fits to computed values, not proofs. With them, and a finer grid in λ₂ (ratio 1.02), λ = 40 at M = 4,096 needs 60 layers.

## 2. Independent table

[RAN] My own evaluation: log₂ factorials by cumulative summation in extended precision (no log-gamma), my own grid code. "Margin" is log₂ of the bound on TV at the stated count, then at one layer fewer.

| M | λ | P = L + R′ | margin | pair term alone | U | margin | lane |
|---|---|---|---|---|---|---|---|
| 1,024 | 40 | 10 + 46 = 56 | −40.80 / −39.73 | 56 | 98 | −40.07 / −39.57 | same |
| 1,024 | 64 | 80 | −64.87 / −63.87 | 80 | 146 | −64.10 / −63.60 | same |
| 1,024 | 128 | 144 | −128.82 / −127.82 | 144 | 274 | −128.19 / −127.69 | same |
| 4,096 | 40 | 12 + 49 = 61 | −41.11 / see below | 59 | 102 | −40.02 / −39.52 | same |
| 4,096 | 64 | 83 | −64.76 / −63.76 | 83 | 150 | −64.03 / −63.53 | same |
| 4,096 | 128 | 147 | −128.75 / −127.75 | 147 | 278 | −128.05 / −127.55 | same |
| 16,384 | 40 | 14 + 54 = 68 | −40.83 / fails (bulk) | 62 | 106 | −40.00 / −39.50 | same |
| 16,384 | 64 | 86 | −64.65 / −63.65 | 86 | 154 | −64.01 / −63.51 | same |
| 16,384 | 128 | 150 | −128.64 / −127.64 | 150 | 282 | −128.01 / −127.51 | same |

- **Grid sensitivity at λ = 40.** Where the bulk binds, the count depends on the λ₂ grid. At M = 16,384 the lane's grid gives 68; a grid of the same ratio, rounded differently, gives 69. At M = 4,096 one fewer layer fails by the bulk on the lane's grid (bound 2^+7.3) and by three-cell shapes on a finer grid (2^−39.65). The theorem is valid for any grid, so 61 and 68 stand. The write-up should state the grid.
- **The formula's threshold.** At M = 4,096 the bound needs:

| λ | 40, 41 | 42 | 43 | 44 | 45 | 46 | 47 |
|---|---|---|---|---|---|---|---|
| layers | 61 | 62 | **63** | **64** | 64 | 65 | 66 |
| log₂M + λ + 7 | 59, 60 | 61 | 62 | 63 | 64 | 65 | 66 |

  This is the one place I ran the lane's `bound.py`: it also returns R′ = 51 and 52 at λ = 43 and 44, so the sentence disagrees with its own code. "log₂M + 49 below that" is likewise wrong at 42, 43 and 44.
- **Single items under U** [RAN]. Simulating exact one-item laws at M = 4,096, the mean TV is a steady 0.36 bits below ½√(E χ²) from 20 to 92 layers. So half a bit per layer is the true TV rate for one item, and 90 layers is right.
- **Growth with M.** The bulk needs 43.3, 49.0 and 55.0 layers at the three sizes. My numerical estimate of its leading constant in this proof is about 3.3·log₂M. At fixed λ and large enough M the bulk therefore overtakes both λ + log₂M and 2·log₂M + 2λ − 2. Neither formula should be quoted without its range of M.

## 3. Conjecture 1 is false

**Counterexample.** λ = (2ⁿ), two columns of length n.
- c_λ = 1/f_λ, since K_{(2ⁿ),(2ⁿ)} = 1, and f_λ = Cat(n) = C(2n, n)/(n+1).
- ρ_λ is the sign twist of (n, n). Up to that twist, the invariant vector of a matching layer is the product of n singlets along the matching. Two consecutive butterfly matchings form n/2 four-cycles, so their singlet states have squared overlap 2^−n.
- The pass is a product of L rank-one projectors, so b_λ = 2^{−n(L−1)}/Cat(n).
- Hence **b_λ/c_λ^L = (Cat(n)/2ⁿ)^{L−1}**.

At M = 8 this is (14/16)² = 0.7656. That is exactly the "largest ratio 0.77" in `spectrum.out`, which makes M = 8 the last size at which the conjecture survives. At M = 16 it is (1430/256)³ = 174.3. I confirmed that value without the formula, by multiplying the four 12,870-dimensional layer matrices [RAN]. At M = 4,096 it is about 2^22337.

**Why it had to be close.** Distinct coin settings of a pass give distinct permutations, so Σ_λ f_λ² b_λ = M!·2^{−nL} exactly. Conjecture 1 asked every shape to do at least as well as c_λ^L, whose Plancherel average is at least this. Shapes with c_λ below 2^−n had no room.

**A repair that survives.** *Conjecture 1′:* b_λ ≤ max(c_λ, 2^−n)^L.
- It holds on all shapes at M = 8; at M = 16 on every two-row shape, the three-cell shapes and (2⁸). The largest ratio is 0.77 at M = 8 and 0.46 at M = 16.
- It would give the same counts (60/72/120 at M = 4,096). The extra term is at most M!·2^{−nLp}, below 2^−50000 at four passes.
- This is evidence from very small sizes, and the first conjecture also passed at M = 8. I would not cost a system on it. The 17-round, 12.5 MB variant in REPORT should be labelled unproved, with the conjecture as first stated refuted.

## 4. Theorem 3

**The mixing theorem is used correctly.** Inputs are fixed before τ, and coins are independent of τ and of the inputs. The rest of the view, given (τ, output list, corrupt inputs), has a law that does not depend on the coins. The two worlds then differ only in P_τ against U, averaged over τ. Theorem 2 bounds the TV of the whole permutation, so it covers any inputs, including inputs chosen by the adversary.

**Incorrect: waiting for n − t posts.** With n = 3t + 1, a set of n − t = 2t + 1 posts may contain t wrong ones. Unique decoding at degree t with t errors needs 3t + 1 posts. "At most t wrong or missing" is true only if every honest post is awaited, which is synchrony.
- *Fix:* online error correction. Wait until some degree-t polynomial agrees with 2t + 1 received posts. It is then correct, because t + 1 of those are honest, and it is eventually found.
- *Consequence:* "in a fixed number of rounds" becomes "eventually, in a fixed number of asynchronous rounds". REPORT §3.3 ("each needing n − t replies") needs the same change.

**Gap: the simulated view is too small.** The proof lists the opened *values* and the corrupt validators' shares. The adversary also sees every honest share of each opened value, hence whole polynomials, and a corrupt sender sees the whole polynomial of its mask r_i. The claim is still true:
- Take any set T of t validators containing the corrupt ones. A degree-t sharing is determined by its secret and its shares at T, and the shares at T are uniform and independent of the secret.
- Every opened polynomial is a public linear combination of preprocessed ones, so it is determined by the T-shares and its opened constant.
- So the full view is a function of uniform T-shares, the uniform values e and c_i, the output list, and the corrupt senders' data. This handles adaptivity and corrupt senders together. The proof should say this in place of "these constraints are consistent".

**Too pessimistic: a predictable beacon.** §7.3 says that a beacon known before the inputs close breaks unbiasedness for later inputs. It does not. E_τ TV_τ bounds the whole permutation given τ, for any inputs that depend on τ. Only *influence* over τ costs anything, and the factor k for k choices is right.

**Assumed, as the text says:** the preprocessing, its composition with the online phase, agreement on the posted inputs, and the channels.

## 5. Czumaj's open problem

**His model** [READ: definitions, Theorems 3.4–3.7, final comments]. A network is a sequence of perfect matchings, and each matched pair is swapped by a fair coin. "Almost every" means all but an O(n^−2) fraction of sequences. The distance is that of the output law for the *fixed* network. So:
- *Random public matchings against a fixed network* is not a real difference. Theorem 2(a) bounds the average over networks of the distance given the network. By Markov, E TV ≤ δ gives TV ≤ √δ for all but a √δ fraction.
- He proves (1 − ε)n elements at depth O(log n). His central open problem, which he conjectures true, is all n elements.
- His paper distinguishes this from his work with Kutyłowski (2000), where the matchings are extra hidden randomness.
- SODA 1999 [READ: statements]: Theorem 2.1 is the hidden-matching chain. Theorem 2.3 is for almost every fixed sequence, but for 0–1 inputs only.
- Swap-or-not [READ: Theorem 3 and the start of its proof]: conditional on public keys, as here, but its bound is vacuous at q = N.

**What the lane may claim today.** At M = 1,024, 4,096 and 16,384, explicit depth for explicit distance. Three sizes are not an answer to an asymptotic question.

**What its lemmas give.** *Proposition (mine; not independently read).* For even M ≥ 8, s ≥ 0 and R ≥ 150·(log₂M + s) independent uniform public matchings, E χ² ≤ 2^−2s.

*Proof.* Let j = M − λ₁.
1. *j = 1.* The term is (M−1)²c₁^R ≤ M²·2^−R.
2. *2 ≤ j ≤ n/2.* Let d be the number of matched pairs lying inside a uniform j-subset.
   - T(n, j)/C(M, j) = 2^−j·E[4^d], because a pattern with j − 2d singly-hit pairs is counted 2^{j−2d} times in C(M, j).
   - E[C(d, i)] ≤ (j²/4n)^i/i!, so E[4^d] ≤ exp(3j²/4n) ≤ e^{3j/8}.
   - N(M, j, b) ≥ (2/3)·C(M, j).
   - Lemma 4 then gives c_λ ≤ 1.5·2^{−0.458j} ≤ 2^{−j/7}. By Lemma 8 the mass at j is at most M^{2j}, so these shapes contribute at most Σ_j (M²·2^{−R/7})^j.
3. *j > n/2, so a = λ₁ < 3M/4.* In Lemma 5 with b = a, the content sum is at most (a−1)m/2, so ρ ≤ a/m. For the at least M/16 values of m in [7M/8, M], each factor is at most ½(1 + 6/7) = 13/14. So c_λ ≤ (13/14)^{M/16} ≤ 2^{−M/150}, and these shapes contribute at most M!·2^{−MR/150} ≤ (M!/M^M)·2^{−sM}.

The three parts sum to at most 2^−2s. ∎

Both shape inequalities also hold exactly on every partition of M = 8, 12, …, 28 [RAN]. Taking s = C·log₂M gives: all but an M^−2 fraction of networks of depth O(log M) are within M^−2 of uniform on *all* M elements. The constant 150 is crude.

If this stands, it is an affirmative answer to Czumaj's conjecture in his own model. Before saying so, get a second independent proof-read, and a literature search by someone in the field (§6 records mine). He also asks for an *explicit* log-depth network. This says nothing about that.

## 6. Prior art

**(1) The Thorp shuffle.** The identification is exact. One Thorp shuffle on 2^L cards is a coin layer on the pairs differing in one fixed bit, followed by a rotation of the position bits. After L shuffles the rotations cancel, so L Thorp shuffles are one butterfly pass, up to the order in which bits are taken. Passes repeated *without* relabelling are exactly the Thorp shuffle.

| result | layers, M = 2^L | source |
|---|---|---|
| Morris 2005/2008 | O(L⁴⁴) | [ABS, via Mironov] |
| Montenegro–Tetali 2006 | O(L²⁹) | [ABS, via OpenAI] |
| Morris 2009 | O(L⁴), any even size | [ABS] |
| Morris 2013 | O(L³) | [ABS] |
| Jiang, arXiv 2610.18884, October 2026 | about 5.15·L^{5/3} | [ABS] |
| OpenAI preprint, 26 September 2026 | Θ(L); TV → 0 after 1600·L; lower bound 2L − O(1) | [ABS and its Lean scope note] |
| partial decks: Morris–Rogaway–Stegers 2009; Czumaj–Vöcking 2014 | M^{1−1/r} cards in O(rL); any fixed fraction in O(L²) | [ABS, via later papers] |

- **The butterfly conjecture against this.** 60 layers at M = 4,096 and λ = 40 would be 5·L, with an explicit error. The best proved full-deck constant I found is 1600·L, asymptotic, with no stated rate at finite size. So the conjectured statement is far stronger in constants than anything known for Thorp. It is not stronger in order any more: before September 2026 it would have been.
- **What relabelling changes.** It makes Theorem 1 apply. Each pass contributes a scalar b_λ, and p passes give Σf²b^p exactly. Without it the transform is a matrix power, and pairs that one pass treats badly are treated the same way by the next. The relabelled chain is a *different* chain, so results do not transfer automatically in either direction.
- **A usable link.** The OpenAI scope note states that one sweep has operator norm at most f_λ^−c for an absolute c > 0. That gives b_λ ≤ f_λ^−2c, hence O(log M) mixing of relabelled passes, with no useful constant. I did not check that preprint.

**(2) Uniform matchings with coins.**
- *The identity.* Anari, arXiv 2605.29566, proof of Theorem 3 [READ]: conditional on random public transpositions, E‖μ̂(λ)‖² = d_λ·α_λ^R, by Schur's lemma and the projector property, with the first power. That is Theorem 1 for projector layers. Mironov, arXiv 2611.03959, Lemma 2.1 [READ], has the equivalent collision form and explains the same factor of two. Theorem 1's extension to arbitrary relabelled gadgets is a short step, and I did not find it stated.
- *The chain.* Mironov proves 2n·ln n + O(n) switches with a cutoff for random *pairs*, and log depth by scheduling them in parallel. His table lists random *perfect matchings* as known only for a fixed fraction of the cards, citing Czumaj 2015. With matchings hidden, O(log n) is SODA 1999, Theorem 2.1.
- *So log-depth public networks for the whole permutation already exist* (Mironov, Anari), drawn from another distribution. What I did not find is the uniform-perfect-matching case.
- *The Kostka evaluation.* β = K_{λ,(2ⁿ)}/f_λ is Young's rule, textbook once the identity is there. I did not find Lemmas 4 and 5, or an explicit finite-size table, elsewhere. The character approach is Diaconis–Shahshahani's.

**(3) AsynchroMix** (Lu et al., CCS 2019, eprint 2019/883) [READ: §4 system model, §5.1; the rest by search]. It already has Shamir sharing at t < n/3, coin switches from preprocessed secret random bits, one multiplication per switch, robust batched openings, masked client inputs, an asynchronous online phase, and reuse of one selection bit across a long message.

*What the coin-matching mix adds:*
- A public relabelling, and uniform matchings after the first pass.
- A proved, explicit error for the whole permutation given everything public. AsynchroMix says "nearly uniform", citing Czumaj–Vöcking for log k butterfly iterations. As later papers describe it, that result covers only a fixed fraction of the items below one, so the full-permutation claim was not supported by its citation in 2019.
- 61 layers against log₂²k = 144 at 4,096 items, for a stated 2^−40.
- A simulation argument for adaptive corruption without erasures, given ideal preprocessing. I did not find adaptive corruption discussed there.
- No discrete-log or pairing assumption, if the preprocessing is information-theoretic, and a small field.

*What it does not add:* the architecture, the switch, the threshold, the robust online phase, or the input method. It gives no preprocessing protocol, and it has no implementation at scale, where AsynchroMix has one.

**Verdict on novelty.** The construction is AsynchroMix's network with a better public schedule and a real error bound. The coin-per-pair shuffle is Thorp's, or Czumaj's random switching network. The Fourier identity for public schedules was published for transpositions in May 2026. What appears to be new is the combination of one relabelled butterfly pass, which kills single items and leaves pairs at (L−1)/M, with uniform matchings; the Kostka-ratio bounds for all shapes; the explicit finite-size counts that follow; and, if §5 holds, full-permutation mixing of almost every log-depth perfect-matching network. My search was a few web queries and the papers named here, so "appears" is meant literally.

## 7. What may be stated as a theorem

**Yes, now:**
- Theorem 1, citing Anari and Mironov for the projector case.
- Lemmas 2–8.
- Theorem 2, with the tabulated counts at the three sizes and the grid stated.
- Theorem 3, after the two repairs in §4, relative to the ideal preprocessing and beacon.

**With a changed statement:**
- "log₂M + λ + 7 at M = 4,096 for λ ≥ 45".
- The optimality remark, restricted to bounds through the full expected χ².

**Not as a theorem:**
- Conjecture 1 (false), and any count or cost that rests on it.
- Conjecture 1′ and the three-cell formulas (numerical evidence only).
- The answer to Czumaj's problem, until §5 has been read by someone other than me.
