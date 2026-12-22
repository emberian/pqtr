# Second reading: the argument on Czumaj's question

22 December 2026. Read: `PROOF.md` §9 (commit 56b7fa9) with its Theorem 1 and Lemmas 2, 4, 5, 8, and `REFEREE.md` §5. I wrote my own code and used none of the lane's or the referee's. Tags: [READ] read in the source, [ABS] abstract or a later paper's description only, [RAN] computed here, [MINE] derived here and read by nobody else.

## Verdict

**Correct. No repair is needed.** Every step holds, the three ranges cover every shape, and the constant 150 follows. The statement proved is the one Czumaj conjectured, in his model, for all even M ≥ 8.

**It should not be presented as a deep new theorem.** I found no paper that states it. But it follows in about ten lines from published results: the shared-schedule identity (Anari, Mironov, both 2026) and the uniform character bound of Müller and Schlage-Puchta (2003). The derivation is below. What the lane adds is an elementary proof with an explicit constant that holds for every even M ≥ 8.

## 1. The theorem that may be stated

**Theorem.** Let M ≥ 8 be even, s ≥ 0, R ≥ 150·(log₂M + s). Let N = (m₁, …, m_R) be independent uniform perfect matchings of the M positions. Let P_N be the law of the permutation when each pair of each m_t is swapped by its own fair coin and N is fixed. Then E_N χ²(P_N, U) ≤ 2^(−2s), so E_N TV(P_N, U) ≤ ½·2^(−s).

**Corollary (Czumaj's question).** For all c₁, c₂ > 0, all but a ½·M^(−c₂) fraction of the networks of depth R ≥ 150·(1 + c₁ + c₂)·log₂M satisfy TV(P_N, U) ≤ M^(−c₁) on all M elements.

*Proof of the corollary.* Take s = (c₁ + c₂)·log₂M. By Markov, Pr[TV > M^(−c₁)] ≤ ½·M^(−c₁−c₂)·M^(c₁). With c₂ = 2 this is depth 150·(c₁ + 3)·log₂M, as in PROOF §9.

**Why this is his question** [READ: his §1.1, footnote 2, Theorems 3.4–3.7, final comments].
- *Model.* His networks are the sequences of d perfect matchings. "Almost every" is a fraction of those sequences, so it is the uniform product measure used here.
- *Fraction.* His convention is all but O(n^(−2)), and he notes that any n^(−c) would do. The corollary gives any power.
- *Distance.* His is total variation at most O(n^(−c₁)), with the depth constant depending on c₁. The corollary has the same order of quantifiers.
- *Network fixed, coins random.* P_N is the law given N. The average is taken over the distance, not over the law.
- *Inputs.* A bound on the whole permutation covers every input at once, so one good network serves all inputs.
- *Every depth above the threshold.* The bound is monotone in R, because each factor is at most 1.

It says nothing about his second request, an explicit network of logarithmic depth. The case M < 8 is irrelevant to the asymptotic claim.

**Order.** Depth O(log M) is optimal: R layers give at most 2^(RM/2) permutations, so any network needs at least 2·log₂M − O(1) layers.

## 2. The steps

| Step | Finding |
|---|---|
| Theorem 1 (E χ² = Σ f_λ² c_λ^R) | Correct. Checked as an exact rational identity for R = 1..40 at M = 4, 6, 8 [RAN]. |
| Lemma 2 (c_λ = K/f_λ) | Correct (Young's rule). |
| Lemma 4 | Correct. The filling argument is valid in every column, including columns beyond λ₂. No violation on any shape at M = 8, 12, …, 32, 40 [RAN]. |
| Lemma 5 | Correct. Each κ inside λ is dominated by the named shape, and content sum is monotone in dominance. No violation at the same sizes [RAN]. |
| Lemma 8 | Correct. The mass at first row M − j is at most C(M,j)²·j! ≤ M^(2j). |
| Part 1, j = 1 | c₁ = (n−1)/(2n−1) < ½. Correct. |
| Part 2, 2 ≤ j ≤ n/2 | T/C(M,j) = 2^(−j)·E[4^d] is right. E[C(d,i)] ≤ (j²/4n)^i/i! is right. The ballot factor 1 − j/(M−j+1) is at least 2/3 for j ≤ M/4. So c_λ ≤ 1.5·2^(−0.458j), and this is at most 2^(−j/7) once j ≥ 1.86, so j = 2 is covered. |
| Part 3, j > n/2 | (a−1)/(m−1) ≤ a/m < (3/4)/(7/8) = 6/7. There are ⌊M/16⌋ + 1 ≥ M/16 usable values of m, all above a. Every other factor is at most 1. |
| The constant | (13/14)^(1/16) = 2^(−1/149.66), so 150 is enough, with almost nothing to spare. Only Part 3 needs it. Part 2 would hold with a far smaller constant. |
| The sum | At most M^(−148)·2^(−150s) + 2·M^(−38)·2^(−42s) + (M!/M^M)·2^(−sM), with M!/M^M ≤ 0.0024 for M ≥ 8. Below 2^(−2s). |

**Coverage.** j = 1, 2 ≤ j ≤ n/2 and j > n/2 are all the nontrivial shapes. No shape falls between the ranges.

**Extreme shapes.**
- *Sign.* One layer of fair coins is even or odd with probability ½ each, so its sign transform is 0 and c = 0. The network has no parity obstruction.
- *Long first column.* c_λ = 0 exactly when λ has more than n rows, since each of the n symbols appears at most once in a column. This removes the whole neighbourhood of the sign shape.
- *Balanced shapes.* f_λ² may be near M!. Part 3 charges all of them together against M!, not one at a time, so the number of partitions never enters.

## 3. Numbers [RAN]

I enumerated all partitions of M up to 64 (1,741,630 at M = 64). K came from adding horizontal 2-strips in exact integers and f from the hook formula. The identity Σ f_λK_λ = M!/2ⁿ held exactly at each size. The sums were then taken in double precision through logarithms.

Least R that brings S = Σ_{λ≠(M)} f_λ²c_λ^R under the threshold, and least R for the resulting bound ½√S on E TV:

| M | S ≤ 1/M | ½√S ≤ 1/M | S ≤ 2^−40 | ½√S ≤ 2^−40 | S ≤ 1/M, shapes with j > n/2 only | S ≤ 1/M from the three-part estimate |
|---|---|---|---|---|---|---|
| 8 | 8 | 9 | 38 | 69 | 6 | 344 |
| 12 | 10 | 11 | 42 | 75 | 8 | 406 |
| 16 | 11 | 13 | 44 | 79 | 9 | 453 |
| 20 | 13 | 15 | 45 | 81 | 9 | 491 |
| 24 | 13 | 16 | 47 | 82 | 10 | 523 |
| 32 | 15 | 18 | 48 | 84 | 10 | 575 |
| 40 | 16 | 19 | 49 | 86 | 11 | 617 |
| 48 | 17 | 20 | 50 | 87 | 11 | 652 |
| 56 | 17 | 21 | 51 | 88 | 11 | 682 |
| 64 | 18 | 22 | 51 | 88 | 11 | 708 |

- **Growth.** It is logarithmic. S ≤ 1/M needs about 3·log₂M layers and ½√S ≤ 1/M about 4·log₂M − 2. At M = 64 these are 18 and 22. At the larger sizes the single-item term (M−1)²c₁^R sets both. For a fixed threshold that term gives 2·log₂M plus a constant.
- **Slack.** The two shape inequalities of the proof hold on every partition at all ten sizes. The smallest margin is a factor 2^1.45 for c_λ ≤ 2^(−j/7) and 2^2.17 for the (13/14)^(M/16) bound, both at M = 8. Using Lemmas 4 and 5 shape by shape, instead of the three-part estimate, gives 28 at M = 40 where the truth is 16 and the estimate gives 617. So 150 is a loss in the estimate, not in the lemmas.
- **At protocol sizes** the three-part estimate gives 1,586 layers for S ≤ 2^−40 at M = 4,096. It is useful only as an asymptotic statement.

**Brute force** over all networks (first matching fixed by symmetry):

| M | R | E TV | E χ² | ½√(E χ²) |
|---|---|---|---|---|
| 4 | 4 | 0.2037 | 0.3611 | 0.3005 |
| 4 | 7 | 0.0588 | 0.0354 | 0.0940 |
| 6 | 3 | 0.7127 | 5.6000 | 1.1832 |
| 6 | 5 | 0.2391 | 0.6141 | 0.3918 |
| 8 | 3 | 0.9569 | 43.9143 | 3.3134 |
| 8 | 4 | 0.7524 | 9.1298 | 1.5108 |

E χ² agrees with the formula in every case, and E TV is below ½√(E χ²).

## 4. Prior art

**The claim as a corollary** [MINE, from READ statements].
1. *Identity.* Let D be the product of two runs of the same network with independent coins, one inverted. Averaged over the network, D has the law of the R-layer walk whose matchings are hidden. So E_N χ² = M!·Pr[hidden walk returns to the identity] − 1, which is Σ f_λ²c_λ^R. This is Mironov's Lemma 2.1 and equation (5) in Anari's proof of Theorem 3, with a matching in place of a transposition.
2. *The factor.* c_λ is the mean of χ_λ(2^k 1^(M−2k))/f_λ with k ~ Bin(n, ½).
3. *Character bound.* Theorem 1 of Müller and Schlage-Puchta gives, for large M and any fixed q < 1/30, |χ_λ(σ)|/f_λ ≤ f_λ^(−q·ln(M/f)/ln M), where f is the number of fixed points of σ. (If f = 0 the exponent may be taken as −q, and their bound is better.) Here f = M − 2k, and ln(M/f) ≥ k/n.
4. *Average over k.* Put t = q·ln f_λ/(n·ln M). Then t ≤ 1, because ln f_λ ≤ ½·ln M! ≤ n·ln M. So c_λ ≤ ((1 + e^(−t))/2)ⁿ ≤ e^(−3tn/8) = f_λ^(−3q/(8 ln M)).
5. *Sum.* If R ≥ (8/(3q))·(2 + a)·ln M, then Σ f_λ²c_λ^R ≤ Σ_{f_λ>1} f_λ^(−a) = O(M^(−a)) by Liebeck and Shalev. The sign shape contributes 0.

This gives depth O(log M) with an error of any fixed power, for M large enough. The later bound of Olesker-Taylor, Teyssier and Thévenin (their Theorem 1.2, q → ½) improves the constant: for S → 0 it gives about 10.7·ln M ≈ 7.4·log₂M layers, asymptotically.

**What I found in print.**

| Source | What it has |
|---|---|
| Czumaj, STOC 2015 [READ] | (1 − ε)n elements at O(log n) depth. All n is the "central open problem", conjectured true. |
| Czumaj, Kanarek, Kutyłowski, Loryś, SODA 1999 [READ: statements] | Full permutation in O(log n) rounds with hidden matchings (Theorem 2.1). For almost every fixed sequence, 0–1 inputs only (Theorem 2.3). A TV bound on the hidden walk does not by itself give the return probability needed above. |
| Anari, arXiv 2605.29566 [READ: §1, Theorem 3 and its proof] | The identity, for public random transpositions. No perfect-matching statement. |
| Mironov, arXiv 2611.03959 [READ: §1, tables] | Random pairs, 2n ln n + O(n) switches. Its table lists random perfect matchings as known only for a fixed fraction of the cards, citing Czumaj. |
| OpenAI, Thorp shuffle, September 2026 [READ: introduction] | Θ(log n) for the butterfly network on 2^d cards. That is one explicit log-depth network for the full permutation, so it bears on Czumaj's *second* request. It is not a statement about almost every network. |
| Shmalo, Zenodo 24257131, November 2026 [READ in part] | Uses Czumaj's 0–1 theorem for random matching networks. Does not claim the full permutation. |
| Platnick and Anand, arXiv 2612.25892, 16 December 2026 [READ: introduction] | Adjacent swaps. For unrestricted wiring it still cites Czumaj at O(log² n) depth. |

I also read the titles of the 32 works OpenAlex lists as citing Czumaj 2015 and ran a few web searches. None states the result.

**Finding.** Not published as far as I could find. It is a corollary of known results that nobody appears to have written down. The explicit constant, the validity for all M ≥ 8 and the elementary proof (Lemmas 4, 5 and 8) appear new. The search was short. Before a public claim, ask Czumaj, and one of the authors of the character bounds, whether they know it.

**Suggested wording.** "Czumaj conjectured in 2015 that almost every switching network of logarithmic depth generates an almost uniform permutation of all n elements. We note that this follows from the shared-schedule identity of Anari and Mironov together with known character bounds, and give an elementary proof with an explicit constant: depth 150·(c₁ + 3)·log₂n suffices for error n^(−c₁) on all but a ½·n^(−2) fraction of networks, for every even n ≥ 8."

## 5. Limits of this reading

- Theorem 2(b), the butterfly lemmas and the protocol were not checked here. §9 does not use them.
- The corollary route in §4 relies on published theorems whose statements I read and whose proofs I did not.
- The numerical checks stop at M = 64. The proof does not depend on them.
