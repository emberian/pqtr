# The coin-matching mix: mixing bound and security statement

22 December 2026. Companion to `REPORT.md`. Tags as there: [READ], [RAN], [INFERRED].

Status of each part:
- Theorem 1 and Lemmas 2–8 are proved here in full. The proofs use standard facts of the representation theory of the symmetric group, named where used.
- Theorem 2 combines them. Its layer counts at M = 1,024, 4,096 and 16,384 are computed by `bound.py` in floating point [RAN `bound.out`].
- Every identity and lemma was also checked exactly at small M [RAN `spectrum.out`, §6].
- Conjecture 1 of the first version is **withdrawn**: it is false from M = 16 on (§3.2). A weaker Conjecture 1′ replaces it and is open.
- Theorem 3 (the protocol) is proved relative to an ideal preprocessing functionality, an ideal beacon, agreement on the posted inputs, and **ideal** private channels to senders. §7.3 replaces the ideal channels.
- Who has read what. The referee (`REFEREE.md`) read §§1–7 and recomputed the table. The second reader (`SECOND-READER.md`) checked the elementary proof in §9, which the referee wrote, and found nothing to repair. The third reader (`READER-3.md`) traced §9 to published work and repaired Theorem 3; the referee has checked both and applied them here. Corollary 4 in §7.3 (real channels, random-oracle model) was written by the referee and has had no second reader.
- §7.3 was rewritten on 22 December for the channel the Rust build now uses (the sender encapsulates to the validators' long-term keys; an answer carries a tag). §7.4, on openings that send part of the codeword first, is new on the same day. Both were then refereed once, against the code (`REFEREE-2.md`): Corollary 4 lacked two terms (the binding of the request's Merkle root and the unforgeability of the sender's one-time signature) and has them now; Lemma 9(b) was false for the output opening as first built, because senders could choose their items after the check's coefficients, and the check's hash now covers the earlier openings, in the code and here; the remark on the "Signed tensor densities" preprint in §3.2 misdescribed the quantity that preprint bounds. The repairs have had no reader.
- §8 says what is new and what is not. §9 is mostly a corollary of published work, and says so.
- §10 (22 December, later) carries §§1–7 to layers that permute blocks of B positions: Theorem B1 and Lemmas B1–B10 with proofs, Theorem B2 with an independent recount in exact integers (29 layers at M = 4,096, B = 4, for 2^−40, one fewer than the horizon note, by the exact three-item factor of the pass, Lemma B10), Theorem 3′ for block tuples, the sampler of S₄ that the Rust build uses, and the exact values for Lemma W at j ≤ 4 with the reason it does not give 15 layers. Nobody else has read §10.

## Concordance with the preprint

The preprint "Shuffling Shamir Shares with Public Matchings" (v0.1.0) numbers its results with one counter and uses the
field's terms. This document keeps its own numbers and its working vocabulary.

| Here | Preprint |
|---|---|
| Theorem 1 (identity) | Theorem 1 |
| Lemmas 2 and 3 (matching layer; exact values for j ≤ 2) | Lemma 2 |
| Lemmas 4 and 5 (first-row and sequential bounds) | Lemmas 3 and 4 |
| Lemmas 6 and 7 (the pass) | Lemma 5 |
| Lemma 8 (mass) | Lemma 6 |
| Theorem 2 (the bound) | Theorem 7 |
| Lemma 9 (§7.4) | Lemma 8 |
| Theorem 3 (protocol) | Theorem 9 |
| Corollary 4 (§7.3) | Corollary 10 |
| Conjecture 1′ | Conjecture 11 |
| §9.1 | Corollary 12 |
| §9.2 | Proposition 13 |

| Word here | Word in the preprint |
|---|---|
| coin | control bit |
| post | message, published share |
| the close | input deadline |
| carriers | systematic positions |
| majority opening; systematic opening | optimistic reconstruction on n − t symbols; on the systematic symbols |
| opening | reconstruction |
| silent | withholding its messages |
| seal | KEM ciphertext |
| board | broadcast channel |
| G (the coefficients' oracle); Hash″; round | Expand; Hash′; index ι |
| ρ (repetitions); λ (target exponent) | ω; κ |

## 0. Results

**The schedule that is proved (schedule P).** One butterfly pass relabelled by a uniform public permutation (log₂M layers), then R′ layers each on a fresh uniformly random public matching. Every matched pair is swapped by its own secret fair coin.

**Theorem 2, at M = 4,096.** The adversary's advantage at telling the permutation from a uniform one, given all the public matchings, is at most 2^−λ with

| λ | schedule P, proved | uniform matchings only, proved | butterfly passes only, **not proved** |
|---|---|---|---|
| 40 | 12 + 49 = **61 layers** | 102 | 60, if Conjecture 1′ holds |
| 64 | 12 + 71 = **83 layers** | 150 | 72, if Conjecture 1′ holds |
| 128 | 12 + 135 = **147 layers** | 278 | 120, if Conjecture 1′ holds |

At M = 4,096, R = log₂M + λ + 7 for λ ≥ 45. Below that the terms beyond pairs take over: 61 layers at λ = 40 and 41, then 62, 63 and 64 at λ = 42, 43 and 44. The first report's design value was 2·log₂M + λ (64 and 88) for butterfly passes only, on measurements; the proved schedule needs fewer layers than that value.

**What is not proved.** For the first report's schedule, butterfly passes only, the method gives the exact contribution of single items and of pairs and nothing useful beyond pairs. Conjecture 1′ would close it. It is open, and the evidence for it is at M = 8 and 16 only.

## 1. Setting

- M = 2n = 2^L positions. A permutation acts on positions. S_M is the symmetric group; U is its uniform distribution.
- A **matching layer** on a perfect matching m swaps each pair of m with an independent fair coin. Its permutation is uniform on the group H_m generated by the n transpositions of m; H_m ≅ (Z/2)^n. H = H_{m₀} for the fixed matching m₀ = {{0,1},{2,3},…}.
- A **butterfly pass** is L matching layers in order; layer k = 0, …, L−1 uses the matching e_k that pairs positions differing exactly in bit k. Write u for its permutation and ν_B for the law of u.
- A **round** is a pair (ν, τ): a fixed law ν on S_M, called the gadget, and a public relabelling τ ∈ S_M. The round applies g = τ u τ⁻¹ with u ~ ν. A matching layer on a uniformly random matching is the round (uniform on H, τ uniform). A relabelled butterfly pass is the round (ν_B, τ uniform).
- A **schedule** is a sequence of gadgets ν₁, …, ν_T. The relabellings τ = (τ₁, …, τ_T) are independent and uniform, public, and independent of the coins. The permutation is π = g_T ⋯ g₁. P_τ is its law given τ.
- Distances. TV_τ = ½ Σ_σ |P_τ(σ) − 1/M!|. χ²_τ = M!·Σ_σ (P_τ(σ) − 1/M!)² = M!·Σ_σ P_τ(σ)² − 1. By Cauchy–Schwarz TV_τ ≤ ½·√χ²_τ, and by Jensen

      E_τ TV_τ ≤ ½·√(E_τ χ²_τ).                                        (1)

- The adversary sees τ. Its advantage at distinguishing π from a uniform permutation, by any test, is at most E_τ TV_τ. This is the quantity bounded throughout. It is not the distance of the law averaged over τ, which is smaller.
- Irreducible representations of S_M are indexed by partitions λ ⊢ M; ρ_λ is unitary, f_λ its dimension, χ_λ its character. j(λ) = M − λ₁ is the number of cells below the first row, and λ* = (λ₂, λ₃, …) ⊢ j. For a law ν, ν̂(λ) = Σ_σ ν(σ)ρ_λ(σ).

## 2. The identity

**Theorem 1.** For a schedule ν₁, …, ν_T with independent uniform public relabellings,

    E_τ χ²_τ = Σ_{λ ⊢ M, λ ≠ (M)} f_λ² · Π_{t=1}^{T} β_t(λ),     β_t(λ) = ‖ν̂_t(λ)‖²_F / f_λ,

where ‖·‖_F is the Frobenius norm. For layers that are projectors this identity is known: it is in the proof of Theorem 3 of Anari (arXiv 2605.29566), for random public transpositions, and in collision form in Lemma 2.1 of Mironov (arXiv 2611.03959). Equivalently β_t(λ) = E[χ_λ(u·u′⁻¹)]/f_λ for u, u′ independent with law ν_t.

*Proof.* By the Plancherel formula for S_M, M!·Σ_σ P(σ)² = Σ_λ f_λ·tr(P̂(λ)P̂(λ)*). The transform of a convolution is the product of transforms, and round t has transform A_t = ρ_λ(τ_t) ν̂_t(λ) ρ_λ(τ_t)*. So P̂_τ(λ) = A_T ⋯ A₁ and

    tr(P̂_τ P̂_τ*) = tr(A_T ⋯ A₂ (A₁A₁*) A₂* ⋯ A_T*).

Take the expectation over τ₁ first. E_{τ₁}[A₁A₁*] = E[ρ_λ(τ₁) ν̂₁ν̂₁* ρ_λ(τ₁)*] commutes with every ρ_λ(σ), so by Schur's lemma it is a scalar; its trace is tr(ν̂₁ν̂₁*) = ‖ν̂₁(λ)‖²_F; hence it equals β₁(λ)·I. The remaining matrix has the same form with one round fewer. By induction E_τ tr(P̂_τP̂_τ*) = f_λ·Π_t β_t(λ). The trivial representation contributes 1, which is the −1 in χ². The second form of β: ‖ν̂‖²_F = tr(ν̂ν̂*) = Σ_{u,u′} ν(u)ν(u′)χ_λ(u u′⁻¹). ∎

Remarks.
1. The relabellings do all the work. A round that is not relabelled is not covered: for fixed matchings the transforms do not average to scalars.
2. For a gadget that is the uniform law on a subgroup G, ν̂(λ) is the orthogonal projector onto the G-invariants of ρ_λ, so β(λ) = dim(ρ_λ^G)/f_λ. The averaged chain would square this factor; conditioned on the relabellings it enters to the first power, because a projector is its own square. This is why public uniform matchings gain half a bit of distance per layer where the hidden-matching chain gains one (REPORT §2.3 measured the factor; this is its cause).
3. The same proof gives the k-item marginal. For the positions of k chosen items, started anywhere,

       E_τ χ²_τ(k items) = Σ_{λ ≠ (M)} K_{λ,(M−k,1^k)} · f_λ · Π_t β_t(λ),                (2)

   with K the Kostka number, which is zero unless j(λ) ≤ k. (The law lives in the permutation module of the Young subgroup S_{M−k}, where ρ_λ has multiplicity K_{λ,(M−k,1^k)}, and the point mass has squared norm K·f_λ/|X| in the λ-part.)

## 3. The factors

### 3.1 A matching layer

The numbers c_λ are known objects. They are the eigenvalues ψ_λ, at p = ½, of the involution walk of M. Bernstein, "A random walk on the symmetric group generated by random involutions", Electron. J. Probab. 23 (2018), arXiv 1606.09588. Her walk picks a uniform perfect matching and keeps each pair with probability 1 − p; at p = ½ it is our layer with the matching *hidden*. She bounds every shape by a two-row one: c_λ ≤ c_{(M−i, i)} for λ₁ = M − i ≥ n (her Lemma 6), and c_λ ≤ c_{(n, n)} for λ′₁ ≤ λ₁ < n (her Theorem 7). Lemmas 4 and 5 below are different bounds on the same quantities. The third reader finds that her bounds can replace them at almost no loss: the same counts at M = 1,024, and one layer more at M = 4,096, λ = 40 (`READER-3.md` §1.2). Her monotonicity lemma, c_{(M−i, i)} decreasing in i (Lemma 5), fails at M = 4, where c_{(3,1)} = ⅓ and c_{(2,2)} = ½. Her induction starts at 2 and has to start at 6; nothing asymptotic changes.

**Lemma 2.** For the uniform law on H, β(λ) = c_λ := K_{λ,(2^n)}/f_λ, where K_{λ,(2^n)} is the number of semistandard tableaux of shape λ in which each of 1, …, n occurs twice. Equivalently c_λ is the probability that a uniform standard tableau of shape λ has no descent at any odd position 1, 3, …, M−1.

*Proof.* By remark 2, β = dim(ρ_λ^H)/f_λ. By Frobenius reciprocity dim ρ_λ^H is the multiplicity of ρ_λ in the permutation representation on S_M/H, and H is the Young subgroup of type (2^n), so Young's rule gives K_{λ,(2^n)}. Standardising a semistandard tableau of content (2^n) gives a standard tableau in which 2i sits weakly above 2i−1 for every i, and conversely. ∎

**Lemma 3 (exact values for j ≤ 2).**

| λ | f_λ | c_λ |
|---|---|---|
| (M−1, 1) | M − 1 | (n−1)/(2n−1) |
| (M−2, 2) | M(M−3)/2 | (n−1)/(2(2n−3)) |
| (M−2, 1, 1) | (M−1)(M−2)/2 | (n−2)/(2(2n−1)) |

*Proof.* Count H-orbits. On positions: n. On unordered pairs: n matched pairs and C(n,2) orbits of four. On ordered pairs: n and n(n−1). The permutation modules decompose as 1 + (M−1,1); 1 + (M−1,1) + (M−2,2); 1 + 2(M−1,1) + (M−2,2) + (M−2,1,1). Subtract. ∎

**Lemma 4 (first-row bound).** Let j = M − λ₁ ≥ 1, a = λ₁ and b = λ₂. Then

    c_λ ≤ T(n, j) / N(M, j, b),

where T(n, j) is the coefficient of x^j in (1 + x + x²)^n and N(M, j, b) is the number of j-subsets B = {b₁ < ⋯ < b_j} of {1, …, M} with b_c ≥ 2c for c = 1, …, b. Explicitly

    N(M, j, b) = Σ_{k=b}^{a} [(k−b+2)/(k+1)]·C(k+b−1, b−1)·C(M−k−b, a−k),

N is non-increasing in b, and N(M, j, j) = C(M, j) − C(M, j−1) when j ≤ n.

*Proof.* *Numerator.* In a semistandard tableau of shape λ and content (2^n), rows 2, 3, … form a semistandard tableau of shape λ* whose content β satisfies β_i ∈ {0,1,2} and Σβ_i = j, and the first row is the rest of the multiset in order. So K_{λ,(2^n)} ≤ Σ_β K_{λ*,β}. There are T(n, j) such β, and K_{λ*,β} ≤ f_{λ*} because standardisation is injective.

*Denominator.* Take B counted by N and a standard tableau of shape λ* on the entries B. Put the complement of B in the first row in increasing order. Rows increase, and columns increase below row 2. In column c ≤ b, the entry of row 2 is at least b_c, the c-th smallest element of B, and b_c ≥ 2c means at least c elements of the complement are smaller than b_c, so the c-th smallest of the complement, which is the entry of row 1, is smaller. The result is a standard tableau of shape λ, and distinct choices give distinct tableaux. So f_λ ≥ f_{λ*}·N(M, j, b).

*The count.* Read 1, …, M as a path, a step N for an element outside B and a step B for one inside. The condition says that the path has at least as many N as B up to and including its b-th B. Split by the number k of N steps before the b-th B step: the part before it is a ballot path with k steps N and b−1 steps B, of which there are (k−b+2)/(k+1)·C(k+b−1, b−1), and the part after it is free. For b = j ≤ n this is the ballot number C(M,j) − C(M,j−1). ∎

**Lemma 5 (sequential bound).** Let λ₁ ≤ a and λ₂ ≤ b. Then

    c_λ ≤ Π_{m ∈ {M, M−2, …}, m > a} ½·(1 + ρ_{a,b}(m)),

where ρ_{a,b}(m) = r((a, b, …, b, s)) for the partition of m with first row a, then rows of length b, then a remainder s < b, and r(κ) = (sum of the contents of κ)/C(|κ|, 2).

*Proof.* Let D_k be the number of standard tableaux of shape λ with no descent at 1, 3, …, 2k−1. D₀ = f_λ and D_n = K_{λ,(2^n)}. A tableau counted by D_k consists of a tableau of some shape ν ⊢ 2k on the entries up to 2k, with no odd descent, and a standard filling of the skew shape λ/ν; the descent at 2k+1 depends only on the two smallest entries of that filling. So

    D_{k+1} = Σ_ν K_{ν,(2^k)} · #{standard fillings of λ/ν whose two smallest entries are not a descent}.

That count is ⟨s_{λ/ν}, h₂h₁^{m−2}⟩ with m = M − 2k, and s_{λ/ν} = Σ_κ c^λ_{νκ}s_κ (Littlewood–Richardson), so it equals Σ_κ c^λ_{νκ}·K_{κ,(2,1^{m−2})}. K_{κ,(2,1^{m−2})} is the dimension of the invariants of one transposition in ρ_κ, which is f_κ(1 + r(κ))/2 with r(κ) = χ_κ(transposition)/f_κ, and Frobenius's formula gives r(κ) as the content sum over C(m,2). A coefficient c^λ_{νκ} is non-zero only if κ ⊆ λ, so κ₁ ≤ a and κ_i ≤ b for i ≥ 2. The content sum increases when a cell moves to a higher row, so among such κ it is largest at the one named in the statement, for m > a; for m ≤ a the single row is allowed and the factor is 1. Hence D_{k+1} ≤ ½(1 + ρ_{a,b}(M−2k))·D_k. ∎

Lemma 4 is sharp for long first rows (2^−j to within a factor 1 + O(j²/M)). Lemma 5 is the useful one for short first rows, where it gives close to 2^−n.

### 3.2 A butterfly pass

One butterfly pass is exactly L = log₂M steps of the Thorp shuffle, up to the order of the bits: a Thorp step is a coin layer on one bit followed by a rotation of the position bits, and L rotations cancel. Passes repeated without relabelling are the Thorp shuffle (§8). The relabelled chain used here is a different chain.

**Lemma 6 (the pass on single items and pairs).** For the butterfly gadget ν_B write b_λ = β(λ). Then

    b_{(M−1,1)} = 0,     b_{(M−2,1,1)} = 0,     b_{(M−2,2)} = 2(L−1) / (M²(M−3)).

*Proof.* *One item.* At layer k the item's position has bit k replaced by a fair coin. After the pass its position is uniform, whatever its start. So ν̂_B vanishes on the permutation module of positions minus the constants, which is (M−1,1).

*Two items.* Let them start at x ≠ y, D = x ⊕ y, and let h be the index of the highest set bit of D. At layer k the two are in the same matched pair exactly when their positions differ in bit k only; then one coin moves both and their difference stays e_k. Otherwise two independent coins act, and bit k of the difference becomes uniform and independent. For k < h the difference still has bit h set, so they are not paired. At k = h they are paired exactly when the k lower bits of the difference, by now uniform, are all zero. For k > h bit k of the difference is zero, so they are not paired. Hence the first item's final position is uniform, and independently the final difference δ has the law

    q_D(δ) = 1/M        if the bits of δ below h are not all zero,
           = 2/M        if they are all zero and bit h of δ is 1,
           = 0          if they are all zero and bit h of δ is 0.

So Σ_δ q_D(δ)² = (1 + 2^−h)/M.

*The two modules.* Let Q be the transition matrix of ordered pairs. ‖Q‖²_F = Σ_{(x,y)} Σ_a Σ_δ (q_D(δ)/M)² = Σ_{(x,y)} (1 + 2^−h)/M². There are M·2^h ordered pairs with highest bit h, so ‖Q‖²_F = (M − 1 + L)/M. The module of ordered pairs is 1 + 2(M−1,1) + (M−2,2) + (M−2,1,1), so ‖Q‖²_F = 1 + 0 + f_{(M−2,2)}b_{(M−2,2)} + f_{(M−2,1,1)}b_{(M−2,1,1)}. The same computation for unordered pairs, whose transition probabilities are 2q_D(δ)/M, gives again (M − 1 + L)/M, and that module is 1 + (M−1,1) + (M−2,2). Subtracting, f_{(M−2,2)}b_{(M−2,2)} = (L−1)/M and b_{(M−2,1,1)} = 0. ∎

**Lemma 7.** b_λ ≤ c_λ for every λ.

*Proof.* ν̂_B(λ) = Π_{L−1} ⋯ Π₀ with Π_k the projector onto the invariants of H_{e_k}. Each has rank K_{λ,(2^n)} and operator norm 1, so ‖ν̂_B‖²_F ≤ ‖Π₀‖²_F = K_{λ,(2^n)}. ∎

Lemma 7 credits a whole pass with one layer. It is all that is proved beyond pairs.

**Conjecture 1 (withdrawn: false).** The first version conjectured b_λ ≤ c_λ^L for every λ, having checked it at M = 8. It fails at every power of two M ≥ 16, on the shape λ = (2ⁿ), where

    b_λ / c_λ^L = (Cat(n)/2ⁿ)^{L−1},     Cat(n) = C(2n, n)/(n+1).

*Proof.* K_{λ,(2^n)} = 1 and f_λ = Cat(n), so c_λ = 1/Cat(n). The representation is the sign twist of (n, n), realised in n spins up and n down out of 2n. The invariant vector of a matching layer is there the product of n singlets along the matching. Two consecutive matchings e_k, e_{k+1} form n/2 cycles of length four, and singlet products along two perfect matchings whose union has r cycles have squared inner product 4^{r−n}, here 2^{−n}. The pass is a product of L projectors of rank one, so ‖ν̂_B‖²_F = 2^{−n(L−1)} and b_λ = 2^{−n(L−1)}/Cat(n). ∎

The ratio is (14/16)² = 0.77 at M = 8, the largest one in `spectrum.out`; (1430/256)³ = 174 at M = 16, confirmed by multiplying the layer matrices (`REFEREE.md` §3); and about 2^22337 at M = 4,096.

**Conjecture 1′ (open).** b_λ ≤ max(c_λ, 2^{−n})^L for every λ.

*What is claimed elsewhere about it.* Let B = ν̂_B(λ). The "Signed tensor densities" preprint (§8), Theorem 1.1, bounds f_λ·Tr((B*B)^r) for one fixed r and every λ. This is not the term of λ for a number of passes: B is not normal, and the term of λ for p passes **without** relabelling is f_λ·‖B^p‖²_F. It is an upper bound on that term for p = r (its Lemma 2.4: ‖B^r‖²_F ≤ Tr((B*B)^r)), and also on the relabelled term: B*B is positive semidefinite with trace f_λ·b_λ, so by Jensen's inequality for x ↦ x^r on its eigenvalues Tr((B*B)^r) ≥ f_λ·b_λ^r, that is

    f_λ²·b_λ^r ≤ f_λ·Tr((B*B)^r).

What follows for relabelled passes, if that preprint is right. Its proof of Corollary 1.2 derives from Theorem 1.1 that ‖B‖_op^{2r} ≤ f_λ^{−1/2} for every λ other than (M) and the shapes on which B vanishes, for M = 2^L large enough. Since b_λ = ‖B‖²_F/f_λ ≤ ‖B‖²_op, the relabelled term for p = 6r passes is f_λ²·b_λ^{6r} ≤ f_λ²·‖B‖_op^{12r} ≤ f_λ^{−1}, the same bound as the preprint has for 6r passes without relabelling, and Σ_λ f_λ^{−1} over those shapes tends to zero (its Lemma 2.5). So a fixed number of relabelled passes also brings E χ² to zero as M → ∞. This is the asymptotic consequence of Conjecture 1′ and not the conjecture. The number r is not explicit, "large enough" is not explicit, there is no rate, and nothing follows at M = 4,096.

What was tested:
- M = 8: every shape. Largest ratio 0.77.
- M = 16: every two-row shape, the three shapes with j = 3, and (2⁸). Largest ratio 0.46. The other shapes at M = 16 were not tested, and nothing was tested for all shapes beyond M = 8.

The first conjecture also passed at M = 8, so this is weak evidence.

### 3.3 How much mass each shape class carries

**Lemma 8.** For 1 ≤ a ≤ M and b′ ≥ 1,

    Σ_{λ₁ = a} f_λ² ≤ min( M!, C(M,a)²·(M−a)! ),
    Σ_{λ₁ = a, λ₂ ≥ b′} f_λ² ≤ C(M,a)²·(M−a)!·min( 1, C(M−a, b′)/b′! ).

*Proof.* Σ_λ f_λ² = M!. A standard tableau of shape λ is determined by the set of entries of its first row and a standard tableau of shape λ*, so f_λ ≤ C(M, λ₁)·f_{λ*}. By the Robinson–Schensted correspondence Σ_{μ ⊢ N, μ₁ ≥ b′} f_μ² is the number of permutations of N with an increasing subsequence of length b′, which is at most C(N,b′)²·(N−b′)! (choose its positions and its values). ∎

## 4. The bound

Group the shapes with j ≥ 3 as follows. For a = λ₁ ≥ n: one group. For a < n: one group for each interval (b_{i−1}, b_i] of λ₂, on a grid 1 = b₁ < b₂ < ⋯ ≤ a of ratio 1.08. For a group g let mass(g) be the bound of Lemma 8 (with b′ = b_{i−1} + 1) and Φ(g) the smaller of the bounds of Lemma 4 and Lemma 5, taken at b = b_i; for a ≥ n they are taken at their weakest, N(M, j, j) in Lemma 4 and b = a in Lemma 5. Define

    G(r) = Σ_g mass(g)·Φ(g)^r.

**Theorem 2.** Let M = 2^L.

(a) *Uniform matchings (schedule U), R layers.*

    E_τ χ²_τ = Σ_{λ ≠ (M)} f_λ² c_λ^R ≤ (M−1)²·c₁^R + f₂²·c₂^R + f₁₁²·c₁₁^R + G(R),

with the values of Lemma 3. The first equality is exact.

(b) *One relabelled butterfly pass and R′ uniform matching layers, in any order (schedule P).*

    E_τ χ²_τ = Σ_{λ ≠ (M)} f_λ² b_λ c_λ^{R′} ≤ ((M−3)(L−1)/2)·c₂^{R′} + G(R′ + 1).

In both cases E_τ TV_τ ≤ ½·√(E_τ χ²_τ).

*Proof.* Theorem 1 with Lemma 2 gives the equalities. For (a) the terms with j ≤ 2 are exact by Lemma 3 and the rest are bounded group by group with Lemmas 4, 5 and 8. For (b), Lemma 6 removes (M−1,1) and (M−2,1,1) and gives f₂²b₂ = (M−3)(L−1)/2, and Lemma 7 bounds b_λ by c_λ for j ≥ 3. ∎

**Corollary (computed).** [RAN `bound.out`] Least number of layers for which Theorem 2 gives E_τ TV_τ ≤ 2^−λ, with the ratio-1.08 grid of λ₂ in `bound.py`. All 18 counts were recomputed independently (`REFEREE.md` §2). Where the bulk binds, the count can move by one layer with the grid; the theorem holds for every grid.

| M | λ | P: L + R′ | binding term | U | entropy floor |
|---|---|---|---|---|---|
| 1,024 | 40 / 64 / 128 | 56 / 80 / 144 | pairs | 98 / 146 / 274 | 17.1 |
| 4,096 | 40 / 64 / 128 | **61 / 83 / 147** | j = 3 at λ = 40, then pairs | 102 / 150 / 278 | 21.1 |
| 16,384 | 40 / 64 / 128 | 68 / 86 / 150 | bulk at λ = 40, then pairs | 106 / 154 / 282 | 25.1 |

Reading the terms.
- **Pairs.** ((M−3)(L−1)/2)·c₂^{R′} with c₂ just above ¼. It gives R′ ≥ λ − 1 + ½·log₂((M−3)(L−1)/2), which is λ + 6.2 at M = 4,096. This is the exact contribution f₂²b₂c₂^{R′} of the pair representation (M−2, 2) to the expected χ² of the *full permutation*. The χ² of the pair marginal is smaller by the factor f₂ = M(M−3)/2: by (2) it is ((L−1)/M)·c₂^{R′}. All terms of the full expected χ² are non-negative, so no bound that goes through ½·√(E χ²) of the full permutation can give fewer layers than this term does. Other routes to the total variation are not excluded.
- **j = 3.** About (M⁶/6)·8^{−(R′+1)}. It needs R′ ≥ 2·log₂M + ⅔·λ − 2.5, which exceeds the pair term when λ is below about 6·log₂M − 26 (46 at M = 4,096). This is where Lemma 7's loss shows: the pass counts as one layer.
- **Bulk.** Shapes with first row near 0.37·M and a long second row, where neither Lemma 4 nor Lemma 5 is good. They need R′ + 1 of about 49 at M = 4,096 and 55 at 16,384, almost independently of λ. The truth for these shapes is much smaller; this is slack in the lemmas.
- **Entropy floor.** Any network needs at least log₂(M!) coins, so at least log₂(M!)/n layers.
- **U is tight in its exponent.** By (2) a single item has E χ² = (M−1)·c₁^R exactly with c₁ just below ½: uniform public matchings really gain half a bit per layer on one item. [RAN `spectrum.out` §4: the formula gives 90 layers to 2^−40 for one item at M = 4,096, the number measured in `mixing_large.out`.]

**What the theorem says about butterfly passes only.** With p passes, E χ² = Σ f_λ² b_λ^p. Lemma 6 gives the pair term exactly: ((M−3)(L−1)/2)·(2(L−1)/(M²(M−3)))^{p−1}. Each further pass multiplies it by 2^−31.5 at M = 4,096, so pairs alone need p ≥ (2λ + 44)/31.5 passes: 4 passes (48 layers) at λ = 40 and 6 passes at λ = 64 (5.5, or 66 layers, if a part pass counted). For j ≥ 3 only Lemma 7 is available, and it would need about 50 passes. Under Conjecture 1′ the bound becomes G(pL) plus the pair term plus at most M!·2^{−npL} for the shapes with c_λ < 2^{−n}, which is below 2^−50000 at M = 4,096 and p ≥ 4. That gives 5 passes (60 layers) at λ = 40, 6 passes (72 layers) at λ = 64 and 10 passes (120 layers) at λ = 128. **These counts are not proved.** They are the ones `bound.out` prints under "conditional on Conjecture 1"; the extra term does not change them. The first report's measured fit (47 and 68 layers) is what the exact pair term alone gives.

## 5. What would improve it

1. **Conjecture 1′**, or any bound that credits a pass with more than one layer for j ≥ 3 and is summable against f_λ². It would let every layer be a butterfly layer, which matters because butterfly layers fuse into rounds (REPORT §3.5) and uniform matchings do not.
2. **Exact b_λ at j = 3.** The same computation as Lemma 6 for three items. Computed values fit f_λb_λM² = 2L(L−3) for (M−3, 3) at M = 8 to 64, and (L−1)(L−2)/2 for (M−3, 2, 1) and 0 for (M−3, 1, 1, 1) at M = 8 to 32 (`REFEREE.md` §1; not proved). With them and a finer λ₂ grid the λ = 40 count at M = 4,096 goes from 61 to 60.
3. **A better bulk lemma.** One exists in spirit: c_λ = E_T[2^{−s(T)}·1{T has no vertical odd pair}] over uniform standard tableaux T, where s(T) counts the odd pairs (2i−1, 2i) that are not adjacent in a row. (Swapping the entries of such a pair is a free involution on the tableaux.) Turning this into numbers needs a tail bound on the number of row-adjacent pairs.
4. **L1 instead of L2.** Every bound here goes through χ². For pairs the χ² is exact, so the only remaining gain for schedule P is the gap between TV and ½√χ².

## 6. Checks

[RAN `spectrum.out`]
- **Theorem 1, uniform matchings.** Σ f_λ² c_λ^R equals M!·(Tᴿδ)(id) − 1 for the exact two-copy operator T on S_M at M = 4, 6, 8 and R = 1..24, to relative error 10^−7 or better.
- **Theorem 1, butterfly.** At M = 8 the law of u·u′⁻¹ was enumerated (4,096² pairs) and b_λ computed from the character table (Murnaghan–Nakayama). Σ f_λ² b_λ^p is 8.84375 at p = 1, and the mean of the exact χ² over 200 sampled relabellings is 8.84375; at p = 2 and 3 the formula gives 7.29·10^−2 and 8.48·10^−4, and 400 samples give 7.15·10^−2 and 8.58·10^−4.
- **Lemma 6.** b = 0 at (7,1) and (6,1,1); b_{(6,2)} = 1/80 = 2(L−1)/(M²(M−3)).
- **Lemma 7** at M = 8: largest b_λ/c_λ is 0.042. The largest b_λ/c_λ³ is 0.77, at (2,2,2,2); this was the only check of the withdrawn Conjecture 1.
- **Lemmas 3, 4, 5** on every partition of M = 8, 12, 16, 20 (and 24 for the one-parameter forms): no violation. The largest c_λ is (n−1)/(2n−1) each time. The count N(M, j, b) agrees with enumeration at M = 12.
- **Theorem 2(b)** at M = 8: with 12 matching layers the exact value is 2.67·10^−6 and the bound 4.63·10^−6.
- **Equation (2)** against the earlier simulations of one sampled sequence: at M = 128, k = 2, R = 50 the measured −log₂TV was 23.38 and the formula's −log₂(½√Eχ²) is 22.29; at k = 3, 22.15 against 22.00; at M = 32, k = 4, R = 60, 29.89 against 28.94.
- **Marginals at M = 256 and 4,096 for uniform matchings, exact by (2):** layers until ½√Eχ² ≤ 2^−40 are 86, 87, 88, 89, 89 for k = 1, 2, 4, 6, 8 at M = 256, and 90, 91, 92, 93, 93 at M = 4,096. The order of the marginal costs one layer per doubling of k.

`bound.py` is floating point through log-gamma. The independent recomputation used extended precision without log-gamma and gives the same counts.

## 7. The protocol

### 7.1 Model

- n validators, t < n/3. Shamir sharing at degree t over a field F with more than n elements.
- **The adversary** is unbounded and rushing. It corrupts adaptively at most t validators and any number of senders. *The limit t counts over all time*, not per epoch. Nothing is erased, so the shares of an old epoch stay on disk, and if more than t members of one validator set are ever corrupted, the permutation of that epoch is lost. Erasing used shares is worth doing as a further defence; the theorem does not need it.
- **F_prep**, the preprocessing functionality, deals to the validators degree-t sharings of: a uniform mask vector r_i ∈ F^ℓ for each of M input slots; for each switch a fair coin s ∈ {0,1} with ℓ uniform v_k and the products s·v_k. The validators corrupt at that time choose their own shares; the secrets are uniform, and so are the other shares given these. On request it hands sender i the shares of r_i.
- **F_beacon** outputs uniform public randomness, independent of the coins: one permutation and R′ matchings. In the protocol it does so after the inputs close.
- **Agreement on the inputs.** Posted inputs and the close are public events on which all honest validators agree. This needs broadcast or consensus, and it is a hybrid like the other two.
- **Timing.** The *input phase is synchronous*: the shares of its mask reach an honest sender, and its post is agreed, before the close. After the close no timing is assumed.
- **Channels.** An ideal private authenticated channel from each validator to each sender; on corruption of the sender it shows what was delivered. §7.3 replaces it. Everything else is public posts.

**Opening rule.** A validator accepts an opening when 2t + 1 of the posts it has received lie on one polynomial of degree at most t, and goes on collecting posts until that happens. *Procedure:* with 2t + 1 + a posts received, run unique decoding for up to a errors, for a = 0, …, t, and accept if the result agrees with at least 2t + 1 posts. This is inside the unique-decoding radius, since 2t + 1 + a ≥ t + 1 + 2a for a ≤ t.

**Batched openings.** To open n − 2t values at once:
1. The values are the coefficients of a polynomial of degree at most n − 2t − 1, and each validator holds a degree-t share of each of its n evaluations. The posts of the i-th evaluation go to validator i, which decodes by the opening rule and posts the result.
2. A validator accepts the batch when **n − t** of the received results lie on one polynomial of degree at most n − 2t − 1. With n − t + a results it corrects up to a errors, a ≤ t; this is again inside the radius.

At n = 3t + 1 the second threshold is 2t + 1 as well. For larger n it is not, and 2t + 1 agreeing results would not determine the batch.

**F_shuffle**, the ideal functionality, for M slots:
1. *Input.* On (input, x) from sender i while open, it stores x_i ∈ F^ℓ and tells the adversary that i has posted. The adversary supplies x_i for a corrupt i. If an honest i is corrupted before it has posted, the adversary learns x_i and may replace it.
2. *Close.* It sets x_i = 0^ℓ for every slot without an input, and publishes the set of filled slots.
3. *Output.* It draws π uniformly and gives y = (x_{π⁻¹(1)}, …, x_{π⁻¹(M)}) to the adversary. It delivers y to each honest validator when the adversary allows, but always eventually.
4. *Corruption.* When sender i is corrupted, at any time, it reveals x_i.

So who posted, and when, is leaked. In the protocol an empty slot is a public sharing of 0^ℓ. If an empty slot must be told apart from a real zero item, the item needs one more coordinate for presence. A sender that misses the close is absent; the synchronous input phase is what guarantees that no honest sender does. Without it the adversary can exclude honest senders, chosen without knowing their items.

### 7.2 Statement

**Theorem 3.** In the hybrid model of §7.1, with F_prep, F_beacon, agreement on the inputs and ideal private channels to senders, the coin-matching mix with schedule P realises F_shuffle with statistical error at most ε = ½·√(E χ²) of Theorem 2(b). It does so against an unbounded, rushing adversary that adaptively corrupts at most t < n/3 validators over all time, and any senders. No party erases anything. In detail:

1. **Privacy (S1).** The simulator gets only what F_shuffle gives the adversary, and its view is within ε of the real one. So the adversary learns about the permutation only what the published list and its own items reveal.
2. **Unbiased permutation (S2).** The output is π_τ applied to the inputs, where π_τ has the law P_τ of the network, on which no party has any influence, and E_τ‖P_τ − U‖_TV ≤ ε.
3. **Guaranteed output and no selective failure (S3).** After the close, every honest validator outputs the same list, whatever the corrupt validators do. The number of openings is fixed, and each ends once the posts of the honest validators have arrived. Every input agreed before the close is in the list exactly once.
4. **Correctness (S4).** The list is a permutation of the inputs, with 0^ℓ for each empty slot.
5. **Assumptions (S5).** None beyond the hybrids and the channels.
6. **Valid inputs (S7).** Every element of F^ℓ is a valid input; nothing is rejected.

*Proof.*

*Correctness and output.* If 2t + 1 posts lie on one polynomial of degree at most t, at least t + 1 of them come from validators that are never corrupted, and those fix it. So an accepted opening is correct, and the same for every honest validator. It is always reached, because at least n − t ≥ 2t + 1 validators are never corrupted and their posts all arrive. (The first n − t posts alone are not enough: t of them can be wrong, and correcting t errors among 2t + 1 posts is impossible.) In the second step of a batch, n − t agreeing results contain n − 2t from never-corrupted validators, one more than the degree, so they fix the batch; and n − t such results always arrive. By induction over the layers each validator's shares are shares of x after the permutation given by the coins so far: for a switch, e = (x_b − x_a) − v is opened correctly, [s·d] = e·[s] + [s·v] is a sharing of s·(x_b − x_a), and adding it to x_a and subtracting it from x_b swaps the pair exactly when s = 1. An honest sender applies the opening rule to the shares of its mask, so c_i + r_i is the value it chose. This gives 3, 4 and the first part of 2.

*The simulator.* It plays F_prep, F_beacon (it draws τ itself, or reads it if the beacon is a global one) and the honest parties.
- *Extraction.* It knows r_i for every slot. When the post c_i of a corrupt sender is agreed, it submits x_i = c_i + r_i to F_shuffle, whether or not that sender ever asked for its mask. Inputs are independent: r_i is independent of the honest masks, so a copy of an honest c_j yields an item unrelated to x_j.
- *Honest senders.* When F_shuffle reports that i has posted, it posts a uniform c_i.
- *The rest* is sampled as follows.

*The view.* The adversary sees: the posts c_i; τ; for every opened e and every output value, the honest validators' posts, hence the whole sharing polynomial and not only its value (batched openings add public linear combinations of these); the state of the validators it has corrupted; the state of the senders it has corrupted, with the whole polynomials of their masks. The claim is that, given (τ, y, the corrupt senders' inputs), this has a law that does not depend on the honest inputs or on the coins.
- c_i = x_i − r_i for an honest sender is uniform, since r_i is uniform and the adversary holds at most t shares of it.
- Each opened e = d − v is uniform and independent of everything else, since each v is uniform, used once, and never opened.
- Let C be the set corrupted when a sharing is dealt, and T ⊇ C any set of t validators. The shares at C are chosen by the adversary, the shares at T∖C are uniform, and together they are independent of the secret. Different sharings are independent of each other. A polynomial of degree at most t is determined by its value at 0 and its values at T. Every opened polynomial is a public linear combination of F_prep sharings and constants, with coefficients given by the opened e, the c_i and τ. So it is determined by the shares at T and its own value at 0.
- So the joint law of the shares at T, the e and the c_i does not depend on the inputs or coins, and with y and the corrupt senders' inputs these determine the view.

*Adaptive corruption of validators.* The online phase draws no private randomness. The state of an honest validator is its F_prep shares, used and unused, its own posts, which are functions of them, the posts it received, and τ. So its shares are all that has to be explained, and this is why no erasure is needed.
- By the last point, for every T the law of (the view so far, the shares at T), given (τ, y, the corrupt senders' inputs), does not depend on the coins or the honest inputs.
- When validator j is corrupted and the corrupted set is then C ∪ {j}, with at most t members, choose T ⊇ C ∪ {j}. The conditional law of j's shares given everything shown so far does not depend on the coins or honest inputs either, and the simulator samples from it.
- That law is uniform on the solutions of a linear system. The unknowns are j's shares, and each polynomial already opened gives one equation at the point j. The system is consistent, because the view shown so far has the law of a real one. Gaussian elimination solves it, so the simulator is efficient. It is needed in general: the output polynomials couple the layers.

*Adaptive corruption of senders.* Before its post, F_shuffle gives x_i and the simulator shows the r_i it dealt. After its post, F_shuffle gives x_i, the simulator sets r_i = x_i − c_i, and the polynomial of r_i follows from its shares at T. With an ideal channel nothing shown earlier depended on r_i. This is the step that fails for ordinary encryption (§7.3).

*The hybrid.* In the real execution y = π_τ(x) with π_τ ~ P_τ, independent of the rest of the view given τ, by the claim. In the ideal execution y = π(x) with π uniform. The rest of the view and the honest outputs are one randomised function of (τ, x, y) in both; later corruptions are post-processing of these. So the distance is at most E_τ‖P_τ − U‖_TV ≤ ε, for any inputs, including inputs chosen as a function of τ. This gives 1 and 2. ∎

The third reader checked the central claim by exact computation at four items, three layers and t = 1 and 2: the view has one law per (y, corrupt inputs) up to the threshold, and several just above it (`READER-3.md` §2.3).

### 7.3 Real channels to senders

**The problem.** With real encryption the adversary has seen n ciphertexts of shares of r_i before the simulator knows x_i. If sender i is corrupted after its post, its decryption key opens them to fixed values, and the simulator can no longer set r_i = x_i − c_i. The same happens if a validator kept its encapsulation randomness. IND-CCA security does not cover this; the channel has to be *non-committing*. **So Theorem 3 without any erasure does not hold as proved for plain ML-KEM channels.** For validators alone nothing changes.

The repair adopted here, and in the Rust build since commit 3ecb61d, is a pad that the simulator can fix late.

**The channel.** Each validator j has a long-term KEM key. For its slot, sender i encapsulates to every validator, (ct_j, ss_j), and posts with its request the Merkle root of the n ciphertexts, each leaf naming the session, the slot and j. It sends ct_j and its path to validator j. Validator j answers only a ciphertext that opens under the root of the slot's request for j. The answer is

    body = share XOR H(ss_j, context, ct_j),     tag = H′(ss_j, context, ct_j, body),

where the context names the session, the slot and j, and H, H′ are two domains of one oracle. The sender reads an answer only if its tag is right. Nothing is signed: the tag shows that the answer comes from whoever can decapsulate ct_j. The tag is a function of the body and not of the share, and there is no key commitment that depends on the share.

Until 22 December the validators encapsulated to a fresh key of the sender, under a signed root. The bytes were the same in total and lay with the validators (§REPORT of the Rust build). The argument below is the old one with the two directions exchanged, and with the tag added.

**Corollary 4 (pad channel, random-oracle model).** Let H and H′ be random oracles, independent of the hashing inside the KEM, and let the KEM be IND-CCA secure. Let the hash of the Merkle tree of a request be collision resistant, and let the one-time signature under which a sender posts its masked input be unforgeable for one message. A request on the log is attributed to its sender by the log, as posts are in Theorem 3. Replace the ideal channels of Theorem 3 by this channel. Then the statement of Theorem 3 holds, **with no erasure**, against polynomial-time adversaries that make at most q classical queries to the oracles and send at most q_f forged answers. The error is at most

    ε + Σ Adv^{ind-cca}_{KEM} + q/2²⁵⁶ + q_f/2¹²⁸ + Adv^{cr}_{tree} + Σ Adv^{euf}_{OTS} + (the KEM's decryption errors),

where the first sum runs over the ciphertexts from honest senders to honest validators, at most n·M of them, and the second over the honest senders.

*Proof.* Consider the pairs ℓ = (i, j) with sender i and validator j both honest when ct_ℓ is made. Call ℓ *exposed* once i or j is corrupted: the adversary then has ss_ℓ, from the sender's seed or from j's decapsulation key, neither of which is erased.
- *G0* is the real execution.
- *G0′.* No honest validator answers, for the slot of an honest sender, a ciphertext other than the one that sender made for it, and no input is taken for the slot of an honest sender but the one it signed. The first fails only if a second ciphertext opens under the sender's root at the same leaf, which is a collision in the tree's hash: a leaf names the session, the slot and the validator, so a leaf of another request does not serve. The second fails only by a forgery under the sender's one-time key, of which the request holds the commitment; an honest sender signs once. Without G0′ the argument below would be incomplete in two places: a validator's answer to a second ciphertext under an honest root would give the adversary that validator's share of the mask under a secret it knows, and an input posted for an honest sender's slot would give an item c′ + r_i related to the sender's.
- *G1.* A query to H or H′ that contains (ss_ℓ, ·, ct_ℓ), made by the adversary while ℓ is not exposed, is answered with an independent uniform value. Let bad be the event that such a query is made. G0 and G1 are the same until bad.
- *G2.* An honest sender reads, for an unexposed ℓ, exactly the body that j sent or nothing. In G1 a different body with a right tag needs a value of H′ at a point the adversary has not queried, so G1 and G2 differ by at most q_f/2¹²⁸.
- *In G2 the answers commit to nothing.* Until ℓ is exposed, body and tag are uniform strings independent of the share. On exposure, H at the point of ℓ is set to body XOR share and H′ to the tag that was sent, which does not depend on the share. So the shares are read only on corruption, exactly as with the ideal channel, and the simulator of Theorem 3 supplies them: when j is corrupted, j's shares; when i is corrupted, the polynomial of r_i = x_i − c_i, or of the mask dealt if i has not posted. An answer that the adversary delays or drops is a late or missing share, which the opening rule of the sender allows for. So G2 is within ε of the ideal execution.
- *The probability of bad in G1.* For one ℓ = (i, j), a reduction gets (pk*, ct*, k*), uses pk* as validator j's key and ct* as the ciphertext of ℓ, and makes everything else itself, the ciphertexts of the other honest senders to j included. Before exposure G1 uses ss_ℓ only to answer ct*. Validator j's answers to other ciphertexts, which corrupt senders choose, come from the decapsulation oracle. If a corrupt sender puts a copy of ct* into a request of its own, the leaf names another slot, so the context differs, and the answer is made at (k*, context′, ct*). The reduction stops when ℓ is exposed, in particular when j is corrupted, and outputs whether a query (k*, ·, ct*) was made before that. If k* is the real key this has the probability of bad at ℓ. If k* is random, it is independent of the adversary's view until such a query, and the probability is at most q_ℓ/2²⁵⁶, where q_ℓ counts the queries that contain ct_ℓ. The q_ℓ sum to at most q. ∎

*Who gets a share of a slot's mask.* Only ciphertexts under the root in the slot's request are answered, and the request is the first one agreed for the slot. So the shares of r_i go out under secrets that the requester chose. A replayed ciphertext gets the same answer again.

Limits of Corollary 4:
- **Quantum queries to H are not covered.** That needs a reprogramming lemma in the quantum random-oracle model, which has not been worked out here. So the claim against quantum adversaries is, for now, Theorem 3 with ideal channels.
- It concerns the channel for the masks only. F_prep stays ideal. In the Rust build the preprocessing derives shares from seeds and commits to them, and that build claims static corruption for the whole protocol.

*An alternative without a random oracle.* The sender erases its one-time decapsulation key and session keys after decoding r_i and before posting c_i, and validators erase their encapsulation randomness at once. Then no later corruption shows anything that ties the ciphertexts to r_i, and plain IND-CCA encryption should suffice, by replacing the honest ciphertexts by encryptions of zeros. This is a sketch. Shares would still need no erasure.

### 7.4 Sending part of an opening first

An opening of n − 2t values per batch sends n symbols of a codeword of dimension n − 2t. The values can be placed at the points of any n − 2t validators, the *carriers*, so that their symbols are the values. The Rust build moves the carriers from opening to opening. Two ways of sending less first are built; in both, the remaining symbols are sent when asked for, and the opening then ends by the rule of §7.1.

**Majority.** The symbols of n − t validators, the carriers among them, are sent first: step 1 to those validators, step 2 from them. A validator accepts when all n − t lie on one codeword.

**Systematic.** Only the carriers' symbols are sent first. Then, in a third step, each validator q that holds a symbol from every carrier takes them as a candidate e′, computes h = Hash(a_q, round, e′) and coefficients c = G(h), and posts (h, χ_q), where χ_q is its share of Σ_k c_k·[e_k], repeated ρ times with independent coefficients (ρ = 19 over GF(2⁸), 15 over GF(2¹⁰)). It accepts e′ when 2t + 1 posts with its own h lie on a polynomial of degree at most t whose constant is Σ_k c_k·e′_k. Here a_q is a digest of everything q has accepted so far: a_q = session before the first opening, and a_q ← Hash″(a_q, e) when q accepts e in an opening, by either path. A validator that holds no candidate posts nothing in the third step.

A validator that has not accepted when a local timer ends sends every validator a request for the rest. Validators that have accepted send the rest too, once the request reaches them; the request is a message step of its own.

**Lemma 9.** (a) A value accepted by the majority rule is the right one. (b) Let Hash, Hash″ (256 bits each) and G be random oracles, and let the first layer be opened only after the inputs are closed and the beacon is fixed, as in the protocol. The probability that in some opening of a run some honest validator accepts a wrong candidate by the systematic rule is at most q·2^−133 + 2q²·2^−256, where q counts the queries to the three oracles by the adversary and by the honest validators (these make at most 3n per opening). (c) If the validators whose symbols are sent first are honest and their messages arrive, every honest validator accepts without the rest: in two message steps (majority) or three (systematic). (d) Otherwise every honest validator ends with the right value once the honest posts of the rest have arrived: after the steps of the first part, of which the third is sent only by validators that hold a candidate, one local timer, and three more steps: the request, the remaining shares and the remaining symbols. So an opening takes at most five message steps (majority) or six (systematic), and five when the first validators merely withhold. Nothing but the time of asking depends on a timer.

*Proof.* (a) n − t symbols on one codeword contain n − 2t from validators that are never corrupted, and each of those decoded its symbol by the opening rule, so it is right; n − 2t right symbols fix the codeword.

(b) Write e for the value that the shares determine in the opening at hand, and argue by induction over the openings: up to the first wrong acceptance, every honest validator has accepted the right value in every earlier opening, so all honest validators hold the same digest a, the one of the right values.

*What acceptance needs.* Among 2t + 1 agreeing posts with hash h, at least t + 1 are from validators that are never corrupted. Each of those posted its true share of Σ c_k·[e_k] for c = G(h), whatever candidate it held: the candidate enters a post through h only. These t + 1 shares fix the polynomial, so its constant is Σ c_k·e_k. Acceptance by a validator with candidate e′ ≠ e therefore needs

    Σ_k c_k·(e′_k − e_k) = 0 in each of the ρ repetitions, with c = G(Hash(a, round, e′)).        (3)

For fixed e′ − e ≠ 0 and uniform c, independent of it, (3) has probability at most (2/|F|)^ρ ≤ 2^−133. (The build's coefficients have two levels, one per row of 512 elements and one per column, which costs the factor 2.)

*The difference must be fixed before the coefficients.* This is where the argument can fail, and where it did fail for the rule as first built, with h = Hash(session, round, e′). Call the query to G at h = Hash(a, round, e′) the query for e′; except with probability q²·2^−256 no value of Hash or Hash″ equals a point at which an oracle was asked before, so the query for e′ is made after e′, a and the round were written down. There are three cases.
1. *The query for e′ is made when e is already determined.* Every e of a run is a function of the preprocessed sharings, the agreed inputs and the beacon, so this is any time after the inputs are closed and the beacon is fixed. Then e′ − e is fixed when c is drawn, and (3) has probability at most 2^−133.
2. *It is made earlier, and the opening is that of the beacon or of the first layer.* The beacon's e is a preprocessed uniform value. The first layer's e is d + v with v uniform, used once, and unknown to the adversary until the opening begins, which is after the close. In both, e is uniform given everything the adversary has seen or chosen up to the close, so e′ − e is uniform and independent of c, and (3) again has probability at most 2^−133.
3. *It is made earlier, and the opening is a later one.* Then a = Hash″(Hash″(…, e₁), …) contains the first layer's value e₁. Before the close e₁ is uniform on F^{Mℓ/2} to the adversary, so it has asked Hash″ at a point containing e₁ with probability at most q·|F|^{−Mℓ/2}, and without that it has asked Hash at a point containing a with probability at most q·2^−256. So, but for these events, there is no such query.

The adversary can try one e′ per query, and an honest validator's own query for the candidate it was given is one of the q. Summing: q·2^−133 + q²·2^−256 + q·2^−256 + q·|F|^{−Mℓ/2}, which is below the bound stated.

*Why case 3 needs the digest.* The output opening's e is the list of items. With h = Hash(session, round, e′), corrupt senders can fix a wrong list e′ before the close, ask for its coefficients, and then choose their items so that the true list satisfies (3): ρ linear conditions on their items. With all senders and all but one of the output's carriers corrupt, and equal items, so that the list does not depend on the coins, this is a few lines of linear algebra, and honest validators then output different lists [RAN, Rust build: `systematic_check_coefficients_follow_the_inputs` constructs the items and the wrong list, verifies that they satisfy (3) for the coefficients of the hash without a digest, and checks that the build refuses the wrong list]. With honest senders among them the adversary does not know where its items end up and the attack is weaker, but the lemma is about every input.

*Why the hash is posted.* Without it a validator would have to count posts made for other candidates. An honest post made for a candidate e″ is the share of another combination, which the adversary can compute in advance, since it knows the opened polynomials, and can choose by choosing e″. Making t + 1 such posts and the constant fit one polynomial is a generalised birthday problem with one list per honest validator, which is far cheaper than 2^133. With the hash, posts for other candidates are not counted.

(c) Then every honest validator holds the same right candidate and, by (b), the same digest; the n − t honest posts carry one hash and lie on the right polynomial, and with a ≤ t wrong posts of the same hash among n − t + a they are within the decoding radius. (d) is the argument of Theorem 3 for the full codeword; symbols already read stay as they are, and at most t of all n are wrong. Both paths give the value that the shares determine, so validators on different paths hold the same value and nobody has to agree on the path. ∎

**What Theorem 3 becomes.**
- *Privacy and adaptive corruption.* Every message of either way is a public linear function of shares of the opened sharings, with coefficients computed from public values: the posts χ_q are shares of public combinations of the [e_k]. The view analysis of Theorem 3 already gives the adversary the whole polynomial of every opened sharing, so nothing changes, and no private randomness is drawn. A candidate that is not accepted is never used: a validator sends nothing that depends on a value before it has accepted it. This is why the check comes before the next layer and costs a step. (If validators computed on unchecked values, a carrier could give two honest validators values that differ by δ, and their next shares would be shares of e₂ + δ·s on one and of e₂ on the other, which reveals the coin s.)
- *With majority openings* the statement of Theorem 3 is unchanged, unbounded adversary included.
- *With systematic openings* the error grows by the bound of Lemma 9(b), once for the whole run, and the adversary is bounded in its queries to the oracles of the check. The digest a_q is a function of opened values, which are public.
- *Output.* Item 3 of Theorem 3 holds as stated. The number of openings is fixed; an opening takes two steps (majority) or three (systematic) when the first validators answer rightly, and three more after a timer otherwise (the request and the two steps of the rest). t corrupt validators can make every opening take the longer path, at the full opening's bytes plus the check: 63 openings of 61 layers take 189 message steps at best, 315 and 63 timers when the first validators withhold, and at most 378 [RAN, Rust build, `measurements/n100.out` and `n100-silent.out`, which show 252 under withholding because the single process sends no request; `measurements/table.py` adds one step per fallback].
- *Evidence.* A wrong symbol in the first part of an opening is corrected and leaves nothing a third party can check, whether posts are signed or carry MACs: the build assembles evidence against a signed wrong post for full openings only.

**Cost.** Per opened value a validator sends 2n/(n − 2t) elements for the full opening, 2(n − t)/(n − 2t) for the majority and 2 for the systematic one, plus ρ elements and the 32-byte hash to each validator per opening for the check.

[RAN, Rust build] `output_is_the_coin_permutation_whatever_t_validators_do` runs all three ways with six behaviours of two corrupt validators of seven and eight; `systematic_check_refuses_wrong_values` gives one reader, or all, a wrong symbol, or none; `systematic_check_needs_two_t_plus_one_posts` and `systematic_check_coefficients_follow_the_inputs` are the two attacks named above; the exact view test includes the check's posts.

### 7.5 What the theorem does not cover

- **F_prep is assumed.** Beerliová-Trubíniová and Hirt give a protocol with perfect security against an adaptive adversary at t < n/3 that produces random sharings and multiplication triples at O(n) elements per triple, in the synchronous model with broadcast [READ their abstract and §2 model]. Coins and bit-products are built from those by standard steps. Its composition with the online phase is asserted, not proved.
- **The beacon.** An adversary that can choose among k beacon outputs multiplies ε by at most k, by a union bound. A last-revealer beacon with b withheld contributions gives k = 2^b. If the adversary can delay the close, or abort and run again, until it likes τ, then k counts the attempts. A beacon that is only *predictable* costs nothing: the bound holds for inputs chosen as a function of τ.
- **More than t corrupt validators,** counted over all time. t + 1 can read everything and move any opened value.
- **Who submitted, and when,** is leaked by F_shuffle. Intersection across runs is outside it.
- **Public verifiability.** An outsider can check that posts decode, not that the output is right.

## 8. What is known and what is new

**Known.**
- *The identity for projector layers.* Anari, "Sampling Directed Eulerian Tours in O(m^{3/2}) Time" (arXiv 2605.29566, May 2026), proof of Theorem 3: conditional on random public transpositions, the expected squared norm at λ is f_λ·α_λ^R, by Schur's lemma and the projector property. Mironov, "Mixing Time of the Random-Pair Monte Shuffle" (arXiv 2611.03959, November 2026), Lemma 2.1, has it as a collision identity, explains the factor of two against the hidden-schedule chain, and proves 2M·ln M + O(M) switches for random public pairs, with log-depth networks as a consequence. Theorem 1 extends the identity to arbitrary relabelled gadgets, which is a short step.
- *The factors, and bounds for all shapes.* Bernstein 2018 (arXiv 1606.09588): at p = ½ her walk is our matching layer with the matching hidden, so her eigenvalues are the c_λ, and her Lemma 6 and Theorem 7 bound every one of them by a two-row value (§3.1). Teyssier (arXiv 2605.28770, 2026), Theorem 1.2, has the cutoff of that hidden walk, at log₂M for p = ½.
- *The hidden walk against the public one.* An ℓ² bound at time t for the hidden walk is the bound at depth 2t for public matchings: hidden, χ² = Σ f_λ²c_λ^{2t}; public, on average, Σ f_λ²c_λ^R.
- *Butterfly passes.* They are the Thorp shuffle (Thorp 1973). Its mixing time in steps, for M = 2^L: polynomial in L (Morris, SIAM J. Comput. 2008, arXiv math/0507307); O(L⁴) (Morris, Ann. Probab. 2009, arXiv 0802.0339); O(L³) (Morris, Combin. Probab. Comput. 2013, arXiv 0912.2759); O(L^{5/3}) (Jiang, arXiv 2610.18884, October 2026); Θ(L), with 1600·L steps sufficing as L → ∞ (OpenAI, "Optimal-order mixing of the Thorp shuffle", preprint, 26 September 2026; abstract and introduction read, proof not checked). A second preprint of the same date (OpenAI, "Signed tensor densities and diagram budgets for the Thorp shuffle", 109 pages; abstract, Theorem 1.1 and Corollary 1.2 read, proof not checked) bounds D_λ·Tr_{V_λ}((B*B)^r) for every shape λ, where B is the transform of one butterfly pass, and concludes that a fixed number of passes brings the squared ℓ² distance of the full permutation to zero as M → ∞. No constant is explicit. None of these gives an explicit error at M = 4,096. The unproved 60-layer count of §4 would be far stronger in constants, not in order, and is for the relabelled chain.
- *The network with secret shared coins.* Lu et al., "HoneyBadgerMPC and AsynchroMix" (CCS 2019, eprint 2019/883): Shamir shares at t < n/3, coin switches from preprocessed shared bits, robust openings, a butterfly network iterated log₂M times, "nearly uniform" with no stated error.

**What is new here,** as far as the searches in `REFEREE.md` §6 and `READER-3.md` §1.7 show. All of it is modest.
- the hybrid schedule: one relabelled butterfly pass, which removes single items exactly and leaves the pair term at (L−1)/M, followed by uniform public matchings; with its table of explicit layer counts at finite M and λ;
- writing down the statement about almost every perfect-matching network of logarithmic depth (§9), which follows from published work;
- an elementary proof of it, with an explicit constant, for every even M ≥ 8.

Bounds on the Kostka ratios for every shape are *not* new as such: Bernstein has them. Lemmas 4 and 5 are other bounds, with elementary proofs. Theorem 3 is a standard simulation argument, written out for this protocol.

## 9. Almost every perfect-matching network of logarithmic depth

**What this is.** A corollary of published work, written down, and an elementary proof of a version with an explicit constant. We found nobody who states it, and papers up to December 2026 treat the question as open (`READER-3.md` §1.4; `PRIOR-ART.md`: 25 of 35 works citing Czumaj 2015 read at the citing passage, the latest of 16 December 2026 still quoting O(log² n); the conjecture is restated in a journal by Viola, SIAM J. Comput. 2020). The search was not exhaustive, and nobody in the field has been asked. Nothing elsewhere in this document relies on this section.

**The question.** Artur Czumaj, "Random Permutations using Switching Networks", Proc. 47th ACM Symposium on Theory of Computing (STOC 2015), pp. 703–712, doi 10.1145/2746539.2746629, section "Final comments":

> The central open problem left in this paper is whether one can extend our results to ε = 0, that is, whether one can show that almost every switching network of logarithmic depth can be used to almost randomly permute any set of n elements, that is, to generate an almost random permutation. We conjecture that this claim is true.

**His model.** His n is the number of elements, our M. A network of depth d is a sequence (M₀, …, M_{d−1}) of perfect matchings of {1, …, n}. Each matching edge {i, j} exchanges the items at i and j independently with probability ½. "Almost every" is all but an O(n^−2) fraction of the sequences, and "almost randomly" is total variation distance O(n^−c₁) for any constant c₁ (his Theorem 3.5, for (1 − ε)n elements). The network is fixed; only the switches are random. This is schedule U given τ.

### 9.1 From published work

For large M, all but an M^{−c₂} fraction of the networks of depth

    R ≥ 2·(1 + 2c₁ + 2c₂)·log_{4/3}M ≈ 4.82·(1 + 2c₁ + 2c₂)·log₂M

are within M^{−c₁} of uniform on all M elements.

*Derivation* (`READER-3.md` §1.1).
1. *Bernstein, Theorem 17 at p = ½.* For t = log_{4/3}M + c/ln(4/3) and M large enough, by conditions that do not involve c, the hidden walk is within e^{−c/2} of uniform. The theorem is stated in total variation, which would not be enough here. Its *proof* goes through the upper-bound lemma and establishes ¼·Σ_{λ≠(M)} f_λ²c_λ^{2t} ≤ e^{−c}.
2. *The identity for public matchings.* E_τ χ²_τ = Σ_{λ≠(M)} f_λ²c_λ^R. This is Theorem 1 with Lemma 2; it is Mironov's Lemma 2.1 and equation (5) in Anari's proof of Theorem 3, with a matching in place of a transposition. With R = 2t, E_τ TV_τ ≤ ½·√(E_τ χ²_τ) ≤ e^{−c/2}.
3. *Markov.* Take c = 2(c₁ + c₂)·ln M. ∎

*What was checked.* The third reader checked Bernstein's Lemmas 5, 6 and Theorem 7 at p = ½ exactly on every partition of even M from 6 to 28, and read her proofs; the optimisation step of Lemma 6 and Case 3 of Theorem 17 were read, not re-derived. Lemma 5 fails at M = 4 (§3.1), which does not affect large M. "Large enough" in her Theorem 17 means about M ≥ 4·10⁵ at p = ½. The referee checked the three steps above against her text, not her proofs. The second reader gives another route, through the character bound of Müller and Schlage-Puchta (arXiv math/0305260) in place of Bernstein (`SECOND-READER.md` §4).

### 9.2 An elementary proof for every even M ≥ 8

Written by the referee and checked step by step by the second reader, with independent code (`SECOND-READER.md`). The constant is worse than in §9.1, but it is explicit and holds without "large enough".

**Proposition 5.** Let M ≥ 8 be even, s ≥ 0, and R ≥ 150·(log₂M + s). For R independent uniform public matchings, E_τ χ²_τ ≤ 2^{−2s}.

*Proof.* By Theorem 2(a) the quantity is Σ_{λ≠(M)} f_λ²c_λ^R. Let j = M − λ₁.
1. *j = 1.* The term is (M−1)²c₁^R ≤ M²·2^{−R}.
2. *2 ≤ j ≤ n/2.* Let B be a uniform j-subset of the M positions and d the number of matched pairs inside B.
   - A pattern of content with d doubled and j − 2d single values comes from 2^{j−2d} subsets, so T(n, j)/C(M, j) = 2^{−j}·E[4^d].
   - E[C(d, i)] = C(n, i)·(j)_{2i}/(M)_{2i} ≤ (j²/4n)^i/i!. So E[4^d] = Σ_i 3^i·E[C(d, i)] ≤ exp(3j²/4n) ≤ exp(3j/8).
   - N(M, j, b) ≥ N(M, j, j) = C(M, j)·(1 − j/(λ₁+1)) ≥ (2/3)·C(M, j).
   - By Lemma 4, c_λ ≤ 1.5·2^{−0.458j} ≤ 2^{−j/7}. By Lemma 8 the mass at j is at most C(M, j)²·j! ≤ M^{2j}. These shapes contribute at most Σ_{j≥2} (M²·2^{−R/7})^j.
3. *j > n/2,* so a = λ₁ < 3M/4. Take b = a in Lemma 5. A shape of size m with rows at most a has content sum at most (a−1)m/2, so ρ_{a,a}(m) ≤ (a−1)/(m−1) ≤ a/m. At least M/16 of the values m = M, M−2, … lie in [7M/8, M], and for them the factor is at most ½(1 + 6/7) = 13/14. So c_λ ≤ (13/14)^{M/16} ≤ 2^{−M/150}, and these shapes contribute at most M!·2^{−MR/150} ≤ (M!/M^M)·2^{−sM}.

With R ≥ 150·(log₂M + s) the three parts are at most M^{−148}·2^{−150s}, 2·M^{−38}·2^{−42s} and 0.0024·2^{−8s}. Their sum is below 2^{−2s}. ∎

**Corollary 6.** For all c₁, c₂ > 0 and every even M ≥ 8, all but a ½·M^{−c₂} fraction of the networks of depth R ≥ 150·(1 + c₁ + c₂)·log₂M are within M^{−c₁} of uniform on all M elements.

*Proof.* Take s = (c₁ + c₂)·log₂M. Then E_τ TV_τ ≤ ½·M^{−(c₁+c₂)}, and Markov's inequality gives the claim. ∎

**Checks.** The two shape inequalities, c_λ ≤ 2^{−j/7} for 2 ≤ j ≤ n/2 and c_λ ≤ (13/14)^{M/16} for j > n/2, hold on every partition at all ten sizes the second reader enumerated, M = 8 to 64. The constant 150 is a loss in the estimate. At protocol sizes this proposition is useless, and Theorem 2 is what applies.

### 9.3 What may be said

- "Czumaj conjectured in 2015 that almost every switching network of logarithmic depth generates an almost uniform permutation of all n elements. This follows from Bernstein's 2018 analysis of the involution walk combined with the shared-schedule identity of Mironov and Anari. We record the deduction, and give an elementary proof with an explicit constant for every even n ≥ 8."
- Neither part gives an *explicit* network, which is his further question. Two preprints of September 2026 claim one for n a power of two: the butterfly network repeated a constant number of times, depth O(log n), with total variation distance tending to zero (OpenAI, "Optimal-order mixing of the Thorp shuffle", Theorem 1.1: 1600·d shuffles; "Signed tensor densities and diagram budgets for the Thorp shuffle", Corollary 1.2: a fixed number of passes, in ℓ²). They give no rate, where Czumaj asks for n^−c, they are not refereed, and their proofs were not checked here (`PRIOR-ART.md` §3.1).
- Log-depth public networks for all elements were already known under another distribution, random pairs run in parallel (Mironov, Anari). What was missing is the uniform perfect-matching distribution, which is his.
- Before any public claim, ask Czumaj, Bernstein and Mironov.

## 10. Blocks of B positions

22 December 2026, written by the lane that built the block step in `research/pq-shuffle-rs`; nobody else has read this section. It replaces the switch of §§1–7 by a layer that permutes the positions of each block of B by a secret uniform permutation, after `docs/horizon/05-block-shuffle.md`, whose lemmas are re-derived here, with one gap of that note closed (Lemma B5's formula, checked at its source) and one count improved (Lemma B10). Numbers: `block_bound.py` (an independent recount, exact integers) [RAN `block_bound.out`, `block_bound-exact3.out`], `pass3.py` [RAN `pass3.out`], `wreath.py` [RAN `wreath.out`].

### 10.1 Setting

M = B·m positions. H_B = S_B^m ≤ S_M preserves each block {0..B−1}, {B..2B−1}, …: the Young subgroup of type (B^m). A *block layer on a uniform public partition* is the round (uniform on H_B, τ) of §1, τ uniform on S_M; it permutes each block of the partition τ(standard blocks) by an independent uniform element of S_B. The *radix-B pass*: write a label in base B with D = log_B M digits; layer k of the pass has as blocks the B labels that agree outside digit k; relabelled by one uniform τ, it is the round (ν_P, τ) with ν_P the law of the product of the D layers. For B = 2 these are the matching layer and the butterfly pass. Schedule P_B is one relabelled radix-B pass and R′ block layers on independent uniform partitions, in any order.

**Theorem B1.** Theorem 1 holds verbatim for these rounds: E_τ χ²_τ = Σ_{λ≠(M)} f_λ²·Π_t β_t(λ), β_t(λ) = ‖ν̂_t(λ)‖²_F/f_λ, and for a law uniform on a subgroup G, β(λ) = dim(ρ_λ^G)/f_λ.

*Proof.* The proof of Theorem 1 uses only that each round is a fixed law conjugated by an independent uniform element of S_M, and the second statement is Remark 2. ∎

### 10.2 The factor of a block layer

**Lemma B1.** For the uniform law on H_B, β(λ) = c_B(λ) := K_{λ,(B^m)}/f_λ, with K_{λ,(B^m)} the number of semistandard tableaux of shape λ in which each of 1, …, m occurs B times; c_B(λ) = 0 for every shape with more than m rows.

*Proof.* As Lemma 2: dim ρ_λ^{H_B} is the multiplicity of ρ_λ in the permutation module on S_M/H_B (Frobenius reciprocity), which is K_{λ,(B^m)} by Young's rule; K_{λ,μ} ≠ 0 only if λ dominates μ, and λ dominates (B^m) exactly when ℓ(λ) ≤ m. ∎

**Lemma B2 (j ≤ 3, exact).** With j = M − λ₁ and B ≥ 3 for the last three rows (for j ≤ 2 any B ≥ 2):

| λ | f_λ | K_{λ,(B^m)} | c_B at M = 4,096, B = 4 |
|---|---|---|---|
| (M−1, 1) | M − 1 | m − 1 | 2^−2.001 |
| (M−2, 2) | M(M−3)/2 | C(m, 2) | 2^−4.000 |
| (M−2, 1, 1) | (M−1)(M−2)/2 | C(m−1, 2) | 2^−4.003 |
| (M−3, 3) | M(M−1)(M−5)/6 | (m³ − m)/6 | 2^−5.998 |
| (M−3, 2, 1) | M(M−2)(M−4)/3 | m(m−1)(m−2)/3 | 2^−6.002 |
| (M−3, 1, 1, 1) | (M−1)(M−2)(M−3)/6 | C(m−1, 3) | 2^−6.006 |

*Proof.* Count H_B-orbits. S_B is k-transitive on distinct points for k ≤ B, so an H_B-orbit of k distinct labelled positions is the function that sends each to its block: m^k orbits on ordered k-tuples (B ≥ k). On k-subsets the orbit is the multiset of blocks: C(m+k−1, k). On a pair together with a further point: m·C(m+1, 2). The permutation modules decompose by Young's rule (multiplicities as written in `pass3.py`'s docstring): positions 1 + (M−1,1); pairs 1 + (M−1,1) + (M−2,2); ordered pairs 1 + 2(M−1,1) + (M−2,2) + (M−2,1,1); 3-subsets 1 + (M−1,1) + (M−2,2) + (M−3,3); (pair, point) 1 + 2(M−1,1) + 2(M−2,2) + (M−2,1,1) + (M−3,3) + (M−3,2,1); ordered triples 1 + 3(M−1,1) + 3(M−2,2) + 3(M−2,1,1) + (M−3,3) + 2(M−3,2,1) + (M−3,1,1,1). The number of orbits on a module is Σ_λ (multiplicity in it)·K_{λ,(B^m)}; solving the triangular system gives the column. [RAN `pass3.out` §4: equal to Kostka numbers counted by horizontal strips at seven sizes.] ∎

The pair factor m(m−1)/(M(M−3)) is 1/B² to within 1 + O(1/m): 4.000 bits at B = 4, not the 2.6 bits of 1/C(B, 2).

### 10.3 Bounds for every shape

Write λ* = (λ₂, λ₃, …) ⊢ j, a = λ₁, b ≥ λ₂, c(u) = column − row.

**Lemma B3 (first row).** c_B(λ) ≤ min(T_B(m−1, j), HC(j, b))/N(M, j, b), with T_B(m′, j) the coefficient of x^j in (1 + x + ⋯ + x^B)^{m′}, HC(j, b) = Π_{u∈(b^q,s)}(m − 1 + c(u))/j! for j = qb + s, 0 ≤ s < b (zero if (b^q, s) has more than m − 1 rows), and N(M, j, b) the count of Lemma 4.

*Proof.* In a semistandard tableau of shape λ and content (B^m) the B ones fill the start of row 1, so rows 2, 3, … form a semistandard tableau of shape λ* on the letters 2..m with each letter at most B times, and it determines the tableau. So K_{λ,(B^m)} ≤ Σ_β K_{λ*,β} over contents β with β_i ≤ B. First numerator: T_B(m−1, j) such β, each K_{λ*,β} ≤ f_{λ*}. Second: the sum is at most the number of semistandard tableaux of shape λ* on m − 1 letters, f_{λ*}·Π_{u∈λ*}(m − 1 + c(u))/j! (hook-content formula). Among shapes of size j with rows at most b the product is largest at (b^q, s): moving the last cell of the last row to the end of a higher row shorter than b raises its content and keeps the number of rows from growing, and a shape with at most m − 1 rows has every factor positive; if (b^q, s) has more than m − 1 rows, every such shape does and the count is zero. The denominator is Lemma 4's: f_λ ≥ f_{λ*}·N(M, j, b), which used only the shape. ∎

**Lemma B4 (hook content).** c_B(λ) ≤ Π_{u∈λ}(m + c(u))/M!, largest over shapes with λ₁ = a and later rows at most b at (a, b, …, b, s); zero if that shape has more than m rows.

*Proof.* K_{λ,(B^m)} is at most the number of semistandard tableaux of shape λ on m letters, f_λ·Π(m + c(u))/M!; the extremal shape as in Lemma B3, with row 1 held at a. ∎

**Lemma B5 (sequential).** Let λ₁ ≤ a and λ_i ≤ b for i ≥ 2. Then

    c_B(λ) ≤ Π_{n′ ∈ {M, M−B, M−2B, …}, n′ > a} min(1, h_B(a, b, …, b, s)/(n′)_B),

with (a, b, …, b, s) ⊢ n′ (rows of b after the first, then the rest s < b), h_B the complete homogeneous symmetric polynomial of degree B in the row lengths and (n′)_B = n′(n′−1)⋯(n′−B+1).

*Proof.* Let D_k be the number of standard tableaux of shape λ with no descent inside the first k blocks of B consecutive entries; D₀ = f_λ, D_m = K_{λ,(B^m)} (standardisation). A tableau counted by D_k is a tableau of a shape ν ⊢ kB with that property, of which there are K_{ν,(B^k)}, and a standard filling of λ/ν; whether block k + 1 has a descent depends only on the B smallest entries of the filling, which must form a horizontal strip filled from left to right. So with n′ = M − kB,

    D_{k+1} = Σ_ν K_{ν,(B^k)}·⟨s_{λ/ν}, h_B h_1^{n′−B}⟩ = Σ_ν K_{ν,(B^k)} Σ_κ c^λ_{νκ} K_{κ,(B,1^{n′−B})},

and D_k is the same sum with f_κ in place of the last factor (Littlewood–Richardson). Hence D_{k+1}/D_k ≤ max p_B(κ) over κ ⊆ λ of size n′ with c^λ_{νκ} ≠ 0, where p_B(κ) = K_{κ,(B,1^{n′−B})}/f_κ = f^{κ/(B)}/f^κ, the share of standard tableaux of κ with 1, …, B in row 1.

*The formula.* Okounkov and Olshanski, "Shifted Schur functions" (St. Petersburg Math. J. 9 (1998); arXiv q-alg/9605042), Theorem 8.1, equation (8.3): for μ ⊢ k ⊆ λ ⊢ l, dim λ/μ / dim λ = s*_μ(λ)/(l ↓ k), with (l ↓ k) = l(l−1)⋯(l−k+1); and Theorem 11.1 with (0.18): s*_μ(x) = Σ_T Π_{α∈μ}(x_{T(α)} − c(α)) over reverse tableaux T of shape μ (entries weakly decreasing along rows, strictly down columns). [READ: the PDF of arXiv q-alg/9605042, §0 II and V, §8 and §11, on 22 December 2026; the note had written them from memory.] For μ = (B), the cells have contents 0, …, B − 1 and a reverse tableau is i_1 ≥ i_2 ≥ ⋯ ≥ i_B, so

    p_B(κ) = h*_B(κ)/(n′)_B,     h*_B(κ) = Σ_{i_1≥⋯≥i_B} Π_{s=1}^{B} (κ_{i_s} − s + 1).

*Every non-zero term has all factors positive and each at most κ_{i_s}.* Along a term, g(s) = κ_{i_s} − s + 1 falls by at least 1 from s to s + 1 (κ_{i_{s+1}} ≥ κ_{i_s} since i_{s+1} ≤ i_s), and g(1) = κ_{i_1} ≥ 0; so if some g(s) < 0, the sequence passes through 0 before it, and the term vanishes; and g(s) ≤ κ_{i_s}. So p_B(κ) ≤ h_B(κ)/(n′)_B.

*Majorisation.* B!·h_B(x) = E(Σ x_i ε_i)^B for independent standard exponentials ε_i (expand: E ε^k = k!), a symmetric convex function on x ≥ 0, hence Schur-convex. Every κ with κ₁ ≤ a, κ_i ≤ b (i ≥ 2) and |κ| = n′ > a is majorised by (a, b, …, b, s): its partial sums are at most min(n′, a + (i−1)b). For n′ ≤ a the single row is allowed and the factor is 1. ∎

**Lemma B6.** If B′ divides B, c_B(λ) ≤ c_{B′}(λ); for even B every bound of §3.1 on c₂ holds for c_B. *Proof.* H_{B′} ≤ H_B, so invariants of H_B are invariants of H_{B′}. ∎

**Lemma B7.** Σ_λ f_λ K_{λ,(B^m)} = X_B := M!/(B!)^m, so f_λ² c_B(λ)^r ≤ X_B·c_B(λ)^{r−1}, and a set g of shapes with c_B ≤ Φ on it contributes at most min(mass(g)·Φ^r, |g|·X_B·Φ^{r−1}). *Proof.* The sum is the dimension of the permutation module on S_M/H_B. ∎

### 10.4 The radix pass

**Lemma B8.** For the pass, b_λ := β(λ): b_{(M−1,1)} = b_{(M−2,1,1)} = 0 and f_{(M−2,2)}·b_{(M−2,2)} = (D − 1)/M, whatever the digit sizes.

*Proof.* One item: layer k replaces digit k of its label by a uniform digit, so the final position is uniform. Two items at x ≠ y, h the highest digit in which they differ, P_h = B₁⋯B_{h−1}: in layers k < h they are in different blocks (digit h differs), and their digits k become independent and uniform; in layer h they share a block exactly when their lower digits, by now uniform and independent and not touched again, agree (probability 1/P_h), and then digit h becomes a uniform ordered pair of distinct digits, else two independent uniform digits; in layers k > h they would share a block only if they agreed everywhere else, which distinct positions do not. The final ordered pair therefore has all digits other than h independent and uniform, and digit h uniform on distinct ordered pairs when the final lower digits agree and uniform on all pairs otherwise. Its collision sum is M^{−2}·(1 + 1/(P_h(B_h − 1))), and there are M(B_h − 1)P_h ordered pairs with highest differing digit h, so the squared Frobenius norm of the kernel on ordered pairs is M^{−1}Σ_h((B_h − 1)P_h + 1) = (M − 1 + D)/M; the same on unordered pairs (the kernel is symmetric). With the decompositions of Lemma B2 and b_{(M−1,1)} = 0, f₂b₂ = (D−1)/M and f₁₁b₁₁ = 0. [RAN `pass3.out` §1, for five digit lists.] ∎

**Lemma B9.** b_λ ≤ min_k c_{B_k}(λ). *Proof.* ν̂_P(λ) is the product of the D projectors onto the invariants of the layers' Young subgroups, so ‖ν̂_P(λ)‖²_F is at most the rank of any one of them. ∎

**Lemma B10 (three items, exact at the sizes used).** For the pass with all digits equal to B ∈ {3, 4, 8, 16} and the digit counts D below,

    f_{(M−3,3)}·b_{(M−3,3)} = 2D(D−1)/M²,   f_{(M−3,2,1)}·b_{(M−3,2,1)} = (D−1)(D−2)/(2M²),   b_{(M−3,1,1,1)} = 0,

for (B, D) = (3, 2..5), (4, 2..7), (8, 2..4), (16, 3). (For B = 2 the same computation gives 2D(D−3)/M² and (D−1)(D−2)/(2M²), the referee's fitted values in §5 item 2, now exact for D = 3, 4, 5.)

*Proof.* By the argument of Lemma B8, Σ_{target} Q(source, target)² is the probability that two independent runs of the pass from the same source end equal, and for an unordered module with relabellings R of the items it is the average over ρ ∈ R of the probability that run B's item i ends where run A's item ρ(i) does. Digit k of every item is set in layer k and never touched again; given the partition of the items into layer-k blocks, the new digits are uniform and injective within each block and independent across blocks; and the block partition of layer k is (agreement of the digits below k, set by the run) ∧ (agreement of the source's digits above k). The probability that the two runs agree on digit k with equality pattern ε among run A's items is (B)_{|ε|}/(Π_{C∈π_A}(B)_{|C|}·Π_{C∈π_B}(B)_{|C|}) when ε separates the blocks of π_A and ρ^{−1}(ε) those of π_B, and zero otherwise. Summing over sources is summing over the digit-equality patterns σ_k of the source, each weighted by (B)_{|σ_k|}, under the condition that the patterns separate the items. So each norm is a finite sum, computed exactly in rationals by a dynamic programme over the layers with state (pattern of run A below k, pattern of run B below k, pattern of the source above k − 1) [RAN `pass3.py`, `collision_sum`]. The three norms (3-subsets, (pair, point), ordered triples) and Young's rule give f₃b₃, f₂₁b₂₁ and f₁₁₁b₁₁₁ as in Lemma B2's proof, with b_{(M−1,1)} = b_{(M−2,1,1)} = 0 and f₂b₂ from Lemma B8. The programme agrees with Lemma B8 on two items and, to 10^−14, with the Markov chain on ordered triples multiplied out layer by layer for nine digit lists up to M = 16 (`pass3.out` §§1–2); its values at the listed sizes are in §§3 and 5 of `pass3.out`. ∎

The closed forms hold at every size computed; a proof for all D is not written. What the lemma does: the j = 3 part of E χ² after the pass and R′ layers is f₃b₃c₃^{R′} + f₂₁b₂₁c₂₁^{R′}, which at M = 4,096, B = 4 is about M·2D(D−1)/6·2^{−6R′}, against f²c^{R′+1} ≈ (M⁶/36)·2^{−6(R′+1)} by Lemma B9: it removes the one layer by which j = 3 bound the note's count.

### 10.5 The bound

Group the shapes with j ≥ 3 by a = λ₁ and λ₂ in intervals (b_{i−1}, b_i] (every value up to 40, then ratio 1.05). For a group, mass(g) is Lemma 8's bound and Φ_B(g) the least of Lemmas B3, B4, B5, and for even B Lemma B3 at block size 2 and Lemma 5 (by Lemma B6), all at b = b_i (each bound is non-decreasing in b). G_B(r) = Σ_g min(mass(g)Φ_B(g)^r, p(j)·X_B·Φ_B(g)^{r−1}), p(j) ≤ e^{π√(2j/3)}.

**Theorem B2.** (a) R block layers on uniform partitions: E_τ χ²_τ = Σ_{λ≠(M)} f_λ² c_B(λ)^R ≤ (M−1)²c₁^R + f₂²c₂^R + f₁₁²c₁₁^R + G_B(R).

(b) Schedule P_B, a digit of the pass equal to B: E_τ χ²_τ = Σ f_λ² b_λ c_B(λ)^{R′} ≤ ((M−3)(D−1)/2)·c₂^{R′} + G_B(R′ + 1); and with Lemma B10, where it applies, ≤ ((M−3)(D−1)/2)·c₂^{R′} + Σ_{j(λ)=3} f_λ² b_λ c_B(λ)^{R′} + G′_B(R′ + 1), G′ the sum over j ≥ 4.

In all cases E_τ TV_τ ≤ ½·√(E_τ χ²_τ), for inputs that are any function of the schedule.

*Proof.* Theorem B1 with Lemma B1; Lemma B2 for j ≤ 2 (and j = 3 in the second form); Lemma B8 for the pass on j ≤ 2; Lemma B9 or B10 for j ≥ 3; Lemmas B3–B7 group by group. ∎

**Corollary (computed).** Least layers with E_τ TV_τ ≤ 2^−κ. `block_bound.py` evaluates every bound from exact integers (factorials, binomials, T_B, h_B and falling factorials as integers; logarithms of exact integers only; each group raised by 10^−6 bits against rounding) and does not share code with the note's script.

| M | B | P_B, κ = 40 / 64 / 128 | with Lemma B10 | binds at 40 | U_B, κ = 40 / 64 / 128 |
|---|---|---|---|---|---|
| 4,096 | 2 | 61 / 83 / 147 (the manuscript's) | — | j = 3 | 102 / 150 / 278 |
| 4,096 | 4 | 30 / 41 / 73 | **29** / 41 / 73 | pairs | 51 / 75 / 139 |
| 4,096 | 8 | 20 / 28 / 49 | 20 / 28 / 49 | pairs | 34 / 50 / 93 |
| 4,096 | 16 | 15 / 21 / 37 | — | pairs | 26 / 38 / 70 |
| 1,024 | 4 | 28 / 40 / 72 | 28 / 40 / 72 | pairs | 49 / 73 / 137 |

The second column is filled from `block_bound.out` when that run ends; the third is `block_bound-exact3.out`. At M = 4,096 and B = 4 with 29 layers the bound is 2^−78.69 on E χ² (pairs 2^−78.69, the j ≥ 4 groups 2^−99.3, j = 3 exact 2^−122.2), so E TV ≤ 2^−40.35; 28 layers give 2^−74.69. Pairs are exact and non-negative, so 29 is the floor of this method for this schedule at κ = 40.

### 10.6 The protocol

**The block step.** A block holds degree-t sharings [x₀], …, [x_{B−1}] of items in F^ℓ. Preprocessing supplies, for this block and layer only, sharings of the entries Q_ik (i < B − 1, k ≥ 1) of a permutation matrix Q, of masks v₁, …, v_{B−1} ∈ F^ℓ, and of w_i = Σ_{k≥1} Q_ik v_k (i < B − 1). The validators open e_k = x_k − x₀ − v_k (k = 1..B−1), all blocks of the layer in one batched opening, and set

    [y_i] = [x₀] + Σ_{k≥1} e_k·[Q_ik] + [w_i]   (i < B − 1),     [y_{B−1}] = Σ_k [x_k] − Σ_{i<B−1} [y_i].

*Correctness.* Rows of Q sum to 1, so Σ_k Q_ik x_k = x₀ + Σ_{k≥1} Q_ik(x_k − x₀) = x₀ + Σ_{k≥1} Q_ik(e_k + v_k), which is the first line. Columns sum to 1, so Σ_i y_i = Σ_k x_k, which is the second. All operations are linear in the shares with public coefficients, so the results are degree-t sharings of y = Qx. For B = 2 and Q = [[1−s, s], [s, 1−s]] this is the switch: e = x₁ − x₀ − v, [y₀] = [x₀] + e[s] + [sv]. [RAN Rust: `blocks_of_four_give_their_permutation_whatever_t_validators_do` compares the output with the permutation read back from the stock, under six behaviours of two corrupt validators of seven or eight and all three ways of opening.]

**Theorem 3′ (Theorem 3 for blocks).** Replace in §7.1 the switch tuples of F_prep by block tuples (Q uniform on permutation matrices of size B, v uniform, w = Qv; corrupt validators choose their shares) and schedule P by P_B. Then the statement of Theorem 3, items 1–6, holds with ε = ½·√(E χ²) of Theorem B2(b), against the same adversary (unbounded, rushing, adaptive, t < n/3 over all time, no erasure); and Lemma 9 holds for the openings of the block step.

*Proof.* The proof of Theorem 3 uses four facts about a layer, each of which holds here.
1. *Each opened value is uniform and independent of everything else.* (e₁, …, e_{B−1}) of a block is (x_k − x₀)_k minus (v_k)_k, and the v_k are uniform in F^ℓ, independent, used once and never opened. So the B − 1 vectors are jointly uniform, whatever the items, including items that the adversary chose as any function of the schedule.
2. *Each opened polynomial is a public linear combination of F_prep sharings and constants*, with coefficients that are earlier opened values, the posts c_i and τ: [x_k] is such a combination by induction (true for the inputs, [c_i − r_i]); [e_k] = [x_k] − [x₀] − [v_k]; [y_i] adds e_k·[Q_ik] and [w_i]. So, as in the proof of Theorem 3, every opened polynomial is determined by the shares at any t-set T ⊇ C and its own constant, and the law of (shares at T, opened values, c_i) does not depend on the inputs or on Q. The view is therefore a function of that, of y and of the corrupt senders' inputs.
3. *Correctness by induction over the layers*: above.
4. *Adaptive corruption without erasure*: the online phase draws no private randomness; a newly corrupted validator's shares (of all F_prep sharings, the entries of every Q included) are sampled uniformly from the solutions of the linear system that the opened polynomials impose at its point, consistent because the view so far has the law of a real one.
The hybrid step is unchanged: y = π_τ(x) with π_τ ~ P_τ, the law of the block network given τ, and the distance is E_τ‖P_τ − U‖ ≤ ε by Theorem B2(b). Lemma 9's proof uses only that an opening does not know what its values are for, and, in case 2 of (b), that the first layer's opened values are uniform given everything before the close; fact 1 gives that for e_k as for e. The rule that a validator never computes on a candidate it has not accepted matters as before: a wrong e_k enters the next sharings multiplied by [Q_ik]. ∎

[RAN Rust: `t_validators_view_is_the_same_for_every_coin_vector` checks fact 2 exactly at four items, including one block of four over all 24 permutations at n = 4, t = 1 and n = 7, t = 2, all 576 pairs over two layers, items of two elements, and systematic openings, through the protocol's own preprocessing and online code: for every corrupt set and every choice there is a bijection of the honest randomness that turns the stock's permutations into the chosen ones and leaves the joint view of the t validators byte for byte the same.]

**What each opened value tells an adversary who chooses its own items.** Online: the e_k (fact 1: nothing, whatever the items are and whenever they were chosen); the opened polynomials (fact 2: nothing beyond the values); the check of a systematic opening (Lemma 9: its hash covers what was accepted before); the output list (what F_shuffle gives). In preprocessing, before any item exists: the coins' a = r² + r (uniform), the sampler's determinants and masked products and the products' masked values (below). A block offers no handle that a switch did not.

**The sampler for B = 4 (built).** S₄ is AGL(2, 2): the 24 maps x ↦ Ax + c of GF(2)², A ∈ GL(2, 2) (6 matrices), c ∈ GF(2)² (4 vectors), act faithfully on the 4 points, hence are all of S₄. Label position i of a block by the vector (i mod 2, ⌊i/2⌋). A *candidate* is six uniform coins (c₁, c₂, a₁₁, a₁₂, a₂₁, a₂₂), A = (a₁ a₂) by columns. Over a field of characteristic 2, sums of bits are their exclusive or, so the images y(x) = Ax + c of x = 0, 1, 2 are pairs of bits *linear* in the coin sharings: y(0) = c, y(1) = a₁ + c, y(2) = a₂ + c. Row x of Q is the indicator of y(x) = (u, w): [y = (1,0)] = u + uw, [y = (0,1)] = w + uw, [y = (1,1)] = uw, so each row needs the one product p_x = u_x w_x; row 3 and column 0 follow from the row and column sums. In one round of openings (rounds 4 and 5), for every candidate:
- the determinant δ = a₁₁a₂₂ + a₁₂a₂₁ is opened as the word [a₁₁][a₂₂] + [a₁₂][a₂₁] + [ω]_{2t} + [ω]_t of a pair (ω at degrees t and 2t): a degree-2t sharing of δ whose coefficients of degree 1 to 2t are those of [ω]_{2t} plus fixed ones, hence uniform: the opening shows δ and nothing else;
- the three products are opened masked, z_x = p_x + ω_x, and [p_x] = z_x − [ω_x]_t.
The first candidates with δ = 1, one per block in order, are kept. *Uniformity.* Given δ = 1, (A, c) is uniform on GL(2,2) × GF(2)², so the kept candidate's permutation is uniform on S₄, and kept candidates are independent of each other and of every opened value of other candidates. The opened δ of a kept candidate is 1 and its z_x are uniform; so the opened values of the sampler are a function of which candidates are invertible, which is independent of the kept permutations. *Rejection is unavoidable for an exact sampler from uniform field elements over GF(2^w):* every probability such a procedure produces without rejection is a multiple of 2^{−N} for some N, and 1/24 is not. *Count.* Enough candidates K are drawn that fewer than one invertible per block occurs with probability at most 2^−40: the number kept is Binomial(K, 3/8), and Chernoff's bound P[X < n] ≤ exp(−(μ − n)²/(2μ)), μ = 3K/8, is at most 2^−40 when (3K − 8n)² ≥ 1331·K, which the build checks in integers (`Params::candidates`; at 30,720 blocks K = 85,476, 4.3 % above 8n/3). Otherwise the attempt is repeated with fresh seeds and nobody is blamed (`Stop::Short`), which no adversary can cause: the coins are uniform whatever corrupt dealers deal, and a lie about a determinant fails the check. [RAN Rust: `prep_permutations_of_four_are_uniform` (2,400 blocks, χ² over the 24 permutations below the 1 − 10^−6 point), `prep_draws_enough_candidates` (the exact binomial tail at six sizes), `prep_short_attempts_blame_nobody`.]

*The products and the check.* Then w_i = Σ_{k≥1} Q_ik v_k is an inner product of degree-t sharings, one degree-2t word per element and row, opened masked by a pair (rounds 6 and 7): (B − 1)ℓ words per block. The preprocessing check (rounds 8 and 9, `prep.rs`) combines every opened word, the determinants' included, with coefficients drawn after the reveal; a published value that differs from the word's constant fails it except with probability 2^−133 per challenge, and the dispute names the publisher. Nothing computed from a published value is used before the check passes. Depth: two product levels, since Q's entries are products of bits that are linear in the coins and w multiplies Q by v. Nine rounds of preprocessing against seven. [RAN Rust: `prep_samples_permutation_matrices_of_four` checks that every block's matrix is a permutation matrix and w = Qv at n = 7 and 8, and that a wrong determinant, a wrong share, silence or a short message in the sampler's rounds names its author.]

*What remains of §7.5 here.* The preprocessing is argued for a static adversary, as before; its composition with the online phase is asserted, not proved.

### 10.7 Blocks of 16 from five affine samples (Lemma W)

Let G = S₄ ≀ S₄ act on a block of 16 (four sub-blocks of four), |G| = 24⁵, and let a layer be uniform on G^m. Theorem B1 gives β_G(λ) = mult_λ/f_λ, mult_λ the multiplicity of ρ_λ in the permutation module on the cosets of G^m. The note conjectured (Lemma W): β_G(λ) ≤ (1 + C·j²/m)·c₁₆(λ) for j ≤ J₀ ≈ 12, and claimed that with β_G ≤ c₄ for the other shapes this gives 15 to 17 layers.

**Exact values for j ≤ 4** [RAN `wreath.out`]. The G^m-orbits on a Young module M^{(M−j, μ*)} are, block by block, the G-orbits of what each block holds, so their number is the coefficient of x^{μ*} in (Σ_c O_G(c)x^c)^m with O_G(c) the number of G-orbits on coloured configurations of one block (computed by closing all of them under generators of G); Young's rule then gives the twelve multiplicities with j ≤ 4 by a unitriangular system. The same programme with S₁₆ reproduces Lemma B2's values. At m = 256 (M = 4,096) the ratios β_G/c₁₆ are 1 for (M−1,1), (M−2,1,1), (M−3,1,1,1), (M−4,1,1,1,1); 1 + 2/(m − 1) for (M−2,2); and for the others m(ratio − 1)/j² is at most 0.75 (at (M−4,4)), the same at m = 16, 64 and 1,024. So Lemma W holds for j ≤ 4 with C = 1.

**Lemma W does not give 15 layers.** The shapes that bind the count at B = 4 are not the short ones: they are the bulk, first row near 0.35·M with a second row almost as long (at M = 4,096 the heaviest group has λ₁ = 1,424, λ₂ ≤ 1,352, j ≈ 2,672, mass 2^25,400 and c₄ ≤ 2^−1,119 by Lemma B5). With β_G ≤ c₄ there, that group alone needs r with 25,400 − 1,119·r < −78, r ≥ 23, so the pass and at least 23 layers, about 26, whatever Lemma W says for j ≤ 12. For 15 layers (r = 16 with the pass) the factor of that group would have to be at most 2^−1,588: between c₄'s bound and c₁₆'s (2^−3,451). The comparison β_G ≤ c₄ cannot be improved through Young subgroups: a Young subgroup inside G preserves the sub-block system, so it lies in S₄⁴. A bound on β_G for shapes with long first and second rows needs an argument about the wreath product itself, which this section does not have.

So with the present lemmas the five-sample sampler proves about 26 layers, three fewer than B = 4 at more bytes per layer, and the 15-layer count at B = 16 needs an exact sampler of S₁₆.
