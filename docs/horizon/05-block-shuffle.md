# Block-permutation switches in the committee shuffle

22 December 2026. Idea 5 of the horizon notes (`README.md`). Five scripts sit beside this file, each with its
saved output: `05-block-shuffle-bound.py` (the layer counts), `05-block-shuffle-exact.py` (exact checks at small
sizes), `05-block-shuffle-pairs.py` (the binding term computed directly at M = 4,096), `05-block-shuffle-cost.py`
(bytes and steps) and `05-block-shuffle-wreath-toy.py` (a small computation for the open lemma of §7). "The
manuscript" is `research/pq-shuffle/PROOF.md`; "the paper" is `papers/shuffle/main.tex`; "the build" is
`research/pq-shuffle-rs`.

Tags: [PROVED] proved in this note, with the proof written out; [RAN] computed here, script and output named;
[READ] read in the source named; [MODEL] arithmetic from measured unit costs, not a measurement; [OPEN] not
established.

## 0. Short version

Today a layer of the shuffle swaps pairs of positions under secret bits. The audit proposed layers that apply a
secret uniform permutation to blocks of B positions, each block opened in one masked round, and said that
B = 16 would mix 4,096 items in about 14 to 16 rounds with no conjecture.

**That is true, and the rate is better than the audit stated.** With the blocks drawn as a uniform public
partition, the method of the manuscript goes through with one change: the Kostka number for content (2^{M/2}) is
replaced by the one for content (B^{M/B}). The shape that binds, pairs of items, decays by a factor
m(m−1)/(M(M−3)) ≈ 1/B² per layer (m = M/B blocks), which is 8.0 bits at B = 16, not the 6.9 bits of 1/C(B,2).
The proved counts at M = 4,096, for expected distance 2⁻⁴⁰ given the public schedule [PROVED, RAN]:

| block size B | 2 (today) | 4 | 8 | 16 | 32 | 64 |
|---|---|---|---|---|---|---|
| layers, 2⁻⁴⁰ | 61 | 30 | 20 | **15** | 13 | 10 |
| layers, 2⁻⁶⁴ | 83 | 41 | 28 | 21 | 17 | 14 |
| layers, 2⁻¹²⁸ | 147 | 73 | 49 | 37 | 30 | 25 |
| message steps after the deadline, 2⁻⁴⁰ (three per reconstruction) | 189 | 96 | 66 | **51** | 45 | 36 |

Three further things are true and belong beside it.

1. **The masked block step is prior art; the bound is not.** RPM (ePrint 2022/1037) preprocesses a shared
   permutation matrix P with a mask R and P·R, opens X + R, and computes P(X + R) − PR; its third variant
   arranges nodes of √M inputs in 15 layers and cites Håstad's square lattice shuffle for "close to random"
   [READ]. It makes the matrix by multiplying the matrices of t + 1 dealers and gives no bound at a concrete
   size. Our first report has the same step for four fused butterfly layers, with the matrix made from coins
   (`research/pq-shuffle/REPORT.md` §3.5), and set it aside because the layer count for that block law needs a
   conjecture. What neither has is a block law that is both cheap to sample and covered by a proof.
2. **Bytes fall by a fifth, not by the factor the rounds fall by**, at 32-byte items [MODEL]: a block layer opens
   (1 − 1/B) of an element per item element where a switch layer opens half, and a shared permutation matrix
   costs preprocessing that a single coin did not. From the build's measured unit costs: 22 to 23 MB per
   validator at B = 4, 8 or 16 against 28.0 MB today. For long items the matrix is negligible and the saving
   approaches the ratio of opened elements (B = 16: 565 MB against 1,182 MB for 1,500-byte cells).
3. **B = 4 is special and cheap.** S₄ is the affine group of GF(2)², so a uniform permutation of four positions
   is two coins of translation and an invertible 2 × 2 bit matrix, its matrix entries are products of bits that
   are linear in those coins, and the whole sampler is about six coins and six products per block at constant
   depth. Thirty layers and 96 steps, everything proved, nothing new to assume. B = 16 needs a real sampler: a
   Fisher–Yates walk on shared labels works and is exact, at 15 sequential product levels of preprocessing.

**Judgement.** Real and ready to build, in two forms: B = 4 now (half the rounds, a fifth fewer bytes, a
sampler of a few lines), B = 16 with the Fisher–Yates sampler when the preprocessing depth is acceptable (a
quarter of the rounds; at n = 100 it is, at n = 1,000 its 42 extra rounds of signed roots cost more than the
layers save, §5). The best form, 51 steps at about 17 MB with constant-depth preprocessing, is real if one
named lemma holds (§7, Lemma W); small exact computations support it. As a contribution it is a recombination
with a new theorem: RPM's node at a block size chosen for cost, the manuscript's Fourier argument carried to
Young subgroups of any block size, and a matrix sampled from shared coins.

## 1. The claim in its strongest true form

Let n validators hold degree-t Shamir sharings over GF(2⁸) of M = 4,096 items, t < n/3, with an unbounded,
rushing adversary that adaptively corrupts at most t validators over all time and any number of senders. Let a
*block layer* partition the positions into M/B blocks and apply to each block an independent uniform secret
permutation of S_B. Take the schedule P_B: one radix-B pass on labels assigned by a uniform public permutation
(log_B M layers, the block of a position in layer k being the positions that agree with it outside digit k),
then R′ layers on independent uniform public partitions; the public randomness is drawn after the inputs close.
Then (a) for B = 16 and R′ = 12, fifteen layers in all, the permutation is within 2⁻⁴⁰ of uniform in total
variation, in expectation over the public schedule and conditioned on it, for inputs chosen as any function of
the schedule (Theorem B2; the binding term is exact; the count is a floating-point evaluation of a proved
bound). (b) Each layer is one batched reconstruction: the validators open (B − 1)ℓ masked elements per block and
compute the permuted sharings locally from preprocessed sharings of the permutation matrix Q, of masks v and of
Qv (§4.1). Nothing is opened but uniform masked differences, so the manuscript's Theorem 3 holds with the block
step in place of the switch: relative to an ideal preprocessing that deals the block tuples, the online phase
realises the ideal shuffle with statistical error 2⁻⁴⁰, with guaranteed output, without erasures, and with
systematic reconstruction against an adversary bounded in its oracle queries, as in the paper (§4.2; the
argument is the manuscript's, restated, and has had no reader). (c) The shuffle then takes 17 reconstructions,
34 message steps with two-step reconstructions or 51 with the systematic variant, against 126 and 189 for the
paper's 61 layers (`papers/shuffle/main.tex` lines 83, 88 and 410–413). (d) With the matrix sampled by
Fisher–Yates from shared coins, the model gives 22.9 MB sent per validator at n = 100 and 32-byte items, against
the measured 28.0 MB; with B = 4 and the affine sampler, 30 layers, 96 steps and 22.3 MB (§5; a model from the
build's measured unit costs, not a measurement). The preprocessing is not built, and inherits the paper's
caveat: argued for a static adversary, with no written proof.

## 2. Why it works

### 2.1 The picture

Follow j marked items through a layer. Each lands in a block, and after the block's permutation its place inside
the block is uniform: the layer has erased log₂B bits of what was known about where each item is, where a switch
erases one bit. The j items carry about 2j·log₂M bits of distinguishable structure to begin with (which j
positions, in which order, squared because χ² is a second moment), so the contribution of "j items seen
together" to the expected χ² is about

    (M² / B^R)^j / j!      after R layers.                                            (★)

For B = 2 this is the manuscript's picture: every term needs R above 2·log₂M, and the single-item term (j = 1)
needs the most, which is why uniform matchings alone take 102 layers and why the butterfly pass, which makes
single items exactly uniform, was worth having. The same happens at every B. A radix-B pass erases the single-item
term exactly and cuts the pair term from about M⁴/4 to about M·(D − 1)/2, with D = log_B M the number of layers
in the pass; after it, pairs decay by B² per layer and j items by B^j.

Two things follow from (★) before any proof. The number of layers scales as 1/log₂B, so B = 16 should need a
quarter of what B = 2 needs. And all the small-j terms come due at nearly the same depth, so there is no cheap
trick that removes one of them and halves the count: at B = 16 pairs need R′ ≥ 11.3 layers after the pass,
triples 11.3, quadruples 9.6. That is what the proved table shows.

**A worked case.** Take M = 8 and B = 4: two blocks of four. A shape λ with more than two rows has no vector
fixed by S₄ × S₄, so one layer annihilates it. The five shapes with at most two rows each have exactly one fixed
vector, so their factors are 1/f_λ:

| λ | (8) | (7,1) | (6,2) | (5,3) | (4,4) |
|---|---|---|---|---|---|
| f_λ | 1 | 7 | 20 | 28 | 14 |
| factor per layer | 1 | 1/7 | 1/20 | 1/28 | 1/14 |

and Theorem B1 below gives E χ² = 7^{2−R} + 20^{2−R} + 28^{2−R} + 14^{2−R} after R layers on uniform public
partitions: 69, 4, 0.3, … . Enumerating every sequence of partitions and every choice of block permutations
gives 69 and 4 [RAN `05-block-shuffle-exact.out`, part 2]. Two layers of switches on the same eight positions
give 281.

### 2.2 Setting and the identity

Notation as in the manuscript §1. M = B·m positions. H_B = S_B^m ≤ S_M is the group of permutations that
preserve each block {0..B−1}, {B..2B−1}, …; it is the Young subgroup of type (B^m). A *round* is a pair (ν, τ) of
a fixed law ν on S_M and a uniform public τ ∈ S_M, applying τuτ⁻¹ with u ~ ν. A block layer on a uniform public
partition is the round (uniform on H_B, τ). P_τ is the law of the product given all the τ, χ²_τ its χ² distance
from uniform, and the adversary's advantage is at most E_τ TV_τ ≤ ½·√(E_τ χ²_τ).

**Theorem B1 (the identity; manuscript Theorem 1, lines 81–91).** For rounds ν₁, …, ν_T with independent
uniform public relabellings, E_τ χ²_τ = Σ_{λ ≠ (M)} f_λ² · Π_t β_t(λ) with β_t(λ) = ‖ν̂_t(λ)‖²_F / f_λ.

Nothing in its proof refers to pairs: conditioning on τ and averaging a round's squared transform over τ gives a
scalar in each irreducible representation, by Schur's lemma. For a law uniform on a subgroup G the transform is
the projector onto the G-invariants, so β(λ) = dim(ρ_λ^G)/f_λ, to the first power (manuscript, Remark 2). The
relabelling has to be uniform on S_M for this: a structured family of partitions, such as the cosets of a random
subspace, does not average to a scalar. It costs nothing, because the partition is public.

### 2.3 The factor of a block layer

**Lemma B1.** For the uniform law on H_B, β(λ) = c_B(λ) := K_{λ,(B^m)} / f_λ, where K_{λ,(B^m)} is the number of
semistandard tableaux of shape λ in which each of 1, …, m occurs B times. Equivalently c_B(λ) is the probability
that a uniform standard tableau of shape λ has no descent at any position that is not a multiple of B. In
particular c_B(λ) = 0 for every shape with more than m rows.

*Proof.* dim ρ_λ^{H_B} is the multiplicity of ρ_λ in the permutation representation on S_M/H_B (Frobenius
reciprocity), which is K_{λ,(B^m)} by Young's rule. Standardising a semistandard tableau of content (B^m) gives a
standard tableau in which the entries (i−1)B + 1, …, iB lie in a horizontal strip from left to right, that is,
with no descent inside a block, and conversely. K_{λ,μ} is non-zero only if λ dominates μ, and λ dominates
(B^m) exactly when λ has at most m rows. ∎

**Lemma B2 (exact factors for j ≤ 2).** For B ≥ 2, with j = M − λ₁ the number of cells below the first row:

| λ | f_λ | c_B(λ) | at M = 4,096, B = 16 |
|---|---|---|---|
| (M−1, 1) | M − 1 | (m−1)/(M−1) | 2^−4.005 |
| (M−2, 2) | M(M−3)/2 | m(m−1)/(M(M−3)) | 2^−8.005 |
| (M−2, 1, 1) | (M−1)(M−2)/2 | (m−1)(m−2)/((M−1)(M−2)) | 2^−8.016 |

*Proof.* Count H_B-orbits. On positions: m. On unordered pairs: m with both in one block, C(m,2) across two
blocks. On ordered pairs: m and m(m−1). The three permutation modules are 1 + (M−1,1); 1 + (M−1,1) + (M−2,2);
1 + 2(M−1,1) + (M−2,2) + (M−2,1,1). Subtract: the multiplicities are m − 1, C(m,2) and C(m−1,2). ∎

The pair factor is 1/B² to within a factor 1 + O(1/m). The audit's 1/C(B,2) would be the chance that a second
item lands in the one remaining pair-slot of a block of an item already placed; the count that matters is
orbits, and two items in different blocks, which is nearly always the case, are spread over B² places.

The same orbit count shows what the pair term does *not* need. If each block is permuted by a uniform element of
a subgroup G ≤ S_B that is merely transitive, with o₂ orbits on unordered pairs of a block, then the factor of
(M−1,1) is unchanged and that of (M−2,2) becomes (C(m,2) + (o₂−1)m)/f, which is larger by 1 + 2(o₂−1)/(m−1)
only. So translations of a block of 16 (four coins) already give 8 bits per layer on pairs. What the full
symmetric group buys is the rest of the spectrum: the entropy of a layer is m·log₂|G|, and a provable bound on
every shape. §7 returns to this.

### 2.4 Bounds for every shape

For j ≥ 3 the factors are bounded, not computed. Write λ* = (λ₂, λ₃, …) ⊢ j, a = λ₁, b = λ₂, and c(u) for the
content (column minus row) of a cell u.

**Lemma B3 (first row).** c_B(λ) ≤ min( T_B(m−1, j), HC(j, b) ) / N(M, j, b), where T_B(m′, j) is the coefficient
of x^j in (1 + x + ⋯ + x^B)^{m′}; HC(j, b) = Π_{u ∈ (b^q, s)} (m − 1 + c(u)) / j! for j = qb + s, 0 ≤ s < b; and
N(M, j, b) is the number of j-subsets of {1..M} whose c-th smallest element is at least 2c for c ≤ b (manuscript
Lemma 4).

*Proof.* In a semistandard tableau of shape λ and content (B^m) the ones fill the start of the first row, so
every entry below the first row is at least 2; rows 2, 3, … form a semistandard tableau of shape λ* and some
content β on the letters 2..m with β_i ≤ B and Σβ_i = j, and the first row is determined by it. So
K_{λ,(B^m)} ≤ Σ_β K_{λ*,β}. First bound: there are T_B(m−1, j) contents and K_{λ*,β} ≤ f_{λ*}. Second bound: the
sum is at most the number of all semistandard tableaux of shape λ* on m − 1 letters, which is
f_{λ*}·Π_{u∈λ*}(m − 1 + c(u))/j! by the hook-content formula. Among shapes of size j with rows at most b and at
most m − 1 rows, the product is largest at (b^q, s): moving the last cell of the last row to the end of the
first row that is shorter than b raises that cell's content and keeps every factor positive. If (b^q, s) has
more than m − 1 rows so does every such shape, and the number is zero. The denominator is the manuscript's:
f_λ ≥ f_{λ*}·N(M, j, b). ∎

For small j both numerators are about m^j/j! and the denominator about M^j/j!, which is (★). The first numerator
is the manuscript's and wins at B = 2; the second ignores the cap of B copies per letter and wins when B is
large.

**Lemma B4 (hook content).** c_B(λ) ≤ Π_{u∈λ} (m + c(u)) / M!, and over shapes with λ₁ = a and later rows at
most b the right side is largest at (a, b, …, b, s).

*Proof.* K_{λ,(B^m)} is at most the number of semistandard tableaux of shape λ on m letters, f_λ·Π(m + c(u))/M!.
The extremal shape is found as in Lemma B3. ∎

This is the bound that carries the bulk for B ≥ 8. A shape whose rows are all much shorter than M has contents
much smaller than M, the product is far below M!, and nothing more is needed: at B = 16 the hardest group of
shapes has mass 2^26046 and factor at most 2^−3451, a ratio of 7.6 layers against the 13 that pairs need.

**Lemma B5 (sequential).** Let λ₁ ≤ a and λ_i ≤ b for i ≥ 2. Then

    c_B(λ) ≤ Π_{n′ ∈ {M, M−B, M−2B, …}, n′ > a}  min( 1, h_B(a, b, …, b, s) / (n′(n′−1)⋯(n′−B+1)) ),

where (a, b, …, b, s) is the partition of n′ with first row a, then rows of length b, then a remainder s < b,
and h_B is the complete homogeneous symmetric polynomial of degree B in its row lengths.

*Proof.* Let D_k be the number of standard tableaux of shape λ with no descent inside the first k blocks of B
entries. D₀ = f_λ and D_m = K_{λ,(B^m)}. A tableau counted by D_k is a tableau of some shape ν ⊢ kB with that
property and a standard filling of λ/ν, and block k + 1 involves only the B smallest entries of the filling.
Hence, with n′ = M − kB, D_{k+1} = Σ_ν K_{ν,(B^k)} · Σ_κ c^λ_{νκ} · K_{κ,(B,1^{n′−B})} and D_k is the same sum with
f_κ in place of the last factor (Littlewood–Richardson; this is the manuscript's proof of Lemma 5 with h_B for
h₂). So D_{k+1}/D_k ≤ max p_B(κ) over κ ⊆ λ of size n′, where p_B(κ) = K_{κ,(B,1^{n′−B})}/f_κ is the share of
standard tableaux of κ with 1, …, B in the first row.

By the dimension formula of Okounkov and Olshanski for skew shapes, p_B(κ) = h*_B(κ)/(n′)_B with the shifted
complete function h*_B(κ) = Σ_{i₁ ≤ ⋯ ≤ i_B} Π_{s=1}^{B} (κ_{i_s} − B + s). Every non-zero term has all factors
positive: along a term the factor g(s) = κ_{i_s} − B + s rises by at most 1 from s to s + 1, because the row
lengths do not increase, and g(B) = κ_{i_B} ≥ 1, so a negative factor is followed by a zero one. Each positive
factor is at most κ_{i_s}. Therefore p_B(κ) ≤ h_B(κ)/(n′)_B.

h_B is Schur-convex on vectors with non-negative entries: B!·h_B(x) = E(Σ x_i ε_i)^B for independent standard
exponential ε_i, which is symmetric and convex in x. Every κ with κ₁ ≤ a, later rows at most b and size n′ > a
is majorised by (a, b, …, b, s). For n′ ≤ a the single row is allowed and the factor is 1. ∎

For a shape with no long row, h_B(κ) ≈ n′^B/B!, each block contributes 1/B!, and the bound is close to
(1/B!)^m, which is the entropy of a layer. I took the dimension formula from memory (Okounkov and Olshanski,
"Shifted Schur functions", 1997, its theorem on dim λ/μ and its tableau formula for s*_μ) and did not reopen
the paper. The identity, the sign claim and the inequality were checked exactly on all 1,467 pairs of a shape
of at most 13 cells and B ≤ 5, and the lemma on every shape of thirty sizes [RAN, part 1].

**Lemma B6 (refinement).** If B′ divides B then c_B(λ) ≤ c_{B′}(λ). In particular every bound of the manuscript
on c_λ = c₂(λ) holds for c_B with B even.

*Proof.* Split each block into blocks of B′: H_{B′} ≤ H_B, and invariants of the larger group are invariants
of the smaller. ∎

**Lemma B7 (counting).** Σ_λ f_λ·K_{λ,(B^m)} = X_B := M!/(B!)^m. Hence c_B(λ) ≤ X_B/f_λ², and for a set g of
shapes and Φ ≥ max_{λ∈g} c_B(λ),

    Σ_{λ∈g} f_λ² c_B(λ)^R ≤ min( mass(g)·Φ^R,  |g|·X_B·Φ^{R−1} ),      mass(g) ≥ Σ_{λ∈g} f_λ².

*Proof.* The sum is the dimension of the permutation module on S_M/H_B. For one shape,
f_λ²·c^R ≤ f_λ²·Φ^{R−1}·X_B/f_λ². ∎

The second form says that no group of shapes can cost more than the entropy of the layers leaves room for.
It changes no count in the table, where the bulk is far from binding without it; it is kept because it ties
the bound to the floor. The same count gives the floor itself: χ² + 1 ≥ M!/(B!)^{mR}, so at least
log₂(M!)/(m·log₂B!) layers are needed, 3.8 at B = 16.

The mass of a group is bounded as in the manuscript (Lemma 8, lines 202–207), which concerns f_λ only.

### 2.5 The radix pass

Let M = B₁B₂⋯B_D with every B_k ≥ 2, and write a position in mixed radix. Layer k of the pass has as blocks the
sets of B_k positions that agree outside digit k, each permuted uniformly. For B_k = 2 this is the butterfly
pass, which is L steps of the Thorp shuffle; for D = 2 and B₁ = B₂ it is "permute the rows, then the columns".

**Lemma B8 (the pass on single items and pairs).** For the pass gadget, b_λ := β(λ) satisfies

    b_{(M−1,1)} = 0,     b_{(M−2,1,1)} = 0,     b_{(M−2,2)} = 2(D−1) / (M²(M−3)),

whatever the digit sizes.

*Proof.* *One item.* Layer k replaces digit k of its position by a uniform digit. After the pass the position
is uniform.

*Two items* at x ≠ y; let h be the highest digit in which they differ and P_h = B₁⋯B_{h−1}. In layer k < h they
differ in digit h, so they are in different blocks and their digits k become independent and uniform. In
layer h they share a block exactly when their lower digits, by now uniform and independent, all agree, which
has probability 1/P_h; then digit h becomes a uniform ordered pair of distinct digits, and otherwise two
independent uniform digits. In a layer k > h their digits k are equal and untouched so far; they would share a
block only if they agreed everywhere else, and they are distinct positions, so again the digits become
independent and uniform. So the final pair (x′, y′) has all digits other than h independent and uniform, and
digit h uniform on distinct ordered pairs if the lower digits agree, uniform on all pairs if not. Its law Q has

    Σ_{(x′,y′)} Q² = M⁻² · (1 + 1/(P_h(B_h − 1))).

There are M·(B_h − 1)·P_h ordered pairs with highest differing digit h, so the squared Frobenius norm of the
kernel on ordered pairs is M⁻¹·Σ_h ((B_h − 1)P_h + 1) = (M − 1 + D)/M. The kernel on unordered pairs has entries
2Q and gives the same number. The modules decompose as in Lemma B2, the natural representation contributes
nothing, and subtracting gives f_{(M−2,2)}·b_{(M−2,2)} = (D−1)/M and b_{(M−2,1,1)} = 0. ∎

With B_k = 2 this is the manuscript's Lemma 6. The count (M − 1 + D)/M was confirmed exactly for thirteen
radix patterns up to M = 36 [RAN, part 3].

**Lemma B9.** b_λ ≤ min_k c_{B_k}(λ). *Proof.* The transform of the pass is a product of projectors of norm one;
its squared Frobenius norm is at most the rank of any one of them (manuscript Lemma 7). ∎

So a pass counts as one layer beyond pairs, exactly as in the manuscript, and for the same reason: a bound that
credits it with D layers on every shape is the analogue of Conjecture 1′ and is open (§7).

### 2.6 The bound

Group the shapes with j ≥ 3 by a = λ₁ and, within a, by intervals (b_{i−1}, b_i] of λ₂ on a grid of ratio 1.08.
For a group g let mass(g) be the manuscript's bound of Lemma 8 and Φ_B(g) the smallest of the bounds of
Lemmas B3, B4, B5 and (for even B) the manuscript's Lemma 5, taken at b = b_i, and let

    G_B(r) = Σ_g min( mass(g)·Φ_B(g)^r,  p(j_g)·X_B·Φ_B(g)^{r−1} ),

with p(j) ≤ exp(π√(2j/3)) the number of partitions of j.

**Theorem B2.** Let M = B·m.

(a) *R block layers on uniform public partitions (schedule U_B).*

    E_τ χ²_τ = Σ_{λ≠(M)} f_λ² c_B(λ)^R ≤ (M−1)²c₁^R + f₂²c₂^R + f₁₁²c₁₁^R + G_B(R),

with the values of Lemma B2. The equality is exact.

(b) *One relabelled radix pass of D layers, at least one of whose digits is B, and R′ block layers on uniform
public partitions, in any order (schedule P_B).*

    E_τ χ²_τ = Σ_{λ≠(M)} f_λ² b_λ c_B(λ)^{R′} ≤ ((M−3)(D−1)/2)·c₂^{R′} + G_B(R′ + 1).

In both cases E_τ TV_τ ≤ ½·√(E_τ χ²_τ), for inputs chosen as any function of the schedule.

*Proof.* Theorem B1 with Lemma B1; Lemmas B2 and B8 for j ≤ 2; Lemma B9 for the pass on j ≥ 3, which gives
b_λ ≤ c_B(λ) because one of its layers has blocks of B; Lemmas B3 to B7 group by group. ∎

**Corollary (computed).** [RAN `05-block-shuffle-bound.out` for M = 4,096; `05-block-shuffle-bound-more.out`
for M = 1,024 and for the count without each bound] Least number of layers for which Theorem B2 gives
E_τ TV_τ ≤ 2^−κ.

| M | B | pass digits | P_B at κ = 40 / 64 / 128 | binds at κ = 40 | U_B at 40 / 64 / 128 | entropy floor |
|---|---|---|---|---|---|---|
| 4,096 | 2 | 2¹² | 61 / 83 / 147 | j = 3 | 102 / 150 / 278 | 21.1 |
| 4,096 | 4 | 4⁶ | 6 + 24 = **30** / 41 / 73 | j = 3 | 51 / 75 / 139 | 9.2 |
| 4,096 | 8 | 8⁴ | 4 + 16 = **20** / 28 / 49 | j = 3 | 34 / 50 / 93 | 5.5 |
| 4,096 | 16 | 16³ | 3 + 12 = **15** / 21 / 37 | pairs | 26 / 38 / 70 | 3.8 |
| 4,096 | 32 | 32, 32, 4 | 3 + 10 = **13** / 17 / 30 | pairs | 21 / 30 / 56 | 2.9 |
| 4,096 | 64 | 64, 64 | 2 + 8 = **10** / 14 / 25 | pairs | 17 / 25 / 47 | 2.3 |
| 1,024 | 4 | 4⁵ | 28 / 40 / 72 | pairs | 49 / 73 / 137 | 7.5 |
| 1,024 | 16 | 16, 16, 4 | 14 / 20 / 36 | pairs | 25 / 37 / 69 | 3.1 |

Reading it.
- **The B = 2 row is the manuscript's.** With the manuscript's bounds only, the script returns its counts at
  M = 1,024 and 4,096 (61, 83, 147 and 102, 150, 278), and the new bounds do not change them.
- **Pairs.** ((M−3)(D−1)/2)·c₂^{R′} is the exact contribution of (M−2, 2) to the expected χ² of the whole
  permutation. At B = 16 it is 2^{12.0 − 8.005·R′}, which passes 2⁻⁷⁸ at R′ = 12. All terms are non-negative, so
  no argument through ½·√(E χ²) can give fewer layers for this schedule.
- **j = 3** binds at B = 4 and 8 for κ = 40, by one layer, because the pass counts as one layer there
  (Lemma B9). An exact value of b_λ for the three shapes with j = 3 would remove it.
- **The bulk** needs the sequential bound only at B = 4, where the hardest group (first row near 0.35·M with a
  second row almost as long) has mass over bits of 23.0, just below the 25 layers that pairs and triples ask
  for. Without Lemma B5 the count at B = 4 is 47. For B ≥ 8 the hook-content bound alone leaves the bulk far
  from binding.
- **Uniform partitions alone** (U_B) are bound by single items at 2^{24 − R·log₂B}, half the rate of pairs: the
  pass is worth 11 layers at B = 16.

### 2.7 What the audit's paragraph has right and wrong

Right: block permutations of size 16, opened in one masked round, mix 4,096 items in about 15 layers with a
proof and no conjecture. Loose: the rate (1/B² per layer on pairs, 8 bits at B = 16, where it says 1/C(B,2)
and 6.9 bits, so the truth is better than the claim); the group (the layer is uniform on the Young subgroup
S_B^m, whose normaliser is the wreath product S_B ≀ S_m; the Kostka numbers are those of content (B^m)); and
the novelty of the step, which RPM has. It does not say that the matrix has to come from somewhere, which is
where the cost is, nor that bytes fall much less than rounds.

## 3. Checks

[RAN `05-block-shuffle-exact.out`; exact integer or rational arithmetic throughout]

1. **Lemmas B2 to B7 on every shape** of M = 8 to 32 for thirty pairs (M, B), up to 8,349 shapes each, with
   Kostka numbers computed by adding horizontal strips: no violation. The identity
   Σ_λ f_λ K_{λ,(B^m)} = M!/(B!)^m holds in each case.
2. **Theorem B1 against brute force.** For (M, B) = (4,2), (6,2), (6,3), (8,2), (8,4), (9,3) and R up to 4, 3, 4,
   2, 2, 2: the expectation over every sequence of public partitions of the exact χ² of the product of the
   block permutations, computed by convolution on S_M, equals Σ f_λ² c_B(λ)^R as a rational number. For
   example M = 9, B = 3, R = 2: 280 partitions, both sides 54.
3. **Lemma B8** for thirteen radix patterns, from the exact transition kernels on ordered and unordered pairs.
4. **Theorem B2's grouped bound against the exact sum over all shapes** at eight sizes up to M = 40: the bound is
   never below the exact value and is within a bit of it once R is past the bulk (M = 40, B = 8, R = 8: exact
   2^−44.31, bound 2^−44.06).
5. **The block step** (§4.1): for twenty random blocks of 16 over GF(2⁸) with n = 7, t = 2, the local
   computation gives degree-t sharings of Qx; for B = 3 over GF(4) the opened differences have one law for all
   six permutations and all 64 inputs.

6. **The binding term at the real size, without representation theory** [RAN `05-block-shuffle-pairs.out`].
   The law of an ordered pair of positions is pushed through the layers as an M × M array. After the radix
   pass the expected χ² of the pair is (D − 1)/M to seven digits at M = 64, 256, 1,024 and 4,096. After one,
   two and three uniform layers of 16 at M = 4,096 the mean over ten sampled schedules is 1.001, 1.000 and
   0.989 of ((D−1)/M)·c₂^{R′}, with a standard error of about one per cent; at M = 256 over 2,000 schedules it
   is 0.992, 0.992 and 1.009. This is the term that fixes the 15 layers.

7. **The two exact samplers** of §4.3 [RAN, part 6]: the 24 outcomes of the affine sampler give the 24
   permutation matrices of size four once each, with every row computed from one product of two label bits;
   the Fisher–Yates walk on field labels sends the B! choices of indices to B! different arrangements at
   B = 4 and 5, and the Lagrange rows are its permutation matrix.

Not checked: the counts at M = 4,096 in exact or interval arithmetic. They are float evaluations through
log-gamma, as in the manuscript, and move by a whole layer only when a sum changes by a factor near B². The
pair term is in closed form and can be evaluated exactly by hand: at B = 16, R′ = 12 it is
(4093·2/2)·(256·255/(4096·4093))^{12} = 2^{−84.06}.

## 4. The protocol

### 4.1 The block step

A block holds sharings [x₀], …, [x_{B−1}] of items in F^ℓ. Preprocessing supplies, for this block and this layer
only, degree-t sharings of
- the entries Q_{ik} of a uniform B × B permutation matrix,
- uniform masks v₁, …, v_{B−1} ∈ F^ℓ,
- w_i = Σ_{k≥1} Q_{ik}·v_k for i = 0, …, B − 1.

The validators open e_k = (x_k − x₀) − v_k for k = 1, …, B − 1, all blocks of the layer in one batched
reconstruction, and set

    [y_i] = [x₀] + Σ_{k≥1} e_k·[Q_{ik}] + [w_i].

Since each row of Q sums to one, Σ_k Q_{ik}x_k = x₀ + Σ_{k≥1} Q_{ik}(x_k − x₀) = x₀ + Σ_{k≥1} Q_{ik}(e_k + v_k), which
is the right side: y = Qx. The e_k are public, so the right side is a linear combination of degree-t sharings and
has degree t. No multiplication happens online.

For B = 2 and Q = [[1−s, s], [s, 1−s]] this is the paper's switch, e = d + v and [sd] = e·[s] + [sv]
(`papers/shuffle/main.tex` lines 334–345). The audit's formula Q(x − v) + [Qv] opens B vectors per block; opening
differences opens B − 1, which is what makes the two agree at B = 2.

Local work is (B − 1)·ℓ field multiplications per item and layer: about 30 million for the whole shuffle at
B = 16, against 4 million today.

### 4.2 What is opened, and privacy against t < n/3

Per block and layer the adversary sees the B − 1 vectors e_k and, as in every opening, the whole polynomial of
each opened sharing. Each e_k is uniform and independent of everything else, because v_k is uniform, used once
and never opened. Each opened sharing is a public linear combination of preprocessed sharings and constants,
with coefficients that are earlier opened values and the public schedule. These are the only two facts about
the switch that the proof of the manuscript's Theorem 3 uses (lines 317–326: the view is determined by the
opened values and the shares at any t validators, and those have a law that does not depend on the coins or the
honest inputs). So the statement carries over with the following changes, and I claim no more than that the
argument is the same; it should be written out and read.

- *F_prep* deals block tuples (Q, v, w) in place of (s, v, sv), with Q uniform on permutation matrices; the
  corrupt validators choose their shares, the rest is uniform given the secrets.
- *The error* is ε = ½·√(E χ²) of Theorem B2(b).
- *Adaptive corruption, no erasure:* unchanged. The online phase still draws no private randomness; a
  validator's state is its preprocessed shares and what it received, and the simulator explains the shares of a
  newly corrupted validator by solving the linear system of the polynomials already opened.
- *Guaranteed output, the opening rules, and Lemma 9 on systematic openings:* unchanged; an opening does not
  know what its values are for. The rule that a validator never computes on a candidate it has not accepted
  matters as before: a shifted e_k would enter the next sharings multiplied by entries of Q.
- *Number of reconstructions:* layers + 2. Fifteen layers are 17 reconstructions.

The adversary-with-its-own-inputs question: corrupt senders choose items, possibly after seeing the schedule;
the bound is for every input and for inputs that depend on the schedule, and the only output is the list. A
block gives no handle that a switch did not.

### 4.3 Making the block tuples

Masks v are random sharings, as today. Each coordinate of w_i is an inner product Σ_k [Q_{ik}]·[v_k] of degree-t
sharings. The local sum of products is one degree-2t share, so it costs what one product costs in the build: a
random pair at degrees t and 2t and one value opened at degree 2t (`papers/shuffle/main.tex` lines 421–426).
Since the columns of Q sum to one, Σ_i w_i = Σ_k v_k and the last w_i is free: (B − 1)ℓ products per block, which
is the count of opened elements. RPM's second variant also computes [PR] by inner products offline (its
Algorithm 4), and notes that a dearer inner-product protocol would do there.

What is new to preprocessing is [Q]. Three samplers, in order of how much is established.

**(i) B = 4: the affine group.** Every permutation of the four points of GF(2)² is an affine map x ↦ Ax + c,
since AGL(2,2) has 6·4 = 24 elements and acts faithfully. Draw two coins for a column a₁ and open the product
(1 + a₁₁)(1 + a₁₂), discarding the column if it is 1, which reveals only that a discarded column was zero. Draw a
coin s and set a₂ = N·a₁ + s·a₁ for the fixed matrix N = [[0,1],[1,1]] of order three; a₂ runs over the two
vectors outside {0, a₁} (two products). Draw two coins for c. Then A = (a₁ a₂) is uniform on GL(2,2) and the
image y(x) = Ax + c of each of the four points is a pair of shared bits that is *linear* in the shares. Row x of
Q is the indicator of y(x), which needs the one product y₁y₂; three rows, the fourth is one minus the others.
In all about 5.7 coins and 6.3 products per block at two product levels, 9.4 elements sent per item and layer
against 99 for the masks and Qv [MODEL]. Exactly uniform. This does not extend: AGL(k,2) is a proper subgroup of
S_{2^k} for k ≥ 3.

**(ii) Any B: Fisher–Yates on shared labels.** Fix distinct field elements α₀, …, α_{B−1}. Keep shared labels
y₀, …, y_{i−1}, a uniform arrangement of α₀..α_{i−1}. Step i draws a shared indicator vector (h₀, …, h_i) of a
uniform index in {0..i}, computes p_k = h_k·y_k for k < i, and sets y_i = Σ_k p_k + h_i·α_i and
y_k ← y_k − p_k + h_k·α_i. This is the inside-out shuffle and is exactly uniform after step B − 1, at B(B−1)/2
products. An indicator of a uniform index among k values is the tensor of ⌈log₂k⌉ coins (2^w − w − 1 products),
kept only if the publicly opened sum of its entries beyond k is zero. Finally Q_{ik} = L_k(y_i) for the Lagrange
polynomials L_k of the α, linear in the powers y_i², …, y_i^{B−1} (B − 2 products per row, the last row free).
At B = 16: 63 coins and 469 products per block, 105 elements per item and layer against 124 for the masks and
Qv [MODEL]; and B − 1 = 15 sequential product levels, about 21 with the indicators and the powers. Every opened
bit is either a rejection or a masked product, so nothing about Q leaks. The products would be checked the way
the build checks its products today, by random combinations at the end; I have not read that code, and a
circuit of many levels may need the check level by level. Not built.

**(iii) B = 16: the wreath product S₄ ≀ S₄.** Permute each of four sub-blocks by an affine sample and the four
sub-blocks among themselves by a fifth. The image of a position is four shared bits, linear in the samples, and
a row of Q is their indicator at 11 products: 28 coins and 182 products per block at constant depth, 41 elements
per item and layer. This is **not** uniform on S₁₆. By the remark after Lemma B2 its single-item and pair factors
are those of B = 16 to within 1 + 2/m, and its factor on every shape is at most c₄(λ), because the group contains
S₄ on each sub-block. That proves 30 layers, the count of B = 4, and no fewer; whether it proves 15 is Lemma W
of §7.

RPM makes its matrix by having t + 1 validators each deal one, checking each with a linear sketch, and
multiplying them (its Algorithm 2): t matrix products per node. At n = 100 that is 33·B² inner products per
block, 528 per item and layer at B = 16, and each dealer knows its factor. The samplers above cost the same for
every n, and nobody ever holds Q.

## 5. Costs

[MODEL `05-block-shuffle-cost.out`] The unit costs are the build's measurements at n = 100, t = 33, GF(2⁸): 0.99
elements sent per validator for a random sharing, 1.49 for a pair, 1.66 for an opened value, 3.1 for a coin
(`research/pq-shuffle-rs/REPORT.md`, "Preprocessing values"); 2.05 per opened element online with systematic
reconstruction, and a check of 51 bytes to each validator per reconstruction. With B = 2 the model returns
17.07 MB and 8.79 MB where the build measured 17.04 and 8.79. Each preprocessing round beyond the build's seven
is charged one signed root (a 608-byte one-time signature to 99 validators), two rounds per product level.

M = 4,096, n = 100, 32-byte items, 2⁻⁴⁰, MB sent per validator:

| design | layers | steps | preprocessing values | extra signed roots | online | **total** | preprocessing rounds |
|---|---|---|---|---|---|---|---|
| B = 2, today (measured: 17.04, 8.79, 28.0) | 61 | 189 | 17.07 | 0 | 8.79 | 28.1 | 7 |
| B = 4, affine sampler | 30 | 96 | 13.49 | 0.24 | 6.48 | **22.3** | 11 |
| B = 8, Fisher–Yates | 20 | 66 | 13.28 | 1.44 | 5.09 | **21.9** | 31 |
| B = 16, Fisher–Yates | 15 | 51 | 14.19 | 2.53 | 4.14 | **22.9** | 49 |
| B = 32, Fisher–Yates | 13 | 45 | 18.00 | 4.69 | 3.67 | 28.4 | 85 |
| B = 64, Fisher–Yates | 10 | 36 | 24.73 | 8.67 | 2.98 | 38.4 | 151 |
| B = 16, wreath sampler, *if* 15 layers hold | 15 | 51 | 10.30 | 0.48 | 4.14 | *17.0* | 15 |

At 2⁻⁶⁴: 29.5 MB and 129 steps (B = 4), 30.1 MB and 69 steps (B = 16), against 37.3 MB (measured 37.1) and 255.
At 16-byte items the matrix weighs more: 13.0 MB (B = 4) and 17.0 MB (B = 16, Fisher–Yates) against 15.5. At
1,500-byte cells it weighs nothing: 878, 565 and 423 MB for B = 4, 16 and 64 against 1,182.

What the table says.
- **Rounds follow the layer count; bytes do not.** A block layer opens (1 − 1/B)·ℓ elements per item, a switch
  layer ℓ/2. Online bytes at B = 16 are 15·(15/16) against 61/2 layers' worth: 0.47 of today's. The masks and
  Qv scale the same way. The matrix is extra: at 32-byte items the Fisher–Yates matrix of B = 16 costs nearly
  as much as the masks and Qv together.
- **Total bytes are flat from B = 4 to 16** and rise beyond, because the matrix grows as B per item and the
  layer count only as 1/log₂B. B = 16 is where the audit put it, and it is the right place for rounds per byte.
- **The preprocessing gets deep** with Fisher–Yates: 49 broadcast rounds for 7. It is offline, but it is real
  latency before a shuffle can start, and its signed roots are a tenth of the bytes.
- **Under withholding** by t validators every reconstruction falls back to the full codeword, as today; the
  online bytes become those of full reconstruction (about 2.8 times the online column, as 24.25 MB is to 8.79)
  and the steps five per reconstruction: 85 at B = 16 against 315.

**At n = 1,000 the depth decides** [MODEL, rougher: the build's measured parts at n = 1,000 scaled by the
ratios of the table above]. There the build sends 52.6 MB: setup 9.3, preprocessing values 20.0, seals and
roots 9.6 for one part, online 13.6 of which 3.3 is the check of 63 reconstructions
(`research/pq-shuffle-rs/measurements/table.out`). A signed root in a further preprocessing round is a 608-byte
signature to 999 validators, 0.6 MB a round. B = 4 with its four extra rounds comes to about 47 MB in 96 steps.
B = 16 with Fisher–Yates and 42 extra rounds comes to about 67 MB, more than today, with 25 MB of it signed
roots. So at large n the deep sampler does not pay unless its rounds share a signature, and the constant-depth
samplers are the ones to have: the affine one now, the wreath one if Lemma W holds (51 steps and, by
the same scaling, 42 MB).

Against the prior designs of the paper's comparison (`papers/shuffle/main.tex`, Table 3), at the same parameters:

| | steps or rounds online | online, MB | preprocessing, MB | order |
|---|---|---|---|---|
| This shuffle today | 189 | 9.0 | 18.0 | within 2⁻⁴⁰, proved |
| Block shuffle, B = 4 / 16 | 96 / 51 | 6.6 / 4.2 | 14.7 / 17.6 | within 2⁻⁴⁰, proved |
| AsynchroMix switching network | 290 | 111 | 305 to 435 (the paper's estimate) | no bound |
| RPM variant 3 (nodes of 64, 15 layers) | 15 layers | 208 as built; 12 with batch reconstruction (estimate) | 4,200 (estimate) | no bound at this size |
| PowerMix | 2 reconstructions | 1.5 | 8,400 | exact |
| DumboMix2★ | constant | about 10 | at least 20,000 | exact |
| SLIDE (t < n/2, static) | O(n) | 0.5 to 26 | 1,900 to 4,600 | exact |

RPM's third variant is this design at B = 64 with a different matrix sampler and no bound. Theorem B2 gives its
network shape a count (10 layers on uniform partitions after a row-and-column pass, where it uses 15 on the
fixed lattice), and the Fisher–Yates sampler brings its preprocessing from gigabytes to 25 MB. The constant-round
designs keep their advantage in rounds and their cost in preprocessing; against PowerMix's two reconstructions
we stand at 17 where we stood at 63. The figures for this shuffle include message authentication codes online
and seals and signed roots in preprocessing, as in the paper's table.

## 6. Relation to the known shuffles

- **The involution walk.** With the partition hidden, a block layer is the random walk on S_M whose step is
  uniform on a random conjugate of S_B^m; it is conjugation-invariant with eigenvalues c_B(λ). At B = 2 it is
  Bernstein's involution walk at p = ½, whose eigenvalues are the manuscript's c_λ. With the partition public
  each eigenvalue enters to the first power in place of the second (Theorem B1), as in the manuscript. I did
  not find the walk for general B in the literature; the search was three lexical queries over titles and
  abstracts of an OpenAlex snapshot and is not evidence of absence.
- **The Thorp shuffle and the square lattice shuffle.** The radix pass with B = 2 is the Thorp shuffle run for
  log₂M steps. With two digits of √M it is one iteration of Håstad's square lattice shuffle (permute rows, then
  columns, with secret uniform permutations on a public lattice: the same public-structure setting as ours).
  Håstad proves that a constant number of iterations mixes; as quoted by a later paper (arXiv 2305.10867),
  O(1 + σ/log n) iterations give statistical distance 2^−σ, and the published correction says the distance
  falls by a fixed factor every two iterations. I read the abstract and the correction notice only; the paper
  is behind a publisher's wall (doi 10.1002/rsa.20131). Lemma B8 is the exact statement for pairs after one
  iteration at any radix; what our schedule adds is the relabelling, which is what makes every later layer
  count in every representation, and explicit numbers.
- **Swap-or-not, mix-and-cut, sometimes-recurse.** These are switch layers (B = 2) on the affine matchings
  x ↔ x ⊕ K, analysed conditioned on the keys; the paper computes that their bounds need 2,668 layers or more at
  this size. A block version would permute the cosets of a random subspace. Theorem B1 does not cover it, since
  cosets of a subspace are not a uniform partition, and there is no reason to want it here: those
  constructions restrict the matchings so that one point can be enciphered alone, which a committee shuffling
  a whole list does not need.
- **Almost every network.** Theorem B2(a) with Markov's inequality says that all but a small fraction of block
  networks of depth about (2·log₂M + 2κ)/log₂B are within 2^−κ of uniform on all M items: at block size M^ε,
  constant depth. This is the block form of the manuscript's §9, stated here for the sizes computed only.
- **Committee shuffles.** AsynchroMix iterates a butterfly of switches; RPM has the block node and the lattice;
  our first report has the fused butterfly block, whose layer count rests on Conjecture 1′. The block layer on
  a uniform partition is the fused layer for which the proof goes through, because its block law is uniform on
  a group.

## 7. What stands between this and a result

In order, cheapest decisive step first.

1. **Build the block step at B = 4 in the build and measure.** `schedule.rs`: beside `Schedule::proved` and
   `matchings`, a schedule of partitions into blocks from the same seed expansion, with the layer of digit k
   where `butterfly` gives the layer of bit k. `prep.rs`: the affine sampler, matrix shares in the stock, and
   inner-product products (a product becomes a sum of local products before the one opening). `online.rs`: a
   layer opens three vectors per block and combines them with a 4 × 4 shared matrix. I read these files'
   outlines only. Expected from the model: 96 steps, about 22 MB. This decides the cost claims, exercises
   every new piece except a deep sampler, and is days of work.
2. **Extend the exact-view test** of the build (a bijection of the honest randomness under which the joint view
   is identical for every vector of control bits, at four items) to one block of four with all 24 permutations.
   It is the same test on the same number of items.
3. **Write Theorem 3 for block tuples and have it read.** §4.2 says why nothing changes; a referee should check
   the linear-system step with matrix entries as unknowns, and the systematic check with products of opened
   values and matrix shares in the next layer.
4. **Referee the lemmas and recompute the table independently**, in extended precision without log-gamma, as
   the manuscript's referee did. The one step I did not re-derive is the Okounkov–Olshanski formula inside
   Lemma B5; it is needed for B = 4 only (without it the count there is 47), and it was verified exactly on
   every shape up to 13 cells.
5. **Decide B = 16 by its sampler.** Either build Fisher–Yates and accept 49 preprocessing rounds, or prove:

   **Lemma W [OPEN].** For the uniform law on (S₄ ≀ S₄)^m acting on blocks of 16, β(λ) ≤ (1 + C·j²/m)·c₁₆(λ) for
   j = M − λ₁ ≤ J₀, with explicit C and J₀ of about 12.

   With β(λ) ≤ c₄(λ) for the remaining shapes this would give 15 to 17 layers with the constant-depth sampler,
   and about 17 MB. Why it should hold: the number of invariants is the coefficient of s_λ in (h₄[h₄])^m, and
   h₄[h₄] = h₁₆ + (terms s_μ with at least two cells below the first row); a term in which k blocks use a
   non-trivial μ needs 2k of the j cells and is smaller by about (j²/m)^k. For (M−3, 3) the orbit count gives
   C(m,3) + (3m² − m)/2 invariants against C(m,3) + C(m,2), a ratio of 1.023 at m = 256. A toy version supports
   the rest: for the dihedral group S₂ ≀ S₂ on blocks of four against S₄, exact computation over all shapes
   gives expected χ² after 8 layers within 0.2 bit of the full group's for m = 4 to 7 blocks (2^−7.78 against
   2^−7.84 at M = 28), while switches alone are at 2^{+6.9}; the worst ratio of invariants at j = 2, 3, 4 falls
   to 1.33, 1.63, 2.6 at m = 7 from 2, 4, 13 at m = 3 [RAN `05-block-shuffle-wreath-toy.out`]. The first step
   is exact values for j = 3 and 4 by orbit counts, which would already bring the proved count for this
   sampler from 30 to about 25.
6. **A shallow exact sampler for S₁₆** would make the question of step 5 moot from the other side. A balanced
   tree of matrix products over the Fisher–Yates transpositions has depth four and costs about three times the
   products. I did not find one that is both shallow and cheap. One tool for whoever looks: a procedure that
   always ends in a bijection from positions to labels, and whose law is unchanged when all labels are
   renamed, outputs an exactly uniform bijection, and everything it opens that is itself unchanged by
   renaming (which draws collided, when a position was settled) may be public. Opening anything that depends
   on the structure of the labels does harm: if the partition of the positions by the high bits of their
   labels is public, the block law is a coset of the wreath product and no longer S₁₆. I tried parallel
   collision resolution on this principle; it is exact, about as deep as Fisher–Yates and dearer.
7. **Credit a pass with more than one layer.** At B = 16 each further pass multiplies the pair term by
   b_{(M−2,2)} = 2^{−34}, against 2^{−24} for three uniform layers. Four passes would be 12 layers at 2⁻⁴⁰ and six
   would be 18 at 2⁻⁶⁴, if the shapes beyond pairs follow. That is Conjecture 1′ for radix B. It may be easier
   at two or three digits, where the transform is a product of two or three projectors, than at twelve.
8. **Exact b_λ at j = 3** for the radix pass (the computation of Lemma B8 for three items) removes the one layer
   by which j = 3 binds at B = 4 and 8.
9. Inherited and unchanged: the preprocessing has no written proof and is static; quantum queries in the
   channel to senders; the float evaluation.

## 8. What it would change, and what it serves

- **The build** (`research/pq-shuffle-rs`): `schedule.rs`, `prep.rs`, `online.rs` as in step 1; the adapter for
  the admission-key mint is untouched, since it sees a shuffle.
- **The manuscript**: Lemmas B1 to B9 and Theorem B2 become a section beside §§3–4; Theorem 3's hybrid deals
  block tuples; the status paragraph gains the new unread parts.
- **The paper** (`papers/shuffle`): its subject becomes layers of blocks on public partitions, of which public
  matchings are the case B = 2. Table 1 gains the block sizes. The abstract's 61 layers and 189 steps become 30
  and 96, or 15 and 51. The comparison must face RPM the way the cold review said it had to face swap-or-not:
  RPM is the closest prior design, with the same online step, and the honest statement of novelty is the bound,
  the block size and the sampler. The limitation "189 sequential steps against constant-round designs" loses
  most of its weight.
- **pqois**: the fair post-quantum shuffle of its open problem C is this protocol. Its online phase is
  information-theoretic, adaptive, uses the whole committee and no sampled sub-committee, and has guaranteed
  output; what the block layer changes for a deployment is latency. At a wide-area round of a few hundred
  milliseconds, 189 sequential steps are most of a minute and 51 are a quarter of that, which is the
  difference between a shuffle per epoch and a shuffle per few blocks.
- **The larger point** for the way we work: the first report had the block step, costed it, and set it aside
  because "uniform matchings do not fuse" and the fused butterfly needed a conjecture. Both sentences were
  true. The step from there to a theorem was to ask which block law the existing proof already covers, and
  the answer, any law uniform on a group, with the Young subgroup giving Kostka numbers again, was one
  substitution away.

## 9. Judgement

**Real and ready to build**, for B = 4 with the affine sampler (30 layers, 96 steps, about 22 MB, constant-depth
preprocessing; the form for large committees) and for B = 16 with the Fisher–Yates sampler (15 layers, 51
steps, about 23 MB at n = 100, deep preprocessing that does not pay at n = 1,000). The mixing theorem is proved on paper with exact checks at small sizes; the protocol step is
RPM's, with a privacy argument that is the manuscript's and needs a reader; the costs are a model from measured
unit costs and need the build.

**Real if Lemma W holds**, for the form worth having most: blocks of 16 from five affine samples, 51 steps at
about 17 MB and 15 preprocessing rounds. What is proved for that sampler today is the count of B = 4.

It is not a breakthrough in the sense of a new primitive: it is the known permutation-matrix node at the block
size where it pays, with a bound nobody had. It removes the paper's weakest number.

## Sources, and how much of each was read

- The audit report of 23 December: all of it.
- `research/pq-shuffle/PROOF.md`: all. `PRIOR-ART.md`: all. `REPORT.md`: §0 and §3.5. `bound.py`, `costs.py`:
  all. `REFEREE-2.md`: not opened; its repairs are in the manuscript's §7.3–7.4, which I read.
- `papers/shuffle/main.tex`: all. `REVIEW-COLD.md`: the passages on swap-or-not, mix-and-cut and
  sometimes-recurse and the list of fixes, by search; not the whole.
- `research/pq-shuffle-rs/REPORT.md`: the first 140 lines (the three passes and the preprocessing design);
  `measurements/table.out`: all. No source file of the build was read; step 1 of §7 names files from its
  report's table.
- RPM, ePrint 2022/1037: §§3.3, 4.1–4.6 with Algorithms 2 and 4 and the description of the third variant; the
  evaluation by search for its layer count. Its security proof was not read.
- Håstad, "The square lattice shuffle", Random Structures & Algorithms 29 (2006): abstract and the 2015
  correction notice, through a web search; the statement of its Theorem 3.6 as quoted in arXiv 2305.10867.
  Not the paper.
- Morris, Rogaway, Stegers (CRYPTO 2009): the paragraph on Håstad. Bernstein, Mironov, Anari, Czumaj: as the
  manuscript reports them; not reopened.
- Okounkov and Olshanski, "Shifted Schur functions": from memory, not reopened; the formula used was verified
  by exact computation as stated in §2.4.
