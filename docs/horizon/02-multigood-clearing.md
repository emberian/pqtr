# 2. Multi-good dark clearing on the unimodular boundary

22 December 2026. One of six horizon notes. Nothing here is implemented in a protocol or proved in a proof
assistant; the computations are in `02-demand-types.py` beside this file, with their output in `02-demand-types.out`
(standard-library Python, `python3 -I`, about ten seconds).

**This file has two passes, by two authors.** Part I, sections 2.0 to 2.8 and the first reading list, is the first
pass (commit `fc64ec1`). It is kept as it was written. Where the second pass corrects or supersedes one of its
sentences, a note in square brackets beginning "Second pass:" says so at that sentence and points to the section that
replaces it; nothing else in Part I was changed. Part II, sections 2.9 to 2.21, is the second pass, written later the
same day by a different worker who was asked to check the first pass's claims and to take the idea further where it
stopped. Its computations are in `02-clearing-protocols.py` (output `02-clearing-protocols.out`, about seven seconds),
and its checked claims carry the tag **[ran II]**. A reader with ten minutes should read 2.9, which says where the
idea stands after both passes, and then 2.21.

How to read the tags. **[source]** means I opened the passage named and the claim is its content. **[ran]** means the
script checks it. **[arith]** means arithmetic shown here on numbers from a named source. **[new here]** means the
construction or argument is mine, written for this note, and has been checked only as far as the sentence says.

Sources, by the names used below. *B&K*: Baldwin and Klemperer, Econometrica 2019
(`2019-baldwin-klemperer-demand-types-…` in the paper library). *T–Y*: Tran and Yu
(`2017-tran-yu-product-mix-auctions-tropical-geometry-1505.05737`). *Murota*: the 2022 survey
(`2022-murota-discrete-convex-analysis-tool-economics-game-theory-2212.03598`). *BGKL*: Baldwin, Goldberg, Klemperer,
Lock (`2023-…-solving-strong-substitutes-product-mix-auctions-1909.07313`). *L18*: the lane report
`dregg-winter-workshop/docs/papers/consensus-release/lanes/L18-demand-types/report.md`. *The clearing paper*:
`papers/clearing-price/main.tex` and `appendix.tex` in this repository. *The dark-coordination preprint*: ember's
Zenodo v0.3.0.

---

# Part I. The first pass (commit `fc64ec1`)

## 2.0 The short version

Carbon's note says three things about this idea: that the unimodular demand types are the exact language in which a
trader can commit a valuation once and leave with an integral equilibrium guaranteed; that "single claims, complete
sets and interval baskets" is a maximal such language; and that a certificate can replace the price grid. All three
are true, and the first two are other people's theorems that the L18 lane read correctly. What the lane did not do,
and what the clearing paper then recorded as "background that no step uses" (`papers/clearing-price/NOTES.md`, §4), is
turn the theory into a protocol over shares. Doing that exposes one real obstacle and one real opening.

The obstacle is the one the clearing paper names in its last appendix: "We do not know a search for the price whose
opened values depend only on the final price" (`appendix.tex`, "Multiple goods"). For general multi-good bids this is
not a gap in our cleverness alone. I show below that no test built from the aggregate demand around a public query
point can be a function of the final price, and the script exhibits two books with the same price vector and the same
order count whose ascent paths differ.

The opening is that the language ember's venues actually start from is not the general one. Single-good limit orders
on K goods, tied together by one venue-level conversion (the complete set that mints and merges at a fixed value, or
one transmission line between two zones), couple the K books through **one integer**, the converted quantity. For
that language there is a search whose every opened bit is a function of the outputs, whose cost does not grow with
the number of orders, and whose allocation rule is the one-good priority rule we already have, good by good. That
protocol is new here, it is checked in the clear on 300 random books, and it is buildable from the gadgets the
clearing implementation already has.

So the idea is real, with a line through the middle of it: **venue-level couplings clear darkly and cheaply today;
trader-level couplings (either-or bids, interval baskets held by one trader) have an exact and cheap certificate but
no leak-free search and no dark allocation rule yet.** The rest of this note is the evidence for both halves.

[Second pass: the line is real but it is drawn in the wrong place. A leak-free search exists for every book of the
guaranteed kind (2.11); what varies is its cost, and the cost follows the shape of the coupling between goods, not
whether a venue or a trader holds the coupling. Limit orders on interval baskets are single thresholds and clear at a
cost that does not depend on the number of orders (2.13); either-or bids clear in two goods (2.13); goods joined in a
tree by capacity-limited links, which is the energy case, clear for about one extra tenth of a one-good batch per link
(2.12). What stays open is the either-or bid across many goods at once (2.14).]

---

## 2.1 The claim in its strongest true form

**Setting.** K goods traded in indivisible unit lots at integer price levels 0..T−1, in one batch. A committee of
n = 3f+1 validators holds Shamir shares of sealed orders, as in the clearing paper; a static malicious adversary
controls up to f validators and any traders. The venue fixes, at founding, a finite set D of *demand-change vectors*:
the integer directions in which any order's demand is allowed to jump when prices cross one of its indifference
surfaces.

**What the theory gives (established, not ours).** If D is unimodular, then for every finite set of concave
valuations whose demand changes lie in D, and every relevant supply, a competitive equilibrium with integral
allocations exists; and if D is not unimodular there are concave valuations of that type for which none exists
[source: B&K Theorem 4.3 and Corollary 4.4, text lines 1113–1117; Definition 4.2 at 1103]. So a venue that admits
only orders of a unimodular type can promise every trader, before any order is seen, that the batch will clear at a
single price vector with whole-unit fills, whatever the others submit. No trader has to be consulted again. The
interval vectors on an ordered set of K outcomes (every run of consecutive outcomes, which includes each single
outcome and the complete set) are such a set, and they are maximal: no further primitive direction can be admitted
without losing the guarantee [source: B&K §3.2 "consecutive games" and §6.2; ran for K = 3, 4, see 2.2].

**What this note adds (new here).** For the sub-language *single-good limit orders on each of K goods, plus one
conversion facility that exchanges one unit of every good for a fixed amount R of money in either direction*, there is
a committee protocol whose public outputs are the price vector p\*, the converted quantity y\* and the order count,
and in which every opened value is uniform or a function of those outputs. It finds y\* with ⌈log₂(2U+1)⌉ opened
bits, where U bounds the units on one side of the book, and each bit costs K·T sign tests whose results stay shared,
or 12 of them and about 330 products per good if the level is searched digit by digit. At K = 8, T = 256, U = 2,000 that is
12 opened bits and 24,604 hidden comparisons, or 1,180 hidden comparisons and 31,872 products [ran, part 4]. On the
clearing paper's measured unit costs this is roughly 4 MB to 35 MB sent per validator per batch at n = 100, against
0.41 MB for one good [arith, 2.4]; the number does not depend on how many orders are in the batch. Fills are the
clearing paper's priority rule applied to each good with supply shifted by y\*.

**What is not claimed.** That y\* can be hidden (it is the venue's own minted quantity, and on a chain with a public
collateral vault it is visible at settlement regardless). That general either-or bids or trader-held interval baskets
clear with only the price opened: for those the certificate is cheap and exact, the search leaks a path, and the
allocation at ties is an undesigned flow computation. That anything here is strategy-proof: the product-mix auction is
not [source: L18 §1.4 quoting BKL §1]. That the 4–35 MB figure is measured: it is unit costs multiplied by counts.

---

## 2.2 Why it might be real

### The picture

A trader's order is a function, not a number: it says what the trader wants at every price vector. In price space
that function is drawn as a set of walls. On each side of a wall the trader's demand is constant; on the wall the
trader is indifferent between two bundles, and the difference of those two bundles is an integer vector normal to the
wall. B&K call the union of walls the locus of indifference prices and observe that it is a tropical hypersurface
[source: B&K Def. 2.1, via L18 §1.1]; the demand type D is simply the list of wall directions the venue allows. A
limit order for one good has one wall, the hyperplane p_i = L, with normal e_i. An either-or bid ("one unit of good 1
at up to 7 or one unit of good 2 at up to 5, whichever is the better deal") has three walls meeting at a point, with
normals e_1, e_2 and e_1 − e_2: the third is the diagonal wall on which the two deals are equally good.

Putting all orders in one batch superimposes their walls. An equilibrium price is a point where the bundles demanded
there can be chosen to add up to the supply. Where several walls cross, the aggregate demand is the Minkowski sum of
the segments each order is indifferent along, which is a parallelepiped spanned by the wall normals, and each trader
can only supply an end of its own segment. So the integer points the batch can reach are the *corners and lattice
combinations* of that parallelepiped. If the normals at a crossing have determinant ±1, every integer point of the
parallelepiped is such a combination, and the supply, being an integer point inside it, is reachable. If the
determinant is 2, there is an integer point in the middle that no combination of whole choices reaches, and when the
supply is that point there is no equilibrium at any price [source: B&K §4.2.2, lines 1184–1230, the hotel example].
That is the whole content of the unimodularity theorem, and it is why the condition is a property of the *language*
and can be checked once at founding.

### The smallest failure, in our own terms

Two outcomes, YES and NO. Ann wants one claim and does not care which: she values YES at 40 and NO at 30. Bo holds one
complete set, which he can merge for 50; half a set is worth nothing to him. Ann's walls have normals (1,0), (0,1),
(1,−1). Bo's single wall is p_YES + p_NO = 50 with normal (1,1). The determinant of (1,−1) and (1,1) is 2. Ann wants
exactly one claim; Bo will part with both or neither. The script searches every price on the half-integer grid in
[0,120]² and finds no equilibrium; the dual optimum is 60 at prices (30, 20) while the best whole-unit welfare is 50
[ran, part 3]. Replace Ann's either-or bid by two separate limit orders, 40 for YES and 30 for NO, and 231 integer
price vectors clear the same book. This is B&K's hotel example [source: lines 132–141] dressed as a prediction market,
and it says something concrete about venue design: *either-or across outcomes* and *complete-set conversion* are each
harmless and are jointly unsafe, with a determinant equal to the number of outcomes [ran, part 1: 2, 3, 4 for K = 2,
3, 4].

### Which languages are safe, and is the interval language maximal

The strong-substitutes directions are e_i and e_i − e_j: each wall either prices one good against money or trades one
good for another, one for one. They are the edge vectors of the complete graph on the K goods plus money, hence a
network matrix, hence unimodular; B&K note this and that the set is *maximal* as a unimodular set ("It is true (and
easy to show) that the strong substitutes vectors are maximal as a unimodular set of vectors", line 2221). A
unimodular change of basis carries one guaranteed type to another [source: B&K Prop. 4.7], and multiplying by the
upper-triangular matrix of ones carries e_i and e_i − e_j to the runs of consecutive unit vectors [source: B&K lines
946–953]. On an ordered partition of outcomes those runs are: each single outcome, each interval basket, and the
complete set. So Carbon's sentence is right, with one refinement. The interval set is a maximal unimodular set (the
script confirms that every one of the 139 other primitive vectors with entries in [−3,3] for K = 3, and every one of
the 262 with entries in [−2,2] for K = 4, breaks unimodularity when added [ran, part 1]). It is not *the* maximal
language: Danilov and Grishukhin classify the maximal unimodular systems and there are finitely many, of different
shapes, in each dimension [source: B&K footnote 38; I have not read Danilov–Grishukhin]. A venue with unordered
outcomes would choose a different one.

The basis change is worth saying in market words, because it tells a trader what the safe orders *are*. Let c_k be
the claim that pays 1 if the outcome is at most k. A single-outcome claim is c_k − c_{k−1}; an interval basket is
c_i − c_j; the complete set is c_K, a sure payment. In the c coordinates every admitted order is a strong-substitutes
order: a limit on one cumulative claim, or a swap of one cumulative claim for another at a limited price difference.
The complete, unique bid language for strong substitutes is lists of positive and negative "dots" [source: L18 §1.4,
quoting BKL Theorem 3.1], so the interval type has a complete bid language too: dots over the cumulative claims.
"Whichever of these digital puts is the best value" is admissible; "whichever single outcome is cheapest" is not.

### Why the equilibrium is a minimum, and why the certificate is four lines

Give each order j its indirect utility f_j(p) = max over bundles x of u_j(x) − p·x. This is the Legendre–Fenchel
conjugate of the valuation, a convex piecewise-linear function whose kinks are the walls. For a batch with supply s
define the Lyapunov function g(p) = p·s + Σ_j f_j(p). For any price p and any allocation (x_j) with Σ x_j = s,

    Σ_j u_j(x_j)  =  Σ_j (u_j(x_j) − p·x_j) + p·s  ≤  Σ_j f_j(p) + p·s  =  g(p),

with equality exactly when every x_j is a best response at p. So a pair (p, allocation) in which every order receives
something it demands at p and the units add up is, by this one line, simultaneously a welfare-maximising allocation
and a minimiser of g. That pair is the certificate. Checking it needs no search and no grid: one "is this choice a
best response" test per order and one sum per good. In tropical terms f_j is a tropical polynomial, the batch is the
tropical product of the f_j, and a dot is a tropical linear factor [source: T–Y §3 and BGKL eq. 3, via L18 §1.3]; the
statement that the certificate is local per dot is the statement that a product is checked factor by factor.

Unimodularity is what makes the inequality tight for some integral allocation. For strong substitutes more is true,
and it is what an algorithm needs: g is L♮-convex, so a price is a global minimiser as soon as no move p ± χ_X (raise
or lower a subset X of prices by one tick) lowers g [source: Murota Theorem 7.14, line 2152]; the minimisers form a
lattice with a unique least element [source: Murota Theorem 8.3, line 2536]; and starting below it, repeatedly
raising the minimal set of goods that lowers g most reaches the least equilibrium price in exactly ‖p\* − p°‖_∞ steps
[source: Murota Theorem 8.4, line 2544]. The script reproduces all three on 400 random three-good books: an
equilibrium allocation exists at the ascent's endpoint in 400 of 400, the endpoint is the componentwise-least grid
minimiser in 400 of 400, and the step count equals the largest coordinate in 400 of 400 [ran, part 2]. The least
price is a selection rule with no discretion, which is what a venue without an operator needs.

### A worked book

Three goods, six positive dots (values for goods 1, 2, 3): (7,2,0), (6,5,1), (3,6,4), (5,5,5), (2,1,6), (4,0,3); units
for sale (1,2,1). The ascent from zero visits (1,0,0), (2,1,1), (3,2,2), (4,3,3), (5,4,4), (6,5,5) and stops. At
(6,5,5) the first dot takes good 1 (surplus 1), the third and fourth take good 2 (surplus 1 and 0), the fifth takes
good 3 (surplus 1), the second and sixth are unfilled; welfare 7 + 6 + 5 + 6 = 24 equals the minimum of g [ran, part
2]. Note the fourth dot: its surplus is 0 on good 2, on good 3 and on going unfilled, and the second dot is in the
same position, so the price vector alone does not say which of them is filled or with what. That is the tie problem,
and it returns in 2.3.

### The obstacle: a multi-good search talks

In one dimension the clearing paper's search opens the bits 1[E(m) > 0] = 1[m < p\*], each a function of the price.
What is the K-dimensional analogue? The ascent opens, at each step, the set X of goods whose price rises. The script
checks that the k-th point of the ascent is the least minimiser of g over the box of prices at most k, which is what
the least clearing price would be *if every price were capped at k*, with rationing at the cap (400 of 400 books
[ran, part 2]). That is a counterfactual about the book, not a function of p\*: in 258
of the 400 books the path differs from the capped copy min(p\*, k) of the final price, and the script prints two
seven-order books that both end at (7,7,6), one passing through (6,6,5) and the other through (6,6,6). An observer of
the first learns that good 3 lagged the others at a cap of 6, which is a statement about bids that link good 3 to the
others.

One might hope for a cleverer test at each query point. There is none of the local kind [new here]. Take
g(p) = |5 − p_1| + 2|p_2 − p_1 + 4| and g′(p) = |4 − p_1| + 2|p_2 − p_1 + 4|. Both are L♮-convex, and up to a
constant each is the Lyapunov function of a small book: two unit bids for good 1 at 5 (or at 4) against one unit for
sale, and swap orders that give up good 2 for good 1 at a price difference of up to 4. Their least minimisers are
(5,1) and (4,0). At the query point m = (3,0) the differences g(m + χ_X) − g(m) are −3, +2, −1 for
X = {1}, {2}, {1,2} in both functions, since g − g′ is constant for p_1 ≤ 4. So every quantity computable from
aggregate demand in the unit neighbourhood of m is the same, while "is p\*_2 above m_2" has different answers. A test
that is a function of p\* cannot be computed from what is visible at m; it would have to know where the search will
end. The honest reading of the appendix's open sentence is therefore: for trader-level couplings, a search with
public query points leaks counterfactual prices, and a search that leaks nothing must keep its query points secret,
which costs comparisons on shared values *per order* (2.4).

[Second pass: the example is right and the last sentence concludes too much. The question "is p\*_2 above m_2" is not
a question about the point m. It is a question about the hyperplane p_2 = m_2, and it has a test that is a function
of p\*: clear every other good with good 2 pegged at m_2, do the same with good 2 one tick higher, and ask whether
the second is better. For the two functions above that test gives 1 and 0 at m_2 = 0, as it should [ran II, part B].
The pegged prices of the other goods are computed and never opened. Section 2.11 proves this, and shows that for orders which are single thresholds
the hidden part costs nothing per order.]

### The opening: when the coupling is one number

Now take the language the venues start from. Each of the K goods has its own book of limit orders in the clearing
paper's form (a seller supplies q units and bids to buy them back below its reserve, so only demand remains). One
facility converts R units of money into one unit of every good, and back. Write D_i(p) for the units of good i bid
strictly above p, S_i for its supply, and

    lo_i(y) = min { p : D_i(p) ≤ S_i + y },

the clearing paper's price for good i if y extra units were supplied. If the facility mints y sets, good i clears at
any price in the interval from lo_i(y) up to the greatest price at which demand still covers the supply, and that
greatest price is lo_i(y − 1): the interval for y ends where the interval for y − 1 begins [ran, part 4: no violation
on 200 random books]. The facility is content with y only if the prices sum to R (otherwise it would mint or merge
more). Put Φ(y) = Σ_i lo_i(y), a non-increasing staircase. Because the intervals tile, the sets [Φ(y), Φ(y−1)] tile
the axis, and R falls in exactly one family of them: an equilibrium with whole units always exists, which is the
unimodularity theorem for the vectors e_1..e_K and (1,…,1) seen directly. Take y\* to be the least y with Φ(y) ≤ R,
set the prices to lo_i(y\*), and spend the slack R − Φ(y\*) by raising prices in a fixed public order of goods, each no
further than lo_i(y\* − 1).

Why this can be searched darkly: the question "is y too small" is the single bit 1[Φ(y) > R] = 1[y < y\*], a function
of the output y\*. To compute it the committee needs lo_i(y) for the K goods, which are counterfactual prices and must
not be opened; but each is a count, lo_i(y) = Σ_m 1[D_i(m) − S_i − y > 0], of sign tests on values that are *linear in
the shares the committee already holds*, because every query point (m, y) is public and every order sits in one book.
The sign tests are the clearing paper's comparison gadget with the result left in shared form, as its fill-only mode
already does. Their sum is a shared lo_i(y); the K sums add to a shared Φ(y); one more comparison with R is opened.
After y\* is known, the prices come from K ordinary one-good searches at supply S_i + y\*, whose opened bits are
functions of lo(y\*), and from 2K hidden comparisons for the slack rule. The script runs this in the clear on 300
random books with K = 3: the result satisfies the equilibrium conditions in 300 of 300, no equilibrium with a smaller
y exists in 300 of 300 (brute force over all price vectors), and every opened bit equals 1[y < y\*] [ran, part 4].

The reason it works is visible in the picture. The K books are K separate staircases; the facility's wall
p_1 + … + p_K = R is the only wall that involves more than one good; and conservation forces the *same* y through
every book. The K-dimensional search collapses to a one-dimensional search over y, with the K-dimensional part done
under the shares at public query points. Trader-level either-or bids do not collapse this way because each of them is
its own coupling: B orders give B unknown flows, not one.

### Prior work, and what is and is not new

The theory is entirely prior: Danilov, Koshevoy and Murota (2001) for sufficiency, B&K and T–Y for the exact
boundary, Murota and coauthors for the algorithms, Klemperer and the Bank of England for the bid language in use
[source: L18 §1, which I spot-checked against B&K and Murota at the lines cited above]. The idea of checking an
optimisation certificate inside a secure computation instead of running the optimiser there is also prior: de Hoogh,
Schoenmakers and Veeningen's certificate validation, which the clearing paper already cites for its fill-only check;
and there is a line of secure linear programming (Toft 2009; Catrina and de Hoogh 2010) [titles found in an OpenAlex
title search; not opened]. The nearest work in kind is Wallrabenstein and Clifton, "Privacy preserving tâtonnement"
(2012/2014), which I found by title and did not open. In the June 2026 OpenAlex snapshot, no work that cites B&K
(either version), T–Y or Klemperer's 2010 product-mix paper has "priva", "secure", "crypt", "confidential" or
"blockchain" in its title [one citation query, title filter only; a weak negative]. So what appears to be new is
narrow and specific: (i) the observation that the unimodular language of a prediction venue with complete sets
reduces dark clearing to a scalar search with hidden inner prices, at a cost independent of the number of orders;
(ii) the local-indistinguishability argument for why trader-level couplings cannot have an output-determined search
with public queries; (iii) reading the leak of the ascent as "least equilibrium prices under a cap". I make no
novelty claim for (ii) and (iii) beyond not having found them; someone who knows the discrete convex analysis
literature may recognise (iii) as a known property of the Murota–Shioura bound.

---

## 2.3 What stands between it and a result

In order, cheapest decisive step first.

**1. The one-coupling protocol in the existing simulator (days, not weeks).** The clearing implementation
(`research/function-release-rs`, `src/clear.rs`) already has shared level vectors, the masked comparison with a
shared result, Beaver products, and the per-order fill. What has to be added is a good index per slot, the outer loop
over y, the sum of hidden sign bits, and the slack rule. The decisive measurement is traffic per validator at K = 8,
T = 256, n = 100, 1,000 orders, in the two search shapes of 2.4, so that the 4–35 MB estimate is replaced by a number.
It could turn out false in one specific way: the hidden comparisons here have a range of the whole book (β is the
total units), and the paper's comparison preprocessing was tuned for a few dozen opened comparisons per batch, not
tens of thousands; if its cost per comparison does not fall when batched, the all-levels-at-once shape is too heavy
and only the digit-wise shape (about 240 rounds) survives, which is slow in wall-clock terms at one round per block.

**2. The privacy statement for it.** The clearing paper's Lemma "masked transcript" (`appendix.tex`, Lemma A4)
applies verbatim if every opened value is masked by a fresh uniform secret or is a function of the ideal outputs.
The ideal functionality gains y\* and loses nothing else, provided the slack rule's hidden comparisons are not
opened. One point needs care and is the kind of thing that was missed before: ask what a trader with its own orders
in several books can compute from (p\*, y\*) over repeated batches. A trader who adds a unit of demand in good j moves
y\* and thereby the prices of the *other* goods, so it can probe other books' curves through its own; in one good the
same probing exists but is confined to the one book. This is a property of the outputs, not of the protocol, and the
statement should say so in the body rather than in a limitations list.

**3. Decide what to do about y\*.** If the venue's collateral vault is public, y\* is public and nothing is lost.
If settlement is shielded, opening y\* is a real disclosure: it is the common net excess of every book at the clearing
price. The alternatives are a hidden outer search (the queries then depend on hidden bits, so every y in the range
must be tried: about 2U times the cost) or a coarse reveal (open only the high bits of y\* and search the rest
hidden). The measurement in step 1 prices both.

**4. Per-good order counts, or a hidden good index.** If the slot names the good, the count of orders per good is
public (the paper already publishes the total, and notes it can be padded with zero-quantity orders). Hiding the good
needs a joint one-hot over (good, level): about K times the per-slot preprocessing of a full-width level vector,
which at the paper's figures is roughly 14 MB per validator per 1,000 orders [arith, 2.4]. This is a choice for
ember, not a technical unknown.

**5. A dark allocation rule for dots (the first genuinely open design problem).** For trader-level either-or bids the
price does not determine the fills: at the least price ties are the rule (every one of L18's random books had one,
and independent tie-breaking cleared in 18% of profiles at K = 2 [source: L18 §4 table]). BGKL's allocation algorithm
perturbs and projects adaptively [source: L18 §1.5, quoting BGKL §2.5]; for positive dots the problem is a bipartite
flow between tied dots and residual units. What is needed is a canonical rule that is a fixed circuit: the analogue
of "priority order at the price". One exists in principle [new here, not run]: process dots in slot order and give
each the lowest-indexed tied option that leaves the rest of the book satisfiable. By Hall's theorem "satisfiable" is a
set of inequalities between subset counts (for every set X of goods, the dots that must be served from X do not
exceed the units left in X, and the dots that can be served from X cover the units of X that must be sold), so the
rule completes by construction and every test is a comparison on aggregates. Its cost is the trouble: about
2·2^K hidden comparisons per dot and option, B·K·2^(K+1) in all, which is 14,400 at K = 3 and 300 dots (about 19 MB
at the unit cost of 2.4) and 1.2 million at K = 8. So the either-or language is affordable today for two or three
goods and not for eight, and the open problem is a canonical tie rule whose cost is polynomial in K; the structure
to exploit is that the tied dots and residual units at a least price form a small bipartite graph, not the whole
book.

[Second pass: the rule was run and completes with the optimal value on 500 of 500 books [ran II, part F]. The count
of 2·2^K comparisons per dot is avoidable: sort the dots into tie classes first (at most 2^(K+1) − K − 2 of them),
decide the flows between classes and goods on the class counts, and ration inside a class by slot order with the
clamp of 2.10. The work that grows with 2^K is then done once on aggregates, not once per dot. See 2.13.]

**6. The search for dots.** Three ways forward, none closed. (a) Accept the path leak and bound it: start the ascent
from a public reference (the last batch's price less a margin), so that the path is short and what leaks is "least
prices under caps between the reference and p\*". (b) Find a non-local output-determined test; the counterexample
above rules out tests on the unit neighbourhood of a public point, not, for instance, tests on aggregates along a
whole line. (c) Reduce the cost of hidden comparisons by an order of magnitude or two, after which a fully hidden
ascent from a warm start is affordable. The cheapest experiment is for (a): measure on realistic books how often the
path from a one-tick-stale reference differs from the capped copy of p\*, since if it rarely does the leak is small in
practice even though it is not zero in principle.

**7. More than one coupling.** Two conversion facilities (say, complete sets on two independent partitions, or three
zones on a line) give a two-dimensional y. Nesting the scalar search multiplies the hidden work by the number of
outer steps, about 12, per extra coupling; that is tolerable for two or three and not beyond. A tree of couplings (a
radial network) should admit elimination from the leaves, with each leaf's hidden price-versus-flow staircase passed
upward; I have not worked this out. Meshed couplings are the general problem again.

[Second pass: worked out and checked in 2.12. The leaf's staircase is passed upward clamped to the capacity of its
link, and the prices come back down as clamps of the parent's price.]

**8. Mechanisation.** The price theorem of the clearing paper (`equilibrium_iff_interval`, `price_least_equilibrium`
in the Isabelle session `Function_Release`) is the K = 1 case. The tiling identity hi_i(y) = lo_i(y−1), the existence
of y\*, and "the opened bits are functions of (y\*, p\*)" are short statements over the same definitions. Proving them
there is the way to carry this from a note into the main line with the same standard as the rest.

---

## 2.4 What it costs, with the arithmetic shown

All unit costs are from the clearing paper's measured table for n = 100, 1,000 orders, 256 levels
(`appendix.tex`, Table "Traffic in every setting"), and are per validator per batch.

*A hidden comparison.* The fill-only mode differs from the residual mode by one unopened comparison per order (and
two products for the certificate). Its preprocessing is 1,556.9 kB against 235.5 kB and its clearing values 21.2 kB
against 9.9 kB, for 1,000 orders in the 4-way, 2-bit rows. So one hidden comparison costs at most
(1,556.9 − 235.5)/1,000 = 1.32 kB of preprocessing and (21.2 − 9.9)/1,000 = 11 B online. This is an upper estimate,
since it charges the certificate to the comparison.

*A product.* A slot in 2-bit digits uses 13 secret products ("four 2-bit digits cost 13", `appendix.tex`, "Digit
decomposition") and the whole residual preprocessing is 235.5 kB per 1,000 slots, so a product costs at most
235.5/13 = 18 B. Also an upper estimate.

[Second pass: the table gives a sharper figure. The bisection rows with 8-bit and 2-bit digits differ by 247 − 13 =
234 products per slot and by 1,729.3 − 230.5 = 1,498.8 kB per 1,000 slots, so a preprocessed product costs 6.4 B. A
comparison's table at 13 bits has 192 entries (`width` in `src/lib.rs`), and 192 × 6.4 B = 1.23 kB agrees with the
1.32 kB above. Section 2.18 uses these units.]

*A full-width level vector per slot.* The hidden sign tests need D_i(m) at every level m as a linear form, which
needs the one-hot level vector undecomposed: the 8-bit-digit row, 1,729.3 kB per 1,000 slots, against 235.5 kB.

*The one-coupling search at K = 8, T = 256, at most 2,000 units a side.* Twelve outer steps [ran].
All levels at once: 12 × (8 × 256 + 1) + 16 = 24,604 hidden comparisons × 1.33 kB = 32.8 MB, in about 12 × 4 = 48
rounds of openings. Digit by digit (four 2-bit digits, three sign tests per digit, the tested levels selected by
products with the one-hot of the digits found so far): 12 × (8 × 12 + 1) + 16 = 1,180 hidden comparisons × 1.33 kB =
1.6 MB, plus 31,872 products × 18 B = 0.6 MB, in about 12 × 4 × 5 = 240 rounds. Add 1.7 MB for the slots and the K
final one-good searches (about 0.01 MB each). **Total: roughly 4 MB at 240 rounds, or 35 MB at 48 rounds, against
0.41 MB at 17 rounds for one good** (the paper's unit, residual row). Neither end depends on the number of orders
beyond the 1.7 MB of slots. A 4-way outer search halves the rounds and triples the comparisons.

*Hiding the good.* A joint one-hot over 8 × 256 cells is about 8.3 times a 256-cell vector: 8.3 × 1.73 MB = 14 MB per
1,000 orders.

*Dots, for contrast, at K = 8 and 300 orders.* Evaluating every dot's demand at one public price needs the order of
the K + 1 values b_i − p_i, which is K(K+1)/2 = 36 comparisons of shared values per dot: 10,800 hidden comparisons,
14 MB, per price point; at K = 3 it is 6 per dot, 1,800, 2.4 MB. The certificate is one such evaluation plus K sums,
and the least-price test adds 2^K − 1 = 255 comparisons on aggregates. An ascent step is one evaluation plus the
subset counts (2^K products per dot, 76,800 products, 1.4 MB) plus 255 comparisons: about 16 MB per step. From a cold
start at 256 levels that is gigabytes; from a reference a few ticks away it is tens of megabytes, with the path
leak. The clearing paper's appendix suggests shared step vectors for b_1, b_2 and b_1 − b_2 so that a two-good
membership test is a product of two lookups (`research/function-release/dots2.py` checks the identity at 7 levels);
for K goods that is K(K+1)/2 vectors per dot whose mutual consistency then has to be enforced, which I have not
costed.

What these numbers say: the comparison, not the product, is the unit that decides feasibility, and the one-coupling
language wins because its comparison count is K·T·log U instead of B·K². A cheaper hidden comparison (the paper's
gadget preprocesses digit tables of a mask over a 13- or 19-bit field per comparison) would move every figure in this
section, and is worth more to multi-good clearing than any other single optimisation.

---

## 2.5 What the outputs reveal, compared with one good

*One good* (clearing paper, "Information revealed by the price"): a positive price equals some order's limit; with
no crossing orders it is the highest bid; it does not reveal whether a trade occurred.

*K books and one coupling.* Each p\*_i is either lo_i(y\*), which is a resting limit in book i by the one-good
argument, or was raised by the slack rule, in which case it lies in a gap of book i and only the goods earlier in the
public order sit at the top of their intervals. New relative to one good: y\* is an aggregate of every book at once
(the common net absorption), and a non-zero y\* says that at least |y\*| units changed hands in every book, so the
property "the price does not reveal whether a trade occurred" survives only at y\* = 0. And prices are linked: the
sum is R, so K − 1 numbers are free, and a trader active in one book moves the others through y\*.

*Dots.* The least price is K equalities each met by some committed dot, of the form p_i = b_i or
p_i − p_j = b_i − b_j [source: L18 §2.3 and `price_support.py`, 300 of 300 and 150 of 150 books]. So a K-good price
names K indifference relations among bids where a one-good price names one limit. A search with public queries adds
the capped-price path of 2.2.

*What no design removes.* A fill tells its owner that a counterparty existed; ember's preprint puts this first among
the things a contract leaks before any cryptography (§3.2, §4.2 there, via L18 §2.3). The aggregate on a full grid is
the anonymised book [source: L18 §3.1; `appendix.tex` "Multiple goods"], so "open the aggregate, then take the
argmin" is not a design at any K. And price-space commitments cannot express a compulsory bundle request: two
suppliers with the same indifference walls can differ on a bundle that is never demanded, which is the preprint's
"price summaries" failure and B&K's Lemma 2.12 [source: L18 §2.1].

---

## 2.6 The energy aim

Goods are (zone, period) pairs. What the theory buys, and what it does not:

*A transport network is strong substitutes.* Moving a unit from zone a to zone b is the direction e_a − e_b; the
arc-node incidence vectors of any directed graph form a network matrix, which is totally unimodular. So unit lots
with lossless transport (and lossless storage, an arc between periods) keep whole-unit equilibria with integral zonal
prices [source: L18 §2.4, ran there for small sizes; ran here for three zones, part 5: worst determinant 1]. Two
zones joined by one line is exactly the one-coupling protocol: y is the flow, the test is whether the importing
zone's hidden price still exceeds the exporting zone's, and the line's capacity is a public cap on y. The flow is a
physical fact that the system operator publishes anyway, so opening y\* costs nothing there. This is the shape of
capacity-based market coupling between bidding zones (said from memory of how European day-ahead coupling is
described; I read no power-market source).

*Kirchhoff's voltage law is not a transport model.* In a DC power-flow model the flows are fixed linear functions of
the injections, and holding one line at its limit moves the injections along directions that are not unit swaps. For
three buses with equal reactances those directions are (1,−2,1), (−2,1,1), (1,1,−2), and with the unit vectors their
worst determinant is 3 [ran, part 5]. So with indivisible lots a meshed AC grid loses the guarantee. With divisible
megawatts it does not need it: the problem is a linear programme, equilibrium is LP duality, and the certificate of
2.2 is the pair (dispatch, nodal prices) with complementary slackness. Megawatt-hours are close to divisible, so for
energy the binding condition is concavity, not unimodularity.

*Unit commitment is outside.* A plant with a minimum output or a start-up cost is not a concave valuation; no demand
type repairs that [source: B&K §4.1, via L18 §0], and the clearing paper's appendix already says such a plant "has no
order of this kind at all". Blocks across consecutive periods are complements in time; they coexist with a network
for two periods and with storage for none [source: L18 §2.4 table]. So the dream's first reachable instance is: convex
generation and load in unit lots, zones on a tree with controllable links, periods cleared one at a time or coupled
by one storage facility. That is a small corner of dispatch and it is a real market.

---

## 2.7 What it would change, and which aims it serves

In the clearing paper: the appendix paragraph "Multiple goods" becomes a section with a result (the one-coupling
theorem, its privacy statement with y\* in the output, and the measured cost), and the sentence "we do not know a
search…" becomes a precise statement of what is open (trader-level couplings) with the indistinguishability example
as the reason. The related-work entry for the earlier preprint's histogram stays; B&K, T–Y, Murota and BGKL enter as
the source of the language rather than as "background that no step uses". The multi-unit fill should move inside the
computation at the same time (two cyclic comparisons per order, per Carbon's finding 13), because the per-good
priority rule is reused K times here and would multiply that leak.

[Second pass: done on paper in 2.10. One sign per order suffices, because the two clamps of neighbouring orders
telescope, and about 2√B comparisons suffice for the whole batch, because the residual falls monotonically along the
slots.]

In the code: `research/function-release-rs` gains a good index, the outer search and the slack rule; no new gadget.
In the settlement design (`docs/clearing-settlement.md`, which I did not read for this note) the conversion facility
needs a conservation rule of its own: y\* sets minted against R·y\* of collateral.

Which of ember's aims it serves. The dClutch charter of an "enforceable confidential dClutch": its base language,
single claims plus complete-set split and merge, is exactly the one-coupling language, so this is a path to a dark
dClutch batch with integral fills and a price nobody set. The energy-dispatch aim: the two-zone coupled market is the
first instance, and the note says plainly where dispatch leaves the theory. The stated wish for instruments "whose
behaviour can be stated in closed form": the equilibrium here is "the least y with Φ(y) ≤ R", a sentence. And the
research framing: the line between venue-level and trader-level coupling is a finding about what dark markets can
leave undecided, in the vocabulary of ember's own preprint (a trader-level coupling is one more thing the market
would have to decide jointly and privately; a venue-level coupling is decided by one public number).

---

## 2.8 Judgement

**The boundary is real and it is other people's theorem; the one-coupling dark clearing is real and ready to build;
the general multi-good dark clearing is real only if one named thing is found: an allocation rule for ties among
dots whose cost is polynomial in the number of goods, and with it either an output-determined search or an accepted,
bounded path leak. For two or three goods the general language is already within reach at tens of megabytes per
validator.**

Carbon's summary overstates in two places and understates in one. "Proof-carrying Legendre–Fenchel certificates" do
replace the T^K grid for *checking* a price, exactly and locally, but only for positive dots (with one negative dot
the per-dot check is unsound [source: L18 §3.4 and `cert_check.py`]), and a certificate checked on shares convinces
only those who trust the committee, as the clearing paper says of its own fill-only check. "Associative tropical
affine clamp prefix scans in O(log n) depth" I could not trace to any source in the lanes and have not evaluated; the
one-good priority rule is a prefix sum and does parallelise, which may be what was meant. [Second pass: the source
is ember's own note `dregg-winter-workshop/docs/notes/dark-ladder.md` ("A whole segment has form B(x) =
max(L,min(H,x+d)) … These summaries associate, permitting a parallel prefix scan"), with the algebra proved in
`DarkLadder.lean` there. It turns out to be the right algebra for three things in this note: the multi-unit fill
(2.10), the staircase a subtree shows its parent, and the prices down a chain of links (2.12).] The understatement: the
complete-set language is not merely "a maximal unimodular language" to be cited; it is the case in which the whole
K-dimensional problem collapses to a scalar, and that is the result worth having first.

---

## What I read and did not read (first pass)

Read in full: the L18 report; the clearing paper's `main.tex` and `appendix.tex`. Read at the passages cited: B&K
(§3.2, §4 statement and intuition, §6.1–6.2), Murota (Theorems 7.14–7.16, 8.3, 8.4 and the surrounding algorithm
text). Not opened for this note, relied on through L18's quotations: T–Y, BGKL, BKL, Klemperer 2018, Ausubel 2006,
Hsu et al., Paes Leme–Wong, and ember's preprint itself (I used L18's citations of its §2.2, §3.2, §4.2, §5.1, §7.1,
§9). Not read: `docs/clearing-settlement.md`; the ancestor notes `dark-ladder.md`, `market-arithmetic.md`,
`private-dispatch.md`; the Rust in `research/function-release-rs` (I listed its files and rely on the paper's
description of its gadgets); Danilov–Grishukhin; Murota–Shioura 2014; any power-systems source (the DC example is
textbook algebra done by hand and checked by determinant). `negatives-revisited/report.md` has no section on
clearing (keyword search only). Literature search: four OpenAlex queries by title and citation; nothing found was
opened, so every prior-work sentence in 2.2 about cryptographic clearing is from titles and from the clearing paper's
own related-work section.

---

# Part II. The second pass

## 2.9 Where the idea stands after both passes

The first pass established the boundary from the sources and found one protocol: K one-good books tied by a
complete-set conversion clear by a bisection on the converted quantity. I re-ran its script, read the passages of
Baldwin–Klemperer and Murota it cites, and found its computed claims sound. It stopped at four places: it judged that
couplings held by traders have no search whose openings are determined by the output; it left trees of couplings and
tie allocation unworked; it could not trace the "clamp prefix scan"; and it left the one-good multi-unit leak as a
recommendation. This pass takes each of those further. Five results, with their status.

**R1. The fill is computed inside, for multi-unit orders too, with one sign per order and about 2√B comparisons per
batch** (2.10). Proved here in four lines; checked on 3,000 books [ran II, part A]. It removes the leak by which two
small orders around a victim's slot read the victim's quantity, and it makes the fill-only mode nearly as cheap as
the residual mode it replaces.

**R2. Every book of a guaranteed type has a search whose opened bits are functions of the least price vector**
(2.11). The bit for good i at level m is the sign of a *projected* slope: the excess demand for good i at m after all
goods not yet fixed have been cleared, under the shares, with good i pegged at m; in market words, whether some set
of goods containing good i is still over-demanded there. Proved here from one cited property of L♮-convex functions;
checked on 1,000 functions [ran II, part B]. Multi-good dark clearing is therefore
variable elimination, and its cost is the cost of eliminating variables under shares.

**R3. Goods on a tree of capacity-limited links clear at one-good cost plus a constant per link** (2.12). The
staircase that a subtree shows its parent is its own staircase clamped to the link's capacity; the root's price comes
from the clearing paper's search; every other price is its parent's price clamped to a band the subtree computed on
the way up. Proved (Lemma C) and checked against brute force on 1,300 random networks, prices, opened bits, flows and
fills [ran II, part D]. This is zonal energy with radial links, and periods joined by a store.

**R4. The price of good i is the value to the whole book of one more unit of i** (2.15): p\*_i = W(s + e_i) − W(s).
Known (Gul and Stacchetti 1999, cited from memory), checked here on 500 books [ran II, part C]. It is the exact
answer to "what does the price vector reveal", and it tells an adversary with its own orders what it can probe.

**R5. The Legendre–Fenchel certificate splits into one line per order, which that order's owner can check alone, and
one balance equation, which a ledger checks** (2.17). So the correctness of a multi-good clearing need not rest on
the search at all. This is the sense in which "a certificate that anyone checks" is true without a proof system.

**The claim a cryptographer would sign.** Take the clearing paper's setting unchanged: n = 3f + 1 validators hold
Shamir shares of degree f; a static malicious adversary controls up to f of them and any traders; preprocessing and
private channels are ideal; an opening is admissible if it is masked by a fresh uniform secret or is a function of
the public output, so that the paper's lemma "masked transcript" yields a perfect simulation (`appendix.tex`, the
fifth numbered statement of the appendix and the privacy theorem after it; the first pass calls the lemma A4). Let the goods be the nodes of a tree whose edges are lossless links with public integer
capacities, and let every order be a one-good limit order of the paper's form at one node. Then there is a protocol
in this setting whose public output is the least equilibrium price of every node and the number of orders at every
node; in which a trader publishes one masked order and nothing afterwards; in which fills and link flows are whole
units, form a competitive equilibrium at those prices and maximise welfare; and in which each trader learns its own
fill and nothing else. Beyond the paper's order slots, the hidden work is two level searches per link, 26
comparisons whose results stay shared and about 1,250 products, which is about 50 kB per validator per link at
n = 100 on the paper's measured unit costs [arith, 2.18], and does not grow with the number of orders. *Established:*
the algorithm, in the clear, against brute force; Lemma C; that each opened value is masked or equals a stated
function of the output. *Not established:* an implementation, a measurement, a machine-checked statement, security
under real preprocessing beyond what the paper already proves for its own gadgets, and anything about incentives.

For couplings that are not trees the same construction applies with nesting, and each price coordinate that must be
free at the same time as another multiplies the hidden work by about twelve (2.13). That covers, at a few megabytes,
three or four ordered outcomes with every interval basket, and either-or bids between two goods. It does not cover
either-or bids across eight goods; 2.14 says what would.

---

## 2.10 One good first: the fill belongs inside the computation

**The leak.** In the clearing paper's multi-unit mode the committee opens z_o = y_o·rem_o + ρ_o, and the trader, who
knows ρ_o and its own quantity, recovers rem_o, the supply left at the price when its turn comes (`main.tex`, "Fill
computation"). The paper says what this gives away to one trader: the one with the highest priority at the price
learns the residual supply exactly, and "A trader who submits a small order at every level obtains one such integer
in every batch, where the fill-only mode would reveal one bit" (`main.tex`, "Information revealed to traders").
Carbon's finding 13 is what two traders get. Slots are reserved in public before orders are placed, so an adversary
can take the slots on either side of a victim and put a one-unit order in each. If all three are at the price, rem_before − rem_after − 1 is the victim's quantity, exactly. The
script varies the victim's quantity from 1 to 15 in a fixed book: the residual mode gives the adversary 15 different
views [ran II, part A]. Writing rem_o into the ideal functionality makes the simulation go through and leaves the
leak where it was.

**The formula was already in ember's notes.** `dregg-winter-workshop/docs/notes/market-arithmetic.md` gives the
quantity assigned to order i at the price as min(R, S_i) − min(R, S_{i−1}), where R is the capacity left at the price
and S_i the cumulative quantity through i, and remarks: "One parallel layer of private clipping covers every prefix."
The clearing paper leaves that clipping to the trader's laptop. The repair is to do it in the committee, and the
telescoping form makes it cost less than the two comparisons per order that Carbon suggested.

**Lemma (telescoped clamp).** Let y_o = q_o·1[L_o = p\*] for every slot o, let R_o = S⋆ − Σ_{o′<o} y_{o′}, defined
for every slot whether or not its order is at the price, and let M_o = max(R_o, 0). Then the paper's fill is

    x_o  =  q_o·1[L_o > p*]  +  M_o − M_{o+1}.

*Proof.* If L_o ≠ p\* then y_o = 0, so R_{o+1} = R_o and the difference vanishes; the paper's fill is q_o or 0
according to the first term. If L_o = p\* then R_o is the paper's rem_o and R_{o+1} = R_o − q_o. When R_o ≤ 0 both
maxima are 0. When 0 < R_o ≤ q_o the difference is R_o. When R_o > q_o it is q_o. In each case it equals
min(max(rem_o, 0), q_o). ∎ [ran II: equal on 3,000 random books.]

So the committee needs, for each slot, the one bit t_o = 1[R_o > 0] in shared form and the one product M_o = t_o·R_o.
Everything else is linear in sharings it already holds after the search: y_o, 1[L_o > p\*] and S⋆.

**Fewer comparisons, because the residual only falls.** R_o is non-increasing in o, so the bits t_o are a run of ones
followed by a run of zeros, and the single place where they switch is the marginal slot. That place must not be
opened: it would name an order whose limit is the price. But it can be *searched* with hidden answers. Cut the slots
into blocks of √B. Compare R at the first slot of every block, keeping the results shared. Differencing those bits
gives a shared one-hot vector that marks the block containing the switch. Use it to select that block's √B residuals
(B products, one per slot), compare those, and expand the result back to all slots (B more products). That is
2√B comparisons and 2B products in place of B comparisons, and it returns every t_o [ran II: all signs correct on
3,000 books]. With three levels it is about 3·B^(1/3) comparisons and 4B products. This is the price search
continued below the tick: the paper's search stops at the level, and the allocation is the same search over slots,
where the answer is nobody's business and so stays shared.

**What it costs** [arith; unit costs in 2.18]. For 1,000 unit orders the paper's fill-only mode spends 1,000
comparisons at 1.32 kB, which is why it costs 1,763 kB against 410 kB. The block search spends 64 comparisons and
2,000 further products: 1,763 − 936 × 1.32 + 2,000 × 0.015 ≈ 560 kB. For multi-unit orders the field has 19 bits and
a comparison's table has 1,536 entries, about 15 kB (`research/function-release-rs/REPORT.md`); one comparison per
order would be 15 MB, and the code accordingly refuses the combination (`Config::valid` rejects `bits > 0` with
`Mode::Bit`). The block search needs 64 × 15 kB + 3,000 × 21 B ≈ 1.0 MB on top of the multi-unit mode's 0.86 MB, or
0.6 MB with three levels. A comparison table in four digits instead of two (128 entries at 19 bits, two more rounds;
not built) would bring the whole addition to about 0.15 MB. The clamp adds about six rounds of openings.

**What the fix leaves.** Each trader learns its fill and no more. The adversary with the two neighbouring slots now
sees its own two fills, each 0 or 1: across the fifteen victim quantities it has two views, one for quantities up to
11 and one from 12 up, the point at which the supply runs out before its second order [ran II]. That residue is in
the rule, not the protocol: under any priority rationing your fill says whether the supply ran out before your turn.
Removing it means changing the rule, for which ember's preprint has the lever (a deferred, randomised allocation
among orders at the price); I have not designed that here.

**Two loose ends.** The paper's fill-only mode opens one random linear combination that vanishes if units are
conserved and every fill is in demand; for unit orders "in demand" is the product (x − s)(s + y − x) = 0. For
multi-unit orders it is a range, 0 ≤ x_o − q_o·s_o ≤ y_o, and I have not found a one-product identity for it; the
conservation half carries over as it is. And the ideal functionality of `appendix.tex` should then have one mode:
v_o is the fill.

---

## 2.11 Why a multi-good search can be silent: projected slopes

In one good the opened bit is the sign of the excess demand at a tested level, and it equals 1[m < p\*] because the
Lyapunov function g of 2.2 is convex in one variable: left of its minimiser it slopes down. The first pass looked
for the analogue in K goods among tests made at a public *point* m of price space, and showed correctly that there
is none. The analogue is elsewhere.

**Lemma P (projection).** Let g be L♮-convex on a box of Z^K with least minimiser p\*. For a coordinate i put
h_i(m) = min { g(p) : p_i = m }. Then

    1[ h_i(m+1) < h_i(m) ]  =  1[ m < p*_i ]      for every level m.

Moreover, g with coordinate i fixed at p\*_i is L♮-convex in the remaining coordinates and its least minimiser is p\*
with coordinate i removed.

*Proof.* Partial minimisation preserves L♮-convexity (Murota 2003; cited from memory, not re-read for this note), and
an L♮-convex function of one integer variable is a convex one (Murota 2022, the survey's line 1839: "g(t−1) + g(t+1) ≥
2g(t)"). So h_i is convex. Its set of minimisers is the projection onto coordinate i of the set of minimisers of g.
That projection contains p\*_i, and nothing smaller, because p\* lies below every minimiser in every coordinate. A
convex function on the integers satisfies h(m+1) < h(m) exactly when m is below its least minimiser. For the second
claim: fixing a coordinate keeps the defining inequalities of L♮-convexity, the minimum over the slice p_i = p\*_i
equals the global minimum, so the slice's minimisers are the global minimisers lying in it, and p\* is the least of
those. ∎ [ran II, part B: on 500 random sums of convex functions of p_i and of p_i − p_j and on 500 random
positive-dot books, in two and three goods, the coordinate-by-coordinate search returns the least minimiser and
every bit equals 1[m < p\*_i], with no exception.]

**What the bit means.** Peg good i at m and let every other market clear; call the prices they reach the pegged
equilibrium. The one-good bit asked whether the good is short at m. The projected bit asks whether the book as a
whole does better with good i one tick dearer, the others free to follow. It is a general-equilibrium excess demand
where the one-good bit was a partial-equilibrium one, and it is 1 exactly when m is below the price good i will
finally have. The prices the other goods reach in that thought experiment are counterfactual; the committee computes
them and never opens them. The first pass's two books, which no test at the point (3, 0) can tell apart, give
projected bits (1, 0) and (0, 0) on the second good [ran II], as their final prices (5, 1) and (4, 0) require.

One caution, found by running it. The tempting short form, "at the pegged equilibrium, is good i still
over-demanded?", is not exact on the integer grid: it gave every bit correctly in only 714 of the 1,000 test
functions, because at a tie the shortage shows up in a set of goods and not in good i alone. The exact local form
is: at the least pegged equilibrium, *is some set of goods that contains good i over-demanded*, that is, does raising
the prices of that set by one tick lower g. That form was right in 1,000 of 1,000 [ran II, part B]. It costs one
inner solve and 2^j sign tests on aggregates when j other goods are free, which is cheaper than solving twice and
comparing the two values. For the trees of 2.12 the caution does not arise: Lemma C gives the projected slope
itself.

**The search.** Fix an order of the goods. Search good 1 with the paper's public multi-way search, each tested level
answered by a projected bit; the bits are functions of p\*_1. Then p\*_1 is public; fix it and search good 2 with the
remaining goods projected out; and so on. Every opened sign is a function of the output, K·12 of them at 256 levels
with the paper's four-way search. The outer queries are public; what is hidden is the elimination.

**What elimination costs.** In min-plus terms the batch is a tropical product of the orders' indirect utilities
(2.2), and projecting a price out is eliminating a variable from it. Under shares the cost depends on what the
eliminated good is attached to, and there are four cases. Write a book as its *staircase*: the vector, over the T
price levels, of excess demand at each level, which is linear in the shares the committee holds (it is the paper's
E(m), for all m at once) and is the negated slope of that book's term in g.

1. *Several books meet at one price* (the orders of one zone; a parent and the subtrees hanging from it). Add the
   staircases. Free.
2. *A link of limited capacity lies between the good and the rest.* Clamp the staircase to the capacity (Lemma C,
   2.12). Two hidden level searches.
3. *The same flow passes through several books in turn and their prices add* (a complete set; a basket). The
   staircases must be added as functions of the flow, not of the price, which under shares means inverting them:
   the first pass's hidden counts lo_i(y), and a scalar search on y: one hidden sign test per level and per book
   at each step of that search, or twelve per book with a digit search.
4. *The good has walls against several other goods at once* (either-or bids; overlapping baskets). Nest: a hidden
   search for the inner good inside every step of the outer one. Each level of nesting multiplies the hidden
   comparisons by the 12 of one search [ran II: 168, 2,232 and 27,096 hidden sign tests in all for two, three and
   four coordinates that are free together].

So the grid of T^K points is beaten by structure, not by a trick: the cost is exponential in the number of prices
that have to be free at the same time, which is a property of the graph of couplings (its treewidth, in the language
of variable elimination), and is 1 for a tree whatever the number of goods. Unimodularity, which is a different
property, is what guarantees that the answer the elimination finds has whole-unit fills.

---

## 2.12 Trees of links: zones, lines and a store

**Setting.** Nodes z = 0..Z−1 form a rooted tree; node z > 0 is joined to its parent by a lossless link that carries
at most c_z units in either direction. Each node has a one-good book of the paper's orders, with staircase
E_z(t) = (units bid above t at z) − (units supplied at z). A link is an agent too: carrying y units from a to b earns
y·(p_b − p_a), so its indirect utility is c·|p_a − p_b|. The Lyapunov function is

    g(p)  =  Σ_z G_z(p_z)  +  Σ_{z>0} c_z·|p_z − p_parent(z)|,       G_z(t+1) − G_z(t) = −E_z(t),

a sum of convex functions of single prices and of price differences, hence L♮-convex; the directions involved are
e_z and e_z − e_parent(z), strong substitutes, so whole-unit equilibria exist.

**Lemma C (a link clamps).** Let φ be convex on the integers with slopes φ′(t) = φ(t+1) − φ(t), and c ≥ 0. Then
ψ(t) = min_s { φ(s) + c·|s − t| } is convex with slopes ψ′(t) = clamp(φ′(t), −c, c).

*Proof.* Let a be the first level with φ′ ≥ −c and b the first with φ′ > c. For a ≤ t ≤ b moving s away from t
changes φ by at most c per step and costs c per step, so s = t is optimal and ψ = φ there, with slopes in [−c, c].
For t < a the best s is a, since from t to a each step of φ gains more than the c it costs and beyond a it does not;
so ψ(t) = φ(a) + c·(a − t), slope −c, which is clamp(φ′(t)) because φ′(t) < −c there. Symmetrically for t > b. ∎

In words: seen through a link of capacity c, a subtree looks like its own book, except that it can never ask for
more than c units or offer more than c units. Negating slopes, the subtree's staircase is clamped to [−c, c].

**The protocol.**

*Committed.* Each order is one slot of the one-good protocol, unchanged (a masked level and side, 94 bytes on the
chain), together with the node it belongs to, in the clear. The number of orders per node is therefore public; a
venue that wants it hidden pays for a joint one-hot over node and level (first pass, 2.4).

*Computed under shares, leaves to root.* For every node, F_z(t) = E_z(t) + Σ_{children c} clamp(F_c(t), −c_c, c_c)
for all T levels. The sum is free. For the clamp the committee finds two hidden levels of each child,

    θ_hi(c) = first t with F_c(t) ≤ c_c        θ_lo(c) = first t with F_c(t) ≤ −c_c,

each by the paper's digit search with the signs kept shared (12 comparisons, and products to select the tested
entries by the digits found so far), and sets clamp(F_c)(t) = c_c·1[t < θ_hi] + F_c(t)·1[θ_hi ≤ t < θ_lo] −
c_c·1[t ≥ θ_lo]. Between θ_hi and θ_lo the link is slack and the subtree trades at its parent's price; outside that
band the link is full.

*Opened.* At the root, the paper's search on F_0: the signs 1[F_0(m) > 0], which equal 1[m < p\*_0] by Lemma P and
Lemma C. Then, parent before child, p_c = clamp(p_parent, θ_hi(c), θ_lo(c)): two comparisons on shared values and
one opening, and the opened value is an output. *A node's price is its parent's price pulled into the band its own
subtree can sustain.* Nothing else is opened: not a staircase entry, not a band, not a flow.

*Fills.* Still under shares, the flows are set from the root down by clamps (the root's own orders at the price are
served first, then each child in a fixed order receives what remains, up to what its subtree can absorb at its
price), and inside each node the fill is that of 2.10 with the node's residual. Each trader receives its fill under
its mask.

*Rounds.* One comparison layer per tree level if every level of a staircase is clamped at once (2T comparisons per
link, three rounds per tree level), or about fourteen rounds per tree level with the two digit searches; twelve
rounds for the root's search; three per tree level on the way down; about eight for the fills.

**Checked.** Against brute force over the whole price grid, on 1,300 random trees of two to five nodes: the prices
are the least minimiser of g in every case; every sign the searches could open equals 1[m < p\*_z]; the child price
equals the clamp of the parent price to the band; the flows and fills satisfy every equilibrium condition (each order
receives a quantity it demands at its node's price, each node balances, no link exceeds its capacity, a link between
unequal prices is full in the direction of the higher price); and the value of the allocation equals the minimum of
g, which by the inequality of 2.2 is the certificate that it is optimal [ran II, part D].

**A worked network.** Three zones in a line, capacities 2 between zones 0 and 1 and 1 between zones 1 and 2. Zone 0
has buyers of 3 units at 6 and 2 units at 4 and a seller of 1 unit with reserve 2. Zone 1 has a buyer of 2 at 5 and
a seller of 4 with reserve 1. Zone 2 has a buyer of 1 at 7 and a seller of 5 with reserve 0. Zone 2's staircase is
−4 at every level below 7: it wants to export four units at any price and its link carries one. So θ_lo = θ_hi = 0,
and zone 1 sees it as "one unit offered, always". Zone 1's own staircase is (2, −2, −2, …); with zone 2 added it is
(1, −3, −3, …), and through its link of capacity 2 zone 0 sees (1, −2, −2, …). Zone 0's own staircase
(5, 5, 4, 4, 2, 2, −1, −1) plus that is (6, 3, 2, 2, 0, 0, −3, −3), whose first non-positive entry is at level 4:
p_0 = 4. Zone 1's band is [0, 1], so p_1 = clamp(4, 0, 1) = 1; zone 2's band is [0, 0], so p_2 = 0. Two units flow
from zone 1 to zone 0 and one from zone 2 to zone 1; both links are full, and the three prices 4, 1, 0 say so. In
zone 0 the buyer at 6 is filled and the buyer at 4, who is at the price, is not [ran II, the printed example].

**Chains, and where the prefix scan lives.** A map of the form x ↦ clamp(x + d, lo, hi) composed with another is of
the same form, and composition is associative [ran II, part E: 20,000 random triples; proved in ember's
`DarkLadder.lean`]. Two things in this protocol are such maps. Down a chain, each price is a clamp of the one before,
so all prices of a chain are a prefix scan of clamps. Up a chain, at each fixed level t, the step from one node's
staircase entry to the next is x ↦ clamp(x, −c, c) + E_z(t), so the whole up pass at that level is a composition too
and can be evaluated in a balanced tree of depth log₂ of the chain's length. That is the true content of "associative
tropical affine clamp prefix scans in O(log n) depth": it trades rounds for comparisons (four per composition per
level, against two digit searches per link), and it applies to chains, which is what periods of a day are.

**A store.** One storage facility of capacity C offered by the venue, lossless, is a chain of links between
consecutive periods, each carrying between 0 and C units forward in time. The clamp is then to [0, C] instead of
[−c, c]. Lemma C's proof does not use symmetry, and the checks above were run with half of the links given different
capacities in the two directions, some of them zero in one direction [ran II, part D]. A battery that belongs to one
trader is a different thing, an either-or between two periods held in an order, and falls under 2.14.

**What a meshed grid does to this.** The first pass's determinant 3 for three buses stands: with loop flows the
directions are not unit swaps, whole-unit equilibria are not guaranteed, and the links are no longer clamps on one
staircase. Divisible megawatt-hours keep the convex structure, and Lemma P does not need integrality, so the search
is still output-determined there; the elimination is nested, one level per independent loop.

---

## 2.13 Couplings that are not trees: nesting

**Limit orders on interval baskets.** Take K ordered outcomes and let an order be a limit order on a run of
consecutive outcomes: "up to L for one claim on each of outcomes i to j", with a quantity and a side. Such an order
has one wall. The first pass filed "interval baskets held by one trader" under couplings that have no silent search,
but the coupling here is in the venue's definition of a basket; the trader holds a single threshold, exactly as in
one good. In the cumulative coordinates of 2.2, with π_k the price of "outcome at most k", π_0 = 0, and π_K = R if
the venue converts complete sets at R, the basket (i..j) is priced at π_j − π_{i−1} and

    g(π)  =  Σ_{i ≤ j} G_ij(π_j − π_{i−1}),

one one-good book per basket, each evaluated at a difference of two potentials. Every staircase is linear in the
shares at public potentials, exactly as in the paper; no order is touched after the slots are rotated. With singles
only, the potentials form a chain pinned at both ends, which is the first pass's single cycle. With all intervals,
every pair of potentials is coupled and the K − 1 free potentials must be nested. For three outcomes that is two
free potentials: 24 opened signs, and 168 hidden comparisons with about 3,000 selection products, roughly 0.3 MB
per validator, or about 3,100 hidden comparisons (4 MB) if the inner level is enumerated to save rounds. For four
outcomes, three free potentials: 2,232 hidden comparisons and on the order of 10^5 products, about 4.5 MB. For five,
about 27,000 comparisons and some millions of products, upwards of 50 MB [counts ran II, part B; bytes arith, 2.18;
the product counts are my estimate of the selections and are not from a written gadget; a potential ranges over up
to K·T levels, so its searches are a digit longer than I have counted]. None of these figures depends on the number
of orders. Random functions of exactly this form are what part B of the script tests.

A venue with many outcomes should therefore not offer every interval. It should offer a set of baskets whose graph
on the potentials is a tree or close to one: singles and the complete set (one cycle); or singles, halves and
quarters (a hierarchy). The unimodular theorem says which baskets are *safe*; the elimination cost says which safe
sets are *cheap*; the two conditions are independent and a venue needs both.

**Either-or bids between two goods.** An order (b_1, b_2) wants one unit of whichever good leaves it the larger
surplus, or nothing. With good 1 pegged at a public level m, the order behaves in the market for good 2 like a plain
limit order with limit ℓ = b_2 − max(b_1 − m, 0): its willingness to pay for good 2 is reduced by what it would gain
from good 1. So the inner market is a one-good market whose limits are known to nobody, and its staircase is

    D_2(m, t)  =  Σ_orders [ (1 − c)·1[b_2 > t]  +  c·1[b_2 − b_1 > t − m] ],        c = 1[b_1 > m],

where c is a lookup in the order's vector for b_1 at the public level m, which is linear, and the two indicators are
lookups in its vectors for b_2 and for the difference b_2 − b_1. This is the clearing paper's remark that a two-good
order can be shared as three vectors (`appendix.tex`, "Multiple goods"), put to use: each term is a product of a
shared bit with an entry of the order's own preprocessed vector, which is the paper's digit trick (open the bit
masked by a scalar of the slot whose products with the slot's vector were preprocessed). The inner search for good
2 is hidden and digit-wise, so the vectors are consumed digit by digit as in the paper, with the hidden digits found
so far in place of the public ones. The outer bit then needs two counts at the pegged equilibrium (the orders that
strictly prefer good 1, and the orders with any positive surplus: the two sets that contain good 1), which are
lookups at a hidden level. I count on the order of a thousand products per order over the twelve outer tests, about
10 kB per order per validator, forty times a one-good order; and 168 hidden comparisons on aggregates.
For 1,000 either-or orders that is about 10 MB per validator. This count is of a design described in this paragraph
and not yet written gadget by gadget; it could be off by a factor of two or three either way. What is established is
that the opened bits are functions of the price [ran II, part B, dot books] and that the per-order work is products
and lookups, not comparisons.

**Ties.** At the least price some orders are indifferent between options, and the price does not say who gets what
(2.2, the worked book). A rule that works [ran II, part F: completes with the optimal value on 500 of 500 books in
two and three goods]: in slot order, give each tied order the first of its tied options that leaves the rest of the
book satisfiable. Under shares the orders should first be sorted into tie classes (which options are tied: at most
4 classes for two goods, 11 for three; the random books had two or three classes present), the flows from classes to
goods decided on the class counts by clamps, and each class then rationed by slot order with the block search of
2.10. The exponential in K is then paid once, on a handful of aggregates. I have not written this as a circuit.

---

## 2.14 Either-or across many goods: what is open, exactly

An order with K live coordinates has a wall between every pair of goods, so every price is coupled to every other
and nesting costs about 12^(K−1) hidden comparisons, each with per-order work behind it. Three routes remain, and none is closed.

*A hidden ascent from a public reference.* Murota's Theorem 8.4 (first pass, 2.2) makes the number of ascent steps
equal to the largest price move. Run the ascent entirely under shares for a fixed number W of steps from the last
batch's price less a margin, open the price at the end, and open one bit saying whether the ascent had converged;
both are functions of the output. Each step evaluates every order at a hidden price (K comparisons per order, or
K(K+1)/2 lookups in difference vectors) and finds the set of goods to raise (subset counts, 2^K products per order,
or a small flow computation on class counts). At eight goods, 1,000 orders and W = 16 I estimate 50 to 100 MB per
validator: affordable for a few goods and a quiet market, not an answer.

*Either-or only along the edges of a tree.* If an order may name only two goods that are neighbours in a fixed tree
(adjacent strikes, adjacent hours, adjacent zones), each order touches one edge, the coupling graph stays a tree, and
elimination should cost the two-good figure of 2.13 per order with no nesting. This is the language I would try
first, because it is what a battery, a time-shiftable load and a spread bet are. Not worked out: the message a leaf
sends is no longer a clamp of its own staircase, because the orders on the edge move with both prices.

*A linear encoding of a dot.* L18's first open problem. A sharing of (b_1, …, b_K) from which the committee derives
shares of the order's demand at a public price without interaction and without a table of T^K entries would make the
inner evaluations free, as they are for single thresholds. For two goods the three-vector sharing is such an
encoding, with one product. I know of none for K ≥ 3 with fewer than about K products.

---

## 2.15 What the price vector reveals

**A price is a marginal value.** Let W(s) be the greatest total value the book can obtain from supply s. Then

    p*_i  =  W(s + e_i) − W(s)        (least price)         p̄_i  =  W(s) − W(s − e_i)        (greatest price).

The least equilibrium price of good i is what one more unit of i would be worth to the book as a whole; the greatest
is what the last unit is worth. This is Gul and Stacchetti's characterisation for gross substitutes (1999; I cite it
from memory and did not find it in the papers on disk), and it is the statement that equilibrium prices are the
supergradients of W at s. The script confirms both formulas by brute force on 500 random books of either-or orders
in two and three goods, 500 of 500 for the least price and 512 of 512 coordinates for the greatest [ran II, part C].

Four consequences, each a sentence about leakage.

1. *A price is an alternating sum of limits along a chain of orders.* The extra unit of good i goes to the order
   that values it most among those not holding it, which may release a unit of another good, and so on until some
   order is newly filled or some unit is newly unsold. The price is the sum of the value changes along that chain.
   In one good the chain has one link, and the statement is the paper's "a positive price equals the limit of some
   order". In K goods the K prices name K chains, which is L18's finding that p\* is K equalities of the forms
   p_i = b_i and p_i − p_j = b_i − b_j.
2. *On a tree of links, every positive price is the limit of some order in the network, and unequal prices across a
   link say the link is full.* The staircase F_z changes value only at levels where an order in the subtree has its
   limit, since a clamp of a function changes only where the function does; and a price is a level at which a
   staircase crosses a threshold. Equal prices across a link reveal only that the parent's price lies in the child's
   band. The paper's property that the price does not reveal whether a trade took place survives for trades inside
   a node and is lost across a full link, where a flow equal to the public capacity is implied by the two prices.
3. *What an adversary with its own orders can compute.* It sees p\* and its own fills. Adding a unit of supply of
   good i moves it to the next marginal value, W(s + 2e_i) − W(s + e_i): repeated over batches against a standing
   book this walks down W along e_i one unit at a time, and in one good that is reading the book level by level,
   which the paper notes under "Repeated batches". In several goods there is a second kind of probe: a unit added to
   good i moves p\*_j by a mixed difference of W, which is non-zero exactly when a chain of orders or links joins i
   and j. So the price vector lets a participant test *which goods are linked by somebody's orders*, a fact with no
   one-good counterpart. This is a property of publishing exact prices, not of any protocol; the levers against it
   are in the market rule (a minimum depth, coarser ticks, the paper's remark that thin batches are the danger).
4. *What is not revealed.* Two books with the same W on the points s and s + e_i have the same least prices. In
   particular nothing about orders that are far from marginal, and nothing about how many orders are tied, enters
   the price.

The first pass's 2.5 lists what the first protocol's extra output y\* reveals; that list stands.

---

## 2.16 Which bids are exactly the unimodular ones, and which markets fit

Three layers are easy to run together.

*The venue's directions.* A venue fixes a set D of integer directions. The guarantee "commit once, leave, and the
batch clears in whole units at one price vector whatever the others send" holds for all concave orders with walls in
D exactly when D is unimodular (B&K Theorem 4.3; first pass 2.1). This is the layer the theorem is about.

*The orders.* Inside a type there are orders with one wall and orders with several. A limit order on a bundle d ∈ D
has one wall, is always concave, and any multiset of such orders is admissible: nothing has to be proved about an
order, which matches the clearing paper's "every string of the right form is some order". An either-or order has a
wall for every pair of its options. For strong substitutes, lists of positive either-or orders are always valid and
form, with negative ones, a complete language (L18 §1.4). The cost analysis of 2.11 to 2.14 says that the first kind
is nearly free under shares and the second is where the work is.

*The catalogue of safe types.* As far as I know (from memory of the theory of regular matroids; I did not read
Danilov and Grishukhin, whom B&K cite in footnote 38), unimodular systems are the representations of regular
matroids, and the ones that matter for markets are the *graphic* ones: in a suitable integer basis every direction
is "one unit at a node" or "one unit moved along an edge of a graph". That gives a working rule a venue designer can
apply without the theorem: **a language is safe if its goods can be drawn as nodes and its couplings as edges along
which one unit moves for one unit.** The interval baskets are this rule in cumulative coordinates.

| Market | Nodes and edges | Fits | Protocol and cost per validator, n = 100 |
|---|---|---|---|
| One asset, limit orders (the clearing paper) | one node | yes | 0.41 MB per 1,000 orders; with fills inside, ≈ 0.56 MB (2.10) |
| dClutch: single claims with split and merge of complete sets | a cycle through money | yes | first pass: 4 to 35 MB, independent of orders |
| Ordered outcomes with range claims (strikes, dates, scores) | cumulative claims, an edge per basket | yes | ≈ 0.3 MB for three outcomes, ≈ 4.5 MB for four, with all ranges; a tree of baskets for more (2.13) |
| Zonal energy, radial links | zones, lines | yes | ≈ 50 kB per line (2.12) |
| Periods of a day with one venue store | periods, the store | yes | ≈ 50 kB per period boundary; many rounds, or the log-depth scan at more bytes |
| Collateral classes or grades, one-for-one substitution (the Bank of England's auction) | classes, either-or orders | yes | two classes: ≈ 10 kB per order (2.13); more classes: 2.14 |
| A trader's own battery or shiftable load | either-or between adjacent periods | yes | 2.14, second route; not worked |
| Either-or across outcomes together with complete sets | — | no, determinant K | first pass 2.2 |
| Weighted baskets, arbitrary event baskets | — | no | first pass, L18 §2.2 |
| Meshed grid with loop flows, unit lots | — | no, determinant 3; convex if divisible | 2.12, last paragraph |
| Blocks, minimum output, start-up cost | — | not concave | outside the theory |

On ember's aims. The dream of dark coordination strong enough for energy dispatch has, as its first reachable
instance, convex bids in zones joined radially and periods joined by a store: the tree protocol. It is a small corner
of dispatch, it is a real market (zonal coupling by capacity is how adjacent bidding zones are joined; I say this
from general knowledge and read no power-market source), and it is cheap. The "enforceable confidential dClutch" has
its base language in the first pass's cycle and its ordered-outcome products in 2.13. The wish for instruments whose
behaviour can be stated in closed form is met unusually well: the price of a node is a clamp of its parent's price,
and the price of a good is the value of one more unit of it.

There is also a reading for the plural, participant-chosen trust that pqois is about, which I offer as an idea and
have not designed. In the tree protocol, the only thing a subtree sends to its parent is a clamped staircase, in
shares. Nothing requires the subtree and the parent to be held by the same committee. A cell that keeps its own book
under its own committee could export, to a neighbour's committee, shares of its clamped staircase and nothing else,
and receive back the neighbour's price to clamp. Markets joined this way are a federation with capacity-limited
borders, each with its own trust, and no cell's book leaves the cell. What it needs is a transfer of a shared vector
between two committees, and a statement of what the receiving committee's corruption reveals (the clamped staircase,
which is the subtree's net offer at every price, not its orders).

---

## 2.17 The certificate that anyone checks

The inequality of 2.2 says: a price vector p and an allocation in which every order receives something it demands at
p, and in which the units add up, is an optimal allocation at an equilibrium price. No search, grid or minimality
enters. For a book of single thresholds and positive either-or orders the condition "receives something it demands"
is exact order by order (L18 §3.4). Look at who can check each part.

*Each line, by its owner.* An owner knows its own order, sees p, and learns its own fill. Whether the fill is a best
response at p is a comparison of a handful of its own numbers. No cryptography is involved, the owner can make the
check at any later time, which is the clearing paper's output-delivery property, and an owner given something it
does not demand can prove it: the paper's replies are already provable to third parties ("An owner can prove to
anybody that a validator answered it wrongly", simulator README), at the price of opening its own order.

*The balance, by the ledger.* That the units add up is the one statement no single owner can check. It is also the
one statement a settlement layer checks in any case, since fills become transfers and transfers must conserve. The
settlement design in `docs/clearing-settlement.md` (which I did not read; Carbon found it unsound as written) is the
place where this half of the certificate has to live.

Together: if no honest owner complains and the ledger balances, the outcome is an equilibrium of a book in which the
honest orders are as submitted. A corrupt owner who accepts something it did not demand has in effect submitted a
different order. So the *correctness* of a multi-good clearing can rest on B private one-line checks, each made by
the party with the reason to make it, and one public sum, and not on the search. That is what "proof-carrying" can
honestly mean here without a proof system, and it has a practical consequence: the search may be heuristic,
warm-started, or run with weaker guarantees than the fills, because a wrong price is caught by the lines.

What this does not certify is that p is the *least* equilibrium price. Every equilibrium price supports the same
optimal allocations, so the choice among them moves surplus between buyers and sellers inside the tie interval and
cannot create or destroy value; but it is a choice, and only the committee's correctness (or a proof over
commitments, which nobody has built for this) pins it. And the check on shares that the clearing paper opens in its
fill-only mode convinces only those who trust the committee, as that paper says.

---

## 2.18 Costs, with the units they are built from

All per validator, at n = 100, from the clearing paper's measured table (`appendix.tex`, "Traffic in every setting")
unless marked. None of the multi-good figures is measured.

| Unit | Cost | From |
|---|---|---|
| One-good slot, unit order, 2-bit digits | 0.24 kB | 235.5 kB per 1,000 slots, including the search |
| Preprocessed product, 13-bit field | 6.4 B | (1,729.3 − 230.5) kB / (247 − 13) products per slot / 1,000 |
| Product on shares in the clearing (a triple and two openings) | ≈ 15 B | 7 elements of preprocessing (`cost_model.py`: two random sharings at 1.5, one multiplication at 4) and 2 opened, at 13 bits |
| Hidden comparison, 13-bit field | 1.32 kB | (1,556.9 − 235.5) kB / 1,000; table of 192 entries |
| Hidden comparison, 19-bit field | ≈ 15 kB | 1,536 entries (`REPORT.md` of the simulator) |
| The same with four-digit tables | ≈ 0.33 kB and ≈ 1.3 kB | 40 and 128 entries, six products instead of two, two more rounds; arithmetic, not built |

| Protocol | Opened beyond the order count | Hidden work beyond the slots | Bytes |
|---|---|---|---|
| One good, fills inside, 1,000 unit orders | price | 64 comparisons, 2,000 products | ≈ 0.56 MB total (was 1.76 MB) |
| One good, fills inside, 1,000 multi-unit orders | price | 64 comparisons at 19 bits, 3,000 products | ≈ 1.9 MB total; ≈ 1.0 MB with four-digit tables |
| Tree of links | a price per node | per link 26 comparisons, ≈ 1,250 products | ≈ 50 kB per link; 0.68 MB per link if all 256 levels are clamped at once |
| Eight zones, seven links, 1,000 orders | 8 prices | | ≈ 0.24 + 8 × 0.016 + 7 × 0.05 ≈ 0.7 MB |
| 24 periods and a store, 1,000 orders | 24 prices | | ≈ 0.24 + 24 × 0.016 + 23 × 0.05 ≈ 1.8 MB |
| Complete-set cycle, 8 goods (first pass) | prices and y\* | 1,180 to 24,604 comparisons | 4 to 35 MB |
| All interval baskets, 3 / 4 outcomes | 2 / 3 potentials | 168 / 2,232 comparisons, ≈ 3·10³ / 10⁵ products | ≈ 0.3 / ≈ 4.5 MB |
| Either-or between two goods, 1,000 orders | 2 prices | 168 comparisons, ≈ 10⁶ products | ≈ 10 MB (design sketch) |

Arithmetic for the tree row: 26 × 1.32 kB = 34 kB of comparisons; the products are the selections of two digit
searches (2 × 252), two step vectors over 256 levels rebuilt from four digits (2 × 247) and the 256 products of the
staircase with the slack indicator, about 1,250 × 15 B = 19 kB; total ≈ 53 kB. The 16 kB per node is its twelve
opened comparisons. On the chain an order is what it was: 94 bytes, plus a byte or two naming its node or basket;
an either-or order between two goods carries two masked levels.

The comparison is the unit that decides everything here, as the first pass said, and a table in more digits is the
cheapest improvement available.

---

## 2.19 What stands between this and a result, in order

1. **The clamp in the simulator** (two or three days). In `research/function-release-rs/src/clear.rs`, `allocate`
   already forms `turns`; replace the per-order comparison of `Mode::Bit` by the block search, add the product
   M_o = t_o·R_o, return M_o − M_{o+1}, and lift the restriction that forbids hidden fills for multi-unit orders.
   Decisive measurement: traffic at 1,000 orders in both field sizes. Prediction: ≈ 0.56 MB and ≈ 1.9 MB. It fails
   if the selection products interact badly with the product check of the preprocessing, whose folding was sized
   for the present counts.
2. **The statement that goes with it.** In the Isabelle session `Function_Release`, the fill is already
   min(max(rem, 0), q); the telescoped identity is a three-case lemma, and the view theorem loses a case because the
   trader's result is now its fill. Per ember's rule that proofs are about the code, this lands with step 1.
3. **A four-digit comparison table** (a day). It changes every figure in 2.18.
4. **Two nodes and one link** (three days). The first new gadget: a digit search whose signs stay shared, with
   selection by the hidden digits. Measurement: bytes per link. Prediction: ≈ 50 kB. Then trees, then the fills.
5. **Lemma C, Lemma P and the tree theorem, mechanised.** Lemma C is elementary. Lemma P needs the preservation of
   L♮-convexity under partial minimisation, which should be taken from a source and proved once; for the tree
   protocol it is not needed, because Lemma C gives convexity of every projected function directly.
6. **The cycle and the three-outcome interval language on the same gadgets.** These reuse step 4's hidden search.
7. **The two-good either-or order, gadget by gadget**, to replace my count by a design; and the tree-of-edges
   language of 2.14.
8. **Losses.** A link or a store that loses a fraction of what it carries is no longer a unit swap; with whole
   units it leaves the guaranteed types, and with divisible ones the clamp becomes a clamp after a rescaling of the
   price axis. Not examined.

The cheapest decisive experiment is step 1: it is a repair the paper needs regardless, it exercises the one new idea
that everything else reuses (a search whose answers stay shared), and its predicted figure can simply be wrong.

---

## 2.20 What it would change

*In the clearing paper.* The multi-unit mode returns fills, and the paragraph that describes rem_o as the trader's
result goes. The section "Information revealed to traders" loses its last three sentences and gains the two-bit
residue of 2.10. The appendix paragraph "Multiple goods" becomes a section: Lemma P as the reason a multi-good search
can be silent, the tree theorem as the result, the first pass's cycle as the second example, and the sentence "We do
not know a search for the price whose opened values depend only on the final price" replaced by "such a search
always exists; its hidden part costs as much as eliminating the other prices, which is cheap for trees and
exponential in the number of prices that must be free together". The related-work sentence about the earlier
preprint's histogram stays, and ember's own `market-arithmetic.md` and `dark-ladder.md` should be cited for the
clipped fill and the clamp algebra, which this line of work forgot it had.

*In the code.* `research/function-release-rs` gains a hidden digit search, a node label per slot, and the two tree
passes. No new primitive: the same masked comparison, products, and openings.

*In Carbon's consolidation.* Its fourth paper, "Dark clearing and shielded settlement without an order book", has in
R1 its repair, in R3 a multi-good theorem with a market attached, and in R5 the reason the settlement layer's balance
check is half of the clearing's correctness and not a separate concern.

---

## 2.21 Judgement

**Real, and the first instance is ready to build.** The unimodular boundary is other people's theorem and tells a
venue which languages are safe. What was missing was the reason a multi-good price can be found without the
committee's messages saying more than the price: the bits to open are signs of projected slopes, and the projection
is done under shares. With that, the idea separates into a part that is ready (one good with fills inside; trees of
links; the first pass's cycle), a part that is real at small size and needs its gadgets written (all interval
baskets on three or four outcomes; either-or between two goods), and a part that is real if one named thing is found
(either-or across many goods: a linear encoding of such an order, or the tree-of-edges restriction worked out).

Against Carbon's summary: "traders commit once and go offline with an integral equilibrium guaranteed" is exactly
right for unimodular types. "Beating the T^K grid wall" is right for couplings of small treewidth and is not a
general fact. "Local Legendre–Fenchel argmax + conservation certificate" is right and is stronger than Carbon said,
because the local part is local to the *owner*. "Associative tropical affine clamp prefix scans in O(log n) depth"
is ember's own algebra, and it is the right one for fills, for staircases through links, and for prices down a
chain. Against the first pass: its results hold, and its dividing line between venue-level and trader-level
couplings should be replaced by the shape of the coupling graph.

---

## What I read and did not read (second pass)

Read in full: the first pass of this file, its script and output; the clearing paper's `main.tex` (all sections
except the formal-results section, which I skimmed) and `appendix.tex` (the full statements, the secondary material
through "The size of an order", and "Multiple goods"); the L18 report; ember's notes `dark-ladder.md` and
`market-arithmetic.md` (first half), and `private-dispatch.md`; Carbon's report; the memory notes named in the brief.
Read in part: the simulator's `README.md`, `src/lib.rs` (configuration, counts, the comparison `gts` and `below`) and
`src/clear.rs` (`search`, `allocate`); `research/function-release/cost_model.py` (unit costs); the Murota survey at
the lines cited by L18 and the first pass, and at line 1839. Not read: `PROOF.md` and the Isabelle theories (I rely
on the paper's statement of Lemma A4 and Theorem A5); `docs/clearing-settlement.md`; ember's preprint beyond its
abstract and introduction (I rely on L18's reading of §2 to §9); Tran–Yu, BGKL and BKL themselves; Gul–Stacchetti,
Murota 2003 and Danilov–Grishukhin, each cited from memory and marked so; `DarkLadder.lean` (I cite the note's
description of it and re-checked the algebra numerically); any power-market source. Literature search: one web query
for multi-good clearing under secure computation, which returned Wallrabenstein and Clifton's "Privacy preserving
tâtonnement" (not opened) and nothing else relevant; so the novelty of R2 and R3 is unexamined beyond the first
pass's citation query. Lemma C is the standard fact that convolving with c·|x| clips slopes, and the tree
elimination is dynamic programming on a tree; what I have not seen is their use to keep a clearing's openings equal
to functions of the price.
