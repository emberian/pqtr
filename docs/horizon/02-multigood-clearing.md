# 2. Multi-good dark clearing on the unimodular boundary

22 December 2026. One of six horizon notes. Nothing here is implemented in a protocol or proved in a proof
assistant; the computations are in `02-demand-types.py` beside this file, with their output in `02-demand-types.out`
(standard-library Python, `python3 -I`, about ten seconds).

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
one-good priority rule is a prefix sum and does parallelise, which may be what was meant. The understatement: the
complete-set language is not merely "a maximal unimodular language" to be cited; it is the case in which the whole
K-dimensional problem collapses to a scalar, and that is the result worth having first.

---

## What I read and did not read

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
