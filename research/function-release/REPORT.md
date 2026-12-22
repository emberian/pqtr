# Function release of a clearing price

Design-and-prototype lane, 21 December 2026. Nothing here changes a crate. The prototype is a Python model of the shares and of every posted value; it has no transport, no consensus and no preprocessing protocol.

Tags. [READ source, place] = I read it there in this lane. [RAN] = I ran it; scripts and outputs are in this directory. [INFERRED] = my reasoning or arithmetic, checked by nobody else.

Names. n validators, at most f corrupt, n = 3f + 1; figures are for n = 100, f = 33. N price levels 0..N−1, k = log₂N. B orders in a batch. A *post* is one field element from one validator, carried on a vote after the batch is final. An *opening* is one post from each validator, decoded by anyone. "The preprint" is ember's dark-coordination paper v0.3.0. L13, L17, L18, L19, L24, L25 are the consensus-release lane reports. Route M is `crates/pqtr-sched/src/linear.rs`.

**Later, 22 December 2026.** The mask tickets of §7 are built, in digits rather than one table of N entries: 37 or 13 secret products per order instead of about 250. They replace the owner's dealing and the validity round of §2.2. See the last section of `../function-release-rs/REPORT.md` and `PROOF.md` §11.

## 0. Answers in brief

**The function.** Orders are blocks of positive dots: q units at one limit L, and q units of supply if the order sells (a sell order is its units plus the dots that buy them back below its reserve). The release computes

    p* = the least p with  Σ_orders ( q·[L > p] − supply )  ≤  0

which is the least equilibrium price of the dot book [READ L18 §1.5, §3.4]. Orders above p* are filled, orders at p* are filled in ticket order while units last.

**The protocol, in five steps.**
1. *Order.* The owner Shamir-shares, at degree f, the vector w (q at level L, 0 elsewhere), the supply, the quantity and its bits, a pad, and a validity proof. This is a route M order with more coordinates.
2. *Validity.* One round. Per order the validators post five or six linear functions of their shares: a degree check and a fully linear proof [READ eprint 2019/188 Thm 4.3]. A valid order opens two uniform values, a value determined by them, zeros, and one more uniform value. A malformed order is rejected.
3. *Price.* Shares of the excess at any level are linear and never opened. k sign bits are opened by a table comparison on preprocessed material [READ L25 §3.4 design C3]. For a valid book the signs are a function of p*.
4. *Fills.* One product per order: the owner's pad plus (its units at p*) × (units left at its turn). An owner whose limit is p* reads that number and clamps it; everyone else reads zero. A second mode for unit dots gives each owner exactly one bit and opens a certificate, one argmax per dot plus conservation, as a single zero test.
5. *Settlement* is outside this lane: the owner claims against the public price and its public padded value.

**What the public learns.** p*, the number of orders, and which orders were rejected. Not the volume, not whether anything traded, no side, no depth. This holds against the public together with f validators and a trader in the batch, who additionally learns what its own order is told. [RAN, exact at toy size, with one corrupt validator of four and one adversarial order: §4]

**What an owner learns.** With the certificate mode, its fill. With the cheap mode, an owner whose limit equals p* learns the units left when its turn came; other owners learn nothing new. [RAN: `test_view_with_the_adversarys_own_orders`]

**Thresholds.** 34 of 100 validators can read every order of a batch, before or after it closes, and leave no evidence. 34 posting wrong shares can change an opened value. 34 silent stop a batch. This is lower than plain sealed release, where the sender may choose 67. It is the price of decoding with error correction and no verifiable shares. [INFERRED, §6]

**Cost per validator per batch at n = 100, 256 levels, 1,000 orders.** [RAN `cost_model.py`, on L25's unit costs]

| | preprocessing | posts | rounds |
|---|---|---|---|
| unit dots, owners clamp | 14–22 kB | 26 kB | 27 (9 with a 16-way search, at 30–50 kB) |
| unit dots, one hidden bit per owner, certificate | 0.73–1.31 MB | 38 kB | 31 |
| unit dots, cutoff ticket public | 13–23 kB | 21 kB | 55 |
| blocks up to 255 units, owners clamp | 77–134 kB | 31 kB | 27 |

A round is one opening per validator and rides on one vote, so 27 rounds is 27 heights after the batch is final. The larger cost is the order itself: 278 kB on chain per order (300 kB for blocks), against 211 kB for a route M order. A batch of 1,000 is 278 MB, of which each validator needs 2.8 MB. §7 gives two ways down.

**Three things I found that the brief did not ask for.**
1. *Input validity can keep privacy f and error correction.* L25's degree-2 test costs half the privacy threshold or loses correction. A fully linear proof dealt by the owner makes every validator message linear, so it decodes at privacy f with f wrong posts, and a failure to decode is the owner's fault. Cost: the order's shared part doubles. [READ 2019/188; RAN]
2. *Route M has an equivocation hole that function release makes worse, and ticketed lanes close it.* An owner who deals two polynomials, with f corrupt validators choosing which one to back, gets an order whose content is decided at each opening [RAN `test_two_polynomials_decode_two_ways`]. The remedy is a degree check where any validator whose post is off the decoded polynomial must show what it was dealt. Showing means releasing its key for that order. With one key per slot that would expose its shares of every order; with one key per ticket it exposes one share of the bad order. So function release needs ticketed lanes. [RAN `test_inconsistent_sharing_is_rejected`; INFERRED for the transport]
3. *The tie rule is where the cost is.* Finding the price is 8 comparisons. Giving each owner one bit and nothing else is one comparison per order. Letting the owner clamp replaces all of those by one product per order, at the cost of telling owners at the price a little more. [RAN]

**What is not established.** There is no proof, only exact checks at toy size and the argument in §4. The validators' preprocessing (tables, triples, masks) is a trusted dealer in the prototype and a cost model in the tables. Transport, tickets and settlement are not modelled. Two goods are designed on paper only (§8).

---

## 1. Sources and what they fix

- **The preprint.** "This cheaper path computed a histogram. It had discarded the data needed to rank ties, carry positions and issue payments" [READ §9, "A price without an allocation"]. The same paragraph records a signed message that "contributed two lots instead of one": validity is separate from authentication. The method is to ask "what a participant can deduce from the authorized answers of a perfectly faithful service" [READ §4.1], and a single buyer's fill already bounds what a venue can hide about a seller's existence [READ §4.2]. Freedom, chance and secrecy are separate reasons for a value to be absent from a wallet [READ §2]; the tie rule below is a fixed priority, so neither freedom nor chance.
- **L18.** For books of positive dots the equilibrium relation is one argmax check per dot plus one conservation sum, and it is exact; the least equilibrium price exists and is unique; at that price ties are generic and "a price does not determine fills" [READ L18 §0, §2.3, §3.4].
- **L13 §2.4.** Function release must be one-shot, input-independent, input-valid, robust and private for orders left out. Route M leaves verifiable sharing and input validity open. [READ]
- **L25 §3.** Linear at privacy f; degree 2 at f/2 with correction; the table comparison C3 with all messages linear and 64–117 kB per validator for eight steps at ±262,143. [READ; reproduced in `numbers.out` §1]
- **Route M as built.** Pads keyed to an order digest over y and every KEM ciphertext; a batch with a repeated ciphertext is refused; no verifiable sharing, no validity, no proof. [READ `linear.rs` module comment and `decode`; `docs/reports/pqtr-a-2.md` correction and §4]
- **Bogetoft et al., "Secure multiparty computation goes live".** Three servers, 1,229 bidders, 4,000 prices, a binary search with about 12 secure comparisons whose results are public because "we want j₀ to be public anyway". They then publish every bidder's quantity at the price, and "did not explicitly implement any security against cheating bidders". [READ §1, §4, §5] The search here is theirs. What is added: fills stay with their owners, orders are checked, ties have a rule, the servers are a validator set that posts on votes.
- **de Hoogh, Schoenmakers, Veeningen, eprint 2015/339.** "Rather than verifying the computation proper … we extend the output of the secure computation with a certificate" [READ abstract, introduction]. That is the certificate idea for linear programmes, proved to outsiders with ElGamal. Here the certificate is checked inside the same sharing, so it convinces only someone who trusts that at most f validators lie.
- **Boneh, Boyle, Corrigan-Gibbs, Gilboa, Ishai, eprint 2019/188.** Fully linear proofs with strong zero knowledge; the prover "secret-shares the proof vector π between the k verifiers using a linear secret-sharing scheme" [READ §1, Def. 3.3–3.6, Thm 4.3 and its proof].
- **dClutch.** The relation's stages are the anatomy of an optimality certificate: eligibility is the dual trichotomy, strict underfill refusal is complementary slackness, conservation is primal feasibility [READ `DUAL_IS_THE_MEASURE.md` §4.2–5.2]. I did not find `JointClearingV1.lean` on disk.

## 2. The design

### 2.1 Orders

A block (L, q, side) is shared as:

| Coordinate | Meaning | Constraint |
|---|---|---|
| w[0..N−1] | q at level L, else 0 | each w[k]·(w[k] − q) = 0; Σ w = q |
| s | q if selling, else 0 | s·(s − q) = 0 |
| q and its bits | quantity below 2^b | each bit·(bit − 1) = 0; q = Σ 2^j·bit_j |
| ρ | the owner's pad | none |
| two wire values, a quotient of N + 2 + b coefficients, a mask μ | the proof | checked in §2.2 |

For unit dots q is the public constant 1 and there are no bits. Everything the clearing needs is linear in these shares: strict demand at p is Σ_{k>p} w[k], the units at p are w[p], and the excess is their sum over orders minus the supplies.

The side is one shared coordinate, so the public does not see whether an order buys or sells. A null order (q = 0) is valid and can pad a batch.

On the wire this is a route M order: the owner publishes y = x + r and shares r; a validator's share of x is y minus its share of r [READ `linear.rs`]. The prototype shares x directly.

### 2.2 Validity

Gate j multiplies two affine forms of the order: (w[k], w[k] − q), (s, s − q), (bit, bit − 1). Let f and g be the polynomials through the left and right inputs at the points 1..M, and through two random values at 0. The owner shares the quotient (f·g)/Z, where Z vanishes on 1..M. After the batch is fixed, a beacon gives a point t outside 0..M and a coefficient λ. The validators post shares of

- f(t) and g(t): uniform, because of the random values at 0;
- the quotient at t: equal to f(t)·g(t)/Z(t) when the order is valid;
- Σ w − q, and q − Σ 2^j·bit_j: zero;
- μ + Σ λ^i·(coordinate i): uniform. This is the degree check.

Anyone decodes and tests Z(t)·quotient = f(t)·g(t) and the zeros.

- This is the construction of 2019/188 Thm 4.3 with the proof polynomial replaced by its quotient by Z, which forces every gate output to zero and halves the proof. [INFERRED variant; the theorem's soundness and zero-knowledge arguments carry over line by line]
- *Nothing about a valid order is revealed.* The opened values have one distribution for every valid order [RAN `test_valid_order_validity_view_exhaustive`: every draw, every proof point, GF(7), 4 dots and 8 one-bit blocks].
- *Soundness error is at most 2M/(|F| − M − 1) per order.* A prover that fits the quotient at M + 1 chosen points is accepted on 7 of 25 points in GF(31), under the bound of 10 of 25 [RAN `test_soundness_error_exhaustive`]. So the proof needs a large field. With shares in a 13-bit field the proof lives in a cubic extension, which gives 2⁻³⁰ at 256 levels [RAN `numbers.out` §2; lifting into an extension is 2019/188 Remark 4.6, of which I read the opening lines; the prototype does not implement the extension].
- The point t must be unpredictable when the order is sealed. A beacon after the batch root serves. 2⁻³⁰ per attempt is not a cryptographic bound; it is acceptable only because each failed attempt is public and costs its admission key (§7).
- *All of this is linear*, so it decodes with f wrong posts at privacy f. L25's F1 multiplies shares locally and has to choose between privacy f/2 and losing correction [READ L25 §3.1].

**The degree check and who is at fault.** An opening is the degree-f polynomial that agrees with at least 2f + 1 posts. If none exists, the owner dealt inconsistently, because the 2f + 1 honest posts of a consistent sharing always agree. If one exists and some validator's post is off it, that validator must show what it was dealt for this order. An honest validator does; its dealt shares reproduce its post, which convicts the owner, and the order is dropped. A validator that does not show, or whose dealt shares contradict its post, is faulty. [RAN `test_inconsistent_sharing_is_rejected`: an order on two polynomials is rejected whether the corrupt validator backs the first, the second, or neither; only honest holders' shares of the bad order are shown]

Without this, the corrupt validators pick at each opening which of two orders the batch contains [RAN `test_two_polynomials_decode_two_ways`: the same dealt order opens as limit 1 and as limit 3, each time with 2f + 1 agreeing posts]. In a search that opens one sign per step, that is an order that moves while the search runs.

### 2.3 The price

For each of k steps the validators open one sign of the excess at the midpoint. The comparison is L25's C3:
1. open c = excess + r for a preprocessed uniform r;
2. "excess > 0" is "r lies in the cyclic interval [c − bound, c − 1]", a difference of two thresholds on r. Each threshold is read from preprocessed one-hot tables of the two digits of r, with one product;
3. open the bit.

- Every post is a degree-f share. The posts for a step are: one, then four (two products), then one.
- The opened values are uniform and independent of the excess, apart from the bit [RAN `test_gadgets_exhaustive`: every draw in GF(7), four digit shapes].
- The k signs are a function of p*: the distribution of everything the search opens is the same for all books with the same price and differs between prices [RAN `test_price_search_exhaustive`: all 584 books of up to 3 dots on 4 levels, every draw].
- The search always tests p* (unless it is the top level, where the sign is known in advance) and p* − 1 (unless p* = 0). Those two bits are the certificate that p* is the least equilibrium price. [INFERRED from the loop invariant]
- *Variants.* A 16-way search opens 15 signs per level in 2 levels: 6 rounds instead of 24, for 30 comparisons instead of 8. All 255 signs at once is 3 rounds and 188–336 kB. Every variant opens only signs, so the public learns the same thing. [RAN `numbers.out` §3]

Opening the excess itself instead of its sign (L25's C1) is caught by the same test: 284 of 512 same-price pairs then differ [RAN `test_mutations_change_the_view`].

### 2.4 Ties and fills

At p* let *left* = supply − strict demand, and let an order's *turn* = left − (units at p* of the orders before it in ticket order). The rule: an order at p* is filled min(max(turn, 0), its units).

- left ≥ 0 because of the sign at p*. Total units at p* are at least left: above the floor because of the sign at p* − 1, and at the floor because every unit of supply has its own buy-back dot. So every unit ends with a dot and payments at the uniform price sum to zero. [INFERRED]
- When p* > 0 at least one order has its limit exactly at p*, and at least one unit at p* goes unfilled [RAN for the first claim, all books of up to 3 dots; INFERRED for the second]. This is L18's "the price is information".

Four ways to deliver the fills, from least revealed to cheapest:

| Tie rule | Public learns beyond p* | An owner at p* learns | Per order | Status |
|---|---|---|---|---|
| A. hidden bit, unit dots | nothing | one bit: its fill | 1 hidden comparison, 2 products | [RAN] |
| B. owner clamps | nothing | its turn | 1 product | [RAN], dots and blocks |
| C. public cutoff | the ticket of the last order filled at p*, hence that its limit is p* | the same | none; log₂B more public signs | [INFERRED], costed |
| D. public pro rata | units at p* and units left | the same | none | [INFERRED] |

**B in detail.** The validators open ρ_o + w_o[p*]·turn_o for every order. An order not at p* gets its pad plus zero. An order at p* divides by its own quantity and clamps.
- What the turn tells: the first order at p* in ticket order learns *left* exactly; later ones learn left minus the units ahead of them. An adversary that keeps a small order at every level learns, each batch, one number about the margin. Under A it learns one bit.
- The adversary's view is a function of p* and its own turns, and of nothing else [RAN `test_view_with_the_adversarys_own_orders`: 6 classes in mode B, 5 in mode A; inside a class all views agree, across classes with the same price they differ].
- There is no certificate to open. Conservation follows from the two signs and the arithmetic above.

**A in detail, and the certificate.** For unit dots the validators compute a_o = [turn_o > 0] without opening it, then the fill c_o = strict_o + w_o[p*]·a_o. Before any fill is delivered they open

    Σ_o γ_o·(c_o − strict_o)·(strict_o + w_o[p*] − c_o)  +  γ·(Σ_o c_o − supply)

with beacon coefficients. It is zero exactly when every c_o lies in its dot's demand set and units are conserved. That is L18's relation as one zero test of B products [READ L18 §3.4; RAN: zero on every valid run].
- It does not depend on how the fills were found. A fill vector that passes is an equilibrium allocation at p*, whatever the comparison tables contained. Computing the tie-break is B comparisons; checking any tie-break is B products.
- It is sound only for valid dots. Without the validity step, a "dot" carrying 3 units passes the certificate in one book and takes 3 fills, and fails it in another, where the abort is itself a signal [RAN `test_without_validity_a_bad_order_gets_through`].
- It does not check the priority rule, only that the result is an equilibrium.

**C** extends the search over (level, ticket) pairs: the excess with "limit > p, or limit = p and ticket after j" is still linear, because the ticket is public. It costs log₂B more signs and no per-order work, and it names one order as sitting exactly at the price.

**Not volume-maximal.** The rule is blind to side. If a buyer and a seller are both exactly at p*, the seller's buy-back may come first and the trade does not happen; both outcomes are equilibria. Putting buyers first needs two more products per order. [INFERRED]

### 2.5 Delivery and settlement

The padded value is public and the pad is the owner's, so the owner recovers its result alone from public data, with the validators gone. This is L13's pad route for clearing outputs [READ L13 §2.3]. The pad is covered by the degree check, so it is bound before the batch runs.

Not designed here: how a claim moves balances. The owner would prove, against its committed order, the public price and the public padded value, that its claimed fill is right; and admission would bind a lock (L·q of money for a buy, q units for a sell) to the order. The lock relation is one more gate of the validity proof. Linking shares to a hash-committed note is open. [INFERRED]

## 3. What leaks, exactly

Assume at most f corrupt validators, correct preprocessing, and a beacon the owners cannot predict.

1. **The public** sees: the tickets in the batch; per order, uniform values and zeros from validity; k signs; uniform values from products and comparisons; one zero from the certificate (mode A); one uniform padded value per order. As a function of the book this is p*.
2. **p* itself** says: strict demand at p* is at most supply and, above the floor, strict demand at p* − 1 exceeds it; some order has limit p*. With no trade at all p* is still defined and published (for one buyer below one seller it is the buyer's limit). The public cannot tell that case from a trade.
3. **Any f validators** see their own shares, which are uniform, and the public view. Every honest post is determined by the opened value and the f shares they hold [RAN `test_adversary_recomputes_honest_posts`], so the posts add nothing.
4. **An owner** learns its result (§2.4). A trader with orders in many batches learns a sequence of prices and results that its own orders influenced; nothing here bounds that [READ preprint §4.1 for the constant-product example].
5. **A rejected order** exposes random combinations of its own coordinates, and, if its sharing was inconsistent, the shares honest validators held of it. Nothing about other orders: with a malformed order in the batch, same-price books still give identical views [RAN `test_view_with_a_malformed_order_in_the_batch`].
6. **If a malformed order is accepted** (probability at most the soundness error), the signs need not be monotone and can say more than p*, bounded by k bits per batch.
7. **Aborts.** With valid orders and correct preprocessing the batch never aborts. Wrong preprocessing can make a sign wrong; mode A's certificate then fails, and that failure can depend on the book. One bit per abort.
8. **Not hidden by this layer:** how many orders, when, and who paid for the tickets.

## 4. The exact check

The claim tested is: for two books with the same price, the joint view of the public and the corrupt validators has the same distribution.

**Method.** A sharing is its secret plus its values at the corrupt validators C. Run book A. Run book B with the same values at C for every sharing, and with each fresh mask moved so that every opened value equals A's. Then run B a third time as an ordinary execution on the moved draws. If all three transcripts are equal, every validator's every post included, then the draw tape of the third run gives B the view A had. The map between tapes fixes the shares at C and translates each mask by an amount that depends only on the two books and on earlier draws. Such a map is a bijection, so the two views have the same distribution. [RAN for the equality, on two seeds per pair; INFERRED for the bijection]

A value opened with no fresh mask in it (a sign, a zero, a proof quotient) cannot be moved; if it differs, the forced run fails. That is what detects a leak.

**Results.** [RAN `test_frel.py`, 20 tests, output in `run.out`]

| Test | Scope | Result |
|---|---|---|
| unit dots, modes A and B | all 512 books of 3 dots on 4 levels, n = 4, f = 1, two corrupt sets | 2,048 same-price pairs identical; 48 cross-price pairs cannot be forced |
| blocks, mode B | all 1,024 books of 2 blocks of 0..3 units on 4 levels | 2,048 identical; 24 cannot |
| a malformed order in the batch | 208 same-price pairs | identical |
| the adversary owns a valid order | 64 books per mode | views agree exactly within (price, own result) classes and differ across them |
| mutations | open the excess; open fills without pads | 284 and 448 of 512 same-price pairs differ |
| exhaustive over every draw | comparison, product, validity, whole price search | distributions equal as fractions |

**Limits of the check.** Toy sizes. It compares views for honestly generated preprocessing. It says nothing about a corrupt validator that deviates to learn more, beyond the correction of wrong posts. It is not a simulation proof.

## 5. Robustness

- f wrong posts, or f missing posts, in every opening change nothing; f + 1 wrong posts stop the batch [RAN `test_wrong_and_missing_posts`, n = 7].
- The decoding rule is "a degree-f polynomial agreeing with 2f + 1 posts". It is the right rule when posts arrive late: with only 2f + 1 posts of which f are wrong nothing decodes yet, and one waits. [INFERRED; this differs from `linear.rs`, which corrects (m − t)/2 errors among the m posts it is given]
- Each round's post depends on the values decoded in earlier rounds, so validators must agree on them. Posts therefore ride on consecutive heights, each validator posting after it has committed the previous round's block [READ L19 §6 for the timing rule].
- A preprocessed mask must be used once. Each post binds the batch digest, the step and a digest of the transcript so far, and two posts by one validator for the same step with different transcripts are evidence. [INFERRED]

## 6. Bribery and collusion

| Goal | Needs | Evidence left |
|---|---|---|
| Read every order in a batch | 34 validators pooling shares. They can do it as soon as the orders are published, before the batch closes | None |
| Read one owner's fill | the same 34 (they know the pad's shares) | None |
| Change an opened value | 34 wrong posts: a wrong polynomial agrees with at most 33 honest posts | The posts are signed; a later dispute can show them wrong only by opening shares |
| Stop a batch | 34 silent | Absence |
| Make an order two-faced | the owner and up to 33 validators: prevented by the degree check | The exposed shares convict the owner |
| Frame an honest validator | an owner dealing it a bad share: the validator shows its dealt share | The order is dropped |
| Learn the margin over time | a trader with standing small orders at many levels | None; it is the service's authorised answer |

- **The threshold is f + 1, not 2f + 1.** Correcting f wrong posts among 3f + 1 needs degree f. L13 and L25 say the same of route M [READ]. Plain sealed release lets the sender choose up to 67 [READ L13 §0].
- **Nothing surfaces.** L19's conclusion applies in full: slashing deters only when bought shares must appear on chain, and for private reading they need not [READ L19 §5–6]. What is left is the threshold, a cap on the value of one batch, and erasure: an honest validator deletes its shares, its ticket keys and its used preprocessing when the batch ends, so a later corruption of it opens nothing.
- **Preprocessing is the same threshold.** f + 1 validators who pool their preprocessing views know every mask.
- **Raising it.** Degree 2f gives 67 but no correction, and without verifiable shares one validator can stall every opening with no way to name it. I did not find a way to have both. [INFERRED]

## 7. Composition with tickets and admission

1. **A ticket gives each order its own key at each validator** [READ L17 §2.3; `pqtr-a-2.md` §5: the ticket subtree and puncture are built, reservation and `TicketRelease` are not]. Function release uses that in four ways:
   - *Showing a dealt share exposes one order.* Required by §2.2.
   - *No copies.* A wrap for ticket j opens only under ticket j's keys, on top of route M's digest-keyed pads and repeated-ciphertext rule.
   - *Orders left out are never touched*, and their keys are punctured unreleased.
   - *Priority is the ticket number*, fixed at reservation before the order is sealed. A lottery would use H(beacon, ticket) instead.
2. **A validator never releases a ticket key in this lane, except to show a dealt share.** A ticket key released for an order that was not dropped by that procedure is evidence. [INFERRED]
3. **Admission keys pay for tickets** [READ L24 §0.3]. A rejected order forfeits its key. That is what turns a 2⁻³⁰ soundness error into a price: about 2³⁰ forfeited keys per accepted malformed order.
4. **The admission layer hides who; this layer hides what.** The ticket claim, the order and the later settlement claim must each travel as anonymously as L24 requires, or the pad delivery links them.
5. **Chain data.** Two ways to shrink the 278 kB order: [INFERRED, neither built]
   - Shared-matrix wraps (L13 §3 item 4): 188 kB.
   - *Mask tickets.* With the ticket the validators hand the owner, privately, their shares of a preprocessed random valid order: a one-hot vector at a random level ρ, random bits, a pad. The owner publishes only L − ρ and the masked bits, about 100 bytes. Validity is free, because the validators built the vector, and there is no owner-dealt sharing to check. The cost moves to the validators: one table of N entries per order, 0.9–1.7 kB per validator per order at 256 levels in the 13-bit field, and for blocks one product per order per search step. For 1,000 orders that is about 1–2 MB of preprocessing per validator in place of 278 MB on chain [RAN `numbers.out` §6, arithmetic only]. This is the standard input-mask technique; whether its preprocessing is affordable is the question to measure.

## 8. Two goods and energy

**Two goods.** [RAN `dots2.py` for the identities; INFERRED for the protocol]
- A dot (b₁, b₂) is shared as three step vectors, one per facet direction of the strong-substitutes type: [b₁ ≥ x], [b₂ ≥ x], [b₁ − b₂ ≥ y]. At a public price every comparison the argmax needs is one entry of one vector, so "option i is demanded" is a product of two entries. Checked on all 2,401 (dot, price) pairs of a 7-level grid.
- Order size: about 4N entries (1,027 at 256 levels) instead of N² (65,536). One linear equation ties the difference vector to the other two.
- The certificate is then a zero test of degree 3 per dot plus two conservation sums. No comparison is needed to *check* a two-good clearing.
- *Finding* the price without revealing the path is open. Steepest descent reveals which coordinates moved at each step, which is more than p*. I did not find a search whose opened bits are a function of p* alone.

**Energy.** Megawatt blocks at one node and period are §2's blocks. Several periods or nodes are several goods, hence the open search. Minimum output, start-up cost and all-or-none are not concave and have no dot form [READ L18 §2.4]. Pro rata on divisible quantities is rule D and reveals the margin's depth.

## 9. Open problems

1. A proof. The natural statement is simulation from (p*, own results) against a static adversary with f validators and any owners, in a model with ideal preprocessing and an ideal beacon.
2. The preprocessing protocol at n = 100 with active security: random one-hot tables, triples, masks; and what a wrong table can make a comparison reveal before the certificate catches it.
3. A search in two or more goods whose transcript depends only on the price.
4. Linking order shares to funded notes; the settlement claim.
5. A threshold above f + 1 with correction.
6. Mask tickets: measure the preprocessing, design the private hand-off.
7. The validity proof over an extension field, and a shorter proof. Combining the N + 2 gates with random coefficients gives one degree-2 statement with a proof of about √N elements [READ 2019/188 Cor. 4.7 statement, Remark 4.8]. The coefficients must be fixed after the order and before the proof; a beacon after sealing is too late, and the deployed answer is to derive them from the shares by hashing [READ the description of Prio3's joint randomness in eprint 2023/130, as quoted in `search/q2.txt`; paper not opened]. If that carries over to Shamir shares at threshold f, the shared part of a 256-level order falls from about 1.7 kB to about 0.6 kB per validator [INFERRED, not designed].
8. What a standing prober learns over many batches under rule B, against rule A.

## 10. What I did not read or do

- The preprint: §5, §6, §7.3, §10.2–§12 only in part or not at all. I read §1–4, §7.1–7.2, §8, §9, §10.1.
- `linear.rs` after the start of `seal`; its tests. `hss-ram.md` beyond the scan backend; the HSS/aHMAC note beyond its summary and §1.1; `dark_fba.rs` beyond its first 140 lines. None of those three changed the design: they are three-custodian systems with a different trust shape.
- `JointClearingV1.lean`: not found. I read the archived dual-certificate note instead.
- 2019/188 beyond §1, §3 definitions, Thm 4.3 and the statements of Cor. 4.7 and 4.9. The VDAF analysis (eprint 2023/130) only as a search result. Zahedani et al. (ARES 2023, a double auction by secure comparisons on shared values) and Brandt–Sandholm on ties in multi-unit auctions only as search results, so I make no novelty claim.
- Four Kagi queries (`search/`). No eprint page was fetched; the three eprint papers came from the local mirror.
- I built nothing in Rust and touched no crate. The prototype's field is a small prime; it does not implement the extension field, KEM wraps, tickets, the 16-way search, rule C or rule D.
- One process was stopped during the work: my own first test run, which had hung on an exponential enumeration, by its PID.

## Files

- `frel.py`: the model. `Engine.run` is the batch; `validity`, `search`, `allocate`, `gt0`, `mul` are the steps.
- `test_frel.py`, `run.out`: 20 tests, about two and a half minutes. `python3 -I test_frel.py`.
- `cost_model.py`, `numbers.out`: every size in §0 and §7.
- `dots2.py`, `dots2.out`: the two-good identities.
- `search/`: the four queries and their results.
