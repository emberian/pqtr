# Day-one follow-ups: the abort option, a garbled tropical clear, a PQ-WOMBAT digest at admission, threshold MAYO

Lane report for ember, 2026-12-21. Four ideas from the first day of the consensus-release work that were promised and not done (the early-context record, section 2: "Dark market", "Promised first experiments", "PQ-WOMBAT", "PQ threshold signature survey"). The dreggnet custody comparison is excluded, as asked.

Tags: **[READ]** a source I read in this lane, with lines read against total lines of the text extraction in section 5; **[RAN]** a script in this directory, with its output file; **[INFERRED]** my reasoning, checked by nobody else.

Files here:

| File | What it is |
|---|---|
| `abort_option.py`, `abort_option.out`, `abort_option.json` | Item 1: exact enumeration of the two-seat fixture |
| `abort_option_least_price.py`, `.out`, `.json` | Item 1 under the price rule of the clearing-price paper (section 1.5) |
| `tropical_gc.py`, `tropical_gc.out`, `tropical_gc.json` | Item 2: circuits, a working half-gates garbling, the n-party cost model |
| `wombat_pok_cost.py`, `wombat_pok_cost.out` | Item 3: witness sizes and prover-time estimates |

Rerun with `python3 abort_option.py --big 16 --json abort_option.json` (about 8 minutes, nearly all of it the 16-tick grid), `python3 tropical_gc.py --json tropical_gc.json` (30 seconds) and `python3 wombat_pok_cost.py`. Nothing is imported from the workshop code; the fixture is rebuilt from the paper's description.

---

## 0. Answers in brief

1. **Abort option.** With fills fixed at admission, the option is a free option on the price move between admission and reveal and nothing else. In the 6-tick fixture it is worth 0 with no move, and 0.03 to 0.15 ticks to a seller that learns first when the move has standard deviation 0.7 to 2 ticks. The deposit that removes every abort is the largest move over the window (less the buyer's guaranteed margin). Without fills fixed, the first learner can rerun against the same counterparty order: a buyer gains 0.22 ticks with one rerun and 0.36 with three, which is the whole surplus left on the table including all of the seller's, and the deposit has to be 2 ticks of a 5-tick value range (7 of 15 on a 16-tick grid). In price terms: fix fills at admission and a deposit of roughly 20 to 40 basis points of notional covers a 12-second window at 100% annual volatility; without the fix no deposit of that order works. [RAN]
2. **Garbled tropical clear.** Both clears are small circuits: about 94 AND gates per order for the clamp scan with 16-bit cuts, 82 per order for the uniform price with fills on 256 ticks. Garbled among the n traders themselves with all but one malicious, the online phase is 3 rounds at every n, and the offline bytes grow as n³: 0.37 MB per party at n = 8, 26 MB at n = 64, 413 MB at n = 256 (2.9 MB, 1.6 GB and 106 GB in total). The O(log n) depth of the prefix scan buys nothing under garbling, where rounds do not depend on depth; it costs 38 times the gates. It matters for share-based protocols: 173 rounds instead of 8,721 at n = 256. Against the function-release design (100 validators; per validator and batch of 100 orders, 6.5 to 11 kB of preprocessing at 27 release rounds or 22 to 39 kB at 9, plus 2.2 kB of posts), garbling among the traders wins on rounds and on the trust assumption and loses on bytes beyond a few dozen traders, on robustness, and on needing every trader online. [RAN circuits and the two-party garbling; the n-party bytes are a model, checked against Triptych's measurements to within 1%]
3. **PQ-WOMBAT idea (a).** It works and the argument is short: with a proof of knowledge of the whole hash tree attached to the digest, the paper's own reduction goes through for a malicious receiver, provided the worst-case parameter sets are used (488 kB per transfer). The proof is the cost: about 4 seconds for a 128-entry table, 30 seconds for 1,024, half an hour for 65,536 and 8 to 10 core-hours for 2²⁰, with a 120 to 770 KiB argument. It is not a witness encryption to consensus outcomes. It encrypts to a commitment that was admitted, so the statement is about a table fixed at admission. Encrypting to a future outcome needs a root nobody can know in advance; the only way I see to get one is a trapdoor held by the committee, and that is the threshold identity-based encryption this repository already builds, with kilobyte ciphertexts. Its use for us is narrow: binding a large private policy table at admission when senders cannot get a message from the owner. Below about a thousand entries, per-position OT keys are smaller and simpler. [READ; INFERRED; no prover was run]
4. **Threshold MAYO.** The paper is 2026/710 (TCHES 2026). The 0.3 kB is the MAYO signature itself. The scheme is generic multiparty computation over GF(16) with one public rank test and no secret comparisons, which is why it is so much lighter than threshold ML-DSA. As published it is static, aborts without naming anyone, takes its correlated randomness from a trusted dealer, and is measured only as a single-process emulation up to 8-of-15. Two things happened to MAYO since: the round-2 parameter sets it benchmarks fell below their targets (level I by 15 bits), and round 3 adds a message-dependent linear term that removes the message-independent matrix its one-round online phase rests on. For committees that need evidence it is the wrong shape in any case: one group signature says a quorum signed and not who. I would not adopt it now. The idea worth keeping is that oil-and-vinegar signing is pure linear algebra, so it could run on the robust honest-supermajority backend in `pqtr-mpc`; if a compact quorum certificate is ever wanted, plain UOV (no whipping, large public key) is the conservative member of the family. [READ]

---

## 1. The abort option's value

### 1.1 Fixture and model

The paper's two-seat fixture: "a seller asks four and the other seat bids three or four. Both books … print four. In the first the seller keeps the asset, and in the second it sells." [READ dark-coordination §6] The rule that produces this is the one of §7.1: order units by limit, asks before bids at a tie; the first K units keep cash, K being the bid quantity; the limit of the first unit that keeps the asset is the price. For two seats this is

- fill exactly when bid ≥ ask;
- printed price = max(ask, bid), so a fill trades at the bid, and a no-fill print shows the ask. [INFERRED from §7.1; it reproduces both books of the fixture]

The model in `abort_option.py`:

- Tick grid 0..G−1. Seller cost c and buyer value v are independent and uniform on the grid.
- Honest play is the equilibrium without aborts. The seller asks its cost, because the trade price does not depend on the ask. The buyer bids b*(v) = argmax (v − b)·Pr[c ≤ b]; on 6 ticks that is no bid, 0, 0, 1, 1, 2 for v = 0..5. Honest expected surplus per batch: buyer 0.6111, seller 0.1389 ticks; a quarter of batches fill.
- Between admission and reveal a common shock s moves both values. Three laws: ±1 (standard deviation 0.71), ±2 (1.00), ±8 (2.00), all centred binomials.
- One seat learns the output first and may abort. A deposit D is forfeited to the counterparty on every abort. The counterparty plays its honest order and does not react.

Regimes:

| | What an abort does |
|---|---|
| **F**, fills fixed at admission | The book is frozen. An abort cancels the batch and refunds both seats. |
| **N_r**, fills not fixed | After an abort the first learner may resubmit against the same counterparty order, up to r times, then complete or walk away. |
| **X**, fixed and discharged without the aborter | The trade executes from escrow once anyone can compute it. An abort changes no payoff. Value 0 by construction; listed, not computed. |

Everything is exact enumeration over types, shocks and policies. Where the first learner is indifferent it completes.

### 1.2 Results, 6 ticks [RAN `abort_option.out`]

Option value is the first learner's expected gain over honest play at D = 0. "Deposit" is the smallest D, on a grid of 0.25 ticks, at which the best policy never aborts. The first learner's admission order is the honest one.

| Move (sd, max) | First learner | F: value | F: deposit | N₁: value | N₁: deposit | N₃: value |
|---|---|---:|---:|---:|---:|---:|
| none | buyer | 0 | 0 | 0.2222 | 2 | 0.3611 |
| none | seller | 0 | 0 | 0 | 0 | 0 |
| 0.71, ±1 | buyer | 0 | 0 | 0.2639 | 3 | 0.4028 |
| 0.71, ±1 | seller | 0.0347 | 1 | 0.0347 | 1 | 0.0347 |
| 1.00, ±2 | buyer | 0.0017 | 1 | 0.3056 | 4 | 0.4410 |
| 1.00, ±2 | seller | 0.0573 | 2 | 0.0660 | 2 | 0.0660 |
| 2.00, ±8 | buyer | 0.0308 | 7 | 0.5242 | 10 | 0.6435 |
| 2.00, ±8 | seller | 0.1454 | 8 | 0.2292 | 8 | 0.2292 |

Reading it:

- **Fills fixed, no move: the option is worth nothing.** An honest fill is never regretted, and there is nothing else an abort can change.
- **Fills fixed, with a move: a pure time option.** The seller asks its cost, so its fill can have zero margin and any upward move makes it want out. It gains 0.035, 0.057, 0.145 ticks, which is 25%, 41% and 105% of its honest surplus, and the buyer loses 0.111, 0.172, 0.352 (18%, 28%, 58% of its own). The buyer shades its bid by at least one tick, so it aborts only when the move exceeds its margin: 0, 0.002, 0.031.
- **Deposit with fills fixed = largest adverse move, less the smallest honest margin.** 1, 2, 8 ticks for the seller; 0, 1, 7 for the buyer.
- **Fills not fixed: an information rent on top.** One rerun is enough for the buyer here, because a no-fill print shows the ask: it bids low, reads the ask, and bids exactly that. With three reruns, or one rerun and an admission order chosen for probing, the buyer takes 0.3611, which brings it to 0.9722 = E[(v − c)⁺], every tick of surplus there is, and leaves the seller 0.
- If the output shows the first learner only its fill bit and no price, one rerun is worth 0.1667 and three are worth the same 0.3611 (bisection on the ask); the deposit is 0.75.
- **Deposit without fills fixed = the information part plus the move.** 2 ticks with no move, which is the largest honest bid and 40% of the top value; 3, 4, 10 with moves.
- The seller gains nothing from reruns in this fixture because a fill already pays it the bid. That is a property of the price rule. Under a rule that splits the surplus the seller would have the same rent.

On 16 ticks, same model, honest surplus 1.4531 and 0.5469: with fills not fixed the buyer gains 0.6562 with one rerun and 1.2031 with five, again all of the seller's surplus, and the deposit is 7 ticks. With fills fixed and a ±2 move the seller gains 0.0251 and the deposit is 2. The information part grows with the grid; the time part does not.

A deposit below the full one, fills fixed, seller first [RAN]:

| Move | Deposit | Seller's gain | Abort rate | Buyer's net loss |
|---|---:|---:|---:|---:|
| ±2 | 0 | 0.0573 | 4.9% | 0.1719 |
| ±2 | 1 | 0.0087 | 0.9% | 0.0278 |
| ±2 | 2 | 0 | 0 | 0 |
| ±8 | 0 | 0.1454 | 7.8% | 0.3522 |
| ±8 | 2 | 0.0264 | 1.8% | 0.0717 |
| ±8 | 4 | 0.0020 | 0.2% | 0.0059 |
| ±8 | 8 | 0 | 0 | 0 |

A deposit of one standard deviation of the move removes about 80% of the buyer's loss; two remove 98% or more.

(Corrected on 22 December. After a fill the first learner knows only a range for the other seat's type, and the script let it decide on a rerun as if it knew the type. It now decides on the expectation over that range. The one-rerun values of a buyer with a move were 0.2847, 0.3299 and 0.5455, and the deposit without a printed price was 2. No other figure of this section changes.)

### 1.3 Sizing the deposit

With fills fixed at admission the option is a free option on the move over the window Δ between the admission freeze and the point where the output is forced. At zero margin its value is σ_Δ·φ(0) ≈ 0.40·σ_Δ, and the deposit is a quantile of the move [INFERRED; Bachelier at the money; `abort_option.py` prints the table]:

| Annual volatility | Window | σ_Δ | Option value | Deposit, miss 10⁻³ | miss 10⁻⁶ | miss 10⁻⁹ |
|---|---:|---:|---:|---:|---:|---:|
| 50% | 12 s | 3.1 bp | 1.2 bp | 9.5 bp | 14.7 bp | 18.5 bp |
| 50% | 60 s | 6.9 bp | 2.8 bp | 21 bp | 33 bp | 41 bp |
| 100% | 1 s | 1.8 bp | 0.7 bp | 5.5 bp | 8.5 bp | 10.7 bp |
| 100% | 12 s | 6.2 bp | 2.5 bp | 19 bp | 29 bp | 37 bp |
| 100% | 60 s | 13.8 bp | 5.5 bp | 43 bp | 66 bp | 83 bp |
| 100% | 10 min | 43.6 bp | 17.4 bp | 135 bp | 207 bp | 262 bp |

The quantiles are Gaussian. Real moves have fatter tails, so take the deposit from the largest move seen over that window, with this table as a floor.

What I would do with the number:

- **Fix fills at admission.** It is the difference between a deposit measured in basis points and one measured in the spread of private values. The paper's representation already does it: an order is a funded, signed, monotone grant, and the plan is a function of the admitted book.
- **Take the deposit out of the escrow.** A funded order is 100% of notional. Forfeiting 20 to 40 bp of it on an abort covers a 12-second window at 100% volatility.
- **Keep the window short and count it honestly.** Δ runs from the freeze to the forced output. Three online rounds of a garbled clear is a short window; a timeout of minutes before the fallback fires is a long one, and the deposit grows with its square root.
- **Regime X removes the rest.** If the admitted order can be opened without its owner (release on consensus), an abort changes no payoff and the deposit only has to cover the delay. This is the case for building release at all.

### 1.4 What the model leaves out

- The counterparty does not react. In equilibrium it would shade against an expected abort.
- Unit orders, uniform values, one common shock that the first learner sees before deciding.
- In N the counterparty's order is reused unchanged in a rerun. A venue that freezes the book is regime F by definition.
- The deposit is paid to the counterparty, so a counterparty that can provoke an abort profits from it. Not modelled.
- The free option in atomic swaps is prior work on the same quantity (Han, Lin and Yu, 2019). I cite it from memory and did not read it in this lane.

---

### 1.5 Under the price rule of the clearing-price paper

22 December. The paper prints the least price at which demand strictly above it fits the supply, and serves orders at the price in ticket order. For the two seats that is min(ask, bid): a trade is at the ask, and at a tie it happens only if the buyer's ticket comes first. So the buyer bids its value and the seller shades its ask. Everything else is as in 1.1 and 1.2 [RAN `abort_option_least_price.out`; the clearing is computed from the paper's definition].

Honest surplus per batch: with the buyer's ticket first, seller 0.6111, buyer 0.1389, a quarter of batches trade; with the seller's ticket first, seller 0.3611, buyer 0.2222, a sixth trade.

| Move (sd, max) | First learner | Ticket first | F: value | F: deposit | N₁: value | N₁: deposit | N₃: value |
|---|---|---|---:|---:|---:|---:|---:|
| none | buyer | buyer | 0 | 0 | 0 | 0 | 0 |
| none | buyer | seller | 0 | 0 | 0 | 0 | 0 |
| none | seller | buyer | 0 | 0 | 0.2222 | 2 | 0.3611 |
| none | seller | seller | 0 | 0 | 0.1389 | 2 | 0.1944 |
| 1.00, ±2 | buyer | buyer | 0.0573 | 2 | 0.0660 | 2 | 0.0660 |
| 1.00, ±2 | buyer | seller | 0.0069 | 1 | 0.0556 | 1 | 0.0556 |
| 1.00, ±2 | seller | buyer | 0.0017 | 1 | 0.3056 | 4 | 0.4410 |
| 1.00, ±2 | seller | seller | 0.0017 | 1 | 0.2083 | 4 | 0.2622 |
| 2.00, ±8 | buyer | buyer | 0.1454 | 8 | 0.2292 | 8 | 0.2292 |
| 2.00, ±8 | buyer | seller | 0.0513 | 7 | 0.2051 | 7 | 0.2051 |
| 2.00, ±8 | seller | buyer | 0.0308 | 7 | 0.5242 | 10 | 0.6435 |
| 2.00, ±8 | seller | seller | 0.0266 | 7 | 0.3919 | 10 | 0.4382 |

- With the buyer's ticket first the table is the one of 1.2 with the seats exchanged, in all 24 rows; the script asserts it. The information rent of a rerun now goes to the seller, because a print without a trade shows the bid.
- With the seller's ticket first every option is worth no more: ties do not trade, so whoever does trade has a margin of at least a tick.
- What the paper concludes from its table does not depend on the rule: with fills fixed and no move the option is worth nothing; with a move it is worth the move beyond the margin; a rerun adds a rent.

## 2. A garbled tropical clear at n = 8, 64, 256

### 2.1 Two circuits

Both functions are from the dark-coordination paper [READ §5.1, §7.1].

**Scan.** A queue of n signed requests moves one integer cut: x_i = max(L_i, min(H_i, x_{i−1} + d_i)). Each block is a clamp map, and "for blocks A then B, composing the functions gives the triple (d_A + d_B, B(L_A), B(H_A))". The output is the final cut, which a public ladder turns into the price, and each owner's fill x_i − x_{i−1}.

**Uniform.** n unit orders (side, limit) on a T-tick grid. The price is the limit of the first unit that keeps the asset, which is the (K+1)-th smallest limit with K the number of bids. That is an order statistic: with F(k) the sum of the k smallest limits (the min-plus convolution of the n unit curves, the paper's equation (2)), the price is F(K+1) − F(K). The circuit finds it by bisection on the tick, one bit per step, and then computes every order's fill with the paper's tie order (asks oldest first, then bids newest first). [INFERRED; checked against a sort]

Three things the circuits made visible:

- **The composition law needs L ≤ H in every block.** With that, the triple is exact; I check it against the sequential scan. An order with L > H breaks it, so validity has to be enforced (one comparison per order, or a proof at admission). [RAN]
- **Composed shifts need log₂ n more bits.** The sum of d over a prefix can be n times a single d. The prefix network runs at width w + log₂ n + 1.
- **A limit order that does nothing once the price has passed its limit is not a clamp.** Its map is x ↦ max(x, min(H, x + d)), with slopes 1, 0, 1 where a clamp has 0, 1, 0. Compositions of such maps are general piecewise-linear maps with up to n breakpoints and have no three-number form. The sequential circuit handles them with one more comparison per order; the prefix form does not exist. So the associativity argument covers requests with fixed bounds, as the paper says, and not ordinary limit orders. [INFERRED]

### 2.2 Gate counts [RAN `tropical_gc.out`]

Every circuit is built gate by gate, checked against an independent reference on random inputs (5 to 20 trials per circuit, including forced ties and one-sided books), then garbled and evaluated with a real two-party half-gates scheme and checked again. w = 16 bits per cut, T = 256 ticks. "Size" style uses ripple carries (one AND per bit); "depth" style uses prefix adders and tree comparators.

| Circuit | n | AND gates | AND depth | Input bits | Garbled tables (half gates) |
|---|---:|---:|---:|---:|---:|
| Scan, sequential, size | 8 | 748 | 287 | 384 | 23.9 kB |
| | 64 | 6,012 | 2,191 | 3,072 | 192 kB |
| | 256 | 24,062 | 8,719 | 12,288 | 770 kB |
| Scan, sequential, depth | 256 | 72,658 | 4,100 | 12,288 | 2.3 MB |
| Scan, parallel prefix, all prefixes | 8 | 9,918 | 73 | 384 | 317 kB |
| | 64 | 161,951 | 127 | 3,072 | 5.2 MB |
| | 256 | 914,904 | 171 | 12,288 | 29.3 MB |
| Scan, tree, final cut only | 256 | 201,991 | 166 | 12,288 | 6.5 MB |
| Uniform price and fills | 8 | 503 | 55 | 72 | 16.1 kB |
| | 64 | 4,737 | 82 | 576 | 152 kB |
| | 256 | 20,979 | 100 | 2,304 | 671 kB |
| Uniform, price only, depth | 256 | 9,919 | 101 | 2,304 | 317 kB |

The sequential scan is 6w AND gates per order (add, two compare-and-select, one subtraction for the fill). The prefix network is 38 times larger at n = 256, and its depth is 171 against 8,719.

### 2.3 Cost model for n parties, and its check

I did not implement multiparty garbling. The model uses the per-gate costs of the authenticated garbling and the share-based evaluation in Triptych [READ 2026/3084 §2.2, §3.3, §3.4, appendix 8.1], with s computing parties, λ = 128:

- one authenticated AND triple: s(s−1)·(18 + 27·0.2) + 28(s−1) bits (bucket size 3, a correlated OT at 0.2 bits);
- garbled rows: every garbler sends the evaluator four rows of 8 + sλ bits per AND, so 4(s−1)(sλ + 8) bits per AND, about 512·s² bits;
- online, per input bit: the owner broadcasts a masked bit and every garbler sends the evaluator one λ-bit label;
- share-based evaluation ("GMW" below): two opened bits per AND per ordered pair, one round per layer of AND depth.

Check [RAN]: fed Triptych's own circuit sizes (302,080 and 18,431 AND gates), the model gives 5.9, 134.0, 552.1 and 8,993 MB for s = 2, 8, 16, 64, against the 5.9, 135, 555 and 9,047 MB they measured. The garbling share comes out at 47 to 54%; they report 46 to 53%.

Online rounds for garbling: 3 (owners broadcast masked inputs; garblers send labels; the evaluator returns the output), given that the wire masks were handed to their owners offline; otherwise 4. [INFERRED from the paper's input-provision description]

### 2.4 Rounds and bytes [RAN, model]

**The n traders compute among themselves, all but one malicious (s = n).** Megabytes per party; totals are s times that.

| Circuit, protocol | | n = 8 | n = 64 | n = 256 |
|---|---|---:|---:|---:|
| Scan, garbled | online rounds | 3 | 3 | 3 |
| | per party, offline + online | 0.37 | 25.6 | 413 |
| | of which online, total | 0.06 | 4.2 | 67 |
| Uniform with fills, garbled | online rounds | 3 | 3 | 3 |
| | per party | 0.24 | 20.1 | 360 |
| Scan, sequential, GMW | rounds | 289 | 2,193 | 8,721 |
| | per party | 0.06 | 3.7 | 59 |
| Scan, prefix, GMW | rounds | 75 | 129 | 173 |
| | per party | 0.28 | 34.1 | 762 |
| Uniform, price only, GMW | rounds | 55 | 79 | 103 |
| | per party | 0.015 | 0.59 | 8.4 |

In total the garbled scan is 2.9 MB, 1.64 GB and 105.7 GB. Each gate costs about 512·n² bits to garble and there are about 94·n gates, so the total grows as n³.

**A small set of servers computes for n traders.** Megabytes per server, garbled scan:

| Servers | n = 8 | n = 64 | n = 256 |
|---|---:|---:|---:|
| 2, semi-honest half gates (measured tables plus labels), total | 0.04 | 0.34 | 1.36 |
| 4, all but one malicious | 0.17 | 1.33 | 5.3 |
| 16, all but one malicious | 0.77 | 6.2 | 24.9 |

What follows:

- **Rounds: 3, at every n.** This is the thing garbling is good at.
- **Bytes: fine at 8, heavy at 64, not sensible at 256** when the traders are the computing parties. A pool of peers in which nobody can cheat is affordable for a few dozen peers.
- **The log-depth scan is the wrong optimisation for garbling.** Garbled rounds do not depend on depth, so the smallest circuit wins, and that is the sequential one. So the early note's "O(log n) comparison depth (suits garbling)" does not hold. The prefix form is what a share-based protocol wants: 173 rounds instead of 8,721 at n = 256, for 13 times the bytes.
- **Cheapest all-but-one option at n = 256: the uniform price by bisection under GMW**, 8.4 MB per party and 103 rounds.
- **Whoever evaluates learns the output first.** The protocol is secure with abort. Item 1's deposit is what that costs.

For scale, P2DEX sorts the book with Batcher's network over SPDZ2k: 492,097 multiplications and 1,077 rounds for 128 orders, 2 to 3 servers [READ 2021/283 Table 2]. The bisection circuit above is 9,919 to 20,979 AND gates for 256 orders. A sort is not needed for a uniform price.

Li, Lin and Lu (2026/3052) give distributed garbling at one bit per gate per garbler from Ring-LWE, for circuits large relative to depth and input length, with an additive (depth + inputs + outputs)·poly(λ) term. Our circuits are 10⁴ to 10⁵ gates with 10³ to 10⁴ input bits, so I expect the additive term to dominate. I read only the abstract and the start of the introduction and did not find concrete parameters. [READ]

### 2.5 Against function release

The other lane's design (`research/function-release/`, read as it stood at 20:03 on 2026-12-21, still being written) keeps degree-f Shamir shares of every order at n = 100 validators, f = 33, and opens only linear functions of them, with comparisons done from preprocessed tables. From its `numbers.out` [READ 59/59]:

| | Garbled among the traders | Garbled by 4 servers | Function release, 100 validators |
|---|---|---|---|
| Who must be honest | one trader | one server | 67 of 100 validators |
| Traders online during the clear | all | no | no |
| Rounds after the book is fixed | 3 | 3 | 27 (bisection), 9 (16-way), 6 (all signs at once) |
| Per computing party, batch of about 100 orders | 20 to 26 MB at n = 64 | 1.0 to 1.3 MB at n = 64 | 6.5 to 11.3 kB preprocessing + 2.2 kB posts (22 to 39 kB at 9 rounds) |
| Per order | 9 to 48 input bits, one label each | the same, shared to the servers | 187 to 278 kB on the chain |
| A party stops | no output | no output | decoding corrects 33 wrong or missing posts |
| What the public learns | the output | the output | the price (and one ticket, by tie rule) |

So the two designs are not substitutes. Function release is three orders of magnitude lighter for the computing parties and robust, and pays in rounds, in order size, and in trusting two thirds of a committee. Garbling among the traders needs no committee and three rounds, and pays n³ bytes and a deposit. If a committee exists anyway, garbling the clear inside it (the third column's parties running the second column's protocol) is the comparison I did not make: at s = 100 the garbled scan for 256 orders is about 0.63 MB per gate, 15 GB in total, which loses to function release on bytes by a wide margin. [INFERRED from the model's s² law]

---

## 3. PQ-WOMBAT idea (a): a digest at admission with a proof of knowledge

### 3.1 The gap

PQ-WOMBAT is witness encryption for the statement "position i of the vector committed in root holds β", over an Ajtai-hash Merkle tree, with dual-Regev encryption per level, and laconic OT from it [READ 2026/3366 §1, §3, §5]. Its security notion is certified falsity: the ciphertext hides the message when the adversary can exhibit an admissible opening of position i to the other value. For an honest receiver the database supplies that opening. For a malicious one:

> "Theorem 4.1 says nothing about digests that no database produces. Extraction from a distinguisher needs a knowledge-type assumption or a proof of knowledge attached to the digest … A malicious digest may also admit approximate openings: vectors W′ beyond the admissibility bound … that still decrypt." [READ Remark 4.5]

What a malicious receiver would gain is both payloads at some index. In the use the early notes had in mind, a policy table read through laconic OT by a garbled circuit, both labels of a wire means evaluating the sender's circuit on a second policy. That is the "inspect an alternative" attack of the dark-coordination paper, §6, in another place.

### 3.2 Construction

1. **Setup.** Public parameters as in the paper, expanded from a public label fixed before anyone chooses a database. Use a **worst-case set**: 488 kB per transfer (the main set, quantum-128) or 463 kB.
2. **Admission.** The owner computes root = Hash(pp, D) and a non-interactive argument of knowledge π for the relation
   - a vector x_v for every internal node above the bottom level, every coefficient in [−(b/2+1), b/2+1];
   - B·x_root = root, and B·x_child = G·x_parent[child slot] for every other such node;
   - at the bottom, the node value is the sum of the leaf columns selected by two bits.
   
   The owner posts (root, π). Validators admit the digest only if π verifies, and admit one digest per owner per batch.
3. **Send.** Unchanged: Send(pp, root, i, m₀, m₁), to admitted roots only. A sender can check π itself, so validators are trusted for ordering and uniqueness, not for the check.
4. **Receive.** Unchanged.

The relation does not ask that x_v be the canonical digit decomposition. Any short vector with the right image is enough, which keeps the relation linear plus range checks.

### 3.3 Why the paper's proof then covers a malicious receiver [INFERRED from READ Appendix B.4]

The reduction for Theorem 4.1(b) runs the adversary, obtains the opening W of the index in question, submits the leakage matrix built from W to the error-leakage LWE challenger, and only then receives the challenge. It uses W in two ways: the path relation (equation (∗) is B·x_j = node_j and G·x_j[i_j] = node_{j+1}), and a bound on the spectral norm of x_j. It never uses that W came from Open.

- With π, an extractor returns the whole tree before any ciphertext exists. Every index i then has an opening that satisfies the path relation.
- Under the worst-case threshold, every opening with small coefficients is admissible ("with the worst-case threshold … δ_adm(A) = 0 for every A, with no heuristic", Theorem 4.1(c)(i)). So the extracted opening is admissible whatever database the adversary chose and however it chose it.
- The hybrids of B.4 then go through with the extracted W in place of the honest one. The advantage is the paper's bound plus the knowledge error of π.

Three conditions this puts on the proof system:

- **Whole tree, not one path.** The sender picks i after the digest is posted, and many senders pick many indices.
- **Exact range, no slack.** Lattice proofs that extract a vector some factor longer than the one proved would hand the reduction an opening beyond the bound, which is exactly the approximate opening of Remark 4.5. Either the proof is exact or the parameters are re-derived for the slack.
- **Extraction before the challenge.** The reduction is two-stage, so rewinding inside the first stage is acceptable classically. For quantum adversaries a straight-line extractor is the safe choice; hash-based arguments in the random-oracle model have one. I did not check that claim against a source in this lane.

The compact sets (293 kB) are out: they are "claimed only for databases fixed independently of the public parameters", and a malicious receiver chooses its database after seeing them. [READ §1.1, Remark 4.2]

Approximate openings stop mattering once this holds: the payload for the other value is pseudorandom, so no vector of any length decrypts it.

### 3.4 Cost [RAN `wombat_pok_cost.out`; the times are estimates]

Main set: k = 2, d = 256, r = 5, log q = 28, base 2⁸, so 40 ring elements = 10,240 short coefficients and 1,280 equations modulo q per node.

Prover time is WHIR's published single-thread figure, 47 s at 2²⁴ and 830 to 890 s at 2²⁸ coefficients, about 3 µs per committed field element [READ 2024/1586 §6.3], applied to twice the witness (one extra column for the range argument and the quotients of the equations modulo q; that factor is my assumption). **No prover was run and no arithmetisation was written.**

| Table size N | Nodes | Short coefficients | Prover, 1 thread | 32 threads |
|---:|---:|---:|---:|---:|
| 128 | 63 | 6.5·10⁵ | 4 s | 0.3 s |
| 1,024 | 511 | 5.2·10⁶ | 29 to 35 s | 2.5 s |
| 8,192 | 4,095 | 4.2·10⁷ | 4 to 5 min | 20 s |
| 65,536 | 32,767 | 3.4·10⁸ | 31 to 37 min | 2.6 min |
| 2²⁰ | 524,287 | 5.4·10⁹ | 8 to 10 h | 42 min |

- Argument size: 120 to 187 KiB with conjectured list decoding, 621 to 770 KiB with unique decoding, at 128 bits and rate 1/2. [READ]
- For comparison, hashing 2²⁰ entries takes 59.8 s for the compact set [READ §7]. The proof is several hundred times the digest.
- At 2²⁰ the committed vector is past what one WHIR instance over that field holds, so it would need chunking.
- A lattice proof system would give a smaller argument: LaBRADOR reports 58 kB for 2²⁰ constraints [READ abstract only]. Its extraction rewinds, and the range would have to be proved exactly.
- **Edits are cheap.** Start from the all-zero table, whose root anyone can compute, and admit only proved updates. One leaf at N = 2²⁰ touches 19 nodes: about 2 to 3 seconds. By induction every admitted root has a known table. A fresh dense table still costs the full proof.
- Unchanged from the paper: 488 kB and 14.75 ms per transfer for the sender, 1.29 ms for the receiver, 4.4 kB digest. A circuit that reads k bits of the policy costs k transfers, so a 16-bit limit price is 7.8 MB per sender.

When it is worth it. The paper itself says a per-transfer OT "is the simpler choice" when the receiver can send a message per transfer [READ §1.2]. If the owner instead posts one OT key per position at admission, at about 1.2 kB each (an ML-KEM-768 encapsulation key is 1,184 bytes), that is 0.15 MB for 128 positions and 1.2 MB for 1,024, with sender messages of a few kB instead of 488 kB. The digest with its proof is 125 to 775 KiB whatever N is. So below roughly a thousand positions the digest route loses on every count, and it wins only for tables of 2¹⁶ entries and up (a two-good price grid, for instance), which is where the proof takes minutes to hours. [INFERRED]

### 3.5 Is it a witness encryption to consensus?

Not in the sense the release-on-consensus work needs.

- **What it is.** Encryption to a commitment that the chain admitted. The statement concerns a table that existed at admission. Consensus contributes uniqueness (one digest per owner) and the place where the proof is checked.
- **Why it cannot target a future outcome.** The ciphertext is formed against root. A root that binds is the hash of a table somebody already knows. "Slot i of the chain's tape will hold β" has no root yet.
- **The one way around it collapses into what we have.** Fix the root in advance and let the committee hold a trapdoor for the hash matrices, so that "the tape says β at i" means the committee publishes a short opening. That is an identity-based encryption with the committee as key authority and (i, β) as the identity. The tree buys nothing there: a single matrix with identities hashed to syndromes already serves any number of identities, at ciphertexts of kilobytes. This is the threshold IBE of `pqtr-c1`. [INFERRED]
- **What composes.** A payload can be wrapped under a slot key of the release scheme and then sent by laconic OT to an admitted policy digest. It opens when the admitted policy says β at i and the chain finalises the outcome. The two conditions are enforced by two mechanisms that do not interact.
- **Who decrypts.** The holder of the table. So this serves the case where senders are offline and the owner, or its delegate, is present at discharge. Release on consensus serves the opposite case.

### 3.6 Open

- **Hiding.** The digest is a deterministic function of the table, so a low-entropy policy can be guessed and tested. Salt leaves would need the hash of a random subtree to be pseudorandom, which is plausible and not proved. The argument would also have to be zero knowledge.
- Simulation security against malicious senders is untouched by any of this.
- An arithmetisation and a measured prover.

---

## 4. Threshold MAYO

### 4.1 What it is

"CBNA26" in the comparison table of Threshold Signatures in the Head is Aranha, Borin, Celi and Niot, *Optimizing and Implementing Threshold MAYO*, TCHES 2026, eprint 2026/710. It refines Celi, Escudero and Niot, *Share the MAYO*, PQCrypto 2025, eprint 2024/1960. [READ]

MAYO signing is: sample vinegar V, build a linear system A·x = y from V and the key, solve it, output V plus the solution mapped through the secret oil space. The threshold version runs this in an arithmetic black box over GF(16): additions are free, multiplications are interactive. The one non-arithmetic step, "is A full rank", is done by opening R·A·S for random shared R and S and reading the rank of the opened matrix. There are no secret comparisons and no rejection sampling on norms. Key generation is five rounds of the same arithmetic, with no dealer for the key. [READ 2026/710 §2–4; 2024/1960 §5.2]

Two changes for latency:

- **Explicit salt.** The salt is fixed before the message, so the target hash is the only message-dependent input. Security is shown with a loss of 4(q_S + 1) against standard MAYO. [READ Proposition 1, Remark 2]
- **Precomputed inverse.** "The rank of the matrix A … is independent of the message being signed" (Remark 4), so A⁻¹ is prepared offline and the online phase is x = A⁻¹·t − x_y on shares, then one opening. One online round.

### 4.2 Numbers [READ Tables 1, 2, 4]

| | MAYO1 | MAYO2 |
|---|---:|---:|
| Signature | 0.4 kB | 0.2 kB |
| Public key | 1.4 kB | not given in the paper |
| Online rounds | 1 | 1 |
| Offline rounds (expected) | 1 + 4/p_inv | 1 + 4/p_inv |
| Online bytes per party | 0.4 kB | 0.2 kB |
| Total bytes per party, active, explicit salt | 216 kB | 104 kB |
| the same, depth-reduced variant | 1,280 kB | 150 kB |
| Online time, active, 8-of-15 | 37 ms | 12 ms |
| Total compute, active, 8-of-15 | 44 s | 19 s |

The table in the TSitH paper lists 0.3 kB, 145 kB and 1,280 kB with "no limit" on parties [READ 2026/1125 Table 3]. The signature is the scheme's own, so its size does not depend on the committee. Threshold UOV by the same method has 0.1 kB signatures and a 238 kB public key.

### 4.3 What the paper does not give [READ §2.1, §5.1]

- **Static corruptions, security with abort.** "We consider static active adversaries that may cause the protocol to abort." No identifiable abort and no robustness.
- **A trusted dealer for the correlated randomness.** "Our current emulation and benchmarks do not include the active generation of correlated randomness … but instead we assume a trusted dealer." In the dishonest-majority setting that is the expensive part.
- **A local emulation.** One process, one core, messages as function calls, no network. Largest case 8-of-15.
- **Leakage.** Each failed attempt reveals a function of the rank of the discarded matrix. The authors conjecture this is harmless.
- "No party limit" is a property of the black box, not something measured.

### 4.4 What happened to MAYO since

- **Round-2 parameters are below target.** A structural forgery plus a multi-target reduction brings MAYO1 to 128 bits against a required 143, and MAYO3 from 223 to 207; MAYO2 is at 113 by a separate key-recovery attack. [READ 2026/2247 abstract, Tables 1, 5] These are the sets 2026/710 benchmarks.
- **Round 3 changes the map.** The verification equation becomes P*(s) + L(s) = H(M, salt), where the coefficients of L are derived from the hash of the message and salt. [READ the round-3 specification, two paragraphs returned by a search; not the document] The attack paper finds the round-3 sets still lose 6, 4 and 2 bits, with the second level-I set 3 bits under target, and says the geometric structure of whipping "can be algorithmically exploited" and may be improved. [READ 2026/2247 §7.2, §8]
- **Consequence for the one-round protocol.** With L in the equation, the system matrix depends on the message, so Remark 4 fails and the inverse cannot be prepared before the message is known. The solve, four rounds and a possible restart, moves online. [INFERRED; the paper predates round 3 and does not discuss it]

MAYO is in the third round of NIST's additional-signatures process, one of nine candidates. [READ 2026/2247 §1]

### 4.5 Against our needs, and against Beskar, Quorus 2.0 and Triptych

Our committees are validator sets of 100 to 2,000 with n = 3f + 1, their messages are signed individually with ML-DSA, and misbehaviour is punished from signed evidence. Acting on other chains is not a goal, so nothing requires a signature that a standard verifier accepts.

| | Triptych 2026/3084 | Quorus 2.0 2026/3044 | Beskar 2026/3023 | Threshold MAYO 2026/710 |
|---|---|---|---|---|
| Output | ML-DSA-44, 2.4 kB | ML-DSA-44, 2.4 kB | ML-DSA-44, 2.4 kB | MAYO, 0.2 to 0.4 kB |
| Corruptions | all but one | fewer than half | fewer than half | all but one as instantiated |
| Adversary | static, abort | static, abort | static, abort | static, abort |
| Online rounds | 4 | 4 | 3 | 1 (round-2 MAYO only) |
| Offline rounds | about 100 (a depth-97 circuit evaluated on shares) | under 20 | 143 to 165 | about 5 |
| Online bytes per party | 0.49 MB at 64 | 26.8 MB at 127, for a batch that succeeds 9 times in 10 | 12 to 494 kB per attempt, 3 to 63 parties | 0.2 to 0.4 kB |
| Offline bytes per party | 141 MB at 64 | 95 MB at 127 | 10 to 548 MB | 0.1 to 1.3 MB, dealer's work excluded |
| Largest measured | 64, over a network | 127, across continents | 63 (5 across continents) | 15, one process |
| Key generation | specified, dealer in the runs | included, 1.7 MB at 127 | not read | 5 rounds, specified |
| Names a cheater | no | no ("remains open") | no | no |
| Underlying scheme | FIPS 204 | FIPS 204 | FIPS 204 | round-3 candidate, parameters moving |

[READ: Triptych abstract, §3.2, §6, Fig. 11–12; Quorus 2.0 abstract, Table 8, §9; Beskar abstract, Tables 1–2; 2026/710 as above]

Reading the table for us:

- **The three ML-DSA schemes spend their cost on compatibility we do not need.** Their megabytes go to the secret norm checks that make the output a standard ML-DSA signature.
- **Threshold MAYO is light because the scheme is linear algebra.** That is a real property and the reason it deserved the read.
- **None of the four names a cheater, and a threshold signature names no signer.** For evidence we need to know who signed. Individual ML-DSA signatures give that at 2.4 kB each: 162 kB for a quorum of 67, 3.2 MB for 1,334. A threshold signature compresses a certificate; it cannot replace the evidence.
- **With f Byzantine validators, abort-only signing has no liveness.** Any one of them stops every signature. A committee needs a robust protocol.

Where the idea could fit. The black box is all the protocol needs, and `pqtr-mpc` already has a robust one for an honest supermajority (Shamir shares, error-corrected openings). Over an extension of GF(16) large enough for the committee, with products reduced once per output entry, one MAYO1 signature is about 27,000 shared field elements of multiplication output (6,240 for V·L, 7,800 for V·P·Vᵀ, 12,480 for R·A·S, the rest small) [INFERRED from the multiplication list in 2024/1960 §7.2 with (n, m, o, k) = (86, 78, 8, 10)]. That is about 4.5 times the 6,144 squarings of one ML-KEM key in the same backend, so plausibly 0.1 to 0.2 MB per validator per signature, robust, with no dealer. [INFERRED by scaling the 38.5 kB per key that the HSS note quotes; not built, not costed properly]

### 4.6 Position

- **Do not adopt threshold MAYO now.** The parameters are moving, the one-round online phase does not survive round 3 as far as I can tell, and the published protocol has no robustness, no cheater identification and no real preprocessing.
- **Keep per-validator signatures for evidence.** No threshold scheme in this survey changes that.
- **If a compact quorum certificate becomes a requirement**, the option I would cost first is oil-and-vinegar signing on the existing robust backend, with plain UOV rather than MAYO: the whipping structure is what the attacks use, and UOV's price is a 238 kB public key per committee, paid once per key. I did not check whether UOV's round-3 specification also adds a message-dependent term; if it does, the same loss of the offline inverse applies.
- **TSitH** (7.1 kB + 0.32 kB per signer, symmetric assumptions) grows with the number of signers and is 28 kB at 67 signers. I read only its comparison table.

---

## 5. What I read

Line counts are of the text extraction of each source.

| Source | Read |
|---|---|
| Arlynx, *What Can a Dark Market Leave Undecided?*, v0.3.0 | 950 / 950 |
| Early-context record of the consensus-release session | 171 / 171 |
| Workshop fixture `fork.py`, `decision.py`, `positions.py` (for the rule only; not run, not imported) | 57 / 57, 61 / 61, 109 / 207 |
| Workshop `trajectory.md`, stage 8 | 11 / 145 |
| Solberg, PQ-WOMBAT, 2026/3366 | 1,245 / 1,748 (all of the body, B.3, B.4; not the references, appendix A, B.1, B.2) |
| Aranha, Borin, Celi, Niot, 2026/710 | 1,578 / 1,759 (everything but the references) |
| Celi, Escudero, Niot, 2024/1960 | about 525 / 2,159 (§1, §5.1–5.3, §5.5, §7) |
| Ostuzzi, *Geometric Forgeries*, 2026/2247 | about 335 / 1,435 (abstract, contributions, Tables 1, 2, 5, 6, §7.2, §8) |
| MAYO round-3 specification | two paragraphs from a search result |
| 2026/189 (threshold linear solving, UOV), 2026/2604 (Balsamic) | abstracts |
| Li et al., Triptych, 2026/3084 | about 810 / 1,959 (§1–2, §3.2–3.4, §5 start, §6, appendix 8.1) |
| Kolby, Orlandi, Pawlak, Beskar, 2026/3023 | 175 / 2,176 |
| Bienstock et al., Quorus 2.0, 2026/3044 | about 210 / 7,470 |
| Feneuil et al., TSitH, 2026/1125 | about 70 / 2,162 (Table 3 and its paragraph) |
| Baum, David, Frederiksen, P2DEX, 2021/283 | about 370 / 2,231 (§1, §5) |
| Li, Lin, Lu, 2026/3052 | 140 / 6,893 |
| Arnon et al., WHIR, 2024/1586 | about 150 / 4,586 (abstract, §1 figures, §6.3) |
| Beullens, Seiler, LaBRADOR, 2022/1341 | 40 / 2,179 (abstract) |
| `docs/hss-pcf-research-note.md` | about 190 / 406 (§0, §1, §3) |
| `docs/reports/pqtr-a-2.md` §4 | 65 lines |
| `research/function-release/numbers.out`, `frel.py`, `cost_model.py` | 59 / 59, 60 / 595, 40 / 141 |

Not read, and relied on from memory: the half-gates paper (I implemented the scheme and checked it by running it); Wang, Ranellucci and Katz on authenticated garbling (its costs are taken from Triptych's appendix); Peikert, Vaikuntanathan and Waters on lattice OT; Han, Lin and Yu on the atomic-swap option.

All eprint papers came from the local mirror. Nothing needed to be added to the wanted list.

## 6. Not done

- Item 1: an equilibrium in which the counterparty shades against aborts; multi-unit books.
- Item 2: an implementation of multiparty garbling. The n-party figures are a model with one calibration point per s.
- Item 2: the max-plus "principal solution" question and demand types from the same early notes. Not in this lane's four items.
- Item 3: an arithmetisation, a measured prover, and the hiding question.
- Item 4: a design or cost for oil-and-vinegar signing on the robust backend beyond the count in 4.5; UOV's round-3 specification.
