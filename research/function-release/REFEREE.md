# Referee report on PROOF.md

22 December 2026. Read: `PROOF.md` at 52e1be1, all of it; `function-release-rs` at a7ef8dd (`clear.rs`, `mask.rs`, `prep.rs`, `net.rs`, `field.rs`, `draw.rs`, the engine in `lib.rs`); the theories `Function_Release_Clearing`, `_Openings`, `_Instance` and the definitions in `_View` that they rest on; §§3 to 5 and 8 of `papers/clearing-price/main.tex`; the author's report last. I ran toy checks of my own (§9). I did not rebuild the Isabelle session, run the Rust tests, or rerun the author's scripts.

**Correction, later on 22 December.** §5 and the matching lines of §§1, 4 and 8 went too far. The mechanism in §8.5 of PROOF.md was wrong, as I said, but an adversary can double the rate of zero squares to 2/P, and I looked at that only for 1,000 tickets. With an honest validator excluded and the 32 spare squares of 8263fd2, a shortage could be forced with probability 0.32 per attempt at 4,095 tickets, mode `Bit`, 2¹⁶ levels, and 0.82 at 2²⁴, with nobody blamed. The replay of shortages in a7ef8dd is therefore a repair for the largest batches. PROOF.md §8.5 has the corrected account. Items 2 and 4 of §4 landed in 2664a08 and e3a8102; I read both, and they do what §4 asks.

## 1. Verdicts

| Statement | Verdict |
|---|---|
| Lemma 4: a string of the right form is one well-formed order | correct |
| Lemmas 1 to 3, 5 to 9 | correct |
| Theorem 1, privacy | correct, with three additions to the functionality and the simulator (§2) |
| Theorem 2 and Proposition 2', the price | correct |
| Theorem 3, correctness and robustness | correct |
| Theorem 4, preprocessing | correct with repairs (§4): the ideal stock has to carry the linear relations that the coded stock has; one value per place on the board; two constants |
| §8.5, first defect: "a shortage can be forced" | the mechanism is wrong; a weaker form was real for the largest batches (correction above) |
| §8.5, second defect: relayed deals between honest validators | correct; repaired in a7ef8dd |
| Lemma 11, the channel | correct |
| Corollary 1 | correct, under (T1), (T2) and the repairs of Theorem 4 |
| Theorem 5, adaptive corruption | a gap between the theorem and the code: false for the coded stock as the proof is written, because Lemma 12 needs independent rows. A short repair closes it (§6) |
| `clearing_view` says what §11.1 attributes to it | yes, not vacuous; one unlisted difference from the code (§7) |
| Appendix A | no error found in the proofs; its Lemma 7 also needs a bound of at least 1 |

No finding breaks the protocol. All three code changes that §12 lists as open landed in a7ef8dd, so §§8.1, 8.5 and 12 describe older code.

## 2. Theorem 1

I checked the table of §5.1 against every `open(..)` label in `clear.rs` and `lib.rs`. It is complete for both modes and all search forms. Each designated secret is used against one opening. The scalar of a block's first digit also enters the side bit's row, which is never opened. The proof handles these points correctly:
- Wrong and late posts change no opened value, so public coefficients do not depend on them.
- A corrupted string may depend on the honest strings. These are uniform and independent of the orders, so extraction by the inverse bijection is exact.
- Whether an honest owner decodes depends on who delivered and on errors relative to the true polynomial, not on the secret.
- "Without loss of generality |C| = f" is sound here, because validators have no output in this functionality. It is not sound in Theorem 4 (§4).

Repairs to the statement:
1. **What is public before the decision.** §3 first announces something in step 3, after the price is computed. The real chain shows from the start which tickets are reserved, their order, their one-time holder keys, funding references and contacts, and which tickets have a string and when. The functionality should give the adversary the list of reserved tickets when they are reserved. The simulator needs it to know for whom to post a string.
2. **A string that is posted but not included.** Step 3 of §5.2 publishes a string only if the chain admits the cell. An honest string can be seen and still miss the decision. The simulator should publish a uniform string for every honest owner that decodes, and blank those that miss the decision. The proof does not change, and the mask is not used again.
3. **The cap on orders.** The code returns `Invalid` for the whole batch if the ticket count breaks (F3), and "there is no abort" is true only below the cap. The functionality should state the cap, and the chain has to refuse reservations beyond it.

Outside the theorem, and worth a sentence in the paper: an owner that publishes evidence of a wrong answer (`accuse`) publishes its mask, and with its posted string its order.

**A wrong count.** §2 "Rounds" gives five rounds for the fills in mode `Bit`. There are six: two for the comparison, one for the products with the coins, one for the certificate's products, one for the certificate, one for the results. The code's test asserts 6, and the paper's Table 3 (21 and 13 rounds) agrees with 6.

## 3. Theorem 3 and the opening rule

Correct. With m posts present the decoder accepts at most m − (2f + 1) disagreements. For m ≤ 3f + 1 that is within the unique decoding radius, so it finds the polynomial whenever 2f + 1 posts agree. An exhaustive check at n = 4, f = 1 over GF(5), with every polynomial, every wrong or missing post and every subset of arrivals, gave no wrong value, and no undecoded opening once three honest posts were in.

(e) is stated with the right hypothesis, 2f + 1 honest validators that hold shares. The paper's version, "once all honest posts have arrived", needs the added words "and no honest validator was excluded in preprocessing". If one was, f silent validators can stop the batch at any opening, also after the price. The functionality then needs a stop command that the adversary may use after it has seen its outputs. PROOF.md says this under Corollary 1; it belongs in the statement.

## 4. Theorem 4

The core is right: the audit, the extraction by active − f rows, the additive errors of Lemma P5, the product check, and the argument that discarding an attempt does not bias the one that is kept.
- *Extraction.* I computed the ranks for every active set, every corrupted subset and every number of corrupted parties, at (n, f) = (4, 1) and (7, 2). With active − f rows the outputs are always independent of the corrupted shares. With n − f rows they are not in 12 of 21 and 420 of 519 cases, so the change in 734c8a1 was needed.
- *Product check.* Over GF(49), with two products and errors chosen optimally at every level, the best cheating probability is 0.1115. The bound of Lemma P6 gives 0.1190.

Repairs:
1. **The ideal stock is not the coded stock when fewer than f validators are corrupted.** 𝓕_prep gives every row its own uniform polynomial. In the code the last entry of a table is the rest: the indicator rows of a digit sum to the constant polynomial 1, the scaled rows sum to [a], and a comparison's mask [r] is exactly the sum of its tables' rows with weights hΛ and l, because every bit's row is the sum of the entries that have the bit. If |C| = f, the secret and the corrupted shares fix each polynomial, the relations hold on both sides, and the theorem is true. If |C| < f, they differ: at a validator outside C the shares of a digit's rows sum to 1 in the code, and with probability 1/P in 𝓕_prep. "Without loss of generality |C| = f" does not help, because here the honest validators' shares are the output. *Repair:* let 𝓕_prep sample the polynomials of a set of free rows and compute the others:
   - free: all entries but one of each table, the scalars, side bits, quantity bits, pads, triples, coins, and the scaled side bit;
   - derived: the last entry of each table, and each comparison's mask from its two tables.

   §8.4 then proves the theorem for every |C| ≤ f. `ideal_mask` in `clear.rs` already deals tickets this way; the ideal comparison tables in `gts` (`lib.rs`) do not.
2. **One value per place.** §8.2 assumes one statement per party and round. A statement is a Merkle root, and a corrupted party can put two values at one place under it. The online rounds and the preprocessing's `post_all` read a party's posts as a whole. The deal round reads the commitment to the coin by its own opening (`commits[di]`, `readable`). If a deployment does the same, a corrupted party can commit many coins at that place and choose which to reveal after it has seen the honest ones. Lemma P3's "its coin or nothing" then fails, and the audit term becomes about q·f·P^(−θ) in place of f·P^(−θ). *Repair:* read the deal round's public items as a whole too, or treat two values at one place as no post, and state "one value per place" in the model.
3. **The guessing term.** The check has one challenge for the weights and one per level, so Λ + 1 challenges, not Λ. Each query names one session, so the factor M is not needed. The term is (Λ + 1)·q / P^θ in total.
4. **The chance of a shortage.** "Below 10⁻⁷ at the code's provisioning for P = 2¹³ − 1" holds for 1,000 tickets (about 7·10⁻¹⁰). It fails for the largest batches the code accepts: with 4,095 unit tickets in mode `Bit` I get 4·10⁻⁵ at 2¹⁶ levels and 2·10⁻³ at 2²⁴. The slack of 32 squares is fixed, while the expected number of zero squares grows with the batch. This costs attempts, not security. Let the slack grow, or state the range.
5. **The bound on forced attempts** (f + 1)² − 1 is valid and not tight. Each corrupted party can add at most f pairs before the failure that excludes it, so f(f + 1) attempts suffice: 1,122 in place of 1,155 at f = 33.

At a7ef8dd relayed deals are encrypted to a key made for the attempt from the recipient's seed. (b) and (c) then hold without (T1), with the KEM term of §8.5. I agree with that argument, and with the need for IND-CCA. (T1) still matters for ending.

**Numbers** at P = 2¹³ − 1, f = 33, 1,000 unit tickets, 2-bit digits: θ = 11, d = 13, levels of 16, 16, 16 and 8 chunks. The check errs with probability 2^(−162) per attempt and the audits with 2^(−138). Over (f + 1)² attempts the audits' term is 2^(−127.8). The guessing term is about 2^(−140.5) per oracle query in the corrected form and 2^(−130.8) in the form of §8.2. "128 bits" is therefore a statement about the product check per attempt, not about ε_prep.

## 5. The forced shortage of §8.5 is not there

§8.5 says that when an honest validator is excluded, the adversary "sees the honest posts of a square's word, so it knows x²", can make the square open as 0, and so can force shortages with nobody blamed.

It does not know x². The posted word is ħ + F_x², whose value at 0 is s + x², where s is the pair's own uniform secret. The adversary learns that sum. The square's row is the sum minus [s], and s is unknown until the next round. Setting the word to 0 at 0 makes the square open as −s, which is uniform. Exhaustively at n = 4, f = 1, one honest validator excluded, over GF(7): given any view, the best probability of making a square open as 0 is exactly 2/P. A shortage needs 33 zeros. At 1,000 tickets that has probability about 5·10⁻²⁷ per attempt even at rate 2/P. Forcing the other cause, rejected comparisons, needs an error in a recorded product, which the check catches.

The comment on `Deviation::Starve` in a7ef8dd says the same as this section. The replay of shortages is harmless and simplifies the argument, but it repaired nothing. §8.5, the first row of repairs in §12, and `report-isa-frel-2.md` should be corrected. The commit's test shows the attempt ending in a failed check with both parties blamed, not in a shortage.

## 6. Theorem 5

The structure is right. The secrets that are never in a party's state need no explanation. An owner's mask and pad are explained by its string and its result. The wraps are explained by programming the oracle at a point that was not queried. Lemma 12 is correct and its proof is complete.

**The gap.** Lemma 12 assumes that the polynomials F_1..F_K have independent uniform coefficients. The coded stock's rows do not (§4, item 1). In this theorem fewer than f validators are corrupted most of the time, so |C| = f does not hide the difference: the first validator corrupted would show shares of a digit's rows that do not sum to 1. Theorem 5 as stated is true for 𝓕_prep as written, and 𝓕_prep as written is not what `prep.rs` makes.

*Repair.* Use 𝓕_prep with free rows (§4) and apply Lemma 12 to the free rows only. A derived row is an affine form in free rows with public coefficients. So a validator's shares are functions of answers of kind (i), and an opened or handed-out row is an answer of kind (ii) for a form in the free rows, whose value the simulator has. Nothing else changes.

With that repair a composed statement is available that PROOF.md does not claim: for an adversary that is static during the preprocessing and adaptive afterwards, with at most f validators in all, the error is at most ε_prep + ε_ch. Theorem 4(c) is joint with all honest shares, and by E0 those are all that remains of the preprocessing in an honest state. What happens later is therefore a function of a pair that is ε_prep-close.

E0 holds at a7ef8dd for relayed deals, because their keys are made per attempt and erased with it. With a lasting key, the sentence after the table in §10.4 (any number of corruptions after the batch) would also have been unsupported.

The limits as stated are right: no corruption during the preprocessing, an oracle that can be programmed, erasure of shares at the end of the batch.

## 7. The Isabelle statement

`clearing_view` says what §11.1 says. The mode is `Value`. C is any list of fewer than t members (t = f + 1), and the members follow the protocol. The orders are units or blocks, with any digit widths and steps. The premises are `good` for both books, equal prices, and equal orders and results for A. They are satisfiable with different books: `ex_same_view` is an instance with A empty, and [(1,1,F),(2,1,T)] against [(1,1,F),(3,1,T)] with A = {0} is one with A nonempty. The six files contain no `sorry`, `oops` or `axiomatization`.

- *Unlisted difference.* The model shares every row independently, and the code has the linear relations of §4. The theorem still transfers for |C| = f. In the model the coalition's shares are uniform and independent of the opened values, and the posts are a function of both. Conditioning on the shares that satisfy the relations gives the code's distribution. Fewer corruptions follow by forgetting. This step is on paper and should be listed with the other differences.
- *"Bound 0".* Correct: with β = 0 and v = 0 the comparison returns 1 for every r. My check of all v and r for every β ≥ 1 at P = 7, 31 and 127 found no error. The code's bound is at least 1.
- The theories were not committed when I read them. The paper should cite a commit and a build at that commit.

## 8. What the paper may state

**As proved**, once the repairs above are in PROOF.md:
- Privacy as a theorem: perfect simulation against a static malicious adversary with up to f validators and any owners, given ideal preprocessing and private authenticated channels, in both modes and all search forms. The statement must include that the adversary can blank honest tickets without seeing their orders, and that reservations are public.
- Correctness as a theorem, with the end of the batch conditional on 2f + 1 honest validators that hold shares.
- The preprocessing: a stock that is output is well formed and secret with error ε_prep, even if honest validators were excluded. At a7ef8dd this needs no bound on private deals, at the cost of the KEM term.
- The channel's error, and Corollary 1 under both timing hypotheses.
- Adaptive corruption from the hand-out on, in the random-oracle model, after the repair of 𝓕_prep.
- Machine-checked: the view in the clamp mode for a coalition that follows the protocol, with ideal sharings.

**It must not state**
- that the batch always ends, or that there is no abort, without the hypothesis on excluded validators;
- security against corruption during the preprocessing;
- "128-bit security" for the preprocessing or the whole protocol. Give the formula, with q;
- that validators could force shortages, or that settling shortages by replay closed a hole;
- that Isabelle covers malicious validators, the certificate mode, decoding, the preprocessing, the channel or adaptive corruption;
- that anything here bounds what a sequence of batches reveals.

In `main.tex`, these passages are out of date: the second bullet of "Preprocessing" in §3.5; in §8, "Synchrony before the batch", "Adaptive corruption" and "Shares, used preprocessing and durable storage are not erased" (shares and preprocessing now are); and the scope paragraphs of §4.3. The comparison needs "β ≥ 1".

## 9. My checks

All in Python with the standard library, written from the definitions and not from the author's scripts.

| Check | Size | Result |
|---|---|---|
| Opening rule | n = 4, f = 1, GF(5): 9,600 cases | no wrong value; always decodes with three honest posts |
| Comparison | all v, r, β ≥ 1 at P = 7, 31, 127 | correct; β = 0 fails |
| Search | 8 levels, all 9 choices of digits and steps, every price | finds the price, no sign error |
| Price, tie rule, highest bid | 14,425 books: up to 3 blocks, 4 levels, quantities up to 2 | Theorem 2(a), (b), (e) and the sum of the fills hold |
| Extraction ranks | (4, 1) and (7, 2), every active and corrupted set | active − f rows never leak; n − f rows do |
| Product check | GF(49), two products, optimal errors | 0.1115 against the bound 0.1190 |
| Forced zero square | n = 4, f = 1, GF(7), every coin | at most 2/P given any view |
| Linear relations of the tables | `compute` followed symbolically, digits of 1, 2, 3, 6 and 7 bits | each table sums to 1, and the weighted sum is the digit's bits |
| Error terms | the code's `shape` and `check_plan` recomputed | §4 |
