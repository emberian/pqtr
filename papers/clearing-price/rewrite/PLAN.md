# A Clearing Price Without a Book: the plan, on one page

**Problem.** A batch auction should tell everybody its price and tell each trader its own fill. Computing the price from
published totals tells everybody the whole book. Who can compute it instead, and what may they say to each other, so
that two batches with the same price look the same to everyone who did not trade in them?

**Main result, in one sentence.** If n = 3f + 1 validators hold degree-f Shamir shares of the orders and open only values
that are uniform or that the price already determines, they find the least equilibrium price and deliver every fill, and
f malicious validators together with any traders learn the price, the number of orders, the blank tickets and their own
results and nothing else (exact simulation, proved on paper for ideal preprocessing and private channels; the view of a
coalition that follows the protocol is machine-checked for the cheaper of the two ways to deliver fills).

**Running example.** The two batches of Figure 1 on eight price levels, with four validators. Alice bids 4. Bob asks 5 in
the first and 4 in the second. Both print 4; one trades. Everything is shown on them: the price rule, the masked order
(Alice's ticket hides "sell at 1", so she posts 3 and a flipped side), the search (levels 3, 5, 4; the excess differs at
level 4, the signs do not), the fill, and what the price says about Alice.

**Formal results and status.** MC: machine-checked in Isabelle/CryptHOL. P: proved on paper (PROOF.md, as repaired after
its review).

| # | Result | Status |
|---|---|---|
| 1 | The price: least equilibrium price; somebody's limit; the highest bid when no bid is above any ask; does not say whether there was a trade | MC |
| 2 | Privacy: perfect simulation, static malicious adversary, both ways to deliver fills, ideal preprocessing and channels | P |
| 3 | The joint view of at most f validators that follow the protocol, any traders, owner-clamp mode, any digits and steps, units and blocks | MC |
| 4 | Correctness: every string is an order, every opening that decodes is right at any time, price and fills; end if 2f + 1 honest validators hold shares | P (the search and the tie rule MC) |
| 5 | The protocol as built: preprocessing and channel in place of the ideal ones, with an explicit error | P |
| 6 | Corruption during the batch | P |

**Section order, as a chain of "therefore".**
1. *Two batches that should look alike.* The totals are the book; therefore nobody may see them, and a committee has to
   compute on shares. Three requirements: hidden, delivered, robust.
2. *The price and the fills.* What has to be computed: signs of an excess, and one number per order at the price.
3. *What may be opened.* An opening of a degree-f sharing tells its value and nothing else; therefore it is enough that
   every opened value is uniform or determined by the outputs.
4. *The clearing.* Each thing that must become public is made to fit the rule: the order (difference to a random
   order), the search (signs), the fill (a pad).
5. *Why nothing else leaves.* The list of openings, each with its mask or its cause; therefore simulation; therefore
   also correctness at any time. What the preprocessing must supply.
6. *What the price still says.* The protocol adds nothing to the outputs; therefore the question is what they say.
7. *What is proved.* Six results, status table, what ties model to code.
8. *Cost.* 9. *Related work.* 10. *Limits.*

**Where everything in the current draft goes.**

| Current draft | Goes to |
|---|---|
| Two batches, Figure 1, price rule, fills (1, 2) | body 1, 2; the table of the search on them is new |
| Histogram shortcut of the earlier preprint (1) | related work, two sentences |
| List of contributions (1) | related work, as new / new in this setting / known |
| Tickets, orders, search, comparison, digits (3.2, 3.3), Figure 2 | body 4, with a new figure of one ticket |
| Wide search, Figure 3, digit widths | Appendix B.1; the body keeps one paragraph on digits |
| Owner clamps (3.4) | body 4 |
| Hidden bit and certificate (3.4) | body: one paragraph on what it hides; construction in Appendix B.2 |
| Orders dealt by their owner (3.2, 6.2) | body: one sentence; numbers in Appendix B.4 |
| Where time matters (3.5) | body 5, as facts are now: no deadline in the clearing; lateness in preprocessing costs fault tolerance only |
| Claims 2 and 3, lemmas, table of openings (4) | theorems now: argument in body 5, results in body 7, statements in Appendix A |
| Scope and mechanisation (4.3) | body 7, once, as "does not cover"; theorem names in Appendix A.7 |
| Theorem on the price (5.1) | body 6 and Result 1; statement and proof in Appendix A.2 |
| Against publishing totals (5.1) | body 1 for one good; several goods in Appendix B.8 |
| Owners, collusion, over time (5.2, 5.3), Table 2 | body 6 and Limits |
| What was run; costs; sizes (6.1 to 6.3) | body 8 with the cheapest row of each mode; full tables in Appendix B.3, B.4, with the new numbers |
| Exact view checks, tests, mutations (6.4) | body 7, one item in the list of what ties proof to code; test counts and mutations stay in the reports of the archive |
| Option to walk away (7.1, Table 6) | Appendix B.5, recomputed under this paper's price rule |
| Who runs it, and where (7.2) | Appendix B.6, labelled as a model |
| Deposits undo the hiding (7.3) | Limits, one paragraph; Appendix B.7 for the ways out |
| Related work (8) | body 9, half the length |
| What is not established (9), conclusion | "does not cover" of each result, and Limits; the conclusion's test is the last sentence of Limits |
| Two goods (9) | Appendix B.8 |
| Atomic-swap option (Han et al.), mechanism of batch portfolio auctions, demand types | notes: no local copy of the first; the others are background the argument does not use |
