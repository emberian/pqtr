# Terms: what the rewrite said, what it says now

"Source" is a work that uses the replacement in this sense, read for this paper (see `NOTES.md` section 2 and `../RELATED-WORK-NOTES.md`).
Theorem names in typewriter font are identifiers and stay as they are.

| Was | Now | Source |
|---|---|---|
| book | order book; set of orders | Budish, Cramton, Shim (2013 draft, 7.1) |
| ticket; ticket order; live order; blank ticket | order slot; priority; accepted order; unused slot | the paper's abstract ("reserved order slots"); time priority in exchanges |
| string, posted string | masked order | masked input (HoneyBadgerMPC, ePrint 2019/883) |
| hidden, delivered, robust | privacy, output delivery, robustness | standard; robust reconstruction (2019/883) |
| what may be opened; the rule | admissible openings; opening rule | "opening" is the standard verb for shared values |
| post, posts (of shares) | published share | standard |
| owner clamps (mode) | residual mode | the owner learns the residual supply at its priority; no standard name |
| hidden bit (mode) | fill-only mode | the owner learns its fill and nothing else; no standard name |
| left; turn | residual supply at the price; remaining supply for an order, written rem | residual supply is standard in auction theory |
| blocks | multi-unit orders | multi-unit auctions |
| anyone, somebody who reads the board | observer | standard |
| the price prints; a bid prints 2 | the price is, the auction publishes | |
| what the price says | leakage of the price, information revealed by the price | leakage: Jutla (ePrint 2015/550, Remark 4) |
| thin, deep market | thin, deep market | kept, standard |
| stop; functionality with a stop | abort; functionality with abort | security with abort |
| statement, signed root | signed message | |
| walk away, seat | abort option, party | selective abort; free option |
| whoever deviated is named and left out | cheater identification and exclusion | identifiable abort |
| deposits that keep quiet | hiding deposits | |

## Terms that stay although the paper coins them

- **residual mode** and **fill-only mode**: names for the two ways of returning fills, defined in Section 4.3.
- **order slot**: a reserved position with a preprocessed random order. "Input mask" covers only a part of it.

## Headings

| Was | Now |
|---|---|
| Two batches that should look alike | Introduction |
| The price and the fills | Auction format |
| What may be opened | Secret sharing and admissible openings |
| An opening cannot be disturbed; An opening tells its value and nothing else | Robustness of openings; Privacy of openings |
| The clearing: the order, the price, the fills | The clearing protocol: order submission, price computation, fill computation |
| Why nothing else leaves | Security |
| What the price still says | Information revealed by the price |
| A price does not say whether there was a trade; A positive price is somebody's exact limit; If no bid is above any ask, the price is the highest bid | Existence of a trade; Limits equal to the price; Auctions without crossing orders |
| What is proved; What ties the proofs to the code | Formal results; Correspondence between proofs and code |
| What it costs | Performance |
| Limits: a third of the committee reads everything; the deposit may say what the clearing hides; batches add up; whoever cuts off owners chooses the crowd | Limitations: corruption threshold; funding of orders; repeated batches; exclusion of honest traders |
| The option to walk away; Who runs it, and where; Deposits that keep quiet | The value of an abort option; Deployment; Hiding deposits |
