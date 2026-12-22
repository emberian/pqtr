# Terms of "Stock ML-KEM Keys Without a Dealer"

A working note beside the paper, not part of it. It lists the coined or project-internal terms of the old draft and
of the reports, with what the paper uses instead, and the coined terms that stay. Theory names and code identifiers
in typewriter keep their spelling (`blamed`, `silent`, `chain_open_benched`, `release_packed`).

Sources for usage: Damgård and Nielsen (CRYPTO 2007): dealer, random sharings, extraction, king. Ishai, Ostrovsky,
Zikas (ePrint 2015/325) and Baum et al. (ePrint 2020/767): identifiable abort, P-verifiability, public
verifiability. Franklin and Yung (STOC 1992): packed secret sharing. FIPS 203: encapsulation key, decapsulation
key, implicit rejection.

## Headings

| Old draft | Paper |
|---|---|
| 3 Stock keys from shared bits | 2 Exact keys from shared bits |
| 5 Blame by replay | 4 Identifiable abort |
| 6.1 What packing has to give up | paragraph "What a higher degree invalidates" |
| 8 What is proved | 8 Formal results |
| 8.5 What the statements do not add up to | the "does not cover" part of each result |
| 9 What broke | not in the paper |
| 11 Toward privacy 2f | two sentences in "Limitations" |
| 13 What is not established | 10 Limitations |

## Terms

| Was (draft, reports, code) | Is | Usage |
|---|---|---|
| "stock" keys, "stock" encapsulation (body) | "the standard's", "the encapsulation of FIPS 203 unchanged" | the title keeps "Stock" |
| vote, voter (release) | release share; a validator that publishes a share | avoids the clash with consensus votes |
| right / wrong vote | correct / wrong share | |
| silent (the set of the dispute), "listed as absent" | absent | the model's set keeps the name `silent` |
| slashed, slashable | penalized; "evidence against its author" | |
| basis (the 2f + 1 senders of square shares) | "a fixed set of 2f + 1 validators per collector" | |
| king (storage king, level king, opening king) | designated validator | "king" is Damgård and Nielsen's word; the paper needs none |
| tile | not used | |
| slot (a point of a packed sharing) | "point" of a secret; "slot" is kept for an auction slot, as in the companion paper | |
| dead slot | a secret whose square is zero | |
| benched | "recorded" as having caused the opening on the chain | |
| claim (of the opening king), fallback, chain fallback | the designated validator's post; "the committed shares on the chain" | |
| fingerprint | "one value: they lie on polynomials of degree D_c" (Appendix B.1) | |
| dispute, resolver | replay (the procedure); "anyone can replay" | |
| outbox / inbox | messages sent / received | |
| attempt budget | at most f sessions abort | |
| the 2f + 1 rule | the count rule (defined in Section 5) | |
| rule (a), rule (b) | release after decision; release with a locked vote | the companion paper's terms |
| chunk | not used in the body; "the 6,192 rows of 12 keys" | |
| "hide" (a wrong vote in a draw) | a share is *hidden* in a draw, defined in Section 7 | |

## Coined terms that stay, each defined at first use

- **session**, **attempt**: a run of the protocol for a batch of keys; one of the runs for a key when earlier ones
  aborted.
- **late**, **faulty**: an honest validator that a round does not reach in time; corrupt or late.
- **collector**: the validator that receives the square shares of a bit candidate and posts the square.
- **row**: one extracted sharing.
- **readable**: a message that is canonical and opens under its sender's signed root.
- **pair**: the two members of a complaint.
- **blamed**, **absent**: the two sets of a session that does not complete.
- **key check**: the test of a candidate ŝ against ek.
- **count rule**: release only on 2f + 1 agreeing shares.
- **hidden**: of a wrong share that agrees with the key in the one combination that is list decoded.

## Symbols

`r` is the vector of 34 field elements behind z; the companion paper calls it `t`, which here would collide with
t̂. `d` is the degree of the sharings in Appendix A (f in the protocol), `D`, `D_c`, `D_s` the three degrees of
the packed protocol, `τ` the privacy of a packed session, `ℓ` and `ℓ_s` the two widths.

## Not changed

Title and subtitle are the author's and stand as in the old draft.
