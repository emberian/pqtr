# Terms of "When May a Validator Release Its Share?"

A working note beside the paper, not part of it. It lists every coined or idiosyncratic term and every slogan heading
that the text of 22 December used, with what replaces it and where the replacement is used in the literature. Theory
names and code identifiers in typewriter font keep their spelling (`round_free_binding_exposes_all`,
`sealed_while_undecided`, `exposed_binding_cannot_lose`).

Sources for usage: Buchman, Kwon, Milosevic, "The latest gossip on BFT consensus" (arXiv 1807.04938): correct and
faulty processes, lock, decide, proposer, round. Xiang, Das, Li, Ma, Spiegelman, "The latency price of threshold
cryptosystem in blockchains" (arXiv 2407.12172): reveal a share, secrecy threshold, reconstruction threshold,
prefinalize, finalize. Boneh, Bünz, Nayak, Rotem, Shoup, "Context-dependent threshold decryption" (ePrint 2025/279):
decryption share, decryption context, shares "combine", publish a decryption share with a vote, committed.

## Headings

| Was | Is |
|---|---|
| 1 The problem | 1 Setting and problem statement |
| 2 Six rounds | 2 An attack on release with the precommit |
| 3 What the six rounds force | 3 Two safe release rules |
| 4 Why the two rules suffice | 4 Security of the two rules |
| 5 From exposure to the KEM | 5 Reduction to the IND-CCA security of the KEM |
| 6 What is proved | 6 Formal results |
| 7 Related work | unchanged |
| 8 Limits | 8 Limitations |
| A.3 The six rounds | A.3 The six-round execution |
| A.4 The two rules | A.4 The two release rules |
| paragraph "The name" | "The key index" |
| paragraph "The vote" | unchanged |
| paragraph "Waiting" | "Release after the decision" |
| paragraph "Alice's slot" | "Sender-chosen slots" |
| paragraph "Two steps" | "The reduction" |
| paragraph "The rule" (related work) | "Share release with a vote" |
| paragraph "Bindings" | "Decryption contexts" |
| paragraph "A key for a future event" | "Keys for future events" |
| paragraph "What is new" | "Novelty" |
| paragraph "A key can open before a decision" | "Reconstruction before a decision" |
| paragraph "The round, again" (Appendix B) | "The round in the key index" |
| paragraph "What is deployed" | "Deployed systems" |
| Result 1 "six rounds" | "attack on the natural rule" |
| "No loss after exposure" | "No conflicting decision after 2f+1 shares" |

## Terms

| Was | Is | Usage |
|---|---|---|
| binding (the name of a key; "shares combine only under one binding") | key index, "the key is indexed by (h, r, v)" | the abstract's "a key indexed by height and value"; Boneh et al. call the corresponding argument of decryption a decryption context, and the related work says so |
| a key "named by" height, round, block; a sender "names" a slot | "indexed by"; a sender "chooses" a slot | ordinary usage |
| a binding or slot "loses", "wins", "cannot lose" | a decision "conflicts with" the index or slot (defined in Section 3); "no conflicting block can be decided" | "conflicting" blocks and decisions: HotStuff, Tendermint safety proofs |
| a share "rides on" a vote, "leaves", "is out", "shares out" | a share "is attached to" a vote, "is published", "published shares" | Boneh et al., "publish a decryption share concurrently with voting" |
| the key "opens", a bid "opens", "is open" | the key "can be reconstructed"; the bid "can be decrypted" | Xiang et al., reconstruction |
| Alice "seals" a bid; a key "stays sealed" | "encrypts"; "remains secret" | ordinary usage |
| requirements "Sealed" and "Open" | "Secrecy" and "Availability" | secrecy: Xiang et al.; availability is the paper's own heading in Limitations |
| challenge placed "while undecided" / "once decided otherwise" | challenge "on an undecided slot" / "after a conflicting decision" | freshness conditions of a game, ordinary usage |
| the adversary "reads" a share, "opens shares at will", "shares opened" (release game) | "obtains" a share, "requests shares", "shares revealed" | Xiang et al., "reveal shares to A" |
| the functionality "deals" shares | "distributes" shares | ordinary usage; "dealer" is kept where the literature has it |
| "stock" encapsulation | "the standard's encapsulation and decapsulation, unchanged" | |
| "no threshold repairs the natural rule" | "the natural rule is insecure at every reconstruction threshold" | the abstract |
| "the guess costs a factor M and nothing else" | "the guess loses a factor M, and the reduction loses nothing else" | tightness loss of a reduction |
| proposers "taking turns", a validator "leads" a round | "round-robin proposers", "the proposer of a round is corrupt" | Tendermint, HotStuff |
| "a prevote commits its sender to nothing" | "a prevote places no restriction on its sender's later votes" | |
| "tie" a model to code, "tie to code", a deviation "goes unseen" | "conformance test", "relate", "is not detected" | conformance testing |
| "a foreign vote" | "a vote that does not belong to the certificate" | |
| release function: "vote", "true vote", "bad vote", "board" | "submission", "correct submission", "rejected submission", "set of submissions" | avoids the clash with consensus votes; "bulletin board" was not needed |
| "the outcome be closed", "what closes it" | "no conflicting block can be decided", "which follows from the locking property" | |
| "Sealed?" (column of the table of other protocols) | "Secure?" | |

## Coined terms that stay, each defined at first use

- **slot**: the pair (height, outcome) to which a key is assigned. No standard term exists for the condition of an
  outcome-conditioned key; tlock has "round" and Rabin and Thorpe "release time", both of which are times. The companion
  papers use the same word. Alpenglow's "slot" is a time slot and is used in that sense only in the rows of Table 3 that
  concern Alpenglow.
- **realizes**: the relation between a block and the outcome it determines. Defined in Section 1.
- **exposure**: the number of honest validators that publish a share of a key although a conflicting block is decided.
  It is the quantity that the secrecy condition f + e < k bounds; Xiang et al. reason about the same count without a
  name.
- **locked vote**: a vote type with the locking property C2. Xiang et al. call the event "prefinalization" and note that
  HotStuff and Jolteon call it "lock"; the paper keeps the Tendermint word.
- **vote rule**, **decision rule**: labels for the two release rules, introduced as "release with a locked vote" and
  "release after decision".
- **natural rule**: the rule under attack; the abstract uses the phrase.
- **abstract model**, **line-by-line model**, **CometBFT model**, **strict mode**, **release game**, **protocol game**,
  **checked** form of a game: names of formal objects, each defined where it is introduced.

## Not changed

The title is a question. It is the name under which the companion papers cite this one, and this pass did not change
titles.
