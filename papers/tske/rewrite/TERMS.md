# Terms of "Slot Keys That 2f Validators Cannot Read" (the rewrite)

A working note beside the paper, not part of it. It lists every coined or idiosyncratic term and every slogan heading
of the rewrite as it stood on 22 December, with what replaces it and where the replacement is used in the literature.
Theory names and code identifiers in typewriter font keep their spelling (`row_from_kept_share`,
`tske_e2e_sealed_while_undecided`, `losing_layers_sealed`, `bad_release_never_names_honest`).

Sources for usage. Das et al., "Practical asynchronous high-threshold distributed key generation" (dealer,
contribution, reconstruction threshold, high threshold). Espitau, Niot, Prest, "Flood and Submerse" (dealer,
complaint, short secret, hint, Hint-MLWE). Hirt et al. on mixed adversaries (actively and passively corrupted
parties). Gentry, Halevi, Lyubashevsky and Lyubashevsky, Nguyen, Plançon (projection, heuristic bound). Buchman, Kwon,
Milosevic (validator, decide, precommit, round). Hofheinz, Hövelmanns, Kiltz (Fujisaki-Okamoto with explicit
rejection, correctness). The companion paper on release timing (slot, realizes, conflicting decision, key index,
locked vote), whose terms are used where the concept is the same.

## Headings

| Was | Is |
|---|---|
| 1 The problem | 1 Introduction |
| 2 What degree 2f forces | 2 Design constraints at degree 2f |
| 3 The slot KEM | 3 The encryption scheme |
| 4 Key generation | unchanged |
| 5 A key that stays short | 5 Bounding the norm of the key |
| 6 The projection lemma | 6 A lower-tail bound for shifted random projections |
| 7 Release | unchanged |
| 8 What is proved | 8 Formal results |
| 9 Parameters and cost | 9 Parameters and performance |
| 11 Limits | 11 Limitations |
| The result; The dealers know the key; What follows for the key; Board and channels | Results; Privacy is bounded by the number of dealers; Consequences for the key; Communication model |
| What the key must satisfy; What a dealer shares; What a coalition sees | Requirement on the key; The dealing; The view of a coalition |
| Rule 2: the dealer set closes before anything of a key exists | Rule 2: the dealer set is final before any part of a key is public |
| A bound per dealer grows with the roster; Signs alone leave the tail; The sum can be tested | A bound per dealer grows with the validator set; Random signs alone; Testing the signed sum |
| What the roster limits; A named dealer costs a pass; What corrupt dealers can still do | Limit on the size of the validator set; Exclusion and the second iteration; Remaining power of corrupt dealers |
| How far from optimal | Tightness |
| What a validator holds and publishes; A share inside the precommit | Stored and published data; Release with the precommit |
| How they were chosen; Measured cost | Choice of parameters; Measured performance |
| Signs; The lemma (related work) | Random signs; Random-projection lemmas |
| The assumption is not Module-LWE; Synchrony is a secrecy assumption; With the per-round layer the threshold is f; Not ML-KEM, and not a deployment | Hardness assumption; Synchrony; Collusion threshold with the per-round layer; Compatibility and deployment |
| B.1: Why a second key; Opening; Why tags; Why it is safe; What is proved, and what is not; What it changes; What it costs | Motivation; Decryption of a layer; Tags; Security argument; Proved and unproved statements; Effect on the guarantees; Cost |
| Result 5 "generation is ideal" | "key generation is equivalent to ideal generation" |

## Terms

| Was | Is | Usage |
|---|---|---|
| seat | validator (index of a validator where a number is meant) | Tendermint |
| curious seat, curious validator | honest-but-curious validator | the abstract; passively corrupted party (Hirt et al.) |
| roster | validator set | Tendermint light client; the other papers of the suite |
| every validator "deals"; "all of them dealing" | every validator acts as a dealer. "Deals a secret", "dealer" and the noun "dealing" stay: they are the DKG terms | Das et al.; Espitau et al. |
| pool | batch (of keys generated in one run) | batched key generation, ordinary usage |
| row (a validator's values of a dealer's polynomials) | share vector. "Row" now means a row of a matrix only | ordinary usage |
| projection pass | iteration of the projection test | ordinary usage |
| a dealer is "named" | a dealer is excluded | disqualification in DKG; "qualified" is kept for the set after complaints |
| ties (the polynomials tau_j, nu_j) | consistency polynomials; "consistency check" | ordinary usage |
| draw (a hash of a public random value and the board) | challenge derivation; "derived from b_2" | Fiat-Shamir usage |
| verdict | check (what every validator verifies from the board) | ordinary usage |
| board | bulletin board, "the board" after its first use | DKG and voting literature |
| noise capacity | noise budget | the abstract; FHE and Kyber usage |
| the budget (of the projection test) | the margin of condition (5) | |
| seal, sealed, open, read (a bid, a slot, a layer) | encrypt, secret or unreleased, reconstruct or decrypt | ordinary usage |
| a slot "loses", "wins", "losing slot", "competitor" | a decision conflicts with the slot; a slot with a conflicting decision; a block that realizes the slot is decided | the companion paper on release timing |
| a key or slot "named by" height and outcome; validators "name" keys per round | chosen by a sender; indexed by | the companion paper |
| a share "travels with", "rides on" a vote | is attached to a vote | Boneh et al. |
| destroy | erase | erasure model |
| convict a seat | evidence against a validator; identify a misbehaving validator | accountability literature |
| hands over, gives up (state) | reveals | |
| reads a seat (in a game) | obtains the state of a validator | corruption query |
| plants its challenge | embeds its challenge | |
| the last poster redraws at one hash per try; seeds to try | the last poster can grind | grinding (the theorem is `grinding_bound`) |
| a modulus "carries" a norm | accommodates | |
| hostile summands | adversarial summands | |
| passed over (a sign vector) | rejected | |
| the price | the cost | |
| stock ML-KEM | standard ML-KEM | |
| sealed while undecided; sealed once decided otherwise; placement of the challenge | challenge on an undecided slot; challenge after a conflicting decision; condition on the challenge | the companion paper |
| bound by tests; not bound | covered by conformance tests; not covered | |
| foreign vote; goes unseen | a vote that does not belong to the certificate; is not detected | |
| consumer that needs "decided" | application that requires a decision | |
| stand-in seeds; the fast path | substitute seeds; release with the precommit | |

## Coined terms that stay, each defined at first use

- **slot**, **realizes**, **conflicts**: as in the companion paper on release timing.
- **coalition**: the union of the Byzantine and the honest-but-curious validators.
- **contribution**, **dealing**, **qualified**: DKG terms.
- **projection mask**, **release fingerprint**, **degree test**: names of protocol values, each defined in Section 4.
  "Fingerprint" is the usual word for a random linear check value.
- **layer**, **pad**, **correction**, **tag**, **sealing key**: objects of the per-round construction of Appendix B.1,
  each defined there.
- **Rule 1 to Rule 4**: the four ordering rules of key generation; the text refers to them by number.

## Not changed

The title. Under the per-round layer the number in it is f, which the paper states in Sections 7 and 11.
