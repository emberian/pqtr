# Blame from signed messages, without seeds

2026-12-22. Design for `crates/pqtr-mpc`. Status of each claim: [READ] from the code or a report,
[INFERRED] argued here and not run or machine-checked.

**Status, later on 2026-12-22** (`docs/reports/pqtr-mpc-improve.md` §12). Built: a dispute
publishes each message once (the reveal has no outbox, §6); silence is recorded as absence
(§4.1 item 2, with one difference: the corrupt bound does fall for a silent party, for the
reason given in §12.2 of the report); the bound on the free chain fallback, the test of N15 and
durable records (§4.1 items 3 to 5); the salt in the leaves (§5.2). Not built: everything that
removes the seed (§2, §3, rule E0 of §5.3, build steps 1 to 4). The dispute still replays from
seeds, so a party cannot erase its seed or its dealt polynomials before the checks have passed:
it would have nothing to reveal in a dispute.

As first written: nothing in this document was implemented. The complaint and answer rounds it
builds on are in the crate (commit 14dae8e).

## 0. Answer

- **Blame works without seeds, and gets simpler.** Every message of the abortable phase is either a
  free choice, for which any value in a publicly checkable set is honest for some randomness, or a
  deterministic function of what its sender received and of the chain. The resolver checks the
  first kind on the copies the recipients hold and recomputes the second kind from the sender's
  inbox. A revealed seed is not needed anywhere. [INFERRED, §2]
- **Identifiable abort is kept and the count of free aborts falls.** With the complaint and answer
  rounds that are being built at the same time, a discarded session always names a corrupt party,
  and a dispute creates no disputed pair. At most `f` sessions can be discarded, against
  `(f+1)(f+2)+8` attempts allowed today. [INFERRED, §4]
- **A dispute publishes half of what it publishes today** (inboxes only). [INFERRED, §6]
- **The wait `Δ` and the global ordering do not disappear.** The sketch this design started from
  said that a party's state would be "its received shares, which a reduction can sample on demand".
  That is false while the received shares stay under signed Merkle roots: the roots bind them, so
  a simulator has to commit to a whole honest run at the deal round, and a party that still holds
  its inbox after the public key is visible cannot be explained. What blame needs (openings of
  signed messages until the checks pass) is exactly what the simulation cannot tolerate after the
  key switch. [INFERRED, §5]
- **What does improve for the adaptive model:** the dealt polynomials and the session seed leave
  the state two rounds after the deal, so "a corrupted party's state is its shares" becomes true
  of the code and not only of the model, and the hypothesis on erasure can be stated with slack:
  parties corrupted before the opening plus honest parties that had not erased when the key
  became visible number at most `f`. That weakening holds for today's protocol too. [INFERRED, §5]

## 1. What a seed is used for today

[READ `protocol.rs`, `packed.rs`.] `Party::new(plan, me, seed)` and `Party::step` derive from the
seed, through `Tape::new(session, seed, label)`:

| # | Where | What is drawn | Kind |
|---|---|---|---|
| 1 | `Party::new`, label `pair` | the mask seed of each pair this party chooses for | free |
| 2 | `Party::deal`, label `deal` | secret and randomizer of every dealt polynomial | free |
| 3 | `Party::coin`, label `coin` | the commit-reveal string | free, checked on the chain |
| 4 | `Packed::deal`, label `deal-stream` | one stream seed per recipient; the streams define the free shares of every dealt object | free |
| 5 | `packed::step`, `Commit`, label `opening-salt` | salt of the commitment to the shares of `t̂` | free |
| 6 | `packed::coin_value`, label `pk-coin` | one string per coin, the claim coin included | free, checked on the chain |

Everything else a party sends is a function of its inbox and the chain: square shares and their
masks, a collector's announcement and root interpolants, masked rows to a king and what the king
returns, products and reduced products of the square check, all check values, the opening.
[READ: the bodies of `squares`, `announce`, `check`, and the `Round::*` arms of `packed::step`
read only `inbox(..)`, `chain`, the party's extracted rows and its pair seeds.]

`resolve_dispute` uses the seed in one place: `replay(plan, p, seed, inbox, chain)` reruns `p`'s
program and compares its output with what `p` signed.

## 2. What replaces the seed

### 2.1 Free choices are judged by validity

A free choice needs no replay. It needs a predicate that every honest choice satisfies and that
makes the rest of the session an honest run.

- **Dealt sharings, unpacked** (`TypeSpec`/`Target`). For dealer `d`, type `t`, chunk `c` and
  target `g`: the shares that `d` sent to the members of the target committee lie on one
  polynomial of degree at most `g.degree`; it vanishes at 0 if `g.zero`, and at the further slot
  points if `g.slots > 1`; all targets of the chunk have the same value at 0. Any dealing with
  these properties is the honest dealing for some secret and randomizer.
- **Dealt objects, packed** (`Class`, `Comp`, `Family`). A polynomial is defined by its linked
  slot values and by the values at the free members of its class; the explicit members' shares
  are a fixed table applied to those. `Packed::deal` is already a deterministic function of the
  free values. Validity is: the explicit shares equal that function of the free values. The free
  values are in the recipients' messages (the stream seed with seeded dealing, the values
  themselves without).
- **Pair seeds, stream seeds.** Any canonical value is valid.
- **Coins.** Already judged from the chain alone (`public_coin`).
- **Opening salt.** The commitment is a function of the salt and of determined values. The party
  reveals the salt in a dispute. It keeps it until the opening in any case.

The values are read where they arrived: a dealer's shares from the inboxes of their recipients,
each under the dealer's signed round root. The dealer presents nothing and holds nothing.

### 2.2 Determined messages are recomputed from the inbox

For party `p` the resolver builds, by the one reading rule (`inbox_map`):
- `p`'s inbox: the direct messages `p` presents, and for relayed or complained links what the
  chain carries;
- the pair seeds `p` chose: from the deal messages `p` sent, as their recipients present them.

It then runs `p`'s program from the round after the deal with that inbox and compares, as today,
every later message with the copy its recipient presents and every post with the chain. The
program is the same function the party ran, which is what keeps an honest party's replay equal
to what it did.

If a recipient `j` presents no inbox, `j` is blamed (an honest party always presents), and the
messages of other parties that depend on a value only `j` held (a pair seed `p` chose for `j`) are
not judged. Nothing else is lost: `p`'s own inbox is signed by its senders, not by `p`.

### 2.3 Rules

Let a slot be `(round, from, to)` with `plan.expects(round, from, to)`.

1. A party that posts no dispute reveal is blamed.
2. A recipient that holds no readable message for a slot on a direct link, and did not complain
   about it in the session, is blamed. (With complaint rounds an honest recipient holds every
   message it did not complain about.)
3. A dealer whose dealt messages, as held, are malformed or invalid (§2.1) is blamed.
4. A party one of whose determined messages or posts differs from the recomputation is blamed.
5. A party whose packed commitment is not the hash of its revealed salt and recomputed shares is
   blamed.

There is no rule that compares a sender's copy with a recipient's copy, because no sender's copy
is presented. A sender that signs two leaves for one recipient gains nothing: the recipient
presents the one it read.

[INFERRED] *An honest party is never blamed.* Its reveal is posted; it holds what it did not
complain about; its dealings are valid; its determined messages are the program's output on the
inbox the resolver rebuilds; a corrupt recipient can present of an honest sender only what that
sender signed. *A failed check names someone:* if rules 1 to 5 blame nobody, every dealing is
valid and every other message is the program's output, so the transcript is an honest run for
the free choices it contains, and an honest run passes the checks. That last step is the same
unproved hypothesis as in the present dispute theorem (`failed_check_names_someone`).

## 3. What a party keeps, and until when

| Item | Needed for | Erased |
|---|---|---|
| Dealing randomness (polynomials, stream seeds) | building the deal | when the deal messages are built |
| Outbox of round `r` | answering complaints about round `r` | when the answer round of `r` is over |
| Pair seeds it chose | its square messages | after it has built them |
| Coin strings, opening salt | reveals, the opening | when revealed, or with the rest below |
| Inbox of every round, extracted rows, pair seeds received | its later messages; the dispute | when it sees the check round final and passed (rule E1) |
| Shares of `ŝ` (and of `r`), packed: its committed opening | release; the opening | kept; the opening once the key is fixed |

Without complaint rounds a sender would have to keep its outbox until the checks pass, because a
recipient could claim at the dispute that a message never came. Complaint rounds move that claim
to the two chain rounds after the message.

## 4. Identifiable abort and free aborts

[READ `protocol.rs` at 14dae8e] After every point-to-point round each party posts the senders
whose expected message it does not hold; each named sender posts the message on the chain; the
recipient and the resolver read the answer. An unanswered complaint blames the sender from the
chain alone. An answered one costs two posts and the session continues.

With that and §2.3 a session is discarded only by:
- a coin not revealed: blamed from the chain;
- an unanswered complaint: blamed from the chain;
- a failed check: rules 1 to 5 blame at least one party, all of them corrupt;
- too few usable rows: no blame, probability below `2^-160`.

So every discarded session but the last kind removes a corrupt party, and at most `f` can be
discarded. Today a withheld message makes a disputed pair with no blame, which is the source of
the `f^2` free aborts. Under this design the dispute never makes a pair; pairs come only from
answered complaints and never discard a session. The attempt bound of `run_with_elimination` can
fall from `(f+1)(f+2)+8` to `f+2`.

Worse in one respect: a corrupt recipient that withholds its whole reveal hides the pair seeds
that others chose for it, so wrong square messages of an accomplice in the same basis go
unjudged in that session. The withholder is blamed and excluded, so this costs the adversary one
party per session, the same price as any other abort.

### 4.1 Items taken over from the packed-audit fixes (`docs/reports/pqtr-mpc-pk.md` §9)

None of these is built by this design's lane. They belong to the same change of the dispute
rules and are listed here so that one lane does them together.

1. **The complaint bound.** The rule in the crate (complain, answer on the chain, an unanswered
   complaint blames the sender; at most `f` aborted sessions, none free) is kept as it is and is a
   precondition of §2.3: rule 2 there is sound only because an honest recipient has complained
   about whatever it does not hold. The reveal-based dispute then removes the last source of
   pairs without blame, so the bound `f` stays and its proof gets shorter (every abort names a
   corrupt party directly).
2. **Silence is absence, in the abortable phase too.** A missing coin reveal, a missing dispute
   reveal and an unanswered complaint prove a fault only if the round bound held. They should
   exclude the party from the session (needed for progress) and be recorded as absent, not as
   slashable. Rule 1 and rule 2 of §2.3 are omissions of this kind (no reveal; no message
   presented). Rules 3 to 5 are wrong posts under the party's own signature and stay slashable.
   In the code this is a second set beside `DisputeResult::blamed` (say `silent`), carried into
   `RunReport::absent` and excluded like `blamed`. An excluded honest party costs the adversary
   nothing, so the corrupt bound of the next session must not fall for a party that was only
   silent: `run_with_elimination` lowers `bounds[c]` by the number excluded, which is right for
   blamed parties and wrong for silent ones. With silent parties not counted, the number of
   sessions a network adversary can abort is no longer bounded by `f`; it is bounded by the
   number of validators it can delay, which is what the synchrony assumption is about.
3. **A silent member of the opening.** A member that takes part in the packed opening and then
   withholds its coin reveal forces the chain fallback and is only listed as absent. Two bounds
   are available: a member absent in an opening is left out of the opening of later sessions
   until it has taken part in a session's abortable phase without fault again; or the claim coin
   is taken from the reveals of any `m − t` members fixed before the king posts, which needs a
   coin that the last revealer cannot choose among (it can now choose between two coins by
   withholding, so this second route needs a different coin and is not recommended).
4. **Mutation N15** (the claim is rejected when more than `t` members are missing from the
   opening) has no test. The test: `t + 1` members late in a packed session; the claim must not
   be accepted from the remaining posts, and the fallback must give the same key.
5. **Pairs must outlive the process.** `RunReport::pairs` lives in memory and
   `run_with_elimination` passes it from attempt to attempt. A validator needs a durable record
   keyed by the committee (as `ReleaseGuard` has for releases): an interface
   `PairStore { load, add }` with the in-memory driver as one implementation.

## 5. Erasure and the adaptive model

### 5.1 What a dispute reveals

A failed check publishes every inbox, which is every point-to-point message of the discarded
session: the same information as seeds, inboxes and outboxes today, without the duplication.
Nothing of a discarded session is used again (fresh randomness per attempt, `rhos` public), so
the statement that discarded attempts are independent of the final key (`attempts_real_is_ideal`)
applies as it does now.

An answered complaint publishes one message of a session that continues. Either its sender or
its recipient is corrupt, since a message between honest parties arrives. So the adversary knew
it. A complaint therefore adds nothing to the adversary's view. It does make public one share of
a corrupt party, or one share a corrupt dealer gave an honest party.

### 5.2 Why the ordering stays

The simulator of `real_is_ideal` runs the session honestly and gives out the ideal key's `t̂` at
the opening. Could it instead sample each honest party's state when that party is corrupted, so
that no state ever has to be erased?

- Each dealer posts a signed Merkle root over its deal messages. A root binds every leaf. At the
  deal round the simulator must therefore fix the share of every honest recipient under every
  honest dealer, which fixes every secret of the run: it is committed to an honest run on a key
  of its own.
- A party's inbox determines its extracted rows and so its shares of `t̂`. The opened shares of
  `t̂` lie on polynomials of degree `f` through the ideal key, and those can agree with the run's
  own shares at `f` points at most.
- So a party corrupted after the key is visible, while it still holds openings of its inbox,
  shows shares that are not on the opened polynomial, unless it is among at most `f` parties the
  simulator planned for.

The binding is the point of the roots: they are what lets a recipient prove what a sender sent.
Evidence that can be shown to others and a state that can be explained two ways exclude each
other, unless the commitment is equivocable (a programmable random oracle with salted leaves, or
a trapdoor commitment). We do not propose either: the first brings back the oracle that the `z`
change removes, with adaptive reprogramming against a quantum adversary.

Two smaller points found on the way:
- [INFERRED] Leaves have no salt. After erasure the kept shares shown by the simulator are not
  the ones under the roots, and the present proof treats the roots as revealing nothing. With
  every row kept by a corrupted party and the corrupt dealers' shares known, the honest dealers'
  shares to that party can be solved for and a leaf recomputed. A per-message salt in the leaf,
  erased with the inbox, closes this (32 bytes per message). It is independent of this design.
- [INFERRED] Seeded dealing and pair seeds are pseudorandom expansions in a party's inbox. A
  simulator can hand them out only if it chose them, which again means an honest run.

### 5.3 The rule

- **E0 (new, local, early).** A party erases its dealing randomness when its deal messages are
  built, each outbox when that round's answer round is over, and a pair seed it chose when its
  square messages are built. After the deal's answer round a corruption yields no dealt
  polynomial and no seed.
- **E1 (as before, smaller).** Between "the check round is final and passed" and "anything of
  this party's opening is visible", the party erases its inbox, its extracted rows and the pair
  seeds it received. It keeps its stored shares.
- **Ordering (weaker than today, still global).** Let `T` be the time at which the public key
  becomes visible to the adversary, `C_T` the parties corrupted by then and `L` the honest
  parties that have not performed E1 by then. The hypothesis is `|C_T ∪ L| ≤ f`. Today it is
  `L = ∅`.
  [INFERRED] Argument: the simulator chooses the opened polynomials through the run's own shares
  at `C_T ∪ L` and through the ideal key at 0, which is possible for at most `f` points; a party
  of `L` corrupted later shows its true state, which is on those polynomials; a party of `L`
  that erases later posts its true share and keeps a share the translation covers, since the
  translation is fixed at corrupted parties only and they number at most `f`. `T` is the time at
  which `f + 1 - |C|` honest shares of one coefficient are visible, not the time of the first:
  fewer than that are uniform.
- **`Δ`.** Still an assumption, now with a quantity attached: the adversary may delay honest
  parties past the opening at the price of one unit of its budget each. A late party is not
  slashed and is not relied on (the sibling change separates "absent" from "slashed").
- **Optional, not in this design's build steps:** parties post a signed "erased" note and the
  opening starts when all members have posted one, or after `Δ`. This removes the wait when
  everyone is prompt and makes lateness visible on the chain. It does not remove the assumption:
  with fewer than all notes, counting notes cannot bound `|C_T ∪ L|` by `f`.

### 5.4 Obligations for the proof lane

For `adaptive_keygen` / `pre_open_static` and the later session (`attempt_keygen`, `leak_ext`):

1. **State.** The view of a corrupted party before the opening is: its inbox (per-dealer shares,
   pair seeds received, later rounds), its extracted rows, and from the deal round to its answer
   round its own dealt polynomials. After that the dealt polynomials are not in the state. Row 6
   of the paper's table lists "dealt polynomials and pair seeds not in the view" as a limit. The
   first half stops being a limit of the model and becomes a property of the code, except for a
   corruption inside the deal round, where `uniform_hom_image` with at most `f` known dealers
   still applies.
2. **No seed.** The session has no master seed. The sentence "the seed itself is modelled as
   ideal randomness" can go. What remains pseudorandom is the expansion of pair seeds and stream
   seeds, which `leak_ext` needs an error term for, as now.
3. **`pre_open_static` with a late set.** Restate with a set `L` disjoint from `C`,
   `|C ∪ L| ≤ d`: (view of `C`, full state of `L`, opening, key, kept shares of the others) is
   distributed as (view of `C` and state of `L` in an independent run, an opening through that
   run's shares on `C ∪ L`, a fresh key, translated shares). `sopn` takes `C ∪ L`. The game gives
   a party of `L` corrupted after the opening its state of the run; `tr` is fixed lazily at
   corrupted parties.
4. **`Erase_Order`.** `no_full_state_once_visible` becomes: at any time after `T`, a newly
   corrupted party outside `L` yields its kept shares only. `per_party_rule_insufficient` stays
   true as stated.
5. **Dispute theory.** Replace "run on the seed it reveals" in `honest_never_blamed` by "run on
   the inbox the resolver reconstructs, with valid dealings". `disputed_pair_not_delivered` loses
   its subject at the dispute: pairs arise from answered complaints only, and the statement to
   prove is that an answered complaint has a corrupt end. `failed_check_names_someone` keeps its
   hypothesis and its conclusion strengthens to "names a corrupt party".
6. **Attempt budget.** `κ ≤ f` follows from rule set §4 and is derivable in `Abort_Blame`, where
   it is a parameter today.

## 6. Cost

- Per session without faults: nothing changes on the wire. Randomness comes from the operating
  system per dealt value instead of one seed. A party stores its outbox for two rounds instead of
  the whole session.
- Per discarded session: every message is published once instead of twice, and 32 bytes of seed
  per party are replaced by 33 bytes of salt (packed only). For a packed session of 96 keys at
  `n = 100` the paper's figure of about 80 MB becomes about 40 MB. [INFERRED from the paper's
  figure; to be measured.]
- Resolver work: one validity check per dealer in place of one dealing per dealer, the rest
  as now.

## 7. Build steps

Each step keeps the adversarial tests passing.

1. Randomness of a party is drawn when used and held as explicit state (dealing values, pair
   seeds, coin strings, salt). `Party::new` takes no seed. Adversaries in tests rerun a corrupt
   party's program from its stored state.
2. `resolve_dispute` judges dealings by validity and recomputes the rest from inboxes. The seed
   leaves `DisputeReveal`, then the outbox does. New tests, one per rule of §2.3 and one that an
   honest party is never blamed under each.
3. E0: outboxes and dealing randomness are erased after the answer round; footprint tests assert
   it round by round.
4. The attempt bound falls to `f + 2`; a test runs `f` corrupt parties that each force one
   discard.

Steps 1 and 2 build on the complaint rounds (`Round::Complain`, `Round::Answer`,
`Plan::expects`), which landed while this was written.
