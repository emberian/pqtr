# pqtr-a-2: resolution lanes, recipient release, branch sealing, linear release

2026-12-21. Scope: `crates/pqtr-sched` only. `pqtr-core`, `Cargo.toml` and
`Cargo.lock` are unchanged. Tags:
- [READ]: source read;
- [RAN]: command run, with its result;
- [INFERRED]: my reasoning, not checked by running anything.

This builds the L13 generalizations report's §0 "build first" list, items
6, 3, 2 and 4 (route M), on construction A, plus two corrections the
coordinator raised during the work.

## Correction, 2026-12-22 (third): sealed ticket keys committed a hash of their seeds

Added by the lane that closes what the code-against-proofs lane left
(commits `48e58b3`, `12435bf`, `25f2e2d`).

**What was wrong.** A ticket key of a `Sealed` lane (`a63548f`) decapsulates
what the ticket's holder sends its member, while the lane is open. The
tag's leaf committed, like every ticketed leaf, the root of a tree over
H(`pqtr/v2/ticket-seed-leaf` ‖ j ‖ Seed_j). An ML-KEM seed is d ‖ z; the
encapsulation key is a function of d, and z is the value that
decapsulation hashes with a malformed ciphertext (FIPS 203, Algorithms 16
and 18). The statement that a published seed hash costs nothing
(`leaf_secrecy`: the hash is a random oracle, z is never used) is about a
key nobody decapsulates with before its seed is public. A sealed key has a
decapsulation oracle from the start, so a function of z stood in public
beside it and no statement covered the pair. Nothing was broken by a test:
this is a gap between the code and what is proved, the one `1b21b90`
closed for Aggregate leaves. The same shape was in `research/ef-mempool-a`,
whose `shares` and `private` bindings decapsulated with ticket keys of
released lanes, taking the seed out of a ticket release kept private.

**The fix.** No seed of a sealed lane is ever released, so its seed
leaves committed to nothing that anyone opens: `SealedOpening` convicts by
regenerating the key, not by a seed leaf.
- A sealed tag's table builds no seed tree. The seed-hash field of its
  leaf is `sealed_seeds()` = H(`pqtr/v2/sealed-no-seed`), one value for
  every member, tag and ticket space; the key-hash field binds the space
  as before. The leaf is then a function of the public keys alone [RAN:
  `a_sealed_leaf_commits_no_seed`, which rebuilds it from them, and
  `sealed_lane_is_never_released`, which opens it with a column made of
  the key hashes and the fixed value].
- `PublishedTicketKey::verify` (a sender's check, and with it
  `Access::ticket_threshold`) and `TicketColumn::verify` (a registry
  deriving rows) refuse a sealed tag's keys under a leaf with anything
  else in that field: `Error::SeedCommitted` [RAN, same unit test, with a
  table that commits a released tag's seed tree under a sealed tag].
  `DuplicateSlot` and `RowFraud` still judge a leaf by its path alone.
- `Master::sealed_seed` keeps its signature and errors. With no seed hash
  to compare, it recognizes a master that is not the schedule's by
  generating the key pair and comparing the public key with the
  committed one: one ML-KEM key generation more per call.
- Wire formats are unchanged; the seed field of a sealed ticket's
  published key holds the fixed value. Commitment roots of schedules with
  sealed tags change.
- `ef-mempool-a`: `Member::sealed` commits sealed lanes for `shares` and
  `private`; `Member::new` keeps released lanes for `slot` and answers no
  pad (its REPORT.md §8).

**What no kind allows.** A key that decapsulates others' ciphertexts and
whose seed is released later. The crate has none: `Master::release` and
`ticket_release` are for publication, `sealed_seed` and the Aggregate key
are for private use, and the two sets of tags are disjoint by kind. A
caller can still build a release and keep it (that is what `ef-mempool-a`
did); the doc of `ticket_release` now says why not. Recipient keys
(`decrypt_as`) and mixer keys come from fresh random seeds and no hash of
them is published anywhere.

[RAN, 24-thread build host at load 90, `cargo test --release -p pqtr-sched
--lib --test tickets --test anon --test rows --test extensions --test
protocol --test erasure`: 48, 17, 1, 3, 12, 11 and 3 passed, none failed
(48 and 17 were 47 and 17 before: one unit test added, two integration
tests extended). `research/ef-mempool-a`, `cargo test --release`: 12, 12,
11, 3 and 2 passed. `research/function-release-rs`: `cargo check --release
--all-targets` clean and `keys_are_erased_at_the_decision` passes, on its
working tree of 05:40.] The mutations for these rules are the `sealed-*`
entries of `research/mutate_tickets.py`; the run is recorded with the
commit of that list.

## Correction, 2026-12-22 (second): route M let members sum different batches, and a puncture left its values in freed memory

Added by the lane that set the code against its proofs (commits `1b21b90`,
`c9b146d`). The text below is unchanged; where it says that sum releases
are not signed, that a second batch over one tag is not covered, or that
the release rule for route M is the caller's, this section replaces it.

**One batch per tag was not enforced.** The Isabelle theorem for route M
(`route_m_ind_cca`) is about a game in which every honest member sums the
same batch. `Master::release_sum` took the orders from its caller, so the
library gave no such thing, and the one-shot rule does not either: it
limits each member to one sum. If t members sum a batch and t others sum it
without one order, both totals decode and their difference is that order's
mask [RAN: `two_batches_of_one_tag_would_open_an_order`, n = 4, t = 2, with
the private keys directly; machine-checked as `two_batches_open_one_mask`
in theory `Route_M_Code`]. This works whenever n − |C| ≥ 2(t − |C|).

**The fix.**
- An aggregate lane resolves to a batch. `Resolver::found_aggregate` founds
  it for one `LinearPolicy`; `Resolver::submit_batch` applies the block
  that lists the orders and fixes their batch digest, after the batch rule,
  before the deadline, at most once; the lane's `Decision` carries the
  digest once that block is committed locally.
- `Master::release_sum` takes that `Decision` and refuses any other batch
  with `WrongBatch` before it decapsulates. A refusal leaves the tag
  unspent.
- A release is signed with a one-time key (`ots`) whose holder the
  Aggregate leaf commits. Two differing signed releases of one member
  (`SumEquivocation`), or one signed release for a batch the lane did not
  fix (`Resolver::verify_wrong_batch`), convict the member. `combine`
  refuses a release that does not verify.
- An Aggregate leaf no longer holds a hash of its seed. That seed is never
  released, so the hash committed to nothing anyone opens, and the key
  decapsulates ciphertexts that others chose: decapsulation uses the half
  of the seed that the encapsulation key does not depend on (implicit
  rejection), so the argument that makes a published seed hash harmless
  for keys nobody decapsulates with does not apply to this one.

What a signature does not give: a correct sum. A builder that replaces a
padded share of an order moves that member's sum by the difference, which
it knows; the member signs what it summed, and decoding drops up to
(m − t)/2 such sums [RAN: `linear_altered_padded_shares_are_corrected`,
2 of 7 corrected, 3 of 7 fail to decode]. And t members that kept their
keys can still sum a second batch privately; evidence exists only for what
is published.

**Erasure.** `Master::puncture_prefix` moved the nodes out of its list
(`drain`), so the wipe on drop hit the moved copies and the list's buffer
was freed with the punctured ancestor (for a fresh master, the master
secret) and the punctured subtree still in it. Found by a read-only audit.
The new state is now built from copies and the old list is dropped with its
nodes in place. `tests/erasure.rs` runs under an allocator that searches
every freed block for the node values the master held before a puncture
[RAN: 3 passed; against the code as it was the test fails, which is
mutation `puncture-takes-nodes-out`]. Every forward-secrecy statement about
lanes and tickets assumed that an erased value is gone; for memory the
process had given back, it was not. Stack copies made by the compiler stay
outside any guarantee, as before.

**Runs** (a shared 24-thread machine, a per-lane copy of the tree):
- `cargo test --release -p pqtr-sched --lib --test extensions --test
  tickets --test protocol --test erasure`: 47, 12, 16, 11 and 3 passed, 0
  failed.
- `research/mutate_linear.py`: 36 mutations (the 15 of the first
  correction and 21 for the batch rule, the aggregate lane, the release key
  and the evidence checks). First run: 35 killed, 1 survived
  (`equivocation-first-unverified`: no test had the forged release first).
  After that test case was added, it and its twin were run again: killed.
- `research/mutate_erasure.py`: 3 of 3 killed.
- `cargo check --all-targets` of `research/function-release-rs` and
  `research/ef-mempool-a`: clean; neither uses linear release.

**The statement now.** Theory `Route_M_Code`, theorem
`route_m_seeded_ind_cca`: with each member's keys taken from its tree, the
dealer's mask and coefficients expanded from one seed per order, one batch
for all honest members and signed sums released, the released sums show the
honest vectors only through their sum over the honest orders in the batch.
The adversary holds fewer than t members from the start and every honest
member's punctured state. The bound is that of `route_m_ind_cca` plus the
tree's generator terms and the dealer's expansion term. Details and limits:
the lane report `report-isa-consA-sync.md` with the consensus-release
paper.

## Addition, 2026-12-22: the recipient's key and a mixer's key under chosen ciphertexts

Added by a later lane (construction A, code and proofs made to agree). The text below is unchanged. No Rust
file changed for this section.

**What was missing.** §2 lists "all authorities corrupt: the body is hidden by ML-KEM-768 IND-CCA security of
c_R" as intended and unproven, and the correction of 22 December notes under "Other paths" that a recipient's
key and a mixer's key decapsulate ciphertexts that others chose. The checked statement (`recipient_secrecy`,
theory `Modes`) gave the adversary no decryption and assumed IND-CPA.

**What the code gives an attacker** [READ `src/envelope.rs`, `src/mint.rs`].
- `Access::decrypt_as` takes any ciphertext. After the public check of the policy layer it decapsulates c_R with
  the recipient's key, derives the body key from (K, ss_R, h) and opens the body. The key is long-lived. What
  the caller does with the plaintext or the error is outside the library, so a proof has to hand the adversary
  the whole result of every call.
- `Mixer::peel` opens every item of one batch, whoever made it, puts out what opened (sorted, repeats dropped),
  and erases the key.

**Statements, machine-checked** (Isabelle, theories `Recipient_CCA`, `Mixer_CCA`, `Cascade_Layer`).
- `recipient_cca_secrecy`. The adversary sees the recipient's public key, gets the recipient's result on any
  (K and digest, associated data, c_R, body) of its choice before the challenge and after it, except on the
  challenge itself, and chooses K, the policy layer and two messages after it has seen c_R. Its advantage is at
  most twice the probability of a decapsulation failure plus, per challenge bit, one IND-CCA advantage against
  the KEM (decapsulation queries before and after the challenge) and one advantage against the body-key
  derivation as a pseudorandom function keyed by the KEM secret, plus one one-time IND-CCA advantage against
  the body. Every reduction is a definition; nothing is assumed about the adversary.
- `mixer_unlinkable`. Two honest items hold two payloads in one order or the other; the adversary sees both,
  chooses the batch and sees everything the mixer puts out. A batch with exactly one of the two honest items
  ends the game. The advantage is at most four decapsulation-failure probabilities plus two advantages in the
  recipient game.
- `cascade_layer_unlinkable`. The same with the layers' coins as `Cascade::hide` makes them: all coins of one
  hidden value are SHAKE256 of the buyer's 32 bytes, the commitment and the layer index. Assumption: for one
  commitment of the adversary's choice, the coins of all layers under fresh bytes are indistinguishable from
  independent ones. The adversary chooses the later mixers' keys and both commitments, and gets the earlier
  layers' coins of each item. Four advantages against that expansion are added to the mixer bound.

**So the mode stays as it is.** With a decryption oracle IND-CPA of the KEM is not enough, and ML-KEM is
IND-CCA; the fix is on the proof side.

**Limits.** One challenge ciphertext per recipient key. One honest mixer and two honest items; the cascade as a
whole (several mixers, n buyers) is not defined in the theories. Recipient anonymity and the direction
"recipient without a qualified set" are not in these statements. The theories model SHAKE256 with three
different labels as three independent functions (the KEM, the body-key derivation, the coin expansion).

## Correction, 2026-12-22: an altered copy in place of an order isolated it in route M

Added by a later lane. The report's text below, including the correction of
21 December, is unchanged apart from pointers to this section (that
correction's fix and open points, §4, cold question (b)).

**The claim that was false.** The correction of 21 December says of a copy
that changes only padded shares that it "reveals nothing: it counts as the
same vector" [INFERRED there], and the module comment of `linear.rs` called
such a copy noise that error correction absorbs. For the code as it stood
after that correction this did not hold. A copy of an honest order with one
member's padded share altered, put into the batch in place of the original,
gave up that order's vector to a party that holds t − 1 members' keys. With
t members' padded shares altered and n ≥ 2t it gave it up to an outsider.
The batch result stayed correct in the first case. A proof lane found it
while stating route M as a game in Isabelle (theory `Route_M`): the proof
goes through for a pad added in the field and fails for the pad as built.

**Why** [READ `src/linear.rs` at 7689fc5].
- The pad was XORed into the bytes of the share. A change δ to a padded
  share made the member unpad s ⊕ δ, which is not s plus a constant. With
  all 32 bits flipped it is 2^32 − 1 − s = 4 − s mod p.
- The padded shares are outside h_o, since a pad cannot key itself, and the
  batch rule compares KEM ciphertexts. The altered copy without the
  original passes both.
- The member's released sum then holds 4 − s where the other members' sums
  hold their shares. The sum polynomial through t untouched members' sums
  misses the flipped member's sum by 4 − 2s, which gives s: one share of
  the order per flipped member. Those shares, with the corrupted members'
  own, are t points of the order's mask polynomial, and y − r = x.
- A member also refused a batch, before puncturing, when a value it
  unpadded was at or above p. That refusal depended on its share, so it
  was a second function of s shown to the batch builder, and members could
  disagree about whether a batch got a release [READ; the consequence is
  INFERRED and was not run].

**The attack against that code** [RAN at 7689fc5 with only the proof
lane's test appended to `src/linear.rs`:
`cargo test --release -p pqtr-sched --lib xor_malleation -- --nocapture`,
1 passed, printing `recovered x1 = 123456789 from the released sums`].
n = 4, t = 2, one tick, two honest orders, member 3 corrupted, member 0's
padded share of the first order flipped. Every member released through
`release_sum`; `combine` returned x1 + x2, and the four sums with member
3's own share gave x1 exactly. The variants were run against the XOR pad
as mutation `pad-xor` with the tests' assertion turned round [RAN, control
below]: each honest member flipped in turn; two members flipped and nobody
corrupted; and both beside one to four orders of the builder's own.

**The fix** [READ `src/linear.rs`; RAN].
- *The pad is added in the field.* A wrap carries u = s + v mod p per
  tick, and the member takes s = u − v. The pad v is T uniform field
  elements by rejection from X(`linear-wrap` ‖ ss_j ‖ h_o ‖ j ‖ block), the
  same sampler as the mask and the coefficients (`uniform`, which now takes
  the XOF input as parts; the mask and coefficient streams are the bytes
  they were). A copy whose padded share went from u to u′ makes the member
  sum s + (u′ − u): its sum moves by a public amount, which an order of
  the builder's own could add as well. This is the pad that theorem
  `route_m_secure` is stated for.
- *Range is a public check.* `batch` refuses an order with a word at or
  above p, in y or in any padded share, with `InvalidEncoding`. `combine`
  made that check for y only, after the members had released; it now
  happens in `batch`, before any member decapsulates or punctures. A
  member's sum has no failing step left, so the `Inconsistent` refusal
  above is gone, and whether a member releases is a function of the
  batch's bytes. That is the game of the theorem: either every member that
  holds its key releases, or none.
- *No tag on the padded shares.* The brief for this fix asked whether
  binding the padded shares into what members check would be sound and
  cheap. It is not done, for three reasons [INFERRED]. (1) Nothing public
  can bind them: whoever alters a copy can recompute any public hash over
  it, and h_o cannot cover them. (2) A tag under ss_j is checked with a
  secret. The member whose tag fails must then release nothing for the
  batch (releasing a sum without that order would give up the share
  again), so members disagree about a batch and one order with a bad tag
  removes a member; the theorem's game has no such refusal and would need
  a third PRF query and a forgery term. (3) It adds 16 to 32 bytes per
  member to every order. With the pad added in the field an altered copy
  is no more than an order of the builder's own, which the model grants.
  What is bound, and now tested, is the batch digest: it covers the padded
  shares, so a release names the exact bytes its member summed.
- *Format.* Order length and layout are unchanged. The padded words mean
  something else and the pad stream has a block counter, so orders sealed
  by the earlier code unpad to noise.

**Tests** [RAN `cargo test --release -p pqtr-sched --lib --test extensions
--no-fail-fast linear`: 19 pass, 13 unit and 6 in `tests/extensions.rs`;
the 6 are the earlier ones, unchanged, among them the three copy attacks
and the refusal of a repeated ciphertext].
- `a_flipped_padded_share_isolates_no_order`,
  `flips_for_several_members_isolate_no_order`,
  `flips_beside_the_builders_own_orders_isolate_no_order`: the attack as
  its builder would run it against the XOR pad, through `release_sum`, in
  eleven configurations (n = 4, t = 2, two ticks). Each computes the
  vector the attack yields and asserts that it is not the sealed one.
- `an_altered_padded_share_moves_the_sum_by_a_public_amount`: the property
  itself. For five replacements of the padded words (every bit flipped,
  zero, p − 1, plus one, unchanged) and eight sets of members (each alone,
  two, three, all five), every member's sum over the batch with the
  altered copy equals its sum over the original batch plus new word − old
  word, with a second honest order and an inconsistent order of the
  builder's in the batch (n = 5, t = 3, three ticks).
- `a_wrap_is_the_share_plus_the_keyed_pad`: the format from outside the
  pad code. Wire word − the SHAKE256 word, for every member, lies on a
  polynomial of degree below t through y − x.
- `a_word_out_of_range_is_refused_before_any_release`: p and 2^32 − 1 in
  every word of y and of every padded share are refused by `batch`,
  `combine` and every member, and every member still releases for a batch
  without that order.
- `a_release_names_the_padded_shares_it_summed`: sums released for a batch
  do not combine with a batch that differs in one padded word.
- `rejection_skips_words_at_or_above_p`: the sampler skips, never reduces.

**Mutations** [RAN in a private copy of the crates with its own build
directory: `python3 crates/pqtr-sched/research/mutate_linear.py`, the list
is in that file; each is one edit to `src/linear.rs`, run with the `linear`
filter on both test targets and restored]. 15 of 15 killed.

| Mutation | Removes | Result | Failing tests |
|---|---|---|---|
| `pad-xor` | the pad is added in the field (here: XORed into the share's bytes, as first built) | killed | `a_flipped_padded_share_isolates_no_order`, `a_wrap_is_the_share_plus_the_keyed_pad`, `an_altered_padded_share_moves_the_sum_by_a_public_amount`, `flips_beside_the_builders_own_orders_isolate_no_order`, `flips_for_several_members_isolate_no_order` |
| `unpad-adds` | a member subtracts the pad it was sealed with | killed | `a_release_names_the_padded_shares_it_summed`, `a_word_out_of_range_is_refused_before_any_release`, `a_wrap_is_the_share_plus_the_keyed_pad`, `linear_batch_refuses_a_repeated_ciphertext`, `linear_copy_under_another_masked_vector`, `linear_release`, `linear_release_needs_one_shot_and_erasure` |
| `pad-reduced-not-rejected` | pad, mask and coefficient words at or above p are skipped, not reduced | killed | `rejection_skips_words_at_or_above_p` |
| `pad-ignores-secret` | the pad is keyed by the member's KEM secret | killed | `a_wrap_is_the_share_plus_the_keyed_pad` |
| `pad-ignores-order-digest` | the pad is keyed by the order digest | killed | `a_wrap_is_the_share_plus_the_keyed_pad`, `pad_is_keyed_to_y_and_every_ciphertext` |
| `pad-ignores-member` | the pad is keyed by the member's position | killed | `a_wrap_is_the_share_plus_the_keyed_pad` |
| `padded-word-unchecked` | a padded share word at or above p is refused by the batch rule | killed | `a_word_out_of_range_is_refused_before_any_release` |
| `y-word-unchecked` | a masked word at or above p is refused by the batch rule | killed | `a_word_out_of_range_is_refused_before_any_release` |
| `batch-digest-omits-padded-shares` | a release names the padded shares its member summed | killed | `a_release_names_the_padded_shares_it_summed` |
| `digest-omits-last-tick` | the order digest covers every tick of the masked vector | killed | `pad_is_keyed_to_y_and_every_ciphertext` |
| `digest-omits-ciphertexts` | the order digest covers the KEM ciphertexts | killed | `pad_is_keyed_to_y_and_every_ciphertext` |
| `digest-skips-first-ciphertext` | the order digest covers every member's KEM ciphertext | killed | `pad_is_keyed_to_y_and_every_ciphertext` |
| `no-batch-rule` | a batch with one KEM ciphertext twice for a member is refused | killed | `linear_batch_refuses_a_repeated_ciphertext`, `linear_copies_among_honest_orders`, `linear_copy_under_another_masked_vector`, `linear_copy_with_one_spoiled_wrap`, `linear_release` |
| `batch-rule-first-member-only` | the batch rule holds for every member's ciphertexts | killed | `linear_batch_refuses_a_repeated_ciphertext` |
| `no-puncture` | a member's release is its only one for the tag | killed | `linear_release`, `linear_release_needs_one_shot_and_erasure` |

*Control for the attack tests* [RAN]. With `pad-xor` applied and the
assertion of the three attack tests changed from "is not x" to "is x", all
three pass: every one of the eleven configurations recovers the sealed
vector from the released sums under the XOR pad. So the unmutated tests
are not passing because the attack was written wrongly.

**Other paths of construction A** [READ `src/envelope.rs`, `src/mint.rs`,
`src/tickets.rs`, `src/opening.rs`; `decapsulate` occurs in `envelope.rs`,
`linear.rs` and `mint.rs`].
- *Envelope wraps (`mask`), public release.* The pad is XORed into a share
  over GF(2^16), where XOR is the field's addition, so a changed padded
  share is s + δ. More to the point, nobody computes on a share before the
  seeds are public: members release seeds, GGM nodes or a decapsulation
  key, never a function of a ciphertext. After release the opener
  reconstructs K, recomputes every wrap from K and compares bytes, so a
  ciphertext with any changed wrap gives `Inconsistent` to every opener
  [RAN `wire_tamper`, `corrupted_share_is_rejected_by_every_opener`,
  `corrupted_unreleased_wrap_is_caught`, `foreign_coins_are_caught`,
  `wraps_of_another_ciphertext_never_open`]. Not exposed.
- *Recipient release.* The recipient is the one party there that computes
  with a private key on a ciphertext others chose. It does so only after
  the public check of the policy layer has passed, and its recipient
  ciphertext is in the digest that keys every pad. A changed wrap, in its
  KEM ciphertext or its padded share, gets the same `Inconsistent` from
  the recipient as from the public check, which needs no recipient key
  [RAN new test `recipient_answers_an_altered_wrap_as_the_public_check_does`:
  4 wraps, 4 byte positions, 3 release sets]. A ciphertext built around a
  copied recipient ciphertext needs the body key, which is derived from the
  recipient's secret, so the recipient answers an authentication failure
  whatever its secret is [INFERRED]. Not exposed. The recipient's key does
  answer chosen ciphertexts with "opened or not", so it needs IND-CCA
  security; the report's sentence that only route M does is about the
  members' keys [INFERRED].
- *Branch sealing.* `seal_branches` and `open_branch` are `encrypt`,
  `encrypt_to`, `decrypt` and `decrypt_as` on a framed payload [READ]. As
  above.
- *Tickets, rows, key openings.* A member reads the block's ticket list and
  releases GGM nodes; a key opening is a decapsulation key. Opening goes
  through the envelope [READ]. As above.
- *Mint.* A cascade mixer decapsulates items that others posted and
  publishes what opens. Each layer is an authenticated body under a key
  from the KEM secret and the KEM ciphertext, so a changed item is dropped
  and there is no arithmetic on a decrypted value [READ]. The stub
  `PadMint` XORs a pad into a commitment, but opens only a hidden value it
  issued, by exact lookup, so a changed value opens nothing [READ]. Not
  this shape. Like the recipient's, a mixer's key needs IND-CCA [INFERRED].

**What this does not settle.**
- `route_m_secure` is written and not built. Its game has static
  corruption and one batch per tag, and gives the adversary the raw sums;
  it does not model `decode`.
- Timings were not re-measured: every machine at hand was under other
  builds. A wrap's pad is now T words by rejection in place of 4·T stream
  bytes and one field addition per tick, which should not show beside one
  ML-KEM operation per wrap [INFERRED]. `docs/BENCH.md` still shows the
  numbers from before both corrections.
- A batch builder can still move any member's sum by an amount it knows,
  with an altered copy or an order of its own, and spoil the batch or blame
  an honest member through error correction. That was so before and needs
  verifiable sharing.
- The out-of-range refusal that this removes was never tested and has no
  regression of its own beyond "no member's release fails on a batch that
  `batch` accepts", which every test above exercises.

## Correction, 2026-12-21: a copied order isolated an honest one in route M

Added after the report by a later lane on the same day. The report's text
below is unchanged apart from three pointers to this section (summary, §4,
cold question (b)).

**The claim that was false.** The summary and §4 say a batch reveals only
Σx, with adversarial filler as the one stated exception. For the code this
report describes that did not hold: an outsider who could place orders in
the batch recovered an honest order exactly, with other honest orders
present and nobody censored. A research lane found it by reading
`linear.rs`; the runs are below.

**Why** [READ `src/linear.rs` at 800a455].
- Every pad was X(`linear-wrap` ‖ ss_j ‖ h ‖ j) with h = D(header ‖
  D(context)). h was the same for every order of a policy and context. It
  covered neither y nor any KEM ciphertext.
- `batch` refused only an order that repeated byte for byte.
- So an order made of an honest order's n wraps under another y was
  admitted, and every member unpadded the honest mask share from it a
  second time.

**The attack against that code** [RAN at 800a455 with only
`tests/extensions.rs` changed; each of the three recovered x exactly].
- One copy under y′ = 0, in a batch of two. The result is 2x − y, which
  gives x for any x in the field.
- 27 copies with distinct y′ among three other honest orders of lots up to
  9. The result holds 28·x plus the others' sum, and division separates
  them.
- One copy that differs from the honest order in one bit of one member's
  padded share (n = 5, t = 3). That member's sum is corrected away and the
  result is 2x.

**The fix** [READ `src/linear.rs`; RAN].
- *Keyed pads.* h is replaced by an order digest h_o = D(`linear-order` ‖
  header ‖ D(context) ‖ y ‖ c_1 ‖ … ‖ c_n). `seal` encapsulates to every
  member first and pads afterwards.
- *Batch rule.* `batch` returns `RepeatedCiphertext` when two orders carry
  the same KEM ciphertext for the same member. `release_sum` and `combine`
  both go through it. A member refuses before it decapsulates anything and
  before it punctures, so it can still release for a batch without the
  copy [RAN `linear_copy_under_another_masked_vector`]. The rule covers a
  repeated order, so the separate whole-order check is gone and that case
  now reports `RepeatedCiphertext` too.
- *Why both.* Keying cannot cover the padded shares, since a pad cannot key
  itself. With keying and no batch rule the third attack still recovers x
  [RAN, mutation C3]. With the batch rule, every order beside an honest one
  must carry different KEM ciphertexts for every member, and a member uses
  its slot key for one batch only. Whether that is enough rests on IND-CCA
  security of ML-KEM [INFERRED, no proof]. *(It was not enough: see the
  correction of 22 December.)* Keying then adds that a wrap
  means nothing outside its own order.
- *Format.* Order length and layout are unchanged. Pads and the batch
  digest changed, so orders sealed by the earlier code do not open. The
  batch digest is now D(`linear-batch` ‖ D(h_o ‖ padded shares) each), so
  each order byte is still hashed once per call [READ]. The new work per
  call is one set lookup per member and order. Timings are not
  re-measured: one run of the linear group after the fix, with other
  builds running on the same machine, gave intervals too wide to compare
  (11 to 24 ms for a member's sum at n = 16, against 7.4 ms before)
  [RAN], and a before/after comparison was interrupted. `docs/BENCH.md`
  still shows the earlier numbers.

**Tests** [RAN `cargo test --release -p pqtr-sched linear`: 11 pass, 5 unit
and 6 in `tests/extensions.rs`].
- The three attacks above are kept as tests. Each computes what the
  attacker would recover and asserts both that it is not x and that the
  members answered `RepeatedCiphertext`.
- `linear_batch_refuses_a_repeated_ciphertext`: one shared KEM ciphertext
  is refused for each member in turn, adjacent or not, by `batch`,
  `combine` and every member. A second sealing of the same vector is
  admitted.
- `pad_is_keyed_to_y_and_every_ciphertext` (unit): one changed bit in any
  tick of y, or in any other member's KEM ciphertext, changes what every
  member unpads. A changed padded share does not, which is the gap the
  batch rule closes.
- The envelope got one new test, `wraps_of_another_ciphertext_never_open`
  [RAN]; see the last item below.

**Mutations** [RAN; each applied in place to `src/linear.rs`, run with the
`linear` filter, restored, and the source compared byte for byte]. The
module comment was reworded after these runs; no line of code changed, and
the 11 tests were run again on the final source.

| Mutation | Killed by |
|---|---|
| C1: h_o does not cover y | `pad_is_keyed_to_y_and_every_ciphertext` |
| C2: h_o covers no KEM ciphertext | `pad_is_keyed_to_y_and_every_ciphertext` |
| C2b: h_o skips the first member's KEM ciphertext | `pad_is_keyed_to_y_and_every_ciphertext` |
| C3: no batch rule | `linear_copy_with_one_spoiled_wrap` (recovers x), `linear_batch_refuses_a_repeated_ciphertext`, `linear_release`, and the other two attack tests (wrong error: the members answer and the sums do not decode) |
| C4: the earlier rule, only a byte-identical order is refused | `linear_copy_with_one_spoiled_wrap` (recovers x), `linear_batch_refuses_a_repeated_ciphertext`, and the other two attack tests (wrong error) |
| C5: the rule compares only the first member's ciphertexts | `linear_batch_refuses_a_repeated_ciphertext` |
| C6: C1, C2 and C4 together, the behaviour before the fix | all three attack tests (each recovers x), `linear_batch_refuses_a_repeated_ciphertext`, `pad_is_keyed_to_y_and_every_ciphertext` |

With the batch rule in place the attack tests stop at the refusal, so C1,
C2 and C2b are killed only by the unit test. The other tests in the crate
do not touch the changed lines and were not re-run; all test targets
compile.

**What this does not settle.**
- There is still no proof for route M. `view_depends_only_on_the_sum`
  enumerates two honestly dealt orders. It never modelled an adversary's
  order in the batch and still does not, so it could not have caught this.
- Route M is the one place in the crate where members decapsulate
  ciphertexts chosen by others and publish a function of the result. It
  needs IND-CCA security of ML-KEM; the rest of construction A needs
  IND-CPA [INFERRED].
- The batch builder must drop one of two orders that share a ciphertext,
  and the crate gives no rule for which. With "first seen wins", a party
  that gets a copy in ahead of the honest order displaces it. The copy
  reveals nothing: it counts as the same vector if only padded shares
  changed, and otherwise it is an inconsistent sharing that spoils the
  batch like any other [INFERRED]. *(False for the code of this
  correction: a copy with a changed padded share, in place of the
  original, gave up the order. See the correction of 22 December.)* Orders carry no sender identity.
- Other paths of construction A [READ `src/envelope.rs`; `decapsulate`
  occurs only there and in `linear.rs`]. The envelope's pads are also keyed
  to a header digest that is shared by every ciphertext of a policy and
  context (plus c_R in recipient mode), not to the wraps or the body.
  Recipient release and branch sealing use the same code. That is not this
  bug, for two reasons. Members there release seeds and never compute on a
  ciphertext, so there is no sum to count a share twice in [READ]. And an
  opener recomputes every wrap from the reconstructed K and checks the body
  under a key derived from K, so wraps moved between ciphertexts fail: all
  of one ciphertext's wraps under another body give `KeyCommitment`, a
  mixed set gives `Inconsistent`, and a whole set under another context
  gives `Inconsistent` [RAN `wraps_of_another_ciphertext_never_open`]. A
  ciphertext replayed whole opens to the same plaintext, as before; that is
  for the application to refuse.

## Summary

- **Tags.** A tag names an event: (evidence kind, chain, epoch, lane,
  outcome). The kind byte sits in every committed leaf and every release.
  `Resolver` founds one resolution per (kind, lane). It admits at most one
  outcome, only from a verifier of the lane's kind, and admits failure at
  the deadline.
- **Puncturable master.** `Master` is now a GGM tree over the 232-bit tag
  path. `Master::resolve` releases the admitted outcome and erases its whole
  lane.
- **Recipient release.** `encrypt_to` and `decrypt_as` add one ML-KEM
  ciphertext (1,088 B). `check` keeps the policy layer publicly verifiable.
- **Branch sealing.** `seal_branches` seals equal-length payloads to the
  outcomes of one lane.
- **Linear release (`LinearPolicy`, route M).** Members release sums of
  private mask shares. A batch reveals only Σx, and up to (m − t)/2 wrong
  sums are corrected. *(False as first built: see the correction above.)*
- **Tests and mutations.** 39 tests pass. All 13 mutations of the new
  mechanisms are killed, one of them only after I added a test (N13). The
  nine earlier mutations (first report) were not re-run on this code.
- **Release timing.** The coordinator's correction is documented in the
  crate's trust model, in the lane state machine, and on `resolve` and
  `Equivocation`. A release must leave only after the local decision.
- **Ticketed lanes.** The tree stores 33-byte prefixes, so a ticket subtree
  can hang below any tag. A test shows the cover and puncture shape
  ticketed lanes need.

## 0. Design decisions

**Where the lane lives.** The L13 report says the lane, not the round, is
the name (§2.6). It does not say whether the shared `pqtr_core::Slot` type
changes. pqtr-mpc's in-flight rewrite uses `Slot::round` and `Slot::LEN`
[READ crates/pqtr-mpc/src/bft.rs:264-411]. So I left core alone. pqtr-sched
adds `Tag { kind, slot }`, whose lane is `slot.round`. For own-chain
consensus lanes the round is the lane.

*Proposal:* when the pqtr-mpc lane is between commits, rename `round` to
`lane` in core and move `Kind` there. Construction B then shares the naming.

**Generic pools.** L13 §2.6 says to commit a pool of generic lanes and bind
each to a resolution at founding. The kind is fixed in the leaf. The
resolution's parameters live in the founding record, which is
`Resolver::found` with its digest. A release therefore names
(kind, chain, epoch, lane, outcome), and the chain's founding record says
what that lane means.

The tree's ticket room and the release-timing rule are covered in §5.

## 1. Resolution lanes

- **What exists.** [READ `src/tag.rs`, `src/lanes.rs`]
  - Six kinds: own chain, clock, light client, signed packets, notarized,
    aggregate.
  - `Resolution` with its kind, outcome count, deadline and verifier
    parameters.
  - A pluggable `Evidence` verifier trait, and the built-in `Clock`.
  - `Resolver` with `found`, `submit`, `tick` and `admitted`.
- **Conflicts.** Two tags conflict only when kind, chain, epoch and lane are
  equal and the outcomes differ. `Equivocation` uses exactly that.
- **Aggregate tags.** These are never released (`Error::NotReleasable`),
  and `found` refuses them.
- **Tested** [RAN `resolution_lanes`]. Wrong-kind verifiers, forged
  evidence, evidence claiming failure, double admission and late submission
  are all refused. Clock and failure are admitted at their deadlines. A
  release carries exactly the admitted tag. Lanes of two kinds with the same
  index never count for each other and are not equivocation.
- **Not built.**
  - Real verifiers for foreign finality, signer thresholds and TLS notaries.
    The test uses a Keccak-MAC stand-in for signed packets.
  - Hash-chain clock lanes.
  - Opaque outcome indices.

## 2. Release to a recipient

**Construction** [READ `src/envelope.rs`].
- The header gains a mode byte. For mode 1 it also carries c_R, an ML-KEM
  encapsulation to the recipient made with *fresh* coins. c_R is part of the
  header digest h.
- Body key = X(`recipient-body` ‖ K ‖ ss_R ‖ h). This is L13 §2.3's
  combiner.
- c_R's coins cannot come from K [INFERRED]. Once the releases make K
  public, coins derived from K would give everyone ss_R.

**What stays public** [RAN `release_to_recipient`].
- `check` verifies the releases and the canonical re-encryption of every
  wrap.
- `decrypt` without the recipient's key returns `RecipientOnly`, even with
  every release in hand.

**What is lost**, as L13 says [RAN].
- A sender who seals to another key passes `check`. The recipient learns
  this only by trying.
- The ciphertext contains neither the recipient's key nor its Keccak hash.
- Tampering with c_R is caught by `check` (`Inconsistent`), because c_R is
  inside h.

**Security notion, intended** [INFERRED, unproven].
- *All authorities corrupt:* the body is hidden by ML-KEM-768 IND-CCA
  security of c_R, with X as a random oracle.
- *Recipient corrupt and Γ unsatisfied:* the body is hidden as in the
  public case.
- *Recipient anonymity:* relies on ML-KEM ciphertext anonymity. L13 cites
  2022/1696; I did not read it.

The unit test `recipient_body_needs_both_secrets` checks the combiner
directly. The body does not open with K and the public body key, nor with
K and a wrong secret, nor with the right secret and a wrong K [RAN].

**Size.** At n = 100: 113,288 B. Time: 1.65 ms to encrypt, 3.79 ms to
decrypt [RAN].

## 3. Branch sealing with a puncturable master

**The master.** [READ `src/master.rs`]
- The state is a set of disjoint GGM subtree roots.
- A node's children are the two halves of X(`ggm` ‖ node). Seed =
  X(`seed` ‖ leaf node ‖ member ‖ tag).
- Puncturing a prefix replaces the covering root with its co-path siblings
  and drops the rest; the drop zeroizes them.
- `resolve` releases the admitted tag, then punctures all 2^32 outcome
  positions of its lane.
- The evidence format is unchanged and Keccak-only, which settles L13 open
  problem 8.
- Commit derives shared prefixes once.

**Branches.** `seal_branches` requires every branch to name the same lanes
with pairwise different outcomes. It frames each payload as
flag ‖ length ‖ payload and zero-pads to the longest. A missing branch is a
dummy of the same length. A recipient can be named for all branches.

**Tests** [RAN].
- `puncturing_is_exact`. Punctured tags are refused, and no stored node
  agrees with any punctured path. Every other seed is unchanged. Export and
  import round-trip.
- `commit_matches_single_derivation`. Seeds from cached commit equal fresh
  derivation, including when several subtree roots cover the tags.
- `branch_sealing_and_forward_secrecy`. Three outcomes at 3 of 4, and all
  three ciphertexts have equal length. After resolution to outcome 0, every
  operator's exported state is "stolen". None can release outcome 1 or 2
  (`Punctured`). Every one can still release the unresolved next lane.
  Copies kept from *before* resolution open the unrealized branch with 3
  operators but not with 2.

**Cost** [RAN].
- Commit at 10,000 slots rose from 174 ms to 244 ms.
- `resolve` takes 0.315 ms.
- After 1,000 resolved lanes the state is 192 nodes, about 12.9 kB in the
  current format. The size depends on which lanes were punctured; both
  orders I tried gave the same result.

**Security** [INFERRED, unproven]. GGM puncturable-PRF security from SHAKE256
used as a length-doubling PRG, with a hybrid over 232 levels. Erasure means
dropping in-process buffers only. Persisted copies (exports on disk,
backups, swap) and compiler temporaries are the operator's problem; the
README says to overwrite the stored state after every puncture.

## 4. Linear function release (route M)

**Construction** [READ `src/linear.rs`].
- Field: p = 2^32 − 5. Reduction is a two-step fold with a masked subtract,
  with no division. [RAN `reduction_matches_division`]
- Order: y = x + r. Each member gets a Shamir share of r at threshold t,
  wrapped as an ML-KEM ciphertext plus a 4·T-byte one-time pad. *(The pad
  was XORed in; it is now added in the field. See the correction of 22
  December.)*
- `Master::release_sum` decapsulates this member's wraps in the batch and
  sums the shares. It binds the sum to the batch digest, punctures the
  Aggregate tag, and returns only the 4·T-byte sum.
- `combine` interpolates from t sums and requires every other sum to agree.
  On disagreement it runs Berlekamp–Welch on a public random combination of
  ticks, drops the located sums, and rechecks every tick. Duplicate orders
  are refused. *(True and not enough: see the correction at the top. The
  rule is now per member and KEM ciphertext.)*

**Tests that fail when the masking is removed** [RAN; mutations in §6].
- `view_depends_only_on_the_sum` enumerates exactly, in a five-element
  field. Two orders, n = 3, t = 2, every mask and coefficient. The public
  view (both masked vectors and all three sums), plus everything one
  corrupted member decrypts, has the same distribution for every pair of
  orders with the same sum, and a different one when the sum differs. It
  runs through the same `mask`, `share` and `accumulate` code as the real
  field.
- `linear_release` checks:
  - the published vectors are masked in every tick;
  - Σx comes back from all sums, and from any t of them;
  - two wrong sums out of 7 at t = 3 are corrected, three are not;
  - releases are one-shot;
  - releases bind the batch.
- `members_receive_distinct_shares` decapsulates every member's share and
  checks they differ from the mask and from each other.
- `linear_release_needs_one_shot_and_erasure`. A punctured operator cannot
  release again. Copies kept unpunctured by t operators release a sum over
  a one-order "batch" and recover that order exactly.

**Measured** [RAN], with 256 ticks and a batch of 100:

| n | Order | Member sum | Combine |
|---:|---:|---:|---:|
| 16 | 34,935 B | 7.4 ms | 5.7 ms |
| 100 | 212,343 B | 35.3 ms | 36.6 ms |

My first `combine` recomputed Lagrange weights per tick and took 230 ms at
n = 100; I fixed that. Each member's release is 1,024 B.

**Unproven or not provided** [INFERRED].
- **Verifiable sharing.** A trader can deal an inconsistent sharing and
  spoil the batch. Error correction will then misattribute the fault to
  honest members.
- **Input validity.** Nothing proves a tick is in range or funded.
- **Authentication of sums.** This is left to the vote signature.
  Two signed sums for different batches would be the one-shot evidence;
  none is built.
- **Adversarial filler.** A batch padded with the adversary's own orders
  reveals the one honest order through Σx. No cryptography removes that.
- **Privacy threshold.** It is t − 1. Correcting e errors needs
  t ≤ m − 2e, which is f + 1 at n = 3f + 1, as L13 says.
- **No proof** of simulation security beyond the exact small-field
  enumeration above.

## 5. Release timing and ticketed lanes (coordinator's notes)

**Timing** [READ the L12 full-quorum report, §1.3 and §7]. In Tendermint an
honest validator may precommit different values in different rounds of one
height. Seeds attached to precommits therefore let f Byzantine validators
collect 2f honest releases for a losing outcome. I documented the rule:
*release only after the local commit of the admitting block* (vote extension
of h+1, or later). It appears in:
- the README trust boundary;
- the `lanes` module and `Resolver::admitted` ("admitted means decided");
- `Master::resolve`;
- `Equivocation`, which is sound evidence only under this rule.

Nothing in the library can enforce timing; the caller enforces it.

**Ticketed lanes** [READ the L17 remedies report §2.3]. Node prefixes now
hold the 232-bit tag path plus a 32-bit ticket field. A ticket subtree hangs
below a tag's node. Its nodes are children X(`ggm` ‖ node), separated by
domain from that tag's own seed X(`seed` ‖ node ‖ ...).

`Master::node` derives any depth, and puncturing works at any prefix
length. The unit test `ticket_cover_and_puncture` shows the following
[RAN]:
- the minimal cover of an included set derives exactly the included
  tickets' leaves;
- puncturing the excluded tickets leaves no node above them, and also
  removes the tag's own seed;
- nodes inside the ticket subtree never stand in for the tag. That last
  point became a test only after mutation N13 survived.

Ticket commitments, `TicketRelease`, reservation and its evidence are not
built.

## 6. Mutations

Each was applied in place, tested with `--lib --test protocol --test
extensions`, and restored. I compared the sources byte for byte against a
backup afterwards.

| Mutation | Killed by |
|---|---|
| N1: puncture is a no-op | 3 master tests, branch test, both linear tests |
| N2: `resolve` punctures only the released outcome | `branch_sealing_and_forward_secrecy`, `puncturing_is_exact` |
| N3: resolver admits twice | `resolution_lanes` |
| N4: resolver ignores the evidence kind | `resolution_lanes` |
| N5: recipient body key ignores ss_R | `recipient_body_needs_both_secrets`, `release_to_recipient` |
| N6: mask removed (y = x) | `view_depends_only_on_the_sum`, both linear tests |
| N7: a member releases its last share instead of the sum | `view_depends_only_on_the_sum`, `linear_release` |
| N8: `release_sum` does not puncture | both linear tests |
| N9: sealed coefficients are zero | `members_receive_distinct_shares` |
| N10: no error correction | `decoding_corrects_up_to_half_the_redundancy`, `linear_release` |
| N11: branches not padded | `branch_sealing_and_forward_secrecy` |
| N12: branch outcomes need not differ | `branch_sealing_and_forward_secrecy` |
| N13: tag lookup accepts nodes below the tag | `ticket_cover_and_puncture`, after I added `covers`/`commit` assertions; it survived the first run |

N1 and N2 were re-run after the prefix widening. N6–N10 ran before the
`combine` speed-up, which changed only the interpolation helper, not the
mutated lines.

## The cold question

*After the event, what does a party who corrupts an operator learn about
(a) unrealized branches and (b) individual vectors in a linear release?*

**(a) Unrealized branches.**
- **An operator that resolved before the corruption.** `resolve` released
  the realized outcome and punctured the whole lane. The stolen state then
  contains no GGM node above any outcome of that lane: no stored prefix
  agrees with their paths, and derivation returns `Punctured` [RAN
  `puncturing_is_exact`, `branch_sealing_and_forward_secrecy`]. The
  corruption yields:
  - the realized seed, which was already public;
  - every seed the master still covers: unresolved lanes, other kinds, and
    later epochs. That is the future, not the resolved past.

  The unrealized branch ciphertexts stay public. Their secrecy then rests on
  GGM pseudorandomness from SHAKE256, ML-KEM-768, and the threshold
  [INFERRED].
- **Operators that skipped the erasure.** These are Byzantine operators, or
  honest ones corrupted before they resolved. Each contributes its share,
  and t of them open an unrealized branch; t − 1 do not [RAN].
- **Not covered.** Persisted or backed-up copies of the pre-puncture state,
  swap, and compiler temporaries [INFERRED].

**(b) Individual vectors in a linear release.**
- **An operator that ran `release_sum`.** The Aggregate tag is punctured, so
  the stolen state cannot regenerate that slot key. It cannot decapsulate
  any wrap addressed to it, whether the order was in the batch or excluded
  [RAN `linear_release_needs_one_shot_and_erasure`]. It learns its own
  released sum, which is public anyway.
- **What everyone sees.** The masked vectors and all n sums. In the exact
  small-field model this view, together with one corrupted member's
  decrypted shares, depends on the orders only through Σx [RAN
  `view_depends_only_on_the_sum`]. *(That model has two honestly dealt
  orders and no adversary's order in the batch. Against one, the code as
  first built gave up individual orders, twice: see the two corrections at
  the top.)*
- **Operators that kept their slot key.** t of them can release a second
  sum over any sub-batch, including a one-order batch. That reveals the
  order [RAN], and more generally decapsulates every share of every order,
  included or not. With fewer than t, individual masks stay uniform
  [RAN: exact test; INFERRED for the real field].
- **Inherent.** Σx itself, including the one-honest-order-in-a-stuffed-batch
  case. Unverified sharing can spoil a batch.

## What I did not do

- No proofs: GGM, the combiner, the route-M simulation, or the
  agreement/timing argument.
- No real evidence verifiers, hash-chain clocks or opaque outcome indices.
- No ticket commitments or releases.
- No verifiable sharing, input-validity proof or signed sums for route M.
- I did not change `pqtr_core::Slot`; see the proposal in §0.
- Benchmarks:
  - The per-message timings in `docs/BENCH.md` are from the earlier, quieter
    run on the 2-byte-shorter format.
  - The re-run on this format was noisy, so I did not use it.
  - The resolve timing and the node count predate the prefix widening, and
    the 67-byte state size is computed, not measured.
  - n = 2000 was not benchmarked again. The bench's setup still builds the
    n = 2000 fixture once per run.
- Timing enforcement is the caller's; the library cannot see consensus
  rounds.
