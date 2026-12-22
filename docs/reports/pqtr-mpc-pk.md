# pqtr-mpc PK: packed key generation, built and measured

**2026-12-22: §9 says what changed after the cold audit of this mode (release, aborts, late validators, erasure, tests). Statements below that it supersedes are marked.**

2026-12-21/22. Lane `pqtr-pk`, branch `dev`. This report covers the build of the packing design ember chose ("PK": pack across keys, move to per-key storage once, verify end to end) as the packed mode of `crates/pqtr-mpc`.

Tags: [RAN] a command whose output I read; [READ] a file I read; [INFERRED] my reasoning or arithmetic, not run.

## 0. Summary

**Built and committed** (commits in §8):
1. PK as a second key-generation protocol on the existing engine (`src/packed.rs`): same parties, chain, coins, signed round roots, dispute replay and elimination loop. `Params::packed(n)` gives the chosen widths: 12 keys per sharing and stored blocks of 8 coefficients at n = 100; 192 and 128 at n = 2000.
2. Release of packed shares: unique decoding, then Guruswami–Sudan list decoding with `KeyValid` as selector (`src/gs.rs`, `src/release.rs`). A vote is 144 B at n = 100 and 9 B at n = 2000. With all votes present, f wrong votes are corrected and exactly they are named [RAN].
3. The erasure step the adaptive-security proof needs, in both protocols, with tests (§2.3).
4. Seeded dealing (D1′), a write-ahead release guard, the challenge field GF(3329¹³), proactive refresh of packed shares.
5. 36 new tests (68 in the lib suite, all passing [RAN]); every prototype case for PK ported against arbitrary adversaries (§3); 33 mutations, of which 32 fail a test and one is equivalent in release builds (§4).
6. Measurements at n = 16, 100 and 2000 (§5).

**Three defects found on the way, all fixed:**
- A message committed under its sender's root, withheld, and delivered one round late got an honest recipient blamed. This was in the unpacked protocol too (§3.3).
- Release named honest voters when few honest votes were present; evidence could then frame them. Also in the unpacked protocol (§3.3).
- `F::reduce_u32` overflowed its 64-bit product for inputs above 3,490,709,504 (reported by the sampled-dealing lane; §2.5).

**What the measurements say** [RAN, §5]:

| n | keys in the session | sent per validator per key | of which message bodies | Merkle paths | signed roots | chain per key (downloaded by every validator) | vote |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 16 | 24,590 B | 22,137 | 538 | 1,803 | 30.6 kB | 1,152 B |
| 100 | 12 | 9,371 B | 4,648 | 2,788 | 1,876 | 193 kB | 144 B |
| 100 | 96 | 4,514 B | 3,913 | 349 | 235 | 25.3 kB | 144 B |
| 2000 | 192 | 5,872 B | 2,031 | 3,734 | 104 | 215 kB | 9 B |
| 2000 | 1,536 | 943 B | 456 | 473 | 13 | 28.0 kB | 9 B |

- At n = 100 and 96 keys the bodies are 3,913 B per validator per key; the study's model says 3,687 B for that batch. At n = 2000 and 1,536 keys they are 456 B; the model says 230 B. Unpacked, a session of 8 keys costs 26.8 kB per validator per key at n = 100.
- **Two per-session costs of the present transport dominate every session I could run**: a Merkle path on every point-to-point message, and an ML-DSA-65 signature on every round root, posted on the chain. A validator posts six to seven signed roots per packed session (unpacked: two). In every session above, a validator downloads more bytes of other validators' signed roots than it sends for the protocol itself; at n = 2000 that is 40 MB per session, and the paths it sends are as large as the bodies.
- **At n = 2000 the storage step does not amortise in sessions of this size.** It deals whole tiles, and 6 tiles per 192 keys need 666 + (number of tiles) dealers. The model assumed perfect amortisation.
- §6 gives what each of these costs as a function of session size, and the two changes that would remove the first two. Both change who can be blamed for what, so they are ember's decision.

**Not built** (§7): release anchors (ember chose list decoding); the transport without paths; a second king before the chain fallback; resharing of packed shares to another committee; a proof of anything.

## 1. The protocol as built

Notation: n = 3f + 1 validators at points 1..n; ℓ keys per sharing ("width"); ℓ_s coefficients per stored block; slot points 0, −1, −2, … (so a width-1 sharing is a Shamir sharing with its secret at 0); K = GF(3329¹³).

Degrees, with τ the privacy of the session:
- D = τ + ℓ − 1: a fresh sharing;
- D_c = τ + 2ℓ − 2: a sharing times one public interpolant (bit rows, NTT rows, rows of t̂);
- D_s = f + ℓ_s − 1: a stored block.

τ is the session's corrupt bound (f minus the validators excluded so far), but at least ℓ − 1 (§3.3).

| | n = 100, ℓ = 12, ℓ_s = 8 | n = 2000, ℓ = 192, ℓ_s = 128 |
|---|---|---|
| D, D_c, D_s; bound 2f | 44, 55, 40; 66 | 857, 1048, 793; 1332 |
| squaring needs 2D + 1 members | 89 | 1,715 |
| list decoding of f wrong votes: multiplicity (exact) | 3 | 3 |

`Params::with_widths` rejects every width that fails one of: both widths divide 768; ℓ_s ≤ ℓ; D_c ≤ 2f; n + ℓ ≤ 3329; (n − f)² > n·D_s; an even number of blocks per vote. Test `widths_admit_no_padding_and_keep_every_posted_degree_at_most_2f` [RAN].

### 1.1 Rounds

23 rounds (unpacked: 8; both counts include the wait before the opening). (Since 2026-12-22: 34 and 10, with one chain slot for complaints after each point-to-point round, empty in an honest session; §9.2.) The first 18 can abort; an abort goes to the existing dispute replay.

| # | Round | Who sends | What |
|---|---|---|---|
| 1 | Deal | dealers → all | Random sharings, Vandermonde-extracted: bit candidates x (degree D); square masks r; storage triples; double sharings for the square check; re-randomisers of t̂; one blind. |
| 2 | Square | 2D + 1 members → collector | x² + Z·r per row. Z is the vanishing polynomial of the slots, so the mask is zero on the slots whatever a dealer sent. |
| 3 | Announce | collectors, on chain | Which slots of their rows are zero ("dead"); the squares of the spare rows. |
| 4 | Roots | collectors → all | One evaluation each of U and C per row: the interpolants of 1/√y and √y. |
| | (local) | | Bit row = (U·x + A)/2, A the interpolant of the row's live slots. A dead slot takes its bit from a spare row through the unit interpolant of that slot. Then CBD and NTT across rows. |
| 5 | TSend | D_c + 1 members → storage king | NTT rows of ŝ, masked by the triple. |
| 6 | TReturn | storage king → all | The same rows at degree D, and the tile's columns at degree D_s. |
| | (local) | | Stored blocks = columns − triple. t̂ = Â∘ŝ + ê from the degree-D rows, so it has degree D_c. Then t̂ ← t̂ + Z·r. |
| 7 | Commit | all, on chain | Hash of (salt, own t̂ shares, own blind share); one commitment per coin. |
| 8 | Coin(0) | all, on chain | Reveal. All challenges of §1.2 except the fold points come from it. |
| 9–17 | MulSend, MulReturn, Coin, three times | 2D + 1 members → level king → all; then all on chain | One level of the square check's compression; its fold point is revealed after its products are returned. |
| 18 | Check | all, on chain | Nine values of K and a complaint flag. |
| 19 | Erase | nobody | The wait Δ. Every party that sees the check round final erases all but its stored blocks and its committed opening (§2.3). |
| 20 | OSend | all → opening king | (salt, blind share, t̂ shares). |
| 21 | KingPost | king, on chain | t̂ of all keys of the session, from D_c + 1 openings whose hash and fingerprint match. |
| 22 | Coin(last) | all, on chain | Reveal. |
| 23 | Claim | all, on chain | One combination of own t̂ shares. |
| (24) | ChainOpen | all, on chain | Only if the claim was not confirmed by all: the committed openings. |

### 1.2 Checks

Each is a random combination in K with coins revealed after what it tests is fixed. `packed::opened` is the one function that reads a posted polynomial; it panics on a degree above members − t − 1 (the degree the honest shares fix).

| Check | Posted | Passes only if | Error |
|---|---|---|---|
| Public data | P₁ = Σ g₁U + g₂C; P₂ = Σ g₃(U·C − A) + g₄·C·(1 − A) | U, C of degree < ℓ; U·C = 1 on live slots; C = 0 on dead slots | 1/\|K\| each |
| Squares | the three final openings A, B, C′ of the compression, degree D | A·B = C′ on every slot. With the above: every x² = C² on every slot, and every x is of degree D | (1 + Σ over levels of (2k − 2))/\|K\|; 2⁻¹⁴⁴ at 49,536 rows |
| Storage | Φ_in (degree D_c), Φ_red (D), Φ_out (D_s): the rows as sent, the rows as reduced, the stored columns, each weighted τ_tile·θ_row or τ_tile·ψ_key, plus one blind tile | Φ_in and Φ_red have the same slot values; Σ ψ_k Φ_in(β_k) = Σ θ_r Φ_out(β_r) | 3/\|K\| |
| Fingerprint | Φ_fp = blind + Σ η·(t̂ shares), degree D_c | committed t̂ shares lie on polynomials of degree D_c | 1/\|K\| per party |
| Claim (after the king's post) | χ = Σ η′·(t̂ shares), degree D_c | the posted t̂ is the committed one | 1/\|K\| |

No dealt family has a check of its own. An off-polynomial share or a wrong triple shows up in one of the checks above, and the replay then names its author [RAN, §3].

### 1.3 Where this differs from the packing study's PK, and why

1. **t̂ opens at f + 2ℓ − 2, not f + 3ℓ − 3; the storage check opens nothing above D_c.** The storage step also returns the rows at degree D, and the check is two openings contracted in the clear (θᵀMψ computed both ways) with rank-one weights per tile. Both are from the first Carbon lane's engine (`docs/carbon-mining.md` §2 K1, K2). At (100, 12) every posted degree is now at most 55 against a bound of 66; the study had 66 against 66. The dealt object is a triple and the king returns ℓ_s + ℓ values per tile.
2. **Stored blocks are narrower than generation** (ember's choice): a tile is ℓ_s rows by ℓ keys.
3. **After a rejected or unconfirmed claim the committed openings go on the chain; there is no second king.** The key cannot change either way: authentic openings (hash and fingerprint) carry the true shares and any D_c + 1 of them give t̂. One code path replaces king rotation and the exchange "king publishes the opening of each poster whose post does not match". The cost when it happens is 768/ℓ field elements per validator per key on the chain, and whoever caused it is listed [RAN, §3]. A second king before the fallback would be cheaper under repeated attack; not built.
4. **The coin of the claim check cannot be ground.** If any party withholds its reveal, the fallback runs and needs no coin. The king's post precedes every honest reveal.
5. **Dead slots are refilled slot by slot** from 48 spare rows per chunk whose squares are public (both Carbon lanes; `carbon-mining.md` §1 A5). The prototype dropped whole rows. A collector must also show C = 0 on a slot it calls dead; without that it could move a live bit to a spare row unnoticed (harmless, but not replayable).
6. **The storage king does not check the degree of what it receives**, and only D_c + 1 members send to it. A wrong masked share gives a wrong return, which the storage check catches and the replay attributes.
7. **Seeded dealing (D1′) needs no pairwise key agreement and no new dispute rule.** A dealer draws one seed per recipient from its own tape and sends it once; a polynomial is defined by its fixed slots and by stream values at a public set of "free" recipients; the others get computed shares. The replay derives the seed from the dealer's seed like any other message. The free set is the same for all dealers of a session and moves with the session.
8. **Exclusions lower the session's degree** (second Carbon lane, A12), down to τ = ℓ − 1 and no further (§3.3).
9. **K = GF(3329¹³) = F[X]/(X¹³ − 2)** (first Carbon lane's notes, K11): 152 bits in 20 bytes. The compression loses a factor of a few hundred, which the 128.7-bit field could not absorb.

### 1.4 Why the unpacked protocol is not the width-1 case

It stays as it is. At width 1 a degree-2f opening is fixed by the honest shares. So the unpacked square check is one opening where packing needs a compression with kings; pairwise mask streams replace dealt masks (they do not extend to several slots); and t̂ is posted and Reed–Solomon decoded in one round where packing needs commitments and a king. PK at width 1 would be a slower protocol with the same outcome. What the two share is everything else: `Party::step`, `Plan::schedule`, the chain, coins, roots, replay, elimination, erasure, release.

## 2. Inputs from other lanes

### 2.1 Carbon-mining (`docs/carbon-mining.md`), by its top-ten number

| # | Keeper | Here |
|---|---|---|
| 1 | PK at P1's degree (K1, K2) | Adopted (§1.3 item 1). |
| 2 | Disputes by seeds and overrides; messages without paths | **Not adopted.** The brief asks for blame from signed messages, the reading rule has an Isabelle model (`Replay_Read.thy`), and without paths a tampered message becomes a disputed pair where today its sender is blamed. The cost of keeping paths is measured in §5 and §6. |
| 3 | Release decoding facts | Adopted: multiplicity by exact count (`gs::gs_params`, test against the mining lane's table); list decoding needs (m − f)² > m·D_s among the votes present, tested at its boundary. |
| 4 | Salted release anchors | Not built: ember chose list decoding. If anchors are added later they need a 32-byte salt and a per-key public fingerprint. |
| 5 | Slot-level refill | Adopted (§1.3 item 5). |
| 6 | P1 | Not built. |
| 9 | GF(3329¹³) | Adopted. |
| 10 | Write-ahead release guard | Built as `src/guard.rs` (§2.4). |

Also from that report: the point-value form of a packed sharing (A9) is the dealing layer's `Class`; the inequality 2(ℓ − 1) ≤ D (K6) is the limit in §3.3. Its list of wrong claims: none is repeated here. In particular t̂ is never opened unmasked, no decoding claim goes beyond what §5.4 measured, and evidence needs 2f witnesses on one polynomial with every slot bound.

### 2.2 The audit (L21) findings, in the packed protocol

| Finding | Packed protocol | Test |
|---|---|---|
| P0-1 public challenges | Every challenge from a coin revealed after what it tests; five coins | the three "needs the coin in advance" tests; mutations 1–3 |
| P0-2 unchecked transpose pairs | One storage check on the stored blocks themselves | `storage_step_deviations_are_caught`, `kernel_shift_of_the_stored_columns…` |
| P0-3 unchecked deal degrees | Subsumed by the square check, the storage check and the fingerprint | `off_polynomial_bit_candidate…`, `off_polynomial_re_randomiser…` |
| P0-4 unbound padding | No padding slots in any admitted configuration; evidence needs all witnesses on one polynomial | `widths_admit_no_padding…`, `packed_evidence_cannot_frame_an_honest_validator` |
| P0-5 simulated blame | Unchanged engine: replay from signed messages | every test asserts blame ⊆ corrupt; `packed_fuzz…` |
| P1-1 aborts after t̂ | Nothing aborts after the check round; parties erase there | `lying_king…`, `withheld_or_wrong_openings…`, `claim_check_deviations…`, `packed_parties_erase…`, `a_party_that_has_not_erased_by_delta…` |
| P2-3 no release guard | `guard.rs` | `release_guard_releases_one_outcome_per_round_across_restarts` |

### 2.3 The adaptive-security proof lane

**Erasure (its requirement E1 with the ordering condition, and the timing rule of its cold audit, P1-1).**
- The rule: between the check round and the opening lies `Round::Erase`, a wait of length Δ in which nothing is sent. A party erases, in its own program, when it sees the check round final on the chain. Nothing of t̂ leaves a party that has not erased: unpacked, its posted share; packed, its opening, its claim coin, its claim value and a king's post. The opening starts Δ after the check round is final.
- **Synchrony assumption** (stated in `protocol.rs`): Δ exceeds the time finality takes to reach every honest party. Then every honest party has erased before any honest share of t̂ is visible.
- What a party erases: its seed (and with it every tape, dealt polynomial and coin), all extracted rows, its pair seeds, its stored messages. Packed parties keep their stored blocks and their committed opening (salt, blind share, t̂ shares), which the king receives anyway.
- A party that finality reaches later than Δ has not erased when the opening starts. It takes no part in the opening and the session completes without it; for that session it counts among the at most f faulty parties, and it is listed with the silent ones. (Since 2026-12-22 that list is `absent`, not `slashed`, and a late party no longer sends the openings to the chain: §9.3.) `Adversary::delayed` names such parties in tests.
- `AdvCtx::footprints` shows the adversary what each party holds in every round, read from the party's real state.
- Tests [RAN]: `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible` (unpacked), `packed_parties_erase_before_anything_of_t_hat_leaves_them`, `a_party_that_has_not_erased_by_delta_is_not_relied_on` (both protocols; in the packed one a late party is the opening king, so the openings go on the chain).
- E2 (no replay past the checks) holds because the seeds are gone. E3 (fresh seeds per attempt) held before.
- Refresh and reshare sessions do not erase. The proof lane does not cover them either. (They erase since 2026-12-22: §9.6.)
- In the simulation Δ is one round. A deployment has to choose Δ against its chain's finality time; nothing here measures that.

**The packing interface** (its report §4: a session design is an instance of the locale `adaptive_keygen` with one obligation, `pre_open_static`). What PK supplies for each row of its table [INFERRED; nothing here is proved]:

| The interface asks for | PK |
|---|---|
| Stored sharing of degree f + ℓ_s − 1 with any f shares uniform | A stored block is (king's column) − (dealt column of the triple). The dealt column has f free values per dealer and at least one honest dealer enters every extracted triple. |
| "Fixed by its slots and f share values" | D_s + 1 = ℓ_s + f. |
| Linear-map obligation for the storage tiles: the opened value and what is kept are jointly uniform | The king sees rows + R with R's slot values uniform. The reduced rows and the columns are fresh sharings of the same slot values. |
| Chunk form of `pool_static` | A session yields ℓ keys per chunk (`generate_keys` returns all keys of the session; keys that only fill the last chunk are thrown away). The simulator runs the session honestly and switches all ℓ keys of a chunk at the opening. |
| "Nothing opened unmasked may mix keys; it must be part of `view`" | What exists before the opening and mixes keys: the squares y (collectors see them; any ℓ parties can interpolate C, so y is public, as in the unpacked protocol where it is on the chain); masked rows at storage kings (uniform); masked products at level kings (uniform); the nine check values (two are functions of y, the others are blinded: `check_openings_are_blinded`). At the opening: rows of t̂, re-randomised by Z·r, so uniform given t̂ (`products_with_public_interpolants_leak_and_t_hat_is_re_randomised`). |
| `opn` / `sopn` | All t̂ shares of all rows (what a corrupt king sees), then the claim values. |

Two things the interface does not yet have and PK needs: an error term (seeded dealing is computational; the checks are statistical), and an active adversary before the opening.

**The opening commitment and `pre_open_static` (audit P1-3; decided 2026-12-22).**
- **The gap.** In `Commit` every party posts a SHA3-256 hash of (salt, blind share, its shares of t̂). The adaptive proof's simulator runs the session honestly and switches to the ideal key at the opening. Its view then already holds the honest parties' commitments to their shares of the run's t̂, and at the opening it must show shares of the ideal key's t̂ that open those same commitments. For a fixed hash function that cannot be done, so `pre_open_static` is false as an equality of distributions. This is an obligation of the proof, not an attack.
- **Moving the commitment is not possible.** It has to be on the chain before coin 0 is revealed. The fingerprint weights η come from that coin, and a party that could choose its committed shares knowing η would commit to shares shifted in the kernel of η: they would pass as authentic at the opening and in the fallback, and the opened t̂ would be wrong (`withheld_or_wrong_openings…`, variant 1, is that shift against the present order). Coin 0 precedes the checks, the checks precede the erasure, and the erasure precedes the switch. So in every order that keeps the checks sound the commitment precedes the switch.
- **An equivocable commitment was not chosen.** It needs a trapdoor that nobody holds, set up without a dealer, and a post-quantum one for 768 field elements per chunk and party is far larger than 32 bytes.
- **Decision: the protocol stays as it is, and the model is stated.** The opening commitment is a random oracle that the simulator programs. In `Commit` it posts uniform 32-byte strings for the honest parties; at the opening it sets the oracle at (tag, session, party, salt, blind share, simulated shares) to the posted string. That fails only if the adversary queried this point before. The point contains the party's salt, 22 field elements with 257 bits of min-entropy, unknown to the adversary until the opening.
  - Classical adversary, q oracle queries: at most q · 2⁻²⁵⁷ per commitment.
  - Quantum adversary: this is an adaptive reprogramming of the oracle at a point of high min-entropy. It has to be stated as such and bounded by a reprogramming lemma (bounds of this kind are of the order of the number of reprogrammed points times √(q · 2⁻²⁵⁷)); it does not follow from a plain random-oracle argument.
- **What it costs the statement.** The protocol already treats SHA3 as a random oracle for its commit-reveal coins and SHAKE as one for its tapes, so no new kind of assumption enters. What is new is that an oracle is programmed, and that `pre_open_static` becomes an inequality with this term. That is the error term the interface lacks anyway, so the two are one piece of work.
- **The other values.** The fingerprint, also posted before the opening, needs nothing: the simulator sets the blind share to (posted fingerprint) − (combination of the simulated shares). The round root of `OSend` is a hash of the opening too, but it is posted with the opening, after the switch. A party that finality reaches late has not erased; the simulator cannot explain its state, and it counts as corrupt for the session, as before.
- **Nothing here is proved.** It is the model in which a proof of `pre_open_static` for PK would have to be written.

### 2.4 Release guard

`ReleaseGuard::sign_release` appends (chain, epoch, round, outcome, block hash, checksum) to a log and syncs it before the signature is made. A different outcome at a recorded height is refused, also after a restart. A torn last record is dropped (its signature was never made); a damaged record elsewhere stops signing. The file is created with mode 0600.
- It is a component for an honest validator. `BftHarness` still signs through `sign_after_decision` directly, because its fork simulation makes validators sign both branches on purpose.
- Fixed relative to Carbon's uncompiled `signer.rs`: no signature counter, no public way around the guard, mode set at creation, a failed sync is a failed write.

### 2.5 `F::reduce_u32`

The Barrett product `x · 5,284,525,696` exceeded 2⁶⁴ for x > 3,490,709,504. In debug this panicked; in release it wrapped and the result happened to be right. Now the input is folded below 2²⁸ first (2¹⁶ ≡ 2285), so the product stays below 2⁶¹. The test covers the boundary values, a stride through the whole u32 range, and every high half with four low halves; it runs in the release suite. Mutation: the old code with `wrapping_mul` (§4).

### 2.6 Changes to what was there before

Nothing was removed. What existing callers and readers will notice:
- `Round` has more variants and no numeric discriminants; `Round::code()` is the byte used in Merkle leaves and signed digests (the codes of the old rounds are unchanged).
- `Chain::push` adds a post (posts are indexed by round and author); `Chain::posts` is still readable.
- `Params` has widths; `Params::new` is the unpacked protocol as before. `Share` data has one element per block (768 unpacked).
- `ReleaseReport` has `agreeing`; `bad_validators` is empty unless 2f votes agree (§3.3).
- `Target` has `slots`; `GenError` has `PackedReshare`; `CheckFailure` has `Packed(..)`.
- A message a party addresses to itself is not counted as traffic. A message delivered after its round is dropped.
- The challenge field is GF(3329¹³): an element is 20 bytes on the wire (was 17), and the 11 blind rows per checked family are 13.
- With `PQTR_TRACE` set, the elimination loop prints each aborted attempt and a session prints the time of each round.
- Unpacked seeded dealing (the study's step 1: D1′ on the x family of the unpacked protocol) is **not** done; seeded dealing exists in the packed families only.

## 3. Tests

Suite: `cargo test --release -p pqtr-mpc --lib`, 68 tests, all pass [RAN on the build box with a target directory of this lane's own; the count is read from the output]. The suite at HEAD before this lane had 32.

### 3.1 The prototype's 53 cases

PF (the other layout) is not built. Its 17 cases exercise the same checks through that layout; the PK test of the same check is named.

| Prototype case | Rust test |
|---|---|
| 1 honest PK | `packed_honest_keygen_gives_valid_keys` (n = 10 and 16, three width pairs, both dealing modes, libcrux interop) |
| 3 honest PK with padding | No such configuration exists: `widths_admit_no_padding…`. A tile that is not square: (16, 3, 2) in the honest test. |
| 5 off-polynomial x share | `off_polynomial_bit_candidate_is_caught_and_the_dealer_blamed` |
| 6 shifted share in a degree-2D square opening | `shifted_square_share_is_caught` |
| 7, 8, 10, 11 collector: wrong U; consistent wrong (U, C); off-polynomial U | `collector_deviations_are_caught` variants 0, 1, 2 (and 3: a live slot called dead) |
| 9 collector flips signs | `collector_flipping_root_signs_changes_nothing` |
| 12 mask with a nonzero slot | `mask_with_a_nonzero_slot_is_caught_without_a_mask_check` |
| 13 error inside the check's multiplication | `error_inside_the_square_checks_own_products_is_caught` |
| 14, 15 wrong square hidden in the compression, coin known / not known | `wrong_square_hidden_in_the_compression_needs_the_coin_in_advance`; mutation 2 |
| 16 product opened without re-randomising | `products_with_public_interpolants_leak_and_t_hat_is_re_randomised`; mutation 4 |
| 17 off-polynomial re-randomiser | `off_polynomial_re_randomiser_is_caught_before_t_hat_is_visible` |
| 18, 19 naive degree-2D check forged; same cheat against the real check | `a_degree_2d_opening_is_forgeable_and_is_refused_as_evidence`; `collector_deviations…` variant 1; mutation 17 |
| 20–23, 26 storage: bad pair, wrong image, off-polynomial image, shifted masked share, rushing posts | `storage_step_deviations_are_caught` variants 0, 1, 3, 4, 5 (and 2: a wrong reduced row) |
| 24, 25 kernel shift, challenge known / not known | `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance`; mutation 1 |
| 34, 35 nonzero padding through king or pair | No padding slots. A wrong value in any stored slot: `storage_step…` variants 0 and 1. |
| 37–39 evidence with padding unbound / bound; true evidence | `packed_evidence_cannot_frame_an_honest_validator`; mutation 29 |
| 40, 41 king shifts t̂, challenge known / not known | `lying_king_is_replaced_by_the_chain_and_the_key_does_not_change`; mutation 3 |
| 42, 43 wrong commitment with matching / true fingerprint | `wrong_commitment_is_caught_before_t_hat_or_dropped_at_the_opening` |
| 44, 45 f parties withhold / open wrong shares | `withheld_or_wrong_openings_do_not_stop_or_change_the_key` |
| 46 wrong claim-check values | `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators` (also: coin withheld; king silent) |
| 2, 4, 27–33, 36, 47–53 (PF) | not built |

In the three "coin in advance" tests the adversary computes its attack from a guessed coin (a public function of the session). The attack fails against the real coin. With the coin replaced by that function in the source, the attack succeeds and the test fails: an invalid key is accepted (§4, mutations 1–3).

### 3.2 Further tests

- `packed_fuzz_arbitrary_deviations_never_blame_honest`: f random deviators in every round and in the dispute, n = 10 and 13, ten sessions.
- `dead_slots_are_refilled_from_spare_rows`, `a_dead_slot_takes_the_bit_of_its_spare_row`, `seeded_dealing_sends_fewer_bytes_and_is_the_default_when_cheaper`, `square_shares_to_a_corrupt_collector_are_masked`, `check_openings_are_blinded`, `session_of_the_honest_rest_after_exclusions_passes_its_checks`.
- Release: `packed_release_corrects_f_wrong_votes_and_names_only_them` (arbitrary wrong votes; wrong votes on the key-preserving polynomial through f − 1 honest votes; a polynomial with other slot values that ties the true one in agreement; the same as the unique decoding of the votes present; the boundary where list decoding stops), `few_votes_never_attribute_an_honest_voter`, `gs::tests`.
- `packed_refresh_keeps_keys_and_needs_zero_on_every_slot`, `release_guard_releases_one_outcome_per_round_across_restarts`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, the three erasure tests, and the extended `field` test.

### 3.3 Defects the tests found

1. **A message delivered after its round** (unpacked too). A corrupt sender commits to a message under its signed root, withholds it, and delivers it one round later. The honest recipient had already acted without it, kept it, and presented it in the dispute; its replay then differed from what it had done and it was blamed. Now a message that arrives after its round is not kept. The relay case of this was fixed by the improve lane; the direct case was open. (Superseded 2026-12-22: a missing message is answered on the chain and a late copy changes nothing; §9.2.)
2. **Attribution with few honest votes** (unpacked too). n = 13, f = 4, nine votes: four corrupt votes on a polynomial with the true secret through three of the five honest votes. It is the unique decoding of the nine, the key is right, and the two honest voters off it were listed. With more than f + 3 honest votes missing this is always possible. Now wrong votes are listed only on 2f agreeing votes, and evidence requires all witnesses on one polynomial (it used to test "no wrong votes listed", which the new rule would have made vacuous).
3. **Session privacy after exclusions.** With all f corrupt validators excluded, the session ran at privacy 0 and D = ℓ − 1 < 2ℓ − 2, so C² was not a polynomial of degree D and sessions of honest parties failed their square check forever. Found by the fuzzer. τ = max(corrupt bound, ℓ − 1).
4. **Refresh of packed shares** would have added masks that are zero at slot 0 only and destroyed every key. Dealt zero sharings now vanish on all slots of a block and the check reads every slot. Resharing to another committee is refused for packed shares (`GenError::PackedReshare`): its opening is corrected by unique decoding, which covers f wrong posts only at degree f.

## 4. Mutation runs

Each mutation is one change of the source, applied alone to a copy of the tree outside the repository; then the whole lib suite runs on the build box [RAN]. (All of them were run again on 2026-12-22 against the changed code, with the audit's and new ones: §9.7.) "Failing tests" lists up to four.

| # | Mutation | Failing tests |
|---:|---|---|
| 1 | coin 0 is a public function of the session | `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance` |
| 2 | the coins of the compression levels are public functions of the session | `wrong_square_hidden_in_the_compression_needs_the_coin_in_advance` |
| 3 | the coin of the claim check is a public function of the session | `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators`, `lying_king_is_replaced_by_the_chain_and_the_key_does_not_change` |
| 4 | t̂ is opened without re-randomising | `off_polynomial_re_randomiser_is_caught_before_t_hat_is_visible`, `products_with_public_interpolants_leak_and_t_hat_is_re_randomised` |
| 5 | square shares are sent unmasked | `mask_with_a_nonzero_slot_is_caught_without_a_mask_check`, `square_shares_to_a_corrupt_collector_are_masked` |
| 6 | check of the degree of U and C skipped | `collector_deviations_are_caught` |
| 7 | check of U·C on the slots skipped | `collector_deviations_are_caught` |
| 8 | C = 0 on dead slots not checked | `collector_deviations_are_caught` |
| 9 | square check: product of the openings not compared | `collector_deviations_are_caught`, `error_inside_the_square_checks_own_products_is_caught`, `mask_with_a_nonzero_slot_is_caught_without_a_mask_check`, `shifted_square_share_is_caught` and 1 more |
| 10 | storage check skipped | `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance`, `storage_step_deviations_are_caught` |
| 11 | storage check: reduced rows not compared with the rows | `storage_step_deviations_are_caught` |
| 12 | storage check: columns not compared with the rows | `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance`, `storage_step_deviations_are_caught` |
| 13 | fingerprint check skipped | `off_polynomial_re_randomiser_is_caught_before_t_hat_is_visible`, `wrong_commitment_is_caught_before_t_hat_or_dropped_at_the_opening` |
| 14 | an opening is accepted without its hash commitment | `withheld_or_wrong_openings_do_not_stop_or_change_the_key` |
| 15 | an opening is accepted without its fingerprint | `wrong_commitment_is_caught_before_t_hat_or_dropped_at_the_opening` |
| 16 | the king's claim is accepted without the claim check | `lying_king_is_replaced_by_the_chain_and_the_key_does_not_change` |
| 17 | a polynomial of any degree is read as evidence | `a_degree_2d_opening_is_forgeable_and_is_refused_as_evidence` |
| 18 | the fingerprint is posted without its blind | `check_openings_are_blinded`, `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators`, `collector_deviations_are_caught`, `collector_flipping_root_signs_changes_nothing` and 18 more |
| 19 | the storage openings are posted without their blind tile | `check_openings_are_blinded` |
| 20 | dead slots are not refilled | `a_dead_slot_takes_the_bit_of_its_spare_row` |
| 21 | session privacy falls with the corrupt bound below ℓ − 1 | `packed_fuzz_arbitrary_deviations_never_blame_honest`, `session_of_the_honest_rest_after_exclusions_passes_its_checks` |
| 22 | the seed survives the erasure step | `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible`, `a_party_that_has_not_erased_by_delta_is_not_relied_on`, `packed_parties_erase_before_anything_of_t_hat_leaves_them` |
| 23 | the extracted rows survive the erasure step | `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible`, `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| 24 | a party that has not erased takes part in the opening | `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| 25 | a message that arrives after its round is kept | `regression_message_delivered_after_its_round_never_blames_the_recipient` |
| 26 | release lists wrong votes without 2f agreeing votes | `few_votes_never_attribute_an_honest_voter` |
| 27 | release: a list-decoded candidate is taken without KeyValid | `packed_release_corrects_f_wrong_votes_and_names_only_them` |
| 28 | release: a unique decoding of packed votes is taken without KeyValid | `packed_release_corrects_f_wrong_votes_and_names_only_them` |
| 29 | evidence accepts witnesses that are not on one polynomial | `packed_evidence_cannot_frame_an_honest_validator` |
| 30 | the release guard does not refuse a second outcome at a height | `release_guard_releases_one_outcome_per_round_across_restarts` |
| 31 | the release guard forgets its log at a restart | `release_guard_releases_one_outcome_per_round_across_restarts` |
| 32 | a packed zero sharing is checked at slot 0 only | `packed_refresh_keeps_keys_and_needs_zero_on_every_slot` |
| 33 | `reduce_u32` with its old product, made explicitly wrapping | **none** in release (see below) |

- **32 of 33 fail at least one test.** Mutations 1–3 are the three coins; 6–13 are the five checks, one condition at a time; 14–16 the opening; 17 the rule on degrees.
- **Mutation 33 is not a mutant in release**, and no release test can tell it from the fix: with the wrapped product the quotient estimate is off by exactly 2²⁰, and 2²⁰·3329 is a multiple of 2¹⁶, so the 16-bit remainder is the same. The old code (a plain `*`) fails the field test in the debug profile with "attempt to multiply with overflow" and passes it in release; the fixed code passes in both [RAN, both profiles, both versions].
- **Two mutations passed every test when first run, and the tests were then strengthened** (each now fails, as listed):
  - 20: a dead slot left at 0 still gives a valid key. `a_dead_slot_takes_the_bit_of_its_spare_row` was added.
  - 29: the forged witness set of the evidence test had each corrupt witness shift a block of its own, which is never one polynomial. Now all shift the same block.
- Mutations 22–24 replace an earlier one ("the erasure step is skipped", which failed both erasure tests) after erasure moved into each party's program.
- The runs were taken in two batches: 1–19, 21, 25–28, 30, 31 and 33 on the tree of commit `2989643`; 20, 22–24, 29 and 32 on the tree of commit `e213b6d`, each batch after a clean run of the unmutated suite (65 and 68 tests). The tests named in the first batch did not change between the two, with one exception: a byte comparison in `seeded_dealing_sends_fewer_bytes…` depended on the rounding of message lengths and failed at random in that batch (it is left out of the lists above and has been relaxed).
- Two runs of the first batch returned no test result because the kernel killed them (the shared memory limit of §5.3); they were repeated.

## 5. Measurements

Commands: `cargo run --release -p pqtr-mpc --example mpc_bench -- --n N --packed --keys K --detail` on the bench box [RAN]. All n validators run in one process. Bytes: 1.5 per field element, 20 per element of K, 32 per hash, 4 + 32 per tree level for the Merkle path of every message, 3,345 per signed round root. A message a party addresses to itself is not counted (it was before; this lowers the unpacked figures of earlier reports by about 1/n).

### 5.1 n = 100, ℓ = 12, ℓ_s = 8

Bodies of messages, B per validator per key, against the study's model (`proto/cost.py`, evaluated at the same batch size, with D1′):

| Item | measured, 96 keys | model, 96 keys | measured, 12 keys | Why they differ |
|---|---:|---:|---:|---|
| bit candidates dealt | 630 | 620 | 633 | |
| square masks dealt | 140 | 138 | 143 | |
| squares to collectors | 681 | 685 | 682 | |
| U, C from collectors | 1,521 | 1,539 | 1,521 | |
| storage triples dealt | 314 | 156 | 419 | A triple, not a pair; 12 columns per 8 rows; 13 blind tiles per session; 804 tiles extracted for 781 used |
| masked rows to kings, returns | 290 | 192 | 290 | Returns are rows and columns (2.5 per row); only D_c + 1 members send |
| re-randomisers of t̂ | 80 | 63 | 83 | |
| t̂ shares to the king | 96 | 96 | 99 | |
| square check (double sharings, products) | 127 | 194 | 502 | |
| seeds | 34 | — | 272 | 33 B per dealer and recipient per session |
| fingerprint blind | 0.3 | — | 2.5 | |
| **bodies** | **3,913** | **3,687** | **4,648** | |
| Merkle paths | 349 | — | 2,788 | |
| signed roots (own) | 235 | — | 1,876 | 6.7 roots per validator per session |
| other own chain posts | 18 | 6 | 59 | |
| **sent** | **4,514** | **3,687** | **9,371** | |
| chain per key, without signed roots | 1,810 | 1,542 | 5,853 | 1,152 of it is the key |
| chain per key, signed roots | 23,450 | — | 187,599 | 673 signatures per session |

- The deal round is split by purpose from the message layout (`Packed::deal_breakdown`); its sum is the measured deal total to within the rounding of messages to whole bytes.
- Without seeded dealing, 96 keys: bodies 5,639 B (model: 5,436) [RAN `--plain`].
- Unpacked, same engine: 26.8 kB sent per validator per key in a session of 8 keys, 67.4 kB in a session of 1 [RAN].
- Time: 5.5 to 7.5 s for 96 keys, all 100 validators in one process; 1.8 to 2.4 s for 12 keys (two runs each, on a box that was not idle).
- A dispute (one bad dealt share, 12 keys): two attempts, 33.2 kB per validator per key in total. Unpacked, one key: 255 kB [RAN `--cheat`].

### 5.2 n = 16, ℓ = 2, ℓ_s = 1

16 keys: 24,590 B sent per validator per key (bodies 22,137). Unpacked with 8 keys: 21,399 B. **At n = 16 packing does not pay**: width 2 halves the rows and adds the storage step and the compression. The crossover is between n = 16 and n = 31 (31: 12,870 B at 32 keys) [RAN].

### 5.3 n = 2000, ℓ = 192, ℓ_s = 128

Bodies of messages, B per validator per key, against the study's model with D1′:

| Item | measured, 192 keys | measured, 1,536 keys | model, 1,536 keys | model, 7,296 keys |
|---|---:|---:|---:|---:|
| bit candidates dealt | 44.6 | 42.4 | 41.1 | 41.1 |
| square masks dealt | 12.0 | 9.0 | 6.9 | 6.9 |
| squares to collectors | 41.5 | 41.5 | 41.2 | 41.2 |
| U, C from collectors | 96.0 | 96.0 | 96.2 | 96.2 |
| **storage triples dealt** | **1,467.9** | **194.7** | 10.3 | 10.3 |
| masked rows to kings, returns | 18.1 | 18.1 | 12.0 | 12.0 |
| re-randomisers of t̂ | 6.4 | 5.6 | 4.3 | 4.3 |
| t̂ shares to the king | 6.3 | 6.0 | 6.0 | 6.0 |
| square check | 38.1 | 8.2 | 12.1 | 4.2 |
| seeds (layout; see below) | 263.0 | 33.4 | — | — |
| **bodies (measured)** | **2,031** | **456** | **230** | **222** |
| Merkle paths | 3,734 | 473 | — | — |
| signed roots (own) | 104 | 13 | — | — |
| other own chain posts | 3.5 | 1.0 | | |
| **sent** | **5,872** | **943** | 230 | 222 |
| chain per key, without signed roots | 7,003 | 1,954 | 1,631 | 1,278 |
| chain per key, signed roots | 207,843 | 26,076 | — | — |
| largest sender, per key | 60,516 | 13,700 | | |
| time, all 2000 validators in one process | 215 s | 378 s | | |
| peak memory of the process | 6.7 GB | 11.7 GB | | |

- The session ran once per size, to its end, with every validator a separate `Party` and every message delivered, hashed into its sender's tree and verified by its recipient [RAN]. About 4 million messages and 11,974 ML-DSA signatures per session.
- Rows, squares, roots and the opening match the model to within 3 %. They are 190 B per validator per key.
- **Storage triples do not amortise at these sizes.** A session of 8 chunks has 48 tiles and 13 blind tiles. Extraction from d dealers gives d − 666 tiles, so 727 dealers each deal one tile of 448 sharings to 2,000 validators. In the model 1.5 tiles are dealt per tile used; here it is 11.9, and 36 in a session of one chunk.
- Seeds: the layout line is for one choice of collectors and kings; in the session of 192 keys the measured deal total is 35 B per key above the layout's sum, in the others 1 B. Which members get a seed from which dealer moves with the session.
- The largest sender is a collector: it sends 2 elements per row to each validator. Collectors and kings change with the session.
- The time is not a benchmark: the process had about 1.7 cores on the bench box.
- **A session of 3,840 keys was started and did not finish.** After 13 minutes, in the first compression level, the kernel killed it: the memory limit of the group of jobs it shared the box with was reached (its own use was 13 GB at the last look). A session with the same number of rows at n = 16 (40 keys, 123,840 rows, compression 50 × 2,477) completes [RAN], so the size itself is not the problem. I did not start it again on a shared box.

### 5.4 Release

| n | vote | all votes right | f wrong votes among n |
|---:|---:|---:|---:|
| 16 (ℓ_s = 1) | 1,152 B | 0.7 ms | 0.8 ms (unique decoding) |
| 100 | 144 B | 0.6–9 ms | 14–29 ms (list decoding, multiplicity 3) |
| 2000 | 9 B | 127 ms | 3.6 s (list decoding, multiplicity 3) |

In each case the key was the same and exactly the f wrong voters were listed [RAN]. Limits [RAN in tests at n = 16; INFERRED from the same inequality at the other sizes]: with f wrong votes, list decoding needs (m − f)² > m·D_s among the m votes present, which is 95 of 100 and 1,891 of 2,000. With fewer, the release fails and names nobody; with fewer wrong votes it needs fewer. (Corrected 2026-12-22: at the decoder's multiplicity cap of 24 the limits are **96 of 100 and 1,904 of 2,000**, and "with fewer wrong votes it needs fewer" was false as built until the fix of §9.1.)

### 5.5 Other tables

`docs/MPC_BENCH.txt` is regenerated from this build: the grid of unpacked and packed sizes, the detailed runs of §5.1 and §5.2, and the dispute runs [RAN]. The n = 2000 runs of §5.3 were taken one commit earlier, before the wait Δ became a round of its own; that round carries no traffic.

## 6. What the numbers mean for the design

Per validator, per session, independent of the number of keys [RAN at the sizes of §5; the rest is arithmetic on those counts]:

| | n = 100 | n = 2000 |
|---|---:|---:|
| Merkle paths sent | 33.5 kB | 717 kB |
| signed roots posted (6.7 and 6.0 per validator) | 22.5 kB | 20.0 kB |
| signed roots downloaded (all validators') | 2.25 MB | 39.9 MB |
| seeds sent | 3.3 kB | 50.5 kB |
| storage triples dealt, in a session with few tiles | — | 282 kB |

So in a session of K keys the transport adds to each key, per validator: (33.5 + 22.5)/K kB sent and 2.25/K MB downloaded at n = 100; (717 + 20)/K kB sent and 39.9/K MB downloaded at n = 2000. The downloaded roots fall below the bodies (3.9 kB per key) at about 600 keys per session at n = 100. At n = 2000 the paths fall below the bodies at about 2,400 keys per session, and the downloaded roots only beyond 100,000 [INFERRED from the counts above]. I could not run sessions of that size (§7).

**Decisions for ember:**
1. **Round roots without their own signature.** The model already takes every chain post as authenticated by the chain (commitments, coins, check values and dispute reveals carry no signature of their own). A root is a chain post. Posting it as 36 bytes removes 99 % of the root bytes: 39.9 MB per session at n = 2000 becomes 0.43 MB. `readable` would read "opens under the root its sender posted in that round". This undoes part of the improve lane's §9 and I did not do it without being asked.
2. **Messages without paths** (Carbon-mining keeper 2). Removes the path column. A tampered message then yields a disputed pair where today it yields blame, and `Replay_Read.thy` models the present rule.
3. **Fewer, larger sessions.** Every per-session cost above divides by K.
4. **At n = 2000, the storage step's dealing** needs f + (tiles) dealers each dealing a whole tile of 448 sharings. It reaches the model's cost only at about 43,000 keys per session (1,334 tiles). Below that it is the largest item of the bodies. I see no smaller unit to deal: a column mixes all rows of its tile.

## 7. Open items

1. **No proof.** The soundness of each check (§1.2), the privacy of the opened values, and `pre_open_static` for PK (§2.3) are arguments.
2. **Large sessions were not run.** The largest are 96 keys at n = 100 and 1,536 keys at n = 2000 (a 3,840-key session was killed by a shared memory limit, §5.3). The amortised figures of the study (7,200 keys) are not measured.
3. **Transport** (§6, decisions 1 and 2).
4. **One king, then the chain.** A second king before the fallback is not built (§1.3 item 3).
5. **Resharing of packed shares** to another committee, and across widths (Carbon A10): refused, not built.
6. **Release with honest votes missing and f wrong votes** fails below (m − f)² > m·D_s. Anchors would remove that limit; ember chose list decoding.
7. **The release guard is not wired into a consensus engine**; the harness does not use it.
8. **Liveness of collectors and kings.** Collectors, storage kings and level kings need their whole basis to answer (2D + 1 or D_c + 1 members). A silent member is blamed by the replay and the session re-runs; there is no re-run of one row with another basis.
9. **Worst-case re-runs** are as in the unpacked protocol (bounded by (f + 1)(f + 2) + 8 attempts). (Since 2026-12-22: at most f aborted sessions, each of which excludes a corrupt validator; §9.2.)
10. **Tests the rewrites dropped** that the mining lane lists (its K16) are not restored: beacon bootstrap, `Duplicate`/non-canonical release inputs, `Params::new` bounds, the negative control for precommit-carried shares.
11. **Width 16 / 256 for generation** is admitted by `with_widths` (every degree is still at most 2f) and would cut the row costs by a quarter; the defaults are the widths ember chose.

## 8. Commits and files

On branch `dev`, unsigned, not pushed:

| Commit | |
|---|---|
| `17b7f34` | challenge field GF(3329¹³) |
| `f06459b` | one step function per party; erasure before any share of the public key |
| `df3c784` | packed key generation and release of packed shares; `reduce_u32` |
| `5de1ac6` | adversarial tests of the packed protocol; late messages; attribution on 2f votes; session privacy after exclusions |
| `2989643` | release guard; bench for the packed protocol; release tie cases |
| `e40e5ec` | proactive refresh of packed shares; resharing of packed shares refused |
| `e213b6d` | the erasure rule as a round of its own, with its timing; dead-slot and evidence tests |
| (next) | this report, `docs/MPC_BENCH.md`, `docs/MPC_BENCH.txt` |

How to run: `cargo test --release -p pqtr-mpc --lib` (68 tests, under a minute); `cargo test --release -p pqtr-mpc --lib packed` for the packed ones; `cargo run --release -p pqtr-mpc --example mpc_bench -- --n 100 --packed --keys 96 --detail` for one session split by round.

Files:
- `crates/pqtr-mpc/src/packed.rs`: layout, dealing, a member's program, checks, opening.
- `crates/pqtr-mpc/src/gs.rs`: list decoder. `src/release.rs`: release of packed shares.
- `crates/pqtr-mpc/src/guard.rs`: release guard.
- `crates/pqtr-mpc/src/protocol.rs`: `Party::step`, `Plan::schedule`, `Net` (delivery, erasure), per-round traffic.
- `crates/pqtr-mpc/src/tests_packed.rs`: the tests of §3. `src/tests.rs`: erasure, late message, guard.
- `crates/pqtr-mpc/examples/mpc_bench.rs`; `docs/MPC_BENCH.txt`.
- Mutation runner and raw logs: outside the repository, in the lane's scratch directory.

## 9. After the cold audit (2026-12-22, lane `pk-fix`)

The packed mode had its first cold audit on 2026-12-22 (lane `pk-audit`: 1 P0, 4 P1, 6 P2). This section says what changed for each finding. Sections 0 to 8 are the builder's report as written; where a statement in them is no longer true it carries a pointer to here.

Tags as above. "The copy" is a private copy of the tree at commit `14dae8e` plus the two test files of `09c4178`, built in a target directory of its own; every test count, mutation result and measurement of this section was taken there or on the working tree at those commits.

### 9.0 Status

| Finding | Status | Where |
|---|---|---|
| P0-1 release blocked by silent plus wrong votes | Fixed. The decoder asks each multiplicity for the smallest agreement it can decode. | §9.1 |
| P1-1 f² aborted sessions for free | Fixed by a rule change: a missing message is asked for and answered on the chain inside the session. **No abort is free; at most f sessions are aborted.** | §9.2 |
| P1-2 a late honest validator is slashed and forces the fallback | Fixed. Missing posts of the output phase are listed as `absent`, not `slashed`; the claim check is decided by the members that take part in the opening. | §9.3 |
| P1-3 `pre_open_static` cannot be met as stated | Decided, not proved: the protocol is unchanged and the commitment is modelled as a programmable random oracle. | §2.3, §9.4 |
| P1-4 ten mutations the suite did not notice | The audit's tests are in the crate; all ten mutations now fail a test. | §9.5, §9.7 |
| P2-1 candidate dropped on a hidden wrong vote | Fixed: the hidden vote is corrected. What is left is bounded. | §9.1 |
| P2-2 limits and admitted widths | Fixed: `with_widths` asks the decoder's own parameter rule; limits restated; `Params::packed` covers every n. | §9.1 |
| P2-3 release with honest votes missing | Unchanged (open item 6). Measured in §9.8. | |
| P2-4 release guard truncates a damaged last record | Fixed: only a short tail is dropped. | §9.6 |
| P2-5 erasure in a deployment | Fixed: a party owns and erases its stored messages; refresh and resharing erase; session identifiers come from public data. | §9.6 |
| P2-6 what the measurements leave out | Measured: chain posts without a signature of their own, an aborted session, complaints, the fallback, the largest sender. | §9.8 |

### 9.1 Release (P0-1, P2-1, P2-2)

**P0-1.** `release.rs` asked the list decoder for agreement m − f whatever the votes were. Now `list_decode_columns` goes through the multiplicities 1, 2, … up to `MAX_MULTIPLICITY` = 24 and asks each for the smallest agreement that multiplicity can decode among the m votes present (`gs::smallest_agreement`), never less than m − f. The true codeword is found at the first multiplicity whose agreement the right votes reach.
- This is not the audit's three-line fix. That one asks once, for the smallest agreement that any multiplicity up to 24 can decode, so every release beyond the unique radius would run at a multiplicity near 24, and the work of a decoding grows with the fourth power of the multiplicity. Going up through the multiplicities costs what the votes at hand need: the audit's case (6 silent, 27 wrong at n = 100) decodes at multiplicity 2 in 1.8 ms [RAN].
- With every honest vote present, every split of the f corrupt validators into silent and wrong is decoded at the multiplicity that f wrong votes among all n need, or a smaller one [INFERRED: the agreement n − f is the same and fewer votes are present; RAN for all 34 splits at n = 100 and for two at n = 2000].

**P2-1.** The rows are now decoded from a candidate's agreeing votes within the unique radius of that set (`release::decode_agreeing`). A wrong vote that agrees with the true codeword in the one combination that is list decoded (probability 1/3329) is corrected and named like any other. The candidate is lost only if more such votes hide than half of what the agreeing set has beyond degree + 1; then fresh weights are drawn (eight draws per call).
- With all honest votes present the agreeing set has at least n − 2f − ℓ_s votes to spare: 26 at n = 100 and 540 at n = 2000, so 14 and 271 wrong votes would have to hide at once. Wrong votes do not hide independently. Corrupt voters whose errors are multiples of one vector all hide in a draw whose weights are orthogonal to that vector, which has probability 1/3329 (`parallel_errors_hide_together`, `parallel_errors_defeat_one_draw`). What holds against chosen votes: one draw loses the true candidate with probability at most e / ((a − d) · 3329), with e wrong block columns, a right votes and d = f + ℓ_s − 1 the degree of the stored blocks (`not_hid_prob`). That is at most 33 / (27 · 3329) < 3.7 · 10⁻⁴ at n = 100 and 666 / (540 · 3329) < 3.8 · 10⁻⁴ at n = 2000. A pass that takes no candidate is repeated with fresh weights, eight draws at each multiplicity that the right votes reach (`615b990`, `6f4ec59`, §13 of `pqtr-mpc-improve.md`), so a release with 2f + 1 right votes among the votes present fails with probability at most that bound to the eighth power: below 2⁻⁹¹ at both sizes (`release_fails_rarely_100`, `release_fails_rarely_2000`, `eight_draws_100`, `eight_draws_2000`). These are theorems of `isabelle/e2e/Release_Packed_Avail.thy` in the consensus-release proofs [machine-checked 2026-12-22 for weights that are uniform and independent between draws; the list decoder and the row decoder are stated assumptions; liveness only, soundness of a release does not depend on the draws]. Corrected 2026-12-22: this paragraph claimed C(e, 14) · 3329⁻¹⁴ < 10⁻³⁹ per draw, which assumes the wrong votes hide independently and is false against chosen votes.
- At the edge of what is decodable, where the agreeing set is exactly degree + 1 votes, a draw still fails with probability about e/3329, as before.

**P2-2.**
- `Params::with_widths` admits a stored width only if `gs_params(n, D_s, n − f, 24)` exists. (200, 24, 24) and (200, 32, 24) are refused [RAN].
- **These limits are not release conditions any more** (since f98527c a release needs 2f + 1 right votes: with f wrong votes that is all 100 voters, and 1,999 of 2,000). What a release tolerates, and the bound on hidden wrong votes that replaces the 10⁻³⁹ under P2-1 above, are in `pqtr-mpc-improve.md` §13.2. As written:
- **Limits, restated** (they were 95 and 1,891 in §5.4, from the inequality alone): with f wrong votes among the votes present, release needs **96 of 100 and 1,904 of 2,000** votes [RAN `stated_release_limits…`, from the decoder's rule]. These are limits of the parameter rule. Near them the time is the limit: 96 of 100 takes 1.6 s at multiplicity 11; at n = 2000, 1,952 votes take 39 s at multiplicity 5, and 1,904 would need multiplicity 24, which was not run (§9.8).
- `Params::packed(n)` now exists for every n from 4 to 3328: where slot points would meet member points (n ≥ 3074) it takes the next narrower width, down to the unpacked protocol at n = 3328. Default widths need multiplicity 4 at most [RAN for every n].

### 9.2 Aborts (P1-1): a missing message is answered on the chain

**The two rules the audit found were already the ones one would add.** A disputed pair already cost both members a strike with exclusion above the corrupt bound, and the pair's link was already relayed on the chain in the next attempt. Under exactly those rules a corrupt party gets one free abort for each fresh link it withholds on, up to the bound: f². Counting more cleverly (which parties are in every small enough cover of the pairs) only brings that to about (f + 1)²/4. A free abort exists as long as a withheld message ends the session without blame.

**The rule now** (the audit's first proposal):
1. Every party knows from whom it must hear in each point-to-point round: `Plan::expects(round, from, to)` is a public function of the plan.
2. After each point-to-point round comes a chain slot `Round::Complain(i)`: a party posts the senders whose message it expected on a direct link and does not hold in readable form. If nobody complains, nothing is posted.
3. If anybody complained, a slot `Round::Answer(i)` follows: each sender named posts that message (with its Merkle path) on the chain. The recipient, and later the replay, read the answer and nothing else for that link.
4. A complaint left unanswered blames the sender from the chain alone (`AbortReason::Unanswered`); no replay is needed.
5. In the replay, a message that only its sender presents now blames the **recipient**: it did not complain when the message was due, so it held a readable copy, and an honest party presents what it held.
6. The two members of a complaint are a pair as before: their link goes over the chain in later sessions of the run, and a party in pairs with more parties than could be corrupt is excluded.

**The bound.** Every aborted session blames at least one party, and only corrupt parties are blamed. So corrupt parties abort **at most f sessions**, each at the price of one validator excluded and listed. There are 0 free aborts. (The one abort without blame is a session with too few usable rows: probability below 2⁻¹⁶⁰ per session, not in the adversary's hands.) The attempt budget in `run_with_elimination` is f + 1 + 8; it was (f + 1)(f + 2) + 8.
- [RAN] `a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session`, n = 10, f = 3: the audit's nine withheld deals, answered, give one attempt, nine pairs and nobody excluded (they gave nine aborted sessions). With one complaint left unanswered per session: three aborted sessions, each blames one corrupt party, and the fourth completes.
- [RAN] The fuzz tests now also make corrupt parties complain falsely (about expected and unexpected senders) and withhold or alter answers. Six runs of the three fuzz tests after the suite (each run: 58 sessions; 54 to 59 aborted attempts in the 24 sessions with late parties): only corrupt parties blamed or excluded, never more than f aborted sessions in a run.

**What it costs.**
- **One more chain slot after each point-to-point round**, empty unless somebody complains: 2 slots unpacked (8 → 10 rounds), **11 packed (23 → 34 rounds)** [RAN]. No bytes in an honest session: sent bytes and chain bytes at n = 100 are those of §5.1 to the byte (§9.8).
- A withheld deal at n = 100, 96 keys: 2 B of complaint and 547 B of answer on the chain, no re-run [RAN].
- **False complaints are free until the pair count excludes.** One corrupt validator that complains about f senders in every round puts 39 kB (96 keys) to 58 kB (12 keys) on the chain per session at n = 100 [RAN], against 81 MB for one aborted session of 96 keys before. All f corrupt validators doing so stay within f² pairs. A party with more than (corrupt bound) pairs is excluded from the next session of the run [RAN `a_party_that_complains_about_more_than_could_be_corrupt_is_excluded`]; within one completed session it only shows in `RunReport::pairs`.
- **Pairs are kept per run** (`run_with_elimination`), as before. A deployment has to keep them across sessions, or each new session starts the count again.

**What went away.** "Disputed pair, no blame" no longer comes out of a replay. The rule that a message arriving after its round is dropped is gone too: after a complaint both the recipient and the replay read the answer, whatever arrives later (`regression_message_delivered_after_its_round…`, three variants). Mutation 25 of §4 mutated that rule and has no successor.

**For the proof lanes** [READ their reports; nothing rebuilt]: `Abort_Blame.thy` proves "an abort names a corrupt party or a disputed pair with a corrupt member". The code now gives the stronger first disjunct alone, by a different rule (5 above) and a new premise (`expects` is exactly what honest programs send: `expected_messages_are_exactly_those_of_the_honest_programs` [RAN], not proved). `Dispute.thy` and `Replay_Read.thy` model the old reading rule and need the complaint and the answer added.

### 9.3 Late is not slashed (P1-2)

- **`RunReport::absent`** lists the parties that posted nothing where a post was due in the output phase. `RunReport::slashed` now holds only what the chain shows to be wrong: blame from an aborted attempt, wrong output shares (unpacked), an opening that is not the committed one, a coin reveal that does not open its commitment, a claim value its own opening does not give, a king's post that is not t̂. A validator that finality reached later than Δ is in `absent`; so is one that stays silent. The two cannot be told apart, which is the reason neither is evidence.
- **The members of the opening** (packed) are those that posted a round root in `OSend`. A party sends its opening, and so posts that root, only after it has erased; the round is over before the king posts. The coin of the claim check is commit-reveal over those members, and the claim is confirmed by their posts. A late party is not among them, so it no longer sends everybody's openings to the chain [RAN: `a_party_that_has_not_erased_by_delta_is_not_relied_on`, three cases; the fallback runs only in the one where the king itself is late].
- **The coin cannot be ground** as before: the set is fixed before the king posts, and every member of it has to reveal. A member that took part and then withholds its reveal still forces the fallback (the coin cannot be taken from a subset). That is listed as `absent` and costs it nothing; the fallback costs the session 9.7 kB per key on the chain at n = 100 [RAN §9.8]. This is the remaining free cost of the output phase (§9.9, item 2).
- **The claim is accepted only if at most t members are missing from the opening** (t the session's corrupt bound). While corrupt and late members together are at most t, at least m − t > D_c honest members take part and their posts fix the claim polynomial [INFERRED]. With more missing, the session goes to the fallback, which reads only authentic openings. No test exercises that guard (§9.7, N15).
- **The erasure order is unchanged**: nothing of t̂ leaves a party that has not erased, and the opening starts Δ after the check round is final. A late party still counts, for that session, among the parties the adversary may hold. Late and corrupt parties together must stay within f, as before.
- **Not changed: the abortable phase.** A missing coin reveal, a missing dispute reveal and an unanswered complaint still exclude *and* list as slashed, as blame always did. Under a violated round bound these are omissions too. Excluding is needed for progress; whether they should count as slashable evidence is the same question as above and is ember's to decide (§9.9, item 1).

### 9.4 The opening commitment (P1-3)

Written into §2.3. In short: the hash commitment to the t̂ shares has to precede coin 0, or a party could fit wrong shares to its fingerprint; so the simulator cannot make it after the switch of keys. The protocol stays as it is, and the commitment is modelled as a random oracle that the simulator programs at the honest parties' commitments. Nothing is proved.

### 9.5 The audit's tests (P1-4)

`src/tests_audit.rs`: the audit's ten tests of the packed checks, each of which fails under one of its mutations and under no other of them [RAN §9.7], its cross-tile test, its fuzz with late parties (24 sessions per run; it ran 90), and the tests of this section. The helpers of `tests_packed.rs` they use are `pub(crate)`. The audit's two tests of behaviour that changed were rewritten to the new rules: free aborts (§9.2) and the withheld king's return (answered, or blamed).

### 9.6 Guard and erasure (P2-4, P2-5)

- **Guard.** `ReleaseGuard::open` drops only a short tail (fewer than 96 bytes after the last whole record). A record of full length that fails its checksum stops signing, the last one included. On a file system that can show a file at its new length before the data of an append is written, a crash during an append now stops the validator until an operator has looked; that is the safe side, and it is a cost in availability.
- **A party owns what it stores.** `Party` holds its inbox and outbox (`receive`, `committed`), runs on them (`step_stored`), publishes them in a dispute (`dispute_reveal`) and erases them in `Party::erase`. The harness keeps copies only of what corrupt parties know, for the adversary. `AdvCtx::inboxes` and `sent` therefore show corrupt parties' messages only; what an honest party holds is seen by size, in `footprints`, read from the party (`Footprint` has `opening_in` and `opening_out` for the messages of the opening).
- **Refresh and resharing erase.** After their checks every party keeps its rows of the masks and erases the rest (`Round::Erase`). A resharing waits Δ like key generation: `W = X + M` leaves only an old holder that has erased.
- **Session identifiers are public.** `Params::generate_keys_in(context, …)` takes a public value that the chain fixes for the session; identifiers are `keygen_session(context, seeds, attempt)`. `KeyPool::generate` uses the beacon value and the slots; refresh and resharing use the pool's root and a counter. `generate_keys` (tests, bench) draws a random context in place of a chain.

### 9.7 Tests and mutations

**Suite** [RAN, in the copy]: `cargo test --release -p pqtr-mpc --lib`, **90 tests, all pass**, about 10 s. (68 before; 22 more: 21 in `tests_audit.rs` and one in `gs.rs`. One test of `tests.rs` was replaced under a new name.) The full suite was also run once on the working tree at `14dae8e` (90 passed) [RAN]. After `09c4178` the working tree held another lane's unfinished change to this crate, so the last runs are in the copy.

New tests, beyond the audit's:

| Test | What it shows |
|---|---|
| `release_with_every_honest_vote_succeeds_however_the_corrupt_divide` | The audit's P0 case; all 34 splits of f = 33 into silent and wrong at n = 100; five splits below f; wrong votes on a codeword of their own. Exactly the wrong voters are named. |
| `release_at_n_2000_against_f_wrong_votes_and_against_silent_plus_wrong` | n = 2000, trusted-dealer shares: 666 wrong; 110 silent and 556 wrong (inside the old window). 2.1 s and 0.5 s. |
| `a_wrong_column_hidden_in_the_decoded_combination_is_corrected` | P2-1 |
| `stated_release_limits_and_admitted_widths_are_the_decoders` | 96 and 1,904; the two refused width pairs; default widths for every n, multiplicity ≤ 4 |
| `smallest_agreement_is_the_threshold_of_gs_params` (`gs`) | the schedule's building block |
| `a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session` | §9.2, the bound |
| `a_party_that_complains_about_more_than_could_be_corrupt_is_excluded` | pair count; a complaint about a message nobody sends counts for nothing |
| `a_king_that_withholds_a_return_answers_on_the_chain_or_is_blamed` | the same in a packed round |
| `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_blamed` (`tests`) | replaces `hidden_message_creates_disputed_pair_not_blame` |
| `expected_messages_are_exactly_those_of_the_honest_programs` | `Plan::expects` against honest sessions of every kind |
| `refresh_and_resharing_erase_and_session_identifiers_are_public` | P2-5 |
| `a_party_that_has_not_erased_by_delta_is_not_relied_on`, `claim_check_deviations…` (extended) | absent against slashed; no fallback for a late party |

**Mutations** [RAN, in the copy: each applied alone, then the whole lib suite]. 66 in all: the builder's 33 of §4 less number 25 (its rule is gone), the audit's 14, and 20 for this lane's changes.

| # | Mutation | Failing tests (up to four) |
|---|---|---|
| B01 | coin 0 is a public function of the session | `a_party_that_complains_about_more_than_could_be_corrupt_is_excluded`, `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance` |
| B02 | the coins of the compression levels are public functions of the session | `wrong_square_hidden_in_the_compression_needs_the_coin_in_advance` |
| B03 | the coin of the claim check is a public function of the session | `audit_fallback_ignores_an_opening_that_is_not_the_committed_one`, `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators`, `lying_king_is_replaced_by_the_chain_and_the_key_does_not_change` |
| B04 | t-hat is opened without re-randomising | `off_polynomial_re_randomiser_is_caught_before_t_hat_is_visible`, `products_with_public_interpolants_leak_and_t_hat_is_re_randomised` |
| B05 | square shares are sent unmasked | `mask_with_a_nonzero_slot_is_caught_without_a_mask_check`, `square_shares_to_a_corrupt_collector_are_masked` |
| B06 | check of the degree of U and C skipped | `collector_deviations_are_caught` |
| B07 | check of U C on the slots skipped | `audit_cancelling_root_product_errors_are_caught`, `collector_deviations_are_caught` |
| B08 | C = 0 on dead slots not checked | `collector_deviations_are_caught` |
| B09 | square check: product of the openings not compared | `audit_cancelling_square_errors_are_caught`, `audit_wrong_spare_square_is_caught`, `collector_deviations_are_caught`, `error_inside_the_square_checks_own_products_is_caught` and 3 more |
| B10 | storage check skipped | `audit_cross_column_cancellation_is_caught`, `audit_cross_row_cancellation_in_a_tile_is_caught`, `audit_cross_tile_cancellation_is_caught`, `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance` and 1 more |
| B11 | storage check: reduced rows not compared with the rows | `audit_cross_row_cancellation_in_a_tile_is_caught`, `audit_cross_tile_cancellation_is_caught`, `storage_step_deviations_are_caught` |
| B12 | storage check: columns not compared with the rows | `audit_cross_column_cancellation_is_caught`, `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance`, `storage_step_deviations_are_caught` |
| B13 | fingerprint check skipped | `off_polynomial_re_randomiser_is_caught_before_t_hat_is_visible`, `wrong_commitment_is_caught_before_t_hat_or_dropped_at_the_opening` |
| B14 | an opening is accepted without its hash commitment | `withheld_or_wrong_openings_do_not_stop_or_change_the_key` |
| B15 | an opening is accepted without its fingerprint | `audit_cancelling_shift_of_committed_t_hat_is_dropped`, `wrong_commitment_is_caught_before_t_hat_or_dropped_at_the_opening` |
| B16 | the king's claim is accepted without the claim check | `lying_king_is_replaced_by_the_chain_and_the_key_does_not_change` |
| B17 | a polynomial of any degree is read as evidence | `a_degree_2d_opening_is_forgeable_and_is_refused_as_evidence` |
| B18 | the fingerprint is posted without its blind | `a_king_that_withholds_a_return_answers_on_the_chain_or_is_blamed`, `a_party_that_complains_about_more_than_could_be_corrupt_is_excluded`, `a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session`, `a_wrong_column_hidden_in_the_decoded_combination_is_corrected` and 35 more |
| B19 | the storage openings are posted without their blind tile | `check_openings_are_blinded` |
| B20 | dead slots are not refilled | `a_dead_slot_takes_the_bit_of_its_spare_row` |
| B21 | session privacy falls with the corrupt bound below ell - 1 | `a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session`, `audit_fuzz_with_late_parties`, `packed_fuzz_arbitrary_deviations_never_blame_honest`, `session_of_the_honest_rest_after_exclusions_passes_its_checks` |
| B22 | the seed survives the erasure step | `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible`, `refresh_and_resharing_erase_and_session_identifiers_are_public`, `a_party_that_has_not_erased_by_delta_is_not_relied_on`, `packed_parties_erase_before_anything_of_t_hat_leaves_them` |
| B23 | the extracted rows survive the erasure step | `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible`, `refresh_and_resharing_erase_and_session_identifiers_are_public`, `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| B24 | a party that has not erased takes part in the opening | `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| B26 | release lists wrong votes without 2f agreeing votes | `few_votes_never_attribute_an_honest_voter` |
| B27 | release: a list-decoded candidate is taken without KeyValid | `packed_release_corrects_f_wrong_votes_and_names_only_them` |
| B28 | release: a unique decoding of packed votes is taken without KeyValid | `packed_release_corrects_f_wrong_votes_and_names_only_them` |
| B29 | evidence accepts witnesses that are not on one polynomial | `packed_evidence_cannot_frame_an_honest_validator` |
| B30 | the release guard does not refuse a second outcome at a height | `release_guard_releases_one_outcome_per_round_across_restarts` |
| B31 | the release guard forgets its log at a restart | `release_guard_releases_one_outcome_per_round_across_restarts` |
| B32 | a packed zero sharing is checked at slot 0 only | `packed_refresh_keeps_keys_and_needs_zero_on_every_slot` |
| B33 | reduce_u32 with the unfolded product (wrapping) | **none** |
| A01 | square weights gamma all 1 | `audit_cancelling_square_errors_are_caught` |
| A02 | spare rows left out of the square check | `audit_wrong_spare_square_is_caught` |
| A03 | public-data weights g all 1 | `audit_cancelling_root_product_errors_are_caught` |
| A04 | storage weights theta (rows of a tile) all 1 | `audit_cross_row_cancellation_in_a_tile_is_caught` |
| A05 | storage weights psi (keys) all 1 | `audit_cross_column_cancellation_is_caught` |
| A06 | fingerprint weights eta all 1 | `audit_cancelling_shift_of_committed_t_hat_is_dropped` |
| A07 | stored columns read at the honest-fixed degree, not Ds | `audit_stored_column_above_its_degree_is_caught` |
| A08 | the fallback accepts an opening that is not the committed one | `audit_fallback_ignores_an_opening_that_is_not_the_committed_one` |
| A09 | square masks of degree 0 | `audit_square_masks_are_of_full_degree` |
| A10 | re-randomisers of t-hat of degree 0 | `audit_re_randomisers_are_of_full_degree` |
| A11 | storage weights tau (tiles) all 1 | `audit_cross_tile_cancellation_is_caught`, `kernel_shift_of_the_stored_columns_needs_the_coin_in_advance` |
| A12 | claim weights all 1 | `lying_king_is_replaced_by_the_chain_and_the_key_does_not_change` |
| A13 | the complaint flag is ignored in the packed check | **none** |
| A14 | the claim coin is revealed without having erased | `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| N01 | release asks only for agreement m - f | `release_at_n_2000_against_f_wrong_votes_and_against_silent_plus_wrong`, `release_with_every_honest_vote_succeeds_however_the_corrupt_divide` |
| N02 | a candidate with a hidden wrong column is dropped | `a_wrong_column_hidden_in_the_decoded_combination_is_corrected` |
| N03 | with_widths admits by the inequality, not by the decoder | `stated_release_limits_and_admitted_widths_are_the_decoders` |
| N04 | Params::packed gives up where slot points meet member points | `stated_release_limits_and_admitted_widths_are_the_decoders` |
| N05 | the release guard drops a damaged last record of full length | `release_guard_releases_one_outcome_per_round_across_restarts` |
| N06 | an unanswered complaint blames nobody | `regression_message_delivered_after_its_round_never_blames_the_recipient`, `round_root_without_a_valid_signature_silences_its_sender`, `a_king_that_withholds_a_return_answers_on_the_chain_or_is_blamed`, `a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session` |
| N07 | a recipient that hides a message without complaining is not blamed (the old pair rule) | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_blamed` |
| N08 | the recipient does not read the answer to its complaint | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_blamed`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, `a_king_that_withholds_a_return_answers_on_the_chain_or_is_blamed`, `a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session` |
| N09 | a complaint about a message nobody is to send counts | `fuzz_arbitrary_deviations_never_blame_honest`, `a_party_that_complains_about_more_than_could_be_corrupt_is_excluded`, `audit_fuzz_with_late_parties`, `packed_fuzz_arbitrary_deviations_never_blame_honest` |
| N10 | honest parties do not complain | `regression_message_delivered_after_its_round_never_blames_the_recipient`, `regression_unreadable_relay_never_blames_honest_recipient`, `round_root_without_a_valid_signature_silences_its_sender`, `a_king_that_withholds_a_return_answers_on_the_chain_or_is_blamed` and 1 more |
| N11 | a message is expected that nobody sends (collectors' roots to nobody) | `expected_messages_are_exactly_those_of_the_honest_programs` |
| N12 | members that took no part in the opening are slashed | `audit_fuzz_with_late_parties`, `a_party_that_has_not_erased_by_delta_is_not_relied_on`, `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators` |
| N13 | unpacked: a missing output post is slashed | `regression_no_rerun_after_t_hat_is_visible`, `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| N14 | the claim coin needs every member's reveal (a late member forces the fallback) | `a_party_that_has_not_erased_by_delta_is_not_relied_on`, `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators` |
| N15 | the claim is accepted with more than t members missing | **none** |
| N16 | fallback: a withheld coin is slashed | `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators` |
| N17 | stored messages survive the erasure step | `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible`, `refresh_and_resharing_erase_and_session_identifiers_are_public`, `packed_parties_erase_before_anything_of_t_hat_leaves_them` |
| N18 | refresh and resharing sessions do not erase | `refresh_and_resharing_erase_and_session_identifiers_are_public` |
| N19 | the session identifier ignores its context | `refresh_and_resharing_erase_and_session_identifiers_are_public` |
| N20 | an answer is read without checking that it opens under the sender's root | `regression_non_canonical_field_elements_are_rejected`, `round_root_without_a_valid_signature_silences_its_sender` |

- **63 of 66 fail at least one test.** The unmutated copy passed all 90 before each batch.
- **The audit's ten (A01 to A10)** each fail the test the audit wrote for them, and none of the 68 earlier tests. A11 and A12 were already caught.
- **Three pass every test:**
  - **B33** is not a mutant in a release build, as in §4.
  - **A13** (the complaint flag is ignored in the packed check). The audit read it as harmless: a missing or malformed message is read as zeros and fails a check anyway. With §9.2 a missing message is answered on the chain before it is read, so the flag now covers only a message of the wrong length, which fails a check as well. No test tells the flag from its absence.
  - **N15** (the claim is accepted with more than t members missing from the opening). Inside the model the bound always holds, so nothing can fail. Outside it (more late parties than the model allows) this is what sends the session to the fallback. **No test: open** (§9.9, item 3).
- **B25 is gone** with its rule (§9.2).
- A14 (the claim coin is revealed without having erased) passed every test in the audit's runs; it now fails `a_party_that_has_not_erased_by_delta_is_not_relied_on`, which counts the coin reveals of late parties too.
- 17 ran in a first batch, 48 in a second (I stopped the first run by mistake and restarted it for the rest), both on the workstation; the last one (N20) ran on a remote build box when the workstation got too loaded, with 90 tests counted in its output.


### 9.8 Measurements

Raw output: `docs/MPC_BENCH.txt` (regenerated for everything below; the n = 2000 sessions of §5.3 were not run again and are kept at the end of that file as they were). Taken at commit `14dae8e` on a machine that was running other builds: byte counts are exact, times are upper bounds.

**Honest sessions are unchanged in bytes** [RAN]: n = 100, 12 keys: 9,370.4 B sent per validator per key, 193,453 B of chain per key; 96 keys: 4,513.8 B and 25,260 B. What changed is the number of rounds (34 packed, 10 unpacked).

**What a clean session leaves out** (audit §4), n = 100, default widths [RAN `mpc_bench --detail`, `--cheat`, `--withhold`, `--fallback`]:

| | 12 keys | 96 keys |
|---|---:|---:|
| sent per validator per key, clean session | 9,370 B | 4,514 B |
| largest sender, per key | 18,194 B (1.9 times the mean) | 12,385 B (2.7 times) |
| chain posts of a session | 673 signed roots, 817 others | the same |
| if each of the 817 others carried an ML-DSA-65 signature of its own | + 2,253 B sent per validator per key; + 225 kB of chain per key | + 282 B; + 28.2 kB |
| one aborted session (a wrong dealt share) and its re-run: chain in all | 22.3 MB, of which dispute reveals 18.1 MB | 85.4 MB, of which 81.1 MB |
| the same, sent per validator per key over both attempts | 33,247 B | 17,269 B |
| a withheld deal, answered: complaint + answer on the chain | 2 B + 301 B | 2 B + 547 B |
| one validator complaining about f senders in every round: complaints + answers | 726 B + 58.4 kB | 726 B + 38.9 kB |
| the fallback (one validator withholds its coin of the claim check): openings on the chain | 120.5 kB = 10.0 kB per key | 926.9 kB = 9.7 kB per key |

- The first three rows were in §5; they are repeated because the headline of §0 gives the mean only. At n = 2000 the largest sender is 10 times the mean (§5.3).
- An aborted session is no longer free (§9.2): each costs the adversary a validator, and there are at most f.
- Latency is not a byte count: 34 chain rounds and the wait Δ. Not measured.

**Release** [RAN `mpc_bench --release`], one key shared by a trusted dealer, f = 33 of n = 100 and 666 of 2,000:

| n | silent | wrong | votes | right votes | decoded | time | outcome |
|---:|---:|---:|---:|---:|---|---:|---|
| 100 | 0 | 33 | 100 | 67 | multiplicity 3 | 5.6 ms | released, 33 named |
| 100 | 5 | 28 | 95 | 67 | multiplicity 2 | 1.8 ms | released, 28 named |
| 100 | 11 to 33 | 22 to 0 | 89 to 67 | 67 | unique | < 1 ms | released, all wrong named |
| 100 | 0 | 33 | 99 | 66 | multiplicity 4 | 21 ms | released, 33 named |
| 100 | 0 | 33 | 98 | 65 | multiplicity 5 | 45 ms | released, nobody named (65 < 2f) |
| 100 | 0 | 33 | 96 | 63 | multiplicity 11 | 1.6 s | released, nobody named |
| 100 | 0 | 33 | 95 | 62 | none up to 24 | 0.3 s | `Uncorrectable` |
| 2000 | 0 | 666 | 2,000 | 1,334 | multiplicity 3 | 4.7 s | released, 666 named |
| 2000 | 111 | 555 | 1,889 | 1,334 | multiplicity 2 | 1.8 s | released, 555 named |
| 2000 | 222 to 666 | 444 to 0 | 1,778 to 1,334 | 1,334 | unique | 0.1 to 0.4 s | released, all wrong named |
| 2000 | 0 | 666 | 1,976 | 1,310 | multiplicity 4 | 14 s | released, nobody named |
| 2000 | 0 | 666 | 1,952 | 1,286 | multiplicity 5 | 39 s | released, nobody named |
| 2000 | 0 | 666 | 1,904 | 1,238 | multiplicity 24 | not run | |

- With honest votes missing and all f corrupt votes wrong (the last rows of each size; P2-3, open item 6), release works down to the stated limits in principle, and the time is what limits it in practice. I stopped the n = 2000 run after the row with 1,952 votes; by the fourth-power rule the row with 1,904 would take hours [INFERRED].
- A failed release costs as much as the last multiplicity that reaches a new agreement (0.3 s at n = 100). At n = 2000 a release with too few right votes can run long before it fails; a caller that expects more votes should wait for them rather than retry. Not measured.

### 9.9 Open after this lane

1. **Omissions in the abortable phase are still listed as slashed** (§9.3, last point). Decision for ember.
2. **A member of the opening that goes silent forces the fallback for free** (9.7 kB per key at n = 100), since silence is no evidence. A second king, or a second coin among those that remain, would bound it; not built (open item 4 of §7).
3. **The guard on the claim** (at most t members missing from the opening) has no test (mutation N15). It matters only when more parties are late than the model allows; there it is what sends the session to the fallback instead of trusting a claim that corrupt members could fit.
4. **Eleven more chain slots per packed session.** Complaints could share the chain slot of the next round where that round posts anyway; not done.
5. **Pairs are per run**, not per deployment (§9.2).
6. **The Isabelle theories of the dispute rules** model the rules before §9.2.
7. **The paper** (`papers/threshold-mlkem`) describes the release as the audit found it ("had not landed in the crate"). It landed in `7fff85e`.
8. **n = 2000 key generation was not run again.** Its honest-run bytes follow the same code paths that give identical bytes at n = 100.
9. **Another lane changed this crate while this report was written** (z from shared randomness: stored and released shares grow by 34 elements, and a release then needs 2f + 1 agreeing votes). Vote sizes, the "nobody named" rows of §9.8 and the tables of `docs/MPC_BENCH.md` describe the tree before that change.

### 9.10 Commits and files of this section

| Commit | |
|---|---|
| `7fff85e` | release decoder, admitted widths, `Params::packed`; `tests_audit.rs` |
| `77173b5` | release guard |
| `14dae8e` | complaints and answers; absent against slashed; parties own their messages; refresh and resharing erase; public session identifiers; bench modes |
| `09c4178` | the fuzzer complains and tampers with answers |
| (next) | this section, `docs/MPC_BENCH.md`, `docs/MPC_BENCH.txt` |

The three changes of `14dae8e` share the session driver (`protocol.rs`: `Net`, `run_session`) and could not be committed apart.

How to run: as in §8; `mpc_bench -- --n 100 --packed --keys 96 --cheat --withhold --fallback` for the deviations of §9.8, `mpc_bench -- --n 100 --release` for the release table.
