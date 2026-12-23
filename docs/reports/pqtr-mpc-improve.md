# pqtr-mpc improve: pairwise square masks, restored tests, and the packing choice

2026-12-21. This lane took over from the Carbon lane, which ran out of quota after writing `docs/mpc-design-alternatives.md` and about 4,600 lines of uncompiled code. Tags: [READ] file or section, [RAN] command and output, [INFERRED] reasoning only.

## 0. Status

**Done and committed.**
1. Three tests that the rewrite to the message-passing protocol (`7f1dcab`) had dropped are back, against the current protocol, with mutation runs (§2).
2. D1: square shares are masked by pairwise mask streams, and only a basis of 2f + 1 members sends them. Generation costs **21.5 kB per validator per key** in a batch of 8 (23.3 kB for a single key at n = 100), down from 38.1–38.6 kB. No new assumption, no packing (§3). [RAN]
3. A defect in how relayed messages were read, found by the Isabelle model of `resolve_dispute`, is fixed, with two more of the same kind found while fixing it (§7). [RAN]
4. Validator vote signatures are ML-DSA-65 through `pqtr-core::sig`. The hash-based one-time signer, whose leaf counter lived in memory, is deleted (§8). [RAN]
5. The keyed-hash stand-in for message signatures is gone. Each party signs one Merkle root per round with ML-DSA-65 and each message carries its path (§9). This costs 10.3 kB per validator per session at n = 16 and 44.8 kB at n = 100, whatever the number of keys in the session. [RAN]
6. `cargo test --release -p pqtr-mpc --lib`: 32 passed, 0 failed. [RAN]

Current cost of generation, with everything counted: **22.8 kB per validator per key at n = 16 and 27.1 kB at n = 100 in a batch of 8; 32.3 kB and 68.1 kB for a session with a single key.** [RAN]

**Not built: packing.** The architecture is ember's choice. §5 compares the two candidates, P1 (pack inside one key) and P2 (pack across keys, then transpose). Its main finding is that three mechanisms are needed by *both* and are larger than the difference between them:
- a square check that opens nothing above degree 2f (the present check is forgeable for any packing width ≥ 2, [RAN] §5.1);
- a masked, committed opening of the public key;
- per-share anchors for release (Reed–Solomon decoding no longer covers f wrong votes).

**Not started:** opening only disputed slots in a dispute, the parallel runner and the n = 2000 run, a privacy threshold above f, fewer worst-case re-runs (§4).

**The question in the brief** ("with packing back, can f adversaries get an honest validator blamed, bind a padding slot to a non-zero value, or make ek and the stored dk shares diverge?") has no test to show yet, because packing is not back. §6 says what each architecture must do for each part.

## 1. What was inherited

- Carbon's uncommitted code (`signer.rs` new; `protocol.rs`, `release.rs`, `sharing.rs` rewritten) did not compile: 37 errors, in the files it had not yet adapted [RAN `cargo check -p pqtr-mpc --tests`]. Its transcript shows the 4,500-line `protocol.rs` was written in one step and the crate was compiled only once, after the `Cargo.toml` edit [READ transcript steps 106–138]. I did not keep it. The files and the diff are saved outside the repository, next to the lane's transcript; the working tree was restored to `7f1dcab` plus the later commits of the other lanes.
- Carbon's design document chose P2. As written, P2 opens the packed public key with no mask (a mask appears only in its higher-privacy mode) [READ `docs/mpc-design-alternatives.md` §2.3, §3.3]; §5.1 shows what an unmasked opening gives away. I did not audit the uncommitted code for it.
- The shared ML-DSA-65 wrapper in `pqtr-core` (`sig.rs`) exists and is not yet used by this crate.

## 2. Restored tests

`7f1dcab` removed three tests that existed at `42142b5` and cut the chi-square test from 128 keys to 6. Equivalents against the present protocol (`crates/pqtr-mpc/src/tests.rs`):

| Test | What it asserts |
|---|---|
| `cbd2_distribution_and_e_equals_s_mutant_caught` | 128 generated keys pass a distribution audit: support [−2, 2]; CBD₂ marginals {1, 4, 6, 4, 1}/16 for s and for e separately; s and e uncorrelated; no key recoverable from ek under e = ±s. A hand-built key with e = s, which libcrux and `KeyValid` both accept, fails the audit, and the public key alone returns its s. |
| `privacy_f_shares_reveal_nothing_and_zero_randomizer_mutant_fails` | For n ∈ {7, 16, 31} and three coalitions each: the map from the dealer's randomizer to any f shares has rank exactly f (so f shares are uniform for every secret), and f + 1 shares leave no freedom. The protocol's own dealer program (`Party::deal`) produces polynomials of full degree whose shares differ across seeds. A zeroed randomizer fails. |
| `transcript_independence_and_unmasked_mutants_caught` | (1) In a real run, two corrupt collectors record every square message honest members send them. Divided by the public Lagrange coefficient, 45–55 % of the 6,000+ values must be quadratic non-residues; without the mask all are squares. (2) With every seed known to the test: the masks of a basis are non-zero, sum to zero, and the collector's sum is x(0)²; only the basis sends; the mask stream is the same for both members of a pair and differs per collector and per pair; each of the three check openings differs from the unblinded combination by a blind of the right degree with the right kind of secret. |
| `pairwise_mask_deviations_are_blamed_on_the_deviator` (new with D1) | A corrupt basis member shifts one square message, or sends a pair seed that differs from its own program's. Either way the square check fails, the replay blames exactly that member, and the re-run gives a valid key. |

### Mutation runs

Each mutation was applied alone to `src/protocol.rs`, followed by the whole lib suite, and the file was restored [RAN; script outside the repository].

Against the protocol of `7f1dcab` (dealt square masks), 24 tests:

| Mutation | Failing tests |
|---|---|
| square mask removed (`x*x + o` → `x*x`) | `transcript_independence…` |
| e derived from the bits of s | `cbd2_distribution…` |
| dealer randomizer zeroed | `privacy_f_shares…`, `transcript_independence…`, `proactive_refresh…` |
| blind removed from check openings | `transcript_independence…`, `reshare_check_opening_is_blinded`, and 3 others |
| blind removed from the square check (C3) only | `transcript_independence…` (**no test caught this before**) |

Against the D1 protocol, 25 tests:

| Mutation | Failing tests |
|---|---|
| pairwise mask not applied | `transcript_independence…`, `pairwise_mask_deviations…` |
| mask stream identical for all collectors | `transcript_independence…` |
| both members of a pair add the mask (no cancellation) | 19 tests (every key generation fails its square check) |
| a received pair seed is ignored | 19 tests |
| square check skipped | `regression_kernel_shift…`, `pairwise_mask_deviations…`, `fuzz…` |
| session removed from the mask stream label | none |

The last line found a redundant input: the pair seed is already fresh per session, so binding the stream to the session did nothing. I removed it and documented why.

A note on method: restoring a file with its old modification time makes cargo reuse the mutant's binary. One suite run failed for that reason before I noticed; the restore step now touches the file. The mutation results themselves are not affected, since each mutant is written with a fresh time.

## 3. D1: pairwise masks for the square shares

**Source.** `docs/hss-pcf-research-note.md` §4.3 [READ].

**Before.** For each bit candidate x (degree f), every validator sent x_i² + o_i to the row's collector, where o is a dealt, checked degree-2f sharing of zero. The collector interpolated at 0 from the first 2f + 1 members. Cost per bit: 1.5 elements to deal x, 1.5 to deal o, 1 for the square share.

**Now** (`protocol.rs`: `Party::squares`, `Party::announce`, `Plan::square_basis`, `Tape::pair_mask`):
- With its deal, the chooser of each unordered pair sends the other member a 22-element seed (257 bits). The chooser alternates with the parity of the two indices so the load is even.
- The collector with member index k has the basis of the 2f + 1 members starting at k. Member i of that basis sends, for each of the collector's rows, λ_i·x_i² + z_i. λ_i is its Lagrange coefficient at 0. z_i is the sum over the other basis members j of a value from the pair's stream for this collector, added if i < j and subtracted otherwise.
- The collector posts the plain sum of the 2f + 1 messages, which is x(0)².
- The dealt degree-2f family shrinks to 22 rows per session: its own blind and the blind of the square check.
- Checks, coins, dispute and output are unchanged.

**Why the masks hide the shares** [INFERRED].
- A basis has at least f + 1 honest members. Every pair of honest members shares a seed the adversary never sees: it travels inside the chooser's deal, on the same private channel as the shares.
- Under the assumption that SHAKE256 keyed with the seed is a pseudorandom function (already assumed for the coins and tapes), the honest members' masks are a uniform additive sharing of zero plus terms the adversary knows.
- So the honest messages are uniform subject to their sum, and the sum is y minus the corrupt members' own terms. y is public in any case.
- A disputed pair's seed is relayed on the chain. One of its members is corrupt, so the adversary knew it.
- A dispute publishes the seeds of the discarded session only. Seeds are per session.

**Why soundness is unchanged** [INFERRED]. A wrong mask is a wrong square message. The square check (blinded, degree 2f, coin after the announcement) fails unless every announced y equals x(0)², and the replay recomputes each member's masks from its own tape and the seeds in its presented deals. An honest member that used the seed it received is never blamed; the sender whose deal differs from its program is.

**Measured** [RAN `cargo run --release -p pqtr-mpc --example mpc_bench`, at commit `5e6e557`; the current figures, with real signatures, are in §9]. Bytes are payload (12-bit field elements, 17-byte extension elements, 32-byte hashes), counted per message actually sent.

| n | f | keys | B per validator per key, before | after | of which p2p | chain | gen ms/key (all n simulated) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 1 | 1 | 37,718 | 23,062 | 19,472 | 3,590 | 2.8 |
| 7 | 2 | 1 | 37,967 | 22,413 | 19,818 | 2,595 | 4.8 |
| 16 | 5 | 1 | 38,249 | 22,072 | 20,222 | 1,849 | 26 |
| 16 | 5 | 8 | 37,848 | 21,562 | 19,818 | 1,744 | 44 |
| 31 | 10 | 1 | 38,388 | 22,214 | 20,647 | 1,568 | 179 |
| 64 | 21 | 1 | 38,566 | 22,726 | 21,312 | 1,414 | 898 |
| 100 | 33 | 1 | 38,553 | 23,320 | 21,959 | 1,361 | 1,882 |
| 100 | 33 | 8 | 38,093 | 21,475 | 20,216 | 1,259 | 1,477 |

- The seeds cost 33 B per other validator per session: 1.6 kB at n = 100, which is the gap between the single-key and the 8-key rows. At n = 2000 that is 33 kB per session, so D1 pays off only for batches of a few keys or more. [INFERRED for n = 2000]
- Signed messages per batch fell from 20,000 to 16,700 at n = 100 (non-basis members send no square message).
- A dispute with one bad dealt share: 2 attempts, 88 kB per validator at n = 31 and 102 kB at n = 100 (before: 152 and 166 kB) [RAN `--cheat`].
- Simulation time per key rose from 0.9 s to 1.5–1.9 s at n = 100, on a machine other lanes were also using. Each party derives 2f mask values per row.
- The release vote is still 1,152 B.

**What D1 does not do.** With ℓ packed slots the collector needs ℓ linear functionals of the same messages, and pairwise keys give masks that vanish under one functional only [READ research note §4.3]. In a packed protocol the square masks are dealt again, at 1.5/ℓ elements per bit.

## 4. Not started

| Brief item | State |
|---|---|
| Dispute payload: Merkle root per party per round, open only disputed slots | The roots exist (§9). The dispute still posts every inbox and outbox, now with a path per message, so it got larger, not smaller. |
| Real signatures | Done: votes (§8) and protocol messages (§9). Chain posts other than round roots are authenticated by the chain itself, as before. |
| Parallel runner, n = 2000 | Not started. Not run. |
| Privacy threshold above f | Not started. |
| Fewer worst-case re-runs | Not started. |

## 5. Packing: P1 against P2

Notation: w slots per sharing; D = f + w − 1, the degree that keeps privacy f; n = 3f + 1. A degree is *honest-determined* if it is at most n − f − 1 = 2f: then the honest parties' shares alone fix the polynomial, and a check that opens it cannot be steered by the corrupt parties.

### 5.1 What both layouts need

These follow from packing at privacy f and n = 3f + 1, not from the layout.

**(a) A different square check.** The present check opens a blinded combination of x² − y at degree 2f and tests that it is zero at 0. Packed, x² has degree 2D = 2f + 2w − 2, which is not honest-determined for any w ≥ 2.
- [RAN `python3 crates/pqtr-mpc/research/packed_degree_attack.py`, part A] The f corrupt parties post values that put all n points on a polynomial of degree ≤ 2D vanishing on every slot, although the true polynomial does not. They need only their own shares and the slot errors, which a corrupt collector chose. Forged openings: 0 of 20 at w = 1; 20 of 20 at (n, w) = (10, 2), (16, 2), (16, 3), (31, 4), (31, 6).
- The fix report says the same in one line (§5 item 1c: "degree-2D openings must stay out of the checks").
- What replaces it [INFERRED; not built]: reduce products through dealt double sharings ([r] at degree 2D and at degree D), and verify all M square relations by compressing them into one inner-product claim (Goyal–Song 2020 style), in two levels, so that every opened value has degree ≤ 2f. Cost: about 2.8·√M reductions of extension-field values and two more coins. I did not reread the Goyal–Song paper in this lane; the count is from my own derivation.
- The dealt degree-2D square masks cannot be checked for the same reason, and need not be: they only hide, and an error in them is an error in y, which the square check catches.

**(b) A masked, committed opening of the public key.** A bit is b = (U·x + 1)/2 with U the public interpolant of the inverse roots, so bits have degree D + w − 1. t̂ = Â∘ŝ + ê uses a different public matrix entry per slot in either layout, which adds another w − 1.
- The opened polynomial must be at most degree 2f. That bounds w: P2 has f + 3w − 3 ≤ 2f, so w ≤ 12 at n = 100 and w ≤ 223 at n = 2000. P1 has f + 2w − 2 ≤ 2f (its ŝ has been through a degree-D conversion), so w ≤ 17 and w ≤ 334.
- It must be masked by a random polynomial that is zero on the slots. [RAN same script, part B] Unmasked, the opening fixes 2w − 1 linear combinations of the 2w slot secrets of (ŝ, ê) per coordinate, where the public key gives w.
- It cannot be Reed–Solomon corrected against f wrong posts once w ≥ 2 (the radius is below f). "No abort after t̂ is visible" then needs: a hash commitment to each party's share before the coin, a blinded fingerprint of the shares checked at degree ≤ 2f, and an opening that is verified per party. Wrong openers are slashed and any 2f + 1 honest openings give t̂. [INFERRED; Carbon's document has the same construction in its summary, point 2, third item]

**(c) Release anchors.** Stored shares have degree D. With n votes of which f are wrong, unique decoding corrects (2f − w + 1)/2 < f errors. This is the hijack of audit finding P1-2 [READ L21 audit].
- What replaces decoding [INFERRED; not built]: at generation each validator posts a hash of (salt, mask share, its stored share) per key before the coin, and the masked fingerprints are checked at degree D. At release a vote opens the hash. A vote that fails its anchor is slashable evidence by itself. `InvalidShareEvidence` and its witness bound go away, and with them the padding attack of P0-4.
- Cost: 32 B on the chain per validator per key (64 kB per key at n = 2000 across all validators), and 33 B more in each vote.
- The alternative is list decoding near the Johnson bound, which the audited version had and the fix removed.

### 5.2 P2: pack across keys, then transpose

- One sharing holds one coefficient of w keys. CBD and NTT are linear across sharings, so they are local.
- Keys come in chunks of w. Fewer keys than a chunk still cost a chunk (the rest are throwaway keys; there is no zero padding if w divides 768).
- Stored shares must be per key, or releasing one key exposes the others in its block [READ Carbon's document §2.1; the takeover brief]. So each chunk is transposed: 768/w tiles, each a dealt pair (w input sharings, w output sharings) whose slot matrices are transposes of each other. The masked input is opened on the chain.
- Checked relations specific to P2: degree of both sides of every tile; the transpose relation, by a blinded random bilinear combination with a blind tile; consistency of the masked opening.
- What it keeps in play: polynomials that mix keys exist during generation. Nothing opened unmasked may be one of them. That is an invariant to hold by review and tests, not by construction.

### 5.3 P1: pack inside one key

- One sharing holds w coefficients of one key. No polynomial ever mixes two keys, at any stage.
- Any number of keys per batch, each at full packing efficiency. No chunks, no throwaway keys, and w divides 128, so no padding slots exist.
- The NTT is not local on such shares. Its first log₂(256/w) layers are (they combine whole sharings with one public scalar each); the last layers mix slots inside a sharing [INFERRED]. Those need a dealt linear-map pair per block, with a masked opening on the chain, like a transpose tile but for a fixed map inside one key.
- Both ŝ and ê must be converted (ê is needed in the NTT domain to form t̂), so P1 has twice as many pair values and masked openings as P2. Carbon's document says "no transpose" for P1 and lists these conversion pairs in the same paragraph [READ its §2.2]. **P1 removes the transpose, not the checked pair.** Audit finding P0-2 was that the pairs were never checked; that obligation is the same in both layouts.
- Checked relations specific to P1: degree of both sides of every conversion pair and the linear map between their slots, by a blinded random combination with a blind pair; consistency of the masked openings.
- Index bookkeeping (which NTT coefficient sits in which slot, even and odd halves in separate sharings so the base multiplication stays slot-wise) is new code. A mistake there produces invalid keys, which the libcrux interoperability tests catch.

### 5.4 Side by side

Bytes are from a cost model [RAN `python3 crates/pqtr-mpc/research/packing_cost_model.py`], not measurements. It includes (a), (b) and (c) for both layouts, and public squares posted on the chain.

| | P2 (across keys + transpose) | P1 (inside one key) |
|---|---|---|
| Width at n = 100 / n = 2000 | 12 / 192 | 16 / 128 |
| B per validator per key, n = 100, large batch | 3,869 (1,536 keys); 4,218 (96 keys) | 3,291 (1,536 keys); 3,544 (128 keys) |
| B per validator per key, n = 100, small batch | 5,148 (12 keys); 61,772 (1 key) | 4,247 (16 keys); 8,487 (1 key) |
| B per validator per key, n = 2000, large batch | 342 (1,536 keys); 490 (192 keys) | 481 (1,536 keys); 623 (128 keys) |
| B per validator per key, n = 2000, small batch | 5,886 (16 keys); 94,173 (1 key) | 1,544 (16 keys); 21,953 (1 key) |
| Chain bytes per key, all validators, large batch | 32 kB (n = 100); 100 kB (n = 2000) | 34 kB; 129 kB |
| Release vote | 129 B; 39 B | 105 B; 42 B |
| Shared checks | square compression (a); committed opening and zero-on-slots mask (b); anchors (c); degree of every dealt family | the same |
| Checks of its own | transpose pairs; masked opening of ŝ | conversion pairs for ŝ and ê; masked openings of both |
| Polynomials that mix keys | yes, during generation | never |
| Padding slots | none if w divides 768 and chunks are filled with throwaway keys | none |
| Smallest efficient batch | w keys | 1 key |
| Exclusions before the width must drop (collectors need 2D + 1 members) | 11 at n = 100; 285 at n = 2000 | 3 at n = 100; 413 at n = 2000 |
| New code | transpose tiles, chunking | conversion maps, slot index layout |

For comparison, unpacked with D1 is 21.5 kB per validator per key [RAN §3] with a 1,152 B vote.

- At n = 100, P1 is cheaper, because its public-key opening has lower degree and so allows w = 16 where P2 stops at 12. Carbon's document inferred the opposite order.
- At n = 2000 and batches of 1,536 keys, P2 is cheaper by 139 B per validator per key (29 % of P1's figure). This is the 30 % in Carbon's document.
- Below one chunk, P2 costs a whole chunk.
- In both, roughly 10 kB per key of chain data is the public squares. Sending each party one evaluation of the inverse-root interpolant instead (H1 in the L14 report) would remove most of it and add a degree check and a relation check. I left it out of both columns.

### 5.5 Two other points in the space

- **Unpacked generation, packed storage.** Keep D1 generation at 21.5 kB and convert to packed shares only for storage. The square check stays as it is (degree 2f), and t̂ stays Reed–Solomon correctable. Needs conversion pairs and (c). Gains the small vote, not the small generation. Smallest new soundness surface.
- **Packed at degree f.** Use D = f, so privacy drops to f − w + 1. Then (a) and (c) are not needed at all: products have degree 2f and release decodes f errors. I do not recommend it, since the stated wish is to raise the collusion threshold, but it shows that (a) and (c) are the price of keeping privacy f.

### 5.6 What I would choose, and what I need decided

If the choice were mine: **P1**. Its two structural properties (no polynomial mixes keys; no chunks, so nothing to fill and no padding in any configuration) remove failure classes by construction, it is cheaper at n = 100 and for small batches at any n, and its extra cost at n = 2000 is 139 B per validator per key. The work that decides whether packing is sound, (a) to (c), is the same in both.

Decisions for ember:
1. P1 or P2 (or unpacked generation with packed storage as a first step).
2. Anchors on the chain (32 B per validator per key) or list decoding at release.
3. Public squares on the chain (about 10 kB per key in total, simple) or the H1 dissemination (small, two more checks).
4. Whether the keys of one chunk may share ρ in P2. It would make Â∘ŝ local and lower the opening degree, at the price of many keys under one matrix. I assumed not.

## 6. The question in the brief

*With packing back, can f arbitrary adversaries get an honest validator blamed, bind a padding slot to a non-zero value, or make ek and the stored dk shares diverge? Show the tests.*

Packing is not back, so there are no tests. For the unpacked protocol with D1 the answers of the fix report stand, and the tests of §2 extend them to the masks. For a packed protocol, what must hold [INFERRED]:
- **Honest validator blamed.** Blame before the output still comes only from the replay. At release, blame must come only from a vote that fails its own anchor (5.1c); decoding-based attribution is what the audit broke.
- **Padding slot bound to non-zero.** In P1 there are no padding slots. In P2 there are none if w divides 768 and chunks are full. Any other configuration needs zero-on-slot checks at generation and rejection at release.
- **ek and dk shares diverge.** Three links must each be checked: the squares (5.1a), the pairs (transpose or conversion), and the public-key opening (5.1b, including that its mask is zero on the slots). The anchors then bind each stored share to the polynomial the honest shares determine.

## 7. One rule for reading messages (defect fixed)

**The defect.** The Isabelle lane modelled `resolve_dispute` and proved (`unverified_relay_blames_honest`) that a party is blamed if it reads its inbox by a different rule than the resolver uses to rebuild it. The code did that on relayed links. `inbox_map` took the sender's first relay post, unchecked. `resolve_dispute` took the first relay post of this session, and only if its signature verified.

**Confirmed at the commit before the fix** [RAN `regression_unreadable_relay_never_blames_honest_recipient`, each variant alone]. Corrupt 3 first makes its link to honest 0 a disputed pair. In the next attempt it posts its deal to 0 as a relay and forces a dispute. In all three variants the dispute blamed {0, 3}:

| Variant | The relay | Why the two readers differed |
|---|---|---|
| 0 | has an invalid signature | the party read it, the resolver dropped it (the reported defect) |
| 1 | is valid but posted one round late | the party had already processed its deals without it, the resolver found it on the final chain |
| 2 | is a validly signed deal of the previous session | the party read it, the resolver filtered by session |

Variants 1 and 2 were not in the report from the Isabelle lane. Variant 1 goes the other way: there the resolver was the lax reader.

**The fix** (`protocol.rs`). One predicate and one lookup, used by parties and resolver alike:
- `readable(plan, pki, msg)`: this session, canonical body, valid signature.
- `Chain::relay(plan, pki, round, from, to)`: the first readable relay that the sender posted *in that round*.
- `inbox_map` now takes the public keys and ignores unreadable messages on direct links too. `AdvCtx::inbox` gives adversaries in tests the same view.

**A second place that consumed unchecked input: field elements outside [0, q).** `F` is a bare `u16` and nothing checked the range of received values. [RAN `regression_non_canonical_field_elements_are_rejected`, before the fix] A corrupt basis member sent its square shares with q added. Honest collectors then posted non-canonical squares, and honest check openings carried non-canonical limbs. Now a post with such a value counts as no post (`Chain::get`) and a message with such a body is unreadable; the deviator is blamed by the replay.

**A third: signature and session checks of messages presented in a dispute had no test.** Removing either from `readable` failed nothing. `regression_forged_or_foreign_messages_in_a_dispute_are_ignored` plants, in a corrupt party's dispute reveal, a deal from honest 0 with a changed body under the old signature, or 0's deal from the previous session. Without the checks 0 is blamed.

| Mutation (applied alone, whole lib suite) | Failing test |
|---|---|
| a party reads relays unverified (the original code) | `regression_unreadable_relay…` |
| a relay is accepted from any round | `regression_unreadable_relay…` |
| `readable` without the session check | `regression_forged_or_foreign…` |
| `readable` without the signature check | `regression_forged_or_foreign…` |
| `readable` without the canonical check | `regression_non_canonical…` |
| posts without the canonical check | `regression_non_canonical…` |

**What I checked and found already consistent** [READ]. Coin commitments and reveals, check openings and dispute reveals are read through `Chain::get` by both sides. Output shares were already range-checked in `decode_open`. Release votes are range-checked in `parse_share` and `release_attributed`.

**Not covered.** The model's assumption that the chain shows every party the same posts in the same order, each tagged with the round it was posted in, is now load-bearing for relays. A real chain must supply that round tag (a block height window per round).

## 8. Validator vote signatures

**The defect.** `bft.rs` signed votes with a hash-based one-time scheme whose next-leaf counter was a field in memory. A restarted signer started again at leaf 0 and signed a second message under a used one-time key. Two signatures under one leaf let anyone forge further messages, including votes that are slashable evidence against that honest validator.

**The fix removes the state instead of persisting it.** Votes are now signed with ML-DSA-65 through the workspace's shared wrapper (`pqtr_core::sig`), with context string `pqtr/mpc/v2/bft-vote`. A signature is a function of the key and the digest. There is no leaf, counter or signature budget, so a restart has nothing to reset. The one-time signer, its Merkle tree of leaves, `EpochSignature` and the leaf budget of the harness are deleted (`bft.rs` is 130 lines shorter); `VoteSignature` replaces `EpochSignature` in the public API.

**Cost.** A signature is 3,309 B, against 2,312 B before (at the harness's 32 leaves). A release vote on the wire is 4,593 B, of which 1,152 B is the share [INFERRED from the encoding's field lengths].

**Test** `restarted_signer_has_no_state_to_reuse`: a signer rebuilt from its seed has the same public key; it signs 40 further digests that verify under the original key; re-signing an old digest gives the identical signature; signatures have a fixed length with no index field; a signature binds its digest, its validator index and its seed.

| Mutation (applied alone, whole lib suite) | Failing tests |
|---|---|
| the key is drawn fresh at every start, not from the seed | `restarted_signer…` |
| the key ignores the validator index | `restarted_signer…` |
| signature verification accepts anything | `restarted_signer…`, `forged_votes_are_rejected_in_certificates_as_evidence_and_as_shares` |

The last mutation first failed only the new signer test: no test of the certificate, evidence or release-share paths noticed that signatures were no longer checked. `forged_votes_are_rejected_in_certificates_as_evidence_and_as_shares` covers those three consumers: a certificate with a vote signed by another key or padded in an absent validator's name does not verify; a forged second vote does not slash (and a real conflicting pair does); a release vote with a changed payload or another validator's label is `BadSignature`.

**What a restart can still do, and is not handled here.** A validator that forgets which vote it signed at a height and round can sign a different one and be slashed for equivocation, correctly. That record belongs to the consensus engine (a write-ahead log of the last signed height, round and step, written before the signature leaves the process). The harness in this crate has no consensus engine and no such record. The fix report's open item "no per-height release guard" is the same gap.

## 9. Real signatures on protocol messages

**What was there.** `Pki` held one 32-byte key per party and "signed" a message as a hash of key and message. Verification needed the key, so it was a keyed hash that only the registry could check, not a signature. It is deleted; there is no second path.

**Why not one ML-DSA signature per message.** At n = 100 a party sends 167 messages per session (100 deals, 67 square messages), most of them a few hundred bytes. A 3,309 B signature on each is 553 kB per validator per session [INFERRED from the message count].

**What is built** (`protocol.rs`).
- In each round with point-to-point messages, a party builds a Merkle tree over its messages of that round (leaf: session, round, sender, recipient, body), signs (session, round, sender, leaf count, root) once with ML-DSA-65 through `pqtr_core::sig`, and posts root and signature on the chain (`PostBody::Root`).
- Each message carries its Merkle path in place of a signature.
- `readable` is now: canonical body, and the path opens under the root that the sender signed and posted *in the message's round* (`Chain::signed_root`). Parties and the dispute resolver use this one predicate, as in §7. A sender with no validly signed root has sent nothing.
- The dispute rules are unchanged; "validly signed" became "readable". I tried one more rule (a party's root must equal the root of its replayed messages) and removed it: it only ever blamed a sender in cases the existing rules already cover or where nothing was delivered, and it was one more way to blame on a mismatch.
- The explicit session check in `readable` is gone. The leaf and the signed digest both contain the session; removing the check failed no test, and it could not have.
- `Pki` now holds ML-DSA-65 key pairs. The engine signs for honest parties; an adversary signs only as corrupt ones (`AdvCtx::sign_root`). The registry remembers signatures it has verified, which only spares the single-process simulation from verifying each root once per reader.

**The adversary got stronger in the tests.** It can now commit to messages without delivering them (`Outgoing::withheld`: a withheld message, or a second version under the same root), post anything as its root or nothing (`Outgoing::root`), and put arbitrary messages into anybody's inbox, in anybody's name (`Outgoing::inject`). The fuzz test uses all three.

**Tests.**

| Test | What it shows |
|---|---|
| `forged_message_is_unreadable_and_blames_nobody` | A forger builds its own tree over a square message "from 0 to 5", signs the root with its own key, posts it, and delivers the message with a correct path before 0's real one. 5 ignores it. One attempt, nobody blamed, slashed or paired. |
| `round_root_without_a_valid_signature_silences_its_sender` | Correct messages and paths, but the root's signature is damaged, or is the sender's signature for another round, or there is no root. The sender counts as silent and exactly it is blamed. |
| `regression_forged_or_foreign_messages_in_a_dispute_are_ignored` (4 variants now) | Planted in a dispute reveal: a changed body with the old path; the previous session's message; a message with a correct path in the forger's own tree; a real message of honest 0 re-addressed to another recipient. None is read. |
| `regression_unreadable_relay_never_blames_honest_recipient` | As in §7; variant 0 is now a path that does not open. |
| `equivocation_in_dispute_is_blamed` | Two versions of one message under one signed root, one delivered and the other presented. The sender is blamed. |
| `fuzz_arbitrary_deviations_never_blame_honest` | Now also: second versions that are only committed to, missing or garbage roots, injected re-addressed, re-attributed or altered messages. |

| Mutation (applied alone, whole lib suite) | Failing tests |
|---|---|
| `readable` without the path check | `forged_message…`, `regression_forged_or_foreign…`, `fuzz…` |
| a root is accepted without checking its signature | `round_root_without_a_valid_signature…` |
| the root signature does not bind the round | `round_root_without_a_valid_signature…` |
| the leaf does not bind the recipient | `regression_forged_or_foreign…`, `fuzz…` |
| a party reads relays without checking them | `regression_unreadable_relay…` |
| `readable` without the canonical check | `regression_non_canonical…` |
| `readable` without the session check | none; the check was redundant and is removed |

**Measured** [RAN `cargo run --release -p pqtr-mpc --example mpc_bench`; raw output in `docs/MPC_BENCH.txt`]. Bytes now include every Merkle path (4 B + 32 B per level), every root post (36 B) and its signature (3,309 B).

| n | keys | B per validator per key, keyed hash (signatures not counted) | ML-DSA roots and paths | of which p2p | chain | signatures per session |
|---:|---:|---:|---:|---:|---:|---:|
| 16 | 1 | 22,072 | 32,326 | 23,786 | 8,539 | 32 |
| 16 | 8 | 21,562 | 22,844 | 20,264 | 2,580 | 32 |
| 100 | 1 | 23,320 | 68,086 | 60,035 | 8,051 | 200 |
| 100 | 8 | 21,475 | 27,071 | 24,976 | 2,095 | 200 |

- The added cost is per session, not per key: 10.3 kB per validator at n = 16 and 44.8 kB at n = 100. Of the 44.8 kB, 6.7 kB is the two signed roots and 38.1 kB is 167 paths of 228 B.
- It grows as n·log n per validator per session, so a session should generate many keys. At n = 100 the overhead per key is 5.6 kB in a batch of 8 and would be 0.7 kB in a batch of 64 [INFERRED for 64].
- The earlier column was not a fair baseline: it counted no bytes at all for authentication.
- A dispute with one bad share now costs 131 kB per validator at n = 31 and 257 kB at n = 100 (88 and 102 kB before), because every revealed message carries its path [RAN `--cheat`].
- Signing and verifying are not visible in the run time: 2 signatures per party per session.

**What is still modelled.** Chain posts other than roots (announcements, coins, check openings, output shares, dispute reveals) are attributed to their author by the chain. In a deployment that is the chain's own transaction or vote signature. The network is still a function call.

## 10. Files

- `crates/pqtr-mpc/src/protocol.rs` (§7): `readable`, `Chain::relay`, `Chain::get`, `inbox_map`, `AdvCtx::inbox`.
- `crates/pqtr-mpc/src/bft.rs` (§8): `ValidatorSigner`, `ValidatorPubKey`, `VoteSignature`.
- `crates/pqtr-mpc/src/protocol.rs` (§9): `commit_round`, `PostBody::Root`, `Chain::signed_root`, `Pki`, `Outgoing::{withheld, root, inject}`, `AdvCtx::sign_root`.

- `crates/pqtr-mpc/src/protocol.rs`: pairwise seeds and mask streams, basis-only square messages, buffered tape.
- `crates/pqtr-mpc/src/lib.rs`: `Params::keygen_plan`; the degree-2f family now has 22 rows.
- `crates/pqtr-mpc/src/sharing.rs`: `shamir_shares`. `crates/pqtr-mpc/src/ring.rs`: `base_gamma`.
- `crates/pqtr-mpc/src/tests.rs`: the four tests of §2.
- `crates/pqtr-mpc/research/packed_degree_attack.py`, `packing_cost_model.py`: the scripts of §5.
- `docs/MPC_BENCH.md`, `docs/MPC_BENCH.txt`: measurements.
- `docs/mpc-design-alternatives.md`: Carbon's comparison, with a correction note at its end.

## 11. 2026-12-22: z from shared randomness; blame without seeds (design)

Status tags: [READ] from code or a report, [RAN] a command of this lane, [INFERRED] argued and not run.

### 11.1 z from shared randomness (built, both modes)

**What changed.** `z` was `SHAKE256(tag ‖ ek ‖ ŝ)` (`release::derive_z`, now deleted). It is now a
function of a second shared secret `r`:
- With every key a session makes `Z_ELEMS = 34` sharings of degree `f` of uniform field elements.
  Unpacked they are 34 more rows of the extracted family, after the bit candidates. Packed they
  are a dealt family of their own (`packed::FZ`): not packed, degree `f` at every session privacy,
  with a degree check of their own (a tenth check value, blinded by 13 sharings of the family).
  They are never squared and never opened.
- A validator stores its shares of `r` after its shares of `ŝ`, and a release share carries both:
  `Params::share_len() = 768/ℓ_s + 34` elements.
- `z = release::z_from_shared(r)`: the integer `Σ r_i q^i` modulo `2^256`, little-endian.

**Why not a hash.** The sketch was `z = G(r)` for a hash `G` and a PRG assumption. For `r` uniform in
`[0, q)^34` the integer is uniform below `N = q^34 ≈ 2^397.8`, and a uniform value below `N` reduced
modulo `2^256` is at statistical distance exactly `b(2^256 − b)/(N·2^256)` from uniform, with
`b = N mod 2^256`: that is `2^-148.57` [RAN, exact rational arithmetic], below the general bound
`2^256/(4N) = 2^-143.83`. So no assumption is needed. In the proof lane's bound (`shared_z_step`) the two terms for `G` are each at
most `2^-143` for every distinguisher. [INFERRED; the distance bound is elementary and not
machine-checked. The map itself is tested against Python integers and schoolbook arithmetic, RAN.]

**Uniform to the adversary.** `r` is the secret of extracted sharings of degree `f`: any `f` shares
are independent of it, with at least one honest dealer behind every extracted row. The only
published values that depend on these sharings are the blinded degree-check combinations (`C1`
unpacked, the tenth check value packed). [RAN `a_corrupt_party_s_view_leaves_the_randomness_of_z_uniform`:
at n = 4, f = 1, on the protocol's own extraction and check code, the map from the honest dealers'
polynomials to (one party's received shares, all four `C1` values, the polynomials of the bit
candidates in the same chunks) has the 34 secrets as exactly its free directions; with a second
party's shares they are determined. RAN `check_openings_are_blinded` for the packed check value.]

**Nothing binds z at release, so 2f + 1 votes must.** `ek` determines `ŝ` and says nothing about
`z`. Corrupt voters who see `f` honest votes can put theirs on a polynomial through them with any
`r`. With `KeyValid` that fails for `ŝ`; for `r` only a count can stop it. A key is released only
when at least `2f + 1` votes lie on every decoded polynomial (`Params::release_quorum`): `f + 1` of
them are honest and fix a polynomial of degree `f`. Consequences:
- The votes of all honest validators always release, however the corrupt ones divide into silent
  and wrong (`2(m − a) ≤ m − f − 1` for `a ≥ 2f + 1`, `m ≤ 3f + 1`).
- **Fewer than `2f + 1` agreeing votes never release.** Before, `f + 1` right votes did (and
  packed, any `degree + 1`). This is a loss of liveness in the fast case and it is the price of
  an information-theoretic `z`. `ŝ` alone, which decrypts every valid ciphertext, is still
  determined by fewer votes; the API does not give it out separately.
- Evidence of a wrong share takes `2f + 1` witnesses (`2f` before): with `2f`, the corrupt
  witnesses can frame an honest validator on a row of `r`.
- `dk` is no longer a function of `ek`. `validate_dk_against_ek` checks everything but `z`. The
  beacon hashes `ek` and `ŝ` only, as before.
- Packing `r` is not possible with this rule: a block with `u` slots that nothing binds needs
  `2f + u` agreeing votes. That is why the 34 elements are stored at degree `f` in packed mode.

**Against the proof (`report-isa-noroacle.md`).**
1. Shared secret `(ŝ, r)` as one vector, stored and released together, `z = G(r)` for a fixed `G`:
   as built. Unpacked, release decodes the 802 coordinates as one vector at degree `f`. Packed, the
   blocks have degree `f + ℓ_s − 1` and are list decoded, `r` has degree `f`: two decodings, one
   set of wrong voters.
2. The proof's pool instance makes `r` from further square-root bits. **The code makes `r` uniform
   field elements from dealt random sharings**, because (a) nothing is then published about `r`
   (bits come with opened squares), (b) the map to `z` is statistically uniform, so the `G` terms
   are numbers and not assumptions, (c) 34 unsquared rows cost a tenth of 256 squared ones, and
   (d) packed bit rows live across keys and would need a second storage step to become per-key
   sharings of degree `f`. The instance to write: `rgen` uniform on `GF(3329)^34`, independent of
   the bits and with no squares; `G = z_from_shared`; `dist_adv (map_spmf G rgen) zgen D ≤
   2^256/(4·3329^34)` for every `D`. In the session model `r` is a kept vector of uniform extracted
   sharings with no part in the opening.
3. Nothing is published about `r` (see above).
4. Decoding uses the radius of the votes present (`decode_columns`: the codeword with
   `d + 2e < m`). **The code adds one rule the proved decoder does not have**: the result stands
   only on `2f + 1` agreeing votes. `vec_decode` returns the forged `r` on the board of the
   forgery above (`m = 2f`, no vote off the forged polynomial); its theorem does not apply there
   because the board has too few honest shares, which a decoder cannot see. On every board of
   `released_key_available_quorum`, `_all_honest` and `tendermint_key_available` the code releases
   the key. On a board with `d + c < h < 2f + 1` (`h` honest shares shown, `c` corrupt)
   the general theorem says the decoder's output is the key and the code releases nothing. A
   soundness statement for the code's rule is not in the theories: if at most `f` shown values
   are from corrupted parties and `d + f + 1` shown values lie on `p`, then `p` is the shared
   polynomial.

**Sizes.**

| | before | now |
|---|---:|---:|
| release share, unpacked | 1,152 B | 1,203 B |
| release share, packed, n = 100 | 144 B | 195 B |
| release share, packed, n = 2000 | 9 B | 60 B |
| signed vote, unpacked | 4,593 B | 4,644 B |
| check post, packed | 9 values, 181 B | 10 values, 201 B |

Key generation [RAN on the build box, one honest session each, in a private copy with a printing
test]:
- Unpacked, 8 keys: 34 of 6,190 rows per key are rows of `r` (0.55%). 21,468 B sent per validator
  per key at n = 16 and 26,859 B at n = 100 (§9 above and the packed report have 21,399 and
  26.8 kB before; those runs are not at this revision, so the difference is not a measurement of
  this change).
- Packed, n = 100, 96 keys: the new family is 320,166 dealt field elements, 50.0 B per validator
  per key, of 1,291.9 B of dealt elements and 4,564 B sent per validator per key in all (1.1%).
  The check post grows by one value of 20 B per validator per session.

**Tests** [RAN, `cargo test --release -p pqtr-mpc --lib -- tests:: tests_packed:: tests_audit::`:
93 passed, 0 failed, on the build box at the committed revision]. New: `z_from_shared_is_the_integer_of_r_modulo_2_to_256`,
`honest_keygen_interop_libcrux_and_z_from_shared_randomness` (z is the integer of the `r`
interpolated from shares; stock libcrux answers an invalid ciphertext with `SHAKE256(z ‖ c)`, the
implicit-rejection key of FIPS 203; two keys have two `z`),
`release_fixes_z_by_2f_plus_1_agreeing_votes_and_never_releases_a_forged_r`,
`a_corrupt_party_s_view_leaves_the_randomness_of_z_uniform`,
`randomness_of_z_keeps_degree_f_and_an_off_polynomial_sharing_blames_its_dealer` (packed).
Changed: seven tests that released with fewer than `2f + 1` agreeing votes or gave evidence with
`2f` witnesses now assert the refusal; where they covered the list decoder below the quorum they
call the decoder directly.

**Mutations** [RAN on the build box in a private copy of the committed sources, each against the
tests named, after a baseline of 94 passed with a printing test added: 16 of 16 killed].

| Mutant | Killed by |
|---|---|
| release: no quorum on agreeing votes | `release_fixes_z…` |
| release: `f + 1` votes are enough to try | `release_fixes_z…`, `honest_keygen_interop…` |
| z map: elements read in the other order | `z_from_shared_is_the_integer…` |
| z map: radix 3328 | `z_from_shared_is_the_integer…` |
| unpacked: every key keeps the rows of key 0 | `honest_keygen_interop…` |
| unpacked: no rows dealt for `r` | `honest_keygen_interop…` |
| release, unpacked: `r` in the other order | `honest_keygen_interop…` |
| release, packed: `r` read at point 1 | `packed_honest_keygen_gives_valid_keys` |
| release, packed: voters wrong on `r` not counted | `randomness_of_z_keeps_degree_f…` |
| packed: degree check of `r` skipped | `randomness_of_z_keeps_degree_f…` |
| packed: `r` dealt at the session degree | `randomness_of_z_keeps_degree_f…`, `packed_honest_keygen…` |
| packed: degree check of `r` without its blind | `check_openings_are_blinded` |
| packed: every key keeps the `r` of key 0 | `packed_honest_keygen_gives_valid_keys` |
| evidence: rows of `r` not compared | `regression_evidence_cannot_frame_honest_validator` |
| refresh: mask of `r` with a nonzero secret | the three refresh tests |
| refresh: masks of the first family only | the three refresh tests |

Not mutated: `evidence_min_witnesses` at `2f` (the release quorum refuses `2f` witnesses anyway, so
the mutant is equivalent while the quorum stands).

**FIPS 203.** `dk` has the format of the standard and `z` is 32 bytes within `2^-143` of uniform,
independent of `(ek, ŝ)`. The decapsulation input checks (lengths, `H(ek)`) do not look at `z`.
The keys are still not the output of an approved key-generation procedure.

**Elsewhere.** `research/silent-ole-keygen` and `research/sampled-dealing/slotkeys` imported
`derive_z`. They share no `r`, so each now has a private function with the old body (both
compile, RAN `cargo check`; their tests were not run). `pqtr-bench`: the bench `release/n*/threshold-votes` is
`release/n*/quorum-votes`. Paper 1's outline notes cite `derive_z` and the SHAKE lengths.

**Not done.** Resharing and refresh of `r` are built and covered by the existing pool tests, not
by tests of their own. At a sharing degree of `2f` (rule (b) of paper 1) the count rule would
need `3f + 1` agreeing votes, so `r` would have to stay at degree `f`, where `f + 1` to `2f`
exposed shares give `z` and not `ŝ`: that KEM (implicit rejection with a known `z`) is not the one
the theorems are about.

### 11.2 Blame from signed messages (designed, not built)

`docs/mpc-blame-by-reveal.md`. In short: blame needs no seed (free choices are judged by validity
on the recipients' copies, everything else is recomputed from the inbox), every discarded session
then names a corrupt party and a dispute publishes each message once. The wait `Δ` does not go:
the signed roots bind the received shares, so a party that still holds its inbox after the key is
visible cannot be explained by a simulator. The erasure hypothesis can be weakened to "parties
corrupted before the opening plus honest parties not yet erased number at most `f`", for the
present protocol as well. None of it is implemented: the complaint rounds it builds on landed in
the same files during this session (14dae8e).

**Open items handed to this lane and not done** (design document §4.1): silence in the abortable
phase recorded as absence and not as slashable; a bound on the free chain fallback by a silent
member of the opening; a test for mutation N15; durable pair records. The proved robust
reconstruction (`Availability.thy`: the unique codeword with `d + 2e < m` on the board seen) is
what the unpacked release computes (`decode_columns`, one decoding of the whole vector), with the
`2f + 1` rule on top (§11.1).

## 12. 2026-12-22 (later): the release rule, silence, fault records, salted leaves

Lane `mpc-open`, after §11. Tags as in §11. "The build box" is the bench host; every test count, mutation result and measurement below was taken there on a synced copy of the working tree.

### 12.0 Status

| Item | Status |
|---|---|
| 1. Is the 2f + 1 release rule needed | **Yes, kept.** A substituted r is not harmless (§12.1, with a test). Binding r alone buys nothing; binding the whole share is a different release (anchors), costed and not built. |
| 2. Silence is absence in the abortable phase | Built. Omissions exclude and are listed as absent; only wrong posts are slashed. At most f aborted sessions. |
| 3. A silent member of the opening forces the chain fallback | Bounded: once per member per fault record. |
| 4. Mutation N15 | Tested. The test also shows what the guard does not cover (§12.4): **a finding, ember's decision.** |
| 5. Durable pair and exclusion records | Built: `FaultStore`, with the in-memory driver and a restart test. |
| 6. Unsalted Merkle leaves | True. Salted: 32 B per message, measured. |
| 7. Blame by revealing signed messages | The one part that is sound today is built: a dispute publishes each message once. Early erasure of the seed is not sound while the dispute replays from seeds; not built. |
| 8. `MPC_BENCH`, stale notes | Regenerated; notes fixed. |
| Rows B1 to B3 of the input audit (sent by the coordinator) | Fixed: a bounded inbox with a length per slot, a rejected root verified once, complaint lists validated once and never scanned (§12.7). |

### 12.1 The release rule

**Rule (unchanged from §11.1).** `release_attributed` gives out a key only when at least 2f + 1 of the votes present lie on every decoded polynomial, of ŝ and of r.

**The condition, for both modes.** Among the m votes present let a be right (on the sharing fixed at generation) and e = m − a wrong, e ≤ f.
- Unpacked: a key is released **if and only if a ≥ 2f + 1**.
- Packed: if and only if a ≥ 2f + 1 **and** the list decoder reaches the right votes. It does whenever every honest validator has voted, and otherwise when a is within reach of a multiplicity up to 24 among the m votes (§9.1 of the packed report).
- What is released is always the key fixed at generation. Otherwise the result is an error (`Insufficient` below 2f + 1 votes, `Uncorrectable` otherwise) and nobody is named.
- [RAN `the_release_boundary_is_2f_plus_1_right_votes_in_both_modes`: n = 7, 8, 9 unpacked and n = 31, 32 packed, every split into a right, e ≤ f wrong and the rest missing. The wrong votes are right in ŝ and lie on polynomials of r through f right votes with a value of the voters' choice; a second pass makes them wrong in the blocks too.]

**Tolerance.** With c validators missing and e voting wrong, a release needs c + e ≤ n − 2f − 1. At n = 3f + 1 that is **c + e ≤ f**: crashed, late and corrupt validators together may number f, in any mix.
- A commit certificate has n − f signers and n − f ≥ 2f + 1 for every n (equality exactly at n = 3f + 1) [RAN, the same test, every n from 4 to 3328]. So a release never needs more validators alive than the decision it follows.
- **What the rule costs against the rule before it.** Unique decoding of degree f needs m ≥ f + 2e + 1, so before f98527c the tolerance was c + 2e ≤ 2f. The two agree when e = f. They differ when few votes are wrong: with nobody wrong, f + 1 votes released then and 2f + 1 are needed now. Inside the fault model of the chain itself (at most f validators faulty in any way) both rules always release. The slack that is gone is the release with more than f validators down, which the chain cannot use because it does not decide then.
- **One case inside the model is slower.** The votes ride on the n − f precommits of the next height. If e of those are wrong, the rule before released from that one commit when e ≤ f/2; the rule now needs e = 0 at n = 3f + 1, and otherwise waits for the votes of the honest validators that were not in that commit. A deployment has to collect release votes beyond the commit that first carries them. The harness does not model this [READ `bft.rs`: `finalize_outcome` takes the voters as an argument].

**Why not (c), "a substituted r is harmless".** It is not, and decoding from a public board does not make it so.
- ek binds ŝ, so every valid ciphertext decapsulates the same under any z. An invalid ciphertext decapsulates to J(z ‖ c).
- f corrupt voters that see f honest votes can put their own on polynomials through them with any r. If the release took whatever the board interpolates to, they would fix z′ beforehand, post an invalid ciphertext c with a body sealed under J(z′ ‖ c), read every transaction of the slot, and then decide by their votes whether their own transaction opens. That is a transaction that exists or not at its author's choice after the slot is visible: what the construction is for. [RAN `a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens`: under the generated key the transaction does not open; under the same ŝ with the chosen z it opens to its plaintext, and that key passes `validate_dk_against_ek` and decapsulates valid ciphertexts identically. The code releases neither key from that board.]
- All honest parties deriving the same key from one board is not enough: the adversary chooses which key, after seeing the ciphertexts.
- Evidence. `InvalidShareEvidence` compares all 802 rows of an accused share with the witness polynomials. With a board-dependent r, corrupt witnesses could frame an honest validator on a row of r (§11.1). The beacon hashes ek and ŝ only and is not affected.
- An application that treats dk as a function of ek has been wrong since f98527c. Under the count rule dk is a function of the generation transcript: any two releases of a slot give the same 2,400 bytes [RAN, the boundary test compares every released key].
- **FIPS 203** [READ the standard, §3.3 and §6.1]. z is "a random 32-byte value" of the decapsulation key, and the seeds of key generation are to be fresh outputs of an approved random bit generator, generated inside the module. The format of dk is the standard's, and the decapsulation input checks (§7.3: lengths and the hash of ek) do not look at z. The z of a released key is within 2^-143 of uniform to anyone with at most f shares until the release; a z chosen by voters at release would not be random in any sense. Neither is an output of the approved key-generation procedure, as §11.1 says.

**Why not (b) as stated, and what (b) is when done properly.** [INFERRED; nothing of this is built.]
- *The check.* Before coin 0 each validator posts a hash of (salt, mask share, its stored share of the key). In the check round it posts a fingerprint per key: a random combination of its share's rows under coin 0, plus the mask share. The fingerprints of a key lie on one polynomial of the stored degree, which everyone checks. A release vote opens the hash; a vote that does not match its hash and its fingerprint is wrong by itself.
- *Cost.* 32 B of hash and 20 B of fingerprint per validator per key of public record (the hash can go under one root per validator, the fingerprint cannot: a validator could commit a wrong share and post the true fingerprint), 13 more dealt rows per key for the mask, and salt and mask share in the vote (52 B). At n = 100 that is 5.2 kB per key of chain against 25.3 kB today; at n = 2000, 104 kB against 28 kB. Every proactive refresh has to make the commitments again.
- *For r alone it buys nothing.* A voter can pass the check on r and be wrong in ŝ, and decoding ŝ against e wrong votes needs as many votes as today.
- *The same bytes bind the whole share.* Then any degree + 1 valid votes release (f + 1 unpacked: from one commit's votes, whatever the corrupt validators send), no decoder and no multiplicity limit remain, and evidence is one vote. That is the release with anchors of §5.1c, which the packed report records as decided against in favour of list decoding (its §7, item 6). It is the real alternative to the count rule and it is larger than this lane: both key generations, storage, the vote format, release, evidence, refresh and resharing change.

**One change to the release code.** The list decoder is no longer asked for an agreement below 2f + 1: such a candidate could not be released. A release that must fail now fails at the first multiplicities instead of running up to the 24th (n = 100, 96 votes with 33 wrong: 3.1 s before, see §12.9). The outcome of no call changes [INFERRED: a releasable key has 2f + 1 agreeing votes, which is at least the floor asked for]. No test tells the two apart; it is not in the mutation list.

### 12.2 Silence is absence (abortable phase)

**The rule.** `DisputeResult` has two sets. Both are excluded from the sessions that follow; only the first is slashed.

| | `blamed` (slashed) | `silent` (listed as absent) |
|---|---|---|
| coin | a commitment post that is not one; a reveal that does not open its commitment | no commitment; no reveal |
| complaint | an answer that does not open under the sender's own signed root; a root post without the sender's signature | no answer; no root post at all |
| dispute | a post in the dispute round that is no reveal | no post in the dispute round |
| replay, chain posts | a post that differs from the replay | a post the replay gives and the chain does not have |
| replay, messages | a readable message that differs from the replay; two readable messages for one slot | a message due on the chain (relayed link, answered complaint) that is not there; a message its recipient neither complained about nor presents (the recipient) |

A party with a wrong post is not also listed as silent.

**The model, said once.** A party is *faulty* if it is corrupt, or honest and late: some round of the abortable phase does not reach it in time. At most f members of a committee are faulty. This is the assumption the output phase already makes about corrupt and late parties.
- Every aborted session excludes at least one party (all but a session with too few usable rows, probability below 2^-160). Only faulty parties are excluded. An excluded party does not come back. **So at most f sessions are aborted**, as before, and a network that delays honest validators spends the same budget as an adversary that corrupts them.
- Slashed parties are corrupt: a late honest party is never in `blamed`. That needed one more rule, found by the proof lane on the dispute rules: **a party stores no message of a point-to-point round after it has closed that round** (`Party::receive`, `Party::complaints`). Otherwise a party whose complaint missed the chain and that then received the message late would present an inbox it did not act on, and its own posts would contradict the replay. [RAN `a_message_that_arrives_after_its_round_was_closed_is_not_stored`.]
- **The corrupt bound of the next session falls for a silent party too.** The design (`docs/mpc-blame-by-reveal.md` §4.1, item 2) says it must not. It has to: the unpacked square check opens a polynomial of degree 2f among the members, which their posts fix only if 2f + 1 of them are honest, and a session of 3f members that still allowed for f corrupt ones has 2f. Lowering the bound is what the model gives (the excluded party was one of the f faulty ones). If the model fails (f corrupt and one honest party late), the next session runs at a privacy below the number of corrupt members. That was already so when lateness was called blame; it is now written down (`run_with_elimination`).
- `Plan::new` now refuses a key generation whose members less the corrupt bound are fewer than 2f + 1 (the proof lane's `zero_check_blind`: with 2f honest posts any announced square passes). The driver always met that; the assertion keeps a caller from planning otherwise.
- Not built: at n > 3f + 1 the first n − 3f − 1 silent exclusions would not need to lower the bound.

**Tests** [RAN].
- `silence_is_absence_and_only_a_wrong_post_is_slashed`: one party ends a session in eleven ways, six omissions and five wrong posts. In every one it is excluded and the next session completes; it is slashed in exactly the five. Then two corrupt parties take turns withholding a coin: f = 2 aborted sessions, the third completes, nobody slashed.
- `a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session` (changed): three unanswered complaints end three sessions and cost three seats; nobody is slashed.
- Six more tests assert the new split where they asserted blame (`regression_unreadable_relay…`, `regression_message_delivered_after_its_round…`, `round_root_without_a_valid_signature…`, `a_message_said_to_be_missing_…_or_its_recipient_is_excluded`, `a_party_that_complains_about_more…`, `a_king_that_withholds_a_return_…_or_is_excluded`).

### 12.3 A dispute publishes each message once (item 7)

`DisputeReveal` is the seed and the inbox. The outbox is gone from it.
- What a party sent is recomputed from its seed and inbox and compared with the copy its recipient presents, which opens under the sender's signed root. A sender's own copy is never asked for.
- Three rules went with it: "the sender's and the recipient's copies differ", "only the sender presents" and "nobody presents" (which blamed the sender). In their place: a message the replay expects that its recipient neither complained about nor presents makes the **recipient** silent.
- Dispute reveals halve [RAN, §12.9]: 81.1 MB → 41.5 MB for a packed session of 96 keys at n = 100.
- **Not built, and why.** The design's early erasure (dealt polynomials and the seed gone two rounds after the deal) is sound only once blame needs no seed (its build steps 1 and 2: randomness drawn when used, dealings judged by validity). While `resolve_dispute` replays from the seed, a party that had erased it would have nothing to reveal when a check fails. Steps 1 and 2 rewrite `Party`, both deal functions and the resolver; that is the large rewrite the brief excludes. The design document's status now says what of it is built.

### 12.4 The opening: a silent member, and the guard on the claim (items 3 and 4)

**Bound on the free fallback.** A member that takes part in a packed opening and then sends it to the chain, by withholding its coin or its confirmation or by a wrong post, is *benched* in the committee's fault record. Later openings do not ask for its opening, its coin or its confirmation, and it is not the king (the next member in order that is not benched is). It keeps its shares and takes part in everything else. So a member sends an opening to the chain **once per record**, and f corrupt members f times in all. [RAN `a_member_sends_an_opening_to_the_chain_by_its_silence_once`: three corrupt members, five sessions, three fallbacks, the king replaced after the first.]
- A benched member counts as missing from the opening, of which the claim tolerates t.
- Not benched: a member that never takes part in an opening. Inside the model it does not cause a fallback (below).

**N15.** `a_claim_is_not_taken_from_an_opening_that_too_many_members_are_missing_from`: four honest members late, three corrupt ones including the king, who posts a made-up public key and whose accomplices fit their confirmations to it. Six of ten take part, the guard refuses, the openings go on the chain, the key is the right one and the three are slashed. With the guard removed (mutation M29) the made-up key stands and the test fails.

**Finding: the guard is exact only inside the model.** [RAN, the second half of the same test.]
- What fixes the polynomial of the claim check is D_c + 1 honest members in the opening. The guard asks that at most t members are missing. Inside the model (corrupt and late together at most t) at least m − t > D_c honest members take part.
- Outside it: with t corrupt members in the opening and more than m − 2t − D_c − 1 honest members late, the corrupt ones can fit their confirmations to any claim of the king whose difference from the truth lies in a space they know beforehand, and the guard lets it through while no more than t are missing. At n = 10 (t = 3, D_c = 5): three honest members late. At the default widths for n = 100: twelve.
- The consequence is a public key of the king's making for a slot, which nobody's shares open, or which the king can open.
- The condition that holds for any number of late members is **t + D_c + 1 members in the opening** (9 of 10; 89 of 100). Its price: the opening goes to the chain whenever more than t − 2ℓ + 2 members are missing, and corrupt members can then force that in every session by staying out, at no cost and with no bound (benching does not help: a benched member is missing too).
- I left the guard as it is. It is consistent with the model the whole protocol states (the erasure order and the exclusion rule rest on the same bound), and the stricter condition gives up the bound of item 3. **This is ember's decision**: whether the integrity of a public key may rest on the round bound for more than t − 2ℓ + 2 members.

### 12.5 Fault records that outlive a run (item 5)

`faults.rs`: `FaultRecord { excluded, slashed, pairs, benched }`, `trait FaultStore { load, add }`, `MemoryFaults`. One record per committee; everything in it follows from the chains of the sessions, so every validator holds the same record and can rebuild it.
- A run (`run_with_elimination`) starts from the record (excluded members out, the corrupt bound lower by their number, pairs relayed, benched members out of the opening) and adds to it after every attempt, before the next one.
- `Params::generate_keys_with`, `KeyPool::generate_with` and `KeyPool::proactive_refresh_with` take a store; the functions without one use a fresh `MemoryFaults`, as before.
- New with it: a wrong post in an **output** phase excludes its author from later runs (it holds its shares of that run's keys).
- The bound "at most f aborted sessions" is now a bound for the life of a record, not per run. When a record ends (with the committee, or at an epoch) is the deployment's decision.
- [RAN `fault_records_outlive_a_run_and_a_restart`: an exclusion and a pair survive the byte form; the next run starts without the excluded member, at a bound one lower, with the pair's link on the chain, and loses no session; the same run without the record loses one again.]
- Not covered: resharing runs two committees in one roster and keeps a record of its own for the run. A refresh with a record excludes the record's members, who lose their shares, like members excluded in the refresh itself.

### 12.6 Salted Merkle leaves (item 6)

**Checked: the leaves were unsalted** [READ `Msg::leaf_bytes` at f98527c: tag, session, round, sender, recipient, length, body].
- Roots are public, and the path of one message carries hashes over the others. A leaf could be tested against a guess of its message (a body of one element has 3,329 values), and a party that erased its messages but kept shares from which they follow stayed tied to the roots.
- **Now**: 32 random bytes per message in the leaf, sent with the message, stored with it and erased with it (`Msg::salt`, `LEAF_SALT`). `readable` checks the leaf with the salt, so the reading rule, complaints, answers and blame work as before.
- `readable` also refuses a message whose sender is not a participant of the session (the proof lane's note: the resolver blamed `m.from` without that check).
- [RAN `merkle_leaves_of_messages_are_salted`: two commitments to the same messages differ; a message opens with its salt and no other; of the 3,329 one-element bodies exactly one opens with the salt of the message and none without it.]

**Bytes** [RAN, §12.9]: 32 B per point-to-point message.

| | messages | leaf salts per validator per key | of sent bytes |
|---|---:|---:|---:|
| unpacked, n = 100, 1 key | 16,500 | 5,280 B | 7.2 % |
| unpacked, n = 100, 8 keys | 16,500 | 660 B | 2.4 % |
| packed, n = 100, 12 keys | 16,016 | 427 B | 4.3 % |
| packed, n = 100, 96 keys | 16,016 | 53 B | 1.2 % |

**For the proof lane**: the roots are hiding only in the random-oracle model, and with seeded dealing a recipient's message is a 22-element seed, which has the entropy by itself; the salt matters for the short messages (square shares, returns, check-round inputs). The salt is part of a party's inbox: it is in the state before the erasure and not after.

### 12.7 What a party stores and computes is bounded by the plan

Rows B1 to B3 of the input audit of 2026-12-22 (`docs/reports/input-audit-2026-12-22.md`, section pqtr-mpc), passed on by the coordinator and then by the integrator lane with lines. Its other rows (local-only asserts B4 to B8, zeroization C5 to C7, timing suspects C1, C3, C9) were not given to this lane and are not touched.

**1. The inbox was unbounded.** `Party::receive` stored whatever was delivered. Now it stores a message only if
- its round is not closed (§12.2), it is addressed to this party, and the plan has that slot (`Plan::receives`: a message the honest program of the sender sends on a direct link, or a member's opening to the king);
- it is readable on receipt: it opens under the root its sender signed, which is on the chain. So nobody but the sender can fill the sender's slot, and a slot cannot be used up by forgeries before the true message comes (a cap by order of arrival alone would let a forger make two honest parties complain about each other);
- its slot holds fewer than two messages and none with the same body. Two is what it takes to show that a sender signed two.

A party therefore holds at most two messages per message its plan expects. [RAN `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else`: five versions of a deal, twenty forgeries in an honest party's name and a message outside the plan leave the inboxes at 7 + 1 and at what an honest neighbour holds; `forged_message_is_unreadable_and_blames_nobody` now asserts that the forgery is not stored.]
- **The length of every message is a function of the plan** (`Plan::body_len`, `Packed::body_len`: the lengths the steps ask for when they read, for all nine kinds of round and the opening). A message of another length is not stored. Before, a step read it as missing and the session failed its check with the oversized message in the recipient's dispute reveal, on the chain under the recipient's name. Now it is missing in fact: the recipient complains, and the sender has to post what it committed to itself. [RAN `expected_messages_are_exactly_those_of_the_honest_programs`, extended: in honest sessions of four kinds every message has exactly the length the plan gives its slot; the inbox test sends a deal one element too long.]
- The integrator's row B1 gives the size of what could be stored before: 10^5 messages of 10^6 elements in one round. Now, per corrupt sender and round, two messages of the honest length.
- **A contract for the transport.** `receive` takes the chain: a message is to be delivered once its sender's root of that round is on the chain. What a transport holds until then is its own to bound, and it can do so only per authenticated peer.

**2. A rejected root was verified again for every message.** `Pki::verify_root` remembered accepted signatures only, so a sender that posted a root with a bad signature bought one ML-DSA verification per message under it and per reader. Rejections are remembered too, and a signature of the wrong length is refused before anything is verified or stored. [RAN `a_root_is_verified_once_whether_it_is_accepted_or_rejected`: 140 questions about one root cost one verification, accepted or rejected, and none for a truncated signature.]

**3. Complaint lists were unvalidated and scanned at every call.** A `Complain` post could be of any length, in any order, with repeats, and every reader searched it linearly, per slot and per step.
- A list of complaints is **strictly increasing or it is no post** (`PostBody::well_formed`), like a post with a non-canonical field element. The honest program posts its list in that order already.
- Whether a post is well formed is decided once, when the post is put on the chain (`Chain::push`), for field elements as well: before, every `Chain::get` checked every element of the post again.
- A sender is found by bisection (`Plan::complained`), and the senders a party complained about are listed by going through the participants (`Plan::complained_about`), never through the list.
- [RAN `a_list_of_complaints_is_well_formed_or_no_post_and_is_never_scanned`: lists out of order or with a repeat count as no post, on an indexed chain and on one that is not; a strictly increasing list of 200,000 entries gives the six complaints it contains.]
- **A rule changed, for the proof lane:** a complaint list that is not strictly increasing counts for nothing, where before every listed sender counted.

### 12.8 Tests and mutations

**Suite** [RAN on the build box, `cargo test --release -p pqtr-mpc --lib`]: **104 tests, all pass**, at `e8d7caa`. (94 before this section: eleven new, one replaced under a new name.) Another lane's uncommitted change to this crate (a `conformance` feature, off by default) was in the working tree for the last runs; it is not in these commits.

New tests: `the_release_boundary_is_2f_plus_1_right_votes_in_both_modes`, `a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens`, `silence_is_absence_and_only_a_wrong_post_is_slashed` (replaces `coin_withholding_is_blamed_from_the_chain`), `a_claim_is_not_taken_from_an_opening_that_too_many_members_are_missing_from`, `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `fault_records_outlive_a_run_and_a_restart`, `merkle_leaves_of_messages_are_salted`, `a_message_that_arrives_after_its_round_was_closed_is_not_stored`, and the three of §12.7.

Changed: `equivocation_in_dispute_is_blamed` (the second version is delivered to the recipient, who presents both; a sender's own copy is not presented any more), the fuzzer (it tampers with inboxes only), and the six of §12.2.

**Mutations.** The list is in the crate: `crates/pqtr-mpc/research/mutations.py` (44 mutants, one exact replacement each; the runner applies one, runs the lib suite, puts the file back).

[RAN on the second build box, to which the coordinator moved this lane when the first was at load 135. A first run on the first box was stopped by its process group at 7 of 36 and is not used.] M01 to M36 ran at `2c69eea`, against 101 tests. **Three of them survived**, each a check that had no test: M15 (a party with a wrong post is also listed as silent), M25 (a benched member counts as taking part in the opening) and M34 (a member that was never in the opening is benched for a fallback). The tests were added (`equivocation_in_dispute_is_blamed` withholds its dispute reveal as well; the benched members of `a_member_sends_an_opening_to_the_chain_by_its_silence_once` post a root in the round of the opening all the same; `a_party_that_has_not_erased_by_delta_is_not_relied_on` asserts that a late party is not benched), and the three ran again. M15, M33 (its line changed) and M37 to M44 ran at `cc352b8`; M25 and M34 at `e8d7caa`. The other mutants of the first group were not run again after `2c69eea`: no line of theirs changed, and tests were only added. The table shows the last run of each.

| Mutant | What it breaks | Failing tests (up to four) |
|---|---|---|
| M01 | release: no quorum on the agreeing votes | `release_fixes_z_by_2f_plus_1_agreeing_votes_and_never_releases_a_forged_r`, `a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens`, `the_release_boundary_is_2f_plus_1_right_votes_in_both_modes`, `few_votes_never_attribute_an_honest_voter` |
| M02 | coin: a missing commitment or reveal is filed as a wrong post | `regression_unreadable_relay_never_blames_honest_recipient`, `silence_is_absence_and_only_a_wrong_post_is_slashed`, `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `a_party_that_complains_about_more_than_could_be_corrupt_is_excluded` and 2 more |
| M03 | coin: a reveal that does not open, or a commitment that is not one, is filed as missing | `silence_is_absence_and_only_a_wrong_post_is_slashed`, `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators` |
| M04 | coin: a commitment post that is not a commitment is filed as missing | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M05 | a message due on the chain and not readable there is never a wrong post | `regression_non_canonical_field_elements_are_rejected`, `regression_unreadable_relay_never_blames_honest_recipient`, `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M06 | an unanswered complaint is always a wrong post | `regression_message_delivered_after_its_round_never_blames_the_recipient`, `round_root_without_a_valid_signature_silences_its_sender`, `silence_is_absence_and_only_a_wrong_post_is_slashed`, `a_king_that_withholds_a_return_answers_on_the_chain_or_is_excluded` and 1 more |
| M07 | a root post without its author's signature is an omission | `round_root_without_a_valid_signature_silences_its_sender` |
| M08 | dispute: no reveal is a wrong post | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M09 | dispute: a post that is no reveal is an omission | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M10 | dispute: a missing chain post is a wrong post | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M11 | dispute: a chain post that differs from the replay is an omission | `equivocation_in_dispute_is_blamed`, `regression_forged_or_foreign_messages_in_a_dispute_are_ignored`, `regression_kernel_shift_of_announced_squares_is_caught`, `regression_non_canonical_field_elements_are_rejected` and 3 more |
| M12 | dispute: a recipient that neither complained nor presents is not excluded | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `a_message_that_arrives_after_its_round_was_closed_is_not_stored` |
| M13 | dispute: a recipient that neither complained nor presents is blamed (the rule before) | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `a_message_that_arrives_after_its_round_was_closed_is_not_stored` |
| M14 | dispute: a relay that is missing from the chain is a wrong post | `regression_unreadable_relay_never_blames_honest_recipient` |
| M15 | a party with a wrong post is also listed as silent | `equivocation_in_dispute_is_blamed` |
| M16 | driver: silent parties are not excluded | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, `regression_unreadable_relay_never_blames_honest_recipient`, `round_root_without_a_valid_signature_silences_its_sender` and 8 more |
| M17 | driver: silent parties are slashed | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, `regression_unreadable_relay_never_blames_honest_recipient`, `silence_is_absence_and_only_a_wrong_post_is_slashed` and 4 more |
| M18 | driver: the corrupt bound falls only for slashed parties | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `fuzz_arbitrary_deviations_never_blame_honest`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, `regression_unreadable_relay_never_blames_honest_recipient` and 8 more |
| M19 | dispute: two readable messages for one slot blame nobody | `equivocation_in_dispute_is_blamed` |
| M20 | record: a run does not start from the excluded members of the record | `fault_records_outlive_a_run_and_a_restart` |
| M21 | record: an aborted attempt is not written to the record | `fault_records_outlive_a_run_and_a_restart` |
| M22 | record: a wrong post in an output phase does not exclude its author later | `fault_records_outlive_a_run_and_a_restart` |
| M23 | record: bytes after an encoding are accepted | `fault_records_outlive_a_run_and_a_restart` |
| M24 | record: a run does not start from the pairs of the record | `fault_records_outlive_a_run_and_a_restart` |
| M25 | opening: a benched member counts as taking part | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M26 | opening: a benched king stays the king | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M27 | opening: nobody is benched for sending it to the chain | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M28 | opening: a benched member still reveals its coin of the claim check | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M29 | opening: the claim is accepted with more than t members missing (N15) | `a_claim_is_not_taken_from_an_opening_that_too_many_members_are_missing_from` |
| M30 | leaves: the leaf does not contain the salt | `merkle_leaves_of_messages_are_salted` |
| M31 | leaves: every salt is zero | `merkle_leaves_of_messages_are_salted` |
| M32 | a message from a validator outside the session is read | `merkle_leaves_of_messages_are_salted` |
| M33 | a message of a closed round is stored | `a_message_that_arrives_after_its_round_was_closed_is_not_stored` |
| M34 | opening: a member that was not in the opening is benched for the fallback too | `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| M35 | release: 2f agreeing votes are enough | `honest_keygen_interop_libcrux_and_z_from_shared_randomness`, `regression_evidence_cannot_frame_honest_validator`, `release_fixes_z_by_2f_plus_1_agreeing_votes_and_never_releases_a_forged_r`, `a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens` and 3 more |
| M36 | a key generation is planned with fewer than 2 * degree + 1 honest members | `fault_records_outlive_a_run_and_a_restart` |
| M37 | inbox: any number of messages is stored for a slot | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |
| M38 | inbox: a message that does not open under its sender's root is stored | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |
| M39 | inbox: a message of a length the plan does not give its slot is stored | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |
| M40 | a rejected root signature is verified again at every question | `a_root_is_verified_once_whether_it_is_accepted_or_rejected` |
| M41 | a root signature of the wrong length is verified | `a_root_is_verified_once_whether_it_is_accepted_or_rejected` |
| M42 | a list of complaints in any order is a post | `a_list_of_complaints_is_well_formed_or_no_post_and_is_never_scanned` |
| M43 | a malformed post is not marked when it is put on the chain | `regression_non_canonical_field_elements_are_rejected`, `a_list_of_complaints_is_well_formed_or_no_post_and_is_never_scanned` |
| M44 | inbox: a message in a slot the plan does not have is stored | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |

**44 of 44 fail at least one test.** Survivors: none.

### 12.9 Measurements

`docs/MPC_BENCH.txt` and `docs/MPC_BENCH.md` are regenerated at this revision (`crates/pqtr-mpc/research/bench.sh`), all but the n = 2000 key generation, which is kept as measured on 2026-12-21. The build box was running other lanes: byte counts are exact, times are upper bounds.

| | before (14dae8e) | now |
|---|---:|---:|
| release share, unpacked | 1,152 B | 1,203 B |
| release share, packed, n = 31 / 64 / 100 / 2000 | 576 / 288 / 144 / 9 B | 627 / 339 / 195 / 60 B |
| unpacked, n = 16: sent per validator per key (8 keys in the session) | 30,686 (21,399) | 31,560 (21,568) |
| unpacked, n = 100: the same | 67,405 (26,784) | 72,883 (27,519) |
| packed, n = 100, 12 keys: sent per validator per key | 9,370 | 9,857 |
| packed, n = 100, 96 keys: sent per validator per key | 4,514 | 4,617 |
| the same, chain per key | 25,260 | 25,280 |
| one aborted session and its re-run, packed, 96 keys: chain in all | 85.4 MB | 45.9 MB |
| of which dispute reveals | 81.1 MB | 41.5 MB |
| the same, unpacked, n = 100, 1 key: dispute reveals | 12.3 MB | 6.7 MB |

- The growth of an honest session is the 34 rows of r (§11.1) and the leaf salts (§12.6); the chain grows by the tenth check value.
- **Release with honest votes missing** (the last rows of each release table) is now refused at n = 100, as the count rule says: 66 right votes are fewer than 2f + 1 = 67. Such a release used to run the list decoder up to its last multiplicity before failing (3.1 s at 96 votes, measured at the first commit of this section); it now fails in 4 ms. At n = 2000 the quorum is 1,333 of 1,334 honest votes, and the refused rows take 1 to 7 s where the row at multiplicity 5 took 50 s.

### 12.10 Open after this lane

1. **The guard on the claim** (§12.4): exact only inside the model. Decision for ember.
2. **Release anchors** (§12.1): the alternative to the count rule, costed, not built.
3. **Collecting release votes beyond one commit** (§12.1) is a deployment matter the harness does not model.
4. **Blame without seeds** (design steps 1 to 4) and with it early erasure of the seed: not built (§12.3).
5. **The corrupt bound at n > 3f + 1** need not fall for the first silent exclusions (§12.2): not built.
6. **Resharing** keeps no fault record across runs (§12.5).
7. **The other rows of the input audit** (§12.7) are not this lane's and are open.
8. **The Isabelle theories** model f98527c. The proof lane has every rule of this section with its commit; nothing here is proved.
9. **The paper** (`papers/threshold-mlkem`): share and vote sizes, the dispute bytes, "slashed" for omissions and the release rows are those before this section. Only its outline notes were touched.

### 12.11 Commits and files of this section

| Commit | |
|---|---|
| `9838691` | silence as absence (`DisputeResult::silent`, `CoinFault`); reveals without the outbox; `faults.rs` and the `_with` entry points; the bench of the opening; the release condition and its tests; the test of N15 |
| `b621674` | salted leaves; closed rounds; `readable` for participants only; the decoder's floor at the quorum; the limit of the claim guard, tested and documented; `research/mutations.py`, `research/bench.sh` |
| `2c69eea` | `Plan::new` asserts 2f + 1 honest members for the square check |
| `7b0f78a` | `docs/MPC_BENCH.md`, `docs/MPC_BENCH.txt`, the status of `docs/mpc-blame-by-reveal.md`, the outline notes that cited `derive_z` |
| `cc352b8` | the bounds of §12.7 (`Plan::body_len`, the verdicts of `Pki`, `PostBody::well_formed`); a test for the surviving mutant M15 |
| `e8d7caa` | tests for the surviving mutants M25 and M34 |
| (next) | this section |

The edits to the two outline notes and to the design document were made without the bus lock on those files (a shell quoting mistake of mine; the lock was taken for the commit). No other lane had changed them [RAN `git diff`: only my lines].

## 13. 2026-12-22 (third lane): finality, the release candidate, the opening's quorum, wiping

Lane `mpc-code3`, after §12 and after the proof lane's report (`report-isa-mpc-sync.md` in the proof repository). Tags as in §11. "The build box" is the bench host; every test count, mutation result and measurement below was taken there on a synced copy of the working tree. Sections 11 and 12 stand as written except where this section says a rule changed.

### 13.0 Status

| Item of the brief | Status |
|---|---|
| 1. A stale view of the chain blames an honest party | Fixed. The chain says which rounds are final; a party acts only on a chain in which the earlier rounds are. Reproduced before the fix (§13.1). |
| 2. Packed release: the first valid candidate | The rule is in (a candidate stands on 2f + 1 votes or is passed over). **The failure the proof lane found by reading does not reproduce and, by the algebra of §13.2, cannot.** Two further findings of the proof lane on the same loop did hold, one of them a release that fails with every honest vote present about once in 3,329 against chosen votes; both are fixed (draws per multiplicity; a pass that takes nothing is repeated). Limits restated and tested at n = 100 and n = 2000. |
| 3. The guard of the packed opening | Changed to t + D_c + 1 members, which is safe whoever is late. **The bound the brief states (each member forces the fallback once) holds for members that take part and then defect, and cannot hold for members that stay out in numbers above m − t − D_c − 1** (§13.3, with the reason and a test of each). |
| 4. Deviations the proof could not cover | Asked and answered: none of the three is blocked by the code; no change to `protocol.rs` is asked for (§13.6). Three other findings came back from the proof lane's forks and are fixed (§13.2, §13.4). |
| 5. Timing and wiping suspects | C3, C5, C6, C9 (the seed), C10 fixed. C1, C2, C4 and C9 (field equality) judged not real; C7, C8, C11 real and not fixed, with reasons (§13.5). |
| 6. Privacy against 2f | Plan only: `docs/mpc-2f-mode.md`. Not implemented. |
| 7. README, suite, mutation list, bench | README corrected; suite and mutation list at the last commit (§13.7); `docs/MPC_BENCH.md` regenerated (§13.8). |

### 13.1 Rounds are final or they are not (item 1)

**The defect** [RAN before the fix, in a session driven by hand: `blamed: {1}`]. Party 0 withholds its deal to honest party 1; party 1 complains in time; party 0 answers on the chain. Party 1 is then stepped for the next round on a copy of the chain that holds the complaint round and not yet the answer round. It reads nothing for the slot, goes on without the deal, and its messages and posts reach the chain. The resolver reads the answer, replays party 1 on it, and finds that what party 1 sent contradicts the replay: an honest party slashed. `run_session` never hands a party such a copy; nothing in `Party` kept another driver from doing it.

**The rule.**
- `Chain` records which rounds are final (`Chain::finalize`, `is_final`) and admits no post of a final round (`Chain::push` returns `false`). A post names its round; a real chain would refuse it by its validity rule once the round's window is over.
- The order of rounds is a public function of the plan: `Plan::sequence` (every schedule round; after each point-to-point round its complaint and its answer round, the latter closed empty when nobody complains), then `Plan::output_sequence`.
- **A party acts for a round only on a chain in which every earlier round is final** (`Plan::final_before`, first statement of `Party::step`). Otherwise it sends and posts nothing and its state does not change.
- `Party::complaints` returns `None` and closes nothing unless the round it is asked about is final; `Party::answers` returns nothing unless the complaint round is.
- `Party::step_stored` closes the point-to-point rounds it is about to read, if `complaints` has not. So "a party presents the inbox it acted on" no longer depends on the order in which a driver calls it (the proof lane's F1).
- `resolve_dispute` returns `None` for a chain in which a round of the abortable phase or the dispute round is not final. `Plan::check_passed` is false before the check round is final.
- Not gated, because they are readers that the driver calls after it has closed the round: `public_coin`, `check_values`, `decode_open`, `Chain::carried_wrongly`, `public_view`. A deployment's driver has that one obligation left: to judge a coin, an unanswered complaint or an output post only once its round is final.

**What happens to the party of the trace now** [RAN `a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed`]: it does nothing on the stale copy; when its copy has caught up it acts, but the round is over and the chain does not take its root; the others' complaints about its messages stay unanswered, which is an omission; a dispute, if the session is taken that far, lists it as silent and blames nobody. Late is absent, as §12.2 says, and now for any driver.

**Cost.** None in bytes. One set lookup per earlier round and step.

### 13.2 Packed release (item 2)

**The rule** (`release.rs`). A decoded block polynomial is taken only if **2f + 1 votes lie on it** and its key is valid, in the unique-decoding branch and for every candidate of the list decoder (`list_decode_columns(…, quorum, …)`: `good.len() >= quorum && accept(&out)`, where `good` is the set of votes on the decoded rows after hidden ones are corrected). A candidate that fails either test is passed over, and the search goes on with the next candidate, the next draw of weights and the next multiplicity. The final count over the blocks and the rows of r is unchanged. So "no candidate is taken on fewer than 2f + 1 votes" is a property of the function, which is the hypothesis the proof lane's availability statement lacked.

**The reported failure does not reproduce** [RAN `packed_release_with_every_honest_vote_is_not_stopped_by_votes_on_other_polynomials`: the proof lane's schedule and a second one, 600 releases at n = 31 and 8 at n = 100, all release and name exactly the corrupt voters; the mutant without the count rule (M51) fails the test of the rule below and not this one]. Why [INFERRED, by the degree count]:
- The corrupt votes of that schedule lie on P′ = T + Z·Z_S·c per block, with Z vanishing on the ℓ_s slots, Z_S on f − 1 honest points and c a constant: the degree f + ℓ_s − 1 is used up. In the one combination that is list decoded, P′ − T is (Σ w_r c_r)·Z·Z_S. It vanishes at the points of S only, or (one draw in 3,329) everywhere. "Two further honest votes agree, each with probability 1/3329" does not occur: those agreements are one event.
- In general a candidate with the right slot values that is not T differs from it, in the combination, by Z·D with deg D ≤ f − 1. It meets at most f − 1 right votes unless D = 0, so at most 2f − 1 votes with f wrong ones, below the floor of 2f + 1 that the list decoder is asked for. If D = 0 the candidate's agreeing set holds every right vote, and the candidate is not within the unique radius of that set.
- Votes through f + 1 honest points do put a second candidate on 2f + 1 votes into the list, beside the true one. Its slot values are wrong and `KeyValid` refuses it (the second schedule of the test).

The rule is tested by itself [RAN `a_candidate_on_fewer_columns_than_the_quorum_is_passed_over`: a selector that admits only a decoy on nine votes; at a quorum of ten the decoder returns nothing, at nine the decoy].

**What did hold: wrong votes that hide together** (proof lane, fork `-rel`, on 13cf42d). §9.1 of the packed report bounds the event "14 wrong votes hide in one draw" by C(e, 14)·3329⁻¹⁴ < 10⁻³⁹. That product assumes the votes hide independently. Voters that choose their errors as multiples of one vector hide all at once when the weights are orthogonal to it: **probability 1/3329 per draw**, and then the true candidate's agreeing set is every vote and it does not decode. The redraw is what saves the call, and the draws were counted over all multiplicities together.
- Now **each multiplicity has eight draws of its own** (`DRAWS_PER_STAGE`). The 10⁻³⁹ of §9.1 is withdrawn.
- [RAN `wrong_votes_that_hide_together_cost_a_draw_and_each_multiplicity_has_eight`: n = 31, ten votes wrong by multiples of one vector, weights handed to the decoder: with seven hiding draws at every multiplicity the key is released and the ten named; with eight, nothing is.]
- **A hidden set can decode to something else, and then nothing asked for a new draw** (same fork, on 615b990). If the corrupt voters add δ_q·g(x) to block row q, with g of the stored degree vanishing at as many honest points, their votes lie on T + δg, which passes through those honest votes too. In a hiding draw the true candidate's agreeing set is every vote, and its nearest codeword is T + δg (27 votes away at n = 100, radius 29): it decodes, 73 votes lie on it, `KeyValid` refuses it. The loop drew again only when a candidate did *not* decode, so the pass ended; at the multiplicity that reaches the floor that ended the call: `Uncorrectable` with every honest vote present, about once in 3,329 releases against such votes, for stored widths of 3 or more (both default widths). **Now a pass that takes nothing is repeated if a candidate of its list did not decode or decoded to rows that some vote of its agreeing set is off.** At a multiplicity that reaches the right votes the true candidate is in every list, so a pass that loses it is always repeated, and eight are lost in a row with probability about 3329⁻⁸ against chosen votes [INFERRED; the proof lane's per-draw bound is e/((a − d)·3329)].
- A candidate that is refused although every vote of its agreeing set lies on its rows costs no new draw: nothing is hidden in it (true rows with the same combination would have every right vote in that set and on those rows, and would be those rows). Without this exception the voters' own polynomial, which is in every list with 73 votes, would cost eight list decodings at every multiplicity of every release.
- [RAN `hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again`: n = 100, the votes above. With every draw hiding but the second one at the multiplicity that reaches 67 votes, the key is returned on that draw and the 33 named; that draw lists both polynomials, the other one first with 73 votes against 67. With clear draws the decoder uses one draw per multiplicity.]

**The limits, as they are** (restating §9.1 of the packed report, whose "96 of 100 and 1,904 of 2,000" are limits of the list decoder's parameters and have not been release conditions since f98527c). With c validators missing and e voting wrong, e ≤ f:

| | f | 2f + 1 | released if and only if | f wrong votes need | nobody wrong needs |
|---|---:|---:|---|---|---|
| n = 100, unpacked and packed | 33 | 67 | c + e ≤ 33 | all 100 voters | 67 voters |
| n = 2000, unpacked and packed | 666 | 1,333 | c + e ≤ 667 | 1,999 of 2,000 | 1,333 voters |

- Any mix on or inside the boundary releases the key and names exactly the wrong voters: at n = 100, for example, 33 wrong and none missing, 16 wrong and 17 missing, none wrong and 33 missing. One more missing voter in any of them and nothing is released (`Insufficient` below 2f + 1 votes, `Uncorrectable` otherwise), and nobody is named.
- In the packed mode the same boundary holds because the list decoder reaches 2f + 1 right votes among any votes with at most f wrong at the default widths for these n (the proof lane's `release_reach_100`, `release_reach_2000`). For other n with honest votes missing the reach is not proved in general; the test of §12.1 allows for it.
- [RAN `release_tolerates_exactly_n_minus_2f_minus_1_missing_or_wrong_voters`: both modes; n = 100 at (c, e) = (0, 33), (33, 0), (17, 16), (32, 1), (1, 32), (0, 0), each with one more missing where it is on the boundary; n = 2000 at (1, 666), (667, 0), (334, 333) and one more missing in each. 17 s.]
- Time is not part of the condition but is what a caller meets first at n = 2000: f wrong votes among all voters decode at multiplicity 3 in seconds (§13.8).

### 13.3 The packed opening (item 3)

**The guard.** The king's claim of the public keys is taken only if **t + D_c + 1 members take part in the opening** (`Packed::opening_quorum`, `enough_take_part`): 9 of 10 at the smallest widths, 89 of 100 at the default ones. Of those at most t are corrupt, so D_c + 1 confirmations are honest **whoever is late**, and they fix the polynomial of degree D_c that the claim is checked against. The rule before (at most t members missing) left D_c + 1 honest confirmations only while corrupt and late members together were at most t; §12.4 ran the schedule in which a made-up key stood.
- Who takes part is fixed by the round `OSend`, before the king posts. With too few, the king is not asked: the three rounds of the claim are closed empty and the openings go on the chain at once. A forced fallback costs the openings and no wasted rounds.
- The coin of the claim check is made by the members that take part and are not benched; a claim is asked for only if those number more than t, so that one of them is honest.
- [RAN `a_claim_is_taken_only_from_an_opening_that_enough_members_take_part_in`: the schedule of §12.4 (three honest members late, three corrupt ones with the king): the claim is not asked for, the openings go on the chain, the keys are right, nobody is slashed. With four late: the same. With one late, nine take part, the king posts a made-up key and the others fit their confirmations as far as a polynomial of degree 5 lets them: six honest confirmations refuse it, the keys are right, the three are slashed. Under the rule before (mutant M29) the made-up key stands.]

**What a benched member is now.** Under the rule before, a benched member counted among the t that could be missing. Under this one only m − t − D_c − 1 members can be missing at all (1 of 10; 11 of 100), so a benched member that simply counted as missing would use that up for good: after two defections at n = 10 no claim could ever be taken again. So:
- **A benched member takes part by posting its opening on the chain in `OSend`.** Everyone checks it against the member's commitment and fingerprint (`opening_is_authentic`). An authentic opening is a true point of the polynomial whoever posted it, and counts towards the quorum like a confirmation (`Packed::chain_opened`).
- It is not asked for a coin or a confirmation and is not the king, as before, so it cannot hold anybody up. If it posts nothing it is missing; if it posts an opening that is not the committed one, or a round root, the chain shows a wrong post and it is slashed.
- Its opening is on the chain once: in the fallback it is read from `OSend`.
- Cost: one opening per benched member per session, 1/m of the fallback. At n = 100 with 96 keys that is 97 B per key and member, against 9.7 kB per key for the fallback [INFERRED from the length of an opening, 6,179 elements; the fallback is measured, §13.8].

**Who is benched.** As before, a member that took part and then posted something wrong or nothing. New, by the coordinator's decision: **a member that stayed out of an opening which went to the chain because too few took part.** A member that stays out of an opening that enough others take part in is not benched.

**The bound, and where it ends.**
- *A member that takes part and then defects sends an opening to the chain once per fault record.* After that it has no coin and no confirmation to withhold. [RAN `a_member_sends_an_opening_to_the_chain_by_its_silence_once`: three corrupt members in turn, five sessions, three fallbacks; the benched ones post their openings and the claim is taken again in sessions four and five.]
- *A member that was benched for staying out cannot send an opening to the chain later by defecting*, for the same reason. [RAN `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain`: two honest members late once; the next session carries their two openings on the chain and takes the claim; with one of them silent after that, the claim is still taken.]
- **Not bounded, and not boundable while the claim is safe for any lateness: more than m − t − D_c − 1 members that stay out, for as long as they stay out** (2 of 10; 12 of 100), benched or not. Reason: the others see t + D_c or fewer members take part. That is what they would see if that many honest members were late and t corrupt ones took part, and there the honest confirmations are D_c or fewer and the corrupt ones can fit theirs to a made-up key. A rule that takes the claim in the first case takes it in the second. Counting benched members as presumed faulty would bound it, and would put the integrity of the public key back on the round bound. [RAN, second half of `a_member_sends_an_opening_to_the_chain_by_its_silence_once`: with one benched member silent the claim is taken; with two or three, every session goes to the chain.]
- So the cost that corrupt members can impose for nothing is: 12 of 100 members silent in every opening make every session post its openings, 9.7 kB per key of chain at 96 keys. They cannot change a key or stop one. Removing even that needs a second way to open that is safe with fewer members, which is the release-with-anchors design of §12.1 applied to t̂ (the bit-slot prototype has it, `docs/mpc-2f-mode.md` §1); not built.
- **A late honest member pays too**: benched once, it posts its opening on the chain in every later session of the record. When a record ends is the deployment's decision (§12.5).

### 13.4 The square check must not open an unblinded pair (proof lane, fork `-sq`)

The packed square check opens three values that are blinded by one random pair, folded in at the last level with a Lagrange weight at that level's challenge r. If r is one of the points of the real pairs, the weight is zero and the opened pair is a real one: a public combination of the bit candidates. Probability below total/3329¹³ per session (2⁻¹⁴⁸ at one chunk), so the privacy statement for the code carried that term. Goyal and Song's protocol aborts there, and now the code does: no check value is posted, the session ends with `AbortReason::ExposingChallenge`, nobody is blamed, and it is run again (`Packed::fold_exposes`). [RAN `the_random_pair_of_the_square_check_has_weight_zero_exactly_at_the_points_of_the_real_pairs`, for the predicate against the weights; the abort itself cannot be met by a test.]

### 13.5 Timing and wiping (item 5; rows C1 to C11 of the input audit)

Fixed:
- **C3**: the range test of `s` and `e` in `KeyValid` looked at coefficients until the first one out of range. It now looks at all of them without a branch on a coefficient (`release::not_small`, tested on every field element). The leak was small (for the true key the old loop ran to the end as well; for a wrong candidate it stopped at a coefficient of something that is not the key), but the function is the one place that sees the key's coefficients one by one.
- **C5**: `PkState::erase` dropped `ga`, `gb`, `gz`, `mul_open` and `fp_blind` without overwriting them. It overwrites them.
- **C6**: the decoded `(ŝ, r)` lived in plain vectors. `decode_columns`, `decode_agreeing` and the list decoder return wiped buffers, every candidate included; `KeyValid`'s copy per candidate is wiped; `z` is wiped after it is copied into the key; the drawn weights of the list decoder are wiped.
- **C9**, the seed: `Party::footprint` compares it without a branch.
- **C10**: `Share`'s `Debug` prints the index and the length.

Not real, and why:
- **C1** (the collector's table lookup on `y = x²` in the packed mode): the squares are public in the unpacked protocol and are given to the adversary in every theorem; in the packed mode only a collector holds them because posting them would cost bytes, not because they are secret. The bit is the sign of `x`, which the lookup does not touch.
- **C2** (rejection sampling on a secret stream): the number of retries depends on the rejected samples only, which are discarded.
- **C4** (data-dependent control flow in the decoders): their inputs are votes, which are signed posts on a public chain.
- **C9**, equality of field elements: the derived `==` is used on posted values, on votes, and to decide things that are then published (a vote that disagrees is named).

Real and not fixed:
- **C7**: a party's kept shares (`Party::output`, `Kept::stored`) and the maps that `lib.rs` and `pool.rs` build from them are plain vectors with no wipe on drop. The maps hold every validator's shares in one process, which only the harness does; the type a deployment stores a share in is `Share`, which is wiped. A wipe-on-drop for `Party` and `PkState` is small and was left out for budget, not for a reason.
- **C8**: temporary copies inside a step (dealt rows, bits, clones of inbox bodies) are dropped unwiped before the erasure. They hold nothing that `Party::erase` does not also hold at that moment; after the erasure they are freed memory that was not overwritten.
- **C11**: `BftHarness` derives its vote keys from public values. It is a harness; a deployment brings its keys.
- None of C5 to C8 can be told from its absence by a test in safe Rust (the crate forbids `unsafe`), so none has a mutant.

### 13.6 The proof lane: what blocks the three deviations, and the rules that changed

**Item 4.** Asked of `mpc-proof4` at the start: what in the code is in the way of (a) a deviating set that grows inside an attempt, (b) deviations on the rows of r in the game, (c) the map from wire messages to error vectors. Its answer [READ, bus, 11:36Z and 11:58Z]: "nothing here failed because of the code".
- (a) is proof work (a staged form of the lemma that lifts a statement for a fixed set to adaptive corruption). **It comes with a finding about the bound, not about the code** [the proof lane's, INFERRED there until its build is green]: if parties can be corrupted between the check coin and the check posts, the members that bind a check are those still honest when the values are posted, and an adversary that has read the challenge chooses which positions bind. The soundness term of a check is then (e + 1)/3329¹³ with e corruptions left, not 1/3329¹³. With e ≤ 666 that is below 2⁻¹⁴²; the statement for the code has to carry the factor.
- (b) is proof work (a fifth error component; the check-level fact was proved).
- (c): the deal round is proved against `receive_deals` as coded (what deviating dealers send, a missing or wrong-length message read as zeros with a complaint, is the honest rows plus one linear error over all extracted rows). Squares, announcements and check posts are proof work; where the model has dealt masks and the code pair streams, the model moves.
- Offered and not built: a function under the `conformance` feature that returns, for a finished unpacked session, each honest member's held share per extracted row and the row extracted from the honest dealers alone, so that a test binds the model's error vectors to the code. The proof lane calls it a binding and not a blocker; its fork `mpc-proof4-dev2` has the shape it wants.

**Rules that changed.** Sent on the bus with the commit of each (13cf42d, 615b990, 6f4ec59): finality and the functions that check it; `complaints` and `resolve_dispute` return an `Option`; the acceptance rule of the packed release and where the count sits; draws per multiplicity and when a pass is repeated; the quorum of the opening, on-chain openings of benched members, who is benched, what is and is not bounded; the abort on an exposing fold challenge. `pqtr_mpc::conformance::{replay, readable}` exist for the binding of the dispute rules.

### 13.7 Tests and mutations

**Suite** [RAN on the build box on the sources of `6f4ec59`, the last commit that changes the crate's sources: `cargo test --release -p pqtr-mpc --lib`]: **114 tests, all pass**, in 52 s. (104 before this section. New: the ten tests named in §13.1 to §13.5. Changed: `a_claim_is_taken_only_…` replaces `a_claim_is_not_taken_from_an_opening_that_too_many_members_are_missing_from`; `a_member_sends_an_opening_to_the_chain_by_its_silence_once` and `a_party_that_has_not_erased_by_delta_is_not_relied_on` follow the new quorum; the three hand drivers close their rounds.)

**Mutations**: `crates/pqtr-mpc/research/mutations.py`, 64 entries (44 of §12.8, of which M29 is rewritten for the new guard, and M45 to M64).

[RAN on the build box, in a private copy of the sources of `6f4ec59` (the same bytes, by checksum), each mutant against the whole lib suite, after a baseline of 114 passed. The copy was built without link-time optimisation, which shortens a build and changes no verdict; the suite above ran with the standard profile.] **64 of 64 fail at least one test. Survivors: none.**

| Mutant | What it breaks | Failing tests (up to four) |
|---|---|---|
| M01 | release: no quorum on the agreeing votes | `release_fixes_z_by_2f_plus_1_agreeing_votes_and_never_releases_a_forged_r`, `a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens`, `release_tolerates_exactly_n_minus_2f_minus_1_missing_or_wrong_voters`, `the_release_boundary_is_2f_plus_1_right_votes_in_both_modes` and 1 more |
| M02 | coin: a missing commitment or reveal is filed as a wrong post | `regression_unreadable_relay_never_blames_honest_recipient`, `silence_is_absence_and_only_a_wrong_post_is_slashed`, `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `a_party_that_complains_about_more_than_could_be_corrupt_is_excluded` and 2 more |
| M03 | coin: a reveal that does not open, or a commitment that is not one, is filed as missing | `silence_is_absence_and_only_a_wrong_post_is_slashed`, `claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators` |
| M04 | coin: a commitment post that is not a commitment is filed as missing | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M05 | a message due on the chain and not readable there is never a wrong post | `regression_non_canonical_field_elements_are_rejected`, `regression_unreadable_relay_never_blames_honest_recipient`, `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M06 | an unanswered complaint is always a wrong post | `regression_message_delivered_after_its_round_never_blames_the_recipient`, `round_root_without_a_valid_signature_silences_its_sender`, `silence_is_absence_and_only_a_wrong_post_is_slashed`, `a_king_that_withholds_a_return_answers_on_the_chain_or_is_excluded` and 1 more |
| M07 | a root post without its author's signature is an omission | `round_root_without_a_valid_signature_silences_its_sender` |
| M08 | dispute: no reveal is a wrong post | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M09 | dispute: a post that is no reveal is an omission | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M10 | dispute: a missing chain post is a wrong post | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M11 | dispute: a chain post that differs from the replay is an omission | `equivocation_in_dispute_is_blamed`, `regression_forged_or_foreign_messages_in_a_dispute_are_ignored`, `regression_kernel_shift_of_announced_squares_is_caught`, `regression_non_canonical_field_elements_are_rejected` and 3 more |
| M12 | dispute: a recipient that neither complained nor presents is not excluded | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `fuzz_arbitrary_deviations_never_blame_honest`, `a_message_that_arrives_after_its_round_was_closed_is_not_stored` |
| M13 | dispute: a recipient that neither complained nor presents is blamed (the rule before) | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `a_message_that_arrives_after_its_round_was_closed_is_not_stored`, `a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed` |
| M14 | dispute: a relay that is missing from the chain is a wrong post | `regression_unreadable_relay_never_blames_honest_recipient`, `a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed` |
| M15 | a party with a wrong post is also listed as silent | `equivocation_in_dispute_is_blamed` |
| M16 | driver: silent parties are not excluded | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, `regression_unreadable_relay_never_blames_honest_recipient`, `round_root_without_a_valid_signature_silences_its_sender` and 8 more |
| M17 | driver: silent parties are slashed | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, `regression_unreadable_relay_never_blames_honest_recipient`, `silence_is_absence_and_only_a_wrong_post_is_slashed` and 4 more |
| M18 | driver: the corrupt bound falls only for slashed parties | `a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded`, `fuzz_arbitrary_deviations_never_blame_honest`, `regression_message_delivered_after_its_round_never_blames_the_recipient`, `regression_unreadable_relay_never_blames_honest_recipient` and 8 more |
| M19 | dispute: two readable messages for one slot blame nobody | `equivocation_in_dispute_is_blamed` |
| M20 | record: a run does not start from the excluded members of the record | `fault_records_outlive_a_run_and_a_restart` |
| M21 | record: an aborted attempt is not written to the record | `fault_records_outlive_a_run_and_a_restart` |
| M22 | record: a wrong post in an output phase does not exclude its author later | `fault_records_outlive_a_run_and_a_restart` |
| M23 | record: bytes after an encoding are accepted | `fault_records_outlive_a_run_and_a_restart` |
| M24 | record: a run does not start from the pairs of the record | `fault_records_outlive_a_run_and_a_restart` |
| M25 | opening: a benched member counts as taking part | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M26 | opening: a benched king stays the king | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M27 | opening: nobody is benched for sending it to the chain | `a_claim_is_taken_only_from_an_opening_that_enough_members_take_part_in`, `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M28 | opening: a benched member still reveals its coin of the claim check | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M29 | opening: the claim is taken while at most t members are missing (the rule before; N15) | `a_claim_is_taken_only_from_an_opening_that_enough_members_take_part_in`, `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain`, `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| M30 | leaves: the leaf does not contain the salt | `merkle_leaves_of_messages_are_salted` |
| M31 | leaves: every salt is zero | `merkle_leaves_of_messages_are_salted` |
| M32 | a message from a validator outside the session is read | `merkle_leaves_of_messages_are_salted` |
| M33 | a message of a closed round is stored | `a_message_that_arrives_after_its_round_was_closed_is_not_stored`, `a_step_closes_the_rounds_it_reads_and_nothing_is_decided_on_a_round_that_is_not_final` |
| M34 | opening: a member that was not in the opening is benched for the fallback too | `a_claim_is_taken_only_from_an_opening_that_enough_members_take_part_in`, `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| M35 | release: 2f agreeing votes are enough | `honest_keygen_interop_libcrux_and_z_from_shared_randomness`, `regression_evidence_cannot_frame_honest_validator`, `release_fixes_z_by_2f_plus_1_agreeing_votes_and_never_releases_a_forged_r`, `a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens` and 4 more |
| M36 | a key generation is planned with fewer than 2 * degree + 1 honest members | `fault_records_outlive_a_run_and_a_restart` |
| M37 | inbox: any number of messages is stored for a slot | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |
| M38 | inbox: a message that does not open under its sender's root is stored | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |
| M39 | inbox: a message of a length the plan does not give its slot is stored | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |
| M40 | a rejected root signature is verified again at every question | `a_root_is_verified_once_whether_it_is_accepted_or_rejected` |
| M41 | a root signature of the wrong length is verified | `a_root_is_verified_once_whether_it_is_accepted_or_rejected` |
| M42 | a list of complaints in any order is a post | `a_list_of_complaints_is_well_formed_or_no_post_and_is_never_scanned` |
| M43 | a malformed post is not marked when it is put on the chain | `regression_non_canonical_field_elements_are_rejected`, `a_list_of_complaints_is_well_formed_or_no_post_and_is_never_scanned` |
| M44 | inbox: a message in a slot the plan does not have is stored | `an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else` |
| M45 | a party acts for a round on a chain in which an earlier round is not final | `a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed` |
| M46 | the chain admits a post of a round that is final | `a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed` |
| M47 | a party lists what is missing of a round that is not final | `a_step_closes_the_rounds_it_reads_and_nothing_is_decided_on_a_round_that_is_not_final` |
| M48 | a party answers complaints before the complaint round is final | `a_step_closes_the_rounds_it_reads_and_nothing_is_decided_on_a_round_that_is_not_final` |
| M49 | a dispute is judged on a chain whose dispute round is not final | `a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed` |
| M50 | a step does not close the point-to-point rounds it reads | `transcript_independence_and_unmasked_mutants_caught`, `a_step_closes_the_rounds_it_reads_and_nothing_is_decided_on_a_round_that_is_not_final` |
| M51 | release: a candidate of the list decoder is taken on fewer than 2f + 1 votes | `a_candidate_on_fewer_columns_than_the_quorum_is_passed_over` |
| M52 | opening: a benched member's opening on the chain does not count | `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain` |
| M53 | opening: a claim is checked with a coin of t members or fewer | `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain` |
| M54 | opening: a member that stays out of an opening that goes to the chain for want of members is not benched | `a_claim_is_taken_only_from_an_opening_that_enough_members_take_part_in`, `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain`, `a_party_that_has_not_erased_by_delta_is_not_relied_on` |
| M55 | opening: an opening on the chain that is not the committed one counts | `a_member_sends_an_opening_to_the_chain_by_its_silence_once` |
| M56 | opening: the rounds of the claim are run although too few take part | `a_claim_is_taken_only_from_an_opening_that_enough_members_take_part_in`, `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain` |
| M57 | KeyValid: a coefficient of 3 or -3 is in range | `a_coefficient_is_small_exactly_in_minus_two_to_two` |
| M58 | opening: a benched member posts its opening a second time in the fallback | `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain` |
| M59 | opening: a benched member sends its opening to the king and not to the chain | `a_member_sends_an_opening_to_the_chain_by_its_silence_once`, `a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain` |
| M60 | release: only the first multiplicity of the list decoder draws again | `hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again`, `packed_release_with_every_honest_vote_is_not_stopped_by_votes_on_other_polynomials`, `wrong_votes_that_hide_together_cost_a_draw_and_each_multiplicity_has_eight` |
| M61 | square check: only the first real point counts as an exposing challenge | `the_random_pair_of_the_square_check_has_weight_zero_exactly_at_the_points_of_the_real_pairs` |
| M62 | release: one draw of weights per multiplicity | `hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again`, `wrong_votes_that_hide_together_cost_a_draw_and_each_multiplicity_has_eight` |
| M63 | release: a pass is repeated only if a candidate did not decode, not if one decoded to other rows | `hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again` |
| M64 | release: a refused candidate that hides nothing costs a new draw | `hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again` |

M60's second test fails by chance: its 600 releases have votes that hide together once in 3,329 draws, and without a new draw such a release fails. That is the event of §13.2 met in passing, about one run in six.

Not in the list: the count in the unique-decoding branch of the packed release (with 2f + 1 right votes a valid polynomial within the unique radius is the true one, and below that nothing is released either way, so the mutant is equivalent); the wiping changes (§13.5); the abort of §13.4 beyond its predicate.

**Not run by this lane**: the tests of `crates/pqtr-conformance`. Its hand-driven session (`keybits_session.rs`) was changed to close its rounds and compiles against this crate on the build box; the model runner it compares with is built for the laptop, which takes no builds.

### 13.8 Measurements

`docs/MPC_BENCH.txt` and `docs/MPC_BENCH.md` are regenerated at `615b990` (`crates/pqtr-mpc/research/bench.sh`), all but the n = 2000 key generation, which is kept as measured on 2026-12-21. The build box had a load average of 41 to 47 on 24 threads: byte counts are exact, times are upper bounds.

**Honest sessions are unchanged to the byte** from §12.9 [RAN]: unpacked, n = 100: 72,883 B sent per validator per key (27,519 with 8 keys); packed, n = 100: 9,857 B with 12 keys and 4,617 B with 96, chain 25,281 B per key; 10 and 34 rounds. Finality, the release rule and the quorum of the opening cost no bytes in a session where everybody takes part.

**The opening** [RAN, `--fallback`, n = 100]: one member that withholds its coin of the claim check sends 926.9 kB of openings to the chain at 96 keys (9.7 kB per key) and 120.5 kB at 12 keys (10.0 kB per key), as before. One opening is 9,269 B at 96 keys, which is what a benched member posts in each later session: 97 B per key [INFERRED from the measured total of 100 openings]. The forced fallback of §13.3 (twelve members staying out) costs the same 9.7 kB per key and three chain rounds fewer; it was not run in the bench.

**Release** [RAN, `--release`], packed shares, one key shared by a trusted dealer:

| n | silent | wrong | votes | right votes | decoded | time | outcome |
|---:|---:|---:|---:|---:|---|---:|---|
| 100 | 0 | 0 | 100 | 100 | unique | 1.1 ms | released |
| 100 | 0 | 33 | 100 | 67 | multiplicity 3 | 13.6 ms | released, 33 named |
| 100 | 5 | 28 | 95 | 67 | multiplicity 2 | 3.9 ms | released, 28 named |
| 100 | 11 to 33 | 22 to 0 | 89 to 67 | 67 | unique | 0.5 to 3.6 ms | released, all wrong named |
| 100 | 0 | 33 | 99, 98, 96, 95 | 66 to 62 | not asked below 67 | 2 to 10 ms | `Uncorrectable` |
| 2000 | 0 | 0 | 2,000 | 2,000 | unique | 0.2 s | released |
| 2000 | 0 | 666 | 2,000 | 1,334 | multiplicity 3 | 5.5 s | released, 666 named |
| 2000 | 111 | 555 | 1,889 | 1,334 | multiplicity 2 | 1.6 s | released, 555 named |
| 2000 | 222 to 666 | 444 to 0 | 1,778 to 1,334 | 1,334 | unique | 0.1 to 0.5 s | released, all wrong named |
| 2000 | 0 | 666 | 1,976, 1,952, 1,904, 1,903 | 1,310 to 1,237 | not asked below 1,333 | 1.1 to 5.0 s | `Uncorrectable` |

The rows that release are on or inside the boundary c + e ≤ n − 2f − 1 of §13.2; the rows that do not are past it. (The bench's rows at n = 2000 have 1,334 right votes, one more than the quorum; the boundary itself is in the test of §13.2.)

### 13.9 Open after this lane

1. **A function that binds the model's error vectors to the code** (§13.6), and the Rust test that runs the proof lane's executable `blamed` and `silent` against `resolve_dispute` (the model side is written, `conformance::{replay, readable}` exist; the test belongs to `crates/pqtr-conformance`).
2. **Members that stay out of openings** (§13.3) can make every packed session post its openings. Bounding that needs an opening that is safe with fewer members.
3. **The privacy of a session after a silent exclusion** still rests on the round bound (§12.2: the corrupt bound falls for a silent party). The opening no longer does; this does. The mode of `docs/mpc-2f-mode.md` does not have the problem.
4. **Wiping**: C7, C8 (§13.5).
5. **Privacy against 2f**: plan only.
6. **A deployment's driver** must judge coins, unanswered complaints and output posts only on final rounds (§13.1); `Party` and `resolve_dispute` check for themselves.
7. **The paper** (`papers/threshold-mlkem`) and `docs/CONFORMANCE.md` describe the release and the opening as they were before this section; the rows of the conformance table for the packed release and for the dispute rules are with their lanes.
8. Open items 2 to 6 and 9 of §12.10 stand.

### 13.10 Commits and files of this section

| Commit | |
|---|---|
| `13cf42d` | finality (`Chain`, `Plan::sequence`, `Party`); the acceptance rule of the packed release and the tolerance test; the quorum of the opening, on-chain openings of benched members; C3, C5, C6, C9, C10; `conformance::{replay, readable}` |
| `615b990` | draws per multiplicity; the abort on an exposing fold challenge; `not_small`; the mutation list |
| `6f4ec59` | a pass of the list decoder that may have lost the true candidate is repeated |
| (next) | this section, `docs/mpc-2f-mode.md`, the README, `docs/MPC_BENCH.md` and `.txt` |

## 14. 2026-12-23: the square check under corruption after the coin, and release by anchors

Lane `routef`. Notes: `docs/horizon/04-precoin-commitment.md` (the precoin note), `docs/horizon/notes-from-01.md`, Route F of the workshop's L12 lane (`lanes/L12-full-quorum/report.md` §3.2), `docs/mpc-2f-mode.md` §3 to §4, the audit's finding 14. Tags as in §11 ([READ], [RAN], [INFERRED]). Every test count, mutation result and measurement below was taken on the build box on a synced copy of the tree; the saved outputs are in `crates/pqtr-mpc/research/`.

### 14.0 Status

| Item | Status |
|---|---|
| What fails today under late corruption | **Established in the code** (§14.1): with the dealt degree-`2f` blind each late set has its own passing challenge (220 of 220 sets at n = 13). |
| Repair of the unpacked checks | **Built** (commit `a10fa08`): the square check's blind is assembled from `f` sharings of degree `f`; nothing is dealt at degree `2f`; C2 and its family are gone. Bound computed from the code's parameters by a script (§14.3). |
| Release shares checkable one by one | **Built, both modes** (§14.4 to §14.6): anchors in key generation (both engines), refresh and reshare; release is interpolation of any `degree + 1` valid votes; the count rule, the list decoder and `gs.rs` are deleted. |
| Evidence with one witness | **Built**: `InvalidShareEvidence` is the signed vote and the validator's anchor entry; no honest vote is ever evidence. |
| Bytes added, time saved, packed tolerance before and after | **Measured** (§14.7). |
| Packed checks under late corruption (the note's Level 0 for packed) | **Not built** (§14.9): the `Dc` checks keep their unique-regime tolerance (11 of 33 late corruptions at n = 100, 284 of 666 at n = 2000), and the theorem the note would rest the rest on does not cover the code's challenges. |
| Privacy against more than `f` | **Analysed** (§14.10): the two changes do not give it; they remove the two reasons the degrees were tied to `f`. |

### 14.1 What fails today: the counterexample in the code

The model's counterexample (the stopped worker's `Late_Square_Instance`, reproduced by the precoin note's §A: 126 passing challenges against 105) is about a model with one check of degree `2f`. The code as it was had two: C2, the degree check of family 1 (26 rows dealt at degree `2f` with secret zero, 13 of them C2's own blind and 13 the square check's blind), and C3, the square check. A late corruption has to make both pass on the same set of members, and their challenges are independent. So the question for the code is whether each late set still has its own passing challenges, and I asked it of `check_values` itself.

`research/late-square-before.rs` (the test module as it was run once, against the tree before `a10fa08`; output `late-square-before.out`): n = 13, f = 4, party 0 corrupt from the start and dealing random errors `δ1`, `δ2` on two chunks of family 1 to the twelve others; after the coin the adversary corrupts three of them and posts, for itself and for those three, what fits the nine that are left. The test sets C2's challenges on a line through two weights, so that the error C2 sees at member `j` is `V (g δ1_j − δ2_j)`, and the wrong square's weight in the plane of the two blind coordinates the errors reach. On a set `T` of nine, "zero at 0" holds for C2 at `g_T = λ_T(δ2)/λ_T(δ1)` and for C3 at `λ_T(δ1) U1 + λ_T(δ2) U2`. [RAN] **For each of the 220 late sets, `check_values` accepts a wrong square at that set's own challenge pair; the 220 pairs are distinct; with no late corruption none is accepted.**

What follows for the bound. Each late set is one pair of independent conditions over `K = GF(3329^13)`, so the probability that some late set passes is at most `N/|K|^2`, with `N` the number of sets of at most `e` members. That is 2^-215 at n = 100: **the code at n = 100 was sound**, by a margin the model (`N/|K|`, 2^-63) does not show, because the model has no C2. It exceeds 2^-128 from n = 196 and 1 from n = 337 (`research/late-soundness.out`), so for the unpacked protocol at n = 400, 1000 or 2000, which `Params::new` admits, there was no bound at all. The precoin note's sentence "the pass probability at degree 2f is about the number of late sets over |K|" is right for the model and wrong for the code by that square; its conclusion, that the dealt blind has to go, stands.

### 14.2 The repair: the blind assembled from sharings of degree `f` (commit `a10fa08`)

`Party::square_blind`: in coordinate `c` of `K`, member `j`'s share of the blind is `Z_c(x_j) = Σ_{i<f} x_j^{i+1} b_{i,c}(x_j)`, with `b_{i,c}` the `13 f` rows of family 0 named by `Plan::square_blind_rows` (after the blind of the degree check, the bit candidates and the rows of `r`). `Z_c` has degree at most `2f` and is zero at 0 whatever the dealers did, so it needs no check of its own: family 1 and C2 are deleted, and the degree check C1 covers the new rows with every other row of the one family.

Why it holds when corruption follows the coin (the precoin note's Theorem 2, whose proof I checked; it is a short argument): once C1 passes on the members that are left with every row of degree `f` there (the event whose complement C1's late bound covers), the values those members post for the square check are values of one polynomial `G = Z + Σ γ_m (x_m^2 − y_m)` fixed before the coin, whichever members are left. All `n` posts must lie on one polynomial of degree `2f`, and it agrees with `G` on at least `2f + 1` points, so it is `G`, and "zero at 0" is `G(0) = 0`: the static test. The choice of the late set selects nothing.

Why `f` rows and not fewer (the note's uniformity argument, which I checked): given the shares of `c ≤ f` members, `Z` is uniform up to `x V_C(x) h(x)` with `h` uniform of degree at most `2f − c − 1`, so the opened polynomial is uniform in the coset the corrupt members' own shares leave. With fewer rows the opening gives linear equations in the bit candidates.

Cost: `13 f − 26` extracted rows more per session, one check value fewer, no round. At n = 100 a session of 8 keys sends 27,603 B per validator per key with it, against 27,519 B in the measurement of §12 (taken before the leaf salts' last change; not a clean comparison). [RAN `anchor-bench-before.out`, first table.]

Tests (`src/tests_late.rs`), on the code:
- `the_challenge_that_beats_a_degree_2f_check_on_a_late_set_is_refused_by_the_degree_check`: the adversary of §14.1 moved to the only family there is (errors on two chunks of the blind's rows, every honest member hit, C1's challenges on the same kind of line): for each of the 220 late sets, the challenge that would beat a degree-`2f` zero-at-0 check on that set is refused by C1 on that set (`CheckFailure::Degree`); and, exhaustively over the 3,329 points of the line and the 220 sets, no challenge makes the error of degree `f` on any set (four conditions on one unknown).
- `once_the_degree_check_holds_the_square_check_does_not_depend_on_who_is_left`: errors only at three honest members `S0`; with `S0` corrupted late, C1 passes and the square check refuses a wrong square at eight challenges and accepts the right one; every other late set leaves an error and C1 refuses.
- `the_square_checks_blind_is_assembled_from_f_rows_of_degree_f`: in an honest session the opened blind is the assembled sum at every member, has degree exactly `2f` and is zero at 0.
- Mutants M65 (blind from one row) and M66 (blind not zero at 0) are killed (§14.8).

### 14.3 The bound, computed from the code's parameters

`research/late-soundness.py` reads `EXT_DEG`, `Z_ELEMS`, `BITS_PER_KEY`, `main_rows_for`, the rows of family 0, the packed degrees and the default widths from the sources (and stops if a formula is no longer written as it expects). Per attempt, worst case `a = 0`, `e = f`:

`ε ≤ (R((2e + f + 1)e + 1) + e)/|K| + 1/|K| + f · keys/|K|`

(the degree check under late corruption, `c1_error_caught_late`, machine-checked, with `R` the rows it combines; the square check, its polynomial then fixed; an anchored share committed wrong passing its fingerprint, §14.4). [RAN `late-soundness.out`]

| n | keys | R | after the repair | literature constant `2n/|K|` | before: the code `N/|K|^2` | before: the model `N/|K|` |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 8 | 50,043 | 2^-124.8 | 2^-143.3 | 2^-215.4 | 2^-63.3 |
| 400 | 8 | 51,343 | 2^-120.8 | 2^-141.2 | no bound (2^59) | no bound |
| 2000 | 1 | 14,897 | 2^-117.9 | 2^-139.9 | no bound | no bound |
| 2000 | 8 | 58,272 | 2^-115.9 | 2^-138.9 | no bound | no bound |
| 3328 | 8 | 64,031 | 2^-114.3 | 2^-138.2 | no bound | no bound |

At n = 100 the bound after the repair (2^-124.8, with the machine-checked constant) is weaker than the code's before it (2^-215), because the machine-checked late bound for C1 carries the factor `R(2e + f + 1)e`; with the literature's constant (ePrint 2020/654, Theorem 3.1, which the precoin note read the statement of and I did not re-read) it is 2^-143. The repair is what gives a bound at all from n = 337 on, with no loss of resilience: every late corruption up to `f`, `n = 3f + 1`, thirteen coordinates.

### 14.4 Anchors: what is committed, posted and checked

`src/anchor.rs`. In the session that makes a stored share, before the check coin, each holder commits to one Merkle root over its leaves, one per key:

`leaf = H('pqtr/mpc/v2/anchor-leaf' ‖ session ‖ validator ‖ key ‖ salt (32 B) ‖ mask share (one element of K) ‖ anchored share)`

and after the coin posts, per key, `ψ = ⟨ρ, anchored share⟩ + mask share` with `ρ = rho(coin, key)`. Per key, all `n` fingerprints must lie on one polynomial of the stored degree. A vote is (share, mask share, salt, path); it is **valid** if it opens the validator's leaf and has the validator's fingerprint (`KeyAnchor::admits`).

Why a valid vote is the generated share whenever its validator was corrupted (the precoin note's Theorem 4, which I checked): the honest fingerprints are at least `2f + 1`, more than the stored degree, and are values of `⟨ρ, S⟩ + M`, so that is the one polynomial all `n` lie on. A validator honest when it committed hashed its true share, and only that opens its leaf. One corrupt when it committed hashed some `(σ′, μ′)` before `ρ` existed, and its vote is valid only if `⟨ρ, σ′ − σ⟩ = μ − μ′`: probability `1/|K| = 2^-152` per validator and key (and a hash collision). Neither half alone suffices, and a test shows each: a share made after the coin to fit the fingerprint (one linear equation) does not open the leaf; a validator that committed to a share of its choice and posts the honest fingerprint has a vote that opens its leaf and does not fit.

The fingerprint field is `K` itself (13 coordinates). The precoin note leaves the choice open (2 to 11 coordinates). A wrong share that passes is not caught by anything else when it is wrong only in the rows of `r`: `ek` binds `ŝ` and nothing public binds `z`, so two releasers with different sets of valid votes would hold different keys. That makes the per-share error the protocol's other statistical error, and `K` is the field the checks already use; four coordinates (2^-47) would save 13 B per validator and key of public record and need arithmetic of their own.

Where it sits in each kind of session (`AnchorPlan` on the session plan):

| session | the mask sharings | what is anchored | the check of the fingerprints |
|---|---|---|---|
| unpacked key generation | `13` rows per key at the end of family 0, degree `f` | the stored share, which the commit round can compute (the announced squares are final by then) | in `check_values`, all or abort; a failure is replayed and blamed like every check |
| packed key generation | family `FANCHOR`, 13 objects per requested key, degree `Ds` | the stored blocks and the rows of `r` (the blocks exist after `TReturn`) | in the packed `check_values`, values 10 on, all or abort, replayed |
| reshare (new committee) | a family on the new committee, degree `f2` | `−M′`, with the offset `W` in the anchor: the share `W − M′` is fixed only after the coin | in `check_values`, all or abort, replayed |
| refresh | a family of degree `Ds` | the old share plus the refreshing rows | **not** replayable: a dispute does not publish old shares. `Plan::refresh_anchor_faults`: at stored degree `≤ f` (unpacked) the fingerprints are decoded, the members off the polynomial are slashed and their anchor records void (they keep no share); above `f` (packed) decoding could put honest members off a polynomial of corrupt members' making, so the attempt ends naming nobody (`AbortReason::AnchorUndecided`) and the old shares and anchors stay |

The packed-refresh row is a real limitation and a new finding: f corrupt validators can stop the proactive refresh of a packed pool (never its release, and never with a wrong share installed). Removing it needs the fingerprints to be checkable when they are posted, which is the precoin note's Level 1 (one-time tags, its §4.3), or a stored degree of at most `f`.

The dispute replay compares a refresh member's posts without the anchor root and the fingerprints (`Plan::replayable`); a mutant that compares them blames honest members (A08).

The pool keeps each slot's anchor and commits to all of them under `KeyPool::anchor_root`, which changes with every refresh and reshare; the pool root over `(slot, ek)` does not change.

### 14.5 Release by interpolation; the boundary; evidence with one witness

`Params::release_attributed(ek, anchor, votes)`: every vote is checked by itself; the valid votes are sorted by validator; the first `degree + 1` are interpolated (blocks at the slot points, `r` at 0, which has degree `f`, below the stored degree); `KeyValid` is checked as a sanity test (its failure would mean a broken binding). Invalid votes are listed. Fewer than `degree + 1` valid votes: `Insufficient`.

**Tolerance**, with `c` validators missing and `e` voting wrong: released if and only if `c + e ≤ n − degree − 1`.

| | before (count rule) | after |
|---|---:|---:|
| n = 100 unpacked (degree 33) | 33 | 66 |
| n = 100 packed (degree 40) | 33 | 59 |
| n = 2000 unpacked (degree 666) | 666 | 1,333 |
| n = 2000 packed (degree 793) | 666 | 1,206 |

[RAN `anchored_release_on_both_sides_of_its_boundary`: n = 100 and n = 2000, both modes, dealt keys with dealt anchors (`anchor::dealt`; generation at these sizes is measured, not tested), the splits `(0, f)`, `(f, 0)`, `(f/2, f/2)`, `(0, 0)` and, on the boundary, `(slack − f, f)`, `(slack, 0)`, `(0, slack)`, `(slack/2, slack/2)`, each with one more missing; wrong votes of five kinds (a block or an element of `r` shifted, another mask share, another salt, another validator's share). On the boundary the key is released and exactly the wrong voters named; one more missing gives `Insufficient` and names nobody. 2.7 s for the whole test. `generated_keys_release_from_any_degree_plus_one_valid_votes`: the same on keys the protocol generated and anchored, n = 10, both modes, every number of wrong votes up to the boundary and one past it.]

Within the fault model (`c + e ≤ f`) both rules release; what changes there is that no decoder runs and a wrong vote costs nothing. Outside it (honest validators offline) a release now needs `degree + 1` votes, not `2f + 1`: at n = 2000 unpacked, 667.

**Evidence** (`bft::InvalidShareEvidence`): the signed RATIFY and the accused validator's `AnchorEntry`, tied to the pool's anchor root (and the pool entry to the pool root). It holds if the vote's bytes are not a share and an opening, or the share does not open the leaf or does not have the fingerprint. An honest vote always passes, so no evidence names an honest validator, whatever other validators sign; and none needs witnesses. [RAN `regression_evidence_cannot_frame_honest_validator`: every honest vote under its own entry and under another's; each of five kinds of wrong vote convicted alone; a forged entry convicts nobody. `packed_evidence_cannot_frame_an_honest_validator`: the padding attack of P0-4 has nothing to work on. `end_to_end_bft_rounds_sealed_sibling_evidence_and_fork`, `a_bad_share_recorded_after_the_key_opened_is_evidence`: on the harness.] The `Releaser` judges each recorded RATIFY as it reads it and opens a slot at `degree + 1` valid votes.

### 14.6 What a corrupted validator can still do

- Corrupt when it commits: commit to anything. Generation is not slowed (nothing opens the leaf then); its votes are not valid, so it is an erasure at release, and each wrong vote is evidence. [RAN `a_validator_that_committed_to_a_wrong_share_cannot_vote_validly`]
- Honest when it commits and corrupted after the coin: post a fingerprint that fits a share of its liking. It is off the polynomial the honest fingerprints fix; the session aborts and the replay names it. [RAN `a_fingerprint_posted_after_a_late_corruption_is_refused_and_its_author_named`, both modes] Under all-or-abort its other move is silence, which aborts and excludes it, as before.
- Present one key's opening with another key's share: the leaf includes the key's index. [RAN `a_vote_opens_only_the_leaf_of_its_own_key`]
- In a refresh, unpacked: a wrong fingerprint is decoded and slashed; packed: it stops the refresh (§14.4). [RAN `a_wrong_fingerprint_in_a_refresh_is_decoded_unpacked_and_stops_the_refresh_packed`]

Under late corruption the anchors' check in the packed mode is a degree check of degree `Ds` on dealt rows (the stored blocks come from the storage kings). It is proved by unique decoding for `e ≤ 2f − Ds` late corruptions: 26 of 33 at n = 100, 539 of 666 at n = 2000. Beyond that see §14.9. In the unpacked mode the stored share and the masks are derived from the rows of family 0, so the anchors' check is a derived check and holds at every `e ≤ f` (§14.2's argument).

### 14.7 Cost and time

Same machine, same runs, before (tree at `a10fa08`) and after (`research/anchor-bench.sh`, outputs `anchor-bench-before.out`, `anchor-bench-after.out`; times from a shared machine):

| | before | after | added |
|---|---:|---:|---:|
| unpacked, n = 100, 8 keys: B sent per validator per key | 27,603 | 27,664 | 61 |
| of which own chain posts | 2,094 | 2,118 | 24 (20 B fingerprint, 32/8 B root) |
| chain per key (all posts) | 209,372 | 211,772 | 2,400 |
| packed, n = 100, 96 keys: B sent per validator per key | 4,617.4 | 4,655.0 | 37.6 (17.3 of mask dealing, 20.3 of fingerprint and root) |
| chain per key | 25,280.6 | 27,313.7 | 2,033 |
| vote, packed n = 100 (1 key / 96 keys a session) | 195 | 251 / 475 | 56 + 32 per level of the path |
| vote, packed n = 2000, 1 key | 60 | 116 | 56 |
| vote, unpacked | 1,203 | 1,259 | 56 (1 key) |

The public record per key is one root (shared by the session's keys) and 20 B of fingerprint per validator: 2.0 kB at n = 100, 40 kB at n = 2000. The precoin note's E3 estimated 0.3 to 33 kB for fields of 2 to 11 coordinates; at 13 coordinates the n points cost 40 kB, the `Ds + 1` coefficients of the polynomial 15.9 kB (not used: every validator's own point is what its vote is checked against).

Release time:

| | before | after |
|---|---:|---:|
| packed n = 2000, all 2,000 right | 102 ms | 15 ms |
| packed n = 2000, 666 wrong of 2,000 | 3,535 ms (list decoding, multiplicity 3) | 11.9 ms |
| packed n = 2000, 111 silent and 555 wrong | 883 ms | 11.8 ms |
| packed n = 2000, past the boundary | 462 to 1,979 ms to refuse | 4.8 ms |
| packed n = 100, 33 wrong of 100 | 8.9 ms | 1.0 ms |
| unpacked n = 2000, 666 wrong of 2,000 | (not run before) | 111 ms |

### 14.8 Tests and mutations

The crate's lib suite at the end: **110 passed, 0 failed** (one run, release, on the build box; a first run found `a_message_said_to_be_missing_…` stale, its adversary re-running a party's program without the commit round's anchors, fixed). The workspace builds with every test, bench and example. New tests: `tests_late` (3), `tests_anchor` (7). Rewritten for anchors: `a_vote_with_another_r_is_not_valid_and_names_its_voter` (was `release_fixes_z_by_2f_plus_1…`), `regression_evidence_cannot_frame_honest_validator`, `packed_evidence_cannot_frame_an_honest_validator`, `admitted_widths_keep_the_stored_degree_inside_the_johnson_radius` (was `stated_release_limits_…`), and the release and evidence parts of a dozen others. Deleted with their subject (the count rule, the list decoder, its draws and multiplicities): `release_with_every_honest_vote_succeeds_however_the_corrupt_divide`, `the_release_boundary_is_2f_plus_1_right_votes_in_both_modes`, `release_tolerates_exactly_n_minus_2f_minus_1_missing_or_wrong_voters`, `release_at_n_2000_against_f_wrong_votes_and_against_silent_plus_wrong`, `a_candidate_on_fewer_columns_than_the_quorum_is_passed_over`, `a_wrong_column_hidden_in_the_decoded_combination_is_corrected`, `hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again`, `wrong_votes_that_hide_together_cost_a_draw_and_each_multiplicity_has_eight`, `packed_release_with_every_honest_vote_is_not_stopped_by_votes_on_other_polynomials`, `packed_release_corrects_f_wrong_votes_and_names_only_them`, `few_votes_never_attribute_an_honest_voter`; and `crates/pqtr-conformance/tests/release_rule.rs` (its model, `release_unpacked` of `Release_Decoder.thy`, and `gs_params` describe the deleted rule; its owner and the Isabelle lane were told).

Mutants (`research/mutations.py`, which now takes `--filter` so that a mutant runs against the tests that exercise its check, not the suite; M01, M35, M51, M60, M62 to M64 went with the code they mutated; M10 and M11 follow the dispute's comparison):

| Mutant | What it breaks | Failing tests |
|---|---|---|
| M10 | dispute: a missing chain post is a wrong post | `silence_is_absence_and_only_a_wrong_post_is_slashed` |
| M11 | dispute: a chain post that differs from the replay is an omission | `equivocation_in_dispute_is_blamed`, `silence_is_absence_and_only_a_wrong_post_is_slashed`, `a_fingerprint_posted_after_a_late_corruption_is_refused_and_its_author_named` |
| M65 | square check: the blind is assembled from one row of degree f, not f | `the_square_checks_blind_is_assembled_from_f_rows_of_degree_f` |
| M66 | square check: the assembled blind is not zero at 0 (its first power is x^0) | `equivocation_in_dispute_is_blamed`, `fuzz_arbitrary_deviations_never_blame_honest`, `honest_keygen_interop_libcrux_and_z_from_shared_randomness`, `proactive_refresh_keeps_key_and_blames_bad_mask_dealer` and 11 more |
| A01 | anchor: a vote is valid without its fingerprint | `a_validator_that_committed_to_a_wrong_share_cannot_vote_validly` |
| A02 | anchor: a vote is valid without opening its leaf | `regression_evidence_cannot_frame_honest_validator`, `a_share_made_to_fit_the_fingerprint_after_the_coin_does_not_open_the_leaf`, `a_validator_that_committed_to_a_wrong_share_cannot_vote_validly`, `anchored_release_on_both_sides_of_its_boundary` and 1 more |
| A03 | unpacked engine: the fingerprints of a key are not checked | `a_fingerprint_posted_after_a_late_corruption_is_refused_and_its_author_named` |
| A04 | packed engine: the fingerprints of a key are not checked | `a_fingerprint_posted_after_a_late_corruption_is_refused_and_its_author_named` |
| A05 | refresh: wrong fingerprints that decoding finds are not named | `a_wrong_fingerprint_in_a_refresh_is_decoded_unpacked_and_stops_the_refresh_packed` |
| A06 | refresh: fingerprints of a stored degree above f are decoded and their authors named | `a_wrong_fingerprint_in_a_refresh_is_decoded_unpacked_and_stops_the_refresh_packed` |
| A07 | release: degree valid votes are enough | `honest_keygen_interop_libcrux_and_z_from_shared_randomness`, `anchored_release_on_both_sides_of_its_boundary`, `generated_keys_release_from_any_degree_plus_one_valid_votes` |
| A08 | dispute: a refresh member's anchor posts are compared with a replay that lacks its old shares | `proactive_refresh_keeps_key_and_blames_bad_mask_dealer` |
| A09 | evidence: an anchor entry is taken without its path to the pool's anchor root | `regression_evidence_cannot_frame_honest_validator` (after its made-up record was added; it survived the first run) |
| A10 | evidence: a vote is judged against another validator's entry | `regression_evidence_cannot_frame_honest_validator` |
| A11 | reshare: the new shares are anchored without the offset W | `regression_reshare_bad_old_side_mask_blames_new_dealer` |
| A12 | pool: a member whose anchor record is void keeps a share | `a_wrong_fingerprint_in_a_refresh_is_decoded_unpacked_and_stops_the_refresh_packed` |

All sixteen are killed (`research/mutations.py --filter …`, runs on the build box; A09 first survived, which is how the test of a made-up anchor record came to be). The list's 71 entries all name one place (`scripts/mutation-sites.py`).

### 14.9 What the notes had wrong or left open, and the packed checks under late corruption

1. The precoin note §1.2: "the pass probability at degree 2f is about the number of late sets over |K|" holds for the model; the code had two independent degree-`2f` checks, `N/|K|^2`, sound at n = 100 and void from n = 337 (§14.1).
2. The precoin note §2.3 and §4.1 rest the packed protocol's late bound on Theorem 4.6 of ePrint 2025/2055. [READ the local copy: §4.3 and the statement.] It is stated for combinations by powers of **one** challenge `z` in the code's field (`u0 + z u1 + … + z^M uM`), with a bound linear in `M`. Challenges from `GF(3329^13)` for a code over `GF(3329)` are covered, by reading the code over the extension (its domain lies in the base field, and a base-field word that agrees with a polynomial on more than `k` points is a base-field polynomial there). **Independent challenges per row, which every check of the packed protocol uses, are not covered**, and the theorem's proof is an outline ("generalizes Section 3.2 as follows"), credited to a personal communication ([Hab25]). So the packed checks under late corruption are proved by unique decoding only: per degree, `e ≤ 2f − k` late corruptions, which at n = 100 is 26 for `Ds`, 22 for `D` and 11 for `Dc` (of 33), and at n = 2000 539, 475 and 284 (of 666) (`late-soundness.out` §B). The note's Level 0 for packed (assemble the two `Dc` families from `D`, a degree check for the bit candidates, and the Johnson regime for `D` and `Ds`) is not built here; with independent challenges its Johnson step has no theorem, and with powers of one challenge it would rest on an outlined proof. What holds at n = 2000 with no loss of resilience today is the **unpacked** protocol with the repair of §14.2 (2^-115.9 per 8-key attempt).
3. The precoin note's release design (§5.2) has no refresh, whose fingerprints are of private inputs; and no reshare, whose shares are fixed after the coin. Both are handled here (§14.4), and the packed refresh's limitation is new.
4. `notes-from-01.md` costs the anchors at 52 B per validator per key "of public record"; the record is 20 B per validator and key plus one 32-byte root per validator and session, and the vote carries the other 56 B and a path.
5. `Params::with_widths` admitted a stored width only if the list decoder could reach `f` wrong votes. That reason is gone; the condition is now the one the anchors need, the stored degree inside the Johnson radius (`(n − f)^2 > n Ds`, where a late bound for the anchors' check could be had), and it admits the same default widths at every n from 4 to 3,328.

### 14.10 Privacy against more than `f` colluders

The two changes do not give it. Stored keys keep degree `f` unpacked and `f + ℓ_s − 1` packed (`ℓ_s` slots), private against `f`; the anchors' masks have the stored degree, so the fingerprints hide exactly what the shares do; the assembled blind hides the square check's opening against `f` members and no more: against `2f` colluders each of its `f` rows of degree `f` is fixed by their shares, so `Z` is known.

What they change is that the two reasons the degrees were tied to `f` are gone. Release no longer corrects errors, so a stored sharing of degree up to `2f` releases from `2f + 1` valid votes with no decoder (it did not before: unique decoding at degree `2f` corrects nothing at n = 3f + 1). And checks of degree `2f` are sound under late corruption when what they check is derived from sharings with redundancy (§14.2).

What would give privacy beyond `f`, in order of cost:
- **Stored keys private against `2f`** (after the session erased): store at degree `2f`, anchored at that degree. The degree-`2f` randomness has to have `2f` coefficients unknown to `2f` colluders, which no combination of degree-`f` sharings has (the last paragraph), so it has to be dealt at degree `2f`; under late corruption that needs the check values bound when posted (the precoin note's Level 1: one-time tags, its §4.3, about 70 B per pair, or a linear opening, 17 to 36 kB per validator and attempt). With that and the anchors of this section, the release works unchanged.
- **Generation private against more than `f`** colluders that pool their views while at most `f` deviate: squaring needs `2D + 1 ≤ n`, so privacy up to about `n/2 − ℓ`, with checks of dealt sharings above the Johnson radius bound by Level 1. Not modelled.
- **`2f` from the start**: not with information-theoretic multiplication at n = 3f + 1; no commitment changes that.

### 14.11 Open after this lane

1. The packed checks of degree `Dc` (and `D`, `Ds` beyond unique decoding) under late corruption (§14.9).
2. An attributable refresh of packed anchors (§14.4): Level 1 binding, or stored degree `f`.
3. Isabelle: the lane `proofs` is modelling Route F (told the names, the leaf's input order and the rules of §14.4 on the bus). Theorem 2 for the core session is not machine-checked; `c1_error_caught_late` is what §14.3 uses.
4. A conformance binding of the anchored release to that model, in place of `release_rule.rs`.
5. `papers/threshold-mlkem`: see its `OUTLINE-NOTES.md`, last section.
6. A judge must use the anchor root in effect when a vote was signed (§14.4).
7. The tables of `docs/MPC_BENCH.md` above its release paragraph are from before the anchors.

### 14.12 Commits and files of this section

| Commit | |
|---|---|
| `a10fa08` | the square check's blind assembled from sharings of degree `f`; `tests_late`; the pre-repair run (`research/late-square-before.*`); M65, M66 |
| (the commit that adds this section) | anchors (`anchor.rs`), anchored release (`release.rs`), engines (`protocol.rs`, `packed.rs`), pool and evidence (`pool.rs`, `bft.rs`), `gs.rs` and the list decoder deleted, `tests_anchor`, the measurements and the bounds script, this section |
