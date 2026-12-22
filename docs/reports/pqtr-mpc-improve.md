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
