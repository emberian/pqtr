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
