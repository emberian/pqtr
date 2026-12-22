# A key-generation mode with privacy 2f for pqtr-mpc: plan

2026-12-22, lane `mpc-code3`. A plan; nothing of it is built in `crates/pqtr-mpc`. Tags: [READ] from
a file named, [RAN] by the lane that wrote the file cited, [INFERRED] argued here and not run.

## 0. Answer

- `research/bitslot-keygen` generates ML-KEM-768 keys whose shares have degree `2f`, from bits that
  the validators deal, at **20.2 kB per validator per key at n = 100 with 96 keys a session when the
  round statements ride in votes that are signed anyway, 51.0 kB with a signature of its own per
  round, and 23.2 kB at n = 16** [RAN, its `REPORT.md`, rounds 2 to 4]. The keys of this crate are
  private against `f` validators only: `f + 1` shares of an unpacked key give it.
- Promoting it is a third protocol on the engine of `protocol.rs`, not a parameter of the two that
  are there. The dealing, the checks, what a validator stores and the release all change. The
  parts of the engine that carry over as they are: signed round roots and salted leaves, the
  complaint and answer rounds, finality of rounds, fault records, the erasure rule, `z` from shared
  randomness, release votes and their certificates.
- **Release cannot correct errors at degree `2f`** (n = 3f + 1 votes, `2f + 1` needed, `f` may be
  wrong: unique decoding corrects `f/2`). Every vote has to be checkable by itself. That is the
  release with anchors that `docs/reports/pqtr-mpc-improve.md` §12.1 costs and does not build:
  32 B of commitment and 20 B of fingerprint per validator per key of public record. With it the
  `2f + 1` count rule, the list decoder and the multiplicity limits go away, and evidence of a
  wrong share is one signed vote.
- **Two decisions are ember's before any code**: the distribution of the key (§5: sums of eight
  dealt bits are in `[-4, 4]`, which is not FIPS 203 key generation), and whether the mode
  replaces the unpacked protocol or stands beside it (§6).
- Not implemented by this lane: the budget went to items 1 to 5 of its brief.

## 1. What the prototype does [READ `research/bitslot-keygen/REPORT.md`, `src/`]

1. **Dealing.** Each dealer shares rows of bits, one mask per row and one blind, every scalar with
   fresh Shamir randomness of degree `2f`. No squaring anywhere: a dealer knows its bits and proves
   that they are bits.
2. **Proof of bits, per dealer** (four rounds, a coin before each of the last three): the rows are
   interpolated along the row index; the dealer shares the quotient of `Σ ρ_i f_i (f_i - 1)` by the
   vanishing polynomial, answers at a random point, and signs one polynomial of degree `2f` that
   combines the sharings of its answers. Each receiver checks its own evaluation. A signed
   complaint opens the two committed packets of the complainant, and the resolver recomputes the
   mismatch from them: a dispute is between one dealer and one receiver and needs no seed.
3. **Assignment.** At least `n - f` accepted dealers. After qualification they are shuffled into
   groups of eight, and a coefficient of `s` or `e` is the sum of one unused bit of each member of
   a group, minus four. `ŝ` and `t̂ = Â ŝ + ê` are computed locally on shares, all of degree `2f`.
4. **Opening of `t̂`, with attribution.** Each validator commits to its shares of `t̂` and a blind
   share; a coin gives projection weights; each dealer signs a polynomial of degree `2f` for its
   contribution to the projection plus its blind; receivers check it against their first-round
   packets; then openings are judged one by one against the commitment and the aggregate
   polynomial. A wrong opening names its signer; `2f + 1` valid ones give `t̂`.
5. **Not there**: a release against wrong votes ("release assumes honest published secret
   shares"), erasure, retries after an abort before the opening, `z` from shared randomness (it
   derives `z` from `(ek, ŝ)` as this crate did before f98527c).

## 2. What changes in this crate

| | unpacked mode today | mode with privacy `2f` |
|---|---|---|
| dealt | uniform field elements, degree `f`, Vandermonde-extracted (`Party::deal`, `receive_deals`) | bits, masks and blinds, degree `2f`, used as dealt (no extraction: every accepted dealer's bits enter the key) |
| how a bit is made | `x` uniform, `x²` opened through a collector, bit = sign of `x` against the canonical root (`squares`, `announce`) | dealt by one validator, proved to be a bit |
| checks | degree check of all rows; square check at degree `2f` (needs `2f + 1` honest members, `Plan::new`) | per-dealer bit proof; per-dealer projection polynomials; everything checked is linear in the shares, so degree `2f` is fixed by `2f + 1` honest evaluations |
| blame | replay of every party from its seed (`resolve_dispute`) | a signed complaint and the two packets it opens; no seed is published, which is the direction of `docs/mpc-blame-by-reveal.md` |
| a session that meets a bad dealer | aborts and runs again without it | goes on without it while `n - f` dealers remain (an upheld complaint about a projection aborts) |
| rounds | 6, plus complaint and answer rounds | 13 to 15 chain rounds [RAN, bitslot round 3] |
| stored | 768 + 34 elements at degree `f` | 768 + 34 elements at degree `2f`, a blind share and a salt per key (§3) |
| release | decode at degree `f` against `f` wrong votes, `KeyValid`, `2f + 1` agreeing votes | check each vote against its anchor, interpolate `2f + 1` valid ones, `KeyValid` (§4) |

**Engine.** New rounds in `Round` and a new `Kind`; `Plan::expects` and `Plan::body_len` for them;
the party's program as further arms of `Party::step`. The complaint and answer rounds are the
prototype's "signed request and public repair" (it has its own board for them; this crate's
`Round::Complain` and `Round::Answer` do the same job and would be used). `Plan::sequence` and
the finality rule apply unchanged. `run_with_elimination` stays the driver; the corrupt bound
passed to a session no longer lowers a privacy degree (it is `2f` whoever is excluded), which
removes the one place where the privacy of a later session rests on the round bound
(`pqtr-mpc-improve.md` §12.2).

**Randomness behind `z`.** 34 sharings of uniform field elements per key, dealt at degree `2f` like
the masks and summed over the accepted dealers (no proof needed: any value is a valid
contribution, and one honest dealer makes the sum uniform). With anchors (§3) a share of `r` is
bound like a share of `ŝ`, so the count rule that today keeps `r` at degree `f`
(`pqtr-mpc-improve.md` §11.1, "Not done") is not needed and `r` can have degree `2f` too.

## 3. Storage: a share that can be checked by itself

At degree `2f` with n = 3f + 1 the honest validators' shares fix the polynomial exactly and
leave nothing to correct with. So a wrong share has to be recognised without the others.

1. Before the projection coin of a key, each validator posts (under one root for the batch) a
   hash of (salt, blind share, its share of `(ŝ, r)` for that key).
2. The coin gives weights `R` over the 802 rows. Each validator posts its fingerprint
   `φ = ⟨R, share⟩ + blind share`: 20 B per validator per key.
3. Each dealer signs one polynomial of degree `2f` for its contribution to a random combination
   over the keys of the batch of `⟨R, ·⟩ + blind` (the prototype's step for `t̂`, with `ŝ` and `r`
   in place of `t̂`: both are public linear maps of what was dealt). Receivers check their own
   evaluation; a signed complaint is resolved from the two packets, as in the bit proof.
4. Everyone checks that the same combination of each validator's posted fingerprints is the
   aggregate polynomial at its point. A validator whose fingerprints fail is named by that alone.

What stays on the public record per key: the hash (it can stay under a root) and the fingerprint
of each validator, **52 B per validator per key: 5.2 kB per key at n = 100 and 104 kB at
n = 2000** [INFERRED, the same count as `pqtr-mpc-improve.md` §12.1]. A proactive refresh has to
make them again.

## 4. Release

- A vote is (share of `(ŝ, r)`, blind share, salt): 802 + 13 elements and 32 bytes, **1,255 B**
  against 1,203 B today [INFERRED].
- A vote is valid if it opens its hash and gives its posted fingerprint. Any `2f + 1` valid votes
  are interpolated; `KeyValid`; `z = z_from_shared(r)`.
- **Tolerance: `c` validators missing and `e` wrong release iff `c + e <= n - 2f - 1`**, the same
  boundary as today (`pqtr-mpc-improve.md` §13.2), because a release needs `2f + 1` valid votes
  either way. What changes is that a wrong vote costs nothing: no decoder, no multiplicity, no
  draw of weights.
- `InvalidShareEvidence` is one signed vote and the validator's anchor, where today it takes
  `2f + 1` witnesses.
- `release.rs` keeps `z_from_shared`, `validate_short_s_and_e` and the vote format; the decoders
  (`decode_columns`, `list_decode_columns`, `gs.rs`) are not used by this mode.

## 5. The key is not a FIPS 203 key in distribution (decision for ember)

- A coefficient is the sum of eight dealt bits minus four: range `[-4, 4]`, variance 2, where
  FIPS 203 has `CBD_2` (range `[-2, 2]`, variance 1). `KeyValid` would test `[-4, 4]`. Stock
  encapsulation and decapsulation work with such keys [RAN, bitslot, libcrux at n = 16 and 100];
  the decryption-failure probability and the hardness estimate are those of the prototype's
  study (`research/folded-and-bitslot/REPORT.md`) and were not re-estimated for these parameters
  [READ bitslot `REPORT.md`, "Sender and release"].
- **What "private against 2f" means here.** `2f` validators learn nothing from their shares. A
  dealer knows the bits it dealt, so a coalition knows part of every coefficient its members
  contributed to, and all of a coefficient whose eight dealers are all in it. Against `f`
  corrupt dealers that is one coefficient in about 6,500; against `2f` colluding dealers about
  one in 26, and of the other coefficients the coalition knows two thirds of the bits on average
  [INFERRED, by `(1/3)^8` and `(2/3)^8`; the study has the estimate of what hardness is left].
  The statement to prove is about the bits of the dealers outside the coalition, not about `s`.
- Four bits per coefficient (`CBD_2` exactly) is possible in the same protocol and halves the
  dealing; it leaves a coefficient with fewer honest bits. Which of the two is ember's choice.

## 6. Costs, and what to build first

| per validator per key, n = 100, 96 keys a session | unpacked (8 keys) | packed | bit-slot prototype |
|---|---:|---:|---:|
| sent or downloaded, generation | 27.5 kB | 4.6 kB | 20.2 kB (statements in votes) to 51.0 kB (own signatures) |
| public record kept per key for release | none | none | 5.2 kB of anchors |
| release vote | 1,203 B | 195 B | 1,255 B |
| privacy of a stored key | `f` | `f` | `2f` |

[RAN for the first two columns: `docs/MPC_BENCH.md`; RAN for the third's first row: bitslot
`REPORT.md`; INFERRED for anchors and the vote.] At n = 2000 the prototype was not run; its
formula for one unbatched key gives 158 MB per validator, and the two public polynomials per
dealer are the term to batch first.

Order of work, each step with its tests and mutants:
1. `Kind::KeyGenBits` with dealing, the bit proof and assignment on this engine (port of
   `dealing.rs`, `proof.rs`, `key.rs`), blame by signed complaint. Largest step.
2. Opening of `t̂` with per-dealer projections (port of `opening.rs`), under the erasure rule.
3. Anchors for the stored share, and a release path that checks votes one by one.
4. `r` at degree `2f` under the anchors; refresh and resharing of anchored shares.
5. The Isabelle side: the session models assume degree `d >= f` already
   (`core_tendermint_int_z_*` are stated for shares of degree `d`); the dealt-bit proof and
   the anchors have no model.

**Beside or instead.** The mode replaces the unpacked protocol's job (one value per sharing,
1.2 kB votes) at a comparable generation cost and a stronger privacy, and it cannot replace
the packed one (195 B votes need packed storage, whose degree would exceed `2f`). The
repository's rule is one implementation of each concept; if this mode is adopted, the unpacked
square-and-open protocol should go once the mode has its tests, and the decision in §5 decides
whether that is acceptable for keys that are to be FIPS 203 keys in distribution.
