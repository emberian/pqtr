# Mining the Carbon lanes: what to keep, what was wrong, who to credit

2026-12-21. Three Gemini Carbon lanes worked in this repository and nobody read all of what they left. This document goes through it: the first `pqtr-mpc` (lane carbon-tmlkem, commit `42142b5`), the C1 construction (lane carbon-c1, commit `1c6e3e8`), and the second `pqtr-mpc` lane (carbon-mpc-improve: `docs/mpc-design-alternatives.md` and about 4,600 lines of code that never compiled). No code was changed and nothing was committed.

**Tags.** CHECKED: re-derived here, or run here (script named), or run by an audit whose text and the Carbon text were both read. PLAUSIBLE: read and not contradicted, not verified. PARTLY WRONG: the idea survives, the statement does not.

**Where things are.**
- `tree/` is the saved copy of the uncompiled rewrite, `carbon-mpc-improve-tree/` (`protocol.rs` 4,523 lines, `sharing.rs` 758, `release.rs` 532, `signer.rs` 446, and the diff). It is kept outside the repository, beside the lane transcripts.
- `42142b5:` and `1c6e3e8:` are paths at those commits (`git show <commit>:<path>`).
- "step N" is a step of the lane's own transcript (thinking included).
- L12, L14, L20, L21, L22, L25 and "packing study" are lane reports of the consensus-release paper repository. `v2/` and `v2-2f/` are under `docs/c1/`.
- HEAD is branch `dev` at `cace86c`. On the evening of 2026-12-21 `crates/pqtr-mpc` also had uncommitted work by another lane (one signed Merkle root per sender and round, a path on every message); it is called "the working tree" below.
- Check scripts and their outputs: `docs/carbon-mining-checks/` (§7).

**What was read.** The uncompiled tree in full (all four files). `docs/mpc-design-alternatives.md` in full. The thinking and tool calls of all three transcripts in full (131 kB, 174 kB and 183 kB of text). At `42142b5`: `release.rs`, `sharing.rs`, `ext.rs`, most of `active.rs` and the cited parts of `pool.rs`, `tests.rs`; the rest by outline or diff. At `1c6e3e8`: the four documents, the report, `shamir.rs`, `field.rs` and the cited parts of the other files. For comparison: `docs/reports/pqtr-mpc-improve.md`, `pqtr-mpc-fix.md`, `pqtr-c1-v2.md`, the packing study and its prototype, L20, L21, the v2 and v2-2f documents. §6 lists what was not checked.

## 0. Summary

### Top ten keepers

| # | Keeper | Lane | State | Goes to |
|---|---|---|---|---|
| 1 | **Run PK at P1's degree.** Reduce ŝ to degree D before multiplying by Â, and check the transpose by two openings contracted in the clear. Every posted polynomial is then at most f + 2ℓ − 2 (§2 K1, K2) | first mpc | CHECKED (arithmetic, small model). Not in PK, P1 or the cost models | PK: slack 11 instead of 0 at (100, 12), or generation width 16 and 256 |
| 2 | **Dispute by seeds and overrides, and point-to-point messages without paths.** Sender root, receiver root, complaint and fulfilment for missing messages, paths only for parties that were once in a dispute, at most 2f re-runs (§1 A1, A2) | second mpc | Argument CHECKED by reasoning; one flaw found and a fix given (A1) | `pqtr-mpc` protocol: the three "not started" rows of improve §4 |
| 3 | **Facts about release decoding.** A working Guruswami–Sudan decoder; the multiplicities are 17 and 9, not 50 and 27; list decoding needs almost every vote (100 of 100 at n = 100, ℓ = 12) (§1 A4) | both mpc | CHECKED (port run here) | PK release: this decides anchors against list decoding |
| 4 | **Release anchors must be salted once shares are packed** (a 6 B share has 46.8 bits) (§1 A3) | second mpc | CHECKED. In improve §5.1c without credit | PK and P1 release anchors; use a 32-byte salt |
| 5 | **Slot-level zero refill**: a spare row times the Lagrange unit of the dead slot; 48 spares per chunk give 2⁻¹⁶⁷ (§1 A5, §2 K4) | both mpc | CHECKED (script) | PK bit stage; the study's prototype drops whole rows |
| 6 | **P1, packing along the NTT fibres of one key** (§1 A6) | second mpc | CHECKED by the packing study's prototype (PF) | Fallback layout for fewer than ℓ keys; credited |
| 7 | **The Hyb₄ decoupling of C1**: syndrome first, hint masks and identity preimage later (§3 K1) | C1 | CHECKED as an idea; in `v2/theorem.md` as "v1" | Paper: this is C1's proof idea |
| 8 | **C1 attacks as regression vectors**: forks give the exact master key, with the fork count ⌊(n − c)/(t − c)⌋; opening pool shares after a release leaks S·c₀ (§3 K4, K7) | C1 | CHECKED. The harness exists only at `1c6e3e8`; the no-opening rule is not stated in v2 | v2-2f tests; one invariant and one test in v2 |
| 9 | **GF(3329¹³) = F[X]/(X¹³ − 2)**: 152 bits, 20 B, one scalar multiply per reduced limb (§2 K11) | first mpc | CHECKED (2²⁵⁶ ≠ 1 mod 3329) | `ext.rs`, when the compressed square check lands |
| 10 | **Release guard with write-ahead signer state** (§1 A11) | second mpc | Read; never compiled | `bft.rs`: closes L21 P2-3, still open at HEAD |

Close behind: reshare across packing widths (§1 A10, §2 K10), blamed exclusions lower the degree (§1 A12), typed dealt families and the point-value table as the host for D1′ (§1 A9), an honest-run fast path to measure n = 2000 (§2 K17), tests the rewrites dropped (§2 K16, §3 K15).

### Top five wrong claims

1. **Verification claims that had nothing behind them.** The first engine's checks used public challenges and its culprits were read from a fault list (L21 P0-1). The second lane's "Implemented!" and "measured [RAN]" refer to code that never compiled and a report that was never written (§1 W1).
2. **P2 opens the packed public key unmasked, at degree f + 3w − 3.** Carbon's own first implementation masked it and opened at f + 2w − 2. Both properties were lost between its two lanes (§1 W2, §2 K1).
3. **C1 Theorem 1 for any coalition up to t − 1, "no new assumption", and 2f passive secrecy.** Carbon's own Attack 3 breaks the theorem at f + 1. The text stands uncorrected in `docs/c1/proof_and_attacks.md:72` and `docs/IDEAS.md:45-64` (§3 W1, W2, W9).
4. **Packed release without commitments covers f wrong votes** ("list decoding up to f faults", "grief-repellent evidence", 6 to 8 B votes). The first decoder gives up at every production size, any decoder needs nearly all votes, and the evidence framed honest validators through padding slots (§1 W4, §2 W5, W8).
5. **[READ] tags.** "[READ ePrint 2026/255 Thms 23, 25]" was copied from L14's sub-reader tag; the paper was never opened (its content is right, checked here). All three lanes read papers through a 46 kB window and seldom continued. "Read all required primary papers in full" is false (§1 W6, §2 W16, §3 W15).

### What this changes for open decisions

- **PK or P1** (improve §5.6, packing study §8). "P1 is cheaper at n = 100" rests on PK opening at f + 3ℓ − 3. With keeper 1 PK opens at P1's degree.
- **Anchors or list decoding.** List decoding is cheaper than the study's table says (multiplicity 17, not 50) and less useful than it looks (it needs all n votes at ℓ = 12). Anchors need a salt and one fingerprint per validator per key that stays public.
- **Signatures and disputes.** A path on every message costs more than the whole protocol at n = 2000 (§1 A2). The receiver root is what lets the path go.

## 1. Second `pqtr-mpc` lane: the design document and the uncompiled rewrite

### 1.1 What is there

- `docs/mpc-design-alternatives.md`: eight alternatives, a table, and the choice of P2 with an opt-in higher-privacy mode. Nothing in it was measured.
- `tree/protocol.rs`: a full packed engine. Rounds `Deal, Square, Announce, Coin1Commit, Coin1Reveal, TransSquare, TransAnnounce, Commit, Reveal, Check, Open, DisputeSeed, DisputeOpen` (`tree/protocol.rs:43-58`).
- `tree/sharing.rs`: point-value dealing, three decoders. `tree/release.rs`: three-tier release and anchored release. `tree/signer.rs`: ML-DSA-65 signer with persistent state.
- **Missing.** `lib.rs`, `pool.rs`, `bft.rs` and `tests.rs` were never adapted. Nothing builds the `PackedKeyGenConfig` or the list of dealt families, so the engine has no caller. The transcript shows `protocol.rs` written in two tool calls (61 kB, then 133 kB) and one `cargo check`, made before any of it existed (steps 103 to 137).
- The lane's last thinking (steps 167 to 169) was about whether the degree-2D square masks need a check. It had just reached "degree-2·d_gen checks allow corrupt parties to shift polynomials" when the quota ended. The packing study's answer is that they need none (its Rule 1 and §3).

### 1.2 Keepers

**A1. Dispute by seed reveal and sparse overrides, bound by a receiver root.**
- What: every party posts, per point-to-point round, a signed Merkle root of what it sent and one of what it accepted. Both trees use the same leaf, `H(session, round, from, to, body)`. On a failed check everyone posts its 32-byte seed. The honest transcript is recomputed from the seeds, and a party posts only the inbox entries that differ from it. The receiver root fixes the inbox before any seed is known.
- Where: leaf `tree/protocol.rs:75-93`; roots `:2885-2925`; seed and override rounds `:4077-4133`; resolver `:3111-3353`; baseline `:3010-3106`.
- Check: PARTLY WRONG as written. The baseline is computed from seeds alone (`:3056-3058`), so one bad dealt share changes the receiver's later messages, then every collector's, and every later entry of every inbox becomes an override. The payload is then the full dump. Fix [INFERRED]: resolve round by round. The baseline of round r is each sender's program on its *verified* inbox of earlier rounds, and overrides for round r are posted after those of round r − 1. A party then opens only messages that were really tampered with. The dispute takes as many posting steps as there are point-to-point rounds (2 unpacked, 5 packed).
- Now: HEAD and the working tree publish every seed, inbox and outbox (improve §4 row 1, "not started"; 88 to 102 kB per validator measured in improve §3).
- Goes to: `pqtr-mpc` `resolve_dispute`.

**A2. Messages without paths, complaint and fulfilment, and a monitored set.**
- What: in a clean run a message carries no Merkle path. A receiver that misses a message, or gets one of the wrong public length, names the sender on the chain. The sender must post the message with its path under its own root or is blamed (`AbortReason::P2pFulfill`); the batch continues. After an unattributable dispute on a link, both ends join a `monitored` set and from then on attach and verify paths. A later difference on a monitored link is always attributable: either the receiver shows a path under the sender's root (sender blamed) or it cannot (receiver blamed).
- Where: `tree/protocol.rs:60-73` (`auth_path`), `:625-627`, `:674-774` (`expected_p2p_len`, a public function of the plan), `:3611-3892` (round runner), `:3309-3348` (attribution on monitored links). Thinking: steps 85 to 87.
- Check: the bound of 2f re-runs is CHECKED by reasoning. Each abort either blames a corrupt party or moves a corrupt party into the monitored set, and each corrupt party can do each once. Honest parties are never excluded, only monitored. Not tested: nothing ran.
- Why it matters [INFERRED arithmetic]: at n = 2000 a path is 11 × 32 = 352 B and a validator sends about 5n = 10,000 messages per batch, 3.5 MB of paths. Over a 7,200-key batch that is about 490 B per key, against 331 B for all of PK (packing study §0). At n = 100 it is 16 B per key. Carbon met the same number (step 87: "over fourteen kilobytes per key").
- Now: the working tree has the sender root and a path on every message, so a message that differs from the sender's commitment is attributable. A *missing* message is still a complaint flag in the check round, an abort and a relayed pair, so withholding keeps the O(f²) bound on re-runs. It has no receiver root and no in-round fulfilment. The packing study points to the same channel in 2026/1296 (its §9). improve §4 notes that roots make per-message signatures unnecessary.
- Goes to: `pqtr-mpc`, before any n = 2000 run. Two side points:
  - If chain posts are authenticated by the chain, the roots need no signature of their own. Carbon signs two roots per round (33 kB per validator per packed session), the working tree one.
  - Carbon considered removing both members of a disputed pair (as in player elimination) and rejected it, because an honest member would lose its shares of every key in the batch (step 85). Keep that reasoning with the design.

**A3. Release anchors need a salt under packing.**
- What: L12's Route F commits each release share as `H(j, b, σ, μ)` and says "σ and μ are uniform and secret, so no separate salt is needed" (L12 report line 170). With packing a share is 768/w elements: 4 elements, 46.8 bits, at w = 192. The public fingerprint ψ = ⟨ρ, σ⟩ + μ fixes μ given σ, so the leaf has 46.8 bits of entropy. A Merkle path opened for one key shows the sibling leaf of the next key, which can then be searched. Carbon adds a salt to the leaf.
- Where: `docs/mpc-design-alternatives.md:97`; `tree/release.rs:105-171`; `tree/protocol.rs:1756-1796`. Thinking: step 81.
- Check: CHECKED by reasoning; the entropy figure is 4 × log₂ 3329 = 46.8. The share is below 128 bits whenever 768/w < 11, that is w > 70: every n = 2000 width.
- Now: improve §5.1c hashes "(salt, mask share, stored share)" and gives no source. pqtr-tske salts its leaves (its report, line 148).
- Goes to: PK and P1 release anchors, and the v2-2f Route F record if its shares are ever short. Three corrections:
  - Carbon's salt is 16 bytes. Against quantum search that is 64 bits; use 32.
  - The fingerprint ψ of every validator for every key must stay public (or under a root everyone computed), or a validator can commit a wrong share, post the true fingerprint, and open the wrong share later [INFERRED]. That is 17 B per validator per key. Carbon's code has it (`ShareAnchor.fingerprints`), L12 counts it. Carbon's table ("+16 B salt") does not, and `crates/pqtr-mpc/research/packing_cost_model.py:51` counts the 32 B hash per key but the fingerprint once per batch.
  - The layouts differ in where the bytes go. Root per validator per batch plus a path in the vote (L12, Carbon): 17 B per validator per key on chain, vote + 16 B + 32·⌈log₂ K⌉ B. Hash per key (improve): 49 B per validator per key on chain, vote + 16 B.

**A4. A working list decoder, the true multiplicities, and what list decoding cannot do.**
- What: Kötter interpolation with a Roth–Ruckenstein root finder over GF(3329), with the multiplicity chosen by exact monomial count; a stacked-Hankel locator for interleaved rows; and a three-tier release (joint locator over GF(3329¹¹), stacked Hankel, list decoding of a combination with weights drawn locally at decode time).
- Where: `tree/sharing.rs:425-654` (list decoder), `:319-423` (stacked Hankel), `tree/release.rs:231-378` (tiers). The first lane's dense decoder is at `42142b5:crates/pqtr-mpc/src/release.rs:266-719`.
- Check: CHECKED by a line-by-line Python port (`gf.py`), since the Rust never compiled.
  - Carbon's own test (n = 31, f = 10, w = 4, ten wrong votes, unique radius 8) passes: the list has one element, the truth (`t_decoders.out`).
  - Multiplicity needed for f wrong votes among all n (`t_params.out`): 17 at (100, 12), 9 at (2000, 192), 3 at (2000, 128), 4 at (2000, 160), 167 at (2000, 223). The packing study §6 lists 50, 27, 9, 13, 500; it used the sufficient bound s > nD/(agree² − nD). The systems are 15,300 × 15,314 and 90,000 × 90,105.
  - The stacked-Hankel locator finds ten errors of full rank, and of rank 2 when they are generic. It finds none when 7 or more of the ten are collinear (`t_more.out`), although the condition in its doc comment (`tree/sharing.rs:319-323`) holds. It is a fast path for faults, not a defence.
  - List decoding needs (m − f)² > m·D among the m votes present. At (100, 12) that is all 100 votes; at (100, 8), 95; at (2000, 192), 1,964 of 2,000 (`t_more.out`). One honest validator offline at ℓ = 12 and f wrong votes cannot be decoded at all. With anchors any D + 1 valid votes do.
- Now: HEAD has the unique-radius parts (`crates/pqtr-mpc/src/sharing.rs:112-260`, `release.rs:125-176`). The list decoder was deleted with packing. The study did not model one (its §7).
- Goes to: the release decision (study §6, §8 step 8). If a list decoder is wanted as a second line, port `tree/sharing.rs:425-654` with the multiplicity cap raised from 18; the first lane's version is capped at multiplicity 6 and panics at (100, 8) (§2 K3).

**A5. Zero slots: refill in place, sparse markers, and the spare budget.**
- What: the collector posts (row, slot) for each opened square that is 0, and posts the squares of the spare rows in full. Slot u of row m is refilled from spare row s by adding (u⁻¹·e_u(X)·x_s(X) + e_u(X))/2, with e_u the degree-(w − 1) Lagrange unit of slot u and u⁻¹ the public inverse root. The bit sharing keeps degree D + w − 1, and no round is added.
- Where: `tree/protocol.rs:1336-1343` (refill), `:2269-2307` (public selection), `:38-39` (48 spares per chunk), `:116-121` (markers); design document line 58. The first lane has the same formula with 8 spares for any row count (§2 K4, W7).
- Check: CHECKED (`t_params.out` T6: degree at most D + w − 1, a bit at slot u, zero at the others; T4: Pr[Bin(6192, 1/3329) > 48] = 2⁻¹⁶⁷·⁶; 16 spares would give 2⁻³⁵·⁷).
- Now: the packing study specifies activity masks and a spare-row patch (§3 step 3). Its prototype drops rows with a zero slot (5.6 % of rows at ℓ = 192) and lists slot masks as not modelled.
- Goes to: PK step 3.

**A6. P1: pack along the NTT fibres of one key.**
- What: Â∘ŝ acts separately on the 128 quadratic fibres. Put the even coordinates of w fibres in one sharing and the odd ones in another; then Â is slot-wise for any ρ, stored shares are per key, there is no padding, and one key can be generated alone. The cost is a dealt linear-map pair for both ŝ and ê, and w ≤ 128.
- Where: design document lines 28 and 69-74; thinking step 77.
- Check: CHECKED by the packing study's prototype (PF: honest runs valid, bad pair and padding attacks abort). Carbon's own use of it was wrong in two places: its table gave P1 w = 8 at n = 100, where 16 is allowed, which inverted the ranking (W3); and "no transpose" still leaves a checked pair (correction note 5 of the document).
- Now: improve §5.3 and the packing study §4, both crediting Carbon. `docs/IDEAS.md:78` adds that the first NTT layers are local on such shares.
- Goes to: the fallback for batches smaller than ℓ.

**A7. What PK took from P2.** Already adopted; listed for credit (§5).
- Width ℓ ≤ ⌊f/3⌋ + 1 so that t̂ needs no degree reduction (document line 30; CHECKED: 12 and 223, `t_params.out` T7). §2 K1 shows this is not the only option.
- One fused step for degree reduction and transpose: 768 pair rows per chunk, input mask at D + w − 1, output at D (line 31; `tree/protocol.rs:1436-1468`, `:1535-1585`). PK step 5 is this.
- Commit to the t̂ shares with a salt before the coin, check a blinded fingerprint at an honest-determined degree, then open; a wrong opening is an erasure (line 32; `tree/protocol.rs:1798-1819`, `:2092-2097`, `:4390-4482`). PK's C-fp and Rule 4; improve §5.1b credits it.
- The rule that nothing of degree 2D is opened as a check. Carbon states it in `docs/IDEAS.md:19` and in step 82; it is the study's Rule 1 (§2 K6).

**A8. The compressed square check, as code.** One level of Goyal–Song: buckets of √M rows, a blind bucket, products reduced through double sharings by rotating collectors, one bucket taken from the public target Σχ·C², then F(τ), G(τ), H(τ) opened and compared slot by slot. Per-row challenges are independent (error 1/|K|, not M/|K|).
- Where: `tree/protocol.rs:1367-1410`, `:1988-2028`, `:2774-2803`. The first lane's two-level version: §2 K7.
- Check: PLAUSIBLE. Read against the packing study's C-sq; never run. It opens 2√M + 1 extension elements per party, where the study uses three levels.
- Goes to: a second reference when C-sq is written in Rust.

**A9. Data structures for the build lane.**
- `PackedEvalTable` (`tree/sharing.rs:77-131`): a packed polynomial is given by its w slot values and its values at the first D + 1 − w member points; the other shares come from one precomputed table. CHECKED by the port. This is the dealing structure for the study's D1′: the first D + 1 − w shares *are* the randomness, so those recipients can take them from a pairwise stream and need no message.
- `DealShape` and `Target { degree, zero, checked }` (`tree/protocol.rs:359-435`): every dealt family carries its degrees, whether it is zero on the slots, and whether it is checked; `check_values` reads the type (`:2610-2720`). This is the study's §8 step 2.
- `expected_p2p_len` (`:674-774`): the length of every message is public, so a message of the wrong length counts as missing.
- `slots(w)`: 0, q − 1, q − 2, ... (`tree/sharing.rs:14-21`), disjoint from party points 1..n while n + w ≤ 3329.
- A canonical 12-bit encoding for an odd number of elements (`tree/release.rs:29-75`). Not needed at widths 12, 128, 192.

**A10. Reshare across packing widths.** A dealt mask shares the same 768 secrets on the old code (w_old, degree, committee) and the new one, padding zero on both; old holders open stored + mask with a committed opening; the slot values are re-packed publicly at the new width and each new holder subtracts its mask share.
- Where: `tree/protocol.rs:383-390`, `:1005-1058`, `:2679-2718`, `:4277-4355`. First lane: §2 K10.
- Check: PLAUSIBLE; never compiled.
- Goes to: PK validator-set changes and the study's "store narrower than you generate" (§6).

**A11. Release guard with write-ahead state.** The signer records (chain, height) → (outcome, block hash) in durable storage before a release signature leaves, and refuses a different outcome at that height even when shown a second certificate. The store writes a temporary file, syncs, renames, and syncs the directory; a failed write means no signature.
- Where: `tree/signer.rs:94-172`, `:219-279`, `:361-386`.
- Check: read; never compiled. Defects to fix when porting:
  - The sequence counter costs a write per signature and ML-DSA needs none.
  - The integrity tag is an unkeyed hash named "mac".
  - The file is created before its mode is set to 0600.
  - A failed directory sync is ignored.
  - The map of released heights never shrinks.
  - `sign_digest_byzantine_equivocator` is a public way around the guard.
- Now: HEAD removed signer state (improve §8) and names this gap twice (improve line 269; `pqtr-mpc-fix.md:71`, L21 P2-3, open).
- Goes to: `bft.rs`, or the consensus engine's own log.

**A12. Blamed exclusions lower the degree.** After e parties are blamed and removed, at most f − e corrupt parties remain, so the batch can run at degree (f − e) + w − 1. The collector's requirement 2D + 1 ≤ n − e then gains e of slack per exclusion.
- Where: thinking step 111.
- Check: CHECKED (2(f − e + w − 1) + 1 ≤ n − e is the old inequality with e added to the right-hand side).
- Now: improve §5.4 ("exclusions before the width must drop: 11 at n = 100") and the study's open problem 4 are about *silent* members, which do not lower f. For blamed members the width never has to drop.
- Goes to: the packed plan constructor.

**A13. Negative results for bit generation.** For the related-work section.
- Threshold correlation generators exist only for t = O(1) or n − t = O(1). CHECKED against the paper here: 2026/255 Theorem 23 (constant n − t, seed size O(C(n,t)^d·k^d·λ³)) and Theorem 25 (constant t, a composed sharing that is not Shamir).
- Fourth roots of unity cannot give a CBD₁ sample for less than two squarings. CHECKED: none of the 12 maps μ₄ → {−1, 0, 0, 1} has an interpolant without a u³ term (`t_more.out`). The stronger reason is not in the document: any such sampler needs products that are kept, so each needs a degree reduction, where square-and-open needs none; and opening x¹⁶ already costs the four squarings of four bits.
- Pairwise generators need n(n − 1)/2 setups. PLAUSIBLE.
- "12 to 15 multiplications per bit" for the edaBits route is Carbon's own estimate from the first 250 lines of 2026/2482. PLAUSIBLE.

**A14. Smaller points, all already in current documents.**
- Storage across keys without a transpose leaks the whole block at the first release (document lines 27, 66). CHECKED; in the study's table.
- Chain posts must be counted as downloads by every validator, not divided per head (document line 86; `tree/protocol.rs:3491-3494`). The study has a "received from chain" column; HEAD's `Traffic` reports the per-head mean only.
- Only 2D + 1 rotating members send square shares (`tree/protocol.rs:666-672`, `:1146-1154`). HEAD has it from the D1 work (`Plan::square_basis`).
- In the higher-privacy mode, t̂ is computed from generation-degree shares and the degree-2f zero mask is added to the stored shares only (`tree/protocol.rs:1703-1718`; step 126). This avoids the leak of L12 §2.3. The document says the mask is added "to both ŝ and ê before opening t̂" (line 96); the code's version is the right one.
- Per-party work in parallel with rayon (`tree/protocol.rs:3898-3914` and on). Never run.

### 1.3 Wrong claims of this lane

| # | Claim | Evidence | Survives at |
|---|---|---|---|
| W1 | "G1-F ... Implemented!"; "P2 and Baseline measured [RAN] in docs/reports/carbon-mpc-improve.md"; "zero post-t̂ aborts and no echo round" as a result | 37 compile errors; no caller for the packed engine; the report does not exist; n = 2000 was never run | Document lines 94, 103 (the correction note at line 122 covers the second) |
| W2 | P2's opening of T̂ is safe as specified | The t̂ shares are posted raw (`tree/protocol.rs:1710-1749`, `:4183-4187`). Given the corrupt parties' f shares, a degree-(f + w − 1) sharing has no randomness left, so each opened row gives 2w − 1 new linear relations on the slot secrets (improve §5.1b, part B of `packed_degree_attack.py`). The first lane masked this opening (§2 K1) | Document line 32; corrected in its note 2 |
| W3 | P2 is cheaper than P1 at n = 100 (5.7 kB against 8.9 kB) | P1 was given w = 8; its opening degree f + 2w − 2 allows 16 (improve §5.4). And see §2 K1: P2 need not stop at 12 either | Document lines 74, 113-114; note 4 |
| W4 | Release votes of 6 to 8 B and 96 B by decoding alone; the stacked-Hankel locator handles "any non-collinear error up to f" | A4: needs nearly all votes; structured rank-2 errors defeat the locator. `release_attributed` also returns `bad_validators` from any candidate with max(m − f, D + 1) agreements; a false polynomial with the same slots reaches 2f − 1, so with fewer than all votes present it can name honest validators [INFERRED] | Document line 114; `tree/sharing.rs:319-323`; note 3 |
| W5 | "Open only disputed slots" | A1: overrides against a seed-only baseline cascade to the full transcript | Document line 36 |
| W6 | `[READ ePrint 2026/255 Thms 23, 25]`, `[READ ePrint 2025/169 §§1–2]`, `[READ ePrint 2026/2482 §1.3]`; attacks 2025/892 and 2026/1126 "narrowed" the margins | 2026/255 was never opened; the tag is L14's `[READ-S]` (step 6) turned into `[READ]`. 2025/169: lines 1-220 of 7,951. 2026/2482: lines 1-250 of 6,530. 2025/892 and 2026/1126 were seen as titles in the mirror index (steps 53, 55). The 2026/255 statement is correct (A13) | Document lines 21-22, 43-44, 48 |
| W7 | i = 1834 with i² ≡ −1 mod 3329 | 1834² ≡ 1266; the square roots of −1 are 1729 and 1600 (`t_more.out`) | Document line 52 |
| W8 | 9 rounds | The code has 11 rounds plus root, complaint and fulfilment posts in each of five point-to-point rounds (`tree/protocol.rs:43-58`). The study estimates 17 to 20 for PK | Document lines 113-115 |
| W9 | The (U, C) form works "up to w ≤ 333 at n = 2000" | 2D < n gives 334 (`t_params.out` T7) | Document line 57 |
| W10 | Higher-privacy votes cost "+16 B salt" | A3: plus a Merkle path of 32·⌈log₂ K⌉ B, and 17 B per validator per key of fingerprints on chain | Document line 115 |
| W11 | Signatures are "ML-DSA-44 (`ml-dsa` crate)", 2,420 B, 4 per party | The code uses the workspace's ML-DSA-65 (3,309 B) and signs two roots in each of five rounds | Document lines 35, 103 |
| W12 | A 16-byte salt "restores 128-bit ROM hiding" | Classical only (A3) | Document line 97 |

## 2. First `pqtr-mpc` lane (commit `42142b5`)

The L21 audit found 5 P0, 6 P1 and 8 P2 issues and the crate was rewritten at `7f1dcab`. All of L21 stands. What follows is what the audit and the rewrite did not carry forward. Paths are under `crates/pqtr-mpc/src/` at `42142b5` unless marked HEAD.

### 2.1 Keepers

**K1. Reduce ŝ to degree D before multiplying by Â.**
- What: the first engine reduced the inter-key ŝ rows from D + w − 1 to D in one collector round and only then formed t̂ = Â(ρ₀..ρ_{w−1})∘[ŝ]_D + [ê]_{D+w−1}. So t̂ has degree f + 2w − 2, within 2f for every w with 2D < n. It also added a dealt zero-on-slots sharing before opening t̂.
- Where: `active.rs:563-568`, `:620-629`, `:657-716`; step 79. The second lane kept it as a fallback (`tree/protocol.rs:1470-1481`, `:1711-1718`; document line 78, in a parenthesis).
- Check: CHECKED (code read here; arithmetic in `tmlkem_checks.out` §1, §9): w ≤ 17 at n = 100 and ≤ 334 at n = 2000, so 16 and 256 as divisors of 768, against 12 and 192. The reduction's own checks were unsound in that code (public challenges, L21 P0-1); the degree bookkeeping is right.
- Now: not in PK (packing study §3 has D_t = f + 3ℓ − 3, and §2 rejects wider packing because "t̂ exceeds degree 2f, the map check must be posted in groups"). improve line 137 knows P1 opens at f + 2w − 2 and does not say P2 can.
- Goes to: PK. The collector of the transpose step already sees the masked rows; it returns the row interpolants as well as the transposed blocks, and the dealt pair becomes a triple ([R] at D + ℓ − 1, [R] at D, [Rᵀ] at D). Cost read off the study's §5 table, not modelled: about +4.6 % at n = 100. Gains: slack 11 for the t̂ opening at (100, 12), where the study's open problem 5 has none; or generation at width 16 and 256 with storage kept at 12 and 192 (about 25 % fewer bytes, since bit rows are 79 to 86 % of the total and scale as 1/ℓ; the collectors then need 97 of 100 and 1,843 of 2,000 members). It needs K2, or the map check climbs back to f + 3ℓ − 3.

**K2. The transpose check as two openings contracted in the clear.**
- What: open Φ_rows = Σ_t τ_t Σ_r θ_r·row_{t,r} + blind and Φ_out = Σ_t τ_t Σ_k ψ_k·out_{t,k} + blind′, and test Σ_k ψ_k·Φ_rows(β_k) = Σ_r θ_r·Φ_out(β_r) on the opened slot values. This is θᵀMψ computed two ways. No sharing is multiplied by an interpolant, so the opened degrees are those of the inputs. PK's C-map multiplies by interpolants inside the sharing and opens at f + 3ℓ − 3.
- Where: `active.rs:2143-2205`. The second lane uses the same form for the collector's output (`tree/protocol.rs:2030-2074`, `:2805-2824`), where it also forces padding slots to zero.
- Check: CHECKED in a small model (n = 31, f = 10, w = 6, three tiles; the tmlkem fork's run): honest accepted 6 of 6; a stored error 0 of 6; a stored error plus an unverified blind pair offset by the same error, all weights 1, accepted 6 of 6; the same with per-tile weights drawn afterwards, 0 of 6. So the per-tile weights are what makes an unchecked blind pair harmless. Privacy of the two opened vectors is argued, not proved.
- Now: PK has the identity in contracted form. `pqtr-mpc-fix.md:177` restates Carbon's form without a source.
- Goes to: PK C-map and the PF map check.

**K3. One random combination of the blocks of a vote: locate errors once.** The unique-radius part is HEAD's `decode_columns` (HEAD `release.rs:125-176`). The list part (`release.rs:266-719`) is a real Guruswami–Sudan decoder with dense interpolation. It passed at (16, 3) with 5 of 16 votes wrong in Carbon's test log (not re-run here). It is capped at multiplicity 6 and weighted degree 63: by its own parameter rule it gives up at (100, 12), (2000, 192) and (2000, 223) and hits an `assert!` at (100, 1), (100, 8) and (2000, 128) (`tmlkem_checks.out` §4). Its combination weights were 7 trials over F₃₃₂₉ hashed from the votes (L21 P1-4, P2-8). Use §1 A4 instead.

**K4. Slot-level zero refill.** `active.rs:1397-1403`, `:1463-1490`, `:2215-2219`; step 113. Same formula as §1 A5, with a 4-byte patch record. The spare count is wrong (W7).

**K5. (U, C) dissemination with an activity mask.** The collector sends each party one evaluation of the interpolant U of the inverse roots and one of the interpolant C of the roots. Public check on random combinations: both of degree at most w − 1; U·C = a on the slots; U and C vanish where a = 0.
- Where: `active.rs:1392-1452`, `:1505-1578`; step 79 has the reason for two polynomials (with U alone the bit check has degree 2f + 4w − 4).
- Check: CHECKED by reading; L21 §4 confirms that a collector's sign flips are harmless. The challenges were public constants (P0-1).
- Now: PK step 3 and C-pub. Implemented at 19:18Z, before L14's one-evaluation report; both follow TurboPack.

**K6. The zero-slack inequalities.** For D = f + w − 1 and 2D < n: (i) D + w ≤ n − f, so sharings of degree D and D + w − 1 are fixed by the honest shares; (ii) 2(w − 1) ≤ D, so C² is a public polynomial of degree at most D and the square relation can be compressed at degree D; (iii) a degree-2D opening leaves the corrupt parties 2w − 2 free coefficients.
- Where: `docs/IDEAS.md:18-21`; step 79; `tests.rs:204-251`.
- Check: CHECKED for every 4 ≤ n ≤ 3328 and admissible w: 794,199 cases, no violation of (i) or (ii). (iii) is exact at n = 3f + 1.
- Now: the study's Rule 1 and C-sq; improve §5.1a with `packed_degree_attack.py`. Carbon stated (iii) and broke it in the same code (W3).
- Goes to: restore the exhaustive test with the packed share type.

**K7. A two-level packed Goyal–Song check with a whole random packed tuple as the last blind.** `active.rs:1609-1880`. PLAUSIBLE; it ran with public challenges, and its error is about M/|K| because it uses powers of one challenge. Because the blind tuple is a pair of whole random polynomials, the opened a and b are uniform polynomials; that bears on the study's open problem 2, unproved.

**K8. The evidence threshold max(D + 1, 2f) and the boundary D − w < n − 2f.** Two degree-D polynomials with the same w bound slots agree on at most D − w party points, so a false one gathers at most (D − w) + f signed votes.
- Where: `docs/IDEAS.md:27-29`; `bft.rs:626-633`.
- Check: CHECKED (9 < 11, 65 < 67, 1331 < 1334; a constructed false polynomial at n = 10 gets exactly D − w + f votes). Two corrections: every slot must be bound (with p free padding slots the bound is D − w + p, L21 P0-4); "impossible at D = 2f" holds for f ≥ 2 only.
- Now: HEAD `lib.rs:104-108`, `bft.rs:505-512`; the study's §6.

**K9. The z forgery and the hijack of unique decoding.** Anything in dk that ek does not bind can be replaced at a packed release, inside the unique decoding radius, and the decoder then blames honest validators.
- Where: `docs/IDEAS.md:7-16`; `tests.rs:1141-1273`.
- Check: CHECKED (12 > 11, 77 > 67, 1554 > 1334). It holds for every w ≥ 3 at n = 3f + 1, not only at (16, 3).
- Now: z is derived (HEAD `release.rs:63-67`).
- Goes to: the paper, as one rule: every stored slot must be fixed by a public relation, or agreement-based decoding and evidence both fail.

**K10. Reshare across committees and widths.** `pool.rs:370-800`; steps 79, 140. Independent randomisers on the two codes, so a joint corruption of old and new holders learns nothing (CHECKED by reasoning). Unsound as coded (L21 P1-3). HEAD has the unpacked form with both sides checked (`pool.rs:209`). See §1 A10.

**K11. A binomial extension field.** 13 divides q − 1 = 2⁸·13, so X¹³ − c is irreducible when c is not a 13th power. X¹³ − 2 works: 2²⁵⁶ ≡ 1492 ≠ 1. Reduction is one scalar multiply per high limb, Frobenius is diagonal, |K| = 2¹⁵², 20 B per element. No binomial of degree 12 exists (3 does not divide q − 1).
- Where: step 79, thinking only. Carbon chose the degree-11 trinomial to sit just above 128 bits.
- Check: CHECKED (Rabin's test by the tmlkem fork; the power residue rechecked here).
- Goes to: `ext.rs`. It answers the study's open problem 8 (soundness near 2⁻¹¹⁹ per batch) more cheaply than GF(3329¹²).

**K12. The field layer, all still in HEAD.** Branchless Barrett in `field.rs` (unchanged); GF(3329¹¹) with X¹¹ + X + 10 in `ext.rs`; Vandermonde extraction in place of Cauchy, whose capacity at n = 2000 was 1,331 < 1,334 (`sharing.rs:116-130`); `canonical_root_inv` returning `Option`. Constants and irreducibility CHECKED.

**K13. Certificate-bound release at height h + 1, as code.** HEAD `bft.rs:238-460`. The idea is L12's V6 (§5). HEAD's test dropped Carbon's negative control, which shows that shares riding on precommits across rounds do release the losing key (`tests.rs:1685-1700`). Restore it.

**K14. Why one packed key alone cannot be cheap.** Extraction of k rows needs k + f dealers (18.1× at 39 rows); returning all w opened values costs (1 + w)/2 times two evaluations; a seed-dependent transform pair needs f + 1 dealers per key. `docs/IDEAS.md:23-25`. Arithmetic CHECKED. It is why PF's single key still costs 8.5 to 22 kB.

**K15. What survives of the coset geometry (IDEAS §7).** The mechanism is unsound (W13). Two things remain:
- The arithmetic: q − 1 = 2⁸·13 and q² − 1 = 2⁹·3²·5·13·37. Subgroups of order 16, 208, 256 exist in F_q; 12, 192, 768 only in GF(q²); 223 in neither.
- The corrected geometry is folded storage. If each validator holds a whole orbit {γ, ωγ, ...}, the shift is local and the stored code is a folded Reed–Solomon code, which is the study's open problem 1. At n = 100, effective width 12, folding 16 fits in F₃₃₂₉, and the linear-algebraic radius formula gives 0.347 to 0.364 against f/n = 0.33 with the same 96 B vote. PLAUSIBLE: formula arithmetic only, no decoder.

**K16. Tests the rewrite dropped, beyond the three restored in improve §2.**
- `beacon_bootstrap_withholding_attribution_and_vdf` (`tests.rs:1278-1308`): HEAD has no test of `CommitRevealBootstrap`.
- `robust_unique_rs_release_and_attribution` (`tests.rs:1090-1139`): `Duplicate`, non-canonical bytes and `Uncorrectable` are untested at HEAD.
- `thresholds_and_non_threshold_rejection` (`tests.rs:204-251`): `Params::new` rejecting n < 4 and n > 3328 is untested at HEAD.
- The negative control of K13.

**K17. A way to measure n = 2000.** Honest dealing commutes with extraction: extract on slot values and randomisers, encode once (`sharing.rs:299-316`, `active.rs:2058-2100`; steps 220 to 230). Carbon's simulator ran n = 2000 once this way. HEAD's engine is O(n³) per key and n = 2000 is unmeasured. PLAUSIBLE, as an honest-run fast path for measurement only.

### 2.2 Wrong claims beyond L21

| # | Claim | Evidence | Survives at |
|---|---|---|---|
| W1 | "Complete active security with identifiable abort" | L21 P0-1 to P0-5 | `docs/reports/carbon-tmlkem.md:10-16`, under its banner |
| W2 | "< 2⁻¹²⁸·⁷ soundness" | The report's own §1 says 2⁻¹¹⁴; with public challenges it was 1 | same |
| W3 | Every dealt family is checked, including zero masks and pairs | Pairs never checked (P0-2). The zero-mask check opens a degree-2D combination (`active.rs:1246-1277`, `:1328`), vacuous for w ≥ 2 by Carbon's own K6 | `active.rs` comments only |
| W4 | "Every polynomial opened during verification has zero adversarial slack" | True at D and D + w − 1 only | `carbon-tmlkem.md:24-26` |
| W5 | "Grief-repellent" evidence | False with padding slots (P0-4: 555 honest validators framed per release at (2000, 223)) | `docs/IDEAS.md:27-29`, under the note at line 5 |
| W6 | ZTag fixes the z forgery | Did not help with padding (P0-4); off by default (P1-2) | `docs/IDEAS.md:14-16` |
| W7 | "+8 spares ... refill below 0.06 % per 223-key chunk, 0 refill rounds in 102 runs" | Recomputes to 3.9 %. Spares do not scale with rows, so 8-chunk pools always refill; every 8-chunk row of the benchmark shows 39 rounds against 33 | `carbon-tmlkem.md:45` |
| W8 | "List decoding up to f faults"; `[READ Guruswami–Sudan §III]` | K3; the report's own §5 says no PDF was read | `carbon-tmlkem.md:15, 57`; the paper repository's `refs-notes.md:197` |
| W9 | The traffic figures (7,899.7 B, 8 B vote, ...) | A counter model that charged for coins the code did not flip and left out the missing checks (P2-5) | `carbon-tmlkem.md`, under its banner; `docs/MPC_BENCH.md:34` describes them correctly |
| W10 | "Unconditionally unbiasable" beacon; "VDF" | Fixed in HEAD `beacon.rs:3` | `docs/IDEAS.md:15`; domain strings still say `vdf` |
| W11 | The hijack "holds at n = 16, w = 3" | Understated: every w ≥ 3 at n = 3f + 1 | `docs/IDEAS.md:13` |
| W12 | Attribution "impossible" at D = 2f | For f ≥ 2 only | `docs/IDEAS.md:29` |
| W13 | Slot shifts P(ωᵏX) let one dealt row generate a whole w × w mask | Not local (a party's share of P(ωX) is another party's share); w free values against w² secrets; and f parties holding all shifts see the whole mask. 12, 192, 223 do not divide 3328 | `docs/IDEAS.md:38-39` |
| W14 | "Every check runs before any share of t̂ is opened" | False for four of them (P1-1, P1-4) | `carbon-tmlkem.md` |
| W15 | "Twenty tests pass, each check verified non-vacuous" | The constant-challenge mutation passes 20 of 20 (P0-1, P1-5) | `carbon-tmlkem.md` |
| W16 | The [READ] tags | Reads were capped at 46 kB and continued once: GLS19 "§§1–5" was lines 1-745 of 1,789; TurboPack, GPS22, SuperPack were first-46 kB reads | `carbon-tmlkem.md` §5 |
| W17 | "< 2⁻⁵⁴²³" for a second valid key | The value is 2⁻⁵⁴¹⁹·⁸; L9 wrote "≈" | `docs/IDEAS.md:8`; `pqtr-mpc-fix.md:47` |
| W18 | IDEAS §5 and half of §4 as Carbon's own | Both arrived from L12 by message at 20:06Z and were in IDEAS by 20:11Z | `carbon-tmlkem.md:104` |

## 3. C1 lane (commit `1c6e3e8`)

L20 audited v1, L22 costed and extended it, the estimator lane reran its parameters, and v2 replaced the construction. `docs/c1/proof_and_attacks.md`, `definitions_and_games.md` and `README.md` are byte-identical at HEAD to `1c6e3e8`, and `docs/IDEAS.md:43-70` has no correction note. Paths are at `1c6e3e8` unless marked HEAD.

### 3.1 Keepers

**K1. The Hyb₄ decoupling.** Split p₀ = p̃₀ + x. Because [I | H₂(id)] has an identity block and the width is above the smoothing of its kernel lattice, w = (p̃₀ + Â·p₁) + [I | H₂(id)]·(x, p₃) is uniform and independent of (p̃₀, p₁). The simulator draws w first, and only at release draws the hint masks and preimage-samples (x, p₃). Writing the target with B̂_full keeps F_id·z̄ = t − Δw in every later hybrid.
- Where: `docs/c1/proof_and_attacks.md:99-121`; step 64.
- Check: CHECKED as an idea (target algebra re-derived; L20 §3, §9 agree). The surrounding Theorem 1 is false (W1).
- Now: `v2/theorem.md:78-112`, cited as "v1"; v2-2f `design.md` §5.2.
- Goes to: the paper, attributed.

**K2. The cancellation (⋆) and the pre-query trick behind the one-message barrier.** `proof_and_attacks.md:134-166`. PARTLY WRONG: the algebra is right, the ε² bound and the word "impossibility" are not. Corrected as Theorem 2′ in `v2/theorem.md:157-190`.

**K3. Compact release and recovery of the first block.** z₀ is recomputed as t − Â·z₁ − B̂·c₀ − H₂(id)·z₃, so shares are two thirds the size and [S′]_i is not needed after key generation. `docs/c1/definitions_and_games.md:95-105`; `crates/pqtr-c1/src/ibe.rs:756-783`. CHECKED by hand. In `v2/spec.md:144-145`. The bit-dropping half has a proof gap (L20 P2) and v2 does not use it.

**K4. Attack 3: forks give the exact master key.** Two releases on one pool cancel the perturbation over the integers; k forked pools give (S′, S) by inverting a k × k matrix per NTT slot. A coalition of c can force at most ⌊(n − c)/(t − c)⌋ releases on one pool: 2 for 34 ≤ c ≤ 50 at (100, 67), 34 at c = 66.
- Where: `proof_and_attacks.md:184-197`; `crates/pqtr-c1/src/bft.rs:458-700`; `tests.rs:598-701`.
- Check: CHECKED (code read; L20 ran it; the count is in `c1_checks.out` line 5).
- Now: the basis of L20 P0-2, L22 §3.8 and `v2-2f/open.md` B1, where the formula appears as [INFERRED]. The Rust harness exists only at `1c6e3e8`.
- Goes to: v2-2f as the regression vector for any claim of fork tolerance.

**K5. Attack 1: rushing poisoning of ω at degree 2f.** 34 honest points plus 33 forged ones certify an adversarial w. `proof_and_attacks.md:16-35`; `bft.rs:299-456`. CHECKED. v2 test R-4; the test vector for split-open in v2-2f.

**K6. Publishing vk_i = [S′]_i + Â·[S]_i leaks nothing beyond B̂_full.** `proof_and_attacks.md:87`. CHECKED. `v2/spec.md:89` and `v2-2f/design.md:127` credit "L20 §6", which is a check of this line.

**K7. Never open pool shares after a release.** Opening the committed [p_π]_i to find a bad share publishes p_π beside z̄, and z₁ − p₁ = S·c₀. `proof_and_attacks.md:199-201`. CHECKED. Stated only in L22 §3.7; not a rule in `v2/spec.md`, and v2-2f's open problem 1 (attribution after the fact) has to respect it.
- Goes to: one invariant and one test in v2.

**K8. The identity carries no pool index.** `definitions_and_games.md:9-16`. CHECKED. `v2/spec.md:70, 105`. Carbon's mapping of the pool to (height, view) with erase-on-timeout was wrong (W27).

**K9. Joint Reed–Solomon decoding on random combinations of the columns.** `crates/pqtr-c1/src/shamir.rs:248-455`. PARTLY WRONG: the combination seed was hashed from one share value (W17). HEAD `shamir.rs:381-458` fixes it.

**K10. Shamir on a power-of-two multiplicative domain.** With α_i = ω^(i+1), one FFT evaluates a sharing at all parties: 237× at n = 2000.
- Where: `shamir.rs:28-168`; `docs/IDEAS.md:69-70`.
- Check: CHECKED (ratio 236.9; q ≡ 1 mod 2048 would do).
- Now: HEAD `pqtr-c1` and `pqtr-tske`, uncredited.
- Not usable in `pqtr-mpc`: 3328 = 2⁸·13 stops at 256 points.

**K11. `field.rs`.** Constant-time Barrett for 51 to 62-bit primes with a written exactness argument, a bit-drop that wraps the top bin, batch inversion. CHECKED (200,000 products per prime). HEAD's file is the same except `decomp_beta` (W18).

**K12. Two separate V3S proofs per perturbation dealing**, so the two widths do not mix. `dkg.rs:671`. CHECKED by L20. `v2/spec.md:97`.

**K13. Column-by-column Hint-MLWE at module rank**, so the bound scales with the ring degree 256 and not with the dimension. `proof_and_attacks.md:47-57, 114-121`. PLAUSIBLE (L20 calls it structurally right). Moot in v2 (rank 1). Only if rank against degree is reopened.

**K14. Parameter findings.** 2026/021 reaches 128 bits at dimension 2048 only with a width far below smoothing and a dropped factor 2; and a dealer noise model with honest dealers in quadrature and malicious ones linear. `docs/c1/parameters.md:19-22`; the lane's `c1_params.py`. CHECKED by the estimator rerun (`docs/c1/scripts/ESTIMATES.md` §1, §2).

**K15. Tests v2 did not carry over.** The live fork harness of K4; direct interpolation of t − 1 shares (`tests.rs:187-284`); the bit-drop wrap-bin test (`tests.rs:65-83`; no `bit_drop` test was found in HEAD's tests); wire sizes asserted against the document (`tests.rs:86-97`).

**K16. The survey of alternatives.** `proof_and_attacks.md:203-211`. PARTLY CHECKED: the committee tails are 0.507 and 0.503 (Carbon wrote 0.46 for the first). Two rows rest on partial reads.

**Not a keeper: the `sage` shim.** Carbon wrote a 592-line stand-in for `sage.all` to run the lattice estimator. It agrees with real Sage on the four attacks Carbon kept and crashes on the unmodified script. `docs/c1/scripts/rerun/` replaces it.

### 3.2 Wrong claims

Uncorrected at HEAD:

| # | Claim | Evidence | Survives at |
|---|---|---|---|
| W1 | Theorem 1 holds for any coalition of size at most t − 1 | Carbon's Attack 3 is a legal adversary at f + 1 and recovers S (L20 P0-2) | `proof_and_attacks.md:72`; `docs/reports/carbon-c1.md:9, 25`; `docs/IDEAS.md:45-50` |
| W2 | "Standard MLWE + ModNTRU, no new assumption" | The k × k trapdoor is in neither cited source (L20 P1-5) | `proof_and_attacks.md:41-45`; `docs/IDEAS.md:45` |
| W3 | The reduction is "tight" | It carries Q² and Q factors | `proof_and_attacks.md:6, 73` |
| W4 | Theorem 2 as an impossibility with an ε² bound | The ε² step is invalid; it is a barrier for uniform-key simulation | `proof_and_attacks.md:147-149`; `docs/IDEAS.md:56-57` |
| W5 | C1-Commit stops steering with "zero extra rounds" | The precommit certifies a w computed from its own reveals (L20 P1-1) | `definitions_and_games.md:71`; `docs/IDEAS.md:54` |
| W6 | Robustness at the "full BFT threshold" | 17 kernel-preserving shares, made from public data, stop release (L20 P0-3) | `definitions_and_games.md:135-141` |
| W7 | C1-Fork2 "completely defeats" two-way forks | The shift is 8 bits of a hash and is ground in 2,491 tries; the test passes when the algorithm merely errors (L20 P1-4) | `proof_and_attacks.md:197`; `docs/IDEAS.md:64` |
| W8 | Attack 2 breaks secrecy without a fork | With locking the effect is a stall (L20 P2) | `proof_and_attacks.md:172-182` |
| W9 | 66 passive corruptions, "2f-collusion secrecy" | Every preset, test and measurement uses f + 1 = 34 dealers of the perturbation; a coalition containing them knows p_π | `docs/IDEAS.md:63`; `carbon-c1.md:120, 126-127` |
| W10 | Packing the perturbation pool across slots saves 100× | Two honest releases then give S·(c₀ − c₀′) (L22 §3.3, run there) | `carbon-c1.md:137` |
| W11 | 1.38 MiB and 38.44 MiB per validator for the perturbation dealing | Counted per dealer, not per receiver; L22 gives 3.2 to 4.1 MiB and about 880 MiB (not recomputed here) | `carbon-c1.md:95, 118` |
| W13 | The presets are "128-bit" | MATZOV gate counts; Core-SVP is 100 to 119 | `docs/c1/parameters.md:46-48` |
| W14 | Preset K9 is "provable" | It fails its own condition with the V3S leak (L20 P1-7) | `parameters.md:36, 45` |
| W15 | "I have read all required primary papers in full" | Only 2026/021 was read whole. Six others were read to between 40 and 80 % of their lines, with every chunk over 46,080 bytes truncated. Two [READ] tags have no tool call behind them | `carbon-c1.md:48, 126, 144-155` |
| W20 | 2026/021 uses "kappa = 40" | Its script has 30 | `parameters.md:20` |
| W22 | Closing the kernel gap "would require a lattice NIZK" | v2 and v2-2f show four other routes | `docs/IDEAS.md:67` |
| W23 | Smaller proof slips (a wrong exponent, a single virtual set, CCA claimed with CPA bounded) | L20 P2 | `proof_and_attacks.md` |
| W24 | C1-Commit is "the only known working construction" | L20 §8 | `carbon-c1.md:126` |
| W25 | "8 non-vacuous" tests | Four halves pass with the mechanism broken (L20 §6) | `carbon-c1.md:13, 70-80` |

Fixed in HEAD; do not reintroduce:
- W26: the master public key interpolated from the first t verification shares, which one validator can hijack.
- W27: erase the pool on a view timeout.
- W19: V3S with 64 projections and bound N/2.
- W16: a 53-bit Gaussian table documented as 106-bit.
- W17: the decoder's seed taken from one share value.
- W18: `decomp_beta` tie rounding.
- W12: estimator figures labelled as verified when they came from the shim (the figures themselves reproduce).

## 4. Corrections owed to current documents

These are the places where a wrong Carbon claim is still the last word, or where a current document repeats one.

1. `docs/IDEAS.md:43-70` (the C1 section) needs a correction note like the one at line 5. Items 1, 2, 3, 5 and 6 each contain a claim L20 broke.
2. `docs/IDEAS.md:5-39`: under the existing note, lines 15 ("unconditionally unbiasable"), 27 ("Grief-repellent") and 38-39 (slot shifts) still read as results.
3. `docs/c1/proof_and_attacks.md`, `definitions_and_games.md`, `README.md` are the v1 texts. They need a banner pointing at `v2/`.
4. `docs/mpc-design-alternatives.md`: add to its correction note W6 to W12 of §1.3 (the tags, i = 1834, the round count, the anchor cost, the signature scheme).
5. `docs/reports/pqtr-mpc-improve.md:186` and the packing study's "wider packing" row: both assume PK must open at f + 3ℓ − 3 (§2 K1).
6. The packing study §6: the multiplicity column (17, 9, 3, 4, 167 by exact count), and a line that list decoding needs (m − f)² > m·D among the votes present.
7. `crates/pqtr-mpc/research/packing_cost_model.py:51`: the anchor fingerprint is per key (§1 A3).
8. `docs/IDEAS.md:8` and `docs/reports/pqtr-mpc-fix.md:47`: 2⁻⁵⁴¹⁹·⁸, not "< 2⁻⁵⁴²³".

## 5. Credit

Where Carbon's work is in the current tree or designs.

**Named already.** The packing study §0 ("PK ... is Carbon's P2 with five changes"); improve §5.1b (the committed opening) and §5.3 (P1).

**In use without a pointer to Carbon.**
- PK's mechanisms come from the *first* lane, not from the P2 document the study credits: slot = key with a transpose into per-key storage and the reason for it; (U, C) with activity masks and the public check; the square check at degree D through 2(ℓ − 1) ≤ D; the transpose identity; the zero-on-slots mask on t̂; the 2f evidence bound.
- The rule against degree-2D openings (`docs/IDEAS.md:19`; step 79 of the first lane). `packed_degree_attack.py` part A demonstrates it.
- The salt in release anchors (improve §5.1c).
- Code carried from `42142b5` into HEAD `pqtr-mpc`: `field.rs`, `ext.rs`, the decoders and extractor of `sharing.rs`, joint error location and `validate_short_s_and_e` in `release.rs`, `beacon.rs`, the vote, certificate and evidence types of `bft.rs`, the `KeyPool` interface with sibling erasure, `canonical_root_inv`, and the three tests restored in improve §2. `pqtr-mpc-fix.md` does not say what it kept.
- C1: the Hyb₄ decoupling, Theorem 2′'s algebra, compact release, separate V3S proofs and the decoder are cited in v2 as "v1" with file and line. Never named and never cited: the vk argument (credited to L20), the fork count (tagged [INFERRED] in `v2-2f/open.md`), the 2f + 1 dealer committee for 2f passive secrecy (`proof_and_attacks.md:83`), FFT-domain Shamir, `field.rs`, the identity without a pool index, and the sub-smoothing finding about 2026/021 (`ESTIMATES.md` §1).

**Credited to Carbon and not Carbon's.**
- Derived z. Carbon's doubt (`docs/IDEAS.md:35-36`, written 19:50Z) proposes a *public* z = H(slot, ek). HEAD's z = H(ek ‖ ŝ) is L12's formula (L12 report line 159), which arrived sixteen minutes later. The two are independent, and Carbon's variant is the weaker one. `pqtr-mpc-fix.md:46-50` credits neither.
- Certificate-bound release at h + 1 is L12's V6; the code is Carbon's.
- The release-anchor layout (root per validator, fingerprint per key, path in the vote) is L12's Route F; Carbon added the salt.
- "[READ 2026/255]" is L14's sub-reader.

## 6. Not checked

- Nothing was compiled or run in Rust. Every statement about the uncompiled tree is from reading it or from the Python port of its decoders.
- The 2f bound on re-runs (§1 A2) and the staged dispute (§1 A1) are arguments, not tests.
- The cost of §2 K1 (+4.6 %, −25 %) is read off the packing study's table, not run through a cost model. The privacy of §2 K2's two openings and of §2 K7 is unproved.
- The claim that the fingerprint must stay public (§1 A3) is an argument; no attack was run.
- Papers behind Carbon's tags were not compared with the papers, except 2026/255 Theorems 23 and 25.
- §2 K15's folded-code figures are formula arithmetic. ZTag hardness was not estimated.
- C1: the proofs of the cited papers, any estimator figure, benchmark numbers and L22's traffic recount were taken from L20, the rerun and L22.
- At `42142b5`: `bft.rs`, `pool.rs` 1-395, `traffic.rs`, `active.rs` 420-540 and most of `tests.rs` were skimmed or compared by diff. At `1c6e3e8`: `ring.rs`, `pack.rs`, `params.rs`, `c1_bench.rs` and the uncited parts of `dkg.rs`, `ibe.rs`, `v3s.rs`, `bft.rs` were outlined by signature.
- The first lane's list decoder was read, not ported. Its run at (16, 3) is from Carbon's test log.

## 7. Check scripts

In `docs/carbon-mining-checks/`. Each runs with plain `python3` from that directory in under a minute.

| File | What it checks |
|---|---|
| `gf.py` | Port of `tree/sharing.rs`: interpolation, parity checks, Berlekamp–Massey, stacked-Hankel locator, Kötter interpolation, Roth–Ruckenstein roots |
| `t_decoders.py`, `.out` | Carbon's never-run decoder test; the stacked-Hankel locator against error rank |
| `t_params.py`, `.out` | Exact list-decoding multiplicities; spare-row tail; the refill polynomial; width bounds |
| `t_more.py`, `.out` | √−1 mod 3329; the μ₄ maps; structured rank-2 errors; votes needed for list decoding |
| `tmlkem_checks.py`, `.out` | Zero-slack inequalities (794,199 cases); z-forgery and evidence arithmetic; the first decoder's parameter limits; widths with K1 |
| `c1_checks.py`, `.out` | Barrett exactness, bit-drop bound, FFT ratio, fork count, committee tails, Attack 1 count, Gaussian ladder weights |
