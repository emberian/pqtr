# C1 v2 — implementation notes

Written by the lane that implemented `spec.md` in `crates/pqtr-c1`. This file lists every place where the specification was wrong, silent, or more expensive than its tables say, and every place where the code does something the specification does not state. Nothing here changes `spec.md`, `theorem.md`, `params.md` or `tests.md`.

Tags: [READ] source and location; [RAN] command and result; [INFERRED] our own reasoning.
Test names refer to `crates/pqtr-c1/src/tests/`; run one with `cargo test --release -p pqtr-c1 <name>`.

## 0. Summary

**Update, 2026-12-22, the dealing proof.** The 384-polynomial V3S proof is replaced by the small dealing proof (§9). A5's figures are superseded: a validator receives 7.22 MiB per pool at n = 100 and 470.5 MiB at n = 2000, in place of 19.36 MiB and 5.06 GiB. §4's table and the rows of §3 about the V3S check describe the code before that.

**Update, 2026-12-22.** A1 and A2 are closed by a different lemma and P2-8 by a protocol change; §7 below says how. Rows A1 and A2 of the table and §2.1, §2.2 describe the state before that and are kept for the record; the figures in force are in §7 and in `params.md` §7.

Open issues that affect a security or liveness claim (as of 2026-12-21):

| # | Issue | Effect |
|---|---|---|
| A1 | The V3S proofs run modulo q. For the mask dealings the bound to prove is above the modulus range of the projection lemma (ENP24 Lemma 2, or its sharper form 2026/1920 Lemma 4.1); ENP24 itself switches to a larger dealing modulus q_V3S for this reason. The lemma's "2^-128 per challenge" also rests on a χ² model. | The norm bound on a malicious dealer's mask is not proved. Decryption correctness and `KeyValid` against malicious dealers rest on it. Open; §2.1. |
| A2 | The slack of the V3S (accepted norm over honest norm). `params.md` budgets 8. What the check proves, given the lemma: 15.6 at 2^-128 per challenge and 20.4 at 2^-192 (§2.2; the first figure was found independently by the prior-constructs review). At those slacks `params.md`'s profile keeps 0.41 and 0.08 bits of decryption margin. | **Parameters changed.** `C1Params::P_R4096` lowers the release budget from 2^40 to 2^36. Margin: 1.45 bits at slack 15.6 and 1.33 bits at 20.6, at unchanged sizes and unchanged q. `params.md`'s values are kept as `P_R4096_SPEC_Q40` for comparison. R-13 measures both. |
| A3 | At n = 2000 the profile of `params.md` fails the worst-case decryption budget by 2 to 4 bits. | A separate profile is derived in §5 (q = 2^62, release budget 2^30). It is not in `params.md`. |
| A6 | The rounding of u1 and u2 has a nonzero mean (½ per coefficient). Malicious dealers can give z3 a sign pattern that makes ½·(𝟙·z3) add up coherently, about ½·d·‖z3‖∞, where every noise analysis (2026/021, `params.md`) treats rounding as zero-mean. At n = 2000 and slack 20.6 this alone is about 2^57.9 against q/4 = 2^60. | **Fixed in the code** (§2.5): the decryptor adds the known mean back. Measured margin at n = 2000 went from −0.22 to +1.04 bits at slack 20.6. Now in `spec.md` §10, `params.md` §1 item 7 and theorem C5; the cold audit found the correction right and safe (its P2-9). |
| A4 | A Prep qualified set fixed by "2f+1 acknowledgements" does not give every honest validator a share. | Only the transcript variant is implemented; see §2.3. |
| A7 | **Open (liveness).** A corrupt qualified dealer can leave an honest validator without a share of a pool: it withholds the envelope, and the network delays the validator's `Missing` complaint past the close of the session. That validator has no pool; with f validators silent the height has 2f ω and is not released. Secrecy is not affected. | [RAN `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`, case 4.] Candidate rule, not built: complaints against the dealers of a pool stay open until the pool is used, and an unanswered one removes the dealer (every validator subtracts its share, so per-dealer shares are kept until then), while ≥ f+1 remain. §2.6. |
| A8 | **Open (liveness).** A Prep session that closes with fewer than f+1 qualified dealers gives no pool, and π(h) = h has no second pool for that height. | Needs either a repeat session for the same pool (a session identifier with an attempt number) or pools assigned to heights from the chain's state. Neither is built. §2.6. |
| A5 | Dealing traffic per validator is about three times what `params.md` §4 lists, because every validator receives every dealer's V3S proof. | 19.4 MiB per pool at n = 100; about 5.1 GiB per pool at n = 2000, with the 2f + 1 committee of §2.6 (half that with f + 1). See §4. |

Everything else below is either a small correction or a choice the specification left open.

## 1. Where the code differs from the text of the specification

1. **Complaints (spec §4 step 2, §5 step 3).** ENP24's algorithms broadcast every ciphertext and a complaint reveals the long-term pairwise key [READ 2024/959 §5, "Signed pairwise keys", Alg. 8 line 7]. `params.md` §4 counts shares as sent pairwise. The code (`dealing.rs`), now also the text of spec §4:
   - The dealer publishes a signed header: the V3S proofs and the root of a Merkle tree over the ciphertexts. Ciphertext i goes to validator i only, sealed under a key derived from the pairwise key K_{j→i} and the session.
   - `Missing` complaint → the dealer answers with the committed ciphertext. `Open` complaint: ciphertext, path, K_{j→i} and the dealer's setup signature on K_{j→i}; everyone repeats the check. A true complaint is signed evidence against the dealer; a false one, or one under a key the dealer did not sign, is signed evidence against the complainer. An `Open` complaint can follow an answer (a fourth round).
   - A dealer is qualified when its header is valid, no `Open` complaint against it is true and every `Missing` complaint has an answer carrying the committed ciphertext. This is a function of the transcript only.
   - **Changed after the cold audit.** Until `bffd646` a `Missing` complaint was answered by opening the complainer's share in public, and the key in an `Open` complaint was bound by a hash in the dealer's leaf. Under a delayed envelope the first published a share of an honest dealer to an honest validator: with the f shares of the corrupt validators that is f+1 points of a degree-f sharing, so the dealer's whole secret. The audit did not list this; it is the same class as its P0-1 (a secrecy loss from one late message) and is fixed by the same pass. Revealing the pairwise key means a complaint against a corrupt dealer exposes that pair's other sessions too; both ends of the pair are then one honest and one corrupt, so nothing honest-to-honest is exposed.
   - [RAN `c1v2_dealing_complaints_blame_only_the_guilty`: a committed bad ciphertext, an inconsistent sharing, a withheld envelope (answered and unanswered), a false `Open` complaint, an `Open` complaint under an unsigned key and a false `Missing` complaint. RAN `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`: late envelope, late answer, bad ciphertext released only on request.]
2. **Salts (spec §4 step 1).** The salt is committed in the round-1 header and revealed in round 2. A qualified dealer that does not reveal contributes the zero salt; it is not disqualified. The adversary's choice (reveal or not, per corrupt dealer) is the same power as withdrawing a dealing and does not change any share [INFERRED]. ENP24 puts the salt in the clear in round 1 [READ 2024/959 Alg. 7 line 2, 9], which lets a rushing dealer grind the seed freely; commit-reveal bounds the choice to 2^f seeds.
3. **digest(DC_h) and digest(WC_h) (spec §7, §8).** Two validators can hold different decision certificates for one decision (another round, other signers), so `digest(DC_h)` in a PreMsg or RelMsg is not comparable across validators. It is carried as the sender's claim only. Certificates group messages by (h, id_h). `digest(WC_h)` is defined as H(h, id_h, w_h), which every W-certificate of the height agrees on.
4. **Quorum when n > 3f + 1.** The consensus quorum is the smallest Q with 2Q − n ≥ f + 1; it equals 2f + 1 at n = 3f + 1 and is 1334 at n = 2000, f = 666. The certificate rule for vk, ω and ζ stays "2f + 1 points on one polynomial of degree ≤ f": that needs only f + 1 honest points among them [INFERRED].
5. **DKG abort.** `dkg_round4` aborts when fewer than n − f dealers qualified (spec §4 step 2 states the bound; C4 of the theorem needs f + 1 honest dealers). With at most f corrupt validators it never triggers. [RAN `c1v2_dkg_needs_n_minus_f_qualified_dealers`]
6. **Values that arrive after a certificate exists.** A validator that already holds a certificate still checks a late ω or ζ against the certified polynomial and records evidence if it is off. Without this, a corrupt validator that speaks last is never attributed. [RAN `c1v2_attribution_of_off_polynomial_shares`; mutation `no-late-attribution` is killed by it.]
7. **Decomp ties.** `Decomp_β` rounds ties away from zero, as 2026/021 Algorithm 1 and the v1 definitions state [READ 2026/021 Alg. 1; `docs/c1/definitions_and_games.md` §2]. The v1 code rounded −β/2 to c0 = 0. [RAN `c1v2_decomp_ties_follow_algorithm_1`]
8. **Not implemented (the spec marks them optional).** The full release format with z0 and the VerParity pre-filter (spec §9); PRG-seeded shares (spec §5 step 5); proactive resharing and epoch re-keying (spec §1).
9. **Not implemented (the first spec listed them as alternatives).** Prep "on demand" and a Prep qualified set fixed by acknowledgements (§2.3 below). A validator that has no pool for a decided height records the refusal and sends ω when the pool arrives.
10. **Setup.** The pairwise symmetric keys, each signed by its sender, and the signature keys come from `msg::trusted_setup`, which hands each validator its own keys. ENP24 assumes the same setup [READ 2024/959 §5]. A deployment has to establish the pairwise keys under a KEM; that step is not in the crate. The harness produces a pair signature when a complaint first needs it; the value is the one the sender would have made at setup.
11. **Extensions asked for by the coordinator after the sibling review (L22).**
    - The ring degree and the modulus are fields of `C1Params`, not constants. Only power-of-two degrees are implemented (§6).
    - A combiner can post the key (`PostedKey`: z1, c0, z3 at their natural widths; 49.7 KB at P-R4096). Every reader rebuilds the first block from F_id·z̄ = t and checks the norm. [RAN `c1v2_releaser_oblivious_and_subset_agreement`]
    - Slot-bound identities (`Config::slot_bound`): the identity of a pool is (chain, epoch, height), ω is exchanged when the pool is dealt, and ζ is the only message after the decision. Secrecy is the content-identity game with the identity forced [L22 §3.1, INFERRED there]. [RAN `c1v2_slot_bound_release_is_one_message_after_decision`]
    - Each pool is dealt in its own V3S sharings. Pools are never packed into one sharing.

## 2. Issues in the specification

### 2.1 The V3S modulus (A1)

- ENP24's large-norm lemma is stated for a bound b ≤ q/(82n), with n the ring degree and vectors of length 2n [READ 2024/959 Lemma 2]. ENP24 §6.4: "in order to use Lemma 2, we need to fulfill the condition b ≤ q/(82n). It would be inefficient to increase q in the entire scheme for this, and we instead introduce q_V3S a multiple of q, for use during V3S secret sharing" [READ 2024/959 §6.4; Table 2 lists ⌈log q_V3S⌉ = 65–70].
- The sharper form, 2026/1920 Lemma 4.1, needs B ≤ q/(4·√(α·β·M)) for vectors of length M, with α and β the lower and upper χ² constants at 2λ + 1 bits [READ 2026/1920 Lemma 4.1 and the paragraph after its proof]. At 384 rows and λ = 128: α = 33.9 [RAN, `v3s::proven_slack`], β ≈ 584 [INFERRED, Chernoff], so B ≤ q/(563·√M).
- In v2 the mask dealing has M = 8192. The bound to prove is the slack times the honest norm σ_p,deal·√M.

  | | bound to prove | allowed by ENP24 Lemma 2 at q = 2^61 | allowed by 2026/1920 Lemma 4.1 | q_V3S needed (Lemma 4.1) |
  |---|---|---|---|---|
  | `params.md` (σ_p,deal = 2^39.05), slack 15.6 | 2^49.5 | 2^42.6 | 2^45.4 | 2^65.2 |
  | `P_R4096` (σ_p,deal = 2^37.05), slack 15.6 | 2^47.5 | 2^42.6 | 2^45.4 | 2^63.2 |

- For the trapdoor dealing (σ_s,deal = 6.3) the bound is about 2^13 and both conditions hold.
- The prior-constructs review (§1.3 there) adds that the source lemma, LNP22 Lemma 2.9, rests on a Gaussian substitution whose intermediate claim is false for a 1-sparse vector, and that a rigorous dimension-free statement exists (2026/2898 Thm 4.2, 1,024 rows) [READ in that review, not checked by us].
- What this means [INFERRED]: no attack is known to us. For secrets with ‖x‖₁ < q/4 the projection R·x does not wrap modulo q, and the integer argument applies. A secret with one very large coordinate is caught row by row whatever the modulus. Between the two there are vectors for which we have no proof; their projections are close to uniform modulo q and fail the norm check in practice.
- Fix: share modulo q_V3S = q·q′ (CRT components, q′ a small prime above n), prove the norm there, and reduce shares modulo q afterwards, as ENP24 does. With `P_R4096` a 64-bit dealing modulus is enough. Cost: a few more bits per share coefficient and a second, small-prime sharing. **Not implemented.** The spec has to say which lemma and which modulus.

### 2.2 The V3S slack γ, the blinding width and the bound B_R (A2)

- **B_R.** `params.md` §1 item 5 takes σ_y = 2·√B_R·σ_deal with B_R ≥ s₁(RᵀR). The v1 code used B_R = N/2 [READ v1 `v3s.rs` `v3s_blinding_sigma`]. That is below the true value: for 384 × 8192 the measured s₁(RᵀR) is 5964, for 384 × 4096 it is 3451 [RAN `c1v2_v3s_spectral_bound`], against N/2 = 4096 and 2048. The code uses B_R = (√N + √384 + 13.32)²/2 = 7617 and 4696 (variance-1/2 entries, Gaussian-matrix tail term for 2^-128) [INFERRED formula; RAN that the measured values are below it]. A proved tail bound for ternary matrices is still owed.
- **Acceptance bound.** B′ = 1.6·√(384·(N/2 + 4·B_R))·σ_deal: 1.6 times the honest root-mean-square norm of R·x + y. An honest dealer whose own proof fails resamples y (ENP24 Alg. 7 line 5).
- **Measured slack.** A dealer that sets y = 0 and deals a flat ±c vector passes with c up to 4.75·σ_deal to 5·σ_deal (two runs at two widths), that is about 5 times the honest norm, without retrying more than six times [RAN `c1v2_decryption_noise_worst_case_dealers`].
- **Slack with grinding** [INFERRED, χ² model of the projection]. The norm² of R·x is about (‖x‖²/2)·χ²₃₈₄. Retrying the dealing until the challenge is favourable multiplies the accepted norm by about 1.22 at 2^20 tries, 1.44 at 2^64 and 1.75 at 2^128. So the slack a real cheater reaches is about 6, 7 and 8.5. The budget of 8 in `params.md` is about the 2^128-work point of this model. The proven slack below is twice that because the lemma loses the factor 2 ("one half of the norm").
- **Proven slack** (given the lemma; `v3s::proven_slack`, [RAN in R-13]). 2026/1920 Lemma 4.1: an accepted dealing has ‖x‖ < 2B′/√(2α), where 2α is the 2^-(2λ+1) quantile of χ² with 384 degrees of freedom. The quantile is 67.8 at λ = 128 and 39.7 at λ = 192. With the code's B′ = 5,829·σ_deal for M = 8192:

  | per-challenge failure | slack, M = 8192 (p0, p1) | slack, M = 4096 (p3) |
  |---|---|---|
  | 2^-128 | 15.64 | 17.17 |
  | 2^-192 (2^64 challenge queries) | 20.43 | 22.44 |

  The first figure is the one the prior-constructs review reports (15.6). The second is what `params.md` §5 item 3 asks for (soundness Q_R·p with Q_R = 2^64). Scaling ENP24 Lemma 2's "26 of 256 rows at one half of the norm" to 39 of 384 rows gives 20.6, the same figure.
- **Margins.** The noise bound is the Gaussian-like part at tail factor 13.93 plus the bounded rounding of v (2^55). q/4 = 2^59. [INFERRED arithmetic with the formulas of `params.md` §1; R-13 measures the root-mean-square noise in each case and agrees, report §4.3.]

  | slack | `params.md` (Q = 2^40) | `P_R4096` (Q = 2^36) |
  |---|---|---|
  | 4.75 (measured, no retries) | 2^57.61, margin 1.39 | 2^57.35, margin 1.65 |
  | 8 (`params.md`'s budget) | 2^57.94, margin 1.06 | 2^57.39, margin 1.61 |
  | 15.6 | 2^58.59, margin 0.41 | 2^57.55, margin 1.45 |
  | 20.6 | 2^58.92, margin 0.08 | 2^57.67, margin 1.33 |

  With the cruder accounting that applies the tail factor to the rounding of v as well, `params.md`'s profile is at 2^59.0 at slack 15.6, which is the "margin is gone" of the review.
- **The change.** The mask width is set by the release budget Q (C4): σ_p,deal ∝ √Q. Lowering Q from 2^40 to 2^36 takes two bits off the mask term and leaves the c1 term (β/√12·√d per coefficient, 2^53.2) as the largest. Sizes, q and the hardness estimates are unchanged; σ′_p′, C2 and C3 are unchanged; C4 holds by construction. Q = 2^36 is about 2,200 years at one release per second. The alternative, one more bit of q, costs 1.5 KB of ciphertext and gives 0.8 bits at slack 20.6.
- **What the code does with the slack.** `C1Params::gamma_dec = 20.6` is the slack the noise budget covers, and R-13 fails if `proven_slack` at 2^-192 exceeds it. `C1Params::gamma_key = 23` sets the `KeyValid` bound B_z (it covers 22.44 for p3), so that no dealing that passes V3S can make an honestly combined key fail the norm check; 2·B_z < q still holds (B_z = 2^54.54 at n = 100).
- **64 rows.** With 64 rows a secret 1.4 times above the no-retry threshold passes after 1080 tries; with 384 rows 6000 tries find nothing (about 2^-50 per try in the χ² model) [RAN `c1v2_v3s_64_rows_is_grindable`].

### 2.3 Prep under partial synchrony (A4)

(Written before the cold audit. The rule that makes secrecy independent of Prep timing is in §2.6; what is left for release is A7 and A8.)

Spec §5 step 3: the qualified set is "fixed by a decided block, or by a signed quorum certificate of 2f+1 acknowledgements".

- With 2f + 1 acknowledgements, up to f honest validators may hold no valid share from a qualified dealer. Their ω and ζ are then missing or wrong. With f corrupt validators silent, only f + 1 points remain, below the 2f + 1 a certificate needs. Guaranteed release fails [INFERRED].
- The complaint rounds need every honest validator's complaint to be seen before the set is fixed. The code runs Prep as a three-round session on a broadcast channel (the same code as the DKG), which is the "decided block" variant with the chain as the channel and a window long enough for every honest complaint and answer to be included.
- The spec should state the window and what happens to a pool whose window closes before GST. As implemented, such a pool is simply not installed at a validator that has no share, and that validator cannot release the height.

### 2.4 Smaller corrections

1. **B_z formula.** `params.md` §1 item 8 gives B_z ≈ √(2‖p0‖² + d·M² + ‖p3‖²). The first block of the key is z0 + c1 with |c1| ≤ β/2, so ‖c1‖₂ can reach (β/2)·√d = 2^54 at P-R4096, larger than the worst-case ‖p0‖. `Setup::b_z` includes it.
2. **Where the decryption noise comes from.** The largest single term by root-mean-square is the rounding of v: ν_v = 56 gives |δ_v| ≤ 2^55 with root-mean-square 2^54.2, above the c1 term (2^53.2 per coefficient) and, at `P_R4096`, the mask term (2^53.0 at slack 20.6). It is bounded, so it enters the bound as 2^55 and not through the tail factor. `params.md` §4 treats the bit-drop terms as "≈ 2^55" corrections. Measured root-mean-square noise with `params.md`'s widths: 2^54.45 at slack 4.75 and 2^54.58 at slack 8 [RAN R-13, 2^16 encryptions]. Lowering ν_v by one bit costs 32 B of ciphertext and gains about 0.1 bit.
3. **Hint bound tail (R-14).** With Q′ samples the largest embedding sum exceeds Q′·d·(2M+1)²/12 by a factor up to 1 + δ, δ = √(2·ln(2^128·d)/Q′) under an exponential model of |c(ζ)|² [INFERRED]. At Q = 2^36, δ = 5.3·10^-5; at Q = 2^30, 4.3·10^-4. Measured at Q′ = 2^16: 1.0134 against an allowance of 1.0544; at Q′ = 2^20: 1.0031 against 1.0136 [RAN `c1v2_hint_bound_tail`].
4. **Gaussian sampler (R-16).** The narrow sampler stores 192-bit cumulative thresholds computed in 256-bit fixed point and cuts the tail at 14.2σ. The wide sampler is the radix-2 convolution Σ 2^j·x_j with a base width in [5, 11.2), chosen so that the output width is exactly the requested one. The kernel lattice of (1, 2, …, 2^(L−1)) has the basis 2e_j − e_{j+1} of norm √5, and the base width is above √5·η(Z) = 4.76 [INFERRED from the linear-image theorem of 2020/337; RAN `c1v2_gaussian_sampler_precision`]. v1's radix-8 ladder with two free top weights had neither property: its width was off by up to 0.26 % and its kernel lattice was not checked.
5. **Decoder cost under attack.** A validator re-runs the decoder each time a new signed value arrives after the first 2f + 1. With f corrupt values arriving first, that is up to f + 1 runs of a quadratic algorithm (0.6 s each at n = 2000 [RAN `c1v2_profile_decode`]). The combination coefficients are derived from a hash of all messages, so they change with every arrival. Validator-private coefficients would make the combinations incremental; evidence would still be checked with public coins. Not done.
6. **Late validators.** A validator buffers ω and ζ for the height it is deciding and the next one. There is no retransmission or state-sync protocol in the crate.
7. **Evidence of signing for an undecided identity.** A signed ω for an identity that was not decided is not turned into an evidence object. It would need the verifier to hold the decision certificate.

### 2.5 The mean of the rounding terms (A6)

- **What happens.** Decapsulation computes v − (u0·z1 + u1·c0 + u2·z3) with u1 and u2 sent with ν_u1 and ν_u2 low bits dropped. The rounding error δ = lift − c of one coefficient is uniform on (−2^(ν−1), 2^(ν−1)], so its mean is ½, not 0. The noise therefore contains −½·(𝟙·(c0 + z3)), where 𝟙 is the all-ones polynomial: coefficient i is ½·(Σ_{j≤i} y_j − Σ_{j>i} y_j).
- **Why it matters only against malicious dealers.** For an honest z3 that sum is a random walk, about ½·√d·σ. V3S bounds only the L2 norm of a dealing, so f dealers can each add a flat vector of norm γ·σ_p′,deal·√d with sign + on the 256 coefficients that carry the message and − elsewhere. Then the sum is about ½·d·f·γ·σ_p′,deal: 2^53.4 at `P_R4096` and slack 20.6, and 2^57.9 at `P_R4096_N2000`. The u1 term multiplies c0, whose coefficients are at most M, and stays below 2^22.
- **How it was found** [RAN]. R-13 for `P_R4096_N2000` measured margins of 0.87, 0.13 and −0.22 bits at slacks 8, 15.6 and 20.6, about 0.7 bits below §5's arithmetic, while at `P_R4096` measurement and arithmetic agreed. A decomposition of the noise of real ciphertexts (a temporary test, not kept) showed the Gaussian part equal to the key norm, as expected, and a rounding remainder of 2^55.55 where the rounding of v alone is 2^55.21. The term δu2·z3 measured 2^54.29 where a zero-mean model gives 2^51.85.
- **The fix.** The decryptor knows c0 and z3, so it adds ½·(𝟙·(c0 + z3)) back (`ibe::rounding_bias`; a prefix sum, no change to any format). What remains is zero-mean with variance (2^(2ν) − 1)/12·‖z3‖², the term the budget already has. After the fix the remainder equals the rounding of v (2^55.21), and R-13 measures 1.55, 1.26 and 1.05 bits at n = 2000, matching §5's 1.53, 1.25 and 1.05.
- **The test.** R-13's malicious dealers now use the sign pattern above, the worst case for this term. Without the correction R-13 fails at n = 2000 (mutation `no-rounding-bias-correction`).
- **Alternatives** [INFERRED]. Randomised rounding of ties, with the coins taken from the FO coins, makes δ zero-mean at the encryptor and changes nothing for the decryptor. A smaller ν_u2 does not help, because the mean is ½ for every ν ≥ 1; only ν_u2 = 0 removes the term. The decryption-side correction is the cheapest.
- **For the specification.** `spec.md` and `params.md` should state the correction (or the randomised rounding) as part of decryption, and the noise analysis should say that rounding errors are zero-mean only after it. 2026/021 uses the same kind of compression; whether its analysis is affected was not checked here.

### 2.6 What the cold audit changed, and what it left open

The audit (`c1v2-audit/audit.md`, at `bffd646`) found one P0, two P1 and eleven P2. What each showed about the design, and what was done:

| Finding | What it shows | Change | Test |
|---|---|---|---|
| P0-1: a pool with no honest qualified dealer is installed; its release reveals s | "An honest dealer in every pool" was a sentence in the spec, with no mechanism under partial synchrony | Committee 2f+1; a pool exists only with ≥ f+1 qualified dealers; the qualified set is recorded (`PoolRecord`) and named in every ω. theorem.md states it as Lemma P | `c1v2_prep_pool_needs_an_honest_qualified_dealer` (attack fails; succeeds with the rule off) |
| (found in the same pass) a late envelope made an honest dealer publish a share | The dealing protocol's secrecy depended on timing in a second place | Answers carry ciphertexts; theorem.md Lemma S | `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody` |
| P1-1: a junk-signed message in the early buffer blocks release | Validity was checked at use, not at storage | Signature, pool and shape are checked before a message is buffered | `c1v2_forged_early_messages_do_not_block_release`, `c1v2_forged_early_rel_does_not_block_a_late_validator` |
| P1-2: ω only at the moment of decision | Release was tied to an order of events (pool, then decision) nothing enforces | ω when both are present; spec §6 lists what release depends on in time | `c1v2_omega_is_sent_when_the_pool_arrives_after_the_decision` |
| P2-2: decoder trusts three random combinations | Spec §9 asked for a check on all columns, and the coefficients came from a seed the caller chose | Three random linear combinations of the columns, coefficients from `combination_seed`, a hash of the signed digest of every message decoded; misses with probability at most m·q⁻³ when at most f rows are off (an exact check of every column replaced at `19ebaa3`, kept as a test-only function) | `c1v2_decoder_catches_a_single_bad_column`, `c1v2_decoder_combinations_need_a_bound_seed`, `c1v2_combination_seed_binds_every_digest`, `c1v2_combination_count_meets_2_128` |
| P2-3: `prep_finish` overwrites a pool | — | A pool index is dealt once | `c1v2_prep_never_replaces_a_pool` |
| P2-4: votes not bound to chain or epoch | "No other DC_h exists" needed it | Votes and proposals sign (chain, epoch, roster digest) | `c1v2_certificates_are_bound_to_chain_epoch_and_roster` |
| P2-5: profile not tied to (n, f); no release counter | C4 and C5 are per (n, f) and per Q | `Setup::try_new` refuses a profile outside its f and its honest-dealer count; each validator counts its ζ and stops at Q | `c1v2_profile_must_cover_n_and_f`, `c1v2_release_budget_is_enforced` |
| P2-6: `encrypt` takes the seed from the caller | A repeated seed repeats the keystream | `encrypt` draws the seed; `encrypt_with_seed` is the test-vector form | `c1v2_encrypt_draws_a_fresh_seed` |
| P2-9: rounding correction in no spec document | — | spec §10, params §1 item 7, theorem C5 | `c1v2_rounding_bias_is_the_mean` (the audit's test) |
| the future-vote buffer could be filled by f validators (audit, "not checked") | — | At most 8 buffered future votes per signer | — |

Not changed:
- **P2-1** (V3S modulus): A1 above, still open; theorem.md now lists it among Theorem 3's assumptions.
- **P2-7** (verification memoised on objects with public fields): unchanged. No network path mutates a message after verification.
- **P2-8** (DKG seed selection by withholding salts or dealings, up to 3^f candidates): unchanged, no attack known; a is fixed only after every dealing.
- **P2-10** (slot-bound mode outside Theorem 1): unchanged, off by default.
- **P2-11** (estimator coverage, erasure hygiene): the estimator items were sent to the estimator lane; aggregates and decrypted envelopes are still not zeroized.

Open after this pass (A7, A8): both are about release under partial synchrony, not secrecy.
- A7. A validator can end a Prep session without a share of a qualified dealer. The transcript rule cannot repair this: the session has closed. Keeping complaints open until the pool is used would: the validator complains whenever it can, the dealer answers with the ciphertext or is removed from the qualified set, and removal is possible because shares are additive per dealer. It needs per-dealer shares to be kept until the pool is locked, a rule for the height at which a late removal is final, and the count of qualified dealers to stay ≥ f+1. Asynchronous share recovery from the other validators is not an option here: any f+1 shares of a dealing determine it.
- A8. With π(h) = h a failed session leaves a height without a pool for good. A deployment should assign pools to heights from the chain's state (the next recorded unused pool), so that a decided height waits for a pool instead of losing it. The late-ω path already lets a validator send ω when the pool comes after the decision.

## 3. Mechanisms and the tests that fail without them

Each row was run by `crates/pqtr-c1/scripts/mutate.py`, which edits one line, runs the one test and restores the file. The log is in `docs/reports/pqtr-c1-v2.md`.

| Mechanism removed | Test that fails |
|---|---|
| 2f + 1 agreement for certificates | `c1v2_w_certificate_agreement_rule` |
| degree f | `c1v2_release_robust_to_f_kernel_preserving_shares` |
| mpk from the decoded polynomial | `c1v2_dkg_single_corrupt_vk_cannot_set_mpk` |
| decision certificate verified; quorum counted | `c1v2_release_rejects_unauthenticated_or_forged_decision` |
| W-certificate verified | same |
| one identity per pool | `c1v2_no_fork2_path_and_one_identity_per_pool` |
| pool kept across timeouts | `c1v2_pool_survives_late_round_decision` |
| ω only after decision | `c1v2_no_key_material_or_omega_before_decision`, `c1v2_l12_four_round_schedule_exposes_nothing` |
| vote validity independent of extensions | `c1v2_vote_validity_independent_of_extensions` |
| 384 rows; session-bound challenge; norm check | `c1v2_v3s_384_rows_and_fs_binding` |
| share consistency check; complaints judged | `c1v2_dealing_complaints_blame_only_the_guilty` |
| n − f dealer minimum | `c1v2_dkg_needs_n_minus_f_qualified_dealers` |
| late attribution | `c1v2_attribution_of_off_polynomial_shares` |
| FO re-encryption check | `c1v2_releaser_oblivious_and_subset_agreement` |
| decoding combiner | `c1v2_release_robust_to_f_kernel_preserving_shares` |
| Decomp ties; 192-bit thresholds | `c1v2_decomp_ties_follow_algorithm_1`; `c1v2_gaussian_sampler_precision` |
| ζ gated on the height's own decision | `c1v2_slot_bound_release_is_one_message_after_decision` |
| mean of the rounding terms removed at decryption | `c1v2_decryption_noise_worst_case_dealers` |
| f + 1 qualified dealers per pool | `c1v2_prep_pool_needs_an_honest_qualified_dealer` |
| a pool is never replaced | `c1v2_prep_never_replaces_a_pool` |
| answers carry the committed envelope | `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody` |
| the key in an `Open` complaint is dealer-signed | `c1v2_dealing_complaints_blame_only_the_guilty` |
| verify before buffering | `c1v2_forged_early_messages_do_not_block_release` |
| ω when the pool arrives late | `c1v2_omega_is_sent_when_the_pool_arrives_after_the_decision` |
| certificate domain | `c1v2_certificates_are_bound_to_chain_epoch_and_roster` |
| profile covers (n, f); release budget | `c1v2_profile_must_cover_n_and_f`; `c1v2_release_budget_is_enforced` |
| fresh KEM seed | `c1v2_encrypt_draws_a_fresh_seed` |
| three column combinations in the decoder | `c1v2_decoder_combinations_need_a_bound_seed` |
| combination seed hashes every signed digest | `c1v2_combination_seed_binds_every_digest` |

## 4. Traffic, counted per receiver (A5)

`params.md` §4 lists "pool inbound per validator per height (34 dealers) ≈ 3.19 MB". That counts the shares. Every validator also receives every dealer's header, which carries the V3S projection polynomials: 384·(f + 1) field elements per proof, two proofs per Prep dealing. L22 §2.3 found the same omission in v1's accounting.

Measured from the messages the code builds [RAN `cargo run --release -p pqtr-c1 --example c1v2_bench`]:

| | n = 100, P-R4096 | n = 2000, P-R4096-N2000 |
|---|---|---|
| DKG header (one dealer, broadcast) | 103.0 KB | 1.99 MB |
| DKG envelope (one dealer to one validator) | 66.0 KB | 67.3 KB |
| DKG received per validator | 16.1 MiB | 3.9 GiB |
| Prep header | 202.6 KB | 3.97 MB |
| Prep envelope | 100.4 KB | 102.4 KB |
| Prep received per validator per pool (committee 2f + 1) | 19.36 MiB | 5.06 GiB |
| (the same with the earlier committee of f + 1) | 9.82 MiB | 2.53 GiB |
| Prep sent per committee member per pool | 9.77 MiB | 199 MiB |

The n = 2000 column is arithmetic on the measured message sizes of that run (1333 dealers × (3.97 MB + 102.4 KB); 667 for the f + 1 row); the n = 100 Prep row is measured at commit `bd3400f`, the others at `6e3af93` (unchanged since); the report gives the run itself. At n = 2000 the broadcast part is 97 % of what a validator receives. The V3S proof as specified (ENP24's shape with 384 rows) is the cost to change first: L22 §3.2 (a) proposes one combined polynomial per proof, which would cut the header to a few field elements per degree.

## 5. A profile for n = 2000 (A3)

`params.md` has one profile, for n = 100. At n = 2000 the committee has 667 dealers and 666 of them can be malicious. With `params.md`'s widths the margin (split as in §2.2) is −2.0 bits at slack 4.75, −2.75 at 8 and −4.1 at 20.6 [INFERRED arithmetic].

`C1Params::P_R4096_N2000`, derived with the formulas of `docs/c1/v2/scripts/v2.py` [RAN, same formulas with these inputs]:

| Item | Value |
|---|---|
| q | 2^62 − 65535 (prime, ≡ 1 mod 8192) |
| M, β | 2^11, 2^50 |
| Q | 2^30 releases per key (34 years at one per second) |
| σ̃_p (needed) | 2^33.36 |
| σ′_p′ (needed) | 2^32.39; taken 2^32.5 |
| σ_p,deal | 2^34.22 |
| σ_p′,deal | 2^33.16 |
| ν_u1, ν_u2, ν_v | 33, 2, 57 |
| noise bound | 2^58.38 at slack 4.75, 2^58.47 at 8, 2^58.75 at 15.6, 2^58.95 at 20.6, against q/4 = 2^60 |
| margin | 1.62, 1.53, 1.25 and 1.05 bits; measured (R-13, 666 malicious dealers, 2^16 encryptions per case): 1.54, 1.25 and 1.04 at slacks 8, 15.6, 20.6, with the correction of §2.5 |
| core-SVP, key / ciphertext | 219.0 / 204.4 bits |
| ciphertext | 77.5 KB; mpk 31.8 KB |

Not checked for this profile: the MSIS estimate at its B_z (2B_z = 2^56.74) and the lattice estimator; both were sent to the estimator lane. The n = 2000 measurement run in the report (§4.2) uses these widths, at commit `6e3af93`. An earlier run at Q = 2^34 was lost to a session restart.

## 6. Candidate profiles, not adopted

Recorded at the coordinator's request; none is implemented.

1. **3-smooth ring degree** (L22 §3.4). Degree 4096 leaves about 80 unused core-SVP bits at P-R4096 (223 / 207 against a 128-bit target). Cyclotomics of conductor 2^a·3^b have degree 2304 or 2592 with modulus X^d − X^(d/2) + 1; L22 estimates 37–46 KiB ciphertexts at 107–132 core-SVP bits. The crate takes d and q as parameters but its transform is radix-2 for X^d + 1 only. A 3-smooth ring needs a mixed-radix transform, a prime q ≡ 1 modulo the conductor, and a check of the expansion factor in the noise bounds. The reduction's NTRU trapdoor over such rings is in 2021/1486 App. B.3 [READ by L22, not by us].
2. **Combined V3S polynomial** (L22 §3.2 (a)): one random combination of the 384 projection polynomials instead of all of them. Needs a new soundness proof.
3. **Extraction dealing** (L22 §3.2 (c)): all n validators deal once and a public coin derives several pools.
4. **Slot-bound identities and a posted key** are implemented as options (§1 item 11) and are not the default.
5. **Chain-side levers on the dealing slack** (prior-constructs review §3.5; its estimate is about 1.3 bits of noise margin for C1, not recomputed by us). A decryption-failure target of 2^-40 instead of 2^-128, on the argument that failures are public; and a challenge matrix drawn from a chain coin after the dealers commit, in place of Fiat–Shamir, so that the per-challenge failure need only be 2^-40 for one attempt and the slack falls. The second needs a coin that is unpredictable when dealers commit and a rule for an honest dealer whose own proof fails under the coin.

## 7. Changes made with the written-out proof (2026-12-22)

The proof of Theorem 1 was written out in full (`theorem.md`) and each cited lemma checked against its source. What that changed in the code, and which items above it closes:

1. **Seeds (closes audit P2-8; supersedes §1 item 2).** a and t come from ρ = H(chain, epoch, roster) (`validator::public_seeds`). `DealHeader` has no salt commitment, `SaltReveal` and `dkg_salt_reveal` are gone, `dkg_round4` takes no arguments, and `Validator::dkg_a` returns the element from construction on. Reasons and cost: theorem.md §5. [RAN `c1v2_dkg_seeds_are_public_and_fixed_before_dealing`; mutation `seeds-unbound-roster`]
2. **The V3S norm bound (closes A1; replaces §2.1 and the "proven slack" of §2.2).** `v3s::proven_norm` and `proven_slack` use theorem.md Lemma D: an accepted dealing has ‖x‖ < B′/√ρ with ρ = 41.80 at 2^-192 per challenge and 61.19 at 2^-128, for 384 rows, provided q ≥ 40·B′/√ρ. The condition has no dimension in it and holds for every dealing of both profiles with at least 2^13.98 to spare; `Setup::try_new` refuses a profile for which it fails (`SetupError::ModulusBelowDetectionRange`). No larger dealing modulus is needed. The lemma is the one proved for pqtr-tske (`docs/reports/pqtr-tske.md` §3), which has no heuristic step and loses no factor 2 to the shift. [RAN `docs/c1/v2/scripts/detection.py`; `c1v2_profile_must_cover_n_and_f`; mutation `modulus-range-unchecked`]
3. **B_R (closes the "proved tail bound is still owed" of §2.2).** `v3s::b_r` is theorem.md Lemma R: 9602 for 384 × 8192 and 6245 for 384 × 4096, against measured 5964 and 3451. The Gaussian-matrix formula it replaces gave 7617 and 4696 and is not a theorem for ternary entries. The blinding width σ_y = 2√B_R·σ_deal and the acceptance bound B′ rise by 12 % (15 % for p₃): B′ = 6464·σ_deal and 5155·σ_deal.
4. **Slack (replaces the table of §2.2).** With items 2 and 3 the V3S check proves a slack of 11.05 for (s′, s) and (p₀, p₁) and 12.46 for p₃ at 2^-192 per challenge (9.13 and 10.30 at 2^-128). `gamma_dec = gamma_key = 12.6` in both profiles (were 20.6 and 23; the old 20.6 did not cover p₃'s 22.44). A flat secret with zero blinding passes up to 5.25 times the honest norm without retrying [RAN R-13].
5. **Margins** [RAN R-13, 2^11 encryptions per case, 2026-12-22]: P-R4096 1.66, 1.61, 1.58, 1.52 bits at slack 5.25, 8, 9.13, 12.6; P-R4096-N2000 1.55, 1.50, 1.37 bits at 8, 9.13, 12.6; the Q = 2^40 profile of `params.md` §3 has 0.76 bits at slack 11.05, so the release budget stays at 2^36. B_z = 2^54.32 at n = 100 and 2^55.44 at n = 2000.
6. **(C4) with the tail of the hint bound.** `C1Params::b_hint` is theorem.md Lemma B (a proof of the allowance 1 + δ of §2.4 item 3) and `hint_rlwe_sigma0` evaluates (C4). The widths of §5 and of `params.md` met (C4) with equality only without the factor 1 + δ; `sigma_p_deal` is now 142,401,000,000 (was 142,396,757,250) and 19,938,100,000 at n = 2000 (was 19,934,814,683). [RAN `c1v2_theorem_conditions_hold_at_the_profiles`]
7. **(C2).** `NTRU_GS_BOUND = 1.24` is the largest Gram–Schmidt norm over √q that the reduction's trapdoor generator keeps (`ntru_trapdoor` in the tests), and (C2) is checked with it; both profiles would allow 1.2666.

8. **The release budget bounds pools, not each validator's count (corrects the fix for audit P2-5).** `Validator::make_rel` refuses a pool index at or above Q (`Setup::pool_within_budget`). One honest ζ plus the f corrupt shares determines the released key, so the number that (C4) budgets is the number of pools with any honest ζ; with a count per validator the network could bring that to (n − f)·Q. theorem.md Lemma Q. [RAN `c1v2_release_budget_is_enforced`; mutations `no-release-budget`, `release-budget-per-validator`]
9. **vk only from a closed transcript.** `dkg_round4` returns `DkgError::SessionOpen` while a dealer whose shares the validator accepted has no verdict. theorem.md §5 item 2. [RAN `c1v2_dkg_vk_only_from_a_closed_transcript`; mutation `vk-from-open-transcript`]
10. **The 64-row grinding test (corrects the last bullet of §2.2).** `c1v2_v3s_64_rows_is_grindable` ground a secret 1.4 times above the no-retry threshold, which passes one try with probability 1/2700 at 64 rows (1/3700 with the new B_R): 6000 tries succeeded or not depending on the seed, and after item 3 they did not. The test now uses 1.3 times: 2^-8.1 per try at 64 rows against 2^-36.5 at 384.
11. **Three findings of the integrator's audit of the crate, fixed in the same pass.**
    - `make_rel` unwrapped the master key and the long-term share after it had taken the pool out of the map; a validator whose DKG ended in an error (`dkg_round4` or `dkg_finish`) reaches that call with neither. It now returns `PoolError::NoMasterKey` before touching the pool. [RAN `c1v2_validator_without_dkg_output_refuses_rel`; mutation `rel-without-key-check`]
    - The consensus state kept a `RoundState` for every round number a vote or proposal of the current height named. Rule: above the validator's own round, at most one round per signer is stored, the highest it has spoken in (`Tendermint::admit_round`). A window above the current round was rejected: a validator that fell behind before GST catches up through `f + 1` signers in one higher round, however far ahead, and a window drops those messages. A lower-round message that arrives after a higher one of the same signer is lost; a decision it would have completed arrives as a decision certificate. [RAN `c1v2_future_round_state_is_bounded_per_signer`; mutation `future-rounds-unbounded`]
    - `Evidence::Dealing` carried a `DealingSpec` and was verified under it. The verifier now derives the spec of the session itself and refuses evidence whose spec differs. [RAN `c1v2_dealing_evidence_is_checked_against_the_local_spec`; mutation `evidence-trusts-sender-spec`]
12. **`Setup::b_z` is the triangle bound.** It added the masks and c₁ with a typical cross term (2·l_p² + 2·l_p·c₁ + c₁²); with the malicious dealers' norm in p₀ and aligned with c₁ the bound is (√2·l_p + c₁)², 4.6 % higher at n = 100 and 5.6 % at n = 2000 (found by the parameter rerun). B_z is now 2^54.40 and 2^55.53; MSIS at 2·B_z is 298.3 and 289.9 bits; the proved decryption-failure bound at that B_z is 2^-142.5 and 2^-177.0. `params.md` §7.

Not changed by this pass: A7 and A8 (`consistency-liveness.md` states them and the rules), P2-7, P2-10, the items of §2.4 other than 3.


## 8. Changes by the fix lane (2026-12-22, later)

Commits `e199a06`, `89dae4d`, `111f99f`, `779c4ca`, `ccfca9b`. Tests named below are in `src/tests/{liveness,unique_w,shapes,algebra}.rs`.

1. **One w per pool (new; found by the dealing-proof design lane, confirmed by both referees).** A W-certificate holds f+1 honest ω. With shares of a qualified dealing that are not on one polynomial at the honest holders, two certificates with different w exist and one honest ζ under each gives s. [RAN `c1v2_shares_on_two_polynomials_release_under_one_w`: with the rule off the test computes s and decrypts for an undecided identity. The dealing is found by trial with the proofs switched to 8 rows, `Mechanism::V3sRows384`; at 384 rows one try succeeds with probability 2^-384.] Now ζ is sent only for a w whose digest n − f validators echoed; one echo per validator per pool, recorded before it is signed; two different echoes of one signer are `Evidence::Echo`. `spec.md` §8 has the rule and the argument. The echo makes w unique. It does not make the pool's w independent of the adversary when shares are inconsistent (the adversary still chooses which value gets certified); that needs the dealing proof with masked combinations, which another lane is building in `v3s.rs` and `dealing.rs`.
2. **Decoder seed.** `release::combination_seed` hashes a salt private to the decoding validator; a signer can no longer try rows against the three combinations. `shamir::COMBINATIONS` stays 3: a validator decodes at most n − 2f times per height and kind (one message per signer, from the (2f+1)-th on), so a row off the polynomial is accepted with probability at most (n − 2f)·n·q⁻³ per certificate instance per validator, 2^-164 at n = 2000, with no factor for hash queries. `Validator::decodings` counts them. `OffPolynomial::verify` compares every column.
3. **`KeyValid`** also requires ‖c₀‖∞ ≤ M and ‖z₃‖₂ ≤ B₃ (`ibe::KeyBounds`). [RAN `c1v2_key_valid_bounds_the_high_part_and_the_identity_block`: Proposition K3 (b)'s key on the Rust code.] `C1Error::KeyHighPart`, `KeyIdentityBlockNorm`.
4. **Retransmission (Rule 8 of `consistency-liveness.md`).** `Validator::on_tick`, `Out::Send`. Closes Proposition LV. [RAN `c1v2_a_validator_that_was_behind_gets_the_messages_again`, `c1v2_a_repeated_omega_is_answered_with_the_key`.] §2.4 item 6 above ("no retransmission") is superseded for ω, echo and ζ; the two-height buffer window is unchanged.
5. **V3S shapes** (the site the speed lane left): `proof_len` with checked arithmetic, no table of powers for a degree ≥ n, `Malformed` instead of an assertion. [RAN `c1v2_v3s_refuses_a_shape_before_it_allocates`.]
6. **`min_honest_dkg_dealers`.** (C4) is evaluated with it and `Setup::try_new` requires n − 2f ≥ it; no code path used f+1 in its place. A comment in `dkg_round4` said f+1 and was corrected.

**Not done.** Rules 1 to 7 of `consistency-liveness.md` (chain-assigned pools, the retry, `Done` on chain, late envelopes). A7 and A8 are open as in §0, and the adversary-only release under A7 is reproduced by `c1v2_adversary_alone_obtains_a_key_when_one_validator_lacks_the_pool`, which asserts the failure. No agreed place for posted keys. `consistency-liveness.md` §2.11 has the state and the design that was worked out. Slot-bound mode and the echo: the echo is sent when the certificate is verified, which in that mode is before the decision; not analysed.


## 9. The small dealing proof (2026-12-22, later still)

Commits `19c0c89` (the proof as a module with its own tests) and `acc1c61` (dealings use it; the old proof is deleted). Design, proof, the referee's report and the proof as built: `small-dealing-proof.md` (§10 is the code) and `small-dealing-proof/REFEREE.md`. Tests named below are in `src/tests/dealproof.rs` unless another file is given.

1. **What a dealer publishes.** For the dealing: one Merkle root over every party's shares of every block and its mask share, and t₁ masked combinations g of all committed coordinates. For each block: the norm vector v₀ = R·x + y and four projected combinations u without their constant terms. γ is derived from the root, R from the root and the digest of g, D from those and v₀ (`v3s::Shape::statement`, `combination_points`, `matrix_seed`, `projection_challenge`). Before: the 384 polynomials R·x(X) + y(X) per block, with R from the root alone.
2. **What it proves that the old proof did not.** For every schedule and every n: all honest validators that ever accept under one header hold shares of one polynomial, and that polynomial is fixed before R (`small-dealing-proof.md` §10.2). The old proof gave share consistency for an adversarially chosen set of acceptors only by a union bound that holds at n = 100 and is void at n ≥ 1000, and gave the norm for such a set at no n. Uniqueness of w and the norm bound of every qualified dealer with f + 1 honest holders now hold whatever messages are late. `proven_slack` is unchanged (11.05 and 12.46), so is `gamma_dec = gamma_key = 12.6`, and no input of the estimates moves.
3. **t₁** is `Setup::masked_combinations`, the least t with C(n−1, f+2)·M^t·2^192 ≤ q^t in integer arithmetic (`v3s::masked_combinations`; M = 13,056 for Prep, 8,576 for the DKG at d = 4096): 6 at n = 100, 42 at n = 2000 with P-R4096-N2000. It is part of the shape of every proof. [RAN `c1v2_dealproof_masked_combination_count_is_the_integer_rule`; mutations `v3s-one-combination-fewer`, `v3s-one-combination-fewer-in-session`]
4. **One commitment and one family of masked combinations per dealing** (the referee's optional item 8, taken). It is sound because every challenge of the dealing is derived from one statement digest that holds the one root, and every matrix also from the digest of g; there is no second root that could be changed after a matrix is seen. An envelope holds one opening: each block's shares, the mask share, one salt, one path.
5. **The honest dealer's redraw** is of the whole dealing (fresh y for every block, masks, coefficients, salts; the same secrets) when some block's norm vector is above its bound. Lemma L's conditional law per block is unchanged (`small-dealing-proof.md` §10.2).
6. **Sizes** [RAN `c1v2_dealproof_sizes_match_bounds_py`, `c1v2_dealing_message_sizes_at_n100_match_bounds_py`, `bounds.py` §7], replacing the table of §4:

   | | n = 100, P-R4096 | n = 2000, P-R4096-N2000 |
   |---|---|---|
   | DKG header | 103.0 KB → 8,928 B | 1.99 MB → 244,169 B |
   | DKG envelope | 66.0 KB → 66,008 B | 67.3 KB → 67,616 B |
   | DKG received per validator | 16.1 MiB → 7.15 MiB | 3.83 GiB → 594.7 MiB |
   | Prep header | 202,574 → 12,863 B | 3,973,454 → 267,791 B |
   | Prep envelope | 100,383 → 100,168 B | 102,399 → 102,336 B |
   | Prep received per validator per pool (committee 2f + 1) | 19.36 → 7.22 MiB | 5.06 GiB → 470.5 MiB |
   | Prep sent per committee member per pool | 9.77 → 9.57 MiB | 199.1 → 195.5 MiB |

   At n = 2000 the envelopes are 130.1 MiB of the 470.5 a validator receives per pool and the headers 340.4 MiB, of which the masked combinations are 276.0 MiB. The DKG at n = 2000 receives more than a Prep pool because all 2000 validators deal.
7. **Blame is unchanged in rule and re-tested.** A header whose proof fails the public check (length, range, norm) is invalid for everyone and leaves no evidence object; a committed envelope that fails the receiver's check is opened by an `Open` complaint that the judge finds true, and the dealer alone is named; an `Open` complaint against a good envelope names its author. [RAN `c1v2_dealing_malformed_proofs_blame_the_dealer_and_only_the_dealer`, `c1v2_dealing_complaints_blame_only_the_guilty` (`dkg.rs`, unchanged), and the unchanged table of expected verdicts in `pqtr-bench`'s `dealings_checked_together_match_one_at_a_time`.]
8. **The two-certificate schedule of §8 item 1 has no dealing to start from.** The dealer that moved two validators' shares and waited for a zero column of R is refused by both at every challenge. [RAN `c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations` (`unique_w.rs`): 1469 valid headers, 6 with the zero column, both validators complain in all, the dealer is convicted, nobody else is named.] The earlier reproduction still runs, with `Mechanism::MaskedCombinations` and `V3sRows384` off; both switches exist only under `cfg(test)`. The echo rule stays in the release path (`small-dealing-proof.md` §10.5).
9. **Shapes** (§8 item 5, restated): the lengths of g and u are products with the degree and are computed with checked arithmetic in one place (`Shape::lens`); the receiver's check validates the proof's lengths and ranges itself and does not rely on the public check having run. [RAN `c1v2_v3s_refuses_a_shape_before_it_allocates` (`shapes.rs`); mutations `v3s-shape-product-wraps`, `v3s-point-any-degree`, `v3s-share-shape-unchecked`]
10. **§3's rows for the dealing proof, as they are now.**

    | Mechanism | Test that fails without it |
    |---|---|
    | 384 rows; every challenge bound to session and dealer; norm check | `c1v2_v3s_384_rows_and_fs_binding` (`dkg.rs`) |
    | check (b), the masked combinations; check (c), the projected combinations | `c1v2_dealproof_malformed_dealings_are_rejected` |
    | γ after the root; R after g; D after g and v₀; the shape in every challenge | `c1v2_dealproof_challenges_are_bound_to_what_precedes_them` |
    | the mask share is committed; an opening is the committed one; ranges | `c1v2_dealproof_malformed_dealings_are_rejected` |
    | the powers of γ start at 1 | the same test, "an error in the first coordinate with the opposite error in the masks" |
    | a session's proofs have masked combinations | `c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations` |
    | the signature covers g and u | `c1v2_dealing_header_digest_covers_the_proof` |
    | a bad public part makes the header invalid for everyone | `c1v2_dealing_malformed_proofs_blame_the_dealer_and_only_the_dealer` |

**Not done, and known costs.**
- The digest of g is computed twice per received dealing: once inside the header's signed digest and once for the challenges (224 kB of Keccak at n = 2000). Hashing the digest of g into the header digest and keeping it with the proof would remove one pass; it needs a cached value that every test which edits g would have to invalidate, and was left out.
- `research/c1-nonce-matrix` builds against the new API (`DealingSpec::new`); the sizes and timings in its `REPORT.md` were taken with the old proof and were not re-run.
- The design's two further ideas (`small-dealing-proof.md` §5 and §9: a matrix shared by a pool; digests of g on the board with the polynomials in the envelopes) are not designed and not built.
- A7 and A8 are as in §8.

## 10. Usable by a small committee: profiles, durable state, separate processes (lane `c1-usable`, 2026-12-22)

Report: `docs/reports/pqtr-c1-v2.md` §14. Tests named below are in `src/tests/durable.rs` unless another file is given.

**Profiles.** `P_R4096_N4` and `P_R4096_N7`, derived in `params.md` §7.6 (mask width for (C4) with n − 2f honest DKG dealers; everything else P-R4096's). [`c1v2_theorem_conditions_hold_at_the_profiles`, `c1v2_profile_must_cover_n_and_f`, `c1v2_small_committee_sizes` (`dealproof.rs`); mutations `honest-dealers-unchecked`, `n4-mask-width-of-n100`, `n7-mask-width-one-percent-less`]

**Byte encodings** (`src/codec.rs`). Every `NetMsg` and every stored record has one encoding. The reader checks every length against the bytes left before it allocates, refuses field elements ≥ q, non-zero padding, unknown tags, indices ≥ n and trailing bytes. Ring elements are d packed coefficients with no length; the consensus domain of a vote or proposal is not sent (the reader fills in its own, and the signature covers it). The encoded ω, echo and ζ are the simulator's counted size plus one tag byte. [`c1v2_codec_round_trips_every_message_of_a_run`, `c1v2_codec_rejects_what_is_not_an_encoding`; mutations `codec-trailing-accepted`, `codec-coefficients-unchecked`.] Not covered by a mutation: the bound of a count by the bytes left (`Reader::count`) — removing it changes no result, only how much a forged count could make the reader allocate.

**Durable state** (`src/store.rs`, `Validator::persist`, `Validator::recover`).

| Record | Written | Read back | Test that fails without it (mutation) |
|---|---|---|---|
| key share, then with the master key | `dkg_round4` before `vk` is signed; `dkg_finish` | `sk`, `mpk` | every restart test |
| genesis | `chain_genesis` | chain state | every restart test |
| decision certificate of each height | `on_decided`, before the block is applied | replayed through `ChainState::apply` alone | `c1v2_a_seat_killed_at_each_point_of_a_release_resumes` (`block-not-recorded`) |
| consensus: round, own votes and proposal of it, lock, valid value | end of `absorb`, whenever a vote or proposal was signed | `Tendermint::resume` | the same (`consensus-not-recorded`); `c1v2_a_restarted_seat_votes_once_per_round` (`resume-next-round`) |
| pool: unused, locked (before ω), consumed (before ζ) | `install_pool`, `make_pre`, `make_rel`, `on_done` | `pools` | `c1v2_every_validator_keeps_its_records` (`zeta-before-erasure`); `pools-kept-after-done` |
| partial pool | `prep_finish`, `try_late_envelopes` | `partial` | — |
| signed echo | `send_echo`, before it leaves | `echoed`, the attempt's echo | kill-point test (`echo-not-recorded`) |
| own ω, own ζ | `make_pre`, `make_rel` | the attempt's messages, sent again on ticks | kill-point test (`pre-not-recorded`, `rel-not-recorded`) |
| evidence | `add_evidence` | `evidence` | — |

`FileStore` writes a record to a temporary file, syncs it, links the old record to a second name, renames the new file over the record, syncs the directory, and only then scrubs and removes the old copy; `open` removes temporary files and old copies, and never scrubs an old copy that is still the record's inode. The first version scrubbed the record in place before the rename: the node's restart run (a SIGKILL inside a write) lost a pool record that way and the seat could not start again. [now `pqtr_core::durable`'s `durable_file_store_survives_a_kill_at_every_step`, which stops a write after each of its steps; mutations in `crates/pqtr-core/research/mutate_durable.py`] A write that fails stops the validator (`Halt::Storage`): the messages of that call are not returned. [`c1v2_a_failed_write_stops_the_seat`; `storage-failure-ignored`] A ζ on record whose pool is not consumed (a crash between the two writes) is completed at recovery. [`erasure-not-completed-on-recover`]

**Restart.** `recover` rebuilds the validator from its records, then sends `Sync` and holds every message it receives and signs nothing until `f + 1` other validators have answered (`SyncReply`: the decisions from the asked height, the replier's proposals and votes of its current height, and the asker's echoes for heights not done). Decisions are adopted without running consensus at their heights; consensus resumes at the height after them, in the record's round with the votes signed there sent again, or waits if the record is ahead of the decisions held. [`c1v2_a_seat_killed_at_each_point_of_a_release_resumes` and `_d4096` (killed after ω, after the echo, after ζ; died right after the record of ω, echo, ζ, the consumed pool, the consensus state, a block), `c1v2_a_restarted_seat_votes_once_per_round`, `c1v2_a_seat_whose_blocks_are_lost_waits_for_the_decisions`, `c1v2_a_seat_restarts_from_its_files`; mutations `quarantine-one-answer`, `sync-answer-without-the-round-messages`, `consensus-ahead-of-blocks-not-awaited`, `erasure-not-completed-on-recover`]

Two things the restart tests found, both fixed before the commit:
- Resuming in the round after the record's (the first design) deadlocks when the others wait in that round for this validator's precommit: no timeout starts before 2f + 1 precommits (Tendermint line 47), and one validator in a higher round does not move them (line 55 needs f + 1). The record now holds the round's own messages, and the validator continues in that round (CometBFT's WAL does the same).
- A validator that rejoins mid-height cannot accept a proposal that carries a valid round without the prevotes of that round (line 28); the answers therefore carry every proposal and vote the replier holds for its height, not only the asker's.

**A restart from an older copy of the state is detected, not abstained from.** If an answer holds a vote, proposal or precommit of the restarted validator beyond its consensus record (a later round, or the record's round and not among its messages), or an echo for a pool it has no echo of on record, it stops for good (`Halt::RolledBack`) without having signed anything. [`c1v2_a_seat_restarted_from_an_older_copy_stops`: (a) by its echo, (b) by its precommits in decisions, (c) by a precommit of the record's own round, (d) with a corrupt validator answering first with nothing; mutations `rollback-unchecked`, `rollback-same-round-unchecked`, `quarantine-one-answer`.] Why detection and not abstention: abstaining for every pool assigned at the restart (the earlier `restart(None)`) cannot be applied to a copy that looks complete, and a validator cannot tell an older copy from a current one by itself. What detection needs: the message it lacks must be held by one of the f + 1 that answer and be in what they send (an echo of a height that is done, or a message on its way to everyone when the copy was restored, is not); when it is not, the validator continues from the older state. A deployment therefore never restores a seat's state from a backup, and a backup of the state directory holds pool shares that should have been erased.

**Catching up.** A validator that hears a proposal or vote of a higher height asks that validator for the decisions on its next tick; one that heard nothing at its height or above for a whole tick asks one other validator, a different one each tick. [`c1v2_a_seat_whose_blocks_are_lost_waits_for_the_decisions` (`stalled-validator-does-not-ask`)] The first version asked whenever a tick passed without a decision; on a network where a height takes about one tick that made a validator ask most ticks, 3.5 MB of answers per validator in a 40-height run, and was changed.

**The removed API.** `Validator::restart(Option<record>)` and the abstention set `echo_unknown` are gone, with `c1v2_a_restarted_validator_echoes_only_for_pools_it_can_account_for` and the mutations `restart-forgets-echoes` and `restart-ignores-the-record`. The cases they covered are the store's: a record lost from a store that is otherwise current shows up as a rollback in the first answer that holds its echo.

**The chain rules at degree 4096.** `c1v2_chain_session_rounds_and_final_record`, `c1v2_a_height_without_a_pool_is_given_one_by_the_chain` (A8), `c1v2_a_validator_without_the_master_key_applies_no_block`, `c1v2_decided_heights_are_released_after_stabilisation` (`chain_rules.rs`), `c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool` (A7), `c1v2_the_chain_fixes_one_key_per_identity`, `c1v2_a_late_envelope_completes_the_pool`, `c1v2_a_validator_that_was_behind_gets_the_messages_again`, `c1v2_a_repeated_omega_is_answered_with_the_key` (`liveness.rs`) each have a `_d4096` twin that runs the same body with `P_R4096_N7` (`support::real`). Not at degree 4096: `c1v2_a_pool_whose_echoes_split_is_followed_by_another`, which needs the test-only switches that weaken the dealing proof (8 rows, no masked combinations) and grinds for an inconsistent dealing, and `c1v2_chain_assigns_pools_once_in_order_and_within_the_budget`, the state function alone.

**Separate processes** (`crates/pqtr-c1-node`). One `Validator` per process on `pqtr-net`'s authenticated mesh, its records in a `FileStore`. Key generation runs before the chain in six synchronous rounds of fixed length (deal, check and complain, answer, open, settle and `vk`, finish), as `Sim::run_dealing` does; a message that misses its round is not counted, and the run assumes, as the crate does, that key generation is synchronous. Pools come from the sessions the chain opens (`ChainParams::stock`), with no stock at genesis. A killed seat starts again from its directory. `setup` derives every seat's keys from one seed and writes each seat's part to its own file (`msg::SeatSecrets`), the crate's `trusted_setup` in files. Figures: report §14.3.

## 11. `usable.md` §4, the implementer's list, as built (lane `c1-usable`, 2026-12-22)

Items in the list's order; tests in `src/tests/usable.rs`.

1. **Hash-based DEM** (`src/dem.rs`): `seal`, `open`, `key_commitment` as §1.4.1, SHAKE256 with each input length-prefixed (u64 little-endian), the label first; `open` checks κ, then τ (both in constant time), then removes the pad. The framing of the inputs is this implementation's choice, which §1.4.1 leaves open; `scripts/dem_vectors.py` computes the same values with Python's SHAKE256 from the description. [`c1u_dem_roundtrip`, `c1u_dem_rejects_tag_and_key_commitment` (every byte of κ, c and τ flipped), `c1u_dem_vectors`; mutation `dem-tag-unchecked`]
2. **E1, dealing randomness and erasure** (`validator.rs`): `deal_seed` and the dealing from the long-term seed are gone. `deal_round1` draws 32 fresh bytes from the operating system per dealing (`Validator::fresh`; the crate's own tests seed the stream through `seed_dealings`, a `cfg(test)` setter the simulator calls, so runs repeat), deals, zeroizes the secrets, and keeps only the signed header and the n committed envelopes (`DealtCopy`); the plaintext openings go with the returned `Dealt` (`V3sOpening` zeroizes itself on drop) and the generator's state with the generator. A second `deal_round1` for a session returns the kept copy with no openings. Round 3 answers and Rule 7 resends come from the copy byte for byte. A Prep copy is a durable record (`store::Key::Dealt`), written before the header is returned and removed when the pool is consumed here or the session closes without a pool, so a restarted dealer answers from it and never deals a second header; the long-term `seed` now feeds only the decoder's salt and is no longer kept. `Validator::corruption_view()` (`cfg(test)`) returns §2.1's table: decoder salt, pairwise keys, long-term share, pool shares not erased, partial pools, buffered envelopes, the sessions' aggregates and the dealing copies. [`c1a_dealer_state_after_round1_has_no_dealing` (every long-lived value of the view, used as a seed the way the code before E1 used its seed, gives another root; a second round 1 returns the kept header), `c1a_resend_is_the_committed_ciphertext` (the envelope sent again equals the kept copy byte for byte, completes the pool, and the copy and its record are gone once the pool is consumed); mutation `deal-seed-from-long-term`; `no-envelope-resent` re-pointed.] What E1 does not yet give: the view's pairwise keys open the kept envelopes, so a dealer corrupted after round 1 still yields its dealing's shares through them; E2 (item 3) is what removes that, and the first test asserts the gap as it stands.
3. **E2 to E5: ratchet, key commitments, the DEM for envelopes, `KeyMismatch`** (`msg.rs`, `dealing.rs`, `validator.rs`, `chain.rs`). `ValidatorKeys` holds a `msg::Ratchet` per ordered pair (`out[j]`, `inn[j]`): state `K^(index)`, `K^(σ+1) = H("c1a/ratchet", K^(σ))`. A session's place in the ratchets is 0 for the DKG and p + 1 for Prep session p (`dealing::ratchet_index`; §2.3.1 leaves the numbering open). The envelope key is `k_{σ,j,i} = H("c1a/ske", K^(σ)_{j→i}, session, j, i)` (`session_key`, `send_key`, `receive_key`; the session id stands for σ in the hash); the header carries `key_commits`, `H("c1a/kc", k)` for every receiver, inside its signed digest, and `header_valid` requires n of them; envelopes are sealed with `dem::seal` (64 bytes of overhead, 16 more than the AEAD). A dealer advances its outgoing ratchets past a session when its answer round is over (`Validator::window_over`: at block o + 3R for the chain's sessions, at the close for sessions run before the chain), to the lowest session whose window is still open; a receiver moves its incoming states to the lowest session it may still need (open sessions, partial pools, the next session). `deal_round1` returns `None` for a session below the dealer's window (its keys are gone), and the harness counts that seat as dealing nothing. A receiver whose key misses the commitment files `ComplaintKind::KeyMismatch` in round 2 (the chain counts it to o + 2R, like `Missing`); the dealer answers with the committed envelope and `Answer::key`; `judge_dealer` disqualifies an unanswered one ("unanswered key mismatch"); `on_answer` opens the envelope under the published key (`receive_under`) and files `Open` with that key if the share fails. `Open` carries `(ct, path, key)` and `judge_open` checks the key against the commitment. `PairSigs`, `pair_key_digest`, `PAIR_KEY_CTX` and `SeatSecrets::pair_in_sig` are deleted. Because the ratchet only moves forward, a dealer deals sessions in increasing order, which the chain's numbering gives (Rule 1); closing a window never moves the ratchet past the next session, so sessions above it that are not dealt yet keep their keys. `c1v2_prep_committee_and_qualified_minimum` ran its pre-chain sessions out of order (pool 4 before 1 to 3) and now runs them in order. [`c1a_honest_session_unchanged`, `c1a_key_mismatch_disqualifies_a_silent_dealer`, `c1a_false_key_mismatch_reveals_only_the_complainer_share`, `c1a_open_checks_the_key_commitment`, `c1a_dealer_after_window_cannot_open_its_envelopes`, `c1a_closing_a_window_keeps_the_later_sessions_keys`; mutations `key-commit-unchecked`, `ratchet-not-erased`, `mismatch-unanswered-qualifies`, `window-skips-undealt-sessions`; `complaint-key-unsigned` removed (its site is gone; `key-commit-unchecked` replaces it), `complaint-always-blames-dealer` and `missing-complaint-after-the-round` re-pointed.] Sizes: a header is 32·n bytes longer (128 B at n = 4, 224 B at n = 7, 3,200 B at n = 100, 64,000 B at n = 2000), an envelope 16 bytes; `bounds.py` §7 and §8 and the size tests were updated, and the 12 `dealing/` digests of `pqtr-bench`'s equivalence test recorded again (the `challenge/` and `v3s/` digests and the table of verdicts are unchanged). What remains of §2.1's exposure after E2: a dealer's own envelope to itself (the pair (j, j) has one root both ways) opens under its incoming state; it holds the dealer's own point, which a corruption hands over in any case.
