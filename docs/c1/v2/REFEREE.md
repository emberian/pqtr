# C1 v2 — referee report on `theorem.md`, `params.md` §7, `consistency-liveness.md`

2026-12-22. Read against `crates/pqtr-c1/src` at `42c08c5`, the Isabelle session `C1_Release` (`c1/`, `lattice/`), and the cited sources in the ePrint mirror (2023/623, 2024/959, 2026/021, 2007/432 by statement). Figures marked *recomputed* were recomputed with independent standard-library Python, not by rerunning the author's scripts. Verdicts: **correct** / **correct with repair** / **gap** / **wrong**.

## 0. The disputed claim: "secrecy does not use V3S soundness"

**Verdict: wrong as written. `small-dealing-proof.md` §2.5–§2.7 is right.** I reached the same conclusion from the code before reading that note.

**Where `theorem.md` gets uniqueness of w.** Nowhere by proof. It is written into the game (§1, last line: "w is the honest W-certificate value") and then used silently: Hyb2 applies `pool_view_from_aggregates`, whose view has one c₀ for all ζ_i of a pool; Hyb4 and Hyb5 have one (w, u, c₀) per release. The three places one might look do not give it:

- Hyb1 (a) gives "a W-certificate contains f+1 honest ω for id". That fixes w only if all honest ω of the pool lie on one polynomial of degree ≤ f.
- `C1_Pool.one_release_per_pool` / `one_identity_per_pool` are about signer sets and identities. `wcert` is "2f+1 validators with a signed share"; the theory says itself that "that the shares lie on one polynomial is the subject of `C1_Quorum`".
- `C1_Quorum.certified_is_honest` has the hypothesis `honest: y i = poly Ph (α i)` for every honest i, with `degree Ph ≤ f`: exactly the missing premise. `certificate_unique` needs no such premise but is about one value per signer (corrupt signers sign two values in two certificates) and assumes `n ≤ 3f+1`, which P-R4096-N2000 does not meet (n = 2000, 3f+1 = 1999).
- Lemma S is about which pairwise keys get opened. It says nothing about w.
- `C1_Hybrid` states the premise in its header: "V3S is an ideal functionality here: the corrupt dealers' secrets are inputs of the adversary (extraction)".

**The premise is necessary, not an artefact.** From `release::certify`, `WCert::verify`, `Validator::on_wcert`, `make_rel`: let the honest holders of a pool have aggregate shares that are not on one degree-f polynomial (one qualified corrupt dealer suffices; f+2 honest holders are needed). Take two (f+1)-subsets S₁, S₂ whose ω interpolate to P₁ ≠ P₂ with P₁(0) ≠ P₂(0). The ω are broadcast, so the corrupt validators compute P_b(α_c) and sign them: two valid certificates, w₁ ≠ w₂. This works at n = 3f+1 too (S₁ ∩ S₂ may be one validator). An honest validator shown the first sends ζ with c₀ = Decomp₀(t − w₁), another shown the second uses c₀′. One honest ζ under each plus the f corrupt evaluations gives p₁ + s·c₀ and p₁ + s·c₀′, hence s·(c₀ − c₀′) and s (`C1_Algebra.two_releases_give_trapdoor`). So Theorem 1 uses the consistency half of dealing soundness (not the norm half, which is indeed unused), on the set Hold of honest validators that hold the pool, and that set is the schedule's to choose.

**Does the step need soundness for every schedule.** Yes. V3S gives every acceptor R·x_i + y_i = v(α_i) for one public v; what is left is separation for a set chosen after R. ENP24 Theorem 3 (Fig. 2) fixes S before the sharing. For an adversarial set the only argument available is a union over (f+2)-subsets of honest positions against 2^-384:

| | log₂ C(n−1, f+2) | per H_R query |
|---|---|---|
| n = 100, f = 33 | 89.2 *(recomputed)* | 2^-294.8: holds for every schedule |
| n = 2000, f = 666 | 1831.6 *(recomputed)* | vacuous |

With Hold = H (every honest validator holds every qualified dealing; true in a synchronous session) the first f+1 honest validators are fixed in advance and the term is (n − 2f − 1)·2^-384 at any n.

**Is Theorem 1 true as stated.**
- *P-R4096 (n = 100):* the inequality is unproved as printed and proved after adding ε_cons := Q_R²·2^-255 + Q_R·C(n−1, f+2)·2^-384 to ε_setup (Merkle extraction + the union). At Q_R = 2^64 this is 2^-127, the size of terms already present. Verdict: **correct with repair**.
- *P-R4096-N2000:* **gap.** For schedules in which Prep (or the DKG) is not synchronous, nothing in `theorem.md` or the sources bounds the probability of an inconsistent accepting set. I know no attack (the natural strategies I tried all cost n·2^-384: each needs one fixed syndrome to vanish), and no proof. The theorem may be stated for N2000 only restricted to executions with Hold = H for the DKG and for every released pool, or after one of the two changes of `small-dealing-proof.md` §2.7 (masked combinations, Theorem A; or an echo of w before ζ, which makes the sentence in `theorem.md` true).

**A second premise of unique w that is also missing: the certificate decoder.** `shamir::decode_interleaved` accepts rows on `COMBINATIONS = 3` random column combinations and then interpolates the first f+1 accepted rows in full. The seed is a hash of the signed messages, so a corrupt signer can grind its own row: a row off the polynomial is accepted with probability q^-3 per attempt, and if it is among the first f+1 rows the certificate yields w′ ≠ w. That is the same loss of s. Theorem 1 needs a term Q_H·q^-3 (2^-183·Q_H and 2^-186·Q_H). `theorem.md` §7 has this only for Theorem 3 and as m·q^-3, without the grinding factor.

**Also the DKG.** Inconsistent (s′, s) shares do not leak s (the off-polynomial parts are known to A and subtract out of ζ), but they let more than one P_B be certified, so A chooses b after seeing vk. That is the order §5 item 2 forbids. The same ε_cons covers it.

## 1. Verdicts

| Statement | Verdict | Place / repair |
|---|---|---|
| Game G-ID-CPA-R (§1) | **correct with repair** | The notion fits the code with `Config::slot_bound = false`. State: (i) slot-bound mode is outside the game (ω before decision; step 6 fails; IMPLEMENTATION_NOTES P2-10 says so, `theorem.md` does not); (ii) the trusted pairwise-key setup (`msg.rs`, ENP24 §5); (iii) which mpk the challenger uses (the certified one; unique only with ε_cons); (iv) delete "w is the honest W-certificate value" from the modelling and prove it (§0). Order of events in code matches: `public_seeds` before round 1; vk only in `dkg_round4`; ω only in `on_decided`/`prep_finish` after a verified DC; ζ only with a verified WC; budget on pool index. `has_open_verdicts` is `!pending.is_empty()`: it does not cover a dealer the validator filed `Missing` against; that case too rests on the chain's close. |
| Lemma C | **correct** | SD = ½·E_D|r−1| ≤ ½·max|r−1| = ε/(1−ε). State it for c ∈ R^n: Lemma L applies it with a non-integer centre and the proof never uses integrality. |
| Lemma G | **correct** | Regularity 2ε, sampler 2ε + 4ε² (loose). Hypothesis is a basis of the full rank-2d lattice. `preimage_sampler.G6_sample_pre` is this statement. |
| Lemma B | **correct** | Weights, mixture, Langevin bound, Bernoulli step, Σ v_j v_jᵀ = (d/2)I, Chernoff and union over d all check. δ = 5.3145·10⁻⁵, 4.2521·10⁻⁴; B_hint = 2^68.4158, 2^62.4164 *(recomputed)*. |
| Lemma H | **correct** | 2023/623 Theorem 1, proof read: B enters only through ‖ΣΓᵀΓ‖₂ ≤ B; d = m = 1 gives 2·2ε; conditioning on Lemma B costs 2δ_hint. The game hands out c₀; 021 Fig. 3 hands out (c₀, c₁) = u; `B5` resamples u from the fibre, equivalent. |
| Lemma R | **correct** | B_R = 9602.03, 6244.78 *(recomputed)*. |
| Lemma L | **correct with repair** | (i) v is published mod q; the conditional-law step is over Z. Add: the integer R·x + y has all coordinates below q/2 except with probability e^{-10⁸}. (ii) Real centre in Lemma C. (iii) The code's samplers are not D_{Z,σ}: wide widths are radix-2 convolutions of a CDT cut at 14.2σ_base. Add ε_gauss per dealing (my rough count: about 2^18.8 base samples per Prep dealing at tail 2^-149, so about 2^-131 per dealing, plus the pushforward error, which is far smaller at the base widths 5.48–8.4 in use). Retry bound 2^-158.6 / 2^-161.3 and tails 2^-132.4 / 2^-264.9 *(recomputed)*. |
| Lemma D | **correct** | Re-derived (§3 below). Write "for every u ≥ 1": ε_q ≤ 2.8·10⁻¹¹ fails for small u. |
| Corollary D | **correct with repair** | Holds for a secret fixed before R, i.e. for an accepting set that contains a set fixed in advance (Theorem 3's hypothesis). For a set chosen after R the norm is not covered at any n (C(n−1, f+1) candidates against 2^-192). Slack 11.046 / 12.457 at 2^-192, 9.130 / 10.296 at 2^-128; q/b ≥ 2^13.98 *(recomputed)*. |
| Lemma P | **correct** | `C1_Pool.honest_dealer_in_every_pool`; code: `prep_min_qualified = f+1`. |
| Lemma S | **correct** | `receive_group`, `judge_open`: an honest i opens only a committed envelope that fails the share check; a substituted envelope is `Missing`, not `Open`. |
| Lemma Q | **correct** | `pool_within_budget` in `make_rel`; `pool_of_height(h) = h`. |
| Shamir simulation | **correct** as a statement; **gap** in its use | Exact for sharings on polynomials and one c₀. Its use in Hyb2 needs §0. |
| Hyb1 (a)–(c), (e) | **correct with repair** | (e): use m_h = `min_honest_dkg_dealers` ≤ n − 2f honest dealers, not f+1 (the code and (C4) do; with f < max_f the theorem's f+1 is fewer than (C4) was computed for). Loss 2(m_h − 1)·ε_conv. |
| Hyb1 (d) | **wrong** | "No property of these values is used below." Consistency on Hold is used (§0). |
| Hyb2 | **gap** | §0. |
| Hyb3 | **correct** | Q_id counts every distinct identity hashed in the game (A's, the challenger's, the honest validators'). The assumption is about TrapGen's law; say so in the theorem's assumption list, as §4 does. |
| Hyb4 | **correct** | `masks_close`, `rounds_hyb4`, `wide_hyb4` say this. (C3) is the right condition. |
| Hyb5 | **correct** | `g5_is_hint_game` is an equality with `hint_rlwe.game`. Secret width √m_h·σ′_s, mask width σ̃_p for both coordinates. |
| Hyb6, Hyb7 | **correct** | Exact division by Q_id; the factor multiplies only the last line because Hyb4–Hyb5 hold for every law of h*. |
| Hyb8 | **correct with repair** | List the coin expansion (`sample_enc_randomness`, SHAKE256) as a random oracle or PRG, and the narrow sampler's distance (5d samples at 2^-165 tail). The Ask argument and the one-time AEAD step are sound. |
| §5 item 1 (public seeds) | **correct** | Code: `public_seeds`. |
| §5 item 2 (vk after the close) | **correct with repair** | The conclusion stands; the reason given is off. The Hint-RLWE reduction can serve a known part named after b′ (`B5` only subtracts). It is Hyb8 that needs b to be the instance's element (`B6`), hence uniform and independent of k. |
| Theorem 1 as stated | **gap** | §0: P-R4096 repaired by ε_cons + Q_H·q^-3 + ε_gauss; N2000 open off Hold = H. |
| Theorem 3 | **correct with repair** | Under its third hypothesis. p₁ is (n − 2f − 1)·2^-384 (union over the honest parties outside the first f+1). Decoder term Q_H·q^-3, not m·q^-3. δ_dec ≤ 2^-142.5 / 2^-177.0 *(arithmetic recomputed)*. |
| Theorem 2′ | not refereed | Counting step (4) checked only. |
| params.md §7.1–7.3 | **correct** | Every figure recomputed (§6 below). |
| params.md §7.4 | inputs checked | Not rerun. |
| Theorem K1 | **correct** | §7 below. |
| Theorem K2, Lemma Kμ, K0 | **correct** | |
| Lemma U, Theorem R0 | **correct** | Against `judge_dealer`, `on_answer`, `settle`, `prep_finish`, `on_pre`. R0 inherits Theorem 3's events. |
| Propositions A7, A8, LV | **correct** | Code paths as cited (`on_pre` window `tm.height ≤ h < tm.height + 2`; `prep_finish` records then returns on `without_share`). |
| Lemma I, R1, Theorem R | **correct with repair** | Design-level; nothing implemented. §2.8 "What Theorem 1 needs" lists (I4) and (I6) and omits unique w. Under (PS), pools of sessions before H_G are held by sets the adversary chose, so §0 applies: add the invariant and its term, and at n = 2000 the open case. |

## 2. Each hybrid: distributions and terms

Conditions at the profiles *(recomputed from `params.rs` constants)*:

| | P-R4096 | N2000 |
|---|---|---|
| q prime, ≡ 1 mod 8192 | yes | yes |
| η̄(4096), η̄(8192) | 2.225140, 2.233017 | same |
| (C1) 4 ≥ √2·η̄(8192) = 3.157963; σ′_p′ ≥ 3.1468 | holds | holds |
| (C2) need γ_T·√q·η̄(8192) | 2^31.9693 ≤ 2^32; max γ_T 1.26664 | 2^32.4693 ≤ 2^32.5; 1.26664 |
| (C3) σ̃_p·σ′_p′/σ′_p | 2^31.998 | 2^32.310 |
| (C4) σ₀ against 3.146824 | 3.146834 | 3.146830 |
| least σ_p,deal for (C4) | 142,400,532,406 (code: 142,401,000,000) | 19,938,068,984 (code: 19,938,100,000) |
| Hyb1 (e): σ′_s/√2 ≥ η̄(d) | 2.828 ≥ 2.225 | same |

Counts. N_h ≤ n + 2P(2f+1) and N_e ≤ (n + P(2f+1))·n are right for the code (one block per DKG dealing, two per Prep dealing; one envelope per pair). Lemma L is needed only for the m_h DKG dealers and one honest dealer per released pool, so N_h could be m_h + 2Q; the looser count is still a bound. At the full budget the statistical part is about 2^-83.8 (N_h·ε_L) + 2^-89.4 (releases) for P-R4096 and 2^-85.4 + 2^-95.4 for N2000. The paper should print these, not "ε = 2^-128".

NTRU as used: Falcon-regime (f, g) of norm about 1.17√q (not overstretched), conditioned on three acceptance tests. The estimator row is for unconditioned Gaussians; params.md §7.5 says so. RLWE at σ₀ with one sample and at σ_r = 1 with four: matches `ibe::kem_encrypt` (u₀, u₁, u₂, v; rounding and truncation are post-processing) and `mlwe` at rank 1 with `quad`.

## 3. Lemma D at 384 rows, re-derived

For one row, E e^{iθZ} = Π cos²(θx_j/2) ≥ 0. Gaussian linearisation gives E e^{-s(Z+c)²} ≤ E e^{-sZ²}. With w_j = x_j²/‖x‖², u = s‖x‖², Hölder with exponents 1/w_j (entries with w_j ≥ 0.1) and 1/w′ (the rest as one factor): the large entries give Λ(w_j, u)^{w_j}; on |G| ≤ π/√(0.2u) every small argument is ≤ π/2 where cos²t ≤ e^{-t²}, so the small block gives ((1+u)^{-1/2} + Pr[|G| > π/√(0.2u)])^{w′}. A weighted geometric mean is at most its largest term. Scaling x down to norm b only increases E e^{-sZ²}, so u = sb². Rows are independent: e^{uρ}·Φ(u)^k. Modulo q: e^{-s·v̄²} ≤ P(Z + y) with P the periodised Gaussian, positive Fourier coefficients, so the shift and all but a subset J of entries can be dropped; one entry ≥ b gives (1 + e^{-u})/2 + (d₀ + d₁)/2; otherwise b² ≤ ‖x_J‖² < 2b², Hoeffding gives 2e^{-q²/(64b²)} ≤ 2.78·10⁻¹¹ at q ≥ 40b. All steps hold. Nothing depends on k or N.

Constants *(independent quadrature on a grid of 451 values of w, and exact row laws of 14 sparse shapes with shifts)*: sup_{[0.1,1]} Λ = 0.560118 at u = 2.15 (attained at w = 0.1) and 0.550129 at u = 2.3 (at w = 1); the small-block terms 0.563438 and 0.550486 dominate both, as `detection.out` prints. Tail: 2^-128.03 at (ρ, u) = (61.19, 2.15), 2^-192.01 at (41.80, 2.3). No exact row value exceeds 0.9994·Φ. B′ = 6464.0σ and 5154.5σ; proved norms 999.8σ and 797.3σ. Modulus: q/b = 2^48.37, 2^13.98, 2^18.70 (P-R4096) and 2^49.37, 2^17.82, 2^19.20 (N2000); all ≥ 2^5.32.

`detection.py` still carries the earlier mask widths (142396757250, 19934814683) in its profile table; the printed ratios do not move at two decimals. The remark in `papers/tske/main.tex` that the supremum is attained at w = 1 "for the values of u we use" is false at u = 2.15 (it is at w = 0.1); harmless, the small block is larger.

## 4. Paper-only parts that carry weight

- **Setup hybrid.** The gap of §0, the decoder term, the sampler term, and m_h. Otherwise sound: the dealer's retry is handled correctly (TV ≤ Pr[first attempt rejected]); V_dkg and the pool's qualified set are functions of a view that Lemma L makes independent of the fresh parts.
- **Programmed H_id and Q_id.** Sound. Hyb3 needs no trapdoor; Hyb4–5 use the trapdoors of released identities only; Hyb7's reduction aborts to the coin if the guessed identity is decided.
- **Composition with the Shamir simulation.** Sound given one c₀ per pool. Corrupt validators' f shares of the honest dealer are uniform and can be given at Prep before the masks are resampled in Hyb4.
- **G_fo and AEAD.** Sound.

## 5. The Isabelle statements

- `scheme_to_hyb6`: in `c1_core` (assumptions `conv`, `G6_sample_pre` only), for every `A1, absorb, ask, upd, fin, n`: |Pr[`wide_game rel_ro` U … `chal_real`] − Pr[`g5 False` U … `chal_unif`]| ≤ (n + 2) `trapdoor_ntru_adv` of explicit reductions + n·(2ε_conv + ε_smp) + `hint_rlwe.adv … (B5 …)` + `mlwe.adv chi (B6 …)`. This is what §9 attributes to it. No premise is vacuous; the advantage terms are of named reductions that run the rest of the game.
- `g5_is_hint_game`, `g5_chal_real`, `g5_chal_unif`: equalities of games, as claimed.
- `hint_rlwe_hard`: "∀𝒜. adv_Hint(𝒜) ≤ adv_RLWE(K 𝒜) + 4ε_hint + 2δ_hint" for a fixed transformer K. Faithful in shape. The parameter regime (σ₀ ≥ √2·η, the formula for σ₀, what δ_hint is) is in a comment, not in the locale: `chi0`, `ε_hint`, `δ_hint` are free. So the formal result is "if Lemma H holds for these laws, then …"; Lemma H at (C4) is the paper's. The instance `uniform_hard` shows only that the locale is not contradictory.
- `mlwe`, `hint_rlwe`, `ntru_adv`, `trapdoor_ntru_adv`, `preimage_sampler`, `eta_Z`, `G1`, `G4`: each is the statement its comment names (021 Def. 11 at Q₂ = 0 and Def. 1; GPV08 PSF property; MR07 bound in σ-units; 021 Lemma 5 with its extra hypothesis and 8ε).
- What the formal game is not, beyond §9's list: the adversary names a release's known part before the identity block is drawn (in the protocol it may know h_id when it deals; harmless, `masks_close` is pointwise in h and kn); the challenge is formed before the first release from a fixed law M; extraction and one c₀ per pool are built in (§0).

## 6. params.md §7, recomputed

All of 7.1 (table above), 7.2 (B_R, B′, proved norms, slacks, q/b, retry and tail exponents) and B_z = 2^54.397, 2^55.530 with 2B_z/q = 0.0206, 0.0226; B₃ = 2^47.391, 2^52.202. Decryption failure (A), P-R4096: Λ = 2^55 + 3.603·10¹⁶ + 1.577·10¹⁷ = 2^57.673; √W = 2^54.409; (τ − Λ)/√W = 14.49; 512·e^{-105.0} = 2^-142.5. The proof in `decfail.py` is sound: given r the variables e₁ + d₁ − ½ are independent functions of e₁_j; Hölder with p = 1 + R/√v and Hoeffding give (√v + R)²; the means go into the shift. I did not rerun the exact moment comparison (v = 1.0000248) or the N2000 arithmetic. §7.4 not rerun.

## 7. Theorem K1 and liveness

K1. Both keys valid; `MalformedCiphertext` is key-independent (`unpack_kem`); equal decoded seeds give equal outputs (Lemma K0), so s ≠ s′ and both pass re-encryption: two seeds with one encapsulation. A fresh G query has coins independent of the past and must hit an earlier u₀ (sent at full precision): ≤ μ per pair, C(Q_G + 2, 2) pairs. Correct, for adversarial keys and a trapdoor holder. μ = 2^-512 needs the coin expansion modelled as a random oracle (Lemma Kμ (3), arithmetic checked: 0.39894^4096 = 2^-5430).

Liveness. Lemma U and Theorem R0 follow from the code as cited. A7, A8, LV are real in the code as built. Under A7 the adversary alone obtains the key of a decided identity; that is outside Theorem 1's promise but should be in the paper. Theorem R is a proof about rules that do not exist in the crate.

## 8. What may be stated as proved

1. **Secrecy, P-R4096 (n = 100, f = 33), every schedule, static corruption, ROM, `slot_bound = false`:** the bound of `theorem.md` §3 with ε_setup increased by Q_R²·2^-255 + Q_R·2^-294.8 + Q_H·q^-3 + ε_gauss, (C4) and Hyb1 (e) stated with m_h, and the sentence about soundness replaced by: "secrecy uses consistency of accepted dealings on the set of honest holders; it does not use the norm bound".
2. **Secrecy, P-R4096-N2000:** the same only for executions in which every honest validator holds every qualified dealing of the DKG and of each released pool (term (n − 2f − 1)·Q_R·2^-384). For other schedules: not proved, no attack known.
3. **Lemma D and the slack 11.05 / 12.46**, with q ≥ 40b for every dealing of both profiles; Lemma R with B_R = 9602 / 6245.
4. **Decryption failure ≤ 2^-142.5 / 2^-177.0** for keys the protocol combines under Theorem 3's hypothesis, coins independent of the dealings.
5. **Robustness (Theorem 3)** under its hypotheses, with the two repaired terms.
6. **Theorem K1.** No two outcomes past the check, bound C(Q_G + 2, 2)·2^-512 with the coin expansion as a random oracle.
7. **Machine-checked:** the aggregate-level chain (`scheme_to_hyb6`, `scheme_to_hyb6_rlwe` given Lemma H as an assumption), the pool machine, the quorum facts, the Shamir simulation, the guess lemma. Not composed with each other or with H_id.

## 9. What `papers/lattice-tibe/main.tex` must change

1. **Theorem 2 (secrecy), the bound** (l.449–466): Q_id multiplies only [NTRU + RLWE_{σ_r,4} + Q_G·2^-256 + AEAD]; the NTRU term is Q_id + Q_id·1, not Q_id(Q_id − 1); RLWE at σ₀ is one sample, not two; 4ε + 2δ_hint; AEAD and Q_G terms inside the bracket.
2. **ε_setup:** keep a soundness term, for consistency only: Q_R²·2^-255 + Q_R·C(n−1, f+2)·2^-384 (drop p₂; secrecy does not use the norm). Add Q_H·q^-3 for the certificate decoder and the sampler term. Do not adopt `theorem.md`'s removal of soundness. N_d: n + P(2f+1) dealings, two proofs per Prep dealing; SKE term per envelope with Q_H·2^-256.
3. **Scope of Theorem 2 at n = 2000:** state the restriction of §8 item 2, or adopt a change that removes it.
4. **Hyb₁ text** (l.472–479): "since there are 2f+1 ≥ f+1 honest share-holders the simulator interpolates every corrupt dealer's secret" holds only when the holders are fixed in advance. Say what holds for every schedule and at which n.
5. **(C1):** η(Z^{2d}) for the pairs; B_R is Lemma R's (9602, 6245). **(C2):** γ_T = 1.24 and the NTRU assumption for the generator's accepted keys, not "Gram–Schmidt norm 1.17√q as in [021]". **(C4):** B_hint with its tail, m_h honest dealers. **(C5):** a proved bound (2^-142.5, 2^-177.0) for combined keys with independent coins; KeyValid does not check ‖c₀‖∞ or ‖z₃‖.
6. **Slack paragraph and Table** (l.315–332): replace 2026/1920 Lemma 4.1 (15.6 / 20.4, γ = 20.6) by Lemma D (9.13 / 10.30 at 2^-128; 11.05 / 12.46 at 2^-192; γ = 12.6). "Margins are an extrapolation" becomes the Chernoff bound.
7. **"The norm bound" in §gaps** (l.648–654) and the limitation item "used outside the modulus range … χ² model": obsolete. Replace by: proved for q ≥ 40b, for an accepting set fixed in advance.
8. **"Seed selection"** (l.656–660): obsolete; seeds are H(chain, epoch, roster). Replace by the order requirement (vk after the close) and that the close is the chain's statement.
9. **Release budget "enforced by a counter":** it is the pool index (Lemma Q); a per-validator counter does not bound hints.
10. **Liveness item:** name A7, A8 and LV, that under A7 the adversary alone gets the key of a decided identity, and that the rules are a design.
11. **Game section:** slot-bound mode excluded; trusted pairwise keys; statistical total at the full budget (about 2^-84).
12. **Table 4 and n = 2000 timings:** re-measure (params.md §7.5).

## 10. Not checked

GPV08 by statement only. 2026/1920 not reread (no statement uses it any more; the paper still does). `sim.rs`, `consensus.rs`, `C1_Algebra`, `C1_Instances`, `Lattice_Hints`, `Lattice_Rank1` not read; the Isabelle session was not rebuilt. Estimator runs not repeated. Theorem 2′ and Proposition K3 not refereed. The ε_gauss figure is my estimate, not a computation from the sampler tables.
