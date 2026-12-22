# C1 v2 — security game, theorems, proofs

Companion to `spec.md` (Profile R: t = f+1, rank 1 over d = 4096, Pre and Rel after decision), for the code in `crates/pqtr-c1`.
Tags: [READ] source and location, read for this file; [RAN] command; [PROVED] proved in this file; [ISA] machine-checked, theory named.
The paper (`papers/lattice-tibe/main.tex`) numbers the secrecy theorem 2 and the robustness theorem 8; here they are Theorem 1 and Theorem 3.

Primary sources, all in the local ePrint mirror (`IACR-eprint-mirror/YEAR/NUMBER.pdf`):
- 021 = Boudgoust–del Pino–Lapiha–Prest, 2026/021;
- ENP24 = Espitau–Niot–Prest, 2024/959;
- KLSS23 = Kim–Lee–Seo–Song, 2023/623;
- GPV08 = Gentry–Peikert–Vaikuntanathan, 2007/432.

## 0. Conventions and constants

- R = Z[X]/(X^d + 1), d = 4096, q prime, q ≡ 1 (mod 2d). κ = 128, ε = 2^-128.
- Widths are standard deviations: ρ_σ(x) = exp(−‖x‖²/(2σ²)), D_{Λ,σ,c} ∝ ρ_σ(x − c) on Λ. For a positive definite Σ, D_{Λ,√Σ,c} ∝ exp(−(x−c)ᵀΣ⁻¹(x−c)/2).
- η_ε(Λ) is the smoothing parameter in the same units: the least σ with Σ_{w ∈ Λ*∖0} exp(−2π²σ²‖w‖²) ≤ ε. KLSS23 and GPV08 use s = σ·√(2π); every condition below is homogeneous in the widths, so it reads the same in either unit once η is converted. 021 §2 prints the definition in one unit and the bound in the other; the bound is the one in σ-units and is what its parameters use.
- **(η)** η_ε(Z^n) ≤ η̄(n) := √(ln(2n(1 + 1/ε))/π)/√(2π) [READ GPV08 Lemma 3.1 with the basis I_n; KLSS23 Lemma 4; 021 §2]. η̄(4096) = 2.22514, η̄(8192) = 2.23302, η̄(n) ≥ the same bound for η_{ε/n}(Z) since 2n(1 + 1/ε) ≥ 2(1 + n/ε). Every condition is imposed with η̄ in place of η.
- **(coset)** For σ ≥ η_ε(Λ) and any c: ρ_σ(Λ + c) ∈ [(1−ε)/(1+ε), 1]·ρ_σ(Λ) [READ GPV08 Lemma 2.7 = MR07 Lemma 4.4]. The same holds for a positive definite Σ with √Σ ≥ η_ε(Λ), meaning η_ε(√Σ⁻¹·Λ) ≤ 1 [READ KLSS23 Def. 6].
- M(c) is the negacyclic matrix of c ∈ R; s₁ is the largest singular value. For c ∈ R the eigenvalues of M(c)ᵀM(c) are |c(ζ)|² over the d roots ζ of X^d + 1.
- A random variable X is *v-subgaussian* if E exp(θX) ≤ exp(θ²v/2) for all real θ. Sums of independent ones add their v.
- Parameters and the functions that compute them: `crates/pqtr-c1/src/params.rs` (`C1Params`, `eta_zn`, `b_hint`, `hint_rlwe_sigma0`, `NTRU_GS_BOUND`), `src/v3s.rs` (`b_r`, `sigma_y`, `norm_bound`, `proven_norm`, `modulus_covers`). Constants of Lemmas D and R: `docs/c1/v2/scripts/detection.py`, output `detection.out`.

## 1. Game G-ID-CPA-R

Parameters: n ≥ 3f+1, t = f+1, a release budget Q (Lemma Q), and random-oracle query budgets Q_id (H_id), Q_G (G_fo), Q_R (H_R), Q_H (the hash that derives envelope keys).

1. **Corruption (static).** A names C ⊂ [n] with |C| ≤ f. A controls C completely, and the network.
2. **Public seeds.** ρ = H(chain, epoch, roster), a = H_a(ρ), t = H_t(ρ). They are fixed when the game starts (`validator::public_seeds`).
3. **DKG.** Spec §4 with A playing C. A sees every broadcast, its own channels and the state of C. A schedules the session: which headers, complaints and answers make the transcript. When the session closes, the qualified set V_dkg is a function of the transcript (`dealing::judge_dealer`); if |V_dkg| < n − f the game ends with no key. Only then does each honest validator that holds a share of every qualified dealer broadcast vk_i (`Validator::dkg_round4`).
4. **Prep.** For each pool index, the session of spec §5 with A playing C ∩ V_π and scheduling it. The pool exists iff the transcript qualifies ≥ f+1 dealers.
5. **Consensus abstraction.** Oracle Decide(h, X): at most once per h, for any X of A's choice. It records the decision and gives A a decision certificate DC_h with the honest signatures made by the challenger. No other DC_h exists; consensus signatures bind (chain, epoch, roster). Within one epoch this is the safety of Tendermint for |C| ≤ f, which rests on the unforgeability of the consensus signatures. [ISA `C1_Pool` over locale `bft`; `C1_Instances.c1_pool_tendermint`]
6. **Honest post-decision behaviour.** After Decide(h, X), with id_h = (chain, epoch, h, X): every honest validator that holds the pool π(h) sends PreMsg(h) (spec §7) and, once a WC_h exists, RelMsg(h) (spec §8). Honest validators never send ω or ζ for an identity that was not decided.
7. **Challenge.** A outputs id* = (chain, epoch, h*, X*) and equal-length M_0, M_1, and receives Enc(mpk, id*, M_b). It may keep querying.
8. **Restriction.** Decide(h*, X*) is never called. Decide(h*, X) for X ≠ X* is allowed.
9. A outputs b′. Adv := |Pr[b′ = b] − ½|.

Certificates are modelled, so at most one identity per pool is released; no honest party emits anything for id*; w is the honest W-certificate value.

## 2. Lemmas

### Lemma C (convolution) [PROVED]

Let Σ₁, Σ₂ be positive definite, Σ₃⁻¹ := Σ₁⁻¹ + Σ₂⁻¹ with √Σ₃ ≥ η_ε(Z^n), ε ≤ ½, and c ∈ Z^n. For independent x₁ ← D_{Z^n,√Σ₁}, x₂ ← D_{Z^n,√Σ₂,c}, the law of x₁ + x₂ is within statistical distance ε/(1−ε) ≤ 2ε of D_{Z^n,√(Σ₁+Σ₂),c}.

*Proof.* Pr[x₁ + x₂ = v] ∝ Σ_{x ∈ Z^n} exp(−½[xᵀΣ₁⁻¹x + (v−c−x)ᵀΣ₂⁻¹(v−c−x)]). Completing the square, with m := Σ₃Σ₂⁻¹(v − c), the bracket equals (v−c)ᵀ(Σ₁+Σ₂)⁻¹(v−c) + (x−m)ᵀΣ₃⁻¹(x−m). So Pr[x₁ + x₂ = v] = K·ρ_{√(Σ₁+Σ₂)}(v − c)·θ(v) with θ(v) := ρ_{√Σ₃}(Z^n − m)/ρ_{√Σ₃}(Z^n) ∈ [(1−ε)/(1+ε), 1] by (coset), and K a constant. Summing over v, K·E_{v ← D}[θ(v)]·ρ(Z^n − c) = 1, so the ratio of the two probability functions at every v lies in [(1−ε)/(1+ε), (1+ε)/(1−ε)], and the statistical distance is at most ½·((1+ε)/(1−ε) − 1) = ε/(1−ε). ∎

This is KLSS23 Lemma 3 (stated there with 2ε) [READ 2023/623 l.503-510] and the case Λ₁ = Λ₂ = Z^n of Peikert's convolution theorem, which 021 Lemma 5 quotes with 8ε and one more hypothesis [READ 021 l.346-350]. We write ε_conv := ε/(1−ε).

### Lemma G (the identity block: regularity and preimages) [PROVED from GPV08]

Let h ∈ R_q and T a basis of Λ⊥ := {(x, p) ∈ R² : x + h·p ≡ 0 (mod q)} with ‖T‖_GS ≤ γ_T·√q, and σ ≥ γ_T·√q·η̄(2d). Let SamplePre(h, T, y) be the sampler of GPV08 §4.2 run on T for the coset Λ^y := {(x, p) : x + h·p ≡ y}. Then the two distributions
- (x + h·p, x, p) for (x, p) ← D_{Z^{2d},σ},
- (y, x, p) for y ← U(R_q), (x, p) ← SamplePre(h, T, y)

are within ε_smp := 4ε + 4ε² of each other.

*Proof.* (x, p) ↦ x + h·p maps Z^{2d} onto R_q with kernel Λ⊥. By GPV08 Lemma 3.1, η_ε(Λ⊥) ≤ ‖T‖_GS·η̄(2d) ≤ σ [READ 2007/432 l.565; 021 Lemma 1]. By GPV08 Corollary 2.8, the law of x + h·p is within 2ε of uniform [READ 2007/432 l.478; 021 Lemma 3]. Given x + h·p = y, (x, p) has law exactly D_{Λ^y,σ}: a spherical Gaussian restricted to a coset. The sampler outputs v ∈ Λ^y with probability ρ_σ(v)/Π_{i ≤ 2d} ρ_{σ_i,c_i}(Z), σ_i = σ/‖t̃_i‖ ≥ η̄(2d) ≥ η_{ε/2d}(Z), where the centres c_i depend on v [READ GPV08 §4.2: algorithm SampleD, Lemma 4.4 and the displayed product in the proof of Lemma 4.5, 2007/432 l.714-798]. By (coset) each denominator is within a factor [(1−ε/2d)/(1+ε/2d), 1] of ρ_{σ_i}(Z), so the output probability is within a factor [1, ((1+ε/2d)/(1−ε/2d))^{2d}] of a fixed multiple of ρ_σ(v), and after normalisation the two probability functions have a ratio in [L, 1/L] with L = ((1−ε/2d)/(1+ε/2d))^{2d}, so the sampler is within ½·(1/L − 1) ≤ 2ε + 4ε² of D_{Λ^y,σ}, for every y (the value is ε·(1 + o(1)); the bound is loose). The triangle inequality gives the claim. ∎

021 Lemma 4 is this statement for a block-diagonal Σ [READ 021 l.331-345]; with a spherical σ the conditional law is exact and only regularity and the sampler cost anything. An exact sampler (rejection on top of GPV's) would give ε_smp = 2ε; we do not rely on it.

### Lemma B (the hint bound) [PROVED]

Let c₁, …, c_Q be the high parts Decomp₀(u_i) of independent uniform u_i ∈ R_q, M := ⌈(q−1)/(2β)⌉, V := (2M+1)²/12, and suppose (2M+1)² ≤ q. Then for every δ > 0

  Pr[ s₁(Σ_i M(c_i)ᵀM(c_i)) ≥ Q·d·V·(1+δ) ] ≤ d·exp(−Q·(δ − ln(1+δ))).

*Proof.*
1. *A coefficient of c_i is V-subgaussian.* Decomp₀ acts on coefficients, and a coefficient is c₀ = sgn(u)·⌊|u|/β⌉ (ties away from zero) for u uniform on {−(q−1)/2, …, (q−1)/2}. Its law gives weight β/q to each k with 0 < |k| < M, weight (β−1)/q to 0 and a smaller weight to ±M. Let P₊ be the law proportional to the same weights with β at 0: it is a mixture of the uniform laws on {−(M−1), …, M−1} and on {−M, …, M}. The uniform law on {−N, …, N} has moment generating function sinh((2N+1)x)/((2N+1)·sinh x) at θ = 2x; with g(x) := ln(sinh(x)/x), its logarithm is g((2N+1)x) − g(x). The function x²/6 − g(x) is nondecreasing on x ≥ 0, because its derivative is x/3 − (coth x − 1/x) ≥ 0. Hence g((2N+1)x) − g(x) ≤ ((2N+1)² − 1)·x²/6 = θ²·N(N+1)/6: the uniform law on {−N, …, N} is subgaussian with its own variance N(N+1)/3. So P₊ is M(M+1)/3-subgaussian. The law of c₀ is ((q+1)·P₊ − δ₀)/q, so its moment generating function m satisfies m = (1 + 1/q)·m₊ − 1/q ≤ m₊^{1+1/q} (Bernoulli's inequality, m₊ ≥ 1), and c₀ is subgaussian with M(M+1)/3·(1+1/q) = ((2M+1)² − 1)(1 + 1/q)/12 ≤ V.
2. *One embedding.* Fix a root ζ = e^{iφ} of X^d + 1 and c = Σ_j c_j X^j with independent V-subgaussian coefficients. c(ζ) = Σ_j c_j·v_j with unit vectors v_j = (cos jφ, sin jφ) ∈ R², and Σ_j v_j v_jᵀ = (d/2)·I because Σ_j ζ^{2j} = 0. For a standard Gaussian G ∈ R² and λ < 1/(dV): E exp(λ|c(ζ)|²) = E_G E_c exp(√(2λ)·⟨G, c(ζ)⟩) ≤ E_G exp(λV·Σ_j⟨G, v_j⟩²) = E_G exp(λVd‖G‖²/2) = (1 − λdV)⁻¹.
3. *The sum.* The c_i are independent, so E exp(λ·Σ_i |c_i(ζ)|²) ≤ (1 − λdV)^{−Q}, and Markov's inequality at the optimal λ gives Pr[Σ_i |c_i(ζ)|² ≥ QdV(1+δ)] ≤ exp(−Q(δ − ln(1+δ))). The matrices M(c_i) are simultaneously diagonalised by the d embeddings, so s₁ of the sum is the largest of these d sums. ∎

`C1Params::b_hint` computes B_hint := Q·d·V·(1+δ) with the δ that makes the right side 2^-128: δ = 5.31·10⁻⁵ at Q = 2^36 and 4.25·10⁻⁴ at Q = 2^30 [RAN `c1v2_theorem_conditions_hold_at_the_profiles`]. We write δ_hint := 2^-128. The measured ratio at 2^16 and 2^20 samples is inside the allowance [RAN `c1v2_hint_bound_tail`].

### Lemma H (Hint-RLWE from RLWE) [READ, proof checked]

*Game* (021 Def. 11 with Q₂ = 0, Fig. 3 [READ 021 l.640-690]): a ← U(R_q); (s, s′) ← D_{σ_s}²; hints (u_i, s·c_i + y_i, s′·c_i + y′_i) for i ≤ Q with u_i ← U(R_q), c_i = Decomp₀(u_i), y_i, y′_i ← D_{σ₁}; distinguish b′ = a·s + s′ from uniform given a and the hints.

*Statement.* Let B_hint be such that s₁(Σ_i M(c_i)ᵀM(c_i)) ≤ B_hint except with probability δ_hint, and 1/σ₀² := 2(1/σ_s² + B_hint/σ₁²). If σ₀ ≥ √2·η̄(d), then for every A there is B of about the same running time with

  Adv^{Hint-RLWE}(A) ≤ Adv^{RLWE}_{q,σ₀}(B) + 4ε + 2δ_hint,

where RLWE_{q,σ₀} is: distinguish (a, a·r₀ + r₁), r₀, r₁ ← D_{σ₀}, from uniform (one sample).

*Check.* This is KLSS23 Theorem 1 with d = m = 1 [READ 2023/623 l.668-740, the whole proof]. That proof uses its hypothesis Σ‖γ_j‖₁² ≤ B only through ‖Σ_j Γ_jᵀΓ_j‖₂ ≤ B (l.700-702), so it holds verbatim with the spectral bound; ENP24 Theorem 1 states that form [READ 2024/959 l.712-731]. The reduction samples the secret, the masks and a compensating t ← D_{c,√(Σ₀ − σ₀²I)} per coordinate and uses Lemma C once per coordinate of the secret (two coordinates, 2ε each); the hint coordinates all have the one mask width σ₁. KLSS23 requires B for every challenge tuple; conditioning the challenge law on the event of Lemma B changes each of the two games by at most δ_hint. 021 Lemma 10 prints B_hint = Q·M²/12 without the factor d [READ 021 l.699-710]; its §7 computes with the factor, and we use it.

### Lemma R (spectral norm of a challenge matrix) [PROVED]

Let R be a k × N matrix with independent entries, 0 with probability ½ and ±1 with probability ¼ each. For every δ ∈ (0, 1) and r > 1,

  Pr[ s₁(RᵀR) ≥ (N/2)·r/(1−δ)² ] ≤ (1 + 2/δ)^k·exp(−(N/2)(r − 1 − ln r)).

*Proof.* An entry has moment generating function cosh²(θ/2) ≤ exp(θ²/4): it is ½-subgaussian. For a unit u ∈ R^k the N coordinates of Rᵀu are independent and ½-subgaussian, so as in Lemma B step 2, E exp(λ‖Rᵀu‖²) ≤ (1−λ)^{−N/2} and Pr[‖Rᵀu‖² ≥ rN/2] ≤ exp(−(N/2)(r − 1 − ln r)). A δ-net of the unit sphere of R^k has at most (1 + 2/δ)^k points, and s₁(R) ≤ max over the net of ‖Rᵀu‖ divided by (1−δ). ∎

`v3s::b_r` minimises over δ at probability 2^-128: B_R = 9602 for 384 × 8192 and 6245 for 384 × 4096 [RAN `detection.py`; `c1v2_v3s_spectral_bound` measures 5964 and 3451]. Until this file was written the code used the Gaussian-matrix formula (7617, 4696), which is not a theorem for these entries.

### Lemma L (what an honest dealing leaks) [PROVED from ENP24]

An honest dealer shares x ← D_{Z^N,σ_deal} and y ← D_{Z^k,σ_y} with σ_y = 2·√B_R·σ_deal, and its header shows R = H_R(root) and v = R·x + y. Let σ′ := σ_deal/√2.5 and suppose σ′ ≥ √2·η̄(N). Then the view of A in the dealing session can be generated from the shares of C and (R, v) alone, in such a way that x = x_known + x_fresh with x_known a function of that view and x_fresh ← D_{Z^N,σ′} independent of it, up to a statistical distance

  ε_L := n·Q_R·2^{-2κ} + 2^{-128} + 2^{-130} + ε_conv.

*Proof.*
1. *The transcript shows only (R, v) and the shares of C.* ENP24 Theorem 3, fragmentary knowledge: advantage at most n·Q_R/2^{2κ} for a set of t − 1 = f parties [READ 2024/959 Thm 3 and Fig. 3, l.923-975]. The other public messages of the session are covered by Lemma S below.
2. *R is good.* s₁(RᵀR) ≤ B_R except with probability 2^-128 (Lemma R). R is a random-oracle output on a root that commits to salted leaves, so it is independent of (x, y).
3. *The dealer's retry.* The honest dealer keeps x and deals again with a fresh y (hence a fresh root and a fresh R) when its own v fails ‖v‖ ≤ B′ (`dealing::deal_inner`, the loop). So the published (R, y) has, given x, its law conditioned on acceptance. Given x, the k coordinates of R·x + y are independent and (‖x‖²/2 + σ_y²)-subgaussian (the discrete Gaussian of width σ_y ≥ η_ε(Z) is σ_y²-subgaussian up to a factor (1+ε)/(1−ε) [MP12 Lemma 2.8, not re-read]), so ‖R·x + y‖²/(‖x‖²/2 + σ_y²) has the upper tail of a chi-square variable with k degrees of freedom, and ‖x‖²/σ_deal² that of one with N degrees. For ‖x‖² ≤ 1.33·σ_deal²·N the retry has probability at most 2^-158, and ‖x‖² > 1.33·σ_deal²·N has probability at most 2^-132 for N = 4096 and 2^-264 for N = 8192 [RAN `detection.py`, last block]. So conditioning on acceptance moves the joint law of (x, R, v) by less than 2^-130.
4. *The conditional law.* Given (R, v), x has law D_{Z^N,√Σ₀,c} with Σ₀ = (σ_deal⁻²·I + σ_y⁻²·RᵀR)⁻¹ and c a function of (R, v) [READ ENP24 Lemma 1, l.733-745; it is KLSS23 Lemma 7 for a general matrix, whose proof is three lines and was read]. On the event of step 2, Σ₀ ⪰ (σ_deal⁻² + B_R·σ_y⁻²)⁻¹·I = (1.25/σ_deal²)⁻¹·I = 2σ′²·I.
5. *Splitting.* By Lemma C with Σ₁ = σ′²·I and Σ₂ = Σ₀ − σ′²·I ⪰ σ′²·I: Σ₃ ⪰ (σ′²/2)·I, so √Σ₃ ≥ σ′/√2 ≥ η̄(N), and D_{√Σ₀,c} is within ε_conv of x_fresh + x_known with x_fresh ← D_{σ′} and x_known ← D_{√Σ₂,c}, a function of (R, v) and fresh coins. ∎

### Lemma D (detection: what an accepted dealing proves) [PROVED]

Let R be as in Lemma R, x ∈ Z^N with entries in (−q/2, q/2], y ∈ Z^k, b > 0 with ‖x‖ ≥ b and q ≥ 40·b. Then for every u > 0

  Pr_R[ ‖R·x + y mod q‖² ≤ ρ·b² ] ≤ exp(u·ρ)·(Φ(u) + ε_q)^k,

where the norm of a vector mod q is that of its centred representative, ε_q ≤ 2.8·10⁻¹¹, and Φ(u) = max( sup_{w ∈ [0.1, 1]} Λ(w, u), (1+u)^{-1/2} + Pr[|G| > π/√(0.2u)] ), Λ(w, u) = E|cos(√(uw/2)·G)|^{2/w} for a standard normal G.

*Proof.* This is the lemma of `docs/reports/pqtr-tske.md` §3, proved there for 256 rows; the proof was re-derived line by line for this file and does not depend on k or N.
1. For one row r and Z := ⟨r, x⟩, E exp(iθZ) = Π_j cos²(θx_j/2) ≥ 0, because an entry has characteristic function (1 + cos θ)/2.
2. For s > 0 and real c: exp(−s(Z+c)²) = E_G exp(i√(2s)·G·(Z+c)), so E exp(−s(Z+c)²) = E_G[exp(i√(2s)Gc)·Π_j cos²(√(s/2)·G·x_j)] ≤ E exp(−sZ²): a shift does not help.
3. With w_j := x_j²/‖x‖² and u := s‖x‖², Hölder's inequality with exponents 1/w_j, the coordinates with w_j < 0.1 taken as one factor, gives E exp(−sZ²) ≤ Φ(u): a factor with weight w ≥ 0.1 contributes Λ(w, u)^w; the small coordinates contribute at most ((1+u)^{-1/2} + Pr[|G| > π/√(0.2u)])^{w′}, since on |G| ≤ π/√(0.2u) each of their arguments is at most π/2, where cos² t ≤ exp(−t²). A weighted geometric mean is at most its largest term. Nothing here needs x integral, and E exp(−sZ²) only decreases when x is scaled up.
4. Rows are independent: Pr[‖Rx + y‖² ≤ ρb²] ≤ exp(sρb²)·Π E exp(−s(Z_k + y_k)²) ≤ exp(uρ)·Φ(u)^k with u = sb². This is the statement over the integers.
5. Modulo q: the centred square satisfies exp(−s·v²) ≤ P(Z + y), P(t) := Σ_{j ∈ Z} exp(−s(t + jq)²), which is q-periodic with positive Fourier coefficients. By step 1, E P(Z + y) ≤ E P(Z) ≤ E P(Z_J) for any subset J of the coordinates. If some |x_j| ≥ b, take J = {j}: E P(x_j r_j) = ½P(0) + ½P(x_j) ≤ (1 + e^{-u})/2 + (d₀ + d₁)/2 with d₀ = 2Σ_{m≥1} e^{-sq²m²}, d₁ = 2Σ_{m≥1} e^{-sq²(m−½)²}, since b ≤ |x_j| ≤ q/2. Otherwise add coordinates until b² ≤ ‖x_J‖² < 2b²: the j = 0 term is at most Φ(u) by steps 3 and 4; the others are at most d₂ = 2Σ_{m≥1} e^{-sq²(m−¼)²} when |Z_J| ≤ q/4, and at most P(0) − 1 + 1 otherwise, an event of probability at most 2·exp(−q²/(64b²)) by Hoeffding's inequality. With q ≥ 40b all of these are below 2.8·10⁻¹¹. The condition on q does not involve the dimension. ∎

*Constants at k = 384* [RAN `detection.py`; Φ is evaluated by its cosine series and its supremum bounded by subdivision with an explicit Lipschitz constant, in double precision, by `crates/pqtr-tske/research/lemma.py`]: ρ = 61.19 gives 2^-128 (u = 2.15) and ρ = 41.80 gives 2^-192 (u = 2.3).

**Corollary D (the V3S norm bound).** A dealing whose published v(0) = R·x + y mod q passes ‖v(0)‖ ≤ B′ (`v3s::norm_bound`) has ‖x‖ < B′/√ρ (`v3s::proven_norm`), except with probability 2^-λ over the challenge, provided q ≥ 40·B′/√ρ (`v3s::modulus_covers`, enforced by `Setup::try_new`). In units of the honest norm σ_deal·√N this is a slack of 11.05 for the pairs (s′, s) and (p₀, p₁) and 12.46 for p₃ at λ = 192, and 9.13 and 10.30 at λ = 128. For the profiles, q/b is at least 2^13.98 (P-R4096, mask dealing).

What this replaces. Until this file, `proven_slack` used 2026/1920 Lemma 4.1 (slack 20.43 and 22.44), whose condition b ≤ q/(4√(αβN)) the mask dealing did not meet (IMPLEMENTATION_NOTES A1) and whose constants rest on a chi-square model of ‖R·x‖². Lemma D has no heuristic step, loses no factor 2 to the shift y, and its modulus condition holds for every dealing of both profiles. A1 is closed without a larger dealing modulus.

### Lemma P (an honest dealer in every pool) [ISA `C1_Pool.honest_dealer_in_every_pool`]

For every schedule of the Prep session, a pool that exists has a qualified dealer outside C: a pool exists only if the transcript qualifies ≥ f+1 dealers, and |C| ≤ f. No timing assumption enters. [RAN `c1v2_prep_pool_needs_an_honest_qualified_dealer`]

### Lemma S (a transcript opens no honest share) [PROVED]

For every schedule, the public messages of a dealing session other than the headers are: ciphertexts under session keys of pairs (dealer, recipient), in complaints and answers; and, in `Open` complaints, pairwise keys. An honest complainer opens an envelope only if it fails V3S.Verify, which for an honest dealer has probability 0; a corrupt complainer can open only its own envelopes. So every opened key K_{j→i} has j ∈ C or i ∈ C, and no ciphertext from an honest dealer to an honest validator is ever opened. [RAN `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`]

### Lemma Q (at most Q released pools) [PROVED]

For every schedule and any number of decided heights, the set of pools for which at least one honest validator sends a ζ has at most Q = 2^{log2_releases} elements: an honest validator sends ζ only for a pool index below Q (`Setup::pool_within_budget`, checked in `Validator::make_rel`), and a pool is bound to one identity.

This is the quantity the proof needs: one honest ζ_i together with the f shares of C determines the released (z₁, z₃), so every such pool costs one hint of Lemma H. Until this file the budget was a count of ζ kept by each validator. That does not bound the number of pools: the network can deliver the W-certificates of different heights to different validators first, each validator spends its count on its own heights, and A collects up to (n − f)·Q hints while (C4) is derived for Q. [RAN `c1v2_release_budget_is_enforced`; mutations `no-release-budget`, `release-budget-per-validator`]

### Shamir simulation [ISA `C1_Shamir_Sim.pool_view_from_aggregates`]

For independent degree-f sharings of s′, s, p₀, p₁, p₃ and any public a, h, c₀, the tuple (the f private shares of A; all vk_i; all ω_i; all ζ_i) is an explicit function of the f shares, of fresh sharings of the four aggregates s′ + a·s, p₀ + a·p₁ + h·p₃, p₁ + s·c₀, p₃, and of uniform values. Exact. (R_q is modelled as a product of fields; the NTT isomorphism is not formalised.)

## 3. Theorem 1 (secrecy, |C| ≤ f, static, ROM)

**Assumptions.** RLWE over R at width σ₀ (one sample) and at width σ_r (four samples); decisional NTRU for the trapdoor generator TrapGen described in Hyb3; random oracles H_a, H_t, H_id, H_R, G_fo and the hash that derives session keys; a one-time IND-CPA envelope cipher (SKE); an EUF-CMA signature; an IND-CPA one-time AEAD for the body.

**Conditions.** Write σ′_x := σ_{x,deal}/√2.5 for x ∈ {s, p, p′} (`C1Params::post_proof_width`).
- (C1) σ′_s, σ′_p ≥ √2·η̄(2d) and σ′_{p′} ≥ √2·η̄(d); blinding width σ_y = 2√B_R·σ_deal with B_R of Lemma R.
- (C2) σ′_{p′} ≥ γ_T·√q·η̄(2d), with γ_T = `NTRU_GS_BOUND` = 1.24 the largest Gram–Schmidt norm over √q that TrapGen accepts.
- (C3) σ̃_p := (σ′_p² − σ′_{p′}²)^{1/2} and σ̃_p·σ′_{p′}/σ′_p ≥ η̄(d).
- (C4) 1/σ₀² = 2(1/((f+1)·σ′_s²) + B_hint/σ̃_p²) with B_hint of Lemma B for the budget Q, and σ₀ ≥ √2·η̄(d).

At the profiles [RAN `c1v2_theorem_conditions_hold_at_the_profiles`; `docs/c1/v2/params.md` §3]: σ′_s = 4 against 3.158; σ′_{p′} = 2^32 (2^32.5 at n = 2000) against 2^31.97 (2^32.47), and (C2) would allow γ_T up to 1.2666; (C3) has σ₃ = 2^32.0 (2^32.3); (C4) gives σ₀ = 3.14683 (3.146834 and 3.146830) against 3.146824, by construction: σ_p,deal is the least width that meets it. The widths of the code before this file met (C4) only without the factor (1+δ) of Lemma B (σ₀ = 3.14674 at n = 100, 3.14616 at n = 2000); they were raised by 0.003 % and 0.016 %.

**Bound.** Let P be the number of Prep sessions, N_h ≤ n + 2P(2f+1) the number of V3S proofs made by honest dealers, and N_e ≤ (n + P(2f+1))·n the number of envelopes between honest validators. For every A making Q_id, Q_G, Q_R oracle queries, with Q = 2^{log2_releases} (by Lemma Q the number of released pools is at most Q however many heights A decides):

```
Adv ≤ ε_setup
      + Q_id · Adv^NTRU(B1)
      + Q · (2 ε_conv + ε_smp)
      + Adv^RLWE_{q,σ0}(B2) + 4ε + 2 δ_hint
      + Q_id · [ Adv^NTRU(B3) + Adv^RLWE_{q,σr, 4 samples}(B4) + Q_G · 2^-256 + Adv^AEAD(B5) ]

ε_setup = n · Adv^SIG + N_e · (Adv^SKE + Q_H · 2^-256) + N_h · ε_L + 2f · ε_conv
ε_L     = n · Q_R · 2^-2κ + 2^-128 + 2^-130 + ε_conv        (Lemma L)
ε_conv  = ε/(1−ε),  ε_smp = 4ε + 4ε²,  δ_hint = 2^-128
```

Per release the statistical loss is 2ε_conv + ε_smp < 6.1ε: two convolutions (both masks p₀ and p₁ are split) and one preimage sample. The guess of id* multiplies only the terms of the last line: the order change and the Hint-RLWE step are done while every identity block, the challenge one included, is still a trapdoored key.

Differences from the sketch this replaces. The sketch counted 12ε per release from three lemmas of 021; passed p₁ to Hint-RLWE at width σ′_p while the game has one mask width; multiplied every term by Q_id; wrote ε_setup with (n + Q) dealings and n² ciphertexts; and counted V3S soundness (p₁ + p₂) in ε_setup. Secrecy does not use V3S soundness: a corrupt dealer's shares are values A itself sent, and the simulation never needs them to lie on a polynomial or to be short (Hyb1 (d)). Soundness and Lemma D are used by Theorem 3 only.

## 4. Proof of Theorem 1

**Hyb0.** The real game.

**Hyb1 (setup).** Four changes.
- (a) *Signatures.* Abort if A produces a valid signature of an honest validator on a message that validator did not sign: n·Adv^SIG. From here the only decision certificates are those of Decide, a W-certificate for (h, id) contains f+1 honest ω for id, and by [ISA `C1_Pool.one_release_per_pool`, `honest_only_decided`, `undecided_sealed`] honest validators send ω and ζ for at most one identity per pool, a decided one, and nothing for id*.
- (b) *Envelopes.* Replace the plaintext of every envelope from an honest dealer to an honest validator by zeros. Each envelope has its own key `session_key(K_{j→i}, session, j, i)` (`dealing::session_key`), a random-oracle output on a pairwise key A does not hold; by Lemma S the key and the pairwise key are never published. An answer to a `Missing` complaint republishes the same ciphertext. Loss N_e·(Adv^SKE + Q_H·2^-256).
- (c) *Honest dealings.* For every V3S proof of an honest dealer apply Lemma L: its secret is x_known + x_fresh with x_fresh ← D_{σ′_x} independent of everything A sees in the session. Loss N_h·ε_L.
- (d) *Corrupt dealings need nothing.* For a corrupt dealer j and an honest validator i, the share [x_j]_i is a value A sent to i, so the simulator knows it. No property of these values is used below: honest validators' aggregate shares are (a degree-f sharing of the honest dealers' sum) + (known values).
- (e) *The honest part of the key.* Let H₁ be the first f+1 honest dealers of V_dkg in index order; they exist because |V_dkg| ≥ n − f and |C| ≤ f. Set (s′_hon, s_hon) := Σ_{j ∈ H₁} x_{j,fresh}. By Lemma C applied f times per ring element (adding D_{σ′_s} to D_{√k·σ′_s} has σ₃ ≥ σ′_s/√2 ≥ η̄(d)), each of s′_hon, s_hon is within f·ε_conv of D_{σ_s}, σ_s := √(f+1)·σ′_s. Loss 2f·ε_conv. Everything else of (s′, s) is known to the simulator: the x_known of H₁, the whole dealings of the other honest dealers (the simulator sampled them), and, per honest validator, the shares of corrupt dealers.
- For each pool that exists let h be the first honest qualified dealer (Lemma P). Its fresh part (p₀, p₁)_fresh ← D_{σ′_p}², p₃,fresh ← D_{σ′_{p′}} is the pool's mask; the rest of the pool is known to the simulator.

The qualified sets are chosen by A's schedule, but as functions of transcripts, and by (c) the fresh parts are independent of the transcripts; so the laws above hold given the sets. In the DKG this uses the order of game step 3; see §5.

**Hyb2 (Shamir simulation).** By `pool_view_from_aggregates`, everything A sees of the honest validators' vk_i, ω_i, ζ_i is a function of: the aggregates b′ := a·s_hon + s′_hon; per released pool, w_fresh = p₀ + a·p₁ + h_id·p₃ and (z̃₁, z₃) = (p₁ + s_hon·c₀, p₃) of the fresh parts; uniform values; and what the simulator knows. Exact. The game is now the aggregate game: A learns b = β − b_known − b′, and per release (the adversary's and simulator's known parts being added by a fixed public map) the tuple (h_id, w, z₀, z₁, z₃) of `C1_Hybrid.release`.

**Hyb3 (trapdoored identities).** TrapGen samples Falcon-type (f, g) with coefficients of width 1.17·√(q/2d), keeps the pair if f is a unit of R_q, the basis T of Λ⊥([1 | h]), h = g/f, has ‖T‖_GS ≤ γ_T·√q, and the NTRU equation f·G − g·F = q has a solution (it has none when the two resultants share a prime, about a quarter of the candidates), and outputs (h, T) (the generator of test R-12, `ntru_trapdoor`; at d = 4096 the first candidate measures 1.196·√q [RAN `c1v2_ntru_trapdoor_d4096_reduction_object`]; of 40,000 sampled candidates per modulus 88 % are within 1.24·√q, `params.md` §7). Answer every H_id query with the h of a fresh TrapGen output. T is not used yet, so a hybrid over the Q_id queries gives loss Q_id·Adv^NTRU(B1), where Adv^NTRU is the advantage in distinguishing TrapGen's h from uniform. (021 Def. 1 conditions only on invertibility; the quality check changes the law of (f, g), and this assumption is about the law TrapGen produces [`Lattice_Sampling.trapdoor_ntru_adv`].)

**Hyb4 (order change).** For every release, replace "masks p₀, p₁ ← D_{σ′_p}, p₃ ← D_{σ′_{p′}}; w derived" by: hint masks y₀, y₁ ← D_{σ̃_p} and x₁ ← D_{σ′_{p′}}; a uniform u and w := t − u; (x, p₃) ← SamplePre(h_id, T_id, w − known − (y₀ + a·(y₁ + x₁))); masks p₀ = y₀ + x, p₁ = y₁ + x₁. By Lemma C under (C3), D_{σ̃_p} + D_{σ′_{p′}} is ε_conv-close to D_{σ′_p} (twice), and by Lemma G under (C2) the pair (x + h·p₃, x, p₃) is ε_smp-close to (uniform, SamplePre). [ISA `C1_Hybrid.masks_close`: 2ε_conv + ε_smp for one release; `rounds_hyb4`, `core_hyb4`: Q·(2ε_conv + ε_smp) for Q adaptive releases, for every adversary.] The released key satisfies F_id·z̄ = t in both orders [ISA `C1_Algebra.key_relation`].

The precondition is one identity per pool, from Hyb1 (a): each release uses a fresh mask and a fresh identity block. Released identities are decided ones, hence different from id*, and all are trapdoored.

**Hyb5 (the key from Hint-RLWE).** By Lemma Q at most Q pools are released. After Hyb4 the pair (s′_hon, s_hon) enters only through b′ and, per release i, through z̃₀ = y₀ + s′_hon·c₀ and z̃₁ = y₁ + s_hon·c₀ with c₀ = Decomp₀(u_i), u_i the uniform value of Hyb4; the preimage target is computed from (z̃₀, z̃₁), b and public values [ISA `C1_Algebra.preimage_target_from_hints`]. This is exactly the Hint-RLWE game with secret width σ_s, mask width σ₁ = σ̃_p and Q hints: the reduction receives (a, b′, hints), uses the i-th hint for the i-th release (A chooses which height to decide and with which outcome after seeing earlier releases, but u_i is fresh and independent of that choice), and Hyb5 is Hyb4 with b′ uniform. By Lemma H under (C4), with Lemma B for B_hint: loss Adv^RLWE_{q,σ₀}(B2) + 4ε + 2δ_hint.

**Hyb6 (guess id*).** Draw j ← [Q_id] at the start; at the end output a fair coin unless id* is the j-th distinct H_id query (if A never queried id*, the challenger's own query at the challenge counts). The advantage is divided by exactly Q_id.

**Hyb7 (the challenge identity block is uniform).** Answer the j-th query with a uniform h and no trapdoor; if Decide is called on the j-th identity the guess is wrong and the game already ends in the coin. Loss Adv^NTRU(B3), one instance.

**Hyb8 (challenge).** Now (a, b, h_{id*}, t) are uniform and independent of everything else the simulator holds.
- Let seed* be the KEM seed of the challenge, (K*, coins*) = G_fo(H(mpk), id*, seed*), and Ask the event that A queries G_fo there. Replace (K*, coins*) by fresh values: the games are identical unless Ask, so Pr_{Hyb7}[b′ = b] ≤ Pr[E] for E := (b′ = b) ∨ Ask in the new game.
- With fresh coins the KEM part is (⌊b·r + e₁⌉, ⌊h_{id*}·r + e₂⌉, a·r + e₀, ⌊t·r + e′ + Encode(seed*)⌉ on 256 coefficients), a function of four RLWE samples with secret r ← D_{σ_r} and of seed*. Replace the four samples by uniform values: Pr[E] changes by at most Adv^RLWE_{q,σ_r,4}(B4), B4 simulating everything else: after Hyb5 the public key element b is uniform and independent of the secrets behind the hints, so B4 samples those secrets and the hints itself and takes b from its RLWE instance.
- Now the KEM part is independent of seed* (a uniform value plus Encode(seed*) is uniform), so Pr[Ask] ≤ Q_G·2^-256, and K* is independent of A's view up to the AEAD ciphertext: Pr[b′ = b] ≤ ½ + Adv^AEAD(B5).

So Adv_{Hyb7} ≤ Adv^RLWE_{q,σ_r,4} + Q_G·2^-256 + Adv^AEAD, and collecting the steps gives the bound. ∎

## 5. The order of the DKG, and a dealer that decides late

The proof needs two things of the DKG.

1. **a is fixed before any dealing.** Hyb5 embeds the challenge a of the Hint-RLWE game, and Hyb8 uses a as an RLWE sample. Until this file the seeds were ρ = H(the salts of the qualified dealers), each salt committed in the header and revealed in round 2, a qualified dealer that did not reveal counting as zero. Then:
   - a corrupt dealer chose, after every honest header was on the channel, whether its dealing counted and whether its salt did: up to 3^f candidates for (a, t) per run, and as many as A cared to hash;
   - a reduction has to place its challenge a at one of A's Q_a candidate seeds, a factor Q_a on the Hint-RLWE and RLWE terms that the game of §1 did not have;
   - secrecy of the long-term key depended on every honest validator seeing the same set of reveals. If one honest validator k saw one reveal fewer, it published vk_k = [s′]_k + a′·[s]_k under another a′, and with vk_k under a (which the certified polynomial gives) A solves for ([s′]_k, [s]_k): one honest share more than f.

   **Change.** ρ = H(chain, epoch, roster) (`validator::public_seeds`); the salt commitment left the dealing header and the reveal message is gone. In the random-oracle model a and t are uniform and independent of everything, no message of the DKG moves them, and every validator holds a before round 1. [RAN `c1v2_dkg_seeds_are_public_and_fixed_before_dealing`; mutation `seeds-unbound-roster`.] Cost: none in bytes or rounds (32 bytes less per header, one broadcast less per dealer). What is given up: with ENP24's salts no party knows a before the dealings are committed, which matters for nothing in this proof (the adversary of §1 sees a before it deals, as does the adversary of `C1_Hybrid.core_game`); and a is now a function of public labels, so the trust is in H_a being a random oracle on a fresh input, as it already was for t and for every H_id.

2. **The corrupt part of the key is fixed before anything that depends on the honest part is visible.** A corrupt dealer can still decide late whether its dealing counts: a corrupt validator files a `Missing` complaint and the dealer answers or not. That is a choice of the set C ∩ V_dkg among up to 2^f subsets, made with the transcript in view. It is harmless for the proof as long as the first message that depends on b′ = a·s_hon + s′_hon comes after the transcript closes:
   - before that point A's view of the honest dealers is, by Lemma L, independent of their fresh parts, so the known part b_known = Σ over C ∩ V_dkg and over the known honest parts is a function of a view independent of b′;
   - the code makes vk_i only in `dkg_round4`, which consumes the session state and refuses to run while a dealer whose shares the validator accepted has no verdict (`DkgError::SessionOpen`); vk_i is the first honest message that involves a·[s]_i. What the validator cannot see for itself is that the session has closed for dealers it never heard from: that is the chain's statement (spec §4, "the session closes at a fixed point of the chain"), and the game's step 3 assumes it. [RAN `c1v2_dkg_vk_only_from_a_closed_transcript`; mutation `vk-from-open-transcript`]

   This is the order of `C1_Hybrid.core_game`: the adversary receives (a, t, h*), names the known parts, then the honest parts are drawn and b is formed. If vk_i were sent while the transcript was open, A could choose the subset after seeing b′, that is choose b among 2^f values b′ + (subset sums) with knowledge of b′, which the Hint-RLWE game does not allow.

   The same holds for which honest dealers count: the schedule can leave an honest dealer out of V_dkg, but only as a function of the transcript, and at least n − 2f ≥ f+1 honest dealers remain (Hyb1 (e)); `Setup::try_new` refuses a profile whose (C4) needs more honest dealers than n − 2f.

For Prep nothing has to change: the pool's known part is named by A per release, adaptively and after b and the challenge, which is the `ask` of the round game; ω, the first message that depends on a pool's masks, is sent only under a pool record that is already fixed (spec §5, §7).

## 6. Passive coalitions

- Theorem 1 covers honest-but-curious and bribed coalitions of size ≤ t − 1 = f.
- **There is no statement above f, because none is true for Profile R.** Any f+1 holders of ([s′]_i, [s]_i) interpolate (s′, s) and sample identity keys for every identity.
- So the silent-collusion threshold is f+1. spec.md §1 and §11 discuss Profile Q.

## 7. Theorem 3 (robustness, guaranteed release, attribution)

Assume:
- |C| ≤ f and n ≥ 3f+1;
- the DKG runs under synchrony (ENP24's model); consensus and post-decision messages under partial synchrony;
- for each released h: the Prep session of π(h) closed with ≥ f+1 qualified dealers, and every honest validator holds a share of each of them. Both hold if the session's rounds were synchronous; `consistency-liveness.md` states what fails otherwise (A7, A8) and the rules that repair it;
- honest validators follow spec §4–§9.

Then, except with probability ε_sound + n·Adv^SIG + δ_dec, where ε_sound = Q_R²·2^{-2κ+1} + Q_R·(p₁ + p₂) with p₁ = 2^-384 (two different (x, y) have the same projection under 384 rows: a row hits a fixed nonzero target with probability at most ½) and p₂ = 2^-192 (Corollary D) [READ ENP24 Theorem 3, soundness, l.966-969; Lemma 3, l.1569]:

1. **(mpk)** Exactly one degree-≤ f polynomial agrees with ≥ 2f+1 broadcast vk_i, and its constant term is the honest P_B(0). [ISA `C1_Quorum.certified_is_honest`, `certificate_unique`]
2. **(w)** For every decided h, once all honest PreMsg(h) are delivered, a WC_h exists, and every WC_h defines the same w_h.
3. **(release)** Once all honest RelMsg(h) are delivered, every honest combiner's Comb outputs a z̄ with KeyValid(mpk, id_h, z̄) = 1, whatever the corrupt validators send. Dec(z̄, Enc(mpk, id_h, M)) = M for honestly generated ciphertexts, except with probability δ_dec.
4. **(attribution)** Every signed vk_j, ω_j(h) or ζ_j(h) that disagrees with the certified polynomial at α_j is evidence that j deviated; no honest validator's signed value disagrees with it. [ISA `C1_Quorum.off_polynomial_is_corrupt`]

Proof.
- *Lemma A.* Among m points of which at most f are corrupt and the honest ones lie on a degree-≤ f polynomial P_h: any degree-≤ f polynomial with ≥ 2f+1 agreements has ≥ f+1 honest agreements and equals P_h; with all 2f+1 honest present P_h has ≥ 2f+1 agreements; decoding over all received points succeeds whenever 2e + s ≤ 2f. [ISA `C1_Quorum`; the decoder itself is tested, not verified, and misses a bad column with probability at most m·q⁻³.]
- Honest shares lie on degree-f polynomials: this is the soundness of V3S for every accepted dealing (ENP24 Theorem 3 with the two probabilities above; the verified shares of honest validators satisfy R·[x]_i + [y]_i = v(α_i) for the published v of degree ≤ f, and a root fixes the shares before R is drawn). A validator whose share fails the check holds no state for the session (`without_share`). vk, ω and ζ are linear in the dealt shares.
- Item 3 needs the combined key to be short. By Corollary D every qualified dealing has norm at most `proven_norm` at λ = 192, a slack of at most 12.46 < γ_key = 12.6, and `Setup::b_z` is the resulting bound on ‖z̄‖ for f such dealers and f+1 honest ones (the honest sum within 1.5 times its root-mean-square norm), by the triangle inequality on (p₀, p₁) and c₁, with 2·B_z < q. So no dealing that passes V3S can make an honestly combined key fail KeyValid. (Until this file `b_z` used a typical cross term between the masks and c₁ and was 4.6 % below this bound at n = 100, 5.6 % at n = 2000.)
- δ_dec is the failure probability of a *combined* key (f dealings within Corollary D's norms, the rest honest, c₀ and c₁ from Decomp) on a ciphertext whose coins are independent of the dealings: at most 2^-142 per ciphertext, proved, `params.md` §7. It is not a statement about every vector that passes KeyValid, which bounds only the total norm: `consistency-liveness.md` Proposition K3 gives a vector that passes and fails to decrypt, built with the trapdoor.
- Item 4 follows from Lemma A.

The V3S norm bound was an assumption of this theorem (A1) until Lemma D; it is now proved for the modulus the code uses.

## 8. Theorem 2′ (black-box barrier for one-message C1′)

**Scheme C1′(v2-ring).**
- Prep(π) also publishes w^{01}_π = p0 + a·p1.
- After the decision, everyone derives x_id = Gauss(H3(π, id)) and w_id = w^{01}_π + h_id·x_id.
- Validators send one message ζ_i = ([p0]_i + [s′]_i·c0, [p1]_i + [s]_i·c0). There is no Pre.

**Algebra.**
- Every valid key satisfies (⋆): z0 + a·z1 + (b − β)·c0 ≡ w^{01}_π (mod q). [ISA `C1_Algebra.star_relation`]
- Two valid releases (c0⁽¹⁾ ≠ c0⁽²⁾) on the same π give a nonzero vector (Δz0, Δz1, Δc0) of norm ≤ 2B_z in the kernel of [1 | a | b − β], an MSIS solution. [ISA `C1_Algebra.two_openings_kernel`]

**Theorem 2′.** Let S be a black-box simulator. Given a uniform (a, b, t), it answers random-oracle queries (programmable), simulates Prep(π), and then answers one Release(π, id). Suppose that, for an identity drawn uniformly from any L identities whose H_id and H3 values were queried before Prep(π), it outputs a valid key with probability ε. Then a meta-reduction M running in time L·T(S) + poly solves MSIS_{R,q,1,3,2B_z} on [1 | a | b − β] with probability at least

```
(L·ε − 1)/(L − 1) − δ_RO − L²·((2β+1)/q)^d .
```

With L = ⌈2/ε⌉ this is ≥ ε/2 − δ_RO − negl, so no such S has non-negligible ε.

*Proof.*
1. M fixes L identities and queries the oracles for them before Prep, which fixes y_b = h_{id_b}·x_{id_b}.
2. Except with probability L²·((2β+1)/q)^d (plus δ_RO for an S whose programmed outputs are not jointly close to uniform), all pairs satisfy ‖y_a − y_b‖∞ > β, so all L values of c0 are pairwise distinct.
3. M runs Prep once, saves the state st, then runs Release(id_b) from st with fresh coins for every b ∈ [L].
4. Let N be the number of valid outputs and s_b(st) the success probability on id_b. Then E[N | st] = Σ_b s_b(st) = L·ε(st). Since E[N] ≤ Pr[N ≥ 1] + (L−1)·Pr[N ≥ 2], Pr[N ≥ 2 | st] ≥ (L·ε(st) − 1)/(L − 1).
5. Averaging over st (the bound is linear in ε(st)) gives the claim. Two valid outputs give MSIS by (⋆). ∎

A simulator that guesses b* ∈ [L] at Prep and pre-samples a key only for id_{b*} has ε = 1/L and two branches never both succeed; the bound gives exactly 0 there.

**Scope.** Theorem 2′ rules out simulators that keep (a, b) uniform. It does not rule out reductions that program a with a trapdoor, and it gives no attack on C1′. It explains why v2 keeps a Pre step: w_id is revealed only after id is fixed, and h_id·p3 does not cancel from (⋆).

## 9. What is machine-checked and what is a paper proof

Session `C1_Release` (Isabelle/CryptHOL; `dregg-winter-workshop/docs/papers/consensus-release/isabelle/c1/`, with `lattice/`). The report `lanes/L4-crypthol-games/report-isa-c1-2.md` there has the statements.

| Step | Status |
|---|---|
| Algebra of keys and releases; quorum facts; pool state machine and Lemma P; Shamir simulation (Hyb2) | checked: `C1_Algebra`, `C1_Quorum`, `C1_Pool`, `C1_Shamir_Sim` |
| Hyb4, for one release and for Q adaptive releases | checked given Lemma C and Lemma G as assumptions with explicit errors (`c1_core.conv`, `preimage_sampler.G6_sample_pre`) |
| Hyb4 for an arbitrary law of the challenge identity block (so also while it is a trapdoored key) | checked: `C1_Hint_Hop.wide_hyb4` |
| Hyb5: the game after the order change **equals** the Hint-RLWE game of `Lattice_Assumptions` run with an explicit reduction `B5` (one sample, Q hints, challenge law Decomp₀ of a uniform element; the reduction resamples u from the fibre of c₀ and consumes the hints in order) | checked: `C1_Hint_Hop.g5_is_hint_game`, `hyb5`, `hyb4_hyb5` |
| Hyb8, the RLWE step: with the challenge a function `post mu` of (a·r + e₀, b·r + e₁, h*·r + e₂, t·r + e₃ + enc mu), the game **equals** the rank-1, four-sample MLWE game run with an explicit reduction `B6`, and in the uniform world `enc mu` is gone (one-time pad) | checked: `C1_Challenge_Hop.g5_chal_real`, `g5_chal_unif`, `hyb6` |
| The NTRU hops in the aggregate game: Q release blocks from uniform to generated keys (a hybrid over the rounds), the challenge block to a generated key and back | checked: `C1_NTRU_Hop.rounds_ntru`, `wide_ntru`, `wide_hstar_ntru`, `g5_hstar_ntru` |
| The chain in the aggregate game: uniform identity blocks, real order, real challenge → releases from hints, uniform public key, challenge on four uniform elements, within (Q+2) NTRU advantages + Q·(2ε_conv + ε_smp) + one Hint-RLWE advantage + one four-sample RLWE advantage; and with Lemma H as the one named assumption (`c1_hint_hard.hint_rlwe_hard`), with a one-sample RLWE advantage + 4ε + 2δ_hint in place of the Hint-RLWE term | checked: `C1_Secrecy.scheme_to_hyb6`, `scheme_to_hyb6_rlwe`; the assumption has an instance (`uniform_hard`) |
| The guess of Hyb6 as a statement about any game that outputs (index, win bit) | checked: `C1_Guess.guess_advantage`; **not composed** with the chain: the checked games have one challenge identity block and no H_id oracle, so the factor Q_id and the terms it multiplies are the paper proof's |
| Lemma C, G, B, H, R, L, D | paper proofs in §2; Lemma H rests on KLSS23 Theorem 1, whose proof was read |
| Hyb1 (signatures, envelopes, Lemma L per dealing, the sum of f+1 honest parts) | paper proof |
| The identity blocks as a programmed random oracle H_id with Q_id queries (Hyb3, Hyb6, Hyb7 at the level of the real game); the composition of the aggregate game with the share-level game; the G_fo and AEAD steps of Hyb8 (that the final game is won with probability ½ + Adv^AEAD + Q_G·2^-256) | paper proof |
| Lemma S | paper proof; tested |
| Theorem 3 | paper proof on checked quorum facts; the decoder is tested |
| Ciphertext consistency; Prep liveness | `consistency-liveness.md` |

Not modelled anywhere: adaptive corruption; a quantum random oracle; the equivalence of the round-machine adversary of `C1_Hybrid` with a general oracle adversary; erasure.
