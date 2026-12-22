# Threshold-PRF perturbations for C1: the proposal fails at the first release; a synchronous variant without Prep works

Research lane, 21 December 2026. Nothing in `crates/` was changed. The prototype is Python under SageMath 10.9 (`sage -python`, for `fpylll`), at toy ring degree; no Rust was built.

**Tags.**
- [READ source, lines a–b of N]: read in this lane, from the extracted text.
- [RAN command]: run in this lane; output in `out/`.
- [INFERRED]: my own reasoning or arithmetic, not checked by anyone else.

**Notation.** As in `docs/c1/v2`. R_q = Z_q[X]/(X^d + 1), d = 4096, q ≈ 2^61. The trapdoor is S = (s′, s) with b = β − (a·s + s′). F_id = [1 | a | b | h_id]. A key is z̄ = (z0, z1, c0, z3) with F_id·z̄ = t, where (c0, c1) = Decomp_β(t − w) and w = A_id·p is the syndrome of the perturbation p. n validators, at most f of them corrupt, n = 3f + 1, Shamir degree f unless stated.

**The target** [READ Herold, ethresear.ch 26040, characters 1–16,000 of 52,263]: threshold IBE in which the identity is a block hash known at encryption time; post-quantum; each party computes its partial decryption alone from c, sk_i and public data, and anyone can combine them; silent setup preferred; bandwidth matters; t is a parameter.

---

## 0. Verdict

1. **The proposal as written fails at the first release.** The proposal is ζ_i = [p_id]_i + [S]_i·c0 with [p_id]_i = D·F([k]_i, id), short LWR outputs from a Shamir-shared key. Coefficient by coefficient, the honest ζ_i form a Shamir codeword whose value at 0 is s·c0, plus a residual F_i of the box width P. An adversary holding f shares of S sees one unknown per coefficient and n − f noisy observations of it. That is a bounded-distance decoding problem in dimension n − f + 1 with determinant q^(n−f−1), and it decodes whenever P ≪ q^((n−f−1)/(n−f)).
   - At n = 100, f = 33, q ≈ 2^61, LLL recovers s exactly from the 67 honest shares of **one** identity, for P = 2^40 and for P = 2^50 [RAN `proto/tprf_literal.py 100 33 16 {40,50}`, about 5 s].
   - The PRF never has to be broken. Rounding hides which codeword a share came from only when the residual is about as large as q. This is the effect the coordinator asked about in "rounding that becomes public", and it is stronger than a linear system across identities: a single release suffices.
2. **The proposal also cannot compute c0.** c0 = Decomp(t − w) needs w = A_id·p before anyone releases, and nobody knows p. There are two ways out, and both fail:
   - A public w forces p to be linear in pre-published columns. That is C1″ or the silent-tibe pooled columns, which cost about one column per release [READ silent-tibe REPORT §3].
   - A first round ω_i = A_id·[p]_i, with integer reconstruction coefficients for a release set fixed afterwards, multiplies the box by ‖Δ_T·λ^T‖. That is 2^94 for the best consecutive honest set at n = 100, and the key stops decrypting [RAN, Part 1 at n = 100: relation holds, decryption fails, perturbation 2^59.3 against q = 2^61].
3. **This is a dichotomy, not a parameter problem** (§3). Without per-share proofs, robust combination needs honest shares that are an exact codeword. Then:
   - exactness forces the shares to be affine in each validator's state (a two-line functional-equation argument, §3.2);
   - affine in bounded state means the coordinator's linear system, solvable after about dim(state)/dim(key) releases;
   - an inexact codeword means the residual is decodable (item 1) unless q exceeds the integer Lagrange coefficients. That is the BGG+18 regime: log₂ q ≈ 690 at n = 100 and ≈ 9,900 at n = 1000, which needs ring degree 2^15 and 2^19 [RAN estimator]. A ciphertext is then about 8.1 MiB at n = 100 and 1.8 GiB at n = 1000.
4. **The strongest variant that works is synchronous: C1-S** (§4.1). Each validator derives its own perturbation from its own PRF key and masks its partial with pairwise PRF zero-shares for a release set T fixed after a first round. This is the masking of Colin de Verdière–Passelègue–Stehlé 2026 and Threshold Raccoon, carried over to C1's key relation.
   - It needs **no Prep, no pools and no long-lived state**, works for any number of identities, and makes forks harmless (a fresh perturbation per identity).
   - Its modulus, ring and ciphertext are v2's. It sends v2's bytes after the decision (100,314 B in two messages) and replaces 19.36 MiB of dealing per validator per height with zero.
   - The sharing degree can be 2f, giving privacy against 2f colluders, because combination is a sum over T and not Reed–Solomon decoding.
   - Built and run at n = 7 and n = 100: keys valid, decryption correct, a churn event recovered in attempt 2, honest partials uniform. The combined perturbation matches a sum of |T| independent Gaussians (KS distance below the 1 % critical value in all three blocks) [RAN `proto/c1s.py`].
5. **What C1-S does not give.**
   - Release is two rounds after the decision, not EF's one.
   - One withholding member of T forces a new attempt, so there are up to f + 1 attempts under attack.
   - Liveness against an active cheater needs per-share proofs. A kernel-shifted ζ_i passes every public check and cannot be attributed, and revealing the masks to assign blame gives s away by item 1's attack (§4.1.4).
   - The master key still comes from a DKG.

**The first thing that could kill C1-S**: the per-share proof (§4.1.4). If a proof that ζ_i is correctly masked costs more than the dealing it replaces (19.36 MiB per validator per height in v2), C1-S is only a privacy improvement and not a cost improvement.

---

## 1. The proposal on C1's ring

[INFERRED, made concrete from the brief.]

- **PRF.** Ring LWR, F(k, x, j) = ⌊(P/Q_k)·(a_{x,j}·k mod Q_k)⌉, with a_{x,j} = H(x, j) ∈ R_{Q_k}, block index j ∈ {0, 1, 3}, and the output centred in a box of width P. This is the BLMR13/BP14 almost key-homomorphic form; I did not read either paper in this lane. Q_k is a separate prime (2^89 − 1 in the prototype).
- **Key sharing.** k is shared at degree f over Z_{Q_k} by the same linear DKG as v2 §4. In the prototype a dealer is used.
- **Perturbation share.** [p_id]_i = (F(k_i, id, 0), F(k_i, id, 1), F(k_i, id, 3)).
- **Release.** ζ_i = ([p1]_i + [s]_i·c0, [p3]_i), compact as in v2; z0 is completed algebraically.
- **The syndrome.** c0 needs w = [1 | a | h_id]·p. Three options:
  - publish a function of id: the derivation must then commute with A, so p = K·m(id) for a short public m(id). This is linear and bounded (C1″ §6: s from d̄ + 2 identities; silent-tibe §3: LLL near one column per release);
  - a first round ω_i, which the prototype implements (Part 1);
  - a one-message variant with a w that does not depend on p: there is none for this key shape. w + β·c0 ≈ t forces c0 to depend on w, and making w small forces p into an approximate kernel of [1 | a | h_id], which needs a trapdoor [INFERRED].
- **Box versus Gaussian.** I stopped here, because item 1 of §0 kills the scheme before the flooding step matters. For the record, a box Hint-RLWE step needs either statistical smudging (box width ≥ 2^κ·Q·d·‖c·s‖∞, about 128 extra bits) or a Rényi-divergence argument that covers only search problems. No published statement for uniform-box hints was found in this lane.

## 2. The attack, and the combination blowup

### 2.1 Decoding the honest partial releases

[INFERRED; RAN as below.]

Fix one coefficient. The adversary knows the f corrupt shares of s·c0, so the sharing polynomial is Q_C(X) + u·ℓ(X), where:
- Q_C is known, through 0 and the corrupt points;
- ℓ(X) = Π_{j∈C}(1 − X/α_j) vanishes on C and has ℓ(0) = 1;
- u = (s·c0) at that coefficient is the only unknown.

The honest observations are y_i = u·ℓ(α_i) + F_i (mod q) for each of the m = n − f honest i. Solving for u is BDD in Λ = Z·ℓ_H + qZ^m.
- If the integer values ℓ(α_i) exceed q (they reach C(99, 33) ≈ 2^91 at n = 100), Λ behaves like a random lattice with λ₁ ≈ q^((m−1)/m).
- Any residual far below that decodes. Two honest coordinates already suffice when P ≪ √q.
- After all d coefficients, s = (s·c0)·c0⁻¹ in R_q.

| run | m honest | residual | q^((m−1)/m) | s recovered |
|---|---|---|---|---|
| n = 100, f = 33, P = 2^40, d = 16 | 67 | 2^40 | 2^60.1 | **yes**, 4.9 s |
| n = 100, f = 33, P = 2^50, d = 16 | 67 | 2^50 | 2^60.1 | **yes**, 7.8 s |
| n = 7, f = 2, P = 2^30, d = 32 | 5 | 2^30 | 2^48.8 | no |

[RAN `sage -python -I proto/tprf_literal.py n f d logP`, `out/tprf_literal.out`.] The attack runs per coefficient, so d does not change the dimension; at d = 4096 it is 4096 independent LLL calls in dimension 68.

**Why the n = 7 toy survives.** There ℓ_H = (1, 3, 6, 10, 15), a short integer vector, so u is determined only up to steps of about P/15. That is the large-modulus regime of §3.3. The same lattice structure is what Cho–Kim–Lee 2024 exploit against BGG+18 with small smudging noise [READ 2024/1858, lines 1–200 of 1,213]: they recover an error from E = (N!)²·e + λ·(N!)²·e₁ and then sk by linear algebra.

### 2.2 Combination with a first round

[RAN `out/tprf_literal.out`, Part 1.]

- Release set T = {f+1, …, 2f+1}, the best consecutive set left after the adversary withholds 1..f. Its Lagrange coefficients at 0 are integers.
- n = 7: ‖μ‖₂ = 2^4.2. All 8 identities give a valid key that decrypts. The perturbation has rms 2^32.35, against 2^32.46 for independent boxes with these coefficients.
- n = 100: ‖μ‖₂ = 2^94.4. The relation F_id·z̄ = t holds, since it is exact by construction, but z1 wraps mod q (rms 2^59.3) and **decryption fails on all 8 identities**.

So the shares are non-interactive for arbitrary identities and do combine, but only at committee sizes where the attack of §2.1 also fails.

### 2.3 The coordinator's question: a linear system across identities?

- **The literal proposal.** No system is needed: one release gives s (§2.1).
- **Any variant whose honest shares are an exact codeword.** Yes, after about dim(state)/dim(key) releases (§3.2). This is the silent-tibe pooled-columns attack in general form.
- **C1-S and C1-R (§4).** No. The PRF enters non-linearly. C1-S's partials carry fresh uniform masks per (identity, attempt, T), and C1-R's codeword value at 0 is the released key itself, with a fresh unknown summand G(k_C, x) per identity. Each released key is one Hint-RLWE hint with a fresh mask, as in v2.

## 3. The dichotomy

### 3.1 What robustness without proofs requires

[INFERRED]
- v2 gets robustness from agreement: the honest ω_i and ζ_i are an exact degree-f codeword, so 2f + 1 agreeing points certify the honest polynomial.
- If honest shares are a codeword plus a residual, the combiner needs a reconstruction vector μ with ⟨μ, residual⟩ small. Because the combiner must succeed from any honest subset, many such μ exist, so ⟨ν, residual⟩ is small for many ν in the dual code. That is exactly the condition under which the residual, and with it the codeword's value at 0, is decodable (§2.1).
- Fixing one T in advance (synchronous) breaks this chain. That is what C1-S does.

### 3.2 Exact sharing forces linearity

[INFERRED; standard functional-equation argument.]
- Let validator i's share for identity x be G_x(σ_i), where σ_i is i's Shamir share of a master state and G_x is a public function.
- Require (G_x(P(α_i)))_i to be a degree-f codeword for every degree-f P, with f ≥ 1 and n ≥ f + 2.
- Restrict to P(X) = u + vX and three points. With ρ = (α₃ − α₁)/(α₂ − α₁) fixed, G(y₁ + ρ(y₂ − y₁)) = (1 − ρ)·G(y₁) + ρ·G(y₂) for all y₁, y₂.
- Writing g = G − G(0) gives g(a + b) = g(a) + g(b), so over a prime field G is affine.
- So the released key is M_x·σ + c_x with public M_x and c_x. Bounded state plus unbounded identities gives the master state by linear algebra.
- Escapes: state that is not a Shamir sharing (replicated keys, §4.2); state that grows per release (v2's pools, C1″'s columns); or giving up exactness (§3.3, §4.1).

### 3.3 The large-modulus (asynchronous) regime

If q exceeds the integer reconstruction coefficients, residuals of size Δ·e can be smudged. This is BGG+18 with Δ = n!; CKL24 show smudging must be at least (N!)⁴·e. Colin de Verdière–Passelègue–Stehlé quote the modulus overhead as Ω(λ + n log n) bits, or Ω(λ + n) with chosen points [BFM+25; READ via CdVPS 2026, lines 95–125 of 1,765; BFM+25 itself not read, in WANTED.md].

[RAN `python3 -I scripts/clearing.py`, `out/clearing.out`; `scripts/minnorm.py`, `out/minnorm.out`]

| n (f) | log₂ n! | ‖n!·λ^T‖₂, worst consecutive T | ‖Δ_T·λ^T‖₂, T = best consecutive after the adversary withholds 1..f | real min-norm reconstruction using all n − f honest points |
|---|---|---|---|---|
| 16 (5) | 44.3 | 2^60.0 | 2^12.4 | 2^8.0 (symmetric points: 2^0.5) |
| 100 (33) | 524.8 | 2^644.0 | 2^94.4 | 2^61.9 (symmetric points: 2^13.9) |
| 128 (42) | 716.2 | 2^869.5 | 2^121.1 | 2^79.0 (symmetric points: 2^18.7) |
| 256 (85) | 1684.0 | 2^1997.5 | 2^249.4 | not run |
| 1000 (333) | 8530.0 | 2^9772.5 | 2^992.0 | not run |

- A non-interactive partial cannot know T, so it must carry a universal clearing factor. With Δ = n!, log₂ q ≳ log₂‖n!·λ‖ + about 30 (σ, √d, tail, q/4): about 690 at n = 100 and about 9,800 at n = 1000.
- The symmetric-point column shows where BFM+25-style point choices gain: points placed around 0, all honest points used. It is a real-valued lower bound only. It needs integer clearing, and the adversary may withhold differently.

Ring degree for RLWE at these moduli (σ = 3.2) [RAN `sage -python scripts/est.py`, MATZOV / Core-SVP; `out/est/*.jsonl`]:

| d | log₂ q | usvp (MATZOV) | usvp (Core-SVP) |
|---|---|---|---|
| 16,384 | 690 | 80.6 | 45.8 |
| 32,768 | 690 | 164.1 | 132.9 |
| 65,536 | 1,200 | 192.2 | 161.2 |
| 262,144 | 9,900 | 92.9 | 54.6 |
| 524,288 | 9,900 | 188.5 | 154.2 |

This regime also still needs the first round, because w depends on T. So it buys nothing over C1-S, at about 110× (n = 100) to 26,000× (n = 1000) the ciphertext.

## 4. The strongest variants

### 4.1 C1-S: synchronous release with PRF perturbations and pairwise masks

**State, per epoch.**
- Shamir shares of S at degree f (or 2f, §4.1.3), from v2's DKG.
- A perturbation PRF key κ_i.
- Pairwise PRF keys k_ij, k_ji with every other member: one ML-KEM encapsulation per pair, sent once per epoch.

**After the decision of x, attempt a.**
1. **R1.** r_i = (r0, r1, r3) ← Gauss_σ(PRF(κ_i, x, a)). Send ω_i = r0 + a·r1 + h_x·r3 (31,232 B + signature).
2. **T.** The R1 senders, fixed by a public rule. **A member sends R2 for at most one T per (x, a)**: reusing r_i on two sets whose symmetric difference is corrupt reveals S·Δc0 [INFERRED]. This is the only per-attempt state.
3. c0, c1 = Decomp(t − Σ_T ω_i).
4. **R2.** ζ_i = (λ_i^T·[s]_i·c0 + r1 + m_{i,1}, r3 + m_{i,3}), with m_{i,j} = Σ_{l∈T∖i} (PRF(k_il, x, a, T, j) − PRF(k_li, x, a, T, j)). Size 62,464 B + signature.
5. **Combine.** z1 = Σζ_i[0], z3 = Σζ_i[1], z0 = t − a·z1 − b·c0 − h·z3. Then z0 = Σr0 + s′·c0 + c1, short.
6. **Churn.** If a member of T withholds ζ_i, start attempt a + 1, with fresh r and m and a new T.

#### 4.1.1 Prototype

[RAN `sage -python -I proto/c1s.py 7 2 32 60` and `… 100 33 16 12`, `out/c1s.out`]

| | n = 7, f = 2, d = 32, 60 ids | n = 100, f = 33, d = 16, 12 ids |
|---|---|---|
| relation and decryption, all identities | yes | yes |
| churn (member 1 withholds in attempt 1) | released in attempt 2, \|T\| = 6 | released in attempt 2, \|T\| = 99 |
| z1 − s·c0 against N(0, \|T\|σ²): mean/sd, sd ratio, KS (1 % critical) | +0.044, 0.979, 0.026 (0.037) | −0.119, 0.955, 0.100 (0.118) |
| z0 − s′c0 − c1: same | +0.015, 1.021, 0.028 (0.037) | +0.065, 1.009, 0.044 (0.118) |
| z3: same | −0.022, 0.997, 0.018 (0.037) | +0.005, 0.941, 0.026 (0.118) |
| honest ζ_i top 4 bits, χ² on 15 dof (1 % critical 30.6) | 7.9 | 9.3 |
| §2.1's decoding attack on honest partials recovers s | no | no |

The statistical check is Kolmogorov–Smirnov per block over all coefficients, against the intended distribution: a sum of |T| independent rounded Gaussians of width σ. The n = 100 sample (192 coefficients) is small.

#### 4.1.2 Proof sketch

[INFERRED; changes to theorem.md Theorem 1.]
- **Hyb1.** There is no Prep and no V3S. Replace the honest PRFs by random functions: honest r_i are fresh Gaussians and honest pairwise masks are uniform.
- **Hyb2.** If T has two or more honest members, every honest ζ_i except the last is uniform. The last is z minus the others, which is CdVPS Case 1/Case 2 [READ CdVPS lines 328–380]. If T has exactly one honest member, its ζ_i is determined by z and the corrupt values.
- **Hyb4.** v2's step with one honest member h* ∈ T playing the pool's fresh part:
  - at R1, ω_{h*} is uniform under RLWE on (r0, r1, r3) and is sampled uniform;
  - at R2, (x, r3) is sampled with v2's NTRU trapdoor on [1 | h_x], and the rest follows v2.
  - Lemma P, "a pool has an honest dealer", is replaced by "T contains an honest member", which holds whenever |T| > (corruption bound).
- **Hyb5.** Hint-RLWE with one hint per completed attempt. A failed attempt still lets the adversary complete the key from the honest ζ_i, so **every attempt is a hint**: the budget Q counts attempts, and under attack an identity may cost up to f + 1.
- **New in C1-S: rushing.** A corrupt member chooses r_c after seeing the honest ω, so it can grind c0, exactly as in C1″ §4.2: +2.7 bits of mask or a budget of 2^30.5 against 2^64 work [READ C1″ REPORT §4.2]. A hash commitment to ω in R1, opened in an extra half-round, removes this at one more message delay.

#### 4.1.3 Collusion threshold

At t = 2f + 1 (degree-2f sharing of S), T = the 2f + 1 or more R1 senders. Combination is Σ_T, not Reed–Solomon decoding, so v2 §11's obstacles (certifying w at degree 2f, syndrome decoding of ζ) do not arise. Privacy then holds against 2f passive colluders; liveness needs all of T to answer. This is L19's recommended release quorum. [INFERRED; not run at degree 2f.]

#### 4.1.4 Per-share verifiability: the open problem

[INFERRED]
- **Masks in ker A_x** (m1, m3 uniform, m0 = −a·m1 − h·m3), sent in full format. This makes VerParity A_x·ζ_i = ω_i + λ_i·vk_i·c0 checkable. But a cheater adds any kernel vector and passes, which is v1's P0-3. The key is then long, and nobody can be blamed.
- **Revealing the masks to assign blame is fatal.** Unmasked partials λ_i·[S]_i·c0 + r_i are a weighted codeword plus a Gaussian residual of about 2^38. The Lagrange-weighted lattice is random-looking, so §2.1 decodes S·c0.
- **So blame needs a NIZK** that ζ_i uses the PRF-derived masks and that r_i is short. The PRF evaluations make this expensive. A linear (key-homomorphic, unrounded) mask m = g_x·κ_ij is RLWE-secure with r_i as the error and admits linear-relation proofs, but I have not sized such a proof.
- Short-preimage proofs for ω_i in R1 (so that corrupt r_c are short) are needed for the noise budget in any case.

### 4.2 C1-R: exact sharing by replicated keys (PRSS)

- One key k_A per f-subset A, held by [n] ∖ A.
- [p]_i = Σ_{A∌i} G(k_A, x)·f_A(α_i) is an exact codeword, so v2's agreement rules, ω certification and Reed–Solomon decoding all work unchanged, with no Prep.
- [RAN `proto/prss.py 7 2 32 10`, `out/prss.out`]: 10 identities, 2 members sending garbage in both rounds, all keys valid and decrypting. Decoding the honest partials gives the key, not s. The key carries all C(n, f) summands (sd ratio 1.056 against √C(n,f)·σ).
- Cost: C(n−1, f) keys per member and a perturbation √C(n, f) times one summand. That is 2^11.6 and 2^6.0 at n = 16; 2^16.8 and 2^8.7 at n = 22; 2^87.4 and 2^44.0 at n = 100.
- Usable only for committees of about 20 or fewer. That means a sub-committee, which ember does not want.

## 5. Parameter table

Per identity, per validator. v2 and C1″ figures from `docs/c1/v2/params.md` §4 and the C1″ REPORT; others [INFERRED arithmetic] unless marked.

| | C1 v2 | C1″ G5 | proposal (§1) | asynchronous Δ = n! (§3.3), n = 100 | same, n = 1000 | **C1-S, n = 100** | **C1-S, n = 1000** | C1-R, n = 16 |
|---|---|---|---|---|---|---|---|---|
| status | sketched, audited | sketch with a hole | **broken by one release** [RAN] | correct only with smudging ≥ CKL24's | same | built (toy) [RAN] | same scheme, not run | built (toy) [RAN] |
| rounds after decision | 2 | 1 | (1 as proposed; 2 needed) | 2 | 2 | 2, +1 per churn event | same | 2 |
| Prep / dealing per height | 19.36 MiB received | 50.45 MiB | 0 | 0 | 0 | **0** | **0** | 0 |
| sent after decision | 100,314 B | 34,541 B | — | ≈ 8.1 MiB | ≈ 1.8 GiB | **100,314 B** | 100,314 B | as v2 |
| combiner inbound | 9.57 MiB | 3.29 MiB | — | ≈ 810 MiB | ≈ 1.8 TiB | 9.57 MiB | 95.7 MiB | small |
| ring d, log₂ q | 4096, 61 | 4096, 61 | 4096, 61 | 32,768, ≈ 690 [RAN est.] | 524,288, ≈ 9,900 [RAN est.] | 4096, ≈ 61 | 4096, ≈ 61–62 | 4096, 61 + 6 |
| ciphertext header | 74,400 B | 70,304 B | — | ≈ 8.1 MiB (3 elements + 256 coefficients) | ≈ 1.8 GiB | 74,400 B | 74,400 B | ≈ v2 |
| key security | 222.8 (Core-SVP) | as v2 | — | 132.9 Core-SVP / 164.1 MATZOV | 154.2 / 188.5 | v2's instances | v2's | v2's |
| per-epoch setup | DKG | DKG | DKG | DKG | DKG | DKG + 99 ML-KEM ct (108 KB) | DKG + 999 ct (1.09 MB) | DKG + 3003 keys per member |
| collusion | f + 1 | f + 1 | — | f + 1 | f + 1 | f + 1, or 2f + 1 at degree 2f | same | f + 1 |
| forks / many ids | s lost at 2 | lost at d̄ + 2 | — | unbounded | unbounded | **unbounded** | unbounded | unbounded |

Notes on the C1-S columns:
- q is v2's derivation with the dealt pool replaced by one honest member's σ̃_p. It is not re-derived for n = 1000, and the noise budget for corrupt r_c needs the R1 shortness proofs of §4.1.4.
- Mask computation is 2(|T| − 1) PRF expansions of 2 ring elements per member per attempt: about 13 MB of XOF output at n = 100 and 131 MB at n = 1000.

## 6. What remains

1. **Release budget.** Each attempt is a hint on S, as in v2 (Q = 2^36 in the implementation). Churn and rushing reduce it (§4.1.2).
2. **Collusion.** C1-S allows degree 2f. The asynchronous variants and C1-R stay at f + 1 for robustness reasons.
3. **Per-share verifiability.** §4.1.4 is the open problem, and the first thing to size.
4. **Silent setup.** Every variant here still has v2's DKG for S, once per epoch. C1-S adds one KEM exchange per pair per epoch, which is non-interactive given a PKI.
   - What C1-S removes is the per-height dealing session: its synchrony, complaints and the IMPLEMENTATION_NOTES A7 liveness hole.
   - It is still far from EF's "silent". For a silent construction the comparison is silent-tibe's construction S: no DKG and no rounds, but 0.8–1.6 MB of registration per slot, a ciphertext linear in N (9.6–17.8 KB at N = 128–256), and t member keys instead of one short key [READ silent-tibe REPORT lines 21–53].
5. **The non-interactive goal itself.** §3 says that for C1's Schnorr-shaped key relation a one-message, robust, unbounded release needs either per-release state (v2, C1″), exponential keys (C1-R), or a modulus in the hundreds to thousands of bits. A different key shape (not commitment → challenge → response) would be needed to beat it.

## 7. Read and not read

**Read** (lines of extracted text):
- Herold post, characters 1–16,000 of 52,263.
- `docs/c1/v2/spec.md` 220/220, `params.md` 139/139, `theorem.md` 195/195.
- `research/c1-nonce-matrix/REPORT.md` 338/338.
- L22 report lines 278–395 of 514; negatives-revisited lines 202–230 of 406.
- silent-tibe REPORT lines 1–53 and 103–184 of 360.
- Colin de Verdière–Passelègue–Stehlé 2026 (paperbin) lines 1–445 and 1580–1700 of 1,765.
- Cho–Kim–Lee 2024/1858 lines 1–200 of 1,213.

**Not read:**
- BLMR13/15, BP14, BGG+18 (2017/956), EY24, BFM+25, CDI05 and 2018/927. They are cited from CdVPS, CKL24 or memory, as marked; the missing ones are in WANTED.md.
- The other two threshold-FHE papers in paperbin (asynchronous Lagrange ThFHE 2026; Boudgoust–Scholl).

Kagi returned HTTP 429, so no web search was done.

**Not done:**
- no Rust prototype;
- no degree-2f run;
- no sizing of the §4.1.4 proof;
- no estimator run for C1-S, since its instances are v2's.

## Files

- `proto/ring.py`: toy ring, C1 key relation, encryption.
- `proto/tprf_literal.py`: the proposal, its combination, and the attack.
- `proto/c1s.py`: C1-S.
- `proto/prss.py`: C1-R.
- `scripts/clearing.py`, `scripts/minnorm.py`: reconstruction-coefficient sizes.
- `scripts/est.py`: a copy of `docs/c1/scripts/rerun/est.py`. `scripts/est_delta*.json`: estimator instances.
- `out/`: all outputs.

Rerun:
```
python3 -I scripts/clearing.py; python3 -I scripts/minnorm.py 16 100 128
sage -python -I proto/tprf_literal.py 100 33 16 40
sage -python -I proto/c1s.py 7 2 32 60
sage -python -I proto/prss.py 7 2 32 10
sage -python scripts/est.py scripts/est_delta.json out/est/delta.jsonl <lattice-estimator checkout>
```
