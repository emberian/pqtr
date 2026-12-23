# C1 v2: one message after the decision, several pools per dealing session, and the claimant's pads repaired

22 December 2026. Design and proofs for three changes to the threshold identity-based scheme of `spec.md` and
`theorem.md`, written against `docs/horizon/06-keygen-and-one-message.md` (cited as **the note**),
`research/c1-nonce-matrix` (**the prototype**, its `REPORT.md` as **NM**), `usable.md` and the audit of it
(`ideas/carbon-xray-pqtr-2026-12-23.md`, findings 5 and 6). Nothing in `crates/` is changed; §11 is the list
for the implementer once this file has been refereed.

Scripts in `docs/c1/v2/one-message/`, each run with `python3 -I`, outputs saved beside them:
`params.py` → `params.out` (widths, the regularity bound, the modulus, Core-SVP, the terms of Theorem OM),
`tail.py` → `tail.out` (the extraction matrix: the proved tail bound, the parity design, a Monte Carlo
comparison), `toy.py` → `toy.out` (the exact dependence of extraction and its attack, Lemma 7 on a sublattice,
the two claimant holes executed), `cost.py` → `cost.out` (bytes per key).

Tags: **[read]** I opened the source and read the part named; **[ran]** a script here computed it;
**[proved]** proved in this file; **[not done]** an obligation that this file names and does not discharge.

Sources: `docs/c1/v2/{theorem.md, spec.md, usable.md, small-dealing-proof.md, params.md}`; the prototype's
`REPORT.md`, `src/lib.rs` (`derive`, `w_id`, `release_share`, `combine`, `b_z`) and `scripts/params.py`;
`papers/lattice-tibe/main.tex` §2, §3, §7 (cost) and §8 (limits of exact linear release); Ringtail, eprint
2024/1113, §2–§3 and Appendix A with the sub-hybrids s,0 to s,16 and Lemmas A.1 to A.6 [read]; Hwang,
Katsumata, Min, Niot and Song, eprint 2026/1585, §2.2–§3 with Lemmas 4, 6, 7, Theorem 1 and the proofs of
Lemmas 6 and 7 in Appendix A [read]. Both papers are in the local mirror (`IACR-eprint-mirror/2024/1113.pdf`,
`2026/1585.pdf`). Not read by me and used only through statements quoted by the prototype: Micciancio–Peikert
2011/501 (gadget sampler), Chen–Genise–Mukherjee 2019/1029 (approximate gadget), GPV08 beyond what
`theorem.md` quotes. Peikert's bound η_ε(Λ) ≤ √(ln(2N(1+1/ε))/π)/λ₁^∞(Λ*) (2008, Lemma 3.5) is [recalled].
A referee note from the bus peer `reeval-lattice` on the note's part B reached me while writing; where it
changed what I did, §2 says so.

---

## 0. The answers

**1. One message after the decision (Part I).** The note's Lemma 1 is true with three corrections and its
proof is right in structure (§2). Written out in full here: the lemma with both routes (§3), the regularity of
[1 | a] that the statistical route needs, proved by a count over the zero sets of r in the number-theoretic
transform (Lemma REG, §3.4: η ≤ 2^34.11 at q = 2^61, the note's sketch claimed 2^32.9 and was not a proof), and
the hybrids from the scheme to the lemma (§4), which the note named and did not write. Writing them changed the
scheme in four places, each forced by a step of the proof:

- the counter re-draws **both** the short vector u and the identity component x_id, and the first counter that
  passes **both** caps is used (§1.2). With the note's rule (re-draw x_id only) the failed counters of one
  candidate are not independent of its commitment and the simulation of them is not exact;
- the identity block is steered by drawing the whole target uniform and moving the preimage error into the
  wide mask (the peer's form, §4.3, step 6), not by the note's rejection at the edges of the Decomp box;
- the uniform part of the trapdoor matrix needs **five** columns, not two (§4.4): the reduction from RLWE to the
  pseudorandomness of the trapdoor fails when no column is a unit, which has probability d/q per pool, and every
  per-pool loss is multiplied by the guess factor of that pool; summed over pools that is 2^15 at q = 2^61 with
  two columns and 2^-140 with five. The prototype's G5 shape (5 narrow pairs) becomes 8 dealt narrow pairs;
- the guess of the challenge identity cannot come before the identity blocks are steered (§4.6): the steering
  is undone after the hint step, while the master secret is again known to the simulator, and only then is the
  guess made, so that its factor Q_id multiplies the last line of the bound only, as in `theorem.md`.

The final statement is **Theorem OM** (§5): every term at both parameter sets, the modulus 2^63 at n = 100
(2^65 at n = 2000 to keep the decryption margin of the scheme as built), statistical total 2^-82.44 and
2^-84.13 (the honest dealing proofs dominate, as in `theorem.md`), and a computational part that carries
(Q_H + Q)·[Adv^MLWE + 3·Adv^RLWE], Ringtail's Q·Q_u in its sharper per-pool form: the factor is Σ_π(J_π + 1),
the number of hash queries plus pools, not their product. Lemma 1 removes the **count** of hints per hash query
(the mask is the one for Q releases, 2^37.89 at τ = 8); it does not remove this guess factor, and nothing here
does.

One message also needs something of the log: with no echo after the identity is known, one release per pool
rests on agreement of the decision (§6.1). On Tendermint's decisions this holds; `usable.md` Theorem B (safety on
any board) does **not** carry over, and on a board whose finality may revert the release needs a lock echo at
assignment, which keeps one message after the decision only for requests whose identity is fixed at assignment
(claims), not for heights.

**2. Several pools per session (Part II).** The note's matrix of monomials has an **exact dependence** that the
note missed: every output of any isometric extraction (monomials, Galois automorphisms, any signed permutation
of coefficients) has the same coefficient-sum parity, o_r(1) ≡ Σ_j x_j(1) (mod 2) for every r. Two released pools
of one session whose challenges have different parity give s(1) mod 2, and their masks' first blocks give
s′(1) mod 2: a leak of the master key, for C1 v2 as built and for the one-message variant alike [proved,
Proposition PAR; ran: the attacker is right 4,000 times in 4,000, against 0.489 for independently dealt pools].
The repair (§7.3–§7.5): a public parity design for the exponents, challenges with even coefficient sum, and fresh
parts read on the sublattice 𝔭 = (2, X − 1) of even coefficient sum; then the extracted pools are jointly as
good as independent ones on 𝔭 (Lemma EXT), and the leak is gone [ran: 0.497]. The tail bound for the least
eigenvalue at 4 to 8 outputs is proved (Lemma TAIL), but far from tight: it costs 3.6 bits of modulus for 4
pools and 6 bits for 8 at n = 100 with all 100 validators dealing.

Two limits that the note's figures do not show. The narrow pairs of the one-message variant **cannot** be
extracted (each pool's hint step needs its own guess; sharing them multiplies the guesses), so for that variant
the saving applies to 2 of 18 dealt elements (the note's own §B5 says so and its cost line then divides the
whole dealing by 8). And the yield needs nearly every committee member qualified: the adversary forces one pool
per session by having its dealers abstain (§7.6).

At n = 100 per key, against 7.22 MiB of dealing and 104 kB in three messages after the decision: the scheme
as built with 8 pools per session is 1.48 MiB of dealing at a 67-bit modulus, 12.2 MiB per key in all against
17.0; the one-message variant is 39.7 MiB of dealing and 35.6 kB in one message, 44 MiB per key, and with the
wide pair extracted 38 MiB (§8). At n = 2000 the per-key total is dominated by what everyone receives after the
decision (201 MiB for three messages from 1,999 validators); extraction takes the dealing from 470.5 MiB to
5–8 MiB but is proved here only to 8 outputs (§7.7: the kernel-smoothing step uses a Cramer bound that is useless
beyond k ≈ 12), so the 64- and 150-pool rows are **not covered by the proof**.

**3. The claimant's pads (Part III).** Both audited holes are real; I wrote out each execution (§9.1, and
`toy.out` §4 at n = 4 over GF(97)). Finding 5: a corrupt claimant with one corrupt seat extracts the key of
incarnation k while the board records no completion, so the next approved claimant of k receives a key the
first already holds. Finding 6: anyone with a valid witness burns K pools and K budget numbers per claim with
garbage pads, unboundedly since the incarnation never advances. The repair (§9.2): the incarnation advances at
approval; pad envelopes go to one-time seat keys from each seat's committed `pqtr-sched` tree for the tag
(claim, attempt); a pre-assignment check window in which a seat that cannot open its pad publishes the 64-byte
leaf seed (`PadFault`), which anyone checks; an attempt with a valid `PadFault` gets no pool and no budget
number. Proofs: Theorem P and Proposition P-rob carry over with the new terms; Proposition V (no pool is
assigned to an attempt that any honest seat cannot serve) and Proposition I (a released key belongs to the one
approved claim of its incarnation) are new (§9.3). With one-message release the padded share is
z₁ᵢ + E(αᵢ) in the single message, honest claims consume no hint (they are unopened candidates of Lemma 1),
and the lock echo of §6.1 is needed exactly for claims, where it costs nothing after the decision (§9.4).

**What the note had wrong**, in one list: the statistical route's hypothesis (σ₁² must exceed
τdVσ_y²/(1 − δ_y) **plus** η(Λ⊥)²: the peer found the same); ε = 2^-128 in per-candidate terms gives 2^-60 over
2^64 candidates (use 2^-192 there); the computational route's RLWE width is (σ₁² − τdVσ_y²)^{1/2} ≈ 2^18.8,
not 2^37; the factor of that route is Σ_π J_π², not Q·J²; the regularity bound was sketched with an unproved
constant; the rejection step of its §B5 step 3 is replaced; the trapdoor needs five uniform columns; the
counter must re-draw u; the guess of id* must come after the hint step; extraction has the parity
dependence; its narrow pairs cannot be extracted; its byte figures for 8 pools per session divide the
non-extractable part. Ringtail's Lemma A.6 as printed charges its sub-hybrid s,14 (Q_u·Adv^LWE) once although
it lies inside the guess of s,5; with the guess it is Q_u²·Adv^LWE (§2, item R10).

---

# Part I. One message after the decision

## 1. The scheme

### 1.1 Notation

As `theorem.md` §0: R = Z[X]/(X^d + 1), d = 4096, R_q fully splitting, widths are standard deviations, η̄(n) the
bound on η_ε(Z^n) in σ-units, M(c) the negacyclic matrix of c, |c(ζ)| its value at a root ζ of X^d + 1;
v = (s′, s), b′ := s′ + a·s, so that b = β − b′; [1 | a]·(x₀, x₁) := x₀ + a·x₁; V := (2M + 1)²/12 with
M = 2^11 at both profiles (β = q/2^12). Λ⊥(a) := {x ∈ Z^{2d} : [1 | a]x ≡ 0 (mod q)}. Q is the release budget
(2^36 at n = 100, 2^30 at n = 2000), Q_H the number of queries to the hash that derives (u, x_id), Q_id to H_id.

### 1.2 One pool and one release

**Dealing** (as the prototype, §1 of NM, with the shapes of §4.4 here). Each member of the session's committee
deals, with the dealing proof of `small-dealing-proof.md` §10.2, one wide pair p = (p₀, p₁) at width σ_p,deal
and d̄ narrow pairs P = (P_{·1}, …, P_{·d̄}) ∈ R^{2×d̄} at width σ_E,deal. A pool is the sum over the qualified
dealers. When the session is closed the validators certify W = [w₀ | W₁] := [1 | a]·[p | P] ∈ R_q^{1+d̄} (§6.2).
There is no identity block in the dealing.

**Release of a decided identity id on pool π.** For ctr = 0, 1, 2, …: (u, x) := H(π, id, W, ctr) with
u ∈ R^{d̄} from D_{σ_u} and x ∈ R from D_{σ_x}; K := w₀ + W₁·u (the *commitment in force*); target
T := t − K − h_id·x; (c, c₁) := Decomp_β(T). The release uses the first ctr with

- **u-cap:** max_ζ Σ_j |u_j(ζ)|² ≤ τ_u·d·σ_u² (pass rate 0.95 by the choice of τ_u, `params.out` §3), and
- **c-cap:** max_ζ |c(ζ)|² ≤ τ·d·V, τ = 8 (pass rate 0.503 measured and (1 − e^{-8})^2048 = 0.503 in the
  model; the note's `06-one-message.out` §1).

Every validator computes the same counter. Validator i sends one signed message, its share
[p₁]ᵢ + [P₁]ᵢ·u + [s]ᵢ·c. Anyone decodes z₁ = p₁ + P₁u + s·c as `combine` does, sets
z₀ := t − a·z₁ − b·c − h_id·x, and the key is (z₀, z₁, c, x) for F_id = [1 | a | b | h_id]; it equals
(p₀ + P₀u + s′c + c₁, p₁ + P₁u + sc, c, x), and [1 | a]·(z₀ − c₁, z₁) = K + c·b′.

What changed against the prototype's `derive`: the counter re-draws x as well as u, and the c-cap is new (the
prototype re-hashed u only, for its u-cap, and drew x from a hash without counter). Expected counters per
release: 1/(0.95 × 0.503) = 2.1, so about 0.4 s of Gaussian sampling per release per validator at the
prototype's measured 0.2 s per draw (NM §5.2).

## 2. Referee of the note's Lemma 1, line by line

The note's statement (its §B2) and proof (its §B4) were checked against 2026/1585 Lemma 4, Lemma 6, Lemma 7 and
their proofs (Appendix A), and against Ringtail's Appendix A [read].

- **R1. The game Γ.** Correct as an abstraction. In the scheme, for every queried identity the pair
  (c, K) is public (K = w₀ + W₁u, c from Decomp), and at most one candidate per pool is opened
  (one release per pool). Cand drawing c from a fixed law independent of K is what the hybrids of §4 produce
  (the challenge is drawn first and the identity block steered to it); it is not the scheme's own order, and
  the lemma is only used after those hybrids. Γ's random world keeps v in the openings; that is the form of
  Hint-RLWE and is what Hyb8 of `theorem.md` needs (b uniform and independent of what the simulator holds).
- **R2. The hypotheses.** σ_y ≥ η and σ₁² ≥ τdVσ_y²/(1 − δ_y) with δ_y = (η/σ_y)² is exactly the condition of
  2026/1585 Lemma 7 in σ-units (its ‖M‖₂ ≤ √(1 − η²/(2πσ²))·s with s = σ₁/σ_y); with ‖M(c)‖₂² =
  max_ζ |c(ζ)|² ≤ τdV under the c-cap this is right, and the cap must be on the maximum over **all** d roots
  (conjugate pairs give equal values, so 2,048 conditions), as the note has it.
- **R3. σ₀.** 1/σ₀² = 2(1/σ_s² + Q/σ_y²) is 2026/1585 Lemma 4 with k + ℓ = 2 (one identity hint per
  coordinate of v per pool), loss 2(k + ℓ)ε = 4ε. Right. Here σ_s² = m_h·σ′_s² as in `theorem.md` (C4).
- **R4. Step 1 (i).** Lemma 7's error is 4ε per application, so Γ → Γ″ costs 4·Q_c·ε, as written. But Q_c is
  the number of candidates, up to Q_H = 2^64, and with ε = 2^-128 this term is 2^-60. The per-candidate
  smoothing must be at ε = 2^-192 (`params.out` §1: η̄ = 2.683 against 2.225; σ₁ moves in the fourth decimal).
- **R5. Step 1 (ii), statistical route.** The argument (each unopened commitment is pointwise within (1 ± 2ε′)
  of uniform whatever the base mask is, the opened candidate's mask has the same marginal in Γ″ and Γ′, and the
  adversary's choice of which to open is a function of the transcript) is correct, and it is the place where
  the regularity of [1 | a] enters. The hypothesis is mis-stated: "σ₁² − τdVσ_y² ≥ η_{ε′}(Λ⊥(a))², in
  addition" cannot hold at the lemma's own minimum, where the covariance left for f has least eigenvalue
  δ_y·σ₁² ≈ τdV·η² ≈ 2^37.6 against η(Λ⊥)² ≈ 2^68. The hypothesis must be σ₁² ≥ τdVσ_y²/(1 − δ_y) +
  η_{ε′}(Λ⊥(a))². It costs nothing measurable at n = 100 (σ₁ = 2^37.892 either way) and 0.25 bits at n = 2000
  (`params.out` §3), where the regularity width is comparable to the Lemma-7 width. The peer `reeval-lattice`
  sent the same correction.
- **R6. The regularity bound.** The note sketches a count giving "no nonzero dual vector of infinity norm below
  0.49·√q" and calls it a sketch. The count of Lemma REG (§3.4) is a proof and gives 2^-2.18·√q, so
  η(Λ⊥(a)) ≤ 2^34.11 at q = 2^61 and ε′ = 2^-192, one bit above the note's figure; the published bound it cites
  would cost 5.3 bits and is not needed.
- **R7. Step 1 (ii), computational route.** The guess-and-restore structure is right, but two figures are not.
  The RLWE instance has error and secret of width at least (σ₁² − τdVσ_y²)^{1/2}, which at the lemma's minimum
  is √δ_y·σ₁ ≈ 2^18.8, not "2^37" (2^37 needs σ₁² ≥ 2τdVσ_y², half a bit more mask). And the factor is
  Σ_π 2J_π(J_π − 1) over pools, at most 2Q_H², not 2·Q·J² with J the per-pool maximum; with Q_H = 2^64 it is
  2^129, so the route needs Adv^RLWE ≤ 2^-257 for the wide instance, a reading of Core-SVP and not a theorem.
- **R8. Step 2.** Correct: the reduction holds a valid response for every candidate and never needs to know
  which is opened. It is the reason the lemma removes the per-query hint count.
- **R9. The constant.** Adv_Γ ≤ Adv^RLWE + 4ε + 2·(4Q_cε + Δ): right with the hypotheses of R4 and R5.
- **R10. What Lemma 1 does not do.** The note's claim that "the open proof step closes" is true of the hint
  count and of nothing else. The hybrids from the scheme to Γ keep Ringtail's guess of the released query
  (s,5), per pool; I checked the alternative of adaptive hints (2026/1585 Theorem 1) and it does not apply,
  because the wide noise of a pool is committed in w₀ before the opened u exists, and an adaptive-hint oracle
  draws its noise at query time (the peer reached the same conclusion). Ringtail's Lemma A.6 prints its bound
  as Q_u·d̄·Adv^hLWE + … + Q_u·Adv^LWE, but the sub-hybrid s,14 (one LWE instance per H_u query) lies inside the
  guess made at s,5 and removed at s,16, so it is multiplied by Q_u as well: Q_u²·Adv^LWE [read: lines
  1376–1560 of the extracted text]. Our accounting (§4.4) avoids the square by making that step statistical.
- **R11. The cap's other job.** The note says the cap also settles the prototype's second objection (a proposer
  grinding block contents for a large challenge). True: the hint bound is per candidate and worst-case, so no
  choice among candidates moves it. `theorem.md`'s Lemma B (an average over unselected challenges) is then not
  used anywhere in this variant's proof and is deleted from its theorem (peer's item 5).

## 3. Lemma 1, restated and proved

### 3.1 The game Γ

Parameters σ_s, σ_y, σ₁, the cap τ, the budget Q; pools numbered 1 to Q. The challenger draws a uniform a,
v = (s′, s) with s′, s ← D_{σ_s}, and sets b′ := s′ + a·s (real) or b′ ← U(R_q) (random). The adversary gets
(a, b′) and:

- Cand(π), π ≤ Q: draws c from a fixed law on {c : max_ζ |c(ζ)|² ≤ τdV}, m ← D_{Z^{2d}, σ₁} (both
  coordinates), stores (π, j, c, m), returns (c, K) with K := [1 | a](m + c·v) − c·b′;
- Open(π, j), once per π: returns ẑ := m + c·v for the stored candidate.

### 3.2 Statement

**Lemma 1 [proved].** Let ε, ε₁, ε′ ∈ (0, ½), σ_y ≥ η_{ε₁}(Z^d), δ_y := (η_{ε₁}(Z^d)/σ_y)², σ₀ defined by
1/σ₀² = 2(1/σ_s² + Q/σ_y²) with σ₀ ≥ √2·η_ε(Z^d), and let A create Q_c candidates, at most J_π in pool π.

(a) *Statistical route.* If σ₁² ≥ τdVσ_y²/(1 − δ_y) + η_{ε′}(Λ⊥(a))², then
  Adv_Γ(A) ≤ Adv^RLWE_{q,σ₀}(B) + 4ε + 2·(4Q_c·ε₁ + 2Q_c·ε′).

(b) *Computational route.* If σ₁² ≥ τdVσ_y²/(1 − δ_y), then
  Adv_Γ(A) ≤ Adv^RLWE_{q,σ₀}(B) + 4ε + 2·(4Q_c·ε₁ + Σ_π 2J_π(J_π − 1)·Adv^RLWE_{q,σ_w}(B′)),
  where σ_w := (σ₁² − τdVσ_y²)^{1/2}/√2 is the width of the secret and the error of the RLWE instance B′ solves.

B, B′ run in about the time of A. The bound for (a) is conditioned on the event of Lemma REG for a, which fails
with probability at most 2^-200 (§3.4).

### 3.3 Proof

**The game Γ′.** As Γ, but for each pool π the challenger draws one base mask y_π ← D_{Z^d,σ_y}² and for
candidate (π, j) with challenge c it draws f ← D_{Z^d, √Σ_c}² with Σ_c := σ₁²I − σ_y²M(c)M(c)ᵀ (positive
definite under the cap: its least eigenvalue is σ₁² − σ_y²·max_ζ|c(ζ)|² ≥ σ₁² − τdVσ_y² > 0) and sets
m := c·y_π + f. **Γ″** is the same with a fresh base mask for every candidate.

**Step 1 (i): Γ ≈ Γ″.** For one candidate, c·y + f = M(c)y + f with y ← D_{σ_y}, f ← D_{√Σ_c} is within
4ε₁ of D_{Z^d,σ₁}: this is 2026/1585 Lemma 7 with x = 0, whose proof is Lemma 6 (the convolution
{Me + f} ≈ D_{√(σ²MMᵀ + Σ)} when 1/σ_y² + ‖M√Σ⁻¹‖² ≤ 1/η²) with σ²MMᵀ + Σ = σ₁²I. The condition reads
‖M(c)‖² ≤ (1 − δ_y)σ₁²/σ_y², which the cap and the hypothesis give. In Γ″ the masks of distinct candidates are
independent, so a hybrid over the 2Q_c coordinates gives 4Q_c·ε₁ per world (2 coordinates, 2ε₁ each; we keep
the note's 4 as an upper bound).

**Step 1 (ii), route (a): Γ″ ≈ Γ′.** Fix a, and a pool π. In both games, what the adversary sees of the masks of
π is: for every candidate j, K_j = [1 | a](m_j + c_j v) − c_j b′, and for the opened candidate j* the value
m_{j*}. Fix all other randomness. The probability of a full transcript in Γ′ is
  Σ_y P(y)·P(f_{j*} = m* − c_{j*}y)·Π_{j ≠ j*} P([1 | a]f_j = κ_j − [1 | a]c_j y),
with κ_j the value of [1 | a]m_j that the transcript fixes; in Γ″ the product is over independent y_j. The law of
[1 | a]f for f ← D_{Z^{2d},√Σ} is the law of the coset of Λ⊥(a) containing f, and by the coset lemma
(`theorem.md` §0, for positive definite Σ with √Σ ≥ η_{ε′}(Λ⊥(a)), which holds because Σ ⪰ (σ₁² − τdVσ_y²)I
and the hypothesis) each coset has mass in [(1−ε′)/(1+ε′), (1+ε′)/(1−ε′)]·q^{-d}, whatever the shift
[1 | a]c_j y is. So every factor of the product is within that ratio of q^{-d} independently of y, in both games,
and the remaining sum is the marginal of the opened mask, which is c y + f with y ← D_{σ_y} in both. The ratio
of the two transcript probabilities is within ((1+ε′)/(1−ε′))^{2(J_π − 1)}; summed over pools this gives
statistical distance at most 2Q_c·ε′ (first order; ε′ ≤ 2^-192 makes the rest invisible). The choice of j*,
which may depend on every K, is a function of the transcript and does not enter. Candidates of a pool created
after its opening are covered by the same product.

**Step 1 (ii), route (b).** For pool π, write the game as the sum over j* ∈ {1, …, J_π} ∪ {none} of the
games restricted to "candidate j* is the one opened". In the restricted game, every K_j with j ≠ j* equals
[1 | a]f_j + (a term the reduction computes from c_j, y, v, b′), and [1 | a]f_j = f_{j,0} + a·f_{j,1} is one RLWE
sample with secret f_{j,1} and error f_{j,0}, both with covariance Σ_{c_j} ⪰ 2σ_w²·I. The reduction B′ is given
(a, a·r₁ + r₀) with r ← D_{σ_w}, adds a·g₁ + g₀ with g ← D_{√(Σ_c − σ_w²I)} (Lemma C of `theorem.md`: the third
covariance is at least σ_w²/2 ≥ η²), simulates everything else (it knows v), and outputs 0 if j is opened.
Two switches per j (own base mask → uniform → shared base mask), J_π − 1 values of j, J_π values of j*:
2J_π(J_π − 1) per pool. The restricted games of Γ′ and Γ″ then coincide; sum over j*.

**Step 2: Γ′-real ≈ Γ′-random.** B is given a Hint-RLWE instance with identity hints: (a, b′) and for each
π ≤ Q the two values z_π := v + y_π (one per coordinate of v), y_π ← D_{σ_y}². For candidate (π, j) with
challenge c it draws f and returns K := [1 | a]ẑ − c·b′ with ẑ := c·z_π + f = c·v + (c·y_π + f); it answers
Open with ẑ. This is Γ′ exactly, real or random as b′ is. By 2026/1585 Lemma 4 (from KLSS23 Theorem 1), this
Hint-RLWE instance is as hard as RLWE_{q,σ₀} up to 2(k + ℓ)ε = 4ε. Chaining: Γ-real → Γ″-real → Γ′-real →
Γ′-random → Γ″-random → Γ-random. ∎

### 3.4 Lemma REG: regularity of [1 | a]

**Lemma REG [proved; ran `params.out` §2].** Let q ≡ 1 (mod 2d) be prime, a ← U(R_q), B ≥ 1, and
s₀ := d·log(√d·B)/log q. Then the probability that Λ_q := {(r, ā·r) : r ∈ R_q} + qZ^{2d} has a nonzero vector
of infinity norm below B is at most

  Σ_{m = d − ⌊s₀⌋}^{d} C(d, m)·((2B − 1)²/q)^m,

and when it has none, η_ε(Λ⊥(a)) ≤ √(ln(4d(1 + 1/ε))/π)·q/B in s-units (divide by √(2π) for σ-units).

*Proof.* Λ⊥(a) is the kernel lattice of the d × 2d matrix [I | M(a)], and its dual is q⁻¹·Λ_q(A^ᵀ) with
Aᵀ's columns (I; M(a)ᵀ); M(a)ᵀ is the matrix of multiplication by ā := a(X⁻¹), so Λ⊥(a)* = q⁻¹Λ_q. By Peikert's
bound, η_ε(Λ⊥(a)) ≤ √(ln(2N(1+1/ε))/π)/λ₁^∞(Λ⊥(a)*) with N = 2d, and λ₁^∞(Λ⊥(a)*) ≥ min(1, B/q) = B/q if Λ_q has
no nonzero vector of infinity norm below B: vectors with r ≡ 0 (mod q) lie in qZ^{2d} and have norm at least q.

Count the others. A nonzero short vector is (r, ā·r mod q) with r ≠ 0 mod q, ‖r‖_∞ < B and ‖ā·r mod q‖_∞ < B.
Let S ⊆ {1, …, d} be the set of NTT slots in which r vanishes, so r lies in the ideal I_S := Π_{i∈S}𝔮ᵢ, of norm
q^{|S|}. (i) *If |S| > s₀ there is no such r.* A nonzero r ∈ I_S has |N(r)| ≥ q^{|S|}, and by the inequality of
arithmetic and geometric means over the d embeddings and Parseval (Σ_ζ |r(ζ)|² = d‖r‖₂²),
|N(r)| ≤ ‖r‖₂^d ≤ (√d·B)^d; so q^{|S|} ≤ (√d B)^d, i.e. |S| ≤ s₀. (ii) *Otherwise* I_S mod q is a linear code of
dimension m := d − |S| over F_q; a codeword is determined by its values on an information set of m coordinates,
so I_S has at most (2B − 1)^m elements of infinity norm below B. (iii) For r with zero set exactly S,
ā·r is uniform on I_S mod q (in each slot outside S, āᵢrᵢ is uniform), so it is short with probability at most
(2B − 1)^m/q^m. A union bound over S, grouped by m, gives Σ_m C(d, m)·(2B−1)^m·(2B−1)^m/q^m over
m ≥ d − ⌊s₀⌋. ∎

At B = 2^-2.184·√q the sum is 2^-200 at q = 2^61 (the smallest m is 1,792), and η(Λ⊥(a)) ≤ 2^34.11 at
ε′ = 2^-192 and 2^34.31 at 2^-256; at q = 2^63, 2^35.11 and 2^35.30 [ran]. The failure probability is over the
one public a and enters the theorem once.

## 4. From the scheme to Γ: the hybrids

### 4.1 What is fixed before the per-pool steps

Hyb0 is the game G-ID-CPA-R of `theorem.md` §1 for the scheme of §1.2, with W certified at the close of each
session and the release of §1.2 in place of ω, the echo and ζ. The first three hybrids are those of
`theorem.md` with these changes.

- **Hyb1 (setup).** `theorem.md` Hyb1 (0) to (e) unchanged in form: exact samplers, signatures and digests,
  envelopes, Lemma L for every block of every honest dealing (a Prep dealing has 1 + ⌈d̄/2⌉ blocks: one for the
  wide pair, the narrow pairs two per block at the dealing proof's 16,384 coordinates), corrupt dealings on one
  polynomial with one certified value, now W (Lemma W and the decoder Lemma A′ for every column), and the
  honest part of the key. For each pool π let D_π be its first honest qualified dealer (Lemma P); its fresh
  parts p^f ← D_{σ′}² and P^f ← D_{σ′_E}^{2×d̄} (σ′ := σ_p,deal/√2.5, σ′_E := σ_E,deal/√2.5) are independent of
  everything the adversary sees in the session, and everything else of the pool is a short shift (S_p, S_P) the
  simulator knows: p = p^f + S_p, P = P^f + S_P. Loss ε_setup, with N_h counting the extra blocks.
- **Hyb2 (aggregates).** By `pool_view_from_aggregates` [ISA `C1_Shamir_Sim`], applied to the honest dealers'
  parts, what the adversary sees of honest messages is a fixed public function of b′, of W for every pool, and of
  the aggregate z₁ of every released pool, plus values the simulator knows. Exact.
- **Hyb3 (identity trapdoors).** Every H_id answer is the h of a fresh TrapGen output (h, T_h): Q_id·Adv^NTRU,
  as `theorem.md` Hyb3.

### 4.2 The pools and their queries

For a pool π ≤ Q, its *queries* are the evaluations of H at (π, id, W_π, ctr) by anyone, honest validators
included, in order of first evaluation; J_π is their number. Each query is a *candidate*: it has (u, x), its
commitment in force K and its challenge c, all public functions of the answer. At most one candidate per pool is
ever opened (`theorem.md` [ISA `C1_Pool.one_release_per_pool`], on the decision; §6.1). Queries on a W that is
not yet certified are answered at random and stay so: one of them coincides with a later certified W with
probability at most Q_H²·q^-d (w₀ has min-entropy at least d·log q − 1 by Lemma REG's regularity at the wide
width), the analogue of Ringtail's Lemma A.1. Pools beyond Q are never released and are left as dealt.

### 4.3 Hyb4: the per-pool steps

Hyb4 runs over π = 1, …, Q in order; Hyb4.π.0 is the game after pool π − 1. Inside pool π:

1. **Guess (Ringtail s,5).** Draw j* ∈ {0, 1, …, J_π} uniformly (0 meaning "no candidate of π is opened");
   at the end output 0 unless the opened candidate of π is j*. The winning probability is divided by exactly
   J_π + 1. (Bound J_π by the query budget of A for the draw.)
2. **Pre-sample and rewrite (s,5's d₀).** Sample the answer (u*, x*) of query j* when π's session closes
   (redrawing as the counter rule does), and set w₀ := [1 | a](p + P·u*) − W₁·u*. In the real game this is
   [1 | a]p, so the change is a rewriting; from now on w₀ is defined from the would-be opened response and W₁.
3. **The narrow syndromes become uniform (s,6).** Replace the honest part [1 | a]P^f of W₁ by uniform U ∈ R_q^{d̄}.
   A reduction gets the Hint-MLWE instance with secret (P^f₀, P^f₁) (2d̄ ring elements; d̄ samples
   P^f_{0j} + a·P^f_{1j} with the game's a), and the two hints p^f_ι + Σ_j P^f_{ιj}u*_j (ι = 0, 1) with noise
   the wide fresh part p^f; it computes w₀ and the opened response from the hints, and everything else of the
   game itself (it knows v). The hint matrix has spectral norm at most max_ζ Σ_j|u*_j(ζ)|² ≤ τ_u dσ_u² (u-cap), so
   KLSS23 Theorem 1 in the spectral form (`theorem.md` Lemma H) gives Adv^MLWE_{σ₀,in} + 2·(2d̄)·ε_in, with
   1/σ₀,in² = 2(1/σ′_E² + τ_u dσ_u²/σ′²) and σ₀,in ≥ √2·η_{ε_in}(Z^d): the *narrow floor* on σ′ (2^34.34 for the
   shape of §4.4, below σ₁, `params.out` §3). After the step P^f appears only in the opened response, so
   (p^f + P^f·u*) is a Gaussian the simulator samples itself, and W₁ = U + [1 | a]S_P with U uniform and
   independent of it. Redefine S′_P := S_P + P^f and U′ := U − [1 | a]P^f (still uniform and independent), so
   W₁ = U′ + [1 | a]S′_P and the opened mask is p^f + S_p + S′_P·u*. (This is Ringtail's s,7 shift, and the reason
   the wide noise's two uses, here and in Lemma 1, need the larger of the two widths and not their sum.)
4. **Plant the trapdoor (s,7–s,8).** Replace U′ by D′ := [Ā | G_l − Ā·T] (§4.4), uniform Ā ∈ R_q^{1×5},
   T ← D_{σ_td}^{5×(k−l)}: loss (k − l)·Adv^RLWE_{σ_td} + (d/q)^4 (§4.4).
5. **Preimages for every query of π (s,9).** Answer every query of π, the guessed one included, by drawing a
   uniform target y and (u, e) ← SamplePre_T(D′, y) (D′u = y − e, e = 0 for the exact gadget), redrawing as the
   counter does; then K = w₀ + y − e + [1 | a]S′_P·u. By the preimage theorem of the sampler (MP12 for l = 0;
   CGM19 Thm B.2 for l > 0, uniform targets) each answer is within ε_pre of the real law (u ← D_{σ_u}, K computed):
   J_π·ε_pre at ε_in.
6. **Fresh masks and the identity block, for every query (s,10–s,15, and the identity steering).** For every
   query of π, the guessed one included, in this order: draw the target T ← U(R_q) and (c, c₁) := Decomp_β(T)
   (this is the counter's draw: a counter whose c fails the c-cap fails, a counter whose u fails the u-cap
   fails, as in the scheme); draw a fresh mask m with the law of the real opened mask's fresh part, narrowed by
   the steering error: m ← D_{√(σ′² − σ_id²)} in the first coordinate and D_{σ′} in the second, plus the known
   S_p; set κ := [1 | a]m; draw (e_id, x) ← SamplePre_{T_h}([1 | h_id], t − T − κ) (`theorem.md` Lemma G: e_id
   and x have width σ_x ≥ γ_T√q·η̄(2d) and are within ε_smp of independent Gaussians, because the target is
   uniform); set K := κ + e_id (the commitment in force); draw (u, e_g) ← SamplePre_T(D′, K − w₀ − [1 | a]S′_P·u)
   — read: u is the preimage of K − w₀ under the matrix D′ + [1 | a]S′_P restricted as in Ringtail's z′ = z* + R_h u,
   i.e. draw u for target K − w₀ under D′ and add S′_P·u to the response; the opened response is
   m + (e_id − e_g, 0) + S′_P·u + c·v. Then t − K − h_id·x = T exactly, so Decomp returns (c, c₁), the identity
   component x has its hashed law, the response satisfies [1 | a]·response = K′ + c·b′ for the commitment in
   force K′ = w₀ + W₁u, and the opened mask's first coordinate is m₀ + e_id − e_g, which by Lemma C has the law
   D_{σ′} (+ S_p) when σ′² ≥ σ₁'² + σ_id² + σ_g² (the *fresh* condition of `params.out` §3). For the guessed query
   the same construction replaces the pre-sampled (u*, x*) of step 2 and the definition of w₀ there: w₀ is now
   drawn uniform at the close (it is uniform and independent of m, because the target K − w₀ of the guessed
   query's preimage is uniform; this is Ringtail's s,11 swap, exact). For the non-guessed queries the change from
   step 5 is statistical: their K was uniform there and is [1 | a](m + e_id) here, uniform by Lemma REG at the
   wide width (σ′ ≥ 2^35.5 against η(Λ⊥) ≤ 2^34.31): ε_reg each. Losses per query: ε_reg + ε_smp + 2ε_conv, at
   ε_in.
7. **Remove the guess (s,16).** All queries of π are now produced by one rule, which does not depend on j*,
   and the opened one is whichever the adversary opens. Dropping the abort multiplies by J_π + 1 again.

Each per-pool loss inside steps 2 to 6 is multiplied by J_π + 1. Summed over pools, with Σ_π(J_π + 1) ≤ Q_H + Q
and Σ_π (J_π + 1)J_π ≤ (Q_H + Q)²:

  Δ_pools = (Q_H + Q)·[Adv^MLWE_{σ₀,in,d̄} + 4d̄·ε_in + (k − l)·Adv^RLWE_{σ_td} + (d/q)^4]
          + (Q_H + Q)²·(ε_pre + ε_reg + ε_smp + 2ε_conv)   (all at ε_in = 2^-256).

Ringtail's form of the same accounting is Q·Q_u (its Theorem 3.?), with its s,14 term needing a further Q_u (R10).

### 4.4 The trapdoor and why five uniform columns

The proof plants in pool π's D′ an MP12 gadget trapdoor D′ = [Ā | G_l − Ā·T] with G_l the gadget row
(b^l, …, b^{k−1}) (l = 0 exact; l > 0 the approximate gadget of 2019/1029, whose error e_g of width
σ_g·√((b^{2l} − 1)/(b² − 1)) joins the wide mask). Its pseudorandomness, (Ā, Ā·T) ≈ uniform, reduces to RLWE as
follows [proved]: let ι be the first of the columns 1 to 4 of Ā that is a unit of R_q; the reduction, given
RLWE samples (α, α·t₅ + t_ι) for each gadget column, sets Ā₅ := α·Ā_ι and the column to Ā_ι·(α t₅ + t_ι) +
Σ_{m ∉ {ι, 5}} Ā_m t_m; with a uniform sample in place of the RLWE one the column is uniform because Ā_ι is a
unit; Ā₅ is uniform because α is. It fails only if none of Ā₁, …, Ā₄ is a unit, probability at most (d/q)^4.

The width of Ā matters because every per-pool loss is multiplied by J_π + 1. With two uniform columns (the
prototype's and Ringtail's rank-1 shape) the reduction fails with probability about d/q per pool, and summed
over pools with the guess factors that is (Q_H + Q)·d/q = 2^15 at q = 2^61, a vacuous bound. (Even without the
guess, Q·d/q = 2^-13 for the scheme's 2^36 pools.) A public unit column (so that W₁'s first column is the constant
1) is not a way out: its coefficient u₁ then appears in the opened response next to the public u₁, and the
simulated response, made before u, lacks that correlation (statistical distance about σ_u√d/σ′ ≈ 2^-10).
With five uniform columns the loss is (Q_H + Q)·(d/q)^4 = 2^-140 at q = 2^63 [ran].

The shape used in the figures: b = 2^11, k = 6, l = 3 at q = 2^63: d̄ = 5 + 3 = 8 dealt narrow pairs,
σ_u = 2^22.90 at ε_in, preimage error 2^34.63, narrow floor 2^34.34 (`params.out` §3). The exact gadget with
b = 2^8 needs 13 pairs; b = 2^16 makes σ_u so large that the narrow floor exceeds σ₁.

### 4.5 Hyb5: Γ

After Hyb4 every candidate of every pool π ≤ Q is: a challenge c drawn from Decomp_β of a uniform target,
under both caps, independent of the commitment; a fresh mask (of the law D_{σ′}² plus known shifts, of which the
simulator samples m and the errors); its commitment K = [1 | a](mask) − 0 in the real world; and on opening the
response mask + c·v plus known values. The challenge law is a fixed law on the capped set, the masks are fresh per
candidate, at most one per pool is opened: this is Γ-real with σ₁ ≤ σ′ and the excess of the mask over
D_{σ₁} added by the reduction (Lemma C). Apply Lemma 1 (a): Γ-random, with b′ uniform.

### 4.6 Hyb6 to Hyb9: undo the steering, guess id*, the challenge

- **Hyb6 (undo the steering).** In Γ-random b′ is uniform and independent of v, so the remaining hybrids may
  hold v. For every candidate, run step 6 of §4.3 backwards: draw x ← D_{σ_x} and e_id ← D_{σ_x} directly and
  set T := t − κ − e_id − h_id·x (Lemma G read the other way: within ε_smp per candidate). No identity trapdoor
  is used any more.
- **Hyb7 (guess id*), Hyb8 (h_{id*} uniform), Hyb9 (challenge).** `theorem.md` Hyb6, Hyb7 and Hyb8 unchanged.
  The guess divides by Q_id only the terms after it. That order is the reason for Hyb6: if the identity blocks
  stayed steered, the candidates of id* (which are never opened but are created before anyone knows id*) would
  use T_{id*}, and the guess would have to come before Hyb4, multiplying every term by Q_id.

## 5. Theorem OM (secrecy of the one-message release)

**Theorem OM [proved, paper proof].** For the scheme of §1.2 with the trapdoor shape of §4.4, static corruption
of at most f validators, the random-oracle model, under the assumptions of `theorem.md` Theorem 1, for every
adversary:

```
Adv ≤ ε_setup                                                    theorem.md §3, N_h with 1 + ⌈d̄/2⌉ blocks per Prep dealing
      + Q_id · Adv^NTRU(B1)                                       Hyb3
      + (Q_H + Q) · [ Adv^MLWE_{σ0,in, d̄ samples}(B2) + (k − l) Adv^RLWE_{σ_td}(B3) ]     Hyb4, per-pool guesses
      + (Q_H + Q) · [ 4 d̄ ε_in + (d/q)^4 ] + (Q_H + Q)^2 · (ε_pre + ε_reg + ε_smp + 2 ε_conv) + Q_H^2 q^-d
      + Adv^RLWE_{q,σ0}(B4) + 4ε + 2·(4 Q_c ε₁ + 2 Q_c ε′) + 2^-200                     Hyb5, Lemma 1 (a), Lemma REG
      + Q_c · (ε_smp + 2 ε_conv)                                   Hyb6
      + Q_id · [ Adv^NTRU(B5) + Adv^RLWE_{q,σr,4}(B6) + (Q_G + Q_X) 2^-256 + ε_gauss^enc + Adv^AEAD(B7) ]
```

with ε = 2^-128 (Lemma 4), ε₁ = ε′ = 2^-192 (per candidate), ε_in = 2^-256 (inside the guesses), Q_c ≤ Q_H the
number of candidates. Conditions: σ₀ ≥ √2·η̄ (C4 with B_hint replaced by the per-pool identity hints:
1/σ₀² = 2(1/(m_hσ′_s²) + Q/σ_y²)); σ₁² ≥ τdVσ_y²/(1 − δ_y) + η_{ε′}(Λ⊥)²; σ′ ≥ max(narrow floor,
(σ₁² + σ_id² + σ_g²)^{1/2}); σ_u and σ_td as the sampler theorems require at ε_in.

**The terms at the full budget, Q_H = Q_O = 2^64** [ran `params.out` §3–§6; gadget b = 2^11, l = 3]:

| | P-R4096 (n = 100, Q = 2^36) | P-R4096-N2000 (n = 2000, Q = 2^30) |
|---|---|---|
| modulus (keeps the scheme's decryption margin) | 2^63 (margin 1.83 bits) | 2^65 (1.30 bits; 2^65 with b = 2^8 keeps 1.66) |
| σ_y, σ₁ | 2^20.18, 2^37.904 | 2^17.16, 2^36.222 |
| dealt wide width σ_p,deal | 2^38.574 (+1.52 bits on the scheme as built) | 2^37.010 (+2.80 bits) |
| narrow pairs, σ_E,deal, σ_u | 8, 13.8, 2^22.90 | 8, 13.8, 2^22.90 |
| N_h ε_L (5 blocks per Prep dealing) | 2^-82.44 | 2^-84.13 |
| Lemma 1 (a): 4ε + 2(4Q_cε₁ + 2Q_cε′) | 2^-124.00 | 2^-124.00 |
| inside the guesses, statistical | 2^-125.42 | 2^-125.42 |
| (Q_H + Q)(d/q)^4 | 2^-140.0 | 2^-148.0 |
| (Q_H + Q)·4d̄ε_in | 2^-187.0 | 2^-187.0 |
| Lemma REG fails | 2^-200 | 2^-200 |
| early queries Q_H² q^-d | below 2^-250000 | below 2^-250000 |
| **statistical total** | **2^-82.44** | **2^-84.13** |
| Core-SVP of the key instance (σ₀) | 214.6 | 204.4 |
| Core-SVP of the narrow / trapdoor instances (σ at 2^-256) | 219.0 | 208.8 |
| (Q_H + Q)·[…], read as if Core-SVP were an advantage | 2^-151.0 | 2^-140.8 |

The remaining terms of `theorem.md` §3 (signatures, envelopes, samplers, the decoder, the challenge) are those
of that theorem and below the total. The statistical total is dominated, as in `theorem.md`, by 2^43 honest
dealing proofs at 2^-127 each. No lattice estimator was run for the new instances; the Core-SVP model is
`docs/c1/v2/scripts/fast.py`'s and reads 0.6 bit above the estimator at the scheme's own instance.

**The computational route instead of (a).** It needs no regularity in σ₁ (at n = 2000 that saves 0.25 bits of
mask) and carries 2Q_H²·Adv^RLWE_{σ_w} with σ_w = 2^18.3 at n = 100; at q = 2^63 that instance is far harder than
the key's, but 2^129 times an advantage is not a statement I can evaluate without an estimator, so the
statistical route is the theorem.

## 6. What the one-message release needs from the system

### 6.1 One release per pool, and the log

In the scheme as built, one release per pool holds on any board because n − f validators echo the w of a pool
before any ζ (`usable.md` Theorem B). One message after the decision removes the echo, so the only thing that
stops two honest seats from opening one pool under two identities is that they agree on the decision and on the
assignment. Two openings with different u are not covered by any proof here, and d̄ + 2 of them give s by linear
algebra (NM §6; 10 with d̄ = 8). Therefore:

- **On decisions with Tendermint's agreement** (the game of `theorem.md` §1, step 5), one identity per height and
  a deterministic assignment give one opening per pool [ISA `C1_Pool.one_release_per_pool`]. Theorem OM holds.
- **On a board whose finality may revert** (Solana, `usable.md` Part 3), it does not. The repair is a lock echo
  at assignment: before releasing, a seat signs (pool, request, assignment number, identity) once per pool and
  per number, and releases with n − f such echoes. For a request whose identity is fixed when it is assigned
  (a claim, §9) the echo can be collected before the decision that triggers release, and the path after the
  decision stays one message. For a height, the identity contains the decided block, so the echo comes after the
  decision and the path is two messages, as today's.

### 6.2 Certifying W

The prototype certifies W by every validator broadcasting its shares of the 1 + d̄ syndromes (built,
NM §5.3): 28.0 MiB received per validator per pool at n = 100 with 9 columns. A cheaper form, used for the
"poster" column of §8 [proved here; not built]: a poster (round-robin) collects shares, decodes W, posts W with
three fingerprint polynomials F_c(X) := Σ_l γ_{c,l}·W_l(X) of degree f, γ := H(W, session) drawn after W is
posted; each validator checks F_c(αᵢ) = Σ_l γ_{c,l}[w_l]ᵢ for its own shares and signs an acknowledgement; W is
certified by 2f + 1 acknowledgements. If the posted W differs from the honest W(0) in some column, an honest
validator's check passes only if Σ_l γ_{c,l}(W_l − W_l^honest) vanishes at its point for all three c, and f + 1
honest passes force the polynomial identity, which for γ drawn after W has probability at most (1 + d̄)d/q per
combination: (2^16/2^63)^3 per attempt. A poster that does not post is replaced at the next round. Received per
validator: W, the fingerprints and n acknowledgements, 0.88 MiB at n = 100, plus the poster's own inbound share
traffic, which rotates.

---

# Part II. Several pools per session
