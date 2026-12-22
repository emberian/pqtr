# C1″: one post-decision message for any identity

Prototype lane, 21 December 2026. Nothing in `crates/` was changed; the prototype depends on `pqtr-c1` and reads it.

**Tags.**
- [READ source, lines a–b of N]: I read those lines of the extracted text in this lane. Papers are cited by ePrint number and were read from the local IACR mirror.
- [RAN command]: run in this lane; output is in `out/`.
- [INFERRED]: my own reasoning or arithmetic, checked by nobody.

**Notation.** As `docs/c1/v2`: ring R_q of degree d = 4096, q ≈ 2^61, master key b = β − (a·s + s′), F_id = [1 | a | b | h_id], key (z0 + c1, z1, c0, z3). n = 100, f = 33, sharing degree f. d̄ is the number of narrow perturbation pairs per pool.

---

## 0. Verdict

**C1″ works as a protocol and is much cheaper than estimated. Its proof is a credible sketch with one hole I could not close, and the first sketch of that proof was wrong in one step.**

1. **Built and run at real parameters** (P-R4096, n = 100, f = 33, on v2's own ring, V3S dealing, Reed–Solomon decoder and encryption): a pool is dealt, its syndromes are certified at dealing time, and after the decision each validator sends **one message of 31,232 B + signature**. The combined key decrypts a ciphertext made from the master public key and the identity alone, with 17 wrong and 16 missing shares. [RAN]
2. **The nonce matrix needs 5 to 10 columns, not 48.** Ringtail's 48 is 2m + m·k for a module of rank m = 8. C1 has rank 1, so d̄ = 2 + k, and 5 or 6 with an approximate gadget trapdoor whose error the wide perturbation absorbs. [INFERRED from Ringtail Thm 2.8 and 2019/1029 Thm B.2]
3. **Cost against v2, per validator per pool** [dealing and message sizes RAN; the certification, received and total rows are arithmetic on them]:

   | | C1 v2 | C1″, d̄ = 5 | C1″, d̄ = 10 | 48 columns |
   |---|---|---|---|---|
   | Dealing received (67 dealers) | 19.36 MiB | 50.45 MiB (2.6×) | 83.54 MiB (4.3×) | 360 MiB (18.6×) |
   | Syndrome certification, at dealing | none | 18.2 MiB | 33.1 MiB | 146 MiB |
   | After the decision: sent | 100,314 B in 2 messages | **34,541 B in 1 message** | same | same |
   | After the decision: received | 9.57 MiB | 3.29 MiB | same | same |
   | Everything, per pool | 28.9 MiB | 71.9 MiB (2.5×) | 119.9 MiB (4.1×) | 510 MiB (17.6×) |
   | Ciphertext header | 74,400 B | 70,304 B | same | same |
   | Modulus | 2^61 | **unchanged** | unchanged | +2.6 bits of mask |

4. **Proof obligations against Ringtail's appendix** (§2). Three of the five dissolve or get easier with jointly dealt Shamir sharings. The "offline oracle must know the signing coalition" caveat disappears. There is no rank condition on W₁. A trapdoor in the summed fresh part of the qualified honest dealers, planted when W is certified, plus a known short shift, replaces "a trapdoor for the sum".
5. **What the first sketch got wrong** (§3). Its simulator solved z0 from the key relation. That z0 is uniform in R_q, not short [RAN: 2^38.97 against q/2 = 2^39 in the toy]. Ringtail does not have this problem because its challenge is a random-oracle output and its error term is hidden by rounding. C1's challenge is Decomp(t − w_id), a public deterministic function. The repair needs **two trapdoors in the proof**: one in the nonce matrix (re-opens w₀ to a fresh mask) and v2's NTRU trapdoor on h_id (steers the public challenge through the hashed x_id). I ran this simulator at toy size: all relations hold and the marginals match the real protocol. [RAN `scripts/sim_toy.py`]
6. **The hole** (§4). The reduction that removes s needs one Hint-RLWE hint per *hash query*, not per release. Ringtail has the same gap and sets the two counts equal by argument. For C1 the honest count would cost 14 bits of mask. On top of that, in C1″ the adversary sees the challenge of every candidate identity before the decision and can choose among them, which v2 does not allow. That is worth about 2.7 bits of mask, or a release budget of 2^30.5 instead of 2^36 at the same modulus.
7. **Forks** (§6). d̄ + 2 identities released on one pool give s by linear algebra [RAN: 7 identities at d̄ = 5]. d̄ + 1 should give it by rounding. Up to d̄ − 1 identities (d̄ − 2 at d̄ = 10) it is a lattice problem that a crude estimate puts above plain RLWE. So fork tolerance is bought one column per fork. The 2f+1 design's hope that 34 forks stay hard needs about 40 columns, which is the 17.6× column.

**Does C1″ beat v2 for content identities?** On the hot path, yes: one message instead of two, a third of the bytes, one message delay less, a ciphertext 4 KiB smaller, and no W-certificate after the decision. It pays about 2.5× of v2's total traffic per pool (2.0× if the narrow pairs shared one V3S proof), all of it before the decision, about 0.2 s of hashing to Gaussians per validator per release, and a security argument that is weaker than v2's in two named ways (item 6). I would not adopt it over v2 until item 6 has a written answer. I would keep it as the leading candidate for content identities, because the cost objection is gone.

---

## 1. The scheme as built

[RAN; `src/lib.rs`]

**Prep(π), identity-independent.** The committee deals, with v2's V3S proofs and envelopes (2f+1 dealers, of which f+1 must qualify, as in v2 since its audit fixes):
- one wide pair (p0, p1)⁽⁰⁾ at v2's width σ_p,deal;
- d̄ narrow pairs (p0, p1)⁽ʲ⁾ at width σ_E,deal = 9.95;
- no p3.

**Certify W at dealing time.** Validator i broadcasts its shares of w_j = p0⁽ʲ⁾ + a·p1⁽ʲ⁾ for j = 0..d̄. W = [w₀ | W₁] is the value at 0 of the one degree-f polynomial on which at least 2f+1 broadcast shares lie. This is v2's W-certificate with 1 + d̄ columns, moved from after the decision to dealing time.

**Release for a decided identity id.**
- (u, x_id) = H(π, id, W): u ∈ R^d̄ at width σ_u, x_id ∈ R at width σ_x = 2^31.89, both discrete Gaussians. A draw of u with max over the complex roots ζ of X^d + 1 of Σ_j |u_j(ζ)|² above τ·d·σ_u² is re-hashed (about one draw in 20).
- w_id = w₀ + W₁·u + h_id·x_id, and (c0, c1) = Decomp_β(t − w_id). Anyone can compute this.
- Validator i sends z1_i = [p1⁽⁰⁾]_i + Σ_j u_j·[p1⁽ʲ⁾]_i + c0·[s]_i. That is the only message.
- The combiner decodes z1 as v2 does and completes the key (z_full0, z1, c0, x_id) for v2's F_id. Encryption, KeyValid and decryption are v2's functions, called unchanged.

**The relation with W.** Every released key satisfies (z_full0 − c1) + a·z1 + (b − β)·c0 = w₀ + W₁·u. [RAN test `c1nm_released_key_satisfies_the_public_relation_with_w`] For one column (C1′) the right side does not depend on the identity, which is Barrier B. Here it depends on the identity through u.

**Why the cap on u.** It serves two purposes [INFERRED]:
- the Hint-MLWE step needs a bound on the spectral norm of the hint multiplier that holds for every output, not with high probability;
- a malicious dealer fixes its narrow perturbations P before u exists, but the adversary can then search identities for a u that lines up with P. Under the cap, ‖P·u‖ ≤ ‖P‖_F·√(τ·d)·σ_u for every u, by Cauchy–Schwarz in each embedding. The decryption-noise budget uses that bound.

**Not built.** The DKG (v2's; the master key here comes from one sampler), complaints in Prep (the dealers are honest in the runs), signatures on the new messages (bytes are counted), consensus integration.

---

## 2. The five proof obligations, against Ringtail's appendix

Read: 2024/1113 §2.5–2.6, §3, Table 2 and Appendix A through Lemma A.6, and the first half of Algorithm 2 [READ reading-order text, lines 400–730, 930–1830, 2465–3225 of 3,925]. Not read: Algorithms 3–11 (the pseudocode of the intermediate hybrids).

### 2.1 What Ringtail's proof does

[READ lines 2533–3031]
- Signing queries are replaced by simulated ones one at a time (Hyb_s). Only the smallest honest index h of the coalition T is simulated. Its first-round matrix is D_h = [d_h,0 | D_h,1].
- Within one query, sub-hybrids s,0 to s,16:
  - s,0 programs H_c with a fresh c. This needs the min-entropy of ⌊h⌉_ν, and that is the only use of the full-rank check on D̄.
  - s,1–s,4 use the pairwise PRF masks to make the other honest signers' responses uniform and to write z_h in terms of s and the corrupt shares, with the Lagrange coefficients λ_{T,j}.
  - s,5 guesses which H_u query the session will use (a factor Q_u, for this session only).
  - s,6 makes D_h,1 uniform, one column at a time, under Hint-LWE with one hint r* + r⁽ᵏ⁾·u_k per column.
  - s,7 writes D_h,1 = D′ + A·R_h + E_h. s,8 gives D′ a gadget trapdoor.
  - s,9–s,12 sample u as a preimage, so that d_h,0 becomes uniform and the mask r* fresh.
  - s,13–s,16 remove the guess: every H_u query gets its own fresh mask and its own preimage, at the cost of one LWE instance per H_u query.
- Then the secret key is removed under a second Hint-LWE instance with **Q_u** hints, one per H_u query (Lemma A.3).

### 2.2 Verdict per obligation

| # | Obligation | Verdict | Why |
|---|---|---|---|
| 1 | Static game with one release per pool, restated for W | **Routine, with one real change** | v2's game G-ID-CPA-R with Pre removed and W published at Prep. The change: the adversary now knows c0 for every candidate identity before it calls Decide (§4.2) |
| 2 | Hint-MLWE step with hints P·u | **Goes through for W₁. A second hint step, for b, does not go through at our parameters** | §2.3, §4.1 |
| 3 | Min-entropy of w_id | **The lemma has no analogue, and a different step takes its place** | §2.4, §3 |
| 4 | Sum-of-dealers trapdoor, rank of W₁ | **Easier than in Ringtail. No rank condition** | §2.5 |
| 5 | Robust agreement on W at dealing time | **Done as v2's W-certificate** [RAN] | §5.3 |
| 6 (new) | The public challenge must equal the hint's challenge | **Needs v2's NTRU trapdoor on h_id and a hashed x_id** | §3 |
| 7 (new) | Forks | **No proof. Linear algebra from d̄ + 2 identities** | §6 |

### 2.3 "The offline oracle must know the signing coalition" disappears

[INFERRED from the proof structure read in §2.1]

In Ringtail the first-round oracle takes T, and the proof needs it for three reasons:
- exactly one honest signer per session may carry the trapdoor, because u has to satisfy that signer's equation and cannot satisfy two;
- the response uses λ_{T,j};
- the pairwise masks are derived from T.

With jointly dealt Shamir sharings none of the three exists:
- A pool has one matrix W, the sum over the qualified dealers. W becomes public only when it is certified, after the qualified set is fixed, and it is the value at 0 of polynomials whose other points the simulator controls. So the simulator plants the trapdoor **in the sum of the qualified honest dealers' fresh parts, at certification time**. It never has to know in advance which honest dealers will qualify. (This depends on how W is certified: see §5.3.)
- A release share is a point on a degree-f polynomial. It is determined by the value at 0 and the f corrupt points, exactly as in v2's Hyb2. There are no Lagrange coefficients and no co-releaser set.
- The uniform coefficients of the sharing polynomials play the role of the pairwise masks, with no PRF assumption.

The Hint-MLWE step on W₁ itself transposes directly: one pool is one release, so each column gets one hint, with the wide perturbation as its mask.

### 2.4 Min-entropy and the rank of W₁

- Ringtail's rank check exists so that H_c can be programmed at ⌊d + D̄·u⌉_ν without a collision [READ lines 2741–2814]. C1 has no H_c, so there is nothing to program at w_id, and **no rank condition on W₁ is needed** for the simulation [INFERRED].
- The analogue of Lemma A.1 (the adversary cannot have queried the oracle on a matrix that does not exist yet) holds because W contains the honest dealer's w₀, which has min-entropy at least d·log₂(σ_p·√(2πe)) [INFERRED, same argument as READ lines 2636–2658].
- Can corrupt dealers cancel the honest part of W₁, turning C1″ into C1′? In Ringtail they can try, because D_j is sent in the clear and a rushing party sees D_h first. Here a corrupt dealer would need short perturbations P with [1 | a]·(P + P_honest) = 0, and it holds f shares of a degree-f sharing of P_honest plus a V3S proof. That is RLWE. [INFERRED]

### 2.5 The sum-of-dealers trapdoor

[INFERRED]
- V3S soundness and the 2f+1 honest share-holders let the simulator extract every corrupt dealer's perturbations (v2's Hyb1; it needs degree f).
- For each qualified honest dealer, ENP24's splitting gives P = P_known + P_fresh, with P_fresh a Gaussian of width σ_E,deal/√2.5 = 6.29 that is independent of the dealing transcript. At least one honest dealer is qualified.
- Under Hint-RLWE, [1 | a]·ΣP_fresh becomes uniform (§2.1, step s,6).
- So W₁ = D′ + [1 | a]·S, where D′ is uniform and S is short and **known to the simulator**: the corrupt dealers' perturbations plus the honest dealers' P_known. This is Ringtail's step s,7, with a shift that happens to contain the other dealers.
- D′ is replaced by a matrix with a trapdoor. The preimage is taken under D′ alone, and S·u is added to the response. No trapdoor for a sum is ever needed, and corrupt dealers may choose their part after seeing the honest part without harm.

**Trapdoor shape at rank 1.** D′ = [d₁ | d₂ | G − [d₁ | d₂]·T] ∈ R_q^{1×(2+k)}, k = ⌈log_b q⌉, T ∈ R^{2×k} [READ Ringtail Thm 2.8, lines 643–685, with m = 1]. With 2019/1029's approximate gadget, the l low gadget entries are dropped: d̄ = 2 + k − l, and a preimage satisfies D′·u = y − e for a Gaussian e of width σ_g·√((b^{2l} − 1)/(b² − 1)) [READ 2019/1029 Thm 4.1 and Thm B.2, lines 1131–1160, 2540–2646 of 2,646; the theorem is for uniform targets, which is our case]. The error is subtracted from the simulated z0, so the wide perturbation must be wide enough to hide it. It is: 2^34 against 2^36.4.

---

## 3. The simulator, corrected

### 3.1 The step that fails

The first sketch (negatives-revisited §8.1, step 3): "sample c0, c1, z1 from their distributions, set w* = t − h_id·x_id − β·c0 − c1, solve for z0 from the key relation, and sample u as a Gaussian preimage with W₁·u = w* − w₀".

- Then z0 = w* − a·z1 − (b − β)·c0, which is uniform in R_q. A real z0 = p0 + P0·u + s′·c0 is short. KeyValid rejects the simulated key. [RAN `sim_toy.py`, last line: 2^38.97 against a real bound of 2^26.9]
- Ringtail's signature is (c, z, Δ): the LWE error never appears, only its rounded image, and c is whatever the simulator programs into H_c. C1 releases both halves of the mask (z0 and z1), and its challenge is a fixed function of public values.

### 3.2 The repair

[INFERRED; algebra and marginals RAN at toy size]

The final simulator, for an oracle query H(π, id, W) with id ≠ id*:
1. Take one Hint-RLWE hint for (s′, s): a challenge c distributed as Decomp₀ of a uniform element, and ẑ = m + c·(s′, s) for a fresh Gaussian mask m.
2. **Nonce trapdoor.** Compute C_m = ẑ₀ + a·ẑ₁ + (b − β)·c, which equals m₀ + a·m₁. Sample (u, e) with D′·u = C_m − w₀ − e. This re-opens the pre-published w₀ to the fresh mask.
3. **Identity trapdoor.** With v2's NTRU basis for [1 | h_id], sample (x, x_id) with x + h_id·x_id = t − w₀ − W₁·u − β·c − c1′, for c1′ uniform in a box slightly wider than β. Accept if c1 := c1′ + x lies in the Decomp box. Then Decomp(t − w_id) = (c, c1) exactly, and c1 is uniform and independent of x.
4. If id is later released: z0 = ẑ₀ − e + S₀·u, z1 = ẑ₁ + S₁·u.

Remarks.
- Step 3 is statistical. It uses only σ_x ≥ 1.17·√q·η(Z^{2d}), which is v2's condition C2 for p3. In v2 the dealt, secret p3 makes the syndrome independent of the mask. In C1″ the hashed, public x_id steers the challenge, and the nonce trapdoor does the decoupling.
- For id* the simulator has no identity trapdoor and needs none: id* is never released, so its oracle outputs are honest draws.
- The master matrix [1 | a | b − β] stays uniform and the simulator holds no trapdoor for it. v2's Theorem 2′ does not apply: two releases on one pool no longer give an MSIS solution, because their right sides w₀ + W₁·u differ. So Barrier B, as worded in L22 §4, is a statement about one pre-published syndrome.
- The transition from the real game to this simulator follows Ringtail's s,5–s,16 per pool: guess the released query, Hint-RLWE on the columns of W₁, trapdoor, re-order, un-guess. I did not write it out.

### 3.3 Toy check

[RAN `sage -python scripts/sim_toy.py 200`; d = 16, q ≈ 2^40, d̄ = 2; a BKZ-reduced basis stands in for each trapdoor, which is possible only because the toy has no security]

- Three identities released on one simulated pool: the relation with W, the public challenge and the key equation hold for each, and the three challenges differ. A single-column simulator could do this for one guessed identity only.
- 200 real and 200 simulated releases, standard deviation per coefficient as log₂ (real / simulated): u 15.59 / 15.55, x_id 22.05 / 22.07, c0 6.21 / 6.23, c1 30.21 / 30.21, z0 23.93 / 23.99, z1 23.99 / 24.02. Maxima agree to within 0.2.
- 1.46 identity-trapdoor draws per release.

This checks the algebra and the widths. It is not evidence of indistinguishability.

---

## 4. What is not proved

### 4.1 One hint per hash query

- The simulator of §3.2 consumes a hint at **query** time, because u commits it to the mask before it knows whether that identity will be released. So the Hint-RLWE instance for b carries Q_H hints, where Q_H is the number of oracle queries.
- Ringtail has exactly this: its second Hint-LWE instance is parametrised by Q_u, and the paper sets Q_u = Q, calling the difference "an artifact of the security proof" [READ lines 1678–1697].
- For C1 the hint bound enters the mask as √Q. Q = 2^36 releases is what v2's parameters carry. Q_H = 2^64 would add 14 bits to the mask and to q. [INFERRED arithmetic]
- An unreleased query reveals only (u, x_id), which are functions of the challenge and of the commitment m₀ + a·m₁, not of s. So I believe the count that matters is the number of releases. Proving it is a selective-opening question for RLWE commitments, and I do not know a proof. v2 does not have this problem: its simulator takes a hint when the height is decided.

### 4.2 The adversary chooses among public challenges

- In v2 nobody can compute w for a candidate identity before the decision, because p3 is secret. v2's proof uses this: "that does not bias c_i".
- In C1″ (and C1′) c0 is public for every candidate identity. A corrupt proposer can try 2^g block contents and keep the one whose c0 is largest at a chosen embedding ζ₀. |c0(ζ₀)|² is about g·ln 2 times its mean for the best of 2^g. Summed over releases, the hint bound grows by that factor for the heights it controls. [INFERRED]
- At g = 64: ×44, which is +2.7 bits of mask, or a release budget of 2^30.5 instead of 2^36 with nothing else changed (48 years at one release per second). [RAN `scripts/params.py`, the "grinding" line]
- This is a property of the scheme, not of the proof. Slot-bound identities do not have it.

### 4.3 Width of the gadget sampler

The widths in §5 use σ_g = √(b² + 1)·η for the gadget lattice, the Gram–Schmidt bound of 2011/501 for any modulus [READ lines 1130–1152 of 3,120], with a generic nearest-plane sampler. Ringtail's Theorem 2.8 quotes the fast sampler of 2017/308, which needs √(2b)·(2b + 1) instead [READ 2017/308 lines 955–975]. The simulator only has to run in polynomial time, so the smaller width should be admissible. With the larger one the d̄ = 5 variant would need about 3 more bits of mask and the d̄ = 10 variant none. [INFERRED]

---

## 5. Parameters and measurements

### 5.1 Parameter change

[RAN `python3 -I scripts/params.py`, output `out/params.out`; formulas and sources are in the script's header]

| Variant (trapdoor in the proof) | d̄ | log₂ σ_u | preimage error | wide mask needed (fresh, log₂) | change to σ_p,deal | worst-case noise (log₂; q/4 = 59) |
|---|---|---|---|---|---|---|
| v2 | — | — | — | 36.39 | — | 57.40 |
| **G5**: approximate gadget, b = 2^11, 3 of 6 entries cut | 5 | 21.65 | 2^34.2 | 36.42 | **+0.03 bits** | 57.54 |
| **G6**: approximate gadget, b = 2^9, 3 of 7 cut | 6 | 19.76 | 2^28.2 | 36.39 | none | 57.44 |
| **G10**: exact gadget, b = 2^8 (Ringtail's shape) | 10 | 19.07 | 0 | 36.39 | none | 57.44 |
| approximate gadget, b = 2^15.25, 2 of 4 cut | 4 | 25.74 | 2^31.7 | 36.47 | +0.08 bits | 58.84 |
| Ringtail's 128-bit row carried over | 48 | 27.20 | 0 | 39.03 | +2.64 bits | 62.84 (does not fit) |

- The wide mask has two jobs in two different hybrids: hiding P_fresh·u (floor 2^10.8·σ_u at d̄ = 5) and hiding c0·s over the release budget (2^36.39 at Q = 2^36). The requirement is the larger of the two, not the sum. For d̄ ≤ 10 the second dominates, so **q, β, M and the ciphertext moduli do not move**.
- New widths: σ_E,deal = 9.95 for the narrow pairs; σ_x = 2^31.89 for x_id (v2's bound for p3, without the V3S factor). The p3 dealing at 2^32.7 is gone.
- ν_u2 goes from 5 to 13: z3 = x_id is a hash output of honest width, where v2 had to budget for a dealt p3 at the V3S slack (worst case 2^46.6). The ciphertext header shrinks from 74,400 to 70,304 B. [RAN: decryption succeeds; measured noise below]
- The hardness instances are v2's: RLWE at (4096, 2^61, σ = 3.147) for the columns of W₁ and for the trapdoor's pseudorandomness is the instance v2 estimates for its key (222.8 bits Core-SVP, quoted in `docs/c1/v2/params.md`). B_z is 2^54.65 against v2's 2^54.54. **I ran no estimator.** [INFERRED]
- §4.2 is not in the table. With it: budget 2^30.5, or +2.7 bits.
- The script also has rows for NTRU-type trapdoors (d̄ = 2 or 3). I found no source for such a trapdoor on a 1×3 matrix at this degree and did not vet them. If one exists, C1″ costs 1.3× to 1.8× v2 in total.

### 5.2 Measured at real parameters

[RAN `sh scripts/measure_all.sh`; outputs `out/measure-*.out`. Built against `crates/pqtr-c1` at commit `4f280da` (v2 with its audit fixes: a Prep committee of 2f+1 = 67 dealers). Run on a 24-thread Linux build machine that was itself busy (load 25–40), so times are upper estimates and only their ratios mean much; bytes are exact. An earlier run on the 34-dealer committee gave the same bytes per dealer to within 32 B.]

| | C1 v2 Prep | C1″ G5 | C1″ G6 | C1″ G10 | 48 columns (1 dealing, 8 receivers) |
|---|---|---|---|---|---|
| Header per dealer (B) | 202,570 | 401,738 | 401,738 | 600,906 | 2,493,002 |
| Envelope per dealer per validator (B) | 100,383 | 387,849 | 450,313 | 706,547 | 3,140,770 |
| Received per validator per pool | 19.36 MiB | 50.45 MiB | 54.44 MiB | 83.54 MiB | 359.98 MiB |
| Dealing CPU per dealer | 0.58 s | 1.96–2.06 s | 2.48 s | 3.77 s | 16.5 s |
| Check one dealing (one validator) | ≤ 16.6 ms | ≤ 57–67 ms | ≤ 82 ms | ≤ 112 ms | ≤ 575 ms |
| Pool state per validator (B) | 93,696 | 374,784 | 437,248 | 687,104 | 3,060,736 |
| Syndrome share, once per pool (B) | — | 187,392 | 218,624 | 343,552 | 1,530,368 |

- Two thirds of v2's Prep traffic is V3S proofs.
- `pqtr-c1`'s V3S challenge supports at most 16,384 coordinates per block, which is two narrow pairs at d = 4096. So the prototype deals the narrow pairs in blocks of two, each with its own 99.6 kB proof. With one proof for all narrow pairs, G5's dealing would be 37.3 MiB (1.93×) and its total 2.0× v2. [INFERRED arithmetic in `params.py`]
- A dealer and a checker each do about 3.5 times v2's work at d̄ = 5.

Release of one identity, G5 [RAN, same run and the `--worst-dealers` run]:

| Step | Measured |
|---|---|
| Certify W (84 shares present, 17 of them wrong, 16 validators silent) | 0.54–0.58 s |
| Hash to (u, x_id), cap check, w_id, Decomp | 210–244 ms |
| One validator's release share, after that | 3.7–3.8 ms |
| Release message | 31,232 B + 3,309 B signature |
| Combine (84 shares, 17 wrong) | 97–100 ms |
| Decrypt | 12.5–13.5 ms, correct |
| Key norm, honest dealers | 2^53.20 (B_z = 2^54.65) |
| Decryption noise, honest dealers, 65,536 coefficients | max 2^56.03, rms 2^54.36; q/4 = 2^59 |
| Same, plus one extra dealing at 680 times the honest widths | key norm 2^53.61; max 2^56.22 |

- The hashing step is the new CPU cost: about 25,000 wide discrete Gaussians per release per validator, roughly 17 decryptions' worth on this machine.
- The "680 times" run stands in for 33 malicious dealers at V3S slack 20.6. Its extra perturbation is random, not lined up with u, so it is a sanity check. The worst case is the bound in §5.1.
- Toy size (degree 256, n = 7, f = 2): `out/measure-toy-n7-g5.out`, and four tests [RAN `cargo test --release --lib -- c1nm`: 4 passed, at `4f280da`].

### 5.3 Certifying W

- Built: after the qualified set is fixed, every validator broadcasts its share of the 1 + d̄ syndromes, and W is decoded with v2's agreement rule. It needs no synchrony beyond v2's. It costs each validator n·((1 + d̄)·31,232 + 3,309) B of inbound traffic per pool: 18.2 MiB for G5. [RAN for correctness; traffic INFERRED]
- Not built, and **not compatible with the proof sketch as it stands**: each dealer publishes the syndromes of its own dealing in its header, with a fingerprint polynomial that every receiver checks at its own point (the mechanism of `docs/c1/v2-2f/design.md` §4.2 for b_j). That would cost 67·(1 + d̄)·31,232 B = 12.0 MiB for G5. But then an honest dealer's syndromes are public before anyone knows which honest dealers qualify, and the simulator would have to put the trapdoor into one of them in advance. A trapdoor secret shared by all honest dealers does not work: without a fresh error per dealer two of their matrices reveal it by linear algebra. This option needs a Prep in which every honest dealer is certain to qualify. [INFERRED]

---

## 6. Forks

Two identities on one pool give two different u. Subtracting two releases removes the wide perturbation:

Σ_j (u_j − u′_j)·p1⁽ʲ⁾ + (c0 − c0′)·s = z1 − z1′.

This holds over the integers, since every term is far below q. Each extra identity gives one such ring equation in the d̄ + 1 short unknowns (p1⁽¹⁾..p1⁽ᵈ̄⁾, s).

| Identities released on one pool | What the adversary has | Status |
|---|---|---|
| 1 | a normal release | covered by the sketch of §3 |
| 2 … d̄ − 1 (d̄ − 2 at d̄ = 10) | fewer equations than unknowns by at least 3 (4 at d̄ = 10) | lattice problem; crude estimate above plain RLWE [RAN `scripts/forks.py`] |
| d̄ (and d̄ − 1 at d̄ = 10) | short by 2 (or 3) | crude estimate **below 128 bits**: 2^93 at d̄ = 5, 2^72 at d̄ = 6, 2^119 and 2^25 at d̄ = 10 |
| d̄ + 1 | short by 1 | rank-1 solution module; the short solution should fall to rounding [INFERRED, not run] |
| d̄ + 2 | square system | **s by linear algebra** [RAN: test `c1nm_d_bar_plus_two_releases_on_one_pool_give_s_by_linear_algebra`; at real size 7 identities for G5, 8 for G6, 12 for G10, in 2 to 6 seconds] |

- For comparison, v2 and C1′ lose s to **two** identities on one pool.
- The estimate in `forks.py` is the primal attack on the lattice cut out by the exact equations, with the RLWE relations added, under the geometric-series assumption. It ignores ring structure and other attack families. It is a first look.
- There is no proof for two identities. The difference of two releases is a hint with no fresh mask, so Hint-MLWE does not apply.
- **At t = f+1 this does not matter**: a coalition that can fork already holds s (v2 spec §0 #6).
- **At t = 2f+1 it matters, and it changes the weighing in `docs/c1/v2-2f/design.md` §4.9.** That section assumes 48 columns and notes that 34 forks stay below d̄ + 2 = 50. With the cheap variants, 7 to 12 forks give s. Tolerating 34 forks needs about 40 columns [RAN `forks.py`: at 48 columns the estimate holds up to 40 identities], which costs about 17.6× v2's traffic at degree f. So at 2f+1 the two benefits of C1″ trade against each other: one message is cheap, fork tolerance costs one column per fork.

---

## 7. C1″ against v2 for content identities

| | C1 v2 | C1″ (G5) |
|---|---|---|
| Messages after the decision | 2 (ω, then ζ once 2f+1 ω agree) | 1 |
| Latency | decision + 2 delays, or the decision of h+1 | decision + 1 delay |
| Bytes sent after the decision | 100,314 | 34,541 |
| Work before the decision, received per pool | 19.36 MiB | 68.6 MiB as built; 55.5 MiB with one V3S proof for the narrow pairs |
| Validator CPU per release | milliseconds | about 0.2 s (17 decryptions' worth) |
| Ciphertext header | 74,400 B | 70,304 B |
| Modulus | 2^61 | 2^61 |
| Release budget | 2^36 | 2^36 if candidates are not searched; 2^30.5 against a searching proposer |
| Secrecy argument | Theorem 1, sketched and audited | sketch with two proof trapdoors; hint count open (§4.1) |
| Two identities on one pool | s is lost | not known to be lost below d̄ identities; lost at d̄ + 2 |
| Pre-decision synchrony | Prep | Prep, plus certification of W |

For identities that are a function of the slot, L22 §3.1 already gives one message at no cost, and C1″ adds nothing.

---

## 8. Open, in the order I would take them

1. **§4.1.** Either a proof that unreleased oracle queries cost no hint, or a decision to adopt Ringtail's convention with the argument written down. Everything else is engineering.
2. **Write the hybrids of §3.2 out**, including the rejection step on c1 at the edges of the Decomp range and the exact smoothing conditions for the approximate preimage (2019/1029 was read only as far as the theorem statements).
3. **§4.2.** Decide between the smaller budget and the wider mask, or find a way to hide c0 until the decision without a second message.
4. **§4.3.** Confirm the gadget width for a prime modulus.
5. **Run the lattice estimator** on the fork lattices of §6 and on the instances of §5.1.
6. **A V3S challenge over 40,960 coordinates** would bring the dealing to 1.9× and the total to 2.0× v2. Per-dealer syndromes (§5.3) would take it to 1.8×, if the proof can be made to fit them.
7. **An NTRU-type trapdoor for a 1×3 matrix** would bring d̄ to 2 or 3.

## 9. What I read and did not

**Read** (lines of the extracted text):
- 2024/1113 (Ringtail): 400–730, 930–1830, 2465–3225 of 3,925.
- 2019/1029 (approximate trapdoors): 986–1200, 2540–2646 of 2,646.
- 2011/501: 1130–1160 of 3,120. 2017/308: 955–975 of 1,704. 2024/959: 900–935 of 5,509. 2023/623: 660–690 of 3,719.
- negatives-revisited report §0, §6, §7, §8.1, §10; L22 report §3 table, §3.1, §4.
- `docs/c1/v2/spec.md`, `theorem.md`, `params.md` in full; `docs/c1/v2-2f/design.md` §0–§4.3 and §4.9; `docs/reports/pqtr-c1-v2.md` measurement tables.
- `crates/pqtr-c1`: `ring.rs`, `params.rs`, `msg.rs` in full; the parts of `ibe.rs`, `dealing.rs`, `v3s.rs`, `shamir.rs`, `gauss.rs`, `field.rs` that the prototype calls.

**Not read:** Ringtail's Algorithms 3–11; the proofs in 2019/1029; MuSig-L; `docs/c1/scripts/ESTIMATES.md`; the perfect-hint literature that `forks.py` imitates from memory.

**Not done:** no proof; no lattice-estimator run; no malicious dealers in the runs; no DKG; no measurement at degree 2f.

## Files

- `src/lib.rs`: the prototype. `src/tests.rs`: four toy-size tests. `src/bin/c1nm_measure.rs`: measurements.
- `scripts/measure_all.sh`: the measurement runs. `scripts/params.py`: parameters and byte counts. `scripts/sim_toy.py`: the simulator at toy size (needs SageMath). `scripts/forks.py`: fork estimates.
- `out/`: outputs of all of the above.

Rerun:
```
cargo test --release --lib -- c1nm
sh scripts/measure_all.sh        # prints every measurement; split at the "====" lines into out/
python3 -I scripts/params.py
python3 -I scripts/forks.py
sage -python scripts/sim_toy.py 200
```
