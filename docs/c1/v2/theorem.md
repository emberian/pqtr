# C1 v2 — security game, theorems, proof sketches

Companion to `spec.md` (Profile R: t = f+1, rank 1 over d = 4096, Pre and Rel after decision).
Tags: [READ] source and location; [RAN]; [INFERRED].
Primary sources:
- 2026/021 = Boudgoust–del Pino–Lapiha–Prest;
- ENP24 = 2024/959;
- KLSS23 = 2023/623;
- 1585 = Hwang et al. 2026/1585;
- 1958 = Lapiha–Prest 2025/1958.

All are in the local IACR mirror (`IACR-eprint-mirror/YEAR/NUMBER.pdf`) and in paperbin.

## 1. Game G-ID-CPA-R (models certificates and one release per pool)

Parameters: n ≥ 3f+1, t = f+1, Q (number of released heights), and random-oracle query budgets.

1. **Corruption (static).** A names C ⊂ [n] with |C| ≤ f. A controls C completely and the network subject to partial synchrony.
2. **DKG.** Run spec §4 with A playing C. A sees every broadcast, its own channels, and the state of C.
3. **Prep.** For each height h, Prep(π(h)) runs as in spec §5 with A playing C ∩ V_π. A also schedules the session: it decides which headers, complaints and answers of honest validators make the transcript and which private ciphertexts arrive. The pool exists iff the transcript qualifies ≥ f+1 dealers.
4. **Consensus abstraction.**
   - Oracle Decide(h, X): A may call it at most once per h, for any outcome X of its choice.
   - It records the decision (h, X) and gives A a decision certificate DC_h: 2f+1 consensus signatures, the honest ones produced by the challenger.
   - No other DC_h exists. Consensus signatures bind (chain_id, epoch, roster), so certificates of other chains or epochs are not DC_h. Within one, this is the consensus safety of Tendermint for |C| ≤ f, which in the real protocol rests on unforgeability of the consensus signatures (absorbed into Adv^SIG) [INFERRED; composition assumption, stated explicitly].
   - Letting A choose X is the strongest abstraction of a Byzantine proposer plus network control.
5. **Honest post-decision behaviour.** After Decide(h, X), with id_h = (chain, epoch, h, X):
   - every honest validator sends PreMsg(h) as in spec §7;
   - once a WC_h exists, it sends RelMsg(h) as in spec §8;
   - A sees all of these. Honest validators never send ω or ζ for an identity that was not decided.
6. **Challenge.** A outputs id* = (chain, epoch, h*, X*) and equal-length M_0, M_1, and receives Enc(mpk, id*, M_b). It may keep querying.
7. **Restriction.** Decide(h*, X*) is never called. Decide(h*, X) for X ≠ X* is allowed, and is the normal case.
8. A outputs b′. Adv := |Pr[b′ = b] − ½|.

Differences from v1's G-ID-CPA [READ v1 defs §3.1] [INFERRED]:
- certificates are modelled, so at most one identity per pool is released;
- no honest party ever emits material for id*, so v1's "≤ t−1−|C| partial releases" clause is unnecessary;
- the adversary does not supply w; w is the honest W-certificate value.

## 2. Theorem 1 (secrecy, |C| ≤ f, static, ROM)

**Assumptions:**
- RLWE over R = Z[X]/(X^4096+1) with width σ0 (key) and σ_r (ciphertext);
- decisional NTRU over R with Falcon-type secrets (2026/021 Def. 1);
- a random-oracle model for H_a, H_t, H_id, H_R, G_fo;
- an IND-CPA pairwise channel (SKE);
- an EUF-CMA consensus/message signature;
- a key-committing AEAD.

**Conditions** (let ε = 2^{-128}; η(·) is the smoothing parameter):
- (C1, V3S leakage) ENP24 Lemma 1 decomposition [READ ENP24 l.733-760]:
  - (σ′_x)^{-2} = 2(σ_{x,deal}^{-2} + B_R·σ_{y,x}^{-2}) for x ∈ {s, p, p′};
  - B_R ≥ s₁(RᵀR) w.o.p. for the 384-row challenge;
  - each σ′_x ≥ √2·η_ε(Z^d).
- (C2, identity smoothing) σ′_{p′} ≥ 1.17·√q·η_ε(Z^{2d}) [READ 021 Eq. (28)].
- (C3, convolution) σ̃_p := (σ′_p² − σ′_{p′}²)^{1/2} and (σ′_{p′}/σ′_p)·σ̃_p ≥ η_ε(Z^d) [READ 021 Eq. (29), Lemma 5].
- (C4, Hint-RLWE) 1/σ0² = 2(1/σ_{s,hon}² + B_hint/σ̃_p²) with σ0 ≥ √2·η_ε(Z^d).
  - σ_{s,hon} = √(f+1)·σ′_s: at least f+1 honest DKG dealers, because |V_dkg| ≥ n−f and |C| ≤ f.
  - B_hint ≥ s₁(Σ_{i≤Q} M(c_i)ᵀM(c_i)) w.o.p., with c_i ~ Decomp₀(U(R_q)); ≈ Q·d·(2M+1)²/12·(1+o(1)) [READ ENP24 Thm 1, spectral form; KLSS23 Thm 1 uses the cruder Σ‖c_i‖₁²].
  - Note: 2026/021 Lemma 10 as printed has B_hint = Q·M²/12 without the factor d [READ 021 l.699-710]. We use the d-inclusive bound and flag the discrepancy (params.md §5).
- (C5, decryption correctness and FO) δ_dec ≤ 2^{-128} for honestly generated ciphertexts, and Q_G·δ_dec negligible. Dec includes the rounding-mean correction of spec §10; without it the rounding errors are not zero-mean and δ_dec is not bounded by the variance argument when dealers are malicious.

**Bound.** For every PPT A making Q_id queries to H_id, Q_G to G_fo, and Q_R to H_R:

```
Adv ≤ ε_setup + Q_id · [ (Q_id − 1)·Adv^NTRU + Adv^RLWE_{q,σ0}(2 samples)
                         + Adv^RLWE_{q,σ_r}(4 samples) + 12·Q·ε + 4ε ]
      + Q_G·2^{-256} + Adv^AEAD
ε_setup = (n+Q)·[ Q_R²·2^{-2κ+1} + Q_R·(p1 + p2) + n·Q_R·2^{-2κ} + 4ε ]
          + n²·Adv^SKE + n·Adv^SIG
```

- p1 and p2 are the V3S separation and large-norm-detection failure probabilities for 384 rows (ENP24 Thm 3 [READ ENP24 l.923-969]).
- The (n+Q) factor counts the dealings: n in the DKG and |V_π| ≤ n per height, so the honest count is (n + Q·(f+1)); we write (n+Q)·n loosely.
- The loss Q_id comes from guessing id*'s H_id query. It is not tight. The (Q_id − 1)·Adv^NTRU term is the same as 2026/021 Thm 2's (Q_Dec + Q_Hid)·Adv^NTRU [READ 021 l.1297-1315].

### Proof sketch

The parts found sound in the L20 audit are reused (marked R); the broken ones are fixed (marked F).

- **Hyb0.** The real game.
- **Hyb1** (signatures and channels; DKG and Prep extraction and Gaussian splitting) — F, restricted to |C| ≤ f.
  - Abort if A forges a consensus signature or a PreMsg/RelMsg signature. Then the only DC_h are those of Decide.
  - Replace honest-to-honest share ciphertexts with encryptions of 0 (SKE).
  - V3S soundness makes every accepted corrupt dealing consistent, with norm ≤ the V3S bound.
  - Because |C| ≤ f, the ≥ 2f+1 honest share-holders let the simulator interpolate every corrupt dealer's secret. This needs ≥ t = f+1 honest; v1 needed ≥ 2f+1 = t and claimed |C| ≤ 2f, which is why that claim failed (P0-2).
  - For each honest dealing, ENP24 Lemma 1 rewrites x | (R·x + y) as an exact Gaussian D_{c,√Σ0}. The convolution lemma (021 Lemma 5) splits it as x = x_known + x_fresh, with x_fresh ~ D_{σ′_x} independent of the whole transcript.
  - So s = s_known + s_hon with s_hon ~ D_{σ_{s,hon}} (sum of ≥ f+1 honest fresh parts), and, for each pool, p = p_known + p_fresh from one honest dealer h*. That h* exists is Lemma P below, not an assumption.
  - *Lemma P (an honest dealer in every pool).* For every schedule of the Prep session, a pool that exists has a qualified dealer outside C. Proof: a pool exists only if the transcript qualifies ≥ f+1 dealers (spec §5 step 3), and |C| ≤ f. ∎ No timing assumption enters. With the earlier rule (committee f+1, one qualified dealer enough) the lemma is false and s is recoverable from one release [RAN `c1v2_prep_pool_needs_an_honest_qualified_dealer`, mutation branch].
  - *Lemma S (the transcript opens no honest share).* For every schedule, the view of A in a dealing session is simulatable from the shares of C: the headers (V3S fragmentary knowledge), ciphertexts under keys A does not hold (SKE; answers are such ciphertexts), and `Open` complaints. An honest complainer opens an envelope only if it fails V3S.Verify, which for an honest dealer happens with probability 0; so every opened key K_{j→i} has j ∈ C, and A chose it. [INFERRED; RAN `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`.] The n²·Adv^SKE term of ε_setup counts these ciphertexts.
  - Loss: ε_setup.
- **Hyb2** (Shamir simulation from aggregates) — R. Every honest vk_i, ω_i and ζ_i is a degree-f evaluation determined by:
  - the aggregate at 0 (b; w_h; (z0, z1, z3)), and
  - the ≤ f points of C, extended to a virtual set C′ of size exactly f with uniform shares.

  There are no partial releases for id* to handle: honest parties never emit for undecided identities (game item 5). This rewrite is exact.
- **Hyb3** (guess id*; trapdoored identity blocks) — R.
  - Guess which H_id query is id*; abort with a random bit on a wrong guess.
  - Program every other h_id as an NTRU public key with trapdoor T_id, ‖T_id‖_GS ≤ 1.17·√q [READ 021 Hyb2 l.1364-1374].
  - Loss: Q_id (multiplicative) and (Q_id − 1)·Adv^NTRU.
- **Hyb4** (decouple the syndrome from the hint masks) — R, now applied under its true precondition.
  - For each decided height h with id_h ≠ id*, exactly one identity is ever bound to pool π(h). This is game item 4 together with spec §7. It is the precondition v1 lacked.
  - At Pre time: sample w_fresh ← U(R_q) and set w_h = w_known + w_fresh, with no masks sampled yet.
  - At Rel time:
    - (c0, c1) = Decomp(t − w_h);
    - sample p̃0 ← D_{σ̃_p}, p1 ← D_{σ′_p};
    - set z̃0 = p̃0 + s′_hon·c0 and z̃1 = p1 + s_hon·c0;
    - set y = w_fresh − (z̃0 + a·z̃1 − (β − b − b_known)·c0);
    - sample (x, p3) ← SamplePre([1 | h_id], T_id, y, σ′_{p′});
    - output z0 = known + z̃0 + x, z1 = known + z̃1, z3 = known + p3.
  - Justification (all [READ 021]):
    - for each fixed (p̃0, p1), x + h_id·p3 is within 2ε of uniform, by Lemma 3 with σ′_{p′} ≥ ‖T_id‖_GS·η, using Lemma 1;
    - conditioned on that image, (x, p3) is D_{Λ^y}, by Lemma 4;
    - p̃0 + x ≈ D_{σ′_p}, by Lemma 5 with (C3).
  - So the joint distribution matches Hyb3 within 12ε per release. The identity F_id·z̄ = t holds by construction in this and every later hybrid, as v1's "crucial invariant" states [READ v1 proof:118-119].
- **Hyb5** (b → uniform via Hint-RLWE) — F: a single hybrid at rank 1, with non-adaptivity argued correctly.
  - The reduction receives (a, b′, {(c_i, (p̃0,i + c_i·s′, p1,i + c_i·s))}_{i≤Q}) from a Hint-RLWE challenger for x = (s′, s), with c_i ~ P_β i.i.d. [READ 021 Def. 11; KLSS23 Thm 1; ENP24 Thm 1].
  - It uses the i-th pair for the i-th decided height. It programs w_fresh,i := t − w_known,i − β·c_i − c1,i, with c1,i drawn from the conditional distribution of Decomp₁ given Decomp₀ = c_i. That is distributed exactly as Hyb4's uniform w_fresh.
  - A chooses which height to decide next, and with which outcome, after seeing earlier syndromes. That does not bias c_i, because each w_fresh,i is fresh.
  - Hyb4 never uses (s′_hon, s_hon) except inside the hints and in b = β − b_known − (a·s_hon + s′_hon).
  - Loss: Adv^RLWE_{q,σ0} + 4ε [READ 021 Lemma 10 / KLSS23 Thm 1 loss (d+m)·2ε, here ring dims 1+1].
- **Hyb6** (challenge) — F: no bit-dropped public key (ν_b = 0).
  - Now (a, b, h_{id*}, t) are uniform and independent of everything the simulator holds.
  - Replace G_fo(…, msg*) by fresh randomness (Q_G·2^{-256} for A ever querying msg*).
  - Apply RLWE_{σ_r} with 4 samples to (a·r + e0, b·r + e1, h*·r + e2, t·r + e′). The rounding applied to u1, u2, v is a public function of these samples. Then the AEAD key is uniform and hides b.
  - v1's version applied MLWE to B̂_full while the ciphertext used 2^{ν_b}·B̂, which is non-uniform (P2). Setting ν_b = 0 removes the gap.

## 3. Passive coalitions

- Theorem 1 covers honest-but-curious and bribed coalitions of size ≤ t − 1 = f, since passive behaviour is a special case of active.
- **There is no statement above f, because none is true for Profile R.** Any f+1 holders of ([s′]_i, [s]_i) interpolate (s′, s). They then sample identity keys for every identity with fresh perturbations, exactly as v1's `extract_identity_key_from_trapdoor` does [READ v1 bft.rs:558-606].
- So the silent-collusion (bribery) threshold is f+1. spec.md §1 and §11 discuss Profile Q.

## 4. Theorem 3 (robustness, guaranteed release, attribution)

Assume:
- |C| ≤ f and n ≥ 3f+1;
- the DKG runs under synchrony (ENP24 model); consensus and post-decision messages under partial synchrony;
- for each released h: the Prep session of π(h) closed with ≥ f+1 qualified dealers, and every honest validator holds a share of each of them (spec §6, "what release depends on in time"). Both hold if the session's rounds were synchronous. The second can fail under partial synchrony (IMPLEMENTATION_NOTES A7);
- the V3S norm bound holds for accepted dealings (IMPLEMENTATION_NOTES A1: the projection lemma's modulus condition is not met for the mask dealing);
- honest validators follow spec §4–§9;
- decryption failure is δ_dec.

Then, except with probability ε_sound + Adv^SIG + δ_dec, where ε_sound = (n + Q(f+1))·[Q_R²·2^{-2κ+1} + Q_R·(p1+p2)]:

1. **(mpk)** Exactly one degree-≤ f polynomial agrees with ≥ 2f+1 broadcast vk_i, and its constant term is the honest P_B(0). So b = β − (a·s + s′) for the s, s′ that the honest shares encode.
2. **(w)** For every decided h, once all honest PreMsg(h) are delivered, a WC_h exists, and every WC_h defines the same w_h = L_{id_h}·p_{π(h)}.
3. **(release)** Once all honest RelMsg(h) are delivered, every honest combiner's Comb outputs a z̄ with KeyValid(mpk, id_h, z̄) = 1. This holds whatever the corrupt validators send: nothing, garbage, or VerParity-preserving shifts. Dec(z̄, Enc(mpk, id_h, M)) = M for honestly generated ciphertexts.
4. **(attribution)** Every signed vk_j, ω_j(h) or ζ_j(h) that disagrees with the certified polynomial at α_j is publicly verifiable evidence that j deviated. No honest validator's signed value ever disagrees with it.

Proof sketch [INFERRED]:
- *Lemma A.* Among m points of which at most f are corrupt and the honest ones lie on a degree-≤ f polynomial P_h:
  - any degree-≤ f polynomial P with ≥ 2f+1 agreements has ≥ f+1 honest agreements, so P = P_h;
  - with all 2f+1 honest present, P_h has ≥ 2f+1 agreements;
  - Berlekamp–Welch over all m received points decodes whenever 2e + s ≤ m − (f+1). With e + s ≤ f and m = n − s, that is 2e + s ≤ 2f.
- Honest shares lie on degree-f polynomials, by V3S soundness for every accepted dealing (ε_sound) and linearity of vk, ω and ζ in the dealt shares.
- Item 3 also needs the true key to be short: ‖z̄‖₂ ≤ B_z, with B_z computed for worst-case malicious dealings within the V3S bound (params.md §3). It also needs 2B_z < q, so the decoded short key is the dealt one; equality is exact anyway, since decoding is exact.
- Item 4 follows from Lemma A, because the certified polynomial is the honest one.

v1's G-ROB assumed w = w_true and tolerated only 16 kernel-preserving errors at n = 100 [READ v1 defs:133-141]. Theorem 3 needs neither the assumption nor any VerParity property.

## 5. Theorem 2, corrected (black-box barrier for one-message C1′)

**Scheme C1′(v2-ring).**
- Prep(π) also publishes w^{01}_π = p0 + a·p1.
- After the decision, everyone derives x_id = Gauss(H3(π, id)) and w_id = w^{01}_π + h_id·x_id.
- Validators send one message ζ_i = ([p0]_i + [s′]_i·c0, [p1]_i + [s]_i·c0). There is no Pre.

**Algebra (sound; carried over).**
- Every valid key satisfies (⋆): z0 + a·z1 + (b − β)·c0 ≡ w^{01}_π (mod q) [READ v1 proof:152-160, rank-1 instance].
- Two valid releases (c0⁽¹⁾ ≠ c0⁽²⁾) on the same π give a nonzero vector (Δz0, Δz1, Δc0) of norm ≤ 2B_z in the kernel of [1 | a | b − β], i.e. an MSIS solution.

**Theorem 2′.** Let S be a black-box simulator. Given a uniform (a, b, t), it answers random-oracle queries (programmable), simulates Prep(π), and then answers one Release(π, id). Suppose that, for an identity drawn uniformly from any L identities whose H_id and H3 values were queried before Prep(π), it outputs a valid key with probability ε.

Then a meta-reduction M running in time L·T(S) + poly solves MSIS_{R,q,1,3,2B_z} on [1 | a | b − β] with probability at least

```
(L·ε − 1)/(L − 1) − δ_RO − L²·((2β+1)/q)^d .
```

With L = ⌈2/ε⌉ this is ≥ ε/2 − δ_RO − negl, so no such S has non-negligible ε.

*Proof.*
1. M fixes L identities and queries the oracles for them before Prep, which fixes y_b = h_{id_b}·x_{id_b}.
2. Except with probability L²·((2β+1)/q)^d (plus δ_RO for an S whose programmed outputs are not jointly close to uniform), all pairs satisfy ‖y_a − y_b‖∞ > β, so all L values of c0 are pairwise distinct.
3. M runs Prep once, saves the state st, then runs Release(id_b) from st with fresh coins for every b ∈ [L].
4. Let N be the number of valid outputs and s_b(st) the success probability on id_b. Then E[N | st] = Σ_b s_b(st) = L·ε(st). Since E[N] ≤ Pr[N ≥ 1] + (L−1)·Pr[N ≥ 2], we get Pr[N ≥ 2 | st] ≥ (L·ε(st) − 1)/(L − 1).
5. Averaging over st (the bound is linear in ε(st)) gives the claim. Two valid outputs give MSIS by (⋆). [INFERRED]

**Why v1's ε² bound was wrong.** A simulator that guesses b* ∈ [L] at Prep and pre-samples a key only for id_{b*} has ε = 1/L, yet two branches never both succeed. Theorem 2′ gives exactly 0 in that case (Lε − 1 = 0).

**Scope.**
- Theorem 2′ rules out simulators that keep (a, b) uniform. It does **not** rule out reductions that program a = H_a(ρ_a) with a trapdoor. Releases then become simulatable for many identities per pool, at the price of a non-standard "RLWE over a trapdoored a" step for the challenge.
- It gives no attack on C1′.
- It explains why v2 keeps a Pre step: w_id is revealed only after id is fixed, and h_id·p3 does not cancel from (⋆).
- In v2, Pre is a post-decision message. So the scheme sends two messages after decision (ω, then ζ), still with no pre-decision message. Whether ω and ζ can be merged is open.
