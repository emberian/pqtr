# C1 v2 — corrected specification (Profile R)

Status: design for implementation. It replaces `docs/c1/definitions_and_games.md` §1–2 for new code. The v1 documents are left unchanged.
Tags: [READ] source and location; [RAN] command and result; [INFERRED] our own reasoning.
This document was written by the auditor of v1 (the L20 audit, finding labels P0-1 … P2 below), after the audit.

## 0. What changed from v1, and why

| # | v1 | v2 | Reason (audit finding) |
|---|---|---|---|
| 1 | t = 2f+1 | **t = f+1** | Reed–Solomon (RS) radius ⌊(n−t)/2⌋ = f/2 < f broke three steps: the master public key, w, and the key (P0-1, P0-3). At t = f+1 the radius is f. |
| 2 | B̂ from the first t vk_i (code); RS "or complaints" (spec) | P_B accepted only when ≥ 2f+1 broadcast vk_i lie on one degree-f polynomial | One corrupt vk hijacked mpk [RAN `audit_dkg_single_corrupt_vk_hijacks_master_key`] |
| 3 | rank k = 8–10 over d = 256, k×k "ModNTRU" H₂(id) | **rank 1 over d = 4096**, ring NTRU h(id) ∈ R_q, as in 2026/021 at a larger degree | The k×k trapdoor in v1 had no source (P1-5). d = 2048 is too weak at the q the dealing slack forces (params.md §2) |
| 4 | ω on Prevote/Precommit per (h, view); Precommit "certifies H(w)" (circular) | **ω and ζ only after local decision**, one pool per height; w fixed by 2f+1 agreeing ω | Circularity (P1-1); erase-on-timeout vs Tendermint's commit rule (P1-2); L19 §2.1 |
| 5 | Unauthenticated `FinalityCert` | Decision certificate = 2f+1 consensus signatures; W-certificate = 2f+1 signed ω on one polynomial | [RAN `audit_commit_mode_release_accepts_unauthenticated_steered_cert`] (P1-3) |
| 6 | C1-Fork2 (8-bit shift) and fork claims | **Dropped.** No fork claims | At t = f+1, any f+1 colluders hold S anyway. Forks need f+1. Fork2 was broken [RAN `audit_fork2_shift_collision_grinding_recovers_s`] (P1-4) |
| 7 | VerParity as robustness | RS decoding at radius f, plus attribution after decoding. VerParity optional, an erasure pre-filter only | Kernel-preserving errors pass VerParity (P0-3) |
| 8 | V3S, 64 projections | **384 projections**, Fiat–Shamir bound to the session | ENP24 uses 256 for 2^{-128} per challenge; 64 is grindable (P1-6) |
| 9 | ν_b > 0 (bit-dropped public key) | **ν_b = 0** | The MLWE step was applied to B̂_full while encryption used the dropped B̂ (P2). At rank 1, b is a single ring element, so this costs 31 KB |
| 10 | Claimed |C| ≤ t−1 | Proved for |C| ≤ f, static, active | P0-2 |

### 0.1 Revision after the cold audit of the implementation (2026-12-21)

The audit of `crates/pqtr-c1` at `bffd646` (`c1v2-audit/audit.md`, findings P0-1, P1-1, P1-2 and P2) changed this document in the places listed here. Each change is in the code and has a regression test (`docs/reports/pqtr-c1-v2.md` §8).

| # | Before | Now | Finding |
|---|---|---|---|
| 11 | Prep committee of f+1; "at least one is honest"; qualified set fixed "by a decided block or 2f+1 acknowledgements" | **Committee of 2f+1; a pool exists only with ≥ f+1 qualified dealers; the qualified set is a function of the session's on-chain transcript** (§5) | P0-1: a pool whose one honest dealer missed the session held only corrupt masks, and its first release revealed s |
| 12 | Complaints "as ENP24" | Answers carry the committed ciphertext, never an opened share; a complaint that opens an envelope carries the envelope key, which the dealer's signed header commits to (§4 step 2; `usable.md` E4, E5 as built 2026-12-22; before, the dealer-signed pairwise key) | Needed for #11 to hold under any timing: nothing an honest dealer sent may become public because a message was late |
| 13 | ω "on local decision" | ω when the validator holds both the decision and the pool, whichever comes last (§7) | P1-2 |
| 14 | (unstated) | A message is verified before it is stored anywhere (§7) | P1-1: a junk-signed ω under an honest index blocked release |
| 15 | Consensus signatures on (h, r, id(v)) | Also on (chain_id, epoch, roster) (§6) | P2: a certificate from another chain or epoch verified |
| 16 | Dec decodes v − u·z | Dec first removes the mean of the rounding terms (§10) | Found while measuring the n = 2000 noise; the audit confirmed the fix |
| 17 | (unstated) | A profile is used only for the (n, f) it was derived for; each validator counts its releases against Q; the encryptor draws the KEM seed itself (§10, params.md) | P2 |

### 0.2 Revision with the written-out proof (2026-12-22)

| # | Before | Now | Reason |
|---|---|---|---|
| 18 | a, t from the dealers' committed salts | **a, t from the public label (chain_id, epoch, roster)**; no salt in the header, no reveal message (§4 step 1) | theorem.md §5; audit P2-8 |
| 19 | vk_i "broadcast" with no order stated | vk_i only after the DKG transcript has closed (§4 step 4) | theorem.md §5 |
| 20 | V3S norm from ENP24 Lemma 2 / 2026/1920 Lemma 4.1, outside its modulus range for the masks; B_R from a Gaussian-matrix formula | **Norm from a detection lemma whose modulus condition is q ≥ 40·b, with no dimension in it; B_R a proved bound**; `Setup::try_new` refuses a profile outside the range (theorem.md Lemmas D and R) | IMPLEMENTATION_NOTES A1, A2 |
| 22 | each validator counts its ζ against Q | **ζ only for pool indices below Q** (`Setup::pool_within_budget`) | a per-validator count lets the network spread the counts over (n − f)·Q heights, each of which gives a hint (theorem.md Lemma Q) |
| 21 | (C4) checked without the tail of the hint bound; (C2) written with 1.17·√q | σ_p,deal is the least width meeting (C4) with the tail; (C2) uses the bound γ_T = 1.24 that the reduction's trapdoor generator enforces | params.md §7 |

### 0.3 Revision after the referee's report and the design lane's finding (2026-12-22, later)

| # | Before | Now | Reason |
|---|---|---|---|
| 23 | ζ after DC_h and any W-certificate that verifies | **ζ only for a w whose digest n − f validators echoed; one echo per validator per pool** (§8) | A W-certificate needs only f+1 honest ω. If the honest holders of a pool hold shares that are not on one polynomial, two certificates with different w exist, and one honest ζ under each gives s. Run on the crate: `c1v2_shares_on_two_polynomials_release_under_one_w`. Until this change the only thing in the way was the dealing proof, which proves consistency for every schedule at n = 100 and has no such proof at n = 2000 (`REFEREE.md` §0, `small-dealing-proof.md` §2.5) |
| 24 | decoder combinations seeded by a hash of the signed messages | the seed also hashes a salt private to the decoding validator; evidence is checked on every column | a signer could try rows until one off the polynomial passed the three combinations, q⁻³ per try (`REFEREE.md` §0) |
| 25 | RelMsg and digest(w) without the pool | both carry the pool number | values of two pools are never compared |

### 0.4 Revision with the small dealing proof (2026-12-22, later still)

| # | Before | Now | Reason |
|---|---|---|---|
| 26 | A dealer publishes the 384 projection polynomials v(X) = R·x(X) + y(X) of each block; R = H_R(root) | **A dealer publishes, per dealing, t₁ masked combinations g of all committed coordinates, and per block the norm vector v₀ = R·x + y and four projected combinations u without their constant terms; γ = H_G(root), R = H_R(root, digest(g)), D = H_D(root, digest(g), v₀)** (§4 step 2) | With 384 polynomials, "all honest validators that accept hold shares of one polynomial" is proved for every schedule at n = 100 and has no proof at n ≥ 1000; the new proof gives it for every schedule and every n, with the polynomial fixed before R, and the header at n = 2000 falls from 3.97 MB to 268 kB (`small-dealing-proof.md` Theorem A and §10; its referee's report) |
| 27 | one Merkle tree and one proof per block | one tree per dealing over every block's shares and the mask shares; one family of masked combinations per dealing | the referee's item 8: sound when every challenge of the dealing follows the one root and the digest of g |

### 0.4 Revision with the chain rules (2026-12-22, `b87366f`)

The rules, their proofs and what the code does where the rules leave a choice are in `consistency-liveness.md` §2.7 to §2.9 and §2.7.1. This document states the protocol with them; the changes are:

| # | Before | Now | Reason |
|---|---|---|---|
| 26 | One pool per height, π(h) = h | Pools are made by numbered Prep sessions and **assigned to decided heights by the chain's state**, first come first served; a height whose key is not on chain T blocks after its assignment is given another pool (§3, §6) | A decided height whose pool one honest validator lacked, or that had no pool, was never released, and in the first case the adversary alone obtained its key (`consistency-liveness.md` §2.4, §2.5) |
| 27 | ζ only for pool indices below Q | The chain makes at most Q assignments under one master key; a validator sends ω and ζ only on an assigned pool | With several pools per height an index bounds nothing |
| 28 | A posted key is accepted on `KeyValid` by whoever receives it | **The first valid `Done(h, key)` in a decided block is the key of id_h** (§9) | Two attempts give two valid keys for one identity, and two holders of different valid keys can disagree on accept or reject (`consistency-liveness.md` Theorem K2) |
| 29 | A Prep session "closes at a fixed point of the chain" | Four rounds of R blocks; the record is computed at block o + 4R and never changes (§5) | The rule that makes the record a function of the decided blocks |
| 30 | A share missing at the close is missing for good | The dealer sends the committed envelope again on request (§5) | A pool that is unusable only because an honest dealer's envelope was late needs no second pool |
| 31 | Slot-bound mode: ω when the pool is dealt, ζ the only message after the decision | Slot identities change the identity function only; ω, echo and ζ follow the decision as for any identity (§6) | ω before the decision needs a pool bound to a height before the height is decided; #26 binds at the decision |

## 1. Threshold decision: t = f+1, and what it buys and costs

Setting: n ≥ 3f+1 validators, at most f Byzantine (the consensus bound). The sharing degree is t−1 = f.

**Why f+1.** For any sharing with errors at up to f positions among n = 3f+1 points, two degree-(t−1) polynomials can each agree with 2f+1 points only if t−1 ≥ f+1 [INFERRED; L12 §2.1 gives the same fact for degree 2f, READ]. So:
- for t ≤ f+1, "2f+1 points on one polynomial" certifies the true polynomial: at least f+1 of those points are honest and determine it;
- for t ≥ f+2, no rule based only on agreement can resolve f errors.

Without per-share verification, f+1 is the largest robust threshold [INFERRED].
- v1's t = 2f+1 had no affordable per-share verification for ω (ω is linear in pool shares with an identity-dependent map) or for ζ (ζ contains the long-term [S]_i·c0). L12 notes that its own commit-and-fingerprint Route F "does not carry to … C1" [READ L12 §3.2, last bullet].

**Secrecy against coalitions.**
- Active, static |C| ≤ f: secure (theorem.md Theorem 1).
- Passive (honest-but-curious, bribed, or compromised key storage), up to t−1 = f: covered by the same theorem.
- Any f+1 validators who pool their long-term shares reconstruct the master trapdoor S. That is a silent, total, permanent break of every past and future ciphertext under this mpk.
  - This is the same collusion level as threshold ML-KEM with L9's degree-f generation (L12 §4.2 rung G0) [READ].
  - It is **below L19's recommendation** of release at the finalization quorum 2f+1 for bribery cost [READ L19 §6 item 2].
  - Mitigations that are in scope:
    - epoch re-keying (a new DKG every E heights bounds the loss to one epoch);
    - proactive resharing of S without changing mpk (degree-f resharing is linear; not specified here);
    - value caps per epoch.
- **Profile Q (t = 2f+1) is not specified as secure here.** §11 lists what would make it work.

## 2. Algebra

- R = Z[X]/(X^d + 1), d = 4096. Prime q ≡ 1 (mod 2d), q < 2^62 (params.md §3: q ≈ 2^61). R_q = R/qR.
- Decomp_β : Z_q → Z×Z as in v1 [READ defs §2]: c = β·c0 + c1, |c1| ≤ β/2, |c0| ≤ M := ⌈(q−1)/(2β)⌉. Applied coefficient-wise.
- Random oracles, domain-separated: H_a (a ∈ R_q from a seed), H_t (t ∈ R_q), H_id (id ↦ h_id ∈ R_q), G_fo, H_R (V3S challenge matrices).
- Trapdoor shape (2026/021 Eq. (6) [READ 021 §3]):
  - A = [1 | a | b] ∈ R_q^{1×3}, with b = β − (a·s + s′), s, s′ ∈ R;
  - s̃ = (s′, s, 1)ᵀ, so A·s̃ = β;
  - F_id = [1 | a | b | h_id].
- **Identity block trapdoor.** In the proof only, h_id for id ≠ id* is a ring-NTRU public key g·f^{-1} with a Falcon-style basis T_id of Λ⊥([1 | h_id]), ‖T_id‖_GS ≤ 1.17·√q.
  - This is 2026/021 Lemma 6 / Def. 1 [READ 021 l.351-372], instantiated at degree 4096.
  - The NTRUSolve completion is the standard field-norm recursion. Falcon specifies it for n ≤ 1024; the recursion is degree-generic [INFERRED]. It is needed only by the security reduction, never by the protocol, so the implementer does not have to build it. A test vector at d = 4096 is still requested (tests.md R-12) to show the reduction's object exists.

## 3. Roles and phases

| Phase | When | Who | Messages |
|---|---|---|---|
| DKG | once per epoch, synchronous (ENP24's model) | all n | V3S dealings, complaints, vk_i |
| Prep(π) | in sessions the chain opens, numbered π = 0, 1, 2, …, so that W pools are ready; four rounds of R blocks | committee V_π, 2f+1 distinct validators | V3S dealings of p_π (the header on chain, the envelopes in private), complaints and answers on chain; the qualified set is a function of the decided blocks |
| Consensus for h | unchanged Tendermint | all | proposals, votes, decision certificate DC_h |
| Pre(h) | after local decision of h and of the block that assigns h a pool | every validator | signed ω_i(h) on that pool |
| W-cert(h) | when 2f+1 consistent ω(h) are seen | anyone | none (derived) |
| Echo(h) | on the first W-cert(h) a validator verifies | every validator | signed digest(w), once per pool |
| Rel(h) | after DC_h, a W-cert(h) and n − f echoes of its digest | every validator | signed ζ_i(h) |
| Comb(h) | anyone | — | none (derived) |
| Done(h) | a later block | one validator that holds a key | the key of id_h, on chain |

**Pool assignment: by the chain's state.** The chain's state is a deterministic function of the decided blocks (`chain::ChainState`); every validator computes it from the blocks it has decided, so two validators at the same height hold the same state. It keeps: the open Prep sessions with their transcripts; the queue `ready` of pools whose session has closed; the queue `demand` of pairs (height, attempt); the assignment map; the count `used` of assignments under the master key; the set `done` of heights whose key is on chain.
- Block h puts (h, 1) into `demand`. While both queues are non-empty and `used` < Q, the head of `ready` is assigned to the head of `demand` and `used` grows by one. A pool is assigned once.
- A height that is not in `done` T blocks after its latest assignment puts its next attempt into `demand`.
- The chain opens sessions, at most m per block, while fewer than W + |`demand`| pools are open or ready, and none that could not be assigned before `used` reaches Q.
- Rounds of consensus do not consume pools. A pool is never bound to a round, so view changes neither burn pools nor create late-commit hazards (§6).
- A validator without the master public key cannot evaluate the state (it judges `Done` with `KeyValid`) and sends nothing that depends on it.
Parameters: R (blocks per round of a session), W, m, T, and the retransmission interval ρ. They must be set from the deployment's delivery and inclusion bounds: a round must outlast delivery plus inclusion, and W ≥ 4R + 1 keeps a pool ready at every block in the steady state.

## 4. DKG (per epoch)

1. **Seeds.** ρ = H(chain_id, epoch, roster digest); ρ_a and ρ_t are derived from ρ; a = H_a(ρ_a), t = H_t(ρ_t). They are public and fixed before any dealing, and no DKG message enters them (`validator::public_seeds`).
   - Until 2026-12-22 the seeds were a hash of salts that the qualified dealers committed and revealed (ENP24's pattern, Alg. 7–9). A corrupt dealer then chose among up to 3^f seeds after the honest dealings were on the channel, the reduction of Theorem 1 had no fixed a to embed its challenge in, and an honest validator that saw a different set of reveals published its vk under another a, which gives its share away (theorem.md §5).
2. **Dealing.** Each dealer j samples s_j, s′_j ← D_{R, σ_s,deal} and deals degree-f Shamir shares at nonzero points α_i, with a dealing proof (`small-dealing-proof.md` §1 and §10; `v3s.rs`). A dealing has one or more *blocks*, each a short vector x_b ∈ Z_q^{N_b} with its own width (the DKG has one, (s′, s), N = 2d).
   - **Commit.** For each block a blinding vector y_b ← D_{Z^k, σ_y,b}, k = l_V3S = 384; t₁ uniform masks μ. Every coordinate of every x_b, y_b and of μ is shared at degree f. Leaf i = H("c1v3/leaf", session, j, i, salt_i, the shares of validator i); h is the root of the tree of the n leaves. Write z for the M = Σ_b (N_b + k) coordinates (x_0 ‖ y_0 ‖ x_1 ‖ y_1 ‖ …).
   - **t₁** is the least t with C(n−1, f+2)·M^t·2^192 ≤ q^t, computed in integers by every validator (`v3s::masked_combinations`): 6 at n = 100 and 42 at n = 2000 (P-R4096-N2000), for the DKG and for Prep.
   - **Masked combinations.** T = H("c1v3/dealing", session domain, session, j, n, q, k, f, t₁, t₂, (N_b)_b, h); γ ∈ Z_q^{t₁} from T. For c ≤ t₁: g_c(X) = μ_c(X) + Σ_{l=1..M} γ_c^l·z_l(X), all f+1 coefficients published.
   - **Norm vectors.** For each block R_b ∈ {−1, 0, 1}^{k×N_b} from H("c1v3/H_R", T, H("c1v3/g", g), b), entries 0 with probability ½; v₀,b = R_b·x_b + y_b. An honest dealer whose ‖v₀,b‖₂ exceeds B′_b for some block deals again from the start with fresh y, μ, coefficients and salts.
   - **Projected combinations.** D_b ∈ Z_q^{t₂×k}, t₂ = 4, from H("c1v3/H_D", T, H(g), b, v₀,b). For c ≤ t₂: u_{b,c}(X) = D_{b,c}·(R_b·x_b(X) + y_b(X)); its coefficients of X¹ … X^f are published and its constant term is not.
   - **Header.** (session, j, h, g, (v₀,b, u_b)_b, root of the envelope tree), signed. Public check, by anyone: lengths, every element below q, ‖v₀,b‖₂ ≤ B′_b for every block (ENP24 Alg. 2's norm bound).
   - **Receiver i's check**, on the opening in its committed envelope: lengths and ranges; leaf i is under h; (b) μ_{c,i} + Σ_l γ_c^l·z_{i,l} = g_c(α_i) for every c ≤ t₁; (c) D_{b,c}·(R_b·x_{b,i} + y_{b,i}) = D_{b,c}·v₀,b + Σ_{l=1..f} u_{b,c,l}·α_i^l for every block and c ≤ t₂.
   - **What it proves** (`small-dealing-proof.md` Theorem A): for every schedule, all honest validators that ever accept under one header hold shares of one polynomial of degree ≤ f, fixed by (h, g) before any R_b; v₀,b is its projection; and its secret in block b has norm below B′_b/√41.80, except with probability Q²/2^255 + Q·(2^-191 + q⁻⁴) for Q hash queries.
   - The norm bound is as in ENP24 Alg. 2.
   - **Dealing transcript.** The public messages of a dealing session (headers, complaints, answers) are its transcript; the session closes at a fixed point of the chain and the qualified set is a function of the transcript alone.
     - Dealer j publishes a signed header: the V3S proofs and a Merkle root over the ciphertexts for each validator. It sends validator i its ciphertext privately, sealed with the hash-based DEM under the envelope key k_{σ,j,i} = H("c1a/ske", K^{(σ)}_{j→i}, σ, j, i), where K^{(σ)} is the state of the pair's ratchet at the session (K^{(σ+1)} = H("c1a/ratchet", K^{(σ)}) from the pairwise root of the epoch); the header commits to H("c1a/kc", k_{σ,j,i}) for every i, and the dealer erases its ratchet states of the session when its answer round is over (`usable.md` E2 to E5, as built 2026-12-22; the setup signature over pairwise keys of ENP24 §5 is no longer used). A receiver whose key misses the commitment files `KeyMismatch` in round 2; the dealer answers in round 3 by publishing that envelope key, and an unanswered `KeyMismatch` disqualifies it.
     - `Missing` complaint: i says it has no committed ciphertext from j. j answers by publishing **the committed ciphertext** (not the share). No valid answer in the transcript: j is not qualified.
     - `Open` complaint: i publishes the committed ciphertext, K_{j→i} and j's signature on it; everyone decrypts and runs V3S.Verify. If the check fails, j is not qualified and the complaint is signed evidence against j. If it passes, or the key is not one j signed, the complaint is signed evidence against i. An `Open` complaint can follow an answer.
     - What becomes public: an honest i opens an envelope only when a dealer committed to a bad one, so every published key is between two validators of whom one is corrupt. **No share dealt by an honest dealer to an honest validator ever appears in a transcript, whatever messages are late.** A dealer never opens a share in public (ENP24's footnote variant "the dealer answers by broadcasting the share of the plaintiff" would publish an honest share whenever an envelope is late).
   - Qualified set: V_dkg, |V_dkg| ≥ n − f.
3. **Aggregation.** [s]_i = Σ_{j∈V_dkg} [s_j]_i, and likewise [s′]_i.
4. **Verification shares.** After the dealing session has closed and V_dkg is final, each validator that holds a share of every qualified dealer broadcasts the signed value vk_i := [s′]_i + a·[s]_i ∈ R_q. No honest validator sends vk_i earlier: it is the first message that depends on a·s + s′, and the corrupt dealers' part of the key must be fixed before it is visible (theorem.md §5).
5. **Public key (fixes P0-1).** Let P_B be the unique polynomial of degree ≤ f that agrees with at least 2f+1 of the broadcast vk_i.
   - Decoding: Berlekamp–Welch or Gao over all received vk_i, accepted only if the agreement is ≥ 2f+1.
   - Then b := β − P_B(0).
   - Liveness: under the DKG's synchrony all 2f+1 honest vk_i arrive.
   - Uniqueness: two degree-f polynomials share at most f points, so at most one polynomial has 2f+1 agreements among n = 3f+1 points, and it contains ≥ f+1 honest points, so it is the honest one [INFERRED].
   - Any signed vk_j off P_B is evidence against j.
6. **Output.** mpk = (ρ_a, ρ_t, b), with b at full precision (ν_b = 0); sk_i = ([s′]_i, [s]_i). vk_i = P_B(α_i) may be kept for the optional VerParity filter. Publishing all vk_i leaks nothing beyond b [INFERRED, L20 audit §6: P_B's higher coefficients are a′_l + a·a_l, with a′_l uniform].

**The implementation must not** interpolate P_B from any fixed subset (P0-1).

## 5. Prep(π) (per pool, identity-independent)

1. Committee V_π: **2f+1** distinct validators, chosen by a public rule such as round-robin. At least f+1 are honest.
2. Each dealer j ∈ V_π samples p0_j, p1_j ← D_{R, σ_p,deal} and p3_j ← D_{R, σ_p′,deal}.
   - It deals degree-f Shamir shares of each, with one dealing proof (§4 step 2) of two blocks: (p0, p1) at width σ_p,deal and p3 at σ_p′,deal, each with its own blinding width, norm bound, norm vector and projected combinations, which keeps each block isotropic. The two blocks share one tree and one family of masked combinations (M = 13,056 coordinates at d = 4096).
   - The session in T is ("c1v2/prep", chain, epoch, π).
3. Complaints as in the DKG (§4 step 2), in a session whose transcript is on chain. The session's outcome is the **pool record** (π, V_π^q), a function of the transcript.
   - **A pool exists only if |V_π^q| ≥ f+1.** With |C| ≤ f, one qualified dealer is then honest. This holds for every schedule of the session: it does not need the session to be synchronous. (The audited implementation accepted |V_π^q| ≥ 1 with a committee of f+1; a delayed honest dealer then left a pool of corrupt masks, and z1 − Σ p1_j = s·c0 revealed s.)
   - A session that closes with fewer than f+1 qualified dealers creates no pool. After GST the ≥ f+1 honest committee members all qualify, so corrupt members cannot prevent a pool; before GST the network can.
   - ω and W-certificates name the pool record they were computed under; values under different records are never combined.
   - A pool index is dealt once: session numbers are never reused, and a validator closes a number once.
   - **Rounds.** A session opened at block o counts a header in a block of height ≤ o + R (the first of its dealer; a second, different one is signed evidence against the dealer), a `Missing` complaint up to o + 2R, an answer up to o + 3R, an `Open` complaint up to o + 4R. The record is computed at block o + 4R. Nothing changes it afterwards.
   - **A late envelope.** A validator that holds no share of a qualified dealer at the close keeps the sum of the shares it holds and asks that dealer for its envelope again. The dealer answers with the committed ciphertext, the message of round 1, in private. The validator checks it against the dealer's header exactly as in round 2 and, when no share is missing, holds the pool. The record does not change; a committed envelope that fails the check is evidence against the dealer.
4. State: st_{i,π} = ([p0]_i, [p1]_i, [p3]_i), summed over V_π^q, at every validator that holds a share of every dealer in V_π^q. Status: `Unused`. A validator that lacks one of these shares has no state for π (§6, timing).
5. Optional bandwidth saving (implementation choice): PRG-seeded shares for f recipients.

## 6. Consensus integration (Tendermint; L19 §2.1)

- The key name is id_h = (chain_id, epoch, h, X), where X is the outcome digest of the block decided at height h. The sender cannot know the round, so by L19 §2.1's general rule **nothing key-related may ride on a vote of height h**. Release happens after local decision [READ L19 §2.1 "Where the sender must name the key without knowing the round, release after local decision"; L12 §1.3].
- v2 goes one step further: **ω is also sent only after local decision.** ω is not key material, but sending it before decision is what caused v1's two-w-per-pool and steering problems.
- **Decision certificate DC_h** = the proposal digest for (h, r*, v) plus 2f+1 valid consensus signatures on PRECOMMIT(h, r*, id(v)) for some round r*. The Tendermint decision rule accepts any round r*, and DC_h may arrive late [READ arXiv:1807.04938 Alg. 1, via L12 §1.3].
  - Every validator, combiner and light client verifies DC_h's signatures. Signatures are post-quantum (ML-DSA in the reference profile).
  - X = X(v) is derived from the decided block, never taken from the message.
- **Domain of consensus signatures.** Every proposal and vote signs (chain_id, epoch, roster digest) together with (h, r, id(v)). A certificate from another chain, another epoch or another validator set does not verify, even under reused signing keys. The game's "no other DC_h exists" (theorem.md §1 step 4) needs this.
- **What release of height h depends on in time.** Secrecy depends on no timing assumption about Prep. Release of id_h does:
  1. the Prep session of π(h) closed with ≥ f+1 qualified dealers (true if its rounds ran after GST);
  2. every honest validator holds a share of every qualified dealer of π(h). This holds if each honest validator's `Missing` complaints and their answers made the session. If a corrupt dealer withholds validator i's envelope and i's complaint misses the session, i has no share of that pool; with f validators silent, 2f ω are not enough and that pool does not release h. The corrupt validators can then compute a key of id_h from the 2f honest ζ, before any honest validator holds one;
  3. each honest validator eventually holds the decision of h and its pool share, in either order (§7);
  4. all honest ω and ζ are eventually delivered.
  Conditions (1) and (2) are about one pool. When they fail for the pool a height drew, the height is given another pool T blocks later (§3), and sessions opened after GST meet both. So every decided height is released, as long as the master key's budget lasts: `consistency-liveness.md` Theorem R, under the assumptions on the chain stated there. Before GST the adversary can hold a key of a decided identity up to T blocks, plus the time of one release, before the honest validators do.
- **Slot identities.** A deployment may name the key of height h by h alone (id_h = (chain_id, epoch, h)), so that a sender can encrypt to a height before anything about it exists. Nothing else changes: ω, echo and ζ follow the decision and the assignment.
- **Pool lifetime.** st_{i,π} is kept until validator i has sent ζ on it, or until the height it was assigned to is in `done`, and is then erased. **There is no erasure on view timeout.** Because pools belong to heights rather than rounds, a decision in any round r* (including one delivered after the validator moved to r*+1) finds the pool intact.
  - v1's per-(h, view) pools with erase-on-timeout let an f-coalition make a decided height unreleasable (P1-2).
- **Message carriage.** Two options, equally secure:
  - (a) **Standalone.** PreMsg(h) right after local decision; RelMsg(h) once W-cert(h) is known. Release latency: decision + 2 message delays.
  - *(Since §0.3 #23: in the pipelined carriage ω rides on the prevotes of h+1, the echo on the precommits of h+1, and ζ is a standalone message after them. The text of (b) below is the carriage before the echo.)*
  - (b) **Pipelined into h+1**, the CometBFT vote-extension pattern. ω_i(h) is carried on validator i's prevotes of height h+1; ζ_i(h) on its precommits of h+1. By its h+1 precommit a validator has seen 2f+1 h+1 prevotes, but they may include corrupt ω, so it attaches ζ only once W-cert(h) holds and otherwise sends ζ standalone. Release completes with the decision of h+1, with zero added consensus messages.
  - **Vote validity must never depend on ω or ζ validity.** An extension that fails to decode is ignored, not a reason to reject the vote. Otherwise f validators gain a veto (P0-3, griefing).
- **Latency cost versus v1's claim.** v1 claimed release at decision + 1 delay, but its precommit step was circular (P1-1). v2 releases at decision + 2 delays (a), or one block later at no extra messages (b).

## 7. Pre(h): ω after decision

Below, π(h) is a pool the chain's state has assigned to h; a height with two attempts runs §7 to §9 once per pool, and the messages name the pool. When validator i holds a verified DC_h, has decided the block that assigns π(h), and holds st_{i,π(h)} (the pool may arrive last), it:
1. derives id_h and h_id = H_id(id_h);
2. checks st_{i,π(h)} is `Unused`, or `Locked(id_h)` for a retransmission; otherwise aborts and alarms;
3. sets the status to `Locked(id_h)`;
4. computes ω_i = [p0]_i + a·[p1]_i + h_id·[p3]_i ∈ R_q;
5. sends PreMsg = Sign_i(h, π(h), id_h, digest(DC_h), digest(pool record), ω_i).

A validator checks the signature of every ω and ζ it receives before it stores the message, including messages for a height it has not decided yet. Storing first and checking later lets a message with a junk signature under an honest index take the place of the real one (audit P1-1).

**W-certificate.** WC_h is a set of ≥ 2f+1 PreMsgs for (h, id_h) from distinct validators whose ω values lie on one polynomial W of degree ≤ f. It defines w_h := W(0).
- With |C| ≤ f, W is unique and equals the honest polynomial; the argument is as in §4 step 5. So w_h = w_true (= L_id·p_π), and Δw = 0 always [INFERRED].
- Decoding: collect PreMsgs and run Berlekamp–Welch on everything received; accept once agreement is ≥ 2f+1.
- Liveness: all 2f+1 honest PreMsgs eventually arrive (partial synchrony, after GST).
- A signed ω_j off W is attributable evidence.

**Why no commitment is needed.** v1's C1-Commit stopped corrupt validators from choosing ω′ after seeing honest ones. At t = f+1 a corrupt polynomial can gather at most f honest + f corrupt = 2f < 2f+1 points, so steering is impossible regardless of order [INFERRED]. v1's Attack 1 needed 34 + 33 = 67 agreements at degree 66 [READ v1 proof §1.1].

**One identity per pool.** Honest validators send ω for pool π(h) only for the decided id_h, and consensus safety (|C| ≤ f) gives a unique decided id_h. So the adversary learns at most one w per pool, and the pool is never re-locked to another identity. This is exactly what v1's Hyb_4 silently assumed (P0-2) [INFERRED].

## 8. Echo(h) and Rel(h)

**Echo.** A validator that has decided h and verifies a W-certificate for (h, π, id_h), by decoding it or by checking one it was sent, signs `Echo(h, π, id_h, D)` with D = H(h, π, id_h, w), once per pool: for the first value it certifies, and never again for that pool, whatever certificate it is shown later. It records the pool and D before it signs, and the signed echo is on stable storage before it leaves (`store::Key::Echo`, written in `Validator::send_echo`; a failed write stops the validator). A validator that restarts reads its records back (`Validator::recover`), signs nothing until f + 1 others have answered a request for the decisions it missed and for the messages of its own they hold, and stops for good if an answer holds a message of its own that its records do not account for (an echo for a pool it has no echo of on record, or a vote beyond its consensus record): it was started from an older copy of its state. That detection needs the message to be in some answer; a deployment never restores a validator's state from an older copy. It does not need to hold the pool. Two different echoes signed by one validator for one pool are evidence against it. A receiver counts one echo per signer per pool, after checking the signature.

**Why.** A W-certificate contains f+1 honest ω and no more. If the aggregate shares of the honest holders of a pool are not on one polynomial (one qualified dealing with inconsistent shares is enough), the corrupt validators can complete two certificates with w₁ ≠ w₂; an honest ζ under each gives p₁ + s·c₀ and p₁ + s·c₀′, hence s. With the echo rule no assumption about the dealings is needed: two digests with n − f echoes each share n − 2f ≥ f+1 signers, one of them honest, and an honest validator echoes one digest per pool. So all honest ζ of a pool are computed under one w. n − f is also what the honest validators reach alone.

**What a validator does with a certificate for a value it did not echo.** It keeps the value (at most four per height) and echoes nothing. If n − f validators echo that digest, it sends ζ under that value. If the honest echoes split, no digest has n − f echoes, nobody sends ζ, and the pool releases nothing; the height is given another pool T blocks after the assignment (§3). (The honest echoes split only if the honest holders' shares are not on one polynomial, which the dealing proof excludes.)

**Certificates from others.** A validator decodes at most 8 W-certificates that others send it per height. It needs none: the ω it holds certify w, and they are sent again until the height's key is on chain.

**Cost.** One more message delay (release at decision + 3 delays in the standalone carriage) and one signed digest per validator per height: 3.4 KB each, 0.34 MB per height received by each validator at n = 100 and 6.9 MB at n = 2000.

**Rel.** Given verified DC_h, a W-certificate for w that the validator verified, and n − f echoes of the digest of that w, validator i:
1. computes (c0, c1) := Decomp_β(t − w_h);
2. computes z0_i := [p0]_i + [s′]_i·c0, z1_i := [p1]_i + [s]_i·c0, z3_i := [p3]_i;
3. erases st_{i,π(h)} (status `Consumed`);
4. sends RelMsg = Sign_i(h, π, id_h, digest(DC_h), D, z1_i, z3_i).
   - z0_i is sent only in the "full" format, used by the optional VerParity pre-filter.
   - The compact format (z1, z3) suffices, because the first block is recovered algebraically (v1 §2.7, unchanged and sound [RAN v1 tests]).

ζ_i depends on no co-releaser set (releaser-oblivious). No other condition triggers Rel: no unsigned or self-assembled certificate (P1-3).

## 9. Comb(h): robust and attributable

Input: any set of RelMsgs for (h, id_h).
1. Treat each coordinate of (z1, z3) as an interleaved RS codeword of degree ≤ f over the senders' evaluation points.
2. Decode with a common error locator (Berlekamp–Welch or Gao on random linear combinations of columns, then verify on all columns, as v1 `decode_joint_rs`).
3. Accept the polynomial when ≥ 2f+1 received shares agree with it.
4. Set (z1, z3) := the value at 0, then z_full0 := t − a·z1 − b·c0 − h_id·z3 (mod± q).
5. Return z̄ = (z_full0, z1, c0, z3) if KeyValid holds: F_id·z̄ = t and ‖z̄‖₂ ≤ B_z. Any RelMsg off the accepted polynomial is signed evidence against its sender.

Guarantee (theorem.md Theorem 3): with |C| ≤ f, Comb succeeds once all honest RelMsgs have arrived. Corrupt senders may send nothing, garbage, or kernel-preserving shifts; at degree f all of these are within radius (2e + s ≤ 2f).

**The agreed key.** A validator that holds a valid key for id_h submits `Done(h, key)`; the validators take turns, so that one copy is sent when the first in turn is honest. `Done(h, key)` is valid in a block iff h was decided in an earlier block, no `Done` for h precedes it, and `KeyValid` accepts the key for id_h. The first valid one is the key of id_h for every validator and every reader of the chain. A key a validator combined or was sent before that is its own until then; from `Done` on it holds the chain's. A decryptor that must agree with others on accept or reject uses the key from `Done`.

VerParity (optional): with vk_i and ω_i available, drop shares failing z0 + a·z1 + h_id·z3 = ω + vk·c0 before decoding. This only reduces decoding work; correctness does not rely on it.

## 10. Encryption and decryption

As v1 §2.3 and §2.8, specialised to rank 1 and ν_b = 0 [READ v1 defs §2.3, §2.8]:
- Coins: (K, coins) = G_fo("c1v2/fo", H(mpk), id, msg).
- Ciphertext:
  - u0 = a·r + e0;
  - u1 = ⌊b·r + e1⌉_{ν_u1};
  - u2 = ⌊h_id·r + e2⌉_{ν_u2};
  - v = ⌊t·r + e′ + Encode(msg)⌉_{ν_v}, of which only the first 256 coefficients are sent [READ 021 l.1685 coefficient dropping].
- Dec: KeyValid, then decode v − (u0·z1 + u1·c0 + u2·z3) + ½·(𝟙·(c0 + z3)), FO re-encryption check, then the key-committing AEAD.
  - **The correction term.** ⌊·⌉_ν rounds half up, so the lifted error δ = lift − x is uniform on {−2^(ν−1)+1, …, 2^(ν−1)} and has mean ½, not 0. v − u·z therefore contains −½·(𝟙·(c0 + z3)), with 𝟙 the all-ones polynomial: coefficient i is ½·(Σ_{j≤i} y_j − Σ_{j>i} y_j). For honest key blocks this is a random walk. Dealers who pass V3S (an L2 check) can give z3 a sign pattern for which it is about ½·d·‖z3‖∞: 2^57.9 at n = 2000 against q/4 = 2^60. The decryptor knows c0 and z3 and adds the term back; the rest of the rounding error is zero-mean. Without it the noise analysis of params.md §1 item 7 does not hold against malicious dealers.
- The encryptor draws the KEM seed itself, uniformly, once per ciphertext. The body key depends only on (mpk, id, seed) and the body cipher has a fixed nonce, so a repeated seed repeats the keystream.
- G-CONS: v1 Proposition 1 carries over (the FO check plus min-entropy of u0).

## 11. What would be needed for Profile Q (t = 2f+1)

Recorded so that nobody ships t = 2f+1 believing it is covered. [INFERRED]

1. **mpk.** Per-dealer public contributions b_j = a·s_j + s′_j, each checked by a projected-polynomial fingerprint under a beacon chosen after dealing (Route F style), with no reconstruction.
   - This needs a per-dealer Hint-RLWE hybrid: secret width σ′_s per dealer, not √h·σ′_s, so σ_s,deal must rise to about 16.
   - Cheap, because s·c0 ≪ p.
2. **Release.** At degree 2f, syndrome decoding gives z ∈ z_naive + V with dim V ≤ f.
   - The linear constraint F_id·z̄ = t removes the part of V outside ker F.
   - What is left lies in ker F, where short vectors are MSIS solutions, so BDD in dimension ≈ f + 70 finds the unique short z̄ (L12 Route D, adapted).
   - Plausible; unproven; unbuilt.
3. **w — the missing piece.** At degree 2f, ω cannot be certified by agreement unless all n are present. A withholding validator forces a dealer-anchored dispute on every height. In that dispute the dealers of V_π open projected ω-polynomials under a post-ω beacon: about 4 MB and 2 extra delays per height.
   - No cheaper mechanism is known to us.
   - Until one exists, Profile Q has no guaranteed release.
