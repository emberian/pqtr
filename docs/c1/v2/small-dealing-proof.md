# C1 v2: a small dealing proof

2026-12-22. Design and proof, written against the crate and `docs/c1/v2/` at commit `42c08c5`, before any code. **§10 is the proof as built** (`crates/pqtr-c1/src/v3s.rs`), with the changes of the referee's report (`small-dealing-proof/REFEREE.md`); where §1, §1.6, §5 and §8 differ from §10, §10 is the code.
Tags: [READ] source read for this file; [RAN] computed or run here (scripts in `docs/c1/v2/small-dealing-proof/`); [PROVED] proved in this file; [INFERRED] reasoning that is not a proof in this file.
The idea is `batched-dealing.md` §5 (a norm vector and four combined polynomials in place of 384 projection polynomials). This file says where that form is sound, where it is not, and gives the form that is sound for every schedule.

## 0. Answer

1. **The four-combination proof of `batched-dealing.md` §5 is sound exactly when every honest validator accepts the dealing** (a synchronous session). Its argument is correct for a set of acceptors fixed in advance (Theorem B, §2.3). When the set of acceptors is chosen after the challenge, it is false at n = 2000: for arbitrary committed shares there are about 2^1336 sets of f + 2 honest validators that accept shares of no single polynomial [RAN `bounds.py` §2; the same search succeeds at toy size, `model.py`]. Finding one is a decoding problem; nothing proves it hard.
2. **That case matters for secrecy, not only for release.** If f + 2 honest validators hold a pool in which a qualified dealer's shares are not on one polynomial, two W-certificates with different w exist, and one honest ζ under each gives the adversary the master secret s (§2.5) [INFERRED from `release.rs` and `validator.rs`; RAN at toy size]. `theorem.md` treats w as unique ("the honest W-certificate value") and says secrecy does not use V3S soundness; uniqueness of w is share consistency on the set of honest holders. Today's 384-polynomial proof gives it for every schedule at n = 100 by a union bound and has no proof of it at n = 1000 or 2000 (§2.6). This was sent to the proof lane and the rules lane on the bus; neither had answered when this file was written.
3. **The design (§1): t₁ masked combinations of the whole share vector, published before the matrix is drawn, then the norm vector, then four projected combinations.** t₁ = 6, 23, 42 at n = 100, 1000, 2000. It proves, for every schedule and with no assumption on who accepts: all honest validators whose check passes under one header hold shares of one polynomial, that polynomial is fixed before the matrix R, its projection is the published norm vector, and its secret has norm below `v3s::proven_norm` (Theorem A, §2.4). `proven_slack` is unchanged: 11.05 and 12.46.
4. **Cost at n = 2000** [RAN `bounds.py`]: header 3.97 MB → 485 kB; received per validator per pool 5.06 GiB → 747 MiB; checking a dealing 10.9 → about 3.9 ms; a pool 14.5 → about 5.2 CPU-seconds. At n = 100: 19.36 → 7.34 MiB per pool and 2.91 → about 2.6 ms.
5. **The 47 kB proof (t₁ = 0) is the same protocol with the masked combinations left out**: 5.06 GiB → 195 MiB, 10.9 → about 2.6 ms. It may be used only if the release path makes w unique by other means (§2.7 gives one); that is a decision about release latency and is not made here.
6. No new round, no beacon. Complaints, answers, qualification and blame are today's rules with the new check in place of the old one (§4).
7. An honest validator without a share at the close: cannot happen in a synchronous session (Lemma U′); under other schedules it can, it costs that pool's release and nothing else, and no one may give that validator its share except the dealer (§2.8).

## 1. The protocol

Notation. One *block* is one V3S instance: dimension N (8192 for (s′, s) and (p₀, p₁), 4096 for p₃), k = 384 rows, degree f, modulus q, parties i ∈ {0, …, n−1} at points α_i (`ShamirCtx::alphas`). M := N + k. For a party, z_i := (x_i ‖ y_i) ∈ Z_q^M is its x-share followed by its y-share. B′ = `v3s::norm_bound`, σ_y = `v3s::sigma_y`, both unchanged.

Two integers per session:
- t₂ := 4, the number of *projected combinations*.
- t₁ := the number of *masked combinations*: the least t with C(n−1, f+2)·M_max^t·2^192 ≤ q^t, where M_max = 2d + 384 is the largest M of the session's blocks. [RAN `bounds.py` §1: t₁ = 6 for (n, f) = (100, 33) with either modulus; 24 and 43 for (1000, 333) and (2000, 666) at q = 2^61 − 139263; 23 and 42 at q = 2^62 − 65535.] One t₁ is used for every block of a session.

### 1.1 What a dealer commits, posts and sends

For each block, with secret x ∈ Z_q^N (short):

1. **Sample.** y ← D_{Z^k, σ_y} as today. μ ← U(Z_q^{t₁}). Share x, y and μ at degree f with independent uniform coefficients (`share_with_coeffs`, three calls in this order: x, y, μ). Party i's values: x_i ∈ Z_q^N, y_i ∈ Z_q^k, m_i ∈ Z_q^{t₁}. A 32-byte salt per party.
2. **Commit.** leaf_i = Keccak(`"c1v3/leaf"`, session, block, dealer, i, salt_i, N, x_i ‖ y_i ‖ m_i) (today's `leaf_hash` with the mask share appended and a new domain string). h := Merkle root of the n leaves.
3. **Masked combinations.** γ = (γ_1, …, γ_{t₁}) := H_G(`"c1v3/H_G"`, session domain, session, block, dealer, n, f, k, N, t₁, t₂, h), read as t₁ elements of Z_q from a SHAKE256 stream by rejection (`ShakeRng::next_mod_q`). For c ≤ t₁:

   g_c(X) := m_c(X) + Σ_{j=1}^{M} γ_c^j·z_j(X),

   where z_j(X) is the sharing polynomial of the j-th coordinate of (x ‖ y) and m_c(X) that of μ_c. g_c has f + 1 coefficients, all published.
4. **Matrix.** R := H_R(`"c1v3/H_R"`, the same fields, h, Keccak(`"c1v3/g"`, packed coefficients of g)), expanded as today (`Challenge::derive`).
5. **Norm vector.** v₀ := R·x + y mod q ∈ Z_q^k. An honest dealer whose ‖v₀‖₂ > B′ starts the block again from step 1 with fresh y, μ, coefficients and salts (today's loop in `dealing::deal_inner`).
6. **Projected combinations.** D := H_D(`"c1v3/H_D"`, the same fields, h, the digest of g, packed v₀) ∈ Z_q^{t₂×k}, t₂·k elements by rejection, row by row. For c ≤ t₂:

   u_c(X) := Σ_{r=1}^{k} D_{c,r}·v_r(X),  v(X) := R·x(X) + y(X).

   The coefficients of X¹, …, X^f are published. The constant term is not: it is D_c·v₀.
7. **Proof of the block:** π = (h, g, v₀, u): 32 bytes and t₁(f+1) + k + t₂f elements of Z_q, packed at q_bits each in that order.

The header is today's `DealHeader` with these proofs: (session, dealer, proofs, env_root), signed. The envelope for party i is today's, with m_i packed after y_i in each block's opening. Everything else of `dealing::deal_inner` (sealing, the envelope tree, signing) is unchanged.

How a dealer computes g and u is not part of the protocol. The cheapest known: g_c coefficient by coefficient by Horner's rule in γ_c; u_c as (D·R)·x_l + D·y_l per coefficient index l, which avoids projecting every coefficient vector [RAN `model.py`: both ways of computing u agree].

### 1.2 What anyone checks from the board (`verify_public`)

For each block of a header: g has t₁ polynomials of f + 1 coefficients, u has t₂ of f, v₀ has k entries; every element is below q; ‖v₀‖₂ ≤ B′ for the centred representatives. A header that fails for any block is invalid for everyone (`header_valid`, with signature, session and dealer checks as today).

### 1.3 What a receiver checks alone (`verify_shares`)

Party i, for each block, on the opening (x_i, y_i, m_i, salt_i, path_i) decrypted from the committed envelope, after the public check:

- (a) lengths N, k, t₁; every element below q; leaf_i recomputed from the opening is at index i under h.
- (b) for every c ≤ t₁: m_{c,i} + Σ_{j=1}^{M} γ_c^j·z_{i,j} = g_c(α_i).
- (c) with w_i := R·x_i + y_i: for every c ≤ t₂: D_c·w_i = D_c·v₀ + Σ_{l=1}^{f} u_{c,l}·α_i^l.

γ, R, D are recomputed from the header as in §1.1. The verdicts are `Malformed`, `InvalidMerkleOpening`, `CombinationMismatch` (b), `ProjectionMismatch` (c).

### 1.4 Challenges, grinding, beacon

Every challenge is a hash of what the dealer has fixed so far: γ of the root; R of the root and g; D of the root, g and v₀. All three are bound to (session, block, dealer) and to the shape (n, f, k, N, t₁, t₂). A dealer that retries, with a new root or with another g or v₀ for the same root, makes one hash call per try, and the bounds of §2 are per hash call. No beacon is used and none would help: the bounds already hold against a dealer that sees each challenge before its next message.

The order matters. g is published before R exists, which is what fixes the dealt polynomial before the matrix that tests its norm (§2.4, step 3). `batched-dealing.md` §5 derives R from the root alone.

### 1.5 Complaints, answers, qualification

Unchanged [READ `dealing.rs` at `42c08c5`]: `Missing` complaint, answered by the committed envelope; `Open` complaint with ciphertext, path, pairwise key and the dealer's signature on the key, judged by repeating §1.2 and §1.3 (`judge_open`); a dealer is qualified when its header is valid, no `Open` complaint against it is true, and every `Missing` complaint has an answer carrying the committed envelope (`judge_dealer`). The record is final at the close (`consistency-liveness.md` Rule 2), and a late envelope is checked against the header of the transcript by the same §1.3 (Rule 7).

### 1.6 Bytes [RAN `bounds.py` §5, with `sim::header_wire_bytes` and `Envelope::wire_bytes` as the formulas for today]

Prep, committee 2f + 1; "received" is what one validator receives for one pool, (2f+1)·(header + envelope).

| modulus (profiles) | n, f | t₁ | header today → design (t₁ = 0) | envelope today → design | received per pool today → design (t₁ = 0) |
|---|---|---:|---|---|---|
| 61 bits (P-R4096, P-R4096-spec-Q40) | 100, 33 | 6 | 202,574 → 14,450 (11,340) B | 100,383 → 100,475 B | 19.36 → 7.34 MiB (7.14) |
| | 1000, 333 | 24 | 1,959,374 → 151,884 (29,640) | 100,671 → 101,037 | 1.28 GiB → 160.9 MiB (82.9) |
| | 2000, 666 | 43 | 3,909,422 → 487,338 (49,952) | 100,767 → 101,423 | 4.98 GiB → 748.5 MiB (191.6) |
| 62 bits (P-R4096-N2000) | 100, 33 | 6 | 205,838 → 14,630 (11,468) | 102,015 → 102,109 | 19.67 → 7.46 MiB (7.25) |
| | 1000, 333 | 23 | 1,991,438 → 149,140 (30,068) | 102,303 → 102,661 | 1.30 GiB → 160.2 MiB (84.2) |
| | 2000, 666 | 42 | 3,973,454 → 484,932 (50,714) | 102,399 → 103,051 | 5.06 GiB → 747.5 MiB (194.6) |

- `Setup::try_new` accepts P-R4096 and P-R4096-spec-Q40 only for f ≤ 33 and P-R4096-N2000 only for f ≤ 666 with n − 2f ≥ 667; the other rows are arithmetic on the format.
- A committee member sends header + n envelopes: 9.77 → 9.60 MiB at n = 100, 199.1 → 197.0 MiB at n = 2000. The envelopes dominate what a dealer sends; the proof was what every validator receives.
- DKG (n dealers, one block): header 102,990 → 8,928 B and 16.11 → 7.15 MiB received at n = 100; 1,988,430 → 244,169 B and 3.83 GiB → 594.7 MiB at n = 2000.
- The first row reproduces the measured 202,574 B and 100,383 B of today's messages [READ `papers/lattice-tibe/OUTLINE-NOTES.md` item 4].

## 2. Soundness

### 2.1 Setting

- C is the set of corrupt validators, |C| ≤ f, fixed before the session; H is the rest. The dealer may be corrupt.
- Keccak-256 (leaves, tree nodes, the digest of g) and H_G, H_R, H_D are random oracles. The adversary makes at most Q oracle queries in all.
- A *header* is one signed `DealHeader` in the session's transcript; honest validators check against the same one (the transcript is common, `consistency-liveness.md` Definition "transcript"; with Rule 2 the first header of a dealer counts).
- An honest validator *accepts* a block when §1.2 and §1.3 pass on an opening it holds, at any time, whether the envelope came directly, through an answer, or late.
- λ := 192, ρ := 41.80, b := B′/√ρ = `v3s::proven_norm(…, 192)`; Lemma D of `theorem.md` [READ; its proof and `detection.py` reread, `detection.py` rerun here with identical output]: for x ∈ Z_q^N (centred) with ‖x‖ ≥ b, any y, and q ≥ 40·b, Pr_R[‖R·x + y mod q‖ ≤ B′] ≤ 2^-192. The modulus condition holds for every dealing of both profiles (`Setup::try_new` checks it).

### 2.2 Extraction (used by both theorems) [PROVED, standard; READ ENP24 Appendix A, Hybrid 2]

Fix the first moment a root h appears in a query to H_G, H_R or H_D. For each position i let Ext(h, i) be the opening (salt, x_i, y_i, m_i) whose leaf and path to h are in the oracle's history at that moment, if there is one. Except with probability Q²/2^255: no two Keccak queries collide, so Ext(h, i) is unique; and no opening that verifies at index i under h at any later time differs from Ext(h, i) or exists where Ext(h, i) does not, because that needs a later query whose answer hits one of at most Q values already fixed. So the table Ext(h, ·) is a function of the history before any challenge for h is drawn, and an honest party i accepts only the opening Ext(h, i).

The challenges are oracle values at points that the header determines: γ at (…, h), R at (…, h, digest of g), D at (…, h, digest of g, v₀). For a fixed header, γ, R and D are independent, and each is independent of everything fixed before its point is first queried.

### 2.3 Theorem B (a set fixed in advance; any t₁ ≥ 0, in particular t₁ = 0) [PROVED]

Let S₀ ⊆ H, |S₀| ≥ f + 1, be fixed before the session. The probability that there is a block of a header that every member of S₀ accepts and for which the following fails is at most Q²/2^255 + Q·(2^-384 + 2^-192 + q^-t₂):

> there is one pair of polynomials P = (P_x, P_y) of degree ≤ f with (x_i, y_i) = P(α_i) for every i ∈ S₀, R·P_x(0) + P_y(0) = v₀, and ‖P_x(0)‖₂ < b.

*Proof.* Take the event of §2.2 as not having happened. Let T be the first f + 1 members of S₀ and P the interpolant of Ext(h, i)'s (x, y) on T (if some member of S₀ has no extracted opening, it never accepts). P is fixed before R.

- *E_sep*: some i ∈ S₀∖T has (a, b′) := (x_i, y_i) − P(α_i) ≠ 0 and R·a + b′ = 0. For the first such i the pair is fixed before R. If a = 0 the equation fails. Otherwise some a_s ≠ 0, and for each row, given the other entries, r_s·a_s takes three distinct values with probabilities ½, ¼, ¼, so the row's equation holds with probability at most ½: Pr ≤ 2^-384 per R-query.
- *E_det*: ‖P_x(0)‖ ≥ b and ‖R·P_x(0) + P_y(0) mod q‖ ≤ B′. One fixed pair per R-query: ≤ 2^-192 (Lemma D).
- *E_proj*: the k words (v₀[r]; w_i[r])_{i∈S₀}, r ≤ k, with w_i = R·x_i + y_i, are not all evaluations at (0; α_i) of polynomials of degree ≤ f, yet for every c ≤ t₂ the word (D_c·v₀; D_c·w_i)_{i∈S₀} is. The words are fixed before D. Some check vector κ of the code (supported on S₀ ∪ {0}) has a nonzero syndrome σ ∈ Z_q^k on them, and the event needs D_c·σ = 0 for all c: Pr = q^-t₂ per D-query.

Outside these events, let every member of S₀ accept. By (c) the words (D_c·v₀; D_c·w_i) are the evaluations of D_c·v₀ + Σ u_{c,l}X^l, so by ¬E_proj there is V(X) of degree ≤ f with V(α_i) = w_i on S₀ and V(0) = v₀. On T, w_i = R·P_x(α_i) + P_y(α_i), so V = R·P_x + P_y (f + 1 points). For i ∈ S₀∖T this gives R·a + b′ = 0, so by ¬E_sep (x_i, y_i) = P(α_i). V(0) = v₀ is the second claim, ‖v₀‖ ≤ B′ is the public check, and ¬E_det gives the norm. Each event is charged to one oracle query. ∎

This is the argument of `batched-dealing.md` §5 with its error q^-4 and the reason it needs S fixed: E_sep, E_det and E_proj each name one object fixed before the challenge. With S₀ = H it is ENP24's theorem for the smaller proof.

### 2.4 Theorem A (every schedule; t₁ as in §1) [PROVED]

The probability that there is a block of a header for which the following fails is at most

  ε_A(Q) := Q²/2^255 + Q·( C(n−1, f+2)·(M/q)^t₁ + 2^-192 + q^-t₂ ) ≤ Q²/2^255 + Q·(2^-191 + q^-4):

> let A be the set of all honest validators that ever accept the block. If |A| ≥ f + 1, there is one pair of polynomials P = (P_x, P_y) of degree ≤ f, determined by the root and g, with (x_i, y_i) = P(α_i) for every i ∈ A, R·P_x(0) + P_y(0) = v₀, and ‖P_x(0)‖₂ < b.

Nothing is assumed about who accepts, when, or which messages were delayed.

*Proof.* Take the event of §2.2 as not having happened; honest positions are those of H with an extracted opening, at most n − 1 of them when the dealer is corrupt (for an honest dealer the statement holds with P its own polynomials).

1. *One syndrome.* For a set S of f + 2 honest positions let κ_S be the check vector of the code {(p(α_i))_{i∈S} : deg p ≤ f}; it is unique up to a scalar. The shares z_i, i ∈ S, lie on one polynomial iff Σ_{i∈S} κ_{S,i}·z_i = 0.
2. *E_comb*: for some such S, a := Σ κ_{S,i}·z_i ≠ 0 and, for every c ≤ t₁, Σ κ_{S,i}·τ_{c,i} = 0, where τ_{c,i} := m_{c,i} + Σ_j γ_c^j·z_{i,j}. The left side is (Σ κ_{S,i} m_{c,i}) + Σ_{j=1}^{M} a_j·γ_c^j, a polynomial in γ_c of degree at most M that is not constant, so it vanishes for at most M values of γ_c. The γ_c are independent and drawn after the table: Pr ≤ (M/q)^t₁ per set, and there are at most C(n−1, f+2) sets: Pr[E_comb] ≤ C(n−1, f+2)·(M/q)^t₁ ≤ 2^-192 per H_G-query, by the choice of t₁.
3. *The polynomial is fixed by (h, g).* For a g, let A(g) := {i honest : τ_{c,i} = g_c(α_i) for all c}. An honest validator passes (b) only if it is in A(g). On any f + 2 members of A(g) the values τ_{c,·} are evaluations of g_c, so their syndrome vanishes, and by ¬E_comb their shares lie on one polynomial. Hence all of A(g) does, and if |A(g)| ≥ f + 1 there is exactly one P_g of degree ≤ f through the shares of A(g). P_g is a function of Ext(h, ·), γ and g.
4. *E_det*: |A(g)| ≥ f + 1, ‖P_{g,x}(0)‖ ≥ b and ‖R·P_{g,x}(0) + P_{g,y}(0) mod q‖ ≤ B′. R is the oracle's value at (…, h, digest of g), independent of Ext, γ and g, so of P_g: one fixed pair per R-query, ≤ 2^-192 (Lemma D).
5. *E_proj*: |A(g)| ≥ f + 1, v₀ ≠ R·P_{g,x}(0) + P_{g,y}(0), and D·(v₀ − R·P_{g,x}(0) − P_{g,y}(0)) = 0. D is the oracle's value at a point that contains h, g and v₀: Pr = q^-t₂ per D-query.
6. *Conclusion.* Let |A| ≥ f + 1. A ⊆ A(g), so P := P_g exists and carries the shares of A. By (c), for i ∈ A and c ≤ t₂, the polynomial D_c·(R·P_x(X) + P_y(X)) − D_c·v₀ − Σ u_{c,l}X^l vanishes at α_i. It has degree ≤ f and at least f + 1 roots, so it is zero; at X = 0: D_c·(R·P_x(0) + P_y(0) − v₀) = 0 for every c, and by ¬E_proj the vector is zero. ‖v₀‖ ≤ B′ by the public check, so ¬E_det gives ‖P_x(0)‖ < b. ∎

Remarks.
- *Why the count is over subsets.* The dealer chooses, after γ, which validators receive an envelope and which complaints are late. Step 2 pays for every set it could choose. The count is necessary for a statistical statement: for arbitrary shares the events of different sets are nearly independent (§2.5).
- *Why g comes before R.* Without step 3 the candidates for "the dealt secret" are the interpolants of all (f+1)-subsets, up to C(n−1, f+1) of them, and Lemma D would have to hold for all at once: λ = 192 + 88 at n = 100 and 192 + 1831 at n = 2000 [RAN `bounds.py` §4], which no number of rows near 384 gives. With g first there is one candidate per R-query and the slack does not move.
- *No separation lemma.* Theorem A does not use the 2^-384 event; the shares themselves are tested, by combinations over Z_q.
- *Slack* [RAN `bounds.py` §4, the formula of `v3s::proven_slack`]: 11.046 for (s′, s) and (p₀, p₁), 12.457 for p₃, at 2^-192 per R-query; 9.130 and 10.296 at 2^-128. Equal to `theorem.md` Corollary D; `gamma_dec = gamma_key = 12.6` covers both.
- *Error for a dealer making 2^64 hash calls* [RAN `bounds.py` §3]: collisions 2^-127, combinations 2^-128, detection 2^-128, projected combinations 2^-180 (q of 61 bits) or 2^-184: 2^-126 in all. The bound is per adversary, not per dealing: it covers every dealing of every pool the Q calls are spent on, so "per dealing" and "per pool" are the same figure. *2^128 hash calls*: the collision term of a 256-bit hash is above 1, for today's proof as well; the three terms of the proof system alone would be 2^-64, 2^-64 and 2^-116, and holding detection at 2^-128 against 2^128 calls would need λ = 256: slack 14.70 and 16.58, above `gamma_dec`, and t₁ = 8, 24, 43.

### 2.5 What fails with projected combinations only, and why it is a secrecy failure

*The counterexample* (t₁ = 0, the set of acceptors chosen after D). The dealer commits arbitrary shares, publishes v₀ = 0 (it passes any norm bound), reads D, and looks for a set S of f + 2 honest validators such that for each c the f + 3 points (0, 0), (α_i, D_c·w_i)_{i∈S} lie on a polynomial of degree ≤ f. That is two linear conditions per combination, so a given S works with probability q^-2t₂, and there are C(n−1, f+2) sets. It publishes the polynomials through those points and delivers envelopes to S only; the other validators' `Missing` complaints are late (`consistency-liveness.md` §2.4, a schedule allowed before GST). The members of S accept shares that are on no single polynomial.

- At toy size it works as predicted [RAN `model.py`, q = 31, n = 10, f = 3, t₂ = 1: 356 of 3000 dealings of arbitrary shares have such a set, rate 0.119 against 126/961 = 0.131 predicted; with t₁ = 8 masked combinations the same search finds none in 3000].
- At the real sizes with t₂ = 4 [RAN `bounds.py` §2]: log₂ of the expected number of such sets is 89 − 488 < 0 at n = 100 (none exists, and a union bound proves it), 914 − 488 = 426 at n = 1000, and 1832 − 496 = 1336 at n = 2000. They exist in abundance. Finding one means finding a minimum-weight word in a subcode of a Reed–Solomon dual, far beyond the decoding radius; we know no algorithm, and no proof that there is none.

*What it costs* [INFERRED from `release::certify`, `WCert::verify`, `Validator::on_wcert`, `make_rel`; RAN at toy size, `model.py` "two certificates"]. A W-certificate is any 2f + 1 signed ω on one polynomial of degree ≤ f, so f + 1 honest ω and the f corrupt validators' signatures make one. Let the honest holders of a pool be a set S of at least f + 2 validators whose aggregate shares are not on one polynomial (one qualified corrupt dealer is enough; the honest dealers' parts are). Take S₁, S₂ ⊂ S of size f + 1 whose interpolants differ at 0. The corrupt validators know every honest dealer's polynomial at their own points and what the corrupt dealers gave each validator, so they sign the values that complete S₁ to a certificate for w₁ and S₂ to one for w₂ ≠ w₁. A validator of S₁∖S₂ is shown the first and sends ζ = [p₁]_i + [s]_i·c₀ with c₀ = Decomp₀(t − w₁); a validator of S₂∖S₁ is shown the second and uses c₀′. From one honest ζ under each, less the corrupt dealers' known part, and its own f evaluations, the adversary interpolates p₁ + s·c₀ and p₁ + s·c₀′ at 0, hence s·(c₀ − c₀′) and s. This is `C1_Algebra.two_releases_give_trapdoor` with one pool and two certificates.

So "all honest ω of a pool lie on one polynomial" is a premise of the secrecy proof: `theorem.md` §1 writes it into the game ("w is the honest W-certificate value"), and Hyb4 and Hyb5 use one c₀ per pool. In the protocol it is a property of the dealings, on the set of honest validators that hold the pool, and that set is the adversary's to choose whenever a session is not synchronous. The audit's P0 was a master key lost to f corrupt members and one delayed message; this is the same shape, with a dealing proof that holds only for a fixed set in the place of the committee of f + 1.

### 2.6 Where today's proof stands on the same question [RAN `bounds.py` §2]

Today every party checks R·x_i + y_i = v(α_i) against one public v of degree ≤ f, so the w_i of all acceptors are consistent whatever the set. What remains is separation over a set chosen after R: a union over (f + 2)-subsets against one event of probability up to 2^-384 (a syndrome with a single nonzero coordinate reaches it).
- n = 100: 2^89.2 · 2^-384 = 2^-294.8 per R-query. Consistency holds for every schedule. [PROVED by this count]
- n = 1000 and 2000: 2^914 and 2^1832 subsets. The union bound gives nothing. We know no attack, and a proof would have to count the syndromes on which ternary rows concentrate; we do not have one.
- The norm, for a set chosen after R, is not covered at any n: 2^88 candidate secrets at n = 100 against 2^-192.
So at n = 2000 the design of §1 is not only smaller than today's proof: it proves a statement about every schedule that today's proof is not known to give.

### 2.7 What the two theorems give the protocol

**Corollary 1 (a pool, every schedule; t₁ of §1).** Let a pool have record (σ, Q_σ) and let Hold be the set of honest validators that hold an accepted share of every dealer of Q_σ. Except with probability ε_A(Q):
- if |Hold| ≥ f + 1: for every block the aggregate shares of Hold are the values of one polynomial of degree ≤ f (the sum of the dealers' polynomials of Theorem A, each of which carries Hold); every ω and ζ an honest validator ever sends for the pool lies on a polynomial of degree ≤ f; every W-certificate contains f + 1 honest ω and therefore defines the same w; and each corrupt dealer of Q_σ contributed a secret of norm below `proven_norm`;
- if |Hold| ≤ f: no W-certificate for the pool exists, so no honest validator sends a ζ for it.
A validator that obtains a share late (Rule 7) joins Hold with a share of the same polynomial: Theorem A is about every honest validator that ever accepts.

**Corollary 2 (a synchronous session; any t₁).** In a synchronous session (`consistency-liveness.md` Definition 2.2) every honest validator holds an accepted share of every qualified dealer (Lemma U′, §2.8), so Theorem B applies with S₀ = H: Hold = H, with the conclusions of Corollary 1.

**For `theorem.md`.** Theorem 3 (release) uses "honest shares lie on degree-f polynomials" and Corollary D under its assumption that every honest validator holds every qualified share: Corollary 2, with ε_sound := Q²/2^255 + Q·(2^-384 + 2^-192 + q^-4) for t₁ = 0, or ε_A for the design. Theorem 1 (secrecy) needs unique w for every schedule: with the design it is Corollary 1 and one more term ε_A(Q) in the bound, and nothing else changes. With t₁ = 0 there is no such statement at n ≥ 1000.

**The other way to have unique w** (not part of this design; stated so the choice is exact). An honest validator sends `Echo(h, σ, H(h, id, w))`, signed, once per pool, for the first W-certificate it verifies, and sends ζ only for a w with 2f + 1 echoes. Two values with 2f + 1 echoes each would share an honest echoer. With all honest ω on one polynomial every honest validator echoes the same w and release costs one more message delay and n signed digests; with inconsistent ω the echoes may split and the pool releases nothing, which the retry rule already handles. Then secrecy needs no dealing soundness at all, `theorem.md`'s sentence becomes true, and t₁ = 0 is enough (Theorem B gives release under synchronous sessions). The price is release at decision + 3 delays, and a third message in the pipelined mode. At n = 2000 the echo costs 6.8 MB per height where the masked combinations cost 553 MiB per pool.

### 2.8 An honest validator without a share at the close

**Lemma U′ (a synchronous session is usable).** `consistency-liveness.md` Lemma U holds with the proof system of §1: in a synchronous session every honest committee member is qualified, and every honest validator holds an accepted share of every qualified dealer. [PROVED: the proof of Lemma U uses the check only through two facts. (i) An honest dealer's committed envelope passes it with probability 1: (b) and (c) are identities in the dealer's polynomials, and the dealer publishes only a v₀ within B′ [RAN `model.py`, completeness]. (ii) The verdict on a committed envelope is a deterministic function of the header, the ciphertext and the key, so a failed check is a true `Open` complaint. Both hold for §1.3.]

So under the synchrony that Theorem 3 assumes, the case does not arise. Under partial synchrony it does, by the schedule of `consistency-liveness.md` §2.4, which does not depend on the proof system: a dealer withholds an envelope and the `Missing` complaint is late. Then, with the design of §1:

- **Secrecy holds** (Corollary 1): whoever holds the pool holds shares of one polynomial per dealer; w is unique or does not exist.
- **Release of that pool** needs 2f + 1 ω on one polynomial. If the missing validators and the silent corrupt ones leave fewer, the height is not released from this pool. With the rules of `consistency-liveness.md` (Rules 3, 7, 8) it is released from the next pool after T blocks, or from this one when the dealer resends; Theorem R there holds as proved, with Lemma U′ in place of Lemma U. Without those rules it is A7 as today.
- **Blame**: nobody. A `Missing` complaint and its absence carry no evidence, as today.
- **Norm and decryption**: every qualified dealer with at least f + 1 honest holders has norm below `proven_norm`, so a key combined from such a pool satisfies what `params.md` §7.3 assumes. This also holds for every schedule.

**Recovery of the share from the other validators is not adopted, and must not be.** The Shamir structure does allow it: f + 1 holders can give validator i the value of the aggregate polynomial at α_i. What it reveals: a validator that sends its own aggregate share to a requester reveals one more point of the pool's polynomial. If the requester is corrupt it now has f + 1 points, so the pool's masks p₀, p₁, p₃ in full, and the pool's one release then gives s·c₀ and s. A corrupt validator can always claim to have no share, and nobody can check the claim. Recovery under a mask (each holder adds its share of a fresh uniform polynomial of degree f that vanishes at α_i) reveals only the requested value, but needs one such shared polynomial, of the full share dimension, per possible requester and per pool: n times today's dealing. The dealer can resend its own envelope at no risk (it reveals a ciphertext only its recipient opens); that is Rule 7.

## 3. Privacy of an honest dealing

**Claim** [PROVED]. For an honest dealer, the header and the corrupt parties' openings can be generated from: R, v₀ = R·x + y, the corrupt parties' shares (x_i, y_i)_{i∈C}, and uniform values. Exactly, given the random-oracle treatment of the tree that ENP24's fragmentary-knowledge proof already uses. So the new proof reveals about x what today's reveals, the pair (R, v₀), and nothing more.

*Simulation.* Given (x_i, y_i)_{i∈C} (uniform, independent of (x, y) because |C| ≤ f) and (R, v₀):
1. m_i ← U(Z_q^{t₁}) for i ∈ C; salts; the tree with the honest leaves replaced by uniform values (ENP24 Algorithm 5; distance n·Q/2^512).
2. γ := H_G(…, h). For each c draw g_c uniformly among the polynomials of degree ≤ f with g_c(α_i) = m_{c,i} + Σ_j γ_c^j z_{i,j} for i ∈ C. In the real dealing m_c(X) is a uniform polynomial independent of x and y, so g_c = m_c + (a fixed polynomial) is uniform, and given the corrupt parties' values it is uniform on that same set: identical laws. The mask is what makes this exact; without it g_c(0) would be t₁ uniform linear forms of (x, y) modulo q.
3. Program H_R at (…, h, digest of g) to R. In the real dealing R is the oracle's value at a point containing a fresh root, independent of (x, y, μ).
4. Draw v(X) uniformly among the vectors of polynomials of degree ≤ f with v(0) = v₀ and v(α_i) = R·x_i + y_i for i ∈ C. In the real dealing v(X) = R·x(X) + y(X) and the coefficients of y(X) above the constant are uniform and independent, so v has this law given x(X), y(0) and the corrupt y-shares. Set D := H_D(…, h, digest of g, v₀) and u_c := D_c·v(X) without its constant term.

**Against today's proof.** Today the header carries v(X) in full. u is D·v(X), a function of it, and g is independent of the secret, so the new header is a randomized function of today's header and the corrupt openings. The norm vector is v(0), the same value.

**The hint.** `theorem.md` Lemma L is about the pair (R, v₀) and the dealer's retry on ‖v₀‖ > B′; both are unchanged, R is still an oracle value on a fresh root, and σ_y, B_R, B′ are unchanged. So Lemma L holds as stated with ε_L unchanged, the post-proof width stays σ_deal/√2.5, and there is no new Hint-RLWE term. No input of the estimator scripts under `docs/c1/scripts/` or of conditions (C1) to (C4) changes (they read the widths, q, d, Q and f), so no estimate moves. [READ `params.rs` `post_proof_width`, `hint_rlwe_sigma0`; `theorem.md` Lemma L and (C1)–(C4)]

New private values: t₁ mask shares per block in each envelope, uniform, sealed with the shares; Lemma S is unaffected.

## 4. Blame

The rules are today's; only the predicate that `open_envelope` evaluates changes. A verdict is a deterministic function of signed data, so no soundness error enters blame.

| Deviation | What happens | Who is named, by what |
|---|---|---|
| Dealer: no header, or a header that fails §1.2 (shape, range, ‖v₀‖ > B′) | not qualified | the dealer is excluded; as today no evidence object is made (the signed header itself shows the fault to anyone) |
| Dealer: two headers in one session | the first counts (Rule 2) | the dealer, by its two signatures |
| Dealer: withholds an envelope | `Missing` complaint; answered with the committed envelope, or not qualified | nobody (as today: it cannot be told from a false complaint) |
| Dealer: answers with an envelope that is not the committed one | the answer is ignored; unanswered complaint | nobody; the dealer is not qualified |
| Dealer: commits a ciphertext that does not decrypt, is malformed, opens to a leaf not under h, or fails (b) or (c) | `Open` complaint, judged `DealerFault` | the dealer: header + complaint (`BadDealing`) |
| Dealer: shares on several polynomials, wrong degree, g or u not the stated combinations, v₀ not the projection | some honest party fails (b) or (c) (§2), as above; if no honest party is given a failing envelope, Theorem A applies to those that accept | as above |
| Complainer: `Open` complaint on an envelope that passes | judged `ComplainerFault` | the complainer (`FalseComplaint`) |
| Complainer: `Open` complaint with a ciphertext not under env_root, or a key the dealer did not sign | judged `ComplainerFault` | the complainer |
| Complainer: false `Missing` complaint | the dealer answers with the ciphertext | nobody; nothing is revealed |
| Complainer: holds a failing envelope and stays silent | it has no share | nobody; it harms only itself |

*No honest party is named.* An honest dealer's committed envelope passes §1.3 with probability 1 (Lemma U′ (i)), so every `Open` complaint against it is judged `ComplainerFault`, and it answers every `Missing` complaint. An honest complainer files `Open` only after its own check failed on the committed ciphertext under the dealer-signed key; the judge repeats that check on the same inputs and finds `DealerFault`. Both statements are as today, and for the same reason. What an `Open` complaint reveals is unchanged: the pairwise key of a pair with a corrupt member.

*Differences from today.* The judge reads a 485 kB header in place of a 3.97 MB one (n = 2000) and derives γ and D besides R. There are two verdicts for a failed share check where there was one (`CombinationMismatch`, `ProjectionMismatch`); both are `DealerFault`.

## 5. Costs [INFERRED from the measured parts; RAN `bounds.py` §6 for the arithmetic]

Measured parts [READ `docs/reports/pqtr-c1-v2.md` §9.2 and `batched-dealing.md` §4; one x86 core]: hashing a header and verifying its signature, 0.51 ms at 202,574 B and 8.14 ms at 3,973,454 B (0.100 ms + 2.02 ms per MB); the two challenge matrices, 1.35 ms inside a pool (1.25 at n = 100); the two projections R·x_i, 0.5 ms; 768 polynomials at one point, 0.4 ms (0.78 ns per lazy multiply-add); the remainder 0.5 ms (0.63 at n = 100).

| one validator, one Prep dealing | n = 100 today | design | n = 2000 today | design | t₁ = 0 |
|---|---:|---:|---:|---:|---:|
| header hash and signature | 0.51 | 0.13 | 8.14 | 1.08 | 0.20 |
| challenge matrices | 1.25 | 1.25 | 1.35 | 1.35 | 1.35 |
| projections R·x_i | 0.5 | 0.5 | 0.5 | 0.5 | 0.5 |
| masked combinations, t₁·(8576 + 4480) multiply-adds | | 0.06 | | 0.43 | 0 |
| published polynomials at α_i | 0.02 | 0.001 | 0.4 | 0.05 | 0.004 |
| rest (decryption, leaves, unpacking, envelope tree) | 0.63 | 0.63 | 0.5 | 0.5 | 0.5 |
| **one dealing (ms)** | 2.91 | **2.6** | 10.9 | **3.9** | 2.6 |
| **one pool, one thread (CPU-s)** | 0.196 | **0.17** | 14.5 | **5.2** | 3.4 |

- Not counted: the leaf hash grows by t₁ elements (336 B in 69 kB), and γ and D cost 42 + 1536 field elements of SHAKE256 output per block.
- **Dealer.** g costs t₁·(f+1)·M multiply-adds per block: 366 million for a Prep dealing at n = 2000, about 0.29 s at the kernel's rate. u computed as (D·R)·x_l + D·y_l costs 35 million, about 0.03 s, in place of the 0.25 s the dealer spends projecting every coefficient vector today. Estimate: 1.86 s → about 1.9 s per dealing. At n = 100 both are milliseconds and the dealer saves what the accumulator cost.
- **What remains.** After the change the matrices and the projections are half of a dealing check at n = 2000. A matrix shared by the pool (`batched-dealing.md` §3) would remove most of that; it needs a round, and with this proof R would have to follow every dealer's g. Not pursued here.
- **Headline traffic.** 19.4 MiB → 7.3 MiB per validator per pool at n = 100, of which 6.4 MiB are envelopes; 5.06 GiB → 0.73 GiB at n = 2000, of which 0.60 GiB are headers (0.54 GiB of that the masked combinations) and 0.13 GiB envelopes.

## 6. Checks run [RAN, standard library Python, in `docs/c1/v2/small-dealing-proof/`]

`model.py` (output `model.out`): the proof system of §1 at toy size (q = 2^61 − 139263, n = 7, f = 2, N = 24, k = 16; SHA3 for Keccak; points 1..n).
- (a) Completeness: 60 honest dealings with (t₁, t₂) ∈ {(3, 2), (0, 2), (5, 4)}; every party accepts; g_c(α_i), u_c(α_i) and u_c(0) = D_c·v₀ equal their definitions; u computed as (D·R)·x + D·y agrees.
- (b) Fifteen kinds of malformed dealing, each rejected by the expected parties with the expected verdict: a wrong x-, y- or mask share; degree f + 1; a coefficient of g or u changed; v₀ changed after D; a large secret with a short v₀ claimed before D (every party: `ProjectionMismatch`); a large secret with its true v₀ (`NormBoundExceeded`); an entry ≥ q; a missing or extra coefficient; an opening that is not the committed one; swapped openings; two sharings (only the parties of the polynomial g was made from accept).
- (c) An opening verifies only under its own session, block, dealer and party.
- (d) §2.5 at toy size: the search for an accepting set of no single polynomial succeeds at the predicted rate with projected combinations only and never with the masked combinations; from one such set, two certificates and two ζ recover s.
- (e) §2.4 step 3: 1400 choices of g over 40 dealings of shares mixed from three polynomials; every agreement set holds shares of one polynomial.

`bounds.py` (output `bounds.out`): t₁ for each profile and size; the counts of §2.5 and §2.6; the error terms at 2^64 and 2^128 calls; the slack at λ = 128, 192, 256 from `docs/c1/v2/scripts/detection.py` (rerun: output identical to `detection.out`); every byte count of §1.6; the operation counts of §5.

Not run: anything in Rust; the model does not share a byte format with the crate, so it gives no test vectors.

## 7. For the referee, in order of risk

1. **§2.5: is the two-certificate break real in the code?** It is read from `certify`, `WCert::verify`, `on_wcert` and `make_rel` and run on scalars, not on the crate. If some rule prevents two W-certificates for one pool, the case for t₁ > 0 is weaker and t₁ = 0 is the design. Look for: anything that binds ζ to a w beyond "a valid W-certificate"; whether a validator can be shown a certificate that its own ω is not on (it can: `on_wcert` does not compare).
2. **Theorem A, step 2**: the count C(n−1, f+2), and that only sets of f + 2 need counting (a set is on one polynomial iff all its (f+2)-subsets are). The probability (M/q)^t₁: the combination is a polynomial of degree M in γ_c with no restriction on its constant term, which is why the mask share enters with coefficient 1 and the powers start at 1. Check that a syndrome with a = 0 and only the mask part nonzero is harmless (those parties fail (b); the claim is about z).
3. **Theorem A, steps 3 and 4: independence of R and P_g.** P_g depends on γ, which may be queried after R. The proof uses that γ and R are oracle values at points the header fixes, so the order of queries does not matter. Try to make the candidate depend on R through the choice of g: g is inside the hash that gives R.
4. **Extraction (§2.2)** when the root first appears in an H_R or H_D query, before H_G; openings for positions with no extracted leaf; a dealer that reuses a root across blocks or sessions (the challenges are bound to session, block, dealer and shape; the leaves too).
5. **Theorem B's E_proj and step 6 of Theorem A**: the constant term of u_c is not sent. Check that nothing lets a dealer choose it (the receiver computes D_c·v₀), and that v₀ is inside the hash that gives D.
6. **Lemma D** is used as `theorem.md` states it, for x any vector of Z_q^N in centred form. Its proof and constants are the proof lane's; this file adds only "one candidate per query". Check the modulus condition for b at λ = 192 at both profiles (2^13.98 and 2^17.8 above b).
7. **§3**: the law of g given the corrupt parties' mask shares when |C| < f; that g and v(X) are independent given the corrupt openings; and that H_R can be programmed at its point in the fragmentary-knowledge game (the point contains the root, which is fresh because the honest leaves are salted; g adds nothing to that).
8. **t₁ against other sizes**: the formula uses n − 1 honest positions (a corrupt dealer and no other corruption). An adversary that corrupts fewer than f gains subsets; that is the worst case counted.
9. **§2.8**: that recovery from other validators is as dangerous as stated, and that Rule 7 is not.
10. **§5** is arithmetic on measured parts, not a measurement.

## 8. Implementation plan (for after the referee)

Functions that change, all in `crates/pqtr-c1`:
- `params.rs`: `V3S_PROJECTED: usize = 4`; `Setup::masked_combinations()` = t₁ of §1, computed from (n, f, q, d) (logarithms in f64, and a test that checks the result against the integer inequality for every profile and for the sizes of `bounds.py`).
- `v3s.rs`: `V3sSpec` gains `masked`, `projected`; `V3sProof { root, g_coeffs, v0, u_coeffs }`; `V3sOpening` gains `m_share`; `leaf_hash` (mask share, new domain); `ChallengeInput::digest` (new domain, n, f, t₁, t₂, digest of g); new derivations of γ and D; `deal_cheating` (steps 1–7 of §1.1; the `Accumulator` over all coefficients is replaced by v₀ = R·x + y and (D·R)·x_l); `projection_norm` and `verify_public` on `v0` (§1.2); `committed_share` (length of `m_share`); `verify_shares` (checks (b) and (c), with `PartyPoint::evaluate` on t₁ + t₂ polynomials); `V3sError::CombinationMismatch`; `proof_wire_bytes`, `opening_wire_bytes`.
- `dealing.rs`: `DealHeader::body_digest` (the new proof fields); `encode_openings` / `decode_openings` (the mask share); `Cheat` gains hooks for g, v₀ and u. `judge_open`, `judge_dealer`, `DealingState` do not change.
- `sim.rs` `header_wire_bytes`; `examples/c1v2_bench.rs`; `pqtr-bench` (`c1` benches, `pqtr-prof`, the 12 dealing digests and the V3S pins of `tests/equivalence.rs`, which all change).

Tests:
- *Equivalence with today's verdicts.* For the dealers of `dealings_checked_together_match_one_at_a_time` and the nine kinds of bad opening or proof pinned in `equivalence.rs`: the set of parties that accept, the complaints and the qualified set are the same under the old and the new proof (the bytes differ). One at a time against several at a time, 1 to 16 threads, as today.
- *The model's cases* (§6 (b), (c)) as Rust tests, at TOY-D256 and at one block of P-R4096-N2000.
- *An adversarial-set test*: a dealer whose shares are mixed from two polynomials and that publishes g through one group: exactly that group accepts, at n = 7 and n = 13.
- *Sizes*: `proof_wire_bytes` and the envelope size against `bounds.py` §5.
- *Mutations* (each must be killed by a named test): no check (b); no check (c); the constant term of u read from the proof; R derived without the digest of g; D derived without v₀; γ derived without the root; the mask share left out of the leaf; the mask share left out of (b); powers of γ starting at 0; t₁ one less than the formula (killed by the parameter test); the norm check on u(0) or on nothing; the range check on g or u dropped.
- `mutate.py`'s `v3s-no-projection-check` and the tests that tamper with `v_coeffs` are rewritten for the new fields.

Documents: `spec.md` §4 step 2 and §5 step 2; `params.md` §4 and §7.2 (sizes; t₁); `theorem.md` §7 (ε_sound) and, if secrecy is to be stated for every schedule, §1 and §3 (the term ε_A and the premise it replaces); `IMPLEMENTATION_NOTES.md` §4; `papers/lattice-tibe` cost section and the 19.4 MiB / 5.1 GiB figures.

## 9. Not read, not done

- Not read: [Ngu22] and LNP22 (sources of ENP24 Lemma 2; superseded here by Lemma D); the proximity-gap literature for Reed–Solomon codes (2020/654 and after). It gives statements of the kind §2.5 lacks only when fewer than half the code's distance of the honest validators are left out, which no rule can guarantee under partial synchrony; it is not used.
- The proof lane's answer on how Theorem 1 will state the uniqueness of w, and the rules lane's on whether the release path will fix w, were not in when this was written. §2.7 gives both outcomes.
- The dealer and verifier times of §5 are estimates.
- A shared matrix per pool with this proof (§5) is not designed.
- Posting only digests of g and u and sending the polynomials in the envelopes would move 0.6 GiB per pool from the board to private channels at n = 2000 without changing what a validator receives; not designed.

## 10. As built (2026-12-22)

`crates/pqtr-c1/src/v3s.rs` and `dealing.rs`. The 384-polynomial proof is gone from the crate; there is one implementation. Tags as above; [RAN] here means run on the crate (`src/tests/dealproof.rs` unless another file is named).

### 10.1 The protocol in the code

The design of §1 with every change the referee asks for (`REFEREE.md` §10 items 1, 7 and 8; items 2, 4, 5, 6 are corrections to this text and are made in §10.4; item 3 is the release path's, see §10.5). One difference from §1 in structure: **a dealing has one commitment and one family of masked combinations for all of its blocks** (the referee's item 8), where §1 has them per block.

- *Blocks.* A dealing has blocks b = 0, …: the DKG one, (s′, s) with N = 2d; Prep two, (p₀, p₁) with N = 2d and p₃ with N = d. Each block has its own σ_deal, σ_y, B′, k = 384 rows. z := (x_0 ‖ y_0 ‖ x_1 ‖ y_1 ‖ …), M := Σ_b (N_b + k): 8,576 for the DKG and 13,056 for Prep at d = 4096.
- *Sharing and commitment.* For each block x_b then y_b are shared (`share_with_coeffs`), then the t₁ masks μ; one salt per party. leaf_i = H(`"c1v3/leaf"`, session, dealer, i, salt_i, number of blocks, x_{b,i} and y_{b,i} for each b, m_i), every vector with its length. h = the root of the n leaves. One opening per party: its shares of every block, its mask share, the salt, one path.
- *Statement.* T := H(`"c1v3/dealing"`, session domain, session, dealer, n, q, k, f, t₁, t₂, (N_b)_b, h). Every challenge of the dealing is derived from T.
- *Masked combinations.* γ ∈ Z_q^{t₁} from SHAKE256(`"c1v3/H_G"`, T) by rejection. g_c(X) = m_c(X) + Σ_{j=1}^{M} γ_c^j·z_j(X). Published: all t₁·(f+1) coefficients.
- *Matrices and norm vectors.* dg := H(`"c1v3/g"`, g). R_b from SHAKE256 of H(`"c1v3/H_R"`, T, dg, b), two bits per entry as before. v₀,b = R_b·x_b + y_b.
- *Redraw.* An honest dealer whose proof fails the public check (some ‖v₀,b‖ > B′_b) deals the **whole dealing** again: fresh y for every block, fresh masks, coefficients and salts, the same secrets (`v3s::deal`). §1.1 step 5 says "the block"; the blocks share h and g, so there is no redrawing one of them alone.
- *Projected combinations.* D_b ∈ Z_q^{t₂×k} from SHAKE256 of H(`"c1v3/H_D"`, T, dg, b, v₀,b), t₂ = 4. u_{b,c} = D_{b,c}·(R_b·x_b(X) + y_b(X)), computed as (D_b·R_b)·x_l + D_b·y_l per coefficient index l; the constant term is not in the proof.
- *Proof.* (h, g, (v₀,b, u_b)_b): 32 bytes and t₁·(f+1) + B·(k + t₂·f) elements packed at q_bits in one run, B the number of blocks. The header is (session, dealer, proof, env_root), signed; the signature's digest covers every element.
- *t₁.* `v3s::masked_combinations(n, f, q, M, 192)`: the least t with C(n−1, f+2)·M^t·2^192 ≤ q^t, by big-integer multiplication and comparison. No floating point enters it. [RAN `c1v2_dealproof_masked_combination_count_is_the_integer_rule`: against a second big-integer library, and equal to `bounds.py` §1 and §7.] With M = 13,056 for Prep: 6, 23, 42 at n = 100, 1000, 2000 with the 62-bit modulus and 6, 24, 43 with the 61-bit one, the same values as §1 gives per block.
- *Public check* (`verify_public`): lengths, every element below q, ‖v₀,b‖₂ ≤ B′_b for every block.
- *Receiver's check* (`verify_shares`): lengths and ranges of the proof and of the opening; leaf i under h; (b) for the concatenation z_i; (c) for every block. Verdicts `Malformed`, `NormBoundExceeded`, `InvalidMerkleOpening`, `CombinationMismatch`, `ProjectionMismatch`. A shape or an evaluation point that no dealing has is `Malformed`, never a panic.
- *Complaints, answers, qualification, blame*: `dealing.rs` is unchanged except for what `open_envelope` evaluates and what an envelope holds. `judge_open`, `judge_dealer`, `DealingState` are as they were.

### 10.2 Theorem A for the code [PROVED: §2.4 with the changes stated]

Let ε_A(Q) := Q²/2^255 + Q·( C(n−1, f+2)·(M/q)^t₁ + 2^-192 + q^-t₂ ) ≤ Q²/2^255 + Q·(2^-191 + q⁻⁴), M the number of coordinates of the dealing. Except with probability ε_A(Q), for every header:

> let A be the set of all honest validators that ever accept the dealing. If |A| ≥ f + 1, there are polynomials (P_{x,b}, P_{y,b})_b of degree ≤ f, determined by (h, g), with (x_{b,i}, y_{b,i}) = (P_{x,b}(α_i), P_{y,b}(α_i)) for every i ∈ A and every block b, R_b·P_{x,b}(0) + P_{y,b}(0) = v₀,b, and ‖P_{x,b}(0)‖₂ < `proven_norm`(384, N_b, σ_b, 192) for every block.

The proof is §2.4's with z the concatenation of the blocks:
- Steps 1 to 3 are about z and the masked combinations and do not mention blocks; M is now the length of the concatenation, which is what t₁ is computed for. E_comb is charged once per H_G query, that is, once per T.
- **The referee's condition holds by construction.** It asks that every challenge of the dealing hash both roots and the digest of g, so that no committed value can be changed after a matrix is seen. Here there is one root; T contains it; γ is a function of T; every R_b and D_b is a function of (T, dg). A dealer that changes any committed value of any block changes h, hence T, hence γ and every matrix. So P_g is fixed, for all blocks at once, by the R-queries' common prefix (T, dg). [RAN `c1v2_dealproof_challenges_are_bound_to_what_precedes_them`: T changes with each of its fourteen inputs, γ with T, the matrix seed with T, dg and b, D with T, dg, b and v₀; mutations `v3s-gamma-without-root`, `v3s-matrix-without-g`, `v3s-d-without-g`, `v3s-d-without-v0`, `v3s-statement-without-shape`.]
- Steps 4 and 5 are applied per block: R_b and D_b are oracle values at distinct points (b is in both), each independent of P_g. E_det is charged to each H_R query and E_proj to each H_D query, as in §2.4, so the bound keeps its form with Q the number of oracle queries.
- Step 6 per block.

Extraction (§2.2) with one tree: Ext(h, i) is the opening of leaf i, now holding every block's shares. g is extracted from dg at the first query that names it (the referee's item 1).

*The redraw and Lemma L.* Given the secrets, the blocks' acceptance events are independent (independent y_b, and R_b independent oracle values on a fresh root), so the law of the published (R_b, v₀,b) given acceptance of the whole dealing is, for each block, its law given that block's own acceptance. Lemma L's step 3 is about that law. A deal is published with the product of the blocks' acceptance probabilities, each within 2^-158 of 1 for a secret of honest norm (Lemma L step 3), so a redraw is as rare as before.

*Privacy (§3).* Unchanged in substance: the mask shares are in the same leaves as the shares of every block and γ follows the root; g is uniform on the polynomials with the corrupt parties' prescribed values; v_b(X) for each block is as in step 4 of the simulation, independently for the two blocks.

### 10.3 Sizes [RAN `bounds.py` §7; the crate's formulas and real messages agree byte for byte: `c1v2_dealproof_sizes_match_bounds_py`, `c1v2_dealing_message_sizes_at_n100_match_bounds_py`]

Prep, committee 2f + 1; "before" is the 384-polynomial proof.

| modulus | n, f | t₁ | header before → built | envelope before → built | received per validator per pool before → built |
|---|---|---:|---|---|---|
| 61 bits | 100, 33 | 6 | 202,574 → 12,863 B | 100,383 → 100,168 B | 19.36 → 7.22 MiB |
| | 1000, 333 | 24 | 1,959,374 → 90,729 | 100,671 → 100,497 | 1.28 GiB → 121.6 MiB |
| | 2000, 666 | 43 | 3,909,422 → 268,613 | 100,767 → 100,706 | 4.98 GiB → 469.5 MiB |
| 62 bits | 100, 33 | 6 | 205,838 → 13,017 | 102,015 → 101,801 | 19.67 → 7.34 MiB |
| | 1000, 333 | 23 | 1,991,438 → 89,572 | 102,303 → 102,125 | 1.30 GiB → 121.9 MiB |
| | 2000, 666 | 42 | 3,973,454 → 267,791 | 102,399 → 102,336 | 5.06 GiB → 470.5 MiB |

- The DKG has one block, so its sizes are those of §1.6 exactly: header 102,990 → 8,928 B at n = 100 (61 bits) and 1,988,430 → 244,169 B at n = 2000 (62 bits); received 16.11 → 7.15 MiB and 3.83 GiB → 594.7 MiB.
- Against §1.6 (per block): the Prep header is 1,587 B smaller at n = 100 and 217,141 B smaller at n = 2000 (one family of g in place of two); the envelope is smaller than **today's**, because one salt and one path serve both blocks (−325 B) while the mask share adds 46 to 326 B.
- The referee's estimate for item 8 was "about 267,800 B" and "about 471 MiB"; built: 267,791 B and 470.5 MiB.
- Only the profiles' own rows (61 bits at n = 100, 62 bits at n = 2000) are sizes of sessions `Setup::try_new` accepts; the others are the same formulas.

### 10.4 Corrections to the text above, from the referee's report

Not re-proved here; recorded so that §0 to §9 are read with them.
1. §2.2: g is extracted from its digest in the same way as an opening from its leaf.
2. Theorem B: E_sep is "R·a + b′ = 0 at the first index i* of S₀∖T whose difference is nonzero". The bound 2^-384 stands.
3. §2.5: the search for an accepting inconsistent set with t₁ = 0 is not generic decoding. With sharing polynomials of degree f + 10 it is a subset-sum in nine power sums, about 2^112 by a generalised-birthday algorithm (`REFEREE.md` §7). "We know no algorithm" is wrong.
4. §2.7, the echo: the quorum is n − f, not 2f + 1 (at n = 3f + 2 two sets of 2f + 1 can meet in the f corrupt validators). The code's `Setup::echo_quorum` is n − f.
5. §2.7, "then secrecy needs no dealing soundness at all": not established. With an echo and inconsistent shares the adversary still selects which w is certified, after seeing the honest part of w; the secrecy proof needs the consistency statement or a hint lemma for selected challenges. t₁ = 0 is not built into any profile.
6. §2.8: "it costs that pool's release and nothing else" should add that the adversary alone may hold that height's key until the retry (`consistency-liveness.md` §2.4), which the proof system does not change.
7. §0 item 5: the t₁ = 0 header is 50,714 B, not 47 kB.

### 10.5 What the release path adds, and what Corollary 1 needs from it

Corollary 1 says every W-certificate of a pool with at least f + 1 honest holders defines the same w, for a certificate checked exactly. The decoder checks three random column combinations. The referee asked for a fourth, or the term Q·q⁻³. The fix lane took a third way, which is in the code this proof was built on: the combinations' seed hashes a salt private to the decoding validator, and a validator decodes at most n − 2f times per height and kind, so the term is (n − 2f)·n·q⁻³ per certificate instance per validator, with no factor for hash queries (`IMPLEMENTATION_NOTES.md` §8 item 2). The dealing proof neither needs nor changes this.

The echo rule (ζ only for a w with n − f echoes) is also in the code. With Theorem A it is not needed for the uniqueness of w. It stays: it turns the event of probability ε_A, and the decoder's term, from "two w, and s" into "the adversary selects w".

### 10.6 Tests on the crate [RAN]

- *Completeness*: every party accepts an honest dealing; g_c(α_i), v₀ and u_c(α_i) equal their definitions computed term by term, and D_c·v₀ is the value at 0 of the polynomial through f + 1 parties' projected values (`c1v2_dealproof_honest_dealing_is_accepted_by_everyone`: TOY-D256 Prep and DKG at n = 7, the Prep blocks of P-R4096-N2000 at n = 13, and a shape without masked combinations). At n = 2000 with t₁ = 42: `c1v2_dealproof_n2000_dealing_is_accepted` (slow, by name).
- *Malformed dealings*: 34 kinds at each of three shapes, each rejected by the expected parties with the expected verdict (`c1v2_dealproof_malformed_dealings_are_rejected`): the fifteen of `model.py` and, among others, a wrong coordinate at the end of the last block, an error in the first coordinate with the opposite error in every mask share (the powers of γ start at 1), g changed before and after the matrices, v₀ claimed before D, every range and length. In a session (`c1v2_dealing_malformed_proofs_blame_the_dealer_and_only_the_dealer`): a header that fails the public check is invalid for everyone and leaves no evidence; a committed envelope that fails (b) or (c) is opened by a true `Open` complaint and each complaint is evidence against the dealer and nobody else; a false `Open` complaint is evidence against its author.
- *The accepting inconsistent set* (`c1v2_dealproof_inconsistent_accepting_set_needs_the_masked_combinations_off`, a field of 97 elements, n = 13, f = 4, one projected combination): without masked combinations, a shape no session has, 268 of 3000 dealings of arbitrary shares have six honest parties that accept shares of no one polynomial (rate 0.089; 924/97² = 0.098 predicted); with the protocol's t₁ = 54 for that field, none of 3000 dealings has such a set among its 924 candidates. (§6 (d) ran q = 31, n = 10: 356 of 3000.)
- *Agreement sets* (`c1v2_dealproof_whoever_accepts_holds_shares_of_one_polynomial`): for shares mixed from three polynomials and every g through f + 1 parties' values (420 at n = 7, 2574 at n = 13), the parties that pass (b) hold shares of one polynomial.
- *The two-certificate schedule* (`c1v2_shares_on_two_polynomials_are_refused_by_the_masked_combinations`, `src/tests/unique_w.rs`): the dealer of the fix lane's reproduction (two validators' shares moved, redealing until the matrix has a zero column, 8 rows) is refused by both validators in every one of the 1469 tries (of 1500) that give a valid header, including the 6 with the zero column; their complaints convict it, the pool is made without it, nobody else is named. The reproduction itself still runs, with the masked combinations switched off by a test-only mechanism switch.

### 10.7 What of §8 was not done as planned

- `Setup::masked_combinations` uses integers only; there is no logarithm with a test beside it.
- "Equivalence with today's verdicts" is the unchanged expectation table of `dealings_checked_together_match_one_at_a_time` (accepted, missing, open, header-invalid for eleven kinds of dealer, together and alone, 1 to 16 threads). The two proofs were never in one binary after the switch: the old one was deleted in the commit that wired the new one in.
- The mutation "the constant term of u read from the proof" has no site: the proof has no such element, and a u with one more coefficient is `Malformed`.
- Measured times are in `docs/reports/pqtr-c1-v2.md` §12, against §5's estimates.
