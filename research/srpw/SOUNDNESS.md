# The registration proof: specification and proofs

22 December 2026. This is the proof system of `src/proof.rs` written out, with proofs of knowledge soundness, soundness, zero knowledge and binding in the random oracle model. Written by the lane that built it; no second reader yet. Section 8 lists what the proofs do not cover.

Sources, re-read for this note from the extracted texts:
- **[BCIKS]** Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, *Proximity gaps for Reed–Solomon codes*, eprint 2020/654: Theorem 1.2 (the error ε_U = n/q at the unique decoding radius), Theorem 1.6 (correlated agreement over affine spaces, with uniqueness in that regime), Theorem 4.1 and Remark 4.1 (the line case and uniqueness), Remark 1.2 (extension fields).
- **[Ligero]** Ames, Hazay, Ishai, Venkitasubramaniam, eprint 2022/1608: §4.1 and Theorem 4.5 (the interleaved test, e < d/3), Lemma 4.10 (the quadratic test, e < d/2), §4.6.1 and §4.6.3 (blinding the two tests).

The system is Ligero's with two differences, each proved here and not taken from that paper: the error rows are computed from the opened column and not committed; the quotient is masked by rows of the tested code. The row test at e < d/2 is already in the cited version of [Ligero] (Lemma 4.6, which quotes [BCIKS] Theorem 1.2, and Appendix C). Lemma A below differs from that analysis in one count: it takes the union over the at most e columns with errors, where Appendix C charges 1/|F| once.

---

## 1. Notation and parameters

- F = Z_q for q one of 16,760,833, 33,550,337, 67,104,769. E = F[T]/(T⁶ − T − a), a field of q⁶ elements (`zq.rs` checks irreducibility by Rabin's test when it picks a).
- m = 256·κ for module rank κ (1,280 at the specified rank 5). M: F^m → F^m is the F-linear map x ↦ Āᵀx of registration.
- ℓ = 512, t = 145, k = ℓ + t = 657, h = 4,096, n = 2h = 8,192.
- ω generates the subgroup H of order h of F*; ζ = ω^(h/ℓ) generates S ⊂ H of order ℓ; Z_S = X^ℓ − 1.
- θ generates F*. The evaluation domain is L = θH ∪ θ²H, n points, disjoint from H. Column p = ih + j (i in {0, 1}, j < h) sits at η_p = θ^(i+1)·ω^j. So Z_S(η) ≠ 0 on L.
- C is the Reed–Solomon code of polynomials over E of degree below k, evaluated on L. Its distance is n − k + 1.
- e = ⌊(n − k − 1)/2⌋ = 3,767. So e ≤ (n − k)/2: relative distance e/n is at most (1 − ρ)/2 for ρ = k/n, the rate in the convention of [BCIKS], whose RS[F, D, k] has dimension k + 1.
- g_len = 2ℓ + k = 1,681 and D = g_len + ℓ = 4ℓ + t = 2,193.
- **P = max(n − e − 1, k − 1 + e, D − 1) = max(4,424, 4,423, 2,192) = 4,424** (`Shape::passing`).
- The sizes satisfy ℓ + 2 ≥ 2t, 3k − 2 ≤ h and D ≤ h (`Shape::check`). The first is used in Lemma B and Lemma C.

All hashing is SHAKE256 of a label followed by fixed-length fields. No label is a prefix of another and every field has a length fixed by the setup and shape, so the map from (label, fields) to the hashed string is injective. "Digest" means the first 32 bytes of output.

## 2. The proof system

**Statement.** A tuple τ = (setup domain, member, epoch number, first slot, slot count E, shape (ℓ, h, 2, t), pairs), with E ≤ ℓ/2 and each pair a canonical encoding of 2m elements of F. Its columns are c_0, …, c_{2E−1} in F^m (a and b of each slot in slot order) and c_j = 0 for 2E ≤ j < ℓ. Let C_r in F[X] of degree below ℓ have C_r(ζ^j) = c_j[r].

**Witness.** x_0, …, x_{2E−1} in F^m with every entry of x_j and of c_j − M·x_j in {−1, 0, 1}. (The prover uses x_j = 0 for j ≥ 2E.)

**Statement digest.** st = H("srpw/1/keyproof/statement", domain, member, number, first slot, E, ℓ, h, 2, t, pairs).

**Commit.** The prover draws ρ_r in F[X] of degree below t for r < m, and B_0, b_1, b_2, b_3 in E[X] of degree below k, and a 16-byte salt per column.
- p_r = (the polynomial of degree below ℓ with value x_j[r] at ζ^j) + Z_S·ρ_r. So deg p_r < k and p_r(ζ^j) = x_j[r].
- The committed matrix U has m + 24 rows over F and n columns: row r < m is p_r on L; each of B_0, b_1, b_2, b_3 is six rows, its coordinates over F.
- leaf_p = H("…/leaf", salt_p, U[·, p]); the Merkle tree is binary with node = H("…/node", left, right); its root is sent.

**First challenge.** ch = H("…/ch1", st, root). The stream H("…/combine", ch) gives α in E^(m+3) and γ in E^(2m), uniform by rejection.

**Response.** With e_r = C_r − Σ_s M_{rs}·p_s (degree below k, and e_r(ζ^j) = (c_j − M x_j)[r]):
- w = B_0 + Σ_{r<m} α_r p_r + Σ_{i=1..3} α_{m+i−1} b_i, sent as k coefficients;
- c_γ = Σ_{r<m} γ_r (p_r³ − p_r) + Σ_{r<m} γ_{m+r} (e_r³ − e_r), which vanishes on S for a true witness;
- g = c_γ / Z_S + b_1 + X^ℓ·b_2 + X^{2ℓ}·b_3, sent as g_len coefficients.

**Second challenge.** The stream H("…/ch2", ch, bytes of w, bytes of g) gives t column indices, each uniform in [0, n). T is the set of distinct ones.

**Openings.** For p in T in ascending order: U[·, p], salt_p, and the 13 siblings on the path of leaf p.

**Verify.** Parse with exact lengths, every field element below q, padding bits zero, no trailing bytes. Recompute ch, α, γ and T from the bytes received. For each p in T: recompute the leaf and the root; with u = U[·, p] restricted to the first m rows, compute ε = C(η_p) − M·u, where C(η_p) is the vector (C_r(η_p))_r, and require
- **(V1)** w(η_p) = B_0[p] + Σ α_r u[r] + Σ α_{m+i−1} b_i[p];
- **(V2)** Z_S(η_p)·g(η_p) = Σ γ_r (u[r]³ − u[r]) + Σ γ_{m+r} (ε[r]³ − ε[r]) + Z_S(η_p)·(b_1[p] + η_p^ℓ·b_2[p] + η_p^{2ℓ}·b_3[p]).

**Completeness.** For a true witness every check holds with probability 1: e_r(η_p) = ε[r] by linearity of M over F, and Z_S divides c_γ because p_r³ − p_r and e_r³ − e_r vanish on S exactly when the values there are roots of v³ = v, which in a field are −1, 0, 1.

## 3. The random oracle model, and the committed matrix

H is a random oracle. An algorithm's *log* is the list of its queries with answers. Q bounds the number of queries, counting those of one run of the verifier on the output. Q₁ is the number of "combine" queries and Q₂ the number of "ch2" queries.

**Hash events.**
- Coll: two distinct queries have the same digest. Pr ≤ Q²/2²⁵⁷.
- Inv: the digest of some query equals a 32-byte field (a child in a "node" query, st or root in a "ch1" query, ch in a "combine" or "ch2" query) of the input of an earlier query **or of the same query**. At most 2Q such fields exist and a digest is drawn after its query's input is fixed, so Pr ≤ 2Q²/2²⁵⁶.

Pr[Coll ∪ Inv] ≤ 3Q²/2²⁵⁶. Outside them:
1. A digest st has one tuple τ in the log; the verifier's τ is that one.
2. A value ch used in a "combine" or "ch2" query is the digest of exactly one earlier "ch1" query (st, root).
3. **(Fixed matrix.)** For a "ch1" query with root value ρ*, resolve ρ* downwards through the log: a value resolves to the *first* "node" query with that digest, and at depth 13 to the first "leaf" query. This is defined on the whole log, so Bad and Pass below are events on the whole probability space. Outside Coll ∪ Inv every query it reaches was made before the "ch1" query (a query whose digest is a field of a query's input was made strictly before that query), so the same matrix is obtained from the log as it stood at the "ch1" query, or at any later time. Let U⁰(ρ*) be the matrix whose column p is the resolved, canonically encoded leaf content, and 0 with p marked *closed* where the resolution fails. Then any opening of column p that the verifier ever accepts against ρ* is column p of U⁰(ρ*), and p is not closed. *Proof.* The verifier's last "node" query has digest ρ*, a field of the earlier "ch1" query; by ¬Inv it was already in the log. Each child field of a logged "node" query is the digest of a query made before it, again by ¬Inv. Induct down the path; ¬Coll gives uniqueness. ∎

So by the time α and γ exist, the prover is committed to U⁰. The events are global: the bounds below cover every proof accepted in one execution at once, with Q the total number of queries. Write U⁰ as rows over E: B⁰_0, b⁰_1, b⁰_2, b⁰_3 (from their six coordinate rows) and U⁰_r for r < m.

**Definition (close).** U⁰ is *close* if there are a set A ⊆ L with |A| ≥ n − e and codewords B*_0, b*_1, b*_2, b*_3, u_0, …, u_{m−1} of C that agree with the corresponding rows of U⁰ on all of A. The codewords and the maximal such A are unique: if (A, v) and (A′, v′) both qualify, each pair v_i, v′_i agrees on A ∩ A′, which has at least n − 2e = 658 ≥ k points, so v_i = v′_i; the maximal A is then the set of columns on which every row equals its codeword. (This is the argument of [BCIKS] Remark 4.1.) Fix them. Each u_r agrees with a word over F on at least n − e ≥ k points of F, so u_r has coefficients in F. The *decoded witness* is x*_j[r] = u_r(ζ^j), and e*_r = C_r − Σ_s M_{rs}·u_s.

## 4. Soundness

**Lemma A (first stage).** Fix a "ch1" query (st, root), with its matrix U⁰ and the columns of st's tuple. Over uniform α and γ, the following event Bad has probability at most **ε₁ = n/q⁶**.
- If U⁰ is not close — E1: the word W_α = B⁰_0 + Σ α_r U⁰_r + Σ α_{m+i−1} b⁰_i is within e of some codeword.
- If U⁰ is close — E2: some column η outside A has Σ α_r (U⁰_r − u_r)(η) + Σ α_{m+i−1} (b⁰_i − b*_i)(η) + (B⁰_0 − B*_0)(η) = 0; or E3: the decoded witness is not a witness and c*_γ = Σ γ_r (u_r³ − u_r) + Σ γ_{m+r} (e*_r³ − e*_r) vanishes on S.

*Proof.* E1. The words W_α for uniform α are uniform on the affine space B⁰_0 + span_E{U⁰_r, b⁰_i}. [BCIKS] Theorem 1.6 over the field E, with the code C (D = L, their k equal to k − 1, ρ = k/n, δ = e/n ≤ (1 − ρ)/2, so ε = ε_U = n/|E| by Theorem 1.2), says: if Pr[Δ(W_α, C) ≤ δ] > n/|E| then all the rows agree with codewords on one set of density at least 1 − δ, that is, U⁰ is close. Contrapositive.
E2. A column outside A differs from the decoded column in some row. If only in the row of B_0, the sum is that non-zero difference for every α. Otherwise the sum is a non-constant affine form in α and vanishes with probability 1/|E|. There are at most e such columns: at most e/|E|.
E3. Some (r, j) has x*_j[r] or e*_r(ζ^j) outside {−1, 0, 1}, so c*_γ(ζ^j) is a non-zero linear form in γ: 1/|E|.
The two cases exclude each other, and e + 1 ≤ n. ∎

**Lemma B (second stage; the count).** Fix a "ch1" query for which Bad did not happen, and suppose U⁰ is not close, or is close with a decoded witness that is not a witness. Then for **every** w in E[X] of degree below k and g of degree below g_len, the set Pass(w, g) of columns of U⁰ that are not closed and satisfy (V1) and (V2) has at most **P** elements.

*Proof.* On a column p, (V1) says w(η_p) = W_α[p].
(i) *U⁰ not close.* By ¬E1, W_α differs from the codeword w on more than e columns. |Pass| ≤ n − e − 1.
(ii) *U⁰ close.* Let w* = B*_0 + Σ α_r u_r + Σ α_{m+i−1} b*_i, a codeword that equals W_α on A.
  (a) *w ≠ w*.* On A, (V1) needs w(η) = w*(η), true at no more than k − 1 points. Outside A there are at most e columns. |Pass| ≤ k − 1 + e.
  (b) *w = w*.* By ¬E2 no column outside A satisfies (V1), so Pass ⊆ A. On A the opened column is the decoded one: u[r] = u_r(η), ε[r] = e*_r(η) by linearity of M, and b_i[p] = b*_i(η). So (V2) says Z_S(η)·g(η) = Q*(η) for
  Q* = c*_γ + Z_S·(b*_1 + X^ℓ·b*_2 + X^{2ℓ}·b*_3).
  **This is where the masks being rows of the tested code is used:** b*_i are polynomials of degree below k, so Q* is a polynomial, of degree at most max(3k − 3, 3ℓ + k − 1) = D − 1 (the maximum is the second because ℓ + 2 ≥ 2t). Z_S·g also has degree at most D − 1. If Z_S·g ≠ Q* they agree on at most D − 1 points: |Pass| ≤ D − 1. If Z_S·g = Q* then Z_S divides Q* and so divides c*_γ; by ¬E3 the decoded witness is a witness, against the hypothesis. ∎

*Remark (why not Ligero's mask).* [Ligero] §4.6.3 masks the quadratic test with one extra row of a code of twice the degree, which the interleaved test does not cover. With such a row here, Q* is a polynomial only where that row agrees with one, and my count of passing columns was (n + 3k)/2 in place of (n + k)/2: 192 queries for the same error. I did not prove that count and nothing here depends on it.

**Extractor.** Ext(log, τ, π): read the root from π; build U⁰ from the whole log by first-query resolution (§3, item 3); decode each of the first m rows to the polynomial over F of degree below k within e of it (Berlekamp–Welch); if a row has none, fail; output x_j[r] = u_r(ζ^j) for j < 2E. It runs once, in time linear in the log plus m decodings, and never rewinds. (If U⁰ is close, it finds the u_r of §3 by uniqueness.)

**Theorem 1 (knowledge soundness).** Let P̃ make at most Q queries (the verifier's included) and output (τ, π). Then

Pr[ V accepts (τ, π) and Ext(log, τ, π) is not a witness for τ ] ≤ Q₁·ε₁ + Q₂·ε₂ + 3Q²/2²⁵⁶, with ε₁ = n/q⁶ and ε₂ = (P/n)^t.

At the standard shape ε₂ = (4,424/8,192)¹⁴⁵ = 2^−128.88 and ε₁ ≤ 2^−130.99 (at the 24-bit prime; 2^−136.99 and 2^−142.99 at the others). Since Q₁ + Q₂ ≤ Q, the bound is at most **Q·2^−128.88 + 3Q²·2^−256**.

*Proof.* Assume ¬Coll, ¬Inv. The accepted proof determines one "ch1" query (st, root) made before its α, γ were drawn (§3, items 1–3), and one "ch2" query (ch, w, g). Every opened column is a column of U⁰ that is not closed (item 3) and satisfies (V1), (V2), so the t indices drawn by that "ch2" query all lie in Pass(w, g). If Ext's output is not a witness, then U⁰ is not close, or it is close and the decoded witness, which is what Ext outputs for j < 2E, breaks the range at some j < 2E. Either way Lemma B's hypothesis holds unless Bad happened. So one of these happened:
- Bad at some "ch1" query: at most Q₁·ε₁ by Lemma A, since α, γ are drawn after U⁰ is fixed;
- at some "ch2" query (ch, w, g) whose "ch1" query is not Bad, all t indices fall in Pass(w, g). The indices are independent of α and γ (another oracle point) and uniform, w and g are part of the query, and |Pass(w, g)| ≤ P for every such α, γ by Lemma B. So this has probability at most (P/n)^t per query whichever of the two streams is read first: Q₂·ε₂. ∎

**Theorem 2 (soundness).** If τ has no witness, a prover with Q queries is accepted with probability at most Q₁·ε₁ + Q₂·ε₂ + 3Q²/2²⁵⁶. *Proof.* Theorem 1; no output of Ext is a witness. ∎

**Reading the bound.** A prover that retries the commitment pays against ε₁, one that retries w and g pays against ε₂, and the terms add. Nothing is gained by treating slots separately: the statement is one digest, U⁰ one matrix and c*_γ one sum over all ℓ columns, so E3 is one event of probability 1/q⁶ however many coefficients are false. The quadratic term is the collision bound of a 256-bit digest.

## 5. Zero knowledge

**The view.** For challenges α, γ and a set T of s ≤ t distinct columns, the algebraic view is (U[·, p])_{p∈T}, w, g. Call a triple *passing* if (V1) and (V2) hold at every p in T, with w of degree below k and g below g_len.

**Lemma C (the view is uniform).** For every witness, every α, γ and every T with |T| ≤ t, the honest prover's algebraic view is uniform over the passing triples.

*Proof.* Let Z_T = Π_{p∈T}(X − η_p).
1. *Witness rows.* p_r(η_p) = (fixed) + Z_S(η_p)·ρ_r(η_p), with Z_S(η_p) ≠ 0. Evaluation of polynomials of degree below t at s ≤ t distinct points is onto F^s, so (ρ_r(η_p))_p is uniform; the rows are independent. The mask rows have degree below k > t, so their entries at T are uniform too. So the opened columns are uniform in F^((m+24)s).
2. *Given the columns*, each mask is (its interpolant through its opened entries) + Z_T·(a uniform polynomial of degree below k − s), independently: B_0 = I_0 + Z_T·B′, b_i = I_i + Z_T·b′_i.
3. *g.* Let q_γ = c_γ/Z_S, of degree at most 3k − 3 − ℓ < g_len (again ℓ + 2 ≥ 2t). Then g = (q_γ + Σ X^{(i−1)ℓ} I_i) + Z_T·Σ_{i=1..3} X^{(i−1)ℓ}·b′_i. The blocks X^{(i−1)ℓ}·b′_i cover degrees [(i−1)ℓ, (i−1)ℓ + k − s), and k − s ≥ k − t = ℓ, so consecutive blocks abut or overlap: the sum is a linear image onto all polynomials of degree below 2ℓ + k − s, hence uniform there. So g is uniform over the polynomials of degree below g_len with g(η_p) = q_γ(η_p) + Σ η_p^{(i−1)ℓ} b_i[p] for p in T. These values are functions of the opened columns: q_γ(η_p) is the cubic sum of (V2) divided by Z_S(η_p). That set is the set of g that satisfy (V2) at T.
4. *w*, given all of the above, is (a fixed polynomial of degree below k) + Z_T·B′, with B′ uniform and used nowhere else: uniform over the polynomials of degree below k with the values (V1) prescribes at T. ∎

For |T| = t the map from coins to passing views is a bijection; `proof::tests::every_passing_view_comes_from_exactly_one_choice_of_coins` computes its inverse and checks it at 16 columns and 4 queries.

**Simulator.** Sim(τ), with the right to program H:
1. draw α, γ uniform and t indices uniform; T their set;
2. draw the columns at T uniform; draw g uniform among those satisfying (V2) at T and w among those satisfying (V1) (interpolate the prescribed values, add Z_T times a uniform polynomial);
3. draw salts for T and hash those leaves honestly; give every other leaf a uniform 32-byte value; hash the tree; draw ch uniform;
4. program "ch1"(st, root) = ch, "combine"(ch) = the stream encoding (α, γ), "ch2"(ch, w, g) = the stream encoding the indices; output root, w, g and the openings.

**Theorem 3 (zero knowledge, programmable random oracle).** For a distinguisher with Q queries that may know the witness, one proof from the honest prover (with uniform coins) and one from Sim differ in distribution by at most ε_zk = Q·2^−128 + 3(Q + 1)·2^−256 + n²·q^−24.

*Proof.* In the honest proof α, γ and the indices are oracle answers at points that contain the fresh root, respectively the fresh ch, so they are uniform and independent of everything earlier unless those points were queried before (at most 2(Q + 1)/2²⁵⁶). Given them, the algebraic view is distributed as in step 2 by Lemma C. A closed leaf's digest is the oracle at (salt_p, column); the distinguisher may know the column (given the witness and t opened columns the rows are determined), but the salt is uniform in 16 bytes and appears nowhere else, so the digest is uniform unless a query hits that salt. The closed columns are pairwise distinct except with probability n²·q^−24 over the prover's coins (the 24 mask rows take independent uniform values at two distinct points), so a query, which names one salt and one column, can hit at most one closed leaf, and does with probability 2^−128: at most Q·2^−128 over the whole proof. Sim's programming fails only if a programmed point was queried before, which is covered by the same 256-bit terms. ∎

The honest prover's coins are a hash of the statement digest and the member's seed; the theorem takes them uniform.

## 6. Binding to member, epoch, first slot, slot count and pairs

**What is hashed.** st is a digest of an injective encoding of all of τ, and st enters ch, so α, γ, the indices and therefore acceptance depend on every field of τ. `Setup::admit` builds τ from its own arguments and the posted pairs, and refuses a registration whose number of pairs is not the slot count.

**Theorem 4 (a proof is of no use under another tuple).** Let an adversary with Q queries receive honest proofs π_1, …, π_N for tuples τ_1, …, τ_N of its choice with witnesses of the honest parties, and output (τ*, π*) with τ* ≠ τ_i for all i. Let Ext take the adversary's log together with the N proofs. Then

Pr[ V accepts (τ*, π*) and Ext is not a witness for τ* ] ≤ Q′·2^−128.88 + 3Q′²·2^−256 + N·ε_zk + N·n·Q·2^−256,

with Q′ = Q + 15·t·N (the leaf and node queries that verifying the N proofs makes), and ε_zk evaluated at Q + 2,034 + (N − 1)(2n + 4) queries: the distinguisher of each hybrid step runs the adversary, the verifier (14t + 4 queries) and the other N − 1 provers or simulators. At N = 2,048 the third term is about 2^−92 beyond the first.

*Proof.* Replace the N proofs by Sim's, one at a time; by Theorem 3 the joint distribution of the adversary's view and log moves by at most N·ε_zk. Now the programmed points are ("ch1", st_i, root_i), ("combine", ch_i), ("ch2", ch_i, w_i, g_i). Since τ* ≠ τ_i, outside Coll st* ≠ st_i, so the "ch1" point of the output is not programmed and its ch* differs from every ch_i: its α, γ and indices are fresh oracle answers. Add to the log the leaf and node queries of the N proofs' openings, which are public. The closed leaves of the simulated trees are uniform values that are the digest of no query, and a later query with such a digest is an instance of Inv on the enlarged log, because every revealed value of a simulated proof is a field of a logged opening query. What needs the last term is another event: an adversary query whose input equals that of a tree query the simulator made off the opened paths. Both children of such a node are unrevealed, so this is a guess of a 256-bit value: at most N·n·Q·2^−256. Outside it, unopened positions resolve to closed columns in any U⁰. Theorem 1's proof then applies verbatim to the enlarged log. ∎

**Consequences.**
- *Replay.* A registration admitted for (member, epoch number, first slot, slot count, pairs) is a proof for that τ only. Posting it under another member, epoch number, first slot or slot count, or with any pair changed, is the case τ* ≠ τ_i with no new knowledge: Ext would have to produce openings from a log that contains none of the leaves.
- *Copied keys.* If a member gets pairs admitted that contain a column of an honest member, Ext outputs a ternary opening of that column from the copier's own queries and public data. The honest proofs can be replaced by simulated ones (Theorem 3), so this is an algorithm that opens an honest key from the keys alone, which the key-side assumption of S (module-LWE with ternary secret and error) excludes. This last step is a reduction I state and have not written out with its loss. "From the keys alone" does not describe the protocol either: the honest member also publishes x + c·y for the slots it used. So the reduction has to run alongside the release argument of construction S (the one-time-pair step of silent-tibe §4.4), which is itself a sketch.
- *One encoding.* The verifier accepts one byte string per (root, w, g, openings): elements at or above q, non-zero padding and trailing bytes are refused. Theorems 1 to 4 do not need this; it makes the proof bytes themselves a function of the proof. `a_second_encoding_of_a_proof_is_refused` exercises it.

## 7. What changed in the code for this note

Nothing in the protocol: the proofs go through for the system as built on 22 December. Three things changed beside it.
- The two checks that had no observable mutation (elements below q, zero padding) are now observable: a prover that sends w or g with an element written as itself plus q, or with a padding bit set, and is consistent from there on, is accepted by a verifier without the check and refused by this one. The test hook `prove_any` now edits the bytes of w and g for that. Both mutations are in `mutations.py`.
- Rank 5 is the specified parameter set: `Setup::new(seed, n)` is rank 5 and `Setup::comparison_rank_4` is the labelled comparison. The tests of the proof and of registration run at rank 5.
- `Shape::challenge_bits` asserts Lemma A's n/q⁶.
- After the referee's report (REFEREE.md): the definition of Inv, first-query resolution, the direct uniqueness argument, the accounting of Theorem 4, the attribution of the e < d/2 row test, and the note on released keys in §6. No bound moved.

## 8. Not covered

- The quantum random oracle model. Theorem 1 reads the prover's classical query log.
- Theorem 3 is for an honest verifier's challenges as the oracle draws them, with a programmable oracle and 16-byte salts; it is statistical, not perfect.
- The reduction in §6 from a copied key to module-LWE, and the uniqueness of a key's ternary opening, which nothing here needs.
- The code against this text: the tests check the verifier's behaviour and the bijection of Lemma C at toy size, not the bound of Lemma B. A measured forging rate at toy parameters was not built.
- SHAKE256 as a random oracle with 32-byte digests: the 3Q²·2^−256 term is the classical collision bound.
