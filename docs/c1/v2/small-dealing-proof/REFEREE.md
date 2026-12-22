# Referee report on `small-dealing-proof.md`

2026-12-22. On `docs/c1/v2/small-dealing-proof.md` and its scripts at commit `8b44a44`; the crate at `89dae4d` (the release path as committed, before the echo rule that is being written in the working tree).
Tags as in the note: [READ] source read for this report; [RAN] run here; [PROVED] proved here; [INFERRED] reasoning that is not a proof.
Read: the note and `model.py`, `bounds.py`; `v3s.rs`, `dealing.rs`, `shamir.rs`, `release.rs`, `validator.rs`, `params.rs`, `msg.rs`, `pqtr-core/src/merkle.rs`; `theorem.md`; `consistency-liveness.md` §2.2 to §2.9; ENP24 (2024/959) Definitions 6 and 7, Figures 2, 3, 10, Theorem 3, Algorithms 1, 2, 5, 6; the bus notes of the rules lane and the report `docs/c1/v2/REFEREE.md` on `theorem.md`. Also read: the detection lemma of `papers/tske/main.tex` (statement and proof through step 5), which is Lemma D of `theorem.md` word for word except that the paper asks u ≥ 1 where `theorem.md` writes u > 0; the constants in use are u = 2.15 and 2.3. Not read: 2026/1920 beyond its first page (the note no longer uses it; Lemma D replaced its Lemma 4.1).

## 0. Verdict

**Implement the design of §1 (masked combinations, t₁ by the formula), with the changes of §10.** Theorem A is correct: I found no gap in its six steps, the order of the hashes, or the extraction. Theorem B, the privacy claim, Lemma U′, the blame table and the rejection of share recovery are correct. Every figure of `bounds.py` recomputes and both scripts rerun to identical output.

What has to change:

1. **The alternative of §2.7 is stated with the wrong quorum and with a claim that is not established.** "2f + 1 echoes" does not give one w at n = 2000, f = 666: two sets of 1333 among 2000 can meet in exactly the 666 corrupt validators. The quorum has to be n − f (the rules lane's code uses that). And an echo makes w unique, but it does not make secrecy independent of the dealings: with inconsistent shares on the holders the adversary still chooses which w is certified, after it has seen the honest part of w, and Hyb4 and Hyb5 of `theorem.md` need the known part of w fixed before any ω (§7 below). So "then secrecy needs no dealing soundness at all" is a gap, not a result.
2. **Corollary 1's "every W-certificate defines the same w" needs a term for the decoder.** `certify` accepts rows on 3 random column combinations whose seed the adversary can vary offline; a certificate with a different w passes with probability q⁻³ per attempt: 2^-119 (61-bit modulus) or 2^-122 (62-bit) for 2^64 attempts, above every other term of the note. One more combination removes it (§2 below). The report on `theorem.md` found the same.
3. **The search of §2.5 is not a generic decoding problem.** With shares that are evaluations of polynomials of degree f + 10, whether a set S passes the four projected combinations depends on S only through nine power sums of its points. Finding S is a subset-sum problem in Z_q^9 with 1999 items, which the 16-list generalised-birthday algorithm solves in about 2^112 time and memory [INFERRED; the reduction is [RAN] at toy size, Appendix]. So t₁ = 0 without a unique w is below a 128-bit level by a known algorithm, in addition to having no proof.
4. Two repairs to the text of the proofs, neither changing a bound (§2, §3).

On the choice between the two options: I would take the design, not t₁ = 0 with an echo. Reasons in §7.

On today's 384-polynomial proof at n = 2000: the note is right that the statement "all honest validators that accept hold shares of one polynomial, for every schedule" has no proof. I could not supply one. I can show that it is not the fixed-set bound: there are strategies with success probability 1332·2^-384 (computable) and about 2^-355 (the accepting set exists; finding it is infeasible) per challenge (§3). Neither is a threat. With the code as committed, secrecy at n = 2000 in a Prep session that is not synchronous rests on that unproved statement and on the q⁻³ term of item 2.

## 1. Secrecy depends on share consistency (note §2.5, §0 item 2)

**Correct.** [READ `release.rs` `certify`, `WCert::verify`, `on_certified_polynomial`; `validator.rs` `prep_finish`, `make_pre`, `make_rel`, `progress`, `on_wcert` at `89dae4d`]

- A W-certificate is any 2f + 1 validly signed ω of one instance (height, pool, id, record digest) that `decode_interleaved` puts on one polynomial of degree ≤ f. Nothing else is required of it.
- `on_wcert` takes the first certificate that verifies when the validator has no w yet. It checks the identity and the record digest. It does not compare with the validator's own ω, and it could not usefully: a validator outside S₁ can be shown the certificate built on S₁.
- `progress` takes w from the first 2f + 1 agreeing ω the validator itself holds, so no `WCert` message is needed: corrupt validators send different ω to different honest validators.
- `make_rel` computes c₀ = Decomp₀(t − w) from whatever w the validator holds and sends ζ = [p₁]_i + [s]_i·c₀. `RelMsg` carries a digest of w, which separates the two groups in `combine`, and binds nothing else. The pool state allows one identity per pool and one ζ per validator; it has no notion of one w per pool.

So if the honest holders of a pool (those for which `without_share` is empty, at least f + 2 of them) send ω that are not on one polynomial, which is the generic case when their aggregate shares are not (ω is a fixed R_q-linear image of the share), there are (f+1)-subsets S₁, S₂ whose interpolants differ at 0 (take S₂ = S₁ with one member exchanged: the difference of the interpolants is c·∏(X − α_l) over the f common members, nonzero at 0). The corrupt validators complete each to a certificate. From one honest ζ under each, after subtracting the corrupt dealers' part, and its own f evaluations, the adversary has f + 1 points of P₁ᴴ(X) + S(X)·c₀ and of P₁ᴴ(X) + S(X)·c₀′, hence s·(c₀ − c₀′) and s. The rules lane ran this on the crate (`c1v2_shares_on_two_polynomials_give_two_w_and_the_master_secret`, commit `89dae4d`) [READ the test: the dealer shifts one coefficient for two validators and redeals until the challenge column is zero, at 8 rows]; my reading agrees with what the test does.

The precondition is the whole content: an accepted dealing whose shares are inconsistent on f + 2 honest holders. That is what §2.4 to §2.6 of the note are about.

## 2. Theorem A

**Correct**, with one sentence to add to §2.2 and one term to add where it is used.

*Step 1 and the count.* A set is on one polynomial of degree ≤ f iff every (f+2)-subset is: fix f + 1 members, each further member lies on their interpolant. For f + 2 points the dual code has dimension 1, so one syndrome per subset. With a corrupt dealer at most n − 1 positions are honest; fewer corruptions do not add positions. C(n−1, f+2) is right, and using C(n, f+2) would not change any t₁ [RAN].

*Step 2.* For a fixed S with a = Σκ_{S,i}z_i ≠ 0 the combined syndrome is μ + Σ_{j=1}^{M} a_j γ^j with μ = Σκ_{S,i}m_{c,i} chosen by the dealer: a polynomial in γ of degree between 1 and M, so at most M roots, γ = 0 included. The mask must enter with coefficient 1 and the powers must start at 1: if z₁ had coefficient γ⁰ the dealer would cancel a syndrome (a₁, 0, …, 0) with μ = −a₁. The γ_c are independent oracle values, so (M/q)^t₁ per subset. A syndrome with a = 0 and μ ≠ 0 is not in the event and does not need to be: those parties fail (b), and the statement is about z. The bound is on the existence of a bad subset, so it does not matter whether the dealer can find one.

*Step 3, and whether g can steer the candidate.* A(g) is defined from Ext(h, ·), γ and g alone. Any f + 2 of its members have vanishing combined syndromes because g_c has degree ≤ f, so outside E_comb their shares are on one polynomial. A dealer can choose g to select which consistent group is A(g); each choice is a different point of H_R. That is one candidate per R-query, which is what Lemma D is charged for. I see no way to obtain two candidates under one R: R's point contains h and the digest of g, and P_g is a function of (Ext(h, ·), γ(h), g).

*Order of the queries.* If H_R is queried at (…, h, digest(g)) before H_G at (…, h): Ext(h, ·) is fixed at that query (first appearance of h in any of the three oracles) and g is fixed by its digest; γ is then a later, independent oracle value. P_g is a function of fixed data and γ; R is independent of γ. So Pr[E_det] is an average over γ of a probability over R, each at most 2^-192. The same holds for E_proj with D. Correct as argued.

*Extraction.* Standard, and the bound Q²/2^255 covers it. **Add to §2.2**: g is extracted from its digest in the same way as an opening from its leaf (the R-query names digest(g); a g found afterwards with that digest is one of the excluded collisions). The note uses this in step 3 without saying it.

*Roots reused.* The leaf preimage contains session, block, dealer and party [READ `v3s::leaf_hash`; the note keeps these fields], and a root has one preimage tree outside the collision event. Under any other (session, block, dealer) prefix no honest party's opening verifies, so a reused root gives nothing. The leaf prefix `"c1v2/v3s-leaf"` and the node prefix `"pqtr/v1/node"` differ [READ `merkle.rs`]; the new strings `c1v3/H_G`, `H_R`, `H_D`, `g`, `leaf` are pairwise prefix-distinct. `keccak(parts)` concatenates without framing, which is sound here only because every field before the variable-length tail has a fixed length or is prefix-free (the session domain strings); keep it so (the count of g's coefficients is fixed by (f, t₁), which are hashed).

*Steps 4 to 6.* Correct. Step 6 uses f + 1 roots of a polynomial of degree ≤ f; the receiver computes the constant term D_c·v₀ itself and v₀ is in D's point, so the dealer has no freedom there.

*Totals.* 2^-127 + 2^-128 + 2^-128 + 2^-180 (or 2^-184) = 2^-126.0 at 2^64 calls [RAN]. The combination term is in fact 2^-223.6 per query at n = 2000, 2^-211.3 at n = 1000, 2^-204.4 or 2^-198.4 at n = 100; with one combination fewer it would be 2^-174.7, 2^-162.4, 2^-155.5 [RAN].

*Where it is used (Corollary 1).* "Every W-certificate contains f + 1 honest ω and therefore defines the same w" is true of a certificate checked exactly. The code checks agreement on `COMBINATIONS = 3` random combinations of the 4096 columns and then interpolates the first f + 1 agreeing rows in signer order [READ `shamir.rs` `decode_interleaved`, `agreeing_rows`]. The seed is a hash of the signed digests, and a signed digest is a hash of (context, signer, body) [READ `msg.rs`], so a corrupt signer varies its ω and recomputes the seed without signing anything. Corrupt rows Ω(α_r) + λ_r·e pass when the three combinations vanish on e: q⁻³ per attempt, and if a corrupt signer is among the first f + 1 the certificate gives w′ ≠ w. That is the two-certificate break of §2.5 with probability Q·q⁻³. **Repair:** raise `COMBINATIONS` to 4 (Q·q⁻⁴ ≤ 2^-180 at 2^64), or add Q·q⁻³ to ε_A where Corollary 1 is used for secrecy. I would change the constant.

## 3. Theorem B; today's proof (note §2.3, §2.6)

**Theorem B: correct, with a repair of wording.** As written, E_sep is "some i ∈ S₀∖T has a nonzero difference and R·a + b′ = 0", which by a union bound has probability up to (|S₀| − f − 1)·2^-384, not 2^-384. The proof needs less: let i* be the first index of S₀∖T whose difference is nonzero (it is fixed before R), and let E_sep be "R·a_{i*} + b′_{i*} = 0". If every member of S₀ accepts, the equation holds at i*, so ¬E_sep gives that no such i* exists. With that definition the bound 2^-384 stands and nothing else changes. The parenthesis "for the first such i the pair is fixed before R" shows this is what was meant. The entries of R are 0 with probability ½ and ±1 with ¼ each [READ `Challenge::derive`: two bits, `1x → 0`], and q is an odd prime, so the three values of r_s·a_s are distinct.

**ENP24 proves the fixed-set statement and no more.** In its soundness game the adversary names S before it produces the sharing (Figure 2, line 2; Hybrid2 programs R on the shares of S). `theorem.md` §7 uses it with S = H under the hypothesis that every honest validator holds every qualified share. Correct as the note says.

**Today's proof, a set chosen after R.**
- n = 100: C(99, 35)·2^-384 = 2^-294.8 per R-query [RAN]. For one subset the probability is at most 2^-384 (a syndrome with zero x-part has a nonzero y-part and never passes). Correct.
- n = 1000, 2000: the union bound is void, and I agree there is no proof. Two strategies show the true bound is not 2^-384 [PROVED for the first; the second is a count]:
  1. *One clean core and many petals.* Let f + 1 honest positions hold shares of a polynomial P, and give each other honest position j the share P(α_j) + e_{c(j)} with a different x-coordinate c(j). Position j passes iff column c(j) of R is zero. Success: (n − f − 2)·2^-384 = 1332·2^-384 at n = 2000, and the dealer computes the set.
  2. *Higher-degree sharings.* Share one x-coordinate with an extra term u·X^{f+1} and the y-coordinates 1, …, m−1 with u·X^{f+1+t}. A set S of f + 2 parties passes iff column 1 of R is (−h₁(S), …, −h_{m−1}(S), 0, …, 0), with h_t the complete homogeneous symmetric polynomial of the points of S [RAN at toy size, Appendix]. There are 2^1832 sets and each target costs 62 bits per moment, so for m − 1 ≤ 29 a set exists for every ternary prefix: the success probability is 2^-(384−29) = 2^-355, by existence. Finding the set is a subset-sum problem in Z_q^{m−1}; it is feasible for two to four moments, a gain of 2^2 to 2^4.
  A proof would have to bound, over all share matrices, how many subsets can have syndromes on which ternary rows concentrate. The first strategy shows the answer is at least n; I do not know the truth. The statement the note makes in §2.6 is exact: no attack, no proof.
- *The norm for a chosen set.* Also as the note says: the candidates are the interpolants of the (f+1)-subsets, and nothing fixes one before R. The count C(n−1, f+1) is what a union bound pays; the candidates a dealer can make short are far fewer (they are x + Σ j_t·e_t for small integers j_t, again by a moment count), but there is no proof of a bound. The design removes the question.

So for the n = 2000 profile as committed: in synchronous sessions Theorem B (or ENP24) covers it. Otherwise uniqueness of w rests on an unproved statement whose best known violation has probability about 2^-355 per challenge, and on Q·q⁻³ from the decoder.

## 4. Norm soundness (Theorem A steps 4 to 6, Lemma D)

**Correct.**
- Lemma D is applied to x = the centred representative of P_{g,x}(0), any vector of Z_q^N, and y = P_{g,y}(0), any vector. The lemma is stated for exactly that (‖x‖ ≥ b, any y, q ≥ 40·b); its step 5 handles a coordinate of size up to q/2 [READ `theorem.md` Lemma D]. With ρ·b² = B′² the event is "the public norm test passes".
- One candidate per R-query: §2 above.
- `proven_slack` is unchanged: 11.046 and 12.457 at 2^-192, 9.130 and 10.296 at 2^-128, from `b_r`, `norm_bound` and ρ recomputed independently of `detection.py` [RAN].
- The modulus condition q ≥ 40·b holds with q/b = 2^13.98 (P-R4096, masks), 2^17.82 (N2000, masks), and 2^11.98 for P-R4096-spec-Q40, which the note's item 6 does not list [RAN]. All are far above 2^5.32.
- v₀ is in D's point; the constant term of u_c is never read from the proof. The mutations "the constant term of u read from the proof" and "D derived without v₀" in §8 are the right ones.

## 5. Privacy (note §3)

**Correct.**
- *g.* m_c(X) is a uniform polynomial of degree ≤ f, independent of x(X), y(X); γ is an oracle value. So g_c = m_c + (a polynomial fixed by z and γ) is uniform and independent of z(X). Given the corrupt parties' mask shares it is uniform on the polynomials with the |C| prescribed values g_c(α_i) = m_{c,i} + Σγ^j z_{i,j}; the set has dimension f + 1 − |C| ≥ 1, so the argument is the same for |C| < f. The simulator's order (mask shares, tree, γ, then g) is the right one: the corrupt mask shares are in the leaves that fix γ.
- *g and v(X).* Given x(X), y(X) and the corrupt openings, g is uniform on its set, so it is independent of v(X) = R·x(X) + y(X).
- *v(X).* The coefficients of y(X) above the constant are uniform and independent, so given (R, v₀) and the corrupt (x_i, y_i), v(X) is uniform on the polynomials with those f + 1 or fewer prescribed values, and independent of x beyond v₀. u is D·v(X) without its constant term, and D needs no programming.
- *Programming H_R.* The point contains a root of salted honest leaves, so it is unqueried except with the probability the fragmentary-knowledge game already pays. The digest of g adds nothing to that.
- *The hint.* The published pair is (R, v₀) with the same widths and the same retry (`deal_inner` redeals the block with fresh y, coefficients and salts and keeps x [READ]; the design adds a fresh μ). Lemma L holds as stated; no new term.

## 6. Liveness, blame, recovery (note §2.8, §4)

**Lemma U′: correct.** Lemma U uses the check through completeness with probability 1 and through the verdict being a function of (header, ciphertext, key). (b) and (c) are identities for an honest dealer; `judge_open` re-runs the same function [READ]. The proof of Lemma U goes through with the names changed.

**An honest validator without a share: correct, with one precision.** Under the schedule of `consistency-liveness.md` §2.4 the pool is unusable and, with the design, w is unique or absent (Corollary 1, plus the decoder term of §2). "It costs that pool's release and nothing else" should say what §2.4 there says: the adversary can obtain the key of that decided height while no honest validator does, until the retry. That is unchanged by the proof system.

**Blame: correct.** Every verdict is a deterministic function of signed data; an honest dealer's committed envelope passes with probability 1; an honest complainer opens only an envelope that fails. No row of the table names an honest party.

**Recovery from other validators: as dangerous as stated, and slightly more.** A corrupt requester that receives one honest aggregate share has f + 1 points of the pool's polynomials, so all of P₁(X); every honest ζ_i then gives [s]_i·c₀, hence an honest share of s for each ζ it sees, and s. Rule 7 (the dealer resends its committed ciphertext) reveals nothing new. Theorem A covers a share accepted late, since A is the set of all honest validators that ever accept.

## 7. The alternative: t₁ = 0 and an echo of digest(w) before ζ (note §2.7)

**Uniqueness of w: correct with a repair.** An honest validator echoes one digest per pool; two digests with a quorum each share an honest echoer when two quorums intersect in more than f validators. That needs quorum ≥ ⌈(n + f + 1)/2⌉; n − f satisfies it and can be reached by the honest validators alone. 2f + 1 satisfies it only when n = 3f + 1, which the n = 2000 profile is not (n = 3f + 2: intersection ≥ 2·1333 − 2000 = 666 = f). The rules lane's `Setup::echo_quorum` is n − f [READ, working tree]; the note's text should say the same.

**"Then secrecy needs no dealing soundness at all": gap.** With an echo, an accepted dealing that is inconsistent on f + 2 honest holders no longer gives two w. It gives the adversary the choice of w. The honest ω are public before any certificate exists; from one of them and its own f points the adversary knows the honest dealers' part w_hon. It then decides which (f+1)-subset S of the holders is certified first everywhere, so w = w_hon + κ_S with κ_S the interpolant at 0 of the corrupt dealers' parts on S, chosen after seeing w_hon. Hyb4 of `theorem.md` samples a uniform u and sets w = t − u with the known part already named (the `ask` of the round game precedes the release tuple), and Hyb5 needs c₀ = Decomp₀(u) for that u. A w selected as a function of w_hon gives c₀ = Decomp₀(u − κ(u)): not the challenge law of the Hint-RLWE game, and Lemma B (the bound B_hint on the sum of M(c_i)ᵀM(c_i)) is a statement about uniform u_i. (C4) holds with no margin by construction. A family κ_S = θ_S·e is cheap to arrange: one extra term e·X^{f+2} in the corrupt dealer's sharing makes θ_S a function of Σα_i and ∏α_i over S, and a set with a wanted θ_S is a 62-bit subset-sum. For a generic e, different θ give nearly independent c₀ = Decomp₀(u − θ·e), so the adversary picks the best of as many c₀ as it cares to compute, per pool.
I do not claim an attack: the selection needs an inconsistent accepted dealing in each pool it is used on, and with t₁ = 0 each costs the search below. But the proof of Theorem 1 does not go through with an echo alone. It needs either the consistency statement after all (so that there is one κ), or a hint lemma for challenges the adversary selects. The report on `theorem.md` says the echo "makes the sentence in `theorem.md` true"; on this point the two reports differ. The proof lane, working separately, reached the same conclusion as this section while this report was being written (bus note of 2026-12-22 10:17 UTC: with the echo, Theorem 1 keeps a term for "some released pool has two certificates with different values", which is share consistency on the honest holders).

**What stands between the adversary and an inconsistent accepted set when t₁ = 0** [INFERRED; the reduction RAN at toy size, Appendix]. Let the dealer share with polynomials of degree f + m, so that w(X) = W₀(X) + Σ_{t=1}^{m} ρ_t·X^{f+t}, and publish v₀ = W₀(0). For a set S of f + 2 parties and each c ≤ t₂, with d_t := D_c·ρ_t, the word (0, D_c·v₀), (α_i, D_c·w_i)_{i∈S} has degree ≤ f iff

  d₂ + Σ_{t≥3} d_t·h_{t−2}(S) = 0 and d₁ + Σ_{t≥3} d_t·(h_{t−1}(S) − h₁(S)·h_{t−2}(S)) = 0.

These are 2·t₂ = 8 equations in the moments h₁(S), …, h_{m−1}(S). With m = 10 the dealer fixes h₁, solves the 8 linear equations for h₂, …, h₉, and needs a set S with nine prescribed power sums: a subset-sum problem in Z_q^9 (558 bits) over 1999 items with a fixed number of terms. Solutions exist in abundance (2^1832 sets), and the generalised-birthday algorithm with 16 lists of about 2^112 partial sums (each list from 42 of 124 items; C(124, 42) ≈ 2^111, just enough) finds one in about 2^112 time and memory. I did not look for better algorithms; the points are roots of unity of order 2048, which may help further. So §2.5's "we know no algorithm" should read: a known algorithm at about 2^112. More projected combinations raise it (t₂ = 6: 13 moments, 806 bits, lists of 2^161 where 124 items give 2^111), but that is a heuristic, not a bound. The masked combinations are a different matter: 42 of them ask for more than 42 moments, 2604 bits against 1832, and no set exists, which is Theorem A.

**Cost** [RAN]. The echo: n signed digests per height, 6.7 MB at n = 2000, and one message delay before ζ. The masked combinations: 552 MiB of the 747 MiB a validator receives per pool at n = 2000 (76 MiB of 160 at n = 1000; 0.2 of 7.5 at n = 100).

**Which I would take: the design.**
- It is the only one of the two with a complete proof of what the protocol's theorems use, for every schedule: one w; the known part of w fixed before any ω; and a norm bound for every qualified dealer with f + 1 honest holders. The echo gives the first only.
- At n = 100 it costs 3 kB per header. The question exists only at n ≥ 1000.
- At n = 2000 the 552 MiB per pool can be roughly halved without touching the argument (§10, item 8).
- The echo and the design are not exclusive. If the echo lands for the code as it is today, it turns the two residual terms of the design (ε_A, and the decoder) from "loss of s" into "the adversary chooses w", at the price of a delay on every release. That is a decision about latency; the proof does not need it once Theorem A is in.
- t₁ = 0 with an echo is defensible only for deployments that run Prep synchronously, or after Theorem 1 has been proved for a selected w. Until then it would trade a proved statement for a 2^112 search.

## 8. Figures and scripts

- `python3 -I docs/c1/v2/small-dealing-proof/model.py` and `bounds.py`: both exit 0 with output identical to `model.out` and `bounds.out` [RAN, 41 s and 6 s].
- Independent recomputation, from the crate's size formulas (`sim::header_wire_bytes`, `v3s::proof_wire_bytes`, `Envelope::wire_bytes`, `dealing::encode_openings`) and exact integer arithmetic [RAN]:
  - both moduli are prime with q ≡ 1 mod 8192; log₂ C(n−1, f+2) = 89.20, 914.14, 1831.61; t₁ = 6, 24, 43 (61 bits) and 6, 23, 42 (62 bits), by the integer inequality;
  - headers 202,574 → 14,450 (11,340); 1,959,374 → 151,884 (29,640); 3,909,422 → 487,338 (49,952); 205,838 → 14,630 (11,468); 1,991,438 → 149,140 (30,068); 3,973,454 → 484,932 (50,714); envelopes and "received per pool" as in the table of §1.6 (19.36 → 7.34 MiB, 5.06 GiB → 747.5 MiB, 194.6 MiB at t₁ = 0); DKG 102,990 → 8,928 and 1,988,430 → 244,169;
  - §2.5 and §2.6 counts: −398.8 / −406.8, 426.1 / 418.1, 1343.6 / 1335.6; −294.8, 530.1, 1447.6;
  - ε_A at 2^64 calls: 2^-126.0;
  - the time table: 0.100 ms + 2.023 ms per MB, 0.78 ns per multiply-add; 2.57 and 2.50 ms at n = 100; 3.91 and 2.56 ms at n = 2000; pools 0.17, 5.21, 3.41 CPU-seconds; dealer g 365,750,784 multiply-adds.
- §5 of the note is arithmetic on measured parts, as it says. Nothing in it is a measurement of the new proof.
- Small inconsistency: §0 item 5 calls the t₁ = 0 proof "47 kB" (the two proofs, 2·23,654 B) where the table has the 50,714 B header.

## 9. Verdict per statement

| Statement | Verdict | Place |
|---|---|---|
| §0 item 1, §2.5: four combinations are sound only for a set fixed in advance; the counterexample | correct; sharpen | the count is right; the search has a known algorithm at about 2^112 (§7) |
| §0 item 2, §2.5 "what it costs": inconsistent holders give two W-certificates and s | correct | §1; reproduced on the crate by the rules lane |
| §2.2 extraction | correct with repair | say that g is extracted from its digest |
| Theorem B | correct with repair | define E_sep on the first index with a nonzero difference (§3) |
| Theorem A | correct | §2 |
| t₁ formula and values | correct | [RAN]; compute it in integers in the code (§10) |
| Remarks of §2.4 (count over subsets, g before R, slack, totals) | correct | 2^-126.0 at 2^64 |
| §2.6 today's proof: proved at n = 100, no proof at n ≥ 1000; norm not covered | correct | I add lower bounds 1332·2^-384 and about 2^-355 (§3) |
| Corollary 1 | correct with repair | add Q·q⁻³ for `certify`, or `COMBINATIONS = 4` (§2) |
| Corollary 2 | correct | Theorem B with S₀ = H under Lemma U′ |
| "For `theorem.md`": one more term ε_A(Q) for Theorem 1 | correct with repair | plus the decoder term |
| §2.7 the echo: two quorums of 2f + 1 share an honest echoer | wrong at n = 3f + 2 | quorum n − f (§7) |
| §2.7 "then secrecy needs no dealing soundness at all … t₁ = 0 is enough" | gap | the adversary selects w (§7) |
| Lemma U′ | correct | §6 |
| §2.8 without a share: secrecy, release, blame, norm | correct | add that the adversary alone may hold that height's key until the retry |
| §2.8 recovery rejected | correct | §6 |
| §3 privacy claim, simulation, hint | correct | §5 |
| §4 blame table | correct | §6 |
| §1.6, §5 cost tables, `bounds.py` | correct | §8 |
| `model.py` | reruns, identical | §8 |

## 10. Changes asked for

Required before or with the implementation:
1. §2.2: one sentence, g is fixed by its digest at the R-query.
2. Theorem B: E_sep on the first index i* with a nonzero difference.
3. `shamir::COMBINATIONS` = 4, with its test `c1v2_combination_count_meets_2_128` restated for Q attempts; or the term Q·q⁻³ in Corollary 1 and in Theorem 1. The rules lane's working tree takes a third way: a salt private to the decoding validator goes into the seed, so the test cannot be evaluated offline and the term becomes (decodings a validator runs)·m·q⁻³ [READ its bus note; the code is not committed and I have not read it]. That is acceptable if the number of decodings per validator and height is bounded by a rule and stated; a fourth combination needs no such count.
4. §2.7: echo quorum n − f.
5. §2.7: replace "then secrecy needs no dealing soundness at all" by the open point of §7; do not ship t₁ = 0 for a profile on that sentence.
6. §2.5: state the moment reduction and the 2^112 estimate in place of "we know no algorithm".
7. `Setup::masked_combinations()`: t₁ defines the shape of every proof, so every validator must compute the same value. Use the integer inequality itself (big integers at setup, or a table per profile checked by a test), not logarithms in f64 with a test beside them.

Optional, for n ≥ 1000:
8. *One family of masked combinations per dealing instead of one per block.* A Prep dealing has two blocks; the design publishes t₁ polynomials for each. Let γ := H_G(…, h⁽¹⁾, h⁽²⁾) and g_c := m_c + Σ_j γ_c^j·z_j over the concatenation of both blocks' (x ‖ y), M = 8576 + 4480 = 13,056, with the mask shares in one of the leaves. t₁ stays 42 at n = 2000 (41.9 before rounding) and 43 with the 61-bit modulus [RAN]. Theorem A goes through with z the concatenation, provided **every challenge of the dealing hashes both roots and the digest of g**: if R of block 1 did not contain h⁽²⁾, the dealer could change h⁽²⁾, hence γ and A(g), after seeing R, and the candidate would no longer be fixed before R. Header 484,932 → about 267,800 B; received per pool 747 → about 471 MiB.

Not asked for: any change to the complaint, answer, qualification or blame rules; any change to `proven_slack`, the widths or the estimator inputs.

## Appendix. The moment criterion at toy size [RAN]

Standard-library Python; q = 257, 12 points 1..12, f = 3.
- Today's check with one x-coordinate carrying u·X^{f+1} and y-coordinates 1, 2 carrying u·X^{f+2}, u·X^{f+3}: for 237,600 pairs (column of R, set S of 5 parties), "every row of w is of degree ≤ f on S" holds iff the column is (−h₁(S), −h₂(S), 0, 0, 0). With the column fitted to a chosen set (200 trials), 342 of 158,400 pairs pass, the chosen set every time, and the shares on a passing set are on no polynomial of degree f.
- Projected combinations only, sharing polynomials of degree f + 5, t₂ = 1: for 158,400 pairs (D, S) the direct test of the word (0, D·v₀), (α_i, D·w_i) agrees with the two equations of §7.

```python
import itertools, random
q=257; n=12; f=3; alphas=list(range(1,n+1)); rng=random.Random(7)
inv=lambda a: pow(a%q,q-2,q)
def on_poly(xs,ys,deg):
    bx,by=xs[:deg+1],ys[:deg+1]
    for x,y in zip(xs[deg+1:],ys[deg+1:]):
        v=0
        for i,(xi,yi) in enumerate(zip(bx,by)):
            num=den=1
            for j,xj in enumerate(bx):
                if j!=i: num=num*(x-xj)%q; den=den*(xi-xj)%q
            v=(v+yi*num*inv(den))%q
        if v!=y%q: return False
    return True
def h(S,t):
    c=[1]+[0]*t
    for a in S:
        for d in range(1,t+1): c[d]=(c[d]+a*c[d-1])%q
    return c[t]
k=5; m=3
for trial in range(300):
    col=[rng.choice((0,0,1,-1)) for _ in range(k)]; u=rng.randrange(1,q)
    for S in itertools.combinations(alphas,f+2):
        ok=all(on_poly(list(S),[(col[r]*u*pow(a,f+1,q)+(u*pow(a,f+2+r,q) if r<m-1 else 0))%q for a in S],f) for r in range(k))
        assert ok==(all((col[r]+h(S,r+1))%q==0 for r in range(m-1)) and all(col[r]==0 for r in range(m-1,k)))
m=5; k=6
for trial in range(200):
    rho=[[rng.randrange(q) for _ in range(k)] for _ in range(m)]; D=[rng.randrange(q) for _ in range(k)]
    d=[sum(D[r]*rho[t][r] for r in range(k))%q for t in range(m)]
    for S in itertools.combinations(alphas,f+2):
        ok=on_poly([0]+list(S),[0]+[sum(d[t]*pow(a,f+1+t,q) for t in range(m))%q for a in S],f)
        e1=h(S,1)
        assert ok==((d[1]+sum(d[t-1]*h(S,t-2) for t in range(3,m+1)))%q==0 and
                    (d[0]+sum(d[t-1]*(h(S,t-1)-e1*h(S,t-2)) for t in range(3,m+1)))%q==0)
print("ok")
```
