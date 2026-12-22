# Referee report on SOUNDNESS.md

22 December 2026. Subject: `SOUNDNESS.md` at commit 39a3706, checked against `src/proof.rs`, `src/zq.rs`, `src/lib.rs`, `src/cipher.rs`, the two cited papers (read from the ePrint texts of 2020/654 and 2022/1608), and the parameter section of `REPORT.md`. Every number below was recomputed with exact integer or rational arithmetic in Python.

## Outcome

**The proof system as built meets every bound the note claims for it.** P = 4,424, ε₁ = n/q⁶, ε₂ = (4,424/8,192)¹⁴⁵ and the bound of Theorem 1 are right. The note needs five small repairs, all supplied below; none changes a parameter or the protocol.

**The report's parameter statement is wrong at half of the committee sizes.** Rank 5 with the worst admitted key meets the 13.1 standard deviation target only where `Setup::new` uses 12 bits for c1. For N in 129–256 and 513–1,024 it uses 11 bits, and the same model gives 11.1 to 11.7 standard deviations (2⁻⁹³ to 2⁻¹⁰³), no better than the rank 4 figure the report rejects. Fix: 12 bits for c1 at every N at rank 5.

| Statement | Verdict |
|---|---|
| Specification (§1, §2) against the code | correct |
| Citations of [BCIKS] and [Ligero] | correct; one misattribution (the e < d/2 row test is already in 2022/1608) and one citation used outside its hypothesis (repair 1) |
| §3 hash events and the fixed matrix | correct with repair 2 |
| Lemma A, ε₁ = n/q⁶ ≤ 2⁻¹³⁰·⁹⁹ | correct |
| Lemma B, P = 4,424, including case (ii)(b) | correct |
| Extractor | correct with repair 3 |
| Theorem 1 | correct (with repairs 2 and 3) |
| Theorem 2 | correct |
| Lemma C | correct |
| Theorem 3 | correct |
| Theorem 4 | correct with repair 4 (accounting only) |
| §6 "Copied keys" | gap, as the note says; one more condition named below |
| Numeric bounds | all correct |
| REPORT: rank 5 meets the failure target with all-±1 keys | **wrong** for N in 129–256 and 513–1,024; correct for N ≤ 128, 257–512, 1,025–2,048 |

## 1. Specification against the code

Read line by line; no difference found.

- **Parameters.** `Shape::standard` starts at t = 128 and raises t until `query_bits` ≥ 128: t = 145. Then k = 657, n = 8,192, e = ⌊(n − k − 1)/2⌋ = 3,767, g_len = 1,681, D = 2,193, and `passing` = max(4,424, 4,423, 2,192) = 4,424. The three inequalities of `Shape::check` hold (514 ≥ 290, 1,969 ≤ 4,096, 2,193 ≤ 4,096).
- **Fields.** The three moduli are prime, with 2-adicity 14, 12, 12, so the subgroup of order 4,096 exists. `Field::irreducible` is Rabin's test for degree 6 (T^(q⁶) = T and coprimality with T^(q²) − T and T^(q³) − T). An independent distinct-degree check finds an irreducible T⁶ − T − a at each prime, least a = 7, 4, 11.
- **Domain.** `point(p)` is θ^(p/h + 1)·ω^(p mod h). θ and θ² lie outside H because (q − 1)/h does not divide 1 or 2, so L has n distinct points, none in H.
- **Commit, response, checks.** `commit` builds p_r = interpolant + (X^ℓ − 1)ρ_r and the four masks as six base rows each. `respond` computes w, the error rows coefficient by coefficient through Āᵀ, the cubic sum on one coset (degree at most 3k − 3 = 1,968 < h), divides by X^ℓ − 1 and adds b₁ + X^ℓ b₂ + X^(2ℓ) b₃. `targets` and `passes` are (V1) and (V2) as written, with C(η) by the Lagrange weights ζ^j(η^ℓ − 1)/(ℓ(η − ζ^j)). Accumulators stay below 2⁶⁴ (at most 1,280 products below 2⁵² in the w sums, 512 between reductions in the cubic sum).
- **First Fiat–Shamir stage.** st = SHAKE256(label ‖ domain ‖ member u32 ‖ number u64 ‖ first slot u64 ‖ slot count, ℓ, h, cosets, t as u32 ‖ pairs), 32 bytes. ch = SHAKE256("…/ch1" ‖ st ‖ root), 32 bytes. α (m + 3 elements of E) then γ (2m elements) come from the stream SHAKE256("…/combine" ‖ ch) by rejection of `bits`-bit candidates, so they are exactly uniform.
- **Second stage.** SHAKE256("…/ch2" ‖ ch ‖ bytes of w ‖ bytes of g), four bytes per index masked to 13 bits: 145 indices, independent and exactly uniform, **with replacement**; then sorted and deduplicated. The positions depend on everything sent before them: st and the root through ch, and w and g directly.
- **Encoding.** All fields have lengths fixed by setup and shape; no label is a prefix of another (also against the crate's other labels). `admit` rejects a pair count different from the slot count, and non-canonical pairs.

I did not run the Rust tests; the match is by reading.

## 2. The cited statements

**[BCIKS], eprint 2020/654.**
- Theorem 1.2: RS[F_q, D, k] has degree ≤ k, dimension k + 1, ρ = (k + 1)/n; for δ in (0, (1 − ρ)/2] the error is ε_U = n/q. No other condition on the field. As cited.
- Theorem 1.6: for U = u₀ + span{u₁, …, u_l}, if Pr_{u∈U}[Δ(u, V) ≤ δ] > ε then all of u₀, …, u_l agree with codewords on one set of density ≥ 1 − δ; in the unique decoding regime the maximal set and the codewords are unique. Any number of rows. As cited.
- Theorem 4.1 and Remark 4.1: the line case with |S| > n, and uniqueness. As cited.
- Remark 1.2: z may be drawn from an extension while the rows are over the base field. As cited, but it is not the tool Lemma A needs: the mask rows are themselves over E. Lemma A applies Theorem 1.6 with the theorem's field taken to be E and D = L ⊂ F ⊂ E, which is a direct instance and is what the proof text does. Correct.
- Hypotheses at these parameters: the note's degree < k is their k − 1 = 656; ρ = 657/8,192; δ = e/n = 7,534/16,384 ≤ (1 − ρ)/2 = 7,535/16,384; and their decoder's condition (k − 1) + 2e + 1 = 8,191 ≤ n holds.

**[Ligero], eprint 2022/1608.**
- §4.1, Theorem 4.5: e < d/3, error (1 − e/n)^t + d/|F|. Lemma 4.10: e < d/2, error 1/|F| + ((e + 2k)/n)^t. §4.6.1: an added random codeword with coefficient 1. §4.6.3: one added row of degree below 2k − 1 that encodes zero. All as cited.
- **Misattribution.** The note says the row test at e < d/2 by [BCIKS] is a difference from Ligero "proved here and not taken from that paper". The cited version already has it: Lemma 4.6 quotes [BCIKS] Theorem 1.2 at e < d/2, and Appendix C gives the same three-event analysis with error (n + 1)/|F|. What the note adds is care: Appendix C charges 1/|F| once for "a column with errors is picked", where the note's E2 takes the union over the at most e such columns. The other two differences (errors computed and not committed; the quotient masked by rows of the tested code) are not in Ligero.

## 3. Hash events and the fixed matrix (§3)

Correct with one repair.

**Repair 2 (definition of Inv).** Inv is defined for a field of an *earlier* query. The induction of item 3 needs "the query whose digest equals a child field was made strictly before", which also excludes a query whose digest equals a field of its own input. Define Inv as: the digest of a query equals a 32-byte field of an earlier query **or of the same query**. The count of fields (at most 2Q) and the bound 2Q²/2²⁵⁶ are unchanged, because the digest is drawn after the query's input is fixed.

With that, items 1 to 3 hold: the statement query precedes the "ch1" query (so the columns C_r are fixed before γ), the "ch1" query precedes "combine" and "ch2", and every node and leaf on an accepted path precedes the "ch1" query. Pr[Coll] ≤ Q²/2²⁵⁷ and Pr[Inv] ≤ 2Q²/2²⁵⁶ are right.

**Repair 1 (uniqueness in the definition of close).** The last sentence of Theorem 1.6 is stated under the theorem's probability hypothesis, which the definition does not have. The fact is elementary: if (A, v) and (A′, v′) both qualify, each pair v_i, v′_i agrees on A ∩ A′, which has at least n − 2e = 658 ≥ k = 657 points, so v_i = v′_i; the maximal A is the set of columns on which every row equals its codeword. (This is Remark 4.1's argument.)

## 4. Lemma A

Correct.

- **E1.** α ↦ W_α is affine, so W_α is uniform on B⁰₀ + span_E{U⁰_r, b⁰_i}. Theorem 1.6 over E with δ = e/n gives: probability above n/|E| implies all m + 4 rows agree with codewords on a common set of at least n − e columns, which is "close". The masks b_i enter W_α (with α_{m+i−1}, in prover and verifier), so they are among the rows the theorem covers; B₀ is u₀.
- **E2.** A column outside the maximal A differs in some row. If only in B₀'s row the form is a non-zero constant; otherwise it is a non-constant affine form over the field E and vanishes with probability exactly 1/|E|. At most e columns: e/|E|.
- **E3.** For j < 2E, e*_r(ζ^j) = (c_j − M x*_j)[r], and v³ − v ≠ 0 in F exactly off {−1, 0, 1}. A bad (r, j) makes c*_γ(ζ^j) a non-zero linear form in γ: 1/|E|.
- **The union.** Whether U⁰ is close is a property of U⁰, fixed before α and γ. So the bound is max(n, e + 1)/|E| = n/|E|, not a sum. The far and close cases do exclude each other.

## 5. Lemma B

Correct in every case.

- **(i)** ¬E1 gives more than e disagreements of W_α with any codeword w: at most n − e − 1 = 4,424.
- **(ii)(a)** On A, (V1) is w = w* at that point; two different polynomials of degree below k share at most k − 1 points; at most e columns lie outside A: k − 1 + e = 4,423.
- **(ii)(b)** ¬E2 puts Pass inside A. On A the opened column is the decoded one, including ε[r] = e*_r(η) by linearity of M and b_i[p] = b*_i(η) because the masks are among the rows that define A. So (V2) is Z_S·g = Q* at η with Q* a polynomial. Degrees: c*_γ ≤ 3k − 3 = 1,968, Z_S·(b*₁ + X^ℓ b*₂ + X^(2ℓ) b*₃) ≤ 3ℓ + k − 1 = 2,192, Z_S·g ≤ ℓ + g_len − 1 = 2,192. Unequal polynomials agree on at most D − 1 = 2,192 of the n distinct points; equal ones force Z_S | c*_γ, which ¬E3 excludes. This step is sound, and it does need the masks to be tested rows: a mask row that no test constrains could be set, column by column, to whatever makes (V2) hold for the g the prover sent.
- The three cases are exhaustive under the lemma's hypothesis. P = 4,424.

The remark after the lemma is disclaimed and nothing uses it; its formula disagrees with REPORT.md, which has (n + 3k)/2. With (n + D)/2 the count is 197 queries, with (n + 3k)/2 it is 192.

## 6. Extractor, Theorems 1 and 2

Correct with one repair.

**Repair 3 (which log the extractor reads).** U⁰(ρ*) is defined by resolving in the log *as it stands at the "ch1" query*; Ext is said to build U⁰ "from the log". These agree outside Coll ∪ Inv, by the induction of item 3 read downwards: a node query whose digest is a field of a query made before "ch1" was itself made before it. Say so, and define resolution by the first query with a given digest, so that Bad and Pass are events on the whole probability space and the union bound needs no conditioning.

- **Straight-line.** Ext reads the log once and decodes m rows by Berlekamp–Welch within e = 3,767 < (n − k + 1)/2. No rewinding. If U⁰ is close, each row is within e of u_r, so Ext returns the decoded witness; if not, whatever Ext returns, case (i) of Lemma B applies. The proof's case split is complete.
- **Stage counts.** Each "combine" query names at most one "ch1" query, so Bad is charged Q₁ times. Each "ch2" query is charged once.
- **Order of the two streams.** A prover may query "ch2" before "combine". U⁰, τ, w and g are fixed before either answer exists, the two answers are independent, and Pr[¬Bad and all indices in Pass] = E_{α,γ}[1_{¬Bad}·(|Pass|/n)^t] ≤ (P/n)^t. The note's "whichever stream is read first" is right.
- **Replacement.** The 145 indices are drawn with replacement, so Pr[all in Pass] = (|Pass|/n)^145 exactly, and ε₂ = (P/n)^t is the right figure. Without replacement it would be C(P, t)/C(n, t) = 2⁻¹³⁰·⁴⁸. About 143.7 distinct columns are opened on average.
- Theorem 2 follows.
- A consequence the note does not state: the bad events are global, so the same bound covers all proofs accepted in one execution at once, with Q the total.

## 7. Lemma C and Theorem 3

Correct.

- **Lemma C.** Step 1: s ≤ t points, ρ_r of degree below t, Z_S(η) ≠ 0 on L. Step 3 holds conditionally on all of ρ (so also when s < t and ρ keeps freedom): g = fixed + Z_T·Σ X^((i−1)ℓ) b′_i, and the three blocks cover every degree below 2ℓ + k − s because k − s ≥ ℓ. Step 4: B′ is independent of everything before it. The number of passing (g, w) is the same for every choice of columns, so "uniform columns, then uniform g, then uniform w" is uniform on passing triples. The count of free elements matches: 24k = 12t + 6k + 6·g_len.
- **From fixed to hashed challenges.** α, γ and the indices are independent of the prover's coins when their oracle points are fresh, so Lemma C applies after conditioning on T.
- **Error terms.** Closed leaves: a query names one salt and one column, the closed columns are pairwise distinct except with probability below n²·q⁻²⁴ = 2⁻⁵⁵⁰, so Q queries hit a 16-byte salt with probability at most Q·2⁻¹²⁸. Fresh points and programming: at most 2Q·2⁻²⁵⁶, inside the stated 3(Q + 1)·2⁻²⁵⁶. Opened leaves are hashed honestly in both worlds and need no term.
- The theorem is for one proof with uniform coins. The crate derives coins and keys from one seed under different labels, which the model treats as independent.

## 8. Theorem 4

Correct; the bound's form stands, two points of accounting.

**Repair 4.**
- *Hidden nodes.* The proof handles closed leaves "having a preimage". That event is already an instance of Inv on the enlarged log, because every revealed value of a simulated proof is a field of a logged opening query. The event that needs the extra term is another one: an adversary query whose *input* equals that of a tree query the simulator made off the opened paths. Both children of such a node are unrevealed, so this is a guess of a 256-bit value: at most N·n·Q·2⁻²⁵⁶. The term has the right size; its justification should be this one.
- *Queries in the hybrids.* Theorem 3 is used with a distinguisher that runs the adversary, the verifier and the other N − 1 provers or simulators. Its query count is about Q + 2,034 + (N − 1)(2n + 4), not Q. So the third term is N·ε_zk evaluated there. At N = 2,048 this adds about 2⁻⁹² and changes nothing in practice.

The argument itself holds: st* ≠ st_i leaves the output's three oracle points unprogrammed, so Lemma A and the count apply to it whatever columns the adversary took from honest proofs. A replayed root resolves to at most 145 columns, which is close to zero and decodes to the zero witness.

**Copied keys.** The reduction is not written, as the note says. One condition to add when it is: "from the keys alone" does not describe the protocol, in which the honest member also publishes x + c·y for used slots. The reduction has to run alongside the release argument of construction S, which REPORT.md lists as open.

## 9. Numbers

| Quantity | Claimed | Recomputed |
|---|---|---|
| e, D, P | 3,767, 2,193, 4,424 | same |
| log₂ ε₁ = log₂(n/q⁶) | −130.99, −136.99, −142.99 | −130.9915, −136.9989, −142.9995 |
| log₂((2n + 1)/q⁶), 24-bit prime | −130 | −129.9915 |
| log₂ ε₂ at t = 145 | −128.88 | −128.8853; (P/n)¹⁴⁵ < 2⁻¹²⁸ holds exactly |
| t = 144 | falls short | −127.9965; (P/n)¹⁴⁴ > 2⁻¹²⁸ exactly |
| Pr[Coll ∪ Inv] | 3Q²/2²⁵⁶ | Q²/2²⁵⁷ + 2Q²/2²⁵⁶ = 2.5Q²/2²⁵⁶ |
| n²·q⁻²⁴ | — | 2⁻⁵⁵⁰ or less |
| Five base elements | below 128 bits | 5·log₂ q = 119.99 |
| Verifier's queries | below 15t | 14t + 4 = 2,034 |

Since ε₁ < ε₂, Q₁ε₁ + Q₂ε₂ ≤ Q·2⁻¹²⁸·⁸⁸. At Q = 2⁶⁴ the bound is 2⁻⁶⁴·⁸⁹.

## 10. REPORT.md: the margin with the worst admitted key

The table's entries are right where it has them. With `params.py`'s formula, the crate's moduli, c1 widths and flooding (`cipher.rs` uses the actual N):

| K | N | c1 bits | honest key | worst key (variance 4) |
|---:|---:|---:|---|---|
| 4 | 128, 512, 2,048 | 11 | 15.44, 2⁻¹⁷⁶ | 11.42, 2⁻⁹⁸ |
| 5 | 128, 512, 2,048 | 12 | 16.62 to 16.64, 2⁻²⁰⁴ | 14.58 to 14.59, 2⁻¹⁵⁸ |
| 5 | 129 | 11 | 18.43 | 11.72, 2⁻¹⁰³ |
| 5 | **256** | 11 | 16.43, 2⁻¹⁹⁹ | **11.15, 2⁻⁹³·⁵** |
| 5 | 513 | 11 | 18.45 | 11.72, 2⁻¹⁰³ |
| 5 | **1,024** | 11 | 16.43, 2⁻¹⁹⁹ | **11.15, 2⁻⁹³·⁵** |

- **Where it fails.** `Setup::with_rank` sets `du = 12` at rank 5 only for N ≤ 128, 257–512 and above 1,024. For every N in 129–256 and 513–1,024 the worst key is below 13.1 standard deviations. At the 25-bit prime the c1 rounding term alone is 338,385 against a budget of q/8 = 4,193,792, that is 12.39 standard deviations with no flooding at all (the same ratio at the 26-bit prime), so no committee size in those ranges can meet the target at 11 bits.
- **What is wrong in the text.** REPORT.md line 105 ("at rank 5 the bound is 2⁻¹⁵⁸"), the table's row for rank 5 (it lists only the three sizes that use 12 bits), and the doc comment on `Setup::comparison_rank_4` in `src/lib.rs` ("Rank 5 keeps 2^-158"). The stated reason for specifying rank 5 does not hold at those sizes: at N = 256 the same model gives rank 4 12.46 standard deviations (2⁻¹¹⁶) and rank 5 11.15 (2⁻⁹³·⁵).
- **The fix** is the one the report proposes for rank 4: c1 at 12 bits. At rank 5 that is `du = 12` for every N, 160 B more per ciphertext in the two ranges (1,760 to 1,920 B of c1). The worst key then has at least 14.58 standard deviations at every N from 16 to 2,048, and uses 0.949 of the budget, inside `params.py`'s own 0.95.
- **Wording.** "Keys with every coefficient ±1, so that z has every coefficient ±2" is not automatic. For x, y in {±1} each coefficient of z = x + c·y is ±2 for one sign of c and 0 for the other, so over a random challenge the variance is 2 (14.45 standard deviations at N = 256 with 11 bits, which would pass). Variance 4 needs x = c₀·y and the block's challenge equal to c₀. The challenge has 512 values and is a hash of the block hash, so this happens once in 512 blocks unaided, and at will for whoever can grind a block hash. Variance 4 is therefore the right worst case; the report should say what it takes.
- The model caveats are the report's own (Gaussian tail for a sum of rounding errors; per coefficient, where a ramp wrap has 16 coefficients and an Exact128 wrap 128).

## 11. What must change

1. **`src/lib.rs`:** `du = 12` at rank 5 for all N (or state that rank 5 is specified only for N ≤ 128, 257–512, 1,025–2,048). Correct REPORT.md line 105, the margin table and the doc comment.
2. **SOUNDNESS.md:** repairs 1 to 4, and the attribution of the e < d/2 row test.
3. Optional: `Shape::challenge_bits` can assert n/q⁶.

Nothing in the proof system's parameters or protocol needs to change.

## 12. Limits of this report

- No Rust was built or run. Test and mutation results quoted in REPORT.md were not reproduced.
- [BCIKS] Theorem 1.6 is taken as proved; I read its proof for the unique decoding case and checked its hypotheses here, not the Polishchuk–Spielman appendix.
- The bound P was checked as a proof. No forging experiment was run at toy size.
- Classical random oracle only, as the note says.
