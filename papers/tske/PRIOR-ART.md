# Prior art for the projection lemma (`lem:detect`)

Literature search, 22 December 2026, for the search that `OUTLINE-NOTES.md` (pending) and `RELATED-WORK-NOTES.md` §0 say
is owed: the small-ball and anti-concentration literature behind the lower-tail bound for the {0, ±1} projection with a
shift, modulo q. A working note. `main.tex` was not edited.

**Tags.** [PART] the named part read; [ABS] abstract; [GREP] full text searched for the named terms and the hits read;
[WEB-SUMMARY] seen only in a search engine's summary, listed as a lead and **not to be cited from here**.

**What was done.** The local ePrint mirror's title index for Johnson–Lindenstrauss, projection, shortness, norm proofs,
approximate range proofs, small ball, anti-concentration; seven lattice-proof papers opened at their projection lemmas;
one paper of the probability literature opened (Tao–Vu). One web search.

**What was not done. This search is incomplete on the probability side.**
- **Haagerup 1982 was not obtained** (two download attempts failed), so the question the notes ask, whether his paper
  has the same device for sums of signs, is still open. Nazarov and Podkorytov, "Ball, Haagerup, and distribution
  functions" (2000), which treats both proofs together, was not obtained either.
- The Khinchin-type literature for negative moments and Laplace transforms (Chasapis, König, Tkocz and others), the
  work on Rademacher small-ball constants, Esseen's and Halász's inequalities, and Rudelson–Vershynin were **not
  opened**. I name them from memory as the places to look, not as findings.
- Semantic search, Kagi and Semantic Scholar were unavailable. Nobody in the field was asked.

---

## 1. What the search found

### 1.1 Step 2 of the proof is a known device, for this very distribution

**T. Tao, V. Vu, "Inverse Littlewood-Offord theorems and the condition number of random discrete matrices", arXiv
math/0511215** [PART: definitions of §1 and the proof of the lemma on properties of P_µ, equations (7) and (8); added to
paperbin]. They define η^µ as 0 with probability 1 − µ and ±1 with probability µ/2 each, the walk Y_{µ,v} = Σ η_i^µ v_i,
and the concentration probability P_µ(v) = max_a P(Y_{µ,v} = a). In the proof:

> "When 0 < µ ≤ 1/2, the expression 1 − µ + µ cos(2π v_j ξ) is positive, and we thus have
> P_µ(v) = P(Y_{µ,v} = 0) = ∫_0^1 Π_j (1 − µ + µ cos(2π v_j ξ)) dξ."

At µ = 1/2 the entry η^{1/2} is the entry of the projection matrix (0 with probability 1/2, ±1 with probability 1/4),
1 − µ + µ cos θ is cos²(θ/2), and the statement is that the most likely value of a row's inner product is 0: **a shift
does not help**. This is Steps 1 and 2 of `lem:detect` for point probabilities over the integers. The lemma applies the
same positivity to two other test functions, e^{−s a²} (Step 2) and its periodization (Step 5). The paper's sentence
"This is where the zero entries matter" is their remark that the factor is positive only for µ ≤ 1/2. They refer the
method to Halász and to Kahn, Komlós and Szemerédi, which I did not open.

### 1.2 Proved bounds for the same matrix modulo q, earlier than this paper

1. **C. Baum, V. Lyubashevsky, "Simple Amortized Proofs of Shortness for Linear Relations over Polynomial Rings", ePrint
   2017/759.** [PART Lemma 2.3 and its proof] "For all s ∈ Z_p^k and c′ ∈ {0,1}^k it holds that
   Pr_{c←{0,1}^k}[‖⟨s, c − c′⟩ mod p‖_∞ < ½·‖s‖_∞] ≤ 1/2." The proof conditions on everything but the largest coordinate,
   so it holds **for every shift and modulo p**: a proved bound with a shift and a modulus, in the ∞-norm, at
   probability 1/2 per row and with 0/1 entries. `main.tex` says of its own lemma "Ours is the first proved bound we
   found that handles the shift". That needs "in the Euclidean norm".
2. **M. Klooß, R. W. F. Lai, N. K. Nguyen, M. Osadnik, "RoK and Roll – Verifier-Efficient Random Projection for
   Õ(λ)-size Lattice Arguments", ePrint 2025/1220.** [PART §4.1 around Lemmas 4 and 5; the formulas are damaged in
   extraction] For the same entry distribution: "Previous works, such as [GHL22] and [BS23], derived bounds under
   heuristic assumptions ... We are able to prove these bounds by simpler and more direct arguments without relying on
   any heuristics." Lemma 4 ("Random Projections mod q") gives ‖Ax mod q‖₂ ≥ ‖x‖₂/(2√m) with probability 1 − κ for
   log₂(1/κ) rows, and Lemma 5 a bound in terms of ‖x‖_∞ and a binomial tail, "by only considering the largest component
   of x". No shift; the Euclidean form loses a factor √m in the dimension. **This is a proved lower-tail bound for the
   same matrix modulo q that predates LEASH**, and it rests on the one-coordinate binomial argument that `main.tex` uses
   to show that no constant of 30 holds. `main.tex` cites neither.
3. **X. Wang, J. Xiang, "LEASH", ePrint 2026/2898**: as in `RELATED-WORK-NOTES.md` §1 item 2; not reopened.

### 1.3 The heuristic lemma is still in use, at the constant that fails

[GREP Johnson–Lindenstrauss, heuristic, Berry–Esseen in each]
- M. Osadnik, "Improving LatticeFold+ with ℓ2-norm Checks", ePrint 2026/721: restates as a lemma that for
  ‖w‖₂ ≤ q/125, "√30·‖w‖₂ < ‖Πw mod q‖₂ < √337·‖w‖₂ ... except with probability 2^−128" at 256 rows, from Gentry et
  al. and Beullens–Seiler. This is the statement that LEASH refutes and that `main.tex` shows cannot hold at 30.
- N. K. Nguyen, G. Seiler, "Greyhound", ePrint 2024/1293: "The heuristic from [GHL22, BS23] regarding the tail of the
  distribution of the projected vectors still applies."
- M. A. Aardal, D. F. Aranha, K. Boudgoust, S. Kolby, A. Takahashi, "Aggregating Falcon Signatures with LaBRADOR", ePrint
  2024/311: uses "the modular Johnson-Lindenstrauss projections", whose condition on q Falcon's parameters do not meet.
- Z. Geng, M. Plançon, "Succinct Shortness Check Under a Few Kilobytes via Tensor Train Random Projections", ePrint
  2026/2146 [ABS; introduction]: structured projections; random projections "explored in the setting of amortization
  [BL17], and fully connected to Johnson-Lindenstrauss projections in [GHL22]".
None of these has a shifted Euclidean bound.

### 1.4 Leads not opened

- U. Haagerup, "The best constants in the Khintchine inequality", Studia Math. 70 (1982). Not obtained.
- F. Nazarov, A. Podkorytov, "Ball, Haagerup, and distribution functions" (2000). Not obtained.
- M. Rudelson, R. Vershynin, "The Littlewood–Offord problem and invertibility of random matrices" [WEB-SUMMARY]; a 2022
  arXiv paper on non-Hermitian matrices (2206.00601) which, by the summary, says that for random sign matrices no
  small-ball bound for a shifted matrix can be independent of the shift [WEB-SUMMARY]. If that is what it says, it is
  about ±1 entries, where the characteristic function changes sign, and it would be the counterpart of "this is where
  the zero entries matter". **Open it before saying so.**
- A. Litvak, O. Rivasplata, "Smallest singular value of sparse random matrices", arXiv 1106.0938 [WEB-SUMMARY].

---

## 2. Verdict on the statements in `main.tex`

| Statement | Verdict |
|---|---|
| Lemma `lem:detect` as stated: Euclidean norm, any shift, modulo q ≥ 40b, constant 27.86 at 2^−128 for 256 rows | **New as stated, as far as this search shows.** No bound with all four features was found in the cryptographic literature, where the search was reasonably complete. On the probability side the search is **not done** beyond one paper. |
| Step 2, "a shift does not help", from the nonnegative characteristic function of the lazy sign | **Known** (Tao–Vu, equation (8), for the same entry distribution and point probabilities; they refer it to Halász and Kahn–Komlós–Szemerédi). The paper presents it without a source. Cite Tao–Vu. |
| Step 3, Hölder with exponents 1/w_j | **Known** (Ball 1986, cited). Whether Haagerup 1982 has the cosine form: **could not determine**, paper not obtained. |
| "Ours is the first proved bound we found that handles the shift" | **Needs "in the Euclidean norm".** Baum–Lyubashevsky 2017, Lemma 2.3, handles a shift and a modulus in the ∞-norm. |
| "This is not the first proved bound of its kind. Wang and Xiang ..." | **Add RoK and Roll (2025), Lemmas 4 and 5**, which are earlier, proved, modulo q, and without heuristics, at a loss of √m. |
| "No constant of 30 or more can hold" | Known in substance since LEASH, as the notes say; the one-coordinate binomial argument is also the proof idea of RoK and Roll's Lemma 5. |
