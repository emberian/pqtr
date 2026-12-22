# Related work and novelty notes: "Slot Keys That 2f Validators Cannot Read" (TSKE)

Literature lane, 22 December 2026. A working note, not part of the paper. Nothing in `main.tex` was changed.

Tags. **[READ §]** I opened the source for this note and read the named part. **[READ-L1]** read by the workshop
lane `lanes/L1-trapdoor-ibe/report.md`. Sources are the local ePrint mirror and `~/paperbin`; three papers were
fetched and added to paperbin (Ball 1986, Pinelis 1994, and for a companion paper Rivest–Shamir–Wagner 1996).
Search coverage: the mirror's title index through ePrint 2026/3410 for lattice DKG and verifiable (short) secret
sharing, threshold with lattice/LWE terms, Hint-MLWE and flooding, projection / Johnson–Lindenstrauss / norm proofs.
**Not done:** the search of the small-ball and anti-concentration literature that pending item 8 asks for. I
verified the two named sources and found two cryptographic papers that bear on the lemma; nothing more.

## 0. Pending item 8, settled in part

**Ball's cube slicing is the source of the Hölder step.** K. Ball, "Cube slicing in R^n", Proc. Amer. Math. Soc.
97(3), July 1986, pp. 465–473 [READ in full; fetched from web.archive.org's copy of ams.org; the text layer is poor
and I read the argument, not every display]. Title, venue and year as the notes remembered them. The proof of
Theorem 4 (every hyperplane section of the unit cube has volume at most √2) goes: the section volume is the density
at 0 of X = Σ a_i X_i, written by Fourier inversion as (1/π)∫ Π_i (sin a_i t)/(a_i t) dt; "Set p_i = a_i^{-2} so
that p_i ≥ 2 for all i and Σ 1/p_i = 1. Then by Hölder's inequality with n exponents" each factor is integrated
alone to the power p_i, and Lemma 3, (1/π)∫ |sin t / t|^p dt ≤ √2/√p for p ≥ 2 with equality only at p = 2, bounds
each factor. The case of one large coordinate, a_1 > 1/√2, is done separately by a projection argument.
Lemma `lem:detect` Step 3 is this argument with cos² in place of sin t / t, a Gaussian weight in place of Lebesgue
measure, exponents 1/w_j with w_j = x_j²/‖x‖², and the small coordinates collected into one factor in place of
Ball's separate large-coordinate case; the one-variable function Λ(w, u) plays the part of Ball's Lemma 3, and
"the supremum is attained at w = 1" is the analogue of his equality case. The paper should say so and cite it.
Ball's reference list has Haagerup, "The best constant in the Khintchine inequality", Studia Math. 70 (1982), which
I did not open; it is the first place to look for the same device applied to sums of signs, where the factors are
cosines as in our Step 1.

**Pinelis 1994** [READ pp. 1679–1680 and Theorems 3.3–3.6 on pp. 1686–1687, as page images; the PDF has no text
layer]. I. Pinelis, "Optimum bounds for the distributions of martingales in Banach spaces", Ann. Probab. 22(4),
1994, pp. 1679–1706. Theorem 3.5: for a martingale f in a (2, D)-smooth separable Banach space with
Σ_j ‖d_j‖²_∞ ≤ b*², P(f* ≥ r) ≤ 2 exp(−r²/(2 D² b*²)); Proposition 2.1 gives D = √(p − 1) for L^p, so D = 1 in a
Hilbert space. For a signed sum of c vectors of norm at most β this is Pr[‖Σ ε_j x_j‖ ≥ τ√c·β] ≤ 2e^{−τ²/2}, the
bound the code report quotes. It is an upper bound for every shape; it does **not** say that equal contributions
are the worst shape, which is how the report words it ("no shape does better than the equal one"). The paper
does not make that claim and should keep not making it; where it says the bound "is tight in the exponent" for
equal contributions, that is the scalar central limit behaviour and needs no citation to Pinelis.

## 1. Closest works

1. **Espitau, Niot, Prest, "Flood and Submerse", ePrint 2024/959.** [READ §5 around Lemmas 2–4, "Slack of the
   V3S", the parameter paragraph; READ-L1 abstract, Table 2.] The ancestor, as the paper says. Verified: Lemma 2
   is "Large Norm Detection, Lemma 3.2.5 from [Ngu22]" with b ≤ q/(82n), vectors in dimension 2n and the bound
   ½·b·√26; the condition is met by sharing modulo "q_V3S a multiple of q"; the slack of the proved norm is about
   10. They write that "our DKG allows the adversary to partly bias the distribution of the secret key". The
   paper's description is accurate. One attribution to add: they credit the lemma to Nguyen's thesis, not to
   Lyubashevsky et al.
2. **Wang, Xiang, "LEASH: When LaBRADOR's Guarantees Go Astray", ePrint 2026/2898 (15 Nov 2026).** [READ abstract,
   §3.3, §4.3 with Theorem 4.2 and its proof sketch, App. B.3.] Two things. (a) A counterexample to the lemma in
   use: for the {0, ±1} matrix with 256 rows, a vector whose first coordinate is a = 2^21 followed by 100 ones has
   ‖w‖ > a and Pr[‖Πw mod q‖² < 30a²] > 2^−127, checked "using exact integers"; "the large coordinate places discrete
   probability mass near the" threshold. (b) A proved replacement: "Theorem 4.2 (Uniform Modular Projection). The
   1,024-row ternary projection satisfies a uniform lower-tail bound for arbitrary centered witnesses. Every w ∈ Z^D
   with ‖w‖ ≥ u > 0 and 250u ≤ q satisfies Pr[‖Πw mod q‖² ≤ 120u²] < 2^−164", by three cases (exponential moments;
   a modular small-ball bound when one coordinate is large; Berry–Esseen on a spread-out subvector) with numerical
   certificates. **This is an earlier unconditional lower-tail bound for the same matrix distribution, and the same
   observation that a constant of 30 fails. The paper cites neither.** Differences: no shift in the statement;
   1,024 rows; ρ = 120 against a mean of 512 (ratio 0.234; ours 27.86 against 128, ratio 0.218, at a quarter of the
   rows); q ≥ 250u against our q ≥ 40b; a case analysis with Berry–Esseen against one characteristic-function
   argument.
3. **Beullens, Seiler, "LaBRADOR", ePrint 2022/1341.** [READ §1 overview, §4 with Lemmas 4.1 and 4.2.] "Lemma 4.2
   (strengthening of Corollary 3.3, [GHL21])": for ‖w‖ ≥ b with b ≤ q/125, Pr[‖Πw mod q‖ < √30·b] ≲ 2^−128; "its
   proof relies on the Berry–Esseen Theorem" and on the heuristic Lemma 4.1. **A modular form whose condition on q
   does not involve the dimension has existed since 2022**, without a shift and resting on the Gaussian
   substitution; item 2(a) refutes it at its stated constant. Not cited by the paper.
4. **Gentry, Halevi, Lyubashevsky, ePrint 2021/1397; Lyubashevsky, Nguyen, Plançon, ePrint 2022/284;
   Jeudy, Sanders, ePrint 2026/1920.** [READ Corollary 3.2 of the first; Lemmas 2.8, 2.9 and the paragraph between
   them of the second; Lemma 4.1 and its introduction of the third.] The paper's quotations are exact:
   "[heuristic] ... Under the heuristic substitution"; Lemma 2.9 with b ≤ P/(41m) and ½·b·√26; and "Even though we
   believe this generalisation is true for the constants described in [GHL21] ... we don't know how to extend the
   proof to this setting". Lemma `lem:detect` is that generalisation, proved, at 27.86 in place of a 30 that
   cannot hold.
5. **Das, Xiang, Kokoris-Kogias, Ren, "Practical Asynchronous High-threshold Distributed Key Generation and
   Distributed Polynomial Sampling", ePrint 2022/1389.** [READ abstract, §1 first column.] Names the idea of the
   paper's first section: in "a high-threshold DKG construction, the reconstruction threshold can be much higher than
   the number of corrupt nodes", which "enables threshold cryptosystems with stronger secrecy as an adversary now
   needs to acquire extra secret shares". Discrete-logarithm setting. **The paper presents degree 2f as its own
   starting point and cites no high-threshold DKG.** It cites only Boneh et al. (context-dependent thresholds) and
   Hirt et al.
6. **Yang et al., "LADKG", ePrint 2025/1946; Abraham et al., "Lattice Bingo", ePrint 2026/2432.** [READ abstracts,
   and Fig. 1 caption of the first.] Asynchronous lattice DKG on an asynchronous verifiable short secret sharing with
   "approximate" common subset; packed lattice AVSS for k ≥ (3 + ε)f with one-shot adaptive secrecy from
   PowerBASIS commitments. Both at reconstruction thresholds tied to f. The first is cited; the second is new
   (November 2026) and is the nearest lattice sharing protocol with an adaptive-corruption statement.
7. **Gur et al., "Olingo", ePrint 2025/1789; Borin et al., "Hermine", ePrint 2026/419.** [READ abstracts.] Lattice
   threshold signatures with a DKG and identifiable abort for up to 1,024 parties, and with an "everywhere-short
   secret sharing ... [that] admits a short linear reconstruction" for N ≤ 64. Neighbours for "who is named when a
   contribution is too long" and for short sharings; neither addresses the growth of a summed key with the roster.
8. **Hwang et al., ePrint 2026/1585; Cini, Lai, Woo, "Pilvi", ePrint 2025/1691; Zhang et al., ePrint 2026/1627.**
   [READ abstracts.] Threshold Regev with polynomial modulus and non-interactive decryption from adaptive
   Hint-MLWE; Pilvi with decryption shares of 1 to 4 KB, ciphertexts of 14 to 58 KB, t ≈ K/2 up to K ≤ 32 and
   2^60 queries; adaptively CCA-secure threshold decryption with polynomial modulus. The paper cites the first
   only. All keep the key and publish partial decryptions; none releases a key. Pilvi's concrete sizes are the
   comparison for "a 2.8 kB ciphertext for any roster".
9. **Fleischhacker, Simkin, Zhang, "Squirrel", ePrint 2022/694.** [READ abstract and §1.2 by search.] Against
   rogue keys, "we can not just sum up separate signatures, but instead compute a random linear combination" with
   ternary-coefficient weights. The nearest relative of drawing small random weights after adversarial lattice
   contributions are fixed. It does not test the combined vector and re-draw.

## 2. Novelty verdict per contribution

| Contribution | Verdict | Basis |
|---|---|---|
| (i) Linear key generation at degree 2f for a Module-LWE key, with commitments before challenges and erasure before a dealer's key part is posted | **New in this setting.** High-threshold key generation is a known notion (item 5). Lattice key generation with verified short contributions is known at thresholds tied to f (items 1, 6, 7). I found no lattice key generation whose reconstruction threshold is 2f + 1 of 3f + 1. | items 1, 5–7 |
| (ii) Signs drawn after the dealer set closes, one common projection matrix, a public test on the signed sum, re-draw among 128 candidates; key norm independent of the roster | **New in what I read.** Item 1 bounds each dealer; item 9 uses random small weights for another purpose; the tail bound for signed sums is classical (Pinelis, §0). | items 1, 9 |
| (iii) Projection lemma with shift and modulus, constant 27.86 at 2^−128 for 256 rows, q ≥ 40b | **New as stated, not the first proved bound of its kind.** LEASH (item 2) has an earlier unconditional lower-tail bound for the same matrix, without a shift, at 1,024 rows. Ours is the first I found that handles the shift (the form protocols with a mask need), that works at 256 rows, and that is within a few percent of the binomial limit. The Hölder device is Ball's (§0). | items 2–4 |
| (iii) "No constant of 30 or more can hold" | **Known since November 2026** in substance: LEASH's counterexample to LaBRADOR's Lemma 4.2. Ours is the one-coordinate vector with an exact binomial tail, simpler and stated for every row count. | item 2 |
| (iv) Machine-checked reduction of generation with erasures and release to IND-CCA of a KEM with a hint | **New**: no machine-checked statement about a lattice DKG was found. | title search |
| (v) Implementation, measurements, defects | Reports. Comparison points: items 7 and 8. | |

## 3. Claims that prior work contradicts or already contains

- **§1 (iii): "The lemma in use has the constant 6.5, a condition on q that grows with the dimension, and a step in
  which binomial rows are replaced by Gaussian ones without proof."** True of the shifted lemma (Lyubashevsky et
  al. 2.9, Nguyen 3.2.5 as used by Espitau et al.). Not true of every lemma in use: LaBRADOR's Lemma 4.2 has
  b ≤ q/125 with no dimension, and LEASH's Theorem 4.2 has a proof. Say "the shifted lemma in use".
- **§6 last sentence: "We have not searched the probability literature for an earlier proof of the same
  inequality."** Still true of the probability literature. In the cryptographic literature there is now LEASH.
- **§6 "Against the lemmas in use"** should add LaBRADOR 4.2 and LEASH 4.2 to the comparison, and can cite LEASH's
  counterexample as independent confirmation that the Gaussian substitution overstates the constant.
- **§1, opening: sharing at degree 2f.** Not contradicted; it is the high-threshold setting of item 5 and should
  be introduced as such.
- **Related work: "TSKE has no partial decryptions ... so there is no noise to flood".** Consistent with item 8.

## 4. Corrections to how the paper describes others' work

- **C1.** Cite Ball 1986 at Step 3 and say the step is his.
- **C2.** Add LaBRADOR (Lemma 4.2) and LEASH (Theorem 4.2 and the counterexample) to §6 and to "Hints" /
  "Proofs of shortness" in related work.
- **C3.** Espitau et al. attribute their Lemma 2 to Nguyen's thesis [Ngu22, Lemma 3.2.5]; the paper attributes the
  shifted form to Lyubashevsky et al. Lemma 2.9. Both exist; name both. I did not open the thesis.
- **C4.** Add Pilvi and Zhang et al. to "Threshold decryption and noise flooding"; add Das et al. where degree 2f
  is motivated; add Lattice Bingo beside Yang et al.
- **C5.** Not verified by me: that Espitau et al. open the public key "from shares by error correction"; the
  descriptions of Kraitsberg et al., Alborch et al., Bendlin–Damgård, Boudgoust–Scholl, Micciancio–Suhl, and of
  Kim et al.'s Hint-MLWE reduction.

## 5. BibTeX (new entries)

```bibtex
@article{ball1986cube,
  author = {Keith Ball},
  title = {Cube Slicing in $\mathbb{R}^n$},
  journal = {Proceedings of the American Mathematical Society},
  volume = {97},
  number = {3},
  pages = {465--473},
  year = {1986}
}
@article{pinelis1994optimum,
  author = {Iosif Pinelis},
  title = {Optimum Bounds for the Distributions of Martingales in {Banach} Spaces},
  journal = {The Annals of Probability},
  volume = {22},
  number = {4},
  pages = {1679--1706},
  year = {1994}
}
@misc{beullens2022labrador,
  author = {Ward Beullens and Gregor Seiler},
  title = {LaBRADOR: Compact Proofs for R1CS from Module-SIS},
  howpublished = {Cryptology ePrint Archive, Paper 2022/1341},
  year = {2022},
  url = {https://eprint.iacr.org/2022/1341}
}
@misc{das2022practical,
  author = {Sourav Das and Zhuolun Xiang and Lefteris Kokoris-Kogias and Ling Ren},
  title = {Practical Asynchronous High-threshold Distributed Key Generation and Distributed Polynomial Sampling},
  howpublished = {Cryptology ePrint Archive, Paper 2022/1389},
  year = {2022},
  url = {https://eprint.iacr.org/2022/1389}
}
@misc{fleischhacker2022squirrel,
  author = {Nils Fleischhacker and Mark Simkin and Zhenfei Zhang},
  title = {Squirrel: Efficient Synchronized Multi-Signatures from Lattices},
  howpublished = {Cryptology ePrint Archive, Paper 2022/694},
  year = {2022},
  url = {https://eprint.iacr.org/2022/694}
}
@misc{cini2025pilvi,
  author = {Valerio Cini and Russell W. F. Lai and Ivy K. Y. Woo},
  title = {Pilvi: Lattice Threshold PKE with Small Decryption Shares and Improved Security},
  howpublished = {Cryptology ePrint Archive, Paper 2025/1691},
  year = {2025},
  url = {https://eprint.iacr.org/2025/1691}
}
@misc{gur2025olingo,
  author = {Kamil Doruk Gur and Patrick Hough and Jonathan Katz and Caroline Sandsbråten and Tjerand Silde},
  title = {Olingo: Threshold Lattice Signatures with DKG and Identifiable Abort},
  howpublished = {Cryptology ePrint Archive, Paper 2025/1789},
  year = {2025},
  url = {https://eprint.iacr.org/2025/1789}
}
@misc{zhang2026adaptively,
  author = {Yuxin Zhang and Yunxiao Zhou and Shuai Han and Shengli Liu and Xinyi Huang},
  title = {Adaptively CCA-Secure Threshold Decryption from Lattices with Polynomial Modulus},
  howpublished = {Cryptology ePrint Archive, Paper 2026/1627},
  year = {2026},
  url = {https://eprint.iacr.org/2026/1627}
}
@misc{abraham2026lattice,
  author = {Ittai Abraham and Aniket Kate and Aditi Partap and Ertem Nusret Tas},
  title = {Lattice Bingo: Asynchrony and One-Shot Adaptivity in Verifiable Secret Sharing via Erasure Code Commitments},
  howpublished = {Cryptology ePrint Archive, Paper 2026/2432},
  year = {2026},
  url = {https://eprint.iacr.org/2026/2432}
}
@misc{wang2026leash,
  author = {Xiang Wang and Ji Xiang},
  title = {LEASH: When LaBRADOR’s Guarantees Go Astray},
  howpublished = {Cryptology ePrint Archive, Paper 2026/2898},
  year = {2026},
  url = {https://eprint.iacr.org/2026/2898}
}
@misc{borin2026hermine,
  author = {Giacomo Borin and Sofía Celi and Rafael del Pino and Thomas Espitau and Shuichi Katsumata and Guilhem Niot and Thomas Prest and Kaoru Takemure},
  title = {Hermine: An Efficient Lattice-based FROST-like Threshold Signature},
  howpublished = {Cryptology ePrint Archive, Paper 2026/419},
  year = {2026},
  url = {https://eprint.iacr.org/2026/419}
}
```
