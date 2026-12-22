# Prior art for §8–9 of `PROOF.md`: has Czumaj's question been answered?

Literature search, 22 December 2026. It completes `READER-3.md` §1.7, which says that "every citing paper read" was not
met. Nothing in `PROOF.md` was changed.

**Tags.** [SENT] I read the sentence or sentences in which the work cites the paper in question, in its full text.
[BIB] I found only the bibliography entry; the citing sentence was not located. [ABS] abstract only. [R3] read by the
third reader, not reopened. [NO] not opened, with the reason. Quotations are from the texts I opened; where text
extraction leaves a formula ambiguous I say so.

**What the search consisted of.**
- Citing lists from the live OpenAlex interface on 22 December 2026, not from one snapshot. (A dated snapshot of 26 June
  2026 that I queried first lists 15 citers of Czumaj 2015 and none of Bernstein 2018, so it was set aside.)
- Full texts: arXiv copies, the local ePrint mirror, a full-text index of academic papers (Scry), two theses from their
  repositories. A full-text query for papers that contain "Czumaj", "switching" and "conjecture(s)" returned nothing that
  is not in the lists below.
- OpenAlex searches of titles and abstracts for Thorp shuffle, switching networks, involution walk, and for "Czumaj" in
  abstracts since June 2015.
- **Not done or failed:** Semantic Scholar (server down); Kagi (rate-limited); semantic search (not permitted by the key);
  Google Scholar. The arXiv search interface answered three of ten queries and then refused the rest, so the search of
  arXiv by date for late December 2026 is **incomplete**. Nobody in the field was asked.

---

## 1. Verdict

**The statement of `PROOF.md` §9 (almost every perfect-matching network of logarithmic depth permutes all n elements
almost uniformly): no paper states it, and no paper claims Czumaj's conjecture proved.** Of 35 works that cite Czumaj
2015 the citing passage was read in 25 (17 for this note, 8 by the third reader), and of 7 works that cite Bernstein's
paper in 5. None answers the question; the latest that
speak of it still give O(log² n) as the state of the art or call O(log n) a conjecture (Viola 2020, Alekseev et al. December
2025, Platnick–Anand 16 December 2026). No work cites both Czumaj 2015 and Bernstein 2018. So the wording proposed in
`PROOF.md` §9.3 stands: the statement **is new as a written deduction and known in substance**, since it follows from
Bernstein's ℓ² bound and the identity of Mironov and Anari, as `READER-3.md` found.

**One correction to §9.3.** "Neither part gives an *explicit* network, which is his further question" should mention
that the two OpenAI preprints on the Thorp shuffle (item 3.1 below) claim exactly such a network for n = 2^d: the
butterfly network repeated a constant number of times, depth O(log n), with total variation distance tending to zero.
They give no rate, where Czumaj asks for n^−c, they are unrefereed and long, and I did not check them. `PROOF.md` §8 lists
the first of the two under "Butterfly passes" but does not connect it to §9.

**One addition to §8 and to Conjecture 1′.** The second OpenAI preprint (item 3.1) is not in `PROOF.md`. It bounds the
quantity that Conjecture 1′ is about, the ℓ² distance after a fixed number of butterfly passes, asymptotically and
without explicit constants.

**Could not determine:** whether an answer was posted to arXiv after 16 December 2026 (search interface failed); what
eight citing works say that I could not open (§2.3). None of the eight is a mixing-time paper by its title.

---

## 2. Works citing Czumaj, "Random Permutations using Switching Networks" (STOC 2015)

Live OpenAlex lists 32 citing works on 22 December 2026; `READER-3.md` recorded 37 there and 33 at Semantic Scholar some
hours or days earlier. I cannot reproduce 37. The list below is the union of the 32 with the names the third reader
gives from Semantic Scholar (Viola, Saberikamarposhti) and Shmalo's deposit: 35 works.

### 2.1 Opened for this note

| Work | What it says about Czumaj 2015 or the question |
|---|---|
| E. Viola, "Sampling Lower Bounds: Boolean Average-Case and Permutations", SIAM J. Comput. 2020, doi 10.1137/18m1198405 [SENT] | "A recent paper by Czumaj gives an explicit construction of switching networks with depth O(log² n) and O(n log n) switches that generate a nearly uniform permutation on n elements ... The paper also conjectures that the depth can be improved to O(log n), and proves a partial result in this direction." |
| J. Platnick, E. Anand, "How Many Coin Flips Does It Take to Shuffle a Deck?", arXiv 2612.25892, 16 Dec 2026 [ABS; SENT; R3 in part] | "With unrestricted wiring, Czumaj constructs networks with O(n log n) swaps and depth O(log² n) that reach inverse polynomial error ... Mironov gives a high probability bound for a public random schedule of unrestricted pairings." Its own results are for adjacent swaps on a line. Does not cite Bernstein. |
| A. Riazanov, "Complexity of Sampling and Communication", EPFL thesis 11861, 2026 [SENT] | "permutations are samplable with O(log² n)-depth decision forest (Viola, 2012b; Czumaj, 2015a)"; for 0–1 strings of weight k, "Czumaj (2015a, Theorem 3.7) proves the existence of such switching networks with d = O(log n)". |
| D. Kane, A. Ostuni, K. Wu, "Locality Bounds for Sampling Hamming Slices", arXiv 2402.14278 [SENT] | "there exists a sampler for D_k of depth O(log n) [Vio12b] using a (randomized) switching network construction of [Czu15]". The 0–1 theorem. |
| C. Chevignard, P.-A. Fouque, A. Schrottenloher, "Reducing the Number of Qubits in Quantum Information Set Decoding", ePrint 2024/907 [SENT] | "It is known that switching networks with O(n log n) and depth O(log² n) with good mixing properties can be constructed." |
| T. Johnston, "Problems in extremal and probabilistic combinatorics: cubes, squares and permutations", Oxford thesis, 2021 [SENT] | "Theorem 7.2 (Czumaj). ... There is a sequence of O(n log(n)) independent lazy transpositions ..., all with probability 1/2, such that the total variation distance ... is O(n^−c)." Size, not depth. |
| C. Groenland, T. Johnston, J. Radcliffe, A. Scott, "Perfect shuffling with fewer lazy transpositions", arXiv 2208.06629 [SENT] | The same theorem, as Theorem 5. |
| P. Ghosh, M. Stoeckl, "Low-Memory Algorithms for Online Edge Coloring", arXiv 2304.12285 [SENT] | Uses Morris's Thorp bound; "see the results claimed by [Czu15], although we could not find the full version of that paper." |
| T-H. H. Chan, E. Shi, W.-K. Lin, K. Nayak, "Perfectly Oblivious (Parallel) RAM Revisited, and Improved Constructions", ePrint 2020/604 [SENT] | Footnote: "Using more depth but only unbiased random bits, Czumaj [Czu15] shows a Las Vegas switching network to achieve the same abstraction." |
| G. Asharov, T-H. H. Chan, K. Nayak, R. Pass, L. Ren, E. Shi, "Bucket Oblivious Sort", arXiv 2008.01765 [SENT] | "Other approaches include the famous Thorp shuffle [CV14] and random permutation networks [Czu15], but none of these solutions are competitive in performance". |
| S. Sasy, A. Johnson, I. Goldberg, "Fast Fully Oblivious Compaction and Shuffling", ePrint 2022/1333 [SENT] | "Random sorting networks appear to be asymptotically efficient, but their practical performance has not been demonstrated [Czumaj]." |
| A. Kwon, H. Corrigan-Gibbs, S. Devadas, B. Ford, "Atom: Horizontally Scaling Strong Anonymity", arXiv 1612.07841 and SOSP 2017 (both copies) [SENT] | "Czumaj also studied randomly constructed networks and demonstrated that most networks of depth O(log2(M)) and width O(M) produce good random permutations." The extraction does not show whether log2 is a square or a base. |
| F. Shirazi, E. Andreeva, M. Kohlweiss, C. Díaz, "Multiparty Routing: Secure Routing for Mixnets", arXiv 1708.03387 [SENT] | "For a passive adversary, Czumaj shows that the path length in any switching networks should be log n". An overstatement of the paper; no proof. |
| Li, Sturtivant, Yu, Cheng, "A Novel Secure and Efficient Data Aggregation Scheme for IoT", IEEE IoT J. 2018 [SENT] | "Czumaj et al. proposed a novel construction that shuffles an arbitrary number of '0's and '1's." |
| S. Miracle, S. Yilek, "Reverse Cycle Walking and Its Applications", ePrint 2016/865 [SENT for Czumaj–Kutyłowski] | Reverse 2-cycle walking "yields a matching exchange process (MEP), first defined and analyzed by Czumaj and Kutylowski", which mixes "in O(log N) rounds". Hidden matchings. I did not locate the sentence for the 2015 paper. |
| T. Rudolph, S. Virmani, "The two-qubit singlet/triplet measurement is universal for quantum computing ...", arXiv 2107.03239 [SENT] | Footnote: "More efficient choices than random pairings exist - for example interpreting the switches of the networks in [Czumaj] as s/t measurement locations." |
| A. Nosrati et al., "Variational Approach for Uniform Quantum Permutation Generators", arXiv 2606.10230 [SENT] | Cited in the introduction for uses of random permutations in cryptography. |
| N. Ngai, I. Demertzis, J. Ghareh Chamani, D. Papadopoulos, "Distributed & Scalable Oblivious Sorting and Shuffling", ePrint 2024/627 [BIB] | Reference list only; the numbering is lost in extraction. An engineering paper on oblivious shuffling. |
| Y. Shmalo, "Mixing of the Aldous–Fill crossover chain via random switching networks", Zenodo 24257131, 15 Nov 2026, in paperbin [SENT; R3] | "Czumaj proved that almost every such network of logarithmic depth shuffles every 0–1 vector almost uniformly." Uses the 0–1 theorem only. |

Two arXiv copies contain no citation of Czumaj although the index lists the published versions as citing: Park, Ju,
Lee, Kang, "A statistical verification method of random permutations for hiding countermeasure against side-channel
attacks" (arXiv 2311.08625), and Nemkin, Friedl, Gegő, Kabódi, "Succinct QUBO Formulations for Permutation Problems by
Sorting Networks" (arXiv 2603.07579v3). By abstract neither is about mixing.

### 2.2 Read by the third reader, not reopened

Alekseev, Göös, Myasnikov, Riazanov (arXiv 2512.02724); Byramji, Kane, Morris, Ostuni (arXiv 2605.12873); Gong, Lyu, Hu,
Li (arXiv 2610.04666); Filmus, Leigh, Riazanov, Sokolov (arXiv 2305.04363); Janzer, Johnson, Leader (arXiv 2210.13286);
Groenland, Johnston, Radcliffe, Scott, "Short reachability networks" (arXiv 2208.06630); Mironov (arXiv 2611.03959); Anari
(arXiv 2605.29566). See `READER-3.md` §1.3–1.4 for their statements.

### 2.3 Not opened

No open copy found, or not looked for beyond the index: Sánchez, Madarro-Capó, Sosa-Gómez, "Generation of the symmetric
group S_{n²}" (2021); Holland, Ohrimenko, Wirth, "Efficient Oblivious Permutation via the Waksman Network" (2022); Park,
Kim, Lee, Kang, "A Compact and Parallel Swap-Based Shuffler Based on Butterfly Network ..." (ACM, 2025); T. Prest, "Random
Error Distributions in Post-Quantum Schemes" (book chapter, 2025); Zhang, Wang, Wang, Li, "Storage-Optimized Stateful
Private Information Retrieval with Constant Response Size" (2026); the published versions of the two papers named at the
end of §2.1; and the work by Saberikamarposhti that the third reader names from Semantic Scholar, which I could not
identify with certainty (OpenAlex suggests a 2023 survey of image encryption).

---

## 3. The 2026 preprints on the Thorp shuffle and on public schedules

### 3.1 The preprints

1. **OpenAI, "Optimal-order mixing of the Thorp shuffle", preprint dated 26 September 2026** (doi 10.83295/dyq7-nj99; in
   paperbin). [PART: Theorem 1.1 and §1.1] "As d → ∞, ‖q_d^{*(1600d)} − U_n‖_TV → 0", with the lower bound 2d − O(1),
   so "t_mix(d) = Θ(d)". The text adds: "this shuffle produces an approximately uniform permutation using O(n log n)
   independent fair bits: each of the O(log n) steps uses n/2 bits", and "The upper bound is asymptotic in d". It cites
   Czumaj–Vöcking and neither Czumaj 2015 nor Bernstein. Proof not checked.
2. **OpenAI, "Signed tensor densities and diagram budgets for the Thorp shuffle", preprint dated 26 September 2026**
   (doi 10.83295/cmby-fjxc; 109 pages; fetched from the authors' repository and added to paperbin). [PART: abstract,
   §1 to Corollary 1.2] "We prove that a fixed number of coordinate sweeps of the Thorp shuffle on 2^d cards makes the
   squared L2 distance of the full permutation density from uniform tend to zero as d → ∞." Theorem 1.1 bounds
   log(D_λ · Tr_{V_λ}(B_n* B_n)^r) for every shape λ ⊢ n, with "an integer r ≥ 1, depending only on these fixed
   constants"; Corollary 1.2: "There is an absolute positive integer L such that E|f_{d,L} − 1|² → 0". A coordinate
   sweep is one butterfly pass. D_λ·Tr(B*B)^r is **not** the per-shape term for some number of passes (B is not
   normal; an earlier version of this note said it was): it bounds the term for r passes without relabelling (its
   Lemma 2.4) and, by Jensen's inequality, the relabelled term of `PROOF.md` Theorem 1 (`PROOF.md` §3.2).
   [Read on 22 December for the paper: Theorem 1.1 with its hypotheses, Corollary 1.2 and its proof, §2.2 with Lemma 2.4,
   the statements of Lemmas 2.1 and 2.5.] Hypotheses and limits: n = 2^d; r depends only on two fixed small constants and
   is not given; Theorem 1.1 holds for every d ≥ 1, the corollary's step "for large n" has no threshold; the corollary uses
   t = 6r passes; convergence has no rate. Of the first preprint, read on the same day: Theorem 1.1 and the paragraph
   after it ("The upper bound is asymptotic in d; the constant 1600 is an explicit choice in the proof"). Proofs not
   checked; nothing at M = 4,096.
3. **Y. Jiang, "A subquadratic upper bound for the mixing time of the Thorp shuffle", arXiv 2610.18884** (in paperbin)
   [SENT for Czumaj–Vöcking; R3]. O(d^{5/3}). Does not cite Czumaj 2015 or Bernstein.
4. **C. D. Long, "Cycle Universality for a Single Thorp Shuffle", hexagonmath 2612.00084, 1 December 2026** [ABS].
   Cycle statistics of one Thorp shuffle. Not about mixing.

### 3.2 Who cites them (live OpenAlex, 22 December 2026)

- The first OpenAI preprint: Mironov only. The second: X. Yu, "Exact t-wise uniform permutations with worst-case local
  access", Zenodo 25201909, 15 December 2026 [ABS]: explicit families of n^{O(t)} permutations that are exactly t-wise
  uniform. Not a mixing result.
- Jiang: Mironov; Yu (above); Jiang, "Adhesive riffle shuffles: one-parameter models and mixing bounds", arXiv
  2611.02092 [full text searched for Czumaj and Bernstein: no hit].
- Mironov: Platnick–Anand only. Anari: Mironov, and one deposit on Eulerian circuits of the complete graph (title only).
- Platnick–Anand, Shmalo, Byramji et al.: no citing work listed.
- Teyssier, arXiv 2605.28770: ten citing works, all on cutoff profiles, characters or Hurwitz numbers by their titles
  (Olesker-Taylor–Teyssier–Thévenin; Jain–Nestoridi; Hermon–Huang–Salez; Louf–Teyssier; and others). Titles only.

None of these states the perfect-matching result.

---

## 4. Works citing Bernstein, "A random walk on the symmetric group generated by random involutions" (EJP 2018)

Live OpenAlex lists 7 entries for the journal version, as the third reader found, and 1 for the conference abstract
(DMTCS, 2020): 7 works, one of them in two versions.

| Work | What it says |
|---|---|
| M. Bernstein, "Likelihood Orders for the p-Cycle Walks on the Symmetric Group", Electron. J. Combin. 25(1), 2018 [SENT] | Lists "a random walk on the symmetric group generated by involutions with the same likelihood order after sufficient time as the transposition walk". |
| L. Teyssier, "Limit profile for random transpositions", arXiv 1905.08514 and Ann. Probab. 2020 (two entries) [SENT] | "We conjecture that this profile also holds for the ... random involution walk studied by Megan Bernstein", at a time of order log n (the formula is garbled in extraction). His 2026 paper has the cutoff profile [R3]. |
| E. Moreno, M. Velasco, "On random walks and switched random walks on homogeneous spaces", arXiv 2110.09908 [SENT] | Cites the paper as a use of the upper bound lemma. [ABS; Theorems 1.1 and 1.6 read] Its "switched random walk" lets the step distribution at each stage be chosen from a finite set by a word w, and Theorem 1.6 says that the worst case over words and starting points decays at the rate of a "Fourier joint spectral radius". This is the public schedule in its adversarial form, on any finite group. It has no average over schedules, no matchings, and no logarithmic-depth statement. It is a neighbour of `PROOF.md` Theorem 1 that §8 does not list. |
| L. Teyssier, "Cutoff profiles for conjugacy invariant random walks on symmetric groups", arXiv 2605.28770 [R3] | Cutoff of the hidden walk. |
| Yada, "Optimal Scaling of Unitary Design Formation in U(1)-Symmetric Random Circuits", arXiv 2609.39458 [SENT] | "The diagonal blocks are controlled by relating them to a classical random involution process on the N sites". Quantum circuits. |
| Chen, "Certifying multiphoton indistinguishability with two-photon interference", Research Square preprint, 2026 [BIB] | Reference list only. |
| S. Miracle, S. Yilek, "Targeted Ciphers for Format-Preserving Encryption", SAC 2018 [NO] | No open copy found. Cites the conference abstract. |

None is about switching networks or fixed matchings, as the third reader said from the titles.

---

## 5. What `PROOF.md` may say after this search

- §9, first paragraph: "We found nobody who states it, and papers up to December 2026 treat the question as open" (not
  December 2025: Platnick and Anand, 16 December 2026, still quote O(log² n)). Add Viola (SIAM J. Comput. 2020) as the
  place where the conjecture is restated in a journal.
- §9.3, second bullet: replace "Neither part gives an explicit network" by a sentence that the Thorp preprints of
  September 2026 claim an explicit network of depth O(log n) for n a power of two with error o(1), without a rate, and
  that this is neither refereed nor checked here.
- §8, "Butterfly passes": add the second OpenAI preprint, and say next to Conjecture 1′ that it claims the asymptotic
  form of the bound for unrelabelled passes.
- The advice to write to Czumaj, Bernstein and Mironov before any public claim stands. This search does not replace it.
