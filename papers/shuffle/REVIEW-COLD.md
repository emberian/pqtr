# Cold review: "Shuffling Shamir Shares with Public Matchings", v0.1.0 (state of 22 December 2026)

One independent reading before the first deposit, done headless on 22 December 2026. Read in full: `main.tex`,
`appendix.tex`, `refs.bib`, `main.pdf` (rebuilt after the sources; no `??`), `TERMS.md`, `DEPOSIT.md`, `PLAN.md`,
`OUTLINE-NOTES.md`; `research/pq-shuffle/PROOF.md`, `REFEREE-2.md`, `bound.out`, `spectrum.out`, `compare.out`;
`research/pq-shuffle-rs/measurements/{table.out,n100-silent.out,run.sh,tests.out}`, `REPORT.md` (preprocessing and
assumptions), and `src/online.rs` where named. The Isabelle tree named in the brief
(`dregg-winter-workshop/docs/papers/consensus-release/isabelle/`) has no theory about this paper: a search for shuffle,
butterfly, switching, Thorp and Kostka finds nothing relevant. So the paper's statement "None is machine-checked" is
correct, and every check below compares against the paper manuscript `PROOF.md` and the scripts. Literature read from
the local library: Hoang–Morris–Rogaway 2012 (`~/paperbin/2012-hoang-morris-rogaway-swap-or-not-…`),
Morris–Rogaway–Stegers 2009 (`~/paperbin/2009-morris-rogaway-stegers-…`), Morris–Rogaway 2014
(`~/archive/IACR-eprint-mirror/2013/560.pdf`). Arithmetic: `python3 -I`, scratch in `/tmp/rc-review/`.

Paper numbering as printed (one shared counter): Theorem 1 identity, Lemma 2 matching layer, Lemma 3 first-row,
Lemma 4 sequential, Lemma 5 pass, Lemma 6 mass, Theorem 7 mixing bound, Lemma 8 reconstruction, Theorem 9 protocol,
Corollary 10 channel, Conjecture 11, Corollary 12 (log depth), Proposition 13.

## Verdict per check

1. **Formal claims against their source: mostly faithful; three real gaps.** The mixing part is proved. I followed
   Theorem 1, Lemmas 2 to 6, Theorem 7 and Proposition 13 step by step and found them correct (Lemma 2: orbit counts
   m, m + C(m,2), m²; Lemma 5: the q(δ) mass, Σq² = (1+2⁻ʰ)/M, ‖Q‖²_F = (M−1+L)/M; Proposition 13's constants,
   including (13/14)^{M/16} ≤ 2^{−M/150}, which holds with almost no margin). They match `PROOF.md` §§2 to 4 and
   §9.2 premise by premise. The security results are careful simulation sketches, not proofs in a named framework, and
   three of their stated scopes are wider than what is proved: (a) the adaptive, erasure-free claim does not carry to
   the system as built, whose preprocessing is claimed only against static corruption (O1); (b) Theorem 9 needs
   authenticated channels between validators, which Result 3 does not list (O2); (c) the step bound of Lemma 8(d) /
   Result 2 leaves out the request message (W3).
2. **Numbers against their scripts: clean.** Every cell of Tables 1, 2 and 3 matches its saved output: Table 1 and
   the floor against `bound.out` and `table.out`; Table 2 and Appendix B.3 and B.4 against `table.out`; Table 3
   against `compare.out`. I recomputed every column sum of Table 2, the factor 13.9 (= 2.36 · 2 · 2.94), the range
   416 to 558 MB, 4.0 MB = 61·2,048·32 B, 4.26 and 2.20 elements, 2^116, ρ = ⌈133/7⌉ = 19 and ⌈133/9⌉ = 15, the
   floors 17.1/21.1/25.1, the pair-term count (R′ ≥ 46.2, so L + λ + 7), 2λ + 22, b₍₆,₂₎ = 1/80, c₍₇,₁₎ = 3/7, and
   8.84375 (from the b column of `spectrum.out`). One running-text figure is wrong ("5.9 at n = 3t+1", W2), and the
   fallback step counts depend on the counting issue in W3.
3. **Abstract and introduction against the body: one sentence is false and two are too strong.** "No bound … was
   known at concrete sizes" is contradicted by the swap-or-not and mix-and-cut literature, which the paper does not
   cite (W1). The introduction's requirement ("including validators corrupted after the shuffle has ended") and the
   abstract's "adaptive adversary without erasures" read as properties of the system, but they hold for the online
   phase under ideal preprocessing only (O1). "Requires over 400 MB" rests mostly on our own estimate (U6).
4. **Internal consistency: good on numbers, uneven on words.** Two leftover terms ("seals"; "message rounds"), heavy
   overloading of symbols, a Limitations section much shorter than what the body and `DEPOSIT.md` admit, and a Status
   table that hides that the repairs have had no second reader (U1, C1 to C13).
5. **Readability for an outsider: the mixing sections read well; preprocessing and inputs do not.** Section 4.6 and
   Appendix B use project context the paper never introduces: seeds, "mint keys", items that are "commitments to
   one-time keys", "a committee that already votes" (C4, C5).
6. **Hostile reviewer:** three objections below. The paper answers the third well, the second partly, and the first
   not at all, because it does not know of swap-or-not / mix-and-cut.

## Findings, by severity

### Wrong

**W1. The literature already has explicit bounds for networks with public random matchings.** Abstract, lines
80–81: "no bound on the distance of its output from uniform, conditioned on the matchings, was known at concrete
sizes". The same claim is implicit in §1 ("How many layers suffice, with a proof and an explicit error?") and in §8,
where "explicit layer counts at finite M with a proof" is listed as New.
- Hoang, Morris and Rogaway (CRYPTO 2012, swap-or-not), Theorem 3: its proof bounds exactly E_K‖τ^K_r − π‖, the
  expected distance *conditioned on the round keys K₁…K_r*. Their text: "Let τ^k_t be the conditional distribution of
  X_t given the subkeys K₁, …, K_r … We will actually show that E(‖τ^k_r − π‖) satisfies the claimed inequality."
  A swap-or-not round on 2^L points is a switching layer on the public perfect matching x ↔ K ⊕ x with one secret bit
  per pair. That is the paper's setting, with XOR-translation matchings in place of uniform ones.
- Ristenpart–Yilek's mix-and-cut (CRYPTO 2013) and Morris–Rogaway's Sometimes-Recurse shuffle (EUROCRYPT 2014,
  ePrint 2013/560, local copy) turn that q-card bound into a bound on the *whole permutation* ("full security", q = N)
  with explicit round counts (2013/560 eq. (2): r ≥ 7.23 lg N − 4.82 lg ε per stage).
- How far apart the two are, by my count (`/tmp/rc-review/mc.py`: HMR's bound at q = N/2, stage s run on 2^s blocks
  in parallel, error split evenly over the 12 stages, union bound over blocks): mix-and-cut over swap-or-not needs
  about **2,982 layers** of M/2 switches at M = 4,096 for 2⁻⁴⁰, and 4,339 for 2⁻⁶⁴. Schedule P needs 61 and 83, about
  50 times fewer. Whether the composition keeps the conditioning on K is my reading of the mix-and-cut argument (it is
  a hybrid over the stages, and so linear in the stage errors). The authors should confirm it.
- Morris–Rogaway–Stegers 2009 (Thorp shuffle, concrete) is vacuous at q = N, as `REFEREE.md` noted for swap-or-not
  alone. The referee did not consider the recursive constructions.
- **Correction.** Abstract: "…and the explicit bounds known for networks with public matchings, swap-or-not under
  mix-and-cut or sometimes-recurse, need thousands of layers at M = 4,096." Cite HMR12, RY13, MR14 and MRS09 in §8.
  Move "explicit layer counts at finite M with a proof" from New to "New: … about fifty times fewer layers than the
  explicit bounds available". Recheck the 2,982 before printing it.

**W2. "5.9 at n = 3t+1"** (§4.2, line 343). 2n/(n−2t) at n = 3t+1 is 2(3t+1)/(t+1): 4 at n = 4, rising towards 6.
The value 5.9 holds at n = 100. *Correction:* "5.9 at n = 100". Likewise "3.9" in §4.3 holds at n = 100 only.

**W3. The fallback's request is not counted as a message step.** §4.3 (lines 370–372) describes the fallback as a
request followed by "two further steps", which is three message exchanges. Result 2 ("at most two more after one
timer"), Lemma 8(d), the step rows of Table 2 (252), Table 3 ("252 … at most 315") and §7 ("315 steps") count two.
The code shows why: `src/online.rs:601–603`: "Here the corrupt ones leave nobody waiting for nothing: the rest is
sent as soon as one honest validator lacks a result." In a deployment, an honest validator that has already accepted
(for example, a corrupt systematic validator sent a wrong symbol to one honest validator only) learns that the rest is
needed only from a message. Then the fallback is request, shares, symbols: three steps after the timer. The worst case
becomes 63 · 6 = 378 steps for the systematic variant and 63 · 5 = 315 for the variant on n − t symbols. The count of
252 under withholding holds only if every honest validator times out and sends its remaining shares with its own
request.
- *Correction:* either define the fallback so that a timed-out validator's request carries its own remaining shares,
  and count it (then "at most three more after one timer"), or keep the protocol and correct Result 2, Lemma 8(d), §7,
  and Tables 2 and 3. Say in the caption of Table 2 that the measured run lets every honest validator time out at once.

**W4. The exhaustive view test is not "at the size of the running example".** Result 5, Status (line 529–530) says
so. The running example has M = 8 and n = 4. The test `t_validators_view_is_the_same_for_every_coin_vector` uses four
items (`views(4,1,3,1,…)`, `views(7,2,2,1,…)`), and §5, "On the example" (line 444–446) also says four items, which
does not fit "this size". `REPORT.md:244` adds two things the paper omits: the test "replaces seed-derived shares by
uniform ones, and ciphertexts between honest parties by nothing", and it fixes the corrupt set from the start
(static). The systematic and n − t variants are checked at n = 4 only.
- *Correction:* "at four items, n = 4 and n = 7 (systematic and n − t variants at n = 4), with seed-derived shares
  replaced by uniform ones and honest-to-honest ciphertexts omitted, for every static corrupt set".

**W5. "The items at 000 and 011 differ first in bit 1"** (§3.3, line 202). They differ in bits 0 and 1. The argument
uses h, the highest differing bit, which is 1. The positions are also the labels τ⁻¹(position) of a relabelled pass
(Figure 1), which the sentence does not say. *Correction:* "Two items whose labels are 000 and 011 have highest
differing bit 1."

### Overclaimed

**O1. "Adaptive, without erasures" is a property of the online phase under ideal preprocessing, not of the system.**
- The introduction (lines 97–99) states the requirement "including validators corrupted after the shuffle has ended".
  The abstract and §1 then say the protocol meets it "against an adaptive adversary without erasures".
- The preprocessing as implemented keeps each dealer's state: shares "come from a seed shared with their holder", and
  on a failed check "all validators publish their seeds" (`REPORT.md:131,137`). `REPORT.md:63` (iii) says "The
  preprocessing as built: static corruption only". `PROOF.md` §7.3 (limits) says "that build claims static corruption
  for the whole protocol".
- A validator corrupted after the shuffle hands over its dealt polynomials or their seeds. Theorem 9's simulator
  samples only its online shares, so nothing shows that the composed system meets the introduction's requirement.
- Result 5's "Does not cover: adaptive corruption during preprocessing" (line 532) understates this: corruption at
  *any* later time exposes the preprocessing state.
- *Correction:* abstract, after "assuming ideal preprocessing": "; the implemented preprocessing is claimed only
  against static corruption". Result 5, Does not cover: "adaptive corruption at any time, because a validator keeps the
  seeds and polynomials it dealt; the system as implemented is claimed against static corruption". Introduction: say
  that the requirement is met by the online phase under ideal preprocessing. If erasing each dealer's state after
  preprocessing is the intended remedy, say so, and name it as an assumption that the "without erasures" headline then
  gives up.

**O2. Result 3 / Theorem 9 assume authenticated channels between validators without saying so.**
- Result 2 lists "authenticated channels". Result 3's hypotheses list ideal preprocessing, a beacon, agreement on
  inputs and ideal channels *to senders*, and then claim security against an unbounded adversary.
- In the implementation these channels are MACs whose keys are sealed under ML-KEM at setup (Table 2, "Setup: keys,
  MAC keys"). That is computational, and Result 4 / Corollary 10 add no term for it: no MAC forgery, and no security of
  the sealed key setup under adaptive corruption.
- *Correction:* add "ideal authenticated channels between validators" to Result 3 and Theorem 9. Either add the MAC
  and key-setup terms to Result 4 or list them under its Does not cover.

**O3. "Cheapest in total bytes" is not shown against DumboMix.** §8 (line 637) and §1 (lines 117–118, "no design with
t < n/3 and a robust online phase sends less in total") make the claim. Table 3 gives DumboMix's preprocessing as
1.4·10⁸ triples, "bytes per triple are given in a figure only", and no bytes. Line 642–643, "The other designs need
gigabytes of preprocessing … by our estimates", therefore covers DumboMix with no estimate behind it.
- *Correction:* give a lower bound in the table. For example, at least one group element per triple per validator is
  ≥ 1.4·10⁸ · 32 B ≈ 4.5 GB; check the element size against DumboMix's figure and its §5.1. Otherwise exclude DumboMix
  from both sentences.

**O4. "New in this setting: a switch with one opened vector"** (§8, line 674).
- The saving comes from the control bit being a preprocessed random value. The triple ([s], [v], [sv]) is a Beaver
  triple whose first factor is the bit itself, so only d is masked. This works in any characteristic:
  `PROOF.md` §7.2 itself writes x_a + s·d, x_b − s·d.
- §4.1 opens with "In characteristic two, …", which suggests that characteristic two is what makes it one opening.
  Characteristic two is needed for the control bit (X² + X = a), not for the switch.
- A hostile reviewer will call the trick folklore. *Correction:* say that characteristic two serves the control bit,
  and either cite the trick or move it to "known; applied here".

**O5. "Bernstein's bounds could be used instead at a cost of at most one layer"** (§3.4, lines 221–222). This was
checked at M = 1,024 and 4,096 for three targets each (`READER-3.md` §1.2, line 60), not at 16,384. Appendix A.2 states
it correctly. *Correction:* "at M = 1,024 and 4,096, at a cost of at most one layer".

**O6. "The known construction for this setting is a switching network"** (§1, line 101). PowerMix and DumboMix (t <
n/3, guaranteed output) are committee shuffles in the same setting, and Table 3 lists them. *Correction:* "One known
construction …".

**O7. "The conjecture would cut rounds by a factor near four"** (Appendix B.1, line 428–429). There is no derivation,
and layer fusion is not built (`REPORT.md`, Schedule). *Correction:* delete it, or derive it from the number of
consecutive butterfly layers that one round can evaluate.

### Unsupported or under-reported

**U1. The Status table hides the state of the repairs.** Table 4 says "proved on paper" for Results 2 and 4. Lemma
8(b) was false as first built and has been repaired, and Corollary 10 gained two terms. The repairs were written by the
one reader and read by nobody else (`PROOF.md` status; `OUTLINE-NOTES.md`, pending 1; `DEPOSIT.md`, known
limitations). *Correction:* "proved on paper; repaired 22 December after one reading; repair not yet read". Also
`OUTLINE-NOTES.md` item 13: Appendix A.2 was rewritten from the manuscript and nobody has compared the two line by
line.

**U2. Appendix A.3 differs from the manuscript in case 3 of Lemma 8(b).** The paper uses the 256 bits of the first
reconstruction (the beacon); `PROOF.md` §7.4 uses the first layer's value e₁ on F^{Mℓ/2}. Both routes look valid to me.
But the body (§4.3, lines 366–368) says the digest depends on "the values opened in the first layer"; the proof's case
2 calls two reconstructions "the first one" ("a preprocessed uniform value or d + v"); and the hypothesis of Lemma 8(b)
and Result 2 names only the first layer, although the beacon is reconstructed first. *Correction:* hypothesis "the
public randomness and the first layer are reconstructed after the input deadline". Make §4.3 and the proof name the
same value.

**U3. Corollary 12 is labelled "proved on paper"** (Appendix B.6 heading). It rests on an inequality inside the
*proof* of Bernstein's Theorem 17, which the third reader read and did not re-derive (`OUTLINE-NOTES.md`, pending 5).
"M large enough" means about M ≥ 4·10⁵ (`PROOF.md` §9.1). The paper says neither. *Correction:* add both. Also
"works citing [Czumaj] up to December 2026 give depth O(log² M)" should be "the 25 of 35 citing works we read".

**U4. The systematic check's random-oracle argument is for classical queries only, and only Result 4 says so.**
Results 2 and 3 count "oracle queries" without the qualifier. This matters for a post-quantum series. *Correction:*
add "classical" to Result 2 (Assumes) and to the systematic clause of Result 3.

**U5. Schedule expansion.** Result 3 is statistical and assumes "an ideal source of public randomness". The
implementation expands 256 bits with SHAKE256 (§6, "What binds"). Result 4, which is the statement about the
implementation, does not list the expansion among its random oracles. *Correction:* add it to Result 4's Assumes.

**U6. "The published design in this model requires over 400 MB by our evaluation"** (abstract). Of the lower end,
416 MB, 305 MB is our estimate of a phase that its paper reports as a count, not in bytes. *Correction:* "would send
over 400 MB by our evaluation of its formulas and our estimate of its preprocessing".

### Unclear

- **C1. Symbols overloaded.** The one that hurts most is λ, both a partition and the target exponent ("2λ + 22 layers
  for distance 2^{−λ}", "R = L + λ + 7"), in the very section that sums over partitions λ. Others:
  - "round": a conjugated step (§3.1), "Rounds online" (Table 3), "message rounds" (abstract), the seven preprocessing
    rounds, and the reconstruction index inside Hash(a, round, e′);
  - G: the sum G(r), the oracle G(h), and a subgroup G (A.2);
  - ρ: ρ_λ, the number of repetitions, and the content ratio in the proof of Proposition 13, where Lemma 4 calls it r;
  - c: c_λ, the coefficients c_k, the masked inputs c_i, and the constants c, c₁, c₂;
  - T: the number of rounds, a set of t validators, and T(m, j); t: the threshold and Bernstein's time.

  Rename the target exponent (s or κ), the oracle (Expand), and the reconstruction index (k or "index").
- **C2.** Abstract: "189 message rounds" → "189 message steps after the input deadline". The body says steps, and
  preprocessing adds 7 rounds.
- **C3.** "seals" (Table 2, row 3; Appendix B.3) is a term `TERMS.md` retired, and the paper never defines it. Use
  "KEM ciphertexts". "Masks" names both the input masks r_i and the switch masks v (§4.6, "control bits, masks and
  products"). Use "input masks" for r_i.
- **C4. §4.6 cannot be followed without `REPORT.md`.** The seeds that "all validators publish" are never introduced
  (shares derived from pairwise seeds). "A pair of w" means a double sharing (w at degrees t and 2t). "Each value is
  opened by one validator in turn" means 2t + 1 validators send shares to a rotating opener. "A final round checks"
  takes two rounds (6 and 7). Each needs one clause.
- **C5. Project context the paper never introduces.** "The implementation refuses to mint keys with that schedule"
  (B.1); "Where the items are commitments to one-time keys" (§7); "A committee that already votes in rounds could carry
  the 32-byte roots" (B.3). Either introduce the application in §1 or drop these.
- **C6.** Result 2's "Assumes" contains a conclusion ("and correctness of all reconstructions … holds except with
  probability …"). Move it to the statement.
- **C7.** Table 2 mixes row definitions. "Online, if t withhold" includes MACs (24.25 = 24.05 + 0.20), while "Online:
  shares and symbols" excludes them. The full-reconstruction column of the two withholding rows is the ordinary run
  (`table.out`: "full … (the run without withholding)"). Say both in the caption.
- **C8.** "DumboMix2⋆": the star is never explained.
- **C9.** The archive's manuscript is numbered differently and uses the retired vocabulary: carriers, majority,
  posts, coins, the close, Lemma 9 = Lemma 8, Theorem 3 = Theorem 9, Corollary 4 = Corollary 10, Conjecture 1′ =
  Conjecture 11. A reader who follows the disclosure paragraph will be lost. Add a concordance to the archive's README.
- **C10.** The reproducibility paragraph names a companion archive but gives no identifier for it. `DEPOSIT.md` item
  14 is pending. The paper must carry the DOI or URL.
- **C11. The Limitations section lists six items; the body and `DEPOSIT.md` admit at least seven more.** These are:
  preprocessing unproved and static; composition unproved; the random oracle with classical queries only; the
  butterfly-only result conditional on a conjecture; t counted over the shares' lifetime; the comparison's estimates
  being ours, with authors not asked; the repairs unread. *Correction:* use `DEPOSIT.md`'s list.
- **C12.** §8's Status paragraph does not classify Corollary 12 and Proposition 13, although §8 says Appendix B.6
  "shows that this follows". `PROOF.md` §8 and `PRIOR-ART.md` call it "new as a written deduction, known in
  substance". Say that.
- **C13.** "The first term binds for targets below 2⁻⁴⁵" should be "at 2⁻⁴⁵ and below" (λ ≥ 45 in `PROOF.md` §0).
  Table 1's caption attributes all columns to eq. (3), but "matchings only" comes from the second statement of
  Theorem 7.
- **C14.** §4.4 says the pad is "a hash of the shared secret". Corollary 10's proof relies on the hash covering
  (secret, context, ciphertext), and on the tag covering the body. State the inputs once, in §4.4 or A.4. Hash″
  appears with no Hash′.
- **C15.** "…gains one bit of χ², half a bit of distance, per layer, and this is exact" (§3.2) is aphoristic. Say
  instead: "the factor c_{(M−1,1)} = (m−1)/(2m−1) enters once per layer, exactly".
- **C16.** In Table 3, 9.0 MB online plus 18.0 MB of preprocessing is 27.0 MB, not the text's 28.0: setup (0.91 MB)
  and input masks (0.20 MB) are in neither column. Add a footnote.

### Cosmetic

- `refs.bib`: the Morris entries carry arXiv years only. The journal versions that `PROOF.md` §8 names are SIAM
  J. Comput. 2008, Ann. Probab. 2009 and CPC 2013. Bernstein is dated 2016 with "EJP 23 (2018)". The two OpenAI
  preprints have neither identifier nor URL.
- `DEPOSIT.md`, licence: "The earlier preprint (v0.3.0, …)" for a paper at v0.1.0. Name the paper meant.

## What a hostile reviewer would say

1. **"The mixing result is an engineering improvement on known tools, sold as the first bound."**
   - The identity is Anari's and Mironov's, generalised by a short step. The factors are Bernstein's eigenvalues.
   - Explicit full-permutation bounds conditioned on public matchings exist (swap-or-not with mix-and-cut / SR).
   - The 61 is an artefact of the proof: the schedule was chosen so that the pair term is exact, and the pass is
     credited one layer for every other shape.
   - *Answered?* The Known/New paragraph answers the first two parts honestly. It does not answer the third, because
     the paper does not know the FPE literature (W1). The honest answer, about fifty times fewer layers than the best
     explicit alternative, is a good one, and the paper should give it.
2. **"The security theorem is about an idealised online phase."**
   - Preprocessing is ideal, and its implementation has no proof and is static.
   - The beacon, agreement and the channels between validators are ideal (O2).
   - "Realises" is used without naming a framework (UC? stand-alone with adaptive corruption?).
   - The erasure-free adaptive headline does not survive composition with the code (O1).
   - *Answered?* Partly. Result 5 and the abstract scope it, but the introduction's requirement and the abstract's
     emphasis oversell it.
3. **"The 13.9× is three orthogonal changes, applied to a baseline that chose 144 layers without a bound."**
   - Two of the three (one opening per switch, optimistic reconstruction) would transfer to AsynchroMix unchanged.
   - The other designs' preprocessing figures are the authors' own estimates.
   - 189 sequential steps against constant-round designs is unmeasured on a real network.
   - *Answered?* Mostly. The paper splits the factor into its three parts, lists where the prior designs are better,
     and states that it does no timing. It should add one sentence: the layer count is the only part that needs the
     new theorem.

## Must fix before deposit

1. **W1.** Cite swap-or-not (HMR12), mix-and-cut (RY13), Sometimes-Recurse (MR14) and MRS09. Rewrite the abstract's
   "no bound … was known at concrete sizes" and the New list against them, with the confirmed layer count of the
   explicit alternative.
2. **O1.** State in the abstract, Result 5 and Limitations that the implemented system is claimed only against static
   corruption, because preprocessing state is kept. Rephrase the introduction's requirement as met by the online phase
   under ideal preprocessing.
3. **W3.** Count the fallback request, or change the protocol so the request carries the requester's remaining
   shares. Then correct Result 2, Lemma 8(d), §7, and Tables 2 and 3 (the 252 / 315).
4. **O2.** Add "authenticated channels between validators" to Result 3 and Theorem 9. Put the MAC channel and its key
   setup into Result 4 or its Does not cover.
5. **O3.** Give DumboMix's preprocessing a byte figure, or withdraw "cheapest in total bytes" for it in §1 and §8.
6. **W2, W4, W5.** "5.9 at n = 100"; the view test's actual size and simplifications; "highest differing bit 1".
7. **U1, U4.** Mark the 22 December repairs as unread in the Status table, and add "classical queries" to Results 2
   and 3.
8. **C10, C11.** Put the archive's identifier in the paper, and replace the Limitations section with the full list
   from `DEPOSIT.md`.
9. **C1, C2, C3.** Rename the target exponent λ; write "message steps" in the abstract; replace "seals".

**Overall.**
- The mixing half is sound mathematics, carefully checked, and the numbers are honest: every figure I sampled is
  reproduced by a saved script.
- The security half is a competent simulation sketch whose stated scope is wider than what it proves.
- The paper's one false sentence is about the literature, and the fix makes the contribution easier to defend,
  because about fifty times fewer layers than the known explicit route is a real result.
- With the nine items above fixed, it is a respectable first preprint.
