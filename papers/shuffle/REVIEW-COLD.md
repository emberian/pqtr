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

## Resolution

Applied on 22 December 2026, headless. Each finding was checked against its source before the text was changed.
Sources opened: HMR12 (`PB/`, Theorem 3 and its proof, which bounds E‖τ_r^K − π‖, the distance given the round keys);
RY13 (the first author's copy, Theorems 3 to 5; not on ePrint and not in the library); MR14 (ePrint 2013/560, Theorem 3
and equations (1) and (2)); MRS09 (`PB/`, Theorems 1, 3 and 5); DumboMix (ePrint 2026/1699, Algorithm 5, §5 footnote 6,
appendix K.4); `PROOF.md` §§7.4 and 9.1; `READER-3.md` §1.2; `PRIOR-ART.md`; `REPORT.md`; `src/online.rs` (the fallback
and the view test) and `src/net.rs` (the pad). New or changed scripts, all `python3 -I`, outputs regenerated:
`research/pq-shuffle/cardshuffles.py` (new), `compare.py`, `research/pq-shuffle-rs/measurements/table.py`. No compiler
was run; no measured number had to change.

### Must fix before deposit

1. **W1, fixed.** The layer counts were computed (`cardshuffles.out`): swap-or-not alone needs 2^59 layers at q = M;
   mix-and-cut needs 3,036 layers by RY13 Theorem 5 (2,976 with the rounds allotted to the stages; the review's 2,982
   was the even split); sometimes-recurse needs 2,668 layers in sequence, whose switches amount to 508 layers of M/2;
   MRS09 exceeds one above 85 cards and so is vacuous at q = M and at q = M/2. At 2⁻⁶⁴: 4,392, 4,333, 4,021 and 734.
   Schedule P is 44 to 53 times fewer layers in sequence, and 8.3 to 8.8 times fewer switches than sometimes-recurse,
   not "about fifty times" across the board. The review's reading that the compositions keep the conditioning on the
   keys is stated in the paper as our reading.
   - Before (abstract): "The matchings of such a network are public, and no bound on the distance of its output from
     uniform, conditioned on the matchings, was known at concrete sizes."
   - After: "The matchings are public, so the output must be near uniform given them; the explicit bounds from
     swap-or-not under mix-and-cut or sometimes-recurse need at least 2,668 layers for M = 4,096 and 2⁻⁴⁰."
   - Before (§8, New): "explicit layer counts at finite M with a proof."
   - After: "a proved layer count at M = 4,096 that is 44 to 53 times smaller than those that follow from swap-or-not
     under mix-and-cut or sometimes-recurse, with 8.3 to 8.8 times fewer switches than the latter." The four works are
     cited (BibTeX checked against the copies), §1 names them, §8 has a paragraph "Bounds for networks of public
     matchings" with every count, and "Known" lists them.
2. **O1, fixed.**
   - Before (abstract): "…assuming ideal preprocessing, and in the random-oracle model with a KEM-based channel to the
     senders."
   - After: "…assuming ideal preprocessing, and with a KEM-based channel to the senders in the random-oracle model;
     the implemented preprocessing is claimed against static corruption only."
   - Before (§1): "The online phase realises an ideal shuffle with the stated error against an adaptive adversary,
     without erasures."
   - After: "With ideal preprocessing, the online phase realises an ideal shuffle … without erasures, and so meets
     the requirement for validators corrupted after the shuffle. The preprocessing as implemented keeps the seeds and
     polynomials that each validator dealt and is claimed against static corruption only, so the system as built meets
     the requirement for a corrupt set fixed in advance."
   - Before (Result 5, Does not cover): "Adaptive corruption during preprocessing."
   - After: "Adaptive corruption at any time: the implementation keeps the seeds and polynomials that each validator
     dealt, so a validator corrupted after the shuffle hands them over. The system as implemented is claimed against
     static corruption only." Limitations, first item, says the same. No erasure remedy is named: none is intended in
     `REPORT.md` or `PROOF.md`.
3. **W3, fixed by counting the request** (protocol and code unchanged, as decided). Confirmed in `src/online.rs`: the
   single process sends the rest as soon as one honest validator lacks a result, with no request message.
   - Before (Result 2): "…and otherwise at most two more after one timer."
   - After: "…and otherwise at most three more after one timer: the request for the remaining symbols and the two
     steps that send them."
   - Before (Lemma 8(d)): "at most two message steps after its timer."
   - After: "at most three message steps after its timer: its request for the remaining symbols, the remaining shares,
     and the remaining symbols."
   - Before (§7): "in 252 message steps and 63 timers. … can force the third step as well, 315 steps."
   - After: "in 315 message steps, of which 63 are requests, and 63 timers. … at most 378 steps on the systematic
     symbols, and 315 on n − t symbols, which have no third step."
   - Cost table, steps under withholding: 252, 252 → 315, 315; its caption now says the steps are the measured count
     plus one request per fallback, and that every honest validator's timer expires at once. Comparison table: "252
     and 63 timers …, at most 315" → "315 and 63 timers …, at most 378". §4.3 says the fallback takes three steps.
     The arithmetic is in `table.py` and `compare.py`; `PROOF.md` §7.4 and `REPORT.md` are corrected to match.
4. **O2, fixed.**
   - Before (Result 3): "…agreement on the published inputs and ideal private authenticated channels from validators
     to senders…"
   - After: "…agreement on the published inputs, ideal authenticated channels between validators and ideal private
     authenticated channels from validators to senders…"
   - Result 2's Assumes now says "authenticated channels between validators"; Theorem 9 and Appendix A.1 name the
     channels; Result 4's Does not cover: "The channels between validators, which remain ideal: the implementation
     authenticates them with message authentication codes under keys exchanged with ML-KEM at setup, and neither a
     forgery nor the security of that key exchange under adaptive corruption is in the error."
5. **O3, fixed with a lower limit.** DumboMix's Algorithm 5 (lines 5 to 7 and 12) has every server broadcast three
   Pedersen commitments per triple; its evaluation uses BLS12-381 (48-byte compressed points). 1.4·10⁸ × 3 × 48 B
   = 20 GB per server, a lower limit that counts nothing else (`compare.py`).
   - Before (comparison table): "…$1.4\times10^{8}$; bytes per triple are given in a figure only"
   - After: "…$1.4\times10^{8}$; at least 20 GB, our lower bound from its Algorithm 5: three 48-byte commitments per
     triple broadcast by each server". §8 adds "DumboMix at least 20 GB"; §1 and §8 now say the ordering holds "by
     their formulas and our estimates of their preprocessing".
6. **W2, W4, W5, fixed.**
   - W2. Before: "5.9 at n = 3t+1"; after: "5.9 at n = 100". Before: "3.9, in two steps"; after: "3.9 at n = 100, in
     two steps".
   - W4. Before (§5): "The implementation's test suite verifies the first paragraph exhaustively at this size. For
     n = 4, t = 1 and for n = 7, t = 2, with four items, it constructs for every corrupt set…". After: "…exhaustively
     at four items, half the example: with full reconstruction for n = 4, t = 1 and for n = 7, t = 2, and with both
     optimistic variants for n = 4. For every static corrupt set … The test replaces the seed-derived shares by
     uniform ones and omits the ciphertexts between honest parties." (Checked against the test: five cases, all with
     four items.) Result 5's Status: "at the size of the running example" → "the exhaustive comparison of views of
     Section 5 at four items".
   - W5. Before: "The items at 000 and 011 differ first in bit 1." After: "Two items whose labels are 000 and 011 have
     highest differing bit 1." The next sentence says "labels" for "positions".
7. **U1, U4.** U4 fixed: "queried classically" in Result 2's Assumes, "classical oracle queries" in Result 3, and the
   same in Lemma 8(b) and Theorem 9. U1 resolved outside the paper: the brief for this pass forbids process narration
   in the paper (who read what, dates of repairs), so the Status table is unchanged and `DEPOSIT.md`'s limitations
   carry it ("the repairs have had no second reader. The mixing appendix … has not been compared with it line by
   line"), as does `OUTLINE-NOTES.md` (pending 1 and 13).
8. **C10, C11.** C11 fixed: Limitations is now a list of eight items covering the preprocessing (unproved, static,
   composition), the random oracle with classical queries and the ideal channels between validators, t over the
   lifetime, the conjecture, the measurement setting, the optimistic reconstruction, the senders' ciphertexts and the
   schedule's randomness, and the comparison's estimates. C10 partly fixed: the paragraph now says "The companion
   archive, deposited in the same record as this preprint and reached by the identifier on its first page, contains…".
   The DOI itself is not yet printed: it is reserved when the deposit draft is created, which is ember's step in
   `scripts/archive/deposit.py`. **Open.**
9. **C1, C2, C3, fixed.** C1: the target exponent λ is now κ (the partition in the sequential lemma became η to make
   room); also renamed: the coefficients' oracle G(h) → Expand(h), the reconstruction index "round" → ι, the
   repetitions ρ → ω, the content ratio in Proposition 13's proof ρ → r, the subgroup G → Γ, Hash″ → Hash′. Not
   renamed: c (c_λ, c_k, c_i, constants), T and t, which subscripts and context separate; listed in
   `OUTLINE-NOTES.md` (pending 18). C2: "189 message rounds" → "189 message steps after the input deadline". C3:
   "seals" → "KEM ciphertexts" (cost table, Appendix B.3); "Masks to senders" → "Input masks to senders"; §4.6 names
   "the switch masks v" and "the input masks".

### The other findings

- **O4, fixed.** §4.1 now derives the switch in any characteristic and says characteristic two is needed for the
  control bit, not the switch; §8 moves "a switch with one opened vector" to Known ("a Beaver multiplication one of
  whose factors is itself a preprocessed random value"). No citation added: no first source was opened.
- **O5, fixed.** "at M = 1,024 and 4,096, Bernstein's bounds could be used instead at a cost of at most one layer"
  (`READER-3.md` §1.2 checks those two sizes).
- **O6, fixed.** "The known construction" → "One known construction".
- **O7, fixed.** The sentence "Butterfly layers on consecutive bits … a factor near four" is deleted.
- **U2, fixed.** Lemma 8(b) now assumes that the public randomness and the first layer are reconstructed after the
  deadline; case 2 names both; case 3 uses the first layer's value e₁ on F^{Mℓ/2}, as `PROOF.md` §7.4 does, with its
  two terms, and the sum is shown below the stated bound (q ≥ n). §4.3 already said "the values opened in the first
  layer" and now agrees with the proof.
- **U3, fixed.** Appendix B.6's heading says Corollary 12 uses an inequality from the proof of a published theorem;
  the statement and proof say "about M ≥ 4·10⁵"; "works citing … give depth O(log² M)" → "the 25 of 35 works citing
  … whose citing passage we read". §8 adds "for M above about 4·10⁵".
- **U4, fixed** (item 7).
- **U5, fixed.** Result 4's Assumes: "The schedule is uniform: the implementation expands it from the public
  randomness with SHAKE256, which is then a random oracle as well."
- **U6, fixed.** Abstract: "would send over 400 MB by its formulas and our estimate of its preprocessing".
- **C4, fixed.** §4.6 introduces the seeds ("the shares that a polynomial leaves free are derived from a seed that
  the dealer shares with their holder"), the double sharing of w, the rotating opener that receives 2t + 1 shares,
  and "Two final rounds check".
- **C5, fixed.** "refuses to mint keys with that schedule" → "refuses that schedule"; "Where the items are
  commitments to one-time keys" → "Where the items are hash commitments"; the sentence on a committee that votes is
  deleted.
- **C6, fixed.** The error probability moved from Result 2's Assumes into its statement.
- **C7, fixed.** The cost table's caption says the withholding row includes the MACs and that its full-reconstruction
  cell is the run without withholding.
- **C8, fixed.** The comparison's caption explains DumboMix2⋆ (its §4: placement by the servers, two-message
  collisions handled directly).
- **C9, fixed in the archive.** The archive's README is generated by `make_archive.py` from `papers.json`, so the
  concordance (numbers and vocabulary) is at the head of `PROOF.md`.
- **C10, C11** (item 8).
- **C12, fixed.** §8: "Known in substance, new as a written deduction: Corollary 12; Proposition 13 is an elementary
  version with an explicit constant."
- **C13, fixed.** "targets of 2⁻⁴⁵ and below"; Table 1's caption attributes "matchings only" to the second statement
  of Theorem 7.
- **C14, fixed.** §4.4 states the inputs of the pad (shared secret, context of session, slot and validator, and the
  ciphertext) and of the tag (the same three and the masked share), as `src/net.rs` computes them. Hash″ is now Hash′.
- **C15, fixed.** "…the factor c_{(M−1,1)} enters once per layer, exactly, and the contribution of a single item falls
  by about one half per layer."
- **C16, fixed.** The comparison's caption: "For this work the total of 28.0 MB adds setup (0.91 MB) and input masks
  (0.20 MB) to the two columns."
- **Cosmetic, refs.bib: fixed.** Morris: SIAM J. Comput. 38(2) 2008 (pages from MR14's reference list), Ann. Probab.
  2009, Combin. Probab. Comput. 2013, each with its arXiv number; Bernstein: Electron. J. Probab. 23 (2018); the two
  OpenAI preprints carry their DOIs (10.83295/dyq7-nj99, 10.83295/cmby-fjxc, from `PRIOR-ART.md`; each resolves to a
  landing page with the same title). The volume of the Ann. Probab. paper was not checked and is left out.
- **Cosmetic, DEPOSIT.md licence: fixed.** "Text: Creative Commons Attribution 4.0 International."
- **Hostile reviewer 1** is answered by W1's counts. **2**: the scope is fixed by O1 and O2; "realises" still names no
  framework (the proofs are simulation arguments with adaptive corruption and a rushing adversary); not changed.
  **3**: §8 now says "Only the first factor rests on the mixing bound; the other two would apply to the network of
  AsynchroMix unchanged."

Rebuilt: 16 pages, no undefined references, two overfull boxes under 2 pt. Abstract: 198 words (a formula counted as
one word).

MUST-FIX OPEN: 1
