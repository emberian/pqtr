# Shuffle paper: claims, evidence, pending

Draft v0.1.0 of "Shuffling Shamir Shares with Public Matchings" (`main.tex`, `refs.bib`, `main.pdf`), 22 December 2026. A working note, not part of the paper.

Roots: `PS/` = `research/pq-shuffle/`, `RS/` = `research/pq-shuffle-rs/`, both in this repository. `PB/` = the paper library. `L24` = `docs/papers/consensus-release/lanes/L24-anon-pir/report.md` in dregg-winter-workshop.

Tags: **RAN-ME** I ran it for this draft. **RAN** an earlier pass ran it; I did not rerun. **PAPER-PROOF** proved in a manuscript. **ARITH** arithmetic for this draft. **READ-ME** I read the source. **READ-LANE** a reading lane read it and I checked the quoted lines in the local text. **EST** an estimate from a paper's description.

## State (22 December 2026, finishing pass)

`main.tex` and `appendix.tex` follow `PLAN.md`; the first draft is `old/main-2026-12-22.tex`; `TERMS.md` lists the vocabulary. The body has Results 1 to 5 (mixing, reconstruction, online protocol, channel to senders, preprocessing); Appendix A has the exact statements and proofs, Appendix B the secondary material. In the claims table below, "Thm", "Lemma" and "Cor" numbers of the mixing part are the first draft's; the statements are the same ones, now in Appendix A.

What the finishing pass changed, with its evidence:
- **A cold reading of the two new arguments and of the remark at the conjecture**: `PS/REFEREE-2.md`. Lemma 9(b) of `PS/PROOF.md` was false for the output opening as built (senders could choose items after the check's coefficients); the check's hash now covers the earlier openings, in `RS/src/online.rs` (`opened_hash`, `Committee::accepted`), in `PS/PROOF.md` §7.4 and in the paper (Section 4.3, Result 2, Lemma on reconstruction). Corollary 4 has two more terms (Merkle root, one-time signature), in `PS/PROOF.md` §7.3 and in Result 4. The remark on the "Signed tensor densities" preprint is corrected in `PS/PROOF.md` §3.2 and Appendix B.1.
- **Steps under withholding**: the run shows 252 (a timer is not a step). The fallback's request is a step that the single process does not send; counted, the paper says 315 under withholding and at most 378 (`RS/measurements/table.py`, `PS/compare.py`; cold review W3).
- **The comparison** was derived again from the cited papers: `PS/compare.py` has the page of every input and the kind of every figure; `PS/compare.out`.
- **Every figure of the cost table and of Appendix B.3 and B.4** is printed by `RS/measurements/table.py` from the saved runs: `RS/measurements/table.out`.
- **Removed from the paper**: the column "before" of the cost table (51.4 MB in total; 2.51 MB of seals, paths and signed roots; 6.70 MB of masks) and the sentence "down from 2.3 MB". They describe an earlier version of the protocol whose runs were not saved; the figures are in `RS/REPORT.md` ("State after the first pass") and nothing reproduces them. Also removed: the split of preprocessing into 1.0, 1.5, 1.7 and 3.1 elements, which no output prints; the paper gives the total of 4.26 elements per switch and element, which `table.py` derives.

- **Archive.** The dry run of the archive tool on this state reran `bound.py`, `spectrum.py`, `compare.py`, `table.py`, the two runs with withholding and the list of tests, each the same as its saved output, and found every number of the paper in a script's output. It lists nothing but the paper's own working files, which are left out on purpose. `n100` and `n1000` are reruns by name and were not rerun by it.

## The cold review (`REVIEW-COLD.md`), applied 22 December 2026

Its section "Resolution" lists every finding with what was done. New evidence: `PS/cardshuffles.py` and `.out` (layer counts of swap-or-not, mix-and-cut, sometimes-recurse and MRS09 at M = 4,096, from HMR12 Theorem 3, RY13 Theorem 5, MR14 Theorem 3, MRS09 Theorem 1; the RY13 text was fetched from the first author's page, the others are in `PB/` and the ePrint mirror); `PS/compare.py` gains DumboMix's lower limit (20 GB, its Algorithm 5) and this work's step counts; `RS/measurements/table.py` adds the fallback's request; `PS/PROOF.md` has a concordance with the paper and the corrected step counts. Licence: CC BY 4.0.

## Pending before deposit

1. **The repairs have had no reader.** `PS/REFEREE-2.md` is one reading of `PS/PROOF.md` §7.3 and §7.4; the repaired Lemma 9(b) (three cases on when the coefficients are asked for) and the two new terms of Corollary 4 were written by that reader and read by nobody else.
2. **The comparison's estimates are ours.** `PS/compare.py` marks each figure as the authors' measurement, their formula evaluated by us, or our estimate. Read again in the source for this pass: AsynchroMix and PowerMix (ePrint 2019/883: Figures 2, 3 and 6, Tables 2 and 3, §2.2, §4.4, §5.1, §5.4, §6.2), DumboMix (2026/1699: Table 1, the model on p. 7, §5.1, Table 4, appendix K.4), RPM (2022/1037: §4.7, Tables 1, 4, 5 and 7, §5.2, §5.4), SLIDE (arXiv 2608.27129: the model, Algorithm 12, Theorems 5.1 to 5.3, Corollary 5.3), Blinder (2020/248: the model, c1 and c2, Reconstruct, Output, the field), Karuta (2026/3154: Table 1). **Not derived again:** SLIDE's preprocessing per permuter (the first evaluation's count of its Algorithm 11; only the number of permuters was corrected, from t + 1 to n). Largest uncertainties: bytes per random double sharing in AsynchroMix's offline phase (its paper gives counts and a cost in dollars, no bytes); SLIDE's offline constants; DumboMix's bytes per triple (in a figure only). Before deposit, ask one of the AsynchroMix authors whether 305 to 435 MB per server is a fair reading of their Table 3.
3. **SLIDE's party count in its benchmark is not stated** in its paper. The paper does not use that benchmark. An earlier version (ePrint 2025/165) appears withdrawn; we cite the arXiv version.
4. **Not read:** Håstad's square-network analysis (RPM variant 3's uniformity), Czumaj–Vöcking (AsynchroMix's citation), RabbitMix (USENIX Security 2024, t < n/4, power sums), Movahedi–Saia–Zamani (ePrint 2015/664), Keller–Scholl, Laur–Willemson–Zhang. RabbitMix and Movahedi et al. are not in the table; decide whether they belong.
5. **The log-depth corollary** (Appendix B.6): the paper says "we found no paper that states it", on the search of `PS/PRIOR-ART.md`, which was incomplete for arXiv after 16 December 2026. Nobody in the field has been asked. Ask Czumaj, Bernstein and Mironov before deposit (`PS/PROOF.md` §9.3). Corollary 12 rests on the *proof* of Bernstein's Theorem 17, which the third reader read and did not re-derive in full; "large enough" there means about M ≥ 4·10⁵.
6. **The two Thorp preprints of September 2026**: read for this pass were the statements and hypotheses of Theorem 1.1 of each, and Corollary 1.2 of the second with its proof and Lemma 2.4. Their proofs were not verified. The paper's sentences say what they state: both for 2^d cards as d → ∞, the first in total variation after 1600·d shuffles, the second in squared ℓ² distance after a fixed number of passes that is not explicit; neither gives a rate or a threshold.
7. **Timing.** The paper reports no timings; every run shared a machine. Indicative only: `RS/measurements/n100.out`.
8. **n = 1,000** was run in twelve preprocessing parts for memory (19.4 GB peak); the paper restates seals, paths and roots for one part by dividing by twelve (`RS/measurements/table.py`). The full-reconstruction figure at n = 1,000 (about 27 MB) is computed from the number of opened elements, not measured.
9. **`RS/measurements/n100.out` and `n1000.out` predate the change to the check's hash.** The change alters what is hashed and no message length; `n100-silent.out` was rerun after it and shows the same bytes as before. A rerun of `n100.out` is `sh measurements/run.sh n100`.
10. **Mutations**: 68 in the list, the whole list run once on the final code: 67 fail a test, one survives and is explained (check messages counted whatever their hash: the attack is a generalised birthday search, out of a test's reach). `RS/mutations/result.txt`, `RS/REPORT.md` ("Mutations"). The paper does not mention mutations. The whole suite of 37 tests passes in one run on the final code (`RS/REPORT.md`, "Third pass"; names in `RS/measurements/tests.out`).
11. **Preprocessing has no proof** as a whole, and is claimed for static corruption. The paper says so (Result 5).
12. **Signed online messages with the optimistic reconstructions** assemble no evidence against a wrong symbol of the first part. The paper says so (Result 2, "Does not cover"). Chaining online roots to one-time keys (about 9 MB instead of 41.7 MB of signatures) is not built.
13. **Appendix A.2 (mixing)** was rewritten in this pass from `PS/PROOF.md` §§1 to 4, in the paper's notation and in the order statement, proof (identity; matching layer; first-row bound; sequential bound; the pass; mass; the bound). Nobody has compared the rewritten proofs with the manuscript line by line. Figure 1 (the schedule on eight positions) is drawn from one fixed relabelling and two fixed matchings chosen for the drawing, not sampled by the implementation.
14. DOI. The paper says the archive is reached by the identifier on its first page; the DOI goes into the title block when the deposit draft is created (`scripts/archive/deposit.py`, NEXT.md). The licence is decided: CC BY 4.0.
15. **Mix-and-cut and sometimes-recurse conditioned on the keys.** The paper's counts for them (2,668 to 3,036 layers at 2⁻⁴⁰) read their hybrid arguments as holding for an adversary that sees the round keys (HMR12's own bound is an expectation of the conditional distance, which its proof says). Ask Rogaway or Ristenpart whether that reading is right.
16. **DumboMix's preprocessing** is now a lower limit of ours: three 48-byte BLS12-381 commitments per triple, broadcast by each server (its Algorithm 5), 20 GB. Its Figure 15 has the bytes per triple and was not read off; the resharing to every server would add about n field elements per triple.
17. **The fallback's request is not sent by the implementation.** The code and its comment (`RS/src/online.rs`, after the first wave) send the rest as soon as one honest validator lacks a result; the step counts add the request by arithmetic. A deployment must send it, and a variant in which the request carries the requester's remaining shares would save that step; not built.
18. **Symbols still overloaded** (cold review C1, not fixed): c (c_λ, coefficients c_k, masked inputs c_i, constants), T (rounds, a set of validators, T(m, j)), t (threshold, Bernstein's time). The target exponent, the coefficients' oracle, the reconstruction index, the repetitions and the content ratio are renamed (κ, Expand, ι, ω, r).

## Defects recorded (code or proof, not worded around)

- `RS/src/online.rs`, `step`: with `Auth::Signed`, a wrong symbol in the first part of a majority or systematic opening is corrected and leaves no `Evidence`. The test that every signed wrong post convicts its author holds for full openings only.
- `judge` and `Board::chained`: the two defects listed in `RS/README.md` ("Open defects"), from `docs/reports/input-audit-2026-12-22.md`. The paper claims evidence only in Appendix B.4, for full reconstruction.
- `Committee::masks` in the single process lets a sender re-encapsulate three times per validator; a sender would cache. Only processor time is affected.
- Fixed in this pass: the check's hash (above); a timer counted as a message step.

## Claims and evidence

| Paper | Claim | Evidence | Tag |
|---|---|---|---|
| §1, §2, Thm 6, Table 1 | 61 layers at M = 4,096, 2⁻⁴⁰; 83 at 2⁻⁶⁴; other rows | `PS/PROOF.md` Theorem 2, `PS/bound.out`; recomputed independently (`PS/REFEREE.md` §2) | PAPER-PROOF, RAN |
| Table 1 "floor" | ⌈log₂(M!)/(M/2)⌉ = 18, 22, 26 | `RS/measurements/table.out` | RAN-ME |
| Thm 1 | identity, any gadget | `PS/PROOF.md` Theorem 1; checked at M = 4, 6, 8 (`PS/spectrum.out`) | PAPER-PROOF, RAN |
| Lemmas 2–5, 11 | factors and mass | `PS/PROOF.md` Lemmas 2–8; checked on all partitions of M = 8…20 | PAPER-PROOF, RAN |
| §2 "hers give the same counts at 1,024 and one more at 4,096" | Bernstein's bounds in place of ours | `PS/READER-3.md` §1.2 | RAN |
| §2 "false from M = 16" | first conjecture | `PS/PROOF.md` §3.2; `PS/REFEREE.md` §3 | PAPER-PROOF, RAN |
| Conjecture 7 | five passes for 2⁻⁴⁰ | `PS/PROOF.md` §4, `PS/bound.out` "conditional" | unproved, labelled |
| §2 Checks, M = 4 enumeration | E χ² = 2^−(R′+1) | `RS` test `small_networks_have_the_proved_chi_square` | RAN-ME |
| §3.1 | one opened vector per switch, no opened bit | `RS/src/online.rs` `run` (the loop over layers) | READ-ME |
| §3.2 full opening, 5.9 | 2n/(n − 2t) | measured 24.05 MB = 4.03 MB × 5.97 (with the output and beacon) | RAN-ME |
| Lemma on reconstruction, Result 2 | reconstruction | `PS/PROOF.md` Lemma 9 (§7.4); `PS/REFEREE-2.md`; tests `systematic_check_refuses_wrong_values`, `systematic_check_needs_two_t_plus_one_posts`, `systematic_check_coefficients_follow_the_inputs` | PAPER-PROOF, read once, repaired |
| §3.2 "ρ = 19" | repetitions | `RS/src/prep.rs` `repetitions`: ⌈133/7⌉ | READ-ME |
| §3.3 | request, ask, answer, tag | `RS/src/online.rs` `Sender`, `answer`; `RS/src/net.rs` `wrap` | READ-ME; test `slots_belong_to_their_holders`, `answers_bind_secret_context_and_ciphertext` RAN-ME |
| §3.5 | counts 124,928 / 4.0 M / 131,104; seven rounds; blame | `RS/REPORT.md` Summary and "Preprocessing" | RAN |
| §3.5 "3,309 and 608 bytes" | ML-DSA-65 and WOTS+C signature sizes | FIPS 204; `crates/pqtr-sched/src/ots.rs` | READ-ME |
| Theorem on the protocol, Result 3 | protocol | `PS/PROOF.md` Theorem 3 and §7.4 | PAPER-PROOF |
| §4 "byte-identical joint view" | toy-size check incl. the check's posts | `RS` test `t_validators_view_is_the_same_for_every_coin_vector` (five cases) | RAN-ME |
| Corollary on the channel, Result 4 | real channels | `PS/PROOF.md` Corollary 4; `PS/REFEREE-2.md` | PAPER-PROOF, read once, repaired |
| Table 2 | every cell | `RS/measurements/table.out`, from `RS/measurements/n100.out` and `RS/measurements/n100-silent.out` | RAN-ME |
| §7 "4.0 MB of opened elements", 5.9, 3.9, 4.26 and 2.20 elements, 48 bytes, 2¹¹⁶ | arithmetic | `RS/measurements/table.out` | RAN-ME |
| Appendix B.3, n = 1,000; B.4, other settings | every figure | `RS/measurements/table.out`, from `RS/measurements/n1000.out` and `RS/measurements/n100.out` | RAN-ME |
| Table 3, AsynchroMix | 144 layers; 2 openings per switch; 6 elements per opening; "nearly 30 kilobytes"; "around 400 bytes"; Table 3 counts; "makes progress only when all n nodes are responsive"; "nearly uniform" | `PB/2019-lu-…-2019-883.txt` lines 71, 409, 436, 646, 656, 745, 760 | READ-ME |
| Table 4, every figure for another design; "416 to 558 MB"; the factor 13.9 | measurement, formula or estimate, as marked | `PS/compare.out` | READ-ME, EST |
| Table 3, DumboMix | model; 2.5 kB per server and input; 8.285N² + N + N log L triples; Pedersen and Bulletproofs | ePrint 2026/1699 text, §3, §5.1, Table 4, App. D | READ-ME (quoted lines), READ-LANE (rest) |
| Table 3, SLIDE | Theorem 5.2 and Corollary 5.3; t < n/2, static, broadcast; O(n²) rollbacks; semi-honest benchmark | `PB/2026-gao-…-2608.27129.txt` lines 551, 1314, 1323, 1421 | READ-ME (those lines), READ-LANE |
| Table 3, RPM, Blinder | as stated | ePrint 2022/1037, 2020/248 | READ-LANE |
| §6 Karuta | 11.8 kB + 23.0 kB per item per mixer | ePrint 2026/3154 Table 1 | READ-LANE |
| Abstract, §1, §8 | swap-or-not alone vacuous at q = M; mix-and-cut 3,036 (RY13 Thm 5) and 2,976 layers, sometimes-recurse 2,668 in sequence and 508 layers of switches, at 2⁻⁴⁰; 4,392, 4,333, 4,021 and 734 at 2⁻⁶⁴; MRS09 vacuous above 85 cards | `PS/cardshuffles.out`; HMR12 Thm 3 and its proof (`PB/`), RY13 Thms 4 and 5 (author's copy), MR14 Thm 3 and eq. (1) (ePrint 2013/560), MRS09 Thm 1 (`PB/`) | RAN-ME, READ-ME |
| Table 4, DumboMix preprocessing ≥ 20 GB | 1.4·10⁸ triples × 3 commitments × 48 B | ePrint 2026/1699 Algorithm 5 (p. 28), §5 footnote 6 (BLS12-381); `PS/compare.out` | READ-ME, EST |
| §7 Thorp bounds | orders of the bounds | `PS/PROOF.md` §8 [READ there]; titles and authors checked against `PB/` | READ-LANE |
| App. C | Corollary 12, Proposition 13 | `PS/PROOF.md` §9; `PS/SECOND-READER.md` | PAPER-PROOF |

## References checked

All 24 entries: title and authors read from the first page of a local copy (`PB/` or the ePrint mirror), except Thorp 1973 (from Morris's reference list), FIPS 203 and 204 (as in the suite's other papers), and Damgård–Nielsen and Shamir (as in the suite's other papers). Bernstein is cited as the arXiv version with the journal noted; the journal volume and year are from `PS/PROOF.md` and were not checked against the journal. OpenAI's Thorp preprint has no identifier on its first page.
