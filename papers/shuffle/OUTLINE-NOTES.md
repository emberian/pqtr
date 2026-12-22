# Shuffle paper: claims, evidence, pending

Draft v0.1.0 of "Shuffling Shamir Shares with Public Matchings" (`main.tex`, `refs.bib`, `main.pdf`), 22 December 2026. A working note, not part of the paper.

Roots: `PS/` = `research/pq-shuffle/`, `RS/` = `research/pq-shuffle-rs/`, both in this repository. `PB/` = the paper library. `L24` = `docs/papers/consensus-release/lanes/L24-anon-pir/report.md` in dregg-winter-workshop.

Tags: **RAN-ME** I ran it for this draft. **RAN** an earlier pass ran it; I did not rerun. **PAPER-PROOF** proved in a manuscript. **ARITH** arithmetic for this draft. **READ-ME** I read the source. **READ-LANE** a reading lane read it and I checked the quoted lines in the local text. **EST** an estimate from a paper's description.

## Rewrite to `papers/STYLE.md` (22 December 2026, later)

`main.tex` and `appendix.tex` were rewritten from `PLAN.md`; the first draft is `old/main.tex`; `TERMS.md` lists the vocabulary changes. The body now has Results 1 to 5 (mixing, reconstruction, online protocol, channel to senders, preprocessing), each with its assumptions and what it does not cover; Appendix A has the exact statements and proofs (Theorem 1 identity; Lemmas on the factors; the mixing bound; the reconstruction lemma; the protocol theorem; the channel corollary), Appendix B the secondary material. The proofs in Appendix A are the first draft's text with the vocabulary changed, not rewritten. In the claims table below, "Thm", "Lemma" and "Cor" numbers are the first draft's; the statements are the same ones, now in Appendix A, and "§5" there is now Section 7 and Appendix B.3 to B.4, "§6" is Section 8.

Not done in the rewrite: no figure (STYLE asks for one where it saves a page; a drawing of the eight-position pass and of a systematic codeword would serve); the running example is carried through Sections 1 to 5 and not into Performance.

New fact sources for the rewrite: `PS/PRIOR-ART.md` (citing works of Czumaj 2015 and Bernstein; the two OpenAI Thorp preprints), and for the remark that a bound without relabelling implies one with it, `PS/PROOF.md` §3.2 (convexity of the trace; written for this draft, no reader).

## Pending before deposit

1. **No reader for the new arguments.** `PS/PROOF.md` §7.3 (the channel with the sender encapsulating, Corollary 4 rewritten) and §7.4 (Lemma 9: majority and systematic openings) were written in this pass and nobody else has read them. The paper's Lemma 8 (openings), the systematic clause of Theorem 9 and Corollary 10 rest on them. Wanted: a cold reading of (a) soundness of the check with the hash in the post, including the claim that a 256-bit hash needs no collision resistance beyond the q² term; (b) the claim that no validator computes on an unaccepted candidate, against the code (`RS/src/online.rs`, `open` and `check`); (c) the IND-CCA reduction with the validator's long-term key and corrupt senders' ciphertexts.
2. **The comparison's estimates are ours.** Every "our estimate" cell of Table 3 was computed by a reading lane from the paper's description (`PS/compare.py`, `PS/compare.out`); I checked the quoted section and table numbers against the local texts for AsynchroMix, DumboMix and SLIDE, not for RPM, Blinder or Karuta. Largest uncertainties: bytes per random double sharing in AsynchroMix's offline phase (5.9 to 9.8 elements per output: 300 to 435 MB), SLIDE's offline constants (its paper gives none), and DumboMix's bytes per triple (only in a figure). The verdict needs none of them to better than a factor of two. Before deposit, ask one of the AsynchroMix authors whether 300 to 435 MB per server is a fair reading of their Table 3.
3. **SLIDE's party count in its benchmark is not stated** in its paper; the lane inferred about 5. The paper does not use that benchmark. An earlier version (ePrint 2025/165) appears withdrawn; we cite the arXiv version.
4. **Not read:** Håstad's square-network analysis (RPM variant 3's uniformity), Czumaj–Vöcking (AsynchroMix's citation), RabbitMix (USENIX Security 2024, t < n/4, power sums), Movahedi–Saia–Zamani (ePrint 2015/664), Keller–Scholl, Laur–Willemson–Zhang. RabbitMix and Movahedi et al. are not in the table; decide whether they belong.
5. **The log-depth corollary** (Appendix B.6): the paper says "we found no paper that states it", on the search of `PS/PRIOR-ART.md`, which was incomplete for arXiv after 16 December 2026. Nobody in the field has been asked. Ask Czumaj, Bernstein and Mironov before deposit (`PS/PROOF.md` §9.3). The appendix's Corollary 12 rests on the *proof* of Bernstein's Theorem 17, which the third reader read and did not re-derive in full; "large enough" there means about M ≥ 4·10⁵.
6. **Timing.** The paper reports no timings; every run shared a machine at load 60 to 100. A run on quiet cores is owed if timings are wanted. Indicative, n = 100, all validators together: preprocessing 84 s of processor time, mixing 27 s with systematic openings (`RS/measurements/n100.out`).
7. **n = 1,000** was run in twelve preprocessing parts for memory (19.4 GB peak); the paper restates seals, paths and roots for one part by dividing by twelve (ARITH below). A run in one part is estimated to need about 100 GB. The full-opening figure at n = 1,000 (about 27 MB) is the first pass's extrapolation from 6 layers.
8. **Mutations**: 66 in the list, 65 fail a test, one survives and is explained (check posts counted whatever their hash: the attack is a generalised birthday search, out of a test's reach). 59 ran before six tests were added, and were not run again after (`RS/REPORT.md`, last section). The paper does not mention mutations.
13. **The whole suite of 36 tests in one run on the final code**: see `RS/REPORT.md` "Finished from the first pass" for what ran.
9. **Preprocessing has no proof** as a whole, and is claimed for static corruption. The paper says so in §4 and §8.
10. **Signed online posts with the cheaper openings** assemble no evidence against a wrong symbol of the first part. The paper says so. Chaining online roots to one-time keys (about 9 MB instead of 41.7 MB of signatures) is not built.
11. **The opened beacon** costs one more opening; the paper's step counts include it (63 openings: beacon, 61 layers, output).
12. DOI, archive layout.

## Defects recorded (code or proof, not worded around)

- `RS/src/online.rs`, `step`: with `Auth::Signed`, a wrong symbol in the first part of a majority or systematic opening is corrected and leaves no `Evidence`. The first-pass test that every signed wrong post convicts its author now holds for full openings only.
- The simulation counts a "check" step even when no validator holds a candidate (a silent carrier): 315 steps under silence are 63 × (2 + 1 + 2), of which the third is a timer and not a message.
- `Committee::masks` in the single process lets a sender re-encapsulate three times per validator; a sender would cache. Only processor time is affected.

## Claims and evidence

| Paper | Claim | Evidence | Tag |
|---|---|---|---|
| §1, §2, Thm 6, Table 1 | 61 layers at M = 4,096, 2⁻⁴⁰; 83 at 2⁻⁶⁴; other rows | `PS/PROOF.md` Theorem 2, `PS/bound.out`; recomputed independently (`PS/REFEREE.md` §2) | PAPER-PROOF, RAN |
| Table 1 "floor" | ⌈log₂(M!)/(M/2)⌉ = 18, 22, 26 | `PS/PROOF.md` §4 gives 17.1, 21.1, 25.1 | ARITH |
| Thm 1 | identity, any gadget | `PS/PROOF.md` Theorem 1; checked at M = 4, 6, 8 (`PS/spectrum.out`) | PAPER-PROOF, RAN |
| Lemmas 2–5, 11 | factors and mass | `PS/PROOF.md` Lemmas 2–8; checked on all partitions of M = 8…20 | PAPER-PROOF, RAN |
| §2 "hers give the same counts at 1,024 and one more at 4,096" | Bernstein's bounds in place of ours | `PS/READER-3.md` §1.2 | RAN |
| §2 "false from M = 16" | first conjecture | `PS/PROOF.md` §3.2; `PS/REFEREE.md` §3 | PAPER-PROOF, RAN |
| Conjecture 7 | five passes for 2⁻⁴⁰ | `PS/PROOF.md` §4, `PS/bound.out` "conditional" | unproved, labelled |
| §2 Checks, M = 4 enumeration | E χ² = 2^−(R′+1) | `RS` test `small_networks_have_the_proved_chi_square` | RAN-ME |
| §3.1 | one opened vector per switch, no opened bit | `RS/src/online.rs` `run` (the loop over layers) | READ-ME |
| §3.2 full opening, 5.9 | 2n/(n − 2t) | measured 24.05 MB = 4.03 MB × 5.97 (with the output and beacon) | RAN-ME |
| Lemma 8 | openings | `PS/PROOF.md` Lemma 9 (§7.4) | PAPER-PROOF, **no reader** |
| §3.2 "ρ = 19" | repetitions | `RS/src/prep.rs` `repetitions`: ⌈133/7⌉ | READ-ME |
| §3.3 | request, ask, answer, tag | `RS/src/online.rs` `Sender`, `answer`; `RS/src/net.rs` `wrap` | READ-ME; test `slots_belong_to_their_holders`, `answers_bind_secret_context_and_ciphertext` RAN-ME |
| §3.5 | counts 124,928 / 4.0 M / 131,104; seven rounds; blame | `RS/REPORT.md` Summary and "Preprocessing" | RAN |
| §3.5 "3,309 and 608 bytes" | ML-DSA-65 and WOTS+C signature sizes | FIPS 204; `crates/pqtr-sched/src/ots.rs` | READ-ME |
| Thm 9 | protocol | `PS/PROOF.md` Theorem 3 and §7.4 | PAPER-PROOF; §7.4 **no reader** |
| §4 "byte-identical joint view" | toy-size check incl. the check's posts | `RS` test `t_validators_view_is_the_same_for_every_coin_vector` (five cases) | RAN-ME |
| Cor 10 | real channels | `PS/PROOF.md` Corollary 4 (rewritten) | PAPER-PROOF, **no reader** |
| Table 2 | every cell | `RS/measurements/n100.out`, `n100-silent.out`; "before" from `RS/REPORT.md` first pass (51c027c) | RAN-ME; before: RAN |
| §5 "4.0 MB of opened elements" | 61 × 2,048 × 32 B | 3,997,696 B | ARITH |
| §5 16-byte item, 2¹¹⁶ | second preimage among 4,096 of 2¹²⁸ | 128 − 12 | ARITH |
| §5 "R′ ≥ 47" | pair term | `PS/PROOF.md` §4 | PAPER-PROOF |
| §5 n = 1,000 | see below | `RS/measurements/n1000.out` | RAN-ME + ARITH |
| Table 3, AsynchroMix | 144 layers; 2 openings per switch; 6 elements per opening; "nearly 30 kilobytes"; "around 400 bytes"; Table 3 counts; "makes progress only when all n nodes are responsive"; "nearly uniform" | `PB/2019-lu-…-2019-883.txt` lines 71, 409, 436, 646, 656, 745, 760 | READ-ME |
| Table 3, AsynchroMix preprocessing in MB | 1.75·M·log²M double sharings × 5.9–9.8 elements × 32 B + openings | `PS/compare.out` | EST |
| Table 3, DumboMix | model; 2.5 kB per server and input; 8.285N² + N + N log L triples; Pedersen and Bulletproofs | ePrint 2026/1699 text, §3, §5.1, Table 4, App. D | READ-ME (quoted lines), READ-LANE (rest) |
| Table 3, SLIDE | Theorem 5.2 and Corollary 5.3; t < n/2, static, broadcast; O(n²) rollbacks; semi-honest benchmark | `PB/2026-gao-…-2608.27129.txt` lines 551, 1314, 1323, 1421 | READ-ME (those lines), READ-LANE |
| Table 3, RPM, Blinder | as stated | ePrint 2022/1037, 2020/248 | READ-LANE |
| §6 Karuta | 11.8 kB + 23.0 kB per item per mixer | ePrint 2026/3154 Table 1 | READ-LANE |
| §6 Verdict "about 550 MB" | 111–123 online + 300–435 preprocessing | ARITH on EST |
| §7 Thorp bounds | orders of the bounds | `PS/PROOF.md` §8 [READ there]; titles and authors checked against `PB/` | READ-LANE |
| App. C | Corollary 12, Proposition 13 | `PS/PROOF.md` §9; `PS/SECOND-READER.md` | PAPER-PROOF |

## n = 1,000 (`RS/measurements/n1000.out`)

Run: 61 layers, systematic openings, MACs, 12 parts. MB per validator: setup 9.277; preprocessing 134.736 = values 14.116 + board values 5.907 + sealing 13.043 + paths 9.063 + roots 92.607; masks 0.201; online 13.569 (values 11.874, MACs 1.695); 189 steps; received from senders 5.784.

Restated for one part (ARITH): sealing 13.043/12 = 1.087, paths 9.063/12 = 0.755, roots 92.607/12 = 7.717 (the same three figures as the 6-layer run in one part, which is in the same file); preprocessing 20.023 + 9.559 = 29.58; total 9.28 + 29.58 + 0.20 + 13.57 = 52.6. The values of twelve parts include eleven more sets of sacrificed sharings, which is below 0.01 MB.

The check: 15 combinations and a 32-byte hash are 41 elements of 10 bits, 52 bytes, to 999 validators in 63 openings: 3.27 MB (ARITH), inside the 11.874.

## References checked

All 24 entries: title and authors read from the first page of a local copy (`PB/` or the ePrint mirror), except Thorp 1973 (from Morris's reference list), FIPS 203 and 204 (as in the suite's other papers), and Damgård–Nielsen and Shamir (as in the suite's other papers). Bernstein is cited as the arXiv version with the journal noted; the journal volume and year are from `PS/PROOF.md` and were not checked against the journal. OpenAI's Thorp preprint has no identifier on its first page.
