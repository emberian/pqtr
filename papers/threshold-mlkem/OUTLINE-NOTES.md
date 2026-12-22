# Paper 2: claims, evidence, pending

Draft v0.1.0 of "Stock ML-KEM Keys Without a Dealer" (`main.tex`, `refs.bib`, `main.pdf`, 18 pages), written
22 December 2026 and revised the same day after the cold audit of the packed protocol and after paper 1 was rebuilt
(see "Revision 2"; where that section and an older row disagree, the section is current). This file maps every
claim in the draft to its evidence and lists what is pending before Zenodo. It is a working note, not part of the
paper.

Roots:
- `PQTR/` = this repository, branch `dev`.
- `CR/` = `docs/papers/consensus-release/` in the dregg-winter-workshop repository (lane reports under `CR/lanes/`,
  theories under `CR/isabelle/`).
- `mirror` = the local IACR ePrint mirror; `paperbin` = the local paper library.

Tags: **RAN-LANE** a lane ran it and I read the lane's report (I re-ran nothing in this draft). **PROVED** an Isabelle
theorem of that name exists in the theory files (I grepped the names; I did not rebuild). **BUILD** what a build log says.
**READ-ME** I read the primary source for this draft. **READ-AGENT** a reading sub-agent of this lane read it and I rely on
its report. **ARGUED** reasoning only. **MEMORY** from recall, unchecked.

## Editorial pass (22 December 2026, after revision 3)

ember's instruction: process narration comes out of the paper. The paper now describes the protocol as the code
is at `eb55977` (the fixes `7fff85e`, `77173b5`, `14dae8e`, `09c4178` and the report's §9), states results as
machine-checked, tested or argued, and keeps the defect history as findings about the protocol and the method.
Where this section and an older one disagree about what the paper says, this section is current. 18 pages before
and after.

### What changed in substance (not editorial)

Sources: `PQTR/docs/reports/pqtr-mpc-pk.md` §2.3 and §9 (READ-ME), `PQTR/docs/MPC_BENCH.md` and `MPC_BENCH.txt` at
`eb55977` (READ-ME), `protocol.rs` at HEAD for the dispute rules (READ-ME lines 14–40, 1489–1496, 1818–1826),
`CR/lanes/L4-crypthol-games/audit/audit-4.md` (READ-ME §0, P1-3 to P1-6, §2, §5). I ran nothing.

| Paper | Now says | Evidence |
|---|---|---|
| abstract, §1 (ii), §2, §4 Table 1, §5 | complaint and answer slots after each point-to-point round; unanswered complaint blames the sender; in the replay a message only its sender presents blames the recipient; every aborted session blames a corrupt party; at most f aborted sessions; attempts at most f + 9; unpacked 10 rounds, packed 34 (11 complaint slots) | report §9.2; `protocol.rs` header and `resolve_dispute` comment; `MPC_BENCH.md` |
| §5 "No abort is free" | the earlier rule and its f² free aborts, nine at n = 10, as one sentence of history; false complaints 39–58 kB per packed session at n = 100 | report §9.2 |
| §5 after Theorem 2; §13 | the Isabelle dispute model is of the earlier rules; "every abort blames a corrupt party" is tested, not proved | report §9.2 "For the proof lanes", §9.9 item 6 |
| §4 Erase; §6.3 Opening | late validator recorded as absent; members of the opening; claim accepted with at most τ missing; fallback only for an unconfirmed claim, a withheld coin, or a silent or late king | report §9.3 |
| §4 Refresh | refresh and resharing erase; resharing waits Δ | report §9.6 |
| §7.1 | guard drops only a short tail | report §9.6, `77173b5` |
| §7.2 | decoder steps through multiplicities up to 24, smallest decodable agreement each, never below m − f; all 34 splits at n = 100 and two at n = 2000 tested; limits 96 and 1,904; hidden wrong vote corrected (1/3329); width admission by the decoder's rule; the first decoder and its window as one paragraph of history | report §9.1, §9.7 |
| §8.5 | commitment modelled as a programmable random oracle, q·2^−257 per commitment classically, a reprogramming lemma needed for quantum adversaries and not stated; nothing proved | report §2.3 "The opening commitment" |
| §8.5 | the composed two-phase theorem with the consensus model, at audit-4's strength | audit-4 P1-3 and "If a paper cites e2e/" |
| §8.4 | "In the instance an error changes the verdict of the check and nothing else" | audit-4 P2-6 |
| §9.2 Table 4 rows 13–15, fourth observation | the three defects the blind review found, as defects | `CR/lanes/pk-audit/audit.md` P0-1, P1-1, P1-2 (via Revision 2 below) |
| §9.3 | 66 mutations against 90 tests, 63 fail; the three survivors | report §9.7 |
| §9.4 | renamed "What the mutation runs missed"; what held; the ten weakened checks; the method paragraph | Revision 2 below; report §9.5 |
| §10.1 | about 11,200 lines, 90 tests; n = 2000 measured before the complaint slots; bytes of honest sessions unchanged at n ≤ 100 | `git show HEAD:… | wc -l` = 11,206; report §9.7, §9.8 |
| §10.3 | what an honest-run figure leaves out, with the new figures (85 MB, 81 MB, 0.5 kB, 9.7 kB, 282 B) | report §9.8 table, 96-key column |
| §10.4 | release timings from the new bench (5.6 ms, 4.7 s, 1.8 ms, 21 ms, 45 ms, 1.6 s, 39 s; 1,904 not run; trusted-dealer shares) | report §9.8; `MPC_BENCH.txt` |
| §13 Liveness | f re-runs; false complaints; pairs per run; a silent member of the opening forces the fallback free; omissions before the opening treated as evidence | report §9.9 items 1, 2, 5 |

### Pending before deposit

1. **z from shared randomness has landed (`f98527c`, 22 Dec; it was in the uncommitted `pqtr-mpc` tree when this was written)** (34 more rows per key; stored and released
   shares grow by 34 elements; release then needs 2f + 1 agreeing votes). The paper describes the committed code:
   z = SHAKE256(tag ‖ ek ‖ ŝ), shares of 1,152, 144 and 9 bytes. When that change lands: §3 "The parts that are not
   sampled", every share and vote size, the "nobody named" release rows, Tables 5 and 6, and the pointer to paper
   1's random-oracle step all change. The standard-model z = G(r) theorems are not cited (coordinator's
   instruction; audit-4 P1-1, P1-2).
2. **n = 2000 key generation was not run again** after the complaint slots (report §9.9 item 8). The paper says
   so in §10.1 and §13.
3. **The Isabelle dispute theories model the rules before complaints** (`Dispute.thy`, `Replay_Read.thy`,
   `Abort_Blame.thy`; report §9.9 item 6). The paper says so. Either extend them or keep the sentence.
4. **ember's decisions left open by the fix lane** (report §9.9 items 1–5): omissions in the abortable phase
   listed as slashable; the free fallback; no test for the claim guard (mutation N15); eleven extra chain slots;
   pairs per run. The first, second and fifth are in §13 "Liveness"; the third is in §9.3.
5. **Sessions and build records, for the archive and not the paper.** Four sessions: release (with the key
   distribution), coupling (holds the dispute theory), `MPC_Adaptive` (5 theories, about 2,200 lines),
   `MPC_Active` (11 theories, about 3,300 lines, 3,340 by `wc -l`). Rows 1–4 of Table 3 were built with the
   consensus session at one revision in 13.5 minutes elapsed; rows 5–10 as one session under its own name
   (`Finished MPC_Active`, 22 Dec 01:15). `MPC_Active` is uncommitted. **`Release_E2E` (the composed theorem now
   cited in §8.5) has not been built under its own name.**
6. **Who read what** (the old Table 3 "Status" column and the two paragraphs at the end of §8.5): rows 1–4 were
   read by two internal audits (audit-3: P0 0, P1 3, P2 10); audit-4 has since read rows 5, 6 and 10
   (`attempts_real_is_ideal`, `full_state_real_is_ideal`, `active_secure`, `core_active_secure`) with no finding
   above P2, and not rows 7, 8, 9 or the proof of `full_ext`. Audit-3's advice to read the deviation family
   against the code's message set before the word "active" is used is still open.
7. **The blind review of the packed protocol** (`CR/lanes/pk-audit/audit.md`: P0 1, P1 4, P2 6) was at n ≤ 100;
   its statements about larger n are computed. All by AI agents within the project; no external review. The
   paper keeps "session-level adversarial tests ran at n ≤ 100".
8. **Measurements were not repeated for this draft** (old item 4); the release and "leaves out" figures are the
   fix lane's, taken at `14dae8e` on a machine running other builds (byte counts exact, times upper bounds).
   Dropped from the paper: "1.1 to 2.4 seconds per key on a loaded machine", "a session of 96 keys took 5.5 to
   7.5 seconds", "unpacked release took 6 to 22 ms" (the new bench has other values), the killed 3,840-key
   session, "one build, run on a shared server", "run one commit earlier".
9. **Silent-OLE signed figures were from uncommitted report text** (old item 5); the sentence saying so is out of
   the paper. Check §11 against the committed report. "The work on bandwidth continues" (bit-slot) is out.
10. **Reading owed** (old items 6, 10, 12): the J. Cryptology correction notice to Rotaru et al. is unread; six
    venue fields are from memory; the novelty sentence rests on a title search of the ePrint archive through
    mid-December 2026 (the paper now says "To our knowledge").
11. **Companion archive** (old item 7) and **DOI** (old item 14). The reproducibility paragraph is ember's
    wording and unchanged; it still names "the review of the Gemini lanes".
12. **Credit for mechanisms** (the old §6.4, verbatim below) is out of the paper on ember's instruction of
    22 Dec. If ember wants a credit line, the disclosure paragraph is the place.
13. **"Produced in a few days"; no outside review** (the old §13 "Review"). Out; the disclosure paragraph says
    there was no external review.

### Text moved out of the paper, verbatim

- Abstract: "was broken in five ways by an internal audit"; "An internal audit of the packed variant then found
  no way for f validators to learn or bias a key, and found that its release as built can be blocked by f
  validators even when every honest validator votes. That finding and four others were being fixed when this was
  written."; "the large sessions ran once".
- §1: "and which build checked it"; "by a cold audit"; "the findings of a second cold audit, of the packed
  protocol, which were open when this was written"; "It has been audited once, by an AI agent within the project,
  at n ≤ 100, and the audit's findings were not yet fixed in the code."
- §2 Evidence: "or in a lane report that nothing has checked. The work was divided into lanes: one AI agent with
  one task, ending in a written report that tags each statement as run, read or inferred."
- §5: "The audit of the packed protocol ran this at n = 10"; "That they are free of any penalty was not stated
  before the audit. The remedy under consideration is to answer a complaint inside the session ... It was not
  built when this was written."; "These are statements about models written after the code. Nothing connects
  them to the Rust source except reading."
- §6: "(called PK in the project's reports)".
- §6.4 "Where the mechanisms came from", whole subsection: "The first version of this crate was written by a
  Gemini agent. Its checks used public challenges and were unsound (Section 9), and it was replaced. A later
  review read everything that lane and a second Gemini lane had left, including an uncompiled rewrite, and
  separated what was sound in idea from what was wrong. The packed protocol uses these mechanisms from the first
  lane: one sharing per coefficient across keys with a single move into per-key storage; reducing ŝ to degree D
  before multiplying by Â, so that t̂ opens at f + 2ℓ − 2 and not f + 3ℓ − 3; the storage check as two openings
  contracted in the clear with weights per tile; the two public polynomials U and C with a check on dead slots;
  the square check at degree D through 2(ℓ−1) ≤ D; the zero-on-slots mask on t̂; refilling single slots from spare
  rows; the field GF(3329)[X]/(X^13 − 2); and the bound of 2f witnesses for evidence. That lane also had a
  two-level compressed square check, run with public challenges. From the second lane's design document the
  protocol uses the committed opening of the public key (hash commitments before the coin, a blinded fingerprint,
  openings verified per party), the lowering of the session's degree after exclusions, and the design of a
  release guard with a write-ahead log. The later Claude lanes contributed the coins, the three-level square check
  as built, the chain fallback in place of a rotation of kings, seeded dealing, the parameter rules, release by
  list decoding, all tests and mutation runs, and a Python prototype with 53 adversarial cases that preceded the
  Rust code. A second layout, which packs inside one key along the structure of the transform, also originated in
  the Gemini lanes. It was prototyped in Python and not built." (The last fact stays in §6.2 as one sentence.)
- §7.2: "The audit of Section 9.4 found this and ran it."; "The audit ran it on a copy: nothing was blocked with
  up to twelve silent validators at n = 100. It had not landed in the crate when this was written. An earlier
  draft of this paper said that fewer wrong votes need fewer votes. For the code as built that was false in this
  window."; "This is analysis and was not run."; "It was designed and not built."; the scan result "no default
  configuration at n ∈ {10, 16, 31, 64, 200} is affected".
- §7.3: "It is a paper proof in the study's report and has not been machine-checked."
- §8 head: the four sessions with their theory and line counts (item 5 above). Table 3's "Status" column
  ("built, audited" for rows 1–4, "built" for 5–9, "built; instance for one family of deviations" for 10) and its
  caption sentence "'Audited' means that a cold reader within the project compared the statement with its
  informal reading. The session of rows 5 to 10 has not been audited."
- §8.4: "The session builds under its own name, all eleven theories".
- §8.5: "The audit of the packed protocol found this gap." and the two closing paragraphs: "Two internal audits
  by cold readers examined rows 1 to 4. The second found that the theorems mean what their names say, with no
  finding of the highest severity. It ranked three limits first: the erasure rule then stated did not imply the
  theorem's hypothesis, which led to the wait Δ; one sentence overstated what the distribution is exact against,
  which led to the wording "given every opened square"; and no composed theorem exists, which stands. It read
  rows 5 to 10 only as they stood during writing and advised reading the deviation family against the code's
  message set before the word "active" is used. That reading has not happened. Both audits were by AI agents
  within the project. Rows 1 to 4 were built together with the consensus session at one revision in 13.5 minutes
  of elapsed time. Rows 5 to 10 were built as one session under its own name, all eleven theories, about 3,300
  lines."
- §9: "A cold audit found that"; "The audit also found"; "the builder's 20 tests"; "another lane's report";
  "every lane ended with a mutation run"; "the reports list 35 such changes"; the packed count "33 mutations were
  run and 32 failed a test ... Two others passed every test when first run and the tests were then strengthened:
  a dead slot left at zero still gives a valid key, and the forged witness set of the evidence test was not on
  one polynomial for an unrelated reason."
- §9.4 opening: "an AI agent that had not seen the builder's report read the code, formed a view, and only then
  read the report. It ran its tests and mutations on a copy ... it returned one finding of the highest severity,
  four of the next and six minor ones." Its five numbered findings are now: rows 13–15 of Table 4 (1–3), §8.5
  (4), and the paragraph on ten weakened checks (5). The minor findings (decoder points, guard, driver-side
  erasure, session identifier from the driver's randomness) are fixed and described as protocol in §7 and §4, or
  dropped (the last two: a party now holds and erases its own messages; identifiers come from a public context).
  "Status. A lane to fix all of these had started when this version was written. None of its changes had landed:
  the crate was at the revision that was audited. The audit's fix for the release and its 15 tests exist as a
  patch outside the repository. Fourteen of those tests pass on the audited code and the fifteenth is the blocked
  release."
- §10: "All figures in the two tables are from one build, run on a shared server that was busy with other jobs.
  The two sessions at n = 2000 were run one commit earlier, before the wait Δ became a round of its own. That
  round carries no traffic."; "A session of 3,840 keys was started and was killed by a memory limit shared with
  other jobs."; "The audit of Section 9.4 re-ran the two sessions at n = 100 and obtained 9,370.8 and 4,513.7
  bytes per validator per key at 12 and 96 keys, and the same chain totals. It did not re-run n = 16, n = 2000 or
  the unpacked figures."
- §11: "in the lane's own estimator", "by the lane's reading"; "The signed figures are from a report section
  that was not yet committed when this was written."; "and the work on bandwidth continues".
- §12: "We read that revision, which contains the corrected protocol and a comparison with the published text.
  We did not read the journal's correction notice."; "Our search covered titles in the ePrint archive through
  mid-December 2026 and is not a proof of absence."
- §13: "It has been audited once, by an AI agent within the project, and not at n = 2000. As built and measured
  here its release can be blocked by f validators, a late honest validator is listed as slashable, and its tests
  do not detect ten broken checks. Fixes for these were in progress and had not landed."; "The fourth Isabelle
  session is unaudited."; "on shared machines"; "Review. The code and proofs were produced in a few days. Apart
  from the internal audits described, nothing here has been reviewed by anyone outside the project."

The two outside critiques (`papers/critiques/`) are of papers 1 and 4 only. Carbon's one remark on this paper
(its title in paper 1's bibliography) was already fixed.

## Title, style, build

- Title is new. The brief's working title was "Dealer-free exact threshold ML-KEM-768 key generation". Subtitle carries
  the three technical claims. Open to change.
- Style and preamble are paper 1's (`PQTR/papers/consensus-release/main.tex`), which follows the dark-coordination
  preprint. Same affiliation line, limits in the abstract, a contributions list, a "Reproducibility and disclosure"
  paragraph with paper 1's wording.
- `refs.bib` is paper 1's file with 17 entries appended; `abbrvunsrt.bst` is copied unchanged.
- Build: `latexmk -pdf main.tex` in this directory. Last build: no undefined references, no overfull boxes.
- No machine names or local paths in the text. "Lane" is defined once in §2. The Gemini lanes are named as such in §6.4
  and in the disclosure, because the brief asks for credit; **ember to confirm that wording**.

## Revision 2 (after `7c907c0`)

Inputs: `CR/lanes/pk-audit/audit.md` (cold audit of the packed protocol: P0 1, P1 4, P2 6; READ-ME in full) and paper 1
as rebuilt at `756c413` (READ-ME its title block, §4 opening, §4.2, §4.5).

### Paper 1 alignment

| What paper 1 now is | Change here |
|---|---|
| Subtitle "Post-quantum release on consensus outcomes: vote timing, binding, and a machine-checked reduction to ML-KEM" | `refs.bib` entry `arlynx2026when` |
| No account of a key-generation protocol; key generation ideal | §1 no longer says paper 1 gives a short account; says the two share a proof development and that §8 restates the release theorem |
| Two Isabelle sessions (release, coupling); the key-generation session only mentioned in its build sentence; the dispute theory "belongs to" this paper | §8 opening: four sessions, two described there, two here (5 theories, about 2,200 lines; 11 theories, about 3,300 lines) |
| No adaptive theorem | §8.3 now states it as Theorem 4 (`real_is_ideal`, `core_real_is_ideal`) with the core session, the reduction to one obligation, the origin of the erasure order, and its five limits. Text adapted from paper 1's earlier §4.5 (commit `bcada9e`). §4 "Erase" points to §8 instead of the companion. |
| Still has: derived z in the ROM (§4.4), rule (b) needs degree 2f (§7) | §3 and §11 keep those two pointers |

Paper 1 cites this paper as `arlynx2026keygen` with the title and subtitle used here. **If the title changes, change it there.**

### Packed-protocol audit

| Change | Evidence in `CR/lanes/pk-audit/audit.md` |
|---|---|
| Abstract, §1 "What is not claimed", §1 (iii), (v): audited once by an AI agent, n ≤ 100, findings open | §0, §6 |
| §5 "Aborts that cost the adversary nothing": f² free aborts, 9 at n = 10, about 80 MB of chain per aborted 96-key session at n = 100, in-session complaint as remedy, not built | P1-1 (RAN at f = 3; f² in general INFERRED there) |
| §4 "Erase": late party listed as slashable | P1-2 |
| §7.1 guard forgets a damaged full-length last record | P2-4 |
| §7.2: limits 96 of 100 and 1,904 of 2,000 at the multiplicity cap of 24 (were 95 and 1,891); "fewer wrong votes need fewer votes" withdrawn and said to have been false for the code; the block with 6 silent + 27 wrong at n = 100; windows 5–6 and 97–125; fix run on a copy, nothing blocked for 0–12 silent | P0-1 (RAN at n = 100; other sizes COMPUTED), P2-2 |
| §7.2: decoder drops a true candidate with probability about e/3329 per call; two unusable width pairs at n = 200 | P2-1 (analysis only), P2-2 |
| §8.5: packed protocol cannot meet the adaptive model's obligation because of the hash commitment to t̂ shares | P1-3 (INFERRED there) |
| §9.3: second blind spot of the mutation method | P1-4 |
| New §9.4 "The audit of the packed protocol": method, what held (learn/bias/frame), five findings, minor findings, status, what it says about the method | §0 table, §1, §2, §3, §5, §7 |
| §10.3: audit reproduced 9,370.8 and 4,513.7 B; what honest-run figures leave out (817 of 1,490 posts unauthenticated, aborts, fallback about 10 kB per key, largest sender 18.2 and 12.4 kB, latency) | §4 |
| §10.4: release timings were with all votes present | P0-1 |
| §13 "The packed protocol", "Liveness", "Erasure and timing"; conclusion | as above; P2-5 |

**Which fixes have landed:** none. `git log --oneline -8 -- crates/pqtr-mpc` on 22 Dec shows `e213b6d` as the latest
commit touching the crate, and `git status` shows no uncommitted change there. The audit says the crate is byte-identical
from `e213b6d` through the tree it audited. The paper says "none of its changes had landed". **Update §9.4 "Status",
§7.2 and §13 as fixes land**, and re-measure (item 4 below) because the release decoder and the dispute path both change.

Not taken from the audit into the paper: `Params::packed(n)` returning nothing for 3074 ≤ n ≤ 3328 (P2-2 third bullet);
the two harmless surviving mutations (P1-4); the per-size table of P0-1 beyond n = 100 and n = 2000.

## Overlap with paper 1

After paper 1's rebuild the overlap is small: Lemma 1 and rows 1 to 3 of Table 3 restate statements that paper 1 §4.1–§4.2
also states (`square_and_bit` is not named there; `mpc_pool_exact`, `mpc_release_secure`, `release_exact` are). The
protocol, the adaptive theorem, the dispute theorems, the measurements and the history are now only here.

## §1 Introduction

| Claim | Evidence |
|---|---|
| Opening example (100 validators, 96 slots, 33 colluders) | Illustrative; sizes match the measured packed session at n = 100 (`PQTR/docs/reports/pqtr-mpc-pk.md` §5.1). f = 33. |
| A sum of contributions is not the FIPS 203 distribution and changes the failure rate | ARGUED (elementary: a sum of n CBD_2 variables has variance n). Related systems that do sum contributions: READ-AGENT 2021/1694 Scheme 5, 2024/959. |
| Everything after sampling is linear over GF(3329); one squaring per bit | `PQTR/docs/reports/pqtr-mpc-fix.md` §1 item 7; READ-ME paper 1 §5.1 |
| Paper 1 treats key generation as ideal and gives a short account | READ-ME `PQTR/papers/consensus-release/main.tex` |

## §2 Setting and goals

| Claim | Evidence |
|---|---|
| Model: n = 3f+1 ≤ 3328, rushing, synchronous, chain with round tags, ML-DSA-65 | `pqtr-mpc-fix.md` §3 "Model"; `pqtr-mpc-improve.md` §7 "Not covered" (round tag), §9 |
| The five goals | The three questions of `pqtr-mpc-fix.md` §4, plus distribution (improve §2 test) and privacy (improve §2 test, §3). Stated as aims; the text says which are proved, tested, argued. |
| Attempts bound quadratic in f | `pqtr-mpc-fix.md` §3: (f+1)(f+2)+8. ARGUED there. |

## §3 Stock keys from shared bits

| Claim | Evidence |
|---|---|
| Bit formula b = (x/c + 1)/2 with c in [1, 1664]; CBD grouping (b0+b1)−(b2+b3) matches the code and FIPS 203 | `CR/lanes/L4-crypthol-games/audit/audit-3.md` §3 ("square-root-bit exactness is correct and matches the code", with file lines) |
| Lemma 1 | PROVED `square_and_bit`, `CR/isabelle/threshold_mlkem/Sqrt_Bits.thy:170` |
| 6,144 bits and squarings per key | 4 × 1,536; `Sqrt_Bits_3329.thy:60` |
| z = SHAKE256(tag ‖ ek ‖ ByteEncode12(ŝ))[..32] | `pqtr-mpc-fix.md` §1 ("z is derived, never shared"). **Stale since `f98527c`:** `release::derive_z` is deleted; z = `release::z_from_shared(r)`, the integer of 34 shared field elements modulo 2^256 (`pqtr-mpc-improve.md` §11.1). |
| ek determines ŝ; 2^−4117 | `PQTR/research/folded-and-bitslot/REPORT.md` §1.3, tagged INFERRED there. The text calls it heuristic. (`pqtr-mpc-fix.md` gives a different figure, 2^−5423, also inferred; I used the one whose derivation is written out.) |
| Derived z costs a key-recovery event in the ROM | Paper 1 §4.4 (`derived_z_cca`) |
| Keys pass FIPS 203 checks; every generated key exercised by an independent implementation (libcrux, not named in the text) | `pqtr-mpc-fix.md` §4 item 2 (`assert_key_ok`) |
| Not an implementation of ML-KEM.KeyGen: no seed, derived z, ρ from a beacon | Paper 1 §5.1; `pqtr-mpc-fix.md` §1. The decapsulation input check tests length and hash only: READ-ME FIPS 203 §7.3 (paperbin text, "Decapsulation input check", items 2 and 3); seed consistency is §7.1 item 1. |

## §4 The protocol

| Claim | Evidence |
|---|---|
| Table 1, eight rounds | READ-ME `PQTR/crates/pqtr-mpc/src/protocol.rs` `enum Round` (Deal, Square, Announce, Commit, Reveal, Check, Erase, Open; Dispute); `docs/MPC_BENCH.txt` column "rounds" = 8 |
| Vandermonde extraction of n − f from n | `pqtr-mpc-fix.md` §1 item 1; READ-AGENT DN07 §2 p.5, §3.1 Fig. 2 |
| 26 rows of degree-2f zero sharings per session | READ-ME `lib.rs` `keygen_plan`: `rows: 2 * BLIND`; `protocol.rs:61` `BLIND = EXT_DEG`; `ext.rs:21` `EXT_DEG = 13` |
| Pairwise masks: basis of 2f+1, λ_i x_i² + m_i, 257-bit seeds, PRF assumption, f+1 honest in a basis | `pqtr-mpc-improve.md` §3 ("Why the masks hide the shares" is INFERRED there) |
| 45–55 % non-residues test | improve §2 `transcript_independence_and_unmasked_mutants_caught` |
| 4 elements per bit before, about 2.2 after | improve §3 "Before"; paper 1 §6.2 |
| Commit-reveal coin; withheld reveal blamed from the chain | fix §1 item 4; test `coin_withholding_is_blamed_from_the_chain`. "Cannot choose between two coins": ARGUED. |
| C1–C3 as stated; blinds are 13 extracted rows; all opened degrees ≤ 2f | fix §1 item 5 (with 11); PK report §2.6 ("the 11 blind rows per checked family are 13") |
| K = GF(3329)[X]/(X^13 − 2), 20 bytes | PK report §1.3 item 9; `docs/carbon-mining.md` §2 K11 |
| Per-check error ≤ 3329^−13 ≈ 2^−152 | PROVED for the abstract tests (`degree_check_sound`, `degree_zero_check_sound`); connection to protocol messages ARGUED (`CR/lanes/L4-crypthol-games/report-isa-adaptive-2.md` §3.3) |
| Erasure rule with Δ; late party not relied on; three tests read real state | PK report §2.3; commits `f06459b`, `e213b6d` |
| Open: RS decoding at degree f corrects f of 3f+1 | fix §1 item 7 |
| Why an abort does not help | fix §3 (INFERRED); machine-checked form is row 5 of Table 3 |
| First version: abort after t̂ visible, choice among f+1 keys | `CR/lanes/L21-tmlkem-audit/audit.md` P1-1 |
| Refresh, reshare; neither erases | fix §1; PK report §2.3; audit-3 P2-5 |

## §5 Blame by replay

| Claim | Evidence |
|---|---|
| Four dispute rules; nothing secret opened | fix §1 item 6 |
| Up to f+1 disputed pairs per corrupt party | fix §5 item 3 |
| Player elimination considered and rejected | `docs/carbon-mining.md` §1 A2 second side point (Carbon transcript step 85) |
| Dispute control and player elimination lineage | READ-ME BTH08 text in paperbin (p.2, §2.3, reference list); READ-AGENT DN07 §4.3 |
| 167 messages, 553 kB if each were signed | improve §9 (INFERRED there; text says "by arithmetic") |
| Merkle leaf and signed digest contents | improve §9 |
| The reading rule | READ-ME `protocol.rs:319` `readable`; improve §7, §9; PK report §3.3 item 1 (late messages) |
| The defect and its Isabelle statement | improve §7; PROVED `unverified_relay_blames_honest` (`CR/isabelle/coupling/Dispute.thy:477`) |
| Theorem 2 | PROVED `honest_never_blamed` (:172), `disputed_pair_not_delivered` (:250), `failed_check_names_someone` (:309). Hypotheses as in paper 1 §4.6. |
| Reading-rule theorems | PROVED `inbox_backed`, `inbox_honest`, `unreadable_or_late_relay_ignored`, `cget_canonical` (`CR/isabelle/mpc_adaptive/Replay_Read.thy`), READ-ME |
| Round tag is load-bearing; chain posts other than roots unsigned in the simulation | improve §7 "Not covered", §9 "What is still modelled" |

## §6 Packing

| Claim | Evidence |
|---|---|
| Degree rule; forged 20/20 at ℓ ≥ 2, 0/20 at ℓ = 1 | improve §5.1a (`packed_degree_attack.py`, RAN-LANE) |
| Unmasked opening leaks; RS no longer corrects f | improve §5.1b |
| Widths, degrees 44/55/40 and 857/1048/793; admission rules; no unused slot | PK report §1 table and `Params::with_widths` paragraph |
| 23 rounds; round contents | PK report §1.1 |
| Table 2 and its errors | PK report §1.2 (errors are INFERRED there; the caption says "argued") |
| Square check: three levels, level kings, 2(ℓ−1) ≤ D | PK report §1.1 rounds 9–17, §1.2; carbon-mining §2 K6 |
| Opening: commitments, fingerprint, king, claim, chain fallback | PK report §1.1 rounds 7, 20–24, §1.3 items 3–4 |
| Seeded dealing | PK report §1.3 item 7 |
| Exclusions lower τ, floor ℓ − 1 | PK report §1.3 item 8, §3.3 item 3 |
| §6.4 credit | `PQTR/docs/carbon-mining.md` §0 top ten, §2 K1, K2, K4, K5, K6, K7, K8, K11, §1 A11, A12, §5 "Credit"; PK report §1.3, §2.1; improve §5.1b (committed opening in the second lane's document). The 53-case Python prototype: PK report §3.1. |

## §7 Release

| Claim | Evidence |
|---|---|
| 1,152 B share; 4,593 B vote with signature | improve §8 (INFERRED from the encoding) |
| 2f-agreement rule and the n = 13 example | PK report §3.3 item 2 |
| Release guard | PK report §2.4 |
| Packed vote 144 B / 9 B; GS multiplicity 3; (m−f)² > m·D_s; 95 of 100, 1,891 of 2,000 | PK report §0, §1 table, §5.4 (limits RAN at n = 16, INFERRED at the other sizes) |
| Anchors: designed, not built, 32 B per validator per key | improve §5.1c; PK report §0 "Not built" |
| Proposition 3 and its comparison with Guruswami–Xing | `PQTR/research/folded-and-bitslot/REPORT.md` §1.2 (proof tagged INFERRED; fuzz 1,500 instances RAN-LANE) |
| Exhaustive selection to dimension 9: degree 63 of 66 and 1,267 of 1,333 | same report §0 item 2, §1.5 |
| LLL to dimension 66, BKZ to 120 on generic cosets | §1.3, §1.5 |
| 590 of 590 recovered | §0 item 3 (372 + 137 + 81) |
| Interleaved packed 144 B share, privacy 993 | §1.6 |
| Times 0.3–1.3 s | §1.8 |
| Untested: adversary running lattice reduction | §1.4 last paragraph |

## §8 What is proved

Theory files under `CR/isabelle/`. Names grepped on 22 Dec.

| Row | Evidence |
|---|---|
| 1 | PROVED `square_and_bit`, `mlkem768_secret_and_error_exact` (`threshold_mlkem/Sqrt_Bits.thy`, `Sqrt_Bits_3329.thy`). BUILD + audited: audit-3 §3, §6. |
| 2 | PROVED `mpc_pool_exact` (`MLKEM_Keygen.thy:266`). Limits: audit-3 P1-2, P2-4. |
| 3 | PROVED `release_exact` (`Threshold_Release.thy:1326`), `mpc_release_secure` (`MLKEM_Keygen.thy:357`). |
| 4 | PROVED `real_is_ideal`, `core_real_is_ideal` (`mpc_adaptive/`). Audit-3 §2 answer 2, P1-1, P1-3. |
| 5 | `attempts_real_is_ideal` (`mpc_active/Attempts.thy`). BUILD: build 7 per `report-isa-adaptive-2.md` §0; also 100 % in build 8. |
| 6 | `full_ext`, `full_state_real_is_ideal` (`Full_State.thy`, `Full_Wire.thy`). BUILD: sub-lane build 3 (report §9); also 100 % in build 8. |
| 7 | `select_bits_fair`, `select_rows` (`Row_Select.thy`). BUILD: build 7. |
| 8 | `degree_check_sound`, `degree_zero_check_sound` (`Degree_Check.thy`, `Check_Sound.thy`). BUILD: build 7. |
| 9 | `no_full_state_once_visible`, `per_party_rule_insufficient` (`Erase_Order.thy`). BUILD: build 7. |
| 10 | `active_secure` (`Active_Checks.thy`). BUILD: **build 8 finished 21 Dec 23:34 and FAILED**: `Active_Checks` reached 100 %, `Core_Active` failed with a type error at its first lemma (line 24, `attempt_keygen keygen … encaps`). I read the log on the build server on 22 Dec 00:07. No later build exists. |

- The coordinator's note said build 8 "may still be queued". It is not: it ran and failed as above. The paper says so.
- "Processed to its end" for `active_secure` is my wording for "theory at 100 % in a session that failed afterwards".
  **The proof lane should confirm** that a theory reported at 100 % in a failed session has all its proofs checked (forked
  proofs included), or rebuild `MPC_Active` without `Core_Active`.
- The five limits of the adaptive theorem and which four are addressed: paper 1 §4.5; `report-isa-adaptive-2.md` §0 table.
- §8.4 "three things": report §3.2, §3.3 and the "Limits that apply to every yes" list in §0.
- `abort_names_corrupt`, `abort_spares_honest`: report §3.4 (build 7).
- Audit paragraph: audit-3 §0 (P0 0, P1 3, P2 10), §5 ("not audited in depth"; "Read that family against the code's
  message set before the paper says 'active'").
- 13.5 minutes: audit-3 §6 (13:34 for three sessions). 11 theories, about 3,300 lines: `wc -l` on `mpc_active/*.thy` = 3,340.
- "Rows 5 to 9 were built under temporary session names": report §7.

## §9 What broke

| Claim | Evidence |
|---|---|
| Five breaks and details (11 equations in 12 unknowns; n = 139, 34 honest; 555) | `CR/lanes/L21-tmlkem-audit/audit.md` §0, P0-1 to P0-5; paper 1 §5.5 for the n = 139 and 555 figures (I did not re-read P0-4 in full) |
| Six lesser and eight minor issues; examples | audit §0 counts, P1-1, P1-2, P2-5 |
| Constant challenges, 20 tests still pass | audit P0-1 evidence, second bullet |
| 38 kB first measurement, signatures not counted | fix §0, §3.1 |
| Table 4 row 1 | improve §2 |
| rows 2–5 | improve §7 |
| row 6 | audit P2-2; fix §2.1 ("Unchanged; documented open"); improve §8 |
| row 7 | improve §8 |
| rows 8–11 | PK report §3.3 |
| row 12 | PK report §2.5, §4 (mutation 33) |
| 35 unpacked mutations, 33 fail, 2 redundant and deleted | fix §2.3 (8), improve §2 (5 + 6), §7 (6), §8 (3), §9 (7) = 35; "none" twice (session in mask label; session check in `readable`) |
| 33 packed mutations, 32 fail, mutation 33 equivalent in release; two strengthened (20, 29) | PK report §4 |

## §10 Evaluation

| Claim | Evidence |
|---|---|
| About 10,000 lines, 68 tests | `wc -l crates/pqtr-mpc/src/*.rs` = 9,964; PK report §3 (68; `grep -c '#\[test\]'` gives 68) |
| Byte accounting | PK report §5 first paragraph |
| Table 5 | `PQTR/docs/MPC_BENCH.txt` grid, unpacked rows (RAN-LANE by the PK lane) |
| 20.1 / 21.0 kB per key, 10.6 / 46.4 kB per session | Arithmetic on Table 5: (8·21,399 − 30,686)/7 = 20,072; (8·26,784 − 67,405)/7 = 20,981; differences 10,614 and 46,424 |
| 1.1–2.4 s per key at n = 100 | `MPC_BENCH.txt` column "gen ms/key" (2,396 and 1,141) |
| Dispute 129 kB / 255 kB; packed 33.2 kB | `MPC_BENCH.txt` "cheat" lines |
| Table 6 | PK report §0 table; n = 31 row from `MPC_BENCH.txt` |
| 3.9 kB against model 3.7 kB; crossover between 16 and 31 | PK report §5.1, §5.2 |
| Transport figures; 600 and 2,400 keys; 43,000 keys | PK report §6 (the thresholds are INFERRED there) |
| 195 of 456 bytes are storage triples; model 10 | PK report §5.3 |
| n = 2000 run facts; 3,840-key session killed | PK report §5.3 |
| Release times | PK report §5.4; unpacked 6–22 ms from `MPC_BENCH.txt` "release ms" |
| Fuzz tests, coin-in-advance tests, distribution test | fix §2.1; improve §2; PK report §3.1, §3.2 |

## §11 Toward privacy 2f

| Claim | Evidence |
|---|---|
| Why degree 2f cannot be squared at n = 3f+1 | ARGUED; `pqtr-mpc-fix.md` §5 item 4; paper 1 §8 "Collusion" |
| Silent-OLE design | `PQTR/research/silent-ole-keygen/REPORT.md` §0–§4 |
| Online 52.7–53.6 kB | same report §11 (committed) |
| 90.8–91.7 kB signed; 406 kB and 1.25 + 0.77 CPU s per partner per key at 42 keys; 26.8 MB at 67 members (extrapolated); n = 7 end-to-end run; 40/40 mutants; OT semi-honest | same report §12, which is **uncommitted working-tree text of another lane** as of this draft |
| Exhaustive privacy at GF(5), 31,251,125 runs | §6, §12 |
| 115–117 bits; attacks do not transfer by the lane's reading | §3.2 |
| 2/q^4 is a design bound | §11 ("remains a design bound") |
| Bit-slot design, S = 4 and S = 8 figures | `PQTR/research/folded-and-bitslot/REPORT.md` §2.1–§2.6 |
| Prototype: 2.8 MB one key; 51.0 kB at 96 keys of which 31.0 kB signatures; 48/48 | `PQTR/research/bitslot-keygen/REPORT.md` round 1 and round 2 |
| Its gaps | same, "Remaining work" |
| 2024/1979 studies CBD against uniform | READ-AGENT (abstract, Tables 3–4) |

## §12 Related work

| Claim | Evidence |
|---|---|
| Rotaru et al.: model, additive n-of-n key, two primes, binomial and expected Hamming weight, attack on the cross-engine bit check, fix, factor two, square-root step unchanged | READ-ME abstract and §4 of the current revision in the mirror (`2019/1300.pdf`); READ-AGENT for the diff (pp. 14–18) and Fig. 5 unchanged. **The J. Cryptology correction notice (doi 10.1007/s00145-026-09574-9) is not on disk and is unread**; the paper says so. |
| Bootland et al.: robust, t < n/3, synchronous, DN07, NewHope/uniform noise, square-root bits, exact-as-trusted-party aim, dispute control | READ-ME abstract, §2 summary, §7.1.5.3; READ-AGENT §4.9, §7.2.2, Fig. 67, 75, 76 |
| Kraitsberg et al. | READ-ME abstract and §1; READ-AGENT §5 |
| Alborch et al. | READ-AGENT Scheme 5, Protocol 7 |
| "No earlier dealer-free exact FIPS 203 keygen" | Title search over the mirror's live index of 22 Dec (regex on ML-KEM/Kyber/lattice + threshold/distributed/MPC); eight hits read at abstract level. The text says the search covers titles and is not a proof of absence. |
| Ta et al.: trusted dealer, semi-honest, "more than 200 rounds" (abstract says 218, contribution list 217) | READ-ME first page; READ-AGENT p.8 and appendix |
| Lapiha–Prest, Boudgoust et al.: TIBE-based, 540 and < 30 KiB, trusted setup | READ-ME abstracts; READ-AGENT for trusted setup |
| Espitau et al., Yang et al.: sum of contributions | READ-ME abstracts; READ-AGENT |
| DN07 extraction and extension-field check; BTH08 hyper-invertible matrices | READ-AGENT; READ-ME BTH08 lines cited above |
| Chida et al., Goyal–Song, TurboPack, sharing transformation, SuperPack | READ-AGENT at abstract/intro level (mirror 2018/570, 2020/134, 2022/1316, 2023/307). Venue fields are paper 1's. |
| EasyCrypt and Isabelle Kyber | Paper 1's citations, unread by me |
| Quorus 2.0: no dealer, FIPS 204 key with (s, e) as the functionality samples, bits by squaring, rejection circuit and opened flags, t < n/2 static malicious, selective abort, KeyBoundary ("No replacement of t is allowed"), one key per run, perfect realization in the F_Batch-hybrid model (Theorem 4), 15 rounds, 2.9 MB per party for ML-DSA-65 at n = 127 over a WAN | READ (positioning pass, 22 Dec) mirror `2026/3044.pdf`: abstract, §2.4, §8.1 Tables 8–10, App. E Functionality 4 and Theorem 4, App. F.7.3 Tables 19–20. "An abort names nobody" is my reading of "selective abort" and of the absence of any identification in the functionality. |
| Triptych: key generation from bounded edaBits with opened validity bits, all-but-one malicious; implementation "assumes that a dealer samples the ML-DSA keys" | READ mirror `2026/3084.pdf` abstract, §5.1, §6.1 |
| Ishai–Ostrovsky–Zikas: commit to random tapes, open on abort for a sampling functionality, P-verifiability (Definition 9) | READ mirror `2015/325.pdf` §5 around Definition 9. Venue (CRYPTO 2014) is as Baum et al. cite it, not printed on the ePrint copy. |
| Baum et al.: public detectability (Definition 3.1: tapes and broadcast messages), abort only before F_Prep delivers outputs, IOZ resolves tape opening by adaptive security | READ mirror `2020/767.pdf` §1.2 and §3 to Definition 3.1 |
| Dahl et al. (Noah's Ark): multi-key combination gives other noise distributions; with shared bits key generation is almost all linear | READ mirror `2023/815.pdf` App. D and Fig. 23 |
| Min et al.: sparse ternary CKKS keys by evaluating the sampler under a first, dense threshold key | READ mirror `2025/2057.pdf` abstract only |
| Ladon: deployment authority generates and deals the key; servers do the linear step; TEE finishes; public key 5.66 KB, ciphertext 5.97 KB | READ paperbin copy: abstract, §1, §3.1, §4.1 |
| TurboPack: maximal honest majority, security with abort, "degree-(n − k) packed Shamir sharing is not robust" | READ mirror `2022/1316.pdf` abstract, §1.1, §2 by search |
| "We found no earlier ..." in contributions (iii) and (iv) | The literature lane's title search of the mirror index through 2026/3410 (`RELATED-WORK-NOTES.md` §2). Not searched outside ePrint; the coding literature on decoding with a hash of the secret as side information was not surveyed. |

Bibliography entries from **MEMORY** (not checked against a local copy): `hirt2000efficient` and `beerliova2006dispute`
(title, venue and year are as printed in BTH08's reference list, which I read); `albrecht2015concrete` (journal, volume,
number); `espitau2024flood`, `bombar2023correlated`, `boneh2019zero` venue fields (titles and authors are from the mirror
index); `kraitsberg2018adding` is cited as an ePrint only.

## Pending before Zenodo

Items marked (blocks?) are my judgement; ember decides.

1. **Fixes for the packed-protocol audit have not landed** (P0-1 release, P1-1 free aborts, P1-2 late party listed as
   slashable, P1-4 the ten tests, P2-1, P2-2, P2-4). The paper describes the code as audited. When they land: update
   §5, §7.2, §9.4 "Status", §13 and the abstract, add the audit's tests to the test count, and re-run the mutation
   table. (blocks, in my view: a paper that reports its own release as blockable should ship after the fix or say why
   not) The audit itself was at n ≤ 100; nothing at n = 2000 was exercised by it.
2. **`Core_Active` does not build** (build 8, type error at its first lemma), so `active_secure` has no checked instance
   and no finished session. Either fix and rebuild `MPC_Active` under its real name, or drop row 10 to "written". The
   paper's wording follows the log. (blocks if the abstract keeps the active-bound sentence)
3. **`MPC_Active` is unaudited and uncommitted.** Audit-3 only skimmed it. The dichotomy hypothesis needs reading
   against the code's message set before "active" is used more strongly than here.
4. **No measurement was re-run for this draft.** Every figure is from a lane report or `MPC_BENCH.txt`. Before v0.1.0:
   re-run `mpc_bench --n 100 --packed --keys 96 --detail` and the unpacked grid at a clean commit and compare with
   Tables 5 and 6.
5. **Silent-OLE §12 figures are from uncommitted report text.** Re-check §11 of the paper against the committed
   report once that lane lands, and against the bit-slot lane's next round ("bandwidth being reduced").
6. **J. Cryptology correction notice to Rotaru et al. is unread** (not on disk). If ember can fetch it, confirm that it
   describes the same flaw as the ePrint revision.
7. **Companion archive does not exist yet** (same as paper 1's item 1). The reports contain machine names and local
   paths; `carbon-mining.md` names lanes and transcripts.
8. **Wording of the Gemini credit (§6.4) and of the disclosure paragraph**: ember decides, including whether Codex is
   named.
9. **P1-3 of the packed audit (hash commitment against the adaptive simulator)** is a design question, not a code fix:
   programmable random oracle (and an adaptive-reprogramming statement for quantum adversaries) or an equivocable
   commitment. The paper states the gap and takes no side.
10. **Venue fields of six bibliography entries are from memory** (listed at the end of the related-work table).
11. **Proposition 3 has a paper proof only**, in a lane report tagged INFERRED. A second reader or a mechanization would
    settle it. The ek-determines-ŝ estimate is heuristic.
12. **Novelty sentence in §12** rests on a title search. A reader who knows the threshold-KEM literature should check it.
    The same holds for the "we found no earlier" sentences in contributions (iii) and (iv).
13. **Abstract length.** It is long because the limits are in it. Trim if the house style wants it shorter.
14. **DOI line** under the affiliation once the deposit exists; cite paper 1 by DOI then.
15. **Origin of the square-root bit: the original is unread.** Quorus 2.0 (§2.4) and Bogetoft et al. (ePrint 2008/068,
    "Random Bits": "we borrow a trick from [13]") both credit Damgård, Fitzi, Kiltz, Nielsen, Toft (TCC 2006); Rotaru
    et al. and Noah's Ark call the method standard and point to Damgård et al. 2013, whose Fig. for `Bits` has the
    fixed square root (ePrint 2012/642). §12 now says "a standard method", cites the 2013 form and the two
    attributions. The TCC 2006 paper is not on disk: `damgard2006unconditionally` has its title, authors and venue as
    printed in Bogetoft et al.'s reference list. Open it before deposit.
16. **Baum, Melissaris, Rachuri, Scholl (ePrint 2023/1548) and Hough et al. (ePrint 2026/1854)** are in the
    related-work notes and not cited: the first restates the replay history, the second surveys LWE key generation.

Closed on 22 Dec by the proof lane `isa-small` (`CR/lanes/L4-crypthol-games/report-isa-small.md` §1, §5). The paper text is changed as of revision 3 (abstract, Table 3 row 10, §8.4 "The instance", §8.5 build sentence, §13 "Active security"): `active_secure` has a checked instance for one family of deviations, stated with what it does not cover; "unaudited" kept. Build claim is from the report, not re-read from the log by me:
- **Item 2 closed.** `Core_Active` builds: the first lemma named the locale predicate with four parameters it does not take, and its proof had a rewrite step that never ended. `MPC_Active` finished under its real name with all eleven theories (`Finished MPC_Active`, 22 Dec 01:15), so `core_active_secure` and the instance `toy_active` are checked. The hypothesis of `active_secure` is discharged for the first check given by its syndrome and for zero-secret shifts of the row sharings by a set fixed from the start, and for nothing else (the report lists what is outside). Row 10 can say "checked for that family"; item 3 (unaudited, uncommitted) stands.

Closed on 22 Dec by the proof lane `isa-noroacle` (`CR/lanes/L4-crypthol-games/report-isa-noroacle.md`). The paper text is not yet changed.
- **"No single statement composes these results … with the consensus model" (§8.5) closed for the passive-adaptive result.** `core_tendermint_sealed_while_undecided`, `core_tendermint_sealed_once_decided_otherwise` (session `Release_E2E`, `e2e/Composed_Keygen.thy`): the core session with the `Full_State` view, aborts and erasure, then the Tendermint model with release after decision, at most f corruptions in total. Inherited restrictions are in the report §2.5. The deviation bound (`core_active_secure`) is not composed, and sessions for later keys during release of earlier ones are still not modelled.
- **"… or with its random-oracle step" is replaced, not closed.** With z = G(r) for a second shared vector r there is no oracle step: `core_tendermint_shared_z_while_undecided` / `_once_decided_otherwise` (`e2e/Composed_Shared_Z.thy`) bound the composed game by M·(IND-CCA of the uniform-z KEM + 2 PRG terms). The core-session locale cannot keep r without publishing something in r's coordinates, so the only instance publishes one unrelated bit per coordinate of r; removing it needs two index types in `core_session` (report §2.4). Built under lane-private session names only; no cold reader.
