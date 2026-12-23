# Paper 2: claims, evidence, pending

"Stock ML-KEM Keys Without a Dealer". The paper was written again from a blank page on 22 December 2026 and that
text is the paper: `main.tex`, `appendix.tex`, `figures/`, `refs.bib`, `main.pdf`, with `PLAN.md`, `NOTES.md`,
`TERMS.md` and `COMPARE.md` beside this file. `NOTES.md` maps the claims of the paper to their evidence. The
earlier draft is `old/main-2026-12-22.tex`; every section of this file below "Pending before deposit (current)"
was written about that draft, except the two sections headed "mpc-proof4", which state what the proofs allow and
which the paper follows. This file is a working note, not part of the paper.

## Pending before deposit (current)

22 December 2026, after the rewrite was promoted. One list; the older lists below ("Pending before deposit" under
the editorial pass, "Pending before Zenodo") are superseded by it.

1. **Two theories are not committed and are in no archived build record.** `e2e/Release_Packed_Avail.thy` and
   `mpc_adaptive/Packed_Storage.thy`, with one line each in `ROOT`, are in the working tree of the proofs and not
   in its last commit; the proof lane built them under the real session names on 22 December. Result 8 and the
   storage paragraph of Appendix A.8 cite them. Commit them and make the build record again.
2. **Key generation at n = 2000 was not measured again** after the elements r, the leaf salts and the complaint
   rounds were added. Table 3 says so; its row is the run of 21 December.
3. **Corruption between the coin and the check posts.** Theorem A.16 is proved on paper (Appendix A.4). Its
   Isabelle text exists and is not checked; the staged game that would use it is not built; the proof was not
   compared line by line with the proximity-gap proofs of the literature.
4. **The packed protocol has no theorem as a whole.** Open: the packed session as an instance of the theorem for
   several keys (written, two proof steps failing), the three assumptions of `packed_static` for the squaring
   step, the dealing from seeds, privacy against a deviating designated validator of the storage step, rows of the
   wrong degree under the square check, one statement about the view.
5. **"A run in which everyone follows the protocol passes the checks"** is a hypothesis of
   `failed_check_names_someone` and is not proved for the programs of the implementation.
6. **No test binds the dispute and blame model to the code**, and none binds the session models or the packed
   models (`PQTR/docs/CONFORMANCE.md`).
7. **Argued only:** the pairwise masks from pair seeds and the dealing from seeds (a pseudorandomness assumption on
   SHAKE256); the bound for a slot with more zero squares than spare rows is a union bound on paper.
8. **Reading owed.** The origin of the square-root bit (Damgård, Fitzi, Kiltz, Nielsen, Toft, TCC 2006) is not on
   disk; the paper cites the 2013 form only. The correction notice to Rotaru et al. is unread; the paper no
   longer describes the attack on their check. The novelty sentence rests on a title search of the ePrint archive
   through 2026/3410; the coding literature on decoding with side information was not surveyed.
9. **Decisions left open by the code lanes** (`PQTR/docs/reports/pqtr-mpc-improve.md` §12.10, §13.9): commitments
   to stored shares as the alternative to the count rule; validators that stay out of every packed opening; the
   privacy of a session after a validator was excluded as absent; when a committee's fault record ends.
10. **Times are single runs on a loaded machine.** Byte counts are exact.
11. **At the deposit:** the DOI line under the affiliation, the licence of the paper, and the companion papers
    cited by DOI.
12. **The archive's dry run** (22 December, against the newest finished build record of the theories) finds every
    number of the paper in the output of a rerun or in a saved output, and lists three things. (a) Theorems and
    theories that are in no archived session, and theories changed since the build: the record predates the
    theories of the packed protocol, the messages of a round, the staged lemma and the opening with wrong posts,
    and item 1 above. A record made from a commit that holds all of them clears these. (b) Files of another
    crate that the conformance tests depend on and that are not committed. (c) Nothing else, once the two build
    logs named below are read as replaced by the build record (the manifest says so).

Roots:
- `PQTR/` = this repository, branch `dev`.
- `CR/` = `docs/papers/consensus-release/` in the dregg-winter-workshop repository (lane reports under its lanes directory,
  theories under its isabelle directory).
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

## mpc-proof4: dispute theorem names (what the text may cite)

22 December 2026, fork `mpc-proof4-disp`. Four theorem names cited in `papers/threshold-mlkem/main.tex` (lines 411, 421, 806) and in `papers/consensus-release/OUTLINE-NOTES.md` (the row "Dispute theorems and the relay defect…") exist in no theory. They are from the dispute model of the rules before complaints and answers (`coupling/Dispute.thy` as committed in dregg-winter-workshop `273000b4d`; `abort_names_corrupt` was never committed, its statement is in `lanes/L4-crypthol-games/report-isa-adaptive-2.md` §3.4). The model was rewritten for the code's rules of `2c69eea` by `mpc-proof-sync` and brought to `13cf42d` by this lane (`coupling/Dispute.thy`, `mpc_active/Abort_Blame.thy`, `mpc_adaptive/Replay_Read.thy`). No old name is kept as an alias: none of the four statements survives unchanged. The names in the right column exist in the model as this lane leaves it (theories in the workshop tree, uncommitted there).

| Cited name | What it stated (old model) | Now | Cite instead |
|---|---|---|---|
| `unverified_relay_blames_honest` | An instance: on a relayed link, a party that reads a relay post without checking that it verifies, and follows its program on that inbox, is in `blamed`, because the resolver replays it on verified relays only. | **Does not exist.** The defect it showed was fixed in the code before `f98527c`, and since then the party and the resolver read through one rule (`inbox_map`, `Chain::relay`: only a readable relay posted in its round is read), so the model has one reading rule and no "unverified inbox" to state the instance about. | For "an unreadable relay is read by nobody": `reading.unreadable_or_late_relay_ignored` (`Replay_Read.thy`): `(⋀q m. q ∈ set posts ⟹ pfrom q = a ⟹ pbody q = Relay m ⟹ mto m = p ⟹ pround q ≠ r ∨ mround m ≠ r ∨ ¬ readable posts m) ⟹ crelay posts r a p = None`. For "the resolver replays a party on what it read": `dispute_rules.read_is_rinbox`: `honest_run C p s held ⟹ expects r a p ⟹ reading C (held r) p r a = rinbox C p r a`. For a theorem of the same kind about the current rules (an honest party is blamed when a hypothesis about what it saw fails): `stale_view_blames_honest` (`Dispute.thy`): `toy.honest_late stale_chain stale_view True True (λ_. [])`, `¬ toy.view_current stale_chain stale_view True`, `toy.post_differs stale_chain True`, `toy.blamed stale_chain True` (a party stepped on a chain that lacks a later-final answer round; true of the code up to `cc352b8`, excluded by `Party::step` since `13cf42d`: `stale_view_is_not_final`). The sentence of main.tex line 410–411 can only cite the old theory at its commit. |
| `disputed_pair_not_delivered` | `disputed C p q ⟹ ¬ (delivered C p q ∧ delivered C q p)`: a pair made by a message that only its sender presents has an undelivered direction. | **Does not exist; its rule left the code.** `DisputeReveal` has no outbox since `9838691`, a sender's copy is never presented, and a pair is now the two members of a complaint on the chain (`Plan::complaint_pairs`, from `14dae8e`). The old kind of pair cannot arise: `dispute_rules.no_pair_from_a_replay`: `¬ odd_pair C p q`. | `dispute_rules.no_complaint_about_a_delivered_message`: `honest_live C b s held ⟹ (expects r a b ⟹ ¬ relayed a b ⟹ pick (held r) r a b ≠ None) ⟹ ¬ complained C r a b` (a party in time does not complain about a message it holds). |
| `disputed_pair_has_corrupt` | `disputed C p q ⟹ (⋀a b. a ∈ H ⟹ b ∈ H ⟹ delivered C a b) ⟹ p ∉ H ∨ q ∉ H`. | **Replaced** (different notion of pair, and H is now "honest and in time", so the member outside H is corrupt or late). | `dispute_rules.pair_has_corrupt`: `(⋀p. p ∈ H ⟹ honest_live C p (sd p) (held p)) ⟹ (⋀a b r. a ∈ H ⟹ b ∈ H ⟹ expects r a b ⟹ ¬ relayed a b ⟹ pick (held b r) r a b ≠ None) ⟹ cpair C a b ⟹ a ∉ H ∨ b ∉ H`. Also `dispute_rules.complaint_has_corrupt_end` (same for one complaint) and `dispute.abort_pairs_have_corrupt` (for the pairs an abort reports). |
| `abort_names_corrupt` | `check_fails (posts C) ⟹ (⋀p. p ∈ H ⟹ honest_view C p) ⟹ (⋀a b. a ∈ H ⟹ b ∈ H ⟹ delivered C a b) ⟹ (∃p. blamed C p ∧ p ∉ H) ∨ (∃p q. disputed C p q ∧ (p ∉ H ∨ q ∉ H))`. | **Replaced** (renamed and restated by `mpc-proof-sync` for the two sets `blamed`/`silent` of `9838691` and the three aborts). An abort now always names a party; a pair is never the only outcome. | `dispute.abort_names_faulty` (`Abort_Blame.thy`): `abort_fires w C ⟹ (⋀p. p ∈ H ⟹ honest_live_view C p) ⟹ (w = ACheck ⟹ (⋀p. p ∈ H ⟹ honest_view C p)) ⟹ abort_excluded w C ≠ {}` and `… ⟹ abort_excluded w C ∩ H = {}` (H = honest and in time; for `ACheck` the first conclusion rests on the locale hypothesis `complete`). That only corrupt parties are *blamed*: `dispute.abort_blames_corrupt`: `(⋀p. p ∈ Hl ⟹ late_live_view C p) ⟹ (w = ACheck ⟹ (⋀p. p ∈ Hl ⟹ late_view C p)) ⟹ abort_blamed w C ∩ Hl = {}`, and under the finality rule of `13cf42d` `dispute_ordered.abort_blames_corrupt_final`: `(⋀p. p ∈ Hl ⟹ final_view C p) ⟹ abort_blamed w C ∩ Hl = {}`. |

Still valid names cited beside them: `honest_never_blamed` (`honest_view C p ⟹ ¬ blamed C p`; the party is honest and in time), `failed_check_names_someone` (now `check_fails (posts C) ⟹ ∃p. blamed C p ∨ silent C p`, under `complete`), `abort_spares_honest` (for `abort_excluded`, with the pair count).

What the text can no longer say with these: Theorem "dispute rules" of main.tex (lines 414–419) and the sentence at 805–807 describe the earlier rules ("blames a party or yields a disputed pair"). For the rules as coded the three parts are: an honest party in time is in neither `blamed` nor `silent` (`honest_never_blamed`, `honest_never_silent`); no honest party, late ones included, is in `blamed` (`final_never_blamed`, for a party that acts only on final rounds, which `Party::step` enforces since `13cf42d`); every pair has a member that is corrupt or late (`pair_has_corrupt`); a failed check puts somebody into `blamed` or `silent` (`failed_check_names_someone`, given `complete`). The run: `run_of_sessions` (at most Σf sessions aborted for a reason, no honest party in time excluded, no honest party slashed).

## mpc-proof4: what the papers may state (22 December 2026, close of the lane)

Source: `CR/lanes/L4-crypthol-games/report-isa-mpc-4.md` (sections 0–5 by the lane, then one section per fork with every statement in full). Code: `crates/pqtr-mpc`, last source commit `6f4ec59` (rules of `13cf42d` finality, release acceptance and opening quorum; `615b990` draws per multiplicity and the abort on an exposing fold challenge; `6f4ec59` when a pass of the list decoder is repeated). Theories: `CR/isabelle/`, tree commit `bb29f66bf` plus two uncommitted files (`e2e/Release_Packed_Avail.thy`, `mpc_adaptive/Packed_Storage.thy`) and their two `ROOT` lines.

Three levels, used in every row below:
- **MC** = machine-checked: the theorem is in a session that built under its real name on 22 December (`MPC_Adaptive`, `Consensus_Coupling`, `MPC_Active`, `Release_E2E`, `Consensus_Models_E2E`; logs `CR/lanes/L4-crypthol-games/isa-mpc-4-logs/real-1.log`, `real-2.log`).
- **PAPER** = proved on paper, or written in Isabelle and not checked; not to be called machine-checked.
- **NOT** = not proved.
A name in backticks is a theorem that exists under that name in the tree. A statement without a name is not to be given one.

### A. Unpacked mode (one key per session)

| The paper may state | Level | Where |
|---|---|---|
| The predecessor's theorems for the unpacked session stand unchanged and were rebuilt today: `core_real_is_ideal`, `core_adaptive_secure`, `attempts_real_is_ideal`, `full_state_real_is_ideal`, `select_bits_fair`, `degree_check_sound`, `active_secure` | MC | `mpc_adaptive/`, `mpc_active/` (rows of §8 above; `Core_Active` now builds, so row 10's "build 8 failed" is history) |
| With deviating parties and attempts: advantage ≤ (number of keys)·(IND-CCA advantage of the reduction) + 2·M·(κ+1)/3329¹³. The deviations now include errors on honest members' shares of the rows of r (a fifth component). **Scope: the deviating set is fixed before the attempt** (see F below). | MC | `core_active_secure`, `valid_honest_r_share`, `r_stays_uniform` (`mpc_active/Core_Active.thy`) |
| Posted check vectors that pass both checks imply the model's pass predicate; corrupted members' posts are arbitrary | MC | `accepted_only_if_apass`, `c1_accept_only_if`, `c3_accept_only_if` (`Core_Active.thy`) |
| The dealers are parties of the session: with every member dealing (a corrupted dealer's sharings in the view), the bit candidates are the selected extracted rows and the session is the ideal one. For dealers that follow the protocol. The blinds and masks are still drawn, not dealt. | MC | `dealt_ext`, `dealt_real_is_ideal`, `dealt_secure`, `dealt_base_shape` (`mpc_active/Dealt_Session.thy`); with consensus and the code's z: `e2e/Composed_Dealt.thy` |
| Deal round, on messages: a deal message on degree is an input choice (the dealt randomness keeps its law), one off degree is caught by the first check except with probability 1/3329¹³; late dealers are dealt honestly | MC | `wire_valid_rows`, `wsh_measure`, `wire_invalid_caught`, `late_dealers_dealt_honestly` (`mpc_active/Wire_Active.thy`); `wire_row`, `wire_on_degree`, `wire_comb` (`Wire_Errors.thy`) |
| Square and announce rounds with the code's pair masks: the announced value is the square plus the sum of the deviating members' errors | MC | `announce_is_square_plus_error` (`Wire_Active.thy`) |
| These per-round facts as one theorem about messages (the `active_checks` instance on the session with dealers) | NOT | needs the dealt session with the code's first check over every extracted row |
| The opening decodes to the key with wrong posts: with 2d + 1 honest posts and at most d others the decoder returns the key's t̂ and names no honest poster (the row decoder's locator is a parameter) | MC | `opening_decodes_to_the_key`, `opening_with_honest_quorum` (`e2e/Open_Wrong_Posts.thy`) |
| Oracle-free chain (z = int(r) mod 2²⁵⁶, no random oracle) for rule (a) at Tendermint, CometBFT and Algorithm 1, and for rule (b) at all three, with ideal key generation: advantage ≤ (keys)·`int_bound` | MC | `sealed_while_undecided_int_z`, `sealed_once_decided_otherwise_int_z`, `locked_vote_sealed_once_decided_otherwise_int_z` and the nine instances (`consensus_models_e2e/Int_Z_Models.thy`, session `Consensus_Models_E2E`) |
| Session key generation composed with Tendermint and rule (a), with seed expansion in the bound | MC | `core_tendermint_int_z_seeded_while_undecided`, `core_tendermint_int_z_seeded_once_decided_otherwise` (`e2e/Composed_Seeded_Z.thy`) |
| Session key generation composed with rule (b), or with the CometBFT or Algorithm 1 models; rule (b) with keys at degree 2f produced by the committee (the code shares at degree f; rule (b) takes a degree-2f sharing from the ideal functionality) | NOT | |

### B. Packed mode (ℓ keys per session), round by round

There is **no machine-checked security theorem for the packed mode as a whole.** What exists is the generic theorem for sessions that yield ℓ keys, the session-level fact for the packed session, and a law for most rounds. The paper may state each row at its level and must not join them into "the packed mode is proved secure".

| The paper may state | Level | Where |
|---|---|---|
| For any session that yields ℓ keys and meets `pre_open_chunk`: the real game with adaptive corruptions, erasures and up to κ + 1 attempts per session is the release game run by a simulator; advantage ≤ (keys)·(IND-CCA advantage). With checks: + 2·S·(κ+1)·ε, ε paid once per attempt of a session, not per key. The one-key theorems are the case ℓ = 1. | MC | `chunk_real_is_ideal`, `chunk_secure` (`mpc_active/Chunk_Keygen.thy`), `chunk_active_secure` (`Chunk_Ext.thy`), `session_leak_ext`, `session_active`, `pool_close` (`Session_Pool.thy`); instance with two linked keys `toy_chunk`, `toy_chunk_keys_linked` (`Chunk_Instances.thy`) |
| The packed session, for a fixed set of at most f corrupted members: the seeds, the set's view before the opening, the opening, the ℓ keys and everybody's stored blocks are distributed as an independent run's view with ℓ independent ideal keys whose sharings are moved onto what the set holds. For the secret-vector part of a key; the session's sharings drawn as uniform sharings; no checks; the opening as its largest disclosure (every member's share of the public vector). | MC, in a locale without a checked instance | `packed_static` (`mpc_adaptive/Packed_Session.thy`, locale `packed_session`) |
| That the packed session is an instance of the ℓ-key theorem (so that the adaptive theorem holds for it) | PAPER (written, two proof steps failing, never green) | `CR/lanes/L4-crypthol-games/isa-mpc-4-logs/unfinished/Packed_Chunk.thy` |
| That the code's squaring step meets the three assumptions of `packed_session` | PAPER (shapes compared by hand) | `refill_S1_lists`, `refill_S2`, `bsh_slot` are MC in `mpc_active/Packed_Refill.thy`; the interpretation is not written |
| One packed sharing: the shares of any set of as many members as the sharing has free values are uniform whatever the slot values; the same law whichever members' values are drawn; kept shares of a fixed secret can be exchanged for those of another secret plus a translation | MC | `fsh_at_uniform`, `fsh_recoord`, `packed_kept_static` (`mpc_adaptive/Packed_Sharing.thy`) |
| **Dealing** (linked families, seeded dealing): the triple a dealer deals is, to at most t members, independent fresh sharings linked only through their slot values | NOT (argument: `Packed::deal` draws a fresh stream value for every free member of every component) | |
| **Squaring step and dead-slot refill** (collector honest, column sufficient): the public squares and the bits of the ℓ keys are independent and the bits are fair coins; the bit rows are polynomials of degree τ + 2ℓ − 2 whose value at slot u is key u's bit vector | MC | `refill_bits_fair`, `refill_fair_cond`, `refill_S1_lists`, `refill_S2` (`Packed_Refill.thy`) |
| Probability that a column is insufficient | PAPER: union bound C(6192, 49)/3329⁴⁹ ≈ 2⁻¹⁶⁵ per column (the code comment says 2⁻¹⁶⁷) | no theorem |
| Public-data check (values 0, 1): complete; a wrong degree or a wrong product is caught | MC | `public_data_complete`, `public_data_degree_caught`, `public_data_product_caught` (`Packed_Refill.thy`) |
| **Square-check compression** (values 6, 7, 8): if some row's square is wrong on a slot the check passes with probability at most (1 + Σ over levels of (2·total − 2))/\|K\|, whatever the kings return and whatever members outside the honest set post after seeing everything; 109/3329¹³ < 2⁻¹⁴⁵ at one chunk (6,192 rows, three levels). For rows and the random pair of degree ≤ D on the honest set. | MC | `packed_square_sound`, `square_bound_6192`, `gs_shape_6192` (`mpc_active/Packed_Square.thy`) |
| Square check, completeness: all rows right and honest reduced shares at every level ⟹ it passes | MC (the per-level step for a concrete run, `king_reduced`, is proved; a whole concrete run is not instantiated) | `packed_square_complete` |
| Square check, what is seen: each mask is uniform, the random pair is a pad, the opened pair is unblinded exactly on a challenge of weight zero, which has probability ≤ n_in/\|K\| and on which the code aborts since `615b990` | MC per message; not one view statement | `mask_uniform`, `random_pair_pad`, `exposing_iff_weight_zero`, `exposing_prob` |
| Square check against off-degree rows of FX | NOT | |
| **Storage step (transpose)**, kings following the step: what the king reads, the reduced rows and the stored blocks are independent: a uniform polynomial, a fresh degree-D sharing of the rows' slot values, a fresh degree-D_s sharing of the columns. The view of a set that contains the king is a function of the ideal step's outputs. For at most τ and at most f members the view has the same law for any two rows of which they hold the same shares. | MC | `storage_step_law`, `storage_values_uniform`, `storage_sim`, `storage_view_law`, `storage_view_private` (`mpc_adaptive/Packed_Storage.thy`); the halves `king_reads_uniform`, `fresh_from_masked` (`Packed_Sharing.thy`) |
| Storage step, its three check values (2, 3, 4): complete, two soundness bounds on opened slot values; and they show nothing: blinded by a triple of the same linked shape | MC | `storage_complete` and the two bounds (`mpc_active/Packed_Checks.thy`); `blinded_triple_law`, `blinded_view`, `blinded_view_private` (`Packed_Storage.thy`) |
| Storage step against a deviating king (privacy) | NOT | |
| Randomness behind z (value 9) | MC | `Packed_Checks.thy` |
| **Re-randomisation before the opening**: t̂ + Z·r with r uniform is a fresh sharing of the slot values of t̂: the opened row shows the public keys and nothing else | MC | `rerand_opened` (`Packed_Sharing.thy`) |
| **King opening** (as coded at `13cf42d`): the king's post is the interpolant of any D_c + 1 openings on the row polynomials; the fingerprint (value 5) binds an authentic opening except with probability 3329⁻¹³ per member | MC | `king_post_correct`, `authentic_opening_bound` (`mpc_active/Packed_Open.thy`) |
| Opening quorum and claim: a claim is accepted only if more than t take part and they plus benched members' authentic chain openings are ≥ t + D_c + 1; a wrong claim is accepted with probability ≤ 3329⁻¹³ (|K|⁻¹ in the model's K), with **no hypothesis on late honest members** | MC; "every authentic chain opening is on the row polynomials" is a hypothesis (the union over members of `authentic_opening_bound` is not assembled) | `opening_quorum`, `claim_accepted_complete`, `claim_accepted_sound` |
| Fallback (`chain_open`): its value; an honest member is not slashed; who is benched, including: when too few take part, a late honest member not yet benched is benched | MC | `chain_open_value`, `chain_open_spares_honest`, `chain_open_benched`, `chain_open_present_not_benched`, `chain_open_stayed_out_benched`, `chain_open_late_not_benched` |
| **Programmed commitment** (the game hop of the predecessor): the hit event has probability ≤ q/(number of salts): q/3329²² for the opening commitment, q/2²⁵⁶ for the coin and the salted Merkle leaf | MC | `commit_hit_bound`, `commit_program_bound` (`mpc_active/Commit_Hit.thy`) |
| The checks in the ℓ-key theorem's form (`cext`, `csound`), the king's view composed with `packed_static`, one view statement for a whole packed session | NOT | |
| Check values 0–9 pass on honest polynomials (the algebraic half of `complete`) | MC: 0, 1, 2–4, 5, 9 in `mpc_active/Check_Complete.thy`; 6–8 = `packed_square_complete`, outside the exposing challenge | |

### C. Release

| The paper may state | Level | Where |
|---|---|---|
| Unpacked release as coded (`release_attributed`, `decode_columns`), soundness and availability with 2f + 1 true shares | MC (predecessor; `Release_Decoder.thy` moved in place to the rule of `13cf42d`, every theorem name kept) | `e2e/Release_Decoder.thy` |
| Packed release, acceptance on 2f + 1 agreeing columns is a property of the function, not a hypothesis | MC | `list_decode_columns_Some`, `list_decode_columns_available` |
| **Packed release availability.** With at least 2f + 1 votes present that are true shares and at most f that are not, a stage the right votes reach, and weights that do not hide too many wrong columns in any draw: the release returns the key, names exactly the wrong voters and counts the right ones. At the default widths of n = 100 and n = 2000 the hypothesis on the stages is discharged. | MC, with two assumptions: the list decoder returns every polynomial with the asked agreement (Guruswami–Sudan, locale `list_decoder`) and the row decoder decodes within the unique radius (Berlekamp–Massey, locale `row_decoder`). Both locales have instances (`ld_spec`, `rd_spec`, `found`). | `release_packed_available`, `release_available_100`, `release_available_2000` (`e2e/Release_Packed_Avail.thy`) |
| The draws: one draw loses the true candidate with probability ≤ e/((a − d)·3329) (e wrong block columns, a right votes, d = f + ℓ_s − 1). With eight fresh draws at each multiplicity the right votes reach (the loop of `6f4ec59`), the release fails with probability ≤ that bound to the eighth power: ≤ (33/(27·3329))⁸ at n = 100 and ≤ (666/(540·3329))⁸ at n = 2000, both < 2⁻⁹¹. For weights uniform and independent between draws. Liveness only. | MC | `not_hid_prob`, `ldc_loop_fail_prob`, `release_packed_fails_rarely`, `release_packed_fails_at_most_eight_draws`, `release_fails_rarely_100`, `release_fails_rarely_2000`, `eight_draws_100`, `eight_draws_2000` |
| **Do not state** C(e, 14)·3329⁻¹⁴ per draw: false against chosen votes (wrong votes that are multiples of one vector hide together with probability 1/3329) | MC countermodel | `parallel_errors_hide_together`, `parallel_errors_defeat_one_draw`; corrected in `docs/reports/pqtr-mpc-pk.md` §9.1 (`3f95e3f`) |
| The release linked to the consensus model (a decided value releases); zero syndromes ⟺ codeword for `rs_parity_checks`; a concrete board on which the acceptance rule before `13cf42d` fails | NOT | |
| Idealised in C: the weights of a draw and the opening salt are SHAKE expansions of the party seed, taken as independent randomness; classical adversary | | |

### D. Dispute and blame (rules of `13cf42d`)

The mapping for the four dead theorem names is the section "mpc-proof4: dispute theorem names" above; it stands. In addition:

| The paper may state | Level | Where |
|---|---|---|
| An honest party in time is in neither `blamed` nor `silent` | MC | `honest_never_blamed`, `honest_never_silent` (`coupling/Dispute.thy`) |
| No honest party, late ones included, is blamed, for a party that acts only on final rounds, which `Party::step` enforces since `13cf42d` | MC, under two assumptions on the programs (`causal_posts`, `causal_msgs`: the output of a round reads earlier rounds only; read off the code, proved for the toy instance only) | `final_never_blamed`, `final_reads_the_chain` (locale `dispute_final`) |
| A party handed a chain that is not final can be blamed, and such a party breaks the finality rule | MC | `stale_view_blames_honest`, `stale_view_is_not_final` |
| Complaint lists as posted (a list that is not strictly increasing counts as empty); the bounded inbox (`Party::receive` line by line); a final round reads the same on every later chain | MC | `malformed_complaint_run` (`Dispute.thy`); `party_run_bounded`, `two_versions_kept`, `closed_round_kept`, `final_round_read`, `guarded_reads_final` (`mpc_adaptive/Replay_Read.thy`) |
| The run: at most Σf sessions abort for a reason, no honest party in time is excluded, no honest party is slashed, no committee goes over its threshold; the old hypothesis `ok_run` is derived from the sessions | MC | `run_of_sessions`, `sessions_ok_run`, `good_session_outcome`, `abort_blames_corrupt_final` (`mpc_active/Abort_Blame.thy`) |
| A failed check names somebody | MC **given `complete`** (an honest run passes the checks) | `failed_check_names_someone` |
| `complete` itself, for either mode | NOT. The algebraic half exists (B, last row; `unpacked_checks_complete`). The programs as functions are not modelled. For the packed mode it can hold only outside the exposing fold challenge. | |
| The model's `blamed` and `silent` are executable: exported SML answers worked requests as computed by hand | MC for the export theory under a lane-private session name; **not bound to the code**: no Rust test runs both sides, `docs/CONFORMANCE.md` has no row for it | `export/coupling/Conf_Dispute.thy` |
| The abort `ExposingChallenge` of `615b990` names nobody; the model's nobody-named abort covers it | read, not a theorem | |

### E. The active bound and its scope (F1)

- `core_active_secure`: … + 2·M·(κ+1)/3329¹³, **for a deviating set fixed before the attempt.** MC.
- The code allows a member to be corrupted between the check coin (`Reveal`) and the check posts (`Check`). For that adversary the term 1/3329¹³ per first check is **false**: MC countermodel `late_corruption_second_shot` (two rows wrong at one honest position each; corrupt one of the two positions according to which row's challenge vanishes). MC upper bound: (number of sets still reachable)/3329¹³, `c1_error_caught_later_sets`, a binomial, not usable at real sizes.
- The bound that covers it: (R·((2e + f + 1)·e + 1) + e)/3329¹³ per first check, R the rows of the check and e the corruptions left; below 2⁻¹¹⁸ at n = 2000. **PAPER**: a proximity gap for Reed–Solomon codes inside the unique-decoding radius (full proof in `CR/lanes/L4-crypthol-games/isa-mpc-4-logs/unfinished/late-corruption-proof.md`; Isabelle text written, not green, `unfinished/Proximity_Gap.thy`). Not compared line by line with Ben-Sasson et al. (ePrint 2020/654, Theorem 4.1). The staged game it would plug into is not built; the lift lemma for it is MC (`staged_from_static`, `sview_res`, `staged_coincide`, `mpc_adaptive/Staged_Index.thy`).
- Wording that is exact: "The active-security theorem is machine-checked for a deviating set fixed before an attempt. A member corrupted between the check coin and the check posts is not covered by it; for that case we have a proof on paper with a term larger by a factor polynomial in n, not machine-checked." No protocol change is proposed: binding the check inputs by signed roots does not help while nothing is opened on a passing check.
- The same scope applies to `chunk_active_secure` (its ε is a parameter; the packed checks are not instantiated in it).

### F. Sentences to change or avoid

- §8 row 10 above ("build 8 FAILED"): `Core_Active` and `active_secure` are built under `MPC_Active` (real build 2).
- "The packed mode is proved" in any form: see B. The headline numbers are for the packed mode; its proof status is: generic ℓ-key theorem MC, session-level fact MC in a locale, instance not checked, most rounds' laws MC, dealing and `insufficient` not.
- "Guruswami–Sudan as the one assumption" for the packed release: there are two (list decoder, row decoder).
- "An honest run passes the checks" as a theorem: it is the hypothesis `complete`.
- Any per-draw figure of the form C(e, 14)·3329⁻¹⁴.
- Rule (b) at privacy 2f as something the committee produces: the code shares at degree f.

## mpc-proof5: changes to what the paper may state (22 December 2026)

Lane `mpc-proof5`, report `CR/lanes/L4-crypthol-games/report-isa-mpc-5.md`. All theories below are in `CR/isabelle/mpc_active/`, session `MPC_Active`, built under a private session name with the tree's layout (uncommitted). MC = machine-checked. This section supersedes the rows of "mpc-proof4: what the papers may state" that it names.

| Claim | Status now | Isabelle |
|---|---|---|
| The packed session is a session of several keys, so the adaptive theorem (aborts, adaptive corruptions, erasures, release game) covers the packed mode | MC, without checks (`ok = True`), dealing idealised as uniform sharings; the squaring step is the code's (refill, dead slots, closure `bit`) | `packed_chunk ⊆ ch: chunk_keygen` (`Packed_Chunk`), `code_squaring ⊆ cps: packed_session`, `code_chunk ⊆ cpc: packed_chunk`, `code_packed_real_is_ideal`, `code_packed_secure` (`Packed_Code_Session`) |
| First check, member corrupted between the check coin and the check posts: (R·((2e + f + 1)·e + 1) + e)/3329¹³ per first check (R rows, e corruptions left, degree f; < 2⁻¹¹⁹ at n = 2000, R = 6192) | MC at the code's numbers, nothing left ideal: GF(3329)[X]/(X¹³ − 2) is built as a type and X¹³ − 2 is proved irreducible | `c1_error_caught_late_3329` (`Late_Check`); `check_gap`, `rows_gap`, `line_gap` (`Proximity_Gap`); `late_check_count`, locale `ext_basis` (`Proximity_Ext`); `fm_irreducible`, `gf13_basis` (`GF3329_Ext`) |
| `core_active_secure` for a deviating set that grows inside an attempt (the staged game) | NOT. Only the per-check bound above is MC; the composed theorem is still for a set fixed before the attempt | |
| `complete`, unpacked mode (an honest run passes `check_values`) | MC for a functional model of the honest program (`Party::deal` … `Party::check`, `check_values`); structured message bodies, the interpolation test taken as "on degree k" | `unpacked_complete`, `uplan ⊆ ud: dispute` (`Complete_Unpacked`) |
| A failed check names somebody, unpacked mode | MC with no hypothesis on the programs (for that model) | `unpacked_failed_check_names_someone` |
| `complete`, packed mode | NOT; and it can hold only outside the exposing fold challenge | |

Wording that is now exact, replacing the E bullet "for that case we have a proof on paper …": "The soundness of the first check against members corrupted after its challenge is machine-checked, with the term (R·((2e + f + 1)·e + 1) + e)/3329¹³ per check; the composition of that bound into the active-security theorem is not yet machine-checked." Sentences of F that no longer apply: "An honest run passes the checks as a theorem" may now be said of the unpacked mode with the model's abstractions named (it is still the hypothesis `complete` for the packed mode); "The packed mode is proved" may be said of adaptive security without checks, with the dealing idealised, not of active security.

The proof of the per-check bound is not that of Ben-Sasson et al. (ePrint 2020/654, Theorem 4.1), and its constant is worse; it does not rely on that paper.

## routef: what the paper may state after the square-check repair and the anchored release (23 December 2026)

Lane `routef`, report `docs/reports/pqtr-mpc-improve.md` §14 (pqtr). Code: commit `a10fa08` (the blind) and the commit after it (anchors). Nothing here is machine-checked unless it names a theory; [RAN] means a test or script of the code.

| Claim | Status | Where |
|---|---|---|
| eq:late (the late-corruption term of a first check) | True for checks of degree `f` only (MC, `c1_error_caught_late_3329`); it was never a statement about the degree-`2f` checks | as before |
| The code before `a10fa08` under late corruption | Each late set has its own passing challenge pair for C2 and the square check [RAN, n = 13: 220 of 220]. Bound `N/3329^26` (two independent conditions on one set): 2^-215 at n = 100, no bound from n = 337. The model's `N/3329^13` (2^-63 at n = 100) is a model without C2 | `research/late-square-before.*`, `late-soundness.out` |
| The code after `a10fa08` (unpacked): every dealt sharing has degree `f`, the square check's blind assembled from them | Sound under corruption at any moment, `n = 3f + 1`, thirteen coordinates, per attempt `(R((2e + f + 1)e + 1) + e + 1 + f·keys)/3329^13`: 2^-124.8 at n = 100 and 2^-115.9 at n = 2000 (8 keys); 2^-143 and 2^-139 with the constant of ePrint 2020/654 Thm 3.1. The step "once C1 holds, the square check's polynomial does not depend on who is left" is a paper proof (precoin note Theorem 2), tested, not MC | `tests_late`, `late-soundness.out` |
| The packed protocol under late corruption | Proved by unique decoding only: per check degree `k`, `e ≤ 2f − k`; at n = 100 that is 26 (`Ds`), 22 (`D`), 11 (`Dc`) of 33; at n = 2000, 539, 475, 284 of 666. **Do not** cite ePrint 2025/2055 Thm 4.6 for the rest: it is for powers of one challenge (the code uses independent challenges) and its proof is outlined there | `late-soundness.out` §B |
| Release by anchors (both modes) | A vote is valid iff it opens its validator's leaf (committed before the check coin) and has its fingerprint (posted after it); any `degree + 1` valid votes are interpolated; a valid vote is the generated share except with probability 3329⁻¹³ per validator and key, whenever the validator was corrupted (paper proof, precoin note Theorem 4; tested) | `anchor.rs`, `release.rs`, `tests_anchor` |
| What a release tolerates | `c + e ≤ n − degree − 1`: 66 of 100 and 1,333 of 2,000 unpacked, 59 and 1,206 packed [RAN on both sides of the boundary]. Replaces "c + e ≤ n − 2f − 1" and "f wrong votes need all n voters" | `anchored_release_on_both_sides_of_its_boundary` |
| Evidence against a wrong share | One signed vote and the validator's anchor entry; never names an honest validator. Replaces "needs 2f + 1 witnesses" | `regression_evidence_cannot_frame_honest_validator` |
| Cost | Per validator per key: +61 B sent unpacked (8 keys), +38 B packed (96 keys); public record 20 B per validator per key (2.0 kB per key at n = 100, 40 kB at n = 2000); a vote +56 B and 32 B per level of its path. Release at n = 2000 with 666 wrong votes: 11.9 ms, where list decoding took 3.5 s [RAN, same machine] | `anchor-bench-*.out` |
| Proactive refresh | Unpacked: anchors made anew, a wrong fingerprint decoded and slashed. Packed: a wrong fingerprint stops the refresh (no blame, old shares kept); f corrupt validators can prevent the refresh of a packed pool | `a_wrong_fingerprint_in_a_refresh_…` |

Sentences to change:
- "We propose no change to the protocol" (paragraph "The time of corruption enters the bound"): there is one, the assembled blind; with it the bound covers every check of the unpacked protocol.
- "binding the check inputs by signed commitments before the coin would not help, because nothing is opened when a check passes": true of the checks, and to be followed by its exception: a release *is* the opening of a stored share, and a hash before the coin with a fingerprint after it makes each share checkable (Route F).
- The novelty claim for the late-corruption bound: replace by the citation of ePrint 2020/654 §8.1 (same adversary, degree below n/3) and by the repair of the degree-`2f` check as what is new.
- Section 5 (release): the count rule's cost paragraph, Result 7's list decoding, and every figure of the form "95 of 100", "96 of 100", "1,904 of 2,000" go.
- Limitations, privacy: the anchors and the repair do not raise privacy above `f`; they remove the two reasons the degrees were tied to `f` (error correction at release; soundness of high-degree checks of derived values). Stored privacy `2f` needs degree-`2f` randomness dealt with its check values bound when posted (precoin note Level 1); not built.
