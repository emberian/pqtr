# TSKE paper: claims, evidence, pending

Draft v0.1.0 of "Slot Keys That 2f Validators Cannot Read" (`main.tex`, `refs.bib`, `main.pdf`), written
22 December 2026. This file maps each claim of the draft to its evidence and lists what is pending before
deposit. It is a working note, not part of the paper.

Roots:
- `PQTR/` = this repository, branch `dev`. The crate is `PQTR/crates/pqtr-tske`; its report is
  `PQTR/docs/reports/pqtr-tske.md` ("report"; its newest section is "report top", §n of that section "top §n").
- `CR/` = `docs/papers/consensus-release/` in the dregg-winter-workshop repository: theories under
  `CR/isabelle/tske/` and `CR/isabelle/lattice/`, proof reports `CR/lanes/L4-crypthol-games/report-isa-tske.md`
  ("isa-1") and `report-isa-tske-2.md` ("isa-2"), audits `CR/lanes/tske-audit/audit.md` ("cold audit") and
  `CR/lanes/L4-crypthol-games/audit/audit-4.md`, `audit-4-astra.md`.
- `mirror` = the local IACR ePrint mirror.

Tags: **RAN-ME** I ran it for this draft. **RAN-LANE** a lane ran it and I read its report or saved output.
**PROVED** an Isabelle theorem of that name is in the theory files (I grepped every name cited; I rebuilt
nothing). **READ-ME** I read the primary source for this draft. **ARGUED** reasoning only. **MEMORY** from recall.

## Revision 2 (22 December 2026: the rewrite is the paper; finished for deposit)

Current wherever it disagrees with a section below. `main.tex` is the paper written from a blank page (`PLAN.md`,
`COMPARE.md`, `NOTES.md`, `TERMS.md` belong to it). The text that the sections below describe is
`old/main-2026-12-22.tex`, with its PDF under `old/`; it reads the bibliography from the paper's directory.

**What changed in the text after the rewrite.**
- Introduction, one sentence: every threshold, bound and measurement is for release after the decision (collusion
  threshold 2f), except where the per-round layer is named (collusion threshold f). The title is unchanged.
- Appendix B.1 (the layer). The composed statement exists and is cited: `round_key_release_bound`, with
  `layer_step_bound` (`Round_Joint_Release.thy`, session `Consensus_Release_A`; statement read in the committed
  theory). Its limits are listed in the text. The erasure paragraph follows the code: pads, stand-in seed and seed of a
  round go when the layer of that round is made (`RoundBook::layer`). The layer has a size table.
- Appendix B.3: two rows in the comparison of lemmas. Baum and Lyubashevsky, ePrint 2017/759, Lemma 2.3, read in the
  mirror's copy (statement and the first case of the proof): for all s in Z_p^k and c' in {0,1}^k, the probability
  over c in {0,1}^k that the infinity norm of <s, c - c'> mod p is below half that of s is at most 1/2. Klooss, Lai,
  Nguyen, Osadnik, ePrint 2025/1220, Lemmas 4 and 5, read in the mirror's copy; the text extraction loses the
  fractions, so the page was read as an image: Lemma 4, with n = log2(1/kappa) rows, ||Ax mod q|| >= ||x||/(2 sqrt m)
  with probability at least 1 - kappa; Lemma 5, if Pr[Bin(n, 1/2) < alpha^2] <= delta then ||x||_inf > 2 beta/alpha
  implies Pr[||Ax mod q|| <= beta] <= delta, and likewise for ||x||_2 > 2 sqrt(m) beta/alpha. Lemma 4 as printed
  has an unfinished condition ("for any x s.t. ||x||_2 we have"); the table gives no condition on q for it.
  The entry 7.5/m at 256 rows is Lemma 5 at alpha^2 = 30 (`tables.out`, part 5).
- Appendix B.5: the second iteration at n = 2000 is given as the two runs that exist, 0.21 and 0.92 s, with the step
  in which they differ. It was not measured again.

**Numbers and what prints each.**

| Number | Program, saved output |
|---|---|
| The parameter set, the noise budget 12538, the limits 2016, 2652, 3871, 105 and 210, the table of four rules, 49.6% / 4.9% / 99.2%, the Core-SVP table per number of iterations, the neighbouring moduli, 386 bits, 2^2892 | `crates/pqtr-tske/research/params.py`, `crates/pqtr-tske/research/params.out`. The security figures are the lattice estimator's: `docs/c1/scripts/rerun/out/tske_crate.jsonl`, `docs/c1/scripts/rerun/out/tske_scale.jsonl`, `docs/c1/scripts/rerun/out/tske_passes.jsonl`, made by `docs/c1/scripts/rerun/est.py` from the specs beside it |
| The constants of the lemma, the table by number of rows, the binomial tails | `crates/pqtr-tske/research/lemma.py`, `crates/pqtr-tske/research/lemma.out` |
| Table of one validator's part; 6.8 kB; 56.5 MB; 6.8 and 27 GB | tests `measure_seat_n100`, `measure_seat_n1000`, `measure_seat_n2000`; `crates/pqtr-tske/research/measure-seat-n100.out`, `crates/pqtr-tske/research/measure-seat-n1000.out`, `crates/pqtr-tske/research/measure-seat-n2000.out` |
| Table of the work by part (sums of lines of those outputs); 0.053 and 0.505 s and 640 bytes with one iteration; the second iteration (0.08 s and 20.6 MB at n = 1000; 0.21 and 0.92 s and 68.0 MB at n = 2000); the layer table, 422 bytes, about 115 validators, 17 times; variance 2208; 7.5/m | `crates/pqtr-tske/research/tables.py`, `crates/pqtr-tske/research/tables.out`, from `crates/pqtr-tske/research/measure-seat-one-pass-n100.out`, `crates/pqtr-tske/research/measure-seat-one-pass-n1000.out`, `crates/pqtr-tske/research/measure-seat-named-n1000.out`, `crates/pqtr-tske/research/measure-seat-named-n2000.out`, `crates/pqtr-tske/research/measure-seat-named-n2000-repeat.out`, `crates/pqtr-tske/research/measure-layer-n100.out`, `crates/pqtr-tske/research/measure-layer-n2000.out` |
| 1.8 and 9.8 s for whole key generations at n = 16 and 100 | `crates/pqtr-tske/research/measure-n16.out`, `crates/pqtr-tske/research/measure-n100.out` (an earlier order of the posts; the paper says so) |
| 120, 250, 2^-164, 2^21 (Wang and Xiang); 6.5 and 41 m b; 125 b; 14 to 58 kB; 540 kibibytes and 30 | other papers' numbers, each beside its citation |

No value in the paper changed. The times of the seat tables are the saved single runs on one x86 core.

**Conformance, run on 22 December at the tree of that evening**: `tendermint` 6, `coupling_cert` 2,
`coupling_release` 3 passed against a runner built from the committed theories. The tests of this scheme's own
definitions (`tske_field`, `tske_signs`, `tske_share`) were not run again; their last run is the one of
`docs/CONFORMANCE.md`.

**Bibliography.** One file, reduced to the entries the paper cites; the ePrint entries were compared with the first
page of the mirror's copy by title.

### Pending before deposit (the one list; every item still open, once)

Proofs
1. **The lemma** has had no reader outside the project, and its two constants are double precision: an independent
   reading of Step 5 and an interval-arithmetic run for Phi(2.3) and Phi(2.35) are owed.
2. **Paper arguments**: the binding of a dealer (rule 1), the key norm with a second iteration, the exclusion rule.
   In Result 6 the constants delta, epsilon_k and gamma are assumptions of the locale and are not joined to the
   theorems that discharge them; "some dealer" costs a factor of the number of dealers in the checked statement.
3. **The layer's composed statement** is for an abstract inner KEM and is not instantiated with this scheme; no
   honest-but-curious validator; the challenged value fixed in advance.
4. **Model text in the theories is stale** against the code in comments (`Lattice_Assumptions.thy`,
   `TSKE_Generation.thy`, `TSKE_Release.thy`); `cpa_hint_mlwe` lets the adversary choose which of its dealers stay
   after seeing t0, which the protocol no longer allows (the paper says so).
5. **A cold reader** for the theories and for Appendix A against them.

Code and measurement
6. **The second iteration at n = 2000** has two runs that disagree in one step (0.06 and 0.59 s); not measured again.
7. **Whole key generations** were measured at n = 16 and 100 only, on an earlier order of the posts.
8. **Per-dealer degree-test functionals** are half of the work; whether one functional can serve all dealers is open.
9. **Mutation run**: see `docs/reports/pqtr-tske.md`, newest section, for the count at the last source commit.

Sources
10. **Reading owed**: Nguyen's thesis (Lemma 3.2.5), to which Espitau et al. credit their Lemma 2; the small-ball
    literature for an earlier proof of the lemma's inequality (Haagerup 1982 first); the "we found no ..."
    sentences rest on a title search of the ePrint index through 2026/3410.
11. **DOI line** once the deposit exists.

## State of the code the paper describes

The paper describes `PQTR/crates/pqtr-tske` at commit `46b977a` (on top of `343f46a` and `8d88df8`):
- `8d88df8`: signs and one projection matrix per slot after the dealer set closes; test on the signed sum.
- `343f46a`: a dealer's t leaves phase 2 and appears in phase 6, in a post made by consuming the dealing; the
  seed of a dealing is erased in phase 1; a seat settles and erases at the verdict on phase 8; share leaves are
  salted and a release carries the salt.
- `46b977a`: a named dealer leaves the key and the pool completes in a further projection pass (1 to 3 passes,
  default 2); `release::generation_beacon` and the rule a beacon must meet.

While the paper was being written the tree went through a version with ten phases (a commitment to t in phase 1,
a mask on the t tie, phases Open and OpenReveal, a wait Δ). That version was never committed and the paper does
not describe it.

Read for this draft (READ-ME): `lib.rs`, `params.rs`, `kem.rs`, `release.rs`, `pool.rs` in full; `dkg.rs` module
comment, message types, commitments, projection, signs, challenges, the verdicts after phase 8 (at `8d88df8` and
the head of the file again at `46b977a`); `validator.rs` module comment and `Dealing::generate`; `sim.rs`
`run_dkg`; `bft.rs` header, `Evidence`, `Evidence::verify`, `decide`; `research/lemma.py`, `lemma.out`,
`params.out`, the measurement outputs; the report in full (all dated sections); the design note
`PQTR/docs/tske-composable-generation.md` in full; the cold audit in full; isa-1 and isa-2 in full; the TSKE
sections of `audit-4.md` (P1-7 to P1-10, target-5 P2s) and of `audit-4-astra.md` (P1-10, P2-5).
Not read: `roundkey.rs`, `shamir.rs`, `ring.rs`, the test files beyond the tests named below, `params.py`
(its output only), `mutations.py`, the `after_hint*` verdicts and `conclude` of `46b977a` (the paper's account of
the passes is from the report's new top section §2 and the commit message, checked against `params.rs`,
`pool.rs` and `release.rs`).

## Pending before deposit (superseded by the one list under Revision 2)

1. **The composed theorems are checked as theories, in a session that is not yet green.** Evidence I read: the
   proof lane's build log c6 (22 December 03:14, lane-private session `TKC_Compose` on parents
   `TKC_E2E` ← `TKC_Active` ← `TKC_Adaptive`/`TKC_Coupling` ← `TKC_Threshold`) reports
   `theory TSKE_Compose 100%` and `theory TSKE_Compose_2f 100%`, and its only errors are in a third theory,
   `TSKE_Compose_Shape.thy`. The staged inputs of that build equal the tree's `TSKE_Compose.thy` and
   `TSKE_Compose_2f.thy` byte for byte up to the session name (I ran the comparison). The proof lane's bus
   message of 03:15: "the session theory is green; the 2f extension is building". So Theorem 8
   (`tske_2f_generation_release_is_ideal`, `tske_2f_sealed_while_undecided`,
   `tske_2f_sealed_once_decided_otherwise`; and the three without the prefix for any d ≥ f) is marked
   machine-checked. **Owed before deposit:** a build in which the whole session finishes (rc 0), under the ROOT's
   own session names; the session is not in `CR/isabelle/ROOT`; no lane report exists yet (expected beside
   isa-2); my questions to the proof lane (#18591, #18603) were unanswered when I stopped.
2. **`TSKE_Compose_Shape.thy` is red** (c6: a `finite UNIV` step and the row-inversion step fail). It is the
   instance of the session locale at the protocol's shape (coordinates s, e, y, mu; images t, v, h). The paper
   says the checked instance is a toy with one coordinate of each kind and that the protocol's maps meeting the
   hypotheses is "immediate on paper and is not a checked instance". When the shape instance is green, replace
   that bullet in §8.2. I did not read this theory.
3. **Fujisaki–Okamoto.** No `report-isa-fo.md` and no change to the first Fujisaki-Okamoto theory since 02:04 (that theory was deleted later; the step is `fo/FO_Transform.thy` now). The paper says the step
   is not formalized. If the FO lane lands a theorem: §8.4 "From IND-CPA to IND-CCA", the abstract's sentence,
   Table 3 (new row), the conclusion.
4. **Measurements are of the protocol before `343f46a`.** Tables 7 and 8 (seat and whole-generation figures) are
   from `research/measure-*.out` at `8d88df8`: one pass, t in phase 2, unsalted leaves. The paper says so and
   gives the differences as computed (t and its tie move from the phase-2 to the phase-6 post; +32 B per
   release; +256 coordinates = 640 B per receiver and key at the default of two passes). The pool lane reported
   new seat measurements as "still running". When they land: Tables 7 and 8, the abstract's 4.7 s and 12.4 MB,
   §1 (v), §10.2 prose (5,800 B of shares per row becomes 6,440; "three polynomials per pool"; the split of the
   posts), §13 "Cost" (61 MB and 24.8 GB), the release sizes.
5. **Mutation run.** The paper says 86 of 86 for the protocol with the sign rule, "before its posts were
   reordered and the passes added". `mutations.py` has 99 entries at `46b977a`; the run was in progress. Also
   from the report top §7 of the older section: the 86 were run on sources before formatting, before two late
   tests and before the new inner loop of the projection, and not rerun. The 64-test suite was not run whole
   after the last two edits of `46b977a` (report top §5): 62 of 63 passed before, the failing expectation was
   fixed, it and the 64th pass by name.
6. **Estimator for two and three hint sets not run.** The paper gives 130.6 / 129.1 (two sets) and 129.7 / 128.3
   (three) as interpolated, and says the limit of three passes rests on them. The default configuration is two
   passes, so **the paper's headline 131.7 is for a configuration (one pass) that is not the default**; the
   abstract says "one set of projections". Run the estimator at widths 0.700 and 0.673 (and with a chosen
   matrix), then fix Table 5, §9.2 "Passes", the abstract, §13.
7. **The lemma has had one reader besides its author** (me, while writing it out). I re-derived each step and
   reran `lemma.py`; I did not check the Lipschitz bound of `lemma.py` beyond reading its derivation in the
   docstring, and the constants are double precision. Before deposit: an independent reading of §6 Step 5 and
   an interval-arithmetic run for Φ(2.3), Φ(2.35). In the paper's Step 5 the remainder bound "dominated by
   2e^{-κ²/64}" is for κ ≥ 40, u ≥ 1; `lemma.py` prints 2.78e-11 at κ = 40, u = 2.4.
8. **Lemma, prior art: positioning pass of 22 Dec** (from `RELATED-WORK-NOTES.md`; each source re-opened).
   - Ball, "Cube slicing in R^n", Proc. AMS 97(3), 1986, 465–473: now in paperbin and cited at Step 3. Read: Theorem 4's
     proof (the separate case a_1 > 1/√2, Fourier inversion, Hölder with exponents a_i^{-2}, Lemma 3).
   - Pinelis 1994, Ann. Probab. 22(4), 1679–1706 (paperbin, page images): Theorem 3.5 and the remark that a Hilbert
     space is (2,1)-smooth, read. Cited in §5.1 for the tail of a signed sum of vectors of any shape. It is an upper
     bound for every shape and does not say the equal shape is worst; the paper now says so. The code report's wording
     "no shape does better than the equal one" is not supported by it.
   - LEASH (Wang, Xiang, ePrint 2026/2898): §3.3 counterexample (a = 2^21, 100 ones, 27 zeros, q = 4294967197,
     lower bound about 2^-126.89, "checked using exact integers") and Theorem 4.2 with its proof sketch, read. It is an
     earlier proved lower-tail bound for the same entries (no shift, 1,024 rows, 120, 250u ≤ q, < 2^-164) and an
     earlier refutation of the constant 30. Contribution (iii), §6 "Against the lemmas in use" and §12 now say so; the
     claim is "the first proved bound we found that handles the shift, at 256 rows".
   - LaBRADOR (Beullens, Seiler, ePrint 2022/1341): Lemmas 4.1 and 4.2 read (b ≤ q/125, no dimension, Berry–Esseen
     plus the heuristic Lemma 4.1). "The lemma in use" is now "the shifted lemma in use".
   - Das et al., ePrint 2022/1389: abstract and §1 read; cited as the named notion of high-threshold DKG.
   - Also cited after reading abstracts only: Lattice Bingo 2026/2432, Pilvi 2025/1691; Squirrel 2022/694 abstract and
     the rogue-key paragraph of §1.
   - Espitau et al. credit their Lemma 2 to Nguyen's thesis ("Lemma 3.2.5 from [Ngu22]"); the thesis was not opened and
     the paper still attributes the shifted form to Lyubashevsky et al. Lemma 2.9 alone. Add the thesis once read.
   - **Still owed:** a search of the small-ball / anti-concentration literature for the {0, ±1} projection (the paper
     says it was not done); Haagerup, "The best constant in the Khintchine inequality" (Studia Math. 1982), in Ball's
     reference list, is the first place to look for the same device on sums of signs. Uncited from the literature
     notes: Olingo, Hermine, Zhang et al. 2026/1627.
   - The "we found no ..." sentences in contributions (i) and (ii) rest on the literature lane's title search of the
     ePrint index through 2026/3410.
9. **The binding argument (§4.3) and the key-norm theorem with passes (§5) are paper arguments.** `TSKE_Signs`
   has one pass and no naming rule; the multi-pass step in the proof of Theorem 3 is from the report top §2
   ("INFERRED" there). A cold reading of: the independence of the named set from the next matrix; the claim
   that a rebuilt projection is the true one; `conclude` in `dkg.rs`.
10. **Model text in the theories is stale** against the code (audit-4 target-5 P2-1): comments in
    `Lattice_Assumptions.thy`, `TSKE_Generation.thy` and `TSKE_Release.thy` describe a dealer that redraws and
    unit coefficients; `TSKE_DKG`'s view has the t tie in the same post as the degree test. The locales still
    cover the code as distributions of the whole view. `slot_cpa` (`cpa_hint_mlwe`) lets the adversary choose
    which of its dealers stay after seeing t0, which the protocol no longer allows; the paper says so.
11. **Sessions.** `TSKE_Release` and the six later TSKE theories were built under lane-private session names on
    two different machines (isa-1 §1, isa-2 §1), not under the ROOT's own name, and without
    `Lattice_Sampling.thy`. Build `TSKE_Release` and the compose session from the shared ROOT once before
    deposit. The instances are over GF(3329); no field type for q = 737281 exists.
12. **Not in the paper and maybe wanted:** the common projection challenge (one matrix application per validator
    in phase 7; the proof lane's commit-then-open variant, bus message of 03:05); the kernel switch to
    `pqtr-arith` (not started; the brief expected "faster kernels"); tying phases to chain heights; the first
    pool's beacon; opening only the s-part of a named dealer (needs a split leaf).
13. **Title.** "Slot Keys That 2f Validators Cannot Read". What is proved: f adaptive corruptions plus f fixed
    curious seats, one honest dealer, reduction to IND-CCA of a KEM with a hint (not to a lattice assumption).
    ember to decide whether the title stands.
14. **References taken from the companion papers' bib files** were not re-verified here (see those papers'
    notes). ML-KEM-768's 1,088-byte ciphertext ("1.1 kB" in §1) is from memory.
15. **Not committed by the lanes:** `PQTR/docs/tske-composable-generation.md` is untracked; the `CR/` theories
    and reports are uncommitted in their repository.

## Claims and evidence, by section

### Abstract, §1

| Claim | Evidence |
|---|---|
| f+1 read silently at degree f; 2f+1 is the quorum; k ≤ n − f | ARGUED; `arlynx2026when` §2 (exposure condition) READ-ME |
| degree 2f squared is 4f; perfect MPC bound | READ-ME mirror 2011/094 Theorem 1 (t_ca + 2 t_sp < n, perfect security, tight). The paper cites it for perfect security of general functions only |
| earlier design stopped at n = 105 | report "Cold audit and fixes" P1 table; cold audit P1-1 (RAN-LANE) |
| every validator deals up to 2015 at q = 737281 | report top §5; `research/params.out` "every validator deals ... up to n = 2016" (2015 when this row was written); test `setup_admits_every_validator_dealing_up_to_2016` (RAN-LANE) |
| ciphertext 2.8 kB against 1.1 kB for ML-KEM-768 | `kem.rs` `wire_len`; measured 2808 B (report top §6). ML-KEM-768 ciphertext 1088 B: MEMORY of FIPS 203 |

### §2 Setting

| Claim | Evidence |
|---|---|
| threshold min(2f, D − 1); refusal of ≤ f dealers; 2f+1 for the full threshold; recorded per pool | `params.rs` `privacy_threshold`, `Setup::new`, `Setup::with_privacy`, `SetupError::NoHonestDealer` READ-ME |
| counting lemmas | PROVED `dealer_outside_coalition`, `all_deal_honest_outside` (`TSKE_Dealers.thy`); isa-2 §4 |
| release rule and erasure of the round's other slots | `bft.rs` `Node::decide` READ-ME; report §2.4 |
| ML-DSA-65, 3,309 B; Keccak-256, SHAKE-256 | `pqtr-core` `sig.rs` (per the crate's bus note), `lib.rs`, `field.rs` READ-ME |

### §3 The slot KEM

| Claim | Evidence |
|---|---|
| the scheme as described (G from m and pk digest, CBD_2 coins, u uncompressed, v at 5 bits, explicit rejection, ChaCha20-Poly1305 with a 32-byte key commitment, AAD) | `kem.rs`, `pqtr-core/src/body.rs`, `pool.rs` READ-ME |
| sizes 2560 + 160 + 40 + 48 = 2808 | `Ciphertext::wire_len`; RAN-LANE measured 2808 |
| Proposition 1 (decryption, paper proof) | ARGUED here; the same derivation is `params.py` (τ = 13.78, capacity 0.017007 q) and cold audit §2. RAN-ME: compression error max 11520 ≤ q/64 over all x (script in the session scratchpad); (q/4 − 11520)/13.7813 = 12538.8 |
| Isabelle part | PROVED `decrypt_identity`, `decryption_failure` (`TSKE_KEM.thy`), tail as locale assumption (isa-2 §5b) |
| 2^2892 short kernel pairs expected; SIS at norm 25076 costs 386.3 Core-SVP bits | `params.out` "KeyValid uniqueness"; `ESTIMATES.md` §5 second follow-up (RAN-LANE) |

### §4 Key generation

| Claim | Evidence |
|---|---|
| coordinates 2,320 per slot, 2,576 at two passes; each on its own degree-2f polynomial; e shared at the degree of s | `params.rs` `SLOT_BASE`, `Setup::slot_coords`, `validator.rs` `Dealing::generate_with` READ-ME; why e: `CR/lanes/L12-full-quorum/report.md` §2.3 (READ-ME) |
| leaf contents; phase-1 post | `dkg.rs` `deal_leaf`, `commit_root` READ-ME at `8d88df8`/`343f46a` |
| Table 1 (phases) | `dkg.rs` module comment at `343f46a`, `Deal`, `Body::Fingerprint`, `deal_challenge`, `proj_challenge` READ-ME; report top §1 |
| three public random values and where they enter | `sim.rs` `run_dkg` (`beacon1`, `beacon_signs`, `beacon2`) READ-ME |
| one post per seat and phase; over-long posts refused | report "Cold audit and fixes" P2-7; tests `board_admits_one_signed_post_per_seat_and_phase`, `board_refuses_posts_longer_than_any_honest_one` (RAN-LANE) |
| §4.3 binding arguments, q^-8 per attempt | ARGUED; report top(old) §4 items 1–2, cold audit §3.2–3.3. Not machine-checked |
| blame rules; no honest seat blamed | report §2.2 "Complaints"; cold audit §3.4; tests `false_complaints_blame_the_complainer`, `honest_validators_are_never_blamed_under_random_misbehaviour`, `assert_honest_outcome` READ-ME (RAN-LANE) |
| Proposition 2 (view) | PROVED `dealer_view_simulatable`, `generation_view_simulatable` (`TSKE_DKG.thy`); isa-1 §2.1 with its "not in the model" list. The Isabelle view has g, the t tie and h; the code's order of posts differs (item 10 of Pending) |
| before phase 6 nothing depends on a contribution | `dkg.rs` comment; report top §1; design note §3 |
| private channels: late row published; four rows kept; first committed one used | `validator.rs` header and `receive`; report P2-2; tests in `tests_audit.rs` (RAN-LANE) |
| no choice after seeing a key | report top §1 ("the bias ... is gone"); design note R1 |
| §4.5 holdings | `validator.rs` module comment at `343f46a`; report top §1 table; test `a_dealer_erases_before_its_t_is_posted_and_a_seat_at_the_verdict` (RAN-LANE, by name) |
| a row is a function of its s-part and the board; s-parts are a fresh sharing | design note §4 (ARGUED there; `row_from_kept_share`, `mask_pad`, `uniform_linear_pair2` in `TSKE_Compose.thy`, see Pending 1) |
| salted leaves and why | design note §1 "Found besides", R5; `dkg.rs` `share_leaf` READ-ME |
| no batching | report §2.3 "Batching" (INFERRED there) |

### §5 A key that stays short

| Claim | Evidence |
|---|---|
| earlier per-dealer bound 352, 33 aligned, ceiling 105; 170 and 210 with the new lemma | report "Parameter change" table; report "What would raise the ceiling"; `params.out` (RAN-LANE) |
| signs alone: c > 179 at 2^-128; 666β → 345β; q = 3588097, rank 5 | report top §1; `params.out` "what signs alone would give" (RAN-LANE). The tail bound in the paper is Hoeffding's for equal contributions (ARGUED). The report's "no shape does better" cites Pinelis 1994 from memory; the paper does not make that claim |
| linearity (2); the four steps; 128 candidates; leaf per candidate | `dkg.rs` `signed_norm2`, `choose_signs`, `Signs::derive`, `Projection::derive`, `share_leaf` READ-ME |
| Theorem 3 (key norm), paper proof from Corollary 5 | ARGUED here; report top §4 has the same argument |
| its counting step | PROVED `long_key_passes_bound`, `selected_key_short`, `selected_key_short_tries`, `signed_projection`, `signed_public_key` (`TSKE_Signs.thy`); isa-2 §2. The Isabelle locale takes the lemma as assumption `projection_proof` with error ε |
| subsets argument ("we expect") | report top §4 "What the ordering is for", INFERRED there; ARGUED |
| accept probability ≥ 1/3; (2/3)^128 = 2^-74.9; honest part within 1.15 fails below 2^-71; 0.85 at n = 2000 | `params.out` (RAN-LANE); RAN-ME (2/3)^128 |
| rebuild griefing 6 kB per row, 4 MB at n = 2000 | report top §4 |
| honest dealer named below 2^-81 + 2^-83 | `params.out` |

### §6 The projection lemma

| Claim | Evidence |
|---|---|
| Lemma 4 and its proof | ARGUED: I re-derived every step of report top §3 while writing it out (the Hölder step, the small-entry block, the scaling step, the Poisson step, both cases of Step 5 and the two remainders, which are the two branches of `eps_q` in `lemma.py`). No one else has read the proof. See Pending |
| Corollary 5 arithmetic | RAN-ME: (2.3·27.86 + 256 ln(0.550486 + 2.8e-11))/ln 2 = −128.03; (2.35·25.46 + 256 ln 0.547695)/ln 2 = −136.03 |
| Φ(2.3) ≤ 0.550486, Φ(2.35) ≤ 0.547695; the method; exact checks; Table 2; binomial tails | RAN-ME: `python3 -I research/lemma.py` reproduces `research/lemma.out` byte for byte (11 s) |
| GHL22 Corollary 3.2 heuristic, constant 30 | READ-ME mirror 2021/1397 §3.2 |
| LNP22 Lemma 2.8 heuristic; Lemma 2.9 with b ≤ P/41m, two-matrix proof; "we don't know how to extend the proof" | READ-ME mirror 2022/284 pp. 13–14 |
| ENP24 Lemma 2 with b ≤ q/(82n); q_V3S a multiple of q | READ-ME mirror 2024/959 §6 |
| Jeudy–Sanders Lemma 4.1 condition and heuristic evaluation of α, β | READ-ME mirror 2026/1920 §4 (statement and the paragraph after the proof) |
| "not searched the probability literature" | true; the Hölder step is the one K. Ball used for sections of the cube (report top §3). Ball's paper is not in the local library, so it is not cited: see Pending |

### §7 Release

| Claim | Evidence |
|---|---|
| pool public data, leaf, verification, sizes | `pool.rs`, `release.rs` `verify_share`, `dkg.rs` `share_leaf` READ-ME; 2891 B and 0.26 ms from `measure-seat-n*.out` (RAN-LANE) |
| Proposition 6 | PROVED `public_fingerprint_is_true`, `wrong_share_detected_checked` (`TSKE_Avail.thy`); isa-2 §6 P1-10 |
| availability | PROVED `slot_key_available`; isa-2 §5c |
| timing, erasure, pool acceptance rules | `bft.rs` READ-ME (`decide`, `PoolError`); report "Cold audit and fixes" P2-3 |
| evidence kinds | `bft.rs` `Evidence::verify` READ-ME |
| evidence theorems and their assumptions | PROVED three `*_never_names_honest` (`TSKE_Verify.thy`); isa-1 §2.6. Double votes and the layer evidence have no theorem (audit-4 P1-9) |
| per-round layer figures (8,437 and 3,357 B; 3.3 MB) | `research/measure-layer-n100.out`; `arlynx2026when` Table 3 (READ-ME) |
| with the layer, f locked honest + f Byzantine = 2f exposed | isa-2 §6 P1-9, INFERRED there |

### §8 What is proved

| Claim | Evidence |
|---|---|
| Theorem 7 (release, ideal generation) | PROVED `tske_sealed_while_undecided`, `tske_sealed_once_decided_otherwise` in `TSKE_Release.thy` (locale `tske_release_after_decision`); isa-1 §2.4; audit-4 P1-7, target-5 P2-4 for its strength |
| Theorem 8 (generation and release, f adaptive + f curious) | `TSKE_Compose_2f.thy` locale `tske_curious`: `tske_2f_generation_release_is_ideal`, `tske_2f_sealed_while_undecided`, `tske_2f_sealed_once_decided_otherwise` (READ-ME: locale, `tm_start_cur`, the two sublocale proofs, the statements). Without curious seats, any d ≥ f: `TSKE_Compose.thy` locale `tske_tendermint`, `tske_generation_release_is_ideal` and two theorems named as in `TSKE_Release`. Design note §5. Build evidence and what is owed: Pending 1 |
| the game's three stages; "more than the ties reveal" | theory header of `TSKE_Compose.thy` READ-ME; design note §5 |
| what the theorem does not model | design note §5 "What the model leaves out", §8 |
| Hint-MLWE game; equality | PROVED `generation_secrecy` (`TSKE_Generation.thy`); `hint_mlwe` in `Lattice_Assumptions.thy`; isa-1 §2.2; isa-2 §7 ("ENP24 Definition 3 with Q = 1"); ENP24 Definition 3 READ-ME |
| IND-CPA with hints | PROVED `cpa_hint_mlwe` (`TSKE_KEM.thy`); isa-2 §3 |
| bias bound | PROVED `bias_bound` (`TSKE_Release.thy`); used by no other theorem (audit-4 target-5 P2-5) |
| the `hint_adv` form is not stated | audit-4 P1-8; isa-2 §6 |
| no instance at q = 737281; instances over GF(3329) | isa-1 §4, isa-2 §1 |
| FO: definitions and `decaps_encaps` only | the first Fujisaki-Okamoto theory, since deleted (READ-ME then); now `fo/FO_Transform.thy`, `fo_cca`; isa-2 §3, §5a |

### §9 Parameters

| Claim | Evidence |
|---|---|
| Table 4 (parameter set) values | `params.rs` READ-ME |
| capacity, budget condition, ceilings 2015 / 2649 / 3871, percentages | `params.out`, `params.rs` `projection_budget` (RAN-LANE) |
| Core-SVP rows (Table 5), Table 6 (moduli), signs-alone row, rank 3 | `ESTIMATES.md` §5 with both follow-ups; `params.out` (RAN-LANE; SageMath lattice estimator, lane-run) |
| isotropic width formula, factor 2 ignored | READ-ME ENP24 Theorem 1 and §6.2 "Leakage from the V3S" ("we ignore the factor 2 which could be removed in the proof using Theorem 2") |
| s_1 typical 1876; 300 samples mean 1857, max 1918 | cold audit P2-6 (RAN-LANE) |
| worst of 2^64 matrices by a Gaussian-matrix bound, unproved | report top §5 |
| primal block size 493 | `params.out` |

### §10 Evaluation

| Claim | Evidence |
|---|---|
| harness description | report §1; `sim.rs` READ-ME |
| Table 7 (seat) | `research/measure-seat-n100.out`, `-n1000.out`, `-n2000.out`; report (older top) §6 table (RAN-LANE at `8d88df8`; one run each, 24 cores, load average 55–61) |
| Table 8 (whole generations), release timings | `research/measure-n16.out`, `measure-n100.out` (RAN-LANE at `8d88df8`) |
| 60 GB for 2000 objects | report (older top) §7 last list |
| per-row 5,800 B of shares; post composition | report §4; (older top) §6 notes |
| 24.8 GB; 59 MB | report (older top) "Answers first" |
| differences after `343f46a`/`46b977a` | computed: 256 coordinates × 20 bits = 640 B; +32 B salt (report top §1 "Cost"); not measured: Pending 4 |
| tests list | report top §5 and (older top) §7; test names in `tests_dkg.rs`, `tests_release.rs`, `tests_bft.rs`; I read `rushing_dealer_cannot_plant_a_trapdoor` and `assert_honest_outcome` at `46b977a`. 64 tests: report top §5, with the caveat of Pending 5 |
| mutation figure | report (older top) §7: 86 of 86; Pending 5 |

### §11 What earlier versions got wrong

| Paragraph | Evidence |
|---|---|
| dealer sets | cold audit P1-1; report "Cold audit and fixes" |
| late or forged private message | cold audit P2-2; report P2-2 |
| lemma outside its range | report §7 item 1, "Parameter change" last list; cold audit P2-4 |
| no dual attack | report "Parameter change"; `ESTIMATES.md` §5 |
| signs by themselves | report §2.3 "Beacon signs", top §1; the L6 specification's randomized-signs row |
| batching | report §2.3 "Batching" |
| tests on broken evidence checks | cold audit P2-1, §4 |
| decisions on every pool | cold audit P2-3 |
| consensus harness | report §6 |
| order of posts did not compose; factor up to the number of dealers; unsalted leaves | design note §1; isa-2 §2 "Why the composition is not done"; report top "Answers first" |

The paper's history section leaves out, on purpose: that a named dealer used to cost the whole pool (a cost of
the `8d88df8` design, now §5.4), and the lanes' build-machine incidents.

### §12 Related work

Titles and authors of every entry were checked against the first page of the local copy (mirror), except the
entries taken over from the companion papers' `refs.bib`, which those papers' notes cover.

| Claim | Evidence |
|---|---|
| ENP24: T ≤ N/3, V3S with R = H(h), public key by Reed–Solomon decoding | READ-ME mirror 2024/959 §1.3, §2, Fig. 3, security game line "T ≤ N/3" |
| Yang et al. (asynchronous, AV3S) | READ-ME abstract, mirror 2025/1946 |
| Kraitsberg et al., Alborch et al., Bootland et al. | taken from `arlynx2026keygen` §12 (its notes) |
| Bendlin–Damgård: threshold Regev, DKG described | READ-ME abstract, mirror 2009/391 |
| Boneh et al. flooding with superpolynomial noise | MEMORY for the flooding detail; abstract READ-ME (mirror 2017/956) |
| Boudgoust–Scholl polynomial modulus by Rényi divergence | title READ-ME (mirror 2023/016); the Rényi description is from Micciancio–Suhl's abstract (READ-ME mirror 2023/1728) |
| Hwang et al. | READ-ME abstract, mirror 2026/1585 |
| Kim et al. Hint-MLWE | READ-ME abstract, mirror 2023/623 |
| threshold KEM sizes 540 and under 30 KiB | READ-ME first pages, mirror 2025/1958, 2026/021 |
| "no machine-checked FO proof in Isabelle to build on" | isa-2 §3 (AFP entries searched by the proof lane) |

Venue names in `refs.bib` (EUROCRYPT 2010 for LPR, CRYPTO 2022 for LNP22, ICITS 2011 for HLMR) are from the
local copies' own first-page notes where present (LNP22, HLMR) and otherwise MEMORY (LPR).

## Text kept out of the paper (process)

- Who found what: the dealer-set, private-message, evidence-test and pool-height defects were found by a cold
  audit of the crate at `0788746` (one P1, eight P2; `CR/lanes/tske-audit/audit.md`) and fixed in `0705e3c`. The
  lemma's range gap was named by the crate's first report and closed in `8d88df8`. The composition defect was
  found by the second Isabelle lane (isa-2 §2) and fixed in `343f46a` to a design by the proof lane
  (`tske-compose`), after a larger variant by the code lane (`tske-pool`) was built and withdrawn.
- Build facts: isa-1's green build t10 and isa-2's p7, both under lane-private session names (Pending 11).
- The audits of the proofs (`audit-4.md`, `audit-4-astra.md`) are the source of the paper's wording of what the
  release theorem and the hint terms do not say.
- This draft: main.tex built with latexmk; `lemma.py` rerun (identical output). Nothing else was run by the
  writing lane. No cargo, no Isabelle.
- From the proof lane to the code lane at 03:15 (bus), for the crate report and not in the paper beyond one
  sentence in §8.2 and §13: several temporaries that hold (s, e) or rows inside `into_fingerprint`,
  `generate_with` and `share_commit` are dropped without being wiped, so "erase" in the code is the rule of the
  model up to memory hygiene; and the caller of `Validator::new` keeps the dealing's seed (the harness derives
  it), so a deployment must hand over the only copy. **This is a defect of the code against the model**: fix in
  the crate (Zeroizing buffers), then drop the caveat.

## What the paper may now state (proof lane `tske-e2e`, 22 December, fourth Isabelle round)

Source: `CR/lanes/L4-crypthol-games/report-isa-tske-4.md` (isa-4). Theories `CR/isabelle/tske_e2e/`. main.tex was
not edited by that lane.

**May be stated as machine-checked** (Isabelle2026 + AFP 2026-12-20; build in isa-4 §5):

1. One theorem for generation as coded (rules R1 to R5) composed with release after decision, adaptive
   corruption, degree 2f with f adaptive corruptions and f seats that hand over everything, the slot KEM over a
   random oracle G (classical queries):
   advantage <= slots x [ 2 (sum over candidates of two MLWE advantages + two Hint-MLWE advantages)
   + 2 q_G/|M| + 2 q_G delta + 2 eps_k + 2 q_D gamma ].
   Names: `tske_e2e_sealed_while_undecided`, `tske_e2e_sealed_once_decided_otherwise` (`TSKE_E2E.thy`). Every
   adversary on the right is an explicit term. Under R1 the sum has one candidate (two MLWE advantages).
2. The key generation of the composed theorem is the key generation the Hint-MLWE statement is about
   (`keygen_eq`). The other dealers' contributions are a distribution on the public matrices, drawn without the
   honest contribution; the sign of the honest contribution and the offset may depend on the honest projection.
3. eps_k = N eps for the sign rule, inside that key generation (`key_norm_signs`): N = 128 candidates, eps the
   detection lemma's error. With the projection matrix an answer of a random oracle that the adversary
   evaluates on q_H boards before it settles: q_H N eps (`grinding_bound`, beside the composed game).
4. gamma <= the largest probability of the coin distribution (`ct_spread_max`).
5. delta <= (coefficients) x (bound for one coefficient) (`tail_union`).
6. The advantage of any adversary is at most the sum over the dealers of the advantages of adversaries for
   which that dealer is not corrupted before the opening (`least_dealer_adv`): log2(dealers) bits at most.

**Must be stated as assumed or argued, not proved:**

- Module-LWE and Hint-MLWE (games). The hint is everything the opening shows of an honest vector: with two
  passes, 512 projection rows and the release fingerprint's constant.
- The detection lemma (eps = 2^-136 at 256 rows, rho = 25.46, q >= 40 b): the crate's lemma, numerical supremum.
- The tail of one noise coefficient: a weighted sum of independent centred binomials of parameter 2 is
  sub-Gaussian with variance proxy 1. With it delta <= 2^-128.0 at NOISE_CAP = 12538 (the margin is 13.782
  against 13.781; `params.py` does not subtract the e2 term, the floor covers it).
- gamma < 2^-362 for the code's sampler (the theory's coin distribution is abstract).
- "One candidate under R1", "eps_k doubles with two passes", and "no loss for the choice of the honest dealer"
  are arguments. The proved loss for the dealer is the sum of item 6.

**Limits to print with the theorem:**

- The first stage's moves are a function of what the adversary has seen and do not query G; in the model the
  second stage reaches G through the decapsulation interface.
- Inside the composed game the projection matrices are independent of the dealing; the random-oracle statement
  for the sign rule is separate (item 3).
- No game contains every dealer's dealing: the session has one dealer and the others are a distribution.
- The opening publishes more than the code posts; a pool abandoned after phase 6, the second pass, the
  round-key path, hash commitments, and the AEAD under the KEM key are outside (isa-3 §5, isa-fo §9).
- Classical random oracle only.

**Numbers for §9** (isa-4 §4): eps_k <= 2^-129 per projection matrix, 2 x 2^-129 for two passes; q_H 2^-129
under grinding (2^-65 at 2^64 boards); delta <= 2^-128.0; gamma < 2^-362; q_G/|M| with |M| = 2^256.

**Changed under the paper's citations:** the FO locale's decryption takes the public key (`dec pk sk c`);
The first Fujisaki-Okamoto theory is gone (isa-fo §2 asked for it). "Pending before deposit": the items that waited for the join of
`TSKE_Compose` with the FO bound, for eps_k from the sign rule and for gamma are met by the above.

## From the code lane, 22 December 2026 (after `c9b46be`): what the draft must follow

Written by the code lane that followed `tske-pool`; `main.tex` is not edited by it. Tags as in the crate report:
READ, RAN, INFERRED. Evidence: report top section of this date ("report 12-22b").

**Commits.** `f9ac4f1` target refusal and stale figures; `d863c4d` arithmetic on `pqtr-arith` (no value changes);
`d13297e`, `665c4d7` bounded consensus stores, checks before signatures (the audit lane); `9c7077f` one challenge
for every dealer's ties, commit-then-open; `4df337c` mutation list.

**Changes the text has to make.**
1. *Passes.* A setup has one or two passes. Three are refused: the target is 128 Core-SVP bits on the pessimistic
   column (hint matrix the worst of 2^64 seeds), and three passes give 127.8 there (129.7 on the other column).
   `main.tex` l. 606 ("f/3 with three passes"), l. 1148 ("1 to 3 per pool"), l. 1241 ("The limit of three passes
   rests on these interpolated figures", with 128.3) and l. 1374 describe three. The estimator figures are no
   longer interpolated: 131.7/129.9 (one pass), 130.5/128.8 (two), 129.7/127.8 (three) [RAN by `tske-pool`,
   `params.out`; the crate's table is compared with that file by a test]. f corrupt seats burn at most f/2 pools.
2. *Stale figures.* l. 72, 137, 1130, 1178, 1258: 2015 is 2016. l. 1179: 2649 is 2652. l. 299, 1147, 1189, 1224,
   1247: the mask's standard deviation is 46.99 (variance 2208, `ETA_Y` = 4416), not 47. l. 1212, 1258, 1535: the
   one-pass figure with a chosen matrix is 129.9, not 130.2.
3. *Phases 5 to 7.* The functionals of the two ties are drawn once from the seed of phase 5, for all dealers. A
   dealer commits in phase 5, under a salt, to its t and to the projection of every pass (a hash of one leaf per
   pass); its phase-6 post and a later pass's hint open the commitment; a post that does not open it is treated as
   a missing post (the dealer is rebuilt and stays in the key). The per-dealer challenge H(seed2, dealer, t, v) is
   gone. This is the proof lane's design (report 12-22 §3) as built. A receiver's check of n dealers is 3n inner
   products with common weights, and the board check of phase 6 hashes each post once.
4. *Sizes.* Phase-5 post of a dealer +33 B; phase-6 post +97 B with two passes (salt, two leaves, a length
   byte); private traffic and release share unchanged [RAN, report 12-22b §5].
5. *Lemma label.* `lemma.out` said "64 sign candidates and 2^-2 to spare" for the constant 25.46; the crate draws
   128, so 2^-1 to spare per pass, and with two passes the per-seed bound is 2^-128 exactly. If the draft states
   a margin, it is that one.
6. *Consensus node.* What a node stores is bounded, and a seat that signs more than two votes of a kind in a
   round is counted by a stated rule (report 12-22b §2). The paper's release claims do not depend on it; the
   sentence "every distinct signed vote is kept" no longer describes the code, if the draft has it.

**Not changed, and worth one sentence if the draft claims otherwise.** The degree-test challenge of phase 2 is
still per dealer. The decryption-failure bound is a sub-Gaussian bound with a union over the 256 coefficients
(`params.py`, `tau`), not an exact convolution [READ].

## From the consensus-release paper, 22 December 2026: the per-round key layer is this paper's now

The paper "When May a Validator Release Its Share?" was written again from a blank page and no longer describes
the per-round key layer. Its Section 3 has one sentence that points here (`arlynx2026tske` in its bibliography):
the layer's construction, what is proved of it and its sizes belong to the paper where its code lives, which is
this one (`PQTR/crates/pqtr-tske/src/roundkey.rs`, with `bft.rs`). Nothing was deleted. The text that moves is in
`PQTR/papers/consensus-release/old/main-2026-12-22.tex`, Section 3.4 "A per-round key layer", with Table 3 and
row (c) of Figure 2 (`old/figures/three-rules.tex`; the paper's own figure keeps rows (a) and (b) only).

**What comes with it.**
- *Construction* (old 3.4, Setup, Layer, Opening): a seed per enumerated (height, round) under one Merkle root
  per validator; pads of 13 elements of a 20-bit field granted pairwise before the epoch; on a locked precommit,
  the degree-2f polynomial through the pads of the first 2f + 1 seats, a sealing key from its value at zero,
  corrections for the later seats, an 8-byte tag per seat, the validator's own seed of the round; opening from
  2f + 1 seeds that match their tags; the slow path after the decision; the erasures at the decision.
- *Why a seed is indexed by the round and not by the value*, and the lemma that honest precommits of one round
  agree (`history_agrees`, `CR/isabelle/coupling/Round_Key.thy`).
- *The partial proof* (old 3.4 "What is proved" and "Limits"): the layer is an instance of the vote-rule locale
  (`round_key_rule_b`, `seed_exposure_is_locked_vote`); for a losing value at most 2f seats are corrupt or have
  released their seed, at the end and in every earlier state (`losing_layers_sealed`,
  `losing_layer_below_threshold`); the sharing hides the key from fewer seats than the threshold
  (`pad_sharing_hides_secret`, `CR/isabelle/Round_Pad.thy`); one layer is secret in the random-oracle model with
  the bound 2(q_K + n q_T)/S + 2 n q_P/D beside a one-time advantage (`layer_secrecy`,
  `CR/isabelle/Round_Layer.thy`). **Not proved:** the composition with consensus. The proof lane's report of
  22 December (`CR/lanes/L4-crypthol-games/report-isa-consA-rest.rk.md`) defines one joint game and splits the
  hybrid over dealers and rounds into one-layer steps (`round_key_release_steps`); the bound of one step by
  `layer_secrecy` is not written, and the report asks for one code change (a dealer's pads of a round go when its
  layer is made). I read the head of that report only. State the result at that strength.
- *The limits* (old 3.4 "Limits"): a slot is sealed only until its outcome can no longer lose; a dealer corrupted
  before it decides holds the sealed shares itself; the three hashes are independent oracles; seeds of different
  rounds are taken as independent where the code derives them from one master secret; a validator that grants
  false pads loses only its own share of the fast path and cannot be shown to have lied; a certificate holds
  exactly 2f + 1 votes, so one wrong sealed share forces the slow path unless shares verify one by one; the
  private channel for grants is assumed; erasure is in memory.
- *The tests* (old 3.4 "Tests"): the six rounds at n = 7 with every honest validator precommitting with a layer;
  one seed per height in place of one per round opens the losing slot; the run in which the first certificate
  opens the decided slot with no release message; twelve random schedules; the 23 removed mechanisms.
- *Conformance* (`PQTR/docs/CONFORMANCE.md`): `Round_Key`'s `hstep`, `hpc`, `seed_out` and the instance's
  `exposed` are bound to `Node::layer_for`, `RoundKeys::seeds` and `RoundKeys::open` by the test
  `coupling_release`; `Round_Pad` is not bound.

**The size table has to be measured again.** The old Table 3 (and this draft's figures taken from it: 8,437
bytes for a precommit with its layer at n = 100 against 3,357 bare, 3.3 MB of pad grants per epoch of 1,024
rounds; `research/measure-layer-n100.out`, `measure-layer-n2000.out`) understates the layer: its encoded size is
larger than the table says, and a code lane is fixing the encoding. Do not carry the old numbers over. Measure
after that fix, with the share of this paper inside the layer, and give the commit.

**Sentences of this draft that now point the wrong way** (`main.tex`; not edited by this note): in "Release rule",
"That paper also builds a hash-based second key layer per round, under which the share can ride on the precommit
after all. The layer runs in the same code base and was measured with the shares of this paper"; the subsection
"A share inside the precommit" ("The companion paper seals the share under a second, hash-based key"); and
"The round-key layer" among the limits. The construction is to be stated here, and the citation of
`arlynx2026when` kept for what that paper still shows: the six rounds, the two rules, and why a sender-named
share cannot ride on a precommit without such a layer. The bibliography entry `arlynx2026when` has that paper's
new subtitle ("Threshold key release on the outcome of BFT consensus").

## The per-round layer's sizes, corrected (22 December 2026, code lane `tske-finish`)

The sizes this paper's text and the earlier draft of paper 1 quote for the layer cannot be reproduced and were too small. `Layer::wire_len` counted correction limbs at 20 bits and list lengths in 2 and 4 bytes; since `0f19a09` the encoding a vote signs (`Layer::encode`) writes each limb in 4 bytes and each length in 8, and that encoding is the only one the crate has. The two measurements assert that the two agree and panicked. `wire_len` is now the length of `encode` (test `a_layers_wire_length_is_the_length_of_its_encoding`), and the measurements are re-run: `crates/pqtr-tske/research/measure-layer-n100.out`, `-n2000.out`. [RAN] Two errors of the measurement itself are corrected with it: the sealed share carries the 32-byte salt of its leaf, and its Merkle path in a 64-slot pool has 13 siblings (64 × 128 leaves), not 6. Account: `docs/reports/pqtr-tske.md`, top section, §5.

Epoch of 1,024 enumerated rounds, ML-DSA-65 signatures, one slot share of this paper's scheme (3,050 B with its path and salt).

| bytes | n = 100 | n = 2000 | was |
|---|---|---|---|
| Seed and Merkle path | 364 | 364 | 357 |
| Corrections, 52 per seat past 2f+1, and 8 | 1,724 | 34,692 | 1,075; 21,680 ("32.5 per seat") |
| Tags, 8 per seat, and 8 | 808 | 16,008 | 802; 16,002 |
| Round-key part of a precommit | 2,896 | 51,064 | 2,234; 38,039 |
| Precommit with layer | 9,359 | 57,527 | 8,437; 44,242 |
| Bare precommit | 3,357 | 3,357 | 3,357 |
| Bare precommit plus signed release | 9,781 | 9,781 | 9,525 |
| Pad grants sent per validator per epoch | 3.3 MB | 66.5 MB | the same |

What a sentence may say now. [INFERRED from the table]
- The cost per validator per epoch, the pad grants, is unchanged: 32.5 B per pair and enumerated round (13 limbs of 20 bits, sent once, in no vote), 3.3 MB at n = 100 and 66.5 MB at n = 2000.
- At n = 100 a precommit with its layer is 9,359 B against 3,357 B bare, and still smaller than a bare precommit followed by a signed release (by 422 B, not 1,088).
- The two are equal near n = 115, not 155.
- At n = 2000 a precommit with its layer is about 17 times a bare one, not 13.
- "32.5 per seat past 2f+1" is no longer the size of a correction on a vote: it is 52 B (13 limbs of 4 bytes). 32.5 B remains the size of a pad in a grant.
- The sealed share is 3,050 B (2,794 was without the salt and with a path of 6).

Lines that quote the old figures: `papers/tske/main.tex`, the paragraph "Release after the decision costs one message…" ("a precommit at n = 100 is 8,437 bytes against 3,357 bytes bare"); the row "per-round layer figures (8,437 and 3,357 B; 3.3 MB)" of this paper's claims table; `papers/consensus-release/old/main-2026-12-22.tex`, Table 3 with its caption and the paragraph "Cost" after it; `docs/reports/pqtr-roundkey.md` §0 item 5 and §7.

## The per-round layer and curious seats: verdict (lane `consA-rest`, 22 December 2026)

Asked: is the rewrite's sentence true (Section 7, "With the layer on, the collusion threshold is f again", and
Appendix B.1, "Curious seats do not fit beside them", both marked argued)? Checked against
`crates/pqtr-tske/src/roundkey.rs` (read: the module text, `threshold_of(f) = 2f + 1`, `RoundSetup::pad`,
`RoundBook::layer`, `RoundKeys::open_with_pads`) and the theories `Round_Key`, `Round_Layer`, `Round_Joint`.

**Verdict: true, and the exact statement is sharper than the sentence.** A *curious* seat follows the protocol
and hands the adversary everything it holds. With the layer on, a slot that loses is sealed against a coalition
of f seats and against no coalition of f + 1, whatever mix of Byzantine and curious seats it is (at most f of
them Byzantine, so that consensus holds). Against f Byzantine seats the layer therefore tolerates **zero**
curious seats, not f. Release after the decision, with the layer off, keeps the paper's 2f.

Why. Let b seats be Byzantine and c curious, and let h be the number of other validators that send a non-nil
precommit for a block B in one round ρ.
- A sealing key of round ρ needs 2f + 1 seeds of round ρ (`threshold_of`). The coalition holds its own b + c
  seeds of every round from set-up (a seat derives all its seeds from one master; `RoundSeeds`). Each of the h
  precommits carries its sender's seed of ρ, opened against the commitment. So the layers of round ρ open when
  b + c + h ≥ 2f + 1.
- Each opened layer holds its dealer's share of the slot of B. With the coalition's own b + c shares that is
  b + c + h shares of a key shared at degree 2f: the same condition gives the slot key.
- A block that loses can have h = f in one round and no more (`losing_layers_sealed`: with f + 1 honest
  precommits in a round the block is the only one that can still be decided). Curious seats count as honest for
  that bound. So a losing slot can be read iff b + c + f ≥ 2f + 1, that is b + c ≥ f + 1.
- The schedule exists: a round in which exactly f validators outside the coalition see the block's 2f + 1
  prevotes before their timeout and the others precommit nil, then a later round that decides another block
  (the six-round relocking run has it in every round of the losing block). Before GST the adversary chooses who
  sees what; with b = 0 it needs the network to do so.
- The rewrite's sentence is the case c = f: one precommit outside the coalition is then enough (f + f + 1), and
  no special schedule is needed.

**The attack as a lemma** (theory `Round_Curious`, session `Consensus_Coupling`; built under the session's own name, 22 December 07:27, with `Round_Slot`):

```isabelle
theorem losing_layer_with_curious:
  assumes "execution.reach hinit (hstep f) x" "dec (ps (fst x) q) = Some (r', w)" "(i, r, v) ∈ snd x" "v ≠ w"
  shows "card (kn f x r ∪ Cu) ≤ 2 * f + card Cu"

theorem one_curious_seat_reaches_the_threshold:
  "∃x :: bool tstate × (nat × nat × bool) set. execution.reach hinit (hstep 1) x
     ∧ card (corr (fst x)) = 1
     ∧ (∃q r. q < 4 ∧ q ∉ corr (fst x) ∧ dec (ps (fst x) q) = Some (r, True))
     ∧ (0, 0, False) ∈ snd x
     ∧ card (kn 1 x 0) = 2
     ∧ (∀c. c ∉ kn 1 x 0 ⟶ card (insert c (kn 1 x 0)) = 2 * 1 + 1)"
```

`kn f x r` is the set of seats whose seed of round r the adversary holds in state x (corrupted, or sent a
non-nil precommit of round r while honest; theory `Round_Slot`). The second theorem is the six-round execution
of `Tendermint_Model` with f = 1: an honest party decides True, seat 0 has sent a layer for False in round 0,
exactly two seats are known for round 0, and any third seat brings the count to the threshold 3. The first says
the count is 2f + c at most. A Rust test of the same thing was requested from the lane that holds
`tests_roundkey.rs` (a curious seat's round seed beside the corrupt seats' opens the losing block's layers of
the six-round run); see the lane report for whether it landed.

**The model.** None of `Round_Key`, `Round_Layer`, `Round_Joint` has a curious seat: the adversary's seats are
`corr`, at most f. Their statements are for c = 0 and do not contradict the verdict. In `Round_Layer` a curious
seat is a member of the known set K0; `layer_secrecy` then still holds as stated, but its opening oracle
refuses at the threshold, and `losing_layer_below_threshold`, which says the refusal is never met, is false with
one more known seat. In `Round_Joint` the step `gate` rests on `lost_not_crossed`, false in the same way.

**Can a change to the layer restore 2f? Not at n = 3f + 1 with a release that costs no message.**
- *Pads shared at degree 2f.* The sealing key already is a degree-2f sharing over the seats (the polynomial
  through the first 2f + 1 pads, corrections for the rest). The degree is not what fails; the count is.
- *Seeds that a single seat cannot derive.* A curious seat that has seen a block's prevotes can compute whatever
  a precommitting validator would put in its vote, since it follows the same program on the same inputs. So in
  the round in which f validators precommit a block that loses, b + c + f seats' contributions are in the
  adversary's hands, however a contribution is derived.
- *The count is forced.* For the certificate alone to open the slot, the 2f + 1 contributions of its voters
  must suffice, so the threshold T is at most 2f + 1. For a losing block to stay sealed, b + c + f < T. Hence
  b + c ≤ f. This is the companion paper's rule (the key reconstructs from exactly 2f + 1 shares, and 2f are
  exposed for a losing block) read with curious seats added.
- *What does restore it.* (i) More seats per fault: with n seats, quorum n − f and both thresholds n − f, a
  losing block has at most f precommits outside the coalition in a round, and the condition
  f + c + f < n − f gives c ≤ n − 3f − 1. For c = f that is n ≥ 4f + 1 (quorum and degree 3f + 1 and 3f):
  the layer keeps 2f collusion at the price of tolerating fewer than n/4 Byzantine seats instead of n/3; the
  key generation and the release would have to be redone at degree 3f. Not built, not proved. (ii) At
  n = 3f + 1: leave the layer off for slots that need the 2f bound and release after the decision, one message
  later, which is what Section 6 proves. A layer threshold above 2f + 1 needs seeds from validators outside
  the certificate, which is a release after the decision under another name.

**What the paper may say.** "With the layer on, a slot that loses is sealed against f colluding seats and not
against f + 1: f Byzantine seats and one seat that leaks its seeds read it in an execution in which f honest
validators precommit the losing block in one round (machine-checked for f = 1 as a count of seeds,
`one_curious_seat_reaches_the_threshold`; the bound 2f + c is `losing_layer_with_curious`), and with f leaking
seats one honest precommit suffices. No hash-only layer whose certificate opens the slot does better at
n = 3f + 1; with n ≥ 4f + 1 and thresholds n − f it would keep 2f." The word "argued" can go for the count; it
stays for the n ≥ 4f + 1 variant, which is arithmetic on the same count and not a construction.

**Where `Round_Joint` lives, and what the paper can now cite** (rewritten 22 December 14:55; the earlier text
of this paragraph ended in a garbled line). Session `Consensus_Release_A` of `CR/isabelle/ROOT` (it names
`Consensus_Coupling` in a `sessions` line): `Round_Joint.thy`, `Round_Joint_Instance.thy`, `Round_Joint_Step.thy`,
`Round_Joint_Sim.thy`, `Round_Joint_Release.thy`, `Round_Joint_Release_Instance.thy`. Session
`Consensus_Coupling`: `coupling/Round_Slot.thy`, `coupling/Round_Curious.thy`. Both sessions were built under
their own names on 22 December 14:52 (`Finished Consensus_Release_A (0:02:59 …)`, 65 theories; `Finished
Consensus_Coupling (0:00:45 …)`, 9 theories); the files are in `CR/isabelle/`, which is not committed.

**The composed statement now exists.** The rewrite's Appendix B.1 says "No theorem says that the key of a losing
slot stays sealed with the layer on … the step that replaces one layer's payload is not proved. It also needs
a rule the code does not have". Both are done:
- The rule is in the code (pqtr `1761ca8`): `RoundBook::layer` destroys the round's granted pads, its stand-in
  seed and its seed when it has made the layer; a second layer for a round is `None`. Tests `tests_roundkey` 18
  passed; the rule's 11 mutation entries killed. The erasure paragraph of B.1 should say "when it sends its
  layer of the round", not "at decision", for the pads.
- `Round_Joint_Release.round_key_release_bound` (machine-checked, for that rule; the three hashes are random
  oracles): in the joint game (the adversary drives the consensus, corrupts up to f seats at any time, queries
  the hashes from the first step, sees every honest layer of every enumerated round as the code builds it, and
  is challenged on a value once another value is decided), the advantage against the key of the losing value
  is at most, for each (round, dealer), two one-time advantages against the payload sealing, plus (number of
  dealers × rounds) × (4(q_K + n q_T)/|F|^13 + 4 n q_P/2^256), plus the term of the inner release statement for
  the slot keys (`coupled_secure_unchecked`: any KEM with a sharing that meets `threshold_release` at degree
  d ≥ f). `layer_step_bound` is the one-layer step; `gate`, `dummy_is_inner`, `lost_not_crossed` the earlier ones.
- Its limits, to keep in the paper: f corrupted seats and no curious seat (the verdict above); the challenged
  value is fixed before the run; the inner term is the plain statement, not the random-oracle one, and the
  inner key is abstract, so TSKE's own release theorem has to supply `threshold_release`; seeds of different
  rounds are independent in the model; every seat not corrupted at the start granted its true pads (the
  stand-in pad for a missing grant is in `layer_secrecy` only); classical queries; the query counts are per
  layer. The conformance test `coupling_release` was not run after `1761ca8`.

## From the migration lane, 22 December 2026: TSKE on the shared harness and the authentication layer

Lane `migrate`; the code is on branch `migrate` (0c7e5ec) until it lands on `dev`; the account is
`docs/reports/migrate-2026-12-22.md`. What changed for the paper, and what it must now say:

- **Consensus is `crates/pqtr-bft`**, not the crate's own node. The rules the paper states about
  Tendermint are pqtr-bft's (Algorithm 1 rule for rule; every vote on record; a RATIFY per
  validator and height). "A node keeps at most …" statements about the old `bft.rs` (rows B2 to
  B7 of the input audit) no longer describe this code.
- **A release is a share inside the validator's RATIFY**, signed by it, sent after the validator's
  own decision, and bound to the digest of the chain the RATIFY states, not to a block and a
  commit certificate. Reason: two honest nodes can decide one block on different sets of 2f + 1
  precommits, so a binding to "the" certificate differed between honest nodes; the chain digest
  does not. Every sentence of the form "the release names the decided block and the digest of its
  certificate" must change.
- **Evidence**, as built (`src/evidence.rs`): `OtherChain` (a RATIFY carrying a share that states
  another digest than a quorum certificate of its height), `NotRealised` (a share of a slot the
  block at its height on the RATIFY's own chain does not realise, with the path that shows that
  block), `EarlyRelease` (a share in a RATIFY of a lower height than its slot's; it convicts on
  the RATIFY alone), `BadRelease`, `WrongLayer`; double votes are the harness's. The machine-checked
  `losing_release_never_names_honest` is about the old LosingRelease over (block, certificate). The
  case it covered, a release naming a block that is not decided, is now `OtherChain`, whose
  soundness rests on the same condition (at most F faulty power: a quorum certificate states the
  decided chain). The proof lane should restate it over RATIFYs or the paper must say it covers
  the old binding only.
- **The old early-release rule has no counterpart.** "A release carried by a decided block at or
  below its slot's height" cannot happen: a block records RATIFYs of decided heights only, so a
  RATIFY of height h is on record in block h + 1 at the earliest. A RATIFY of the slot's own
  height signed before the decision is invisible to every rule, as the old unsigned-early case
  was; one of a lower height convicts.
- **When a slot opens.** On the slow path a node opens a slot from the RATIFYs that block h + 1
  records: one height after the decision, by the same record for parties and judges. A node that
  decided on a commit whose layers did not suffice reads the deciding precommits on record as well
  (two honest nodes can differ here; the random schedules found it).
- **Generation posts carry no signature.** A post is a broadcast leaf of its seat's transcript of
  the round, the root rides in the seat's RATIFY, and the board reads a post when it opens under
  the statement block h + 1 records; one phase per height. Every post, public key and key share is
  the bytes it was (the pinned generation digest is unchanged).
- **Numbers** (exact, per validator per pool): at n = 100, 1.32 MB of signatures read become
  12.8 kB of roots and 3.6 kB of openings; at n = 2000, 26.47 MB become 256 kB and 72 kB. A release
  is 2,889 B inside a RATIFY at n = 100 (2,857 B with one slot) instead of 2,955 B and a 3,309 B
  signature. The precommit around a round-key layer is pqtr-bft's, 47 B longer than before
  (9,406 B with one share at n = 100). Running consensus for the eight generation heights costs
  each validator 16.4 MB at n = 100 (blocks, votes, RATIFYs), against 2.6 MB of board; that is the
  chain's cost, paid once by whatever runs on those heights.
