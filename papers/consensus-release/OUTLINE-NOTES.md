# Paper 1: claims, evidence, pending

Draft v0.1.0 of "When May a Validator Release Its Share?" (`main.tex`, `refs.bib`, `main.pdf`), written 21 December 2026
and revised the same night after the second Isabelle audit and the landing of the packed protocol (see "Revision 2" below;
where that section and an older row disagree, the section is current).
This file lists every claim in the draft with where its evidence is, then everything still pending. It is a working
note for going through the draft, not part of the paper.

Roots used below:
- `CR/` = the consensus-release research directory: `docs/papers/consensus-release/` in the dregg-winter-workshop repository.
- `PQTR/` = this repository.
- `mirror` = the local IACR ePrint mirror; `paperbin` = the local paper library.

Tags: **RAN** a script, test or build produced it. **PROVED** an Isabelle theorem of that name exists in the sessions (I
grepped every name cited in the paper against the `.thy` files on 21 Dec; I did not rebuild the sessions). **READ-ME** I read
the primary source for this draft. **READ-LANE** a research lane read it and I rely on its report. **ARGUED** reasoning
only. **MEMORY** from my own recall, not checked against a source in this session.

## Revision 2 (after `a6daaa5`)

Inputs: `CR/lanes/L4-crypthol-games/audit/audit-3.md` (cold audit of the ROM, key-generation and adaptive statements and of
the paper at `a6daaa5`: P0 0, P1 3, P2 10) and `PQTR/docs/reports/pqtr-mpc-pk.md` (packed protocol built and measured).
Table numbers below are the revised paper's: 1 six rounds, 2 search, 3 protocols, 4 sessions, 5 chain, 6 unpacked traffic,
7 packed traffic. The audit calls the chain table "Table 2".

### Audit corrections made

| Audit item | Change in the paper |
|---|---|
| P1-2, line 121 | Contribution (ii) now says "exact given every square that the key-generation protocol opens" and lists what else is opened and not covered (blinded check values, coins, a discarded batch). |
| P1-1, lines 655–659 | §4.5 now says the per-party rule "erase on seeing finality, then post" does **not** give the theorem's hypothesis, and states a synchrony bound Δ as an explicit assumption: once the first honest party observes the check round final, every honest party observes it and erases within Δ; nobody posts a share of t̂ until Δ after its own observation. Says the bound is assumed, adds Δ per session, and is not implemented. The test is described as checking the lockstep driver, and the code's adversary as static. |
| P2-6, chain table row 6 | Row now lists: all honest parties erased before any t̂ share is visible; passive before the opening; pre-opening corruption yields shares of x only; no abort or retry; x uniform nonzero by assumption; all sessions open before any release. Caption says step 6 is not joined to the consensus game or the oracle. |
| P2-4, lines 501–503 | Now "when both its hash G and its PRF are replaced": ρ from a separate public distribution per slot; the distinguishing terms absorb the distance between the beacon-derived ρ and FIPS 203's; small only if that ρ is near uniform; beacon bootstrap biasable by withholding and unmodelled. |
| P2-7, line 66 | Abstract: "proves the consensus side of both rules ... composes one of them, release after decision, ... into one bound". §3.5's novelty sentence now says "machine-checked consensus statements for both rules". |
| P2-3 | Abstract: "a KEM with the shape of uniform-z ML-KEM key generation ... its ML-KEM algorithms are abstract functions". §4.4 first caveat: the ML-KEM-768 shape is instantiated only for the §4.2 statements; no instance of the random-oracle or Tendermint locales at that shape exists; existing instances are one-bit toys. |
| P2-8, lines 690–694 | Trust paragraph rewritten: two internal audits, what the second found, which two of its three P1s are corrected here and that the third (no composed statement) stands; both audits by AI agents within the project. The single-revision build is described as queued by the second audit and not completed. |
| P2-5 | §4.5 limitations: "five ways" now, adding that all sessions finish and open before the release game starts (pools interleaved with releases are not covered). |
| P1-3 | Already disclosed; no new text beyond the table caption and the trust paragraph. |
| P2-1, P2-2 | No change (audit: accurate as written). |

Also added to §4.5: one sentence that theories for aborts, an active adversary under a hypothesis on the checks, more
pre-opening state and row selection are being written, are unaudited, and that the paper claims nothing from them
(`CR/isabelle/mpc_active/`, audit-3 §5). No report from that lane existed when I finished.

Not changed although the audit mentions it: `Coupled_ROM.thy` stale scope text (P2-9) and the lemma name in P2-10 are
theory edits for the Isabelle lane, not paper edits.

### Packed protocol (new §5.6, §6.3, Table 7, abstract, intro (iii), §8 "Measurement")

Every packed figure is from `PQTR/docs/reports/pqtr-mpc-pk.md` (tagged RAN there). **I did not re-run any of them**: the
`crates/pqtr-mpc` tree had uncommitted edits (`packed.rs`, `protocol.rs`, `tests_packed.rs`) both times I looked, so a run of
mine would not have been at a commit. The report itself still had unfilled placeholders (mutation table, commit list, a
3,840-key column) when I read it. The paper says the figures "come from the packed protocol's own measurement report",
"were not independently repeated", and that "the code was still changing".

| Claim | Evidence (sections of `pqtr-mpc-pk.md`) |
|---|---|
| Widths (12, 8) at n = 100 and (192, 128) at n = 2000; 22 rounds against 7 | §0 item 1, §1.1 |
| Degree-2f rule; forged unpacked check on packed rows 20/20 at w ≥ 2, 0/20 at w = 1 | `pqtr-mpc-improve.md` §5.1; packing study §1 |
| Three-level compressed square check through level kings; re-randomisation; one storage check; committed opening with fingerprint and chain fallback; no padding slots | §1.1, §1.2, §1.3 items 1–5 |
| Release by Guruswami–Sudan list decoding with the key check as selector; needs (m − f)² > m·D_s; 95 of 100 and 1,891 of 2,000 | §0 item 2, §5.4 (the two thresholds are INFERRED there from the inequality; tested at n = 16) |
| Two defects in the unpacked protocol found by the packed tests (late-delivered committed message; attribution with few honest votes, hence "named only when 2f votes agree") | §3.3 items 1–2 |
| Two defects in the packed protocol (privacy 0 after exclusions; refresh destroying keys) | §3.3 items 3–4 |
| Nothing proved; Theorem 8 does not cover the packed session; mutation runs not reported | §7 item 1; §2.3 last line; the ⟨MUTTABLE⟩ placeholder |
| Table 7 rows | §0 table, §5.1, §5.2, §5.3 (192- and 1,536-key columns). The n = 16 row's "other posts" is my subtraction. |
| Bodies 3.9 kB measured against 3.7 kB modelled at n = 100, 96 keys; packing does not pay at n = 16 | §5.1, §5.2 |
| Per-session transport: 33.5 / 22.5 kB (n = 100) and 717 / 20 kB (n = 2000) sent; 2.25 MB and 39.9 MB of signed roots downloaded | §6 table |
| Storage triples 195 of 456 B per key at n = 2000, 1,536 keys, against 10 in the model; largest sender 13.7 kB per key | §5.3 |
| 215 s / 6.7 GB and 378 s / 11.7 GB, about 1.7 cores; release 14–29 ms and 3.6 s with f wrong votes; dispute 33.2 kB per validator per key | §5.3, §5.4, §5.1 |
| 66 tests; crate about 10,000 lines | §0 item 5 and `grep -c '#[test]'` (66) / `wc -l` (9,995) on the working tree at 22:35, which was dirty |

Unpacked figures (Table 6) are unchanged and still mine, at `7718848`. The working-tree `docs/MPC_BENCH.md` now shows the
same unpacked numbers (30,686 / 21,399 / 67,405 / 26,784), so the stale-doc note in "Measurements" below is resolved once
that file is committed.

## Title, style, build

- Title is new ("When May a Validator Release Its Share?"); the working title became the subtitle's first clause. Open to change.
- Style follows the dark-coordination preprint v0.3.0: two-column letter, newtx fonts, pdfTeX + hyperref, same title block
  and affiliation line, limits in the abstract, a "Reproducibility and disclosure" paragraph. 15 pages after revision 2.
- References are numbered in order of first citation, as in that preprint. `abbrvunsrt.bst` is the standard `abbrv.bst`
  with its `SORT` line removed.
- Build: `latexmk -pdf main.tex` in this directory (TeX Live 2022, pdfTeX).

## Section 1–2 (introduction, setting)

| Claim | Evidence |
|---|---|
| Four-validator opening example: one corrupt validator, six rounds, all four shares, nothing slashable, two honest validators later precommit the winner | f = 1 case of `CR/lanes/L19-timing-bribery/scripts/tendermint_six_rounds.py` (RAN by L19; READ-ME the script). Groups G0, G1 precommit w in round 5; G2 does not. |
| Deployed quorum-release systems use pairings (tlock, FairyRing, TrX) | READ-LANE `CR/lanes/L16-landscape/report.md` §4, §11, §19 |
| drand documentation: no widespread quantum-resistant threshold IBE | READ-LANE L16 §19 quotes the timelock doc ("Currently, no widespread quantum-resistant schemes exist for threshold identity-based encryption"), accessed 2026-12-20. I did not re-fetch the page. |
| Three motivating uses (sealed bids, fallback, last-round MPC messages) | `CR/OUTLINE.md` "Applications". Stated as motivation; "None of these is built here." |
| Share size 1,152 B; z = H(ek, ŝ); secret is 768 coefficients mod 3329 | READ-ME `PQTR/crates/pqtr-mpc/src/release.rs` (`derive_z`, `parse_share`); `PQTR/docs/MPC_BENCH.md` |
| Exposure condition f + E < k; k ≤ 2f+1 for honest-only opening | L19 report notation paragraph (ARGUED; elementary) |
| ML-KEM-768 SHAKE256 input lengths 33 and 1,120 bytes (used in §4.4) | MEMORY of FIPS 203 (PRF input 32+1; J input 32+1088). The chain lane also had it from memory. **Check against the FIPS 203 text.** |

## Section 3 (timing and binding)

| Claim | Evidence |
|---|---|
| Tendermint guards, line numbers 22–33, 36–43, 49 | READ-LANE L12 §1.3 and L19 §1 (both read arXiv 1807.04938 Alg. 1); modelled in `CR/isabelle/coupling/Tendermint_Model.thy`. I did not re-read the arXiv paper. |
| Table 1 (six rounds) | READ-ME `tendermint_six_rounds.py` lines 77–82 and the guard assertions; RAN by L19 (`.out`: "n=100 f=33: decided=w; honest that precommitted u: 67 of 67; ... max honest u-precommits in one round: 33") |
| Table 2 (search and replay) | `CR/lanes/L19-timing-bribery/report.md` §1 table (RAN `tendermint_search.py`: f=1 at 4/6/8 rounds: 2/3/3 exposed, 1 per round; f=2 at 5 rounds: 4, 2 per round; f=2 7 rounds did not finish in 600 s). Replay rows f = 33 and 666 from the `.out`. The "1,333 of 1,333" entry is 2f+1 at f = 666 from the script's assertion `len(exposed) == 2f+1`; I did not re-read that line of the `.out`. |
| Four rounds expose 2f (the first execution) | `CR/lanes/L12-full-quorum/report.md` §1.3 (RAN `tendermint_exposure.py`) |
| 60-event f = 1 execution checked in Isabelle under strict timeouts | PROVED `six_some`, `round_free_binding_exposes_all`, `round_free_binding_not_locking` (`Tendermint_Model.thy`); `CR/lanes/L4-crypthol-games/report-isa-coupling.md` §2.5 |
| Evidence rule "two outcomes at one height" would slash honest validators; height-only keys have a milder problem | L12 §1.3 consequences (ARGUED) |
| Open: network-only adversary | L19 §1 "What does not follow", §7 |
| Proposition 1 (locking) and proof sketch | PROVED `tm_locking` for every f; the four-step sketch is `report-isa-coupling.md` §2.3 |
| Count over currently honest validators | `report-isa-coupling.md` §2.3 "Why the count is over currently honest parties" |
| E(h, r, v) ≤ f attained; safe at exactly k = 2f+1 | L19 §1 (search column), §2 table row 2 (ARGUED + RAN) |
| The five-condition rule | L19 §2.1 (ARGUED, generalising Xiang et al. Def. 4 / Alg. 2) |
| CometBFT vote extension of h+1; REJECT discards the precommit | READ-LANE L12 §1.3 (ABCI++ spec). Not re-read. |
| "Sealed" under rule (b) opens before any decision | `report-isa-coupling.md` §2.3 "What rule (b) does not give"; `PQTR/docs/reports/pqtr-roundkey.md` §0 item 8 |
| Second key layer: built, 7-validator harness, six rounds leave 2 shares, per-height seed opens; 3.3 MB per validator per 1,024 rounds at n = 100; no proof | `PQTR/docs/reports/pqtr-roundkey.md` §0 items 2, 3, 6, 10 (RAN there). BBNRS §6 as the source of the two-layer idea: READ-LANE same report §4. |
| Table 3 rows, Tendermint | checked/replayed as above; prevote row: L19 §2 ("RAN search, prevote sets") |
| Table 3 rows, AptosBFT | L19 §2 rows 5–7 (`aptosbft_exposure.py` RAN for the round-free row and for "attains f"; the rest ARGUED from `safety_rules_2chain.rs` as read by L19) |
| Table 3 rows, HotStuff-2, Alpenglow | L19 §2 (ARGUED from ePrint 2023/397 and the Alpenglow v1.2 white paper as read by L19). The paper says these "should be read as conjectures". MonadBFT and Cadence rows of L19 are left out of the table. |
| Xiang et al.: Alg. 2, Thm 1, Def. 4, "or can be easily adapted", the Ferveo remark | READ-ME arXiv 2407.12172v3 (fetched from arXiv for this draft): Def. 4 p. 6, examples paragraph, §4, Thm 1, §7 related work; ref. [17] is Ferveo |
| Ferveo puts shares in the vote | READ-ME paperbin Ferveo text, protocol box ("Vj includes all Di,j in its vote for block B") |
| BBNRS §7.1: Commit Inclusion Condition, "applies to Tendermint", block hash as context | READ-ME mirror 2025/279 (first version) §7.1.1–7.1.2 |
| BBNRS revision of September 2025 says nothing about rounds | READ-LANE `pqtr-roundkey.md` §4 (it read §7.1 of the revision from a web archive capture). **I did not read the revision.** ASIACRYPT 2025 status is also from that report. |
| A re-proposed Tendermint block keeps its hash | MEMORY of the CometBFT header (no round field). **Worth one line of confirmation from the CometBFT spec.** |
| TrX: optimistic release with the final vote, cites Xiang et al., one context per block | READ-ME mirror 2025/2032 (lines on fast-path decryption, context per block) |
| AIP-144 requires no combining across rounds; title "Encrypted Mempool" | READ-LANE L19 §2 notes (quote); title from a web search for this draft |
| Aptos deployed: share broadcast after ordering; mainnet secrecy 1/2, reconstruction 2/3 | READ-LANE L19 §0 item 3, §3 (`secret_share_manager.rs`, mainnet JSON fetched 2026-12-21) |
| FairyRing: per-height shares in vote extensions | READ-LANE L16 §4 and the L2 report. Timing not analysed. |
| Novelty sentence ("to our knowledge ...") | Limited to what the lanes and I read. Xiang et al. name the error class without an execution; BBNRS do not discuss rounds. **A reader of the Tendermint literature should check this sentence.** |

## Section 4 (machine-checked security)

Theories: `CR/isabelle/threshold_mlkem/` (11 theories, 4,569 lines), `CR/isabelle/coupling/` (6, 2,438), `CR/isabelle/mpc_adaptive/` (5, 2,213). Line counts by `wc -l` on 21 Dec at about 20:30. Reports: `CR/lanes/L4-crypthol-games/report-tmlkem.md`, `report-tmlkem-2.md`, `report-isa-wire.md`, `report-isa-coupling.md`, `report-isa-chain.md`, `report-isa-adaptive.md`; audit `CR/lanes/L4-crypthol-games/audit/audit.md`.

| Claim | Evidence |
|---|---|
| Release game queries and the budget of d openings | `audit.md` §2 table; `report-tmlkem.md` §4 |
| Theorem 2: Adv_rel = M · Adv_cca(R(A)), no assumption on the KEM | PROVED `release_exact`, `gf3329_release_secure`; audit §0, §3 ("the proof gives equality") |
| Why guessing and not a hybrid; reduction never holds the guessed secret; lazy sampling exact; adaptive corruption free | `report-tmlkem.md` §0 item 1, §4; `report-tmlkem-2.md` §1–2; audit §3 |
| Shamir privacy from root counting; field constructed; 3329 prime in the kernel | PROVED `shamir_shares_uniform`; `report-tmlkem-2.md` §3–4; `report-tmlkem.md` §1 |
| Audit: budget is the first of two limiting findings; ideal key generation the second | audit §7 P1-1, P1-2 |
| Lemma 3 and the i.i.d. extension; 6,144 bits, 1,536 CBD_2 coefficients | PROVED `square_and_bit`, `squares_and_bits`, `mpc_keygen_exact`, `mlkem768_secret_and_error_exact`; audit §4 |
| Theorem 4 (pool exact; release theorem with all squares in the view) | PROVED `mpc_pool_exact`, `mpc_release_secure`; `report-isa-wire.md` §6 |
| mk abstract; ρ a public independent draw; seeded step with two explicit distinguishers | `report-isa-wire.md` §6 scope list, §7 6a (PROVED `seeded_keygen_step`) |
| Abstract consensus locales, agreement over decisions taken while honest, rule (a) and (b) exposure theorems | PROVED `undecided_sealed`, `conflicting_decision_seals`, `locked_vote_exposure`; `report-isa-coupling.md` §2.1–2.3 |
| Tendermint model: events, guards modelled, abstractions, two timeout modes | `report-isa-coupling.md` §2.4 |
| Theorem 5 | PROVED `tm_agreement`, `tm_locking`; ten-clause invariant per the report |
| Model is an instance of both locales for every f | PROVED `tm_release_after_decision`, `tm_release_on_locked_vote` (names from the report; the first two I grepped, these two I did not) |
| Theorem 6 (counterexample, f = 1) | PROVED `round_free_binding_exposes_all`; READ-ME its statement in the theory |
| Coupled game equals release game; two forms; rule (b) only "once decided otherwise" with d = 2f | PROVED `prot_game_is_release_game`, `sealed_while_undecided`, `sealed_once_decided_otherwise` (both locales); `report-isa-coupling.md` §2.6 |
| Derived-z method (averaging over a random function; three new facts) | `report-isa-chain.md` §2 |
| Theorem 7 and the shape of the bound | PROVED `tendermint_sealed_while_undecided`, `tendermint_sealed_once_decided_otherwise`; READ-ME the definition of `rom_bound` in `ROM_Release.thy` (IND-CCA term + 2 distinguishing terms + 2 × (key-recovery + non-termination)) |
| Caveats: abstract KEM; key recovery unbounded and includes key collisions across slots; ν = 0 only at release level; H independent by modelling; terms measured with ideal randomness; finite ek type; rule (b) not lifted | `report-isa-chain.md` §5 items 2–7 |
| SHAKE256 tag and lengths 13 + 1,184 + 1,152 | READ-ME `release.rs` `derive_z`; lengths as in `report-isa-chain.md` §5.4 |
| Theorem 8 (adaptive, perfect simulation, core session) | PROVED `real_is_ideal`, `core_real_is_ideal`, `adaptive_keygen_secure`; `report-isa-adaptive.md` §0, §3 |
| Not composed with the consensus model or the oracle | `report-isa-adaptive.md` §3 (it composes with `release_game` / `leak_game`). ARGUED from that; no statement in the theories says otherwise. |
| Ordering condition on erasure and the failing schedule | `report-isa-adaptive.md` §1 (E1) |
| Implementation now erases in that order | RAN/READ-ME: PQTR commit `f06459b`, test `every_honest_party_has_erased_before_any_share_of_t_hat_is_visible` (I read the test and `Party::erase`; I did not run the test) |
| Four gaps of the adaptive model | `report-isa-adaptive.md` §0 "What this does not yet cover", §5 |
| Dispute theorems and the relay defect found by stating the hypothesis | PROVED `honest_never_blamed`, `disputed_pair_has_corrupt`, `failed_check_names_someone`, `unverified_relay_blames_honest`; `report-isa-coupling.md` §3 |
| Instances with an insecure toy KEM | `report-isa-wire.md` §3; `report-isa-chain.md` (`toy_rr`, `toy_tm`); `report-isa-adaptive.md` (`toy_core`) |
| Audit: no error in the release theorem; two limits and eight smaller points, seven addressed | audit §7 (P0 none; P1-1, P1-2; P2-1…P2-8); `report-isa-wire.md` §9 (P2-1…7 closed, P2-8 unchanged) |
| No independent reader for §4.2–4.5 statements beyond the squares lemma | `report-isa-wire.md` §0 last bullet; `report-isa-chain.md` §0; the audit predates them |
| Last two additions built under temporary session names | `report-isa-chain.md` §0; `report-isa-adaptive.md` §6 |
| Build times 48, 17, 10 s; Tendermint theory about one minute of CPU | `report-isa-chain.md` §0 (48 s, 17 s), `report-isa-adaptive.md` §6 (10 s, on top of a 29 s base copy), `report-isa-coupling.md` §1 (66 s cumulated for `Tendermint_Model`) |

Per ember's standing note (no axiom rituals), the paper says once that the cited statements are proved in full and does not narrate oracle checks.

## Section 5 (key generation)

Code: `PQTR/crates/pqtr-mpc`. Reports: `PQTR/docs/reports/pqtr-mpc-fix.md`, `pqtr-mpc-improve.md`; audit `CR/lanes/L21-tmlkem-audit/audit.md`; prior-art reading `CR/lanes/L9-mlkem-dkg/report.md`; packing study `CR/lanes/packing-study/report.md`.

| Claim | Evidence |
|---|---|
| Square-root bit trick and its origin; Rotaru et al. (BGV, dishonest majority); Bootland et al. (robust honest majority) | READ-LANE L9 §1.1 (read 2019/1300 in full; 2025/699 §§1–2.3, 7.1.5, 9.6.14). Not re-read by me. |
| 6,144 squarings; everything else linear and local | L9 §0; `pqtr-mpc-fix.md` §1 |
| No earlier dealer-free exact FIPS 203 key generation found; nearest is 2026/2220 (trusted dealer) | READ-LANE L9 §1.2 (mirror scan of 2025 and 2026 first pages, crates, one journal paper). The paper states the scope of the search. |
| ek and dk formats, key checks pass, not an implementation of KeyGen, no seed form | L9 §3.1–3.2 (FIPS 203 read there) |
| Every generated key validated, encapsulated to and decapsulated with an independent implementation (libcrux) | `pqtr-mpc-fix.md` §4 item 2 (`assert_key_ok`) |
| ρ derived from a beacon value and the slot | READ-ME `beacon.rs` `derive_rho` |
| Session rounds: deal with Vandermonde extraction, pairwise seeds, basis of 2f+1, collector posts the sum, commit-reveal coin, three checks, open with Reed–Solomon decoding | `pqtr-mpc-fix.md` §1; `pqtr-mpc-improve.md` §3 |
| Extension field GF(3329^13); error 3329^-13 ≈ 2^-152 per check | READ-ME `ext.rs` header; PQTR commit `17b7f34`. The bound is ARGUED (`pqtr-mpc-fix.md` §3, there for degree 11). |
| Masks hide under a PRF assumption; a basis has ≥ f+1 honest members | `pqtr-mpc-improve.md` §3 (ARGUED) |
| No abort after t̂; aborts cannot choose the key; first version allowed a choice among f+1 | `pqtr-mpc-fix.md` §3 "Why aborting cannot bias the key" (ARGUED); audit P1-1 |
| Blame rules, disputed pairs, exclusion, bound (f+1)(f+2)+8 | `pqtr-mpc-fix.md` §1 item 6, §3, §5 item 3 |
| One reading predicate; Merkle roots signed with ML-DSA-65 | `pqtr-mpc-improve.md` §7, §9 |
| Release: RS decoding with f wrong votes, coefficient range check on s and e, derived z | READ-ME `release.rs` `validate_dk_against_ek`, `validate_short_s_and_e`; `MPC_BENCH.md` |
| Degree f, coalition of f+1 opens silently, rule (b) needs 2f | `pqtr-mpc-fix.md` §5 item 4; L12 §0 item 4; L19 §5 last paragraph |
| First version: 7.9 kB at n = 2000, 8 B release; five breaks with passing tests; 6 P1, 8 P2 | L21 audit §0–1 (RAN there); `pqtr-mpc-fix.md` §3.1 |
| Break 4 numbers: n = 139 run, 34 honest attributed, key unchanged; 555 at n = 2000 by formula | L21 audit P0-4 (the n = 139 run is RAN; 555 is "RAN python, formula") |
| Relay defect and two more; non-canonical field elements; one-time signer state; unverified signatures caught by one test | `pqtr-mpc-improve.md` §7, §8 |
| Packing needs: degree ≤ 2f rule, forged square check 20/20 at w ≥ 2 and 0/20 at w = 1, re-randomisation, committed opening, release anchors | `pqtr-mpc-improve.md` §5.1 (RAN `packed_degree_attack.py`); packing study §1 |
| Packing cost model figures (3.5–5.3 kB at n = 100, w = 12; 0.2–0.3 kB at n = 2000, w = 192; votes 96 B and 6 B; batch ≈ 7,200 keys) | packing study §0 table (model, `proto/cost.py`). Labelled as a model in the paper. `pqtr-mpc-improve.md` §5.4 has a second, different model; the paper uses the study's. |

## Section 6 (evaluation)

| Claim | Evidence |
|---|---|
| Table 6 (traffic) | RAN by me: see "Measurements" below |
| Payload about 21.5 kB per key, flat in n; 2.2 elements per bit | `pqtr-mpc-improve.md` §3 table (21,475–21,562 in batches of 8); 1.5 + 0.67 is my arithmetic from n/(n−f) and (2f+1)/n |
| 37.7–38.6 kB before the pairwise masks | `pqtr-mpc-fix.md` §3.1 table |
| Authentication 10.3 kB (n = 16) and 44.8 kB (n = 100) per session; 6.7 kB roots, 167 paths; seeds 1.6 kB at n = 100 | `pqtr-mpc-improve.md` §9, §3 (run at commit `cf77693`, before the field change). The paper says so. |
| Dispute cost | RAN by me (below) |
| Release vote 4,593 B with signature | `pqtr-mpc-improve.md` §8 (INFERRED there from field lengths) |
| Simulation time 0.13–0.21 s per key at n = 100; "tens of minutes" for one key at n = 2000 | my run at `7718848` (below); the n = 2000 figure is 8,000 × that by the cubic growth stated in `pqtr-mpc-fix.md` §3.1 (17–28 min). Arithmetic only. |
| n = 2000 extrapolations: seeds 33 kB, paths about 1.2 MB per session | seeds: `pqtr-mpc-improve.md` §3. Paths: my arithmetic, (n + 2f + 1) ≈ 3,333 messages × (4 + 32·11) B. **Arithmetic only.** |
| Test count, fuzz test shape, regression, distribution and transcript tests | `tests.rs` (`grep -c '#[test]'`), `pqtr-mpc-fix.md` §2, `pqtr-mpc-improve.md` §2, §9 |
| 35 single mutations, 33 caught, 2 redundant; the C3-blind mutation was uncaught before | Counted from the mutation tables in `pqtr-mpc-fix.md` §2.3 (8) and `pqtr-mpc-improve.md` §2 (5 + 6), §7 (6), §8 (3), §9 (7). Some rows repeat across runs; the paper says so. |
| Proof effort: 9,220 lines, 22 theories; two steps were unproved on the way and then proved without changing a statement | `wc -l`; `report-tmlkem.md` §5 and its status note; `report-tmlkem-2.md` |

### Measurements

All byte figures in Table 6 and the dispute figures are from one run by me at PQTR commit `7718848` (pqtr-mpc last
changed in `f06459b`), with a clean `crates/pqtr-mpc` tree before and after the run, on an Apple M2 Max under other load:

```
cargo run --release -p pqtr-mpc --example mpc_bench
| n | f | keys | trials | B/party/key total | p2p | chain | ... | gen ms/key | release ms |
| 4 | 1 | 1 | 5 | 24674 | 14384 | 10289 | ... | 11.60 | 0.14 |
| 7 | 2 | 1 | 5 | 26928 | 17634 | 9294 | ... | 18.27 | 0.17 |
| 16 | 5 | 1 | 5 | 30686 | 22138 | 8548 | ... | 85.00 | 0.35 |
| 16 | 5 | 8 | 3 | 21399 | 18818 | 2581 | ... | 60.88 | 0.27 |
| 31 | 10 | 1 | 3 | 36367 | 28100 | 8267 | ... | 253.31 | 0.80 |
| 64 | 21 | 1 | 2 | 49640 | 41528 | 8112 | ... | 141.18 | 1.80 |
| 100 | 33 | 1 | 2 | 67405 | 59345 | 8060 | ... | 210.41 | 2.74 |
| 100 | 33 | 8 | 1 | 26784 | 24688 | 2096 | ... | 130.57 | 1.35 |
mpc_bench --cheat:          n=31:  attempts 2, excluded {1}, mean B/party total 129218
mpc_bench --cheat --n 100:  n=100: attempts 2, excluded {1}, mean B/party total 255455
```

- These differ from `PQTR/docs/MPC_BENCH.md` / `MPC_BENCH.txt` (commit `cf77693`: 32,326 / 22,844 / 68,086 / 27,071), because
  `17b7f34` widened the challenge field (17 B to 20 B per extension element) and `f06459b` stopped counting a party's messages
  to itself. **`MPC_BENCH.md` and `MPC_BENCH.txt` are stale and still say GF(3329^11).** I did not edit them; the lane that owns
  pqtr-mpc should.
- Per-key and per-session costs in §6.2 are derived by subtraction from the rows above: S = (single − batch)·8/7, P = single − S.
  n = 100: S = 46,424, P = 20,981. n = 16: S = 10,614, P = 20,072.
- A first run of mine at 20:41 compiled the working tree while the pqtr-mpc lane had uncommitted edits (its commit landed at
  20:49). I discarded those numbers (30,248 … 27,072) and they are not in the paper.
- Timing: 0.13–0.21 s per key at n = 100 with the new multi-threaded runner, wall clock, loaded machine. Reported only as context.
- Test count 33 and 6,444 lines are from `grep -c '#[test]'` and `wc -l` over `src/*.rs examples/*.rs` at the same commit.
  I did not run the test suite.

## Section 7 (related work)

| Claim | Evidence |
|---|---|
| Rabin–Thorpe: per-time ElGamal keys by Pedersen DKG, private key published at the time | READ-ME paperbin text, abstract and §1 lines only |
| tlock, McFly, Delorean prototype | READ-LANE `CR/OUTLINE.md` table, L16 §19, L2 report |
| Cadence: slot key at the deadline, threshold f+1, not outcome-conditional | READ-LANE L16 §9, L19 §2 last row |
| Slot keys open non-included ciphertexts; mempool systems do not | L16 §0.1, §11 |
| Ta et al.: trusted dealer, semi-honest, 217 rounds for ML-KEM-768 | READ-LANE L9 §1.2 |
| Ladon | Abstract-level only, via `CR/OUTLINE.md`. The paper says "We have read only its abstract." **I have not read even the abstract myself.** |
| Rotaru et al. correction (J. Cryptology 2026) not checked against our use | `CR/refs-notes.md` (the DOI is verified there); nobody read the correction |
| Chida et al., Goyal–Song as the source of the check technique; TurboPack, SuperPack, GPS22 for packing | `CR/refs-notes.md` (bibliographic data verified); technique attributions READ-LANE (packing study, carbon notes). Not re-read by me. |
| Damgård–Nielsen 2007 for Vandermonde extraction; Ishai–Ostrovsky–Zikas 2014 for identifiable abort; Damgård et al. ESORICS 2013 for the bit trick | MEMORY for the first two (bibliographic data and attribution); the third via L9 §1.1. **Check the first two.** |
| Tendermint fork accountability proved in Ivy (Galois, July 2021); agreement and accountability model-checked in TLA+ for n = 4..6 (Konnov, Milosevic, Widder, CPP 2021 lightning talk) | Found by web search for this draft; titles, authors, date and the one-paragraph summaries read from the two pages. **Developments not read.** |
| EasyCrypt ML-KEM (Almeida et al.), Kyber in Isabelle (Kreuzer) | `CR/refs.bib` entries (verified there); not read by me |

## Section 8 and disclosure

- Every item of "What is not established" restates a gap already cited above.
- "The code and proofs were produced in a few days": commit dates of PQTR (first commit 21 Dec 13:22) and the report dates (20–21 Dec).
- Disclosure paragraph names "Anthropic Claude, Google Gemini and collaborating AI agents". The first, broken version of the key generation and a design note came from a Gemini lane; everything else cited here from Claude lanes. **ember to set this wording**, including whether Codex should be named.

## Pending

Items marked (blocks v0.1.0?) are my judgement; ember decides.

1. **Companion archive does not exist yet.** The paper says it contains the Rust workspace, 22 theories with the session
   file, the timing and packing scripts with outputs, and the audit reports. The theories are uncommitted in `CR/isabelle/`;
   the scripts are in lane directories; the reports contain machine names and local paths and need a pass before release.
2. **One build of all three Isabelle sessions under their real names at one revision.** Queued by the second audit on the
   build server (lane `isa-audit3`); at 22:40 on 21 Dec it was still waiting for a slot. The paper says it "had not
   completed when this version was written". When it is green, change that sentence in §4.7.
3. **Done: cold audit of `MLKEM_Keygen`, `KEM_Steps`, `Random_Function`, `ROM_Release`, `Coupled_ROM`, `mpc_adaptive/`** (audit-3).
   Its paper corrections are in (Revision 2). Still open from it: P1-3 (no composed theorem), P2-1 (ν terms over a typed
   interface), P2-3 (an ML-KEM-768-shaped instance of the ROM/Tendermint locales), P2-9 and P2-10 (theory text).
   The Δ rule of §4.5 is an assumption I wrote to satisfy P1-1; the auditor's alternative (erase on committing to the check
   values, if the dispute path can do without the seed afterwards) is not explored. **ember or the proof lane should
   confirm the Δ statement implies the hypothesis as worded.**
4. **`report-isa-adaptive-2.md` had not appeared** when this draft was finished (theories exist in `CR/isabelle/mpc_active/`,
   in progress, unaudited; the paper mentions them in one sentence and claims nothing from them). If the active-adversary, full-state,
   abort-retry and x = 0 gaps close, §4.5 (the "four ways" paragraph), Table 5 row 6, the abstract's "only observes" clause
   and §8 "End-to-end security" all change.
5. **Packing (PK) has landed and is in the paper from its report, unrepeated by me.** Before v0.1.0: re-run
   `mpc_bench --n 100 --packed --keys 96 --detail` (seconds) at a clean commit and compare with Table 7; fill in the
   mutation count and the 3,840-key row once the report has them; decide whether the abstract should carry the packed
   figures at all while that protocol has no proof and no cold audit. **The packed protocol has not been audited.**
6. **Rule (b) is not lifted to the random-oracle model**, and no single theorem composes key generation (Theorem 8) with the
   consensus model and the oracle (Theorem 7). Stated in the paper.
7. **Key-recovery and non-termination terms** are unbounded / not shown zero at protocol level. Stated in the paper.
8. **BBNRS revision.** I read only the first version. The sentence "found no statement about rounds in either" rests on
   another lane's reading of the September 2025 revision. Someone should read §7.1 of the current ePrint version (and the
   ASIACRYPT text if it differs) before this sentence is published. If ember can download the current 2025/279 PDF, I can
   check it in minutes. (blocks v0.1.0, in my view: it is a claim about named authors' text)
9. **Block hash has no round in CometBFT**: from memory. One line from the CometBFT data-structures spec would settle it.
10. **Aptos statements are a snapshot** (source and mainnet configuration as read on 21 Dec 2026 by another lane). Consider
    pinning a commit hash in the reference.
11. **Citations from memory or search, not read**: Damgård–Nielsen 2007, Ishai–Ostrovsky–Zikas 2014, the two Tendermint
    verification references, Ladon, the FIPS 203 SHAKE256 input lengths. The J. Cryptology correction to Rotaru et al. is unread.
12. **Novelty sentence in §3.5** needs a reader who knows the Tendermint and encrypted-mempool literature.
13. **Unpacked: n above 100 and sessions above eight keys were not run.** Packed: n = 2000 ran once per size. No session was
    large enough for per-session transport to fall below the protocol's bodies; the PK report lists two transport changes
    (unsigned roots, messages without paths) as ember's decisions, and the paper does not discuss them.
14. **Table 3 rows outside Tendermint are unchecked arguments.** A model check for AptosBFT order votes and HotStuff-2 would
    turn "argued" into "checked". MonadBFT was left out.
15. **Second and third papers.** Left out of this one on purpose: construction A (per-operator ML-KEM calendars), the
    identity-based construction, the per-round key layer (one paragraph here), bribery and evidence (one sentence),
    function release, resolution lanes.
16. **DOI line.** The previous preprint carries a Zenodo DOI line under the affiliation; this draft has none until the deposit exists.
