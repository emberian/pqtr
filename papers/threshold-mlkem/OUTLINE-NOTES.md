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
| z = SHAKE256(tag ‖ ek ‖ ByteEncode12(ŝ))[..32] | `pqtr-mpc-fix.md` §1 ("z is derived, never shared") |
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
13. **Abstract length.** It is long because the limits are in it. Trim if the house style wants it shorter.
14. **DOI line** under the affiliation once the deposit exists; cite paper 1 by DOI then.

Closed on 22 Dec by the proof lane `isa-small` (`CR/lanes/L4-crypthol-games/report-isa-small.md` §1, §5). The paper text is changed as of revision 3 (abstract, Table 3 row 10, §8.4 "The instance", §8.5 build sentence, §13 "Active security"): `active_secure` has a checked instance for one family of deviations, stated with what it does not cover; "unaudited" kept. Build claim is from the report, not re-read from the log by me:
- **Item 2 closed.** `Core_Active` builds: the first lemma named the locale predicate with four parameters it does not take, and its proof had a rewrite step that never ended. `MPC_Active` finished under its real name with all eleven theories (`Finished MPC_Active`, 22 Dec 01:15), so `core_active_secure` and the instance `toy_active` are checked. The hypothesis of `active_secure` is discharged for the first check given by its syndrome and for zero-secret shifts of the row sharings by a set fixed from the start, and for nothing else (the report lists what is outside). Row 10 can say "checked for that family"; item 3 (unaudited, uncommitted) stands.
