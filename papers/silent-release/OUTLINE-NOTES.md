# Paper 3: claims, evidence, pending

Draft v0.1.0 of "Threshold Release Without a Ceremony" (`main.tex`, `refs.bib`, `main.pdf`, 18 pages), written
22 December 2026 and revised the same night after summed release was repaired in the code (see "Revision 2" at the
end; where it and an older row disagree, it is current). This file lists every claim in the draft with where its evidence is, then everything pending. It
is a working note for going through the draft, not part of the paper.

Roots used below:
- `PQTR/` = this repository (HEAD `7c907c0` when the draft was written).
- `CR/` = `docs/papers/consensus-release/` in the dregg-winter-workshop repository.
- `mirror` = the local IACR ePrint mirror; `paperbin` = the local paper library.

Tags:
- **LANE-RAN**: a lane's report says it ran this and gives the result. I read the report. I ran nothing: no test,
  no bench, no mutation run, no Isabelle build.
- **BUILT**: an Isabelle theorem of that name is in a session whose clean build log I read on the build machine on
  22 Dec (`isa-consA2/build-b6.log`, finished 21 Dec 20:02, 13 theories, 4,076 lines, no `sorry`).
- **UNBUILT**: the theory file exists and has no `sorry`, but I saw no clean build.
- **READ-ME**: I read the primary source for this draft. **READ-LANE**: a lane read it and I rely on its report.
- **ARGUED**: reasoning only. **ARITH**: arithmetic from measured sizes. **MEMORY**: from recall, not checked.

Title alternatives considered: "Seeds, Not Shares"; "Silent post-quantum release from committed key schedules" (the
working title); "A Key for Every Event". Ember decides.

## 1. What I checked myself

- Read in full: `PQTR/docs/reports/pqtr-a.md`, `pqtr-a-2.md`, `pqtr-tickets.md`, `pqtr-tickets-proof.md`;
  `PQTR/crates/pqtr-sched/README.md`; `PQTR/research/ef-mempool-a/REPORT.md`;
  `PQTR/research/ef-lateral-carbon/AUDIT.md`; `CR/lanes/L1-trapdoor-ibe/ethresear-26040-herold-post.txt`;
  `CR/lanes/L4-crypthol-games/report-isa-consA.md` and `report-isa-consA3.md`; `PQTR/docs/BENCH.md` (first 80 lines).
- Read in part: `PQTR/research/silent-tibe/REPORT.md` (§0, §1 table), `research/ef-beyond/REPORT.md` (§0),
  `research/srpw/REPORT.md` (first 80 lines), `docs/reports/pqtr-roundkey.md` (§0), `research/pq-shuffle/REPORT.md`
  (§0 head). I did not read `research/ef-lateral-carbon/REPORT.md` itself, only its audit.
- Theorem statements read in the `.thy` files: `agreement_core`, `agreement`, `evidence_sound`, `framing_bound`,
  `rom_secrecy`, `rom_bound`, `rom_secrecy_bound`, `rogue_leaf_free`, the `secrecy` locale assumptions
  (`unauthorized`, `rogue_opened`), `puncture_forward_secure`, `ggm_secrecy`, `ggm_framing`, `ggm_framing_bound`,
  `enc_with_is_seal`, `challenge_opens`, `recipient_secrecy`, `view_depends_only_on_sum`, `ciphertext_once`,
  `copy_refused`. Read only as quoted in the report: `recon_dist`, `share_private`, `merkle_binding`,
  `fresh_secrecy`, `rom_until_bad`, `member_sum_split`.
- `crates/pqtr-sched/src/linear.rs`: at `7689fc5` the pad was XOR (`*a ^= b`, line 416). At `3ed4f9d` it is added
  in the field (`padded` = `add::<F32>`, `unpadded` = `sub::<F32>`, lines 346–362), and the module comment states
  the three rules (both READ-ME).
- `CR/isabelle/ROOT`: session `Consensus_Release_A` lists 13 theories. `Route_M.thy` and `Tickets.thy` are not
  listed. The working-tree `Instances.thy` (modified, uncommitted) imports `Route_M`.
- Build machine, 22 Dec 00:08 and 00:20: the pass-3 lane (`isa-consA3`) had failed builds at 23:35 and 23:44 and
  then only logs of waiting for a build slot. No clean build of `Route_M` or `Tickets` existed.
- Bibliography: titles and authors of every ePrint entry checked against page 1 of the mirror copy; 3SF against the
  paperbin text. HSW25 (2025/1384): abstract and introduction read. Line counts by `wc`: `pqtr-sched` 11,175 lines
  (src + tests), `ef-mempool-a` 4,890.

## 2. Claims and evidence

### Abstract, §1, §2

| Claim | Evidence |
|---|---|
| One ML-KEM-768 key per tag from a 32-byte master via a GGM tree; one Merkle root; 56-byte record | README wire contract (READ-ME); record size: ef-mempool-a §1.1 and the field widths 4+8+8+4+32 (ARITH) |
| Release is a 64-byte seed checked by hashing, 146 + 32d B | README "Keccak-only evidence"; BENCH "Per validator" |
| Guardians-and-validators example (2 of 3 on one chain AND 3 of 4 on another, overlapping IDs, all 128 release sets) | pqtr-a §4, test `guardians_and_validators` (LANE-RAN) |
| drand's documentation says no widespread PQ replacement | carried over from paper 1's citation (READ-LANE via paper 1 notes) |
| Release only after the local decision; Tendermint precommits | README "Trust boundary"; pqtr-a-2 §5; paper 1 (companion) |
| Primitives: Keccak-256, SHA3-256, SHAKE256, ChaCha20-Poly1305 with key commitment, ML-DSA-65 | README wire contract |

### §3 Construction A

| Claim | Evidence |
|---|---|
| Tree, path of 232 bits, seed = X(node ‖ member ‖ tag) used whole as keygen coins, leaf formula | README wire contract |
| Earlier version without one-leaf binding broken by an internal audit (permuted tree) | pqtr-a Summary (LANE-RAN; I did not read the audit itself) |
| Commit 10,000 tags 244 ms; public keys 11.8 MB; release 594 B, verify 4.3–4.6 µs | BENCH "Per validator" (LANE-RAN) |
| Sealing: K-derived coefficients and coins, wrap 1,120 B, size 168 + 1,120n | README; BENCH; pqtr-a §2 |
| GF(2^16), 16 limbs, fan-out to 65,535 | pqtr-a §4 |
| Deterministic encapsulation is the standard's internal function | AUDIT §1.5 caveat (READ-LANE); FIPS 203 naming MEMORY |
| Opening steps 1–5; re-encryption of all wraps | README "Opening"; pqtr-a §2 with the quoted code |
| Without the check: 4 members, threshold 2, disagreement by selection and order; with it all 60 ordered selections agree | pqtr-a "The cold question"; fixture `(4, 2)` in `src/envelope.rs` (READ-ME); 60 = 12 + 24 + 24 (ARITH) |
| Decrypt 2.3 → 3.7 ms at n = 100 | BENCH |
| Proposition 1 | `agreement_core` (BUILT, statement READ-ME) |
| Three evidence types and the case analysis | README; pqtr-a §1 (ARGUED there); Theorem 5 |
| Resolver, decision, resolve = release + puncture lane | pqtr-a-2 §1, §3; pqtr-tickets R2.1 |
| t pre-resolution copies open a losing branch, t − 1 do not | pqtr-a-2 §3 `branch_sealing_and_forward_secrecy` (LANE-RAN) |
| Resolve 0.3 ms; 192 nodes, 12.9 kB after 1,000 lanes | BENCH; pqtr-a-2 §3 (the 12.9 kB is computed there, not measured) |
| Recipient mode: +1,088 B, public check, sender can seal to another key | pqtr-a-2 §2 |
| Branch sealing | pqtr-a-2 §3 |
| Shared randomness: sizes, the two attacks and their numbers | pqtr-a §3 (LANE-RAN `shared_randomness.py`, seed 1) |
| What KKPP and BBS cover | pqtr-a §3 "Papers read" (READ-LANE); the remark on reproducibility of LWE is the lane's inference |
| Summed release: field, Berlekamp–Welch, exact enumeration in GF(5) | pqtr-a-2 §4 |
| Copy attack, three variants, the repair, 7 mutations | pqtr-a-2 "Correction" (LANE-RAN at `800a455`, repair in `b47171a`) |
| XOR-pad malleation: mechanism (4 − s, 4 − 2s), t − 1 corrupted or t flipped with n ≥ 2t, test at n = 4, t = 2 | report-isa-consA3 §1.5; pqtr-a-2 "Correction, 2026-12-22" (LANE-RAN at `7689fc5` with the proof lane's test appended) |
| Repair: pad added in the field by rejection sampling, range refused in the public batch check, the earlier share-dependent refusal gone | pqtr-a-2 "Correction, 2026-12-22", "The fix"; README "Linear release"; `linear.rs` at `3ed4f9d` (READ-ME for the pad functions and module comment) |
| Attack and ten variants recover nothing; each recovers the vector again under the XOR pad (control); 15 of 15 mutations; same order length | pqtr-a-2 "Correction, 2026-12-22", Tests, Mutations, Control (LANE-RAN) |
| 19 tests of summed release pass, in two runs | the same report (13 unit, 6 integration); the coordinator's message says the root re-ran them (13 and 6 pass). I did not run them |
| Members' keys need IND-CCA only for summed release, pads and private delivery; a recipient's key and a mixer's key also decapsulate chosen ciphertexts | pqtr-a-2 "Correction, 2026-12-22", "Other paths" (INFERRED there); ef-mempool-a §2.5, §7.2 |
| Theory for the additive pad exists, unbuilt | `CR/isabelle/Route_M.thy` (UNBUILT; re-checked on the build machine 22 Dec 00:45: still no clean build, not in `ROOT`) |

### §4 Ticketed lanes

| Claim | Evidence |
|---|---|
| 2^b keys per member per ticketed tag, covers, puncture whole lane, two trees | pqtr-tickets §0.1–0.7; README "Tickets" |
| Cover exactness: 65,535 subsets of 16; 45 sets in 64 against a real master | pqtr-tickets §2 (LANE-RAN) |
| Full-corruption test and the t / t − 1 copies | pqtr-tickets §5 (LANE-RAN) |
| Table 1 (release sizes), 430×, 0.7 kB per hole, 18 ms / 4 ms | pqtr-tickets §4 (LANE-RAN); means rounded to integers in the table |
| 144–212 ms per ticketed tag; 4.85 MB table; 1,655 B per key; +5 B ciphertext | pqtr-tickets §4 (4.85 MB is INFERRED there) |
| Reservation order, the wrong first ordering, double assignment | pqtr-tickets R2.2 (LANE-RAN) |
| WOTS+C parameters, 608 B, 686 B cell, 5,339 B before | pqtr-tickets R2.3; README |
| Security estimate 2^192 / 2^182 | pqtr-tickets R2.3 (INFERRED there) |
| 4 ms per cell, 4 s per 1,024 cells; w = 16 figures | pqtr-tickets R2.3 (measured on a loaded machine; w = 16 INFERRED there) |
| Rows: 165.5 → 118.8 kB, 131 kB column, 1,142 B fraud proof, trust cost | pqtr-tickets P1, P2 (LANE-RAN) |
| Mint interface, pad stub, exact test over 24 assignments, cascade | pqtr-tickets P3, P4 (LANE-RAN); "one honest mixer suffices" is INFERRED there |
| A fair PQ shuffle is separate research | `PQTR/research/pq-shuffle/REPORT.md` exists (head READ-ME); the paper claims nothing from it |
| Evidence for tickets; two covers are not evidence | pqtr-tickets §0.5, R2.1 |
| Proposition 2 and its exclusions | pqtr-tickets-proof §0, §4, §5 (ARGUED; nothing checked). Parts of it are in `Tickets.thy` (UNBUILT); the adaptive sum is not formalized |

### §5 Encrypted mempool

| Claim | Evidence |
|---|---|
| The post's flow, the quoted caveat, N of 128 or 256 | the saved post text (READ-ME) |
| Mapping, the three points, the two extra properties | ef-mempool-a §0, §1 (LANE-RAN prototype) |
| Table 2 | ef-mempool-a §3.1, §3.2, §7.5 |
| 84 s per period, 2.5 GB, 10 ms, 1.1 GB at 10^6 | ef-mempool-a §3.2 (INFERRED there) |
| Twin blocks: the leak, the attack, 1/4096 | ef-mempool-a §2.1 (test `two_blocks_in_one_slot_share_their_keys`; slashing constant READ-LANE from consensus-specs) |
| The impossibility argument as first made | ef-mempool-a §2.2 |
| It is wrong; hashed slot keys; the probabilities; RS unnecessary; what the proposal's script tests | AUDIT §1.2, §1.3, §1.6, §4 (the audit lane ran `audit_checks.py`; nothing is built) |
| Refusal rule, per-ticket keys, pads | ef-mempool-a §2.3–2.5 (LANE-RAN) |
| Private delivery: construction, six checks, 17 cases, 5 ms | ef-mempool-a §7.1, §7.2 |
| Table 3 and the 34× | ef-mempool-a §7.7 (LANE-RAN `examples/private.rs`) |
| Holdings rule, the split tolerance, hold = 107 | ef-mempool-a §7.4 (run at N = 7; the N = 128 figures INFERRED there) |
| A released key names nobody; why | ef-mempool-a §7.6 (ARGUED there) |
| IND-CCA needed | ef-mempool-a §7.2 (INFERRED there) |
| Per slot 1.43 vs 9.31 MB, 0.85 MB signatures, 17 MB deliveries | ef-mempool-a §7.7 (ARITH, `scripts/costs.py`) |
| Paths on failure; bad sender shown by t proved keys | ef-mempool-a §7.5 |
| 34 tests, 54 mutations | ef-mempool-a §7.9 |
| Table 4: S and RPW columns | silent-tibe §0; srpw measurements (rank 5, ramp: 2,448 / 10,128 B; pair 7,680 B; release 480 B); "about 1 MB" = 128 × 7,680 (ARITH); "a leaked share convicts" is ef-mempool-a's inference |
| Table 4: C1 column | ef-mempool-a §3.3 quoting `docs/reports/pqtr-c1-v2.md` (I did not read that report) |
| Below C1's ciphertext up to N ≈ 2,300 | ef-mempool-a §7.8 (ARITH) |
| Gasper has no decision short of finality; 64–95 slots | ef-mempool-a §4.5; 3SF abstract (READ-ME) |
| Fast confirmation quote and its assumptions | ef-mempool-a §4.5 (READ-LANE from `fast-confirmation.md`) |
| Evidence only as final as the release; test | ef-mempool-a §4.4 (`the_evidence_is_only_as_final_as_the_confirmation`) |
| 3SF: keys in the fourth or fifth block | ef-mempool-a §4.5 (INFERRED there) |

### §6 Proofs

| Claim | Evidence |
|---|---|
| 13 theories, 4,076 lines, clean build | build log and `wc -l` on the built copy (READ-ME) |
| Model follows `Access::open`; earlier adaptive model with 9 `sorry` set aside | report-isa-consA "Files" |
| Table 5 rows | theorem names as in §1 above (BUILT) |
| Theorem 3 | `rom_secrecy` (BUILT, statement READ-ME); 2^256 is the report's reading of `CARD('m ⇒ 'f)` |
| Theorem 4 | `puncture_forward_secure` (BUILT, READ-ME) |
| Theorem 5 | `evidence_sound`, `framing_bound` (BUILT, READ-ME) |
| Failure term unbounded; 2^−164 is an average | report-isa-consA §3 |
| The seed-hash gap and its repair | pqtr-tickets-proof §4.3 (ARGUED); `labelled_cpa` in `Tickets.thy` (UNBUILT); "ek depends on d alone, z only in dk" is from FIPS 203 by MEMORY (the sketch says so too) |
| Pass 3 in flight | report-isa-consA3 (its Build section says pending); build machine logs (READ-ME) |
| Not audited | I found no audit of `Consensus_Release_A`; the audits in `CR/lanes/L4-crypthol-games/audit/` are of other sessions (not read for this paper) |

### §7 Evaluation

| Claim | Evidence |
|---|---|
| Table 6 | BENCH "Per message" |
| Summed release sizes and times | pqtr-a-2 §4 (times precede the repair) |
| Ticket timings, row derivation 3 s, mint 0.9 s | pqtr-tickets §4, P2, P3 |
| Table 7 | pqtr-a §5 (26 tests, 9 mutations); pqtr-a-2 Summary (39, 13) and Correction (7); pqtr-tickets R2.4 (31 + 15 + 9 + 11 + 2 = 68; 48 of 48); P5 (36 + 15 + 11 + 9 + 3 + 1 + 2 = 77; 27 of 27); ef-mempool-a §7.9 |
| Survivors and false survivors | pqtr-a-2 §6 (N13); pqtr-tickets §3; ef-mempool-a §5.3, §7.9 |
| Independent Python vectors | pqtr-a §1; pqtr-tickets §1 |

### §8 Related work: reading status

| Entry | Status |
|---|---|
| Herold, ethresear.ch 26040 | READ-ME (saved text). Author initial and date from ef-mempool-a; URL form is a guess at the forum's short link |
| Garg et al. 2024/263 | title page and HSW25's description READ-ME; paper not read |
| Hall-Andersen–Simkin–Wagner 2025/1384 | abstract and introduction READ-ME; "partial decryption per ciphertext" READ-LANE (silent-tibe §1, via L17) |
| Champion–Wu–Yamada 2026/1716 | first lines of the abstract READ-ME; "no concrete parameters" READ-LANE |
| Lapiha–Prest 2025/1958; Boudgoust et al. 2026/021 | title pages READ-ME; content READ-LANE (silent-tibe §1) |
| KKPP 2020/1107; BBS03 | READ-LANE (pqtr-a §3); BBS title and venue MEMORY |
| mmCipher 2025/1000 | title page READ-ME; content READ-LANE |
| GGM86; BW13; KPTZ13; BGI14; FKPR14 | MEMORY for content and venues; title pages of the four ePrints READ-ME |
| SPHINCS+C 2022/778 | READ-LANE (pqtr-tickets R2.3) |
| 3SF 2411.00558 | abstract READ-ME; introduction READ-LANE |
| consensus-specs | READ-LANE (ef-mempool-a, fetched 21 Dec) |
| Ferveo, TrX, FairyRing, tlock, drand docs, CryptHOL, EasyCrypt ML-KEM | carried from paper 1's bibliography |

## 3. Pending before Zenodo

**Would change a claim.**
1. **Rebuild `Consensus_Release_A` under its own name.** `Route_M`, `Route_M_CCA` and `Tickets` are in `ROOT`
   and built clean on 22 Dec 01:23 under a lane-private session name (`A3F_A`) on a second build host, from files
   the report says are byte-identical (md5). The session has not been rebuilt under its own name since. No cold
   reader has seen the new statements. Still unwritten: the sum over the 2^bits tickets (adaptive bound), leaf
   hiding in the random-oracle model, several challenge ciphertexts, a link from `cca1_game` to the threshold
   session's `kem.cca_game`, more than one batch per tag, late corruption.
2. **Summed release: repaired in the code, proof still unbuilt.** Done in `3ed4f9d` (pad added in the field,
   public range check, 19 tests, 15 of 15 mutations); the paper now tells the leak as history. Still pending and
   stated in the limits: `route_m_secure` unbuilt (item 1); its game is static, one batch per tag, and does not
   model decoding; no verifiable sharing, so a batch builder can shift a member's sum by a known amount and spoil
   a batch or get an honest member blamed; inputs unvalidated; sums unauthenticated; timings not re-measured after
   either repair (`docs/BENCH.md` predates both).
3. **Seed hashes in the secrecy game.** `labelled_cpa` is built and the ticket theorems are stated over the
   labelled KEM. Left: restate Theorem 3 (plain events) over it; the random-oracle leaf-hiding lemma; verify
   against FIPS 203 that the encapsulation key depends on d alone.
4. **Agreement's failure term.** State or cite a bound for decapsulation failure under adversarially generated
   keys, or keep the sentence that says it is open.
5. **Hashed slot keys** are arithmetic from an audit script. Build them in `pqtr-sched` (an index function over
   the schedule) or keep the "not built" wording. The original proposal (`research/ef-lateral-carbon/REPORT.md`)
   is untracked; I read only its audit.

**Measurements.**
6. Re-run on a quiet machine: ticket timings, one-time-key verification (and w = 16), private delivery (Table 3
   times are single noisy runs), n = 2,000 decryption, summed release after its repair.
7. Private delivery on a network: N point-to-point messages inside half a slot. Not started.
8. The holding rule was run at N = 7 only.

**Sources to read or confirm.**
9. Herold's given name, the post's date, the URL, and the quoted sentence with its dash.
10. HSW25 in full, to confirm how its members' partial decryptions work before the sentence in §8 stands.
11. The five constrained-PRF citations and BBS03 are from memory. LUCID, FOCIL (EIP-7805), EIP-7732 and the fast
    confirmation paper (arXiv 2405.00549) were not read by anyone; the paper says so for the proposals.
12. `docs/reports/pqtr-c1-v2.md` and the full `silent-tibe` and `srpw` reports, before Table 4 is final. S and C1
    are internal constructions: decide whether they are cited as archive reports or get their own write-up.
13. Ethereum constants (1/4096, the 25% and 75% deadlines) come from one lane's reading of `consensus-specs` on
    21 Dec. Pin a commit hash.

**Archive and text.**
14. Assemble the companion archive at pinned commits (pqtr and the Isabelle tree; the working-tree `Instances.thy`
    imports the unbuilt `Route_M`). Scrub machine names and local paths from the reports that go in.
15. Rebuild `Consensus_Release_A` at the archived commit and keep the log. Get the session audited: it has had no
    audit at all.
16. Title, and the AI-assistance wording (copied from paper 1's house style).
17. No figures yet. A picture of the schedule tree with a cover, and one of the three-block flow with the
    delivery and holding messages, would carry §4.2 and §5.4.
19. The final citation of the companion paper (title and version).
20. The recipient mode's checked statement is an IND-CPA game with no decryption oracle, while a recipient's key
    answers chosen ciphertexts in use. Either state the mode's IND-CCA need as a theorem or keep the limit.

## Revision 2 (22 December, after `3ed4f9d`)

Input: the coordinator's message; `PQTR/docs/reports/pqtr-a-2.md`, "Correction, 2026-12-22" (read in full);
`crates/pqtr-sched/README.md`, "Linear release" (read); `linear.rs` module comment and pad functions (read).
I ran nothing.

| Place | Change |
|---|---|
| Abstract, limits sentence | "summed release as built leaks an order" became "the theory for summed release, whose writing exposed a leak that is now repaired, is not yet built" |
| §1 (ii), (v) | the leak is "now repaired"; "leaked single orders twice and was repaired twice" |
| §3.8 | rewritten: both leaks as history; the repair (field-additive pad, public range check, removal of the share-dependent refusal); the eleven attack configurations and the control; 15 mutations; what remains by design (unverified sharing, shifting a sum, blame by error correction, unvalidated inputs, stuffed batches); IND-CCA scoped to the members' keys |
| §6.2 | "IND-CPA suffices" now says "in this mode ... for the members' keys" |
| §6.5 | claims nothing from the unbuilt theories; the leak was found by writing one, shown and shown repaired by tests |
| §7.2, §7.4, Table 7 | times precede both repairs; a row "pad added in the field, 15 of 15"; the 19 tests |
| §9 | "Summed release" paragraph rewritten to what stays true; new paragraph "Which keys need IND-CCA" |

Not changed: Table 5 (the built theorems are the same). The mutation count "7 of 7" for the first repair stays in
Table 7; the 22 December list of 15 supersedes it for the current code but was run on a different source.

## Revision 3 (22 December, after the construction-A proof lane finished)

Input: the coordinator's message; `CR/lanes/L4-crypthol-games/report-isa-consA3.md` (answer table, §1.3–1.5, §2, §3
and Build read; §4 on the round key not read, it belongs to the companion construction). I ran nothing.

Statements read in the `.thy` files: `route_m_ind_cca`, `mcca_le_cca1`, `length_hp`, the head of `cca1_game`
(`Route_M_CCA.thy`); `branch_secrecy`, `ticket_static_secrecy`, `adj_leak`, `ticket_cpa_term`, the `ticket_static`
locale header, which instantiates the KEM with public key (ek, label) (`Tickets.thy`). Read only as quoted in the
report: `route_m_secure`, `resolved_forward_secure` (I had read an earlier copy of it), `labelled_cpa` (likewise),
`leak_secrecy`, `cover_exact`, `off_path`. `ROOT` lists `Route_M`, `Route_M_CCA`, `Tickets` and `Round_Pad` in
`Consensus_Release_A` (READ-ME). The three have no `sorry` (grep). Lines of the 16 theories that concern this paper:
6,964 (`wc`; `Round_Pad` excluded). The clean build is the report's claim (log on the second build host, not read
by me).

| Place | Change |
|---|---|
| Abstract | limits: adaptive ticket choice unproved; seed hashes omitted for plain events and an assumed term for tickets; newest theories built under private session names, no cold reader |
| §1 (ii) | sixteen theories; the three built last and what they add |
| §3.8 | points to Theorem 6 (`route_m_ind_cca`) |
| §4.8 | what is a theorem (fixed ticket, included set after the ciphertext, corruption after resolution, `adj_leak`, `resolved_forward_secure`, seed-leaf hashes shown) and what is a sketch (the sum over tickets, leaf hiding in the ROM, several ciphertexts) |
| §6 | counts; Table 5 gains four rows below a rule; new §6.5 with Theorem 6, the generic leak step, and how the three were built; §6.4 says `labelled_cpa` is checked and what remains; "branch that lost" now cites `branch_secrecy`; Trust keeps "no cold reader has seen these statements" |
| §9 | summed release, tickets and "the secrecy theorem and the code" paragraphs updated |

Claims added and their evidence: Theorem 6 = `route_m_ind_cca` with `length_hp` (statement READ-ME; meaning of the
game from the report §1.2–1.3); "nothing is assumed about the adversary" (report §1.3); exclusions (report §1.5).

## Revision 4 input (22 December, from the late-corruption lane; `main.tex` not edited by that lane)

Source: `docs/reports/pqtr-a-late-corruption.md` (statement, proof, what is checked). Theory:
`Secrecy_Adaptive.thy` and `Secrecy_Adaptive_Instance.thy` in the `Consensus_Release_A` development. The lane built
both clean on the Mac under private session names (`LC_A`, `LC_Late`); the build record is in the report's commit
message. Nobody else has read the theory.

### New statement

**Theorem (late corruption; `adaptive_secrecy`).** Fix a well-formed formula and an initial opened set, rogue atoms
included, that does not satisfy it. Stage 0 of the adversary sees every key and the seeds of the initial set and
outputs a context and two messages. Stage 1 receives the ciphertext, a pad oracle on (shared secret, digest, leaf), a
derivation oracle on (K, h), and an opening oracle that returns the seed of any honest atom unless the opened set
would then satisfy the formula. For every stage 1 that always terminates and asks at most q derivation points, the
advantage is at most

    Σ_b Σ_{leaves l outside the initial set} ( Adv^cpa(R_{l,b}) + hit_{l,b} ) + 2q/|𝒦| + Adv^body,

each advantage that of an explicit reduction. `hit_{l,b}` is the probability that reduction `R_{l,b}` outputs 1 in
the random-key world of its IND-CPA game, that is, that the adversary asks the pad oracle at an independent uniform
KEM key; it is at most (pad queries)/2^256 by a paper argument and is carried as a term in the checked statement.

Scope of the checked statement: one ciphertext, an independent fresh seed per atom, stage 0 without oracle access,
classical oracles, the KEM abstract (its public key may carry the seed hash, so the assumption is IND-CPA of the
labelled KEM).

By paper argument in the report, not checked: tree-derived seeds with the punctured master returned on corruption
(adds the bound of `puncture_forward_secure` per leaf; the position is fixed per reduction, so no adaptive GGM loss);
a policy chosen after the keys are seen (loss becomes the number of honest committed keys in scope); several
ciphertexts (factor in the number of challenge ciphertexts); ticketed lanes with corruption between ciphertext and
resolution; the recipient mode against a party without a satisfying set.

Loss, in one sentence for the text: linear in the number of leaves, no factor in the number of oracle queries, same
assumption as Theorem 1 (IND-CPA of the KEM), the pad hash a second random oracle.

### Sentences this replaces (line numbers of `main.tex` at `6884b69`)

| Place | Now | Becomes |
|---|---|---|
| Abstract, l. 64–65 | "that the scheme is secret under static corruption in the random-oracle model from IND-CPA security of the KEM, with rogue keys and tree-derived seeds" | "that the scheme is secret in the random-oracle model from IND-CPA security of the KEM: under static corruption with rogue keys and tree-derived seeds, and, for independent seeds and one ciphertext, against corruption chosen after the ciphertext is seen" |
| Abstract, limits, l. 73–74 | "the proofs do not cover corruption after encryption, the adaptive choice of a ticket, or private delivery" | "the proofs do not cover the adaptive choice of a ticket or private delivery, and against corruption after encryption the checked statement is for independent seeds and one ciphertext, the rest being a written argument" |
| §1, l. 140–141 | "Nothing has a proof against corruption that is chosen after a ciphertext exists." | "Against corruption chosen after a ciphertext exists, the core has a machine-checked theorem for independent seeds and a written argument for tree-derived seeds and tickets; delivered keys have neither." |
| §6, Table 5 | (no row) | rows `adaptive_until_bad` (real and ideal game agree until a pad query at an unopened leaf or a derivation query at (K, h)); `irun_indep` (adaptive privacy of the sharing: the ideal run has one distribution for all K); `ideal_leaf` (embedding into IND-CPA at a leaf, reduction `cpa_redA`); `adaptive_secrecy` (the theorem; assumes pad and derivation oracles, IND-CPA, one-time body, query bound as a premise on runs) |
| §6.2, after Theorem 1 | (nothing) | new theorem environment with the statement above and a proof paragraph: one until-bad step for both oracles; the wraps do not commit to the shares (uniform wrap, pad defined as wrap minus share at opening); adaptive privacy by splitting on the final opened set; a union bound over leaves, no guess |
| §6.6 "Out of scope of every secrecy statement", l. 1043–1046 | "Corruption chosen after the ciphertext exists. The opened set is a parameter fixed before key generation. … is not." | delete the paragraph; in "Also not covered" add: "The late-corruption theorem is for independent seeds, one ciphertext and a stage 0 without oracle access; its ciphertext is not formally linked to the sealing function; the bound on the random-key term is on paper." |
| §9 "Late corruption", l. 1194–1196 | "No statement covers an adversary that chooses whom to corrupt after it has seen a ciphertext. With public wraps the opened values are ML-KEM seeds, and the question is the selective-opening security of the KEM in this use. We have neither a proof nor an attack." | "Theorem N covers an adversary that chooses whom to corrupt after it has seen the ciphertext, for independent seeds and one ciphertext. The selective-opening question does not arise for the KEM itself: the wrap masks the share with a hash of the shared secret, the reduction is the sender and knows every shared secret but one, and an unopened pad is an unqueried oracle value. For tree-derived seeds, tickets, a policy chosen after the keys and several ciphertexts there is a written argument with stated losses and no checked proof. Quantum oracle queries are not covered." |
| §10, l. 1249 | "has a machine-checked core under static corruption" | "has a machine-checked core under static corruption and, for independent seeds, under corruption chosen after encryption" |
| §10, l. 1258–1259 | "Prove something about corruption after encryption, for seeds and for delivered keys." | "Carry the late-corruption theorem to tree-derived seeds and tickets in the checked theory, and prove something about corruption after encryption for delivered keys." |

Not changed by this result: §5, l. 752–753 (private delivery: the question arises for the delivered keys `k_i`, and
that statement is still not written); summed release (IND-CCA, static); every claim about erasure.

Related work to add in §8 (local copies, first pages read only): Hazay, Patra, Warinschi, ePrint 2015/860 (receiver
selective opening); Bellare, Dowsley, Waters, Yilek, ePrint 2011/581; Jaeger, Tyagi, ePrint 2020/765 (adaptive
compromise in ideal models); Fuchsbauer, Konstantinov, Pietrzak, Rao, ePrint 2014/416 (why a fixed puncture point
matters).

For paper 4 (`papers/clearing-price/main.tex`, "Adaptive corruption is open"): the wrap of construction A is "one
whose key derivation is a programmable random oracle"; the report's Lemmas A and B give the channel term per wrap to
an honest validator (`Adv^cpa + Adv^ggm + q/2^256`) and say blame is an opening the simulator answers with the real
seed. The adaptive privacy theorem of paper 4 itself stays open.
