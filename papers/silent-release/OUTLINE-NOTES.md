# Paper 3: claims, evidence, pending

Draft v0.1.0 of "Threshold Release Without a Ceremony" (`main.tex`, `refs.bib`, `main.pdf`, 18 pages), written
22 December 2026 and revised the same night after summed release was repaired in the code (see "Revision 2" at the
end; where it and an older row disagree, it is current). "Revision 7" below is current. This file lists every claim in the draft with where its evidence is, then everything pending. It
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

## Revision 7 (22 December 2026: the rewrite is the paper; finished for deposit)

Current wherever it disagrees with a section below. `main.tex` with `appendix-a.tex` and `appendix-b.tex` is the paper
written from a blank page (`PLAN.md`, `COMPARE.md`, `NOTES.md`, `TERMS.md` belong to it). The text that the sections
below describe is `old/main-2026-12-22.tex`, with its PDF and figures under `old/`; it reads the bibliography and the
figure preamble from the paper's directory. Section and theorem numbers below this section are the old draft's.

**Statuses that changed, each read as a statement in the committed theories.**

| Paper | Theorems | Was |
|---|---|---|
| Result 5, several ciphertexts; Statement "several ciphertexts" | `multi_secrecy` (`Secrecy_Adaptive_Multi`), `multi_hash_secrecy`, `multi_hash_secrecy_ggm` (`Secrecy_Adaptive_Hash_Multi`). Openings outside the initial set only after the last challenge | on paper |
| Result 5, a ticket chosen by the adversary under corruption after the ciphertext | `ticket_late_named_secrecy`, `refusal_members` (`Tickets_Late_Named`) | not proved |
| Result 6, a policy per ticket ciphertext from a finite list | `ticket_policy_secrecy`, `pmulti_hybrid`, `psplit` (`Tickets_Policy`) | not covered |
| Appendix B.1, summed release under corruption up to the batch, no factor | `lro_secure_hterm` (`Route_M_Late_RO_Bad`), `lro_secure` (`Route_M_Late_RO_Key`) | not covered |
| Result 5, any policy chosen after the keys | none. Argued in `docs/reports/pqtr-a-late-corruption.md`, section 5.3, as corrected there: one term per pair of an honest committed key and a leaf that may hold it | "on paper", with keys in place of leaves |

The status table of the paper now has two statuses, machine-checked and argued, and says where the argument is.

**Numbers and what prints each.** Times were measured again, once, on one isolated x86 core held at 4.0 GHz
(`crates/pqtr-sched/research/out/environment.txt`).

| Number | Program, saved output |
|---|---|
| 8,049 bytes; 11.8 MB of public keys; 1.4 ms for 100 encapsulations | `cargo run --release -p pqtr-sched --example worked_example`; `crates/pqtr-sched/research/out/worked_example.out` |
| Table of the scheme (bytes, encrypt, decrypt); 594 and 690 bytes; 281 ms, 2.8 s; 0.4 ms; 192 nodes, 12.9 kB; 113,288 bytes; summed release 34.9 and 212 kB, 15 and 53 ms, 35 and 221 ms | `cargo bench -p pqtr-sched --bench schedule`; `crates/pqtr-sched/research/out/schedule-bench.out` |
| Table of ticket releases; 74 ms; 1,655 bytes; 1.6 and 3.8 ms; 8 and 2 ms; 535 bytes; 686 bytes; 2 ms per submission | `cargo run --release -p pqtr-sched --example ticket_sizes`; `crates/pqtr-sched/research/out/ticket_sizes.out` |
| 165.5 and 118.8 kB; 131 kB; 1,142 bytes; 0.5 s; 4.85 MB; 0.3 s for the cascade | `cargo run --release -p pqtr-sched --example ticket_bandwidth`; `crates/pqtr-sched/research/out/ticket_bandwidth.out` |
| 168.9 kB; 5,339 bytes; 1.1 GB; about n = 384 (383 against the rounded 430.0 kB, 384 against the cited bound) and 67; 257 kB; 430 times; 0.7 kB per omitted order; two seconds per block; 118.4 kB; 2^-139.5, 2^-60, 2^-211 | `crates/pqtr-sched/research/paper_numbers.py`; `crates/pqtr-sched/research/out/paper_numbers.out` |
| 537, 765 and 768 of 768 coefficients; three rogue keys | `crates/pqtr-sched/research/shared_randomness.py`; `crates/pqtr-sched/research/out/shared_randomness.out` |
| Table of private delivery; 5 ms to decrypt a ticket, and with private delivery 0.4 ms and 0.3 ms to check it; 2 ms per delivery | `research/ef-mempool-a/examples/private.rs`, `research/ef-mempool-a/examples/sizes.rs`; `research/ef-mempool-a/out/private.txt`, `research/ef-mempool-a/out/sizes.txt` |
| 1.43, 9.31, 0.31, 0.85, 17 MB; 38 s per period and 5 ms per slot (from 74.4 ms per 4,096 ticket keys in `ticket_sizes.out`; was 84 s and 10 ms from a fixed 40 µs); 2.5 GB | `research/ef-mempool-a/scripts/costs.py`; `research/ef-mempool-a/out/costs.txt` |
| 0.60 and 0.81 MB | `docs/authentication-layer-checks/costs.py`; `docs/authentication-layer-checks/costs.out` |
| 430 kB (500 entries of 860 bytes); 74.4 kB | not ours: the cited paper (ePrint 2025/1384, read in the mirror) and the companion paper on the lattice scheme. The text says "by the sizes they report" and "as its paper reports" |

Values that changed with the new measurement: every time in the table of the scheme at n = 16, 128, 2,000 and 3 + 100
(the footnote on n = 2,000 is gone); committing 10,000 tags 244 to 281 ms and 100,000 tags about 4 to 2.8 s; a
decision 0.3 to 0.4 ms; a ticketed tag 144-212 to 74 ms; ticket encryption and decryption 2-5 and 4-8 to 1.6 and
3.8 ms; release and check of 1,024 random tickets 18 and 4 to 8 and 2 ms; a submission check 4 to 2 ms; a row
commitment 3 to 0.5 s; the cascade 0.9 to 0.3 s; summed release 7.4, 35, 5.7, 37 to 15, 53, 35, 221 ms (these are now
after the field-additive pad and the signature); private delivery, both time columns; decryption of a ticket 11 and
0.9 to 5 and 0.3 ms; "2.3 ms without the check" is now "1.4 ms of the 3.7 are the encapsulations". One value was wrong
by one: public encrypted shares are below 430 kB up to n = 383, not 384.

**The attestation assumption, checked.** The validator guide of the Ethereum consensus specifications (phase 0, fetched
22 December 2026): "A validator is expected to create, sign, and broadcast an attestation during each epoch", at the
slot of its one committee assignment (the helper that returns a validator's committee, index and slot for an epoch); the Gasper paper says the same ("asked to attest
exactly once per epoch", proof of Proposition 4.12, read in the library's copy). So the projection of 0.60 MB per
slot, which needs every member to sign a vote in two consecutive slots, does not hold for Ethereum as specified. The
paper now states it for a protocol in which every member votes in every slot, and gives 0.81 MB, the figure with two
aggregated certificates, for Ethereum.

**Bibliography.** One file, reduced to the entries the paper cites. The ePrint entries were compared with the first
page of the mirror's copy by title.

### Pending before deposit (the one list; every item still open, once)

Proofs
1. **Any policy chosen after the keys** has an argument and no proof; several ciphertexts with corruption between
   them, challenges to different policies under late corruption, and a ticket policy from an unbounded family are not
   covered.
2. **Summed release**: late corruption with the code's key tree, dealer seed and signed release; corruption after the
   batch is fixed; decoding; the one-time unforgeability behind "an honest member cannot be incriminated".
3. **Pads and private delivery** have no secrecy statement; no countermeasure against two blocks in one slot has a
   proof; the agreement result's failure term has no bound for adversarially generated keys.
4. **A cold reader** for the theories and for Appendix A against them. All readers so far are AI agents of the project.

Code and measurement
5. **Hashed slot keys** are arithmetic and not built. Private delivery was not run on a network, and the possession
   rule was run at seven members.
6. **Times** are one run each on one machine; the table of the scheme and summed release are Criterion medians.

Sources
7. **Reading owed**: Nielsen (CRYPTO 2002) and Daza et al. (2007) are not cited; the search behind "we know of no
   earlier machine-checked proof" covered ePrint titles and not the formal-methods venues; "no concrete ciphertext size
   in the lattice papers" rests on first pages and a text search; the five punctured-tree citations and the earlier
   Ethereum proposal that the post refers to; the WOTS+C argument was not redone for these parameters (the paper says
   so); leanSeal is not cited because its place of publication is not established.
8. **Web sources are not pinned to a commit**: the Ethereum specifications (1/4096, the fast confirmation rule, the
   attestation duty), Herold's post, the drand documentation, Seal.
9. **DOI line** once the deposit exists.

After the cold review (`REVIEW-COLD.md`, section "Resolution")
10. **Build record**: the paper names Isabelle2026 and the AFP of 2026-12-20 (as recorded in the build records of
    22 December) and says the archive contains the record of a build of all sessions. That record, at the
    committed tree `103ef9ef3` or whatever is deposited, is being produced separately and must be in the archive
    before deposit.
11. **Nielsen (CRYPTO 2002)** could not be opened here (the IACR archive is behind a browser check, Springer is
    paywalled); the paper cites Hazay et al. and Yang et al. for "non-committing implies receiver selective
    opening". To cite Nielsen at the random-oracle masking, ember can download
    https://link.springer.com/content/pdf/10.1007/3-540-45708-9_8.pdf by hand; this supersedes the Nielsen half of item 7.
12. **Times of the mempool prototype** (Table 1, Appendix B.5, the private-delivery table) have no record of the
    machine's state; the paper now says so. A rerun on the isolated core with `environment.txt` would remove the
    caveat.
13. **Consistent decryption in the abstract** is stated without its decapsulation-failure term (review F2c, left as
    the usual shorthand; Result 1 states the term).

## Revision 6 (22 December 2026): prior work and what is claimed as new

Applies `RELATED-WORK-NOTES.md` (the literature lane's survey). Changed: the introduction's second and third
paragraphs and one closing clause per contribution; the first paragraph of the ticket section; the "Post-quantum"
row of the requirement table and one paragraph after the key-table arithmetic in the mempool section; three
sentences after Theorem `thm:late`; the whole related-work section, which now ends in "What is new"; the
late-corruption limit; two sentences of the conclusion. The abstract is unchanged (149 words): no claim in it is
affected. `refs.bib` has 20 new entries. Closes item 9 of Revision 5's pending list and the "partial decryption
per ciphertext" reading of the older list (it is `PartDec(dk, id, ctxt)` in their definition).

### What I read for each new citation (local copy unless a URL is given)

| Entry | Read | Our sentence rests on |
|---|---|---|
| Rivest–Shamir–Wagner 1996 (paperbin) | Section 3 in full | agents publish one secret per period, no coordination (quoted), user picks agents and threshold, shares encrypted under the future secret, storage independent of the number of secrets, one-way chain (their eq. 9), "not verifiable" paragraph |
| Reyzin–Smith–Yakoubov 2018/997 | abstract, Construction 1, Theorem 1, the "Flexibility" paragraph, the related-work sentence on Daza et al. | name, static security from CPA-secure encryption, "earlier uses" |
| Champion–Wu–Yamada 2026/1716 | abstract, first paragraph of the introduction | "trivial construction" (their words); ciphertext O~(T) + poly(λ, log N) per bit |
| Goyal–Yadugiri 2026/1609; Afshar–Goyal–Yadugiri 2026/1547 | abstracts, first page | the quoted sentence on compactness; DNF and threshold sizes. 2026/372 is not cited: 2026/1547 says it subsumes it |
| Waters–Wu 2025/1547; Xuan et al. 2026/3379 | abstracts | formulas from pairings, four group elements and a tag; LiSTEn named only |
| Hall-Andersen–Simkin–Wagner 2025/1384 | abstract, introduction, the committee-sampling overview, Remark 3, Section 4 with Table 2 | κ = 40, m ≥ 500 at t ≤ n/3, V = 860 bytes, ciphertext < B + 252 + 861m, Kyber512 and an isogeny key exchange; 500 × 860.33 + 252 = 430,419 bytes against 168 + 1,120n: equal between n = 384 and 385 (ARITH) |
| Choudhuri et al. 2024/669; Bormet et al. 2025/1419 | abstracts; 2024/669 introduction (epoch keys, pending transaction privacy, 80-byte partial decryptions, setup per epoch) | as written |
| Boneh–Laufer–Tas 2025/1254 | abstract | lattice batch scheme with a shared trapdoor. The mirror's copy is titled "Threshold Batch Identity-based Encryption without Epochs"; the survey cites the same number under an earlier title |
| Passerat-Palmbach 2026/1643 | abstract, Sections 2.5 to 2.7 by search | the four properties and the quoted sentence |
| Bellare et al. 2011/581; Hazay et al. 2015/860; Yang et al. 2020/1080; Pan–Zeng 2023/1682; Jaeger–Tyagi 2020/765 | abstracts; Yang et al. Section 3 by search (non-programmable oracle); Jaeger–Tyagi Section 3 and Appendix B | as written. Jaeger–Tyagi is about symmetric encryption and pseudorandom functions, and the paper says so |
| Canetti–Halevi–Katz 2003/083 | the paragraph on the trivial solution | one key pair per period |
| Rabin–Thorpe TR-22-06 (paperbin); Campanelli et al. 2021/1423; Kim et al. 2024/1311 | abstracts | one sentence each |
| Seal design page | fetched 22 Dec 2026, read as text | sender-chosen servers and threshold, Boneh–Franklin on BLS12-381, keys returned to authorized users, "post-quantum primitives are planned" |

### Pending before deposit (added) (superseded by the one list under Revision 7)

1. **Nielsen, CRYPTO 2002** (non-committing encryption in the random-oracle model) is the usual reference for the
   masking argument after Theorem `thm:late`. No local copy; not opened; not cited. The paper cites Hazay et al.
   for the link between non-committing encryption and receiver security, which their abstract states.
2. **Daza, Herranz, Morillo, Ràfols 2007**, the earlier share-and-encrypt that Reyzin et al. point to: not opened,
   not cited by name.
3. **"We know of no earlier machine-checked proof"** rests on the literature lane's search of ePrint titles through
   2026/3410. Nobody searched the formal-methods venues (CPP, ITP, CSF, the AFP index).
4. **"We found no concrete ciphertext size in these lattice papers"** rests on abstracts, first pages and a text
   search for byte counts in 2026/1716, 2026/1609, 2026/1547, 2026/372 and 2026/3379. Nobody read their parameter
   sections.
5. **Reyzin et al.'s title.** The mirror's copy reads "Homomorphic Ad Hoc Threshold Encryption for Scalable MPC";
   `RELATED-WORK-NOTES.md` has "Compact Homomorphic ...". `refs.bib` follows the mirror's copy. Check the ePrint
   page for the current title and the published venue.
6. **leanSeal** (Buterin, Dao, Drake, "A Committee-Free Encrypted Mempool from Hashes Alone", dated October 2026,
   in paperbin without an ePrint number or URL) is not cited: I could not establish where it is published. It is
   relevant to the mempool section (hash-based time-lock puzzles, optionally combined with a threshold committee
   so that left-out transactions stay private). Decide whether and how to cite it.
7. The earlier Ethereum proposal that Herold's post refers to is still unread (older list).
8. Venues: the new ePrint entries give a venue only where the first page of the local copy states one.

## Revision 5 (22 December 2026): the paper as it now stands

Takes in "Revision 5 input" (four parts, end of this file), the block-wide receipt (`7949932`) and the shared
authentication layer (`4eada17`). Where an older section disagrees, this one is current. I read the theorem
statements and game definitions in the `.thy` files, the code at `73ccdea` (and the diff of `a63548f`) and the reports. I ran no test, no
mutation and no Isabelle build. `CR/` theories are the working tree's (not committed there).

### Claims and evidence

| Paper | Evidence |
|---|---|
| Abstract, secrecy sentence | `leaf_ggm_secrecy` (static), `adaptive_secrecy_ggm` (one ciphertext, later corruption). The seed hash is not an oracle in the second; scope is in the late-corruption subsection and the limits |
| Schedule: an aggregate leaf holds a one-time key and no seed hash | `master.rs`, `linear.rs` (READ); README "Linear release"; test `a_sum_release_is_signed_by_the_leaf_key` |
| Lanes: wiping of punctured nodes, the defect | `c9b146d`; `tests/erasure.rs` (3 tests); `mutate_erasure.py` 3 of 3 (pqtr-a-2, second correction) |
| Summed release: three rules, signed sums | `release_sum`, `verify_sum`, `verify_equivocation`, `combine` (READ); `Resolver::submit_batch`, `verify_wrong_batch`; `two_batches_open_one_mask`, `altered_share_is_a_known_shift`; tests named in report-isa-consA-sync 1.1 (n = 4, t = 2; 2 and 3 of 7 altered at t = 3) |
| Theorem `thm:leaf` | `leaf_ggm_secrecy`, theory `Leaf_Hiding_GGM`; FIPS 203 Algorithms 16 and 18 as quoted in the LEAF report |
| Theorem `thm:late` | `adaptive_secrecy_ggm`; per leaf and bit q_P/2^256 (the theory's 2(qp0+qp1)δ per leaf); `adaptive_secrecy_labelled`; `cpa_redA_random`; `act_is_enc_with` |
| Proposition `prop:ticket`, several ciphertexts | `ticket_adaptive_secrecy`; `ticket_multi_secrecy` (the theory's n + 1 is the paper's k); eight hiding terms: TIX report section 3 |
| Theorem `thm:routem`, several tags | `route_m_seeded_ind_cca`; `route_m_tags`, whose locale is `route_m`: independent keys, uniform dealing, unsigned raw sums |
| Theorem `thm:recipient`, mixers | `recipient_cca_secrecy`, `mixer_unlinkable`, `cascade_layer_unlinkable` |
| Receipts: 14 + 110R + 3,311a bytes; 168.9 kB at a = 51 | `Receipt::encode`, `Grant::LEN`, `encode_acks` (READ; ARITH) |
| Mempool: 0.85 MB to 8 kB, total 0.60 MB, 0.81 MB with certificates | `docs/authentication-layer.md` sections 8, 9; `costs.out` item 4. A projection; the paper says so. The attestation signatures are not counted |
| Mempool prototype signs its own receipt | `research/ef-mempool-a/src/slot.rs`, `decide` (READ) |
| Tests 24 (16 unit, 8 integration), 36 of 36 | pqtr-a-2, second correction. The 36 contain the 15 of the earlier correction. First run 35 of 36; the survivor and its twin were killed after a test case was added |
| Library about 13,000 lines | `wc` at HEAD, `src` and `tests` |

### Pending before deposit (superseded by the one list under Revision 7)

1. **Ticket mutation list is stale.** 7 of the 48 mutations in `mutate_tickets.py` no longer match
   `reservation.rs` exactly once since `7949932`: `receipt-dated-after-freeze` (2 matches), and with no match
   `receipt-short-quorum`, `receipt-repeated-signer`, `receipt-other-holder`, `receipt-other-funding`,
   `honest-ack-reassigns`, `honest-ack-after-freeze`. Repair the list, add mutations for the new rules (whole
   receipt or none, excerpt path, grant count), re-run, and drop the footnote of the test table.
2. **Seed hashes of ticket keys that decapsulate.** Pads and private delivery (`ef-mempool-a`) decapsulate chosen
   ciphertexts under ticket keys whose leaf commits to seed-leaf hashes. The hiding argument does not cover such a
   key. Summed release was fixed by dropping the hash. Decide the same here, or prove it. The `Sealed`
   lanes of `a63548f` (committed while this revision was written) have the same shape: seed leaves committed,
   `Master::sealed_seed` used privately. The paper names them only as a key use that no theorem covers.
3. **Checked theory still open**: the seed hash as an oracle in the adaptive game and in the ticket chain; for
   summed release a member corrupted between key generation and its release, interleaved tags, tree-derived keys
   and several tags in one statement, evidence soundness; for tickets a policy per challenge, challenges across
   outcomes, late corruption; for late corruption a policy chosen after the keys and several ciphertexts; several
   challenges per recipient key; the whole cascade; the sum over outcomes for `branch_secrecy`.
4. **Paper proofs to check**: the four extensions listed after Theorem `thm:late`; (q_H + n)/2^256 per hiding term
   in the adaptive game and for tickets.
5. **No cold reader** has read the theories of the consA-sync lane. The workshop tree that holds them is not
   committed. `Consensus_Release_A` was built under its own name (34 theories, 15,142 lines, 22 Dec 04:36; from
   the report, log not read by me). Items 1 and 2 of the older pending list are closed to that extent; its items
   3 (first and third clause) and 4 are closed.
6. **Measurements**: summed-release times precede the field-additive pad, the signature and its check; no time for
   a one-time signature inside `release_sum` or `combine`. Items 7 and 8 of the older list stand.
7. **Test counts**: a run of 89 library tests is reported at `c9b146d`; the 4 tests of `tests/anon.rs` and
   `tests/rows.rs` are not in it, and `anon.rs` changed in `7949932`.
8. **Authentication layer**: not wired into the mempool prototype. The projection needs every member to sign an
   attestation in two consecutive slots; check that against Ethereum's attestation duties before leaning on it.
9. **Related work to add**: 2015/860, 2011/581, 2020/765 (item 5 of the older list). Items 6 and 9 there stand.
10. The README's "Threshold argument and limits" still says there is "no completed proof for this code and no
    adaptive post-ciphertext opening bound"; that sentence is out of date.

## Editorial pass (22 December 2026, after `6884b69`; takes in "Revision 4 input")

ember's instruction: process narration comes out of the paper. Results are stated as machine-checked in
Isabelle/CryptHOL or as proved or argued on paper; limits stay; nothing about who built or read what. This pass
also takes in the late-corruption theorem (the "Revision 4 input" section at the end of this file, and
`PQTR/docs/reports/pqtr-a-late-corruption.md` §2, §3, §7–§9, READ-ME) and the paper-sentence corrections of two
audits of the newest theories (`CR/lanes/L4-crypthol-games/audit/audit-4.md` P1-5, P1-6, target-4 P2 list, §5;
`audit-4-astra.md` P1-7 to P1-9 and its SR table, READ-ME). Where this section and an older one disagree about what
the paper says, this section is current. 18 pages before, 19 after (the new theorem).

### Changes of substance

| Place | Change | Source |
|---|---|---|
| abstract, §1, new §6.3 (Theorem `thm:late`), Table 5 row, §6.7, §8, §9 "Late corruption", §10 | Late corruption: `adaptive_secrecy` stated for independent seeds, one ciphertext, stage zero without oracles, classical oracles; bound Σ_b Σ_{l∉O₀}(IND-CPA + π) + 2q_D/2^256 + body; π ≤ q_P/2^256 on paper and carried as a term in the checked statement; four extensions "proved on paper" (tree-derived seeds with the punctured master, tickets, several ciphertexts, recipient mode), policy chosen after the keys costs the number of honest committed keys | Revision 4 input; report §3, §5, §7 |
| §3.7 "What remains by design", §6.5 after Theorem `thm:routem`, §9 "Summed release", abstract | every honest member must sum the same batch; puncturing is per member; the subtraction attack when n − |C| ≥ 2(t − |C|); the game omits seed hashes and the tree; ideal dealing; all challenges at once | audit-4 P1-5, P1-6, target-4 P2-3, P2-4; astra P1-8 |
| Theorem `thm:routem`, Table 5 | PRF with two queries under each of H independent keys; 2H·(decapsulation failure) + 2L·(coincidence), H = N(n−|C|), L = N(N−1)(n−|C|); "contained" means header, masked vector and KEM ciphertexts | audit-4 target-4 P2-2, P2-5; astra P1-7, P1-8. The two audits agree. |
| §4.8 | "For S fixed in advance there is no factor at all" now says the tree costs no factor and the choice of ticket still costs the sum; `adj_leak` is equality of winning probability for the restricted game; corrupted members are rogue keys; "two hiding terms per key" is now "its bound carries hiding terms", and the seed hashes of the game are called an abstraction of the code's indexed hashes | audit-4 target-4 P2-8, P2-9; astra P1-9 (it counts eight terms per honest leaf occurrence by direct substitution; the paper no longer gives a count) |
| §1 | "Tickets have ... a written proof sketch" now names the machine-checked fixed-ticket statement | audit-4 §5, p3:140 |
| §6.4 | the labelled-KEM repair does not carry over to summed release | audit-4 P1-6 |
| Table 5 | `branch_secrecy`: both outcomes fixed in advance | audit-4 target-4 P2-10 |
| §3.7 | "proves this for every field and size" now "proves the algebraic statement, with ideal sharings"; the pad's digest is of header, masked vector and KEM ciphertexts | astra SR table, lines 349–356 and 367–368 |
| §1, §8 | "Deployed systems ... use pairings" names the three systems (TrX is a prototype, as in paper 1); lattice threshold KEMs described as paper 2 describes them | second critique of paper 1, item 11; paper 2 §12 |

Not applied: astra's remarks on lines 990 (what travels with a ticket key) beyond the "abstraction" clause, on
`cca1_game`'s name, and on line 66 ("needs actual erasure and exclusion": the sentence already says "left out of a
block" and §4.2 says the claim is about members that erased).

### Pending before deposit (superseded by the one list under Revision 7)

1. **Build under the sessions' own names.** `Consensus_Release_A` has 17 theories and 7,251 lines with
   `Round_Pad` (audit-4), plus `Secrecy_Adaptive.thy` (876 lines) and `Secrecy_Adaptive_Instance.thy`. Thirteen
   theories were built under the session's own name; `Route_M`, `Route_M_CCA` and `Tickets` under a private name
   on a second machine; the two late-corruption theories under private names on the Mac (`LC_A`, `LC_Late`,
   11 s). The session has not been built with all of them. The paper no longer says any of this.
2. **Cold reader.** Audit-4 and its second reading have now read `Route_M`, `Tickets` and the round statements;
   nobody but its author has read `Secrecy_Adaptive.thy`. All readers are AI agents within the project.
3. **Paper proofs to check or mechanize**: π ≤ q_P/2^256 (report §3, Lemma A second half); the four extensions of
   Theorem `thm:late` (report §5, §6); the sum over tickets in Proposition `prop:ticket`; the random-oracle bound
   for the seed-hash hiding term; `rom_secrecy` for plain events over the labelled KEM.
4. **Batch agreement for summed release is not enforced by the library** (`linear.rs` `release_sum` takes the
   orders from its caller). Either bind the batch to a decision in the code or keep the limit. Stale comments in
   `Route_M.thy:17-18` and `Linear_Release.thy:379, 465` (audit-4 target-4 P2-1).
5. **Related work to add** (Revision 4 input): Hazay–Patra–Warinschi 2015/860, Bellare–Dowsley–Waters–Yilek
   2011/581, Jaeger–Tyagi 2020/765; Fuchsbauer et al. 2014/416 is already cited. First pages only were read.
6. **Reading owed**: the five punctured-tree citations were from memory; Champion–Wu–Yamada from its abstract;
   Hall-Andersen–Simkin–Wagner's release (a partial decryption per ciphertext) was an earlier reading not repeated,
   and the sentence is out of the paper; the earlier Ethereum proposal the post refers to is unread; of Ethereum's
   documents only the specification files in the references and the introduction of the three-slot-finality paper
   were read; the WOTS+C argument was not redone for our tweaks (still said in §4.4).
7. **Measurements**: Criterion point estimates from one run on a 12-core arm64 laptop at load about 7 for
   construction A; single runs at load 48 to 90 for tickets and the mempool prototype (Table 4: a shared
   24-thread machine); Table 6 times were measured on a format two bytes shorter; the n = 2,000 decryption was
   measured once before a fix; the 100,000-tag commit had a wide interval; summed-release times precede both
   repairs. The paper keeps "single runs ... upper bounds" and the two caveats that change a number.
8. **Mutation runner details** (out of §7.4): files restored and compared byte for byte; later runs count a
   survivor only on positive evidence that the tests ran; several gaps found by reading tests against the
   mutation list before a run; two "survivors" were artefacts of a broken or stale build; the nine mutations of
   the first pass were not re-run on later code; the 19 summed-release tests (13 unit, 6 integration) pass after
   the second repair in two separate runs.
9. **Companion archive, DOI, companions' references**: as in section 3 below.

### Text moved out of the paper, verbatim

- Abstract: "the newest theories, among them the one for summed release, whose writing exposed a leak that is now
  repaired, were built under private session names and no cold reader has seen their statements"; "timings are
  from shared machines".
- §1 (ii): "Sixteen Isabelle/CryptHOL theories"; "Three of them, built last"; "which is now repaired"; "Both are
  reported."
- §3.1: "and an internal audit broke it by permuting the tree".
- §5.3: "An internal cold audit of a later proposal made the counterexample explicit"; "The original proposal
  used Reed–Solomon codewords as indices"; "This variant is arithmetic and a script. It is not built, and the
  proposal's prototype has no KEM in it."
- §5.5: "two unpublished constructions from the same project, whose reports are in the companion archive"; "their
  columns come from their own reports"; "its report makes no claim of 128-bit security"; "that nobody has built or
  sized".
- §6 head: "One Isabelle session built on CryptHOL holds the results of this section: 16 theories, 6,964 lines
  with comments, none with an unfinished proof. Thirteen of them were built under the session's own name. Three
  more were added last and built, together with the thirteen, under a private session name on another machine.
  Every statement cited here is proved in full"; "The model was rewritten to follow the code after the code was
  finished. An earlier adaptive model with nine unfinished proofs was set aside."; Table 5's caption "in the three
  theories that were built last, under a private session name".
- §6.4: "The lane that wrote the ticket argument found this by reading the theory against the code."
- §6.5: "Three theories were finished last: summed release as a game, its reduction to single-key IND-CCA, and
  branches and tickets on the tree."; "which the code prevents by puncturing" (wrong: see above); "How these were
  built. The session file now lists the three theories. They were built clean together with the other thirteen,
  from files that the proof report states are byte-identical to the archived ones, under a private session name on
  a second machine. The session has not been rebuilt under its own name since they were added."
- §6.6: "Out of scope of every secrecy statement. Corruption chosen after the ciphertext exists. The opened set is
  a parameter fixed before key generation. A member that releases an honest seed after a ciphertext was sealed to
  another atom of the same policy is covered. An adversary that picks whom to corrupt after seeing the ciphertext
  is not." (superseded by Theorem `thm:late`); "Trust. The theories were written in two days by AI agents within
  the project, and the session has not been audited by anyone. No cold reader has seen these statements. For this
  paper the statements of the cited theorems were read against the text, in the theory files or as quoted in the
  proof reports, and the log of the clean build of the thirteen was read. The build of the last three is known
  from its report. Nothing was rebuilt for this paper."
- §7: the machine descriptions and runner details (items 7 and 8 above).
- §8: "by an earlier internal reading that we did not repeat"; "We read only its abstract, and an earlier internal
  reading found no concrete parameters in that line of work."; "by an internal reading of their abstracts and
  protocol sections"; "We cite these five from memory of their results and did not re-read them for this draft.";
  "We did not read that proposal."
- §9: "We have neither a proof nor an attack." (late corruption, superseded); "Timings were not re-measured after
  either repair."; the sentence on which Ethereum documents were read; "Shared machines"; "Review. The code,
  proofs and reports were produced in a few days. Internal cold audits by AI agents found several of the defects
  reported here. Nothing has been reviewed by anyone outside the project."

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

## 3. Pending before Zenodo (superseded by the one list under Revision 7)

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

Statements read in the `.thy` files: `route_m_ind_cca`, `mcca_le_pcca` (the name since the single-key game was renamed), `length_hp`, the head of `cca1_game`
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

## Revision 5 input (22 December, lane consA-sync, late corruption; `main.tex` not edited by that lane)

Supersedes the scope words of "Revision 4 input" wherever they say "independent seeds", "one stage without
oracle access" or "not formally linked". Source: `docs/reports/pqtr-a-late-corruption.md` §10 and the lane's
part report `report-isa-consA-sync.adapt.md`. Theories `Secrecy_Adaptive`, `Secrecy_Adaptive_GGM`.

### What the paper may now state

1. **Late corruption with the seeds the code uses.** Machine-checked (`adaptive_secrecy_ggm`): construction A
   is secret, in the random-oracle model for the pad and derivation hashes and from IND-CPA of the KEM,
   against an adversary that after seeing the ciphertext asks for released seeds and for the tree nodes that
   corrupted members hold, as long as what it has opened does not satisfy the policy. Seeds are leaves of
   each member's puncturable tree. An erased path is not opened by a later corruption.
2. **The bound.** Per leaf whose key is not opened from the start: two IND-CPA advantages, `2 q_P / 2^256`
   (q_P = pad queries of both stages), and for each challenge bit one advantage against the tree generator per
   bit of the key's path and one against the seed expansion. Plus `2 q_D / 2^256` and one one-time advantage
   against the body. No factor in the number of queries on a computational term, no guess of a leaf or of a
   punctured position. The `q_P/2^256` term is now proved, not carried.
3. **Oracle access before the challenge** is in the checked game: the adversary queries both hashes before it
   names the context, the rogue keys and the messages.
4. **The ciphertext** of the checked game is `enc_with` of the static theory with an additive mask
   (`act_is_enc_with`), which `enc_with_is_seal` identifies with the sealing function.

### What it may not state

* That the checked late-corruption game contains the published seed hashes as a random oracle. Checked is the
  theorem for keys that carry any fixed function of the seed, with two hiding terms per IND-CPA reduction
  (`adaptive_secrecy_labelled`); the hash as an oracle and the bound `(q_H + n)/2^256` on a hiding term are a
  written argument. (For static corruption that step is checked in the same lane, theory `Leaf_Hiding`.)
* Corruption chosen adaptively *before* the challenge with the context, rogue keys or messages depending on
  it; a policy chosen after the keys; several challenge ciphertexts; tickets and delivery to a recipient under
  late corruption (written arguments, report §5 and §6); quantum queries.
* "Corrupt returns the member's state" as the literal oracle: the game's oracle is per node and gives at
  least that.
* Forward secrecy beyond "a member that erased": the statement assumes erased values are gone
  (`Master::puncture_prefix` was changed in this lane so that they are).

### Sentences

| Place (lines of `main.tex` at `f582780` or as Revision 4 left them) | Becomes |
|---|---|
| Abstract and §1, "for independent seeds and one ciphertext" | "for one ciphertext, with the tree-derived seeds of the implementation" |
| §6 table, row `adaptive_secrecy` | split in three rows: `adaptive_secrecy` (abstract key material, closed bound), `adaptive_secrecy_ggm` (tree-derived seeds, node-level corruption), `adaptive_secrecy_labelled` (keys carrying a function of the seed, hiding terms explicit); add `cpa_redA_random` (a uniform KEM key is named with probability at most q_P/2^256) |
| §6.6 "Also not covered", the sentence "The late-corruption theorem is for independent seeds, one ciphertext and a stage 0 without oracle access; its ciphertext is not formally linked to the sealing function" | "The late-corruption theorem is for one ciphertext and a policy fixed before the keys; the set opened before the challenge is fixed in advance; the published seed hashes enter it as a function of the seed with explicit hiding terms, whose random-oracle bound is checked only for static corruption." |
| §9 "Late corruption" | keep Revision 4's sentence and replace its scope clause by: "The checked statement covers tree-derived seeds and the corruption of members' states; it does not cover several ciphertexts, a policy chosen after the keys, or tickets." |
| §10, "Carry the late-corruption theorem to tree-derived seeds and tickets in the checked theory" | "Carry the late-corruption theorem to tickets, to several ciphertexts and to the hash oracle for the published seed hashes." |

Pending before deposit, added by this lane: the adaptive hash-oracle step (bad event: the hash is asked at
the seed of a key that is not opened; bound (q_H + n)/2^256 per hiding term, four hiding terms per leaf).

## Revision 5 input, part 1 (22 December, lane consA-sync: seed hashes; recipient and mixer keys; `main.tex` not edited by that lane)

Sources: `docs/reports/pqtr-tickets-proof.md`, "Update, 2026-12-22"; `docs/reports/pqtr-a-2.md`, "Addition,
2026-12-22"; the lane's part report `report-isa-consA-sync.leaf.md` (workshop tree), which has the theorem
statements, the FIPS 203 and library quotes, and the build lines.

### What the paper may now state

1. **Static secrecy covers the published seed hashes** (closes "Pending before deposit" item 3, last two
   clauses, for plain events). Theorem `leaf_secrecy` / `leaf_ggm_secrecy`: in the game every public key is
   the pair (encapsulation key, hash of the seed), the hash is a random oracle the adversary queries, and the
   advantage is the bound of Theorem `thm:static` for ML-KEM's own public key plus
   2 · h · (a + q_H) / 2^256, with h the number of honest keys in the policy, a the number of keys in the
   policy and q_H the number of hash queries. No lattice assumption enters the added term. The sentence at
   §6.4 (l. 996–1003 at `6884b69`) that bounds the hiding term "on paper" can be replaced by a citation of
   the theorem; "two hiding terms per key" (l. 586) becomes "one term per honest key and challenge bit".
2. **The fact it rests on, with its source**: the ML-KEM seed is d ‖ z; FIPS 203 Algorithm 16 computes the
   encapsulation key from d alone and puts z into the decapsulation key, where Algorithm 18 uses it only for
   the rejection value J(z ‖ c). Cite FIPS 203 for this; the library splits the 64 bytes the same way.
3. **Why this needs "no decapsulation before release"**, and what was done where that fails: for summed
   release members decapsulate under unreleased keys, the argument does not apply, and the code no longer
   publishes a seed hash for those keys. (The parent lane's notes say what the leaf holds instead.)
4. **Release to a recipient holds under chosen-ciphertext attack on the recipient**: Theorem
   `recipient_cca_secrecy`. A party without the recipient's key, holding every member's seed, choosing the
   message key and the policy layer, and given the recipient's decryption of any other ciphertext before and
   after the challenge, has advantage at most 2 δ + 2 Adv^{ind-cca}_{KEM} + 2 Adv^{prf} + Adv^{ot-cca}_{body},
   with δ the decapsulation-failure probability. Row for Table 5; §6.6 / §9 may drop "a recipient's key …
   also decapsulate[s] chosen ciphertexts" from the open points.
5. **One honest mixer hides which purchase a listed key came from**: `mixer_unlinkable` and
   `cascade_layer_unlinkable`, for two honest items and one honest mixer, with the layers' coins expanded from
   the buyer's 32 bytes as the code does. Assumptions: the recipient bound above, and that the expansion's
   outputs for one commitment are indistinguishable from independent coins.

### What it may not state

- That ticket keys' seed leaves are covered by a checked random-oracle bound: `ticket_static_secrecy` keeps the
  hiding term as a named assumption (unless the ticket part of the lane reports otherwise).
- That the late-corruption theorem covers the seed hash, on the strength of this part (see the lane's adaptive
  part).
- Anything about the cascade as a whole: several mixers, more than two buyers, robustness. A batch that holds
  one honest item without the other is outside the game.
- Several challenge ciphertexts to one recipient key; recipient anonymity.
- Modelling assumptions to name once: the seed hash (Keccak-256) is a random oracle independent of ML-KEM's
  internal hashing and of the SHAKE256 seed derivation; SHAKE256 under different labels is treated as
  independent functions.

## Revision 5 input, part 2 (22 December, lane consA-sync: tickets; `main.tex` not edited by that lane)

Source: `lanes/L4-crypthol-games/report-isa-consA-sync.tix.md` (workshop tree); theories `Tickets`,
`Tickets_Adaptive`, `Tickets_Multi`. Built in one session beside their ancestors under a lane-private name. The
build of `Consensus_Release_A` under its own name is the lane parent's.

### What the paper may now state

1. **Proposition `prop:ticket` is machine-checked** (`ticket_adaptive_secrecy`). The game: corrupted members fixed
   before the keys, not satisfying the policy; the adversary sees every honest member's ticket keys and seed-leaf
   hashes for the tag and anything else derived from the same masters beside the tag's path; it names the
   challenge ticket; after the ciphertext it names the lane's outcome and the included set; it receives every
   honest release and every kept state; it loses if the resolution includes its ticket. All stages query the
   key-derivation oracle. Bound: the sum over the M tickets of the fixed-ticket bound, for lossless later stages
   and at most q oracle points.
2. **Several ciphertexts** (`ticket_multi_secrecy`): n + 1 challenges to tickets of one tag, chosen one after
   another, one resolution that spares all of them; the bound is n + 1 times the single-challenge bound, with n
   more oracle points in the budget.
3. The checked game hashes the ticket's index with the seed, as the code does. "as an abstraction of the code's
   indexed seed-leaf hashes" can go: the labels are indexed. What remains an abstraction is that the game shows
   every leaf hash, where the code shows them through a Merkle root.
4. The adversary may name the lane's outcome, not only the included set.

### What it may not state

* That the hiding term is bounded inside the ticket theorems. They carry the IND-CPA term of the KEM whose key
  has the seed-leaf hash; `labelled_cpa` turns it into IND-CPA plus two hiding terms; there are four such IND-CPA
  terms per honest leaf, hence **eight hiding terms per honest leaf and ticket**. The random-oracle bound for a
  hiding term is checked for the static theorem on plain tags (`Leaf_Hiding_GGM`), not for tickets.
* Corruption between the ciphertext and the resolution; a different policy per challenge; challenges to
  tickets of different outcomes of one lane.
* "No factor at all" for S fixed in advance, as a secrecy claim (Revision 4 already narrowed this to the tree).
* A sum over outcomes for branches: `branch_secrecy` has both outcomes fixed before the keys.

### Sentences

| Place (`main.tex` at `0122b70`) | Becomes |
|---|---|
| 555-556, "The statement for a ticket fixed in advance is machine-checked. The step from there … is argued on paper." | "The statement is machine-checked, for a ticket fixed in advance and for a ticket the adversary picks." |
| 558-559, the game | add "and whatever else those members publish from the same master" after "seed-leaf hash of every honest member"; replace "the included set S" by "the lane's outcome and the included set S" |
| 561, the proposition's label "the sum is argued on paper; each term is machine-checked" | "machine-checked" |
| 577-585, "What is checked … several challenge ciphertexts." | keep the list; add `ticket_adaptive_secrecy` (the sum) and `ticket_multi_secrecy` (n + 1 ciphertexts, factor n + 1); "Not machine-checked:" keeps only "the bound for the hiding term in the random-oracle model, as part of the ticket bound" |
| 582-583, "as an abstraction of the code's indexed seed-leaf hashes" | "indexed as in the code; the game shows every leaf hash, the code a Merkle root over them" |
| Table row 908 | add the two theorems; assumptions column: "the bound of `ggm_secrecy` for the KEM whose key carries the seed leaf, summed over the M tickets (and over the challenges)" |
| Table row 907, `branch_secrecy` | add "both outcomes fixed in advance" (audit-4, still pending if not yet applied) |
| Table row 909, `labelled_cpa`, "costs two hiding terms on top of IND-CPA" | add "per IND-CPA term; the static bound has four per honest leaf" |
| 1229, "The sum in Proposition `prop:ticket` is argued on paper and not machine-checked." | "The random-oracle bound for the seed-leaf hash is not part of the checked ticket statements, and corruption between the ciphertext and the resolution is not covered for tickets." |
| 998 and 1210, lists that name "several ciphertexts" and "tickets" as paper arguments | for static corruption, tickets and several ciphertexts to tickets are now checked; under late corruption they remain paper arguments |

Pending before deposit, added by this part: restate the ticket chain over `Leaf_Hiding_GGM` so that the hiding
term is a number in the ticket bound.

## Revision 5 input, part 3 (22 December, summed release; `main.tex` not edited by that lane)

Code: pqtr `1b21b90` (one batch per tag, signed sums, no seed hash in an Aggregate leaf) and `c9b146d` (a puncture
wipes node values where they are stored). Theories: `Route_M_Code`, `Route_M_Tags` (new), `Route_M_CCA` (the
single-key game is renamed `pcca_game`: one challenge, then one list of decapsulation queries; it was never CCA1).
Report: `report-isa-consA-sync.md` with the consensus-release paper, §1; `docs/reports/pqtr-a-2.md`, second
correction of 22 December.

### What the paper may now state

1. **The batch is common by construction of the library.** A member sums only the batch whose digest its lane's
   decision carries; the chain fixes one batch per aggregate lane; a decision exists only after the local commit of
   the block that fixed it. Replace §3 "What remains by design. Every honest member must sum the same batch.
   Puncturing stops one member from summing twice for a tag, but the library takes the batch from its caller, and
   only the decided block can make it common." by: "Every honest member must sum the same batch: two thresholds of
   members that summed batches differing in one honest order would release that order by subtraction whenever
   n − |C| ≥ 2(t − |C|) (lemma `two_batches_open_one_mask`). The library therefore gives a member no choice. The
   block that lists a tag's orders fixes their batch digest, once per tag, and a member sums that batch and no
   other, after its own commit of that block." In §6.5 and §9 drop "Nothing in the library makes the batch common"
   and the first of the "five things outside" the theorem.
2. **Sum releases are signed, and a second batch leaves evidence.** A member's leaf for the tag commits a one-time
   key (the WOTS+C of §4.4); the release carries a signature over the batch digest and the sum. Two differing
   signed releases of one member, or one signed release for a batch the chain did not fix, convict it. This is
   accountability, not prevention: t members that kept their keys can sum a second batch in private. A signed sum
   is not a correct sum; a builder still shifts a member's sum by an amount it knows (lemma
   `altered_share_is_a_known_shift`: same verdict of the batch rule, same honest orders counted, the sum moved by
   the difference of the padded shares), and decoding corrects it. Keep "The sharing is not verified."
3. **Theorem `thm:routem` for the code's keys and dealer.** New statement `route_m_seeded_ind_cca`: the same
   theorem in a game where each honest member's KEM key and release key come from its tree (the adversary holds
   every node beside the tag's path, that is the member's state after the puncture and everything its other tags
   are derived from), no hash of the seed is published, and each order's mask and coefficients are expanded from
   one seed. The bound gains, per challenge bit, the tree's terms (one generator advantage per bit of each honest
   member's path, one expansion advantage per honest member) and one advantage against the dealer's expansion over
   N independent seeds. Of the "five things outside" this removes the second (fresh keys without the tree; the
   seed hash no longer exists for these keys) and the third (ideal dealing). Corruption of a member after its
   release is covered at no cost. Still outside: a member corrupted between key generation and its release;
   decoding; the link to the companion paper's IND-CCA game; all N honest orders chosen at once; the
   pseudorandom function under many keys.
4. **Several tags.** `route_m_tags`: for T tags played one after another, the adversary carrying its state from
   tag to tag and seeing all keys at the start, the advantage is at most the sum of T single-tag advantages of
   explicit reductions. Not covered: tags whose orders and batches interleave; in that theorem the tags' keys are
   independent (the tree is in item 3's theorem, and the two are not composed).
5. **The seed-hash caveat for summed release goes away on the code side.** §6.4's sentence "No party decapsulates
   under an unopened key on the seed-release path" stays true for the seed-release path; for summed release say:
   "A key that members decapsulate with has no published seed hash: its leaf commits the key of the member's signed
   sum instead. (Decapsulation uses the half of the seed that the encapsulation key does not depend on, so the
   hiding argument would not carry over.)"
6. **Erasure.** If the paper says that a punctured master holds nothing from which an erased seed follows, it may
   add that this is tested at the allocator: no freed block holds a node value the master had before a puncture.
   It was false for freed memory before `c9b146d`.

### Numbers that changed

- §7.4 mutation table: summed release is now 36 of 36 (was 15 of 15), after one survivor in the first run that a
  missing test case explained; erasure 3 of 3. Tests of summed release: 16 unit and 8 integration (was 13 and 6);
  3 erasure tests.
- §6 head count of theories: the session `Consensus_Release_A` now lists 34 theories.
- Summed-release timings predate the signature (a release now costs one WOTS+C signature, a `combine` one
  verification per sum: 3,060 chain steps each). Not re-measured.

## Revision 6 input (22 December 2026, lane `consA-rest`: the proofs and code changes after `consA-sync`; `main.tex` not edited by that lane)

Sources: `CR/lanes/L4-crypthol-games/report-isa-consA-rest.md` and its part reports (`.hash`, `.tix`, `.sum`,
`.rcpt`, `.rk`, `.code`, and the later `.sum2`, `.hash2`, `.tix2`, `.rk2`, `.rkc` where present). Every theorem
named here is in session `Consensus_Release_A` of `CR/isabelle/ROOT` unless a session is named.
Built under the sessions' own names on 22 December 07:27, from a copy whose theory files are byte-identical to `CR/isabelle/`:
`Finished Consensus_Coupling (0:00:56 elapsed time, 0:01:56 cpu time, factor 2.08)` (9 theories),
`Finished Consensus_Release_A (0:04:35 elapsed time, 0:11:49 cpu time, factor 2.58)` (49 theories; it now names
`Consensus_Coupling` in a `sessions` line, for `Round_Joint`). The files and the two session entries are in
`CR/isabelle/` and its `ROOT`; that tree is not committed. Parts still in work when this was written are marked
"in work"; a dated addition below this section says how each ended.

### Theorem names, by sentence of the rewrite (`NOTES.md` section 3)

| Piece | Theory: theorems | The paper may state | The paper must not state |
|---|---|---|---|
| Seed hash as a random oracle inside the late-corruption game | `Secrecy_Adaptive_Hash`: `adaptive_hash_hop`, `adaptive_hash_secrecy`, `adaptive_hash_secrecy_ind`; `Secrecy_Adaptive_Hash_GGM`: `adaptive_hash_secrecy_ggm`; instances `ex_hash`, `ex_hash_ggm` | machine-checked. The adversary sees with every key a hash of its seed, queries the hash before and after the ciphertext, opens seeds or tree nodes after the ciphertext. Bound: the late-corruption bound for plain IND-CPA (encapsulation key only), plus per key not opened from the start 2(n + q_H)/2^256 and, with tree-derived seeds, two tree advantages for the path to that key. One hiding term per honest key and challenge bit; no named hiding term is left | that the tree costs nothing for the hash (it costs one tree term per honest key and bit); quantum queries |
| Policy chosen after the keys | `Secrecy_Adaptive_Hash_Policy`: `policy_secrecy`, `hp_split`; instance `ex_pol` | machine-checked: for a sender that chooses, after seeing the keys, among n policies of one shape (same gates and leaf positions, any committed key at any leaf), the bound is the sum of the fixed-policy bounds over the n policies. The bound in the number of honest committed keys is proved on paper only (below); its mechanization is in work | "the number of honest committed keys replaces the number of leaves" as a checked statement, unless the addition below says it was checked; and see the correction below: the count is keys times occurrences |
| Several ciphertexts under late corruption | none yet (in work) | "on paper" stays: the argument of `pqtr-a-late-corruption.md` 5.4 | "machine-checked", unless the addition below says so |
| Tickets with the seed-leaf hash as an oracle | `Hash_Inline`; `Tickets_Hash`: `hticket_static`, `hticket_adaptive_secrecy`, `hmulti_hybrid`, `hticket_multi_secrecy` | machine-checked. Ticket named by the adversary after it has seen every table: the sum over the 2^bits tickets of the envelope's random-oracle bound under plain IND-CPA, the tree terms, and 2·m·(m + c + m·2^bits + q_H)/2^256 (m honest, c corrupted roster members). n + 1 ciphertexts to tickets of one tag under one policy: n + 1 times that, q_H enlarged by n. The hiding term is closed and counted once per honest member and bit: "two hiding terms per key" and the count of eight go | a policy per challenge (in work) |
| Tickets under late corruption | `Tickets_Late`: `ticket_late_secrecy`, `cov_master`, `policy_members`, `cov_other_ticket`, `cov_release`, `cov_lane`, `cov_outcome`, `kept_state` | machine-checked for a ticket fixed before the keys: members are corrupted adaptively after the ciphertext; a member that has not resolved the lane counts against the policy; a member that has resolved it, other tickets' keys and releases that spare the ticket cost nothing. The same for a ticket named by the adversary is in work | the ticket named after the tables together with corruption after the ciphertext, unless the addition below says so |
| Summed release, a member corrupted between its key and its release | `Route_M_Late`: `late_static`, `late_split`, `late_secure`, `late_ind_cca`; instance in `Route_M_Late_Instance`. The bound without the factor (pad as a random oracle) is in work | machine-checked with a factor: the advantage is at most the static bound summed over the sets of fewer than t members that contain the initially corrupted ones (5 sets at n = 4, t = 2; 99 at n = 7, t = 5; 7,099 at n = 13, t = 9). The code's pad is already a hash of the KEM secret, the order digest and the member's position (no code change was needed); the checked proof of `late_ind_cca` uses it as a PRF | a bound independent of the committee size, unless the addition below says so; late corruption with the code's key tree, dealer seed and signed release |
| Summed release, interleaved tags | `Route_M_Interleave`: `route_m_interleaved`, `route_m_interleaved_ind_cca` | machine-checked: sealings and batches of the tags in any order the adversary chooses, at the bound for tags in order (the sum over the tags of the single-tag bound), no premise on the adversary | interleaving with the keys of the tags from one tree per member (keys are independent per tag in the statement) |
| Several ciphertexts per recipient key | `Recipient_Multi`: `recipient_multi`, `recipient_multi_cca`, `single_is_multi` | machine-checked: n ciphertexts to one recipient key, the recipient's decryption of everything else throughout: n times the single-ciphertext bound, each term for an explicit adversary | recipient anonymity |
| The whole cascade | `Cascade_Whole`: `cascade_unlinkable`, `cascade_unlinkable_layer` (locale `cascade`; `hl` is `Cascade::hide` written out); instance in `Cascade_Instances` | machine-checked: one honest mixer at any position, the adversary plays every other mixer, sees every hidden value and chooses the honest mixer's batch; for N honest buyers no reassignment of their commitments is detected except with advantage at most N − 1 times the one-layer bound (a reassignment is a product of at most N − 1 swaps; the game takes the swaps as given) | robustness; privacy for a buyer whose item an adversary drops from the batch (the game ends there; the buyer must discard the list) |
| Seed hashes of keys that decapsulate (code) | no theory; pqtr `48e58b3`, `12435bf`, `75e6bd0`, `25f2e2d`, `36f18b5` | the leaf of a `Sealed` tag commits the keys and one fixed value, no function of a seed; the mempool prototype's pad and private-delivery lanes are sealed lanes; no key of the crate or its dependents decapsulates before its seed is released. The model of such a key publishes the encapsulation key alone, which is what the code now publishes | a secrecy theorem for a ciphertext opened by t pads or by privately delivered keys (the mempool's two bindings have none) |
| Ticket mutation list | `research/mutate_tickets.py` at `75e6bd0` | 68 mutations (7 re-anchored, 12 for the receipt rules of `7949932`, 8 for sealed tags): 68 killed, 0 survived, on the sources of `48e58b3` (equal to HEAD `d4ea99b` for the crate). One survivor of the first run of the new entries (`excerpt-dated-after-freeze`) got a test and was killed on re-run. The pass ran in two parts: 8 on one box under `swarm-build`, 60 in a build slot on the other; log of the 60 in `PQTR/crates/pqtr-sched/research/out/mutate_tickets-60of68.log`. `tests/anon.rs` 1 passed, `tests/rows.rs` 3 passed, in one invocation with the library (95 tests) | |

### The bound that is true for a policy chosen after the keys (rewrite's Result 5)

Two statements, and the paper should say which is which.

- *Machine-checked* (`policy_secrecy`): the sender chooses after the keys among n policies of one shape; the
  bound is the sum over the n policies of the fixed-policy bound. It grows with the family, so it is of use for
  a sender that picks among a few policies and says nothing for "any policy over the committed keys".
- *Proved on paper* (`pqtr-a-late-corruption.md` 5.3, **corrected 22 December afternoon**): the bound of the
  late-corruption theorem with its sum over the leaves of the policy replaced by a sum over the pairs (honest
  committed key in scope, occurrence): N·R terms for N such keys and policies that hold one key at up to R
  leaves. Per pair: two IND-CPA advantages of explicit reductions and 2(q_P0 + q_P1)δ; per key, the tree terms
  for its path and, with the seed hash as an oracle, the hiding term 2(n + q_H)/2^256; the two global terms are
  unchanged. The argument: a reduction is indexed by (key, r); it places its challenge key before the policy
  is named and its one challenge encapsulation at the r-th leaf that holds that key, if the named policy has
  one; the union bound runs over the pairs.
  **The earlier text of this paragraph, and the report's 5.3, said a policy cannot hold a key twice, so that
  R = 1 and "the number of honest committed keys replaces the number of leaves". That is false of the code.**
  `Access::new` refuses a repeated key among roster members; a formula may put one member at several leaves
  (`policy.rs`: "A member may appear at several leaves; one release opens all of them"; test
  `repeated_members_and_nesting`), and each leaf has its own encapsulation. So the rewrite's sentence is true
  only for policies that hold each key once; in general the count is keys times occurrences, which is at most
  the 2^16 leaves a policy may have and can exceed the number of keys. Either state it with occurrences, or
  restrict the sentence to policies without repeated members. Not machine-checked in either form; the checked
  statement is `policy_secrecy` above. No code change is proposed: refusing repeated members would remove a
  documented feature, and the bound with occurrences is the true one for the code as it is.

### Pending-before-deposit items this closes or changes

- Item 1 (ticket mutation list): closed, numbers above; the footnote of the test table can go.
- Item 2 (seed hashes of ticket keys that decapsulate): closed on the code side as above; no theorem is claimed.
- Item 3 (checked theory still open): see the table; what is left open is listed in the lane report's last
  section.
- Item 7 (test counts): pqtr-sched at `48e58b3`: lib 48, tickets 17, anon 1, rows 3, extensions 12, protocol 11,
  erasure 3, none failed.
- Item 10 (README sentence): the sentence is replaced by a list of what is machine-checked and what is not (pqtr `7136cda`, and the commit that carries this line).

### Addition, 22 December afternoon: how the parts marked "in work" ended

All of these are in `Consensus_Release_A`, built under its own name on 22 December 14:27 (`Finished
Consensus_Release_A (0:02:43 elapsed time, 0:10:09 cpu time, factor 3.73)`, 61 theories), and the files and the
session entry are in `CR/isabelle/` (not committed there).

| Piece | Theory: theorems | The paper may state | Must not state |
|---|---|---|---|
| Summed release, a member corrupted between its key and its release, **without the factor** | `Route_M_Late_RO`, `_Exact`, `_Bad`, `_Key`: `lro_until_bad`, `lro_secure_hterm`, `lro_secure`; instance `ex_route_m_ro` with an adversary that meets the premises | machine-checked, with the pad a random oracle that every stage queries: the adversary corrupts members one at a time after the keys and after the sealed orders, until it fixes the batch, fewer than t in all, and gets each one's KEM seed for the tag; a corrupted member does not release. Bound: 2·P·fail + 2·|tl3|·coll + two collision advantages against the order digest + for each of the P honest (order, member) pairs two single-key IND-CCA advantages (`pcca`) of explicit reductions + 2·P·(q_1 + q_2 + q_3 + q_b + N)·δ, with q_i the stages' pad queries, q_b a bound on the batch length, N the number of honest orders, δ the largest point probability of a KEM key. No term in the number of corrupted sets; no PRF term. Premises: the three stages terminate; the query and batch bounds | late corruption with the code's key tree, dealer seed and signed release (fresh member keys in the statement); corruption after the batch is fixed and before a member has released; quantum queries |
| Several ciphertexts under late corruption | `Secrecy_Adaptive_Multi`: `multi_hybrid`, `multi_secrecy`, `multi_secrecy_ind`; `Secrecy_Adaptive_Hash_Multi`: `hmulti_hybrid`, `multi_hash_secrecy`, `multi_hash_secrecy_ggm`; `Secrecy_Adaptive_Multi_Instance` | machine-checked, for the plain game, the game with the seed hash as an oracle, and that game with tree-derived seeds: n + 1 challenge ciphertexts to one policy, each under its own context, cost n + 1 times the single-ciphertext bound of an explicit adversary, with n derivation points and n·(leaves) pad points added to the query counts. **Restriction: openings outside the initially opened set are answered only after the last challenge**; between challenges the adversary queries the oracles | corruption between two challenge ciphertexts; challenges to different policies |
| Tickets, a policy per challenge | `Tickets_Policy`: `pmulti_hybrid`, `psplit`, `ticket_policy_secrecy`; `Tickets_Policy_Instance` | machine-checked, seed-leaf hash as an oracle: with each of n + 1 challenges the adversary names a ticket, a context, two messages and one of a finite list of policies over the roster's members, of any shapes; the bound is the sum over (challenge, policy, ticket) of the single bound: a factor (n + 1)·(number of policies)·2^bits | a bound independent of the number of admissible policies; policies whose leaves span several tickets or tags; a derivation oracle keyed by (K, digest) alone (the model makes the policy's shape part of the oracle's point) |
| Tickets under late corruption, ticket named by the adversary | `Tickets_Late_Named`: `ticket_late_named_secrecy`, `refusal_members`; `Tickets_Late_Named_Instance` | machine-checked: stage 0 sees the labelled key of every ticket and names the ticket; honest members are corrupted after the ciphertext by node queries; a query is refused only if the members whose challenge-ticket key it covers, with those already opened, satisfy the policy. Bound: the sum over the 2^bits tickets of the late-corruption bound for that ticket, **with the hiding sum over the M·2^bits honest keys of all tickets** (not the M keys of the one ticket) | the smaller hiding term; a policy per challenge together with late corruption; several challenges under late corruption for tickets |
| A policy chosen after the keys, bound in the number of keys | none | as in the corrected paragraph above: on paper, keys times occurrences | "machine-checked"; "keys replace leaves" without the restriction to policies that hold each key once |

TIX's "For the paper" item 4 ("must not claim the ticket chosen after the tables with members corrupted after
the ciphertext") is superseded by `ticket_late_named_secrecy`.
