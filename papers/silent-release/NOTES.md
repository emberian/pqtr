# Notes for the rewrite of "Threshold Release Without a Ceremony"

Working notes, not part of the paper. Written 22 December 2026. "Old draft" is `old/main-2026-12-22.tex`, the text as it stood when the
rewrite was made (22 pages); it is untouched and holds the full text of everything listed in section 4. "Theories"
are the Isabelle theories of session `Consensus_Release_A` in the consensus-release research directory of the
workshop repository (`isabelle/`, 34 theories in its `ROOT`). "Lane reports" are `report-isa-consA*.md` of the
CryptHOL lane there. `OUTLINE-NOTES.md` and `RELATED-WORK-NOTES.md` are the old draft's notes, in this directory. The rewrite is now the paper (`main.tex`, `appendix-a.tex`, `appendix-b.tex`); what changed after it was written is under Revision 7 of `OUTLINE-NOTES.md`.
I ran no test, no benchmark and no Isabelle build. I built the paper with latexmk and read every page.

## 1. How each statement of the new paper was checked

Read as theorem statements in the theory files for this rewrite (the `theorem` or `lemma` text, with the
definitions of the bound where the statement names one):

| Paper | Theorem, theory |
|---|---|
| Result 1; A.2, A.3, A.4 | `agreement_core`, `agreement`, `agreement_win` (`Construction_A`); `enc_with_is_seal`, `challenge_opens` (`Scheme`) |
| Result 2; A.5, A.6 | `evidence_sound`, `framing_bound`, `frame_exp`, `frame_win`, `ow_game` (`Evidence`); `ggm_framing_bound` (`Framing_GGM`) |
| Result 3; A.7 | `puncture_forward_secure` (`GGM`) |
| Result 4; A.8 to A.10 | `rom_secrecy`, `rom_bound`, `rom_game` (`Secrecy_ROM`); `step_adv`, `step_adv_opened` (`Secrecy`); `ggm_secrecy` (`Secrecy_GGM`); `leaf_secrecy` with `hs` (`Leaf_Hiding`); `leaf_ggm_secrecy` (`Leaf_Hiding_GGM`) |
| Result 5 and equation (1); A.12 to A.15 | `adaptive_secrecy`, `aleafc`, `punc_adv`, `orc0`, `orc`, `agame`, `cpa_redA_random`, `act_is_enc_with` (`Secrecy_Adaptive`); `adaptive_secrecy_ggm`, `gleaf`, `gterm`, `gcov`, `grv`, `adaptive_secrecy_labelled`, `lcost` (`Secrecy_Adaptive_GGM`); `labelled_cpa` (`Tickets`) |
| Result 6; A.16 to A.19 | `cover_exact`, `ticket_static_secrecy`, `tk_bound`, `resolved_forward_secure` (`Tickets`); `ticket_adaptive_secrecy` (`Tickets_Adaptive`); `multi_hybrid`, `ticket_multi_secrecy` (`Tickets_Multi`) |
| A.1 | `recon_dist`, `share_private` (`Formula_Sharing`) |
| A.11 | `branch_secrecy` and the text of its locale (`Tickets`) |
| A.20 to A.23 | `view_depends_only_on_sum` (`Linear_Release`); `two_batches_open_one_mask`, `altered_share_is_a_known_shift`, `route_m_seeded_ind_cca` and the header text of `Route_M_Code`; `length_hp`, `pcca_game` (`Route_M_CCA`); `tl3` (`Route_M`); `route_m_tags` (`Route_M_Tags`) |
| A.24, A.25 | `recipient_cca_secrecy` and the game `pre`, `fin0` (`Recipient_CCA`); `mixer_unlinkable` (`Mixer_CCA`); `cascade_layer_unlinkable` (`Cascade_Layer`) |

The game descriptions of A.22, A.24 and A.25 follow the old draft's wording of those games, checked against the
theorem statements and theory headers but not against every line of the game definitions.

Read at the source for this rewrite:

| Fact | Source |
|---|---|
| Record 56 bytes, tag 41 bytes, path 232 bits, seed and leaf formulas, header and wire layout, sizes `127 + 41r + 1120·leaves + plaintext`, release `146 + 32d`, opening steps, evidence kinds, ticket formats, receipt and cell formats, linear release, sealed lanes | `crates/pqtr-sched/README.md`, read in full |
| `sealed_seeds`, `SeedCommitted`; `Member::sealed`, `sealed_lane` | `crates/pqtr-sched/src/tickets.rs`, `research/ef-mempool-a/src/slot.rs` (grep) |
| The mapping, the requirement table, bandwidth, two blocks in one slot, the four bindings, private delivery, the sealed-lane addendum | `research/ef-mempool-a/REPORT.md` sections 0 to 3.2, 7.0 to 7.7, 8 |
| Byte counts and times of the scheme; that the times are from an earlier commit | `docs/BENCH.md`, read in full |
| Shared randomness: the scheme, both attacks, the numbers, what the two cited schemes cover | `docs/reports/pqtr-a.md` section 3 |
| The guardians-and-validators example is a test (2 of 3 and 3 of 4, all 128 release sets) | `docs/reports/pqtr-a.md` section 4 |
| Ticket release sizes, costs, admission keys, rows, mint | `docs/reports/pqtr-tickets.md`, by search for each number |
| What binds model and code | `docs/CONFORMANCE.md`, the construction A section and the summary |
| ML-KEM: `KeyGen_internal(d, z)`, ek from d alone, z in dk; failure rate 2^-164.8 for ML-KEM-768 | FIPS 203, Algorithm 16 and Table 1, local copy |
| Herold's post: the quoted caveat, committee of 128 or 256, the requirements | the saved text of the post, by search |
| Hall-Andersen, Simkin, Wagner: m ≥ 500 at t ≤ n/3, V = 860 bytes, κ = 40, Kyber512 and an isogeny key exchange, `PartDec(dk, id, ctxt)`, full adaptive security not proved | ePrint 2025/1384, local mirror, by search |
| The quoted sentences of Rivest, Shamir, Wagner; Reyzin et al. (share-and-encrypt, static security); Champion et al. ("trivial construction"); Goyal, Yadugiri (compactness); Choudhuri et al. (80 bytes, pending transaction privacy); Passerat-Palmbach (the quoted sentence); Canetti, Halevi, Katz (trivial solution); Bellare et al., Hazay et al., Pan and Zeng (abstracts) | local copies, by search for the quoted words |
| The lattice scheme's 74.4 kB ciphertext and its interactive preparation | `../lattice-tibe/main.tex`, its comparison table |
| That the shuffle paper's list is of commitments to one-time keys | `../shuffle/main.tex` |

Taken from the old draft or `OUTLINE-NOTES.md` and not re-read at the source by this rewrite: the Ethereum facts
(the 1/4096 penalty, 64 to 95 slots to finality, the fast-confirmation quotation and its assumptions); the drand
documentation's sentence; what Seal's design page says; the fixture behind "all 60 ordered selections"; the
erasure test and the `t` against `t - 1` copies tests; the WOTS+C estimate; the hashed-slot-key probabilities;
every time measurement; the remaining related-work entries, whose reading status is in `OUTLINE-NOTES.md`
(Revision 6 table and section 2, "Related work: reading status").

Arithmetic of this rewrite: Alice's ciphertext is 127 + 41·2 + 7·1,120 = 8,049 bytes beside the plaintext; public
wraps exceed 74.4 kB from 67 members on (168 + 1,120·66 = 74,088; at 67, 75,208); "fourteen IND-CPA advantages"
is 7 leaves times 2 challenge bits in equation (1); a receipt with 51 signatures is 168,875 bytes plus 110 per
reservation.

## 2. Where the old draft, the task or a source disagree, and what the new paper does

1. **Keys that decapsulate and seed hashes.** The task for this rewrite described this code item as open. The
   repository has it closed: `48e58b3` (pqtr-sched: the leaf of a sealed tag commits no seed) and `12435bf`
   (ef-mempool-a: keys that answer pads and deliveries are keys of sealed lanes), with the README's "Sealed
   lanes" section and `sealed_seeds()` in `tickets.rs`. The old draft still says, in three places, that the
   leaves of pad, delivery and sealed-lane keys "also commit to seed hashes". The new paper says that no key
   under which a member decapsulates has a seed hash (Section 4 last paragraph, Section 6 third bullet, Limits).
   The lane's re-run of the whole ticket mutation list on the final code is not recorded: its report still has
   placeholders where the result goes.
2. **The first leak of summed release.** Old draft: "the result held 2x − y". README: one copy under y′ in a
   batch of two gives 2x + y′ − y. The new text follows the README.
3. **"Honest" keys in the seed-hash term.** Old Theorem 4 has h honest keys. In `Leaf_Hiding` the count is of
   atoms outside the opened set. The new text says "unopened" and writes a′.
4. **Failure rate.** Old draft: "about 2^-164". FIPS 203, Table 1: 2^-164.8. The new text has the latter.
5. **Lattice comparison.** Old Table 4 gives C1's release as 100.3 kB and its preparation as 16.1 and 9.8 MiB. The
   lattice paper's own table now has 100.6 kB and 19.4 MiB. The comparison moved to that paper; the new paper
   cites only the 74.4 kB ciphertext, which is the same in both.
6. **Counts that the paper no longer carries.** Old: library "about 13,000 lines", prototype "about 4,900",
   34 prototype tests and 54 mutations, ticket mutations "48 of 48" with a footnote. The lane report has 95
   library tests at `48e58b3`, 40 prototype tests and 57 of 57 mutations at `12435bf`, and a ticket list of 68
   entries. None of these is in the new paper (rule on line counts; tests are in the archive).
7. **Times.** `docs/BENCH.md` states that every time in it was measured at an earlier commit and that later
   commits changed what each benchmark calls; the byte counts were measured again and are unchanged. The new
   paper keeps the times, in Appendix B, under "single runs, upper bounds". The two times in the body are the
   cost of re-encryption (3.7 against 2.3 ms at n = 100) and nothing else. Summed-release times precede the
   present pads and the signature, and the text says so.
8. **A counting argument, not a history.** The old draft tells the two-blocks impossibility argument as
   something "we first argued" and then refuted. The new Appendix B.5 states the argument, says where it fails,
   and gives hashed slot keys as the counterexample.
9. **Notation.** The committee size is n everywhere (the post's and the old draft's N in the mempool section);
   the three blocks are B_0, B_1, B_2 (the post's B[n], B[n+1], B[n+2]); the holding threshold is t_h; the
   master has no symbol, so that s is only a slot; the tickets of a tag number M with no symbol for the bits.
   `figures/schedule.tex` and `figures/mempool.tex` here are copies of the parent's with those labels changed
   (lanes "100" and "101"; n, B_0 to B_2). The formula and ticket-lane figures are read from the parent
   directory unchanged.
10. **`cover_exact`.** The old draft supports "no cover node is an ancestor of an unlisted ticket" by two tests.
    The session has the theorem, and the conformance table binds `cover` to the code. The body cites the theorem
    and Appendix B.4 keeps the test.
11. **Subtitle.** Was "Committed ML-KEM key schedules, ticketed lanes, and a post-quantum encrypted mempool at 32
    bytes per committee member". Now "Committed ML-KEM key schedules, and their secrecy when corruption follows
    the ciphertext". Four sibling papers cite the old full title in their bibliographies.
12. **Bibliography.** The paper reads `refs.bib` and three entries that were in a second file and are in `refs.bib` now (the key-generation,
    lattice and shuffle companions, with titles taken from their `main.tex`). All 48 works that the old draft
    cites are still cited.

## 3. Sentences that depended on work in flight (settled: Revision 7 of `OUTLINE-NOTES.md`)

The lane `consA-rest` has reports dated 22 December (`report-isa-consA-rest.{hash,tix,sum,rcpt,code,rk}.md`).
Its theories are not in the workshop tree's `isabelle/` directory and not in `ROOT`. Two of the reports (hash,
tix) have unfilled build sections; two (sum, rcpt) quote clean builds under lane-private session names. The new
paper therefore states the session as it is, and calls "proved on paper" what the lane reports as newly checked.
When a piece is in the session and built under the session's own name, change these sentences.

| Piece (lane's theorem) | Sentences in the new paper | Becomes |
|---|---|---|
| The seed hash as a random oracle inside the late-corruption game (`adaptive_hash_secrecy_ggm`, `adaptive_hash_secrecy_ind`) | Section 4, "In Result 5 the hash enters as a fixed function of the seed whose hiding is left as terms, and that the same bound holds for them is proved on paper"; Table 2 row 5, status and names; Result 5, "The seed hash as an oracle: ... proved on paper"; A.14; Limits, "What the secrecy proofs are about" (unchanged) | machine-checked: per atom not opened from the start, 2(a + q_H)/2^256 and two more tree advantages; one new premise, that the first stage terminates; an opening is answered with the seeds it determines |
| A policy chosen after the keys (`policy_secrecy`) | Result 5, "a policy chosen after the keys, where the number of honest committed keys in scope replaces the number of leaves" (on paper) | The lane proves only a sum over a family of policies of one shape, and says the bound in the number of keys is not proved. The paper's sentence is the paper argument of `pqtr-a-late-corruption.md` 5.3 and should be read against that remark before deposit |
| Several ciphertexts under late corruption | Result 5, "several ciphertexts, at a factor in their number" (on paper) | not done by the lane; stays |
| Tickets with the seed-leaf hash as an oracle (`hticket_static`, `hticket_adaptive_secrecy`, `hticket_multi_secrecy`) | Table 2 row 6 status; Result 6, statement ("for the KEM whose public key carries the seed-leaf hash") and "Does not cover", first item with its "eight per honest leaf and ticket"; A.17 to A.19 | a closed term, 2·m·(m + c + m·M + q_H)/2^256 for m honest and c corrupted roster members, and plain IND-CPA of the KEM; the count of eight goes |
| Tickets under late corruption, ticket fixed in advance (`ticket_late_secrecy`) | Result 5, "a ticketed lane with corruption between the ciphertext and the resolution" (on paper); Result 6, "Corruption between the ciphertext and the resolution" (not covered) | machine-checked for a ticket fixed before the keys; not for a ticket that the adversary names |
| Summed release with a member corrupted between its key and its release (`late_ind_cca`) and with interleaved tags (`route_m_interleaved_ind_cca`) | Appendix B.1, "What is proved" ("when they are played one after another") and "Outside the statements", first two items; A.23 | interleaving covered at the same bound; late corruption covered with a factor in the number of admissible corrupted sets, for fresh keys, not composed with A.22 |
| Several ciphertexts per recipient key (`recipient_multi_cca`); the whole cascade (`cascade_unlinkable_layer`) | A.24, "There is one challenge per recipient key"; A.25, "This is one honest mixer and two honest items"; Appendix B.4, "The cascade as a whole has no proof" | n times the single bound; N − 1 times the one-layer bound for N honest buyers, the honest mixer at any position |
| The round-key layer | none: it belongs to the paper on slot keys, and this paper does not mention it | |
| Code: seed hashes of keys that decapsulate | Section 4 last paragraph; Section 6, third bullet; Limits, "Keys that decapsulate" | already landed (item 1 of section 2); these sentences are true of the code at `12435bf` |
| Code: the ticket mutation list | none | |

Also depending on things outside this paper: Section 2, "Release", and Section 6, "When a member may release",
rest on the companion paper on release timing; Section 6 and Section 8 cite the lattice paper's 74.4 kB;
Appendix B.4 points to the shuffle paper.

## 4. True, in the old draft, and not in the new paper

Each is in the old draft at the place given.

- **The comparison with two lattice constructions** (old 5.5, Table 4, three readings). In the lattice paper,
  which has both constructions and its own comparison table with this scheme as a column. Here: two sentences in
  Section 6.
- **Tests and mutations** (old 7.4, Table 7): counts per part, the three mutations that survived a first pass,
  the mutation method. In the archive and in `OUTLINE-NOTES.md`.
- **The contribution list and "What broke"** (old Section 1). The failures are told where their rule is: the
  permuted tree is not told (it was a defect of an earlier leaf format; the leaf now binds all four values, and
  Section 3 says why); shared randomness in Section 3 and B.3; the two leaks of summed release and the batch in
  B.1; the free reservation in Section 5; erased keys in freed memory in Section 3.
- **Hashed slot keys**, beyond B.5: Reed–Solomon codewords as indices would cap the number of agreements at the
  price of at least n leaves; the threshold must exceed f plus the agreements an adversary can reach.
- **Private delivery**, beyond Section 6 and B.5: the member state per ticket; the 666-byte-signature estimate;
  the alternative places for the check value; that a shared authentication layer exists as a component and is
  not wired in.
- **Release timing**, beyond Section 6: that erasure gives one of the companion paper's conditions for free; the
  inference that under three-slot finality the keys would arrive in the fourth or fifth block; that an
  accusation under a fast confirmation rule would have to be answered with the block and attestations relied
  on, and that this exchange is not specified.
- **Tickets**, beyond Section 5 and B.4: that measured node and hash counts agree with estimates from the
  definition of the cover; that an opener needs no multiproof; the excerpt format; classes of payload length.
- **Summed release**, beyond B.1: the exact enumeration in a field of five elements (the theorem replaces it);
  that the single-key game of A.22 is not linked to the IND-CCA game of the companion paper.
- **Limits of the old Section 9** that are limits of things now in an appendix are beside them there. Not
  carried: "the framing game has one round of adaptivity" is in Result 2; "each theorem is claimed only in the
  scope stated with it" is the form of Section 7.
- **The conclusion's next steps**: carry the late-corruption theorem to tickets, several ciphertexts and the hash
  oracle; prove something for delivered keys and for summed release under late corruption; run private delivery
  and its holding rule on a network inside Ethereum's deadlines; fix a release rule for a chain whose only
  decision is finality.

## 5. Pending before deposit (superseded by the one list under Revision 7 of `OUTLINE-NOTES.md`)

1. Integrate the `consA-rest` theories, build the session under its own name, and apply section 3.
2. Decide the subtitle, and bring the four sibling bibliographies in line with it.
3. Re-measure the times, or keep "single runs, upper bounds" (section 2, item 7).
4. The Ethereum facts and the drand sentence were not re-read by this rewrite (section 1).
5. The disclosure paragraph is copied from the old draft without change.
6. The old draft's open reading items stand: Nielsen 2002; Daza et al. 2007; the search of formal-methods venues
   behind "we know of no earlier machine-checked proof"; the parameter sections of the lattice silent-threshold
   papers behind "we found no concrete ciphertext size".

## 6. Register pass (22 December, after the abstracts)

The body and both appendices were put into the field's vocabulary; `TERMS.md` has the table. The structure, the
claims that the session does not change, and every number are those of the rewrite (the numeric tokens of the three
files were compared before and after: none is lost, and the new ones are in the statements listed below).
`figures/formula.tex` and `figures/ticket-lane.tex` are now copies in this directory with their labels changed, so
that the parent's figures stay as the old draft has them.

### Statements changed because the session changed (section 3 of these notes, applied)

Source: `OUTLINE-NOTES.md`, "Revision 6 input", read against the theory files in the session
`Consensus_Release_A` (theory headers and theorem statements; no build was run for this pass). The outline notes
record a build of the session under its own name on 22 December and say that the tree is not committed.

| Piece | Was | Is | Theory read |
|---|---|---|---|
| Seed hash under corruption after the ciphertext | "proved on paper"; four hiding terms per leaf left as terms | Result 5 has the hash as a random oracle queried by both stages; per atom outside the initial opened set, 2(a + q_H)/2^256 and the tree's terms per challenge bit; both stages terminate. New Statement "the seed hash as a random oracle" | `Secrecy_Adaptive_Hash` (header), `Secrecy_Adaptive_Hash_GGM` (`hgleaf`, `hgterm`, `adaptive_hash_secrecy_ggm`) |
| Policy chosen after the keys | "on paper ... the number of honest committed keys in scope replaces the number of leaves" | two statements kept apart: machine-checked for a family of N policies of one shape, at the sum of the N bounds (new Statement); on paper for any policy, in the number of committed keys | `Secrecy_Adaptive_Hash_Policy` (header, `policy_secrecy`) |
| Several ciphertexts under corruption after the ciphertext | on paper | on paper (unchanged) | |
| Tickets with the seed-leaf hash | bound for the KEM whose key carries the hash; "eight hiding terms per honest leaf and ticket" not covered | Result 6 for the plain KEM with the closed term 2m(m + c + mM + q_H)/2^256; every stage terminates; new assumption on the header; new Statement | `Tickets_Hash` (header, `hbound`, the three theorems) |
| Tickets under corruption after the ciphertext | on paper (Result 5), not covered (Result 6) | machine-checked for a ticket fixed before the keys (new Statement); not for a ticket that the adversary chooses | `Tickets_Late` (header) |
| Summed release: interleaved tags; a member corrupted before the batch | outside the statements | two new Statements; the second has a sum over the admissible corrupted sets, for fresh keys, and is not composed with the statement for the code | `Route_M_Interleave`, `Route_M_Late` (headers, `late_ind_cca`) |
| Several ciphertexts per recipient key; the whole cascade | one challenge per key; "the cascade as a whole has no proof" | two new Statements; Appendix B.2 and B.4 cite them; the cascade is still not robust | `Recipient_Multi`, `Cascade_Whole` (headers) |

The counts 5, 99 and 7,099 of admissible sets in the statement on summed release are the numbers of subsets of fewer
than t of n members (n = 4, 7, 13; t = 2, 5, 9), with no member corrupted at the start; recomputed here.

Still "in work" by the outline notes, and stated as not covered: the bound in the number of committed keys as a
checked statement; several ciphertexts under corruption after the ciphertext; a policy per ticket challenge; a
ticket chosen by the adversary together with corruption after the ciphertext; summed release under late corruption
without the sum over sets.

### Prior art for the machine-checked proofs

`../PRIOR-ART-MECHANIZED.md`, section 1. The novelty paragraph now says: among published papers and preprints
we know of no earlier machine-checked security proof of a threshold encryption or threshold decryption scheme, with
or without joint setup. It cites the two nearest works, each read in the local ePrint mirror for this pass (title
page and abstract): ePrint 2026/3186 (EasyCrypt proofs for stake-based threshold multisignatures, adaptive
corruption) and ePrint 2019/922 (EasyCrypt, secret sharing and proactive multiparty computation). The search
behind the sentence was a title search of the ePrint mirror and the works listed in that note; proceedings of
CPP, ITP and CSF as such and repositories without a paper were not searched, and the sentence is worded as what
we know of.

### Other changes that are more than wording

- "Ticket" is defined at first use as the term of Herold's post (checked in the saved text of the post: "a
  transaction ticket ... reserves some gas in one of the following blocks").
- "Opened" is defined in Section 4 before it is used.
- Table 2 lists the new theorem names beside the old ones.

## 7. Construction S: the 10-byte wrap, the succinct proof and the Lean theorems (23 December)

What was added to Section 6.3, Tables 1, 2, 3, 7 and 8, Result 7 and the limitations, and where each statement was
read. I ran no test and no Lean build for this pass: sizes and margins are those of the two handoff reports, checked
against the constants and the module documentation of the source files; theorem statements were read in the Lean files.
The Lean modules are `PanZk.Bushel.ConstructionS` and `PanZk.Bushel.SuccinctOpening`, in `panzk/lean/PanZk/Bushel/`
of the workshop repository; neither contains `sorry` (searched).

| Paper | Source |
|---|---|
| 10 bytes per member: 8 of hints for 64 coefficients at stride 4, 2 of masked share; 14-bit `c_1` (2,240 B); 32-byte tape | `research/srpw/src/adaptive.rs` (module text; `COMPACT_STRIDE`, `COMPACT_HINT_BYTES`, `COMPACT_SHARE_BYTES`, `COMPACT_WRAP_BYTES`, `c1_bits`), `research/srpw/src/cipher.rs` (`tape_len_for`, `header_len_for`) |
| Ciphertext overhead 3,536 / 7,376 / 22,736 B at n = 128 / 512 / 2,048; 8,240 / 26,672 / 100,400 B for the 48-byte wrap | `research/srpw/HANDOFF-ADAPTIVE.md` section 2; arithmetic 2,240 + 10n + 16; test `sizes_and_margins_at_reference_committees` |
| 4,144 B on the critical path in ROM mode | arithmetic: 3,536 + 608 (the WOTS+C signature) |
| Each (kept bits, hint) pair has q preimages; exact recovery for 16·abs(e) ≤ q − 7; 2,096,895 at q = 33,550,337 | `reconcile_seal_coord`, `reconcile_open_coord` in `research/srpw/src/adaptive.rs`; Lean `reconcile_fiber_exact_q`, `reconcile_B2_C1_exact_recovery` |
| Spectral bound 2 · 4 / sin(π/128) = 325.98 < 327.0; factor 3.13 against 1,024 | `COMPACT_L_EFF` and the module text of `research/srpw/src/adaptive.rs`; `research/srpw/SOUNDNESS.md` section 8b; test `polyphase_spectral_bound_and_worst_key_margins_exceed_target`. Proved on paper only |
| Worst admitted key: 18.63 standard deviations, below 2^-248 per wrap; honest key below 2^-472 | `research/srpw/HANDOFF-ADAPTIVE.md` section 2 (2^-248.98, 2^-249.02, 2^-248.97 at the three moduli); `compact_margin`; test `rom_compact_worst_admitted_key_roundtrip` |
| Adaptive bound in the random-oracle model: at most t − 8 known shares, terms n·q_H·2^-128 and 3·q_H·2^-128, no factor in the opening patterns | Theorem S-ROM-Compact in `research/srpw/SOUNDNESS.md` section 8b (d = 8). Proved on paper; its exchange step is Lean `adaptive_rom_secret_swap_bijection`, with the instance `adaptive_rom_swap_fp61_witness` |
| Table 2, privacy "70 / 78" | t − 16 and t − 8 at t = 86. The 48-byte wrap, which the old row described with 85, is now mentioned in Appendix B.5 and the limitations only |
| Result 7 (i): the two range polynomials | Lean `prime_mod_cubic_ternary_iff`, `degree9_range_iff` |
| Result 7 (ii): 2, 8 and 71 of 81 | Lean `sum3_posterior_partition_2_8_71` |
| Result 7 (iii): at most f + k − 1 known keys | Lean `sibling_opened_shares_le_f_add_pred_k` |
| Result 7 (vi): no Void verdict on a valid ciphertext | Lean `succinct_void_never_convicts_valid`, instance `succinct_void_fp61_witness`; the one-bit decoding lemma is `compress1_exact_recovery` |
| Result 7 (vii): (33/64)^134 < 2^-128; N·2^128 < q^6 at the four parameter sets | Lean `rate32_query_soundness_lt_2_neg_128`, `succinct_tiers_soundness_lt_2_neg_128` |
| The succinct proof: what it proves, the layout, 134 columns, rate 1/32, challenges in GF(q^6) | module text of `research/srpw/src/succinct.rs`; `research/srpw/HANDOFF-SUCCINCT.md` section 1 |
| Proof sizes for one voided ticket, 183,554 / 293,595 / 532,093 B (ramp) and 190,991 / 315,830 / 589,240 B (ROM); rows 119 / 248 / 548; verification 28 ms, 98 ms, 1.3 s (ramp) and 0.90 s (ROM, n = 2,048); proving 7.8 s and 9.4 s at n = 2,048; "a laptop with other work running"; sizes vary by about 1% with the transcript; about 16 kB and 80 kB per further voided ticket; the crossing near n = 1,000 | `research/srpw/HANDOFF-SUCCINCT.md` section 2 as re-measured after the seat-pitch change, and its closing report, C1 (tests `full_strength_128bit_scaling_and_byte_sizes_n16_to_n2048` and `full_strength_rom_compact_and_opened_only_n128_to_n2048`) |
| Ratios 1.65 and 1.49 at n = 2,048 | arithmetic: 876,974 / 532,093 and 876,974 / 589,240 |
| A block carries nothing, a keyset or the proof, whichever is shorter | `VoidProof`, `ProofPolicy`, `open_block` in `research/srpw/src/succinct.rs`; test `an_opening_carries_a_proof_only_for_a_full_length_void` |
| The spectral bound is attained by the key with every coefficient 4 | closing report of `research/srpw/HANDOFF-ADAPTIVE.md`, A1; test `stride4_operator_norm_is_attained_at_the_polyphase_bound_and_flooding_covers_it` |
| Result 7 (vi), 10-byte wrap: no Void verdict on a valid ciphertext from the noise bound alone; the wrap equations determine the decoded bits | Lean `rom_compact_void_never_convicts_valid` with the instance `rom_compact_void_fp61_witness`; `rom_compact_wrap_equation_pins_seed`, `ramp_wrap_equation_pins_bit`. Not proved (closing report, D): that a tape reconstructed outside the noise bound fails re-encryption |
| Keyset 55,214 / 219,566 / 876,974 B | Table 7 of the paper, unchanged; `research/srpw/out/void-bytes.txt` has 55,212 / 219,564 / 876,972 for the key set without its 2-byte count |
| A validator without the directory needs all n columns to check the proof | `verify_block_with_columns` in `research/srpw/src/succinct.rs`, which refuses any number of columns other than n |

State on 23 December after the prototype's closing reports (appended to the two handoff files):

1. The sizes and times of the succinct proof are those of the final layout (seats at pitch t). They are single runs on
   a laptop with other work running, as the handoff says; no record of the machine's state exists.
2. The first version of the handoff compared the proof with the directory-free witness (1.72, 4.28 and 9.85 times
   smaller). Its closing report withdraws that (B4), and the paper never made it: a validator without the directory
   needs all n columns, and the proof is for validators that hold the directory.
3. The 10-byte figures (3,536 / 7,376 / 22,736 B, 4,144 B with the signature, 18.63 standard deviations, t − 8) are
   unchanged by the closing report of `research/srpw/HANDOFF-ADAPTIVE.md`, which gives 2^-249 per wrap where the
   paper says "below 2^-248".
4. Peikert's reconciliation is cited (`refs.bib`, `peikert2014lattice`).
5. Not in the paper: the slot is now part of the proof's statement (closing report, B1), and an encrypted transaction
   in the mempool prototype carries a 32-byte ticket-context tag inside its payload beside the 4,144 bytes (closing
   report of the adaptive handoff, B).
