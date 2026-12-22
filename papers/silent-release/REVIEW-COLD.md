# Cold review: "Threshold Release Without a Ceremony" (preprint v0.1.0, before first deposit)

Reviewer: an independent pass, 22 December 2026, read as a programme-committee member with the artifact at hand.
I edited nothing except this file. I ran no build, test or benchmark. Local commands only: grep, pdftotext,
`python3 -I` for arithmetic.

What I read: `main.tex`, `appendix-a.tex`, `appendix-b.tex`, `main.pdf` (22 pages, built 16:18, after every source
file), all four figures as rendered, `NOTES.md`, `TERMS.md`, `DEPOSIT.md`, Revision 6 and 7 of `OUTLINE-NOTES.md`,
`../PRIOR-ART-MECHANIZED.md` (section 1). For the proofs I read the theorem statements, and the locale
assumptions and bound definitions they use, in the committed theories at dregg-winter-workshop `103ef9ef3`
(`docs/papers/consensus-release/isabelle/`): `Construction_A`, `Evidence`, `GGM`, `Secrecy`, `Secrecy_ROM`,
`Leaf_Hiding(_GGM)`, `Secrecy_Adaptive`, `Secrecy_Adaptive_Hash(_GGM)`, `Secrecy_Adaptive_Hash_Policy`,
`Tickets` (`cover_exact`, `branch_secrecy`), `Tickets_Hash`. I also read `docs/reports/pqtr-a-late-corruption.md`
§5.3–5.5 and `docs/CONFORMANCE.md` (construction A). For the numbers I read every saved output named in Revision 7
(`crates/pqtr-sched/research/out/*`, `research/ef-mempool-a/out/*`, `docs/authentication-layer-checks/costs.out`)
and `research/ef-mempool-a/scripts/costs.py` where an output disagreed with the text.

Line numbers are those of the `.tex` files as they stand now.

---

## Verdict per check

| # | Check | Verdict |
|---|---|---|
| 1 | Formal claims against their sources | **Pass, with two corrections.** Results 1–5 match their theorems premise by premise, including the unbounded failure term of Result 1 and the restrictions of Result 5, which the paper states itself. The displayed bound of Result 6 puts a per-ticket term outside the sum over tickets (F3). The one "argued" item is a five-sentence sketch that does not address the obstacle that made the checked version restrict itself to one shape (F7). No `sorry` and no `axiomatization` occur in the session. There is **no saved build log** of the committed tree (F4). |
| 2 | Numbers against their scripts | **Pass, with one wrong pair.** Tables 3 (scheme), 4 (cover) and 5 (private delivery) match their saved outputs digit for digit after rounding. So do about 60 numbers in running text that I traced, and every piece of arithmetic I recomputed. The exception is the member cost in B.5: **84 s and 10 ms come from a hard-coded 40 µs per key generation**, not from the measurement (F1). There are also four small rounding or wording slips (F12–F15). |
| 3 | Abstract and introduction against the body | **Two overclaims by omission** (F2), plus one sentence in the introduction that is false as written (F9). The novelty paragraph is carefully bounded, but it does not cite the standard source for its main proof technique (F6). |
| 4 | Internal consistency | **Mostly clean.** No leftovers of the retired vocabulary in TERMS.md: the only hits are the label `fig:lane`, the file `ticket-lane.tex`, the product name "Seal" and `stm:branch`, none of which a reader sees as a term. All cross-references resolve. Every cited key is in `refs.bib` and every entry is cited. Figures match their captions. There are two real contradictions: refusal keeps vs erases the instance (F5), and "covered on paper only" against the status table's "no result is proved on paper only" (F8). |
| 5 | Readability for an outsider | **Good.** Notation is defined before use almost everywhere. About eight spots need a phrase (F16–F23). |
| 6 | A hostile reviewer | Three objections, given at the end. The paper answers each in its body or its Limitations. It does not answer them in the abstract, which is where a reader decides. |

---

## Findings, by severity

### Wrong

**F1. The member cost in Appendix B.5 is computed from a stale constant, and the text calls it measured.**
`appendix-b.tex:211–213`: "Member cost (arithmetic from the measured key-generation time). One key per ticket per
slot is about 84 seconds of one core for a period of 8,192 slots with 256 tickets each … a member can regenerate one
slot's table in about 10 ms". The numbers come from `research/ef-mempool-a/scripts/costs.py:72,76`, which multiplies
by a hard-coded `40e-6` ("at 40 us each"). The measurements in this paper's own outputs are 13.3 µs per key
generation (`worked_example.out`) and 74.4 ms per 4,096 keys with both trees, which is 18.2 µs per key
(`ticket_sizes.out`). On those figures 2,097,152 keys take ≈ 38 s (≈ 28 s for key generation alone), and one slot of
256 keys takes ≈ 4.7 ms (≈ 3.4 ms). The 40 µs is the old per-key time that Revision 7 says was replaced ("a ticketed
tag 144–212 to 74 ms").
*Correction:* derive the constant in `costs.py` from `ticket_sizes.out` (74.4 ms / 4,096), regenerate `costs.txt`, and
write "about 38 seconds" and "about 5 ms". Or keep 40 µs and drop the word "measured".

**F2 is under "Overclaimed".**

**F3. Result 6 states the hiding term once; the theorem has it once per ticket.**
`main.tex:744–747`: "the advantage is at most the sum, over the M tickets j, of the bound of Result 4 … plus
2m(m + c + mM + q_H)/2^256". In `Tickets_Hash.thy`, `hbound j` contains `2·|mems|·(|mems| + |cmems| + |mems|·2^bits +
qH)/|Z|`, and `hticket_adaptive_secrecy` bounds the advantage by `Σ j < 2^bits. hbound j …`. So the term is multiplied by
M. Statement A.23 has it right ("the sum of these bounds over the tickets"); the main text reads as if it is added
once. The number is negligible either way, but the statement is wrong as written.
*Correction:* "… the sum, over the M tickets j, of the bound of Result 4 without its last term, … plus
2m(m + c + mM + q_H)/2^256" → "… the sum, over the M tickets j, of: the bound of Result 4 without its last term …, and
2m(m + c + mM + q_H)/2^256."

### Overclaimed

**F2. The abstract states two results without the scope the body gives them.**
(a) `main.tex:67–68`: "confidential … including, for a single challenge ciphertext, when members are corrupted
adaptively after the ciphertext is published". The machine-checked statements (Result 5; `adaptive_hash_secrecy_ggm`,
`policy_secrecy`) fix two things before key generation: the initially opened set with the adversary's registered
keys, and either the policy or a finite family of one shape. In this scheme a sender picks the policy after every key
is public. The general case is only "argued" (Table 2, Result 5, Limitations). The abstract names the
one-ciphertext restriction and drops the policy restriction, which is the larger of the two.
*Correction:* "… when members are corrupted adaptively after the ciphertext is published, for a policy fixed before
the keys or chosen from a fixed family."
(b) `main.tex:69–70`: "As an encrypted mempool for Ethereum, the scheme meets every requirement stated by Herold except
bandwidth". Table 1's caption says "Neither has a security proof for this flow". Section 6 adds two more facts the
sentence does not carry: the instantiation loses the property that Herold's choice of identity (the block hash)
gives against an equivocating proposer, and the countermeasures have no proof (`main.tex:572–584`, Limitations
"The mempool").
*Correction:* "… meets every requirement stated by Herold except bandwidth, though the mempool flow itself has no
security proof: …".
(c) Milder: "all parties who decrypt a ciphertext obtain the same result" (`main.tex:65–66`). This holds except for a
decapsulation failure on derived coins under a key the adversary chose, a term the paper leaves unbounded (Result 1,
"Does not cover"). Adding "except for a decapsulation-failure term" would make the sentence exact; leaving it out is
the usual shorthand, so this one is the author's call.

### Unsupported

**F4. "Machine-checked" has no build record for the tree as committed.**
The session `Consensus_Release_A` in the committed `ROOT` has 66 theories. The last build quoted anywhere is "22
December 14:27 … 61 theories" (OUTLINE-NOTES, Revision 6 addition, quoting a lane report). There is no log file for it
in `docs/papers/consensus-release/`. The paper's own theories (`Tickets_Late_Named.thy`, `Tickets_Policy.thy`, …) have
mtimes of 14:28, after that build. Five `Round_Joint*` theories changed at 14:52; this paper does not use them, but
they are in the same session. DEPOSIT.md promises "the theories, the session file and the build record"; the record
does not exist yet. The paper also names no Isabelle release and no AFP version, although the base session depends
on `Game_Based_Crypto` (CryptHOL) and `Polynomial_Interpolation` from the AFP.
*Correction:* before deposit, build `Consensus_Release_A` (with its parent sessions) once from the committed tree, at
`103ef9ef3` or whatever is deposited, and save the log in the archive. Add one sentence to Section 7: "Isabelle20xx
with the AFP of <date>; the build log is in the archive."

**F5 is under "Unclear / inconsistent".**

**F6. The main proof technique is uncited at its source.**
Section 4 (`main.tex:308–319`) and Related work (`main.tex:812–815`) present encrypted shares that are non-committing
because a random oracle masks them, and cite Hazay–Patra–Warinschi for "non-committing implies receiver
selective-opening". The construction itself is Nielsen's (CRYPTO 2002, non-committing encryption in the random-oracle
model, and the separation from the standard model). The project's own notes list this as owed reading (Revision 6,
pending item 1; Revision 7, item 7). The novelty paragraph's "by a known technique" is honest, but a reviewer will ask
"known from where?".
*Correction:* cite Nielsen 2002 at "the property from which security under receiver opening is obtained in general"
and in the Selective-opening paragraph.

**F7. The argued bound for a policy chosen after the keys does not address the derivation oracle.**
Table 2 and Result 5 (`main.tex:732–735`) cite "the archive's report" for "any policy over the committed keys". That
argument (`docs/reports/pqtr-a-late-corruption.md` §5.3) is five sentences: one reduction per (key, occurrence) pair,
and a union bound. The checked family version (`Secrecy_Adaptive_Hash_Policy`, header) requires every policy in the
family to have one shape. The stated reason is that the derivation oracle's answer holds coefficients per gate and
coins per leaf, so it is one oracle only for one shape. Statement A.24 for tickets makes the shape part of the oracle
point for the same reason. The §5.3 sketch does not say how an adversary-chosen shape is handled. The fix is probably
routine (put a digest of the shape into h, which the code's policy digest already does), but the argument as written
does not show it.
*Correction:* add one sentence to §5.3, and keep it in the paper's "Argued" clause: "the shape is part of the header
digest h, so the oracle points of different shapes are disjoint". Or narrow the clause to policies of one shape.

**F8b. Completeness of accountability is prose only.** The introduction lists "Accountability" as a required property,
and Section 3 argues "a verified release decrypts its encrypted shares or is evidence against its member"
(`main.tex:249–253`). Result 2 is the other direction: an honest member cannot be framed. Nothing in Table 2 covers the
completeness direction. That is acceptable, but say so: "(argued; Result 2 is the converse)".

### Unclear / inconsistent

**F5. Refusal keeps the instance in one place and erases it in another, and the Requirements paragraph needs erasure.**
`main.tex:505–506` (Instantiation): a member "… erases the instance, or it signs a refusal and keeps the instance".
`main.tex:518–520` (Requirements): "a ticket whose block was voided, refused or orphaned cannot be decrypted later by
any number of corrupted members that erased". `appendix-b.tex:231–232` (the refusal countermeasure): a member "refuses
the slot permanently and erases its instance". If refusal keeps the instance, a refused ticket is only as safe as the
members' later erasure, and the paper never says when that happens.
*Correction:* say when a refused instance is erased (at the deadline? at finality?), and make both places agree.

**F8. "Covered on paper only" against "No result is proved on paper only".**
`appendix-b.tex:103–104`: "A recipient that holds no satisfying set of releases is covered on paper only." Table 2's
caption (`main.tex:616`) says "No result is proved on paper only". No paper proof appears anywhere.
*Correction:* "… is not covered by Statement A.34; the argument that the recipient's key adds nothing is not written
out." Or give it the "argued" status, with the place of the argument.

**F9. Two sentences of the introduction are false as written.**
(a) `main.tex:82`: "Nobody ran a key-generation protocol, and no party ever saw Alice's ciphertext." Every decryptor
sees it. Intended: no *member* saw it. *Correction:* "no member ever saw".
(b) `main.tex:92–93`: "Accountability. A release that does not decrypt what was encrypted to it is evidence against
its member." A sender can put a malformed share under an honest member's key. The honest release then "does not
decrypt" that share, and it is evidence against the sender, not the member: the re-encryption check fails for everyone
(Section 3). *Correction:* "A release that does not yield the committed key is evidence against its member."

**F10. Section 4 describes the node oracle more narrowly than the model.**
`main.tex:329–331`: the adversary "is refused only when the atoms that it could then derive … would satisfy the
formula". In `Secrecy_Adaptive_GGM` a node covers every atom whose path is prefix-comparable with the node's
(Statement A.13: "not separated"), so the model also counts atoms strictly above the node, which the node does not
derive. `Secrecy_Adaptive_Hash_GGM`'s header says so and explains why it is harmless. The model is more conservative
than the prose, so nothing is overclaimed, but a reader checking the prose against A.13 will stumble.
*Correction:* "… refused only when the atoms that the node covers (those below it, and in the model also those above
it) would …".

**F11. "a keys" and "a atoms".** Results 4 and 5 (`main.tex:356, 689, 714`) say "a keys in the policy". Statements A.10
and A.15 say "a atoms". The theorem uses `length atoms`, the length of the model's atom list. Pick one word, and say
whether an atom that appears at two leaves counts once.

### Cosmetic and minor numeric

- **F12.** `main.tex:527–528`: "below it up to n = 383 and above it for every larger committee". The comparator is
  430.0 kB, i.e. 500 × 860 rounded (`paper_numbers.out` §2). Against Hall-Andersen et al.'s own bound
  (252 + 861·500 ≈ 430.8 kB) or 500 × 860.33 + 252 = 430,419 B, public encrypted shares stay below through n = 384
  and pass it at 385. An exact crossover against a rounded figure is false precision. *Correction:* "up to about
  n = 384".
- **F13.** `appendix-b.tex:315`: "verifying one took 5 to 6 microseconds". The output has 4.67 µs (10,000 tags) and
  5.54 µs (100,000). *Correction:* "4.7 and 5.5 microseconds" or "about 5 microseconds".
- **F14.** `main.tex:406–407`: "each omitted order adds about 0.7 kB to every member's release". True of the first
  hole (881 − 192 = 689 B). At 8 holes the mean is 286 B per hole and at 32 holes 192 B (Table 4). *Correction:* "the
  first omitted order adds about 0.7 kB, and further ones about 0.2 to 0.3 kB each".
- **F15.** Table 1 (`main.tex:456–457`): "with private delivery about 2n hash calls and one interpolation, 0.3 ms".
  `private.txt` at n = 128 has "open with 86 keys 0.4 ms; check against K 0.32 ms". The 0.3 is the check against K, not
  the decryption. *Correction:* "0.4 ms, and 0.3 ms to check K" or "0.7 ms".
- `appendix-b.tex:5`: "medians … in Tables~\ref{tab:a}" — the plural takes one reference.
- The timing outputs of the mempool prototype (`research/ef-mempool-a/out/private.txt`, `sizes.txt`) carry no
  environment record. Appendix B's sentence "one x86 core (Zen 5) held at 4.0 GHz, with no other work on that core" is
  documented only for `crates/pqtr-sched/research/out/environment.txt`. Either add the record or limit the sentence.
- Two key-with-path sizes for a ticket: 1,655 B (`appendix-b.tex:161`, 4,096 tickets) and 249 kB / 128 = 1,943 B
  (Table 1, 256 tickets per slot, depth 13). Both are right for their trees. One clause in Table 1 ("with the
  mempool's tree depth") would stop a reader from flagging it.
- `main.tex:849–853`: "we know of no earlier machine-checked security proof of a threshold encryption or threshold
  decryption scheme". The companion "When May a Validator Release Its Share?", deposited with this paper and citing the
  same Isabelle tree (`Threshold_MLKEM_Release`), also has machine-checked threshold decryption. Add "apart from the
  companion papers" so the six deposits do not each appear to claim the first one.
- DEPOSIT.md mentions an "earlier preprint (v0.3.0, doi:10.5281/zenodo.25318967)" while this deposit is v0.1.0. If
  they are the same series, the version number goes backwards. Explain or renumber.

### Readability (a reader who was not present)

- **F16.** Result 1 uses "the header map" (`main.tex:652`) before anything defines it. A.3 has "the map from policy and
  context to header"; use that phrase in Result 1.
- **F17.** "it accepts failure at a deadline" (`main.tex:212`). Say what is accepted: "it accepts the outcome
  'failed' once a deadline passes".
- **F18.** Equation (1): "b ranges over the two challenge bits" → "over the two values of the challenge bit". Also
  q_P/2^256 appears before the reader learns that KEM secrets are uniform over 2^256 values; that comes in Result 5.
- **F19.** `main.tex:470–471`: "anyone who holds an honest release can compute a smaller cover from it". From cover
  nodes one derives their children. That gives a cover of any subset of the listed tickets, or a finer node set for the
  same tickets, not a "smaller" one. *Correction:* "… can compute from it a different cover, of the same tickets or of
  fewer".
- **F20.** `main.tex:422–424`, the charge preceding acknowledgment: the sentence about "a request would reserve a
  ticket in an honest acknowledger's view" needs one more clause about what blocking an instance means (every ticket
  held by a holder who never pays or submits).
- **F21.** `appendix-b.tex:216–220` states a counting argument and then says "The argument is wrong". As written it
  reads like a draft note. Introduce it as the obvious objection ("One might expect that …"), then refute it.
- **F22.** Aphoristic sentences that should be exact: "A ciphertext that does not grow with the committee is not
  smaller at these sizes" (`main.tex:524`) → "The committee-independent ciphertexts we know of are larger at n = 128
  and 256"; "It does mean that evidence is only as final as the release" (`main.tex:596`) → say it plainly: a release
  made before finality can incriminate an honest member if the block is reorganized.
- **F23.** Section 2 gives the tag as 41 bytes and its path as 232 bits, but never says that 12 of the bytes are a
  constant label (`pqtr/v1/slot`, README). One clause would stop the reader from doing the arithmetic and getting
  stuck.

---

## Item 1 in detail: each formal claim against its theorem

| Paper | Theorem read | Agreement |
|---|---|---|
| Result 1, A.2, A.3 | `agreement_core`, `agreement` (`Construction_A`) | Exact. Premises: `FS.wf`; both openers `authorized` (keys regenerate, set satisfies); no failing leaf at the other's K. Game: adversary outputs two openers and a ciphertext; bound = `cr_adv` of the header map + `ffc_adv` of an explicit witness finder. The model admits by key regeneration only. The code's Merkle and key-hash checks are, per the theory header, "only reject more", so code-admitted sets are a subset of model-admitted ones and the theorem still applies. The decryption procedure itself is not bound to the code (CONFORMANCE, "not bound"), as Section 7 says. |
| Result 2, A.5, A.6 | `evidence_sound`, `framing_bound` (`Evidence`); `ggm_framing_bound` | Exact. The hash is one function on a datatype of four preimage kinds; domain separation in the code is a modelling premise, stated in the theory header. The paper's "Assumes" says "the Merkle tree of the implementation". It could add "with domain-separated inputs". |
| Result 3, A.7 | `puncture_forward_secure` (`GGM`) | Exact. Fixed prefix p, fixed shape, any distinguisher; the bound `gb` is one G-advantage per inner node and one E-advantage per tip. |
| Result 4, A.8–A.10 | `rom_secrecy`, `step_adv` (zero for opened leaves), `leaf_secrecy`, `leaf_ggm_secrecy` | Exact. `rom_secrecy` needs only stage 2 lossless, `leaf_secrecy` both stages; the paper says "both stages", which is conservative. The term 2a′(a + q_H)/2^256 is `2·|hs|·(|atoms| + qH)/|Z|` with `hs` the unopened atoms. |
| Result 5, eq. (1), A.12–A.15 | `adaptive_secrecy` (`aleafc` = 2 IND-CPA + 2qδ + 2 punctured-view), `adaptive_hash_secrecy(_ggm)` (`hgleaf`, `hgterm`) | Exact. The pad and derivation are random oracles; δ bounds any KEM secret's probability; stage 0 opens only inside the fixed set; stage 1's opening oracle refuses exactly when the covered set with S would satisfy the formula; the policy is a locale parameter (fixed). The "nothing is guessed" claim is consistent with the proof's structure (case split by index, `spmf_eq_by_index`; per-leaf reductions that run the adversary once). |
| A.16 | `policy_secrecy` | Exact, for abstract key material. The paper says so. |
| Result 6, A.19–A.23 | `cover_exact`, `hticket_adaptive_secrecy`, `hbound` | `cover_exact` exact. It does not prove minimality; the paper claims none formally. Bound: see F3. |
| Table 2, "Argued" | `pqtr-a-late-corruption.md` §5.3 | A sketch (F7). Correctly labelled "argued". |
| A.11 | `branch_secrecy` | Static; for two outcomes fixed in advance, as Appendix B.2 says. The introduction's fifth requirement ("a party that later obtains every member's state") rests on this and on Result 3 for one instance at a time. That is fair, but it is static. |

Interpretations: each locale is interpreted (`*_Instance` theories) at GF(3329) with trivial functions. Section 7
and Appendix A say this shows consistency "and nothing more", which is the correct reading.

## Item 2 in detail: numbers traced

Exact after rounding. From `schedule-bench.out` and `worked_example.out`: all 15 cells of Table 3; 594 and 690 B; 281
ms; 2.8 s; 0.4 ms; 192 nodes and 12.9 kB; 113,288 B; 34.9 and 212 kB; 15, 53, 35 and 221 ms; 8,049 B; 11.8 MB; 1.4 ms
of 3.7 ms. From `ticket_sizes.out` and `ticket_bandwidth.out`: all 21 cells of Table 4; 192 B; 892 nodes; 82 kB; 430×;
8.2 MB; 8 and 2 ms; 74 ms; 1,655 B; +5 B; 1.6 and 3.8 ms; 535 B; 686 B; 2 ms per submission, 2 s per block; 165.5,
118.8, 118.4 and 131 kB; 1,142 B; 0.5 s; 4.85 MB; 0.3 s. From `private.txt` and `sizes.txt`: all 16 cells of Table 5;
2 ms per delivery; 5 ms per ticket at n = 128. From `costs.txt` and `costs.out`: 1.43, 9.31, 0.31, 0.85, 3.2, 17 MB;
249 kB; 269 kB; 0.60 and 0.81 MB; 2.5 GB. From `shared_randomness.out`: 537, 765, 768 of 768; three rogue keys and 5/5
recipients.

Recomputed (`python3 -I`): 127 + 82 + 7·1,120 = 8,049; 146 + 32·14 = 594, + 32·17 = 690; 168 + 1,120·n + 32 at 128 and
256 = 143,560 and 286,920; first n above 74.4 kB = 67; binomial tails 2^−139.46 (n = 128, L = 32) and 2^−211.08 (n = 512,
L = 8); 2^80 pairs → 2^−59.5; 161 + 32n = 4,257 / 8,353 / 16,545 / 65,697; subsets of fewer than t: 5, 99, 7,099; 60
ordered selections of ≥ 2 of 4 releases (12 + 24 + 24; the test is in `envelope.rs:749–790`); WOTS+C at w = 16:
48·24 + 32 = 1,184 B, checking 360 against 3,060 hash calls (≈ 1/8.5); t_h = 107 at n = 128, t = 86 → 21 and 21; 9.31 / 1.43
= 6.5; all-ones flip in GF(2^32 − 5) gives 4 − s. Wrong: 84 s and 10 ms (F1). Imprecise: F12–F15.

---

## Item 6: what a hostile reviewer would say

1. **"The construction is folklore, and so is the proof technique."** Share-and-encrypt (Reyzin–Smith–Yakoubov),
   GGM-derived per-period keys (Canetti–Halevi–Katz's trivial scheme compressed by a Merkle root), an FO-style
   re-encryption check, and random-oracle masks that make encryption non-committing (Nielsen 2002, uncited) together
   give everything except the mechanization. *Does the paper answer?* Largely yes. The novelty paragraph lists all of
   these as known and claims newness only "in this setting" plus the machine-checked proofs and the mempool
   accounting. Citing Nielsen (F6) closes the gap a reviewer will find first. The remaining exposure is that the
   paper's weight rests on the mechanization and the engineering, and the title and abstract present it as a
   construction paper.

2. **"The adaptive-corruption theorem is for a game that does not match the deployment."** In the deployment, senders
   pick policies after keys are public, many ciphertexts go to the same event keys, and members can be corrupted at any
   time. The checked theorem fixes the policy (or a one-shape family) and the initial corruptions before key
   generation, and with several ciphertexts allows no corruption until the last one. The fully general case is a
   five-sentence sketch (F7). *Does the paper answer?* In Result 5's "Does not cover" and in Limitations, plainly and
   correctly. Not in the abstract (F2a). A reviewer will score the abstract against the theorem.

3. **"As a mempool, it fails the requirement that matters, and the fix gives up what makes it silent."** At 1,120 B
   per member it fails bandwidth at the post's committee sizes. Private delivery fixes that, but members then receive
   a message from every sender: this contradicts the introduction's definition of silent setup ("none from a sender").
   It also has no proof. Moving from the block hash to (slot, index) lets an equivocating proposer read a victim's
   transaction, and none of the three countermeasures is proved. Slashable evidence needs release at finality (64–95
   slots). *Does the paper answer?* Each point is stated in Section 6, Table 1, Appendix B.5 and Limitations, with
   numbers, which is to its credit. The abstract's "meets every requirement … except bandwidth" (F2b) is the sentence a
   hostile reviewer will quote back.

---

## Must fix before deposit

1. **F1**: recompute the member cost in B.5 from the measured key-generation time (≈ 38 s per period, ≈ 5 ms per
   slot), or remove "measured" from the label; fix the constant in `costs.py` and regenerate `costs.txt`.
2. **F2a, F2b**: scope the abstract. Add "for a policy fixed before the keys or chosen from a fixed family" to the
   adaptive-corruption sentence, and "the mempool flow has no security proof" to the Herold sentence.
3. **F3**: Result 6 — put the hiding term inside the sum over the M tickets, as A.23 and `hbound` have it.
4. **F4**: build `Consensus_Release_A` once from the committed tree and put the log in the archive; name the
   Isabelle release and the AFP version in Section 7.
5. **F5**: make refusal and erasure agree between Instantiation, Requirements and the B.5 refusal rule.
6. **F6**: cite Nielsen (CRYPTO 2002) for random-oracle non-committing encryption.
7. **F8, F9**: remove "covered on paper only" or give it a status; change "no party ever saw" to "no member ever
   saw"; restate the Accountability requirement as "does not yield the committed key".

The rest (F7, F10–F23, and the minor list) can wait for v0.1.1, but F7 is one sentence and worth doing now.

## Overall judgement

The paper is careful and largely honest. Its theorems say what the paper says they say, its numbers come from
programs that print them, and its limitations are written down. The problems are in what the abstract leaves out,
one stale constant, one misplaced term, and a missing build log for the central "machine-checked" claim. With the
seven fixes above it is fit to deposit as a first-draft preprint.

---

## Resolution

Applied by the editor on 22 December 2026. Each finding was checked against the source the review cites before the
text was changed. Paper rebuilt (22 pages); abstract 200 words.

### Must fix before deposit

1. **F1, fixed.** Confirmed: `costs.py` multiplied by a fixed 40 µs; `ticket_sizes.out` has 74.4 ms for 4,096 ticket
   keys with both trees (18.2 µs each). `research/ef-mempool-a/scripts/costs.py` now derives `KEYGEN_S = 74.4e-3 / 4096`
   from that output and prints a per-slot column; `out/costs.txt` regenerated with `python3 -I` (only its section 4
   changed: 38 s, 4.6 ms at 256 tickets per slot); the same sentence in the prototype's `REPORT.md` corrected.
   Before: "Member cost (arithmetic from the measured key-generation time). One key per ticket per slot is about 84
   seconds … a member can regenerate one slot's table in about 10 ms and need not store it."
   After: "Member cost (arithmetic from the measured time to commit one ticketed tag, 74 ms for 4,096 keys with both
   trees). One key per ticket per slot is about 38 seconds … a member can regenerate one slot's table in about 5 ms and
   need not store it."
2. **F2a, F2b, fixed.** Confirmed against `adaptive_hash_secrecy_ggm`, `policy_secrecy` and Table 1's caption.
   Before: "… including, for a single challenge ciphertext, when members are corrupted adaptively after the ciphertext
   is published. … As an encrypted mempool for Ethereum, the scheme meets every requirement stated by Herold except
   bandwidth: a ciphertext grows by 1,120 bytes per committee member."
   After: "… also under adaptive corruption after publication of one challenge ciphertext, for a policy fixed before
   key generation or chosen from a fixed family. … As an encrypted mempool for Ethereum, the scheme meets every
   requirement stated by Herold except bandwidth: a ciphertext grows by 1,120 bytes per committee member. The mempool
   flow has no security proof." Other sentences of the abstract were shortened to keep it at 200 words; no claim
   changed.
3. **F3, fixed.** Confirmed: `hbound j` contains `2·|mems|·(|mems| + |cmems| + |mems|·2^bits + qH)/|Z|` and
   `hticket_adaptive_secrecy` sums `hbound j` over j.
   Before: "… the advantage is at most the sum, over the M tickets j, of the bound of Result 4 without its last term, for
   the policy of ticket j, …, and for the KEM whose public key is the encapsulation key alone, plus 2m(m + c + mM +
   q_H)/2^256."
   After: "… the advantage is at most the sum, over the M tickets j, of two terms: the bound of Result 4 without its
   last term, for the policy of ticket j, …, and for the KEM whose public key is the encapsulation key alone; and
   2m(m + c + mM + q_H)/2^256."
4. **F4, fixed in the text; the record itself comes from the build of all sessions that is being made separately.**
   Isabelle2026 and the AFP of 2026-12-20 are read from the build records of 22 December (`sources.txt` of each run;
   the archive scripts' README records no version).
   Before (Section 7): "Machine-checked means a theorem of an Isabelle/HOL development with CryptHOL, in which every
   reduction is an explicit definition."
   After: the same, followed by "The development is checked with Isabelle2026 and the Archive of Formal Proofs of 20
   December 2026, and the companion archive contains the record of a build of all its sessions."
5. **F5, fixed.** Confirmed in the prototype (`Member::act`, `finalize`, `void`; test
   `three_blocks_open_the_seen_tickets_in_ticket_order`, "a refusal is 'not now'"): an ordinary refusal keeps the
   instance; the instance is erased on release, on a rejected payload, when a chain without a block in the slot is
   finalized, or when the circuit breaker voids the pending tickets; the rule against two blocks punctures at once.
   Before (Instantiation): "… and erases the instance, or it signs a refusal and keeps the instance."
   After: "… and erases the instance. Otherwise it signs a refusal and keeps the instance, so that the key can follow
   in a later block. … A member erases an instance that it has not released when the payload of B_0 is rejected, when a
   chain with no block in slot s is finalized, or when a run of slots without a key voids the pending tickets."
   Before (Requirements): "And a ticket whose block was voided, refused or orphaned cannot be decrypted later by any
   number of corrupted members that erased, …"
   After: "And once the members have erased the instance, a ticket whose block was voided or orphaned cannot be
   decrypted by any number of corrupted members, …" (a refused block's tickets are either released in a later block or
   voided). B.5's refusal rule now reads "refuses the slot permanently and, unlike after an ordinary refusal, erases its
   instance at once."
6. **F6, fixed as directed for a source that cannot be opened.** Nielsen (CRYPTO 2002) could not be opened (IACR
   archive behind a browser check, Springer paywalled), so no entry for it was added. Hazay–Patra–Warinschi (ePrint
   2015/860, §1.2) and Yang et al. (ePrint 2020/1080, §1), both read in the mirror, state that non-committing
   encryption implies receiver selective-opening security and cite Nielsen among the sources; the paper now cites both.
   Before: "… the property from which security under receiver opening is obtained in general [Hazay et al.]." and "it
   follows from variants of non-committing encryption [Hazay et al.]".
   After: "… obtained in general [Hazay et al.; Yang et al.]." and "it follows from variants of non-committing encryption
   [Hazay et al.; Yang et al.]". Citing Nielsen at the random-oracle masking stays on the pending list (OUTLINE-NOTES,
   item 11).
7. **F8, F9a, F9b, fixed.**
   F8 before: "A recipient that holds no satisfying set of releases is covered on paper only."
   F8 after: "A recipient that holds no satisfying set of releases is not covered by Statement A.34, and no argument
   that its key then adds nothing is written out."
   F9a before: "Nobody ran a key-generation protocol, and no party ever saw Alice's ciphertext."
   F9a after: "Nobody ran a key-generation protocol, and no member ever saw Alice's ciphertext."
   F9b before: "Accountability. A release that does not decrypt what was encrypted to it is evidence against its member."
   F9b after: "Accountability. A release that does not yield the committed key is evidence against its member."

### The other findings

- F2c, not fixed: the abstract is at 200 words and the term is stated in Result 1; the review leaves it to the author.
  Listed in OUTLINE-NOTES (item 13).
- F7, fixed: the step is added to §5.3 of `docs/reports/pqtr-a-late-corruption.md` (the formula is inside the policy
  encoding, hence inside h, per the wire contract), and Result 5's argued clause now says that the shape enters each
  oracle point through the policy digest in h, at one collision term, as in Statement A.24.
- F8b, fixed: Section 3 now says the direction "a verified release yields the committed key … or is evidence against
  its member" is the argument given there and not a formal result; DEPOSIT.md lists it.
- F10, fixed: Section 4 says a node covers the atoms below it and, in the model, every atom above it, and that no
  member's state holds a node below a key's node (`Secrecy_Adaptive_Hash_GGM` header); Result 5 says the same.
- F11, fixed: "atoms" throughout, "each counted once however many leaves hold it" in Section 4 and Results 4 and 5;
  A.10 and A.15 state a as the length of the model's list of atoms (`length atoms`, a list that covers every leaf and
  may list each atom once) and a' as the number of distinct unopened atoms (`hs = remdups …`).
- F12, fixed: "smaller up to about n = 384 and larger beyond". `paper_numbers.out` is right for its rounded comparator
  and was not changed.
- F13, fixed: "4.7 and 5.5 microseconds" (`schedule-bench.out`).
- F14, fixed: "The first omitted order adds about 0.7 kB …, and further ones about 0.2 to 0.3 kB each".
- F15, fixed: "0.4 ms, and 0.3 ms to check the result against the public ciphertext" (`private.txt`, n = 128).
- "Tables~\ref{tab:a}", fixed: "Table".
- Environment of the prototype's timings, fixed by limiting the sentence: Appendix B now says the library's times are
  from the isolated core and the prototype's are single runs with no record of the machine's state. No record was
  added, because none exists. DEPOSIT.md and OUTLINE-NOTES (item 12) say so.
- Two key-with-path sizes, fixed: Table 1 now says "at n = 128 and 256 tickets per slot".
- "No earlier machine-checked proof", fixed: "Among published papers and preprints other than the companion papers".
- DEPOSIT.md's v0.3.0 line: gone; the licence section now states CC BY 4.0 for the text.
- Result 2 "domain-separated inputs" (item 1 table), fixed: added to its Assumes.
- F16, fixed: "the map from policy and context to header" in Result 1.
- F17, fixed, from the wire contract's resolution rule: "at a deadline it accepts, for an instance with no accepted
  outcome, the outcome that the instance failed."
- F18, fixed: "over the two values of the challenge bit"; Section 4 now says the bound takes KEM secrets and message
  keys to be uniform among 2^256 values before equation (1).
- F19, fixed: "compute from it a different cover, of the same tickets or of fewer".
- F20, fixed: requests that cost nothing would let anyone reserve every ticket of an instance for holders that never
  submit.
- F21, fixed: "One might expect that … That does not follow: …".
- F22, fixed by deleting both sentences. The review's replacement for the first ("the committee-independent
  ciphertexts we know of are larger at n = 128 and 256") is false: the companion lattice scheme's 74.4 kB is smaller
  than 143.6 kB. The sentences that follow carry the content. For the second, the next sentence already states the
  reorganization case plainly.
- F23, fixed: "41 bytes: a constant label of 12 bytes, and the kind …" (`crates/pqtr-sched/README.md`, wire contract).

The deposit still waits on the build record of F4, which is not an edit to the paper.

MUST-FIX OPEN: 0
