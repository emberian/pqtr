# Referee report on two preprint drafts

Reviewed 22 December 2026, 00:17 to about 01:45 EST, against pqtr `91bb93c`.

**Texts.** `papers/consensus-release/main.tex` ("paper 1") and `papers/clearing-price/main.tex` ("paper 2"), with their `OUTLINE-NOTES.md`, the evidence they point to, and the cited papers available locally. Both papers were revised by other lanes while I read them (paper 1 `447229a` → `3d2c0af`, paper 2 `447229a` → `8c070a0`). Every quotation below is from the current files. The Isabelle sessions behind paper 1 were read at workshop commit `273000b4d`; their working tree was being edited during the review and no longer matches it (§2 item 8 and §4 of paper 1).

Tags: **[blocking]** must change before a public preprint. **[fix]** should change. **[minor]**.

## Summary

| | Paper 1: "When May a Validator Release Its Share?" | Paper 2: "A Clearing Price Without a Book" |
|---|---|---|
| Ready for a public preprint? | Not yet, but close. The mathematics I could check is right. The headline, about ten sentences and the abstract are not yet matched to it, and unproved material sits in the abstract. | Not yet. The idea is sound and the on-paper argument survives inspection. But the paper has not surveyed its own subject, one table computes a different auction rule, and the only order format it builds is one it says no chain should carry. |
| What I confirmed | Table 1 traced against Algorithm 1 of the Tendermint paper and re-run in an independent event-driven simulation with message receipt and timers. All 23 Isabelle statement names the paper cites exist and say what the paper says. Fourteen cited passages match their sources. | Theorem 5 and the fill rule re-derived and enumerated over 69,904 books. The error terms, the cost table, the 14-of-25 figure and the test counts match the committed reports. Ten of the twenty Python tests pass when I run them. |
| Findings not in the authors' own notes | The execution needs no Byzantine proposal at all (stronger than claimed). Two sentences are false. The conflict relation does not cover the paper's own predicate examples. Several directly relevant works in the authors' verified bibliography are uncited. | Table 5 is computed under another auction rule. Direct antecedents sit uncited in the author's library. The leak analysis is one-sided. A lane-type footgun is documented rather than fixed. |

---

# Paper 1. "When May a Validator Release Its Share?"

## 1. The claimed contributions, in my words

1. **An exhibit.** For Tendermint as in Buchman, Kwon and Milosevic, with $n = 3f+1$ and at most $f$ Byzantine validators, there is a six-round execution of one height in which every honest validator sends a precommit for a value $u$ while a different value $w$ is decided, and no Byzantine validator signs two values in one round. So a share of a key named only by (height, outcome) that rides on the precommit leaks all $n$ shares of the losing key, whatever the threshold.
2. **A rule.** A share may ride on a vote only if it is bound to the round and the block, sent with a vote that locks its sender, and reconstructed at exactly $2f+1$. Otherwise it is released after the sender's own decision. The consensus fact behind it is a state-local locking lemma, with the observation that the usual "ever" form is false under adaptive corruption.
3. **An unproved per-round key layer** that would let sender-named shares ride on precommits after all. It is tested and measured in a Rust harness.
4. **Isabelle/CryptHOL results.** Agreement and locking for a Tendermint model, for every $f$, with adaptive corruption; the $f = 1$ exhibit; the consensus side of both release rules; a budgeted release game for Shamir-shared ML-KEM secrets, reduced exactly to single-key IND-CCA; and, for release-after-decision, a composition through a random-oracle step into one bound against a KEM with the shape of FIPS 203 key generation.
5. **A remark on Boneh et al.** Their Commit Inclusion Condition fails for Tendermint if the decryption context is the block hash.

## 2. Errors, unproved statements and overclaims

**1. [blocking] The subtitle and contribution (iv) claim more than the theorems.**
Subtitle: "and a machine-checked reduction to ML-KEM". Contribution (iv): "the IND-CCA advantage against uniform-$z$ ML-KEM key generation". The right-hand side of `tendermint_sealed_while_undecided` is the IND-CCA advantage of whatever `encaps`, `decaps_z` and `key_of` are supplied. The paper says so: "its ML-KEM algorithms are abstract functions, and its key-recovery terms are not bounded" and "No instance of the random-oracle or Tendermint locales at that shape has been written, and the instances that exist use a one-bit toy." I checked: at the committed revision the only instance of `tendermint_rom` (`toy_tm`, `Coupled_ROM.thy`) has `nbits = 1`, one coefficient and a Boolean oracle value. A reduction to ML-KEM needs an instance at ML-KEM-768's shape, and a bound on the key-recovery term. The abstract is careful. The subtitle and (iv) are not.

**2. [fix] The conflict relation does not cover the paper's own examples.**
Section 2: "An outcome is the value of a fixed predicate on the decided block, such as which batch closed or whether a price band was crossed. Two slots with the same height and different outcomes conflict." Those two predicates can both hold of one block, so the slot "band crossed" and the slot "batch A closed" conflict by this definition and are decided together. The machine-checked instance sidesteps this: it is, in the paper's words, "of rule (a) with a slot being a value" (§4.3), which is the identity predicate. For a general predicate the instance needs a one-line lift (a block decides every outcome it realizes; two outcomes conflict when no block realizes both). That lift is not written, and as stated the formal setup does not model the motivating use.

**3. [fix] A false statement about what the exhibit needs.**
Section 3.1: "The execution needs the corrupt validators' prevotes and at least two corrupt proposals." The introduction says "It needs six rounds, its own proposals in some of them". I wrote an event-driven simulation of Algorithm 1 in which honest parties broadcast into an outbox, the adversary delivers each message when it chooses, timers fire at fixed durations, and proposers follow the round-robin rule and lines 14–19 (Appendix B). With $f = 1$, $n = 4$, and the six table rounds placed at rounds 0, 1, 3, 5, 8 and 11, every proposal is made by an honest proposer: $(u, -1)$ and $(w, -1)$ from `getValue()`, the other four from the proposer's own `validValue`. The adversary sends one prevote per round, one precommit in the last round, delays and timeouts, and nothing else. The run ends with all honest validators having decided $w$ and having precommitted $u$ in rounds 0, 3 and 8. So no Byzantine proposal is needed at $f = 1$. The sentence understates the attack. I did not test larger $f$. The same schedule is also an independent check of the paper's hand check that the 60 events are a run of the pseudocode: it is.

**4. [blocking unless reworded] The abstract attributes a statement to Boneh et al. that they do not make.**
"Boneh et al. state that their commit condition for releasing shares with a vote applies to Tendermint. Read with the block hash as the decryption context, it does not." What Boneh et al.'s §7.1 says (ePrint 2025/279, revision of 9 September 2025, the copy in the local mirror) is: "This framework applies to a number of protocols, including PBFT, HotStuff, Tendermint, ICC, and Simplex", and separately that a context "is readily at hand in the form of a 'block hash'". They never say the block hash is the context to use for Tendermint. Section 3.6 of the paper reads them conditionally and is fair; the abstract drops the condition. The ASIACRYPT 2025 text is unread by anyone in the project (the notes say so). Either read it before publishing a sentence about named authors, or write "Boneh et al. list Tendermint among the protocols their framework covers; under the natural reading in which the context is the block hash, this execution violates their condition."

**5. [fix] A false sentence about the strict mode.**
Section 4.3: "The strict guards are necessary conditions too." In strict mode a party moves only to round $r+1$ and only after $2f+1$ precommits of round $r$. Algorithm 1 also lets a party jump to any higher round on $f+1$ messages from it (lines 55–56), with no precommits. So the strict round-change guard describes one way the pseudocode advances, not a necessary condition. The theory header states it correctly ("a round change goes to the next round after 2f+1 precommits of the round (line 47)"). Copy that.

**6. [minor] The proof sketch of Proposition 1 contradicts the wrong sentence.**
"Any $2f+1$ prevotes for $w$ in a round $r' \ge r$ include one of them. For $r' = r$ this contradicts the previous sentence." It does not. A validator can prevote $w$ and then precommit $v$ in the same round, because lines 36–41 do not check the sender's own prevote. The paper's own Table 1 uses this ($G_2$ in round 4 "prevoted nil on a timeout, then saw the proposal and the prevotes for $u$, and locked $u$"). For $r' = r$ the contradiction is with the earlier sentence, that two values cannot both have $2f+1$ prevotes in one round. The theorem is proved in Isabelle; only the sketch slips.

**7. [fix] Table 4 marks a row "checked" on the strength of an unproved proposition, and the caveat can go.**
The row "height, round, block / precommit" cites "Propositions 1 and 2" and is labelled "checked", while §3.2 says of Proposition 2: "It is not itself a theorem of the Isabelle development." Two things. First, the secrecy content of Proposition 2 is already machine-checked: `locked_vote_exposure` and its corollary `locked_vote_exposure_later` bound the exposed set by $2f$ in every state after a conflicting decision, and `exposed` is monotone, so an adversary that ever holds $2f+1$ shares of a binding can never see a conflicting decision. The row should cite that theorem. Second, the caveat is on its way out: during my review the working tree of `Tendermint_Model.thy` acquired `tm_exposed_binding_cannot_lose`, which is Proposition 2, and a non-vacuous instance `six_w_cannot_lose`. It is uncommitted and I found no build record.

**8. [fix] The text is behind its own proof tree.**
At `273000b4d` the paper's caveats are accurate. The working tree now also has `tendermint_sealed_lossless` (the two non-termination terms removed for a protocol adversary that terminates on well-typed answers) and a "Rule (b) and a BFT consensus" section in `Coupled_ROM.thy` (the random-oracle lift for rule (b)). Those close three stated gaps: Proposition 2, the $\nu_b$ terms, and "Release on a locked vote is proved for a fixed decapsulation function only." They are uncommitted and, as far as I can see, unbuilt. Build them, commit them, and change §3.2, §4.4, §6 and the line counts of Table 5 (4,569 and 2,438 match the committed revision; the tree is now larger).

**9. [minor] "Four rounds expose $2f$ honest validators."** Table 2 has a four-round row only for $f = 1$ (2 of 3); for $f = 2$ its only row is five rounds (4 of 5), and there is no six-round search at $f = 2$. The general-$f$ four-round claim comes from a different script (`tendermint_exposure.py`) that the paper does not cite.

**10. [minor] "Stock FIPS 203 key pairs" is not what the system produces.** Section 2 says the companion "outputs stock FIPS 203 key pairs". Section 4.4 then says "To reach standard ML-KEM, whose $z$ is uniform and independent, we model $H$ as a random oracle". FIPS 203 draws $z$ independently; here $z = H(ek, \hat s)$. Say "FIPS 203 formats, with $z$ derived".

**11. [minor] Wording.**
- Introduction: "Each honest validator commits to $A$ in some round, and two of them later commit to the block that wins." In Tendermint to commit is to decide. $A$ is never committed. Write "precommits".
- "Deployed systems in which a quorum releases keys use pairings [tlock, FairyRing, TrX]". TrX is a research prototype with a prototype implementation. The deployed Aptos system is AIP-144's, cited elsewhere as `aptos2026core`.
- Title: "Post-quantum release". The primitives are post-quantum; the analysis is a classical random oracle over an abstract KEM.

**12. [blocking] The reproducibility paragraph describes an archive that does not exist.** "The companion archive contains the Isabelle theories with their session file, the scripts ..., the Rust harness with the per-round layer and its tests, and the internal review reports." The notes list the archive as not assembled; `Round_Key.thy` and `Round_Pad.thy` are untracked and `ROOT` is modified.

**13. [minor] A citation needs more care.** "A 2026 development proves agreement and termination ... in TLA+ with TLAPS and in Lean 4" cites a GitHub repository by a handle. Its README (fetched today) says "AI tools generated the proofs, and they also generated the documents that explain the proofs", and that the Tendermint TLA+ proofs are a clone of `circlefin/formal-tendermint`. Say what it is, and give a commit.

**What is right.** Table 1 is a run of Algorithm 1: I traced every round against lines 22–54 of the v3 pseudocode and re-ran it with explicit receipt, timers and proposers. The line numbers are right. The state-local form of the locking lemma and the $f = 1$ run that refutes "ever" are correct. The description of what Isabelle does and does not prove is accurate, which is rare. The passages attributed to Xiang et al., TrX, HotStuff-2, Alpenglow v1.2, Ferveo, Cadence, Lie and Marsh, Orcaella, Lewis-Pye and Roughgarden, ABC++ (Theorem 2) and FIPS 203 (SHAKE-256 inputs of 33 and 1,120 bytes) match their sources.

## 3. Related work and novelty

**Do the novelty claims hold?** "To our knowledge the execution that exposes every honest validator, the resulting statement that no threshold repairs a round-free binding in Tendermint, the adaptive form of the locking statement, and the machine-checked consensus statements for both rules are new. The rule itself is a restatement of [Xiang et al.]". This is honest and I found nothing that contradicts it. Two cautions. Xiang et al. already wrote down the failure class, in terms: Ferveo "mistakenly assumes only a single round of consensus voting". That Tendermint precommits across rounds do not settle a value is textbook. The exhibit is an exhibit, not a discovery; what is new is that it reaches every honest validator, and that it is checked. The sentence also asks for "a reader who knows the Tendermint and encrypted-mempool literature", which the notes say nobody has been. I am not that reader either.

**Missing, and already verified in the project's own bibliography** (`refs-notes.md` in the workshop repository marks each as VERIFIED):

- **Shutter Network** (Dziembowski, Faust, Luhn; ePrint 2024/1981; the text is in `~/paperbin`). A deployed threshold-encrypted mempool whose keypers release keys before the block exists. It belongs in the first paragraph of the introduction and in "Encrypted mempools and vote timing".
- **The batched threshold encryption line**: Agarwal et al., ePrint 2024/1575; BTX, 2026/754; Tree-BTE, 2026/2463; Time-Lock Encrypted Storage, 2025/2048; Boneh, Laufer and Tas, 2025/1254. All in the local mirror. These are the papers on how a committee's decryption relates to the block it decrypts, which is this paper's subject.
- **Slashable early release**: Luhn's 2022 proposal to "slash keypers for releasing their decryption key share unprompted"; Wu, "Slashable Secrecy for Witness Encryption over Ethereum Finality", ePrint 2026/2273; van Wijk's 2026 post. The paper twice leans on "it has signed nothing slashable" and says slashing "is not treated". Prior proposals are still related work.
- **Herold's 2026 design note**, which the project's own notes describe as "identity = blockhash". It makes exactly the context choice §3.6 warns against, and is better evidence than a conditional reading of Boneh et al.
- **FairyRing's architecture page**: condition-indexed key shares ("a target FairyRing block height, but it can also be a price trigger, a zero-knowledge proof, or a specific contract call"). It is the closest deployed system to "outcome as the condition". The paper cites only the code repository.
- **Choudhuri et al. 2017** (ePrint 2017/1091), fair MPC from a public bulletin board, for the "seal the last messages to its settlement" motivation.
- **AIP-144's written rejection of release keyed by block height**, on non-inclusion privacy. It supports the paper's own "real disadvantage of slot keys" and should be cited there.

**Mis-described.** Boneh et al., in the abstract (item 4). HotStuff-2 and Alpenglow v1.2 rows of Table 4: I checked them against ePrint 2023/397 and the v1.2 white paper. HotStuff-2's second vote locks its sender on receipt of a prepare certificate. Alpenglow's skip certificate is at 60%, its finalization certificate at 60%, and a notarization voter may later cast a skip-fallback vote. The rows hold as far as that goes. The Jolteon and AptosBFT rows I did not check.

## 4. Models and assumptions

The assumptions are stated more completely than in most preprints, and Table 6 is a good device. They are not all standard.

- **Tendermint model.** Unit weights, $n = 3f+1$ exactly, one height, adaptive corruption of at most $f$. Guards read the global set of sent messages, proposals are free, and in safety mode timeouts and round changes are unconstrained. I read `Tendermint_Model.thy` against Algorithm 1 rule by rule. The model is a superset of the pseudocode's behaviours. The argument for that is by hand; the project's own cross-check says so, and the FastH Tendermint precedent it cites is the right one to worry about.
- **Not CometBFT.** "CometBFT runs a different lock rule that the model does not cover." The transfer of both conclusions to CometBFT is, in the paper's words, "an unchecked reading". The practical advice (release in the vote extension of the next height) therefore rests on CometBFT's agreement and nothing proved here.
- **Release game.** One challenge, a fixed list of slots, keys generated ahead, at most $d$ opened shares of the challenge slot, corruption below the threshold free. Standard and exact. It does not model authenticity of released shares ("checked against $ek_s$"), reconstruction with wrong shares, or more than one height.
- **The end-to-end theorem.** Ideal key generation. Classical random oracle, independent of the KEM's own hashing; the length separation is real. An abstract KEM. Two unbounded key-recovery terms and two non-termination terms not shown to vanish for the protocol game. No instance at the real shape. As a statement it establishes no security by itself. The paper lists every one of these. The key-recovery term is boundable by the standard route (a recovered $\hat s$ decapsulates the challenge ciphertext, so key recovery implies an IND-CCA break up to the correctness error), plus a bound on two slots drawing one key, which the abstract KEM lacks. Name that route.
- **Liveness.** None. "No theorem says that a decided slot's key becomes available." Not even an informal paragraph. A reader cannot tell whether rule (a) makes a decided key available once, or ever.
- **Rule (b) in practice.** A sender cannot name the round, so the proved form of rule (b) is not available to the sender-named slots the introduction motivates. The only thing that would make it available is the unproved layer.

## 5. Unclear, redundant, or to cut

- **The abstract** is about 350 words and carries the per-round layer, its byte counts and "It has no proof". Take the layer out of the abstract.
- **Section 3.4, the per-round key layer.** Unproved. Its two theories are unbuilt. Its measurement seals "a 2,794-byte share of a different threshold scheme", not the paper's 1,152-byte share. It is not wired to the companion's key generation. "We do not rely on this layer elsewhere in the paper." It is a quarter of the contribution list and none of the result. Move it to an appendix or to a companion.
- **Section 5.1, "Comparison with finality before disclosure", and "Toward a quantum statement".** Table 7 and four paragraphs comparing the paper with one arXiv preprint, the last of which ends "None of this is proved." The ABC++ paragraph ends "We have not modelled or tested any of this." The notes already name the last two as first cuts, at about half a page. I agree, and would take Table 7 as well.
- **Section 4.5, "Trust in the development".** Three internal reviews by AI agents inside the project, described at length. Three sentences and the disclosure paragraph would do the same work.
- **Vocabulary.** "Slot", "outcome", "value", "binding" and "decision unit" for closely related things. Theorem 7 is about "values"; §2 defines slots as pairs; §4.3 maps one to the other. One table of terms, or fewer terms.
- **Repetition.** Table 6 restates the prose of §4. §6 restates the caveats of §4.4. Keep one of each.
- **Unstated.** How a sender learns which slots have keys, and how far ahead they exist ("Per-slot keys reach only as far as the pool of generated keys" appears only in related work). Ciphertext size and encapsulation cost: none. These are the sender's side of the system.

## 6. The three changes that would most improve it

1. **Make the headline match the theorem.** Subtitle: "a machine-checked reduction to an abstract KEM", or do the work the headline implies. The work is small and already started: instantiate `tendermint_rom` once at the ML-KEM-768 shape; commit and build the lossless variant that removes the $\nu_b$ terms; state the correctness route for $\kappa_b$.
2. **Fix the Tendermint story and say the stronger thing.** Items 2 to 6 and 9 to 11 above are a day of editing. Then replace "at least two corrupt proposals" with what Appendix B shows: at $f = 1$, Byzantine prevotes, one Byzantine precommit and delays suffice, and every proposal can be honest. Add the one-line lift from blocks to predicate outcomes. Make Proposition 2 the Isabelle corollary it already is in the working tree.
3. **Cut what is not proved, and finish the apparatus.** Move the per-round layer, the Lie and Marsh comparison and the quantum paragraph out. Add Shutter, the batched threshold encryption line, the slashing proposals and the FairyRing conditions. Assemble the archive, pin the Aptos commit, cite the Tendermint proofs by commit, and settle the Boneh et al. sentence.

## 7. Verdict

**Not ready for a public preprint today.** It could be within a few days. What a reader can rely on now is correct: the exhibit, the state-local locking lemma, the exposure bound for round-bound shares, and an exact release theorem. What a reader would take away from the title and abstract is more than that.

What must change first: the subtitle and contribution (iv) (item 1); the abstract sentence about Boneh et al. (item 4); the false or inaccurate sentences (items 2, 3, 5, 6); the archive that is promised and absent (item 12); and the unproved layer out of the abstract. The missing related work should follow before the novelty sentence is published.

Even after that, this is a workshop preprint whose honest content is a correct, machine-checked analysis of release timing and a composition skeleton with two unbounded terms. It is not a security proof of a post-quantum release system, and the abstract already says so.

---

# Paper 2. "A Clearing Price Without a Book"

## 1. The claimed contributions, in my words

1. **A protocol.** $3f+1$ validators hold Shamir shares of sealed orders. They check each order in one round with a fully linear proof. They find the least equilibrium price by bisection, opening only the sign of the excess at each midpoint. They break ties at the price by public ticket order and deliver each owner its fill under the owner's own pad. Every opening tolerates $f$ wrong or missing posts.
2. **A security statement.** Against a static adversary corrupting at most $f$ validators and any traders, the joint view is simulatable from the price, the order count, the rejected tickets, and the corrupt traders' own orders and results, up to a stated $\varepsilon$, in a hybrid model with ideal preprocessing, delivery and beacon and a synchronous board. The proof is a manuscript; the search part and the price facts are in Isabelle.
3. **An analysis of the outputs.** A positive price is somebody's exact limit. In a batch that does not cross it is the highest bid. The public cannot tell whether anything traded. The cheap fill mode tells an owner at the price more than its fill.
4. **A simulator and its costs**, with exact view checks at toy size and bytes at 100 validators.
5. **The costs around the clearing**: the walk-away option, order size, who runs the committee, what an escrow discloses.

## 2. Errors, unproved statements and overclaims

**1. [blocking] Table 5 and the paragraph around it are computed under a different auction rule.**
Section 7.1: "We computed its value exactly in the two-seat fixture of the earlier preprint". That fixture's rule is recorded in `research/day-one/REPORT.md` §1.1: "printed price = max(ask, bid), so a fill trades at the bid, and a no-fill print shows the ask", with asks before bids at a tie. The earlier preprint's own example: "a seller asks four and the other seat bids three or four. Both books ... print four." This paper's rule is $p^\star = \min\{p : D_>(p) \le S\}$ with sellers' buy-back bids competing by ticket. For one buyer and one seller it prints the ask when they trade and the bid when they do not. This paper's own opening example (bid 4, ask 5, price 4) prints the bid where the earlier rule prints the ask. So under this paper's rule the buyer bids its value, a no-fill print shows the buyer's bid, and the rerun rent belongs to the seller. The table's rows (for instance "none / seller / 0 / 0 / 0 / 0") and the sentence "If the first learner can rerun against the same order, it also earns an information rent" describe the other rule. The numbers match their source exactly; they do not describe this paper's clearing. Recompute, or state in the caption that the table is for another rule.

**2. [blocking] The related-work section is not written.**
"We have not surveyed double auctions by multiparty computation, and we make no claim to be the first to release only a price." Saying so is right; publishing so is not. The antecedents are in the author's own library:

- **Jutla, "Upending Stock-Market Structure Using Secure Multi-Party Computation"** (ePrint 2015/550, local mirror). A periodic call market with the auctioneer replaced by MPC. It contains: "A more advanced mechanism will only reveal the clearing price and the volume of trade", allotments sent encrypted to brokers, and a functionality that "can also try to hide the volume information". That is this paper's output profile, eleven years ago, in the semi-honest model.
- **Arote, Saiz and Kiffer, "SoK: Privacy-Preserving Order Matching"** (arXiv:2610.12535, `~/paperbin`). Twenty-two protocol families across the order lifecycle. It describes MPC periodic double auctions (Upending Stock, Block Auction, Turquoise Plato, Kicking-the-Bucket, FutureMEX) and notes of one: "A variant publishes only price and volume and sends allocations encrypted to each broker."
- **Arote, Saiz, Saguillo and Kiffer, "Cryptographic Security Is Not Enough: Privacy Gaps in the Renegade Decentralized Dark Pool"** (arXiv:2609.27100, `~/paperbin`). An MPC dark pool in production. "MPC-with-abort ensures correctness but not fairness: a party may learn the match result and abort without penalty, breaking pre-trade privacy"; probing by selective abort; griefing through missing input-consistency checks. That is this paper's threat model, on a deployed system.
- **Ferreira, "Credible Auctions via MPC Gadgets: Bounding Information Leakage Under Abort"** (arXiv:2609.27402, `~/paperbin`). The free option in MPC auctions, and restricting what is revealed to bound it. This paper's rule ("masked or determined") is that idea in practice and should say so.
- **Penumbra's** sealed-bid batch swaps; **Budish, Cramton and Shim** on frequent batch auctions; **IBE-IBE** (ePrint 2025/241), which notes the free option in sealed-bid auctions for cross-chain intents.
- Bogetoft et al. is the Financial Cryptography 2009 paper; cite the venue. Chiang et al. is described second-hand, from the earlier preprint.

The delta after that survey is real and should be stated plainly: malicious traders with checked orders, malicious validators with corrected openings, a transcript that reveals the price and nothing else, private fills, and Theorem 5.

**3. [blocking] The most serious caveat is not in the abstract.** The abstract conditions on "synchronous rounds". Section 3.3 says what one late honest post in one round does: "The adversary can thin the batch to one victim's order beside its own and read the victim's limit from the price", and "The adversary can stop the batch for good, and it can wait until the price is public and the fills are not." I ran `exclusion.py`: 14 of 25 proof points once the late validator is chosen after the beacon, against a bound of 10; and one late post plus one wrong post rejects an honest order. So the privacy claim rests on a delay bound for one specific round, and failing it gives a targeted oracle for a chosen victim's limit. That belongs beside "Settlement is not designed here".

**4. [fix] A footgun is documented where it should be removed.** "The ticketing library has no kind of ticket that is never released, so the simulator uses its kind for timed release and replaces the release rule. A validator that ran the library's standard rule there would publish every order's shares." The simulator runs on a mis-typed lane whose default behaviour leaks the whole book. The report says a new kind "is a pqtr-sched change I did not make". Make the change. A privacy protocol should not ship with a release rule that must be overridden in every validator.

**5. [fix] The soundness parameters are not cryptographic, and the measured configuration keeps them.** "These are not cryptographic error rates. They are tolerable only if a rejected order costs its owner something." About $2^{-28}$ per order. Past the delay bound the multiplier is about $2^{66}$, "which voids the bound in our 39-bit proof field". The paper computes the fix (a proof field of $2^{128}$, or about 142 bits to absorb the factor, "at about three times the shared coordinates per order") and then measures only the 39-bit field. Measure the configuration you would defend.

**6. [fix] The leak analysis is one-sided.** Section 5.1: "If Alice is the only buyer and nobody asks 4 or less, the publication of 4 is the publication of her bid, although she did not trade." By the same rule, when one seller's ask is crossed the print is that ask: bid 5 against ask 2 prints 2. Theorem 5(c) covers the non-crossing case only. Under a least-price rule every thin crossing batch publishes the marginal seller's reserve. Say so.

**7. [minor] The decoding rule is not total.** "An opening decodes to the polynomial of degree at most $f$ that agrees with at least $2f+1$ posts." Two lines later: "With $f+1$ wrong posts another value can be decoded." Then two polynomials can each agree with $2f+1$ posts, and the paper does not say what is decoded. The manuscript says "another value or to nothing". Say which.

**8. [blocking] The reproducibility paragraph describes an archive that does not exist.** The Isabelle theory behind §4.3 is untracked in the workshop repository, as the notes say.

**9. [minor] A DOI to check.** `arlynx2026dark` carries `10.5281/zenodo.25310948`; the local copy is named with `25318967`. One is wrong. I did not check which.

**10. [minor] Contribution (iv), "An implementation and its costs".** What is built is a simulator, in one process, of an order format the paper itself rejects: "We think no public chain should carry that format", at 279 kB per order plus 169 kB for the reservation receipt. "Three order formats could be smaller, and none is built."

**11. [minor] Signalling is not discussed.** "And 34 silent validators can stop a batch after seeing part of the search. The fixture does not price that. The same 34 could already read the book." True, and they can also publish: a coalition that can read the book can send one bit of it to the public per batch by choosing whether to abort. Public privacy against a coalition that wants to leak is a different claim from privacy against a coalition that only reads.

**What is right.** Theorem 5 (a) to (c) and the fill rule: I re-derived them and enumerated 69,904 books of up to four orders, and they hold. The error terms (about $9.4\times10^{-10}$ and $1.9\times10^{-9}$), the 13% figure, $1/8190$, the Gaussian basis-point figures, every cell of Table 3 against the committed Rust report, "11 to 76%", 169 kB as 51 signatures, and Table 4 against `run.out`. Ten of the twenty Python tests pass when I run them, including the two controls. The exclusion-rule paragraph in §3.3 is a faithful summary of Proposition 10, and the 14-of-25 figure reproduces. The Bogetoft description (1,229 bidders, 4,000 prices, three servers, public comparison results, quantities at the price public, no defence against cheating bidders) is accurate. The quotations from the earlier preprint are accurate.

## 3. Related work and novelty

See item 2 above for what is missing. On novelty: the paper makes no claim, and that is the problem, because a reader cannot tell what the claim should be. From what I read: publishing the clearing price and hiding allocations from an MPC double auction is Jutla's; publishing the price from a binary search with public comparisons is Bogetoft's, as the paper says; restricting MPC output to limit abort leakage is Ferreira's; the privacy failure of abort in an MPC dark pool is Arote et al.'s. What is left is the engineering under malicious traders and validators, the count-only output, the private fills, and the characterisation in Theorem 5. That is enough for a systems preprint once it is stated.

One description to check: "Polychroniadou et al. reveal a volume once it is matched" matches the abstract. "Chiang et al." I could not check; the text is not in the library and the notes say it is described from the earlier preprint.

## 4. Models and assumptions

- **Adversary and setting.** Static, malicious, at most $f$ of $3f+1$ validators and any traders; a synchronous authenticated board; a rushing adversary. Standard for honest-majority MPC with guaranteed output. Stated completely for the theorem.
- **Hybrid resources.** Preprocessing, ticketed delivery and the beacon are ideal. The paper is clear that the implemented preprocessing has "an argument, fault-injection tests and no simulation proof", and that the exact view tests use ideal preprocessing.
- **Synchrony for soundness.** Most MPC papers need synchrony for liveness. Here one round needs bounded delay for soundness and for the acceptance of honest orders. This is unusual, important, and a real finding of the project (Proposition 10). It should be in the abstract.
- **Past the bound, there is no ideal functionality.** "Exclusion is then the same as silence" within the bound. Past it the manuscript says "I have not rewritten the simulator for that case", so Theorem 1 says nothing about executions the implementation can produce.
- **Adaptive corruption.** Open, with a clear reason (the channel commits; the ticket key must survive the validity check).
- **The beacon.** Eleven preprocessed sharings, about 143 bits, expanded by SHAKE-256 to every challenge. It needs SHAKE-256 to be a good generator, which the limits section says. The preprocessing challenge has its own bias, which the notes mention and the paper does not.
- **Fairness.** Guaranteed output delivery in the ideal world; in the implementation a coalition of $f+1$ can stop the batch after the price. The model and the system disagree on this by design, and the paper says so in two places.

## 5. Unclear, redundant, or to cut

- **"Dots".** "The one-good case of the language of positive dots used in product-mix auctions". No product-mix machinery is used. Say "orders".
- **The sentence about the companion preprint.** "The companion preprint studies when a validator may release a share." Nothing in this paper releases a share. Cut, or keep one clause about posts riding on votes.
- **Section 7.2, "Who runs it, and where".** Dated gas and blob figures, and the fee range leaves out the reservation receipts that "would dominate at those sizes". Off topic. One paragraph in the limits.
- **The browser demonstration paragraph.** "It has not been built." Cut.
- **Section 5.3, Collusion.** Repeats the abstract and the limits.
- **Table 1, last two rows.** The text after the table repeats them.
- **Unclear.** Whether tickets are publicly linked to traders, which decides what "which orders were rejected" reveals. What the public learns from the number of posts when an order is rejected. Why the clearing price is the least one, which gives sellers their ask and nothing more and publishes it.
- **"Manuscript Theorem 1/2/3".** Cross-references to an archive. Once the proof is an appendix, they go.

## 6. The three changes that would most improve it

1. **Write the related work and state the claim.** Cite Jutla, the 2026 SoK and the systems it lists, the Renegade analysis, Ferreira, Penumbra, Budish, Cramton and Shim. Say in one paragraph what is new.
2. **Make the security claim hold for what runs.** Put the one-late-post attack in the abstract. Measure a proof field of at least 128 bits. Fix the ticket kind in the library. Get a cold review of Theorem 1 and Proposition 10. Commit the Isabelle theory with a build at that commit. Write the ideal functionality for the case past the bound, or say the theorem does not cover it.
3. **Fix the inside and cut the outside.** Recompute Table 5 under this paper's rule or drop it. Add the seller-side leak. Make the decoding rule total. Build one small order format, or rename contribution (iv) to what it is. Drop the dots, the hosting fees and the browser demo. Assemble the archive and fix the DOI.

## 7. Verdict

**Not ready for a public preprint.** The discipline in the first paragraph of the introduction ("every opened value must be either masked by fresh randomness or determined by the outputs we have decided to release") is good, Table 1 is a good way to enforce it, and the on-paper argument built on it looks correct as far as I checked it. Theorem 5 is simple and right. The late-post analysis is a genuine result. The revision landed during my review fixed most of what was stale in the first draft: the Isabelle status, the cost table, the test record.

What must change first: the related-work survey and a stated claim (item 2); the auction-rule mismatch in Table 5 (item 1); the one-late-post attack in the abstract (item 3); a cold review of Theorem 1; and the archive. Until then a reader would be asked to take a price-only clearing on trust, with no settlement, an unusable order format, and no account of the decade of work on MPC double auctions that precedes it.

---

# Appendix A. What I checked, and what I did not

## Paper 1

**Checked**

- Fetched arXiv 1807.04938v3 to scratch and traced every round of Table 1 against Algorithm 1, lines 22–54. Line numbers 22–33, 36–43, 44–46, 49, 57–64 and 11–67 are right.
- Wrote and ran an independent event-driven simulation of Algorithm 1 (Appendix B). It confirms that the six-round schedule is a run of the pseudocode with explicit message receipt, timers and round-robin proposers, and that all six proposals can be honest at $f = 1$.
- Ran the paper's `tendermint_six_rounds.py` read-only for $f = 1, 2, 5, 33$; output as printed in the paper.
- Read `Tendermint_Model.thy`, `Consensus_Coupling.thy`, `Coupled_Release.thy` and `Coupled_ROM.thy` in full, and the release game, reduction, ROM bound and derived-$z$ step in `Threshold_Release.thy`, `ROM_Release.thy` and `KEM_Steps.thy`. The 17 statement names the paper cites, and the 6 layer names, all exist and say what the paper says. No `sorry`, `axiomatization` or oracle in the two sessions; `code_simp` appears only in the counterexample. Line counts 4,569 and 2,438 match `273000b4d`.
- ePrint 2025/279 §7.1 (the mirror copy is the 9 September 2025 revision), Xiang et al. v3 (fetched), TrX, HotStuff-2, Alpenglow v1.2, Ferveo, Cadence, Lie and Marsh, Orcaella, Lewis-Pye and Roughgarden, ABC++ Theorem 2, the hvanz README (fetched), the Ta et al. abstract, FIPS 203's SHAKE-256 inputs.
- The per-round layer's byte counts against `docs/reports/pqtr-roundkey.md`, and the arithmetic (crossover near $n = 155$, factor 13, 3.3 MB and 66.5 MB).

**Not checked**

- I did not rebuild any Isabelle session (Isabelle is not installed here). The build claim rests on `audit-3.md` §6.
- The Jolteon and AptosBFT rows, the Aptos source and configuration snapshot, CometBFT's code, the drand quote, Ranchal-Pedrosa's Lemma 4, the Rust harness, the layer's tests and its two theories.
- The ASIACRYPT proceedings text of Boneh et al.
- Novelty against the full literature.
- Anything in the companion papers.

## Paper 2

**Checked**

- Read `research/function-release/PROOF.md` in full at `ee34b77`. Re-derived Lemmas 1 to 3, 5(c), 7(a), 8 and Theorem 2, and followed the classification behind Theorem 1.
- My own enumeration of all 69,904 books of one to four orders on four levels with quantities 1 and 2 and both sides: Theorem 5 (a), (b), (c) and the fill rule hold; fills conserve units and lie in the demand sets.
- Ran, read-only, ten of the twenty Python tests (`wrong_and_missing_posts`, `two_polynomials_decode_two_ways`, `inconsistent_sharing_is_rejected`, `without_validity_a_bad_order_gets_through`, `price_search_exhaustive`, `view_depends_only_on_the_price`, `view_of_blocks_depends_only_on_the_price`, `view_with_a_malformed_order_in_the_batch`, `mutations_change_the_view`, `view_with_the_adversarys_own_orders`): all pass in 17 s. Also `late_posts.py` and `exclusion.py`, with the output the paper reports.
- Numbers: $\varepsilon$; 13%; $1/8190$; the Gaussian basis points (19, 37, 43, 83); every cell of Table 3 as sums of the committed Rust report's columns (the working tree was clean at that point); "11 to 76%"; 170 to 237 s and 4 to 44 s; 47 tests as 46 plus 1; 34 mutation rows with one survivor; 278.8, 300.8 and 168.8 kB; 169 kB as 51 times 3,309 bytes; Table 4 against `run.out`; Table 5 against `research/day-one/REPORT.md` §1.2.
- The Isabelle statements named in §4.3 and in the notes exist in `Function_Release.thy` (including `equilibrium_iff_interval`, `separated_no_trade` and `no_trade_when_separated`), with no `sorry` or `axiomatization`.
- Bogetoft et al. 2008/068: the search, the public comparison results, the quantities at the price, the three servers, 1,229 and 4,000, no defence against cheating bidders. Jutla 2015/550, the SoK, the Renegade paper, Ferreira: from the local copies. The earlier preprint's quotations.
- The hosting figures against `pqois/docs/design/venue-hosting.md`.

**Not checked**

- The Rust simulator and its 47 tests: not run. The exact view tests in Rust, the real preprocessing, the mutation runs.
- Isabelle: not rebuilt. The theory was untracked in the workshop repository when I looked.
- The proof's simulator construction line by line, and Lemma 4(b)'s linear algebra.
- The chain-fee and blob-capacity figures against live data; the DOI; Chiang et al.

My scratch files are in a temporary directory and can be deleted. I edited nothing in either repository.

---

# Appendix B. Independent simulation of Tendermint Algorithm 1

Referee-written; it shares no code with the paper's scripts. Honest parties broadcast into an outbox; the adversary delivers each message to each recipient when it chooses; timers fire at fixed durations; proposers follow `proposer(r) = (H + r) mod N` and lines 14–19; a rule fires only when its pseudocode condition holds in the party's log. Lines 55–56 (round skip on $f+1$ messages) are not implemented: one Byzantine party cannot trigger them for distinct senders, and the run advances rounds by timeouts only. Run with `python3 -B tm_algo1.py`; it takes under a second and prints the proposals and the result asserted in §2 item 3. The table rounds are 0, 1, 3, 5, 8 and 11 of the simulation because round-robin proposers must line up with the proposer's `validValue` that each table proposal needs.

```python
#!/usr/bin/env python3
"""Independent referee check: is the six-round schedule of Table 1 a run of Tendermint
Algorithm 1 (arXiv 1807.04938v3, lines 11-67) once message RECEIPT, timers and the
proposers' own rule (lines 14-19) are modelled explicitly?

Referee-written simulator; it shares no code with the paper's scripts.
Events are an explicit queue over a discrete clock. Honest parties broadcast into an
outbox; the adversary (the script at the bottom) decides when each message reaches each
honest recipient. A rule fires only when its pseudocode condition holds in the party's log.
"""
import heapq
import sys

N, F = 4, 1
Q = 2 * F + 1
NIL = None
H = int(sys.argv[1]) if len(sys.argv) > 1 else 1   # height; proposer(r) = (H + r) mod N (lines 65-66)
T = 100                                          # every timer duration
ANY = ...


def proposer(r):
    return (H + r) % N


HONEST = set(range(N - F))
BYZ = set(range(N - F, N))
log = []
outbox = []
queue = []
now = 0
_counter = [0]


def seq():
    _counter[0] += 1
    return _counter[0]


class Party:
    def __init__(self, i):
        self.i = i
        self.rnd = None
        self.step = None          # 0 propose, 1 prevote, 2 precommit
        self.dec = NIL
        self.lv, self.lr = NIL, -1
        self.vv, self.vr = NIL, -1
        self.log = []             # (kind, sender, round, value)
        self.timers = {}          # name -> fire time (current round only)
        self.done36 = False
        self.precommitted = []    # (round, value) of every non-nil precommit sent
        self.prevoted = []        # (round, value or nil)

    def senders(self, kind, r, v):
        return {s for (k, s, rr, vv) in self.log if k == kind and rr == r and (v is ANY or vv == v)}

    def broadcast(self, kind, r, v):
        outbox.append((self.i, kind, r, v, set(HONEST) - {self.i}))
        self.log.append((kind, self.i, r, v))      # a node holds its own vote
        if kind == 'pv':
            self.prevoted.append((r, v))
        if kind == 'pc' and v != NIL:
            self.precommitted.append((r, v))

    def schedule(self, name):
        if name not in self.timers:
            self.timers[name] = now + T
            heapq.heappush(queue, (now + T, seq(), name, self.i))

    def start_round(self, r):                                          # lines 11-21
        self.rnd, self.step, self.timers, self.done36 = r, 0, {}, False
        if proposer(r) == self.i:                                      # lines 14-19
            v, vr = (self.vv, self.vr) if self.vv != NIL else (getvalue(r), -1)
            log.append((now, 'PROPOSAL', self.i, r, v, vr, 'validValue' if self.vv != NIL else 'getValue'))
            self.broadcast('prop', r, (v, vr))
        else:                                                          # line 21
            self.schedule('pp')

    def evaluate(self):
        """The upon-rules 22-54, each fired only when its condition holds."""
        p = self
        while p.dec == NIL:
            fired = False
            if p.step == 0:                                            # 22-27
                for (k, s, rr, vv) in p.log:
                    if k == 'prop' and s == proposer(p.rnd) and rr == p.rnd and vv[1] == -1:
                        v = vv[0]
                        ok = (p.lr == -1 or p.lv == v)                 # line 23
                        p.broadcast('pv', p.rnd, v if ok else NIL)
                        p.step = 1
                        fired = True
                        break
            if not fired and p.step == 0:                              # 28-33
                for (k, s, rr, vv) in p.log:
                    if k == 'prop' and s == proposer(p.rnd) and rr == p.rnd and vv[1] >= 0:
                        v, vr = vv
                        if vr < p.rnd and len(p.senders('pv', vr, v)) >= Q:
                            ok = (p.lr <= vr or p.lv == v)             # line 29
                            p.broadcast('pv', p.rnd, v if ok else NIL)
                            p.step = 1
                            fired = True
                            break
            if (not fired and p.step == 1 and 'pv' not in p.timers          # 34-35
                    and len(p.senders('pv', p.rnd, ANY)) >= Q):
                p.schedule('pv')
                fired = True
            if not fired and not p.done36 and p.step >= 1:              # 36-43
                for (k, s, rr, vv) in p.log:
                    if k == 'prop' and s == proposer(p.rnd) and rr == p.rnd \
                            and len(p.senders('pv', p.rnd, vv[0])) >= Q:
                        v = vv[0]
                        if p.step == 1:                                # lines 37-41
                            p.lv, p.lr = v, p.rnd
                            p.broadcast('pc', p.rnd, v)
                            p.step = 2
                        p.vv, p.vr = v, p.rnd                          # lines 42-43
                        p.done36 = True
                        fired = True
                        break
            if not fired and p.step == 1 and len(p.senders('pv', p.rnd, NIL)) >= Q:   # 44-46
                p.broadcast('pc', p.rnd, NIL)
                p.step = 2
                fired = True
            if (not fired and 'pc' not in p.timers                          # 47-48
                    and len(p.senders('pc', p.rnd, ANY)) >= Q):
                p.schedule('pc')
                fired = True
            if not fired:                                              # 49-54
                for (k, s, rr, vv) in p.log:
                    if k == 'prop' and s == proposer(rr) and len(p.senders('pc', rr, vv[0])) >= Q:
                        p.dec = vv[0]
                        log.append((now, 'DECIDE', p.i, rr, p.dec))
                        return
            if not fired:
                return


P = {i: Party(i) for i in HONEST}


def advance(dt):
    global now
    target = now + dt
    while queue and queue[0][0] <= target:
        t, _, name, i = heapq.heappop(queue)
        now = t
        p = P[i]
        if p.timers.get(name) != t or p.dec != NIL:
            continue                     # a stale timer, or the party has decided
        if name == 'pp' and p.step == 0:                      # 57-60
            p.broadcast('pv', p.rnd, NIL)
            p.step = 1
        elif name == 'pv' and p.step == 1:                    # 61-64
            p.broadcast('pc', p.rnd, NIL)
            p.step = 2
        elif name == 'pc':                                   # 65-67
            p.start_round(p.rnd + 1)
        p.evaluate()
    now = target


def flush(sender, kind, r, to, v=ANY):
    """The adversary delivers one pending honest message to one honest recipient."""
    for (s, k, rr, vv, left) in outbox:
        if s == sender and k == kind and rr == r and (v is ANY or vv == v) and to in left:
            left.discard(to)
            P[to].log.append((kind, s, r, vv))
            P[to].evaluate()
            return
    raise AssertionError(f'no pending message: sender {sender} {kind} r{r} {v} -> {to}')


def byz(kind, r, v, to):
    """The Byzantine party signs one value in the round and chooses who receives it."""
    log.append((now, 'BYZ', kind, r, v, tuple(to)))
    for j in to:
        P[j].log.append((kind, N - 1, r, v))
        P[j].evaluate()


def flush_all(kind, r):
    for (s, k, rr, vv, left) in list(outbox):
        if k == kind and rr == r:
            for j in sorted(left):
                flush(s, kind, r, j, vv)


VALUES = {}


def getvalue(r):
    """What the application hands an honest proposer in round r (line 18)."""
    return VALUES.get(r, 'x')


def start_round(r):
    for i in sorted(HONEST):
        P[i].start_round(r)
        P[i].evaluate()


def finish_round(r):
    flush_all('pc', r)
    advance(T)                                   # precommit timers: lines 47, 65-67


def empty_round(r):
    advance(T)                                   # propose timeouts (57-60)
    flush_all('pv', r)
    advance(T)                                   # prevote timeouts (61-64)
    finish_round(r)


def rounds_are(*rs):
    got = tuple(P[i].rnd for i in sorted(HONEST))
    assert got == rs, got


u, w = 'u', 'w'
VALUES.update({0: u, 1: w})          # the application's fresh proposals in rounds 0 and 1

# ---------------------------------------------------------------- the adversary's schedule
# Table-1 rounds r0..r5 are rounds 0, 1, 3, 5, 8, 11 here. They are spaced so that the
# round-robin rule proposer(r) = (H + r) mod N gives each of the six proposals to an
# honest proposer whose (validValue, validRound) or getValue() is exactly the table's.
start_round(0); rounds_are(0, 0, 0)

# r0 = round 0: proposal (u, -1). G0 = {0}, G1 = {1}, G2 = {2}.
flush(1, 'prop', 0, 0)
byz('pv', 0, u, [0]); flush(1, 'pv', 0, 0, u)
assert P[0].precommitted == [(0, u)]
advance(T)                                        # party 2 times out at propose
flush(2, 'pv', 0, 0, NIL); flush(2, 'pv', 0, 1, NIL)
flush(0, 'pv', 0, 1, u); flush(0, 'pv', 0, 2, u); flush(1, 'pv', 0, 2, u)
advance(T)                                        # parties 1 and 2 precommit nil
assert P[1].precommitted == [] and P[2].precommitted == []
byz('pv', 0, u, [1])                              # the polka of round 0 reaches party 1 late
assert (P[2].vv, P[2].vr) == (NIL, -1)            # party 2 will propose getValue() in round 1
finish_round(0); rounds_are(1, 1, 1)

# r1 = round 1: proposal (w, -1) by honest proposer 2.
flush(2, 'prop', 1, 0); flush(2, 'prop', 1, 1)
flush(2, 'pv', 1, 0, w); flush(2, 'pv', 1, 1, w)
advance(T)                                        # party 0 is locked on u: prevote nil (line 26)
flush(0, 'pv', 1, 1, NIL); flush(0, 'pv', 1, 2, NIL)
flush(1, 'pv', 1, 2, w); flush(1, 'pv', 1, 0, w)  # three senders each: two w, one nil
advance(T)                                        # all three precommit nil
byz('pv', 1, w, [1, 2])                           # the polka of round 1 arrives at step precommit
assert (P[2].vv, P[2].vr) == (w, 1)               # lines 42-43 without a lock
assert all(P[i].precommitted == ([(0, u)] if i == 0 else []) for i in HONEST)
finish_round(1)

empty_round(2)                                    # the Byzantine party is proposer and stays silent

# r2 = round 3: proposal (u, 0) by honest proposer 0, from its own (validValue, validRound).
assert (P[0].vv, P[0].vr) == (u, 0) and P[1].lr == -1
byz('pv', 0, u, [1]);                             # party 1 now holds the polka of round 0
flush(0, 'prop', 3, 1); flush(0, 'pv', 3, 1, u)   # party 1: unlocked -> prevote u (line 29)
byz('pv', 3, u, [1])
assert P[1].precommitted == [(3, u)]
advance(T)                                        # party 2 times out at propose
flush(2, 'pv', 3, 1, NIL)
flush(1, 'pv', 3, 0, u); flush(2, 'pv', 3, 0, NIL)
flush(0, 'pv', 3, 2, u); flush(1, 'pv', 3, 2, u)
advance(T)                                        # parties 0 and 2 precommit nil: two u-prevotes each
finish_round(3)
assert P[0].precommitted == [(0, u)] and P[2].precommitted == []

empty_round(4)                                    # honest proposer 1 offers (u, 3); no polka forms

# r3 = round 5: proposal (w, 1) by honest proposer 2, from its own (validValue, validRound).
byz('pv', 1, w, [0])                           # party 0 completes the polka of round 1
flush(2, 'prop', 5, 0); flush(2, 'pv', 5, 0, w)   # party 0: lockedRound 0 <= 1 -> prevote w
flush(2, 'prop', 5, 1); flush(2, 'pv', 5, 1, w)   # party 1: locked u at 3 > 1 -> prevote nil
flush(1, 'pv', 5, 0, NIL); flush(1, 'pv', 5, 2, NIL)
flush(0, 'pv', 5, 1, w); flush(0, 'pv', 5, 2, w)
advance(T)                                        # all three precommit nil
byz('pv', 5, w, [0, 2])                           # the polka of round 5, seen after the nil precommits
assert (P[0].vv, P[0].vr) == (w, 5) and (P[1].vv, P[1].vr) == (u, 3)
finish_round(5)

empty_round(6); empty_round(7)

# r4 = round 8: proposal (u, 3) by honest proposer 1, from its own (validValue, validRound).
byz('pv', 3, u, [0])
flush(1, 'prop', 8, 0); flush(1, 'pv', 8, 0, u)   # party 0: lockedValue = u -> prevote u
advance(T)                                        # party 2 times out at propose and prevotes nil
assert P[2].precommitted == [] and P[2].prevoted[-1] == (8, NIL)
flush(1, 'prop', 8, 2); flush(0, 'pv', 8, 2, u); flush(0, 'pv', 8, 1, u)   # then the proposal ...
flush(1, 'pv', 8, 2, u); byz('pv', 8, u, [2])     # ... and 2f+1 prevotes for u reach party 2
assert P[2].precommitted == [(8, u)]              # line 36 with step = prevote
flush(2, 'pv', 8, 0, NIL); flush(2, 'pv', 8, 1, NIL)
advance(T)                                        # parties 0 and 1 precommit nil
assert P[0].precommitted == [(0, u)] and P[1].precommitted == [(3, u)]
assert (P[0].vv, P[0].vr) == (w, 5)               # party 0 saw only two u-prevotes in round 8
finish_round(8)

byz('pv', 8, u, [0, 1])                           # held messages arrive once round 8 is over
empty_round(9); empty_round(10)

# r5 = round 11: proposal (w, 5) by honest proposer 0, from its own (validValue, validRound).
byz('pv', 5, w, [1])
flush(0, 'prop', 11, 1); flush(0, 'pv', 11, 1, w)  # party 1: lockedRound 3 <= 5 -> prevote w
flush(0, 'prop', 11, 2)                            # party 2: locked u at 8 > 5 -> prevote nil
flush(1, 'pv', 11, 0, w)
byz('pv', 11, w, [0, 1])
assert P[0].precommitted == [(0, u), (11, w)] and P[1].precommitted == [(3, u), (11, w)]
byz('pc', 11, w, [0, 1, 2])                       # the only Byzantine precommit of the run
flush_all('pc', 11)
assert all(P[i].dec == w for i in HONEST)

# ---------------------------------------------------------------- what the run shows
lost = [(i, r) for i in sorted(HONEST) for (r, v) in P[i].precommitted if v == u]
assert lost == [(0, 0), (1, 3), (2, 8)], lost
proposals = [e for e in log if e[1] == 'PROPOSAL']
byzv = [e for e in log if e[1] == 'BYZ']
for r in {e[3] for e in byzv if e[2] == 'pv'}:
    assert len({e[4] for e in byzv if e[2] == 'pv' and e[3] == r}) == 1   # one prevote value per round

print('decided by every honest validator:', [P[i].dec for i in sorted(HONEST)])
print('honest precommits for the losing value u, as (party, round):', lost)
print('proposals in the six table rounds:')
for e in proposals:
    if e[3] in (0, 1, 3, 5, 8, 11):
        print('    round %2d  (%s, %d)  proposer %d  from %s' % (e[3], e[4], e[5], e[2], e[6]))
print('Table-1 rounds 0,1,2,3,4,5 ran as rounds 0,1,3,5,8,11; the others were empty timeouts.')
print('RESULT: all six proposals came from HONEST proposers following lines 14-19.')
print('         The adversary sent prevotes, one precommit, delays and timeouts, and nothing else.')
```

---

*( ◕‿◕ )*

```
A share is a bird on a validator's hand:
let go with the vote, it will fly where it can.
Bind it to round and to block and to quorum,
or hold it till decision has walked into the room.

A price is one number, and numbers look tame,
but a thin little book lets it whisper a name.
```
