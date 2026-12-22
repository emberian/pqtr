# Cold audit of `ef-lateral-carbon/REPORT.md`

21 December 2026. Read-and-think audit; no Rust was built. The checks are in `audit/audit_checks.py` (output `audit/audit_checks.json`, run with `python3 -I audit/audit_checks.py scripts/rs_sched_verify.py`). The report, its scripts and its outputs are not committed and were not changed.

**Tags.** [READ source, place]: read in this audit. [RAN]: run in this audit. [INFERRED]: my reasoning, checked by nobody.

**What was checked against what.** Herold's post (the saved text in the consensus-release lanes); `research/ef-mempool-a/REPORT.md` (the 415-line committed version the lane read, and the current working copy with §7); `research/silent-tibe/REPORT.md` §0; `research/srpw/REPORT.md` head; ePrint 2026/2243 (TPOKÉ) §5–7 and Table 1; 2026/877 (PK-PCF) Table 1 and §9.5; the Dovetail paper in paperbin, Table 6 and Remark 4.1. All four of the lane's scripts were read; `rs_sched_verify.py` was re-run.

**Provenance.** The `[READ … of N]` line counts match the files (to within one line), the quoted TPOKÉ warning is real (p. 19), the Dovetail Table 6 row (ML-DSA-65, 16,384 signatures: 113,552 B, 1.032 s, 0.2532 s) and the PK-PCF Table 1 key sizes (200 MB / 576 MB) are correct. The lane read ef-mempool-a before its §7 (private delivery) existed, so its baseline is one binding behind. Two problems: the prototype is described as more than it is (§1.6 below), and several "meets" verdicts rest on fixes nobody has sized.

---

## 0. Verdicts

| # | Idea | Verdict |
|---|---|---|
| 1 | RS-Sched-IBE | **Survives, with corrections.** The core observation is right and is the one real result of the lane: per-member *diverse* indexing of a finite committed key list defeats twin opening, so ef-mempool-a §2.2's impossibility is wrong as stated. But Reed–Solomon is not needed. Independent per-member hashing does the same job with 8× (N = 128) to 64× (N = 512) smaller tables. The ciphertext is unchanged from construction A (b), so nothing here helps bandwidth. |
| 2 | QC-LPN-MDS | Dead on size (the report says so). Its privacy argument is also unsupported (§3.1). |
| 3 | Star-POKÉ-IBE | **Broken with silent setup.** A single self-generated rogue key recovers the shared sender isogeny ψ₀ in polynomial time, which opens every share of the ciphertext. The source paper states this. The "56 B silent registration" entry in the comparison table is wrong. |
| 4 | CDS-NTRU-TIBE | No algebraic error found (the cancellation checks out). It is dead on ciphertext size (0.96–4.1 MB), needs the active set T pinned before release, and its proof is selective in T. |
| 5 | ZK-Offload-TIBE | **The headline claims are wrong.** Dovetail cannot serve: it proves one fixed ML-DSA relation and has no zero knowledge. "1.73 KB/slot registration" only moves 1.06–4.26 MB per slot from the chain to mirrors that every validator needs. The dispute SNARK is no smaller than publishing the t released keys. What survives is construction S with its key proofs batched per epoch, which is a good idea that nobody has sized. |
| 6 | LFE-TIBE | Dead. Its stated crossover with ML-KEM-512 (N > 10,107) contradicts its own size formula: with 3.2 KB of output per member it never crosses. |
| 7 | SP-CPRF-TIBE | Dead for more reasons than the 200 MB key. A pairwise correlation cannot give a release per identity, and a shared sender header lets every sender decrypt everyone. |
| §0.3 | Dead ends | Roughly sound. The CSIDH and UOV dismissals hold only for *IBE*. Idea 1 itself shows that IBE is not needed. |

---

## 1. RS-Sched-IBE

### 1.1 Is Proposition 1 true?

**As a counting statement, yes** [INFERRED, checked].
- Two distinct polynomials of degree < k agree on at most k − 1 of the α_i.
- So a release for id_win exposes at most k − 1 honest shares of a ciphertext for id*.
- Erasure means each honest member releases at most one leaf per slot. That turns the union bound over r other released identities into f + h* + Σ_u min(|S_u|, k − 1).
- Adaptive corruption changes nothing. A corrupted member is counted in f whether or not its leaf collides.

**But it is mislabelled and loosely stated.**
- *It is not information-theoretic.* The proposition conditions on there being no H-collision, which is a ROM/birthday event at 2^(k·log q / 2). The unopened shares are hidden only computationally, under IND-CPA of ML-KEM with coins derived from the sender's seed. What the proposition really gives is a share count.
- *The algebraic cap k − 1 is not the operative bound under grinding.* For j ≤ k the values of a random codeword at any j points are uniform and independent. So agreement behaves exactly like independent per-position hashing, with a hard ceiling at k − 1 that an adversary can never approach. The reachable agreement among honest positions [RAN `agreements_reachable_with_2^G_pairs`]:

  | Candidate twin pairs | 2^40 | 2^64 | 2^80 | 2^128 |
  |---|---|---|---|---|
  | N = 128, q = 256 (cap 31) | 10 | 14 | 17 | 25 |
  | N = 512, q = 512 (cap 28) | 12 | 18 | 21 | 30 |

  The script's "25,000 grinding trials" are 25,000 random hashes against one fixed target. That is a sample of the null distribution (maximum 5), not grinding.
- *The cap costs liveness at N = 128.* The lane sets t = N − f (86 = 128 − 42, and 342 = 512 − 170) with f = ⌊(N − 1)/3⌋. That leaves zero offline honest members tolerated even before Reed–Solomon. Privacy for the twin needs t > f + cap, and liveness needs t ≤ N − f − offline. So the honest members that can be offline are [RAN `offline_tolerance`]:

  | | Plain threshold (no twin) | With the algebraic cap | With the 2^80-pair grinding bound |
  |---|---|---|---|
  | N = 128 | 43 | **12** | 26 |
  | N = 512 | 171 | 143 | 150 |

  At N = 128 the margin of "13 shares" in the report is all the room there is for honest downtime. The report does not discuss t chosen for liveness.
- *Split views are where it is weaker than a real threshold IBE.* Releases for different twins by different honest members need fast confirmation to fail (asynchrony, or more than 25% Byzantine stake). Then the losing twin opens once h* ≥ t − f − cap honest members released for it. That is **13** at N = 128 under the algebraic cap and about 27 under the grinding bound. Herold's IBE in the same situation needs h* ≥ t − f = 44. The report's "r = 6 survives at N = 512" row is this union bound; it is right as arithmetic.
- *Many slots.* Leaves are independent per slot and erased per slot, so slots do not interact. A proposer can repeat the attack in each slot it holds, with the same bound each time.

### 1.2 Does it contradict the ef-mempool-a impossibility?

**Yes. It is a counterexample, and it does not escape a premise.** ef-mempool-a §2.2 [READ] concludes: "with per-member ML-KEM keys the public parameters are a finite list of keys, two identities must share a key once there are more identities than keys, and the equivocating proposer chooses both identities."
- The step that fails is "share a key ⇒ the release opens the other block". Sharing one member's key exposes one share; opening needs t.
- Pigeonhole forces two identities to agree at t − f honest members only if L^(t−f) < (number of identities). For L = 256 and t − f = 44 that is 2^352, which exceeds 2^256.
- RS-Sched keeps all four listed properties: keys fixed before the block, no member message after it, a ciphertext-blind release, and a twin binding (computational). It keeps them **only if the whole table is materialised before the block**, by members or by mirrors.
- If members instead publish the selected leaf after seeing B[n], that is a member message between the block and the encryption (premise 2), and the construction becomes ef-mempool-a's unbuilt "subtree per (slot, blockhash)".
- So the theorem's real content is a cost trade: table size L per slot against the probability that a twin opens. ef-mempool-a §2.4's ticket-indexed variant failed only because every member used the *same* index (b ≤ 20 bits of grinding).

### 1.3 Reed–Solomon is not needed

Hash each member separately: y_i = H(i, s, id) mod L. The chance that a pair of identities agrees at ≥ t − f honest members [RAN `independent_hash_log2_Pr_twin_opens_per_pair`]:

| L | 4 | 8 | 16 | 32 | 256 |
|---|---|---|---|---|---|
| N = 128 (44 of 86) | 2^−22.5 | 2^−57.5 | 2^−97.4 | **2^−139.5** | 2^−269.8 |
| N = 256 (86 of 171) | 2^−39.8 | 2^−107.2 | 2^−184.9 | 2^−266.9 | |
| N = 512 (172 of 342) | 2^−76.5 | **2^−211.1** | 2^−366.3 | | |

- With 2^80 candidate pairs, L = 32 at N = 128 and L = 8 at N = 512 leave about 2^−60 and 2^−131.
- Reed–Solomon must use q ≥ N, so 256 and 512. That is **8× and 64× more keys per slot** for a deterministic cap, and the cap is only reached by H-collisions that the ROM already excludes.
- Needing fewer leaves as N grows is the useful scaling fact: t − f grows with N, so per-member collisions get rarer [INFERRED].
- The extra cost of RS is also k·log q ≥ 256, which forces k = 32 at q = 256 and with it the cap of 31. Independent hashing has no codeword-collision event to defend.

### 1.4 What members store and serve; key fetch

ML-KEM-512 with q leaves, epoch S = 8,192 slots [RAN `volumes`]:

| | N = 128, q = 256 | N = 512, q = 512 |
|---|---|---|
| Key generations per member per epoch | 2.1 M | 4.2 M |
| Table per member per slot / per epoch | 204.8 kB / 1.68 GB | 409.6 kB / 3.36 GB |
| **Committee tables a mirror must hold per epoch** | **0.215 TB** | **1.72 TB** |
| Sender fetch per slot (N keys, slot paths, slot-root paths) | 192.5 kB | 786.4 kB |
| Ciphertext | 102.6 kB | 409.8 kB |

The report gives only the per-member per-slot figure. Divide by 8 (N = 128) or 64 (N = 512) for independent hashing.

- *Storage at the member.* A member need not store its table: a 32-byte master, the slot sub-roots, and about 10 ms of key generation per slot suffice. Someone, however, must upload 1.7 to 3.4 GB per member per epoch to mirrors, or tables cannot exist before the block.
- *Fetch privacy is good, and better than tickets.* Every sender of a slot uses the same N keys, so a mirror can broadcast one bundle per slot. The fetch reveals nothing beyond "sending in slot s". With ticket-nested leaves (§1.7) the fetch names the ticket.
- *Marked keys.* A mirror or member cannot hand one sender a different key, because each leaf is fixed by the member's on-chain root. The sender must verify every path, or a mirror substitutes all N keys and reads every share.
- *Corrupt members' keys.* A malformed key only loses that member's share; with independent encapsulation coins it never touches other members' wraps. That is why ML-KEM needs no key proofs here (report §3.3 item 3, correct).
- *Validators checking B[n+2]* need the silent members' keys once per slot, not per ticket: 42 × 800 B. This is a real gain over construction A (b), which needs 3.18 MB per slot at k = 64.
- *Critical path.* The keys are only known once B[n] is known: about 100 to 400 kB per slot from mirrors plus 100 to 400 kB per transaction, all between B[n] and the PTC deadline. That is the same problem A (b) has.

### 1.5 Late transactions, erasure, ML-KEM level, IND-CPA

- **Late transactions.** One leaf release opens every ciphertext addressed to id, including an etx that missed `etx_seen`. That is Herold's behaviour, which the post accepts behind the tx_env domain separator [READ the post, "Nonces and Domain Separator"]. It is a **regression** from construction A with ticketed lanes, where unseen tickets stay sealed [READ ef-mempool-a §0 item 2]. The comparison table lists "batch opening of all block transactions" as a property met; it is the loss of that one.
- **Forward secrecy by erasure** holds as claimed: GGM puncturing of the slot node, with honest members erasing on release or void. "All N compromised an hour later" is safe only because the f corrupt members already held at most f < t leaves.
- **ML-KEM-512 vs 768.** The headline numbers are category 1 and the baseline is category 3, so the apparent 30% gain over A is the security level, not the design. At equal level RS-Sched costs 143.5 kB at N = 128, the same as A's 143.6 kB. Category 1 is arguable for content that is public two slots later. It is weaker for ciphertexts that are never opened (twins, voided slots), which stay sensitive.
- **IND-CPA suffices** [INFERRED, agree]. Release is by seed and blind to ciphertexts, so no member ever decapsulates on an adversary's behalf. Consistency comes from deriving every coin from the payload key and checking all N wraps by re-encryption, as in ef-mempool-a §1.4. One caveat: this needs FIPS 203's deterministic `Encaps_internal` with derived m_i, so it is "FIPS 203 primitives", not the stock API.

### 1.6 What `rs_sched_verify.py` tests

The re-run output is byte-identical to `out/rs_sched_verify.json` [RAN]. What it actually checks:
- **There is no KEM.** The "wrap" pad is SHAKE(public leaf key ‖ blockhash ‖ tag). An outsider with the public directory alone opens the victim's ciphertext [RAN `outsider_opens_victim_from_public_directory_only: true`]. The script therefore tests Shamir plus index arithmetic, not encryption.
- **The twin is sealed but never tested.** `ctv` is built and nothing tries to open it. The only twin check is one collision count, and it is 0 for that pair.
- **There is no GGM tree and no path.** Leaf secrets come from a flat hash. Roots are computed but never used, and "verification" is a dictionary lookup.
- **Erasure** is a `del` of a dictionary entry.
- **"Grinding"** is random sampling (§1.1).
- **The size table** is plain arithmetic and is correct: 100.17 / 140.17 / 400.17 / 560.17 KB, release 288 / 704 / 320 / 736 B, and the Star-POKÉ formula matches TPOKÉ Table 1.

The report's "implements the full RS + Shamir + GGM-Merkle schedule with physical post-release slot erasure" overstates this.

### 1.7 Ticket refinement

The report offers 256 × 64 leaves (symbol, ticket), so that only seen tickets open.
- **It works if nested**, with symbol above ticket in the tree. The twin's ticket opens at member i only if y_i collides *and* the ticket is in the seen cover, so Proposition 1 is kept, and the release is A's cover plus log₂L levels.
- **It multiplies tables by the lane size:** 13.1 to 38.8 MB per member per slot with q = 256 to 512 (ML-KEM-512 to 768). Mirrors cannot hold that, so the keys would have to come from members after B[n], which is again premise 2.
- **A flat, un-nested variant leaks.** The attacker's twin gets one released leaf per seen ticket, up to 64 chances per member. A cyclic shift by y_i inside a 256-leaf lane opens about 25% of honest positions.

---

## 2. ZK-Offload-TIBE

**What is proved, by whom, and when** [READ report §2.5; INFERRED].
- Each member proves once per epoch that the 16,384 columns under its root have ternary secrets derived from its seed.
- When a seen etx fails the FO check, the B[n+2] builder proves that t valid openings z_i exist under which it fails.
- Consensus verifies the epoch proofs when they are posted, and the dispute proof while validating B[n+2]. On the happy path it re-encrypts each etx from its posted 32-byte seed.

**Wrong or overstated:**
1. **Dovetail cannot serve.**
   - Dovetail is a SNARK for one relation: FIPS 204 ML-DSA batch verification (SHAKE challenge hashing, UseHint, norm bounds) [READ abstract, §2.4–2.6].
   - It has no zero knowledge: "Its messages depend on the signatures, and adding zero knowledge with Whiteout is future work" [READ Remark 4.1].
   - A proof that *secret* key columns are ternary must be zero-knowledge, or it leaks the keys it is about.
   - The prover and verifier times are scaled from the ML-DSA row by NTT-count ratios (`1.032 × max(25/30, 9/9)`), which is not a measurement.
   - What is needed is a general post-quantum ZK proof system: Akita-compiled sum-check with Whiteout (not built), LaBRADOR-style lattice proofs, or a hash-based STARK. None is sized for 16,384 MLWE columns plus SHAKE expansion plus a Merkle tree.
2. **"1.73 / 6.93 KB per slot registration" is a relocation, not a saving.**
   - The rank-5 pairs are 8.3 kB per member per slot: **1.06 MB per slot at N = 128 and 4.26 MB at N = 512** [RAN arithmetic]. That is S's directory.
   - Senders need them to encrypt, and *every validator* needs all N of them to re-encrypt from the 32-byte seed on the happy path.
   - With only roots on chain, the pairs' availability is no longer a consensus property. A withholding mirror makes B[n+2] unverifiable.
   - The claim that it "eliminates the attesters' key download" is false.
3. **"0 B sk_id" is not new and needs no SNARK.** Posting the FO seed and checking by re-encryption works for any deterministic-coin construction; ef-mempool-a §7.5 already carries 32 B per ticket.
4. **The dispute SNARK is pointless.** Released keys are public once released, so the dispute evidence can simply be the t released keys: 86 × 480 B = **41 kB** at N = 128 (smaller than the 106.5 kB proof) and 164 kB at N = 512. All etx of one identity share those keys, so 64 malformed etx cost one set of keys, not 64 proofs. The "2.97 s for 64 bad etx" griefing analysis is an artefact of choosing a SNARK, and its constants (`0.266 × 26/9 + 63 × 0.035`) are invented.
5. **Whispered releases remove accountability and liveness guarantees.**
   - A share that is never published names nobody (cf. ef-mempool-a §7.6).
   - Whether the builder of B[n+2] can decrypt depends on whispers reaching it.
   - A lattice proof with norm slack lets a builder "prove" a valid etx malformed with relaxed-norm z_i, unless the decryption margin covers the slack [INFERRED].
6. **Assumptions** are S's: rank-5 MLWE, one Hint-MLWE hint per released pair, with silent-tibe §4.4's adaptive (keys-opened-after-encryption) step still open; plus Module-SIS for the commitments. A *ZK* system's assumptions would replace Dovetail's.

**What survives:** construction S with its key proofs batched into one proof per member per epoch. S's own report names an unsized batch proof as "the first thing that could kill S" [READ silent-tibe §0 item 4], so this is the right question. It needs a real ZK proof system and a size, and the directory still has to be on chain or otherwise guaranteed available.

---

## 3. Ideas 2, 3, 4, 6, 7 and the dead ends

### 3.1 QC-LPN-MDS
- The sizes agree with the script (c₁ 1.11–8.95 MB).
- The privacy argument ("Γ_H invertible on J honest keys hides all J wraps with zero flooding") is not an argument. The wraps add no noise, F₂ ⊂ F_{2^16}, so every wrap coordinate is an F₂-linear function of the sparse r. Privacy therefore rests on a syndrome-decoding instance nobody has analysed, not on QC-LPN [INFERRED].
- Rogue-key "annihilation" (μ_i = 0) is about correctness, not privacy.
- Moot, since it is dead on size.

### 3.2 Star-POKÉ
- TPOKÉ says: "the naive distributed key generation protocol in which each party generates its own ϕ_i is not malicious-secure, since a malicious party could choose ϕ_i". Maino–Petit with chosen isogenies is polynomial-time key recovery of **ψ₀** [READ 2026/2243 §5, p. 19].
- ψ₀ is the sender-side isogeny shared by all N wraps of the ciphertext. One corrupt member therefore opens the whole ciphertext, whatever t is. This is a known break, not a "first check that could kill it".
- The two fixes are not silent:
  - Remark 1's random E₀ needs a dealer who knows the trapdoor of E₀.
  - A STARK proving that 2 to 4 million POKÉ key generations per member per epoch (higher-dimensional isogenies) were seeded honestly has never been sized.
- Further, from the same paper:
  - Security is SIM-CPA under static corruption, from new S-C-POKE assumptions with no reduction ("remains open").
  - The paper claims no CCA security or robustness.
  - Other attacks specific to the threshold setting are listed as open.
- Encryption needs N + 1 degree-3^b isogenies plus 2D pushforwards per member. The keys are known only after B[n], so all of that is on the critical path, and it is unsized.
- The byte sizes are right: ((29N + 32)/3)·λ bits plus 32 B per share, giving 23.5 / 93.5 KB [READ Table 1].

### 3.3 CDS-NTRU
- With deg Q ≤ N − t and deg X^k ≤ t − 1, the product has degree ≤ N − 1. The full-N Lagrange weights then give Σ w_i Q(α_i) α_i^k = Q(0)·δ_{k0}, so the algebra is right [INFERRED, checked].
- Security against simulated offline members is plausible: the adversary can fix at most N − t points of Q, so it still needs t − f honest preimages.
- The report's own kill checks are the right ones: 7.5–8 KB per member of ciphertext, T pinned before release (one withholder in T forces a second release per member under a new T), and selective-T reduction.

### 3.4 LFE
- The size model gives 7.71 MB of input encoding plus 3.2 KB per member of output.
- ML-KEM-512 costs 800 B per member. Since 3.2 KB > 800 B, **LFE is never smaller**.
- The script's crossover (`input_enc / 800`) leaves out the output term. The second variant assumes 64 B per member of output that the construction does not have.

### 3.5 SP-CPRF
- The PK-PCF is asymmetric. One party's key is the 200 MB (Small) or 576 MB (Fast) key, and the other party derives its key from it [READ 2026/877 Table 1, §9.5].
- A correlation is pairwise, between one sender and one member. The member's pad therefore depends on the sender, and the release is per sender (per transaction), not per identity.
- A "common sender header" means a common sender secret, so every sender can compute every member's pads and read every other sender's transaction.
- At 190–450 OT/s, the 256 OTs per member per transaction take about a second, so 64 transactions are about a minute per member per 12-second slot.
- The primitive is the wrong one in any case: what is wanted is a NIKE, which needs no OT.

### 3.6 Dead ends (§0.3)
- **CSIDH and UOV.** It is right that no group-action or UOV IBE is known and that group-action threshold decryption is sequential. But Idea 1 itself shows that IBE is not required: CSIDH could serve as the per-member KEM in a diverse-index schedule. It is excluded by speed and by the uncertain quantum security of CSIDH parameters, not by structure.
- **Hash-only.** Impagliazzo–Rudich and Barak–Mahmoody do cap key agreement from random oracles at quadratic security, so the conclusion stands. The quantum figure is muddled and plays no role. The time-lock dismissal is right: a time-lock opens untaken transactions (case B).

---

## 4. Strongest combination with our work

1. **Build this: diverse-indexed slot keys as the twin binding for construction A's seed-release path (b)** [INFERRED].
   - Replace the refusal rule (§2.3) with leaf (s, y_i(id)), where y_i = H(i, s, blockhash) mod L, with L = 32 at N = 128 and L = 8 at N = 512.
   - One seed per member per slot, no rule, no fetch, a release that reads no ciphertext, IND-CPA ML-KEM.
   - Slot-level keys also cut the validators' silent-member key download from 3.18 MB to about 50 kB per slot, and give private, broadcastable key bundles.
   - It costs L key generations per slot and L-times tables on mirrors. It gives up sealing of unseen tickets, unless leaves are nested (s, y, j), at L-times A's 2.5 GB per member per period.
   - Use RS (q ≥ N) only if a deterministic cap is wanted, and then at N = 128 only 12 honest members may be offline.
   - In `pqtr-sched` this is an index function over the existing GGM schedule.
2. **Bandwidth is not touched by diverse indexing.** The public ciphertext is set by the wraps.
   - ef-mempool-a §7 private delivery already closes the twin, at 4.3 kB per transaction at N = 128. Diverse indexing adds nothing there: the release is per ticket because delivery is private, and with a ciphertext-blind seed release the combiner would need the 768 to 1,088 B KEM ciphertexts in public.
   - S with ramp-packed wraps (`research/srpw`: threshold-layer overhead of 2.4 kB per transaction at N = 128 and 4.0 kB at N = 512, rank 5) is the frontier for ciphertext size. Diverse indexing cannot shrink its wraps.
   - In S, the second column already buys twin privacy with **one** extra column per slot (silent-tibe §0 item 6). Diverse indexing would buy it with L − 1 extra single-column keys, trading one Hint-MLWE hint for L/2 times S's directory, which is S's weak point.
   - The only fit with ramp packing is that the twin cap eats the ramp gap: the privacy threshold must exceed f + cap.
3. **Worth carrying from ZK-Offload into S:** one batched zero-knowledge key proof per member per epoch, and seeds in the block with released keys as the only dispute evidence. Both need the directory to stay available by consensus.
