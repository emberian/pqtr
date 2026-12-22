# Silent-setup threshold IBE for a validator committee: what exists, and one construction

Research lane, 21 December 2026. Nothing in `crates/` was changed. Nothing here is proved; the construction in §4 is a sketch with a reference model and parameter runs.

**Tags.**
- [READ source, lines a–b of N]: read in this lane from the extracted text. "abstract" means the abstract only.
- [RAN command]: run in this lane; the output is in `out/`.
- [INFERRED]: my own reasoning or arithmetic, checked by nobody.
- "via L17" or "via L22" means the claim rests on an earlier lane's reading, which I read and did not redo.

**The target** is the list in the Ethereum Foundation post "Towards Encrypted Mempools from Threshold IBE without Batching" [READ, sentences 59–100 and 140–160 of 350]:
1. threshold IBE, with the identity a block hash that is known when the sender encrypts;
2. post-quantum;
3. silent setup: no expensive interactive protocol among the N key holders, so that the committee can rotate;
4. each member alone produces its share of the identity key from the identity, its own key and public data, and anyone can combine;
5. efficient in bandwidth, with the cost of collecting shares paid per identity and not per ciphertext;
6. the threshold t is a parameter. The post assumes N of 128 or 256.

---

## 0. Verdict

1. **No published scheme meets the list.** Lattice threshold IBE needs a dealer or a key generation protocol and two or three rounds per identity key. Lattice silent threshold encryption is static, rests on decomposed or succinct LWE, has no concrete parameters, and is larger than the trivial scheme at t ≈ 2N/3. Lattice registration-based encryption is at 148 KB per ciphertext for one recipient and has no threshold. (§1)
2. **There is a reason, and it is a three-way trade for each member** (§2) [INFERRED]. A member can have at most two of:
   - a ciphertext part far below 1 KB;
   - no public material that grows with the number of identities released;
   - no interaction with the other members.

   C1 gives up the third. A lattice IBE per member gives up the first (about 3 KB per member per ciphertext). The construction below gives up the second.
3. **Construction S (§4) meets items 1 to 4 and 6 from plain module-LWE in the random oracle model, given key proofs.** Each member publishes, per slot, a pair of Kyber-shaped public keys under one common matrix. The key of member i for block hash id is `a + c·b`, where c is a hash of (i, slot, id). The member releases the matching secret `x + c·y`. The sender encrypts Shamir shares to all N identity keys with one shared randomness, as in mmCipher.

   | N | ciphertext | released key, per member per identity | registered, per member per slot | core-SVP, key / ciphertext side |
   |---|---|---|---|---|
   | 128 | 9.6 KB | 384 B | 6.1 KB | 94 to 100 / 125 at rank 4 |
   | 256 | 17.8 KB | 384 B | 6.4 KB | 94 to 100 / 125 at rank 4; 126 to 133 / 167 at rank 5, with 18.1 KB, 480 B and 8.0 KB |
   | 1024 | 66.9 KB | 384 B | 6.7 KB | q one bit larger than at 256 |
   | 2048 | 132.5 KB | 384 B | 6.7 KB | as 1024 |

   [RAN `params.py`, `stibe.py`, estimator]. For comparison C1 v2 has a 74.4 KB ciphertext, 100 KB of release traffic per validator per identity, and 28.9 MiB of dealing per validator per pool [READ c1-nonce-matrix REPORT, lines 1–90 of 338].
4. **What S does not give.**
   - The ciphertext is linear in N, at 64 B per member.
   - Every member must keep registering one pair per slot. This is non-interactive, but it is 0.8 MB per slot at N = 128 and 1.6 MB at N = 256. The columns cannot be rounded to shrink them (§4.3).
   - The identity key is a set of t member keys, not one short key, except when all N release (§5).
   - Every registered key needs a proof that it is well formed. Without it, shared randomness is broken by rogue keys (L17 ran that attack). I have not sized a batch proof. **This is the first thing that could kill S in practice** (§4.5).
5. **Deriving the per-identity randomness from a short key does not work** (§3). Public derivation of the key for an unpredictable identity has to be linear in pre-published columns. Then it costs at least about one column per released identity, and close to that rate lattice reduction recovers the columns [RAN `pooled_columns_attack.py`]. The pair in S is the two-column case, which has an argument from the conditional distribution.
6. **If the identity may be the slot, drop the second column.** That is the compact-wrap mode L17 §1.4 already specifies: 3.2 KB per member per slot. Two different block hashes in one slot need an equivocating proposer. The second column buys privacy for ciphertexts addressed to the other block of an equivocation, and nothing else (§4.2).

**Cold question.** *"Can the EF list be met today with a post-quantum scheme, and what does it cost?"*
Yes for items 1 to 4 and 6, with S, if a stream of one-time public keys from each member counts as silent setup. Per slot at N = 256 it costs 1.6 MB of registration, 98 KB of released keys and 17.8 KB per encrypted transaction. It does not cost a key generation protocol, pairwise channels, a second round or a large modulus. Constant-size ciphertexts and a stateless public key remain unmet, and §2 says why I do not expect them from this family.

---

## 1. Landscape

Sizes are the papers' own unless tagged. "Static" means no honest key is ever revealed in the security game.

| Work | What "silent" means there | Post-quantum | Concrete size | Partial decryption | Fit |
|---|---|---|---|---|---|
| Pairing silent threshold encryption (2024/263, 2026/2148 and others) | each user publishes a key and hints; public aggregation | no | two group elements [READ 2026/2148 abstract] | one group element, per ciphertext | not post-quantum |
| CWY 2026/1716; LiSTEn 2026/3379; GY 2026/1609; AGY 2026/1547 | same | decomposed or succinct LWE | none given; lower bounds of 0.37 MB per bit to 10^38 B at t ≈ 2N/3 (via L17) | per ciphertext, with flooding | static or selective; worse than trivial at our thresholds |
| HSW25 2025/1384 | no setup; ML-KEM keys | yes | linear in a hidden committee | per ciphertext | equals the trivial scheme at an exact threshold (via L17) |
| Threshold BARGs 2026/2436 | users choose their own keys | witness encryption plus LWE | none | non-interactive | feasibility result [READ abstract] |
| Lattice threshold IBE: Lapiha–Prest 2025/1958, 2026/021; Boneh–Laufer–Tas 2025/1254; C1 | none: dealer or key generation protocol | yes | 30 KiB ciphertext at T = 32 [READ 2026/021 abstract] | three rounds in 2025/1958, a two-round replacement in 2026/021 [READ 2026/021 lines 190–215 of 2,586]; two rounds in 2025/1254 [READ abstract] | not silent, not one message |
| Threshold Regev: 2026/1585, Pilvi 2025/1691 | none: dealt Shamir key | yes, MLWE | Pilvi gives parameters for K ≤ 32 [READ abstract] | one message per ciphertext | not silent, not identity-based |
| Lattice RBE: 2026/628, 2026/717, 2026/768 | each user registers its own key with a curator | yes | 148 KB, 7 MB, 221 MB per ciphertext [READ abstracts] | none: one recipient | compresses the key directory, not a threshold (§1.1) |
| Distributed and flexible broadcast from lattices (2024/1417, 2026/792, 2026/862, 2026/3383) | users register their own keys | LWE variants | 1.5 TB and up (via L17) | none | 1-of-N policy |
| DASTE 2026/1141 | users register keys on a ledger; the sender picks the policy | RLWE | none | each member opens its own leaf | the trivial scheme, one RLWE ciphertext per leaf [READ abstract; lines 370–450 and 727–766 of 1,170] |
| Witness encryption to a quorum certificate: Praxis 2026/2971 | no keys at all | depends on the proof system | 7.88 GiB per ciphertext (via L22) | none needed | size |
| Construction A (pqtr-sched) | each operator publishes a key schedule | yes, ML-KEM | 166 + 1,120·N B | a 64 B seed per member per slot | identity is the slot; ciphertext 1.1 KB per member |
| mmCipher 2025/1000 and compact wrap (L17 §1.4) | as A, common matrix | yes, MLWE | 1,280 + 64·N B | as A | identity is the slot; needs key proofs |

Web search: the Kagi API returned HTTP 429 on every query, so I ran four queries through a general web search instead. They returned the works above and nothing that combines a lattice scheme with silent setup and identity keys. I found no reply to the EF post that proposes a construction.

### 1.1 Registration-based encryption does not give a threshold IBE

[INFERRED, from the three abstracts]
- In RBE the identity is the registrant. There is no master secret, so there is nothing whose shares the committee could release for a block hash.
- Used as transport for Shamir shares, RBE costs N ciphertexts of 148 KB or more. A plain key per member costs 1.1 KB.
- What RBE could do is shrink what a sender must download. In S a sender needs the N pairs of the slot (1.6 MB at N = 256). A chain that stores the aggregate for the all-N layer of §5 serves the same purpose with one pair of 6.4 KB.

---

## 2. The three-way trade

[INFERRED]

Write a member's contribution to a ciphertext as an LWE encryption under a key that only its identity secret opens. There are two shapes.

**Member-specific matrix.** The member holds a trapdoor for its own matrix F_i, and the identity key is a short preimage of H(id) under F_i (GPV, or NTRU as in DLP).
- Unbounded identities, no state, nothing published per identity.
- The ciphertext must carry F_iᵀ·s for each member. A full trapdoor needs as many member-specific ring dimensions as the syndrome has, so this part is one ciphertext of a lattice IBE: 3,200 B for ANSA-IBKEM1 [READ 2026/1449 abstract and the size table, lines 1040–1090 of 5,573]. Sharing the sender's randomness across members does not shrink it, because F_iᵀ·s differs for each member.

**Common matrix.** All members use one public Ā, and member i's key for an identity is a syndrome u with a short preimage it knows.
- The sender's Ā-part is shared, and each member costs one compressed ring element: 64 B [READ 2025/1000 §5.3, lines 1489–1700 of 5,138].
- Nobody has a trapdoor for Ā. The member can only know preimages of syndromes it built from secrets it chose. So the syndrome for an unpredictable identity must be publicly computable from syndromes the member published earlier. §3 shows this is linear and consumes about one published column per released identity.

**Joint key.** A single committee matrix with a shared trapdoor gives a constant ciphertext. Sharing the trapdoor among t-of-N needs the members to send each other shares (a DKG), and each identity key needs fresh shared randomness (L22 §4, Barrier B). A sum of independently generated trapdoor parts is silent, but it is N-of-N.

The small-coefficient threshold sharing that would let a silent sum of keys act as a t-of-N key is the open problem named in 2026/1609 Remark 6.5 (via L17). §5.2 gives the version of it that does work: a gap between the privacy and liveness thresholds.

---

## 3. Deriving per-identity randomness without dealing (direction 3)

**Key-homomorphic PRFs do not help.** [INFERRED]
- A threshold preimage sampler needs, for each identity, a shared perturbation p whose syndrome Ā·p is public before the response is sent.
- A member can derive its own p from its own PRF key. Its syndrome is then unknown to everyone else until the member publishes it, which is a second message after the identity is known. That is Barrier B again.
- A key-homomorphic PRF (BLMR13, BP14: rounded products of matrices applied to the key) is homomorphic only in its rounded outputs. Rounding destroys the relation "short vector whose image under Ā is this public value". So the public cannot compute the syndrome from a commitment to the PRF key.
- I did not read BLMR13 or BP14 in this lane; the statement of what they provide is from memory.

**What public derivation allows.** If the syndrome for identity id must be computable from published columns W = Ā·K, the map has to commute with Ā. Over the ring that means u_id = W·m(id) for a short public vector m(id) of ring elements, and the released key is K·m(id). This is the nonce matrix of C1″ without the wide column, and it is the bounded-collusion IBE of Goldwasser–Lewko–Wilson and Tessaro–Wilson with ring scalars in place of cover-free sets [READ 2014/061 abstract; lines 360–440 and 595–705 of 1,445].

**It costs about one column per release, and near that rate it is broken.** [RAN `sage -python pooled_columns_attack.py`]
- Released keys must be exact short preimages, so no noise can be added to them. Q releases are Q exact integer equations in the D columns.
- Toy: one row of K, ternary, D = 60, ternary m(id), 8 trials per point.

  | releases Q | columns per release | predicted gap | recovered, LLL | recovered, BKZ-20 |
  |---|---|---|---|---|
  | 20 | 3.0 | 0.61 | 0/8 | 0/8 |
  | 30 | 2.0 | 1.33 | 6/8 | 8/8 |
  | 40 | 1.5 | 6.8 | 8/8 | 8/8 |
  | 52 | 1.15 | 17,417 | 8/8 | 8/8 |
  | 58 | 1.03 | 9·10^21 | 8/8 | 8/8 |

- "Gap" is the shortest vector of the kernel lattice over the length of the secret. Below 1 the secret is not determined by the releases. Above 1 it is determined, and finding it is a bounded-distance decoding problem in dimension (D − Q)·(ring degree)·(rank).
- The toy dimension is small, so everything determined is also found. At real dimensions a gap near 1 is hard. But the gap grows like (norm of m)^(Q/(D−Q)), so at rates close to 1 it passes what LLL needs in any dimension. [INFERRED]
- So a pool cannot be stretched: with dense m(id) one needs between 2 and 3 columns per release for the secret to stay undetermined.

**The two-column case is the good one.** With D = 2, one release, and m(id) = (1, c) for a monomial c = ±X^j:
- (1, c) extends to a unimodular matrix, so the unreleased direction is a fresh secret.
- For Gaussian x and y of equal width, y given x + c·y is Gaussian of width 1/√2 of the original, in every embedding, because |c| = 1 there. [INFERRED]
- For ternary x and y the residual entropy is 2·log2(3) − H(x_j + y_k) = 0.97 bits per coefficient [RAN, inline arithmetic]. I model it as a binary secret in the estimator (§4.3).

**One column per slot is possible with a longer-lived second key.** Keep b for Q slots and use a fresh a per slot. Then the releases are Q noisy hints on y, which is Hint-MLWE and needs x wider than y by about √(2Q). That raises the modulus by about log2 of that factor, and with it every column. Not sized.

---

## 4. Construction S

**Where the pieces come from.** None of the three is new; I did not find them combined.
- Shared sender randomness across recipients under one matrix, with flooding sized by Hint-MLWE and proofs for the keys: mmCipher (2025/1000). L17 §1.4 already specifies it for construction A as the compact wrap.
- An identity key that is a public linear combination of published public keys, with the matching combination of secrets released: bounded-collusion IBE from key homomorphism (Goldwasser–Lewko–Wilson; Tessaro–Wilson 2014/061). S is the one-release case with a ring element as the coefficient, which needs two keys where cover-free sets need hundreds.
- The same shape with a pre-committed Schnorr nonce is how an oracle's future signature becomes a public key in discreet log contracts. I state that from memory and read nothing on it in this lane.

### 4.1 The scheme

Ring R = Z[X]/(X^256 + 1), modulus q ≈ 2^25, rank K. Public parameter: a uniform matrix Ā in R_q^(K×K), expanded from a public seed.

**Register (member i, slot σ).** Sample ternary x, x′, y, y′ in R^K. Publish
- a = Āᵀ·x + x′ and b = Āᵀ·y + y′, at full precision (§4.3 explains why not rounded);
- once per batch of slots, a proof that every column of the batch has a ternary opening (§4.5).

**Identity key.** For identity id in slot σ let c = ±X^j, with (j, sign) taken from H(i, σ, id).
- Public: u = a + c·b. Anyone computes it.
- Secret: z = x + c·y. Its coefficients lie in {−2, …, 2}.

**Encrypt (id, committee, t, payload).**
- Draw a seed. Derive from it a key κ for the payload, Shamir shares s_1..s_N of κ over GF(2^8) per byte (GF(2^16) above 255 members), and all the randomness below.
- c1 = Ā·r + e1, with r and e1 Gaussian of width 15.9, compressed to 11 bits.
- For each member: v_i = ⟨u_i, r⟩ + y_i + ⌊q/2⌋·s_i, compressed to 2 bits. y_i is Gaussian flooding noise of width σ_1 (§4.3).
- The ciphertext is (c1, v_1..v_N) and an AEAD of the payload under κ.

**Release (member i, id).** Publish z. One message, a function of the identity only. A member releases at most one identity per registered pair.

**Check a released key.** Accept z if its coefficients are in {−2, …, 2} and those of u − Āᵀ·z are too. No proof is attached. [RAN: all 128 honest keys pass; a key for another identity fails]

**Open.** With t accepted keys: s_i = round((v_i − ⟨c1, z_i⟩)·2/q), interpolate κ, re-derive the ciphertext from the seed, and require equality. The re-encryption check makes every set of t keys reach the same verdict on a malformed ciphertext. The reference model does not implement the check.

### 4.2 Against the EF list

- **Identity-based on the block hash.** The key for (σ, id) does not open a ciphertext for (σ, id′). [RAN: `other_identity_key_opens_share: false`]
- **Silent.** A member's registration depends on nothing from other members. The committee and the threshold are chosen by the sender at encryption time from whoever has registered for the slot. Rotation is a change of that set.
- **Non-interactive, public combination.** One message per member per identity, checked against public data.
- **Per identity, not per ciphertext.** The N released keys serve every ciphertext of the block.
- **What a block must carry.** Because opening re-derives the ciphertext from the seed, a block can carry the opened transactions with their seeds, and any node checks them without the member keys. The t keys (33 KB at N = 128 and t = 86, 66 KB at N = 256 and t = 171) are needed by the builder and for a claim that a ciphertext is malformed.

**One release per pair.** Two releases of one member in one slot, for different identities, give y = (z − z′)/(c − c′) and x. [RAN: `two_releases_recover_y: true`] The damage is confined to that member and that slot: there is no long-term secret. The rule for members is the one the EF post already states, "release only for a block in your preferred fork", plus "once per slot".

**How much the second column is worth.** [INFERRED]
- Two block hashes in one slot require a proposer that equivocates, which is slashable. Binding an encrypted transaction to the hash of the ticket block, which the EF post wants in order to invalidate it after a reorganisation, can be a consensus rule on a field the transaction commits to.
- So with one column per slot and the slot as identity (compact wrap, L17 §1.4), the only loss is this: after an equivocation, releasing for one block also opens the ciphertexts addressed to the other.
- With the pair, those stay closed. An equivocating proposer can grind the two block hashes so that some members' c coincide. With 9-bit challenges, 2^64 hash evaluations make at most 13 of 128 members (16 of 256) collide; with two monomials (17 bits) at most 5 (6) [RAN, inline arithmetic]. The threshold should carry that slack, or c should use more terms. A c with ω terms multiplies the key norm bound by (1 + ω)/2.

### 4.3 Parameters

**Flooding** follows mmCipher Theorem 5.2 with its δ = 1 [READ lines 1196–1260 and 1489–1700 of 5,138]: σ_1 = σ_0·√B and B = N·2K·L², where L bounds the l1 norm of one ring element of a member key. mmCipher has ternary keys and L = 256. Here z = x + c·y, so L = 512 and σ_1 doubles. Gaussian parameters in that paper are widths; the standard deviation is the width over √(2π).

**Noise budget** [RAN `python3 params.py`, output in `out/params.out`]: smallest power-of-two modulus for which rounding plus 13.1 standard deviations of everything else stays below q/4.

| rank | N | log2 q | σ_1 (std) | budget used | c1 | ciphertext | column | pair | released key |
|---|---|---|---|---|---|---|---|---|---|
| 4 | 128 | 24 | 103,927 | 0.92 | 1,408 B | 9,600 B | 3,072 B | 6,144 B | 384 B |
| 4 | 256 | 25 | 146,975 | 0.86 | 1,408 B | 17,792 B | 3,200 B | 6,400 B | 384 B |
| 4 | 1024 | 26 | 293,949 | 0.86 | 1,408 B | 66,944 B | 3,328 B | 6,656 B | 384 B |
| 4 | 2048 | 26 | 415,707 | 0.92 | 1,408 B | 132,480 B | 3,328 B | 6,656 B | 384 B |
| 5 | 256 | 25 | 164,323 | 0.90 | 1,760 B | 18,144 B | 4,000 B | 8,000 B | 480 B |
| 5 | 2048 | 26 | 464,774 | 0.89 | 1,920 B | 132,992 B | 4,160 B | 8,320 B | 480 B |

The script keeps 5 % of the budget back, because the terms are not exactly Gaussian.

**The registered columns cannot be rounded.** [RAN `python3 column_rounding_lsq.py`, output in `out/column_rounding_lsq.out`]
- A first draft of this lane dropped the low 10 bits of each column, which would cut a column from 3,200 B to 1,920 B. That is wrong.
- Once a key z is known, the rounding error u − Āᵀ·z is known too, and it multiplies r in that member's decryption residue. Each known key then gives 256 equations on r with coefficients near 2^10, and the flooding was sized for coefficients near 1.
- Least squares, N = 256, flooding as above, coefficients modelled as independent:

  | known keys | bits dropped | error of the estimate of r (r has std 6.34) |
  |---|---|---|
  | 85 | 10 | 2.39 |
  | 170 | 10 | 1.75 |
  | 170 | 6 | 27.3 |
  | 170 | 3 | 183 |
  | 170 | 0 | 630 |

- At 10 bits r is mostly recovered. At 6 bits least squares learns nothing useful, but Theorem 5.2 bounds the hint matrix in the worst case over adversarial keys, and a corrupt member can choose its error anywhere inside the rounding bound. So the sizes in this report use full-precision columns.

**Reference model at the real ring and modulus** [RAN `python3 stibe.py 128 86`, output in `out/basic-n128.json`]: N = 128, t = 86, q = 2^25 − 2^12 + 1, rank 4.
- All 128 shares decrypt correctly; any 86 give the secret; 85 do not.
- The worst decryption value over 32,768 coefficients sits at 0.57 of q/4 from its target, of which 0.5 is the 2-bit rounding. (The model runs N = 128 at the N = 256 modulus.)

**Security estimates** [RAN `rerun/est.py` on SageMath 10.9 with malb/lattice-estimator at 6876cd0; instance list `est_spec.json`, raw output `out/estimator.jsonl`]. Core-SVP is the smaller of the two ADPS16 attacks; MATZOV is the smaller of uSVP and dual-hybrid in the estimator's default cost model.

| instance | core-SVP | MATZOV |
|---|---|---|
| key side, rank 4, q ≈ 2^25, ternary secret and error | 99.9 | 126.4 |
| key side, rank 4, binary secret (stand-in for y after one release) | 94.3 | 120.8 |
| ciphertext side, rank 4, q ≈ 2^25, N = 256, std 3.12 after the hint reduction | 125.3 | 151.5 |
| key side, rank 5, q ≈ 2^25, ternary | 133.3 | 158.9 |
| key side, rank 5, binary stand-in | 125.6 | 151.4 |
| ciphertext side, rank 5, q ≈ 2^25, N = 256 | 166.7 | 191.1 |
| key side, rank 5, q ≈ 2^26, ternary | 127.0 | 153.1 |
| ciphertext side, rank 5, q ≈ 2^26, N = 2048 | 157.7 | 182.8 |

- Rank 4 is the mmCipher-128 choice. It is 128 bits only in the gate-count model; this repository states core-SVP, where it is 100, or 94 with the stand-in. Rank 5 costs 2 % more ciphertext and 25 % more registration at N = 256.
- The ciphertext-side instance is the MLWE instance that Theorem 5.2 reduces from: Gaussian of width 7.82, standard deviation 3.12, with 256·N extra samples. The width is my reading of σ_0 = 2·√(σ² + δ_0/2) in a garbled extraction of §5.3. An earlier instance list in `docs/c1/scripts/rerun/specs/mm.json` uses 7.888 as a standard deviation, which gives 146 instead of 125.
- The "binary secret" rows model y after one release (§3). This is a stand-in, not a derived distribution.

**Whole-committee bytes per slot** for X encrypted transactions [RAN `params.py`]:

| N | X | A (ML-KEM-768 per member) | compact wrap, slot identity | S | T (§6) | C1 v2, release and ciphertexts only |
|---|---|---|---|---|---|---|
| 128 | 1 | 0.30 MB | 0.41 MB | 0.85 MB | 0.79 MB | 12.9 MB |
| 128 | 10 | 1.60 MB | 0.50 MB | 0.93 MB | 4.47 MB | 13.6 MB |
| 128 | 100 | 14.5 MB | 1.36 MB | 1.80 MB | 41.3 MB | 20.3 MB |
| 256 | 1 | 0.61 MB | 0.82 MB | 1.69 MB | 1.57 MB | 25.8 MB |
| 256 | 10 | 3.19 MB | 0.98 MB | 1.85 MB | 8.95 MB | 26.4 MB |
| 256 | 100 | 29.0 MB | 2.59 MB | 3.46 MB | 82.7 MB | 33.1 MB |
| 2048 | 100 | 232 MB | 20.2 MB | 27.7 MB | 661 MB | 213 MB |

- The C1 column leaves out dealing.
- S is smaller than A from six encrypted transactions per slot. The compact wrap is smaller than A from two.
- The whole difference between S and the compact wrap is the second column: 0.4 MB per slot at N = 128 and 0.8 MB at N = 256.

### 4.4 Assumptions and proof sketch

[INFERRED throughout]

Assumptions: MLWE at the parameters above; the random oracle; a proof of knowledge for registered columns.

Game: the adversary corrupts members, registers their keys with proofs, sees all honest registrations, asks for released keys (one identity per honest pair), and gets a challenge ciphertext for (σ*, id*). Corrupt members plus honest keys released for id* number at most t − 1.

1. **One-time pair.** A released z for another identity of slot σ* leaves a + c*·b an MLWE sample in the unreleased direction (§3). Released keys of other slots are independent of slot σ*.
2. **Shared randomness.** Each key known to the adversary yields a hint ⟨z′, r⟩ − ⟨z, e1⟩ + y_i on the sender's randomness. Matrix Hint-MLWE with the flooding of §4.3 reduces this to MLWE [READ 2025/1000 Theorem 5.2]. Keys released after the challenge make the hint coefficients adaptive; adaptive Hint-MLWE reduces to MLWE as well, by re-randomising one selective hint per secret coordinate [READ 2026/1585, lines 371–430 and 1022–1130 of 3,585]. I have not checked that its Theorem 1 covers the matrix form with this norm bound.
3. **Unreleased honest keys** are MLWE samples, so their v_i hide their shares, and fewer than t shares hide κ.

**The gap in step 3** is the one L17 §1.3 names for the compact wrap. Once an honest key has been replaced by a uniform value it can no longer be opened, and which honest keys are released for id* can depend on the challenge. Three ways to close it:
- guess the released set, with an exponential loss;
- treat each v_i as a key encapsulation whose key masks the share through the random oracle, and guess one member and one oracle query (loss N·q_H);
- mmCipher's two keys per member, one never released (128 B per member in the ciphertext) [READ via L17].

**Rogue keys.** A corrupt member's u may be any vector. Without a proof, 128 rogue keys recover r through the flooding (L17 ran this against mmCipher's parameters). With a proof of a short opening, the corrupt keys only add hints of bounded norm, which step 2 covers.

### 4.5 Kill checks, in the order I would run them

1. **A batch proof of well-formed columns.** The per-key proof mmCipher reports is 26 KB, four times the pair itself [READ via L17: Table 4]. S needs one proof for a batch of hundreds or thousands of columns, extractable when many proofs are open at once, and small against 6.4 KB per slot. Candidates: an amortised proof of short openings over the whole batch; or a hash-based proof that the columns come from a committed seed (L17 §1.3). Neither is sized. If the answer is tens of KB per member per epoch, S stands. If it is per column, S falls back to independent randomness per member, which is construction A with pairs: about 1.2 KB per member per ciphertext.
2. **Registration bandwidth.** 0.8 to 1.6 MB per slot must be agreed on chain before the slot. Whether that is acceptable is a question for the people who own the blob budget, not for this report.
3. **The tail of the noise budget.** The budget column is computed with independent Gaussian terms. The c1 compression term is a sum of uniform rounding errors times key coefficients, and the script's 5 % reserve is a guess. A measured failure rate or an exact convolution is owed before any of these moduli is fixed.
4. **Step 2 in matrix form with adaptive hints**, and the choice among the three repairs of step 3.
5. **The one-time-pair lemma for ternary secrets.** For Gaussians it is a conditioning argument. For ternary it is the 0.97-bit count, which is not a hardness statement.

---

## 5. Compact layers on the full committee (direction 4)

Both layers add components to an S ciphertext. Both keep the per-member wraps as the fallback. Both need the key proofs of §4.5.

### 5.1 All-N layer

[INFERRED]
- The sender adds one component: v_Σ = ⟨Σ_i u_i, r⟩ + y + ⌊q/2⌋·κ. 64 B.
- If all N members release, the combiner publishes Z = Σ_i z_i: one vector of K·256 coefficients of size about √N, roughly 0.8 KB at N = 256. Anyone checks it against Σ_i u_i and opens every ciphertext of the block with it.
- If one member is missing, the layer is useless and the block falls back to t member keys.
- A sender who needs only a short aggregate key, not a short ciphertext, gets it for 64 B. A chain that stores Σ_i a_i and Σ_i b_i per slot lets a light sender encrypt to this layer alone after downloading one pair; that needs a challenge c common to all members, hence more terms in c.

### 5.2 Dense layer: one short key for any set with few absentees

- Fix a public matrix Γ with J rows, N columns and entries in {−1, 0, 1}. Component j is v_j = ⟨Σ_i Γ_ji·u_i, r⟩ + y_j + ⌊q/2⌋·κ.
- If the members in a set T are absent, find a short integer vector λ with λᵀΓ zero on T and Σλ odd. Then Z = Σ_i (λᵀΓ)_i·z_i is a single key, and Σ_j λ_j·v_j − ⟨c1, Z⟩ opens κ.
- [RAN `sage -python stibe.py gamma`, output in `out/gamma-n128.json`] N = 128, random Γ, λ by LLL in about a second:

  | absent | J | length of λ | largest coefficient of λᵀΓ |
  |---|---|---|---|
  | 6 | 12 | 2.2 | 5 |
  | 13 | 26 | 3.6 | 8 |
  | 13 | 20 | 7.1 | 20 |
  | 26 | 52 | 7.8 | 17 |
  | 42 | 84 | 13.6 | 25 |
  | 42 | 63 | 33.9 | 66 |
  | 42 | 52 | 413 | 727 |

- So J between 1.5 and 2 times the number of tolerated absentees gives a combined key with small coefficients.
- **Privacy** [INFERRED]. A coalition C learns nothing from the layer while the columns of Γ outside C span Z_q^J, because the honest contributions then mask every component. That is the statement that the code generated by the rows of Γ has minimum distance above |C|. For a random ternary Γ this holds up to about min(0.6·N, N − J − 12).
- **It is a ramp.** Privacy against A and opening with a absentees need A + 1.5·a + 12 ≤ N or so. At N = 128, A = 42 and a = 42 fit with J = 63. An exact threshold, A + a = N − 1, does not fit.
- **Size.** The components are combined before rounding, so they cannot be cut to 2 bits. With λ of length 14 they need about 10 bits: 320 B each. The layer is smaller than the per-member wraps only when a is below about 15 % of N.
- **What it gives** is the aggregated identity key the EF post asks for: one publicly checkable vector of about 1 KB for whatever set responded.
- **Unproved.** Below the privacy bound no hint on the sender's randomness is exposed, so I see no attack without flooding. A proof through Hint-MLWE treats each component as a hint with coefficients summed over the coalition, and by my estimate needs a modulus near 2^33. I did not size that.

---

## 6. Construction T: one lattice IBE per member

[INFERRED, sizes READ from 2026/1449]
- Each member is its own key authority for an NTRU-trapdoor IBE. Master public key 2,944 B, published once.
- The sender encrypts Shamir share i to (member i, id): 3,200 B per member per ciphertext, 410 KB at N = 128.
- The member releases its identity key for id: 2,944 B. Stateless, unbounded identities, no registration stream, no one-release rule.
- T uses fewer bytes than S only at one encrypted transaction per slot or fewer (§4.3 table). Its case is a chain where an ongoing registration is unacceptable. A committee could publish both kinds of key and let the sender choose.

---

## 7. A weaker sense of silent setup (direction 5)

S is the answer to this direction: one non-interactive registration per member per period, verified once, with the trivial public aggregation "collect the pairs for the slot". Joining or leaving the committee costs the member its own registration and costs the others nothing. What S adds beyond one registration is that the registration must be renewed at one pair per slot.

Not pursued: non-interactive DKG by publicly verifiable secret sharing of a lattice trapdoor. It is one message per member, but that message is O(N) encryptions with proofs, so rotation costs O(N²), and identity keys still need fresh shared randomness.

---

## 8. Open problems

1. The batch key proof of §4.5 item 1.
2. A proof of S in one game, with releases after the challenge.
3. The dense layer: a proof at a usable modulus, and an explicit Γ instead of a random one.
4. Whether the three-way trade of §2 is a theorem. A statement to aim at: in a scheme where the member part of the ciphertext is one compressed ring element under a common matrix, the public material of a member grows by at least one ring-module element per released identity.
5. One column per slot with a second key that lives for an epoch (§3), sized.

## 9. What I did not read, and what I did not do

- Read as abstracts only: 2026/628, 2026/717, 2026/768, 2025/502, 2026/2814 (RBE); 2026/2436; 2026/2148; 2025/2185 (pairings); 2026/1826; 2024/1311 (DDH); 2025/1958; 2025/1254; 2025/1691; 2025/1583; 2026/2822; 2026/862; 2026/1683; 2025/2143.
- Not read: BLMR13 and BP14 (key-homomorphic PRFs); the proofs of mmCipher Theorems 4.4 and 5.6; 2026/1585 beyond its overview, Definition 8 and the statement of Theorem 1; mmCipher's Remark 4.5, Appendix C and Remark E.4 (I rely on L17's reading); the pairing silent-threshold papers beyond what L17 reports.
- Not obtained: 2026/2697 (batched threshold predicate encryption from succinct LWE). It is in the catalogue and not in the mirror; added to the wanted list.
- Not done: the re-encryption check in the reference model; any key proof; a failure-rate measurement; a lattice attack on S itself (the estimator runs are on the MLWE instances the sketch reduces to); a proof of anything.
- The reference model uses floating-point Gaussians and is not constant time.

## Files

- `stibe.py`: reference model of S at the real ring and modulus; `gamma` mode for §5.2.
- `params.py`: flooding, noise budget, sizes, per-slot totals.
- `column_rounding_lsq.py`: least squares on r when the registered columns are rounded (§4.3).
- `pooled_columns_attack.py`: the linear-derivation attack of §3.
- `est_spec.json`: estimator instances.
- `out/`: outputs of the runs above.
