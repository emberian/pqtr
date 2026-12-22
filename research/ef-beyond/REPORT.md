# Beyond the silent-TIBE frontier: ramp-packed wraps, and encryption to synchronous signatures

Research lane, 21–22 December 2026. Nothing in `crates/` was changed. Nothing here is proved. Two constructions are sketched:
- **RPW** (§3) has a reference model at the real ring and modulus and size tables.
- **SWE-sync** (§4) has a crude size estimate from the published parameters and a stated assumption.

**Tags.**
- [READ source, lines a–b of N]: read in this lane from the extracted text (eprint numbers refer to the local mirror).
- [RAN command]: run in this lane; output in `out/`.
- [INFERRED]: my own reasoning or arithmetic, checked by nobody.

**The target** [READ Herold, ethresear.ch 26040, the requirements and setup paragraphs, about 40 of 264 folded lines]:
- threshold IBE, with the identity a block hash known when the sender encrypts;
- post-quantum;
- silent setup ("we want to particularly avoid … some expensive interactive protocol among the N parties"). A one-time setup "that does not depend on the actual parties or eventual keys" is explicitly allowed;
- each member computes its partial decryption alone, and anyone can combine the partials;
- bandwidth matters;
- t is a parameter, and N is 128 or 256.

**Prior lanes used, not redone.** [READ in full or in the parts cited]
- `research/silent-tibe/REPORT.md` (all): construction S, the three-way trade, the pooled-columns attack.
- `research/c1-nonce-matrix/REPORT.md` (lines 1–90).
- `research/tprf-ibe/REPORT.md` (lines 1–60): the threshold-PRF route fails at the first release. Its synchronous variant C1-S needs two rounds after the decision.
- `research/ef-mempool-a/REPORT.md` and `research/silent-ole-keygen/REPORT.md` (opening sections).
- From the consensus-release lanes: L22 §4 (Barrier B) and negatives-revisited §6 and §8.1.

---

## 0. Verdict

**Idea 1: ramp-packed sliced wraps (RPW), §3.** This is the practical result.
- Keep construction S's keys, its common sender randomness and its flooding as they are. Change what each member's wrap carries:
  - the 256-bit payload key is packed-Shamir shared over GF(2^16), with 16 secret symbols per polynomial, so each member's share is a single 16-bit symbol;
  - each member gets 16 coefficients at 2 bits, which is 4 B instead of 64.
- Cost: a ramp. Any t members decrypt. Privacy holds against t − 16 members information-theoretically, and against t − 8 for a 2^128 key search.
- Ciphertexts: 1.9 KB at N = 128, 3.5 KB at N = 512 and 9.6 KB at N = 2048, against S's 9.6, 34 and 132 KB [RAN `rpw.py`, `rpw_params.py`].
- So a ciphertext that grows linearly in N stays smaller than C1 v2's 74.4 KB constant ciphertext up to N ≈ 18,000. At the committee sizes EF considers, a succinct ciphertext is not where the bytes are.
- What remains is S's stream of per-slot keys (0.79 / 3.3 / 13.6 MB per slot) and S's open kill-check, the batch key proof.

**Idea 2: signature-based witness encryption over synchronous lattice signatures (SWE-sync), §4.** This is the structural result, and it answers the hinTS question.
- Read this way, S is the trivial witness-encryption scheme that is keyed to a one-time Lyubashevsky–Micciancio / Boneh–Kim signature, with the one-time public keys delivered as a stream.
- The Boneh–Chen–Datta synchronous signature (2026/2121) has the same linear verification. It covers ℓ slots with one registered key, at the price of a party-independent CRS that contains a public trapdoor. EF explicitly allows that kind of setup.
- Encrypting to it gives the shape EF asks for:
  - one key per member per ℓ slots;
  - release = the member's signature on (slot, block hash);
  - one ciphertext part shared by all members, plus 4 B per member.
- It does so 3 orders of magnitude too large: about 0.35 MB per release, about 0.42 MB per ciphertext and a terabyte-scale CRS at the published q = 2^160 [INFERRED, `swe_sync_sizes.py`]. It also rests on a new assumption: LWE for the slot matrix holds while the CRS trapdoor is public, which is a succinct-LWE-type assumption.
- What it settles is the map from hinTS to lattices:

  | hinTS part | lattice counterpart |
  |---|---|
  | BLS signature | synchronous signature with linear verification |
  | hints and the KZG commitment to SK(X) | a BASIS public trapdoor |
  | weighted-threshold argument | Shamir shares in per-member parts (in place of the succinct argument) |

**Honest distance from EF's ideal** (one short master key, ciphertext independent of N, one message per member per identity, silent):

| | RPW on S | SWE-sync |
|---|---|---|
| silent | yes, given key proofs | yes, plus a one-time party-independent CRS |
| one message, public combination | yes | yes; the message is a signature |
| block-hash identity | yes (S's pair) | yes (the signature's challenge) |
| master public key | **no**: a stream of 6.1–6.7 KB per member per slot | one key per member per ℓ slots (143 KB), plus the CRS |
| ciphertext | 1.4 KB + 2–4 B per member | about 420 KB + 4 B per member |
| release, per member per identity | 384 B | about 350 KB |
| threshold | ramp: t decrypts, t − 16 learn nothing | exact (Shamir) or ramp |
| assumption | MLWE, as for S | MSIS, plus LWE with a public BASIS trapdoor (new) |
| first kill-check | whether EF accepts the ramp; then S's batch key proof | an integer-relation attack on the CRS samples (§4.5) |

---

## 1. Sources read in this lane

| Source | What I took from it | Read |
|---|---|---|
| The local hinTS implementation (Rust/arkworks; README, `src/snark/hints.rs`, `prover.rs`, `verifier.rs`) | the exact hint contents and verifier equations, §4.1 | all 288 + 205 + 176 lines and the README |
| GKPW, threshold encryption with silent setup, 2024/263 | witness encryption for linearly verifiable signatures; the degree check that replaces booleanity | lines 1–600 of 1,982 (intro, technical overview §2.1–2.3) |
| Boneh–Chen–Datta, lattice synchronous signatures, 2026/2121 | linear verification `A_h·τ = cm1 + α·cm2 + σ̂`; public trapdoor T* for D_ℓ; sizes | lines 1–400, 894–1022, 1180–1230, 3615–3800 of 4,632 |
| Lemur+, 2026/2054 | LaBRADOR succinct openings, 56 KB aggregate signatures; verification not linear | abstract |
| Lemur 2026/1161, Chipmunk 2023/1820, Squirrel 2022/694 | homomorphic Merkle trees of one-time keys | via 2026/2121 §1 only |
| PQ PVSS, 2026/813 | lattice-IBE-based PVSS: 1,100 KB per dealing at 256 receivers, 4.4 MB at 1,024; the secret is one field element | abstract, lines 660–693 (tables) of 1,744 |
| Lattice PVSS framework, 2025/901 | exists; no sizes taken | abstract |
| Silent TE from lattices 2026/1716; LiSTEn 2026/3379 | decomposed or succinct LWE; ciphertext Õ(T) or τ^(3+θ) | abstracts |
| Decomposed LWE ≡ succinct LWE, 2026/1829 | title only | — |
| Weights in ramp threshold cryptography, 2026/2793 | ramp sharing with O(log n) shares per party, for silent threshold encryption | abstract, §1.2 |
| WE from linearly verifiable SNARKs, 2025/1364 | pairing gadgets, registered threshold encryption with constant ciphertexts | abstract |
| Slashable secrecy for WE over Ethereum finality, 2026/2273 | its witness KEM is "uninstantiated" | abstract |

Not in the mirror: 2026/3124 (witness encryption from Merkle puzzles). Added to the wanted list.

---

## 2. Why the frontier sits where it does

[INFERRED; each claim is short, and none is a theorem yet.]

These are the reasons behind the silent-tibe three-way trade, and each says what escaping it would take.

**L1. Trapdoors transfer to nearby matrices.**
- Suppose member i's NTRU key is h_i = h + δ_i, with δ_i small and h a common public element.
- Then a trapdoor (f, g) for h_i gives (f, g − δ_i·f), which is a short trapdoor for h itself.
- So in the member-specific-trapdoor family, members' matrices differ by non-small amounts. Each member's ciphertext part must carry a full uniform-looking ring element (≥ 1 KB compressed).
- This is why T and A pay about 1 KB per member, and why sharing the sender's randomness cannot shrink that part.

**L2. LWE-regime keys cannot cover two slot matrices.**
- One registered key that serves ℓ slots means cm = Ā_hᵀ·x_h + e_h for every h, with short (x_h, e_h).
- With square Ā_h of dimension K·d, the expected number of such cm is about q^(Kd)·(3^(2Kd)/q^(Kd))^ℓ, which is ≪ 1 for ℓ ≥ 2.
- So a stream-free common-matrix key must be SIS-regime: wide matrices, many short preimages, and a structured trapdoor to find them. That is exactly BCD's BASIS commitment (§4).
- SIS-regime keys are released as Gaussian preimages of m·d·log₂ s bits (§4.4), against S's 384 B LWE secret.

**L3. Conservation.**
- An exact, linear, threshold release of a short key consumes about one committed column of fresh short entropy. This was measured in silent-tibe §3 and c1-nonce-matrix §6, and argued in tprf-ibe §3.2.
- Escaping it needs either a trapdoor, to add kernel noise, or a fresh perturbation per identity, which brings Barrier B.

**L4. The ramp floor.**
- Each member's wrap must carry at least λ/g bits, where g is the gap between the reconstruction threshold and the privacy threshold. With g − 1 extra shares an adversary brute-forces the last one.
- An exact threshold needs λ bits per member. S spends 256 bits (64 B at 2 bits per bit), which is twice that floor at S's own lattice security level. RPW (§3) meets the floor up to the 2-bit LWE encoding and the size of the field.

---

## 3. Idea 1: ramp-packed sliced wraps (RPW)

### 3.1 The scheme

S as in silent-tibe §4.1: ring Z_q[X]/(X^256 + 1), rank 4, common Ā, a per-slot pair per member, identity key u = a + c·b, release z = x + c·y. Only Encrypt and Open change.

**Encrypt.**
1. Draw a seed. From it derive κ (256 bits), the sender randomness (r, e1) and the flooding noise.
2. Packed Shamir over GF(2^f):
   - one polynomial P of degree t − 1;
   - ℓ = ⌈256/f⌉ fixed points carry the symbols of κ;
   - t − ℓ further points carry uniform symbols;
   - share_i = P(i) is one f-bit symbol.
3. c1 = Ā·r + e1, compressed to 11 bits: 1,408 B, as in S.
4. For each member, v_i = the first f coefficients of ⟨u_i, r⟩ + y_i + ⌊q/2⌋·bits(share_i), compressed to 2 bits. That is f/4 bytes. The other 256 − f coefficients are never computed or sent.
5. AEAD of the payload under κ.

**Open.** Decrypt the f coefficients of v_i with any t released keys z_i, interpolate P, and read κ at the ℓ secret points. The re-encryption check from the seed is S's, unchanged.

**Security, reduced to S** [INFERRED].
- The RPW ciphertext is a public function of an S ciphertext in which coefficient j of member i encrypts bit j of share_i: drop the unused coefficients.
- So any attack on RPW is an attack on S with the payload replaced by the packed shares, except for what the shares themselves reveal.
- Packed Shamir is perfectly private against t − ℓ shares (rank check below). With t − j shares, j·f bits of κ remain uniform.
- No new lattice assumption, no new flooding, no new modulus. S's open step 3 of the proof sketch (released honest keys chosen after the challenge) is inherited unchanged.

### 3.2 Reference model

`rpw.py`: S's keys and flooding, f = 16, ℓ = 16, at q = 2^25 − 2^12 + 1 for N ≤ 256 and 2^26 − 2^12 + 1 above [RAN; outputs in `out/rpw-n*-t*.json`].

| N | t | wrong shares | worst noise / (q/4) | κ from 3 random t-sets | t − 1 shares fit another κ | rank on t − 16 shares | key for another block hash opens | ciphertext (S) |
|---|---|---|---|---|---|---|---|---|
| 128 | 86 | 0/128 | 0.555 | 3/3 | yes | 70 of 70 (uniform) | no | 1,920 B (9,600) |
| 128 | 43 | 0/128 | 0.553 | 3/3 | yes | 27 of 27 | no | 1,920 B |
| 256 | 171 | 0/256 | 0.562 | 3/3 | yes | 155 of 155 | no | 2,432 B (17,792) |
| 256 | 86 | 0/256 | 0.574 | 3/3 | yes | 70 of 70 | no | 2,432 B |
| 1024 | 683 | 0/1024 | 0.590 | 3/3 | yes | not run (cubic in Python) | no | 5,504 B (66,944) |
| 2048 | 1366 | 0/2048 | 0.592 | 3/3 | yes | not run | no | 9,600 B (132,480) |

- The noise margin is S's: 0.5 of it is the 2-bit rounding.
- Adding t − ℓ + 1 shares keeps the rank at t − ℓ: the extra share pins one combination of the secret, as the count predicts.

### 3.3 Sizes

[RAN `rpw_params.py`, full output in `out/rpw_params.md`. Sizes include a 16 B AEAD tag. t = ⌈2N/3⌉.]

| N | f | B per member | ciphertext | S | private against (info-theoretic / 2^128 search) |
|---|---|---|---|---|---|
| 128 | 16 | 4 | 1,936 | 9,616 | t − 16 / t − 8 |
| 128 | 128 | 32 | 5,520 | 9,616 | t − 2 / t − 1 (exact) |
| 512 | 16 | 4 | 3,472 | 34,192 | t − 16 / t − 8 |
| 512 | 128 | 32 | 17,808 | 34,192 | exact at 2^128 |
| 2048 | 12 | 3 | 7,568 | 132,496 | t − 22 / t − 11 |
| 2048 | 16 | 4 | 9,616 | 132,496 | t − 16 / t − 8 |
| 2048 | 128 | 32 | 66,960 | 132,496 | exact at 2^128 |

- **f = 128 is free.** It is an exact threshold at a 2^128 search, which is the level of S's own rank-4 lattice side (core-SVP about 100, MATZOV about 126). It halves S's ciphertext with no relaxation at all.
- **In the BFT reading** (privacy against f_c = ⌊(N−1)/3⌋, liveness with f_c absent) the ramp costs nothing. With the smallest field (9 bits at N = 256, 2.25 B per member, 2.0 KB ciphertext), privacy holds against 142 members, 57 more than f_c.
- **Against C1 v2's 74.4 KB constant ciphertext**, a wrap of 4 B per member is smaller up to N = 18,244; one of 32 B, up to N = 2,280.
- **Per slot, whole committee** (S's pair stream, N releases of 384 B, 10 transactions):

  | N | stream | releases | 10 ciphertexts | total | S as it stands |
  |---|---|---|---|---|---|
  | 128 | 0.79 MB | 49 KB | 19 KB | 0.85 MB | 0.93 MB |
  | 512 | 3.28 MB | 197 KB | 35 KB | 3.5 MB | 3.8 MB |
  | 2048 | 13.6 MB | 786 KB | 96 KB | 14.5 MB | 15.7 MB |

  At 1,000 transactions per slot and N = 256, the total falls from 19.5 MB to 4.2 MB. The stream is now the dominant term below about 650 transactions per slot. The compact wrap (slot identity) halves it.

### 3.4 Kill-checks, in order

1. **Does EF accept a ramp?**
   - The post defines "t can, t − 1 cannot". RPW gives "t can; t − 8 cannot for a 2^128 search; t − 16 cannot information-theoretically".
   - f = 128 restores exactness at 2^128 for 32 B per member.
   - This is a question to put to EF, not a cryptographic risk.
2. **S's batch key proof.** Inherited unchanged; it is still the first thing that could kill S in practice (silent-tibe §4.5).
3. **The projected hint.** Flooding is kept at S's width, so nothing is lost. Whether the Hint-MLWE bound can shrink when only f coefficients per member are published (and q drop a bit with it) is open and would only help.

### 3.5 What is new here

- Packed and ramp secret sharing are classical. 2026/2793 uses ramp sharing for weights in silent threshold cryptography, with O(log n)-bit shares per party.
- What I did not find stated:
  - with shared sender randomness, a member's wrap can be cut to just the coefficients its share needs;
  - this takes the linear "trivial" silent ciphertext below every published post-quantum constant-size threshold-IBE ciphertext, at every committee size EF considers.
- Weighted stake composes with it: by 2026/2793's compression, a party's share grows only to O(log n) symbols.

---

## 4. Idea 2: witness encryption to synchronous signatures (direction 2, and the hinTS question)

### 4.1 What hinTS does, read from the implementation

[READ `hints.rs`, `prover.rs`, `verifier.rs`, all lines]

- **Hint of party i** (`generate_hint`): about n + 2 group elements, so the universe holds O(n²):
  - [sk_i·L_i(τ)]₂;
  - for every j, [sk_i·L_i(τ)L_j(τ)/Z(τ)]₁, and for j = i the numerator L_i² − L_i;
  - [sk_i·(L_i(τ) − L_i(0))/τ]₁.
- **Universe setup** (`setup_universe`):
  - checks each hint with one pairing equation, e(pk_i, [L_i(τ)]₂) = e(g, [sk_i·L_i(τ)]₂);
  - sums the hints into [SK(τ)]₂;
  - pre-sums the q1 contributions per party;
  - commits to the weights W(X).
- **Aggregation** (`prove`):
  - takes a bitmap B with a dummy last party (bit 1, weight equal to minus the total), and the partial-sum polynomial ParSumW;
  - forms quotients for: the ParSumW recurrence; ParSumW at the last point; booleanity B² − B; the dummy bit;
  - computes the Q1 and Q2 commitments as **0/1 sums of hints** (`filter_and_add`), which is where the hints replace knowledge of sk;
  - opens everything with KZG at a Fiat–Shamir point r.
- **Verification** (`verify_proof`):
  - batched KZG checks by pairing;
  - the "secret part" e(B, SK) = e(Q1, Z)·e(Q2, X)·e(apk, h₀), which proves apk = Σ b_i·pk_i (up to the Lagrange scaling) without anyone knowing an sk;
  - four scalar checks at r;
  - BLS against apk.
- **GKPW 2024/263** turns this into encryption [READ §2.1–2.3]:
  - drop Fiat–Shamir;
  - replace booleanity, which is quadratic, by a degree check: deg B ≤ n − t gives at least t non-zero b_i, and BLS multisignature security tolerates arbitrary b_i;
  - add a dummy party so that B ≠ 0;
  - the result is 5 pairing equations, linear in 8 witness group elements, and witness encryption for such a system is Boneh–Franklin-shaped.

### 4.2 What a post-quantum version must replace, part by part

[INFERRED, from §4.1 and the sources in §1]

| hinTS / GKPW part | Role | Post-quantum status |
|---|---|---|
| BLS partial signatures, aggregated by sum | the release | **Exists.** Synchronous lattice signatures with linear verification: Boneh–Kim OTS → Squirrel, Chipmunk, Lemur → BCD 2026/2121. One message per slot fits EF exactly: one identity per slot. Aggregation needs small coefficients: bitmaps are fine, and weights must stay out of the keys, as in hinTS. |
| Aggregate key apk = Σ b_i·pk_i | key for the set | Fine for b_i ∈ {0, 1}. With GKPW's arbitrary b_i it breaks: the decryptor's witness Σ b_i·τ_i must be short. |
| Hints [sk_i·f(τ)] and KZG commitments to SK(X), B(X) | let the aggregator commit to sk-scaled polynomials without sk; succinct, with pairing verification | **The crux.** The lattice counterpart of "a CRS of secret-scaled powers" is a public trapdoor for a structured matrix: BASIS (Wee–Wu 2022/1515) and the trapdoor T* in BCD. The STE constructions of 2026/1716 and 2026/3379 sit on succinct or decomposed LWE (equivalent by 2026/1829). They have no concrete parameters, and earlier estimates give 0.37 MB per bit or worse (silent-tibe §1). |
| Weighted-threshold argument (ParSumW, booleanity) or the GKPW degree check | ≥ t signers | **For signatures:** any lattice or hash-based SNARK does it with no hints at all, because the aggregator holds the signatures (Dovetail; Lemur+ uses LaBRADOR). **For encryption:** a lattice witness must be a short B with ≥ t non-zeros that vanishes on the absentees — the open small-coefficient threshold-sharing problem (2026/1609 Remark 6.5). LiSTEn's bounded-integer reconstruction is one answer; silent-tibe's Γ layer is the ramp answer. |
| Linear, Fiat–Shamir-free verification | makes witness encryption possible | **Can a lattice SNARK play KZG's role? No, not for encryption.** LaBRADOR, Greyhound and FRI/STARK verifiers use Fiat–Shamir and norm checks. Witness encryption for them is general NP witness encryption (Praxis 2026/2971: 7.88 GiB). Only SIS-shaped relations ("short x with M·x = v", with M fixed at encryption) have a native dual-Regev witness encryption. Lemur+ trades exactly this away for its 56 KB signatures. |

**Conclusion of the map.** A post-quantum STE in hinTS's mould needs a synchronous signature with SIS-shaped verification, and either:
- (a) a BASIS-style CRS plus succinct LWE for an O(1) ciphertext, which is impractical today; or
- (b) per-member Shamir parts in place of the succinct threshold argument.

Route (b) is buildable, and it is §4.3.

### 4.3 The construction

**Setup** (one-time, party-independent). BCD's parameters:
- A with a trapdoor (erased after setup), and A[0], A[1];
- the slot matrices A_h = [A | A[0] + ĥ·A[1]];
- the public trapdoor T* for D_ℓ = [diag(A_1…A_ℓ) | stacked G_b] (2026/2121 eq. 8).

**Register** (silent, once per ℓ slots). Member i uses T* to sample cm_i^(1), cm_i^(2) jointly with openings at every slot. It publishes pk_i = (cm^(1), cm^(2)), plus a proof of short openings if rogue keys matter (§4.5).

**Encrypt to (h, id).**
- α_i = H(i, id, h), a short challenge.
- target_i = P·(cm_i^(1) + α_i·cm_i^(2)), where P drops the n_m rows that carry σ̂.
- Common part: c0 = (P·A_h)ᵀ·s + e. It depends only on the slot.
- Per member: v_i = ⟨target_i, s⟩ + y_i + ⌊q/2⌋·share_i, sliced as in RPW.

**Release.** Member i's BCD signature on (h, id): (σ_i, τ_i) = (x_h^(1), π_h^(1)) + α_i·(x_h^(2), π_h^(2)). The verification P·A_h·τ_i = target_i is public.

**Open.** v_i − ⟨τ_i, c0⟩ = −⟨τ_i, e⟩ + y_i + ⌊q/2⌋·share_i. Then collect t shares, as in S and RPW.

**What it gains over S.**
- No stream: one key per member per ℓ slots.
- The release is a signature, so it can also be the member's attestation on the block, if timing allowed (§4.6).
- Fork binding comes from the signature's challenge, as in S.

### 4.4 Sizes

[INFERRED, `swe_sync_sizes.py`, output in `out/swe_sync_sizes.md`]
- Parameters are BCD's (d = 128, q = 2^160, b = 2^40, the paper's γ′ = 5 and γ = 10). The module rank n = 28 is inferred because §8 does not state it; with it the single opening reproduces their Table 2 within about 15 %.
- c0 keeps log₂(‖τ‖) + 6 bits per coefficient.

| slots per key ℓ | release per member per identity | common ciphertext part | pk per member | CRS |
|---|---|---|---|---|
| 32 | 353 KB | 421 KB | 143 KB | 3.3·10^10 B |
| 1,024 | 369 KB | 438 KB | 143 KB | 3.4·10^13 B |
| 2^24 | 410 KB | 479 KB | 143 KB | 9.2·10^21 B (BCD use a two-level tree) |

- At N = 128 / 512 / 2048 with 4 B wraps, the ciphertext is 422 / 423 / 429 KB. Releases per slot are 45 / 181 / 723 MB, against S's 49 / 197 / 786 **KB**.
- The stream S pays (0.79 / 3.3 / 13.6 MB per slot) is smaller than what SWE-sync pays in releases. **Silence bought with SIS-regime keys costs more per slot than the LWE-regime stream it removes** (L2). The comparison flips only if a common-matrix synchronous key had a release near 1 KB.
- BCD cite an unpublished "homomorphic vector commitment with a short CRS", compressed with NTRU, as their main lead [READ 2026/2121 lines 182–190 and reference Unp26]. That is the one development that could change this verdict.

### 4.5 Assumption and kill-checks

- **Hiding needs LWE for P·A_h while T* is public.** T* yields, for a random short c, preimages under every A_i of the same syndrome −G_b·c.
  - The difference of two slots' preimages from one sample is a short kernel vector of [A | A[0] | A[1]] [INFERRED from eq. (8)].
  - A kernel vector of A_h itself needs an integer relation among the vectors Δ¹ − ĥ·Δ⁰ from many samples. That is a lattice problem in dimension about 2·w·d ≈ 30,000, with a relation norm about (s·d)^(wd/(N_s − wd)).
  - Binding in BCD (MSIS) does not cover this: the vectors found are longer than B_sis, but LWE at q = 2^160 is broken by much longer vectors.
  - **First kill-check:** estimate this relation lattice with the estimator at BCD's parameters, and at a smaller q tuned for encryption.
  - The assumption is in the succinct-LWE family (2026/1829), so the lattice STE literature carries the same risk.
- **Rogue keys and flooding** as in S. Corrupt members' signatures give hints ⟨τ_j, e⟩ on the sender's error, so y_i must flood at about √N·‖τ‖·σ_e. q = 2^160 has room for that.
- **Size.** Even if hiding holds, the release is three orders of magnitude above S's.

### 4.6 S read the same way, and the attestation question

- S is SWE over the Lyubashevsky–Micciancio / Boneh–Kim one-time signature: z = x + c·y verifies as u − Āᵀz short. The per-slot public key reaches the sender as a stream.
- Chipmunk and Lemur commit the same one-time keys in a homomorphic Merkle tree.
- Witness encryption over the Merkle path is linear in short witnesses (gadget decompositions), and **its matrix is common to all members: only the root differs.** So members' parts stay small.
  - But the common part grows with depth × node dimension × log q: about 0.8 MB at 2^20 slots [INFERRED, rough].
  - The tree compresses keys at rest. It does not compress what the sender needs.
- Could the release be the validator's attestation itself? No, for a reason of timing. The attestation on B[n] is made in slot n, before etx_seen is fixed, which is too early. The attestation in slot n + 1 signs B[n+1], whose hash is unknown when the sender encrypts. The release has to be a separate signature on hash(B[n]) in slot n + 1. It can ride in the attestation message, but it is not the attestation.

---

## 5. The other directions, briefly

1. **Non-interactive DKG as "silent enough".**
   - The best lattice PVSS found is 2026/813: 1,100 KB per dealing at 256 receivers and 4.4 MB at 1,024, dealing in 0.67 s, for one field element [READ tables].
   - At N = 256 a full NI-DKG is about 280 MB once per rotation. Sharing an MLWE secret instead of a field element multiplies that by the number of field elements it takes [INFERRED].
   - It meets EF's wording (one broadcast per member) but not its intent (cheap rotation). It solves only the long-term key: per-identity randomness is still Barrier B.
   - tprf-ibe finds that the threshold-PRF fix fails at the first release, and that its working synchronous variant costs a second round after the decision.
   - A DKG'd stream of bounded linear columns costs N² × the S stream. A single slot at N = 256 is 0.2 GB [INFERRED].
   - Not recommended.
2. **Silent threshold signatures → IBE.** §4.
3. **Registration-based encryption.**
   - The curator's aggregation is public, so a chain can do it. But RBE has no master secret to threshold, and lattice RBE ciphertexts are 148 KB to 221 MB for one recipient.
   - RBE would shrink what the sender downloads, not the ciphertext.
   - Not pursued.
4. **Encrypting to a statement the committee will make.**
   - The cheapest post-quantum witness encryption for "t signatures on id" is dual-Regev SWE over SIS-shaped one-time or synchronous signatures. That is S (one-time keys) and SWE-sync (ℓ-time keys).
   - Witness encryption to a Dovetail or LaBRADOR certificate is general NP witness encryption (Praxis: 7.88 GiB).
   - 2026/2273 builds slashable secrecy over Ethereum finality but leaves its witness KEM uninstantiated.
5. **Relax one constraint minimally.**
   - Exact threshold → ramp of 8–16 members: RPW (§3).
   - Block hash → slot: the compact wrap, half the stream.
   - Ciphertext O(√N): not needed. With RPW the O(N) term is 2–4 B per member, below any sub-committee structure's overhead.

## 6. Open problems

1. EF's view on a ramp of t − 8 (computational) or t − 16 (information-theoretic); or take f = 128 for an exact threshold at 32 B per member.
2. The batch key proof of S, now the first open item for RPW too.
3. A Hint-MLWE statement for projected hints, which could lower q (and the stream) a little.
4. The integer-relation estimate for LWE on A_h given BCD's T* (§4.5).
5. A common-matrix synchronous key with a release near 1 KB: NTRU-BASIS (BCD's Unp26), or a module-NTRU version of 2026/2121 §4. The only route I see to removing the stream without paying more in releases.
6. L1–L4 written as statements with proofs.

## 7. Not read, not done

- Read as abstracts only: 2026/1161, 2026/1716, 2026/3379, 2025/901, 2025/1364, 2026/2273. Read by title only: 2026/1829 and 2022/1515 (Wee–Wu BASIS). I relied on BCD's description of BASIS.
- Not read: the proofs in 2026/2121 §5–7 (security of the signature and the threshold scheme); GKPW §5 (the construction) and its generic-group proof.
- Not done:
  - any estimator run (the SWE-sync sizes reuse BCD's parameter choices and an inferred rank);
  - a toy of the T* relation attack;
  - the re-encryption check in `rpw.py` (inherited from S, not implemented there either).
- `rpw.py` uses floating-point Gaussians and is not constant time.

## Files

- `rpw.py`: reference model of RPW at the real ring and modulus: packed Shamir over GF(2^16), sliced wraps, rank checks.
- `rpw_params.py`: size tables against S, C1 v2 and A; per-slot totals; the BFT reading.
- `swe_sync_sizes.py`: crude sizes of SWE over the 2026/2121 signature.
- `out/`: outputs of the runs above.
