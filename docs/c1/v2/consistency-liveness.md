# C1 v2 — ciphertext consistency, and release when Prep is not synchronous (A7, A8)

Companion to `spec.md`, `theorem.md` and `IMPLEMENTATION_NOTES.md`, for the code in `crates/pqtr-c1`.
Tags: [READ] source and location; [RAN] command and result; [INFERRED] our own reasoning. Every theorem, lemma and proposition below is [INFERRED] and carries its proof; the tags inside a proof mark the steps that rest on reading or running.
Code references name the function first. Line numbers are those of the working tree of 2026-12-22, 03:55 (HEAD `74fa155` with uncommitted edits to `dealing.rs`, `validator.rs`, `params.rs`, `sim.rs`, `v3s.rs`); they move, the function names do not.

**Status, 2026-12-22, later (rules lane; §2.7.1 and §2.11 have the detail).** Rules 1 to 8 are implemented in `crates/pqtr-c1` at `b87366f` (`chain.rs`, `validator.rs`), with the two checks in `KeyValid` that Part 1 asks for (§1.6 (b), §1.8). Run on the crate as tests: the A7 schedule and A8 of §2.4 and §2.5, which now end with every honest validator holding one key, the one recorded on chain; the schedule of Proposition LV; a run that starts with the three failures at once under a random schedule and then stabilises. §2.7.1 says where the code differs from the text of the rules; none of the differences changes a statement of §2.8 or §2.9, and three of them are things the proofs should say (Lemma R1's T_rel, the keys held before `Done`, the erasure at `Done`). The release path has one step the proofs of §2.3 do not mention: ζ is sent only for a w that n − f validators echoed (`spec.md` §8); where Part 2 says "W-certificate, then ζ" read "W-certificate, echo, then ζ", and T_rel of Lemma R1 gains one ρ + 2Δ for it. §2.3 to §2.5 describe the code before the rules (pool of height h is pool h, one pool per height): they are the record of what failed, and their line references are to that code.

Part 1 is about `ibe.rs`. Part 2 proves what the code does under a synchronous Prep session, gives the schedules under which it does not release, and states rules that restore release.

## 0. The two answers

**1. What can two holders of valid keys for one identity disagree on, for a ciphertext made by an adversary?**

- Never on two different plaintexts, and never on "plaintext against AEAD error": if neither holder gets `FoReencryptionMismatch`, the two outputs are equal, except with probability at most (Q_G + 2)²/2 · μ, where μ ≥ 2^-512 is the largest probability of one value of u0 over the 64 bytes of coins (Theorem K1). This holds for any two keys that pass `KeyValid`, chosen by an adversary who holds the master trapdoor. It uses no property of the AEAD beyond determinism.
- They can disagree in exactly one way: one holder gets `FoReencryptionMismatch` and the other gets what the AEAD returns (a plaintext or an AEAD error). This happens exactly when the KEM part is the encapsulation of some seed s under the coins derived from s, and exactly one of the two keys decodes it to s (Theorem K2).
- The probability of that disagreement depends on who can make the keys (§1.6, §1.7):
  - the two holders hold the same key: 0. Under |C| ≤ f the protocol gives every combiner the same key, and a second valid key is a short nonzero vector in the kernel of F_id. That no such vector can be found is an assumption (2KEY, §1.7), not a result of this file or of `theorem.md`;
  - the keys were fixed before the adversary queried G_fo on the ciphertext's seed: at most Q_G · N · δ, N the number of keys per identity and δ the largest per-seed decoding failure probability among those keys;
  - the adversary can make `KeyValid` keys of its choice (any f+1 colluders can): about 1, with one explicit key (Proposition K3 (b)).
- So of v1's Proposition 1, which `spec.md` §10 cites, part 1 (no two plaintexts) carries over with a different bound, and part 2 (subset agreement) carries over as determinism of Comb. Neither part says that different valid keys agree on accept or reject, and that statement is false against a holder of the trapdoor. The per-seed failure probability "over the worst key that passes `KeyValid`" is about 1; it is not the quantity `params.md` §1 item 7 budgets (§1.8).

**2. Is release of a decided height guaranteed?**

| | Prep session of π(h) synchronous (Definition 2.2) | partial synchrony, session not synchronous |
|---|---|---|
| A7 (an honest validator without a share of a qualified dealer) | cannot occur; h is released (Lemma U, Theorem R0) | **not released**, for good: schedule of §2.4, [RAN]. The corrupt validators can also obtain the key alone |
| A8 (no pool for h) | cannot occur (Lemma U) | **not released**, for good: schedule of §2.5, [RAN] |

`spec.md` states no synchrony assumption for Prep; it states release conditionally on the session's rounds having been synchronous (§2.1). Under partial synchrony, with a session that ran before GST or with rounds shorter than delivery plus inclusion, both cases occur and neither heals after GST in the code as built.

The rules of §2.7 restore release for every decided height under partial synchrony (Theorem R, §2.9): Prep sessions are numbered and not tied to heights; a pool's record is final when its session closes and never changes; the chain assigns ready pools to decided heights, first come first served; a height whose release is not recorded on chain within T blocks is given another pool. Lemma P and Lemma S hold unchanged for every schedule, a pool's masks are fixed before any ω exists, no pool index ever has two qualified sets, and at most Q pools are ever released under one master key because the chain makes at most Q assignments, a number every validator reads from the decided blocks (§2.8). `PoolRecord` and the fields ω signs do not change.

A third way to lose a release, which is neither A7 nor A8, appears in the proof of Theorem R0: a validator more than one height behind drops the ω and ζ it receives, and nothing retransmits them (§2.3, condition (D); §2.4, Proposition LV).

---

# Part 1. The re-encryption check

## 1.1 What `Dec` computes

Notation, for a fixed master key with digest dig = `mpk.digest` and the deployment's bound B_z = `Setup::b_z()`:

- G(id, s) := `fo_expand(dig, id, s)` = SHAKE256("c1v2/fo" ‖ dig ‖ len(id) ‖ id ‖ s), 96 bytes, split as (K, c) with K of 32 bytes and coins c of 64 bytes [READ `ibe.rs` `fo_expand`, l.179-196; `pqtr-core/src/lib.rs` `shake256`, l.33-39: the parts are concatenated; dig and s have fixed length and id is length-prefixed, so the input determines (dig, id, s)].
- E_id(s; c) := `kem_encrypt(ring, mpk, h_id, s, c)`, the packed (u0, u1, u2, v): (r, e0, e1, e2, e′) := `sample_enc_randomness(c)`, a SHAKE256 stream keyed by ("c1v2/enc-coins", c) fed to the width-σ_r sampler; u0 = a·r + e0; u1 = ⌊b·r + e1⌉_{ν_u1}; u2 = ⌊h_id·r + e2⌉_{ν_u2}; v = ⌊t·r + e′ + Encode(s)⌉_{ν_v} on 256 coefficients [READ `ibe.rs` l.216-253]. It is a deterministic function of (mpk, id, s, c).
- D(z, k) := the 256 bits decoded from KEM bytes k with key z: bit i is 1 iff |centred(2^{ν_v}·v_i − (u0·z1 + û1·c0 + û2·z3)_i + bias(z)_i)| > ⌊q/4⌋, where û is the lift and bias(z) = `rounding_bias` [READ `ibe.rs` `kem_decaps_raw` l.325-347, `decrypt_with` l.400-405]. D is undefined (⊥_fmt) iff `unpack_kem(k)` fails, which depends on k alone [READ `ibe.rs` l.304-322, 328].

`decrypt_with(…, id, z, ct, aad, fo_check = true)` [READ `ibe.rs` l.388-416; `decrypt` l.418-428 always passes `true`]:

1. `key_valid(mpk, B_z, id, z)`, else `KeyEquation`, `KeyNorm` or `MalformedKey`.
2. If D(z, ct.kem) = ⊥_fmt: `MalformedCiphertext`.
3. s := D(z, ct.kem); (K, c) := G(id, s).
4. If E_id(s; c) ≠ ct.kem: `FoReencryptionMismatch`.
5. Return `body::open(K, ad, ct.body)` with ad = H("c1v2/aead-ad", dig, id, ct.kem, aad): `Ok(M)`, `AeadOpenFailed(KeyCommitment)` or `AeadOpenFailed(Authentication)` [READ `pqtr-core/src/body.rs` l.36-47].

**Lemma K0 (determinism).** For fixed (mpk, B_z, id, ct, aad) and a fixed oracle, `Dec` is a function of z; for z that passes `KeyValid` it is a function of D(z, ct.kem) alone.
*Proof.* Steps 3 to 5 use z only through s. Step 2 does not use z. ∎

`KeyValid` is the same predicate wherever a key comes from: Comb ends with `ibe::key_valid` [READ `release.rs` `combine` l.479], a posted key is rebuilt by `IdentityKey::from_posted_bytes` and checked by the same call [READ `release.rs` `PostedKey::verify` l.497-501], and `Dec` runs it again. It checks F_id·z = t and ‖z‖₂ ≤ B_z on the four blocks together, and nothing else [READ `ibe.rs` l.154-177].

## 1.2 The game

**G-CONS-v2.** The DKG is run; the adversary A receives mpk and any auxiliary input, which may be all long-term shares, that is the trapdoor (s′, s) with b = β − (a·s + s′), and any number of valid keys. A has oracle access to G and makes at most Q_G queries. A outputs (id, ct, aad, z, z′) with `KeyValid(mpk, id, z)` = `KeyValid(mpk, id, z′)` = 1. Let o := Dec(z, id, ct, aad) and o′ := Dec(z′, id, ct, aad), as values of `Result<Vec<u8>, C1Error>`.

- A wins **CONF** if o = `Ok(M)`, o′ = `Ok(M′)`, M ≠ M′.
- A wins **SPLIT** if o ≠ o′. CONF is a case of SPLIT.

A chooses the keys: any z that passes `KeyValid` is allowed. This is the right game for the code because a combiner's key and a posted key are accepted on `KeyValid` alone (§1.1), so a holder cannot tell a key the protocol made from any other vector that passes. What A is able to output is a separate question (§1.7). Both holders use the same id bytes, the same aad and the same B_z; a different aad changes ad and is outside the game.

G is modelled as a random oracle. The coin expansion (the SHAKE256 stream keyed by "c1v2/enc-coins") is a fixed function in Theorems K1 and K2; Lemma Kμ says what modelling it too as a random oracle adds. The two uses of SHAKE256 have disjoint inputs: `ShakeRng::from_parts` length-prefixes each part, so its input starts with the 8 bytes of le64(14), and G's input starts with "c1v2/fo" [READ `gauss.rs` `ShakeRng::from_parts` l.40-54].

## 1.3 Two quantities

**μ (guessing probability of u0).** u0(c) := a·r(c) + e0(c) for coins c. μ := max_x Pr_{c ← {0,1}^512}[u0(c) = x]. It depends on a only.

**Lemma Kμ.**
1. μ ≥ 2^-512, whatever the sampler.
2. Let p_max be the largest probability of one value under the code's sampler at width σ_r. For the ideal sampler at σ_r = 1 (standard deviation; `theorem.md` §0), p_max = 1/Σ_k exp(−k²/2) = 0.39894, and for independent ideal samples Pr[u0 = x] ≤ p_max^d = 2^-5430 for every a and x.
3. If the coin expansion is also a random oracle, then μ = 2^-512 except with probability at most 2^1023 · p_max^d < 2^-4400 over that oracle.
4. Without that model, μ = 2^-512 · N_max, where N_max is the largest number of coin strings with one value of u0. N_max is a property of SHAKE256 on this domain; it was not computed.

*Proof.* (1) There are 2^512 coin strings. (2) For fixed r the map e0 ↦ a·r + e0 mod q is injective on vectors with coefficients in (−q/2, q/2), and the sampler's outputs are below 14.2·σ_r in absolute value [READ `gauss.rs` header, l.3-5]. So Pr[u0 = x] = Σ_r Pr[r]·Pr[e0 = x − a·r] ≤ max_e Pr[e0 = e] = p_max^d. The code's table sampler has 192-bit thresholds, so its p_max is within 2^-192 of the ideal one. (3) With a random-oracle stream, distinct coin strings give independent samples; two fixed strings collide on u0 with probability at most p_max^d by (2), and there are fewer than 2^1023 pairs. With no collision every value of u0 has one preimage. (4) is the definition. ∎

**δ (decoding failure of one key).** For id and a key z valid for id:
δ(id, z) := max_s Pr_{c ← {0,1}^512}[D(z, E_id(s; c)) ≠ s].

The noise behind it. For k = E_id(s; c) and a key with F_id·z = t, the value decoded at coefficient i is centred(N_i + s_i·⌊q/2⌋) with

  N = r·z_full0 − e0·z1 − e1·c0 − e2·z3 + e′ + δ_v − (δ_1·c0 − ½·𝟙·c0) − (δ_2·z3 − ½·𝟙·z3) + ρ,

where δ_1, δ_2, δ_v are the rounding errors (lift minus value) of u1, u2, v, with |δ_j| ≤ 2^{ν_j − 1}, and ρ is the rounding of the bias, below 1 in absolute value [INFERRED from `kem_encrypt`, `kem_decaps_raw` and `rounding_bias`: substitute u0, û1 = b·r + e1 + δ_1, û2 = h_id·r + e2 + δ_2, lift(v) = t·r + e′ + Encode(s) + δ_v, and use t − a·z1 − b·c0 − h_id·z3 = z_full0, which is `KeyValid`'s equation]. Decoding is correct when ‖N‖∞ < q/4 − 1 on the 256 coefficients. By Cauchy–Schwarz the first four terms are at most ‖(r, e0, e1, e2)‖₂·‖z‖₂ in every coefficient, and for a suitable z of that norm they reach it.

## 1.4 Theorem K1 (no two outcomes past the check)

**Theorem K1.** For every A in G-CONS-v2,

  Pr[ o ≠ o′ and neither is `FoReencryptionMismatch` ] ≤ ε_coll := C(Q_G + 2, 2) · μ.

In particular Pr[CONF] ≤ ε_coll. The statement holds for A holding the trapdoor, for keys of A's choice, and for any deterministic `body::open`.

*Proof.* Let both keys be valid and o ≠ o′, neither `FoReencryptionMismatch`. Step 2 does not depend on the key, so if one output is `MalformedCiphertext` both are; hence both runs reach step 3. Let s := D(z, ct.kem), s′ := D(z′, ct.kem). If s = s′ then o = o′ by Lemma K0; so s ≠ s′. Both runs pass step 4: E_id(s; G(id, s).c) = ct.kem = E_id(s′; G(id, s′).c). So two distinct seeds, with the same (dig, id), have equal encapsulations under their derived coins; call this event Coll, taken over the seeds queried by A and the at most two seeds queried by the two runs of `Dec`.

Bound on Coll. Order the at most Q_G + 2 queries. A query (dig, id, s) not made before returns coins uniform and independent of everything earlier. For an earlier query (dig, id, s₁) with coins c₁, equality of the encapsulations requires u0(c) = u0(c₁), which has probability at most μ. A union bound over the pairs gives C(Q_G + 2, 2)·μ. ∎

Remarks.
- With Lemma Kμ (3), ε_coll ≈ (Q_G + 2)²·2^-513: 2^-257 at Q_G = 2^128.
- v1's Proposition 1 writes this term as Q²·2^-2048 from the min-entropy of (r, e0) [READ `docs/c1/proof_and_attacks.md` §1.4]. For the code that figure is not available: the coins are 64 bytes [READ `ibe.rs` l.192], so no bound on two seeds colliding can be below 2^-512 per pair, and the min-entropy of the ideal Gaussian enters only through Lemma Kμ (3).
- The key commitment of the body cipher is not used. A CONF needs two seeds with one encapsulation, and that is already excluded; whether the body would then open under both keys does not matter. The brief's "two seeds encrypt to the same KEM bytes *or* the AEAD is not key-committing" is therefore an "and", and only the first conjunct is needed for the bound.

## 1.5 Theorem K2 (the one way to disagree)

**Theorem K2.** In G-CONS-v2, if o ≠ o′ then D(z, ct.kem) ≠ D(z′, ct.kem), and at least one of the two decoded seeds s satisfies E_id(s; G(id, s).c) = ct.kem. If Coll does not occur, exactly one does: for that key the output is the AEAD's result, for the other it is `FoReencryptionMismatch`. Conversely, for any (id, s, aad, M), any z with D(z, E_id(s; G(id,s).c)) = s and any z′ with D(z′, E_id(s; G(id,s).c)) ≠ s, both valid, the honest ciphertext of M under seed s gives o = `Ok(M)` and, unless Coll, o′ = `FoReencryptionMismatch`.

Consequently

  Pr[SPLIT] ≤ ε_coll + 2μ + Pr[DF],

where DF is the event: A's output contains a seed s that A queried at (dig, id, s), with ct.kem = E_id(s; G(id, s).c), and a valid key z′ for id with D(z′, ct.kem) ≠ s.

*Proof.* As in Theorem K1, both runs reach step 3, and s = s′ would give o = o′. If both runs fail step 4, o = o′ = `FoReencryptionMismatch`. So one passes; both passing is Coll. The converse is the definition of `encrypt_with_seed` [READ `ibe.rs` l.287-302] and of steps 3 to 5.

For the inequality: let s be the seed whose run passes step 4. If A never queried (dig, id, s), the coins of s are drawn after ct is fixed, and E_id(s; c) = ct.kem requires u0(c) to equal the u0 in ct.kem: probability at most μ, for each of the two keys. Otherwise A queried s, ct.kem is its encapsulation, and the other key decodes it to another seed: DF. ∎

So a SPLIT is a decryption failure of one valid key on an honestly formed encapsulation whose seed the sender chose. Everything else about consistency is in the size of Pr[DF].

## 1.6 Proposition K3 (what bounds DF, and what does not)

**(a) Keys fixed before the seed is queried.** Let A = (A₁, A₂): A₁ outputs a list L of pairs (id, z), each valid, and a state; A₂ continues from the state and outputs (id, ct, aad, z, z′) with (id, z), (id, z′) ∈ L. Let N := max_id |{z : (id, z) ∈ L}|, δ_L := max_{(id,z) ∈ L} δ(id, z), and Q₂ the number of G queries of A₂ on inputs A₁ did not query. Then

  Pr[DF on a seed first queried by A₂] ≤ Q₂ · N · E[δ_L].

*Proof.* A query (dig, id, s) first made by A₂ returns coins independent of L. For each of the at most N keys z of L for id, Pr[D(z, E_id(s; c)) ≠ s] ≤ δ(id, z) by definition. Union bound over queries and keys. ∎

Seeds queried by A₁, before the keys are fixed, are not covered: the keys may depend on their coins. This is the form "Q_G times a per-seed failure probability", and it is true exactly for keys that do not depend on the oracle's answer for the seed.

**(b) The worst key that passes `KeyValid`.** sup_z δ(id, z) over valid z is about 1. A key that realises it, for an adversary who holds (s′, s) and any valid key z for id:

- For integers x, y with β·x ≡ y (mod q), let κ := (x·s′ − y, x·s, x, 0) (x and y as constant polynomials). Then F_id·κ = x·s′ − y + a·x·s + (β − a·s − s′)·x = β·x − y ≡ 0, so z^bad := z + κ satisfies F_id·z^bad = t [INFERRED; b = β − (a·s + s′) is READ `ibe.rs` l.430-432 and spec §2].
- P-R4096: q = 2^61 − 139263, β = 2^49 [READ `params.rs` `P_R4096`]. Take x = 2^30 = 2^12·2^18, y = 139263·2^18 ≈ 2^35.1. ‖κ‖₂ ≤ |x|·‖(s′, s)‖₂ + |y| + |x|. The trapdoor is a sum of at most n dealings, each of norm at most 11.05·σ_s,deal·√(2d) by Corollary D [READ `theorem.md` §2], so ‖(s′, s)‖₂ ≤ 100·11.05·6.33·90.5 < 2^19.3 and ‖κ‖₂ < 2^49.4. An honest key has ‖z‖₂ ≈ ‖c1‖₂ ≈ (β/√12)·√d = 2^53.2, and B_z = 2^54.3 [INFERRED arithmetic from `Setup::b_z`, `params.rs` l.366-376]. So ‖z^bad‖₂ < B_z and z^bad passes `KeyValid`.
- Decoding. c0^bad = c0 + x. By the formula of §1.3, N(z^bad) − N(z) = −x·(δ_1 − ½·𝟙) + r·(x·s′ − y) − e0·x·s − e1·x. δ_1 has integer coefficients in (−2^32, 2^32] (ν_u1 = 33), so x·δ_{1,i} ranges over a progression of step 2^30 that covers four periods of q. Whatever the other terms of coefficient i are, about half of the values of x·δ_{1,i} put it on the wrong side of q/4. If the dropped bits of u1 are treated as uniform, each of the 256 coefficients decodes wrongly with probability about ½, and Pr[D(z^bad, E_id(s; c)) = s] ≈ 2^-256 for every seed. A knows c and can check the outcome for its own seed, and x is free (any multiple of 2^12 from 2^28 up gives a full period).

- Checked on a model [RAN: a Python transcription of `kem_encrypt`, `kem_decaps_raw`, `rounding_bias`, `decomp_beta`, `bit_drop` and `key_valid` at degree 256 with the modulus and widths of P-R4096 (the shape of `TOY_D256`), a trapdoor of 100 honest dealings and a key made as `extract_with_trapdoor` makes one; the script is not in the repository]: z and z^bad both satisfy the key equation and have norm 2^51.30 against B_z = 2^52.32; ‖κ‖₂ = 2^40.4; over 20 encapsulations z decodes all of them and z^bad none, with 120 to 151 of the 256 bits wrong. The Rust code was not run on z^bad.

So A holding the trapdoor wins SPLIT with probability about 1 with a single G query: z accepts the honest ciphertext of seed s, z^bad returns `FoReencryptionMismatch`. The reason is that `KeyValid` bounds only the total Euclidean norm; a key of the protocol has ‖c0‖∞ ≤ M = 2^11, and nothing checks that. A posted key can carry such a c0: `pack_centered` chooses its own width [READ `pack.rs` l.71-87].

Without the trapdoor, the first three coordinates of κ are a nonzero vector of norm below 2^50 in the kernel of [1 | a | b]: finding one is an MSIS problem. The key z^bad exists whoever can or cannot compute it.

**(c) Keys of the protocol's form, chosen after the coins.** Checking ‖c0‖∞ ≤ M in `KeyValid` removes (b) but does not bound sup δ over keys chosen after the coins are known. If the f corrupt dealers of a pool know (r, e0) of the encapsulation when they deal, they can set their masks to λ·(r̄·X^i, −ē0·X^i), with x̄(X) := x(X^{-1}), so that coefficient i of r·z_full0 − e0·z1 gains

  A_align = f·γ·σ_p,deal·√(2d)·‖(r, e0)‖₂ ≈ f·γ·σ_p,deal·2d·σ_r,

where γ is the slack of an accepted dealing. The tail bound of `params.md` §1 item 7 gives the same dealers τ·σ_r·f·γ·σ_p,deal·√(2d) with τ = √(2·ln(2^128·d)) = 13.93: the aligned value is larger by √(2d)/τ = 6.5, or 2.7 bits. With the tree's parameters [INFERRED arithmetic; q/4 = 2^59 and 2^60]:

| slack γ | 4.75 (measured, no retries) | 8.5 (2^128 tries, χ² model) | 11.05 (Corollary D) | 12.6 (γ_dec) |
|---|---|---|---|---|
| A_align/(q/4), P-R4096, f = 33 | 0.32 | 0.57 | 0.74 | 0.84 |
| A_align/(q/4), P-R4096-N2000, f = 666 | 0.45 | 0.80 | 1.04 | 1.19 |

The rest of the noise needs about 0.31·(q/4) at 2^-128 in both profiles (2^{ν_v − 1} for δ_v, and τ·σ_r·‖c1‖₂). So a 2^-128 bound against dealers who know the coins needs A_align < 0.69·(q/4): slack below about 10.3 at P-R4096 and about 7.3 at P-R4096-N2000, while the slack proved for an accepted dealing is 11.05. At the slack measured to be reachable the bound holds; at the proved slack it is not available, and at n = 2000 the aligned term alone exceeds q/4.

What this needs: the dealers know (mpk, id, s) before they deal, so the identity must be predictable then (slot-bound identities; or content identities whose outcome is known or one of few). What it gives with one key per identity: the released key rejects a ciphertext that its sender made to be rejected, which the sender could have had by sending garbage. It becomes a SPLIT only where a second valid key exists.

## 1.7 Who can hold two different valid keys

Theorem K2 needs two different keys. Three regimes:

1. **|C| ≤ f, the protocol as built.** Every W-certificate of h gives the same w_h, the decoded (z1, z3) is the dealt polynomial at 0, c0 = Decomp₀(t − w_h) and the first block is completed from the key equation, so every combiner and every subset of releasers gets the same bytes [READ `theorem.md` §7 items 2-3; `release.rs` `combine` l.474-478; RAN by the implementer `c1v2_releaser_oblivious_and_subset_agreement`]. If z′ ≠ z̄ is another valid key for id_h, then Δ := z̄ − z′ is nonzero, F_id·Δ ≡ 0 and ‖Δ‖₂ ≤ 2·B_z < q [2·B_z < q: READ `theorem.md` §7 proof].
   **Assumption 2KEY.** No efficient adversary that plays G-ID-CPA-R with |C| ≤ f outputs an identity and two different vectors that both pass `KeyValid` for it.
   Under 2KEY all holders hold z̄, and Pr[SPLIT] ≤ Adv^2KEY by Lemma K0. We have no reduction of 2KEY to an assumption of `theorem.md`. For a decided identity: the released identities are the ones whose block h_id the secrecy proof trapdoors (Hyb3), so the simulator itself knows short vectors of Λ⊥([1 | h_id]), and multiplying a kernel vector of F_id by the NTRU secret to move it to [1 | a | b] loses the shortness. For an identity that was not decided: Theorem 1 is about indistinguishability of ciphertexts, and a vector that passes `KeyValid` need not decode them (Proposition K3 (b)), so a valid key in A's output does not by itself contradict Theorem 1. 2KEY is the SIS-type problem for [1 | a | b | h_id] at norm 2·B_z (inhomogeneous, with target t, when no key was released; homogeneous with one preimage of t given, when one was); it stays an assumption.
2. **f+1 colluders.** They hold the trapdoor and make any number of valid keys for any identity, among them z^bad. CONF is still bounded by Theorem K1; SPLIT is not.
3. **A posted key.** `PostedKey::verify` accepts on `KeyValid`. A posted key that differs from the combined one is a second valid key, so it falls under regime 1 or 2.

With the retry rule of Part 2 a height can be given a second pool, and then two keys of the protocol's form exist for one identity. They fall under Proposition K3 (a) with N the number of attempts, for seeds queried after the pools were dealt, and under (c) otherwise.

A rule that removes SPLIT in every regime: decryptors take the key of an identity from one agreed place, for example the first valid key recorded on chain (Rule 5 of §2.7). `Dec` is then a function of the chain and the ciphertext. Without such a rule the property a deployment can state is Theorem K1, plus Theorem K2 under 2KEY.

## 1.8 Against `spec.md` §10, `theorem.md` §7 and `params.md` §1 item 7

- `spec.md` §10: "G-CONS: v1 Proposition 1 carries over (the FO check plus min-entropy of u0)." Part 1 of that proposition carries over as Theorem K1, with ε_coll in place of Q²·2^-2048; the min-entropy of u0 is capped by the 512 bits of coins. Part 2 (subset agreement) is about one key and carries over as determinism of Comb under Theorem 3. v1's G-CONS never claimed agreement on accept or reject across different valid keys [READ `docs/c1/definitions_and_games.md` §3.3], and the v2 code does not have it against the adversary v1's game allows (all key shares).
- `params.md` §1 item 7 budgets the failure probability, over the coins and over the honest dealers' randomness (which makes c1 uniform; item 7 uses the mean square β²/12 per coefficient, not the worst case β²/4), of a key of the protocol's form whose corrupt masks have norm at most f·γ·σ_p,deal·√d per block **and do not depend on the coins**. It is not sup δ over keys that pass `KeyValid` (which is about 1, (b)), and not sup δ over protocol-form keys chosen after the coins ((c)).
- `theorem.md` §7, proof of item 3: "δ_dec for the worst keys within this bound is in `params.md` §1 item 7." Read with "this bound" as B_z that is not so; the statement that holds is item 3 itself, for ciphertexts whose coins are independent of the dealings.
- The quantity each bound needs: Theorem K1 needs μ. Proposition K3 (a) needs δ_L for the keys actually in the holders' hands, fixed before the seed is queried; for keys of the protocol with honest timing that is item 7's δ_dec at γ_dec. No bound in terms of B_z alone exists.

---

# Part 2. Release when Prep is not synchronous

## 2.1 The timing models `spec.md` states

- **DKG.** Synchronous: "once per epoch, synchronous (ENP24's model)" [READ spec §3 table]; "under the DKG's synchrony all 2f+1 honest vk_i arrive" [READ spec §4 step 5]; Theorem 3 assumes it [READ `theorem.md` §7]. Not examined here. (The DKG has the analogue of A7: `dkg_round4` returns `MissingShare` at a validator that lacks a qualified dealer's share [READ `validator.rs` l.476-480]. Under the stated synchrony it does not arise, by the argument of Lemma U.)
- **After the decision.** Partial synchrony: consensus and the post-decision messages; "all 2f+1 honest PreMsgs eventually arrive (partial synchrony, after GST)" [READ spec §7; `theorem.md` §7].
- **Prep.** No assumption is stated. spec §3 says "ahead of time (window of W heights)" and that the qualified set is recorded on chain; spec §4 step 2 says the session "closes at a fixed point of the chain". Secrecy is claimed for every schedule (spec §5 step 3). Release is claimed conditionally: the session "closed with ≥ f+1 qualified dealers (true if its rounds ran after GST)" and every honest validator holds every qualified share, which "holds if each honest validator's `Missing` complaints and their answers made the session" [READ spec §6, "What release of height h depends on in time"]. Neither W nor the length of a round is given [READ `IMPLEMENTATION_NOTES.md` §2.3: "The spec should state the window"].

So there are two models to answer under:

- **(SS) synchronous session**, Definition 2.2: the hypothesis of the conditional claims. Under it both cases are refuted as failures: release is guaranteed (§2.3).
- **(PS) partial synchrony for everything, Prep included**: an unknown time GST and a known Δ; every message between honest validators sent at time τ arrives by max(τ, GST) + Δ; before GST the adversary orders deliveries freely, and the chain may advance meanwhile. Under it both cases are real and permanent (§2.4, §2.5), and the rules of §2.7 are proved against it (§2.9).

The crate has no chain: a `Block` is a height and a payload [READ `consensus.rs` l.16-19], and which headers, complaints and answers are "in the transcript" is decided by the caller of `Validator::deal_round*`, `deal_settle` and `prep_finish`, in the tests by `Sim::run_dealing` [READ `sim.rs` l.318-553]. "For the code as built" therefore means: for every sequence of those calls that the model allows.

## 2.2 The property, and a synchronous session

**REL(h).** If an honest validator decides h, then eventually every honest validator that combines holds a key z̄ with `KeyValid(mpk, id_h, z̄)` (`heights[h].key`), and all hold the same one. The messages involved: the Prep transcript of the pool of h (headers, complaints, answers) and its private envelopes; the votes that decide h; PreMsg(h); RelMsg(h).

**Definition (transcript).** A session's transcript is T = (H, C, A): at most one header per dealer, the complaints, the answers. All honest validators settle on the same T (in a deployment it is on chain).

**Definition 2.2 (synchronous session).** A Prep session with transcript T is synchronous if:
- (S1) the header of every honest committee member is in H, and every honest validator runs round 2 on it with the envelope addressed to it;
- (S2) every honest validator runs round 2 on every header of H with whatever envelope has reached it, and every complaint it produces, in round 2 or in round 4, is in C;
- (S3) every honest dealer runs round 3 on all `Missing` complaints of C against it, and its answers are in A;
- (S4) every honest validator runs round 4 on every answer of A addressed to it, then settles every dealer of H on (C, A) and calls `prep_finish`.

On a chain this is what rounds give when each round lasts longer than delivery plus inclusion and the whole session runs after GST.

## 2.3 The code as built, under a synchronous session

**Lemma U (a synchronous session is usable).** Let |C| ≤ f, and let the session of pool π be synchronous, the first for its index. Then, except with the probability of a forged signature or a Merkle collision:
1. every honest committee member is qualified, so |V_π^q| ≥ f+1 and the pool exists;
2. every honest validator holds a share of every qualified dealer, and `prep_finish` installs `PoolState::Unused` at every honest validator, all under the same `PoolRecord`.

*Proof.* The committee has 2f+1 distinct members [READ `params.rs` `committee` l.323-326], so at least f+1 are honest.

(1) Let j be an honest dealer. Its header is in H (S1) and passes `header_valid`: the honest dealer redeals until `verify_public` accepts [READ `dealing.rs` `deal_inner` l.489-494]. `judge_dealer` disqualifies j only through a true `Open` complaint or an unanswered `Missing` or `KeyMismatch` complaint [READ `dealing.rs` `judge_dealer`]. A `Missing` complaint against j in C is answered by `answer_complaints` with the committed envelope, a `KeyMismatch` with the committed envelope and the envelope key (which j still holds: it erases the session's keys only when the answer round is over); the answer is in A (S3), and `answer_answers` accepts it. An `Open` complaint is judged `DealerFault` only if the ciphertext is the one j committed to for the complainer, the key is the one j's signed header commits to for the complainer, and the ciphertext does not decrypt under it to openings that pass the share check [READ `judge_open`]. j committed to one key per receiver, and its committed ciphertext decrypts under that key to the openings it dealt; so the verdict needs a second preimage of the commitment or a second ciphertext under the same Merkle leaf. (Since `usable.md` E2 to E5, 2026-12-22; before, the key was the pairwise key with j's setup signature.)

(2) Let j be qualified and i honest. In round 2, `receive_group` gives one of [READ l.666-710]: `Accepted`, and the share is in `pending[j]` (`note_received` l.993-1020); `Complain(Open)`, a true complaint, which is in C (S2) and disqualifies j, a contradiction; or `Complain(Missing)`, which is in C. In the last case j is qualified only if A holds an answer that `answer_valid` accepts, that is the committed envelope for i. By (S4) i runs `on_answer` on it [READ l.1026-1059]: i is in `complained_missing`, has nothing pending, the answer is valid, and `receive` returns `Accepted`, which puts the share in `pending[j]`, or `Complain(Open)`, which is in C (S2) and disqualifies j. (`receive` cannot return `Missing` for an envelope that passed `committed_under`, and `HeaderInvalid` contradicts j qualified.) So `pending[j]` holds a share when i settles j, `settle` adds it to the aggregate and never pushes j to `without_share` [READ l.1062-1085]. In `prep_finish` the qualified set is the same function of T at every validator, its size is at least f+1 by (1), the pool was not dealt before, and `without_share` is empty, so the pool is installed [READ `validator.rs` `prep_finish` l.555-598]. ∎

**Theorem R0 (release, code as built).** Let |C| ≤ f, n ≥ 3f+1, π(h) = h, and assume:
- (SS) the Prep session of π(h) is synchronous and the first for its index;
- (Dec) every honest validator eventually decides h;
- (D) every PreMsg(h) and RelMsg(h) of an honest validator is handled by every honest validator at a moment when the receiver has decided h or is at consensus height h − 1 or h;
- the DKG has completed, h is below the release budget Q (`Setup::pool_within_budget`, the pool index being h), and the events of Theorem 3 hold (signatures, V3S soundness, Corollary D).

Then REL(h) holds.

*Proof.* By Lemma U every honest validator holds pool h as `Unused` under one record. When an honest validator decides h, or when the pool arrives if that is later, `send_pre` runs `make_pre`: the record is known, the pool is `Unused`, so it locks the pool to id_h and broadcasts ω_i [READ `validator.rs` `on_decided` l.774-786, `prep_finish` l.599-611, `send_pre` l.744-772, `make_pre` l.627-675]. By (D) each honest validator stores each honest ω: `on_pre` accepts it if h is decided and buffers it if the receiver is at height h − 1 or h [READ l.976-999], and `accept_pre` passes because signer, identity, pool and record digest match [READ l.811-829]. The honest ω are the evaluations of one polynomial of degree ≤ f (Theorem 3, "honest shares lie on degree-f polynomials"), there are at least 2f+1 of them, so `certify` returns w_h in `progress` (Lemma A of `theorem.md` §7) [READ l.875-903]. Each honest validator then runs `make_rel` on the locked pool, which is within the budget, and broadcasts ζ_i [READ l.905-927, 678-717]; by (D) all honest ζ are stored [READ `on_rel` l.1001-1015]; with 2f+1 of them `combine` decodes and `KeyValid` holds by Theorem 3 item 3 [READ l.937-973]. The key is the same at all by §1.7 regime 1. ∎

Condition (D) is not implied by "every message is eventually delivered". A PreMsg or RelMsg for height h that reaches a validator whose consensus height is at most h − 2 is neither stored nor buffered [READ `validator.rs` l.988-989, 1006-1007], and nothing retransmits it [READ `IMPLEMENTATION_NOTES.md` §2.4 item 6]. `theorem.md` §7 item 2, "once all honest PreMsg(h) are delivered, a WC_h exists", holds at a validator for the PreMsgs it stored.

**Corollary.** Under (SS), (Dec) and (D), neither A7 nor A8 occurs and h is released. This is the "yes" of the table in §0.

## 2.4 A7 under partial synchrony: the schedule

**Proposition A7.** Under (PS) there is a schedule, with |C| = f and every honest validator following the code, in which a decided height is never released.

*Schedule* (n = 7, f = 2, C = {5, 6}, pool 4, committee {4, 5, 6, 0, 1}; case 4 of `c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`) [READ `tests/audit_v2.rs` l.302-320]:
1. Round 1. Every dealer publishes its header. Dealer 5 does not send validator 2 its envelope.
2. Round 2. At validator 2, `receive_group` finds no committed envelope from 5 and returns `Complain(Missing)`; `note_received` records 5 in `complained_missing` and signs the complaint [READ `dealing.rs` l.686-688, 1007-1019]. The network delivers this complaint after the session has closed (in the harness, `cs.retain(…)`, `sim.rs` l.435).
3. Close. The transcript has no complaint against 5, so `judge_dealer` returns qualified. At validator 2, `settle` finds no pending share of 5 and pushes 5 to `without_share` [READ `dealing.rs` l.1074-1076].
4. `prep_finish(4)` at validator 2: the qualified set is {0, 1, 4, 5, 6}, the record is stored, `without_share` is not empty, the trace gets `PrepUnusable { MissingShare }` and no pool is installed [READ `validator.rs` l.577-590]. The session state was removed at l.558; `deal_round4` on a later answer returns `None` (l.425). No call gives validator 2 that share afterwards.
5. Height 4 is decided. At validator 2, `make_pre` finds the record but no pool and returns `PoolError::NoPool` [READ l.630-634]. The honest ω are those of {0, 1, 3, 4}: 2f.
6. The corrupt validators send nothing. `progress` needs `agree_min` = 2f+1 = 5 PreMsgs: no W-certificate, no ζ, no key.

[RAN on the tree of 03:55, on two build hosts, `cargo test --release -p pqtr-c1 c1v2_prep_under_delays_exposes_no_share_and_blames_nobody`: 1 passed, 50 filtered out. The test asserts steps 4 to 6 and `!released_anywhere`.]

The delay of step 2 is allowed before GST. After GST nothing changes: the pool's record is final and validator 2 has no way to obtain the share. ∎

*What the adversary can take from the same schedule* [INFERRED from the code paths; not run]. Let the corrupt validators send ω and withhold ζ. The honest validators then hold 2f honest and f corrupt PreMsgs on one polynomial, certify w, and the 2f honest holders send ζ. `combine` at an honest validator has 2f < 2f+1 points and never succeeds. The adversary has 2f honest ζ and its own f evaluations, far more than the f+1 points that determine the polynomial, and computes the key of id_h. So under A7 the height is released to the adversary and to nobody else.

**Proposition LV (a validator that is behind).** Under (PS) there is a schedule in which every Prep session is synchronous and a decided height is never released [INFERRED from the code paths; not run]. n = 7, f = 2, C = {5, 6}; the corrupt validators vote in consensus and send no ω or ζ. The votes of heights h − 2, h − 1, h reach validator 4 late; validators 0 to 3 and the corrupt ones decide h. The PreMsgs of 0 to 3 for h reach validator 4 while its consensus height is at most h − 2 and are dropped (`on_pre`, l.988-989). Validator 4 then decides h and sends ω_4. Validators 0 to 3 now hold 2f+1 PreMsgs, certify w and send ζ, which validator 4 stores. Validator 4 holds only its own PreMsg, never has w, and never sends ζ; nobody sends it a `WCert` (no code path broadcasts one [READ: `NetMsg::WCert` is produced only in tests and the benchmark]). There are 2f RelMsgs, and no honest validator has a key; the adversary has one, from any honest ζ and its own f shares, as under A7. This is the failure of condition (D). The implementation notes list the missing retransmission as a limitation, not as an open release issue.

## 2.5 A8 under partial synchrony: the schedule

**Proposition A8.** Under (PS) there is a schedule, with |C| = f, in which a decided height has no pool, and it is never released.

*Schedule* (same n, f, C, pool 4; part (a) of `c1v2_prep_pool_needs_an_honest_qualified_dealer`) [READ `tests/audit_v2.rs` l.97-114]:
1. The headers of the honest dealers 4, 0, 1 reach the transcript after the session has closed. The transcript holds the headers of 5 and 6.
2. `prep_finish(4)` at every validator: 2 qualified dealers, `prep_min_qualified` = f+1 = 3, so `PrepUnusable { TooFewQualifiedDealers { have: 2, need: 3 } }`; no record, no pool [READ `validator.rs` l.565-576].
3. Height 4 is decided. `pool_of_height(4)` = 4 [READ `params.rs` l.360-362]. `make_pre` finds no record and returns `NoPool`. No ω, no ζ.

[RAN on the tree of 03:55, on two build hosts, `cargo test --release -p pqtr-c1 c1v2_prep_pool_needs_an_honest_qualified_dealer`: 1 passed, 50 filtered out. Part (a) asserts that no validator has a pool or a record, that every honest validator decides height 4, sends no ω and no ζ and holds no key.]

The same outcome follows from one honest dealer dropped for a late answer (case 2 of the delay test) once f such dealers are dropped, or from corrupt committee members that do not deal while honest headers are late. spec §5 step 3 forbids a second session for the index ("A pool index is dealt once"), and no other pool belongs to the height. ∎

*An unspecified behaviour of the code* [INFERRED]. After a session that closed without a pool, nothing in `Validator` prevents the caller from running the session of the same `SessionId` again: `prep_finish` refuses only when a pool or a record exists for the index (l.563), and it removed the session state. When this was written an honest dealer would then have published the same dealing again, its secrets being a function of (its seed, the session id). Since `usable.md` E1 (2026-12-22) a dealing is drawn from fresh randomness and only its header and envelopes are kept, and the copy is dropped when a session closes without a pool, so a second run would publish a second dealing. Either way it is a second transcript for one session id and not a rule to build on; Rule 1 below never reuses a session number.

## 2.6 The candidate rules of the notes

**Candidate for A7** [READ `IMPLEMENTATION_NOTES.md` §0 row A7, §2.6]: complaints against the dealers of a pool stay open until the pool is used; an unanswered one removes the dealer; every validator subtracts that dealer's share, so per-dealer shares are kept until then; at least f+1 dealers must remain.

1. *The removal must be final, on chain, before the first honest ω of the pool. Otherwise the long-term key is lost.* Let Q and Q′ = Q ∖ {j} be two qualified sets of one pool, j ∈ C, |C| = f. Suppose honest u sent ζ_u under Q (syndrome w, high part c0) and honest v sends ζ_v under Q′ (syndrome w′ = w − L_id·p_j, high part c0′). The adversary knows its f evaluations of the degree-f polynomial X ↦ p1^Q(X) + s(X)·c0; with ζ_u it has f+1 points and so z1 = p1^Q + s·c0. In the same way z1′ = p1^{Q′} + s·c0′ from ζ_v. Then z1 − z1′ − p1_j = s·(c0 − c0′) with p1_j the adversary's own mask, and s follows when c0 − c0′ is a unit [ISA `C1_Algebra.two_releases_give_trapdoor`, READ the statement]. One honest ζ on each side is enough once both W-certificates exist, and each certificate needs f+1 honest ω under its record. If a validator that subtracts a share sends ω again under the new record, as "every validator subtracts its share" suggests, both certificates exist at any n. A rule "each validator sends ω under one record only" prevents it at n = 3f+1 by counting, and not when n > 3f+1: 2f+2 honest validators can split into two groups of f+1, each completing a W-certificate with the f corrupt ones.
2. *With a chain-fixed freeze point before any ω, late removal is safe.* Before the freeze nothing that depends on the honest masks is public beyond the dealing transcript (Lemma S, Lemma L). Which corrupt dealers are removed is then a choice of the adversary's own part of the mask made with the transcript in view, the same power as a corrupt dealer answering or not inside the session, which `theorem.md` §5 item 2 shows harmless for the same reason. In slot-bound mode ω is sent when the pool is dealt, so the freeze would have to precede that and the rule gains nothing.
3. *It does not give release under (PS).* The schedule of §2.4 with "after the session has closed" replaced by "after the freeze point" defeats it: a complaint needs to reach the chain, wait for an answer, and possibly be followed by an `Open` complaint, all before the freeze. A pool frozen before GST plus three rounds is as exposed as before. With the freeze at the decision of h, any height decided before then can still lose its release for good.
4. *Costs.* Per-dealer shares until the freeze: (2f+1) dealers × three ring elements, 6.3 MB per pending pool at n = 100 and about 125 MB at n = 2000 [INFERRED arithmetic from `params.md` §4: 93,696 B per dealer]. A longer period in which the network can remove honest dealers; each removal is harmless for secrecy while f+1 remain, and a pool that falls below f+1 is void, which is A8.

Verdict: sufficient only for pools frozen well after GST, and not needed once a height can be given another pool. What it achieves is what longer complaint and answer rounds achieve (Rule 2's parameter R), without the per-dealer state. It is not adopted. The half of it that costs nothing, a late envelope from a dealer that is willing to resend, is Rule 7.

**Candidates for A8** [READ `IMPLEMENTATION_NOTES.md` §0 row A8, §2.6]: a repeat session for the same pool with an attempt number, or pools assigned to heights from the chain's state. The second is adopted (Rules 1 to 4). It subsumes the first: with numbered sessions a failed session is followed by other sessions under new numbers, and no index is ever dealt twice.

**Why recovery of a share from the other validators is not a rule.** Any f+1 shares of a dealing determine it, so the validators can give one validator its share only by revealing the dealing to it. That is harmless when the dealer is known to be corrupt, and known means a true `Open` complaint on chain; a dealer that merely does not answer before GST may be honest, and opening its dealing on a timeout would make the secrecy of the pool depend on timing. A corrupt dealer that silently withholds an envelope leaves no evidence. The retry rule covers that case without opening anything.

## 2.7 The rules

The chain's state below is a deterministic function of the decided blocks. A validator computes it from blocks it has decided and from nothing else. Parameters: R (length of a round, in blocks), W (target stock of pools), m ≥ 1 (most sessions opened per block), T (blocks before a retry), ρ (retransmission interval).

**Rule 1 (sessions are numbered).** Prep sessions have numbers σ = 0, 1, 2, … within the epoch; σ is the `pool` field of `SessionId` and of `PoolRecord`. A number is used for one session and never again. The committee of σ is `Setup::committee(σ)`. A session is not tied to a height.

**Rule 2 (rounds, and the record is final at the close).** Session σ is opened by the chain at height o_σ (Rule 4). A transcript message counts iff it is in a block of height at most: o_σ + R for a header (the first header of a dealer counts; a second one is evidence against the dealer); o_σ + 2R for a `Missing` complaint; o_σ + 3R for an answer; c_σ := o_σ + 4R for an `Open` complaint. At block c_σ the chain computes Q_σ := the dealers that `judge_dealer` qualifies on that transcript. If |Q_σ| ≥ f+1 the pool exists, its record is (σ, Q_σ), and σ enters the queue `ready`. If not, the session leaves nothing. **There is no later removal: the record of a pool is final at c_σ.** A validator that is shown a second record for a number it has a record for keeps the first and signs nothing under the second, as `prep_finish` does today (`AlreadyDealt`).

**Rule 3 (demands, assignment, and the budget).** The chain keeps a queue `demand` of pairs (h, k), a map `asg` from (h, k) to (σ, A, u), a counter `used` that starts at 0 with the master key, and a set `done`. At block H, after its transactions and the closes of Rule 2:
- (H, 1) joins `demand`;
- for every h ∉ `done` whose latest attempt k has `asg`(h, k) = (σ, A, u) with A + T = H, (h, k+1) joins `demand`;
- while `ready` and `demand` are both non-empty **and `used` < Q**, their heads σ and (h, k) are removed, `asg`(h, k) := (σ, H, `used`), and `used` increases by one.
A pool is assigned once and never returns to `ready`. A decided height whose demand finds no ready pool waits in the queue. Q is the release budget 2^{log2_releases} of the profile. Once `used` = Q no pool is assigned under this master key; what is still in `demand` waits for the next key. The number u of an assignment is what `Setup::pool_within_budget` is evaluated on, in place of the pool index (Rule 6).

**Rule 4 (supply).** At every block the chain opens new sessions, at most m, until (sessions open and not closed) + |`ready`| ≥ W + |`demand`|; if the inequality fails it opens at least one. It opens none once `used` + |`ready`| + (sessions open and not closed) ≥ Q: such a pool could never be assigned.

**Rule 5 (completion on chain).** A transaction `Done(h, key)` is valid iff h is decided and `PostedKey::verify` accepts the key for id_h. The first valid one puts h in `done` and is the key of id_h for every reader of the chain. A block's validity does not depend on it. (A deployment that will not carry 49.7 KB per height can use f+1 signed statements "I hold a valid key for id_h" as the evidence instead; the proof of Theorem R uses only that completion implies an honest validator holds a valid key, and that an honest holder can produce the evidence. The key itself is then spread by Rule 8.)

**Rule 6 (ω and ζ).** For every (h, k) with `asg`(h, k) = (σ, A, u) in its chain state, u < Q and h ∉ `done`, an honest validator that holds DC_h and pool σ, `Unused` or locked to id_h, locks σ to id_h and sends PreMsg(h, σ, id_h, digest(DC_h), digest(σ, Q_σ), ω_i). It sends no ω and no ζ for a pool that its own chain state does not assign to that height with a number below Q. It accepts a PreMsg for (h, σ′) only if `asg` assigns σ′ to h and the record digest is that of (σ′, Q_σ′); a PreMsg whose assignment it does not see yet is kept in a bounded buffer. W-certificate, ζ and Comb are those of spec §7 to §9, per pair (h, σ). The status of a pool (`Unused`, `Locked`, `Consumed`) and the one ζ per pool are unchanged. A validator that holds a valid key for id_h with h ∉ `done` submits `Done(h, key)`.

**Rule 7 (late envelopes; optional).** A validator that closed session σ without a share of some j ∈ Q_σ keeps its partial aggregate, the list of missing dealers and nothing else, and asks j to resend. A dealer keeps its dealing seed for σ until the pool is consumed and answers with the committed envelope, the same message as in round 1. The validator checks `Envelope::committed_under` against j's header and the V3S share check; if both pass it adds the share, and when no dealer is missing it installs the pool and proceeds by Rule 6. If the envelope is the committed one and fails the check, it may publish the `Open` complaint as evidence against j. The record does not change in either case.

**Rule 8 (retransmission).** While h ∉ `done` in its chain state, an honest validator sends its PreMsg, its echo and its RelMsg of every attempt of h again every ρ. A validator that receives a PreMsg it already holds from that signer (a retransmission: the signer has no key) answers that signer, once per interval: with the `PostedKey` if it holds the key, and otherwise with the W-certificate if it holds one (`NetMsg::WCert`, which `on_wcert` verifies before use).

*As coded* (`Validator::on_tick`, `answer_repeated_pre`; the driver calls `on_tick` every ρ): the condition is "h is decided here, h ∉ `done` in this validator's chain state, and this validator holds no key for h"; a validator that holds a key stops repeating and answers repetitions with the key, and submits `Done` when its turn comes (§2.7.1). Every attempt of h is repeated. Answers go only to a repeated PreMsg, not to a first one: a first PreMsg that arrives after the certificate is the normal case for f validators per height, and answering each with a certificate of 2f+1 ω would cost about f·n certificates per height. A tick also repeats the validator's own transactions that no block has counted and that a block can still count, and its requests of Rule 7.

### 2.7.1 The rules as built

[READ `crates/pqtr-c1/src/chain.rs`, `validator.rs`; the tests are in §2.11.]

**The state function.** `chain::ChainState` is a function of a `Genesis` and the decided blocks, applied in order by `ChainState::apply`, which is its only mutator. A `Block` is (height, payload, transactions); `Block::id` binds the transactions and their order; consensus never looks at them, and a transaction that is not valid when its block is applied changes nothing. A validator applies a block when it decides it (`Validator::on_decided`, `apply_block`), in height order. `Genesis` is the base height, the first session number, and the pools of the sessions that ran before the first block (the stock, in number order): the crate has no chain before its first block, so what a deployment would read from the previous epoch's blocks is given to every validator as one value.

**A validator without the master key applies no block.** The function judges `Done` with `KeyValid`, which needs mpk. A validator whose DKG gave it no mpk therefore cannot evaluate it, and it sends no transaction, no ω, no echo and no ζ (`apply_block` returns first). Guessing is not an option: two validators with different `done` sets would assign one pool to two heights. The rules do not say this.

- **Rule 1.** The session number is `SessionId.pool` and `PoolRecord.pool`. `ChainState::next_session` starts at `Genesis.first_session` and grows by one at every open; the stock's pools have smaller numbers. A validator closes a number once (`Validator.closed`): a second close gives `PrepError::AlreadyDealt` and changes nothing.
- **Rule 2.** As stated, in `ChainState::apply_tx` and `close`. A header counts iff it is in a block of height ≤ o + R, is signed by its `dealer`, a committee member, for this session, and is the dealer's first; a second, different one is `Evidence::Headers` and the first stays. The validators run the rounds off the chain: round 1 (deal, send the envelopes on the private channels, submit the header) when they apply block o; round 2 at block o + R on the headers the chain counted; round 3 at o + 2R on the `Missing` complaints it counted; round 4 at o + 3R on the answers; they settle at c_σ = o + 4R with the chain's verdicts. In the simulator a round must be R ≥ 2 blocks: a header submitted while block o is applied cannot be in block o + 1, whose proposal exists by then.
- **Rule 3.** As stated, with one addition: a demand whose height is done by the time it reaches the head of the queue is dropped, so no pool and no unit of the budget is spent on it. The retry demand (h, k + 1) is created at block A + T exactly, if h ∉ `done` and k is the latest assigned attempt of h.
- **The budget is in the chain alone.** `ChainState::apply` makes no assignment once `used` = Q (`Setup::release_budget`). A validator sends ω and ζ only on a pool its chain state has assigned (`make_rel`: `PoolError::NotAssigned` otherwise) and has no count and no bound of its own; Rule 6's "with a number below Q" holds for every assignment that exists. (I6) is unchanged.
- **Rule 4.** As stated (`open_per_block` = m, `stock` = W).
- **Rule 5.** `Tx::Done(PostedKey)` is valid iff the height was decided in an earlier block and is not done, the identity is id_h, and `PostedKey::verify` accepts (the `KeyValid` of §1.6 (b), with the bounds on c₀ and z₃). `Done(h)` cannot be in block h: id_h depends on that block. The first valid one is the key of id_h: `ChainState::done_key`, `Validator::agreed_key`. Until a validator applies it, the key it holds for h (`HeightRelease.key`) is the first one it combined or was sent and accepted on `KeyValid`; two honest validators can hold different keys for h in that interval (two attempts give two keys). On applying `Done(h)` each replaces its key by the chain's. A reader who must agree with others takes the key from `Done` and from nowhere else. The variant with f + 1 signed statements is not built.
- **Who submits `Done`.** Validator h mod n at once when it holds a key for h; validator (h mod n) + j after j ticks, if no `Done` for h has reached it. So a height costs one posted key on the wire when that validator is honest and holds the key, and the first honest validator in that order submits after at most f ticks.
- **Erasure at `Done`.** A validator that applies `Done(h)` erases what it still holds of the pools of every attempt of h (status `Consumed`, no ζ). A pool is assigned once, so nothing else could use them. An attempt that was still running when another attempt's key reached the chain releases nothing afterwards.
- **Rule 6.** As stated. Release state is per (height, pool) (`validator::Attempt`). A PreMsg, echo or RelMsg is stored only for an attempt the validator's chain state knows, and a PreMsg only with the digest of the pool's one record. One for an attempt it does not know waits in a buffer of one message per signer, height and kind if the height is decided here and not done, or is one of the next two heights; it is taken in when the assignment is applied.
- **Rule 7.** As stated (`PartialPool`, `NetMsg::Resend`, `NetMsg::Envelope`). The validator checks the envelope with `dealing::receive` against the dealer's header as the chain recorded it, the check of round 2. A dealer answers once per asker and session, and not after it has consumed the pool, with the committed envelope from the copy of its dealing it kept since round 1 (`usable.md` E1: the header and the n envelopes, on stable storage until the pool is consumed; the dealing itself cannot be made again). A committed envelope that fails the check is held as `Evidence::Dealing`; it is not published as a transaction, since the session is closed and nothing would count it.
- **Slot identities.** `Config::slot_bound` now selects the identity function only (id_h a function of h). Sending ω when the pool is dealt, which that mode had, is removed: it needs a pool bound to a height before the height is decided, and Rule 3 binds a pool at the decision. With ω before the assignment, either the pool is locked to an identity the chain then gives to another pool (the pool is dead, and the height's retry draws a pool some validators have locked elsewhere), or it is re-locked and two syndromes of one pool are public, which is the failure Hyb4 excludes. The echo of that mode went out before the decision; no attack on that alone was found, and the mode is gone for the reason above, not for that one.

**What changes in the proofs of §2.8 and §2.9.** (a) Lemma R1: T_rel gains the turn-taking for `Done`, up to f·ρ when the first f validators in the order of h are corrupt and silent, and B blocks for inclusion. Theorem R does not need T ≥ T_rel (step 1 of its proof); a T below it spends more pools. (b) Step 4 of Theorem R holds as stated; between Comb and `Done` the honest validators' keys for h need not be equal, and REL(h)'s "all hold the same one" holds from `Done` on. (c) (I4) holds with the erasure at `Done` as an extra source of pools that never release. (d) Evidence against an honest validator for a value off a certified polynomial (`Evidence::Omega`, `Zeta`, `Vk`) needs the dealing proof to have failed: a W-certificate holds f + 1 honest ω, the honest holders of a pool accepted every qualified dealing, and all honest acceptors of one dealing hold points of one polynomial except with the probability ε_A of `small-dealing-proof.md` Theorem A (or the decoder's q⁻³ per decoding). With the proof weakened in a test the honest validators on the smaller polynomial are blamed, and the evidence verifies; nothing in the release layer can tell such a validator from a corrupt one, because the dealings commit to shares by hash.

What the brief asked to be stated explicitly:
- *The point at which a late removal is final:* c_σ. There is no removal after the close, by any message.
- *What a validator does with a pool whose record changed:* the case does not exist; a second record for σ contradicts agreement of the chain and is refused.
- *The release budget:* the counter `used` of Rule 3, a function of the decided blocks, the same at every validator. No validator keeps a count of its own.
- *State kept:* on chain, the queues, the assignment map with its counter and the open sessions' transcripts. At a validator, the release state of `HeightRelease` per (height, pool) where it is per height today; for Rule 7, per unusable pool, three ring elements and a list of dealers until the pool is used or the epoch ends; at a dealer, 32 bytes per session.
- *Messages:* `Done`; the resend request and its envelope (Rule 7); retransmissions and `WCert` replies (Rule 8). No new message on the path of a height whose first pool is usable.

## 2.8 Secrecy with the rules: Lemma P, Lemma S, and the two hazards

**Lemma I (invariants).** With Rules 1 to 8, |C| ≤ f, and agreement of the chain (two honest validators never decide different blocks at one height; `theorem.md` game step 5), for every schedule:
- (I1) a session number has at most one record, the same at every honest validator, final at c_σ;
- (I2) a pool is assigned to at most one pair (h, k), the same at every honest validator;
- (I3) an honest validator signs ω under pool σ only for the identity id_h of the height the chain assigned σ to, only after c_σ, and only under the record (σ, Q_σ);
- (I4) all ω and ζ ever sent by honest validators on one pool are for one identity, a decided one;
- (I5) the masks of an honest dealer in different sessions are independent;
- (I6) the set of pools for which at least one honest validator ever sends a ζ has at most Q elements.

*Proof.* (I1): the record is a function of the decided blocks up to c_σ (Rule 2), a number is used once (Rule 1), and decided blocks agree. (I2): `asg` is a function of the decided blocks and each σ is removed from `ready` when assigned (Rule 3). (I3): Rule 6, with (I1) and (I2); the assignment happens at a block of height at least c_σ because only closed sessions are in `ready`. (I4): by (I3) every honest ω on σ is for id_h with h the one height of (I2), and id_h is unique by agreement; ζ follows a W-certificate on the same pool and identity, and the pool's status allows one identity [ISA `C1_Pool.one_identity_per_pool`, `one_release_per_pool`, with the pool map read as "the height σ is assigned to"; see below]. (I5): an honest dealer's secrets for σ are drawn from fresh operating-system randomness for that session (`Validator::deal_round1`, `usable.md` E1), independently of every other session. (I6): by Rule 6 an honest validator sends ζ for σ only if the chain state it computed from blocks it decided assigns σ with a number below Q. By agreement the decided blocks of all honest validators are prefixes of one sequence, `asg` only grows along it, and by Rule 3 it never holds more than Q entries, each with its own pool (I2). So every such σ is one of at most Q pools. ∎

**Lemma P holds as stated**, for every schedule: a pool exists iff |Q_σ| ≥ f+1 (Rule 2), |C| ≤ f, and by (I1) the qualified set of a pool never changes afterwards, so the honest dealer counted at the close is in the pool whenever the pool is used.

**Lemma S holds as stated**, for every schedule. The public messages of a session are the same kinds as before. The rules add: a resent envelope (Rule 7), which is the committed ciphertext under the session key of the pair, the object an answer already publishes; an `Open` complaint published after the close, which an honest validator makes only against an envelope that fails the check, so the dealer is corrupt; `Done`, the key of a decided identity; retransmissions and W-certificates, which are copies of messages the adversary already sees.

**Hazard 1: removing a dealer after ω exists would let the adversary choose the pool's masks after seeing something that depends on them.** Cannot happen: by (I1) the qualified set is final at c_σ, and by (I3) no honest ω on σ exists before c_σ. The adversary's last choice about the pool's masks, which corrupt dealers end up qualified, is made on the session's transcript, which by Lemma L is independent of the honest dealers' fresh parts. This is the order `theorem.md` §5 requires for Prep ("ω … is sent only under a pool record that is already fixed").

**Hazard 2: two qualified sets for one pool index give two syndromes on overlapping masks.** Cannot happen: by (I1) a pool index has one record. Two pools have independent honest masks (I5). A height with two attempts has two releases for one identity on two pools: z1 = p1 + s·c0 and z1′ = p1′ + s·c0′ with p1 − p1′ unknown to the adversary, since each pool has its own honest dealer (Lemma P) with its own fresh mask (I5). That is two hints of the Hint-RLWE game, each with a fresh mask and a fresh uniform u, the same as two releases for two identities.

**Lemma Q holds, with the assignment number in place of the pool index.** `theorem.md` Lemma Q bounds the number of pools with an honest ζ by Q because `make_rel` refuses a pool index at or above Q and π(h) = h [READ `validator.rs` l.679-682; `params.rs` `pool_within_budget`]. With pools assigned from the chain's state the index of a pool says nothing about how many were used, and a height can use several. (I6) is the same statement for the rules: the bound is the chain's count of assignments, which every validator evaluates from the decided blocks and which no schedule can make differ between two honest validators. It is not a per-validator count: a validator that missed earlier releases refuses the same assignments as one that sent them all. Every attempt counts, including one whose pool turned out unusable: such a pool may have honest ζ on it (§2.4), so it has cost a hint. A variant that leaves `make_rel` as it is: open only sessions with σ < Q and keep the check on the pool index. It gives the same bound and spends a number on every session, including those that end without a pool or are never assigned.

**What Theorem 1 needs, and what changes in its statement.** Hyb4's precondition is one identity per pool; that is (I4). Hyb5 needs at most Q released pools; that is (I6). Lemma G is applied once per release with the identity's trapdoor and a fresh target, and nothing requires the identities of different releases to differ. In the game, step 4 becomes "for each session number" and step 6 "the pool the chain assigned to h". In `C1_Pool` the injective map π from heights to pools becomes a relation in which each pool has at most one height; the theorems about one pool do not use more than that, but the theory was not rechecked with the change.

## 2.9 Release with the rules

Assumptions, in addition to |C| ≤ f, n ≥ 3f+1 and the events of Theorem 3:
- (PS) of §2.1.
- (CL) the chain. Agreement always. After GST: blocks keep being decided; a transaction submitted by an honest validator is in a decided block within B blocks; every honest validator has decided block H within Δ of the first honest validator that did.
- (SG) there is a height H_G, decided after GST + Δ, such that every session with o_σ ≥ H_G is synchronous (Definition 2.2). This is the condition on R: a round must outlast delivery plus inclusion, R ≥ B + ⌈2Δ/τ⌉ for a least block interval τ. spec must state R; it states neither R nor W today.
- (BG) the budget lasts: `used` < Q at every block considered, that is, the master key is replaced before its Q-th assignment. `used` is at most the number of pools ever made, so at most m per block whatever the network does: an epoch of E blocks with m·E < Q satisfies (BG) for every schedule. After H_G, with T ≥ T_rel, one assignment is made per decided height (step 1 of the proof of Theorem R).

Call a pool **usable** if every honest validator holds it. By Lemma U every pool of a session opened at or after H_G exists and is usable.

**Lemma R1 (a usable attempt completes).** Let `asg`(h, k) = (σ, A, u) with A ≥ H_G, σ usable, h ∉ `done` at A. Then h ∈ `done` within T_rel blocks of A, where T_rel covers 2(ρ + Δ) + 2Δ of time and B blocks.

*Proof.* Within Δ of the first decision of block A every honest validator has decided all blocks up to A, so it has decided h (h ≤ A), holds DC_h, sees the assignment, and holds σ `Unused` (σ was assigned once, (I2)). Unless it already sees h ∈ `done`, in which case there is nothing to prove, it sends ω under the record (σ, Q_σ) (Rule 6). A first copy can be dropped only by a receiver that has not yet decided h; within Δ all have, and the copy of Rule 8 is stored: by ρ + 2Δ every honest validator holds the 2f+1 honest ω, on one polynomial, and certifies w (Lemma A). Each sends ζ; by a further ρ + 2Δ every honest validator holds 2f+1 honest ζ and Comb returns a valid key (Theorem 3 item 3). An honest validator submits `Done(h, key)`, which is in a block within B blocks. ∎

**Theorem R (release under partial synchrony).** Under the assumptions above, (BG) included, with Rules 1 to 6 and 8, every decided height h is eventually in `done`, and then every honest validator and every reader of the chain holds a valid key for id_h. If a ready usable pool is at the head of `ready` when h is decided after H_G, h completes within T_rel blocks of its decision.

*Proof.*
1. *Finitely many attempts can fail.* Let 𝔅 be the set of attempts that were assigned before H_G or whose pool comes from a session opened before H_G. Sessions are opened at most m per block and assignments are at most one per pool, so 𝔅 is finite. An attempt outside 𝔅 is assigned at A ≥ H_G a pool of a session opened at or after H_G, which is usable (Lemma U); by Lemma R1 it completes within T_rel blocks. If T ≥ T_rel no later attempt of that height is created; if T < T_rel at most ⌈T_rel/T⌉ more are, all usable.
2. *Every demand is served.* Suppose a demand stays in `demand` for ever. Then from some block on the head of `demand` never changes, so by (BG) and Rule 3 `ready` is empty at every later block. At such a block with no session open, Rule 4 opens one: 0 < W + |`demand`|, and its stop condition reads `used` ≥ Q, which (BG) excludes. A session closes 4R blocks after it opens, so sessions are opened at or after H_G; each closes with a pool (Lemma U) and enters `ready`: a contradiction.
3. *Every decided height completes.* The demand (h, 1) is created at block h and served by (2). An attempt of h either puts h in `done` within T blocks of its assignment or is followed by the demand for the next attempt (Rule 3), which is served by (2). Only finitely many attempts of h are in 𝔅; the first one outside 𝔅 completes by (1).
4. h ∈ `done` means a key that passes `KeyValid` for id_h is on chain (Rule 5), where every validator and client reads it. With the f+1-statement variant, one signer is honest and holds a valid key, and Rule 8 gives it to every validator that still sends for h. ∎

**How the three failures end under the rules.**
- A7. The pool of §2.4 is unusable: the attempt has 2f honest ω and does not complete. After T blocks the height gets another pool; an unusable pool costs each height that draws it T blocks. With Rule 7, a pool that is unusable only because an honest dealer's envelope was late, and the complaint about it too, is repaired when the dealer resends, with no retry. The adversary can still take the key of an unusable attempt for itself, up to T blocks before the honest validators have one from the next attempt; under (PS) before GST no rule prevents the adversary from being first.
- A8. A session without f+1 qualified dealers leaves nothing; the height takes the next ready pool, or waits for one.
- LV. Rule 8 makes condition (D) hold after GST; a retry would also cover it.

## 2.10 Cost

| | Today | With the rules |
|---|---|---|
| Path of a height whose pool is ready and usable | ω at decision, ζ, Comb | the same messages and the same latency; the pool is read from the chain state at the decision |
| On chain per height | the Prep transcript | the same, plus the queues and the counter (a few words per height), plus `Done`: 49.7 KB at P-R4096 [READ `IMPLEMENTATION_NOTES.md` §1 item 11], or f+1 signatures |
| A height with no ready pool | never released | waits for the next close, at most 4R blocks after GST |
| A height whose pool is unusable | never released | T blocks, and one more pool: 19.4 MiB of Prep traffic per validator at n = 100 [READ `IMPLEMENTATION_NOTES.md` §4], n PreMsgs, n RelMsgs |
| Prep sessions | one per height | one per height in the steady state; up to m per block while demands wait |
| Release budget Q | pool index below Q, that is height below Q (`pool_within_budget`) | the chain's count of assignments below Q; one per height in the steady state, one more per retry; the budget lasts at least Q/m blocks whatever the network does (2^35 blocks at Q = 2^36, m = 2) |
| Validator state | release state per height | per (height, pool); for Rule 7, 3 ring elements (93.7 KB) per unusable pool until it is used or expires |
| Keys per identity | one | one per completed attempt; decryptors use the one in `Done` (§1.7) |
| Round length R, stock W | not specified | must be specified; W ≥ 4R + 1 keeps a ready pool at each block in the steady state |

`PoolRecord` is unchanged: (pool, qualified), with pool the session number. What ω signs is unchanged: (h, pool, id_h, digest(DC_h), digest(record), ω). The receiver's check that the pool of a PreMsg is `pool_of_height(h)` [READ `validator.rs` `accept_pre` l.822, `on_pre` l.991] becomes "the chain assigned this pool to h". RelMsg is unchanged; two attempts of a height differ in `wc_digest`, which already separates their instances in `same_instance` [READ `release.rs` l.221-223]. Including the pool number in `w_digest` would make that separation explicit.

What would have to change elsewhere if the rules are adopted (not done here): spec §3 ("one pool per height"), §5 steps 3 and 4, §6 "Pool lifetime" and the four timing conditions, §7 step 5; `theorem.md` game steps 4 and 6 and the third assumption of Theorem 3; `Setup::pool_of_height`, `Validator::heights`, `prep_finish` (keep the state of an unusable session), `make_rel` (`pool_within_budget` on the assignment number), `on_pre` and `on_rel` (Rule 8 in place of the two-height window); the statement of `theorem.md` Lemma Q; the pool map of `C1_Pool`.

## 2.11 What is in the code (2026-12-22, `b87366f`)

| | State | Test (`crates/pqtr-c1/src/tests`) |
|---|---|---|
| §2.4, the A7 schedule with the adversary taking the key | the adversary still computes a key from the first pool, T blocks before anyone else has one; the height is then given another pool (Rule 3), released by the honest validators alone, and its key recorded on chain. With the retry switched off the test shows the old ending | `c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool` |
| §2.5, A8 | the chain opens a session at the block that finds no pool (Rule 4), the pool exists 4R blocks later with the honest dealers alone, the height is released | `c1v2_a_height_without_a_pool_is_given_one_by_the_chain` |
| Proposition LV | closed by Rule 8 | `c1v2_a_validator_that_was_behind_gets_the_messages_again`, `c1v2_a_repeated_omega_is_answered_with_the_key` |
| Rules 1 and 2 on the state function | deadlines of the four rounds, first header, record final at the close | `c1v2_chain_session_rounds_and_final_record` |
| Rules 3 to 5 on the state function | first come first served, each pool once, retry at A + T, none for a done height, the budget, the supply | `c1v2_chain_assigns_pools_once_in_order_and_within_the_budget`, `c1v2_release_budget_is_enforced` |
| Rule 5, one key per identity | a validator that was handed the adversary's key holds the chain's after `Done` | `c1v2_the_chain_fixes_one_key_per_identity` |
| Rule 7 | a late envelope of an honest dealer completes the pool, with no retry | `c1v2_a_late_envelope_completes_the_pool` |
| A pool that releases nothing because its echoes split | followed by another pool; the first has released under one w only | `c1v2_a_pool_whose_echoes_split_is_followed_by_another` |
| A validator without mpk | applies no block, sends nothing | `c1v2_a_validator_without_the_master_key_applies_no_block` |
| Theorem R as one run | A7 pool, missing pool and late envelope together, a random schedule, then order: every height decided 2(4R + T) blocks before the end is done, one key each, the pool-machine properties hold on the wire, nobody honest is blamed | `c1v2_decided_heights_are_released_after_stabilisation` |
| `KeyValid`: ‖c₀‖∞ ≤ M and ‖z₃‖₂ ≤ B₃ | unchanged | `c1v2_key_valid_bounds_the_high_part_and_the_identity_block` |
| Slot identities | released after the decision like any other | `c1v2_slot_identities_are_released_after_the_decision` |

What the adversary has in the A7 schedule now: by withholding one envelope, delaying one complaint and withholding ζ, it holds a key of a decided identity T blocks (plus the time of one release) before the honest validators hold one. Under (PS) before GST no rule prevents the adversary from being first (§2.9). It is no longer the only holder.

What is not built: the f + 1-signature form of `Done`; a rule for the validator set to replace the master key when `used` reaches Q (what waits then waits; `c1v2_release_budget_is_enforced`); an index of the chain state that would let a validator prune old blocks (the chain state is rebuilt at a restart by applying the decided blocks on record, `Validator::recover`; nothing is pruned). R, W, m, T and ρ are parameters (`chain::ChainParams`; the simulator ticks when a test says so) and are not derived from measured delays.

---

## 3. Not read, not checked

- `v3s.rs`, `shamir.rs`, `msg.rs`, `pack.rs`, `ring.rs` and `consensus.rs` were read only at the functions cited or not at all. That an honest dealing passes its own share check, that `decode_interleaved` decodes whenever Lemma A says a certificate exists, and that every honest validator eventually decides a height are taken from `theorem.md` §7 and the tests named there.
- N_max of Lemma Kμ (4) was not computed; the value μ = 2^-512 rests on modelling the coin expansion as a random oracle.
- The key z^bad of Proposition K3 (b) was run on a Python model of the decryption path at degree 256, not on the Rust code and not at degree 4096; the norm argument at degree 4096 is arithmetic. The alignment of (c) is arithmetic on the formulas of §1.3 with the tree's parameters and was not run at all. The table of (c) uses ‖(r, e0)‖₂ = √(2d)·σ_r, and its thresholds leave out the honest masks and the rounding of u1 and u2 (a few percent of q/4), so they are slightly high.
- 2KEY has no reduction here. The core-SVP cost of MSIS for [1 | a | b | h_id] at norm 2·B_z was not estimated with the lattice estimator.
- (2026-12-22, later) The adversary-only release under A7 and the schedule of Proposition LV were run: §2.11.
- The tests of §2.11 run at toy degree 256 with n = 7, f = 2 (and n = 4, f = 1 for the budget). No test runs the rules at degree 4096, and none at n > 7.
- The rules assume a chain with an inclusion bound and a least block interval. The crate's blocks now carry transactions, but its consensus has neither bound, so (CL) and (SG) are assumptions about a deployment, and R, W, m, T, ρ are not derived from measured delays.
- `C1_Pool.thy` was read at its header and theorem list only; the claim that its theorems survive replacing the injective pool map by an assignment relation was not checked in Isabelle.
- The pipelined carriage of ω, echo and ζ on votes was not analysed under the rules, and no test runs it with a retry: a second attempt's messages go out standalone whenever the next height's votes are gone. Slot identities: §2.7.1.
- The DKG's liveness was not examined beyond the remark in §2.1.
- `docs/c1/v2/batched-dealing.md`, `docs/c1/v2-2f/`, `tests.md` and the report `docs/reports/pqtr-c1-v2.md` were not read.
