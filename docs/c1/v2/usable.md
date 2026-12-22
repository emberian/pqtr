# C1 made usable: release to a claimant, adaptive corruption, and a board on a public chain

Companion to `spec.md`, `theorem.md`, `consistency-liveness.md` and `small-dealing-proof.md`, for the code in
`crates/pqtr-c1` at `7a7bd45`. Nothing in the crate was changed for this document; §4 is the list of changes
for the implementer, and `usable-notes.md` has notes for the lane doing the crate's engineering.

Tags: [READ] source and place, read for this file; [RAN] command and saved output; [PROVED] proved here.
Scripts: `docs/c1/v2/usable/sizes.py` (counts and sizes, output `sizes.out`) and `docs/c1/v2/usable/toy.py`
(the algebra of §1 and §2 over small fields and a degree-8 ring, output `toy.out`), both run with `python3 -I`.

## 0. The answer in brief

**Release to the claimant (§1).** The claimant R deals, for each attempt of its claim, a fresh one-time pad
E ∈ R_q as a degree-f sharing among the seats. A seat posts ζ′_i = (z1_i + E(α_i), z3_i) in place of
ζ_i = (z1_i, z3_i). Everything that was public stays public and is decoded and checked by anyone exactly as
today: the padded shares lie on one polynomial of degree f, a padded share off it is evidence against its
signer, and the decoded value is Y(0) = (z1 + E(0), z3), a key with its z1 under a one-time pad that only R can
remove. The syndrome w, the echo, the release budget and one release per pool are unchanged. For committees
with C(n, f) ≤ 128 (n = 4 and n = 7 among them) R's pad costs 6.1 kB (n = 4) or 20.2 kB (n = 7) per claim of
three attempts, by replicated pseudorandom sharing; for larger committees R deals the pad with the masked
combinations of the dealing proof, 31.7 kB per seat per attempt. Encrypting the shares to R's ML-KEM key
loses attribution (§1.2), and a pad derived from a long-term committee secret is broken (§1.3 (C)).

**Adaptive corruption (§2).** (a) For n = 4, f = 1 and n = 7, f = 2 the static theorem gives adaptive security
with a factor C(n, f) = 4 and 21, for the code as built, with nothing erased. (b) For every n, in particular
n = 100 and n = 2000, adaptive security holds with the static bound and no factor (the new statistical terms
are below 2^-139), for the protocol with five changes: dealing randomness that is fresh and erased after
round 1, envelope keys that the dealer can no longer derive after round 3, a hash-based envelope cipher,
per-receiver key commitments in the header (32 n bytes), and one new complaint kind (no new round). Without
the dealer-side erasure, the proof breaks at the Hint-RLWE step (§2.4), although no attack is known.

**The board (§3).** Solana serves as an ordered log: a program that appends signed records and stores their
data, and a state function that every seat evaluates over the records of finalized slots only. With four
guards kept by every seat (one record per session, one identity per pool, one echo per pool *and per
assignment number*, an echo on the DKG record before vk) and a rule to stop on a contradiction, secrecy, one
release per pool and the budget hold **whatever the chain does**. Agreement and liveness of the chain are needed for liveness only.

| Statement | Status |
|---|---|
| Theorem P (secrecy with claims; static) | proved here, on `theorem.md` Theorem 1 |
| Proposition P-rob (padded release is robust and attributable) | proved here |
| Proposition P-dec (the claimant's decryptions of ciphertexts of the adversary's choice) | proved here |
| Theorem A-small (adaptive, factor C(n, f); code as built) | proved here |
| Theorem A-large (adaptive, no factor; protocol with changes E1 to E5) | proved here |
| Theorem B (safety on any board; liveness on Solana) | proved here |
| Machine-checked parts | none new; §2.7 says what `C1_Pool` and `mpc_adaptive` already cover |

## 0.1 What the first use does today [READ]

- `dsig-dark-coord/src/sec_gated_release.rs` (header): a released condition key "is public and opens every
  payload under its condition for everyone. To release an escrow to one claimant use `gate_slot`."
  `GateCondition` names the gate: `PqtlsnGithubHandle { handle_lc, seat_pins, trust_anchors }`,
  `PqtlsnDnsOrigin`, `DkimEmail`, `AuthmeshPolicy`, and three others; `gate_id()` is a digest of it. Some
  kinds must state the claimant's one-time `eph_root` in their witness.
- The devnet handlers `handle_wibe_deposit` and `handle_wibe_claim` of `dreggfi-devnetd.rs` were removed in
  `dregg-winter-workshop` commit `1fe0b53d7` (2026-12-21); they were read at its parent. A deposit locks a
  `DRGPOOL5` note to an owner root derived from a fresh `claim_seed` and encrypts, to the condition, the JSON
  `{claim_seed, sk_escrow, escrow_leaf_index, asset, amount, note_preimage_b64, auth_grant_b64}`; 64 bytes go
  on L1. A claim (`extract_blinded_shares`) carries the condition, a witness, `eph_root` and, per seat, an
  ML-KEM-1024 key `ek_eph` with a Merkle path to `eph_root`; each seat seals its share to that key. The
  claimant then sweeps the note with `sk_escrow`.
- So the payload is a spend key, the recipient is named by a one-time key root that the gate's witness
  binds, and the seats' shares go to that key. §1 keeps the binding (the witness states the claimant's
  binding value `rb` where it stated `eph_root`) and replaces how the shares reach the claimant.

## 0.2 Facts about the crate that §2 and §3 depend on [READ]

| Fact | Where |
|---|---|
| A dealer's randomness is `keccak("c1v2/deal-seed", seed, session)` of the validator's long-term `seed` | `validator.rs` `deal_seed`, `my_dealing` |
| A resent envelope is recomputed from that seed | `validator.rs` `on_resend` |
| Envelope keys are `keccak("c1v2/ske", K_{j→i}, session, j, i)` of a long-term pairwise key; `Open` reveals `K_{j→i}` with the dealer's setup signature on it | `dealing.rs` `session_key`, `judge_open`; `msg.rs` `ValidatorKeys`, `PairSigs` |
| The envelope cipher is ChaCha20-Poly1305 with a key commitment | `pqtr-core/src/body.rs` `seal`, `open` |
| ζ is public: `RelMsg` carries (z1_i, z3_i); `combine` decodes them; `PostedKey` is checked by `KeyValid` | `release.rs` |
| The pool share is dropped when ζ is made (`Consumed`) and at `Done` | `validator.rs` `make_rel`, `on_done` |
| `EchoMsg` signs (height, pool, id, digest of w); the echo record is keyed by pool | `release.rs` `EchoMsg`; `validator.rs` `echoed` |
| The chain state is a function of decided blocks; the budget is `used` < Q | `chain.rs` `ChainState::apply` |
| The decoder salt is `keccak("c1v2/decode-salt", seed)` | `validator.rs` `Validator::new` |

---

# Part 1. Release to the claimant only

## 1.1 What has to be kept

For a claim of identity id by recipient R:
- (K1) robustness with f Byzantine seats: R obtains a valid key once the honest messages are delivered;
- (K2) publicly verifiable evidence against every wrong share, and never against an honest seat;
- (K3) one release per pool, and all honest shares of a pool under one w (the echo, Proposition U);
- (K4) the budget: at most Q pools with an honest key share;
- (K5) `theorem.md` Theorem 1 for every identity that is not released;
- (K6, new) only R learns the key of id, whether or not R's key was chosen after the ciphertext.

## 1.2 Why the shares cannot simply be encrypted to R

**Lemma 1.1 (honest shares are the key) [PROVED].** For a released pool, any f + 1 values ζ_i of honest seats,
with the f shares of the corrupt seats, determine (z1, z3).
*Proof.* (ζ_i)_i are the values of the degree-f polynomial Z = (P1 + c0·S, P3). The corrupt seats know Z at their
f points; f + 1 more points fix Z and Z(0) = (z1, z3). ∎

**Lemma 1.2 (no per-share public check) [PROVED].** The only public relation on a seat's share is VerParity,
z0_i + a·z1_i + h_id·z3_i = ω_i + c0·vk_i (full format). For every (δ1, δ3), the share
(z0_i − a·δ1 − h_id·δ3, z1_i + δ1, z3_i + δ3) satisfies it. ∎

Evidence that a share is wrong must therefore show it is off the polynomial of the others (`OffPolynomial`),
and such evidence contains 2f + 1 values on the polynomial, f + 1 of them honest.

## 1.3 The candidates

**(A) Shares encrypted to R's ML-KEM key.** Seat i posts ct_i = Encaps(ek_R), body_i = DEM(K_i, ζ_i).
- *Robustness:* R decapsulates and decodes privately with up to f errors and erasures. Holds.
- *Who can verify what:* R can show what a seat sent by revealing the encapsulation message m_i (anyone
  recomputes ML-KEM.Encaps_internal(ek_R, m_i) = ct_i and the DEM), so a seat is bound to its ciphertext.
  To show that the revealed share is wrong, R must publish a certificate of the polynomial, which by
  Lemma 1.1 publishes the key. A seat that sends a ciphertext that is not an encapsulation of any m leaves R
  with nothing it can reveal. Lemma 1.2 rules out a check against public values.
- *R colluding with f seats* gains nothing beyond the key: their joint view is the view of the public release.
- *Fate: rejected.* It keeps K1, K3 to K6, and gives K2 only at the price of the claimant's key and not for a
  malformed ciphertext.

**(B) Blinded extraction.** The response is linear: F_id·(z̄ + e) = t + F_id·e.
- *A short mask e:* the posted z̄ + e is a short preimage of t + F_id·e, which anyone could check if R
  published F_id·e. It is a noisier hint on (s′, s) and hides z̄ only if e is at least as wide as z̄, whose
  norm bound is B_z = 2^54.4; at that width the posted vector is not short and the check means nothing.
- *A uniform pad, shared at degree f:* the seats add shares of a uniform E ∈ R_q to z1_i. The padded shares
  are a codeword again (K1, K2 unchanged), and Y(0) = (z1 + E(0), z3) hides z1 by a one-time pad. What is
  leaked: w, c0 and z3 = p3, all functions of the pool's masks and of t, with no s in them.
- *Why z3 needs no pad:* s enters the key only through z1 = p1 + s·c0 (and z0, which the combiner rebuilds
  from z1). Once z1 is padded, everything the adversary sees of the attempt is a function of the masks, which
  the simulator samples itself; no lattice statement is needed for it (§1.6). Decryption needs z1, so z3 alone
  is useless to anyone else.
- *Fate: chosen.* §1.4 gives the protocol.

**(C) A key posted under an encryption that committee and recipient jointly remove.**
- If the pad is derived from a long-term committee secret k and R's key (pad share [k]_i·pk_R, so the pads
  lie on K(X)·pk_R): a corrupt recipient with pk_R = 1 is given z̄ legitimately and reads k = Y(0) − z̄; every
  later pad k·pk_R is then known. *Counterexample, rejected.*
- If the pad is dealt by the committee in the pools, its value must reach R, which is (A) for the pad.
- If each seat pads with a key it shares with R alone (XOF of a per-seat KEM secret), the padded shares are
  not a codeword: robust decoding and attribution happen at R only, as in (A).
- *Fate:* the only form that keeps K2 is (B) with the pad dealt by R.

## 1.4 The protocol

### 1.4.1 Identities, keys and the claim

- **Identity of a claim:** id = "c1v2/claim:" ‖ chain_id ‖ epoch ‖ gate_id ‖ k (little-endian u64s, 32-byte
  gate_id), where k is the *incarnation* of gate_id: the number of earlier claims of gate_id that the board
  records as completed (§3.3). A sender reads k from the board and encrypts with `ibe::encrypt` to id.
- **Seat keys (new):** each seat i registers, at the start of the epoch, an ML-KEM-768 encapsulation key ek_i
  (1,184 B; the `libcrux-ml-kem` that `pqtr-sched` uses), signed with its ML-DSA-65 key, as a board record.
- **Claim header:** ch = H("c1u/claim-head", board id, epoch, gate_id, k, pk_R, nonce_R), with pk_R the
  claimant's ML-DSA-65 key and nonce_R 32 fresh bytes. Every pad value below is bound to ch.
- **Attempts:** a claim carries pads for K attempts (board parameter, K = 3 in the figures); attempt a uses
  pad a. A pad is never used for two attempts: two padded releases under one pad give
  z1_a − z1_b = (p1_a − p1_b) + s·(c0_a − c0_b), which contains s next to masks that the simulator of §1.6
  samples itself, so that proof does not cover it (it is one more hint, not counted in the budget).
- **Hash-based DEM** (also used in §2): for a one-time key K and a context ctx, Seal(K, ctx, m) =
  (κ, c, τ) with κ = H("c1u/dem-kc", K), c = m ⊕ XOF("c1u/dem-pad", K, ctx), τ = H("c1u/dem-tag", K, ctx, c);
  Open checks κ, then τ, then unpads. 64 bytes of overhead. H and XOF are SHAKE256.
- **Recipient binding:** rb = H("c1u/rb", ch, H(PC), H(ENV)) for the pad commitments PC and the envelopes ENV
  below. The witness of the gate must state rb wherever the present code makes it state `eph_root`.

### 1.4.2 The pad, mode P (replicated pseudorandom sharing; for C(n, f) ≤ 128)

Let 𝔅 be the set of subsets of the seats of size f, and for B ∈ 𝔅 let f_B be the polynomial of degree f with
f_B(0) = 1 and f_B(α_j) = 0 for j ∈ B.
1. For each attempt a ≤ K and each B ∈ 𝔅, R draws r_{a,B} ← {0,1}^256 and publishes
   c_{a,B} = H("c1u/padkey", ch, a, B, r_{a,B}) (PC is the list of all c_{a,B}).
2. For each seat i, R computes (ct_i, K_i) = ML-KEM.Encaps(ek_i) and body_i = Seal(K_i, ("c1u/pad-env", ch, i),
   (r_{a,B})_{a ≤ K, B ∌ i}) in the order (a, B) with B in lexicographic order. ENV = (ct_i, body_i)_i.
3. Pad values: X_{a,B} = XOF("c1u/pad", ch, a, B, r_{a,B}) read as d coefficients uniform mod q (rejection
   sampling of ⌈log₂ q⌉-bit words, as `ring.rs` expands a uniform element). The pad of attempt a is
   E_a(X) = Σ_{B ∈ 𝔅} X_{a,B}·f_B(X), so E_a(0) = Σ_B X_{a,B}; R computes it.
4. Seat i decapsulates ct_i, opens body_i, and checks every received r_{a,B} against c_{a,B}. If all pass, its
   pad share for attempt a is E_a(α_i) = Σ_{B ∌ i} X_{a,B}·f_B(α_i) (it holds exactly the keys this needs).

Sizes [RAN `sizes.py`]: n = 4, f = 1: C(n, f) = 4, three keys per seat; with K = 3 the claim carries 384 B of
commitments and 1,440 B per seat, 6,144 B in all. n = 7, f = 2: 21 sets, 15 keys per seat; 2,016 B and 2,592 B
per seat, 20,160 B. A seat expands 12,288 (n = 4) or 61,440 (n = 7) field elements per attempt. At n = 13 the
claim is 701 kB, which is why the mode stops at C(n, f) ≤ 128.

Consistency is by construction: two honest seats that accept hold the same r_{a,B} for every B they share,
except for a collision of H, so all honest pad shares lie on E_a [RAN `toy.py`, checks 1 and 2].

### 1.4.3 The pad, mode D (dealt, any n)

For each attempt a, R deals E_a, a uniform degree-f sharing of d coordinates, with the consistency part of
the dealing proof of `small-dealing-proof.md` §1 (commitment and masked combinations; no norm vector and no
projected combinations, since the pad needs no shortness):
1. Seat i's opening: E_a(α_i) (d coordinates), its shares of t₁ uniform masks μ_c, and a 32-byte salt.
   Leaf i = H("c1u/pad-leaf", ch, a, i, salt_i, opening_i); rt_a = Merkle root of the n leaves.
2. T_a = H("c1u/pad-deal", ch, a, n, f, q, t₁, rt_a); γ = H_G(T_a); g_c(X) = μ_c(X) + Σ_{l ≤ d} γ_c^l·E_{a,l}(X)
   for c ≤ t₁, all f + 1 coefficients published. t₁ = `v3s::masked_combinations(n, f, q, d, 192)`: 4 at
   n = 4 and 7, 6 at n = 100, 41 at n = 2000 [RAN].
3. Envelope to seat i: (ct_i, K_i) = Encaps(ek_i); Seal(K_i, ("c1u/pad-env", ch, a, i), opening_i ‖ path_i).
4. Seat i checks its leaf under rt_a and μ_{c,i} + Σ_l γ_c^l·E_{a,l}(α_i) = g_c(α_i) for every c.

By `small-dealing-proof.md` Theorem A, steps (1) to (3), all honest seats that accept hold shares of one
polynomial of degree ≤ f, for every schedule, except with ε_cons. Sizes [RAN]: header 3,402 B (n = 4),
4,897 B (n = 100), 215,281 B (n = 2000); envelope 32,447 B per seat (32,462 B at n = 100, 33,246 B at
n = 2000); 0.13 MiB per attempt at n = 4, 3.10 MiB at n = 100, 63.6 MiB at n = 2000.

### 1.4.4 The claim record and approval

Claim = (ch fields, K, mode, PC or the K pad headers, ENV, the witness, rb, signature of pk_R over all of it).
Approval is a function of the board (§3.3): the first claim for (gate_id, k) whose witness the gate's verifier
accepts for rb is approved, and its attempt 1 enters the queue of requests to which pools are assigned. A
seat verifies the witness itself, inside the state function, and never on someone's word.

### 1.4.5 Release of one attempt

The chain assigns attempt (claim, a) a pool σ with assignment number u (§3.3). Seat i:
1. sends nothing for (claim, a) unless its state approves the claim, assigns σ to (claim, a) with u < Q, and it
   holds an accepted pad share for attempt a. A seat whose pad check failed sends nothing for the claim and
   may post `PadRefused(claim, i)` (no evidence needed; the failure is the claimant's);
2. ω, the W-certificate and the echo are those of `spec.md` §7 and §8, with the request (claim, a) in place of
   the height, and the echo extended by §3.5 (u and the record digest in its digest);
3. with n − f echoes of one digest, it computes ζ_i = ([p1]_i + [s]_i·c0, [p3]_i), erases the pool share as
   today, and sends `PadRelMsg` = Sign_i(claim, a, σ, u, id, D, y1_i, y3_i) with
   (y1_i, y3_i) = (z1_i + E_a(α_i), z3_i). Its size is that of `RelMsg` plus 72 bytes: 65.9 kB at n = 100.
4. Anyone decodes Y from the `PadRelMsg`s exactly as `combine` decodes ζ (2f + 1 agreeing rows, same decoder,
   same salt rule). A signed row off the decoded polynomial is `OffPolynomial` evidence, checked on every
   column as today. The decoder outputs Y(0) = (y1, y3).
5. R computes z1 = y1 − E_a(0), z3 = y3, (c0, ·) = Decomp_β(t − w),
   z0 = t − a·z1 − b·c0 − h_id·z3, and checks `KeyValid`. The key is z̄ = (z0, z1, c0, z3).
6. Completion: R posts `Accept(claim, a)` signed by pk_R; or f + 1 seats post `Decoded(claim, a, H(y1, y3))`.
   Without either, T slots after the assignment, attempt a + 1 enters the queue if a < K. After K attempts the
   claim lapses and a new claim for (gate_id, k) may be approved. A completed claim makes the incarnation k
   used; deposits name (gate_id, k) and go to the next incarnation once k is used.
7. R may publish E_a(0) to make its key public; nothing in the protocol needs it.

The A7 schedule of `consistency-liveness.md` §2.4 (an honest seat without the pool, corrupt seats
withholding ζ) no longer gives the adversary the key: 2f honest padded rows and its own f give it the
padded polynomial and not E_a(0).

## 1.5 The security statements

**Game G-ID-CPA-C.** The game of `theorem.md` §1 with requests in place of heights. Besides
Decide(h, X), the adversary may
- `ClaimHonest(gate_id, k)`: the challenger acts as an honest recipient, draws ch, the pads and envelopes,
  and posts the claim; it may do so after the challenge;
- `ClaimCorrupt(gate_id, k, bytes)`: a claim of the adversary's;
- `Approve(claim)`: at most one approved claim per (gate_id, k) (the gate decides, and the adversary plays
  the gate within this restriction);
- `CorruptRecipient(claim)`: the pads of an honest claim are given to the adversary; the claim counts as
  corrupt from then on.
Pools are assigned to attempts by the chain's state, as to heights. The challenge identity id* may be a
height or a claim identity. **Restriction:** Decide(h*, X*) is never called, and no claim for id* that is
corrupt (at the end of the game) is approved. A claim for id* by an honest recipient may be approved, with
any number of attempts, before or after the challenge.

Let N_pad be the number of pad envelopes from honest recipients to honest seats and Q the budget (attempts and
heights together, by Lemma Q).

**Theorem P (secrecy with claims) [PROVED].** Under the assumptions of `theorem.md` Theorem 1, IND-CCA of
ML-KEM-768 and the random oracles of the DEM, for every adversary in G-ID-CPA-C with f static corruptions,
the advantage is at most the bound of `theorem.md` §3 plus

  ε_pad = N_pad·(Adv^{IND-CCA}_{ML-KEM} + 3·Q_H·2^-256) + N_r·Q_O·2^-255,

where N_r is the number of pad keys r_{a,B} (mode P) or of pad leaves (mode D) of honest recipients. The terms
Q·(2ε_conv + ε_smp) and the hint count cover every attempt. At the full budget the statistical part of ε_pad
is below 2^-147 at both profiles [RAN], and the statistical total stays 2^-83.73 and 2^-85.44.

**Proposition P-rob (robust, attributable padded release) [PROVED].** If the claimant is honest, the attempt's
pool satisfies the hypotheses of `theorem.md` Theorem 3, and honest messages are delivered, then R obtains a
key that passes `KeyValid`, except with the probability of Theorem 3; and, for any claimant, every
`PadRelMsg` that is off the decoded polynomial is from a corrupt seat, except with ε_cons (and, in mode D,
the ε_cons of the pad dealing).

**Proposition P-dec (the claimant decrypts adversarial ciphertexts) [PROVED].** Extend the game by an oracle
that returns the honest recipient's decryption, with its key, of any ciphertext for id* other than the
challenge. The advantage grows by at most

  N_key·Q_G·δ_dec + (Q_D + Q_G²)·2^-5000 + Adv^{INT-CTXT}_{body},

where N_key is the number of keys for id* held by honest recipients, δ_dec the failure probability of a
combined key on a ciphertext whose coins are independent of it (2^-142.5 at P-R4096, 2^-177.0 at
P-R4096-N2000, `appendix.tex`, "Decryption failure"), and the last term one-time integrity of the body AEAD. At Q_G = 2^64 the
first term is 2^-78.5 and 2^-113.0 per key. This is the case of the devnet, whose claimant software
decrypts every deposit to its identity and sweeps the ones that open.

## 1.6 Proofs

**Lemma 1.3 (the padded view) [PROVED; RAN `toy.py` check 3].** In the field model of `C1_Shamir_Sim` (R_q a
product of fields), for any set C of at most f seats: the joint law of the public polynomials V = S′ + a·S,
W = P0 + a·P1 + h·P3 and Y = (P1 + c0·S + E, P3), and of all private polynomials at the points of C, depends on
the secrets (s′, s, p0, p1, p3) only through (b′, w, p3) = (s′ + a·s, p0 + a·p1 + h·p3, p3), when E's constant
term is uniform and independent of everything else.
*Proof.* Without the pad this is `pool_view_from_aggregates` (machine-checked) with the aggregates
(b′, w, z1, z3), z3 = p3. The pad adds to Y's first constant term z1 + E(0) with E(0) uniform and independent
of the other variables, so the view's law conditioned on (b′, w, p3) does not depend on z1. The script checks
the linear statement by ranks over GF(31) at n = 4 and n = 7 for every C of size f; that it fails for f + 1
seats; and that without the pad the view does depend on z1 beyond (b′, w, p3). ∎

**Lemma 1.4 (the pad is uniform to f seats) [PROVED; RAN `toy.py` check 2].** (E_a ∈ R_q.) Mode P: for |C| ≤ f, choose
B* ⊇ C in 𝔅. No seat of C holds r_{a,B*}. If r_{a,B*} appears in the adversary's view only in c_{a,B*} and as
the input of XOF, then, in the random-oracle model, X_{a,B*} is uniform and independent of the view except
with probability Q_O·2^-255, and E_a(0) = X_{a,B*} + (terms known or independent) is uniform. Mode D: the f
shares, the header and the leaves of C are independent of E_a(0): g_c is uniform given at most f shares
because μ_c is (`small-dealing-proof.md` §3), and the other leaves hide their openings (salted, Q_O·2^-256
each). ∎

*Proof of Theorem P.* Insert two hybrids after Hyb1 of `theorem.md` §4 and change Hyb4 for honest claims.
- *HybP1 (pad envelopes).* Replace the plaintext of every pad envelope from an honest recipient to an honest
  seat by zeros. Each is a KEM-DEM ciphertext under a fresh encapsulation to an honest key: IND-CCA of ML-KEM
  (the seat decapsulates ciphertexts of the adversary under the same key, hence CCA) and the DEM in the ROM,
  N_pad·(Adv^{IND-CCA} + 3·Q_H·2^-256).
- *HybP2 (padded releases of honest claims).* By Lemma 1.4 the pad's constant is now uniform and independent;
  by Lemma 1.3, applied to the honest dealers' parts as in Hyb2, every honest `PadRelMsg` of an honest claim
  is a function of (b′, w, p3) and of uniform values. Exact, plus N_r·Q_O·2^-255. From here an honest claim's
  attempt shows the adversary w, c0 and z3 = p3: functions of the pool's masks and of t, with no s.
- *Hyb4 (order change).* Releases of corrupt claims and of heights are changed as in `theorem.md`. The
  attempts of honest claims are not: the simulator samples their masks itself (its own fresh part of the
  designated dealer) and computes w and p3 from them, for any h_id, the challenge identity's included. No
  preimage is sampled and no hint is produced for them.
- *Hyb5* has at most Q hints, one per released attempt of a height or a corrupt claim (Lemma Q).
- *Hyb6 to Hyb8* unchanged: the guess aborts if id* is the identity of an approved corrupt claim (excluded by
  the restriction); in Hyb7 h* becomes uniform at one NTRU advantage, which is legitimate because nothing in
  the simulation of id*'s attempts uses a trapdoor of h*. In Hyb8 the masks of id*'s attempts are independent
  of the encryption randomness and of b, so the four-sample RLWE step is unchanged. ∎

*Proof of Proposition P-rob.* The honest ζ_i lie on one polynomial Z of degree ≤ f (Theorem 3's argument:
Lemma W and linearity). The honest pad shares lie on E_a, one polynomial over R_q: in mode P by the commitments (an accepted r_{a,B} is
the committed one except for a collision), in mode D by Theorem A for the pad dealing. So the honest
`PadRelMsg` rows lie on (Z1 + E_a, Z3), of degree ≤ f. Lemma A and Lemma A′ of `theorem.md` then give: the decoder
returns (z1 + E_a(0), z3) once 2f + 1 honest rows are in (e + r ≤ f errors and erasures), a certified
polynomial equals (Z1 + E_a, Z3), and a signed row off it is from a corrupt seat. R subtracts E_a(0), which it knows, and the
result is the key that Theorem 3 item 3 says passes `KeyValid`. If R is corrupt, honest seats that accepted
its pad still hold shares of one polynomial, so no honest row is ever off a certified polynomial; seats whose
check failed send nothing. ∎

*Proof of Proposition P-dec.* G0: the game with the oracle, answered with the real key z̄*. G1: answer a query
ct = (kem, body) by searching the list of queries (H(mpk), id*, m) to G_fo for an m whose deterministic KEM
encryption equals kem; if one is found, open body under its K, else reject; queries whose kem is the
challenge's are rejected. The games differ only if (i) for some listed m the honest encryption under coins
G_fo(m) is not decrypted by z̄* (the coins are a random-oracle output independent of z̄*: N_key·Q_G·δ_dec),
(ii) two listed m give one kem (u0 = a·r + e0 is sent at full precision and takes any value with probability at
most max_v D_{σ_r}(v)^d < 2^-5000: Q_G²·2^-5000), (iii) a kem that no listed m explains decrypts and re-encrypts
under a fresh G_fo query (Q_D·2^-5000), or (iv) a query with the challenge's kem and another body opens
(Adv^{INT-CTXT}). G1 uses no key for id*, so the hops of Theorem P apply to it unchanged; the challenge's
replacement of G_fo at seed* in Hyb8 is consistent with rule (iv). ∎

## 1.7 What changes in theorem.md for Part 1

- §1: the game becomes G-ID-CPA-C (requests: heights and claims; the four claim oracles; the restriction).
- §2: add Lemmas 1.3 and 1.4; Lemma S also covers pad envelopes (an honest seat publishes nothing of them).
- §3: Theorem 1 is stated over requests, and its bound gains ε_pad; add Proposition P-dec.
- §4: HybP1, HybP2 after Hyb1; Hyb4's case for honest claims; Hyb6's abort condition.
- §7 Theorem 3: a claim's release is robust and attributable for the padded rows (Proposition P-rob); the
  combiner returns Y(0) and only the claimant checks `KeyValid`; `Done` for a claim is `Accept` or f + 1
  `Decoded` (§3.3).
- §9: the new statements are paper proofs.

---

# Part 2. Adaptive corruption

## 2.1 The game, and what a seat hands over

**Game G-ID-CPA-C-ad.** G-ID-CPA-C with step 1 replaced by an oracle `Corrupt(i)` that the adversary may call
at any time while fewer than f seats are corrupt. It returns seat i's state at that moment, as defined below,
and the adversary controls i from then on. The other steps and the restriction are unchanged; corruptions of
recipients are `CorruptRecipient`.

The state of a seat, as built [READ, §0.2], and what each part reveals:

| Part | Held | Reveals |
|---|---|---|
| long-term `seed` | always | every dealing it ever made or will make (`deal_seed`), and its decoder salt |
| pairwise keys K_{i→j}, K_{j→i} | epoch | every envelope it sent or received, for every session |
| signature key, KEM key (Part 1) | epoch | its pad shares of every claim |
| ([s′]_i, [s]_i), mpk | epoch | its long-term share |
| pool shares (`Unused`, `Locked`) | until ζ or `Done` | its point of each pool |
| `PartialPool`, buffered envelopes | until complete or closed | its points |
| echo record, chain state, evidence, messages | — | nothing secret |

## 2.2 (a) Small committees: the guessing argument

**Theorem A-small [PROVED].** Let Adv^{st} be the bound of Theorem P for a static adversary corrupting f seats.
For every adversary A in G-ID-CPA-C-ad against the code as built,

  Adv(A) ≤ C(n, f)·Adv^{st},

with the static bound evaluated at the resources of A. C(4, 1) = 4 and C(7, 2) = 21 [RAN]. Nothing has to be
erased.

*Proof.*
1. *Exactly f.* Let A′ run A and, after A has output its guess b′, corrupt further seats until f are corrupt,
   then output b′. Adv(A′) = Adv(A), and A′ always ends with exactly f corrupt seats. (Counting sets of size at
   most f, 5 at n = 4 and 29 at n = 7, is not needed.)
2. *The static adversary.* B draws C* uniformly among the C(n, f) sets of size f, declares C* corrupt in the
   static game, and runs A′. B plays every seat of C* by the honest algorithm, with the keys and randomness
   the static game gives the adversary for C*, until A′ corrupts it; then B hands A′ that seat's whole state,
   which B holds because it ran the seat. If A′ corrupts a seat outside C*, B stops and outputs a fair bit.
3. *The simulation is perfect until B stops.* A seat of C* run honestly by B sends exactly what the honest
   seat would: its DKG and Prep dealings, complaints, vk, ω, echoes, ζ, its `PadRelMsg`s and its decisions.
   The static challenger plays the others. Decision certificates of the static game carry the challenger's
   signatures; B adds those of C*. Nothing the challenger does depends on C* in a way A′ sees. So A′'s view,
   and hence its final set C_A, is independent of C*.
4. *Counting.* Pr[C_A = C*] = 1/C(n, f), independent of A′'s view and of the challenge bit. Hence
   Pr[B wins] = (1/C(n, f))·Pr[A′ wins] + (1 − 1/C(n, f))·½, and Adv(B) = Adv(A′)/C(n, f) ≤ Adv^{st}. ∎

*Checked against each step of the game.* Key generation: B deals for C* honestly, and the qualified set is a
function of the transcript in both games. Pools: the honest dealer of every pool (Lemma P) is outside C*, which
is all the static proof uses. Complaints and answers: B's seats complain exactly when honest ones would. The
echo: B's seats echo once per pool; Proposition U uses only that. Releases and claims: as for any message.
Restarts without an echo record: the same rule in both games. The argument fails nowhere for these steps. It
does need the static theorem for the profile at (n, f) = (4, 1) and (7, 2), whose parameters the engineering
lane is deriving: (C4) with m_h ≤ n − 2f, which is 2 and 3, sets the mask width, and Adv^{st} is read off
there. The factor multiplies every term, the computational ones included (4·Adv^RLWE, 21·Q_id·Adv^NTRU). At
n = 100 the factor is 2^87.9 and at n = 2000 it is 2^1830.2 [RAN]: worthless, hence (b).

## 2.3 (b) Large committees: the changes, and the theorem

### 2.3.1 The changes

Write o for the block (slot) at which session σ opens and R for its round length (`consistency-liveness.md`
Rule 2). The **window** of dealer j in session σ is the interval from the start of its round 1 to o + 3R, the
end of the answer round. j is **honest for σ** if it is not corrupted before the end of its window.

| | Change | Cost |
|---|---|---|
| E1 | The randomness of a dealing (secrets, blinding vectors, masks μ, polynomial coefficients, salts) is drawn fresh from the operating system per session, never from `seed`. At the end of round 1 the dealer erases it and the plaintext openings. It keeps the header, the n committed ciphertexts (for `Missing` answers and Rule 7) and the envelope keys of E2 until o + 3R, then erases the keys. `on_resend` sends the stored ciphertext. | Storage: the ciphertexts, 9.57 MiB per session at n = 100 and 195.5 MiB at n = 2000, until the pool is consumed (or kept on a data-availability layer). No round, no byte on the wire. |
| E2 | Envelope keys k_{σ,j,i} = H("c1a/ske", K_{j→i}^{(σ)}, σ, j, i) with K^{(σ+1)} = H("c1a/ratchet", K^{(σ)}), K^{(0)} the pairwise root of the epoch. The dealer keeps only K^{(σ_lo)} for the lowest σ_lo whose answer round is open and erases older states. The receiver keeps the state at the lowest session for which it still needs a key (it need not erase). | One hash per ordered pair per session. |
| E3 | The envelope cipher is the hash-based DEM of §1.4.1 under k_{σ,j,i}, in place of `body::seal`. | 16 bytes more per envelope; SHAKE256 over about 100 kB per envelope. |
| E4 | The signed header carries κ_{σ,j,i} = H("c1a/kc", k_{σ,j,i}) for every receiver i. | 32·n bytes per header: 128 B (n = 4), 224 B (n = 7), 3.2 kB (n = 100), 64 kB (n = 2000). |
| E5 | `Open` carries (envelope, path, k_{σ,j,i}); anyone checks k against κ, decrypts and runs the share check. New complaint `KeyMismatch(σ, j)` in round 2, filed by a receiver whose key does not match κ; the dealer answers in round 3 by publishing k_{σ,j,i}; an unanswered one disqualifies the dealer; with the answer, the receiver uses that key, and if its share then fails the check it publishes `Open`. The setup signature over a pairwise key is no longer used. | No new round. A published key is between two seats of which one is corrupt (Lemma S′). |

Nothing else is erased: the pool share, the long-term share, received envelopes and partial pools may stay
(§2.4 says why their exposure is harmless). E1 and E2 are the erasures the proof needs; E3 makes envelopes
openable by the simulator when a receiver is corrupted; E4 and E5 replace the setup signature, which bound a
long-term key that E2 does away with.

### 2.3.2 The theorem

**Theorem A-large (adaptive secrecy) [PROVED].** For the protocol with E1 to E5, in the model of secure
erasures and the random-oracle model, for every adversary A in G-ID-CPA-C-ad (at most f adaptive
corruptions), at both profiles and for every schedule:

  Adv(A) ≤ the bound of Theorem P, with its envelope term N_e·(Adv^{SKE} + Q_H·2^-256) replaced by
           ε_ad = 3·N_e·Q_H·2^-256 + N_ch·(Q_H + Q_O)·2^-256,

where N_e is the number of envelopes from dealers honest for their session to any receiver and N_ch ≤ n²·P the
number of ratchet values. The envelope cipher is no longer an assumption (the term N_e·Adv^{SKE} leaves). At
the full budget and Q_H = Q_O = 2^64 the new statistical terms are 2^-141.7 and 2^-142.7 at n = 100 and
2^-139.1 and 2^-140.1 at n = 2000 [RAN], so the statistical totals stay **2^-83.73 (P-R4096) and 2^-85.44
(P-R4096-N2000)**. Every other term is that of `theorem.md` §3, with the same constants.

What is erased, and when: by each dealer, its dealing's randomness and plaintexts at the end of its round 1,
and its envelope keys and the ratchet states that derive them at o + 3R. Nothing else: a seat's long-term KEM
key opens its own pad shares, which Hyb2 hands over anyway.

## 2.4 The proof, hybrid by hybrid

The structure is that of `theorem.md` §4. The new ingredients are four lemmas.

**Lemma LS (lazy sharings) [PROVED].** Let P be a vector of polynomials of degree ≤ f over a field, and let the
adversary see public linear images L(P) in full and learn P(α_i) for seats i that it names one at a time,
each choice a function of what it has seen, at most f in all. Suppose that for every fixed set C with |C| ≤ f
the joint law of (L(P), P(C)) depends on the constants P(0) only through a public function A(P(0)). Then the
simulator that publishes L(P) with constants consistent with A(P(0)) and answers each corruption by sampling
P(α_i) uniformly from the affine set consistent with L(P) and its earlier answers produces exactly the real
law of the adversary's view.
*Proof.* For a fixed set the law is uniform on an affine space determined by A(P(0)) (a linear image of uniform
higher coefficients plus a shift); conditional laws of a uniform law on an affine space are uniform on affine
slices, so sampling point by point gives the joint law. An adaptive choice is a function of the view so far,
and both worlds give the same conditional law of the next answer given the view (it is determined by the
joint law for the fixed set chosen so far plus the new seat). Induction over the corruptions. ∎
The hypothesis holds for: the shares of one dealing given its header (`small-dealing-proof.md` §3 and
`theorem.md` Lemma L: the header and f shares depend on x only through (R, v₀)); the long-term key and the pools
given vk, ω and ζ (`pool_view_from_aggregates`, machine-checked, aggregates (b′, w, z1, z3)); and with pads,
given vk, ω and the padded rows (Lemma 1.3, aggregates (b′, w, p3)). `mpc_adaptive/Share_Through.thy` has the
translation that moves a sharing to prescribed values on a set of seats without touching its secret, which is
the same operation. [RAN `toy.py` check 2 does it for the mode-P pad over several corruption orders.]

**Lemma E (envelopes the simulator can open) [PROVED].** In the random-oracle model, replace the body of every
envelope from a dealer honest for σ to any receiver by a uniform string and its tag by a uniform string, and
leave the oracles at (k, ctx) undefined. When the adversary obtains a state from which k_{σ,j,i} is derivable,
which happens only by corrupting the receiver (its ratchet state at some σ′ ≤ σ) or the dealer within its
window, program XOF("c1u/dem-pad", k, ctx) := body ⊕ opening and the tag oracle accordingly, with the opening
sampled at that moment by Lemma LS. The two games differ only if the adversary queried one of these points, or
a ratchet value, before it could derive it: at most 3·Q_H·2^-256 per envelope and (Q_H + Q_O)·2^-256 per ratchet
value. A corruption of the dealer after its window reveals K^{(σ_lo)} with σ_lo > σ, from which k_{σ,j,i} is a
preimage away.
*Proof.* The values are random-oracle outputs at points containing a 256-bit value the adversary does not
hold; the honest dealer and receiver never query the points outside their own computation, which the
simulator performs. κ in the header is H("c1a/kc", k), uniform until k is known. ∎

**Lemma D′ (designation at the close) [PROVED].** For every session σ that yields a pool, let D_σ be the
qualified dealer of least index that is honest for σ, and for the DKG let H₁ be the first m_h qualified
dealers honest for the DKG. They exist: a pool has at least f + 1 qualified dealers and at most f seats are
ever corrupt (likewise n − f qualified dealers of the DKG and m_h ≤ n − 2f). They are determined at the close,
which comes after every window of the session (o + 4R > o + 3R). By E1 and E2, after its window D_σ holds nothing
from which its dealing can be computed (Lemma E for the envelopes, erasure for the rest).

**Lemma L′ (an honest dealing under late corruption) [PROVED].** For a dealer honest so far, generate its header
from (R, v₀) as in Lemma L and keep x = x_known + x_fresh with x_fresh not yet sampled. If the dealer is
corrupted within its window, sample x_fresh ← D_{σ′} then and reveal the dealing (the polynomial by Lemma LS
given the header; the leaves by programming the salted hashes, n·Q_O·2^-256 as in ε_L; the envelopes by
Lemma E). If it is honest for σ, x_fresh is never sampled before the close, and from then on is used only as
Hyb1 (e) and Hyb4 use it. Exact, given Lemma L: x_fresh is independent of the view, which contains the
adversary's decision to corrupt. ∎

**The hybrids.**
- *Hyb0* is G-ID-CPA-C-ad for the protocol with E1 to E5.
- *Hyb1 (setup).* (0) samplers, (a) signatures and digests, as in `theorem.md`. (b) Envelopes by Lemma E in
  place of the SKE step; pad envelopes by HybP1, where a corrupted seat's pad envelopes are opened by decapsulating
  with its key, so the IND-CCA reduction embeds its challenge in a guessed envelope and stops if that seat is
  corrupted first; the bad event (a query at the DEM key before the corruption) has already happened if it
  matters, so the bound is N_pad·(Adv^{IND-CCA} + 3·Q_H·2^-256). (c) Honest dealings by Lemma L′. (d) A dealer
  corrupt for σ, including one corrupted within its window, has dealt shares that the simulator knows (it ran
  the dealer up to the corruption and plays the honest receivers); Lemma W applies to its header for every
  schedule, as before. (e) The honest part of the key is the sum over H₁, and the honest part of each pool is
  D_σ's fresh part (Lemma D′).
- *Hyb2 (shares).* Lemma LS in place of the fixed-set simulation: honest vk, ω, ζ and `PadRelMsg` are values of
  polynomials built from the aggregates and the corrupt seats' points; a corruption is answered by sampling the
  seat's points. What is sampled at a corruption, by phase:

| Corrupted when | The simulator hands over |
|---|---|
| in its round 1 as a dealer of σ | the whole dealing (Lemma L′); the seat is corrupt for σ |
| in rounds 2–3 of σ as a dealer | the envelope keys (Lemma E opens every envelope) and the ciphertexts; corrupt for σ |
| after its window | the header and ciphertexts (opaque), the ratchet state K^{(σ_lo)} |
| as a receiver, at any time | its ratchet states: Lemma E opens every envelope addressed to it with openings sampled by Lemma LS given each header; its partial and full aggregates are their sums |
| holding a pool `Unused` | the three points, uniform given the public polynomials |
| holding a pool `Locked` | the points, consistent with its public ω_i |
| after ζ (pool erased or not) | the points consistent with ω_i, ζ_i and the [s]_i it is handed: [p1]_i = ζ_{i,1} − [s]_i·c0, [p3]_i = ζ_{i,3}, [p0]_i = ω_i − a·[p1]_i − h·[p3]_i |
| holding pad shares (Part 1) | mode P: the keys r_{a,B} for B ∌ i, whose XOF values are programmed then (`toy.py` check 2); mode D: its pad openings by Lemma E and LS; in both, E(α_i) = y1_i − z1_i for its sampled z1_i |
| any time | ([s′]_i, [s]_i): [s]_i uniform, [s′]_i = vk_i − a·[s]_i (before round 4 of the DKG, its individual DKG shares by LS) |

  The answers need the aggregates b′, w and, for released pools, Z(0); they never need s, s′ or a mask. This is
  why the erasure of the pool share is not needed: its points are a function of public values and [s]_i.
- *Hyb3 (identity trapdoors), Hyb4 (order change), Hyb5 (Hint-RLWE), Hyb6 to Hyb8:* as in `theorem.md` and §1.6.
  Each reduction answers corruptions as Hyb2 does. The Hint-RLWE reduction knows b′ and the hints
  z̃ = y + s·c0, hence Z(0) for every released pool, and never the hint masks y or s: neither enters any state a
  seat hands over, because the masks live only in D_σ's fresh part and D_σ is honest for σ. The NTRU steps
  program H_id; no seat's state contains a trapdoor or depends on one. The challenge step does not involve
  seats. ∎

**Where the proof breaks without E1 and E2 (the code as built).** A seat corrupted after the release of a pool
σ of which it was D_σ hands over `seed`, hence its dealing x and in particular its part of p1. The simulator of
Hyb5 must then output a value of D_σ's mask consistent with the released z1 = p1 + s·c0, and the Hint-RLWE
reduction knows neither the hint mask y nor s, so it cannot. Re-designating another honest qualified dealer
D′ does not help: revealing D_σ's part then needs y − (D′'s part), which needs y. Guessing at release time which
qualified dealer will never be corrupted costs a factor per pool, a product over up to Q pools. The other
route, a Hint-RLWE game in which the adversary may learn, after the hint, all but one summand of each hint's
mask, would close it without erasure; it is not proved here. No attack is known on the code as built: a pool's
f + 1 qualified dealers cannot all be corrupted, so its mask is never known in the real game. The strongest
statement proved for the code as built is Theorem A-small, which is worthless at n = 100 and n = 2000.

**What remains open.** Nothing in the proof. Its assumptions are those of `theorem.md` Theorem 1 (synchronous
DKG; honestly set-up signature keys and pairwise roots), secure erasure (the implementation must leave no copy:
§4 item 2), IND-CCA of ML-KEM-768, and the random-oracle model for the DEM, the ratchet and the commitments. A
recipient is not a seat: its corruption is `CorruptRecipient` and is excluded for id*. No part of Theorem
A-large is machine-checked; §2.7 says what exists.

## 2.5 Per message: the simulator under corruption at any moment

| Message | Simulated as | Corruption of its sender or receiver, before or after |
|---|---|---|
| DKG / Prep header (commitment root, masked combinations g, norm vector v₀, projected combinations u, κ) | Lemma L from (R, v₀); g uniform; u from D·v₀ and uniform; κ uniform; leaves uniform | leaves of a later-corrupted receiver programmed (salted, Q_O·2^-256); dealer in window: Lemma L′ |
| envelope | uniform body and tag | Lemma E |
| `Missing` complaint, answer | the committed ciphertext | as the envelope |
| `KeyMismatch`, answer | only when one end is corrupt at filing (Lemma S′); the key is that party's | nothing new |
| `Open` | an honest seat opens only a bad envelope of a corrupt dealer | — |
| vk_i | V(α_i), V(0) = b′ | Lemma LS |
| ω_i | W(α_i), W(0) = w: uniform after Hyb4 for a release in the clear, computed from the simulator's masks for an honest claim | Lemma LS |
| echo | digest | — |
| ζ_i | Z(α_i), Z(0) from the hint | Lemma LS |
| `PadRelMsg` (honest claim) | Y(α_i), first constant uniform, second p3 from the simulator's masks | Lemma LS, Lemma 1.4 |
| pad envelope | zeros (HybP1) | IND-CCA with embedding; Lemma E for the DEM |
| `Done`, `Accept`, `Decoded` | the key (heights) or digests | — |

**Lemma S′ (a transcript opens no honest share, with E5) [PROVED].** Honest dealer and honest receiver derive
the same k from the same ratchet, and the dealer commits κ to it, so an honest receiver never files
`KeyMismatch` against an honest dealer, and an honest dealer publishes a key only in answer to one. So every
published key is of an envelope with a corrupt end, at the time of the complaint: the complainer (its own
share) or the dealer (its own dealing). An `Open` by an honest seat reveals the key of a bad envelope, whose
dealer is corrupt. The rest is `theorem.md` Lemma S. ∎

## 2.6 What changes in theorem.md for Part 2

- §1: the game gains the corruption oracle of §2.1 (G-ID-CPA-C-ad), and step 6 the windows and the erasures.
- §2: add Lemmas LS, E, D′, L′ and S′; Lemma S is replaced by S′ for the protocol with E5.
- §3: add Theorem A-small and Theorem A-large; the envelope assumption (SKE) leaves the list for the protocol
  with E3.
- §4: Hyb1 (b), (c), (e) and Hyb2 as in §2.4; each reduction answers corruptions by Lemma LS.
- §9 and the paper's "Does not cover. Adaptive corruption": replaced by Theorems A-small and A-large, with the
  model of secure erasures named.

## 2.7 What is already machine-checked, and what is not

- `C1_Pool` (Proposition U, one identity per pool, one echo per validator, the reachable release) is stated
  for a set of corrupted validators that only grows: it holds under adaptive corruption as it stands.
- `mpc_adaptive/Adaptive_Core.thy` proves, for threshold ML-KEM key generation, the shape used here: run the
  first part honestly, answer corruptions before the opening with the true state, erase, and after the opening
  answer with the kept share moved by a computable translation (`real_is_ideal`). `tske_compose/TSKE_Compose.thy`
  does the same for the slot keys, with the remark that nothing on the board may depend on the secret before
  the erasure. Here the header does depend on x before the dealer erases (v₀ = R·x + y); Lemma L′ handles it
  because the leak is the x_known of Lemma L. Neither theory is instantiated for C1.

---

# Part 3. The board on a public chain (Solana)

## 3.1 What the rules use of their log

`chain.rs` and `consistency-liveness.md` §2.7 use: a total order of transactions; deadlines counted in blocks
(rounds of a session); a deterministic state (sessions, records, the queues `ready` and `demand`, the
assignment map, the counter `used`, the set `done`); and, for the TIBE use, decided heights. The committee does
not run Solana, so heights of a committee chain are replaced by **requests**: claims (Part 1) and, for public
releases, `Request(identity, rule)` records whose approval is a deterministic predicate in the state function.

## 3.2 The program and its records

A Solana program `c1-board` with no interpretation of the protocol:
- `Board` account (address derived from ("c1-board", epoch)): n, f, the roster (each seat's Solana fee-payer key,
  the digest of its ML-DSA-65 key), the profile, R, W, m, T, K, Q, the pad mode, a sequence counter and a
  running hash of the log.
- `Blob` accounts, derived from ("c1-blob", epoch, author, nonce): written in chunks by their author
  (`WriteBlob`), then frozen by `Commit`.
- `Commit(kind, blob or inline ≤ 900 B)`: appends to log pages the entry (seq, slot, kind, author, H(data),
  blob address), freezes the blob (owned by the program, never written or closed again during the epoch and
  its grace period), and increments seq. For seat kinds the program checks that the transaction is signed by
  the author's registered fee-payer key; claims and requests may be posted by anyone who pays rent and fee.
- The program's upgrade authority is removed for the epoch.

Kinds and authors: `KeyReg` (seat: ek_i, signed); DKG and Prep `Header`, `Complaint` (`Missing`,
`KeyMismatch`, `Open`), `Answer` (seat); `RecordEcho` (seat, §3.5); `Claim` (anyone, signed by pk_R inside);
`PadRefused`, `Decoded` (seat); `Accept` (anyone, signed by pk_R inside); `Done` (seat, a key for a public
request); `Request` (anyone). Every seat record carries its ML-DSA-65 signature inside the data; the state
function verifies it and ignores the record if it fails. ω, echoes, ζ, `PadRelMsg` and envelopes stay off chain
(seat to seat and seat to claimant), as in the crate.

Sizes on chain at n = 7: a Prep header with κ is about 10 kB, a claim 20 kB (mode P, K = 3), a `Missing` answer
one ciphertext (about 100 kB, only on a complaint), a `Done` key 48.7 kB. Solana transactions carry at most
1,232 bytes, so a blob takes tens of transactions; the cost is rent and fees, not feasibility.

## 3.3 The state function

Γ(F) is computed from the entries whose slot is at most F, in seq order, and from F itself:
1. Entries are applied in seq order; seq follows the execution order, and slots do not decrease along it.
2. Deadlines are slot numbers: a session opened at a tick of slot o counts a header with slot ≤ o + R,
   complaints ≤ o + 2R, answers ≤ o + 3R, `Open` ≤ o + 4R, and its record is computed at o + 4R. Since slot F is
   finalized only after all its ancestors, every entry with slot ≤ F is in Γ(F)'s input, so a record computed
   at o + 4R ≤ F is final.
3. Ticks: the rules of `consistency-liveness.md` Rules 3 and 4 (assignment, retries, supply) run at every slot
   that is a multiple of a parameter P (for example 25 slots, about 10 s), in order, up to F; requests in place of
   heights; an assignment is (request, attempt, σ, u) with u = `used`.
4. Claims: at the first tick after a `Claim` entry, the gate's verifier is run on the witness for rb; the first
   claim for (gate_id, k) that passes is approved and (claim, 1) joins `demand`. `Accept` (valid pk_R signature)
   or f + 1 distinct valid `Decoded` complete the attempt and make k used; a retry joins `demand` at
   assignment + T if a < K.
5. `Done` for a public request: valid iff `KeyValid` accepts the key for the request's identity; the first valid
   one is the key, as Rule 5.

## 3.4 The finality rule

A seat acts on Γ(F) only for F the highest slot that its own Solana node reports as *finalized* (rooted). It
never acts on `confirmed` or `processed`. "Its own" means a validator or RPC node it runs, or a light client
that checks votes of more than two thirds of the epoch's stake for F; a seat that reads a third-party RPC
trusts that RPC with its liveness (with the guards below, not with secrecy).

## 3.5 Forks, reverted records, and the guards

Below finality, Solana forks are resolved before a seat sees them: an entry on an abandoned fork is never in
any Γ(F). A finalized slot that is later reverted is a failure of Solana's safety. The seats do not rely on its
absence for safety; each keeps these durable guards (the engineering lane's storage), G5 being the rule to stop:
- **G1** one record per session number: the first record it computes for σ, as `prep_finish` does today;
- **G2** one identity per pool: the lock (`Locked`), as today;
- **G3** one echo per pool *and one echo per assignment number*: the echo record maps σ ↦ D and u ↦ D, and the
  echo's digest is D = H(request, attempt, σ, u, digest(record of σ), id, w); a seat echoes only if neither entry
  exists or both equal D, and only for u < Q;
- **G4** an echo on the DKG record: before sending vk_i a seat signs `RecordEcho(epoch, digest(V_dkg))`, and it
  sends vk_i only after n − f `RecordEcho`s of the digest it computed;
- **G5** a seat whose later Γ contradicts a durable entry (another record for a closed σ, another assignment of
  a locked pool, a reused u) stops signing for the epoch and posts its evidence.

**Theorem B (safety on any board) [PROVED].** Let each honest seat be shown any sequence of finalized views,
inconsistent across seats or over time, with G1 to G5 kept and requests approved by the seat's own state
function. Then, with at most f corrupt seats, static or adaptive:
1. all honest key shares (ζ or `PadRelMsg`) of one pool are for one (request, attempt, u, record, identity, w);
2. at most Q pools have an honest key share;
3. honest seats send vk under one DKG record, so one b is certifiable;
4. an honest key share is for a request the seat approved itself; for id* that excludes corrupt claims
   (gate soundness) and undecided heights;
5. Theorem 1, Theorem P and Theorem A-large hold with the same bounds.

*Proof.* (1) Two honest shares of pool σ need n − f echoes each, of digests D and D′; two sets of n − f seats share
n − 2f ≥ f + 1, one of which stays honest and echoes once per σ (G3), so D = D′, and D binds everything listed.
(2) Map each such pool to its u: two pools with one u would need two quorums under u, impossible by G3; and
u < Q. (3) Likewise for `RecordEcho` (G4). (4) The state function is the seat's own. (5) Where `theorem.md`
and `consistency-liveness.md` §2.8 used agreement of the chain: (I1) is G1 per seat; (I2) and (I4) are replaced
by (1) and G2; (I6) by (2); (I3) and (I5) are local; Lemma P holds per record, since a seat computes its record's
size; Lemma S is about signed messages and holds per view. One case is new: honest seats in different views
may send ω for one σ under two records, or for two identities. Only one of them is released, by (1). The
simulator must then compute every other public syndrome of the pool. For a release in the clear (a height, a
corrupt claim) with designated dealer D₁, a syndrome of D₁'s mask under another identity y is
p0 + a·p1 + h_y·p3 of that mask, and in Hyb5 the reduction has p0 + a·p1 = (y0 + x) + a·(y1 + x1) with
y0 + a·y1 = z̃0 + a·z̃1 − b′·c0 from the hints z̃ and the public b′, and x, x1, p3 from its own preimage sample;
so it computes it. For an honest claim's attempt and for a pool that is never released, the simulator sampled
the masks itself. Syndromes that involve other dealers add masks the simulator knows. So the hybrids go
through unchanged. ∎

So the chain is trusted for nothing in safety, given G1 to G5 and the soundness of the gate. One policy property
does rest on its order: which of two claims for one (gate_id, k) is first. Under a reverted finalized slot both
can be approved by different seats, and both claimants, who both passed the gate, may receive keys of the
identity.

## 3.6 Liveness on Solana, and what the seats trust

**Theorem R on the board [PROVED, from `consistency-liveness.md` Theorem R].** Assume, besides that theorem's
assumptions on the seats: (S1) agreement: all honest seats' finalized views are prefixes of one sequence; (S2)
progress: after GST every slot is eventually finalized and every honest seat's node reports it within Δ_F;
(S3) inclusion: a seat's transaction is in a finalized slot within B slots after it is sent, after GST; (S4)
availability: frozen blobs stay readable until the epoch's grace period ends; (S5) the program is the one
specified and cannot be upgraded. Then every approved request is eventually completed while the budget lasts,
and every seat and claimant holds its result. *Proof.* Under (S1) Γ is a function of one sequence, which is the
hypothesis "agreement of the chain" of Theorem R; (S2) and (S3) give the bounds that Theorem R calls Δ and B,
with R ≥ B + ⌈2Δ/τ⌉ for the slot time τ = 400 ms; (S4) makes every record that Γ reads available to every seat;
then Theorem R's proof applies with requests in place of heights and Proposition P-rob in place of Theorem 3
for claims. ∎

**What changes in consistency-liveness.md.** §2.7: Rules 1 to 8 are stated over requests and slots, with the
ticks of §3.3; Rule 6 gains G3 and the u < Q check; Rule 5 has the claim forms (`Accept`, f + 1 `Decoded`).
§2.8: Lemma I's (I1), (I2), (I4) and (I6) become the per-seat guards and Theorem B (1) to (3); its agreement
hypothesis moves to §2.9. §2.9: (CL) is instantiated by (S1) to (S5).

**What the seats must trust about the chain:** for secrecy, one release per pool and the budget, nothing
(Theorem B), provided each seat runs the state function on views it obtained itself and keeps G1 to G5. For
liveness: (S1) to (S5), that is, fewer than a third of Solana's stake faulty for finality, inclusion despite
leaders that may censor (resubmission over rotating leaders), paid rent, and an immutable program. A seat that
reads a third-party RPC adds that RPC to what it trusts for liveness.

---

# 4. For the implementer: every change to the crate, in order

Each item lists its tests. Mutations go into the crate's mutation list with the test that detects them. Run the
named tests only (`cargo nextest run -p pqtr-c1 -E 'test(<name>)'`).

1. **Hash-based DEM** (`pqtr-c1/src/dem.rs`, new): `seal(k, ctx, m)`, `open(k, ctx, body)` exactly as §1.4.1.
   Tests: `c1u_dem_roundtrip`, `c1u_dem_rejects_tag_and_key_commitment` (flip one byte of each part),
   `c1u_dem_vectors` (fixed vectors). Mutation `dem-tag-unchecked`.
2. **E1 dealing randomness and erasure** (`validator.rs`): `deal_seed` and the use of `seed` in `my_dealing`
   are removed; round 1 draws from `OsRng` (tests take an injected source behind a `cfg(test)` constructor);
   `SessionRun` keeps `Dealt.header` and the ciphertexts only, and the openings, secrets and tree are zeroized
   (all of them: `V3sOpening` and the sampled vectors need `Zeroize`); `on_resend` returns the stored
   ciphertext byte for byte. Add `Validator::corruption_view()` (test-only) returning exactly what §2.1's table
   says a corruption hands over. Tests: `c1a_dealer_state_after_round1_has_no_dealing` (after round 1 the view
   contains no secret, opening or seed from which the header's shares follow; check by trying: the shares of an
   honest receiver are not recomputable from the view), `c1a_resend_is_the_committed_ciphertext`. Mutation
   `deal-seed-from-long-term`.
3. **E2, E4, E5: ratchet, key commitments, `KeyMismatch`** (`msg.rs`, `dealing.rs`, `validator.rs`):
   `session_key` becomes the ratchet derivation; `ValidatorKeys` holds per-pair ratchet states; the header gains
   `key_commits: Vec<Hash>` (n entries) inside its signed digest; `ComplaintKind::KeyMismatch`; `Answer` gains
   the variant that publishes a key; `judge_dealer` disqualifies an unanswered `KeyMismatch`; `judge_open` checks
   the revealed key against κ and no longer uses `PairSigs` (delete `PairSigs` and `pair_key_digest`). Tests:
   `c1a_honest_session_unchanged` (an honest run qualifies everyone as before),
   `c1a_key_mismatch_disqualifies_a_silent_dealer`, `c1a_false_key_mismatch_reveals_only_the_complainer_share`,
   `c1a_open_checks_the_key_commitment`, `c1a_dealer_after_window_cannot_open_its_envelopes` (from
   `corruption_view()` after o + 3R, no envelope of σ decrypts). Mutations `key-commit-unchecked`,
   `ratchet-not-erased`, `mismatch-unanswered-qualifies`.
4. **G3 and the echo digest** (`release.rs`, `validator.rs`): `EchoMsg` gains `u` and the record digest;
   `w_digest` becomes D of §3.5; the echo record is keyed by pool and by u; `send_echo` refuses u ≥ Q.
   Tests: `c1b_one_echo_per_assignment_number` (two pools shown with one u: the second gets no honest echo),
   `c1b_echoes_split_release_nothing_on_a_forked_board` (half the honest seats see one assignment, half another:
   no pool is released twice, the u count holds). Mutation `echo-record-by-pool-only`.
5. **G4, the DKG record echo** (`validator.rs`): `RecordEcho` message; `dkg_round4` waits for n − f of them on
   its own digest. Test: `c1b_vk_waits_for_the_record_echo`, `c1b_two_dkg_records_give_no_vk_under_the_second`.
6. **G1, G2, G5 durable** (with the engineering lane's storage): the session records, locks and echo record are
   written before use; a contradicting view stops the seat. Test: `c1b_contradicting_view_stops_the_seat`.
7. **Seat KEM keys** (`msg.rs`): ML-KEM-768 per seat (the `libcrux-ml-kem` of `pqtr-sched`), registered as a
   signed record. Test: `c1u_seat_kem_key_registered_and_checked`.
8. **Requests in the chain state** (`chain.rs`): request kinds (heights, claims, public requests), attempts up to
   K, incarnations, approval by the gate verifier as an injected deterministic function, `Accept` and
   `Decoded`, retries; assignments carry u. Tests: `c1u_first_valid_claim_is_approved`,
   `c1u_claim_retries_stop_at_k`, `c1u_incarnation_advances_on_completion`,
   `c1u_assignment_numbers_are_the_budget`.
9. **Pads** (`pad.rs`, new): mode P (key generation, commitments, envelopes, a seat's check and share) and mode D
   (a dealing of d coordinates over the existing `v3s` commitment and masked combinations, with no norm block). Tests:
   `c1u_prss_shares_lie_on_one_polynomial` (also against `toy.py`'s construction at n = 4 and 7),
   `c1u_prss_rejects_a_key_off_its_commitment`, `c1u_dealt_pad_consistency` (a pad dealer that gives two seats
   inconsistent shares is refused by one of them), `c1u_pad_envelope_bound_to_the_claim` (an envelope copied
   into another claim does not open).
10. **Padded release** (`release.rs`, `validator.rs`): `PadRelMsg` as a `SharePoint`; a seat sends ω for a claim
    only with an accepted pad share; `combine` over `PadRelMsg` returns Y(0); `Evidence::PadZeta`. Tests:
    `c1u_padded_release_completes_and_the_recipient_key_is_valid`,
    `c1u_padded_value_is_not_a_key` (`KeyValid` fails with z1 + E(0) in place of z1, and decryption with it fails),
    `c1u_corrupt_seat_padded_share_is_convicted`, `c1u_bad_pad_blames_no_seat`,
    `c1u_a7_schedule_gives_the_adversary_no_key` (the schedule of `c1v2_a_height_whose_pool_one_validator_lacks_is_given_another_pool`
    with an honest claimant: the adversary's decoding of the padded polynomial does not decrypt the deposit).
    Mutations `pad-not-added`, `pad-reused-across-attempts`, `omega-without-pad`.
11. **Recipient library** (`claimant.rs`, new): build a claim (ch, pads, envelopes, rb), unpad, complete,
    `KeyValid`, decrypt with `ibe::decrypt`; post `Accept`. Test: `c1u_claimant_end_to_end` (n = 4 and n = 7, one
    corrupt seat sending a wrong padded share).
12. **Board adapter** (a separate crate, not `pqtr-c1`): the entry format, Γ over finalized entries with
    deadlines in slots and ticks every P slots, the finality rule; the Solana program `c1-board` of §3.2. Tests in
    that crate: Γ applied to a recorded log equals `ChainState` over the same entries as blocks; an entry on a
    non-finalized slot never changes Γ.

The order matters: 1 before 3 and 9 (both use the DEM); 2 and 3 before any adaptive test; 4 and 8 before 10;
5 to 7 are independent of the rest.
