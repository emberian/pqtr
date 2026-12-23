# C1 made usable: release to a claimant, adaptive corruption, and a board on a public chain

Companion to `spec.md`, `theorem.md`, `consistency-liveness.md` and `small-dealing-proof.md`, for the code in
`crates/pqtr-c1` at `7a7bd45`. Nothing in the crate was changed for this document; §4 is the list of changes
for the implementer, and `usable-notes.md` has notes for the lane doing the crate's engineering.

Tags: [READ] source and place, read for this file; [RAN] command and saved output; [PROVED] proved here.
Scripts: `docs/c1/v2/usable/sizes.py` (counts and sizes, output `sizes.out`) and `docs/c1/v2/usable/toy.py`
(the algebra of §1 and §2 over small fields and a degree-8 ring, output `toy.out`), both run with `python3 -I`.

## 0. The answer in brief

**Release to the claimant (§1).** Two designs are specified, both advancing the gate's incarnation counter `k`
at **claim approval** rather than completion (*the record must move no later than the first moment at which any
party could hold the key*, closing stealth key extraction without advancing `k`, finding `C1-2`) and charging
retries per attempt:
- **Mode E (recommended at every committee size `n`, §1.3):** The claim carries one fresh ML-KEM-768
  encapsulation key `ek_R` (`1.2 kB` once per claim, vs `63.6 MiB` per attempt of claimant-dealt pads at
  `n = 2000`), bound into `rb` in the gate's witness. Each seat seals its key share `ζ_i` to `ek_R` and signs
  the ciphertext with the request tuple. R decapsulates, decodes with up to `f` errors and erasures, and sweeps
  the spend-key / escrow note (§0.1). If any seat sent a wrong share and R wants it blamed, R publishes `dk_R`
  for that single already-swept claim so everyone opens the signed ciphertexts and checks them against the
  certified polynomial. Mode E cannot burn pools on unreadable pads and has no pad to reuse across pools.
- **Claimant-dealt one-time pads (modes P and D, §1.4):** When immediate blame without revealing an unswept
  key is required, R deals a fresh degree-`f` pad `E ∈ R_q` (`6.1 kB` at `n = 4`, `20.2 kB` at `n = 7` via
  mode P; `3.10 MiB` at `n = 100`, `63.6 MiB` at `n = 2000` per attempt via mode D), enters the assignment
  queue only after `n − f` `PadOk(claim)` messages (preventing garbage envelopes from burning pools), and each
  seat posts `ζ′_i = (z1_i + E(α_i), z3_i)` while durably keying its lock/echo by `(request, attempt)` and
  erasing the used pad share (preventing a forked board from adding one pad to two pools).

**Adaptive corruption without erasures (§2, `Lemma X` & `Theorem A-large′`).** (a) For `n = 4, f = 1` and
`n = 7, f = 2`, the static theorem gives adaptive security with factor `C(n, f) = 4` and `21` (`Theorem A-small`).
(b) **At every committee size `n` (in particular `n = 100` and `n = 2000`), full adaptive security holds with
the static bound and no guessing factor, *without* assuming secure erasure of dealing randomness or envelope
ratchets (`Lemma X` and `Theorem A-large′`, §2.3–2.4)**, requiring only the hash-based envelope DEM (`E3`),
per-receiver key commitments (`E4`, `32 n` bytes), and the `KeyMismatch` complaint (`E5`). Because a dealing's
header is statistically independent of its fresh part (`theorem.md` Lemma L) and public protocol messages
depend only on sums over qualified dealers, unrevealed honest fresh parts are exchangeable given their sum: a
simulator holding `m − r` prepared Gaussian draws and an unknown sum `U` of `r` draws hands over the `k`-th
prepared draw upon the `k`-th adaptive dealer corruption, re-designating lazily without erasing anything. The
dealer-side randomness erasure (`E1`) and `pqtr_core::durable` ratchet erasure (`E2`) remain valuable as
**defense-in-depth** (and `E1` becomes load-bearing if multi-pool-per-session monomial mixing, `horizon/06
§A6.2`, is adopted), while only the `Lock`, echo, and pool-consumption records are safety-critical durable state.

**The board and the pre-`ω` `Lock` (§3).** Solana (or any untrusted log / third-party RPC) serves as an
ordered board evaluated over finalized slots. On a forked or inconsistent board, two honest seats shown two
identities `id₁, id₂` for one pool `σ` before `ω` would reveal two syndromes `w₁, w₂`, letting an adversary
solve `p₃ = (w₁ − w₂)/(h₁ − h₂)` and `w₀₁ = p₀ + a·p₁` and grind `J` candidate identities to steer the
challenge norm `|c₀(ζ)|²` by `≈ ln J` (breaking the `Theorem B` item 5 Hint-RLWE bound, and provably
impossible to repair black-box without an extra round by `theorem.md` Theorem 2′). Adding **`G6`: a durable
signed `Lock(σ, u, request, attempt, record_digest)`** requiring `n − f` matching `Lock`s before any honest
seat sends `ω` (one signed digest per seat, zero extra cost when the log is the committee's own BFT consensus)
ensures at most one syndrome per pool on every board, closes one-pad-on-two-pools via its `(request, attempt)`
key, and restores `Theorem B` item 5 in full.

| Statement | Status |
|---|---|
| Theorem P (secrecy with claims, incl. `CorruptRecipient` `Hyb6′` repair; Mode E & pads) | proved here (§1.5–1.6), on `theorem.md` Theorem 1 |
| Proposition P-rob (padded / Mode E release is robust and attributable) | proved here |
| Proposition P-dec (the claimant's decryptions of ciphertexts of the adversary's choice) | proved here |
| Theorem A-small (adaptive, factor C(n, f); code as built) | proved here |
| Lemma X & Theorem A-large′ (adaptive at every n, **nothing erased**; changes E3–E5) | proved here (§2.3–2.4; `docs/reeval/lattice-tier.md` §2) |
| Theorem A-large (adaptive with E1–E2 erasure as defense-in-depth) | proved here (§2.4–2.5) |
| Theorem B (safety & exact secrecy bounds on any board, with pre-`ω` `Lock` G6) | proved here (§3.5; `docs/reeval/lattice-tier.md` §3) |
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

## 1.3 The candidates, and why Mode E is recommended at every `n`

**(A / Mode E) Shares encrypted to R's fresh per-claim ML-KEM-768 key (recommended at every `n`).**
The claim carries one fresh ML-KEM-768 encapsulation key `ek_R` (`1,184 B`), bound into the recipient binding
`rb` that the gate's witness certifies. Seat `i` seals `ζ_i = (z1_i, z3_i)` under `ek_R` using the hash-based
DEM, signs `(request, attempt, σ, u, id, D, ct_i, body_i)`, and delivers it to R:
- *Robustness:* R decapsulates with `dk_R` and decodes privately with up to `f` errors and erasures. Holds.
- *Attribution after sweep:* By Lemma 1.1 and Lemma 1.2, proving publicly that a share is off the polynomial
  reveals `Z(0)`. In the primary escrow / spend-key workflow (§0.1), R sweeps the note immediately upon
  recovering `(z1, z3)`, after which the single-incarnation identity key protects nothing further. If any seat
  sent a malformed encapsulation or an off-polynomial share and R wishes to convict that seat, R simply
  publishes `dk_R` (bound to its deterministic `keygen` seed) for that one claim: anyone opens all signed
  ciphertexts and checks them against the certified polynomial identically to a public release.
- *Structural advantages over claimant-dealt pads:*

| Property | Claimant-dealt pad (Modes P / D, §1.4) | **Mode E** (`ek_R` per claim) |
|---|---|---|
| Claimant upload, per attempt | `6.1 kB` (`n = 4`) to **`63.6 MiB`** (`n = 2000`) | **`1.2 kB` once per claim** (independent of `n`) |
| Unservable claim burning pools | Possible unless gated by `n − f` `PadOk` (§1.4.4) | **Impossible:** R sends no shares for seats to verify |
| One pad added to two pools on a forked board | Possible without `(request, attempt)` Lock + pad erasure | **Impossible:** no pad exists |
| Public blame for a bad share | Immediate, while keeping `(z1, z3)` hidden | At R's choice after sweeping the note |
| Stealth extraction without advancing `k` (`C1-2`) | Closed by approve-time incarnation advance (Rule 1) | Closed by approve-time incarnation advance (Rule 1) |

- *Fate: **recommended default at every committee size `n`.***

**(B) Blinded extraction via claimant-dealt one-time pads (Modes P and D, retained when pre-sweep blame is required).**
The response is linear: `F_id·(z̄ + e) = t + F_id·e`.
- *A short mask `e`:* a noisier hint on `(s′, s)` that hides `z̄` only if wider than `B_z = 2^54.4`, destroying
  the shortness check.
- *A uniform degree-`f` pad `E ∈ R_q`:* seats add `E(α_i)` to `z1_i` (keeping `z3_i = [p3]_i` unpadded, since
  `s` enters only through `z1 = p1 + s·c0`). The padded shares form a degree-`f` codeword decoded in public to
  `Y(0) = (z1 + E(0), z3)`. To prevent three protocol attacks (`docs/reeval/lattice-tier.md` §1.1) — (a) a
  corrupt claimant holding one seat sending `2f` good pad envelopes and 1 bad one to interpolate `z1` privately
  while letting the claim lapse so incarnation `k` never advances (`C1-2`), (b) garbage envelopes burning `K`
  pools, and (c) a forked board assigning one `(claim, attempt)` to two pools `σ, σ′` so an honest seat leaks
  `(p1 − p1′) + s·(c0 − c0′)` — §1.4 enforces four mandatory rules:
  1. **Approve-time incarnation advance:** `k` advances the moment a claim is *approved*, before any seat acts.
  2. **`PadOk` quorum (pad modes):** a pad-mode claim enters the pool queue only after `n − f` `PadOk(claim)`
     records (`PadRefused` is deleted).
  3. **`(request, attempt)` Lock & durable pad erasure:** `Lock` (§3.5) and echo records are keyed by `(σ, u,
     (request, attempt))`, and a seat durably erases `E_a(α_i)` when recording its echo.
  4. **Paid retries:** retries are requested and paid per attempt rather than bundling `K` free pools per fee.

**(C) A key posted under an encryption that committee and recipient jointly remove.**
- If the pad is derived from a long-term committee secret `k` and R's key (`[k]_i·pk_R`), a corrupt recipient
  with `pk_R = 1` recovers `k = Y(0) − z̄` and breaks every future pad. *Rejected.*

## 1.4 The protocol

### 1.4.1 Identities, keys and the claim

- **Identity of a claim (approve-time incarnation advance, closing `C1-2`):**
  `id = "c1v2/claim:" ‖ chain_id ‖ epoch ‖ gate_id ‖ k` (little-endian u64s, 32-byte `gate_id`), where `k` is
  the *incarnation* of `gate_id`: **the number of earlier claims of `gate_id` that the board has *approved***
  (§3.3), advancing immediately at approval before any seat sends a `Lock` or `ω`. An approved incarnation `k`
  that fails delivery remains retryable by a paid retry for `(gate_id, k)` without advancing the counter
  again, while new deposits read the current counter and encrypt to the next unused incarnation. Thus a
  corrupt claimant that quietly extracts `(z1, z3)` from `f + 1` honest shares without posting `Accept` gains
  nothing on subsequent deposits.
- **Seat keys (pad modes P/D) and claimant key (Mode E):** in Mode E, the claim carries R's fresh ML-KEM-768
  encapsulation key `ek_R` (`1,184 B`) directly and seats need no KEM key; in pad modes P and D, each seat `i`
  registers at epoch start an ML-KEM-768 encapsulation key `ek_i` signed with its ML-DSA-65 key.
- **Claim header:** `ch = H("c1u/claim-head", board id, epoch, gate_id, k, pk_R, nonce_R)`, with `pk_R` the
  claimant's ML-DSA-65 key and `nonce_R` 32 fresh bytes.
- **Paid per-attempt retries:** each attempt `a` is requested and paid individually (preventing a corrupt
  claimant from forcing `K` pools for one fee). In pad modes, attempt `a` uses fresh pad `a`; a pad is never
  used on two pools (enforced on all boards by the `(request, attempt)` key in `Lock` G6 and durable pad-share
  erasure at echo time).
- **Hash-based DEM** (also used in §2): for a one-time key `K` and context `ctx`, `Seal(K, ctx, m) =
  (κ, c, τ)` with `κ = H("c1u/dem-kc", K)`, `c = m ⊕ XOF("c1u/dem-pad", K, ctx)`, `τ = H("c1u/dem-tag", K,
  ctx, c)`; `Open` checks `κ`, then `τ`, then unpads. 64 bytes of overhead. `H` and `XOF` are SHAKE256.
- **Recipient binding:** in **Mode E**, `rb = H("c1u/rb-e", ch, ek_R)`; in **pad modes P/D**,
  `rb = H("c1u/rb", ch, H(PC), H(ENV))`. The gate's witness must state `rb` wherever the legacy code stated
  `eph_root`.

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

### 1.4.4 The claim record, approval, and `PadOk` gating

- **Mode E claim:** `(ch fields, Mode::E, ek_R, witness, rb, signature of pk_R)`. Approval is a deterministic
  function of the board (§3.3): when the gate verifier accepts `witness` for `rb` on unused `(gate_id, k)`, the
  claim is approved, the gate's counter advances immediately to `k + 1`, and `(claim, 1)` enters `demand` at
  once (no `PadOk` step is needed because R sends no shares to seats).
- **Pad-mode (P/D) claim:** `(ch fields, mode, pad commitment/header, ENV, witness, rb, signature of pk_R)`.
  Upon witness verification on `(gate_id, k)`, the claim is approved and the counter advances immediately to
  `k + 1`, **but `(claim, a)` enters `demand` only after `n − f` seats have posted `PadOk(claim, a)`**
  confirming their pad envelope opened and verified. An honest claimant receives `n − f` `PadOk`s from the
  honest seats alone; a claim with unreadable envelopes is never assigned a pool or budget unit, and
  `PadRefused` is eliminated.

### 1.4.5 Release of one attempt

The chain assigns attempt `(claim, a)` a pool `σ` with assignment number `u < Q` (§3.3). Seat `i`:
1. checks that its finalized state approves `claim`, assigns `σ` to `(claim, a)` with `u < Q` (and in pad
   modes that `n − f` `PadOk(claim, a)` are on the board and it holds an accepted pad share for `(claim, a)`).
   It durably records and signs **`Lock(σ, u, claim, a, digest(record of σ))`** (§3.5 `G6`), refusing if any
   of the three keys `σ`, `u`, or `(claim, a)` was already locked to another tuple;
2. **only after `n − f` matching `Lock`s**, sends `ω`, forms the `W`-certificate, and records/sends its echo
   `D = H(claim, a, σ, u, digest(record of σ), id, w)` (`G3`, keyed by `σ`, `u`, and `(claim, a)` — in pad
   modes durably erasing `E_a(α_i)` into the pending response in the same atomic write);
3. with `n − f` echoes of `D`, computes `ζ_i = ([p1]_i + [s]_i·c0, [p3]_i)`, erases the pool share, and:
   - in **Mode E**, encapsulates `(ct_i, K_i) = ML-KEM.Encaps(ek_R)`, seals `body_i = Seal(K_i,
     ("c1u/mode-e", ch, a, i), ζ_i)`, and sends `EncRelMsg = Sign_i(claim, a, σ, u, id, D, ct_i, body_i)`;
   - in **pad modes P/D**, sends `PadRelMsg = Sign_i(claim, a, σ, u, id, D, z1_i + E_a(α_i), z3_i)`;
4. in Mode E, R decapsulates `≥ 2f + 1` shares and decodes `(z1, z3)` privately (publishing the deterministic
   keygen seed of `dk_R` after sweeping the note if it wishes to convict a faulty `EncRelMsg` in public); in
   pad modes, anyone decodes `Y(0) = (y1, y3)` from `2f + 1` agreeing `PadRelMsg`s and R computes
   `z1 = y1 − E_a(0)`, `z3 = y3`;
5. R reconstructs `(c0, ·) = Decomp_β(t − w)` and `z0 = t − a·z1 − b·c0 − h_id·z3`, and checks `KeyValid`.
6. Completion & paid retries: R may post `Accept(claim, a)` (or `f + 1` seats post `Decoded` in pad modes). If
   an attempt times out without delivery, R may submit a paid `Retry(claim, a + 1)` (carrying a fresh pad in
   pad modes, or reusing `ek_R` in Mode E) for the already-assigned incarnation `(gate_id, k)` without moving
   the gate's counter.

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

**Theorem P (secrecy with claims, repaired for post-release `CorruptRecipient`) [PROVED].** Under the
assumptions of `theorem.md` Theorem 1, IND-CCA of ML-KEM-768 and the random oracles of the DEM, for every
adversary in G-ID-CPA-C with `f` static corruptions (in either **Mode E** or **pad modes P/D**), the advantage
is at most the bound of `theorem.md` §3 (with `Q*·(ε_smp + Adv^{RLWE}_{σ′_p})` added inside the bracket
multiplied by `Q_id`, `Q*` the number of attempts of `id*`, requiring zero parameter/width change) plus

  `ε_claim = N_ct·(Adv^{IND-CCA}_{ML-KEM} + 3·Q_H·2^-256) + N_r·Q_O·2^-255`,

where `N_ct` is the number of ML-KEM-DEM ciphertexts under honest keys (`EncRelMsg` ciphertexts to honest
`ek_R` of `id*` in Mode E, or pad envelopes `N_pad` to honest seats in modes P/D) and `N_r` is `0` in Mode E
(or the number of pad keys/leaves of honest claims of `id*` in modes P/D). At the full budget the statistical
part of `ε_claim` is below `2^-147` at both profiles [RAN], and the statistical total stays `2^-83.73` and
`2^-85.44`.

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

*Proof of Theorem P (with the `Hyb4`/`Hyb5`/`Hyb6′` repair for `CorruptRecipient`, `docs/reeval/lattice-tier.md` §1.2).*
Notice first why an honest claim for a non-challenge identity `id ≠ id*` cannot simply be simulated without a
Hint-RLWE hint: `G-ID-CPA-C` permits `CorruptRecipient(claim)` *after* `claim`'s attempt has already released!
If the simulator drew `Y_1(0)` uniformly without holding a valid short key `z̃_1 = p_1 + s·c_0`, handing over
`E(0)` (or `dk_R` in Mode E) upon `CorruptRecipient(claim)` would yield `Y_1(0) − E(0)` that fails `KeyValid`.
Instead, we trapdoor **every** released attempt in `Hyb4` and decouple honest claims of `id*` only in `Hyb6′`,
after `id*` is guessed (where `CorruptRecipient` is forbidden by the game restriction):
- *Hyb4 (trapdoor order on **all** released attempts).* Switch **every** released attempt — heights, corrupt
  claims, and honest claims alike — to the trapdoor order (uniform `u`, `w = t − u`, `(x, p_3) ← SamplePre`,
  hint masks `y`). The total number of hints remains at most `Q` because the budget `Q` counts pool
  assignments (`u < Q`), regardless of request kind.
- *Hyb5 (Hint-RLWE).* Replace the `≤ Q` hints by simulated hints `z̃_1`. Every released attempt of an honest
  claim for `id ≠ id*` now holds a genuine short `z̃_1` passing `KeyValid`! In pad modes, the simulator
  publishes uniform `Y_1(0)` (justified by `HybP1` + Lemmas 1.3–1.4 for uncorrupted claims) and, if
  `CorruptRecipient(claim)` is called later, programs/opens the pad to `E(0) := Y_1(0) − z̃_1` (or in Mode E,
  encrypts shares of `(z̃_1, p_3)` to `ek_R` directly so handing over `dk_R` on `CorruptRecipient(claim)` is
  exact!).
- *Hyb6 (guess `id*`) and **`Hyb6′` (decouple honest claims of `id*` before removing `id*`'s trapdoor)**.*
  Guess `id*` (factor `Q_id`; abort if an approved corrupt claim or `Decide` targets `id*`). Now `CorruptRecipient`
  is never called on any claim for `id*`. In `Hyb6′`:
  - In **Mode E**, replace the `EncRelMsg` ciphertexts to `ek_R` on attempts of `id*` by encryptions of zeros
    (IND-CPA/CCA of fresh `ek_R` + ROM DEM), so `z̃_1` is unused on `id*`.
  - In **both Mode E and pad modes** (after `HybP1`–`HybP2` zero out pad envelopes for `id*`'s honest claims
    so `Y_1(0)` is uniform), the adversary's view of each attempt of an honest claim for `id*` is `(w, p_3)`
    generated via `(x, p_3) ← SamplePre(h*, T*, w − known − ψ)` with `ψ = y_0 + a·(y_1 + x_1)` and `x, ψ`
    never revealed. By `theorem.md` Lemma G, `(target, x, p_3)` is within `ε_smp` of `(x + h*·p_3, x, p_3)`
    for fresh Gaussians, making the view `(p_0 + a·p_1 + h*·p_3 + known, p_3)` for fresh `p_0, p_1` of width
    `σ′_p ≈ 2^36`. Replacing `p_0 + a·p_1` by uniform independent of `p_3` costs `Q*·(ε_smp + Adv^{RLWE}_{σ′_p})`
    (inside the `Q_id` bracket). From `Hyb6′` onward, no attempt of `id*` uses `T*`!
- *Hyb7 to Hyb8* unchanged: in `Hyb7`, `h*` becomes uniform at one NTRU advantage (since `Hyb6′` removed the
  last use of `T*`); in `Hyb8`, the four-sample RLWE challenge step goes through unchanged. ∎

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

### 2.3.2 `Lemma X` & `Theorem A-large′` (Adaptive at every `n`, **nothing erased**)

While §2.3.1 lists five changes `E1`–`E5`, **neither `E1` (erasing dealing randomness) nor `E2` (ratchet
erasure) is required for full adaptive security at every committee size `n`** (`docs/reeval/lattice-tier.md`
§2.2–2.3)! Because a dealing's header `(R_j, v_{0,j}, g, u)` is statistically independent of its fresh part
`φ_j ← Φ` (`theorem.md` Lemma L) and `vk, ω, ζ` depend only on sums over qualified dealers, the simulator
never needs to pin an unknown Hint-RLWE mask to a specific designated dealer `D_σ` in advance: when any
honestly dealt qualified dealer is corrupted, the simulator hands it a pre-sampled draw `v_k ← Φ` and lets the
remaining uncorrupted qualified dealer(s) carry the unknown summand `U`!

**Lemma X (lazy designation without erasures) [PROVED].** *Work after `Hyb1(a)–(d)` of `theorem.md` §4 in the
random-oracle model, with the hash-based envelope DEM (`E3`), per-receiver key commitments (`E4`–`E5`), and
salted Merkle leaves, and **assume nothing is ever erased** (corrupting seat `j` at any moment reveals every
secret `x_j`, blinding vector, polynomial coefficient, mask `μ`, salt, and envelope key it ever held, plus all
received shares). For a session with `m` honestly dealt qualified dealings where at most `m − r` (`r ≥ 1`) of
their dealers are ever corrupted, let the simulator hold `m − r` known independent draws `v_1, …, v_{m−r} ← Φ`
and oracle access to public functions of `S := U + Σ_{k=1}^{m−r} v_k` where `U` is the sum of `r` unknown
independent draws of `Φ`. Answering the `k`-th corruption of an honestly dealt qualified dealer `j` with fresh
part `v_k` (`x_j = κ_j + v_k`, blinding vector `v_{0,j} − R_j·x_j`, uniform consistent degree-`f` polynomial
coefficients, and salted leaves / `E3` DEM envelopes opened by ROM programming) and answering corrupted
receivers via Lemma LS produces the exact real distribution of the adversary's view (up to the existing ROM
programming terms `ε_L` and Lemma E).*

*Proof.* Conditioned on the adversary's view `V_t` after `t < m − r` corruptions of honestly dealt qualified
dealers — which depends on the unrevealed fresh parts only through their sum `S − Σ_{i≤t} φ_{j_i}` — the
remaining `m − t` fresh parts in both the real game and the simulation are `m − t` independent draws from `Φ`
conditioned on a fixed sum, an **exchangeable** joint law invariant under coordinate permutations. Because the
adaptive index `j_{t+1}` is a function of `V_t`, `v_{t+1}` has the exact conditional law of `φ_{j_{t+1}}`.
Given `(header_j, x_j)` and at most `f − 1` already-revealed receiver shares, the dealer's degree-`f`
polynomials are uniform on a non-empty affine slice, and since `r ≥ 1` uncorrupted honestly dealt dealers
remain unfixed, their unrevealed polynomials absorb the aggregate difference at every evaluation point `α_i`. ∎

**Theorem A-large′ (adaptive secrecy at every `n`, nothing erased) [PROVED, from Lemma X].** *For the protocol
with **`E3`, `E4`, and `E5` only** in the random-oracle model — with **no erasure of dealing randomness (`E1`)
and no envelope ratchet (`E2`)** (dealers may even derive session coins from a long-term seed) — every
adversary `A` in `G-ID-CPA-C-ad` making at most `f` adaptive corruptions has advantage bounded by `Theorem P`
with `N_e·(Adv^{SKE} + Q_H·2^-256)` replaced by `3·N_e·Q_H·2^-256` (statistical totals unchanged at
**`2^-83.73` (`P-R4096`) and `2^-85.44` (`P-R4096-N2000`)**).*

*Proof.* Apply Lemma X with `r = 1` per pool (`m ≥ f + 1` qualified dealings, at most `f` ever corrupt or
dishonestly dealt, so `m − 1` known samples `v_k` suffice and `U` carries the `Hyb4` hint-masked summand within
`2ε_conv + ε_smp`) and `r = m_h` for the DKG (`n − 2f ≥ m_h` never-corrupted honestly dealt qualified dealers
whose sum `U` has width `√m_h·σ′_s` as in `Hyb1(e)`). No corruption answer ever touches `U`. ∎

**Role of `E1` and `E2` (`pqtr_core::durable` ratchet erasure) as defense-in-depth:**
- Operational backups, VM snapshots, or non-durable ratchet restarts no longer threaten the adaptive secrecy
  theorem (`Theorem A-large′` holds without any erasure assumption!).
- We retain `E1` and `E2` (`pqtr_core::durable`) in the crate as **defense-in-depth** (limiting post-compromise
  transcript exposure in practice, and keeping `E1` ready should the multi-pool-per-session monomial rule of
  `docs/horizon/06-keygen-and-one-message.md` §A6.2 be enabled, where adaptive subset selection after a public
  coin does rely on `E1`).
- What **is** unconditionally safety-critical in durable storage is the state backing one-release-per-pool and
  the budget `Q`: **`G1`–`G6` (especially the pre-`ω` `Lock`, the echo record, and pool consumption)**.

**Theorem A-large (adaptive secrecy with E1–E5 defense-in-depth) [PROVED].** For the protocol with E1 to E5, in the model of secure
erasures and the random-oracle model, for every adversary A in G-ID-CPA-C-ad (at most f adaptive
corruptions), at both profiles and for every schedule:

  Adv(A) ≤ the bound of Theorem P, with its envelope term N_e·(Adv^{SKE} + Q_H·2^-256) replaced by
           ε_ad = 3·N_e·Q_H·2^-256 + N_ch·(Q_H + Q_O)·2^-256,

where N_e is the number of envelopes from dealers honest for their session to any receiver and N_ch ≤ n²·P the
number of ratchet values. The envelope cipher is no longer an assumption (the term N_e·Adv^{SKE} leaves). At
the full budget and Q_H = Q_O = 2^64 the new statistical terms are 2^-141.7 and 2^-142.7 at n = 100 and
2^-139.1 and 2^-140.1 at n = 2000 [RAN], so the statistical totals stay **2^-83.73 (P-R4096) and 2^-85.44
(P-R4096-N2000)**. Every other term is that of `theorem.md` §3, with the same constants.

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

**Why fixed-index designation needed E1–E2, and how `Lemma X` removes them.** If the reduction committed upfront
to `D_σ` (the least-numbered qualified dealer honest at `o + 3R`), a later corruption of `D_σ` without `E1`
would demand `D_σ`'s share of `p_1`, which equals `(unknown Hint-RLWE mask y) − (known shares)` only if the
other qualified dealers' shares were already fixed! `Lemma X` (§2.3.2) avoids fixing *which* uncorrupted
qualified dealer holds `U`: it hands `D_σ` one of the `m − 1` pre-sampled Gaussian masks `v_k` and lets an
still-uncorrupted honest qualified dealer `D′` absorb `U`, closing full adaptive security with **zero
erasures** (`Theorem A-large′`).

**What remains open.** Nothing in the proof. `Theorem A-large′` rests solely on the assumptions of
`theorem.md` Theorem 1 (synchronous DKG; honestly set-up signature keys), IND-CCA of ML-KEM-768 (for claims),
and the random-oracle model for `E3`–`E5` and the commitments — **with no secure-erasure assumption**. No part
of `Theorem A-large′` or `Theorem A-large` is machine-checked yet; §2.7 lists existing Isabelle theories.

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

Kinds and authors: `KeyReg` (seat: ek_i, signed, pad modes only); DKG and Prep `Header`, `Complaint` (`Missing`,
`KeyMismatch`, `Open`), `Answer` (seat); `RecordEcho` (seat, §3.5); `Claim`, `Retry` (anyone, signed by pk_R
inside); `PadOk`, `Decoded` (seat); `Accept` (anyone, signed by pk_R inside); `Done` (seat, a key for a public
request); `Request` (anyone). Every seat record carries its ML-DSA-65 signature inside the data; the state
function verifies it and ignores the record if it fails. `Lock`, ω, echoes, ζ, `EncRelMsg`, `PadRelMsg` and
envelopes stay off chain (seat to seat and seat to claimant), as in the crate.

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
4. Claims: at the first tick after a `Claim` entry on the current unused `(gate_id, k)`, the gate's verifier is
   run on the witness for `rb`; the first claim that passes is approved and **immediately advances `gate_id`'s
   incarnation counter to `k + 1`** (§1.4.1, `C1-2` fix). In Mode E, `(claim, 1)` joins `demand` immediately; in
   pad modes P/D, `(claim, a)` joins `demand` once `n − f` valid `PadOk(claim, a)` entries are present. `Accept`
   (valid `pk_R` signature) or `f + 1` distinct valid `Decoded` complete the attempt; if an assigned attempt has
   not completed by `assignment + T`, a paid `Retry(claim, a + 1)` for that already-approved `(gate_id, k)` is
   eligible without advancing the counter again.
5. `Done` for a public request: valid iff `KeyValid` accepts the key for the request's identity; the first valid
   one is the key, as Rule 5.

## 3.4 The finality rule

A seat acts on Γ(F) only for F the highest slot that its own Solana node reports as *finalized* (rooted). It
never acts on `confirmed` or `processed`. "Its own" means a validator or RPC node it runs, or a light client
that checks votes of more than two thirds of the epoch's stake for F; **with the pre-`ω` `Lock` (`G6` below), a
seat that reads a third-party RPC trusts that RPC only with its liveness, never with secrecy or the Hint-RLWE
security bound** (without `G6`, a dishonest RPC showing two seats different assignments for one pool before `ω`
would expose two syndromes of that pool; see §3.5).

## 3.5 Forks, reverted records, the two-syndrome steering attack, and the `Lock` guard (`G6`)

Below finality, Solana forks are resolved before a seat sees them: an entry on an abandoned fork is never in
any Γ(F). A finalized slot that is later reverted — or a dishonest third-party RPC feeding seats inconsistent
views — is handled without trusting the board for safety or secrecy.

**Why `G1`–`G5` alone were insufficient for `Theorem B` item 5 (`docs/reeval/lattice-tier.md` §3).** Suppose
`f ≥ 2` and an inconsistent board shows honest seat A that pool `σ` is assigned to `id₁` and honest seat B
that `σ` is assigned to `id₂`. Without a quorum check *before* `ω`, seat A sends `ω_A(id₁)` and seat B sends
`ω_B(id₂)`. Combined with `f` corrupt points on the degree-`f` syndrome sharing, the adversary interpolates
both `w₁ = w₀₁ + h₁·p₃` and `w₂ = w₀₁ + h₂·p₃`, solves
`p₃ = (w₁ − w₂)/(h₁ − h₂)` and `w₀₁ = p₀ + a·p₁`, and can now evaluate `c₀(y) = Decomp₀(t − w₀₁ − h_y·p₃)`
offline across `J` candidate identities `y` (inflating `max_ζ |c₀(ζ)|²` by `≈ ln J` above the unselected
Lemma B hint bound before showing `2f − 1 ≥ f + 1` remaining honest seats its chosen winner!). Moreover, once
`(w₀₁, p₃)` are fixed in public, `theorem.md` Theorem 2′ rules out any black-box reduction preserving the
static Hint-RLWE bound.

**The repair (`G6`: durable quorum `Lock` before `ω`).** Every seat keeps six durable guards before emitting
messages:
- **G1** one record per session number: the first record it computes for `σ`, as `prep_finish` does today;
- **G2** one assignment per pool (`Locked`);
- **G3** one echo per pool, *per assignment number `u < Q`*, and *per `(request, attempt)`*: the echo map keys
  `σ ↦ D`, `u ↦ D`, and `(request, attempt) ↦ D` for `D = H(request, attempt, σ, u, digest(record of σ), id, w)`
  (and in pad modes durably erases `E_a(α_i)` on recording `D`);
- **G4** an echo on the DKG record: before sending `vk_i` a seat signs `RecordEcho(epoch, digest(V_dkg))`, and
  sends `vk_i` only after `n − f` matching `RecordEcho`s;
- **G5** a seat whose later `Γ` contradicts a durable entry stops signing for the epoch and posts its evidence;
- **G6 (`Lock` before `ω`):** before sending `ω` for pool `σ`, a seat durably records and signs
  **`Lock(σ, u, request, attempt, digest(record of σ))`**, signing at most **one `Lock` per pool `σ`, one per
  assignment number `u < Q`, and one per `(request, attempt)`**; **an honest seat sends `ω` for `σ` only after
  receiving `n − f` valid `Lock`s for the exact same 5-tuple!** (When the log is the committee's own BFT
  consensus, finalized block agreement already provides `G6` at zero extra messages; on an external public
  board, `G6` costs one signed digest per seat and one off-chain message delay.)

**Theorem B (safety and exact secrecy bounds on any board, with `G1`–`G6`) [PROVED].** Let each honest seat be
shown any sequence of finalized views, inconsistent across seats or over time, with **`G1` to `G6`** kept and
requests approved by the seat's own state function. Then, with at most `f` corrupt seats, static or adaptive:
1. all honest syndromes `ω_i` and all honest key shares (`ζ`, `EncRelMsg`, or `PadRelMsg`) of one pool `σ` are
   for **one** `(request, attempt, u, record, identity)`, and all honest key shares are under one `w`;
2. at most `Q` pools ever have an honest `ω_i` or key share, and each `(request, attempt)` uses at most one pool;
3. honest seats send `vk` under one DKG record, so one `b` is certifiable;
4. an honest `Lock`, `ω`, or key share is for a request the seat approved itself; for `id*` that excludes
   corrupt claims (gate soundness) and undecided heights;
5. `Theorem 1`, `Theorem P`, `Theorem A-large′`, and `Theorem A-large` hold **with the exact same bounds**.

*Proof.* (1) Two honest `ω` messages for different 5-tuples on pool `σ` require two quorums of `n − f` `Lock`s,
which intersect in `n − 2f ≥ f + 1` seats containing at least one seat that is never corrupted and signed at
most one `Lock` for `σ` (`G6`); hence **every honest `ω` of `σ` is for one identity and one session record**
(eliminating the two-syndrome leak completely!), and `G3` likewise ensures one `w` for key shares. (2) By the
`u` and `(request, attempt)` keys of `G6` and `G3`, quorum intersection maps each active pool injectively to
`u < Q` and prevents one `(request, attempt)` (and hence one pad in modes P/D) from ever touching two pools.
(3)–(4) follow from `G4` and local state evaluation. (5) Because at most one syndrome `(id, w)` is ever formed
by honest seats per pool `σ`, the `Hyb4` order of events (identity fixed before the single syndrome `w` of `σ`
exists) is preserved identically to a consistent chain, and `Lemma X` / `Theorem P` apply unchanged. ∎

So the chain is trusted for nothing in safety, given `G1` to `G6` and the soundness of the gate. One policy property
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
(Theorem B), provided each seat runs the state function on views it obtained itself and keeps `G1` to `G6`. For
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
4. **`G6` (`Lock` before `ω`) and `G3` echo keys** (`release.rs`, `validator.rs`): add signed
   `Lock(σ, u, request, attempt, record_digest)` durably keyed by `σ`, `u < Q`, and `(request, attempt)`;
   require `n − f` matching `Lock`s before sending `ω`; key `EchoMsg` / `w_digest` (`D` of §3.5) by `σ`, `u`,
   and `(request, attempt)`. Tests: `c1b_omega_waits_for_lock_quorum` (forked board showing two assignments
   for `σ` produces at most one syndrome), `c1b_one_lock_and_echo_per_attempt` (one `(request, attempt)` never
   touches two pools), `c1b_one_echo_per_assignment_number`, `c1b_echoes_split_release_nothing_on_a_forked_board`.
   Mutations `omega-without-lock`, `echo-record-by-pool-only`.
5. **G4, the DKG record echo** (`validator.rs`): `RecordEcho` message; `dkg_round4` waits for `n − f` of them on
   its own digest. Test: `c1b_vk_waits_for_the_record_echo`, `c1b_two_dkg_records_give_no_vk_under_the_second`.
6. **G1, G2, G5, G6 durable** (with `pqtr_core::durable`): the session records, `Lock` table, echo table and
   pool consumption are persisted before any message leaves (note: `E1`/`E2` ratchet durability in items 2–3 is
   defense-in-depth by `Theorem A-large′`, whereas `G1`–`G6` durability is safety-critical). Test:
   `c1b_contradicting_view_stops_the_seat`.
7. **Mode E claimant release (default at every `n`) & optional seat KEM keys** (`msg.rs`, `release.rs`,
   `claimant.rs`): support `Mode::E` (`1.2 kB` fresh `ek_R` in the claim bound into `rb`, `EncRelMsg` sealing
   `ζ_i` to `ek_R`, optional post-sweep `dk_R` blame check); retain seat ML-KEM-768 `KeyReg` only when pad
   modes P/D are configured. Tests: `c1u_mode_e_end_to_end`, `c1u_mode_e_post_sweep_blame_convicts_bad_share`.
8. **Requests & approve-time incarnation advance in chain state** (`chain.rs`): request kinds (heights, claims,
   public requests), **incarnation `k` advancing immediately on claim approval** (`C1-2` fix), `n − f`
   `PadOk(claim, a)` gating before pool assignment in pad modes (`PadRefused` removed), paid per-attempt
   `Retry`, assignments carrying `u < Q`. Tests: `c1u_first_valid_claim_is_approved`,
   `c1u_incarnation_advances_on_approval_before_release`, `c1u_unreadable_pad_never_consumes_a_pool`,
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
