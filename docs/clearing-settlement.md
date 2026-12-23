# Settlement for the price-only clearing: deposits and payouts that keep quiet

> **Status: a design that is not built.** No circuit, program instruction or bridge of this document
> exists, nothing in it is measured except the JoinSplit it reuses, and no paper may claim settlement
> from it. Revised on 23 December 2026 after an outside audit found three holes in the first version
> (§6): a refund that minted value, a deposit that anyone could squat on, and a result post that could
> freeze every deposit. The repairs are in §§1.2, 2.2–2.4, 2.7 and 3, and conservation is now stated as
> an invariant with its argument (§3.2). The fill an owner reads is its fill in both modes since the
> clearing's change of the same day (PROOF.md §§2, 3).

2026-12-22. A design; nothing of it is built. Tags: [READ] from the file named, at the revision named;
[MEASURED] a number some run in the tree produced, with its source; [ESTIMATE] a number derived here
and not run; [INFERRED] argued here.

Sources. The clearing: `papers/clearing-price/main.tex` and `appendix.tex`, the crate
`research/function-release-rs` (its `src/clear.rs`, `src/mask.rs`, `src/world.rs`), the proofs
`research/function-release/PROOF.md`. The pool: the dregg-winter-workshop repository at `3ca19d9d6`
(2026-12-22), read only, paths below relative to its root. Dates of pool files are their last commit
(`git log -1 --format=%ad`).

## 0. Answer

- **Funding.** Before it reserves a slot, a trader makes one ordinary pool JoinSplit whose first output
  is a *deposit note*: in the asset its order gives, of exactly the order's worst case (a buyer
  `π(L)·q` money, a seller `q` lots), with an `app_tag` that commits to the *terms*: market, batch,
  the order, a pad `κ` of the trader's choice, the one-time holder key of the slot it will reserve,
  the payout owner and the payout salts. The note's commitment is the reservation's funding
  reference, a field the code already has. Any number of reservations may name it; at the decision
  only the first slot that the validators confirm for it is live, and only its owner can make a slot
  confirmable (§2.2), so naming somebody else's deposit blocks nothing. Real JoinSplit
  inputs must have `app_tag = 0`, so the trader cannot spend the deposit again; only the new SETTLE
  circuit can.
- **The link** (§2.3). The clearing hands every trader its shares of two *answer rows*, the packed
  random order and the result pad `π_o`. With its masked order the trader posts `κ̂ = κ − π_o` and a
  root `R_o` of `n` salted leaves, one per validator, each holding that validator's two answer
  shares. A proof BIND shows that the leaves are the evaluations of two polynomials of degree `f`
  whose constant terms make the terms' order equal to the posted masked order, make `κ = κ̂ + π_o`,
  and make the deposit hold exactly the worst case. Each validator checks its own leaf against the
  shares it holds, and the slot is funded when `2f + 1` validators confirm. Then `f + 1` honest
  confirmations pin both polynomials.
- **The clearing does not change for settlement.** Same openings, same rounds, same preprocessing, both
  modes. The order string grows by 34 bytes (`κ̂`, `R_o`).
- **Payout** (§2.4). After the result is certified, the trader proves SETTLE on the pool chain. It
  opens its deposit and reads `v_o = z_o + κ̂_o − κ`, which is its own result, from the public opening
  `z_o`. From the result it computes its fill `x` and net units `δ = x − ς·q`, and creates two
  standard notes for its own owner: money `(1−ς)·π(L)·q − π(p*)·δ` and goods `ς·u·q + u·δ`. The
  circuit checks that the deposit it spends holds exactly the worst case of the terms' order in the
  terms' asset, so the payout is a conversion of what was deposited and nothing else. A REFUND pays
  back the deposit note's own asset and amount, read from the note, not from the terms. No token
  leaves the pool vaults, and the netting is the auction's own: `Σδ = 0`.
- **Public after it:** the price, the order count, the blank slots, and the times of reservations and
  strings, as now. Added: which pool JoinSplit funded which slot, and when each slot settled or was
  refunded. Side, size, limit, deposit asset and amount, fill, payout amounts and the batch's volume
  stay hidden. A relayer sees only this public data and the network origin of what it relays. A
  committee with at most `f` corrupt validators learns no more than the public, which is Theorem 1
  extended (§3.1).
- **Funds** (§3.2–3.3). With at most `f` corrupt validators, payouts conserve each asset exactly. This
  is an invariant of every transaction on the pool chain, stated and argued in §3.2: no rounding, each
  deposit is used once, and an aborted or blank slot gets its deposit back. Against any committee, an
  honest trader either gets its deposit back or makes exactly the trade its order makes at the
  published price: the result is posted as an explicit list of live deposits, so every deposit can
  always take one of the two exits. **The pool's solvency in the market's two assets is not protected
  above `f` corrupt validators.** A counterexample is in §3.3. The only variant we found that bounds
  the damage publishes the multiset of net fills.
- **Costs** (§2.6). Per order on the pool chain: one standard JoinSplit, measured at 268,890 proof
  bytes, 145 stage packets and 39,229,704 CU on Solana (LiteSVM), plus one SETTLE. SETTLE has about
  the size of the depth-2 JoinSplit and is not measured [ESTIMATE]. Per order for the committee: a
  BIND proof of about 2^16–2^17 words, roughly 100–190 KB [ESTIMATE], which every confirming
  validator verifies. At 1,000 orders that is 100–190 MB per validator per batch, against 1.31 MB
  received today. This is the design's largest new cost.
- **Open:** how the pool chain checks the committee's certificate (§2.5, the same gap as the paper's
  Appendix B.6); BIND and SETTLE are not written; the validators' bandwidth for BIND; solvency above `f`.

## 1. What must stay hidden, and from whom

### 1.1 The pool as built [READ]

- **A note** is `note5Commit = TurboSHAKE256("DRGPN5\x01" || asset_id 32 || amount u64 || owner_root 32
  || app_tag 32 || salt 24)`. That is 135 bytes, one Keccak-p[1600,12] block. The asset is inside
  the commitment, and one tree of depth 12 and arity 4 holds every asset
  (`dreggference/crates/dreggference-wire/src/pool5.rs`, 2026-12-17).
- **A JoinSplit** (`panzk/lean/PanZk/Pool/Pool5JoinSplitAndPoiSlabEmit.lean`, `ValidPool5JoinSplit`,
  2026-12-17) spends 2 inputs and creates 2 outputs in **one** asset `txAsset`. Either input may be a
  dummy. It proves:
  - the inputs' membership and nullifiers `nf = H("DRGNF5" || sk_spend || cm || leaf_idx ||
    pool_scope)`, and `nf0 ≠ nf1`;
  - `app_tag = 0` on every real input;
  - conservation `in0 + in1 = out0 + out1 + public_withdraw + relayer_fee < 2^64`;
  - an arbitrary `app_tag` on `out0` (typed notes), and `app_tag = 0` on `out1`;
  - the relayer, recipient, fee and memo bound into `relayer_recipient_binding`.

  `pub_asset = txAsset` if a public amount or fee is nonzero, and `pub_asset = 0` otherwise.
- **Public per JoinSplit:** the 42 words of `Pool5JoinSplitPublic` (`pool5_joinsplit.rs`,
  2026-12-17): pool root, scope, two nullifiers, two output commitments, `pub_asset`, the withdraw
  amount, the relayer fee, the binding, and two link commitments. The discovery event adds `leaf_idx0`
  and `memo_hash`. The ML-KEM-1024 memo envelopes (2,126 B each) travel off chain. So a JoinSplit with
  no public amount and no fee **hides its asset and every amount**.
- **A relayer** receives the proof, the public arguments and the encrypted envelopes. It can delay or
  drop them. It cannot redirect a payout or raise its fee, because the program recomputes the binding.
- **Typed notes.** A note with `app_tag ≠ 0` is spendable only by a circuit made for it. Two such
  circuits exist:
  - CoReceiptFill (partial-fill maker notes; a solver learns the amounts).
  - SwapClear (`SwapClearSlabEmit.lean`, commit `0923ac839`, 2026-12-22, Lean only). One clearer, who
    knows every intent, pays `n` intent notes at one rate. Its `termsTag` fixes each payout's owner
    and salt.

  We reuse SwapClear's pattern: terms in the `app_tag`, and payout salts fixed by the terms. We do not
  reuse its trust model, because nobody may know every order.
- **Deployment.** The Devnet pool was closed on 2026-12-22, and its relay `dreggfi-devnetd` was
  removed in `40ab25ecf`; the last copy is at `30062aeaf` (`docs/notes/devnet-reclaim-2026-12-22.md`).
  The numbers below are LiteSVM measurements.

### 1.2 The functionality `F_settle`

`F_settle^mode` extends `F_price^mode` (PROOF.md §3) with a market and an ideal pool.

**The market** `M = (a_M, a_G, N, π, u, b, mode, T_res)`:
- `a_M` and `a_G` are the money and goods asset ids.
- `π(h)` is the money atoms per unit at level `h`, nondecreasing, with `2·π(N−1)·Q < 2^64`.
- `u` is the goods atoms per unit (a lot).
- `Q = 2^b − 1` for blocks and `Q = 1` for units.
- `T_res` is the result deadline of a batch.

**The ideal pool** keeps every party's shielded holdings per asset. To everyone it reveals only that a
transaction happened, when, through which relayer, and fresh random handles for its notes.

0. **Fund.** An honest trader inputs `(fund, b, order (L, q, ς), payout owner ω)`. The pool debits
   `w(L, q, ς)` of asset `A(ς)` from it: `w = π(L)·q` and `A = a_M` if `ς = 0`; `w = u·q` and
   `A = a_G` if `ς = 1`. It returns a deposit handle `d`. Everyone learns `d` and the time. A corrupt
   trader may create any deposit.
1. **Reserve.** As step 0 of `F_price`, with funding reference `d`.
2. **Orders.** As step 1. An honest trader's order is the one it funded. A corrupt trader's slot is
   live only if its deposit is exactly `w(order)` in `A(ς)` for batch `b`, names this slot's holder,
   and no earlier slot of `b` is live with the same deposit; otherwise the simulator gives `⊥`. A slot
   that names another party's deposit is blank and changes nothing for that party. The simulator may blank honest slots and learns
   nothing by doing so. With delivery in time it never does.
3. **Clearing.** As steps 2–3 of `F_price`: everyone gets `(B, R, p*)`, and the owner of a live `o`
   gets `y_o`.
4. **Settle.** At a time of its choice, the owner of a live `o` with fill `x_o` and `δ_o = x_o − ς_o q_o`
   receives money `(1−ς_o)·π(L_o)·q_o − π(p*)·δ_o` and goods `ς_o·u·q_o + u·δ_o` in fresh notes owned
   by `ω_o`. The owner of a blank slot, or of a deposit attached to no live slot of `b`, receives its
   deposit back: the same asset and amount. Everyone learns the slot or deposit handle, the time, and
   fresh handles.
5. **Stop.** If the batch stops (the with-stop variant of PROOF.md §3), or no result exists by
   `T_res`, no slot settles and every deposit of `b` is refundable.

**Public**, which is also what every party gets:
- `(B, R, p*)`;
- what the chain shows of reservations, including the deposit handles;
- the times of deposits, strings, settlements and refunds.

**The committee** (at most `f` corrupt) gets the same, plus its own uniformly random shares and the
outputs of the corrupt traders.

**A relayer** gets the public data of what it relays and the network origin of the sender.

**Leaks the design cannot remove:**
- That a pseudonymous party funded a slot, and when it did.
- That it settled, and when. A wallet that settles only when filled leaks its fill by timing. Wallets
  should settle at a random time in a fixed window, or let one relayer submit every settlement of a
  batch at once.
- Which slots are blank, which is already in `R`. A refund shows blankness and nothing more.
- That a slot is live, which is public in the paper too. An order of quantity zero stays possible:
  the binding proof below (BIND) forces a deposit of amount 0, which is still a hidden note.

**Leaks the design removes:**
- side, size and limit (a transparent deposit shows them);
- the fill (a transparent payout shows it);
- the deposit asset and amount;
- the payout amounts;
- the batch's net flow per asset, which is zero inside the pool, so nothing crosses the vault border;
- the volume. Theorem 2(d) of PROOF.md stays true: the public cannot tell whether a trade occurred.

**One leak we keep but could remove:** the link between a slot and the JoinSplit that funded it. Its
public data are two nullifiers that cannot be linked to earlier notes, two hiding commitments and zero
amounts, so the link reveals the deposit's time and nothing else. Removing it would mean proving the
deposit's membership inside BIND and SETTLE without naming the note: 12 more Keccak calls in each, and
a nullifier keyed by a secret in the terms. §2.7 says when that is worth it.

## 2. The design

### 2.1 The candidates and their fate

1. **Fixed-denomination notes per slot, change returned by a shielded payout.** On a transparent chain
   the fixed note hides the deposit, but the payouts still differ by fill. Paid as fixed notes, they
   publish the multiset of net fills, and with it the volume. In a shielded pool the amount is hidden
   anyway, so fixed denominations buy only one thing: if every slot locks the same worst case in
   *both* assets (`π(N−1)·Q` money and `u·Q` goods), no funding check is needed. But every buyer must
   then hold goods and every seller money. The payout still needs the binding of §2.3, so nothing is
   saved. **Rejected.** It survives only as the solvency variant of §3.3.
2. **Shares bound to a note commitment.** What the committee must know before the first opening is
   that each live slot's deposit holds the worst case of the order it will clear.
   - *The existing spend proof* cannot carry this. It proves membership, conservation and bindings, and
     its statement has no word for anything the validators hold. Its typed `out_note0` does carry the
     terms, and §2.2 uses that.
   - *A linear check on shares against a committed value* needs a commitment that is linear over
     `GF(P)`. The pool's commitments are hashes. An Ajtai-type lattice commitment that the validators
     compute from their shares would be linear. But SIS-binding at modulus 8191 needs thousands of
     binary randomness entries per commitment [ESTIMATE], and its opening inside a pool proof is a
     matrix product of that size. It is also a new assumption in the pool's TCB. **Rejected.**
   - *Hashing inside the MPC* (the committee makes a note commitment from shared bits). Keccak-p[1600,12]
     costs 1,600 ANDs a round. Over `GF(P)` every XOR is a product too, so a call costs about 9×10^4
     products [ESTIMATE: θ about 4.5K and χ 3.2K products a round, 12 rounds]. At two notes per order
     and 1,000 orders that is about 2×10^8 products a batch, against the clearing's few thousand.
     **Rejected.**
   - *A trader's proof over salted share commitments* (BIND). The validators check the commitments one
     share at a time, and the proof shows they lie on one polynomial. This is the cheapest link we
     found. **Adopted** (§2.3).
3. **Payouts as new shielded notes.** Minted *by the committee*: rejected, because that is the MPC hash
   of item 2. Minted *by a proof over the committee's opened results*: adopted (SETTLE). The proof is
   the trader's own, over `z_o`, which the committee opens today. The binding makes it sound.
4. **Netting inside the batch.** A uniform-price double auction balances itself: the fills add up to
   the supply (PROOF.md Theorem 3(d)), so `Σ_o δ_o = 0`. Each SETTLE converts one order's deposit
   across the two assets at `p*`, and the sums per asset close over the batch. Nothing is netted
   against an outside pool, so SwapClear's border sums are not needed. **Adopted, as a property, not a
   step.**

Two further candidates were considered for the link.
- *The committee encrypts each result under an LWE key of the trader* (linear in shares, so the
  ciphertext can be opened). The trader would then prove decryption. But the trader would also have to
  prove its key well formed: a polynomial product of rank 2–3 over 256 coefficients inside a pool
  proof, with no NTT modulo 8191. And the preprocessing would need shared small noise. **Rejected on
  cost.**
- *Validators release per-outcome hash labels.* The trader must then prove `f + 1` preimages at one
  hidden index, which is several hundred Keccak calls, more than BIND. **Rejected.**

### 2.2 Parties, messages, and what goes where

**Market id** `mid = keccak256("pqtr/settle/market/v1" || a_M || a_G || N || π table || u || b || mode ||
committee id || pool scope)`.

**Terms** `T = (mid 32, b 8, κ 8, L 8, q 8, ς 8, η 32, ω 32, σ_M 24, σ_G 24)`. That is 184 bytes. `κ` is
uniform in `GF(P)`, chosen by the trader; `η` is the holder of the slot the trader will reserve (the
hash of a `pqtr_sched::OneTimeKey`, made before the deposit; the slot's cell must be signed by that
key); `σ_M` and `σ_G` are the payout salts. `termsTag(T) =
TurboSHAKE256("pqtr/settle/T/v1" || T)`, two blocks.

**Deposit note** `D = note5Commit(A(ς), w(L, q, ς), ω, termsTag(T), s_D)`, created as `out_note0` of a
standard JoinSplit. The change goes in `out_note1`. The JoinSplit has `public_withdraw = 0` and
`relayer_fee = 0`, so `pub_asset = 0` and the asset stays hidden. A fee in the deposit's asset would
set `pub_asset` to it, which is the side. Relayers are therefore paid from the reservation fee, which
is public and the same for everyone. `memo_hash = 0`: the trader knows every field of its notes.

**Sequence for one slot `o` of batch `b`:**

| Step | Who | Message | Where |
|---|---|---|---|
| 1 | trader | JoinSplit creating `D` (any time before 2) | pool chain |
| 2 | trader | reservation `(ticket, holder)`, funding reference `cm_D`, contact, a commitment to one ML-KEM-768 ciphertext per validator (as today) | committee chain |
| 3 | validators | the answers, as today: shares of the answer rows `Π_o` (packed random order) and `π_o` (pad) | private channel |
| 4 | trader | string: header, `Δ_o` (as today), `κ̂_o = κ − π_o mod P`, `R_o` | committee chain |
| 4' | trader | bundle `(b, o, ℓ_1..ℓ_n, π_bind)` | to every validator, off chain |
| 5 | validators | the admission check (below); validator `j` puts `confirm(b, o)` in its signed root of that round | committee chain |
| 6 | chain | the decision: a slot is live iff its string is well formed and it has `2f + 1` confirmations; otherwise it is blank | committee chain |
| 7 | validators | the clearing, unchanged (PROOF.md §2), which opens `z_o = v_o + π_o` | committee chain |
| 8 | validators | the result record (below), signed | committee chain, then the pool chain (§2.5) |
| 9 | trader | SETTLE or REFUND | pool chain |

`Π_o` and `π_o` are what `Mask::answer` sends (`src/mask.rs`): `answer_len = 2` in both
configurations. For units, `room = ⌊log2 P⌋ = 12` bits holds 8 price bits and the side bit. For blocks
it is 18 bits, holding 8 + 1 + 8 [READ `Shape::packing`].

**Leaf** `ℓ_j = TurboSHAKE256("pqtr/settle/leaf/v1" || b || o || j || Π_o(α_j) || π_o(α_j) || s_j)`,
with `s_j = SHAKE256("pqtr/frel/v2/settle-salt" || K_j || b || o)[0..24]`. Here `K_j` is the ML-KEM
shared secret of the reservation's ciphertext for validator `j`. Only the trader and `V_j` know it.
`R_o` is the 4-ary root over `ℓ_1..ℓ_n`, padded with the pool's zero leaves.

**Admission check of validator `j` for slot `o`:**
- (a) the string is well formed (`Fields::decode`, with `κ̂ < P`);
- (b) `cm_D` is a leaf of the pool tree under a *finalized* root;
- (c) `π_bind` verifies on `(mid, b, o, η_o, Δ_o, κ̂_o, cm_D, R_o)`, where `η_o` is the holder of slot `o`
  on record;
- (d) the leaves hash to `R_o`;
- (e) `ℓ_j` equals the leaf made from its own shares of `Π_o` and `π_o`, which are linear combinations
  of its stock, and from `s_j`.

If all hold, it confirms. Whether another slot names the same `cm_D` is not checked here: the first
version refused such a slot (here and in `World::request`), and that rule is what let anybody who
reserved a slot naming a victim's public `cm_D` first lock the victim out of its batch (audit CS-2).

**Decision.** A slot is live iff its string is well formed, its cell is signed by its holder, it has
`2f + 1` confirmations, and no earlier slot of `b` (in ticket order) that names the same `cm_D` is
live. A slot that names a deposit but cannot be confirmed is blank and displaces nothing: confirmation
needs a BIND proof, which needs the opening of `cm_D`, and BIND's statement 7 needs the slot's holder
to be the `η` in the terms. So for each deposit at most one slot is live, and that slot was reserved by
the deposit's owner.

The salts are derived from slot keys, which are erased when the batch is
fixed (PROOF.md §10.4). Confirmation comes before that, so the erasure schedule does not change.

**Result record.** For each *live* slot the entry `E_o = (o, cm_D, z_o, κ̂_o)`, in slot order; the
list `M_b` of these entries; and `RES_b = (mid, b, p*, B, h(M_b))`, where `h` is a keccak256 hash chain
over the entries. On a stop the record is `STOP_b = (mid, b)`. Both are signed by the validators in
their round roots. `M_b` itself is data that anyone may post (§2.4); the signature covers its hash.
Blank slots and unattached deposits have no entry: absence from `M_b` is what lets them refund. The
first version published only two Merkle roots (`W` over all entries, `A_b` over the sorted attached
deposits). A certified record with roots over nothing, or over an unsorted list, then left no deposit
a path to either exit, and froze every deposit of the batch (audit CS-3). With the list on chain the
program decides each exit by a lookup, and no form of the record can take both exits from a
deposit.

### 2.3 BIND: the link between a deposit and the shares

**Statement** `BIND(mid, b, o, η, Δ, κ̂, cm_D, R_o)`. There exist:
- an opening `(A, w, ω, T, s_D)` of `cm_D`;
- polynomials `Φ_0` and `Φ_1` of degree at most `f` over `GF(P)`, given by their coefficients;
- salts `s_1..s_n`.

They satisfy:
1. `cm_D = note5Commit(A, w, ω, termsTag(T), s_D)`, with `T.mid = mid` and `T.b = b`.
2. `ℓ_j = H(leaf tag || b || o || j || Φ_0(α_j) || Φ_1(α_j) || s_j)` for `j = 1..n`, and
   `R_o = Root4(ℓ_1..ℓ_n)`.
3. `Φ_0(0)` unpacks by `Shape::packing` into fields `(ρ, β, r)`, each in range and with zero spare
   bits.
4. `(T.L, T.q, T.ς)` is the order that `Fields::minus` inverts. Digit by digit `L_j = (Δ_j + ρ_j) mod
   2^{w_j}`, then `ς = Δ_ς ⊕ β` and `q_i = Δ_{q,i} ⊕ r_i`. For units `q = 1`.
5. `T.κ = κ̂ + Φ_1(0) mod P`.
6. `A = A(T.ς)` and `w = w(T.L, T.q, T.ς)`.
7. `T.η = η`, the holder of slot `o` on record.

**Lemma B (binding).** Let at most `f` validators be corrupt. Suppose slot `o` is live, so `2f + 1`
validators confirmed it, and `π_bind` is accepted. Then, except with the knowledge error of the proof
system and the probability of a TurboSHAKE collision among the calls of the two traces:
- `Φ_0` and `Φ_1` are the polynomials of the answer rows that the honest validators hold;
- the terms in `cm_D` carry the order that the clearing will clear, and `κ = κ̂_o + π_o`;
- `cm_D` holds exactly the worst case of that order, in its asset;
- the slot was reserved under the holder that the deposit's owner named.

*Proof.* At least `f + 1` of the confirmers are honest. Each checked (e) against its real shares. By
collision resistance the proof's preimage of `ℓ_j` is that share pair. So `Φ_0` and `Φ_1` agree with
the true polynomials at `f + 1` points. Both have degree at most `f`, so they are equal. Statements 4
to 7 follow. A decision that a slot is funded, made before any opening, also fixes which `cm_D` each
live slot uses. `T.b = b` and the decision's rule (the first confirmed slot naming `cm_D`) give each
deposit at most one live slot. ∎

A trader that cheats in BIND only loses its own slot, which is then blank. This needs no complaint
round. Honest validators confirm whatever is right, and nothing they publish depends on an honest
order.

**Size** [ESTIMATE].
- Keccak calls: `n` leaves, 35 inner nodes for `n = 100` (25 + 7 + 2 + 1), 1 note and 2 for the
  terms: 138 calls. In the banked form at 336 words a call (`POOL5_JOINSPLIT_BANK_STRIDE`) that is
  46.4K words.
- Arithmetic: `2 · n · (f + 1) = 6,800` products of a 13- or 19-bit witness by a public constant
  `α_j^k mod P`, with accumulation and 200 reductions modulo a Mersenne prime. That is about 20K words
  at 3 words a term.
- Total: about 66K words, a trace of 2^17 words or 2^23 bits. The plan table of
  `docs/notes/hyperparameters.md` (2026-12-21) gives 82–186 KB and 16–65 ms commit and open on one
  core for the rows from 2^22 to 2^24 bits.

BIND does **not** fit the Solana verifier, which caps statements at 2^14 words (`MAX_WORD_VARS 14`,
finding 6 of that note). So the validators verify it off chain. With the cap raised it could be
verified on chain once, after which the validators would read one receipt per slot.

### 2.4 SETTLE: the payout

**Statement** `SETTLE(pool_root, pool_scope, cm_D, nf, mid, b, kind, p*, z, κ̂, cm_M, cm_G)`, with
`kind ∈ {SETTLE, REFUND}`. There exists an opening `(A, w, ω, T, s_D)` such that:
1. `cm_D` opens to it and is a member of `pool_root` at depth 12; `nf = H("pqtr/settle/nf/v1" || cm_D
   || pool_scope)`. The nullifier is public by design: `cm_D` is public, and the nullifier only
   prevents a second spend.
2. `T.mid = mid` and `T.b = b`.
3. `kind = SETTLE`:
   - `A = A(T.ς)` and `w = w(T.L, T.q, T.ς)`: the deposit holds the worst case of the terms' order in the
     terms' asset. (The first version left this to BIND, which a deposit that no slot used never ran;
     with REFUND paying from the terms that minted value, audit CS-1. Checking it here also holds
     when more than `f` validators confirmed a false BIND.)
   - Compute `v = z + κ̂ − T.κ mod P`, which is `v_o` by Lemma B: the fill, in both modes.
   - The fill `x`: `q` if `L > p*`; `0` if `L < p*`; if `L = p*`, `x = v` read as an integer in
     `[0, P)` when `v ≤ q`, and `0` otherwise.
   - `δ = x − ς·q`.
   - `money = (1−ς)·π(L)·q − π(p*)·δ` and `goods = ς·u·q + u·δ`, as integers, both in `[0, 2^64)`;
     `cm_M = note5Commit(a_M, money, ω, 0, σ_M)` and `cm_G = note5Commit(a_G, goods, ω, 0, σ_G)`.
4. `kind = REFUND`: one note `cm_M = note5Commit(A, w, ω, 0, σ_M)`, the deposit's own asset and amount,
   and `cm_G` the pool's empty-output commitment. Nothing of the terms' order enters.

Statement 3 follows `Order::read` (PROOF.md §2, "Delivery") with the order taken from the terms. It is
total: for every `z`, some `x` within the order is defined. So an honest trader can always settle once
its slot is in the result. That is why a corrupt result can force at most a trade the order allows at
`p*` (§3.3).

**The program's new instructions:**
- `RESULT(RES_b, certificate)`: accepted only before `T_res(b)` and only once. It stores `p*` and the
  certified hash `h(M_b)`, and opens the batch's list for posting.
- `POST(b, entries)`: anyone appends entries of `M_b` in slot order. The program extends the hash chain
  and records each entry under its `cm_D`; an entry whose `cm_D` is already recorded for `b`, or whose
  slot is not above the last one posted, is refused.
- `FINAL(b)`: accepted before `T_res(b) + T_post` if the chain over the posted entries equals `h(M_b)`.
  It marks `b` resolved.
- `DEAD(b)`: anyone may call it after `T_res(b) + T_post` if `b` is not resolved, or at any time with a
  certified `STOP_b`. It marks `b` dead. A `FINAL` that comes later is refused, so a batch either
  settles or refunds, never both.
- `SETTLE`: needs `b` resolved and an entry `(o, cm_D, z, κ̂)` recorded for `b`; the program supplies
  `z`, `κ̂` and `p*` as public inputs.
- `REFUND`: needs `b` dead, or `b` resolved and no entry recorded under `cm_D`.

  Both then verify the proof, mark `nf` and append the output commitments.

So for every deposit of `b`, once `b` is resolved or dead, exactly one exit is open: SETTLE if `b` is
resolved and the deposit has an entry, REFUND otherwise. This depends on nothing but the program's
own checks, whatever the certified record says.

**Size** [ESTIMATE]. 1 note, 2 terms, 1 nullifier, 12 path steps and 2 payouts make 18 Keccak calls
(the result's entry is read by the program, not proved).
That is the slot count of the banked depth-2 JoinSplit (`POOL5_JOINSPLIT_BANKED_D2_SLBC_GZ`: 18 slots,
6,290 words) plus a few hundred words of arithmetic. It fits the Solana cap. Its compute units are not
measured. The depth-12 JoinSplit, at 13,410 words and 39.2M CU, is the nearest measured point above
it.

### 2.5 The bridge: how the pool chain believes `RES_b`

The pool chain must accept `RES_b` only if `2f + 1` validators signed it. There are three ways:
- **(i) The committee's chain hosts the pool.** The record is then consensus state.
- **(ii) An external chain verifies the signatures.** That is 67 ML-DSA-65 signatures at `n = 100`.
  The paper's Appendix B.6 already says no contract on Sui, Solana or Ethereum can verify such a
  receipt.
- **(iii) One proof per batch that the signatures verify.** Zhang and Zhang (IACR ePrint 2026/2936,
  local copy read) aggregate 32,768 ML-DSA-44 signatures in 2.68 s on 16 cores, at 49.2 bytes per
  signature. Their verifier is not on any chain here.

The design needs one of these once per batch, amortized over its orders. **Which one, and its cost,
is open.** Nothing in this document makes it cheaper.

### 2.6 Costs per order and per batch

| Item | Number | Basis |
|---|---|---|
| Deposit JoinSplit, Solana, banked d12 | 268,890 B proof, 145 stage packets, 39,229,704 CU; a payout is one more 918 B packet | [MEASURED] LiteSVM, `docs/notes/solana-workloads.md` (2026-12-22) |
| SETTLE | about 6.3K words, 18 Keccak calls; CU not measured | [ESTIMATE] §2.4 |
| BIND proof | about 2^17 words, 82–186 KB, 16–65 ms commit and open on one core | [ESTIMATE] §2.3 from the plan table |
| String on the committee chain | units 94 → 128 B, blocks 95 → 130 B (`κ̂` 2 or 3 B, `R_o` 32 B) | [INFERRED] from Table 6 of the paper |
| Reservation request | unchanged: 142 B, whose funding reference becomes `cm_D` | [READ] `clear.rs` `reserve` counts `Reservation::LEN + 64` |
| Bundle per order, to every validator | `n` leaves (3.2 KB) and `π_bind` | [ESTIMATE] |
| Validator receipts, 1,000 orders | +100–190 MB per batch, against 1.31 MB today | [ESTIMATE] |
| Validator signatures | one more signed root per validator per batch, for the admission round; its leaves are the confirmations | [INFERRED] |
| Openings and rounds of the clearing | unchanged | [INFERRED] §4 |
| Pool tree | 4 leaves per order (deposit, change, two payouts), 3 nullifiers; capacity 4^12 = 16,777,216 | [READ] `pool5.rs` |
| Bridge | once per batch; open | §2.5 |
| The live list `M_b` on the pool chain | about 38 B a live slot (`o` 2, `cm_D` 32, `z` and `κ̂` 2 each for units): 38 KB for 1,000, about 10 transactions of 4,096 B, and a map entry per live deposit until it settles | [ESTIMATE] §2.2 |

On Solana every order costs two pool verifications. The deposit's 145 stage packets are measured. The
per-transaction limits are 1.4M CU and 4,096 B (hyperparameters.md, finding 5). A batch of 1,000
orders is therefore 1,000 deposits of this size, made at any time before their reservations, plus
1,000 settlements after the result. The deposit is out of the batch's time window because it comes
before the reservation. Only SETTLE follows the batch, and it can wait.

### 2.7 Aborts and the cases at the edges

| Case | What happens |
|---|---|
| The batch stops (fewer than `2f + 1` honest holders, PROOF.md §3 with a stop) | `STOP_b` or `T_res` makes `b` dead. Every deposit naming `b` refunds with `δ = 0`. |
| A reserved slot with no string, or whose replies did not decode | blank, so no entry in `M_b`, so REFUND |
| A string whose funding is not confirmed (bad `π_bind`, a wrong leaf, `cm_D` absent, unfinalized or reused) | blank, so REFUND if `cm_D` exists. A missing `cm_D` has nothing to return. |
| A deposit naming `b` that no reservation used | no entry in `M_b`: REFUND once `b` is resolved or dead |
| Another party reserves a slot naming my `cm_D`, before me | its slot cannot be confirmed (no opening, and BIND's statement 7 needs my holder); mine is the first confirmed slot naming `cm_D` and is live |
| I reserve two slots naming my own `cm_D` | only the first confirmed one is live; the other is blank and refunds nothing, because the deposit is attached to the live one |
| A dust deposit whose terms claim a large order | SETTLE refuses it (statement 3 checks `A` and `w` against the terms); REFUND pays back the dust |
| A certified record that is malformed: wrong hash, entries never posted | `FINAL` fails, so `b` is dead after `T_res + T_post` and every deposit refunds |
| A certified record that lists a deposit as live which was not | that deposit settles within its order at `p*` (more than `f` corrupt validators; §3.3) |
| A deposit attached to a live slot, whose owner would rather back out | impossible: REFUND needs `b` dead or no entry. No free option after the decision. |
| A trader that never settles | its deposit stays locked, and it alone loses. Others settle independently. |
| The result comes after `T_res` | refused; the batch is dead |
| A reorg of the pool chain under a confirmation | ruled out by confirming only against finalized roots |
| A result that, with more than `f` corrupt validators, gives an honest trader nonsense | SETTLE is total, so the trader settles within its order at `p*` (§3.3) |

**The unlinked variant.** Replace `cm_D` in BIND, the string and SETTLE by a membership proof and a
nullifier `H(T.k || leaf_idx || pool_scope)` with a secret `k` in the terms. Each proof grows by 12
Keccak calls, and the entries of `M_b` and the reservation's funding reference carry that nullifier. The gain is
that a deposit's time no longer tells when its owner traded. A deployment that needs deposits long
before the order and unlinked from it should take this variant.

## 3. Security argument

### 3.1 Privacy (Theorem S1)

**Assumptions.**
- **(P1)** `note5Commit` and the leaf hash are hiding and binding: TurboSHAKE256 is a random oracle,
  and salts are 192 bits. The Lean theorem `pool5_distinct_note_openings_collision` gives the binding
  half.
- **(P2)** The pool's proofs (JoinSplit, BIND, SETTLE) are zero-knowledge and knowledge-sound under the
  hiding opening at the deployment's tier. In the tree this is conditional (hyperparameters.md,
  accounting basis). We assume it.
- **(P3)** The pool chain orders transactions, enforces nullifiers, and finalizes.
- **(P4)** The bridge accepts a record only with `2f + 1` validators' signatures.
- Theorem 1 of PROOF.md, with `F_prep` and `F_ch`, or Corollary 1 for the code.

**Theorem S1.** Under these assumptions, the protocol of §2 realizes `F_settle^mode` against every
static adversary corrupting at most `f` validators, any traders and any relayers. The distance is at
most:
- `ε_prep + ε_ch` (Corollary 1);
- plus `ε_zk` per proof of an honest trader;
- plus `q_H · 2^-192` for the salts (`q_H` the adversary's oracle queries);
- plus the pool's own distance for its JoinSplits.

*Proof (hybrids).*
- **H1.** Replace every proof of an honest trader (its JoinSplit, BIND, SETTLE) by its ZK simulation
  (P2).
- **H2.** Replace the honest traders' note commitments (deposit, change, payouts) by uniform strings
  (P1). The salts are fresh and appear nowhere else.
- **H3.** Replace `ℓ_j` for an honest trader and an honest `V_j` by uniform strings. The leaf's salt
  comes from `K_j`, which `F_ch` keeps from the adversary. For a corrupt `V_j` the simulator computes
  `ℓ_j` from the corrupt shares, which it chose as `F_prep`'s adversary interface, and from `K_j`,
  which it knows because it plays the honest trader.
- **H4.** The pair `(κ̂_o, z_o) = (κ − π_o, v_o + π_o)` is the image of `(κ, π_o)` under a map of
  determinant 1, so it is jointly uniform for every `v_o`. After H1 and H2 neither `κ` nor `π_o` is
  used anywhere else. Every item of the stock is used once (PROOF.md §1.3), so the opening rule's
  Table 4 gains one row, "`κ̂_o` of an honest trader: masked by `κ`, jointly with `z_o`".
- **H5.** Honest validators' confirmations of honest slots are the constant "yes" when delivery is in
  time. Their absence otherwise depends only on delivery, never on an order. The adversary's power to
  blank honest slots is therefore the one `F_price` already grants.

What remains is the clearing's view plus uniform strings. Theorem 1's simulator produces the clearing's
view from `(B, R, p*)` and the corrupt outputs. It extracts a corrupt trader's order from `Δ`, because
it knows the slot's random order.

For a corrupt slot the simulator decides "funded" as the honest validators would. It holds their shares
and can verify `π_bind`. A funded corrupt slot gets its extracted order in `F_settle`. By Lemma B the
deposit then holds `w(order)`, so the ideal pool's debit equals the real one. No extraction from the
proofs is needed for privacy: Lemma B uses soundness only. Honest traders' outputs match by Theorem 3
and the totality of SETTLE. ∎

**Adaptive corruption** (Theorem 5). The only new secrets are a trader's `κ` and terms, which the trader
holds until it settles, and the salts, which follow the slot keys. Corrupting a trader reveals its own
data and nothing else. Corollary 2 carries over with the same erasure E0.

### 3.2 Funds with at most `f` corrupt validators (Theorem S2)

**Exercisable value.** For a deposit note `D` of batch `b` with opening `(A, w, ω, T, s_D)`, its
*exercisable value* is a pair of amounts in `(a_M, a_G)`:
- while `b` is neither resolved nor dead, and whenever `D` has no entry in `M_b`: `(A, w)`, that is `w`
  in its own asset;
- when `b` is resolved and `D` has an entry `(o, cm_D, z, κ̂)`: the amounts `(money, goods)` that
  SETTLE's statement 3 computes from `T`, `p*`, `z` and `κ̂`, provided `A = A(T.ς)` and
  `w = w(T.L, T.q, T.ς)`; and `(A, w)` again if not, since then no SETTLE exists and the entry is
  inert. (Such an entry can be certified only by more than `f` validators.)

**Invariant (conservation).** For each asset `a`, the vault's holdings of `a` equal the sum of the
amounts in `a` of every unspent ordinary note plus the sum of the exercisable values in `a` of every
unspent deposit note. With at most `f` corrupt validators every transaction of the pool chain keeps
it, except with the soundness and collision errors of the proofs.

*Argument, transaction by transaction.*
- A *JoinSplit*, including the one that creates a deposit: the pool's conservation constraint, with
  the deposit counted at its face `(A, w)`, which is its exercisable value while `b` is open.
- `RESULT`, `POST`, `DEAD`: they move no note and change no exercisable value; a dead batch keeps every
  deposit at `(A, w)`.
- `FINAL(b)`: it changes the exercisable value of exactly the deposits with an entry, from `(A, w)` to
  the payout. With at most `f` corrupt validators the certified list is the decision's live set with
  the true `z_o` (the `2f + 1` signers include `f + 1` honest ones, who sign only decoded values;
  Theorem 3(b)), and Lemma B gives `A = A(T.ς)`, `w = w(T)`, `T.κ − κ̂_o = π_o`, so the computed fill is
  the tie rule's `x_o` (Theorem 3(d)). The change summed over the live deposits is, in money,
  `Σ_o [(1−ς_o)π(L_o)q_o − π(p*)δ_o] − Σ_o (1−ς_o)π(L_o)q_o = −π(p*)·Σ_o δ_o`, and in goods
  `u·Σ_o δ_o`, because a live deposit's face is `w(T)` in `A(ς)`. The fills add up to the supply,
  `Σ_o x_o = S`, so `Σ_o δ_o = 0` and both changes are zero. Every term is an integer: `τ` is gone (the
  owner reads its fill), and nothing is divided, so nothing rounds.
- `SETTLE` and `REFUND`: each spends one deposit (its nullifier, so at most once) and creates ordinary
  notes worth exactly its exercisable value at that moment: SETTLE checks `A` and `w` against the
  terms and computes the payout as defined; REFUND pays `(A, w)` from the note itself, and is allowed
  exactly when the exercisable value is `(A, w)` (no entry, or `b` dead).

Consequences, all except with the proofs' errors:
- **(a)** Each deposit is consumed at most once, and at most one slot is live for it (Lemma B and the
  decision's rule).
- **(b)** A SETTLE of a live slot pays exactly `F_settle`'s amounts, by the step `FINAL` above.
- **(c)** No party can mint or lose value. The vaults do not move, and the claims on each asset are
  constant. A deposit that is never settled is a claim never exercised; the vault holds more than the
  exercised claims. A deposit whose terms do not match it, the minting route of the first version,
  has exercisable value `(A, w)` in every state and pays exactly that.
- **(d)** No other party can redirect a payout or change its value. The commitments `cm_M` and `cm_G`
  are computed in the proof from `T.ω`, `T.σ`, the deposit and public data, and the relayer binding of
  the pool protects the deposit.
- **(e)** No other party can keep an honest trader out of a batch it funded: a slot naming its deposit
  that it did not reserve is never confirmed, so never displaces its own.

### 3.3 Funds against a committee with more than `f` corrupt validators

**What holds against any committee (S3a).** Assume P1–P3 and nothing about the committee. Then an
honest trader:
- has a deposit that only its own SETTLE or REFUND can spend, paying `ω` in either case;
- when the record is certified, can settle, because SETTLE is total;
- receives exactly the trade its order makes at the certified `p*`. Full fill above its limit, none
  below, and at its limit any rationing within `[0, q]`. So a buyer never pays more than `π(L)` a unit,
  a seller never gets less than `π(L)` a unit, and nobody trades more than `q`;
- gets its whole deposit back if no record is certified by `T_res`, if the certified record's list is
  never posted in full, or if its deposit has no entry in the posted list. Whatever the committee
  certifies, once the batch is resolved or dead exactly one exit is open for every deposit (§2.4), so
  nothing can be frozen. In the first version this claim was false: a certified record whose roots
  committed to nothing froze every deposit of the batch (audit CS-3).

The committee chooses `p*`, the rationing at the price, whether the batch stops, and therefore whether
a trader is filled at all.

**What fails (S3b).**
- **`f + 1` validators** read every order and every pad as soon as it is submitted (Limitations of the
  paper): privacy is gone. With honest posts late they can make an opening decode wrongly (Theorem
  3(f)). They can confirm a corrupt trader's BIND with a false `Φ_1` that agrees with the true one at
  the `f` honest confirmers. Then `T.κ − κ̂ ≠ π_o`, and that trader's `v` is a value it chose: any trade
  its order allows at `p*`. They can stop any batch after seeing `p*`. Every deposit is then refunded,
  which gives corrupt traders the abort option of Appendix B.6 of the paper.
- **`2f + 1` validators** can certify any record.

**Counterexample to solvency.** Take a batch with one honest seller, `L = 1` and `q = 1`, and no
buyer, with `N > 2`. The true price is 0, because `D_>(0) = 1 ≤ S`, and the seller keeps its unit. A corrupt committee certifies `p* = N − 1`. The seller's
`L < p*`, so SETTLE gives `x = 0` and `δ = −1`. The seller receives `π(N−1)` money for its unit, and
no buyer paid for it. The money is minted against the pool's money vault, which other users' notes
claim too.

In general a batch can create up to `B·Q` units of imbalance, `|Σδ| ≤ B·Q`, priced at the certified
`p*` up to `π(N−1)`, and batches repeat. That is the whole of it: SETTLE checks every deposit against
its terms, so a corrupt committee cannot also pay out on deposits that hold less than their terms
say. In the invariant of §3.2 the step `FINAL` is the only one that can break conservation, and only
by `(−π(p*)Σδ, uΣδ)` for the certified `p*`. **Above `f` corrupt validators the pool's solvency in the
market's assets is not protected.** Its other assets are unaffected: SETTLE creates notes only in
`a_M` and `a_G`.

**Why the obvious repairs fail** [INFERRED]. Checking `Σδ = 0` against hidden payouts needs one of:
- a party that knows every payout, and there is none;
- a commitment the pool can add up, but the pool's are hashes;
- pads that sum to a known value. The committee would have to produce that sum, which is trust in the
  committee again.

**The strongest variant that bounds the damage (V-sol).** It confines an incorrect result to one
batch's deposits:
1. Every slot locks the same worst case in both assets, `(π(N−1)·Q, u·Q)`, by a *public* withdrawal
   into a vault account of batch `b`. The amounts are public and uniform.
2. Each payout leaves that account by a public-amount deposit into the pool. A SETTLE variant proves
   "I own some live slot of `b`" by membership in a root over `M_b`, with a nullifier, without naming the slot.
3. The token program then stops the account from paying more than it holds.

The price is threefold:
- the public learns the multiset of `δ_o`, and so the volume and the number of filled orders, which is
  more than `F_price` reveals;
- every trader locks both assets at the worst case;
- under a corrupt result, honest payouts that come late can find the account empty.

We do not recommend V-sol as the default. It is the option for a deployment that trusts its committee
for privacy but not for solvency.

## 4. What changes in the clearing protocol, and what the paper may say

### 4.1 For the maintainer of `research/function-release-rs`

1. `World::request`: the funding reference is the deposit's `cm_D` instead of the counter of
   `Funds::pay`. The chain records it per slot and accepts any number of slots naming it; the decision
   keeps the first confirmed one (item 3).
2. `Fields` and the string: append `κ̂` (`⌈log2 P⌉` bits) and `R_o` (32 B). `Fields::decode` keeps
   rejecting spare bits, and rejects `κ̂ ≥ P`.
3. Admission: a round before the decision in which each validator runs checks (a) to (e) of §2.2 and
   puts one confirmation leaf per slot in its signed root. `World::decide` makes a slot live only with
   `2f + 1` confirmations and only if no earlier live slot names the same `cm_D`, so an unconfirmed
   slot, or a second one for a deposit, joins `R`. `B` counts live slots, as now.
4. The channel: a KDF label `"pqtr/frel/v2/settle-salt"` on `K_j`, used by both ends.
5. The trader's client: keep the decoded polynomials of both answer rows, not only their secrets
   (`read_answer`), and evaluate them at every `α_j`. Build the leaves, the bundle and `π_bind`. Keep
   `κ`, `T` and the note opening until it settles.
6. `Mask::answer` and `Shape::packing` become part of a public statement (BIND). Their layout is then
   a wire format and must be versioned.
7. The result: after the last round decodes, build the live list `M_b` and `RES_b` with its hash, and
   have it signed. On a stop, build `STOP_b`.
8. **No change for settlement** to the openings, the rounds, `F_prep`, the comparison, the field
   conditions or the erasure schedule. Both `Mode::Value` and `Mode::Bit` settle, and since 23
   December both give the owner its fill (`clear.rs`, `clamp`), which is what SETTLE reads.
9. Proof obligations:
   - Theorem 1 gains a row of the opening table (`κ̂_o`) and the confirmations (H5).
   - The Isabelle model's "one string per slot" becomes one tuple per slot (`Δ`, `κ̂`, `R_o`, `cm_D`,
     `η`) with a funded bit decided before the first opening, by the decision's rule.
   - Lemma B and Theorem S2 are new, on paper, and need P1–P4.

For the pool project, which is not ours to edit: the circuits BIND (a verifier in the validators'
node) and SETTLE (Lean `SlabM`, as SwapClear and CoReceiptFill are written), and the program
instructions RESULT, POST, FINAL, DEAD, SETTLE and REFUND of §2.4. Then the bridge of §2.5.

### 4.2 What the paper may say after this

Nothing is built or measured, so the paper may describe the design as a design and must not claim
settlement. Proposed text:

- **Limitations, "Funding of orders"** (replacing its second and third sentences): "Funded from a
  shielded note pool, a deposit and a payout need reveal nothing beyond the clearing's outputs and
  their own times. A design that does this without changing the clearing's openings is in the
  companion archive. A trader binds its deposit note to its shares of the slot's random order and
  pad by a proof that each validator checks against its own shares. It then pays itself new notes by
  a proof over its masked result. Each asset is conserved when at most `f` validators are corrupt.
  Against a larger coalition an honest trader still trades only within its order at the published
  price, but the pool's solvency is not protected. The design is neither implemented nor measured."
- **Appendix "Hiding deposits"**: replace "We do not have that proof" with the statement of BIND (§2.3),
  its estimated size, and the counterexample of §3.3, all marked as not built.
- The abstract and the results table stay as they are. Settlement is not a result of the paper.

## 5. Open

1. **The bridge** (§2.5): which of (i) to (iii), and what it costs on the pool chain.
2. **BIND and SETTLE are not written.** Their sizes are estimates from Keccak-call counts and the plan
   table. SETTLE's compute units are unknown until it is emitted and run under LiteSVM.
3. **Validator bandwidth for BIND**: 100–190 MB per batch at 1,000 orders. Two ways to cut it:
   recursive aggregation by an untrusted aggregator into one proof per batch (not built here), or
   on-chain verification once the Solana cap is raised (hyperparameters.md, finding 6).
4. **Solvency above `f`** (§3.3). It is not protected, and V-sol trades volume privacy for a per-batch
   bound.
5. **Throughput.** Two pool verifications per order at the measured JoinSplit cost.
6. **Behaviour.** Settlement timing and relayer choice can leak fills. Relayers must be paid outside
   the deposit's and payout's assets.

## 6. The audit of 23 December, and what changed

An outside audit (finding 2A of the 23 December review) found three holes in the first version. Each is
stated here with its attack on the first version and the repair.

1. **A refund that minted value (CS-1).** REFUND paid `(1−ς)·π(L)·q` money and `ς·u·q` goods from the
   *terms*, and nothing compared the terms with the note: that was BIND's statement 6, and BIND runs
   only for slots that are confirmed. The JoinSplit puts no constraint on `out_note0`'s `app_tag`. So
   anybody could create a deposit of amount 0 whose terms named a huge order, never reserve a slot,
   and REFUND it for the worst case of that order: every asset of the market could be drained, with no
   corrupt validator. *Repair* (§2.4): SETTLE checks `A = A(T.ς)` and `w = w(T)` itself; REFUND pays
   the note's own `(A, w)` and reads nothing of the terms' order. In the invariant of §3.2 a deposit's
   exercisable value is its face in every state in which REFUND is open.
2. **A deposit that anyone could squat on (CS-2).** `cm_D` is public on the pool chain from the deposit
   on, and both `World::request` and the admission check refused a second slot naming it. A bot that
   watched the pool reserved a blank slot naming each new deposit before its owner did; the owner was
   locked out of its batch (`T.b` fixes the batch) and could only refund. *Repair* (§2.2, §2.3): any
   number of slots may name a deposit; the decision keeps the first *confirmed* one; confirmation needs
   BIND, which needs the opening of `cm_D` and, by the new statement 7, that the slot's holder be the
   `η` the owner put in the terms. A squatter's slot is blank and displaces nothing; it costs the
   squatter its reservation fee.
3. **A result post that froze every deposit (CS-3).** `RESULT` stored two Merkle roots and marked the
   batch resolved, which disabled `DEAD`. SETTLE needed a path under `W` and REFUND a path under `W` or
   a sorted non-membership path under `A_b`. A committee with more than `f` corrupt validators could
   certify roots over nothing (or over an unsorted list): no deposit had a path to either exit, and
   every deposit of the batch was frozen, which contradicted the claim S3a that held "against any
   committee". *Repair* (§2.2, §2.4): the result is the explicit list of live entries, posted by anyone
   and checked against the certified hash; the batch resolves only when the whole list is on chain,
   and is dead otherwise; each exit is a lookup. For every deposit exactly one exit is open once the
   batch is resolved or dead. The price is the list on chain, about 38 KB per 1,000 live slots.

What the audit's holes did not touch: the privacy argument (§3.1; the list adds the live deposits'
`z_o` and `κ̂_o` to the pool chain, which are already public on the committee chain), and the solvency
counterexample above `f` (§3.3), which stands and is now the only way conservation can fail.
