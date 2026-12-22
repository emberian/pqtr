# TSKE: a key generation that composes with adaptive release

22 December 2026. Design for `crates/pqtr-tske`. It changes the order of what a dealer posts and what a seat holds, and nothing else: the dealing, the full 2f threshold with every validator dealing, the sign-vector rule and the key-norm bound, Route F, the evidence rules and release after decision stay as they are.

Tags: **[READ]** read in the code at the place named, **[PROVED]** machine-checked in Isabelle/CryptHOL (theories `TSKE_Compose`, `TSKE_Compose_2f`, `TSKE_Compose_Shape` of the consensus-release proof tree), **[ARGUED]** argued here and not machine-checked.

State of the code: the five rules are in the crate since 343f46a, and the pool remedy of §2 since 46b977a. §6 lists one gap between rule R3 and the code.

## 1. What was wrong at 8d88df8

The release theorem we had runs against an ideal generation: a key pair, and a fresh Shamir sharing of the secret key. The proof lane could not show that the generation in the crate gives that. Its two reasons hold in the code. [READ `dkg.rs`, `validator.rs`, `sim.rs`]

**(1) The key is on the board while everything is still held.**
- A dealer posts t = A s + e in phase 2 (`Body::Deal`), with the polynomial `w` that ties t to its shares.
- The same dealer holds its whole dealing (`Dealing`: every sharing polynomial, so s, e, the mask y) until `Validator::finish`, after phase 8. It needs it for the answers of phase 4 and the post of phase 6. It also holds `seed`, from which the dealing is derived again, and never erases it.
- A receiver holds its rows (`inbox`: its shares of s, e, y and of the two fingerprint masks, from every dealer) until `finish`. It needs them for the complaints of phases 3 and 7 and the reveal of phase 8.
- So a dealer that is corrupted at any time between phase 2 and the end gives up (s, e) for a t that is already public.

What this costs. It is not an attack on a slot key: the adversary gets the contribution of a dealer it corrupted, which it could have had by corrupting the dealer earlier. It is a loss in the proof. A simulation that puts a Module-LWE challenge into one honest dealer's t has to pick that dealer when t is posted, in phase 2, and fails if the dealer is corrupted later. Summed over the dealers this is a factor of up to the number of dealers (2015) in the bound, about 11 bits. It also leaves the adversary the choice we already knew: which of its own dealers stay in, made in phases 2 to 4 after it has seen every honest t.

**(2) The published polynomials pin linear functionals of every seat's row.**
- `Deal::g` (degree test), `Deal::w` (t tie), `Fingerprint::h` (release fingerprint) and `Fingerprint::w` (projection tie) are posted with all 2f+1 coefficients. Each gives, for every seat j, the value of 8 linear functionals of that seat's row from that dealer.
- `g` has the pad z and `h` the pad mu, each with weight 1. `Deal::w` and `Fingerprint::w` have no pad of their own: e and y play that part.
- So the vector of all rows is not a fresh sharing given the board. What a seat keeps after `finish` is only the s-part of its row (`KeyShare::s`), and that part is fresh once the other parts are gone, see §4. The gap is the time before `finish`, and it is the same gap as (1).

**Found besides.**
- `share_leaf` has no salt. The mask share is a public function of the key share (mu_j = Psi(x_j) − ⟨rho2, s_j⟩, `release::verify_share`), so the leaf is a plain hash of every seat's key share of every candidate, committed on the board in phase 5 and handed out as a sibling in every release path. Nobody can invert it without the share. But it is a commitment only for as long as the share has entropy the adversary lacks, and when the adversary holds 2f shares the remaining shares are fixed by the key. [READ `dkg.rs` `share_leaf`, `release.rs`]
- `finish` zeroizes shares and rows; it does not zeroize `seed`, the opening salts or the share tree. [READ `validator.rs`]
- `deal_challenge` hashes t. With t gone from phase 2 it must not.
- The round-key layer (`roundkey.rs`) is outside this design; what it publishes is listed in §7.

## 2. The change

Five rules. The phases keep their names and their order.

**R1. t leaves phase 2.** `Deal` is `{slot_roots, g}`. `deal_challenge` hashes the roots, the dealer and `seed1`. Phases 3 and 4 check the degree test only. The set of dealers closes in phase 4 before any honest t or projection is visible, so no dealer can choose to stay or go knowing them.

**R2. t and its tie are part of the phase-6 post.** `Fingerprint` is `{t, h, v, wt, w}`:
- `wt(Y) = ⟨ct, A S(Y) + E(Y)⟩` with constant term `⟨ct, t⟩`, `w(Y) = ⟨cv, R X(Y) + Y(Y)⟩` with constant term `⟨cv, v⟩`;
- the challenges come from one hash over `seed2`, the dealer, and the posted t and v. They must cover t and v: a dealer that could pick t after `ct` would solve 8 linear equations.
- A receiver checks `h`, `wt` and `w` at its own point in phase 7 and posts its row if one fails, as it did for `h` and `w`.
- A dealer whose phase-6 post is missing, malformed or refuted has t rebuilt in phase 8 the way v is rebuilt: from 2f+1 committed rows on its sharing, t = Σ λ_j (A s_j + e_j). It stays in the key.

**R3. A dealer erases before it posts.** In phase 6 a dealer computes its whole post, destroys its dealing and anything it can be derived from, and only then hands the post out. After phase 4 a dealer needs its dealing for nothing but this post. In the code: the seed of the dealing is wiped in phase 1, as soon as the dealing exists; `Dealing::into_fingerprint` takes the dealing by value and returns the post, so the post cannot be made twice; a dealer that is not in the closed set drops its dealing in phase 5. [READ `validator.rs`]

**R4. A seat keeps the s-part.** A receiver holds its rows through phase 8, as today. After the phase-8 verdict it keeps, per slot, the signed sum of its s-shares under the candidate in force, the path of that leaf and its salt; it destroys the rows (shares and salts), the unsettled openings, the share tree and the salt key. A release share comes only from what is kept.

**R5. Share leaves are salted.** `share_leaf` hashes a 32-byte salt after the shares. The salt of (slot, candidate) is derived from a key that the seat holds from the start and destroys in R4. A release and a vote share carry the salt of the candidate in force (32 bytes more per share).

**Pool remedy.** A second pass after a dealer is named cannot use any dealer's state (R3), and cannot have a new release challenge, because a release fingerprint under a new challenge needs the dealing. What is built (46b977a): [READ `validator.rs` `into_fingerprint`, `hint_body`; `dkg.rs`]
- The seed after phase 4 gives the sign candidates once and one projection matrix per pass. A dealer shares one projection mask per pass in phase 1.
- In phase 6, before it erases, a dealer computes its projection and tie for every pass. It posts the first and keeps the others, to post them only if their pass runs.
- A pass that names dealers (projection over the bound) is followed by a pass without them, in which the seats also open their rows of the named dealers. The shares and their commitments are not touched: the public key is the signed sum over the dealers that remain, and reconstruction subtracts the named dealers' public secrets.
- Who is named is a function of the commitments and of the matrices so far, so the next matrix is independent of it.
- A dealer holds its spare projections after its post, so the secrecy estimate counts every one of them as known to the adversary. In the model of §5 they are part of the public image.

Not needed, and not part of the change: a commitment to t in phase 1, a mask on `wt` or `w`, sub-leaves for shares of t, a waiting time, an opening phase after phase 8.

## 3. What a seat holds, by phase

After the change. "Row" is a seat's shares, from one dealer, of s, e, y, mu, z of every slot, with the salts and paths that open the dealer's commitment.

| When | A dealer holds of its own dealing | A receiver holds | New on the board from an honest seat |
|---|---|---|---|
| 1 Commit | its dealing (polynomials, all rows, salts, trees); the seed is wiped once the dealing exists | the key of its leaf salts | a hash of its slot roots |
| 2 Deal | its dealing | the rows sent to it | slot roots, `g` |
| 3 Complain, 4 Answer | its dealing | its rows | the row of a receiver that reported it missing |
| after 4 | its dealing | its rows | (the seed of the board: a matrix per slot and pass, the sign candidates) |
| 5 ShareCommit | its dealing | its rows; copies of the s and mu shares; share tree; salt key | a root over salted leaves |
| 6 Fingerprint, before the post | **nothing but the post** (R3) | as in 5 | |
| 6, the post | its projections and ties of later passes | as in 5 | t, v, `h`, `wt`, `w` |
| 7 FpComplain, 8 Reveal, later passes | the same, until posted or the verdict | as in 5 | its row from a dealer it refutes, from a dealer under rebuild, or from a named dealer |
| after the verdict (R4) | nothing | per slot: s-share, path, salt | |
| release | | the share leaves with the release | s-share, path, salt |

- Before the phase-6 posts the board holds hashes, `g`, and rows of receivers that asked for them. `g` has the pad z. Nothing depends on a contribution except through at most 2f rows.
- An honest dealer's row for an honest receiver goes on the board only if the receiver reported it missing. That is the timing condition on private channels the crate already states; it is not changed.
- The row of an honest receiver from a dealer goes on the board in phases 7 and 8 only when that dealer's post was refuted or is missing. An honest dealer's post is neither.

## 4. Why the kept shares are a fresh sharing

For one dealer and one slot write S(Y), E(Y), Yp(Y), M(Y), Z(Y) for its sharing polynomials of s, e, y, mu, z. All have degree 2f, a fixed constant term, and uniform independent higher coefficients. Change coordinates, coefficient by coefficient. [For S, T, V, H this is what the proof of §5 does, in `tske_static`; for G it is `degree_test_pad` and otherwise ARGUED]

- T(Y) = A S(Y) + E(Y), constant term t;
- V(Y) = R (S, E)(Y) + Yp(Y), constant term v;
- H(Y) = ⟨rho2, S(Y)⟩ + M(Y) and G(Y) = ⟨cg, (S, E, Yp, M)(Y)⟩ + Z(Y).

The map (S, E, Yp, M, Z) → (S, T, V, H, G) is a bijection for every degree, so the higher coefficients of S, T, V, H, G are again uniform and independent. Hence:

1. `g` = G and `h` = H are uniform polynomials, independent of everything else. (The constants of M and Z are uniform too.)
2. T and V are uniform among the polynomials with constant terms t and v. The posted `wt` and `w` are functions of T and V.
3. S is a uniform sharing of s and independent of T, V, H, G.
4. A row is a function of its s-part and of the four polynomials: e_j = T(x_j) − A s_j, y_j = V(x_j) − R (s_j, e_j), mu_j = H(x_j) − ⟨rho2, s_j⟩, z_j = G(x_j) − ⟨cg, ·⟩.

So what the adversary learns from the board and from the rows of any 2f seats is: t, v, polynomials that are simulated from t and v, and 2f values of S. The s-shares of the other seats are distributed as a fresh degree-2f sharing of s that agrees with those values. This holds while the rows are still held (phases 6 to 8) as much as after R4, because of item 4. What R3 adds is that there is no seat, at that point, that holds s itself.

Summed with signs over the dealers the same holds for the slot key: the adversary's own dealers and the dealers it corrupted before their posts contribute a known sharing.

## 5. The theorem

**Setting.** n = 3f+1 seats, Shamir degree d with f ≤ d (the protocol: d = 2f). One dealer, the one whose contribution keeps the key secret, and any number of slots.
- For each slot the dealer has a vector k and shares every coordinate at degree d. In the protocol k = (s, e, y, mu), with one block of y per pass.
- Public parameters π come from any distribution, independent of k: the slot matrix A, the projection matrices R, the release challenge rho.
- The public image of k is LT π k = (t, v, ψ) with t = A s + e, v = R (s, e) + y, ψ = ⟨rho, s⟩ + mu. The part a seat keeps is Ls k = s. Asked of the two maps: both linear, and k ↦ (Ls k, LT π k) onto. For the shape above it is a bijection.
- The slot key pair is ((π, LT π k), s), with k from any distribution. The slot KEM is any pair of algorithms on that key. In the protocol they are the crate's KEM under the public key ±t + (the other dealers' part), for a fixed other part.

**The adversary.**
- *During generation, before the dealer's phase-6 post:* it knows π. It corrupts seats one at a time, each choice a function of what the seats corrupted so far hold in every slot. A corrupted seat gives up its row. It may abort a slot's session up to κ times; an aborted session is run again with a fresh dealing, and the whole randomness of the aborted one is given to the adversary.
- *The post:* it sees LT π of every seat's row: the polynomials T(Y), V(Y) and H(Y) in full. The code posts H in full and, of T and V, the constants and one fingerprint each.
- *Afterwards:* it runs the consensus. It schedules every event of the Tendermint model, corrupts further seats, up to f in all, and reads the s-shares of the seats it has corrupted and the s-share of slot v of every seat that has decided v. Reading an s-share is reading the row: the row is a function of the s-share and the post (`row_from_kept_share`, and for the shape above `shape_row_from_kept_share`).
- In the 2f form, a fixed set of up to f further seats follow the protocol and hand the adversary everything they hold, at any time: rows during generation, shares afterwards.
- It gets one real-or-random KEM challenge for a slot, and decapsulations for every slot.

**Statement.** [PROVED]

1. `tske_generation_release_is_ideal`, `tske_2f_generation_release_is_ideal`. The game above is, exactly, the release game with the ideal generation (a key pair from the distribution above, and a fresh degree-d Shamir sharing of s) played by an explicit simulator. The simulator runs the dealing on a vector of its own and answers corruptions before the post from that run. At the post it switches to the ideal key and publishes polynomials through the values it has shown and the ideal public image. From then on it answers with the ideal shares moved by a translation it computes.
2. *Sealed while undecided* (`tske_sealed_while_undecided`, `tske_2f_sealed_while_undecided`). If the challenge is for a value that no seat has decided, and the game refuses a step in which a seat decides it, the advantage is at most (number of slots) × (IND-CCA advantage of an explicit adversary against the slot KEM with the key pair above).
3. *Sealed once decided otherwise* (`tske_sealed_once_decided_otherwise`, `tske_2f_sealed_once_decided_otherwise`). The same bound if the challenge is for a value such that a different value has been decided, with no step refused.

The 2f forms are for degree 2f: f seats corrupted adaptively and f further readers, 2f shares of every slot in the adversary's hands at any time. If more than f seats outside the readers are corrupted before the consensus starts, the game has no output.

Instances, so that no assumption is empty: `toy_tske` (k = (s, e), four seats, degree 2) and, for the 2f form, `shape_tske` (k = (s, e, y, mu) with the three public values above, seat 0 a reader).

**The degree test.** `g` is on the board before the post and is not in the game. `degree_test_pad` [PROVED]: the session's randomness together with a polynomial F(randomness) + Z, for any F and a uniform Z, is distributed as the randomness with an independent uniform polynomial. So `g` can be read as a part of π. That a seat's z-share is then a function of its row and `g`, and that the weights of F do not depend on the dealing, is [ARGUED].

**What plugs in.** The right-hand side is the IND-CCA game of the proof tree's `kem` locale for the key generation `tske_keygen`: π ← public parameters, k ← the dealer's law, key ((π, LT π k), Ls k). This is a key with its hint in the public key, the shape of the IND-CPA game `slot_cpa` with a fixed rest. A bound on that IND-CCA advantage (the Fujisaki–Okamoto lane) applies as it stands.

**What the model leaves out.** [ARGUED where a reason is given]
- *The dealer before its post.* The theorem is about a dealer whose seat is not corrupted before its phase-6 post; a seat corrupted there would give up the dealing, and the game gives only its row. `undealt` makes this a property of the adversary: its game has no output otherwise (`undealt_corrupted`, `undealt_honest`). In the protocol at least f+1 dealers are in that position whatever the adversary does, and until the posts its view does not depend on which. The step from "some dealer" to "this dealer" is a sum over the dealers in general; with R3 the dealer can be chosen when the posts go out, among those not corrupted, at no loss. Neither form of this step is machine-checked.
- *The other dealers.* Their contributions and dealings are the adversary's, and in the game they are fixed. An adversary that commits its dealers' contributions in phase 1, after seeing the rows it holds, is not modelled; those rows are uniform and independent of every honest contribution. That such a contribution is fixed before the matrix and the signs, and that the key is short, is the detection lemma and `TSKE_Signs`, not this theorem.
- *π from hashes.* π is independent of the dealing and known from the start. In the protocol the projection matrices and the release challenge are hashes of the board, and a last poster can redraw the seed.
- *Hash commitments.* The dealers' roots and the seats' share leaves are taken to hide what they commit to. With R5 that is a random-oracle statement about salted hashes.
- *Abandonment after the posts.* A session is aborted and run again only before its post. A pool that is abandoned after phase 6 has shown its t; its slots get keys from another generation.
- *Channels.* Private rows arrive in phase 2 and are read by nobody else.
- *Round keys.* §7.

## 6. What the code has to enforce

- The phase-6 post cannot be produced twice, and producing it leaves no dealing and no seed (R3).
- No t in any post before phase 6; `deal_challenge` without t (R1).
- `agrees` refuses a row that contradicts `wt`; a dealer with a wrong t is refuted and its t rebuilt to the committed one; a dealer with no phase-6 post is rebuilt, and the key is the signed sum of all secrets (R2).
- After the verdict a seat holds, of the generation, the s-share, path and salt of the candidate in force per slot, and nothing else (R4).
- A release with another salt is refused (R5).

**The gap between R3 and the code.** [READ `validator.rs`, `field.rs` at 46b977a] "Erased" in the model means that no copy exists. The dealing itself is wiped when it is dropped. Temporaries are not: `Dealing::projection` copies (s, e) of each slot into a plain vector inside the phase-6 post, `Dealing::secret` and `public_t` hold (s, e) in arrays that are transformed in place and never wiped, and the generation of phase 1 leaves a copy of every receiver's row, the last coordinate's shares and the sharing coefficients in freed memory. `share_commit` leaves the signed sums of every candidate. The stream cipher state of the dealer's randomness is wiped on drop; its last output block (at most 136 bytes, leaf salts) is not. These have been reported to the code lane. Until they are wiped the code follows R3 and R4 for the values it names, and not for these copies. A test cannot see freed memory; the check is by reading.

The caller of `Validator::new` passes the seed in; a deployment has to hand over its only copy.

Mutations that a test must catch: the erase skipped; t left in the phase-2 post; the t clause dropped from `agrees`; the challenge of the ties not covering t; the leaf hashed without its salt; a salt of another candidate accepted.

## 7. The round-key layer

Not part of this design, and not covered by the theorem: with round keys a share leaves with a precommit, before the decision. What a layer (`roundkey.rs`, `RoundBook::layer`) adds to the board for one voter and one round: [READ]

- the voter's seed of the round, opened against its commitment. From it everyone derives the voter's pad for every other seat's sealing key of that round;
- for every seat after the first 2f+1, the difference between that seat's share of the voter's sealing key and that seat's pad;
- for every seat, the first 8 bytes of a hash of that seat's share of the voter's sealing key, under a salt that is a hash of the voter's seed, so public in the same message;
- the voter's slot shares, sealed under the sealing key.

So until 2f+1 seeds of the round are out, the sealing key is hidden by the pads of the seats whose seeds are not, and the tags are hashes of values with that much entropy. Two things for whoever proves this layer: the tags are not salted against the opener, so their hiding is a statement about a hash of a 260-bit secret; and under the locked-vote rule the seats exposed for a slot that loses are up to f honest seats and f corrupt ones, which is the whole degree 2f.

## 8. Open

- The step from one named dealer to any dealer (§5), in Isabelle.
- The other dealers' contributions chosen inside the game; the detection lemma and the sign rule composed into the same theorem (now `TSKE_Signs`, next to it).
- The commitments in the random-oracle model, and π from hashes.
- The degree test inside the game instead of beside it.
- The Hint-MLWE figure with every pass's projection public.
- The temporaries of §6.
