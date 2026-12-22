# Ticketed lanes: the selective-opening argument

2026-12-21. A proof sketch for the secrecy of an excluded ticket in
`crates/pqtr-sched` (`src/tickets.rs`, `src/master.rs`), written for the
Isabelle session `Consensus_Release_A` (theories `GGM`, `Secrecy_GGM`,
`Secrecy_ROM`). Nothing here is machine-checked. Tags as in the reports:
[READ] source or theory read, [RAN] a test that exercises the fact,
[INFERRED] my argument.

## Update, 2026-12-22: §4.3 for plain events is machine-checked; the fact about the seed is checked against FIPS 203

Added by a later lane. The text below is unchanged.

**The fact** (§4.3 had it "from memory"). FIPS 203, Algorithm 16, `ML-KEM.KeyGen_internal(d, z)`:
"1: (ek_PKE, dk_PKE) ← K-PKE.KeyGen(d)  2: ek ← ek_PKE  3: dk ← (dk_PKE ‖ ek ‖ H(ek) ‖ z)". Algorithm 18 uses z
only in "7: K̄ ← J(z ‖ c)", the implicit-rejection value. `libcrux-ml-kem` 0.0.13, `ind_cca::generate_keypair`,
splits its 64 bytes at 32 the same way: the first half goes to `ind_cpa::generate_keypair`, the second is
`implicit_rejection_value`, copied into the private key. So the encapsulation key is a function of the first 32
bytes of the seed.

**The theorem.** Theory `Leaf_Hiding` does not go through `labelled_cpa` and a separate hiding lemma. It takes
the static game of `Secrecy_ROM` with every public key a pair (ek, label), the label of atom a the value
F(tw a, seed a) of a uniformly random function F, and F given to both stages as an oracle. `tw a` is the public
value hashed with the seed: nothing for a plain key, the ticket index for a ticket key. Theorem `leaf_secrecy`:
the advantage is at most the bound of `rom_secrecy` for the KEM whose public key is ek alone, plus, for each
challenge bit, (number of honest atoms) × (number of atoms + number of hash queries) / |Z|. `leaf_ggm_secrecy`
is the same with tree-derived seeds and the two forest terms of `ggm_secrecy`.

**The count.** One hiding term per honest atom and bit. Substituting `labelled_cpa` into each IND-CPA term of
`rom_bound` would give eight per honest leaf occurrence (four IND-CPA terms per leaf, two hiding terms each);
the hash is instead removed once, in the outer game, before any hybrid.

**What this does not replace.** `ticket_static_secrecy` still carries `lh_adv` as a named term: its game is the
leak game, not `rom_game`, and the random-oracle step was not redone for it. The pieces it needs (a uniform
function resampled at chosen points, a logging hash oracle beside another oracle, the bound for an unread z)
are lemmas of `Leaf_Hiding`. The assumption that the seed hash is independent of ML-KEM's internal hashing and
of the seed derivation is a modelling assumption in both.

**Keys a member decapsulates with.** The argument "no party decapsulates under an unopened key" does not hold
for summed release: a member's sum contains a pad derived from J(z ‖ c) for a malformed ciphertext. The code no
longer publishes a seed hash for those keys (Aggregate leaves), so no statement is needed there.

## 0. The claim, and what it leaves out

**Claim.** An order sealed to ticket j* of a ticketed tag stays sealed if
the finalized list S of that tag does not contain j*. This holds against an
adversary that
- corrupts a set of members that does not satisfy the policy, before the
  keys exist (static);
- sees every ticket key and every seed-leaf hash of every honest member;
- chooses j* and S after it has seen all of that, S also after the
  ciphertext (adaptive);
- receives every honest member's release for S;
- and then receives the whole state that every honest member still holds
  after `resolve_tickets` (corruption of everyone after resolution).

**Cost of the adaptivity.** A sum over the 2^bits tickets of a statement
with j* fixed in advance: a factor of at most M = 2^bits = 4,096 on the
static bound. The choice of S costs nothing more (§4.2).

**For S fixed in advance** there is no such factor, and the statement
covers all excluded tickets at once. It is an instance of the existing
theorem `puncture_forward_secure` (§5).

**Left out.**
- Corruption of a member between the ciphertext and the resolution. That
  is the open "late opening" problem of construction A as a whole
  (theory `Secrecy`, header).
- That j* is in fact not in S. The game assumes it. On the chain it is the
  admission rule's job (one holder per ticket, a cell signed by the
  holder); a double assignment breaks it and is evidence.
- A member that does not erase. Then nothing of §5 holds for its share.
- Quantum queries to the random oracle.

## 1. Objects

Notation on the left, code in the middle, theory `GGM` on the right.

| Object | Code | Theory `GGM` |
|---|---|---|
| master s_i, 32 bytes, uniform, one per member i | `Master` | `node_gen` |
| G(s) = (G_0(s), G_1(s)): the two halves of X(`pqtr/v2/ggm` ‖ s) | `children` | `G` |
| node(s, p) for a bit list p | `descend` | `node` |
| the siblings along p | what `puncture_prefix` keeps | `punct s p` |
| E_a(x) = X(`pqtr/v2/ticket-seed` ‖ x ‖ i ‖ τ ‖ bits ‖ j), 64 bytes | `ticket_seed` | `E a`, a = (i, τ, j) |

- **Paths.** A tag τ has the 232-bit path p_τ = p_lane ‖ o: 200 bits of
  chain, epoch, kind and lane, then 32 bits of outcome [READ `tag.rs`,
  `master.rs`]. Ticket j of τ sits at p_τ ‖ bin(j), with bin(j) the `bits`
  bits of j, most significant first [READ `position`; RAN
  `ticket_names_are_canonical`].
- **Seeds and keys.** σ_{i,j} = E_{(i,τ,j)}(node(s_i, p_τ ‖ bin(j))).
  (ek_{i,j}, dk_{i,j}) = KeyGen(σ_{i,j}).
- **Seed leaf.** L_{i,j} = H1(j ‖ σ_{i,j}), with H1 = Keccak-256 under the
  label `pqtr/v2/ticket-seed-leaf`.
- **Public table.** pub_i = (ek_{i,j}, L_{i,j}) for all j. Everything else
  a member publishes for the tag (both trees, the tag's leaf, the
  schedule's root, every path and multiproof) is a deterministic function
  of pub_i and of public values. The real table shows L_{i,j} only through
  tree nodes above it; giving all of them is more.
- **Cover.** cover(S) is the list of pairs (d, k) of `tickets::cover`: the
  maximal aligned blocks inside S, left to right. A member's release for S
  is R_i(S) = (node(s_i, p_τ ‖ bin_d(k))) for (d, k) in cover(S), plus a
  multiproof that is a function of pub_i and S.
- **Kept state.** After `resolve_tickets` a member that started from a
  fresh master holds st_i = punct(s_i, p_lane) [READ `puncture_lane`]. A
  master punctured before holds a subset of what punct of earlier prefixes
  left; the argument is the same with a longer list of cuts.

## 2. Two facts about covers

Both are deterministic and about bit lists only.

**Fact 1 (a cover avoids what it excludes).** If j ∉ S and (d, k) is in
cover(S), then bin_d(k) is not a prefix of bin(j).
[RAN `cover_is_exact_minimal_and_canonical`: all 65,535 subsets of 16
tickets; `cover_never_derives_a_non_included_ticket` against a real master.]

**Fact 2 (off the path means below a cut).** Let p and q be bit lists and
k < min(|p|, |q|) with take k q = take k p and q!k ≠ p!k. Then
node(s, q) = node(punct(s, p) ! k, drop (k+1) q).
Proof: induction on k, unfolding `node` and `punct`. [INFERRED]

Together: for j* ∉ S every node of R_i(S) is `node` of one of the `bits`
cuts of punct(node(s_i, p_τ), bin(j*)), by a public rule. The same rule
with p = p_τ ‖ bin(j*) gives σ_{i,j} for every j ≠ j*, the node of every
other outcome of the lane, and st_i (the first 200 cuts).

## 3. Games

Fix n members, a monotone formula F over the atoms (i, τ, j*) of one
roster (in the code: t of n), and the ticket space M = 2^bits.

**Selective game sTKT[j*]^b** (j* fixed).
1. The corrupted set C is fixed, with F not satisfied by C. For i ∉ C:
   s_i uniform; the shape of member i is
   t_i = spine (p_τ @ bin j*) (Tip (i, τ, j*)).
2. Stage 1 receives the cuts of every t_i (232 + bits node values per
   honest member), the pair (ek_{i,j*}, L_{i,j*}) for every honest i, and
   chooses the keys of the corrupted atoms, a context and two messages of
   equal length.
3. Stage 2 receives the ciphertext of m_b under the policy F with those
   keys and outputs a bit.

This is `ggm_game` of theory `Secrecy_GGM` with forest = [t_i . i ∉ C],
opened = rogue = the atoms of C, and with one change: the public key of
an honest atom is the pair (ek, L) instead of ek (§4.3).

**Adaptive game aTKT^b.**
1. C as above. For i ∉ C: s_i uniform. The adversary receives pub_i for
   every honest i and registers tables for C.
2. In any order, once each:
   - *Challenge.* It names j*, a context and m_0, m_1 of equal length, and
     receives the ciphertext of m_b sealed to ticket j*.
   - *Resolution.* It names S ⊆ [0, M). It receives R_i(S) for every
     honest i (nothing if S is empty), and then st_i for every honest i.
3. It outputs a bit b'. If j* ∈ S the output is replaced by 0.

Adv(A) = |Pr[b' = 1 | b = 1] − Pr[b' = 1 | b = 0]| in both games.

## 4. The theorem and its proof

**Theorem.** For every adversary A against aTKT there are adversaries A_j
against sTKT[j], j < M, each running A once and deriving one ticket space
per honest member (M − 1 key generations and the hashes of §1), with

  Adv_aTKT(A) ≤ Σ_{j<M} Adv_sTKT[j](A_j),

and for every j and every adversary B against sTKT[j] that asks at most q
points of the key-derivation oracle,

  Adv_sTKT[j](B) ≤ rom_bound' q (with_aux B_1) B_2
                   + gbF forest (ggm_dist True B_1 B_2)
                   + gbF forest (ggm_dist False B_1 B_2).

Here `rom_bound'` is `rom_bound` of theory `Secrecy_ROM` for the KEM whose
public key is the pair (ek, L); each of its IND-CPA terms is at most the
IND-CPA advantage against the KEM itself plus two leaf-hiding terms
(§4.3). `gbF forest` is, per honest member, one advantage against G for
each of the 232 + bits inner nodes of the spine and one against E at the
tip.

### 4.1 From adaptive to selective: a sum, not a guess

Define A_j from A [INFERRED]:
- Stage 1 of A_j holds the cuts and (ek_{i,j}, L_{i,j}). It computes
  pub_i: for j' ≠ j, σ_{i,j'} from the cuts by Fact 2, then ek_{i,j'} and
  L_{i,j'}; for j the pair it was given. It runs A.
- If A names a ticket other than j, A_j stops and outputs 0 whatever b is.
- A's resolution query S: if j ∈ S, A_j outputs 0. Otherwise it answers
  R_i(S) from the cuts by Facts 1 and 2, and st_i as the first 200 cuts.
  This works before or after the challenge.
- A's challenge (for ticket j) is A_j's own; A's output is A_j's.

A_j's simulation is exact: every value A sees is the same function of
(s_i) as in aTKT. So for each b,
Pr[A outputs 1 in aTKT^b ∧ j* = j ∧ j ∉ S] = Pr[A_j outputs 1 in sTKT[j]^b].
The events j* = j partition the runs in which A's output counts. Summing
over j and taking the difference in b gives the first inequality. No
random guess is sampled, so nothing is divided by M and the sum is finite
and explicit.

### 4.2 Why the choice of S costs nothing more

In sTKT[j] the adversary already holds the cuts beside the whole path to
ticket j. Every cover for every S that omits j, every other ticket's seed
and the kept state are functions of those cuts. An adversary that picks S
after seeing the keys, the ciphertext or anything else gains only what it
could compute itself. The selective-opening difficulty (a challenger that
must open values it has replaced) does not arise, because the only values
replaced are the seeds of ticket j, which are never opened.

This is the usual step from selective to adaptive security of a punctured
GGM function: the loss is the number of points, here M. I know no argument
that avoids it for an adversary that picks j* after the keys. (From
memory, not re-read: Boneh–Waters 2013, Kiayias et al. 2013, Boyle et
al. 2014 for the construction; Fuchsbauer et al. 2014 for the loss.)

### 4.3 The seed-leaf hash

Theory `Secrecy` gives stage 1 the public keys `pkf sd` and nothing else of
an unopened seed. The code also publishes a hash of the seed: L_{i,j} for a
ticket, and `seed_hash` for a plain tag [READ `PublishedKey`]. So the
static theorem as it stands does not yet cover what the code publishes,
with or without tickets. The repair is one definition and one lemma, and
serves both.

**Definition.** For a labelling function `lf :: 'seed ⇒ 'd` let the
labelled KEM have `kem_keygen' σ = ((kem_pk σ, lf σ), kem_sk σ)` and
`encaps_det' (pk, l) c = encaps_det pk c`. Locale `secrecy` is generic in
the type of public keys, so it applies to the labelled KEM as it stands.

**Leaf hiding.**
lh_adv(D) = |Pr[σ ← seed_gen; D(kem_pk σ, lf σ)] − Pr[σ ← seed_gen;
u ← uniform; D(kem_pk σ, u)]|.

**Lemma (labelled IND-CPA).** For every A against the labelled KEM,
cpa_adv'(A) ≤ cpa_adv(A°) + lh_adv(D_True) + lh_adv(D_False), where
A°(pk, c, k) samples u and runs A((pk, u), c, k), and D_b(pk, l)
encapsulates to pk itself and runs A((pk, l), c, k_b) with k_b the
encapsulated key (b = True) or a fresh one.
Proof: two applications of the triangle inequality; three lines of
`bind_commute_spmf`. [INFERRED]

**Leaf hiding in the random-oracle model.** Let seed_gen sample (d, z)
independently, with kem_pk (d, z) a function of d alone and z uniform on a
set Z. Let lf (d, z) = H1(j, d, z) with H1 a random oracle that D may ask
at most q_1 points. Then lh_adv(D) ≤ q_1 / |Z|.
Proof: replace the oracle's answer at (j, d, z) by an independent value.
The two experiments are equal until D asks that point. In the second one D's
view is independent of z, so each question hits it with probability at
most 1/|Z|. [INFERRED]

This shape is ML-KEM's: the 64-byte seed is d ‖ z, the encapsulation key
is a function of d, and z enters the decapsulation key only, for implicit
rejection (FIPS 203, ML-KEM.KeyGen_internal; from memory, and matching
how the code calls key generation). No party decapsulates under an
unopened ticket key. So |Z| = 2^256 and the term is q_1 / 2^256 without
any lattice assumption. A scheme without such a z needs one-wayness of
d ↦ ek instead (`ow_adv` of theory `Evidence` is that game).

The Lemma has no oracle in it, so theory `Secrecy_ROM` composes with it
unchanged: lh_adv enters as a named term, like `ow_adv` in theory
`Evidence`, and the random-oracle bound for it is a separate lemma.

### 4.4 The remaining steps are the existing theorems

With the labelled KEM in place, sTKT[j] is `ggm_game` and its bound is
theorem `ggm_secrecy`:
1. `T.forest` replaces, per honest member, the cuts and the seed at the
   tip by independent uniform nodes and a fresh seed.
2. The cuts are then independent of everything else, so the adversary can
   sample them itself (`with_aux`), and the game is `rom_game`.
3. `rom_secrecy`: the hybrid over leaves (IND-CPA of the labelled KEM and
   the mask), the body, and the oracle on (K, h).

## 5. What a corruption after resolution learns

For S fixed in advance there is a statement about all excluded tickets
together, without the factor M and without any ciphertext in it.

**Shape of a resolved ticket space.** For a block of 2^d tickets starting
at k·2^d:
- tshape d k S = Cut, if the block is inside S;
- tshape 0 k S = Tip (i, τ, k), if k ∉ S;
- tshape d k S = Bin (tshape (d−1) (2k) S) (tshape (d−1) (2k+1) S),
  otherwise.

Its cuts, left to right, are the nodes of cover(S) (this is the
definition of `cover` read as a recursion), and its tips are the excluded
tickets in ascending order.

**Corollary (instance of `puncture_forward_secure`).** Let p = p_lane and
t = spine o (tshape bits 0 S), with o the 32 outcome bits of the tag. For
a uniform master s:
- the cuts of spine p t are the kept state punct(s, p_lane), the nodes of
  every other outcome of the lane (the 32 cuts beside o), and the release
  R(S);
- the tips of t carry σ_j for every j ∉ S.

No test C distinguishes (cuts, (σ_j)_{j ∉ S}) from independent uniform
nodes and fresh seeds with advantage above gb (spine p t) (...): one
advantage against G for each of the 232 inner nodes of the two spines and
each inner node of tshape (at most M − 1), and one against E per excluded
ticket.

**Reading.** An adversary that holds every honest member's kept state,
every release and every node of the lane's other outcomes holds values
that are jointly independent of the excluded tickets' seeds, up to that
bound. What it knows about an excluded ticket is then exactly what the
public table says: ek_j and L_j of a fresh seed. By §4.3 L_j is as good as
uniform, and by IND-CPA the wraps sealed to ek_j hide their shares. The
included tickets' seeds are functions of R(S): they are public and nothing
is claimed for them.

The corollary gives the adversary the other outcomes' nodes, which the
real member erased. That is more than the real view, so the statement is
the stronger one.

**The test that matches it** [RAN
`excluded_tickets_stay_sealed_after_full_corruption`]: every master's
exported state after `resolve_tickets` refuses the excluded ticket, the
included set, the whole space and the lane's other outcome with
`Punctured`.

## 6. Formalization plan

In dependency order. Items 1–4 are new and small; 5–7 instantiate what
exists.

1. `node_off_path` (Fact 2), in locale `ggm`:
   `k < length p ⟹ node s (take k p @ (¬ p ! k) # r) = node (punct s p ! k) r`.
2. `tshape` and `cover` as functions on (depth, index, set), with
   - `lefts (ev (tshape d k S) x)` = the nodes at the positions of
     `cover d k S` below x, in order;
   - `tips (tshape d k S)` = the tickets of the block outside S, ascending;
   - Fact 1: a position of `cover` is not a prefix of an excluded ticket.
3. The labelled KEM and the Lemma of §4.3, in locale `kem`. Then
   `secrecy`, `secrecy_rom` and `secrecy_ggm` are interpreted for it; no
   proof in them changes.
4. Leaf hiding in the random-oracle model, for a seed with an independent
   component that the public key ignores (theory `Random_Function` of the
   threshold session has the lazy oracle).
5. Corollary of §5: `puncture_forward_secure` at p = p_lane,
   t = spine o (tshape bits 0 S).
6. sTKT[j]: `ggm_secrecy` with forest = [spine (p_τ @ bin j) (Tip (i, τ, j))].
7. aTKT and the sum of §4.1. The adaptive game needs the adversary as a
   three-stage procedure (keys; challenge; resolution, in either order).
   The reduction A_j is deterministic given the cuts. The equality of the
   two probabilities per j is a `bind_spmf_cong` once Facts 1 and 2
   rewrite the oracle answers.

**Several challenge ciphertexts.** For Q ciphertexts to tickets of the
adversary's choice, with the rule that m_0 = m_1 for every ciphertext
whose ticket ends up in S: a hybrid over the ciphertexts, each step the
theorem above. The bound is Q times as large. [INFERRED]

## 7. Assumptions, listed

| Assumption | Where | Instance |
|---|---|---|
| G is a length-doubling generator (`prg_adv`) | §4.4, §5 | SHAKE256 under `pqtr/v2/ggm` |
| E_a on a uniform node gives a fresh seed (`exp_adv`) | §4.4, §5 | SHAKE256 under `pqtr/v2/ticket-seed` |
| IND-CPA of the KEM (`cpa_adv`) | §4.3, `rom_bound` | ML-KEM-768 |
| leaf hiding (`lh_adv`), or H1 a random oracle and a seed component the key ignores | §4.3 | Keccak-256 under `pqtr/v2/ticket-seed-leaf`; z of ML-KEM |
| the key-derivation hash is a random oracle | `rom_bound` | SHAKE256 on (K, h) |
| mask and body (`dem_adv`, `aead_adv`) | `rom_bound` | as for plain tags |
| erasure; release only after the local commit | §5; the game's "j* ∉ S" | `resolve_tickets`; the chain |

Not assumptions of this argument: collision resistance of the trees (it
is binding, used for evidence and for the sender's key check, not for
secrecy) and anything about the admission signature.

## 2026-12-22: the sum and several ciphertexts are machine-checked

Lane consA-sync. Session `Consensus_Release_A`, theories `Tickets` (changed), `Tickets_Adaptive` and
`Tickets_Multi` (new). This section corrects §0, §3, §4 and §6 above; the text there is left as written.

**What is now checked.**

- *The adaptive game, defined once* (`ticket_adaptive.atk_game`). Masters are drawn. Stage 1 sees every honest
  member's table for the tag and anything else that member publishes from the same master, and names j*, a
  context with the corrupted members' keys, and two messages. Stage 2 sees the ciphertext and names the
  resolution of the lane: an outcome and an included set. Stage 3 receives every honest release and every kept
  state. A resolution that includes j*, and a ticket outside the space, are losses. All three stages query the
  key-derivation oracle.
- *The sum of §4.1* (`ticket_adaptive_secrecy`):
  `atk_adv 𝒜1 𝒜2 𝒜3 ≤ Σ_{j < 2^bits} tk_bound_j q (A1of_j 𝒜1) (A2of_j 𝒜2 𝒜3)`, for lossless stages 2 and 3 and
  at most q oracle points in a run. `tk_bound_j` is the bound of `ggm_secrecy` at ticket j. The per-ticket
  oracles are one function (`ro_agree`), and the lossless and query premises of the static theorem are derived
  for the reductions (`A2of_lossless`, `derived_budget`).
- *Several challenge ciphertexts* (`multi_hybrid`, `ticket_multi_secrecy`): n + 1 challenges, each at a ticket
  chosen after the earlier ciphertexts, all left or all right, one resolution at the end that must spare every
  challenge ticket. The bound is the single-challenge bound once per challenge, with n more oracle points. So the
  factor of §6 ("Q times as large") holds, by the hybrid described there.

**Corrections to the sketch.**

1. §1 wrote the seed leaf as `H1(j ‖ σ)` and §4.3 then used one labelling function `lf`. The label depends on
   the index. The theory now has `lfi j σ`, and the labelled KEM of ticket j is the one with `lfi j`.
2. §3's adaptive game let the adversary name S for the challenge's tag. `resolve_tickets` releases for the
   decided outcome, whichever it is. The checked game lets the adversary name the outcome too; a challenge
   survives when the outcome is another one or S omits j*.
3. §3 gave the adversary `pub_i` only. A member's commitment covers its other tags, derived from the same
   master. The checked game also gives any function of the nodes beside the path to the tag.
4. §4.1 says "Pr[A outputs 1 in aTKT ∧ j* = j ∧ j ∉ S] = Pr[A_j outputs 1 in sTKT[j]]". That equality of one
   event's probability is what is proved (`adj_leak`); the two games are not equal as distributions.
5. §0, "For S fixed in advance there is no such factor": true of the tree outputs
   (`resolved_forward_secure`), which contain no ciphertext. A ticket chosen among the excluded ones after the
   keys are seen still costs the sum.
6. The count of hiding terms. §4.3's Lemma adds two to one IND-CPA term. `rom_bound` has four IND-CPA terms for
   an honest leaf, so the substitution gives eight per honest leaf and ticket.

**Still not checked.**

- Leaf hiding inside the ticket bound. The lane's theory `Leaf_Hiding_GGM` proves the static theorem with the
  seed hash as a random oracle (one term (|atoms| + q_H)/|Z| per honest atom and bit, and a tweak that takes the
  ticket index). The ticket theorems are not restated over it; their bound keeps `lh_adv` as a named term.
- Corruption between the ciphertext and the resolution (§0, first item under "Left out").
- A different policy per challenge or per ticket; challenges to tickets of different outcomes of one lane.

Build: the three theories in one session beside their ancestors, lane-private name, `Finished` on
22 December 04:25. Report: `lanes/L4-crypthol-games/report-isa-consA-sync.tix.md` in the workshop tree.
