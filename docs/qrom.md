# Quantum random-oracle queries (QROM) for the release schemes

Every random-oracle proof in the four papers lets the adversary query its oracles classically, and each paper's
"Does not cover" lists quantum queries. This file works out, step by step, what holds when the adversary queries
every hash in superposition. The challenger, the network and the opening, release and decapsulation interfaces
stay classical. Section 1 states the tools: the theorems we cite, each read in the paper it comes from, and one
lemma of ours (Lemma W, windowed puncturing) with its proof. Sections 2 to 5 take the schemes in turn. Section 6
says what the Isabelle development could hold. Section 7 has one table per scheme.

Papers cited, all read in the local copy of the IACR ePrint archive. Bracketed tags are used below.

| tag | ePrint | what we use |
|---|---|---|
| [AHU] | 2018/904 | Ambainis, Hamburg, Unruh, semi-classical O2H: Lemma 1, Theorem 1, Theorem 2, Corollary 1, Lemma 2, §4.2 |
| [GHHM] | 2020/1361 | Grilo, Hövelmanns, Hülsing, Majenz, tight adaptive reprogramming: Theorem 1, Proposition 2 |
| [PZ] | 2023/1682 | Pan, Zeng, selective opening in the QROM: Lemma 3.1, Theorem 4.1 (for comparison) |
| [Z12a] | 2012/076 | Zhandry, IBE in the QROM: Theorem 3.2, Lemma 4.2, Corollary 4.3, §5.1, Theorem 6.1 |
| [Z12b] | 2012/182 | Zhandry, quantum random functions: Theorem 1.1, Corollary 7.5 (small-range distributions) |
| [Z18] | 2018/276 | Zhandry, compressed oracles: Corollaries 1 and 2 (preimages, collisions) |
| [BHHHP] | 2019/590 | Bindel et al., tighter CCA proofs in the QROM: Corollary 1, Theorems 1, 2, 5, Lemma 6 |
| [DFMS] | 2021/280 | Don, Fehr, Majenz, Schaffner, online extractability: Theorem 4.3, Theorem 6.1 (explicit-rejection FO) |
| [HHM] | 2022/365 | Hövelmanns, Hülsing, Majenz, "Failing gracefully": Corollaries 8, 9, Theorem 10 |
| [DFM] | 2020/282 | Don, Fehr, Majenz, measure-and-reprogram 2.0: Theorem 6 |
| [CMS] | 2019/834 | Chiesa, Manohar, Spooner, succinct arguments in the QROM: Theorem 8.6 (BCS) |
| [KYY] | 2018/451 | Katsumata, Yamada, Yamakawa, GPV-IBE in the QROM: §1.1 (the loss of [Z12a]'s proof), the approach |

## 0. The answer in brief

- **Silent setup** (silent-release): every random-oracle step carries over, including corruption after the
  ciphertext, which programs the oracle at corruption time. Theorem 1 below is proved here. The loss is one
  square root, over the sum of the per-leaf computational advantages and the statistical terms, times the
  square root of the number of queries:
  `Adv ≤ Adv^body + Σ_b [2√((d+1)·P₁ᵇ) + 2√((d₁+1)·P₂ᵇ)]`, with `P₂ᵇ ≤ Σ_l (C_{l,b} + T_{l,b}) + 4d₁κ'`.
  The classical bound has `Σ_l (C + T)` linearly. There is no factor in the number of openings: Pan and Zeng's
  framework would give one, quadratic ([PZ] Theorem 4.1). Their bound is also `q·√OW`, where ours is `√(q·IND)`.
  The proof needs the IND-CPA (real-or-random key) form of the KEM's security, which ML-KEM has. At `2^64`
  queries the statistical part is about `2^-56` (classically below `2^-180`). The computational part is
  `4·√(2^64·L'·ε)` for `L'` leaves with `C + T ≤ ε` each: `2^-44.6` for Alice's seven leaves at `ε = 2^-160`.
  The paper may claim the QROM theorem with this bound. It may not claim, in the QROM, that "no computational
  term is multiplied by a number of queries".
- **Slot keys** (tske): the FO step as machine-checked (`fo_cca`, IND-CCA with explicit rejection and
  `2 q_G δ`) does not survive at the paper's `δ = 2^-128`. Every QROM bound we know for explicit rejection
  has a Grover term, `q²√δ` ([DFMS] Theorem 6.1), or an FFP-CPA term for which no bound is known for these keys
  ([HHM]). It is vacuous at `q ≥ 2^29` (DFMS) or at `2^64` (the generic search bound). The protocol never
  decapsulates under a key before its release, so IND-CPA of the KEM suffices, and that holds in the QROM with
  `4√((q+1)(Adv^cpa + 4(q+1)/2^256))` per slot (Proposition 3, proved here). The grinding bound `q_H·N·ε`
  becomes `4(q_H+2)(q_H+1)·N·ε` ([AHU] Lemma 2), which is vacuous at `2^64` unless `b₂` is unpredictable.
- **Shared ML-KEM keys and the release rule** (threshold-mlkem, consensus-release): confirmed. The main
  theorems use no oracle of their own. Their reductions forward ML-KEM's hash queries and never program them,
  so they hold verbatim against quantum adversaries. They inherit ML-KEM's own QROM bound, about
  `2√((q+2)·Adv^{IND-CPA}_{K-PKE}) + 4q²δ + 4q·2^-128` with `δ = 2^-164.8`
  ([BHHHP] Theorems 1, 2, 5, Lemma 6, Corollary 1). The commit–reveal coin of threshold-mlkem, which is outside
  the main theorem, loses its `(κ+1)ε` (`κ` the abort budget) to `(κ+1)·4q²ε` in the QROM (proved here, without
  binding).
- **Threshold IBE** (lattice-tibe): the identity-hash steps carry over only with Zhandry's techniques: the
  small-range hop `√(216 Q³ Adv^NTRU)` and the semi-constant guess `ε ≤ 2√((q_E + (32/3)Q⁴)·Adv)`. Those are vacuous
  at any realistic `Q_id`. A QROM proof with a useful bound for this scheme is **open**. [KYY]'s technique, which
  programs all identities alike, needs identity blocks that are statistically close to uniform, and these are
  only computationally so (decisional NTRU). The FO and coin-expansion steps carry over (`4√(q·Adv^RLWE)` form).
  The dealing proof's challenges follow from [CMS] Theorem 8.6, `O(Q²ε + Q³/2^256)`, about `2^-64` at `2^64`,
  once the proof is cast as a BCS instance. The envelope, DEM and ratchet programming of usable.md carries over
  by Lemma W, with `2^-141.7` becoming `2^-36.6`. Adding indices to two hash inputs makes it `2^-61`.

## 1. Model and tools

### 1.1 The model

A game is a classical challenger and a quantum adversary. The adversary has quantum access to one oracle
`O : X → Y`, the union of all random oracles of the scheme on disjoint domains. Queries go in superposition,
and `d` denotes the query depth. Everything else the adversary sends or receives is classical. A family of random
oracles on pairwise disjoint input sets is the same object as one random function on their union: a quantum query
to one member is a query to the union, and conversely. Domain separation therefore costs nothing in the QROM,
provided the domains are disjoint. In the code they are. Silent setup labels its SHAKE256 inputs `pqtr/v2/ggm`,
`pqtr/v2/seed`, `pqtr/v2/coefficients`, `pqtr/v2/encapsulation`, `pqtr/v2/body`, `pqtr/v2/wrap` and
`pqtr/v2/recipient-body`, none a prefix of another. The seed hash is Keccak-256 of the 64-byte seed. Merkle
leaves and nodes are labelled Keccak-256 inputs (`pqtr/v1/leaf`, `pqtr/v1/node`), and the key hash is Keccak-256
of the 1,184-byte key. ML-KEM's own SHAKE256 calls have lengths 33 (PRF) and 1,120 (J), lengths that no labelled
input has. Keccak-256 and SHA3-256 are different sponge paddings.

**Transfer of classical game equalities.** If two classical challengers that contain no random oracle give the
same output distribution for every classical adversary, then their conditional answer distributions agree after
every history: take the deterministic adversaries that ask a fixed sequence of queries. So the challengers are
the same interactive system, and the equality holds for a quantum adversary too. The adversary's ability to
query a random oracle in superposition does not break this, as long as neither challenger programs that oracle
and both evaluate it only classically, through the same interface. The simulations of consensus-release,
threshold-mlkem and tske key generation are equalities of this kind (Sections 3 and 4).

### 1.2 The theorems we use

- **[AHU] Theorem 1 (semi-classical O2H).** Let `S ⊆ X` be random, and let `G, H : X → Y` agree outside `S`.
  `(S, G, H, z)` may be jointly distributed in any way, and `z` may contain complete descriptions of further
  oracles. For any oracle algorithm `A` of query depth `d`, `|Pr[1 ← A^H(z)] − Pr[1 ← A^G(z)]| ≤ 2√((d+1)·P_find)`
  and `|√P_left − √P_right| ≤ 2√((d+1)·P_find)`. Here `P_find = Pr[Find : A^{G∖S}(z)] = Pr[Find : A^{H∖S}(z)]`
  (Lemma 1), and `H∖S` first applies the semi-classical oracle that measures `[x ∈ S]`.
- **[AHU] Theorem 2.** For any `A` with `q` queries to the semi-classical oracle for `S`,
  `Pr[Find] ≤ 4d·Pr[S ∩ T ≠ ∅ : T ← B(z)]`. Here `B` runs `A` with the empty semi-classical oracle up to a random
  query and measures its input. **Corollary 1:** if `S` is independent of `z`, `Pr[Find] ≤ 4q·max_x Pr[x ∈ S]`.
- **[AHU] Lemma 2 (search).** If `Pr[H(x) = 1] ≤ λ` for every `x`, then any `A` with `q` queries at depth `d`
  outputs `x` with `H(x) = 1` with probability at most `4(d+2)(q+1)λ`.
- **[AHU] §4.2.** A distinguisher that knows `S` can implement the semi-classical oracle. Therefore `P_find` can
  be moved by an indistinguishability hop whose distinguisher outputs `[Find]`. This is how computational
  hiding enters, without a guess.
- **[GHHM] Theorem 1, Proposition 2.** Reprogramming at `R` positions, each drawn fresh with
  `max_x p(x) ≤ p_max` at the moment of reprogramming, to fresh uniform values is distinguishable with advantage
  at most `(3R/2)·√(q·p_max)`.
- **[Z12a] Theorem 6.1.** A `2q`-wise independent function simulates a random oracle perfectly for `q` quantum
  queries. All our reductions simulate their oracles this way.
- **[Z12a] Theorem 3.2, Lemma 4.2.** For the semi-constant distribution `SC_λ`, the distance from uniform is
  `≤ (4²/4!)·λ²·(2q)⁴ = (32/3)·q⁴·λ²` by Theorem 3.2 with `Δ = 2` and `d = 2q`. Corollary 4.3 prints `8/3` for
  the constant. We use the larger value, `32/3`, which follows from Theorem 3.2 as stated.
- **[Z12b] Theorem 1.1, Corollary 7.5.** If a `q`-query distinguisher tells `D₁^X` from `D₂^X` with advantage
  `ε`, then some algorithm tells `D₁` from `D₂` with advantage `≥ ε²/(8ℓ(q))`, where `ℓ(q) = π²(2q)³/3 < 27q³`.
  So `ε ≤ √(216 q³·Adv)`.
- **[Z18] Corollaries 1, 2.** Preimage search succeeds with probability `O(q²/2ⁿ)` and collision search with
  `O(q³/2ⁿ)`. The constants are not explicit.
- **[BHHHP] Corollary 1.** `F_k(x) = H(k, x)` is a PRF against `q` queries at depth `d`, with advantage
  `≤ 2√(dq/|K|)`, for any number of queries to `F_k`.
- **[DFMS] Theorem 6.1.** The textbook FO with explicit rejection has
  `Adv^{IND-CCA} ≤ 2q√(Adv^{OW-CPA}) + 24q²√δ + 24q√(q·q_D)·2^{-γ/4}`, with `q = q_H + q_G + 2q_D`.
- **[HHM] Corollary 8.** `FO^⊥_m` has
  `Adv ≤ 4√((d+q_D)·Adv^{IND-CPA}) + 8(q+q_D)/√|M| + (q_D+1)·Adv^{FFP-CPA} + 24q_D(q_G+4q_D)2^{-γ/2}`. The
  FFP-CPA adversary lives in their extended QROM. Their Theorem 10 bounds it through games over the key
  generation `KG` (FFP-NG, FFP-NK).
- **[CMS] Theorem 8.6.** The BCS transform of a public-coin IOP with round-by-round soundness `ε` has soundness
  `O(t²ε + t³/2^λ)` against `t`-query quantum adversaries.

### 1.3 Lemma W: windowed puncturing

The classical late-corruption proof leaves an oracle value undefined until an opening and then defines it. In
the QROM we use instead: keep the real oracle as the reference; for each set of points, open a *window* during
which the adversary is answered with independent values, and *restore the real oracle* when the window closes.
The challenger computes the challenge from the real values. Closing a window costs nothing, because after it
closes both games answer with the same function. Only the queries inside open windows are compared, and they are
compared by one O2H.

**Lemma W.** Sample before the game a random function `O`, a random function `O'` that agrees with `O` outside a
random set `S = S₁ ∪ … ∪ S_m` (disjoint), and all the challenger's randomness, jointly in any way. For each `i`,
let `[o_i, c_i)` be a window: two stopping times of the classical transcript, with `o_i ≤ c_i ≤ ∞`. Let
`W(t) = ∪{S_i : o_i ≤ t < c_i}`. Let `G_L` and `G_R` be two games that answer every adversary query in the same
way, by a rule computed from the sampled values, the time and the transcript, except queries in `W(t)`. `G_L`
answers those by `O` and `G_R` by `O'`. The challenger's own evaluations are part of the rule and may read `O`
on `S`. Then for every event `E` of the classical transcript,

  `|Pr[E : G_L] − Pr[E : G_R]| ≤ 2√((d+1)·P_find)`.

Here `P_find` is the probability of `Find` in `G_R^∖`, the game `G_R` in which every adversary query is first
passed through the semi-classical oracle for `W(t)` at its time `t`. `G_L` may replace `G_R` in that definition.

*Proof.* Let `z` hold every sampled value, `O` and `O'` included. Fix a point `x₀ ∉ S`, for instance an input with
a label that no punctured family uses. Define `B^P(z)`: it runs the challenger and the adversary. For each
adversary query, with classical time `t`, it computes the bit `f = [x ∈ W(t)]` into an ancilla, coherently,
since `B` knows `S` and the windows. Controlled on `f = 0` it swaps the query input with `|x₀⟩` and the output
register with an ancilla in the uniform superposition `|φ₀⟩ = |Y|^{-1/2} Σ_y |y⟩`. It makes one query to `P`.
It undoes the two swaps. Controlled on `f = 0` it applies the rule of the games to `(x, y)` from `z`. It
uncomputes `f`. On the branch `f = 0` the query to `P` acts on `|x₀⟩|φ₀⟩`, which XOR by any value leaves
unchanged. So `B^P` answers in-window queries with `P` and all others by the rule. Hence `B^O` is `G_L` and
`B^{O'}` is `G_R`, both exactly, and `B` has the adversary's query depth `d`. `O` and `O'` differ only on `S`, so
[AHU] Theorem 1 applies. In `B^{O'∖S}` the semi-classical oracle measures `[input ∈ S]` on the input that `B`
passes to `P`: the input is `x` if `x ∈ W(t)` and `x₀ ∉ S` otherwise, and `W(t) ⊆ S`. So it measures
`[x ∈ W(t)]`, and its `Find` is that of `G_R^∖`. ∎

**Bounding `P_find` (the method used throughout).** Split `S` into *types*, and let the punctured game halt at its
first `Find`. Measuring `[x ∈ W(t)]` and then, on success, which type `x` lies in, is one projective measurement
with commuting projectors. So `P_find = Σ_t Pr[F_t]`, where `F_t` is "the first Find is of type `t`".
`Pr[F_t] = Pr[Find_{S_t} : A_t]` for the algorithm `A_t` that applies the other types' measurements internally
and halts on them. Each `Pr[F_t]` is then bounded in one of two ways:

- **(statistical)** by [AHU] Theorem 2, `≤ 4d·P_guess,t`, where `P_guess,t` is the probability that the input of a
  random query of `A_t`, run without the type-`t` measurement, lies in `S_t` during its window;
- **(hop)** by an indistinguishability hop whose distinguisher runs `A_t` and outputs `[F_t]`. This needs the
  distinguisher to know `S_t` and every other set while their windows are open, and to simulate `O'` by
  [Z12a] Theorem 6.1.

## 2. Construction with silent setup (silent-release; Isabelle session Consensus_Release_A)

### 2.1 The random-oracle steps of the classical proofs

| # | step (theorem) | classical technique | QROM technique here |
|---|---|---|---|
| S1 | oracle on `(K, h)` yields coefficients, coins, body key (`rom_secrecy`, `stage2_until_bad`, `rom_until_bad`) | lazy sampling; identical until `(K, h)` is queried; the bad event used as a distinguisher in the same hybrid (`D_cap`); `2q_D/|K|` | Lemma W on `S_K = {K} × all digests`, its window from the challenge on; `F_K` bounded statistically after the T-argument (2.3) |
| S2 | pad `X(ss_l ‖ h ‖ l)` (`Secrecy_Adaptive`: `orc`, `abad`, `cpa_redA`) | lazy sampling; programming at the opening; identical until a pad query hits `ss_l` while the atom is unopened; extraction of that query by the IND-CPA reduction; `q_P δ` | Lemma W on `S_l^all`, one point per digest, window from the challenge to the opening; the reduction implements the semi-classical oracle with the real-or-random key |
| S3 | mask in the static theorem (`mask`, `Adv^mask`) | abstract one-time mask | subsumed by S2 when the mask is the code's `X` |
| S4 | published seed hash `H(σ)` (`leaf_secrecy`, `adaptive_hash_hop`) | identical until `H` is queried at a seed; `z` half uniform; `2a'(a+q_H)/|Z|` | Lemma W on `{σ_a}`, window from the start to the opening; tree hop, then statistical |
| S5 | key tree `X(v)`, seeds `X(v_T ‖ i ‖ T)` (`puncture_forward_secure`) | standard-model PRG hybrids, explicit distinguishers | unchanged: post-quantum PRG assumptions, used as hops inside `P_find` |
| S6 | several ciphertexts, policy families, tickets, chosen tickets (`multi_hash_secrecy`, `policy_secrecy`, `hticket_*`, `ticket_late*`) | hybrids over challenges; adversaries that stop unless their choice is one value; no guess | the same hybrids; every reduction encrypts the other challenges with classical queries to its own simulated oracles |
| S7 | ticket seed leaf `H(j ‖ σ_j)` (`hticket_static`) | as S4 | as S4 |
| S8 | recipient mode, mixers (`recipient_cca_secrecy`, `mixer_unlinkable`) | IND-CCA of the KEM; body key as PRF of the KEM secret; one-time AEAD | ML-KEM's IND-CCA in the QROM (§4.2); PRF by [BHHHP] Corollary 1 |
| S9 | summed release with the pad as a random oracle (`lro_secure`) | late programming at corruption; identical until bad | Lemma W applies; not written out (2.6) |
| S10 | agreement, evidence (`agreement`, `framing_bound`) | no oracle: a header-map collision finder, a seed inverter, an `H` collision finder, all explicit standard-model adversaries | unchanged |

### 2.2 Theorem 1 (corruption after the ciphertext, quantum queries)

The game is that of Result 5 (`adaptive_hash_secrecy_ggm`), with the code's derivations. Every value derived from
`(K, h)` is `X(label ‖ K ‖ h ‖ index)`. The pad is `X("pqtr/v2/wrap" ‖ ss_l ‖ h ‖ l)`. The seed hash is
`H(σ)`. The ML-KEM hashes are ML-KEM's own, and every party may query all of them in superposition. Let `O₀`
be the initially opened set, which contains the rogue atoms, `L'` the number of leaves whose atom is outside
`O₀`, and `A'` the number of such atoms. Let `d` be the adversary's query depth over both stages and `d₁` that
of the second stage. Let `δ` be the largest probability, over the encapsulation coins and the random oracle `G`
of ML-KEM, of any single shared secret of an honest key: for ML-KEM,
`δ ≤ 100·2^-256 + 2^-268.8 ≤ 2^-249.3`, since a random function on `2^256` points has a value with 100
preimages with probability at most `2^256/100! < 2^-268.7`. (Result 5 assumed shared secrets uniform among
`2^256` values; in the code they are not exactly, and `δ` is the honest replacement.)

**Theorem 1.** Under the assumptions of Result 5, with the random oracles quantum-accessible,

  `Adv ≤ Adv^body + Σ_{b∈{0,1}} [ 2√((d+1)·P₁ᵇ) + 2√((d₁+1)·P₂ᵇ) ]`,

  `P₁ᵇ ≤ 4d·κ + Σ_{a ∉ O₀} T^σ_{a,b}`,  `P₂ᵇ ≤ 4d₁·κ' + Σ_{l ∉ O₀} (C_{l,b} + T_{l,b})`,

with `κ = (1 + A')·2^-256 + δ` and `κ' = (1 + L')·2^-256 + δ`. `C_{l,b}` is the IND-CPA advantage of an
explicit reduction `R_{l,b}` against ML-KEM with the encapsulation key alone, in its real-or-random form.
`T_{l,b}` and `T^σ_{a,b}` are the tree's terms of Result 3 for the path to the atom, for explicit distinguishers.
`Adv^body` is that of a one-time AEAD distinguisher. All these adversaries run the given adversary once.
Several ciphertexts with corruption after the last one, a policy from a family of `N`, a ticket fixed in advance
or chosen, and an excluded ticket: the bounds of Statements A.16, A.17 and A.20 to A.26, each with this bound in
place of the classical one for one ciphertext, and with the query counts of those statements.

The static theorem (Result 4) is the case without openings after the challenge. No window closes, and the
same bound holds with the leak of Result 4 as the initial leak. In the static case `Adv^mask` disappears for
the code's pad: the mask is S2.

### 2.3 Proof of Theorem 1

Notation. `S_K = {(label, K, h', i) : h' any digest, any of the three labels, any index}`: every point that
derives a value from `K`. `F = O|_{S_K}`. For a header digest `h'` let `ρ(h') = (cf, cn, bk)(h')` be the tuple
that `F` gives at `(K, h')`, and `ss_l(h')` the shared secret of `Encaps(ek_l; cn_l(h'))`. For each leaf `l` with
atom outside `O₀`, `S_l^all = {("wrap", ss_l(h'), h', l) : h' any digest}`, one point per digest. The actual
pad point is `x_l = ("wrap", ss_l(h), h, l)` for the challenge digest `h`. `S_σ = {σ_a : a ∉ O₀}`.
`S = S_K ∪ ⋃_l S_l^all ∪ S_σ`. Every one of these sets is a function of values sampled before the game: `K`
(the challenger draws it, independent of stage 0, and may draw it first), `F`, the honest keys and the seeds.
`O'` is `O` outside `S`, with independent uniform values on `S`.

**G₀** is the real game. The challenger reads `ρ(h)`, the pads `O(x_l)` and the seed hashes `O(σ_a)` from the
sampled `O`.

**G₁ (stage 0 decoupled, seed hashes punctured).** Use Lemma W with windows: `S_K` and every `S_l^all` during
stage 0 (from the start to the challenge), and `{σ_a}` from the start to the opening of `a`. In `G₁` those
queries get `O'`, and all other queries get `O`. Lemma W gives
`|Pr[b' = 1 : G₀] − Pr[b' = 1 : G₁]| ≤ 2√((d+1)·P₁ᵇ)`, with `P₁ᵇ` the Find probability of `G₁^∖`. Bound it by
two types, each taken as one set:
- *type KP* (stage 0: `S_K ∪ ⋃_l S_l^all`), statistical. Stage 0 runs before `K` is used, and its oracle on
  these sets is `O'`. A measured point `(label, k, h', i)` lies in `S_K` with probability `Pr[K = k] = 2^-256`.
  A point `("wrap", s, h', l)` names its leaf and digest, and lies in `S_l^all` iff `s = ss_l(h')`. `ss_l(h')`
  is computed from `cn_l(h') = F(K, h')`, which stage 0 never reads, so this has probability at most `δ` for
  every `h'`, including the digest that stage 0 will name. A point is of one label, so Theorem 2 gives
  `≤ 4d·(2^-256 + δ)`.
- *type σ* (`S_σ`, both stages, each `σ_a` until the opening of `a`). First a hop: a hybrid over the atoms with
  the tree distinguishers for their paths, outputting `[first Find is of type σ]`. They get the punctured views
  and the seeds and simulate everything else. This costs `Σ_a T^σ_{a,b}`. Afterwards every `σ_a` is fresh, and
  its half `z_a` is used nowhere: `ek_a` is a function of the other half, nobody decapsulates under `ek_a`
  before the opening, and the published `y_a = O(σ_a)` is independent of `O'`. A measured point equals one of
  the `A'` seeds with probability `≤ A'·2^-256`, so this type contributes `≤ 4d·A'·2^-256`.

Summing over the two types, `P₁ᵇ ≤ 4d·κ + Σ_a T^σ_{a,b}`.

**G₂ (ideal).** Use Lemma W with left game `G₁` and windows: `S_K` from the challenge on (it never closes), and
`S_l^all` from the challenge to the opening of `l`'s atom (never, if it is not opened). All other queries are
answered as in `G₁`: `O'` on stage-0 queries to `S` and on seed points before their opening, `O` otherwise. Lemma
W gives `|Pr[b' = 1 : G₁] − Pr[b' = 1 : G₂]| ≤ 2√((d₁+1)·P₂ᵇ)`.

*What `G₂` is.* The challenge is computed from `ρ(h)` and from `O(x_l)`. In `G₂` the adversary never reads `F`,
since `S_K` is answered by `O'` throughout. So `ρ(h)` is a fresh tuple, and so is `cn_l(h')` for every
`h' ≠ h`. A pad value `O(x_l)` is read by the adversary only after the opening of its atom. Write
`w_l = sh_l + O(x_l)` for the second part of the encrypted share. Before the opening, `w_l` is uniform and
independent of everything else. After the opening, `O(x_l) = w_l − sh_l`. This is the classical `Ideal`:
fresh coins, coefficients and body key, uniform encrypted shares, and the pads defined at the opening by the
shares.

*The T-argument (K-independence of G₂).* In `G₂` the triple `(K, F, O')` is independent: `K` is independent of
`O`, the slice of `O` at `K` is independent of the rest of `O`, and `O'` is the rest together with fresh values.
`K` enters only through the shares `sh = dist(K, cf)`. A share `sh_l` with `l ∉ O₀` enters only through
`O(x_l) = w_l − sh_l` after the opening of `l`'s atom, and the opening oracle refuses any set that satisfies the
formula. Fix a set `T` that does not satisfy the formula, and let `C_T` be the challenger that uses
`view_T(sh)` in place of `sh` (Isabelle: `view`, `orcI_view`). On the event that the opened set stays inside
`T` until the run stops, `G₂` and `C_T` apply the same operations given the same classical history. So the
classical transcript, together with any measured query, has the same law in both on that event. By
`share_private` (Statement A.1) the law of `view_T(sh)` does not depend on `K`. Summing over the final opened
set, the law of the transcript, with any measured query, is the same for every `K`. Two consequences follow:
(i) `|Pr[b' = 1 : G₂, b = 1] − Pr[b' = 1 : G₂, b = 0]| ≤ Adv^body`, since `b` enters only through the body,
under the fresh `bk`, and a one-time AEAD distinguisher can simulate all the rest; (ii) the bound for type K
below.

*Bounding `P₂ᵇ` (the Find probability of `G₂^∖`) by types, all in stage 1:*
- *type KP′* (`S_K` and every `S_l^all` without its point `x_l`), statistical, as one set. For `S_K`, by the
  T-argument a measured query has `K` in its key position with probability `2^-256`: the transcript, the other
  types' sets and `O'` are independent of `K`. The semi-classical measurements of the other types are part of
  the algorithm and depend on `F` and the keys only. For a pad point with `h' ≠ h`, `cn_l(h')` is a fresh value
  used nowhere, so the probability is at most `δ`. The bound is `≤ 4d₁·(2^-256 + δ)`.
- *type `x_l`, one per leaf:* two hops. First the tree distinguisher for the path to `l`'s atom, outputting
  `[F_{x_l}]`, at cost `T_{l,b}`. Then the IND-CPA reduction `R_{l,b}`. It receives `(ek*, c*, k*)`, with `k*`
  the encapsulated key or an independent one. It draws everything else: `K`, `F` by a `2q`-wise independent
  function, the other keys from the ideal punctured view, `O'`, uniform `w_l`, and the seed hash of `l`'s atom
  uniform. It sets `ek_l := ek*` and `c_l := c*`. This is consistent because `cn_l(h)` is used nowhere else in
  `G₂`. It runs `G₂^∖` and implements its semi-classical oracles as follows. `S_K` needs `K`. `S_{l'}^all` for
  `l' ≠ l` needs coins it drew. In stage 1 the digest `h` is known, so `S_l^all` needs `k*` at `h` and
  `Encaps(ek*; cn_l(h'))` at `h' ≠ h`. Seed points are not punctured in this step: they are answered by `O'` or
  `O` as in `G₁`, and the reduction answers them with a uniform function, programming `σ_a` to `y_a` after the
  opening for `a ≠` `l`'s atom. It stops at the opening of `l`'s atom, after which `F_{x_l}` cannot occur, and
  it outputs `[F_{x_l}]`. With `k*` real it is `G₂^∖`. With `k*` independent, the point `("wrap", k*, h, l)` is
  hit with probability `2^-256`, so the bound is `≤ C_{l,b} + T_{l,b} + 4d₁·2^-256`.

Summing, `P₂ᵇ ≤ 4d₁·κ' + Σ_l (C_{l,b} + T_{l,b})`. Then
`Adv ≤ Σ_b |G₀ − G₁|_b + Σ_b |G₁ − G₂|_b + |G₂¹ − G₂⁰|` gives the theorem. ∎

**Why stage 0 needs its own step.** The pad points `S_l^all` depend, through the coins, on the digest that
stage 0 names. `R_{l,b}` cannot decide during stage 0 whether a point belongs to the challenge digest, so it
cannot simulate a measurement there. Step `G₁` handles stage 0 statistically, before any reduction is needed.
The real-or-random key `k*` is what lets `R_{l,b}` implement the semi-classical oracle at `x_l`. With only
OW-CPA a reduction cannot do that, and one is left with measuring a random query, which is the source of
[PZ]'s `q√OW`. [PZ] Theorem 4.1 bounds sender opening for the analogous scheme `wPKE` by
`2(n_Op+1)²·q·√(2µ·Adv^OW) + …`. Theorem 1 has no factor in the number of openings and has `√(q·IND)` in place
of `q·√OW`.

### 2.4 The hashed mask and body, and the seed hash: the parts that are ours

The three steps the brief singles out are all inside the proof above.
- *Hashed mask:* type `l` of `G₂`, with the window closing at the opening.
- *Body:* the body key is the `bk` part of `ρ(h)`, fresh in `G₂`. `Adv^body` is a standard-model one-time AEAD
  advantage, and the AEAD is not modelled as an oracle.
- *Seed hash:* type `σ_a` of `G₁`, with a tree hop and then a statistical bound that uses that `z_a` reaches no
  computation before the release.

The condition "nobody decapsulates under a key before its seed is released" is used exactly there, as in the
classical theorem. With a decapsulation oracle, `z_a` would enter the implicit-rejection value `J(z_a ‖ c)`, and
the argument would fail. The paper's rule that such keys carry no seed hash is still required.

*Optional change.* The seed hash is `Keccak-256(σ)` with no index, so a measured point can match any of `A'`
seeds. That is the `A'·2^-256` in `κ`, a multi-target term. Hashing `(i, T, σ)` in place of `σ` would make it
`2^-256`. The gain is small: at `A' = L' = 2,000` the statistical total goes from `2^-54.5` to `2^-55.2`,
because `κ'` keeps its `L'·2^-256` (one CPA hop per leaf). Cost: 41 more bytes of hash input, with the leaf and
the evidence checks changed accordingly. Not recommended for the bound alone.

### 2.5 What Theorem 1 gives at concrete sizes

For `d = d₁ = 2^64` and `δ = 2^-249.3`, the four statistical square roots together are `2^-56.6` for `L' = A' = 7`,
`2^-56.1` for 128 and `2^-54.5` for 2,000. Classically the corresponding terms are below `2^-180`. With every
`C_{l,b} + T_{l,b} ≤ ε`, the computational part is `Σ_b 2√((2^64+1)·L'ε) = 4√((2^64+1)·L'ε)`: `2^-28.6` for seven
leaves at `ε = 2^-128`, `2^-44.6` at `ε = 2^-160`, and `2^-40.5` for 2,000 leaves at `ε = 2^-160`. The classical
counterpart is `2L'ε`. The square root is the standard loss of O2H arguments ([AHU] §3, §4.2). We know no proof
without it for derandomized encryption with opening.

### 2.6 Extensions

- *S6:* each hybrid of Statements A.16, A.17 and A.20 to A.26 runs the single-challenge adversary with the other
  challenges encrypted through its own oracles. In the QROM these are classical queries to the reduction's
  `2q`-wise independent functions, counted in its depth. "No guess is sampled": the reductions stop unless the
  adversary's classical choice is a given value, so the counting is unchanged. Each summand becomes the bound of
  Theorem 1.
- *S8 (recipient mode, mixers, cascade):* `recipient_cca_secrecy` uses (a) IND-CCA of ML-KEM, which in the QROM
  is §4.2; (b) the body key `X("pqtr/v2/recipient-body" ‖ K ‖ ss ‖ h)` as a PRF of `ss` with classical queries
  through the decryption oracle and quantum queries to `X`, at most `2√(d·q/2^256)` by [BHHHP] Corollary 1 after
  `ss` is fresh; (c) the one-time AEAD and the failure term, both unchanged. The adversary chooses `K`, so no
  hiding of `K` is needed. Status: follows from cited theorems. For the mixers' expansion of the buyer's 32 bytes,
  read as a random oracle, add `2√(d·q/2^256)` per expansion by the same corollary; read as a PRG, nothing
  changes.
- *S9 (summed release, `lro_secure`):* the pad of a member in an order is `RO(ss, order digest)`, and a member is
  corrupted before the batch. Lemma W applies, with puncture sets indexed by all order digests as in 2.3 and
  windows that close at the corruption of the member. Two points differ from 2.3. Honest members decapsulate
  adversarial orders and evaluate the oracle classically, at points the challenger computes. And the classical
  reduction is single-key with one batched list of decapsulation queries, a special case of adaptive IND-CCA.
  Neither is an obstacle we know of, but the proof is **not written** here. Status: open.

## 3. Slot keys (tske)

### 3.1 The random-oracle steps

| # | step | classical | QROM |
|---|---|---|---|
| T1 | `fo_cca`: FO with explicit rejection, `(K, coins) = G(dg(pk), m)` | `2Adv^cpa + 2q_G/|M| + 2q_Gδ + 2ε_k + 2q_Dγ`; lazy sampling and a table-based decryption simulator | (a) IND-CPA-KEM: Proposition 3; (b) IND-CCA: [HHM] Corollary 8 or [DFMS] Theorem 6.1, vacuous at the paper's δ |
| T2 | `rom_release_exact`: the release game is exactly `M` times single-key | guess of the slot; the reduction forwards `G` | unchanged: it never programs `G` |
| T3 | `grinding_bound`: matrix of a board from a random oracle | `q_H·N·ε` by a union over queries | `4(q_H+2)(q_H+1)·N·ε` ([AHU] Lemma 2) |
| T4 | rule-1 challenges, release challenge Θ (argued on paper) | `q^-8` per attempt, with challenges as RO outputs | as T3 if `b₁, b₃` are predictable; see 3.4 |
| T5 | per-round layer (`layer_secrecy`) | identical until bad; adaptive seed openings; `2(q_K+n q_T)/q^13 + 2n q_P/2^256` | Lemma W; 3.5 |
| T6 | `tske_2f_generation_release_is_ideal` and `keygen_eq` | equalities of games with no oracle | unchanged (§1.1, transfer) |

### 3.2 The FO step

**Proposition 3 (IND-CPA-KEM of `FO_m` in the QROM; proved here).** Let `Encaps` draw `m ← M`, set
`(K, r) = G(dg(pk), m)` and `c = Enc(pk, m; r)`. For an adversary of depth `d` against the real-or-random key,
there is an IND-CPA adversary `B` against the PKE, for two uniform messages (the game of `fo_reduction`), such
that `Adv ≤ 4√((d+1)·(Adv^cpa(B) + 4q/|M|))`, for an adversary with `q` queries to `G`.

*Proof.* Let `S = {(dg(pk), m)}`, and let `G'` be `G` with a fresh value on `S`. The real game is
`A^G(pk, Enc(m; G(S)₂), G(S)₁)`, and the random game is `A^G(pk, Enc(m; G(S)₂), K')`. Against `G'`, both have the
same law, that of `A^{G'}(pk, Enc(m; r), K'')` with `r` and `K''` fresh. Two applications of [AHU] Theorem 1
give `≤ 4√((d+1)P_F)`. The two Find probabilities are equal, since both are computed against `G'`, where the
inputs have the same law. `B` draws `m₀, m₁`, receives `c* = Enc(m_β)`, runs `A^{G'∖{(dg,m₀)}}(pk, c*, K'')` and
outputs `[Find]`. For `β = 0` this is `P_F`. For `β = 1` the set is independent of the input, and
Corollary 1 gives `4q/|M|`. ∎

The protocol never decapsulates under an unreleased key: "Decryption is defined only for released keys." The
release game therefore needs only Proposition 3. With `rom_release_exact` (T2), `cpa_hint_mlwe` and `ct_mlwe`,
which have no oracle, the end-to-end statement in the QROM, with the decapsulation oracle of Result 6 dropped,
is

  `Adv ≤ M·4√((q_G+1)·(Adv^mlwe(C₁') + Adv^mlwe(C₀') + Adv^hint(H₁') + Adv^hint(H₀') + 4(q_G+1)·2^-256))`,

with explicit `C'`, `H'` built from `B`. There is no `δ`, `ε_k` or `γ`: correctness enters only CCA proofs.
Numbers: if the four advantages sum to `2^-128` the bracket gives `2^-30` per slot at `q_G = 2^64`, and `2^-46`
at `2^-160`.

**IND-CCA, as `fo_cca` states it.** Two cited routes exist, and both fail at `δ = 2^-128`:
- [DFMS] Theorem 6.1 applies to this transform: it is the textbook FO with `G(m)` as key and `H(m)` as coins,
  here one oracle with a split output. Its `δ` is the expectation over the key distribution of the worst-case
  failure probability, so `δ ≤ 2^-128 + ε_k`. The term `24q²√δ = 24q²·2^-63.5` exceeds 1 at `q ≥ 2^29`.
- [HHM] Corollary 8 replaces `δ` by `(q_D+1)·Adv^FFP-CPA` of `PKE^G` in their extended QROM. Their bound on
  FFP-CPA (Theorem 10, Corollary 9) goes through FFP-NG and FFP-NK, games defined over the key generation `KG`.
  The slot key is a signed sum with up to `f` adversarial summands, not a `KG` output, so those bounds do not
  apply. In the plain QROM, a search over `G` with the worst-case `δ` gives `4(q_G+2)(q_G+1)δ` by [AHU] Lemma 2,
  times `q_D+1`: `2^67` at `2^64`. We know no bound on FFP-CPA in their model for these keys: **open**.

*What would make CCA carry over.* (i) Implicit rejection. `U^⊥̸` has `FFC ≤ ((4d+1)δ + √(3ε))(q+q_dec) + ε`
([BHHHP] Lemma 6, Theorems 2, 5). `δ` then enters linearly as `≈ 4q²δ`, which is still `≥ 1` at `q = 2^64` for
`δ = 2^-128`. The cost is a shared rejection secret per slot, as threshold-mlkem shares `z`; after release it is
public, so all parties still agree. (ii) A smaller `δ`. For `4q²δ ≤ 2^-62` at `q = 2^64`, `δ ≤ 2^-192`. The
union over 256 coefficients then needs `t = √(2 ln(512/δ)) = 16.69` standard deviations instead of 13.78. The
noise budget falls from 12,538 to about 10,350 at `q = 737281`. That is below the 12,538 that the test on the sum
needs at `n = 2,000` (the table of key norms in the paper's Section "Bounding the norm of the key") and above the 9,473 needed at `n = 1,000`. So the validator bound of
2,016 falls to between 1,000 and 2,000, or the modulus grows by about 21%, which stays within 20 bits. The
recommendation is to state IND-CPA (Proposition 3) as the QROM claim and keep CCA classical.

### 3.3 The 32-byte commitment to `K` and the body

Result 6 proves nothing about the message. In the QROM, the commitment `H'(K)` and the AEAD under `K` add, after
`K` is fresh, `2√((d+1)·4d/2^256)` by Lemma W with `S = {K}` (statistical), and one AEAD advantage. Status:
proved by Lemma W. It is not part of the paper's theorem.

### 3.4 Grinding and the challenges of key generation

*T3.* Each board `x` determines contributions, masks and sign vectors (the premise of `grinding_bound`), and
`Pr_R[\text{bad}(x, R)] ≤ Nε` for every `x`. [AHU] Lemma 2 with `λ = Nε` gives `4(q_H+2)(q_H+1)·Nε`. At
`Nε = 2^-129`: `2^1` at `q_H = 2^64`, vacuous; `2^-27` at `2^50`. Reaching `2^-64` at `2^64` needs
`Nε ≤ 2^-194`.

*If `b₂` is unpredictable* (the paper's Section "Release", the three public random values: unknown to every coalition until the phase is final), boards
are fixed before `b₂` is known, and grinding is not available. Apply Lemma W with `S = {(b₂, ·)}`, window from
the start to the moment `b₂` becomes public. In the right game `R` is fresh, and `Pr[\text{bad}] = Nε` per
iteration. `P_find ≤ 4d·P_guess`, where `P_guess` is the probability of outputting `b₂` before its release: the
released secret of an earlier slot, which is a search problem against that slot. So the bound is
`Nε + 2√((d+1)·4d·Adv^{find-b₂})`. Status: argued here. The paper does not model `b₂` and would need to.

*T4.* With `b₁, b₃` predictable, `q^-8 = 2^-155.9` per attempt becomes `4(q+2)(q+1)·q^-8 = 2^-25.9` at `2^64`.
With them unpredictable, as for `b₂`. The extraction of committed share vectors from Merkle roots under quantum
queries is the issue of §5.3 (dealing proofs). It is "argued on paper" classically and open in the QROM.

### 3.5 The per-round layer

`layer_secrecy` has three oracle families. The pads hash a 32-byte seed with `(j, i, ρ)`. The layer key hashes
`poly(0) ∈ Z_q^13`. The tags are keyed hashes of a validator's share. Seeds are obtained one at a time and
refused at the threshold. Lemma W applies with these windows: pad points of validator `j` until its seed is
obtained; the key point never; tag points of `j` until its seed is obtained. In the right game every pad and
tag value is fresh, and `poly(0)` is uniform given fewer than `2f+1` known pads (`pad_sharing_hides_secret`).
That gives `P_guess ≤ 2^-256` per pad point and `q^-13 = 2^-253.4` per key or tag point. The bound is
`Adv^{one-time} + Σ_b 2√((d+1)·4d·((n+1)q^-13 + n·2^-256))`, which is `2^-54.6` at `d = 2^64`, `n = 1,000`.
Status: proved by Lemma W; the windows above are its whole input.

## 4. Shared ML-KEM keys and the release rule (threshold-mlkem, consensus-release)

### 4.1 Confirmation: no oracle of their own

- consensus-release, Result 4 (`Adv^rel = M·Adv^cca`) and Results 5 and 6. The KEM is abstract, and
  §"Reduction to the IND-CCA security of the KEM" says "No hash is involved". The reduction embeds its challenge
  key, answers that slot's share requests with uniform values, and answers everything else from keys it drew.
  ML-KEM's internal hash queries, from the adversary or from the reduction's decapsulations of other slots, go
  unchanged to the IND-CCA challenger. Nothing is programmed. By §1.1 the equality `Adv^rel = M·Adv^cca` and the
  `δ + 2ζ` terms hold verbatim for quantum adversaries. `ζ < 2^-148` is statistical, without a hash.
- threshold-mlkem, Results 2 (adaptive) and 4 (composed). The simulation is an equality of games with no
  oracle, so it transfers. `z` is derived without a hash. The only oracle-like inputs are the coin (4.3), the
  public seed `ρ = H(beacon, slot)` (4.3) and, in the packed variant, hash commitments and SHAKE-derived weights
  (4.3). The main bound `M·Adv^cca + 2M(κ+1)/3329^13` treats the coin as a uniform challenge.

### 4.2 What they inherit: ML-KEM's IND-CCA in the QROM

FIPS 203 is `FO^⊥̸_m`: `(K, r) = G(m ‖ H(ek))` (SHA3-512, split output) and implicit rejection
`J(z ‖ c)` (SHAKE256). By [BHHHP]:
- Theorem 1: OW-CPA of `T(K-PKE, G)` is `≤ (d+2)·Adv^{IND-CPA}_{K-PKE} + 8(q+1)/2^256`.
- Theorem 2: `U^⊥̸` has `Adv^{IND-CCA} ≤ 2√(Adv^OW-CPA) + Adv^FFC + 2·Adv^PRF + ε`, for an `ε`-injective dPKE.
- Theorem 5: `U^⊥̸_m` is equivalent to `U^⊥̸`.
- Lemma 6: `Adv^FFC ≤ ((4d+1)δ + √(3ε))·(q + q_dec) + ε`.
- Corollary 1: `Adv^PRF ≤ 2√(dq/2^256)` for `J` read as `H(z, ·)`.

Together:

  `Adv^{cca}_{ML-KEM} ≤ 2√((d+2)·Adv^{IND-CPA}_{K-PKE} + 8(q+1)·2^-256) + ((4d+1)δ + √(3ε))(q+q_dec) + 4√(dq·2^-256) + 2ε`.

With FIPS 203's `δ = 2^-164.8`, the failure term is `≈ 2^-33.8` at `q = q_dec = 2^64`, and the PRF term is
`2^-62`. This is the bound that [BHHHP] gives for ML-KEM. The papers may write: "in the QROM, Results 4 to 6 (consensus-release) and 2 and 4
(threshold-mlkem) hold with `Adv^cca` the QROM IND-CCA advantage of ML-KEM, which [BHHHP] bounds as above". Two remarks on the keys.
(i) threshold-mlkem's keys have `ŝ, ê` exactly `CBD₂`, `z` within `2^-148` of uniform, and `Â` expanded from
`ρ`. The bounds above hold for any key generation, and the IND-CPA of K-PKE for this one is MLWE with `Â`
treated as uniform: the same assumption as for the standard's key generation, without its PRF. (ii) The
abstract KEM of the theorems is not linked to the standard (the papers' own limitation). The inheritance is a
statement about ML-KEM, not about the Isabelle model.

### 4.3 The hashes outside the main theorems

- *The coin* (threshold-mlkem). Validators commit `SHA3-256("pqtr/mpc/v2/coin" ‖ session ‖ i ‖ s_i)` to 32-byte
  strings, reveal them, and the coin is a hash of all the revealed strings. Classically the coin is uniform and
  fixed when the deviation is: extraction of the corrupt openings from the query log, so `ε` per attempt and
  `(κ+1)` attempts. In the QROM we prove, **without binding**: (a) by Lemma W on the honest strings, that is on
  the honest commitment preimages and on every coin-hash point that contains an honest string at its position,
  with windows until the reveal and `P_guess ≤ 2^-256` per honest string, the adversary's state when it fixes its errors, before
  the coin round, is within `2√((d+1)·4d·n·2^-256)` of one independent of the oracle at every point that
  contains the honest strings; (b) once the errors are fixed, each point `x` that contains the honest strings
  gives a coin under which a fixed invalid deviation passes with probability `≤ ε` (the check's soundness), so
  [AHU] Lemma 2 bounds outputting such an `x` by `4(d+2)(d+1)ε`. Per attempt:
  `4(d+2)(d+1)·ε + 2√((d+1)·4d·n·2^-256)`. At `ε = 3329^-13 = 2^-152.1` and `d = 2^64` that is `2^-22.1`, against
  `2^-151.1` classically. To recover `≈ ε` per attempt one needs the corrupt openings fixed at commit time:
  online extraction with [DFMS] Theorem 4.3, whose relation `f(x, h) = h` has `Γ = 1`, so that 2.c gives
  `8√2·2^-128` per swap. The error term for the whole run has not been derived here: **open**.
- *The seed `ρ = H(beacon, slot)`.* `Â = XOF(ρ)` is treated as uniform, which is the standard's assumption. With
  an unpredictable beacon the point is fresh. Nothing to add.
- *Packed (viii):* the simulator programs hash commitments at points with `3329^22 ≈ 2^257.4` of entropy. Lemma W
  with the window until programming gives `2√((d+1)·4d·N_c·3329^-22)`, which is `2^-62.7` for `N_c = 1` at `2^64`.
  Packed release weights from SHAKE256, which the theorem treats as independent randomness: if read as a random
  oracle on a seed the adversary does not hold, the same lemma applies. Not proved, as classically.
- *Pair-seed masks (SHAKE256 expansion):* a PRG assumption in standard-model form. It is argued and not
  machine-checked classically; nothing changes.

## 5. Threshold IBE (lattice-tibe; docs/c1/v2/theorem.md, usable.md)

### 5.1 The random-oracle steps

| # | step (theorem.md / usable.md) | classical | QROM |
|---|---|---|---|
| I1 | public seeds `a, t = H(chain, epoch, roster)`; Hint-RLWE embeds `a` | reduction sets the oracle at a fixed public point | free: the point is fixed before the adversary runs; perfect simulation |
| I2 | Hyb3: every `H_id` answer is a TrapGen key with trapdoor | hybrid over `Q_id` queries, `Q_id·Adv^NTRU` | [Z12b] small-range: `√(216 Q³·Adv^NTRU)`; vacuous |
| I3 | Hyb6/Hyb7: guess `id*`, its block uniform | guess among `Q_id`, factor `Q_id` | [Z12a] semi-constant: `ε ≤ 2√((q_E + (32/3)Q⁴)·Adv_B)`; vacuous |
| I4 | Hyb8: `(K*, coins*) = G_fo(…)`, coins expanded by SHAKE256 | identical until `Ask`; `(Q_G+Q_X)·2^-256` | Lemma W, `S = {seed point, coins point}`: `2√((d+1)(Adv^RLWE_F + 8(d+1)2^-256))` per challenge bit |
| I5 | envelopes, session keys (Hyb1 (b)) | key is an RO output on a pair state; `N_e Q_H 2^-256` | Lemma W, `S` = all session points of honest pairs: `4(Q_H+1)·2^-128` |
| I6 | dealing proof: extraction from the query history, challenges `γ, R, D` (ε_cons, Lemma W, Theorem A) | classical extraction (§2.2 of small-dealing-proof); one query per event; `Q_O²2^-255 + Q_O·2^-192` | [CMS] Theorem 8.6: `O(Q_O²·2^-192 + Q_O³·2^-256) ≈ O(2^-64)`; explicit constants open |
| I7 | honest dealing simulated by programming `H_R` at a fresh root (Lemma L, small-dealing-proof §3) | programming at an unqueried point | [GHHM] Prop. 2: `(3/2)·N_h·√(Q_O·2^-256) = 2^-52.3` at P-R4096 |
| I8 | salted leaves hide honest openings (`n·Q/2^512`, `n·Q_O·2^-2κ`) | identical until the leaf is queried | Lemma W, `P_guess ≤ 2^-512`, indexed leaves: negligible |
| I9 | certificate decoder seed (salted, private) | each decoding is one trial: `f q^-3`; `Q_O n 2^-256` | `N_dec f q^-3 + 2√((d+1)·4d·n·2^-256)` |
| I10 | usable.md DEM `(κ, c, τ)` under a one-time key | identical until queried; `3Q_H 2^-256` | Lemma W, `S = {K} × all`: `4(d+1)·2^-128` per key, or combined (I11) |
| I11 | usable.md Lemma E: program the DEM pad and tag at corruption; ratchet `K^(σ+1) = H(K^(σ))` | late programming; `3N_eQ_H2^-256 + N_ch(Q_H+Q_O)2^-256` | Lemma W with windows until derivable: `2√((d+1)·4d·(3N_e+N_ch)2^-256) = 2^-36.6`; `2^-61` with indexed inputs |
| I12 | mode P pads `X_{a,B} = XOF(…, r_{a,B})`, commitments `c_{a,B}` | `N_r Q_O 2^-255` | Lemma W: `2√((d+1)·4d·N_r·2^-256)` |

### 5.2 The identity hash (I2, I3): why the QROM bound is vacuous here

*I2.* Before Hyb4 the trapdoors are not used, so Hyb3 is an oracle-indistinguishability hop from `U^X` to
`TrapGen^X`. [Z12b] Theorem 1.1 (Corollary 7.5, `ℓ(q) < 27q³`) gives a distinguisher between one TrapGen key and
a uniform element with advantage `≥ ε²/(8ℓ(Q))`. So the hop costs `√(216 Q³·Adv^NTRU)`. That is `2^35.9` at
`Q = 2^64`, `Adv^NTRU = 2^-128`, and still `2^-0.1` at `Adv^NTRU = 2^-200`. The reductions of Hyb4 and Hyb5 need
`H_id(id) = TrapGen(coins(id))` with the trapdoors; with `coins` `2q`-wise independent ([Z12a] Theorem 6.1) they
are efficient.

*I3.* [Z12a] §5: insert the challenge into a `λ`-fraction of identities. We need the base distribution of the
non-distinguished outputs to be TrapGen, with distinguished outputs equal to one TrapGen sample `y`, so that
Hyb7 is one NTRU instance. [Z12a] Lemma 4.2 is proved for uniform outputs. It holds for any base distribution
`D` with `y ~ D`, by this argument: for `k` distinct points and a set `Δ` of them distinguished, the probability
of the outputs `r_i` is `Π_i D(r_i)` both for `Δ = ∅` and for `|Δ| = 1`. So in `p(λ) = Σ_Δ λ^{|Δ|}(1−λ)^{k−|Δ|}c_Δ`
the coefficient of `λ` is `−k·c_∅ + k·c_∅ = 0`, and the degree is at most `k`. [Z12a] Theorem 3.2 with `Δ = 2`
and `d = 2Q` then bounds the distance by `(32/3)Q⁴λ²`. The reduction's advantage is
`≥ λ(1−λq_E)·ε − (32/3)Q⁴λ²`, so `ε ≤ 2√((q_E + (32/3)Q⁴)·Adv_B)`. [KYY] §1.1 states the same order for GPV-IBE:
`ε' ≈ ε²/(Q_H+Q_ID)⁴`. At `Q = 2^64` the factor is `2^129.7`, and `Adv_B` contains the I4 term,
of order `d·2^-125`. The bound exceeds 1. **The QROM version of Theorem 1 of theorem.md is vacuous at `Q_id = 2^64`
by every technique we can cite**, and it is weak at `2^20`: about `2^-10`.

*What is open, and what would change it.* [KYY] avoid partitioning by programming every identity the same way:
`H(id) = A·e_id` with Gaussian `e_id`, statistically close to uniform. The reduction then knows every identity
key, and the challenge's secrecy comes from the master public key in a lossy mode. Our identity blocks are NTRU
public keys from TrapGen, close to uniform only under decisional NTRU. And the challenge ciphertext's RLWE
sample on `h_id*` requires `h_id*` without a known trapdoor. A tight QROM proof therefore needs an identity block
that is statistically close to uniform while carrying a trapdoor known to the reduction for *every* identity,
together with a ciphertext whose hiding does not use the identity block's RLWE sample. That is a redesign of the
identity part of the key, and we have not designed it. Status: **open**.

### 5.3 The dealing proof (I6, I7, I8)

The proof extracts each opening from the oracle's history at the moment the root first appears (§2.2:
`Ext(h, i)`) and charges each bad event to one challenge query. Neither step exists against quantum queries. The
QROM analogue is the BCS transform. [CMS] Theorem 8.6 gives soundness `O(t²ε_rbr + t³/2^λ)`, provided the
dealing proof is a public-coin IOP with round-by-round soundness `ε_rbr`. Here the rounds are root, `γ`, `g`,
`R`, `v₀`, `D` and the openings, and the per-query error is `≤ 2^-192` by construction
(`C(n−1, f+2)·M^{t₁}·2^192 ≤ q^{t₁}`). At `Q_O = 2^64`, `ε_cons` goes from `2^-126.9` to `O(2^-64)`, and it
becomes the largest statistical term of Theorem 1 of theorem.md, which classically is `2^-83.7`. Two things are
**open**: (i) writing the state function that witnesses round-by-round soundness (Definition 8.3 of [CMS]) for
State D; (ii) an explicit constant, which [CMS] states only as `O(·)`. Measure-and-reprogram ([DFM] Theorem 6)
gives explicit constants but a factor `(2q+1)^{2·3}` for three challenges, which is vacuous here.

The honest dealer's simulation (I7) programs `H_R` at a point that contains a fresh salted root. That is
[GHHM]'s setting: positions with `p_max ≤ 2^-256` drawn at programming time. With `R = N_h` reprogrammings,
`(3N_h/2)·√(Q_O·2^-256)` is `2^-52.3` at `N_h = 2^43.07`. The salted leaves (I8) carry dealer, session, block and
index in their input, so `P_guess ≤ 2^-512` per point, with no multi-target union, and the Lemma W term is
negligible.

### 5.4 Envelopes, DEM, ratchet (I5, I10, I11, I12)

- Hyb1 (b), static: the session key is `H(K_{j→i}, session, j, i)`. A measured point names its pair, so
  `P_guess ≤ 2^-256` per point, and Lemma W on all session points gives `2√((d+1)·4d·2^-256) = 4(d+1)2^-128`,
  about `2^-62`, independent of `N_e`. Then `N_e·Adv^SKE` as before.
- Theorem A-large (usable.md §2.3), Lemma E: windows close when a key becomes derivable, by corruption of the
  receiver or of the dealer within its window. The ratchet input `H("c1a/ratchet", K^(σ))` and the key commitment
  `H("c1a/kc", k)` contain no pair or session index. A measured point therefore matches any of `N_ch` ratchet
  values or `N_e` keys: `P_guess ≤ (3N_e + N_ch)·2^-256`. The Lemma W term is
  `2√((d+1)·4d·(3N_e+N_ch)·2^-256) = 2^-36.6` at `d = 2^64`, `N_e = 2^48.7`, `N_ch = 2^49.3`. Classically it is
  `2^-141.7`. **Change:** put `(session, j, i)` in the ratchet and key-commitment inputs, which costs a few bytes of
  hash input and no bytes on the wire. Then `P_guess ≤ 2^-256` per point and the term is `2^-61`. The generic
  attack, a multi-target Grover search, reaches about `d²(N_e+N_ch)/2^256 = 2^-78`. So the O2H bound is not tight
  here, and the change matters for the bound, not against a known attack.
- Mode P pads (I12): `c_{a,B} = H("c1u/padkey", ch, a, B, r_{a,B})` and `X_{a,B} = XOF("c1u/pad", ch, a, B, r)`,
  both indexed. So `P_guess ≤ 2^-256` per point, and the term is `4(d+1)·2^-128`.

### 5.5 What theorem.md and the paper may state

In the QROM: steps I1, I4, I5, I7 to I12 hold with the bounds above (proved by Lemma W, or following from
[GHHM]). I6 holds up to the open cast into [CMS]. I2 and I3 hold only with Zhandry's losses, which are vacuous at
realistic query counts. The paper may say: "Against quantum random-oracle queries the bound of Result 1 is
vacuous for `Q_id ≥ 2^20` by the techniques we know; a QROM proof is open." It may not say that the scheme is
post-quantum secure in the QROM.

## 6. What could be mechanized

The Isabelle development has no quantum semantics, and CryptHOL's adversaries are classical (`gpv`).

1. **Already adversary-independent and reusable as is:** `orcI_view`, `irun_indep` in its oracle-level part,
   `share_private`, `view` and the opening invariants (`ainv`). They are statements about the challenger's
   oracle, not about the adversary, and they are exactly the content of the T-argument (2.3). So is
   `pad_sharing_hides_secret` for 3.5.
2. **Mechanizable with O2H as an assumption.** A locale over an abstract type of "quantum adversaries" and an
   abstract measure of event probabilities, with [AHU] Theorem 1 and Theorem 2 and [Z12a] Theorem 6.1 as locale
   assumptions, specialized to the windowed form. One would then check in Isabelle: (i) Lemma W's reduction to
   [AHU] Theorem 1. The routing algorithm `B` is classical control around one oracle call, but the swap with
   `|φ₀⟩` is a quantum operation, so it would itself enter as an assumption: "a routed oracle is one query".
   (ii) The decomposition of `P_find` by first-find types. (iii) The bookkeeping of Theorem 1: the sets `S_K`,
   `S_l^all`, `S_σ`, their independence from the stage-0 view, the windows, and the arithmetic that combines the
   bounds. (iv) That each reduction `R_{l,b}` and each tree distinguisher is a classical wrapper that needs only
   what it is given. The probabilistic content, that a semi-classical measurement changes outputs by
   `√(d·P_find)`, would stay an assumption. This is worth having for (iii): the classical-to-quantum bookkeeping is
   where a proof like Theorem 1 can go wrong. It is a substantial development and has not been started.
3. **Not mechanizable in this development:** the O2H theorems themselves, compressed-oracle extraction ([DFMS],
   [CMS]) and the small-range and semi-constant bounds. They need a logic of quantum programs. The tske paper's
   related work names the qrhl-tool as such a logic, for an FO proof. We have not read that development, and we do
   not claim it covers any step here.

## 7. Tables

Status: **proved here** (in this file), **cited** (follows from the named theorem of a paper we read), **open**.
`d`, `q` are query depth and count. Numbers are at `2^64` unless stated.

### 7.1 Silent setup

| step | classical bound | QROM bound | status | the paper may state |
|---|---|---|---|---|
| (K,h)-oracle: coefficients, coins, body key | `2q_D/2^256` plus the hybrid terms with distinguisher `D_cap` | inside `2√((d+1)P)` of Theorem 1 (type K, `4d·2^-256`) | proved here | Theorem 1 |
| hashed mask (pad) under late corruption | `Σ_l (C + T + q_P/2^256)` per bit | `2√((d₁+1)(Σ_l (C_{l,b} + T_{l,b}) + 4d₁κ'))` per bit | proved here (Lemma W; reduction with real-or-random key) | Theorem 1, with "square-root loss, no factor in openings" |
| hashed mask, static (`Adv^mask`) | `Σ Adv^mask` (abstract) | subsumed by the line above | proved here | Theorem 1 without openings |
| body | `Adv^body` | `Adv^body` | unchanged | as is |
| published seed hash | `2a'(a+q_H)/2^256` (static), `2(a+q_H)/2^256` per atom (late) | inside `2√((d+1)P₁)`: `4d·A'·2^-256 + Σ T^σ` | proved here | Theorem 1 |
| stage 0 before the challenge | (inside `2q_D/2^256`, `q_P δ`) | `2√((d+1)(4dκ + Σ T^σ))` per bit | proved here | Theorem 1 |
| punctured tree | PRG terms | the same, as hops inside `P_find` (under the root) | unchanged as an assumption | tree terms enter under the square root |
| several ciphertexts, policy family, tickets, chosen ticket, ticket under late corruption | `k`, `N`, `M` sums of the single bound | the same sums of Theorem 1's bound | proved here (2.6) | sums of Theorem 1 |
| ticket seed-leaf hash | `2m(m+c+mM+q_H)/2^256` | as the seed hash, with `A'` the number of honest keys of all tickets | proved here | as above |
| recipient mode, mixers, cascade | IND-CCA + PRF + AEAD + failure | ML-KEM QROM IND-CCA (§4.2) + `2√(dq/2^256)` + AEAD + failure | cited ([BHHHP] Cor. 1; §4.2) | QROM with ML-KEM's QROM bound |
| summed release, pad as RO, corruption before the batch | `2E(q₁+q₂+q₃+q_b+N)δ + …` | expected by Lemma W; not written | open | classical only |
| agreement, evidence | collision and inversion advantages | unchanged (standard model); as QROM instances `O(q³/2^256)`, `O(q²/2^256)` | unchanged; [Z18] for instances | as is |

### 7.2 Slot keys

| step | classical bound | QROM bound | status | the paper may state |
|---|---|---|---|---|
| FO, IND-CPA-KEM (enough for the release game) | inside `2Adv^cpa + 2q_G/|M|` | `4√((q_G+1)(Adv^cpa + 4(q_G+1)/2^256))` | proved here (Prop. 3) | QROM: `M·4√(…)` with the MLWE and Hint-MLWE terms; no δ, ε_k, γ |
| FO, IND-CCA with explicit rejection (`fo_cca`) | `2Adv^cpa + 2q_G/|M| + 2q_Gδ + 2ε_k + 2q_Dγ` | [DFMS] 6.1: `2q√OW + 24q²√δ + …`, vacuous at `q ≥ 2^29` for `δ = 2^-128`; [HHM] Cor. 8: FFP-CPA term unbounded for these keys | cited (vacuous) / open | not in the QROM at `δ = 2^-128`; with `δ ≤ 2^-192` and implicit rejection, `≈ 4q²δ` (cost: budget 12,538 → 10,350) |
| release game `= M ×` single key | exact | exact | unchanged | as is |
| key-generation equivalence | equality of games | equality (transfer, §1.1) | unchanged | as is |
| grinding of the projection matrix | `q_H·N·ε` | `4(q_H+2)(q_H+1)·N·ε` (`2^1` at `2^64`) | cited ([AHU] L. 2) | vacuous for predictable `b₂`; with unpredictable `b₂`, `Nε + 2√((d+1)4d·Adv^find)` (argued) |
| rule-1 and release challenges | `q^-8` per attempt (argued) | `4(q+2)(q+1)q^-8 = 2^-25.9`, or as above if unpredictable; extraction from roots open | cited / open | argued, with these numbers |
| per-round layer | `Adv^ot + 2(q_K+nq_T)/q^13 + 2nq_P/2^256` | `Adv^ot + Σ_b 2√((d+1)4d((n+1)q^-13 + n2^-256))` (`2^-54.6`, `n = 1000`) | proved here (Lemma W) | QROM bound |
| DEM commitment to `K` | not proved | `+2√((d+1)4d/2^256)` + AEAD | proved here | (not in the paper's theorem) |

### 7.3 Shared ML-KEM keys and the release rule

| step | classical bound | QROM bound | status | the paper may state |
|---|---|---|---|---|
| release game to single-key IND-CCA (consensus-release Result 4) | `M·Adv^cca`, exact | the same, exact; the reduction forwards ML-KEM's hashes | unchanged | holds for quantum adversaries, with `Adv^cca` ML-KEM's QROM advantage |
| decision rule and vote rule end to end | `M(Adv^cca_KG + δ + 2ζ)` | the same | unchanged | as above |
| session simulation, adaptive (threshold-mlkem Result 2) | `M·Adv^cca` | the same (equality of games) | unchanged | as above |
| ML-KEM itself | (inherited) | `2√((d+2)Adv^{cpa}_{K-PKE} + 8(q+1)2^-256) + ((4d+1)δ+√(3ε))(q+q_dec) + 4√(dq2^-256) + 2ε` | cited ([BHHHP] Thms 1, 2, 5, L. 6, Cor. 1) | "inherits [BHHHP]'s QROM bound for `FO^⊥̸_m`" |
| commit–reveal coin (outside the theorem; `κ` is that paper's abort budget) | `2M(κ+1)ε` | `2M(κ+1)·[4(d+2)(d+1)ε + 2√((d+1)4dn2^-256)]` (`2^-22.1` per attempt) | proved here, without binding | the weaker QROM term; `ε` per attempt needs extraction: open |
| packed (viii) programmed commitments | `Q/3329^22` | `2√((d+1)4dN_c3329^-22)` | proved here (Lemma W) | QROM bound |
| packed weights from SHAKE256 | not proved | not proved | open (as classically) | — |

### 7.4 Threshold IBE

| step | classical bound | QROM bound | status | the paper may state |
|---|---|---|---|---|
| public seeds `a, t` | 0 | 0 | proved here (fixed point) | as is |
| identity blocks trapdoored (Hyb3) | `Q_id·Adv^NTRU` | `√(216Q_id³Adv^NTRU)` | cited ([Z12b] Thm 1.1) | vacuous at realistic `Q_id` |
| guess of `id*` (Hyb6/7) | factor `Q_id` | `ε ≤ 2√((q_E+(32/3)Q⁴)Adv_B)` | cited ([Z12a] Thm 3.2; Lemma 4.2 generalized here) | vacuous; QROM proof open |
| FO and coin expansion (Hyb8) | `(Q_G+Q_X)2^-256` + RLWE + AEAD | `2√((d+1)(Adv^RLWE_F + 8(d+1)2^-256))` per bit + RLWE + AEAD | proved here (Lemma W) | QROM bound for this step |
| envelopes, static | `N_e(Adv^SKE + Q_H2^-256)` | `N_e·Adv^SKE + 4(d+1)2^-128` | proved here | QROM bound |
| envelopes, DEM, ratchet under adaptive corruption (A-large) | `2^-141.7` | `2^-36.6`; `2^-61` with indexed hash inputs | proved here | QROM bound; recommend the index change |
| dealing proof consistency `ε_cons` | `Q_O²2^-255 + Q_O2^-192` | `O(Q_O²2^-192 + Q_O³2^-256) ≈ O(2^-64)` | open (cast into [CMS] Thm 8.6; constants) | open |
| honest dealing simulation (`H_R` programmed) | (in `ε_L`) | `(3N_h/2)√(Q_O2^-256) = 2^-52.3` | cited ([GHHM] Prop. 2) | QROM bound |
| salted leaves | `nQ/2^512` | negligible (Lemma W, indexed) | proved here | as is |
| decoder seed | `N_dec f q^-3 + Q_O n 2^-256` | `N_dec f q^-3 + 2√((d+1)4dn2^-256)` | proved here | QROM bound |
| claims: mode P and mode D pads | `N_rQ_O2^-255` | `4(d+1)2^-128` per indexed point set | proved here | QROM bound |

### 7.5 Open steps, in one list

1. Summed release with the pad as a random oracle (silent-release, `lro_secure`): Lemma W is expected to apply,
   but the proof is not written.
2. tske IND-CCA in the QROM at `δ = 2^-128`: no cited bound is non-vacuous. Either state IND-CPA (Prop. 3) or
   change `δ` and the rejection (cost in 3.2).
3. threshold-mlkem coin: `ε` per attempt in the QROM needs online extraction of the corrupt commitments
   ([DFMS] Thm 4.3); the error term is not derived.
4. lattice-tibe identity hash (Hyb3, Hyb6/7): no useful QROM bound by known techniques. It needs a design whose
   identity blocks are statistically uniform with a trapdoor for every identity ([KYY]'s template).
5. Dealing proofs (lattice-tibe `ε_cons`; tske rule 1): the cast of the proof as a BCS instance with
   round-by-round soundness ([CMS] Def. 8.3), and explicit constants.
6. tske grinding with an unpredictable `b₂`: the paper must model `b₂`. The argument here gives
   `Nε + 2√((d+1)·4d·Adv^find)`.
