# Master 5+1 Flagship Consolidation Blueprint

This document specifies the consolidation architecture that replaces eight separate preprints across `pqtr` and `pqois`
with **six self-contained flagship papers** (`Flagships I–V` in `pqtr` and `Flagship VI` across `pqois` and `pqtr`).
Every paper follows `papers/STYLE.md`—including the *Intuition Before Formalism* rule, a single running example carried
from Section 1 to the end, one three-part `Formal results` section separating machine-checked Isabelle statements from
paper proofs, first-page author contact and ORCID (`ember@ember.software`, `0009-0002-3750-9516`), and the prominent
IACR AI Policy designation (`Predominantly AI-generated work`).

---

## 0. Suite Map and Dependency Spine

| Flagship | Directory | Consolidates / Upgrades | Core Question Answered | Primary Code & Mechanization |
|---|---|---|---|---|
| **I** *(done)* | `pqtr/papers/consensus-release` | `consensus-release` (warmed, scope-aligned, `C6`/`K5` closed) | *When may a BFT validator publish a threshold decryption share?* | `crates/pqtr-bft`, `crates/pqtr-conformance`; Isabelle sessions `Threshold_MLKEM_Release`, `Consensus_Coupling`, `Consensus_Models`, `Release_E2E`, `Consensus_Models_E2E` |
| **II** *(done)* | `pqtr/papers/silent-release` | `silent-release` + `01-mempool.md` (`CodeIndex` + Construction S / `srpw` + reveal-optionality bound) + `qrom.md` §2 | *What can a committee decrypt with zero joint setup, and how do we build a compact, equivocation-proof post-quantum encrypted mempool without time-locks or slashing deposits?* | `crates/pqtr-sched` (`src/index.rs`), `research/ef-mempool-a`, `research/srpw`; Isabelle session `Consensus_Release_A` + QROM Theorem 1 |
| **III** | `pqtr/papers/threshold-mlkem` *(absorbs `papers/tske`)* | `threshold-mlkem` + `tske` + `04-precoin-commitment.md` + `reeval/keygen-proofs.md` + `qrom.md` §§3–4 | *How does a BFT committee generate constant-size post-quantum slot keys without a dealer—either exact FIPS 203 ML-KEM keys at degree $f$ or linear $2f$-private Module-LWE keys with zero-latency precommit release?* | `crates/pqtr-mpc` (`protocol.rs`, `packed.rs`, `anchor.rs`, `guard.rs`), `crates/pqtr-tske` (`dkg.rs`, `roundkey.rs`, `faults.rs`); Isabelle sessions `MPC_Adaptive`, `MPC_Active`, `TSKE_Release` |
| **IV** | `pqtr/papers/lattice-tibe` | `lattice-tibe` + `reeval/lattice-tier.md` §§1–5 + `docs/c1/v2/{usable.md,one-message.md}` + `qrom.md` §5 | *How does a BFT committee hold one master key for unbounded future identities with adaptive-corruption security, zero randomness erasure, arbitrary-board safety, and 1.2 kB private claims?* | `crates/pqtr-c1`, `research/c1-nonce-matrix`, `docs/c1/v2/one-message/`; Isabelle session `Lattice_TIBE` + paper proofs (`Lemma X`, `Theorem A-large'`, `Theorem OM`) |
| **V** | `pqtr/papers/clearing-price` | `clearing-price` + `02-multigood-clearing.md` + `clearing-settlement.md` + `Function_Release_Clamp.thy` + `ideal-l1.md` §4 | *How does a committee clear single-good and coupled multi-good dark order books leak-free, clamp fills inside MPC, and settle payouts in a shielded pool with conservation guarantees?* | `research/function-release-rs` (`clear.rs`, `turning.rs`, `goods.rs`); Isabelle session `Function_Release` + `Function_Release_Clamp.thy` |
| **VI** | `pqois/papers/atomic-commit` *(absorbs `pqtr/papers/shuffle`)* | `pqois/papers/atomic-commit` + `pqtr/papers/shuffle` + `pqois/docs/design/ideal-l1.md` + `03-pqois-layer.md` + `05-block-shuffle.md` | *Once validity moves into recursive SemVM proofs, what remains of a base layer—and how do durable-puncture closed epochs and 15-layer block shuffles deliver lockup-free atomic commit and sender anonymity without stake?* | `pqtr:crates/pqtr-core` (`durable.rs`), `pqtr:crates/pqtr-sched` (`ots.rs`), `pqtr:crates/pqtr-bft`, `pqtr:research/pq-shuffle-rs`; Isabelle session `Atomic_Commit` + `research/pq-shuffle/PROOF.md` §10 |

### Cross-Suite De-Duplication Rules
1. **Consensus release timing is proved once, in Flagship I.** Flagships II–V state their release trigger in two
   sentences and cite Flagship I (`arlynx2026when`) rather than re-deriving Tendermint polka-locks or six-round
   counterexamples.
2. **Committed GGM trees and durable punctures (`pqtr_core::durable::Durable`, `pqtr-sched`) are defined once, in
   Flagship II** (for encryption schedules) and **referenced structurally in Flagship VI** (for WOTS+C one-time consensus
   votes and closed-epoch handovers).
3. **Every random-oracle reduction carries an explicit QROM status table or subsection** drawn directly from
   `docs/qrom.md` (`62c2443`), distinguishing bounds that survive quantum queries under `[AHU]`/`[GHHM]`/`[BHHHP]` from
   steps that remain open (such as Zhandry's $Q_{\mathrm{id}}^4$ barrier for NTRU identity hashing in Flagship IV).

---

## 1. Flagship III — Consensus-Coupled Post-Quantum Threshold KEMs

### 1.1 Scope & Title Options
- **Consolidates:** `papers/threshold-mlkem` (*Stock ML-KEM Keys Without a Dealer*) and `papers/tske` (*Slot Keys That
  $2f$ Validators Cannot Read*).
- **Why they belong together:** Both solve the complementary problem to Flagship II: generating **compact,
  committee-independent ciphertexts** (1,088 B FIPS 203 ML-KEM-768 vs. 2,808 B rank-5 Module-LWE) across $n = 3f+1$
  validators without a trusted dealer. Put side by side in one paper, their algebraic boundary becomes a single theorem-backed
  story: *exact $\mathrm{CBD}_2$ FIPS 203 keys require multiplying shares ($x^2$), forcing Shamir degree $f$ (collusion
  threshold $f+1$); raising collusion resistance to $2f+1$ forbids multiplication at $n = 3f+1$, forcing linear
  dealing of signed short contributions bounded by a common random projection, and enabling per-round key layers that
  attach pre-consensus slot shares directly to Tendermint precommits.*
- **Title option A (Consolidated Flagship):** *Consensus-Coupled Post-Quantum Threshold KEMs: Exact Dealer-Free
  ML-KEM at Degree $f$ and Linear $2f$-Private Slot Keys with Precommit Release*
- **Title option B (Retaining Ember's lead title):** *Stock ML-KEM Keys Without a Dealer: Exact Shamir-Shared FIPS 203
  Key Generation, Anchored Release, and Linear $2f$-Private Module-LWE Fast Paths*

### 1.2 Mandatory Technical Upgrades to Integrate
1. **Unpacked late-corruption repair (`crates/pqtr-mpc/src/protocol.rs`, `docs/reeval/keygen-proofs.md` §4):**
   - Remove the stale claim `"We propose no change to the protocol"` and delete the non-existent `"below 2^-118 at
     n = 2000 for 6,192 rows"` number.
   - Present the degree-$f$ assembled blind for the square check:
     $$Z_c(X) = \sum_{i < f} X^{i+1}\, b_{i,c}(X)$$
     computed locally from $13f$ extra degree-$f$ rows $b_{i,c}$ in family 0 (`Party::square_blind`,
     `Plan::square_blind_rows`, +960 B/validator/session). Because `C1` (`Late_Check.thy`:
     `c1_error_caught_late_3329`, citing Ben-Sasson et al. ePrint 2020/654 Theorem 3.1 & §8.1) sits inside the unique
     decoding radius $2e + f + 1 \le n - a$, passing `C1` pins a unique degree-$f$ tuple independent of which late set
     $S$ the adversary corrupts after the coin, collapsing the degree-$2f$ zero-at-zero square check to its static
     error $1/3329^{13}$:
     $$\varepsilon_{\mathrm{late}} \le \frac{R\bigl((2e + f + 1)e + 1\bigr) + e + 1}{3329^{13}}.$$
2. **Unconditional packed pre-coin check binding (`crates/pqtr-mpc/src/packed.rs`):**
   - Replace handwaving over packed degrees $(D, D_s, D_c)$ with the exact two-tier result:
     - *Unconditional pre-coin binding* (packed pre-coin check commitment / unique-decoding check binding,
       preventing post-coin share substitution on all-or-abort check posts across all packed degrees without relying on
       unverified literature outlines); and
     - *Pure-degree proximity-gap regime* (`docs/reeval/keygen-proofs.md` §5): state the two-words-to-many-rows
       induction lemma explicitly and note that unanchored Johnson-radius checks ($D = 44, D_s = 40$ at $n=100$;
       $D = 857, D_s = 793$ at $n=2000$) would otherwise rest conditionally on ePrint 2025/2110 Theorem 2 while $D_c$
       sits above the Johnson radius.
3. **Anchored release (`crates/pqtr-mpc/src/anchor.rs`, `AnchorEntry::admits`, 12 ms release):**
   - Before the check coin, each validator commits one Merkle root over salted per-key leaves
     `H("pqtr/mpc/v2/anchor-leaf" || session || validator || key || salt || mask || anchored_share)` (with
     `anchored = share - offset` for reshared keys). After the coin it posts $\psi = \langle \rho, \text{anchored}\rangle + \text{mask} \in \GF(3329^{13})$; the session verifies that all $n$ fingerprints of each key lie on one polynomial of the stored degree.
   - Any $d_{\mathrm{stored}} + 1$ release votes that open their pre-coin leaves and match the fingerprint polynomial
     reconstruct $(\hat{s}, t)$ in ~12 ms (`251de54`, `72d944f`), eliminating Guruswami–Sudan list-decoding cliffs
     ($95/100$, $1891/2000$), eliminating the $2f+1$ count rule on $t$, and making a single invalid release vote
     self-incriminating with per-key forgery probability $\le f \cdot \text{keys} / 3329^{13}$ (`2^-152` field).
4. **Sealed `Relay` dispute channel (`crates/pqtr-mpc/src/{protocol.rs,guard.rs}`):**
   - Document the sealed `Relay` rule on disputed `(dealer, recipient)` pairs: relayed deals travel sealed to the
     recipient's committed transport key on the public board rather than in cleartext, so a false complaint by a
     corrupt recipient exposes zero honest dealing shares before opening while a repeat complaint deterministically
     convicts one party within at most $f$ pair disputes (`final_never_blamed`, `abort_blames_corrupt_final`).
5. **Linear Rank-5 Module-LWE `tske` & Per-Round Precommit Layer (`crates/pqtr-tske/src/{dkg.rs,params.rs,roundkey.rs,faults.rs}`):**
   - Integrate the rank-5 upgraded `tske` parameter set (rank-5 Sage-verified parameters + aggregate projection and
     beacon signs): degree-$2f$ linear dealing where each validator deals a short secret and post-commitment signs are
     accepted only if the common random projection passes its Euclidean norm cap ($B = 12{,}538$ at a 20-bit modulus
     up to $n = 2{,}016$ validators, vs. $n \le 105$ under per-dealer bounds).
   - Present `RoundBook::layer` (`crates/pqtr-tske/src/roundkey.rs`): per-round keys indexed by $(h, r)$ that wrap
     each validator's $(h, a)$ share inside its Tendermint precommit, destroying granted pads and stand-in seeds when a
     round layers so pre-consensus sender-chosen slots achieve 0-extra-round release on precommits.
   - Include `docs/qrom.md` §§3–4: exact transfer of classical game equalities for `threshold-mlkem` to QROM IND-CCA
     (`[BHHHP]`), and Proposition 3's QROM IND-CPA-KEM bound
     $4M\sqrt{(q_G+1)(\Adv^{\mathrm{mlwe}} + \Adv^{\mathrm{hint}} + 4(q_G+1)2^{-256})}$ for `tske` (explaining why
     explicit-rejection `fo_cca` stays classical at $\delta = 2^{-128}$ unless $\delta \le 2^{-192}$).

### 1.3 Section-by-Section Outline (Flagship III)
- **§1 Introduction:** 100-validator sealed-bid auction running example; the multiplication barrier between degree $f$
  (exact FIPS 203 $\mathrm{CBD}_2$ via $x^2$) and degree $2f$ (linear Module-LWE sum); summary of results.
- **§2 Exact FIPS 203 Keys at Degree $f$:** Quadratic-residue bit sampling $b = (x/\sqrt{x^2}+1)/2$, algebraic
  34-element implicit-rejection vector $z$ ($\zeta_{34} < 2^{-148}$), Vandermonde extraction, degree-$f$ assembled
  square blind $Z_c(X)$ defeating post-coin corruption, and sealed `Relay` identifiable abort.
- **§3 Packing Across Keys & Anchored Release:** Packing widths $(12, 8)$ at $n=100$ and $(192, 128)$ at $n=2000$,
  3-level compressed square check, unconditional pre-coin check binding, and `AnchorEntry` pre-coin hash + post-coin
  $\GF(3329^{13})$ fingerprint release (12 ms, self-verifying votes).
- **§4 Degree-$2f$ Module-LWE Slot Keys (`tske`):** Why degree $2f$ forbids multiplication and decoding; post-commit
  sign selection via common random projection; Euclidean tail lemma supporting $n \le 2{,}016$; per-round key layer
  (`RoundBook::layer`) coupling pre-consensus slots to Tendermint precommits.
- **§5 Security & QROM Analysis:** Simulation and active-check bounds for `pqtr-mpc`; Module-LWE + Hint-MLWE reduction
  for `tske`; QROM transfer (`[BHHHP]` for ML-KEM; Proposition 3 for `tske` IND-CPA-KEM; unpredictable-beacon requirement
  for grinding bounds).
- **§6 Formal Results:** Unified status table and Klein three-part `Result` blocks covering `MPC_Adaptive`,
  `MPC_Active` (`core_active_secure`, `c1_error_caught_late_3329`, `packed_chunk_secure`, `packed_square_sound`,
  `Abort_Blame`), `Release_E2E`, and `TSKE_Release` (`tske_2f_generation_release_is_ideal`, `layer_secrecy`), plus
  Isabelle-to-Rust conformance rows (`docs/CONFORMANCE.md`).
- **§7 Evaluation & Related Work:** Measured traffic, CPU, and release latency tables for unpacked `pqtr-mpc`, packed
  `pqtr-mpc`, and rank-5 `pqtr-tske` at $n \in \{16, 100, 2000\}$; comparison against Rotaru et al., Bootland et al.,
  Lapiha–Prest (`2025/1958`), and Boudgoust et al. (`2026/021`).
- **§8 Limitations, Reproducibility & Disclosure.**
- **Appendix A:** Full Isabelle theorem statements (`MPC_Active` + `TSKE_Release`). **Appendix B:** Projection tail
  proof, packed degree tables, and per-round layer wire accounting.

---

## 2. Flagship IV — Erasure-Free Adaptive Lattice Threshold IBE

### 2.1 Scope & Title Options
- **Upgrades:** `papers/lattice-tibe` (*One Master Key for Every Future Block*).
- **Title option A (Retaining Ember's title, upgraded subtitle):** *One Master Key for Every Future Block: Erasure-Free
  Adaptive Lattice Threshold IBE, Arbitrary-Board Safety, and Private Claimant Release*
- **Title option B:** *Erasure-Free Adaptive Lattice Threshold IBE for BFT Committees*

### 2.2 Mandatory Technical Upgrades to Integrate
1. **`Lemma X` & `Theorem A-large'` — Adaptive Security Without Randomness Erasure (`docs/reeval/lattice-tier.md` §2):**
   - Intuition before formalism: unlike discrete-log or Pedersen-style lattice DKGs that publish $a s_j + s'_j$ per
     dealer, a `pqtr-c1` dealing header is statistically independent of its fresh Gaussian part $\varphi_j$ (`Lemma L`),
     and `vk`, $\omega$, and $\zeta$ depend only on the aggregate sum $S = \sum_{j \in \mathrm{Qual}} \varphi_j$.
     Conditioned on $S$, unrevealed honest dealers' fresh parts are exchangeable!
   - Prove `Lemma X` (lazy designation, verified in exact rational arithmetic by
     `docs/reeval/lattice-tier/lazy-designation-toy.py`): the simulator holds $m - r$ known samples from $\Phi$ and
     embeds the Hint-RLWE mask/secret into the unrevealed sum $U$ of $r$ samples ($r = 1$ for a pool, $r = m_h$ for
     master keygen), handing each adaptively corrupted dealer the next known sample $v_k$ and programming the
     hash-based envelope DEM (E3) and salted Merkle leaves.
   - Deduce `Theorem A-large'`: full adaptive-corruption security at every $n \ge 3f+1$ with **zero erasure of dealing
     randomness and no durable envelope ratchet** (demoting E1/E2 to defense-in-depth, closing audit finding 4, and
     matching Bendlin–Krehbiel–Peikert's erasure-free optimal threshold).
2. **`Lock`-Before-$\omega$ Arbitrary-Board Safety (`docs/reeval/lattice-tier.md` §3):**
   - Present the forked-board two-syndrome attack on `usable.md` Theorem B(5): if an untrusted RPC/board shows seat $A$
     assignment $(\sigma, \mathit{id}_1)$ and seat $B$ assignment $(\sigma, \mathit{id}_2)$ at $f \ge 2$, two honest
     $\omega$ shares reveal $w_1 = w_{01} + h_1 p_3$ and $w_2 = w_{01} + h_2 p_3$, letting the adversary solve
     $p_3 = (w_1 - w_2)/(h_1 - h_2)$ and grind $J$ candidate identities to inflate $|c_0(\zeta)|^2$ by $\ln J \approx 28\times$
     past $B_{\mathrm{hint}}$ (hitting the paper's own black-box barrier Theorem $2'$).
   - Restore Theorem B(5) via one pre-$\omega$ quorum guard: each seat durably records (`pqtr_core::durable::Durable`)
     at most one `Lock(sigma, u, request, attempt, record_digest)` per pool $\sigma$, assignment number $u$, and
     `(request, attempt)`, and emits $\omega$ only after seeing $n - f$ matching `Lock`s. Quorum intersection forces at
     most one syndrome per pool on *every* board (zero extra cost when the log is the committee's own BFT consensus).
3. **Approve-Time Incarnation Advance, Repaired `Theorem P` & `Mode E` 1.2 kB Claimant Release (`docs/reeval/lattice-tier.md` §1):**
   - Enshrine the causal law: *the gate incarnation counter must advance no later than the first moment any party could
     reconstruct the key*—namely at **board approval** (`Rule 1`), defeating the quiet-claimant stall attack (audit
     finding 5) where a corrupt claimant feeds $2f$ valid pads and 1 garbage pad to reconstruct privately while leaving
     the gate counter unadvanced; pair with per-attempt fee charging (`Rule 4`).
   - Fix `Theorem P`'s `CorruptRecipient` hybrid gap (§1.2): move honest claims into trapdoor order in `Hyb4` so
     post-release `CorruptRecipient` queries on non-challenge identities yield valid keys, inserting `Hyb6'` after the
     challenge-identity guess at additive cost $Q^* (\varepsilon_{\mathrm{smp}} + \Adv^{\mathrm{RLWE}}_{\sigma'_p})$.
   - Replace claimant-dealt pad sharings (6 kB at $n=4$ up to 63.6 MiB at $n=2000$, requiring `PadOk` quorums) with
     **`Mode E`** as the primary claimant mechanism: the claim binds one fresh ML-KEM-768 encapsulation key `ek_R`
     (1.2 kB total claim size!), each seat seals its share $\zeta_i$ to `ek_R` under IND-CCA, and if any row lies off
     the degree-$f$ polynomial after sweeping the note, the claimant publishes the single-use `dk_R` to convict the
     liar publicly.
4. **One-Message Release & Multi-Pool Session Appendix (`docs/c1/v2/one-message.md`):**
   - Summarize `Theorem OM` (from `Lemma CSR` + `Lemma REG` with $\eta \le 2^{34.11}$ at $q \approx 2^{61}$, redrawing
     both $(u, x_{\mathrm{id}})$ under spectral caps, 5-column uniform trapdoor block eliminating the $d/q$ unit-failure
     blowup, and explicit $(Q_H + Q)$ per-pool nonce-matrix guess factor matching Ringtail), noting that 1-message
     post-decision release requires an agreed log (or pre-decision `Lock` for claims).
   - Document `Proposition PAR` (naive monomial multi-pool extraction leaks $s(1) \bmod 2$ in 4,000/4,000 runs via
     invariant coefficient-sum parity) and its repair on the even-sum sublattice $\mathfrak{p} = (2, X-1)$ (`Lemma EXT`,
     noting that `E1` erasure *is* required if multi-pool extraction is enabled under adaptive corruption).
   - State QROM status from `docs/qrom.md` §5: FO/envelope steps survive via `Lemma W` (`2^-61` with indexed hashes) and
     BCS dealing proofs survive via `[CMS]` Theorem 8.6 (`O(Q^2 \varepsilon + Q^3 2^{-256})`), while NTRU identity-hash
     programmability hits Zhandry's $Q_{\mathrm{id}}^4$ semi-constant barrier and remains an open QROM problem.

### 2.3 Section-by-Section Outline (Flagship IV)
- **§1 Introduction:** 4-validator running example; one master public key $b = \beta - (as + s')$ for unbounded future
  blocks and private gate claims; why Gaussian pool masks $(p_0, p_1, p_3)$ are structurally forced by exact polynomial
  decoding.
- **§2 Key Generation, Pool Dealing & Extraction:** Trapdoor relation $F_{\mathrm{id}} \bar{z} = t$; dealing headers
  with hash-based envelopes (E3) and single-envelope complaints (E4/E5); `Lock`-before-$\omega$, syndrome $\omega$,
  echo, and response $\zeta$.
- **§3 Private Release to a Claimant (`Mode E`):** Approve-time incarnation counter (`Rule 1`), 1.2 kB `ek_R`-bound
  claim, sealed seat shares, and post-sweep opt-in public blame via `dk_R`.
- **§4 Erasure-Free Adaptive Security & Arbitrary-Board Safety:** Exchangeability intuition and full proof of
  `Lemma X` + `Theorem A-large'`; why two syndromes break `B_hint` and how `Lock`-before-$\omega$ restores Theorem B(5);
  repaired `Theorem P` for `Mode E`.
- **§5 Formal Results:** Isabelle/CryptHOL theories (`Lattice_TIBE` session: key relation, extraction state machine,
  share simulation, game hops) + paper theorems (`Lemma X`, `Theorem A-large'`, `Theorem B(1-5)`, `Theorem P`,
  `Proposition P-rob`, linear-share lower bound) + QROM summary table.
- **§6 Measured Cost, One-Message Variant & Related Work:** Pool traffic (7.22 MiB at $n=100$), `Mode E` vs. pad
  comparison, `Theorem OM` one-message trade-off, and positioning against Bendlin–Krehbiel–Peikert, Ringtail
  (`2024/1113`), Hwang et al. (`2026/1585`), and Construction S (`Flagship II`).
- **§7 Limitations, Reproducibility & Disclosure.**
- **Appendix A:** Full theorem statements and `Lemma X` / `Theorem P` hybrid tables. **Appendix B:** `Theorem OM`,
  `Lemma CSR`, `Lemma REG`, and `Proposition PAR` / `Lemma EXT`.

---

## 3. Flagship V — Dark Clearing, Coupled Books & Shielded Settlement

### 3.1 Scope & Title Options
- **Upgrades:** `papers/clearing-price` (*A Clearing Price Without a Book*).
- **Title option A (Retaining Ember's title, upgraded subtitle):** *A Clearing Price Without a Book: Leak-Free Batch
  Auctions Across Single and Coupled Markets, Inside-MPC Fill Clamping, and Shielded Settlement*
- **Title option B:** *Dark Clearing on the Unimodular Boundary: Leak-Free Price Discovery, Coupled Conversion Books, and
  Shielded Settlement*

### 3.2 Mandatory Technical Upgrades to Integrate
1. **Side-Aware Maximal-Volume Crossing Priority & $\mathbb{F}_{8191^{13}}$ Check (`research/function-release-rs/src/clear.rs`):**
   - Fix the unintuitive single-good tie defect in `main.tex:152-154` ("If Bob held the first slot in the second
     auction, he would keep his unit and no trade would occur"): in positive-dot buy-back notation, giving an
     at-the-money seller priority ahead of an at-the-money buyer lets the seller "buy back" its own unit and suppresses
     crossing volume! Ordering at-the-price priority **side-aware (buyers before sellers, i.e., active bids before
     seller buy-backs, then by ticket order within each side)** maximizes traded volume at $\ps$ while preserving the
     exact monotone excess-demand curve $E(p)$ and uniform clearing price $\ps$.
   - Upgrade the order-validity and Mode-A linear-combination certificate check to the degree-13 extension field
     $\mathbb{F}_{8191^{13}}$ ($|\mathbb{K}| = 8191^{13} \approx 2^{169}$, replacing $\GF(8191^3)$'s $2^{-30}$ and the
     base-field $1/(p-1) \approx 2^{-13}$ certificate error!), backed by pre-committed degree-$f$ preprocessing beacon
     coins (`11` sharings opened post-cutoff so no $f$-coalition can bias or grind the challenge).
2. **Inside-MPC Multi-Unit Telescoped Clamp (`research/function-release-rs/src/turning.rs`, `Function_Release_Clamp.thy`):**
   - Explain the sandwich leak found by cold audit on old Mode B: returning raw un-clamped residual turns
     $\mathit{rem}_o$ let two colluding orders flanking a victim at $\ps$ read the victim's exact multi-unit size even
     when the second order received 0 units ($\mathit{rem} = 0$ vs. $\mathit{rem} = -1$).
   - Present the inside-MPC block-search clamp (`turning.rs`, $\sqrt{B}$ blocks over the non-increasing residual
     sequence, costing only ~130 B/order/validator for units and reducing certified Mode A from 1,763 kB to **561.4 kB**
     vs. 539.7 kB uncertified at $n=100, B=1{,}000, \text{fan}=2$), so every trader learns *only its own clamped fill*
     $x_o = \min(\max(\mathit{rem}_o, 0), q_o)$ in both modes (`view_around_a_victim_depends_only_on_its_own_fills`).
   - Cite the new machine-checked Isabelle theory `function_release/Function_Release_Clamp.thy` (`07d9fde`, `40471e8`):
     `fills_telescoped`, `nothing_left_at_equilibrium`, and `falling.clip` (zero `sorry`, one checked interpretation).
3. **Coupled Conversion Books & Unimodular Demand Boundary (`docs/horizon/02-multigood-clearing.md`, `research/function-release-rs/src/goods.rs`):**
   - Intuition before formalism (tropical geometry / Baldwin–Klemperer): a multi-good bid draws tropical indifference
     walls in price space whose normals are integer demand-change vectors $D$. At wall crossings, aggregate demand is a
     Minkowski-sum zonotope spanned by those normals; whole-unit equilibrium is guaranteed for all supplies iff $D$ is
     **unimodular** ($\det = \pm 1$). Show the 4-line determinant-2 counterexample (`YES`/`NO` either-or $(1,-1)$ +
     complete-set merge $(1,1)$ has $\det = 2$ and zero integer equilibria!), and state the maximal unimodular interval
     language (single claims, consecutive interval baskets, complete set).
   - Present the implemented & tested coupled-book protocol (`src/goods.rs`, `Config::coupling`, verified across 120
     random multi-good books against a brute-force solver and exact view classes `coupled_view_depends_only_on_the_outputs`):
     $K$ single-good books coupled by complete-set mint/merge at price `set` (with explicit free disposal at price 0,
     `Lemma 15`). Multi-way search over $y^* \in [-U, U]$ opens only bits $[y < y^*]$, counts each book's counterfactual
     base price `lo_i(y)` *under shares* via `turning.rs` (never opening counterfactual prices!), raises prices via the
     telescoped clamp in $K-1$ hidden comparisons, and clears $K = 8$ goods, $T = 256$ levels, $1{,}000$ orders in
     **7.1 MB (96 rounds, fan 1)** or **9.5 MB (64 rounds, fan 2)** per validator at $n = 100$. Summarize capacity-limited
     tree links (energy/zone networks, +10% of a 1-good batch per link) and 2-good either-or gadgets.
4. **Shielded Pool Settlement & SemVM Legendre–Fenchel Certificates (`docs/clearing-settlement.md` `066321b`, `ideal-l1.md` §4):**
   - Present `F_settle` over typed `Pool5` JoinSplit notes (`note5Commit`, `app_tag` binding market, batch, order, pad
     $\kappa$, holder key, payout salts), `BIND` ($2f+1$ validator leaf confirmations pinning the two answer polynomials),
     `SETTLE` (converting worst-case deposit into money + goods notes via $\delta_o = x_o - \varsigma_o q_o$ with
     $\sum_o \delta_o = 0$), and note-read `REFUND` + explicit live-deposit result lists—documenting how the three
     audit-repaired invariants eliminate value-minting refunds, deposit squatting, and empty-root freezes, and stating
     the exact $f$-threshold solvency boundary.
   - Present the **SemVM Legendre–Fenchel equilibrium certificate** architecture (`ideal-l1.md` §4): competitive
     equilibrium is locally verifiable by convex/tropical duality—if each trader (or validator book over committed
     shares) proves in a hiding SemVM turn that fill $x_o \in \arg\max_x (v_o(x) - \langle \ps, x\rangle)$ and the batch
     turn verifies $\sum_o x_o = S + y^* \mathbf{1}$ (`VaultSafe` conservation floor), the committee is no longer trusted
     for price correctness, leaving only privacy trust and characterizing the non-prover void/griefing trade-off.

### 3.3 Section-by-Section Outline (Flagship V)
- **§1 Introduction:** Alice & Bob two-auction running example; why publishing curves leaks the book; why crossing
  priority must be side-aware; roadmap from 1-good price discovery to unimodular multi-good coupling and shielded
  settlement.
- **§2 Single-Good Format, Maximal-Volume Crossing & What an Exact Price Reveals:** Positive-dot encoding, side-aware
  priority, exact characterization of information leaked by $\ps$ alone.
- **§3 Leak-Free Bisection / $2^s$-Way Search & Inside-MPC Fill Clamping:** Digit-table cyclic range comparisons,
  telescoped block-search clamp (`turning.rs`) closing the multi-unit sandwich leak, $\mathbb{F}_{8191^{13}}$ validity
  and Mode-A certificate checks, and shared-coin beacon.
- **§4 Coupled Conversion Books & the Unimodular Demand Boundary:** Tropical walls, determinant-2 failure (`YES`/`NO` +
  complete set), maximal unimodular interval baskets, and the leak-free $y^*$-search + hidden base-price counting
  protocol (`goods.rs`), with extension to tree-coupled transmission links.
- **§5 Shielded Pool Settlement & Duality Certificates:** Typed JoinSplit deposits (`BIND`/`SETTLE`/`REFUND`), the
  three conservation/liveness invariants, and SemVM Legendre–Fenchel equilibrium certificates.
- **§6 Formal Results:** Isabelle/CryptHOL theorems (`Function_Release` + `Function_Release_Clamp.thy`:
  `fills_telescoped`, `nothing_left_at_equilibrium`, `falling.clip`, plus the exact restatement plan for `rfill`/`sfill`
  conformance) and paper theorems (`Lemma 15` coupled books, `F_settle` conservation up to $f$).
- **§7 Measured Costs & Related Work:** 1-good and 8-good tables (`traffic.out`, `coupled.out`), mutation kill counts
  (66/68 killed, 2 documented redundant guards), comparison with Budish–Cramton–Shim, Baldwin–Klemperer, and MPC dark
  pools.
- **§8 Limitations, Reproducibility & Disclosure.**

---

## 4. Flagship VI (`pqois`) — Closed-Epoch Atomic Commit & 15-Layer Block Shuffling for Proof-Checked Ledgers

### 4.1 Scope & Title Options
- **Unifies:** `pqois/papers/atomic-commit` (*Who Must Be Safe for an Atomic Step?*), `pqtr/papers/shuffle`
  (*Shuffling Shamir Shares with Public Matchings*), `pqois/docs/design/ideal-l1.md`, `pqtr/docs/horizon/03-pqois-layer.md`,
  and `pqtr/docs/horizon/05-block-shuffle.md`.
- **Why they form one landmark systems-and-cryptography flagship:** `ideal-l1.md` reveals the exact architectural
  duality uniting `SemVM`, `pqois`, and `pqtr/papers/shuffle`:
  1. **Positives move into recursive proofs (`SemVM` + `.zolean` kernel floors):** execution validity, user signatures,
     conservation (`fractal_conservation_all_depths`), circuit upgrades (`NextSizeUpgrade`), and foreign-chain receipts
     are $\exists$-statements proved in ~100 kB / 7 ms verification, turning every proved ledger ("cell") into a
     single-writer object from below.
  2. **Negatives stay with counted witnesses (`pqois` authorities + closed-epoch atomic commit):** uniqueness of one
     digest per tag (`RATIFY`), deadline/absence certification (`lane`), handover finality, and cross-root atomic commit
     ("the conflicting outcome was certified nowhere") require quorum intersection over every counted witness—implemented
     with WOTS+C durable-puncture one-time votes (`Rule P`) and closed epochs (`Lemma 1`), which discharge `(S2)` from
     `(S1)` and eliminate the handover-fork lockup (`fork_blocks`) via the **convicted-arbiter rule** (`Theorem 1`).
  3. **Metadata unlinkability requires an accountable committee shuffle (`pq-shuffle`):** hiding SemVM proofs conceal
     transaction *content*, leaving *who submitted* visible at the seal; a 15-layer $B = 16$ (or 29-layer $B = 4$
     affine) block-permutation shuffle with optimistic Reed–Solomon reconstruction and accountable carrier/dealer
     eviction breaks sender-to-submission linkability in 51 online message steps without erasures.
- **Title option A (Consolidated Flagship):** *Closed-Epoch Atomic Commit and 15-Layer Block Shuffling for
  Proof-Checked Ledgers*
- **Title option B (Retaining Ember's lead title, expanded subtitle):** *Who Must Be Safe for an Atomic Step?
  Positives vs. Negatives Under Proof-Checked Ledgers, Closed-Epoch Atomic Commit, and 15-Layer Block Shuffling*

### 4.2 Mandatory Technical Upgrades to Integrate
1. **SemVM Positivity vs. Witness Negativity (`pqois/docs/design/ideal-l1.md` §§1–3):**
   - Derive the four-operation authority (`seal`, `cut`/custody, `lane`, `release`) by subtracting $\exists$-statements
     (`TurnSys` total-step folds, `VaultSafe`/`VaultLive` port floors, `.zolean` kernel-verified upgrades, lifted
     Solana/EVM foreign-chain receipts) from full ledger requirements.
   - Show why consistent broadcast (`RATIFY`) is the common hot path for designated-writer cells, while consensus views
     run only on the exception path (replacing a wedged/silent writer, expiring a deadline, or coordinating cross-root
     atomic commit), and why forced inclusion turns censorship (a negative) into a proved positive ("this turn consumed
     every request in the witness-signed cut").
   - Enshrine the triad: *proof in place of trust for what happened; evidence in place of stake for what was signed;
     choice in place of both for what is held.*
2. **WOTS+C Durable-Puncture Votes (`Rule P`), Closed Epochs & Lockup-Free Atomic Commit (`03-pqois-layer.md`):**
   - Present `Rule P` (`pqtr_core::durable::Durable` + `crates/pqtr-sched/src/{master.rs,ots.rs}`, verified across 7
     kill-points in `a_restart_at_any_point_never_uses_a_position_twice`): puncturing the GGM vote leaf to durable
     storage *before* signing and sending unifies the vote record with signing capability, turning a lost record from a
     Byzantine double-sign into a crash fault ($n \ge 3f + 2c + 1$), cutting hot-path traffic to 44.4 kB/slot at $n=31$
     (42% of MAC+ML-DSA), and exposing $2q - n$ double-signers on any hot-path fork. Pair with sparse per-epoch
     ML-DSA-65 `CUT` keys aggregated across 100 instances into one 111.6 kB transparent Dovetail lattice proof.
   - Prove **`Lemma 1` (Closed Epoch):** if at most $b \le \kappa + q - n - 1$ members were corrupt up to the handover
     certificate of epoch $e$, then because at least $q - b$ honest handover signers durably erased epoch $e$ before
     releasing their boundary signature, at most $n - (q - b) \le \kappa - 1$ keys of epoch $e$ ever exist—even if all
     $n - q$ crashed/unsigning honest members are corrupted years later! Thus `(S2)` follows unconditionally from `(S1)`
     without stake or trusting periods.
   - Prove **`Theorem 1` & `Proposition 3` (Convicted-Arbiter Rule Eliminates Handover-Fork Lockups):** under closed
     epochs, any transferable conviction (conflicting digests, double handover, post-handover continuation, or dual
     outcome) proves the arbiter was unsafe *while active*. Treating a convicted arbiter as having certified both
     outcomes preserves 1-safe-arbiter agreement (`theorem_3_agreement`) while guaranteeing termination whenever every
     arbiter either answers or is convicted (`termination_if_arbiters_answer`), eliminating `fork_blocks` across all
     achievable $(m, l, s)$ trade-off points ($l > m/2$, $s \ge 2(m-l)+1$).
3. **15-Layer $B = 16$ (and 29-Layer $B = 4$) Block Shuffles with Accountable Eviction (`05-block-shuffle.md`, `research/pq-shuffle/PROOF.md` §10, `research/pq-shuffle-rs`):**
   - Intuition before formalism: replacing pairwise switches ($B = 2$, erasing 1 bit/item/layer, 61 layers, 189 steps)
     by uniform secret block permutations on public random partitions ($H_B = S_B^m \le S_M$, erasing $\log_2 B$
     bits/item/layer) replaces the Kostka multiplicity $K_{\lambda,(2^{M/2})}/f_\lambda$ in Schur-averaged $\chi^2$
     Fourier analysis by $K_{\lambda,(B^m)}/f_\lambda$. Pair correlations decay by
     $\frac{m(m-1)}{M(M-3)} \approx \frac{1}{B^2}$ (**8.0 bits/layer** at $B = 16$, better than $1/\binom{B}{2} = 6.9$
     bits!), Preceded by one radix-$B$ butterfly pass (`pass3.py` exact 3-item kernel `Lemma B10`).
   - Present the exact integer-verified layer counts at $M = 4{,}096$ (`block_bound.py`, `4801bbe`) for conditioned
     expected distance $\mathbf{E}_\tau \mathrm{TV}(P_\tau, U) \le 2^{-40}$:
     - **$B = 16$ (Fisher–Yates shared-coin sampler):** **15 layers** (3 radix-16 + 12 random partitions), **51 online
       message steps** (down from 189, $3.7\times$ fewer rounds!), ~22.9 MB/validator at $n=100$ (565 MB vs. 1,182 MB
       for 1,500 B cells).
     - **$B = 4$ (constant-depth affine $S_4 \cong \mathrm{AGL}(2, \GF(2))$ sampler, built & tested in `c13b543` /
       `4801bbe`):** **29 layers** (6 radix-4 + 23 random partitions), **93 online steps**, ~22.3 MB/validator, 6 coins
       and 6 bit-products per block at constant preprocessing depth.
   - Detail optimistic systematic Reed–Solomon reconstruction (opening $(B-1)\ell$ masked differences per block, sending
     parity symbols only on fallback), online adaptive security *without erasures* (ideal preprocessing), and
     accountable dealer/carrier eviction on preprocessing or opening faults.

### 4.3 Section-by-Section Outline (Flagship VI)
- **§1 Introduction:** Alice (31-validator cell) and Bo (100-validator cell) exchanging assets privately; what SemVM
  validity proofs settle (positives) vs. what requires counted witnesses (negatives and secrets).
- **§2 Cells, Heads & Authorities Under a General Proving Machine:** `TurnSys`, `.zolean` `VaultFloor` upgrades,
  `RATIFY` consistent broadcast vs. exception-path consensus, forced-inclusion cuts, and port floors.
- **§3 Durable-Puncture One-Time Votes & Closed Epochs:** WOTS+C vote trees (`Rule P`), crash vs. Byzantine fault
  accounting at $n \ge 3f + 2c + 1$, sparse Dovetail `CUT` aggregation (111.6 kB for 100 instances), and proofs of
  `Lemma 1` (closed epoch) and `Lemma 2` (closed height).
- **§4 Lockup-Free Atomic Commit Across Roots:** Arbiter chains and $(m, l, s)$ trade-off lower/upper bounds; why
  handover forks previously caused permanent lockup (`fork_blocks`); the convicted-arbiter rule and proof of
  `Theorem 1` & `Proposition 3`.
- **§5 15-Layer Block-Permutation Shuffling for Submission Unlinkability:** Fourier identity over Young subgroups
  $S_B^m$, Kostka decay `Lemmas B1–B10`, `Theorem B2` (29 layers at $B=4$, 15 layers at $B=16$), masked block opening
  $P(X+R) - PR$, constant-depth $\mathrm{AGL}(2,\GF(2))$ and Fisher–Yates samplers, optimistic RS reconstruction, and
  accountable eviction.
- **§6 Formal Results:** Machine-checked Isabelle/HOL theorems (`Atomic_Commit` session: agreement, validity,
  accountability, $(m,l,s)$ trade-off lower bound & tightness, plus mechanization spec for `Lemma 1` / `Theorem 1`
  availability lemma `Lemma 3`) and paper theorems (`PROOF.md` §§1–10 for `pq-shuffle`: `Theorem B1`, `Theorem B2`,
  `Theorem 3'` online adaptive security without erasures).
- **§7 Evaluation & Related Work:** Vote/aggregation bandwidth, atomic-commit explicit-state model verification across
  all $(m \le 3)$ rows (`03-layer-rulew.out`), shuffle layer/byte/step measurements (`pq-shuffle-rs`), and positioning
  against IBC, Civit et al., Orcaella, Alpenglow, AsynchroMix, and RPM (`2022/1037`).
- **§8 Limitations, Reproducibility & Disclosure.**

---

## 5. Mechanical Execution Checklist for Flagships III–VI

When executing each merge/upgrade pass:
1. **Archive snapshot first:** Copy the current `main.tex` into `old/main-2026-12-23-pre-consolidation.tex` before
   rewriting, and update `scripts/archive/papers.json` only after the consolidated `main.pdf` builds cleanly and
   `DEPOSIT.md` matches `deposit.py` checks (`Title`, `Series and version` matching `\bv(\d+\.\d+\.\d+)\b`, `Abstract`,
   `Keywords`, `Contents of the archive`).
2. **Enforce `papers/STYLE.md` & IACR compliance:**
   - First-page contact (`ember@ember.software` $\cdot$ `ORCID 0009-0002-3750-9516`) and visible header designation
     (`IACR AI Policy: Predominantly AI-generated work`), zero workshop series branding.
   - *Intuition Before Formalism* paragraph (2–3 crisp geometric/algebraic/systems sentences) ahead of every major
     protocol guard, reduction, or impossibility bound.
   - One running example per flagship, exact units on every number, and zero undefined citations, overfull `\hbox`es, or
     LaTeX warnings.
3. **Isabelle & Rust sync checks:**
   - Flagship III: verify `Late_Check.thy` + `Theorem 2` assembled-blind lemma and `AnchorEntry` byte counts against
     `crates/pqtr-mpc/src/{protocol.rs,anchor.rs}` and `crates/pqtr-tske/src/{dkg.rs,roundkey.rs}`.
   - Flagship IV: verify `Lock` fields against `pqtr_core::durable::Durable` in `crates/pqtr-c1` and `Theorem OM`
     numbers against `docs/c1/v2/one-message/params.out`.
   - Flagship V: wire `function_release/Function_Release_Clamp.thy` into `isabelle/ROOT` and align `coupled.out` /
     `traffic.out` tables.
   - Flagship VI: verify `crates/pqtr-sched/tests/votes.rs` kill-harness numbers and `research/pq-shuffle/block_bound-exact3.out`
     integer layer counts (29 layers at $B=4$, 15 layers at $B=16$ for $M = 4{,}096$).
