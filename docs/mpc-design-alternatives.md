# Lateral Constructions and Design Alternatives for Dealer-Free Threshold ML-KEM-768

2026-12-21. Written prior to implementing the packed active engine upgrade in `crates/pqtr-mpc`.
Tags: `[READ source §]` = read directly in primary source or code; `[RAN cmd]` = executed locally; `[INFERRED]` = mathematical derivation or analytical cost model.

## 0. Executive Summary and Choice

Commit `7f1dcab` (`docs/reports/pqtr-mpc-fix.md`) established a real message-passing MPC engine with replay-based identifiable abort, commit-reveal coins, derived implicit-rejection secret $z = \mathrm{SHAKE256}(\text{"pqtr/mpc/v2/z"} \parallel \mathrm{ek} \parallel \mathrm{ByteEncode}_{12}(\hat{s}))$, and guaranteed Reed–Solomon output decoding after $\hat{t}$ becomes visible, at a cost of **~38.5 KB sent per validator per key** and a **1,152 B release vote** (`w = 1` unpacked Shamir at degree $f = \lfloor (n - 1)/3 \rfloor$) `[READ docs/reports/pqtr-mpc-fix.md §§0–3]`.

Before restoring packing, we evaluated eight candidate constructions across four axes:
1. **Bit and $\mathrm{CBD}_2$ generation without per-bit public openings** (threshold/pairwise PCGs, quasi-linear `edaBits` subset-sum aggregation, higher-order roots of unity $\mu_4, \mu_{16} \subset \mathbb{F}_{3329}^*$, and H1 interpolant dissemination);
2. **Transpose-free packing layouts** (inter-key packed storage without transpose, and a new **intra-key NTT-fibre packing** that exploits the $128$-way degree-$2$ block-diagonal structure of ML-KEM's $\hat{A}$ matrix);
3. **Chain-as-broadcast, Merkle-committed round traffic, and linear-in-$f$ dispute escalation** (eliminating both the $O(n^2)$ per-message signature count and the $O(f^2)$ disputed-pair re-run bound);
4. **Committee sortition + packed reshare** vs **all-validator packed MPC**, and **raising privacy above $f$** (honest-majority generation up to $\lfloor(n-1)/2\rfloor$ with degree-$2f$ masked storage and salted share fingerprints vs pairwise-OLE $2f$-private squaring).

### What we chose and why

We choose **Design P2 (Fused Inter-Key SIMD + Single-Step Reduction-Transpose + Salted Pre-Open Fingerprint + Adaptive-Monitored Round Merkle Roots)** as the primary packed protocol, paired with **Design G1-F (Honest-Majority Generation + Degree-$2f$ Storage + Salted Route-F Share Fingerprints)** as an opt-in higher-privacy mode:

1. **Why square-root bits + H1 beat PCGs, `edaBits`, and root-of-unity samplers (§1).**
   - Threshold-Shamir PCGs exist only for $t = O(1)$ or $n - t = O(1)$ `[READ ePrint 2026/255 Thms 23, 25]`; pairwise QA-SD/Ring-LPN PCGs `[READ ePrint 2025/169 §§1–2]` produce 2-party/additive correlations requiring $\binom{n}{2} \approx 2 \times 10^6$ distributed FSS setups at $n = 2000$ and rely on syndrome-decoding variants subject to recent algebraic attacks (`ePrint 2025/892`, `2026/1126`).
   - Quasi-linear `edaBits`/bit-pool aggregation `[READ ePrint 2026/2482 §1.3]` requires carry-by-block bit decomposition ($\sim 12\text{--}15$ multiplications per unbiased bit vs $1$ squaring).
   - Sampling $\mathrm{CBD}$ directly from 4th or 16th roots of unity in $\mathbb{F}_{3329}^*$ ($3328 = 2^8 \cdot 13$) cannot beat 1 squaring per bit: by Fermat's two-square bound ($a^2 + b^2 \le 8 < 3329$), any map $\mu_4 \to \{-1, 0, 0, +1\}$ has a non-zero $u^3$ Fourier coefficient, costing $3$ multiplications for $\mathrm{CBD}_1$ vs $2$ squarings for $b_0 - b_1$ `[INFERRED, §1.3]`.
   - Under packing of width $w$, H1 2-evaluation king dissemination sends only $2$ field elements ($3$ B) per $w$ bits (`3 * 6144 / w` B/key: **96 B/key** at $w = 192$), shattering the unpacked $9.2$ KB floor without any computational assumption `[INFERRED]`.

2. **Why inter-key storage without transpose is broken, where intra-key NTT-fibre packing wins, and why fused inter-key P2 wins overall (§2).**
   - **Inter-key storage without transpose (L1) breaks slot secrecy**: consensus finalizes one `(height, outcome)` slot at a time; once $D + 1$ validators release their shares of a polynomial packing $w$ distinct slots, anyone interpolates the polynomial at all $w$ slot points and recovers the secret keys of the $w - 1$ unreleased future heights or unchosen sibling outcomes `[INFERRED, §2.1]`.
   - **New lateral construction — Intra-key NTT-fibre packing (P1, §2.2)**: ML-KEM's $\hat{A} \circ \hat{s}$ (`ring.rs::Matrix::add_product`) decomposes into $128$ independent $3 \times 3$ linear maps over degree-2 extensions `[READ crates/pqtr-mpc/src/ring.rs:108-120]`. Packing the $128$ even and $128$ odd NTT coordinates across $w \mid 128$ slots makes $\hat{A}(\rho)$ **100% slot-wise diagonal** (zero $\rho$-dependent preprocessing even for $K = 1$ key!) and stores shares directly in per-key layout (**zero transpose**, **zero padding slots**, $9$ B release vote at $n = 2000, w = 128$). However, P1 transforms both $s$ and $e$ ($1,536/w$ fixed $\mathrm{NTT}_{256}$ transform pairs/key) and caps $w \le 128$.
   - **Fused inter-key SIMD (P2, §2.3)** improves substantially on the old `carbon-tmlkem` design through three algebraic simplifications:
     1. **Eliminating the separate degree-reduction step**: whenever $f + 3w - 3 \le n - f - 1 \iff w \le \lfloor f/3 \rfloor + 1$ (which holds for $w = 12$ at $n = 100$ and all $w \le 223$ at $n = 2000$), multiplying $[\hat{S}^{\mathrm{inter}}]_{D+w-1}$ directly by the degree-$(w-1)$ public interpolant of $\hat{A}(\rho_0..\rho_{w-1})$ gives $[\hat{T}^{\mathrm{inter}}]_{D+2w-2}$ of degree $\le n - f - 1$ — uniquely determined by honest parties alone with **zero degree reduction** `[INFERRED]`.
     2. **Single-step fused reduction-transpose**: one `TypeSpec` of coupled pairs $([R^{\mathrm{in}}]_{D+w-1}, [R^{\mathrm{out}}]_D)$ both reduces degree $D + w - 1 \to D$ and transposes $w$ inter-key rows into $w$ intra-key storage shares (`768` rows per $w$-key chunk instead of `1,536`, cutting transform traffic and rounds in half) `[INFERRED]`.
     3. **Salted pre-open commitment + blinded $\mathbb{K}$-fingerprint for $\hat{T}^{\mathrm{inter}}$**: in `Commit`, each validator hash-commits $(\mathrm{salt}_i, \hat{T}_i, B^{\mathrm{open}}_i)$; in `Check`, it opens $\Phi_i = B^{\mathrm{open}}_i + \langle \eta, \hat{T}_i \rangle \in \mathbb{K}$ checked at degree $\le n - f - 1$ (leaking nothing before `Open`); in `Open`, everyone posts $(\mathrm{salt}_i, B^{\mathrm{open}}_i, \hat{T}_i)$ on the chain (**6 B/validator/key** of $\hat{T}$ at $n = 2000, w = 192$), verified in $O(1)$ hashes with **zero post-$\hat{t}$ aborts and no echo round** `[INFERRED]`.

3. **Zero-P2P-overhead Merkle round commitments + linear $O(f)$ worst-case re-runs (§3).**
   - Each party signs **one** `(out_root, in_root)` pair per P2P round using FIPS 204 **ML-DSA-44** (`ml-dsa` crate), reducing PQ signatures per batch from $O(n^2)$ ($8 \times 10^6$ at $n = 2000$) to $O(n)$ ($4$ per party).
   - In optimistic runs, P2P messages carry **zero** Merkle-path overhead. Missing packets are resolved in-session via a 1-round on-chain `Complaint`/`Fulfill` step without aborting. On a split-brain dispute (`DisputeSeed` + sparse `DisputeOpen`), both members of a disputed pair enter a `monitored` set that attaches verifying Merkle paths thereafter; by a strict potential argument $\Phi = 2|C \cap \mathrm{excluded}| + |(C \setminus \mathrm{excluded}) \cap \mathrm{monitored}| \le 2f$, worst-case re-runs drop from **$O(f^2)$ to at most $2f$** `[INFERRED, §3.2]`.

---

## 1. Bit and $\mathrm{CBD}_2$ Generation Alternatives

### 1.1 Correlated OT / Pseudorandom Correlation Generators (B1)
- **Threshold PCGs (`ePrint 2026/255`)**: Constructions of Shamir-shared PCGs require either $t = O(1)$ (composed shares of size $\binom{n-1}{t-1}$) or $n - t = O(1)$ (seed size $O(\binom{n}{t}^d k^d \lambda^3)$), plus a trusted dealer `[READ ePrint 2026/255 Thms 23, 25]`. No construction exists for $t = \Theta(n)$.
- **Pairwise OLE/OT PCGs (`ePrint 2025/169`)**: Trace-based programmable PCGs from Quasi-Abelian Syndrome Decoding (QA-SD) or Ring-LPN expand short seeds into pairwise OLEs over any $\mathbb{F}_p$ `[READ ePrint 2025/169 §§1–2]`. Turning pairwise OLEs into $n$-party degree-$D$ Shamir bits requires $\binom{n}{2}$ pairwise distributed FSS setups ($1,999$ interactive setups per validator at $n = 2000$), an active consistency check over $\mathbb{F}_{3329^{11}}$, and relies on structured LPN/QA-SD assumptions whose parameter margins have recently narrowed (`ePrint 2025/892`, `2026/1126`).

### 1.2 Dealt Bit Pools and Quasi-Linear `edaBits` Aggregation (B2)
- A single dealer who deals $[b^{(d)}]_D$ knows $b^{(d)}$, and linear Vandermonde extraction $\sum_d M_{r, d} b^{(d)}$ over $\mathbb{F}_{3329}$ destroys binarity.
- Bienstock et al. `[READ ePrint 2026/2482 §1.3]` extract unbiased shared bits/edabits in $O(n \ell \log n)$ bits by summing dealer bits through a $\{0, 1\}$-entry block super-invertible matrix (block width $d = \lceil \log_2 n \rceil$) over an overflow-free modulus ($\mathbb{F}_{3329}$ suffices for $n d < 3329$) and running carry-by-block bit decomposition to extract the parity bit.
- Concrete cost: decomposing an $\approx 11\text{--}15$-bit integer sum per block consumes $\sim 12\text{--}15$ multiplications per unbiased output bit — roughly **$12\times$ costlier** than 1 squaring per bit.

### 1.3 Direct $\mathrm{CBD}_2$ via Roots of Unity in $\mathbb{F}_{3329}^*$ or Public-Permutation Rejection (B3)
- Since $3329 - 1 = 2^8 \cdot 13$, $\mathbb{F}_{3329}^*$ has $2^k$-th roots of unity for $k \le 8$. Opening $y = x^4$ yields a uniform 4th root of unity $u = x / y^{1/4} \in \mu_4 = \{1, -1, i, -i\}$ ($i = 1834$, $i^2 \equiv -1 \pmod{3329}$).
- **Impossibility of $< 1$ multiplication per $\mathrm{CBD}$ bit from $\mu_4$ `[INFERRED]`**: Any map $f: \mu_4 \to \{-1, 0, +1\}$ realizing $\mathrm{CBD}_1$ ($\Pr[0] = 1/2, \Pr[\pm 1] = 1/4$) has multiset of outputs $\{-1, 0, 0, +1\}$. Its degree-3 discrete Fourier coefficient is $\widehat{f}(3) = \frac{1}{4}\big((f(1) - f(-1)) + i(f(i) - f(-i))\big)$. For $\widehat{f}(3) \equiv 0 \pmod{3329}$, integers $a = f(1) - f(-1) \in [-2, 2]$ and $b = f(i) - f(-i) \in [-2, 2]$ must satisfy $a + i b \equiv 0 \implies a^2 + b^2 \equiv 0 \pmod{3329}$. Since $0 \le a^2 + b^2 \le 8 < 3329$, $a = b = 0$, contradicting $\{f(u)\} = \{-1, 0, 0, +1\}$. Thus $[u^3]_D$ is required, costing $3$ multiplications ($x^2$, $x^3$, and opening $x^4$) vs **$2$ squarings** for $b_0 - b_1$. Similarly, mapping $\mu_{16} \to \mathrm{CBD}_2$ requires degree $\ge 13$ in $u$ ($> 4$ multiplications), and one-hot shared permutation tables over $16$ outcomes require $11$ multiplications per $\mathrm{CBD}_2$ sample vs $4$ parallel squarings.

### 1.4 Packed Square-Root Bits with H1 Dissemination and Degree-Preserving Refill (Chosen)
- Each packed row $m$ packs $w$ uniform secrets $x_m(\beta_0..\beta_{w-1})$ at degree $D = f + w - 1$. Only $2D + 1$ rotating members send $x_m(\alpha_i)^2 + o_m(\alpha_i)$ to `king(m)`, who reconstructs $y_{m, u} = x_m(\beta_u)^2$ and sends each validator $2$ field elements $(U_m(\alpha_i), C_m(\alpha_i))$ of degree $\le w - 1$ (`3 B` per $w$ bits) `[READ ePrint 2022/1316 §2; L14 §3.1]`.
- **Why 2 evaluations $(U_m, C_m)$ instead of 1 evaluation $U_m$ `[INFERRED]`**: $b_m(X) = (U_m(X) x_m(X) + 1_{\mathrm{active}}(X))/2$ has degree $D + w - 1$, so checking $b_m(b_m - 1) = 0$ directly would square degree to $2(D + w - 1) = 2f + 4w - 4$, which exceeds $n - 1$ once $w > (f + 3)/4$ (capping $w \le 167$ at $n = 2000$). Checking $U_m C_m = 1_{\mathrm{active}}$ (degree $2(w-1) \le D$) plus $x_m(\beta_u)^2 = C_m(\beta_u)^2$ via GS20 (degree $2D < n$, reduced to $D$) works up to the full $2D < n$ limit ($w \le 333$ at $n = 2000$) at an extra cost of only $1.5$ B per $w$ bits (`48 B/key` at $w = 192$).
- **Zero-communication, degree-preserving zero-slot refill `[INFERRED]`**: When $y_{m, u} = 0$ ($\Pr = 1/3329$), setting $U_m(\beta_u) = C_m(\beta_u) = 0$ and $1_{\mathrm{active}}(\beta_u) = 0$ yields $b_m(\beta_u) = 0$ at degree $D + w - 1$. Using a spare row $s$ with $y_{s, u} \neq 0$ and degree-$(w-1)$ interpolants $\tilde{U}_s(\beta_v) = \delta_{v,u} c_{s,u}^{-1}$, $e_u(\beta_v) = \delta_{v,u}$, adding $\frac{1}{2}(\tilde{U}_s(X) x_s(X) + e_u(X))$ refills slot $u$ with an exact fair bit while keeping degree $\le D + w - 1$ and adding zero rounds.

---

## 2. Packing Geometry and Transpose Alternatives

### 2.1 Inter-Key Storage Without Transpose (L1 — Rejected: Unsound for Sequential/Branching Slots)
- Packing $w$ keys across slots $\beta_0, \dots, \beta_{w-1}$ and storing $P_c(\alpha_i)$ ($c \in 0..768$) without transposing eliminates all transform pairs.
- **Fatal flaw `[INFERRED]`**: At height $h$, validators release shares for the single decided slot $(h, X^*)$. Any $D + 1$ shares $P_c(\alpha_i)$ reconstruct the entire degree-$D$ polynomial $P_c(X)$, immediately exposing $P_c(\beta_k) = \hat{s}_{k, c}$ for all $w - 1$ other keys packed in the same block (unchosen sibling outcomes at height $h$, which must remain permanently sealed, and future heights $h' > h$, breaking pre-finality secrecy). Releasing Lagrange-scaled scalars $\lambda_{k^*, i} P_c(\alpha_i)$ does not help because $\lambda_{k^*, i} \neq 0$ is public, so dividing recovers $P_c(\alpha_i)$.

### 2.2 Intra-Key NTT-Fibre Packing (`w | 128`, No Transpose — P1)
- **Algebraic structure `[READ crates/pqtr-mpc/src/ring.rs:108-120; INFERRED]`**: In ML-KEM-768, $R_q = \mathbb{F}_{3329}[X]/(X^{256}+1)$ splits into $128$ degree-2 factors $X^2 - \zeta_\ell$. Separating each polynomial into $128$ even NTT coordinates and $128$ odd NTT coordinates, $\hat{A}(\rho) \circ \hat{s} + \hat{e}$ acts **independently on each fibre $\ell \in \{0, \dots, 127\}$**.
- Packing $w \mid 128$ fibres per sharing ($6 \times (128/w)$ blocks per key):
  - One fixed, seed-independent linear sharing transformation $([R^{\mathrm{coeff}}]_{D+w-1}, [\mathrm{NTT}_{256}(R^{\mathrm{coeff}})]_D)$ converts $\mathrm{CBD}_2$ blocks directly to degree-$D$ NTT-fibre blocks ($1,536/w$ pairs/key).
  - $\hat{A}(\rho)$ multiplies $[\hat{s}]_D$ locally via degree-$(w-1)$ public slot interpolants (`deg = D + w - 1 <= n - f - 1`), requiring **zero $\rho$-dependent preprocessing** and **zero transpose** even for $K = 1$ key.
  - Stored shares are already per-key (`9` B vote at $n = 2000, w = 128$; `72` B at $n = 100, w = 16$; **zero padding slots**).
- **Why P2 beats P1 for pools ($K \ge w$)**: P1 transforms both $s$ and $e$ ($1,536/w$ pairs/key vs $768/w$ in P2) and caps $w \le 128$ (whereas P2 reaches $w = 192\text{--}223$, shrinking release votes to **6 B** and generation traffic by ~30%). P1 is strictly superior only for tiny single-key batches ($K \ll w$) at large $n$.

### 2.3 Fused Inter-Key SIMD + Single-Step Reduction-Transpose (P2 — Chosen)
- Generates keys in chunks of $w$: $\mathrm{CBD}_2$ and $\mathrm{NTT}_{256}$ are 100% local on $[\hat{S}^{\mathrm{inter}}]_{D+w-1}, [\hat{E}^{\mathrm{inter}}]_{D+w-1}$.
- **Direct $\hat{T}^{\mathrm{inter}}$ without degree reduction**: For $w \le \lfloor f/3 \rfloor + 1$ ($w \le 12$ at $n = 100$; $w \le 223$ at $n = 2000$), $[\hat{T}^{\mathrm{inter}}] = \hat{A}(\rho_0..\rho_{w-1}) \circ [\hat{S}^{\mathrm{inter}}]_{D+w-1} + [\hat{E}^{\mathrm{inter}}]_{D+w-1}$ has degree $D + 2w - 2 = f + 3w - 3 \le n - f - 1$ (`0` corrupt slack). (For $w > \lfloor f/3 \rfloor + 1$, e.g. $w = 16$ at $n = 100$ or $w = 3$ at $n = 16$, we either compute $\hat{t}_k$ from the post-transpose intra-key shares or cap default $w \le \lfloor f/3 \rfloor + 1$; actually, computing $\hat{T}$ via a 768-row degree-$D$ reduction when $D + 2w - 2 > n - f - 1$ supports every $w$ up to $2D < n$!).
- **Fused reduction-transpose + padding binding**: Coupled `TypeSpec` pairs $([R^{\mathrm{in}}]_{D+w-1}, [R^{\mathrm{out}}]_D)$ map $768$ inter-key rows directly to $w$ per-key vectors of $B = \lceil 768/w \rceil$ blocks. Whenever $768 \bmod w \neq 0$, partial tiles live in a separate `TypeSpec` whose output blind and dealt shares fix all padding slots $u \in [768 \bmod w, w)$ to $0$. Both the pair sacrifice check and the $(\alpha, \theta, \psi)$ trilinear king check enforce $R^{\mathrm{out}}_k(\beta_u) = W^{\mathrm{tr}}_k(\beta_u) = 0$ on every padding slot before `Open`, and `release` + `InvalidShareEvidence` reject any decoded polynomial with a non-zero padding slot.

---

## 3. Broadcast, Signatures, Epoch Amortization, and Privacy Thresholds

### 3.1 Chain-as-Broadcast vs P2P, and Epoch-Wide Coin Amortization
- Using the chain as the **collector/announcer of raw squares** ($6,144$ elements/key posted to chain) looks cheap in *sent* bytes ($9.2\text{ KB}/n$ per party) but forces every validator to *download* $9.2$ KB/key from the chain. Using P2P for H1 $(U_m, C_m)$ evaluations (`~96 B/key` sent *and* received at $w = 192$) while using the chain **only** for 32-byte round Merkle roots, 32-byte coins, compact $\mathbb{K}$ check vectors, and the $1,152/w$ B/key $\hat{T}^{\mathrm{inter}}$ opening keeps **both** per-validator sent bytes (`~560 B/key`) and total chain block space (`~31–115 KB/key` across all 2,000 validators, vs `2,722 KB/key` in `7f1dcab`) small `[INFERRED]`.
- Generating an entire epoch pool in one `KeyPool::generate` batch already amortizes the two commit-reveal coins, all ML-DSA round-root signatures, the $11$-row `TypeSpec` blinds, and the $O(\sqrt{M})$ GS20 verification across all $K$ keys in the pool.

### 3.2 Sampled Committee + Packed Reshare (L2 / L14 H2 — Rejected)
- At corrupt fraction $1/3$, sampling an honest-majority committee with $\le 2^{-40}$ corruption failure requires $c \ge 845$ members ($\tau = 0.45$) or $c \ge 2,545$ ($\tau = 0.40$) `[READ L14 §3.2]`: impossible at $n = 100$, and at $n = 2000$ an adaptive adversary can corrupt $\approx 380$ visible committee members ($< f = 666$) during generation. Post-quantum nominator-free YOSO role assignment at $f < 1/3$ remains unsolved (`ePrint 2020/464` caps nominators at $f < 0.29$) `[READ L14 §§1.2, 3.2]`.

### 3.3 Raising Privacy Above $f$: G1-F vs G2 (Item 5)
- **G2 ($2f$-private OT/OLE squaring, L12 §4.3)**: Requires $\binom{n}{2}$ pairwise PQ base-OT + OT-extension sessions ($1,999$ peers/validator at $n = 2000$) and $\approx 3$ OLEs per bit per validator (**0.38–1.9 MB/validator/key**, $700\text{--}3,400\times$ heavier than P2), with no active identifiable-abort proof or packed extension `[READ L12 §4.3]`. Blocked for this round by both the $O(n^2)$ pairwise OT setup and lack of packed OLE active checks.
- **G1-F (Honest-majority generation up to $t_g \le \lfloor(n-1)/2\rfloor$ + degree-$2f$ masked storage + salted Route-F fingerprints — Implemented!)**:
  - Runs bit generation on active committee $A$ at degree $t_g \le \lfloor(|A|-1)/2\rfloor$ ($49$ of $100$; $999$ of $2000$ optimistically, degrading gracefully by HLMR Theorem 1 `t_active + 2 t_gen < n` only if Byzantine parties get themselves slashed) `[READ L12 §§4.1–4.2]`.
  - Adds a verified zero-secret degree-$d_{\mathrm{store}}$ mask ($d_{\mathrm{store}} \le \min(2f, |A| - f_{\mathrm{rem}} - 1)$, i.e. **$2f = 66$ at $n = 100$ and $1,332$ at $n = 2000$**) to **both** $\hat{s}$ and $\hat{e}$ before opening $\hat{t}$ (avoiding the L12 §2.3 V2 high-coefficient leak!).
  - **New security fix to L12 Route F under packing (`Salted Share Fingerprints`) `[INFERRED]`**: L12 §3.2 omitted a salt from $H(j, b, \sigma_{j,b}, \mu_{j,b})$ assuming $\sigma_{j,b}$ had high entropy. Under heavy packing ($B = 4$ elements at $n = 2000, w = 192$), $\sigma_{j,b}$ has only $46.8$ bits of entropy and $\psi_{j,b} = \langle \rho_b, \sigma_{j,b} \rangle + \mu_{j,b}$ fixes $\mu_{j,b}$ given $\sigma_{j,b}$, allowing a $2^{46.8}$-hash brute-force recovery of honest shares before release! Including a **16-byte random salt** in each committed share leaf $H(\mathrm{tag}, j, b, \mathrm{salt}_{j,b}, \sigma_{j,b}, \mu_{j,b})$ restores 128-bit ROM hiding at every packing width while letting `release_with_anchors` verify every release share in 1 hash + 1 $\mathbb{K}$-inner-product against all $f$ Byzantine voters even at degree $2f$.

---

## 4. Quantitative Comparison Table ($n = 100$ and $n = 2000$)

Analytical figures below (`[INFERRED]` from exact message formulas; P2 and Baseline measured `[RAN]` in `docs/reports/carbon-mpc-improve.md`) count **all sent P2P + posted chain bytes per validator per key** in an 8-chunk pool ($K = 96$ at $n = 100$; $K \approx 1,536$ at $n = 2000$), with 1-chunk ($K = w$) figures in parentheses. Signature bytes assume real 2,420-byte FIPS 204 ML-DSA-44 signatures over per-round Merkle roots.

| Design | $n = 100$ B/val/key (`K=96` / `K=w`) | $n = 2000$ B/val/key (`K=8w` / `K=w`) | Release vote | Opt. rounds | Worst re-runs | Privacy (gen / stored) | What must be checked | Principal risks / blockers |
|---|---:|---:|---:|---:|---:|---|---|---|
| **0. Baseline `7f1dcab`** (`w=1`, unpacked) `[READ]` | `38.1 KB` (`38.6 KB`) | `~38.6 KB` (`~38.6 KB`) | `1,152 B` | `7` | $O(f^2)$ | $f$ / $f$ (`33` / `666`) | `x` deg $f$, `o` deg $2f$ & zero, $x^2 - y = 0$ deg $2f$ | Heavy traffic & 1.15 KB votes; 4× dispute dump; keyed-hash stand-in `Pki` |
| **B1. Pairwise PCG / QA-SD** (`2025/169`) `[INFERRED]` | `~14 KB` + 99 FSS setups | `~180 KB` + 1,999 FSS setups | `6–96 B` | `14+` | $O(f)$ | $f$ / $f$ (or $2f$ w/ G2) | FSS seed correlation + active MAC/linear sacrifice | No threshold PCG for $t=\Theta(n)$ (`2026/255`); $O(n^2)$ setups; QA-SD attacks (`2025/892`) |
| **B2. Quasi-linear `edaBits` pool** (`2026/2482`) `[INFERRED]` | `~68 KB` | `~4.8 KB` | `6–96 B` | `16+` | $O(f)$ | $f$ / $f$ | Subset-sum private bit deals + carry-tree bit-decomp | ~12–15× more multiplications per bit than square-root trick |
| **B3. $\mu_4 / \mu_{16}$ root-of-unity CBD** `[INFERRED]` | `~8.4 KB` | `~0.52 KB` | `6–96 B` | `11` | $O(f)$ | $f$ / $f$ | $x^2, x^3, x^4$ chain + GS20 on each power | Fermat $a^2+b^2 < 3329$ forces degree-3 ($\mu_4$) / degree-13 ($\mu_{16}$): 1.5× more mults |
| **L1. Inter-key packed, no transpose** `[INFERRED]` | `3.1 KB` | `0.24 KB` | `96 B` (`w` keys!) | `7` | $O(f)$ | **BROKEN ($0$ after 1st slot)** | `x` deg $D$, GS20 squares, pre-committed $\hat{T}$ | **Unsound**: releasing 1 slot leaks all $w-1$ sibling/future keys in the block |
| **L2. Sampled committee + reshare** (`L14 H2`) `[INFERRED]` | **Infeasible** ($c \ge 845 > 100$) | `~1.6 KB` avg (`3.7 KB` member) | `6–8 B` | `13` | $O(f)$ | **$\approx 380$ adaptive** ($< 666$) | Committee sortition + generation checks + cross-mask | Adaptive corruption of visible $c$-committee; no PQ YOSO at $f = 1/3$ |
| **P1. Intra-key NTT-fibre (`w \| 128`, no transpose)** `[INFERRED]` | `8.9 KB` (`w=8`, `10.8 KB`) | `0.78 KB` (`w=128`, `1.05 KB`) | `144 B` / `9 B` | `9` | $\le 2f$ | $f$ / $f$ (full key $f+w$) | `x` deg $D$, GS20, fixed $\mathrm{NTT}_{256}$ pair, pre-open $\hat{t}$ | Transforms both $s$ and $e$ ($2\times$ pairs of P2); caps $w \le 128$ |
| **P2. Fused Inter-Key SIMD (Chosen)** `[INFERRED]` | **`5.7 KB`** (`w=12`, `7.6 KB`) | **`0.37 KB`** (`w=192`, **`0.56 KB`**) | **`96 B` / `6–8 B`** | **`9`** | **$\le 2f$** | $f$ / $f$ (full key $f+w$) | `x` deg $D$, $(U,C)$ deg & inv, GS20 deg $D$, fused transpose + zero-pad, salted pre-open $\hat{T}$ | Generation live vs $n - 2D - 1$ silent (auto-falls back or eliminates silent via sync chain) |
| **G1-F. Honest-Majority Gen + $2f$ Storage (Chosen opt-in)** `[INFERRED]` | `~44 KB` (`w=1`) / `~9.5 KB` (`w=8`) | `~45 KB` (`w=1`) / `~0.9 KB` (`w=128`) | `1,168 B` / `25 B` (+16B salt) | `9` | $\le 2f$ | **$\lfloor\frac{n-1}{2}\rfloor$ gen / $2f$ stored** | Same as P2 + deg-$2f$ $(\hat{s},\hat{e})$ mask + salted Route-F share anchor | Liveness during gen needs $2 t_g + 1$ active (adapts $t_g \le \lfloor(|A|-1)/2\rfloor$ on slash) |
| **G2. Pairwise-OLE $2f$-private squaring** (`L12 §4.3`) `[READ]` | `380–1,900 KB` | `390–2,000 KB` | `1,168 B` | `15+` | $O(f)$ | **$2f$ / $2f$** (`66` / `1,332`) | Pairwise PQ OT/OLE + committed transcript burn-audit | $O(n^2)$ pairwise OT sessions; 1,000× bandwidth; no packed active design |

---

## Correction note (2026-12-21, takeover lane)

This document was written by the Carbon lane before it implemented anything; the lane ran out of quota before its code compiled. Nothing in it was measured: the table's remark that P2 and the baseline were "measured `[RAN]` in `docs/reports/carbon-mpc-improve.md`" refers to a report that was never written. The choice between P1 and P2 has not been made. `docs/reports/pqtr-mpc-improve.md` §5 has the current comparison. Points where it differs from the text above:

1. **The square check.** At n = 3f + 1 no opening of degree 2D is determined by the honest parties for any packing width ≥ 2, so the corrupt parties can forge a passing check (script `crates/pqtr-mpc/research/packed_degree_attack.py`, part A). Both P1 and P2 need the inner-product compression with degree reduction; it is not an optimisation.
2. **The public-key opening in P2** needs a zero-on-slots mask (same script, part B). Section 2.3 above opens it unmasked.
3. **Release.** The "6–8 B" and "96 B" votes assume Reed–Solomon decoding, whose radius is below f once w ≥ 2. With per-share anchors the vote is 33 B larger and each validator posts 32 B per key at generation.
4. **P1 against P2.** P1 allows w = 16 at n = 100 (its public-key opening has degree f + 2w − 2, not f + 3w − 3) and is cheaper there. P2 is cheaper at n = 2000 by about 29 % for full chunks, and costs a whole chunk for any smaller batch (script `packing_cost_model.py`).
5. **P1 has no transpose but does have dealt conversion pairs**, for ŝ and ê, which must be checked like transpose pairs.
6. **D1** (research note §4.3) is implemented for the unpacked protocol: 21.5 kB per validator per key, measured.
