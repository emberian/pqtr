# Threshold Identity-Based Release (C1): Formal Syntax and Security Games

## 1. Setting, Algebraic Structure, and Identity Decoupling

Let $d = 256$ and $R = \mathbb{Z}[X]/(X^d + 1)$ be the $512$-th cyclotomic ring of integers, with quotient $R_q = R / qR$ for an odd prime $q \equiv 1 \pmod{2d}$ ($q \equiv 1 \pmod{512}$). For a module vector $x = (x_1, \dots, x_m)^\top \in R^m$, write $\|x\|_2$ and $\|x\|_\infty$ for the Euclidean and infinity norms of its coefficient embedding in $\mathbb{Z}^{md}$. Let $k \ge 1$ denote the module rank (concretely $k = 8$, giving total lattice dimension $kd = 2048$).

There are $n$ validators indexed by $V = \{1, \dots, n\}$, of whom at most $f = \lfloor (n - 1)/3 \rfloor$ are Byzantine in consensus, with finality and reconstruction quorum $t = 2f + 1$ (so $n \ge 3f + 1$; e.g., $(n, f, t) = (100, 33, 67)$ and $(2000, 666, 1334)$).

### 1.1 Decoupling Semantic Identities from the Perturbation Pool

A central design flaw in naive couplings of pre-dealt perturbations to consensus is embedding the perturbation pool index $\pi \in \mathbb{N}$ inside the sender's identity $\mathsf{id}$. In multi-view BFT protocols (Tendermint, CometBFT, HotStuff), a height $h$ may go through several views $v = 0, 1, \dots$ due to leader timeouts before finalizing.

- If $\pi = h$ (indexed by height alone), an adversary controlling $f$ validators can collect $t - f = f + 1$ honest pre-finality shares on $(h, \mu^*)$ in view $0$, withhold precommits to force a view-$0$ timeout, and let view $1$ finalize $(h, \mu_1)$ on the *same* perturbation $p_h$, breaking the single-pre-finality-exposure invariant (see [proof_and_attacks.md](proof_and_attacks.md) §3.2, Attack 2).
- Conversely, if $\pi = (h, v)$ were part of $\mathsf{id}$, an offline sender encrypting to height $h$ would have to guess which view $v$ will finalize.

**Key structural property of C1:** Encryption $\mathsf{Enc}(\mathsf{mpk}, \mathsf{id}, M)$ depends *only* on the master public key $\mathsf{mpk}$ and an arbitrary byte string $\mathsf{id} \in \{0, 1\}^*$ (such as `(chain_id, height, outcome)` or `(chain_id, height, block_hash)` or an arbitrary predicate digest). It takes *no* pool index $\pi$. The index $\pi \in \mathbb{N}$ is purely a validator-side one-time perturbation-pool index mapped deterministically to a consensus proposal view $(h, v)$. If view $(h, v)$ times out without finalizing, its mapped perturbation $p_\pi$ is erased without ever entering $\mathsf{Rel}$, and view $(h, v + 1)$ consumes the next pool index $\pi + 1$.

---

## 2. Protocol Syntax and Specification (`C1-Commit` and `C1-Plain`)

Let $\beta \in \mathbb{Z}$ with $2 \le \beta < q/2$ be the Plover decomposition radix. Define $\mathsf{Decomp}_\beta : \mathbb{Z}_q \to \mathbb{Z} \times \mathbb{Z}$ on centered representatives $c \in [-(q-1)/2, (q-1)/2]$ by:

$$c_0 := \operatorname{sgn}(c) \cdot \lfloor |c|/\beta + 1/2 \rfloor, \qquad c_1 := c - \beta c_0,$$

extended coefficient-wise to $R_q^k \to R^k \times R^k$, so that $\beta c_0 + c_1 \equiv c \pmod q$, $\|c_1\|_\infty \le \beta/2$, and $\|c_0\|_\infty \le M_{\text{decomp}} := \lceil (q - 1)/(2\beta) \rceil$.

Let $H_A, H_t, H_2, H_{\mathsf{cmt}}, G_{\mathsf{fo}}$ be domain-separated cryptographic hash functions / XOFs modeled as random oracles, and $(\mathsf{Seal}, \mathsf{Open})$ a key-committing AEAD (`ChaCha20-Poly1305` with a 32-byte SHAKE256 key commitment checked in constant time prior to tag verification).

### 2.1 Distributed Key Generation: $\mathsf{DKG}(1^\lambda, n, t) \to (\mathsf{mpk}, \{\mathsf{vk}_i\}_{i \in [n]}, \{\mathsf{sk}_i\}_{i \in [n]})$

1. **Matrix and target derivation:** Agree on public random seeds $\rho_A, \rho_t \in \{0, 1\}^{256}$ (via commit-reveal salt aggregation over the valid dealer set $V_{\text{dkg}}$ with $|V_{\text{dkg}}| \ge n - f$, as in Espitau–Niot–Prest, CRYPTO 2024, Alg. 7–9). Expand:
   $$\hat{A} := H_A(\rho_A) \in R_q^{k \times k}, \qquad t_{\text{pub}} := H_t(\rho_t) \in R_q^k.$$
2. **Verifiable short secret sharing of the Plover trapdoor:** Each dealer $j \in V_{\text{dkg}}$ samples $S_j, S'_j \leftarrow D_{R^{k \times k}, \sigma_{s,\text{deal}}}$ and deals degree-$(t - 1)$ Shamir shares $([S_j]_i, [S'_j]_i)_{i \in [n]}$ over $\mathbb{Z}_q$ (at distinct nonzero evaluation points $\alpha_i \in \mathbb{Z}_q^\times$, concretely $\alpha_i = \omega_{\text{fft}}^i$ for a root of unity $\omega_{\text{fft}}$ of order $N_{\text{fft}} \in \{256, 2048\}$ with $N_{\text{fft}} > n$, enabling $O(N_{\text{fft}} \log N_{\text{fft}})$ radix-2 FFT dealing) accompanied by a V3S random-submersion shortness proof (Merkle root $h_j$, challenge projection $R_j \tilde{s}_j + y_j$). After complaint resolution fixes the valid dealer set $V_{\text{dkg}}$ ($|V_{\text{dkg}}| \ge n - f \ge t$), each validator $i$ aggregates:
   $$[S]_i := \sum_{j \in V_{\text{dkg}}} [S_j]_i \in R_q^{k \times k}, \qquad [S']_i := \sum_{j \in V_{\text{dkg}}} [S'_j]_i \in R_q^{k \times k}.$$
   Let $S = \sum_{j \in V_{\text{dkg}}} S_j$ and $S' = \sum_{j \in V_{\text{dkg}}} S'_j$.
3. **Public key and zero-leakage verification shares:** Each validator $i \in [n]$ broadcasts its linear verification share:
   $$\mathsf{vk}_i := [S']_i + \hat{A} [S]_i \in R_q^{k \times k}.$$
   By Reed–Solomon decoding over $\{\mathsf{vk}_i\}_{i \in [n]}$ (which all lie on a degree-$(t-1)$ polynomial $P_B(X)$ when honest, with at most $f$ corruptions; note that for $|V_{\text{dkg}}|$, if $t = 2f + 1$, unique RS decoding over $n$ points handles $\lfloor (n - t)/2 \rfloor$ errors, or V3S commitment consistency + complaints exclude bad broadcasters; once $P_B(X)$ is interpolated, *every* $\mathsf{vk}_i := P_B(i)$ for $i \in [n]$ is canonically recomputed from $P_B$), everyone computes:
   $$\hat{B}_{\text{full}} := \beta I_k - P_B(0) = \beta I_k - (\hat{A} S + S') \in R_q^{k \times k}, \qquad \hat{B} := \lfloor \hat{B}_{\text{full}} \rceil_{\nu_b}.$$
   Define $A := [I_k \mid \hat{A} \mid 2^{\nu_b} \hat{B}] \in R_q^{k \times 3k}$ and $\tilde{s} := (S' + \Delta_B, \; S, \; I_k)^\top$ where $\Delta_B = \hat{B}_{\text{full}} - 2^{\nu_b}\hat{B}$ satisfies $\|\Delta_B\|_\infty \le 2^{\nu_b - 1}$, so $A \tilde{s} = \beta I_k \pmod q$ (or with $\nu_b = 0$, $A = [I_k \mid \hat{A} \mid \hat{B}_{\text{full}}]$ and $\Delta_B = 0$).
   Output $\mathsf{mpk} := (\rho_A, \rho_t, \hat{B})$, public verification shares $\{\mathsf{vk}_i\}_{i \in [n]}$, and private shares $\mathsf{sk}_i := ([S']_i, [S]_i)$.

### 2.2 Perturbation Pool Dealing: $\mathsf{Prep}(\pi) \to (\mathsf{pub}_\pi, \{\mathsf{st}_{i,\pi}\}_{i \in [n]})$

Run offline in batches ahead of consensus proposals, for pool index $\pi \in \mathbb{N}$:
1. Each dealer $j$ in a committee $V_\pi$ of size $|V_\pi| = m_{\text{deal}} \ge f + 1$ (guaranteeing at least one honest dealer $h^* \in V_\pi \setminus C$) samples:
   $$p_{0,j}, p_{1,j} \leftarrow D_{R^k, \sigma_{p,\text{deal}}}, \qquad p_{3,j} \leftarrow D_{R^k, \sigma_{p',\text{deal}}},$$
   and deals degree-$(t-1)$ Shamir shares $([p_{0,j}]_i, [p_{1,j}]_i, [p_{3,j}]_i)_{i \in [n]}$ over $\mathbb{Z}_q$ with V3S shortness proofs.
2. An earlier finalized block fixes the valid dealer subset $V_\pi$ ($|V_\pi| \ge f + 1$). Validator $i$ stores its one-time pool state:
   $$\mathsf{st}_{i,\pi} := \big([p_0]_i, [p_1]_i, [p_3]_i\big) = \sum_{j \in V_\pi} \big([p_{0,j}]_i, [p_{1,j}]_i, [p_{3,j}]_i\big) \in R_q^{3k}.$$

### 2.3 Offline Encryption (FO / BCHK+-Consistent): $\mathsf{Enc}(\mathsf{mpk}, \mathsf{id}, M, \mathsf{aad}) \to \mathsf{ct}$

Given only $\mathsf{mpk} = (\rho_A, \rho_t, \hat{B})$, arbitrary identity $\mathsf{id} \in \{0, 1\}^*$, payload $M \in \{0, 1\}^*$, and associated data $\mathsf{aad}$:
1. Expand $\hat{A} = H_A(\rho_A)$, $t_{\text{pub}} = H_t(\rho_t)$, $\hat{B}_{\text{lift}} = 2^{\nu_b} \hat{B} \bmod q$, and identity matrix $H_2(\mathsf{id}) \in R_q^{k \times k}$. Set $F_{\mathsf{id}} := [I_k \mid \hat{A} \mid \hat{B}_{\text{lift}} \mid H_2(\mathsf{id})] \in R_q^{k \times 4k}$ and $F'_{\mathsf{id}} := [\hat{A} \mid \hat{B}_{\text{lift}} \mid H_2(\mathsf{id})] \in R_q^{k \times 3k}$.
2. Sample seed $\mathsf{msg} \leftarrow \{0, 1\}^{256}$ and derive deterministic coins and AEAD key:
   $$(K_{\text{aead}}, \mathsf{coins}) := G_{\mathsf{fo}}(\text{"pqtr/c1/fo"}, H(\mathsf{mpk}), \mathsf{id}, \mathsf{msg}).$$
3. From $\mathsf{coins}$, sample $r \leftarrow D_{R^k, \sigma_r}$, $e_0, e_1, e_2 \leftarrow D_{R^k, \sigma_r}$, and $e' \leftarrow D_{R, \sigma_r}$. Compute:
   $$u_0 := \hat{A}^\top r + e_0 \in R_q^k, \qquad u_1 := \lfloor \hat{B}_{\text{lift}}^\top r + e_1 \rceil_{\nu_{u_1}}, \qquad u_2 := \lfloor H_2(\mathsf{id})^\top r + e_2 \rceil_{\nu_{u_2}},$$
   $$v := \lfloor t_{\text{pub}}^\top r + e' + \mathsf{Encode}(\mathsf{msg}) \rceil_{\nu_v} \in R_{q, \nu_v},$$
   where $\mathsf{Encode}(\mathsf{msg}) = \sum_{\ell=0}^{255} \mathsf{msg}_\ell \cdot \lfloor q/2 \rceil X^\ell \in R_q$.
4. Compute $\mathsf{body} := \mathsf{Seal}(K_{\text{aead}}, \mathsf{ad} = (H(\mathsf{mpk}), \mathsf{id}, u_0, u_1, u_2, v, \mathsf{aad}), M)$ and output $\mathsf{ct} := (u_0, u_1, u_2, v, \mathsf{body})$.

### 2.4 Pre-Finality Commitment and Syndrome Share: $\mathsf{Pre}(\mathsf{st}_{i,\pi}, \pi, \mathsf{bh}, \mathsf{id})$

When view $\pi$ proposes block hash $\mathsf{bh}$ finalizing condition $\mathsf{id}$:
1. Validator $i$ checks that $\mathsf{st}_{i,\pi}$ has never been used (if already used or erased, abort). It marks $\pi$ as locked to $(\mathsf{bh}, \mathsf{id})$ and computes:
   $$\omega_i := [p_0]_i + \hat{A} [p_1]_i + H_2(\mathsf{id}) [p_3]_i \in R_q^k.$$
2. **Two variants of pre-finality dissemination:**
   - **`C1-Commit` (recommended, zero extra BFT rounds):** Validator $i$'s `Prevote` carries the 32-byte commitment $\mathsf{cmt}_i := H_{\mathsf{cmt}}(\pi, \mathsf{bh}, \mathsf{id}, i, \omega_i)$. Once a `Prevote-QC` fixes a canonical voter subset $J_{\text{pre}}$ ($|J_{\text{pre}}| \ge t$) and $\{\mathsf{cmt}_j\}_{j \in J_{\text{pre}}}$, validator $i$'s `Precommit` reveals $\omega_i$ (verified against $\mathsf{cmt}_i$) and certifies $H(w_{\mathsf{id}})$ where $w_{\mathsf{id}}$ is reconstructed from $\{\omega_j\}_{j \in J_{\text{pre}}}$.
   - **`C1-Plain` (1 pre-finality message):** Validator $i$'s `Prevote` carries $\omega_i$ directly; validators reconstruct $w_{\mathsf{id}}$ by joint punctured Reed–Solomon decoding over received $\omega$ shares and certify $H(w_{\mathsf{id}})$ in `Precommit`.

If view $\pi$ times out without finalizing, validator $i$ **erases and zeroizes $\mathsf{st}_{i,\pi}$ immediately**.

### 2.5 Post-Finality One-Message Release: $\mathsf{Rel}(\mathsf{sk}_i, \mathsf{st}_{i,\pi}, \pi, \mathsf{bh}, \mathsf{id}, w_{\mathsf{id}}) \to \zeta_i$

Upon seeing a valid finality certificate for $(\pi, \mathsf{bh}, \mathsf{id}, H(w_{\mathsf{id}}))$ (and checking that $\mathsf{st}_{i,\pi}$ was locked to $(\mathsf{bh}, \mathsf{id})$, or unused if $i$ missed `Pre`):
1. Compute $(c_0, c_1) := \mathsf{Decomp}_\beta(t_{\text{pub}} - w_{\mathsf{id}})$.
2. Compute:
   $$z_{0,i} := [p_0]_i + [S']_i c_0 \in R_q^k, \qquad z_{1,i} := [p_1]_i + [S]_i c_0 \in R_q^k, \qquad z_{3,i} := [p_3]_i \in R_q^k.$$
3. **Erase and zeroize $\mathsf{st}_{i,\pi}$ immediately**, and output the signed release share $\zeta_i := (\pi, \mathsf{bh}, \mathsf{id}, i, z_{0,i}, z_{1,i}, z_{3,i})$, which depends on *no* co-releaser set.

### 2.6 Public Parity Filter and Robust Combination: $\mathsf{VerParity}$ and $\mathsf{Comb}$

1. **Zero-leakage algebraic parity check ($\mathsf{VerParity}$):** Whenever $\omega_i$ is available alongside $\zeta_i = (z_{0,i}, z_{1,i}, z_{3,i})$, anyone checks using $\mathsf{vk}_i$ from DKG:
   $$z_{0,i} + \hat{A} z_{1,i} + H_2(\mathsf{id}) z_{3,i} \stackrel{?}{\equiv} \omega_i + \mathsf{vk}_i \cdot c_0 \pmod q.$$
   Any share failing $\mathsf{VerParity}$ is discarded as an erasure prior to decoding. (Note: $\mathsf{VerParity}$ catches arbitrary corrupted/bit-flipped shares with probability $1 - q^{-kd}$, converting them from errors into erasures; an adversarial share shifted by $(-\hat{A}\delta_1, \delta_1, 0)$ preserves the parity equation and counts toward the Reed–Solomon error budget.)
2. **Joint punctured Reed–Solomon decoding ($\mathsf{Comb}$):** Given $m_{\text{sh}} \ge t$ candidate shares $\{(i, \zeta_i)\}_{i \in J}$ for $(\pi, \mathsf{bh}, \mathsf{id})$ and finalized $w_{\mathsf{id}}$:
   - View the $3kd$ scalar ring-coefficient positions across $i \in J$ as $3kd$ interleaved Reed–Solomon codewords of evaluation length $|J|$ and degree $\le t - 1$ over $\mathbb{F}_q$ sharing a common error-locator polynomial of degree $e \le \lfloor (|J| - t)/2 \rfloor$.
   - Decode $(z_0, z_1, z_3) \in (R_q^k)^3$ at evaluation point $0$ (by Lagrange interpolation if $|J| = t$, or Berlekamp–Welch / Gao syndrome decoding over random linear combinations of columns to find the error locator when $|J| > t$ and the raw degree check detects errors).
   - Lift coefficients to centered representatives in $[-(q-1)/2, (q-1)/2]$, set $(c_0, c_1) := \mathsf{Decomp}_\beta(t_{\text{pub}} - w_{\mathsf{id}})$, recover the exact first block $z_{\text{full}, 0}$ via §2.7, and assemble the candidate identity secret key:
     $$\bar{z} := \big(z_{\text{full}, 0}, \; z_1, \; c_0, \; z_3\big) \in R^{4k}.$$

### 2.7 Exact Identity Key Relation Even Under Public-Key Bit-Dropping ($\nu_b > 0$)

Observe a clean structural identity from Plover (`Esgin et al. 2024` §2.3) and `2026/021` Eq. (34):
- Encryption drops the $I_k$ block of $F_{\mathsf{id}}$: $u^\top = r^\top [\hat{A} \mid \hat{B}_{\text{lift}} \mid H_2(\mathsf{id})] + e^\top$, so decryption uses **only** $\bar{z}' = (z_1, c_0, z_3) \in R^{3k}$!
- Define the full 4-block preimage by recovering the first block *algebraically* from $t_{\text{pub}}$:
  $$z_{\text{full}, 0} := \big(t_{\text{pub}} - \hat{A} z_1 - \hat{B}_{\text{lift}} c_0 - H_2(\mathsf{id}) z_3\big) \bmod^{\pm} q \in R^k.$$
  By construction, substituting $t_{\text{pub}} - w_{\mathsf{id}} = \beta c_0 + c_1$ and $\hat{B}_{\text{lift}} = \beta I_k - \hat{A} S - S' - \Delta_B$:
  $$z_{\text{full}, 0} = p_0 + S' c_0 + c_1 + \Delta_B c_0 \quad (\text{over } \mathbb{Z},\text{ provided } \|p_0 + S' c_0 + c_1 + \Delta_B c_0\|_\infty < q/2)!$$
  Therefore, $\bar{z} := (z_{\text{full}, 0}, z_1, c_0, z_3)$ satisfies:
  $$F_{\mathsf{id}} \cdot \bar{z} \equiv t_{\text{pub}} \pmod q \quad \textbf{EXACTLY}, \qquad \text{and} \qquad \|\bar{z}\|_2 \le B_z,$$
  **even when $\nu_b > 0$ bits are dropped from $\hat{B}$ in $\mathsf{mpk}$**, AND `Rel` doesn't even need to transmit $z_{0,i}$ unless `VerParity` is used (saving $1/3$ of the release share size when `VerParity` is omitted, or checking $z_{0,i} + c_1 - z_{\text{full},0}$ directly against $\|\Delta_B c_0\|_\infty \le 2^{\nu_b-1} \|c_0\|_1$ when `z_{0,i}` is transmitted)! Keeping $z_{0,i}$ in `Rel` enables both `VerParity` and the explicit exact check $\|z_{\text{full},0} - (z_0 + c_1)\|_\infty \le 2^{\nu_b - 1} \|c_0\|_1$.

### 2.8 Decryption: $\mathsf{Dec}(\mathsf{mpk}, \mathsf{id}, \bar{z}, \mathsf{ct}, \mathsf{aad}) \to M \cup \{\perp\}$

1. Check $\mathsf{KeyValid}(\mathsf{mpk}, \mathsf{id}, \bar{z})$: verify $F_{\mathsf{id}} \bar{z} \equiv t_{\text{pub}} \pmod q$ and $\|\bar{z}\|_2 \le B_z$; if false, return $\perp$.
2. Parse $\mathsf{ct} = (u_0, u_1, u_2, v, \mathsf{body})$ and lift bit-dropped components $(u_{\text{lift},1}, u_{\text{lift},2}, v_{\text{lift}}) := (2^{\nu_{u_1}} u_1, 2^{\nu_{u_2}} u_2, 2^{\nu_v} v)$.
3. Compute $d_{\text{raw}} := v_{\text{lift}} - (u_0^\top z_1 + u_{\text{lift},1}^\top c_0 + u_{\text{lift},2}^\top z_3) \in R_q$, and decode each of the $256$ coefficients to $\mathsf{msg}'_\ell \in \{0, 1\}$ ($1$ if closer to $\lfloor q/2 \rceil \bmod q$ than to $0$, else $0$).
4. **FO / BCHK+ re-encryption consistency check:** Recompute $(K'_{\text{aead}}, \mathsf{coins}') := G_{\mathsf{fo}}(\text{"pqtr/c1/fo"}, H(\mathsf{mpk}), \mathsf{id}, \mathsf{msg}')$, re-derive $(u'_0, u'_1, u'_2, v')$, and verify $(u'_0, u'_1, u'_2, v') = (u_0, u_1, u_2, v)$ in constant time. If unequal, return $\perp$.
5. Return $\mathsf{Open}(K'_{\text{aead}}, \mathsf{ad} = (H(\mathsf{mpk}), \mathsf{id}, u_0, u_1, u_2, v, \mathsf{aad}), \mathsf{body})$.

---

## 3. Formal Security Games

### 3.1 `G-ID-CCA` and `G-ID-CPA`: Adaptive Identity Secrecy with Release Oracle

Parameterized by $(n, t, Q)$ where $Q$ is the release-pool budget per $\mathsf{mpk}$:
1. **Static corruption:** Adversary $\mathcal{A}$ names a corrupted validator set $C \subset [n]$ with $|C| \le t - 1$.
2. **Setup & DKG:** Run $\mathsf{DKG}$ interactively with $\mathcal{A}$ controlling $C$ (whose V3S contributions may be any shares passing V3S verification). $\mathcal{A}$ receives $\mathsf{mpk}$, all broadcast transcripts, and $\{\mathsf{sk}_j\}_{j \in C}$.
3. **Oracles (up to $Q$ pool indices $\pi$):**
   - $\mathcal{O}_{\mathsf{Prep}}(\pi)$: Runs $\mathsf{Prep}(\pi)$ interactively with $\mathcal{A}$ controlling $C \cap V_\pi$.
   - $\mathcal{O}_{\mathsf{Pre}}(i, \pi, \mathsf{bh}, \mathsf{id})$ for $i \notin C$: **View-release discipline**: if honest party $i$ has already queried $\mathcal{O}_{\mathsf{Pre}}$ on index $\pi$ for a different pair $(\mathsf{bh}', \mathsf{id}') \ne (\mathsf{bh}, \mathsf{id})$, return $\perp$; else return $\mathsf{cmt}_i$ (and $\omega_i$ once `Prevote-QC` is presented in `C1-Commit`, or immediately in `C1-Plain`).
   - $\mathcal{O}_{\mathsf{Rel}}(i, \pi, \mathsf{bh}, \mathsf{id}, w_{\mathsf{id}})$ for $i \notin C$: Requires a valid finality certificate of $\ge t$ precommits on $(\pi, \mathsf{bh}, \mathsf{id}, H(w_{\mathsf{id}}))$, and if $i$ previously ran $\mathcal{O}_{\mathsf{Pre}}$ on $\pi$, requires $(\mathsf{bh}, \mathsf{id})$ to match. Returns $\zeta_i$ and erases $\mathsf{st}_{i,\pi}$.
   - (In `G-ID-CCA` only) $\mathcal{O}_{\mathsf{Dec}}(\mathsf{id}, \mathsf{ct}, \mathsf{aad})$: For $\mathsf{ct} \ne \mathsf{ct}^*$ (when $\mathsf{id} = \mathsf{id}^*$), extracts or uses a valid key for $\mathsf{id}$ to return $\mathsf{Dec}(\mathsf{mpk}, \mathsf{id}, \bar{z}, \mathsf{ct}, \mathsf{aad})$.
4. **Adaptive challenge:** $\mathcal{A}$ chooses $\mathsf{id}^* \in \{0, 1\}^*$, $\mathsf{aad}^*$, and equal-length payloads $M_0, M_1$, receives $\mathsf{ct}^* \leftarrow \mathsf{Enc}(\mathsf{mpk}, \mathsf{id}^*, M_b, \mathsf{aad}^*)$ for $b \leftarrow \{0, 1\}$, and continues querying oracles subject to the invariant:
   - For every pool index $\pi$, the number of honest parties $i \notin C$ queried on $\mathcal{O}_{\mathsf{Rel}}(i, \pi, \cdot, \mathsf{id}^*, \cdot)$ is at most $t - 1 - |C|$. (In particular, $\mathcal{O}_{\mathsf{Rel}}$ *may* be queried by all honest parties on any other identity $\mathsf{id} \ne \mathsf{id}^*$, including an outcome $\mathsf{id} \ne \mathsf{id}^*$ finalized in the view where $\mathsf{id}^*$ was not chosen!)
5. **Advantage:** $\mathsf{Adv}^{\mathsf{G\text{-}ID\text{-}CPA}}_{\mathrm{C1}}(\mathcal{A}) := |\Pr[b' = b] - 1/2|$.

### 3.2 `G-ROB`: Byzantine Combination Robustness (Parameterized by Fault Budget $e_{\max}$)

Let $|C| \le f$ and fix a finalized $(\pi, \mathsf{bh}, \mathsf{id}, w_{\mathsf{id}})$ with $w_{\mathsf{id}} = w_{\mathsf{id}}^{\text{true}}$. Suppose all $n - f$ honest validators output $\zeta_i$, at most $e_{\text{kern}}$ corrupted validators output parity-passing erroneous shares $\zeta'_j = \zeta_j^{\text{honest}} + (-\hat{A}\delta_1 - H_2(\mathsf{id})\delta_3, \delta_1, \delta_3)$ ($\delta \ne 0$), and $e_{\text{erase}}$ corrupted validators either withhold shares or output parity-failing shares discarded by $\mathsf{VerParity}$ ($e_{\text{kern}} + e_{\text{erase}} \le f$). After $\mathsf{VerParity}$ filtering, the decoder receives $|J| = n - e_{\text{erase}}$ shares containing $e_{\text{kern}}$ errors, so unique Reed–Solomon decoding of degree $\le t - 1$ succeeds and $\mathsf{Comb}$ outputs $\bar{z}$ satisfying $\mathsf{KeyValid}(\mathsf{mpk}, \mathsf{id}, \bar{z}) = 1$ whenever:

$$2 e_{\text{kern}} + e_{\text{erase}} \le n - t.$$

At $(n, f, t) = (100, 33, 67)$:
- Against **non-kernel corruptions or omissions** ($e_{\text{kern}} = 0$), $\mathsf{VerParity}$ turns every corrupted share into an erasure, tolerating up to **$e_{\text{erase}} \le 33 = f$ Byzantine validators** (full BFT threshold!).
- Against **adaptive kernel-preserving corruptions** ($e_{\text{erase}} = 0$), unique RS decoding tolerates up to **$e_{\text{kern}} \le \lfloor (100 - 67)/2 \rfloor = 16$ Byzantine shares**. (At $(n, f, t) = (2000, 666, 1334)$: $e_{\text{erase}} \le 666$ and $e_{\text{kern}} \le 333$.)

### 3.3 `G-CONS`: Decryption Consistency Against Malicious Senders

Adversary $\mathcal{A}(\mathsf{mpk}, \{\mathsf{sk}_i\}_{i \in [n]})$ (given **all** secret key shares!) outputs $(\mathsf{id}, \mathsf{ct}, \mathsf{aad}, \bar{z}_1, \bar{z}_2)$ such that $\mathsf{KeyValid}(\mathsf{mpk}, \mathsf{id}, \bar{z}_1) = \mathsf{KeyValid}(\mathsf{mpk}, \mathsf{id}, \bar{z}_2) = 1$.
- **Strong non-conflicting consistency:** $\mathcal{A}$ wins if $\perp \ne \mathsf{Dec}(\mathsf{mpk}, \mathsf{id}, \bar{z}_1, \mathsf{ct}, \mathsf{aad}) \ne \mathsf{Dec}(\mathsf{mpk}, \mathsf{id}, \bar{z}_2, \mathsf{ct}, \mathsf{aad}) \ne \perp$.
- **Subset agreement (closing Audit `P1-2`):** For any fixed finalized $(\pi, \mathsf{bh}, \mathsf{id}, w_{\mathsf{id}})$ and any two subsets $J_1, J_2 \subseteq [n]$ of honest (or RS-within-radius) release shares, $\mathsf{Comb}(J_1) = \mathsf{Comb}(J_2) = \bar{z}$ is deterministic, so $\mathsf{Dec}(\mathsf{mpk}, \mathsf{id}, \mathsf{Comb}(J_1), \mathsf{ct}, \mathsf{aad}) = \mathsf{Dec}(\mathsf{mpk}, \mathsf{id}, \mathsf{Comb}(J_2), \mathsf{ct}, \mathsf{aad})$ **even when one is $\perp$ and $\mathsf{ct}$ is adversarially malformed**.
