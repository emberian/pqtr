# Construction S (`srpw`): registration proof and encryption security theorems

23 December 2026. Part I (§§1–8) specifies and proves knowledge soundness, soundness, zero knowledge and tuple-binding in the random oracle model for the Ligero epoch registration proof (`src/proof.rs`) updated for the **sum-of-3-ternaries mask + 1-ternary secret** distribution. Part II (§§9–11) states and proves the encryption security theorems of Construction S — the post-1-release one-time-pair analysis, Lemma CSR on the ciphertext wraps, full adaptive-opening security in the ROM for `Mode::Rom48` (and its 34 B/member ramp specialization), pre-ciphertext-schedule security and the exact threshold selective-opening open lemma for 4-byte `Mode::Ramp`, and concrete positioning against Hall-Andersen–Simkin–Wagner (ePrint 2025/1384) and LiSTEn (ePrint 2026/3379).

Sources:
- **[BCIKS]** Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, *Proximity gaps for Reed–Solomon codes*, ePrint 2020/654: Theorem 1.2 ($\varepsilon_U = n/|E|$ at the unique decoding radius), Theorem 1.6 (correlated agreement over affine spaces, with uniqueness in that regime), Theorem 4.1 and Remark 4.1, Remark 1.2 (extension fields).
- **[Ligero]** Ames, Hazay, Ishai, Venkitasubramaniam, ePrint 2022/1608: §4.1, Lemma 4.6, Lemma 4.10, §4.6.1 and §4.6.3.
- **[KLSS / 2026/1585]** Kim, Lee, Seo, Song (Hint-MLWE to MLWE reduction) and ePrint 2026/1585 §3 (adaptive Hint-MLWE / Lemma 4).
- **[HSW25]** Hall-Andersen, Simkin, Wagner, *Silent Threshold Encryption with One-Shot Adaptive Security*, ePrint 2025/1384.
- **[XSSE26]** Xuan, Sakzad, Steinfeld, Esgin, *LiSTEn: Lattice-Based Silent Threshold Encryption from Programmable Secret Sharing*, ePrint 2026/3379.

---

# Part I. The Epoch Registration Proof (`src/proof.rs`)

## 1. Notation and parameters

- $F = \mathbb{Z}_q$ for $q \in \{33{,}550{,}337,\; 67{,}104{,}769,\; 134{,}176{,}769\}$ ($25, 26, 27$ bits; the 24-bit prime $16{,}760{,}833$ is also supported by the field/ring layer). $E = F[T]/(T^6 - T - a)$, a field of $q^6$ elements (`zq.rs` checks irreducibility by Rabin's test when selecting $a$).
- $m = 256 \cdot \kappa$ for module rank $\kappa$ ($m = 1{,}280$ at the specified rank $\kappa = 5$; $1{,}024$ at comparison rank $4$). $M : F^m \to F^m$ is the $F$-linear map $x \mapsto \bar{A}^T x$ of registration.
- Per slot $s < E_{\text{slots}}$, there are $6$ committed witness blocks ($m_{\text{wit}} = 6 m = 7{,}680$ at rank 5) and $2$ derived error blocks ($2 m = 2{,}560$ at rank 5), plus $1 + 4 = 5$ extension blinding rows ($B_0, b_1, b_2, b_3, b_4 \in E[X]_{<k}$, i.e., $30$ base rows over $F$).
- `Shape::standard()`: $\ell = 256$, $t = 138$, $k = \ell + t = 394$, $h = 2{,}048$, $\text{cosets} = 4$, $n = 4 h = 8{,}192$.
- $\omega$ generates the subgroup $H$ of order $h$ of $F^*$; $\zeta = \omega^{h/\ell}$ generates $S \subset H$ of order $\ell$; $Z_S(X) = X^\ell - 1$.
- $\theta$ generates $F^*$. Because $\text{cosets} = 4 < (q - 1)/h$ (at least $16{,}382$ at the 25-bit prime), the evaluation domain
  $$L = \theta H \cup \theta^2 H \cup \theta^3 H \cup \theta^4 H$$
  consists of $n = 8{,}192$ distinct points in $F^*$, disjoint from $H$ (and hence from $S$, so $Z_S(\eta) \ne 0$ on $L$). Column $p = i h + j$ ($i \in \{0, 1, 2, 3\}$, $j < h$) sits at $\eta_p = \theta^{i+1} \omega^j$.
- $C$ is the Reed–Solomon code of polynomials over $E$ of degree below $k$, evaluated on $L$, with minimum distance $n - k + 1 = 7{,}799$.
- $e = \lfloor (n - k - 1)/2 \rfloor = 3{,}898 \le (n - k)/2$.
- $g_{\text{len}} = 3 \ell + k = 1{,}162$ and $D_{\deg} = g_{\text{len}} + \ell = 4 \ell + t = 1{,}418$.
- **$P = \max(n - e - 1,\; k - 1 + e,\; D_{\deg} - 1) = \max(4{,}293,\; 4{,}291,\; 1{,}417) = 4{,}293$** (`Shape::passing`).
- Size invariants (`Shape::check`): $2 \ell + 2 \ge 2 t$ ($514 \ge 276$, used in Lemma B and Lemma C), $3 k - 2 \le h$ ($1{,}180 \le 2{,}048$), and $D_{\deg} \le h$ ($1{,}418 \le 2{,}048$).

All hashing is SHAKE256 of a domain-separated label (`srpw/1/keyproof/...`) followed by fixed-length fields.

## 2. Statement, witness, and protocol

**Statement.** A tuple $\tau = (\text{setup domain}, \text{member}, \text{epoch number}, \text{first slot}, E_{\text{slots}}, \text{shape } (\ell, h, 4, t), \text{pairs})$ with $1 \le E_{\text{slots}} \le \ell$ and each pair a canonical encoding of $(a_s, b_s) \in F^m \times F^m$ ($0 \le s < E_{\text{slots}}$). Set $(a_s, b_s) = (0, 0)$ for $E_{\text{slots}} \le s < \ell$. Let $A_{\text{pub}, r}, B_{\text{pub}, r} \in F[X]_{<\ell}$ satisfy $A_{\text{pub}, r}(\zeta^s) = a_s[r]$ and $B_{\text{pub}, r}(\zeta^s) = b_s[r]$ for all $s < \ell$.

**Relation (exact zero-slack 3-ternary mask + 1-ternary secret).** For every slot $0 \le s < E_{\text{slots}}$, there exist six committed vectors
$$u_s^{(0)} = x_{s,1},\quad u_s^{(1)} = x_{s,2},\quad u_s^{(2)} = x_{s,3},\quad u_s^{(3)} = x'_{s,1},\quad u_s^{(4)} = x'_{s,2},\quad u_s^{(5)} = y_s \in \{-1, 0, 1\}^m$$
such that the two derived error vectors
$$e_{a,s} := a_s - M\bigl(u_s^{(0)} + u_s^{(1)} + u_s^{(2)}\bigr) - u_s^{(3)} - u_s^{(4)} = x'_{s,3}, \qquad e_{b,s} := b_s - M u_s^{(5)} = y'_s$$
also lie in $\{-1, 0, 1\}^m$. Consequently $x_s = \sum_{\nu=1}^3 x_{s,\nu}$ and $x'_s = \sum_{\nu=1}^3 x'_{s,\nu}$ satisfy $\|x_s\|_\infty \le 3$, $\|x'_s\|_\infty \le 3$, $a_s = \bar{A}^T x_s + x'_s$, and $b_s = \bar{A}^T y_s + y'_s$ with $\|y_s\|_\infty \le 1$, $\|y'_s\|_\infty \le 1$ — with zero norm slack. (For $s \ge E_{\text{slots}}$, the prover sets $u_s^{(0..5)} = 0$, giving $e_{a,s} = e_{b,s} = 0 \in \{-1, 0, 1\}^m$.)

**Commit.** Concatenate $(u_s^{(0)}, \dots, u_s^{(5)}) \in F^{6m}$ into column $s$ of the $6m \times \ell$ witness table. The prover samples $\rho_r \in F[X]_{<t}$ for $0 \le r < 6m$, blinding polynomials $B_0, b_1, b_2, b_3, b_4 \in E[X]_{<k}$, and a 16-byte salt per evaluation column $p < n$:
- $p_r(X) = (\text{interpolant of degree } < \ell \text{ with value at } \zeta^s \text{ equal to row } r \text{ of slot } s) + Z_S(X) \rho_r(X) \in F[X]_{<k}$.
- Committed matrix $U \in F^{(6m + 30) \times n}$: rows $0 \le r < 6m$ are $p_r$ evaluated on $L$; rows $6m \dots 6m + 29$ are the $F$-coordinates of $B_0, b_1, b_2, b_3, b_4$ evaluated on $L$.
- $\text{leaf}_p = H(\text{"…/leaf"}, \text{salt}_p, U[\cdot, p])$, binary Merkle tree with $\text{node} = H(\text{"…/node"}, \text{left}, \text{right})$, root sent.

**First challenge.** $\text{ch} = H(\text{"…/ch1"}, \text{st}, \text{root})$; stream $H(\text{"…/combine"}, \text{ch})$ yields $\alpha \in E^{6m + 4}$ and $\gamma \in E^{8m}$.

**Response.** Define the derived error polynomials of degree $< k$:
$$e_{a,r}(X) = A_{\text{pub}, r}(X) - \sum_{s < m} M_{rs}\bigl(p_s(X) + p_{m+s}(X) + p_{2m+s}(X)\bigr) - p_{3m+r}(X) - p_{4m+r}(X),$$
$$e_{b,r}(X) = B_{\text{pub}, r}(X) - \sum_{s < m} M_{rs} p_{5m+s}(X).$$
The prover sends:
- $w(X) = B_0(X) + \sum_{r < 6m} \alpha_r p_r(X) + \sum_{i=1}^4 \alpha_{6m + i - 1} b_i(X)$ ($k$ coefficients in $E$);
- $c_\gamma(X) = \sum_{r < 6m} \gamma_r \bigl(p_r(X)^3 - p_r(X)\bigr) + \sum_{r < m} \gamma_{6m + r}\bigl(e_{a,r}(X)^3 - e_{a,r}(X)\bigr) + \sum_{r < m} \gamma_{7m + r}\bigl(e_{b,r}(X)^3 - e_{b,r}(X)\bigr)$;
- $g(X) = c_\gamma(X) / Z_S(X) + \sum_{i=1}^4 X^{(i-1)\ell} b_i(X)$ ($g_{\text{len}}$ coefficients in $E$).

**Second challenge & openings.** Stream $H(\text{"…/ch2"}, \text{ch}, w, g)$ draws $t$ uniform indices in $[0, n)$ with distinct sorted set $T$; for each $p \in T$, the prover opens $U[\cdot, p]$, $\text{salt}_p$, and its 13-hash Merkle path.

**Verify.** Check exact canonical encoding (all elements $< q$, zero padding bits, no trailing bytes). Recompute $\text{ch}, \alpha, \gamma, T$. For each $p \in T$, verify the Merkle path to $\text{root}$, parse $u = U[0..6m, p]$, compute $A_{\text{pub}}(\eta_p)$ and $B_{\text{pub}}(\eta_p)$ by Lagrange evaluation on $S$, compute
$$\varepsilon_a = A_{\text{pub}}(\eta_p) - M(u^{(0)} + u^{(1)} + u^{(2)}) - u^{(3)} - u^{(4)}, \qquad \varepsilon_b = B_{\text{pub}}(\eta_p) - M u^{(5)},$$
and require:
- **(V1)** $w(\eta_p) = B_0[p] + \sum_{r < 6m} \alpha_r u[r] + \sum_{i=1}^4 \alpha_{6m+i-1} b_i[p]$;
- **(V2)** $Z_S(\eta_p) g(\eta_p) = \sum_{r < 6m} \gamma_r (u[r]^3 - u[r]) + \sum_{r < m} \gamma_{6m+r}(\varepsilon_a[r]^3 - \varepsilon_a[r]) + \sum_{r < m} \gamma_{7m+r}(\varepsilon_b[r]^3 - \varepsilon_b[r]) + Z_S(\eta_p) \sum_{i=1}^4 \eta_p^{(i-1)\ell} b_i[p]$.

**Completeness.** Holds with probability $1$ by $F$-linearity of $M$ and the identity $v^3 - v = v(v-1)(v+1) = 0 \iff v \in \{-1, 0, 1\}$ in $F$.

## 3. Random oracle model and fixed matrix $U^0$

Define $\text{Coll}$ (digest collision, $\Pr \le Q^2 / 2^{257}$) and $\text{Inv}$ (digest equals a 32-byte input field of an earlier or same query, $\Pr \le 2 Q^2 / 2^{256}$), so $\Pr[\text{Coll} \cup \text{Inv}] \le 3 Q^2 / 2^{256}$. Outside $\text{Coll} \cup \text{Inv}$, first-query downward resolution of any `"ch1"` root $\rho^*$ fixes a unique matrix $U^0(\rho^*) \in F^{(6m + 30) \times n}$ (with unresolved leaves marked *closed*) prior to drawing $(\alpha, \gamma)$.

$U^0$ is *close* if there exist $A \subseteq L$ with $|A| \ge n - e$ and codewords $B_0^*, b_1^*, b_2^*, b_3^*, b_4^*, u_0, \dots, u_{6m-1} \in C$ agreeing with $U^0$ on $A$. Since $n - 2e = 396 \ge k = 394$, the codewords and maximal $A$ are unique, and $u_r \in F[X]_{<k}$. Their evaluations at $\zeta^s$ ($s < E_{\text{slots}}$) define the decoded witness $(u_s^{*(0..5)})$ and decoded error polynomials $e_{a,r}^*, e_{b,r}^*$.

## 4. Knowledge soundness and soundness

**Lemma A (first stage).** Fix a `"ch1"` query $(\text{st}, \text{root})$ with matrix $U^0$. Over uniform $(\alpha, \gamma)$, the event $\text{Bad}$ (either $U^0$ is not close and $W_\alpha$ is within $e$ of $C$; or $U^0$ is close and either some $\eta \notin A$ satisfies $W_\alpha(\eta) = w^*(\eta)$ or the decoded witness violates the ternary relation on some slot $s < E_{\text{slots}}$ yet $c_\gamma^*$ vanishes on $S$) has probability at most **$\varepsilon_1 = n / q^6$**.
*Proof.* Identical to the BCIKS Theorem 1.6 correlated-agreement bound over $E$ ($|E| = q^6$): if $U^0$ is not close, $\Pr[\Delta(W_\alpha, C) \le e] \le n/q^6$; if $U^0$ is close, the union over at most $e$ columns outside $A$ plus $1/|E|$ for $c_\gamma^*(\zeta^s) = 0$ is at most $(e + 1)/q^6 \le n/q^6$. ∎

**Lemma B (second stage).** If $\neg\text{Bad}$ holds and either $U^0$ is not close or its decoded witness is not a valid witness for $\tau$, then for every $w \in E[X]_{<k}$ and $g \in E[X]_{<g_{\text{len}}}$, $|\text{Pass}(w, g)| \le P = 4{,}293$.
*Proof.* (i) Not close: $|{\text{Pass}}| \le n - e - 1 = 4{,}293$. (ii)(a) Close and $w \ne w^*$: $|{\text{Pass}}| \le k - 1 + e = 4{,}291$. (ii)(b) Close and $w = w^*$: $\text{Pass} \subseteq A$, where (V2) becomes $Z_S(\eta) g(\eta) = Q^*(\eta)$ for $Q^* = c_\gamma^* + Z_S \sum_{i=1}^4 X^{(i-1)\ell} b_i^*$. Because $2\ell + 2 \ge 2t$, $\deg(Q^*) \le \max(3k - 3,\; 4\ell + t - 1) = D_{\deg} - 1 = 1{,}417$, and $\deg(Z_S g) \le D_{\deg} - 1$. Since $Z_S \nmid c_\gamma^*$ by $\neg E_3$, $Z_S g \ne Q^*$, so they agree on at most $D_{\deg} - 1 = 1{,}417 \le P$ points. ∎

**Theorem 1 (knowledge soundness).** The straight-line Berlekamp–Welch extractor $\text{Ext}(\text{log}, \tau, \pi)$ decodes rows $0 \dots 6m - 1$ of $U^0$ without rewinding and outputs $(x_{s,1}, x_{s,2}, x_{s,3}, x'_{s,1}, x'_{s,2}, y_s)$ (with $x'_{s,3}, y'_s$ fixed by the public equations) for $0 \le s < E_{\text{slots}}$. For any prover making at most $Q$ random-oracle queries (verifier included),
$$\Pr\bigl[V(\tau, \pi) = 1 \land \text{Ext}(\text{log}, \tau, \pi) \notin R(\tau)\bigr] \le Q_1 \varepsilon_1 + Q_2 \varepsilon_2 + 3 Q^2 \cdot 2^{-256} \le Q \cdot 2^{-128.65} + 3 Q^2 \cdot 2^{-256},$$
where at `Shape::standard()` $\varepsilon_2 = (4{,}293 / 8{,}192)^{138} = 2^{-128.65}$ and $\varepsilon_1 = 8{,}192 / q^6 \le 2^{-137.00}$ (at $q = 33{,}550{,}337$; $2^{-143.00}$ and $2^{-149.00}$ at the 26- and 27-bit primes).

**Theorem 2 (soundness).** If $\tau$ has no valid witness, $\Pr[V(\tau, \pi) = 1] \le Q \cdot 2^{-128.65} + 3 Q^2 \cdot 2^{-256}$.

## 5. Zero knowledge and tuple binding

**Lemma C (uniform algebraic view).** For every valid witness, every $(\alpha, \gamma)$, and every $T \subseteq [0, n)$ with $|T| = s \le t$, the honest prover's algebraic view $((U[\cdot, p])_{p \in T}, w, g)$ is uniform over all passing triples.
*Proof.* As before, $(U[\cdot, p])_{p \in T}$ is uniform over $F^{(6m + 30) s}$. Conditioned on those opened columns, write $B_0 = I_0 + Z_T B'$ and $b_i = I_i + Z_T b'_i$ ($1 \le i \le 4$) with independent uniform $B', b'_i \in E[X]_{<k - s}$. Since $2\ell + 2 \ge 2t$, $\deg(c_\gamma / Z_S) \le 3k - 3 - \ell < g_{\text{len}} = 3\ell + k$. In $\sum_{i=1}^4 X^{(i-1)\ell} b'_i$, block $i$ spans degrees $[(i-1)\ell, (i-1)\ell + k - s)$, and $k - s \ge \ell$, so consecutive blocks abut (partitioning $[0, 4\ell)$ exactly when $s = t$, verified as an exact bijection in `proof::tests::every_passing_view_comes_from_exactly_one_choice_of_coins`) or overlap, mapping uniformly onto $E[X]_{< 3\ell + k - s}$. Finally $Z_T B'$ masks $w$ independently. ∎

**Theorem 3 (zero knowledge in the programmable ROM)** and **Theorem 4 (multi-instance tuple binding to member, epoch, slot range, shape, and pairs)** hold with the exact same simulator `Sim` and bounds ($\varepsilon_{\text{zk}} = Q \cdot 2^{-128} + 3(Q + 1) \cdot 2^{-256} + n^2 q^{-30}$, since $30$ blinding base rows give pairwise column distinctness up to $n^2 q^{-30}$).

---

# Part II. Encryption & Sibling-Block Security of Construction S

## 6. Post-1-release one-time-pair security (`Lemma 1-Rel`)

Per registered batch/slot, member $i$ holds $a_i = \bar{A}^T x_i + x'_i$ and $b_i = \bar{A}^T y_i + y'_i$ over $R_q = \mathbb{Z}_q[X]/(X^{256} + 1)$ at module rank $K = 5$, where $x_i = \sum_{\nu=1}^3 x_i^{(\nu)}$ and $x'_i = \sum_{\nu=1}^3 x'_i{}^{(\nu)}$ are sums of $3$ independent uniform ternary vectors and $y_i, y'_i$ are uniform ternary.

When member $i$ releases $z_i = x_i + c_i y_i$ for a block with signed-monomial challenge $c_i = \pm X^s$, every party also learns $z'_i = u_i - \bar{A}^T z_i = x'_i + c_i y'_i$. For any sibling block of the same slot whose challenge at member $i$ is $c_i^* \ne c_i$, member $i$'s unreleased key is $z_i^* = z_i + (c_i^* - c_i) y_i$, so recovering $z_i^*$ is equivalent to recovering $(y_i, y'_i)$ from $b_i = \bar{A}^T y_i + y'_i$ given the side information $(z_i, z'_i)$ (equivalently, the sample $a_i$ is eliminated by $a_i = \bar{A}^T(z_i - c_i y_i) + (z'_i - c_i y'_i)$).

**Exact coordinatewise posterior (`onerelease/leak.py`, `onerelease/out/leak.out`).** Each coordinate of $x_i$ independently follows the 3-fold ternary convolution law $P(|x| = 3, 2, 1, 0) = (1, 3, 6, 7)/27$. Given $z = x + \sigma y$ ($\sigma \in \{\pm 1\}$):
1. $|z| = 4$ occurs with probability **$2/81 = 2.469\%$** (down from $2/9 = 22.22\%$ for a 1-ternary mask): $y$ is fixed to $\text{sgn}(z)\sigma$. Across $1{,}280$ coordinates at rank 5, on average **$31.6$ coordinates of $y_i$** and **$31.6$ coordinates of $y'_i$** (exact linear equations $(\bar{A}^T y_i)_r = b_{i,r} - y'_{i,r}$) are revealed, leaving $1{,}248$ unknown coordinates and $1{,}248$ noisy samples.
2. $|z| = 3$ occurs with probability **$8/81 = 9.877\%$**: $y \in \{0, \text{sgn}(z)\sigma\}$ with posterior weights $(1/4, 3/4)$.
3. $|z| \in \{0, 1, 2\}$ occurs with probability **$71/81 = 87.654\%$**: all three values $\{-1, 0, 1\}$ remain in the support.

The conditional Shannon entropy is **$1.3655$ bits/coordinate** (out of $\log_2 3 = 1.5850$), and the conditional standard deviation across the $79/81$ unpinned coordinates is **$0.7160$**. Costing the primal uSVP embedding (`0.292 * beta` Core-SVP, verified in `onerelease/leak.py` and `docs/reeval/lattice-tier/s-keyside.py`):

| Rank $K$ | Committee ceiling $N$ | Modulus $q$ (bits) | Pre-release Core-SVP | Post-1-release Core-SVP (1-ternary mask, broken) | Post-1-release Core-SVP (**3-ternary mask**) |
|---:|---:|---|---:|---:|---:|
| 5 | 128 | $33{,}550{,}337$ (25) | 136.7 bits ($\beta = 468$) | 58.4 bits ($\beta = 200$) | **125.3 bits** ($\beta = 429$) |
| 5 | 512 | $67{,}104{,}769$ (26) | 130.2 bits ($\beta = 446$) | — | **119.1 bits** ($\beta = 408$) |
| 5 | 2,048 | $134{,}176{,}769$ (27) | 124.1 bits ($\beta = 425$) | — | **113.6 bits** ($\beta = 389$) |
| 4 (comp.) | 256 | $67{,}104{,}769$ (26) | 96.4 bits ($\beta = 330$) | 41.2 bits ($\beta = 141$) | **88.2 bits** ($\beta = 302$) |

**Definition (`3-tern-pair` assumption).** For fixed signed monomials $c \ne c^* \in \{\pm X^0, \dots, \pm X^{255}\}$, let $\text{Adv}^{\text{3-tern-pair}}_K(\mathcal{B})$ denote the advantage of distinguishing $(\bar{A}, a, b = \bar{A}^T y + y', z = x + c y)$ from $(\bar{A}, a, u^*, z)$ where $u^* \leftarrow R_q^K$ is uniform and independent (so $a + c^* b$ is uniform given $(a + c b, z, z')$). At rank 5, the best known lattice attack against $\text{Adv}^{\text{3-tern-pair}}_5$ costs $125.3$ / $119.1$ / $113.6$ Core-SVP bits at the 25 / 26 / 27-bit moduli.

## 7. Ciphertext-side Hint-MLWE reduction (`Lemma CSR`)

Let $v = (e_1, r) \in R^{2K}$ be the sender's Gaussian error and randomness of width $\sigma_s = 15.9$ ($\text{std } S_0 = 15.9 / \sqrt{2\pi} = 6.343$). For any member $i$ whose key $(z_i, z'_i)$ satisfies $\|z_i\|_\infty, \|z'_i\|_\infty \le 4$ (guaranteed for every admitted key by Theorem 1!), each ring component has $\ell_1$ norm at most $L = 4 \cdot 256 = 1{,}024$, so the Hint-MLWE operator $C_i = (-z_i, z'_i)$ satisfies
$$s_1(M(C_i))^2 \le 2 K L^2 = 2 K \cdot 1024^2.$$
The sender's flooding noise on each wrap coordinate has Gaussian width $\sigma_1 = \sigma_s \sqrt{2 K N} \cdot 1024$ ($\text{std } S_0 \sqrt{2 K N} \cdot 1024$).

**Lemma CSR (ciphertext wraps with selective hint opening).** *Suppose the challenger knows $(z_i, z'_i)$ with $\|z_i\|_\infty, \|z'_i\|_\infty \le 4$ for every member $i \in W \subseteq [N]$ whose key may be opened, while for every $j \in U = [N] \setminus W$ the member's public key $u_j \in R_q^K$ is uniform and independent (and $j$ is never opened). Then the joint view of the header $c_1 = \text{Comp}_{d_u}(\bar{A} r + e_1)$, the wraps of $U$, the wraps of $W$, and any adaptively requested subset of keys $\{(z_i, z'_i)\}_{i \in O}$ ($O \subseteq W$) is indistinguishable from one in which $\bar{A} r + e_1$ and $\{\langle u_j, r \rangle + \text{flood}_j\}_{j \in U}$ are replaced by independent uniform elements of $R_q^K \times (\mathbb{Z}_q^{\text{bits}})^{|U|}$, with advantage at most*
$$\text{Adv}^{\text{CSR}}_{K, N}(\mathcal{B}) \le \text{Adv}^{\text{MLWE}}_{K, |U|+K, \sigma_0}(\mathcal{B}') + (4K + 8N)\varepsilon,$$
*where $\varepsilon = 2^{-128}$, $\sigma_y = \sqrt{N} \sigma_s$, and $\sigma_0 = \sigma_s / 2 = 7.95 \ge \sqrt{2}\,\eta_\varepsilon(\mathbb{Z}^{2560})$ ($\sqrt{2}\,\eta_\varepsilon \approx 7.87$).*

*Proof.* Because $(z_i, z'_i)$ for $i \in W$ are fixed before the ciphertext is formed and known to the reduction (honest ones by generation, corrupt ones via $\text{Ext}$ of Theorem 1!), there is **one candidate per group** ($\pi \in W$) in the CSR game: the reduction receives $|W| \le N$ non-adaptive identity hints $\hat{v}_i = v + y_i$ ($y_i$ of width $\sigma_y$), forms every wrap $i \in W$ from $\langle z_i, \bar{A} r + e_1 \rangle + C_i \hat{v}_i + f_i$ with $f_i$ of covariance $\sigma_1^2 I - \sigma_y^2 M(C_i) M(C_i)^T \succeq 0$, and answers any adaptive key-release query for $i \in W$ by handing over $(z_i, z'_i)$. By [2026/1585, Lemma 4 / KLSS], $|W| \le N$ identity hints at width $\sigma_y = \sqrt{N}\sigma_s$ reduce to standard Module-LWE of rank $K$ and secret/error width $\sigma_0 = (2/\sigma_s^2 + 2|W|/\sigma_y^2)^{-1/2} \ge \sigma_s / 2 = 7.95$, which stands at **168.5 / 159.4 / 151.0 Core-SVP bits** at rank 5 for $N = 128 / 512 / 2048$. ∎

## 8. Full Adaptive-Opening Theorem in the ROM (`Mode::Rom48` and `Rom34`)

In `Mode::Rom48` (`src/cipher.rs`), the sender draws a 32-byte master seed $\tau \leftarrow \{0, 1\}^{256}$, expands the $8(t - 2)$ mask words of an 8-lane $\text{GF}(2^{16})$ sharing of $\tau$ from $H_{\text{poly}}(\text{dom}, \text{id}^*, \tau)$ to obtain 16-byte member shares $s_1, \dots, s_N \in \{0, 1\}^{128}$, expands $(r, e_1)$ and $(\text{flood}_i, r_i)_{i=1}^N$ ($r_i \in \{0, 1\}^{128}$) from $H_{\text{coins}}(\text{dom}, \text{id}^*, \tau)$, wraps the 128 bits of $r_i$ in 32 bytes $v_i = \text{Comp}_2(\langle u_i, r \rangle_{0..127} + \text{flood}_i + \lfloor q/2 \rfloor r_i)$, appends the 16-byte masked share $w_i = H_{\text{wrap}}(\text{dom}, \text{id}^*, i, r_i) \oplus s_i$ ($32 + 16 = 48$ B/member; **8,240 B** ciphertext overhead at $N = 128$, **32 B** compact seed tape in $B[n+2]$), and encrypts the payload under ChaCha20-Poly1305 with key $\tau$.

*(Remark — 34 B/member `Rom34` specialization at **6,448 B $\approx 6.3\text{ kB}$** for $N = 128$.)* Replacing the 16-byte `Exact128` share $s_i$ by the 2-byte `Ramp` share $s_i \in \text{GF}(2^{16})$ while keeping $r_i \in \{0, 1\}^{128}$ (32 B lattice wrap + 2 B masked share = 34 B/member) gives the exact same theorem below under the ramp corruption budget $|O \cup C| \le t - 16$, because the ROM query hardness depends on $|r_i| = 128$ bits, not $|s_i|$!

**Adaptive-Opening Game $G^{\text{ad-CPA}}$.**
1. Adversary $\mathcal{A}$ adaptively corrupts a pre-registration/static or pre-slot set $C_0$ of members (registering arbitrary pairs + proofs accepted by `Setup::admit`), while honest members register honestly.
2. $\mathcal{A}$ chooses slot $s$ and challenge block hash $\text{id}^*$, and receives $ct^* \leftarrow \text{Encrypt}(\text{id}^*, m_b)$.
3. **Adaptive post-ciphertext openings:** $\mathcal{A}$ adaptively requests single-pair releases from honest members $i \notin C_0$ — either for $\text{id}^*$ directly, or for an adaptively chosen sibling block hash $\text{id}_i \ne \text{id}^*$ (and may also adaptively corrupt honest members after $ct^*$, obtaining their slot secret). Let $C_{\text{end}}$ be all corrupted members and $O^*$ be all honest members whose key for $\text{id}^*$ is obtained (either because they released for $\text{id}^*$ or because $c_i(\text{id}_i) = c_i(\text{id}^*)$).
4. **Admissibility:** $|C_{\text{end}} \cup O^*| \le t - 1$ in `Mode::Rom48` (or $\le t - 16$ in `Rom34`). Note that under a single canonical twin block $\text{id}_{\text{win}} \ne \text{id}^*$ with no honest member releasing for $\text{id}^*$, Reed–Solomon challenge indexing (`src/index.rs`) deterministically guarantees $|O^*| \le k_{\text{RS}} - 1 = 28$ (for $N \le 512$), so $|C_{\text{end}} \cup O^*| \le f + 28 < t$ holds unconditionally for every $t \ge f + 29$!

**Theorem S-ROM (Full adaptive-opening IND-CPA security of `Mode::Rom48`).** *For any adversary $\mathcal{A}$ making at most $q_H$ random-oracle queries in $G^{\text{ad-CPA}}$ with $|C_{\text{end}} \cup O^*| \le t - 1$,*
$$\text{Adv}^{\text{ad-CPA}}_{\text{Rom48}}(\mathcal{A}) \le \text{Adv}^{\text{reg-ext}}(q_H) + N \cdot \Bigl(512 \cdot \text{Adv}^{\text{3-tern-pair}}_K + \text{Adv}^{\text{CSR}}_{K, N} + q_H \cdot 2^{-128}\Bigr) + q_H \cdot 2^{-127} + \text{Adv}^{\text{AEAD}}.$$

*Proof.*
- **$\text{Hyb}_0 \to \text{Hyb}_1$ (Extract corrupt registrations & reserve $\tau^*$).** Run the straight-line extractor $\text{Ext}$ of Theorem 1 on every admitted registration posted by $\mathcal{A}$. Outside the extraction failure event ($\le \text{Adv}^{\text{reg-ext}}(q_H) \le N_{\text{reg}} \varepsilon_{\text{zk}} + q'_H \cdot 2^{-128.65} + 3 q'_H{}^2 \cdot 2^{-256}$ by Theorem 4), the challenger holds valid witnesses $(z_j, z'_j)$ with $\|z_j\|_\infty, \|z'_j\|_\infty \le 4$ for every corrupt member $j$. Defer querying $H_{\text{coins}}(\dots, \tau^*)$ and $H_{\text{poly}}(\dots, \tau^*)$ by sampling $(r, e_1, \text{flood}_{1..N}, r_{1..N})$ and the $8(t - 2)$ polynomial mask words directly at uniform, aborting if $\mathcal{A}$ queries $\tau^*$ to $H_{\text{coins}}$ or $H_{\text{poly}}$.
- **$\text{Hyb}_1 \to \text{Hyb}_2$ (Program $w_i$ lazily on adaptive openings).** For every member $i \notin C_0$ uncorrupted when $ct^*$ is created, sample $w_i \leftarrow \{0, 1\}^{128}$ uniformly at random *without* reading $s_i$ or querying $H_{\text{wrap}}(\text{dom}, \text{id}^*, i, r_i^*)$. Whenever member $i$ subsequently enters $C_{\text{end}} \cup O^*$ (either by adaptive corruption or by releasing a key for $\text{id}^*$ / an agreeing twin), program $H_{\text{wrap}}(\text{dom}, \text{id}^*, i, r_i^*) := w_i \oplus s_i$.
  $\text{Hyb}_1$ and $\text{Hyb}_2$ are identical unless the event $\text{Bad} = \bigcup_{i=1}^N \text{Bad}_i$ occurs, where $\text{Bad}_i$ is the event that $\mathcal{A}$ queries $H_{\text{wrap}}(\text{dom}, \text{id}^*, i, r_i^*)$ *at a moment when $i \notin C_{\text{end}} \cup O^*$* (before $i$'s key for $\text{id}^*$ is ever opened or $i$ is corrupted).
- **Bounding $\Pr[\text{Bad}_{i^*}]$ for each fixed $i^* \in [N]$ (closing the §6.3 selective-opening circularity).** Fix $i^* \in [N]$ and define the early-terminating experiment $G_{\text{bad}, i^*}$ (after [HSW25, Appendix A, Lemma 7]): $G_{\text{bad}, i^*}$ runs $\text{Hyb}_1$, immediately outputs $1$ if $\text{Bad}_{i^*}$ occurs, and **immediately terminates with output $0$ the instant $i^*$ is corrupted or $i^*$ is asked to release for any block $\text{id}$ with $c_{i^*}(\text{id}) = c_{i^*}(\text{id}^*)$**. Clearly $\Pr_{\text{Hyb}_1}[\text{Bad}_{i^*}] = \Pr[G_{\text{bad}, i^*} = 1]$.
  Crucially, in $G_{\text{bad}, i^*}$:
  1. Member $i^*$'s secret for $\text{id}^*$ is **never** handed over! At most one release of $i^*$ ever occurs, and only for a sibling block $\text{id}$ with $c_{i^*}(\text{id}) = c \ne c_{i^*}(\text{id}^*)$. Guessing $c \in \{\pm X^0, \dots, \pm X^{255}\}$ (factor $512$; if $i^*$ never releases, any fixed $c \ne c_{i^*}(\text{id}^*)$ suffices) reduces replacing $u_{i^*}(\text{id}^*)$ by a uniform $u_{i^*} \leftarrow R_q^K$ to $512 \cdot \text{Adv}^{\text{3-tern-pair}}_K$.
  2. Now $U = \{i^*\}$ has a uniform independent public key $u_{i^*}$, while for all $N - 1$ other members $W = [N] \setminus \{i^*\}$, the reduction holds their exact short keys $(z_j, z'_j)$ for $\text{id}^*$ (from generation or $\text{Hyb}_1$ extraction) and can answer **any** adaptive sequence of openings or corruptions on $W$! Applying **Lemma CSR** once with $U = \{i^*\}$ replaces $(c_1, v_{i^*})$ by uniform at cost $\text{Adv}^{\text{CSR}}_{K, N}$.
  3. Once $v_{i^*}$ is uniform and independent of $r_{i^*}^*$, the 128-bit string $r_{i^*}^* \in \{0, 1\}^{128}$ is completely independent of $\mathcal{A}$'s entire view in $G_{\text{bad}, i^*}$, so $\Pr[G_{\text{bad}, i^*} = 1] \le q_H \cdot 2^{-128}$!
  Summing over $i^* \in \{1, \dots, N\}$ yields $\Pr[\text{Bad}] \le N \cdot (512 \cdot \text{Adv}^{\text{3-tern-pair}}_K + \text{Adv}^{\text{CSR}}_{K, N} + q_H \cdot 2^{-128})$.
- **$\text{Hyb}_2 \to \text{Hyb}_3$ (Min-entropy of $\tau^*$ & AEAD privacy).** In $\text{Hyb}_2$, only shares $\{s_i\}_{i \in C_{\text{end}} \cup O^*}$ are ever read. Because $|C_{\text{end}} \cup O^*| \le t - 1$, in each of the $8$ parallel degree-$(t-1)$ polynomials over $\text{GF}(2^{16})$, at least one degree of freedom of the 2 secret words remains uniform and independent given the $\le t - 1$ shares and the random mask words, leaving $\ge 8 \times 16 = 128$ bits of uniform min-entropy in $\tau^*$ ($256$ bits when $|C_{\text{end}} \cup O^*| \le t - 2$). Hence the probability that $\mathcal{A}$ ever queries $\tau^*$ to $H_{\text{coins}}$ or $H_{\text{poly}}$ is at most $2 q_H \cdot 2^{-128} = q_H \cdot 2^{-127}$. Conditioned on no query to $\tau^*$, the ChaCha20-Poly1305 key $\tau^*$ is uniform and independent of the header and all wraps, so replacing $m_b$ closes the proof at cost $\text{Adv}^{\text{AEAD}}$. ∎

*(FO deterministic re-encryption & CCA consistency in $B[n+2]$.)* Because `Combined::open` and `Committee::reopen` recompute the entire header $(c_1, (v_1, w_1), \dots, (v_N, w_N))$ deterministically from $\tau$ and verify the AEAD tag over `aad(domain, id, header)`, any ciphertext $ct$ admits at most one valid seed $\tau$ (up to SHAKE256 collision), making the `Opened` / `Void` verdict quorum-independent across all $\binom{N}{t}$ valid key sets.

### 8b. Breaking the 8.24 kB Barrier: `Mode::RomCompact` (`10 B/member`, `3,536 B` at $N = 128$, `32 B` Tape)

`Mode::RomCompact` (`src/adaptive.rs`) shrinks the loss-free adaptive-opening ROM ciphertext from $8{,}240$ B (`48 B/member` in `Rom48`) down to **$3{,}536$ B (`10 B/member` wraps + $2{,}240$ B `14`-bit $c_1$ + $16$ B tag; $7{,}376$ B at $N = 512$, $22{,}736$ B at $N = 2{,}048$)** while preserving the **32 B seed tape** in $B[n+2]$ and **strengthening** the worst-admitted-key decoding margin from $14.59\sigma$ to **$18.63\sigma$ ($< 2^{-248}$ per member wrap)** via three algebraic reductions:

1. **Exact Zero-Bias Multi-Bit Peikert KEM Reconciliation over $\mathbb{Z}_{8 q}$ ($B = 2, C = 1$).**
   Naive 1-bit rounding of an external payload bit ($\text{Comp}_1(\langle u_i, r \rangle_h + \text{flood}_h + \lfloor q/2 \rfloor b_h)$) fails with zero worst-case margin ($q/4 - q/4 = 0$). Because $r_i \in \{0, 1\}^{128}$ is a *random* ROM seed, the sender instead applies randomized scaling $\bar{X}_h = 8 X_h + \beta_h \in \mathbb{Z}_{8 q}$ ($X_h = (\langle u_i, r \rangle_{4h} + \text{flood}_{i,h}) \bmod q$, $\beta_h \leftarrow \{0, \dots, 7\}$ from $H_{\text{coins}}$) and computes $\text{idx}_h = \lfloor \bar{X}_h / q \rfloor \in \{0, \dots, 7\}$, transmitting the 1-bit wire hint $h_{\text{bit}} = \text{idx}_h \bmod 2$ (**64 bits = 8 B/member**) and keeping the 2-bit seed chunk $k_2 = \lfloor \text{idx}_h / 2 \rfloor \in \{0, 1, 2, 3\}$ (**128 bits = 16 B** $r_i$). Because $(x, \beta) \mapsto 8x + \beta$ is a bijection $\mathbb{Z}_q \times \{0..7\} \xrightarrow{\sim} \mathbb{Z}_{8q}$, every $(k_2, h_{\text{bit}})$ has exact fiber size $q$ (`PanZk.Bushel.ConstructionS.reconcile_fiber_exact_q`): $r_i$ has **exact conditional min-entropy $128.000$ bits ($0$ statistical bias)** given the 8-byte wire hint, and centered $\mathbb{Z}_{16 q}$ Voronoi opening (`reconcile_B2_C1_exact_recovery`) recovers $k_2$ deterministically whenever $|E_h| \le \lfloor (q - 7) / 16 \rfloor$.
2. **Stride-4 Polyphase Parseval Spectral Bound on Sliced Hint-MLWE ($m = 64$).**
   Evaluating $\langle u_i, r \rangle$ at the $64$ stride-4 coordinates $\{4h : 0 \le h < 64\}$ decomposes each $256 \times 256$ negacyclic block $P_{\text{stride } 4} M_{256}(z)$ ($\|z\|_\infty \le 4$) into four horizontal $64 \times 64$ negacyclic blocks over $\mathbb{R}[Y]/(Y^{64} + 1)$:
   $$s_1\bigl(P_{\text{stride } 4} M_{256}(z)\bigr) \le \sqrt{4} \cdot \frac{4}{\sin(\pi / 128)} = 325.982051 < L_{\text{eff}} = 327.0.$$
   Setting $L_{\text{eff}} = 327.0$ leaves $> 7 \times 10^6 \times$ discrete-Gaussian convolution smoothing slack above $\eta_{2^{-128}}(\mathbb{Z}^{64})^2 \approx 29.8$ in **Lemma CSR** (keeping $\sigma_s = 15.9$ and $\sigma_0 = 7.95 \ge \sqrt{2}\,\eta_{2^{-128}}(\mathbb{Z}^{2560})$ untouched!) while reducing flooding std by $3.13\times$. With $14$-bit $c_1$ ($+160$ B once at rank 5), even the worst admitted key ($\|z_i\|_\infty = 4$) achieves **$18.63\sigma$** ($< 2^{-254}$ per coordinate, $< 2^{-248}$ per 64-coord union bound, requiring zero independence across coordinates).
3. **2-Byte `GF(2^16)` ROM-Masked Ramp Share + Hashed 256-Bit AEAD Key (Adaptive Security up to $t - 8$).**
   Appending $w_i = H_{16}(\text{dom}, \text{id}^*, i, r_i) \oplus s_i$ (`2 B/member`, where $s_i = P(i) \in \text{GF}(2^{16})$ interpolates the 16 words of $\tau^* \in \{0, 1\}^{256}$ plus $t - 16$ mask words from $H_{\text{poly}}$) and deriving the ChaCha20-Poly1305 key as $K_{\text{aead}} = H_{\text{key}}(\text{dom}, \text{id}^*, \tau^*)$ yields **Theorem S-ROM-Compact**: for any sequential adaptive adversary $\mathcal{A}$ in $G^{\text{ad-CPA}}$ with $|C_{\text{end}} \cup O^*| \le t - d$ ($8 \le d \le 16$),
   $$\text{Adv}^{\text{ad-CPA}}_{\text{RomCompact}}(\mathcal{A}) \le \text{Adv}^{\text{reg-ext}}(q_H) + N \cdot \Bigl(512 \cdot \text{Adv}^{\text{3-tern-pair}}_K + \text{Adv}^{\text{CSR}}_{K, N} + q_H \cdot 2^{-128}\Bigr) + 3 q_H \cdot 2^{-16 \min(16, d)} + \text{Adv}^{\text{AEAD}}.$$
   At $N = 128, t = 86, f = 42$, even worst-case $f = 42$ Byzantine corruptions plus all $28$ maximum Reed–Solomon twin-block agreements total $42 + 28 = 70 = t - 16$ ($d = 16 \implies 256$-bit $\tau^*$ min-entropy; $d \ge 8$ holds up to $78$ adaptive shares!). The hybrid game hop (`adaptive_rom_secret_swap_bijection`) is mechanized in Lean 4 (`PanZk/Bushel/ConstructionS.lean`).

## 9. 4-Byte `Mode::Ramp` Theorem (2.61 kB at $N = 128$) & the Open Selective-Opening Lemma

In `Mode::Ramp` (4 B/member wrap; $2{,}608$ B ciphertext overhead at $N = 128$, $4{,}144$ B at $N = 512$, $10{,}288$ B at $N = 2{,}048$), the 16-bit share $s_i \in \text{GF}(2^{16})$ is placed directly in the 16 wrap coefficients $v_i$ without a 128-bit per-member seed $r_i$.

**Theorem S-Ramp (Pre-ciphertext release schedule / static corruption).** *Let the corrupt set $C$ ($|C| \le f$) and the set $O$ of honest members whose key for $\text{id}^*$ becomes known ($|C \cup O| \le t - 16$) be determined prior to the challenge ciphertext (including any canonical twin block chosen before $ct^*$, where $|O| \le 28$ by Reed–Solomon challenge agreement). Then*
$$\text{Adv}^{\text{CPA}}_{\text{Ramp}}(\mathcal{A}) \le \text{Adv}^{\text{reg-ext}}(q_H) + (N - |C \cup O|) \cdot 512 \cdot \text{Adv}^{\text{3-tern-pair}}_K + \text{Adv}^{\text{CSR}}_{K, N} + q_H \cdot 2^{-256} + \text{Adv}^{\text{AEAD}}.$$

*Proof.* (1) Extract corrupt keys via Theorem 1 and defer $H_{\text{coins}}(\dots, \text{tape}^*)$ (since $|C \cup O| \le t - 16$, the 256-bit AEAD key $\kappa = \text{tape}^*[0..32]$ is information-theoretically independent of $\{s_i\}_{i \in C \cup O}$ by `field::tests::privacy_rank`, and the $t$ tape words carry $\ge 256$ bits of min-entropy even given $\{s_i\}_{i \in C \cup O}$, so $\mathcal{A}$ queries $\text{tape}^*$ with probability $\le q_H \cdot 2^{-256}$). (2) Since $U = [N] \setminus (C \cup O)$ is fixed before $ct^*$, switch $u_j(\text{id}^*)$ to uniform for every $j \in U$ via $|U| \cdot 512 \cdot \text{Adv}^{\text{3-tern-pair}}_K$. (3) Apply **Lemma CSR** with $U = [N] \setminus (C \cup O)$ and $W = C \cup O$: $(c_1, \{v_j\}_{j \in U})$ become uniform in the presence of $\{v_i, z_i, z'_i\}_{i \in W}$, erasing $\{s_j\}_{j \in U}$ completely. (4) By the Vandermonde rank lemma (`privacy_rank`), $\{s_i\}_{i \in C \cup O}$ ($|C \cup O| \le t - 16$) are uniform and independent of $\kappa$, reducing payload secrecy to $\text{Adv}^{\text{AEAD}}$. ∎

**Status for post-ciphertext adaptive schedules (Open Problem — Threshold Selective Opening on Shared-Randomness Lattice Wraps).** When $\mathcal{A}$ selects the twin block $\text{id}_{\text{win}}$ (and hence the $\le 28$ agreeing positions $O^*$) *after* seeing $ct^*$ in `Mode::Ramp`, the naive guessing reduction incurs $\binom{N}{|O^*|}$ ($\approx 2^{94}$ at $N = 128, |O^*| = 28$). Proving `Mode::Ramp` without that guessing loss requires the following standalone lemma (`docs/reeval/lattice-tier.md` §6.3):

> **Open Lemma (Threshold Selective Opening for Packed Shared-Randomness MLWE).** *Given uniform $u_1, \dots, u_N \in R_q^K$, $c_1 = \bar{A} r + e_1$, and 2-bit wraps $v_i = \text{Comp}_2(\langle u_i, r \rangle_{0..15} + y_i + \lfloor q/2 \rfloor s_i)$ of a random degree-$(t-1)$ Reed–Solomon codeword $(s_1, \dots, s_N) \in \text{GF}(2^{16})^N$, an adversary that adaptively opens at most $t - 16$ hints $(z_i, z'_i)$ after seeing $(c_1, v_1, \dots, v_N)$ cannot distinguish $(s_{t+1}, \dots, s_{t+16})$ from uniform.*

Until this selective-opening lemma is proved without loss, `Mode::Rom48` (or `Rom34` at 6.45 kB) provides the tight, loss-free ROM theorem for fully adaptive post-ciphertext openings, while `Mode::Ramp` (2.61 kB) provides the minimum-bandwidth mode proved for pre-ciphertext schedules.

## 10. Concrete Positioning Against `ePrint 2025/1384` and `LiSTEn` (`ePrint 2026/3379`)

| Dimension | Hall-Andersen–Simkin–Wagner (`2025/1384`) | `LiSTEn` — Xuan–Sakzad–Steinfeld–Esgin (`2026/3379`) | Construction S (`srpw`, Rank 5) |
|---|---|---|---|
| **Threshold exactness** | **Soft threshold only:** $t_p = (c - \epsilon)N$ vs $t_r = (c + \epsilon)N$ (gap $N/3$ at $f < N/3$; needs sub-committee $m \ge 500$ for $\kappa = 40$-bit statistical error) | Exact $t$-of-$N$ (via Binary-Lifted `DL` or Magnified-Shamir `MS` over $\mathbb{Z}_q$) | **Exact $t$-of-$N$** in `Rom48`/`Exact128`; tight $t - 16$ ramp in `Ramp` (constant 16-share gap at any $N$) |
| **Post-quantum assumptions** | Kyber-512 IK-CCA1 + **CSIDH / GA-HDH isogeny NIKE** (`[DHK+22]`) + ROM | Decomposed LWE or structured $\ell$-succinct LWE at subexponential ratio $2^{O(n^\phi)}$ + simulation-extractable NIZK + ROM | **Standard Module-LWE** ($K = 5, d = 256, q \le 2^{27}$) + **SHAKE256** (Ligero proof + ROM) |
| **Modulus $\log_2 q$ at $N = 128, t = 86$** | $12$ bits (Kyber-512) + CSIDH prime | **$> 350$ bits** (`MS` clearing factor $(2N)^{N-t} = 256^{42} = 2^{336}$; `DL` height $\approx 2^{3570}$) | **25 bits** ($q = 33{,}550{,}337$; 26 bits at $N = 512$, 27 bits at $N = 2{,}048$) |
| **Ciphertext overhead ($N = 128$)** | **430.8 kB** ($252 + 500 \times 861$ B; independent of $N$, huge constant) | $O(\tau_{\max}^{11+\theta} \text{poly}(\lambda, \log N))$ (dLWE) or $O(\tau_{\max}^{3+\theta})$ ($\ell$-sLWE) + sender LWE NIZK $\pi_{\text{ct}}$ | **2.61 kB** (`Ramp`), **3.54 kB** (`RomCompact`), **8.24 kB** (`Rom48`); **0 sender NIZK** |
| **Block-hash identity / Twin resistance** | Static PKE keys (not IBE; equivocating block proposer shares identical keys across twins) | Static STE keys (not IBE; no per-block-hash identity separation) | **Threshold IBE on `id = H(B[n])`**: RS challenge code caps twin overlap at $\le 28$, 3-ternary mask keeps unreleased key at **119–125 Core-SVP bits** |
| **Corruption / Opening proof** | One-shot adaptive (1 post-ct batch) in ROM | **Static only** (corrupt positions fixed at challenge phase) | **Full sequential adaptive opening** in ROM (`Rom48`/`Rom34`); pre-ct schedule in `Ramp` |
| **Sender / Validator NIZK** | ROM hash tag $H(r_i \| s_i)$ per sampled party | Per-ciphertext lattice NIZK $\pi_{\text{ct}}$ checked by every member before hint release | One hash-based Ligero key proof per member per **epoch**; $B[n+2]$ verified by deterministic tape re-encryption + prepaid 1-keyset `Void` rule |

### Why Construction S avoids `LiSTEn`'s 350+ bit modulus and `2025/1384`'s 431 kB ciphertext

1. **Decoupling Lagrange interpolation from lattice noise (vs `LiSTEn 2026/3379`).** Every linear-homomorphic lattice STE scheme (`AGY 2026/372`, `GY`, `LiSTEn 2026/3379`) reconstructs $\sum_{i \in S} \delta_i \hat{\mu}_i = \gamma s^T p + \text{err} \pmod q$ in the exponent/inner-product over $\mathbb{Z}_q$, so the integer clearing factor $\gamma$ and weights $\delta_i$ multiply the LWE + smudging errors directly. Near $t \approx 2N/3$ ($N = 128, t = 86$), even `LiSTEn`'s Magnified-Shamir branch incurs $\gamma \le (2N)^{N-t} = 2^{336}$ (and its `DL` branch has binary Vandermonde adjugate minors of order $d_{\text{DL}} = t \lceil \log_2(N+1) \rceil = 688$, bit-length $> 3{,}500$), forcing a multi-hundred-bit modulus $q$, large lattice dimension $n$, and a per-ciphertext LWE well-formedness NIZK $\pi_{\text{ct}}$. Construction S instead pays linear $O(N)$ wrap bits with a **tiny constant of 4 B/member (or 34–48 B/member in ROM mode)**: each member $i$ decodes its discrete $\text{GF}(2^{16})$ share (or $r_i$) *first* by 1-bit rounding at a 25–27 bit NTT-friendly prime $q$, and Lagrange interpolation runs noiselessly over $\text{GF}(2^{16})$!
2. **Exact deterministic threshold without sub-committee sampling or isogeny NIKE (vs `2025/1384`).** To hide which sub-committee members were selected (needed for its one-shot adaptive proof), `2025/1384` samples $m = \Omega(\kappa / \epsilon^2) = 500$ parties into a PtrHash dictionary keyed by a post-quantum NIKE (instantiated via CSIDH/GA-HDH isogenies), paying 861 B $\times 500 = 431$ kB even at $N = 128$ and sacrificing exact thresholds ($t_r - t_p = N/3$). Construction S shares sender randomness $\bar{A} r + e_1$ across all $N$ committee members under one 2.08 kB header $c_1$, achieving **exact** thresholds, zero isogeny assumptions, and $52\times$–$165\times$ smaller ciphertexts at $N = 128$.
