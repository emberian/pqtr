# Function release of a clearing price: a security proof

Proof lane, 21 December 2026. Companion to `REPORT.md`, `frel.py` and `test_frel.py` in this directory. The protocol proved here is the one in `REPORT.md` §2 as modelled by `frel.py` (`Engine.run`). The core lemma is stated in Isabelle; §10 says exactly which statements, and §10.2 whether they have been built.

**The protocol changed on 22 December 2026.** Sections 1 to 10 are about owner-dealt orders. Orders are now made from mask tickets, which removes the validity check. Section 11 says what each result becomes.

Tags as in `REPORT.md`: [READ source, place], [RAN], [INFERRED]. Every lemma below is either proved here, cited with its source, or marked as a sketch. "Mechanized" names an Isabelle theorem in `dregg-winter-workshop/docs/papers/consensus-release/isabelle/function_release/Function_Release.thy` (session `Function_Release`, parent `Consensus_Release_A`).

## 0. Results in brief

**Theorem 1 (privacy).** Fix $n \ge 3f+1$ validators. Consider any static adversary that corrupts at most $f$ validators and any set $A$ of traders, and that may deviate arbitrarily: wrong posts, silence, inconsistent or malformed dealings, false shows. Its view of one batch is simulatable from four things: the public output (the price $p^\star$, the number of orders $B$, the set $R$ of rejected orders), the corrupted traders' own orders, and their outputs ($y_o$: the fill in certificate mode, the units left at its turn in cheap mode). The view includes the corrupted validators' shares and preprocessing, every validator's every post and the beacon. The statistical distance from the real view, joint with honest outputs, is at most
$$\varepsilon \;=\; \sum_{o\in A}\Big(\underbrace{\tfrac{2M}{|\mathbb K|-M-1}}_{\text{validity proof}} + \underbrace{\tfrac{D}{|\mathbb K|-1}}_{\text{degree check}}\Big),$$
in a hybrid model with ideal preprocessing, an ideal beacon, ideal ticketed share delivery and a synchronous authenticated bulletin board (§1). It is $0$ when no trader is corrupt. No random oracle is used. Replacing the ideal resources by protocols adds their own errors, $\varepsilon_{\rm prep}+\varepsilon_{\rm ch}+\varepsilon_{\rm beacon}$, which are not bounded here.

**Theorem 2 (what the price says).** $p^\star$ is the least $p$ with strict demand at most supply. If $p^\star>0$, some order with positive quantity has its limit exactly at $p^\star$, and demand crosses supply there: $D_>(p^\star-1) > S \ge D_>(p^\star)$. A price is published whether or not anything trades: books with the same $B$ and $p^\star$, one with zero volume and one with positive volume, give identically distributed views. If no bid is above any ask, $p^\star$ is exactly the highest bid, so a thin batch exposes one trader's limit even when nothing trades. Beyond $p^\star$ the public learns exactly the event "the book's price is $p^\star$" (§6.1). In cheap mode, an owner whose limit equals $p^\star$ learns the integer $\mathit{left}-U_{<o}$: the units left after the strict demand, minus the units at the price ahead of it in ticket order. Every other owner learns nothing beyond $p^\star$ and its own order. In certificate mode it learns one bit, its fill.

**Theorem 3 (correctness and robustness).** With at most $f$ validators deviating in any way, every opening decodes to its correct value. No honest order is rejected. The published price is the least equilibrium price of the book of accepted orders (Baldwin–Klemperer, Murota via L18; proved directly here for one good). The fills are an equilibrium allocation at that price, conserving units. The batch never aborts. $f+1$ wrong posts can change an opened value, so the bound is tight.

**Proposition 10 (the exclusion rule of the Rust port; §7).** The port closes the validity round when every validator has posted or after $\Delta$ blocks, and drops from the rest of the batch any validator with a validity post missing at the close. While every honest validity post arrives within $\Delta$, only corrupted validators are dropped and Theorems 1 and 3 hold unchanged. When the bound fails, the rule keeps one thing: an accepted order has one content, fixed at the close, and any later opening decodes to its correct value or not at all. It does not make the failure a stall only. The adversary chooses which honest validators are left after it has seen the beacon, so both soundness errors are multiplied by the number of sets it can leave; honest orders can be rejected, ticket by ticket; and the batch can be stopped for good after the price is public.

**Lemma 9 (what the toy check instantiates).** The exhaustive and "forced" view-equality tests of `test_frel.py` are instances, at toy sizes and for chosen seeds, of one lemma. Classify every opened value as *masked* (it contains its own fresh uniform secret, and in a suitable order each masked opening involves only its own secret and earlier ones) or *determined* (a function of the ideal output, earlier openings and public data). Then for two inputs with the same ideal output there is a bijection on the honest coins that keeps the corrupted shares and maps one run's view onto the other's, for every coin value. So the views are equal in distribution.

**Mechanized** (Isabelle2026; §10):
- the bisection over a threshold predicate returns the threshold and its run is a function of the threshold (`bisect_threshold`, `bisect_threshold_run`);
- for books of blocks: the sign of the excess is the threshold "below the price" (`sign_threshold`); the price is the least equilibrium price (`price_least_equilibrium`); the cheap-mode tie rule is an equilibrium allocation that conserves units (`price_equilibrium`); an order sits at a positive price (`order_at_price`); the equilibrium prices are exactly the interval $D_>\le S\le D_\ge$ (`equilibrium_iff_interval`); the price of a book that does not cross is its highest bid (`price_is_highest_bid`), and if every ask is strictly above it nothing trades (`no_trade_when_separated`); the no-trade and tie-order examples (`no_trade_example`, `tie_order_example`);
- the probabilistic core. The joint distribution of the coalition's Shamir shares of every order and every search mask, every validator's post of every masked opening of the search, and the opened signs depends on the book only through the run of signs (`search_view_depends_only_on_run`, for any field, any $n$, any threshold, any linear excess). For books of blocks it therefore depends only on the price (`search_view_depends_only_on_price`).
- Not mechanized: the comparison gadget's internals (taken as given after the masked opening: Lemma 7 on paper), the validity proof, the fill phase, and the composition into Theorem 1.

---

## 1. Model

### 1.1 Parameters and notation

- $\mathbb F=\mathrm{GF}(P)$, $P$ prime. Validators $V_1,\dots,V_n$, $n\ge 3f+1$, at distinct nonzero points $\alpha_1,\dots,\alpha_n\in\mathbb F$.
- A *sharing* $[x]$ is a polynomial $F_x\in\mathbb F[X]$ of degree at most $f$ with $F_x(0)=x$; $V_j$ holds $x_j=F_x(\alpha_j)$. Linear combinations with public coefficients are computed locally.
- Price levels $0,\dots,N-1$, $N=2^k$. Tickets $1,\dots,B$ in a public order fixed at reservation, before any order is sealed.
- An *order* (block) is $o=(L_o,q_o,\varsigma_o)$: $q_o$ units bid at limit $L_o$, and, if $\varsigma_o=1$ (sells), $q_o$ units of supply. A selling block's bid is the buy-back of its own units: it keeps them at prices below $L_o$. Unit dots have $q_o=1$. Quantities are below $2^b$ ($b=0$ means unit dots).
- For a book $\mathcal B$: $D_>(p)=\sum_o q_o[L_o>p]$ (strict demand), $U(p)=\sum_o q_o[L_o=p]$, $D_\ge(p)=D_>(p)+U(p)$, $S=\sum_o q_o\varsigma_o$ (supply), $E(p)=D_>(p)-S$ (excess), and
$$p^\star(\mathcal B)=\min\{p\ge 0: D_>(p)\le S\}.$$
- *Field-size conditions.* Let $q_{\max}=2^b-1$ (1 for unit dots).
  - (F1) $N<P$ and $2^b\le P$: needed to extract a well-formed block (Lemma 5c).
  - (F2) $2Bq_{\max}+1\le P$: the search comparison, $|E(p)|\le Bq_{\max}$; and, in cheap mode, the owner's reading of its turn, $|\mathit{turn}_o|\le Bq_{\max}$. The product $q_o\,\mathit{turn}_o$ may wrap around modulo $P$. That does no harm, because the owner divides by $q_o\ne0$ in $\mathbb F$ before it reads an integer.
  - (F3) $2B+1\le P$: the certificate-mode turn comparison.
  - (F4) $n<P$.
  The validity proof may live in an extension $\mathbb K\supseteq\mathbb F$ (REPORT §2.2; 2019/188 Remark 4.6 [READ]); Write $e=[\mathbb K:\mathbb F]$; $e=1$ in `frel.py`. An element of $\mathbb K$ is shared as $e$ sharings over $\mathbb F$, one per limb, and opening it is $e$ openings.
  - The degree check must live in $\mathbb K$ too. With $|\mathbb F|=2^{13}-1$, $N=256$ and unit dots, a challenge $\lambda\in\mathbb F$ gives only $D/(|\mathbb F|-1)=1038/8190\approx 13\%$ ($e=3$). With $\lambda\in\mathbb K$ it is $1038/2^{39}\approx2^{-29}$, which is larger than the $2^{-30}$ of the validity proof that REPORT §2.2 quotes. `cost_model.py` already charges the check in $\mathbb K$, and the Rust port uses an extension challenge and mask [READ `function-release-rs/REPORT.md`].

### 1.2 Communication, time, adversary

- **Bulletin board $\mathcal F_{\rm BB}$.** Every post is signed by its validator and totally ordered. Rounds are synchronous: every honest post of round $r$ is on the board before any validator posts for round $r+1$. A post rides on a vote; a validator posts round $r+1$ after it has committed the block that carries round $r$ [READ REPORT §5; L19 §6 via REPORT]. The adversary is *rushing*: it sees the honest posts of a round before choosing its own.
- **Static, malicious adversary** $\mathcal A$: corrupts a set $C$ of validators with $|C|\le f$ and a set $A$ of traders, all before the batch. Corrupted parties deviate arbitrarily. Without loss of generality $|C|=f$: a simulator for a superset of the corrupted validators gives one for the subset by forgetting.
- **Adaptive corruption** is treated in §8.

### 1.3 Ideal resources (the hybrid model)

Named assumptions. Each is an ideal functionality here; its realization is outside this proof.

- **(A1) Ticketed share delivery $\mathcal F_{\rm ch}$.** For ticket $o$, its owner sends one vector to each $V_j$, delivered privately and authenticated. Command $\mathsf{show}(o,j)$: $V_j$ publishes what it received for ticket $o$, and the board guarantees it is exactly what the owner sent (binding). A show concerns one ticket only. *Realization:* per-ticket keys (L17 §2.3), ML-KEM wraps and digest-keyed pads of route M, the rule refusing a batch that repeats a KEM ciphertext [READ REPORT §7, `Linear_Release.thy` part 2: `ciphertext_once`, `member_sum_split`]. Showing is releasing the ticket key for that order. Its error $\varepsilon_{\rm ch}$ comes from IND-CCA of ML-KEM and the binding of the wrap; it is not bounded here.
- **(A2) Preprocessing $\mathcal F_{\rm prep}$.** Before the batch it deals fresh, independent degree-$f$ sharings of: uniform masks; Beaver triples $(a,b,ab)$ with $a,b$ uniform; for each comparison, a uniform $r$ together with one-hot tables of the two digits of $r$. Each item is used once. The adversary may choose the corrupted validators' shares of each item; the secrets are uniform and hidden. $\varepsilon_{\rm prep}$ is the error of a protocol realizing it (REPORT §9 item 2, open).
- **(A3) Beacon $\mathcal F_{\rm beacon}$.** After every dealing of the batch is delivered, it publishes independent uniform values: per order $t_o\in\mathbb K\setminus\{0,\dots,M\}$ and $\lambda_o\in\mathbb K\setminus\{0\}$, and the certificate coefficients $\gamma$ (certificate mode).
- **No random oracle.** One would enter only if the beacon, or the joint randomness of the shorter proof of REPORT §9 item 7, were derived by hashing.

### 1.4 Security notion

$\mathrm{REAL}_{\Pi,\mathcal A}(X)$ is the joint distribution of $\mathcal A$'s view and the honest parties' outputs, where $X$ is the honest traders' orders. $\mathrm{IDEAL}_{\mathcal F,\mathcal S}(X)$ is the same with the ideal functionality $\mathcal F_{\rm price}$ (§3) and a simulator $\mathcal S$. $\Pi$ is $\varepsilon$-secure if for every $\mathcal A$ there is $\mathcal S$, polynomial in the running time of $\mathcal A$ and the size of $\Pi$, with $\Delta(\mathrm{REAL},\mathrm{IDEAL})\le\varepsilon$ for every $X$ ($\Delta$ is statistical distance). This is standalone security with guaranteed output delivery (Canetti 2000, the sequential-composition model).

## 2. The protocol $\Pi_{\rm frel}$

This follows `frel.py` line by line. `mode` is `"value"` (cheap mode, owners clamp) or `"bit"` (certificate mode, unit dots).

**Opening.** $\mathsf{Open}([x])$: each $V_j$ posts $x_j$. The opened value is $D(0)$, where $D$ is the polynomial of degree at most $f$ that agrees with at least $2f+1$ posts (`Engine.decode`). If none exists after the round, the opening is *undecodable*.

**P0. Dealing.** The owner of order $o$ shares, by $\mathcal F_{\rm ch}$, the coordinates:
- $w_o\in\mathbb F^N$ ($q_o$ at $L_o$, else 0) and $s_o=q_o\varsigma_o$;
- if $b>0$: $q_o$ and its bits $\beta_{o,0..b-1}$;
- uniform $\rho_o\in\mathbb F$ (the pad) and uniform $\sigma_o,\sigma'_o,\mu_o\in\mathbb K$;
- the $M+1$ coefficients of the quotient $Q_o$ (P1). The number of gates is $M=N+1+b$.

`frel.py` shares $x$ directly. Route M's wire form, publishing $y=x+r$ and sharing $r$, gives the same joint distribution of corrupted shares and public data: $y$ is uniform and independent, and the sharing of $x$ is $y$ minus the sharing of $r$ (`Linear_Release.view_depends_only_on_sum` is the mechanized form).

**P1. Validity** (per order; `Engine.validity`). Gate $j$ multiplies two affine forms of the coordinates. The left inputs are $w_o[k]$, $s_o$, $\beta_{o,j}$; the right inputs are $w_o[k]-q_o$, $s_o-q_o$, $\beta_{o,j}-1$, with $q_o\equiv1$ for unit dots. Let $f_o,g_o$ be the polynomials of degree at most $M$ with $f_o(0)=\sigma_o$, $g_o(0)=\sigma'_o$ and the left and right inputs of gate $j$ at $j=1..M$. Let $Z=\prod_{j=1}^M(X-j)$ and $Q_o=f_og_o/Z$. With the beacon's $t=t_o$ and $\lambda=\lambda_o$, open:
1. $f_o(t)$ and $g_o(t)$: linear in the shares by Lagrange interpolation on the nodes $0..M$ (2019/188 Fact 4.4 [READ]);
2. $Q_o(t)=\sum_i Q_{o,i}t^i$;
3. the linear zeros $\sum_k w_o[k]-q_o$ and, if $b>0$, $q_o-\sum_j 2^j\beta_{o,j}$;
4. the degree check $\mu_o+\sum_{i=1}^{D}\lambda^i x_{o,i}$ over all other shared base-field coordinates $x_{o,1..D}$, the limbs of $\sigma_o,\sigma'_o$ and $Q_o$ included: $D=N+2+[b>0](1+b)+2e+e(M+1)$ (for $e=1$, the list `coords` in `frel.py`).

Accept iff every opening decodes, the zeros are zero, and $Z(t)Q_o(t)=f_o(t)g_o(t)$.

*Blame.* A validator whose post in one of these openings is off the decoded polynomial must $\mathsf{show}(o,j)$. If the shown values reproduce its post, the owner is convicted and $o$ is rejected. If they do not, or it does not show, the validator is marked faulty (`_check_posts`). An undecodable opening rejects $o$.

Let $\mathcal L$ (live) be the accepted orders and $R$ the rejected tickets; $R$ is public.

**P2. Price** (`Engine.search`). $lo=0$, $hi=N-1$. For $k$ steps: $mid=\lfloor(lo+hi)/2\rfloor$. Let $[E(mid)]=\sum_{o\in\mathcal L}\big(\sum_{l>mid}[w_o[l]]-[s_o]\big)$, linear and never opened. Run the comparison C3 on it (below) and open the sign bit $\beta$. If $\beta=1$ then $lo\leftarrow mid+1$, else $hi\leftarrow mid$. Output $p=lo$.

*Comparison C3* (`Engine.gt0`; L25 §3.4 [READ]) on $[v]$ with $|v|\le\mathit{bound}$, $2\,\mathit{bound}+1\le P$:
1. Take a preprocessed $[r]$ and the one-hot tables $[\mathbb 1_{r_h=j}]_{j<L_h}$, $[\mathbb 1_{r_l=j}]_{j<L_l}$, where $r=r_hL_l+r_l$ and $L_hL_l\ge P$. Open $c=v+r$.
2. Let $lo'=c-\mathit{bound}$ and $hi'=c-1$ (mod $P$). Compute
$$[\mathbb 1_{r<a}]=\sum_{j<a_h}[\mathbb 1_{r_h=j}]+[\mathbb 1_{r_h=a_h}]\cdot\sum_{j<a_l}[\mathbb 1_{r_l=j}]\qquad(a=a_hL_l+a_l),$$
with one Beaver product when $a_l\ne0$, for $a=hi'+1$ and $a=lo'$. The output is $[\beta]=[\mathbb 1_{r<hi'+1}]-[\mathbb 1_{r<lo'}]+[lo'>hi']$.

**P3. Fills** (`Engine.allocate`). Let $p=p^\star$. Then $[\mathit{left}]=-[E(p)]$. In ticket order, $[\mathit{turn}_o]=[\mathit{left}]-\sum_{o'<o}[w_{o'}[p]]$.
- *Cheap mode:* $[v_o]=[w_o[p]]\cdot[\mathit{turn}_o]$ (one Beaver product).
- *Certificate mode* (unit dots): first $[a_o]=$ C3 on $[\mathit{turn}_o]$, kept hidden. Then $[c_o]=[\mathrm{strict}_o]+[w_o[p]]\cdot[a_o]$, where $[\mathrm{strict}_o]=\sum_{l>p}[w_o[l]]$. Then open
$$\mathit{cert}=\gamma_0\Big(\sum_o c_o-S\Big)+\sum_o\gamma_o\,(c_o-\mathrm{strict}_o)(\mathrm{strict}_o+w_o[p]-c_o)$$
(one product per order); abort if $\mathit{cert}\ne0$. Set $[v_o]=[c_o]$.
- Open $z_o=v_o+\rho_o$ for every live $o$.

**P4. Delivery.** Owner $o$ computes $v_o=z_o-\rho_o$. In cheap mode its fill is $q_o$ if $L_o>p$; $\min(\max(v_o/q_o,0),q_o)$ if $L_o=p$, lifting $v_o/q_o$ to $(-P/2,P/2)$; and $0$ otherwise. In certificate mode its fill is $v_o$.

## 3. The ideal functionality $\mathcal F_{\rm price}^{\rm mode}$

1. Receive $o=(L_o,q_o,\varsigma_o)$ from each honest trader. From $\mathcal S$, receive for each corrupted ticket either a well-formed block or $\bot$.
2. Let $R$ be the tickets with $\bot$ and $\mathcal L$ the rest, in ticket order. Compute $p^\star=p^\star(\mathcal L)$, $\mathit{left}=S-D_>(p^\star)$, and $\mathit{turn}_o=\mathit{left}-\sum_{o'<o,\,o'\in\mathcal L}q_{o'}[L_{o'}=p^\star]$.
3. Output $(B,R,p^\star)$ to everyone. Output to the owner of each $o\in\mathcal L$:
   - cheap mode: $y_o=[L_o=p^\star]\,q_o\,\mathit{turn}_o$;
   - certificate mode: $y_o=\mathrm{fill}_o=[L_o>p^\star]+[L_o=p^\star][\mathit{turn}_o>0]$.

There is no abort command: output delivery is guaranteed.

## 4. Lemmas

Throughout, $H=[n]\setminus C$, $|H|\ge 2f+1$.

**Lemma 1 (Shamir, shift form).** Let $q\in\mathbb F[X]$ have degree at most $f$, $q(0)=1$ and $q(\alpha_c)=0$ for $c\in C$. For instance $q=\prod_{c\in C}(1-X/\alpha_c)$. For every $\delta$, the map $F\mapsto F+\delta q$ is a bijection of the polynomials of degree at most $f$. It moves the secret by $\delta$ and fixes every corrupted share. Hence, for uniform coefficients, the corrupted shares of a sharing are uniform on $\mathbb F^{|C|}$ and independent of its secret. Fresh sharings are independent of each other.

*Proof.* $(F+\delta q)(0)=F(0)+\delta$ and $(F+\delta q)(\alpha_c)=F(\alpha_c)$. The inverse map is $F\mapsto F-\delta q$, and $\deg q\le f$. Uniformity: for a fixed secret, the bijection carries the uniform coefficients of secret $x$ onto those of secret $x+\delta$, preserving the corrupted shares. $\square$
*Mechanized:* `Linear_Release.vanishing_poly`, `shamir_eval_shift`, `shift_order_rand`; `Function_Release.move_uniform`, `oshare_move`.

**Lemma 2 (posts carry nothing).** If $|C|=f$, every share $F(\alpha_j)$ of a polynomial $F$ of degree at most $f$ is a fixed linear function of $F(0)$ and $(F(\alpha_c))_{c\in C}$.

*Proof.* The $f+1$ nodes $\{0\}\cup\{\alpha_c\}$ are distinct, because the $\alpha$ are distinct and nonzero. Lagrange interpolation on them determines $F$. $\square$
[RAN `test_adversary_recomputes_honest_posts`: 171 openings at $n=7$.]

**Lemma 3 (robust opening).** Suppose the honest posts of an opening are the shares of one polynomial $F$ of degree at most $f$, and at most $f$ other posts are arbitrary or missing. Then $F$ is the unique polynomial of degree at most $f$ agreeing with at least $2f+1$ posts, so the opening decodes to $F(0)$. There are $f+1$ arbitrary posts that make it decode to another value or to nothing.

*Proof.* $F$ agrees with the $|H|\ge 2f+1$ honest posts. Let $G$ agree with at least $2f+1$ posts. At most $f$ of them are corrupted, so $G$ agrees with $F$ at $f+1$ honest points, and $G=F$. Tightness: with $n=3f+1$ and $f+1$ corrupted, the corrupted posts can follow a polynomial $G\ne F$ that agrees with $F$ at $f$ honest points. Then $G$ agrees with $2f+1$ posts. $\square$
All honest parties read the same board, so they decode the same values. [RAN `test_wrong_and_missing_posts`.]

**Lemma 4 (degree check and blame).** Call the dealing of $o$ *consistent* if, for every coordinate, the values received by the validators in $H$ lie on one polynomial of degree at most $f$. Its *extraction* $\hat x_o$ is the value of those polynomials at $0$.
- (a) If the dealing is consistent, then in every validity opening of $o$ no honest validator is off the decoded polynomial, $o$ is never rejected for inconsistency, and every opening decodes to the correct linear function of $\hat x_o$. A corrupted validator that posts off the polynomial and shows reveals its own share and is marked faulty. In particular an honest order is never rejected by blame.
- (b) If the dealing is inconsistent, $o$ is accepted with probability at most $D/(|\mathbb K|-1)$ over $\lambda_o$.
- (c) Shows reveal only values that honest validators received for tickets of corrupted owners, which $\mathcal S$ holds.

*Proof.* (a) By Lemma 3 the decoded polynomial is the honest one, so no honest validator is off it. A corrupted $V_j$ that is off it and shows: by (A1) the show is what $V_j$ received, which lies on the honest polynomial, so it does not reproduce $V_j$'s post and the rule marks $V_j$ faulty.
(b) Let $W\subseteq\mathbb K^H$ be the space of evaluation vectors on $H$ of polynomials over $\mathbb K$ of degree at most $f$, and $\pi:\mathbb K^H\to\mathbb K^H/W$ the quotient map. A vector in $\mathbb F^H$ lies in $W$ iff it is the evaluation of such a polynomial over $\mathbb F$. A $\mathbb K$-valued opening lies in $W$ iff each of its limbs does. Let $h_0$ be the vector of honest shares of $\mu_o$ and $h_1,\dots,h_D$ those of the other coordinates. Read the limbs of $h_0$ together as one vector in $\mathbb K^H$. The honest posts of the degree check form $h_0+\sum_i\lambda^ih_i$. By inconsistency some $\pi(h_{i^*})\ne0$. Take a linear functional $\varphi$ with $\varphi(\pi(h_{i^*}))\ne0$. Then $g(\lambda)=\sum_{i=0}^D\lambda^i\varphi(\pi(h_i))$ is a nonzero polynomial of degree at most $D$, so it has at most $D$ roots. If $g(\lambda)\ne0$, the honest posts are not on one polynomial of degree at most $f$. Then either no polynomial agrees with $2f+1$ posts, and $o$ is rejected, or one does. In the latter case it agrees with at least $f+1$ honest posts but not with all of them, by the same argument as Lemma 3. Some honest $V_j$ is off it and shows; its show reproduces its post, and $o$ is rejected.
(c) By (a), only orders with inconsistent dealings make an honest validator show. Honest owners deal consistently. $\square$
[RAN `test_inconsistent_sharing_is_rejected`, `test_two_polynomials_decode_two_ways`.]

**Lemma 5 (the validity proof).** For an order with consistent dealing and extraction $\hat x_o$:
- (a) *Completeness.* If $\hat x_o$ is well formed, every gate output is $0$, so $Z\mid f_og_o$; the honest owner's $Q_o$ passes, and the zeros are $0$.
- (b) *Soundness.* If some gate output or linear zero is nonzero, $o$ is accepted with probability at most $2M/(|\mathbb K|-M-1)$ over $t_o$, whatever quotient coefficients the owner shared.
- (c) *Extraction.* Under (F1), if every gate output and linear zero is $0$, then $\hat x_o$ is a well-formed block: $w_o=q_o e_{L_o}$ for one $L_o$ (or $w_o=0$ when $q_o=0$), $s_o\in\{0,q_o\}$, and $q_o=\sum_j2^j\beta_j\in[0,2^b)$.
- (d) *Zero knowledge.* Fix the book, the beacon and the value $\mathit{fill}_o$ that P3 will open under $\rho_o$. Then $(\sigma_o,\sigma'_o,\rho_o,\mu_o)\mapsto(f_o(t),g_o(t),z_o,\mathrm{deg}_o)$ is a bijection of $\mathbb K\times\mathbb K\times\mathbb F\times\mathbb K$. $Q_o(t)=f_o(t)g_o(t)/Z(t)$, and the zeros are $0$.

*Proof.* (a) Immediate; $Q_o$ has degree at most $2M-M=M$.
(b) A nonzero linear zero rejects. If gate $j$ is nonzero, $(f_og_o)(j)\ne0=(Z\hat Q_o)(j)$. So $f_og_o-Z\hat Q_o$ is nonzero, of degree at most $2M$ (since $\deg\hat Q_o\le M$), and vanishes at most at $2M$ points of $\mathbb K$. $t$ is uniform on $|\mathbb K|-M-1$ points. By Lemma 4(a) the opened values are $f_o(t)$, $g_o(t)$, $\hat Q_o(t)$ of the extraction. This is the argument of 2019/188 Thm 4.3 [READ] with the proof polynomial replaced by its quotient by $Z$. Our gates are all at depth one, so no induction over gates is needed.
(c) $w[k](w[k]-q)=0$ gives $w[k]\in\{0,q\}$. Then $\sum_kw[k]=q$ gives $mq=q$ with $m=\#\{k:w[k]=q\}\le N<P$; if $q\ne0$ then $m=1$. Next, $s(s-q)=0$. The bits are in $\{0,1\}$, so $\sum_j2^j\beta_j<2^b\le P$ is the integer $q$.
(d) $f_o(t)=L_0(t)\sigma_o+(\text{terms in the order})$ with $L_0(t)=\prod_{j=1}^M\frac{t-j}{-j}\ne0$ because $t\notin\{1..M\}$; likewise for $g_o$. $z_o=\mathit{fill}_o+\rho_o$. $\mathrm{deg}_o=\mu_o+(\text{a function of }\sigma_o,\sigma'_o,\rho_o\text{ and the order})$; it depends on $\sigma,\sigma'$ also through $Q_o$. Solve in the order $\sigma,\sigma',\rho,\mu$: the system is triangular with unit or nonzero diagonal. $Z(t)\ne0$ because $t\notin\{1..M\}$. $\square$
[RAN `test_soundness_error_exhaustive` (7/25 against the bound 10/25 in GF(31)); `test_valid_order_validity_view_exhaustive`; `test_malformed_*`.]

**Lemma 6 (Beaver product).** With a triple $([a],[b],[ab])$, opening $d=x-a$ and $e=y-b$ and setting $[z]=[ab]+d[b]+e[a]+de$ gives $z=xy$. For fixed $x,y$ the map $(a,b)\mapsto(d,e)$ is a bijection of $\mathbb F^2$. The corrupted shares of $[z]$ are computed from theirs of $[a],[b],[ab]$ and the public $d,e$. $\square$ (Beaver 1991.) [RAN `test_gadgets_exhaustive`, product part.]

**Lemma 7 (comparison C3).** Let $|v|\le\mathit{bound}$ and $2\,\mathit{bound}+1\le P$.
- (a) The output secret is $[v\in\{1..\mathit{bound}\}]$, the integer sign.
- (b) For fixed $v$, the map from the gadget's preprocessed secrets $(r,a_1,b_1,\dots)$ to its openings $(c,d_1,e_1,\dots)$ is a bijection. It is triangular: $c=v+r$, then each $d_i=x_i-a_i$ and $e_i=y_i-b_i$, where $x_i,y_i$ are table sums determined by $r$ and $c$. The number of products, $0$ to $2$, depends on $c$ only.

*Proof.* (a) $r=c-v$. Since $v\mapsto c-v$ is injective on $[-\mathit{bound},\mathit{bound}]$, $v\in[1,\mathit{bound}]$ iff $r$ lies in the cyclic interval $[c-\mathit{bound},c-1]$. For $lo'\le hi'$ that is $\mathbb 1_{r<hi'+1}-\mathbb 1_{r<lo'}$. When the interval wraps, add $1$. Finally $r<a$ iff $r_h<a_h$, or $r_h=a_h$ and $r_l<a_l$, which is the table formula. (b) Lemma 6 for each product, after $r$ is fixed. $\square$
[RAN `test_gadgets_exhaustive`: four digit shapes in GF(7); L25 `sims.py` S3 per L25.]

**Lemma 8 (the price; mechanized).** For any book of blocks with limits below $N$:
- (a) $E$ is non-increasing, and $E(p)>0\iff p<p^\star$ (`sign_threshold`). Also $p^\star<N$ (`price_lt`).
- (b) The bisection of P2 with $lo=0$, $hi=N-1$ and $k$ steps returns $p^\star$, and its run, the sequence of (midpoint, bit), equals the run on the predicate $p\mapsto[p<p^\star]$. So the run is a function of $p^\star$ (`bisect_threshold`, `bisect_threshold_run`, `search_finds_price`, `run_orders`).
- (c) $p^\star$ is the least equilibrium price (Theorem 2(b)).

*Proof.* (a) Each term $q_o[L_o>p]$ is non-increasing in $p$. If $p<p^\star$, then $D_>(p)>S$ by minimality. If $p\ge p^\star$, then $D_>(p)\le D_>(p^\star)\le S$. A minimum exists because $D_>(\max_oL_o)=0\le S$.
(b) Invariant: $lo\le p^\star\le hi$ and $hi-lo<2^{\text{steps left}}$. If $mid<p^\star$ the bit is $1$ and $mid+1\le p^\star$; otherwise $p^\star\le mid$. The width roughly halves: $hi-(mid+1)$ and $mid-lo$ are both below $2^{k-1}$ when $hi-lo<2^k$. At $0$ steps, $lo=hi=p^\star$. The run depends on the predicate only, and the predicate equals $p\mapsto[p<p^\star]$. $\square$
[RAN `test_matches_reference_*`, `test_price_search_exhaustive`.]

**Lemma 9 (masked transcript; the lemma the toy check instantiates).** Let the honest coins be $\omega=(\zeta,\kappa)$. Here $\zeta$ is the designated secrets below, uniform and independent. $\kappa$ is the corrupted shares of every fresh sharing that an honest owner or $\mathcal F_{\rm prep}$ deals. With $|C|=f$, each such sharing is determined by its secret and $\kappa$ (Lemma 2). Every secret that is not designated is a function of $X$ and $\zeta$: a table entry is a digit indicator of its $r$; a triple's third secret is $ab$. Consider a protocol whose openings $o_1,\dots,o_m$ are of two kinds, given a fixed adversary and beacon, where $\xi$ stands for the corrupted dealings and everything $\mathcal A$ has posted so far:
- *masked:* $o_\ell=\eta_\ell\zeta_\ell+\phi_\ell(X,\zeta_{\prec\ell})$. Here $\zeta_\ell$ is a fresh uniform secret designated for opening $\ell$ alone, and $\eta_\ell\ne0$ is public. Under a fixed strict order $\prec$ on the designated secrets, $\phi_\ell$ depends only on the input $X$ and on the designated secrets before $\zeta_\ell$. The functions $\phi_\ell$ and $\eta_\ell$ may depend on earlier opened values.
- *determined:* $o_\ell=\psi_\ell(\mathrm{Out}(X),o_{<\ell},\xi)$, where $\mathrm{Out}(X)$ is everything the ideal functionality reveals to the adversary.

Then:
- (i) For fixed $X$ and fixed non-designated coins, the masked openings are uniform on $\mathbb F^u$. They are independent of $X$ and of the non-designated coins, including every corrupted share of every fresh sharing.
- (ii) If $\mathrm{Out}(X)=\mathrm{Out}(X')$, the following map $\tau$ on the honest coins is a bijection with $\mathrm{View}(X',\tau(\omega))=\mathrm{View}(X,\omega)$ for every $\omega$. $\tau$ keeps every corrupted share of every fresh sharing. In $\prec$ order it sets
$$\zeta'_\ell=\zeta_\ell+\eta_\ell^{-1}\big(\phi_\ell(X,\zeta_{\prec\ell})-\phi_\ell(X',\zeta'_{\prec\ell})\big),$$
and it moves each fresh sharing's polynomial by (new secret minus old secret) times $q$ (Lemma 1). Hence $\mathrm{View}(X)$ and $\mathrm{View}(X')$ are identically distributed.

*Proof.* (i) In $\prec$ order, each $\zeta_\ell\mapsto o_\ell$ is an affine bijection for fixed earlier values, so the whole map is triangular with nonzero diagonal $\eta_\ell$, a bijection of $\mathbb F^u$. The designated secrets are uniform and independent of the non-designated coins, so their image is uniform. Corrupted shares of fresh sharings are independent of all secrets (Lemma 1), and the masked openings are functions of the secrets.
(ii) $\tau$ is triangular in $\prec$, so it is invertible step by step. Lemma 1 makes each polynomial move a bijection that fixes the corrupted shares. By induction over the rounds:
- the adversary's view up to round $r$ is the same in both runs, so its actions in round $r$ are the same;
- every masked opening is equal by the choice of $\zeta'_\ell$;
- every determined opening is equal because its arguments are;
- the corrupted shares are equal by construction;
- every honest post is equal by Lemma 2.

The probability statement follows because a bijection preserves the uniform distribution. $\square$

This is the forced check of `test_frel.py` (`forced_pair`, REPORT §4): "keep the values at C for every sharing … with each fresh mask moved so that every opened value equals A's". The check builds $\tau(\omega)$ for two seeds per pair and verifies (ii) on them. A `ForcingFailed` is a determined opening that differs, so the outputs differ. The REPORT's "INFERRED for the bijection" is (ii)'s triangularity. `frel.py` moves $\mu_o$ before $\rho_o$, in protocol order, and compensates $\mu_o$ when $\rho_o$ moves (the `also` argument). That is the same map with $\rho\prec\mu$. Section 9 maps each test to its lemma.

## 5. Theorem 1 and its proof

**Theorem 1.** Under (A1)–(A3), (F1)–(F4) and $n\ge 3f+1$, $\Pi_{\rm frel}$ (either mode) is $\varepsilon$-secure for $\mathcal F_{\rm price}^{\rm mode}$ against static malicious adversaries corrupting at most $f$ validators and any set $A$ of traders, with
$$\varepsilon=\sum_{o\in A}\Big(\frac{2M}{|\mathbb K|-M-1}+\frac{D}{|\mathbb K|-1}\Big).$$
In words: the joint view of a coalition of at most $f$ validators and any traders is simulatable from $(p^\star,B,R)$, the corrupted traders' own orders and their outputs $y_o$.

### 5.1 Classifying the openings of $\Pi_{\rm frel}$

The designated secrets and the order $\prec$: for each honest order, $\sigma_o\prec\sigma'_o\prec\rho_o\prec\mu_o$; for preprocessing, protocol order. Each line below holds outside the bad event of §5.3; the right column names the argument.

| Opening | Kind | Designated secret | Why |
|---|---|---|---|
| honest $f_o(t)$, $g_o(t)$ | masked | $\sigma_o$, $\sigma'_o$ | Lemma 5(d) |
| honest $Q_o(t)$ | determined | | $=f_o(t)g_o(t)/Z(t)$, Lemma 5(a) |
| honest zeros | determined | | $=0$ |
| honest degree check | masked | $\mu_o$ | Lemma 5(d), after $\sigma,\sigma',\rho$ |
| corrupted order's validity openings | determined | | functions of its dealing and the beacon (Lemma 4(a)) |
| search: $c$ of a comparison | masked | that comparison's $r$ | $c=E(mid)+r$ |
| any Beaver $d$, $e$ | masked | the triple's $a$, $b$ | Lemmas 6, 7(b); the value multiplied is a secret fixed by $X$ and earlier designated secrets |
| sign bit at step $s$ | determined | | $[mid_s<p^\star]$; $mid_s$ is a function of earlier bits (Lemmas 7(a), 8) |
| turn comparisons and products (certificate mode) | masked | $r$, $a$, $b$ | as above |
| certificate | determined | | $=0$ for well-formed live orders (Theorem 3(d)) |
| $z_o$, honest owner | masked | $\rho_o$ | $z_o=v_o+\rho_o$ |
| $z_o$, corrupted owner | determined | | $=y_o+\hat\rho_o$; $y_o$ is its ideal output, $\hat\rho_o$ part of its extracted dealing |

Two checks remain:
- *Each designated secret is designated once.* $\rho_o$ also enters the degree check, but there it is not designated: $\mu_o$ is, and $\rho_o\prec\mu_o$. A comparison's $r$ also determines its tables, which are separate sharings whose secrets are functions of $r$; they enter openings only through Beaver differences, masked by later $a,b$.
- *Secrets of non-opened values are correct.* Every non-opened derived sharing (excess, turn, product outputs, comparison outputs) has as its secret the clear-text value on the extracted book (Lemmas 6, 7(a)). So each $\phi_\ell$ and $\psi_\ell$ above is a function of the stated arguments only.

The shape of the protocol, meaning the number of openings, rounds and products, depends only on $B$, $N$, $b$, the mode and opened values (Lemma 7(b)). So nothing leaks through timing in the synchronous model.

### 5.2 The simulator

$\mathcal S$ runs $\mathcal A$ and plays every honest party:
1. **Dealing.** For each honest order and each preprocessed item, give $\mathcal A$ uniform corrupted shares (Lemma 1), or use the ones it chooses for preprocessed items (A2). Receive $\mathcal A$'s dealings to honest validators for corrupted tickets.
2. **Beacon.** Sample $t_o,\lambda_o,\gamma$ as $\mathcal F_{\rm beacon}$.
3. **Validity.**
   - For honest orders: sample $f_o(t),g_o(t),\mathrm{deg}_o$ uniform; set $Q_o(t)=f_o(t)g_o(t)/Z(t)$ and the zeros to $0$.
   - For corrupted orders: run the honest validators' code on the shares received, including blame and shows (Lemma 4(c)).
   - For every opening, honest posts come from Lemma 2, using the opened value and the corrupted shares of the opened sharing. Those shares are linear in the corrupted shares of fresh sharings and in earlier opened values. For a consistently dealt corrupted order, take the values at $\alpha_c$ of the polynomials that its honest shares determine, whatever $\mathcal A$ gave its own validators. Collect $\mathcal A$'s posts and decode as the protocol does.
   - Let $R$ be the rejected corrupted tickets. For each accepted one, extract $\hat x_o$ from the honest shares. If some accepted $\hat x_o$ is inconsistent or not well formed, output $\mathsf{fail}$.
4. **Ideal call.** Send $\hat x_o$ or $\bot$ for each corrupted ticket. Receive $(B,R,p^\star)$ and $y_o$ for $o\in A$.
5. **Search and fills.** For each opening in protocol order: if masked, sample it uniform; if determined, compute it by §5.1 from $p^\star$, the earlier bits, $0$, or $y_o+\hat\rho_o$. Honest posts by Lemma 2.
6. Output $\mathcal A$'s output.

### 5.3 Proof

Let $\mathsf{Bad}$ be the event that some corrupted ticket is accepted while its dealing is inconsistent or its extraction violates a gate or linear zero. Only the beacon is random in $\mathsf{Bad}$ once the dealings are fixed. By Lemma 4(b) and Lemma 5(b) and a union bound over $o\in A$, $\Pr[\mathsf{Bad}]\le\varepsilon$. $\mathcal S$ outputs $\mathsf{fail}$ exactly on $\mathsf{Bad}$.

Condition on $\neg\mathsf{Bad}$. Then:
- (1) every opening decodes to the value computed on the extracted book (Lemmas 3, 4(a));
- (2) every live order is a well-formed block (Lemma 5(c)), and honest orders are live (Lemma 4(a), Lemma 5(a));
- (3) the real $R$ equals the one $\mathcal S$ computes, since $\mathcal S$ runs the same code on the same data.

In the real execution the view is $\Phi_{\mathcal A}(\kappa,U,\mathcal D,\beta)$, where:
- $\kappa$ is the corrupted shares of all fresh honest and preprocessed sharings;
- $U$ is the masked openings;
- $\mathcal D$ is the determined openings;
- $\beta$ is the beacon;
- $\Phi_{\mathcal A}$ runs $\mathcal A$ and fills in honest posts by Lemma 2 and corrupted shares of derived sharings by linearity.

By Lemma 1, $\kappa$ is uniform and independent of all secrets. By Lemma 9(i) applied with the classification of §5.1, $U$ is uniform and independent of $(\kappa,X)$. By §5.1, $\mathcal D=\psi(\mathrm{Out},U,\xi,\beta)$, with the corrupted dealings $\xi$ a function of $\kappa$ and $\mathcal A$'s coins. $\mathcal S$ samples exactly this joint distribution. The honest parties' outputs are, in the real run, the correct functions of the extracted book (Theorem 3), and in the ideal run $\mathcal F$'s outputs on the same book; they are equal.

Hence $\mathrm{REAL}$ and $\mathrm{IDEAL}$ coincide on $\neg\mathsf{Bad}$, and $\Delta\le\Pr[\mathsf{Bad}]\le\varepsilon$. With $A=\emptyset$ there is no $\mathsf{Bad}$ and the equality is perfect. $\square$

**Remarks.**
- *Per attempt, not per batch.* $\varepsilon$ grows with the number of corrupted orders. At 256 levels with a cubic extension of the 13-bit field, the two terms are about $2^{-30}$ and $2^{-29}$ per order, $2^{-28.4}$ together. That is acceptable only because a rejected order forfeits its admission key (REPORT §7.3). That is an economic bound, not a cryptographic one. A proof field with $|\mathbb K|\ge2^{128}$ makes it cryptographic.
- *What $\mathsf{Bad}$ would cost.* If a malformed order were accepted, the signs need not be monotone and could reveal more than $p^\star$, at most $k$ bits per batch (REPORT §3.6). In certificate mode the certificate could fail, a book-dependent abort. Both are inside $\varepsilon$.
- *Corrupted traders gain no input dependence.* Before the beacon, $\mathcal A$'s view of honest orders is $\kappa$, independent of $X$. So its dealings are independent of $X$, as in the ideal world.

## 6. What the price says (Theorem 2)

### 6.1 The public

**Theorem 2.** For any book $\mathcal B$ of blocks with limits below $N$:
- (a) $p^\star=\min\{p:D_>(p)\le S\}$ and $p^\star\le N-1$.
- (b) Call $p$ an *equilibrium price* if there are fills $x_o$ with $x_o=q_o$ for $L_o>p$, $0\le x_o\le q_o$ for $L_o=p$, $x_o=0$ for $L_o<p$, and $\sum_ox_o=S$. The equilibrium prices are exactly the $p$ with $D_>(p)\le S\le D_\ge(p)$, and $p^\star$ is the least of them (`equilibrium_iff_interval`, `price_least_equilibrium`).
- (c) If $p^\star>0$, then $U(p^\star)>0$: some order with $q_o>0$ has $L_o=p^\star$ (`order_at_price`). Moreover $D_>(p^\star-1)>S\ge D_>(p^\star)$. If $p^\star=0$, the only statement is $D_>(0)\le S$.
- (d) A price is published whether or not anything trades.
  - One buyer at $b$ and one seller at $s>b$ clear at $p^\star=b$ with no trade (`no_trade_example`).
  - A buyer and a seller both at $b$ clear at $b$ with one unit traded if the buyer's ticket is first, and with none if the seller's is first (`tie_order_example`).
  - These are books with the same $B$ and $p^\star$ and different volumes. By Theorem 1 with $A=\emptyset$ their public views are identically distributed. The same holds against any $f$ validators.
- (e) *Books that do not cross.* Count orders of positive quantity. If no buyer's limit is above any seller's limit, then $p^\star$ is exactly the highest limit of a buyer, or $0$ if there is no buyer (`price_is_highest_bid`, `price_no_buyer`). When all bids are strictly below all asks, nothing trades: every seller's fill is its own quantity and every buyer's is $0$ (`no_trade_when_separated`). So a thin batch publishes one trader's exact limit although that trader bought nothing.
- (f) *Exactly what is revealed.* The public view determines $(B,R,p^\star)$; $p^\star$ is the final $lo$ of the opened bits. Given $(B,R,p^\star)$ it is independent of the book. So an observer with any prior over books has as posterior the prior conditioned on
$$\mathcal E_{p^\star}=\{\mathcal B:\ D_>(p^\star)\le S\ \wedge\ (p^\star=0\ \vee\ D_>(p^\star-1)>S)\},$$
and on the count $B$ and the rejected set. This holds for the public together with $f$ validators.

*Proof.* (a) Lemma 8. (b) Necessity: $x_o\ge q_o[L_o>p]$ and $x_o\le q_o[L_o\ge p]$; sum over $o$. Sufficiency: the tie rule of P3, below. Leastness: a $p<p^\star$ has $D_>(p)>S$. That $p^\star$ is an equilibrium price:
- if $p^\star=0$, then $D_\ge(0)=\sum_oq_o\ge S$, because every selling block bids for its own units;
- if $p^\star>0$, then $D_\ge(p^\star)=D_>(p^\star-1)>S$ on the integer grid.

(c) $U(p^\star)=D_>(p^\star-1)-D_>(p^\star)>S-S=0$. (d) Direct computation; the indistinguishability is Theorem 1. (e) Let $h$ be the highest buyer limit. At $p=h$ only sellers are strictly above, so $D_>(h)\le S$. At $p<h$ every seller is above $p$ and so is some buyer, so $D_>(p)>S$. With no buyer, $D_>(0)\le S$. If all asks are above $h$, then $D_>(h)=S$, so $\mathit{left}=0$ and no buyer is filled. (f) Theorem 1. $\square$

This is L18's one-dimensional instance [READ L18 §0, §2.3 item 1: "the price is information"; §1.5: least equilibrium prices exist and are unique for strong substitutes, Murota Thm 8.3 via L18]. For one good, (b) needs only the direct argument above. The equilibrium grid is the integer tick grid; integer prices suffice for integer bids (Murota fn 42, via L18).

### 6.2 Owners

**Proposition 2'.** Let $\mathit{left}=S-D_>(p^\star)\ge0$ and $U_{<o}=\sum_{o'<o}q_{o'}[L_{o'}=p^\star]$ over live orders.
- *Cheap mode.* Owner $o$ learns $y_o=[L_o=p^\star]\,q_o(\mathit{left}-U_{<o})$. An owner with $L_o\ne p^\star$ or $q_o=0$ learns nothing beyond $p^\star$ and its own order. An owner at $p^\star$ with $q_o>0$ learns the integer $\mathit{left}-U_{<o}$, which can be negative. Its fill $\min(\max(\cdot,0),q_o)$ is a function of it. The first live order at $p^\star$ in ticket order learns $\mathit{left}$ exactly. When $\mathit{left}-U_{<o}<0$, the owner also learns by how much the units ahead exceed what is left, which its fill ($0$) does not say.
- *Certificate mode* (unit dots). Owner $o$ learns only its fill: $[L_o>p^\star]$, which $p^\star$ already says, or, at $p^\star$, the bit $[\mathit{left}>U_{<o}]$.
- *Coalitions.* A coalition of owners learns the tuple of its members' outputs, by Theorem 1. A trader that keeps small orders at many levels learns one number about the margin per batch in cheap mode, one bit in certificate mode, plus the price every batch. Nothing here bounds what a sequence of batches reveals (REPORT §3.4, §9 item 8).

*Proof.* The ideal outputs of §3 and Theorem 1. $\square$ [RAN `test_view_with_the_adversarys_own_orders`: 6 classes in cheap mode and 5 in certificate mode, exactly the classes $(p^\star,y_o)$.]

## 7. Correctness and robustness (Theorem 3)

**Theorem 3.** Assume at most $f$ validators deviate in any way (wrong posts, silence, false shows) and (A1)–(A3).
- (a) *Robust openings.* Every opening decodes to its correct value, the same for all honest parties (Lemma 3). The rule tolerates any mix of at most $f$ wrong and missing posts. $f+1$ wrong posts can change a value or stop decoding (Lemma 3, tightness) [RAN `test_wrong_and_missing_posts`].
- (b) *Orders.* Honest orders are never rejected. A corrupted order with consistent, well-formed dealing is never rejected. Any other corrupted order is rejected except with probability $\frac{2M}{|\mathbb K|-M-1}+\frac{D}{|\mathbb K|-1}$ (Lemmas 4, 5). A rejected order changes nothing else: the batch clears as if it were absent [RAN `test_malformed_*`].
- (c) *Price.* The published price is $p^\star(\mathcal L)$, the least equilibrium price of the accepted book (Lemma 8, Theorem 2(b)).
- (d) *Fills.* Each owner's fill is the rule $x_o=q_o$ for $L_o>p^\star$; $\min(\max(\mathit{left}-U_{<o},0),q_o)$ for $L_o=p^\star$; $0$ otherwise. These fills are in every block's demand and sum to $S$, so they form an equilibrium allocation at $p^\star$ (`fills_demand`, `sum_fills`, `price_equilibrium`). Payments at the uniform price therefore sum to zero. In certificate mode the computed bits are the same rule for $q_o=1$, and the certificate opens $0$.
- (e) *No aborts.* Under (A2) every gadget is correct, so the batch never aborts. Output delivery is guaranteed.

*Proof.*
- (a) Lemma 3.
- (b) Lemmas 4 and 5. For a rejected order: P2 and P3 range over $\mathcal L$ only.
- (c) Lemma 8; the secret of each sign is correct by Lemma 7(a), (F2) and Lemma 3.
- (d) Cheap mode: $v_o=w_o[p^\star]\,\mathit{turn}_o$ by Lemma 6, so $v_o=0$ unless $L_o=p^\star$. Then $v_o/q_o=\mathit{turn}_o$ in $\mathbb F$ ($q_o\ne0$ and $q_o<P$ by (F1)), and $|\mathit{turn}_o|\le Bq_{\max}$, so (F2) makes the lift exact.
  - The `fills` recursion of the Isabelle theory passes $\max(\mathit{left}-U_{<o},0)$ to the $o$-th order at the price, because truncated subtraction composes: $(\ell\dot-a)\dot-b=\ell\dot-(a+b)$. So it computes the same rule.
  - Its sum is $D_>(p^\star)+\min(\mathit{left},U(p^\star))$ (`sum_fills`). By Theorem 2(b), $U(p^\star)\ge\mathit{left}$, so the sum is $D_>(p^\star)+\mathit{left}=S$.
  - Certificate mode: $a_o=[\mathit{turn}_o>0]$ by Lemma 7(a) and (F3); $c_o=\mathrm{strict}_o+w_o[p^\star]a_o$ is the same rule for $q_o=1$.
  - Each product term of the certificate is $0$, because $c_o$ lies in $\{\mathrm{strict}_o,\mathrm{strict}_o+w_o[p^\star]\}$. The conservation term is $0$ by the sum above.
- (e) From (d) and Lemmas 6 and 7. $\square$

**Soundness of the certificate** (relevant only against faulty preprocessing, outside (A2)). If some term of the certificate is nonzero, it opens $0$ with probability at most $1/(|\mathbb F|-1)$ over the $\gamma$, because it is then a nonzero linear form in them. This is a base-field bound: about $2^{-13}$ for the 13-bit field. A certificate that passes says that the fills are an equilibrium allocation at the published price. It does not say that the price is the *least* one, or that ticket priority was followed. So a bad table that moves the search to another equilibrium price is not caught. An abort is a book-dependent bit (REPORT §3.7).

**Late posts.** Theorem 3 assumes synchrony. Without it there are two cases.
- *Sharings dealt consistently* (every opening after P1, and all openings of honest orders). Decoding may run as posts arrive. A polynomial agreeing with $2f+1$ arrived posts agrees with $f+1$ honest ones, so it is the correct one. Liveness needs $2f+1$ agreeing posts.
- *The validity openings of a corrupted order.* Here early decoding is unsafe. An owner can deal $f+1$ honest validators one polynomial and the other $f$ honest validators something else. If the adversary delays those $f$ posts and its own $f$ validators back the first polynomial, then $2f+1$ posts agree, nobody is seen off the polynomial, and the order is accepted. Lemma 4(b) uses every honest post. After acceptance the late honest posts are off, and the adversary decides whether later openings decode.

So acceptance must wait for all honest posts, which is where synchrony is needed. Waiting for any $n-f$ posts is not enough. This qualifies REPORT §5, whose rule is stated for openings in general. [RAN `late_posts.py`, n = 4: with one honest post late during P1, the two-polynomial order of `test_two_polynomials_decode_two_ways` is accepted, and the corrupted validator then opens it as limit 1 or as limit 3. With the post on time it is rejected.]

**The exclusion rule.** The Rust port implements that wait and adds a rule of its own [READ `function-release-rs/src/lib.rs` `close`, `open_round`; `src/clear.rs` `validity`, `judge`, `settle`; `REPORT.md`, section of 22 December, item 6].
- The validity round closes when, for every order, every validator has posted or complained about its wrap, or after $\Delta$ blocks. Posts not on the board by then are dropped.
- A validator with a validity post missing at the close is *excluded*: none of its posts counts in any later opening of the batch. A validator that complained is not excluded; it must show.
- Decoding needs $2f+1$ agreeing counted posts, as before. An order with an undecodable validity opening is rejected.

The close is a block height, so every honest party computes the same excluded set. Write $H_{\rm in}\subseteq H$ for the honest validators that are not excluded and $s=|H|-(2f+1)\ge0$ for the slack ($s=0$ when $n=3f+1$ and $|C|=f$).

**Proposition 10.**
- (a) *Within the bound.* If every honest validity post is on the board within $\Delta$, then $H_{\rm in}=H$, and Theorems 1 and 3 hold for the protocol with the exclusion rule, with the same $\varepsilon$.
- (b) *Past the bound: what the rule keeps.* Assume nothing about when posts arrive. Let $o$ be an accepted order.
  - (i) $|H_{\rm in}|\ge f+1$, and in every validity opening of $o$ every post of $H_{\rm in}$ is on the decoded polynomial. No other polynomial of degree at most $f$ agrees with $2f+1$ counted posts.
  - (ii) Let $\mathcal T$ be the family of sets that the adversary can leave as $H_{\rm in}$, and $\varepsilon_o=\frac{2M}{|\mathbb K|-M-1}+\frac{D}{|\mathbb K|-1}$. Except with probability $|\mathcal T|\,\varepsilon_o$ over the beacon, if a corrupted order $o$ is accepted then its dealing is consistent on $H_{\rm in}$ and its extraction from the shares of $H_{\rm in}$ is a well-formed block. If at most $x$ honest validators can be made late, $|\mathcal T|\le\sum_{e\le x}\binom{|H|}{e}$.
  - (iii) Outside the event of (ii), every opening after P1 either decodes to its correct value on the book of accepted orders or does not decode. So a published price is $p^\star(\mathcal L)$ and a published fill is the rule of Theorem 3(d).
- (c) *Past the bound: what the rule does not keep.*
  - (i) *The factor $|\mathcal T|$ is real.* The adversary sees the beacon before it decides whose posts are late. With $n=4$, $f=1$ over GF(31), one dealing holds a different malformed order for each pair of honest validators. Choosing the late validator after the beacon gets it accepted at 14 of the 25 proof points, against the bound $10/25$ of Lemma 5(b) for a fixed honest set, and at none of the 750 beacons when all three honest posts are on time and the corrupted validator backs the first pair [RAN `exclusion.py`].
  - (ii) *Honest orders can be rejected.* If $|H_{\rm in}|<2f+1$, that is, more than $s$ honest validators are late, the corrupted validators decide order by order whether an honest order's validity openings decode. An undecodable one is rejected [RAN `exclusion.py`: one honest post late and one corrupted post wrong reject an honest order at $n=4$; either alone does not]. So the rejected set is chosen by ticket, without knowledge of the orders.
  - (iii) *The stall is permanent and can come after the price.* An excluded honest validator does not return. If $|H_{\rm in}|<2f+1$ the corrupted validators decide whether each later opening decodes. They can let the search finish and withhold the fills.

*Proof.* (a) Within the bound every honest validator posts or complains in time for every order, so none is excluded. An excluded validator is then corrupted, and excluding it is the same as its silence in every later opening, which Theorem 3 allows (Lemma 3 tolerates any mix of at most $f$ wrong and missing posts). In Theorem 1 the excluded set is a function of the board, which $\mathcal S$ computes as the honest parties do; the adversary's view is the same function of the same data. A corrupted validator that complains instead of posting must show, as in Lemma 4.
(b)(i) A decoded polynomial agrees with $2f+1$ counted posts. Excluded validators have none and at most $f$ are corrupted, so at least $f+1$ are from $H_{\rm in}$. A member of $H_{\rm in}$ that is off the decoded polynomial shows, its show reproduces its post by (A1), and $o$ is rejected. So for an accepted order all of $H_{\rm in}$ is on it. Another polynomial of degree at most $f$ agrees with it at no more than $f$ points of $H_{\rm in}$, so it has at most $2f$ counted posts.
(ii) Fix $T\subseteq H$ with $|T|\ge f+1$ and suppose $H_{\rm in}=T$. The proofs of Lemma 4(b) and Lemma 5(b), (c) go through with $T$ in place of $H$. They use only that a decoded polynomial agrees with $f+1$ posts of $T$ and that a member of $T$ off it shows. For $|T|=f+1$ every dealing is consistent on $T$, and the extraction is the interpolation of $T$'s shares. In both lemmas the set of bad beacon values depends on the dealing and on $T$ only, not on what the corrupted validators post. It has measure at most $\varepsilon_o$. The dealing is fixed before the beacon, but $H_{\rm in}$ is not, so take the union over $T\in\mathcal T$.
(iii) Honest orders are consistent on $H$. Outside the event of (ii) every accepted order is consistent on $H_{\rm in}$, with a well-formed extraction. Every later sharing is a public linear combination of dealt coordinates, preprocessed items (consistent by (A2)) and constants fixed by earlier opened values. So its shares on $H_{\rm in}$ lie on one polynomial of degree at most $f$, whose value at $0$ is the correct one by Lemmas 6 and 7, by induction over the openings. A polynomial that agrees with $2f+1$ counted posts agrees with $f+1$ of $H_{\rm in}$, so it is that polynomial.
(c) The runs cited. In (i) validators 1 and 2 hold shares of the order $A$ on one line, and validator 3 holds its share on that line plus $2(A-B)$, in every coordinate. So the line through validators 1 and 2 shares the order $A$ with $A$'s quotient, the line through 1 and 3 shares $B$ with $B$'s, and the line through 2 and 3 shares $4B-3A$. Each linear zero holds for all three. The corrupted validator posts on the line of the pair that is left, which makes $2f+1$ agreeing posts and nobody to blame. $\square$

**What this says about the port's claim.** Its report says that with the rule "a failed bound can then stall the batch but cannot let anyone choose the order's content". The argument it gives is (b)(i), and it is correct. What follows from it is (b)(iii): the content of an accepted order is fixed at the close, and the two-polynomial order of `late_posts.py` can no longer be opened both ways. The rule should stay. Three things in the sentence do not hold.
- *The content is chosen at the close, after the beacon.* Among the contents that the dealing holds for the sets in $\mathcal T$, the adversary picks one that passes. For $f=33$ and up to $f$ late honest validators, $|\mathcal T|\approx2^{66}$, so the bound of (b)(ii) is void at the 39-bit proof field ($\varepsilon_o\approx2^{-28}$). I expect a malformed order to be accepted there after about $2^{39}$ interpolations [INFERRED: each of the $\binom{67}{34}\approx2^{64}$ sets of $f+1$ honest validators passes at a given point with probability about $1/|\mathbb K|$, and the linear zeros hold for all of them at once; not run at that size]. A malformed order in the book costs what §5.3 says $\mathsf{Bad}$ costs. One late honest validator multiplies the error by at most $|H|+1$.
- *It is not a stall only.* By (c)(ii) the adversary can reject honest orders of its choice. It can thin the batch to one honest order next to its own, and Theorem 2(e) then gives it that order's limit. No field size helps here. I see no rule at $n=3f+1$ that avoids it, stays live against $f$ silent validators within the bound, and never makes an honest validator show an honest order [INFERRED, a sketch]. Take $f+1$ honest posts on the true polynomial $F$, $f$ corrupted posts on a polynomial $F'$ that meets $F$ at one honest validator's point, and $f$ honest posts late. Each polynomial has $f+1$ agreeing posts. The same board arises within the bound when a corrupted owner deals $F$ and $F'$ this way to the $2f+1$ honest validators and the $f$ corrupted ones are silent; there the order has to be settled without waiting. The board is symmetric in $F$ and $F'$. A rule that rejects on it rejects the honest order. A rule that asks one side to show asks both, and in the first world that publishes $f$ honest shares of an honest order, next to the $f$ the adversary holds.
- *A condition "at most $f$ excluded" changes nothing.* With more than $f$ validators missing nothing decodes anyway. What matters is how many honest validators are excluded. With none, everything holds: that is the synchrony assumption, for this one round. With one or more, (c)(i) applies. With more than $s$, so with one at $n=3f+1$, (c)(ii) and (c)(iii) apply.

So synchrony of the validity round remains an assumption for soundness and for the acceptance of honest orders, not only for liveness. Nothing in the code has to change for Theorems 1 and 3. Two changes would narrow the damage past the bound, and neither removes it:
- A proof field that absorbs the factor: $|\mathbb K|\ge 2^{\kappa}\,(2M+D)\,2^{|H|}$ for a target $2^{-\kappa}$. At $f=33$, $n=100$ and $\kappa=64$ that is about 142 bits, $e=11$ limbs of the 13-bit field in place of 3, and about three times the shared coordinates per order.
- An order rejected as undecodable while a validator was missing at the close is not evidence against its owner. It should not forfeit the admission key (REPORT §7.3).

With $H_{\rm in}\ne H$ the ideal functionality of §3 is not the right one: it would have to let the adversary drop honest tickets and stop after the public output. I have not rewritten the simulator for that case.

## 8. Adaptive corruption

What changes when $\mathcal A$ may corrupt validators and traders during the batch, up to $f$ validators in total over the lifetime of the batch's secrets:

1. **The information-theoretic core should survive, by equivocation** (a sketch, not a proof). When $\mathcal A$ corrupts $V_j$ mid-batch, $\mathcal S$ must produce $V_j$'s shares of every fresh sharing, consistent with $V_j$'s posts on the board.
   - While $|C\cup\{j\}|\le f$, the shares of $C\cup\{j\}$ in the fresh sharings are uniform and independent of all secrets (Lemma 1). $V_j$'s posts are public linear functions of those shares. So, given the posts and the shares of $C$, $V_j$'s shares are uniform on an affine space that $\mathcal S$ can compute without knowing any secret, and it samples from that space.
   - The padding step "without loss of generality $|C|=f$" is not available here. $\mathcal S$ must sample honest posts jointly while fewer than $f$ validators are corrupted. I have not written this out.
   - When an honest *trader* is corrupted, $\mathcal S$ learns its order and output from $\mathcal F$, solves for $(\sigma,\sigma',\rho,\mu)$ by Lemma 5(d), and completes the trader's polynomials by Lemma 1.
   - The classical counterpart is the adaptive security of BGW-style protocols (Canetti, Feige, Goldreich, Naor 1996), cited from memory and not opened.
2. **The channel is where it breaks.** Honest shares travel as ML-KEM ciphertexts that stay on chain. Corrupting $V_j$ later reveals its decapsulation keys, so $\mathcal S$ would have to open simulated ciphertexts to shares it chooses only then: the selective-opening problem. Two remedies:
   - (i) *Secure erasures.* A validator erases a ticket key, and erases shares and used preprocessing when the batch ends. But the blame step of P1 is the release of that same ticket key, so the key cannot be erased before the order's validity check is over. A corruption between publication and the end of P1 still meets the problem. Erasure alone therefore covers only corruptions after P1.
   - (ii) *A programmable random oracle* in the wrap's key derivation, which adds a ROM term, or non-committing encryption. This covers the earlier window.
3. **Preprocessing** must itself be adaptively secure, and used items erased.
4. **Across batches**, with erasure, the bound is $f$ corruptions per batch lifetime. Without erasure, any $f+1$ validators ever corrupted can read every past batch (REPORT §6).

So Theorem 1 is proved for static corruption only. For adaptive corruption I expect the same $\varepsilon$ plus a channel term, given erasure after P1 and a non-committing or programmable wrap before it. That is a conjecture with the sketch above, not a theorem.

## 9. The toy check, generalized

The exact checks of `test_frel.py` are instances of the lemmas above. They are not a substitute for them.

| Test (REPORT §4, `run.out`) | Instance of | What the lemma adds |
|---|---|---|
| `test_view_depends_only_on_the_price`, `…of_blocks…` (forced pairs; 2 seeds × all books at $N=4$) | Lemma 9(ii) with $A=\emptyset$, i.e. Theorem 1's perfect case | every $\omega$, not two seeds; every size; the bijection |
| `test_view_with_the_adversarys_own_orders` | Theorem 1 with $A\ne\emptyset$: classes are $(p^\star,y_o)$ | the general class structure, Prop. 2' |
| `test_view_with_a_malformed_order_in_the_batch` | Lemmas 4(c), 5 and Theorem 1 | rejection leaks only the rejected order's own data |
| `test_price_search_exhaustive` (584 books, GF(7), every draw) | `search_view_depends_only_on_price` (mechanized) | any field, $n$, threshold, number of levels and orders |
| `test_gadgets_exhaustive` | Lemmas 6, 7 | |
| `test_valid_order_validity_view_exhaustive` | Lemma 5(d) | |
| `test_soundness_error_exhaustive` | Lemma 5(b) | the bound for every malformed order, not 7 kinds |
| `test_adversary_recomputes_honest_posts` | Lemma 2 | |
| `test_wrong_and_missing_posts` | Lemma 3 | tightness |
| `test_inconsistent_sharing_is_rejected`, `test_two_polynomials_decode_two_ways` | Lemma 4 | the $D/(|\mathbb K|-1)$ bound |
| `test_mutations_change_the_view` | the hypotheses of Lemma 9 are needed | opening $E$ itself is an opening with no designated secret that is not a function of $\mathrm{Out}$; opening a fill without its pad likewise |
| `test_matches_reference_*`, `test_blocks_match_reference` | Theorem 3, Lemma 8 | |
| `late_posts.py`; `exclusion.py` | the hypothesis of Lemma 4(b) that every honest post is counted; Proposition 10(c) | what the exclusion rule keeps past the bound, Proposition 10(b) |

The exhaustive search test enumerates the whole draw tape and compares distributions as fractions. The mechanized theorem states that comparison for all parameters, by the same bijection the forced test builds (`move`, `shift` and the vanishing polynomial $q$ in `search_view_depends_only_on_run`).

## 10. Mechanization

Theory `isabelle/function_release/Function_Release.thy` in `dregg-winter-workshop/docs/papers/consensus-release/`, session `Function_Release` (parent `Consensus_Release_A`, importing `Linear_Release`). Built with Isabelle2026 (§10.2 has the build record).

### 10.1 Statements

*Part 1, bisection.*
- `bisect_threshold`: if $P\,p\iff p<s$, $lo\le s\le hi$ and $hi-lo<2^k$, then `snd (bisect P k lo hi) = s`.
- `bisect_threshold_run`: the run equals the run on $\lambda p.\ p<s$.

*Part 2, one good* (`block = nat × nat × bool`, i.e. limit, quantity, sells).
- `sign_threshold`: `0 < excess B p ⟷ p < price B`.
- `price_least_equilibrium`: `equilibrium B (price B) ∧ (∀p. equilibrium B p ⟶ price B ≤ p)`. Here `equilibrium` is the existence of fills in every block's demand summing to the supply, not the interval.
- `equilibrium_iff_interval`: `equilibrium B p ⟷ strict B p ≤ offered B ∧ offered B ≤ weak B p`. Its two directions are `equilibrium_interval` and `interval_equilibrium`; the second also says that the tie rule's fills sum to the supply at any price in the interval.
- `price_equilibrium`: the tie rule's fills sum to the supply at the price.
- `fills_demand`, `sum_fills`.
- `order_at_price`: if `0 < price B` then `0 < at_price B (price B)`, and some block sits at the price with positive quantity.
- `price_is_highest_bid`: if every selling block of positive quantity has its limit at least $h$, every buying one at most $h$, and some buying one equals $h$, then `price B = h`. `price_no_buyer`: with no buyer it is `0`.
- `no_trade_when_separated`: under the hypotheses of `price_is_highest_bid` with every selling block of positive quantity strictly above $h$, `price B = h` and the fills at the price are `map (λb. if snd (snd b) then fst (snd b) else 0) B`: each seller keeps its units and each buyer gets none. `separated_no_trade` is the same for any $p$ with the bids at most $p$ and the asks above it.
- `no_trade_example`, `tie_order_example`.

*Part 3, the view* (locale `search_release` over `linear_release`: any finite field, any points with $pt\,j\ne0$, any $n$, threshold $t$, any coefficients $a$ of the excess, any sign predicate, any $k$, $lo$, $hi$).
- `search_view_depends_only_on_run`: if `set C ⊆ {..<n}`, `length C < t`, `length xs' = length xs` and `run xs' = run xs`, then
`map_spmf (λ(css, ωs). sview C xs css ωs) (coins (length xs)) = map_spmf (λ(css, ωs). sview C xs' css ωs) (coins (length xs'))`.
- `sview` is: the coalition's shares of every order; for each step, every member's post of the masked excess, the coalition's shares of the mask, and the opened sign.
- `coins` is uniform coefficients per order and a uniform mask with its coefficients per step.

*Part 4, blocks* (locale `block_release`: `lev` injective on the $2^k$ levels, a separate supply coordinate `sup`, and `of_int` injective on $[-\mathit{bound},\mathit{bound}]$, i.e. characteristic above $2\,\mathit{bound}$; the sign predicate is *defined* as "is $\mathit{of\_int}\ z$ for some $z\in[1,\mathit{bound}]$").
- `ex_orders`: the encoded excess is `of_int (excess B p)`.
- `sign_is_threshold`.
- `search_finds_price`.
- `search_view_depends_only_on_price`: with both books' limits below $2^k$, total units at most `bound`, equal lengths and `price B' = price B`, the two view distributions are equal.

What these statements do not cover:
- The comparison gadget's internal openings: the sign is opened directly after the masked value (Lemma 7 on paper).
- The validity phase, the fills phase, decoding with wrong posts, the simulator and the bad event: §§4–5 on paper.

The theorem is information-theoretic and exact, with no error term, matching Theorem 1's perfect case restricted to the search.

### 10.2 Build record

Clean build, 22 December 2026: `isabelle build -v -d . -o threads=6 Function_Release` on Isabelle2026 with AFP afp-2026-12-20 finished the session (`Finished Function_Release`, 17 s elapsed for the one theory, after its parents `Consensus_Release_Base` and `Consensus_Release_A` were built from the same tree). Every theorem named in §10.1 is checked by that build, `equilibrium_iff_interval`, `separated_no_trade` and `no_trade_when_separated` included.

Four earlier runs failed: one on a syntax error, then three on eight proof steps in all (in `bisect_threshold`, `sum_list_map_nth`, `price_exists`, `offered_less_strict` and `search_view_depends_only_on_run`). Those proofs were rewritten.

## 11. Mask tickets: what the results become

22 December 2026. The Rust port no longer has owners deal shares [READ `function-release-rs/src/mask.rs`, `clear.rs`, `prep.rs`]. This section restates the results for the new protocol. Theorem 1' and Proposition 11 are **sketches**: short arguments from the lemmas above, not machine-checked and not read by anyone else.

### 11.1 The change

Write the price levels in digits of $g$ bits, $\ell$ digits from the top. $Q_o$ is the order's quantity, 1 for unit orders.

**Tickets.** Before any reservation, preprocessing deals for every ticket $o$, at degree $f$:
- uniform digits $\rho_{o,1},\dots,\rho_{o,\ell}$ as indicator vectors $[u_{o,j}]$, a uniform side bit $[\beta_o]$, uniform quantity bits $[r_{o,i}]$ (blocks), a uniform pad $[\pi_o]$;
- for each digit $j\ge2$, and for $j=1$ with blocks, a uniform scalar $[a_{o,j}]$ and the products $[a_{o,j}\,u_{o,j}]$; for blocks also $[a_{o,1}\beta_o]$.

**Handing out.** When the chain has finalized and acknowledged the reservation of ticket $o$, each validator sends the owner its shares of $(\rho_o,\beta_o,r_o,\pi_o)$ over a private authenticated channel. The owner decodes by the rule of Lemma 3. If it cannot, it posts nothing.

**The order** is the public string $\Delta_o=(L_o-\rho_o \text{ digit by digit},\ \varsigma_o\oplus\beta_o,\ q_o\oplus r_o)$ under the ticket's one-time signature. There is no dealing, no proof and no validity round.

**Clearing.** Each validator rotates the indicator vectors by $\Delta_o$ and flips the bits. This gives sharings of the indicators $e_{o,j}$ of the digits of $L_o$, of $\varsigma_o$ and of $q_o$. Let $y_{o,0}=Q_o$ and let $y_{o,j}$ be $Q_o$ if the first $j$ digits of $L_o$ are the price's, else 0. Before digit $j$ the validators open $x_{o,j}=y_{o,j-1}-a_{o,j}$ and compute $[y_{o,j-1}e_{o,j}]=x_{o,j}[e_{o,j}]+[a_{o,j}e_{o,j}]$, where the last term is the rotated table. For $j=1$ with unit orders no opening is needed. Strict demand at every level of this digit is then linear, and the search, the fills and the certificate are those of §2.

### 11.2 Assumptions

- **(A1')** Private authenticated channels from each validator to the ticket's owner, before the order is posted. No show, no binding. *Realization:* the owner encapsulates to the validator's per-ticket ML-KEM key; the request on chain carries the Merkle root of the ciphertexts, and a validator answers only a ciphertext under that root. $\varepsilon_{\rm ch}$ comes from IND-CCA of ML-KEM, as before, and from SHAKE256 as a keystream and SHA3-256 as an authenticator.
- **(A2')** $\mathcal F_{\rm prep}$ also deals the tickets above.
- **(A3')** A beacon only for the certificate's weights $\gamma$, in certificate mode. Cheap mode uses none.

### 11.3 Every string is an order, and every sharing is consistent

**Lemma 10.** Under (A2'), for every string $\Delta$ of the right length: (a) all sharings of $\S11.1$ made from $\Delta$ are consistent on all validators; (b) they share exactly one well-formed order $o(\Delta)$; (c) $\Delta\mapsto o(\Delta)$ is a bijection from strings to well-formed orders.

*Proof.* (a) Rotation permutes rows, and flipping is an affine map with public coefficients. (b) A rotated indicator vector is an indicator vector; a flipped bit is a bit; $q=\sum2^i(r_i\oplus c_i)$ is below $2^b$. (c) Subtraction in $\mathbb Z_{2^g}$ and XOR are invertible for fixed $(\rho,\beta,r)$. $\square$
[RAN `every_payload_is_a_well_formed_order`: every string, two digit sizes, units and blocks, on ideal tickets and on tickets of the validators' own preprocessing. `every_honest_subset_reads_the_same_order`.]

So Lemmas 4 and 5 have no counterpart. A malformed order is a string of the wrong length or with nonzero spare bits; anyone sees that and drops it, and no opening concerns it.

### 11.4 Theorem 1

**Theorem 1' (sketch).** Under (A1')–(A3') and (F1)–(F4), the new protocol is *perfectly* secure for $\mathcal F_{\rm price}^{\rm mode}$ against static malicious adversaries corrupting at most $f$ validators and any set of traders. The term $\varepsilon=\sum_{o\in A}(\frac{2M}{|\mathbb K|-M-1}+\frac D{|\mathbb K|-1})$ of Theorem 1 is gone. What remains is $\varepsilon_{\rm prep}+\varepsilon_{\rm ch}$, and the certificate's weights are not used for privacy.

*Argument.*
- *Extraction.* $\mathcal S$ plays $\mathcal F_{\rm prep}$, so it knows every mask and reads a corrupted owner's order off its string by Lemma 10(c), exactly. Tickets without a string, and malformed strings, are $R$, a function of public bytes.
- *Honest strings.* Given the corrupted validators' shares, $(\rho_o,\beta_o,r_o)$ is uniform (Lemma 1), so $\Delta_o$ is uniform and independent of the order. $\mathcal S$ publishes a uniform string. A corrupted owner that copies an honest string gets an order shifted by its own independent mask.
- *New openings.* $x_{o,j}$ is masked by $a_{o,j}$, which is used once: a fresh opening in the classification of §5.1. The other openings are classified as before, with the rows f, g, Q, sum, bits and degree removed. Lemma 9 applies.
- *Outputs.* Lemmas 6 to 8 and Theorem 3(d) use only that the sharings are consistent and well formed. $\square$

[RAN, exactly, on all posts, all strings and the corrupted validator's shares: the pairs of `view_depends_only_on_the_price` and its companions; `published_order_view_exhaustive` over every mask at GF(7); `digit_search_exhaustive` over every scalar and comparison mask at GF(7) for all one- and two-dot books on two digits.] As before these runs use the ideal dealer. The Isabelle theorems about the search do not mention where the sharings come from and still apply to one digit; the digit openings are not in them.

### 11.5 Proposition 10

**Proposition 11 (sketch).** Assume (A2').
- (a) *Nothing to equivocate.* No accepted order has two contents, whatever the owner, the network and at most $f$ validators do. The attack of `late_posts.py` cannot be set up, because its first step, an owner that gives two groups of validators two orders, does not exist.
- (b) *Safety after the decision needs no time bound.* An opening may be decoded as soon as $2f+1$ posts agree. Every opening that decodes has its correct value (Lemma 3), at every honest party, however late any post is. Nobody is excluded.
- (c) *Liveness after the decision needs only eventual delivery.* When all honest posts have arrived every opening decodes, so the batch ends with the price and all fills.

*Argument.* Lemma 10(a) and Lemma 3; every row opened is an affine function of ideal sharings with coefficients fixed by earlier decoded values. $\square$

So the three losses of Proposition 10(c) are gone after the decision: the factor $|\mathcal T|$, because there is no soundness error to multiply; rejection of honest orders ticket by ticket; and the permanent stop. [RAN `late_honest_post_does_not_admit_a_two_faced_order`: all 8 strings of a unit order at four levels and two digit sizes, each honest validator late in every round by 1, 4 or 1,000 blocks, and the corrupted one correct, wrong, silent or backing another order: always the same price and fills. RAN `late_posts_change_nothing`.]

**Where synchrony still enters.** Two places, both before the decision.

1. *Preprocessing.* It realizes (A2') on a synchronous board: a party without a post in time is excluded. The two halves of (A2') need different things. Let $H'$ be the honest parties left in the attempt that succeeds.
   - *Consistency needs no bound.* The audit is accepted only on exact words from every party left, so all of $H'$ was checked, and every output row is an affine function of audited degree-$f$ sharings and public values. The error is the audit's, whoever was late. A party that was not checked holds no share. This is the exclusion rule of Proposition 10 in a place where it costs nothing: no order exists yet, and a failed attempt is thrown away. [RAN `frel_two_faced_dealer_and_a_late_audit`: a dealer gives one honest party a share off its polynomial and that party's audit post is late. The party is out, the dealer deals badly again, a complete audit names it, and the shares of all who are left agree.]
   - *Well-formedness needs the bound.* A product opens a word of degree $2f$, which only $2f+1$ honest posts determine. At $n=3f+1$ one honest party excluded for lateness leaves $|H'|\le2f$. The corrupted parties can then add a constant of their choice to any product, so a "random indicator" need not be one. The order is still one fixed vector, but not a well-formed one. If at most $e$ honest parties are ever excluded, $n\ge3f+1+e$ suffices.
   - The bound can be as long as one likes, minutes or hours, because it delays no batch. Checking all products afterwards with degree-$f$ openings, as protocols for $n=2f+1$ do, would remove it. That is not built.
2. *Handing out and posting.* An owner must collect $2f+1$ agreeing answers and get its order on chain before the lane closes. If the network prevents that, its ticket stays blank. No order content is exposed, and the choice of whom to delay is made before any order is posted. But whoever can cut honest owners off can still thin a batch to one honest order next to its own, and Theorem 2(e) then gives it that order's limit. This is the censorship that any batch with a deadline has; the validity round no longer adds to it.

### 11.6 Theorem 3, adaptive corruption, blame

- *Theorem 3* holds with (b) replaced by: every string of the right form is accepted, and only those. The word "aborts" in (e) now covers late posts as well, by Proposition 11(c). In certificate mode the certificate still speaks only about faulty preprocessing.
- *Adaptive corruption (§8).* The selective-opening problem narrows. Orders are no longer encrypted on chain, and the ticket keys have no use after the answers, so every validator erases them at the decision, before the first opening [RAN `keys_are_erased_at_the_decision`]. Item 2(i) of §8, the key that must outlive the validity check, is gone. The ciphertexts between owners and validators remain, until erasure. Theorem 1' is for static corruption only.
- *Blame.* There are no shows. A validator that answers an owner wrongly is corrected; the owner knows who it was and cannot prove it, because the answer is authenticated with a key the owner also holds. The same holds for an owner that claims to have had no answer.

