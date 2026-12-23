# Function release of a clearing price: security proofs

Proof lane, 22 December 2026. The protocol proved here is the one that runs in `research/function-release-rs` (`src/clear.rs`, `mask.rs`, `prep.rs`, `lib.rs`): validators prepare a random order behind each ticket, the owner posts the difference to its own order, and there is no validity round. Sections 1 to 12 are about that protocol. The appendix keeps the manuscript of 21 December for the earlier protocol, in which owners dealt shares and proved them well formed; that code is deleted.

Revised the same day after a cold review (`REFEREE.md`) and brought to the code at a7ef8dd, and for the reading of the board and the spares to 2664a08 and e3a8102. Later that day: a stopped batch gives honest parties no price and no result, as in the code (§§2, 3, 5, 9, 10), and §11 follows the second round of Isabelle work. What changed: the ideal preprocessing has free and derived rows (§1.3), Theorem 4 holds for every number of corruptions up to $f$, Corollary 2 is new, the functionality states what is public before the decision, and §8.5 is rewritten.

Tags: [READ source, place], [RAN], [INFERRED]. "Mechanized" names an Isabelle theorem in `dregg-winter-workshop/docs/papers/consensus-release/isabelle/function_release/`; §11 lists the statements and what stays on paper.

Numbering. Lemmas 1 to 3 and 6 to 9 and Theorem 2 keep their numbers from the earlier manuscript. Lemma 4 is the earlier §11's Lemma 10. Lemma 5 is new. Theorem 1 replaces Theorem 1′, Theorem 3 replaces Proposition 11. The earlier Lemmas 4 and 5, Theorems 1 and 3 and Proposition 10 are in the appendix under their old numbers.

## 0. Results

**Theorem 1 (privacy, static).** Let a static adversary corrupt at most $f$ of $n\ge3f+1$ validators and any set $A$ of owners, and deviate arbitrarily. With ideal preprocessing $\mathcal F_{\rm prep}$ and private authenticated channels from validators to owners, the protocol realizes $\mathcal F_{\rm price}^{\rm mode}$ perfectly, in every search form (digits of any width, steps of 2, 4 or 16 ways) and both fill modes. The adversary's view, jointly with the honest owners' outputs, is an exact function of: the reservations and the times of the strings, which the chain shows before the decision, the number of orders $B$, the blank tickets $R$, the price $p^\star$, the corrupted owners' orders and their fills $y_o$ (in both modes, since 23 December: §3), its own coins, and independent uniform values. Nothing else is revealed. The functionality lets the adversary blank honest tickets without seeing their orders; with channels that deliver in time it never can. The number of tickets is capped (§3). If fewer than $2f+1$ honest validators hold shares, the same holds for the functionality with a stop: the adversary may end the batch after it has its outputs, and then no honest party has a price or a result.

**Corollary 1 (as built, static).** With the preprocessing of `prep.rs` and the channel of `mask.rs` in place of the ideal resources, the distance from the ideal execution is at most $\varepsilon_{\rm prep}+\varepsilon_{\rm ch}$, with $\varepsilon_{\rm prep}$ from Theorem 4 and $\varepsilon_{\rm ch}$ from Lemma 11, in the random-oracle model for SHA3-256 and SHAKE256.

**Theorem 2 (what the price says).** Unchanged: §7.

**Theorem 3 (correctness and robustness).** With $\mathcal F_{\rm prep}$ and at most $f$ validators wrong, silent or late in any mixture: every string of the right form is accepted as the one well-formed order it encodes and no other string is; every opening that decodes has its correct value at every reader, however late any post is; the search never meets signs that no price explains and outputs the least equilibrium price of the accepted orders; the fills are those of the tie rule, an equilibrium allocation that conserves units; the certificate opens zero. Once the posts of $2f+1$ honest validators that hold shares have arrived, the batch has ended with the price and every fill. $f+1$ wrong posts can change a value.

**Theorem 4 (preprocessing as coded).** On an authenticated board, against a static adversary with at most $f$ of $n=3f+1$: the stock of an attempt that succeeds, jointly with the adversary's view of all attempts, is $\varepsilon_{\rm prep}$-close to $\mathcal F_{\rm prep}$'s output for corrupted shares of the adversary's choice, however many honest validators were excluded for late posts. The adversary learns and biases nothing about a secret of the stock. If in addition private deals between honest validators and all honest posts are in time, no honest validator is ever blamed and the adversary causes at most $f(f+1)$ failed attempts.

**Theorem 5 (adaptive corruption).** With $\mathcal F_{\rm prep}$, in the random-oracle model for the answer keystream, the protocol realizes $\mathcal F_{\rm price}^{\rm mode}$ against an adversary that corrupts owners at any time and up to $f$ validators in total at any time from the hand-out on, as long as the batch's shares exist. The error is $\varepsilon_{\rm ch}$ over the answers whose two ends are honest when they are sent. There is no obstacle in the sharing: the proof is lazy sampling of linear functionals (Lemma 12), applied to the free rows of the stock. **Corollary 2** composes this with Theorem 4: for an adversary that is static during the preprocessing and adaptive afterwards, with at most $f$ validators in all, the error is at most $\varepsilon_{\rm prep}+\varepsilon_{\rm ch}$. Erasure decides how long the bound of $f$ has to hold, not whether the simulation exists (§10.4).

**Mechanized** (§11): Theorem 1 and Theorem 3(a) to (e), for static adversaries that deviate in any way, both modes, with ideal preprocessing and channels; the error of the preprocessing's product check. The rest of Theorem 4, the channel, Theorem 5 and the corollaries are on paper. **Since 23 December these statements are about the fill computation that the code had before it** (mode `Value` opening $q_o\mathit{turn}_o$, mode `Bit` one comparison per order), and they have to be restated for the clamp of §2; §11.6 lists which, and what each needs. Until then Theorem 1 and Theorem 3(d) for the code as built rest on §5 and Lemmas 13 and 14, on paper, and on the exact view tests.

**What the code had to change, or has to:** §12.

---

## 1. Model

### 1.1 Parameters

- $\mathbb F=\mathrm{GF}(P)$, $P$ a Mersenne prime in the code ($2^{13}-1$ for units, $2^{19}-1$ for blocks). Validators $V_1,\dots,V_n$, $n\ge3f+1$ (the code runs $n=3f+1$), at distinct nonzero points $\alpha_j$ ($\alpha_j=j$ in the code).
- A *sharing* $[x]$, also called a *row*, is a polynomial $F_x$ of degree at most $f$ with $F_x(0)=x$; $V_j$ holds $F_x(\alpha_j)$. Linear combinations with public coefficients are local.
- Levels $0..N-1$, $N=2^k$, written in digits from the top: digit $j$ has $w_j$ bits, $\sum_jw_j=k$, $j=1..\ell$ (`Shape::digits`: all of `digit` bits except possibly the last). The search steps inside digit $j$ have $s_{j,1},s_{j,2},\dots$ bits with $\sum_is_{j,i}=w_j$ (`Config::steps`: all of `fan` bits except possibly the last). Bisection is `fan` 1, the 4-way search 2, the 16-way search 4.
- An order (block) is $(L_o,q_o,\varsigma_o)$ with $L_o<N$, $q_o<2^b$, $\varsigma_o\in\{0,1\}$; unit orders have $b=0$ and $q_o=1$. $Q=2^b-1$ for blocks and $1$ for units. For a book: $D_>(p)$, $U(p)$, $D_\ge$, $S$, $E(p)=D_>(p)-S$ and $p^\star=\min\{p:D_>(p)\le S\}$ as in the paper's §2.
- Field conditions (`Config::valid`, `Engine::run`): (F1) $n<P$; (F2) $2^{w_j}\le P$ for every digit and $2^b\le P$; (F3) $2\beta+1\le P$ for $\beta=\max(B,1)\,Q$, $B$ the number of tickets in the batch, so $|E(p)|\le\beta$ and $|\mathit{turn}_o|\le\beta$ are read without wrap. $\beta\ge1$ always, which the comparison needs (Lemma 7).
- Modes: `Value` (units or blocks) and `Bit` (units only, with the certificate). Since 23 December both compute every fill inside and give each owner its fill; they differ only in the certificate. Until then `Value` meant that the owner clamped a value it was given, and `Bit` that each fill was one hidden comparison.

### 1.2 Communication and adversary

- **Board.** Posts are signed and totally ordered by the chain. After the decision the clearing assumes only that posts of honest validators arrive eventually. The adversary schedules delivery and is rushing: it sees the honest posts of a round before it posts.
- **Decision.** The chain fixes, before the first opening, which tickets carry which strings. We take the chain as given: one string per ticket, the same for every reader.
- **Static adversary** (Theorems 1, 3, 4): a set $C$ of validators, $|C|\le f$, and a set $A$ of owners, fixed before the preprocessing. Without loss of generality $|C|=f$: an adversary that corrupts fewer is one that corrupts $f$ and runs the others honestly, and a simulator for the larger set gives one for the smaller by forgetting. This is sound where honest validators have no output, so for Theorems 1 and 3. In Theorem 4 their shares are the output, and its proof takes any $|C|\le f$. Adaptive corruption is §10.
- $H$ is the set of honest validators; $|H|\ge2f+1$.

### 1.3 Ideal resources

**$\mathcal F_{\rm prep}$.** For a batch of $T$ tickets, $c$ comparisons and $m$ triples (and, in mode `Bit`, the coins), it samples the secrets below, takes from the adversary the corrupted validators' shares of the *free* rows, samples each free row's polynomial uniformly among those of degree at most $f$ with the row's secret and the corrupted shares, computes the *derived* rows from the free ones, and gives every validator its shares. The secrets:
- per ticket $o$ and digit $j$: $\rho_{o,j}$ uniform in $[0,2^{w_j})$, shared as the indicator rows $[u_{o,j,h}]$, $u_{o,j,h}=[\rho_{o,j}=h]$, $h<2^{w_j}$;
- per ticket: a uniform bit $\beta_o$; for blocks uniform bits $r_{o,i}$, $i<b$; a uniform pad $\pi_o\in\mathbb F$;
- per ticket and *scaled* digit ($j\ge2$, and $j=1$ for blocks): $a_{o,j}$ uniform in $\mathbb F$ and the rows $[a_{o,j}u_{o,j,h}]$; for blocks also $[a_{o,1}\beta_o]$;
- per comparison: $r$ uniform in $\mathbb F$, read as an integer below $P$, with the indicator rows of its two digits $r_h=\lfloor r/\Lambda\rfloor$ and $r_l=r\bmod\Lambda$ ($\Lambda=2^{\lceil\log_2(P+1)/2\rceil}$, `Engine::width`);
- per triple: $a,b$ uniform, and $[ab]$;
- per coin: a uniform element.

*Free and derived rows.* The rows of a table are not independent of each other in the code, and $\mathcal F_{\rm prep}$ keeps their relations:
- derived: $[u_{o,j,0}]=1-\sum_{h\ge1}[u_{o,j,h}]$ and $[a_{o,j}u_{o,j,0}]=[a_{o,j}]-\sum_{h\ge1}[a_{o,j}u_{o,j,h}]$; the entry $0$ of both tables of a comparison in the same way; and the comparison's mask $[r]=\Lambda\sum_hh\,[\mathbb 1_{r_h=h}]+\sum_ll\,[\mathbb 1_{r_l=l}]$;
- free: every other row.

These are equations between polynomials, not only between secrets. In `prep.rs` the last product of a table is the rest, so the entries that have a given bit sum to that bit's row (`split_by`, `times`); hence the equations. Conversely the bits' rows and the products of a table are sums of its entries, so the coded rows of a table are uniform subject to the equations, and it does not matter which entry is called derived. If $|C|=f$, a polynomial is fixed by its secret and its shares in $C$, and the relations add nothing. If $|C|<f$, they are visible: any validator's shares of a digit's rows sum to 1. Theorem 5 needs them for that reason.

All secrets of different items are independent. Every item is used once [READ `prep.rs` `check`: "every random sharing is used once"; `clear.rs`: tables, triples, masks and coins are popped by value].

**$\mathcal F_{\rm ch}$.** For a ticket whose reservation is final and acknowledged, each validator sends the owner on record one message, privately and authenticated. The adversary decides whether and when a message is delivered. *Delivery in time* is the further assumption that an honest owner gets every honest validator's message and has its string on chain before the batch closes.

No other resource is used: mode `Value` has no beacon, and in mode `Bit` the certificate's coins are rows of $\mathcal F_{\rm prep}$.

### 1.4 Security notion

$\mathrm{REAL}$ is the joint distribution of the adversary's view and the honest parties' outputs, $\mathrm{IDEAL}$ the same with $\mathcal F_{\rm price}$ (§3) and a simulator. Standalone security with guaranteed output delivery, as in the earlier manuscript.

## 2. The protocol as built

**Opening.** Every validator that holds shares posts its share of the row. The value is $D(0)$ for the polynomial $D$ of degree at most $f$ that agrees with at least $2f+1$ of the posts that have arrived (`Code::decode`: with $m$ posts present it accepts at most $m-(2f+1)$ disagreements). A round closes as soon as each of its openings decodes (`Engine::close`); nobody is excluded. A round is used as a whole: if one of its openings never decodes, the batch stops there (`open_all`, `Error::Undecodable`).

**Tickets.** $\mathcal F_{\rm prep}$ gives the rows of §1.3 for every ticket [READ `mask.rs` `Mask`].

**Handing out.** For ticket $o$ each validator sends the owner its shares of the *answer rows*: the packed row(s) $[\Pi_o]$, a fixed public linear combination of $[u_{o,j,h}]$, $[\beta_o]$, $[r_{o,i}]$ whose secret packs $(\rho_o,\beta_o,r_o)$ into field elements (`Mask::answer`), and $[\pi_o]$. The owner decodes each answer row by the opening rule. If one does not decode it posts nothing.

**Order.** The owner posts $\Delta_o=(\,(L_{o,j}-\rho_{o,j})\bmod2^{w_j})_j,\ \varsigma_o\oplus\beta_o,\ (q_{o,i}\oplus r_{o,i})_i)$, where $L_{o,j}$ is digit $j$ of $L_o$ and $q_{o,i}$ bit $i$ of $q_o$ (`Fields::minus`, `encode`). A string that is not of exactly the right length with zero spare bits is no order (`Fields::decode`); its ticket and every ticket without a string are *blank*. $R$ is the set of blank tickets and the others are *live*.

**Placing** (`Placed::new`). For a live ticket every validator computes locally
- $[e_{o,j,h}]=[u_{o,j,(h-\Delta_{o,j})\bmod2^{w_j}}]$ and the tables $[a_{o,j}e_{o,j,h}]$ by the same rotation;
- $[\varsigma_o]=[\beta_o]$ or $1-[\beta_o]$ by the public bit, likewise the bits of $q_o$ and $[q_o]=\sum_i2^i[q_{o,i}]$; for blocks $[a_{o,1}\varsigma_o]=[a_{o,1}\beta_o]$ or $[a_{o,1}]-[a_{o,1}\beta_o]$;
- $[\mathit{at}_o]=[q_o]$ (the constant 1 for units), $[\mathit{strict}_o]=0$, $[\mathit{sup}_o]=[\varsigma_o]$.

**Search** (`search`, `reach`). $\mathit{pre}\leftarrow0$. For $j=1..\ell$, with $R_j=\sum_{i>j}w_i$:
1. *Reach.* If digit $j$ is scaled, open $x_{o,j}=\mathit{at}_o-a_{o,j}$ for every live $o$, and set $[g_{o,h}]=x_{o,j}[e_{o,j,h}]+[a_{o,j}e_{o,j,h}]$; for blocks and $j=1$ also $[\mathit{sup}_o]\leftarrow x_{o,1}[\varsigma_o]+[a_{o,1}\varsigma_o]$. If it is not scaled (units, $j=1$), $[g_{o,h}]=[e_{o,1,h}]$.
2. *Rows.* $[\mathit{ex}_h]=\sum_o\big([\mathit{strict}_o]+\sum_{h'>h}[g_{o,h'}]-[\mathit{sup}_o]\big)$ for $h<2^{w_j}$. Never opened.
3. *Steps.* $lo\leftarrow0$, $\mathit{size}\leftarrow2^{w_j}$. For each step of $s$ bits: $\mathit{size}\leftarrow\mathit{size}/2^s$; for $b=1..2^s-1$ in one round run the comparison C3 on $[\mathit{ex}_{lo+b\cdot\mathit{size}-1}]$ with bound $BQ$ and open its sign $\sigma_b$. Let $t$ be the number of leading ones. If a one follows a zero, stop with an error (`Error::Sign`). $lo\leftarrow lo+t\cdot\mathit{size}$.
4. *Next digit.* $[\mathit{strict}_o]\leftarrow[\mathit{strict}_o]+\sum_{h>lo}[g_{o,h}]$, $[\mathit{at}_o]\leftarrow[g_{o,lo}]$, $\mathit{pre}\leftarrow\mathit{pre}\cdot2^{w_j}+lo$.

Output $p=\mathit{pre}$.

**Comparison C3** (`gts`, `below`) on $[v]$ with $|v|\le\beta$, $1\le\beta$, $2\beta+1\le P$: take a table; open $c=v+r$; with $hi'=c-1$, $lo'=c-\beta$ (mod $P$) compute $[\,r<hi'+1\,]$ and $[\,r<lo'\,]$, each as $\sum_{j<a_h}[\mathbb 1_{r_h=j}]+[\mathbb 1_{r_h=a_h}]\cdot\sum_{j<a_l}[\mathbb 1_{r_l=j}]$ for the threshold $a=a_h\Lambda+a_l$, with one Beaver product when $a_l\ne0$ and $0<a<P$ (the constants 0 and 1 at the ends); the sign is $[r<hi'+1]-[r<lo']+[lo'>hi']$. All comparisons of a round open their $c$ together, then their Beaver differences together: two rounds, then the round of the signs.

**Beaver product** (`products_and`) of $[x],[y]$ with a triple: open $d=x-a$, $e=y-b$; $[xy]=[ab]+d[b]+e[a]+de$.

**Fills** (`clamp`, `allocate`; since 23 December, see §12). Over the live tickets in ticket order $o=0..B-1$, split each order's marginal units $[\mathit{at}_o]$ into real sell supply $[y_o^{\rm sell}]=[\mathit{at}_o]\cdot[\varsigma_o]$ (one Beaver product per order, label `side`) and real buy demand $[y_o^{\rm buy}]=[\mathit{at}_o]-[y_o^{\rm sell}]$. Starting from $[\mathit{left}]=\sum_{o'}([\mathit{sup}_{o'}]-[\mathit{strict}_{o'}])=A_\le(p^\star)-B_>(p^\star)$, form the non-increasing length-$2B$ residual sequence $[R_0],\dots,[R_{2B-1}]$ that subtracts $[y_o^{\rm buy}]$ in forward slot order $o=0..B-1$ first and $[y_o^{\rm sell}]$ in reverse slot order $o=B-1..0$ second, with $M_{2B}=0$ (or $2B+1$ entries with $M_{2B}$ computed when free disposal at price $0$ applies). Cut the $2B$ places into $m=\lceil 2B/s\rceil$ blocks of $s=\lceil\sqrt{2B}\,\rceil$ (the last possibly short); place $k$ is offset $k\bmod s$ of block $\lfloor k/s\rfloor$.
1. $[u_j]=$ C3 on $[R_{js}]$ with bound $BQ$ for every block $j$, not opened (labels `block`, `block-high`, `block-low`). $[e_j]=[u_j]-[u_{j+1}]$, with $[u_m]=0$.
2. In one round, $[P_k]=[e_{\lfloor k/s\rfloor}]\cdot[R_k]$ for every place (`select`); $[\bar R_q]=\sum_{k\equiv q}[P_k]$ for each offset $q<s$.
3. $[v_q]=$ C3 on $[\bar R_q]$ with bound $BQ$ for $q=1..s-1$, not opened (`slot`, `slot-high`, `slot-low`).
4. In one round, for every place $k$ in block $j$ at offset $q$: $[u_{j+1}]\cdot[R_k]$ unless $j$ is the last block (`keep`), and $[v_q]\cdot[P_k]$ unless $q=0$ (`clip`). $[M_k]$ is their sum, with $[P_k]$ in place of the second product when $q=0$.
5. $[c_o]=[\mathit{strict}_o]+([M_o]-[M_{o+1}])+([M_{2B-1-o}]-[M_{2B-o}])$: all crossing volume $\min(B(p^\star),A(p^\star))$ trades, the shorter side at $p^\star$ fills $100\%$, and forward slot priority rations only the longer side (earlier-slot buyers acquire $[M_o]-[M_{o+1}]$ first; earlier-slot sellers have $[M_{2B-1-o}]-[M_{2B-o}]=0$ unsold buy-back so they sell first).
- *Bit* (unit orders): in one round, the Beaver differences of $(c_o-\mathit{strict}_o)(\mathit{at}_o-(c_o-\mathit{strict}_o))$ and the coins; with nonzero extension-field weights $\gamma_0,\gamma_o\in\mathbb K^\times$ ($\mathbb K=\mathrm{GF}(P^d)$, $d=13$ at $P=8191$, soundness $(P^d-1)^{-1}\approx2^{-169}$, $13$ limbs $\approx21.1\text{ B}$) expanded from the coins, open all $d$ limbs of $\mathit{cert}=\gamma_0\sum_o(c_o-\mathit{sup}_o)+\sum_o\gamma_o(c_o-\mathit{strict}_o)(\mathit{at}_o-c_o+\mathit{strict}_o)\in\mathbb K$ and stop with an error if any limb is nonzero.
- Open $z_o=c_o+\pi_o$ for every live $o$.

Before 23 December mode `Value` opened $z_o=\mathit{at}_o\mathit{turn}_o+\pi_o$, with $\mathit{turn}_o=R_o$, and the owner clamped; mode `Bit` ran C3 on every $R_o$. The first let two owners around a third read its quantity (§7.2); both are replaced by the steps above, which are the same in both modes.

**Delivery** (`Order::read`). The owner computes $z_o-\pi_o$, which is its fill, in both modes.

**Ending and stopping.** The batch ends when the last round, the one of the $z_o$, has decoded. Only then does the protocol output anything: the price to everyone, and to each owner its result. If the batch stops, in whatever round and in either mode, honest parties output that it stopped and nothing else, and the validators erase the stock and every row computed from it, so it cannot be resumed [READ `Config::simulate`, `Engine::run`, `batch`, `allocate` at 5a3afb6: `simulate` returns the error alone, and the padded results are recorded only after `open_all` has decoded the whole last round]. The posts made before a stop stay on the board, and anyone can decode those openings that have $2f+1$ agreeing posts. That is public data and part of the adversary's view, not an output. `Config::trial`, the interface for the demo, returns that record, with the price if the search had ended, beside the error.

**Rounds.** One per scaled digit, three per step, and for the fills eight: one for `side`, two for each of the clamp's two sets of comparisons, its two rounds of products, and the results; mode `Bit` adds two (the certificate's products with the coins, and the $d$-limb extension certificate).

## 3. The ideal functionality $\mathcal F_{\rm price}^{\rm mode}$

0. *Before the decision.* When a ticket is reserved, the adversary learns it with everything the chain shows of it: its place in the order, its one-time holder key, funding reference and contact. It learns when a ticket has a string. At most $B_{\max}$ tickets are reserved, with $2\max(B_{\max},1)\,Q+1\le P$; further reservations are refused. (The code returns `Invalid` for a whole batch above the cap, so the chain has to refuse them.)
1. Each honest owner of a reserved ticket gives a well-formed order. The simulator gives, for each corrupted owner's ticket, a well-formed order or $\bot$; and it may name honest tickets to blank. It learns nothing about an order by doing so.
2. $R$ is the set of tickets with $\bot$, blanked, or not reserved; the book is the rest in ticket order, $B$ its size. Compute $p^\star$, $\mathit{left}=S-D_>(p^\star)=A_\le(p^\star)-B_>(p^\star)$, forward buyer turns $\mathit{turn}_o^{\rm buy}=\mathit{left}-\sum_{o'<o}q_{o'}[L_{o'}=p^\star\wedge\varsigma_{o'}=0]$, and reverse seller buy-back turns $\mathit{turn}_o^{\rm sell}=\mathit{left}-B_=(p^\star)-\sum_{o'>o}q_{o'}[L_{o'}=p^\star\wedge\varsigma_{o'}=1]$.
3. Give everyone $(B,R,p^\star)$. Give the owner of each live $o$ its post-clearing holding $y_o=q_o[L_o>p^\star]+[L_o=p^\star\wedge\varsigma_o=0]\min(\max(\mathit{turn}_o^{\rm buy},0),q_o)+[L_o=p^\star\wedge\varsigma_o=1]\min(\max(\mathit{turn}_o^{\rm sell},0),q_o)$, in both modes (buyers trade $y_o$ units; sellers trade $q_o-y_o$ units, so full crossing volume $\min(B_\ge(p^\star),A_\le(p^\star))$ trades). (Until 23 December mode `Value` gave $[L_o=p^\star]\,q_o\,\mathit{turn}_o\in\mathbb F$ instead. That is what the code opened, so the simulation went through, and it is the leak of §7.2: the functionality had been written to fit it.)

There is no abort, given that $2f+1$ honest validators hold shares. With delivery in time the simulator blanks no honest ticket.

*With a stop.* If fewer than $2f+1$ honest validators hold shares (at $n=3f+1$ with $f$ corrupted: if one was excluded in the preprocessing), step 3 becomes: give the adversary $(B,R,p^\star)$ and the $y_o$ of the corrupted owners; it answers *go on* or *stop*. On *go on* the honest parties get their outputs as above. On *stop* every honest party gets the message that the batch stopped: no price, and no owner a result, in both modes. There is no stop in which some honest owners have results and others do not.

What the public can still decode from the posts of a stopped batch (some signs, hence a range for $p^\star$; $p^\star$ itself if the search had ended; some $z_o$) is a function of the adversary's view, and the view is simulated from the adversary's outputs. It needs no clause here.

## 4. Lemmas

**Lemma 1 (Shamir, shift form).** For $C$ with $|C|\le f$ let $h_C=\prod_{c\in C}(1-X/\alpha_c)$. $F\mapsto F+\delta h_C$ is a bijection of the polynomials of degree at most $f$; it moves the secret by $\delta$ and fixes the shares in $C$. So the shares in $C$ of a uniform sharing are uniform and independent of its secret. *Mechanized:* `vanishing_poly`, `shamir_eval_shift`, `move_uniform`, `oshare_move`; `Shamir.shamir_shares_uniform`.

**Lemma 2 (posts carry nothing).** If $|C|=f$, every share of a sharing is a fixed linear function of its secret and the shares in $C$. (Interpolate at $0$ and the $\alpha_c$.) *Mechanized in the session `MPC_Adaptive`:* `Share_Through.evs_bij`, `cat_evs`.

**Lemma 3 (robust opening, at any time).** Let the shares of the honest validators that hold shares lie on one polynomial $F$ of degree at most $f$, and let at most $f$ validators be corrupted. At any moment, a polynomial $G$ of degree at most $f$ that agrees with at least $2f+1$ of the posts that have arrived equals $F$. If $2f+1$ honest posts have arrived, $F$ is such a polynomial. With $f+1$ corrupted validators at $n=3f+1$ another value can be decoded.

*Proof.* Among $2f+1$ agreeing posts at least $f+1$ are honest, so $G$ and $F$ agree at $f+1$ points. Tightness: $f+1$ corrupted posts on a $G\ne F$ that meets $F$ at $f$ honest points, with the other honest posts delayed. $\square$ [RAN `wrong_and_missing_posts`, `late_posts_change_nothing`, `hundred_validator_faults`.]

**Lemma 4 (strings).** Under $\mathcal F_{\rm prep}$, for a ticket $o$:
- (a) for every string $\Delta$ of the right form, all rows that placing makes from $\Delta$ are sharings of degree at most $f$, consistent on all validators;
- (b) their secrets are those of exactly one well-formed order $o(\Delta)$: $e_{o,j}$ is the indicator of the digit $(\rho_{o,j}+\Delta_j)\bmod2^{w_j}$, the side is $\beta_o\oplus\Delta_\varsigma$, the quantity has bits $r_{o,i}\oplus\Delta_i$; the tables are $a_{o,j}e_{o,j,h}$ and $a_{o,1}\varsigma_o$;
- (c) $\Delta\mapsto o(\Delta)$ is a bijection from strings of the right form to well-formed orders (for units, to pairs $(L,\varsigma)$);
- (d) for a fixed order, $\Delta_o$ is uniform on the strings of the right form and independent of the order, given the shares in $C$ of all rows.

*Proof.* (a) Rotation permutes rows; $x\mapsto1-x$ and $x\mapsto a-x$ are affine with public coefficients. (b) $u_{o,j,(h-\Delta)}=[\rho_{o,j}+\Delta\equiv h]$; $c\oplus r=c+(1-2c)r$; $a\beta$ becomes $a(1-\beta)$. (c) Subtraction mod $2^{w_j}$ and XOR are invertible for fixed $(\rho,\beta,r)$, and the digits of a level below $N$ are any digits. (d) $(\rho_o,\beta_o,r_o)$ is uniform and, by Lemma 1, independent of the shares in $C$; apply (c). $\square$
[RAN `every_payload_is_a_well_formed_order`, `frel_every_payload_is_an_order`, `every_honest_subset_reads_the_same_order`, `published_order_view_exhaustive`.] *Mechanized:* (d) as `string_uniform` for any finite abelian group.

**Lemma 5 (the rows of a digit).** Assume the rows of every live ticket are as in Lemma 4(b) and every product so far is correct. Entering digit $j$ with $\mathit{pre}$ the number written by the digits found so far, $e=R_j+w_j$:
- (a) $\mathit{at}_o=q_o[\lfloor L_o/2^e\rfloor=\mathit{pre}]$ and $\mathit{strict}_o=q_o[\lfloor L_o/2^e\rfloor>\mathit{pre}]$; for $j=1$ these are $q_o$ and $0$. After the first reach of a block, $\mathit{sup}_o=q_o\varsigma_o$; for units $\mathit{sup}_o=\varsigma_o$.
- (b) after reach, $g_{o,h}=\mathit{at}_o\,e_{o,j,h}$, and $\mathit{ex}_h=E(\lambda_j(h))$ for the level $\lambda_j(h)=(\mathit{pre}\cdot2^{w_j}+h+1)2^{R_j}-1$, the last level whose digits so far are $\mathit{pre}$ and $h$;
- (c) step 4 restores (a) for the next digit; after the last digit $\mathit{at}_o=q_o[L_o=p]$, $\mathit{strict}_o=q_o[L_o>p]$.

*Proof.* (b) $x_{o,j}e+ae=(\mathit{at}_o-a)e+ae$. $L>\lambda_j(h)$ iff $\lfloor L/2^{R_j}\rfloor>\mathit{pre}\cdot2^{w_j}+h$ iff the digits of $L$ so far exceed $\mathit{pre}$, or equal it with digit $j$ above $h$. (c) the same comparison at $h=lo$. $\square$ *Mechanized, in the clear:* `level_less`, `coded_row`, `coded_at_next`, `coded_strict_next`, `coded_first`, `coded_last`.

**Lemma 6 (Beaver).** $z=xy$. For fixed $x,y$, $(a,b)\mapsto(d,e)$ is a bijection of $\mathbb F^2$. *Mechanized, with the opening of the product:* `beaver_vals`, `beaver_view`.

**Lemma 7 (comparison C3).** Let $|v|\le\beta$, $1\le\beta$, $2\beta+1\le P$, and let the table be as in $\mathcal F_{\rm prep}$.
- (a) The output secret is $[v>0]$.
- (b) For fixed $v$ the map from $(r,a_1,b_1,a_2,b_2)$ to the opened $(c,d_1,e_1,d_2,e_2)$ is a triangular bijection: $c=v+r$, and each $d_i=x_i-a_i$, $e_i=y_i-b_i$ with $x_i,y_i$ table sums fixed by $r$ and $c$. The number of products depends on $c$ only.

*Proof.* As in the earlier manuscript: $v\in[1,\beta]$ iff $r=c-v$ lies in the cyclic interval $[c-\beta,c-1]$, which is $[r<hi'+1]-[r<lo']$ plus one when the interval wraps ($\beta\ge1$ makes the interval nonempty: for $\beta=0$ and $v=0$ the output would be 1; the code's bound is $\max(B,1)\,Q$); $r<a$ iff $r_h<a_h$, or $r_h=a_h$ and $r_l<a_l$. $\square$ [RAN `gadgets_exhaustive`.] *Mechanized:* `sign_value`, `bel_out`, `cmp_out`.

**Lemma 8 (price and search).** For a book with limits below $N$:
- (a) $E$ is non-increasing and $E(p)>0\iff p<p^\star$; $p^\star<N$ (`sign_threshold`, `price_lt`).
- (b) On the predicate $\lambda\mapsto[\lambda<p^\star]$ the search of §2, for any digit widths with $\sum w_j=k$ and any steps with $\sum_is_{j,i}=w_j$, returns $p^\star$. In each step the signs are ones for the $t=\lfloor(d-lo)/\mathit{size}\rfloor$ parts that end below the price's digit $d$ and zeros after them, so the error of step 3 never occurs and all signs are a function of $p^\star$. *Mechanized:* `kstep_threshold`, `no_sign_error_threshold`, `dsearch_threshold`, `wsearch_threshold`, `wsearch_threshold_run`; for books of blocks `coded_search_finds_price`, `coded_search_forms`.
- (c) $p^\star$ is the least equilibrium price and the tie rule's fills are an equilibrium allocation (`price_least_equilibrium`, `price_equilibrium`).

*Proof of (b).* Entering digit $j$, $\mathit{pre}=\lfloor p^\star/2^{R_j+w_j}\rfloor$. By the computation in Lemma 5, $\lambda_j(h)<p^\star$ iff $h<d$ for $d=\lfloor p^\star/2^{R_j}\rfloor\bmod2^{w_j}$. Inside the digit the invariant is $lo\le d<lo+\mathit{size}$: the tested value $lo+b\cdot\mathit{size}-1$ is below $d$ iff $b\le\lfloor(d-lo)/\mathit{size}\rfloor$. $\square$

**Lemma 9 (masked transcript).** Let a protocol's openings be linear forms, with public coefficients that may depend on earlier opened values, of sharings of degree at most $f$. Let the polynomials of the free sharings be independent and uniform given their secrets, and the others fixed affine forms of free ones. Let the designated secrets $\zeta_1,\dots,\zeta_M$ be uniform and independent, and let every opened value be of one of two kinds:
- *masked:* $\eta\,\zeta_i+\phi_i$ with $\eta\ne0$ public, $\zeta_i$ designated for this opening alone, and $\phi_i$ a function of the inputs and of $\zeta_1..\zeta_{i-1}$;
- *determined:* a function of $\mathrm{Out}$ (what the ideal functionality gives the adversary), of earlier opened values and of the adversary's own data.

Then (i) the masked values are uniform on $\mathbb F^M$ and independent of the inputs; (ii) for two inputs with the same $\mathrm{Out}$ there is a bijection of the honest coins that fixes the shares in $C$ of every sharing and maps the view of one run onto the view of the other; so the views (the shares in $C$ of every sharing, every validator's post of every opening, the opened values) are identically distributed.

*Proof.* (i) The map $\zeta\mapsto(\eta_i\zeta_i+\phi_i)_i$ is triangular with nonzero diagonal. (ii) Let $\tau$ be that map for the first input followed by the inverse of the map for the second. Under $\tau$ the opened values of the two runs agree: the masked ones by construction, the determined ones because their arguments do. Now move every sharing by (its new secret minus its old one) times $h_C$ (Lemma 1); for a derived sharing this is what the moves of the free ones give. The shares in $C$ do not change, and the post of validator $j$ in an opening with coefficients $\lambda$ changes by $h_C(\alpha_j)\sum_k\lambda_k\delta_k$, which is $h_C(\alpha_j)$ times the change of the opened value, zero. $\square$

*Mechanized:* `linear_view` (the second half, for any schedule of linear forms and any two lists of secrets with the same opened values), `mvals_uniform` and `unmask_mvals`, `mvals_unmask` (the first half), `masked_transcript_view` (their composition, with public strings drawn first) and `opened_values_simulated` (the opened values are a fixed function of uniform values, which is what the simulator samples). For the clamp mode the whole classification is mechanized (`clearing_view`, §11.2) for a coalition that follows the protocol, and the simulation with deviations is `malicious_private` (§11.1).

**Lemma 13 (telescoped clamp; new, 23 December).** For a book in ticket order with price $p^\star$ let $\mathit{turn}_o=S-D_>(p^\star)-\sum_{o'<o}q_{o'}[L_{o'}=p^\star]$ for $o=0..B$, and $M_o=\max(\mathit{turn}_o,0)$.
- (a) The tie rule's fill is $x_o=q_o[L_o>p^\star]+M_o-M_{o+1}$.
- (b) $\mathit{turn}_B\le0$, so $M_B=0$.

*Proof.* (a) If $L_o\ne p^\star$ then $\mathit{turn}_{o+1}=\mathit{turn}_o$ and the difference is $0$. If $L_o=p^\star$ then $\mathit{turn}_{o+1}=\mathit{turn}_o-q_o$: when $\mathit{turn}_o\le0$ both maxima are $0$; when $0<\mathit{turn}_o\le q_o$ the difference is $\mathit{turn}_o$; when $\mathit{turn}_o>q_o$ it is $q_o$; in each case $\min(\max(\mathit{turn}_o,0),q_o)$. (b) $\mathit{turn}_B=S-D_\ge(p^\star)\le0$ by the proof of Theorem 2(b): every selling block bids for its own units at its limit. $\square$ [RAN `matches_reference_*`, `blocks_match_reference`; docs/horizon/02-clearing-protocols.py part A on 3,000 books.] *Mechanized:* `Function_Release_Clamp.fills_telescoped` (part (a), for the tie rule's `fills` of `Function_Release`, every price and every starting supply) and `nothing_left_at_equilibrium` (part (b), at every equilibrium price).

**Lemma 14 (the clamp's hidden search; new).** Let $R_0\ge R_1\ge\dots\ge R_{B-1}$, $|R_o|\le BQ$, and cut the slots as in §2 with $u_j=[R_{js}>0]$, $e_j=u_j-u_{j+1}$ ($u_m=0$), $P_o=e_{\lfloor o/s\rfloor}R_o$, $\bar R_q=\sum_{o\equiv q}P_o$, $v_q=[\bar R_q>0]$. Then for slot $o$ in block $j$ at place $q$,
$$u_{j+1}R_o+(q=0\ ?\ P_o : v_qP_o)=\max(R_o,0).$$

*Proof.* The $u_j$ are ones and then zeros, because $R$ falls; so $e$ is zero or the indicator of the one block $J$ with $u_J=1$, $u_{J+1}=0$. For $j<J$: $u_{j+1}=1$, so every $R$ of block $j$ is at least $R_{(j+1)s}>0$, and $e_j=0$; the sum is $R_o=\max(R_o,0)$. For $j>J$, or when $e=0$ and $u_0=0$: $u_{j+1}=e_j=0$ and $R_o\le R_{js}\le0$; the sum is $0$. For $j=J$: $u_{J+1}=0$, $P_o=R_o$ and $\bar R_q=R_o$ (the other blocks contribute $0$); for $q>0$ the sum is $[R_o>0]R_o$; for $q=0$ it is $R_{Js}$, which is positive because $u_J=1$. The comparisons are within their bound because $|\bar R_q|\le BQ$. $\square$ [RAN `matches_reference_*`, `blocks_match_reference`; the mutations `clamp: …` of `scripts/mutate.py`, each killed (`clamp-mutations.out`).] *Mechanized:* `Function_Release_Clamp.falling.clip`, for every non-increasing integer sequence and block size, with an instance (`ex_falling`). The count of positive entries used by §13 is not mechanized.

## 5. Theorem 1 (privacy)

**Theorem 1.** Under $\mathcal F_{\rm prep}$, $\mathcal F_{\rm ch}$, (F1)–(F3) and $n\ge3f+1$, the protocol of §2 realizes $\mathcal F_{\rm price}^{\rm mode}$ with $\Delta(\mathrm{REAL},\mathrm{IDEAL})=0$ against every static adversary corrupting at most $f$ validators and any owners. If the preprocessing excluded honest validators, so that $\mathcal F_{\rm prep}$ gives shares only to a set $H'\subseteq H$ of the honest ones with $|H'|<2f+1$, the same holds for the functionality with a stop.

### 5.1 Every opened value

"Secret" is the designated secret; the order $\prec$ is the order of the rows below, and inside a row protocol order. $X$ is the book of live orders: the honest ones and those extracted from corrupted strings.

| # | Value | Where | Kind | Secret; or what determines it |
|---|---|---|---|---|
| 1 | $\Delta_o$, honest owner | chain | masked (in $\prod_j\mathbb Z_{2^{w_j}}\times\mathbb Z_2^{1+b}$) | the ticket's $(\rho_o,\beta_o,r_o)$; Lemma 4(d) |
| 2 | $\Delta_o$, corrupted owner | chain | adversary's | its order is $o(\Delta_o)$, Lemma 4(c) |
| 3 | $x_{o,j}=\mathit{at}_o-a_{o,j}$, every live $o$, scaled $j$ | reach | masked | $a_{o,j}$; $\mathit{at}_o$ is a function of $X$ and the digits found (Lemma 5) |
| 4 | $c=\mathit{ex}_h+r$, each comparison of the search | step | masked | that table's $r$; $\mathit{ex}_h=E(\lambda_j(h))$ |
| 5 | $d,e$ of a product inside C3 | step | masked | the triple's $a,b$; the factors are table sums fixed by $r$ and $c$ |
| 6 | sign $\sigma$ at value $h$ of digit $j$ | step | determined | $[\lambda_j(h)<p^\star]$ (Lemmas 7(a), 8(a)); $h$ follows from earlier signs |
| 7 | $d,e$ of $\mathit{at}_o\cdot\varsigma_o$ (`side`), $c=R_{js}+r$ of each block's comparison, and the $d,e$ inside | fills | masked | the triples' $a,b$; that table's $r$ |
| 8 | $d,e$ of $e_j\cdot R_k$ (`select`) | fills | masked | the triple's $a,b$ |
| 9 | $c=\bar R_q+r$ of each place's comparison, the $d,e$ inside, and the $d,e$ of $u_{j+1}R_k$ and $v_qP_k$ (`keep`, `clip`) | fills | masked | $r$; $a,b$ |
| 10 | `Bit`: coins | fills | masked | the coin itself ($\phi=0$) |
| 11 | `Bit`: $d,e$ of the certificate's products | fills | masked | $a,b$ |
| 12 | `Bit`: $\mathit{cert}\in\mathbb K=\mathrm{GF}(P^d)$ ($d$ limbs) | fills | determined | $0^d$ (Theorem 3(d)) |
| 13 | $z_o$, honest owner | fills | masked | $\pi_o$ |
| 14 | $z_o$, corrupted owner | fills | determined | $y_o+\pi_o$: its ideal output and its own pad |

Besides these the adversary receives, on $\mathcal F_{\rm ch}$, the honest validators' shares of the answer rows of each corrupted owner's ticket. With the corrupted validators' shares these are the whole polynomials of $[\Pi_o]$ and $[\pi_o]$, and their secrets $(\rho_o,\beta_o,r_o,\pi_o)$. They are the adversary's own data; the scalars $a_{o,j}$ of its tickets stay hidden from it, which is why row 3 is masked for corrupted orders too.

Checks.
- *Every row of §2 is in the table.* Reach opens row 3. A step opens rows 4, 5, 6. The clamp opens rows 7, 8, 9 in both modes; `Bit` adds rows 10, 11, 12; then rows 13/14. Nothing else is posted [READ `clear.rs`, `lib.rs` at the clamp's commit: every `open(..)` label: `quantity`, `digit`, `masked`, `high`, `low`, `sign`, `block`, `block-high`, `block-low`, `select`, `slot`, `slot-high`, `slot-low`, `keep`, `clip`, `coin`, `argmax`, `certificate`, `fill`; `excess` exists only under the test fixture `leak`]. No sign of the clamp is opened: the place where the $[R_o>0]$ turn names an order whose limit is the price, and which one is nobody's business.
- *Every search form.* The form changes which values $h$ are tested and how many comparisons share a round. Rows 3 to 6 do not depend on it, and Lemma 8(b) gives row 6 for every form.
- *Each designated secret is designated once.* $a_{o,j}$ is opened against once, in the reach of digit $j$; its table enters later rows only inside $\mathit{ex}$, $\mathit{at}$ and $\mathit{strict}$, which are opened under other masks. A table's $r$ is used by one comparison; its indicator rows enter only the factors of row 5, masked by a triple. A triple serves one product. $\pi_o$ is opened against once. For blocks $a_{o,1}$ also scales the side bit; that row is never opened.
- *Derived secrets are the clear values.* By Lemmas 4 to 7, on the book $X$.
- *Shape.* The number of rounds and openings depends on $B$, the shape and the mode (the clamp's blocks are a function of $B$); the number of products in a comparison on its opened $c$ (Lemma 7(b)).
- *The clamp's factors.* Rows 7 to 9 open against fresh tables and triples; their factors $R_o$, $e_j$, $u_{j+1}$, $v_q$, $P_o$ are affine forms of earlier rows and products, never opened. Their secrets are the clear values of Lemmas 13 and 14, which is all Theorem 3(d) uses; the simulator needs none of them.

### 5.2 The simulator

$\mathcal S$ runs the adversary and plays $\mathcal F_{\rm prep}$, $\mathcal F_{\rm ch}$, the honest validators and the honest owners.
1. *Preprocessing and reservations.* Take the corrupted shares of the free rows from the adversary and compute those of the derived rows. Reserve a ticket for each honest owner when $\mathcal F_{\rm price}$ says so. Sample the secrets of the tickets that corrupted owners reserve, as $\mathcal F_{\rm prep}$ does. Sample nothing else.
2. *Hand-out.* To a corrupted owner send, for each honest validator, the shares of its answer rows: by Lemma 2 from the secret and the corrupted shares. For an honest owner collect what the corrupted validators and the network deliver, and decide as the owner does whether it decodes: this uses only who delivered and whether the delivered values lie on the polynomial fixed by the corrupted shares and a secret, and by Lemma 3 it does not depend on the secret.
3. *Strings.* For each honest owner that decodes, publish a uniform string of the right form. Blank at $\mathcal F_{\rm price}$ the honest tickets whose owner does not decode and those whose string misses the decision: such a string has been seen, it is uniform like the others, and its ticket's rows are not used again. At the decision read every corrupted ticket's string: if it has the right form send $o(\Delta_o)$, computed from the ticket's mask, else $\bot$.
4. *Outputs.* Receive $(B,R,p^\star)$ and $y_o$ for the corrupted owners.
5. *Openings*, in protocol order: sample a masked value uniformly; compute a determined one from row 6, 12 or 14. For each opening give the adversary the honest posts: by Lemma 2 from the opened value and the corrupted shares of the opened row, which are the public linear combination of the corrupted shares of prepared rows. Take the adversary's posts and delays, and close rounds as the protocol does. If a round stops the batch, send *stop* to $\mathcal F_{\rm price}$ and sample nothing more; if the last round decodes, send *go on*.
6. Output what the adversary outputs.

### 5.3 Proof

Take $|C|=f$. In the real execution, by Lemma 3 and Theorem 3(b), every opening decodes to the value of the opened row whatever the corrupted validators post and whenever posts arrive; so the opened values, and with them every public coefficient, do not depend on the adversary's posts. The adversary's view is then a deterministic function $\Phi$ of: its coins; the corrupted shares $\kappa$ of every prepared row; the masks and pads of its own tickets; the honest strings; the opened values, in order. The honest posts are filled in by Lemma 2 and the adversary's messages by running it.

- $\kappa$ is the adversary's choice in both worlds.
- The masks and pads of its own tickets are uniform and independent of everything else in both worlds.
- The honest strings are uniform and independent of the honest orders, of $\kappa$ and of the adversary's tickets (Lemma 4(d)); so the corrupted strings, which the adversary may choose after seeing them, and the orders extracted from them, are distributed as in the ideal world. The set of honest tickets that end blank is a function of the adversary's actions in both worlds (step 2).
- Given all that, the masked opened values are uniform and independent (Lemma 9(i) with the classification of §5.1), and each determined value is the stated function of $(B,R,p^\star)$, the $y_o$ of corrupted owners, their pads, and earlier values (Lemmas 5 to 8, Theorem 3(c),(d)).

$\mathcal S$ samples exactly this, so the views are identically distributed. The honest owners' outputs: in the real world an honest owner that decoded holds the true $\pi_o$ (Lemma 3 for its answer rows) and reads $z_o-\pi_o=v_o$, which is $y_o$ of the functionality on the book $X$ by Theorem 3(d); in the ideal world it gets $y_o$. Jointly with the view the two agree, because given the view the honest outputs are a function of the honest orders and $X$ in both worlds.

*With a stop.* Only validators of $H'$ post for the honest side, and Lemma 2 gives their posts as before. Whether an opening decodes depends on which posts have arrived and on their errors relative to the row's polynomial, not on its secret (Lemma 3: what decodes is the row). So the round in which the batch stops, if it does, is the same function of the view in both worlds. On a stop the honest outputs are the constant "stopped" in both worlds; otherwise they agree as above. $\square$

**Remarks.**
- *No error term.* Extraction is the inverse of a bijection. Nothing is checked about an order, so there is no soundness error to count.
- *What the earlier sketch (Theorem 1′) left out.* (1) The adversary can keep an honest order out by keeping the owner from decoding or its cell from the chain; the functionality has to say so, and the choice does not depend on the order. An owner that publishes evidence of a wrong answer (§9) shows its mask, and with its string its order; that is its own act and outside the functionality. (2) A corrupted owner receives whole polynomials of its answer rows, not only values; they are a function of what it already holds. (3) The scalars of a corrupted owner's own ticket are hidden from it, so its digit openings are masked, not determined. (4) For blocks the first scalar is used twice, once against an opening and once inside a row that is never opened. None of these adds to what is revealed.
- *What is revealed, exactly.* To everyone, and to any $f$ validators: the reservations and when strings are posted, $B$, $R$, $p^\star$. To an owner: its fill, in both modes. A coalition of owners learns its members' fills and nothing else (§7.2).

## 6. Theorem 3 (correctness and robustness)

**Theorem 3.** Assume $\mathcal F_{\rm prep}$, (F1)–(F3), a decision that fixes one string per ticket, and at most $f$ corrupted validators, which may be wrong, silent or late in any mixture; honest posts may be delayed arbitrarily.
- (a) *Orders.* A ticket is live iff its string has the right form, and then the validators hold consistent sharings of exactly the order $o(\Delta)$. No owner, network or $f$ validators can make a live ticket hold two orders, or none.
- (b) *Openings.* Every row that is opened is a sharing of degree at most $f$ consistent on all validators that hold shares. An opening that decodes, at any reader and at any time, decodes to the row's secret. No post is ever needed in time and no validator is excluded.
- (c) *Price.* No step meets signs that no price explains. The output is $p^\star(X)$ for the book $X$ of live orders, the least equilibrium price.
- (d) *Fills.* When the batch has ended, every owner that decoded its pad reads the fill of the tie rule: $q_o$ above the price, $\min(\max(\mathit{turn}_o,0),q_o)$ at it, $0$ below. The fills lie in every order's demand at $p^\star$ and sum to $S$. In mode `Bit` the certificate opens $0$.
- (e) *End.* Let $H'$ be the honest validators that hold shares. If $|H'|\ge2f+1$, then once the posts of $H'$ for a round have arrived the round decodes; so the batch ends with $p^\star$ and every $z_o$, and no step can stop it.
- (f) *Tightness.* $f+1$ corrupted validators can make an opening decode to another value.

*Proof.* (a) Lemma 4(a)–(c); a string is one public value on the chain. (b) By induction over the openings: every opened row is an affine combination of rows of $\mathcal F_{\rm prep}$ and of rows of (a), with coefficients fixed by earlier decoded values, which are correct by induction; then Lemma 3. (c) The secret of each sign is $[\mathit{ex}_h>0]=[\lambda_j(h)<p^\star]$ by Lemmas 5(b) and 7(a), using $|E|\le BQ$ and (F3); then Lemma 8(b). (d) By Lemma 5(c), $R_o$ of §2 is $\mathit{turn}_o=\mathit{left}-\sum_{o'<o}q_{o'}[L_{o'}=p^\star]$, with $|R_o|\le BQ$. By Lemma 14 the clamp's $M_o$ is $\max(\mathit{turn}_o,0)$ for $o<B$, and $\mathit{turn}_B\le0$ (Lemma 13(b)) makes $M_B=0$ right; by Lemma 13(a) $c_o$ is the tie rule's fill, and the owner reads $z_o-\pi_o=c_o$. In mode `Bit` each certificate term is $0$ because $c_o-\mathit{strict}_o\in\{0,\mathit{at}_o\}$ for units, and $\sum_oc_o=S$ by `sum_fills` and Theorem 2(b). Equilibrium: `fills_demand`, `price_equilibrium`. (e) Lemma 3, second sentence, round by round. (f) Lemma 3. $\square$
[RAN `matches_reference_*`, `blocks_match_reference`, `wide_search_matches_and_opens_only_the_price`, `digit_search_exhaustive`, `late_honest_post_does_not_admit_a_two_faced_order`, `late_posts_change_nothing`, `sandwich_reads_only_its_own_fills`.]

**What remains assumed before the decision.**
1. *The stock is $\mathcal F_{\rm prep}$'s.* Theorem 4 gives that for the preprocessing as coded. A validator excluded there holds no shares (`Stock::absent`) and posts nothing online.
2. *$|H'|\ge2f+1$ for (e).* At $n=3f+1$ this means that no honest validator was excluded, so that every honest post of the preprocessing was in time. Without it the adversary can stop the batch, also after the price is decided, and then no honest party has an output (§3). Safety, (a) to (d), does not need it: at least $f+1$ of any $2f+1$ agreeing posts are honest, and that is all Lemma 3 uses.
3. *Owners.* An owner needs $2f+1$ agreeing answers and its cell on chain before the close; otherwise its ticket is blank. Nothing about its order is exposed, but whoever can cut owners off can thin a batch (Theorem 2(e) then applies to the thin batch).
4. *The chain.* One decision, one string per ticket.

**The certificate under faulty preprocessing**, outside the assumptions: if some conservation or argmax term is nonzero in $\mathbb F$, the degree-$d$ extension certificate in $\mathbb K=\mathrm{GF}(P^d)$ ($d=13$ at $P=8191$) opens $0^d$ with probability at most $1/(P^d-1)\approx8191^{-13}\approx2^{-169}$ over the weights; it does not check ticket priority or that the price is the least one.

## 7. What the price says (Theorem 2)

Unchanged from the manuscript of 21 December: it is about the outputs and not the protocol. "Cheap mode" is mode `Value`, "certificate mode" is mode `Bit`, the "rejected set" is the set $R$ of blank tickets, Theorem 1 is §5's and Theorem 3(d) is §6's.

### 7.1 The public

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

*Proof.* (a) Lemma 8. (b) Necessity: $x_o\ge q_o[L_o>p]$ and $x_o\le q_o[L_o\ge p]$; sum over $o$. Sufficiency: the tie rule of §2 (`fills` in the Isabelle theory). Leastness: a $p<p^\star$ has $D_>(p)>S$. That $p^\star$ is an equilibrium price:
- if $p^\star=0$, then $D_\ge(0)=\sum_oq_o\ge S$, because every selling block bids for its own units;
- if $p^\star>0$, then $D_\ge(p^\star)=D_>(p^\star-1)>S$ on the integer grid.

(c) $U(p^\star)=D_>(p^\star-1)-D_>(p^\star)>S-S=0$. (d) Direct computation; the indistinguishability is Theorem 1. (e) Let $h$ be the highest buyer limit. At $p=h$ only sellers are strictly above, so $D_>(h)\le S$. At $p<h$ every seller is above $p$ and so is some buyer, so $D_>(p)>S$. With no buyer, $D_>(0)\le S$. If all asks are above $h$, then $D_>(h)=S$, so $\mathit{left}=0$ and no buyer is filled. (f) Theorem 1. $\square$

This is L18's one-dimensional instance [READ L18 §0, §2.3 item 1: "the price is information"; §1.5: least equilibrium prices exist and are unique for strong substitutes, Murota Thm 8.3 via L18]. For one good, (b) needs only the direct argument above. The equilibrium grid is the integer tick grid; integer prices suffice for integer bids (Murota fn 42, via L18).

### 7.2 Owners

**Proposition 2'** (restated 23 December). Let $\mathit{left}=S-D_>(p^\star)\ge0$ and $U_{<o}=\sum_{o'<o}q_{o'}[L_{o'}=p^\star]$ over live orders.
- *Both modes.* Owner $o$ learns its fill $y_o$ and nothing else: $q_o$ above the price and $0$ below it, which $p^\star$ and its order already say, and at the price $\min(\max(\mathit{left}-U_{<o},0),q_o)$. So at the price an owner learns $\mathit{left}-U_{<o}$ exactly when it lies strictly between $0$ and $q_o$ (its order was partly filled), and otherwise only which side of that range it lies on. In mode `Bit` (unit dots) this is the bit $[\mathit{left}>U_{<o}]$.
- *Coalitions, and the sandwich.* A coalition of owners learns the tuple of its members' fills, by Theorem 1. Tickets are reserved in public before orders exist, so a coalition can hold the tickets on either side of a victim's. With one-unit orders at the price in both it learns two bits: whether a unit was left at its first ticket, and whether one was still left after the victim's. Over victim quantities $1..7$ against seven units for sale the second bit changes once, at $6$ (`sandwich_reads_only_its_own_fills`). Before 23 December mode `Value` gave each owner at the price $\mathit{left}-U_{<o}$ itself, and the two owners' values differ by the victim's quantity plus one: on the same book they decoded $7$ and $6-q$ (`sandwich.out`), seven different views for seven quantities. That leak was in the functionality, which had been written to say what the code opened (finding 13 of the 23 December audit).
- *What remains is the rule's.* Under any rule that serves tickets in order, the owner of a later ticket learns from its own fill whether the units ran out before its turn. Hiding that needs another rule (for instance a random order among the orders at the price, drawn after they are fixed), not another protocol.
- *Sequences of batches.* Nothing here bounds what a sequence of batches reveals (REPORT §3.4, §9 item 8).

*Proof.* The ideal outputs of §3 and Theorem 1. $\square$ [RAN `view_with_the_adversarys_own_orders`: 5 classes $(p^\star,y_o)$ in both modes, where the residual mode had 6; `view_around_a_victim_depends_only_on_its_own_fills`: two owners of the adversary around every victim order of four levels, both sides and quantities 0 to 3, multi-unit mode; 4 classes of (price, the two fills), 32 books agree within their class and books with the same price and other fills do not.]

## 8. Preprocessing as coded (Theorem 4)

[READ `prep.rs` at a7ef8dd, with 2664a08 and e3a8102: `attempts`, `Ctx::attempt`, `dealing`, `audit_ok`, `Ctx::extract`, `Ctx::compute`, `Ctx::check_products`, `Ctx::fold`, `Ctx::dispute`; `field.rs` `Ext`; `net.rs`.]

### 8.1 The protocol

Parties still *active* run an attempt. $A$ is the active set, $n_a=|A|$, and an attempt needs $n_a\ge2f+1$. Every party signs one statement per round over everything it sends in that round, private messages included. Each active party has a fresh 32-byte seed for the attempt. $\theta=\lceil128/\lfloor\log_2P\rfloor\rceil$ is the number of audits and of coins per challenge (11 for $P=2^{13}-1$, 8 for $2^{19}-1$).

0. **Relay keys**, only if the relay list (step 7) is not empty. Every party posts an ML-KEM-768 key made from its seed for this attempt. A missing or invalid key blames its author.
1. **Deal.** Each dealer expands its seed into $\chi+\theta$ *pairs*, polynomials $(\ell,\hbar)$ of degrees at most $f$ and $2f$ with one uniform constant, and $\chi'+\theta$ *singles*, uniform polynomials of degree at most $f$. It sends each party its values privately and commits to a coin. A deal for a pair on the relay list goes over the board, encrypted to the recipient's relay key with coins from the dealer's seed and a SHAKE256 stream that names session, dealer and recipient.
2. **Reveal.** Everyone posts its coin. A missing or wrong reveal blames its author. The challenge is the hash of all reveals, expanded into the audits' coefficients.
3. **Audit.** Per dealer and audit, every party posts three values: a sacrificed pair plus the combination of the usable pairs (both halves), and a sacrificed single plus the combination of the usable singles; or a complaint if the deal did not reach it. The attempt goes on only without complaints and if all words are exact: degrees $f$, $2f$, $f$, and the first two equal at $0$.
4. **Mix.** $n_a-f$ rows of a Vandermonde matrix over the active dealers turn the dealers' usable pairs and singles into the output pairs and singles.
5. **Products and openings.** A product of rows $[x],[y]$ takes an unused output pair: the posts $\hbar(\alpha_r)+x_ry_r$ must be exactly a word $W$ of degree at most $2f$, and the result is $W(0)-\ell$. An opening must be exactly a word of degree at most $f$. Every other random value (triple factors, the roots of the bits, scalars, pads, coins) is an output single. In rounds: triples and squares; open the squares and make a bit from each nonzero one; the indicator rows of all digits, level by level; each comparison's all-ones product and the tickets' scalings; open the all-ones products together with $\theta$ coins.
6. **The check of the products**, after Goyal and Song (ePrint 2020/134, §5). $\mathbb E=\mathbb F[X]/(X^d-g)$, $d=13$ for $2^{13}-1$ and $9$ for $2^{19}-1$. The $N$ products of step 5, recorded as $(x,y,z)$, are cut into $c_1=\min(16,N)$ chunks. A weight in $\mathbb E$ per position, expanded from the coins opened in step 5, gives each chunk $m$ the claim $\sum_tv_t\,x_{m,t}y_{m,t}=\sum_tv_tz_{m,t}$, whose right side the parties hold. A *level* turns $c$ chunks with claims into one inner product with a claim: with $F_t,G_t$ the polynomials of degree $c-1$ through the chunks' entries at the nodes $1..c$ and $h=\sum_tv_tF_tG_t$, the parties make, in one round, the claims they do not hold and $h$ at the nodes $c+1..2c-1$, as products of degree $2f$; in the next round they open $\theta$ fresh coins and take from them a point $r\in\mathbb E\setminus\mathbb F$; the result is $(v_tF_t(r))_t$, $(G_t(r))_t$, $h(r)$. In later levels the last chunk's claim is the total minus the others. When fewer than 16 entries are left, a level with each entry as a chunk and one more chunk of random singles gives a triple $(a,b,c)$, which is opened with exact words of degree $f$ and accepted iff $ab=c$.
7. **Failure.** A party with no readable post in a round is blamed. A failed audit, word or check starts a *dispute*: every party publishes its seed and the deals it used, everyone recomputes every party's relay key, deals and posts, and whoever differs is blamed. The published seeds open the relayed deals. A deal that the dealer committed and the recipient reports missing puts the pair on the *relay list*: in later attempts that pair's deals are relayed. A party in more than $f$ such pairs is blamed. Blamed parties leave. Too few nonzero squares or accepted comparisons is a *shortage*. It goes through the same replay; if that blames nobody it was chance, the attempt is repeated with the same parties, and eight such in a row stop the preprocessing.

At the end of an attempt its seeds, and with them its relay keys, its deals and extracted rows are erased; what remains are the stock's shares.

### 8.2 Statement

**Model.** $n=3f+1$; a static adversary with a set $C$, $|C|\le f$. The board is authenticated: one statement per party and round counts. The code gives **one value per place** under it. A statement is a Merkle root, and a corrupted party can put two values at one place, each with a valid opening. So every reader of public posts takes all of a sender's posts of the round or none, and exactly one at each place the protocol gives (`Board::whole`, used for the relay keys, the deal round's relayed deals and coin commitments, and every later post). This fixes them: the root hashes the public half and the private half under different tags, each with its count of leaves, so one root has one list of public posts unless a hash collides. A dealer whose public posts of the deal round do not read as a whole has no commitment, and is blamed at the reveal. [READ `net.rs` `whole`, `pqtr-core` `auth.rs`; the code lane tests a dealer with two commitments, deviation `TwoCoins`.] Private deals are read by their own openings: two at one place matter only from a corrupted dealer, its honest recipient keeps the first readable one, before the reveals, and the audit is about the deals that the honest parties keep. SHA3-256, SHAKE256 and the board's Keccak-256 are random oracles with at most $q$ queries. Signatures are unforgeable up to $\varepsilon_{\rm sig}$. Two timing hypotheses, kept apart:
- **(T1)** private deals between honest parties arrive in the deal round. Needed for (a) and (d) only;
- **(T2)** every post of an honest party is on the board in its round.

**Theorem 4.**
- (a) *Blame.* Under (T1) an honest party is blamed only for a post of its own that missed its round; under (T1) and (T2), never. Without (T1) it can also be excluded for being in more than $f$ pairs.
- (b) *Form.* In an attempt that outputs a stock, every row is consistent on the honest active parties and every ticket, table and triple has the values of §1.3, except with probability $\varepsilon_{\rm aud}+\varepsilon_{\rm chk}$, however many honest parties were excluded before.
- (c) *Secrecy.* Let $\mathcal S_{\rm prep}$ run the honest parties' code on fresh seeds in every attempt and, in the attempt that succeeds, give $\mathcal F_{\rm prep}$ the corrupted parties' shares of every free stock row (for a corrupted party that was excluded, the row's polynomial at its point). The adversary's view of all attempts, jointly with the honest active parties' stock shares, is within
$$\varepsilon_{\rm prep}=M\Big(f\,P^{-\theta}+\frac{1+2\sum_i(c_i-1)}{|\mathbb E|-P}\Big)+\frac{(\ell_{\rm c}+1)\,q}{P^{\theta}}+\frac{(q+2nM)^2}{2^{256}}+\varepsilon_{\rm sig}+\varepsilon_{\rm rel}$$
of the simulated one, where $M$ is the number of attempts, $c_i$ the numbers of chunks of the check's $\ell_{\rm c}$ levels, and $\varepsilon_{\rm rel}=M\,|H|(|H|-1)\,(\mathrm{Adv}^{\rm ind\text{-}cca}_{\rm KEM}+q/2^{256})$ for deals relayed between honest parties. Under (T1) there are none and $\varepsilon_{\rm rel}=0$. The adversary chooses its own shares and when to make an attempt fail, and so conditions only public by-products (opened squares, dropped comparisons, audit words). It learns nothing about a secret of the stock and cannot bias one.
- (d) *Ending, under (T1) and (T2).* The adversary causes at most $f(f+1)$ failed attempts. Then an attempt succeeds, up to chance shortages, each with probability at most $\delta_{\rm short}$ (below). So $M\le f(f+1)+1$ plus the chance shortages, and all of $H$ holds shares.

Per attempt, the first term of $\varepsilon_{\rm prep}$ is $\varepsilon_{\rm aud}$ and the second $\varepsilon_{\rm chk}<2^{-128}$ (`sound: 128`). The third is a query that guesses the coins of a challenge before they are opened: the check has one challenge for its weights and one per level, and a query names one session, so one attempt.

*Numbers* (recomputed from `Params::shape` and `check_plan` at 2664a08 [RAN, review]; the new spares change none of them). $P=2^{13}-1$, $f=33$, 1,000 unit tickets, 2-bit digits: $\theta=11$, $d=13$, four levels of 16, 16, 16 and 8 chunks. Per attempt $\varepsilon_{\rm chk}\approx2^{-162}$ and $\varepsilon_{\rm aud}\approx2^{-138}$; over $M=f(f+1)+1=1{,}123$ attempts the audit term is $2^{-127.8}$, and the guessing term is $q\cdot2^{-140.7}$. So 128 bits is a statement about the check per attempt and not about $\varepsilon_{\rm prep}$.

*Chance shortages.* An attempt needs enough nonzero squares and enough comparison masks that are not all ones. The code takes for each the fewest spares with which the exact binomial tail is at most $2^{-25}$ (`spares`), so $\delta_{\rm short}\le2^{-24}\approx6\cdot10^{-8}$ for every batch that `Config::valid` accepts. The factors: a square is $0$ with probability $1/P$, a mask of $\lfloor\log_2P\rfloor+1$ uniform bits is all ones with probability $1/(P+1)$, trials are independent. The bound is for squares without errors. That covers every shortage whose replay blames nobody, because a post that adds an error differs from the replay. [RAN, review, the tail summed independently: at $P=2^{13}-1$ and 1,000 unit tickets in mode `Value`, 2 spare masks and 11 spare squares, $2^{-28.0}$; at 4,095 tickets in mode `Bit` with $2^{24}$ levels, 8 and 47, $2^{-25.4}$; the worst of eight shapes $2^{-25.0}$.] Before 2664a08 the code had 32 spare squares at every size, and $\delta_{\rm short}$ reached $2\cdot10^{-3}$ at the largest batches. A shortage costs an attempt and no security.

### 8.3 Lemmas

$H_a$ is the set of honest active parties. $|H_a|\ge n_a-f\ge f+1$ always; $|H_a|\ge2f+1$ if no honest party was excluded.

**Lemma P1 (linear test).** Let $\mathcal C\subseteq\mathbb F^m$ be a linear code and $v_0,\dots,v_\chi\in\mathbb F^m$ with some $v_i\notin\mathcal C$, $i\ge1$. For uniform $\gamma\in\mathbb F^\chi$, $\Pr[v_0+\sum_i\gamma_iv_i\in\mathcal C]\le1/P$.

*Proof.* Compose with a linear functional that vanishes on $\mathcal C$ and not on $v_i$: a nonconstant affine function of $\gamma_i$. $\square$

**Lemma P2 (audit).** Fix a corrupted dealer's deals to $H_a$ before the challenge. If some usable single, or low half, does not lie on a polynomial of degree at most $f$ on $H_a$, or some usable pair is not on $H_a$ the values of a pair of degrees $f,2f$ with one constant, the dealer's audits pass with probability at most $P^{-\theta}$, whatever the corrupted parties post. If $|H_a|\le2f$, every pair with a consistent low half is a pair on $H_a$, so then the audit of the high half says nothing and nothing is missing. For an honest dealer the audit words are uniform given the corrupted shares and independent of the usable secrets.

*Proof.* Pairs and singles restricted to $H_a$ form linear codes, and the restriction of an accepted word lies in the code; Lemma P1 with $\theta$ independent challenges. If $|H_a|\le2f$, a polynomial of degree at most $2f$ takes any values on $H_a$ and any value at $0$. For an honest dealer the sacrificed pair or single is uniform given its values on $C$ and is added to the combination. $\square$

**Lemma P3 (challenges).** The deals of all dealers are fixed before the reveals, and the challenge of an audit is uniform given them, except with probability $(q+2n)^2/2^{256}$ per attempt. This uses one value per place (§8.2): a dealer has one commitment, and it fixes one coin. The coins of a challenge of the product check are uniform and unknown to the adversary until the round that opens them, and every word that the challenge concerns was posted in an earlier round.

*Proof.* Deals and the commitment are under one signed statement of the deal round. A corrupted party can reveal its coin or nothing, and nothing ends the attempt. An honest coin is hidden by $\mathsf H$ until its reveal. For the check: a coin is an output single (Lemma P4), its opening is an exact word of degree $f$, which $f+1$ honest posts fix, so nobody changes it. The weights' coins are opened in the round of the all-ones openings, after the last product round; a point's coins one round after the level's words [READ `compute`, `fold`]. $\square$

**Lemma P4 (extraction).** Let every active dealer's usable pairs and singles be as in Lemma P2, and let relayed deals between honest parties show the adversary nothing (by encryption, or by (T1), when there are none). Given the adversary's view up to the mix, the output pairs and singles are independent and uniform up to their values on $C$, whoever was excluded before.

*Proof.* At least $n_a-f$ active dealers are honest, so the $n_a-f$ rows of the Vandermonde matrix have full rank on the honest columns. The corrupted dealers' polynomials are fixed on $H_a$ without knowledge of the honest dealers' secrets. Relayed deals of a pair with a corrupted party show the adversary only shares it holds. $\square$ *Mechanized in the session `MPC_Adaptive`:* `Dealt_Rows.vext_uniform`, `dealt_secrets_uniform`. [RAN by the code lane `frel_extraction_rank_exhaustive`: every active set and every choice of its honest members at $n=7$, $f=2$; and in review, independently, also for fewer than $f$ corrupted parties.]

**Lemma P5 (product).** Let $(\ell,\hbar)$ be an unused output pair and $[x],[y]$ rows consistent on $H_a$. If the product's word is accepted, the result is a row, consistent on $H_a$ and uniform given its secret and its values on $C$, with secret $xy+\epsilon$ for an *additive error* $\epsilon$ that is a function of the adversary's view. If $|H_a|\ge2f+1$ then $\epsilon=0$. The honest posts are uniform given the corrupted shares and independent of $x$ and $y$.

*Proof.* The honest posts are the values of $W^0=\hbar+F_xF_y$. An accepted $W$ agrees with $W^0$ on $H_a$, so $\Delta=W-W^0$ has degree at most $2f$ and vanishes on $H_a$, and $\epsilon=\Delta(0)$. The adversary knows $W^0$ on $C$ from its shares, hence $\Delta$. If $|H_a|\ge2f+1$, $\Delta=0$. $\hbar$ is uniform given its values on $C$ and absorbs $F_xF_y$. The free coefficients of $\ell$ are independent of $\hbar$'s. $\square$ [RAN `frel_random_bit_view_exhaustive`.]

**Lemma P6 (check).** Let some recorded product have $\epsilon_{m,t}=z_{m,t}-x_{m,t}y_{m,t}\ne0$. The check accepts with probability at most $\frac{1+2\sum_i(c_i-1)}{|\mathbb E|-P}$, whatever errors the adversary adds to the check's own products.

*Proof.* Rows of degree $f$ and their exact openings are what $H_a$'s shares say, since $|H_a|\ge f+1$. Chunk $m$'s first claim has the error $\sum_tv_t\epsilon_{m,t}$, which for a chunk with a nonzero error is $0$ with probability $1/|\mathbb E|$ over the weights, fixed after the products (Lemma P3). At a level let $h$ be the polynomial of degree at most $2(c-1)$ through the $2c-1$ values the parties hold. $D=h-\sum_tv_tF_tG_t$ has degree at most $2(c-1)$ and is nonzero if some claim is wrong. It is fixed before the point, and the point is uniform on $\mathbb E\setminus\mathbb F$, so $D(r)=0$ with probability at most $2(c-1)/(|\mathbb E|-P)$; $D(r)$ is the error of the outgoing claim. In later levels the claims sum to the incoming one, so a wrong incoming claim makes one of them wrong. In the last level the random chunk's claim is not part of the sum. If the last claim is wrong, $ab\ne c$. $\square$ [RAN by the code lane `frel_check_error_exhaustive`, `frel_products_are_checked_at_degree_f`.]

**Lemma P7 (the check tells nothing).** Given the corrupted shares, the errors and the opened points, the honest posts of the check are uniform up to the relation $c-ab=e$, where $e$ is a function of the errors and the points; so whether the check accepts does not depend on a secret.

*Proof.* The words of degree $2f$ by Lemma P5; coins are singles. Errors pass linearly through a level, so $e$ is a function of errors and points. The random chunk enters $a$ and $b$ with the Lagrange coefficient of its node at $r\notin\mathbb F$, which is not $0$; multiplication by it is invertible on $\mathbb E=\mathbb F^d$, so all $d$ coordinates of $a$ and $b$, and their polynomials, are uniform. The random chunk's own product enters $[c]$ the same way, so its polynomials are uniform given $c$. $\square$

**Lemma P8 (bits, indicators, masks).** If all products are correct: (i) for uniform $x$ with opened square $v\ne0$ the bit $(1+x/\sqrt v)/2$ is uniform in $\{0,1\}$ and independent of $v$ and of the corrupted shares; (ii) the rows built from the bits of a digit are its indicator; (iii) a comparison mask that is kept is uniform on $[0,P)$ with the rows of §1.3, and the opened all-ones products are independent of the masks kept; (iv) a ticket's rows are those of §1.3; (v) the free rows of §1.3 are independent and uniform given their secrets and their values on $C$, for any $|C|\le f$, and the derived rows satisfy its equations.

*Proof.* (i) $P\equiv3\bmod4$, $\sqrt v=v^{(P+1)/4}$ up to sign, and $x\mapsto-x$ preserves the distribution of $x$, its square and the corrupted shares (Lemma 1). (ii) Induction over the levels: a prefix indicator times the next bit, and the prefix minus that; the last entry of each table is the rest, since the entries sum to one. (iii) Only the all-ones pattern of $\lfloor\log_2P\rfloor+1$ bits is not below $P$, and the opened product is its indicator. (iv) (ii) and Lemma P5. (v) A bit's row is an affine form of an output single, and a product's row is uniform given its secret and its values on $C$ (Lemmas P4, P5). At each level the last product is the factor minus the others, so the entries of a table that have a given bit sum to that bit's row, and all of them sum to 1. A digit of $w$ bits has $w$ bit rows and $2^w-w-1$ product rows. Each is a sum of entries of the table, and each entry is an affine form of them. So these $2^w-1$ rows and the $2^w-1$ entries other than entry 0 determine each other by an invertible affine map, and one family is uniform given its secrets iff the other is. The mask is the weighted sum of its bits, hence of the entries. Scaled tables: the same with $[a]$ in place of 1. $\square$ [RAN in review: the equations, following `compute` symbolically for digits of 1, 2, 3, 6 and 7 bits.]

### 8.4 Proof of Theorem 4

(a) An honest party's seed regenerates what it signed, it presents the deals it used, its posts are its program's, and it reveals its committed coin. By (T1) it complains only about a corrupted dealer, and only a corrupted party complains about it; so it is in at most $f$ relayed pairs. In a relayed pair its own deal is what its seed deals, and a relayed deal it cannot read is one that its dealer's seed does not make.

(b) Rows are affine in audited rows, output singles and results of products, all consistent on $H_a$ (Lemmas P2, P5). By Lemma P6 every recorded product is correct, and then Lemma P8.

(c) Failed attempts use seeds that are independent of the last attempt's, and no input exists, so $\mathcal S_{\rm prep}$ simulates them by running them; the seeds a dispute publishes are of a discarded attempt, and so are the relay keys they open. First replace the shared secret of every deal relayed between honest parties by a random key, at the cost $\varepsilon_{\rm rel}$: it decrypts under no other place, because the stream names the place, and the assumption is IND-CCA because the recipient's key also decrypts what corrupted dealers relay to it. Such a deal then shows the adversary nothing. For the last attempt let $\mathsf{Bad}$ be: a bad dealer passes the audit, a wrong product passes the check, a challenge was guessed or the oracle of Lemma P3 was hit, or a signature was forged. Outside $\mathsf{Bad}$ all recorded products are correct, so by Lemmas P2, P4, P5, P7 and P8 the adversary's view is: its own data; words that are uniform given its shares; public functions of these; the opened squares and all-ones products, independent of the stock. Given that view the stock's secrets are distributed as in §1.3 and the free rows are uniform given their secrets and their values on $C$ (Lemma P8(v)), for any $|C|\le f$. A product with an error does make values opened before the check depend on secrets (an all-ones product of rows that are not bits), but then the attempt is discarded outside $\mathsf{Bad}$, by Lemma P7 whatever the secrets are. So the decision to discard does not bias the attempt that is kept.

(d) Under (T1) and (T2) the active set always contains $H$, $|H_a|\ge2f+1$, and by Lemma P5 no product and no square has an error. A missing post or reveal blames a corrupted author. In a dispute the recomputation reproduces every honest post; if it reproduces all posts, some party used a deal that is not the dealer's program's (the dealer is blamed) or complained (a new pair, or a complaint about a relayed deal, which blames the complainer). So every failure except a chance shortage excludes a corrupted party or adds a pair with one. Charge it to that party. A party is excluded with its $(f+1)$-th pair at the latest, so it is charged at most $f+1$ times, and there are at most $f(f+1)$ such failures. The squares are uniform squares, so a shortage is chance, and its replay blames nobody. $\square$

### 8.5 What each hypothesis carries, and what changed in the code

- *(T2) is needed for ending only.* With one honest party excluded at $n=3f+1$ a stock that is output is still well formed and secret (b), (c). The excluded party holds no shares, so $|H'|=2f$ and $f$ silent validators stop any later opening (Theorem 3(e)). Before the product check and the change of the mix to $n_a-f$ rows (734c8a1), form and secrecy failed too: a word of degree $2f$ was not fixed, and $2f+1$ outputs per chunk came from $2f$ honest dealers, which made one linear relation among the stock's secrets known to the coalition.
- *(T1) was needed for secrecy, and at a7ef8dd it is not.* At 8263fd2 a relayed deal went over the board in the clear, on the argument that one of the two parties is corrupted. A deal between two honest parties that arrives late leads to a complaint and puts their pair on the list, and in the next attempt the dealer's values at that recipient were public. With $f$ corrupted shares that is $f+1$ points of each of the dealer's polynomials of degree $f$, so Lemma P4 had one honest dealer fewer than it counts. At a7ef8dd the deal is encrypted to a key that the recipient makes for the attempt, which replaces the hypothesis by $\varepsilon_{\rm rel}$. (T1) still matters for ending: late private deals can put an honest party in more than $f$ pairs, and it is then excluded like any late party.
- *The relay key is one per attempt and is erased with it.* With a lasting key a validator corrupted later could decrypt relayed deals whose plain copies were erased (E0, §10.4).

**Forcing a shortage.** The first version of this section said that at 8263fd2, once an honest party was excluded, the adversary knows $x^2$ from the honest posts of a square's word and can make every square open as $0$. That mechanism is wrong. The word is $\hbar+F_x^2$, with value $s+x^2$ at $0$, where $s$ is the pair's own secret. The adversary knows the sum. The square's row is the sum minus $[s]$, and nothing shows $s$ before the next round. If the word is moved to be $0$ at $0$, the square opens as $-s$, which is uniform.

What the adversary can do is double the rate of zeros. For an error $\epsilon$ that is a function of the view, $x$ is uniform given the view, so $x^2+\epsilon=0$ with probability at most $2/P$, and exactly $2/P$ for $\epsilon=-v$ with $v$ a nonzero square [RAN in review, every coin at $n=4$, $f=1$, one honest party excluded, $\mathrm{GF}(7)$]. Without errors the rate is $1/P$. The errors of a round are fixed together, so the number of zeros is at most binomial at rate $2/P$. The attempt ends as a shortage *before* the products are checked, so the check names nobody. The chance per attempt that the squares run out at rate $2/P$, $P=2^{13}-1$ [RAN, review]:

| Batch | 32 spare squares (before 2664a08) | Sized spares |
|---|---|---|
| 1,000 tickets, `Value`, $2^8$ levels | $5\cdot10^{-27}$ | $4\cdot10^{-6}$ |
| 4,095 tickets, `Bit`, $2^8$ levels | $0.02$ | $0.01$ |
| 4,095 tickets, `Bit`, $2^{16}$ levels | $0.32$ | $0.03$ |
| 4,095 tickets, `Bit`, $2^{24}$ levels | $0.82$ | $0.07$ |

So at 8263fd2 the defect was real for the largest batches in mode `Bit`, once an honest party had been excluded: attempts could be made to fail with nobody blamed, and at the last row eight in a row, which stop the preprocessing, had probability about $0.2$. At 1,000 tickets it was not a defect. Secrecy and form were never at stake, and with every honest post in time $|H_a|\ge2f+1$ and a square has no error.

The replay of shortages (a7ef8dd) closes this, and not the spares: whoever adds an error to a square is named, so a forced shortage costs its authors their places like any other failure. In the test `frel_a_shortage_is_chance_or_named` the parties use the wrong mechanism, moving words to open as $0$, and are named by a failed check. A test in which the replay of a shortage names a party that added $-v$ would cover the case above.

## 9. The channel as coded (Lemma 11) and Corollary 1

[READ `mask.rs` `Roster::{hello, answer, address, is_from, read, accuse}`, `clear.rs` `answers`, at a7ef8dd.] The owner encapsulates to each validator's ML-KEM-768 key for the ticket and puts the Merkle root of the ciphertexts, the *contact*, in its request. Validator $j$ decapsulates the ciphertext that opens under the contact on record at place $j$ and answers with its packed shares plus the stream $\mathsf P(ss,\text{header},\text{contact},j)$ (SHAKE256). All its answers of the round are under one signed statement. The owner reads an answer only if it opens under $j$'s statement at the place of this ticket and contact. The ticket keys are punctured at the decision; no lane of this kind ever releases one.

**Lemma 11.** Model $\mathsf P$ and the transcript hash as random oracles with at most $q$ queries. For a static adversary, replacing $\mathcal F_{\rm ch}$ by this channel changes the joint distribution of view and outputs by at most
$$\varepsilon_{\rm ch}\le\sum_{(o,j)\ \rm honest}\Big(\mathrm{Adv}^{\rm ind\text{-}cca}_{\rm KEM}+\mathrm{Adv}^{\rm ggm}_{o,j}+\frac{q}{2^{256}}\Big)+\varepsilon_{\rm sig}+\frac{q^2}{2^{256}},$$
the sum over pairs of an honest owner's ticket and an honest validator; $\mathrm{Adv}^{\rm ggm}$ is the bound for the ticket key's place in the validator's tree (construction A, `puncture_forward_secure`).

*Proof.* Privacy: the key $(j,o)$ decapsulates one ciphertext, the one under the contact on record at place $j$. If the record is the honest owner's, that is its own. If the adversary recorded another contact first, the ticket is the adversary's and the honest owner never uses its $ss$; the validator then decapsulates one ciphertext of the adversary's choice, which is why the assumption is IND-CCA with one query. Replace $ss$ by a random key; $\mathsf P$ at the honest point is a fresh uniform string unless it is queried, so the body is a one-time pad of the shares. Integrity: an answer that validator $j$ did not send opens under $j$'s statement only by a forged signature or a collision. A missing answer is tolerated by Lemma 3. $\square$

An owner that got a wrong answer can show it, with $2f+1$ others on one polynomial (`accuse`). An honest validator is not convicted: $f+1$ of any $2f+1$ answers on one polynomial are honest, and its own answer lies on that polynomial. Showing them reveals the mask, so it is the owner's own disclosure and no part of the protocol's view.

**Corollary 1.** For the protocol as built, with preprocessing as in Theorem 4, under (T1) and (T2), and the channel of Lemma 11, against a static adversary: $\Delta(\mathrm{REAL},\mathrm{IDEAL})\le\varepsilon_{\rm prep}+\varepsilon_{\rm ch}$, and Theorem 3 holds except with that probability.

*Proof.* By Theorem 4(c) the real execution is within $\varepsilon_{\rm prep}$ of the execution in which, after the preprocessing, the honest validators' stock is replaced by $\mathcal F_{\rm prep}$'s for the corrupted shares the adversary holds. That is an execution with $\mathcal F_{\rm prep}$ and an adversary that has its preprocessing view as extra input, which is independent of the stock's secrets. Lemma 11 replaces the channel. Theorem 1 holds for every adversary. $\square$

**Without (T1) and (T2)**, whenever a stock is output, the same bound holds, now with $\varepsilon_{\rm rel}$, for the functionality with a stop (§3), and Theorem 3(a) to (d) holds except with that probability. *Proof.* As above, with the second half of Theorem 1: Theorem 4(b) and (c) hold however many honest validators were excluded. $\square$ What is lost is the end: with $|H'|<2f+1$ the adversary can stop a batch, also after it has seen the price.

*Relation to the earlier text.* Until this revision the functionality with a stop gave honest parties the signs decoded so far and gave a set of owners their results. That was not what the code does. The bounds carry over from that version: whether the batch stopped is part of the honest outputs in both executions, so the new outputs are one function of the old ones, applied to both (replace every output by "stopped" if the batch stopped), and a function applied to both sides cannot increase the distance. The converse does not follow, so the proof above is given for the new functionality directly.

Not included: the chain.

## 10. Adaptive corruption (Theorem 5)

### 10.1 Model

The preprocessing has ended with the stock of $\mathcal F_{\rm prep}$, relations between its rows included (§1.3), and every validator holds its stock shares and its ticket keys and nothing else of the preprocessing (erasure E0 below). From the first reservation on, the adversary may corrupt any owner at any time and validators one by one, at most $f$ in all while the batch's shares exist, those corrupted during the preprocessing counted. A corrupted party's state is given to the adversary and the party is the adversary's from then on. $\mathcal F_{\rm price}$ is extended as usual: when the simulator corrupts an owner it gets the owner's order, and $y_o$ if the book is decided, whether or not the honest parties have their outputs and also after a stop; a corrupted owner's order can be replaced until its string is on chain. (After a stop an owner still holds its order and pad, and the posts of the last round may already fix $z_o$; so its state fixes $y_o$, and the simulator has to be told.)

**What a state contains.**

| Party | When | State |
|---|---|---|
| validator $j$ | before the decision | its share of every stock row; its ticket keys $dk_{j,o}$ for every ticket; its signing key |
| validator $j$ | after the decision | its shares; signing key (ticket keys erased: E1, built [RAN `keys_are_erased_at_the_decision`]) |
| validator $j$ | after the batch | signing key, if E3 is done; else as before |
| owner $o$ | between request and answers | the KEM shared secrets $ss_{o,j}$ and encapsulation coins; its one-time key |
| owner $o$ | after decoding | $(\rho_o,\beta_o,r_o)$, $\pi_o$, its order, the $ss_{o,j}$ and the answers |
| owner $o$ | after posting | its order, $\pi_o$ (kept until it reads its result; after a stop, kept) |

**Which messages are wraps.** The answers of validators to owners, and nothing else. Posts, strings, requests, receipts and the decision are public. The owner's hello is a KEM ciphertext, public as far as secrecy goes.

### 10.2 The sharing layer

**Lemma 12 (lazy sampling of a linear view).** Let $F_1,\dots,F_K$ be polynomials of degree at most $f$ with constants $s_k$ and uniform independent other coefficients. Let an adversary ask, adaptively, for (i) all $F_k(\alpha_j)$ for a validator $j$, at most $f$ validators in all, and (ii) the whole polynomial $\sum_k\lambda_kF_k$ for coefficient vectors $\lambda$ of its choice. Then its answers are distributed as follows, whatever its strategy: the constant of an answer to (ii) is $\sum_k\lambda_ks_k$; every answer is the linear combination of earlier answers that linear algebra forces, where one is forced; and otherwise it is uniform. In particular the answers depend on $s$ only through the values $\sum_k\lambda_ks_k$ of the forms asked in (ii).

*Proof.* Every answer is a linear functional of $w=(s,c)$, $c$ the vector of non-constant coefficients, uniform. Let $V$ be the span of the functionals asked so far and $V_0$ those that vanish on $c$. A functional outside $V$ whose restriction to $c$ is not in the restriction of $V$ has a uniform answer given the earlier ones. It remains to see that the functionals of $V_0$, which are forms in $s$ alone, are combinations of the forms asked in (ii). Take $\sum_{k,j}\beta_{kj}\,\mathrm{ev}_{k,j}+\sum_{\lambda,i}\gamma_{\lambda,i}\,(\lambda\otimes X^i)\in V_0$, $j$ over the at most $f$ corrupted validators. Modulo the span $\Lambda$ of the asked $\lambda$, vanishing on the coefficients of $X^i$, $i=1..f$, reads $\sum_j\alpha_j^i\,\bar\beta_{\cdot j}=0$ in $\mathbb F^K/\Lambda$ for $i=1..f$. The matrix $(\alpha_j^i)_{i=1..f,\,j}$ has full column rank for at most $f$ distinct nonzero points, so every $\bar\beta_{\cdot j}=0$, and the part of the functional on $s$, $\sum_j\beta_{\cdot j}+\sum_\lambda\gamma_{\lambda,0}\lambda$, lies in $\Lambda$. Conditional distributions answer by answer give the statement for adaptive strategies. $\square$

*For the stock.* The lemma needs independent polynomials, and the rows of a table are not (§1.3). Take for $F_1,\dots,F_K$ the free rows only. A derived row is an affine form of free rows with public coefficients. So all of a validator's shares are functions of its answer of kind (i), and an opened or handed-out row, whatever rows it combines, is an answer of kind (ii) for one form of the free rows, up to a public constant. If some shares were fixed before the hand-out, by validators corrupted during the preprocessing, their answers of kind (i) come first and the rest is conditioned on them.

This is where a static proof would use "without loss of generality $|C|=f$"; here fewer than $f$ validators may be corrupted when a row is opened, and the honest posts are then not determined by the value and the corrupted shares. The lemma says they are uniform where they are not determined. For a fixed final set the statement is `linear_view`; `Adaptive_Core.adaptive_from_static` in the session `MPC_Adaptive` is the mechanized passage from fixed sets to adaptive choice for a view of this kind, not instantiated here.

### 10.3 Theorem and proof

**Theorem 5.** In the model of §10.1, with $\mathsf P$ a programmable random oracle, the protocol realizes the adaptive $\mathcal F_{\rm price}^{\rm mode}$ with error at most $\varepsilon_{\rm ch}$ of Lemma 11, the sum taken over the answers sent while both the owner and the validator are honest.

*Proof.* The simulator keeps a lazy sampler for Lemma 12 over the free rows of the stock, and the table of opened values.

*Values.* It simulates strings and opened values as in §5.2: masked ones uniform, determined ones computed. The designated secrets of rows 3 to 5 and 7 to 11 of §5.1 (scalars, comparison masks, triple factors, coins) are in no party's state, so no corruption ever has to explain them. The other two kinds are in an owner's state and are explained when the owner is corrupted, from what $\mathcal F_{\rm price}$ then gives:
- the ticket's random order is $o$'s order minus its string (Lemma 4(c)), uniform as in the real execution; if the owner has not posted yet the simulator samples it;
- the pad is $z_o-y_o$ if $z_o$ has been sampled for the posts of the last round, whether or not that round decodes, and uniform otherwise, after which $z_o$ is determined (row 14).

Both are the real conditional distributions, because the string and $z_o$ are one-time pads of the order and of $y_o$.

*Shares and posts.* Every share of a corrupted validator, every honest post of an opening, and the honest validators' shares of a corrupted owner's answer rows are answers of kinds (i) and (ii) of Lemma 12; the forms asked in (ii) are the opened rows and the answer rows of corrupted owners, whose values the simulator has. So the lazy sampler gives them their real distribution, at most $f$ validators being corrupted.

*Wraps.* For an answer from an honest validator to an honest owner the simulator sends a uniform body under the validator's statement. If the validator is corrupted before the decision, or the owner before it erases $ss_{o,j}$, the simulator gives the real ticket key or the real $ss_{o,j}$ and programs $\mathsf P(ss_{o,j},\ldots)$ to the body minus the packed shares, which it takes from the lazy sampler at that moment. This is Lemma B of the late-corruption report. It fails only if the point was queried before, with probability at most the per-pair term of Lemma 11 (Lemma A there; the one decapsulation query as in Lemma 11). An answer to a corrupted owner is made with the real key from sampled shares; an answer from a corrupted validator is the adversary's.

*Outputs.* As in §5.3, with a stop too; Theorem 3 does not depend on when parties are corrupted, as long as at most $f$ validators are. $\square$

**Corollary 2 (static during the preprocessing, adaptive afterwards).** Take the protocol as built, with the preprocessing of Theorem 4 ((T1), (T2)), the channel of §9 and erasure E0. Let an adversary corrupt a fixed set $C_0$ of validators before the preprocessing, and from the hand-out on any owners and further validators at times of its choice, at most $f$ validators in all while the batch's shares exist. Then the distance from the ideal execution with the adaptive $\mathcal F_{\rm price}^{\rm mode}$ is at most $\varepsilon_{\rm prep}+\varepsilon_{\rm ch}$.

*Proof.* Theorem 4(c), for $C=C_0$ of any size up to $f$, bounds the distance between two pairs: the adversary's view of the preprocessing with all honest stock shares, real, and the same with the shares of $\mathcal F_{\rm prep}$. By E0 the stock shares are all that an honest validator's state keeps of the preprocessing; its ticket keys and signing key are independent of the stock. So everything after the hand-out, later corruptions included, is one and the same randomized function of the pair, and the distance does not grow. What is left is an execution with $\mathcal F_{\rm prep}$ and an adversary with an extra input that, given the shares in $C_0$, is independent of the stock. Theorem 5 holds for every such adversary. $\square$

Without (T1) and (T2), whenever a stock is output, the same holds with $\varepsilon_{\rm rel}$ for the functionality with a stop: the proof above uses (T1) and (T2) only for Theorem 4(d), and Theorem 5's proof covers a stop.

### 10.4 What has to be erased, and when

The simulation above never needs an erasure to exist: a ticket key reveals only the validator's own shares of answer rows, which its state contains anyway. Erasure decides for how long "at most $f$ validators" has to hold.

| | What | When | Without it |
|---|---|---|---|
| E0 | each validator's attempt seed and relay key, the deals it sent and received, the extracted rows | end of every attempt (built) | a corrupted validator's state holds whole polynomials it dealt and the pre-mix values it received; Theorem 5 is not proved for that state (Lemma 12 would have to be redone before the mix) |
| E1 | ticket keys | at the decision (built) | as E3 for the answers |
| E2 | the owner's $ss_{o,j}$ and the answers it received | when it has posted (built) | its later corruption opens the answers, which adds the polynomials of its answer rows to its state; covered by the proof either way |
| E3 | every validator's shares of the batch's stock and derived rows | when the batch has ended or stopped (built) | any $f+1$ validators ever corrupted read every order of the batch |

"Built" means dropped and, under the wiping allocator of `wipe.rs`, zeroed on the heap; copies on the stack, in registers or in swapped pages are outside it.

With E0 to E3, after the batch any number of validators may be corrupted: what remains public is strings, opened polynomials and wraps under keys that no state contains, and by Lemma 12 the opened polynomials carry the opened values only. That last sentence is a paper argument about forward secrecy; it uses that the validator's tree is punctured at the lane (construction A).

**Not covered.** Adaptive corruption during the preprocessing (Theorem 4 is static). The chain. Quantum queries to the oracles. The proof is on paper; its channel half rests on `adaptive_secrecy` (machine-checked core, construction A) through Lemmas A and B.

## 11. Mechanization

Theories in `isabelle/function_release/` of `dregg-winter-workshop/docs/papers/consensus-release/`, session `Function_Release`, 17 theories. Reports: `lanes/L4-crypthol-games/report-isa-frel-2.md` (the first six theories: §§11.2, 11.3) and `report-isa-frel-3.md` (eleven more: §11.1). Names below omit the prefix `Function_Release`.

### 11.1 Theorems 1 and 3 against deviating validators

$C$ is any set of at most $f$ of $n\ge3f+1$ validators and $A$ any set of owners, both fixed in advance, with ideal preprocessing and channels; both modes, units and blocks (blocks in mode `Value`), any digits and steps.

- **`malicious_private`** (`_Malicious`): `REAL = IDEAL`, equality of the distributions of the adversary's view together with the honest owners' outputs. In `IDEAL` the honest orders go only to the functionality.
- **`malicious_correct`**: no run ends in an error (`Bad`: signs that no price explains, or a certificate that is not 0). A run that ends gives the price of a book in which every live honest order stands as its owner gave it, and every live honest owner reads the tie rule's fill. If $2f+1$ honest posts are there whenever a round is read, the batch ends.
- `real_lossless`: neither execution loses probability.

*The adversary* fixes the corrupted shares of every free row; sees the answers to corrupted owners; serves honest owners in an order of its choice, with wrong or missing answers, and sees each string before its next step; then chooses the corrupted strings and which honest strings make the decision. In every round it sees all honest posts and then chooses the corrupted posts and which honest posts have arrived.

*Stops.* This is the functionality with a stop of §3. A round is read once, and decodes only if every opening does (`opn`); otherwise the result is `Stall`, which carries neither price nor fills (`mapf`), in both modes. The code reads a round again as posts arrive; a run that waits long enough is one in which the adversary lets them arrive. Validators that were excluded and hold no shares are covered as honest ones whose posts never arrive: the adversary then sees more than it does in the protocol.

*What they rest on.* `decoded_right`, `dec_live` (Lemma 3); `blk_bij`, `cadd_bij`, `csub_uniform` (Lemma 4(c), (d)); `place_rl` (Lemma 4(a), (b), the rotation included); `prods_sim`, `gts_sim`, `clear_sim` (rows 3 to 14 of §5.1 as simulations in rounds, the certificate mode included); `vrun_lrun`, `stock_suffices` (dealing the items first, and in the numbers of `Config::comparisons` and `triples`); `owner_reads_fill` (Theorem 3(d)). The free and derived rows of §1.3 are in the model, and coalitions smaller than $f$ are covered directly. `_Malicious_Instance` instantiates the assumptions at GF(3329) with four validators, one of them corrupted, and one corrupted owner, in both modes.

**The product check** (`_Check`): `product_check_sound` is Lemma P6 against an adversary that sees every earlier challenge, with error at most $1/|\mathbb E|+\sum_i2(c_i-1)/|\mathbb E\setminus\mathbb F|$; `word_exact` is the case $|H_a|\ge2f+1$ of Lemma P5.

**Where this model and the code differ.**
- The program `rclr` follows the code's rounds by reading. No test runs it against the Rust: the conformance test (§11.5) binds the older list `opens` of §11.2, mode `Value` only, and no theorem relates the two programs.
- That an owner reads its random order off the packed answer is an assumption (`rdm`), proved for one field to an element and not for `Shape::packing`.
- The certificate's weights are an arbitrary function of the opened coins. Nothing is claimed about what the certificate detects.
- Scalars are dealt for every digit. The code deals none for the first digit of unit orders, and the program does not use it.
- Adversaries are deterministic functions. A randomized one is a mixture of these; that step is not stated as a theorem.
- What is public at reservation (§3, step 0) is not in the view.
- In `product_check_sound` the levels are given by their defining equations. That `fold` meets them is read.

### 11.2 The view of a coalition that follows the protocol

`Function_Release_Clearing` writes the clearing in mode `Value` as a program that opens linear forms of named rows (`clr`), with coefficients that depend on what was opened before. It has every opening of `reach`, `search`, `gts`, `below`, `products` and `allocate` in that mode: the digit openings, the masked excess of every comparison, the two Beaver differences of every table lookup that needs a product, every sign (a linear form of the tables and triples, not an assumption), the fills' products and the padded results. It covers units and blocks, any digit widths and any steps.

**`clearing_view`.** Let $C$ be a list of fewer than $t$ members, $A$ a set of owners, and $X,X'$ books of $B$ orders within the bounds (`good`) with the same price, such that for $o\in A$ the orders are the same and the results `res` ($[L_o=p^\star]q_o\mathit{turn}_o$) are the same. Then for every $K$ the joint distribution of
- $C$'s shares of every row of the stock and the tickets,
- every member's post in each of the first $K$ openings,
- the opened values,

is the same for $X$ and $X'$. The program begins by opening to the coalition every row of $A$'s orders and their pads, so what corrupted owners are given is in the view.

**`opened_simulated`.** The opened values are `simout` of uniform masks: an explicit function of the price, $A$'s orders and $A$'s results, and of uniform values. This is what the simulator of §5.2 samples. With `linear_view` it gives the posts and shares.

**`simout_opens`** (`Function_Release_Openings`). `simout` is the executable list `opens` with a uniform value for every masked entry. The conformance test runs the Rust port against `opens` (§11.5).

The proof is Lemma 9 for this program: `tau0` is the bijection on the masks (`tau_bij`), `clr_out` the classification of §5.1.

Its assumptions (locale `clearing`): a field whose elements are read as numbers below $P$ (`num`), $2\beta+1\le P$ and $\beta\ge1$ for the bound $\beta$, comparison masks in digits with $P\le N_HL$, the steps of each digit summing to it, a nonempty list of digits, distinct nonzero points for $n$ members, and an injective naming of the rows. `Function_Release_Instance` interprets the locale at GF(3329) with four members, threshold 2, two orders, four levels in two digits, for units (`ex_units`) and blocks up to 7 units (`ex_blocks`), and applies the theorem to the introduction's two batches (`ex_same_view`): one trades, one does not, and one member's view is the same.

Where the model differs from the code, in names or order only: ticket rows are named after the public rotation (Lemma 4 is the renaming); the comparison at a level uses the table named by that level where the code pops the next unused one; openings of one round are listed one after another; a corrupted owner gets each row of its order where the code gives a packed combination of them.

One difference is not in names: this model shares every row independently, and the code's tables have the relations of §1.3. The theorems of §11.1 have the relations, so nothing rests on this difference any more. `clearing_view` stays because the exported list `opens`, which the conformance test uses, belongs to it.

The mechanization found one missing hypothesis: Lemma 7 is false for $\beta=0$, where the empty interval $[c,c-1]$ reads as the whole cycle and the sign of $0$ comes out as $1$. The code's bound is at least 1.

### 11.3 The other statements

- *`Function_Release`*, unchanged: `bisect_threshold`, `sign_threshold`, `price_lt`, `equilibrium_iff_interval`, `price_equilibrium`, `price_least_equilibrium`, `fills_demand`, `sum_fills`, `order_at_price`, `price_is_highest_bid`, `price_no_buyer`, `no_trade_when_separated`, the two examples, and the one-digit bisection view `search_view_depends_only_on_price`, which `clearing_view` supersedes for the code.
- *`Function_Release_Coded`*: `kstep_threshold`, `no_sign_error_threshold`, `dsearch_threshold`, `digit_found`, `wsearch_threshold`: the search with any digits and steps finds the threshold and never meets signs that no price explains. `coded_row`, `coded_at_next`, `coded_strict_next`, `coded_first`, `coded_last`: the clear values of the code's rows (Lemma 5). `coded_search_finds_price`, `coded_search_forms`: for books of blocks it finds the price, for every digit size and fan.
- *`Function_Release_View`*: `linear_view`, `mvals_uniform`, `masked_transcript_view` (Lemma 9 in general), `string_uniform` (Lemma 4(d)), `beaver_view`.
- *`Function_Release_Clearing`*: `view_from_values` (the view's distribution is determined by that of the opened values), `cyclic_sign` and `sign_value` (Lemma 7(a)), `bel_out`, `cmp_out` (Lemma 7(b)), `sprog_out`, `fprog_out`.

### 11.4 What is on paper only

- Theorem 1: what is public at reservation. Channels and one string per ticket are ideal in the model.
- Theorem 3(f), tightness.
- Theorem 4 apart from Lemma P6 and `word_exact`: the audit (P2), the challenges (P3), the extraction applied to this stock with honest validators excluded (P4; the matrix lemma is `Dealt_Rows.vext_uniform`), the secrecy of the check (P7), the form of the stock (P8), blame and ending.
- Lemma 11, Corollary 1, Lemma 12, Theorem 5, Corollary 2.

### 11.5 Build record and conformance

`Function_Release` with all 17 theories (45 s after its parents) and the export session `Conformance_Frel` built under their real names from the workshop tree on the Mac, 22 December 2026 [RAN by the Isabelle lane; not rebuilt for this revision]. The theories are not committed.

`export/frel/Conf_Frel.thy` exports `opens`. The test `openings_are_the_models` (`function-release-rs/tests/conformance.rs`) runs whole batches, preprocessing included, and compares every post with it: digit openings, masked excesses by level, which lookups need a product, signs, fills. It passed on 54 books: fan 1, 2 and 4, digits of 1 to 4 bits, units and blocks, 16 levels [RAN, 22 December, crate at 49566aa with the code lane's uncommitted edits].

### 11.6 What the clamp of 23 December requires of the mechanization

The fills are now computed inside (§2, Lemmas 13 and 14) and the functionality gives every owner its fill (§3). The following machine-checked statements are about the old computation or the old output and must be restated; none of them is wrong about what it models, but what it models is no longer the code.

- *`Function_Release_Rounds`*: `rslt` (the ideal result: $q_o[L_o=p^\star]\mathit{turn}_o$ in mode `Value`, the unit fill in mode `Bit`) becomes the fill in both modes; `rfill` and its simulated twin `sfill` (mode `Value`: one round of products $\mathit{at}_o\cdot\mathit{turnf}_o$; mode `Bit`: `gts` on every $\mathit{turnf}_o$) become the clamp, written with the same combinators: `gts` on the block heads, `prods` for `select`, `gts` on the places, `prods` for `keep` and `clip`, then the certificate in mode `Bit`; `fill_sim` and `clear_sim` are reproved over it. The clear lemmas they need, Lemma 13 and Lemma 14, are machine-checked in `Function_Release_Clamp` (23 December; checked in a session of its own on the `Function_Release` heap, in 4 s; the theory is in the tree and not yet in `ROOT`).
- *`Function_Release_Malicious`*: `real_ideal`, `malicious_private`, `malicious_correct`, `real_lossless` restated over the new `rclr`; `owner_reads_fill` becomes "the owner reads $z_o-\pi_o$"; `stock_suffices` uses the new `Config::comparisons` and `Config::triples` (the clamp's $m+s-1$ comparisons and $B+(m-1)s+(B-m)$ products, `Clamp` in `lib.rs`).
- *`Function_Release_Clearing`*: `res` becomes the fill; `clr`, `tau`, `tau0`, `simout`, `clr_out`, `opened_simulated` gain the clamp's rows (the masks of rows 7 to 9 of §5.1), and `clearing_view`'s hypothesis `own` compares fills.
- *`Function_Release_Openings`*: `opens` and `simout_opens` gain the clamp's entries, and the export `Conf_Frel` with them. Until then `openings_are_the_models` in `tests/conformance.rs`, run against a built runner, stops at the first clamp opening with "an opening the model does not have: block". That failure is the gap stated here; the test was not narrowed to hide it. `price_and_fills_agree` is unaffected: the fills are the model's `fills`.
- *`Function_Release_Instance`, `_Malicious_Instance`*: re-instantiated.

## 12. What the code had to change

| Change | Why | State |
|---|---|---|
| The mix takes `active − f` rows, not `n − f` | With an honest party excluded one linear relation among the stock's secrets was known to the coalition | landed, 734c8a1 |
| Every product is checked with openings of degree $f$ | A word of degree $2f$ is not fixed by fewer than $2f+1$ honest posts | landed, 734c8a1 |
| Seeds, deals, extracted rows, the batch's shares, the owner's channel secrets are erased | Theorem 5, §10.4 | landed, 2cbe59d |
| A shortage is settled by replay | With an honest party excluded, a shortage could be made likely at the largest batches with nobody blamed, §8.5 | landed, a7ef8dd |
| A relayed deal is encrypted to its recipient | A relayed pair of honest parties leaked the dealer's secrets, §8.5 | landed, a7ef8dd |
| The key for relayed deals is one per attempt and is erased with it | Otherwise a later corruption reads erased deals from the board, §8.5 | landed, a7ef8dd |
| A round's public posts are read as a whole, one at each place | A validator could commit several coins under one root and choose among them after the reveals, §8.2 | landed, 2664a08, e3a8102 |
| Spares are sized to the batch | A chance shortage was likelier than $10^{-7}$ for the largest batches; now at most $2^{-24}$ for all, §8.2; no security effect | landed, 2664a08 |

| The fill is computed inside, $c_o=\mathit{strict}_o+\max(R_o,0)-\max(R_{o+1},0)$ by a hidden block search, in both modes; the owner reads its fill | In mode `Value` each owner at the price learned the units left at its turn, and two owners on either side of a victim's ticket read its quantity exactly (§7.2, finding 13 of the 23 December audit); the functionality had been written to state the leak | landed 23 December; the mechanization lags (§11.6) |
| Side-aware crossing priority at $p^\star$ (`side` product $[y_o^{\rm sell}]=[\mathit{at}_o\varsigma_o]$ + length-$2B$ `[forward buyers, reverse sellers]` clamp) | Side-blind buy-back priority at $p^\star$ let a seller in Slot 0 buy back its own unit ahead of a crossing buyer in Slot 1 at the same limit, causing zero trade between willing crossing orders; now full $\min(B_\ge(p^\star),A_\le(p^\star))$ trades, the shorter side fills $100\%$, and forward slot order rations only the longer side | landed 23 December |
| Mode-`Bit` fill-only equilibrium certificate lifted from $\mathbb F_{8191}$ to $\mathbb F_{8191^{13}}$ (`Ext::new(k, 136)`, 13 limbs $\approx 21.1\text{ B}$) | Base-field weights had cancellation error $1/8190\approx2^{-13}$; nonzero weights in $\mathbb F_{8191^{13}}^\times$ reduce certificate soundness error to $(8191^{13}-1)^{-1}\approx2^{-169}$ in the same round | landed 23 December |

Until 23 December nothing in the clearing itself (`clear.rs`, `lib.rs`) had to change for Theorems 1 and 3; the clamp is the first change there, and it changes the functionality, not only the code.

## 13. Several books tied by one conversion (new, 23 December; on paper only)

`Config::coupling = Some(Coupling { goods: K, set: Rs })`, `src/goods.rs`. Each order names one of $K$ books (public: the slot names it). A venue converts $R_s$ units of money into one unit of every good and back; minting $y$ sets adds $y$ units to every book's supply ($y<0$: merging removes them). One digit covers all $T$ levels, so every level's excess $E_i(m)=D_i(m)-S_i$ is an affine form of the shares after the reach. $R_s<T$.

**Clearing rule.** Book $i$ *clears* at $p$ with $y$ sets if $S_i+y\ge0$, $D_{i,>}(p)\le S_i+y$, and $S_i+y\le D_{i,\ge}(p)$ unless $p=0$ (free disposal at price 0: what nobody bids for is left with the venue). An equilibrium is $(y,\mathbf p)$ with every book clearing and $\sum_ip_i=R_s$. Output: the least such $y$, called $y^\star$, and at $y^\star$ the lexicographically greatest such $\mathbf p$; fills by the tie rule in each book with $S_i+y^\star$ for sale.

**Lemma 15 (tiling).** Let $\mathrm{lo}_i(y)=\min\{p: D_{i,>}(p)\le S_i+y\}$ ($T$ if none). (a) Book $i$ clears at $p$ with $y$ sets iff $\mathrm{lo}_i(y)\le p\le\mathrm{lo}_i(y-1)$. (b) $\Phi(y)=\sum_i\mathrm{lo}_i(y)$ does not increase; $y^\star=\min\{y:\Phi(y)\le R_s\}$ exists in $[-U,U]$ for $U$ the most units of the batch; the equilibrium prices at $y^\star$ are the box $\prod_i[\mathrm{lo}_i(y^\star),\mathrm{lo}_i(y^\star-1)]$ cut by $\sum p_i=R_s$, which is not empty; its lexicographic maximum is $\mathrm{lo}_i(y^\star)+r_i$ with $r_i=M_i-M_{i+1}$, $M_i=\max(\mathit{slack}-W_i,0)$, $\mathit{slack}=R_s-\Phi(y^\star)$, $W_i=\sum_{i'<i}(\mathrm{lo}_{i'}(y^\star-1)-\mathrm{lo}_{i'}(y^\star))$, and $M_K=0$. (c) $\mathrm{lo}_i(y)$ is the number of levels $m<T$ with $E_i(m)-y>0$, and $E_i(m)-y$ does not increase in $m$.

*Proof.* (a) $D_{i,>}(p)\le S_i+y$ iff $p\ge\mathrm{lo}_i(y)$. $S_i+y\le D_{i,\ge}(p)=D_{i,>}(p-1)$ iff not $D_{i,>}(p-1)\le S_i+y-1$ iff $p-1<\mathrm{lo}_i(y-1)$. With the exception at $p=0$ the set is $[\mathrm{lo}_i(y),\mathrm{lo}_i(y-1)]\cup(\{0\}\cap[\mathrm{lo}_i(y),\infty))$, which is the interval. $S_i+y<0$ gives $\mathrm{lo}_i(y)=T$ and no price. (b) $\mathrm{lo}_i$ does not increase in $y$. $\Phi(U)=0\le R_s$; for $y<-\min_iS_i$ some term is $T>R_s$, so $y^\star\ge-\min_iS_i$ and every $\mathrm{lo}_i(y^\star)\le T-1$. $\Phi(y^\star-1)>R_s\ge\Phi(y^\star)$ by leastness (and for $y^\star=-U$, $\Phi(-U-1)=KT>R_s$), so the box meets the hyperplane. The lexicographic maximum raises good 0 as far as its room and the slack allow, then good 1, and so on: $r_i=\min(\max(\mathit{slack}-W_i,0),\ \mathrm{room}_i)$, which telescopes as in Lemma 13. $M_K=\max(R_s-\Phi(y^\star-1),0)=0$. Every price is at most $R_s<T$. (c) Lemma 8(a) for one book with supply $S_i+y$. $\square$ [RAN `coupled_books_match_the_reference`: against a solver that tries every price vector and every $y$ under exactly the clearing rule above, on 120 books of 2 to 4 goods, 4 to 16 levels, unit and block orders, both modes, 2-, 4- and 8-way search; sets minted 70 times, none 37, merged 13; 44 of 120 leave units unsold at price 0, which is where the note's prose was silent (`goods-tests.out`).]

**The protocol** (`coupled`). Reach as in §2. A multi-way search over $y\in[-U,U]$: at each step, for every tested point $y$ and every book, the block search of Lemma 14 (`turning`) on the sequence $E_i(m)-y$, all in the same four rounds; the hidden count $\mathrm{lo}_i(y)$ is linear in its outputs: $\mathit{size}\sum_ju_{j+1}+\sum_je_j+\sum_qv_q$. Then C3 on $\Phi(y)-R_s$, and the sign is opened (`sets-sign`). After the search, the counts at $y^\star$ and $y^\star-1$ by one more block search over $2K$ sequences; $K-1$ comparisons and products for $M_1..M_{K-1}$; open $p_i=\mathrm{lo}_i(y^\star)+M_i-M_{i+1}$ (`price`). Then $[\mathit{strict}_o]$ and $[\mathit{at}_o]$ from the public $p_{i(o)}$, and the clamp of §2 per book with $S_i+y^\star$ for sale, with one more place in each book's sequence because Lemma 13(b) fails for minted units: at price 0 they may be left unsold, and $M_{B_i}$ is computed instead of assumed zero. In mode `Bit` the certificate checks, per book with its own weight, that the units at the price are all or nothing; it does not check conservation for coupled books, since leftovers are allowed.

**Functionality** $\mathcal F_{\rm coupled}$: as $\mathcal F_{\rm price}$ (§3) with every live order's book public, the output $(B_1..B_K,R,\mathbf p,y^\star)$ to everyone, and to each owner its fill.

**Theorem 6 (privacy of the coupled clearing; on paper).** Under the hypotheses of Theorem 1, the coupled protocol realizes $\mathcal F_{\rm coupled}$ with $\Delta=0$ against static adversaries corrupting at most $f$ validators and any owners.

*Proof.* Lemma 9, with the classification: masked: the digit openings of the reach (row 3 of §5.1), every comparison's $c$ and the $d,e$ of its lookups (fresh tables and triples), the $d,e$ of every `select`, `raise`, `keep`, `clip` product, and the padded results of honest owners; determined: each `sets-sign`, which is $[y<y^\star]$ at a point that earlier signs fix (Lemma 15(b): $\Phi(y)>R_s$ iff $y<y^\star$), each `price`, which is an output, and the padded results of corrupted owners (their fills and pads). Correctness of the determined values: Lemmas 14 and 15 and the bounds $|E_i(m)-y|\le2U+1$, $|\Phi-R_s|\le KT$, $|\mathit{slack}-W_i|\le KT$, all within C3's bound (`Coupling::bound`, checked by `Config::valid`). The rest is §5.3 word for word. $\square$ [RAN `coupled_view_depends_only_on_the_outputs`: two books, four levels, prices adding up to 3, three unit orders with public books (0, 1, 1), every limit and side; 12 classes of (prices, $y^\star$), every sampled book agrees with its class's view and every pair of classes differs; with an adversary's own order in front, 14 classes of (prices, $y^\star$, its fill), 512 books.]

*What the output says, beyond one good.* $y^\star$ is an aggregate of every book: if it is not 0, at least $|y^\star|$ units changed hands in every book with a positive price, so "the price does not say whether anything traded" survives only at $y^\star=0$. The prices add up to $R_s$, and a trader who adds demand in one book moves $y^\star$ and through it the other books' prices: with its own orders in one book it probes the others' staircases. This is a property of the outputs, not of the protocol, and the functionality states it by outputting $y^\star$ and $\mathbf p$.

Not mechanized; the clear lemmas (15, and 13 and 14 which it uses) are short statements over the definitions of `Function_Release` and are the first step.

## Appendix A. The owner-dealt protocol (superseded)

The manuscript of 21 December 2026, for the protocol in which each owner dealt Shamir shares of its order and proved them well formed (`frel.py`; the Rust code of that version is deleted, last at 0e6c2c7). It is kept because the paper's §3.2 cites that version's costs and its failure under a late honest post, and because its Lemmas 4 and 5 and Proposition 10 are proved nowhere else. Section and result numbers below are its own: "Theorem 1" there is not the Theorem 1 above. Its sections on the price and the mechanization are §7 and §11 above; its section 11 on mask tickets is replaced by §§1 to 6 and 8 to 10.


### A.0 Results in brief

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

### A.1 Model

#### A.1.1 Parameters and notation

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

#### A.1.2 Communication, time, adversary

- **Bulletin board $\mathcal F_{\rm BB}$.** Every post is signed by its validator and totally ordered. Rounds are synchronous: every honest post of round $r$ is on the board before any validator posts for round $r+1$. A post rides on a vote; a validator posts round $r+1$ after it has committed the block that carries round $r$ [READ REPORT §5; L19 §6 via REPORT]. The adversary is *rushing*: it sees the honest posts of a round before choosing its own.
- **Static, malicious adversary** $\mathcal A$: corrupts a set $C$ of validators with $|C|\le f$ and a set $A$ of traders, all before the batch. Corrupted parties deviate arbitrarily. Without loss of generality $|C|=f$: a simulator for a superset of the corrupted validators gives one for the subset by forgetting.
- **Adaptive corruption** is treated in §8.

#### A.1.3 Ideal resources (the hybrid model)

Named assumptions. Each is an ideal functionality here; its realization is outside this proof.

- **(A1) Ticketed share delivery $\mathcal F_{\rm ch}$.** For ticket $o$, its owner sends one vector to each $V_j$, delivered privately and authenticated. Command $\mathsf{show}(o,j)$: $V_j$ publishes what it received for ticket $o$, and the board guarantees it is exactly what the owner sent (binding). A show concerns one ticket only. *Realization:* per-ticket keys (L17 §2.3), ML-KEM wraps and digest-keyed pads of route M, the rule refusing a batch that repeats a KEM ciphertext [READ REPORT §7, `Linear_Release.thy` part 2: `ciphertext_once`, `member_sum_split`]. Showing is releasing the ticket key for that order. Its error $\varepsilon_{\rm ch}$ comes from IND-CCA of ML-KEM and the binding of the wrap; it is not bounded here.
- **(A2) Preprocessing $\mathcal F_{\rm prep}$.** Before the batch it deals fresh, independent degree-$f$ sharings of: uniform masks; Beaver triples $(a,b,ab)$ with $a,b$ uniform; for each comparison, a uniform $r$ together with one-hot tables of the two digits of $r$. Each item is used once. The adversary may choose the corrupted validators' shares of each item; the secrets are uniform and hidden. $\varepsilon_{\rm prep}$ is the error of a protocol realizing it (REPORT §9 item 2, open).
- **(A3) Beacon $\mathcal F_{\rm beacon}$.** After every dealing of the batch is delivered, it publishes independent uniform values: per order $t_o\in\mathbb K\setminus\{0,\dots,M\}$ and $\lambda_o\in\mathbb K\setminus\{0\}$, and the certificate coefficients $\gamma$ (certificate mode).
- **No random oracle.** One would enter only if the beacon, or the joint randomness of the shorter proof of REPORT §9 item 7, were derived by hashing.

#### A.1.4 Security notion

$\mathrm{REAL}_{\Pi,\mathcal A}(X)$ is the joint distribution of $\mathcal A$'s view and the honest parties' outputs, where $X$ is the honest traders' orders. $\mathrm{IDEAL}_{\mathcal F,\mathcal S}(X)$ is the same with the ideal functionality $\mathcal F_{\rm price}$ (§3) and a simulator $\mathcal S$. $\Pi$ is $\varepsilon$-secure if for every $\mathcal A$ there is $\mathcal S$, polynomial in the running time of $\mathcal A$ and the size of $\Pi$, with $\Delta(\mathrm{REAL},\mathrm{IDEAL})\le\varepsilon$ for every $X$ ($\Delta$ is statistical distance). This is standalone security with guaranteed output delivery (Canetti 2000, the sequential-composition model).

### A.2 The protocol $\Pi_{\rm frel}$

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

### A.3 The ideal functionality $\mathcal F_{\rm price}^{\rm mode}$

1. Receive $o=(L_o,q_o,\varsigma_o)$ from each honest trader. From $\mathcal S$, receive for each corrupted ticket either a well-formed block or $\bot$.
2. Let $R$ be the tickets with $\bot$ and $\mathcal L$ the rest, in ticket order. Compute $p^\star=p^\star(\mathcal L)$, $\mathit{left}=S-D_>(p^\star)$, and $\mathit{turn}_o=\mathit{left}-\sum_{o'<o,\,o'\in\mathcal L}q_{o'}[L_{o'}=p^\star]$.
3. Output $(B,R,p^\star)$ to everyone. Output to the owner of each $o\in\mathcal L$:
   - cheap mode: $y_o=[L_o=p^\star]\,q_o\,\mathit{turn}_o$;
   - certificate mode: $y_o=\mathrm{fill}_o=[L_o>p^\star]+[L_o=p^\star][\mathit{turn}_o>0]$.

There is no abort command: output delivery is guaranteed.

### A.4 Lemmas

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

**Lemma 7 (comparison C3).** Let $|v|\le\mathit{bound}$, $1\le\mathit{bound}$ and $2\,\mathit{bound}+1\le P$.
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

### A.5 Theorem 1 and its proof

**Theorem 1.** Under (A1)–(A3), (F1)–(F4) and $n\ge 3f+1$, $\Pi_{\rm frel}$ (either mode) is $\varepsilon$-secure for $\mathcal F_{\rm price}^{\rm mode}$ against static malicious adversaries corrupting at most $f$ validators and any set $A$ of traders, with
$$\varepsilon=\sum_{o\in A}\Big(\frac{2M}{|\mathbb K|-M-1}+\frac{D}{|\mathbb K|-1}\Big).$$
In words: the joint view of a coalition of at most $f$ validators and any traders is simulatable from $(p^\star,B,R)$, the corrupted traders' own orders and their outputs $y_o$.

#### A.5.1 Classifying the openings of $\Pi_{\rm frel}$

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

#### A.5.2 The simulator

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

#### A.5.3 Proof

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

### A.7 Correctness and robustness (Theorem 3)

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

### A.8 Adaptive corruption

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

### A.9 The toy check, generalized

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
