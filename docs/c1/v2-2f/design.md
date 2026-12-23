# C1 at a full-quorum threshold (t = 2f+1): alternatives, a design, and what it costs

L26 research lane, 21 December 2026. Companion to `docs/c1/v2/` (Profile R, t = f+1). Nothing here is implemented, and nothing in `docs/c1/v2` or the crates was changed.

Tags: **[READ source, place]** I read it there; **[RAN script]** I ran it, output saved next to the script; **[INFERRED]** my own derivation or arithmetic.
Scripts and outputs: the working directory `L26-c1-2f/`, which is not in this repository (`scripts/`, `*.out`), run with `python3 -I`.
Lane reports cited as L1, L12, L19, L20, L22 are under `docs/papers/consensus-release/lanes/` of the repository that holds the theories.

Notation: n = 3f+1 validators, f Byzantine at most for consensus. Sharing degree D, so D colluders learn nothing and D+1 shares reconstruct. Ring, modulus, Decomp, F_id = [1 | a | b | h_id], the key z̄ = (z0, z1, c0, z3) and the pool p = (p0, p1, p3) are those of `v2/spec.md` §2. w01 := p0 + a·p1, so the syndrome is w = w01 + h_id·p3.

## 0. Answer in brief

**Cold question.** *Is there a dealer-free C1 variant where 2f colluding validators learn nothing about unreleased identities and f active validators cannot block release, and what does it cost over v2?*

**A qualified yes.** There is a design, with a proof sketch and no implementation, in which 2f validators who pool everything they hold learn nothing about unreleased identities, and f Byzantine validators cannot stop a release at n = 100. Two limits have to be said in the same breath; they follow the four findings.

1. **The piece v2 §11 calls missing (pinning w at degree 2f) has a cheap solution.** After the decision, validators do not send the identity-dependent share ω_i. They **open their shares of the two identity-independent values w01 and p3**, and everyone computes w = w01 + h_id·p3 locally. An opened share of a fixed value can be checked against a hash posted when the pool was dealt, with L12's commit-then-fingerprint (Route F). So every opening is publicly verifiable and attributable, any 2f+1 verified openings give the same w, and no W-certificate is needed. Revealing w01 and p3 after the decision reveals nothing the released key does not: both are public functions of the key. [INFERRED §4, §5; RAN `protocol_toy.py` T2, T3]
2. **The master public key needs no reconstruction.** Each DKG dealer publishes its own b_j = a·s_j + s′_j with a fingerprint polynomial that every receiver checks at its own point (v2 §11 item 1, made concrete). [INFERRED; RAN `protocol_toy.py` T1]
3. **The release share z1_i = [p1]_i + c0·[s]_i stays unverifiable by hashes, and at n = 100 it can be recovered without verification.** The syndrome of the received shares exposes the error space, and the rest is a small lattice problem, because the key is short and satisfies F_id·z̄ = t (L12's Route D, which v2 §11 item 2 called "plausible; unproven; unbuilt"). I ran it at the real shape: d = 4096, 61-bit q, n = 100, degree 66, 33 wrong shares, seven adversarial patterns (one of them at d = 512). Plain LLL recovers the key at the honest key width, with no margin to spare; one more bit of width, or an error space built to silence half of the decoder's samples, needs a better sampling rule or BKZ. [RAN `decode_z1.py`, §7]
4. **Cost over v2 at n = 100** [RAN `params_2f.py`]: the same modulus and ciphertext; the same 93.7 kB per validator per released identity and the same two message delays after decision; pool dealing by 2f+1 dealers instead of f+1 (6.3 MB against 3.2 MB per validator per pool with explicit shares, equal at 2.1 MB with seed-derived shares); 5.6 kB per pool of hash leaves and fingerprints; one more broadcast step when a pool is prepared; and a combiner that runs lattice reduction (minutes with the tools I had) instead of Berlekamp–Welch whenever wrong shares are present.

**The two limits.**

- **"2f colluders learn nothing" holds for colluders who do not also break consensus safety.** The statement I can sketch a proof for is secrecy against 2f validators who pool everything they ever saw (long-term shares, pool state, generation transcripts) while following the protocol, and separately against f fully Byzantine validators. If f+1 or more of the colluders equivocate and fork a height, honest validators release two different identities on one pool, and two releases on one pool give the master secret [RAN `protocol_toy.py` T4a; v1 Attack 3]. That attack is loud (two decision certificates, f+1 slashable signers), and v2 loses the key to f+1 silent colluders anyway. For **identities that are a function of the slot** the fork gives nothing, because both branches release the same share [RAN T4b; L22 §3.1], and for those the whole release, including z1, is checkable by hashes (§4.8). For content identities the sibling lane's C1″ (many pre-published syndromes per pool) would turn the fork loss into a lattice problem and cut release to one message, at about ten times the dealing and with an unchecked proof (§4.9).
- **Release against f wrong shares rests on lattice reduction, not on a decoding theorem, and wrong z1 shares are not attributable.** At the honest key width (2^42.2 per coordinate) plain LLL succeeded in every unstructured run and is at its limit. At 2^45 it failed and BKZ-20 succeeded. The worst-case width that f malicious dealers can force under v2's V3S slack (2^47.3) needs a larger block size, which I estimated and did not get to run to completion (§7). f validators can force this work on every release and cannot be blamed for it. It does not scale past n ≈ 200. Publicly verifiable z1 shares are possible with LWE commitments under a tall matrix (§3 A4, §8), at roughly 115–245 kB per validator per pool.

## 1. What "2f" has to mean

Three adversaries, following L12 §1.1 [READ]:

- **Byz(f).** At most f validators, fully Byzantine in DKG, dealing, consensus and release, with control of the network before GST.
- **Col(c), c ≤ 2f.** A coalition that pools every member's complete view. *Leak-only*: the members follow the protocol. This is the briber who buys key material.
- **Mixed.** Byz(f) plus further leak-only members, 2f in total.

What the discrete-log high-threshold literature proves is weaker than Col(2f), and its mechanisms do not transfer.
- Das–Xiang–Kokoris-Kogias–Ren: the adversary corrupts t nodes and "also sees ℓ − t additional shares"; "it is important that for the latter set of nodes, A only learns their final ADKG shares and not their internal states". The construction shares each coefficient of the degree-ℓ polynomial with a low-threshold (degree-t) ACSS, so t+1 pooled internal states determine the key. [READ 2022/1389 §2.1 threat model, Figure 1, §2.3]
- Kokoris-Kogias–Malkhi–Spiegelman: the second dimension of the bivariate polynomial exists so that f+1 parties can recover another party's share. [READ 2019/1015 §3, Fig. 1] A mechanism by which f+1 parties recover a share is not private against f+1 pooled views. [INFERRED, as L12 §1.1]
- The one post-quantum asynchronous DKG I found, LADKG, shares at threshold t+1. [READ 2025/1946 abstract, Algorithm lines "AV3S.Share(n, t+1, s_i)"]

So "dual thresholds as in the high-threshold DKG literature" gives exposure-resistance, not collusion-resistance. C1's own dealing is different: every dealer shares its own short secret at degree D with a shortness proof, and nothing is ever shared at a lower degree. ENP24's hiding property (fragmentary knowledge) is stated for any set of at most T−1 shares, and its soundness for any checking set of at least T [READ 2024/959 Def. 6, Def. 7]. At T = 2f+1 the 2f+1 honest validators are exactly such a set. L12 §7 made the same observation [READ].
- Caveat: ENP24 presents its framework "with the provision that a maximum of T < N/2 among these parties may be untrustworthy" [READ 2024/959 §1.3], and states DKG robustness for T ≤ N/3 [READ through L20 P0-1]. Here T = 2f+1 > N/2. I use the two properties separately and never in one case: hiding against 2f leak-only parties, soundness against f Byzantine parties with 2f+1 honest checkers. The robust reconstruction that needs T ≤ N/3 is not used at all (§4.2). Whether ENP24's proofs use T < N/2 anywhere else I did not check.

**What zero redundancy changes.** At D = 2f the honest validators number exactly D+1.
- Agreement certifies nothing: any 2f+1 points lie on a polynomial of degree 2f [v2 spec §1; L12 §2.1].
- A dealing is usable only if *every* honest validator holds a valid sub-share. v2's rule "the qualified set is fixed … by a signed quorum certificate of 2f+1 acknowledgements" [READ v2 spec §5 step 3] does not carry over: 2f+1 acknowledgements guarantee f+1 honest holders, which determine a degree-f polynomial but not a degree-2f one. The qualified set must be fixed after a complaint window in which every honest complaint is seen (§9).
- One honest complaint must be enough. In `protocol_toy.py` T1b a wrong b_j was caught by exactly one of the seven honest validators. [RAN]

## 2. What the sibling lanes establish that constrains the design

From L22 [READ §3.1, §3.3, §3.7, §4, §5.3]:

- **Barrier B (L22 §4).** A one-message release that is linear in shares dealt before the identity is known has a public, identity-independent syndrome, and no reduction that keeps the public matrix uniform can simulate it. The obstruction is the order of commitment and identity; it holds for exact Gaussian sampling too. Consequences here:
  - Any step that makes w01 public, or *bindingly* committed, before the identity is fixed puts the scheme under the barrier. Publishing per-dealer w01_j at dealing time (to avoid pinning w) is C1′ (§3 A9, A10).
  - The Route F data posted at dealing time must not bind w01. It does not: the fingerprint is masked by a shared uniform value, and the hash leaves are equivocable in the random-oracle model (§5, step G2). [INFERRED]
  - Slot-bound identities escape the barrier, and for them the 2f design collapses to one message (§4.8).
- **The packing trade line** p + 2e + 2(w−1) ≤ n−1 (privacy p, wrong shares e corrected by unique decoding, packing width w), with v1 = (66, 16, 1) and v2 = (33, 33, 1), and the list-decoding corner (44, 33, 1) [L22 §3.3, §3.7; L12 §2.2].
  - That line is for decoding with no side information. This design leaves it in two ways: verified shares turn errors into erasures (p + e + 2(w−1) ≤ n−1), and a self-validating secret lets a lattice step replace redundancy.
  - At p = 2f and e = f both forms force w = 1. There is no packing at a full quorum [INFERRED; L12 §6 says the same for ML-KEM].
- **The free multiplication (L22 §5.3).** At degree f a product of two shared values has degree 2f and is reconstructible. Rejection sampling or exact Gaussian sampling in preprocessing could remove the release budget Q and shrink the ciphertext. At degree 2f that multiplication does not exist (the product has degree 4f > n−1), and information-theoretic multiplication stops below n/2 [L12 §4.1, citing HLMR 2011/094]. **Choosing 2f gives up that route**; v2's line can still take it. This is the main strategic cost of 2f, beyond bytes. [INFERRED]
- **Packing different pools into one sharing leaks the master key (L22 §3.3).** The same algebra forbids "batching identities per pool": two releases on one perturbation give S·(c0 − c0′). [RAN `protocol_toy.py` T4a]
- **Extraction dealing (L22 §3.2c)** is compatible with degree 2f, with fewer outputs per round: the honest columns number f+1 = 34, not 67. With ternary coefficients, 8–11 pools per round of 100 dealings keep s_min ≥ 2.0 over 20 trials, i.e. 9–12 dealings per pool instead of 67. [RAN `params_2f.py` §3; the conditions of L22 §3.2c apply unchanged]

From the negatives-revisited lane [READ its report §6, §8.1, §9; durable copy under `lanes/negatives-revisited/`]:

- **Barrier B is a barrier for one pre-published syndrome per pool.** Ringtail meets the same obstacle (a simulator that must program the oracle output u after the commitment matrix is fixed would have to guess the query, losing Q_u^k over k queries) and avoids it by programming "a lattice trapdoor directly into the matrix D_h,1, which allows us to simulate signatures by pre-image sampling the vector u"; D_h,1 = A·R_h + E_h is first made uniform under Hint-LWE [READ 2024/1113 §3.2, technical overview; not its Appendix A]. The trapdoor sits in the nonce matrix, so the master matrix stays uniform for the final step. §4.9 weighs the transposition to C1 at degree 2f.
- **Where the n/3 cap comes from (§9 there).** In C1 nothing in privacy caps the degree at f: dealing and release are linear, and v1 ran at 2f+1. v2 lowered the degree to buy *correction* of f wrong shares by decoding. The other trade is to stay at 2f+1 and *detect and attribute* instead. Profile Q takes that trade where hashes can pay for it (the master key, the pool record, the openings of w01 and p3: all detected and attributed), and falls back to correction by a lattice step for the one value hashes cannot follow, z1. Detection for z1 too is Option V (§8), or a proof per share (row A12).

From L19 §2.1 [READ]: a key named (h, X) by the sender cannot ride on a vote; release after local decision. Unchanged here.

From L12 [READ §2.1, §3.1, §3.2, §7]: the framing attack (no attribution at degree 2f without generation-time data), Route D, Route F, and the remark that Route F "does not carry to schemes whose release is a fresh linear combination involving a long-term secret". §3 below is about getting around that remark.

## 3. Alternatives compared

Three things must be pinned at degree 2f: the master public key b, the syndrome w, and the release value z1. The obstacle common to the last two is the same shape: the validator must send **X_i + γ·Y_i**, where X_i and Y_i are shares fixed earlier and γ ∈ R_q is public only later (γ = h_id for ω, γ = c0 for ζ). A hash commitment does not follow that combination.

| # | Idea | Pins | Result | Cost at n = 100 | Assumptions (PQ?) | Where it fails |
|---|---|---|---|---|---|---|
| A1 | **Split-open**: after decision open the shares of w01 and p3 separately; verify each with Route F | w | **Works.** Public, attributable, no agreement step | 5.6 kB per pool; hot path unchanged | hash (ROM); ≤ f Byzantine for robustness. PQ | Needs a synchronous step when the pool is dealt. Not one-message for content identities (Barrier B) |
| A2 | Per-dealer b_j with a fingerprint polynomial | b | **Works.** | 32.8 kB per dealer per epoch | hash (ROM). PQ | Hint-RLWE secret is one dealer's, so σ_s,deal rises from 6.3 to about 16 |
| A3 | **Route D for z1**: syndrome, then lattice reduction using shortness of (z0, z1) | z1 | **Works at n = 100** [RAN]. No attribution | 0 bytes; combiner runs LLL/BKZ in dimension 200–330 | none for correctness (ring-SIS on [1 \| a] for uniqueness). PQ | n ≳ 200; worst-case dealer slack needs BKZ; griefing costs the adversary nothing |
| A4 | **LWE commitments under a tall matrix** K ∈ R_q^{m×1}: C = K·x + e commits to a uniform share x, is binding for m ≥ 2, and follows x + c0·y because c0 is short | z1 | Works on paper; sketch only (§8) | 115–245 kB per validator per pool, all at dealing time | RLWE, Hint-RLWE; binding is statistical. PQ | Does not follow γ = h_id (not short), so it does not pin ω. Bytes |
| A5 | Degree backoff by c with rank-aware decoding | z1 | A knob: privacy 2f − c, lattice rank ≤ f − c | 0 bytes | none | Gives up c validators of privacy |
| A6 | Route F applied directly to ω_i or ζ_i | w, z1 | Fails for content identities; **works for slot-bound identities** | — | — | The value to commit does not exist before γ is known |
| A7 | Ring-homomorphic fingerprints (evaluate at secret NTT slots), R_q-linear MACs | w, z1 | Fails or too large | n tags of 31 kB per message for MACs | — | Slot evaluation detects a one-slot error with probability 1/d; R_q-linear functionals of one ring element do not compress; MAC keys need pairwise OLE |
| A8 | Dealers publish w_j = F_id·p_j after the decision, with a fingerprint polynomial | w | Fails | — | — | Certifying a degree-2f claim needs all 2f+1 honest checks; a quorum of acknowledgements can be f+1 honest plus f liars. Withholding dealers block |
| A9 | Share w01 and p3 at degree f, the key material at 2f ("graded") | w | Robust w by agreement, but f+1 colluders know w01, p3 in advance | as v2 | C1′ for coalitions between f+1 and 2f | That middle regime is exactly C1′: under Barrier B, no proof |
| A10 | Publish w01 at dealing (C1′) so w needs no pinning | w | No Pre message at all | smaller | — | Barrier B [L22 §4; v2 Theorem 2′] |
| A11 | Dual thresholds from the high-threshold DKG literature | all | Exposure model only (§1) | — | — | Not collusion-resistant |
| A12 | A succinct proof per release share (hash-based, or LaBRADOR) | z1 | Possible in principle | 56–187 KiB per share on the hot path [L12 §3.6 figures, READ there] | hash or MSIS | Must be zero-knowledge for the long-term share; larger than the share; one proof per validator per release |
| A13 | Other trapdoor families: exact Gaussian (BKP13), rejection in preprocessing | — | Not available at 2f | — | — | Need a product of shared values; also under Barrier B [L22 §4, §5.3] |
| A14 | Several identities per pool; packing | — | Fails | — | — | Leaks S [RAN T4a; L22 §3.3] |
| A15 | Gadget-digit LWE commitments so that h_id acts through short digits | w | Possible, heavy | ≥ 200 kB per validator per pool | RLWE | Superseded by A1 |
| A17 | **C1″: a matrix of 1 + 48 pre-published syndromes per pool, combined by a random-oracle Gaussian vector u_id** (Ringtail's way around the single-nonce obstacle; negatives-revisited lane §6, §8.1) | w, and forks | One message after decision for **any** identity; w certified at dealing time by A2's mechanism; forks stop being linear algebra. **Unchecked sketch** | roughly 10× Profile Q's dealing at degree 2f (§4.9) | as v2 plus Hint-RLWE on the nonce matrix and a gadget trapdoor in it; ROM. PQ | Proof obligations open (the sibling lane read Ringtail's overview, not its proof); bytes; no packing at 2f |
| A16 | **Slot-bound identities** | all | One message after decision; fork-safe; z1 checkable by hashes | as A1, all at dealing time | as A1 | Only identities that are a function of the slot |

Notes on the rows that carry the design.

**A1, why the remark of L12 §3.2 does not bite for w.** ω_i = u_i + h_id·v_i with u_i = [w01]_i and v_i = [p3]_i. The pair (u_i, v_i) is fixed when the pool is dealt and does not depend on the identity. Sending the pair instead of the combination costs one more ring element in this message, and saves one in the next, because v_i is the z3 share that v2 sends with ζ. The security question is whether revealing w01 and p3 separately, after the decision, reveals more than w and the key do. It does not: p3 = z3, and w01 = z0 + a·z1 + (b − β)·c0 − c1 with c1 public, which is v2's relation (⋆) [READ v2 theorem §5] for a z0 that includes c1. The simulator of v2's Hyb4 already produces (w, z0, z1, z3) jointly; it can output (w01, p3) at the earlier time because nothing the adversary does between the two messages changes c0 (§5, G6). [INFERRED]

**A3, why it is not a decoding theorem.** Steps 1–3 of the decoder are exact linear algebra for every error pattern with at most f wrong rows. The last step is unique-SVP in dimension about 200–330. Its success is a statement about lattice reduction, tested here, not proved.

**A4, the lateral that makes release shares publicly checkable.** L12 §2.3 observed that a·[s]_i + e_i binds nothing "because Â is square". With a tall matrix it binds: if x ≠ x′ both open C within error bound B_E, then K·(x − x′) is a nonzero vector of norm ≤ 2B_E in K·R_q, and for uniform K there is none once vol(Ball_{md}(2B_E)) ≪ q^{(m−1)d}. The count goes through for zero divisors of the fully splitting ring. [INFERRED; bounds RAN `params_2f.py` §4: per-coordinate error up to 2^27.3 for m = 2, 2^37.5 for m = 3, 2^42.6 for m = 4.] The verifier never sees e: it computes C_p,i + c0·C_s,i − K·z1_i and checks its norm. LaTSEC's "public abort keys" are the same idea for *short* shares [READ arXiv 2611.30063 abstract only]; I found no use for uniform Shamir shares in one search, which is weak evidence.

**A5.** For an interleaved code of minimum distance d_min, an error array with t nonzero rows and rank μ is uniquely decodable when 2t ≤ d_min + μ − 2, and for (generalized) Reed–Solomon codes efficiently so [READ Roth–Vontobel arXiv 1302.1931 Theorem 2 and the decoder of §II]. At degree D = 2f − c, d_min = f + c + 1, so f wrong rows of rank μ ≥ f − c + 1 are located by algebra, exactly and with attribution; lower ranks go to the lattice step with dimension at most f − c. At c = 0 everything goes to the lattice. At c ≈ 13 (privacy 53 of 100) the lattice step is within plain LLL even at the worst-case key width (§7). [INFERRED from the theorem; not run]

**A9, a graded design that I do not recommend.** It is tempting because it is exactly v2 plus a higher degree for the key material. But the adversary between f+1 and 2f can compute w for every candidate identity before the decision, which is C1′'s situation, and then choose block contents by the resulting c0. No proof by the standard route exists for that regime [L22 §4].

## 4. The design: Profile Q (t = 2f+1, split-open)

Everything not listed is as in `v2/spec.md`: the ring, the encryption and decryption algorithms, the decision certificate DC_h, one pool per height, release only after local decision, no erasure on view timeout.

### 4.1 Objects

- **Degree.** Every Shamir sharing has degree 2f over the evaluation points α_i.
- **Fingerprint field.** K = (Z_q)^3: a fingerprint is three independent Z_q-linear functionals, 183 bits, 24 B. φ_ρ(x) ∈ K denotes the functional with coefficient vectors ρ applied to the coefficient vector of x (one or two ring elements). Three functionals because the challenge is derived by Fiat–Shamir and one Z_q element (2^-61) could be ground.
- **Hashes.** H (256-bit) for leaves; H_ρ expanding to a challenge ρ. Both random oracles, domain-separated per epoch, pool and role.
- **Long-term state of validator i:** [s]_i only. [s′]_i is used once, in the DKG check, and can then be erased: the compact release never uses it. [INFERRED from v2 spec §8 compact format]

### 4.2 DKG (per epoch; synchronous broadcast with a complaint round, as ENP24)

1. **Seeds first.** Commit–reveal over all validators gives ρ_a, ρ_t; a = H_a(ρ_a), t = H_t(ρ_t). The matrix is fixed before anyone deals.
2. **Deal.** Dealer j samples s_j, s′_j ← D_{σ_s,deal}, σ_s,deal ≈ 16 (§6), deals degree-2f shares with a V3S proof (384 projections), and broadcasts root_j, the proof, and the hash H(b_j) of b_j := a·s_j + s′_j.
3. **Open b_j.** When all roots are in, dealer j broadcasts b_j and the polynomial Φ_j(X) := φ_{ρ_j}(a·S_j(X) + S′_j(X)) ∈ K[X] of degree ≤ 2f, where ρ_j = H_ρ("dkg", epoch, j, root_j, b_j) and S_j, S′_j are its sharing polynomials.
4. **Check.** Validator i checks its Merkle leaf, the V3S relation, and φ_{ρ_j}(a·[s_j]_i + [s′_j]_i) = Φ_j(α_i). Everyone checks Φ_j(0) = φ_{ρ_j}(b_j) and the hash of b_j. A complaint opens the complainer's leaf and is checked by everyone. A dealer with a valid complaint, or with a missing or inconsistent broadcast, is disqualified.
5. **Output.** Qualified set V_dkg; b := β − Σ_{j∈V_dkg} b_j; mpk = (ρ_a, ρ_t, b); [s]_i := Σ_j [s_j]_i.

No vk_i is broadcast and nothing is reconstructed. The fingerprint polynomial reveals nothing beyond b_j: its 2f+1 coefficients are determined by φ(b_j) and the fingerprints of any 2f shares [RAN `protocol_toy.py` T1c], and for fewer shares the remaining coefficients are masked by the uniform coefficients of S′_j [INFERRED, as L12 §2.3 V1 and L20 §6].

Step 2's H(b_j) is hardening: against at most f Byzantine dealers b_j is already forced by the dealt shares, but with more it stops a dealer from choosing b_j after seeing the others (L20 P0-1's hijack in another guise). [INFERRED]

### 4.3 Prep(π) (per pool; identity-independent; needs a synchronous complaint window)

1. **Committee** V_π: 2f+1 distinct validators by a public rule. Against Col(2f) at least one is outside the coalition; against Byz(f) at least f+1 are honest. (With extraction dealing all n deal and each round yields 8–11 pools, §2.)
2. **Deal.** Dealer j deals degree-2f shares of p0_j, p1_j (width σ_p,deal), p3_j (width σ_p′,deal), with two V3S proofs as in v2, and of R uniform masks μ_j^(1), …, μ_j^(R) ∈ K (R = 4; one per run of steps 4–8, see step 8). The mask shares sit in the same Merkle leaves.
3. **Qualify.** Complaints as in the DKG. V_π^q is fixed by a decided block after the complaint window. **Not** by 2f+1 acknowledgements (§1).
4. **Commit.** Validator i sums its sub-shares over V_π^q and forms
   - u_i := [p0]_i + a·[p1]_i (its share of w01), v_i := [p3]_i, the current mask share μ_i, and keeps [p1]_i;
   - leaf_i := H("leaf", epoch, π, i, u_i, v_i, μ_i), which it broadcasts (32 B).
   It may erase [p0]_i.
5. **Challenge.** After the leaves are fixed in a decided block, ρ_π := H_ρ("prep", epoch, π, V_π^q, (leaf_i)_i).
6. **Fingerprint.** Validator i broadcasts ψ_i := φ_{ρ_π}(u_i, v_i) + μ_i ∈ K (24 B).
7. **Low-degree test.** If the posted (α_i, ψ_i) lie on one polynomial of degree ≤ 2f, the pool is `Ready` with public record {(leaf_i, ψ_i)}. A validator that posted no leaf or no fingerprint is outside the record for this pool; its share will be an erasure.
8. **Dispute, only if the test fails.** Each dealer j ∈ V_π^q broadcasts Ψ_j(X) := φ_{ρ_π}(U_j(X), V_j(X)) + M_j(X), the fingerprint polynomial of its own dealing (2f+1 elements of K). Each validator checks its own point against its sub-shares and complains by opening its Merkle leaf.
   - A dealer that does not answer, or is caught, is removed from V_π^q and steps 4–8 repeat **with the next mask**. Reusing a mask under a second challenge would publish a functional of (w01, p3). A pool that runs out of masks is discarded. A removed dealer is excluded from committees for the rest of the epoch, so disputes number at most f per epoch.
   - Otherwise Ψ := Σ_j Ψ_j is public. Every validator whose posted ψ_i differs from Ψ(α_i) is identified [RAN T2d, T2e], and the record uses ψ_i := Ψ(α_i) for the others.
9. State st_{i,π} = ([p1]_i, u_i, v_i, μ_i), status `Unused`.

This is L12's Route F [READ L12 §3.2] applied to the pair (w01, p3). What it guarantees: an opening (u, v) is accepted for validator i iff H("leaf", …, i, u, v, ψ_i − φ_{ρ_π}(u, v)) = leaf_i, and an accepted opening equals i's true share except with probability about (number of hash queries)/|K| (§5, R3).

### 4.4 Open(h) — replaces Pre(h)

On local decision with a verified DC_h, validator i derives id_h, checks and sets the pool status exactly as in v2 §7 steps 1–3, and sends

    OpenMsg = Sign_i(h, π(h), id_h, digest(DC_h), u_i, v_i).

Anyone verifies an OpenMsg against the pool record. From any 2f+1 verified openings:

    w01 := interpolation of the u_i at 0,   p3 := interpolation of the v_i at 0,
    w := w01 + h_id·p3,   (c0, c1) := Decomp_β(t − w).

- All honest parties obtain the same (w01, p3, c0): verified openings lie on the true polynomials [RAN T3a]. No W-certificate and no agreement step.
- Liveness: the 2f+1 honest validators' openings verify.
- A signed OpenMsg that fails verification is evidence against its signer. An honest validator's never fails.
- Size: 62.5 kB (v2's ω is 31.2 kB).

### 4.5 Rel(h)

Given DC_h and 2f+1 verified openings, validator i computes c0, then z1_i := [p1]_i + [s]_i·c0, erases st_{i,π(h)}, and sends

    RelMsg = Sign_i(h, id_h, digest(DC_h), H(c0), z1_i).

- Size 31.2 kB (v2's compact ζ is 62.5 kB; the z3 share went out with OpenMsg).
- Releaser-oblivious, as in v2.

### 4.6 Comb(h)

Input: (w01, p3, c0, c1) from verified openings, and any set of RelMsgs for (h, id_h) with matching H(c0). Let T0 := t − b·c0 − h_id·p3 − c1, so that the true values satisfy z0′ := p0 + c0·s′ = T0 − a·z1, and both z1 and z0′ are short.

1. Stack the received z1 shares as rows of Y (m ≥ 2f+1 rows, d columns). Compute the syndrome S = H·Y with H the parity check of RS[m, 2f+1], and a reduced basis B of its row space V, with pivot coordinates P. r := rank.
2. Interpolate z̃ at 0 from any 2f+1 rows. Then z1 = z̃ − v for some v ∈ V, and z1 = c + x·B with c := z̃ − z̃_P·B and x := z1 restricted to P.
3. If r = 0, z1 = z̃. Otherwise draw random coordinates from the two blocks, the non-pivot coordinates of z1 (z1_k = c_k + Σ x_j·B_jk) and the coordinates of z0′ (z0′_k = (T0 − a·c)_k − Σ x_j·(a·B_j)_k), skipping coordinates whose column is zero; build the embedding lattice of dimension r + (number of samples) + 1, and reduce it. Read x from the short vector. Try several splits between the blocks (all z0′, all z1, mixed): an adversary can silence one block but not both (§7).
4. Set z0 := t − a·z1 − b·c0 − h_id·p3 and z̄ := (z0, z1, c0, p3). Output z̄ if ‖z̄‖₂ ≤ B_z (F_id·z̄ = t holds by construction). Otherwise wait for more RelMsgs and repeat.

A combiner that succeeds publishes z̄. The key checks itself against mpk, so one honest combiner is enough [L22 §3.6].

### 4.7 Consensus integration and latency

As v2 §6: OpenMsg right after local decision and RelMsg once 2f+1 verified openings are in (decision + 2 delays), or pipelined on the votes of height h+1. Vote validity must never depend on either message.

### 4.8 Slot-bound identities: one message, fork-safe, fully checkable

If the identity released on pool π is a public function of π (for example "height h of this epoch is decided"), everything identity-dependent moves to Prep [L22 §3.1 for the idea at degree f].

- After the pool is `Ready`, validators send their OpenMsg at once. w, c0 and p3 are public before the decision.
- Each validator then knows its release value z1_i = [p1]_i + c0·[s]_i in advance, so Route F applies to it directly (row A6): leaf′_i = H(z1_i, μ′_i), a second challenge, a fingerprint, the low-degree test. Its dispute path needs the DKG dealers to open the fingerprint polynomial of c0·S_j with a per-pool mask; if one of them refuses, the pool falls back to §4.6.
- After local decision the validator sends z1_i, 31.2 kB, one message. Each share is verified with one hash and one inner product, and a bad one is attributable.
- A fork releases the same share on both branches [RAN T4b], so the one-release-per-pool invariant no longer depends on consensus safety.
- Secrecy needs nothing new: the simulator knows the identity when it must publish w, which is the case Barrier B does not touch [L22 §3.1, §4].

### 4.9 C1″ at degree 2f: what it would add, and what it costs (weighed, not adopted)

The sibling lane's C1″ [READ negatives-revisited §8.1; all of it is a sketch there]: per pool deal one wide perturbation and d̄ = 48 narrow ones (width about 6), publish the syndromes W = [w0 | W1] at dealing time, drop p3 and use C1′'s public x_id. For identity id, u = Gauss(H_u(π, id, W)) and w_id = w0 + W1·u + h_id·x_id; each validator sends one message, z1_i = [p1⁽⁰⁾]_i + Σ_j u_j·[p1⁽ʲ⁾]_i + [s]_i·c0.

How it sits at degree 2f [INFERRED]:

- **Certifying W needs no opening and no agreement.** W is identity-independent and meant to be public, so each dealer publishes the syndromes of what it dealt, with one fingerprint polynomial over all columns, exactly as b_j in §4.2. This is the "robust agreement on W at dealing time" that the sibling lane lists as an obligation, and at degree 2f it has the same answer and the same synchrony requirement as the DKG.
- **The split-open step and the Route F record disappear.** There is nothing identity-dependent left to pin after the decision.
- **Release is one message of 31.2 kB** for content identities (Profile Q: two messages, 93.7 kB).
- **The z1 decoder is unchanged**: the key is still short and still satisfies F_id·z̄ = t. The mask grows by about half a bit [negatives-revisited §8.1], which the decoder feels (§7). Option V does not transfer: the multipliers u_j have width about 2^27, so commitment errors would not stay small.
- **Forks stop being linear algebra.** Two identities on one pool have different u, so k forks give k equations z1⁽ᵏ⁾ = p1⁽⁰⁾ + P1·u⁽ᵏ⁾ + c0⁽ᵏ⁾·s in the 1 + d̄ + 1 short unknowns (p1⁽⁰⁾, P1, s). A coalition of 2f can force at most f+1 = 34 forks (open.md B1), fewer than d̄ + 2 = 50. The system stays underdetermined over R by rank 16, and recovering s from it is a lattice problem in dimension 16·d, not a matrix inversion. That is not a proof: the difference equations have no fresh mask, the coefficients are Gaussian rather than uniform, and information-theoretically a handful of forks already determine everything. But it replaces Profile Q's outright loss of S (B1) by a hardness question, and the release budget would count forks.
- **Cost at degree 2f, n = 100** [INFERRED arithmetic, indicative]. A pool carries 49 perturbation pairs: 98 ring-element sharings instead of 3, and 3.1 MB of state per validator per pool instead of 94 kB. There is no packing at a full quorum (§2), so the sibling lane's 60–250 KiB figure, which assumes a packed profile at degree f, does not apply. With extraction dealing at about 10 dealings per output (§2) and seed-derived shares, shares come to about 10 MB and per-dealer syndromes to about 15 MB per validator per pool: roughly ten times Profile Q.
- **Proof.** The obligations of negatives-revisited §8.1 stand (restated game, Hint-MLWE for hints P·u, min-entropy of w_id, the sum-of-dealers trapdoor, agreement on W). At degree 2f the fourth is easier in the leak-only case (the simulator runs every coalition dealer itself) and no harder in the Byzantine case than G3 here.

**Weighing.** C1″ is worth more at 2f than at f+1, because the two things it removes are exactly Profile Q's two extra moving parts for content identities: the second post-decision message, and the fork loss that only matters once f+1 colluders no longer hold S. Its price is an order of magnitude in dealing and a proof nobody has checked. I keep split-open as the worked design because its proof is v2's with one step moved in time, and record C1″ as the first thing to check next (open.md §3).

## 5. Security statements and proof sketches

All statements are [INFERRED]. They are sketches at the level of `v2/theorem.md`, on which they lean; none is machine-checked or reviewed.

### 5.1 Game G-ID-CPA-Q

v2's game G-ID-CPA-R [READ v2 theorem §1] with these changes.
- **Corruption (static).** The adversary names C_a (Byzantine) and C_p (leak-only: the party runs the honest code, and the adversary reads its whole state and every message it receives, at all times). Two cases are claimed: (P) C_a = ∅ and |C_p| ≤ 2f; (A) |C_a| ≤ f and C_p = ∅.
- **Honest post-decision behaviour.** After Decide(h, X), every honest and every leak-only validator sends OpenMsg(h), and RelMsg(h) once it holds 2f+1 verified openings.
- Decide(h, ·) at most once per h. In case (P) nobody is Byzantine in consensus; in case (A) this is Tendermint safety, as in v2.

### 5.2 Theorem S (secrecy)

**Assumptions:** RLWE over the degree-4096 ring at widths σ0 and σ_r; decisional NTRU with Falcon-type secrets; random oracles H_a, H_t, H_id, H_R, H, H_ρ, G_fo; IND-CPA channels; EUF-CMA signatures; a key-committing AEAD. The same list as v2 Theorem 1.

**Conditions:** v2's (C1)–(C5), with one change in (C4): the Hint-RLWE secret is the fresh part of **one** honest DKG dealer, so σ_{s,hon} = σ′_s (not √(f+1)·σ′_s). That forces σ′_s > 4.45; I take σ′_s = 10 (§6).

**Claim.** In case (P) and in case (A), Adv ≤ v2's bound with σ_{s,hon} changed as above, plus ε_F := (Q_H + n)·(n + Q·n)/|K| + Q_H²·2^-256 for the hash and fingerprint layer.

**Steps.** Each names what it rests on.

- **G0.** The real game.
- **G1, signatures and channels.** No forged decision certificate; honest-to-honest share ciphertexts become encryptions of 0. *EUF-CMA; IND-CPA.*
- **G2, the hash layer does not bind the simulator.** Replace every honest leaf (Merkle leaves of dealings and the Route F leaves) by a random string, programmed when the leaf is opened. Abort if the adversary queried the preimage first.
  - The preimage of validator i's Route F leaf contains μ_i. Given 2f shares of the mask and the public fingerprints, μ_i = ψ_i − φ_ρ(u_i, v_i) has the entropy of a K-linear image of (w01, p3), about log|K| = 183 bits.
  - This step is what keeps the design outside Barrier B: the public record of a pool does not determine w01 for the simulator. *Random oracle.*
- **G3, dealing leakage.** For every dealing by a validator outside the coalition, ENP24's Lemma 1, as v2 uses it, splits the secret as x = x_known + x_fresh with x_fresh an independent Gaussian of width σ′_x. The hiding property is stated for at most T − 1 = 2f shares [READ 2024/959 Def. 7 and the SimSecret algorithm; the lemma itself through v2 theorem §2]. *Statistical; condition (C1).*
  - Case (P): at least f+1 DKG dealers and at least one pool dealer are outside the coalition (committee size 2f+1). The coalition's own dealings are honest runs that the simulator executes.
  - Case (A): the 2f+1 honest share-holders determine every corrupt dealer's degree-2f polynomials, so the simulator interpolates them. This is exactly tight: with |C_a| ≤ f there are 2f+1 honest holders, the least that determines a degree-2f polynomial. L20 P0-2 is this step failing in v1 for larger coalitions. *V3S soundness, ENP24 Thm 3.*
- **G4, Shamir simulation from aggregates.** Everything honest validators publish is a degree-2f evaluation determined by an aggregate and the coalition's shares, padded to exactly 2f points: *exact.*
  - b_j and Φ_j of honest dealers [RAN T1c];
  - the fingerprint polynomial Ψ, which is uniform subject to the coalition's own points, because the mask's constant term is uniform;
  - the openings (u_i, v_i), from (w01, p3);
  - the release shares z1_i, from z1.
- **G5, guess id\*; trapdoored identity blocks.** As v2 Hyb3. *NTRU; loss Q_id.*
- **G6, decouple at Open time.** v2's Hyb4 [READ v2 theorem §2; READ 2026/021 Hyb4, l.1380–1412 of the text extraction], run when the first honest OpenMsg for h is due:
  - sample w_fresh uniform, set w = w_known + w_fresh, (c0, c1) = Decomp(t − w);
  - sample p̃0, p1, form z̃0, z̃1 with the honest secret, and (x, p3) ← SamplePre([1 | h_id], T_id, ·);
  - **publish w01 := w − h_id·p3 and p3** through the openings, and z1 through the release shares.
  - The joint distribution of (w, z0, z1, z3) is v2's; (w01, p3) is a function of it. Nothing between OpenMsg and RelMsg depends on the adversary, so sampling everything at the earlier time is the same experiment.
  - Precondition: one identity per pool. *Statistical, 12ε per release; conditions (C2), (C3).*
- **G7, Hint-RLWE on one honest DKG dealer.** The reduction receives (a, b_j\*, hints (c_i, p̃0,i + c_i·s′_j\*, p1,i + c_i·s_j\*)) and samples the other dealers itself. It programs w_fresh,i as in v2 Hyb5. Publishing b_j\* separately is why the secret is one dealer's. *RLWE at σ0 through Hint-RLWE [KLSS23 Thm 1, ENP24 Thm 1, cited from v2]; condition (C4).*
- **G8, challenge.** As v2 Hyb6. *RLWE at σ_r, 4 samples; FO; AEAD.*

In case (A) one more event is excluded before G6: a corrupt validator's opening that verifies but differs from its true share. By R3 below that has probability at most ε_F, so the c0 that honest validators use is Decomp(t − w_true), which the adversary cannot steer.

**What is not claimed.**
- **Mixed coalitions** (f Byzantine plus f leak-only). The simulator sees only f+1 honest shares of a Byzantine dealer's polynomial and cannot interpolate it. In the random-oracle model it can read the dealer's committed leaves from its hash queries, which should close the gap; I have not written that argument. Conjecture.
- **Coalitions with more than f Byzantine members.** For content identities they fork a height and obtain S (§0). Without a fork I found no attack with up to 2f Byzantine members: Route F forces all posted leaves onto one polynomial even when most posters are corrupt, so w stays unique, and a Byzantine dealer's inconsistent sub-shares only add offsets the adversary already knows. No proof.
- Adaptive corruption; QROM.

### 5.3 Theorem R (robustness against Byz(f))

Assume |C_a| ≤ f, n ≥ 3f+1, and that DKG and Prep run with a synchronous complaint window in which every honest validator's broadcasts and complaints are seen (§9). Consensus and post-decision messages are partially synchronous.

- **R1, master key.** b = β − (a·s + s′) for the s, s′ that the honest shares encode.
  - For a qualified dealer, the 2f+1 honest shares define S_j, S′_j, short by V3S soundness with the honest set as checking set [READ 2024/959 Def. 6: "any S of cardinal at least T"].
  - All honest checks passed, so Φ_j agrees with φ_ρ(a·S_j + S′_j) at 2f+1 points, hence everywhere, hence φ_ρ(b_j) = φ_ρ(a·S_j(0) + S′_j(0)). ρ_j is derived after root_j and b_j. *Random oracle: Q_H/|K| per dealer.* [RAN T1a, T1b]
- **R2, pools become Ready.** Honest fingerprints lie on the true Ψ. If the test fails, the dispute removes a corrupt dealer or identifies every validator that posted a wrong fingerprint. Identified parties are excluded for the epoch, so there are at most f disputes per epoch. *None beyond R3's.* [RAN T2d, T2e]
- **R3, openings.** An accepted opening of validator i equals its true share (u_i, v_i).
  - The leaf fixes (u′, v′, μ′) before ρ_π exists. *Collision resistance of H.*
  - The record's ψ_i is the true Ψ(α_i): either all posted fingerprints lie on one polynomial, which then passes through the 2f+1 honest points and is Ψ, or the dispute replaced it.
  - Acceptance means φ_ρ(u′ − u_i, v′ − v_i) = μ_i − μ′, with both sides fixed before ρ_π. For a wrong share this holds with probability 1/|K|. *Random oracle for H_ρ.* [RAN T2c]
  - So all honest parties derive the same (w01, p3, c0), and it is the true one. [RAN T3a]
- **R4, release.** Once the honest RelMsgs are in:
  - steps 1–2 of Comb are exact: the syndrome's row space is the error space for every error matrix with at most m − 2f − 1 wrong rows [L12 §3.1; RAN: the identity z1 = c + z1_P·B is asserted against the truth in every run];
  - the true x is a solution of the lattice instance, of norm about ‖z̄‖;
  - any output that passes KeyValid decrypts correctly, whether or not it is the dealt key. A second valid key would differ from the true one by a short kernel vector of [1 | a] lying in the adversary's error space: *ring-SIS for [1 | a] at norm 2B_z*, for an a derived from commit–reveal seeds;
  - **that the reduction finds it is not proved.** It is tested in §7.
- **R5, attribution.** Publicly verifiable evidence exists against a dealer with a valid complaint, a validator with a wrong fingerprint, and a signer of an OpenMsg that fails verification. **Not** against the sender of a wrong z1 share: L12 §2.1's framing attack applies, and knowing the key does not help, because the alternative polynomial has the same constant term [READ L12 §2.1].

### 5.4 Step-by-step dependence

| Step | Mechanism | Assumption | New relative to v2? |
|---|---|---|---|
| mpk | per-dealer b_j, fingerprint polynomial | ROM; V3S soundness; synchrony | yes |
| dealt secrets hidden from 2f | V3S fragmentary knowledge at T = 2f+1 | statistical | parameter T only |
| w pinned | hash leaf + masked fingerprint; openings | ROM; synchrony at Prep | yes |
| simulator not bound by the record | programmable leaves, uniform Ψ | ROM | yes |
| release simulatable | 2026/021 Hyb4 with dealt perturbation | NTRU, smoothing | timing only |
| master key hidden | Hint-RLWE, one dealer | RLWE | width only |
| challenge | RLWE, FO | RLWE, ROM | no |
| z1 recovered | syndrome + lattice reduction | heuristic; ring-SIS for uniqueness | yes |
| one identity per pool | consensus safety | ≤ f Byzantine; signatures | no (and not needed for slot-bound identities) |

## 6. Parameters and costs at n = 100, f = 33

[RAN `params_2f.py`, which reuses the formulas of `v2/scripts/v2.py`; core-SVP figures are v2's and unchanged, because d, q, σ0 and σ_r are unchanged.]

| Item | v2 (P-R4096) | Profile Q |
|---|---|---|
| sharing degree; reconstruction | 33; 34 | 66; 67 |
| silent coalition that gets S | 34 | 67 |
| d, q, M, β, Q | 4096, 2^61, 2^11, 2^49, 2^40 | same |
| σ′_s, σ_s,deal | 4, 6.3 | 10, 15.8 |
| Hint-RLWE secret width | 23.3 (34 dealers) | 10 (one dealer) |
| σ̃_p; σ_p,deal | 2^38.39; 2^39.05 | 2^38.52; 2^39.18 |
| pool dealers | 34 | 67 |
| key width per coordinate, honest dealers | 2^41.6 | 2^42.2 |
| key width per coordinate, f dealers at slack γ = 8 | 2^47.1 | 2^47.3 |
| decryption noise, worst case; margin under q/4 | 2^57.73; +1.27 bits | 2^57.83; +1.17 bits |
| mpk, ciphertext | 31.3 kB, 74.4 kB | same |

With σ′_s = 4 as in v2 the single-dealer condition is infeasible (it needs > 4.45). [RAN]

**Bytes.**

| | v2 | Profile Q |
|---|---|---|
| Open/Pre message | 31.2 kB (ω) | 62.5 kB (u_i, v_i) |
| Rel message | 62.5 kB (z1, z3) | 31.2 kB (z1) |
| per validator per released identity, sent | 93.7 kB | 93.7 kB |
| pool shares received per validator per pool, explicit | 3.19 MB | 6.28 MB |
| same, seed-derived shares for the free recipients (f in v2, 2f here) | 2.13 MB | 2.13 MB |
| V3S broadcasts received per pool, ENP24 form (a polynomial with 384 Z_q values per coefficient, two proofs per dealer) | 6.8 MB | 26.3 MB |
| same, one combined polynomial per proof (L22 §3.2a) | 0.25 MB | 0.60 MB |
| Route F leaves and fingerprints per pool | — | 5.6 kB |
| Route F dispute path per pool, only when a fingerprint is off | — | 108 kB |
| DKG: per dealer, b_j and its fingerprint polynomial | (vk_i, 31.2 kB) | 32.8 kB |

- The V3S broadcast line is not in v2's size table [READ v2 params §4]; L22 §0 item 3 found the same omission in v1. In ENP24's form it dominates dealing in both profiles, and it grows with the degree. The combined-polynomial form removes it; its soundness has to be re-proved [L22 §3.2a].
- Seed-derived shares favour the higher degree: a degree-2f sharing leaves 2f shares free. So the doubled committee costs nothing in share bytes once seeds are used.
- Extraction dealing would cut pool dealings from 67 to 9–12 per pool at this degree (§2).

**Rounds.** Prep gains two short broadcast steps (leaves, then fingerprints). After the decision: two message delays, as v2.

**Computation.** v2's combiner runs Berlekamp–Welch. Profile Q's combiner interpolates when no wrong share is present, and otherwise runs the lattice step of §7: with the tools here, two to eight minutes per attempt at dimension 214–334, and possibly several attempts with different sample splits. A library built for q-ary lattices should be much faster; I did not measure one. An f-coalition can force that work on every release at no cost to itself.

## 7. The z1 decoder, run at the real shape

`decode_z1.py` builds a valid C1 key over a 61-bit prime q ≡ 1 (mod 8192), shares z1 at degree 66 among 100 validators, replaces 33 shares, and runs §4.6. It asserts the key identity z0′ = T0 − a·z1 and the decoder identity z1 = c + z1_P·B against the truth, accepts only a candidate whose two blocks are both short, and compares it with the true z1. Ring degree 4096 unless the row says 512 (the lattice step does not depend on the ring degree; 512 was used where a d × d elimination or a faster setup was needed). Reduction is PARI/GP `qflll`, or fplll's LLL, optionally followed by fplll BKZ on the reduced basis. [RAN; times are wall-clock on a loaded 12-core laptop, indicative only]

Key widths to keep in mind (§6): 2^42.2 per coordinate with honest dealers; 2^45.4 if f dealers cheat within a V3S slack of γ = 2; 2^47.3 at γ = 8.

"Sampling" is how the decoder picks coordinates: `blind` = half from each block; `live` = half from each block among coordinates whose column is nonzero; `z0only` = all from the z0′ block.

| key width (log2, per coordinate) | wrong-share pattern | d | seed | rank r | samples, sampling | lattice dim | reduction | time | key recovered |
|---|---|---|---|---|---|---|---|---|---|
| 40 | garbage | 512 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 320 s | yes |
| 40 | garbage | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 148 s | yes |
| 40 | frame | 4096 | 1 | 1 | 220 blind | 222 | LLL (PARI) | 22 s | yes |
| 40 | mixed | 4096 | 1 | 18 | 220 blind | 239 | LLL (PARI) | 58 s | yes |
| 40 | sparse | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 78 s | yes |
| 40 | shortdir | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 159 s | yes |
| 40 | halfdead | 512 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 131 s | yes |
| 40 | halfdead | 512 | 1 | 33 | 440 blind | 474 | LLL (PARI) | 902 s | yes |
| 41 | garbage | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 298 s | yes |
| 41.6 | garbage | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 305 s | yes |
| 42.3 | garbage | 512 | 1 | 33 | 300 blind | 334 | LLL (PARI) | 457 s | yes |
| 42.3 | garbage | 4096 | 1 | 33 | 180 blind | 214 | LLL (PARI) | 242 s | yes |
| 42.3 | garbage | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 297 s | yes |
| 42.3 | garbage | 4096 | 2 | 33 | 220 live | 254 | LLL (PARI) | 202 s | yes |
| 42.3 | garbage | 4096 | 2 | 33 | 300 blind | 334 | LLL (PARI) | 479 s | yes |
| 42.3 | garbage | 4096 | 3 | 33 | 220 live | 254 | LLL (PARI) | 206 s | yes |
| 42.3 | rank1 | 4096 | 1 | 1 | 220 blind | 222 | LLL (PARI) | 28 s | yes |
| 42.3 | frame | 4096 | 1 | 1 | 220 blind | 222 | LLL (PARI) | 29 s | yes |
| 42.3 | mixed | 4096 | 1 | 18 | 220 blind | 239 | LLL (PARI) | 104 s | yes |
| 42.3 | sparse | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 113 s | **no** |
| 42.3 | sparse | 4096 | 1 | 33 | 220 live | 254 | LLL (PARI) | 186 s | yes |
| 42.3 | shortdir | 512 | 1 | 33 | 220 z0only | 254 | LLL (PARI) | 282 s | yes |
| 42.3 | shortdir | 4096 | 1 | 33 | 220 blind | 254 | LLL (PARI) | 147 s | **no** |
| 45 | garbage | 512 | 1 | 33 | 140 live | 174 | LLL (PARI) + BKZ-20 (fplll) | 80 s + 314 s | yes |

Runs that ended in a tool failure are not in the table: PARI's LLL overflowed its stack (4–20 GB) on some instances of dimension 254–354, and fplll's BKZ in double precision aborted at dimensions 274 and 334 ("infinite loop in babai"; the installed build has no double-double BKZ). Those say nothing about the decoder. They do say that the combiner needs a lattice library chosen and tested for this shape.

**What the runs show.**

- **Unstructured wrong shares (rank 33).** Plain LLL recovered the key at 2^40, 2^41, 2^41.6 and, in six runs over three seeds, at the honest width 2^42.3, with 180–300 samples.
- **Low-rank patterns are easy**, as the rank predicts: one common direction and the framing attack of L12 §2.1 give rank 1; 16 collinear plus 17 independent give rank 18.
- **Structured error spaces can silence one block of samples**, and at the honest width that defeats naive sampling:
  - `sparse` (errors confined to 33 coordinates): the z1 block's columns are zero outside the pivots, so half of a blind sample is dead. Blind sampling failed at 2^42.3; sampling live coordinates succeeded.
  - `shortdir` (every wrong share is off by a vector with entries in [−2, 2]): the z1 block is dead in effect, because its samples cannot tell z1 from z1 plus a small combination of those vectors, and no column is zero, so liveness does not see it. Blind sampling failed at 2^42.3 and succeeded at 2^40. Taking all samples from the z0′ block succeeded at 2^42.3 (run at d = 512; the same run at d = 4096 ended in tool failures).
  - `halfdead` is the extremal exact case: the whole error space vanishes on 238 of 512 coordinates of z1 and its image under a on 240 of 512 coordinates of z0′; the two sets can total at most d − f − 1. It decoded at 2^40 with 220 and with 440 blind samples.
  - The protection is one fact: a direction cannot be dead in both blocks unless v and a·v are both short, which is a ring-SIS solution for [1 | a]. So one block can be silenced for all directions, or each block for part of the space, but never both for one direction. The decoder should therefore try a small family of splits between the blocks (all z0′, all z1, and a few mixed ones) and keep whichever candidate passes KeyValid, and it should be sized so that the samples from one block suffice. [INFERRED; the split family was run only for the two patterns above]
- **Above the honest width LLL is not enough, and BKZ-20 is.** At 2^45, rank 33, the LLL-reduced basis did not contain the key (its shortest vector had norm 2^54.1 against 2^48.7 for the planted one), and BKZ-20 on that basis found it in 314 s (dimension 174, d = 512). The same at d = 4096 and dimension 334 could not be run: fplll's BKZ aborted in double precision and the installed build has no double-double BKZ. **The worst-case width 2^47.3 was not decoded here**: plain LLL is out of reach by the estimate below, and the one BKZ-40 run (dimension 274, d = 512) aborted in fplll after 191 s with a floating-point precision error.

**Scaling** [INFERRED from the usual primal estimate, calibrated against the rows above; `params_2f.py` §5]. With root-Hermite factor δ the instance is solvable when roughly 61 − 2·(61·r·log2 δ)^{1/2} exceeds log2 of the key width plus 2 to 3. So:
- plain LLL (δ ≈ 1.022) reaches r = 33 at about 2^42 to 2^43, which is where the measurements put it: enough for honest dealers, with no margin;
- BKZ-20 (δ ≈ 1.013) reaches r = 33 at about 2^46 and r ≈ 65 at the honest width;
- the worst case at γ = 8 (2^47.3) needs a block size of roughly 30–40 at dimension about 340;
- no block size reaches r = 666 (n = 2000). Beyond n ≈ 200 the release share has to be verifiable (§8), or the degree lowered (row A5).

**Three knobs that buy margin** [RAN `params_2f.py` §1 for the widths].
- A release budget of Q = 2^30 per epoch (34 years at one release per second) instead of 2^40, at the same q: key width 2^37.3 honest and 2^42.3 in the worst case. Plain LLL then covers the worst case as well as it covers the honest case today.
- A proved V3S slack. γ = 2 puts the worst case at 2^45.4, inside BKZ-20.
- The degree backoff of row A5: at degree 2f − c the lattice rank is at most f − c. c = 13 (privacy 53 of 100) brings 2^47 within plain LLL. [INFERRED from Roth–Vontobel Theorem 2; that decoder is not implemented]

## 8. Option V: publicly verifiable release shares from LWE commitments (sketch)

Purpose: attribution of wrong z1 shares, a linear-time combiner, and any n. Not worked to the level of §4–5.

- **Commitment.** K ∈ R_q^{m×1} uniform from a seed. Com(x; e) := K·x + e for an arbitrary x ∈ R_q and a short e ∈ R^m. Opening x is accepted when ‖C − K·x‖₂ ≤ B_E.
  - *Binding, statistical:* two openings give a nonzero element of K·R_q of norm ≤ 2B_E; none exists when vol(Ball_{md}(2B_E)) ≪ q^{(m−1)d}. Per-coordinate error up to 2^27.3 (m = 2), 2^37.5 (m = 3), 2^42.6 (m = 4). [RAN `params_2f.py` §4]
  - *Hiding:* eliminating x gives m − 1 RLWE samples in normal form with secret e_1. *RLWE.*
  - *Homomorphic for short multipliers:* Com(x; e) + c0·Com(y; e′) = Com(x + c0·y; e + c0·e′).
- **Use.** Validator i posts C_p,i = Com([p1]_i) per pool and C_s,i = Com([s]_i). A release share is accepted when ‖C_p,i + c0·C_s,i − K·z1_i‖₂ ≤ B_E. The verifier computes the error itself; the validator sends nothing extra.
- **What the verifier learns** is e_p,i + c0·e_s,i, a hint on the commitment randomness. Either C_s,i is long-term and e_p floods Q hints (width about 2^36.5 for Q = 2^36, so m ≥ 3), or [s]_i is re-committed per pool with a small error and e_p covers one hint (about 2^21). *Hint-RLWE, one more instance per validator.*
- **Link to the dealing.** The committed value must be the validator's true share. A masked opening does it without zero-knowledge proofs: a jointly dealt uniform mask share [m]_i, a commitment C_m,i, a short public challenge γ after all commitments, and the opening y_i := [m]_i + γ·[p1]_i. Everyone checks ‖C_m,i + γ·C_p,i − K·y_i‖ and that the y_i lie on one polynomial of degree 2f, with the dealer-anchored dispute of §4.3 otherwise. This is Route F with the hash replaced by a commitment that follows the combination.
  - The challenge must be short, so soundness per attempt is at best about 1/q for a ternary γ and 1/(2d) for a monomial; a failed attempt identifies the cheater, and a successful one only sends that pool back to §4.6 with rank 1.
- **Size** [INFERRED arithmetic, indicative]: about 115 kB per validator per pool with a long-term C_s (m = 3, monomial challenge, Q = 2^34), about 245 kB with per-pool re-commitment (m = 3, ternary challenge). All of it at dealing time. At n = 100 that is 11–25 MB received per validator per pool, 5–12 times the seeded share bytes.
- **It does not pin ω.** h_id is not short. That is why A1 is needed in any case.

## 9. Timing assumptions, stated plainly

- **DKG:** synchronous, as v2 and ENP24.
- **Prep:** a synchronous complaint window, and every honest validator's leaf and fingerprint recorded before the pool is used. This is stronger than v2, whose pools can be qualified by 2f+1 acknowledgements. If an honest validator's leaf is missing from the record, its share is an erasure, and f withholding validators can then block that pool. Pools are prepared W heights ahead, so this is a requirement on the chain's liveness and censorship resistance over W blocks.
- **Open and Rel:** partial synchrony, after local decision, as v2.

## 10. What would have to be implemented

Relative to the v2 implementation in progress:

1. Degree 2f in `shamir`, committee size 2f+1, qualification by complaint window only.
2. DKG: seeds before dealing; H(b_j), b_j and the fingerprint polynomial per dealer; the receiver's point check; drop the vk_i broadcast and the P_B decoder. σ_s,deal = 16.
3. Prep: mask sharing over K in the dealing leaves; Route F leaves, challenge, fingerprints, low-degree test; the dispute path (dealer fingerprint polynomials, Merkle-leaf complaints, removal and repetition); an exclusion list for identified parties.
4. OpenMsg with verification against the pool record; interpolation of (w01, p3); remove ω and the W-certificate.
5. RelMsg carrying z1 only.
6. Comb: syndrome over Z_q, reduced row space, coordinate sampling with a family of splits between the two blocks, the embedding lattice, LLL plus BKZ at block size 20–40 in dimension up to about 350 with more than double precision (PARI's LLL and the stock fplll build were not adequate here, §7), the KeyValid loop, and gossip of a found key.
7. Optional: slot-bound mode (§4.8); extraction dealing; combined-polynomial V3S.
8. Tests: the checks of `protocol_toy.py` (T1–T4) and the patterns of `decode_z1.py` as test vectors, including a worst-case-width vector that needs BKZ.
9. Before any of it: the restated theorem (§5) reviewed cold, and the parameter rerun that v2 params §6 already asks for, with σ′_s = 10.

## 11. What I read, ran, and did not

- **Read in full for this lane:** `v2/spec.md`, `v2/theorem.md`, `v2/params.md`; L12 report; L20 audit; L1 attack; L19 §0–§3; L22 §0, §3.1–3.3, §3.7–3.9, §4, §5.3.
- **Read for the coordinator's two mid-task notes:** L22 (sections above); the negatives-revisited report §6, §8.1, §9; Ringtail 2024/1113 §3.2 (the technical overview, not Appendix A).
- **Read in part:** ENP24 2024/959 (§1.3 methodology, Def. 5–7, Algorithms 1–6, the soundness sketch); 2022/1389 (abstract, §2.1–2.3, Figure 1); 2019/1015 (abstract, §3 opening and Fig. 1); 2026/021 (Hyb3–Hyb5 text); 2025/1946 (abstract, the thresholds in its algorithms); Roth–Vontobel arXiv 1302.1931 (§I-B, Theorem 2, the start of the decoder).
- **From abstracts or search snippets only:** LaTSEC (arXiv 2611.30063); 2409.18488 (Metzner–Kapturowski-type decoding).
- **Not read:** KLSS23 and 2026/1585 beyond what v2 cites; ENP24's proofs; Haslach–Vinck; any BKZ simulator. 2026/021's lemmas are cited through v2.
- **Ran:** `protocol_toy.py` (algebra and public checks at n = 10); `decode_z1.py` (§7; `results_table.py` collects its outputs); `params_2f.py` (§6). I installed the Homebrew bottle `fplll` 5.5.0 for the BKZ rows.
- **Not run:** the lattice estimator (no sage; v2's caveat stands); Route F end to end at full size; Option V; C1″; the slot-bound mode beyond the fork check; the rank-aware decoder of row A5; the decoder with a split family chosen automatically; anything at n > 100.
- **Searches:** three Kagi queries (high-threshold lattice VSS; interleaved Reed–Solomon decoding with side information; robust threshold lattice signatures with verifiable shares). Results in `search/`.
