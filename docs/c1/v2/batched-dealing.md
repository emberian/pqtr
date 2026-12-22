# One challenge per pool: does the dealing proof survive batching across dealers?

2026-12-22. Tags: [READ] source read for this note; [RAN] measured or computed here; [INFERRED] our reasoning, not checked by a proof assistant or a second reader.

## 0. Answer

- **One random combination of the pool's dealings, with one projection check for the pool: no.** The norm test is not linear. A combination with coefficients in Z_q is not short, so its norm says nothing; a plain sum proves a bound on the sum only, two dealers can hide large values that cancel, and the bound is lost when either is disqualified afterwards. Nobody can be blamed for a failed combination. (§2)
- **One challenge matrix for the pool, with every dealer's own projection polynomial and its own norm test: sound, by the same lemma.** The matrix has to be fixed after every dealer's commitment. Then the per-party consistency checks (which are linear) can be combined across dealers; the norm tests (384 squares per dealer) stay separate and cost nothing. (§3)
- **It is not implemented, because at n = 2000 it is the smaller of two savings and the dearer one.** After the kernels and the batched expansion of this change, a validator spends 10.9 ms on one Prep dealing at n = 2000, of which 1.9 ms depend on the challenge (§4). A shared matrix removes about 1.8 ms: 17% of a pool's CPU time (about 60% at n = 100, of 0.2 CPU-seconds). It costs a round in Prep, and either a beacon that nobody can predict or bias (the proof is void against a dealer who knows the matrix) or, with the challenge hashed from the set of commitments, 10 bits of soundness at n = 2000, which puts the proven slack above the two budgets the parameters were derived with (§3.3). The estimate "52 to 1–2 CPU-seconds per pool" took the projection check for the whole cost of a dealing, at the loaded-machine figure for the old code.
- **What a pool costs now is reading the proofs.** 8.1 of the 10.9 ms are Keccak-256 over the header (two proofs of 384 polynomials of degree f: 4.1 MB). Shrinking the proof is the first protocol-level saving: lane report L22 §3.2(a) proposed one combined polynomial per proof, for the bytes; §5 gives the form that keeps the norm test, a soundness argument for it, and what it removes (an estimated 10.9 to 2.5 ms per dealing, 5.3 GB to 63 MB of headers per pool). It needs no shared challenge, no beacon and no extra round, and blame does not change. It changes the header format and the theorem, so it is a decision, not part of this change. With small proofs a shared matrix would be worth more: about 2.5 to 0.7 ms per dealing, which is where "1–2 CPU-seconds per pool" is reached (§5).

## 1. What the proof rests on

The dealing proof is ENP24's V3S (ePrint 2024/959, Algorithms 1–2). A dealer shares a short x and a blinding y at degree f, commits to every party's pair of shares in a Merkle tree with root h, derives R = H_R(session, block, dealer, h), and publishes v(X) = R·x(X) + y(X). Party i accepts when its leaf is in the tree, R·[x]_i + [y]_i = v(α_i), and ‖v(0)‖₂ ≤ B′.

- **Large-norm detection** [READ 2024/959 Lemma 2, p. 30]: for a *fixed* s with ‖s‖₂ ≥ b, b ≤ q/(82n), and a *fixed* y, Pr_R[‖R·s + y mod q‖₂ < ½·b·√26] < 2⁻¹²⁸ (256 rows). The probability is over R alone.
- **The sharper form** [READ 2026/1920 Lemma 4.1 and its proof, pp. 23–25]: with α, β the lower and upper χ² constants at 2λ + 1 bits and B ≤ q/(4·√(αβM)), for all y and all x with ‖x‖₂ ≥ B, Pr_R[‖y + R·x mod q‖₂ < ½·√(2α)·B] ≤ 2^-λ. The proof squares the probability with two independent matrices and bounds ‖(R₁ − R₂)·x‖, which is why y may be anything; it is still one fixed pair (x, y) and a matrix drawn afterwards. `v3s::proven_slack` at commit `b886610` is this statement solved for the accepted norm: 2B′/√(2α), in units of the honest norm [READ `crates/pqtr-c1/src/v3s.rs` at that commit]. The proof lane is replacing it by a detection lemma of its own with other constants; §3.3 would then be recomputed with them. The arguments below use only that the lemma is about one committed pair and a matrix drawn afterwards, with a failure probability that the slack depends on.
- **Separation** [READ 2024/959 Lemma 3]: for fixed (s, y) ≠ (s′, y′), Pr_R[R·s + y = R·s′ + y′ mod q] ≤ 2⁻²⁵⁶.
- **How the soundness proof uses them** [READ 2024/959 Theorem 3 and Appendix A, Hybrids 2–3]: the random oracle answers H_R(h) only after the shares under h are fixed (they are extracted from the oracle queries that built the tree), so R is independent of them. If the shares of an accepting set S are inconsistent, the published polynomial would have to send two different secrets to one value (separation, p₁); if they are consistent with a large x, v(0) = R·x + y is large (detection, p₂). A dealer may retry with another root, so the bound is Q_H²/2^(2κ−1) + Q_H·(p₁ + p₂).

Three things follow, and the rest of this note uses only them:

1. The lemmas speak about one committed pair (x, y) and a matrix drawn after it. Nothing in them needs the matrix to be the dealer's own.
2. The norm statement is about v(0) of one dealer. It is a statement about a Euclidean norm, not an equation over Z_q.
3. The consistency statement (the shares lie on one polynomial and v(0) is its projection) is a set of linear equations over Z_q.

## 2. One combination for the pool: where it fails

Take the pool's dealers j ∈ D with secrets x_j, and one check on a combination Σ c_j·(dealing j) in place of a check per dealing.

- **Coefficients c_j uniform in Z_q.** Σ c_j·x_j is uniform-looking modulo q whatever the x_j are. Its projection has norm about q·√(rows/12). The norm test accepts nothing, or (with a bound that large) everything.
- **c_j = 1: the plain sum.** With one matrix R for the pool, V = Σ v_j satisfies V(0) = R·(Σ x_j) + Σ y_j, and the lemma bounds ‖Σ_{j∈D} x_j‖. Two corrupt dealers deal x_A = L and x_B = −L + (short), with L as large as they like. The sum passes. The pool's mask is the sum over the *qualified* set, which the complaint rounds fix later: B then withholds one envelope, is disqualified, and the pool holds L. Checking the sum again after the qualified set is final does not help either, because a failed sum names no dealer: every v_j(0) can pass its own bound while the sum of f aligned ones fails the bound for the sum, and then there is a bad pool and nobody to exclude. (A bound on the sum would be worth having: the noise budget charges f·γ honest norms for f corrupt dealers [READ params.md §1 item 5], and the sum is what decryption sees. It is an acceptance rule for pools, not a replacement for the test per dealer, and it does not need a shared challenge to state. Not pursued here.)
- **Small random c_j (signs).** One combination with random signs cancels x_A against x_B with probability 1/2. To push that to 2⁻¹²⁸ takes 128 or more combinations, each with its own projection, and still gives no blame.

So the norm test has to stay per dealer. It is also free: v_j(0) is public, and the test is 384 squarings. What costs time is the consistency check, and that part is linear.

## 3. The form that is sound: one matrix, per-dealer openings

### 3.1 Protocol

1. **Commit.** Every dealer j publishes its roots h_j (one per block) and the envelope root, signed, and sends the envelopes.
2. **Challenge.** When the set of commitments of the session is final (a decided block lists them, as the pool record is fixed today), R = H_R(session, block, ρ) with ρ either (i) the hash of that list, or (ii) a beacon output produced after the list is final.
3. **Respond.** Every dealer publishes v_j(X) = R·x_j(X) + y_j(X), signed.
4. **Check, per party i.**
   - Per dealer: ‖v_j(0)‖₂ ≤ B′, and the leaf of ([x_j]_i, [y_j]_i) is under h_j. Unchanged.
   - Once for the pool: for coefficients c_j ∈ Z_q that the party draws itself after it holds every opening and every v_j, R·(Σ_j c_j·[x_j]_i) + Σ_j c_j·[y_j]_i = Σ_j c_j·v_j(α_i). If some dealer's equation R·[x_j]_i + [y_j]_i = v_j(α_i) fails, the combination fails except with probability 1/q per draw; three independent draws give q⁻³ < 2⁻¹⁸⁰ (the coefficients are the party's own secret coins, so nobody can grind them).
   - If a combination fails, the party runs today's check for each dealer and complains about the ones that fail.

### 3.2 Soundness [INFERRED]

For each dealer, (x_j, y_j) is fixed by h_j before R exists, so Lemma 4.1 and the separation lemma apply to that dealer with the shared R exactly as they do with its own. Whether two dealers' failure events are correlated does not matter; they are added.

- With ρ the hash of the commitment list (i): a corrupt dealer can change its own root and so redraw R, as today, but each redraw tests all of the up to f corrupt dealers of the session at once. The bound becomes Q_H²/2^(2κ−1) + Q_H·f·(p₁ + p₂) in place of Q_H·(p₁ + p₂): log₂ f bits are lost (9.4 at f = 666).
- With a beacon (ii): there is no redraw. The bound is f·(p₁ + p₂) per pool, so (pools)·f·(p₁ + p₂) over the life of a key, if ρ cannot be predicted before the last commitment and cannot be biased. Every bit of bias a party has over ρ is a bit off this bound. A dealer that *knows* R before it commits breaks the proof outright: any large integer vector in the kernel of R (dimension M − 384) projects to y alone. Per-dealer Fiat–Shamir has no such assumption.
- An honest dealer can no longer resample y when its own proof fails the norm test (ENP24 Alg. 7 line 5; `dealing::deal` does this today), because y is committed before R. In the χ² model the honest failure probability at B′ = 1.6 times the root-mean-square norm is 2^-177.5 per dealer and challenge [RAN, χ² survival function with 384 degrees of freedom at 2.56·384]: about 2^-167 per pool of 1333 and 2^-131 over 2³⁶ pools. Redrawing R does not raise it in form (i): the adversary cannot tell which matrix an honest dealer fails under, since x_j and y_j are hidden from it until the response. A dealer that does fail is excluded without evidence and not blamed.

### 3.3 What it does to the slack [RAN, the formula of `v3s::proven_slack` at `b886610` with exact χ² quantiles; the first and fifth rows reproduce the crate's figures]

| failure per dealer and challenge | where it comes from | slack, M = 8192 (p0, p1) | slack, M = 4096 (p3) |
|---|---|---|---|
| 2⁻¹²⁸ | one challenge, no retries | 15.64 | 17.17 |
| 2⁻¹³⁸ | beacon, per pool, f = 666 | 16.33 | 17.93 |
| 2⁻¹⁶⁴ | | 18.23 | 20.01 |
| 2⁻¹⁷⁴ | beacon, 2³⁶ pools, f = 666 | 18.99 | 20.86 |
| 2⁻¹⁹² | today: own challenge, 2⁶⁴ hash queries | 20.43 | 22.44 |
| 2⁻²⁰² | hash of the commitment list, 2⁶⁴ queries, f = 666 | 21.27 | 23.35 |

At `b886610`, `C1Params::gamma_dec` is 20.6 and `gamma_key` is 23. Form (i) at n = 2000 is above both (21.27 and 23.35), so it needs wider budgets or more rows. Form (ii) is inside them and would give back 7% of the slack, under the beacon assumption.

The proof lane's uncommitted tree of the same day sets both budgets to the slack its detection lemma proves at 2⁻¹⁹² (12.6) [READ its message; its constants are tabulated at 2⁻¹²⁸ and 2⁻¹⁹² only]. The table is not recomputed for that lemma. The comparison keeps its direction whatever the constants: a budget set at the slack for 2⁻¹⁹² is exceeded by form (i), which needs the slack for 2⁻²⁰², and form (ii) needs less.

### 3.4 Blame

- The combined check produces no evidence. A party that sees it fail falls back to the per-dealer check and signs today's `Open` complaint against each dealer that fails. A corrupt dealer can force every validator onto the slow path for a pool at the price of being disqualified with evidence in that pool.
- The judge of an `Open` complaint recomputes one dealer's check under the shared R. The evidence is no longer the header and the complaint alone: it also needs the session's commitment list (and, with a beacon, the beacon output), which are on chain.
- A dealer that commits and does not respond is excluded without evidence, like a dealer with an unanswered complaint today.
- The norm test is per dealer and public, as today.

### 3.5 Rounds and timing

Prep gains a round: the response cannot be in the same message as the commitment. The session then has two deadlines that the network can stretch (commitments final, responses final) before the complaint rounds; A7 and A8 of IMPLEMENTATION_NOTES (release under partial synchrony) get one more case each. With a beacon, Prep also waits for it.

### 3.6 What theorem.md would need

- In ε_sound (Theorem 1 hybrids and Theorem 3): Q_R·f·(p₁ + p₂) for form (i), or an explicit assumption on the beacon (unpredictable until the commitment list is final, at most b bits of bias) and 2^b·f·(p₁ + p₂) per pool for form (ii); plus q⁻³ per party and pool for the combined consistency check; plus the honest-exclusion term of §3.2.
- Lemma S (the transcript opens no honest share) is unchanged: an honest dealer's v_j is blinded by its own y_j whatever matrix is used, and ENP24's simulator does not use where R came from.
- Lemma P and the statements about Prep timing: the new round, and the rule for a dealer that commits and does not respond.
- The modulus condition of the projection lemma (IMPLEMENTATION_NOTES §2.1) is as open as before.

## 4. What exactly is saved

One validator, one Prep dealing at n = 2000 (P-R4096-N2000, degree 666), on a quiet x86 core after this change, with the header hashed and its signature verified as for a message from the network:

| Part | Time | How known | With one matrix per pool |
|---|---:|---|---|
| Keccak-256 of the header (4.1 MB) and its signature | 8.14 ms | [RAN] | same |
| the two challenge matrices, four dealings side by side | 1.35 ms | [RAN] 2.85 ms one at a time, less the 1.50 ms by which a dealing costs less in a pool than alone | once per pool |
| projections R·[x]_i of the two shares | about 0.5 ms | kernel benchmarks, docs/perf/PROFILE.md | three per pool, plus the combination (about 0.04 ms per dealing) |
| the 768 projection polynomials at the party's point | about 0.4 ms | kernel benchmarks | same: every coefficient of every v_j is still read once |
| norm and range of the proofs, envelope commitment, decryption, unpacking, share leaves | about 0.5 ms | the remainder | same |
| **one dealing** | **10.9 ms** | [RAN] 14.54 s for the pool | about 9.1 ms |
| a pool of 1333 | 14.5 CPU-s | [RAN] the whole pool, one thread, twice | about 12.1 CPU-s |

[RAN `pqtr-prof c1-prep-pool --n 2000 --params n2000 --threads 1` (all 1333 dealings of a pool, each from its own dealer), `c1-prep-receive` and `c1-challenge`, each alone on an isolated core at 4.0 GHz.]

At n = 100 (P-R4096, degree 33) the header is 0.2 MB: 2.91 ms per dealing [RAN], of which 0.51 ms header, about 1.25 ms expansion, about 0.5 ms projections. A shared matrix would leave about 1.2 ms, and a pool of 67 would cost 0.08 CPU-seconds in place of 0.19.

So at n = 2000 a shared matrix saves about 17% of a pool's CPU time, and at n = 100 about 60% of a fifth of a second.

## 5. What would save more: fewer polynomials in the proof

Lane report L22 §3.2(a) proposed broadcasting the projection values at 0 and one combined polynomial per proof (with two or three challenges), for the bytes, and left the soundness to be re-proved [READ that section]. The measurement in §4 says the same change is the CPU saving. The form, with the norm test kept:

- The dealer publishes h, then v₀ = R·x(0) + y(0) ∈ Z_q^384 with R = H_R(…, h) as today, then for D = H_D(…, h, v₀) ∈ Z_q^{4×384} the four polynomials u_c(X) = D_c·(R·x(X) + y(X)) of degree f (their constant terms are D_c·v₀ and need not be sent).
- Party i checks its leaf, computes w_i = R·[x]_i + [y]_i as today, and checks D_c·w_i = u_c(α_i) for the four c. Everyone checks ‖v₀‖₂ ≤ B′.

**Why it is sound, for a set S fixed in advance** [INFERRED; this is the argument to audit]. ENP24's game has the adversary name S before it deals [READ 2024/959 Fig. 2 line 2]. In the protocol S is the set of honest parties: a dealer stays qualified only if every honest party accepts its share, as long as every complaint and answer arrives before the session closes. Fix the oracle query that returned R; the shares under h are fixed, and so is w_i for every i in S. Fix the query that returned D; v₀ is fixed. Let Ĉ be the Reed–Solomon code of polynomials of degree ≤ f evaluated at 0 and at α_i, i ∈ S; it is a proper subspace because |S| ≥ f + 1. If for some row r the vector (v₀[r]; w_i[r])_{i∈S} is not in Ĉ, then a uniform combination of the rows is in Ĉ with probability at most 1/q, and all four are with probability q⁻⁴ < 2⁻²⁴⁰; the parties' checks say exactly that the four combinations are the codewords of u_c. Otherwise there is a vector polynomial P of degree ≤ f with P(α_i) = w_i on S and P(0) = v₀, which is what the published v(X) asserts today, and ENP24's Hybrid 3 goes through unchanged: separation if the shares are inconsistent, detection if they are consistent with a large x. The bound gains Q_H·q⁻⁴ (2⁻¹⁷⁶ at 2⁶⁴ queries; three combinations would give 2⁻¹¹⁹, which is not enough). Secrecy: everything published is a public linear function of what is published today, so today's simulator, followed by D, simulates it.

**Where the argument stops.** When an honest validator can be left without a share at the close (IMPLEMENTATION_NOTES A7), the accepting set is chosen by the adversary after D, and "a combination is a codeword on S" has to imply "every row is" for all large S at once. A union over the sets is far too many; this is the correlated-agreement question for interleaved Reed–Solomon codes (Ligero, and the proximity-gap results after it), which gives such a statement when fewer than half the code's distance of the honest parties are left out. Not read for this note, and the constants are not worked out. ENP24's separation step has the same dependence on a fixed S today, so this is one more place where A7 matters, not a new kind of gap.

**What it removes** [INFERRED from the measured parts of §4]: on the wire the header falls from 3.97 MB to 47 kB at n = 2000 (2 × (384 + 4 × 666) elements of 62 bits), so hashing it and checking its signature from 8.1 ms to about 0.2 ms; the evaluation of 768 polynomials at the party's point (0.4 ms) becomes that of 8; a dealing check goes from 10.9 ms to about 2.5 ms and a pool from 14.5 to about 3.3 CPU-seconds. Header traffic per validator and pool falls from 5.3 GB to 63 MB (the envelopes, 137 MB, stay). The dealer no longer projects every coefficient vector (about 0.25 of its 1.86 s, from the accumulator benchmark); it computes D·R once and four dense inner products per coefficient. No shared challenge, no beacon, no new round; an `Open` complaint is judged as today with the four combinations in place of 384 rows.

With proofs this small, the shared matrix of §3 would remove most of what is left: 1.35 + 0.5 ms of the 2.5, so about 0.7 ms per dealing and 0.9 CPU-seconds per pool. That is the order in which the two changes pay: the proof first, and the shared matrix only if the round and the beacon are acceptable then.

**What it changes**: the header format, spec §4 step 2 and §5 step 2, the wire sizes in params.md §4, ε_sound in theorem.md (one more term), the tests that tamper with proof coefficients, and two of the mutations. It deserves its own lane and an audit of the argument above.

If the proof stays as it is, the 8 ms of hashing can be cut with no protocol change by hashing four headers side by side (a Keccak-256 entry beside the batched SHAKE256 in `pqtr_core::shake_lanes`, which docs/perf/ROUND2.md lists for the Merkle trees; SHAKE256 gains 2.8 times that way on this machine). Not done here: the vector code that crate uses takes inputs of under one block.

## 6. Not read, not done

- Not read: [Ngu22] (the source of ENP24 Lemma 2) and LNP22 Lemma 2.9; 2026/2898 (the dimension-free projection theorem the prior-constructs review cites); ENP24's fragmentary-knowledge proof beyond the simulators of Algorithms 5–6.
- The slack figures use the χ² model of the projection, as `proven_slack` does; the report's §5 items 1–2 (modulus condition, the model) apply to every row of §3.3.
- No code for §3 or §5. Nothing in the crate depends on this note.
