# C1 at t = 2f+1 — what blocks, and what remains open

Companion to `design.md` (Profile Q). Tags as there: [READ], [RAN], [INFERRED]. Section numbers without a file name refer to `design.md`.

## 1. What blocks shipping Profile Q as "secure against 2f colluders, release guaranteed against f"

In order of weight.

### B1. Forks: for content identities the loud threshold stays at f+1

- Two releases on one pool give z1 − z1′ = (c0 − c0′)·s, and c0 − c0′ is invertible with overwhelming probability, so the master secret falls. [RAN `protocol_toy.py` T4a; v1 Attack 3, READ through L20 P0-2]
- A coalition of c ≥ f+1 validators that equivocates in consensus can make two honest groups decide different blocks at one height. Each honest validator still releases once, but the two groups release different identities on the same pool. The coalition needs 2f+1−c honest shares on each branch; that is feasible exactly when c ≥ f+1. [INFERRED]
- So the honest statement is: **silent** (leak-only) coalitions need 2f+1 members; **loud** coalitions (provable equivocation, two decision certificates) need f+1, and what they get is the epoch's master key, not one slot.
- v2 loses the master key to f+1 silent colluders, so Profile Q is strictly better. But a per-slot scheme (the ML-KEM lane, L12) loses only the forked slot under the same attack. C1's amplification from "one slot" to "the epoch key" is specific to C1.
- Ways out, none complete:
  - **Slot-bound identities** (§4.8): the fork releases identical shares. Complete, for the identities it covers. [RAN T4b]
  - **C1″** (design.md §4.9): 1 + 48 perturbations per pool combined by a random-oracle Gaussian vector. At most f+1 = 34 forks can be forced, which leaves the fork equations underdetermined by rank 16 over R. No proof, about ten times the dealing, but it is the only proposal whose fork tolerance exceeds the number of forks a 2f coalition can force.
  - **K = 2 perturbations per pool with a full-width identity-dependent combination.** No proof; the 8-bit version is broken, and even a full-width one has embeddings near zero [L20 P1-4]. The number of forks a coalition of c can force on one pool is ⌊(n − c)/(2f+1−c)⌋: 2 at c = f+1, f+1 at c = 2f. So K = 2 would cover c ≤ 1.5f only. [INFERRED]
  - **Bound the damage:** epoch re-keying, and the rule that validators stop releasing under an mpk once two decision certificates for one height exist [L22 §3.8]. With rank 1 one forked pool is already the whole key, so this bounds nothing within the epoch.

### B2. The release share z1: guaranteed by lattice reduction, not by a theorem; no attribution

- Correctness of the decoder up to the lattice step is exact. That the reduction finds the key is an empirical statement. [RAN `decode_z1.py`, §7]
- Measured [RAN, design.md §7]: at the honest key width (2^42.2) plain LLL recovers the key from 33 unstructured wrong shares and is at its limit; at 2^45 LLL fails and BKZ-20 succeeds. **Not measured:** the worst-case width 2^47.3 (f malicious dealers at the γ = 8 V3S slack), which by estimate needs a block size of 30–40 at dimension about 340. The tools I had (PARI's LLL, fplll's BKZ in double precision) failed for memory or precision on several instances of that size; that is a tooling result, but it means nobody has yet seen this decoder work at the worst case.
- The slack γ for 384 projections has not been derived [v2 params §5 item 2]; a provable γ near 2 would bring the worst case to 2^45.4, where BKZ-20 was seen to work.
- **Structured error spaces halve the decoder's information.** The decoder samples coordinates from two blocks, z1 and z0′ = T0 − a·z1. The adversary can make one block useless for every direction of its error space: errors confined to f coordinates make the z1 block exactly dead; errors that are small-integer vectors make it dead in effect, because the z1 samples cannot tell z1 from z1 plus a small combination of them. Both defeated half-and-half sampling at the honest key width [RAN `decode_z1.py` sparse, shortdir, 2^42.3, 110 + 110 samples]. A direction cannot be dead in both blocks without a short kernel vector of [1 | a], so sampling from the right block, or trying a few splits and keeping whichever passes KeyValid, restores the decoder (§7). The decoder has to be sized on the assumption that half of what it samples is dead.
- **Knobs that widen the margin** [RAN `params_2f.py` §1]: a release budget of Q = 2^30 per epoch instead of 2^40 lowers the key width by 5 bits at the same q (2^37.3 honest, 2^42.3 worst case); a V3S slack of γ = 2 lowers the worst case to 2^45.4; the degree backoff of row A5; BKZ.
- **Griefing.** f validators can send wrong z1 shares on every release. Each release then costs every combiner a lattice reduction (minutes with the tools I had; unmeasured with a proper library), and nobody can be blamed: the framing attack of L12 §2.1 survives knowledge of the key. In v2 the same behaviour costs a Berlekamp–Welch run and yields signed evidence.
- **Scale.** The lattice rank is up to f. With BKZ-20 the instance is within reach to about r ≈ 65 at the honest width [INFERRED, §7], so n ≈ 200. Not n = 2000.
- Remedies: Option V (§8), 115–245 kB per validator per pool; or the degree backoff of row A5, which trades c validators of privacy for c fewer lattice dimensions.

### B3. Prep needs more synchrony than v2's

- At degree 2f a pool is usable only if every honest validator holds a valid sub-share from every qualified dealer and has its leaf and fingerprint in the pool record. v2's "2f+1 acknowledgements" route is unavailable (§1, §9).
- If the chain censors or delays one honest validator's leaf for the whole Prep window, f withholding validators can block that pool's release. Nothing is leaked.
- Not designed: reassigning a height to a later pool when its pool is not usable; a late complaint by an honest validator who never received a sub-share.

### B4. Proof gaps

Everything in §5 is a sketch. The steps I am least sure of:

1. **G6, opening (w01, p3) before the key.** The argument is that both are functions of what v2's simulator already outputs and that nothing adversarial happens between the two messages. It should be written out against 2026/021's Hyb4 with the conditioning made explicit. I read Hyb4's text, not Lemmas 3–5.
2. **G2, programming the leaves.** The Route F leaf has enough entropy through μ_i. The V3S Merkle leaves contain per-leaf randomness r_i in ENP24 [READ Algorithm 1]; I assumed the mask sub-shares can ride in those leaves without changing ENP24's simulator.
3. **Route F with a Fiat–Shamir challenge over all leaves of a pool.** The last poster can grind its own leaf. With |K| = 2^183 the bound (hash queries)/|K| is comfortable, but the reduction (extract committed values from the oracle, then argue about the syndrome of the committed values) is asserted, not written.
4. **Mask reuse across dispute repetitions.** If a pool's Route F is repeated with a new challenge and the same mask sharing, the two fingerprint polynomials differ by a known functional of (w01, p3): a leak, and a partial binding of w01 before the identity is known. **Each repetition needs a fresh mask.** Dealers should deal a few mask sharings per pool (24 B each) and the pool should be discarded when they run out. `design.md` §4.3 says "repeat"; read it with this rule. [INFERRED]
5. **(C4) with one dealer.** The Hint-RLWE secret is the post-V3S fresh part of one dealer (σ′_s = 10). The interplay of ENP24's leakage decomposition with the per-dealer public b_j is the same as in v2 for the aggregate, but I did not re-derive it.
6. **Mixed coalitions and more than f Byzantine members without a fork** (§5.2, "not claimed").
   - Related: ENP24 states its V3S framework for T < N/2 and its DKG for T ≤ N/3 [READ 2024/959 §1.3; L20 P0-1]. Profile Q runs V3S at T = 2f+1 > N/2, using hiding (≤ T−1 shares) and soundness (≥ T honest checkers) in separate cases. ENP24's proofs have to be reread for a hidden use of T < N/2.
7. **R4's uniqueness** uses ring-SIS on [1 | a] with two blocks, a slightly different instance from v2's MSIS on [1 | a | b − β]. A valid second key would still decrypt, so this matters only for the statement, not for the function.
8. **Slot-bound mode** (§4.8) is a paragraph, not a specification. Its z1 dispute path needs every DKG dealer to open a masked fingerprint polynomial per disputed pool, and a refusing dealer cannot be removed from the key.

### B5. What 2f gives up

At degree f one multiplication of shared values is free, and L22 §5.3 would spend it on keys whose distribution does not depend on S (no release budget, ciphertexts of a few kB). At degree 2f that multiplication does not exist information-theoretically, and a 2f-private one needs oblivious-transfer machinery [L12 §4.3, a sketch]. Choosing Profile Q for the C1 line closes that door unless the two can be combined. This is a decision for ember, not a defect of the design.

## 2. Open problems

1. **Attribution for z1 at degree 2f without commitments that follow the combination.** After the release everything about the pool is public except p0, p1 and s separately. Is there a post-hoc, dealer-anchored check (fingerprint polynomials of P1_j and of c0·S_j under a challenge drawn after the shares are fixed, with masks that cancel) that identifies wrong shares without leaking a functional of S per dispute, and that survives non-responding dealers?
2. **A decoding theorem for syndrome-plus-lattice.** For which error spaces V can the adversary make the sampled instance hard? I used the fact that V and a·V cannot both vanish on more than d − r − 1 coordinates in total, and tested the extremal case. A bound on the reduction's success for adversarial V is missing. L12 open problem 3 is the same question for ML-KEM.
3. **The rank-aware decoder (row A5).** Implement Roth–Vontobel-style decoding for the high-rank case and state the combined guarantee: degree 2f − c, algebraic decoding for rank ≥ f − c + 1, lattice for the rest. Is there an error matrix that sits badly between the two?
4. **Option V in full.** Parameters with the estimator; the hint lemma for commitment randomness; whether the link to the dealing can reuse the hash-based Route F instead of a second commitment and a ring-valued opening; compression of the commitments. Is 115 kB per validator per pool a floor?
5. **Fork-hardening.** A proof for K = 2, or a different mechanism. With extraction dealing a second perturbation costs one more output [L22 §3.8].
6. **One message for content identities at 2f.** Barrier B, as L22 §4 states it, is a barrier for one pre-published syndrome per pool; the negatives-revisited lane's C1″ avoids it with a matrix of them (design.md §4.9). Its proof obligations (negatives-revisited §8.1) are open, and at degree 2f its dealing is about ten times Profile Q's. Is there a version with fewer than 48 narrow perturbations, or one whose fork equations carry a fresh mask?
7. **Dealing at degree 2f without a synchronous complaint window.** The discrete-log answers lower the privacy of the dealing to f (§1). A post-quantum PVSS as the dealing layer costs megabytes per dealing [L12 §3.5]. Is there a middle: complaint-free completeness for 2f+1 honest receivers at 2f privacy?
8. **Proactive resharing at degree 2f with verification**, so the long-term shares can be refreshed inside an epoch [L12 open problem 7].
9. **n = 2000.** Route D is out. Option V's bytes are per validator and independent of n, but every validator receives n of them.
10. **Adaptive corruption and QROM** for the commit-then-challenge steps.
11. **Extraction dealing at degree 2f.** The numbers in §2 are for ternary matrices and a fixed honest set of 34; L22's three conditions (coin after dealings, no all-odd rows, adversarial shift bound) need to be rechecked at this honest fraction.

## 3. What I would do first

1. Have §5's G6 and G2 read cold by someone who knows 2026/021's Hyb4 and ENP24's simulator. If G6 fails, split-open fails and Profile Q has no w.
2. Check C1″'s proof obligations against Ringtail's Appendix A (design.md §4.9). If they hold, C1″ replaces split-open for content identities and softens B1; if they fail, split-open stands.
3. Decide the identity question: if the deployment's identities can be slot-bound, §4.8 removes B1 and most of B2 at once, and it is the mode to specify first.
4. Derive the V3S slack γ at 384 rows. It moves the worst-case key width, which decides between LLL and BKZ in the combiner and is also v2's tightest margin.
5. Only then implement the combiner's lattice step against a proper library and measure it.
