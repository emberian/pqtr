# One Master Key for Every Future Block. The plan, on one page

**Problem.** A sender wants to encrypt to a block that does not exist yet, under one public key of the validator
set that serves every future height, so that the validators of a BFT chain release a decryption key for exactly
the block the chain decides. This is threshold identity-based encryption with the consensus outcome as the
identity. It has to work with n >= 3f + 1 validators of which f are Byzantine, with no dealer, against an
adversary that also schedules every message, and it has to be post-quantum. What must the validators do, and
what does it cost?

**Main result, in one sentence.** We give a dealer-free lattice threshold IBE for a BFT committee whose secrecy
against f static corruptions is proved in the random-oracle model from RLWE and NTRU for every schedule of the
consensus, dealing and release messages, at a measured cost of one pool of dealt Gaussian masks per identity key
(7.2 MiB received per validator at n = 100), and we show that this pool is structural: when release is exact,
robust, linear in Shamir shares and oblivious to the release set at a polynomial modulus, a share is an affine
function of the validator's state, so each key consumes dealt randomness.

Sharper than the brief in three places. "For every schedule" is the secrecy statement; release needs partial
synchrony and conditions on the chain. The theorem is proved on paper; what is machine-checked is its game-hopping
core in an aggregate game (to `scheme_to_hyb6`), the pool state machine with the echo, the share simulation, the
quorum facts and the decoder, and these parts are not composed with each other. "Structural" is two propositions
with a stated scope, and two published schemes outside that scope avoid the pool.

**Running example.** Alice encrypts an order to the identity (chain, epoch, 100, X), X the digest of a block at
height 100. Four validators; 0, 1 and 2 are honest and 3 is corrupt (f = 1), the cast of the companion paper. On
it: the identity, a pool and its committee of three, the syndrome shares and the certificate of w, the echo
quorum of three, the key shares, the key on chain; and each of the three attacks (a committee of two; shares on two
lines; three counters).

**Formal results and status.** MC: machine-checked in Isabelle/CryptHOL. P: proved on paper.

| # | Result | Status |
|---|---|---|
| 1 | Secrecy: the advantage bound, every schedule, both parameter sets | P (`docs/c1/v2/theorem.md`); MC for the hops from the scheme's releases to a uniform challenge in the aggregate game, `scheme_to_hyb6`, `scheme_to_hyb6_rlwe` |
| 2 | Pool invariants: an honest dealer in every pool, one identity and one certified value w per pool, nothing for an identity that was not decided, two releases unreachable | MC (`C1_Pool`: `honest_dealer_in_every_pool`, `unique_w`, `two_releases_unreachable`, ...) for every n >= 3f + 1 |
| 3 | The dealing proof: all honest validators that accept hold shares of one short polynomial, fixed before the challenge matrix, for every schedule | P (Theorem A, `docs/c1/v2/small-dealing-proof.md`) |
| 4 | The three attacks: a pool of known masks gives s; two certified values on one pool give s; a per-validator budget yields (n - f) Q hints | MC as algebra (`known_pool_gives_trapdoor`, `two_releases_give_trapdoor`, `inconsistent_shares_two_certificates`); the first two run on the code with the rule switched off; the third P (Lemma Q) |
| 5 | Robust release and attribution | P, on MC quorum and decoder statements (`certified_is_honest`, `decode_comb_*`) |
| 6 | Release under partial synchrony with the chain rules; ciphertext consistency | P (`docs/c1/v2/consistency-liveness.md`, Theorems R and K1) |
| 7 | Structure: exact shares are affine in the state; a one-message variant has no proof by a reduction that keeps the master key uniform | P (in Appendix A); the two identities of the second are MC |

**Section order, as a chain of "therefore".**
1. *Introduction.* The problem, the example, the adversary, the two requirements (secrecy of every identity that is
   not decided; release of the decided one), the result.
2. *Identity keys from a shared trapdoor.* A lattice identity key is a short preimage, and with a shared trapdoor
   it is a mask plus the secret times a public challenge. The mask must be fresh, unknown to f validators, wide,
   short and committed before the response; therefore it is a Shamir sharing dealt by the validators before the
   identity is known: a pool.
3. *The scheme.* Keys, pools, release in three messages, the key on chain, encryption; on half a page and one figure.
4. *Three rules for an adversarial schedule.* The proof needs an honest mask in every pool, one certified value w
   per pool, and at most Q released pools. Each fails in the first design when the adversary schedules the dealing
   session or the release; therefore the committee of 2f + 1 with f + 1 qualified dealers, the echo together with a
   dealing proof that is sound for every schedule, and a budget counted by the chain.
5. *Secrecy.* With the three rules, the game reduces to an aggregate game, and that to Hint-RLWE, NTRU and RLWE;
   therefore the bound, with its statistical total.
6. *Release.* Agreement at degree f certifies the public key, w and the key and attributes every wrong share;
   therefore the collusion threshold is f + 1. Under partial synchrony a pool can be unusable; therefore pools are
   assigned by the chain and a height can be given another, and the key of an identity is the one on chain.
7. *Cost.* What a pool is in bytes and seconds; where the bytes go.
8. *Necessity of dealt randomness.* The pool is the cost; therefore the question whether it can be removed, and two
   propositions on why not within the stated scope, with the schemes outside it.
9. *Formal results.* The seven results, each as statement, assumptions and what it does not cover; what binds the
   models to the code.
10. *Related work.* For each close work what it does and how this differs; what is new, new here, or known.
11. *Limitations.* Only what a user of the result must know.

Appendix A, *Full statements*: the game; the conditions and the bound with every term and its value at both
parameter sets; the lemmas; the hybrids with the status of each; the pool machine and its theorems; the dealing
proof and Theorem A; the decoder; robustness; consistency; the chain rules and the liveness theorem; the two
structural propositions with proofs; one table of status. Appendix B, *Parameters, measurements and variants*: the
two parameter sets and what fixes them, hardness estimates, decryption failure and the mean of the rounding, sizes
of every object, times, the variants that were tried, and the comparison with releases that are not identity-based.

**Where everything in the old draft goes.** The old draft is `old/main-2026-12-22.tex` (17 pages), written before the echo,
the dealing proof with masked combinations and the chain rules.

| Old draft | Goes to |
|---|---|
| Introduction, contributions list, "what is and is not claimed", conclusion | Sections 1 and 10 (novelty) and 11; the claims are the results of Section 9 |
| 2.1 to 2.5 the scheme | Sections 2 and 3, as built now: public seeds, the dealing proof with masked combinations, pools assigned by the chain, the echo, three key checks, the key on chain. Exact formats in Appendix A |
| The rounding-mean correction (2.5) | one sentence in Section 3; the finding, with its numbers, in Appendix B.3 |
| 2.6 parameters, slack of the shortness proof, worst-case noise, hardness | Appendix B.1 to B.3, with the figures in force (proved slack 11.05 and 12.46; proved decryption-failure bounds); one sentence in Section 7 on what fixes the modulus |
| 3 timing rule and Theorem 1 (one release per pool) | Section 3 (release follows the decision, by the companion paper's rule), Section 4 and Result 2; the theorem with the echo and for every n in Appendix A.5 |
| 4.1 to 4.3 game, theorem, hybrids, Table 2 | Section 5, Result 1, Appendix A.1 to A.4 and A.12. The bound is the repaired one |
| 4.4 robustness and attribution, Proposition 7 | Section 6, Result 5, Appendix A.7 and A.8 |
| 4.5 "what the theorems do not cover": norm bound, seed selection, liveness of pools | the first two are closed (Lemma D; public seeds) and appear as what the scheme does; liveness is Section 6 and Result 6; the rest is in the "does not cover" parts and Section 11 |
| 5 the committee-size finding | Section 4, first rule; Result 4 |
| 6 cost, Tables 3 and 4 | Section 7 with the measurements of the scheme as built; every object and step in Appendix B.4 and B.5 |
| 7 why the cost is structural, Propositions 9 and 10 | Section 8 and Result 7; the proofs in Appendix A.11 |
| 8 variants, Table 5 | Appendix B.6, each row labelled measured, run at reduced size, or estimated; the two that Section 8 needs as evidence (inexact shares decode; a matrix of nonces counts columns) are named there |
| 8 silent setup, and the analogue of silent threshold signatures | not in the paper: they are constructions with their own reports (`research/silent-tibe`, `research/ef-beyond`) and no proof; one row of the table in B.6 points to them |
| 9 comparison with the routes that are not identity-based, Table 6 | Related work (one paragraph) and Appendix B.7 |
| 10 related work | Section 10, with Bendlin, Krehbiel and Peikert, Albrecht et al. and Cheng and Datta placed as the notes require |
| 11 "what would change the picture" | "smaller proofs" is done and is the scheme; the others are B.6's last paragraph (ideas not built), without estimates that nothing reproduces |
| 12 what is not established | the "does not cover" parts of the results, and Section 11 |
| The quantum paragraph | Section 11, shortened to what a user must know; the citations stay |
| The Jeudy and Sanders lemma, slack 15.6 and 20.4, the chi-square model | nowhere: replaced by a proved lemma (Lemma D). `NOTES.md` records it |
| "An earlier version interpolated b from the first t values" and the other histories of earlier versions | only where the failure is the result (the three rules; degree 2f certifies nothing). The rest is in `NOTES.md` section 3 and the old draft |
