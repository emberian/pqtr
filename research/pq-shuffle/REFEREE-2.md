# Referee's report on PROOF.md §7.3, §7.4 and the remark at Conjecture 1′

22 December 2026. A cold reading of the three arguments written on that day, against the Rust build
(`research/pq-shuffle-rs/src/online.rs`, `net.rs`, `prep.rs`, `code.rs`) and the paper's Results 2 to 4. Tags: [READ] read
in the text or the code, [RAN] run, [INFERRED]. Verdict per statement: correct, correct with a repair, gap, wrong.
The repairs are applied in PROOF.md, in the code and in the paper; nobody has read the repairs.

## §7.4, Lemma 9 (openings that send part of the codeword first)

| Statement | Verdict |
|---|---|
| (a) majority rule: an accepted value is right | **correct** [READ `open`, `decode` with `agree = n − t`] |
| (b) systematic rule: a wrong candidate passes with probability at most q·2^−133 + q²·2^−256 | **wrong as stated for the rule as built; correct with a repair** to the rule and to the bound |
| (c) honest first validators: everybody accepts without the rest | **correct** (needs (b): the honest validators must hold one digest) |
| (d) otherwise the right value after the rest | **correct** |
| step counts: "two more after a timer"; 315 steps under withholding | **correct with a repair**: the build counted a timer as a message step |
| privacy: nothing is computed on an unaccepted candidate | **correct** [READ `open`, `check`, `run`: `opened[p]` is used only after `open` returns; the check's post depends on a candidate through the hash only, and the candidate consists of public symbols and symbols the adversary chose] |

**(b), the error.** The proof says: "If G was not asked at Hash(e′) before e′ was first hashed, [the check passes with]
probability at most (2/|F|)^ρ for e′ ≠ e". This treats e′ − e as fixed when the coefficients c = G(Hash(session, round, e′))
are drawn. The candidate e′ is fixed by the query, but the true value e need not be: for the output opening e is the list of
items, and corrupt senders choose their items until the inputs close. They can fix a wrong list, read its coefficients, and
solve ρ linear equations for items whose true list passes the check of the wrong one. [RAN] The new test
`systematic_check_coefficients_follow_the_inputs` does it at n = 7, t = 2: all sixteen senders and two of the three carriers
of the output corrupt, equal items of 40 elements (so the list does not depend on the coins), 19 conditions on the 26
elements that the honest carrier does not show. The items it computes satisfy the check of a wrong list under a hash of
(session, round, list); an honest validator would have accepted that list while the others, asking for the rest, get the
right one. This breaks agreement on the output (Theorem 3, item 3), not privacy. With honest senders present the corrupt
ones do not know where their items land, and the attack needs more than this.

**(b), the repair.** The hash covers a digest of every value the validator accepted in earlier openings. The first layer's
opened value is uniform and unknown until the inputs are closed, so no query for a later opening can be made before every
value of the run is determined. PROOF.md has the three cases. The beacon's and the first layer's openings need no digest:
their values are uniform to the adversary before the close. Code: `Committee::accepted`, `opened_hash` in `online.rs`; the
mutation "the check's hash does not cover the earlier openings" fails the new test. Bytes and steps are unchanged.

**(b), the count.** A candidate that the adversary never asked G about is asked by the honest validator that received it.
The bound therefore counts honest queries (at most 3n per opening). The union over the openings of a run is inside the
count of queries, so Theorem 3 gets the term once and not R + 2 times.

**(b), what the hash is assumed to be.** Random oracles for the check's hash, the digest and the expansion (SHA3-256 with
two domain tags; SHAKE256). Collision resistance alone does not give the statement: the argument needs the coefficients to
be independent of e′ − e. The two-level coefficients are read correctly: one per row of 512 elements, one per column, so a
non-zero difference vanishes with probability at most 2/|F| per repetition [READ `prep::Combine`]; ρ = ⌈133/(w − 1)⌉.

**Posts for other candidates.** The proof's remark that they must not be counted stands, and the code filters on the hash
[READ `check`; mutation "check posts made for other values count" survives every test, as recorded, because the attack is a
generalised birthday search].

**Steps.** In the good case 2 (majority) or 3 (systematic). When a first validator withholds, an honest validator has no
candidate and sends no check: 2 steps, a timer, 2 steps. When a first validator sends a wrong symbol: 3, a timer, 2. The
build's simulation counted the empty check step. [RAN] After the repair `n100-silent.out` shows 252 steps for both ways
under withholding (it showed 315 for the systematic one); the paper's table follows.

**Evidence.** A wrong symbol of the first part is corrected. It leaves no evidence under MACs, and under signatures the
build assembles evidence for full openings only [READ `step`: the witnesses of an earlier step are not carried]. This was
recorded as a defect and is now also under "Does not cover" in the paper's Result 2.

## §7.3, Corollary 4 (the channel to senders)

| Statement | Verdict |
|---|---|
| G1: unexposed secrets are not queried, by a reduction to IND-CCA | **correct** [READ against `Sender::encapsulate`, `Committee::answer`, `net::wrap`] |
| G2: forged answers, q_f/2^128 | **correct** (16-byte tag over the body, a second oracle domain) |
| the answers commit to nothing; programming on exposure | **correct** |
| the bound | **correct with a repair**: two terms were missing |

**The reduction.** With pk* as validator j's long-term key: the other honest senders' ciphertexts to j are made by the
reduction, which then knows their secrets; corrupt senders' ciphertexts go to the decapsulation oracle; a copy of ct* under
another request is answered at (k*, context′, ct*), which is consistent in both worlds because the oracle point contains the
ciphertext and the context; the reduction stops at exposure and needs no guess of who is corrupted. A ciphertext ct′ ≠ ct*
that decapsulates to the same secret is harmless for the same reason. One reduction per pair, summed.

**Missing term 1: the root.** The simulation assumes that an honest validator answers, for an honest sender's slot, only that
sender's ciphertext. The code checks a Merkle path against the root of the slot's request, so this holds up to a collision
in the tree's hash (a second ciphertext under the same leaf). Without it the adversary would get honest validators' shares
of the mask under secrets of its own.

**Missing term 2: the sender's signature.** Theorem 3 lets the log attribute posts to senders. In the protocol the log
attributes the *request*; the masked input is tied to it by a one-time signature whose key the request commits to. A forged
input c′ for an honest sender's slot enters the item c′ + r_i, related to the sender's. So the corollary needs the one-time
signature unforgeable for one message, one term per honest sender.

Not changed: the limits already listed (classical queries only; F_prep ideal).

## The remark at Conjecture 1′

| Statement | Verdict |
|---|---|
| f_λ²·b_λ^r ≤ f_λ·Tr((B*B)^r) | **correct** (Jensen on the eigenvalues of B*B, whose trace is f_λ·b_λ) |
| "f_λ·Tr((B*B)^r), the term of λ for 2r passes without relabelling" | **wrong**: B is not normal; the term for p passes is f_λ·‖B^p‖²_F |
| "a fixed number of relabelled passes also brings E χ² to zero, if that preprint is right" | **correct with a repair**: derived now from the preprint's own steps |

[READ the preprint's abstract, Theorem 1.1, Corollary 1.2 and its proof, §2.2 with Lemma 2.4, and the statements of
Lemmas 2.1 and 2.5; not its proof of Theorem 1.1.] Theorem 1.1 bounds log(D_λ·Tr((B*B)^r)) for a fixed r depending only on
two fixed small constants, for every d ≥ 1 and every prescribed occurrence. The proof of Corollary 1.2 turns this into
‖B‖_op^{2r} ≤ D_λ^{−1/2} for large n, and uses ‖B^t‖²_HS ≤ D_λ·‖B‖_op^{2t} with t = 6r. For the relabelled chain
b_λ ≤ ‖B‖²_op gives the same bound at 6r passes. Hypotheses that matter here: n = 2^d; "for large n" without a threshold;
r not explicit; convergence without a rate; the sign representation and shapes with more than n/2 rows contribute zero.
