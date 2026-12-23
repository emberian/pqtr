# Notes from the idea-1 lane for the lanes on ideas 2 to 6

22 December 2026. Working notes, not a result. I began idea 4 before the work was split and stopped part-way;
what I had is below so that it is not redone. Shorter notes on ideas 2 and 3 follow. Nothing here was run
except where it says so. [READ] means I read the source named; [INFERRED] is my own reasoning, unchecked.

## Idea 4: a commitment before the check coin

### What the failure is

[READ `papers/threshold-mlkem/main.tex` lines 228–243 and 402–418; a stopped worker's draft notes on the lane
`mpc-proof6`, in its scratch directory, file `logs/outline-notes-draft.md`.]

- Each validator posts three check values in the field K = GF(3329^13): random combinations of its shares plus
  a blind. C1 has degree f. C2 and C3 (the square check) have degree 2f and must vanish at zero.
- The coin is public in the Reveal round and the values are posted in the Check round. A validator corrupted
  in between posts what the adversary likes.
- At n = 3f + 1, with f validators corrupt when the values are posted, 2f + 1 honest values remain. They fix a
  polynomial of degree 2f with no point to spare, so the only test left is "zero at zero", and the adversary,
  having read the coin, chooses *which* 2f + 1 remain. The machine-checked bound is therefore a union over the
  sets it may choose: N / 3329^13 with N the number of sets of at most e validators. The draft gives N ≈ 2^88.8
  at n = 100 and N ≈ 2^1831 at n = 2000, where the term exceeds 1. The paper's equation (eq:late) was proved for
  degree f and is false at degree 2f: the theory `Late_Square_Instance` has 126 passing challenges against the
  105 the equation allows (n = 12, f = 4, three late corruptions; the 126 triples are in the same scratch
  directory, `logs/triples12.txt`).
- The draft's three remedies: K of about 168 coordinates at n = 2000; n ≥ 4f + 1; or assume no corruption in
  that interval. The condition under which the proximity-gap argument does apply at degree d is
  2e + d + 1 ≤ n − a (a validators deviating from the start, e corrupted late, a + e ≤ f), which at n = 3f + 1
  reads e ≤ 2f − d [INFERRED from the draft's option (ii)]. So a check of degree f tolerates every e ≤ f, and
  a check of degree 2f tolerates none.

### Why a hash alone does not repair the checks

The paper says: "binding the check inputs by signed commitments before the coin would not help, because
nothing is opened when a check passes" (line 416). That sentence is right about a bare hash. A late-corrupted
validator replaces its check value; the hash of its state is never opened on a passing run, so nothing
contradicts the replacement. What the adversary must be denied is the *replacement*, and for that a check
value has to be verifiable against the commitment at the time it is posted. [INFERRED]

### What does repair them (two routes; the audit's and one it did not name)

**Route A: a commitment with a linear opening.** Before the coin each validator posts the Merkle root of a
Reed–Solomon encoding of its vector of check inputs (the interleaved-code commitment of Ligero, ePrint
2022/1608). After the coin it posts its check value with a proof that the value is that linear combination of
the committed vector: the combined row and t opened columns. The rule becomes: a check passes only if *every*
validator of the session posts a value that verifies against its own root and all values lie on one polynomial
of the right degree. Then [INFERRED]:
- every value is a function of the coin fixed before the coin, for validators honest at the commitment (their
  roots are honest) and for the others alike (theirs are arbitrary, but fixed);
- the only move left to the adversary after the coin is to make a value missing or invalid, which aborts the
  attempt and names that validator, so each such move costs it one validator, as aborts already do;
- the pass probability of an invalid state is the static one, about 1/|K| plus the proof's error, at any
  degree below n − a. No union over sets. This is the sense in which the audit's claim "restores 2^−128 at
  n = 3f + 1, K = 13" is true.
- "Missing values are tolerated" must NOT be the rule: if up to e values may be missing, the adversary removes
  the validators that would expose the error and the union bound is back. All-or-abort is essential.
- It is not 32 bytes. The root is 32 bytes; the opening is a proof per validator per attempt. Rough size
  [INFERRED arithmetic, not a parameter search]: witness of about 12,400 elements of GF(3329) in 97 rows of
  128, code length 3,328, about 37 queries at this rate: 6 kB of combined row, 5 kB of columns, 10 to 14 kB of
  paths, so of the order of 25 kB per validator per attempt, 50 MB on chain at n = 2000. One proof can cover
  every session that shares a coin. `research/srpw` has a working prover of this family (its key proof) with a
  soundness note and a referee's report that recomputed its bounds (`SOUNDNESS.md`, `REFEREE.md`).

**Route B: no check above degree f.** The packed protocol already replaces the degree-2f square check by a
compressed inner-product check after Goyal and Song that "opens three polynomials of degree D" (paper, line
449). Run that check in the unpacked protocol, where D = f. Then every check has degree f and the paper's
equation holds for all of them, with its paper proof. Cost: the extra rounds of the three levels. For the
*packed* protocol the same condition gives a late-corruption tolerance of e ≤ 2f − D for the square check and
e ≤ 2f − D_c for the opening, which at (n, ℓ) = (100, 12) is 22 and 11 out of 33: packing reintroduces a
cliff that only Route A removes in general. I did not find either route among the draft's remedies.

### Release: the part that already exists in-house

The audit says the same commitment "brings packed release back to a 2f + 1 threshold". The mechanism that
does this is on file under another name [READ]:

- The L12 lane of the workshop repository (`lanes/L12-full-quorum/report.md`, §3.2 "Route F: commit, then
  masked linear fingerprint (recommended)") and `docs/mpc-2f-mode.md` §0 in this repository: each validator
  hash-commits its release shares; after a coin it posts one masked linear fingerprint per key,
  ψ = ⟨ρ, share⟩ + mask in K; the n fingerprints of a key must lie on one polynomial. "32 B of commitment and
  20 B of fingerprint per validator per key of public record. With it the 2f + 1 count rule, the list decoder
  and the multiplicity limits go away, and evidence of a wrong share is one signed vote."
- Why the pair works where each half fails [INFERRED, and it matches L12 §3.2's soundness paragraph]: a linear
  fingerprint alone is forgeable once ρ is public (a wrong share with the same fingerprint is a linear
  equation); a hash alone binds a corrupt validator to a share it chose wrongly on purpose. Together: the
  honest validators' fingerprints fix the polynomial, so the *true* fingerprint of every validator is public;
  a released share must hash to a leaf fixed before ρ existed and must have the true fingerprint; a committed
  share different from the true one passes with probability 1/|K|.
- So no proof system is needed for release. The secret-sharing code across validators is the redundancy that
  a Ligero proof would otherwise supply. Note that this needs all n fingerprints consistent, or a dispute
  (L12's step 7).
- What it buys for the packed protocol of the paper [INFERRED]: any D_s + 1 shares that verify give the key,
  so a release tolerates c missing and e wrong whenever c + e ≤ n − D_s − 1 (59 at n = 100 with D_s = 40),
  where the paper's count rule needs c + e ≤ f and "33 wrong shares need all 100 validators" (lines 330–352).
  The audit's "95 of 100" is the Guruswami–Sudan condition (m − f)² > m·D_s with f wrong shares among m; the
  paper's own count rule is the stricter one in that case. Both go away.
- Not checked by me: whether Route F's fingerprint round sits before or after the erasure in the packed
  session, and whether the masks it needs are already among the dealt blinds.

### What I would tell the lane on idea 4

The strongest true form is two results, not one: (1) all-or-abort checks with values bound by a linear-opening
commitment are as sound under corruption after the coin as under corruption before it, at every degree, at
the cost of a proof per validator per attempt; or, with no commitment, every check of degree f already is.
(2) Hash-then-fingerprint release shares make packed release a detection problem and remove the count rule
and the list decoder; this is Route F and is designed, costed and unbuilt. The audit's one sentence joins
them and prices both at 32 bytes; the first is not 32 bytes and the second is 52.

## Idea 3: facts about the signature aggregator that I verified

[READ the aggregation paper in the paper library, abstract, Table 6 (lines 2,462–2,490 of the extracted text),
Remark 4.1 (line 2,011), future work (lines 2,674–2,706).]
- It proves one relation, batch verification of ML-DSA signatures. Proof sizes for ML-DSA-65: 107,461 B at 256
  signatures, 110,552 B at 2,048, 113,552 B at 16,384, 116,508 B at 65,536. Prover 0.21 s to 4.6 s on an
  18-thread laptop; verifier 0.036 s to 0.85 s on one thread; below 8,192 signatures native verification is
  faster than checking the proof.
- Knowledge soundness in the classical random-oracle model under Module-SIS. No zero knowledge ("future
  work").
- The authors expect the pattern to carry to "other post-quantum primitives" and to recursion; neither is
  built.

## Idea 2

My fork on this idea finished before the split and committed `02-multigood-clearing.md` with
`02-demand-types.py`. Whoever continues should extend that file.
