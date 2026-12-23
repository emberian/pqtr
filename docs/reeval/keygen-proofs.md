# Re-evaluation: the shared ML-KEM key generation when a validator is corrupted after the check coin

23 December 2026. Subject: the late-corruption result of `papers/threshold-mlkem` (its equation `eq:late`, Result 3
and Appendix "A check when corruption follows the coin"), the Isabelle theorem `c1_error_caught_late_3329`, the
counterexample reported against the equation, the repair proposed in `docs/horizon/04-precoin-commitment.md`
(called "the note" below), its use of ePrint 2025/2055 Theorem 4.6, and the machine-checked statement that the
packed session is an instance of the several-keys theorem. The Isabelle theories are in the workshop repository
under `docs/papers/consensus-release/isabelle/mpc_active/`.

What I read is listed in section 8. The script `keygen-late-check.py` beside this file reproduces the numbers
of sections 2 and 4 (`python3 -I`, 40 seconds).

## 0. Verdict

Two reports disagreed: one said the late-corruption bound is machine-checked, the other that the paper's
equation is false. Both are accurate about different checks, and the paper's main text joins them wrongly.

- The Isabelle theorem is true, and it is a statement about **a pure degree test of degree k with
  2e + k + 1 ≤ |H|**. In the protocol that is the first check (degree f) and nothing else.
- The paper's main text presents `eq:late` as what "holds instead" of the term ε, and ε is the failure
  probability of *every* check of an attempt. The unpacked protocol had two further checks of degree 2f with the
  condition "zero at zero". For those the hypothesis of the theorem fails for every e > 0, and no bound of that
  shape holds: the counterexample is real, I reproduced it, and it is tight up to the number of late sets.
- The paper's figure "below 2^-118 at n = 2000 for a check of 6,192 rows" evaluates the formula at degree
  f = 666 with the row count of the *packed* protocol, whose checks have degrees 793 to 1,048. It is a number
  about no protocol and must go.
- The repair of the note (its Theorem 2: every sharing is dealt at degree f, and the blind of the square check
  is computed from such sharings) is correct. I re-derived it, tested it, and read the commit that implements
  it (`a10fa08`). With it the unpacked protocol has a late-corruption bound for all of its checks, with no
  commitment and at n = 3f + 1.
- For the packed degrees the note leans on a 2025 theorem. The form of the challenges is not an obstacle (I
  prove the step from two words to many rows with independent challenges below). The obstacle is that the
  theorem's proof exists in print only as an outline. The packed protocol's late-corruption soundness is
  therefore conditional on a named statement at the degrees D and D_s, and open at the degree D_c.

## 1. What each statement says

### 1.1 The Isabelle theorem

`c1_error_caught_late_3329` (theory `Late_Check`, 121 lines, read in full), in words. Fix a finite set H of
members with distinct points, numbers e and k with **2e + k + 1 ≤ |H|**, rows `X b + err b` indexed by a finite
type (R rows: an honest polynomial plus an arbitrary error per member), and one blind per coordinate, also with
an arbitrary error. Draw the challenge uniformly: one element of GF(3329) per row and per coordinate, thirteen
coordinates. The event is: *there is a set S ⊆ H of at most e members such that every coordinate's combination
(blind plus challenge-weighted sum of the rows) has degree at most k on H ∖ S, while some row does not have
degree at most k on H ∖ S.* Its probability is at most (R·((2e + k + 1)·e + 1) + e)/3329^13.

Three things to notice in the premises.

1. *Which check.* The acceptance predicate is `deg_on k`: "the values lie on a polynomial of degree at most k".
   There is no condition on the value at zero. The square check and the former second check use `deg0_on`
   (degree at most 2f **and** zero at zero), a different predicate.
2. *Which degree.* k is free, but the hypothesis 2e + k + 1 ≤ |H| is the unique-decoding condition: a word that
   is of degree k outside e positions determines its polynomial. With n = 3f + 1, a members corrupted before the
   coin, |H| = n − a and e = f − a, it reads k ≤ f + a. So it holds for k = f whatever a is (`late_room`), and
   for k = 2f only when e = 0.
3. *Which rows.* The bad event concerns the rows, not the blind, and R counts the rows of that one check.

The proof underneath (`Proximity_Gap`: `line_gap`, `rows_gap`, `check_gap`; `Proximity_Ext`: `late_check_count`;
`GF3329_Ext`: the field GF(3329)[X]/(X^13 − 2) built as a type) is a Berlekamp–Welch style counting argument. I
read the statements of `check_gap` and `late_check_count` and they match the description; I did not re-read the
proofs, which the proof checker has. The lemma `late_numbers_2000` in the same file is the source of the paper's
figure: it evaluates the numerator at e = k = 666 and R = 6192. It is true arithmetic about a combination of
parameters that occurs in no protocol.

### 1.2 The paper

- Appendix, Theorem "proved on paper" (`thm:late`): the same statement over one field 𝕂, with a proof in four
  steps. It is now machine-checked; the paper still says it is not.
- Result 3: "for a set of at most e validators corrupted after the coin, **the first check** passes on a row of
  the wrong degree with probability at most `eq:late`". True.
- Main text, "The time of corruption enters the bound": "For that adversary the term ε is false. … What holds
  instead, for R rows in a check and e corruptions remaining when the coin is revealed, is the term `eq:late`
  … We propose no change to the protocol." A reader takes this to mean that replacing ε by `eq:late` repairs
  the bound `eq:active`. It does not: ε in `eq:active` covers C1, C2 and C3, and `eq:late` covers C1.
- The appendix ends: "the term ε … would be replaced, where the first check is used, by the bound above with
  k = f". Accurate, and silent about the other two checks. The earlier lane report (`report-isa-mpc-5.md`,
  section 2.6) did say "the square check's term would need the same treatment, which is not done either". That
  sentence did not reach the paper.

So the equation is not false as a statement about C1. What is false is the paper's implication that the
protocol as it stood had a late-corruption bound, and the figure at n = 2000.

## 2. The counterexample, reproduced

Setting of the stopped worker's theory `Late_Square_Instance` (read): twelve members honest when the coin is
revealed, sharings of degree 4, so the square check has degree 8; three corruptions after the coin. (The note
writes "n = 12, f = 4, a = 0", which is not of the form n = 3f + 1. The consistent reading is n = 13, f = 4, one
member corrupted before the coin; the implementer's own test uses that.) The first check's hypothesis holds
(2·3 + 4 + 1 = 11 ≤ 12), the square check's does not (2·3 + 8 + 1 = 15 > 12).

The mechanism deserves a sentence, because it shows what kind of statement cannot be rescued. After three
corruptions nine honest values remain, and *any* nine values lie on a polynomial of degree 8. The degree test
is empty. What is left of the check is one linear condition, "the interpolant through the nine remaining values
is zero at zero", and which interpolant that is depends on which three members the adversary removed, a choice
it makes after reading the challenge. If a dealer put the error x_j^9 on the blind share of member j and a
collector announced a square wrong by 1, the value at zero of the interpolant through a nine-set T is
−∏_{t∈T}(−x_t) minus the challenge. The adversary looks for a nine-set whose product matches.

Reproduced (`keygen-late-check.py`, part 1, my own code): 220 triples, **126 distinct values**, against the
first check's late term 3·((2·3 + 4 + 1)·3 + 1) + 3 = **105** for the three rows of that instance. So the wrong
square passes with probability at least 126/3329^13, as `sq_late_bad` states. With an arbitrary error vector in
place of x^9 nearly every late set has its own passing challenge (the note's script finds 218 of 220, and the
implementer's test on the code before the repair found 220 of 220 with both degree-2f checks in play).

What is true of a check of degree 2f on *dealt* values at n = 3f + 1: the pass probability of a wrong row is
between about (number of late sets reached)/|K| and (number of late sets)/|K|. The upper bound is the union
bound `c1_error_caught_later_sets`. At n = 100 the count is 2^88.8, so the term is 2^-63 against an adversary
that can search the sets, and at n = 2000 there is no bound. Nobody has shown the search hard, and it should
not be assumed hard. A larger challenge field (the stopped worker's suggestion) would need about n bits per
challenge: that is the "field of size 2^Ω(n)" that Ben-Sasson et al. mention as the alternative to a proximity
gap (ePrint 2020/654, §8.1, read).

## 3. What is true, by degree

Write k for the degree of a check on values that honest validators hold as *dealt* shares, |H| = n − a,
e = f − a.

| regime | condition | bound on "passes for some late set while a row is off degree" | status |
|---|---|---|---|
| unique decoding | 2e + k + 1 ≤ \|H\| (k ≤ f + a) | (R((2e + k + 1)e + 1) + e)/\|K\| | machine-checked (`c1_error_caught_late_3329`) |
| | | 2\|H\|/\|K\|, independent of R | ePrint 2020/654 Theorem 3.1 (statement and its use in §8.1 read; proof not) |
| Johnson | (\|H\| − e)² > \|H\|·k | R·B/\|K\| with B from a two-word statement (section 5) | conditional on a statement whose printed proof is an outline |
| above | up to k = n − f − 1 | none; at the top, the count of section 2 | counterexample |

The theorem of 2020/654 is the paper's `thm:late` with a better constant, for the same adversary ("the adaptive
adversary can corrupt only those servers in Γ(u′, V) and send on their behalf field elements that make u′
consistent"). The paper's claim to novelty for this bound has to become a citation. The machine-checked version
remains worth having: it is the one a composed Isabelle theorem can use.

## 4. The repair for the unpacked protocol (Theorem 2 of the note): checked

**Statement, as I would put it.** Let every sharing that validators receive from somebody else have degree k₀
in the unique-decoding regime, and let one degree check C1 cover all of them. Let a second check ask each
validator j for a value g(w_1(j), …, w_R(j), pt_j) that it computes from its shares by a public polynomial map
(depending on the challenge), such that for polynomials p_b of degree k₀ the composed polynomial
G(X) = g(p_1(X), …, p_R(X), X) has degree at most 2f; the check accepts if all n posted values lie on one
polynomial of degree at most 2f that satisfies a public condition Acc. If at least 2f + 1 validators stay
honest, then for every adversary that chooses its late set after the coin,

    Pr[both checks pass and the polynomials held by the remaining honest validators violate the relation]
        ≤ Pr[E_deg] + ε_st,

where E_deg is the event of section 1.1 for C1 and ε_st is the *static* error of the second check for the one
tuple of polynomials that the dealt shares determine.

**Why it holds.** Outside E_deg, if C1 passes with late set S, every row agrees on H ∖ S with a polynomial of
degree k₀, and by unique decoding that polynomial does not depend on S. The honest validators outside S
therefore post values of one fixed polynomial G, at 2f + 1 or more points. The accepted polynomial has degree
at most 2f and agrees with G there, so it *is* G, whatever the corrupted validators post and whichever S was
chosen. Acceptance is then the event Acc(G) for an object fixed before the coin, which is the static case. The
adversary's choice of S, which was the whole attack in section 2, selects nothing.

I checked each step against what the protocol does: the announced squares are public scalars posted before the
coin's commitment; the shares are fixed when the coin is revealed; the check is all-or-abort over all n values
(`check_values`); the union bound does not need the challenges of the two checks to be independent, which
matters because one coin feeds both.

**The instance.** The blind of the square check becomes Z_c(x) = Σ_{i<f} x^(i+1)·b_{i,c}(x) for 13f further
extracted rows b_{i,c} of degree f. It has degree at most 2f and is zero at zero by construction, so the former
second check, whose only task was to test a dealt blind, disappears with the family it tested. The relation is
"every announced square is the square of the shared value", ε_st = 1/|K|, and per attempt

    ε_late ≤ (R((2e + f + 1)e + 1) + e + 1)/3329^13,     R counting the 13f blind rows.

*Privacy of the opening.* Given the shares of c ≤ f corrupted validators, each b_i is known up to V_C·h_i with
V_C the vanishing polynomial of their points and h_i uniform of degree at most f − c. Then Z is known up to
X·V_C·Σ_i X^i h_i, and the map (h_i) ↦ Σ_i X^i h_i is linear and onto the polynomials of degree at most
2f − c − 1 (the monomials X^i·X^j with i < f, j ≤ f − c cover every degree up to 2f − c − 1). That space is
exactly the freedom a uniformly dealt blind of degree 2f with zero at zero has given c shares. So the opened
polynomial is distributed as before. The combination that C1 opens involves the b rows too, and it is masked
by C1's own blind, which is independent. I agree with the note that f rows per coordinate are needed and that
fewer would leak linear equations in the bit candidates.

**Test.** `keygen-late-check.py`, part 2: n = 7, f = 2, two late corruptions, the blind assembled from two
rows, errors placed at random on every row including C1's blind, an arbitrary announced square; for each of
110 random error patterns over GF(11) and GF(13) the script enumerates all challenges of both checks and all
late sets. The joint pass probability never exceeds Pr[E_deg] + 1/p, and equality occurs (no error, wrong
square). This is a search over error patterns, not over all adversaries; it could have refuted the statement
and did not.

**The code.** Commit `a10fa08` (`Party::square_blind`, `Plan::square_blind_rows`): 13·f rows of family 0,
grouped by thirteen into one element of the challenge field per power of x, summed with x^(i+1). The rows are
in family 0, which the degree check covers. This matches the statement. I did not run the crate's tests (no
builds on this machine).

**What is not yet proved.** (i) Theorem 2 is a paper proof. (ii) The simulation side of the adaptive theorems
(`full_ext`, `dealt_ext`) is instantiated with a dealt blind; the uniformity argument above is what a
re-instantiation needs, and a validator corrupted after the opening must be given blind-row shares consistent
with the opened polynomial, which is a linear condition and samplable, but nobody has written it. (iii) The
composed active theorem is still for a deviating set fixed before the attempt.

## 5. The packed degrees and ePrint 2025/2055 Theorem 4.6

**What the theorem says** (statement read; the paper gives its proof in one paragraph). For a Reed–Solomon code
of degree k on n points over F_q, words u_0, …, u_M and γ below the Johnson radius 1 − √(k/n), the number of
z ∈ F_q for which some set A of at least (1 − γ)n positions has u_0 + z·u_1 + … + z^M·u_M in the code on A
while the tuple is not in the interleaved code on A is at most M times an explicit quantity linear in n. That
event, with A = H ∖ S, is exactly the bad event of a degree check under late corruption.

**Does it apply to independent challenges?** The theorem combines the rows by powers of one challenge; the
protocol gives each row its own challenge from the extension field K. The implementer's notes conclude from
this that the theorem must not be cited. The conclusion is right for another reason; the form of the challenge
is not the problem. The many-rows statement with independent challenges follows from the two-word statement:

*Lemma (two words to many rows).* Suppose that for every pair of words (v, u) at most B scalars z are bad, "bad"
meaning that some set A of the required size has v + z·u in the code on A while v or u is not in the code on
A. Then for every u_0, …, u_M and independent uniform z_1, …, z_M, the probability that some A has
u_0 + Σ z_b u_b in the code on A while some u_b is not in the code on A is at most M·B/|F|.

*Proof.* Induction on M; M = 1 is the hypothesis. Fix z_1, …, z_{M−1} and put v = u_0 + Σ_{b<M} z_b u_b. Let A
witness the bad event for M rows. Either v or u_M is not in the code on A, and then z_M is one of the at most
B bad scalars of the pair (v, u_M): probability at most B/|F|. Or both are in the code on A; then the row that
is off the code on A is among u_0, …, u_{M−1}, and the same A witnesses the bad event for M − 1 rows:
probability at most (M − 1)B/|F| by induction. ∎

The extension field needs nothing: a Reed–Solomon code over K on points of GF(3329) is a Reed–Solomon code
over K, and a word with values in GF(3329) is in it if and only if it is in the code over GF(3329). So the
protocol's check is covered by the two-word case (M = 1) of the theorem with F = K, at the same numerical
bound as the curve form.

**The real caveat: the proof.** The paper outlines the proof of Theorem 4.6 in one paragraph and refers to a
note by Haböck. That note is ePrint 2025/2110 (six pages, read in full). Its Theorem 2 is the two-word
statement up to the Johnson radius with the weaker bound (ℓ^7/3)·(ρn)², ℓ = (m + 1/2)/√ρ, and it describes its
own proof as an outline: "requires merely a careful inspection of the steps in [BCI+20], Section 5", with "a
more verbose update" announced. Later papers cite it for mutual correlated agreement at the Johnson radius
(for instance arXiv 2609.05870, which proves a stronger asymptotic statement over prime fields, with no
explicit constants). I found no full written proof with explicit constants for our parameters. The statement
is very probably true. It is not something this project has verified or can cite as proved in print.

**Numbers** (for R = 6192 rows, |K| = 3329^13 = 2^152.1, e = f):

| | degree | m | two-word bound of 2025/2110 → check | linear bound of 2025/2055 → check |
|---|---|---|---|---|
| n = 100, D | 44 | 50 | 2^53.1 → 2^-86 | 2^36.1 → 2^-103 |
| n = 100, D_s | 40 | 9 | 2^36.4 → 2^-103 | 2^24.3 → 2^-115 |
| n = 2000, D | 857 | 27 | 2^55.7 → 2^-84 | 2^36.1 → 2^-103 |
| n = 2000, D_s | 793 | 9 | 2^45.1 → 2^-94 | 2^28.6 → 2^-111 |

(The note's 2^-98 took m twice as large as Theorem 1.5 of 2025/2055 defines it; the direction is safe.) At
n = 100 the margin to the Johnson radius is 67² = 4489 against n·D = 4400, which is why m is 50; one more key
per sharing leaves the regime. D_c (55 and 1,048) is outside it at both sizes.

**Consequences for the packed protocol.** Theorem 2 of the note, in its form with a list (several candidate
tuples; the Johnson bound on the list size gives at most 62 at n = 100 and 34 at n = 2000 for D), would carry
the packed checks if (a) the two families dealt at D_c were assembled from sharings of degree D, (b) the bit
candidates got a degree check, and (c) somebody worked the argument through the three levels of the compressed
square check, in which kings redistribute values between coins. None of (a) to (c) is done, and the note marks
this part as inferred. Today the packed protocol has a proved late-corruption bound only for e ≤ 2f − k per
check: 26, 22 and 11 of 33 at n = 100.

## 6. The release by anchors (Theorem 4 of the note)

The implementer built this as well, so I checked it. A validator hashes (salt, mask share, stored share) per
key before the coin and posts ⟨ρ, share⟩ + mask after it; the n fingerprints of a key must lie on one
polynomial of the stored degree; a vote is valid if it opens the hash and matches the fingerprint polynomial.

The argument is right, with one case missing from the written proof. It distinguishes validators honest at
the commit ("hashed its true share") from validators corrupt at the commit. A validator honest at the commit
whose *dealt* share was made wrong, and who is corrupted after the commit, falls between: its leaf holds a
wrong share. That share was fixed before ρ existed, so the same computation applies (a wrong share matches the
fingerprint polynomial with probability 1/|K| over ρ). The count f·keys/|K| in the implementer's bound is
therefore correct provided f counts the validators corrupt at the end. For a stored degree above f (the packed
D_s) the premise "the remaining honest validators hold one fixed polynomial" is as strong as section 5 and no
stronger.

The note's sentence "a commitment before the coin binds nothing on a run whose checks pass" is right about the
checks, and its exception is right too: a release is the opening that a passing check never performs.

## 7. The packed session as an instance of the several-keys theorem

`packed_chunk_real_is_ideal` and `packed_chunk_secure` (theory `Packed_Chunk`; I read the header, the locale,
the sublocale statement and the final theorems, and the assumptions of `chunk_keygen`; I did not read
`Packed_Session` in the adaptive session, on which it rests).

*What it states.* The game in which packed sessions run (each with up to κ + 1 attempts), the adversary
corrupts up to d members adaptively and aborts attempts before any opening, and then plays the release game on
the single keys, equals the release game on independent ideal keys run by a simulator; hence the advantage is
at most the number of keys times an IND-CCA advantage.

*What is idealised.* (i) The check predicate of the instance is `λ_. True`: no check exists and no deviation is
modelled, so this is security against an adversary that corrupts adaptively and aborts but does not deviate.
(ii) The dealing is uniform sharings, not n dealers, extraction and kings. (iii) The initial corrupted set is
empty and the threshold is the privacy bound d of the locale. (iv) The KEM is abstract.

*Is the instance non-trivial?* Yes, within those limits. The obligation `pre_open_chunk` is discharged by about
two hundred lines: the joint distribution of the public data, the view of any at most d members and the
per-key handles in the packed session equals the one built from independent ideal keys with independent
sharings. That is the real content of packing: several keys on one sharing look like independent keys to d
members. `Packed_Chunk_Toy` shows the locale assumptions can be met (four members, three keys on one sharing),
with a squaring step that is not the code's; `Packed_Code_Session` supplies the code's squaring step.

*What a paper may say.* "The packed mode is covered by the adaptive theorem for sessions without deviations,
with the dealing idealised." Not: that the packed mode has a machine-checked active-security theorem. With
section 5, the packed mode has neither a machine-checked active theorem nor a late-corruption bound beyond
unique decoding.

## 8. What the paper must say, and the Isabelle route

**Paper (`papers/threshold-mlkem`).**
1. Replace "We propose no change to the protocol" by the change: no sharing is dealt above degree f, and the
   blind of the square check is assembled. State the bound of section 4 for *every* check of the unpacked
   protocol.
2. Say that `thm:late` is machine-checked, and cite ePrint 2020/654 Theorem 3.1 and §8.1 for the same
   adversary and a better constant. Drop the novelty claim for the bound; what is new is the observation that
   the failure needs a *dealt* sharing without redundancy, and the assembled blind.
3. Delete "below 2^-118 at n = 2000 for a check of 6,192 rows". Give the unpacked figure at the sizes where the
   unpacked protocol runs, and for the packed protocol say exactly: proved for e ≤ 2f − k per check;
   conditional on the two-word statement of ePrint 2025/2110 at D and D_s, with the numbers of section 5; open
   at D_c.
4. Result 3's "Does not cover" keeps: the composed theorem is for a deviating set fixed before the attempt.
5. The sentence about commitments gains its exception (release by anchors).

**Isabelle.** Continue on the present route for the unpacked protocol; it is the right one, and it is close.
The pieces: (a) `c1_error_caught_late_3329` exists; (b) Theorem 2 is short and elementary (unique decoding plus
"two polynomials of degree 2f that agree at 2f + 1 points are equal"), and should be proved as a lemma about
`deg0_on` next to `Late_Check`; (c) the deviation model loses the free error on the square check's blind (it
becomes a function of the row errors), which simplifies `core_active`; (d) the staged game (`staged_views`),
which was the missing piece before and still is. I would do (b) and (c) before (d).

For the packed protocol, do not formalise a Johnson-regime proximity gap: it is a research-level formalisation
(Guruswami–Sudan over a function field) of a proof that is not written out in the literature. Two better
routes: take the two-word statement as a locale assumption with the lemma of section 5 proved on top of it, so
that the dependence is explicit and small; or change the protocol so that the packed checks sit in the
unique-decoding regime or have their values bound (the note's Level 1), which trades bytes for a theorem that
needs no assumption. Which of the two is a design decision about packing width, not a proof-engineering one.

## 9. What I read and did not

Read in full: `Late_Check.thy`; the paper's paragraph, Result 3 and appendix section on late corruption; the
note; `Late_Square_Instance.thy` of the stopped worker; ePrint 2025/2110; the commit message and the
`protocol.rs` diff of `a10fa08`; the implementer's section of `papers/threshold-mlkem/OUTLINE-NOTES.md`.
Read in part: `report-isa-mpc-5.md` (sections 2 and 5 and the summary table), `report-isa-mpc-4.md` (finding
F1 only), ePrint 2025/2055 (Theorems 1.5 and 4.1 to 4.6 and the outline after 4.6), ePrint 2020/654 (Theorem
3.1 and §8.1), `Packed_Chunk.thy` and `Chunk_Keygen.thy` as said in section 7, the abstracts of arXiv
2609.05870, arXiv 2611.15128 and ePrint 2026/3398 (the last proves a two-words-to-many reduction for the
weaker, global form of correlated agreement, machine-checked, which is not the form needed here).
Not read: the proofs in `Proximity_Gap.thy` and `Proximity_Ext.thy`, `Complete_Unpacked.thy`, the packed
engine's code, the anchors' code. Not run: any Rust test or Isabelle build.
