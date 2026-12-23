# 04. A commitment before the check coin

22 December 2026. One of the horizon notes on the ideas of the cold audit. Subject: the audit's claim that a
32-byte commitment, posted by each validator before the check coin of the shared ML-KEM key generation
(`crates/pqtr-mpc`, paper `papers/threshold-mlkem`), repairs the soundness bound when a validator is corrupted
between the coin and the check posts, at n = 2000, without a larger challenge field and without giving up
n = 3f + 1; and that the same commitment brings the release of packed shares back to interpolation of 2f + 1
shares.

Tags: **[READ]** I read it in the source named. **[RAN]** computed by `04-precoin-commitment.py` beside this
file (`python3 -I`, 20 seconds, output saved in `04-precoin-commitment.out`). **[PROVED]** proved in this note;
none of it is machine-checked. **[INFERRED]** argued and not proved.

## 0. Judgement

The audit's sentence is false as written and true in a stronger form that is worth more than the sentence.

- *False as written.* A hash posted before the coin binds nothing on a run whose checks pass, because nothing
  is opened then. The paper says so and is right. The "95 of 100" in the audit is the condition of the list
  decoder, and the paper's count rule is the stricter one (§1.4).
- *True, and ready to build.* (a) The failure is narrower than "checks of degree 2f". It comes only from
  sharings that are **dealt** at a degree with no redundancy. A check of degree 2f on values that validators
  compute from sharings of degree f is sound under corruption at any moment, with no commitment. The unpacked
  protocol is repaired by building the one blind it deals at degree 2f out of f sharings of degree f:
  960 bytes per validator per session at n = 100, no round, no hash, n = 3f + 1, thirteen coordinates
  (Theorem 2, §3.2; the toy computation of §3.3 agrees). (b) For release, hash the stored share before a coin
  and post a masked linear fingerprint after it. This is in-house already as "Route F". I add its proof under
  corruption at any moment and its place in the session (§5). A commitment helps here, and only here, because
  a release *is* the opening that a passing check never performs.
- *True if one named thing holds.* For the packed protocol the event "the check passes after a late
  corruption although a row is wrong" is, word for word, the failure of *mutual correlated agreement* of a
  Reed–Solomon code, a property with a 2025 theorem up to the Johnson radius. At the paper's parameters the
  degrees D and D_s are inside that radius at n = 100 and at n = 2000, and the theorem gives about 2^-98.
  The named thing: that theorem in the form the protocol uses (§2.3).
- *The commitment proper* (a root, and an opening of a linear form against it) is needed for exactly one
  purpose: dealing sharings *above* the Johnson radius, which is what wider packing and privacy against more
  than about 4f/3 validators who collude from the start require. What must be added to the 32 bytes is a
  linear opening per validator per attempt, 17 to 36 kB on the chain (§4.2). A cheaper carrier of the same
  binding exists in this protocol because it already assumes erasures: one-time linear tags between each
  pair of validators, about 70 bytes per pair and one more chain round (§4.3). Both are proved to give the static
  bound at every degree and every moment of corruption (Theorem 3).

Privacy beyond f (§6): the commitment hides nothing by itself. What it does is remove the two reasons the
degrees stopped at f: error correction at release, and the soundness of checks on sharings of high degree.
With anchors and binding, stored keys can be shared at degree 2f, and generation can run at privacy up to
about n/2 against validators that pool their views while at most f deviate. Privacy 2f from the start needs
a multiplication that is not information-theoretic, and no commitment gives that.

## 1. What is false today, and what holds

### 1.1 The checks [READ `crates/pqtr-mpc/src/protocol.rs` 1469–1497, 1699–1768; `packed.rs` 1–62, 1626–1673]

Before the coin every validator holds shares of *rows* (sharings). After the coin γ it posts, per check, one
value of K = GF(3329^13): a blind share plus the γ-combination of its shares. `check_values` accepts only if
**every** participant posted and **all n** values of a check lie on one polynomial of the stated degree
(`CheckFailure::Missing` otherwise; the packed `check_values` is the same). So a validator corrupted after
the coin cannot stay out of a check; it can only post a different value. This all-or-abort rule is already
the code's, and everything below leans on it.

The unpacked protocol has three checks: C1, the combination of all extracted rows, degree f; C2, the
combination of the second dealt family (26 rows dealt at degree 2f with secret zero: 13 are C2's own blind,
13 are the blind of C3), degree 2f and zero at zero; C3, the blind plus Σ γ_m (x_m² − y_m), degree 2f and
zero at zero. The packed protocol posts ten values at degrees ℓ − 1, 2ℓ − 2, D_c, D, D_s, D_c, D, D, D and f.

### 1.2 The counterexample, in my words [READ the stopped worker's `work/Late_Square_Instance.thy`; RAN §A, §B, §C]

Write H for the validators honest when the coin is revealed, a = n − |H|, and let the adversary corrupt a
set S ⊆ H of at most e = f − a validators after reading the coin. The corrupted validators post what fits,
so the check passes exactly when the values of H ∖ S lie on a polynomial of the right kind. With e = f − a
that set has 2f + 1 members. *Any* 2f + 1 values lie on a polynomial of degree 2f. So for C2 and C3 the
degree test is empty, and the only condition left is one linear condition: the interpolant through H ∖ S
vanishes at zero. Which interpolant that is depends on S, and S is chosen after γ.

The instance: n = 12, f = 4, a = 0, e = 3. A corrupt collector announces a square that is wrong by 1, and
corrupt dealers of the degree-2f family give honest validator j the blind share with error x_j^9. On a set T
of nine validators the function x^9 agrees with x^9 − ∏_{t∈T}(x − x_t), which has degree 8 and value
−∏_{t∈T}(−x_t) at zero. The check value on T is therefore on a polynomial of degree 8 whose value at zero is
that number minus γ, coordinate by coordinate. The adversary reads γ, looks for a nine-set whose number
equals it, and corrupts the other three. There are 220 triples and 126 distinct numbers, so the check passes
with a wrong square with probability 126/3329^13, where the paper's equation (4) allows 105/3329^13
[RAN §A: 126 and 105 reproduced]. A random error vector does better: 218 distinct values out of 220 [RAN §B].
In a toy field (n = 7, f = 2, e = 2, GF(61) and GF(251)) a wrong square passes at 19 to 21 challenges where
the static bound is 1, and 21 is the number of late pairs [RAN §C].

So the pass probability at degree 2f is about the *number of late sets* over |K|, and the union bound
N/3329^13 of the worker's notes is essentially tight for an unbounded adversary: N = 2^88.8 at n = 100 (term
2^-63) and 2^1831 at n = 2000 (no bound) [RAN §D]. Finding the set is a hard-looking search, and nobody has
proved it hard.

### 1.3 What does hold

The event "the check passes on H ∖ S for some S of at most e validators, while some row is not of degree k on
H ∖ S" has a name in the literature on proximity gaps. It is the failure of **mutual correlated agreement**
of the Reed–Solomon code of degree k on the points of H at radius e/|H|: Definition 4.9 of WHIR
[READ ePrint 2024/1586 §1.2, §4.2] says exactly "there is a set of density 1 − δ on which the random
combination agrees with a codeword and some row agrees with no codeword". And the scenario itself, an
adversary that reads the public challenge of a batched degree test and then chooses whom to corrupt, is §8.1
of the paper that the brief names [READ ePrint 2020/654, abstract, Theorems 1.2 to 1.6 and 3.1, §8.1 in full].
Three regimes, with n = 3f + 1 and e = f − a:

| regime | condition on the degree k | bound on the event | source |
|---|---|---|---|
| unique decoding | 2e + k + 1 ≤ n − a, i.e. e ≤ 2f − k | (R((2e + k + 1)e + 1) + e)/\|K\| | machine-checked: `c1_error_caught_late_3329`, theory `Late_Check` [READ] |
| | | 2(n − a)/\|K\|, whatever R | 2020/654 Theorem 3.1 [READ the statement and its use in §8.1, not the proof] |
| Johnson | (n − a − e)² > (n − a)·k, at a = 0: k < (2f + 1)²/n ≈ 4f/3 | R·(c·n)/\|K\|, c from the formula of the theorem | 2025/2055 Theorem 4.6 [READ the statement; its proof is outlined there and attributed to a note by Haböck that I have not seen] |
| above | up to k = 2f | none; at k = 2f the count of §1.2 | this note; 2025/2055 gives lower bounds near and beyond Johnson for some codes [READ abstract only] |

At the paper's parameters [RAN §D]:

| | degree | late corruptions tolerated in the unique regime | inside Johnson | bound at e = f |
|---|---|---|---|---|
| n = 100: f | 33 | 33 | yes | 2^-144.5 |
| D (ℓ = 12) | 44 | 22 | yes (67² = 4489 > 4400) | 2^-98.4 |
| D_s (ℓ_s = 8) | 40 | 26 | yes | 2^-110.8 |
| D_c | 55 | 11 | no | none (union: 2^-63) |
| 2f | 66 | 0 | no | none (union: 2^-63) |
| n = 2000: f | 666 | 666 | yes | 2^-140.1 |
| D (ℓ = 192) | 857 | 475 | yes | 2^-98.6 |
| D_s (ℓ_s = 128) | 793 | 539 | yes | 2^-106.5 |
| D_c | 1048 | 284 | no | none |
| 2f | 1332 | 0 | no | none |

Three consequences for the paper as it stands.

1. Equation (4) is a statement about checks of degree at most f. It is true there (and the literature's
   constant is better: 2n/|K| with no factor R). It was never a statement about C2 and C3.
2. The number "below 2^-118 at n = 2000 for a check of 6,192 rows" (`late_numbers_2000`) puts the row count
   of the *packed* protocol into the formula at the degree of the *unpacked* one. At n = 2000 the protocol
   that runs is the packed one, its degrees are 857 to 1048, and the hypothesis 2e + k + 1 ≤ n − a fails for
   all of them once more than 284 to 539 validators can be corrupted late.
3. The paper lists "the counterexample and the bound for a check when corruption can follow the coin" as new.
   §8.1 of 2020/654 describes the same adversary ("the adaptive adversary can corrupt only those servers in
   Γ(u′, V) and send on their behalf field elements that make u′ consistent") and proves the bound for
   degree t < n/3 from its Theorem 3.1. The paper's remark that its proof "has not been compared with the
   proofs of proximity gaps in the literature" can now be replaced by that citation.

### 1.4 The release half of the audit's claim

The audit says packed release "needs about 95 of 100 validators". 95 is the least number m of votes present
with (m − f)² > m·D_s when f of them are wrong, and 1,891 the same at n = 2000 [RAN §D, both reproduced].
That is the reach of the Guruswami–Sudan decoder. But the paper's count rule releases only when 2f + 1 votes
agree, so with f wrong votes it needs all n = 3f + 1 anyway (100, and 1,999 of 2,000). The count rule is the
binding constraint in that case, and within the fault model (at most f missing or wrong together) both are
met. What individually checkable shares change is in §5.

## 2. The claim in its strongest true form

**Setting.** n = 3f + 1 validators, a synchronous round-based session on a chain, an adversary that corrupts
at most f validators at moments of its choice, including the moment between the reveal of a check coin and
the check posts; erasures; the checks accept only if all n participants post and all values lie on one
polynomial (as the code does today).

**Claim.**
1. *(No commitment.)* Call a sharing *dealt* if the validators receive their shares of it from another
   validator (a dealer, a collector, a designated validator), and *derived* if each validator computes its
   share from its shares of dealt sharings by a public polynomial map. If every dealt sharing has a degree
   at which mutual correlated agreement holds at radius f/n with error ε_mca, and is covered by a degree
   check, then every check on derived values of degree at most 2f has the soundness error of the static
   case times a list size, plus ε_mca, whenever the corruption happens. In the unpacked protocol, with the
   blind of the square check assembled from f sharings of degree f, every dealt sharing has degree f, the
   list size is 1, and the error per attempt is at most (R((2e + f + 1)e + 1) + e + 1)/3329^13 with the
   machine-checked constant (below 2^-124 at n = 100 for an 8-key session) and about 2n/3329^13 with the
   literature's. Cost: 13f more extracted rows and 26 fewer; 960 B per validator per session at n = 100.
2. *(Binding.)* If each validator that is honest when it commits can later post only the check value that
   its state at that time determines, or none, then every check of degree at most n − f − 1 has exactly its
   static error plus the binding error, at every moment of corruption, with no proximity gap. Two carriers:
   a 32-byte Merkle root of a Reed–Solomon encoding posted with the coin commitment, opened after the coin
   by one combined row and 16 to 44 columns (17 to 36 kB per validator per attempt, no new round, no new
   erasure); or one-time linear tags, a 32-byte seed per ordered pair before the coin and 20 bytes per bound
   value per pair after it, one more chain round, the tag seeds erased at the commitment.
3. *(Release.)* If each validator hashes (salt, mask share, stored share) per key before a coin and posts
   ⟨ρ, share⟩ + mask after it, all n fingerprints of a key lying on one polynomial of the stored degree,
   then a release vote that opens its hash and matches its fingerprint carries the correct share except with
   probability about 1/|K_fp| per validator and key, at any stored degree up to 2f and under corruption at
   any moment. Release is then interpolation of any D_s + 1 valid votes; a wrong vote is evidence by itself.

Parts 1 and 3 need no new assumption. Part 2 with a root needs a hash modelled as a random oracle; with tags
it needs a pseudorandom generator and erasure, which the protocol assumes already.

### 2.3 The one named thing

For the packed protocol part 1 rests on mutual correlated agreement in the Johnson regime. The theorem I
found (2025/2055, Theorem 4.6) is stated for combinations by powers of one challenge over the code's field;
the protocol combines rows with independent challenges from an extension field. For plain correlated
agreement both variations are covered (2020/654 Theorem 1.6 for affine spaces, Remark 1.2 for extension
fields). For the *mutual* form over affine spaces in the Johnson regime I have a statement only for curves.
Either the affine form is in the literature (the reference [Hab25] of 2025/2055, or the generator lemmas of
WHIR §4.2, which I read only in the unique-decoding case), or the protocol switches the affected checks to
powers of one challenge, which costs a factor R ≈ 2^12.6 in the bound and is already included in the 2^-98
above. A second caution: at n = 100 the margin is thin, 67² = 4489 against n·D = 4400. One more key per
sharing (ℓ = 13) leaves the regime.

## 3. Why it is real: the mechanisms

### 3.1 The picture

Think of the n × R table of shares, one column per validator, one row per sharing. A check sums the rows with
random weights and asks whether the resulting row is a codeword. Three things can protect that test against
an adversary who erases up to f columns *after* seeing the weights:

- **Redundancy in the code.** If the honest columns over-determine a codeword by more than the adversary can
  erase, erasing columns cannot turn a non-codeword into a codeword except on few weights. This is the
  proximity gap. It runs out as the degree approaches the number of honest columns: at degree 2f there are
  2f + 1 honest columns and nothing over-determines anything.
- **Redundancy one level down.** A value of degree 2f that every validator *computes* from shares of
  degree f inherits their redundancy: once the degree-f rows are pinned down, the degree-2f polynomial is one
  fixed object, the 2f + 1 remaining honest values lie on it whichever 2f + 1 they are, and the adversary's
  choice of S selects nothing. Only a row that is *dealt* at degree 2f has no level below it.
- **Binding the columns.** If a column cannot be changed after the weights are known, there is nothing to
  choose after the coin, and the test is the static one.

The counterexample needs a dealt row of degree 2f: its error x^9 is on the *blind*. The squares x_m² are
derived, and no error can be put on them without putting one on a row of degree f.

### 3.2 Theorem 2: derived checks [PROVED]

**Lemma 1 (static soundness, any linear code).** Let V be a linear code on a set H of points, w_0, …, w_R
vectors on H fixed before γ is drawn uniformly from K^R, some w_b (b ≥ 1) not in V. Then w_0 + Σ γ_b w_b ∈ V
with probability at most 1/|K|. (This is `degree_check_sound` [READ]; the coset argument.)

**Theorem 2.** Let the dealt rows w_1, …, w_R of degree k₀ and a dealt blind w_0 of degree k₀ be fixed on H
before the coin, n − a − e ≥ 2f + 1, and let E_deg be the event that for some S ⊆ H, |S| ≤ e, the degree
check passes on H ∖ S while some row is not of degree k₀ on H ∖ S. Let 𝓛 be the set of tuples of polynomials
(p_0, …, p_R) of degree k₀ such that every w_b agrees with p_b outside one common set of at most e
validators, and L = |𝓛|. Let a derived check post, for validator j, the value
g_γ′(w_1(j), …, w_R(j), pt_j), where g_γ′ is a polynomial map with public coefficients that depend on a
challenge γ′, such that G_γ′(X) := g_γ′(p_1(X), …, p_R(X), X) has degree at most 2f for every tuple of
polynomials of degree k₀, and let the check accept the opened polynomial G iff Acc_γ′(G). Suppose that for
each fixed tuple p ∈ 𝓛 that violates the relation the check is for, Pr_γ′[Acc_γ′(G_γ′)] ≤ ε_st. Then the
probability that both checks pass for some late set S while the relation is violated by the polynomials that
the validators of H ∖ S hold is at most Pr[E_deg] + L·ε_st.

*Proof.* Outside E_deg, if the degree check passes with late set S then every w_b agrees on H ∖ S with a
polynomial p_b of degree k₀, so (p_b) ∈ 𝓛, and these are the polynomials that H ∖ S holds. For j ∈ H ∖ S the
posted derived value is g_γ′(p_1(pt_j), …, pt_j) = G_γ′(pt_j). The check accepts only if all n posted values
lie on a polynomial of degree at most 2f; that polynomial agrees with G_γ′ on the at least 2f + 1 points of
H ∖ S and both have degree at most 2f, so it *is* G_γ′, whatever the validators of A ∪ S post and whichever S
was chosen. So acceptance is Acc_γ′(G_γ′) for a tuple of 𝓛 fixed before γ′, and a union over 𝓛 gives the
bound. ∎

In the unique-decoding regime (k₀ ≤ f + a) the tuple is unique, L = 1. In the Johnson regime L is the list
size of the interleaved code at radius e/|H|, which is polynomial in n. All challenges of one session come
from one coin, and the proof allows that: γ′ may be revealed together with γ.

**The unpacked protocol.** Replace the family dealt at degree 2f by 13f more extracted rows b_{i,c}
(i < f, c < 13) of degree f, and let validator j use as its blind share for the square check, in
coordinate c,

    Z_c(pt_j) = Σ_{i<f} pt_j^(i+1) · b_{i,c}(pt_j).

Z_c has degree at most 2f and vanishes at zero by construction, so the check C2, whose only task was to test
that the dealt blind had this form, goes away with the family. C1 covers the new rows with the others. The
derived check is C3: G_γ′(X) = Z(X) + Σ_m γ′_m (x_m(X)² − y_m), accepted iff G(0) = 0, and for a wrong
announced square ε_st = 1/|K| by Lemma 1 with one point. With Pr[E_deg] from §1.3:

    ε_late ≤ (R((2e + f + 1)e + 1) + e)/3329^13 + 1/3329^13,      R = (rows of the session) + 13f.

*The blind still hides what it must.* Fix a corrupted set C of c ≤ f validators and let V_C vanish on its
points. Given C's shares, each b_{i} is b*_i + V_C·h_i with h_i uniform of degree at most f − c, so
Z = Z* + X·V_C·Σ_i X^i h_i, and Σ_i X^i h_i is uniform over the polynomials of degree at most 2f − c − 1
(the map from the h_i is linear and onto). The polynomial that the check opens is Z + Q with
Q = Σ γ′_m(x_m² − y_m), of degree at most 2f, zero at zero, and known to C at its own points, so
Q = Q* + X·V_C·q with deg q ≤ 2f − c − 1. Hence Z + Q is uniform over its coset given C's view: the opening
is simulated from C's shares alone, as with the dealt blind. [PROVED; the adaptive simulation theorems
`full_ext` and `dealt_ext` would have to be re-instantiated with this blind.]

*Why f rows and not two.* Each sharing of degree f has one coefficient the adversary does not know. The
opening shows f coefficients beyond what the adversary has, so the blind needs f unknown coefficients in K,
hence f sharings in K, hence 13f base rows. With two rows (X·b + X^f·a) the opening would leak 13(f − 1)
field equations in the bit candidates. A dealt sharing of degree 2f gets its f unknown coefficients from one
row, and pays for it with the missing redundancy. Cost: an extracted row costs each validator n/(n − f)
shares sent, so 13f rows are 960 B per validator per session at n = 100 and 3.9 kB at n = 400 [RAN §E4].

**The packed protocol.** Two families are dealt above D: the first component of the storage triple and the
blind of the opening fingerprint, both at D_c [READ `packed.rs` 380–395]. Both can be assembled: a uniform
polynomial of degree D_c with prescribed values on the ℓ slots is M + Z_slots·ρ with M dealt at degree D and
ρ at degree D_c − ℓ, and a uniform blind of degree D_c is b_1 + X^(ℓ−1)·b_2 with both at degree D (the same
count of unknown coefficients as above shows uniformity given τ corrupt shares). The bit candidates have no
degree check of their own today ("an error in any other surfaces in one of the checks below", `packed.rs`
25–26); Theorem 2 wants one, which is one more value per validator. With these three changes every dealt or
redistributed sharing has degree ℓ − 1, 2ℓ − 2, f, D_s or D, the first three in the unique regime and the
last two inside the Johnson radius at the paper's parameters. [INFERRED: I have not worked through the three
levels of the compressed square check, whose kings redistribute values between coins.]

### 3.3 A small computation that could have refuted Theorem 2 [RAN §C]

n = 7, f = 2, nobody corrupt before the coin, two late corruptions, one bit candidate with a square announced
wrong by 1, the blind assembled from two rows of degree 2, C1 over the candidate and the two blind rows. For
five error patterns on the blind rows the script counts *exactly*, over all p³ challenges of C1 and all p of
the square check, the pairs for which some late set passes both checks, and separately the challenges of C1
for which some late set passes C1 with a row still off degree:

| errors on the blind rows | p = 31: joint | 1/p + Pr[E_deg] | p = 61: joint | 1/p + Pr[E_deg] |
|---|---|---|---|---|
| none | 0.03226 | 0.03226 + 0 | 0.01639 | 0.01639 + 0 |
| one row, one validator | 0.04787 | 0.03226 + 0.03226 | 0.02042 | 0.01639 + 0.01639 |
| two rows, two validators | 0.04293 | 0.03226 + 0.06348 | 0.01910 | 0.01639 + 0.03252 |
| both rows, validators 3 and 6 | 0.04280 | 0.03226 + 0.06348 | 0.01912 | 0.01639 + 0.03252 |
| both rows, everywhere | 0.00161 | 0.03226 + 0.03226 | 0.00007 | 0.01639 + 0.00027 |

Every row is below the theorem's bound, the excess over 1/p is the degree check's own late term, and it falls
as 1/p². The same instance with a *dealt* blind passes at 19 to 21 of p challenges.

### 3.4 Theorem 3: binding [PROVED]

**Definition.** Let t_c be a moment before the coin at which every input of the checks is fixed in every
honest validator's state, and H_c the validators honest at t_c. A mechanism is *δ-binding for honest
committers* if, for every j ∈ H_c and every adversary that corrupts j after t_c and learns its state, the
probability that a check value is accepted from j other than the value u_j(γ) determined by j's state at t_c
is at most δ. (A value that is not accepted counts as missing, and a missing value aborts the attempt.)

**Theorem 3.** Under all-or-abort and a δ-binding mechanism, for a check whose accepted values must form a
codeword of a linear code V on the n points with V restricted to any n − f points still a proper test (for
Reed–Solomon: degree at most n − f − 1, with any linear conditions on the polynomial):

    Pr[ the check passes ∧ the rows restricted to H_c are not all in V|H_c ] ≤ 1/|K| + |H_c|·δ,

for every adversary that corrupts at most f validators at moments of its choice.

*Proof.* The rows restricted to H_c are fixed at t_c, before the coin. By Lemma 1 on H_c the vector
(u_j(γ))_{j∈H_c} is in V|H_c with probability at most 1/|K| if some row is not. If the check passes, all n
accepted values form a codeword; by binding the accepted values of H_c are the u_j(γ) except with probability
|H_c|·δ; so (u_j(γ))_{j∈H_c} is the restriction of a codeword. ∎

The statement is about H_c, which contains every validator that is honest at the end, so the conclusion is
the one the rest of the security proof consumes. The time of corruption appears nowhere: a validator
corrupted between t_c and the coin, or between the coin and the post, is in H_c and is bound; one corrupted
before t_c is outside H_c, as in the static theorem. The adversary's remaining move after the coin is to make
a value missing, which aborts the attempt and excludes that validator, and that is a move it has today.

Note what is *not* needed: binding of validators that were corrupt when they committed. That is the
difference between an argument of knowledge and what this protocol needs, and it is worth a factor of five
to eight in bytes (§4.2).

## 4. The design

### 4.1 Level 0: no commitment

- Unpacked: the assembled blind of §3.2. One family fewer, one check fewer, no round. **Bound 2^-124
  (machine-checked constant) at n = 100.**
- Packed: assemble the two families dealt at D_c, add a degree check for the bit candidates, keep D inside
  the Johnson radius (ℓ ≤ 12 at n = 100, ℓ ≤ 192 at n = 2000 hold). **Bound about 2^-98, on §2.3.**

### 4.2 Level 1, public: the 32 bytes and what must be added to them

*Before the coin (round Commit, same post as the coin commitment).* Validator j writes its W check inputs
over GF(3329) (its shares of every row that enters a bound check, including the blinds, and for the square
check the squares themselves) as m rows of ℓ′ values, appends t random values to each row, interpolates each
row to a polynomial of degree below k′ = ℓ′ + t, adds one random row of degree below k′ + ℓ′ − 1 whose values
on the ℓ′ slots sum to zero, evaluates all rows at N points, hashes each column with a salt and posts the
Merkle root: **32 bytes**.

*After the coin (round Check, with the check values).* j posts (i) the polynomial q = mask + Σ_r Γ_r·p_r,
where Γ_r interpolates on the slots the public coefficients with which the entries of row r enter one random
combination of the bound check values: k′ + ℓ′ − 1 elements of a field of at least 128 bits; (ii) the t
columns at positions derived by hashing (root, coin, check values, q), each with its salt and Merkle path.
Anyone checks that the slot sum of q is the same combination of j's posted check values, and that q agrees
at the t positions with the opened columns. This is the linear-constraint test of Ligero [READ ePrint
2022/1608 §4.2, Figure 3, Lemma 4.8] without its proximity test.

*Why the proximity test can go.* A validator of H_c encoded honestly, so the committed table is a codeword.
After corrupting it the adversary knows the whole table. To have a different combination accepted it must
post q′ ≠ q; two polynomials of degree below k′ + ℓ′ − 1 agree on fewer than k′ + ℓ′ positions, and the t
positions are fixed by a hash of q′, so each attempt succeeds with probability at most ((k′ + ℓ′)/N)^t
(Lemma 4.8 of 2022/1608 with e = 0). δ is that times the number of hash queries. No erasure is used: the
adversary may know every pad and salt.

*What it shows.* t columns masked by t pads per row, and one combination masked by the mask row: nothing
beyond the check value, by the zero-knowledge argument of Ligero for t opened columns.

*Size* [RAN §E1; 128 bits, Merkle paths with shared tops, challenge-field elements of 19.5 B]:

| check inputs W | code over GF(3329), N = 3328 | code over GF(3329²), N = 65536 | with the proximity test (binds any committer) |
|---|---|---|---|
| 12,400 (the two D_c checks of a 96-key packed session) | 19.0 kB (32 columns) | 16.7 kB (16 columns) | 109 kB |
| 50,000 (C3 of an 8-key unpacked session) | 36.1 kB | 28.7 kB | 169 kB |
| 100,000 | 53.0 kB | 39.4 kB | 220 kB |

The base field caps the code length at 3,328, which costs columns; over the quadratic extension symbols are
twice as long and the length is free. Per attempt and per validator, on the chain: 1.7 to 3.6 MB per session
at n = 100, 33 to 72 MB at n = 2000. No round is added. The audit's "32 bytes" is the first half of this.

### 4.3 Level 1, with erasure: one-time linear tags

The protocol assumes erasure and has a private channel per pair. That admits a carrier which a
proof-system view does not suggest.

*Deal round.* With its deal, j sends each validator i a fresh 32-byte seed s_ji, **drawn outside the tape
that the replay recomputes**. *Commit round.* j expands s_ji to a key Δ_ji ∈ GF(3329) and a pad stream β_ji,
computes for its W check inputs the tags τ_ji = Δ_ji·w_j + β_ji, keeps the tags and **erases s_ji, Δ_ji and
β_ji**. *Check round.* For each bound check value u = Σ_b γ_b w_b (13 coordinates), j sends i the 13
coordinates of T_ji = Σ_b γ_b τ_ji,b, point to point. *One more chain round.* Each i posts a bitmap of the
validators j for which T_ji ≠ Δ_ji·u_j + Σ_b γ_b β_ji,b, with u_j the value j posted. A value with f + 1 or
more rejections is not accepted (and so aborts the attempt).

*Binding.* Let j ∈ H_c be corrupted after the commit. The adversary holds w_j and the tags; for a validator i
that stays honest, β_ji is a pseudorandom pad it never saw, so Δ_ji is uniform given its view. To have i
accept u′ ≠ u it must send T′ with T′ − T = Δ_ji·(u′ − u), a guess of Δ_ji: probability 1/3329 per honest
verifier, one try. At least 2f + 1 verifiers are honest when they post their bitmaps, and u′ is accepted only
if at most f reject, so at least f + 1 honest verifiers must each be fooled:

    δ ≤ C(2f + 1, f + 1) / 3329^(f+1)       (2^-334 at n = 100; for f < 12 take the key in GF(3329²)).

An honest j gets at most f rejections and is never refused. On an abort the replay settles who lied: i
publishes the seed it received, which opens under j's signed round root.

*Size* [RAN §E2]: seeds 32 B per pair (3.2 kB per validator per session at n = 100, 64 kB at n = 2000), tags
19.5 B per bound value per pair (3.9 kB and 78 kB for the two D_c values), a bitmap of n bits on the chain,
one round. Memory: n·W field elements per validator between Commit and Check (1.9 MB at n = 100 and 37 MB at
n = 2000 for W = 12,400).

*Limits.* It binds honest committers only (a validator corrupt at the commit hands out keys it keeps), which
Theorem 3 says is enough. A verdict is a count of bitmaps, not a publicly checkable object, until a replay.
The seeds add a second erasure moment, before the coin, to the one before the opening.

### 4.4 Summary of what is committed, when, and at what size

| | before the coin | after the coin | rounds added | bound per attempt | rests on |
|---|---|---|---|---|---|
| Level 0, unpacked | nothing (13f rows of degree f replace 26 of degree 2f: +960 B sent at n = 100) | one check value fewer | 0 | 2^-124 at n = 100 | machine-checked late bound for degree f; Theorem 2 |
| Level 0, packed | nothing | one value more | 0 | about 2^-98 | §2.3 |
| Level 1, root | 32 B on the chain | 17–36 kB on the chain | 0 | 1/\|K\| + queries·2^-128 | random oracle; Theorem 3 |
| Level 1, tags | 32 B per pair, private | 20 B per value per pair, private; n bits on the chain | 1 | 1/\|K\| + n·2^-334 | PRG, erasure; Theorem 3 |

Level 0 is the fix for the protocols and parameters of the paper. Level 1 is what buys degrees above the
Johnson radius (§6).

## 5. Release: every share checkable by itself

### 5.1 What exists [READ]

The mechanism is on file as Route F in the workshop repository's lane report `lanes/L12-full-quorum/report.md`
§3.2 and in `docs/mpc-2f-mode.md` §3–4, with a salt correction in `docs/carbon-mining.md` (A3); and the packed
protocol already uses the same pattern for the shares of t̂ (`opening_commitment`, check value 5,
`opening_is_authentic`; theorem `authentic_opening_bound`). It is not built for stored shares. I add three
things: the proof under corruption at any moment, the placement in the session, and what it costs at
n = 2000.

### 5.2 Protocol, placed in the session

- *Deal.* One more family: per key, a mask μ_b of degree D_s over K_fp = GF(3329^m), every coefficient
  random.
- *Commit* (the stored blocks exist by then: `TReturn` precedes it in the packed session; in the unpacked one
  the shares of ŝ and r are linear in the rows). Validator j puts, per key b, the leaf
  H(session, j, b, salt_jb, μ_b(pt_j), stored share of (ŝ, r)) under one Merkle root in its commit post:
  **32 bytes per validator per session**, with a 32-byte salt per leaf.
- *Check.* j posts ψ_jb = ⟨ρ_b, share_jb⟩ + μ_b(pt_j), ρ_b from the coin. All n values of a key must lie on
  one polynomial Ψ_b of degree D_s, like any other check. A failure aborts and the replay names the liar:
  key generation has no private inputs, so Route F's separate dispute protocol (its step 7, "specified only
  in outline") is not needed. This is why the fingerprints belong *before* the wait Δ and the opening.
- *Erase.* j keeps, per key, its share, its mask share and its salt.
- *Release.* A vote is (share, mask share, salt, Merkle path). It is valid if it opens the leaf and
  ⟨ρ_b, share⟩ + mask share = Ψ_b(pt_j). Any D_s + 1 valid votes are interpolated. The key check remains as a
  sanity test.

### 5.3 Theorem 4: a valid vote is correct, whenever the corruption [PROVED]

Suppose the generation checks are sound in the sense of Theorem 2 or 3, so that the validators of H ∖ S hold
the values of fixed polynomials S_b (the shares) and M_b (the mask), of degree D_s ≤ 2f. Then for every key
and validator, a valid vote carries S_b(pt_j), except with probability L/|K_fp| (and a hash collision).

*Proof.* All n fingerprints are on one polynomial of degree D_s ≤ 2f that agrees with ⟨ρ_b, S_b⟩ + M_b on the
at least 2f + 1 points of H ∖ S, so Ψ_b = ⟨ρ_b, S_b⟩ + M_b, whatever A ∪ S posted. A validator of H_c hashed
its true share, and a valid vote opens that hash. A validator corrupt at the commit hashed some (σ′, μ′)
before ρ_b existed; its vote is valid only if ⟨ρ_b, σ′ − S_b(pt_j)⟩ = M_b(pt_j) − μ′, which for σ′ ≠ S_b(pt_j)
has probability 1/|K_fp| over ρ_b for each of the at most L candidate polynomials. ∎

This is the precise sense in which a commitment before the coin *does* help: the paper's objection, that
nothing is opened when a check passes, fails for a stored share, because the release is its opening, and the
fingerprint posted in between is the bridge. Neither half suffices alone. A fingerprint without a hash can be
met by a wrong share once ρ is public; a hash without a fingerprint binds a corrupt validator only to the
wrong share it chose.

### 5.4 What it changes at release

| | today | with anchors |
|---|---|---|
| released when | 2f + 1 votes agree (c + e ≤ f) | D_s + 1 votes are valid (c + e ≤ n − D_s − 1: 59 at n = 100, 1,206 at n = 2000) |
| decoder | unique, then list decoding at multiplicities up to 4, eight draws of weights, 5.5 s at n = 2000 with 666 wrong | interpolation |
| stored degree | at most ⌊((n − f)² − 1)/n⌋ (44; 889), r at f | any degree up to 2f, r included |
| a wrong vote costs its sender | evidence needs 2f + 1 witnesses | the signed vote and the anchor are the evidence: one witness |
| a validator that committed garbage | — | cannot produce a valid vote; it is an erasure, and silence stays absence, not evidence |

Within the fault model the two release conditions are both always met; the gain there is the decoder, the
evidence and the degree. Outside it (honest validators offline) the anchored release needs D_s + 1 votes
instead of 2f + 1.

### 5.5 The cost that the audit's sentence hides [RAN §E3]

The root is 32 bytes. The public record that makes a vote checkable is the fingerprint polynomial of each
key: n points, or D_s + 1 coefficients if one validator posts the polynomial and the others confirm their own
point (which is sound for D_s ≤ 2f by the same determination argument).

| | m = 2 (2^-23) | m = 4 (2^-47) | m = 11 (2^-129) |
|---|---|---|---|
| n = 100, D_s = 40, per key | 0.12–0.30 kB | 0.25–0.60 kB | 0.68–1.65 kB |
| n = 2000, D_s = 793, per key | 2.4–6.0 kB | 4.8–12.0 kB | 13.1–33.0 kB |

At n = 2000 a validator sends 943 B per key today, so the anchors are the largest item of the session unless
m is small. A small m is defensible: 1/|K_fp| is the chance that one wrong share, committed blind, passes; a
failure leaves its author unable to vote, and the key check still stands behind it. This is a parameter for
ember to set. A vote grows by the mask share, the salt and a path (35 to 48 B, plus 32·log₂(keys) B of path:
+224 B at 96 keys, +352 B at 1,536 keys, against shares of 195 B and 60 B). The record cannot be compressed
below about (D_s + 1) fingerprints per key by a combination across keys: a release opens one key, and a check
across keys says nothing about one key's entry for a validator that committed wrongly. [INFERRED]

## 6. Privacy against more than f

Three different statements hide under this heading, and the commitment relates to each differently.

1. **Stored keys, against validators corrupted after the session erased.** The stored degree can be 2f, which
   is privacy 2f − ℓ_s + 1 (66 of 100 unpacked). Release then has no redundancy at all, which is why it needs
   anchors (§5), and why `docs/mpc-2f-mode.md` asks for them. The stored sharing of degree 2f must also be
   *produced* soundly: either assembled from dealt sharings inside the Johnson radius, which are then erased
   (three per block at n = 100, about 0.65 kB per key [INFERRED arithmetic: 26 unknown coefficients needed,
   12 per sharing of degree 44]), or dealt at 2f with bound check values (§4.2, §4.3). The companion paper's
   release with a locked vote "needs a sharing of degree 2f, which the protocol of this paper does not
   produce"; this produces it.
2. **Generation, against validators that pool their views from the start while at most f deviate.** The
   packed engine has the parameter for this, though `Packed` ties it to the corruption bound today
   (`tau` is "the corrupt bound t of the session", `packed.rs` 10): a fresh sharing has degree
   D = τ + ℓ − 1, squaring needs 2D + 1 ≤ n members, and every opened polynomial must stay at degree at most
   2f. With ℓ = 1 that allows τ up to 49 of 100. Up to τ + ℓ − 1 < (2f + 1)²/n, that is τ = 44 at ℓ = 1, the
   dealt sharings stay inside the Johnson radius and Level 0 suffices; from 45 to 49 they do not, and the
   checks need Level 1. The price is liveness of an attempt: 2D + 1 members must answer, so the session
   tolerates n − 2D − 1 absentees (11 at D = 44, 1 at D = 49) before it aborts and excludes them. No theorem
   of the development covers this mixed adversary; the session models are stated for one threshold.
   [INFERRED throughout]
3. **2f from the start.** Not possible with information-theoretic multiplication (the L12 report cites the
   bound and costs an oblivious-transfer-based squaring at 0.4 to 2 MB per validator per key). A commitment
   does not change that.

So the one design is: the packed engine with τ, ℓ, ℓ_s and D_s as free parameters; bound check values where a
dealt degree exceeds the Johnson radius; anchors for every stored share. It gives release from D_s + 1 ≤
2f + 1 valid votes, stored privacy up to 2f, and generation privacy up to about n/2 − ℓ. The parameter that
the commitment unlocks is the degree, and degree is privacy.

## 7. Prior work, and what is new

- **Proximity gaps and adaptive corruption.** Ben-Sasson, Carmon, Ishai, Kopparty, Saraf (ePrint 2020/654):
  Theorem 3.1 and §8.1 are the paper's late-corruption theorem for degree t < n/3, with the remark that the
  alternative is a union bound over the sets that can be corrupted, which needs a field of size 2^Ω(n). That
  is exactly the dichotomy the stopped worker rediscovered. Not new here: the bound at degree f.
- **Mutual correlated agreement.** Arnon, Chiesa, Fenzi, Yogev (WHIR, ePrint 2024/1586) define it and prove
  it in the unique-decoding regime; Ben-Sasson, Carmon, Haböck, Kopparty, Saraf (ePrint 2025/2055, Theorem
  4.6) state it up to the Johnson radius with a number of bad challenges linear in n; Jo (ePrint 2026/1432)
  goes a bounded number of integer steps beyond [READ abstract, Definition 2.1, Theorem 2.3]. I have not seen
  it applied to the choice of packing width in honest-majority multiparty computation; I did not search for
  that beyond these papers.
- **Ligero** (Ames, Hazay, Ishai, Venkitasubramaniam, ePrint 2022/1608): the commitment by hashed columns of
  an interleaved code and the linear test. Its descendants (Brakedown, the polynomial commitments built on
  it, and the proximity tests above) change the code or the test, not the fact that the opening costs on the
  order of the square root of the witness. New here, as far as I know: that this protocol needs binding only
  for committers that were honest when they committed, which removes the proximity test.
- **Hash, then linear check, for one dealer.** Kate et al. (ePrint 2026/813) and Shoup–Smart (ePrint
  2023/536) [READ: the first only through the L12 report, the second abstract only]. Route F is the same
  pattern for a sharing that no single party knows.
- **Linear tags between pairs** are the BeDOZa representation (ePrint 2010/514, read only through the L12
  report's Route M), where delivering them needs oblivious linear evaluation. New here: with erasure the
  committer can generate the keys itself and forget them, so no such machinery is needed, and the threshold
  count lets the key live in the 12-bit field.
- **In-house.** Route F (L12), the anchored release plan (`docs/mpc-2f-mode.md`), the notes of the idea-1
  lane (`notes-from-01.md`: its Route A is §4.2 here, with the parameter search and the honest-committer
  observation added; its Route B, running the compressed square check in the unpacked protocol, is an
  alternative to the assembled blind that costs rounds).

New in this note, to be checked by somebody else: Theorem 2 and the diagnosis behind it (the failure needs a
*dealt* sharing without redundancy); the assembled blinds; Theorem 3 and its two carriers; Theorem 4; the
reading of the packed parameters against the Johnson radius.

## 8. What stands between this and a result

In order, cheapest decisive step first.

1. *Done here:* the counterexample reproduced, the toy refutation attempt of Theorem 2, the regime table.
2. **Unpacked repair in code** (a day): drop the second family from `Plan` for key generation, add 13f rows
   to the first, compute the blind share as in §3.2, delete the degree-2f family check. Test: the adversary of
   §1.2 with the challenge field shrunk to one coordinate in a test build, so that 126/3329 is visible; it
   must pass about 4 % of coins before and none after.
3. **Theorem 2 in Isabelle for the core session** (days): `core_late` exists in the stopped worker's scratch
   directory with the union term; with the assembled blind the square check's late term becomes 1/|K| and the
   deviation model loses the free error on the blind (`qerr` becomes a function of the row errors). The
   simulation side needs the uniformity argument of §3.2.
4. **Anchors** (days): the leaf, the mask family, the fingerprint in the check post, `release_with_anchors`,
   one-witness evidence. Then the count rule, the list decoder and `gs.rs` can go, which the repository's
   one-implementation rule asks for. Decide m.
5. **Packed, Level 0** (a week): assemble the two D_c families, add the degree check, write Theorem 2 with the
   list factor through the three levels of the square check. Settle §2.3 by reading the affine-space form of
   mutual correlated agreement or by switching those checks to powers of one challenge.
6. **A carrier for Level 1**, only if a degree above the Johnson radius is wanted (§6): the tags are a few
   hundred lines on the existing rounds; the root needs an encoder and a verifier.
7. **The mixed adversary** (f deviating, τ pooling) as a model, before any claim of privacy above f.

Measurements to take: chain bytes of the anchored session at n = 2000 for m ∈ {2, 4, 11}; time of the tag
verification at n = 2000 (n·13·W field multiplications per validator, about 3·10⁸ for W = 12,400).

## 9. What it would change

- **`papers/threshold-mlkem`.** The paragraph "The time of corruption enters the bound" and Result 3: the
  bound becomes a statement about every check of the unpacked protocol, with the protocol change of §3.2, in
  place of "we propose no change to the protocol"; the sentence about signed commitments stays true and gains
  its exception (release); the novelty claim for the late-corruption bound is replaced by the citation of
  2020/654 §8.1 and by Theorem 2. Section 5 (release) loses the count rule's cost paragraph and Result 7's
  list decoding if anchors are adopted. Limitations: "private against f" becomes a parameter.
- **`crates/pqtr-mpc`.** `protocol.rs`: one family and one check fewer. `packed.rs`: two assembled families,
  one check more, anchors in `Commit` and `Check`. `release.rs`, `gs.rs`: replaced by anchored interpolation.
  `Params`: τ and D_s free.
- **The companion paper** gains the sharing of degree 2f that its locked-vote release needs.
- **ember's aims.** Privacy against more than a third, asked for repeatedly, becomes a parameter with a stated
  price instead of a limitation; a wrong release share becomes self-incriminating (grief repellence); the
  release at n = 2000 loses a 5-second decoder.

## 10. What I read, ran and did not check

- Read in full: the paper's body and appendix; `Late_Check.thy`; the stopped worker's
  `Late_Square_Instance.thy`, its report `report-isa-mpc-6.md` and draft notes; the L12 report's verdict and
  §3.2 to §5; `docs/mpc-2f-mode.md`; `notes-from-01.md`; the audit's report. In `crates/pqtr-mpc`: the module
  documentation of `lib.rs` and `packed.rs`, `Params`, `Party::check`, both `check_values`, the opening
  commitment, the family layout around `packed.rs` 380–395. Not read: `Proximity_Gap.thy` and
  `Proximity_Ext.thy` (I took the statement from `Late_Check.thy`), `report-isa-mpc-4.md` and most of
  `report-isa-mpc-5.md`, `release.rs`, `gs.rs`, the compressed square check's code.
- Literature: as tagged in §1.3 and §7. Of 2025/2055 I read the abstract, §1.5 and the statement of Theorem
  4.6, not its proof; the bound 2^-98 is that statement evaluated, with the reduced rate k/n and M = 6,192.
- Ran: everything tagged [RAN], in 20 seconds on one core. The toy of §3.3 is exhaustive over challenges for
  five error patterns; it is not a search over all adversaries.
- Not checked: the three levels of the packed square check against Theorem 2; the list size L in the Johnson
  regime (I used that it is polynomial); the zero-knowledge of the linear opening with a mask row in this
  exact form; whether the simulator of the adaptive theorems goes through with an assembled blind and with a
  second erasure moment for the tags; any Rust.
