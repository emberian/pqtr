# Construction A under late corruption

2026-12-22. Lane: late corruption (paper 3, first limit).

**Result.** Construction A is secret against an adversary that chooses whom to open and whom to
corrupt after it has seen the ciphertext, in the random-oracle model, from IND-CPA security of the
KEM. There is no attack. The loss is a sum over the leaves of the policy, with no factor in the
number of oracle queries. The core of the proof is machine-checked (Isabelle/CryptHOL, theory
`Secrecy_Adaptive`, theorem `adaptive_secrecy`); section 7 says exactly which parts are checked
and which are on paper.

The coordinator's sketch was right in outline. Section 4 lists what had to change: the loss, the
assumption, one step that the sketch skipped (privacy of the sharing against adaptive opening),
and the order of the two oracle hops.

## 1. The scheme and the two oracles

Notation follows `crates/pqtr-sched/README.md` ("Wire contract") and paper 3, §3.

* A member's key for an atom (member, tag or member, ticket) is `(ek, dk) = KeyGen(σ)` for a
  64-byte seed σ. It publishes `ek` and `H(σ)`, and commits both in a Merkle leaf. We write
  `pk = (ek, H(σ))` and treat the pair as the public key (a *labelled* key). The Merkle root is
  a public function of the labelled keys and adds nothing to the adversary's view.
* A sender draws K, computes the header digest h, and for leaf l of the formula
  `m_l = D(K, h, l)`, `(c_l, ss_l) = Encaps(ek_l; m_l)`,
  `wrap_l = c_l ‖ (sh_l ⊕ P(ss_l, h, l))`, with the shares `sh_l` of K under coefficients
  `D(K, h, g)` and the body under the key `D(K, h)`.
* `P` is SHAKE256 with label `pqtr/v2/wrap`. `D` stands for the three labelled SHAKE256 calls
  keyed by K (`coefficients`, `encapsulation`, `body`).
* A member releases σ. An opener regenerates the key from σ, decapsulates, unmasks,
  interpolates K and recomputes every wrap.

**Model.** `P` and `D` are independent random oracles, independent of anything inside the KEM.
(The labels and input lengths separate them from ML-KEM's own SHA-3 calls; that separation is an
assumption of the model, not something proved.) One query to `D` at (K', h') returns all
coefficients, all coins and the body key for that point, which is at least what the labelled
calls of the code return.

## 2. The game

Fixed before the keys exist: a well-formed formula F over atoms, a set `O₀` of atoms opened from
the start (members corrupted before key generation, and seeds already released), and inside it a
set of *rogue* atoms whose keys the adversary chooses. `O₀` does not satisfy F.

1. Every honest atom gets a fresh seed. Stage 0 of the adversary receives all labelled public
   keys and the seeds of `O₀`, and outputs a context, the rogue keys, two messages and a state.
2. The challenger seals one of the two messages under F.
3. Stage 1 receives the ciphertext and three oracles, in any order and number:
   * `Pad(ss, h', l)` and `Der(K', h')`, the two random oracles;
   * `Open(a)`: if a is a listed honest atom and `S ∪ {a}` does not satisfy F, return the seed
     of a and add a to the opened set S (initially `O₀`); otherwise refuse.
4. Stage 1 outputs a guess.

Corrupting a member is a sequence of `Open` calls for the atoms it still holds. The refusal rule
is the only restriction, and it is the one that makes the question meaningful: an adversary
allowed to open a satisfying set decrypts.

The advantage is the difference of the probabilities of output 1 for the two messages.

## 3. Theorem and proof

**Theorem 1 (late corruption, independent seeds, one ciphertext).** Let the stage-1 adversary
always terminate and ask at most `q_D` points of `Der` and `q_P` points of `Pad`. Then

    Adv ≤ Σ_{b∈{0,1}} Σ_{l ∈ leaves(F), atom(l) ∉ O₀} ( Adv^{ind-cpa}_{KEM}(R_{l,b}) + q_P / |SS| )
          + 2 q_D / |𝒦| + Adv^{ot}_{body}(B)

where `R_{l,b}` and `B` are explicit reductions, each running the adversary once, `|SS| = 2^256`
is the number of KEM shared secrets and `|𝒦| = 2^256` the number of message keys. IND-CPA is for
the labelled KEM: key pair from a fresh seed, public key `(ek, H(σ))`, fresh uniform coins, the
shared secret real or random. Nothing is assumed about the KEM under a rogue key, and leaves of
`O₀` cost nothing.

*Proof.* Write `kk_l = ss_l` for the shared secret of leaf l in the challenge.

**G0** is the game. Since stage 0 has no oracle, the oracle values that the sender uses, the tuple
`ρ = D(K, h)` and the pads `r_l = P(kk_l, h, l)`, are fresh, and we draw them at the start.

**G1 (ideal).** Change the oracles in two places:
* `Pad(kk_l, h, l)` returns `r_l` only if atom(l) is opened at the time of the query; otherwise it
  answers lazily like any other point;
* `Der(K, h)` answers lazily, like any other point.

Define two events. `bad₁`: some `Pad(kk_l, h, l)` is asked while atom(l) is not opened. `bad₂`:
`Der` is asked at (K, h). G0 and G1 are the same experiment until `bad₁ ∨ bad₂`, both are total,
so for each challenge bit

    | Pr[G0 ⇒ 1] − Pr[G1 ⇒ 1] | ≤ Pr_{G1}[bad₁] + Pr_{G1}[bad₂].                            (1)

What G1 does after a bad event is free. We let its `Open` refuse everything once `bad₁` has
happened. Then in G1 a leaf at which `bad₁` happened is never opened afterwards.

**Lemma A (embedding).** For a leaf l with a = atom(l) ∉ O₀, let `E_l` be the event that
`Pad(kk_l, h, l)` is asked while a is unopened. Then
`Pr_{G1}[E_l] ≤ Adv^{ind-cpa}(R_{l,b}) + q_P/|SS|`.

`R_{l,b}` receives `(pk*, c*, k*)`. It generates every other seed itself, gives `pk*` as the key of
a, runs stage 0, draws K, the coefficients, coins for the other leaves, the pads and a body key,
and builds the ciphertext with `c*` at leaf l (all other leaves, including rogue copies of `pk*`
at other atoms, it encapsulates itself). It answers stage 1 as G1 does, with `k*` in the place of
`kk_l`. It keeps a log of every `Pad(k', h, l')` asked while atom(l') is unopened and outputs
whether `(k*, l)` is in the log. It cannot answer `Open(a)`; if asked, it hands out a seed of its
own that does not match `pk*` and marks a as opened.

If `k*` is the encapsulated key, `R` and G1 are the same experiment until a is opened. In G1 the
event `E_l` implies that a is never opened (the rule above), so `Pr_{G1}[E_l] = Pr_{G1}[E_l ∧ a
unopened] = Pr_R[E_l ∧ a unopened] ≤ Pr[R ⇒ 1 | real]`. If `k*` is random it is independent of the
run until the adversary names it, so `Pr[R ⇒ 1 | random] ≤ q_P/|SS|`. Members never decapsulate on
this path, so the reduction needs no decapsulation oracle: chosen-plaintext security is enough.
`bad₁` is the union of the `E_l`, so `Pr_{G1}[bad₁] ≤ Σ_l (Adv^{ind-cpa}(R_{l,b}) + q_P/|SS|)`. No
leaf and no query index is guessed. ∎

**Lemma B (the wraps do not commit to the shares).** In G1 one may draw the wrap values `w_l`
uniformly, build the ciphertext from them, and let the oracle answer `Pad(kk_l, h, l)` for an
opened leaf with `w_l − sh_l`. This is G1 exactly (substitute `r_l = w_l − sh_l`; the pad is
uniform and enters only through the wrap and that answer). After the substitution, G1 reads the
shares only at leaves whose atom is opened at the time of the read.

**Lemma C (adaptive privacy of the sharing).** In G1 the distribution of everything the adversary
sees, and of the final oracle state, does not depend on K.

Fix a set T of atoms. Let `G1_T` be G1 with an `Open` that aborts the experiment when the opened
set would leave T. The runs of G1 that end with S ⊆ T are exactly the runs of `G1_T`, and `G1_T`
reads the shares only at leaves of T. If T does not satisfy F, the shares at the leaves of T have
a distribution that does not depend on K (privacy of the formula sharing, `share_private`), so
`G1_T` has the same distribution for every K. The opened set of G1 always contains `O₀` and never
satisfies F, so every run ends in some such T; and the part of the distribution with final set
exactly T is a restriction of the runs with S ⊆ T. Summing over T gives the claim. This is an
exact identity: adaptivity costs nothing against a perfectly private sharing, but it has to be
argued, because no single reshuffling of the coefficients works for all T at once. ∎

**Lemma D.** `Pr_{G1}[bad₂] ≤ q_D/|𝒦|`. By Lemma C the final table of `Der` is independent of K,
and it has at most `q_D` entries. ∎

**The body.** In G1 the body key is a fresh value used once, and the challenge bit enters only
through the body. The two versions of G1 differ by `Adv^{ot}_{body}(B)`, where `B` runs stage 0,
names the associated data and the two messages, and finishes G1 with the challenge body. ∎

Add (1) for both bits and the body step.

## 4. The sketch, point by point

| Sketch | Verdict |
|---|---|
| Pad derivation as a random oracle on (shared secret, digest, position); bad event = a pad query at a challenge leaf not yet opened | Correct, and it is the right bad event. The log must be kept by time of query, not by final state. |
| "Until bad, the shares of never-opened leaves are hidden, so secrecy follows from share privacy" | Correct but incomplete. Static share privacy is about a fixed set. Against adaptive opening one needs Lemma C. It is exact, with no loss. |
| "Leaves opened later are fine because the reduction generated those keys honestly" | Correct. The reduction is also the sender, so it knows every shared secret but one and never needs to program an answer: Lemma B replaces programming by a change of variables. |
| "Bound bad by guessing the leaf and the query index; loss leaves × queries" | Too pessimistic. No guess is needed. A union bound over leaves gives a sum of n advantages, and with IND-CPA of the KEM (real-or-random shared secret) the reduction *checks* whether its challenge secret was asked, so there is no factor q. The factor q appears only if one assumes one-wayness instead. |
| "One-wayness or IND-CPA?" | IND-CPA of the KEM, the same assumption as the static theorem. One-wayness would suffice at a loss of `q_P` per leaf. |
| GGM tree | See 5.1. The embedded atom is fixed per reduction, so the static puncturing theorem applies; no adaptive constrained-PRF argument is needed. The tree term moves inside each leaf's bound. |
| Commitment and the published seed hash | See 5.2. The reduction publishes the label it is given; the assumption is IND-CPA of the labelled KEM. |
| K-derived values and the consistency check | The derivation oracle is the second oracle. Its hop cannot be done first: one needs the ideal pads to argue that K is hidden. Both hops are one until-bad step with the event `bad₁ ∨ bad₂` (1). The re-encryption check gives the adversary a way to test a candidate K, which is a `Der` query at (K, h), that is `bad₂`. |
| Rogue keys | Covered: rogue atoms are in `O₀`, their keys are arbitrary, including copies of honest keys. |
| Many ciphertexts under one key, other senders | See 5.4. |
| Multi-challenge | See 5.4. A factor in the number of challenge ciphertexts. |

## 5. Extensions (paper arguments)

### 5.1 Seeds from the member's tree, and the punctured master

In the code the seeds of one member are leaves of a GGM tree, and corrupting a member reveals its
state: the nodes it still holds. `Open` for a member's atom is answered from its tree, and
`Corrupt(i)` returns the state, which counts as opening every atom the state still covers (the
refusal rule applies to that set).

Only Lemma A changes. `R_l` needs member i's tree without the seed of a. Fix l, stop the run when
a is opened (by then `E_l` is decided), and replace the nodes beside the path to a and the seed of
a by independent uniform values. That is the forward-security theorem of the punctured tree
(`puncture_forward_secure`, paper 3 Theorem 2) at the fixed position a. From the nodes beside the
path the reduction derives every other seed of member i, every release, and every state of
member i that does not cover a. A state that covers a opens a, where the run stops.

**Theorem 2.** With tree-derived seeds, Theorem 1 holds with `Adv^{ggm}_l` added to the term of
each leaf, the bound of `puncture_forward_secure` for the path of atom(l).

The position is fixed per reduction, so the super-polynomial loss known for adaptively chosen
punctures of GGM (Fuchsbauer, Konstantinov, Pietrzak, Rao, ePrint 2014/416) does not arise. The
global replacement of all policy seeds used by the static `ggm_secrecy` is not available here: a
later corruption must return a master consistent with every seed.

Erasure: an atom that a member punctured before it was corrupted is not covered by the returned
state and is not opened by the corruption. That is the forward-secrecy claim of the lanes; it
holds for members that erased, as before.

### 5.2 The seed hash

The static game omits `H(σ)` (paper 3, §6.4). Here the KEM is abstract and its public key may
carry the label, so Theorem 1 covers the published hash once the assumption is read as IND-CPA of
the labelled KEM. That advantage is at most the plain IND-CPA advantage of ML-KEM plus
`q_H/2^256` in the random-oracle model for H: the seed is `d ‖ z`, the encapsulation key depends
on `d` alone, and `z` enters only the decapsulation key, which no party uses before the seed is
opened (argument of `docs/reports/pqtr-tickets-proof.md`). The step from the plain to the labelled
KEM is reported as checked in `Tickets.thy` (`labelled_cpa`; not read by this lane), and that
theory's locale already takes the public key as (ek, label). The random-oracle bound for the hash
term is on paper.

### 5.3 A policy chosen after the keys are seen

Theorem 1 fixes F before key generation. If the adversary chooses the policy in stage 0, the
reduction must place its challenge key before it knows the policy. The union bound is then over
the honest atoms that may appear in a policy (every committed key of every honest member in
scope), one reduction per atom and occurrence. The loss is that number, N, in place of the number
of leaves. (Correction, 22 December 2026, lane `consA-rest`: an earlier text said here that the
code refuses a policy that repeats a key, so that occurrences are one. That is false: `Access::new`
refuses a repeated key among roster members, but a formula may put one member at several leaves
(`policy.rs`, test `repeated_members_and_nesting`), and each leaf has its own encapsulation. The loss
is N times the largest number of leaves one key holds, not N.) We know no way
around the factor N; it is the usual cost of many keys with corruption.

The answer of `Der` holds coefficients per gate and coins per leaf, so its form depends on the
shape of the policy, and `Secrecy_Adaptive_Hash_Policy` restricts its family to one shape for
that reason. For a policy of any shape the point (K', h') already separates them: h is the digest
of the header, the header contains D(policy), and the policy encoding contains the formula
(`crates/pqtr-sched/README.md`, "Policy = ... || formula"). Two policies of different shapes
therefore query different points unless the header map collides, and `Der` can be read as one
random oracle whose answer at (K', h') is parsed by the shape that h commits to. The bound gains
the collision advantage of the header map. `Tickets_Policy` makes the shape part of the oracle
point for the same reason (22 December 2026).

### 5.4 Many ciphertexts

* *Other ciphertexts with known plaintexts*, by any sender, to the same keys: the adversary can
  make them itself, since sealing is a public operation. They add nothing.
* *Ciphertexts by the adversary*: members never decapsulate, so they get no answer before the
  seed is released, and after that the adversary decapsulates on its own.
* *Several challenge ciphertexts* (left-or-right on each, opened set unauthorized for every
  challenge policy): a hybrid over the `Q_c` challenges reduces to Theorem 1, the reduction
  sealing the other challenges itself through the oracles. The bound is multiplied by `Q_c`, with
  `q_D` and `q_P` increased by the reduction's own queries (one `Der` and n `Pad` points per
  challenge).
* *Oracle queries before the challenge*: Theorem 1 as mechanized gives stage 0 no oracle. With
  oracle access before the challenge, `bad₁` and `bad₂` also count a hit before the ciphertext
  exists; the reductions already cover that (they hold `k*` from the start, and K is drawn
  independently), and the same bound holds with `q` counting all queries.

### 5.5 What is not covered

Quantum queries to either oracle. Summed (linear) release, where members decapsulate ciphertexts
of others and the assumption is IND-CCA. A member that keeps or leaks state it should have erased
counts as opened. Decapsulation failures do not enter secrecy.

## 6. Other modes and the function-release design

**Ticketed lanes.** Same theorem, with atoms (member, ticket) and Theorem 2's tree term for the
ticket's path. It covers what Proposition 3 of paper 3 left out: corruption between the ciphertext
and the resolution. A member corrupted before it erased the lane opens its atom for the excluded
ticket; the claim holds while those atoms, with the rogue ones, do not satisfy the policy. After
resolution every member may be corrupted: their states no longer cover the ticket. The loss
includes the factor of 5.3 when the challenge ticket is chosen after the keys are seen (M tickets
per member and tag), as in Proposition 3.

**Release to a recipient.** The body key is a `D`-type hash of `(K, ss_R, h)`. Against a party
without a satisfying set, including the recipient, the proof is unchanged: the body key is an
oracle value at a point that contains K. This is the direction that paper 3 lists as not proved;
it now has a paper proof and no mechanization. The other direction (`recipient_secrecy`) already
gives the adversary every seed.

**Function release (paper 4, "Adaptive corruption is open").** Paper 4 needs a simulator that
opens a corrupted validator's ticket keys to shares it had not yet chosen, and asks for "a
non-committing wrap, or one whose key derivation is a programmable random oracle". Construction
A's wrap is the second kind, and Lemmas A and B are the statement paper 4 needs for the channel:
* Lemma B: the simulator can publish uniform wrap values, and on corruption or blame release the
  true seed and define the pad as wrap minus whatever share it then needs;
* Lemma A: this fails only if the pad point was asked before the key was released, with
  probability at most `Adv^{ind-cpa} + Adv^{ggm} + q_P/2^256` per wrap to an honest validator.

So the conjectured "term for the channel" is that sum over the wraps to honest validators, and
blame (releasing a ticket key) is an `Open` call, which the simulator answers with the real seed.
What this does *not* give is paper 4's theorem: that is a simulation statement about the whole
protocol, and its simulator must also produce consistent shares at corruption time, which is a
property of the MPC and not of the channel. We claim the channel lemma only.

## 7. What is machine-checked

Theory `Secrecy_Adaptive.thy` (876 lines), in the `Consensus_Release_A` development next to
`Secrecy_ROM.thy`, with `Secrecy_Adaptive_Instance.thy` (27 lines) for the locale's instance: a
two-of-two policy with nothing opened at the start, over GF(3329), with trivial KEM and body as in
`Instances.thy`. Locale
`secrecy_adaptive` is `secrecy_rom` with the wrap type equal to the share type (the static
theory's `mask` parameter is not used; the mask is the pad oracle).

| Theorem | Says |
|---|---|
| `orc_until`, `adaptive_until_bad` | Inequality (1): real and ideal game differ by at most the probability of `bad₁ ∨ bad₂` in the ideal game |
| `sampf_shift_bind`, `irun_shift` | Lemma B |
| `orcI_view_until`, `irun_indep` | Lemma C: the ideal run has the same distribution for every message key (uses `share_private`) |
| `ideal_bad2` | Lemma D: `q/|𝒦|` |
| `orc_seed_until`, `arunE_leaf`, `ideal_leaf` | Lemma A, real half: `Pr[E_l] ≤ Pr[cpa_game True (cpa_redA l b)]`, with the reduction `cpa_redA` an explicit definition |
| `ideal_aead` | The body step, as an equality with the one-time body game of `Secrecy.thy` |
| `adaptive_secrecy` | Theorem 1 in the form below |

`adaptive_secrecy` states, for a lossless stage 1 whose runs ask at most q points of `Der`:

    adaptive_adv 𝒜0 𝒜1 ≤ Σ_{i<|leaves|} aleaf i True + Σ_{i<|leaves|} aleaf i False
                          + 2·q/|𝒦| + aead_adv (aead_redA1 𝒜0) (aead_redA2 𝒜1)

    aleaf i b = cpa_adv (cpa_redA l_i b 𝒜0 𝒜1) + Pr[cpa_game False (cpa_redA l_i b 𝒜0 𝒜1) ⇒ True]
                if atom(l_i) ∉ O₀, else 0

**On paper, not checked:**
1. The second half of Lemma A: `Pr[cpa_game False (cpa_redA …) ⇒ True] ≤ q_P/|SS|`. The theorem
   carries this probability as an explicit term. In that game the challenge key is uniform and
   the reduction uses it only to compare with keys the adversary names.
2. Everything in section 5: tree-derived seeds and the punctured master (Theorem 2), the bound
   for the labelled KEM, adversarial choice of the policy, several ciphertexts, oracle access
   before the challenge.
3. Section 6.

**Modelling choices to know about.** The oracle values the sender uses are drawn at the start of
the game instead of at the challenge (stage 0 has no oracle, so this is the same experiment; the
identification is by inspection, not a lemma). The query bound is a premise on the runs, as in
`rom_secrecy`. The ciphertext has the shape of `enc_with` with the mask replaced by addition of
the oracle's pad; it is not formally linked to `Scheme.enc_with_is_seal`. The KEM is abstract.
The ideal game's opening oracle refuses after `bad₁`; that is a game used in the proof, not the
security game. `spmf_eq_by_index` is a small general lemma that overlaps in purpose with
`bind_spmf_split_finite` of the `MPC_Adaptive` session, which this session does not import.

## 8. Build

Built on the Mac (Isabelle2026, AFP 2026-12-20, `-o threads=4`) from a private copy of the theory
tree, under lane-private session names: `LC_Threshold` (Sqrt_Bits, Exec_Stop, Threshold_Release,
Shamir), `LC_Base`, `LC_A` (Primitives, Formula_Sharing, Construction_A, Secrecy, Secrecy_ROM) and
`LC_Late` (Secrecy_Adaptive, Secrecy_Adaptive_Instance, with GF3329 and Sqrt_Bits_3329 loaded from
the first directory). Last run: `Finished LC_Late (0:00:11 elapsed time, 0:00:25 cpu time)`, exit
code 0. The copied theories were byte-identical to the workshop tree's at the end of the lane,
apart from the session qualifier in two import lines. The two new files contain no `sorry`, `oops`
or `axiomatization`.

Not done: the session `Consensus_Release_A` itself was not built with the two theories in it.
Other lanes have unbuilt work in that session and the heap store is shared. The two theory names
were added to that session in the workshop `ROOT` (two lines, after `Instances`); the workshop tree
was not committed. The first build of `Consensus_Release_A` that includes them is the check that
they also load next to the theories this lane did not copy.

## 9. What the papers may claim

Paper 3: secrecy against late corruption holds in the random-oracle model from IND-CPA of the KEM,
with a loss linear in the number of leaves (or of committed keys, if the policy is chosen after
the keys); core machine-checked for independent seeds and one ciphertext; tree, seed hash, several
ciphertexts and tickets by paper argument. The exact replacement sentences are in
`papers/silent-release/OUTLINE-NOTES.md`.

Paper 4: the channel is non-committing in the random-oracle model, with a stated per-wrap term.
The adaptive privacy theorem itself stays open.

## References (local copies)

* Hazay, Patra, Warinschi, *Selective Opening Security for Receivers*, ePrint 2015/860
  (`~/archive/IACR-eprint-mirror/2015/860.pdf`): the receiver-side notion; our game is the
  indistinguishability form in which the challenge is never legitimately opened.
* Bellare, Dowsley, Waters, Yilek, *Standard Security Does Not Imply Security Against
  Selective-Opening*, ePrint 2011/581: why IND-CPA alone, without the oracle, would not be enough
  for a simulation notion.
* Jaeger, Tyagi, *Handling Adaptive Compromise for Practical Encryption Schemes*, ePrint 2020/765:
  adaptive compromise needs an ideal model for simulation; programming the oracle at opening.
* Heuer, Poettering, *Selective Opening Security from Simulatable Data Encapsulation*, ePrint
  2016/845.
* Boneh, Waters, ePrint 2013/352; Kiayias, Papadopoulos, Triandopoulos, Zacharias, ePrint
  2013/379; Boyle, Goldwasser, Ivan, ePrint 2013/401: puncturable PRFs from GGM.
* Fuchsbauer, Konstantinov, Pietrzak, Rao, *Adaptive Security of Constrained PRFs*, ePrint
  2014/416.

Only the first pages of these were read in this lane, to confirm what each is; the proof above
does not depend on them.

## 10. Second pass, 2026-12-22: what moved from paper to checked

Lane consA-sync. The theory `Secrecy_Adaptive` was rewritten and `Secrecy_Adaptive_GGM` added; sections 1
to 9 above describe the first version and are left as written. Where they differ from this section, this
section holds.

**The game changed.** Stage 0 now has both random oracles, and the sender takes its values from the oracles
at the challenge: a point that stage 0 asked keeps its answer. Key material is abstract (a key state, a seed
per atom, opening queries that each cover a set of atoms), with two instances: one independent seed per
atom, and the members' puncturable trees. Stage 0 may make the opening queries that stay inside the set
opened from the start.

| Item (section) | Was | Now |
|---|---|---|
| Second half of Lemma A, `q_P/|SS|` (7, item 1) | explicit probability in the theorem | checked: `cpa_redA_random`, `exec_random_key`. The theorem has the closed term `2 (qp0 + qp1) δ` per honest leaf, δ the largest probability of one KEM key under the uniform-key distribution (2^-256). |
| Oracle queries before the challenge (5.4, last item) | on paper | checked. Both bad events count stage 0's queries. `qd0`, `qp0` are stage 0's derivation and pad queries, `qd1`, `qp1` stage 1's; the bounds are query bounds on the two stages. |
| "Drawn at the start, by inspection" (7, modelling choices) | by inspection | gone: the challenge reads the tables (`rsel`, `pfix`). |
| Tree-derived seeds and the punctured master, Theorem 2 (5.1) | on paper | checked: `adaptive_secrecy_ggm`. The adversary asks for single tree nodes; a node opens every atom of that tree whose path does not diverge from the node's. Corrupting a member is one such query per node it holds. The tree term is inside each leaf's term: `puncture_forward_secure` at the spine to the leaf's atom. |
| Ciphertext not linked to `Scheme.enc_with_is_seal` (7) | not linked | `act_is_enc_with`: the game's ciphertext is `enc_with` with the mask "add the pad", for every pad function. Composing with `enc_with_is_seal` is one more step that was not written as a lemma. |
| The seed hash (5.2) | "reported as checked in `Tickets.thy`" for the step to the labelled KEM; bound on paper | `adaptive_secrecy_labelled`: Theorem 2 for the KEM whose public key carries any fixed function of the seed, each IND-CPA term replaced by the plain KEM's plus two hiding terms (`labelled_cpa`). **Still on paper:** the hash as an oracle in the adaptive game, and the bound `(q_H + n)/2^256` per hiding term. |
| Policy chosen after the keys (5.3) | on paper | on paper |
| Several challenge ciphertexts (5.4) | on paper | on paper |
| Section 6 (tickets, recipient, function release) | on paper | on paper. Ticket atoms satisfy the tree locale's hypotheses (paths of one member's atoms diverge pairwise); no instance theory was written. |

**The theorem, tree instance.** For a lossless stage 1 and the four query bounds:

    Adv ≤ Σ_{l, atom(l) ∉ O₀} ( Adv^{cpa}(R_{l,1}) + Adv^{cpa}(R_{l,0}) + 2 (qp0 + qp1) δ
                                 + Adv^{ggm}_{l,1} + Adv^{ggm}_{l,0} )
          + 2 (qd0 + qd1) / |𝒦| + Adv^{ot}_{body}(B)

`Adv^{ggm}_{l,b}` is `T.gb` of the spine to the atom's path for a test built from the adversary: one
advantage against the tree generator per bit of the path and one against the seed expansion. For an atom
with an independent seed it is zero.

**Corrections to the text above.**
* Section 3, Lemma A: `R_l` no longer "hands out a seed of its own" when asked to open its atom. It holds a
  punctured view and cannot answer a query that covers the atom; the proof only needs its output to be
  settled by then, which `arunE_leaf` shows.
* Section 5.1 says `Corrupt(i)` "returns the state". In the checked game the adversary asks node by node and
  may be refused part of a state; it gets at least what a corruption gives.
* Section 5.1, erasure: the statement assumes an erased node is gone. `Master::puncture_prefix` used to take
  the nodes out of its list before dropping them, which wiped the moved copies and freed the buffer with the
  old values in it; it now builds the new list from copies and drops the old one in place.
* Section 5.4, last item, said "the same bound holds with q counting all queries". Checked, with the pad
  term counting pad queries of both stages and the derivation term derivation queries of both stages.
* Stage 0's context, rogue keys and messages cannot depend on seeds that the adversary *chose* to open before
  the challenge: the set opened before the challenge is fixed in advance. Not covered, not claimed above.

**Build.** Lane-private sessions on the bench host: all three theories check (`Secrecy_Adaptive`,
`Secrecy_Adaptive_GGM`, `Secrecy_Adaptive_Instance`), with instances for every locale. Details and log lines
are in the lane's part report (`report-isa-consA-sync.adapt.md`, workshop tree).
