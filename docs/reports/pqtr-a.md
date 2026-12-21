# pqtr-a: construction A, completed

2026-12-21. Scope: `crates/pqtr-sched` only; `pqtr-core`, `Cargo.toml` and
`Cargo.lock` are unchanged. Tags: [READ] source read, [RAN] command run with
its result, [INFERRED] my reasoning, not checked by running anything.

## Summary

- Seed and key now live in one leaf per slot, bound to the member. A release
  that passes the Keccak vote check either opens its wraps or is evidence
  against its member. The cold audit's permuted-tree attack (P1-1) and the
  copied-root attack (P2-1) are gone.
- Everything after the message key K is derived from K. Every opener
  re-encrypts the whole ciphertext and compares bytes. A malicious sender can
  no longer make openers disagree (P1-2).
- Access is now a monotone formula of threshold gates over several rosters.
  Each roster has its own slot, chain and registry, and nothing is shared
  between them. Sharing is linear over GF(2^16).
- Shared-randomness compression is not shipped. It would be about 8.7×
  smaller at n = 2000. I show two concrete breaks against it in this setting
  (§3).
- 26 tests pass. Nine mutations of the mechanisms were each killed by at
  least one test. The t−1 privacy property is checked exactly, as a GF(2)
  rank condition on the implemented share map, and no longer as a length
  check (P1-3).

## 1. One leaf per slot

Leaf = Keccak(`pqtr/v2/slot-leaf` ‖ member ‖ S ‖ Keccak(seed) ‖ Keccak(ek)).
The seed derivation also takes the member ID. `Commitment` has one `root`
[READ `src/schedule.rs`].

- A `Release` carries the seed and Keccak(ek). It costs 145 + 32d bytes,
  32 more than before. A `PublishedKey` carries ek and Keccak(seed).
- `Access` admits a release only if three checks pass: its path verifies,
  its key hash equals the policy's key hash for that member, and its seed
  regenerates exactly that key [READ `src/envelope.rs`, `admit`].
- Evidence covers every way an admitted-looking release can fail:
  - `Equivocation`: two releases in one round with different outcomes.
    Keccak only.
  - `DuplicateSlot`: two leaf openings for one slot at different indices.
    Keccak only. Such a pair is exactly the case of a release whose key hash
    differs from the published key's.
  - `FraudProof`: a single release whose seed does not regenerate its own
    committed key hash. This one needs ML-KEM.

  [INFERRED] Case analysis for a release that verifies against the root:
  - Same index as the published key: same leaf, so same key hash. Then
    either the seed regenerates the key and the release opens, or it is a
    `FraudProof`.
  - Different index: `DuplicateSlot`.
- An honest member cannot be framed. A forged key hash fails the path
  check, and an honest tree has no second leaf for a slot [RAN
  `honest_member_cannot_be_framed`].
- I did not add a slot-enumeration hash to `Commitment`, as the audit
  suggested. `DuplicateSlot` makes canonical indices unnecessary.
- Independent vector: `research/vectors.py` uses hashlib SHAKE256,
  PyCryptodome Keccak-256 and kyber-py ML-KEM key derivation. It reproduces
  the Rust root `bf92d72e…` and the equivocation digest `681f0efb…` over
  418 bytes [RAN `uv run --with pycryptodome --with kyber-py python3 -I
  vectors.py`; the Rust test `equivocation_bytes` passes with those
  values]. This also cross-checks libcrux key generation against an
  independent ML-KEM implementation.

## 2. Consistent decryption against malicious senders

Let h = D(header). The header binds:
- every roster slot;
- a policy digest over every member's (ID, count, root, Keccak(ek)) and the
  formula;
- the sender context.

From K and h the sender derives:
- gate g's coefficients, X(`coefficients` ‖ K ‖ h ‖ g);
- leaf l's encapsulation coins, X(`encapsulation` ‖ K ‖ h ‖ l);
- the body key.

Leaf l's wrap is the ML-KEM ciphertext ‖ (share ⊕ X(`wrap` ‖ ss ‖ h ‖ l)).
The per-wrap AEAD tag is gone, because the global check below subsumes it.

The opener does the following:
1. It admits releases until the formula holds.
2. At each gate it takes the first k satisfied children.
3. It decapsulates those leaves and interpolates up to K.
4. It recomputes **all** wraps from K and requires byte equality before
   opening the body (`envelope.rs`, `open`):

```rust
if check && self.wraps_for(&d, None)? != ciphertext[prefix.len()..end] {
    return Err(Error::Inconsistent);
}
```

`check` is false only in tests that show what it prevents. The public
`decrypt` passes true.

[INFERRED] Agreement argument:
- If the wraps equal the canonical wraps for some K*, then every admitted
  release decapsulates its canonical ciphertext under a key regenerated
  from its committed seed. So it yields the canonical share, unless an
  ML-KEM decryption failure occurs (δ ≈ 2^−164 per wrap, and the sender
  would have to grind K to hit one).
- Every qualified set therefore reconstructs K*, and the body result is a
  deterministic function of (ciphertext, K*).
- If the wraps are canonical for no K, every reconstructed K fails the
  comparison. All openers then return `Inconsistent`.
- Openers built from different key views of the same member get
  `WrongPolicy` before any cryptography, because the policy digest includes
  the key hashes [RAN, in `duplicate_slot_leaf_is_evidence`].

## 3. Multi-recipient compression with shared randomness: built, measured, broken, not shipped

**Papers read.**
- KKPP (eprint 2020/1107, local mirror) [READ]. Its mPKE is single-message
  (one M to all recipients). Remark 3.5 says insider corruptions are not
  considered. The lattice IND-CPA proof (Game 2) replaces every recipient's
  B_i with uniform, so it needs all keys honest and all secret keys hidden.
  Its FO transform gives every recipient the same K = H(M).
- Bellare–Boldyreva–Staddon (PKC 2003; full version from the first
  author's site) [READ §1.2, §4–6]. The model allows insider corruption and
  rogue keys, but only with a valid secret key supplied. The
  reproducibility theorem needs a perfect reproduction algorithm. The paper
  leaves open whether any scheme beyond the discrete-log family is
  reproducible.
- [INFERRED] LWE K-PKE is not reproducible. Simulating v' = t'ᵀr + e2' for
  another key from (u, v) requires e'ᵀr, and that depends on the unknown r.

**What our setting needs.** Each member gets a different share. Up to t−1
members' secret keys are known: the corrupted ones, plus honest seeds
released for the slot below threshold. That second case is allowed by the L4
secrecy game, design decision 2. Members choose their own keys, and nothing
checks well-formedness before release.

**The construction I built for measurement.** It is in
`research/shared_randomness.py`, using numpy with ML-KEM-768 parameters
k = 3, η = 2, du = 10, dv = 4, q = 3329.
- Each slot has one matrix A, and member keys are t_i = A s_i + e_i.
- The sender sends u = Aᵀr + e1 once, and v_i = t_iᵀr + e2_i + ⌈q/2⌋m_i
  per member.
- The intended wrapping was an FO-style transform of my own. It would
  derive r from K, and openers would re-encrypt after reconstruction, as
  in §2.
- Notion and assumption, had it been sound: multi-message IND-CPA against
  outsiders, from MLWE with N·k + k rows, following KKPP Game 2–3. Nothing
  covers insiders.

**The two attacks** [RAN `python3 -I shared_randomness.py`, seed 1]:
- **Rogue keys.** A member registers t = (333, 0, 0). From its own v it reads
  333·r_0 + ⌈q/2⌋m + noise. The candidates are spaced 333 apart against
  noise of about ±106, so it decodes r_0 exactly. Three such members
  together recover r. Result: `recover r exactly: True; honest recipients
  opened: 5/5`. Three corrupt members out of any t−1 therefore get every
  share, and so K.
- **Honest keys, opened members.** A member whose seed is known computes
  v′ − sᵀu′ − ⌈q/2⌋m = eᵀr − sᵀe1′ + noise. This is an equation over the
  integers, because nothing wraps mod q. It is an integer-LWE sample in the
  shared (r, e1′). Least squares over the opened members gives:

  | Opened members | r coefficients correct (of 768) | Unopened members decrypted |
  |---:|---:|---:|
  | 64 | 537 | 0/4 |
  | 128 | 677 | 0/4 |
  | 256 | 747 | 0/4 |
  | 512 | 765 | 0/4 |
  | 1,024 | 768 | 4/4 |

  At n = 2000 with t = 1334, 1,024 opened members is below threshold. Yet
  they decrypt every unopened member's share. With 512 opened, three wrong
  coefficients remain [INFERRED: a small search would fix them]. Lattice
  methods should need fewer [INFERRED, not run].

**Consequences.**
- Proofs that keys are well formed would stop the rogue-key attack but not
  the second attack [INFERRED].
- Noise flooding does not fit q = 3329. The flooding noise would have to
  swamp a signal with standard deviation of about 47, while total noise
  must stay below q/4 ≈ 832 [INFERRED].
- Small groups sharing u lose most of the gain. Even then, two rogue
  members in a group of three leave the third member's v protected only by
  rank-1 MLWE [INFERRED].

**Sizes** (one roster, 32-byte plaintext):

| n | Before (169 + 1140n) | Now (166 + 1120n) | Shared randomness (1,126 + 128n + 32), insecure here |
|---:|---:|---:|---:|
| 16 | 18,441 | 18,118 | 3,206 |
| 100 | 114,201 | 112,198 | 13,958 |
| 2,000 | 2,280,201 | 2,240,198 | 257,158 |

The "Now" sizes are [RAN] from the bench. The shared-randomness sizes are
arithmetic.

**Shipped encryption, and what is unproven** [INFERRED]:
- Construction: per-member FIPS 203 ML-KEM-768 encapsulation with coins
  derived from K, a one-time pad keyed by the KEM output, a linear secret
  sharing scheme over a threshold formula with K-derived coefficients, and
  a committing AEAD body.
- Intended notion: the L4 static-corruption secrecy game
  (`late = False`), with t−1 counted per roster slot. The assumptions are
  IND-CPA of K-PKE (from MLWE), the PRF, and X modelled as a random oracle.
  The random oracle is needed because coefficients and coins are functions
  of the encrypted key.
- Unproven:
  - the random-oracle step itself (a classical "until K is queried" hybrid,
    and in the QROM a one-way-to-hiding bound);
  - the formula LSSS privacy in general. It is checked exhaustively only on
    small formulas;
  - late opening;
  - agreement as a game. L4's `agreement_game` covers only "two different
    messages". It does not cover "opens for one set, rejects for another".

## 4. Heterogeneous access structures

`Roster::new(slot, members)` takes one registry's members for one slot.
`Formula` has `member`, `threshold`, `all`, `any` and `roster`, and a member
may appear at several leaves. `Access::new(rosters, &formula)` builds the
policy; `Access::threshold` is the one-roster case. [READ `src/policy.rs`]

Each gate shares with its own degree k−1 polynomial at x = 1..c. Gates and
leaves are in preorder, so one wrap goes to each leaf. The limits are 255
rosters, fan-out up to 65,535, depth 32, and 65,536 leaves.

I kept GF(2^16):
- every nonzero element is a coordinate, which covers 2,000-member gates;
- the 32-byte secret is 16 independent limbs;
- arithmetic is already masked and table-free.

GF(2^8) caps fan-out at 255. A prime field adds reduction for no gain.

[RAN] Tests:
- `guardians_and_validators` (integration test). 2 of 3 guardians, on
  chain 9, AND 3 of 4 validators, on chain 42, with overlapping member IDs.
  All 128 release sets open exactly when the formula holds.
- `policy::tests`. Exhaustive over every member subset of three formulas,
  one of them with repeated members. For each subset:
  - a plan exists exactly when the formula is satisfied;
  - an authorized set reconstructs K;
  - for unauthorized sets, rank(coefficient columns ∪ key columns) =
    rank(coefficient columns) over GF(2). The exposed shares are then
    distributed independently of K. For authorized sets the gap is exactly
    16 bits.

## 5. Tests and mutations

[RAN] `cargo test -p pqtr-sched`: 15 unit, 10 integration, 1 doctest, all
passing. Clippy with `-D warnings` and rustdoc with `-D warnings` are clean.

Each mutation was applied in place, tested with `--lib --test protocol`,
and restored. I compared the sources byte for byte against a backup
afterwards.

| Mutation | Killed by |
|---|---|
| M1a: K-derived coefficients set to zero | `subthreshold_coalition_learns_nothing_usable` |
| M1b: Horner drops the nonconstant terms | that test, both `policy` exhaustive tests, `subthreshold_shares_are_independent_of_the_key`, `arbitrary_subsets` |
| M2: no re-encryption check | `corrupted_share_is_rejected_by_every_opener`, `corrupted_unreleased_wrap_is_caught`, `foreign_coins_are_caught`, `wire_tamper` |
| M3: check only the opened wraps | the same four |
| M4: admit without regenerating the key | `mismatched_leaf_is_fraud` |
| M4b: admit ignores the key hash | `duplicate_slot_leaf_is_evidence`, `mismatched_leaf_is_fraud` |
| M5: leaf without member ID | `roots_are_member_bound`, `equivocation_bytes` |
| M6: policy digest without key hashes | `duplicate_slot_leaf_is_evidence` |
| M7: leaf without key hash | `honest_member_cannot_be_framed`, plus three encoding tests |

`subthreshold_coalition_learns_nothing_usable` checks the mechanism, not
the count guard. It decapsulates t−1 valid wraps, interpolates them as if
the threshold were t−1, and also tries each share alone as K. Every guess
differs from K and fails to open the body. M7 was first caught only by
encoding tests, so I added `honest_member_cannot_be_framed`.

## 6. Benchmarks

The full tables are in `docs/BENCH.md` [RAN, one `cargo bench` run plus one
filtered decrypt re-run].

| n | Encrypt | Decrypt |
|---:|---:|---:|
| 100 | 1.60 ms (1.71–2.00 ms before) | 3.67 ms (2.27 ms before) |
| 2,000 | 66.4 ms | 192.5 ms (47 ms before) |

The n = 2000 decrypt figure was measured before I removed a duplicate key
generation; I did not re-run n = 2000. The extra decryption cost is the
re-encapsulation of every wrap. The mixed case (2 of 3 guardians AND 67 of
100 validators) is 115,598 bytes, with 3.77 ms to decrypt.

## The cold question

*Can a malicious sender produce a ciphertext that some honest openers decrypt
and others reject, or that opens to different plaintexts for different release
sets?*

Before this change, yes. I reproduced it with
`corrupted_share_is_rejected_by_every_opener`, which flips one bit of member
0's share inside an otherwise valid wrap. With the check disabled [RAN]:
- selections that avoid member 0 return the plaintext;
- selections that include member 0 return `KeyCommitment`;
- all four releases in order [0,1,2,3] and in order [3,2,1,0] give
  different results.

Now, no. This holds up to an ML-KEM decryption failure on coins the sender
chose, or a hash collision [INFERRED, argument in §2]. The check is the byte
comparison quoted in §2. With it in place:
- every ordered selection of at least t of the 4 releases (60 orderings)
  returns `Inconsistent`;
- every opener catches a wrap corrupted for a member who never releases;
- coins off the derivation are caught too.

Mutations M2 and M3 remove or narrow the check, and the tests fail [RAN].

## What I did not do

- I did not prove anything. No Isabelle agreement game, no formula LSSS
  proof, no random-oracle or QROM argument for the K-derived coins.
- I did not run lattice attacks on the shared-randomness scheme with fewer
  openings, or try any noise-flooding parameter set.
- I did not re-run n = 2000 after the key-generation fix.
- No timing measurement or constant-time audit of the new code. The new
  code's comparisons are on public data; the share arithmetic is unchanged.
- No changes to `pqtr-core`. Its body tag is still `pqtr/v1/key-commit`.
- No on-chain verifier, registry or vote integration.
- The "slot enumeration in Commitment" fix was replaced by `DuplicateSlot`
  evidence.
- No check that two registries sharing a chain ID use disjoint member IDs.
  This is documented as a caller duty.
- Late corruption (selective opening) is unchanged and open.
