# Notes for the crate's engineering lane, from the `usable.md` lane

`usable.md` §4 is the ordered list of crate changes with their tests. These notes are what touches your work
(small-committee profiles, durable state, runs at full degree) directly. Nothing in the crate was changed by
this lane.

## Durable state

What must be written to stable storage before it is used, so that a restart cannot undo it (`usable.md` §3.5):
- G1: the record computed for each closed session number (the first one; never replaced).
- G2: pool locks (pool ↦ identity) at the moment ω is signed.
- G3: the echo record, keyed **both** by pool (σ ↦ digest) and by assignment number (u ↦ digest). The echo
  digest gains u and the pool record's digest (`usable.md` §3.5). A restart without it abstains, as today, for
  every pool and every u assigned when it stopped.
- G4: the `RecordEcho` of the DKG record, before vk.
- The ratchet states of the pairwise envelope keys (E2), per ordered pair, at the lowest session still needed.

What must **not** be persisted, or must be erased from storage at the stated time (E1, E2; Theorem A-large
needs it): a dealing's randomness, secrets, blinding vectors, masks, polynomial coefficients, salts and
plaintext openings (erase at the end of round 1); a dealer's envelope keys and its outgoing ratchet states
older than the lowest session whose answer round is open (erase at o + 3R). Today `deal_seed` derives every
dealing from the validator's long-term `seed`, so any copy of `seed` is a copy of every dealing; after E1 the
seed must not feed dealings at all. What a dealer keeps instead: the n committed ciphertexts of each session
(for `Missing` answers and Rule 7), 9.57 MiB per session at n = 100.

Nothing requires erasing the pool share or the long-term share for adaptive security (`usable.md` §2.4, the
table under Hyb2); keep erasing the pool share after ζ as today.

## Small-committee profiles (n = 4, f = 1 and n = 7, f = 2)

- Theorem A-small multiplies the static bound of your profile by C(n, f) = 4 and 21. The static bound is read
  off your parameters: (C4) with m_h ≤ n − 2f = 2 and 3 is what sets σ_p. If you want the adaptive bound at a
  target level, budget log₂ 4 = 2 and log₂ 21 = 4.4 bits for it.
- Claims at these sizes use pad mode P (replicated pseudorandom sharing): 6,144 B and 20,160 B of pad
  material per claim of three attempts; a seat expands 12,288 and 61,440 field elements per attempt
  (`usable/sizes.out`).
- `v3s::masked_combinations` for a pad dealing of d = 4096 coordinates gives t₁ = 4 at both sizes (mode D, if
  you test it there); for a Prep dealing it is 5.
- Prep headers gain 32·n bytes of key commitments (E4): 128 B and 224 B.

## Runs at full degree

The adaptive tests of `usable.md` §4 items 2 and 3 need only a corruption hook (`Validator::corruption_view()`)
and one session; they do not need d = 4096. The padded-release tests (item 10) should run once at d = 4096 with
the real profile, n = 4 or 7, because the pad is a full ring element and `KeyValid` uses the real bounds.
