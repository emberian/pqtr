# Silent-OLE key generation: next build steps (designs to implement)

Written 2026-12-21 from the previous lane's final notes. This file is the specification for the
next implementation round. Read REPORT.md in this directory first (what is built and tested at
commit 3b1c0b3), then this file.

## State
- Last commit 3b1c0b3 builds and passes its suite (14 passed, 2 ignored).
- Two uncommitted edits are the start of step 2 and currently do not build:
  - src/field.rs: GF(3329^5) with modulus Y^5 + 4Y + 1 (irreducibility checked in Python, not yet
    in a test), its Frobenius, and GF(p^d) = GF(p)[Y]/(Y^d - nu) with nu the least non-residue,
    d in {1, 2, 4}.
  - src/corr.rs: each slot's mask m now lives in GF(p^d); it holds shares of c = x*m and
    mu = m^2, and has a `Deviators` result for the seed-generation replay. pcg.rs, protocol.rs and
    tests.rs have not been updated to match.

## Step 2 (do first): product check with failure probability at most 2^-40 per attempt
- Put the mask m in GF(q^4) (q = 3329).
- Each member commits once, before anything is opened, to its shares of y, c and M = sum_s mu_s,
  plus a Merkle root of its mu shares.
- Then everyone opens y and c, and anyone checks
  sum_{y != 0} c^2 / y + sum_{y = 0} mu_s = M.
- The mu shares of zero slots are opened against the Merkle root (without that binding a member
  could use those openings to absorb a modified slot).
- Expected: a modified slot passes with probability at most 2/q^4 (about 2^-46); 5 opened elements
  per sign, about 46 kB per member per key (today 27.7 kB).
- Generator side: x and four mask limbs, so xi moves to GF(3329^5); the 15 limb products come from
  xi * sigma^k(xi) for k = 0, 1, 2 (sigma the Frobenius): 5 point-function sets per pair with
  5-limb leaves instead of 2 sets with 2-limb leaves (expansion roughly 3-4x slower; measure it).
- Keep d = 1 in the exhaustive toy privacy check so its enumeration size does not grow.
- Tests: a modified slot is caught; honest runs pass; re-run the 14-test suite and measurements.

## Step 1: dealer-free seed generation (replaces the trusted-dealer stub)
- Each pair builds its point-function (DPF) keys with the Doerner-shelat distributed key
  generation. Positions are already XOR-shared because the group is Z_2^n; leaves hold one
  position, so there is no sub-slot product.
- Per tree level the two parties need two bit-times-string products; the payload and the final
  correction word come from Gilboa-style products, with the sign tau handled as T0 - T1.
- The only ideal component is a source of random OT correlations, clearly labelled as standing in
  for silent OT.
- No separate consistency check: an inconsistent point function spreads to almost every slot and
  fails the online checks. Every party's messages are a fixed function of its committed seed and
  the messages it received, so after an abort a replay of each pair's transcript names the sender
  of the first message that does not match.
- Reuse the current key format and expansion code; remove the dealer stub.
- Tests: an honest run produces the same keys/correlations as the stub did (same interface);
  a party that deviates in seed generation is named by the replay; an honest party is never named.

## Rules for this round
Engineering only: implement and test the two designs above. Commit in small green steps.
