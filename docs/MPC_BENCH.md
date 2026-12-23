# Dealer-free threshold ML-KEM-768: what is implemented and what it costs

`crates/pqtr-mpc` generates stock FIPS 203 ML-KEM-768 keys with no dealer, among n validators of whom at most f = ⌊(n − 1)/3⌋ are corrupt, with identifiable abort. The design, the threat model, the tests and the open problems are in [reports/pqtr-mpc-fix.md](reports/pqtr-mpc-fix.md); the pairwise square masks, the restored privacy and distribution tests and the packing comparison are in [reports/pqtr-mpc-improve.md](reports/pqtr-mpc-improve.md). This page is the short version.

## What holds (model: synchronous network, ideal broadcast chain, signatures, static corruption ≤ f, random oracle)

- **Exact CBD₂ keys.** Bits come from square-and-open: b = (x/√(x²) + 1)/2. s and e are sums of verified bits, and t̂ = Â∘ŝ + ê is computed locally. libcrux validates, encapsulates and decapsulates every generated key in the tests.
- **Square shares are masked without dealing.** Only a rotating basis of 2f + 1 members sends square shares to each collector. Each share carries an additive sharing of zero over the basis, derived from pairwise seeds that travel with the deals, so the collector learns the sum x(0)² and nothing else.
- **Active security with identifiable abort before the output.**
  - Every dealt sharing is checked for degree, and for zero secret where required. The square relation y = x² is checked too.
  - Each check opens a blinded random linear combination over GF(3329¹³), with challenges from a commit-reveal coin drawn after the checked values. A check is missed with probability ≤ 3329⁻¹³ per check.
  - On failure, every party publishes its seed and its inbox for the discarded batch (each message once, by its recipient). Everyone replays everyone, and only parties whose committed traffic contradicts their own program are blamed.
- **A message that does not arrive does not end the session.** After every point-to-point round each party posts the senders it has not heard from, and each sender named posts the message on the chain. A complaint left unanswered excludes the sender (it was f² aborted sessions for free; [reports/pqtr-mpc-pk.md](reports/pqtr-mpc-pk.md) §9.2).
- **Silence is absence, not fault.** A validator with nothing on the chain where something was due (a coin, an answer, a dispute reveal, a post) is excluded from the re-run and listed as absent; one that a round reached late looks the same, so it is not slashed. Only a post that the chain shows to be wrong is slashable. Every aborted session excludes a validator that is corrupt or late; of those there are at most f, so at most f sessions are aborted, over the life of the committee's fault record, which outlives a session and a restart ([reports/pqtr-mpc-improve.md](reports/pqtr-mpc-improve.md) §12).
- **Messages are authenticated by real signatures.** Per round, each party signs one Merkle root over its point-to-point messages with ML-DSA-65 and posts it on the chain; each message carries its Merkle path and the 32-byte salt of its leaf. A message that does not open under its sender's signed root of that round is ignored by its recipient and by the dispute.
- **Packed generation** (optional): one sharing holds one value of several keys, a stored block several coefficients of one key; votes shrink to 195 B at n = 100 and 60 B at n = 2000. Its checks, tests and measurements are in [reports/pqtr-mpc-pk.md](reports/pqtr-mpc-pk.md).
- **Erasure before the opening.** Once the checks have passed, every party erases its seed, rows and messages before anything of t̂ leaves it. Refresh and resharing sessions erase too.
- **No abort after t̂ is visible.** t̂ shares are posted on the chain and Reed–Solomon decoded at degree f. Wrong posters are slashed. Silent ones are listed as absent and not slashed: a validator that finality reached late looks the same. The chain is the ek broadcast.
- **z comes from shared randomness:** with every key the session shares 34 uniform field elements r, never opened, and z is r read as an integer modulo 2^256. No hash: z is within 2^-143 of uniform to anyone with at most f shares. ek does not determine z; the anchors of the votes do, so the released dk is a function of the generation, not of ek.
- **Anchored release.** Every stored share is anchored by the session that made it: before the check coin each validator commits (one root per session) to a salted hash of its share of each key and a mask share; after the coin it posts the masked fingerprint ⟨ρ, share⟩ + mask; the fingerprints of a key must lie on one polynomial of the stored degree. A vote (share, mask share, salt, path) is valid if it opens its leaf and has its fingerprint, and any degree + 1 valid votes are interpolated: no decoder, no count rule. A valid vote is the generated share whenever its validator was corrupted, except with probability 3329⁻¹³. `InvalidShareEvidence` is one signed vote and the validator's anchor entry ([reports/pqtr-mpc-improve.md](reports/pqtr-mpc-improve.md) §14).
- **Proactive refresh and cross-committee resharing** use the same checked preprocessing. Resharing opens W = X + M only after the masks are verified, and the opening never aborts.

## What it costs (measured, honest validators)

**What stands.** Everything for n = 16 to 100, and both release tables, was measured again at
commit `615b990` (2026-12-22) with `sh crates/pqtr-mpc/research/bench.sh`. The byte counts of
honest sessions are unchanged from `b621674`: finality of rounds, the acceptance rule of the
release and the quorum of the opening add no byte to them. The row for n = 2000 key generation
was not run again and is stale, as it says itself. Times are from a loaded machine.

Unpacked protocol (`Params::new`):

| n | f | B sent per validator per key | of which chain | release B per vote |
|---:|---:|---:|---:|---:|
| 16 | 5 | 31,560 (21,568 in a session of 8 keys) | 8,548 (2,581) | 1,203 |
| 100 | 33 | 72,883 (27,519 in a session of 8 keys) | 8,060 (2,096) | 1,203 |

Packed protocol (`Params::packed`; [reports/pqtr-mpc-pk.md](reports/pqtr-mpc-pk.md)):

| n | keys per sharing, stored width | keys in the session | B sent per validator per key | of which message bodies | release B per vote |
|---:|---|---:|---:|---:|---:|
| 16 | 2, 1 | 16 | 24,776 | 22,182 | 1,203 |
| 31 | 4, 2 | 32 | 13,008 | | 627 |
| 100 | 12, 8 | 96 | 4,617 | 3,963 | 195 |
| 2000 | 192, 128 | 1,536 | 943 (measured 2026-12-21, before the rows of r and the leaf salts) | 456 | 60 |

All figures include the Merkle path and the leaf salt of every message and the signed round roots, which are costs per session: a path on each point-to-point message, and one ML-DSA-65 signature per validator and point-to-point round (two rounds unpacked, seven packed). A message a party addresses to itself is no longer counted. Every validator also downloads all chain posts; with the signed roots that is 25 kB per key at n = 100 in a session of 96 keys and 28 kB per key at n = 2000 in a session of 1,536 keys.

What these figures leave out, at n = 100 with 96 keys per session (the packed report's §9.8): the largest sender sends 2.7 times the mean; one aborted session and its re-run put 46 MB on the chain (of which 42 MB are the dispute reveals; 85 and 81 MB before a dispute published each message once), and there are at most f of them, each excluding a validator; a withheld message costs 0.4 to 3 kB on the chain (the message, its salt and its path) and no re-run; the fallback of the opening costs 9.7 kB per key on the chain; a member that takes part in an opening and then goes silent causes it once per fault record, after which it posts its own opening on the chain in every session (97 B per key); and 12 of the 100 members staying out of the opening cause it for as long as they stay out, because the king's claim is taken only from 89 members, which is what makes it safe whoever is late ([reports/pqtr-mpc-improve.md](reports/pqtr-mpc-improve.md) §13.3); and the 817 chain posts of a session that are not signed roots are charged their body only (with an ML-DSA-65 signature each: 28 kB more chain per key). A packed session is 34 chain rounds and the wait before the opening, an unpacked one 10; 11 and 2 of them are the slots for complaints, which are empty in an honest session.

**What a release tolerates**: with c validators missing and e voting wrong, the key is released if and only if c + e ≤ n − degree − 1: 66 of 100 and 1,333 of 2,000 unpacked, 59 of 100 and 1,206 of 2,000 packed at the default widths, against f (33, 666) under the count rule that the anchors replaced (tested on both sides of the boundary at n = 100 and n = 2000, `tests_anchor`). Release at n = 2000, packed, with all f votes wrong: 11.9 ms, where the list decoder took 3.5 s on the same machine; unpacked 111 ms. What the anchors add: per validator and key, 61 B sent unpacked (8 keys a session) and 38 B packed (96 keys), and 20 B of fingerprint per validator and key on the chain (2.0 kB per key at n = 100); a vote grows by 56 B and 32 B per level of its path (`crates/pqtr-mpc/research/anchor-bench-before.out`, `anchor-bench-after.out`). The tables above are from before the anchors.

Raw output is in [MPC_BENCH.txt](MPC_BENCH.txt); reproduce with `sh crates/pqtr-mpc/research/bench.sh`, or one table with `cargo run --release -p pqtr-mpc --example mpc_bench` (add `--n N --packed --keys K --detail` for one packed session split by round).
- Unpacked, the payload per key is flat in n (n/(n−f) ≈ 1.5). Packed, it falls roughly as 1/n once sessions are large; small sessions pay for the storage step and for the transport (the report's §6).
- One dispute plus its re-run costs 105 kB per validator at n = 31 and 210 kB at n = 100 unpacked; packed, 27 kB per validator per key at n = 100 with 12 keys.
- n = 2000 was run packed, once per size, with 192 and with 1,536 keys (on 2026-12-21; not run again after the changes of 2026-12-22, which add 34 rows per key, a tenth check value and 32 B per point-to-point message).

## What is not implemented

- **Resharing of packed shares to another committee, an attributable refresh of packed anchors, a transport without per-message paths** (see the packed report's open items). The first packed version, which claimed 8 B votes and 7,899.7 B/key at n = 2000, was not actively secure and its figures came from a traffic model; the present packed protocol is a different one.
- **A privacy threshold above f.** A plan for a mode at 2f is in [mpc-2f-mode.md](mpc-2f-mode.md).
- **Networking and the chain**, which are modelled: messages are function calls, and chain posts other than round roots are attributed to their author by the chain.
