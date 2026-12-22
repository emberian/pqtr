# Dealer-free threshold ML-KEM-768: what is implemented and what it costs

`crates/pqtr-mpc` generates stock FIPS 203 ML-KEM-768 keys with no dealer, among n validators of whom at most f = ⌊(n − 1)/3⌋ are corrupt, with identifiable abort. The design, the threat model, the tests and the open problems are in [reports/pqtr-mpc-fix.md](reports/pqtr-mpc-fix.md); the pairwise square masks, the restored privacy and distribution tests and the packing comparison are in [reports/pqtr-mpc-improve.md](reports/pqtr-mpc-improve.md). This page is the short version.

## What holds (model: synchronous network, ideal broadcast chain, signatures, static corruption ≤ f, random oracle)

- **Exact CBD₂ keys.** Bits come from square-and-open: b = (x/√(x²) + 1)/2. s and e are sums of verified bits, and t̂ = Â∘ŝ + ê is computed locally. libcrux validates, encapsulates and decapsulates every generated key in the tests.
- **Square shares are masked without dealing.** Only a rotating basis of 2f + 1 members sends square shares to each collector. Each share carries an additive sharing of zero over the basis, derived from pairwise seeds that travel with the deals, so the collector learns the sum x(0)² and nothing else.
- **Active security with identifiable abort before the output.**
  - Every dealt sharing is checked for degree, and for zero secret where required. The square relation y = x² is checked too.
  - Each check opens a blinded random linear combination over GF(3329¹³), with challenges from a commit-reveal coin drawn after the checked values. A check is missed with probability ≤ 3329⁻¹³ per check.
  - On failure, every party publishes its seed, its inbox and its outbox for the discarded batch. Everyone replays everyone, and only parties whose committed traffic contradicts their own program are blamed.
- **Messages are authenticated by real signatures.** Per round, each party signs one Merkle root over its point-to-point messages with ML-DSA-65 and posts it on the chain; each message carries its Merkle path. A message that does not open under its sender's signed root of that round is ignored by its recipient and by the dispute.
- **Packed generation** (optional): one sharing holds one value of several keys, a stored block several coefficients of one key; votes shrink to 144 B at n = 100 and 9 B at n = 2000. Its checks, tests and measurements are in [reports/pqtr-mpc-pk.md](reports/pqtr-mpc-pk.md).
- **Erasure before the opening.** Once the checks have passed, every party erases its seed, rows and messages before anything of t̂ leaves it.
- **No abort after t̂ is visible.** t̂ shares are posted on the chain and Reed–Solomon decoded at degree f; wrong or silent posters are slashed. The chain is the ek broadcast.
- **z is derived, not shared:** z = SHAKE256(domain ‖ ek ‖ ŝ). The released dk is a function of ek.
- **Release** decodes the 768 ŝ coefficients (1,152 B per vote) within the unique radius, which covers all f corrupt voters when the honest validators vote. It checks `KeyValid` and attributes the disagreeing voters. `InvalidShareEvidence` needs 2f witnesses.
- **Proactive refresh and cross-committee resharing** use the same checked preprocessing. Resharing opens W = X + M only after the masks are verified, and the opening never aborts.

## What it costs (measured, honest validators)

Unpacked protocol (`Params::new`):

| n | f | B sent per validator per key | of which chain | release B per vote |
|---:|---:|---:|---:|---:|
| 16 | 5 | 30,686 (21,399 in a session of 8 keys) | 8,548 (2,581) | 1,152 |
| 100 | 33 | 67,405 (26,784 in a session of 8 keys) | 8,060 (2,096) | 1,152 |

Packed protocol (`Params::packed`; [reports/pqtr-mpc-pk.md](reports/pqtr-mpc-pk.md)):

| n | keys per sharing, stored width | keys in the session | B sent per validator per key | of which message bodies | release B per vote |
|---:|---|---:|---:|---:|---:|
| 16 | 2, 1 | 16 | 24,590 | 22,137 | 1,152 |
| 31 | 4, 2 | 32 | 12,870 | | 576 |
| 100 | 12, 8 | 96 | 4,514 | 3,913 | 144 |
| 2000 | 192, 128 | 1,536 | 943 | 456 | 9 |

All figures include the Merkle path of every message and the signed round roots, which are costs per session: a path on each point-to-point message, and one ML-DSA-65 signature per validator and point-to-point round (two rounds unpacked, seven packed). A message a party addresses to itself is no longer counted. Every validator also downloads all chain posts; with the signed roots that is 25 kB per key at n = 100 in a session of 96 keys and 28 kB per key at n = 2000 in a session of 1,536 keys.

Raw output is in [MPC_BENCH.txt](MPC_BENCH.txt); reproduce with `cargo run --release -p pqtr-mpc --example mpc_bench` (add `--n N --packed --keys K --detail` for one packed session split by round).
- Unpacked, the payload per key is flat in n (n/(n−f) ≈ 1.5). Packed, it falls roughly as 1/n once sessions are large; small sessions pay for the storage step and for the transport (the report's §6).
- One dispute plus its re-run costs 129 kB per validator at n = 31 and 255 kB at n = 100 unpacked; packed, 33 kB per validator per key at n = 100 with 12 keys.
- n = 2000 was run packed, once per size, with 192 and with 1,536 keys.

## What is not implemented

- **Resharing of packed shares to another committee, release anchors, a transport without per-message paths** (see the packed report's open items). The first packed version, which claimed 8 B votes and 7,899.7 B/key at n = 2000, was not actively secure and its figures came from a traffic model; the present packed protocol is a different one.
- **A privacy threshold above f.**
- **Networking and the chain**, which are modelled: messages are function calls, and chain posts other than round roots are attributed to their author by the chain.
