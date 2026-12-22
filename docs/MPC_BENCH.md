# Dealer-free threshold ML-KEM-768: what is implemented and what it costs

`crates/pqtr-mpc` generates stock FIPS 203 ML-KEM-768 keys with no dealer, among n validators of whom at most f = ⌊(n − 1)/3⌋ are corrupt, with identifiable abort. The design, the threat model, the tests and the open problems are in [reports/pqtr-mpc-fix.md](reports/pqtr-mpc-fix.md); the pairwise square masks, the restored privacy and distribution tests and the packing comparison are in [reports/pqtr-mpc-improve.md](reports/pqtr-mpc-improve.md). This page is the short version.

## What holds (model: synchronous network, ideal broadcast chain, signatures, static corruption ≤ f, random oracle)

- **Exact CBD₂ keys.** Bits come from square-and-open: b = (x/√(x²) + 1)/2. s and e are sums of verified bits, and t̂ = Â∘ŝ + ê is computed locally. libcrux validates, encapsulates and decapsulates every generated key in the tests.
- **Square shares are masked without dealing.** Only a rotating basis of 2f + 1 members sends square shares to each collector. Each share carries an additive sharing of zero over the basis, derived from pairwise seeds that travel with the deals, so the collector learns the sum x(0)² and nothing else.
- **Active security with identifiable abort before the output.**
  - Every dealt sharing is checked for degree, and for zero secret where required. The square relation y = x² is checked too.
  - Each check opens a blinded random linear combination over GF(3329¹¹), with challenges from a commit-reveal coin drawn after the checked values. A check is missed with probability ≤ 3329⁻¹¹ per check.
  - On failure, every party publishes its seed and its signed inbox and outbox for the discarded batch. Everyone replays everyone, and only parties whose signed traffic contradicts their own program are blamed.
- **No abort after t̂ is visible.** t̂ shares are posted on the chain and Reed–Solomon decoded at degree f; wrong or silent posters are slashed. The chain is the ek broadcast.
- **z is derived, not shared:** z = SHAKE256(domain ‖ ek ‖ ŝ). The released dk is a function of ek.
- **Release** decodes the 768 ŝ coefficients (1,152 B per vote) within the unique radius, which covers all f corrupt voters when the honest validators vote. It checks `KeyValid` and attributes the disagreeing voters. `InvalidShareEvidence` needs 2f witnesses.
- **Proactive refresh and cross-committee resharing** use the same checked preprocessing. Resharing opens W = X + M only after the masks are verified, and the opening never aborts.

## What it costs (measured, honest validators)

| n | f | B per validator per key | of which chain | release B per vote |
|---:|---:|---:|---:|---:|
| 16 | 5 | 22,072 (21,562 in a batch of 8) | 1,849 | 1,152 |
| 100 | 33 | 23,320 (21,475 in a batch of 8) | 1,361 | 1,152 |

Before the pairwise masks (commit `7f1dcab`): 38,249 and 38,553.

Raw output is in [MPC_BENCH.txt](MPC_BENCH.txt); reproduce with `cargo run --release -p pqtr-mpc --example mpc_bench`.
- Cost per validator is flat in n (n/(n−f) ≈ 1.5), plus 33 B per other validator per session for the pairwise seeds (1.6 kB at n = 100, shared by all keys of the batch).
- One dispute plus its re-run costs about 4× an honest run (88 kB per validator at n = 31, 102 kB at n = 100).
- n = 2000 was not run: the single-process simulation is O(n³) per key.

## What is not implemented

- **Packing** (several secrets per sharing), which the previous version claimed. It cut release to 8 B and generation to a few KB, but its transform pairs were never verified and its padding slots were unbound. That version was not actively secure, and its figures (7,899.7 B/key at n = 2000) came from a traffic model that charged for coin flips the code did not perform.
- **A privacy threshold above f.**
- **Signatures on protocol messages and networking**, which are modelled. Validator votes carry real ML-DSA-65 signatures.
