# pqtr-sparse

## What it is

Sub-quadratic (`O(n)` total, `O(1)` per validator) dealer-free threshold key and pool dealing for
large BFT committees (`n = 4 ..= 196,608`). A self-selected cohort of about 390 one-shot dealers
replaces dense all-validator `O(n^2)` dealing.

- `sortition`: an exact Binomial and Hypergeometric tail calculator (`cohort_params`,
  `cohort_params_censored_leader`, `vandermonde_cohort_params`) and two post-quantum hash-based
  sortition regimes over WOTS+C one-time ticket keys (`w = 16`, 1,184-byte signatures):
  1. **One-shot erasing sortition** (`YosoErasingVoter`): a winning dealer signs once under a
     forward-secure indexed VRF and wipes its dealing seed and batch state before transmitting.
  2. **Anonymous-roster zero-erasure sortition** (`AnonTicketSecret`, `ShuffledTicketBoard`,
     `AnonDealerCredential`): each validator generates its own ticket secret and submits only the
     32-byte leaf to a threshold shuffle. A ticket proves membership and a win without naming
     the seat, so an adaptive adversary with budget `f >> m_deal` cannot target the cohort, and
     nothing is erased. A `TicketGuard` keeps the one-time key to one statement, and two tickets
     of one slot on different headers are checkable evidence (`AnonDoubleTicket`).

  The cohort is a `RankedCut`: tickets ordered by sortition value, at least `m_qual_min` and at
  most `m_qual_max` of them. A validator votes for a cut only if it omits no ticket the validator
  has seen ranking below one of its members (`TicketView::vote_on`). Under that rule the cohort
  floor against a censoring proposer is the uncensored `m_qual_min = 81` at `2^-128`.
- `ntt_shamir`: `O(n log n)` degree-`f` Shamir evaluation over `Z_q`
  (`q = 268,369,921 = 4095 * 2^16 + 1`) up to `2^16 = 65,536` seats in one radix-2 transform and
  up to `196,608` seats over three cosets, with `O(k log^2 k)` Lagrange interpolation at zero.
- `pool`: Module-LWE threshold signing key and pool ceremonies (`SparseLatticePool`) in which no
  dealer publishes `A s^(d) + e^(d)` or `A p^(d) + p'^(d)`; only the summed value opens, at
  `X = 0`. Each seat's summed share is bound by a BDLOP commitment under a 32-byte Merkle root, a
  partial signature opens its own two leaves, and the `9,256`-byte signatures verify under
  `pqtr_sign::lattice::verify` unchanged.
- `packed_kem`: an executable sparse packed dealing session for ML-KEM-768 key generation over
  `GF(3329^2) = GF(3329)[u]/(u^2 - 3)`: Bluestein chirp-Z evaluation at all seats, envelopes under
  signed Merkle roots, Ligero pre-coin binding of each seat's shares, a public low-degree test,
  Vandermonde extraction, and reconstruction, with per-validator byte models.

## What is real and what is assumed

Computed and checked by this code:

- Binomial and Hypergeometric tails by a mode-anchored scaled-exponent recurrence with outward
  rounding and geometric tail bounds (`sortition.rs`).
- Ticket issue, verification, ranking, cut assembly, the voting rule, cut certificates and
  double-ticket evidence. An exhaustive test runs every cut a proposer could assemble past the
  voting rule.
- Radix-2 and 3-coset `Fft32` Shamir evaluation and Newton remainder-tree interpolation
  (`ntt_shamir.rs`), with the roots of unity and an 8-point transform pinned to the values
  mechanized in `PanZk.Bushel.SparseDealing`.
- Key and pool ceremonies end to end: envelopes bound to signed headers, the published key equal
  to the sum the dealers' secrets define, partial signatures that open committed shares, blame
  certificates, and the bridge into `pqtr_sign::lattice::SeatSigner`.
- A packed dealing session end to end, including rejection of a dealer whose polynomial has the
  wrong degree and of openings that do not match a seat's commitment.

Assumed or modelled:

- The ticket shuffle. `simulate_ticket_shuffle` applies a known permutation; a deployment runs a
  threshold shuffle whose output order no party knows and which admits one leaf per seat.
- Sender-anonymous delivery of dealings. A ticket hides its seat, but a seat that receives a
  dealer's envelope over a direct link learns who sent it. The anonymity the zero-erasure regime
  rests on needs envelopes to travel the way tickets do (posted encrypted per seat, or mixed).
- Dissemination, for the rank-prefix rule: honest tickets reach the validators before they vote
  on a cut. Without it the rule gives nothing and `cohort_params_censored_leader` applies.
- The ceremonies run in one process. A dealer's well-formedness beyond the header binding (short
  secrets, degree-`f` shares of a key or pool dealing) is not proved to the seats, and the packed
  session's degree test is the optimistic path: it rejects a bad session and does not say whether
  a dealer or a seat caused it.
- Votes on a cut are signed with the committee's own scheme; `CutCertificate` takes its verifier.
- Transport and envelope encryption are typed records with exact wire-byte accounting.

## How to run

```sh
cargo check -p pqtr-sparse --all-targets
cargo test -p pqtr-sparse
cargo run --release -p pqtr-sparse --example sparse_bench
```

`research/bench.out` is a saved run of the benchmark on one isolated core; `HANDOFF-SPARSE.md`,
section 5.4, reads it.
