# Function release in Rust

## 2026-12-21 — Price-only clearing and checked preprocessing

**Summary.** Both fill modes and block orders run in a standalone Rust simulator with extension-field validity proofs. All 28 tests passed. Exact replay matched 4,096 same-price pairs and another 208 pairs with a rejected order. At 100 validators, 33 wrong or silent online posts left every decoded value unchanged. With 1,000 orders and 256 levels, online costs matched the model within 0.1 kB per validator. Checked preprocessing exceeded its upper estimates by 75% for unit clamping, 13% for hidden bits and 34% for blocks. Offline faults can abort before clearing. Private delivery, authenticated broadcast, ticket adjudication and unpredictable beacons remain ideal.

### Measured costs

Run `cargo run --release --locked` from this crate. The driver uses seed 20261221, 100 validators, f = 33, 1,000 orders, 256 levels, bisection and ticket priority. It checked the price and every owner's decoded fill against clear arithmetic. Prices were 153 for both unit books and 152 for the block book. The model columns come from sections 3 and 4 of [the Python cost table](../function-release/numbers.out).

| Mode | Online posts | Online kB / model | Release rounds / model | Offline kB / model | Offline rounds |
|---|---:|---:|---:|---:|---:|
| B, unit, owner clamps | 16,048 | 26.078 / 26.1 | 27 / 27 | 37.798 / 14.1–21.6 | 12 |
| A, unit, hidden bit and certificate | 23,027 | 37.419 / 37.5 | 31 / 31 | 1,477.824 / 728.3–1,306.1 | 12 |
| B, blocks of 0–255 | 13,048 | 30.989 / 31.0 | 27 / 27 | 179.603 / 76.8–133.7 | 15 |

Counts are **per validator per batch**. A post is one base-field element. Bytes are computed from actual message counts, packed at 13 or 19 bits per element and rounded up once per column. One broadcast counts once. Private sends count every other destination. This excludes owner orders, framing, signatures, beacon and consensus traffic, broadcast replication and retransmissions. Round counts follow data dependencies, with independent work at one height batched together. The simulator evaluates those operations serially and records round numbers. The beacon after private delivery is ideal and takes no extra height here.

| Mode | Private sends | Offline broadcasts | Double sharings extracted | Offline products | Online comparisons / products | Offline / rest, seconds |
|---|---:|---:|---:|---:|---:|---:|
| B unit | 17,820 | 5,440 | 5,293 | 3,068 | 8 / 1,016 | 0.621 / 6.470 |
| A unit | 683,694 | 225,736 | 230,614 | 209,280 | 1,008 / 4,005 | 18.923 / 6.959 |
| B blocks | 57,222 | 18,400 | 18,827 | 16,568 | 8 / 1,016 | 1.485 / 4.406 |

Times are a single release run of **all parties in one process**. Rest includes owner proofs, dealing, all validators' work and decoding. They do not estimate consensus latency or isolated validator CPU time.

The model charges 2.2–4 elements per table entry and 5.2–7 per triple. Here a double sharing costs about 2×99/67 private sends before audits. A product spends one pair and one broadcast. A triple spends three pairs and one broadcast. There are also audit, bit generation and rejection costs. For eight comparisons the original fixed eight spare tables cost 46.391 kB total offline for unit clamping and 268.855 kB for blocks. Using two spares for small batches in large fields and splitting the root of each digit tree locally reduced both totals and removed one round. Mode A provisions eight spares. Online, an endpoint or digit boundary can skip a product. Mode A skipped 11 of the model's 4,016 products, saving 22 posts.

### What runs

- `Config::simulate` uses the checked offline stock. `Simulation.public` contains the public transcript and padded results. `Simulation.pads` holds the separate owner-side state for testing. `Order::read` unpads an individual result. Never publish the simulation state or seed.
- The crate has its own workspace and lockfile. It uses the scheduler's Aggregate tag, slot and member types and the core SHA3/SHAKE functions. Route M's individual evaluations and field operations are private to the scheduler, and its public sum release uses another prime. The simulator models direct private Shamir shares of x, equivalent to y minus each share of the mask in the model. It does not call the scheduler's KEM, release sums or modify the scheduler.
- `proof.rs` interpolates two wires at zero and the M gate positions, shares their product quotient by the gate vanishing polynomial, and checks the identity at a fresh point outside 0..M. Unit proofs use GF(8191³), block proofs GF(524287²). The polynomial basis uses Xᵈ minus a non-dth-power. Every extension limb has its own base-field sharing. The degree check compresses every base coordinate, including proof limbs and the pad, with an independent extension challenge and a shared extension mask.
- The proof-point error bound for one fixed malformed input is 2M/(pᵈ − M − 1), about 9.35×10⁻¹⁰ for units and 1.93×10⁻⁹ for blocks. A separate consistency bound is D/(pᵈ − 1) for D compressed base coordinates (1,038 or 803). An inconsistent honest subset has a nonzero parity check polynomial in the challenge. These are per-attempt statistical bounds. The simulation fixes the book before drawing challenges. The deterministic seed only reproduces experiments.
- `field.rs` checks a full word directly or uses Berlekamp–Welch and recounts agreement. It requires 2f + 1 posts on one degree-f polynomial even with erasures. On a validity disagreement the model attributes a reproduced off-polynomial share to that order alone, assuming ideal ticket evidence. It can reject an undecodable order. Later undecodable openings stop the batch.
- `clear.rs` bisects on strict demand minus supply. Two digit tables answer the cyclic range query after opening a masked excess. Mode B opens the padded product of marginal quantity and remaining units. A marginal owner learns its signed turn and clamps locally. Mode A privately tests the turn for each unit, then checks conservation and each dot's demand condition with a random linear combination before opening padded fills. This base-field check has cancellation probability at most 1/(p − 1) for a fixed nonzero violation vector. It does not certify ticket priority.

### Offline protocol and assumptions

`prep.rs` models a static active adversary controlling at most f of 3f + 1 validators, with abort. All private inputs to the audits must be fixed before the beacon. Assume authenticated private channels and consistent broadcast with a deadline. A missing required offline message aborts. The implementation models complete rounds and checks received values. Transport and timeout handling remain external.

1. Each dealer privately sends evaluations of independent degree-f and degree-2f polynomials with the same uniform constant. For every audit it reserves a fresh sacrificial pair. After delivery, recipients broadcast the sacrifice plus a beacon-weighted combination of all usable pairs from that dealer. Check both degrees and equality of constants for every dealer. The sacrificed pair hides the combination, even given f local evaluations. For fixed malformed deliveries on honest positions, membership in this linear code passes one independent audit with probability at most 1/p. There are 11 or 8 audits respectively. All 2f + 1 honest points determine even the high-degree word, so corrupt broadcasters cannot change its constant on acceptance.
2. Locally mix n dealer columns by the first n − f rows of a Vandermonde matrix on distinct points. Any n − f honest columns span the output space. Conditional on corrupt evaluations, the honest contributions supply independent uniform secrets and the remaining free high-degree coefficients. Each pair is consumed once.
3. For a product, broadcast local products plus the high sharing of a fresh mask. Require degree 2f, reconstruct and subtract the low sharing. This detects up to f wrong broadcasts with abort. Generate triples from two random low sharings and one such product.
4. For random bits, open the reduced square of uniform x, discard zeros, and use (1 + x/√(x²))/2. Split each digit's prefix indicators by its successive bits. Reject the all-ones pattern by opening the product of the last two digit indicators. The remaining bit patterns index the Mersenne field uniformly. The mask is the weighted bit sum. Short stock aborts before any order-dependent opening. Tables and triples are popped by value.

This is a protocol argument and a simulator with fault injection. A full active simulation proof, restart and erasure rules, complaint handling, transcript binding, ticket encryption, consensus and settlement remain open. In particular, online correction does not guarantee offline availability. A production implementation needs independent private entropy, fresh one-use stock and a beacon tied to finalized deliveries and orders.

### Tests and mutation runs

`cargo test --release --locked --lib frel_ -- --nocapture` passed **28 tests**, zero failed or filtered. The first 20 below port the Python suite.

| Tests | Observed check |
|---|---|
| `matches_reference_random`, `matches_reference_exhaustive`, `blocks_match_reference`, `counts` | 200 unit books in both modes, 1,168 exhaustive unit runs, 150 random and 1,024 exhaustive block books, five message-count cases |
| `wrong_and_missing_posts`, `adversary_recomputes_honest_posts` | 40 books with two wrong or silent posts at every opening, three wrong stop the fixture, all honest posts reconstructed from two shares and the opening |
| `malformed_orders_are_rejected`, `malformed_blocks_are_rejected` | Seven malformed kinds each, 120 unit and 60 block batches. No shares exposed. Remaining fills match removal |
| `soundness_error_exhaustive`, `valid_order_validity_view_exhaustive` | GF(31) worst 0/25 dropping the remainder and 7/25 fitting six points, bound 10/25. GF(7) identical valid proof distributions at every eligible point |
| `gadgets_exhaustive`, `price_search_exhaustive` | Exact probability mass over every draw for four digit shapes, all products and all 584 books through three dots |
| `view_depends_only_on_the_price`, `view_of_blocks_depends_only_on_the_price` | 2,048 unit and 2,048 block pairs agree. All 48 and 24 cross-price attempts fail |
| `view_with_the_adversarys_own_orders`, `view_with_a_malformed_order_in_the_batch` | 64 books per mode grouped by price and owner answer. Another 208 pairs agree with one rejected order |
| `mutations_change_the_view` | Publishing excess breaks 284/512 pairs. Removing fill pads breaks 448/512 |
| `inconsistent_sharing_is_rejected`, `two_polynomials_decode_two_ways`, `without_validity_a_bad_order_gets_through` | Split order rejected in 90 runs. Unchecked it can open at either limit. Skipping validity lets a three-unit dot pass one certificate and fail another |
| `frel_fields`, `frel_quorum`, `extension_soundness`, `reject_bad_parameters` | Inverses, mixed errors and erasures, malformed order accepted at 0/45 quadratic and 0/339 cubic points over GF(7), invalid configurations refused |
| `frel_preprocessing`, `frel_bad_preprocessing_aborts`, `checked_stock_end_to_end`, `hundred_validator_faults` | Checked 20 digit tables and 24 triples. Mutating a dealt share, pair linkage or product broadcast aborted offline. Both modes cleared with checked stock. At n = 100 a three-order book gave identical decoded values with 33 wrong, 33 silent, or 17 wrong and 16 silent online posts |

The exact replay tests use the model's **ideal preprocessing distribution**. They fix the corrupt shares, translate free masks, recompute the quotient and compensate the degree mask when moving a pad. An ordinary replay of the moved tape must match the first run and the forced run on all posts, observed shares and pinned owner draws. These tests cover cubic proofs at toy size. They do not couple the private offline messages of two active executions.
