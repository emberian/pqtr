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

## 2026-12-22 — Real delivery, signed rounds, preprocessing with identifiable abort, settled shows, opened beacon

**Summary.** The ideal components of the previous section are now protocol messages built on pqtr-core and pqtr-sched: private delivery, authenticated rounds, preprocessing with blame, ticket adjudication and the beacon. The network is still simulated in one process. All 47 tests pass. The exact view tests run on real sealing, admission, signed rounds and the opened beacon; their preprocessing is still the ideal distribution, for the reason given below. At n = 100, 1,000 orders and 256 levels, one ML-DSA-65 signature per round costs more than everything else a validator posts: 93.9 kB over 28 rounds against 26.1 kB of values for unit orders. A 16-way search cuts this to 10 rounds and 33.5 kB for 31 kB more preprocessing. On chain an order takes 279 kB, and its reservation receipt another 169 kB.

### What is now real

1. **Private delivery** (`seal.rs`, `world.rs`). Each owner reserves the lowest free ticket of a ticketed lane: a funded request in one block, a receipt of ⌊n/2⌋ + 1 validator acknowledgments (ML-DSA-65) in the next, through pqtr-sched's `Resolver`, `Admission`, `Acknowledger` and `Receipt`. It seals one ML-KEM-768 wrap per validator to that validator's `PublishedTicketKey` for the ticket, checked against the validator's `Commitment`. The pad of each wrap is SHAKE256 of the shared secret and of the order digest, which covers the header (ticket, column policy, every member's record and key) and all KEM ciphertexts: route M's wrap. The header starts with construction A's names, so `sealed_to` reads the ticket and the owner signs the order into a `Cell` with its one-time admission key; the chain admits it under that ticket only. At the deadline the lane is decided and the block committed. Only then does each validator derive its keys for the included tickets from its own `Master` (`ticket_release`, kept private), decapsulate and check its wrap: the header must match and every unpacked value must be canonical. A batch that repeats a KEM ciphertext for one validator is refused before anyone decapsulates. A wrap moved into another ticket's order, or under another header, opens to nothing [RAN `sealed_orders_name_their_ticket_and_do_not_move`].
2. **Authenticated broadcast** (`net.rs`). In every round each validator commits all its posts to one Merkle tree, one leaf per opening (session, round, sender, slot, label, index, value), and signs (session, round, sender, leaf count, root) once with ML-DSA-65 through `pqtr_core::sig`. The board keeps the first validly signed root per sender and round, so nobody can occupy another's place on it. A post is readable when every value is canonical and its leaf opens under that signed root: pqtr-mpc's `readable` rule. A reader holding all of a sender's leaves checks them at once by rebuilding the root. Posts injected in honest validators' names, from another round, slot or session, or with damaged values are unreadable and blame nobody; a broken root signature silences its sender; two readable posts for one slot under one signed root are evidence against their author and the slot counts as missing [RAN `frel_forged_post_is_unreadable`, `frel_bad_root_signature_silences`, `forged_posts_are_unreadable_and_blame_nobody`, `equivocation_is_evidence`]. The session is the lane's decided founding digest, so a post of another batch does not open.
3. **Preprocessing with identifiable abort** (`prep.rs`). It is now a message protocol among the validators. A dealer's deals to all others and its coin commitment are one signed round root; each deal travels with its path. Coins are revealed after the deals; the audit challenge is the hash of all reveals. Each party posts its audit words, or a complaint if a deal did not reach it readably. Products and openings follow in rounds, one signed vector per party and round. A party with no readable post, or no valid reveal, is blamed at once (the board is synchronous). A failed audit or word starts a dispute: every party publishes its seed and the deals it received with their paths. The resolver blames a party that publishes nothing, a dealer whose signed deal root is not the root its published seed regenerates, and a party whose readable posts differ from its own program replayed on the inbox it published and the board's public values. A deal the dealer committed and the recipient does not present puts the pair on the relay list, as in pqtr-mpc: in later attempts its deals go over the board, and a complaint about a relayed deal then convicts the complainer. The attempt is discarded and the next runs without the blamed parties; they become erasures online. An honest party is in at most f disputed pairs, since each holds a corrupt party, so a party in more than f is excluded; without that rule a dealer could hide a deal from a different victim in every attempt and stall preprocessing. Every deviation tried names exactly its author and never an honest party (a hidden deal or a false complaint first yields a pair, and its author after a repeat): a deal off the polynomial, a high sharing with another constant, a wrong audit value, a wrong product or opening, a withheld or substituted reveal, silence, a hidden deal, a false complaint, a forged deal, a false seed or a concealed inbox in the dispute, and two deviators at once [RAN `frel_preprocessing_identifiable_abort`, `frel_preprocessing_disputes`]. The batch then clears with the excluded validator's positions absent [RAN `faulty_preprocessing_names_its_author_and_the_batch_clears`].
4. **Ticket adjudication** (`clear.rs`, `world.rs`). A validator whose validity post is off the decoded polynomial, or that complained about its wrap, must show: it publishes its `TicketOpening` for the order's ticket, cut from its private release. Anyone checks that the shown seed generates the validator's published key for that ticket, which the owner checked against the validator's record before sealing, then decapsulates its wrap, and recomputes its validity posts from the column with the public challenge. If the column is not canonical, or the recomputed posts are what it posted, the owner dealt it and the order is rejected; otherwise, or with no show, the validator is listed faulty. A show reveals one share of one order [RAN `bad_wrap_convicts_its_owner`, `false_complaints_and_wrong_shows_blame_the_validator`, `shows_are_checked_against_the_published_key`, `inconsistent_sharing_is_rejected`]. The ticket keys live until every show is settled; then every validator punctures the lane, and none can derive a ticket key of the batch afterwards [RAN `keys_are_erased_after_validity`].
5. **Beacon.** I did not use commit-reveal for the online phase. If the coin is finalized without the withholders, f of them choose among up to 2^f outcomes, and at f = 33 that is enough to find a point at which a malformed order passes its proof (about 2⁻³⁰ per point). If every withholding forces a retry, each corrupt validator can cost the batch extra rounds. A released key has the first problem too: a corrupt validator knows its own key and chooses whether to release it. The beacon is instead ⌈128 / ⌊log₂ p⌋⌉ random degree-f sharings from the preprocessing stock (11 at p = 8191), opened in the first round after the committed decision. They are fixed before any order is sealed, any f validators hold f shares of each, and the opening corrects f wrong posts, so no coalition of f validators and owners predicts or biases them. Every validity point and coefficient and every certificate weight is SHAKE256 keyed to the opened values and the session: a PRG assumption on SHAKE256, not a random oracle, because nothing the adversary chooses is hashed in [RAN `beacon_follows_the_opened_coins`]. Preprocessing's own audit challenge is commit-reveal, with pqtr-mpc's bias. A withheld reveal forces another attempt without the withholder. A false complaint, made after the challenge is known, also forces one and uses up one of the complainer's f pairs. So f corrupt parties see at most (f + 1)² challenges, and the 2⁻¹²⁸ bound per dealer is multiplied by that (below 2⁻¹¹⁷ at f = 33).
6. **Late posts.** The proof lane showed that accepting an order from 2f + 1 agreeing posts is unsafe when an honest post is still missing (`PROOF.md` §7, `late_posts.py`): the order may lie on two polynomials. The validity round therefore closes only when every validator's posts are in, or `delta` blocks have passed. A validator with a validity post missing at the close takes no further part in the batch. If the synchrony bound fails, the second rule keeps one thing: the content of an accepted order is fixed at the close, and every later opening of the batch decodes to the correct value or not at all. The reason is that all honest validators still taking part were checked, so any other polynomial has at most f honest posts and f corrupt ones, fewer than 2f + 1. It keeps nothing else. A failed bound is more than a stall: the adversary can choose after the beacon which honest validators are late, which weakens the soundness of the validity check; it can have honest orders rejected; and an excluded honest validator does not return, so the batch can stop for good, even after the price is public (`PROOF.md` §7, Proposition 10(c), `exclusion.py`). In the `late_posts.py` scenario the order is refused for every delay up to the bound; past it, the order opens at limit 1 or not at all, never at limit 3 [RAN `late_honest_post_does_not_admit_a_two_faced_order`]. Other rounds go on as soon as they decode [RAN `late_posts_elsewhere_change_nothing`]. The price is that one silent validator makes the validity round, and only that round, last `delta` blocks. This second rule is my addition. `PROOF.md` Proposition 10 covers it: within the bound only corrupted validators are excluded and Theorems 1 and 3 hold unchanged. (Corrected on 22 December: an earlier version of this item said that a failed bound could only stall the batch.)

### Fewer rounds

The posts of a round depend on the values decoded in the round before, so those must be authenticated first: one signature cannot cover several rounds. What can shrink is the number of rounds. `Config::fan` = s splits the remaining levels 2^s ways per search step and opens 2^s − 1 signs at once, in three rounds per step. The signs of a step are ones up to the price's block and zeros after it, so they are a function of the price like the bisection's; any other pattern stops the batch. At 256 levels s = 4 takes two steps instead of eight. The same price, the exact search distribution over every draw at GF(7), and the whole view on every same-price pair of two-dot books are checked [RAN `wide_search_matches_and_opens_only_the_price`].

### What is still ideal or modelled, and why

- **One process.** Every party's program runs in one address space; the network is a function call that delivers every honest message (online posts possibly late), and the adversary acts only as the fixtures say (wrong, silent, forged, equivocating, badly signed, late, complaining, deviating in preprocessing). This is pqtr-mpc's model too.
- **The exact view tests use ideal preprocessing.** Their method moves fresh masks while holding the corrupt shares fixed. With real preprocessing a mask is the sign bits of extracted squares, digit tables are products, and every product opens a masked word, so moving one table's mask means constructing a second set of honest dealer coins with the same corrupt view of every deal, audit, square and product. I did not build that coupling. What is checked exactly about the real protocol at toy size instead: the random-bit gadget, through the protocol's own product, opening and sign code, gives the corrupt party the same view distribution for bit 0 and bit 1 over all 7⁶ coins at GF(7), n = 4 [RAN `frel_random_bit_view_exhaustive`]; and the extraction matrix has full rank on every n − f honest dealers of every active set at n = 7 [RAN `frel_extraction_rank_exhaustive`, 84 cases]. The audit's hiding (one sacrificial pair per audit) is argued, not checked.
- **Randomness.** Owners' pads, dealing coins, KEM coins, admission keys and the validators' masters and preprocessing seeds are derived from the experiment seed, so runs reproduce. A deployment draws each from its own party's OS randomness.
- **No ticketed lane kind that is never released.** pqtr-sched refuses tickets on `Kind::Aggregate`, whose meaning ("private use only, never released") is the one function release needs. The lane is a ticketed `Clock` lane and validators replace `resolve_tickets` (release the cover on inclusion) by the private derivation and puncture above. A validator running pqtr-sched's standard release rule on this lane would publish every order's shares. A kind for it is a pqtr-sched change I did not make.
- **Funding** is a model ledger of one-time payments. The acknowledgers are the validators themselves. The `Acknowledger` keeps its own memory, as pqtr-sched notes.
- **Erasure online.** Ticket keys cannot be erased right after decryption, because a show needs the key. Shares and used preprocessing are not erased at the end of a batch: the simulation keeps them in memory for the tests.
- **Preprocessing rounds** assume the synchronous board outright: a missing post blames its author. There is no late-post model there.
- **Signatures are counted as separate posts** of 3,353 bytes (3,309 of signature). If a validator's vote at that height carries the 32-byte root, the vote's own signature covers it and the marginal cost is about the root. No vote is implemented here.
- **Settlement, transcript binding across batches, and adaptive corruption** are out of scope as before.

### Measured costs

`cargo run --release -- 1000 33`: n = 100, f = 33, 1,000 orders, 256 levels, seed 20261221, no faults, on a Linux x86-64 machine. kB = 1,000 bytes. The driver checks the price and every owner's fill against clear arithmetic. The table was measured at commit 0e6c2c7. Its `fan` 1 rows also give the costs of the earlier revision 2713488, which has bisection only: I measured the whole block row and the offline part of the hidden-bit row there too, and those counts are equal; for the rest I rely on the unchanged code path.

Per validator per batch, kB:

| Mode | `fan` | Rounds | Online values | Online roots and signatures | Offline values | Offline roots and signatures | Paths of deals | Total |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| B, unit, owner clamps | 1 | 28 | 26.096 | 93.884 | 38.012 | 43.589 | 22.572 | 224.2 |
| B, unit, owner clamps | 4 | 10 | 26.311 | 33.530 | 69.294 | 43.589 | 22.572 | 195.3 |
| A, unit, hidden bit and certificate | 1 | 32 | 37.421 | 107.296 | 1,478.039 | 43.589 | 22.572 | 1,688.9 |
| A, unit, hidden bit and certificate | 4 | 14 | 37.613 | 46.942 | 1,508.998 | 43.589 | 22.572 | 1,659.7 |
| B, blocks of 0–255 | 1 | 28 | 31.008 | 93.884 | 180.386 | 53.648 | 22.572 | 381.5 |
| B, blocks of 0–255 | 4 | 10 | 31.322 | 33.530 | 505.747 | 53.648 | 22.572 | 646.8 |

- Rounds are online. Preprocessing takes 13 rounds for units and 16 for blocks, before any order exists.
- Signatures made per validator: online rounds plus offline rounds, so 41 for unit clamping at `fan` 1 and 23 at `fan` 4. A root post is 3,353 bytes.
- **For blocks the wide search costs more bytes than it saves**: each comparison table in the 19-bit field has 1,536 entries, about 15 kB per validator. It still saves 18 rounds.
- If the roots ride in votes that are signed anyway, the online signature column falls to 32 bytes per round and bisection is the cheaper search in bytes for every mode.
- Every reader here takes whole vectors. If every post travelled with its own Merkle path, the paths would be 5.6–9.5 MB per validator. An owner that reads only its own fill needs one path of 324 bytes per validator, plus the root and signature.
- Values are packed at 13 or 19 bits. The 32 words of the preprocessing coin are counted at that width too, which is up to 12 bytes short.

On chain:

| | Unit | Blocks |
|---|---:|---:|
| Sealed order | 278.1 kB | 300.1 kB |
| Cell: order, reservation, one-time signature | 278.8 kB | 300.8 kB |
| Reservation receipt: 51 ML-DSA-65 signatures | 168.8 kB | 168.8 kB |
| Batch of 1,000 cells | 278.8 MB | 300.8 MB |
| One validator's share of a batch | 2.78 MB | 3.00 MB |

The receipt row counts signature bytes only. The earlier cost model has no receipts. They come from pqtr-sched's admission rule with all 100 validators as acknowledgers; a smaller acknowledger set or one certificate per block of reservations would cut them.

Time for **all parties in one process**: preprocessing 5–8 s (unit clamping), 41–44 s (hidden bits), 4–14 s (blocks); the batch 170–237 s, including all owners' sealing, all 51,000 acknowledgments and every validator's decapsulations. The machine was not reserved for the run. These are not latencies.

### Tests and mutations

`cargo test --release --lib` passed 46 tests in 424 s on a 24-thread Linux build box, and `wide_search_stops_on_signs_no_price_explains`, added afterwards, passed on an Apple laptop, which makes **47**; the exact view tests account for most of it, since each pair runs three complete executions with sealing, admission and signing. The exhaustive distribution tests enumerate every draw of the arithmetic without signatures, sealing or chain (`Engine::arithmetic`); every protocol run uses `Engine::new`. `hundred_validator_faults` runs the real preprocessing at n = 100.

In the first mutation passes eight mutations survived, and a ninth was found on the final code. Two did because assertions read a list that `run` leaves empty. One led to a defect: the board kept the first root even if its signature was invalid, so anyone could silence an honest validator by posting first. Two checks had no direct test. Two were redundant and are deleted. The other is explained in the table, and so is the ninth. All mutations were rerun on the final code. Each was applied alone to a copy of the crate and the listed tests run.

| Mutation | Failing tests among those listed for it |
|---|---|
| readable: no path check | `forged_posts_are_unreadable_and_blame_nobody`, `frel_forged_post_is_unreadable` |
| board admits unsigned roots | `forged_posts_are_unreadable_and_blame_nobody`, `frel_bad_root_signature_silences` |
| root digest without the round | `frel_bad_root_signature_silences` |
| readable: no canonical check | `frel_forged_post_is_unreadable` |
| readable_all: no root comparison | `frel_forged_post_is_unreadable` |
| board keeps the last root | `frel_forged_post_is_unreadable` |
| readers keep the later of two posts for a slot | `equivocation_is_evidence` |
| readers take a vector without checking its root | `forged_posts_are_unreadable_and_blame_nobody` |
| readers take injected posts unchecked | `forged_posts_are_unreadable_and_blame_nobody` |
| wrap: no canonical check | `sealed_orders_name_their_ticket_and_do_not_move` |
| pad not keyed to the header | `sealed_orders_name_their_ticket_and_do_not_move` |
| batch allows a repeated ciphertext | `sealed_orders_name_their_ticket_and_do_not_move` |
| show: no key check | `shows_are_checked_against_the_published_key` |
| search: non-monotone signs accepted | none at first; `wide_search_stops_on_signs_no_price_explains` was added for it and fails |
| search: first block boundary off by one | `wide_search_matches_and_opens_only_the_price` |
| validity closes as soon as it decodes | `late_honest_post_does_not_admit_a_two_faced_order`, `late_posts_elsewhere_change_nothing` |
| a validator missing at validity stays in | `late_honest_post_does_not_admit_a_two_faced_order` |
| keys erased before validity | `bad_wrap_convicts_its_owner`, `late_honest_post_does_not_admit_a_two_faced_order` |
| no erasure after validity | `keys_are_erased_after_validity` |
| a settled show always convicts the owner | `false_complaints_and_wrong_shows_blame_the_validator` |
| a settled show always blames the validator | `inconsistent_sharing_is_rejected` |
| complaints do not make a show due | `bad_wrap_convicts_its_owner`, `false_complaints_and_wrong_shows_blame_the_validator` |
| beacon not keyed to the coins | `beacon_follows_the_opened_coins` |
| prep: dealer root not replayed | `frel_preprocessing_disputes`, `frel_preprocessing_identifiable_abort` |
| prep: posts not compared with the replay | `frel_preprocessing_disputes`, `frel_preprocessing_identifiable_abort` |
| prep: audit without equal constants | `frel_preprocessing_identifiable_abort` |
| prep: relayed deal read from the recipient | `frel_preprocessing_disputes` |
| prep: reveal not checked against its commitment | `frel_preprocessing_identifiable_abort` |
| prep: complaints do not fail the audit | **survives**: a party that complains posts zeros for that dealer, so the word check fails too |
| prep: no limit on a party's disputed pairs | `frel_preprocessing_disputes` |
| prep: an unpresented deal is never held against its user | `frel_preprocessing_disputes` |
| prep: wrong square root in the bit | `frel_preprocessing`, `frel_preprocessing_disputes`, `frel_preprocessing_identifiable_abort`, `frel_random_bit_view_exhaustive` |
| prep: no exact high word | `frel_preprocessing_identifiable_abort` |
| prep: no exact low word | `frel_preprocessing_identifiable_abort` |
