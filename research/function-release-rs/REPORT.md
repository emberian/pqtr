# Function release in Rust

**Read the last section first**; it describes the code as it is. The section of 23 December changes what an owner learns (its fill, in both modes) and adds coupled books. On 22 December orders became mask tickets. Items 1, 4, 5 and 6 of the section "Real delivery, signed rounds, …", the validity proof of the section before it, and the cost tables of both describe the previous format, which is deleted. The section "Mask tickets" still describes the orders; its cost table, its answer authenticator and its list of what is open are superseded.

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

## 2026-12-22 — Mask tickets, one receipt per block, no validity round

**Summary.** An order is now 94 bytes on chain, 2 of them the order itself, in place of 278 kB. The validators preprocess a random order for every ticket, its owner learns it privately and posts the difference. A reservation receipt covers a whole block of requests: 279 bytes per order when 1,000 requests share a block, in place of 169 kB. A batch of 1,000 puts 1.2 MB on chain in place of 448 MB. Nobody deals shares except the preprocessing, so an order cannot lie on two polynomials and cannot be malformed beyond its length and spare bits. The validity proof, the degree check, the shows, the exclusion rule and the wait for late posts are deleted. After the decision no result depends on when a post arrives. The cost is preprocessing: a validator sends about twice as much as before per batch.

### What an order is

[READ `mask.rs`, `clear.rs`, `prep.rs`.] The price level is written in digits of `Config::digit` bits. Behind each ticket the preprocessing deals, at degree f:

| Sharing | Count, 256 levels, 4-bit digits | Used for |
|---|---|---|
| Indicator vector of a random digit, per digit | 2 × 16 | rotated by the public difference: the indicator of the order's digit |
| Random side bit; random quantity bits (blocks) | 1; 8 | flipped by the public bits |
| Random scalar a and a times the indicator, per digit after the first, and for the first with blocks | 1 × 17; 2 × 17 | multiplying an indicator by a secret with one post |
| a times the side bit (blocks) | 1 | supply in units |
| Random pad | 1 | the fill |

- **Public.** The digits' differences, the side bit and the quantity bits, each masked: 9 bits for a unit order, 17 for a block. With the header (names the ticket, and a hash of the roster and the rules) that is 94 or 95 bytes, signed with the ticket's one-time key into a 780-byte cell.
- **What the owner gets.** Two field elements from each validator: the mask's bits packed into one, and the pad. With a 16-byte authenticator that is 20 bytes per validator, 2 kB in all. It decodes as every opening does, correcting up to f wrong or missing answers.
- **What is checked.** By the validators: the string's length, its spare bits, its header and its signature. Nothing else can be wrong. By the owner: each answer's authenticator, that values are canonical, and that 2f + 1 answers agree. If they do not, it posts nothing and its ticket is blank.
- **What is not masked, because it no longer exists:** the limit vector (it is made from the indicators), the supply value, the proof and the degree-check mask.

I first considered masking the old order coordinate by coordinate. That needs 1,038 random sharings per unit order, puts 1.7 kB on chain, and still needs the validity proof. The random order needs about 60, and no proof.

**Digits.** One indicator vector over all 256 levels takes 247 secret products per ticket. Two 4-bit digits take 37, four 2-bit digits 13. Each further digit adds one round, in which each order's "units that reached this digit" are opened minus the scalar a: one post per order. The product with every entry of the next indicator is then linear.

**The owner's channel.** The owner encapsulates to each validator's ML-KEM-768 key for the ticket. The funded request on chain carries the Merkle root of these ciphertexts, the contact. A validator answers only a ciphertext under the contact on record, at its own place, and only after a quorum has acknowledged the reservation. The answer is encrypted and authenticated with SHAKE256 and SHA3-256 under the shared secret, so it needs no signature. Someone that copies a request with another contact pays for a ticket and learns that ticket's mask, which is then its own; the owner sees the record and takes another ticket. All ticket keys are erased at the decision, before the first opening.

A holding rule as in `ef-mempool-a` §7.4 is not needed. There a public ciphertext is useless unless enough members got their keys. Here the validators have their shares before the owner has anything, and an owner that posts has already decoded.

### Is a sharing consistent by construction?

Yes. `PROOF.md` §11 has the argument (a sketch).

- **After the decision** there is no synchrony assumption. An opening is good as soon as 2f + 1 posts agree, however late the others are, and nobody is excluded. The batch ends when the honest posts have arrived.
- **Consistency** needs none in the preprocessing either. The audit is accepted only with a post from every validator that is left, so whoever is left was checked. A validator that is late holds no share.
- **Well-formedness** needs the preprocessing's synchrony bound. Products open words of degree 2f, which need 2f + 1 honest validators. If an honest validator is excluded for lateness at n = 3f + 1, the corrupt ones can falsify products, and an indicator need not be one. This is the assumption that remains. It lies before any order exists and may be hours long.
- **Getting an order in** needs the network to deliver 2f + 1 answers and the cell before the lane closes. Failing that, the ticket is blank.

`late_posts.py` as a test: an owner's whole move is one public string, so the test takes all 8 strings of a unit order at 4 levels, under both digit sizes, with each honest validator late in every round by 1, 4 or 1,000 blocks, and the corrupt one correct, wrong, silent or backing another order. Price and fills are always those of the string [RAN `late_honest_post_does_not_admit_a_two_faced_order`]. The attack's only remaining place is a preprocessing dealer. A dealer that gives one validator a bad share whose audit post is late gains nothing: that validator is out, and the dealer is named in the next attempt [RAN `frel_two_faced_dealer_and_a_late_audit`].

### Receipts

`pqtr-sched`'s `Receipt` now holds the grants of a block (reservation and funding reference), and each acknowledger signs their Merkle root, count and height once. The rule is the same: funded, a quorum with 2t > m, dated and recorded before the freeze. A receipt with one grant that the chain does not hold is refused whole. `Excerpt` shows one grant with its path; double-assignment evidence is two of them. The size is 168.9 kB per block that has requests plus 110 B per request, so requests should share blocks.

### Measured costs

[RAN `cargo run --release -- 1000 33`: n = 100, f = 33, 1,000 orders, 256 levels, seed 20261221, no faults. The driver checks the price and every fill against clear arithmetic.] Per validator per batch, sent, kB:

| Mode | `fan` | `digit` | Rounds | Online values | Online signatures | Offline values | Offline signatures | Paths of deals | Total |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B, unit, before | 1 | – | 28 | 26.1 | 93.9 | 38.0 | 43.6 | 22.6 | 224.2 |
| B, unit | 1 | 8 | 26 | 5.0 | 87.2 | 1,745.5 | 46.9 | 22.6 | 1,907.1 |
| B, unit | 1 | 4 | 27 | 6.6 | 90.5 | 400.4 | 43.6 | 22.6 | 563.6 |
| B, unit | 1 | 2 | 29 | 9.8 | 97.2 | 255.8 | 43.6 | 22.6 | 429.1 |
| B, unit | 2 | 2 | 17 | 9.9 | 57.0 | 261.0 | 43.6 | 22.6 | 394.1 |
| B, unit | 4 | 4 | 9 | 6.8 | 30.2 | 430.0 | 43.6 | 22.6 | 533.1 |
| A, unit, before | 1 | – | 32 | 37.4 | 107.3 | 1,478.0 | 43.6 | 22.6 | 1,688.9 |
| A, unit | 1 | 4 | 31 | 17.9 | 103.9 | 1,769.3 | 43.6 | 22.6 | 1,957.4 |
| A, unit | 2 | 2 | 21 | 21.2 | 70.4 | 1,630.0 | 43.6 | 22.6 | 1,787.8 |
| A, unit | 4 | 4 | 13 | 18.1 | 43.6 | 1,798.9 | 43.6 | 22.6 | 1,926.8 |
| B, blocks, before | 1 | – | 28 | 31.0 | 93.9 | 180.4 | 53.6 | 22.6 | 381.5 |
| B, blocks | 1 | 4 | 28 | 12.0 | 93.9 | 1,016.7 | 53.6 | 22.6 | 1,198.8 |
| B, blocks | 1 | 2 | 30 | 16.7 | 100.6 | 692.8 | 53.6 | 22.6 | 886.4 |
| B, blocks | 2 | 2 | 18 | 16.8 | 60.4 | 751.4 | 53.6 | 22.6 | 904.7 |
| B, blocks | 4 | 4 | 10 | 12.3 | 33.5 | 1,338.9 | 53.6 | 22.6 | 1,460.9 |

The smallest totals are the 4-way search on 2-bit digits for units and bisection on 2-bit digits for blocks. If the online roots ride in votes that are signed anyway, that column falls to 32 bytes a round and bisection is the smaller for units too.

"Signatures" counts the 3,353-byte signed roots. Each validator also sends 20 kB of answers to the owners and gets 1.31 MB of their ciphertexts, in place of its 2.78 MB of the orders on chain. Preprocessing takes 13 rounds for units (14 with 8-bit digits) and 16 for blocks. The indicator vectors of the comparisons now save one product per level, which the "before" rows do not have.

| Per order | Before | Now, unit | Now, blocks |
|---|---:|---:|---:|
| Order on chain | 278.1 kB (blocks 300.1) | 94 B | 95 B |
| Cell: reservation, one-time signature, order | 278.8 kB (300.8) | 780 B | 781 B |
| Request: reservation, funding, contact | not counted | 142 B | 142 B |
| Receipt | 168.8 kB | 279 B with 1,000 requests in a block; 1.8 kB with 100 | the same |
| Owner sends privately | – | 131.2 kB | 131.2 kB |
| Owner gets privately | – | 2.0 kB | 2.1 kB |
| Batch of 1,000, all on chain | 448 MB | 1.20 MB | 1.20 MB |

Time for all parties in one process, on a bench machine under heavy load from other work: 31 to 62 s for the batch, 6 to 82 s for preprocessing. The batch took 170 to 237 s before.

The "before" owner needed the validators' ticket keys, as now; that download (about 1.2 kB per validator) was not counted then and is not now.

### What this deletes, and which tests replace it

`proof.rs`, `seal.rs`, the extension field, the shows, `Config::delta` and the validity beacon are gone. The certificate keeps a beacon, opened in the round of the fills it weighs, so mode A loses a round.

| Old test | Now |
|---|---|
| `soundness_error_exhaustive`, `extension_soundness`, `valid_order_validity_view_exhaustive` | `every_payload_is_a_well_formed_order`, `frel_every_payload_is_an_order`, `published_order_view_exhaustive` |
| `inconsistent_sharing_is_rejected`, `two_polynomials_decode_two_ways` | `every_honest_subset_reads_the_same_order`, `frel_two_faced_dealer_and_a_late_audit` |
| `malformed_*` | the same names, with strings that are not orders; they also check that no opening concerns a rejected order |
| `without_validity_a_bad_order_gets_through` | `crooked_preprocessing_and_the_certificate` |
| `bad_wrap_convicts_its_owner`, `false_complaints_…`, `sealed_orders_name_their_ticket_…`, `shows_are_checked_…` | `answers_go_to_the_contact_on_record`, `owners_decode_their_masks_or_stay_out` |
| `beacon_follows_the_opened_coins`, `keys_are_erased_after_validity`, `late_posts_elsewhere_change_nothing` | `weights_follow_the_opened_coins`, `keys_are_erased_at_the_decision`, `late_posts_change_nothing` |
| all others | ported with the same counts, the exact view tests included: they now also compare the published strings |
| – | `digit_search_exhaustive`: the two-digit search over every scalar and mask at GF(7) |

**Mutations.** 50 changes, each applied alone and run against the tests listed for it [RAN]. 48 fail a test on the final code. The other two:

- The contact bound a validator's place twice, by the leaf and by the path's index. Removing either changed nothing, so I deleted it from the leaf. Removing the index check now fails a test.
- Taking the steps inside a digit in reverse order is another correct search, so it is not a defect.

| Group | Mutations that fail a test |
|---|---|
| Channel | contact not checked; place not checked; leaf without the header; authenticator not checked; non-canonical value accepted; answers before the acknowledgment; order header not checked |
| Orders | spare bits ignored; longer strings accepted; wrong rotation; side bit, scaled side bit or scaled table not adjusted; order published unmasked |
| Preprocessing | wrong last product; scalar reused as the pad; side bit scaled by another scalar; late audit post accepted; constants not compared |
| Openings | decoding from f + 1 posts; a round closing before it decodes; a round waiting for everybody; a digit or a fill opened without its mask |
| Search | block boundary off by one; units at the price counted above it; earlier digits forgotten; signs that no price explains accepted |
| Certificate, keys, parameters | coins opened a round early; weights not from the coins; certificate not compared; keys kept after the decision; digit too wide for the field |
| Receipts (`pqtr-sched`) | digest without the count or the height; leaf without the funding; repeats inside a list; tickets given before; memory of refused lists; funding or holder not compared; grants applied before all are checked; lanes not compared; future or late dates; quorum or distinct signers not checked; excerpt path not checked |

The two receipt mutations "without the count" and "applied before all are checked" survived at first. The test now repeats the last grant of an odd list, which keeps the Merkle root, and puts the bad grant last.

**Tests.** `cargo test --release --locked --lib` passed all 48 in 806 s on a loaded bench machine [RAN]. After that run I removed the double binding above and reran the 11 tests that touch the owner's channel, full runs, late posts and `same_view`; the exhaustive view tests were not run again for it.

### What is still ideal, modelled or open

- **The exact view tests deal ideal tickets**, for the reason given in the previous section. The real tickets are checked for values, shape, one-time use and consistency, not for the distribution of a corrupt validator's whole view.
- **Well-formedness under a late honest validator in preprocessing** (above). Checking the products afterwards with openings of degree f would remove the assumption. Not built.
- **Preprocessing is the largest cost.** 38% of the pairs it deals at 2-bit digits are used only as single random sharings, whose second half is wasted: dealing those alone would save about 14% of its values. Not built.
- **The owner's 131 kB** is one ML-KEM ciphertext and path per validator per order. An owner that keeps a session with each validator would send almost nothing per order, but its tickets could then be linked to each other. Not built.
- **A bad answer to an owner is not evidence.** The authenticator's key is shared, so the owner cannot prove who answered wrongly.
- **Blank tickets.** A network that cuts honest owners off before the deadline thins the batch, as in any batch with a deadline.
- One process, seeded randomness, the ticketed `Clock` lane in place of a kind that is never released, the model ledger, signatures counted apart from votes, settlement and adaptive corruption: as in the previous section.

## 2026-12-22 — Products checked at degree f, provable answers, one statement a round, exact views on real tickets

**Summary.** A ticket is now well formed, and hides its order, whatever at most f validators do and however many honest ones are late in preprocessing, as long as 2f + 1 validators are left. A validator that answers an owner wrongly can be shown to have done so. Everything a validator sends in a round is under one signed statement of the shared component. The lane is of a kind that is never released. The exact view tests run on tickets from the validators' own preprocessing. Shares are erased when a batch ends. The cheapest unit setting costs 410 kB per validator per batch with signatures of its own. If the statements ride in votes the cheapest is 271 kB.

### Well-formed tickets without everybody on time

[READ `prep.rs`; the protocol is Goyal and Song, ePrint 2020/134, §5, with their Remark 6 for the extension field.]

- **The gap.** A product opens a word of degree 2f, which 2f + 1 honest posts fix. With an honest validator left out as late at n = 3f + 1 there are only 2f, and the corrupt ones can add a constant to any product with every word exact. A pair's high half could also carry another constant than its low half, unseen by the audit.
- **The check.** Every product is recorded and checked at the end, with openings of degree f only, which f + 1 honest posts fix. Weights for the products and one point per level come from random sharings that are opened after everything they weigh is posted. Up to 16 chunks are folded into one per level, and the last level adds a random product and opens three values. The inner products it needs are themselves made at degree 2f and may be wrong; a wrong one makes a wrong claim, which the next point catches.
- **Guarantee.** If an attempt gives a stock, and at most f of the validators still in it are corrupt, then every indicator, bit and scaled entry is what it should be, except with probability (1 + 2 Σ(chunks − 1)) / (p^d − p) per attempt. Here p^d is 2^169 for units and 2^171 for blocks, so the error is below 2^−160; corrupt validators can force at most (f + 1)² − 1 further attempts.
- **What lateness still costs.** A late validator holds no shares and does not take part in the batch. With e honest validators left out, the batch goes on only while at most f − e others fail to post correctly. At n = 3f + 1 that is fault tolerance, not correctness or privacy. Preprocessing stops when fewer than 2f + 1 are left.

The proof lane and the referee of the proofs read the code and found more. Fixed:

| Found | Now |
|---|---|
| The extraction mixed n − f rows whoever was active. With an honest dealer out, corrupt validators knew one linear relation among each chunk's secrets. | (active − f) rows. The rank is checked for every active set and every choice of honest dealers at n = 7. |
| A deal that the network lost between two honest validators was sent again over the board in the clear. | Encrypted to a key that its recipient posts for the attempt and erases with it. A dispute publishes the seeds, which show what such a deal said. |
| The deal round read a dealer's coin commitment by its own opening. A corrupt dealer could commit many coins at one place under one root and reveal the one it liked after seeing the others, which multiplies the audit's error by about the number of hashes it computes. | Public posts of a round are read all together or not at all, with exactly one value at each place the protocol gives. A dealer with two commitments is blamed when coins are revealed. |
| The spare random bits were a fixed number, too few for the largest batches (up to 2·10⁻³ per attempt). | Sized from the exact binomial tail: with honest parties an attempt runs out with probability at most 2⁻²⁴, about 6·10⁻⁸, at every batch size the crate accepts. |

A shortage is now settled by the same replay as a failed check, which closes a hole at the largest batches. With an honest validator left out, corrupt ones can subtract a nonzero square from the word of a square. That doubles the share of squares that come out zero and are dropped, and a shortage ended the attempt before the products' check, with nobody blamed. With the fixed spares of before, the referee puts the chance of forcing one at 0.32 per attempt for 4,095 tickets with hidden bits at 2¹⁶ levels, and 0.82 at 2²⁴; at 1,000 tickets it was negligible. (The finding was first stated as "the corrupt validators know x² and can make every square zero". That is wrong: they know x² only under an unknown mask.) The replay names whoever moved a square.

Values that mask no product are dealt as single sharings. With the products' check included, preprocessing now sends 10% fewer values for units at 2-bit digits, and 1% to 5% fewer at the other unit settings. Blocks send 6% to 13% fewer, part of it because the sized spares need fewer comparison tables. The earlier estimate was 14%, without the check.

The check takes 7.8 kB of values per validator at 2-bit digits (computed from the 1,157 pairs, 81 single sharings and 1,251 posts it uses) and 9 or 11 rounds, which with their own signatures are 30 to 37 kB.

### The owner's channel

A validator registers its answers to all owners of a block in one transcript and signs once. An owner reads only what opens under the statement on the board, so every answer it accepts is attributable. This replaces the authenticator, whose key the owner also had.

- **Evidence.** The owner shows its KEM coins for the accused's ciphertext, and the answer. If the answer holds no field elements, that is all. If it holds wrong ones, 2f + 1 other answers are shown beside it; they lie on one polynomial, and the accused's does not. The judge needs the ticket's contact and the statements, both on the chain.
- **What showing costs.** The second kind shows the whole mask, so with the posted order anyone can read that order. An owner that has not posted yet loses a ticket and nothing else. The code makes the evidence and leaves publishing to the owner. Proving one wrong share without showing the others would need an opening round among the validators; it is not built.
- **What it does not cover.** A validator that does not answer, or shows an owner something it never signed, has sent nothing. That is silence, and no evidence.
- **Size.** An answer is 4 bytes for a unit order and its opening 369. An owner gets 37 kB from 100 validators, in place of 2 kB, and has to wait for the block with the statements.

### One statement a round

`net.rs` is built on `pqtr_core::auth` (`docs/authentication-layer.md`). Each round has one signed statement per validator over all it sent, posts and private messages. Private messages are salted. Two statements for a round, or two posts at one place, convict their author. Statement rounds never repeat between attempts and the batch. **No vote is implemented here**, so each statement has its own signature, 3,385 bytes with the statement. If a consensus vote carries the root, a round costs 32 bytes; the last column of the table assumes that. The reservation receipt still has 51 signatures of its own; that is pqtr-sched's to change.

### The lane

`Kind::Sealed` in pqtr-sched: ticketed, closed by the clock, never released. A validator takes a ticket's key for its own use while the lane is open. The crate's release rule publishes nothing on such a lane and erases it, so a validator running the standard rule gives nothing away. A seed that gets out is evidence against its validator, and the published schedule holds nothing computed from one.

### Exact views on real tickets

[RAN; `view.rs`, `prep/couple.rs`.] The tests clear one book, then construct the honest dealers' coins with which a second book of the same price gives the same view, and run the whole protocol on them with no other help. With exactly f corrupt dealers the extraction is an invertible map of the honest dealers' sharings, so moving a secret behind a ticket is moving those sharings, with the corrupt validators' shares held fixed; the pairs, the audits' sacrifices and the check's random product take up the rest.

- **Compared:** every post of preprocessing and of the batch, every deal to and from the corrupt validators, their shares of everything opened, the posted orders, and what their own owners learned.
- **Not compared:** the roots, paths and ciphertexts that commit to or carry messages between honest parties. They differ, and hide what they carry only computationally.
- **Counts,** n = 4, GF(31): 2,048 pairs of unit books and 2,048 of block books agree and all 48 and 24 attempts across prices fail; 128 with a corrupt trader; 208 with a malformed order. New: 256 pairs with an honest validator left out as late, 128 with an honest deal lost and relayed, 256 with two digits. Publishing the excess still breaks 284 of 512 and dropping the fill pads 448.
- The page's "Two books, one price" uses the same construction at the working fields with up to 100 validators.

### Erasure

When an attempt ends its seeds, deals and extracted sharings go. When a batch ends or stops, the stock and every row computed from it go. An owner drops its channel secrets and the answers when it has posted, unless it holds evidence. Shares pass through many short-lived buffers, so the crate also has an allocator that zeroes every block it frees; the driver and the page install it. A test under a probing allocator finds no sharing of the stock and no deal in live memory afterwards, and no freed block with anything in it. The stack, registers and swapped pages are not covered, and a program that uses the crate has to install the allocator.

### The option to walk away, under the paper's price rule

[RAN `../day-one/abort_option_least_price.py`; tables in `../day-one/REPORT.md` §1.5.] Same fixture and enumeration, with the clearing computed from the paper's definition. A trade is at the ask, and a tie trades only if the buyer's ticket comes first. In ticks, value and smallest deposit:

| Shock (s.d., max) | Learns first | Fixed, buyer's ticket first | Rerun, buyer's first | Fixed, seller's first | Rerun, seller's first |
|---|---|---:|---:|---:|---:|
| none | buyer | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| none | seller | 0 / 0 | 0.222 / 2 | 0 / 0 | 0.139 / 2 |
| 1.00, ±2 | buyer | 0.057 / 2 | 0.066 / 2 | 0.007 / 1 | 0.056 / 1 |
| 1.00, ±2 | seller | 0.002 / 1 | 0.306 / 4 | 0.002 / 1 | 0.208 / 4 |
| 2.00, ±8 | buyer | 0.145 / 8 | 0.229 / 8 | 0.051 / 7 | 0.205 / 7 |
| 2.00, ±8 | seller | 0.031 / 7 | 0.524 / 10 | 0.027 / 7 | 0.392 / 10 |

With the buyer's ticket first this is the paper's Table 6 with the seats exchanged. That comparison showed a defect in the older script: a learner that had been filled decided on a rerun knowing the other's type. The paper's 0.330 and 0.546 should be 0.306 and 0.524; its other entries stand.

### Measured costs

[RAN `cargo run --release -- 1000 33` at e3a8102, and again on 22 December at 6611c06, whose sources of this crate are those of 5a3afb6; every count is the same; output in `traffic.out`: n = 100, f = 33, 1,000 orders, 256 levels, seed 20261221, no faults. The driver checks the price and every fill against clear arithmetic.] Per validator per batch, sent, kB:

| Mode | `fan` | `digit` | Rounds | Online values | Online signed | Offline values | Offline signed | Paths of deals | Total | Before | Total, roots in votes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B, unit | 1 | 8 | 26 | 5.0 | 91.4 | 1,729.3 | 84.6 | 29.1 | 1,939.4 | 1,907.1 | 1,765.0 |
| B, unit | 1 | 4 | 27 | 6.6 | 94.8 | 380.7 | 74.5 | 29.1 | 585.6 | 563.6 | 418.0 |
| B, unit | 1 | 2 | 29 | 9.8 | 101.5 | 230.5 | 74.5 | 29.1 | 445.4 | 429.1 | **271.0** |
| B, unit | 2 | 2 | 17 | 9.9 | 60.9 | 235.5 | 74.5 | 29.1 | **409.9** | 394.1 | 275.7 |
| B, unit | 4 | 4 | 9 | 6.8 | 33.9 | 409.7 | 74.5 | 29.1 | 553.9 | 533.1 | 446.6 |
| A, unit | 1 | 4 | 31 | 17.9 | 108.3 | 1,701.2 | 81.2 | 29.1 | 1,937.8 | 1,957.4 | 1,750.0 |
| A, unit | 2 | 2 | 21 | 21.2 | 74.5 | 1,556.9 | 81.2 | 29.1 | 1,762.9 | 1,787.8 | 1,608.6 |
| A, unit | 4 | 4 | 13 | 18.1 | 47.4 | 1,729.7 | 81.2 | 29.1 | 1,905.5 | 1,926.8 | 1,778.1 |
| B, blocks | 1 | 4 | 28 | 12.0 | 98.2 | 937.1 | 91.4 | 29.1 | 1,167.8 | 1,198.8 | 980.0 |
| B, blocks | 1 | 2 | 30 | 16.7 | 104.9 | 605.5 | 84.6 | 29.1 | 840.9 | 886.4 | 653.1 |
| B, blocks | 2 | 2 | 18 | 16.8 | 64.3 | 663.8 | 84.6 | 29.1 | 858.7 | 904.7 | 711.1 |
| B, blocks | 4 | 4 | 10 | 12.3 | 37.2 | 1,257.6 | 91.4 | 29.1 | 1,427.6 | 1,460.9 | 1,300.2 |

- "Rounds" are openings; "online signed" counts one statement more, for the answers. Preprocessing takes 22 to 27 rounds, 13 to 16 before; the rest are the check's.
- Not in the totals, as before: each validator gets 1.31 MB of owners' ciphertexts, and now sends 373 kB of answers and openings, 20 kB before.
- On chain nothing changes: 94 bytes an order (95 for blocks), 780 or 781 a cell, 142 a request, 279 a receipt with 1,000 requests in a block. An owner sends 131.2 kB and gets 37.3 kB.
- Times are for all parties in one process on a machine under heavy load from other work: 54 to 172 s for a batch and 8 to 271 s for preprocessing. They are not comparable with the earlier section's.

### Tests and mutations

[RAN] `cargo test --release --locked` on the sources of 5a3afb6, one run: all 59 unit tests and the erasure test passed. The three conformance tests found no runner there and skipped themselves. The page was rebuilt from the same sources and passes `check.mjs`, with 100 validators and 256 orders included. The costs above were measured at e3a8102; since then only tests changed, and the decoder of openings, which is now the shared one in pqtr-arith.

New tests, beside the view tests named above:

| Rule | Test |
|---|---|
| Products at n = 7 with one or two honest validators late: a falsified product, a falsified inner product of the check, a mismatched pair hidden in the audit; the authors are named | `frel_products_are_checked_at_degree_f` |
| The check's error, counted over every challenge at GF(7) with 49 elements in the extension and every pattern of errors | `frel_check_error_exhaustive`, `frel_check_weights_points_and_order` |
| Extraction rank; the extension is a field | `frel_extraction_rank_exhaustive`, `frel_extension_is_a_field` |
| Each deviation is caught by the check meant for it and names its author; two coin commitments, a bad single, an empty deal and a short post are new | `frel_preprocessing_identifiable_abort` |
| Relayed deals; shortages; spares | `frel_relayed_deals_are_encrypted`, `frel_a_shortage_is_chance_or_named`, `frel_spares_keep_their_bound` |
| Evidence convicts whoever answered wrongly and nobody else, whatever a framer combines from answers it holds | `wrong_answers_are_evidence` |
| Two statements for a round, two posts at one place, a post at no place | `equivocation_is_evidence`, `frel_two_posts_at_one_place_convict` |
| Erasure | `nothing_of_a_batch_outlives_it`, `the_stock_goes_with_the_batch` |

**Mutations.** `scripts/mutate.py` holds 53, each run alone against the tests named for it [RAN]. In the full run, at e3a8102, eight survived that should not have. Three audit rules were backed up by a later check, so their author was named all the same; the test now says which check has to fire. Three rules against framing were not reached by the test's combinations. One removed half of a condition. One was seen only when the whole engine was dropped. The tests were tightened, and those eight are now killed; the entry for a shortage was replaced by two, also killed. The other entries were not run again after the change of decoder. Of the 53, 49 fail a test. The other four survive for a reason given in the list: attempts sharing statement rounds (each has its own board here), the length of a post (the simulation's senders always post one value), the ticket's header in an answer's place (the contact fixes it), and keeping single shares of openings for display.

The sealed lane's mutations are in pqtr-sched's own list.

### What is still ideal, modelled or open

- **One process**, a function call for a network, and an adversary that does what the fixtures say. Randomness from a seed. Payments are a counter; nothing settles. No consensus: the statements ride in no vote.
- **Preprocessing's rounds are synchronous** in that a late validator is left out. See above for what that costs.
- **The coupling is a test at one place in the parameter space**, with corrupt validators that follow the protocol. A deviating one is covered by the check, the audits and the proof lane's argument.
- **Exact blame of a relayed deal** relies on the seeds a dispute publishes, and a dispute throws its attempt away.
- **An owner's evidence of wrong values shows its order** if it has posted. A proof that shows one share only is not built.
- **Receipts** are not aggregated and are not under the round statements.
- **Preprocessing is the largest cost**, and the owner's 131 kB is one ciphertext and path per validator.
- **Conformance with the Isabelle model** (`tests/conformance.rs`): run on 22 December at 6611c06 with a runner built from the committed theories. All three tests pass, on 54 books for the openings [RAN, `conformance.out`]. The view tests ran at the same sources [RAN, `view-tests.out`]. Both files now print the counts they check.
- Adaptive corruption is the proof lane's subject; what is erased when is stated above for it.

## 2026-12-23 — Each owner learns its fill and nothing else; several books tied by one conversion

Three pieces of work, each answering a finding: the audit of 23 December (finding 13, the neighbour's
fill; section 2A, the settlement design) and the horizon note on multi-good clearing
(`docs/horizon/02-multigood-clearing.md`). Code: `src/clear.rs` (`clamp`, `allocate`), `src/turning.rs`
(new), `src/goods.rs` (new), `src/lib.rs` (`Clamp`, `Coupling`, the counts), tests in `src/frel_tests.rs`,
`src/goods_tests.rs` (new) and `tests/erasure.rs`. Proof: PROOF.md §§2, 3, 5.1, 7.2, 11.6, 12 and 13.
Settlement: `docs/clearing-settlement.md`, revised, §6.

### 1. The leak, carried out

In mode `Value` the committee opened, for each order at the price, `z_o = q_o·turn_o + π_o`, and the
owner divided by its quantity and clamped. So each owner at the price learned `turn_o`, the units left
at its turn. Tickets are reserved in public before orders exist, so an adversary can hold the tickets
on either side of a victim's. The test `sandwich` (in `frel_tests.rs`) does exactly that: seven units
for sale at limit 0; the adversary's one-unit buy at 5; the victim's buy of `q` units at 5; the
adversary's second one-unit buy at 5; fillers after it, so that the price is 5 for every `q`. On the
code as it was, the adversary's two owners decoded 7 and `6 − q`, and `7 − (6 − q) − 1 = q`: the victim's
quantity, exactly, for `q = 1..7` (`sandwich.out`, first half: the test `sandwich_reads_the_victims_quantity`, run once on the code
before the change, passed; it then became the test of the next paragraph).

The functionality said this was allowed: PROOF.md §3 gave each owner `[L_o = p*]·q_o·turn_o` in mode
`Value`. It had been written to state what the code opened, so the simulation went through and the
leak stayed. That is the failure the audit names.

### 2. The repair: the fill computed inside

The fill is `x_o = q_o·[L_o > p*] + M_o − M_{o+1}`, `M_o = max(R_o, 0)`, where `R_o` is the units left at
`o`'s turn (Lemma 13 of PROOF.md: the clamp telescopes, and in one book the residual after the last
order is at most 0 because a seller bids for its own units). `R_o` only falls, so the signs `[R_o > 0]`
are ones and then zeros, and the place where they turn names an order at the price. It is found with
hidden answers (`turning.rs`, Lemma 14): cut the `B` slots into about `√B` blocks; compare each block's
first residual (`u_j`); `u_j − u_{j+1}` marks the block where the signs turn; select that block's
residuals by one product per slot and compare them (`v_q`); then `M_o = u_{j+1}·R_o + v_q·P_o`, two
products per slot. That is `⌈√B⌉ + ⌈B/⌈√B⌉⌉ − 1` comparisons (63 at `B = 1,000`) and about `3B` products,
in six rounds, none of whose results is opened. Both modes now use it; mode `Bit` keeps its certificate,
whose coins open with the certificate's products, after every product that fixes the fills. The owner
reads `z_o − π_o`, its fill (`Order::read(k, z, pad)`; the old signature with mode and price is gone).

The attack test now reads only the adversary's own fills: 1 and 1 while the victim leaves a unit for
the second ticket, 1 and 0 from `q = 6` on (`sandwich_reads_only_its_own_fills`; `sandwich.out`,
second half).

**What each remaining opened value gives a trader who places orders around a victim.** I went through
every label the batch posts (PROOF.md §5.1):
- `quantity`, `digit` (the reach), `masked`, `high`, `low` (the search's comparisons), `block`,
  `block-high`, `block-low`, `select`, `slot`, `slot-high`, `slot-low`, `keep`, `clip` (the clamp),
  `coin`, `argmax`: each is a value plus a fresh preprocessed secret used once (a ticket's scalar, a
  table's mask, a triple's `a` or `b`, or the coin itself). Its distribution is uniform whatever the
  orders, with the adversary's own orders included, so it gives nothing.
- `sign`: `[level < p*]` at a level that earlier signs fix, a function of the price.
- `certificate`: 0.
- `fill` of another owner: masked by that owner's pad; of its own orders: their fills.

So what the adversary computes is a function of the price, the count, the blank tickets and its own
fills. The exact view test `view_around_a_victim_depends_only_on_its_own_fills` checks that for the
sandwich in the multi-unit mode at toy size: a corrupt validator's whole view, with the secrets of the
adversary's two owners, over every victim order of four levels, both sides and quantities 0 to 3. It
found 4 classes of (price, the two fills); all 32 books agree with their class, and books with the
same price and other fills do not. On the old code the victim's bids of 2 and 3 units at the price (both
giving the second owner 0, with residuals 0 and −1) were told apart. `view_with_the_adversarys_own_orders`
now has the same 5 classes `(p*, fill)` in both modes; the residual mode had 6.

**What is left is the rule's, not the protocol's.** Under any rule that serves tickets in order, the
owner of a later ticket learns from its own fill whether the units ran out before its turn: here, two
views over seven victim quantities instead of seven. Removing it means another rule (a random order
among the orders at the price, drawn after they are fixed), not another protocol. I did not design it.

### 3. What it costs

[RAN `cargo run --release -- 1000 33` on the build box; output in `traffic.out`, which replaces the
previous record: n = 100, f = 33, 1,000 orders, 256 levels, seed 20261221, no faults; the driver checks
the price and every fill against clear arithmetic.] Per validator per batch, kB, "before" from the
section of 22 December:

| Mode | `fan` | `digit` | Rounds before | Rounds | Comparisons | Products | Total before | Total | Change | Total, roots in votes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B, unit | 1 | 8 | 26 | 31 | 71 | 3,101 | 1,939.4 | 2,068.7 | +129.3 | 1,877.6 |
| B, unit | 1 | 4 | 27 | 32 | 71 | 3,101 | 585.6 | 722.3 | +136.7 | 531.2 |
| B, unit | 1 | 2 | 29 | 34 | 71 | 3,101 | 445.4 | 575.3 | +129.9 | 384.2 |
| B, unit | 2 | 2 | 17 | 22 | 75 | 3,108 | 409.9 | **539.7** | +129.8 | 388.9 |
| B, unit | 4 | 4 | 9 | 14 | 93 | 3,145 | 553.9 | 690.6 | +136.7 | 559.8 |
| A, unit | 1 | 4 | 31 | 34 | 71 | 4,101 | 1,937.8 | 743.6 | −1,194.2 | 545.8 |
| A, unit | 2 | 2 | 21 | 24 | 75 | 4,108 | 1,762.9 | **561.4** | −1,201.5 | 403.8 |
| A, unit | 4 | 4 | 13 | 16 | 93 | 4,142 | 1,905.5 | 711.9 | −1,193.6 | 574.4 |
| B, blocks | 1 | 4 | 28 | 33 | 71 | 3,102 | 1,167.8 | 2,144.9 | +977.1 | 1,940.3 |
| B, blocks | 1 | 2 | 30 | 35 | 71 | 3,102 | 840.9 | 1,825.4 | +984.5 | 1,614.2 |
| B, blocks | 2 | 2 | 18 | 23 | 75 | 3,110 | 858.7 | 1,843.1 | +984.4 | 1,672.1 |
| B, blocks | 4 | 4 | 10 | 15 | 93 | 3,146 | 1,427.6 | 2,405.0 | +977.4 | 2,260.8 |

Per order and per validator: about **130 B for unit orders** (mode `Value`, the clamp's 63 comparisons
of 192 table entries and its 3,000 products, amortized), and about **980 B for blocks**, where a
comparison's table at 19 bits has 1,536 entries (63 × 1,536 × 6.4 B ≈ 620 kB of the 980). Mode `Bit` is
**1.2 kB per order cheaper**, because its one comparison per order is gone: at fan 2 and two-bit digits
the certified mode now costs 561 kB, against 540 kB for the uncertified one. Rounds grow by five in both
modes. The horizon note's estimate for blocks (+1.0 MB with two levels) is what was measured. A
comparison table in four digits instead of two would cut the blocks' addition to about 0.15 MB; not
built.

### 4. The ideal functionality and the machine-checked statements

PROOF.md §3 now gives each owner its fill in both modes, §5.1 classifies the clamp's openings (rows 7
to 9), §7.2 restates what owners and coalitions learn, with the sandwich, and Lemmas 13 and 14 carry
Theorem 3(d). §11.6 lists what must be restated in Isabelle (`isabelle/function_release`), because each
of these is about the old fill computation or the old output:
- `Function_Release_Rounds`: `rslt` (the ideal result), `rfill` and `sfill` (the fill program and its
  simulation), `fill_sim`, `clear_sim`;
- `Function_Release_Malicious`: `real_ideal`, `malicious_private`, `malicious_correct`, `real_lossless`,
  `owner_reads_fill`, `stock_suffices` (the new counts);
- `Function_Release_Clearing`: `res`, `clr`, `tau`, `tau0`, `simout`, `clr_out`, `opened_simulated`,
  `clearing_view`;
- `Function_Release_Openings`: `opens`, `simout_opens`, and the export `Conf_Frel`;
- the two instances.
None is wrong about what it models; what it models is no longer the code. I did not restate them.
What I did machine-check are the two clear lemmas the restatement needs, in a new theory
`function_release/Function_Release_Clamp.thy` of the Isabelle tree (checked in a session of its own on
the `Function_Release` heap, 4 s, no `sorry`; in the tree but not yet in its `ROOT`, which the worker
who builds the tree will add): `fills_telescoped` (the tie rule's `fills` of `Function_Release` equals
the units above the price plus `max(R_o, 0) − max(R_{o+1}, 0)`, for every price and starting supply),
`nothing_left_at_equilibrium` (at an equilibrium price the last maximum is 0), and `falling.clip` (the
block search gives `max(x_o, 0)` for every non-increasing integer sequence and block size; instance
`ex_falling`). The count of positive entries that the coupled books use is not mechanized.
Until they are, `openings_are_the_models` in `tests/conformance.rs`, run against a built runner, stops
at the first clamp opening ("an opening the model does not have: block"); without a runner it passes
by not comparing, as before. I left that test as it was rather than narrow it.

### 5. Several books tied by one conversion

`Config::coupling = Some(Coupling { goods, set })`: each order names its book (`Order::in_good`; public,
the slot names it), and a venue converts `set` units of money into one unit of every good and back.
The rule, with the reasons in PROOF.md §13 (Lemma 15):
- y* is the least number of sets minted (negative: merged) at which the books' least clearing prices
  add up to at most `set`; it is found by a multi-way search whose every opened bit is `[y < y*]` at a
  public point;
- each book's least clearing price with `y` more units for sale is counted under shares: it is the
  number of levels at which the excess less `y` is positive, a sequence that only falls, so the block
  search of `turning.rs` gives the count with no opened sign;
- at y* the prices are raised, in the goods' public order, up to the tops of their intervals until
  they add up to `set`; the raise is the telescoped clamp again, with `K − 1` comparisons, and only the
  final prices are opened;
- each book's fills are the clamp with `S_i + y*` for sale.

Public: y*, the K prices and the number of orders in each book. Each owner learns its fill.

**What the note had wrong or left out**, found by building against a solver that tries every price
vector and every `y`:
1. *Free disposal.* Its prose says a book clears at any price in `[lo_i(y), lo_i(y − 1)]`. That is false
   for a book whose total demand is below its supply plus the sets minted: no price clears it. The
   note's script assumes free disposal at price 0 (units nobody bids for stay with the venue) and its
   prose does not say so. I adopted that rule and say it (PROOF.md §13): with it the interval statement
   is exactly right (Lemma 15(a)). In 44 of the test's 120 random books units are left unsold at price 0,
   so it is not an edge case. It also breaks one step of the one-good clamp, "nothing is left after the
   last order": for coupled books the clamp computes the leftover from one more place in each book's
   sequence instead of assuming 0.
2. *A secret bound.* The script searches `y` from `−min_i S_i`, which is secret. The protocol searches
   from `−U`, `U` the public bound on units; leastness puts y* above `−min_i S_i` anyway, because `set` is
   below the number of levels (Lemma 15(b)).
3. *Opening the base prices.* The note proposes to find the prices by K public one-good searches at
   supply `S_i + y*`, whose bits are functions of `lo_i(y*)`. But `lo_i(y*)` is not an output when the
   slack rule raises good `i`: it is the bottom of book `i`'s interval, a counterfactual price. Here it is
   counted under shares and never opened; the raise needs `K − 1` hidden comparisons instead of the
   note's `2K`.
4. *Cost.* The note estimated, for K = 8 goods at 256 levels and 1,000 orders, about 4 MB at 240 rounds
   or 35 MB at 48 rounds. With the block count per book it is 7.1 MB at 96 rounds, or 9.5 MB at 64
   (below).

[RAN `cargo run --release -- 1000 33 S` for the four coupled settings; output in `coupled.out`.]
Per validator per batch, n = 100, f = 33, 1,000 unit orders, orders spread over the books in turn:

| Goods | Levels | `set` | `fan` | Rounds | Comparisons | Products | Online values | Offline values | Total | Total, roots in votes |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3 | 64 | 50 | 1 | 104 | 706 | 6,824 | 25.0 | 1,452.7 | 1,948.9 | 1,516.3 |
| 3 | 64 | 50 | 2 | 64 | 936 | 8,234 | 29.9 | 1,887.9 | 2,253.6 | 1,955.2 |
| 8 | 256 | 200 | 1 | 96 | 3,169 | 33,745 | 116.5 | 6,508.1 | 7,072.1 | 6,663.0 |
| 8 | 256 | 200 | 2 | 64 | 4,663 | 49,015 | 168.5 | 8,943.9 | 9,458.4 | 9,149.9 |

Most of it is the preprocessing of the comparison tables: 3,169 tables of 192 entries at 8 goods and fan 1, against 33,745 products. The cost
grows with `K·√T` per step of the search over `y` and does not grow with the number of orders beyond the
clamp's `√B` per book.

**Tests** (counts printed in `goods-tests.out`). `coupled_books_match_the_reference`: 120 books, 2 to 4 goods, 4 to 16 levels, units and
blocks, both modes, 2-, 4- and 8-way search, each against the brute-force solver (the least `y` with an
equilibrium, the lexicographically greatest equilibrium price vector at it, the tie rule's fills), and
every opened bit of the search equal to `[y < y*]`; sets minted 70 times, none 37, merged 13; 77
raise a price above its book's least clearing price, and 44 leave units unsold at price 0. `coupled_books_with_the_checked_stock`: the real preprocessing, all orders in one book and
spread, so that the stock's count for the worst split is exercised. `coupled_view_depends_only_on_the_outputs`:
the exact view, two books, four levels, three unit orders with public books (0, 1, 1), every limit and
side: 12 classes of (prices, y*), every sampled book agrees with its class and every pair of classes
differs; with an adversary's own order in front, 14 classes of (prices, y*, its fill) over 512 books.
`coupled_parameters_are_checked`. `coupled_prices_add_up_under_crooked_preprocessing`: with a crooked
level vector the prices still add up to `set`, by construction. `nothing_of_a_batch_outlives_it` now
runs coupled books too.

The functionality and the privacy theorem for coupled books are written on paper (PROOF.md §13,
Theorem 6, by Lemma 9 with the classification of its openings); nothing of it is mechanized.

### 6. The settlement design

`docs/clearing-settlement.md` is marked as a design that is not built, and its three holes are
repaired (its §6 has each attack and repair):
1. *A refund that minted value*: REFUND paid from the terms and nothing compared them with the note;
   SETTLE now checks the deposit's asset and amount against the terms, and REFUND pays back the note's
   own asset and amount.
2. *Squatting*: a second slot naming a deposit was refused, so whoever named a public deposit first
   locked its owner out; now any number may name it, the decision keeps the first confirmed one, and
   confirmation needs BIND, which needs the opening and (new statement 7) that the slot's holder be the
   one in the terms.
3. *Freezing*: a certified record of two roots over nothing left no deposit an exit; the result is now
   the explicit list of live entries, posted and checked against the certified hash, and each exit is a
   lookup, so exactly one is open for every deposit whatever the committee certifies.
Conservation is stated as an invariant of every pool transaction with at most `f` corrupt validators,
argued step by step (its §3.2); above `f` the only step that can break it is the final post of the
result, by the batch's net imbalance at the certified price.

### 7. Tests and mutations

[RAN, on the build box, `cargo test --release --locked` in this crate: all 66 library tests passed
(320 s), and `nothing_of_a_batch_outlives_it`. The three conformance tests failed there at first, in
0.00 s, because the sync copies the git-ignored runner built on the Mac, a script that starts the Mac's
Poly/ML; with `PQTR_CONFORMANCE_RUNNER` pointed at no file they skip, as they do without a runner, and
pass. So nothing was compared with the Isabelle model in this run.] New tests: `sandwich_reads_only_its_own_fills`,
`view_around_a_victim_depends_only_on_its_own_fills`, and the five `coupled_*` tests above. Changed:
`counts` (the clamp's comparisons and products, exactly), `checked_stock_end_to_end` and
`wide_search_matches_and_opens_only_the_price` (rounds), `weights_follow_the_opened_coins` (the coins
open with the certificate's products, after every product that fixes the fills),
`view_with_the_adversarys_own_orders` (one key for both modes), `nothing_of_a_batch_outlives_it`
(coupled books).

**Mutations** (`scripts/mutate.py`, now 68 entries): fifteen new, each run alone against the tests named
for it [RAN; `clamp-mutations.out`: 15 mutations, 0 not as expected]. The other 53 were not rerun. The clamp's five (block signs opened, the last block never marked,
the signs inside the marked block ignored, the blocks before it dropped, its first place dropped), the
stock one comparison short, the certificate not compared, and the coupled books' six (units left unsold
assumed sold, the raise not clamped, a counterfactual price opened, the book index unchecked, one digit
not required, the stock sized for the kindest split) are killed. Two survive with the reason written
in the list: the coupled search's check that its signs are explained by some y*, and its check that
the prices lie on the grid. Both are guards for preprocessing outside the assumptions; the prices
telescope to `set` whatever the counts, and no crooked level vector I tried made the counts
non-monotone in `y`.

### 8. What is still open

- **The mechanization lags the code** (§4 above, PROOF.md §11.6): the clear Lemmas 13 and 14 are
  checked, the programs and the view theorems are not restated, and the conformance test of the
  openings fails against the current model when a runner is built.
- **The coupled books are on paper only** (PROOF.md §13), and their tie rule is per book; rationing
  across books is not a question here, since each order is in one book.
- **The rule's residue**: a later ticket learns whether the units ran out before it. A randomized order
  at the price is the lever; not designed.
- **Blocks pay for the 19-bit comparison tables**; a four-digit table is the obvious next step.
- **Settlement is a design**; BIND, SETTLE, the program and the bridge are not written.
### 9. Side-aware crossing priority and $\mathbb F_{8191^{13}}$ equilibrium certificate (23 December)

1. **Side-aware crossing priority (`src/clear.rs`, `src/lib.rs`, `src/goods.rs`).** Applying
   Klemperer's buy-back reduction to slot priority at $p^\star$ treated a seller's buy-back at
   $L_o = p^\star$ identically to a buyer's bid: when Seller Bob (`sell = true`, ask $4$) held Slot 0
   ahead of Buyer Alice (`sell = false`, bid $4$) in Slot 1, Bob consumed $\mathit{left} = 1$ first
   ($x_0 = 1$, 0 sold; $x_1 = 0$, 0 bought) so zero trade occurred between crossing orders. `Placed`
   now retains the unscaled side bit $[\varsigma_o]$ (`Placed::sell`), and `clamp` computes
   $[y_o^{\rm sell}] = [\mathit{at}_o \cdot \varsigma_o]$ (one Beaver product per live order, label
   `side`, +1 round) and $[y_o^{\rm buy}] = [\mathit{at}_o] - [y_o^{\rm sell}]$, feeding the single
   non-increasing length-$2B$ residual sequence (forward $[y_o^{\rm buy}]$ for $o = 0..B-1$, then
   reverse $[y_o^{\rm sell}]$ for $o = B-1..0$; length $2B+1$ for coupled books with free disposal)
   into `turnings`. Setting $x_o = \mathit{strict}_o + (M_o - M_{o+1}) + (M_{2B-1-o} - M_{2B-o})$
   trades full crossing volume $\min(B_\ge(p^\star), A_\le(p^\star))$, fills $100\%$ of the shorter
   side at $p^\star$, and rations only the longer side in forward slot order $0, 1, \dots$ while
   preserving $|R_k| \le BQ$ and exact conservation $\sum_o x_o = S$
   [RAN `crossing_seller_ahead_of_buyer_at_clearing_price_trades`, `matches_reference_exhaustive`,
   `coupled_books_with_the_checked_stock`].
2. **$\mathbb F_{8191^{13}}$ fill-only equilibrium certificate (`src/clear.rs`, `src/lib.rs`).**
   Mode `Bit` now draws nonzero challenge weights $\gamma_0, \gamma_1, \dots, \gamma_B \in
   \mathbb F_{8191^{13}}^\times$ (`Ext::new(k, 136)`, $d = 13$) from `weights_from(&coins)` and opens
   all 13 extension limbs of $\gamma_0(\sum_o x_o - S) + \sum_o \gamma_o(x_o - s_o)(s_o + y_o - x_o)$
   in one round (`13 × 13 bits = 169 bits ≈ 21.1 B` per validator), lifting soundness error from
   $1/8190 \approx 2^{-13}$ to $(8191^{13} - 1)^{-1} \approx 2^{-169}$
   [RAN `extension_f8191_13_certificate_rejects_forged_non_equilibrium_fills`,
   `crooked_preprocessing_and_the_certificate`].


