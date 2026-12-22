# Bit-slot key generation

## 2026-12-21 · Standalone S = 8 prototype

The crate generates degree-2f ML-KEM-768 shares from dealt bits, resolves signed complaints and attributes wrong t̂ openings. Stock libcrux encapsulation and decapsulation succeeded at n = 16 and 100. **14 tests passed and the tests caught 40 of 40 check omissions.** Median whole-session key generation took 266 ms and 2.79 s respectively. One unbatched key cost **2,880,300 bytes per validator at n = 100** and **157,990,000 at n = 2,000** by formula. At 100, seven ML-DSA-65 signatures per validator account for 80.4% of the traffic.

### What runs

This is a single-process protocol simulation with actual signed byte messages, Merkle paths and independently sampled private randomness. The crate has its own workspace and lockfile. It uses the field, extension, interpolation and ML-KEM ring operations from `pqtr-mpc`, the signatures and trees from `pqtr-core`, and libcrux ML-KEM 0.0.13. Run `generate(n, local_chain)` for the simulation or pass a chain callback. Participant IDs are zero-based and Shamir points are ID + 1.

* **Dealings.** For 11 ≤ n ≤ 3328, f = floor((n−1)/3) and k = 2f+1. Each dealer shares L rows of M = 16 bits, L masks and one independent fingerprint blind. Every scalar has fresh degree-2f Shamir randomness. The masks, blind and proof use the workspace field K = GF(3329¹³). Each private packet has a fresh 32-byte salt and a Merkle path to a signed root. A missing or unreadable packet triggers a signed request and a signed public repair checked against that root. A failed repair excludes the dealer.
* **Combined proof.** Following Component 2 of [the Python study](../folded-and-bitslot/REPORT.md), interpolate each row at 0 through M with the mask at 0. After the first roots, draw ρ and share the quotient h of Σρᵢ fᵢ(fᵢ−1) by Z = ∏ⱼ₌₁ᴹ(X−j) at 0 and M+1 through 2M. After the second roots, draw r outside both node sets. Sign the L+1 answers at r. After those answers, draw β and sign one degree-2f polynomial combining their sharings. Check the gate identity, polynomial length, constant and every receiver evaluation. A signed complaint opens the two committed packets at the complainant's own index. The resolver recomputes the mismatch using those openings. A false complaint cannot disqualify a dealer merely by asserting a mismatch.
* **Assignment.** Require at least n−f accepted dealers. After qualification, shuffle them in independent rounds, take disjoint groups of eight, and consume one unused bit per member of each group. Each coefficient is the sum of eight publicly flipped bits minus four. This gives 768 secret and 768 error coefficients. A separate SHAKE domain supplies the matrix seed. Each validator computes ŝ and t̂ = Âŝ + ê locally.
* **Coin interface.** The five checkpoints follow first roots, quotient roots, answers, accepted combined proofs and t̂ commitments. Each chains the previous digest, stage and ordered signed records. The provider sees a finalized checkpoint before returning its value and first-known height. The driver rejects heights at or before finalization and repeated values. Heights are simulated logical heights. The callback must supply truthful availability data and fresh unpredictable randomness. A dishonest provider can relabel an old value. The included provider draws OS randomness on demand.
* **Sender and release.** The sender checks only the authenticated 1,184-byte ek and calls stock libcrux ML-KEM-768 encapsulation. The ciphertext is 1,088 bytes. Release interpolates k distinct shares, checks all extra points, checks both coefficient vectors in [−4,4], and derives z from ek and encoded ŝ as in the workspace. S = 8 changes the key distribution from FIPS 203 key generation. The prior study's coalition and failure estimates were not re-estimated here.

### Attributing a wrong t̂ share

The dispute uses a masked fingerprint per dealer. This costs an extra public polynomial per dealer and avoids publishing private inboxes on a bad opening.

1. Each validator signs a commitment to its salt, summed blind share and t̂ share before the fifth coin. That coin supplies 768 independent projection weights R in K.
2. Each accepted dealer signs a degree-2f polynomial for its contribution to ⟨R,t̂⟩ plus its independent blind polynomial. The implementation projects the public linear map on basis vectors once and reuses the weights for all sparse contributions. Public flips enter constant terms, and the aggregate subtracts the projection of the all-fours vector once.
3. Receivers check each polynomial against their first-round packet. An upheld signed complaint identifies that dealer and aborts before opening. With at least k honest checks, a degree-2f polynomial is fixed by those evaluations.
4. Each validator signs its opening. The judge checks both signatures in the session and sender slot, the commitment, canonical encoding and masked projection against the aggregate polynomial at that index. An invalid signature supplies no blame. An authenticated inconsistency names its signer. The judge has no private state or fault list. The remaining k or more valid rows determine t̂, with a degree check on any surplus.

In the mixed run, dealer 3 dealt a non-bit. Posters 0 and 9 changed openings after commitment and 5 and 15 committed to wrong t̂ shares. An altered packet attributed to 4 failed signature verification. The result excluded dealer 3 and blamed exactly 0, 5, 9, 15 for openings. The remaining 11 points sufficed and all three ciphertexts opened.

### Tests and mutations

Run from the crate directory on a build host.

```sh
cargo test --release --locked --lib bitslot_ -- --test-threads=1
python3 mutate.py
cargo test --release --locked --lib bitslot_honest -- --nocapture --test-threads=1
```

The final filtered run passed all 14 tests, with zero failures or ignored tests.

| Tests | Count | Coverage |
| --- | ---: | --- |
| `bitslot_honest_16`, `bitslot_honest_100` | 2 | All shares and two threshold subsets agree, k−1 fails, three libcrux round trips per key, bytes match formula |
| `bitslot_assignment`, `bitslot_combined_proof` | 2 | Distinct dealers, capacity with f exclusions through n = 2000, row identity and every evaluation, non-bit |
| `bitslot_dealings`, `bitslot_complaint_evidence`, `bitslot_quorum` | 3 | Non-bit, off-polynomial share, bad constant, repair success and failure, signed and forged complaints, too few dealers |
| `bitslot_refuses_early_coin`, `bitslot_coin_order` | 2 | Same-height, pre-dealing assignment coin and replay refusal |
| `bitslot_dispute`, `bitslot_judgment`, `bitslot_projection_complaint` | 3 | Mixed run above, every signer position at 16, forged and malformed openings, true and false projection complaints |
| `bitslot_wire`, `bitslot_release_checks` | 2 | Signature context, every byte in a private packet, malformed signed leaves, release dimensions, degree, bounds and ek checks |

`mutate.py` compiles an instrumented scratch copy, checks the selected tests without mutations, then enables one omission per process. Each invocation must run exactly one test. The first run detected 39/40. Appending a byte to an existing packet also broke its path, so a missing length check went unnoticed. A new test commits to a longer packet under a valid signed root. The repeat detected **40/40**, covering coin and proof challenges (3), dealings and complaints (10), signatures and wire encodings (10), t̂ opening and projection checks (9), release and sender validation (8). These are selected source mutations of protocol checks. A failing test includes a panic. The runner does not mutate dependency internals.

### Bytes and timings

Per receiver, per single key, counting its own slots too. Private bytes sum transmitted packet lengths. Public bytes sum every signed body and signature once as downloaded by a validator. Addressing, stage and session are implicit in chain slots. The counts exclude transport, PKI distribution, chain consensus and beacon delivery. No complaints occur in these measurements.

| n | L | k | Private | Public | Total bytes | Basis |
| ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 16 | 96 | 11 | 78,464 | 429,488 | 507,952 | measured |
| 100 | 12 | 67 | 140,000 | 2,740,300 | 2,880,300 | measured |
| 2,000 | 1 | 1,333 | 2,344,000 | 155,646,000 | 157,990,000 | formula only |

Let L = ceil(1536 / (16 floor((n−f)/8))) and h = ceil(log₂ n). Base elements pack into 12 bits and each extension element occupies 20 bytes. The two roots, answers, combined polynomial, commitment, projection polynomial and opening carry seven 3,309-byte signatures per participant.

```text
private = n × [2(32 + 32h) + 24L + 20(L + 18)]
public  = n × [7 × 3309 + 64 + 20(L + 1 + 2k) + 32 + 32 + 20 + 1152]
```

The previous study modeled 1,000 keys per dealing, smaller proof elements and fewer messages. Here signatures alone cost 2,316,300 bytes per receiver at 100. At 2,000 the two public polynomials alone cost 106,640,000 bytes. Batching signatures and proofs across keys is the first bandwidth improvement to measure.

Three serial release-mode runs on the designated timing host, two tests passed each time. Wall time covers the whole simulated committee, including fresh signing keys, dealer and receiver work and one shared board verifying posts. It excludes build time, network latency and the subsequent release and interoperability checks.

| n | Generation samples (seconds) | Median | Median subsequent checks |
| ---: | --- | ---: | ---: |
| 16 | 0.1943, 0.2663, 0.2905 | 0.2663 s | 0.565 ms |
| 100 | 2.6446, 2.7881, 2.8026 | 2.7881 s | 2.378 ms |

### What remains

The driver models finalized delivery, private channels and a trusted coin source in memory. Production integration needs real finality and availability evidence, message scheduling and deadlines, durable dispute evidence, secret erasure and retry handling for a pre-opening abort. Release assumes honest published secret shares. There is no Byzantine release decoder here. A formal privacy and soundness argument for the complete transcript, including repairs, projection blinds and selective aborts, remains open. The prototype establishes functional interoperability and observed attribution in the tested cases.

## 2026-12-21 · Round 2 · Bandwidth across a session

At n = 100 the busiest validator received **50,958 bytes per key at 96 keys**, down 56.5× from 2,880,300 in round 1. At n = 16 the figure was **23,239 bytes per key**. At 100, the remaining gap to the study's roughly 24 kB comes principally from 31,022 bytes of ML-DSA signatures per key. Session batching makes the largest difference. One key still costs 2,821,692 bytes at 100.

### Measurements

Each entry below is a complete generated session. Private and public columns are measured bytes per session including self slots. The per-key peak uses the receiver with the largest download. The mean divides the actual stripe payloads evenly for accounting. All posts, signatures and authentication paths count. Chain addressing, finality, randomness delivery, transport and pre-existing public keys remain outside the count. No faults were injected for timings.

| n | Keys | L × M per dealer | Private peak | Public | Mean B/key | Peak B/key | Session seconds |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 1 | 32 × 48 | 28,784 | 409,008 | 437,792 | 437,792 | 0.587 |
| 16 | 8 | 81 × 152 | 156,224 | 521,360 | 84,601 | 84,698 | 1.946 |
| 16 | 96 | 288 × 512 | 1,541,936 | 688,976 | 23,231 | 23,239 | 11.479 |
| 100 | 1 | 12 × 16 | 81,392 | 2,740,300 | 2,821,692 | 2,821,692 | 2.421 |
| 100 | 8 | 32 × 48 | 221,896 | 3,336,116 | 444,135 | 444,752 | 7.063 |
| 100 | 96 | 96 × 192 | 1,326,432 | 3,565,492 | 50,906 | 50,958 | 42.516 |

These are single wall-clock samples from the final serial release-mode sweep on the designated timing host. They include all parties, signing key generation and the shared verification board, excluding compilation, subsequent release checks and network delay. A previous seeded sweep before adding the final dispute attribution checks gave the same byte counts and 33.42 s for the 100 × 96 session. Host load varies. A sweep before enabling seeds measured 73,953 B/key at 100 × 96 and 47,950 at 16 × 96.

### Changes in protocol order

1. **One root per active sender per round.** As in [the MPC report, §9](../../docs/reports/pqtr-mpc-improve.md), leaves bind session, round, sender, recipient and body. ML-DSA-65 signs session, round, sender, count and root. The board verifies once on admission, rejects replacement and looks up that exact slot for `readable`. Readers also enforce the relevant length and canonical field encoding. A missing signature leaves no admitted root. A disputed packet cannot supply its own root. Delivery, repair, both complaint types and opening replay use the same lookup. A repair must pass both its own public round and the original private path.
2. **One proof across the pool.** For B keys, deal at least B × ceil(1536 / floor((n−f)/8)) bits per dealer. Choose M in multiples of eight to minimize 2L + M, for L rows sufficient to cover the pool. All dealers finish the first commitments before ρ, all quotient commitments before r and all answers before β. Each dealer supplies one quotient and one combined answer polynomial. Every bit still participates in the proof. Randomness for the matrix, flips and permutations is separated by key index after qualification. Each dealer consumes successive unused bits across the batch. The same threshold and f-dealer reserve apply.
3. **One committed opening across keys.** Each party commits once to its whole vector of t̂ shares, one salt and one summed blind. The post-commitment coin produces an independent weight per coordinate of that vector. A single masked projection polynomial per dealer suffices for that one check. Only the public polynomials need conversion from dealer evaluation points to common monomial coefficients.
4. **Remove the replicated opening.** When cheaper, send one signed-tree stripe of each opening to each validator. Each validator checks all rows for its stripe and posts the interpolated stripe. Only once these claims are fixed does a sixth coin choose the projection for confirmations. All n confirmations must lie on one degree-2f polynomial with constant equal to the projected claim. The k honest points needed to determine the polynomial exist under the stated fault bound. Checking only the first k would miss contradictory surplus posts. An inconsistency triggers public replay of the original opening packets and paths. Recovered t̂ checks signed claims, and an authentic opening checks its sender's confirmation. A forgery supplies no blame. One-key sessions retain the cheaper direct opening.
5. **Remove explicit random rows.** Each dealer fixes the value at zero and independently seeds 2f private evaluations per dealing round with 32-byte SHAKE seeds. Remaining points are interpolated and sent explicitly. Cyclic rotation balances the count of full rows exactly. The seed replaces the salt and payload at its own point. The design now relies on pseudorandom expansion for those shares. No seed is shared across recipients or rounds. A receiver opening a complaint reveals just its own packet.

Dense paths derive their index and count from the roster. Broadcast singletons have empty paths and derive the signed root from the body. Sparse complaints share a tree per sender and carry an index and siblings. Public matrix seeds derive from the assignment coin, with no per-key transmission. The whole opening has one 52-byte header, carried in stripe zero. This is why receiver zero has the peak count. Every other stripe differs in payload by at most one three-byte pair before the header.

### Reconciliation

Let h = ceil(log₂ n), k = 2f+1, and B be the batch size. The two dealings cost each receiver

```text
2n(32 + 32h) + (n−2f)[1.5 LM + 20(L + M + 2)].
```

Direct publication costs n[7 × 3309 + 64 + 20(L + 1 + 2k) + 32 + 52 + 1152B]. For stripes replace n(52 + 1152B) with n(32 + 2 × 3309 + 20) + 1152B in public traffic. Add n[32h + 52 + 3 floor(384B/n)] to receiver zero's private traffic. For the mean use 32nh + 52 + 1152B instead. The sweep asserts the measured peak equals `batch_bytes` on every generated key. Each output's `bytes` reports the entire session, so divide only once.

At 100 × 96 the 900 round signatures cost 2,978,100 bytes, leaving 19,936 B/key of other traffic at peak. The [study's §2.8](../folded-and-bitslot/REPORT.md) modeled a 1,000-key dealing, a smaller proof field, fully explicit rows and no signed opening protocol. This prototype uses 13-limb extension elements, reserves capacity for f exclusions, and includes the actual opening and signatures. Seeded rows counterbalance some of those costs. The observed 50,958 B/key is about 2.1× the 24.4 kB comparison figure. The cost of the extra confirmation round is included.

### Verification

```sh
cargo test --release --locked --lib bitslot_ -- --test-threads=1
python3 mutate.py
cargo test --release --locked --lib bitslot_measure -- --ignored --nocapture --test-threads=1
```

The final filtered suite passed 20 tests with one measurement test reserved for the separate timing command. That command passed its one selected test. The original 14 tests listed above passed along with these additions.

| Test | Result |
| --- | --- |
| `bitslot_forged_message_blames_nobody` | A message from another signer's valid tree is unreadable under the target's name. The real opening still works. |
| `bitslot_missing_round_signature` | Both messages of the unsigned sender are silent. All 15 other senders remain readable. |
| `bitslot_batch_proof` | Honest 8- and 96-key pools pass. A non-bit at the end of the reserved pool fails. |
| `bitslot_batch_dispute` | A wrong last coordinate before commitment identifies poster 7 and all eight keys open after replay. |
| `bitslot_stripe_replay` | False claim, false surplus confirmation and altered packet trigger replay. Only the two signed deviations yield blame. |
| `bitslot_seeded_rows` | Every rotated dealer position agrees with polynomial evaluation and byte counts. |
| `bitslot_measure` | Six sessions, 210 distinct-within-session keys, three stock libcrux round trips each, 630 total. All keys also release from two threshold subsets and the full committee. |

The root-only mutation run detected 43/43 omissions. The seeded and striped run detected 46/46. The final run detected **48/48**, retaining the original checks and adding receiver binding, signed count, root replacement, stripe path, claim verification, surplus confirmations and both attribution checks. Each instrumented process runs one filtered test after unmutated controls. These are selected omissions, with test panics counted as failures.

### Remaining work

The simulation assumes finalized chain slots, trusted coin availability heights and private channels. It holds all participants in memory, handles up to 96 keys, and replays every signed opening packet on a dispute. The benchmark covers honest sessions. It does not price worst-case replay, prove transcript privacy or implement Byzantine secret-share release. The next bandwidth experiment I recommend is a larger streamed session that retains round authentication while amortizing the nine signatures per party over more keys. At 96 keys those signatures alone exceed the earlier model at n = 100.

## 2026-12-22 · Round 3 · One statement per validator per round

The signed root per (round, sender) is replaced by `pqtr_core::auth`: a validator signs one statement per chain round over a root of everything it sent in that round, in every session on the chain, and a message carries an opening under that root. Sessions now run side by side on one chain (`generate_sessions`). At n = 100 with 96 keys a session, a key costs **20,213 bytes when the statements ride in votes that are signed anyway**, against 50,958 in round 2. **With a signature of its own on every statement one session costs 51,235 bytes per key, 0.5% more than round 2; two sessions side by side cost 35,174 and four cost 27,143.** 26 tests pass and the tests catch 59 of 59 check omissions. The design, the other protocols and what a consensus harness must provide are in [the authentication note](../../docs/authentication-layer.md).

### What changed

1. **The chain's shared part** (`wire.rs`, `Net`). It holds the round counter, each validator's open transcript and the record of statements. A statement is the validator's vote of the round: its context is the chain head it extends, and it is admitted only for the open round, on that head, under the key of the validator it names. The first statement of a validator for a round stands. The model has no proposer, quorum or late vote.
2. **A session's view** (`Board`). It registers a session's messages in the validators' transcripts under addresses (session, kind, receiver, index), remembers the round in which the session sent each kind, and reads a message only against the statement on record for that sender and round. Delivery, repair, both complaint types, opening and replay use that one lookup.
3. **Sessions are tasks.** A session waits at the end of each round; the round ends when every running session waits. Messages that sessions send in one round fall under one statement. An honest session takes 13 rounds, 15 with stripes; 7 and 9 of them carry statements.
4. **Wire.** A dealing row has no salt and no path of its own. Its receiver gets one salt and one path per dealer and round, for all sessions together. A repair or a complaint carries the original message with its opening in `Opening::encode`'s form, and nothing after it.
5. **Readers check the statement where the old board asserted it.** Answers, combined polynomials, commitments, projections, claims and confirmations are read only if readable. A dealer without a statement for one of its rounds is excluded; an opening or commitment without one is ignored and blames nobody; a projection without one aborts and names its dealer; an unreadable claim or confirmation sends the opening back to the signed packets. Every receiver that can rebuild its stripe now claims it, where the earlier driver stopped at the first receiver that could not.

### Measurements

Per receiver (the busiest), bytes. "Own" is one session's message bodies. "Shared" is per run whatever the number of sessions: 32 bytes of root per statement, and one salt and one path per sender per private round. Signatures are counted apart.

| n | Keys | Sessions | Own posted | Own private | Shared posted | Shared private | Statements | B/key, own signatures | B/key, in votes | Round 2 peak B/key |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 1 | 1 | 37,376 | 24,304 | 3,584 | 5,120 | 112 | 440,992 | 70,384 | 437,792 |
| 16 | 8 | 1 | 43,328 | 149,696 | 4,608 | 7,680 | 144 | 85,226 | 25,664 | 84,698 |
| 16 | 96 | 1 | 210,944 | 1,535,408 | 4,608 | 7,680 | 144 | 23,283 | 18,319 | 23,239 |
| 16 | 96 | 2 | 210,944 | 1,535,408 | 4,608 | 7,680 | 144 | 20,737 | 18,255 | |
| 16 | 96 | 4 | 210,944 | 1,535,408 | 4,608 | 7,680 | 144 | 19,464 | 18,223 | |
| 16 | 96 | 8 | 210,944 | 1,535,408 | 4,608 | 7,680 | 144 | 18,828 | 18,207 | |
| 100 | 1 | 1 | 417,600 | 34,416 | 22,400 | 51,200 | 700 | 2,841,916 | 525,616 | 2,821,692 |
| 100 | 8 | 1 | 348,416 | 152,520 | 28,800 | 76,800 | 900 | 448,080 | 75,817 | 444,752 |
| 100 | 96 | 1 | 577,792 | 1,257,056 | 28,800 | 76,800 | 900 | 51,235 | 20,213 | 50,958 |
| 100 | 96 | 2 | 577,792 | 1,257,056 | 28,800 | 76,800 | 900 | 35,174 | 19,663 | |
| 100 | 96 | 4 | 577,792 | 1,257,056 | 28,800 | 76,800 | 900 | 27,143 | 19,388 | |

The sweep asserts each session's bytes against `batch_bytes(n, keys)` and the shared counts against `shared_bytes(n, keys)`, which does not take the number of sessions. Every key of every session is distinct within its run and passes the checks of round 2 (two threshold subsets, the whole committee, three libcrux round trips). Single wall-clock samples on a loaded Apple laptop, all parties in one process: 20.6 s, 34.8 s and 74.2 s for one, two and four sessions at n = 100 with 96 keys; 7.1 s, 15.3 s, 32.3 s and 45.8 s for one, two, four and eight at n = 16.

One session with its own signatures is 26,624 bytes larger than in round 2 at n = 100 with 96 keys. Every statement carries its 32-byte root, where the round 2 board derived the root of a single broadcast from its body (19,200 bytes over six rounds). Receiver zero gets a salt per dealer and private round, where seeded rows and slices had none (7,424 bytes).

```text
own private = sum over dealers of the two rows' bodies  [+ n slices with stripes]
own posted  = n × [20(L + 1 + 2k) + 32] + n(52 + 1152B)         direct
            = n × [20(L + 1 + 2k) + 32] + 1152B + 20n            stripes
shared      = 32 × statements + 32 × n × private rounds × (1 + path)
statements  = 7n direct, 9n with stripes; private rounds 2 or 3; path = 7 hashes at n = 100, 4 at 16
```

### Verification

```sh
cargo test --release --locked --lib bitslot_ -- --test-threads=1
python3 mutate.py
cargo test --release --locked --lib -- --ignored --nocapture --test-threads=1 --exact integration::bitslot_measure
BITSLOT_N=100 BITSLOT_SESSIONS=4 cargo test --release --locked --lib -- --ignored --nocapture --test-threads=1 --exact integration::bitslot_measure_sessions
```

The filtered suite passed 26 tests with the two measurement tests reserved. The 20 tests of round 2 pass with their expectations of who is rejected and who is blamed unchanged; `bitslot_wire`, `bitslot_missing_round_signature`, `bitslot_complaint_evidence` and `bitslot_forged_message_blames_nobody` were rewritten for the new board. One test of a coin dated at the last height came from the integration pass. Added here:

| Test | Result |
| --- | --- |
| `bitslot_statements` | A statement is admitted only for the open round, on the chain's head, under its validator's key; a planted first statement stands and what its validator then sends in that round opens under nothing. A message does not open as another kind, session, receiver, sender or index, including another kind with the same body to the same receiver in the same round, nor after its kind's round has moved. |
| `bitslot_sessions_share_statements` | One and three sessions, direct and striped: the shared counts are equal and match the formula; all keys are distinct and open. |
| `bitslot_sessions_fail_apart` | On one chain: a clean session; one with a lost packet, a false complaint and a wrong committed share, which blames exactly 7; one that ends with too few dealers. |
| `bitslot_unsigned_validator_is_silent_in_every_session` | Validator 7 never signs. It is rejected as a dealer in both sessions, nobody is blamed, all keys open from the other fifteen openings. |
| `bitslot_round_without_statement` | One unsigned statement at each step: dealing, quotient, answers and combined polynomial exclude the dealer; commitment and opening leave fifteen and blame nobody, also when the unreadable opening is wrong; projection aborts naming the dealer; claim and confirmation force replay and blame nobody, also when false. The validator is silent in the session beside it. |

The mutation run detected **59 of 59**. Of the 48 of round 2, 38 are kept as they were. The ten that named the old board's signature, digest, leaf, path, root replacement and packet length are replaced by twelve on the new board: an unsigned statement admitted; a statement of another round or of another chain head; an address without its session, kind, receiver, index or sender; a message read without its opening; a row read without its statement or at another length; a carried message followed by further bytes. Nine more cover item 5: the six readers, a false claim and a false confirmation blamed without a statement, and a claim missing from the set. The signature check and the trees are in `pqtr-core`, whose own list of 50 omissions is `crates/pqtr-core/research/mutate_auth.py`.

### Remaining work

No consensus protocol carries the statements: `Net` is a hash chain of them. `stripes::use_stripes` still decides with a signature priced per round. Pairwise tags, which would let a round's messages travel before its statement, are not used. The round 2 list of remaining work stands otherwise.

## 2026-12-22 · Round 4 · Statements on a consensus harness

`Net` now runs `crates/pqtr-bft`: every validator has a node, a statement is its RATIFY of a height, and readers take statements from the next decided block. The protocol, its message bodies and its round count are unchanged; round 3's items 1 and "Remaining work" are superseded.

1. **A round is a height.** A node asks for its RATIFY's root when it has decided and waits for the sessions; the RATIFYs of height h are on record in block h + 1, and the answers go with the RATIFY of h + 1. A run of 15 rounds decides 16 heights.
2. **Only the next block counts.** The harness records a late RATIFY in a later block. The parties have acted without it by then, so it is not read (`bitslot_statements`).
3. **What the harness checks.** Signature, height, chain digest and one statement per validator are conditions of a valid block, so `Net` no longer checks them. The tests plant a false root in a RATIFY and deliver one a height late.

### Bytes

A validator receives each root twice: in the RATIFY its owner sends to everybody, and in the block that records it. Round 3 counted 32 bytes per statement. Measured at validator zero as the difference between a run and the same heights with empty RATIFYs (`bitslot_measure`), one session. At n = 16 with 96 keys validator zero makes one of the blocks itself, so it receives 16 roots fewer:

| n | Keys | Roots in blocks | Roots in RATIFYs | B/key, round 3's count | B/key with both copies |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 1 | 3,584 | 3,360 | 70,384 | 73,744 |
| 16 | 96 | 4,096 | 4,320 | 18,319 | 18,359 |
| 100 | 1 | 22,400 | 22,176 | 525,616 | 547,792 |
| 100 | 8 | 28,800 | 28,512 | 75,817 | 79,381 |
| 100 | 96 | 28,800 | 28,512 | 20,213 | 20,510 |

With two and four sessions at n = 100 the second copy adds 149 and 74 bytes per key to round 3's 19,663 and 19,388 (computed, not run at that size). At n = 16 two and four sessions were run: the difference is 4,096 bytes in blocks and 4,320 in RATIFYs, whatever the number of sessions.

**What the chain itself costs.** Over the 16 heights of one session at n = 100 a validator receives 31.2 MB of consensus: 15.4 MB of blocks, nearly all of it recorded votes, 10.7 MB of votes and 5.1 MB of RATIFYs. That is 1.95 MB a height, against 1.94 MB of protocol data in the whole session with 96 keys. The harness broadcasts every vote to everybody and then repeats it in a block in full. If a session had to pay for its heights alone they would cost 325 kB per key; the figures above hold for a chain that decides those heights anyway. Blocks that name votes by hash, or a collector's aggregate, would take most of the block bytes away. Neither is built.

28 tests pass, the two measurements included, and the tests catch 57 of 57 omissions. Three of round 3's list are gone, because the harness makes those checks and has a list of its own (`crates/pqtr-bft/research/mutate.py`); a statement read a round late is new.
