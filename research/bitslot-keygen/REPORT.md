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
