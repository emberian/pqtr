# Dealer-free ML-KEM-768 in a semi-honest simulator

**Yes for stock Encaps and Decaps, and for independent ideal CBD₂ coefficients. No for literal equality with seeded KeyGen.** At 2,000 validators packing reduced the release payload from 1,200 to 8 bytes. It reduced mean generation traffic from 53,317 to 37,253 bytes per validator. The single-key simulation does not substantiate a sub-kilobyte packed generation budget.

This is a Rust simulation with static passive corruption, private authenticated links, correct collectors and a public matrix seed. All validators live in one process. There is no trusted party generating or reconstructing the whole private key before release. A process observer can see all shares. Do not deploy this as an active protocol.

## What the recipient can verify

[The standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) specifies a deterministic expansion of 32 bytes d in Algorithm 13. For fixed hash functions, at most 2²⁵⁶ triples (ρ,s,e) can result. Even fixing ρ, independent CBD₂ has 5¹⁵³⁶ possible (s,e) pairs. The private and public key together determine both vectors by inverse NTT and subtraction. Thus the difference persists in the serialized **pair**. Equality with the ideal sampling law assumes uniform independent inputs, as when idealizing the seed expansion and PRF outputs for a fresh key. Literal seeded generation would require jointly evaluating G and the PRF on a hidden seed. There is no d here and no seed-consistency claim or FIPS module certification.

The code under [pqtr-mpc](../crates/pqtr-mpc/src/) supplies three independent checks.

1. **Arithmetic.** The seeded test in [ring.rs](../crates/pqtr-mpc/src/ring.rs) derives 32 libcrux key pairs from 64-byte inputs. It separately expands d with SHA3-512 and the rank byte, samples the six polynomials with SHAKE256 and CBD₂, and expands the matrix with SHAKE128 in column-then-row byte order. The bit-reversed powers of 17, quadratic base products and little-endian 12-bit encoding reproduce all 1,152 bytes each of ŝ and t̂ on every trial. Forward/inverse round trips also pass.
2. **Uniformity.** In [bits.rs](../crates/pqtr-mpc/src/bits.rs), ROOT_INV stores the inverse of the unique root c in 1 through 1,664 for each nonzero square. Only the public opening indexes it. For every such square, the two equally likely preimages c and −c yield signs +1 and −1. The function bit adds one and multiplies by 1,665, the inverse of two. The exhaustive test visits all 3,329 residues and verifies exactly one zero bit and one one bit per nonzero square. For r = 0, divisor returns None. The sampler queues that slot, consumes a fresh unused candidate at the same slot in a spare row and retries on zero, with fresh batches until done. Selection depends only on public squares. No zero becomes a bit by default and no candidate feeds two bits. A forced retry test exhausts all three spares, verifies the fourth replacement changes only its intended slot and checks the extra three rounds.
3. **Interoperability.** [tests.rs](../crates/pqtr-mpc/src/tests.rs) validates ek and encapsulates *before* release, then serializes and parses a reordered threshold subset. [release.rs](../crates/pqtr-mpc/src/release.rs) constructs the 2,400-byte dk as ByteEncode₁₂(ŝ) ‖ ek ‖ SHA3-256(ek) ‖ z. The 1,184-byte ek contains ByteEncode₁₂(t̂) ‖ ρ. Unmodified libcrux-ml-kem 0.0.13 accepts the keys and decapsulates to the same shared secret. This passed on all 256 statistical trials, additional sizes including a partially filled block, and all six benchmark keys. Input checks and pair consistency do not establish seeded provenance.

### Why the bits are jointly independent

Each contributor samples independent field elements from OS randomness by accepting 16-bit words below 19·3329 and reducing modulo 3329. Every residue has 19 representatives. Rejection timing is independent of the retained value. In [sharing.rs](../crates/pqtr-mpc/src/sharing.rs), a batch of b outputs uses b+f distinct contributors. Any b columns of the Cauchy extraction matrix are invertible. Even after fixing the corrupted contributions, at least b independent honest vectors remain. Hence the output slots are jointly uniform. Sharing randomness is independent across rows and the zero masks use a separate extraction.

The collector sees the degree-2D square polynomial masked by a fresh uniform polynomial vanishing on all secret slots. Even conditional on f observed evaluations, the remaining mask randomness covers the entire space of polynomials vanishing there and on the slots. The collector gets only the squares and the information already fixed by its coalition. The same argument with independent uniform high-degree masks covers the packed linear transform. For the unpacked public-key opening, t̂ and f evaluations already determine a degree-f sharing. The privacy statement is **no additional information beyond public output** for up to f static semi-honest parties under the stated assumptions.

Conditional on the squares, all nonzero signs remain independent. The four independent planes per coefficient give b₀+b₁−b₂−b₃ with probabilities (1,4,6,4,1)/16. Distinct coefficients of s and e use disjoint bits, and the independent last 256 bits supply the 32 bytes z. Sampling one aggregate noise vector avoids the growth from summing separately sampled dealer keys.

The bit technique follows [Rotaru et al., Figs. 4 and 9](https://eprint.iacr.org/2019/1300) and [Bootland et al., §7.1.5.3 and Fig. 67](https://eprint.iacr.org/2025/699). Their active protocols and security theorems are not imported.

### Statistical cross-check

One run with 128 independent keys per mode at n = 16, recovering both vectors from the serialized pair. Expected counts per row were 12,288 / 49,152 / 73,728 / 49,152 / 12,288.

| Width | −2 | −1 | 0 | +1 | +2 | Pearson χ², 4 df |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 12314 | 49165 | 74043 | 49046 | 12040 | 6.63808 |
| 3 | 12165 | 49218 | 73752 | 49148 | 12325 | 1.43937 |

This histogram checks the marginal law. The independence argument above does the work for the joint law.

## Protocol and thresholds

Use Params::new(n, width), then generate(rho). Each Generated contains ek, shares and traffic. Release each Share::payload with its authenticated zero-based index. Use parse_share and release with distinct votes bound externally to the same key and roster. The returned expanded private key and secret buffers use zeroize. Field arithmetic uses fixed-modulus integer operations and public exponents. Rejection flags, announced squares, public interpolation points and published release messages may affect control flow. No compiler-level timing or erasure audit was performed.

Fix ρ before dealing. I recommend a domain-separated hash of a previously released independently generated key with the chain, epoch and key identifier. This requires a fixed predecessor and no choice among outcomes. For bootstrap, use a commit-reveal beacon with a defined withholding rule or a VDF over finalized chain randomness. These choices need their own bias analysis. The benchmarks use OS randomness. No beacon traffic is counted.

For f = floor((n−1)/3), D = f+ℓ−1. Slot points are 0,−1,…,1−ℓ and party points 1,…,n. Allowing zero as a slot supports 3,328 validators unpacked. D+1 evaluations reconstruct, while any f can be independently prescribed at fixed slots. The generation column below is the erasure budget for reconstructing degree-2D products, **not** a guarantee that collectors or contributors can disappear. There is no timeout or fallback implementation.

| n | ℓ | Private through f | Required votes | Generation erasures | Release errors with n votes | Release B, model → wire |
|---:|---:|---:|---:|---:|---:|---:|
|16|1|5|6|5|5|1200 → 1200|
|16|3|5|8|1|4|400.5 → 401|
|100|1|33|34|33|33|1200 → 1200|
|100|12|33|45|11|27|100.5 → 101|
|2000|1|666|667|667|666|1200 → 1200|
|2000|223|666|889|223|555|7.5 → 8|

Packed normalization multiplies each sharing by the degree-(ℓ−1) interpolant of its public inverse roots. Spare slots use the matching basis polynomial. The degree is at most D+ℓ−1. One masked transform takes (s,e,z) to (ŝ,t̂,z), reducing degree back to D. Each of f+1 contributors deals a random high-degree input and a separately randomized degree-D sharing of its linear image. Open the difference from the summed input mask and add its public image to the summed output shares. This stores ŝ directly and folds the reduction into the transform. Unpacked NTT and matrix operations are local on each validator's column. The generic reduction is also tested with degree-2D products and two disjoint reconstruction sets.

Release uses punctured Reed–Solomon syndromes and Berlekamp–Massey per block, checking the union of erroneous senders against floor((votes−D−1)/2). It also checks canonical encodings, byte ranges and that recovered s,e lie in [−2,2]. The fault test recovers the identical dk with five or four erroneous senders at n=16, rejects a further inconsistent sender in that fixture, and rejects duplicate, short or malformed input. Beyond the radius there is no decoding guarantee. In particular ek does not bind z.

## Cost against L9

One release-mode simulation per row, wall time for all parties together, with [raw output](MPC_BENCH.txt). Generation includes sampling, preprocessing and ek assembly. Release uses all n votes including syndrome checks. Timings exclude network waits, transport, libcrux validation and the initial public seed. These are single observations, not latency distributions. The saved run precedes factoring the same transform into a reusable reduction and adding the test hook for forced zero candidates.

| n | ℓ | L9 passive B | L9 active estimate B | Simulated mean B | Min–max B | Rounds | Zeros retried | Generate ms | Release ms |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|16|1|47913|95825|46384|46356–46414|5|2|4.556|0.076|
|16|3|20341|40681|34018|25157–48765|7|3|2.033|0.043|
|100|1|51361|102723|49787|49673–49968|5|2|20.370|0.588|
|100|12|5482|10964|30013|16234–56922|7|4|6.857|0.127|
|2000|1|51991|103981|53317|49915–55910|5|2|4474.859|190.394|
|2000|223|387|775|37253|4100–723738|7|0|1115.488|23.262|

### Per-stage comparison

Each cell is **L9 passive / simulated** mean bytes sent per party, rounded to 0.1 B. Network-wide field counts are in the raw output. The last column adds simulated byte alignment. Release is separate. The model's active column above doubles every passive term as an estimate only.

| n, ℓ | Random x | Zero masks | Square openings | Reduction and transform deals or t̂ mask | Masked differences | t̂ openings | Padding B |
|---|---:|---:|---:|---:|---:|---:|---:|
|16, 1|13090.9 / 13103.4|13090.9 / 13103.4|18000 / 18008.4|1570.9 / 0|0 / 0|2160 / 2160|8.4|
|16, 3|4375.2 / 4379.1|4375.2 / 4379.1|6015.9 / 12031.9|2663.2 / 8825.6|2190.9 / 2941.9|720 / 1440|20.6|
|100, 1|14185.1 / 14212.9|14185.1 / 14212.9|19008 / 19016.9|1702.2 / 0|0 / 0|2281 / 2281|63.4|
|100, 12|1194.6 / 1241.5|1194.6 / 1241.5|1600.8 / 10405.4|722.6 / 13228.4|579.2 / 2529.0|190.1 / 1235.5|131.7|
|2000, 1|14385.6 / 14592.2|14385.6 / 14592.2|19190.4 / 19199.4|1726.3 / 0|0 / 0|2302.8 / 2302.8|2630.7|
|2000, 223|87.7 / 1057.0|87.7 / 1057.0|116.9 / 13097.4|47.2 / 17000.0|36.0 / 2686.7|12 / 1343.3|1012.0|

The following formulas give network-wide field counts. Multiply by 1.5/n for the mean byte cost before padding. Write I = ceil(1536/ℓ), S = ceil(768/ℓ), Z = ceil(32/ℓ), R = n(n−1)/(n−f) and O = 2(n−1).

- **Randomness.** The model uses B = 4I+8Z plus three packed spares, charging BR for each of x and zero masks. The simulation reserves three spares in both modes. For each batch of B rows it charges (B + f·ceil(B/C))(n−1) per kind, where C = min(n−f, floor((3329−f)/2)). The Cauchy matrix needs distinct row and column points. Short batches still need f extra contributors. At width 223, 39 outputs require 705 contributors per kind.
- **Openings.** The model charges O per row. The simulation gathers one field per peer, then sends all ℓ public values to each peer, costing (1+ℓ)(n−1). Square rows cost B openings, t̂ costs S. At width 223 each opening therefore costs 112 times the scalar assumption. Sending a single evaluation of an interpolant per party could change this for normalization, but requires specifying how parties handle retries and check the collector. Publishing a full ek also needs an explicit dissemination budget.
- **Unpacked tail.** The model charges SR for an extra t̂ mask. The passive simulation opens t̂ directly for the degree-f reason above.
- **Packed tail.** L9 charges 2(S+Z)R for reduction pairs and (I+S)R for transform pairs, plus (S+Z+I)O for masked differences. Here the fused map costs (f+1)(I+2S+2Z)(n−1) for deals and (I+Z)(1+ℓ)(n−1) for differences. A scalar extraction across many masks commutes with one common linear map. It does not automatically give independent pairs for a batch of different matrices derived from different seeds. This simulator pays for one key at a time. The difference is specific to this protocol, not a lower bound.
- **Wire and rounds.** [traffic.rs](../crates/pqtr-mpc/src/traffic.rs) rotates contributors and collectors, skips self-sends and rounds 12-bit fields up to whole bytes per directed link per round. No headers, identities, signatures, AEAD tags, chain writes or retransmissions are included. The simulator counts scheduled payloads without sockets. One round deals all independent masks, two gather and return squares, two more open packed differences when applicable, and two open t̂. Exhausting spares adds another three rounds per refill. The active model's 11–12 rounds include checks absent here. The single-key maximum reflects concentrated collector traffic. A deployment would need to rotate starting roles across keys.

## Where implementation stops

The next decision is a concrete actively secure protocol with identifiable abort at the packed degree and privacy bound. The design leaves that choice open. It must specify how to verify the distributed randomness and the zero and transform masks, bind collectors to consistent openings, check squares before publishing t̂, and resolve faults. An extension-field challenge alone does not implement those checks. Generation uses ordinary interpolation, with robust RS decoding only at release. No active overhead was measured. There is no list decoding, adaptive-security proof, proactive refresh, dispute protocol, transport or deployment.

## Reproduce

Run from the workspace root. The last command is the explicit two-case large run.

```sh
cargo test --locked --release -p pqtr-mpc --lib -- --nocapture
cargo run --locked --release -p pqtr-mpc --example mpc_bench
cargo run --locked --release -p pqtr-mpc --example mpc_bench -- --large
```
