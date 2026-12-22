# Sampled dealing: two prototypes

21 December 2026. Prototype lane. Nothing here is audited or proved; the code is a research prototype outside the workspace's crates.

The two ideas come from the negatives-revisited report (NR, §8.3 and §8.2) and are sized with the pqois design notes `thresholds-and-overlap` (T&O) and `committees` (C).

**Tags.**
- [READ source, lines a–b of N] means those lines of the source (or of its extracted text) were read in this lane.
- [RAN x] means `x` in this directory was run and its output is beside it or quoted.
- [INFERRED] means reasoning or arithmetic of this lane, checked by nobody.
- [SNIPPET] means a search excerpt only.

**Symbols.** n validators, φ the corrupt share of the pool. A holder body has c holders and r of them rebuild a secret (degree r − 1). A sender seals to k keys and `need` of them open. q = 3329. lg is log₂ of a probability.

---

## 0. Verdicts

| Idea | Verdict | Cost | Open |
|---|---|---|---|
| 1. Dealer-sampled slot keys | **The open point is closed by changing what is shared.** The maker shares the secret vector s of a stock key, not its seed, and proves with hashes alone that the shares rebuild a vector s with s and t − As in {−2..2}. A maker whose shares do not rebuild its key is refused at posting or convicted by one holder's complaint, both before any sender can use the key. Built end to end on `pqtr-sched`'s envelope. | Per key at holders (171, 137): proof 16.5 kB, about 45 ms to deal and 20–30 ms to verify; share 271 B; **37.6 kB posted** (81.0 kB before holders derived their shares, §1.11). Ciphertext 24.9 kB at 22 of 22 keys (2⁻³⁵), or 31.6 kB at 26 of 28. [RAN `slotkeys/BENCH.txt`, `BENCH.second-machine.txt`] | No security proof. The proof system is written from the papers, not reviewed. Delivery needs a committed pair key per (maker, holder); its setup is modelled. Per-slot posting is 5.0 MB at the 122 makers the private lottery needs (§1.11; §1.7's figures are from before derived shares). |
| 1′. A′ made cheaper (§1.11) | **Posted bytes per key halved with no new trust; another 2.5× is available with stated costs.** Built: 136 of 171 holders compute their shares from their pair key, so only 35 envelopes are posted. Analysed, not built: explicit shares point to point; one proof per maker over many keys; a larger proof tree; 22-of-22 sealing. | 81.0 → 37.6 kB per key posted, measured; 20.6 kB (point to point plus batched proof) or 16.0 kB (and N = 2,048) by the model. Per slot 10.3 → 5.0 MB from the measured per-key size, 2.2 MB modelled. Ciphertext 31.6 → 24.9 kB at equal secrecy. | The proof (13.9 kB per key batched) is now the floor; it is linear in the 768 committed coefficients. Shared-randomness wraps stay broken. |
| 2. Sparse one-shot dealing | **The dealing layer works with dealers that speak once and are never replayed; the byte win exists only under packing; the control fails as written.** Run at n = 2,000 and 4,000 with a real hash-based lottery draw of about 400 dealers; every dealer fault and every lying recipient is named from the chain. Bytes per validator per key rise 3–5% from n = 2,000 to 4,000 in the packed model and double unpacked, because more than 3,328 validators need shares in GF(3329²). Within one share field they do not rise. | Packed model, per validator per key: 538 B at n = 2,000 and 562 B at 4,000 against 553 B and 726 B flat; 250 B against 920 B at 10⁴. If corrupt lottery winners stay silent: 904 B and 1,021 B. Unpacked as built: 26.9 kB against 21.9 kB flat at n = 2,000. Lottery ticket 681 B, 2.8 kB with its one-time signature. | Packing is not built. Pair keys are a stand-in in the sparse crate. Silent winners cannot be seen, and an expected 800 dealers is the better default. Adaptive security is argued, not proved. |

---

## 1. Dealer-sampled slot keys

### 1.1 The open point and the answer

NR §8.3 left one thing open: a maker shares a 64-byte seed, posts a key, and the seed does not regenerate the key. It is found only at release, and the ciphertexts that used the key are lost [READ NR, lines 337–342 of 406].

- A proof that a hash-committed seed generates the posted key has the whole of key generation in its statement: seven Keccak permutations, 268,800 AND gates, before the arithmetic modulo q. With the proof system used here that is 76–303 kB per key at 2⁻⁶⁴, against 16.5 kB [RAN `slotkeys/model/slotkeys_model.out` §5; INFERRED, not built].
- Sharing s linearly and checking t̂ = Â∘ŝ + ê on shares was set aside in NR because "q = 3329 has no room for a shortness proof with slack" [READ NR, line 341]. That is true of proofs with slack. It is not true of an exact proof: the coefficients live in {−2..2}, and membership in a five-element set is the degree-5 identity x(x² − 1)(x² − 4) = 0, which a VOLE-in-the-head proof checks at a cost of a few field elements per repetition.

So: **share s, prove exact shortness of s and of e = t − As, and tie the proof to the shares.** The key pair is a stock FIPS 203 key pair (the maker runs stock key generation and extracts s from its decapsulation key). The sender runs stock encapsulation. The opener runs stock decapsulation with a decapsulation key assembled from the rebuilt s.

What changes against NR §8.3:

| | NR §8.3 | Built here |
|---|---|---|
| shared secret | 64-byte seed | pack(s): 154 elements of GF(3329), five coefficients per element |
| share | "100 B (guess)" | 271 B: 154 + ρ elements at 12 bits, 16-byte salt |
| bad dealing found | at release | at posting (proof) or in the complaint window (one share) |
| who is named | the maker, at release | the maker, before use; a holder that complains falsely |
| delivery | private, acknowledged | posted envelopes under committed pair keys, complaints (§1.4) |

### 1.2 The protocol as built

`slotkeys/src/slot.rs`, driven by `slotkeys/tests/protocol.rs`.

1. **Deal.** For each outcome of its lane the maker generates a key pair, packs s, shares each packed element with a polynomial of degree r − 1 over GF(3329) to the c holders (holders 0..r − 2 derive their shares from their pair key, §1.11), commits to every share by a salted hash, proves (§1.3), seals each other holder's share under their pair key, signs (ML-DSA-65, `pqtr-core`) and posts. It erases everything, the pair keys' leaves included.
2. **Check.** The board (the chain's view) checks the signature and every proof. A signed post that fails is evidence: the maker is named and nothing of it becomes usable.
3. **Read and complain.** Each holder opens its envelopes. A share must open its hash commitment and satisfy ρ public linear equations at its point. Otherwise the holder publishes the pair key's leaf; anyone opens the posted envelope and sees which of the two is wrong.
4. **Use.** When the complaint window closes, keys of unnamed makers are usable. A sender picks k of them at random and seals with `pqtr_sched::Access`, `need` of k. The maker's registry record is a `pqtr_sched::Commitment` whose leaf holds the digest of the dealing where an operator's leaf holds a seed hash, so `Roster` and `Access` are used unchanged.
5. **Release.** After its local commit of the block that admits an outcome (the timing rule of `pqtr-sched`), a holder publishes its shares of that outcome's usable keys and erases the lane, the other outcomes included.
6. **Open.** Anyone checks each published share alone, interpolates s from any r good ones, checks it against the key with `pqtr_mpc::release::validate_dk_against_ek`, and opens the ciphertext with `Access::decrypt` and a `pqtr_sched::KeyOpening` per key.

A maker speaks once. A holder speaks at most twice: a complaint, and its release.

### 1.3 The proof

`slotkeys/src/deal.rs`, `slotkeys/src/vole.rs`. All [INFERRED] as a construction; the two ingredients are published.

**Statement.** For the posted ek = (t̂, ρ_A): there is s with every coefficient of s and of t − As in {−2..2}, and the committed shares rebuild pack(s). This is exactly the `KeyValid` predicate that `pqtr-mpc` checks on a released key [READ `crates/pqtr-mpc/src/release.rs`, 212 of 212], proved before the key is used.

**System.** VOLE-in-the-head over GF(3329) [READ eprint 2023/996, lines 286–300 of about 3,300]: a GGM tree of N seeds per repetition, each leaf expanded to a vector; the prover holds a line V_j + X·w_j per witness element and the verifier one point of it, X = Δ, for one of N values of Δ. The range constraint is QuickSilver's degree-d check [READ eprint 2021/076, lines 510, 580, 1081 of the text]: the prover sends the masked coefficients of Σ_j γ_j·g_j(X), where g_j is the constraint on line j made homogeneous, and the verifier evaluates at Δ. A false statement makes this a false identity of degree 5, which holds at 5 of the N points at most.
- Witness: s (768 elements) and ρ blinding constants. e is not in the witness; its lines are the public affine map of s's lines.
- 1,536 constraints per repetition, combined by ρ_γ random combinations with fresh coefficients per repetition.
- Hashes: SHAKE128 and SHA3-256. Nothing else is assumed.
- The test `a_false_range_claim_passes_exactly_when_the_closed_leaf_is_guessed` runs a prover with an out-of-range witness that bets on Δ: over 240 attempts at N = 8 it is accepted exactly when the bet is right [RAN]. So the verifier's algebra is the stated identity, and the 1/N per repetition is real.

**Parameters and what they price.** `Params::new(c, r, bits, log N)` picks τ repetitions with (5/N)^τ ≤ 2^−bits, and ρ_γ with q^−ρ_γ ≤ 2^−bits. The second condition is a correction made in this lane: with ρ_γ = 2, as first written, a prover grinds the second challenge until two repetitions' combinations vanish on its false witness (2⁴¹ tries) and then grinds the third for the other ten (2⁵⁷), for 2⁵⁷ in total where the one-stage count says 2⁶⁸. With ρ_γ = 6 the cheapest two-stage attack costs 2⁶⁶·⁶ [RAN model §4, "Two-stage grinding"]. It costs 288 B of proof. Forging a dealing costs about 2^bits hash calls, buys the loss of one key for the ciphertexts that used it, and convicts the maker at release (the rebuilt s fails against the key; test `with_undersized_parameters_a_forged_dealing_is_caught_at_release` does this with ρ = 1 and finds a forgery in 2,351 tries, where 3,329 are expected). It never helps anyone read early. So 64 bits is the default here and 128 is shown for comparison.

**Not proved by it.** That s and e follow the centred binomial distribution. A maker can post an in-range key with every coefficient ±2. By a Gaussian estimate such a key fails decapsulation with probability near 2⁻⁵⁰ per ciphertext, against 2⁻¹⁶⁴ for a stock key [INFERRED; the stock figure is FIPS 203's, the other is my estimate with noise variance 4 in place of 1]. This costs the maker's own key and nothing else.

**Prior work.** Proving knowledge of a Kyber secret key with hashes is published as "verifiable generation": MPC-in-the-head run during key generation, 17.8–52.9 kB for Kyber512 at 128 bits [READ eprint 2022/703, lines 1–121 and Table 1 of 1,715]. It is a proof with relaxed shortness (a bounded number of entries may be large; the paper shows the key stays unique) and it alters key generation [READ eprint 2026/2375, lines 1–140 of 2,051, which says so]. Here the key generation is stock and shortness is exact, which is what liveness of decapsulation needs. A "MPC-in-the-head without repetition" proof for Kyber512 is reported at 83.65 kB online [SNIPPET eprint 2024/1591].

### 1.4 Tying shares to the proof, and delivering them

**The link.** The check is the hash-based verifiable secret sharing of Atapoor, Baghery, Cozzo and Pedersen, where the dealer publishes r(X) = b(X) − d·f(X) for a challenge d fixed after the share commitments and each receiver checks its own point [READ eprint 2023/992, lines 543–600 of 2,171]. L12 calls the same thing Route F for a single dealer [READ L12 report, lines 15, 163–188, 218 of 391]. Two changes [INFERRED]:
- The field is small, so there are ρ combinations R_u(X) = B_u(X) + Σ_m d[u][m]·Y_m(X), each with its own blinding polynomial.
- The proof's witness holds the blinding constants β_u, committed before d exists, and the proof shows β_u + Σ_m d[u][m]·pack(s)[m] = R_u(0). Without this the constant term of R_u is free and the link is empty.

**How large ρ must be depends on who chooses the silent holders.** For one fixed set T of r committed shares that pass, the value they interpolate differs from pack(s) with probability q^−ρ over d.
- *Holders corrupted before d exists.* The honest holders are one fixed set of at least r, and each must pass or it complains. Then the honest shares lie on polynomials except with probability q^−ρ, their constant terms are pack(s) except with probability q^−ρ, and each corrupt holder's committed share is on the same polynomials or fails, again q^−ρ. So ρ = 7 gives 2⁻⁶⁴ at any body size.
- *A maker that sees d and then decides which c − r holders will stay silent about a bad share* (corrupted during the complaint window, or bought). It has C(c, r) sets to try. At ρ = 6 and (171, 137) there is an attack, on paper: the parity checks that a passing set must satisfy form a 35-dimensional dual code; the ρ linking conditions cut it to dimension 29; a word of it that vanishes on 34 positions names the 34 holders to silence; fixing 28 zeros and hoping for six more succeeds once in 2³⁷ solves, about 2⁵² field operations [INFERRED, not implemented].
- `Params::new` takes the second adversary: ρ ≥ (bits + lg C(c, r) + lg τ)/lg q, a union bound over all sets. That is ρ = 16 at (171, 137), 12 at (111, 92), 74 at (800, 363), 163 at (2000, 1334) [RAN model §4]. With it, every r shares that pass rebuild the proved s, whichever they are. The cost over ρ = 7 is 13 B per share and 1.9 kB of combinations at (171, 137); at (2000, 1334) it is 312 kB, which is one more reason for a dialled body.
- Either way a success buys what a forged proof buys: one dead key and a conviction at release.

**Privacy of the sharing layer.** For any d, the shares at any r − 1 points together with all R_u have the same distribution for every secret. The test `fewer_than_threshold_shares_and_the_combinations_hide_the_secret` exhibits the bijection on the maker's randomness that absorbs a change of the secret and checks that the view does not move [RAN]. The proof itself is honest-verifier zero knowledge by the usual masking argument; I did not write that argument out.

**Delivery.** A proof and a consistent sharing are not enough: a maker can send a holder nothing, or garbage, in private, and "I received nothing" cannot be shown. With private delivery and acknowledgements the body's budget becomes p + 2s = c − 1, where T&O has p + s = c − 1 [INFERRED: a false acknowledgement and a silence at release are two different seats]. So shares are posted, sealed, and a bad one is shown bad:
- Each (maker, holder) pair holds a committed key per tag: `slotkeys/src/pair.rs` builds it from `pqtr_sched::Master`, whose leaf reveal (`Release`) checks against the registered `Commitment` with Keccak alone, and which punctures.
- A complaint is that reveal. The judge opens the posted envelope with it. Garbage, a share that misses its commitment, or one that misses the combinations names the maker. A good share names the holder.
- A revealed pair key opens one envelope: one holder's share of one key.

With this, a key is usable if and only if nobody showed it bad in the window, every honest holder that was online holds a good share, and the budget is T&O's p + s = c − 1 with no decoding term, since every published share is checked alone.

What it needs: the pair's commitment, agreed by both ends once per epoch (one KEM exchange per pair, 1.1 kB; n·c pairs). The prototype derives both ends from one secret and registers the commitment. `Master::commit` generates an ML-KEM key per leaf, which a pair key does not use; a hash-only leaf would do [INFERRED].

### 1.5 Measured

One thread, fastest of 9 runs on a shared laptop (load average near 90 during the runs; timings moved by a factor of up to three between invocations, so read them to one digit) [RAN `cargo run --release -p slotkeys --example slotkeys_bench`, output in `slotkeys/BENCH.txt`]. Sizes are exact.

| holders (c, r) | bits | N | τ | ρ | proof | combinations | commitments | share | deal | verify |
|---|---|---|---|---|---|---|---|---|---|---|
| (63, 49) | 64 | 256 | 12 | 10 | 16,420 B | 740 B | 2,016 B | 262 B | 20 ms | 21 ms |
| (111, 92) | 64 | 256 | 12 | 12 | 16,456 B | 1,656 B | 3,552 B | 265 B | 37 ms | 17 ms |
| (171, 137) | 64 | 256 | 12 | 16 | 16,528 B | 3,296 B | 5,472 B | 271 B | 46 ms | 18 ms |
| (171, 137) | 64 | 2,048 | 8 | 16 | 11,424 B | 3,296 B | 5,472 B | 271 B | 139 ms | 102 ms |
| (171, 137) | 128 | 256 | 23 | 22 | 32,517 B | 4,532 B | 5,472 B | 280 B | 79 ms | 35 ms |
| (171, 137) | 128 | 2,048 | 15 | 22 | 21,949 B | 4,532 B | 5,472 B | 280 B | 274 ms | 225 ms |
| (232, 202) | 64 | 256 | 12 | 17 | 16,552 B | 5,151 B | 7,424 B | 273 B | 75 ms | 18 ms |
| (800, 363), C's D3 | 64 | 256 | 12 | 74 | 17,572 B | 40,330 B | 25,600 B | 358 B | 506 ms | 18 ms |

A second run on a Linux x86-64 machine (24 threads, load average 38, so not quiet either; `slotkeys/BENCH.second-machine.txt`) gives the same sizes and, at (171, 137), 64-bit, N = 256: 45 ms to deal and 25 ms to verify; for the lane below, 285 ms per maker, 78 ms for the board per post, 26 ms per holder, 71 ms to open. No timing here comes from a quiet machine. The slot-key tests also pass there and on a second Linux box [RAN].

"Deal" includes the sharing; checking one share takes 0.003–0.16 ms.

One lane, 32 makers × 2 outcomes, holders (171, 137), k = 28, need 26:
- posted per key 81,029 B, of which envelopes 54,549 B; per maker 165,367 B with its signature;
- a maker makes its two dealings in about 200 ms;
- the board checks one maker's post (two proofs, one signature) in about 80 ms;
- a holder opens and checks its 64 envelopes in about 30 ms and publishes 8,672 B at release;
- a sender seals in 0.7 ms; the ciphertext is 31,898 B for a 256 B message;
- an opener checks the shares, rebuilds 26 keys and opens in about 90 ms.

### 1.6 The sender's sample, and what verification buys

[RAN `slotkeys/model/slotkeys_model.py`, output `slotkeys_model.out`; exact binomial and hypergeometric arithmetic.]

**Secrecy against corrupt makers** (lg P[at least `need` of the sender's k keys are corrupt-made]). NR's 2⁻³⁴ for 26 of 28 is confirmed and does not depend on how makers are drawn:

| k, need | i.i.d. model | private lottery, n = 2,000 | exactly H seats | φ = 0.4 | φ = 0.5 |
|---|---|---|---|---|---|
| 28, 26 | −33.8 | −34.2 | −34.2 | −27.5 | −19.5 |
| 42, 40 | −54.8 | −55.9 | −55.9 | −45.4 | −32.7 |
| 71, 69 | −99.2 | −102.6 | −102.6 | −83.9 | −61.3 |

**A private lottery makes the number of keys random, and that costs the sender, not secrecy.** With an expected H = 64 makers and corrupt winners staying away, fewer than 28 usable keys appear with probability 2⁻⁷·³; with H = 96 it is 2⁻²³·⁵, with H = 128 2⁻⁴⁴·⁴ (φ = 1/3). So H ≈ 96–128 for k = 28, and k = 71 needs H ≈ 192. This is T&O §4.5's random seat count; here it removes nothing but margin, because no quorum is counted over the makers.

**Liveness of a ciphertext when dealings are not verified** (lg P[lost], a third of makers corrupt, each cheating key dead with probability 1/M):

| k, need | no check | cut-and-choose, M = 2 | M = 8 | M = 64 | verified |
|---|---|---|---|---|---|
| 28, 26 | −0.0 | −0.2 | −3.2 | −11.2 | none lost |
| 71, 69 | −0.0 | −0.0 | −0.8 | −7.3 | none lost |

NR's −0.2 is the M = 2 column. Cut-and-choose with M candidates multiplies the dealing by M. The proof costs 16.5 kB and loses nothing, so `need` can sit as close to k as secrecy wants.

**The holder body** (T&O §1.3's dial, recomputed):

| (c, r) | lg broken, φ = 1/3 | 0.4 | 0.5 | lg dead, 5% silent | 10% |
|---|---|---|---|---|---|
| (63, 49) | −40.6 | −29.7 | −17.5 | −21.3 | −9.8 |
| (111, 92) | −86.8 | −65.4 | −40.7 | −20.6 | −7.2 |
| (171, 137) | −117.5 | −86.6 | −51.3 | −39.7 | −14.9 |
| (800, 363) | −39.7 | −9.8 | 0.0 | below −1000 | −720 |

A body like (171, 137) is dead if a fifth of it withholds. That is the dial's own trade, and T&O §2's ladder (a conditioned fallback, a larger gear) is what restores it; nothing in this lane changes that.

### 1.7 Bytes per slot

(Before derived shares; §1.11 has the figures after.)

[RAN model §4.] Holders (171, 137), 64-bit, N = 256. "Posted" must be available to the holders and to whoever checks proofs; only a digest per post needs ordering.

| makers H | outcomes | posted per slot | of which envelopes | proofs | a holder opens | a holder publishes | all holders publish |
|---|---|---|---|---|---|---|---|
| 64 | 1 | 5.40 MB | 3.49 MB | 1.06 MB | 20.4 kB | 17.3 kB | 2.97 MB |
| 96 | 1 | 8.10 MB | 5.24 MB | 1.59 MB | 30.6 kB | 26.0 kB | 4.45 MB |
| 128 | 2 | 21.17 MB | 13.96 MB | 4.23 MB | 81.7 kB | 34.7 kB | 5.93 MB |

- NR guessed 13 kB in and 8 kB out per validator at H = 128; a holder here handles 41–82 kB in and 35 kB out. C's D3 guessed 10.2 MB per slot for 64 makers and 800 holders at 100 B a share; 64 makers and 171 holders are 5.4 MB with everything counted.
- All validators as holders at degree 2f (n = 2,000, r = 1,334): ρ = 163, 1.49 MB posted per key [RAN model §4; not benchmarked]. The dialled body is 18 times cheaper per key and, by T&O's table, bends where the other breaks.
- Ciphertext: 31.6 kB at k = 28, 47.4 kB at k = 42, 80.0 kB at k = 71, at any n.
- Levers not pulled [INFERRED]:
  - A ramp sharing with gap g divides the share by g + 1 and gives up g seats of secrecy; at (171, 137) a gap of 16 would cut the envelopes from 54.5 kB to about 17 kB per key. The link then needs ρ·(g + 1) witness elements. Packing has its own lane.
  - The envelope uses `pqtr_core::body`, 48 B of overhead. The pair key is fixed by its commitment, so key commitment is not needed and 16 B would do: 5.5 kB less per key.
  - FAEST checks the constraint once over the combined key of all repetitions, for d/N^τ in place of (d/N)^τ [READ eprint 2023/996, lines 2108–2125, 2205–2216, 2290–2296]: τ = 9 for 12, about 12 kB for 16. It needs an extension field and the VOLE consistency check.
  - Holders need d and their own share, not the whole proof. Carrying the τ commitment hashes in the proof (384 B) lets a holder derive d by hashing 20 kB, and leaves proof checking to any-trust watchers with an objection (C §2.4 item 4).

### 1.8 What it survives

[INFERRED, from the models named.]

| Adversary | Makers | Holders | Notes |
|---|---|---|---|
| static, φ of the pool | `need` of the sender's k: 2⁻³⁴ at 26 of 28, 2⁻¹⁰³ at 69 of 71 | r of c: 2⁻¹¹⁷ at (171, 137), 2⁻⁵¹ at φ = 1/2 | the weaker of the two columns is the scheme's secrecy |
| adaptive, parties erase | a maker holds nothing once its post is out; before that it is unknown if the lottery is private | a holder holds shares until release: a visible body that keeps state, so the cut is r named seats | pair keys are punctured by both ends after use |
| a maker that cheats on its dealing | named before use; its other keys in the lane are excluded with it | — | forging the proof: 2⁶⁴ work, one key, convicted at release |
| a holder that complains falsely | — | named; the maker's key stays usable | the false complaint opens only the complainer's own share |
| holders that withhold at release | — | more than c − r of them stop every key of the slot | T&O §2; not this lane |
| a briber | `need` makers who kept their keys | r holders | NR §7's bound, unchanged |
| a network that delays the complaint window | — | a holder offline for the window holds nothing; it counts among the silent | the window is a synchrony assumption |

### 1.9 Tests

`cargo test --offline -p slotkeys` from this directory: 12 unit tests and 4 protocol tests pass [RAN].

| Test | What it shows |
|---|---|
| `protocol::an_honest_lane_opens_its_realized_outcome_and_nothing_else` | six makers, two outcomes, holders (9, 6): nothing opens before release; any 6 holders' shares open, 5 do not; wrong shares are skipped one by one; after outcome 0 resolves no holder holds a share of outcome 1, and outcome 0's shares are not shares of outcome 1's keys |
| `protocol::a_maker_whose_shares_do_not_rebuild_its_key_is_named_before_any_sender_can_use_it` | six kinds of bad maker (shares of another key; the same with the proof made to pass; one share off the polynomials; degree too high; an unopenable envelope; an envelope with another share): each is named at posting or by a complaint, none of its keys is usable, no holder keeps or publishes a share of them; two false complaints name the holder |
| `protocol::with_undersized_parameters_a_forged_dealing_is_caught_at_release` | what the parameters buy, and the release-time check behind them |
| `protocol::a_post_that_is_not_the_makers_is_not_evidence` | a forged signature names nobody |
| `deal::a_false_range_claim_passes_exactly_when_the_closed_leaf_is_guessed` | a cheating prover that bets on the verifier's point passes if and only if the bet is right |
| `deal::every_part_of_the_proof_is_checked` | ten single-field mutations of a valid dealing, each refused |
| `deal::a_witness_that_is_not_short_fails` | one coefficient off, or another key's secret |
| `deal::fewer_than_threshold_shares_and_the_combinations_hide_the_secret` | exact privacy of the sharing layer |
| `pqtr-sched: opening::a_decapsulation_key_opens_its_position_and_no_other` | the new disclosure, alone and mixed with seed releases |

### 1.10 Changes outside this directory

- `crates/pqtr-sched`: a decapsulation key can open a roster position. `Disclosure::pair_at` is a default method (regenerate from the seed) that `admit` now calls; `src/opening.rs` adds `KeyOpening`, which overrides it. The position still opens only if the pair's encapsulation key equals the policy's key byte for byte. Agreed with the ticketed-lanes lane, which owns that file this week. `cargo test -p pqtr-sched --lib opening`, `--lib envelope`, `--lib tickets` pass [RAN].
- `crates/pqtr-mpc/src/field.rs`, **not changed, reported**: `F::reduce_u32` multiplies a `u32` by a 33-bit constant in `u64`, which overflows for inputs above 3,490,709,504. With overflow checks it panics (`field::tests::exhaustive_barrett_mul_and_wide_reduce` fails on its `u32::MAX` case [RAN]); in release it wraps and the answer happens to be right, because the lost 2⁶⁴ moves the quotient by 2²⁰ and 2²⁰·3329 is a multiple of 2¹⁶, which the cast drops. `reduce_u64` hits it on a fifth of inputs. This lane uses its own reduction (`fq::red`).

### 1.11 Making A′ cheaper

ember asked whether A′ can be made much cheaper. The per-key posting at (171, 137) was 1,184 B of key, 16,528 B of proof, 3,296 B of combinations, 5,472 B of share commitments and 54,549 B of envelopes: two thirds of it was the sealed shares.

**Built: derived shares.** A sharing polynomial of degree r − 1 is fixed by its secret and any r − 1 other values. So holders 0..r − 2 take their whole share (154 + ρ elements and the commitment salt) from SHAKE of their pair key for the tag, the statement and their index; the maker interpolates the 170 polynomials through those values and the secret, and sends evaluations only to the other c − r + 1 holders. [INFERRED, and the reason it costs nothing:] r − 1 pseudorandom values plus the secret determine a polynomial distributed exactly like one with uniform coefficients, so the privacy argument and the test `fewer_than_threshold_shares_and_the_combinations_hide_the_secret` are unchanged; the proof is unchanged. A derived holder cannot be sent a wrong share. If the maker commits to anything else, the holder's complaint reveals the pair key's leaf, anyone recomputes the share, and the maker is named (`protocol::a_maker_whose_shares_do_not_rebuild_its_key_...` now tests this on holder 2, a derived holder, and the envelope faults on holders 6 and 7). This is L12's and D1′'s pairwise-PRF idea applied to the dealing.

Measured [RAN `slotkeys_bench`; `slotkeys/BENCH.second-machine.txt`, a loaded Linux machine], one lane of 32 makers × 2 outcomes at (171, 137):

| | before | after |
|---|---|---|
| posted per key | 81,029 B | 37,645 B |
| of which envelopes | 54,549 B (171) | 11,165 B (35) |
| maker, two dealings | 285 ms | 210 ms (load noise; the interpolation is about 4 M multiplications) |
| board, one post | 78 ms | 78 ms |
| holder, 64 shares | 26 ms | 30 ms |
| opener, 26 keys | 71 ms | 81 ms |

The 16 slot-key tests pass on a Linux build box [RAN].

**The other cuts, by arithmetic** [RAN `slotkeys/model/slotkeys_model.py` §6; INFERRED for the security column; none built]. Holders (171, 137), 64-bit, N = 256 unless stated.

| Cut | Posted per key | Sent privately per key | Proof per key | Security cost |
|---|---|---|---|---|
| baseline | 81.0 kB | 0 | 16.5 kB | — |
| A: derived shares (built) | 37.6 kB | 0 | 16.5 kB | none |
| A + B: the 35 explicit shares sent point to point, posted only when a holder complains that its share is missing or bad | 26.5 kB | 11.2 kB | 16.5 kB | a maker answers complaints until the window closes, from sealed copies it may keep (it still holds no secret); a "missing" complaint is not provable either way, so each corrupt holder can make each maker post one envelope (35 × 319 B at most per key) |
| A + C: one proof per maker over the 64 keys it deals in an epoch | 31.7 kB | 0 | 13.9 kB | a maker deals its keys for the epoch at once, so they are live longer; one bad key excludes all 64 (they are all its own) |
| A + B + C | 20.6 kB | 11.2 kB | 13.9 kB | both of the above |
| A + B + C, N = 2,048 | 16.0 kB | 11.2 kB | 9.2 kB | prover and verifier about 4× slower: 183 ms and 159 ms per key measured at N = 2,048 |
| A + B + C, 16-byte share commitments | 17.8 kB | 11.2 kB | 13.9 kB | a maker that finds a 64-bit collision can equivocate on one share, which costs liveness of one key, the same order as forging the proof |
| A + B + C, body (63, 49) | 17.1 kB | | | secrecy 2⁻⁴⁰·⁶ in place of 2⁻¹¹⁷·⁵ at φ = 1/3, and 2⁻²⁹·⁷ at 0.4 |

- **Why batching gains little.** VOLE-in-the-head commits each witness element once per repetition, so the proof is about τ × 1,152 B per key for the 768 coefficients of s whatever the batch; only the tree openings, the range coefficients and the link combinations amortize. The combinations amortize fully, because the link is one random combination over all keys' elements and its size depends only on the holder sets it must cover. Commitments do not amortize: a holder releases one key's share at a time, and a per-holder commitment over 64 keys would add a 192 B path to every released share.
- **Ramp sharing** at the dial's own target (privacy against 102 of 171 at 2⁻⁴⁰ for φ = 1/3) puts 35 secrets in each polynomial: a share falls from 271 B to about 25 B, release traffic by ten, holder storage likewise. Posted bytes move little (the proof dominates, and 69 holders become explicit in place of 35), and secrecy at φ = 0.4 falls from 2⁻⁸⁷ to 2⁻²⁴: the cliff T&O warns about. It needs ρ(g + 1) link equations and as many blinding constants in the proof. Not built.
- **Per slot**, one outcome, at the H the private lottery needs: 10.3 MB before, 5.0 MB with A, 4.4 MB with A and 22-of-22 sealing, 2.2 MB posted plus 1.2 MB sent privately with A + B + C, 1.8 MB with the body (63, 49).

**The ciphertext.**
- *k can drop because the margin is no longer needed.* NR sized k − need = 2 for dead keys. With every dealing verified a key dies only by a forged proof (2⁶⁴ work, convicting its maker) or by the holders, who stop every key alike. So need = k loses no liveness. 26 of 26 gives 2⁻⁴¹ at 29.4 kB; 22 of 22 gives 2⁻³⁵, today's level, at 24.9 kB; makers per slot fall from 122 to 107.
- *Makers from a less corrupt pool.* If makers are drawn from a pool trusted at φ = 0.2, 18 of 18 gives 2⁻⁴² at 20.4 kB (H = 81); at φ = 0.1, 14 of 14 gives 2⁻⁴⁷ at 15.9 kB. The cost is an assumption about who may make keys, which the participant-chosen-trust design lets a sender choose.
- *Shared structure across wraps stays broken.* With one u for all k keys (which needs a common matrix, easy here since s is shared and not the seed), every key whose (s_i, e_i) the adversary knows gives 256 equations e_iᵀr − s_iᵀe₁ + noise over the integers: the signal is about 80, far below q/2, and doubling removes the message bit up to noise 1. Six such keys give 1,536 equations in the 1,536 short unknowns (r, e₁); 22 keys at φ = 1/3 hold 7.3 corrupt ones on average, and after release all of them are known. This is NR §2's hint count again, now with checked keys.
- *Header reuse* (NR §2 item 4) is unchanged: a sender that sends many items to one slot wraps one key once and reuses it at 48 B an item.

**What I would do next.** B and C together, with 22 of 22: 20.6 kB per key posted and 24.9 kB ciphertexts, against 81.0 and 31.6. Past that, the proof is the floor of this approach. Its size is linear in the number of committed coefficients times τ; a proof that commits s at 2.3 bits per coefficient in place of 12 would need the range and the mod-q relation checked across two fields, which I did not attempt.

### 1.12 Open, and how this could be wrong

| Claim | How it could be wrong | First test |
|---|---|---|
| the proof is sound to (5/N)^τ | I wrote the three-challenge Fiat–Shamir from the papers' interactive protocols and already found one multi-stage grinding attack on my first parameters (§1.3); there may be another; no quantum analysis | an independent reading of `deal.rs` against eprint 2023/996 §5 and FAEST's proof |
| the proof leaks nothing | the mask polynomial is built from four VOLE lines by shifting; I argued its coefficients are uniform given the verifier's point, and did not write the simulator | write the simulator; compare transcripts for two witnesses of one key (none exist: the key determines s, so the test must use the sharing layer's blinding) |
| every r passing shares rebuild s | the union bound assumes nothing beyond the random oracle; it is loose, so ρ may be larger than needed, not smaller | the ρ = 6 attack of §1.4, implemented at toy size |
| complaints decide every dispute | the pair commitment must be the same at both ends before any dealing; a pair that never agreed has no envelope | specify pair setup and what a missing pair counts as (a silent seat for that maker) |
| in-range keys decapsulate | worst in-range key fails near 2⁻⁵⁰ by my estimate | compute the exact failure probability for s, e ∈ {±2} with the Kyber script |
| 2⁻⁶⁴ is enough | a maker willing to spend 2⁶⁴ hashes per key can kill single keys and be convicted each time; a sender's margin k − need absorbs up to that many | raise to 128 bits: 31 kB, 119 ms |

Not built, and how it would attach [INFERRED]:
- **T&O's conditioned fallback for the holder body** (all of a small body, or t′ of it with a standing arbiter's stall key). A second `Dealing` of the same statement at the lower threshold, with its own proof, whose envelopes are wrapped once more under the arbiter's key for a "stalled" outcome of a `pqtr_sched::Resolver` lane. It doubles the dealing. The proof and the complaint rule carry over unchanged; the wrapped envelope needs the complaint to wait for the stall key, or a second pair key that the holder can reveal without it.
- **Zeroization.** The prototype drops secrets without wiping them. Pair leaves are punctured.

Also not built: the makers' lottery (§2 builds the lottery for dealers; the same ticket would select makers); pair setup; the chain; any network. The holder body's selection is taken as given.

---

## 2. Sparse one-shot dealing

The full write-up is `sparse/PART2.md` (same tags). This section is its summary; section numbers below are PART2's.

### 2.1 What was built

`sparse/src/dealing.rs`, `lottery.rs`, `code.rs`, `field.rs`; tests in `sparse/src/tests.rs`.

- **Selection.** The indexed VRF of eprint 2022/993, from the paper, with Keccak and a Winternitz one-time signature in place of Falcon. A validator wins a batch if the hash of its ticket and the beacon value is under a threshold set for an expected g winners.
- **Dealing.** A winner evaluates its polynomials for all n recipients, seals each recipient's shares under a pair key, posts (ticket, Merkle root over the sealed bodies, one-time signature) and erases. One dealer set serves the whole batch.
- **Checks.** After the posting window a later beacon value fixes the coins. Each recipient posts a blinded random combination of its shares over all dealers; the posted values must lie on one polynomial of degree f. On failure every recipient posts per-dealer values once, each dealer's vector is Reed–Solomon decoded, and each off position is settled by the recipient revealing one pair key. A dealer is never asked for anything after its post.
- **Extraction.** A Vandermonde matrix with entries in GF(3329) keeps (dealings − t_D) sharings. Exact rank tests: at 400 dealers and 202 corrupt, the honest columns have rank 198 for six corrupt sets and 197 once one more dealer is corrupt; exhaustive at small sizes, with recipients' shares included.
- **Field.** GF(3329²) = GF(3329)[u]/(u² − 3) for n = 4,000.

### 2.2 Costs

[RAN `sparse/model/cost.py`, output `cost.out`, re-run by the lane root with identical output; `sparse/results/real_size.out`.] Bytes sent per validator per key.

Packed (L14's model and its unmeasured constants; nothing packed is built), 7,200 keys per batch:

| n | flat | sparse, exact public seats | sparse, private lottery, expected 400 | the same, corrupt winners silent | expected 800: all post / silent |
|---|---|---|---|---|---|
| 2,000 | 553 B | 494 B | 538 B | 904 B | 518 / 678 B |
| 4,000 | 726 B | 509 B | 562 B | 1,021 B | 542 / 743 B |
| 10⁴ | 920 B | 210 B | 250 B | 449 B | 261 / 341 B |
| 10⁵ | 7,514 B | 40 B | 74 B | 105 B | 105 / 102 B |

Unpacked, the protocol `crates/pqtr-mpc` implements, 1,536 keys per session (payload calibrated to `docs/MPC_BENCH.txt` within 0.07%):

| n | flat, payload | flat, with per-message paths and signed roots | sparse | sparse, corrupt winners silent |
|---|---|---|---|---|
| 2,000 | 21.1 kB | 21.9 kB | 26.9 kB | 50.6 kB |
| 4,000 | 42.3 kB | 44.0 kB | 55.1 kB | 113.3 kB |

- Unpacked, sparse dealing sends 2.1 elements per extracted sharing where flat sends 1.5, and the square shares and the public-key opening do not change. It is cheaper only against the flat design's per-session Merkle paths, below about 128 keys per session.
- A fresh dealer set per run costs 41.8 kB where one set per batch costs 538 B (n = 2,000, packed), and is worse on the union bound. One set per batch puts a whole batch behind one sample.

**The control** ("bytes per validator per key do not rise from n = 2,000 to 4,000") **fails as written**: +3.2% (public seats) and +4.5% (private lottery) packed, ×2.05 unpacked; flat is +31% and ×2.01. The cause is one step: 4,000 validators need evaluation points outside GF(3329), so shares go from 12 to 24 bits. Inside one field the sparse figures fall with n (538 → 397 B from n = 2,000 to 2,800; 562 → 250 B from 4,000 to 10⁴), and `cost.py` asserts those relations and that the literal control is false. Measured in the crate at 400 dealers and 8 chunks, bytes per validator per extracted sharing in GF(3329²): 112.927 at n = 2,000 and 120.863 at n = 4,000; the sealed shares are 22.727 at both and the difference is one Merkle level per message.

**Corrections to NR §8.2.** t_D is 194–202 for exactly 400 public seats and 210–222 for a private lottery with an expected 400 winners, not 202 everywhere. Outputs per run are 178–190 if every winner posts and 45–57 if the corrupt winners do not, not 198. "Flat or better from n ≈ 2,000" holds only if all winners post.

### 2.3 Random dealer counts

T&O §4.5 found that a private lottery's random seat count breaks an attestation quorum. Here it breaks nothing and costs yield (PART2 §6): privacy is one inequality, corrupt accepted dealings ≤ t_D, with t_D set from the corrupt winners' upper tail alone, so delaying or censoring honest posts cannot touch it. Silent corrupt winners cannot be seen and stay in the bound; that is the factor of 3–4 in yield at an expected 400 dealers, and the reason to prefer 800.

### 2.4 Which adversary each selection method survives

(PART2 §7; all [INFERRED] except where a source is named there.)

| | static, φ = 1/3 | adaptive with erasures | corrupts on sight and removes the message | a briber who pays winners |
|---|---|---|---|---|
| public balanced sortition | holds; t_D 194–202 | fails: the seats are known before they deal | fails | about 62 named sellers per batch |
| iVRF private lottery | holds; t_D 210–222 | holds: a winner is unknown until its one message is out, then holds nothing | privacy holds; a budget of f stops about 11 runs in total at n = 2,000 (3 at an expected 800) | about 78 sellers beyond a static third, no trace |
| two-stage lottery (eprint 2026/919) | holds; exact count | holds | privacy rests on every honest post being counted; with an absolute bound it is safe and has no advantage left | as the private lottery |
| roster certified one step ahead | holds if the certifier omits nothing | fails: the roster is public before the dealing | fails | as public sortition |

- The beacon must be unpredictable when lottery keys are registered. Sizing t_D for 20 bits of grinding by the last revealer moves it from 210 to 230 at n = 2,000. The check coin must be fixed after the posting window.
- The chain records: lottery roots and pair-key commitments per epoch; the lottery input, index, window and t_D per batch; the first valid post of each validator in the window; complaints, key reveals and check values in their windows. The dealer set, the dropped dealers and the extraction matrix are then functions of the chain.

### 2.5 Tests

[RAN, `sparse/results/tests.out`, `real_size.out`, `mutations.out`.] Fast suite 22 passed, 3 ignored; the three real-size tests pass in release.
- n = 2,000 over GF(3329): 414 winners of an expected 400, t_D = 210; four bad dealers (wrong degree, off-polynomial share, garbage body, withheld body) and two lying recipients each named; 1,624 sharings extracted; checks and extraction 3.2 s.
- n = 4,000 over GF(3329²): 400 winners, t_D = 217; the same six faults named; 1,456 sharings; 12 s.
- Ten mutations of `dealing.rs`: nine caught at once; "check coefficients all one" was caught by nothing until `cancelling_errors_are_caught_by_the_random_coefficients` was added.

### 2.6 The two prototypes meet at the pair key

Both need a key per (sender, recipient, batch) that the sender cannot derive after sending and that the recipient can reveal for one message, checked against a commitment both accepted. `slotkeys/src/pair.rs` builds it from `pqtr_sched::Master` (a GGM leaf per tag, Keccak-checked reveal, puncturing) and is used in the slot-key tests. The `sparse` crate uses a stand-in derived by its harness; PART2 §9 lists two designs. Neither prototype has the setup step in which the two ends agree on the commitment. That is the first thing to build if either goes further.

### 2.7 For the lane that owns `crates/pqtr-mpc`

- `Params::new` caps n at 3,328 and the field is hard-wired; n = 4,000 needs a field parameter throughout.
- `docs/MPC_BENCH.txt` predates the per-message Merkle paths and signed round roots now in the working tree. The model here puts n = 100, 8 keys at 27.1 kB with them, against the published 21.5 kB. A re-measurement is due.
- The public-key opening is the largest n² term left after dealing goes sparse: 9.2 MB of chain download per validator per key at n = 4,000, in both designs.

---

## 3. What was read

- NR report, 406 of 406 lines. T&O, 531 of 531. C, lines 99–262 and 338–360 of 531. L12 report, the Route F passages only (lines 12–15, 163–188, 218 of 391).
- `crates/pqtr-core`, all four files. `crates/pqtr-sched`: README, `lib.rs`, `sharing.rs`, `schedule.rs`, `tag.rs`, `master.rs`, `lanes.rs` in full; `policy.rs` lines 1–200; `envelope.rs` lines 1–520 before the ticket change and its `Disclosure` and `admit` parts after. `crates/pqtr-mpc`: `lib.rs`, `field.rs`, `ring.rs`, `release.rs` in full; `pool.rs` lines 1–80.
- eprint 2022/703, lines 1–121, 255–330 and Table 1 of 1,715. eprint 2026/2375, lines 1–140 of 2,051. eprint 2026/813, lines 1–75 of 1,744. eprint 2023/992, lines 543–600 of 2,171. eprint 2023/996, the four passages cited. eprint 2021/076, three passages found by search.
- For section 2, see `sparse/PART2.md` §10.
- Not read: the FAEST specification; eprint 2023/1573 (threshold computation in the head); the lattice proofs that eprint 2022/703 compares with; the body of eprint 2026/813, which may contain a complaint mechanism close to §1.4's; eprint 2024/1591 and 2024/1668 beyond search excerpts.

## Files

- `sparse/PART2.md`, `sparse/src/`, `sparse/model/cost.py` with `cost.out`, `sparse/examples/lottery_bench.rs`, `sparse/results/`.

- `slotkeys/src/`: `fq.rs` (field helpers), `vole.rs` (GGM commitments and the VOLE correlation), `deal.rs` (sharing, proof, verification), `pair.rs` (committed pair keys), `slot.rs` (maker, board, holder, sender, opener).
- `slotkeys/tests/protocol.rs`; `slotkeys/examples/slotkeys_bench.rs` with output `slotkeys/BENCH.txt`; `slotkeys/model/slotkeys_model.py` with output `slotkeys_model.out`.
- `crates/pqtr-sched/src/opening.rs`, and the `pair_at` hook in `crates/pqtr-sched/src/envelope.rs`.
