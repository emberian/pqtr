# The coin-matching mix in Rust

22 December 2026. Tags: [READ] read in the source or paper named, [RAN] run here, [INFERRED] argued or computed, not run.

## State when parked (22 December 2026)

Work stopped here at ember's request. The code is committed and all its tests pass on the laptop.

**Built and tested** [RAN, 30 tests, Apple M2 Max]
- The whole protocol as real messages, in one process: preprocessing with blame, masks sealed to senders, signed inputs, the proved schedule (61 layers at λ = 40, 83 at λ = 64), robust openings, output, and an adapter for pqtr-sched's `Mint`.
- The output is the coin permutation of the inputs. Up to t validators that lie or stay silent change nothing, at n = 3t + 1 and n = 3t + 2. t + 1 that coordinate can change the output.
- Preprocessing faults name their author and never an honest validator; at most t retries.
- At toy size, the joint view of any t validators, every share of every opened polynomial included, is exactly the same for every coin vector.
- The third reader's two points are in the code. Mask shares and deals are sealed by a SHAKE256 pad of the KEM secret with no tag or key commitment, so a simulator can fix them late. The outer opening rule asks for n − t agreeing symbols and is tested at its boundary.

**Measured** at n = 100, M = 4,096, 32-byte items, MB sent per validator [RAN, laptop, before the last change to the seals]

| | λ = 40, MACs online | λ = 40, signed online | λ = 64, MACs online | model, λ = 40 / 64 |
|---|---:|---:|---:|---:|
| Setup | 0.9 | 0.4 | 0.9 | not counted |
| Preprocessing | 19.5 | 19.5 | 25.6 | 16.2–23.6 / 22.0–32.0 |
| Masks to senders | 6.7 | 6.7 | 6.7 | 0.13 |
| Online | 24.3 | 67.2 | 32.7 | 24.4 / 32.9 |
| Total | 51.4 | 93.9 | 66.0 | |

At n = 1,000 only 2 and 6 layers were run. Extended to 61 layers: 43 MB of preprocessing, of which 24 MB is signatures, and 27 MB online with MACs [INFERRED].

**Assumed, not built:** a synchronous board for preprocessing and the input phase; agreement on the posted inputs; independent secrets per party; SHAKE256 as a random oracle, for the matchings, the check challenge and the late-definable pads. Adaptive corruption is claimed for the online phase only, relative to ideal preprocessing, and the argument for the pads is not written out.

**Unfinished**
- **Mutations.** 35 of 55 have a result; 20 have none, among them most of the online, evidence and `Mint` checks. They are listed below. Four mutations survived at first. One check was redundant and is deleted. Two gaps in the schedule test are closed and those mutations now fail. The fourth, a missing seed forgiven in a dispute, got a test, but the mutation was not rerun.
- **Measurements after the seal change.** Sealed messages are now 48 bytes shorter, which should take 0.2 MB off the masks. Not measured.
- **The final commit was not tested on x86-64.** The commit before the seal change passed its 28 tests there.
- **A full run at n = 1,000** was queued and stopped.

## Summary

The secret-shared shuffle of `../pq-shuffle` runs as a protocol, from the validators' keys to the published list, including its preprocessing. One process plays all parties.

- **Preprocessing is built.** At n = 100 it makes 124,928 secret coins, 4.0 million bit-products and 131,104 other random sharings for one shuffle of 4,096 keys at the proved 2⁻⁴⁰. It costs 19.5 MB per validator; the model said 16.2–23.6 MB. A fault names its author and forces one retry, and there are at most t retries.
- **Online costs what the model said:** 24.25 MB per validator and 126 message steps, against 24.4 MB, when posts carry MACs.
- **Signing every online post costs more than the shuffle.** With one ML-DSA-65 root per validator and step, online is 67.2 MB, of which 41.7 MB is signatures. I recommend MACs online: openings correct wrong posts without knowing who can prove what.
- **The model left out handing masks to senders over ML-KEM:** 6.7 MB per validator, nearly all of it KEM ciphertexts and Merkle paths around 0.13 MB of shares.
- **Privacy is checked exactly at toy size.** For every set of t corrupt validators and every coin vector, the whole joint view is the same, all n shares of every opened polynomial included.

Total at n = 100, λ = 40: 51.4 MB sent per validator (setup 0.9, preprocessing 19.5, masks 6.7, online 24.3).

## What is built

| File | Content |
|---|---|
| `field.rs` | GF(2⁸), GF(2¹⁰), and GF(2³) for exhaustive tests; vector kernels; packing at w bits |
| `code.rs` | Shamir sharing as Reed–Solomon coding; batch decoding with the 2t + 1 rule |
| `schedule.rs` | the proved schedule and its layer counts; a butterfly-only one marked unproved |
| `net.rs` | signed round roots, the `readable` rule, ML-KEM seals with a SHAKE256 pad, pairwise MACs, byte counts |
| `prep.rs` | preprocessing with blame and retry |
| `online.rs` | masks, inputs, layers, output, evidence against wrong posts |
| `mint.rs` | pqtr-sched's `Mint` on top |
| `mutations/` | the mutation list and its runner |

### Fields
- Shamir sharing needs n distinct non-zero points, so n < |F|. GF(2⁸) serves n ≤ 255, with 32 elements per key. GF(2¹⁰) serves n ≤ 1,023, with 26 elements (260 bits).
- **Swap.** In characteristic 2, d = x_a + x_b and the same [s·d] is added to both positions. A swap costs one opening per element, as in the design.
- **Coin.** For a random r shared at degrees t and 2t, the validators open a = r² + r as the word [r]_t² + [r]_2t. r is one of the two roots ρ, ρ + 1 of X² + X = a, so s = r + ρ(a) is a uniform bit. This takes one pair and one opening at degree 2t. The model charged a sharing, a product and a robust opening.
- A field finding [INFERRED]: GF(2¹⁶) would hold a key in exactly 16 elements and would cost the same bytes as GF(2¹⁰) at n = 1,000, within 2 %, with no odd packing. I kept GF(2¹⁰) as specified.

### Preprocessing
I chose **identifiable abort with bounded retries**, not hyper-invertible matrices with player elimination [READ Beerliová-Trubíniová and Hirt §§2–6]. Theirs is perfectly secure and removes a *pair*, one of whom may be honest. Ours has a 2⁻¹²⁷ checking error at t = 33 and never removes an honest validator, which matters because an excluded validator is absent from the whole epoch.

One attempt has seven rounds:
1. **Deal.** Each validator deals random sharings at degree t and pairs of one value at degrees t and 2t, sealed to each recipient with ML-KEM-768. Shares that the polynomial leaves free come from a seed shared with their holder, which removes a third to two thirds of the bytes. A coin commitment is under the same signed root.
2. Each validator mixes the deals locally with n − t rows of a Vandermonde matrix [READ Damgård and Nielsen §§2–3]. Any n − t honest columns are invertible.
3. **Coins,** rounds 2 and 3. For each opening, 2t + 1 validators send their shares to one validator, which publishes the value. The work rotates.
4. **Products,** rounds 4 and 5, in the same way: open s·v + w and subtract [w].
5. **Check,** rounds 6 and 7. The coins are revealed and hashed to a challenge. Random combinations of everything dealt and everything opened are compared exactly.

**Blame.** If a check fails, all validators publish their seeds for that attempt and the attempt is thrown away. Every message is a function of the seeds, so anyone recomputes every signed root. In the first round with a difference, the signers of the differing roots are named. All earlier roots are right, so an honest validator's inbox was the recomputed one, and its messages are too. Nobody publishes an inbox, unlike in function-release; the dispute costs 32 bytes and a signature each.

**Missing messages.** A recipient complains on the board and the sender answers there. One of the two is corrupt, so the answer shows the adversary nothing new. No valid answer names the sender. A false complaint costs its victim one published message and no retry. Each complainer is answered for at most t senders.

**Retries.** Every failed attempt excludes at least one corrupt validator, so there are at most t. pqtr-mpc's and function-release's relay lists allow a number quadratic in t; answering complaints within the attempt is what removes that.

**What a corrupt validator can bias.**
- It chooses its own deals and so its own shares, as the ideal functionality of PROOF.md allows.
- It can make an attempt fail, at the price of its exclusion. It knows nothing about the coins when it decides, and the next attempt uses fresh seeds.
- By withholding its reveal it can see one more challenge per exclusion, so at most t + 1 in all. The error bound includes this.
- It cannot bias or learn a coin.

### Online
- **Masks.** A sender asks for a slot with an ML-KEM key and the commitment of a one-time signing key. Each validator seals its shares of the slot's mask to that key. These are the only private messages online.
- **Inputs.** The sender decodes r from 2t + 1 agreeing shares and posts x + r, signed with the one-time key. A slot takes the first input its holder signed, so nobody can post an altered copy into another's slot. An empty slot enters as a public zero, and the output says how many there were.
- **Layers and output.** Each opening is two message steps [READ Beerliová-Trubíniová and Hirt, ReconsPubl]. A validator accepts when 2t + 1 rows lie on one polynomial of degree t (inner code) and n − t on one codeword (outer code). For n > 3t + 1 a count of 2t + 1 would not fix the outer word. It never waits for a timeout. In every test the corrupt validators' posts arrive first.
- **Blame online.** Signed posts that miss the codeword become evidence: the bad message and 2t + 1 signed messages that agree. `judge` checks it with no other input. Silence, and anything sent under a MAC, leaves no proof.

### Schedule
- The default is schedule P at the layer counts that the referee recomputed: 61 at λ = 40, then 62, 63 and 64 at λ = 42, 43 and 44, and 83 at λ = 64, for M = 4,096. `Schedule::proved` refuses sizes and targets at which the bound was not evaluated.
- `Schedule::unproved_butterfly_only` exists and carries no claim. The conjecture it was costed on is false from M = 16; a weaker one is open. The `Mint` adapter refuses it.
- Layer fusion, which only helps the unproved schedule much, is not built.

## What is assumed, and why

- **One process.** The network is a function call. The adversary does what the fixtures say.
- **Synchrony and a board in preprocessing.** A missing post blames its author. This is the design's setting.
- **The beacon.** Either 32 bytes from the caller or 256 preprocessed bits opened after the inputs close. For the first, the caller owes a value that is uniform, independent of the validators' secrets, and nobody's choice. The second needs nothing from outside and costs two steps; the adapter uses it. The type `Closed` makes it impossible to give a beacon before the inputs are closed.
- **Hashing.** Matchings and check coefficients are expanded from a public 32-byte seed with SHAKE256. The seed is public, so this is a random-oracle assumption, not a pseudorandom generator. Theorem 2 is stated for truly uniform matchings.
- **Adaptive corruption** [READ `../pq-shuffle/READER-3.md`, G6]. An ordinary cipher around a mask share commits a simulator before it knows the sender's item. I built the reader's second fix: the share is XORed with SHAKE256(KEM secret, context, KEM ciphertext), with no tag and no key commitment. In the random-oracle model the body is uniform until someone asks the oracle at the KEM secret, so the pad can be set when a key is revealed. Asking earlier breaks ML-KEM. IND-CPA should be enough, because a sender's behaviour does not depend on what corrupt validators' ciphertexts decrypt to: honest shares alone fix its mask [INFERRED]. This is construction A's wrap, whose late-corruption theorem [READ, sections 1–4] covers one ciphertext at a time. The version for many senders and validators, and a quantum random oracle, are not written.
- **Preprocessing is claimed against static corruption only.** Its deals use the same seals, but shares derived from seeds and the composition with the online phase were not analysed for adaptive corruption.
- **t counts over all time.** Shares are not erased. If t + 1 members of a committee are ever corrupted, even much later, that batch's permutation is known. This process drops used shares; a deployment should wipe them.
- **Agreement on the posted inputs,** and a synchronous input phase, are the caller's. An honest sender is included if 2t + 1 honest shares reach it and its post lands before the close.
- **What a run reveals:** who asked for a slot, which slots were filled and when, the empty slots, the output list, and the item of any sender corrupted at any time. A sender corrupted before it posts can change its item. A corrupt sender's item is fixed by its post, as the post plus the mask that the validators hold.
- **Who may ask for slots,** and payment, is the caller's. An unused slot is lost.
- **Randomness.** All secrets come from one test seed, so that runs reproduce.
- **Timing.** Products of two shares are computed without secret-dependent branches or table indices. The rest of the code was not reviewed for this.
- The composition of this preprocessing with Theorem 3 is argued and tested at toy size, not proved.

## Measurements

All runs were made before the seal change of the last commit, which shortens each sealed message by 48 bytes. M = 4,096 items of 32 bytes, one process for all parties, `cargo run --release -- N M LAMBDA mac|signed PARTS [fault]`. MB = 10⁶ bytes **sent** by one validator. A board post is charged n − 1 times, as if its author sent it to every other validator. The driver checks that the output is exactly the set of inputs. Values are packed at w bits; every message, signature, Merkle path, KEM ciphertext and MAC is counted.

### n = 100, t = 33, GF(2⁸) [RAN, Apple M2 Max laptop]

| MB per validator | λ = 40, MACs | λ = 40, signed online | λ = 64, MACs | model, λ = 40 / 64 |
|---|---:|---:|---:|---:|
| Setup: keys, and MAC keys if used | 0.91 | 0.45 | 0.91 | not counted |
| Preprocessing: values | 17.04 | 17.04 | 23.13 | 16.2–23.6 / 22.0–32.0 |
| Preprocessing: seals, paths, signed roots | 2.51 | 2.51 | 2.51 | not counted |
| Masks to senders: values | 0.13 | 0.13 | 0.13 | 0.13, inside "online" |
| Masks to senders: seals, paths, root | 6.57 | 6.57 | 6.57 | not counted |
| Online: values | 24.05 | 24.05 | 32.45 | 24.4 / 32.9 |
| Online: MACs, or signed roots and paths | 0.20 | 43.15 | 0.27 | not counted |
| **Total** | **51.4** | **93.9** | **66.0** | 40.6–48.0 / 54.9–64.9 |

- **Rounds.** Preprocessing 7, masks 1, online 126 message steps at λ = 40 and 170 at λ = 64. The model's 63 and 85 rounds are the same count at two steps each. Ours open the beacon where the model counts the inputs. In preprocessing, rounds 1 to 5 must also allow time for a complaint.
- **Time at λ = 40, summed over all 100 validators:** preprocessing 28 s of CPU, sealing the masks and the senders opening them 25 s, mixing 15 s. That is about 0.28 s and 0.15 s per validator for preprocessing and mixing. The wall time was 7.4 s, 5.3 s and 3.3 s, on a machine at load 50 to 60. These are not latencies: 126 steps at 50 ms each would be 6.3 s [INFERRED].
- **Signatures.** This process verifies each root once. A deployed validator verifies all n: at λ = 40 with signed posts, 12,600 online, at about 0.09 ms each, so 1.1 s. With MACs there are none online.
- **Memory** for all parties: 4.1 GB at λ = 40 and 5.7 GB at λ = 64.
- **One preprocessing fault** (a validator publishes a wrong product; check, dispute, second attempt): 39.3 MB instead of 19.5, and 80 s of CPU instead of 28, because the dispute recomputes everybody's work. The worst case is t faults, one after another: 34 attempts, about 670 MB [INFERRED].
- **Four parts instead of one:** 27.1 MB without a fault, because each part has its own signatures. A fault then repeats a quarter. One part is better unless faults are expected.
- **Senders** post 7.6 MB in all: 1,220 bytes to ask for a slot and 644 to post an input, 608 of which are the one-time signature.

### Differences from the model
1. **Preprocessing values are at the low end** (17.0 against 16.2–23.6). Per switch and element the code sends 0.99 for v, 1.49 for the pair and 1.66 for the opening: about 4.1 elements. The model has 3.7 to 5.5. The coin costs 3.1 elements instead of 9.6 to 11.4. Two things do it: shares derived from seeds, and openings by one validator with a check at the end, in place of robust ones.
2. **Online values match** within 2 %.
3. **Authentication and sealing were not in the model:** 10.2 MB per validator with MACs online, 52.7 MB with signatures.

### n = 1,000, t = 333, GF(2¹⁰)
[RAN, laptop, MACs online] MB per validator:

| Layers | Setup | Preprocessing (roots) | Masks | Online |
|---|---:|---:|---:|---:|
| 2 | 9.28 | 26.52 (23.72) | 9.72 | 1.73 |
| 6 | 9.28 | 27.66 (23.72) | 9.72 | 3.46 |
| 61, extended linearly [INFERRED] | 9.3 | 43.4 (23.7) | 9.7 | 27.2 |

The model has 16.7–24.3 MB and 25.2 MB for 61 layers. The six-layer run took 485 s of CPU for preprocessing and 203 s for mixing, all parties together, and held about 14 GB.

## Costs worth removing, not built
- Two thirds of the mask bytes are ML-KEM ciphertexts of 1,088 bytes, each around 32 bytes of shares. A multi-recipient KEM would send the 960-byte part once per validator [INFERRED]. It is not a standardised scheme.
- Signed roots cost n − 1 copies of 3.3 kB per round. If a validator's vote already carries the root, the marginal cost is 32 bytes. This matters most at n = 1,000.

## Tests

30 tests [RAN, all pass on the laptop (aarch64, NEON kernels)]. The 28 that existed before the seal change also passed on a 24-thread Linux machine (x86-64, AVX2 kernels).

| Requirement | Test and what it covers |
|---|---|
| Output is the coin permutation | `output_is_the_coin_permutation_whatever_t_validators_do`: reads the coins back from the stock and compares every position with the network in the clear |
| Distribution over coins | `small_networks_have_the_proved_chi_square`: at M = 4, over all 24 relabellings, all matching sequences and all coins, E χ² = 2^−(R′+1) for R′ = 0, 1, 2; at M = 8 one pass gives 8.84375. Equalities, not tolerances |
| t wrong or silent validators change nothing | the first test, for six behaviours, two corrupt pairs of 7, signed and MAC. `excluded_validators_are_absent_online` adds an exclusion in preprocessing |
| The 2t + 1 rule at its boundary | `opening_waits_for_two_t_plus_one_agreeing_posts` (n = 7: four honest posts are not enough, five are, and accepting four takes the lie); `opening_is_right_or_waits_exhaustive` (n = 4: every line, every wrong post, every set of late posts) |
| The same for batched openings | `outer_word_needs_n_minus_t_agreeing_symbols`, at n = 7 and 8 with t = 2; the first test also runs whole batches at both sizes |
| The threshold is exactly t | `t_plus_one_validators_break_an_opening`: three of 7 that coordinate change the output unnoticed; three that post garbage stop the run |
| Every vector is a valid input | `every_vector_is_accepted` |
| Coins hidden from any t views | `t_validators_view_is_the_same_for_every_coin_vector`, below |
| Faults name their author, never an honest party | `prep_deviations_name_their_author` (21 deviations), `prep_disputes_…`, `prep_complaints_…`, `prep_random_deviations_never_name_an_honest_party` (150 random pairs of corrupt parties), `evidence_never_convicts_an_honest_validator` |
| Slots and the `Mint` contract | `slots_belong_to_their_holders`, `mint_lists_every_key_once` through `KeyList::mint` in both fields |

**The privacy check.** It runs the protocol's own code for rounds 2 to 7 of preprocessing and the whole online phase, with four items: n = 4, t = 1 with six coins, the same with items of two elements and four coins, and n = 7, t = 2 with four coins. For every corrupt set and every coin vector (256, 64 and 336 cases) it builds the shift of the honest randomness that turns the real coins into the chosen ones, runs again, and compares the views byte for byte. The view holds everything the corrupt set was dealt, every later message of preprocessing, every share of every opened polynomial, the masked inputs and the output list. A shift is a bijection, so given the output list all coin vectors are equally likely. A control run, with the masks v left unshifted, gives a different view. The test replaces two things: seed-derived shares by uniform ones, and ciphertexts between honest parties by nothing.

## Mutations

`python3 mutations/run.py WORKDIR` applies each entry of `mutations/list.txt` alone to a private copy and runs the tests. The 35 below ran on commits before the last one, whose changes do not touch what they mutate. Many ran on the laptop, the rest on the Linux machine.

| Mutation | Failing tests |
|---|---|
| opening: accept on fewer agreeing posts than asked | `batches_decode_with_t_wrong_rows`, `opening_waits_for_two_t_plus_one_agreeing_posts`, `evidence_never_convicts_an_honest_validator` and 3 more |
| decoder: accept a quotient that leaves a remainder | `batches_decode_with_t_wrong_rows` |
| readable: no path check | `forged_messages_are_unreadable`, `prep_complaints_are_settled_on_the_board`, `prep_deviations_name_their_author` |
| board admits roots without a valid signature | `forged_messages_are_unreadable` |
| board keeps the last root | `forged_messages_are_unreadable` |
| root signature does not bind the round | `forged_messages_are_unreadable` |
| leaf does not bind the recipient | `forged_messages_are_unreadable` |
| leaf does not bind the session | `forged_messages_are_unreadable` |
| MAC not checked | `macs_bind_everything` |
| MAC does not bind the round | `macs_bind_everything` |
| MAC does not bind the direction | `macs_bind_everything` |
| schedule: a second butterfly pass keeps the first relabelling | `layers_are_perfect_matchings_of_the_right_kind` |
| schedule: random matchings reuse one permutation | `layers_are_perfect_matchings_of_the_right_kind` |
| schedule: the pass is not relabelled | `layers_are_perfect_matchings_of_the_right_kind` |
| schedule: biased permutations | `beacon_permutations_are_uniform_at_four` |
| prep: the coin is the wrong function of the root | `mint_lists_every_key_once`, `every_vector_is_accepted`, `evidence_never_convicts_an_honest_validator` and 11 more |
| prep: more outputs per deal than honest dealers | `t_validators_view_is_the_same_for_every_coin_vector` |
| prep: reveal not checked against its commitment | `prep_deviations_name_their_author` |
| prep: singles not checked | `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent` |
| prep: a pair's constants not compared | `prep_deviations_name_their_author`, `prep_random_deviations_never_name_an_honest_party` |
| prep: opened words not compared with the published values | `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent`, `prep_random_deviations_never_name_an_honest_party` |
| prep: exactness not checked | `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent` |
| prep: no sacrificed single in the check | `t_validators_view_is_the_same_for_every_coin_vector` |
| prep: no sacrificed pair in the check | `t_validators_view_is_the_same_for_every_coin_vector` |
| prep: any number of complaints is answered | `prep_complaints_are_settled_on_the_board` |
| prep: an unanswered complaint names nobody | `prep_complaints_are_settled_on_the_board` |
| prep: a malformed answer is accepted | `prep_deviations_name_their_author`, `prep_random_deviations_never_name_an_honest_party` |
| prep: a reader takes messages of any length | `prep_deviations_name_their_author`, `prep_random_deviations_never_name_an_honest_party` |
| prep: a reader takes unreadable messages | `prep_complaints_are_settled_on_the_board` |
| prep: a deal with bytes left over is read | `prep_seeds_and_deals_are_bound_to_their_attempt` |
| prep: a dispute blames every round with a difference | `excluded_validators_are_absent_online`, `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent` and 1 more |
| prep: a dispute forgives a missing seed | survived; a test for it was added since, mutation **not rerun** |
| prep: attempts share their seeds | `prep_seeds_and_deals_are_bound_to_their_attempt` |
| online: the inner opening accepts t + 1 agreeing posts | `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing` and 1 more |
| online: the outer opening accepts n - 2t symbols | `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing` and 2 more |

An earlier entry, accepting a decoder quotient however many posts disagree, survived because the check was redundant: the quotient can miss a post only at a root of a polynomial of degree at most (m − k)/2. The check is deleted.

**Not run (20):**
- seal does not bind its context
- prep: a deal's answer not checked against the committed leaf
- online: the outer opening accepts 2t + 1 symbols whatever n is
- online: the openings wait for everybody
- online: a sender accepts t + 1 agreeing shares of its mask
- prep: one mask v per switch, used for every element
- online: only one of the two positions moves
- online: the beacon opens the masks of slot 0
- online: a slot is given out twice
- online: a slot is given out twice in one batch
- online: an input's signature is not checked
- online: an input's signature does not bind the slot
- evidence: fewer witnesses
- evidence: a witness counts twice, and the accused may be one
- evidence: messages of any round and reader
- evidence: messages not checked against signed roots
- evidence: convicts without comparing
- mint: every zero item is dropped
- mint: any schedule is taken
- mint: an item over 32 bytes is cut
