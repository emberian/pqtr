# The coin-matching mix in Rust

22 December 2026. Tags: [READ] read in the source or paper named, [RAN] run here, [INFERRED] argued or computed, not run.

## Third pass: a reading of the new arguments against the code (22 December 2026, last)

`research/pq-shuffle/REFEREE-2.md` is the report. What changed here:

- **The check of a systematic opening hashes what was accepted before** (`Committee::accepted`, `opened_hash` in `src/online.rs`). With a hash of the candidate alone, senders could choose their items after the coefficients of a wrong output list were known. `systematic_check_coefficients_follow_the_inputs` builds that attack against the old hash and checks that the build refuses the wrong list. No message changes its length: bytes are as measured before.
- **A timer that runs out is not a message step.** When a validator among the first withholds, the others hold no candidate and send no check: 252 steps for 63 openings, where the simulation counted 315 [RAN, `measurements/n100-silent.out`, rerun]. `systematic_check_refuses_wrong_values` has the case.
- 37 tests; all pass in one run of the whole suite on the final code [RAN, x86-64 Linux, `cargo test --lib`: 37 passed, 205 s; this is the one unfiltered run of the pass]. `measurements/tests.out` lists them.
- `measurements/run.sh` regenerates `n100.out` and `n100-silent.out`; `measurements/table.py` prints every figure the paper takes from the saved runs (`measurements/table.out`).
- Mutations: 68 in the list, the whole list run once: 67 fail a test, one survives and is explained (`mutations/result.txt`, and the table at the end).

## Second pass: costs down (22 December 2026, later)

Asked: can the costs go down further, soundly? Yes, by 45 % at the same items and the same proved error. All figures are bytes **sent** by one validator at n = 100, M = 4,096, λ = 40, MACs online [RAN, x86-64 Linux, `measurements/n100.out`].

| MB per validator | before | full openings | majority | systematic | systematic, 16-byte items |
|---|---:|---:|---:|---:|---:|
| Setup | 0.91 | 0.91 | 0.91 | 0.91 | 0.91 |
| Preprocessing: values | 17.04 | 17.04 | 17.04 | 17.04 | 8.73 |
| Preprocessing: seals, paths, roots | 2.51 | 0.92 | 0.92 | 0.92 | 0.92 |
| Masks to senders | 6.70 | 0.20 | 0.20 | 0.20 | 0.13 |
| Online: values | 24.05 | 24.05 | 16.45 | 8.79 | 4.56 |
| Online: MACs | 0.20 | 0.20 | 0.14 | 0.17 | 0.17 |
| **Total sent** | **51.4** | **43.3** | **35.7** | **28.0** | **15.4** |
| Received from senders | 0 | 5.39 | 5.39 | 5.39 | 5.39 |
| Message steps online | 126 | 126 | 126 | 189 | 189 |
| Online, t validators silent | 24.25 | 24.25 | 24.25 | 24.25 | |
| Steps, t validators silent (a timer per opening is not a step; the request for the rest is, and the single process does not send it: measured 252, with the 63 requests 315) | 126 | 126 | 315 | 315 | |

At λ = 64 with systematic openings: 37.1 MB (was 66.0). With 24-byte items at λ = 40: 21.7 MB.

**What changed, and why each step is sound**

1. **Openings send the values first** (`online.rs`, `Opening`; argument in `../pq-shuffle/PROOF.md` §7.4, Lemma 9; no reader yet).
   - Why the online phase cost six times the swapped bytes: nothing but the opening. Per switch the code opens exactly one vector, e = d + v, and no bit; [s·d] = e·[s] + [s·v] is local. That is 4.0 MB of opened elements. The batched robust opening sends n symbols of a codeword of dimension n − 2t, in two steps, so a validator sends 2n/(n − 2t) = 5.88 elements per value. Framing is 0.2 MB of MACs.
   - The values now sit at the points of n − 2t validators, which move from opening to opening, so those validators' symbols *are* the values. `Majority` sends n − t symbols first (3.9 elements per value, two steps). `Systematic` sends n − 2t (2 elements per value) and adds a third step that checks them: every validator posts its share of a random combination of the opened sharings, with coefficients from the hash of the values it holds, and the hash. A validator accepts when 2t + 1 posts with its own hash lie on a polynomial of degree t with the right constant.
   - A validator that has not accepted asks for the rest, and the opening ends as before. The value does not depend on the path.
   - Soundness of the check: 2⁻¹³³ per oracle query. Privacy: every message is a public linear function of shares of sharings that are opened anyway. A validator never computes on a value it has not accepted; otherwise a carrier could shift one validator's value by δ and the next layer's shares would differ by δ·s.
   - Costs that come with it. A third step per layer (189 against 126). A timer, for liveness only. t corrupt validators can force the full cost in nearly every opening (measured: 24.25 MB; 315 steps with systematic openings, counting the 63 requests for the rest that the single process does not send). With signed posts, evidence is assembled for full openings only.
   - Without the hash in the post the check would be breakable: honest posts made for other candidates would give the adversary a generalised birthday problem. A mutation that counts such posts is in the list.
2. **The sender encapsulates, not the validator** (`online.rs`, `Sender`, `Committee::answer`; `net.rs`, `wrap`). A sender encapsulates to each validator's long-term ML-KEM key and commits to the n ciphertexts by a Merkle root in its request. A validator answers only a ciphertext under that root, with its share under the SHAKE256 pad and a 16-byte tag of the shared secret. No signature, no path, no ciphertext from the validator: 48 bytes per sender at 32-byte items.
   - This **moves** most of the bytes; it does not remove them. A sender now sends n × 1,088 bytes of ciphertexts for its slot (it used to receive as many), and each validator receives 5.39 MB from all senders (1,088 + 228 bytes per slot). Removed in total: the validators' paths and signed root, about 1.6 MB per validator.
   - The pad is still definable late, so Corollary 4 carries over with the directions exchanged (PROOF.md §7.3, rewritten; no reader yet). The tag is a function of the masked share, not of the share.
   - A request is 68 bytes on the chain, down from 1,220.
3. **One ML-DSA signature per preprocessing attempt** (`net.rs`, `Chain`). The root of the deal lists the holders of six one-time keys (WOTS+C from pqtr-sched, 608 bytes a signature) for the later rounds. Roots: 0.755 MB against 2.29. Every root is still evidence anybody can check.
4. **Item length** is a parameter of the driver. Everything large is linear in it. For a list of admission keys the item is a commitment to a one-time key; cut to 16 bytes it has about 116 bits against a second preimage among 4,096 targets, classically, and about half that against Grover search. 24 bytes matches the 192-bit chains of the one-time signature. This is the application's choice; the measurements are in the table.

**Looked at and not changed**

- **Layers.** 61 is what Theorem 2 gives and no sound way below it was found. The pair term is exact and needs R′ ≥ 47, so 59 layers is the floor of the χ² method; the count of 61 at λ = 40 comes from the shapes with j = 3, where a pass counts as one layer, and the same 61 layers already give 2⁻⁴¹. A bound in total variation directly is open (PROOF.md §5, item 4).
- **Fusing layers.** Only butterfly layers fuse, and only the first 12 are butterfly layers: 54 rounds for 63 at more preprocessing (`../pq-shuffle/costs.out`). Not built. With the unproved schedule every layer would fuse; that stays unproved.
- **Preprocessing values** (17.0 MB). Per switch and element a validator sends 0.99 elements for v, 1.49 for the pair and 1.66 for the opened product; a coin costs 3.1. A product needs a mask v, a pair w and one opened value that everybody must learn, so about 3.5 is the floor of this method. Hyper-invertible matrices would give t + 1 outputs per n deals where the Vandermonde extraction gives n − t, so they cost more per output; they buy perfect security and robustness without a board.
- **Signed online posts** cost 67.2 MB, 41.7 of it signatures. Chaining them to one-time keys as in preprocessing would bring the signatures to about 9 MB [INFERRED; not built].
- **A multi-recipient KEM** would cut a sender's n ciphertexts to one shared part and n short ones. Not a standard scheme; not built.

**Finished from the first pass**
- Mutations: 66 in the list; 65 fail a test, one survives and is explained; one redundant check found by a survivor is deleted. Table at the end.
- x86-64: the whole suite of 36 tests passes there in one run on the final code [RAN].
- **n = 1,000 in full** [RAN, `measurements/n1000.out`; 61 layers, systematic openings, MACs; 12 preprocessing parts so that it fits in memory, 19.4 GB at the peak]. MB per validator: setup 9.28; preprocessing 134.7, of which values 20.02, and seals, paths and signed roots 114.7 for the twelve parts; masks 0.20; online 13.57 in 189 steps. One part would carry a twelfth of the seals, paths and roots, 9.56 MB (the 6-layer run in one part, in the same file, shows exactly those figures): preprocessing 29.6 MB and **52.6 MB in total** [INFERRED from the two runs], against the 89.6 MB that the first pass extended from 6 layers. Online, the check is 3.3 MB of the 13.57: it is one post from everybody to everybody per opening and grows with n. A signed root costs 3.3 MB at this size; setup and preprocessing roots together are 14.4 MB.
- The adaptive claim, exactly: (i) online with ideal preprocessing and ideal channels: adaptive corruption of validators and senders, no erasure, unbounded adversary, for full and majority openings (PROOF.md Theorem 3 and §7.4); systematic openings add a random oracle and 2⁻¹³³ per query. (ii) With the real channel to senders: the same in the random-oracle model, classical queries (Corollary 4). (iii) The preprocessing as built: static corruption only. (iv) t counts over all time.

## State after the first pass (22 December 2026, earlier)

The figures of this section and of "Measurements" below were taken before the second pass. Where they differ from the table above, the table is current.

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
- **Masks.** A sender encapsulates to each validator's long-term ML-KEM key and asks for a slot with the Merkle root of the n ciphertexts and the commitment of a one-time signing key. A validator answers the ciphertext that the request commits to for it, and no other, with its share of the slot's mask under a pad and a tag of the shared secret. These are the only private messages online. (First pass: the validators sealed to a key of the sender.)
- **Inputs.** The sender decodes r from 2t + 1 agreeing shares and posts x + r, signed with the one-time key. A slot takes the first input its holder signed, so nobody can post an altered copy into another's slot. An empty slot enters as a public zero, and the output says how many there were.
- **Layers and output.** A full opening is two message steps [READ Beerliová-Trubíniová and Hirt, ReconsPubl]; `Opening::Majority` and `Opening::Systematic` send part of it first (second pass, above). A validator accepts when 2t + 1 rows lie on one polynomial of degree t (inner code) and n − t on one codeword (outer code). For n > 3t + 1 a count of 2t + 1 would not fix the outer word. It never waits for a timeout. In every test the corrupt validators' posts arrive first.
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

36 tests [RAN, second pass: all pass in one run on Linux (x86-64, AVX2 kernels); not rerun on the laptop (aarch64, NEON kernels), where the first pass's 30 passed].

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
| Sending part of an opening first | the first test runs `Majority` and `Systematic` too, at n = 7 and 8: the same list, fewer bytes, the rest asked for when a first validator lies or is silent. `systematic_check_refuses_wrong_values`: a carrier gives one reader, or all, a wrong symbol, and lies in the check |
| A sender's rule for its mask | `a_sender_waits_for_two_t_plus_one_agreeing_shares`: five right shares give the mask, with two wrong ones too; four, or three right and two wrong, give nothing |
| The judge | `the_judge_compares_signed_messages`: an honest share convicts nobody, a signed wrong share convicts, a wrong share under an honest root is no message |
| The check's threshold | `systematic_check_needs_two_t_plus_one_posts`: two corrupt validators put a reader's own post on a polynomial with the constant it expects; three agreeing posts are not five |
| One-time signatures on later roots | `chained_roots_hang_on_the_first`: another round, signer, session or root, unsigned holders, another party's key |
| Answers to senders | `answers_bind_secret_context_and_ciphertext`; in `slots_belong_to_their_holders`, a validator answers only the ciphertext the slot's request commits to for it |
| Slots and the `Mint` contract | `slots_belong_to_their_holders`, `mint_lists_every_key_once` through `KeyList::mint` in both fields |

**The privacy check.** It runs the protocol's own code for rounds 2 to 7 of preprocessing and the whole online phase, with four items: n = 4, t = 1 with six coins, the same with items of two elements and four coins, and n = 7, t = 2 with four coins. For every corrupt set and every coin vector (256, 64 and 336 cases) it builds the shift of the honest randomness that turns the real coins into the chosen ones, runs again, and compares the views byte for byte. The view holds everything the corrupt set was dealt, every later message of preprocessing, every share of every opened polynomial, the masked inputs and the output list. A shift is a bijection, so given the output list all coin vectors are equally likely. A control run, with the masks v left unshifted, gives a different view. The test replaces two things: seed-derived shares by uniform ones, and ciphertexts between honest parties by nothing.

## Mutations

`python3 mutations/run.py WORKDIR [WORKERS] [NAME-REGEX | @FILE]` applies each entry of `mutations/list.txt` alone to a private copy and runs the tests; the three slow tests run only if the others pass.

68 mutations. 67 fail a test and one survives with an explanation [RAN, third pass, 22 December, x86-64 Linux: the whole list in one run on the final code, 37 tests; the run's table is below and in `mutations/result.txt`]. The second pass had 66, of which 59 had not been run again after six tests were added; the third pass added two for its own changes (the check's hash covering the earlier openings; a timer not counted as a step).

| Mutation | Failing tests |
|---|---|
| opening: accept on fewer agreeing posts than asked | `batches_decode_with_t_wrong_rows`, `opening_waits_for_two_t_plus_one_agreeing_posts`, `outer_word_needs_n_minus_t_agreeing_symbols`, `a_sender_waits_for_two_t_plus_one_agreeing_shares`, `evidence_never_convicts_an_honest_validator`, `opened_beacon_is_fixed_by_preprocessing` |
| decoder: accept a quotient that leaves a remainder | `batches_decode_with_t_wrong_rows` |
| readable: no path check | `forged_messages_are_unreadable`, `the_judge_compares_signed_messages`, `prep_complaints_are_settled_on_the_board`, `prep_deviations_name_their_author` |
| board admits roots without a valid signature | `chained_roots_hang_on_the_first`, `forged_messages_are_unreadable` |
| board keeps the last root | `forged_messages_are_unreadable` |
| root signature does not bind the round | `forged_messages_are_unreadable` |
| leaf does not bind the recipient | `forged_messages_are_unreadable` |
| leaf does not bind the session | `forged_messages_are_unreadable` |
| MAC not checked | `macs_bind_everything` |
| MAC does not bind the round | `macs_bind_everything` |
| MAC does not bind the direction | `macs_bind_everything` |
| seal does not bind its context | `seals_open_for_their_recipient_and_context_only` |
| schedule: a second butterfly pass keeps the first relabelling | `layers_are_perfect_matchings_of_the_right_kind` |
| schedule: random matchings reuse one permutation | `layers_are_perfect_matchings_of_the_right_kind` |
| schedule: the pass is not relabelled | `layers_are_perfect_matchings_of_the_right_kind` |
| schedule: biased permutations | `beacon_permutations_are_uniform_at_four` |
| prep: the coin is the wrong function of the root | `mint_lists_every_key_once`, `every_vector_is_accepted`, `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing`, `slots_belong_to_their_holders`, `systematic_check_needs_two_t_plus_one_posts`, `systematic_check_refuses_wrong_values`, `t_plus_one_validators_break_an_opening`, `prep_complaints_are_settled_on_the_board`, `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent`, `prep_gives_bits_and_products` |
| prep: more outputs per deal than honest dealers | `t_validators_view_is_the_same_for_every_coin_vector` |
| prep: reveal not checked against its commitment | `prep_deviations_name_their_author` |
| prep: singles not checked | `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent`, `prep_gives_bits_and_products` |
| prep: a pair's constants not compared | `prep_deviations_name_their_author`, `prep_gives_bits_and_products` |
| prep: opened words not compared with the published values | `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent`, `prep_gives_bits_and_products` |
| prep: exactness not checked | `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent`, `prep_gives_bits_and_products` |
| prep: no sacrificed single in the check | `t_validators_view_is_the_same_for_every_coin_vector` |
| prep: no sacrificed pair in the check | `t_validators_view_is_the_same_for_every_coin_vector` |
| prep: any number of complaints is answered | `prep_complaints_are_settled_on_the_board` |
| prep: a deal's answer not checked against the committed leaf | `prep_deviations_name_their_author` |
| prep: an unanswered complaint names nobody | `prep_complaints_are_settled_on_the_board` |
| prep: a malformed answer is accepted | `prep_deviations_name_their_author` |
| prep: a reader takes messages of any length | `prep_deviations_name_their_author` |
| prep: a reader takes unreadable messages | `prep_complaints_are_settled_on_the_board` |
| prep: a deal with bytes left over is read | `prep_seeds_and_deals_are_bound_to_their_attempt` |
| prep: a dispute blames every round with a difference | `excluded_validators_are_absent_online`, `prep_deviations_name_their_author`, `prep_disputes_name_liars_and_the_silent`, `prep_gives_bits_and_products` |
| prep: a dispute forgives a missing seed | `prep_disputes_name_liars_and_the_silent` |
| prep: attempts share their seeds | `prep_seeds_and_deals_are_bound_to_their_attempt` |
| online: the inner opening accepts t + 1 agreeing posts | `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing`, `systematic_check_refuses_wrong_values` |
| online: the outer opening accepts n - 2t symbols | `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing`, `t_plus_one_validators_break_an_opening` |
| online: the outer opening accepts 2t + 1 symbols whatever n is | `output_is_the_coin_permutation_whatever_t_validators_do` |
| online: the openings wait for everybody | `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing`, `systematic_check_refuses_wrong_values`, `t_plus_one_validators_break_an_opening` |
| online: a sender accepts t + 1 agreeing shares of its mask | `a_sender_waits_for_two_t_plus_one_agreeing_shares` |
| prep: one mask v per switch, used for every element | `t_validators_view_is_the_same_for_every_coin_vector` |
| online: only one of the two positions moves | `mint_lists_every_key_once`, `every_vector_is_accepted`, `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing`, `slots_belong_to_their_holders`, `systematic_check_needs_two_t_plus_one_posts`, `systematic_check_refuses_wrong_values`, `t_plus_one_validators_break_an_opening` |
| online: the beacon opens the masks of slot 0 | `t_validators_view_is_the_same_for_every_coin_vector` |
| online: a slot is given out twice | `slots_belong_to_their_holders` |
| online: a slot is given out twice in one batch | `slots_belong_to_their_holders` |
| online: an input's signature is not checked | `mint_lists_every_key_once`, `slots_belong_to_their_holders` |
| online: an input's signature does not bind the slot | `slots_belong_to_their_holders` |
| evidence: fewer witnesses | `evidence_never_convicts_an_honest_validator` |
| evidence: messages of any round and reader | `evidence_never_convicts_an_honest_validator` |
| evidence: messages not checked against signed roots | `the_judge_compares_signed_messages` |
| evidence: convicts without comparing | `the_judge_compares_signed_messages` |
| mint: every zero item is dropped | `mint_lists_every_key_once` |
| mint: any schedule is taken | `mint_is_full_at_m_keys_and_wants_the_proved_shape` |
| mint: an item over 32 bytes is cut | `items_are_32_bytes_in_either_field` |
| chain: any one-time signature is taken once the first root is there | `chained_roots_hang_on_the_first` |
| chain: the first root's signature does not cover the holders | `chained_roots_hang_on_the_first` |
| answer: the tag is not checked | `answers_bind_secret_context_and_ciphertext`, `slots_belong_to_their_holders` |
| answer: the tag does not bind the context | `answers_bind_secret_context_and_ciphertext`, `slots_belong_to_their_holders` |
| online: a validator answers any ciphertext for a slot | `slots_belong_to_their_holders` |
| online: an ask does not name its validator | `slots_belong_to_their_holders` |
| opening: the check accepts whatever the combination is | `systematic_check_coefficients_follow_the_inputs`, `systematic_check_refuses_wrong_values` |
| opening: the check accepts t + 1 agreeing posts | `systematic_check_needs_two_t_plus_one_posts` |
| opening: check posts made for other values count | **SURVIVES** |
| opening: a majority of n - 2t agreeing symbols is taken | `evidence_never_convicts_an_honest_validator`, `excluded_validators_are_absent_online`, `opened_beacon_is_fixed_by_preprocessing`, `t_plus_one_validators_break_an_opening` |
| opening: nobody asks for the rest | `systematic_check_coefficients_follow_the_inputs`, `systematic_check_needs_two_t_plus_one_posts`, `systematic_check_refuses_wrong_values` |
| opening: the values always sit with the same validators | `output_is_the_coin_permutation_whatever_t_validators_do` |
| opening: the check's hash does not cover the earlier openings | `systematic_check_coefficients_follow_the_inputs` |
| online: a timer that runs out counts as a message step | `systematic_check_refuses_wrong_values` |

**How the run was made.** All 68 entries in one run of the runner, four workers, each on a private copy of the final code of the third pass, with `SHUFFLE_THREADS=1`. The second pass's account of its two partial runs is in this file's history.

**Survives, explained: "opening: check posts made for other values count".** With this mutation a validator counts check posts whatever hash they carry. An honest post made for another candidate is a share of another random combination. To make t + 1 of them and the expected constant lie on one polynomial the adversary must find candidates whose hashes give combinations that fit, in 19 field elements at once: a generalised birthday search over 152 bits, with one list per honest validator. That is far below the 2¹³³ the check is meant to give, so the hash in the post is needed (PROOF.md §7.4), and far above what a test can run. No test fails.

**Deleted as redundant: "evidence: a witness counts twice, and the accused may be one".** The judge asked for witnesses from distinct validators, none of them the accused. It also asks that all the witnesses' rows lie on one codeword and counts rows, one per validator. A repeated witness fills one row, so the count falls short; the accused among its witnesses must agree with them and then is not convicted. The mutation survived for that reason, and the rule is deleted from `judge`.

**Deleted in the first pass:** accepting a decoder quotient however many posts disagree. The quotient can miss a post only at a root of a polynomial of degree at most (m − k)/2.
