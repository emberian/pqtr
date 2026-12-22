# sampled-dealing

## What it is

Two prototypes of one idea: a secret-sharing step is done by a few sampled validators who speak
once and erase, where the built protocols have every validator deal. The directory is one Cargo
workspace with two members. A separate workspace: nothing in `crates/` depends on it.

- `slotkeys/` (dealer-sampled slot keys). One validator, the maker, generates a stock ML-KEM-768
  key for each outcome of a slot, shares the key's secret vector s among a body of c holders so
  that r of them rebuild it, and posts a hash-based proof that the shares rebuild a vector s with
  s and t - As in {-2..2} for the posted key. It seals each holder's share under a key the pair
  committed to, signs the post and erases. A holder with a bad share complains by revealing that
  pair key, and anyone then sees who is wrong. A sender seals to k such keys with the envelope of
  `pqtr-sched`, `need` of k. After the slot is decided the holders publish their shares and anyone
  rebuilds the decapsulation keys.
- `sparse/` (sparse one-shot dealing). The dealing step of a threshold key generation like
  `crates/pqtr-mpc`'s, with a few hundred dealers who select themselves by a private hash-based
  lottery. A winner sends every validator sealed shares, posts one Merkle root under its lottery
  ticket and a one-time signature, and erases. Recipients check degrees with blinded random
  combinations; a fault is settled from posted data and from pair keys that recipients reveal, and
  no dealer is asked anything after its post. A fixed matrix then extracts sharings that no
  bounded set of corrupt dealers knows.

## What it backs

- Report: `research/sampled-dealing/REPORT.md` (§1: slot keys; §2: a summary of sparse dealing).
- Report: `research/sampled-dealing/sparse/PART2.md` (sparse dealing in full).

No paper draws on these crates: neither their names nor their constructions (the holder body, the
proof over the shares, the dealers' lottery) appear in `papers/*/main.tex` or
`papers/*/OUTLINE-NOTES.md`. Elsewhere in the repository, `docs/reports/pqtr-mpc-improve.md`
("Elsewhere") and `docs/reports/pqtr-mpc-pk.md` mention `slotkeys`, and `research/srpw/REPORT.md`
compares its proof system with the one here.

Dependencies on this repository (`slotkeys/Cargo.toml`, `sparse/Cargo.toml`): `slotkeys` uses
`pqtr-core`, `pqtr-sched` (the envelope `Access`, `Commitment`, `Master`, `KeyOpening`) and
`pqtr-mpc` (the field, the ML-KEM ring, `release::validate_dk_against_ek`); `sparse` uses
`pqtr-core` (hashes, Merkle trees, `body`) and `pqtr-mpc` (the field element type).

## What is real and what is assumed

### slotkeys

Real (computed and checked by this code):

- The key pairs are stock ML-KEM-768 pairs from libcrux; the sender encapsulates with stock code
  through `pqtr_sched::Access`; the opener assembles a decapsulation key from the rebuilt s, checks
  it against the encapsulation key and decapsulates (`slotkeys/src/slot.rs`; REPORT.md §1.2).
- The proof is built and verified: a commitment by GGM trees, one line per witness element, a
  degree-5 range check, three Fiat-Shamir challenges from SHAKE128 and SHA3-256
  (`slotkeys/src/deal.rs`, `slotkeys/src/vole.rs`; REPORT.md §1.3). A test runs a prover with an
  out-of-range witness that bets on the verifier's point and is accepted exactly when the bet is
  right.
- Each share opens a salted hash commitment and satisfies public linear equations at its point,
  and the proof ties those equations to the proved s (REPORT.md §1.4).
- A complaint is the reveal of one leaf of a committed, puncturable master of `pqtr-sched`, checked
  with Keccak against the registered commitment (`slotkeys/src/pair.rs`).
- Posts are signed with ML-DSA-65.
- Sizes and timings of one dealing and of one slot end to end: `slotkeys/BENCH.txt`,
  `slotkeys/BENCH.second-machine.txt`.

Assumed, simulated or left out:

- There is no security proof. The proof system "is written from the papers, not reviewed"; one
  grinding attack on its first parameters was found and the parameters changed; there is no
  quantum analysis and the zero-knowledge simulator is not written (REPORT.md §0, §1.3, §1.12).
- The default soundness is 2^-64 per dealing (REPORT.md §1.3).
- The proof shows the range of the coefficients, not their distribution. A maker can post a key
  whose coefficients are all +2 or -2; the report estimates that such a key fails decapsulation
  near 2^-50 per ciphertext (REPORT.md §1.3, an estimate, not computed exactly).
- The setup in which a maker and a holder agree on their pair commitment is modelled: the
  prototype derives both ends from one secret (REPORT.md §1.4, §2.6).
- The holder body is given. The makers' lottery, the chain, the network and the complaint window
  are not built, and the window is a synchrony assumption (REPORT.md §1.8, §1.12).
- The secrecy figures for a sender's sample and for the holder body are exact arithmetic on a
  model of who is corrupt (`slotkeys/model/slotkeys_model.py`; REPORT.md §1.6), and the table of
  adversaries in REPORT.md §1.8 is tagged inferred there.
- "The prototype drops secrets without wiping them. Pair leaves are punctured" (REPORT.md §1.12).
  The code holds pair keys and the assembled decapsulation key in wiping buffers
  (`slotkeys/src/pair.rs`, `slotkeys/src/slot.rs`); `slotkeys/src/deal.rs`, which handles the
  secret vector and the shares, wipes nothing.

### sparse

Real (computed and checked by this code):

- The lottery: the indexed VRF of eprint 2022/993 from hashes, with a Winternitz one-time
  signature in place of the paper's Falcon (`sparse/src/lottery.rs`).
- Dealing, acceptance of the first signed winning post of each validator, complaints, the degree
  check, Reed-Solomon decoding of a dealer's check values, attribution, and extraction
  (`sparse/src/dealing.rs`, `sparse/src/code.rs`), over GF(3329) and over GF(3329^2) for more than
  3,328 validators (`sparse/src/field.rs`).
- Runs at n = 2,000 and n = 4,000 with about 400 lottery winners, four kinds of bad dealer and two
  lying recipients, each named (`sparse/results/real_size.out`).
- Exact rank tests that the extracted sharings are independent of what a bounded adversary holds,
  exhaustively at small sizes (PART2.md §2).

Assumed, simulated or left out:

- Pair keys and their commitments are a stand-in: the harness derives every pair key from one
  session value, and the public opening of a disputed body reads the key from the harness where a
  recipient would reveal it (PART2.md §9, item 1; `Setup::pair_key` in `sparse/src/dealing.rs`).
- The chain, the beacon and the complaint windows are function arguments; nothing is networked.
  Recipients' check posts are taken as authenticated by the chain (PART2.md §9, items 3 and 4).
- Privacy rests on a bound t_D on the corrupt dealers among the winners that fails with
  probability 2^-40, and on a beacon that is unpredictable when lottery keys are registered
  (PART2.md, "Symbols" and §7.3).
- Security against an adaptive adversary is argued, not proved, and only for the dealing
  (PART2.md §9).
- Packing is not built: every packed byte count is a model of a protocol that does not exist
  (`sparse/model/cost.py`; PART2.md §9). As built, unpacked, sparse dealing costs more bytes per
  key than every-validator dealing at large batches (PART2.md §0, item 2).
- Corrupt lottery winners that stay silent cannot be seen, and they lower the yield
  (PART2.md §6).
- The later rounds of a key generation (squares, the opening of the public key) are not here, and
  the crate is not integrated with `crates/pqtr-mpc` (PART2.md §8, §9).
- No run above 8 chunks at real size, no measurement of a dealer's own time, and no test with more
  than t_D corrupt dealers (PART2.md §9, "Not done").

## Whether it describes the current scheme

Neither is part of the scheme in `crates/`. Two points of contact are older than the crates they
touch:

- `slotkeys` assembles a decapsulation key whose implicit-rejection value z is SHAKE256 of a tag,
  the encapsulation key and the encoded secret (`derive_z` in `slotkeys/src/slot.rs`). That is the
  derivation `pqtr-mpc` used before it took z from shared randomness
  (`pqtr_mpc::release::z_from_shared`); this prototype shares no randomness for z.
- `sparse` compares itself with the dealing of `pqtr-mpc` as it was when PART2.md was written.
  The model's baseline is calibrated to figures "measured before the round-root signatures"
  (`sparse/model/cost.py`) and predates the sharings of r that `pqtr-mpc` now deals for z
  (`crates/pqtr-mpc/src/lib.rs`).

`slotkeys/BENCH.txt` also predates a change in this workspace: its one-slot figures (81,029 bytes
posted per key) are from before most holders derived their shares from the pair key;
`slotkeys/BENCH.second-machine.txt` has the figures after it (37,645 bytes) (REPORT.md §1.11).

## How to run

From the repository root. The reports ran these with `--offline`.

```sh
cargo test --manifest-path research/sampled-dealing/Cargo.toml -p slotkeys
cargo test --manifest-path research/sampled-dealing/Cargo.toml -p sparse
```

The workspace sets `opt-level = 2` for the test profile. No test of `slotkeys` is marked
`#[ignore]`. In `sparse` three tests named `real_size_*` (n = 2,000 and 4,000) are ignored and run
in release:

```sh
cargo test --manifest-path research/sampled-dealing/Cargo.toml --release -p sparse -- --ignored --nocapture --test-threads=1 real_size
```

`sparse/results/real_size.out` records 745 s for the three on a machine shared with other builds.

Examples:

```sh
cargo run --manifest-path research/sampled-dealing/Cargo.toml --release -p slotkeys --example slotkeys_bench
cargo run --manifest-path research/sampled-dealing/Cargo.toml --release -p sparse --example lottery_bench
```

`slotkeys_bench` prints, for several holder bodies and soundness levels, the sizes of the proof,
combinations, commitments and one share with the times to deal, verify and check a share, and
then one slot end to end (maker, board, holder, sender, opener). `lottery_bench` prints key
generation, evaluation and verification times of the lottery and the ticket sizes; its saved
output is `sparse/results/lottery_bench.out`.

The models are plain Python: `python3 -I slotkeys/model/slotkeys_model.py` and
`python3 -I sparse/model/cost.py`, with saved outputs beside them.

Mutation list:

- `slotkeys`: no mutation list. (Its test `every_part_of_the_proof_is_checked` alters ten fields
  of a valid dealing and expects each to be refused; that changes data, not code.)
- `sparse`: `sparse/results/mutations.out` lists ten changes to `sparse/src/dealing.rs`, each
  applied alone by hand and followed by the fast test suite, with the tests that failed. No script
  reapplies them. One of the ten failed no test until a test was added for it; the file shows both
  lines. `sparse/src/lottery.rs` and `sparse/src/code.rs` were not mutated (PART2.md §4).
