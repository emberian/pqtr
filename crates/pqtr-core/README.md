# pqtr-core

## What it is

The primitives every other crate of this repository shares. It runs no protocol; `auth` is the
one module that speaks of validators and rounds.

- `src/lib.rs`: Keccak-256, SHA3-256 and SHAKE256 over a list of byte strings, and the 40-byte
  canonical encoding of a `Slot` (chain, epoch, round, outcome).
- `src/merkle.rs`: binary Keccak-256 trees over prehashed leaves, single paths, and multiproofs for
  a set of leaves.
- `src/body.rs`: one-time encryption of a message body: ChaCha20-Poly1305 with a 32-byte
  commitment to the key in front of the ciphertext.
- `src/sig.rs`: ML-DSA-65 (FIPS 204) signatures on 32-byte digests, with a context string that
  separates protocols.
- `src/shake_lanes.rs`: several independent SHAKE256 streams squeezed side by side on a vector
  Keccak (four per AVX2 permutation, two per NEON permutation).
- `src/auth.rs`: round transcripts. A validator registers every message it sends in a round,
  private or broadcast, of any session, under one Merkle root, and signs one statement that
  carries the root. A message is then authenticated by its opening under that root, not by a
  signature of its own. The module also has the reader's record of admitted roots, the evidence
  that convicts a validator (two statements for one round, or two bodies at one address), and a
  pairwise tag for messages sent before the round is closed.

It depends on no crate of this repository (`Cargo.toml`). `pqtr-sched`, `pqtr-mpc`, `pqtr-tske`,
`pqtr-c1` and `pqtr-bench` depend on it, and so do the prototypes under `research/` and
`demo/clearing-price/wasm` that list it in their manifests.

## What it backs

It has no report of its own. These documents rest on it:

- `docs/reports/pqtr-tickets.md` §0.9 and §2: the Merkle multiproofs and `VerifyKey::from_bytes`
  were added for ticketed lanes and are tested here (`multiproof_matches_paths`).
- `docs/reports/pqtr-mpc-improve.md` §8 and §9: validator votes and the one signed Merkle root per
  round are signed through `sig`.
- `docs/reports/pqtr-tske.md` §1 (file table) and `docs/reports/pqtr-roundkey.md` §2: the slot KEM
  and the round-key layers seal with `body`; the crate's signatures are this wrapper.
- `docs/reports/pqtr-c1-v2.md` §1: signed messages (`Signed<T>`) use `sig`.
- `docs/perf/PROFILE.md` (sections "pqtr-core" and "Batched Keccak") and `docs/perf/ROUND2.md`
  (section "pqtr-core and the workspace"): measurements of the hashes, trees, sealing, signatures
  and `shake_lanes`.

No paper names this crate. The primitives the papers state are the ones implemented here:
`papers/silent-release/main.tex` §2 ("Primitives": Keccak-256, SHA3-256, SHAKE256, ML-DSA-65,
ChaCha20-Poly1305 under a committed key), `papers/tske/main.tex` §2 ("Primitives") and §3 (the
body under ChaCha20-Poly1305 with a 32-byte key commitment), `papers/threshold-mlkem/main.tex` §5
("One signature per round"), `papers/lattice-tibe/main.tex` §2.5 (a key-committing authenticated
cipher). `papers/tske/OUTLINE-NOTES.md` cites `sig.rs`, `lib.rs` and `body.rs` as the evidence for
those sentences of its paper.

## What is real and what is assumed

Real (computed and checked by this code):

- The hashes are the `sha3` crate's Keccak-256, SHA3-256 and SHAKE256. One known answer is tested:
  Keccak-256 of the empty string (`src/lib.rs`, test `canonical`).
- `Slot::decode` accepts exactly 40 bytes that start with the tag `pqtr/v1/slot` (`src/lib.rs`).
- Leaf and node hashes have different domain tags. `Path::verify` checks the index against the
  leaf count, the number of siblings for that count, and that the sibling of an unpaired last node
  is that node itself. `multiproof_root` returns nothing unless the leaves are ascending and
  distinct and every proof hash is used. The tests compare multiproofs with single paths for trees
  of 1 to 33 leaves and try a changed leaf, a changed, missing or surplus hash, a wrong count and
  an unsorted list (`src/merkle.rs`).
- `body::open` compares the key commitment in constant time (`subtle`) before it decrypts, and
  reports a wrong key apart from a failed tag. The test `seal_transcript_is_fixed` fixes one
  digest over seals of 309 lengths, which every ChaCha20 backend must reproduce (`src/body.rs`).
- Signatures are `fips204`'s ML-DSA-65: key generation from a 32-byte seed, deterministic signing,
  verification that refuses a wrong length, context, digest or key (`src/sig.rs`, test
  `sign_verify_and_context_separation`).
- Each lane of `ShakeLanes` gives the SHAKE256 output of its own input. The test
  `every_lane_is_its_own_shake256` compares the vector path of the CPU it runs on, and the scalar
  path, with plain SHAKE256 across block boundaries (`src/shake_lanes.rs`).
- In `auth`: an opening rebuilds the round root from the sender, the address, the body and, for a
  private message, a salt; `Roots::admit` verifies a statement's ML-DSA-65 signature once and
  keeps the first statement admitted for a validator and round; `Roots::readable` accepts a
  message only under the root on record, never under a root that arrives with it; and
  `Evidence::convicts` checks both signatures and that the two statements or bodies differ. The
  tests named `auth_*` cover a forged message (unreadable, and evidence against nobody), the two
  kinds of evidence, a withheld path, and tags followed by a signed close (`src/auth.rs`).

Assumed, or left to the caller:

- No security statement is proved in this crate. The papers model Keccak-256 and SHAKE256 as a
  random oracle where a challenge or a seed is derived (`papers/tske/main.tex` §2).
- `keccak`, `sha3_256` and `shake256` hash the plain concatenation of their parts. Unambiguous
  field boundaries are the caller's job (`src/lib.rs`); `shake_lanes::framed` is the
  length-prefixed framing two of the crates use.
- `body` uses a fixed zero nonce. That is sound only if a key seals one message; nothing here
  enforces it (`src/body.rs`).
- A Merkle root does not fix the number of leaves: a tree of n + 1 leaves that repeats the last one
  has the root of the tree of n. Whoever trusts a root must authenticate the count with it
  (`src/merkle.rs`, module comment and the comment in `multiproof_matches_paths`). `merkle` does
  not salt leaves. `auth` salts the leaves of private messages; any other caller that needs hiding
  leaves salts them itself.
- `SigningKey::sign` passes all-zero randomness to `fips204`: the deterministic variant of
  FIPS 204, not the hedged one (`src/sig.rs`).
- Side channels: the commitment comparison in `body` and the tag comparison in `auth::Channel`
  are the only steps written to be constant time. The rest is whatever `sha3` (with its `asm`
  feature), `chacha20poly1305`, `fips204` and `libcrux-sha3` provide. This crate wipes the lane
  buffers of `ShakeLanes`, the recomputed commitment, and in `auth` the transcript seed and the
  channel key, and nothing else. None of it is audited (repository `README.md`).
- In `auth`, `Roots::admit_attested` records a statement without a signature, on the caller's
  word that a certificate names the validator as its signer. `Channel` is a tag computed as
  Keccak-256 over the key and the message fields; the key (for example an ML-KEM shared secret)
  comes from the caller. The seed of a `Transcript` must be fresh secret randomness, since every
  leaf salt derives from it. Statements are signed with the empty FIPS 204 context and carry their
  domain in the signed bytes (`src/auth.rs`).
- `unsafe` code: the calls into `libcrux-sha3`'s AVX2 functions, made only after AVX2 was detected
  at run time (`src/shake_lanes.rs`). It is one of the two library modules of the tree where `unsafe`
  is allowed (the other is `pqtr-arith`'s `simd`); everything else is under `#![deny(unsafe_code)]`.
- The vector SHAKE path takes inputs shorter than one block (136 bytes) of equal length within a
  group; other lanes run on the scalar code (`src/shake_lanes.rs`).

## Whether it describes the current scheme

Yes. The protocol crates in `crates/` call it as it stands, and it holds no copy of a derivation
that another crate has replaced. One module is ahead of its users: in the tree as read, no other
crate imports `auth`; the crates that sign one Merkle root per round (`pqtr-mpc`, and
`research/bitslot-keygen` after it) each have their own code for that.

## How to run

From the repository root:

```sh
cargo test --manifest-path crates/pqtr-core/Cargo.toml
```

Seventeen tests: nine named `auth_*` in `src/auth.rs` and eight in the other source files. None is
marked `#[ignore]` and none is sized by a parameter. There are no examples. The benchmarks are in
`pqtr-bench` (`cargo bench -p pqtr-bench --bench core`).

On aarch64 `.cargo/config.toml` passes `--cfg chacha20_force_neon`. A `RUSTFLAGS` environment
variable replaces that entry, so keep the cfg in it if you set one; `seal_transcript_is_fixed`
must give the same digest either way.

Mutation list: `crates/pqtr-core/research/mutate_auth.py`, for `src/auth.rs` only: omissions of
single bindings (what a leaf, a group, a statement and a tag hash) and of single checks
(admission, reading, evidence). The other modules have no mutation list. Run it from the crate
directory:

```sh
cd crates/pqtr-core && python3 research/mutate_auth.py
```

It copies `src/` into a scratch directory with a manifest of its own, plants every omission
behind one switch, builds the test binary once, runs the `auth_` tests unchanged, and then once
per omission with that omission switched on. It prints the tests that failed for each, or
`SURVIVED`, and exits with the list of survivors if there are any. The real sources are not
touched; `CARGO_TARGET_DIR` keeps the scratch build between runs. No output of a run is saved in
the tree.
