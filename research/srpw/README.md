# srpw

## What it is

A prototype of construction S with ramp-packed sliced wraps: encryption to a committee of n members
under a 32-byte block hash, opened by any t of them after the block is known. There is no dealer and
no key generation among the members.

- **Registration.** For an epoch of up to 256 slots a member posts one pair of module-LWE keys per
  slot, and one proof that every key in them is well formed (`Setup::register`). Anybody checks it with
  `Setup::admit`. `Setup::committee` takes only admitted registrations, one per seat, all of one epoch.
- **Encryption.** A sender shares a fresh key and wraps one share to each member, with the same
  encapsulation randomness for all (`Committee::encrypt`). The member's key for a block is a hashed
  combination of its pair.
- **Release.** After the block a member publishes one short vector (`Secret::release`), which serves
  every ciphertext for that block. Anybody checks it against the pair (`Committee::check`).
- **Opening.** t releases give a reusable key (`Committee::combine`, `Combined::decrypt`). The opener
  recomputes the whole header from the recovered randomness and refuses a ciphertext that differs.
- **The block that opens them.** For each seen ticket B[n+2] carries the ciphertext's tape, which
  anybody re-encrypts and compares with no key (`Committee::reopen`), or a void mark; a block with a
  void carries the slot's key set once, exactly t releases, with which every validator confirms each
  void (`Committee::key_part`, `Committee::check_key_part`, `src/block.rs`). Every ticket reserves
  the key set's gas and the voided tickets pay it in equal parts (`settle`). At N = 128 the key set is
  41,452 bytes per slot, however many tickets are spoiled (`out/void-bytes.txt`).
- **The challenge.** Member i's key for a block is a + c·b with c the i-th symbol of a Reed–Solomon
  codeword of the block hash, read as a signed monomial (`src/index.rs`): two blocks share at most
  28 members' challenges up to 512 members, so a proposer that signs two blocks cannot reuse the
  releases for one to open the other.

`Mode::Ramp` spends 4 bytes per member, and t - 16 shares say nothing about the key.
`Mode::Exact128` spends 32 bytes, and t - 1 shares leave 128 bits of the key unknown.

| File | Holds |
|---|---|
| `src/lib.rs` | parameters, registration and admission, committees, releases |
| `src/cipher.rs` | the ciphertext: header, wraps, payload, opening |
| `src/index.rs` | the challenge: a Reed–Solomon codeword of the block hash, one symbol per member |
| `src/block.rs` | the key part of B[n+2]: tapes, voids, one key set per slot, and who pays for it |
| `src/proof.rs` | the registration proof: an interleaved Reed-Solomon proof with hashed columns |
| `src/zq.rs` | arithmetic of the proof: Z_q, its transforms and a degree-6 extension |
| `src/ring.rs` | the module-LWE ring, Z_q[X]/(X^256 + 1) |
| `src/field.rs` | sharing over GF(2^16), on `pqtr-arith` |
| `src/wire.rs` | fixed-width packing and coefficient compression |
| `reference.py` | the same registration, release and header from the Python models |

The crate is a workspace of its own; its one dependency in the repository is `pqtr-arith`.

## What it backs

- `papers/silent-release`, in the comparison of the private mempool with two lattice constructions.
- Design: `research/silent-tibe/REPORT.md` §4 (construction S), and `research/ef-beyond` (the sliced
  wraps). Measurements, parameters and tests: `REPORT.md` beside this file.
- `SOUNDNESS.md` specifies the registration proof and proves knowledge soundness, zero knowledge and
  binding to member, epoch and pairs in the classical random-oracle model. `REFEREE.md` is a second
  reader's check of it. These proofs are on paper; nothing is machine-checked.

## What is real and what is assumed

Real:

- The full path runs on byte strings, from registration to payload. Every malformed registration,
  release or ciphertext that the audit traced gives an error and no panic
  (`docs/reports/input-audit-2026-12-22.md`).
- The proof admits exactly the ternary keys, at 128 bits against a prover that grinds
  (`SOUNDNESS.md`). `Setup::new` is the specified parameter set, module rank 5;
  `Setup::comparison_rank_4` is for comparison and misses the target for decoding failures.
- The Python models give the same bytes for pairs, releases and header at rank 4 and n = 256.

Assumed or open:

- Secrecy rests on module-LWE with a hint for every released key. The argument for keys released
  adaptively is open, and the crate claims no 128-bit security for the encryption.
- The bound on decoding failures comes from a Gaussian model of rounding errors. No run establishes it.
- The quantum random-oracle model is not covered.
- No run shows what a malformed key would gain; the reason for the proof is an argument.
- **One release per slot secret.** `Secret::release` consumes its value, but nothing survives a
  restart: a deployment must record that a slot was released.
- Registrations and releases are not signed. An invalid release is reported under the member number
  it claims, so anybody can submit one in an honest member's name. `combine` stops at the first
  invalid release it meets; filter with `check` first.
- **Not constant-time as a whole**, and secrets are not wiped. The sharing over GF(2^16) is constant-time
  in the shares; key sampling, the ring code, the floating-point noise of the sender and the prover are
  not claimed to be.
- An `Epoch` is the caller's. A slot count or first slot near the top of its integer range overflows,
  which panics in a debug build and wraps in a release build.
- An epoch over 256 slots needs several registrations.

## How to run

From this directory:

```sh
cargo test                       # 32 tests, 2 of them ignored; the test profile is optimised
cargo test python_reference -- --ignored
```

Two tests are ignored: `python_reference` needs `python3` with NumPy, and the scripts in
`research/ef-beyond` and `research/silent-tibe`; `void_bytes_per_slot` is a measurement
(`cargo test --release void_bytes_per_slot -- --ignored --nocapture`, saved in `out/void-bytes.txt`). `scripts/check-all.sh` skips no other. The longest are
the round trips at 128 and 512 members and `a_full_epoch_at_full_strength`. Most committee tests use a
smaller proof (`quick` in `src/tests.rs`); proofs at full strength are in
`a_full_epoch_at_full_strength` and `malformed_registrations_name_their_member`.

```sh
cargo run --release --example keyproof [SLOTS]   # size and time of the registration proof
cargo run --release --example measure [N...]     # sizes and times of encryption, release and opening
```

There are no benches.

Mutation list: `mutations.py`, 34 cases, each with the test that must fail (last run:
`out/mutations.txt`, 34 of 34 killed). It works on a scratch copy
that it makes inside this directory and removes at the end; the sources stay as they are:

```sh
python3 mutations.py [WORD]      # only the cases whose test name contains WORD
```

Whether every entry still names one place in the sources, from the repository root:
`python3 scripts/mutation-sites.py research/srpw/mutations.py`.
