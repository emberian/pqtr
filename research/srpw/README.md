# srpw

## What it is

Construction S with ramp-packed sliced wraps and an adaptive-opening ROM mode: silent-setup threshold
identity-based encryption to a committee of `n` members under a 32-byte block hash, opened by any `t`
of them after the block is decided, with no dealer and no interactive DKG.

- **Registration (`src/lib.rs`, `src/proof.rs`).** For an epoch of up to 256 slots (or non-empty
  encrypted batches), each member independently posts one pair `(a_s, b_s)` of module-LWE columns per
  slot — with mask `(x_s, x'_s)` drawn as a **sum of 3 independent ternaries** and secret `(y_s, y'_s)`
  ternary — together with one hash-based Ligero proof (`Setup::register`) certifying every ternary
  summand with **zero norm slack** (`||x_s||_inf <= 3, ||x'_s||_inf <= 3, ||y_s||_inf <= 1, ||y'_s||_inf <= 1`).
  Anybody verifies admission with `Setup::admit`.
- **The challenge (`src/index.rs`).** Member `i`'s public key for block hash `id` is `u_i = a + c_i * b`
  where `c_i = +-X^shift` is the `i`-th symbol of a Reed–Solomon codeword of `id`: any two distinct
  block hashes share at most `28` members' challenges up to `n = 512` (`50` up to `1,024`; `92` up to
  `2,048`), and at every non-agreeing member the 3-ternary mask keeps the unreleased direction at
  **125.3 / 119.1 / 113.6 Core-SVP bits** (`N = 128 / 512 / 2,048`; `onerelease/leak.py`).
- **Encryption (`src/cipher.rs`).** Three modes share the same `c1` header (`13` bits/coeff at rank 5):
  - `Mode::Ramp` (`4 B/member` wrap, `2,608 B` ct overhead at `N = 128`, `2t B` statistical tape):
    `t - 16` shares reveal zero bits of the key; proved for pre-ciphertext release schedules (`SOUNDNESS.md` §9).
  - `Mode::Exact128` (`32 B/member` wrap, `6,192 B` ct overhead at `N = 128`, `16t B` statistical tape):
    `t - 2` shares reveal zero bits and `t - 1` leave 128 bits of key min-entropy.
  - `Mode::Rom48` (`48 B/member` wrap = `32 B` wrap of 128-bit `r_i` + `16 B` ROM-masked share
    `H(r_i) XOR s_i`, `8,240 B` ct overhead at `N = 128`, **`32 B` compact seed tape** in `B[n+2]`):
    exact `t`-of-`N` threshold with a complete **full adaptive-opening IND-CPA/FO proof in the ROM**
    (`SOUNDNESS.md` §8; `6,448 B` in its `34 B/member` ramp-share specialization `Rom34`).
- **Release & opening (`src/lib.rs`, `src/block.rs`).** A member consumes its slot secret via
  `Secret::release` (`640 B`, checked against `||z||_inf <= 4` and `||u - A^T z||_inf <= 4`) or
  `Secret::release_with_error` (`(z, z')`, `1,280 B`). In `B[n+2]`, valid tickets carry only their
  compact tape (`32 B` in `Rom48` or `2t B` in `Ramp`, verified with no key by `Committee::reopen`),
  while malformed ciphertexts are marked `Void` and confirmed by **at most ONE slot key-set** (`t`
  keys = `55,212 B` at `N = 128, t = 86`, regardless of whether 1 or 64 ciphertexts are malformed!),
  paid equally from voided tickets' prepaid `reserved_gas` with 100% refunds to honest tickets (`settle`).
- **Row (ii) directory-free validators & non-empty batch indexing (`src/dirfree.rs`).** Validators on
  chain hold only the **32-byte per-member epoch roots** (`4 KiB` total at `N = 128`, 0 directory
  bytes!). Empty slots carry **0 bytes** and consume **0 registered pairs** (`BatchTracker`). On active
  slots, validators recompute `u_i = A^T z_i + z'_i` directly for the `t` releasing members (0 column
  bytes) and verify Merkle column openings (`SilentColumn`) only for the `<= N - t` silent members.

| File | Holds |
|---|---|
| `src/lib.rs` | parameters (rank 5, 25/26/27-bit primes, `du = 13`), registration, admission, releases |
| `src/cipher.rs` | `Mode::{Ramp, Exact128, Rom48}` encryption, deterministic re-encryption (`reopen`), opening |
| `src/dirfree.rs` | Row (ii) 32-byte `EpochTree` roots, `BatchTracker` non-empty batch indexing, silent column openings |
| `src/index.rs` | Reed–Solomon challenge codeword of the block hash (`max_agreement = 28` up to `N = 512`) |
| `src/block.rs` | `B[n+2]` `KeyPart` (`Opened` tapes, `Void`, at most 1 slot key-set) and prepaid gas `settle` |
| `src/proof.rs` | Ligero epoch registration proof for the 3-ternary mask + 1-ternary secret relation |
| `src/zq.rs` | `Z_q` field arithmetic (24..=27-bit primes), radix-2 transforms, degree-6 extension `E` |
| `src/ring.rs` | negacyclic NTT ring `R_q = Z_q[X]/(X^256 + 1)` and prefix inner product |
| `src/field.rs` | packed interpolation over `GF(2^16)`, on `pqtr-arith` |
| `src/wire.rs` | little-endian bit packing and ties-to-even rounding compression |
| `reference.py` | independent Python/NumPy binary oracle matching pairs, releases and header byte-for-byte |
| `onerelease/leak.py` | exact post-1-release coordinatewise posterior and primal uSVP Core-SVP verification |

## How to run

```sh
cargo test --lib
uv run --with numpy cargo test --lib python_reference -- --ignored
uv run --with numpy python3 -I onerelease/leak.py
cargo run --release --example keyproof [SLOTS]
cargo run --release --example measure [N...]
python3 mutations.py [WORD]
```
