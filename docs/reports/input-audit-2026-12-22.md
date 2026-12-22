# Input handling, timing suspects and `unsafe`: a read-only audit of every crate

22 December 2026. Two readers went through the library code of every crate in the tree and
answered one question per crate: which function first sees another party's bytes or fields, and
what happens for each malformed case. Each crate's section has four parts: A, the entry points;
B, panics, unbounded loops and resource exhaustion that another party's input can reach; C,
secret-dependent timing and secrets that are not wiped (suspects, for the crate's owner to
judge); D, `unsafe`. Rows are tagged [READ] (the lines were read and the path followed to the
input) or [INFERRED].

Nothing here was compiled or run by the readers, and the sources were being changed by other
work while they were read: line numbers are as of the time stated at the top of each part, and
a finding may already be fixed. Where the integration pass fixed one, the integration report
(`integration-2026-12-22.md`) says so; this file is the audit as it was written, with paths made
relative to the repository and nothing else changed. The adversary assumed: any party that can
hand bytes to a validator, a combiner, a mixer or a recipient, including a corrupt minority of
the committee, a sender, a dealer, and anyone posting to the chain. Test modules, benches and
examples were not audited.

Contents: the six library crates of the workspace (pqtr-core, pqtr-arith, pqtr-mpc, pqtr-c1,
pqtr-tske, pqtr-sched), then the standalone crates under `research/` and `demo/`.

# Part 1: the workspace crates

Sources read on 2026-12-22 in the working tree of branch `dev`, with uncommitted edits of other work present.

Nothing was built, run or edited; every claim is from reading. Three crates were read by subagents (pqtr-mpc, pqtr-tske, pqtr-sched) and three by me (pqtr-core, pqtr-arith, pqtr-c1). I re-read the lines behind each subagent's main findings, and say which under each section.

Line numbers are as read on 2026-12-22. `git status` showed uncommitted edits in `pqtr-c1/src/{dealing,params,v3s,validator}.rs`, `pqtr-core/src/lib.rs` and `pqtr-tske/src/roundkey.rs` at the time.

The workspace release profile sets only `codegen-units` and `lto`. So integer overflow and `debug_assert!` panic in debug builds and are silent in release.

### What matters most, across crates

1. **pqtr-tske: anyone can frame an honest validator for a double vote in release builds.** `Layer::encode` packs correction limbs at 20 bits before anything range-checks them, so two different layers share one digest and one signature. In debug builds the same input panics the node before the signature check. I re-read the path (tske B1).
2. **pqtr-tske: `ETA_Y = 4418` is not a multiple of 4**, which `cbd` requires by `debug_assert!`. Debug builds panic in every honest dealing; release builds sample a different distribution from the one `EV2` assumes. I re-read the three sites.
3. **pqtr-core has `unsafe` outside pqtr-arith's simd module**: two blocks in `shake_lanes.rs` (x86_64 only), under `#![deny]` rather than `#![forbid]`.
4. **pqtr-arith: safe code can reach out-of-bounds raw-pointer access.** The simd wrappers check the CPU feature and table lengths but not that the slice length is a power of two. That invariant rests on `pub` fields (`Ntt62.d`, `Fft62.n`, `Ntt32.d`, `Ntt32.layers`, `Fft32.n`). No in-scope caller mutates them.
5. **pqtr-c1: one conditional panic** (`make_rel` expects a finished DKG) and one unbounded map (Tendermint rounds at the current height). No other remote panic found.
6. **pqtr-mpc and pqtr-sched: no remote panic found.** Both have resource-exhaustion rows.

Which function first sees another party's bytes, per crate:

| Crate | Network-facing byte decoder? | First function to see another party's input |
|---|---|---|
| pqtr-core | Helpers only | `Slot::decode`, `VerifyKey::verify`, `body::open`, `Path::verify`, `multiproof_root` |
| pqtr-arith | None; pure arithmetic | Values its callers pass (in scope: pqtr-c1 only) |
| pqtr-mpc | Release side only (`SignedReleaseVote::decode`, `Params::parse_share`) | Keygen: `Party::receive(Msg)` and chain posts, as structs |
| pqtr-c1 | No message decoder; four payload decoders | `Validator::handle(&NetMsg)` and `Validator::deal_round2*`, as structs |
| pqtr-tske | One (`release::decode_vote_shares`) | `Node::handle(&Msg)`, `Board::post`, `Validator::receive`, as structs |
| pqtr-sched | Yes, many `decode` functions | Every `decode` reads through `pqtr_core::take` |

---

## pqtr-core

Read by me, in full. This crate has helper decoders but no message layer. No remote panic found. It does contain `unsafe`.

### A. Entry points

| # | Function | Input | On malformed input | Tag |
|---|---|---|---|---|
| A1 | `crates/pqtr-core/src/lib.rs:70` `Slot::decode(&[u8])` | 40 bytes | `Option`: `None` on wrong length (`:71`), wrong tag (`:74`) or truncation | [READ] |
| A2 | `crates/pqtr-core/src/lib.rs:50` `take::<N>(&mut &[u8])` | cursor | `Option`; cursor unchanged on truncation | [READ] |
| A3 | `crates/pqtr-core/src/sig.rs:33` `VerifyKey::verify(ctx, digest, sig)` | signature bytes | `bool`: `false` on wrong length (`:34`) | [READ]; inside fips204 only `src/lib.rs:364-380` read |
| A4 | `crates/pqtr-core/src/sig.rs:45` `VerifyKey::from_bytes(&[u8; VK_LEN])` | key bytes | `Option` | [READ]; `try_from_bytes` not opened |
| A5 | `crates/pqtr-core/src/body.rs:35` `body::open(key, aad, body)` | body bytes | `Result`: `Authentication` if shorter than 32 bytes (`:36-38`) or the AEAD fails; `KeyCommitment` on mismatch (`:40-41`) | [READ]; chacha20poly1305 not opened |
| A6 | `crates/pqtr-core/src/merkle.rs:166` `Path::verify(root, count, leaf)` | `index`, `siblings`, count | `bool`: `false` for index ≥ count, count 0, wrong sibling count | [READ] |
| A7 | `crates/pqtr-core/src/merkle.rs:150`, `:155` `multiproof_root`, `multiproof_path` (via `fold` `:92`) | count, leaves, proof | `Option`: `None` for empty, unsorted or out-of-range leaves, missing or surplus proof hashes | [READ] |
| A8 | `crates/pqtr-core/src/merkle.rs:25`, `:45`, `:63` `Tree::new`, `path`, `multiproof` | prover's own leaves and indices | `Option` | [READ] |
| A9 | `crates/pqtr-core/src/shake_lanes.rs:80`, `:130` `ShakeLanes::new`, `fill` | stream inputs; output buffers | Not a decoder. `fill` asserts lane count and equal lengths (`:131-136`) | [READ] |

### B. Panics reachable from untrusted input

None found. Local-caller contracts:

| Location | Construct | Who can reach it | Tag |
|---|---|---|---|
| `crates/pqtr-core/src/sig.rs:27` | `.expect("context of at most 255 bytes")` in `SigningKey::sign` | Only a local caller. Callers I read pass constants: `pqtr-mpc/src/bft.rs:93`, `pqtr-mpc/src/protocol.rs:446`, `pqtr-c1/src/msg.rs:126`, `:229`. The sched subagent reports the same for `pqtr-sched/src/reservation.rs:216`; I did not open pqtr-tske's `sig.rs` wrapper | [READ] |
| `crates/pqtr-core/src/shake_lanes.rs:131`, `:133` | `assert_eq!` / `assert!` in `fill` | Only a local caller. The one in-scope user (`pqtr-c1/src/v3s.rs:235-236`) builds one buffer per lane | [READ] |
| `crates/pqtr-core/src/merkle.rs:42` | `self.levels.last().unwrap()[0]` | Unreachable: `Tree::new` refuses empty input (`:26`) | [READ] |

Traced and guarded:
- `merkle.rs:168` `count - 1`: guarded by `self.index >= count` at `:167`.
- `merkle.rs:116`, `:119` `i + 1`: evaluated only for even `i`.
- `merkle.rs:118` `known[k + 1]`: guarded by `paired`.
- `merkle.rs:143` `known[0]`: guarded by `known.len() == 1`.
- `merkle.rs:109` loop: at most 32 iterations.
- `shake_lanes.rs:98` `rest[..w]`: guarded by `rest.len() >= w`.

### C. Secret-dependent timing and wiping (suspects)

| # | Location | What | CT intent stated? | Tag |
|---|---|---|---|---|
| C1 | `crates/pqtr-core/src/body.rs:43-45` | `open` returns the plaintext as a plain `Vec<u8>`; the recomputed commitment, a public value, is the thing wrapped in `Zeroizing` (`:39`) | Yes (`subtle`, `Zeroizing` in the same function) | [READ] |
| C2 | `crates/pqtr-core/src/sig.rs:14` | `SigningKey` has no `Drop` here; wiping relies on fips204 deriving `ZeroizeOnDrop` (`fips204-0.4.6/src/types.rs:19`, `:35`), which I did not match to `PrivateKey` | None | [INFERRED] |
| C3 | `crates/pqtr-core/src/shake_lanes.rs:25-32` | `framed()` returns its input framing, which may hold a seed, as a plain `Vec<u8>` | Yes, by neighbour: `Drop` wipes `blocks` (`:172-176`) | [READ] |

Checked and fine:
- The key-commitment comparison uses `ct_eq` (`body.rs:40`).
- Keccak states are wiped on drop by libcrux (`libcrux-sha3-0.0.13/src/neon.rs:85-88`, `avx2.rs:33-36`) and by sha3's `zeroize` feature (`sha3-0.10.9/src/state.rs:23-26`).
- `merkle.rs:174`, `:185` compare public hashes.

Not timing, for the owner: `sig.rs:26` signs with the fixed randomizer `[0; 32]` (deterministic ML-DSA).

### D. `unsafe`

| Item | Location | Run-time guard | Tag |
|---|---|---|---|
| Crate root | `crates/pqtr-core/src/lib.rs:2` `#![deny(unsafe_code)]`, not `forbid` | n/a | [READ] |
| `#[allow(unsafe_code)]` | `crates/pqtr-core/src/shake_lanes.rs:196`, on `mod x4` (`cfg(target_arch = "x86_64")`) | n/a | [READ] |
| `unsafe` block | `shake_lanes.rs:210`, call to `absorb` | `is_x86_feature_detected!("avx2")` at `:206`, same function | [READ] |
| `unsafe` block | `shake_lanes.rs:215`, call to `squeeze` | Type invariant: `State` is built only at `:210`; its field is private to `mod x4` | [READ] |
| `#[target_feature(enable = "avx2")]` safe fns | `shake_lanes.rs:219-224`, `:226-236` | Called only from the two blocks above | [READ] |
| `unsafe fn`, `unsafe impl`, `extern` | none | n/a | [READ] |

`mod x2` (aarch64, `:239-258`) has no `unsafe`. Against the standard as quoted ("no `unsafe` outside pqtr-arith's simd module"), the two blocks at `:210` and `:215` are the violation.

---

## pqtr-arith

Read by me. No decoder, no message types, no dependencies. In scope it has one consumer, pqtr-c1 (`ring.rs:9`, `shamir.rs:13`, `v3s.rs:20-21`). `zq32.rs:1-2` names pqtr-mpc and pqtr-tske, but neither depends on this crate, so `zq32` and every NEON kernel are used only by pqtr-bench (not read).

### A. Entry points

None from the network. Caller values enter through public functions whose preconditions are `assert!`s:

| Function | Precondition asserted | Tag |
|---|---|---|
| `crates/pqtr-arith/src/zq62.rs:45` `Zq62::new`, `zq32.rs:40` `Zq32::new` | odd modulus in range | [READ] |
| `zq62.rs:62`, `zq32.rs:60` `factor(w)` | `w < q` | [READ] |
| `zq62.rs:140`, `:171`, `:177`; `zq32.rs:126-148`, `:203` lane and dot functions | equal slice lengths | [READ] |
| `zq62.rs:214`, `:328`; `zq32.rs:250`, `:376` transform constructors | power-of-two size, root of the right order | [READ] |
| `zq62.rs:243`, `:278`, `:355`; `zq32.rs:291`, `:324`, `:397` `forward`, `inverse`, `evaluate` | `a.len() == self.d` (or `n`) | [READ] |
| `crates/pqtr-arith/src/ternary.rs:68` `Limbs::with_bits` | `bits <= 62`; every entry below `2^bits` (`:70`) | [READ] |
| `ternary.rs:150` `row_dot` | `row.len() == x.len()`; at most `2^min(bits, 31)` entries | [READ] |
| `ternary.rs:167` `apply`, `:31` `unpack_row`, `:208` `Accumulator::feed` | shapes; one sign per row (`:217`, `:228`) | [READ] |

### B. Panics reachable from untrusted input

None through the pqtr-c1 paths I traced:

| Location | Construct | Reaching input in pqtr-c1 | Who can trigger | Tag |
|---|---|---|---|---|
| `ternary.rs:70` | `assert!` entries below `2^bits` | a dealer's `x_share` at `pqtr-c1/src/v3s.rs:599` | Bounded by the `c >= m.q` check at `pqtr-c1/src/v3s.rs:641` | [READ] |
| `ternary.rs:151`, `:154` | `assert!` in `row_dot` | same share, `v3s.rs:609` | Bounded by `x_share.len() != spec.dim` at `pqtr-c1/src/v3s.rs:639` | [READ] |
| `zq62.rs:244`, `:279` | `assert_eq!(a.len(), self.d)` | `pqtr-c1/src/ring.rs:81`, `:89` | Bounded by pqtr-c1's own length checks (c1 section, cleared list) | [READ] |
| `zq62.rs:85`, `:102-103`; `zq32.rs:82`, `:97-98` | unchecked `a + b`, Barrett product | operands ≥ q | Only a local caller. Debug panic, release wrong value. pqtr-c1 uses `Zq62::add` only on its own dealing (`v3s.rs:444`) and after range checks (`v3s.rs:610`) | [READ] |
| `zq62.rs:159`, `zq32.rs:192` | `Vec::with_capacity(count)` in `powers` | `degree + 1` from a `V3sSpec` | Only a local caller today; see c1 B3 | [READ] |
| `zq32.rs:438-440` | `usize::BITS - n.trailing_zeros()` then `>>` in `bit_reverse` | `n == 1` | Unreachable: both callers assert `n >= 2` (`zq32.rs:378`, `zq62.rs:330`) | [READ] |

### C. Secret-dependent timing and wiping (suspects)

Intent is stated at `zq62.rs:12-15`, `zq32.rs:7-10`, `ternary.rs:5-6` and `simd/mod.rs:10-12`: the same instructions run whatever the field-element values are.

| # | Location | What | CT intent stated? | Tag |
|---|---|---|---|---|
| C1 | `crates/pqtr-arith/src/ternary.rs:245-250` | `Accumulator::drop` wipes `negated` but not `acc`. In pqtr-c1 (`v3s.rs:436-446`) `acc` holds `R x_k`, the projections of the secret coefficient vectors before the blinding `y` is added. The doc at `:179-181` says the dealer "must publish `R x_m`"; what pqtr-c1 publishes is `R x_m + y_m` | Yes | [READ] |
| C2 | `ternary.rs:129-144` | `Limbs::drop` wipes with `fill(0)` plus `black_box` ("Best effort", no `zeroize`; the crate has no dependencies) | Yes | [READ] |
| C3 | `zq62.rs:61-68`, `:114-129`; `zq32.rs:107-123` | `factor` (128-bit division), `pow_public`, `inv_public` are variable-time and documented "Not constant time". The pqtr-c1 calls I found pass public points (`v3s.rs:536`). pqtr-bench callers not read | Yes, as a documented exception | [READ] |
| C4 | `ternary.rs:217-221` | `match` with `continue` on a matrix entry; the matrix is public by the module doc | Yes | [READ] |

Not checked: constant-time behaviour of the vector kernels (not read line by line).

### D. `unsafe`

| Item | Result | Tag |
|---|---|---|
| Crate root | `crates/pqtr-arith/src/lib.rs:10` `#![deny(unsafe_code)]`, with `#[allow(unsafe_code)]` at `:12` on `pub mod simd` | [READ] |
| `unsafe` outside `src/simd/` | none (grep over the crate) | [READ] |
| `extern`, `unsafe impl` | none | [READ] |

Every `pub(super) unsafe fn` is called from one safe wrapper in `simd/mod.rs`, behind `avx2()` (`mod.rs:59`) or `neon()` (`mod.rs:65`). Both read `backend()` (`mod.rs:36-44`), which caches `is_x86_feature_detected!("avx2")` or `is_aarch64_feature_detected!("neon")` (`mod.rs:46-56`). `PQTR_ARITH_BACKEND=portable` can only turn kernels off.

| Kernel | Wrapper (`simd/mod.rs`) | Feature check | Tag |
|---|---|---|---|
| `avx2::ntt62_forward`, `ntt62_inverse` (`avx2.rs:203`, `:244`) | `:73`, `:87` | yes (`:78`, `:98`) | [READ] |
| `avx2::fft62_layers` (`avx2.rs:297`) | `:109` | yes (`:114`) | [READ] |
| `avx2::zq62_mul_add_lazy`, `zq62_dot_fixed` (`avx2.rs:344`, `:369`) | `:125`, `:140` | yes (`:130`, `:149`) | [READ] |
| `avx2::ternary_dot_planes`, `add_mod_u64` (`avx2.rs:406`, `:441`) | `:162`, `:182` | yes (`:168`, `:187`) | [READ] |
| `avx2::ntt32_forward`, `ntt32_inverse`, `fft32_layers`, `zq32_lanes`, `zq32_dot_fixed` (`avx2.rs:722`, `:762`, `:810`, `:868`, `:921`) | `:201`, `:223`, `:254`, `:289`, `:317` | yes (`:208`, `:237`, `:259`, `:301`, `:322`) | [READ] |
| `neon::ntt32_forward`, `ntt32_inverse`, `fft32_layers`, `zq32_lanes`, `zq32_dot_fixed` (`neon.rs:242`, `:281`, `:328`, `:374`, `:412`) | same five wrappers | yes (`:214`, `:243`, `:265`, `:307`, `:327`) | [READ] |
| Private helper `unsafe fn`s in both files | reached only from the kernels above | inherited | [INFERRED] from a grep listing of every `fn` line |

Two things beyond the question asked:

- **The wrappers do not check everything the kernels need.** The kernels step through raw pointers in blocks of `2 * len` and groups of 4 or 8, which stays in bounds only for a power-of-two length. The wrappers check the feature, a minimum length and table lengths (`mod.rs:74`, `:94`, `:110`, `:204`, `:233`, `:255`), not that. The invariant comes from the constructors' asserts plus `assert_eq!(a.len(), self.d)`, but `d`, `n` and `layers` are `pub` fields (`zq62.rs:199`, `:319`; `zq32.rs:239-240`, `:369`).
  - Example: `ntt.d = 12; ntt.forward(&mut [0u64; 12])` passes the wrapper and reaches `avx2.rs:216-218` with `len = 6`, which loads `p[10..14]`.
  - Read for `ntt62_forward`, `fft62_layers` (AVX2) and `ntt32_forward`, `ntt32_inverse` (NEON); the other kernels not read.
  - Only a local caller can do this; pqtr-c1 keeps its transforms in private fields (`ring.rs:39`, `shamir.rs:48`).
  - Fix: make the fields private, or add `a.len().is_power_of_two()` to the wrappers.
- `avx2.rs:25-28` `fn splat` is a safe function whose body calls an AVX intrinsic in an `unsafe` block, with no `#[target_feature]`. It is private, and its three call sites (`:109`, `:139-140`, `:443`) are inside `unsafe fn`s. [READ]

---

## pqtr-mpc

Read by a subagent. I re-read `protocol.rs:405-416`, `:448-462`, `:868-880`, `:2056-2068` (B1, B2); the rest is the subagent's reading. Its report follows.

**Answer first.** I found no panic that another party can trigger. A remote party can cause three resource problems (B1–B3: unbounded inbox memory, repeated signature verification, complaint-list scans). Every `unwrap`/`expect`/`assert`/index I traced is either guarded by a named check or reachable only by a local caller. The crate has no `unsafe`.

**No network decoder in the keygen engine.** Key generation, refresh and resharing (`protocol.rs`, `packed.rs`, `pool.rs`, `lib.rs`) pass Rust structs (`Msg`, `Post`, `PostBody`, `DisputeReveal`) in memory through the simulated network `Net`. For those I treated every struct field as untrusted. Byte decoders exist only on the release side (`bft.rs`, `release.rs`), for local storage (`faults.rs`, `guard.rs`), and as unused helpers (`ext.rs`, `ring.rs`).

Conventions: the first location in a row is a full path; later `file:line` references in the same row are under `crates/pqtr-mpc/src/`. `protocol.rs` had uncommitted edits from another lane.

### A. Entry points

| # | Function | Untrusted input | On malformed input | Tag |
|---|---|---|---|---|
| A1 | `crates/pqtr-mpc/src/bft.rs:421` `SignedReleaseVote::decode(&[u8])` | whole vote, incl. `payload_len` | `Option`: `None` on bad tag, truncation, `payload_len` > remaining (430), trailing bytes (436) | [READ] |
| A2 | `crates/pqtr-mpc/src/bft.rs:55` `VoteSignature::decode` | signature bytes | `Option` (fixed-size `take`) | [READ] |
| A3 | `crates/pqtr-mpc/src/release.rs:132` `Params::parse_share(index, &[u8])` | validator index, share bytes | `Result`: `InvalidShare` on index ≥ n, wrong length, any value ≥ q (`ring.rs:62-75`) | [READ] |
| A4 | `crates/pqtr-mpc/src/bft.rs:380` `SignedReleaseVote::parse_verified_share` | decoded vote | `Result<Share, VoteVerifyError>`; checks slot, height, block hash, signature, then A3. Validator id ≥ roster gives `BadSignature` (366) | [READ] |
| A5 | `crates/pqtr-mpc/src/bft.rs:189`, `:254`, `:213`, `:472` `CommitVote::verify_signature`, `CommitCertificate::verify`, `CommitEquivocationEvidence::verify`, `ForkEquivocationEvidence::verify` | vote and evidence structs | `bool` / `Option<usize>`. A certificate with duplicates, id ≥ n or too few commits gives `false`; the duplicate check precedes signature verification (264–265), so at most n+1 verifications | [READ] |
| A6 | `crates/pqtr-mpc/src/bft.rs:524` `InvalidShareEvidence::verify` | pool entry, Merkle path, count, accused vote, witness votes | `Option<usize>`: `None` on too few witnesses, bad inclusion, bad signature, duplicate witness, undecodable or disagreeing witnesses | [READ] |
| A7 | `crates/pqtr-mpc/src/release.rs:143`, `:164` `Params::release`, `release_attributed(ek, &[Share])` | votes: index, length, values, count | `Result`: `Insufficient`, `InvalidShare` (173), `Duplicate` (176), `Uncorrectable`, `InvalidKey` | [READ] |
| A8 | `crates/pqtr-mpc/src/release.rs:348` `validate_dk_against_ek`; `crates/pqtr-mpc/src/beacon.rs:168` `beacon_from_released_key` | fixed-size `ek`, `dk` | `Result` (`InvalidKey` on non-canonical or not short) | [READ] |
| A9 | `crates/pqtr-mpc/src/bft.rs:628`, `:664` `SealedSlotTx::encapsulate_and_seal`, `decapsulate_and_open` | pool proof and `ek` (sender side); ciphertext and sealed body (recipient side) | `Result`. A short `sealed_body` gives `Authentication` (pqtr-core `body.rs:36-38`). There is no byte decoder for `SealedSlotTx` | [READ]; libcrux calls [INFERRED], not opened |
| A10 | `crates/pqtr-mpc/src/pool.rs:114` `KeyPool::verify_inclusion` | root, count, entry, path | `bool` (pqtr-core `merkle.rs:166-186`) | [READ] |
| A11 | `crates/pqtr-mpc/src/guard.rs:130` `ReleaseGuard::sign_release` | certificate | `Result`: `BadCertificate`, `Conflict`, `Io` | [READ] |
| A12 | `crates/pqtr-mpc/src/beacon.rs:59`, `:136` `CommitRevealBootstrap::finalize`, `IteratedHashDelay::verify` | commit/reveal slices; claimed steps and output | `Result`. Wrong slice lengths give `InvalidRosterSize` (66); claimed steps are compared before any hashing (143) | [READ] |
| A13 | `crates/pqtr-mpc/src/faults.rs:69` `FaultRecord::decode`; `crates/pqtr-mpc/src/guard.rs:69` `ReleaseGuard::open` | local storage bytes | `Option` / `Result` (`Damaged`, `Io`). The length field is checked before `split_at` (74–77) | [READ] |
| A14 | `crates/pqtr-mpc/src/ext.rs:160` `Ext::decode`; `crates/pqtr-mpc/src/ring.rs:62` `decode_canonical` | bytes | `Option` / `bool`. `Ext::decode` has no caller in library code | [READ] |
| A15 | `crates/pqtr-mpc/src/protocol.rs:873` `Party::receive(Msg)` | a whole point-to-point message | No return value and no check: stored unless the round is closed. See B1 | [READ] |
| A16 | `crates/pqtr-mpc/src/protocol.rs:409` `readable`, `:1401` `inbox_map`, `:373` `Chain::carried` | `Msg` fields: `from`, `to`, `round`, `body`, `salt`, `path` | `bool` / filtered map. Unknown sender, value ≥ q, bad path, or missing/invalid signed root makes the message ignored (sender counts as silent). Of duplicates the first readable one wins (1405) | [READ] |
| A17 | `crates/pqtr-mpc/src/protocol.rs:326` `Chain::get`, `:391` `signed_root`, `:450` `Pki::verify_root` | every chain post | `Option` / `bool`. A `Fields` or `Check` post with a value ≥ q counts as no post (334–338). No other variant is validated here: `Complain`, `Commits`, `Root`, `Dispute` | [READ] |
| A18 | `crates/pqtr-mpc/src/protocol.rs:934` `Party::step`; `crates/pqtr-mpc/src/packed.rs:1089` `packed::step` | inbox bodies and chain posts | A body of the wrong length sets the complaint flag and is read as zeros (`protocol.rs:1126`, `1211`; `packed.rs:1037`, `1106-1114`, `1461`) | [READ] |
| A19 | `crates/pqtr-mpc/src/protocol.rs:1366`, `packed.rs:646` coins; `protocol.rs:1316` `public_y`; `packed.rs:712`, `:729` `decode_announce`, `announced` | commit, reveal and announce posts | `Result<Hash, CoinFault>`; `(y, missing)`; `Option` then `Announced.missing` | [READ] |
| A20 | `crates/pqtr-mpc/src/protocol.rs:1469`, `packed.rs:1526` `check_values` | `Check` posts | `Result<(), CheckFailure>`; wrong value count gives `Missing(p)` | [READ] |
| A21 | `crates/pqtr-mpc/src/protocol.rs:1652` `resolve_dispute` | `PostBody::Dispute { seed, inbox }` of every party | `DisputeResult`. Unreadable messages are skipped (1669); two different readable copies of one slot blame the sender (1676) | [READ] |
| A22 | `crates/pqtr-mpc/src/protocol.rs:2352` `decode_open`; `packed.rs:1573`, `:1616`, `:1648` `opening_is_authentic`, `claim_accepted`, `chain_open` | opening posts and messages | `Option` / `bool`; wrong length or value ≥ q means not counted (`protocol.rs:2360`, `packed.rs:1575`, `1623`) | [READ] |
| A23 | `crates/pqtr-mpc/src/protocol.rs:651`, `:659` `Plan::complained`, `complaints` | `PostBody::Complain(Vec<Pid>)` | Entries that are not expected senders are ignored. No length, order or duplicate check. See B3 | [READ] |

Two notes on A:
- A validator public key cannot be built from bytes in this crate: `ValidatorPubKey` has a private field and no `from_bytes`.
- `packed.rs:602` `Packed::ready` counts any `PostBody::Root` in `OSend` as taking part in the opening, without checking its signature.

### B. Panics and resource exhaustion reachable from untrusted input

| # | Location | Untrusted value | Path and concrete input | Who can trigger | Fix | Tag |
|---|---|---|---|---|---|---|
| B1 | `crates/pqtr-mpc/src/protocol.rs:873-877` `Party::receive` | number of messages; `body.len()` | Transport → `Net::keep_received` (2059–2066, from `Outgoing.inject` 2102–2108) → `receive`. A corrupt member sends honest P 10⁵ messages `Msg { round: Deal, to: P, body: vec![F(0); 10⁶], .. }` before P closes the round. With `round: Round::Check` they are accepted at any time, because only p2p rounds are ever closed (912). All are stored until `erase`, rescanned by every `inbox_map` call (1403–1407), and published by `dispute_reveal` (904–906) | Remote party can exhaust the process's memory; no panic | In `receive`, keep a message only if session and `to` match, `plan.expects(m.round, m.from, me)` holds, the body is no longer than the plan's length for that slot, and fewer than two copies of `(round, from)` are held | [READ] |
| B2 | `crates/pqtr-mpc/src/protocol.rs:450-461` `Pki::verify_root` | `Root { sig }` of a corrupt sender, times messages naming it | `readable` (409–415) → `signed_root` (391–396) → `verify_root`. Only accepted signatures are cached. Corrupt C posts a root with 3,309 arbitrary signature bytes and injects N canonical messages `{from: C, to: P}`. Each `readable` call runs a full ML-DSA-65 verification: N in `Party::complaints` (914), N more per `inbox_map` call | Remote party can burn CPU, linear in injected messages (compounds with B1); no panic | Cache rejections too, or verify each `(round, from)` root once when it is posted | [READ] |
| B3 | `crates/pqtr-mpc/src/protocol.rs:655`, `663-664`, `1417-1419` | length and content of `Complain(Vec<Pid>)` | Corrupt T posts `Complain(vec![usize::MAX; 10⁷])` followed by one valid sender. `Plan::complained` does `list.contains` (655) and is called per `(round, from, to)` in `resolve_dispute` (1673, 1698, 1710), `Party::answers` (923) and `Plan::complaints` (664). `Chain::carried` / `carried_wrongly` (366–378) likewise scan every post per call | Remote party; cost is linear in posted bytes × n × p2p rounds; no panic | In `Chain::get` (334–338), count a `Complain` list that is not strictly ascending or names a non-participant as no post | [READ] |
| B4 | `crates/pqtr-mpc/src/bft.rs:334` `assert_eq!` in `sign_after_decision`; `crates/pqtr-mpc/src/ring.rs:49` `assert_eq!` via `Share::payload` (`release.rs:78`) | none: own signer index, own share | A share of another index, or an odd-length `Share::from_raw`. Reached from `guard.rs:135` after `admit` (134) has already written the release record | Only a local caller can | Return `None`/`Err` before `admit`; reject odd lengths in `from_raw` | [READ] |
| B5 | `crates/pqtr-mpc/src/bft.rs:811`, `837`, `944`, `957`, `976`, `991` (`self.signers[v]`); `:843`, `:982`, `:997` (`expect`) | none: harness arguments | A validator index ≥ n; `round == u64::MAX` (339 returns `None`); in `simulate_equivocating_fork`, lists that form no quorum or share a member (the certificate is never verified before `expect`) | Only a local caller can | Return `ReleaseError` | [READ] |
| B6 | `crates/pqtr-mpc/src/bft.rs:251` `quorum_size(0)`; `crates/pqtr-mpc/src/gs.rs:21` `gs_params(.., min_agree = 0, ..)` | none | `usize` underflow: panics in debug, wraps in release. Every in-crate caller guards (`bft.rs:255`; `gs.rs:35`, `54`; `lib.rs:152`) | Only a local caller can (both are `pub`) | `checked_sub` / early return | [READ] |
| B7 | `crates/pqtr-mpc/src/field.rs:88`, `95` (`u16` add/sub); `crates/pqtr-mpc/src/ext.rs:260` (`u32` accumulators) | none: `F(pub u16)` built locally with a value ≥ q | For example the `delta` argument at `bft.rs:831-834` with `F(65535)`. Debug panics, release wraps to a wrong value. All remote values are range-checked first: `protocol.rs:335-336`, `411`, `2360`; `packed.rs:1575`; `release.rs:173`; `ring.rs:68`; `ext.rs:168-175` | Only a local caller can | Make the field of `F` private, with a checked constructor | [READ] |
| B8 | `crates/pqtr-mpc/src/lib.rs:299`; `pool.rs:59`, `61`; `protocol.rs:543`, `547`, `1062`, `2343`; `packed.rs:281-285`, `337`, `356`, `1490`; `sharing.rs:103`; `ring.rs:55-60`, `117` | none: plan parameters and slice sizes | Empty `rhos`, duplicate slots, widths `Params` would not admit, a slice shorter than 3 passed to `ring::unpack`. See the last item of the next list for the one adversary-influenced input | Only a local caller can | Leave as asserts, or return `GenError` | [READ] |

**Traced and found guarded (not findings).** The guard is named for each:
- `lib.rs:93` `ROOT_INV[y]`: all four call sites (`protocol.rs:1452`; `packed.rs:756`, `1164`, `1194`) take `y` from posts filtered at `protocol.rs:335` or from the party's own dot products. A `.get()` would remove the reliance on callers.
- `protocol.rs:1126`, `1146`, `1212`: length checks at 1126, 1144, 1211.
- `protocol.rs:1496-1505`, `1530`: value-count check at 1496.
- `protocol.rs:2257` `expect("the coin was drawn")`: the coin is checked at 2233–2237, and `Chain::get` returns the first post per `(round, author)` (317, 328), so later posts cannot change it.
- `protocol.rs:2376` → `release.rs:230-234`: returns `None` on too few or ragged columns.
- `packed.rs:719-726`, `742-747`: checks at 715 and 721.
- `packed.rs:1044`, `1057`: `b.len() == expected` at 1037.
- `packed.rs:1141`, `1187-1188`, `1243`, `1270`, `1341`: `take` at 1106–1114.
- `packed.rs:1468`: check at 1461. `packed.rs:1581`, `1596`: check at 1575. `packed.rs:1631-1638`: checks at 1623, 1631, and `opened` returns `None` on short input (1491).
- pqtr-core `merkle.rs:166-186` `Path::verify`, reached from `protocol.rs:414` and `pool.rs:115`: the index and sibling-count checks (167–168) come first, and `count = 0` short-circuits before `count - 1`.
- pqtr-core `sig.rs:33-38`, reached from `protocol.rs:456` and `bft.rs:60`: a wrong-length signature gives `false`.
- `bft.rs:433`: check at 430.
- `bft.rs:588-601`: `witness_shares[..degree()+1]` holds by 530 (≥ 2f+1) with `lib.rs:149-150` (`ell_s ≤ f/2 + 1`); indices are bounded by `release.rs:133`.
- `release.rs:176`, `190`, `219`: check at 173; output length and index sets come from `decode_columns`.
- `sharing.rs:124`, `156`: Berlekamp–Massey keeps `len ≤ i`. `sharing.rs:183`: guarded at 198 and 246.
- `release.rs:308-336` → `gs.rs`: the list-decoder loop is bounded by `MAX_MULTIPLICITY = 24` (`release.rs:288`) and 8 redraws. The recursion in `gs.rs:157` has depth `d + 1`, a `Params` value. [INFERRED]: bounds read from the code, cost not measured.
- Plan asserts at `protocol.rs:543`, `547` and `packed.rs:282` are re-evaluated on every attempt with an adversary-influenced exclusion set. They hold while exclusions per committee are ≤ f (`lib.rs:449-451`) for the widths `Params::with_widths` admits (`lib.rs:144-152`). [INFERRED]: checked by hand for n = 3f+1 to 3f+3, both `tau` cases; not machine-checked.

### C. Secret-dependent timing and secret hygiene (suspects for the owner)

The reports make no constant-time claim (searched all three). The code states the intent locally: `field.rs:47` ("Branchless … no `%` or `udiv`"), `ext.rs:8` ("All arithmetic and … inversion are constant-time"), `sharing.rs:78-79`, plus `subtle` and `Zeroizing` in `release.rs`, `bft.rs`, `beacon.rs`.

| # | Location | What | Secret involved | CT intent stated nearby? | Tag |
|---|---|---|---|---|---|
| C1 | `crates/pqtr-mpc/src/packed.rs:1160-1166` → `crates/pqtr-mpc/src/lib.rs:90-94` | Branch on `y == F(0)`, table lookup `ROOT_INV[y]`, branch on residuosity | `y = x²` of main rows, held only by the collector in packed mode. Dead slots are posted; `y` is public in unpacked mode (`protocol.rs:1219`). Owner to decide whether packed `y` needs protection | No | [READ] |
| C2 | `crates/pqtr-mpc/src/protocol.rs:787-796` `Tape::field` (callers include `packed.rs:1003`, `1054`; `protocol.rs:861`, `1060-1063`, `1094`) | Rejection loop on a secret SHAKE stream | Seed-derived tapes, dealt values, masks. Retry count depends only on rejected samples | Stated for `sharing::random` (`sharing.rs:78-79`), not here | [READ] |
| C3 | `crates/pqtr-mpc/src/release.rs:373` | `any(\|v\| v.0 > 2 && v.0 < Q - 2)`: short-circuit `any` and `&&` per coefficient | Coefficients of `s` and `e` of the decoded key | Yes: `ct_eq` at 349/352, `Zeroizing` at 207–214 | [READ] |
| C4 | `crates/pqtr-mpc/src/release.rs:230-283`, `308-344`; `sharing.rs:125`, `158`, `207`, `222`, `252`, `266`; `gs.rs:108`, `117`, `167-174` | Data-dependent branches, early returns and list sizes throughout decoding; `u128` multiply at `release.rs:118` | Vote shares and decoded `ŝ`, `r`. Votes are signed posts, so this matters only if a combiner decodes before votes are public | No | [READ] |
| C5 | `crates/pqtr-mpc/src/packed.rs:825-834` `PkState::erase` | `ga`, `gb`, `gz`, `mul_open`, `fp_blind` are dropped without `zeroize`; the ten neighbouring vectors are wiped | Weighted and folded shares of the bit candidates | Yes (same function) | [READ] |
| C6 | `crates/pqtr-mpc/src/release.rs:183`, `184-206`, `218` | Decoded `ŝ` lives in a plain `Vec<F>` and is cloned with `to_vec()` per candidate; the `z` temporary is not wiped. `r` (207), the clone at 208 and `dk` (214) are `Zeroizing` | Released secret key | Yes | [READ] |
| C7 | `crates/pqtr-mpc/src/protocol.rs:826` `Party.output`; `packed.rs:779-788` `Kept`; `protocol.rs:2269`, `2300`; `lib.rs:313-327`; `pool.rs:167-177`, `219`, `286` | Long-term shares in plain `Vec<F>` / `BTreeMap<Pid, Vec<F>>`, cloned and dropped unwiped. `Party`, `PkState`, `Kept` have no zeroize-on-drop. `Share` (`release.rs:57-60`) is `Zeroizing` | Stored shares of `ŝ` and `r` | Mixed | [READ] |
| C8 | `crates/pqtr-mpc/src/protocol.rs:1063-1070`, `1277-1289`, `1405`, `1412`, `1421`, `220`, `2213`; `packed.rs:991-994`, `1027-1083`, `1215` | Transient copies dropped unwiped: randomizers and dealt shares, `bits`/`se`, stream seeds, inbox body clones per round, leaf salts, the session seed on the stack | Everything `Party::erase` (989–1010) later wipes in its stored form | Yes (`erase`) | [READ] |
| C9 | `crates/pqtr-mpc/src/field.rs:15`, `ext.rs:25` (derived `PartialEq`); `protocol.rs:1023` (`self.seed != [0; 32]`) | Every `==` on `F`/`Ext` is the derived one. The `ConstantTimeEq`/`ConditionallySelectable` impls (`field.rs:22-33`, `ext.rs:36-54`) are called only from `Ext::is_zero`, which converts to `bool` and branches. 1023 compares the session seed in `footprint` | Field elements; seed | Impls exist, unused | [READ] |
| C10 | `crates/pqtr-mpc/src/release.rs:56` | `Share` derives `Debug`, which prints the share data | Stored share | n/a | [READ] |
| C11 | `crates/pqtr-mpc/src/bft.rs:74`, `107-121` | `from_seed` takes the seed by value and does not wipe it. `generate_deterministic` derives every signing seed from `epoch_tag`, which `BftHarness::new` (733–738) builds from public `chain_id` and `epoch` | Validator signing keys | Partly (`Zeroizing` at 75) | [READ]; whether the fips204 private key wipes on drop is [INFERRED], not opened |

Checked and not found:
- `%` or `/` with a secret operand: none in library code; every site listed by grep has index, size or posted-count operands.
- `Vec` lengths that depend on a secret: none. The announce post length depends on the dead-slot count, which is posted.
- Rejection sampling leaking more than the retry count: none.

### D. `unsafe`

| Item | Result | Tag |
|---|---|---|
| Crate root | `#![forbid(unsafe_code)]` at `crates/pqtr-mpc/src/lib.rs:40`, confirmed | [READ] |
| `unsafe` blocks, `unsafe fn`, `unsafe impl`, `#[allow(unsafe_code)]`, `extern` in `crates/pqtr-mpc/src/` and `examples/` | None. The only match is the word "unsafe" in a doc comment at `bft.rs:66` | [READ] for the 14 library files; [INFERRED] (grep only) for tests and `examples/mpc_bench.rs` |

---

## pqtr-c1

Read by me: all 15 library files in full; `sim.rs` only at `:555-600` and by grep.

**There is no wire decoder for protocol messages.** `NetMsg`, `Signed<T>`, `DealHeader`, `Envelope`, `Complaint`, `Answer`, `WCert`, `DecisionCert` and `PostedKey` reach a validator as Rust structs, so I treated their fields as untrusted. Byte decoders exist for four payloads: the envelope plaintext, the master public key, a posted identity key and the KEM ciphertext.

No library file calls into `sim.rs`; `sim` is a plain `pub mod` (`lib.rs:22`).

### A. Entry points

Byte decoders:

| # | Function | Input | On malformed input | Tag |
|---|---|---|---|---|
| A1 | `crates/pqtr-c1/src/pack.rs:31` `unpack_bits` | packed bytes | `Option`: `None` on bad width, `count * width` overflow (`checked_mul`, `:40`), wrong length (`:42`), value ≥ bound (`:57`), nonzero padding (`:65`). Allocation is sized after the exact-length check | [READ] |
| A2 | `crates/pqtr-c1/src/pack.rs:90` `unpack_centered` | width byte, then values | `Option`: `None` on empty input, width outside 2..=62, truncation, value outside ±q/2 | [READ] |
| A3 | `crates/pqtr-c1/src/dealing.rs:315` `decode_openings` | envelope plaintext after `body::open` (`:595`, `:732`) | `Option`; every read is `.get(..)?`; sibling count is one byte. `None` becomes `Received::Complain(Open)` (`:699`) | [READ] |
| A4 | `crates/pqtr-c1/src/ibe.rs:43` `MasterPubKey::from_bytes` | mpk bytes | `Option`: length first (`:44`), coefficients < q | [READ] |
| A5 | `crates/pqtr-c1/src/ibe.rs:140` `IdentityKey::from_posted_bytes`; `crates/pqtr-c1/src/release.rs:497` `PostedKey::verify` | `PostedKey.bytes` | `Result<_, C1Error::MalformedKey>` / `Option`; slices at `:143-144` use offsets the previous call proved in range | [READ] |
| A6 | `crates/pqtr-c1/src/ibe.rs:304` `unpack_kem`, `:325` `kem_decaps_raw`, `:388` `decrypt_with`, `:418` `decrypt` | `Ciphertext.kem_bytes`, `.body` | `Option` / `Result<Vec<u8>, C1Error>`: `MalformedKey`, `KeyEquation`, `KeyNorm`, `MalformedCiphertext`, `FoReencryptionMismatch`, `AeadOpenFailed` | [READ] |

Struct entry points:

| # | Function | Input | On malformed input | Tag |
|---|---|---|---|---|
| A7 | `crates/pqtr-c1/src/validator.rs:1139` `Validator::handle(&NetMsg)` | any consensus or release message | `Vec<Out>`; invalid messages are dropped silently | [READ] |
| A8 | `crates/pqtr-c1/src/msg.rs:139` `Signed::verify` | `signer`, `sig`, body | `bool`; `signer < roster.n()` is tested before indexing (`:146`) | [READ] |
| A9 | `crates/pqtr-c1/src/consensus.rs:396`, `:406` `Tendermint::on_proposal`, `on_vote` (`store_proposal` `:347`, `store_vote` `:371`) | proposal and vote fields | ignored on wrong domain, height, proposer, or `valid_round >= round`. Signatures are the caller's job (`validator.rs:1143`, `:1149`) | [READ] |
| A10 | `crates/pqtr-c1/src/consensus.rs:114` `DecisionCert::verify` | block, precommits | `bool`; `signer >= n` and repeats are skipped | [READ] |
| A11 | `crates/pqtr-c1/src/validator.rs:976`, `:1001`, `:811`, `:841` `on_pre`, `on_rel`, `accept_pre`, `accept_rel` | `Signed<PreMsg>`, `Signed<RelMsg>` | dropped on bad signer, repeat, wrong id/pool/record, polynomial length ≠ d, or bad signature. Early messages are verified before buffering (`:993`, `:1011`), one per signer, heights within 2 | [READ] |
| A12 | `crates/pqtr-c1/src/validator.rs:1018` `on_wcert`; `crates/pqtr-c1/src/release.rs:395` `WCert::verify` | certificate | `Option<Poly>`; adopted only if every member is on one polynomial | [READ] |
| A13 | `crates/pqtr-c1/src/validator.rs:1051` `on_key` | `PostedKey` | ignored unless A5 and `key_valid` pass | [READ] |
| A14 | `crates/pqtr-c1/src/release.rs:279` `certify`, `:319` `on_certified_polynomial`, `:362` `OffPolynomial::verify`, `:420` `combine` | signed share points | `Result<_, DecodeError>`, `Option<bool>`, `bool`, `Result<_, CombineError>`. `certify` skips out-of-range signers, repeats, wrong instance, wrong row length, values ≥ q and bad signatures (`:291-297`) | [READ] |
| A15 | `crates/pqtr-c1/src/shamir.rs:438` `decode_interleaved`, `:186` `interpolate_at_zero`, `:205` `interpolate_at_party` | parties, rows | `Result<Decoded, DecodeError>` / `Option`. `interpolate_at_party` does not compare row lengths; a short row is truncated by `zip` (`:229-233`) | [READ] |
| A16 | `crates/pqtr-c1/src/validator.rs:351`, `:362`, `:380` `deal_round2*` → `crates/pqtr-c1/src/dealing.rs:635`, `:652` `receive`, `receive_many` | header, optional envelope | `Received`: `HeaderInvalid`, `Complain(Missing)`, `Complain(Open)`, `Accepted` | [READ] |
| A17 | `crates/pqtr-c1/src/dealing.rs:535` `header_valid`, `:146` `Envelope::committed_under` | header and envelope fields | `bool`. Order: session, dealer = signer, membership, proof count, signature, then `v3s::verify_public` per block | [READ] |
| A18 | `crates/pqtr-c1/src/v3s.rs:474`, `:488`, `:504`, `:564` `verify_public`, `verify_opening`, `verify_share`, `verify_shares` | proof, opening | `Result<(), V3sError>`: `Malformed`, `NormBoundExceeded`, `InvalidMerkleOpening`, `ProjectionMismatch` | [READ] |
| A19 | `crates/pqtr-c1/src/validator.rs:395`, `:417`, `:430` `deal_round3`, `deal_round4`, `deal_settle` → `dealing.rs:794`, `:1026`, `:853`, `:753`, `:829` | complaints, answers | answers; `Option<Signed<Complaint>>`; `DealerVerdict`. Complainer index is bounded before use (`dealing.rs:809`, `:875`) | [READ] |
| A20 | `crates/pqtr-c1/src/validator.rs:510` `dkg_finish(vks)` | `Signed<VkMsg>` list | `Result<(), DecodeError>` via `certify` | [READ] |
| A21 | `crates/pqtr-c1/src/validator.rs:118` `Evidence::verify`; `dealing.rs:256` `DealingEvidence::verify` | evidence, including the `DealingSpec` it carries | `bool`; see B3 | [READ] |
| A22 | `crates/pqtr-c1/src/ibe.rs:154` `key_valid` | `IdentityKey` | `Result`; lengths and ranges are checked before any arithmetic (`:156-161`) | [READ] |

### B. Panics and resource exhaustion reachable from untrusted input

| # | Location | Untrusted value and input | Who can trigger | One-line fix | Tag |
|---|---|---|---|---|---|
| B1 | `crates/pqtr-c1/src/validator.rs:697-698` `make_rel`: `.expect("DKG finished")` on `self.mpk` and `self.sk` | Reached from `progress` (`:908`) once the height is decided, `w` is certified and the pool exists. `sk` stays `None` when `dkg_round4` returns `Err(MissingShare)` (`:479`) or `TooFewQualifiedDealers` (`:485`); the first happens when a qualified dealer's envelope did not reach this validator in time. `mpk` stays `None` when `dkg_finish` returns `Err` | A remote party can panic the process if the driver keeps the validator running after a DKG error. `sim.rs:574` stops the run in that case; I read no other driver. `combine` (`:943`) and `on_key` (`:1052`) handle the same `None` without panicking | Return `Err(PoolError::NoPool)` or a new variant when either is `None`, before `self.pools.remove` at `:683` | [READ] for the path; [INFERRED] for whether a driver continues |
| B2 | `crates/pqtr-c1/src/consensus.rs:387` (`store_vote`), `:365` (`store_proposal`): `self.rounds.entry(b.round).or_default()` | `round: u32` of a validly signed vote at the current height. One validator signs votes for as many distinct rounds as it likes; each creates a `RoundState` holding the vote. A proposer can do the same for the rounds it leads, each with a block payload of any size | A remote validator can exhaust memory; no panic. `run_rules` walks every stored round on every message (`:470`, `:496`). The map is cleared only at the next height (`:298`) | Accept votes and proposals only for rounds within a small window above `self.round` | [READ] |
| B3 | `crates/pqtr-c1/src/validator.rs:120` → `dealing.rs:263` → `v3s.rs:475`, `:463`; `dealing.rs:574` → `v3s.rs:536` → `pqtr-arith/src/zq62.rs:159`; `dealing.rs:318-319` | The `DealingSpec` travels inside `Evidence::Dealing(spec, _)`. Three inputs: (i) `rows = 1 << 63, degree = 1` and empty `v_coeffs`: `rows * (degree + 1)` panics in debug; in release it wraps to 0, the length check passes, and `proof.v_coeffs[..spec.rows]` panics. (ii) `degree = 1 << 40`: `Vec::with_capacity`. (iii) `dim * q_bits` overflow, debug only | Only a local caller can today: `NetMsg` has no evidence variant, and the validator builds evidence with its own spec (`validator.rs:453`). It becomes remote as soon as evidence is accepted from another party | Verify against `DealingSpec::dkg(setup)` / `DealingSpec::prep(setup, pool)` and require the carried spec to equal it | [READ] |
| B4 | `crates/pqtr-c1/src/release.rs:290-300` (`certify`), `crates/pqtr-c1/src/consensus.rs:122-137` (`DecisionCert::verify`) | list length. `seen[signer]` is set only after a signature verifies, so k entries naming one signer with bad signatures cost k ML-DSA verifications | A remote party, via `NetMsg::WCert` or `NetMsg::Decision`; CPU linear in message size; no panic | Refuse lists longer than `setup.n` before the loop | [READ] |
| B5 | `crates/pqtr-c1/src/validator.rs:403-411` `deal_round3` | one `Complaint` naming this dealer with kind `Missing`. The filter runs before any signature check, and `my_dealing` recomputes the whole dealing | A remote party; one recomputation per call; no panic | Verify the complaint signature before `my_dealing` | [READ] |

Only a local caller can reach these [READ]:
- `validator.rs:344` (`assert!` not a dealer) and `:474` (`.expect("DKG session ran")`, also on a second call).
- `params.rs:224`, `:232-233` (`Setup::new`, `outside_profile`).
- `shamir.rs:68`, `:99`, `:257`.
- `v3s.rs:366`, `:402-403`.
- `ring.rs:45`, `:53`, `:59-63`.
- `gauss.rs:58`, `:106`, `:236`, `:262`, `:375`.
- `ibe.rs:270`, `:278`, `:300`.
- `par.rs:47`, which re-raises a worker panic.
- `ibe.rs:325` `kem_decaps_raw` is `pub` and asserts key lengths through `ring.ntt`; `decrypt_with` runs `key_valid` first (`:398`).

Traced and guarded, not findings [READ]:
- `ring.rs:79`, `:87` (`assert_eq!` on polynomial length). Every remote polynomial is length-checked first: `validator.rs:824`, `:850-851`, `:992`, `:1009-1010`; `release.rs:295`, `:332`; `ibe.rs:158`. `unpack_bits` returns exactly `d` values. `w` comes from `certify` (`validator.rs:896`) or `WCert::verify` (`:1035`).
- `field.rs:36` (`a + b`) and `:63` (Barrett product) on operands ≥ q: debug panic, release wrong value. Remote values are range-checked before arithmetic: `release.rs:295`, `:333`; `v3s.rs:476`, `:641`; `pack.rs:57`; `ibe.rs:158`, `:320`.
- `on_certified_polynomial` does not re-check its `certificate` rows (`release.rs:341-344`). Both call sites pass validated ones: `validator.rs:832` (from `certify` at `:900`, or `WCert::verify` at `:1035`, which requires every member to agree) and `:859` (from `combine`).
- `v3s.rs:582` (`assert_eq!` on the point's degree) fires only for a committed share with an empty point. `committed_share` (`:654`) fails for a party outside the set; judges bound the complainer at `dealing.rs:875` and `:264-267`.
- `v3s.rs:463` `v_coeffs[..spec.rows]` follows the length check at `:475` for a local spec.
- `dealing.rs:607` `proofs[b]` follows `header_valid` (`:545`) at `:681`, `:862`, `:263`.
- `dealing.rs:690`, `:702`, `:731` `pair_in[dealer]`: `header.verify` gives `signer < roster.n()`.
- `dealing.rs:819` `envelopes[b.complainer]` and `:811`, `:883` `seen[..]` follow `:809`, `:875`.
- `shamir.rs:455` `rows[0]` follows `m_pts < k` at `:452`; `:463` `agree[..k]` follows `:460`; `:298` `.expect("trimmed divisor")`: the divisor is trimmed and nonzero (`:351`, `:359`).
- `validator.rs:883-884` `unwrap` follows `pres.len() >= agree_min` at `:875`; `:648` `share.unwrap()` follows `result?`.
- `consensus.rs:359` `proposer(..)` is evaluated only when `b.height == self.height`; `:496` `self.round + 1` needs f + 1 signers in round `u32::MAX` (`:503`).
- `consensus.rs:353`, `:379`: the future buffers are bounded (4n proposals, 8 votes per signer).

### C. Secret-dependent timing and wiping (suspects)

Stated intent:
- The report says "the samplers scan whole tables; nothing else was written or checked for constant time" (`docs/reports/pqtr-c1-v2.md:292`) and lists "zeroization of aggregates" as not changed (`:322`).
- The code claims more: `field.rs:1-4` ("No hardware `/` or `%` … on field elements"), `v3s.rs:13-14` ("Nothing here branches on a share, a coefficient or a secret"), `gauss.rs:14`.

| # | Location | What | CT intent stated? | Tag |
|---|---|---|---|---|
| C1 | `crates/pqtr-c1/src/validator.rs:491-493`, `:592-597` | `agg` (the summed long-term share, then the pool share) is copied into `SkShare` / `PoolShare`, which wipe on drop, and then freed unwiped | Yes, by neighbours; known per report `:322` | [READ] |
| C2 | `crates/pqtr-c1/src/dealing.rs:917`, `:921`, `:624`, `:362` | `DealingState.pending`, `.aggregate`, `Received::Accepted`, `Dealt.openings`: shares in plain `Vec<Vec<u64>>` with no `Drop` | Partly (`shamir.rs:128`, `:134`, `v3s.rs:447-448` wipe coefficients) | [READ] |
| C3 | `crates/pqtr-c1/src/dealing.rs:353`, `:595`, `:732`; `:352`, `:690`, `:731`, `:782` | Envelope plaintexts (encoded shares) and per-envelope session keys are plain `Vec<u8>` / `[u8; 32]`, not wiped | None in this file | [READ] |
| C4 | `crates/pqtr-c1/src/v3s.rs:315-321`, `:369`, `:436` | `V3sOpening` (a party's shares) derives `Debug` and `PartialEq` and has no wipe; the blinding vector `y` is not wiped after `deal`; the `Accumulator` holds unblinded `R x_k` (arith C1) | Yes (`:13-14`, `:447-448`) | [READ] |
| C5 | `crates/pqtr-c1/src/ring.rs:78-116`, used at `validator.rs:494`, `:652-655`, `:700`; `ibe.rs:449` | Every ring operation returns a fresh `Vec`. Intermediates of secret operands (`ntt(sk.s)`, `a * p1`, `a * s`) are dropped unwiped; `Poly` implements `Zeroize` but not zeroize-on-drop | Partly | [READ] |
| C6 | `crates/pqtr-c1/src/ibe.rs:208-214`, `:233-239` | `EncRandomness` (`r`, `e0`, `e1`, `e2`, `e'`) and `r_ntt` are not wiped; `seed`, `key`, `coins` are `Zeroizing` | Yes, by neighbours | [READ] |
| C7 | `crates/pqtr-c1/src/ibe.rs:402-404` | `(c.abs() > quarter_q) as u8` decides each seed bit with ordinary comparison, not `subtle`. At decryption the identity key is already public | Yes (`Zeroizing` seed at `:401`, `ct_eq` at `:410`) | [READ] |
| C8 | `crates/pqtr-c1/src/ibe.rs:380` | `div_euclid` / `rem_euclid` by `q` on values derived from the identity key, against the claim at `field.rs:3-4`. The key is public once posted | Yes (`field.rs:3-4`) | [READ] |
| C9 | `crates/pqtr-c1/src/field.rs:96-101`, `:157-166` | `inv` and `batch_inv` return early on zero, though `inv` is documented constant-time. Callers pass public values (`shamir.rs:177`, `:226`, `:272`, `:298`) | Yes (`:94`) | [READ] |
| C10 | `crates/pqtr-c1/src/shamir.rs:277`, `:304`, `:322`, `:506`, `:513` | The decoder skips work on zero coefficients and compares with `==`. Its inputs are broadcast values (ω, ζ, vk); it must not be given unreleased shares | None | [READ] |
| C11 | `crates/pqtr-c1/src/msg.rs:191-200`; `validator.rs:219`, `:175` | `ValidatorKeys.pair_out` / `pair_in`, the validator's dealing `seed` and `deal_seed` have no `Drop` | None | [READ] |
| C12 | `crates/pqtr-c1/src/release.rs:41`, `:57` | `PoolShare` and `PoolState` derive `Debug`, `Clone` and `PartialEq` over secret polynomials; `PoolShare` does wipe on drop (`:48-54`) | Yes | [READ] |
| C13 | `crates/pqtr-c1/src/gauss.rs:94-102`, used at `shamir.rs:115` | Rejection sampling for secret sharing coefficients. Rejection probability is about 2⁻⁴⁴ for `P_R4096` and reveals only that a candidate was rejected | n/a | [READ] |

Checked and fine:
- `NarrowCdt::sample` scans the whole table (`gauss.rs:338-341`).
- `ModCtx` arithmetic is branch-free on values (`field.rs:14-20`, `:40-50`, `:80-92`, `:105-149`).
- The FO re-encryption check uses `ct_eq` (`ibe.rs:410`).
- `pack_centered` picks its width from the values but is used only for posted keys (`ibe.rs:134-136`).

For the owner, not timing:
- The non-test library exports helpers meant for the harness or the adversary: `receive_without_share_check` (`dealing.rs:716`), `deal_round2_with(.., check = false)` (`validator.rs:362`), `decrypt_with(.., fo_check = false)` (`ibe.rs:388`), `encrypt_with_foreign_coins` (`ibe.rs:257`), `deal_cheating` (`dealing.rs:432`, `v3s.rs:391`), `Dealt::recommit` (`dealing.rs:368`), `extract_with_trapdoor` (`ibe.rs:433`).
- `trusted_setup` gives every validator a closure that holds the master seed and re-derives other validators' signing keys on demand (`msg.rs:227-229`); it is documented as a stand-in (`msg.rs:202-205`).

### D. `unsafe`

| Item | Result | Tag |
|---|---|---|
| Crate root | `crates/pqtr-c1/src/lib.rs:7` `#![forbid(unsafe_code)]` | [READ] |
| `unsafe`, `#[allow(unsafe_code)]`, `extern` | none. The only match for `unsafe` under `crates/pqtr-c1/src` is a string in `tests/audit_v2.rs:716` | [READ] for the library; [INFERRED] (grep) for tests and examples |

---

## pqtr-tske

Read by a subagent. I re-read the following and they hold:
- B1: `roundkey.rs:262-300`, `ring.rs:160-190`, `bft.rs:100-170`, `:338-347`, `:795-850`, `roundkey.rs:520-545`.
- B2 and B3: `bft.rs:802-812`, `:1098-1106`.
- B8: `validator.rs:552-563`.
- The `ETA_Y` note: `params.rs:30`, `field.rs:205-206`, `validator.rs:146`, `:158`.

For B1 I also traced `pack_bits` by hand: bit 31 of the last limb is never written, for any buffered-bit count 0–7. Nothing was executed. The subagent's report follows.

**The finding that matters most is not a panic: anyone can frame an honest validator for a double vote in release builds.** `Layer::encode` packs correction limbs at 20 bits before anything range-checks them, so two different layers share one digest and one signature. Details are in B1.

**Shape of the crate.** It has exactly one byte decoder, `release::decode_vote_shares`. Every other message is a typed Rust struct passed in memory, so for those the untrusted input is the struct fields. No library file calls into `sim.rs`: its only users are the `#[cfg(test)]` modules and `crates/pqtr-bench/src/bin/pqtr-prof.rs:338`. `sim` is a plain `pub mod` (`lib.rs:31`), so its `assert!`/`expect` (`sim.rs:99,141,176`) ship in the library, reachable only by a local harness.

**Constant-time intent.** The crate states none. The report says "No constant-time review. Dealer secrets and received shares are zeroised on drop; nothing else was checked" (`docs/reports/pqtr-tske.md:830`). There is no `subtle` dependency; secret comparisons use derived `==`.

All paths below are `crates/pqtr-tske/src/<file>:<line>` unless prefixed `pqtr-core/`.

### A. Entry points

| Function | Untrusted input | On malformed input | Tag |
|---|---|---|---|
| `release.rs:116` `decode_vote_shares(&[u8])` | AEAD-opened layer payload (called at `bft.rs:351`, `bft.rs:468`) | `Option`: `None` on truncation or trailing bytes. Count and depth are `u8`, so allocation is at most 255 entries. Limbs may be ≥ Q here; `verify_share` rejects them at `release.rs:217`. | [READ] |
| `dkg.rs:414` `Board::post(setup, Post)` | every DKG board post | `bool`: false if `from >= n`, duplicate (seat, phase), over `Body::bounded` (`dkg.rs:245`), or bad signature. It has no phase-window check; the harness does that at `sim.rs:153`. | [READ] |
| `dkg.rs:1113`–`1657` `Public::after_deal`, `after_answer`, `after_share_commit`, `after_fingerprint`, `after_fp_complain`, `after_reveal`, `after_hint`, `after_hint_complain`, `after_hint_reveal` | post bodies read off the board | Malformed posts become `Fault`, `absent` or `rebuild` entries. Verdicts return `Result<Step, Stall>`. | [READ] |
| `validator.rs:552` `Validator::receive(from, Opening)` | private opening from a dealer | `()`: dropped if `o.dealer != from`, `o.to != seat`, not a dealer, or 4 already held. No shape or size check until `settle_inbox` (`validator.rs:569`). | [READ] |
| `validator.rs:586`–`835` `complain`, `answer`, `share_commit`, `fingerprint`, `fp_complain`, `reveal`, `hint`, `hint_complain`, `hint_reveal`, `settle` | `&Public` / `&Board` | `Option<Post>` | [READ] |
| `release.rs:184` `verify_release`, `release.rs:205` `verify_share` | `SignedRelease`, share, salt, path | `Result<(), ReleaseError>` (Shape, Signature, NoCommitment, Share) | [READ] |
| `release.rs:241` `combine` | `&[SignedRelease]` | `Result<_, CombineError>`; invalid releases are skipped. | [READ] |
| `release.rs:260` `interpolate` | map of seat to share, assumed verified | `Result`, but panics on seat ≥ n (see local-only list). | [READ] |
| `release.rs:349` `generation_beacon` | slot index, key | `Option` | [READ] |
| `kem.rs:97` `decrypt` | `Ciphertext` from a sender | `Result<_, DecError>`; range checks at `kem.rs:106`, then `pqtr-core/body.rs:35` `open` returns `Result`. | [READ] |
| `roundkey.rs:469` `seed_ok`, `:483` `seeds`, `:499` `open`, `:579` `open_inner` | `SeedOpening`, `Layer` | `bool` / `Result<_, LayerError>`; shape check at `roundkey.rs:530-539`. | [READ] |
| `roundkey.rs:635` `RoundBook::receive(holder, grant)` | pads from another seat | `()`: dropped unless `holder < n`, length equals `count`, all limbs < Q. | [READ] |
| `bft.rs:795` `Node::handle(&Msg)` → `absorb` (`bft.rs:802`) | Proposal, Vote, Decided, Release | Invalid ones are dropped silently. Anything with a height above the node's is queued unverified (B2). | [READ] |
| `bft.rs:159` `Vote::verify`, `:217` `Proposal::verify`, `:249` `Cert::verify`, `:262` `Cert::decides` | signed consensus objects | `bool` | [READ] |
| `bft.rs:338` `Evidence::verify` | transferable evidence | `Option<Seat>` | [READ] |
| `bft.rs:439` `open_cert` | block and cert; votes are not signature-checked here (caller's job, done at `bft.rs:847`) | `CertOpening`; bad layers are skipped. | [READ] |
| `params.rs:185-298` `Setup::new`, `with_privacy`, `with_masks`; `roundkey.rs:86` `RoundSetup::new` | public configuration | `Result<_, SetupError>` / `Option` | [READ] |
| `pqtr-core/merkle.rs:166` `Path::verify`, `pqtr-core/sig.rs:33` `VerifyKey::verify`, `pqtr-core/lib.rs:50` `take` | paths, signatures, bytes | `bool` / `Option`. `count == 0` short-circuits at `merkle.rs:167` before `count - 1`. | [READ] to the `fips204` / `chacha20poly1305` boundary, [INFERRED] inside those crates |

### B. Panics, exhaustion and work amplification reachable from another party

| # | Where | Untrusted value and concrete input | Effect | One-line fix | Tag |
|---|---|---|---|---|---|
| B1 | `roundkey.rs:290` (`Layer::encode`) → `ring.rs:172-173,181-183` (`pack_bits` at 20 bits). Reached from `bft.rs:120` (`Vote::digest`) ← `bft.rs:159` (`Vote::verify`) ← `bft.rs:825` (`Msg::Vote`) and `bft.rs:256` ← `bft.rs:847` (`Msg::Decided`). | `Layer.corrections` limbs; only checked `< Q` later at `roundkey.rs:532-536`. Input: a vote at the node's height with `corrections[0][0] = 1 << 20` and any signature bytes. | **Debug builds:** the `debug_assert!` at `ring.rs:172` fires before the signature is checked, so a remote party with no key can panic the process. **Release builds** (`Cargo.toml:10-12` sets no debug-assertions): no panic, but bits above 20 are OR-ed into the next limb or dropped after the last, so distinct layers share a digest. Take an honest precommit `V` and flip bit 31 of the last limb of the last correction to get `V'`. `V'` verifies under the honest signature and `V'.layer != V.layer`, so `Evidence::DoubleVote(V, V').verify` (`bft.rs:340-347`) returns the honest seat. Every node that receives `V'` also records that evidence itself (`bft.rs:832-840`). This contradicts `bft.rs:285-286` ("it never returns an honest one"). | Write limbs with `pack_bits(.., 32, ..)` and lengths as `u32` in `Layer::encode`, as `dkg::Body::encode` does (`dkg.rs:293-296`). | [READ], not executed |
| B2 | `bft.rs:809-812` (`absorb`) | `height` of any message. Input: unlimited `Msg::Vote { height: self.height + 1, layer: <large>, sig: garbage }`. | Each is cloned into `self.future` with no signature check and no bound. A remote party with no key can exhaust memory. Every later `decide` re-absorbs and re-clones all still-future messages (`bft.rs:1103-1105` → `:811`). | Check seat and signature, and cap per seat and height, before queuing. | [READ] |
| B3 | `bft.rs:1103-1105` (`decide` → `absorb` → `bft.rs:849` `decide`) | Delivery order of `Msg::Decided`. Input: valid decisions for heights h+k … h+1 delivered in descending order to a node at h, then the decision for h. | Recursion depth k. Certificates must verify, so the heights are real; the order is the network's. Large k overflows the stack. | Drain `future` in a loop in `handle`, not inside `decide`. | [READ] for the recursion, [INFERRED] for the depth that overflows (frame size not measured) |
| B4 | `bft.rs:826-841` | Votes from one authenticated seat. Input: seat signs k votes for one round with k block hashes, or uses k rounds (`bft.rs:828`). | Every distinct vote is stored (`:840`). Each beyond the first pushes a `DoubleVote` holding two clones (`:837-838`). Dedup is a linear scan comparing whole layers (`:832-834`). A remote validator can exhaust memory. | Keep at most two votes per (seat, kind, round) and one evidence per seat; bound round lookahead. | [READ] |
| B5 | `bft.rs:816-822` | `Proposal.round`, `Block.carried`. Seat s is proposer of every round ≡ s − height mod n (`bft.rs:53-55`), so it can sign about 2^32/n proposals, each with a `carried` list of any length (`bft.rs:66`). | All are stored in `proposals` and `blocks`. `progress` rehashes every stored block each iteration (`bft.rs:994-996`). A remote validator can exhaust memory and CPU. | Accept proposals only within a small round window; bound `carried.len()`. | [READ] |
| B6 | `bft.rs:856-887` (`on_release`), `bft.rs:1073-1091` (`decide`), `bft.rs:764-771` (`enter_round`) | Signed releases. Input: one seat signs k releases differing in `block`, `cert` or `salt`. | (i) Each is stored on signature alone (`:860`; the share is not verified first). `releases` and `decided` are never pruned (inserts only at `:626`, `:860`, `:1060`, `:1093`). (ii) Per release, two `Evidence` values are built for every decided height ≤ the slot's round, each cloning block and whole cert (`:869-881`). `Evidence::verify` runs `cert.decides` (n signature checks, `bft.rs:249-258`) before the cheap height test (`bft.rs:375-376`, `:387-389`). (iii) The same pair is built and verified for every stored release at every decision. (iv) Every stored release goes through `verify_release` at every fresh proposal. Honest traffic pays the same cost, growing with chain length. | Test `block.height == slot.round` and `block.carried.contains(..)` before `cert.decides`; key releases by (pool, slot, seat). | [READ] |
| B7 | `bft.rs:767` `self.height - 1` | Needs `first_height == 0` (`bft.rs:544`, local; tests use 1 at `tests_bft.rs:100`) and one stored release. Input: a seat sends a signed `Msg::Release` for any slot of a held pool; the node later proposes at height 0 with no valid value. | `u64` underflow: panic in debug builds, wraps to `u64::MAX` in release (harmless). A remote validator can panic the process only under that configuration and only in debug. | `self.height.checked_sub(1)` | [READ] |
| B8 | `validator.rs:552-563` | `Opening.shares`, `salts`, `paths` lengths. Input: a dealer sends 4 openings (`INBOX_PER_DEALER`, `:414`) of any size. | Held until the Deal phase closes: dealers × 4 × sender-chosen size. `Opening::bounded` (`dkg.rs:231`) is applied only to board posts. `held.contains(&o)` (`:560`) is a full compare. | `if !opening_shape_ok(&self.setup, &o) { return; }` in `receive` (it needs only the setup). | [READ] |

**Only a local caller can reach these** [READ]:
- `release.rs:274` → `shamir.rs:66` `points[s]`: `interpolate` is `pub` and trusts its keys. Library callers pass verified seats (`release.rs:250-252`, `bft.rs:479-480`).
- `release.rs:227-229`, `release.rs:281`, `pool.rs:76`: `PoolPublic::new` (`pool.rs:60`) accepts a `Public` that never reached `Step::Done`, and the first `verify_share` then indexes empty vectors.
- `bft.rs:45`, `bft.rs:54`: `Chain::f` and `proposer` on an empty roster (`n - 1`, `% 0`); `Chain` has `pub` fields and no constructor.
- `bft.rs:54` via `bft.rs:219`: `height + round` overflows in the `pub` `Proposal::verify`. The node path is guarded by `bft.rs:816`.
- `bft.rs:1143-1164`: the `Net` driver's `assert!` and indexing.
- `validator.rs:195,200`: `opening_for(to)` with `to >= n`. The library call at `validator.rs:609` passes `p.from`, which is `< n` by `dkg.rs:416`.
- `kem.rs:81,92`: `expect` on AEAD length and OS randomness, sender side.
- `release.rs:103,109`: `len as u8` when encoding the node's own vote shares; more than 255 shares for one block would make its own payload undecodable.
- `field.rs:83`: assert in `root_of_unity`, guarded by `params.rs:230` and `roundkey.rs:94`.
- `bft.rs:904`: `round + 1` needs round `u32::MAX`, which needs more than f seats there (`bft.rs:929`).

**Checked and guarded, not findings** [READ]:
- Every `Opening` use in `dkg.rs` runs `opening_shape_ok` (`dkg.rs:859-867`) first: `dkg.rs:1149`, `:1171`, `:1299`, `:1367`, `:1438`, `:1610`, and `validator.rs:573`.
- `self.dealers[&x]` at `dkg.rs:1298`, `:1359`, `:1431`, `:1609` is preceded by membership (`:1316`, the qualified loop, active/named sets, `:1603`).
- `self.v[i]`, `self.hs[&i]`, `self.ts[&i]` at `dkg.rs:1465`, `:1516`, `:1531`, `:1543` are filled for every qualified or active dealer, or the function returned `Err` first.
- `w[0]` and `wt[0]` follow the length checks at `dkg.rs:909` and `:1567`.
- `field::add` and `sub` (`field.rs:12,18`) need operands below Q. Every untrusted `u32` is range-checked first: `dkg.rs:855`, `:864`, `:909-918`, `:1567-1570`, `release.rs:192`, `:217`, `kem.rs:106`, `roundkey.rs:532-536`, `:639`. `Layer::encode` in B1 is the one place a 20-bit pack precedes its check.
- `roundkey.rs:550,552` indexing follows the length checks at `:530-531` and the `m >= n` skip at `:546`.
- `LagrangeCache` (`roundkey.rs:562-564`) lives for one certificate (`bft.rs:463`) and holds at most one entry per layer. A voter chooses which of its tags verify, so f corrupt voters force f Lagrange computations of about 2t² multiplications each (`shamir.rs:65-80`): bounded by the setup, but f times the honest cost.

### C. Secret-dependent timing and wiping (suspects for the owner)

| # | Where | What | Stated intent | Tag |
|---|---|---|---|---|
| C1 | `field.rs:13,18,23,50` (`add`, `sub`, `neg`, `center`) | `if` on the value. Used on dealer coefficients and shares (`shamir.rs:56-57` via `validator.rs:131`), key-share sums (`validator.rs:800-803`), sealing-key shares (`roundkey.rs:550,568,703`), sender coins (`ring.rs:30-32`, `kem.rs:58`). | None. | [READ] |
| C2 | `field.rs:28,59,117`; `validator.rs:228,233,375,383`; `roundkey.rs:693`; `kem.rs:38`; `ring.rs:151` | `%` or `/` by the constant Q on a secret operand. `kem.rs:38` (`compress`) divides a message-dependent value, the KyberSlash shape. `rem_euclid` at `field.rs:59` also tests the sign. Whether a divide instruction is emitted depends on the optimisation level. | None. | [READ] for the sites, [INFERRED] for codegen (no assembly inspected) |
| C3 | `field.rs:147-155,160-176` (`fq`, `fq_vec`) | Rejection sampling on secret streams: sharing coefficients (`validator.rs:130`), masks (`validator.rs:151`), pads (`roundkey.rs:187`). The loop count is the number of rejected 20-bit candidates (about 30%), which are independent of the accepted values. | None. | [READ] |
| C4 | `validator.rs:504,509` | `seed != [0; 32]` and `salt_key != [0; 32]` in `holdings()`: early-exit compare of a secret. | None; diagnostic function. | [READ] |
| C5 | `validator.rs:560`; `dkg.rs:892,946-952,1591` (called at `validator.rs:592,736,778`) | Derived `==` on `Opening` and on `Fp` values computed from the receiver's own shares. Both sides of the first are known to the sending dealer. For the others a mismatch publishes that opening anyway. | None. | [READ] |
| C6 | `kem.rs:114,119` | Branch on decoded message bits, and the re-encryption check by `!=`. Inputs are public only because `decrypt` runs with a released key (`kem.rs:3`). It becomes a real leak if `decrypt` is ever given an unreleased key. | The comment at `kem.rs:3` is the only guard. | [READ] |
| C7 | `validator.rs:451-472` | `Validator` has no `Drop` (the only impls are `dkg.rs:82`, `validator.rs:87`, `:399`, `roundkey.rs:324`, `:597`). `seed`, `salt_key` and `rows` are wiped only by `erase` (`:815-831`). A non-dealer never clears `seed` earlier: `commit` returns at `:520-522` before `:528`. | Yes: neighbours `Dealing`, `Opening`, `KeyShare` wipe on drop. | [READ] |
| C8 | `release.rs:142-150`, `release.rs:102-114`, `bft.rs:715-734` | `vote_share` clones the key share into `VoteShare` (no `Drop`, derives `Debug` at `release.rs:92`). `layer_for` then drops that `Vec<VoteShare>` and its plaintext encoding unwiped. | `bft.rs:968-972` says no bare share leaves at precommit. | [READ] |
| C9 | `roundkey.rs:676-681,685-694,198-199` | In `RoundBook::layer`, the local `pads` (every share of the node's own sealing key), the `at()` accumulators, and `packed` inside `tag` are not wiped. | Yes: `secret` and `key` (`:709-713`) and `packed` in `sealing_key` (`:223`) are. | [READ] |
| C10 | `roundkey.rs:179,215,337,357`; `kem.rs:47,78` | `Xof` seeded with a secret and dropped without `burn()`. `field.rs:178-185` says the reader keeps used bytes; only `validator.rs:526` burns. | Yes, at that one site. | [READ] |
| C11 | `validator.rs:399-403,687-688`; `validator.rs:74,830` | `KeyShare::drop` wipes `s` but not `salt`; `mu` and `salt` stack copies in `share_commit`. Trees are freed by `clear()` / `= None`, not wiped, though `validator.rs:66-67` says the trees "go too". | Partly. | [READ] |
| C12 | `kem.rs:46-61,77-93` | `m`, `key`, `r`, `e1`, `e2`, `entropy` are not wiped on the sender side. | None in `kem.rs`. | [READ] |
| C13 | `dkg.rs:120`, `release.rs:92` | `#[derive(Debug)]` on `Opening` and `VoteShare` prints shares. | None. | [READ] |

Checked and not secret-dependent [READ]:
- `field.rs:33-39` `pow`: the exponent Q−2 is public and the bases are public Lagrange denominators.
- `validator.rs:224`: the weight is public.
- `validator.rs:674,800` and `dkg.rs:680,1530`: the signs are public.
- `dkg.rs:603-620`: indices come from the public matrix.
- `roundkey.rs:552`: the tag key derives from the seed carried in the same layer (`:543`).
- No table is indexed by a secret and no `Vec` length depends on one.

### D. `unsafe`

| Item | Location | Tag |
|---|---|---|
| Crate root | `lib.rs:19` `#![forbid(unsafe_code)]`, confirmed | [READ] |
| `unsafe` blocks, `unsafe fn`, `unsafe impl`, `#[allow(unsafe_code)]`, `extern` in pqtr-tske | None; grep over `crates/pqtr-tske/` for `unsafe` and `extern "` matches only `lib.rs:19`. No `build.rs`. | [READ] |

### Other things the owner should know

- **`ETA_Y` breaks `cbd`'s precondition.** `params.rs:30` sets `ETA_Y = 4418`; `field.rs:205-206` requires a multiple of 4 by `debug_assert!`. Debug builds panic in every honest `Dealing::generate` (`validator.rs:146,158`). Release builds read 4418/4 = 1104 bytes split 552/552, i.e. a centered binomial with parameter 4416 (variance 2208), while `EV2` (`params.rs:31-33`) is computed with 4418/2 = 2209. [READ]
- **Length truncations in `Layer::encode`.** `roundkey.rs:283,289,291` write list lengths as `u8`/`u16` with no bound before signing or verifying. A voter can sign one digest for two layers of its own choosing. Framing an honest voter this way needs a 32-bit length coincidence, unlike B1. [READ]
- **Phase closure is a caller obligation.** `Board::post` admits a post of any phase at any time. `Public::after_*` reads the board as it is when called, so a post admitted after its phase's seed was derived is still read later. [READ]

---

## pqtr-sched

Read by a subagent. I re-read the following and they hold:
- B1, B2: `tickets.rs:394-482`, `:518-532`, `:812-845`.
- B4: `policy.rs:168-206`.
- C1: `master.rs:418-447`.
- Decoder spot checks: `envelope.rs:487-522`, `linear.rs:334-342`, `:592-614`, `opening.rs:36-63`.

The subagent's report follows.

I found no panic that another party's bytes or struct fields can reach in `crates/pqtr-sched`. The findings are four resource/recursion rows (B1–B4) and a list of zeroization and timing suspects (C).

Convention: the first reference in a row gives the full path; a bare `:NNN` after it is the same file.

Roles, from the module docs and `crates/pqtr-sched/README.md:214-219, 622-645`:
- **Secret:** the `Master` GGM nodes, unreleased slot/ticket seeds and their ML-KEM keys, the Aggregate tag's key pair and one-time sum key, the message key K with its shares and coins at seal time, the recipient seed, mixer keys, and linear masks, coefficients, pads and per-order shares.
- **Public once posted:** `Release`, `TicketRelease`, `KeyOpening`, `SumRelease`, all evidence types, ciphertexts and orders.
- **Trusted input:** `Commitment` and `RowRecord` (registry-pinned), `Decision` (made only by `Resolver`), founding records, `Class`.

### A. Entry points

Every `decode` reads through `pqtr_core::take` (`crates/pqtr-core/src/lib.rs:50`, `split_first_chunk`, `None` on truncation) and rejects trailing bytes with `.filter(|_| data.is_empty())`. Counted lists are collected as `Option<Vec<_>>` from a fallible iterator, so no allocation is sized by a count before the bytes are present. That rests on std's shunt adapter reporting a zero lower size hint, which I did not re-read.

| # | Function | Input from another party | On malformed input | Tag |
|---|---|---|---|---|
| A1 | `Tag::decode` / `Tag::read` `crates/pqtr-sched/src/tag.rs:91`, `:85`; `Kind::from_u8` `:31`; `Slot::decode` `crates/pqtr-core/src/lib.rs:70` | 41 bytes | `Err(InvalidEncoding)` / `None` | [READ] |
| A2 | `LeafOpening::decode`, `PublishedKey::decode`, `Release::decode`, `Equivocation::decode`, `DuplicateSlot::decode`, `FraudProof::decode` `crates/pqtr-sched/src/schedule.rs:177`, `:272`, `:317`, `:349`, `:379`, `:396`; helpers `read_head` `:233`, `read_path` `:239` | opening bytes; path depth byte | `Err(InvalidEncoding)`; depth above 32 refused at `:242` before reading siblings | [READ] |
| A3 | `LeafOpening::verify`, `PublishedKey::verify`, `Release::verify`, `Equivocation::verify`, `DuplicateSlot::verify`, `FraudProof::verify` `crates/pqtr-sched/src/schedule.rs:145`, `:279`, `:290`, `:334`, `:364`, `:400` | member, tag, hashes, `Path{index, siblings}`, 1184-byte key, 64-byte seed | `Err(WrongMember / WrongSlot / WrongRoot / InvalidKey / NotEquivocation / NotDuplicate / NotFraud)`. `Path::verify` (`crates/pqtr-core/src/merkle.rs:166`) returns `false` for index ≥ count, count 0, or wrong sibling count | [READ] |
| A4 | `OneTimeSignature::decode` / `read` `crates/pqtr-sched/src/ots.rs:177`, `:163`; `holder_for` `:141`; `verify` `:151` | 608 bytes | `Err(InvalidEncoding)`; `None` / `false` if digit sum ≠ 3060 or holder differs. Work is fixed at ≤ 3,060 chain steps | [READ] |
| A5 | `KeyOpening` (no decoder; struct with fixed arrays) `check_at` `crates/pqtr-sched/src/opening.rs:40`, `pair_at` `:51` | member, tag, 2400-byte decapsulation key | `Err(WrongSlot / WrongMember / InvalidKey)`; all slicing is at constant offsets of a `[u8; 2400]` | [READ] |
| A6 | `Roster::new`, `Roster::ticketed`, `Roster::build` `crates/pqtr-sched/src/policy.rs:39`, `:51`, `:62`; `Roster::ticketed_row` `crates/pqtr-sched/src/rows.rs:442` | list of key openings | `Err` from each opening's `verify`; `Err(InvalidAccess)` for 0 or more than 65,535 members or a repeated member id | [READ] |
| A7 | `Access::new`, `threshold`, `ticket_threshold` `crates/pqtr-sched/src/envelope.rs:242`, `:289`, `:315`; `Compiled::new` / `add` `crates/pqtr-sched/src/policy.rs:173`, `:187` | `Formula` struct (no decoder in the crate), rosters | `Err(InvalidAccess)` for 0 or more than 255 rosters, roster or position out of range, k outside 1..=children, more than 65,535 children, depth ≥ 32, more than 65,536 leaves, repeated key. See B4 | [READ] |
| A8 | `sealed_to`, `sealed_under`, `read_names` `crates/pqtr-sched/src/envelope.rs:144`, `:154`, `:125` | ciphertext header | `Err(InvalidEncoding)`; roster count is one nonzero byte | [READ] |
| A9 | `Access::decrypt`, `decrypt_as`, `check` → `open` → `admit`, `unwrap` `crates/pqtr-sched/src/envelope.rs:435`, `:453`, `:478`, `:487`, `:585`, `:415` | ciphertext bytes; list of `Disclosure`s | `Err(InvalidEncoding)` for short or bad-mode ciphertext (`:499`, `:509-518`); `WrongSlot / WrongPolicy / WrongContext` on header mismatch; bad releases are skipped, then first failure or `InsufficientReleases`; `Inconsistent` at `:566`; `KeyCommitment / BodyAuthentication` from `crates/pqtr-core/src/body.rs:35`; `RecipientOnly` | [READ] |
| A10 | `open_branch` `crates/pqtr-sched/src/envelope.rs:676` | decrypted frame (flag, length, payload) | `Err(InvalidEncoding)` for empty or short frame, unknown flag, or length beyond payload | [READ] |
| A11 | `Disclosure for Release` `crates/pqtr-sched/src/envelope.rs:87-108`; `Disclosure for TicketRelease` `crates/pqtr-sched/src/tickets.rs:602-625` | release struct | `Err(WrongSlot / WrongRoot / KeyMismatch / NotIncluded)` | [READ] |
| A12 | `Ticket::read`, `Ticket::new`, `valid` `crates/pqtr-sched/src/tickets.rs:79`, `:59`, `:64` | 46 bytes; bits and index | `None` / `Err(InvalidAccess)` when bits > 20, index ≥ 2^bits, or kind is Aggregate | [READ] |
| A13 | `cover` `crates/pqtr-sched/src/tickets.rs:113` | bits, included ticket list | `Err(InvalidAccess)` for bits > 20 or an index out of range | [READ] |
| A14 | `PublishedTicketKey::decode`, `verify`, `leaf` `crates/pqtr-sched/src/tickets.rs:338`, `:300`, `:282` | ticket, key, `bits` path hashes, slot path | `Err(InvalidEncoding / WrongSlot / WrongRoot / InvalidKey)`; `single_root` `:189` refuses path length ≠ bits | [READ] |
| A15 | `TicketRelease::decode` / `read` `crates/pqtr-sched/src/tickets.rs:589`, `:561` | u32 cover count, u32 proof count | `Err(InvalidEncoding)`; counts drive fallible reads, no pre-allocation; a non-canonical cover is refused (`canonical` `:397`) | [READ] |
| A16 | `TicketRelease::verify`, `verify_exact`, `leaf`, `opening`, `tickets`, `seed`, `covers` `crates/pqtr-sched/src/tickets.rs:491`, `:501`, `:473`, `:522`, `:436`, `:448`, `:430` | cover nodes (depth, index, node), proof, bits | `Err(WrongMember / WrongSlot / InvalidEncoding / WrongRoot / WrongTickets / NotIncluded)`, `None`, or an empty Vec. See B1, B2 | [READ] |
| A17 | `TicketOpening::decode` / `verify`, `TicketEquivocation::decode` / `verify`, `ExcludedTicket::decode` / `verify`, `TicketFraud::decode` / `verify` / `new` `crates/pqtr-sched/src/tickets.rs:695`, `:664`, `:770`, `:754`, `:802`, `:791`, `:859`, `:827`, `:819` | evidence bytes | `Err(InvalidEncoding / WrongRoot / NotEquivocation / NotExcluded / NotFraud / …)` | [READ] |
| A18 | `TicketColumn::decode`, `verify` `crates/pqtr-sched/src/rows.rs:121`, `:88` | bits, 2^bits hashes, slot path | `Err(InvalidEncoding)` for bits > 20 (checked at `:127` before the shift) or wrong hash count (`:92`); `Err(WrongSlot / WrongRoot)` | [READ] |
| A19 | `RowRecord::decode` `crates/pqtr-sched/src/rows.rs:182` | u16 member count, members | `Err(InvalidEncoding)` unless `valid()` `:161` (bits ≤ 20, nonempty, ascending) | [READ] |
| A20 | `TicketRows::derive`, `open`, `entry` `crates/pqtr-sched/src/rows.rs:216`, `:273`, `:293` | columns from members; requester's ticket, positions, keys | `Err(InvalidAccess / WrongSlot / WrongMember / KeyMismatch)`; unsorted or out-of-range positions give `Err(InvalidAccess)` at `:287` | [READ] |
| A21 | `RowOpening::decode`, `verify` `crates/pqtr-sched/src/rows.rs:399`, `:350` | u16 members, u16 k, positions, keys, u16 hash count | `Err(InvalidEncoding)` for k = 0, k > members, unsorted positions, or last position ≥ members; `Err(WrongSlot / WrongMember / WrongRoot / InvalidKey)` | [READ] |
| A22 | `RowEntry::verify`, `RowFraud::decode`, `RowFraud::verify` `crates/pqtr-sched/src/rows.rs:481`, `:565`, `:526` | position, hashes, paths | `Err(WrongMember / WrongSlot / WrongRoot / NotFraud / InvalidEncoding)`; inner depth > 16 refused at `:572` | [READ] |
| A23 | `Reservation::decode` `crates/pqtr-sched/src/reservation.rs:85`; `Receipt::decode` `:365`; `DoubleAssignment::decode` `:481` (via `Excerpt::read` `:428`); `Cell::decode` `:557` | u32 grant count, u16 ack count, depth byte, trailing ciphertext | `Err(InvalidEncoding)`. `Cell::decode` takes all remaining bytes as the ciphertext, with no cap | [READ] |
| A24 | `Receipt::verify`, `Excerpt::verify`, `DoubleAssignment::verify`, `verify_acks` `crates/pqtr-sched/src/reservation.rs:327`, `:395`, `:454`, `:285` | grants, acks (signer index, signature bytes), path, count | `Err(InvalidAccess)` for an invalid ticket or empty grants; `Frozen`; `BadSignature` for unsorted or duplicate signers, signer index out of range (`.get` at `:293`), wrong signature length (`crates/pqtr-core/src/sig.rs:34` returns `false`), or bad path; `NotDoubleAssignment` | [READ] |
| A25 | `Cell::verify` `crates/pqtr-sched/src/reservation.rs:527` | reservation, one-time signature, ciphertext header | `Err(BadSignature / WrongSlot / InvalidEncoding)` | [READ] |
| A26 | `Acknowledger::ack` `crates/pqtr-sched/src/reservation.rs:242` | grant list from the chain | `Err(Frozen / InvalidAccess / TicketTaken)`; an empty list gives `Err(InvalidAccess)` at `:200` before signing | [READ] |
| A27 | `Resolver::found`, `found_ticketed`, `found_aggregate` `crates/pqtr-sched/src/lanes.rs:433`, `:309`, `:231` | `Resolution` struct (no decoder), bits, `Admission` | `Err(InvalidAccess)` if `valid()` `:72` fails (so `failure()` `:81` cannot underflow) or bits > 20; `Err(WrongLane / WrongSlot)` | [READ] |
| A28 | `Resolver::submit` `crates/pqtr-sched/src/lanes.rs:468` | evidence bytes | passed unparsed to the integrator's `Evidence::outcome`; `Err(RejectedEvidence / WrongLane)` | [READ] |
| A29 | `Resolver::submit_batch`, `verify_wrong_batch` `crates/pqtr-sched/src/lanes.rs:269`, `:293` | order bytes; `SumRelease` | see A33, A34 | [READ] |
| A30 | `Resolver::request`, `acknowledge`, `admit_cell`, `verify_excluded`, `next_free`, `holder` `crates/pqtr-sched/src/lanes.rs:353`, `:369`, `:390`, `:407`, `:382`, `:396`; `TicketBook::at`, `request`, `acknowledge`, `admit` `crates/pqtr-sched/src/reservation.rs:595`, `:606`, `:635`, `:672` | reservation, receipt, cell, evidence | `Err(WrongLane / WrongSlot / Frozen / TicketTaken / BadSignature / Unacknowledged / Unfunded / InvalidAccess)`; an empty receipt gives `Err(InvalidAccess)` at `lanes.rs:371`. `next_free` and `holder` do not compare the tag's chain or epoch with the resolver's and return this resolver's lane data | [READ] |
| A31 | `Class::unpad`, `check`, `open` `crates/pqtr-sched/src/mint.rs:77`, `:96`, `:107` | ciphertext; decrypted frame | `Err(InvalidEncoding)` for wrong total length, length field beyond the frame, or nonzero fill | [READ] |
| A32 | `PadMint::open`, `Mixer::peel`, `Cascade::open`, `KeyList::mint` `crates/pqtr-sched/src/mint.rs:171`, `:212`, `:277`, `:384`; `Spend::decode`, `listed` `:346`, `:327`; `KeyList::post`, `charge` `:424`, `:446` | hidden values of any length; spend bytes | items that are too short or do not open are dropped silently; `Err(InvalidAccess / InvalidEncoding / NotListed / BadSignature / KeySpent / Unfunded)` | [READ] |
| A33 | `LinearPolicy::batch` → `digests` `crates/pqtr-sched/src/linear.rs:631`, `:595` | orders as raw `&[u8]` | `Err(InvalidEncoding)` unless the length is exactly `order_len()` and the prefix matches (`:601`), and every word of y and of each padded share is below p (`:608`, `:611`); `Err(RepeatedCiphertext)` | [READ] |
| A34 | `LinearPolicy::verify_sum`, `verify_equivocation`, `combine` `crates/pqtr-sched/src/linear.rs:485`, `:507`, `:659`; `Master::release_sum` `:709` | `SumRelease` / `SumEquivocation` structs (no decoder in the crate); orders | `Err(WrongMember)`; `WrongPolicy` for wrong tag, wrong sum length (`:492`) or wrong batch; `InvalidEncoding` for a word ≥ p; `BadSignature`; `DuplicateRelease`; `InsufficientReleases`; `Inconsistent`; `WrongBatch`; `KeyMismatch`. See B3 | [READ] |
| A35 | `Master::import` `crates/pqtr-sched/src/master.rs:464` | the member's own persisted state | `Err(InvalidEncoding)` for empty input, length not a multiple of 67, bits > 264, or nonzero bits past the prefix. Disjointness of nodes is not checked; I found no panic from overlapping nodes | [READ] |
| A36 | `Master::ticket_release`, `resolve_tickets`, `resolve`, `release` `crates/pqtr-sched/src/master.rs:290`, `:348`, `:375`, `:267` | `Decision` (resolver-made) or caller's `included` list | `Err(WrongSlot / InvalidAccess / Punctured / WrongRoot / NotReleasable)` | [READ] |

Modules with no byte decoder: `lanes.rs`, `policy.rs`, `sharing.rs`, `opening.rs`, `linear.rs` (orders are raw bytes with a fixed-length check), and `master.rs` apart from `import`. For those I treated struct fields as the untrusted input.

#### What the crate hands libcrux-ml-kem

| Call | Type handed over | Tag |
|---|---|---|
| `validate_public_key` at `crates/pqtr-sched/src/schedule.rs:281`, `crates/pqtr-sched/src/tickets.rs:305`, `crates/pqtr-sched/src/rows.rs:369`, `crates/pqtr-sched/src/envelope.rs:377`, `crates/pqtr-sched/src/mint.rs:257` | `[u8; 1184]` from `take`, or a struct field of that type | [READ] |
| `encapsulate` at `crates/pqtr-sched/src/envelope.rs:352`, `:381`; `crates/pqtr-sched/src/linear.rs:580`; `crates/pqtr-sched/src/mint.rs:267` | a key that passed `validate_public_key` in a roster constructor, or at `envelope.rs:377` / `mint.rs:257` | [READ] |
| `generate_key_pair` on another party's seed at `crates/pqtr-sched/src/schedule.rs:402`, `crates/pqtr-sched/src/tickets.rs:835`, `crates/pqtr-sched/src/envelope.rs:63` | `[u8; 64]` by value | [READ] |
| `MlKem768Ciphertext::try_from(&[u8])` at `crates/pqtr-sched/src/envelope.rs:423`, `:465`; `crates/pqtr-sched/src/linear.rs:648` | 1088-byte subslice cut after an exact length check (`envelope.rs:516`, `:509-519`; `linear.rs:601`); failure mapped to `InvalidEncoding` | [READ] |
| `(*ct).into()` at `crates/pqtr-sched/src/mint.rs:220` | `&[u8; 1088]` from `split_first_chunk` | [READ] |
| `decapsulate` with a `KeyOpening` key, `crates/pqtr-sched/src/opening.rs:58-61` then `crates/pqtr-sched/src/envelope.rs:424` | `[u8; 2400]` from the publisher. The crate checks only that bytes 2336..2368 equal SHA3-256 of bytes 1152..2336 (`opening.rs:55`) and that the public part equals the policy key (`envelope.rs:605`). The secret part is unchecked (stated at `opening.rs:10-14`), and libcrux's `validate_private_key` is not called. I did not read libcrux's `decapsulate` for arbitrary secret-key bytes | [INFERRED] |

### B. Panics and resource exhaustion reachable from untrusted input

No `unwrap`, `expect`, index, slice, `split_at`, `copy_from_slice`, division, or length arithmetic is reachable with a value another party controls. What remains is bounded work and one local recursion.

| # | Where | Untrusted value | Input that reaches it | Who can trigger | One-line fix | Tag |
|---|---|---|---|---|---|---|
| B1 | `crates/pqtr-sched/src/tickets.rs:436-445` `TicketRelease::tickets` | cover length, and the release's own `bits` | A decoded canonical release with `bits = 20` and every other ticket covered: 2^19 nodes, about 19 MB. `.filter(\|_\| self.canonical())` at `:439` reruns the O(cover) `canonical()` once per node, about 2^38 loop steps | A remote party can stall a caller of `tickets()` for minutes; no panic. Bounded by `MAX_TICKET_BITS` (`:44`) | Call `canonical()` once before the iterator | [READ] |
| B2 | `crates/pqtr-sched/src/tickets.rs:458-469` `seed_leaves`, via `leaf()` `:473`, `opening()` `:522`, `TicketFraud::new` `:819` | the release's own `bits` | A release of about 150 bytes with `bits = 20` and one cover node at depth 0 makes these derive 2^20 seeds: roughly 4 million hash calls and on the order of 100 MB transient | A remote party can cost a caller that runs `leaf()` or `opening()` before `verify()`; no panic. `verify()` checks `self.bits != bits` against the lane's space at `:493` first, and `verify_exact` goes through it | In `opening()` and `leaf()`, take the lane's `bits` as a parameter, or document that `verify` must come first | [READ] |
| B3 | `crates/pqtr-sched/src/linear.rs:216-233` `error_positions` and `:173` `solve`, from `decode` `:274`, from `combine` `:659` | number of verified sums m | One roster member signs a wrong sum for the right batch while m − t ≥ 2. `fit` fails at `:304`, and Berlekamp–Welch builds an m × (2e + t) matrix of u64, then eliminates in O(m·(2e+t)²) | One roster member can trigger it; no panic. Bounded by roster size (≤ 65,535, `crates/pqtr-sched/src/policy.rs:68`), since sums must be signed by distinct members (`linear.rs:669-675`). About 8 MB at m = 1,000; about 34 GB at m = 65,535 | Cap the roster size in `LinearPolicy::new`, or solve the scalar system without materialising the matrix | [READ] |
| B4 | `crates/pqtr-sched/src/policy.rs:176` `Compiled::new` | `Formula` nesting depth | A `Formula` nested about 10^5 deep. The derived recursive `clone()` at `:176` runs before `add` enforces `MAX_DEPTH` at `:202` | Only a local caller can, since the crate has no `Formula` decoder; an integrator that decodes a sender's formula must cap depth itself. Stack overflow, not run | Compile from `&Formula` and wrap a bare `Member` root without cloning, so `:202` is the first thing depth meets | [READ] code path; [INFERRED] overflow |

#### Candidates traced and cleared (not findings)

| Line | Construct | Guard | Tag |
|---|---|---|---|
| `crates/pqtr-sched/src/linear.rs:340` | `words`: `chunks(4)` then `try_into().unwrap()` | every caller slices 4·ticks bytes of an order whose exact length was checked at `:601` (`:608`, `:611`, `:650`, `:690`); `keep_below_p` gets `4 * n` bytes from `:360` | [READ] |
| `crates/pqtr-sched/src/linear.rs:537` | `order[at..at + len].split_at(KEM)` | `:601` exact length; `member_sum` `:638` runs only on orders `digests` accepted (`:728` then `:736`) | [READ] |
| `crates/pqtr-sched/src/linear.rs:286-296`, `:319` | `pts[..t]`, `q.1[i]`, `p.1[i]`, `lambda[8*i..]` | m ≥ t ≥ 1 at `:280`; every sum has length `ticks` at `:492`; after dropping ≤ e points, m − e ≥ t | [READ] |
| `crates/pqtr-sched/src/linear.rs:235`, `:250-252` | `z.split_at(e + t)`, `quot[k]`, `rem[k + i]` | columns = 2e + t with m ≥ 1; k = d − e ≤ t − 1; k + i ≤ d | [READ] |
| `crates/pqtr-sched/src/linear.rs:100-108` | `a + b`, `a + P - b`, `a * b` on u64 | operands are below 2^32: wire words are u32 and checked below p at `:495`, `:608`, `:611`; the rest are outputs of `reduce` | [READ] |
| `crates/pqtr-sched/src/linear.rs:499`, `:733` | `self.signers[j]`, `members[j]` | j from `.position` on the same roster; `signers` built from the same list at `:458` | [READ] |
| `crates/pqtr-sched/src/envelope.rs:502-521`, `:557-559`, `:566`, `:574-575` | ciphertext slicing | length checks at `:499` and `:516`; `wraps()` ≤ 65,536, so `start + WRAP * wraps` cannot overflow | [READ] |
| `crates/pqtr-sched/src/envelope.rs:423`, `:426` | `wrap[..KEM]`, `copy_from_slice(&wrap[KEM..])` | caller passes exactly `WRAP` bytes at `:559` | [READ] |
| `crates/pqtr-sched/src/envelope.rs:558` | `keys[&leaves[l]]` | `plan.leaves` holds only leaves with `have[l]` true, built from `keys` at `:541` | [READ] |
| `crates/pqtr-sched/src/envelope.rs:593-594` | `self.rosters[ro].members[p]` | `(ro, p)` comes from `by_member`, built locally at `:261-264` | [READ] |
| `crates/pqtr-sched/src/tickets.rs:404-410`, `:426`, `:441-442`, `:451-452`, `:461-463` | shifts and `self.bits - n.depth` | `canonical()` (`:398`, `:404`) is called at `:474`, `:523`, `:439`; `node_over` guards at `:421`, `:426` | [READ] |
| `crates/pqtr-sched/src/tickets.rs:193`, `:477`, `:528` | `1 << bits` as the Merkle leaf count | bits ≤ 20 via `Ticket::valid` (`:64`) or `canonical` (`:398`) | [READ] |
| `crates/pqtr-sched/src/tickets.rs:96` | `index << (32 - depth)` in `position` | only caller outside tests is `crates/pqtr-sched/src/master.rs:310`, with spans from `cover()` (depth ≤ 20) | [READ] |
| `crates/pqtr-sched/src/rows.rs:415` | `positions[positions.len() - 1]` | k ≥ 1 at `:405` | [READ] |
| `crates/pqtr-sched/src/rows.rs:413` | `(0..k).collect()` sized by untrusted k | at most 65,535 u16 values (128 KB) | [READ] |
| `crates/pqtr-sched/src/rows.rs:454` | `record.members[usize::from(*p)]` | `opening.verify` at `:448` already resolved every position with `.get` at `:358` | [READ] |
| `crates/pqtr-sched/src/rows.rs:256`, `:278`, `:288`, `:304-306` | `Tree::new(..).unwrap()`, `column[j]`, `path(..).unwrap()` | `RowRecord::valid` `:161` (nonempty); every column has 2^bits hashes (`:92` via `:232`); `check` `:263` gives j < 2^bits; position bounded by `.get` at `:298` | [READ] |
| `crates/pqtr-sched/src/reservation.rs:650` | `.expect("checked above")` | the same keys were looked up at `:643-646` with no removal in between | [READ] |
| `crates/pqtr-sched/src/reservation.rs:110` | `2 * threshold` | `threshold > m` is tested first; m ≤ 65,535 | [READ] |
| `crates/pqtr-sched/src/reservation.rs:216` → `crates/pqtr-core/src/sig.rs:27` | `.expect("context of at most 255 bytes")` | the context is the constant `ACK` (19 bytes); fips204 0.4.6 `src/lib.rs:274` shows the only `ensure!` on this path is the context length (grep only) | [INFERRED] |
| `crates/pqtr-sched/src/mint.rs:83`, `:86` | `rest[len..]`, `rest[..len]` | `len > rest.len()` is tested first at `:83` | [READ] |
| `crates/pqtr-sched/src/mint.rs:433`, `:448`, `:454` | `self.spent[at]` | `at` from `binary_search` of `keys`; `spent` has the same length (`:403`) | [READ] |
| `crates/pqtr-sched/src/master.rs:471`, `:476` | `try_into().unwrap()`, `copy_from_slice` in `import` | length is a multiple of 67 at `:465`, so every chunk is exactly 67 bytes | [READ] |
| `crates/pqtr-sched/src/master.rs:77-79`, `:62` | `truncate`, `bit` indexing | bits ≤ 264 at `:472`; `covering` and `node` filter on `n.bits` (`:152`, `:168`) | [READ] |
| `crates/pqtr-sched/src/master.rs:281`, `:328`, `:330` | `path(..).unwrap()`, `multiproof(..).unwrap()` | index from `Epoch::index`; `sorted` is ascending, distinct, in range (`cover()` at `:300`) and nonempty (`:301`) | [READ] |
| `crates/pqtr-sched/src/schedule.rs:106`, `:114`, `:126` | `self.entries[index]`, `path(index).unwrap()` | index from `binary_search` over `tags`; `entries` is built one per tag at `crates/pqtr-sched/src/master.rs:206-247` | [READ] |
| `crates/pqtr-sched/src/lanes.rs:81` | `self.outcomes - 1` | `valid()` at `:445` requires outcomes ≥ 1 before a lane exists | [READ] |
| `crates/pqtr-core/src/merkle.rs:92-143` `fold` | indexing and `i + 1` | empty, unsorted or out-of-range leaves refused at `:98-101`; `i + 1` is evaluated only for even i | [READ] |
| `crates/pqtr-sched/src/ots.rs:111` | `.expect("a salt with the fixed digit sum")` | signer-side search over the signer's own public seed and message | [READ] |
| `crates/pqtr-sched/src/sharing.rs:102`, `crates/pqtr-sched/src/policy.rs:235`, `:251-256`, `:301` | `points.get(..t)`, `gate.k - 1`, `ok[h]`, `have[l]`, `shares[l]` | k ≥ 1 from `policy.rs:202`; `have` and `shares` are built with `leaves.len()` entries at `crates/pqtr-sched/src/envelope.rs:541`, `:555` | [READ] |

Debug versus release: I found no arithmetic on an untrusted length or count that can overflow in either profile. `Class::padded` (`crates/pqtr-sched/src/mint.rs:63`, `4 + self.payload as usize`) can overflow only on a 32-bit target and only from the chain's own `Class`.

Encode-side lossy casts on local data, which give a wrong encoding rather than a panic: `crates/pqtr-sched/src/reservation.rs:419` (`siblings.len() as u8`), `:265`, `:357`; `crates/pqtr-sched/src/tickets.rs:548`, `:554`. `encode_opening` (`crates/pqtr-sched/src/schedule.rs:217`) returns `Err` for the same case. `Excerpt::read` (`reservation.rs:433`) accepts depth up to 255, where `read_path` caps at 32.

### C. Secret-dependent timing and zeroization suspects

How comparisons are done:
- **Constant-time:** the only use of `subtle` is the body key-commitment check in `crates/pqtr-core/src/body.rs:39-41` (`ct_eq`), reached from `crates/pqtr-sched/src/envelope.rs:449`, `:472` and `crates/pqtr-sched/src/mint.rs:221`.
- **Not followed:** the AEAD tag comparison (inside `chacha20poly1305`) and ML-KEM implicit rejection (inside libcrux).
- **Plain `==` / `!=`:** every other comparison in pqtr-sched, on arrays and slices. There is no hand-written MAC, tag or share-versus-commitment comparison. One-time-signature checks compare a recomputed 32-byte holder with a public one (`crates/pqtr-sched/src/ots.rs:152`).
- **No secret operands:** every `%` and `/` in non-test code works on a public size, depth or path position (`crates/pqtr-sched/src/master.rs:62-79`, `:431`, `:468`; `crates/pqtr-sched/src/tickets.rs:132`, `:136`; `crates/pqtr-sched/src/linear.rs:307`). There is no table lookup indexed by a secret.

| # | Where | What | Stated constant-time intent | Tag |
|---|---|---|---|---|
| C1 | `crates/pqtr-sched/src/master.rs:422-445` `puncture_prefix` | `self.nodes.drain(..)` moves each `Node` out of the Vec's buffer. The Zeroizing drop then wipes the moved copy, not the bytes left in the old buffer, which is freed at `:445` unwiped. That includes the punctured ancestor and every node inside the punctured subtree. Residue is language semantics, not measured. One-line fix: zeroize in place (`iter_mut` or `retain_mut`) before removing | Yes: module doc `:3-6` ("holds no node from which a seed under that prefix can be derived"), comment `:442-443`, `README.md:642` | [READ] code; [INFERRED] residue |
| C2 | `crates/pqtr-sched/src/master.rs:307-322` `ticket_release` | If a later `self.node(&at, to)?` fails, the `CoverNode`s already collected (GGM nodes not yet published) are dropped unwiped. `CoverNode` is `Copy + Debug` with a plain `[u8; 32]` (`crates/pqtr-sched/src/tickets.rs:368-373`). The verify-failure path does wipe them (`master.rs:335`) | Yes, by the neighbouring wipe at `:335` | [READ] |
| C3 | `crates/pqtr-sched/src/master.rs:273` `release` | `keccak(seed) != *seed_hash` with `!=`: one operand is the hash of a seed that stays unreleased when the check fails (a master that is not this epoch's) | None | [READ] |
| C4 | `crates/pqtr-sched/src/master.rs:398` `key_pair` | `signer.holder() != *holder` with `!=`: a hash commitment of the secret one-time sum key against the public leaf field | None | [READ] |
| C5 | `crates/pqtr-sched/src/linear.rs:563-569` `seal` | `uniform(..).to_vec()` copies the secret Shamir coefficients out of `Zeroizing` into a plain `Vec<Vec<u64>>` that is not wiped on drop. The mask `r` (`:562`) and `shares` (`:572`) are wiped. `x64` (`:570`), a widened copy of the trader's vector, is also plain | Yes, by neighbours | [READ] |
| C6 | `crates/pqtr-sched/src/linear.rs:346-368` `keep_below_p` / `uniform` | Rejection sampling on secret-keyed SHAKE output: `if v < F32::P` with a conditional `push` per word, and a retry loop whose count and buffer size depend on how many words were rejected (5 in 2^32 per word). Used for a member's pads (`:549-553`, on every order in `member_sum` `:651`), the trader's mask (`:562`) and coefficients (`:567`). It shows which candidate words were rejected, not the kept values | The scheme specifies rejection (`:343-345`, `README.md:510`); no constant-time claim | [READ] |
| C7 | `crates/pqtr-sched/src/envelope.rs:425-428`, `:555-562` `open` | Unwrapped shares of K are plain `[u8; 32]` in a `Vec<Option<Word>>`. `*s = None` at `:562` does not overwrite the bytes, and the `?` exits at `:559` and `:561` skip even that. `ss` (`:424`) and `key` (`:561`) are Zeroizing. At open time the shares follow from the public releases and the ciphertext | Yes, by neighbours | [READ] |
| C8 | `crates/pqtr-sched/src/envelope.rs:566` | The recomputed wraps (a function of K) are compared to the ciphertext with `!=`; the first differing byte is visible in timing. K follows from the same public releases | None; `README.md:641` says authentication results are observable | [READ] |
| C9 | `crates/pqtr-sched/src/envelope.rs:688-697` `open_branch`; `:661-665` `seal_branches` | Opener: `match flag` and `payload[..len].to_vec()` on the decrypted frame, so present versus absent and the length show in timing and allocation. Sender: `if let Some(p)` copies only for real payloads, so which branches are dummies shows in sender-side timing | Length-hiding is stated (`:617-622`), and `framed` is Zeroizing (`:660`, `:687`); no timing claim | [READ] |
| C10 | `crates/pqtr-sched/src/mint.rs:83` `Class::unpad` | Early-exit `any(\|&b\| b != 0)` and a length test on the decrypted frame; the caller holds it in Zeroizing (`:115`). Reached only for public-mode ciphertexts (`crates/pqtr-sched/src/envelope.rs:442`) | Zeroizing at `:70`, `:115`; no timing claim | [READ] |
| C11 | `crates/pqtr-sched/src/ots.rs:51-53` `walk`, used at `:103`, `:122` | The fold accumulator and return value are plain `[u8; 24]`. Starting from the secret chain value, intermediate chain values below the signed digit sit unwiped on the stack; `seed` (`:75`) and `secret()` (`:90`) are Zeroizing. Loop bounds (`d[i]`, the salt search at `:109-111`) depend only on the public seed and message | Yes, by neighbours; `README.md:644` disclaims compiler temporaries | [READ] |
| C12 | By-value copies of Zeroizing seeds and coins into libcrux: `crates/pqtr-sched/src/master.rs:242`, `:401`; `crates/pqtr-sched/src/tickets.rs:219`; `crates/pqtr-sched/src/envelope.rs:63`, `:352`, `:381`, `:464`; `crates/pqtr-sched/src/linear.rs:580`; `crates/pqtr-sched/src/mint.rs:198`, `:267`; `crates/pqtr-sched/src/opening.rs:59` | `*seed` / `*coins` pass a `[u8; 64]` or `[u8; 32]` by value; the callee's copy is not wiped | `README.md:642-645`: libcrux owns key cleanup; temporaries have no guarantee | [READ] |
| C13 | `crates/pqtr-sched/src/mint.rs:159-162`, `:167`, `:175` `PadMint` | Pads (the mint's link between purchase and key) are kept in a plain `BTreeMap<Hash, Hash>` and not wiped on `remove` or drop | None; the type is marked STUB at `:154` | [READ] |
| C14 | `crates/pqtr-sched/src/master.rs:276-282` `release` | `Release.seed` is a plain `[u8; 64]` in a `Clone + Debug + PartialEq` struct (`crates/pqtr-sched/src/schedule.rs:60-67`), secret until the operator posts it | `README.md:643`: released seeds belong to the caller | [READ] |

Read and found consistent with the stated intent:
- **GF(2^16) sharing** (`crates/pqtr-sched/src/sharing.rs:17-30`, `:61-91`, `:93-125`): masks only, `inverse` on public coordinates, all secret buffers Zeroizing.
- **Linear field** (`crates/pqtr-sched/src/linear.rs:91-97`): `F32::reduce` is branch-free with no division; `inv` (`:109`) branches on the public exponent and is called only on public denominators or released sums.
- **Policy** (`crates/pqtr-sched/src/policy.rs:226-309`): secrets Zeroizing, branches on formula shape only.
- **GGM** (`crates/pqtr-sched/src/master.rs:95-98`): `child` branches on a public path bit after computing both children.
- **Erasure by drop:** `drop(pair)` (`crates/pqtr-sched/src/linear.rs:737`) and `self.pair.take()` (`crates/pqtr-sched/src/mint.rs:213`) do erase, because libcrux-ml-kem 0.0.13 `src/types.rs:144-149` zeroizes `MlKemPrivateKey` on drop.
- **Not checked:** whether the ML-DSA key in `Acknowledger` (`crates/pqtr-sched/src/reservation.rs:225`) is wiped on drop. fips204 derives `ZeroizeOnDrop` on several types; I did not match them to `PrivateKey`.

### D. Unsafe

| Item | Result | Tag |
|---|---|---|
| Crate root attribute | `#![forbid(unsafe_code)]` at `crates/pqtr-sched/src/lib.rs:4`, confirmed | [READ] |
| `unsafe` blocks, `unsafe fn`, `unsafe impl`, `#[allow(unsafe_code)]`, `extern` in `crates/pqtr-sched/src/` | none; the only match for `unsafe` or `extern "` in `src/`, test modules included, is `lib.rs:4` | [READ] |
| `tests/`, `benches/`, `examples/` | none by grep (separate crates, not covered by the `forbid`) | [INFERRED] grep only |

---

## What was not read (workspace crates)

Nothing was compiled or run anywhere in this pass. Step counts, memory sizes and overflow behaviour are from reading.

**pqtr-core** (me)
- All five source files were read in full.
- Dependencies: fips204 only at `src/lib.rs:364-380` plus a grep for `Zeroize`; libcrux-sha3 only at `src/neon.rs:70-100` plus a grep of `avx2.rs` for `Drop`; sha3 by grep of `state.rs`; chacha20poly1305 not opened.
- Unverified as a result: that fips204 `verify` and `try_from_bytes`, and chacha20poly1305 `decrypt`, never panic on malformed input of the right length.

**pqtr-arith** (me)
- Read in full: `lib.rs`, `zq32.rs:1-445`, `zq62.rs:1-391`, `ternary.rs:1-251`, `simd/mod.rs:1-346`.
- `simd/avx2.rs`: read `:1-30`, `:200-242`, `:296-342`, `:400-440` and a grep listing of every `unsafe` and `fn` line. Not read: the helper functions, `ntt62_inverse`, `zq62_mul_add_lazy`, `zq62_dot_fixed`, `add_mod_u64`, and all 32-bit kernels (`:462-950`).
- `simd/neon.rs`: read `:1-16`, `:88-100`, `:203-330` and the grep listing. Not read: `:17-87`, `:100-202`, `:330-434` (`fft32_layers` body, `zq32_lanes`, `zq32_dot_fixed`).
- Not read: the test modules (`zq32.rs:447+`, `zq62.rs:392+`, `ternary.rs:252+`, `simd/mod.rs:347+`), and pqtr-bench, the only consumer of `zq32` and the NEON kernels.
- Not checked: memory safety of the kernels I did not read, and constant-time behaviour of any kernel.

**pqtr-c1** (me)
- Read in full: `lib.rs`, `field.rs`, `pack.rs`, `par.rs`, `params.rs`, `msg.rs`, `ring.rs`, `gauss.rs`, `shamir.rs`, `v3s.rs`, `dealing.rs`, `ibe.rs`, `release.rs`, `consensus.rs`, `validator.rs`.
- Not read: `sim.rs` except `:555-600` and grep hits; `src/tests/*`; `examples/c1v2_bench.rs` except one grep hit; `scripts/`; `docs/c1/v2/*`.
- `docs/reports/pqtr-c1-v2.md`: lines 286-296 and 316-324 plus a keyword grep only.
- Unverified: whether any driver other than `sim.rs` keeps a validator running after a DKG error (c1 B1).

**pqtr-mpc** (subagent)
- **Skipped per brief:** `tests.rs`, `tests_audit.rs`, `tests_packed.rs`, `examples/mpc_bench.rs` (grep for `unsafe` only), `research/`.
- **Seen but not audited:** the test modules at `ext.rs:304-351`, `gs.rs:206-265`, `field.rs:108-141`, `ring.rs:134-167`, and the `cfg(test)` function `packed.rs:503-521`.
- **pqtr-core:** `shake_lanes.rs` not opened. `merkle.rs` read to line 200; the rest is tests. `fold`, `multiproof`, `multiproof_root`, `multiproof_path` were read but are on no `pqtr-mpc` path. `lib.rs`, `sig.rs`, `body.rs` read in full.
- **External crates, none opened:** fips204 (`verify`, `try_sign_with_seed`, key zeroization), libcrux-ml-kem (`validate_public_key`, `validate_private_key`, `encapsulate`, `decapsulate`), libcrux-sha3, sha3, chacha20poly1305, subtle, zeroize, getrandom. Panic-freedom and timing inside them are assumed.
- **Read once, not re-derived:** the layout arithmetic of `Packed::new` (`packed.rs:271-432`) beyond its asserts; the index bounds inside `gs::list_decode` (`gs.rs:52-154`), checked by reading only.
- **Not measured:** the cost of list decoding at high multiplicity, and the costs in B1–B3.
- **Reports:** `pqtr-mpc-fix.md` lines 1–60; `pqtr-mpc-pk.md` §1.1, §2.5 and keyword hits; `pqtr-mpc-improve.md` headings and keyword hits only.
- **Caveat:** each file was read once while other lanes were editing.

**pqtr-tske** (subagent)
- `tests.rs`, `tests_audit.rs`, `tests_bft.rs`, `tests_dkg.rs`, `tests_measure.rs`, `tests_release.rs`, `tests_roundkey.rs`: skipped per the brief. I grepped them only for `Node::new`, `DoubleVote` and `sim::`.
- `sim.rs`: read lines 84–274 for call order; lines 1–83 seen only as a grep of signatures.
- `field.rs:222-237`: an inline `#[test]`, skipped.
- `docs/reports/pqtr-tske.md`: read lines 1–140 and 820–854 plus grep hits for constant-time, zeroize and malformed; lines 141–819 not read.
- `docs/reports/pqtr-roundkey.md`: not read beyond one grep hit. The secret and adversary model for `roundkey.rs` is taken from that file's own module comment.
- `pqtr-core/shake_lanes.rs`: only lines 1–60 and 186–222. The other pqtr-core files were read in full.
- Dependencies `fips204`, `chacha20poly1305`, `sha3`, `subtle`, `zeroize`, `getrandom`: not opened. This covers behaviour of `verify` and `decrypt` on malformed input past the length checks, and whether `SigningKey` wipes on drop.
- `crates/pqtr-tske/research/*.py` and `crates/pqtr-bench`: not read.
- Library files read in full: `dkg.rs` 1–1672, `bft.rs` 1–1205, `validator.rs` 1–863, `roundkey.rs` 1–721, `release.rs`, `params.rs` (346 lines), `field.rs`, `ring.rs`, `kem.rs`, `shamir.rs`, `pool.rs`, `lib.rs`, `sig.rs`.
- `roundkey.rs` grew from 676 to 721 lines and `params.rs` from 343 to 346 while the pass ran; the chunks read were consistent at their boundaries.

**pqtr-sched** (subagent)
- **Test code:** every `#[cfg(test)]` module in `crates/pqtr-sched/src/` (`envelope.rs:700-1048`, `linear.rs:751-1493`, `master.rs:508-644`, `mint.rs:460-924`, `opening.rs:65-168`, `ots.rs:184-237`, `policy.rs:312-458`, `rows.rs:602-728`, `tickets.rs:866-1098`). The `sharing.rs` tests were displayed but not audited.
- **Other directories:** `crates/pqtr-sched/tests/`, `benches/`, `examples/` (grep for `unsafe` only), `research/`, `proptest-regressions/`.
- **pqtr-core:** `shake_lanes.rs:260-320` (tests). Lines 1–259 were read; they are not reachable from pqtr-sched.
- **libcrux-ml-kem 0.0.13:** read `src/types.rs` only for the `From` / `TryFrom` impls, the `Drop` at `:144-149` and `MlKemKeyPair`. Not read: `decapsulate`, `encapsulate`, `generate_key_pair`, `validate_public_key`. Behaviour on an arbitrary 2400-byte secret key is unverified.
- **fips204 0.4.6:** grep of `ensure!` sites and the doc comment of `try_sign_with_seed` only. Not read: the signing loop, `PublicKey::try_from_bytes`, `verify`, or which types are zeroized on drop.
- **Other dependencies:** `chacha20poly1305`, `sha3` and `zeroize` internals not read.
- **Rust std:** the no-pre-allocation claim (shunt size hint, table A preamble) and the `Vec::drain` residue claim (C1) are from knowledge of std, not re-read or measured.
- **Background docs:** `docs/reports/pqtr-a-late-corruption.md`, `pqtr-tickets.md`, `pqtr-tickets-proof.md` grepped for constant-time, zeroize and timing terms only; `pqtr-a.md` lines 308-324; `pqtr-a-2.md` lines 452-464; `crates/pqtr-sched/README.md` lines 615-645 plus grep hits. Secret and adversary roles come from the module docs in the source files.

---

# Part 2: the standalone crates

Files read on 2026-12-22 between about 03:10 and 03:40 EST, at the line numbers they had then.


---

## `research/bitslot-keygen`

**Situation.** One process plays every party. `session()` (`src/lib.rs:180`) runs all dealers, receivers and the board; deviations come only from the private `Fault` list used by tests (`src/lib.rs:26-27`: "No resolver takes this list"). Messages between simulated parties are real byte packets (`wire::Message.body`, `Deal.packets`) and pass through the parsers below. The public API also takes an external coin provider closure, `n`, `keys`, `ids` and `ek`. No examples directory.

#### A. Entry points

| Function | Sees | On malformed input | Tag |
|---|---|---|---|
| `coin::Chain::draw`, `src/coin.rs:44` | `Coin { known_at, value }` from the caller's provider | `Err(stage)` → `Error::EarlyCoin` if `known_at <= finalized` or the value repeats. Overflow case: B1. | [READ] |
| `wire::Board::admit`, `src/wire.rs:103` | signed root (hash, count, signature) | `false` for unknown sender, a second root for (kind, sender), wrong-length or invalid signature. Its only caller, `publish` (`:196`), asserts the result. | [READ] |
| `wire::Board::readable`, `src/wire.rs:125` | `Message { body, path }` | `false`. `Path::verify` (`crates/pqtr-core/src/merkle.rs:166`) refuses index ≥ count and a wrong sibling count before any arithmetic. | [READ] |
| `wire::read`, `src/wire.rs:292` | a dealer's private packet | `None` for a wrong length (exact, `:300`), a path that does not open under the dealer's signed root, a coefficient ≥ q, or a non-canonical extension element. | [READ] |
| `wire::decode`, `src/wire.rs:242` | posted extension elements | `None` on wrong length or non-canonical element. | [READ] |
| `dealing::Round::deliver`, `src/dealing.rs:60-84` | missing-row requests and repairs | Malformed body or unknown dealer: `continue`. Out-of-range receiver: `get_mut` gives `None`. | [READ] |
| `dealing::Round::qualify`, `src/dealing.rs:173-181` | Answers and Combined posts | Undecodable or failing the identity: the dealer is not qualified. | [READ] |
| `dealing::uphold`, `src/dealing.rs:235` | a complaint with two evidence packets | `false` for unreadable, wrong prefix, short body (`split_at_checked`) or unreadable evidence. | [READ] |
| `opening::Round::projections`, `src/opening.rs:107`, `:131-143` | projection posts and complaints | Undecodable projection: `Err(Error::BadProjection(d))`. Malformed complaint: `continue`. | [READ] |
| `opening::judge`, `src/opening.rs:42` | commit and opening posts | `Ignore` if not authentic; `Blame` for wrong digest, length, non-canonical value or wrong projection. | [READ] |
| `stripes::slice`, `src/stripes.rs:41`; `Round::striped`, `:102` | slices, claims, confirmations | `None` / `Ok(None)`, which falls back to the `judge` path. | [READ] |
| `Output::release`, `src/lib.rs:136` | `ids` from the caller | `Err(Inconsistent)` for id ≥ n or a repeat; `Err(TooFew)`. | [READ] |
| `Output::encapsulate`, `src/lib.rs:151` | `ek: [u8; 1184]` | `None` for an invalid key. | [READ] |
| `generate`, `generate_batch`, `honest_bytes`, `batch_bytes`, `src/lib.rs:163-214` | `n`, `keys` | Panic when out of range (B3). | [READ] |

#### B. Panics reachable from untrusted input

**B1. [READ] `src/coin.rs:53`, `Chain::draw`: `self.height + 1`.**
- Untrusted value: `coin.known_at`, stored as `self.height` at `:63`.
- Input: the provider returns `known_at = u64::MAX` at any stage; the next `draw` overflows.
- Consequence: the coin provider can panic the process with overflow checks (dev and test profiles). In release it wraps to 0, the request says `finalized = 0`, and any `known_at >= 1` is then accepted.
- Fix: `let finalized = self.height.checked_add(1).ok_or(stage)?;`. No caller changes.

**B2. [READ] `src/stripes.rs:115`, `Round::striped`: `&msgs[i]`.**
- Untrusted value: the number of slice messages per sender.
- Bounded today by `stripes::split` returning `p.n` entries, built in-process at `src/opening.rs:185-191`. A sender posting fewer slices would panic every receiver once posts come from peers.
- Fix: `msgs.get(i)?` inside the same closure; the stripe then falls back to `judge`, which already checks the count (`src/opening.rs:53`).

**B3. [READ] `src/proof.rs:27-28`, `Params::batch` asserts.**
- Input: `generate(10, …)`, `generate_batch(16, 97, …)`, `honest_bytes(5)`.
- Consequence: only a local caller can.
- Fix: add `Error::Params` and validate in `session()` (`src/lib.rs:186`) before `Params::batch`; `generate` and `generate_batch` already return `Result`, so no caller changes. `honest_bytes` and `batch_bytes` return `Bytes`; making them `Option<Bytes>` touches `src/integration.rs` (6 sites). I would leave those two as measurement helpers with a documented range.

**B4. [READ] Sender side of the simulation; only a local caller can.**
- `src/wire.rs:196`, `:211` asserts; `:121` `roots[&..]`; `:149`, `:158` unwraps; `:229` `keys[from]`.
- `src/dealing.rs:117`, `:129`, `:133`, `:145-152`, `:217-219`; `src/opening.rs:106`, `:169`, `:193`; `src/stripes.rs:128`, `:149`.
- These run when the process posts a party's own message. `admit` and `readable` themselves return `bool`.

**Checked and bounded (not findings) [READ]:**
- `src/wire.rs:304` `split_at`, `:324` `body[32..].split_at`, `:320` `try_into`: bounded by the exact length check at `:300`.
- `src/wire.rs:53` `u16::try_from(i).unwrap()`: n ≤ 3328 by `Params`, and `PUBLIC` is `u16::MAX`.
- `src/wire.rs:288`, `src/dealing.rs:36`, `src/seeded.rs:31` `unreachable!`: callers pass constant kinds.
- `src/dealing.rs:67` `deal.packets[v]`: `v` is the authenticated notice sender, below n.
- `src/proof.rs:191` `ans[rho.len()]` and `src/dealing.rs:179` `poly[0]`: bounded by the `decode` counts at `src/dealing.rs:173`, `:176`.
- `src/opening.rs:68` `try_into().unwrap()` and `:72`: bounded by the length test at `:65`.
- `src/key.rs:90`, `:123` `aux.last().unwrap()`: rows from `read` or `seeded::expand` have at least one aux element.
- `src/key.rs:28` assert and the `while` loop at `:54`: bounded by `dealers.len() >= n - f >= 8` (`src/dealing.rs:222`); with fewer than 8 dealers the loop would not end.
- `src/key.rs:139`, `:147` in `reconstruct`: bounded by `points.len() >= k` at `:130`.
- `src/stripes.rs:84` slice of `expected`: `start(p, n)` equals its length.
- `dot_ext` and `dot_base_ext` length `debug_assert`s in pqtr-mpc: every call site passes equal lengths. `src/stripes.rs:92` is reached only when `audit.confirmations` is non-empty, which implies the weights were set.

#### C. Secret-dependent timing

`REPORT.md:79` lists erasure as not done: "Production integration needs real finality and availability evidence, message scheduling and deadlines, durable dispute evidence, secret erasure and retry handling for a pre-opening abort." It says nothing about timing. The crate depends on neither `subtle` nor `zeroize`, so no constant-time intent is stated. Suspects [READ]:
- `src/proof.rs:74-86`, `random_rows`: copies secret bits and masks out of pqtr-mpc's `Zeroizing` buffer (`sharing::random`) into plain `Row` vectors. `Row` is `Clone`; `Accepted.polynomial`, `Accepted.inbox` and `Output.shares` hold them unwiped.
- `src/proof.rs:66-67`: the random-bit buffer `buf` is not wiped.
- `src/seeded.rs:70`: per-receiver row seeds from `fresh()` are plain arrays.
- `src/dealing.rs:184`, `:208` and `src/opening.rs:110`, `:140`: `!=` on extension elements computed from a receiver's private row, against a public value. The outcome (complain or not) is public.
- `src/key.rs:147`: `row != points[..].1` on reconstructed share rows. In `Output::release` these are shares the doc says are already published.
- `src/key.rs:168`: `.any(..)` exits early over the reconstructed secret coefficients, on the failure path only.
- `src/key.rs:83` branches on `flip`, which is public.
- Field arithmetic is pqtr-mpc's and was not audited here.

#### D. `unsafe`

[READ] None. `#![forbid(unsafe_code)]` at `src/lib.rs:2`. The only `allow` is `dead_code` at `src/lib.rs:29`.

#### What I did not read

- `src/integration.rs` beyond its first 30 lines (it is `#[cfg(test)]`, `src/lib.rs:206`); `mutate.py`; `REPORT.md` beyond a grep and lines 72-82. The in-file test modules were on screen but not analysed.
- libcrux, ML-DSA and SHA-3 internals.

---

## `research/c1-nonce-matrix`

**Situation.** A library of functions over in-memory `Poly(Vec<u64>)`; there is no wire decoding. A party's message is the `Vec<Poly>` or `Poly` it hands to `certify_w` or `combine`, so the untrusted fields are the number of polynomials, each length, and each coefficient. One binary (`src/bin/c1nm_measure.rs`) reads argv. No examples.

#### A. Entry points

| Function | Sees | On malformed input | Tag |
|---|---|---|---|
| `certify_w`, `src/lib.rs:430` | each validator's syndrome shares | `None` if `parties` and `shares` differ in length, a party is ≥ n or repeated, fewer than `agree_min` rows, or fewer agree. Up to f rows off the polynomial are returned in the second value. A row of the wrong total length makes the whole call return `None` (`crates/pqtr-c1/src/shamir.rs:456`); that sender is not listed as off. A coefficient ≥ q is not checked (B1). | [READ] |
| `combine`, `src/lib.rs:607` | each validator's `z1` share | As `certify_w`; also `None` when `ibe::key_valid` refuses the completed key. | [READ] |
| `release_ctx`, `derive`, `w_id`, `src/lib.rs:569`, `:523`, `:550` | `id: &[u8]` and the certified `w` | `id` is only hashed. `w` must be `certify_w` output (B2). | [READ] |
| `run_dealing`, `src/lib.rs:299` | honest dealers only | Panics by design if a dealing is not accepted (`:341`). The receiving check is pqtr-c1's `dealing::receive`. | [READ] for this crate; [INFERRED] for `receive` |
| `main` in `src/bin/c1nm_measure.rs` | argv | `.parse().unwrap()` (B2). | [READ] grep hits only |

#### B. Panics reachable from untrusted input

**B1. `src/lib.rs:430-437` and `:614-620`: shares go to `decode_interleaved` without a shape or range check.** [READ] for the missing check; [INFERRED] for a concrete overflowing value.
- Untrusted value: any coefficient of a share, e.g. `u64::MAX`.
- pqtr-c1's own release path filters first: `crates/pqtr-c1/src/release.rs:295` drops a row when `row.len() != row_len || row.iter().any(|&c| c >= q)`.
- `ModCtx::mul` is proved only for `x < q^2` (`crates/pqtr-c1/src/field.rs:53-58`) and `ModCtx::add` is a plain `a + b` (`field.rs:36`). With q of 61 or 62 bits an unreduced operand can leave the proven range.
- Consequence: a remote party can panic the process in profiles with overflow checks (this crate's dev and test profiles); release wraps.
- [INFERRED] In release, a share equal to the right value plus q may still agree and be chosen as a basis row, giving a non-canonical `value_at_zero`. Then `combine` returns `None` at `key_valid`, and `w_digest` (`src/lib.rs:446`) hashes raw `u64`s that can differ between parties who decoded from different subsets.
- Second effect of the same gap: one sender with a wrong-length share makes `certify_w` or `combine` return `None` for everyone.
- Fix (signatures unchanged): in both functions, keep only parties whose share has the expected shape (`1 + d_bar` polynomials of length `d` for `certify_w`; one of length `d` for `combine`) and all coefficients `< ctx.ring.m.q`. Decode the kept rows, and return the dropped parties in the "off" list together with the decoder's.

**B2. [READ] Only a local caller can.**
- `src/lib.rs:631-632`, `open_at_zero`: `shares[..k]` and `.expect("distinct points")`. Fix if wanted: return `Option<Poly>`; 4 call sites (`src/tests.rs:83`, `:84`, `:117`, `src/bin/c1nm_measure.rs:182`).
- `src/lib.rs:513`, `joint_spectral_sq`: `u[0]` with `d_bar == 0`.
- `src/lib.rs:552`, `w_id`: `w[0]`, and `ring.ntt` asserts length `d` (`crates/pqtr-c1/src/ring.rs:79`), if `w` is not `certify_w` output.
- `src/lib.rs:317`, `:320`, `:337`, `:341`, `:350` in `run_dealing`; `:253-259` in `add_dealing`; `:642` in `decryption_noise`.
- `Ctx::new` (`src/lib.rs:111`) reaches the asserts of `Setup::new` (`crates/pqtr-c1/src/params.rs:283-284`) and `RingCtx::new`.
- `src/bin/c1nm_measure.rs:46-63` `.parse().unwrap()`; `:47` `(n - 1) / 3` with `--n 0`; `:136`, `:156`, `:159` expects.

**Checked and bounded (not findings) [READ]:**
- `rows[0].len()` inside `decode_interleaved`: reached only after `m_pts >= agree_min`.
- `parties[r]` at `src/lib.rs:443`, `:624`: `r` indexes the rows just decoded.
- `IdentityKey::complete` at `src/lib.rs:622`: with at most f corrupt rows among any `agree_min`, a uniform row width is the honest width `d`. With the B1 filter this no longer depends on that argument.
- `fork_recover_s` (`src/lib.rs:668`): `views[1..=nvar]` is bounded by the length test at `:672`.

#### C. Secret-dependent timing

`REPORT.md` has no sentence on timing, constant time or erasure (grep: no hits). `src/lib.rs:3` calls the crate "A prototype of the release path only." It does not depend on `zeroize`. [READ]:
- No secret-dependent branch or index in this crate's library code. `release_share`, `w_share` and `add_dealing` only call pqtr-c1 ring and `ModCtx` operations, which that crate documents as branchless.
- `fork_recover_s` branches on values (`src/lib.rs:700`, `:707`), but it is the attacker's computation on public views.
- Not wiped: `MasterKey` (`src/lib.rs:156-165`; `s`, `s_prime` and both share vectors are `pub`), `PoolShare` (`:229`, `Clone`). pqtr-c1 uses `Zeroizing` for its own secrets (e.g. `crates/pqtr-c1/src/ibe.rs:179`).
- The Gaussian sampler is pqtr-c1's and was not audited.

#### D. `unsafe`

[READ] None. `#![forbid(unsafe_code)]` at `src/lib.rs:17`. The binary root `src/bin/c1nm_measure.rs` has no such attribute and no `unsafe`.

#### What I did not read

- `src/tests.rs` beyond 12 lines; `src/bin/c1nm_measure.rs` beyond the grep hits for argv, `unwrap` and `expect`; `scripts/`; `REPORT.md` beyond a grep. In pqtr-c1 I read only `decode_interleaved`, the first 36 lines of `agreeing_rows`, `interpolate_at_zero`, `points_of`, `ModCtx` arithmetic, `IdentityKey::complete`, `key_valid` and the filter at `release.rs:287-295`. `gao_decode`, `dealing::receive` and the Gaussian sampler are unread.
- libcrux, ML-DSA and SHA-3 internals.

---

## `research/ef-mempool-a`

**Situation.** An in-memory toy: "Nothing here is consensus: a test decides which blocks exist, which head each party follows and which blocks it holds as confirmed" (`src/chain.rs:7-8`). Messages are Rust structs (`Block`, `SignedHeader`, `Cell`, `Delivery`, `Holding`, `Response`, `Stamp`, `PadRelease`, `TicketRelease`) plus real byte strings (the `shares` and `private` ciphertexts and `Part.kem`). Two examples; one reads argv (`examples/private.rs:32`, `.parse().expect(..)`).

#### A. Entry points

| Function | Sees | On malformed input | Tag |
|---|---|---|---|
| `Chain::add`, `src/chain.rs:210` | a proposer's `Block` | Panics (B1). | [READ] |
| `SignedHeader::verify` `:155`, `ProposerEquivocation::verify` `:168` | header, signature bytes | `bool`. | [READ] |
| `chain::Etx::valid`, `src/chain.rs:318` | block hash, index, signature | `false` for unknown block or index. | [READ] |
| `bounds` `:346`, `seen_valid` `:365` | votes, `etx_seen` bits | A short vote counts as "not seen"; a bitfield of the wrong length is refused. | [READ] |
| `slot::admits`, `src/slot.rs:62` | a `Cell` | `bool`. | [READ] here; [INFERRED] for `Cell::verify` and `sealed_under` |
| `Member::observe`, `src/slot.rs:228` | a signed header | Ignored if the signature fails. See B3. | [READ] |
| `Member::judge_with` `:269`, `Member::act` `:363` | the member's view | `Verdict::{Wait, Refuse, Void, Resolve}`; `Result<Action, Error>`. | [READ] |
| `Member::pad` `:431` → `shares::partial`, `src/shares.rs:179` | the ciphertext on record | `Err(Encoding)` for short input, wrong magic, position ≥ the header's n, a truncated wrap; `Err(WrongLabel)`. | [READ] |
| `Committee::{access, releasers, refused, key_part}`, `src/slot.rs:500-593` | fetched keys, releases, refusals, cells | `Result`, or invalid items filtered out. | [READ] here; [INFERRED] for pqtr-sched |
| `shares::open`, `src/shares.rs:209` | ciphertext and pads | `Err(Encoding / WrongLabel / Insufficient / Inconsistent / Key)`. | [READ] |
| `PadRelease::{verify, wrong}`, `src/shares.rs:308`, `:317` | a signed pad | `bool`. | [READ] |
| `ticketbound::Stamp::verify` `:64`, `access` `:152`, `LosingRelease::verify` `:178`, `Stamper::stamp` `:117` | stamps, a sender's request | `Result`. | [READ] here; [INFERRED] for pqtr-sched |
| `private::Etx::valid` `:447`, `Warrant::valid` `:476` | public ciphertext, warrant | `Err(Encoding / Unknown / WrongLabel / Signature)`. | [READ] |
| `private::Keeper::accept`, `src/private.rs:743` | a sender's `Delivery` | `Err(Position / Unknown / WrongLabel / Signature / Duplicate / Erased / Encoding / Key)`. A failed delivery leaves no state. | [READ] |
| `private::{check, open, open_proved}`, `:549`, `:574`, `:618` | ciphertext, K, keys with paths | `Result`; a key with a bad path is skipped. | [READ] |
| `Panel::{holders, keys, settle}`, `Unseen::verify`, `Withheld::verify`, `wrong_key`, `src/private.rs:977-1095` | holdings, responses, evidence | A holding of the wrong length or signature is ignored; otherwise `Result` or `bool`. | [READ] |

#### B. Panics and loops reachable from untrusted input

**B1. [READ] `src/chain.rs:211-212`, `Chain::add`: `.expect("known parent")` and `assert!(block.slot > parent.slot)`.**
- Untrusted value: `Block.parent`, `Block.slot`.
- Input: a block naming an unknown parent, or with a slot not above its parent's.
- Consequence: a remote party can panic the process through any caller that adds received blocks. In this repo the callers are tests and `examples/private.rs:61`, `:93`.
- Fix: `pub enum BlockError { UnknownParent, NotLater }` and `add -> Result<Hash, BlockError>`. Six call sites: `tests/flow.rs` (1), `tests/private.rs` (2), `tests/ticketbound.rs` (1), `examples/private.rs` (2).

**B2. [READ] `src/slot.rs:397`, `Member::finalize`: `for slot in 1..=last`.**
- Untrusted value: the slot of the finalized block. `Chain::add` puts no upper bound on a slot.
- Input: a finalized block with slot 2^60. Each iteration walks the chain (`at_slot`) and punctures a lane.
- Consequence: a loop bounded only by whatever decides finality, which is outside the crate. No panic. `Keeper::finalize` (`src/private.rs:912`) calls it.
- Fix: keep the `slots` range given to `Member::new` (`src/slot.rs:197`) and loop over `slots.start.max(1)..slots.end.min(last.saturating_add(1))`. [INFERRED]: this assumes puncturing a lane the member never committed has no effect a caller observes; I did not read `Master::puncture_prefix`.

**B3. [READ] `src/slot.rs:232-235`, `Member::observe`: one stored header per distinct signed root, without limit.**
- Not a panic. An equivocating proposer grows the member's memory by signing many roots for one slot. `equivocation` (`:239`) only reads the first two.
- Fix: push only while `seen.len() < 2`.

**B4. [READ] Only a local caller can.**
- `src/slot.rs:548`, `Committee::refused`: `self.size() - self.t` underflows if `t > n`; the fields are `pub`.
- `src/chain.rs:253`, `history(head, from, to)`: loop over the caller's range.
- `src/slot.rs:464`, `src/ticketbound.rs:146`: `.expect("own export")`.
- `src/shares.rs:94-95`, `src/private.rs:150-151`: `t` and `n` truncated to `u16` in the header.
- `src/private.rs:588`: `Vec::with_capacity(t)` with the committee's `t`.

**Checked and bounded (not findings) [READ]:**
- `src/slot.rs:285`, `:368`, `:378` and `src/private.rs:880` expects: `judge_with` returns `Void` or `Resolve` only after `chain.get(&block)` succeeded, and `child_on` returns a stored block.
- `src/slot.rs:329` `b.slot + 1`: reached only after `ticket_bits(lane(b.slot))` succeeded at `:318`.
- `src/chain.rs:258` `self.blocks[&h]`: `h` comes from `at_slot`.
- `src/shares.rs:173`, `:193`, `:229`, `:234`: `wrap` returns exactly `WRAP` bytes or `None`.
- `src/shares.rs:218-221`, `:260`: the length test at `:218` comes first.
- `src/shares.rs:251` `inv(xa ^ xb)`: `inv(0)` is 0, and duplicate positions are refused at `:229`. With n above 255 `open` returns `Err` at `:262` without panicking.
- `src/private.rs:123`, `:128` table indices: at most 2 × 65534 into a 131070-entry table; `inv(0)` reads `exp[65535]`.
- `src/private.rs:132` `c[1]`: every caller passes 32-byte inputs.
- `src/private.rs:436-437`, `:422`: `get(..HEAD)?` runs before the slice.
- `src/private.rs:595`: bounded by the length test at `:581` and `i >= n` at `:590`.
- `src/private.rs:985` `h.held[j]`: bounded by `h.held.len() == tickets` at `:980`.
- `src/private.rs:962` `records[p]`: `p` comes from `position`.
- `src/private.rs:312` `levels.last().unwrap()[0]`: n ≥ t ≥ 1 by `:300`.
- `crates/pqtr-core/src/body.rs:35-46` `open`: `split_first_chunk` then AEAD; returns `Err`.

#### C. Secret-dependent timing

`REPORT.md` has no sentence on timing or constant time; `REPORT.md:3` says "Nothing here is audited or proved." The code states a partial intent through `zeroize`: `Zeroizing` in `src/shares.rs:100`, `:128`, `:133`, `:147`, `:161`, `:246`; `src/private.rs:137`, `:182`, `:210`, `:223`, `:362`, `:365`, `:388`, `:527`, `:642`; `src/slot.rs:421`; `src/ticketbound.rs:109`. Suspects [READ]:
- `src/private.rs:199-206`, `shares`: Horner evaluation of the sharing polynomial of K with `match *a { 0 => 0, v => f.exp[f.log[v] + log_at] }`. That is a branch and two table lookups indexed by the sender's secret accumulator.
- `src/private.rs:118-124`, `mul`: early return on a zero operand, then log and exp lookups. Used on share limbs in `interpolate` (`:232-234`), where the keys are already released.
- `src/shares.rs:56-70`, `mul` over GF(2^8): `if high != 0` on the first operand, which is a secret coefficient byte at `:137`. The loop bound and the other branch are on the public power.
- `src/private.rs:759`: `!=` between the root climbed from the decapsulated key's leaf and the signed root. It compares hash outputs; the accept/refuse result goes to the sender by design (`src/private.rs:30-31`).
- Comparisons on values public at that point: `src/private.rs:561`, `:1094`; `src/shares.rs:189`, `:221`, `:229`, `:263`, `:323`; `src/ticketbound.rs:182`.
- Not wiped where neighbours are:
  - `src/shares.rs:194` and `src/private.rs:526`: `let pair = kem::generate_key_pair(*seed)`, the full ML-KEM key pair, rebuilt per call and dropped. [INFERRED] that the libcrux type does not wipe itself.
  - `src/shares.rs:146`, `src/private.rs:364`: `*coins` passed by value.
  - `src/private.rs:217`: `rows` cleared with a plain `fill(0)`; the `acc` arrays at `:200` are not cleared.
  - `src/slot.rs:201-203`, `src/ticketbound.rs:93-95`: the ML-DSA key seed is a plain array.
  - `src/ticketbound.rs:108-110`: `lane.seed` is a field of `pqtr_sched::Release`, a plain `pub seed: [u8; 64]` (`crates/pqtr-sched/src/schedule.rs:61-67`). Here it holds a window seed that "is never released".

#### D. `unsafe`

[READ] None. `#![forbid(unsafe_code)]` at `src/lib.rs:17`.

#### What I did not read

- `tests/` and `examples/` beyond greps; `REPORT.md` beyond a grep. In pqtr-sched nothing was read except the `Release` struct and `puncture_lane`'s signature: `Cell::verify`, `sealed_under`, `Access::{ticket_threshold, threshold, decrypt}`, `TicketRelease::verify_exact`, `OneTimeSignature::verify`, `Resolver` and `Master` are unread, so every row that ends in them is [INFERRED] there.
- libcrux, ML-DSA and SHA-3 internals.

---

## `research/sampled-dealing/slotkeys`

**Situation.** An in-memory protocol with a real `Board`. A maker's `Post`, a holder's `Complaint` and `Released` shares, and a sender's `Sealed` are Rust structs whose fields a malicious party sets; envelopes and shares are real bytes. Two examples in the workspace (`slotkeys_bench`, `lottery_bench`); neither reads external input.

`src/lib.rs` changed while I was reading: a 9-line doc paragraph was added at 03:35:44 on 22 Dec (uncommitted then), which moved `#![forbid(unsafe_code)]` from line 5 to line 14. The line numbers below for other files are from mtimes of 22 Dec 01:49 or earlier.

#### A. Entry points

| Function | Sees | On malformed input | Tag |
|---|---|---|---|
| `Board::submit`, `src/slot.rs:296` | a maker's `Post` | `Err(Closed)`; `Err(Duplicate)` for an excluded or repeated maker or a reused key; `Err(Shape)` for a wrong key count or statement fields; `Err(Unsigned)` for an unknown maker or bad signature; `Err(Named(MakerPost { fault }))` with `Fault::Key`, `Shape` or `Proof` once the signature holds. | [READ] |
| `deal::verify`, `src/deal.rs:645` | `Dealing` (commitments, combos, proof) | `Err(Fault::Key)`; `Err(Fault::Shape)` for any wrong length or an element ≥ q (`:648-660`); `Err(Fault::Proof)`. | [READ] |
| `Board::complain`, `src/slot.rs:345` | `Complaint { holder, maker, outcome, reveal }` | `None` if closed or no such entry. Otherwise it names one party (B3). | [READ] |
| `Checked::share_ok`, `src/deal.rs:726`; `Board::share_ok` `:400`; `Board::rebuild` `:425` | published shares | `false` for index out of range, wrong length, element ≥ q, wrong commitment or failed combination. `rebuild` skips bad shares: `Err(TooFewShares)`, `Err(Forged)`. | [READ] |
| `Share::decode`, `src/deal.rs:170`; `fq::unpack12`, `src/fq.rs:50` | envelope plaintext | `None` for wrong length, value ≥ q, non-zero padding. | [READ] |
| `share_for`, `src/slot.rs:224`; `Holder::read`, `:501` | a posted envelope | `None`, then a complaint. | [READ] |
| `slot::open`, `src/slot.rs:601` | a sender's `Sealed` | `Err(OpenError::..)`. | [READ] here; [INFERRED] for `Access::threshold` and `decrypt` |
| `pair::revealed`, `src/pair.rs:55` | a revealed leaf | `None`. | [READ] here; [INFERRED] for `Release::verify` |
| `vole::rebuild_rep`, `src/vole.rs:94` | copath, closed-leaf commitment | `None` for a wrong index or copath length. | [READ] |

#### B. Panics reachable from untrusted input

**B1. [READ] `src/slot.rs:106`, `register`: `Tree::new(leaves).expect("at least one outcome")`.**
- Reached from `Board::submit` at `:318` when `post.keys` is empty, which passes `well_formed` (`:305`) only if `lane.outcomes == 0`.
- Consequence: only a local caller can (the board's own `Lane`); with such a lane any poster reaches it.
- Fix: add `&& !post.keys.is_empty()` to `well_formed`, so the post gets `Rejected::Shape`.

**B2. [READ] `src/deal.rs:737-742`, `Checked::on_combos` is `pub` and unguarded.**
- It evaluates `share.point()` (`F(self.index + 1)`, which overflows at index 65535), `share.values[PACKED + u]` and `share.values[..PACKED]`.
- Its only caller in the crate is `share_ok` (`:733`), after `commitments.get(index)`, the length test and the range test.
- Consequence: only a local caller can, by calling it directly.
- Fix: make it a private `fn`.

**B3. [READ] `src/slot.rs:351-354`: a complaint whose reveal does not verify names `Named::Holder { holder: c.holder, .. }`.**
- Not a panic. `c.holder` is not checked against `params.holders`, and a complaint carries no signature, so anyone can have any holder index recorded in `board.named`.
- `name()` (`:286`) excludes makers only, so the effect is the record itself.
- A test asserts this behaviour (`tests/protocol.rs:205-207`). Changing it is the maintainer's decision; I would not change it unasked.

**B4. [READ] `src/slot.rs:318`: `register` hashes the whole post before the signature check at `:320`.**
- Not a panic. An unsigned post costs the board hashing proportional to its size before `Rejected::Unsigned`. The signature covers the commitment that `register` computes, so the order cannot simply be swapped.

**B5. [READ] Only a local caller can.**
- `src/pair.rs:20` `pair_id` assert; `src/fq.rs:168` `Drbg::below` assert.
- `src/deal.rs:71-72` `Params::new` asserts; `Params` has `pub` fields, and `degree()` / `derived()` compute `threshold - 1`.
- `src/deal.rs:283` `pack` and `:313` `secret_of` asserts; `:490` `.expect(..)` on the maker's own key.
- `src/slot.rs:158`, `:166`, `:180` in `make`.
- `src/vole.rs:56` assert and `:103` `1usize << log_n` with `log_n` from `Params`.

**Checked and bounded (not findings) [READ]:**
- `src/deal.rs:666-713` in `verify`: every index is covered by the shape test at `:648-660`; `closed[k] < 2^log_n`.
- `src/deal.rs:177-178` in `Share::decode`: bounded by the length test at `:172`.
- `src/fq.rs:58`, `:64` in `unpack12`: bounded by the exact length test at `:51`.
- `src/slot.rs:228` `h as usize - p.derived()`: reached only when `!is_derived(h)`.
- `src/slot.rs:442-445` in `rebuild`: shares passed `share_ok`, and indices are distinct (`seen.insert`), so `lagrange_at_zero` has distinct non-zero points.
- `src/slot.rs:517` `.expect("the key was just derived")`: `pair.key(tag)` succeeded at `:509` on the same master.
- `src/slot.rs:471-475` in `decapsulation_key`: `s` has 768 elements from `deal::unpack`.
- `src/slot.rs:585` `rng.below(pool.len() - i)`: `pool.len() >= k > i`.
- `pack12` on unvalidated elements during `register`: shifts on `u16`, no panic.

#### C. Secret-dependent timing

`REPORT.md:276` puts erasure out of scope: "**Zeroization.** The prototype drops secrets without wiping them. Pair leaves are punctured." It has no sentence on timing. `src/pair.rs` uses `Zeroizing` for pair keys. Suspects [READ]:
- `src/fq.rs:20-22`, `red`: `x % Q` on secret sums, used at `src/deal.rs:358`, `:405`, `:515`, `:609` and `src/vole.rs:40`. The divisor is constant.
- `src/fq.rs:79-103`, `sample`: rejection sampling for secret blinds (`src/deal.rs:494`) and derived shares (`:428`). Time depends on rejected candidates only.
- `src/deal.rs:740`: `==` on values computed from a holder's secret share; the outcome becomes a public complaint.
- `src/deal.rs:291-308`, `unpack`: `% 5`, `/ 5` and an early return on the rebuilt secret, at release when it is public.
- Not wiped where neighbours are:
  - `src/slot.rs:161-163`: the maker's ML-KEM key pair and the secret vectors `s`, `shared`.
  - `src/slot.rs:476`: `s_hat` cleared by a plain loop while `dk` is `Zeroizing`.
  - `src/slot.rs:460-464`: `derive_z` returns a plain array.
  - `src/slot.rs:167` with `src/deal.rs:488`, `:495`: pair keys leave their `Zeroizing` as plain `[u8; 32]` through the `pair_key` closure.
  - `src/fq.rs:129-132`: `Drbg.seed`.
  - `Holder.held` shares (`src/slot.rs:485`).

#### D. `unsafe`

[READ] None. `#![forbid(unsafe_code)]` in `src/lib.rs` (line 14 after the concurrent edit; line 5 when first read).

#### What I did not read

This list covers both members of the `research/sampled-dealing` workspace.

- `slotkeys/tests/protocol.rs` beyond lines 190-212; both examples beyond a grep; `sparse/src/tests.rs`; `REPORT.md` and `sparse/PART2.md` beyond a grep and `REPORT.md:268-280`. `pqtr_mpc::release::validate_dk_against_ek`, `ring::ntt`, `Matrix` and pqtr-sched's `Access` and `Release::verify` are unread.
- libcrux, ML-DSA and SHA-3 internals.

---

## `research/sampled-dealing/sparse`

**Situation.** A simulation. `dealing::run` (`src/dealing.rs:403`) plays every recipient and the chain. A `Dealing` has private fields and is built only by `deal()` in the same process, so a dealer deviates only through the `DealerPlan` enum and a recipient through `RecipientPlan`. The values a real peer would set are `DealPost` (all fields `pub`), `Ticket`, `OneTimeSig`, a registered `PublicKey` and sealed bodies.

#### A. Entry points

| Function | Sees | On malformed input | Tag |
|---|---|---|---|
| `dealing::accepted`, `src/dealing.rs:254` | dealers' `DealPost`s, the registry | Skips a repeated dealer, an unknown dealer (`registry.get`), a ticket that fails, a lottery loss, a bad signature. | [READ] |
| `PublicKey::verify_ticket`, `src/lottery.rs:205` | `Ticket`, and the registered `params` | `false`. | [READ] |
| `PublicKey::verify_signature`, `src/lottery.rs:214` | `OneTimeSig` | `false`; `wots_recover` refuses a wrong chain count (`:77`). | [READ] |
| `open_payload`, `src/dealing.rs:385`; `field::unpack`, `src/field.rs:138` | a sealed body | `None` for a body that does not open, wrong length, value ≥ q, non-zero padding. | [READ] |
| `public_opening`, `src/dealing.rs:615` | committed body, path, key-book opening | `None` if the payload is malformed; two asserts (B2). | [READ] |
| `Code::decode`, `src/code.rs:77` | posted check values | `None` beyond the decoding radius. | [READ] |
| `dealing::run`, `src/dealing.rs:403` | everything above, in-process | Returns an `Outcome` with `dropped` and `named`. | [READ] |

#### B. Panics reachable from untrusted input

**B1. [READ] `src/dealing.rs:517` → `src/code.rs:23`: `assert!(xs.len() > degree + 1, "no redundancy to check against")`.**
- Untrusted value: how many recipients are named before the check (silent ones and false complainers).
- Input: more than `n - f - 2` recipients post nothing.
- Consequence: bounded by the assumption of at most f corrupt recipients, which the code does not check. Beyond it the process panics instead of returning an outcome.
- Fix: `Code::new -> Option<Self>` and `run -> Result<Outcome<E>, TooFewChecks>`. Call sites: 8 in `src/tests.rs`, plus `src/dealing.rs:517`.

**B2. [READ] `src/dealing.rs:618` and `:621`: `assert!(path.verify(..))` in `public_opening`.**
- Cannot fire today: body and path come from the in-process `Dealing`. If a posted body and path ever come from a peer, anyone who posts them can panic every verifier.
- Fix: return `None` when either check fails.

**B3. [READ] Only a local caller can.**
- `src/dealing.rs:586` → `:361`: `extractor` asserts `k <= m` after `m` is capped at 3328, so more than 3328 kept dealers can panic.
- `src/dealing.rs:412` assert on dealer order; `:61` `Setup::new` assert.
- `src/code.rs:51`, `:78` length asserts; `:153` `y[k]` in `at_zero`.
- `src/field.rs:54`, `:100` `point` asserts; `:193` `rows[r][c]` in `rank` with ragged rows.
- `src/lottery.rs:159`, `:174`, `:183` asserts in `keygen`, `update_to`, `evaluate`.
- `src/stats.rs:5`, `:54`: `n - k` and `total - marked` underflow for inconsistent arguments.
- `src/dealing.rs:431`, `:435` unwraps and `:432` assert on the simulated withheld body.

**Checked and bounded (not findings) [READ]:**
- `src/dealing.rs:488` `.expect("kept dealers' bodies opened")` and `:592` `.unwrap()`: a body that stays unopened always drops its dealer (`:455`, `:473`), because `public_opening` uses the same key and body as `open_payload`.
- `src/dealing.rs:394-395` in `combine`: payload length is exact from `unpack`.
- `src/code.rs:126`, `:128`: `good.len() >= n - radius >= degree + 1`.
- `src/lottery.rs:81` `sig.0[c]` and the chain range `d[c]..W_MAX`: bounded by `:77` and digits ≤ 15.
- `src/lottery.rs:209`: `iteration < iterations` is tested first; `Path::verify` refuses `indices == 0`.
- `src/field.rs:145` in `unpack`: `b.get(1)?`.
- `src/stats.rs:60`, `:65` unwraps: the last candidate has an empty tail sum.

#### C. Secret-dependent timing

`sparse/PART2.md:317` puts erasure out of scope: "*Erasure* means: dealing coins, polynomials, plaintext payloads, the batch's outgoing pair keys, the one-time signing seed. The prototype drops them but does not zeroize memory." No sentence on timing; no `subtle` or `zeroize` use. Suspects [READ]:
- `src/lottery.rs:173-178`, `update_to`: the generator state is overwritten, not wiped. Forward security of the lottery key rests on that erasure.
- `src/dealing.rs:80`: `pair_key` returns a plain array; `deal` (`:158-203`) leaves polynomials, payloads and keys unwiped.
- `src/field.rs:161-181`, `sample`: rejection sampling for the dealt polynomials (`src/dealing.rs:160`).
- `src/lottery.rs:73`: the signing chain length is a digit of the public digest.
- No secret-dependent branch found in this crate's own code; `Code::decode` runs on posted check values.
- `F` arithmetic is pqtr-mpc's. `REPORT.md:217` already reports that `F::reduce_u32` overflows for inputs above 3,490,709,504.

#### D. `unsafe`

[READ] None. `#![forbid(unsafe_code)]` at `src/lib.rs:4`.

#### What I did not read

This list covers both members of the `research/sampled-dealing` workspace.

- `slotkeys/tests/protocol.rs` beyond lines 190-212; both examples beyond a grep; `sparse/src/tests.rs`; `REPORT.md` and `sparse/PART2.md` beyond a grep and `REPORT.md:268-280`. `pqtr_mpc::release::validate_dk_against_ek`, `ring::ntt`, `Matrix` and pqtr-sched's `Access` and `Release::verify` are unread.
- libcrux, ML-DSA and SHA-3 internals.

---

## `research/algebraic-timelock` (D only)

**`isogeny/solver-rs`** (crate `pqtlp-solver`). The crate root `src/main.rs` has no `#![forbid(unsafe_code)]` or `#![deny(unsafe_code)]`; it opens with four `#![allow(..)]` lint attributes. [READ]

| Site | What it does | Safe replacement |
|---|---|---|
| `src/run.rs:22-24`, `extern "C" { fn clock() -> c_ulong; }`, called in `unsafe` at `:28` | libc CPU time for the timing columns | `std::time::Instant` (wall time), or a crate with a safe CPU-time API. The report's figures are CPU seconds, so this changes what is measured. |
| `src/theta_rs/finitefield/utils64.rs:8-12`, `_addcarry_u64` (x86_64 only) | add with carry | The portable `u128` version at `:15-20`, already used on other targets. |
| `utils64.rs:29-33`, `_subborrow_u64` (x86_64 only) | subtract with borrow | The portable version at `:36-41`. |
| `utils64.rs:52-56`, `_mulx_u64` (x86_64 only) | 64×64→128 multiply | The portable version at `:59-63`. |

No `unsafe fn`, `unsafe impl` or `#[allow(unsafe_code)]`. On aarch64 (the Mac) none of the three intrinsic blocks is compiled. Dropping them on x86_64 changes generated code, so the timings in `REPORT.md` would need re-measuring. `_mulx_u64` is called without a `target_feature` gate; whether that faults on a CPU without BMI2 is [INFERRED], not checked.

**`lattice/microbench`** (`atl-lattice-microbench`). [READ] No `unsafe`, no `extern`. No `#![forbid(unsafe_code)]`; adding it needs no other change.

**External bytes.** Both are local measurement tools with no network input. `solver-rs` reads a puzzle file named on argv, written by `export_puzzle.py` (`src/run.rs:40-76`); `w[1]`…`w[4]`, `kv[1]`, `.expect(..)` and `.unwrap()` there panic on a malformed file, `hex_bytes` (`:16-19`) panics on non-hex or non-ASCII, and `fq` (`:83-87`) asserts range. `microbench` reads argv with `.parse().unwrap()` and indexes `a[0..3]` (`src/main.rs:54-55`). Only a local caller can reach any of these.

#### What I did not read

- by the brief, part D only. In `solver-rs` I read `src/main.rs`, `src/run.rs:1-135` and `:315-332`, and `utils64.rs:1-75`; the other files were grepped for `unsafe`, `extern`, `allow` and input calls only. `microbench/src/main.rs` was read in full.
- libcrux, ML-DSA and SHA-3 internals.

---

## `research/function-release-rs`

**State when read (2026-12-22, about 03:30 EST).** `src/mask.rs` had mtime 03:11:35 with an uncommitted 10-line diff; every other `src/*.rs` had mtime 02:53 or earlier. No file changed while I was reading. Line numbers are as of that state.

**Situation.** This is an in-memory prototype. `src/lib.rs:1-2`: "All parties live in one address space; every message between them is a real one". `REPORT.md:90`: "Every party's program runs in one address space; the network is a function call that delivers every honest message (online posts possibly late), and the adversary acts only as the fixtures say".
- No socket, file or struct deserialisation exists. `src/net.rs` is signed Merkle-root bookkeeping, not a socket reader.
- Real byte strings appear in three places: the order payload, the owner-channel ciphertext and answer, and ML-DSA signature bytes.
- Everything else is Rust structs (`net::Item`, `net::Message`, `net::Root`, `Row` posts). I treated the fields a malicious party could set as untrusted.
- The only external input to the binary is argv in `src/main.rs`.
- There are no `examples/`, `tests/` or `benches/` directories, so zero examples take external input.

#### A. Entry points

"Which function first sees another party's bytes or fields, and what happens for each malformed case?"

| # | Function | Sees | On malformed input | Tag |
|---|---|---|---|---|
| A1 | `mask::Fields::decode(s, bytes) -> Option<Fields>`, `src/mask.rs:156`, reached through `Roster::payload` (`src/mask.rs:342`, `strip_prefix` → `Option`) at `src/clear.rs:387` and `src/clear.rs:283` | Owner's posted order bytes | Wrong header gives an empty payload. Wrong length or nonzero spare bits gives `None`, recorded as `rejected.push((i, Error::Invalid))` at `src/clear.rs:287`. | [READ] |
| A2 | `mask::Roster::answer(..) -> Result<Vec<u8>, Bad>`, `src/mask.rs:385` | Validator reads the owner's `Hello { ciphertext, path }` | Wrong `path.index` or a path that does not open under the contact gives `Bad::Contact`. Wrong ciphertext length gives `Bad::Encoding`. The caller at `src/clear.rs:340-348` takes `.ok()`. | [READ] |
| A3 | `mask::Roster::read(..) -> Option<Row>`, `src/mask.rs:412` | Owner reads a validator's answer bytes | Wrong length, bad 16-byte tag, or any value ≥ p gives `None`. The answer then counts as missing in `Code::decode`. | [READ] |
| A4 | `mask::Roster::new(..) -> Result<Self, Bad>`, `src/mask.rs:318` | Validators' published per-ticket ML-KEM keys | `PublishedTicketKey::verify` (`crates/pqtr-sched/src/tickets.rs:300`, includes `kem::validate_public_key`) fails to `Bad::Key`. The only caller, `World::roster`, turns that into a panic: `src/world.rs:192` `.unwrap()` and `src/world.rs:194` `.expect("keys from the registry")`. The registry is generated in-process today. | [READ] |
| A5 | `net::Board::post(pki, session, Root)`, `src/net.rs:202` | Signed round root (`from`, `round`, `count`, `root`, `sig`) | Returns `()`. Unknown `from` (`keys.get`, `src/net.rs:159`), wrong signature length (`crates/pqtr-core/src/sig.rs:34`) or bad signature is silently ignored. The first valid root per (round, sender) wins. | [READ] |
| A6 | `net::Board::readable(..) -> bool`, `src/net.rs:212`; `readable_all(..) -> bool`, `src/net.rs:223` | A leaf with its path, or all of a sender's leaves | `false` if a value is ≥ p, there is no signed root, the path does not open, or the leaves do not rebuild the root. `Path::verify` (`crates/pqtr-core/src/merkle.rs:166`) returns `false` for index ≥ count or a wrong sibling count. Neither function checks `Item.slot`, `Item.body.len()`, `label` or `index` against what the reader expects (see B1–B3). | [READ] |
| A7 | `Engine::transport`, `src/lib.rs:623`, then `Code::decode(&[Option<u32>]) -> Option<(u32, Vec<usize>)>`, `src/field.rs:120` | Every validator's posts of one online round | Unreadable posts become `None`. Two readable values for one slot clear the slot and list the validator as faulty. Fewer than 2f+1 posts or too many disagreements give `None`, then `Error::Undecodable` (`src/lib.rs:714`, `:723`). | [READ] |
| A8 | Preprocessing receipt: deal loop in `Ctx::attempt`, `src/prep.rs:1023-1033`; `Live::post_all`, `src/prep.rs:366`; consumers `audit_ok` (`src/prep.rs:473`, bool), `decode` (`src/prep.rs:415`, Option), reveal check (`src/prep.rs:1054-1072`), `Ctx::dispute` (`src/prep.rs:1118`) | Dealers' private deals and every party's reveal, audit and exchange posts | An unreadable deal is not recorded and raises a complaint flag. An unreadable post gives `Err(Stop::Missing)` and blames the author. A reveal of length ≠ 16 or not matching the commitment blames the author. A failed audit or word gives `Stop::Dispute`. | [READ] |
| A9 | `World::{request, acknowledge, admit, decide}`, `src/world.rs:201-252` | Reservations, cells, decision | `Result<_, pqtr_sched::Error>`, mapped to `Error::Admission` at `src/clear.rs:305-314` and `:367-377`. One refused cell returns `Err(Error::Admission)` for the whole batch (`src/clear.rs:370`). | [READ] for this crate; [INFERRED] for pqtr-sched internals, not read |
| A10 | Public API: `Config::{accepts, commit, prepare, simulate, trial, same_view}`, `Order::{new, malformed, read}`, `Field::new`, `Faults`, `Adversary` | Local caller's parameters | `simulate`, `trial` and `same_view` return `Err(Error::Invalid)` through `Config::valid` (`src/lib.rs:193`). `commit` and `prepare` do not call `valid` (see B5, B6). `Field::new` asserts (`src/field.rs:10`). | [READ] |
| A11 | `main`, `src/main.rs:8` | argv[1..=3] | `.parse().ok()`, so malformed input falls back to the default. Out-of-range values panic later (B10). | [READ] |

#### B. Panics reachable from untrusted input

B1–B3 are about struct fields of a corrupt party's message. No current `Deviation` or fixture produces them, because the engine builds every party's leaves itself. They become reachable as soon as a corrupt party's leaves are not engine-built, which is what the wire version must assume.

**B1. Deal body length is never checked.** [READ]
- Site: `src/prep.rs:550`, `:552`, `:576-577` (`Ctx::compute`), which index `body[2*(s.chunks+j)+o]`, `body[2*i+o]`, `body[2*i]`, `body[2*i+1]`.
- Untrusted value: `Item.body` of a "deal" leaf. It is accepted at `src/prep.rs:1029-1031` and again in the dispute at `src/prep.rs:1176-1188`, with checks on round, label, `to`, `index` and `readable` only.
- Input: a dealer signs a DEAL root whose leaf to recipient r has an empty body (every value is trivially < p).
- Consequence: remote party can panic the process (every recipient; in the dispute, everyone who replays).
- Fix: add `m.item.body.len() == 2 * (c.s.chunks + c.s.checks)` to `wanted` at `src/prep.rs:1029` and to the `find` at `:1176-1183`, as one shared predicate. A wrong-length deal then counts as not received, the recipient complains, and the dispute blames the dealer by root replay.

**B2. Post length is never checked for audit and exchange rounds.** [READ]
- Sites: `audit_ok` at `src/prep.rs:476` (`p[d * w]`) and `:478`; `decode` at `src/prep.rs:420` (`p[q]`); `dispute` at `src/prep.rs:1186` (`p[di * w]`).
- Untrusted value: `Item.body` of a party's post, returned as-is by `Live::post_all` (`src/prep.rs:386-390`).
- Input: a party posts a signed, readable, empty "audit" or "exchange" body.
- Consequence: remote party can panic the process.
- Fix: `post_all` takes an expected length and treats any other length as missing (`Stop::Missing`, blames the author). Callers: `src/prep.rs:449` (`items.len()`), `:463` (`dealers * (1 + 2 * c.s.checks)`), `:1048` (16).

**B3. Online leaves: `slot` and `body` are unchecked.** [READ]
- Sites: `src/lib.rs:679` (`it.slot as usize`, `it.body[0]`), then `record` at `src/lib.rs:641` (`got[q][j]`). Also `src/lib.rs:697` (`m.item.body[0]`).
- Untrusted value: `Item.slot` and `Item.body` of a validator's round leaves. `readable_all` checks count, root and values < p only.
- Input: a validator signs a root over leaves where one has `slot == items.len()`, or an empty body.
- Consequence: remote party can panic the process.
- Fix: in `transport`, use a leaf only if `(it.slot as usize) < items.len() && it.body.len() == 1` and its `label`/`index` equal the opening's. Otherwise the sender has no readable post for that slot.

**B4. `Engine::delta` indexes the forced values past their end.** [READ], traced by reading, not executed.
- Site: `src/lib.rs:519`, `want[self.view.posts.len() + offset]`.
- Untrusted value: the two books given to `Config::same_view` (`src/trial.rs:73`).
- Input: `a = [Order::new(0, true, 1).malformed()]`, `b = [Order::new(0, true, 1)]`. The first run rejects the order, so it has no take or fill openings. The forced run has one live order and asks for a forced value beyond the end, from `products_and` at `src/lib.rs:755`.
- Not followed numerically: the intermediate `Forcing` comparisons at `src/lib.rs:570-573` return first if a sign differs. For this pair both books clear at price 0.
- Consequence: only a local caller can. It is reachable from `demo/clearing-price/wasm` if JS sets `malformed` in one book only.
- Fix: `want.get(..).ok_or(Error::Forcing)`, with `delta` returning `Result<u32>` and `?` added at `src/lib.rs:755`, `:824`, `:890` and `src/clear.rs:406`, `:573`. Alternatively `same_view` returns `Err(Error::Invalid)` when the `malformed` flags of `a` and `b` differ.

**B5. `tickets` and tag kind are not validated before the registry is built.** [READ]
- Sites: `src/world.rs:67` `.expect("a ticketed tag")`; `src/world.rs:158` `.unwrap()`; `src/lib.rs:207` `1 << self.tickets`.
- Untrusted value: `Config.tickets`, `Config.tag.kind`.
- Cause: `Master::commit_ticketed` errs for bits > 20 or `Kind::Aggregate` (`crates/pqtr-sched/src/master.rs:190`). `Config::valid` has no `tickets <= 20` term. `Config::commit` (`src/trial.rs:47`) and `Config::prepare` (`src/lib.rs:231`) do not call `valid`.
- Input: `Config { tickets: 21, .. }.simulate(..)`. With `tickets >= usize::BITS`, the shift at `src/lib.rs:207` panics in debug and wraps in release.
- Consequence: only a local caller can.
- Fix: add `|| self.tickets > pqtr_sched::MAX_TICKET_BITS` to `valid` before the shift, and have `commit` and `prepare` check `valid`.

**B6. `Config::prepare` runs unvalidated.** [READ]
- Sites: `src/prep.rs:175` `assert_eq!(k.p, (1 << bits) - 1)`; `src/field.rs:95` assert; `src/lib.rs:232` `3 * self.f + 1`.
- Input: `Field::new(251)` (accepted at `src/field.rs:10`, not Mersenne) fails the first assert. `3f + 1 >= p` fails the second. A huge `f` overflows the third.
- Consequence: only a local caller can.
- Fix: `prepare` returns `None` when `!self.valid(b)` (it already returns `Option`).

**B7. `watch` is unchecked in `Config::trial`.** [READ]
- Site: `src/clear.rs:250`, `r[j]` with `j = self.watch.unwrap()`. `same_view` does check it (`src/trial.rs:75`).
- Input: `watch = 3f + 1`.
- Consequence: only a local caller can.
- Fix: `trial` returns `Err(Error::Invalid)` when `watch >= 3 * self.f + 1`.

**B8. `Config::trial` accepts a `Stock` made under another `Config`.** [INFERRED], individual sites not traced.
- A shortage is handled (`Error::Offline`). Rows of another length are not: `it.row[j]` at `src/lib.rs:546-548`, `r[j]` at `src/clear.rs:335`.
- Consequence: only a local caller can.
- Fix: `Stock` records the `Params` it was made for and `trial` compares.

**B9. `waited` can overflow.** [READ]
- Site: `src/lib.rs:616`, `net.traffic.waited += t` (u64).
- Untrusted value: `Faults.late` blocks.
- Input: f+1 validators late by `u64::MAX` in two rounds.
- Consequence: panics in debug, wraps in release. Only a local caller can.
- Fix: `saturating_add`.

**B10. `src/main.rs` (argv).** [READ] except where noted.
- `src/main.rs:68`: `.unwrap()` on `simulate`. Reached by argv f > 2729 or orders > 4095 at p = 8191.
- `src/main.rs:54-66`: a `Vec` sized by argv[1], and `137 * i + 73`, before any bound.
- `src/main.rs:123-126`: `/ orders_n`, a division by zero for argv[1] = 0. [INFERRED]: I did not trace that `simulate` and the asserts succeed with zero orders.
- `src/main.rs:71`, `:74`, `:86`, `:88`: asserts that are the binary's self-check.
- Consequence: only a local caller can.
- Fix: bound the arguments and exit with a message.

**Checked and bounded (not findings).**
- `Fields::decode` indexing (`src/mask.rs:164`): bounded by the length check at `:157`.
- `Roster::read` `split_at` (`src/mask.rs:416`) and `unpack` (`:298`): bounded by the length check at `:413`.
- `read_answer` (`src/mask.rs:240-245`): indexes a locally sized vector.
- `Code::decode` and `Code::checked` (`src/field.rs:109-196`): asserts are on locally built lengths (`src/lib.rs:635`, `src/clear.rs:252`, `src/prep.rs:870`). Field operations need values < p, guaranteed by `src/net.rs:213`, `:234` and `src/mask.rs:423`. `checked_sub` at `src/field.rs:129` covers too few posts.
- `Engine::below` (`src/lib.rs:793-808`): slices by an opened value < p, bounded by `:797` and the table sizes.
- `search` (`src/clear.rs:479-482`): a non-monotone sign pattern gives `Err(Error::Sign)`.
- `gts` assert (`src/lib.rs:814`): bounded by `src/clear.rs:129`.
- `Engine::arithmetic` asserts (`src/lib.rs:408-411`): bounded by `Config::valid` on every path that builds an engine.
- `Placed::new` `% size` (`src/clear.rs:40`): tables have 2^w entries.
- Reveal reassembly (`src/prep.rs:1059-1066`): bounded by `len() == 16`.
- `World::ticket_key` `.unwrap()` (`src/world.rs:273`): bounded by the `World::contact` filter at `src/clear.rs:324`, `:332`.
- `net::commit` `.expect` (`src/net.rs:178`): bounded by `src/lib.rs:656`, and prep callers always pass at least one item.
- `Field::inv` asserts: bounded at `src/field.rs:156`, `src/prep.rs:778`, `src/lib.rs:74`.
- `Factory` `.expect("pairs provisioned")` (`src/prep.rs:811`, `:843`): the count depends only on `Params`. [INFERRED]: I did not re-add the provisioning formula at `src/prep.rs:187-191`.

#### C. Secret-dependent timing

`REPORT.md` has no sentence on timing or constant-time (grep for timing, constant-time, side channel: no hits). The nearest scope sentence is `REPORT.md:95`: "Shares and used preprocessing are not erased at the end of a batch: the simulation keeps them in memory for the tests."

The code states a partial intent:
- `zeroize::Zeroizing` at `src/mask.rs:279`, `:358`, `:375`, `:400` and `src/world.rs:65`, `:163`, `:289`.
- The comment "Nothing indexed by a secret" at `src/prep.rs:678`.

Suspects for the owner:

- [READ] `src/mask.rs:418`: the 16-byte authenticator is compared with slice `!=`, which is variable-time. Whoever relays answers to the owner can submit many candidates. A `subtle::ConstantTimeEq` comparison would replace it.
- [READ] `src/field.rs:13-19`: `add` and `sub` branch on their operands. `src/field.rs:21`, `:44`, `:61`: `mul`, `dot` and `combine` reduce with `%`. Every share operation of every party goes through these.
- [READ] `src/field.rs:120-196`: `Code::decode` has an early return, a pivot search and value-dependent loops. The owner runs it on its secret mask shares at `src/clear.rs:255`. Elsewhere its inputs are public posts.
- [READ] `src/draw.rs:40-53` and `src/lib.rs:462-467`: rejection-sampling loops over secret stream bytes.
- [READ] `src/lib.rs:68-85`: `Order::read` branches on the owner's own limit and quantity. It runs on the owner's machine only.
- [READ] `src/lib.rs:829-831` and `src/clear.rs:176`: `(j == z / l)` and `if h == z` on the secret mask in the ideal-dealer path (no stock). That path is used by `same_view` and tests.
- [READ] Public, not secret: `turn` and `flip` at `src/clear.rs:38-45` (public difference); `below` at `src/lib.rs:803-808` (opened value); `sign_bit` at `src/prep.rs:777-787` (opened square); `Field::pow` exponent (`p-2`, `(p+1)/4`).
- [READ] Not zeroized where neighbours are:
  - `src/world.rs:44`: `Registry.secrets: Vec<[u8; 32]>` holds master secrets in a process-global cache (`:50`), beside `Master::from_secret(Zeroizing::new(*s))`.
  - `src/net.rs:111`: `Pki.seeds`.
  - `src/world.rs:288-294`: the holder seed `s` is kept as a key of the static `HOLDERS` map.
  - `src/world.rs:273`: `*…seed(ticket)` copies the ticket seed out of its `Zeroizing`, and the returned key pair is not wiped.
  - `src/mask.rs:421-422`: `plain` and `values` hold decrypted mask shares.
  - `src/draw.rs:7-10`: `Draw.seed` and `Draw.block` hold KEM and dealing coins.
  - `src/prep.rs:245`: `Ctx.seeds`.

#### D. `unsafe`

- No `unsafe` block, `unsafe fn`, `unsafe impl`, `#[allow(unsafe_code)]`, `extern` or libc call anywhere in `src/` (grep over all `src/*.rs` including test modules). [READ]
- There is no `build.rs`.
- Neither crate root (`src/lib.rs`, `src/main.rs`) declares `#![forbid(unsafe_code)]` or `#![deny(unsafe_code)]`.
- Adding `#![forbid(unsafe_code)]` at `src/lib.rs:18` and `src/main.rs:1` should need no other change. [INFERRED]: not compiled.
- Dependencies (`libcrux-ml-kem 0.0.13`, `zeroize 1.9`, path deps `pqtr-core`, `pqtr-sched`) contain their own code. `Cargo.toml` enables no feature that adds unsafe at this crate's level.

#### What I did not read

- `src/frel_tests.rs`: only its first lines, after confirming `#[cfg(test)] mod frel_tests;` at `src/lib.rs:907-908`.
- The `#[cfg(test)]` modules: `src/prep.rs:1217-1486`, `src/net.rs:247-329`, `src/mask.rs:427-469`, `src/field.rs:199-224`.
- `REPORT.md`: only lines 33, 42, 49, 86-98 and grep hits.
- `pqtr-core` and `pqtr-sched`: only `Path::verify`, `VerifyKey::verify`, `PublishedTicketKey::verify`, `Admission::new`, `found_ticketed` and the `MAX_TICKET_BITS` checks.
- libcrux and `Cargo.lock`.
- Nothing was compiled or executed.

---

## `demo/clearing-price/wasm`

**State when read (2026-12-22, about 03:30 EST).** `src/lib.rs` is 302 lines, mtime 02:38:21, with no uncommitted diff.

**Situation.** This is a `cdylib` behind wasm-bindgen. The untrusted input is whatever JavaScript passes: the JSON strings to `Batch::new` and `Batch::same_view`, and the order of the method calls.
- `Cargo.toml` sets `panic = "abort"` and `../build.sh` builds `--release` for `wasm32-unknown-unknown`.
- A panic is therefore logged through the hook at `src/lib.rs:18` and traps the instance; it does not come back as an `Err`.
- Arithmetic overflow wraps in the shipped build (no `overflow-checks`).
- `usize` is 32 bits.
- The protocol code is `research/function-release-rs`, itself a one-process simulation.
- There are no examples, tests or benches.

#### A. Entry points

"Which function first sees another party's bytes or fields, and what happens for each malformed case?"

| # | Function | On malformed input | Tag |
|---|---|---|---|
| A1 | `Batch::new(json: &str) -> Result<Batch, String>`, `src/lib.rs:139` | Bad JSON, a missing field, or a negative, fractional or out-of-range number gives `Err` (serde message). A bad seed gives `Err`. `f == 0`, `watch >= n`, any fault index `>= n`, or `levels` not a power of two ≥ 4 gives `Err("parameters out of range")`. An empty book or `!cfg.accepts(..)` gives `Err`. An order limit or quantity out of range gives `Err` from `orders()` (`src/lib.rs:123`). | [READ] |
| A2 | `Batch::same_view(&mut self, other: &str) -> Result<String, String>`, `src/lib.rs:233` | Bad JSON or orders give `Err`. Different lengths, or `watch` outside the last f, give `Err("Invalid")`. `Error::Forcing` gives `Ok("\"none\"")`. One case panics (B1). | [READ] |
| A3 | `Batch::commit(&self)`, `src/lib.rs:182` | Returns `()`. There is no failure path other than a panic. | [READ] |
| A4 | `Batch::prepare(&mut self) -> Result<String, String>`, `src/lib.rs:186` | `Err("preprocessing stopped: too few validators left")` when blame leaves fewer than 2f+1. | [READ] |
| A5 | `Batch::clear(&mut self) -> Result<String, String>`, `src/lib.rs:216` | `Err("prepare first")` without a stock, including a second `clear`. More than f faults is not an error: it returns `stopped: "<Error>"` in the JSON. | [READ] |
| A6 | `Batch::posted(&mut self) -> Vec<i32>`, `src/lib.rs:227` | Empty if nothing ran. | [READ] |

#### B. Panics reachable from JS input

**B1. `same_view` with `malformed` set in the first book only.** [READ], traced by reading, not executed.
- Site: `research/function-release-rs/src/lib.rs:519` (`Engine::delta`, `want[self.view.posts.len() + offset]`), reached from `src/lib.rs:236`.
- Untrusted value: `OrderIn.malformed` in the constructor's book versus the `other` book.
- Input: `new Batch('{"seed":"1","f":1,"levels":4,"bits":0,"certificate":false,"fan":1,"orders":[{"limit":0,"sell":true,"q":1,"malformed":true}],"watch":3}')`, then `.same_view('[{"limit":0,"sell":true,"q":1}]')`.
- Why: the first run rejects the order and has no take or fill openings. The forced run has one live order and indexes past the recorded values.
- Not followed numerically: the `Forcing` comparisons at function-release `src/lib.rs:570-573` return first if a sign differs. For this pair both books clear at price 0.
- Consequence: only a local caller can (JS on the page). The shipped page strips `malformed` before calling (`../app.js:518-521`), so its own UI does not send this.
- Fix here: at `src/lib.rs:235`, return `Err` if any order of either book has `malformed`. Fix in the core: `delta` returns `Err(Error::Forcing)` instead of indexing.

**B2. `3 * i.f + 1` is computed before any bound on `f`.** [READ]
- Site: `src/lib.rs:142`.
- Input: `"f": 1431655765` on wasm32.
- Consequence: wraps in release (the shipped build), and `cfg.accepts` then rejects it (function-release `src/lib.rs:197`), so `Err`. Panics in a debug build. Only a local caller can.
- Fix: test the range of `i.f` first, or use `checked_mul`.

**B3. The accepted parameter range is the protocol's, not the demo's.** [INFERRED]: sizes not measured.
- `Config::accepts` admits f up to 2729 (unit orders) or 174762 (blocks), and up to 4095 or 262143 orders.
- `commit()` then generates n·2^tickets ML-KEM key pairs and n ML-DSA key pairs. `prepare()` allocates n² deal bodies.
- On wasm32 a failed allocation aborts (traps); it is not an `Err`.
- Consequence: only a local caller can.
- Fix: caps on `f` and `orders.len()` in `Batch::new`, matching the page's own maxima.

**B4. `late` blocks are unbounded.** [READ]
- Site: function-release `src/lib.rs:616`, `waited += t` (u64).
- Input: f+1 validators with `[j, 1, 18446744073709551615]` and `[j, 2, 18446744073709551615]`.
- Consequence: wraps in release (a wrong `waited` in the output), panics in debug. Only a local caller can.
- Fix: cap `l.2` in `Batch::new`, or `saturating_add` in the core.

**Checked and bounded (not findings).**
- `src/lib.rs:150` `h[k..k + 8].try_into().unwrap()`: `k` is 0 or 8 on a 32-byte hash.
- `src/lib.rs:162` `ilog2`: the argument is ≥ 1.
- `tickets`: at most 18 because `accepts` bounds the order count, below pqtr-sched's 20.
- `src/lib.rs:127` `1 << bits.max(1)`: `bits < 20` by `accepts`, which runs at `:166` before `orders()` at `:173`. In `same_view` the config is already validated.
- `watch` and every fault index `< n` (`src/lib.rs:144`): this guards `r[j]` at function-release `src/clear.rs:250`.
- `Field::new(8191 | 524287)`: constants in its accepted set.
- `src/lib.rs:262` `t.pads[i]`: reached only when `padded[i]` is `Some`, which happens after `place` has pushed one pad per order.
- `Order::read` inputs: both < p, and `q != 0` is guarded.
- `src/lib.rs:300` `serde_json::to_string(..).unwrap()`: the struct holds only integers, strings, options and vectors. [INFERRED] that serde_json cannot fail on it.
- More than f `cheats`: `prepare` returns `None`, then `Err`.

#### C. Secret-dependent timing

- Out of scope by the demo's own statement, `../README.md:27`: "Independent trust: one tab plays every party and knows every secret."
- The crate has no secret-handling code of its own. It passes the JSON seed to the simulation and returns `pads` and the watched validator's `column` to JS by design (`src/lib.rs:86`, `:89`).
- The protocol code is `research/function-release-rs`; its timing suspects are `src/mask.rs:418` (tag compared with `!=`), `src/field.rs:13-61` (branching add/sub, `%` reductions), `src/field.rs:120-196` (`Code::decode` on the owner's mask shares) and the rejection loops at `src/draw.rs:40-53`.

#### D. `unsafe`

- `src/lib.rs:10-14`: `#[wasm_bindgen] extern "C" { fn log_error(s: &str); }` imports `console.error` for the panic hook at `src/lib.rs:18`. It is the only `extern` item. The wasm-bindgen macro rewrites it, and the unsafe FFI glue is the macro's output, not hand-written code in this crate.
- No safe-Rust substitute for a JS import exists. The options are:
  - drop the hook and return every failure as `Err(String)`, which requires the B findings fixed first, since `panic = "abort"` then loses the message;
  - use `web_sys::console::error_1` or `console_error_panic_hook`, which moves the same import into a dependency.
- No `unsafe` block, `unsafe fn`, `unsafe impl` or `#[allow(unsafe_code)]` is in the source. [READ]
- The crate root declares neither `#![forbid(unsafe_code)]` nor `#![deny(unsafe_code)]`. Whether either compiles against wasm-bindgen 0.2.127's expansion is [INFERRED], not tried.
- `Cargo.toml`: `getrandom` with `wasm_js`, `wasm-bindgen`, `serde`, `serde_json`. No feature adds unsafe at this crate's level.

#### What I did not read

- `pkg/` (build output) and `../engine.js` (generated; only grepped).
- `../app.js`: only the grep hits for how `Batch` is called (`:124-133`, `:164-167`, `:518-523`).
- `../check.mjs`, `../index.html`, `Cargo.lock`.
- serde, serde_json and wasm-bindgen internals.
- Nothing was compiled or executed.

---

## `research/pq-shuffle-rs`

All `file:line` below are under `research/pq-shuffle-rs/src/` unless a full path is given. Nothing was edited, compiled or run. md5 of every `src/*.rs` was identical before and after the read (main.rs, mint.rs, online.rs, prep.rs and net.rs carry mtimes 02:55–03:22 on Dec 22), so the line numbers are as of that state.

**Which function first sees another party's bytes or fields?** There is no socket, file or frame reader in this crate. `net.rs` is an in-memory board plus seal/MAC helpers. `research/pq-shuffle-rs/REPORT.md:102` says: "**One process.** The network is a function call. The adversary does what the fixtures say." Untrusted input is therefore of four kinds:
- struct fields a malicious party could set: `Root`, `Message`, `Item`, `Path`, `Evidence`, `Request`, `Ask`, `Input`;
- the byte bodies a corrupt validator substitutes online through `online::Corrupt::tamper`;
- the fixed fixture deviations `prep::Deviation` in preprocessing;
- the one real byte decoder, `Input::decode`, fed by `ShuffleMint::open(&[&[u8]])`.

Remote parties cannot panic the process on any path I traced. They can do three things: drive a 2^32-iteration loop in `Board::chained`, and obtain a conviction of an honest validator from `judge` in two ways (B2, B3). No code was run, so B2 and B3 are by reading only.

#### A. Entry points

| # | Function | Untrusted input | On malformed input |
|---|---|---|---|
| A1 [READ] | `Input::decode(&[u8])` online.rs:193 | a sender's posted input: slot, 608-byte one-time signature, masked item | `Option`. Short → `None` (`split_first_chunk`, `split_at_checked`). Trailing bytes become `masked`; a wrong length is refused later by `F::unpack` in `close`. |
| A2 [READ] | `ShuffleMint::open(&[&[u8]])` mint.rs:63 | buyers' hidden values | `Result`. Undecodable entries are dropped by `filter_map(Input::decode)`; the rest go to `close`. |
| A3 [READ] | `Committee::close(&[Input])` online.rs:514 | `slot`, `masked`, `signature` | No error value. Unknown slot skipped (`holders.get`); bad signature or non-canonical `masked` leaves the slot empty. |
| A4 [READ] | `Committee::masks(&[(&Sender,&Request)], adv)` online.rs:463 | `Request{slot, asks, holder}` from the chain; `adv.tamper` rewrites corrupt validators' answers | `Result<_, Refused>`. Slot ≥ M, already held, or repeated → `Err(Refused::Slot)`. |
| A5 [READ] | `Committee::answer(j, slot, &Ask)` online.rs:446 | a sender's KEM ciphertext and Merkle path | `Option`. `None` for unknown slot, `j` out of range or excluded, or a path that does not open under the request's root. |
| A6 [READ] | `Sender::read` online.rs:231 → `net::unwrap` net.rs:395 | a validator's answer bytes | `Option`. Short or wrong tag → `None`. |
| A7 [READ] | `Sender::input(.., got)` online.rs:237 | per-validator mask-share bytes (a corrupt validator knows the secret, so any bytes of any length) | `Option`. Non-canonical rows become absent; `None` if fewer than 2t+1 rows agree. |
| A8 [READ] | `judge(cfg, pki, &Evidence)` online.rs:275 | everything in `Evidence`: `session`, each `Message{round, from, item{to, body}, path}`, each `Root` | `Option<Pid>`. See B1–B3. REPORT.md:93: "`judge` checks it with no other input." |
| A9 [READ] | `Board::post(pki, session, Root)` net.rs:413 | `round`, `from`, `root`, `count`, `sig`, `next` | Returns nothing; an unverified root is not stored. See B1. |
| A10 [READ] | `Board::readable` net.rs:445, `Pki::verify` net.rs:302 | `Item`, `Path`, `Root` | `bool`. `from` out of range → `false` (`self.sig.get`). |
| A11 [READ] | `net::unseal` net.rs:357, `MacKeys::read` net.rs:514 | sealed body, MAC'd wire bytes | `Option`. Short → `None`. `unseal` has no tag by design (net.rs:341–346); a body for another key or context opens to noise. |
| A12 [READ] | `Ctx::parse(di, ri, plain)` prep.rs:403 | a dealer's deal plaintext after unsealing | `Option`. Short, long, or non-canonical → `None`, then the complaint path at prep.rs:467–482. |
| A13 [READ] | `Ctx::exchange` prep.rs:558 (rounds 2–7), `Ctx::deal` prep.rs:423 | bodies changed only by fixtures (`Wrong`, `Short`, `Silent`, `Hide`, `Swap`, `Garble`, `Bluff`, `Mute`, `Complain`, `Lie`, `Hush`) | `Result<_, Stop>`. `well_formed` (prep.rs:605) → complaint → `Stop::Named`. |
| A14 [READ] | `Committee::step` online.rs:666 | bodies a corrupt sender changes or drops via `adv.tamper` | Malformed row → `F::unpack` gives `None`; it counts as a wrong post, and as evidence when signed. |
| A15 [READ] | `main` main.rs:112, `par::threads` par.rs:5 | argv, env `SHUFFLE_THREADS` (local caller) | Panics; see B4. No file or socket is read. |

No `examples/`, `tests/` or `benches/` directory exists, so examples taking external input: 0.

#### B. Panics and loops reachable from untrusted input

**B1 [READ] Loop bound is an untrusted `u32`.**
- Where: net.rs:432, `Board::chained`: `(0..r.round).rev().any(|first| …)`.
- Untrusted value: `Root.round`.
- Input that reaches it: a `Root` with `sig.len() == OneTimeSignature::LEN` (608), any decodable bytes, a salt ground so the digit sum is right (what `OneTimeKey::sign` does itself), and `round = u32::MAX`. No valid signature is needed. Each such root costs up to 2^32 − 1 `HashMap` probes.
- Callers handing it a remote root: `judge` at online.rs:288, for `e.wrong.1` and each `e.right[i].1`, at most `cfg.n + 1` posts per evidence. `step` and `exchange` post only roots this process made.
- Effect: a remote party can stall the judging thread; no panic.
- Suggested fix: search what is on the board, not the round range, e.g. `self.roots.iter().any(|(&(first, from), a)| from == r.from && first < r.round && a.next.get((r.round - first - 1) as usize) == Some(&holder))`. Alternatively cap at the longest chain (`prep::ROUNDS - 1`) and refuse first roots with a longer `next` in `post`. The signature stays `bool`.

**B2 [READ, not executed] `judge` takes the session from the evidence.**
- Where: online.rs:275–306. `e.session` is compared with nothing, and preprocessing and online roots share one signature context (net.rs:34) and one leaf domain (net.rs:101).
- Input: evidence built from a preprocessing session, round `DEAL` (1), over GF(2^8).
  - Every honest dealer's deal root is ML-DSA-signed and has a public leaf holding its 32-byte coin commitment (prep.rs:395–398), which unpacks as 32 elements.
  - `right` = n−2t honest commitments plus t corrupt validators' freshly signed single-leaf round-1 roots. The corrupt bodies are the evaluations of the unique dimension-(n−2t) codeword through those honest rows.
  - `wrong` = one more honest validator's commitment.
- Trace: `to == None` gives `(dim, enough) = (n−2t, n−t)`; all n−t rows lie on one codeword; `decode` succeeds; the accused row differs; `judge` returns `Some(honest validator)`.
- This does not depend on the online `Auth`. With GF(2^10) the honest commitments rarely unpack canonically, so the route is G8 (n ≤ 255).
- Suggested fix: pass `judge` the session it judges and refuse `e.session != *session`, or give preprocessing and online roots different contexts so a deal root never verifies as an opening root.

**B3 [READ, not executed] `to` is truncated in the leaf hash.**
- Where: net.rs:99, `item.to.map_or(u32::MAX, |t| t as u32)`. `Item{to: Some(0xFFFF_FFFF)}` hashes like `to: None`, and `Some(q + 2^32)` like `Some(q)`.
- Input: in `judge`, messages of a public step relabelled `to: Some(u32::MAX as usize)`. They stay readable under the same signed roots, and online.rs:280–283 then judges them at `(t+1, 2t+1)` where the step was `(n−2t, n−t)`.
- Effect: at n = 3t+1 the two coincide. At n > 3t+1, t+1 honest rows plus t corrupt rows fitted to their degree-t interpolation convict another honest validator, whose row is on the outer code but not on that polynomial.
- Suggested fix: encode `to` injectively in `leaf` (a presence byte and the full value), and in `judge` refuse `to` with `Some(q)` where `q >= cfg.n`.

**B4 [READ] Only a local caller can reach these.**
- main.rs:118, 120, 121, 124: `parse().unwrap()` / `.expect` on argv. main.rs:132 `assert!` on BYTES. main.rs:52 `(n - 1) / 3` at N = 0 (panics in debug, wraps in release, then online.rs:375 asserts). main.rs:60, 76, 83, 88 `expect`/`unwrap` on the run; main.rs:95, 105 asserts.
- par.rs:31: `SHUFFLE_THREADS=0` spawns no worker, so every `par::map` with n ≥ 2 hits `unwrap()` on `None`. Fix: `.filter(|&t| t > 0)` in `threads()`.
- Config asserts: online.rs:375 (`n > 3t`, `t > 0`, `parts`), prep.rs:926–927, schedule.rs:59 and :68. A hand-built `Schedule` with `m < 2` gives `% 0` or `ilog2(0)` at schedule.rs:81–86.
- prep.rs:508 and :653 `assert!(ok, "an honest party complains of corrupt parties only")`, and prep.rs:361 `.expect("an honest recipient")`: reached when the fixture `Adversary` lists more than t deviating parties. `Committee::new` and `prepare` are documented to return `None` for that case, so a `None` here would match the doc.
- online.rs:239 `assert_eq!(x.len(), l)`: the sender's own item.
- online.rs:227 `tree.path(j).unwrap()` and online.rs:217 `.expect("a validator")`: a `Sender` built against a `Pki` of another size.
- online.rs:277 `assert!(F::W >= 8)`: type parameter.
- online.rs:295 `rows[m.0.from]`: bounded by `pki.len()` through `Board::readable` → `Pki::verify`'s `self.sig.get(r.from)` (net.rs:303), not by `cfg.n`. `judge` does not check `cfg.n == pki.len()`; `rows.get_mut(m.0.from)?` removes the dependence.
- net.rs:498 `self.0[from][to]`; `Pki::{kem_key, sign, round_key, unseal, decapsulate}` at net.rs:262, 284, 287, 318, 323; net.rs:293 `assert!` on the chain. Callers pass loop indices.
- field.rs:116 `el` and field.rs:135 `inv(0)`: see the bounded list for why received data does not reach them.

**Checked and bounded (not findings) [READ]:**
- online.rs:521 `taken[i.slot as usize]`: `holders` only holds slots `< schedule.m` (online.rs:467).
- online.rs:449 and :454 use `.get`. online.rs:504 `len - MAC`: an answer is `wrap` output, at least 16 bytes.
- code.rs:125 `assert!(agree >= k)`: callers pass (t+1, 2t+1), (n−2t, n−t), and in `judge` `e.right.len() >= enough` (online.rs:300).
- code.rs:130 equal row lengths: every row comes from `F::unpack(_, width)` with one width.
- code.rs:74, :78, :99 `last().unwrap()` and code.rs:16, :36, :62, :74, :92 `F::inv`: non-empty and non-zero by the loop conditions, `trim`, and distinct evaluation points.
- code.rs:135 `split_at(k)`: `good.len() >= agree >= k`.
- prep.rs:529 `expect("read or answered")`: any unanswered share puts its dealer in `named` first.
- prep.rs:721, :816 `unwrap` and prep.rs:782 `try_into().unwrap()`: live, an honest reader's `well_formed` check names the sender first; the replay is an honest run.
- prep.rs:708 falls back to zeros.
- prep.rs:901 `unreachable!`: the replay with `adv = None` returns `Ok`, and any message not determined by the published seed changes a signed root.
- online.rs:534 `unwrap`: at least n−t stocks. online.rs:641 `expect("32 bytes fit")`. online.rs:791 and :799 unwraps: `agree` implies `enough`, and a `Message` implies a root on the board.
- `F::artin_schreier` and `F::mul` table indices: elements are `< Q` from `unpack`, `sample` and `el`.
- `crates/pqtr-core/src/merkle.rs:166` `Path::verify`: `index >= count` or a wrong sibling count returns `false` before any arithmetic.
- `crates/pqtr-core/src/sig.rs:33`: a wrong-length signature returns `false`.
- `crates/pqtr-sched/src/ots.rs` `OneTimeSignature::decode`: `Err` on a length mismatch.
- No `Vec::with_capacity` or `vec![..; n]` is sized by a remote count. `Root.next`, `Path.siblings` and `Evidence.right` arrive as built structs, and `judge` stops at the first repeated `from`, so it reads at most `cfg.n` right entries.

**[INFERRED]:** libcrux `decapsulate` on an arbitrary 1088-byte ciphertext and `encapsulate` to unvalidated key bytes do not panic (libcrux was not read; every KEM key here comes from `Pki::new`). `pqtr_core::take` was not read.

#### C. Secret-dependent timing

**Stated intent [READ].**
- `research/pq-shuffle-rs/REPORT.md:113`: "**Timing.** Products of two shares are computed without secret-dependent branches or table indices. The rest of the code was not reviewed for this."
- field.rs:5–11 claims `axpy`'s time "does not depend on the data; the coefficient … is public everywhere in this crate", and that "`mul` and `inv` use log tables in memory and are for public values only".
- `research/pq-shuffle-rs/REPORT.md:108`: "Shares are not erased. … This process drops used shares; a deployment should wipe them."
- The design notes in `research/pq-shuffle/` do not mention side channels: grep for constant-time, side-channel and zeroize found only PROOF.md:238, which is about network synchrony.

So this is a short list of places where the code departs from its own stated claims, for the owner to decide:

1. [READ] **`gao` on secret shares.** code.rs:62, 74, 78, 99 call `F::mul`/`F::inv` (log/exp lookups, `if a == 0 || b == 0` at field.rs:128). code.rs:63, 80, 86, 101 call `F::axpy` with a coefficient computed from the received symbols (early returns on `c == 0`/`c == 1` at field.rs:140–145). `trim` and the division loops have data-dependent lengths. code.rs:155 evaluates with `F::mul`.
   - Reached from `Sender::input` (online.rs:242) on the shares of the sender's secret mask, whenever one validator sends a wrong share.
   - Reached from `step` (online.rs:782) on shares of a not-yet-published symbol.
   - This contradicts both field.rs claims quoted above.
2. [READ] **Scalar tail of `axpy`.** field.rs:305–307 and :343–346 look up memory tables indexed by nibbles of the data. This covers the last `len % 16` elements (`% 32` for bytes under AVX2) and every element on x86 without AVX2. The data are shares in `matmul` (prep.rs:345, 358, 714, 741; online.rs:559) and in `Combine::apply` (prep.rs:245). The comment at field.rs:304 notes it; the module doc's claim holds for full vector blocks only.
3. [READ] **`==` on share values with early exit.** code.rs:143, `position(|(a, b)| a != b)`, compares expected with received shares. On the all-honest path it scans everything; the exit position is set by whoever sent the wrong row.
4. [READ] **`assert_eq!(a, b, …)` on two KEM shared secrets.** net.rs:467: a variable-time compare whose failure message would print both secrets. `a` and `b` (net.rs:465–466) are plain arrays, not `Zeroizing`. It is an artefact of one process holding both ends.
5. [READ] **Not zeroized where neighbours are.** `Zeroizing` is used at net.rs:288, 323, 328, 349, 359–360, 401 and online.rs:205, 214, 454. These are not wiped:
   - `Stream.key` and `Stream.block` (draw.rs:8–10), keyed by secret seeds at net.rs:240, 287, 464, online.rs:213, 222, and prep.rs:278, 336, 385, 906, 909;
   - `Pki.once` (net.rs:220) and `MacKeys` (net.rs:455);
   - `secrets` (online.rs:377) and attempt `seeds` (prep.rs:945);
   - `Dealt.plain` and `Dealt.coins` (prep.rs:294–295), and the dealer polynomials `low`/`high` (prep.rs:340, 352);
   - `Stock{s, v, sv, extra}` (prep.rs:69) and the online share vectors `x` (online.rs:909).
6. [READ] **Constant-time by construction.** `hadamard` (field.rs:155–168) and `dot`; the tag compares at net.rs:398 and :517 (fold-OR, without `subtle`); `F::sample`, `pack`, `unpack`. `Stream::below` (draw.rs:56) uses `%` and rejection, but only on the public beacon stream (schedule.rs:82–89). `artin_schreier` (prep.rs:761) is applied to opened values.

#### D. `unsafe`

Neither `lib.rs` nor `main.rs` declares `#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]`. There is no `unsafe fn`, `unsafe impl`, `#[allow(unsafe_code)]` or `extern` block. All sites [READ]:

| Site | What it does |
|---|---|
| main.rs:14–18 | `std::mem::zeroed::<libc::rusage>()` and `libc::getrusage(RUSAGE_SELF, …)` for the CPU-time column. The only use of the `libc` dependency. |
| field.rs:231 | `_mm_loadu_si128` of a 16-byte table, in `#[target_feature(enable = "avx2")] fn table` (x86_64). |
| field.rs:239–245 | AVX2 `loadu` / `pshufb` / `storeu` over 32-byte chunks, in `x86::bytes`. |
| field.rs:258–268 | The same over 16 `u16`, in `x86::words`. |
| field.rs:288–298 | NEON `vld1q_u8` / `vqtbl1q_u8` / `vst1q_u8` with pointer `add`, in `<u8 as Word>::axpy` (aarch64). |
| field.rs:302 | Call of the `target_feature` function `x86::bytes` after `is_x86_feature_detected!`. |
| field.rs:316–337 | NEON `vld2q_u8` / `vst2q_u8` over `*const u8` casts of `u16` slices, in `<u16 as Word>::axpy`. |
| field.rs:341 | Call of `x86::words` after detection. |

Bounds as read: the NEON loops stop at `at + 16 <= src.len().min(dst.len())`; the AVX2 loops use `chunks_exact`. The scalar tails `dst[at..]`/`src[at..]` rely on `assert_eq!(dst.len(), src.len())` at field.rs:139, the only caller of the private `kernel` module.

**Safe replacements.**
- main.rs: print wall time only, or take CPU time from a crate with a safe API (for example `cpu-time`), and drop `libc` from `Cargo.toml`.
- field.rs, option 1: move the two nibble-table kernels into `crates/pqtr-arith/src/simd/`. That module's header says it "holds all of the crate's `unsafe` code", and its wrappers return `false` so the caller runs portable code. This adds a `pqtr-arith` dependency and needs that crate's owner.
- field.rs, option 2: a portable kernel with no lookups, the shift-and-mask multiply of `hadamard` with the coefficient broadcast. It removes the tail lookups of C2 as well. Its speed against the current kernels is unmeasured.

#### What I did not read

- Every `#[cfg(test)]` module: online.rs:972–1601, prep.rs:981–1216, net.rs:522–716, field.rs:366–435, code.rs:174–333, schedule.rs:125–229, mint.rs:89–149, and the test-only `Ctx::dealt` (prep.rs:850–856).
- `mutations/` (Python) and `target/`.
- `research/pq-shuffle/*.md`: grepped for timing, constant-time, side-channel and zeroize only. `research/pq-shuffle-rs/REPORT.md`: lines 98–116 read, the rest grepped.
- Dependencies: only `Path::verify`, `Tree::new`, `Tree::path` (pqtr-core `merkle.rs`), `VerifyKey::verify` (pqtr-core `sig.rs`), and `OneTimeSignature::{decode, read, holder_for, verify}` with the `digits`/`walk` helpers (pqtr-sched `ots.rs`). libcrux-ml-kem, `pqtr_core::{take, sha3_256, shake256}` and ML-DSA internals were not read.
- Every non-test line of the eleven `src/*.rs` files was read.

---

## `research/srpw`

Files read as of 2026-12-22 03:36 EST: `src/lib.rs` (523 lines, mtime 03:26:03), `src/proof.rs` (529, 03:25:14), `src/zq.rs`, `src/cipher.rs`, `src/field.rs`, `src/ring.rs`, `src/wire.rs`. None changed between the read and a final `stat`. Messages here are real byte strings (`Registration.pairs`, `Registration.proof`, `Release.bytes`, ciphertext `&[u8]`), so the untrusted input is bytes plus `Release.member`.

**Answer to "which function first sees another party's bytes, and what happens for each malformed case":** `Setup::admit` (registrations), `Committee::check`/`combine` (releases) and `Combined::decrypt` (ciphertexts). Every malformed case I traced returns `Err`; none panics.

#### A. Entry points

- [READ] `Setup::admit(&self, epoch, member, posted: &Registration) -> Result<Admitted, Error>` at `src/lib.rs:294`. It first sees `posted.pairs` and `posted.proof`. Each of these returns `Err(Error::Registration(member))`:
  - wrong number of pairs (`lib.rs:296`);
  - a pair of the wrong length (`columns`, `lib.rs:262`);
  - a coefficient ≥ q (`lib.rs:266`);
  - a proof too short for any field (`take` is `rest.split_off(..len)?`, `proof.rs:497`);
  - an element ≥ q or non-zero padding in w, g or an opened column (`proof::unpack`, `proof.rs:131-151`);
  - a wrong Merkle path (`proof.rs:517`);
  - a failed column check (`proof.rs:520`);
  - trailing bytes (`proof.rs:524`).
- [READ] `Setup::committee(slot, roster: &[Admitted], t, mode) -> Result<Committee, Error>` at `lib.rs:348`. It only accepts `Admitted`, whose fields are private and made only by `admit`. `committee_of` (`lib.rs:367`) re-checks length and range and returns `Error::Parameters` or `Error::Registration(i)`.
- [READ] `Committee::check` at `lib.rs:494` and `Committee::combine` at `lib.rs:498`, both through `checked` at `lib.rs:474`. They first see `Release.member` and `Release.bytes`.
  - `member >= n`, wrong byte length, a coefficient outside [-2, 2], or a residual out of range each return `Err(Error::InvalidRelease(r.member))`.
  - In `combine`, a repeated member returns `Err(Duplicate)` and fewer than t returns `Err(TooFew)`.
  - `combine` returns on the first invalid release in the slice, so one injected bad release fails the whole call until the caller filters with `check`.
  - The index in `InvalidRelease(i)` is the claimed `r.member`. The crate does not authenticate it, so anyone can submit an invalid release naming an honest member.
- [READ] `Combined::decrypt(&self, ct: &[u8]) -> Result<Vec<u8>, Error>` at `src/cipher.rs:146`. A ciphertext shorter than `header_len + 16`, a header that does not re-encrypt to itself, or an AEAD failure each return `Err(Error::Ciphertext)`. Each call recomputes the full header (n inner products).
- [READ] `Secret::release(self, id: &Hash)` at `lib.rs:444` takes only a fixed-size id from outside.
- [READ] `wire::unpack` at `src/wire.rs:19` is an iterator that ends at end of input and never panics. Every caller checks the exact byte length first.
- Local-only (the party's own values): `Setup::new`, `register`, `keygen_only`, `Committee::encrypt`.
- Examples: 2, both read argv with `.parse().unwrap()` (`examples/keyproof.rs:12`, `examples/measure.rs:20`).

#### B. Panics reachable from untrusted input

No site was found where a remote party can panic the process.

Local-caller items:
- [READ] `lib.rs:183`, `fits`: `2 * epoch.slots` overflows for `epoch.slots > usize::MAX / 2`.
  - Debug and test profiles panic. Release wraps: `admit` still refuses at `lib.rs:296` because `pairs.len()` cannot match, but `register` passes `fits` and loops over `0..slots` in `samples` (`lib.rs:214`).
  - Only a local caller can, as `Epoch` is a caller argument. It becomes remote if a deployment decodes `Epoch` from a posted message.
  - Suggested change: `epoch.slots <= self.shape.ell / 2`. The doc at `lib.rs:85` says "At most `EPOCH_SLOTS`" but nothing compares against `EPOCH_SLOTS`.
- [READ] `lib.rs:219` (`epoch.first_slot + i`) and `lib.rs:244` (`(epoch.first_slot..).zip(samples)`): u64 overflow when `first_slot + slots` exceeds `u64::MAX`. Debug panics, release wraps. Only a local caller can (`register` path; `admit` and `committee` do no arithmetic on `first_slot` beyond `wrapping_sub` at `lib.rs:353`). Suggested change: refuse in `fits` when `first_slot.checked_add(slots as u64)` is `None`.

Checked and bounded (not findings):
- `lib.rs:269-270` `values[..half]`: bounded by the exact length check at `lib.rs:262`.
- `lib.rs:403` `coeffs.next().unwrap()` in `vectors`: bounded by the length checks at `lib.rs:379`, `lib.rs:477` and `cipher.rs:149` (header length), each a whole number of coefficients.
- `lib.rs:471` `self.pairs[i]` and `lib.rs:503` `seen[r.member]`: bounded by `i >= s.n` at `lib.rs:477`.
- `lib.rs:360` `a.pairs[index]`: bounded by `index < epoch.slots` (`lib.rs:354`), equal epochs (`lib.rs:357`) and `admit`'s `pairs.len() == epoch.slots`.
- `proof.rs:498, 507, 510` `try_into().unwrap()`: each follows `take(len)?` of that exact length.
- `proof.rs:367` `column.split_at(m)`, `proof.rs:368` `masks[EXT*i+l]`: column length is exactly `m + BLIND` from `unpack` (`proof.rs:506`).
- `proof.rs:386` `self.small.w[j]`: `cols.len() = 2 * epoch.slots <= shape.ell` by `fits`.
- `proof.rs:373, 389, 398` u64 accumulators: bounded by elements < q < 2^26 (enforced in `unpack`), `ell <= 2048` (`Shape::check`, `proof.rs:105`) and the reduction every 256 rows.
- `ring.rs:82` `assert_eq!(matrix.len(), k*k)`: all callers pass exactly `s.k` polynomials.
- `cipher.rs:127` `split_at`, `cipher.rs:135` `wraps[start..start + width*4]`, `dot[h]`, `share[h/16]`: bounded by `header_len` and `i < n`.
- `cipher.rs:106, 157` `&tape[..32]`: bounded by `t >= 16 / width` at `lib.rs:368`.
- `field.rs:28-29` asserts and table indices in `interpolate`: `keys.len() == t` after `combine`; indices are at most 65534 + 65534 into a 131070-entry table.
- `zq.rs:204, 225`, `proof.rs:99-105`, `ring.rs:19, 25`, `zq.rs:48-49`: all on the constant `Shape::standard()` and the three fixed moduli.
- `lib.rs:198, 201` and `wire.rs:16`: on the registrant's own samples.

#### C. Secret-dependent timing

The prototype puts timing out of scope: "No constant-time, secure erasure or crash-persistent one-use guarantee is provided." (`research/srpw/REPORT.md:86`). The code says the same at `src/lib.rs:4-5` ("No side-channel protection, persistent one-release guard or production sampler") and `src/field.rs:2` ("Log tables are variable-time"). There is no `subtle` or `zeroize` dependency.

#### D. `unsafe`

[READ] None: no `unsafe` block, fn or impl, no `#[allow(unsafe_code)]`, no `extern` or libc call in `src/` or `examples/`. The crate root `src/lib.rs` declares neither `#![deny(unsafe_code)]` nor `#![forbid(unsafe_code)]`; adding `#![forbid(unsafe_code)]` at `lib.rs:6` would state it.

#### What I did not read

- `src/tests.rs` and `src/proof/tests.rs` (gated at `lib.rs:522` and `proof.rs:528`) and the in-file `#[cfg(test)]` modules.
- `examples/`, beyond a grep for argv, stdin and file input.
- `REPORT.md`, `SOUNDNESS.md` and `REFEREE.md`, beyond a grep for timing, threat-model and malformed-input statements.
- `mutations.py`, `reference.py`.
- Dependencies (`sha3`, `chacha20poly1305`, `getrandom`, `libm`).
- The claim that `<[T]>::split_off(..len)` returns `None` when out of range is from the std API as I know it, not from its source.

---

## `research/silent-ole-keygen`

Files read as of 2026-12-22 03:36 EST: all of `src/` except `src/tests.rs`; newest mtimes are `protocol.rs` 21 Dec 23:07 and `mlkem.rs` 22 Dec 01:49. None changed during the read. `baseline-round2.BxjjQHgG` was not opened.

**This crate is an in-memory simulator.** No function decodes bytes from another party. A corrupt party's message is a typed Rust value that `Adversary::act(who, Msg<'_, F, K>, &Public)` mutates in place (`src/protocol.rs:140-184`). So the untrusted input is every field of `Msg`: vector lengths, `Option`s, hashes, signature bytes, and the raw integers inside field elements. `pqtr_mpc::field::F` is `F(pub u16)`, `pqtr_mpc::ext::Ext` is `Ext(pub [F; 13])` and `field::Fp<P>` is `Fp(pub u32)`, so an adversary can write a non-canonical element directly.

**Answer to "which function first sees another party's fields, and what happens for each malformed case":** `protocol::run` and `Session::release`, at each `adv.act` call. Wrong lengths, withheld openings, bad hashes and bad signatures all end in a blamed abort or a rejected share. A field element ≥ 3329 is not checked anywhere, and that case reaches a panic (B1).

#### A. Entry points

- [READ] `protocol::run` at `src/protocol.rs:523`. Each `adv.act` call and what follows it:
  - `:648` `Msg::Products(&mut ProductOpen)` and `:660` `Msg::ProductsOpening(&mut Option<..>)`. A withheld opening, wrong lengths of `w`, `total`, `c` or `c[l]`, or a hash that differs from the commitment is filtered at `:669-680` and returns `Outcome::Abort` at stage Products, blaming the member. A non-canonical `F` is not checked (B1).
  - `:694` `Msg::ZeroOpenings(&mut Vec<MuProof>)`. A wrong count, wrong `value` or `path` length, or bad path makes `MuProof::verifies` (`:110`) return false, giving `Abort(Products)` with blame at `:707-717`.
  - `:775` `Msg::Deal { share }`. Any value is accepted and the deviation is noted; it is caught later by `degree_check` (`:442`, returns `Option`), giving the audit abort at `:980`.
  - `:829` `Msg::DealOpening { salt }`. A mismatch gives `Abort(Deal)` blaming the dealer at `:832`.
  - `:875` `Msg::ConvOpen(&mut Vec<F>)`: resized to `keys * conv` at `:876`.
  - `:916` `Msg::ShareCommit`: resized at `:917-918`.
  - `:958` `Msg::Fingerprint`: resized at `:959-960`.
  - `:1027` `Msg::Sigma` and `:1039` `Msg::SigmaOpening(&mut Option<K>)`. `None` or a hash mismatch gives `Abort(Mac)` with blame at `:1048-1054`; a non-zero sum gives the audit abort at `:1058`.
  - `:1074` `Msg::TOpen(&mut Option<TOpen>)`. `None`, wrong lengths, a bad signature, or a failed commitment or fingerprint check puts the validator in `bad_output_shares`; more than f of them gives `Outcome::Stalled`.
  - `:592` `Msg::SeedOpening(&mut bool)`: `false` gets the validator blamed.
  - `:516` `Msg::Signature { signature: &mut Vec<u8> }` in `authenticate` (`:500`, returns bool). Any bytes of any length are safe: `pqtr_core::sig::VerifyKey::verify` returns false on a wrong length (`crates/pqtr-core/src/sig.rs:34`).
- [READ] `Session::release(&mut self, key, adv) -> Option<(Vec<F>, BTreeSet<usize>)>` at `protocol.rs:1163`, with `Msg::Release(&mut Option<Release>)` at `:1177`. `None`, a wrong `stored` length, a bad signature or a failed check marks the post bad; fewer than 2f+1 good posts returns `None`.
- [READ] `protocol::check_products` (pub, `:455`, returns bool). It indexes `m.c[l][k]` and `member[z]` without checking shape; `run` guarantees the shape through `:669-680` and `:707`. A direct local caller has no such guard.
- [READ] `DealtPcg::audit` at `src/pcg.rs:632`. It replays each pair's `Log` through `PairSetup::replay` and `Wire::deliver` (`src/setup.rs:89`), returning `CorrAudit::{Consistent, Deviators, BadSource}`.
  - Recorded replacement values are any `u128`. Field messages are reduced `% 3329` at `setup.rs:139` and choices by `!= 0` at `:129`.
  - Surplus or out-of-order edits give `Err(())` from `Wire::finish` (`setup.rs:78`) and so `BadSource`. A bad signature gives `BadSource`; a seed that does not match its commitment gives `Deviators`.
  - Today `logs`, `seeds` and `signatures` are private fields built in-process. The only adversary handle on setup is one `Tamper`/`Fault` passed to `DealtPcg::deal`, `from_seeds` or `prefixes`.
- [READ] `ot::answer` and `ot::shift` at `src/ot.rs:47, 25` receive the peer's two base-OT public keys. Both sides run inside `extend` (`ot.rs:62`), and `Channel::send` only hashes bytes, so no adversary-settable value reaches them now.
- [READ] `dpf::full_eval_add` (pub, `src/dpf.rs:198`) takes a `DpfKey` with pub fields. Its only caller is `pcg.rs:385`, with keys built in-process.
- [READ] `mlkem::encapsulation_key` and `decapsulation_key` at `src/mlkem.rs:56, 72` take `&[F]` produced by the protocol.
- Examples: 1 (`examples/measure.rs`), which reads argv (lines 45, 51, 54, 146, 197; `.expect("log_n")` at 45).

#### B. Panics reachable from untrusted input

**B1. Non-canonical field element in a message.** No check that `F.0 < 3329` (or `Fp.0 < P`) exists between any `adv.act` and the arithmetic.

- (a) [READ; the step "the aggregate check still passes" is hand arithmetic, not executed] `src/field.rs:80`, `<F as PrimeField>::canonical_root_inv`: `TABLE[self.0 as usize]` on a 3329-entry table, called at `protocol.rs:732` on `y[k]`.
  - Untrusted value: `ProductOpen.w[k]` of one corrupt committee member.
  - Input: in `Msg::Products`, set `w[k] = F(w[k].0 + 3329)` for a few low-numbered slots and open the same value.
  - Lengths and hash pass `:669-680`.
  - At `:688`, `F::add` calls `normalize`, which subtracts q once, so `y[k].0` stays in [3329, 6656] whenever the unreduced partial sum is ≥ 3329. That is about half of the touched slots when the corrupt member is last in committee order.
  - `check_products` (`:719`) passes: `pqtr-mpc`'s Barrett `Mul` maps inputs below 2q to a congruent value below 2q, and `x * inv` with canonical `x` comes out canonical, so `balance` is unchanged.
  - `:732` then indexes out of bounds.
  - Remote party can panic the process, in every profile.
- (b) [READ] Debug and test profiles only (`[profile.test]` sets only `opt-level`, so overflow checks stay on). `w[0] = F(65535)` overflows `self.0 + b.0` at `crates/pqtr-mpc/src/field.rs:88` through `protocol.rs:688`. `total[0] = F(65535)` underflows `self.0 + Q - b.0` at `pqtr-mpc/src/field.rs:95` through `protocol.rs:460`. Remote party can panic the process in those profiles; release wraps and continues with wrong values.
- [INFERRED, same pattern, not traced one by one] The same overflow applies to `ConvOpen` (`:887`), `Sigma` (`:1058`), `TOpen.blind` (`:1113`), `Release.blind` (`:1205`), `Fingerprint` (`:446, 451`), `Deal` shares (`:851`), and `Fp` (`src/field.rs:116, 122`).
- [READ] A `TOpen.public` or `Release.stored` value in [3329, 6657] passes the fingerprint check, because `scale` returns the canonical product. A second encoding of the same share is therefore accepted.
- Suggested fix:
  - Add `fn is_canonical(self) -> bool` to `field::PrimeField` (`F`: `self.0 < 3329`; `Fp`: `self.0 < P`) and a limb-wise equivalent on `ExtField`.
  - Check it where each message is accepted: in the filter at `protocol.rs:671-677` (blame as unopened); in `MuProof::verifies`; after `adv.act` for `Deal`, `ConvOpen`, `Fingerprint` and `Sigma` (blame the sender with `direct(stage, ..)`); in the `valid` closures at `:1077` and `:1181`.
  - Make `canonical_root_inv` total with `TABLE.get(self.0 as usize)`.
  - Any later byte decoder should reject ≥ q as `pqtr_mpc::ring::decode_canonical` does.

**B2.** [READ] `protocol.rs:1166`, `Session::release`: `self.stored[0][key]`. `stored` is empty unless the outcome is `Keys` (`session(..)` at `:569-586` sets it to `Vec::new()`), and `key >= keys` is also out of range. Only a local caller can, by calling `release` on a session that aborted or stalled; a corrupt party can cause that state. Suggested fix: `let Some(len) = self.stored.first().and_then(|s| s.get(key)).map(Vec::len) else { return None };`.

**B3.** [READ] `src/ot.rs:28`, `shift`: `assert!(ring::decode_canonical(&pk[..1152], &mut t))`. Not reachable from any adversary-settable value today, since both keys come from `request` in the same call (`ot.rs:79-83`). Once the two sides are separated, `answer` would be the function that first sees the peer's keys, and a key with a coefficient ≥ 3329 would panic the sender. Suggested fix: `shift` returns `Option<Key>`, `answer` returns `Option`, and `extend` reports the base-OT sender.

**B4.** [READ] `src/dpf.rs:214` (`key.cw_t[level]`), `:235` (`key.last[e]`), `:238` (`out[l][base + leaf*slots + p]`). A `DpfKey` with `cw_t` shorter than `cw_seed`, `last` shorter than `slots * out.len()`, or `out` rows shorter than `base + 2^depth * slots` panics. `cw_seed.len()` also sets the 2^depth allocation with no bound. Only a local caller can. If keys ever arrive from a peer or dealer, a `DpfKey::check(depth, leaf_len) -> bool` before evaluation would cover it; `:210` is only a `debug_assert`.

**B5.** Local configuration and test-injector items; only a local caller can:
- [READ] `setup.rs:169, 291`: asserts on an unconsumed `Fault` (`Fault.side >= 2`, or a `Level`/`StringCorrection` fault when `depth() == 0`). `Tamper` and `Fault` are pub and not `cfg(test)`.
- [READ] `pcg.rs:502, 609, 633`: `prefixes` ordering, `unreachable!`, and `pub stats.pairs` compared against `logs`.
- [READ] `rng.rs:50`: `u64::MAX % n` with n = 0, reached when `QaParams.log_t > log_n` makes `coset()` zero.
- [READ] `pcg.rs:59`: `log_n - log_t` underflow.
- [READ] `protocol.rs:531, 534` asserts; `:536` `slots - blind_slots()`; `:315` `(n - 1) / 3` with n = 0; `:945` `stored[0][0]` with `keys == 0`.
- [READ] `corr.rs:74, 86`.
- [READ] `mlkem.rs:44` `vals[..768]`; `mlkem.rs:58, 74`, where `ring::encode` asserts length (`pqtr-mpc/src/ring.rs:49`).
- [INFERRED] `ot.rs:203` `self.tx[i]` if `QaParams::draws` undercounts; the count was not verified against the schedule.

Checked and bounded (not findings):
- `protocol.rs:687, 737, 1058, 1133, 1218` `unwrap()`: bounded by the `unopened`, `roots.is_none()` and `good` filters just above each.
- `:465, 471, 688`: bounded by `:669-680` and `:707`.
- `:887, 975, 1105, 1113, 1198, 1205`: bounded by the `resize` calls at `:876, 917-918, 959-960`.
- `:1092` `p.public[k]`: bounded by the length tests at `:1078-1080` short-circuiting first.
- `:443` `points[..deg+1]`: n ≥ 2f+1.
- `field.rs:96` `expect("EXT_DEG limbs")`: every caller passes exactly `K::DEG` limbs.
- `hash_products` (`:650`) and the Zeros body (`:697-704`) hash a message before its lengths are checked. In this simulator the adversary allocated those vectors itself.

#### C. Secret-dependent timing

`REPORT.md` has no sentence putting timing in or out of scope: a grep for constant-time, side-channel, timing and zeroize finds only measurement timings. The closest scope statement is `REPORT.md:407`: "It does not implement a production network, a maliciously secure OT extension, or an active-security proof." The crate does not depend on `subtle` or `zeroize`. One line (`ot.rs:101`) uses a mask in place of a branch. The dependency `pqtr-mpc` states that its `F` and `Ext` arithmetic is constant-time.

Suspects for the owner, all [READ]:
- `src/rng.rs:49-57`, `Rng::below`: rejection loop and `x % n` on every secret draw (noise coefficients, noise positions, MAC key, OT pads).
- `src/pcg.rs:110-115` with `field.rs:186-188`, `L5::is_zero`: early-exit `.all()` and a resampling loop on secret noise coefficients.
- `src/pcg.rs:134-136`, `expand_own`: write index `k * coset + e.pos[blk][k]` is the secret noise position.
- `src/field.rs:227, 231, 232`, `L5::mul`: `% q` on secret limbs. The divisor is constant; the dependency's stated rule is "no `%`".
- `src/setup.rs:198, 217`: `if bit { correction } else { 0 }` on a bit of the receiver's secret (a noise coefficient limb, `tau`, or a noise-position bit).
- `src/setup.rs:264`: `if bits[i] { diff[i] } else { 0 }` on a bit of the secret position `alpha`.
- `src/dpf.rs:169` (`if t { scw } else { 0 }`) and `:234` (`if t { v = v + key.last[e] }`): branches on a party's control bits.
- `src/ot.rs:43` (`keys[choice] = ..`) and `:87` (`replies[bit]`): indexed by a bit of the IKNP secret `s`.
- `src/ot.rs:126` (`if Some(i) != missing`), `:174-176`, `:181`, `:187`: branch and indices on the receiver's secret punctured point.
- `field.rs:80` and `protocol.rs:466, 689, 725` act on opened values and are not secret-dependent. Hash, commitment and sigma comparisons in `protocol.rs` are on values already public at that point.

Secrets not zeroized (nothing in this crate zeroizes, although `pqtr-mpc`'s `F` and `Ext` implement `Zeroize`):
- `MemberCorr` vectors (`corr.rs:13-21`);
- `DealtPcg.seeds` (`pcg.rs:268`);
- `Identities.sign` (`auth.rs:34`);
- `RandomOt { tx, rx, delta }` (`ot.rs:136-142`);
- `Session.stored` and `stored_blind` (`protocol.rs:345-346`);
- the `[u8; 2400]` decapsulation key and `z` (`mlkem.rs:65-79`).

Also: `Session.debug_signs` (pub, `protocol.rs:342`) and `debug_stored_shares` (`:1224`) expose reconstructed secrets in non-test library code.

#### D. `unsafe`

[READ] None: no `unsafe` block, fn or impl, no `#[allow(unsafe_code)]`, no `extern` or libc call in `src/` or `examples/`. The crate root declares `#![forbid(unsafe_code)]` at `src/lib.rs:5`. The only `allow` attributes are `clippy::too_many_arguments` (`protocol.rs:499`, `pcg.rs:448`). `.cargo/config.toml` passes `--cfg aes_armv8` on aarch64, which selects the hardware-intrinsics path inside the `aes` dependency; that unsafe code is in the dependency.

#### What I did not read

- `baseline-round2.BxjjQHgG` (excluded as instructed); `out/`, `scripts/`, `target/`.
- `src/tests.rs` (gated at `lib.rs:18`) and the in-file `#[cfg(test)]` modules.
- `examples/measure.rs`, beyond a grep for argv.
- `REPORT.md` and `NEXT-STEPS.md`, beyond a grep for scope statements plus `REPORT.md:338` and `:405-407`.
- `pqtr-mpc`, beyond `src/field.rs:1-100`, the `frobenius`, `inv`, `scale`, `Add`, `Sub`, `Mul` parts of `src/ext.rs`, and `src/ring.rs:48-75`. `ring::ntt` and `Matrix::expand`/`apply` are unread.
- `pqtr-core`, beyond `src/sig.rs:1-48`.
- `cryprot-codes`: the length requirements of `ExConvCode::dual_encode` at `ot.rs:189-192` are unchecked.
- `libcrux-ml-kem`, `blake3`, `aes`, `fips204`.
- B1(a) was traced by reading and hand arithmetic, not executed, since no cargo command was allowed.
