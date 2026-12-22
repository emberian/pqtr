# Domain-separation tags

Every hash, XOF, signature context and wire tag in the tree, by crate, with what is wrong with
them as a set. The tables are generated: `python3 scripts/domain-tags.py` prints them from the
tracked Rust sources (library code only; the script says what it counts as test code).
`python3 scripts/domain-tags.py --check` fails while any tag is used by more than one crate.
The findings are written by hand from the tables and from reading the call sites named.
Last regenerated at commit `cd42b48` on 2026-12-22.

## Findings

**1. One tag is used by three crates, and none of them is the crate it names.**
`pqtr/mpc/v2/z` is the tag of the earlier derivation of ML-KEM's implicit-rejection value,
`z = SHAKE256(tag, ek, s-hat)`. `pqtr-mpc` no longer contains it (it takes `z` from shared
randomness, `release::z_from_shared`). Three prototypes still compute it:
`research/bitslot-keygen/src/key.rs`, `research/sampled-dealing/slotkeys/src/slot.rs` and
`research/silent-ole-keygen/src/mlkem.rs`. Each is marked at the top of its crate as describing
the earlier scheme. The three compute the same function of the same inputs, so this is one
derivation written three times, not three uses that could be confused with each other.

**2. `pqtr/v2/sched` is written in two crates.** `pqtr-sched` defines it
(`src/envelope.rs`, private) and `research/function-release-rs/src/mask.rs` repeats the literal
to build the same header. The two must stay equal for function-release to interoperate with the
envelope code, and nothing checks that: `pqtr-sched` should export the constant, or the header
builder, and function-release should use it.

**3. A family name does not say which crate owns it.** `pqtr/v1/*` is `pqtr-core` (slot
encoding, Merkle leaf and node, key commitment). `pqtr/v2/*` is `pqtr-sched` (41 tags), plus one
tag of `pqtr-mpc`: the release vote's wire tag `pqtr/v2/rvot` (`crates/pqtr-mpc/src/bft.rs`),
while everything else in `pqtr-mpc` is `pqtr/mpc/v2/*` (and three `pqtr/mpc/v1/beacon-*`). No two of
these are equal today. The next tag added under `pqtr/v2/` by either crate is checked by nobody
against the other crate's list except by this document's `--check`.

**4. Six families carry no version** (table "Tags with no version segment"): `bitslot/*`
(beside `pqtr/bitslot/v2/root` in the same crate), `c1nm/*`, `ef/*` (24 tags, beside
`ef/private/v0` and `ef/share/v0`), `sparse/*`, `pqtr/sparse/ivrf/` and
`pqtr/clearing-price-demo/slot`. A change to what one of these hashes cannot be told apart
from the old meaning by its tag.

**5. Tags that are prefixes of other tags, under hashes that concatenate.**
`pqtr_core::{keccak, sha3_256, shake256}` hash the concatenation of their parts with no length
framing ("Callers supply unambiguous field boundaries"). Where the tag is the first part and
the next part is not of fixed length, `tag ‖ data` under a short tag can equal `longer-tag ‖
data'`. The table "Tags that are a prefix of another tag in the same crate" lists the 22 short
tags with this shape. Each pair is safe exactly when the bytes after the shorter tag cannot
begin with the longer tag's suffix: true where the next part is a 32-byte hash and the total
lengths differ, not checked here pair by pair. `pqtr-mpc`'s `Ext::sample_shake` and
`pq-shuffle`'s `Stream::new` frame every part with its length and are not affected. The
cheapest repair is a rule: no tag is a prefix of another (end each tag with a byte that occurs
in no tag, or hash `len(tag) ‖ tag`).

**6. Bare labels hashed with no crate tag in front.** Most bare labels in the last table are
sub-labels inside a framed, tagged stream (`Tape::new(session, seed, b"coin")` under
`pqtr/mpc/v2/tape`; `Stream::new(b"pair", ..)` under `pqtr/shuffle/v1/stream`;
`h(b"wots", ..)` under `pqtr/sparse/ivrf/`). These are not:

| crate | call | where |
|---|---|---|
| sampled-dealing/sparse | `keccak(&[b"pair-master", ..])`, `keccak(&[b"pair-key", ..])`, `keccak(&[b"key-commit", ..])`, `shake256(&[b"junk", seed])` | `src/dealing.rs` |
| pq-shuffle-rs | `sha3_256(&[b"pki", seed])`, `sha3_256(&[b"secret", seed, i])`, `sha3_256(&[b"key", i])` | `src/online.rs`, `src/main.rs` (harness seeds) |
| function-release-rs | `sha3_256(&[b"another seed", seed])`; `shake256(&[seed, b"bytes", counter])` (the label follows the secret) | `src/prep.rs`, `src/draw.rs` |
| sampled-dealing/slotkeys | `shake256(input ‖ b"salt")` (the label is a suffix) | `src/deal.rs` |
| pqtr-tske | `Xof::new(&[b"fq_vec", [len]])` | `src/field.rs` (a self-test of the stream reader) |

`sparse` also uses `sparse/pair-key` as a Merkle-leaf tag and bare `pair-key` as a key
derivation label: two different functions one character class apart.

**7. Signature contexts.** ML-DSA is always called through `pqtr_core::sig` with a context
string. One context for every signed message of the crate, with the message kind in the
digest: `pqtr/tske/v1` (pqtr-tske), `silent-ole-keygen/1`, `pqtr/bitslot/v2/root`,
`pqtr/frel/v1/round-root`, `pqtr/shuffle/v1/round-root`, `slotkeys/v1/post`. Two contexts in
pqtr-mpc (`pqtr/mpc/v2/round-root`, `pqtr/mpc/v2/bft-vote`). One context per message type in
pqtr-c1 (`T::CTX`: `c1v2/pre`, `rel`, `vk`, `vote`, `proposal`, `deal-header`, `complaint`,
`answer`, `pair-key`). `research/ef-mempool-a` passes a caller-supplied context through
(`src/slot.rs`, `src/private.rs`). pqtr-sched signs with its own one-time signatures
(`src/ots.rs`), not ML-DSA. No two crates share a context string, so an ML-DSA signature made
for one crate's message does not verify as another's under the same key.

## Tags by crate

260 tags and 89 bare labels in library code.

### bitslot-keygen

Families: `bitslot` (13), `pqtr/bitslot` (1), `pqtr/mpc` (1).

| tag | where |
|---|---|
| `bitslot/A` | research/bitslot-keygen/src/key.rs:41 |
| `bitslot/beta` | research/bitslot-keygen/src/dealing.rs:161 |
| `bitslot/checkpoint` | research/bitslot-keygen/src/coin.rs:49 |
| `bitslot/coin` | research/bitslot-keygen/src/coin.rs:64 |
| `bitslot/confirm` | research/bitslot-keygen/src/stripes.rs:139 |
| `bitslot/flip` | research/bitslot-keygen/src/key.rs:43 |
| `bitslot/free` | research/bitslot-keygen/src/seeded.rs:34 |
| `bitslot/key` | research/bitslot-keygen/src/key.rs:24 |
| `bitslot/project` | research/bitslot-keygen/src/opening.rs:179 |
| `bitslot/rho` | research/bitslot-keygen/src/dealing.rs:125 |
| `bitslot/shuffle` | research/bitslot-keygen/src/key.rs:49 |
| `bitslot/t` | research/bitslot-keygen/src/opening.rs:23 |
| `bitslot/v2/leaf` | research/bitslot-keygen/src/wire.rs:83 |
| `pqtr/bitslot/v2/root` | research/bitslot-keygen/src/wire.rs:51 |
| `pqtr/mpc/v2/z` | research/bitslot-keygen/src/key.rs:176 |

### c1-nonce-matrix

Families: `c1nm` (6).

| tag | where |
|---|---|
| `c1nm/H_u` | research/c1-nonce-matrix/src/lib.rs:530 |
| `c1nm/H_x` | research/c1-nonce-matrix/src/lib.rs:539 |
| `c1nm/W` | research/c1-nonce-matrix/src/lib.rs:447 |
| `c1nm/measure` | research/c1-nonce-matrix/src/bin/c1nm_measure.rs:79 |
| `c1nm/rel` | research/c1-nonce-matrix/src/lib.rs:616 |
| `c1nm/w-cert` | research/c1-nonce-matrix/src/lib.rs:433 |

### demo/clearing-price

Families: `pqtr/clearing-price-demo` (1).

| tag | where |
|---|---|
| `pqtr/clearing-price-demo/slot` | demo/clearing-price/wasm/src/lib.rs:149 |

### ef-mempool-a

Families: `ef` (26).

| tag | where |
|---|---|
| `ef/block` | research/ef-mempool-a/src/chain.rs:119 |
| `ef/body` | research/ef-mempool-a/src/shares.rs:153, research/ef-mempool-a/src/shares.rs:259 |
| `ef/coefficients` | research/ef-mempool-a/src/shares.rs:129 |
| `ef/coins` | research/ef-mempool-a/src/shares.rs:141, research/ef-mempool-a/src/shares.rs:269 |
| `ef/etx` | research/ef-mempool-a/src/chain.rs:287 |
| `ef/etx-context` | research/ef-mempool-a/src/chain.rs:270 |
| `ef/header` | research/ef-mempool-a/src/chain.rs:140 |
| `ef/pad` | research/ef-mempool-a/src/shares.rs:107 |
| `ef/pad-hash` | research/ef-mempool-a/src/shares.rs:111 |
| `ef/pad-release` | research/ef-mempool-a/src/shares.rs:287 |
| `ef/private/body` | research/ef-mempool-a/src/private.rs:317, research/ef-mempool-a/src/private.rs:557 |
| `ef/private/coefficients` | research/ef-mempool-a/src/private.rs:183 |
| `ef/private/etx` | research/ef-mempool-a/src/private.rs:393 |
| `ef/private/holding` | research/ef-mempool-a/src/private.rs:656 |
| `ef/private/leaf` | research/ef-mempool-a/src/private.rs:160 |
| `ef/private/member-key` | research/ef-mempool-a/src/private.rs:156 |
| `ef/private/node` | research/ef-mempool-a/src/private.rs:244 |
| `ef/private/response` | research/ef-mempool-a/src/private.rs:680 |
| `ef/private/transport` | research/ef-mempool-a/src/private.rs:171 |
| `ef/private/v0` | research/ef-mempool-a/src/private.rs:48 |
| `ef/private/wrap` | research/ef-mempool-a/src/private.rs:164 |
| `ef/refusal` | research/ef-mempool-a/src/slot.rs:125 |
| `ef/share/v0` | research/ef-mempool-a/src/shares.rs:33 |
| `ef/stamp` | research/ef-mempool-a/src/ticketbound.rs:49 |
| `ef/ticket` | research/ef-mempool-a/src/chain.rs:30 |
| `ef/ticket-key` | research/ef-mempool-a/src/ticketbound.rs:110 |

### function-release-rs

Families: `frel` (2), `pqtr/frel` (15), `pqtr/v2` (1).

| tag | where |
|---|---|
| `frel/keyed/v1` | research/function-release-rs/src/draw.rs:28 |
| `frel/sim/v1` | research/function-release-rs/src/draw.rs:16 |
| `pqtr/frel/v1/leaf` | research/function-release-rs/src/net.rs:49 |
| `pqtr/frel/v1/payment` | research/function-release-rs/src/world.rs:97 |
| `pqtr/frel/v1/pki` | research/function-release-rs/src/net.rs:119 |
| `pqtr/frel/v1/prep-audit` | research/function-release-rs/src/prep.rs:533 |
| `pqtr/frel/v1/prep-coin` | research/function-release-rs/src/prep.rs:254 |
| `pqtr/frel/v1/prep-coins` | research/function-release-rs/src/prep.rs:1076 |
| `pqtr/frel/v1/prep-commit` | research/function-release-rs/src/prep.rs:264 |
| `pqtr/frel/v1/prep-deal` | research/function-release-rs/src/prep.rs:280 |
| `pqtr/frel/v1/prep-session` | research/function-release-rs/src/prep.rs:875 |
| `pqtr/frel/v1/registry` | research/function-release-rs/src/world.rs:57 |
| `pqtr/frel/v1/round-root` | research/function-release-rs/src/net.rs:24 |
| `pqtr/frel/v2/answer` | research/function-release-rs/src/mask.rs:377 |
| `pqtr/frel/v2/answer-tag` | research/function-release-rs/src/mask.rs:406, research/function-release-rs/src/mask.rs:418 |
| `pqtr/frel/v2/order` | research/function-release-rs/src/mask.rs:335 |
| `pqtr/frel/v2/policy` | research/function-release-rs/src/mask.rs:323 |
| `pqtr/v2/sched` | research/function-release-rs/src/mask.rs:251 |

### pq-shuffle-rs

Families: `pqtr/shuffle` (13).

| tag | where |
|---|---|
| `pqtr/shuffle/v1/ask` | research/pq-shuffle-rs/src/online.rs:256 |
| `pqtr/shuffle/v1/buyer` | research/pq-shuffle-rs/src/mint.rs:55 |
| `pqtr/shuffle/v1/challenge` | research/pq-shuffle-rs/src/prep.rs:288 |
| `pqtr/shuffle/v1/coin` | research/pq-shuffle-rs/src/prep.rs:284 |
| `pqtr/shuffle/v1/committee` | research/pq-shuffle-rs/src/net.rs:281 |
| `pqtr/shuffle/v1/input` | research/pq-shuffle-rs/src/online.rs:253 |
| `pqtr/shuffle/v1/leaf` | research/pq-shuffle-rs/src/net.rs:101 |
| `pqtr/shuffle/v1/mac` | research/pq-shuffle-rs/src/net.rs:497 |
| `pqtr/shuffle/v1/mac-key` | research/pq-shuffle-rs/src/net.rs:468 |
| `pqtr/shuffle/v1/pad` | research/pq-shuffle-rs/src/net.rs:330 |
| `pqtr/shuffle/v1/pad-tag` | research/pq-shuffle-rs/src/net.rs:375 |
| `pqtr/shuffle/v1/round-root` | research/pq-shuffle-rs/src/net.rs:34 |
| `pqtr/shuffle/v1/stream` | research/pq-shuffle-rs/src/draw.rs:16 |

### pqtr-c1

Families: `c1v2` (44).

| tag | where |
|---|---|
| `c1v2/H_R` | crates/pqtr-c1/src/v3s.rs:176 |
| `c1v2/H_R/expand` | crates/pqtr-c1/src/v3s.rs:191 |
| `c1v2/H_a` | crates/pqtr-c1/src/ring.rs:150 |
| `c1v2/H_id` | crates/pqtr-c1/src/ring.rs:160 |
| `c1v2/H_t` | crates/pqtr-c1/src/ring.rs:155 |
| `c1v2/aead-ad` | crates/pqtr-c1/src/ibe.rs:199 |
| `c1v2/answer` | crates/pqtr-c1/src/dealing.rs:217 |
| `c1v2/block-id` | crates/pqtr-c1/src/consensus.rs:24 |
| `c1v2/certify-seed` | crates/pqtr-c1/src/release.rs:268 |
| `c1v2/complaint` | crates/pqtr-c1/src/dealing.rs:189 |
| `c1v2/consensus-domain` | crates/pqtr-c1/src/consensus.rs:46 |
| `c1v2/dc` | crates/pqtr-c1/src/consensus.rs:146 |
| `c1v2/deal-header` | crates/pqtr-c1/src/dealing.rs:117 |
| `c1v2/dkg` | crates/pqtr-c1/src/v3s.rs:49 |
| `c1v2/enc-coins` | crates/pqtr-c1/src/ibe.rs:218 |
| `c1v2/env` | crates/pqtr-c1/src/dealing.rs:284 |
| `c1v2/env-leaf` | crates/pqtr-c1/src/dealing.rs:292 |
| `c1v2/fo` | crates/pqtr-c1/src/ibe.rs:183 |
| `c1v2/id:` | crates/pqtr-c1/src/release.rs:21 |
| `c1v2/mpk` | crates/pqtr-c1/src/ibe.rs:67 |
| `c1v2/os-rng` | crates/pqtr-c1/src/gauss.rs:59 |
| `c1v2/outcome` | crates/pqtr-c1/src/consensus.rs:32 |
| `c1v2/pair-key` | crates/pqtr-c1/src/msg.rs:165 |
| `c1v2/pool-record` | crates/pqtr-c1/src/release.rs:89 |
| `c1v2/pre` | crates/pqtr-c1/src/release.rs:114 |
| `c1v2/prep` | crates/pqtr-c1/src/v3s.rs:50 |
| `c1v2/proposal` | crates/pqtr-c1/src/consensus.rs:91 |
| `c1v2/rel` | crates/pqtr-c1/src/release.rs:140 |
| `c1v2/rho` | crates/pqtr-c1/src/validator.rs:80 |
| `c1v2/rho_a` | crates/pqtr-c1/src/validator.rs:85 |
| `c1v2/rho_t` | crates/pqtr-c1/src/validator.rs:85 |
| `c1v2/roster` | crates/pqtr-c1/src/msg.rs:71 |
| `c1v2/rs-combine` | crates/pqtr-c1/src/shamir.rs:372 |
| `c1v2/setup/pair` | crates/pqtr-c1/src/msg.rs:211 |
| `c1v2/setup/sig` | crates/pqtr-c1/src/msg.rs:208 |
| `c1v2/signed` | crates/pqtr-c1/src/msg.rs:157 |
| `c1v2/sim-seed` | crates/pqtr-c1/src/sim.rs:259 |
| `c1v2/ske` | crates/pqtr-c1/src/dealing.rs:275 |
| `c1v2/slot:` | crates/pqtr-c1/src/release.rs:33 |
| `c1v2/v3s-leaf` | crates/pqtr-c1/src/v3s.rs:345 |
| `c1v2/validator-seed` | crates/pqtr-c1/src/sim.rs:267 |
| `c1v2/vk` | crates/pqtr-c1/src/release.rs:172 |
| `c1v2/vote` | crates/pqtr-c1/src/consensus.rs:65 |
| `c1v2/w` | crates/pqtr-c1/src/release.rs:154 |

### pqtr-core

Families: `pqtr/v1` (4).

| tag | where |
|---|---|
| `pqtr/v1/key-commit` | crates/pqtr-core/src/body.rs:21 |
| `pqtr/v1/leaf` | crates/pqtr-core/src/merkle.rs:6 |
| `pqtr/v1/node` | crates/pqtr-core/src/merkle.rs:10 |
| `pqtr/v1/slot` | crates/pqtr-core/src/lib.rs:57 |

### pqtr-mpc

Families: `pqtr/mpc` (33), `pqtr/v2` (1).

| tag | where |
|---|---|
| `pqtr/mpc/v1/beacon-cr-commit` | crates/pqtr-mpc/src/beacon.rs:50 |
| `pqtr/mpc/v1/beacon-cr-out` | crates/pqtr-mpc/src/beacon.rs:106 |
| `pqtr/mpc/v1/beacon-vdf-out` | crates/pqtr-mpc/src/beacon.rs:151 |
| `pqtr/mpc/v1/bft-precommit` | crates/pqtr-mpc/src/bft.rs:158 |
| `pqtr/mpc/v1/commit-cert` | crates/pqtr-mpc/src/bft.rs:276 |
| `pqtr/mpc/v1/dk-beacon` | crates/pqtr-mpc/src/beacon.rs:176 |
| `pqtr/mpc/v1/harness-epoch` | crates/pqtr-mpc/src/bft.rs:734 |
| `pqtr/mpc/v1/roster-seed` | crates/pqtr-mpc/src/bft.rs:112 |
| `pqtr/mpc/v1/slot-body-key` | crates/pqtr-mpc/src/bft.rs:648, crates/pqtr-mpc/src/bft.rs:674 |
| `pqtr/mpc/v1/slot-rho` | crates/pqtr-mpc/src/beacon.rs:163 |
| `pqtr/mpc/v1/vdf-init` | crates/pqtr-mpc/src/beacon.rs:126 |
| `pqtr/mpc/v1/vdf-step` | crates/pqtr-mpc/src/beacon.rs:128 |
| `pqtr/mpc/v2/bft-vote` | crates/pqtr-mpc/src/bft.rs:26 |
| `pqtr/mpc/v2/coin` | crates/pqtr-mpc/src/protocol.rs:1301 |
| `pqtr/mpc/v2/coins` | crates/pqtr-mpc/src/protocol.rs:1385 |
| `pqtr/mpc/v2/deal-stream` | crates/pqtr-mpc/src/protocol.rs:751 |
| `pqtr/mpc/v2/gamma` | crates/pqtr-mpc/src/protocol.rs:1435 |
| `pqtr/mpc/v2/gamma-sq` | crates/pqtr-mpc/src/protocol.rs:1438 |
| `pqtr/mpc/v2/joint-rs` | crates/pqtr-mpc/src/release.rs:242 |
| `pqtr/mpc/v2/keygen` | crates/pqtr-mpc/src/lib.rs:237 |
| `pqtr/mpc/v2/msg` | crates/pqtr-mpc/src/protocol.rs:199 |
| `pqtr/mpc/v2/pair-mask` | crates/pqtr-mpc/src/protocol.rs:739 |
| `pqtr/mpc/v2/pk-filler-rho` | crates/pqtr-mpc/src/packed.rs:277 |
| `pqtr/mpc/v2/pki` | crates/pqtr-mpc/src/protocol.rs:436 |
| `pqtr/mpc/v2/pool` | crates/pqtr-mpc/src/pool.rs:65 |
| `pqtr/mpc/v2/pool-entry` | crates/pqtr-mpc/src/pool.rs:27 |
| `pqtr/mpc/v2/refresh` | crates/pqtr-mpc/src/pool.rs:210 |
| `pqtr/mpc/v2/release-guard` | crates/pqtr-mpc/src/guard.rs:62 |
| `pqtr/mpc/v2/release-vote` | crates/pqtr-mpc/src/bft.rs:313 |
| `pqtr/mpc/v2/reshare` | crates/pqtr-mpc/src/pool.rs:269 |
| `pqtr/mpc/v2/round-root` | crates/pqtr-mpc/src/protocol.rs:418, crates/pqtr-mpc/src/protocol.rs:442 |
| `pqtr/mpc/v2/tape` | crates/pqtr-mpc/src/protocol.rs:779 |
| `pqtr/mpc/v2/validator-key` | crates/pqtr-mpc/src/bft.rs:76 |
| `pqtr/v2/rvot` | crates/pqtr-mpc/src/bft.rs:300 |

### pqtr-sched

Families: `pqtr/v2` (41).

| tag | where |
|---|---|
| `pqtr/v2/admission-spend` | crates/pqtr-sched/src/mint.rs:47 |
| `pqtr/v2/admission-spend-ref` | crates/pqtr-sched/src/mint.rs:334 |
| `pqtr/v2/body` | crates/pqtr-sched/src/envelope.rs:188 |
| `pqtr/v2/coefficients` | crates/pqtr-sched/src/envelope.rs:178 |
| `pqtr/v2/context` | crates/pqtr-sched/src/envelope.rs:162, crates/pqtr-sched/src/envelope.rs:330, crates/pqtr-sched/src/linear.rs:519 |
| `pqtr/v2/encapsulation` | crates/pqtr-sched/src/envelope.rs:183 |
| `pqtr/v2/ggm` | crates/pqtr-sched/src/master.rs:87 |
| `pqtr/v2/linear` | crates/pqtr-sched/src/linear.rs:76 |
| `pqtr/v2/linear-batch` | crates/pqtr-sched/src/linear.rs:598 |
| `pqtr/v2/linear-coeff` | crates/pqtr-sched/src/linear.rs:565 |
| `pqtr/v2/linear-combine` | crates/pqtr-sched/src/linear.rs:313 |
| `pqtr/v2/linear-mask` | crates/pqtr-sched/src/linear.rs:562 |
| `pqtr/v2/linear-order` | crates/pqtr-sched/src/linear.rs:543 |
| `pqtr/v2/linear-policy` | crates/pqtr-sched/src/linear.rs:441 |
| `pqtr/v2/linear-policy-id` | crates/pqtr-sched/src/linear.rs:479 |
| `pqtr/v2/linear-sum` | crates/pqtr-sched/src/linear.rs:407 |
| `pqtr/v2/linear-wrap` | crates/pqtr-sched/src/linear.rs:551 |
| `pqtr/v2/mint-layer` | crates/pqtr-sched/src/mint.rs:48 |
| `pqtr/v2/ots-chain` | crates/pqtr-sched/src/ots.rs:44 |
| `pqtr/v2/ots-digest` | crates/pqtr-sched/src/ots.rs:58 |
| `pqtr/v2/ots-key` | crates/pqtr-sched/src/ots.rs:69 |
| `pqtr/v2/ots-public-seed` | crates/pqtr-sched/src/ots.rs:86 |
| `pqtr/v2/ots-secret` | crates/pqtr-sched/src/ots.rs:93 |
| `pqtr/v2/policy` | crates/pqtr-sched/src/envelope.rs:250 |
| `pqtr/v2/recipient-body` | crates/pqtr-sched/src/envelope.rs:196 |
| `pqtr/v2/resolution` | crates/pqtr-sched/src/lanes.rs:61 |
| `pqtr/v2/sched` | crates/pqtr-sched/src/envelope.rs:23 |
| `pqtr/v2/seed` | crates/pqtr-sched/src/master.rs:112 |
| `pqtr/v2/slot-leaf` | crates/pqtr-sched/src/schedule.rs:84 |
| `pqtr/v2/sum-key` | crates/pqtr-sched/src/master.rs:123 |
| `pqtr/v2/ticket-acks` | crates/pqtr-sched/src/reservation.rs:58 |
| `pqtr/v2/ticket-cell` | crates/pqtr-sched/src/reservation.rs:60 |
| `pqtr/v2/ticket-grant` | crates/pqtr-sched/src/reservation.rs:59 |
| `pqtr/v2/ticket-key-leaf` | crates/pqtr-sched/src/tickets.rs:174 |
| `pqtr/v2/ticket-keys` | crates/pqtr-sched/src/tickets.rs:185 |
| `pqtr/v2/ticket-row-key` | crates/pqtr-sched/src/rows.rs:41 |
| `pqtr/v2/ticket-row-leaf` | crates/pqtr-sched/src/rows.rs:48 |
| `pqtr/v2/ticket-seed` | crates/pqtr-sched/src/tickets.rs:157 |
| `pqtr/v2/ticket-seed-leaf` | crates/pqtr-sched/src/tickets.rs:170 |
| `pqtr/v2/ticket-seeds` | crates/pqtr-sched/src/tickets.rs:180 |
| `pqtr/v2/wrap` | crates/pqtr-sched/src/envelope.rs:207 |

### pqtr-tske

Families: `pqtr/tske` (16).

| tag | where |
|---|---|
| `pqtr/tske/v1` | crates/pqtr-tske/src/sig.rs:7 |
| `pqtr/tske/v1/A` | crates/pqtr-tske/src/ring.rs:143 |
| `pqtr/tske/v1/G` | crates/pqtr-tske/src/kem.rs:47 |
| `pqtr/tske/v1/aad` | crates/pqtr-tske/src/kem.rs:67 |
| `pqtr/tske/v1/beacon` | crates/pqtr-tske/src/release.rs:303 |
| `pqtr/tske/v1/block` | crates/pqtr-tske/src/bft.rs:80 |
| `pqtr/tske/v1/cert` | crates/pqtr-tske/src/bft.rs:246 |
| `pqtr/tske/v1/dealers` | crates/pqtr-tske/src/params.rs:338 |
| `pqtr/tske/v1/generation-beacon` | crates/pqtr-tske/src/release.rs:364 |
| `pqtr/tske/v1/m` | crates/pqtr-tske/src/kem.rs:78 |
| `pqtr/tske/v1/pk` | crates/pqtr-tske/src/pool.rs:50 |
| `pqtr/tske/v1/proposal` | crates/pqtr-tske/src/bft.rs:199 |
| `pqtr/tske/v1/release` | crates/pqtr-tske/src/release.rs:75 |
| `pqtr/tske/v1/setup` | crates/pqtr-tske/src/params.rs:281 |
| `pqtr/tske/v1/test-roster` | crates/pqtr-tske/src/sim.rs:109 |
| `pqtr/tske/v1/vote` | crates/pqtr-tske/src/bft.rs:114 |

### sampled-dealing/slotkeys

Families: `pqtr/mpc` (1), `slotkeys` (18).

| tag | where |
|---|---|
| `pqtr/mpc/v2/z` | research/sampled-dealing/slotkeys/src/slot.rs:462 |
| `slotkeys/v1/ch1` | research/sampled-dealing/slotkeys/src/deal.rs:410 |
| `slotkeys/v1/ch2` | research/sampled-dealing/slotkeys/src/deal.rs:415 |
| `slotkeys/v1/ch3` | research/sampled-dealing/slotkeys/src/deal.rs:420 |
| `slotkeys/v1/com` | research/sampled-dealing/slotkeys/src/vole.rs:32 |
| `slotkeys/v1/d` | research/sampled-dealing/slotkeys/src/deal.rs:555, research/sampled-dealing/slotkeys/src/deal.rs:673 |
| `slotkeys/v1/derived` | research/sampled-dealing/slotkeys/src/deal.rs:427 |
| `slotkeys/v1/drbg` | research/sampled-dealing/slotkeys/src/fq.rs:146 |
| `slotkeys/v1/envelope` | research/sampled-dealing/slotkeys/src/slot.rs:92 |
| `slotkeys/v1/gamma` | research/sampled-dealing/slotkeys/src/deal.rs:567, research/sampled-dealing/slotkeys/src/deal.rs:678 |
| `slotkeys/v1/ggm` | research/sampled-dealing/slotkeys/src/vole.rs:27 |
| `slotkeys/v1/keyed` | research/sampled-dealing/slotkeys/src/slot.rs:69 |
| `slotkeys/v1/open` | research/sampled-dealing/slotkeys/src/deal.rs:377 |
| `slotkeys/v1/pair-key` | research/sampled-dealing/slotkeys/src/pair.rs:25 |
| `slotkeys/v1/post` | research/sampled-dealing/slotkeys/src/slot.rs:33, research/sampled-dealing/slotkeys/src/slot.rs:131 |
| `slotkeys/v1/share` | research/sampled-dealing/slotkeys/src/deal.rs:183 |
| `slotkeys/v1/statement` | research/sampled-dealing/slotkeys/src/deal.rs:137 |
| `slotkeys/v1/test-pair` | research/sampled-dealing/slotkeys/src/deal.rs:470 |
| `slotkeys/v1/vec` | research/sampled-dealing/slotkeys/src/vole.rs:36 |

### sampled-dealing/sparse

Families: `pqtr/sparse` (1), `sparse` (11).

| tag | where |
|---|---|
| `pqtr/sparse/ivrf/` | research/sampled-dealing/sparse/src/lottery.rs:21 |
| `sparse/beacon` | research/sampled-dealing/sparse/src/sim.rs:36 |
| `sparse/coin` | research/sampled-dealing/sparse/src/sim.rs:72 |
| `sparse/deal` | research/sampled-dealing/sparse/src/dealing.rs:95 |
| `sparse/deal-coins` | research/sampled-dealing/sparse/src/dealing.rs:160 |
| `sparse/deal-post` | research/sampled-dealing/sparse/src/dealing.rs:215 |
| `sparse/dual` | research/sampled-dealing/sparse/src/dealing.rs:546 |
| `sparse/gamma` | research/sampled-dealing/sparse/src/dealing.rs:483 |
| `sparse/lottery` | research/sampled-dealing/sparse/src/dealing.rs:242 |
| `sparse/pair-key` | research/sampled-dealing/sparse/src/dealing.rs:85 |
| `sparse/session` | research/sampled-dealing/sparse/src/sim.rs:27 |
| `sparse/sim` | research/sampled-dealing/sparse/src/sim.rs:19 |

### silent-ole-keygen

Families: `pqtr/mpc` (1), `silent-ole-keygen` (1).

| tag | where |
|---|---|
| `pqtr/mpc/v2/z` | research/silent-ole-keygen/src/mlkem.rs:67 |
| `silent-ole-keygen/1` | research/silent-ole-keygen/src/auth.rs:6 |

### srpw

Families: `srpw` (12).

| tag | where |
|---|---|
| `srpw/1/coins` | research/srpw/src/cipher.rs:55 |
| `srpw/1/keyproof/ch1` | research/srpw/src/proof.rs:422 |
| `srpw/1/keyproof/ch2` | research/srpw/src/proof.rs:431 |
| `srpw/1/keyproof/coins` | research/srpw/src/proof.rs:480 |
| `srpw/1/keyproof/combine` | research/srpw/src/proof.rs:423 |
| `srpw/1/keyproof/leaf` | research/srpw/src/proof.rs:227 |
| `srpw/1/keyproof/node` | research/srpw/src/proof.rs:162 |
| `srpw/1/keyproof/statement` | research/srpw/src/lib.rs:277 |
| `srpw/1/matrix` | research/srpw/src/lib.rs:154 |
| `srpw/1/payload` | research/srpw/src/cipher.rs:93 |
| `srpw/1/register` | research/srpw/src/lib.rs:217 |
| `srpw/1/setup` | research/srpw/src/lib.rs:149 |

## Tags in more than one crate

| tag | crates | where |
|---|---|---|
| `pqtr/mpc/v2/z` | bitslot-keygen, sampled-dealing/slotkeys, silent-ole-keygen | research/bitslot-keygen/src/key.rs:176, research/sampled-dealing/slotkeys/src/slot.rs:462, research/silent-ole-keygen/src/mlkem.rs:67 |
| `pqtr/v2/sched` | function-release-rs, pqtr-sched | crates/pqtr-sched/src/envelope.rs:23, research/function-release-rs/src/mask.rs:251 |

## Tags with no version segment

A version segment is `v2`, `1` or the like among the first three segments, or a family named like `c1v2`.

| family | crate | tags |
|---|---|---|
| `bitslot` | bitslot-keygen | 12 |
| `c1nm` | c1-nonce-matrix | 6 |
| `ef` | ef-mempool-a | 24 |
| `pqtr/clearing-price-demo` | demo/clearing-price | 1 |
| `pqtr/sparse` | sampled-dealing/sparse | 1 |
| `sparse` | sampled-dealing/sparse | 11 |

## Tags that are a prefix of another tag in the same crate

These are ambiguous wherever the hash input is a plain concatenation and the bytes after the
shorter tag can be chosen by another party.

| crate | tag | longer tags |
|---|---|---|
| ef-mempool-a | `ef/etx` | `ef/etx-context` |
| ef-mempool-a | `ef/pad` | `ef/pad-hash`, `ef/pad-release` |
| ef-mempool-a | `ef/ticket` | `ef/ticket-key` |
| function-release-rs | `pqtr/frel/v1/prep-coin` | `pqtr/frel/v1/prep-coins` |
| function-release-rs | `pqtr/frel/v2/answer` | `pqtr/frel/v2/answer-tag` |
| pq-shuffle-rs | `pqtr/shuffle/v1/mac` | `pqtr/shuffle/v1/mac-key` |
| pq-shuffle-rs | `pqtr/shuffle/v1/pad` | `pqtr/shuffle/v1/pad-tag` |
| pqtr-c1 | `c1v2/H_R` | `c1v2/H_R/expand` |
| pqtr-c1 | `c1v2/env` | `c1v2/env-leaf` |
| pqtr-c1 | `c1v2/pre` | `c1v2/prep` |
| pqtr-c1 | `c1v2/rho` | `c1v2/rho_a`, `c1v2/rho_t` |
| pqtr-mpc | `pqtr/mpc/v2/coin` | `pqtr/mpc/v2/coins` |
| pqtr-mpc | `pqtr/mpc/v2/gamma` | `pqtr/mpc/v2/gamma-sq` |
| pqtr-mpc | `pqtr/mpc/v2/pool` | `pqtr/mpc/v2/pool-entry` |
| pqtr-sched | `pqtr/v2/admission-spend` | `pqtr/v2/admission-spend-ref` |
| pqtr-sched | `pqtr/v2/linear` | `pqtr/v2/linear-batch`, `pqtr/v2/linear-coeff`, `pqtr/v2/linear-combine`, `pqtr/v2/linear-mask`, `pqtr/v2/linear-order`, `pqtr/v2/linear-policy`, `pqtr/v2/linear-policy-id`, `pqtr/v2/linear-sum`, `pqtr/v2/linear-wrap` |
| pqtr-sched | `pqtr/v2/linear-policy` | `pqtr/v2/linear-policy-id` |
| pqtr-sched | `pqtr/v2/ticket-seed` | `pqtr/v2/ticket-seed-leaf`, `pqtr/v2/ticket-seeds` |
| pqtr-tske | `pqtr/tske/v1` | `pqtr/tske/v1/A`, `pqtr/tske/v1/G`, `pqtr/tske/v1/aad`, `pqtr/tske/v1/beacon`, `pqtr/tske/v1/block`, `pqtr/tske/v1/cert`, `pqtr/tske/v1/dealers`, `pqtr/tske/v1/generation-beacon`, `pqtr/tske/v1/m`, `pqtr/tske/v1/pk`, `pqtr/tske/v1/proposal`, `pqtr/tske/v1/release`, `pqtr/tske/v1/setup`, `pqtr/tske/v1/test-roster`, `pqtr/tske/v1/vote` |
| sampled-dealing/slotkeys | `slotkeys/v1/d` | `slotkeys/v1/derived`, `slotkeys/v1/drbg` |
| sampled-dealing/sparse | `sparse/deal` | `sparse/deal-coins`, `sparse/deal-post` |

## Bare labels

| label | crates | where |
|---|---|---|
| `/` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:21 |
| `DPF roots` | silent-ole-keygen | research/silent-ole-keygen/src/setup.rs:170 |
| `IKNP` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:106, research/silent-ole-keygen/src/ot.rs:107 |
| `IKNP row` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:90 |
| `MR19 key mask` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:26 |
| `OT context` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:431 |
| `OT pair` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:516 |
| `another seed` | function-release-rs | research/function-release-rs/src/prep.rs:1132 |
| `ask` | pq-shuffle-rs | research/pq-shuffle-rs/src/online.rs:222 |
| `attempt` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:278 |
| `batch commitment` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:465, research/silent-ole-keygen/src/pcg.rs:647, research/silent-ole-keygen/src/pcg.rs:660 |
| `bench` | pq-shuffle-rs | research/pq-shuffle-rs/src/main.rs:60, research/pq-shuffle-rs/src/main.rs:103, research/pq-shuffle-rs/src/main.rs:105 |
| `book` | function-release-rs | research/function-release-rs/src/frel_tests.rs:100 |
| `buyer` | pq-shuffle-rs | research/pq-shuffle-rs/src/main.rs:73 |
| `bytes` | function-release-rs, sampled-dealing/slotkeys | research/function-release-rs/src/draw.rs:36, research/sampled-dealing/slotkeys/src/fq.rs:156 |
| `chain` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:28 |
| `challenge` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:948 |
| `coin` | pqtr-mpc | crates/pqtr-mpc/src/protocol.rs:1223 |
| `coin-words` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:794 |
| `combine` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:234 |
| `commitment nonce` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:906 |
| `deal` | pqtr-mpc | crates/pqtr-mpc/src/protocol.rs:1046 |
| `deal salts` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:804 |
| `dealer` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/sim.rs:51 |
| `eta` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:994 |
| `field` | sampled-dealing/slotkeys | research/sampled-dealing/slotkeys/src/fq.rs:162 |
| `fingerprint coin` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:943 |
| `g-next` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:110 |
| `ideal commitment` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:375 |
| `ideal-correlation` | silent-ole-keygen | research/silent-ole-keygen/src/corr.rs:188 |
| `junk` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:187 |
| `key` | pq-shuffle-rs | research/pq-shuffle-rs/src/main.rs:68 |
| `key seed` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:326 |
| `key-commit` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:85 |
| `keygen` | pqtr-mpc | crates/pqtr-mpc/src/lib.rs:301 |
| `leaf` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:120 |
| `lottery` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/sim.rs:31 |
| `mac coin` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:992 |
| `mac-kem` | pq-shuffle-rs | research/pq-shuffle-rs/src/net.rs:464 |
| `mask` | pq-shuffle-rs | research/pq-shuffle-rs/src/online.rs:259 |
| `member noise and MAC` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:295 |
| `mu leaf` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:76 |
| `mu node` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:95, research/silent-ole-keygen/src/protocol.rs:117 |
| `mu salts` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:88 |
| `pair` | pq-shuffle-rs, pqtr-mpc | crates/pqtr-mpc/src/protocol.rs:860, research/pq-shuffle-rs/src/prep.rs:336 |
| `pair roots` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:301 |
| `pair session` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:467 |
| `pair-key` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:81 |
| `pair-master` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:64 |
| `pairs` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:793 |
| `pairwise` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:54 |
| `pki` | pq-shuffle-rs | research/pq-shuffle-rs/src/net.rs:240 |
| `prep-coin` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:281 |
| `private OT coins` | silent-ole-keygen | research/silent-ole-keygen/src/setup.rs:167 |
| `private dealing` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:816 |
| `private salt key` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:621 |
| `product-words` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:795 |
| `products` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:371 |
| `prof` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:78, crates/pqtr-bench/src/bin/pqtr-prof.rs:342, crates/pqtr-bench/src/bin/pqtr-prof.rs:358 |
| `prof-pool` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:205 |
| `prof-v3s` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:293 |
| `prof-v3s-rng` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:301 |
| `public` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:913, research/silent-ole-keygen/src/protocol.rs:1092, research/silent-ole-keygen/src/protocol.rs:1104, research/silent-ole-keygen/src/protocol.rs:1108 |
| `qa-sd public multipliers` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:86 |
| `random OT pad` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:202 |
| `refresh` | pqtr-mpc | crates/pqtr-mpc/src/pool.rs:204 |
| `reshare` | pqtr-mpc | crates/pqtr-mpc/src/pool.rs:260 |
| `round-key` | pq-shuffle-rs | research/pq-shuffle-rs/src/net.rs:287 |
| `salt` | sampled-dealing/slotkeys | research/sampled-dealing/slotkeys/src/deal.rs:429 |
| `schedule` | pq-shuffle-rs | research/pq-shuffle-rs/src/schedule.rs:82 |
| `seal-coins` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:385 |
| `sealed until decided` | c1-nonce-matrix | research/c1-nonce-matrix/src/bin/c1nm_measure.rs:143, research/c1-nonce-matrix/src/bin/c1nm_measure.rs:160 |
| `seed1` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:359 |
| `sender` | pq-shuffle-rs | research/pq-shuffle-rs/src/online.rs:213 |
| `session` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:565 |
| `sig-pub` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:116 |
| `sig-seed` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:116, research/sampled-dealing/sparse/src/lottery.rs:116 |
| `sigma` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:385 |
| `silent OT receiver` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:151 |
| `silent OT sender` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:150 |
| `simulated private seed` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:430 |
| `singles` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:792 |
| `stored` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:911, research/silent-ole-keygen/src/protocol.rs:1191, research/silent-ole-keygen/src/protocol.rs:1198, research/silent-ole-keygen/src/protocol.rs:1201 |
| `unused` | silent-ole-keygen | research/silent-ole-keygen/src/corr.rs:59 |
| `value` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:148 |
| `wots` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:36 |
| `wots-pk` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:62, research/sampled-dealing/sparse/src/lottery.rs:82 |
| `wots-sk` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:57 |
| `x0` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:116 |
