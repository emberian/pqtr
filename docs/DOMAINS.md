# Domain-separation tags

Every hash, XOF, signature context and wire tag in the tree, by crate, with what is wrong with
them as a set. The tables are generated: `python3 scripts/domain-tags.py` prints them from the
tracked Rust sources (library code only; the script says what it counts as test code).
`python3 scripts/domain-tags.py --check` fails while any tag is used by more than one crate.
The findings are written by hand from the tables and from reading the call sites named.
Last regenerated at commit `2664a08` on 2026-12-22, from a copy of that commit with no uncommitted edit in it. At that
regeneration the counts in findings 3, 4 and 5 were corrected from the tables; the findings were not otherwise re-read,
and the crates new since `2e360f0` (`pqtr-bft`, `pqtr-net`) are in the tables and in no finding.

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
encoding, Merkle leaf and node, key commitment), beside its newer `pqtr/auth/v1/*`. `pqtr/v2/*` is `pqtr-sched` (42 tags), plus one
tag of `pqtr-mpc`: the release vote's wire tag `pqtr/v2/rvot` (`crates/pqtr-mpc/src/bft.rs`),
while everything else in `pqtr-mpc` is `pqtr/mpc/v2/*` (and twelve `pqtr/mpc/v1/*` in its beacon and consensus harness). No two of
these are equal today. The next tag added under `pqtr/v2/` by either crate is checked by nobody
against the other crate's list except by this document's `--check`.

**4. Seven families carry no version** (table "Tags with no version segment"): `bitslot/*`
(beside `pqtr/bitslot/v2/root` in the same crate), `c1nm/*`, `ef/*` (23 tags, beside
`ef/private/v0` and `ef/share/v0`), `sparse/*`, `pqtr/sparse/ivrf/`,
`pqtr/clearing-price-demo/slot` and `pqtr/frel/sim/other-seed` (beside the versioned `pqtr/frel/v*`). A change to what one of these hashes cannot be told apart
from the old meaning by its tag.

**5. Tags that are prefixes of other tags, under hashes that concatenate.**
`pqtr_core::{keccak, sha3_256, shake256}` hash the concatenation of their parts with no length
framing ("Callers supply unambiguous field boundaries"). Where the tag is the first part and
the next part is not of fixed length, `tag ‖ data` under a short tag can equal `longer-tag ‖
data'`. The table "Tags that are a prefix of another tag in the same crate" lists the 23 short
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

287 tags and 93 bare labels in library code.

### bitslot-keygen

Families: `bitslot` (13), `pqtr/mpc` (1).

| tag | where |
|---|---|
| `bitslot/A` | research/bitslot-keygen/src/key.rs:41 |
| `bitslot/beta` | research/bitslot-keygen/src/dealing.rs:166 |
| `bitslot/checkpoint` | research/bitslot-keygen/src/coin.rs:49 |
| `bitslot/coin` | research/bitslot-keygen/src/coin.rs:66 |
| `bitslot/confirm` | research/bitslot-keygen/src/stripes.rs:146 |
| `bitslot/flip` | research/bitslot-keygen/src/key.rs:43 |
| `bitslot/free` | research/bitslot-keygen/src/seeded.rs:34 |
| `bitslot/key` | research/bitslot-keygen/src/key.rs:24 |
| `bitslot/project` | research/bitslot-keygen/src/opening.rs:186 |
| `bitslot/rho` | research/bitslot-keygen/src/dealing.rs:127 |
| `bitslot/shuffle` | research/bitslot-keygen/src/key.rs:49 |
| `bitslot/t` | research/bitslot-keygen/src/opening.rs:23 |
| `bitslot/v3/head` | research/bitslot-keygen/src/wire.rs:145 |
| `pqtr/mpc/v2/z` | research/bitslot-keygen/src/key.rs:176 |

### c1-nonce-matrix

Families: `c1nm` (6).

| tag | where |
|---|---|
| `c1nm/H_u` | research/c1-nonce-matrix/src/lib.rs:579 |
| `c1nm/H_x` | research/c1-nonce-matrix/src/lib.rs:588 |
| `c1nm/W` | research/c1-nonce-matrix/src/lib.rs:495 |
| `c1nm/measure` | research/c1-nonce-matrix/src/bin/c1nm_measure.rs:106 |
| `c1nm/rel` | research/c1-nonce-matrix/src/lib.rs:669 |
| `c1nm/w-cert` | research/c1-nonce-matrix/src/lib.rs:489 |

### demo/clearing-price

Families: `pqtr/clearing-price-demo` (1).

| tag | where |
|---|---|
| `pqtr/clearing-price-demo/slot` | demo/clearing-price/wasm/src/lib.rs:168 |

### ef-mempool-a

Families: `ef` (25).

| tag | where |
|---|---|
| `ef/block` | research/ef-mempool-a/src/chain.rs:119 |
| `ef/body` | research/ef-mempool-a/src/shares.rs:156, research/ef-mempool-a/src/shares.rs:262 |
| `ef/coefficients` | research/ef-mempool-a/src/shares.rs:132 |
| `ef/coins` | research/ef-mempool-a/src/shares.rs:144, research/ef-mempool-a/src/shares.rs:272 |
| `ef/etx` | research/ef-mempool-a/src/chain.rs:302 |
| `ef/etx-context` | research/ef-mempool-a/src/chain.rs:285 |
| `ef/header` | research/ef-mempool-a/src/chain.rs:140 |
| `ef/pad` | research/ef-mempool-a/src/shares.rs:110 |
| `ef/pad-hash` | research/ef-mempool-a/src/shares.rs:114 |
| `ef/pad-release` | research/ef-mempool-a/src/shares.rs:290 |
| `ef/private/body` | research/ef-mempool-a/src/private.rs:234, research/ef-mempool-a/src/private.rs:470 |
| `ef/private/coefficients` | research/ef-mempool-a/src/private.rs:158 |
| `ef/private/etx` | research/ef-mempool-a/src/private.rs:306 |
| `ef/private/holding` | research/ef-mempool-a/src/private.rs:567 |
| `ef/private/leaf` | research/ef-mempool-a/src/private.rs:135 |
| `ef/private/member-key` | research/ef-mempool-a/src/private.rs:131 |
| `ef/private/response` | research/ef-mempool-a/src/private.rs:591 |
| `ef/private/transport` | research/ef-mempool-a/src/private.rs:146 |
| `ef/private/v0` | research/ef-mempool-a/src/private.rs:54 |
| `ef/private/wrap` | research/ef-mempool-a/src/private.rs:139 |
| `ef/refusal` | research/ef-mempool-a/src/slot.rs:142 |
| `ef/share/v0` | research/ef-mempool-a/src/shares.rs:36 |
| `ef/stamp` | research/ef-mempool-a/src/ticketbound.rs:49 |
| `ef/ticket` | research/ef-mempool-a/src/chain.rs:30 |
| `ef/ticket-key` | research/ef-mempool-a/src/ticketbound.rs:110 |

### function-release-rs

Families: `frel` (2), `pqtr/frel` (16), `pqtr/v2` (1).

| tag | where |
|---|---|
| `frel/keyed/v1` | research/function-release-rs/src/draw.rs:39 |
| `frel/sim/v1` | research/function-release-rs/src/draw.rs:18 |
| `pqtr/frel/sim/other-seed` | research/function-release-rs/src/prep.rs:2254 |
| `pqtr/frel/v1/payment` | research/function-release-rs/src/world.rs:97 |
| `pqtr/frel/v1/pki` | research/function-release-rs/src/net.rs:137 |
| `pqtr/frel/v1/prep-audit` | research/function-release-rs/src/prep.rs:902 |
| `pqtr/frel/v1/prep-coin` | research/function-release-rs/src/prep.rs:459 |
| `pqtr/frel/v1/prep-coins` | research/function-release-rs/src/prep.rs:2172 |
| `pqtr/frel/v1/prep-commit` | research/function-release-rs/src/prep.rs:480 |
| `pqtr/frel/v1/prep-deal` | research/function-release-rs/src/prep.rs:505 |
| `pqtr/frel/v1/prep-session` | research/function-release-rs/src/prep.rs:1739 |
| `pqtr/frel/v1/registry` | research/function-release-rs/src/world.rs:57 |
| `pqtr/frel/v3/prep-check` | research/function-release-rs/src/prep.rs:642 |
| `pqtr/frel/v4/address` | research/function-release-rs/src/net.rs:58 |
| `pqtr/frel/v4/prep-relay` | research/function-release-rs/src/prep.rs:463 |
| `pqtr/frel/v4/prep-salts` | research/function-release-rs/src/prep.rs:467 |
| `pqtr/frel/v4/relay` | research/function-release-rs/src/net.rs:232 |
| `pqtr/frel/v4/relay-key` | research/function-release-rs/src/net.rs:178 |
| `pqtr/v2/sched` | research/function-release-rs/src/mask.rs:271 |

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

### pqtr-bft

Families: `pqtr/bft` (12).

| tag | where |
|---|---|
| `pqtr/bft/v1/block` | crates/pqtr-bft/src/msg.rs:355 |
| `pqtr/bft/v1/block-leaf` | crates/pqtr-bft/src/msg.rs:334 |
| `pqtr/bft/v1/chain` | crates/pqtr-bft/src/msg.rs:468 |
| `pqtr/bft/v1/ext` | crates/pqtr-bft/src/msg.rs:57 |
| `pqtr/bft/v1/handoff` | crates/pqtr-bft/src/msg.rs:328 |
| `pqtr/bft/v1/item` | crates/pqtr-bft/src/msg.rs:324 |
| `pqtr/bft/v1/prevote` | crates/pqtr-bft/src/msg.rs:80 |
| `pqtr/bft/v1/proposal` | crates/pqtr-bft/src/msg.rs:81, crates/pqtr-bft/src/msg.rs:750 |
| `pqtr/bft/v1/ratify` | crates/pqtr-bft/src/msg.rs:208 |
| `pqtr/bft/v1/roster` | crates/pqtr-bft/src/roster.rs:106 |
| `pqtr/bft/v1/sim-key` | crates/pqtr-bft/src/sim.rs:57 |
| `pqtr/bft/v1/vote` | crates/pqtr-bft/src/msg.rs:118 |

### pqtr-c1

Families: `c1v2` (46).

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
| `c1v2/certify-seed` | crates/pqtr-c1/src/release.rs:312 |
| `c1v2/complaint` | crates/pqtr-c1/src/dealing.rs:189 |
| `c1v2/consensus-domain` | crates/pqtr-c1/src/consensus.rs:46 |
| `c1v2/dc` | crates/pqtr-c1/src/consensus.rs:146 |
| `c1v2/deal-header` | crates/pqtr-c1/src/dealing.rs:117 |
| `c1v2/decode-salt` | crates/pqtr-c1/src/validator.rs:309 |
| `c1v2/dkg` | crates/pqtr-c1/src/v3s.rs:49 |
| `c1v2/echo` | crates/pqtr-c1/src/release.rs:145 |
| `c1v2/enc-coins` | crates/pqtr-c1/src/ibe.rs:218 |
| `c1v2/env` | crates/pqtr-c1/src/dealing.rs:284 |
| `c1v2/env-leaf` | crates/pqtr-c1/src/dealing.rs:292 |
| `c1v2/fo` | crates/pqtr-c1/src/ibe.rs:183 |
| `c1v2/id:` | crates/pqtr-c1/src/release.rs:21 |
| `c1v2/mpk` | crates/pqtr-c1/src/ibe.rs:67 |
| `c1v2/os-rng` | crates/pqtr-c1/src/gauss.rs:59 |
| `c1v2/outcome` | crates/pqtr-c1/src/consensus.rs:32 |
| `c1v2/pair-key` | crates/pqtr-c1/src/msg.rs:165 |
| `c1v2/pool-record` | crates/pqtr-c1/src/release.rs:92 |
| `c1v2/pre` | crates/pqtr-c1/src/release.rs:117 |
| `c1v2/prep` | crates/pqtr-c1/src/v3s.rs:50 |
| `c1v2/proposal` | crates/pqtr-c1/src/consensus.rs:91 |
| `c1v2/rel` | crates/pqtr-c1/src/release.rs:176 |
| `c1v2/rho` | crates/pqtr-c1/src/validator.rs:82 |
| `c1v2/rho_a` | crates/pqtr-c1/src/validator.rs:87 |
| `c1v2/rho_t` | crates/pqtr-c1/src/validator.rs:87 |
| `c1v2/roster` | crates/pqtr-c1/src/msg.rs:71 |
| `c1v2/rs-combine` | crates/pqtr-c1/src/shamir.rs:372 |
| `c1v2/setup/pair` | crates/pqtr-c1/src/msg.rs:211 |
| `c1v2/setup/sig` | crates/pqtr-c1/src/msg.rs:208 |
| `c1v2/signed` | crates/pqtr-c1/src/msg.rs:157 |
| `c1v2/sim-seed` | crates/pqtr-c1/src/sim.rs:262 |
| `c1v2/ske` | crates/pqtr-c1/src/dealing.rs:275 |
| `c1v2/slot:` | crates/pqtr-c1/src/release.rs:33 |
| `c1v2/v3s-leaf` | crates/pqtr-c1/src/v3s.rs:345 |
| `c1v2/validator-seed` | crates/pqtr-c1/src/sim.rs:270 |
| `c1v2/vk` | crates/pqtr-c1/src/release.rs:210 |
| `c1v2/vote` | crates/pqtr-c1/src/consensus.rs:65 |
| `c1v2/w` | crates/pqtr-c1/src/release.rs:191 |

### pqtr-core

Families: `pqtr/auth` (8), `pqtr/v1` (4).

| tag | where |
|---|---|
| `pqtr/auth/v1/group` | crates/pqtr-core/src/auth.rs:100 |
| `pqtr/auth/v1/half` | crates/pqtr-core/src/auth.rs:105 |
| `pqtr/auth/v1/leaf` | crates/pqtr-core/src/auth.rs:81 |
| `pqtr/auth/v1/mac` | crates/pqtr-core/src/auth.rs:754 |
| `pqtr/auth/v1/root` | crates/pqtr-core/src/auth.rs:117 |
| `pqtr/auth/v1/round` | crates/pqtr-core/src/auth.rs:295 |
| `pqtr/auth/v1/salt/group` | crates/pqtr-core/src/auth.rs:90 |
| `pqtr/auth/v1/salt/leaf` | crates/pqtr-core/src/auth.rs:96 |
| `pqtr/v1/key-commit` | crates/pqtr-core/src/body.rs:21 |
| `pqtr/v1/leaf` | crates/pqtr-core/src/merkle.rs:6 |
| `pqtr/v1/node` | crates/pqtr-core/src/merkle.rs:10 |
| `pqtr/v1/slot` | crates/pqtr-core/src/lib.rs:58 |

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
| `pqtr/mpc/v2/coin` | crates/pqtr-mpc/src/protocol.rs:1402 |
| `pqtr/mpc/v2/coins` | crates/pqtr-mpc/src/protocol.rs:1486 |
| `pqtr/mpc/v2/deal-stream` | crates/pqtr-mpc/src/protocol.rs:823 |
| `pqtr/mpc/v2/gamma` | crates/pqtr-mpc/src/protocol.rs:1532 |
| `pqtr/mpc/v2/gamma-sq` | crates/pqtr-mpc/src/protocol.rs:1535 |
| `pqtr/mpc/v2/joint-rs` | crates/pqtr-mpc/src/release.rs:242 |
| `pqtr/mpc/v2/keygen` | crates/pqtr-mpc/src/lib.rs:237 |
| `pqtr/mpc/v2/msg` | crates/pqtr-mpc/src/protocol.rs:199 |
| `pqtr/mpc/v2/pair-mask` | crates/pqtr-mpc/src/protocol.rs:811 |
| `pqtr/mpc/v2/pk-filler-rho` | crates/pqtr-mpc/src/packed.rs:277 |
| `pqtr/mpc/v2/pki` | crates/pqtr-mpc/src/protocol.rs:461 |
| `pqtr/mpc/v2/pool` | crates/pqtr-mpc/src/pool.rs:65 |
| `pqtr/mpc/v2/pool-entry` | crates/pqtr-mpc/src/pool.rs:27 |
| `pqtr/mpc/v2/refresh` | crates/pqtr-mpc/src/pool.rs:210 |
| `pqtr/mpc/v2/release-guard` | crates/pqtr-mpc/src/guard.rs:62 |
| `pqtr/mpc/v2/release-vote` | crates/pqtr-mpc/src/bft.rs:313 |
| `pqtr/mpc/v2/reshare` | crates/pqtr-mpc/src/pool.rs:269 |
| `pqtr/mpc/v2/round-root` | crates/pqtr-mpc/src/protocol.rs:431, crates/pqtr-mpc/src/protocol.rs:467 |
| `pqtr/mpc/v2/tape` | crates/pqtr-mpc/src/protocol.rs:851 |
| `pqtr/mpc/v2/validator-key` | crates/pqtr-mpc/src/bft.rs:76 |
| `pqtr/v2/rvot` | crates/pqtr-mpc/src/bft.rs:300 |

### pqtr-net

Families: `pqtr/net` (7).

| tag | where |
|---|---|
| `pqtr/net/v1/accept` | crates/pqtr-net/src/handshake.rs:22 |
| `pqtr/net/v1/coin` | crates/pqtr-net/src/rounds.rs:359 |
| `pqtr/net/v1/committee` | crates/pqtr-net/src/committee.rs:157 |
| `pqtr/net/v1/confirm` | crates/pqtr-net/src/handshake.rs:23 |
| `pqtr/net/v1/dialer-key` | crates/pqtr-net/src/handshake.rs:67 |
| `pqtr/net/v1/listener-key` | crates/pqtr-net/src/handshake.rs:68 |
| `pqtr/net/v1/transcript` | crates/pqtr-net/src/handshake.rs:61 |

### pqtr-sched

Families: `pqtr/v2` (42).

| tag | where |
|---|---|
| `pqtr/v2/admission-spend` | crates/pqtr-sched/src/mint.rs:47 |
| `pqtr/v2/admission-spend-ref` | crates/pqtr-sched/src/mint.rs:334 |
| `pqtr/v2/body` | crates/pqtr-sched/src/envelope.rs:188 |
| `pqtr/v2/coefficients` | crates/pqtr-sched/src/envelope.rs:178 |
| `pqtr/v2/context` | crates/pqtr-sched/src/envelope.rs:162, crates/pqtr-sched/src/envelope.rs:330, crates/pqtr-sched/src/linear.rs:449 |
| `pqtr/v2/encapsulation` | crates/pqtr-sched/src/envelope.rs:183 |
| `pqtr/v2/ggm` | crates/pqtr-sched/src/master.rs:101 |
| `pqtr/v2/linear` | crates/pqtr-sched/src/linear.rs:78 |
| `pqtr/v2/linear-batch` | crates/pqtr-sched/src/linear.rs:528 |
| `pqtr/v2/linear-coeff` | crates/pqtr-sched/src/linear.rs:495 |
| `pqtr/v2/linear-combine` | crates/pqtr-sched/src/linear.rs:241 |
| `pqtr/v2/linear-mask` | crates/pqtr-sched/src/linear.rs:492 |
| `pqtr/v2/linear-order` | crates/pqtr-sched/src/linear.rs:473 |
| `pqtr/v2/linear-policy` | crates/pqtr-sched/src/linear.rs:371 |
| `pqtr/v2/linear-policy-id` | crates/pqtr-sched/src/linear.rs:409 |
| `pqtr/v2/linear-sum` | crates/pqtr-sched/src/linear.rs:337 |
| `pqtr/v2/linear-wrap` | crates/pqtr-sched/src/linear.rs:481 |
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
| `pqtr/v2/sealed-no-seed` | crates/pqtr-sched/src/tickets.rs:198 |
| `pqtr/v2/seed` | crates/pqtr-sched/src/master.rs:126 |
| `pqtr/v2/slot-leaf` | crates/pqtr-sched/src/schedule.rs:84 |
| `pqtr/v2/sum-key` | crates/pqtr-sched/src/master.rs:137 |
| `pqtr/v2/ticket-acks` | crates/pqtr-sched/src/reservation.rs:58 |
| `pqtr/v2/ticket-cell` | crates/pqtr-sched/src/reservation.rs:60 |
| `pqtr/v2/ticket-grant` | crates/pqtr-sched/src/reservation.rs:59 |
| `pqtr/v2/ticket-key-leaf` | crates/pqtr-sched/src/tickets.rs:184 |
| `pqtr/v2/ticket-keys` | crates/pqtr-sched/src/tickets.rs:212 |
| `pqtr/v2/ticket-row-key` | crates/pqtr-sched/src/rows.rs:41 |
| `pqtr/v2/ticket-row-leaf` | crates/pqtr-sched/src/rows.rs:48 |
| `pqtr/v2/ticket-seed` | crates/pqtr-sched/src/tickets.rs:167 |
| `pqtr/v2/ticket-seed-leaf` | crates/pqtr-sched/src/tickets.rs:180 |
| `pqtr/v2/ticket-seeds` | crates/pqtr-sched/src/tickets.rs:190 |
| `pqtr/v2/wrap` | crates/pqtr-sched/src/envelope.rs:207 |

### pqtr-tske

Families: `pqtr/tske` (14).

| tag | where |
|---|---|
| `pqtr/tske/v1` | crates/pqtr-tske/src/sig.rs:7 |
| `pqtr/tske/v1/A` | crates/pqtr-tske/src/ring.rs:119 |
| `pqtr/tske/v1/G` | crates/pqtr-tske/src/kem.rs:58 |
| `pqtr/tske/v1/aad` | crates/pqtr-tske/src/kem.rs:93 |
| `pqtr/tske/v1/beacon` | crates/pqtr-tske/src/release.rs:343 |
| `pqtr/tske/v1/block` | crates/pqtr-tske/src/bft.rs:106 |
| `pqtr/tske/v1/cert` | crates/pqtr-tske/src/bft.rs:278 |
| `pqtr/tske/v1/generation-beacon` | crates/pqtr-tske/src/release.rs:404 |
| `pqtr/tske/v1/m` | crates/pqtr-tske/src/kem.rs:104 |
| `pqtr/tske/v1/pk` | crates/pqtr-tske/src/pool.rs:50 |
| `pqtr/tske/v1/proposal` | crates/pqtr-tske/src/bft.rs:229 |
| `pqtr/tske/v1/release` | crates/pqtr-tske/src/release.rs:85 |
| `pqtr/tske/v1/test-roster` | crates/pqtr-tske/src/sim.rs:109 |
| `pqtr/tske/v1/vote` | crates/pqtr-tske/src/bft.rs:140 |

### sampled-dealing/slotkeys

Families: `pqtr/mpc` (1), `slotkeys` (18).

| tag | where |
|---|---|
| `pqtr/mpc/v2/z` | research/sampled-dealing/slotkeys/src/slot.rs:597 |
| `slotkeys/v1/ch1` | research/sampled-dealing/slotkeys/src/deal.rs:448 |
| `slotkeys/v1/ch2` | research/sampled-dealing/slotkeys/src/deal.rs:461 |
| `slotkeys/v1/ch3` | research/sampled-dealing/slotkeys/src/deal.rs:466 |
| `slotkeys/v1/com` | research/sampled-dealing/slotkeys/src/vole.rs:35 |
| `slotkeys/v1/d` | research/sampled-dealing/slotkeys/src/deal.rs:635, research/sampled-dealing/slotkeys/src/deal.rs:777 |
| `slotkeys/v1/derived` | research/sampled-dealing/slotkeys/src/deal.rs:474 |
| `slotkeys/v1/drbg` | research/sampled-dealing/slotkeys/src/fq.rs:150 |
| `slotkeys/v1/envelope` | research/sampled-dealing/slotkeys/src/slot.rs:102 |
| `slotkeys/v1/gamma` | research/sampled-dealing/slotkeys/src/deal.rs:647, research/sampled-dealing/slotkeys/src/deal.rs:782 |
| `slotkeys/v1/ggm` | research/sampled-dealing/slotkeys/src/vole.rs:27 |
| `slotkeys/v1/keyed` | research/sampled-dealing/slotkeys/src/slot.rs:78 |
| `slotkeys/v1/open` | research/sampled-dealing/slotkeys/src/deal.rs:407 |
| `slotkeys/v1/pair-key` | research/sampled-dealing/slotkeys/src/pair.rs:25 |
| `slotkeys/v1/post` | research/sampled-dealing/slotkeys/src/slot.rs:33, research/sampled-dealing/slotkeys/src/slot.rs:145 |
| `slotkeys/v1/share` | research/sampled-dealing/slotkeys/src/deal.rs:200 |
| `slotkeys/v1/statement` | research/sampled-dealing/slotkeys/src/deal.rs:146 |
| `slotkeys/v1/test-pair` | research/sampled-dealing/slotkeys/src/deal.rs:532 |
| `slotkeys/v1/vec` | research/sampled-dealing/slotkeys/src/vole.rs:39 |

### sampled-dealing/sparse

Families: `pqtr/sparse` (1), `sparse` (11).

| tag | where |
|---|---|
| `pqtr/sparse/ivrf/` | research/sampled-dealing/sparse/src/lottery.rs:21 |
| `sparse/beacon` | research/sampled-dealing/sparse/src/sim.rs:47 |
| `sparse/coin` | research/sampled-dealing/sparse/src/sim.rs:113 |
| `sparse/deal` | research/sampled-dealing/sparse/src/dealing.rs:122 |
| `sparse/deal-coins` | research/sampled-dealing/sparse/src/dealing.rs:205 |
| `sparse/deal-post` | research/sampled-dealing/sparse/src/dealing.rs:273 |
| `sparse/dual` | research/sampled-dealing/sparse/src/dealing.rs:701 |
| `sparse/gamma` | research/sampled-dealing/sparse/src/dealing.rs:608 |
| `sparse/lottery` | research/sampled-dealing/sparse/src/dealing.rs:309 |
| `sparse/pair-key` | research/sampled-dealing/sparse/src/dealing.rs:107 |
| `sparse/session` | research/sampled-dealing/sparse/src/sim.rs:35 |
| `sparse/sim` | research/sampled-dealing/sparse/src/sim.rs:19 |

### silent-ole-keygen

Families: `pqtr/mpc` (1), `silent-ole-keygen` (1).

| tag | where |
|---|---|
| `pqtr/mpc/v2/z` | research/silent-ole-keygen/src/mlkem.rs:79 |
| `silent-ole-keygen/1` | research/silent-ole-keygen/src/auth.rs:6 |

### srpw

Families: `srpw` (12).

| tag | where |
|---|---|
| `srpw/1/coins` | research/srpw/src/cipher.rs:55 |
| `srpw/1/keyproof/ch1` | research/srpw/src/proof.rs:442 |
| `srpw/1/keyproof/ch2` | research/srpw/src/proof.rs:455 |
| `srpw/1/keyproof/coins` | research/srpw/src/proof.rs:517 |
| `srpw/1/keyproof/combine` | research/srpw/src/proof.rs:443 |
| `srpw/1/keyproof/leaf` | research/srpw/src/proof.rs:233 |
| `srpw/1/keyproof/node` | research/srpw/src/proof.rs:167 |
| `srpw/1/keyproof/statement` | research/srpw/src/lib.rs:301 |
| `srpw/1/matrix` | research/srpw/src/lib.rs:154 |
| `srpw/1/payload` | research/srpw/src/cipher.rs:93 |
| `srpw/1/register` | research/srpw/src/lib.rs:235 |
| `srpw/1/setup` | research/srpw/src/lib.rs:149 |

## Tags in more than one crate

| tag | crates | where |
|---|---|---|
| `pqtr/mpc/v2/z` | bitslot-keygen, sampled-dealing/slotkeys, silent-ole-keygen | research/bitslot-keygen/src/key.rs:176, research/sampled-dealing/slotkeys/src/slot.rs:597, research/silent-ole-keygen/src/mlkem.rs:79 |
| `pqtr/v2/sched` | function-release-rs, pqtr-sched | crates/pqtr-sched/src/envelope.rs:23, research/function-release-rs/src/mask.rs:271 |

## Tags with no version segment

A version segment is `v2`, `1` or the like among the first three segments, or a family named like `c1v2`.

| family | crate | tags |
|---|---|---|
| `bitslot` | bitslot-keygen | 12 |
| `c1nm` | c1-nonce-matrix | 6 |
| `ef` | ef-mempool-a | 23 |
| `pqtr/clearing-price-demo` | demo/clearing-price | 1 |
| `pqtr/frel` | function-release-rs | 1 |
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
| function-release-rs | `pqtr/frel/v4/relay` | `pqtr/frel/v4/relay-key` |
| pq-shuffle-rs | `pqtr/shuffle/v1/mac` | `pqtr/shuffle/v1/mac-key` |
| pq-shuffle-rs | `pqtr/shuffle/v1/pad` | `pqtr/shuffle/v1/pad-tag` |
| pqtr-bft | `pqtr/bft/v1/block` | `pqtr/bft/v1/block-leaf` |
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
| pqtr-tske | `pqtr/tske/v1` | `pqtr/tske/v1/A`, `pqtr/tske/v1/G`, `pqtr/tske/v1/aad`, `pqtr/tske/v1/beacon`, `pqtr/tske/v1/block`, `pqtr/tske/v1/cert`, `pqtr/tske/v1/generation-beacon`, `pqtr/tske/v1/m`, `pqtr/tske/v1/pk`, `pqtr/tske/v1/proposal`, `pqtr/tske/v1/release`, `pqtr/tske/v1/test-roster`, `pqtr/tske/v1/vote` |
| sampled-dealing/slotkeys | `slotkeys/v1/d` | `slotkeys/v1/derived`, `slotkeys/v1/drbg` |
| sampled-dealing/sparse | `sparse/deal` | `sparse/deal-coins`, `sparse/deal-post` |

## Bare labels

| label | crates | where |
|---|---|---|
| `/` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:21 |
| `DPF roots` | silent-ole-keygen | research/silent-ole-keygen/src/setup.rs:192 |
| `IKNP` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:109, research/silent-ole-keygen/src/ot.rs:114 |
| `IKNP row` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:90 |
| `MR19 key mask` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:26 |
| `OT context` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:481 |
| `OT pair` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:584 |
| `ask` | pq-shuffle-rs | research/pq-shuffle-rs/src/online.rs:222 |
| `attempt` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:278 |
| `batch commitment` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:529, research/silent-ole-keygen/src/pcg.rs:753, research/silent-ole-keygen/src/pcg.rs:779 |
| `bench` | pq-shuffle-rs | research/pq-shuffle-rs/src/main.rs:64, research/pq-shuffle-rs/src/main.rs:109, research/pq-shuffle-rs/src/main.rs:111 |
| `book` | function-release-rs | research/function-release-rs/src/frel_tests.rs:105 |
| `buyer` | pq-shuffle-rs | research/pq-shuffle-rs/src/main.rs:77 |
| `bytes` | function-release-rs, sampled-dealing/slotkeys | research/function-release-rs/src/draw.rs:49, research/sampled-dealing/slotkeys/src/fq.rs:160 |
| `chain` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:28 |
| `challenge` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:1175 |
| `coin` | pqtr-mpc | crates/pqtr-mpc/src/protocol.rs:1324 |
| `coin-words` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:794 |
| `combine` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:234 |
| `commitment nonce` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:1097 |
| `deal` | pqtr-mpc | crates/pqtr-mpc/src/protocol.rs:1147 |
| `deal salts` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:955 |
| `dealer` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/sim.rs:87 |
| `eta` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:1247 |
| `field` | sampled-dealing/slotkeys | research/sampled-dealing/slotkeys/src/fq.rs:166 |
| `fingerprint coin` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:1170 |
| `g-next` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:118 |
| `ideal commitment` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:411 |
| `ideal-correlation` | silent-ole-keygen | research/silent-ole-keygen/src/corr.rs:226 |
| `junk` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:237 |
| `key` | pq-shuffle-rs | research/pq-shuffle-rs/src/main.rs:72 |
| `key seed` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:351 |
| `key-commit` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:109 |
| `keygen` | pqtr-mpc | crates/pqtr-mpc/src/lib.rs:301 |
| `leaf` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:132 |
| `lottery` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/sim.rs:42 |
| `mac coin` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:1245 |
| `mac-kem` | pq-shuffle-rs | research/pq-shuffle-rs/src/net.rs:464 |
| `mask` | pq-shuffle-rs | research/pq-shuffle-rs/src/online.rs:259 |
| `member noise and MAC` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:313 |
| `mu leaf` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:84 |
| `mu node` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:108, research/silent-ole-keygen/src/protocol.rs:142 |
| `mu salts` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:101 |
| `pair` | pq-shuffle-rs, pqtr-mpc | crates/pqtr-mpc/src/protocol.rs:934, research/pq-shuffle-rs/src/prep.rs:336 |
| `pair roots` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:320 |
| `pair session` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:532 |
| `pair-key` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:101 |
| `pair-master` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/dealing.rs:77 |
| `pairs` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:793 |
| `pairwise` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:55 |
| `pki` | pq-shuffle-rs | research/pq-shuffle-rs/src/net.rs:240 |
| `point` | function-release-rs | research/function-release-rs/src/prep.rs:1690, research/function-release-rs/src/prep/couple.rs:137, research/function-release-rs/src/prep/couple.rs:243 |
| `pqtrnet1` | pqtr-net | crates/pqtr-net/src/handshake.rs:21 |
| `prep-coin` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:281 |
| `private OT coins` | silent-ole-keygen | research/silent-ole-keygen/src/setup.rs:184 |
| `private dealing` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:967 |
| `private salt key` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:727 |
| `product-words` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:795 |
| `products` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:401 |
| `prof` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:80, crates/pqtr-bench/src/bin/pqtr-prof.rs:362, crates/pqtr-bench/src/bin/pqtr-prof.rs:378 |
| `prof-pool` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:213 |
| `prof-v3s` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:313 |
| `prof-v3s-rng` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:321 |
| `public` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:1121, research/silent-ole-keygen/src/protocol.rs:1367, research/silent-ole-keygen/src/protocol.rs:1385, research/silent-ole-keygen/src/protocol.rs:1389 |
| `qa-sd public multipliers` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:86 |
| `random OT pad` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:227 |
| `refresh` | pqtr-mpc | crates/pqtr-mpc/src/pool.rs:204 |
| `reshare` | pqtr-mpc | crates/pqtr-mpc/src/pool.rs:260 |
| `round-key` | pq-shuffle-rs | research/pq-shuffle-rs/src/net.rs:287 |
| `salt` | sampled-dealing/slotkeys | research/sampled-dealing/slotkeys/src/deal.rs:481 |
| `schedule` | pq-shuffle-rs | research/pq-shuffle-rs/src/schedule.rs:82 |
| `script` | pqtr-bft | crates/pqtr-bft/src/script.rs:129 |
| `scripted` | function-release-rs | research/function-release-rs/src/draw.rs:34 |
| `seal-coins` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:385 |
| `sealed until decided` | c1-nonce-matrix | research/c1-nonce-matrix/src/bin/c1nm_measure.rs:229, research/c1-nonce-matrix/src/bin/c1nm_measure.rs:271 |
| `seed1` | pqtr-bench | crates/pqtr-bench/src/bin/pqtr-prof.rs:379 |
| `sender` | pq-shuffle-rs | research/pq-shuffle-rs/src/online.rs:213 |
| `session` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:627 |
| `sig-pub` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:127 |
| `sig-seed` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:126, research/sampled-dealing/sparse/src/lottery.rs:127 |
| `sigma` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:421 |
| `silent OT receiver` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:162 |
| `silent OT sender` | silent-ole-keygen | research/silent-ole-keygen/src/ot.rs:161 |
| `simulated private seed` | silent-ole-keygen | research/silent-ole-keygen/src/pcg.rs:475 |
| `singles` | pq-shuffle-rs | research/pq-shuffle-rs/src/prep.rs:792 |
| `stored` | silent-ole-keygen | research/silent-ole-keygen/src/protocol.rs:1110, research/silent-ole-keygen/src/protocol.rs:1499, research/silent-ole-keygen/src/protocol.rs:1506, research/silent-ole-keygen/src/protocol.rs:1510 |
| `unused` | silent-ole-keygen | research/silent-ole-keygen/src/corr.rs:65 |
| `value` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:160 |
| `weights` | function-release-rs | research/function-release-rs/src/prep.rs:1480 |
| `wots` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:36 |
| `wots-pk` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:64, research/sampled-dealing/sparse/src/lottery.rs:90 |
| `wots-sk` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:57 |
| `x0` | sampled-dealing/sparse | research/sampled-dealing/sparse/src/lottery.rs:125 |
