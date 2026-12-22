# A committee as separate processes over TCP

22 December 2026. `crates/pqtr-net` runs the consensus node of `pqtr-bft`, and protocols on it, with
one process per validator and authenticated TCP links. Tags: [RAN] measured in a run described here;
[READ] read in the source named; [INFERRED] reasoning, not measured.

## Results in brief

- Consensus alone decided and agreed at n = 4, 16 and 64 on one host, and at n = 4 and 16 over three
  hosts. Bytes received per validator and height are within 0.6% of the simulator's count [RAN].
- Bit-slot key generation ran at n = 16 and 64 on one host. Each validator held only its own secrets.
  The shares the processes reported lie on one polynomial, and the key they give decapsulates [RAN].
- **Not run yet: n = 100, and key generation spread over hosts.** Two of the three hosts had no free
  cores (section 5).

## 1. What is built

| Part | What it does |
|---|---|
| `handshake`, `frame` | ML-KEM-768 key exchange signed by both ML-DSA-65 identity keys; then length-framed ChaCha20-Poly1305 with a counter as nonce, one key per direction |
| `mesh` | One thread for all sockets; the higher seat dials and redials; bounded queues per peer in both directions; counters per peer and category; broadcast as point-to-point sends |
| `shape` | Emulated delay, jitter, loss, uplink rate and partitions, applied by the sender |
| `store` | Append-only file, synced before anything the state depends on is sent; read back after a restart |
| `host` | `pqtr_bft::net::Network` over the mesh and a clock. The simulator is the other implementation |
| `rounds` | One validator's side of a protocol: one round per height, broadcasts inside the RATIFY, private messages on the links, both opened under the recorded root |
| `run`, `cli`, `pqtr-node` | The program, from a committee file to a report |
| `testbed/` | `testbed.py` starts, collects and tears down a run over ssh; `agent.py` runs one host's processes, each a session of its own with a PID file and a time limit |

`rustix` is the one direct dependency new to the workspace's manifests; it was already in the lock
file. It gives `poll`, a non-blocking `connect` and the process CPU clock without unsafe code here.
No async runtime was in the tree, and none was added.

**What the link protects.** Contents and order between two validators, against anyone without their
identity keys; a session key stays secret if an identity key leaks later. A changed, repeated, dropped
or reordered frame ends the connection. **What it does not.** It hides neither who talks to whom, nor
when, nor how much. It is no evidence for a third party: that comes from the signed votes. A flood of
connections can crowd out honest handshakes; there is a cap on strangers and no rate limit.

## 2. Reproducing a run

`HOSTS.json` names your hosts; its format is at the head of `testbed.py`.

```sh
cargo build --release -p pqtr-net --bin pqtr-node
(cd research/bitslot-keygen && cargo build --release --bin bitslot-node)
T="python3 crates/pqtr-net/testbed/testbed.py run HOSTS.json"
$T --on a --n 16 --heights 30 --out out/a16                                    # consensus
$T --on a,b,c --n 16 --heights 30 --out out/x16                                # over hosts
$T --on a --n 16 --heights 30 --profile crates/pqtr-net/testbed/wan5.json --out out/w16
$T --on a --n 16 --heights 32 --silent 5 --timeouts 1000 --commit 500 --out out/silent
$T --on a --n 16 --heights 200 --kill 3@2000:8000 --timeouts 1000 --commit 500 --out out/kill
$T --on a --n 16 --heights 200 --cut 2000:9000:8 --timeouts 1000 --commit 500 --out out/cut
$T --on b --n 16 --heights 1 --protocol '{"bitslot":{"keys":1}}' --out out/b16  # binary: bitslot-node
bitslot-node check 16 out/b16/*/node-*.a.report.json
cargo run --release -p pqtr-net --example simulated -- 16 30 256               # the simulator's bytes
```

A run refuses a busy host unless told to wait. It listens on loopback or a private address only,
checks afterwards that no process is left, and removes its directory on each host.

## 3. Consensus alone

One host: 16 virtual cores shared with other work, loopback, load 2 to 3 before each run. Blocks carry
256 bytes of payload and record every vote. "Interval" is the time between two decisions at one
validator. Each row is one run, so the spread is over heights and validators, not over runs.

| n | Heights | Interval ms, median / p90 | Start of height to decision, median | Received per validator and height | Simulator | CPU ms per validator and height |
|---|---|---|---|---|---|---|
| 4 | 30 | 29 / 38 | 24 ms | 63,096 | 62,746 | 14.3 |
| 16 | 30 | 43 / 55 | 34 ms | 304,269 | 303,391 | 23.9 |
| 64 | 20 | 473 / 560 | 370 ms | 1,253,032 | 1,248,640 | 76.6 |
| 100 | 15 | not run | not run | not run | 1,935,882 | not run |

By category at n = 64: proposals 616,552 (simulator 616,370), votes 426,325 (426,925), RATIFYs 210,154
(205,345). RATIFYs are higher because the simulator stops at the last decision, before the last
RATIFYs arrive, and a node keeps serving them [INFERRED]. Framing, handshakes and heartbeats add 0.3%
(1,257,014 bytes on the sockets at n = 64). CPU per validator is several times the simulator's (3.8 ms
at n = 16), whose rosters remember which signatures were found good, so that n nodes check each once;
each process here checks for itself, seals its links and syncs its file about four times a height. At
n = 64 there are four processes to a core, so that interval is mostly waiting for a core [INFERRED].

Over three hosts, two on one wireless LAN and one about 120 ms of round trip away through an ssh
tunnel. **The two LAN hosts were overloaded at the time (load 43 and 58 on 24 threads): read these as a
check that it works, not as timings.**

| n | Per host | Interval ms, median / p90 | Received per height | CPU ms per height |
|---|---|---|---|---|
| 4 | 1 + 1 + 2 | 318 / 366 | 62,373 | 9.0 |
| 16 | 4 + 4 + 8 | 492 / 640 | 304,186 | 28.2 |

Emulated wide area on the one host (`wan5.json`: five regions, 31 to 128 ms one way, 5% jitter, 0.1%
packet loss, 1 Gbit/s uplink; the figures are chosen to be plausible, not taken from a measurement):

| n | Interval ms, median / p90 | Start of height to decision, median | Received per height |
|---|---|---|---|
| 16 | 441 / 510 | 283 ms | 300,260 |
| 64 | 777 / 863 | 575 ms | 1,222,715 |

## 4. Faults, n = 16, one host

| Run | Outcome |
|---|---|
| 5 validators silent (f = 5) | The 11 others decided 32 heights and agreed. Median interval 583 ms, the wait for missing RATIFYs. Heights whose first proposers are silent take up to 5 extra rounds and 18.3 s, because timeouts grow per round. Two cycles of 16 heights took 104 s |
| One process killed at 2.0 s, restarted at 8.0 s | All 16 reached height 200 and agreed. It came back from its file at height 46, took the missing blocks as commits, and was level with the others 1.5 s after its restart |
| Halves cut from 2 to 9 s | No decision during the cut; longest interval 8.2 s; all 16 agreed at height 200 |

A first silent run asked for 48 heights within 120 s and reached its limit at height 42. It was slow
and not stuck, for the reason in the first row.

## 5. Bit-slot key generation

`bitslot-node`: 14 heights for one key, 16 with stripes. "Bodies" are what `batch_bytes` counts.

| n | Keys | Network | Time | Bodies posted + private | With framing and openings | CPU ms per validator |
|---|---|---|---|---|---|---|
| 16 | 1 | loopback | 1.34 s | 37,376 + 24,304 | 42,096 + 31,568 | 323 |
| 16 | 1 | `wan5` | 5.84 s | the same | the same | 534 |
| 16 | 96 | loopback | 11.8 s | 210,944 + 1,535,408 | 216,608 + 1,545,524 | 3,631 |
| 16 | 96 | `wan5` | 11.3 s | the same | the same | 4,147 |
| 64 | 1 | loopback | 5.81 s | 207,104 + 30,144 | 225,984 + 67,392 | 1,141 |

An earlier run of the first row took 0.78 s: one-host times move with the load of the host. In the
96-key rows one height takes 4 to 10 s: a validator computes in the thread that runs consensus.
Consensus itself is by far the larger part of the traffic: 4.3 MB per validator for the 14 heights at
n = 16 with one key, against 74 kB of protocol.

A broadcast is received twice, in the RATIFY and again in the block that records it. The table counts
it once.

| Fault, n = 16, one key | Outcome |
|---|---|
| 5 silent | 49.6 s; the 11 hold one key; the silent are listed as rejected dealers and nobody is blamed |
| Process killed at 1.5 s, restarted at 4 s (`wan5`) | The 15 others hold one key. The restarted validator follows the chain and has no share: its program keeps no protocol state on disk. The run took 22 s, since the others waited for it to finish |
| Halves cut from 1.5 to 7 s (`wan5`) | 11.8 s; all 16 hold one key |

Still to run, when the hosts have free cores: consensus at n = 100 and 64 over three hosts, and key
generation at n = 100 with and without `wan5` and at n = 16, over three hosts.

## 6. What is still simulated

- A consensus harness is not a production node: no mempool, no peer discovery, no state sync beyond
  sending commits, no rate limits, a fixed committee.
- Wide-area delay is injected by the sender. TCP itself runs over loopback or the LAN, so slow start
  and congestion over a long path are not there. Loss is modelled as one more round trip.
- The coins of key generation are the digest of the block that records a round. That block's proposer
  can influence it. It stands in for a randomness beacon and is not one.
- Private messages rest on the link's encryption. A dealer's message that fails to arrive before its
  round ends is asked for in public, as in the prototype.
- Reports contain key shares so that a run can be checked. A real validator would never write them out.

## 7. Moving another protocol here

For every crate: write the party as an async function over `rounds::Party` that holds one validator's
secrets; send with `send`, wait with `end_round`, read with `received`; draw nothing from other
parties' state; make a binary that calls `cli::main`; test it with `run` in threads on loopback.

| Crate | What is there [READ] | Steps |
|---|---|---|
| `pqtr-tske` | `Validator` holds one party's state; `sim::run_dkg` moves posts and openings by phase | A phase is a round: a `Post` becomes a broadcast, an `Opening` a private message. Releases: `App::precommit` and `App::ratify`, as `pqtr-bft/README.md` lists |
| `pqtr-mpc` | `Party` holds its own seed and inbox; the engine moves `Msg` and `Post` by `Round` | `Round` maps to rounds; `commit_round` and its signed root go, the RATIFY's root replaces them |
| `pqtr-c1` | `Validator::handle` and `on_timeout` return `Out`, under any delivery order; its own consensus | First onto `pqtr-bft`; then the dealing sessions as rounds, the ω and ζ messages as `App` messages |
| `function-release-rs` | `prep` and the online part compute for all parties in one function | Split by party first; online openings need messages faster than a height, which `rounds` does not offer |
| `pq-shuffle-rs` | The same, with one-time-key chains for rounds inside a height | The same, and its own channel for online steps |
| `silent-ole-keygen` | The simulator routes two-party setup messages in a fixed order | Pairwise steps on the links between heights, their transcript in the next RATIFY |
| `ef-mempool-a`, `srpw`, `pqtr-sched` | Members act alone on chain data | An `App` that reads blocks and releases in its RATIFY; needs senders outside the committee, which have no link here |
