# pqtr-conformance: lane `conformance2` (from 22 December 2026)

Owner of `crates/pqtr-conformance` and `docs/CONFORMANCE.md` after the first line of work ended.
This file is written as the work goes; a section marked *in progress* is not finished.

## Counts of the table at the start

| Status | Rows |
|---|---|
| bound | 39 |
| differs | 2 (D1 and D4) |
| not bound (both sides are functions) | 12 |
| not executable | 8 |
| assumption | 3 |
| superseded | 1 |
| not classified | 1 |

## Conditions of this pass

- The Mac takes no cargo builds. Every Rust build and test ran on persvati through
  `pqtr-remote persvati conformance2 --repo <copy>`: hbox's root disk was full (bus, `migrate`,
  19:00), so `auto` would have sent builds there. The copy is a `git archive` of pqtr HEAD with
  this lane's files laid over it, because the shared working tree held other lanes'
  uncommitted, non-compiling edits (pqtr-tske half moved onto pqtr-bft by `migrate`).
- Isabelle runs on the Mac (`mac-slot`, four threads). Someone rebuilt the HOL heap at 18:29, so
  every heap above it (HOL-Analysis, CryptHOL, every CF_ session) had to be rebuilt before any
  export, at a load average of 90 to 230.

## 1. The runner where the tests run (*in progress*)

The runner was a saved Poly/ML state built on the Mac, and the Mac takes no cargo builds; the
build boxes had none, so no lane after 89dae4d ran these tests (the pqtr-tske, pqtr-roundkey and
pqtr-mpc-improve reports say so). Changed:

- `scripts/build-runner.sh` is two steps. `export` builds the export sessions with Isabelle (one
  `isabelle build` for all of them) and copies the exported SML into `model/`, which is tracked,
  with `model/MANIFEST` (digest of each file, the revision of the theories, which theories were
  not committed there) and `model/THEORIES` (digest of every theory). `load` loads `model/` and
  the drivers into a saved state with any Poly/ML 5.9 (`POLY`, `poly` on `PATH`, or Isabelle's);
  it fails if any driver or exported file does not load, where it used to leave the driver out.
  Locks with `flock` or `lockf`, whichever the machine has.
- `scripts/check-all.sh conformance` loads the runner itself from the tree, so it runs on a
  `git archive` of a commit; it is "not run" only where there is no Poly/ML. The `test` stage no
  longer runs pqtr-conformance (whose tests pass there without comparing anything).
- Both build boxes have Poly/ML 5.9.2 (hbox: `poly` on `PATH`; persvati: in its Isabelle tree).

The export build of the committed proof tree (workshop 3ca19d9, plus this lane's new export
sessions) started at 18:43.

## 2. Tendermint against pqtr-bft (*in progress*)

New export session `export/models` (`Conf_Models.thy`, parent Consensus_Coupling, loading only
the four model theories of Consensus_Models): `astep` of Tendermint_Alg1 (Algorithm 1 line by
line, every process's variables, log, timers and first-time records), `wtstep` of
Tendermint_Weighted, `cstep` of CometBFT_Model, with the voting powers, F, the proposer of
each round and the invalid values as tables. Driver `runner/models.sml`.

`tests/bft_machine.rs` (compiles; not yet run): n machines of `pqtr_bft::machine` with
`Limits::NONE` under a seeded scheduler (deliveries of any sent message at any time, again and
late; any enabled rule or scheduled timer; adaptive corruption within F; corrupt seats sending
any proposal and vote), at n = 4, n = 7 and powers [3, 1, 2, 1, 1].
- `LockRule::Algorithm1` against `astep`: the model accepts every action, the process's whole
  state equals the model's after it, and before each rule fires every rule the log could match
  is asked of `Machine::guard` and of the model, both ways.
- Algorithm 1 and CometBFT v1 against `wtstep`, CometBFT v0.38 against `cstep`: the loose model
  accepts every action and round, step, lock and decision are equal; the strict model is run
  beside it and its first refusal is counted.

The bus peer `migrate` keeps `pqtr_tske::bft` compiling until this lane says the old binding
(`tests/tendermint.rs`, `tests/tm/`) is retired.

## 3. Dispute and blame (*in progress*)

`tests/dispute.rs` (compiles; not yet run) with driver `runner/dispute.sml` for the exported
`conf_dispute` and `conf_rinbox`. Each case is a real session (`protocol::run_session`, n = 7,
corrupt seats 3 and 4) whose check fails; the adversary keeps the chain it sees in the dispute
round and the corrupt seats' dispute posts, the test rebuilds the judged chain from them and
checks that `resolve_dispute` on it gives what the session gave. Fourteen named cases (wrong
check value, no reveal, a reveal that is not one, a missing check post, a wrong deal, an
answered and an unanswered complaint, an answer with another committed version, a message
delivered after its round, two committed versions in one inbox, a received message left out of
or altered in a reveal, a relayed link with a relay that does not open, one posted late, none)
and 24 random combinations; a control drops one honest reveal.

pqtr-mpc: `conformance::keygen_plan` takes the set of relayed links (`keybits_session` passes
none).

## 4. Route M and construction A (*in progress*)

New export session `export/linear` (`Conf_Zp.thy`: p = 2^32 − 5 as a type, prime by a Pratt
certificate; `Conf_Linear.thy`: `linear_release` at the points 1..n, `linear_batch` with digest,
pad and decapsulation as tables, padding by addition). Driver `runner/linear.sml`, test
`tests/linear.rs` (compiles; not yet run): the field, shares, masked vectors and sums, and the
batch rule and every member's sum on batches with a repeated order, a ciphertext copied to the
same and to another member, a changed padded share and a changed masked vector.

pqtr-sched: `conformance::linear` (field operations, `share`, `mask`, `accumulate`, `digests`,
the parts of an order, and per member the decapsulated secrets, pads and `member_sum`); the
functions it calls in `linear.rs` became `pub(crate)`.

## 5. C1 (*in progress*)

`tests/c1_decode.rs` (compiles; not yet run): `decode_interleaved` against `conf_decode_comb`
on 400 boards (n = 4 to 13, 1 to 12 columns, wrong rows past the radius, rows with an error in
the kernel of the combinations), and `differs_exact_agreement_and_combinations` for D4. Driver
command `c1_decode_comb` added to `runner/c1.sml`. No change to pqtr-c1.
