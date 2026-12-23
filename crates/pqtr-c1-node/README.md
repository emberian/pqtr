# pqtr-c1-node

## What it is

One seat of a C1 committee (`crates/pqtr-c1`) per process, on the authenticated links of
`crates/pqtr-net` (`mesh`: ML-KEM-768 handshake signed by ML-DSA-65 identity keys, then
ChaCha20-Poly1305 frames). Each process holds one `Validator`, writes its records to a
`FileStore` in its directory, and starts again from them after it is killed. At its first
start a seat moves the pairwise roots of its key file into its store and rewrites the key file
without them, the old contents scrubbed: its envelope-key ratchets then live in the store only,
at the index reached.

```sh
c1-node setup SPEC.json DIR                 # DIR/committee.json and DIR/seat-<i>.key
c1-node run DIR/committee.json I DIR/seat-I.key DIR
c1-node check DIR                           # the seats' reports agree; prints the figures
python3 crates/pqtr-c1-node/run.py --bin target/release/c1-node --n 4 --heights 8 --out OUT \
    [--silent SEAT] [--kill SEAT@KILL_MS:RESTART_MS]
sh crates/pqtr-c1-node/runs.sh target/release/c1-node OUTDIR   # the report's five runs
```

`run.py` writes the committee file (loopback addresses, a common start six seconds ahead),
starts every seat as a process group of its own under `timeout`, kills and restarts the seat
named by `--kill` (SIGKILL to its group, then the same command again), waits for every process,
and runs `check`. It signals only the processes it started.

## What it backs

`docs/reports/pqtr-c1-v2.md` §14.3 (the runs at n = 4 and 7) and `docs/c1/v2/IMPLEMENTATION_NOTES.md` §10.

## What is real and what is assumed

Real:
- Every message crosses a TCP connection as the bytes of `pqtr_c1::codec`, between processes
  that hold only their own keys and shares.
- Key generation, the chain's Prep sessions at degree 4096, consensus, release, `Done`, a
  seat restarted from its files (`Validator::recover`, its sync quarantine and catch-up).
- `check` compares every seat's master key and the chain key of every height, and each seat
  checks that its key opens a ciphertext made with the master key for that identity.

Assumed or simplified:
- `setup` derives every seat's keys from one seed (the crate's `trusted_setup`) and so sees all
  of them; each seat's file holds only its own part.
- Key generation runs in six synchronous rounds of fixed length before the first block
  (`dkg_round_ms`); a message that misses its round does not count. A seat killed during key
  generation has no key afterwards. A deployment needs the rounds longer than its delivery bound.
- The chain's parameters (R, W, m, T, the tick, the timeouts) are the script's defaults, not
  derived from measured delays. One host, loopback; no wide-area emulation was used.
- A silent seat holds its links and says nothing; no seat equivocates.
