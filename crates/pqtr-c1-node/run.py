#!/usr/bin/env python3
"""A C1 committee on one host over loopback: every seat its own process (`c1-node run`).

    python3 crates/pqtr-c1-node/run.py --bin target/release/c1-node --n 4 --heights 8 --out OUT
        [--silent SEAT] [--kill SEAT@KILL_MS:RESTART_MS] [--profile P-R4096-N4] ...

Steps: `c1-node setup` writes the committee file and one key file per seat; every seat is
started as a process group of its own, under `timeout`, with its PID kept; `--kill` sends
SIGKILL to that seat's process group at KILL_MS after the common start and starts it again with
the same arguments at RESTART_MS (it resumes from its files); when every process has exited,
`c1-node check OUT` compares the reports and prints the figures. Only processes this script
started are ever signalled, by the PIDs it holds. Standard library only.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--n", type=int, required=True)
    ap.add_argument("--heights", type=int, default=8)
    ap.add_argument("--extra", type=int, default=None,
                    help="heights consensus runs beyond the measured ones; default 4 R + heights + 2 T, "
                         "so that the sessions the chain opens at the first blocks close and the last "
                         "keys reach the chain")
    ap.add_argument("--profile", default=None)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=0, help="first port; 0 picks one from the PID")
    ap.add_argument("--silent", type=int, action="append", default=[])
    ap.add_argument("--kill", default=None, help="SEAT@KILL_MS:RESTART_MS")
    ap.add_argument("--round", type=int, default=4)
    ap.add_argument("--stock", type=int, default=6)
    ap.add_argument("--open-per-block", type=int, default=2)
    ap.add_argument("--retry", type=int, default=12)
    ap.add_argument("--tick-ms", type=int, default=300)
    ap.add_argument("--dkg-round-ms", type=int, default=2500)
    ap.add_argument("--timeouts", default="1500,1000,1000,500", help="propose,prevote,precommit,step")
    ap.add_argument("--limit-ms", type=int, default=300_000)
    ap.add_argument("--linger-ms", type=int, default=8_000)
    a = ap.parse_args()
    profile = a.profile or {4: "P-R4096-N4", 7: "P-R4096-N7"}[a.n]
    if a.extra is None:
        a.extra = 4 * a.round + a.heights + 2 * a.retry
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=False)
    port = a.port or 20000 + (os.getpid() % 2000) * 10
    propose, prevote, precommit, step = (int(x) for x in a.timeouts.split(","))
    start_ms = int(time.time() * 1000) + 6000
    spec = {
        "name": f"c1-{a.n}-{os.getpid()}",
        "validators": [{"host": "local", "address": f"127.0.0.1:{port + i}"} for i in range(a.n)],
        "protocol": {"c1": {
            "profile": profile, "heights": a.heights, "extra": a.extra, "round": a.round,
            "stock": a.stock, "open_per_block": a.open_per_block, "retry": a.retry,
            "tick_ms": a.tick_ms, "dkg_round_ms": a.dkg_round_ms}},
        "heights": a.heights,
        "timeouts": {"propose": propose, "prevote": prevote, "precommit": precommit, "step": step,
                     "commit": 0},
        "silent": a.silent,
        "start_ms": start_ms,
        "gather_ms": 5000,
        "linger_ms": a.linger_ms,
        "limit_ms": a.limit_ms,
    }
    with open(os.path.join(out, "spec.json"), "w") as f:
        json.dump(spec, f)
    subprocess.run([a.bin, "setup", os.path.join(out, "spec.json"), out], check=True)
    committee = os.path.join(out, "committee.json")
    limit_s = a.limit_ms // 1000 + 60

    def start(i, life):
        log = open(os.path.join(out, f"seat-{i}.{life}.log"), "w")
        p = subprocess.Popen(
            ["timeout", str(limit_s), a.bin, "run", committee, str(i),
             os.path.join(out, f"seat-{i}.key"), out],
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        with open(os.path.join(out, f"seat-{i}.{life}.pid"), "w") as f:
            f.write(str(p.pid))
        return p

    procs = {i: start(i, "a") for i in range(a.n)}
    events = []
    kill = None
    if a.kill:
        seat, times = a.kill.split("@")
        k, r = times.split(":")
        kill = (int(seat), start_ms + int(k), start_ms + int(r))
    killed = False
    restarted = False
    deadline = time.time() + limit_s + 30
    while time.time() < deadline:
        now = time.time() * 1000
        if kill and not killed and now >= kill[1]:
            p = procs[kill[0]]
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            killed = True
            events.append({"at_ms": now - start_ms, "event": "killed", "seat": kill[0]})
        if kill and killed and not restarted and now >= kill[2]:
            procs[kill[0]] = start(kill[0], "b")
            restarted = True
            events.append({"at_ms": now - start_ms, "event": "restarted", "seat": kill[0]})
        if all(p.poll() is not None for p in procs.values()) and (not kill or restarted):
            break
        time.sleep(0.05)
    for p in procs.values():
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    with open(os.path.join(out, "events.json"), "w") as f:
        json.dump(events, f)
    codes = {i: p.returncode for i, p in procs.items()}
    print(json.dumps({"exit_codes": codes, "events": events}))
    r = subprocess.run([a.bin, "check", out], capture_output=True, text=True)
    print(r.stdout)
    print(r.stderr, file=sys.stderr)
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
