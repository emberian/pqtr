#!/usr/bin/env python3
"""Runs one host's validators of a testbed run, and ends them.

agent.py <dir>: reads <dir>/agent.json, starts one process per seat, kills
and restarts the ones the plan names, waits, and writes <dir>/done.json.
Every child is its own session and is stopped through the handle this
process holds. When the limit is reached, or on SIGTERM, all are killed.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time


def main():
    root = os.path.abspath(sys.argv[1])
    os.chdir(root)
    plan = json.load(open("agent.json"))
    with open("agent.pid", "w") as f:
        f.write(str(os.getpid()))
    children, events = {}, []
    start = plan["start_ms"] / 1000
    limit = start + plan["limit_ms"] / 1000 + 5

    def now():
        return time.time() - start

    def launch(seat):
        args = [plan["binary"], "run", "committee.json", str(seat), f"node-{seat}.key", "."]
        guard = shutil.which("timeout")
        if guard:
            # If this agent dies, the children still end.
            left = max(1, int(limit - time.time()) + 10)
            args = [guard, "--foreground", "-k", "5", str(left)] + args
        log = open(f"node-{seat}.log", "ab")
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 start_new_session=True)
        log.close()
        with open(f"node-{seat}.pid", "w") as f:
            f.write(str(child.pid))
        children[seat] = child

    def kill(seat, sig=signal.SIGKILL):
        child = children.get(seat)
        if child and child.poll() is None:
            # The child leads its own process group.
            os.killpg(child.pid, sig)
            child.wait()

    def stop(*_):
        for seat in list(children):
            kill(seat)
        events.append({"at": now(), "event": "stopped"})
        finish("stopped")
        sys.exit(1)

    def finish(how):
        codes = {str(s): c.poll() for s, c in children.items()}
        with open("done.tmp", "w") as f:
            json.dump({"how": how, "codes": codes, "events": events,
                       "load_after": os.getloadavg()}, f)
        os.rename("done.tmp", "done.json")

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    for seat in plan["seats"]:
        launch(seat)
    faults = sorted(plan["faults"], key=lambda f: f["at_ms"])
    while True:
        while faults and now() * 1000 >= faults[0]["at_ms"]:
            f = faults.pop(0)
            if f["do"] == "kill":
                kill(f["seat"])
            else:
                launch(f["seat"])
            events.append({"at": now(), "event": f["do"], "seat": f["seat"]})
        if not faults and all(c.poll() is not None for c in children.values()):
            finish("ended")
            return
        if time.time() > limit:
            stop()
        time.sleep(0.02)


main()
