#!/usr/bin/env python3
"""Run a committee as separate processes on one or several hosts.

    testbed.py run HOSTS.json --on a,b --n 16 --heights 20 [options] --out DIR
    testbed.py table DIR...

HOSTS.json is a file of yours, not of this repository:

    {"a": {"ssh": null, "bind": "127.0.0.1", "dir": "/scratch/pqtr",
           "binary": "/path/pqtr-node", "most": 8},
     "b": {"ssh": "alias", "bind": "192.168.1.5", ..., "wrap": "nice -n 10",
           "tunnel": true}}

`ssh` null is this machine. `bind` must be a loopback or private address;
the node refuses any other. A host with `"tunnel": true` is not on the
others' network: it binds loopback, goes last in --on so that its seats dial
the others and never the reverse, and reaches them through ssh connections
of this script (`ssh -R`, bound to loopback there; one for every 250 links,
and all of that host's traffic passes through this machine). `most` caps the processes the host is given
whatever is asked for. `wrap` goes before the command, for a memory cap.

A run copies the committee file and the host's own keys to a fresh
directory on each host, starts an agent there (agent.py) that starts and
ends the validators, waits, fetches logs and reports, checks that no
process is left, and removes the directory.
"""
import argparse
import io
import json
import os
import random
import shlex
import statistics
import subprocess
import sys
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"]
# Connections one ssh process of a tunnel carries at most.
CARRIED = 250


class Host:
    def __init__(self, name, spec):
        self.name = name
        self.spec = spec
        self.dir = None

    def run(self, command, stdin=None, check=True):
        ssh = self.spec.get("ssh")
        args = SSH + [ssh, command] if ssh else ["sh", "-c", command]
        p = subprocess.run(args, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
        if check and p.returncode != 0:
            raise RuntimeError(f"{self.name}: {command[:80]}: {p.stderr.decode()[-400:]}")
        return p.stdout

    def load(self):
        probe = "import os;print(os.getloadavg()[0], os.cpu_count())"
        load, cpus = self.run(f"python3 -c {shlex.quote(probe)}").split()
        return float(load), int(cpus)


def spread(n, hosts):
    """Seats per host, in proportion to `most`, none above it."""
    most = [h.spec["most"] for h in hosts]
    if sum(most) < n:
        sys.exit(f"{n} processes, but the hosts take {sum(most)}")
    count = [n * m // sum(most) for m in most]
    while sum(count) < n:
        k = max(range(len(hosts)), key=lambda k: most[k] - count[k])
        count[k] += 1
    return [h for h, c in zip(hosts, count) for _ in range(c)]


def fault(text):
    """SEAT@KILL_MS:RESTART_MS"""
    seat, times = text.split("@")
    down, up = times.split(":")
    return [{"seat": int(seat), "at_ms": int(down), "do": "kill"},
            {"seat": int(seat), "at_ms": int(up), "do": "start"}]


def cut(text, n):
    """FROM_MS:UNTIL_MS:K puts the last K seats on their own."""
    a, b, k = map(int, text.split(":"))
    return {"from_ms": a, "until_ms": b, "groups": [int(s >= n - k) for s in range(n)]}


def tunnels(hosts, places, spec):
    """Routes for the hosts behind a tunnel, and the ssh processes."""
    routes, started = [], []
    for k, h in enumerate(hosts):
        if not h.spec.get("tunnel"):
            if any(g.spec.get("tunnel") for g in hosts[:k]):
                sys.exit("hosts with a tunnel go last in --on")
            continue
        # A connection of its own: through a shared one (ControlMaster) the
        # forwards would outlive this process.
        command = SSH + ["-N", "-o", "ExitOnForwardFailure=yes",
                         "-o", "ControlMaster=no", "-o", "ControlPath=none"]
        forwards = []
        for seat, place in enumerate(places):
            if place is h:
                continue
            if place.spec.get("tunnel"):
                sys.exit("one host with a tunnel at a time")
            address = spec["validators"][seat]["address"]
            local = "127.0.0.1:" + address.rsplit(":", 1)[1]
            routes.append({"from": h.name, "seat": seat, "address": local})
            forwards += ["-R", f"{local}:{address}"]
        # Every seat of the host dials through every forward, and one ssh
        # process carries a bounded number of connections (one that carried 988
        # ended with "poll: Invalid argument"): several processes share them.
        seats = sum(place is h for place in places)
        each = 2 * max(1, CARRIED // seats)
        started += [command + forwards[k:k + each] + [h.spec["ssh"]]
                    for k in range(0, len(forwards), each)]
    return routes, started


def make_spec(args, places):
    n = args.n
    profile = json.load(open(args.profile)) if args.profile else None
    regions = len(profile["regions"]) if profile else 1
    t = args.timeouts
    base = random.randrange(20000, 30000 - n)
    protocol = json.loads(args.protocol) if args.protocol else {"consensus": {"item": args.item}}
    return {
        "name": f"{args.label or 'run'}-{random.randrange(1 << 32):08x}",
        "validators": [{"host": h.name, "address": f"{h.spec['bind']}:{base + s}", "region": s % regions}
                       for s, h in enumerate(places)],
        "protocol": protocol,
        "heights": args.heights,
        "timeouts": {"propose": t, "prevote": t // 2, "precommit": t // 2, "step": t // 2, "commit": args.commit},
        "record_prevotes": not args.no_prevotes,
        "profile": profile,
        "cuts": [cut(c, n) for c in args.cut],
        "silent": list(range(n - args.silent, n)),
        "gather_ms": args.gather,
        "linger_ms": args.linger,
        "limit_ms": args.limit,
    }


def tar(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o600
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def execute(args):
    specs = json.load(open(args.hosts))
    hosts = [Host(name, specs[name]) for name in args.on.split(",")]
    places = spread(args.n, hosts)
    spec = make_spec(args, places)
    faults = [f for text in args.kill for f in fault(text)]
    patience = time.time() + args.wait
    while True:
        loads = {h.name: h.load() for h in hosts}
        busy = [name for name, (load, cpus) in loads.items() if load > args.max_load * cpus]
        if not busy:
            break
        if time.time() > patience:
            sys.exit(f"busy, nothing was started: {loads}")
        time.sleep(10)
    print(f"load and cpus: {loads}", flush=True)

    out = os.path.abspath(args.out)
    os.makedirs(out)
    first = hosts[0]
    spec["routes"], commands = tunnels(hosts, places, spec)
    links = []
    try:
        for c in commands:
            # One at a time: a server drops some of many logins begun at once.
            links.append(subprocess.Popen(c, stdin=subprocess.DEVNULL))
            time.sleep(0.5)
        if links:
            time.sleep(3)
            if any(p.poll() is not None for p in links):
                sys.exit("a tunnel did not open")
        for h in hosts:
            h.dir = h.run(f"mkdir -p {h.spec['dir']} && mktemp -d {h.spec['dir']}/run.XXXXXX").decode().strip()
        # The keys are made on the first host and pass through here.
        first.run(f"cat > {first.dir}/spec.json", json.dumps(spec).encode())
        first.run(f"{first.spec['binary']} setup {first.dir}/spec.json {first.dir}/setup")
        made = io.BytesIO(first.run(f"tar -C {first.dir}/setup -cf - ."))
        with tarfile.open(fileobj=made) as t:
            made = {os.path.basename(m.name): t.extractfile(m).read() for m in t if m.isfile()}
        committee = json.loads(made["committee.json"])
        committee["start_ms"] = int(time.time() * 1000) + args.lead
        text = json.dumps(committee).encode()
        agent = open(os.path.join(HERE, "agent.py"), "rb").read()
        for h in hosts:
            seats = [s for s, p in enumerate(places) if p is h]
            plan = {"binary": h.spec["binary"], "seats": seats, "start_ms": committee["start_ms"],
                    "limit_ms": args.limit, "faults": [f for f in faults if f["seat"] in seats]}
            files = {f"node-{s}.key": made[f"node-{s}.key"] for s in seats}
            files |= {"committee.json": text, "agent.json": json.dumps(plan).encode(), "agent.py": agent}
            h.run(f"tar -C {h.dir} -xzf -", tar(files))
        for h in hosts:
            wrap = h.spec.get("wrap", "")
            # Only the redirected command goes to the background: a list
            # would keep the ssh session open until the run is over.
            h.run(f"cd {h.dir} && {{ nohup {wrap} python3 agent.py . > agent.log 2>&1 < /dev/null & }}")
        del committee["validators"]
        meta = {"args": vars(args), "spec": committee, "loads": loads,
                "places": [p.name for p in places]}
        with open(os.path.join(out, "meta.json"), "w") as f:
            json.dump(meta, f)
        end = time.time() + (args.lead + args.limit) / 1000 + 30
        waiting = list(hosts)
        while waiting and time.time() < end:
            time.sleep(1)
            waiting = [h for h in waiting if not h.run(f"cat {h.dir}/done.json 2>/dev/null", check=False)]
        for h in waiting:
            print(f"{h.name}: the agent did not finish", flush=True)
    finally:
        for h in hosts:
            if h.dir:
                collect(h, out)
        for p in links:
            p.terminate()
            p.wait()
    summary = summarize(out)
    print(json.dumps(summary, indent=1))
    return 0 if summary["agree"] and summary["finished"] == summary["expected"] else 1


def collect(h, out):
    """Stop what is left, fetch results, remove the directory."""
    script = f"""cd {h.dir} || exit 1
if [ ! -f done.json ] && [ -f agent.pid ]; then kill "$(cat agent.pid)" 2>/dev/null; sleep 2; fi
left=0
for f in node-*.pid; do [ -f "$f" ] && kill -0 "$(cat "$f")" 2>/dev/null && left=$((left+1)); done
echo $left > left
tar -cf - $(ls | grep -E 'log$|report.json$|^done.json$|^left$')"""
    data = h.run(script)
    where = os.path.join(out, h.name)
    os.makedirs(where, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for m in t:
            if m.isfile() and os.path.basename(m.name) == m.name:
                with open(os.path.join(where, m.name), "wb") as f:
                    f.write(t.extractfile(m).read())
    left = int(open(os.path.join(where, "left")).read())
    if left:
        print(f"{h.name}: {left} processes are left; keeping {h.dir}", flush=True)
    else:
        h.run(f"rm -r {shlex.quote(h.dir)}")


def summarize(out):
    meta = json.load(open(os.path.join(out, "meta.json")))
    reports = []
    for host in set(meta["places"]):
        where = os.path.join(out, host)
        for name in os.listdir(where):
            if name.endswith(".report.json"):
                reports.append(json.load(open(os.path.join(where, name))))
    silent = set(meta["spec"]["silent"])
    active = [r for r in reports if r["seat"] not in silent]
    done = [r for r in active if r["finished"]]
    # A process that was restarted measures only its second life.
    whole = [r for r in done if r["restored"] == 0]
    # A protocol may take more heights than were asked for.
    heights = max((r["target"] for r in done), default=meta["spec"]["heights"])

    def per_height(side, field):
        def flow(r):
            a = r["at_begin"][side].get(field, {"bytes": 0})["bytes"]
            b = r["at_target"][side].get(field, {"bytes": 0})["bytes"]
            return (b - a) / heights
        return statistics.mean(map(flow, whole)) if whole else 0

    def rate(field):
        return statistics.mean((r["at_target"][field] - r["at_begin"][field]) / heights
                               for r in whole) if whole else 0

    kinds = sorted({k for r in whole for k in r["at_target"]["received"]})
    gaps, latency, rounds = [], [], []
    for r in whole:
        hs = r["heights"]
        gaps += [b["decided"] - a["decided"] for a, b in zip(hs, hs[1:])]
        latency += [h["decided"] - h["began"] for h in hs if h["began"] is not None]
        rounds += [h["round"] for h in hs]

    def quantiles(xs):
        xs = sorted(xs)
        pick = lambda q: round(xs[min(len(xs) - 1, int(q * len(xs)))], 1)
        return {"median": pick(0.5), "p90": pick(0.9), "max": pick(1)} if xs else None

    codes, left = {}, 0
    for host in set(meta["places"]):
        where = os.path.join(out, host)
        left += int(open(os.path.join(where, "left")).read())
        path = os.path.join(where, "done.json")
        if os.path.exists(path):
            codes |= json.load(open(path))["codes"]
    refused, digests = {}, {r["digest"] for r in done}
    for r in reports:
        for k, v in r["refused"].items():
            refused[k] = refused.get(k, 0) + v
    return {
        "run": os.path.basename(os.path.normpath(out)),
        "n": len(meta["places"]),
        "hosts": {h: meta["places"].count(h) for h in dict.fromkeys(meta["places"])},
        "loads": meta["loads"],
        "heights": heights,
        "expected": len(meta["places"]) - len(silent),
        "finished": len(done),
        "gathered": sum(r["gathered"] for r in reports),
        "agree": len(digests) == 1,
        "height_ms": quantiles(gaps),
        "began_to_decided_ms": quantiles(latency),
        "later_rounds": sum(x > 0 for x in rounds),
        "received_per_height": {k: round(per_height("received", k)) for k in kinds},
        "sent_per_height": {k: round(per_height("sent", k)) for k in kinds},
        "wire_received_per_height": round(rate("wire_received")),
        "wire_sent_per_height": round(rate("wire_sent")),
        "cpu_ms_total": round(rate("cpu_ms") * heights),
        "target_ms": quantiles([h["decided"] for r in whole for h in r["heights"]
                                if h["height"] == r["target"]]),
        "protocol": outcome(whole),
        "cpu_ms_per_height": round(rate("cpu_ms"), 1),
        "stored_per_height": round(rate("stored_bytes")),
        "syncs_per_height": round(rate("syncs"), 1),
        "peak_mib": max((r["peak_kib"] or 0 for r in reports), default=0) // 1024,
        "connections": sum(r["at_exit"]["connections"] for r in reports),
        "lost": sum(r["at_exit"]["lost"] for r in reports),
        "full": sum(r["at_exit"]["full"] for r in reports),
        "violations": sum(r["at_exit"]["violations"] for r in reports),
        "garbage": sum(r["garbage"] for r in reports),
        "refused": refused,
        "evidence": max((r["evidence"] for r in reports), default=0),
        "failed": {s: c for s, c in codes.items() if c != 0},
        "left": left,
    }


def outcome(reports):
    """What the protocol's reports say in short: errors, blame, bytes."""
    results = [r["protocol"]["result"] for r in reports if r["protocol"]]
    if not results:
        return None
    distinct = lambda k: sorted({json.dumps(x.get(k)) for x in results})
    return {k: distinct(k) for k in ("error", "keys", "blamed", "rejected", "posted", "private")} | {
        "framed_posted": statistics.mean(r["protocol"]["posted"] for r in reports),
        "framed_private": statistics.mean(r["protocol"]["private"] for r in reports)}


def table(dirs):
    print("| run | n | hosts | height ms (median / p90) | began to decided ms | received per height | CPU ms per height | agree |")
    print("|---|---|---|---|---|---|---|---|")
    for d in dirs:
        s = summarize(d)
        g, b = s["height_ms"] or {}, s["began_to_decided_ms"] or {}
        print(f"| {s['run']} | {s['n']} | {' + '.join(map(str, s['hosts'].values()))} "
              f"| {g.get('median')} / {g.get('p90')} | {b.get('median')} / {b.get('p90')} "
              f"| {sum(s['received_per_height'].values()):,} | {s['cpu_ms_per_height']} "
              f"| {s['finished']}/{s['expected']} {'yes' if s['agree'] else 'NO'} |")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    r.add_argument("hosts")
    r.add_argument("--on", required=True, help="names from HOSTS, comma-separated")
    r.add_argument("--n", type=int, required=True)
    r.add_argument("--heights", type=int, default=20)
    r.add_argument("--item", type=int, default=256, help="bytes of payload per block")
    r.add_argument("--protocol", help="JSON of the committee file's protocol field")
    r.add_argument("--profile", help="JSON file of an emulated network")
    r.add_argument("--timeouts", type=int, default=3000, help="propose timeout in ms; the others follow")
    r.add_argument("--commit", type=int, default=1000, help="longest wait for RATIFYs in ms")
    r.add_argument("--no-prevotes", action="store_true", help="blocks do not record prevotes")
    r.add_argument("--silent", type=int, default=0, help="the last K seats say nothing")
    r.add_argument("--kill", action="append", default=[], help=fault.__doc__)
    r.add_argument("--cut", action="append", default=[], help=cut.__doc__)
    r.add_argument("--lead", type=int, default=10000, help="ms from launch to the first height")
    r.add_argument("--gather", type=int, default=30000)
    r.add_argument("--linger", type=int, default=15000)
    r.add_argument("--limit", type=int, default=300000)
    r.add_argument("--max-load", type=float, default=1.0, help="refuse a host above this load per cpu")
    r.add_argument("--wait", type=int, default=0, help="seconds to wait for a busy host")
    r.add_argument("--label")
    r.add_argument("--out", required=True)
    t = sub.add_parser("table")
    t.add_argument("dirs", nargs="+")
    args = p.parse_args()
    if args.command == "table":
        table(args.dirs)
    else:
        sys.exit(execute(args))


main()
