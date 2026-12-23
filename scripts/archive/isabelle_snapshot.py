#!/usr/bin/env python3
"""Build every session of a theory tree, from a frozen copy, under the sessions' own names.

    isabelle_snapshot.py export  RUN --tree NAME=DIR | NAME=REPO@COMMIT:PATH ...
    isabelle_snapshot.py start   RUN --host HOST [--fresh-base] [--ignore-load]
    isabelle_snapshot.py status  RUN
    isabelle_snapshot.py collect RUN
    isabelle_snapshot.py verify  RUN DIR

RUN is a new directory outside every repository. `export` freezes the theories there and hashes
them. `start` copies them to a build host, makes a private Isabelle user home (so a private heap
store) and starts one detached build. A host entry with "local": true is the machine this tool runs on:
the same steps, without ssh. It refuses a remote host that is not Linux, a host without free
cores (unless `--ignore-load` says the host's owner accepts the build as it is: lowest priority, behind
the host's own launcher), and a second run at a time. `collect` brings the logs back and writes result.json and
table.md. `verify` compares a directory of sessions, such as an archive's isabelle/, with what the run built. HOST is a key of "build_hosts" in the local configuration (see README.md); no host name
is stored in this repository.
"""
import argparse, datetime, hashlib, json, os, re, shlex, shutil, subprocess, sys, tarfile, time, io
from pathlib import Path

CONFIG = Path(os.environ.get("PQTR_ARCHIVE_CONFIG", Path(__file__).resolve().parents[3] / "pqtr-archives/config.json"))
KEEP = {".thy", ".ML", ".md"}
KEEP_NAMES = {"ROOT", "ROOTS"}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def wanted(rel):
    return rel.suffix in KEEP or rel.name in KEEP_NAMES


def git(repo, *args, binary=False):
    out = subprocess.run(["git", "-C", str(repo), *args], check=True, stdout=subprocess.PIPE).stdout
    return out if binary else out.decode().rstrip("\n")


def export_dir(src, dst):
    """Copy, then hash both sides; a file edited during the copy is copied again."""
    for attempt in range(5):
        if dst.exists():
            shutil.rmtree(dst)
        rels = sorted(p.relative_to(src) for p in src.rglob("*") if p.is_file() and wanted(p.relative_to(src)))
        for rel in rels:
            (dst / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src / rel, dst / rel)
        again = sorted(p.relative_to(src) for p in src.rglob("*") if p.is_file() and wanted(p.relative_to(src)))
        if again == rels and all(sha(src / r) == sha(dst / r) for r in rels):
            return
    sys.exit(f"{src} kept changing during five copies")


def cmd_export(a):
    run = Path(a.run)
    if (run / "export.json").exists():
        sys.exit(f"{run} already holds an export; use a new directory")
    record = {"exported": now(), "trees": {}}
    for spec in a.tree:
        name, _, where = spec.partition("=")
        dst = run / "theories" / name
        if "@" in where:
            repo, _, rest = where.partition("@")
            commit, _, path = rest.partition(":")
            commit = git(repo, "rev-parse", "--verify", commit + "^{commit}")
            blob = git(repo, "archive", "--format=tar", f"{commit}:{path}", binary=True)
            with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
                for m in tar.getmembers():
                    if m.isfile() and wanted(Path(m.name)):
                        out = dst / m.name
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(tar.extractfile(m).read())
            info = {"commit": commit, "path": path, "not_at_commit": []}
        else:
            src = Path(where).resolve()
            export_dir(src, dst)
            top = Path(git(src, "rev-parse", "--show-toplevel"))
            path = src.relative_to(top)
            dirty = git(top, "status", "--porcelain", "--untracked-files=all", "--", str(path)).splitlines()
            gone = {str(Path(l[3:].strip('"')).relative_to(path)) for l in dirty}
            info = {"commit": git(top, "rev-parse", "HEAD"), "path": str(path),
                    "not_at_commit": sorted(f for f in gone if (dst / f).exists())}
        files = {}
        for p in sorted(dst.rglob("*")):
            if p.is_file():
                files[str(p.relative_to(dst))] = {"sha256": sha(p), "lines": len(p.read_bytes().splitlines())}
        info["files"] = files
        record["trees"][name] = info
        print(f"{name}: {len(files)} files, {len(info['not_at_commit'])} differ from or are absent at {info['commit'][:10]}")
    (run / "export.json").write_text(json.dumps(record, indent=1) + "\n")


# Runs on the build host. Everything it writes is under its own directory.
HOST_SCRIPT = r'''#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
work=$PWD
ISA=@ISABELLE@
export USER_HOME="$work/home"
user_dir="$USER_HOME/.isabelle/$("$ISA" getenv -b ISABELLE_IDENTIFIER)"
mkdir -p "$user_dir/etc" out/errors
cp @BASE_USER_DIR@/etc/components "$user_dir/etc/components"
ml=$(basename "$(ls -d @BASE_USER_DIR@/heaps/polyml-* | head -1)")   # ML system and platform
mkdir -p "$user_dir/heaps/$ml/log"
# Heaps of library sessions only. Isabelle checks their source digests and rebuilds one that is stale.
for s in @BASE_SESSIONS@; do
  cp "@BASE_USER_DIR@/heaps/$ml/$s" "$user_dir/heaps/$ml/$s" &&
  cp "@BASE_USER_DIR@/heaps/$ml/log/$s.db" "$user_dir/heaps/$ml/log/$s.db"
done
dirs=(); while read -r f; do dirs+=(-D "$(dirname "$f")"); done < <(find theories -name ROOT | sort)
# A session's own timeout option takes precedence; this bounds one that has none.
opts=(-o timeout=1800 -o threads=@THREADS@ -o timeout_scale=@SCALE@ -o quick_and_dirty=false)
"$ISA" version > out/version.txt
"$ISA" getenv -b ISABELLE_HEAPS > out/heaps.txt
date -u +%Y-%m-%dT%H:%M:%SZ > out/started.txt
uptime > out/uptime-start.txt
echo "$(uname -s) $(uname -m), $(nproc 2>/dev/null || sysctl -n hw.ncpu) cores" > out/machine.txt   # the kind of machine, never its name
"$ISA" build -n -l "${dirs[@]}" > out/sources.txt 2>&1
nice -n 19 "$ISA" build -v -j 1 "${dirs[@]}" "${opts[@]}" > out/build.log 2>&1
echo $? > out/build.rc
grep -oE '^[A-Za-z0-9_-]+ FAILED' out/build.log | cut -d' ' -f1 | sort -u | while read -r s; do
  "$ISA" build_log -H Error "$s" > "out/errors/$s.txt" 2>&1
done
uptime > out/uptime-end.txt
date -u +%Y-%m-%dT%H:%M:%SZ > out/finished.txt
'''


def host_config(name):
    cfg = json.loads(CONFIG.read_text())["build_hosts"]
    if name not in cfg:
        sys.exit(f"{name} is not in {CONFIG}; known: {', '.join(cfg)}")
    return cfg[name]


def ssh(h, script, check=True):
    """Run a shell script on the host: over ssh, or here when the host entry is local."""
    argv = ["bash", "-c", script] if h.get("local") else ["ssh", h["ssh"], script]
    return subprocess.run(argv, check=check, stdout=subprocess.PIPE, text=True).stdout


def at(h, path):
    """A path on the host, as rsync names it."""
    return str(Path(path).expanduser()) if h.get("local") else f"{h['ssh']}:{path}"


def workdir(h):
    return str(Path(h["work"]).expanduser()) if h.get("local") else h["work"]


def blocked(h, ignore_load=False):
    """Why a build may not start on this host now, or None. A Mac is a build host only as the machine this
    tool runs on (a local entry). With ignore_load a busy host is no reason: the build still runs at the lowest
    priority and behind the configured launcher."""
    out = ssh(h, f"uname -s; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 0; "
                 f"cut -d' ' -f1 /proc/loadavg 2>/dev/null || sysctl -n vm.loadavg 2>/dev/null | tr -d '{{}}' | awk '{{print $1}}' || echo 0; "
                 f"for d in {shlex.quote(workdir(h))}/*/; do [ -f $d/job.pid ] && [ ! -f $d/out/finished.txt ] && "
                 f"kill -0 $(cat $d/job.pid) 2>/dev/null && echo $d; done; true").split("\n")
    system, cores, load, other = out[0], int(out[1]), float(out[2]), [x for x in out[3:] if x]
    if system != "Linux" and not h.get("local"):
        sys.exit(f"refused: the build host runs {system}; a remote build host must run Linux")
    if other:
        return f"another snapshot build is running there: {other[0]}"
    need = h.get("threads", 4)
    if load + need > cores and not ignore_load:
        return f"load {load} on {cores} cores leaves fewer than {need} free"
    return None


def cmd_start(a):
    run, h = Path(a.run).resolve(), host_config(a.host)
    until = time.time() + 3600 * a.wait
    while (why := blocked(h, a.ignore_load)):
        if time.time() >= until:
            sys.exit(f"not started: {why}")
        print(f"{now()} waiting: {why}", flush=True)
        time.sleep(300)
    if (run / "job.json").exists():
        sys.exit("this run was already started")
    remote = f"{workdir(h)}/{run.name}"
    if ssh(h, f"test -e {shlex.quote(remote)} && echo yes || true").strip():
        sys.exit(f"{remote} exists on the host; choose another run name")
    base = [] if a.fresh_base else h["base_sessions"]
    script = HOST_SCRIPT
    for k, v in {"ISABELLE": h["isabelle"], "BASE_USER_DIR": h["base_user_dir"], "BASE_SESSIONS": " ".join(base),
                 "THREADS": str(h.get("threads", 4)), "SCALE": str(h.get("timeout_scale", 3))}.items():
        script = script.replace(f"@{k}@", v)
    (run / "host-build.sh").write_text(script)
    ssh(h, f"mkdir -p {shlex.quote(remote)}")
    subprocess.run(["rsync", "-a", str(run / "theories"), str(run / "host-build.sh"), at(h, remote) + "/"], check=True)
    if h.get("local"):
        # No setsid on a Mac: the job is made the leader of its own session and group here, under a time limit.
        limit = shutil.which("gtimeout") or shutil.which("timeout") or sys.exit("no timeout or gtimeout on this machine: the job would have no time limit")
        env = dict(os.environ, **dict(x.split("=", 1) for x in h.get("launch_env", "").split()))
        with open(f"{remote}/job.log", "wb") as log:
            job = subprocess.Popen([limit, h.get("limit", "4h"), *shlex.split(h.get("launcher", "")), "bash", "host-build.sh"], cwd=remote, env=env,
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        pid = str(job.pid)
        Path(remote, "job.pid").write_text(pid + "\n")
    else:
        launch = (f"cd {shlex.quote(remote)} && {{ {h.get('launch_env', '')} nohup setsid timeout {h.get('limit', '4h')} "
                  f"{h.get('launcher', '')} bash host-build.sh > job.log 2>&1 < /dev/null & echo $! > job.pid; }}; cat job.pid")
        pid = ssh(h, launch).strip()
    (run / "job.json").write_text(json.dumps({"host": a.host, "dir": remote, "pid": pid, "base_heaps_copied": base}, indent=1) + "\n")
    print(f"started, pid {pid}, in {remote}")


def cmd_status(a):
    run = Path(a.run)
    job = json.loads((run / "job.json").read_text())
    h = host_config(job["host"])
    print(ssh(h, f"cd {shlex.quote(job['dir'])}; ps -o pid,etime,args -p {job['pid']} | cut -c1-160; cat job.log | tail -5; "
                 f"grep -E '^(Finished|Running|Building|Session|[A-Za-z0-9_-]+ (FAILED|CANCELLED))' out/build.log | tail -40; "
                 f"cat out/build.rc 2>/dev/null; uptime"))


FINISHED = re.compile(r"^Finished (\S+) \((\d+):(\d+):(\d+) elapsed time(?:, (\d+):(\d+):(\d+) cpu time)?", re.M)


def sources(text, trees_root):
    """`isabelle build -n -l`: a line 'Session Chapter/Name', then one indented path per source file."""
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"^Session (\S+)", line)
        if m:
            cur = m.group(1).rsplit("/", 1)[-1]
            out[cur] = []
        elif cur and line.startswith("  "):
            p = line.strip()
            if trees_root in p:
                out[cur].append(p.split(trees_root, 1)[1])
    return out


def own_sessions(export, theories):
    """Names declared in the exported ROOT files, with the tree and options of each."""
    out = {}
    for tree, info in export["trees"].items():
        for f in info["files"]:
            if Path(f).name == "ROOT":
                text = re.sub(r"\(\*.*?\*\)", "", (theories / tree / f).read_text(), flags=re.S)
                for m in re.finditer(r'^session\s+"?([\w-]+)"?.*?=\s*"?([\w-]+)"?\s*\+', text, re.M):
                    out[m.group(1)] = {"tree": tree, "root": f, "parent": m.group(2)}
    return out


def cmd_collect(a):
    run = Path(a.run)
    job = json.loads((run / "job.json").read_text())
    out = run / "out"
    if a.partial:                       # a run that was stopped: use the logs already here
        h = {}
    else:
        h = host_config(job["host"])
        subprocess.run(["rsync", "-a", at(h, job["dir"]) + "/out/", str(out)], check=True)
        if not (out / "build.rc").exists():
            sys.exit("the build has not ended (--partial records a run that was stopped)")
    export = json.loads((run / "export.json").read_text())
    log = (out / "build.log").read_text(errors="replace")
    done = {m.group(1): m for m in FINISHED.finditer(log)}
    failed = set(re.findall(r"^([\w-]+) FAILED", log, re.M))
    cancelled = set(re.findall(r"^([\w-]+) CANCELLED", log, re.M))
    src = sources((out / "sources.txt").read_text(errors="replace"), f"{job['dir']}/theories/")
    own = own_sessions(export, run / "theories")
    sessions, listed = {}, set()
    for name, o in own.items():
        files = {}
        for p in src.get(name, []):
            tree, _, rel = p.partition("/")
            f = export["trees"].get(tree, {}).get("files", {}).get(rel)
            if f and rel.endswith(".thy"):
                files[p] = f
                listed.add(p)
        r = {"parent": o["parent"], "root": f"{o['tree']}/{o['root']}", "theories": len(files),
             "lines": sum(f["lines"] for f in files.values()), "files": {p: f["sha256"] for p, f in files.items()}}
        if name in done:
            m = done[name]
            r["status"] = "finished"
            r["elapsed_s"] = int(m[2]) * 3600 + int(m[3]) * 60 + int(m[4])
            if m[5]:
                r["cpu_s"] = int(m[5]) * 3600 + int(m[6]) * 60 + int(m[7])
        elif name in failed:
            r["status"] = "failed"
            e = out / "errors" / f"{name}.txt"
            text = e.read_text(errors="replace") if e.exists() else ""
            errs = [l for l in text.splitlines() if l.strip()] or \
                   [l for l in log.split(f"{name} FAILED", 1)[1].splitlines() if l.startswith("***")]
            r["first_error"] = "\n".join(errs[:12])
        elif name in cancelled:
            r["status"] = "not reached"
        else:
            r["status"] = "not reached" if a.partial else "no result"
        sessions[name] = r
    all_thy = {f"{t}/{f}" for t, i in export["trees"].items() for f in i["files"] if f.endswith(".thy")}
    unfinished = sorted(p for p in all_thy
                        if re.search(r"^\s*(sorry|oops)\b|\bsorry\s*$|^\s*axiomatization\b",
                                     re.sub(r"\(\*.*?\*\)|\\<open>.*?\\<close>", "", (run / "theories" / p).read_text(), flags=re.S), re.M))
    result = {
        "isabelle": (out / "version.txt").read_text().strip(),
        "started": (out / "started.txt").read_text().strip(),
        "finished": "stopped before its end" if a.partial else (out / "finished.txt").read_text().strip(),
        "exit_code": None if a.partial else int((out / "build.rc").read_text()),
        "built_on": (out / "machine.txt").read_text().strip() if (out / "machine.txt").exists() else "not recorded",
        "threads": h.get("threads", 6), "timeout_scale": h.get("timeout_scale", 3), "quick_and_dirty": False,
        "library_heaps_reused": [s for s in job["base_heaps_copied"] if s not in done],
        "library_sessions_built": sorted(s for s in done if s not in own),
        "trees": {t: {k: i[k] for k in ("commit", "path", "not_at_commit")} for t, i in export["trees"].items()},
        "sessions": sessions,
        "theories_in_no_session": sorted(all_thy - listed),
        "theories_with_sorry_oops_or_axiomatization": unfinished,
        "sha256": {f"{t}/{f}": v["sha256"] for t, i in export["trees"].items() for f, v in i["files"].items()},
    }
    (run / "result.json").write_text(json.dumps(result, indent=1) + "\n")
    rows = ["| Session | Result | Elapsed | Theories | Lines | First error |", "|---|---|---|---|---|---|"]
    for n, r in sessions.items():
        t = f"{r['elapsed_s'] // 60}:{r['elapsed_s'] % 60:02d}" if "elapsed_s" in r else ""
        e = r.get("first_error", "").replace("\n", " ").replace("|", "\\|")[:200]
        rows.append(f"| {n} | {r['status']} | {t} | {r['theories']} | {r['lines']} | {e} |")
    head = (f"{result['isabelle']}, on {result['built_on']}, {result['threads']} threads, {result['started']} to {result['finished']}.\n"
            f"{sum(r['status'] == 'finished' for r in sessions.values())} of {len(sessions)} sessions finished.\n\n")
    tail = "\n\nTheories in no session: " + (", ".join(result["theories_in_no_session"]) or "none") + ".\n" \
           "Theories with `sorry`, `oops` or `axiomatization`: " + (", ".join(unfinished) or "none") + ".\n"
    (run / "table.md").write_text(head + "\n".join(rows) + tail)
    print(head + "\n".join(rows) + tail)


def blocks(root_file):
    """The session entries of a ROOT file, by name, without comments."""
    text = re.sub(r"\(\*.*?\*\)", "", Path(root_file).read_text(), flags=re.S)
    return {m[1]: b.strip() for b in re.split(r"(?=^session )", text, flags=re.M) if (m := re.match(r'session\s+"?([\w-]+)', b))}


def cmd_verify(a):
    """Is DIR what this run built? Every session entry in DIR must be the entry the run built and must
    have finished there, every theory of it must be in DIR with the recorded sha256, and DIR must hold
    no other theory. Then the build host resolves DIR's sessions without building. (Isabelle's own
    up-to-date test cannot answer this: it counts a copy of built sources at another path as stale.)"""
    run, src = Path(a.run), Path(a.dir)
    res = json.loads((run / "result.json").read_text())["sessions"]
    bad, covered = [], set()
    for root in sorted(src.rglob("ROOT")):
        for name, block in blocks(root).items():
            if name not in res:
                bad.append(f"{name}: not a session of this run")
                continue
            r = res[name]
            tree = r["root"].split("/", 1)[0]
            if blocks(run / "theories" / r["root"]).get(name) != block:
                bad.append(f"{name}: its entry differs from the one the run built")
            if r["status"] != "finished":
                bad.append(f"{name}: {r['status']} in this run")
            for f, digest in r["files"].items():
                rel = f.removeprefix(tree + "/")
                covered.add(rel)
                if not (src / rel).is_file():
                    bad.append(f"{name}: {rel} is missing")
                elif sha(src / rel) != digest:
                    bad.append(f"{name}: {rel} differs from the file the run built")
    bad += [f"{f.relative_to(src)}: a theory of no session here" for f in sorted(src.rglob("*.thy")) if str(f.relative_to(src)) not in covered]
    job = json.loads((run / "job.json").read_text())
    h = host_config(job["host"])
    remote = f"{job['dir']}/verify"
    ssh(h, f"mkdir -p {shlex.quote(remote)}")
    subprocess.run(["rsync", "-a", "--delete", f"{src}/", at(h, remote) + "/"], check=True)
    script = (f"cd {shlex.quote(job['dir'])}; dirs=(); while read -r f; do dirs+=(-D \"$(dirname \"$f\")\"); done < <(find verify -name ROOT); "
              f"USER_HOME=$PWD/home {h['isabelle']} build -n -l \"${{dirs[@]}}\" 2>&1")
    bad += ["the build host cannot resolve the sessions: " + l for l in ssh(h, "bash -c " + shlex.quote(script), check=False).splitlines() if l.startswith("***")]
    print("\n".join(bad) if bad else f"{len(covered)} theories in {src}: the sessions, entries and files the run built, and they resolve on the build host")
    return 1 if bad else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(required=True)
    for name, fn in (("export", cmd_export), ("start", cmd_start), ("status", cmd_status), ("collect", cmd_collect),
                     ("verify", cmd_verify)):
        q = s.add_parser(name)
        q.add_argument("run")
        q.set_defaults(fn=fn)
        if name == "export":
            q.add_argument("--tree", action="append", required=True)
        if name == "collect":
            q.add_argument("--partial", action="store_true", help="record a stopped run from the logs already copied here")
        if name == "verify":
            q.add_argument("dir", help="a directory with ROOT files, such as an archive's isabelle/")
        if name == "start":
            q.add_argument("--host", required=True)
            q.add_argument("--wait", type=float, default=0, metavar="HOURS", help="wait this long for free cores (default: do not wait)")
            q.add_argument("--fresh-base", action="store_true", help="build the library sessions too")
            q.add_argument("--ignore-load", action="store_true",
                           help="start on a host without free cores (still one run at a time, at the lowest priority, behind the host's launcher)")
    a = p.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
