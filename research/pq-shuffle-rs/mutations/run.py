#!/usr/bin/env python3
"""Apply each mutation of list.txt alone to a private copy of the crate and
run the library tests. Usage: run.py WORKDIR [WORKERS] [NAME-REGEX | @FILE of names].
The slow tests run only if the others all pass.
Prints one table row per mutation: the tests that fail, or SURVIVES."""
import os, pathlib, queue, re, shutil, subprocess, sys, threading

crate = pathlib.Path(__file__).resolve().parent.parent
work = pathlib.Path(sys.argv[1]).resolve()
workers = int(sys.argv[2]) if len(sys.argv) > 2 else 2
part = sys.argv[3] if len(sys.argv) > 3 else ""

muts = []
for block in (crate / "mutations/list.txt").read_text().split("\n=== ")[1:]:
    head, rest = block.split("\n", 1)
    name, file = head.rsplit(" @ ", 1)
    old, new = rest.split("\n---\n")
    muts.append((name, file.strip(), old, new.rstrip("\n")))
for name, file, old, _ in muts:
    n = (crate / "src" / file).read_text().count(old)
    assert n == 1, f"{name}: {n} places in {file}"
if part.startswith("@"):
    wanted = set(pathlib.Path(part[1:]).read_text().split("\n"))
    muts = [m for m in muts if m[0] in wanted]
else:
    muts = [m for m in muts if re.search(part, m[0])]

SLOW = ["t_validators_view_is_the_same", "prep_random_deviations", "output_is_the_coin_permutation"]
todo = queue.Queue()
for m in enumerate(muts):
    todo.put(m)
rows = {}

def worker(w):
    home = work / f"copy{w}"
    shutil.rmtree(home, ignore_errors=True)
    shutil.copytree(crate, home, ignore=shutil.ignore_patterns("target", "mutations"))
    toml = home / "Cargo.toml"
    toml.write_text(toml.read_text().replace("../../crates", str(crate.parent.parent / "crates")))
    shutil.copytree(crate.parent.parent / ".cargo", home / ".cargo")
    while True:
        try:
            i, (name, file, old, new) = todo.get_nowait()
        except queue.Empty:
            return
        path = home / "src" / file
        clean = path.read_text()
        path.write_text(clean.replace(old, new))
        try:
            for args in [[x for t in SLOW for x in ("--skip", t)], SLOW]:
                r = subprocess.run(["cargo", "test", "--lib", "--target-dir", str(home / "target"), "--", *args], cwd=home,
                                   env=dict(os.environ, SHUFFLE_THREADS="1"),
                                   capture_output=True, text=True, timeout=3600)
                failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", r.stdout, re.M)))
                if failed or r.returncode != 0:
                    break
            if "error" in r.stderr and "Running" not in r.stderr:
                out = "DOES NOT COMPILE " + r.stderr[-600:]
            elif failed:
                out = ", ".join("`" + f.split("::")[-1] + "`" for f in failed)
            else:
                out = "**SURVIVES**" if r.returncode == 0 else "CRASHED " + r.stdout[-300:]
        except subprocess.TimeoutExpired:
            out = "TIMEOUT"
        path.write_text(clean)
        rows[i] = f"| {name} | {out} |"
        print(rows[i], flush=True)

ts = [threading.Thread(target=worker, args=(w,)) for w in range(workers)]
[t.start() for t in ts]
[t.join() for t in ts]
print("\nIN ORDER\n" + "\n".join(rows[i] for i in sorted(rows)))
