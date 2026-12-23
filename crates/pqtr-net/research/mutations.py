#!/usr/bin/env python3
"""Remove one rule of pqtr-net at a time and run the tests meant to notice.

Run from the workspace root: python3 -I crates/pqtr-net/research/mutations.py
Arguments that do not start with "--" select entries whose name contains one
of them. Each entry is (name, file, text to replace, replacement, cargo test
arguments after `-p pqtr-net`). The source file is restored after every run,
also on error. A mutation is "killed" when at least one of its tests fails. A
run in which no test ran is reported as NO RUN, never as survived.
"""
import re, subprocess, sys

SRC = "crates/pqtr-net/src/"
LINKS = ["--test", "links", "flood"]
ROUND = ["--lib", "a_proposer_that"]
COMMITTEE = ["--test", "committee", "a_protocol_in_rounds"]

MUTATIONS = [
    # mesh.rs: a connection that has answered a Hello is no stranger.
    ("a silent connection pushes out a handshake", "mesh.rs",
     "let stranger = |h: &Half| matches!(h.stage, Stage::Stranger);",
     "let stranger = |h: &Half| h.dialed.is_none();", LINKS),
    ("answered connections are kept without bound", "mesh.rs",
     "keep[k] = *n <= self.cfg.limits.accepting;", "keep[k] = true;", LINKS),
    ("the oldest answered connections are kept", "mesh.rs",
     "order.sort_by_key(|&k| std::cmp::Reverse(self.half[k].deadline));",
     "order.sort_by_key(|&k| self.half[k].deadline);", LINKS),
    # rounds.rs: when a round ends, and what it keeps.
    ("a round ends at the next block whatever it records", "rounds.rs",
     "while chain.closed(height(self.ended)) {", "while chain.height() > height(self.ended) {", ROUND),
    ("frames of a round that has not ended are refused", "rounds.rs",
     "if (first..=inner.round + AHEAD).contains(&round) {",
     "if (inner.round..=inner.round + AHEAD).contains(&round) {", ROUND),
    ("the RATIFY's signature is dropped", "rounds.rs",
     "match self.roots.admit_checked(signed) {",
     "match (if self.roots.admit_attested(signed.statement) { Admission::Recorded } else { Admission::Refused }) {",
     COMMITTEE),
]


def run(args):
    cmd = ["cargo", "test", "--release", "-p", "pqtr-net"] + args
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if "could not compile" in out:
        return None, out
    if not re.search(r"^test \S+ \.\.\. (?:ok|FAILED)", out, re.M):
        return "no run", out
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)))
    ran = len(re.findall(r"^test \S+ \.\.\. (?:ok|FAILED)", out, re.M))
    return (failed, ran), out


def main():
    only = [a for a in sys.argv[1:] if not a.startswith("--")]
    killed = total = 0
    for name, file, old, new, args in MUTATIONS:
        if only and not any(o in name for o in only):
            continue
        total += 1
        path = SRC + file
        original = open(path).read()
        if original.count(old) != 1:
            print(f"SKIPPED  {name}: anchor found {original.count(old)} times in {file}")
            continue
        try:
            open(path, "w").write(original.replace(old, new))
            res, out = run(args)
        finally:
            open(path, "w").write(original)
        if res is None or res == "no run":
            err = [l for l in out.splitlines() if l.startswith("error")][:2]
            print(f"{'NO BUILD' if res is None else 'NO RUN  '} {name}: {err}")
        elif res[0]:
            killed += 1
            print(f"KILLED   {name}\n           {file}; ran {res[1]}, failed: {', '.join(res[0])}")
        else:
            print(f"SURVIVED {name}\n           {file}; ran {res[1]} tests of {args}, none failed")
        sys.stdout.flush()
    print(f"{killed} of {total} mutations killed")
    controls = [run(a)[0] for a in (LINKS, ROUND, COMMITTEE)]
    ok = all(isinstance(c, tuple) and not c[0] for c in controls)
    print("source restored; control runs:", "ok" if ok else "FAILED")


main()
