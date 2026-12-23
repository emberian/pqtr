#!/usr/bin/env python3
"""Remove one rule of src/durable.rs at a time and run the tests meant to notice.

Run from the workspace root: python3 -I crates/pqtr-core/research/mutate_durable.py
Arguments that do not start with "--" select entries whose name contains one of them.
Each entry is (name, file, text to replace, replacement, test filter). The source is
restored after every run. A run in which no test ran is NO RUN, never survived.
"""
import re, subprocess, sys

SRC = "crates/pqtr-core/src/"
KEEP = "durable_file_store_keeps_records"
KILL = "durable_file_store_survives_a_kill"
MEM = "durable_mem_store"
EVERY = "durable_every_crash_point"

MUTATIONS = [
    ("a damaged record is read", "durable.rs",
     "    if crate::keccak(&[DIGEST, body]) != digest {", "    if false {", KEEP),
    ("a record under another name is read", "durable.rs",
     "&body[10..name_end] != name.as_bytes()", "false", KEEP),
    ("a temporary file outlives a crash", "durable.rs",
     "            if name.ends_with(\".tmp\") {", "            if false {", KEEP),
    ("the live record is scrubbed when its old name is cleared", "durable.rs",
     "                if !same {", "                if true {", KILL),
    ("a stale old copy is removed unscrubbed", "durable.rs",
     "                if !same {\n                    scrub(&entry.path())?;\n                }", "", KILL),
    ("a replaced record is removed unscrubbed", "durable.rs",
     "        scrub(&old)?;\n        at(stop, Step::Scrubbed)?;", "        at(stop, Step::Scrubbed)?;", KILL),
    ("the record is replaced in place, old copy first removed", "durable.rs",
     "    let had_old = match fs::hard_link(&path, &old) {",
     "    let _ = fs::remove_file(&path);\n    let had_old = match fs::hard_link(&path, &old) {", KILL),
    ("a key file's stale old copy is removed unscrubbed", "durable.rs",
     "        if !same {\n            scrub(&old)?;\n        }", "", "durable_replace_file"),
    ("the memory store never dies by count", "durable.rs",
     "        if by_key || by_count == Some(0) {", "        if by_key {", MEM),
    ("the memory store takes writes after it died", "durable.rs",
     "        if inner.fail || inner.crashed {", "        if inner.fail {", MEM),
    ("the harness skips the crash before the first write", "durable.rs",
     "    for k in 0..=writes {", "    for k in 1..=writes {", EVERY),
]


def run(test):
    cmd = ["cargo", "test", "--release", "-p", "pqtr-core", "--lib", test]
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = p.stdout + p.stderr
    if "could not compile" in out:
        return None, out
    if not re.search(r"^test \S+ \.\.\. (?:ok|FAILED)", out, re.M):
        return "no run", out
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)))
    return failed, out


def main():
    only = [a for a in sys.argv[1:] if not a.startswith("--")]
    killed = total = 0
    for name, file, old, new, test in MUTATIONS:
        if only and not any(o in name for o in only):
            continue
        total += 1
        path = SRC + file
        original = open(path).read()
        if original.count(old) != 1:
            print(f"SKIPPED  {name}: anchor found {original.count(old)} times")
            continue
        try:
            open(path, "w").write(original.replace(old, new))
            res, out = run(test)
        finally:
            open(path, "w").write(original)
        if res is None or res == "no run":
            print(f"{'NO BUILD' if res is None else 'NO RUN  '} {name}")
        elif res:
            killed += 1
            print(f"KILLED   {name}: {', '.join(res)}")
        else:
            print(f"SURVIVED {name}: {test}")
        sys.stdout.flush()
    print(f"{killed} of {total} mutations killed")
    print("control:", "ok" if run("durable_")[0] == [] else "FAILED")


main()
