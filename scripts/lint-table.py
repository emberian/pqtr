#!/usr/bin/env python3
"""One lint table for the whole tree, and `unsafe` only where it is allowed.

    python3 scripts/lint-table.py

The table is `[workspace.lints]` of the root Cargo.toml. Cargo applies it to a member that says
`lints.workspace = true`; the crates under research/ and demo/ are workspaces of their own, so
each repeats the table, and this script fails if a copy differs or a package has none. It also
fails if a file outside ALLOWED switches `unsafe_code` back on. It builds nothing.
"""
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Library code: vector instructions, each kernel behind a run-time check of the CPU feature.
# Programs that measure and tests that inspect freed memory are not part of any library; they
# call the operating system or implement an allocator.
ALLOWED = {
    "crates/pqtr-arith/src/lib.rs": "the module `simd`",
    "crates/pqtr-core/src/shake_lanes.rs": "batched Keccak, the module `x4`",
    "crates/pqtr-bench/src/lib.rs": "measurement: the process CPU clock, the scheduling class",
    "crates/pqtr-bench/src/bin/pqtr-prof.rs": "measurement: thread placement",
    "crates/pqtr-sched/tests/erasure.rs": "test: an allocator that searches freed blocks",
    "research/function-release-rs/tests/erasure.rs": "test: an allocator that searches freed blocks",
    "research/algebraic-timelock/isogeny/solver-rs/src/main.rs": "vendored field arithmetic",
    "research/pq-shuffle-rs/src/main.rs": "measurement: getrusage",
}
# Library code that does not meet the rule yet.
OPEN = {
    "research/pq-shuffle-rs/src/field.rs": "to move onto pqtr_arith::linear2",
    "research/function-release-rs/src/lib.rs": "a wiping allocator, the module `wipe`",
}


def tracked(pattern):
    """Tracked files; in a copy of the tree without git metadata, every file found."""
    git = subprocess.run(["git", "ls-files", pattern], cwd=ROOT, capture_output=True, text=True)
    if git.returncode == 0:
        return [ROOT / f for f in git.stdout.split("\n") if f and (ROOT / f).exists()]
    return [p for p in sorted(ROOT.rglob(pattern))
            if not any(d == "target" or d.startswith("target-") for d in p.relative_to(ROOT).parts)]


def main():
    bad = []
    manifests = {p: tomllib.loads(p.read_text()) for p in tracked("*Cargo.toml")}
    table = manifests[ROOT / "Cargo.toml"]["workspace"]["lints"]
    for path, m in manifests.items():
        name = path.relative_to(ROOT)
        copy = m.get("workspace", {}).get("lints")
        if copy is not None and copy != table:
            bad.append(f"{name}: [workspace.lints] differs from the root's")
        if "package" in m:
            lints = m.get("lints")
            if lints == {"workspace": True}:
                home = next(p for p in [path, *(d / "Cargo.toml" for d in path.parent.parents)]
                            if "workspace" in manifests.get(p, {}))
                if "lints" not in manifests[home]["workspace"]:
                    bad.append(f"{name}: its workspace has no lint table")
            elif lints != table:
                bad.append(f"{name}: no lint table, or another one than the root's")
    allow = re.compile(r"^\s*#!?\[(allow|expect|warn)\([^)]*\bunsafe_code\b", re.M)
    for path in tracked("*.rs"):
        name = str(path.relative_to(ROOT))
        if allow.search(path.read_text()):
            if name in OPEN:
                print(f"open: {name}: {OPEN[name]}")
            elif name not in ALLOWED:
                bad.append(f"{name}: allows unsafe code")
    for b in bad:
        print(b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
