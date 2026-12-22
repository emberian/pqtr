#!/usr/bin/env python3
"""List every domain-separation tag in the tracked Rust sources, as Markdown.

    python3 scripts/domain-tags.py > /tmp/tags.md     # the tables of docs/DOMAINS.md
    python3 scripts/domain-tags.py --check            # exit 1 on a tag shared between crates

A tag is a byte-string literal (b"...") outside test code. Test code is anything under tests/,
benches/ or examples/, a file named test*.rs or tests_*.rs, and everything after the first
#[cfg(test)] or #[test] of a file. Literals with a '/' are listed as tags; the others (short labels such
as b"coin") are listed separately, because whether they separate anything depends on the hash
call around them. The findings at the top of docs/DOMAINS.md are written by hand from these
tables.
"""
import collections
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LITERAL = re.compile(r'b"((?:[^"\\]|\\.)*)"')
TEST_FILE = re.compile(r"(^|/)(tests?|tests_[a-z0-9_]+)\.rs$|/(tests|benches|examples)/")


def crate_of(path):
    parts = path.split("/")
    if parts[0] == "crates":
        return parts[1]
    if parts[:2] == ["research", "sampled-dealing"] and parts[2] in ("slotkeys", "sparse"):
        return "sampled-dealing/" + parts[2]
    if parts[:2] == ["research", "algebraic-timelock"]:
        return "/".join(parts[1:4])
    if parts[0] == "demo":
        return "demo/" + parts[1]
    return parts[1] if parts[0] == "research" else parts[0]


def collect():
    files = subprocess.run(["git", "ls-files", "*.rs"], cwd=ROOT, capture_output=True, text=True)
    if files.returncode == 0:
        paths = files.stdout.split()
    else:  # a copy of the tree without its .git directory
        paths = sorted(
            os.path.relpath(os.path.join(d, f), ROOT)
            for d, _, fs in os.walk(ROOT)
            if "/target" not in d
            for f in fs
            if f.endswith(".rs")
        )
    uses = collections.defaultdict(list)  # tag -> [(crate, path, line)]
    for path in paths:
        if TEST_FILE.search(path):
            continue
        try:
            lines = open(os.path.join(ROOT, path), encoding="utf-8").read().split("\n")
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            if re.match(r"\s*#\[(cfg\(test\)|test)\]", line):
                break
            if line.lstrip().startswith("//"):
                continue
            for m in LITERAL.finditer(line):
                if m.group(1):
                    uses[m.group(1)].append((crate_of(path), path, number))
    return uses


def family(tag):
    parts = tag.split("/")
    return "/".join(parts[:2]) if parts[0] == "pqtr" and len(parts) > 2 else parts[0]


def versioned(tag):
    return any(re.fullmatch(r"v?\d+", p) for p in tag.split("/")[:3]) or re.match(r"[a-z0-9]+v\d+/", tag)


def main():
    uses = collect()
    tags = {t: u for t, u in uses.items() if "/" in t and t != "/"}
    labels = {t: u for t, u in uses.items() if t not in tags}
    shared = {t: u for t, u in tags.items() if len({c for c, _, _ in u}) > 1}
    if "--check" in sys.argv:
        for t, u in sorted(shared.items()):
            print(f"{t}: {', '.join(sorted({c for c, _, _ in u}))}")
        sys.exit(1 if shared else 0)

    by_crate = collections.defaultdict(list)
    for t, u in tags.items():
        for crate in {c for c, _, _ in u}:
            by_crate[crate].append(t)

    print("## Tags by crate\n")
    print(f"{len(tags)} tags and {len(labels)} bare labels in library code.\n")
    for crate in sorted(by_crate):
        ts = sorted(by_crate[crate])
        fams = collections.Counter(family(t) for t in ts)
        print(f"### {crate}\n")
        print("Families: " + ", ".join(f"`{f}` ({n})" for f, n in sorted(fams.items())) + ".\n")
        print("| tag | where |")
        print("|---|---|")
        for t in ts:
            where = ", ".join(f"{p}:{n}" for c, p, n in uses[t] if c == crate)
            print(f"| `{t}` | {where} |")
        print()

    print("## Tags in more than one crate\n")
    print("| tag | crates | where |")
    print("|---|---|---|")
    for t, u in sorted(shared.items()):
        print(f"| `{t}` | {', '.join(sorted({c for c, _, _ in u}))} | {', '.join(f'{p}:{n}' for _, p, n in u)} |")
    print()

    print("## Tags with no version segment\n")
    print("A version segment is `v2`, `1` or the like among the first three segments, or a family named like `c1v2`.\n")
    unv = collections.defaultdict(list)
    for t, u in tags.items():
        if not versioned(t):
            unv[(family(t), ", ".join(sorted({c for c, _, _ in u})))].append(t)
    print("| family | crate | tags |")
    print("|---|---|---|")
    for (fam, crates), ts in sorted(unv.items()):
        print(f"| `{fam}` | {crates} | {len(ts)} |")
    print()

    print("## Tags that are a prefix of another tag in the same crate\n")
    print("These are ambiguous wherever the hash input is a plain concatenation and the bytes after the\nshorter tag can be chosen by another party.\n")
    print("| crate | tag | longer tags |")
    print("|---|---|---|")
    for crate in sorted(by_crate):
        ts = sorted(by_crate[crate])
        for t in ts:
            longer = [o for o in ts if o != t and o.startswith(t)]
            if longer:
                print(f"| {crate} | `{t}` | {', '.join(f'`{o}`' for o in longer)} |")
    print()

    print("## Bare labels\n")
    print("| label | crates | where |")
    print("|---|---|---|")
    for t, u in sorted(labels.items()):
        where = ", ".join(f"{p}:{n}" for _, p, n in u[:4]) + (f" and {len(u) - 4} more" if len(u) > 4 else "")
        print(f"| `{t}` | {', '.join(sorted({c for c, _, _ in u}))} | {where} |")


if __name__ == "__main__":
    main()
