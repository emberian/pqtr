#!/usr/bin/env python3
"""Replace machine names and local paths in reports by neutral words, and show what changed.

    scrub.py --out DIR FILE...

The rules are ordered [pattern, replacement] pairs under "scrub" in the local configuration, so
that no machine name is written in this repository. The same name always becomes the same word.
Nothing else is changed. Patterns under "flag" are reported and left alone: they mark text that a
person has to look at. DIR gets the copies, SCRUB.md (counts per file and rule, flagged lines)
and SCRUB.diff (every altered line, before and after).
"""
import argparse, difflib, re, sys
from pathlib import Path
from common import config


class Scrubber:
    def __init__(self, cfg=None):
        cfg = cfg or config()
        self.rules = [(re.compile(p), r) for p, r in cfg["scrub"]]
        self.flags = [re.compile(p) for p in cfg.get("flag", [])]
        self.report, self.diff = [], []

    def __call__(self, name, text):
        counts, out = {}, text
        for pat, rep in self.rules:
            out, n = pat.subn(rep, out)
            if n:
                counts[rep] = counts.get(rep, 0) + n
        flagged = [(i, l.strip()[:160]) for i, l in enumerate(out.splitlines(), 1) if any(f.search(l) for f in self.flags)]
        if counts or flagged:
            self.report.append((name, counts, flagged))
        if out != text:
            self.diff += difflib.unified_diff(text.splitlines(), out.splitlines(), f"original/{name}", f"published/{name}",
                                              n=0, lineterm="")
        return out

    def hits(self, text):
        """Lines a rule would alter, for files that must not be altered (code, theories)."""
        return [(i, l.strip()[:160]) for i, l in enumerate(text.splitlines(), 1) if any(p.search(l) for p, _ in self.rules)]

    def summary(self):
        changed = [r for r in self.report if r[1]]
        lines = ["# What the scrubber changed", "", f"{len(changed)} files altered, "
                 f"{sum(sum(c.values()) for _, c, _ in changed)} replacements. Every altered line is in SCRUB.diff.", ""]
        for name, counts, _ in changed:
            lines.append(f"- `{name}`: " + ", ".join(f"{n}× {rep.strip() or '(removed)'}" for rep, n in counts.items()))
        lines += ["", "## Not altered, to be read by a person", ""]
        for name, _, flagged in self.report:
            lines += [f"- `{name}`:{i}: {l}" for i, l in flagged]
        return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("files", nargs="+", type=Path)
    a = p.parse_args()
    s = Scrubber()
    names = [f.name for f in a.files]
    if len(set(names)) != len(names):
        sys.exit("two inputs have one file name")
    a.out.mkdir(parents=True, exist_ok=True)
    for f in a.files:
        (a.out / f.name).write_text(s(f.name, f.read_text(errors="replace")))
    (a.out / "SCRUB.md").write_text(s.summary())
    (a.out / "SCRUB.diff").write_text("\n".join(s.diff) + "\n")
    print(s.summary())


if __name__ == "__main__":
    main()
