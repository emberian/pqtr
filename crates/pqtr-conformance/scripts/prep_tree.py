#!/usr/bin/env python3
"""Copy an Isabelle theory tree and give every session in its ROOT a private prefix.

usage: prep_tree.py <src-tree> <dst-tree> <prefix> [<subdir>]

With <subdir>, only that subdirectory is refreshed (the rest of the copy stays as it is).

Session names are rewritten in ROOT and in session-qualified theory imports, so a build of the
copy never shares a heap name with a build of the original.
"""
import os, re, shutil, sys

src, dst, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
names = []
for d, _, files in os.walk(src):
    if "ROOT" in files:
        names += re.findall(r"^session\s+([A-Za-z0-9_]+)", open(os.path.join(d, "ROOT")).read(), flags=re.M)
pat = re.compile(r"\b(" + "|".join(sorted(map(re.escape, names), key=len, reverse=True)) + r")\b")

def rewrite_root(text):
    # session headers and the entries of "sessions" blocks; theory names stay as they are
    out, in_sessions = [], False
    for line in text.split("\n"):
        word = line.split()[0] if line.split() else ""
        if word == "session":
            in_sessions = False
            line = pat.sub(lambda m: prefix + m.group(1), line)
        elif word == "sessions":
            in_sessions = True
        elif word in ("theories", "options", "directories", "document_files", "export_files", "description"):
            in_sessions = False
        elif in_sessions:
            line = pat.sub(lambda m: prefix + m.group(1), line)
        out.append(line)
    return "\n".join(out)

def rewrite_thy(text):
    # only session qualifiers: "Session.Theory" or Session.Theory in an imports clause
    return re.sub(r"\b(" + "|".join(map(re.escape, names)) + r")\.(?=[A-Z])",
                  lambda m: prefix + m.group(1) + ".", text)

only = sys.argv[4] if len(sys.argv) > 4 else None
for d, subdirs, files in os.walk(os.path.join(src, only) if only else src):
    rel = os.path.relpath(d, src)
    out = os.path.join(dst, rel)
    os.makedirs(out, exist_ok=True)
    for f in files:
        s, t = os.path.join(d, f), os.path.join(out, f)
        if f == "ROOTS":
            new = open(s).read()
        elif f == "ROOT":
            new = rewrite_root(open(s).read())
        elif f.endswith(".thy"):
            new = rewrite_thy(open(s).read())
        else:
            continue
        old = open(t).read() if os.path.exists(t) else None
        if old != new:
            open(t, "w").write(new)
