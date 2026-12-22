#!/usr/bin/env python3
"""Does every entry of every mutation list still name exactly one place in the sources?

    python3 scripts/mutation-sites.py [--repair] [LIST ...]

A mutation list plants an omission by replacing exact source text, so an edit or a formatter
that moves the text makes the entry stale: the mutation is then not run, and the check it
stands for is no longer known to be tested. This script reads each list, looks every entry up,
and prints the ones that match zero or several places. It builds and runs nothing.

LIST is the path of one or more lists (default: every list in the tree). Four shapes are known:
a top-level list of tuples in which a file name is followed by the text to replace (or by a list
of (old, new) pairs); top-level calls f(name, file, old, ...); a function that instruments a
copy of the crate and asserts on every site (`instrument` or `prepare`); and a text file of
blocks "=== name @ file", old text, "---", new text (`mutations/list.txt`).

--repair rewrites the text of an entry that went stale through layout alone, where the sources
hold exactly one place that is equal to it up to white space and trailing commas. The
replacement text is left as it is, since layout does not matter to the compiler. Anything else
is left for a person.

Exit status 0 if every entry names one place (after repair).
"""
import argparse
import ast
import importlib.util
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LISTS = ("MUTATIONS", "MUTANTS", "CASES", "M")
SKIP = {"target", ".git", "node_modules"}


def runners():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not d.startswith("target-"))
        for f in sorted(files):
            if (Path(base) / f).samefile(__file__):
                continue
            if f.startswith("mutat") and f.endswith(".py") or base.endswith("/mutations") and f == "list.txt":
                yield Path(base) / f


def crate_of(path):
    return next(p for p in path.resolve().parents if (p / "Cargo.toml").exists())


def source_of(crate, name):
    for p in (crate / name, crate / "src" / name, ROOT / name):
        if p.is_file():
            return p
    return None


def squeeze(text):
    """The text without white space and without commas before a closing bracket, and for each
    kept character its offset in the original."""
    kept = [(i, c) for i, c in enumerate(text) if not c.isspace()]
    out = [(i, c) for (i, c), (_, after) in zip(kept, kept[1:] + [(0, "")])
           if not (c == "," and after in (")", "]", "}"))]
    return "".join(c for _, c in out), [i for i, _ in out]


def relocate(old, source):
    """The one place in `source` that is `old` in another layout, as its exact text."""
    want, _ = squeeze(old)
    have, at = squeeze(source)
    if not want or have.count(want) != 1:
        return None
    start = have.index(want)
    text = source[at[start]:at[start + len(want) - 1] + 1]
    return text if source.count(text) == 1 else None


def literal(text):
    lines = text.splitlines(keepends=True)
    return "\n     ".join(repr(line) for line in lines)


def text_of(node, env):
    """A string built from literals and top-level names; None for anything else."""
    try:
        v = eval(compile(ast.Expression(node), "entry", "eval"), {"__builtins__": {}}, env)
    except Exception:
        return None
    return v if isinstance(v, str) else None


def constants(tree):
    """The top-level names bound to strings, which entries may use."""
    env = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                pairs = list(zip(t.elts, node.value.elts)) if isinstance(t, ast.Tuple) and isinstance(
                    node.value, ast.Tuple) else [(t, node.value)]
                for name, value in pairs:
                    if isinstance(name, ast.Name) and (v := text_of(value, env)) is not None:
                        env[name.id] = v
    return env


def listed(tree):
    """The entries of the list, each as its sequence of nodes; None if there is no list."""
    calls = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.List) and node.value.elts:
            t = node.targets[0]
            if (t.id if isinstance(t, ast.Name) else getattr(t, "attr", "")) in LISTS:
                return [e.elts for e in node.value.elts]
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and len(node.value.args) > 3:
            calls.append(node.value.args)
    return calls or None


def sites(entry, crate, env):
    """(source file, node of the text to replace) for each replacement of one entry."""
    for k, node in enumerate(entry[:-1]):
        name = text_of(node, env)
        src = name and "\n" not in name and (source_of(crate, name) or source_of(crate, f"{name}.rs"))
        if src:
            old = entry[k + 1]
            pairs = [p.elts[0] for p in old.elts] if isinstance(old, ast.List) else [old]
            return [(src, p) for p in pairs]
    return None


def check_list(path, entries, env, repair):
    crate, bad, edits, count = crate_of(path), [], [], 0
    for entry in entries:
        found = sites(entry, crate, env)
        if found is None:
            bad.append(f"line {entry[0].lineno}: names no source file")
            continue
        for src, node in found:
            count += 1
            old, body = text_of(node, env), src.read_text()
            if old is None:
                bad.append(f"line {node.lineno}: not a text this script can read")
                continue
            if body.count(old) == 1:
                continue
            new = relocate(old, body) if repair and not isinstance(node, ast.Name) else None
            if new is None:
                bad.append(f"line {node.lineno}: {src.name} holds it {body.count(old)} times: "
                           f"{old.strip().splitlines()[0][:90]!r}")
            else:
                edits.append((node, new))
    if edits:
        # From the end, so that earlier offsets stay valid; ast's columns count UTF-8 bytes.
        raw, starts = path.read_bytes(), [0]
        for line in raw.split(b"\n"):
            starts.append(starts[-1] + len(line) + 1)
        for node, new in sorted(edits, key=lambda e: (-e[0].lineno, -e[0].col_offset)):
            a = starts[node.lineno - 1] + node.col_offset
            b = starts[node.end_lineno - 1] + node.end_col_offset
            raw = raw[:a] + literal(new).encode() + raw[b:]
        path.write_bytes(raw)
    return count, bad, len(edits)


def check_blocks(path, repair):
    crate, bad, repaired = crate_of(path), [], 0
    head, *blocks = path.read_text().split("\n=== ")
    for k, block in enumerate(blocks):
        title, rest = block.split("\n", 1)
        name, file = title.rsplit(" @ ", 1)
        old, new = rest.split("\n---\n")
        body = source_of(crate, file.strip()).read_text()
        if body.count(old) == 1:
            continue
        moved = relocate(old, body) if repair else None
        if moved is None:
            bad.append(f"{name}: {file.strip()} holds it {body.count(old)} times")
        else:
            blocks[k] = f"{title}\n{moved}\n---\n{new}"
            repaired += 1
    if repaired:
        path.write_text("\n=== ".join([head, *blocks]))
    return len(blocks), bad, repaired


def check_instrumented(path):
    """Run the runner's own instrumentation, which asserts on every site, on a copy."""
    spec = importlib.util.spec_from_file_location("runner", path)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    crate, cwd = crate_of(path), os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(crate)
            if hasattr(module, "prepare"):
                module.prepare(Path(tmp))
                return None, [], 0
            shutil.copytree(crate / "src", Path(tmp) / "src")
            return len(module.instrument(Path(tmp))), [], 0
        except AssertionError as e:
            return None, [f"first stale site: {e}"], 0
        finally:
            os.chdir(cwd)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repair", action="store_true")
    ap.add_argument("lists", nargs="*", type=Path)
    args = ap.parse_args()
    failed = False
    for path in args.lists or runners():
        tree = ast.parse(path.read_text()) if path.suffix == ".py" else None
        entries = tree and listed(tree)
        if tree is None:
            count, bad, repaired = check_blocks(path, args.repair)
        elif entries is not None:
            count, bad, repaired = check_list(path, entries, constants(tree), args.repair)
        else:
            count, bad, repaired = check_instrumented(path)
        shown = path.resolve().relative_to(ROOT)
        print(f"{shown}: {'all' if count is None else count} sites, {len(bad)} stale"
              + (f", {repaired} repaired" if repaired else ""))
        for b in bad:
            print(f"    {b}")
        failed |= bool(bad)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
