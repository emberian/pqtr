#!/usr/bin/env python3
"""List what a paper's claims rest on, from its notes, and what cannot be found.

    evidence.py PAPER [--source DIR] [--pin REPO=COMMIT ...] [--json FILE]

The notes are NOTES.md and OUTLINE-NOTES.md: of each, the file nearest to the paper's source directory,
which is the one papers.json names unless --source gives another (a rewrite beside the old text). Every
path, file name, report name, commit, theorem and test named in them is looked up in the repositories
(at the pinned commits, or in the working trees). A table row of the notes is a claim and its evidence.
The paper's own source is checked too: each theorem name set in typewriter must be a fact of the theories,
an identifier of the code, or a declaration of one of the Lean files papers.json lists for the paper under "lean".
"""
import argparse, fnmatch, json, os, re, subprocess
from collections import defaultdict
from common import config, notes_of, papers, repos, source_of, tex_sources, uncommented

EXT = r"(?:md|py|out|txt|thy|rs|tex|json|sh|log|tsv|diff|bib|toml|ML|mjs)"
PATHLIKE = re.compile(rf"^[\w.@*{{}},/<>+-]+$")
HAS_EXT = re.compile(rf"\.{EXT}$")
BARE = re.compile(rf"(?<![\w/`.-])((?:[\w-]+/)*[\w-]+(?:\.[\w-]+)*\.{EXT})(?![\w/-])")
COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
FACT = re.compile(r"^\s*(?:lemma|theorem|corollary|proposition|definition|abbreviation|locale|fun|function|primrec|lemmas|"
                  r"record|datatype|inductive|inductive_set|type_synonym|interpretation|global_interpretation|sublocale|"
                  r"partial_function)\b(?:\s*\([^)]*\))?\s+([A-Za-z][\w']*)", re.M)
NAMED = re.compile(r"(?:\band|\bshows|\bassumes|\bnotes|\bfixes|\blemma|\bobtains|^)\s+([A-Za-z][\w']*)\s*(?:\[[^\]]*\])?\s*:", re.M)
RUST = re.compile(r"\b(?:fn|struct|enum|trait|const(?!\s+fn\b)|static(?:\s+mut)?|type|mod)\s+([A-Za-z_]\w*)")
PYDEF = re.compile(r"^\s*(?:def|class)\s+(\w+)|^([A-Z_][A-Z0-9_]+)\s*=", re.M)
DATATYPE = re.compile(r"^\s*datatype\b.*?(?=\n\s*\n|\n[a-z]|\Z)", re.M | re.S)
LEAN = re.compile(r"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|unsafe|partial)\s+)*"
                  r"(?:theorem|lemma|def|abbrev|structure|inductive|class|opaque)\s+([A-Za-z_][\w'.]*)", re.M)


class Evidence:
    def __init__(self, name, trees, source=None):
        self.name, self.p, self.trees = name, papers()[name], trees
        self.key, self.home, self.src = source_of(self.p, source)
        self.beside = self.src                    # the directory of the notes file being read
        self.by_suffix = defaultdict(list)
        for r in trees.values():
            for f in r.files:
                parts = f.split("/")
                for i in range(len(parts)):
                    self.by_suffix["/".join(parts[i:])].append((r.key, f))
        self.facts, self.idents = defaultdict(set), defaultdict(set)
        for r in trees.values():
            for f in r.files:
                if f.endswith(".thy") and "/audit/" not in f:
                    t = r.text(f)
                    for m in list(FACT.finditer(t)) + list(NAMED.finditer(t)):
                        self.facts[m.group(1)].add((r.key, f))
                    for d in DATATYPE.finditer(t):        # the constructors of a datatype are names of the theory too
                        for c in re.findall(r"[=|]\s*([A-Z][\w']*)", re.sub(r'"[^"]*"', " ", d.group(0))):
                            self.facts[c].add((r.key, f))
                    self.facts[f.rsplit("/", 1)[1][:-4]].add((r.key, f))
                elif f.endswith("ROOT"):
                    for m in re.finditer(r"^session\s+(\w+)", r.text(f), re.M):
                        self.facts[m.group(1)].add((r.key, f))
                elif f.endswith(".rs"):
                    for m in RUST.finditer(r.text(f)):
                        self.idents[m.group(1)].add((r.key, f))
                elif f.endswith(".py"):
                    for m in PYDEF.finditer(r.text(f)):
                        self.idents[m.group(1) or m.group(2)].add((r.key, f))
        # Lean files are named one by one in papers.json, as "repository:path" from the repository's top
        # (they may lie outside the part of a repository that is otherwise read).
        self.lean, self.lean_missing = defaultdict(set), []
        for spec in self.p.get("lean", {}):
            key, _, f = spec.partition(":")
            try:
                t = trees[key].text(f)
            except (OSError, subprocess.CalledProcessError):
                self.lean_missing.append(spec)
                continue
            for m in LEAN.finditer(t):
                for name in {m.group(1), m.group(1).rsplit(".", 1)[-1]}:
                    self.lean[name].add((key, f))

    def path(self, tok):
        """-> ('ok', [(repo, file)]) | ('dir', ...) | ('ambiguous', ...) | ('missing', [])"""
        tok = tok.rstrip("/.,;:")
        m = re.search(r"\{([^{}]*,[^{}]*)\}", tok)
        if m:                                         # a.{x,y}.md names a.x.md and a.y.md
            parts = [self.path(tok[:m.start()] + x.strip() + tok[m.end():]) for x in m[1].split(",")]
            bad = [st for st, _ in parts if st in ("missing", "ambiguous")]
            return (bad[0] if bad else "ok"), [h for _, at in parts for h in at]
        for k, r in config()["repos"].items():        # a path written out in full
            tok = re.sub(rf"^(?:{re.escape(r['root'])}|{re.escape(str(self.trees[k].root))})/", f"{k}:/", tok)
        for pre, (key, base) in [(f"{k}:/", (k, "")) for k in self.trees] + list(self.p["roots"].items()):
            if tok.startswith(pre):
                tok, forced = base + tok[len(pre):], key
                break
        else:
            forced = None
        own = list(dict.fromkeys([self.beside + "/", self.src + "/", self.home + "/"]))
        if forced:
            tries = [(self.trees[forced], "")]
        else:                                         # beside the notes first, then as written, then the usual places
            tries = [(self.trees[self.key], b) for b in own] + [(r, b) for b in [""] + self.p.get("search", []) for r in self.trees.values()]
        for r, b in tries:
            full = os.path.normpath(b + tok)
            if full in r.fileset:
                return "ok", [(r.key, full)]
            if any(f.startswith(full + "/") for f in r.files):
                return "dir", [(r.key, full)]
        if "*" in tok:
            hits = [(r.key, f) for r in self.trees.values() if not forced or r.key == forced for f in r.files
                    if fnmatch.fnmatch(f, tok) or fnmatch.fnmatch(f, "*/" + tok)]
            return ("ok", hits) if hits else ("missing", [])
        hits = [h for h in self.by_suffix.get(tok, []) if not forced or h[0] == forced]
        if len(hits) == 1:
            return "ok", hits
        if hits:
            mine = [h for h in hits if any(h[1].startswith(s) for s in self.p.get("prefer", []))]
            return ("ok", mine) if len(mine) == 1 else ("ambiguous", hits)
        dirs = {(r.key, f[:f.index("/" + tok + "/") + len(tok) + 1]) for r in self.trees.values() for f in r.files if f"/{tok}/" in f}
        if len(dirs) == 1:
            return "dir", list(dirs)
        return ("ambiguous", sorted(dirs)) if dirs else ("missing", [])

    def resolve(self, tok):
        """One backticked or bare token -> None if it is not a reference."""
        tok = tok.strip()
        if tok in self.p["roots"] or tok.rstrip("/") + "/" in [b for _, b in self.p["roots"].values()] or re.match(rf"^\.{EXT}$", tok):
            return None
        if tok in self.p.get("not_references", {}):
            return None
        if tok in self.p.get("aliases", {}):
            key, f = self.p["aliases"][tok]
            ok = f in self.trees[key].fileset or any(x.startswith(f + "/") for x in self.trees[key].files)
            return {"ref": tok, "kind": "file", "state": "ok" if ok else "missing", "at": [[key, f]]}
        if COMMIT.match(tok) and re.search(r"\d", tok) and re.search(r"[a-f]", tok):
            at = [k for k, r in self.trees.items() if r.has_commit(tok)]
            return {"ref": tok, "kind": "commit", "state": "ok" if at else "missing", "at": [[k, tok] for k in at]}
        if PATHLIKE.match(tok) and (HAS_EXT.search(tok) or re.match(r"^[\w.-]+/([\w.-]+/)*[\w.-]*$", tok)):
            state, at = self.path(tok)
            if state == "missing" and not HAS_EXT.search(tok) and not any(tok.startswith(p) for p in self.p["roots"]):
                return None                       # a fraction or an alternative, not a path
            return {"ref": tok, "kind": "file", "state": "ok" if state == "dir" else state, "at": [list(x) for x in at],
                    **({"dir": True} if state == "dir" else {})}
        if re.match(r"^(?:report|pqtr|audit|isa)-[\w.-]+$", tok):
            for cand in (tok + ".md", "report-" + tok + ".md", tok):
                state, at = self.path(cand)
                if state != "missing":
                    return {"ref": tok, "kind": "file", "state": "ok" if state == "dir" else state, "at": [list(x) for x in at]}
            return {"ref": tok, "kind": "file", "state": "missing", "at": []}
        ident = re.sub(r"\(.*\)$", "", tok).split("::")[-1]
        if re.match(r"^[A-Za-z][\w']*$", ident):
            if ident in self.facts:
                return {"ref": tok, "kind": "theory", "state": "ok", "at": [list(x) for x in sorted(self.facts[ident])]}
            if ident in self.idents:
                return {"ref": tok, "kind": "code", "state": "ok", "at": [list(x) for x in sorted(self.idents[ident])][:4]}
            if ident in self.lean:
                return {"ref": tok, "kind": "lean", "state": "ok", "at": [list(x) for x in sorted(self.lean[ident])]}
            if ident.count("_") >= 2:
                return {"ref": tok, "kind": "name", "state": "missing", "at": []}
        return None

    def notes(self):
        files = notes_of(self.trees[self.key], self.home, self.src)
        refs, claims = [], []
        for f in files:
            self.beside = f.rsplit("/", 1)[0]
            r, c = self.notes_file(os.path.relpath(f, self.src), self.trees[self.key].text(f))
            refs, claims = refs + r, claims + c
        return [os.path.relpath(f, self.src) for f in files], refs, claims

    def notes_file(self, name, notes):
        old = [re.compile(x) for x in self.p.get("superseded_sections", [])]
        heads, refs, claims = {}, [], []
        text = notes.splitlines()
        for n, line in enumerate(text, 1):
            m = re.match(r"^(#+) (.*)", line)
            if m:
                d = len(m[1])
                heads = {k: v for k, v in heads.items() if k < d}
                heads[d] = m[2]
            where = " / ".join(heads.values())
            stale = any(o.search(where) for o in old)
            here, seen = [], set()
            spans = re.findall(r"`([^`]+)`", line)
            bare = re.sub(r"`[^`]*`", " ", line)
            spans += BARE.findall(bare) + [a for a in self.p.get("aliases", {}) if re.search(rf"(?<![\w-]){re.escape(a)}(?![\w-])", bare)]
            spans += re.findall(r"(?<![\w/.-])((?:report-isa|pqtr-(?:mpc|a|tickets|roundkey|tske|c1))-[\w-]+)", bare)
            for i, tok in enumerate(spans):
                if re.match(rf"^-[\w.-]+\.{EXT}$", tok):   # "-n2000.out" after "measure-n100.out"
                    full = next((p for p in reversed(spans[:i]) if "-" in p.rsplit("/", 1)[-1] and not p.startswith("-")), None)
                    tok = full[:full.rindex("-")] + tok if full else tok
                if tok in seen:
                    continue
                seen.add(tok)
                r = self.resolve(tok)
                if r:
                    r.update(notes=name, line=n, section=where, superseded=stale)
                    here.append(r)
            refs += here
            cells = [c.strip() for c in line.strip().strip("|").split(" | ")] if line.startswith("| ") else []
            header = n < len(text) and re.match(r"^\|\s*:?-+", text[n])
            if len(cells) >= 2 and not header and not re.match(r"^:?-+", cells[0]):
                claims.append({"notes": name, "line": n, "section": where, "superseded": stale, "claim": cells[0],
                               "evidence_text": " | ".join(cells[1:]), "evidence": here})
        if not claims:                            # notes written as lists: an item with references is a claim
            by_line = defaultdict(list)
            for r in refs:
                by_line[r["line"]].append(r)
            for n, line in enumerate(notes.splitlines(), 1):
                if re.match(r"^\s*(?:-|\d+\.) ", line) and n in by_line:
                    claims.append({"notes": name, "line": n, "section": by_line[n][0]["section"], "superseded": by_line[n][0]["superseded"],
                                   "claim": line.strip()[:200], "evidence_text": "", "evidence": by_line[n]})
        return refs, claims

    def paper_names(self):
        """Theorem names the paper itself cites in typewriter, in main.tex and in what it reads."""
        r = self.trees[self.key]
        found = {}
        for f in tex_sources(r, self.src)[0]:
            if not f.endswith(".tex"):
                continue
            tex = uncommented(r.text(f)).replace("\\allowbreak{}", "").replace("\\allowbreak", "")
            for m in re.finditer(r"\\(?:isa|lean|texttt|code|thmname)\{((?:[^{}]|\\_)+)\}", tex):
                t = m.group(1).replace("\\_", "_").replace("{}", "").replace("\\-", "").strip()
                if re.match(r"^[A-Za-z][\w']*_[\w']*$", t):
                    found.setdefault(t, (os.path.relpath(f, self.src), tex[:m.start()].count("\n") + 1))
        # a name that ends in an underscore stands for the facts that begin with it
        facts = lambda t: self.facts.get(t, []) if not t.endswith("_") else {x for k, v in self.facts.items() if k.startswith(t) for x in v}
        return {t: {"file": f, "line": l, "facts": sorted(map(list, facts(t))), "code": sorted(map(list, self.idents.get(t, [])))[:3],
                    "lean": sorted(map(list, self.lean.get(t, [])))}
                for t, (f, l) in found.items()}

    def run(self):
        files, refs, claims = self.notes()
        return {"paper": self.name, "source": [self.key, self.src], "notes": files, "commits": {k: r.commit for k, r in self.trees.items()},
                "from_working_tree": [k for k, r in self.trees.items() if r.worktree],
                "refs": refs, "claims": claims, "paper_names": self.paper_names(), "lean_missing": self.lean_missing}


def pins(items):
    return dict(x.split("=", 1) for x in items or [])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paper", choices=list(papers()))
    p.add_argument("--source", help="the directory of the text, in its repository, when it is not the one in papers.json")
    p.add_argument("--pin", action="append")
    p.add_argument("--json")
    a = p.parse_args()
    e = Evidence(a.paper, repos(pins(a.pin), dry_run=True), a.source)
    r = e.run()
    if a.json:
        open(a.json, "w").write(json.dumps(r, indent=1) + "\n")
    print(f"{a.paper}, {r['source'][1]}: {len(r['refs'])} references, {len(r['claims'])} rows in {', '.join(r['notes']) or 'no notes'}")
    for state in ("missing", "ambiguous"):
        rows = defaultdict(list)
        for x in r["refs"]:
            if x["state"] == state:
                rows[(x["kind"], x["ref"])].append(f"{x['notes']} {x['line']}{'*' if x['superseded'] else ''}")
        print(f"\n{state} ({len(rows)}; * = in a superseded section)")
        for (kind, ref), lines in rows.items():
            print(f"  {kind:7} {ref}  {', '.join(lines)}")
    if r["lean_missing"]:
        print("\nLean files listed in papers.json that cannot be read:", ", ".join(r["lean_missing"]))
    print("\nnames in the paper that are neither a fact nor code:",
          ", ".join(f"{t} ({v['file']} l. {v['line']})" for t, v in r["paper_names"].items()
                    if not v["facts"] and not v["code"] and not v["lean"]) or "none")


if __name__ == "__main__":
    main()
