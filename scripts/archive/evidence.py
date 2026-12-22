#!/usr/bin/env python3
"""List what a paper's claims rest on, from its OUTLINE-NOTES.md, and what cannot be found.

    evidence.py PAPER [--pin REPO=COMMIT ...] [--json FILE]

Every path, file name, report name, commit, theorem and test named in the notes is looked up in
the repositories (at the pinned commits, or in the working trees). A table row of the notes is a
claim and its evidence. The paper's own source is checked too: each theorem name set in typewriter
must be a fact of the theories.
"""
import argparse, fnmatch, json, re
from collections import defaultdict
from common import config, papers, repos

EXT = r"(?:md|py|out|txt|thy|rs|tex|json|sh|log|tsv|diff|bib|toml|ML|mjs)"
PATHLIKE = re.compile(rf"^[\w.@*{{}},/<>+-]+$")
HAS_EXT = re.compile(rf"\.{EXT}$")
BARE = re.compile(rf"(?<![\w/`.-])((?:[\w-]+/)*[\w-]+(?:\.[\w-]+)*\.{EXT})(?![\w/-])")
COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
FACT = re.compile(r"^\s*(?:lemma|theorem|corollary|proposition|definition|abbreviation|locale|fun|function|primrec|lemmas|"
                  r"record|datatype|inductive|inductive_set|type_synonym|interpretation|global_interpretation|sublocale|"
                  r"partial_function)\b(?:\s*\([^)]*\))?\s+([A-Za-z][\w']*)", re.M)
NAMED = re.compile(r"(?:\band|\bshows|\bassumes|\bnotes|\bfixes|\blemma|\bobtains|^)\s+([A-Za-z][\w']*)\s*(?:\[[^\]]*\])?\s*:", re.M)
RUST = re.compile(r"\b(?:fn|struct|enum|trait|const|static|type|mod)\s+([A-Za-z_]\w*)")
PYDEF = re.compile(r"^\s*(?:def|class)\s+(\w+)|^([A-Z_][A-Z0-9_]+)\s*=", re.M)


class Evidence:
    def __init__(self, name, trees):
        self.name, self.p, self.trees = name, papers()[name], trees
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
        self.home = self.p["source"]

    def path(self, tok):
        """-> ('ok', [(repo, file)]) | ('dir', ...) | ('ambiguous', ...) | ('missing', [])"""
        tok = tok.rstrip("/.,;:")
        for k, r in config()["repos"].items():        # a path written out in full
            tok = re.sub(rf"^(?:{re.escape(r['root'])}|{re.escape(str(self.trees[k].root))})/", f"{k}:/", tok)
        for pre, (key, base) in [(f"{k}:/", (k, "")) for k in self.trees] + list(self.p["roots"].items()):
            if tok.startswith(pre):
                tok, forced = base + tok[len(pre):], key
                break
        else:
            forced = None
        bases = [self.home[1] + "/", ""] + self.p.get("search", [])
        for r in self.trees.values():
            if forced and r.key != forced:
                continue
            for b in ([""] if forced else bases):
                full = b + tok
                if full in r.fileset:
                    return "ok", [(r.key, full)]
                inside = [f for f in r.files if f.startswith(full + "/")]
                if inside:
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
            if ident.count("_") >= 2:
                return {"ref": tok, "kind": "name", "state": "missing", "at": []}
        return None

    def notes(self):
        key, src = self.home
        notes = self.trees[key].text(f"{src}/OUTLINE-NOTES.md")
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
            for tok in spans:
                if tok in seen:
                    continue
                seen.add(tok)
                r = self.resolve(tok)
                if r:
                    r.update(line=n, section=where, superseded=stale)
                    here.append(r)
            refs += here
            cells = [c.strip() for c in line.strip().strip("|").split(" | ")] if line.startswith("| ") else []
            header = n < len(text) and re.match(r"^\|\s*:?-+", text[n])
            if len(cells) >= 2 and not header and not re.match(r"^:?-+", cells[0]):
                claims.append({"line": n, "section": where, "superseded": stale, "claim": cells[0],
                               "evidence_text": " | ".join(cells[1:]), "evidence": here})
        if not claims:                            # notes written as lists: an item with references is a claim
            by_line = defaultdict(list)
            for r in refs:
                by_line[r["line"]].append(r)
            for n, line in enumerate(notes.splitlines(), 1):
                if re.match(r"^\s*(?:-|\d+\.) ", line) and n in by_line:
                    claims.append({"line": n, "section": by_line[n][0]["section"], "superseded": by_line[n][0]["superseded"],
                                   "claim": line.strip()[:200], "evidence_text": "", "evidence": by_line[n]})
        return refs, claims

    def paper_names(self):
        """Theorem names the paper itself cites in typewriter."""
        key, src = self.home
        tex = re.sub(r"(?<!\\)%.*", "", self.trees[key].text(f"{src}/main.tex")).replace("\\allowbreak{}", "").replace("\\allowbreak", "")
        found = {}
        for m in re.finditer(r"\\(?:isa|texttt|code|thmname)\{((?:[^{}]|\\_)+)\}", tex):
            t = m.group(1).replace("\\_", "_").replace("{}", "").replace("\\-", "").strip()
            if re.match(r"^[A-Za-z][\w']*_[\w']*$", t):
                found.setdefault(t, tex[:m.start()].count("\n") + 1)
        return {t: {"line": l, "facts": sorted(map(list, self.facts.get(t, []))), "code": sorted(map(list, self.idents.get(t, [])))[:3]}
                for t, l in found.items()}

    def run(self):
        refs, claims = self.notes()
        return {"paper": self.name, "commits": {k: r.commit for k, r in self.trees.items()},
                "from_working_tree": [k for k, r in self.trees.items() if r.worktree],
                "refs": refs, "claims": claims, "paper_names": self.paper_names()}


def pins(items):
    return dict(x.split("=", 1) for x in items or [])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paper", choices=list(papers()))
    p.add_argument("--pin", action="append")
    p.add_argument("--json")
    a = p.parse_args()
    e = Evidence(a.paper, repos(pins(a.pin), dry_run=True))
    r = e.run()
    if a.json:
        open(a.json, "w").write(json.dumps(r, indent=1) + "\n")
    print(f"{a.paper}: {len(r['refs'])} references, {len(r['claims'])} rows")
    for state in ("missing", "ambiguous"):
        rows = defaultdict(list)
        for x in r["refs"]:
            if x["state"] == state:
                rows[(x["kind"], x["ref"])].append(f"{x['line']}{'*' if x['superseded'] else ''}")
        print(f"\n{state} ({len(rows)}; * = in a superseded section)")
        for (kind, ref), lines in rows.items():
            print(f"  {kind:7} {ref}  notes line {', '.join(lines)}")
    print("\nnames in the paper that are neither a fact nor code:",
          ", ".join(f"{t} (l. {v['line']})" for t, v in r["paper_names"].items() if not v["facts"] and not v["code"]) or "none")


if __name__ == "__main__":
    main()
