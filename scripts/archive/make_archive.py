#!/usr/bin/env python3
"""Assemble the companion archive of one paper.

    make_archive.py PAPER --isabelle RUN --pin pqtr=COMMIT --pin workshop=COMMIT [--pin pqois=COMMIT]
    make_archive.py PAPER --isabelle RUN --dry-run [--source DIR]

RUN is a finished run of isabelle_snapshot.py. The paper is main.tex, and what it reads, in the directory
papers.json names, or in DIR of the same repository (a rewrite beside the old text). Its notes are NOTES.md
and OUTLINE-NOTES.md: of each, the file nearest to that directory. Every file is read from the pinned commits. With
--dry-run, a repository without a pin is read from its working tree and every file that is not
committed is reported. The result is a new directory under "archives" of the local configuration:

    archive/      what would be deposited       NAME.tar.gz   the same, packed
    review/       for the person who checks it: FINDINGS.md, CLAIMS.md, evidence.json, SCRUB.md, SCRUB.diff

--no-run skips the reproduction commands (numbers are then compared with saved outputs only).
Nothing is uploaded.
"""
import argparse, bisect, datetime, gzip, io, json, os, re, shutil, subprocess, sys, tarfile, time, tomllib
from collections import defaultdict
from pathlib import Path, PurePosixPath as P
from common import HERE, config, papers, repos, sha256, source_of, tex_sources, uncommented
from evidence import Evidence, pins
from scrub import Scrubber

REPORT = {".md", ".txt", ".out", ".log", ".tsv", ".json"}
SAVED = (".out", ".txt", ".json", ".md")
BUILT = {".aux", ".bbl", ".blg", ".fdb_latexmk", ".fls", ".log", ".out", ".pyc"}
WORKSHOP = "docs/papers/consensus-release/"


def ssh_system(host):
    return subprocess.run(["ssh", host, "uname -s"], stdout=subprocess.PIPE, text=True).stdout.strip()


THREAD_VARS = ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "NUMEXPR_NUM_THREADS",
               "BLIS_NUM_THREADS", "RAYON_NUM_THREADS", "CARGO_BUILD_JOBS")


def slotted(argv):
    """A command for this machine: behind the slot wrapper the configuration names, at low priority, with
    every worker pool capped at 4. Without a configured wrapper nothing is run."""
    local = config().get("local")
    if local is None or "slot" not in local:
        sys.exit('refused: the configuration has no "local": {"slot": [...]}; commands on this machine run only '
                 "through its slot wrapper (see config.example.json)")
    slot = [os.path.expanduser(x) for x in local["slot"]]
    threads = str(min(4, int(local.get("threads", 4))))
    env = {**os.environ, **{v: threads for v in THREAD_VARS}, "PYTHONDONTWRITEBYTECODE": "1"}
    return [*slot, "nice", "-n", "15", *argv], env


def run_local(archive, item):
    """One reproduction item, in its own slot."""
    argv, env = slotted(["./reproduce.sh", item])
    return subprocess.run(argv, cwd=archive, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout


class Archive:
    def __init__(self, name, trees, run, root, source=None):
        self.name, self.p, self.trees, self.run, self.root = name, papers()[name], trees, run, root
        self.key, self.home, self.src = source_of(self.p, source)
        self.others = [tuple(q["source"]) for n, q in papers().items() if n != name]
        self.out = root / "archive"
        self.review = root / "review"
        self.out.mkdir(parents=True)
        self.review.mkdir()
        self.files = {}                  # archive path -> (repo, source path)
        self.why = {}                    # archive path -> what it is
        self.findings = defaultdict(list)
        self.scrub = Scrubber()
        self.excluded = {}

    def find(self, kind, text):
        if text not in self.findings[kind]:
            self.findings[kind].append(text)

    # ---- files

    def dest(self, key, f):
        if key == "workshop":
            rel = f.removeprefix(WORKSHOP)
            return ("evidence/" + rel) if not f.endswith(".md") else "reports/" + rel
        base = "code/" if key == "pqtr" else f"{key}/"
        in_crate = self.crate_of(key, f) in self.crates
        if f.endswith(".md") and not in_crate:
            return "reports/" + ("" if key == "pqtr" else key + "/") + f
        return base + f

    def add(self, key, f, why="", named=False):
        """Take one file. A file of the paper's own directory is taken only when papers.json names it."""
        if key == self.key and f.startswith(self.home + "/") and not named:
            self.excluded[f"{key}:{f}"] = "in the paper's own directory: a draft or working notes"
            return
        if any((key, f.split("/")[:len(d.split("/"))]) == (k, d.split("/")) for k, d in self.others):
            self.excluded[f"{key}:{f}"] = "in the directory of another paper of the series"
            return
        for pat, reason in self.p["exclude"].items():
            if re.search(pat, f):
                self.excluded[f"{key}:{f}"] = reason
                return
        if P(f).suffix in BUILT - {".out", ".log"}:
            return
        d = self.dest(key, f)
        if d in self.files:
            return
        r = self.trees[key]
        data = r.read(f)
        if f in r.dirty:
            self.find("Files not committed as archived", f"{key}: {f}")
        out = self.out / d
        out.parent.mkdir(parents=True, exist_ok=True)
        text = None if b"\0" in data[:8192] else data.decode(errors="replace")
        code = P(f).suffix not in REPORT
        if text is not None and not code:
            data = self.scrub(d, text).encode()
        elif text is not None:
            for n, line in self.scrub.hits(text):
                self.find("Machine names or local paths in code (not altered; fix in the source)", f"{d}:{n}: {line}")
        out.write_bytes(data)
        self.files[d] = (key, f)
        self.why[d] = why

    def crate_of(self, key, f):
        for d in P(f).parents:
            if str(d) != "." and f"{d}/Cargo.toml" in self.trees[key].fileset:
                return str(d)
        return None

    # ---- parts

    def paper(self):
        """The paper: main.tex, what it reads, and main.pdf, laid out under paper/ as in the repository."""
        r, src = self.trees[self.key], self.src
        want, missing = tex_sources(r, src)
        for m in missing:
            self.find("Figures or inputs that do not exist", m)
        top = os.path.commonpath([str(P(f).parent) for f in want])
        self.paper_dir = os.path.normpath(f"paper/{os.path.relpath(src, top)}")
        above = [os.path.relpath(f, src) for f in want if not f.startswith(src + "/")]
        if above:
            self.find("Inputs the paper reads from above its directory", f"{', '.join(above)}; the paper is in {self.paper_dir}/")
        if src == self.home and f"{src}/rewrite/main.tex" in r.fileset:
            self.find("Another text of this paper exists", f"{src}/rewrite/main.tex; this archive is of {src}/main.tex")
        self.tex = []
        for f in want + [f"{src}/main.pdf"]:
            if f not in r.fileset:
                self.find("Figures or inputs that do not exist", os.path.relpath(f, src))
                continue
            d = f"paper/{os.path.relpath(f, top)}"
            (self.out / d).parent.mkdir(parents=True, exist_ok=True)
            (self.out / d).write_bytes(r.read(f))
            self.files[d] = (self.key, f)
            if f in r.dirty:
                self.find("Files not committed as archived", f"{self.key}: {f}")
            if f.endswith(".tex"):
                self.tex.append((os.path.relpath(f, src), r.text(f)))
                for n, l in self.scrub.hits(self.tex[-1][1]):
                    self.find("Machine names or local paths in code (not altered; fix in the source)", f"{d}:{n}: {l}")
        self.check_pdf()

    def check_pdf(self):
        """The PDF must be what the source gives: rebuild it elsewhere and compare the text."""
        pdf = self.out / self.paper_dir / "main.pdf"
        if not (shutil.which("latexmk") and shutil.which("pdftotext") and pdf.exists()):
            self.find("Checks that could not run", "PDF against source: latexmk or pdftotext is missing, or there is no main.pdf")
            return
        shutil.copytree(self.out / "paper", self.root / "build" / "paper")
        tmp = self.root / "build" / self.paper_dir
        (tmp / "main.pdf").unlink()
        argv, env = slotted(["latexmk", "-pdf", "-interaction=nonstopmode", "main.tex"])
        r = subprocess.run(argv, cwd=tmp, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if not (tmp / "main.pdf").exists():
            self.find("Paper does not build", r.stdout.decode(errors="replace")[-600:])
            return
        log = (tmp / "main.log").read_text(errors="replace")
        for m in sorted(set(re.findall(r"(?:Reference|Citation) [`'][^']*' (?:on page \S+ )?undefined", log))):
            self.find("Undefined references in the paper", m)
        words = lambda f: re.sub(r"\s+", " ", subprocess.run(["pdftotext", str(f), "-"], stdout=subprocess.PIPE).stdout.decode(errors="replace"))
        if words(tmp / "main.pdf") != words(pdf):
            self.find("PDF is not built from this source", "main.pdf has other text than a fresh build of main.tex")

    def crate_closure(self):
        r = self.trees["pqtr"]
        crates = set(self.p["crates"])
        for x in self.refs:
            if x["kind"] == "file" and x["state"] == "ok" and not x["superseded"]:
                for key, f in x["at"]:
                    if key != "pqtr" or f.endswith(".md"):
                        continue
                    c = f if f"{f}/Cargo.toml" in r.fileset else self.crate_of(key, f)
                    if c:
                        crates.add(c)
        todo, seen = sorted(crates), set()
        while todo:
            c = todo.pop()
            if c in seen:
                continue
            if f"{c}/Cargo.toml" not in r.fileset:
                self.find("Crates named in papers.json that do not exist", c)
                continue
            seen.add(c)
            t = tomllib.loads(r.text(f"{c}/Cargo.toml"))
            for tab in [t] + list(t.get("target", {}).values()):
                for k in ("dependencies", "dev-dependencies", "build-dependencies"):
                    for name, d in tab.get(k, {}).items():
                        if isinstance(d, dict) and "path" in d:
                            q = os.path.normpath(f"{c}/{d['path']}")
                            if q.startswith(".."):
                                self.find("Code that needs a file outside the repository", f"{c}: dependency {name} at {d['path']}")
                            else:
                                todo.append(q)
        self.crates = seen

    def code(self):
        r = self.trees["pqtr"]
        for c in sorted(self.crates):
            for f in r.files:
                if f.startswith(c + "/") and self.crate_of("pqtr", f) == c:
                    self.add("pqtr", f, "part of the crate " + c)
        if not self.crates:
            return
        for f in ("LICENSE", "rust-toolchain.toml"):
            if f in r.fileset:
                self.add("pqtr", f, "licence" if f == "LICENSE" else "the pinned compiler")
        members = sorted(c for c in self.crates if c.startswith("crates/"))
        if members:
            root = r.text("Cargo.toml")
            trimmed = re.sub(r"members\s*=\s*\[[^\]]*\]", "members = " + json.dumps(members), root)
            (self.out / "code/Cargo.toml").write_text(trimmed)
            (self.out / "code/Cargo.lock").write_bytes(r.read("Cargo.lock"))
            for f in ("Cargo.toml", "Cargo.lock"):
                if f in r.dirty:
                    self.find("Files not committed as archived", f"pqtr: {f}")
            self.why["code/Cargo.toml"] = "the workspace file, with only the crates of this archive as members"
            self.why["code/Cargo.lock"] = "the lock file, without packages that only other crates need"
            m = subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"], cwd=self.out / "code",
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            if m.returncode:
                self.find("Code does not resolve", m.stderr.decode()[-800:])

    def evidence(self):
        for x in self.refs:
            if x["kind"] != "file" or x["superseded"]:
                continue
            if x["state"] != "ok":
                continue
            for key, f in x["at"]:
                r = self.trees[key]
                inside = [g for g in r.files if g.startswith(f + "/")] if f not in r.fileset else [f]
                if f.endswith((".thy", "ROOT")) or "/isabelle" in f or f.startswith("proofs/"):
                    if f.endswith(".thy") and "/audit/" not in f and self.theory_path(key, f) not in self.theories:
                        self.find("Theories the notes cite that are in none of the archive's sessions", f)
                    continue
                if len(inside) > 40 and f not in self.crates:
                    if not any(re.search(p, f + "/") for p in self.p["exclude"]):
                        self.find("Directories mentioned as a whole and not taken", f"{key}: {f} ({len(inside)} files); name the files in the notes")
                    continue
                for g in inside:
                    self.add(key, g, f"cited in {P(x['notes']).name}, line {x['line']}")
                    stem = g.rsplit(".", 1)[0]
                    for h in ([stem + e for e in SAVED[:3]] if g.endswith(".py") else [stem + ".py"] if g.endswith(SAVED[:3]) else []):
                        if h in r.fileset and h != g:
                            self.add(key, h, "goes with " + g.rsplit("/", 1)[1])
        for f, why in self.p["files"].items():
            key, _, path = f.partition(":")
            inside = [g for g in self.trees[key].files if g.startswith(path.rstrip("/") + "/")]
            if path in self.trees[key].fileset:
                self.add(key, path, why, named=True)
            elif inside:                               # a directory, named on purpose
                for g in inside:
                    self.add(key, g, why, named=True)
            else:
                self.find("Evidence that cannot be found", f"{path} (listed in papers.json)")

    def lean(self):
        """The Lean files papers.json lists for the paper. They are named one by one because they may lie
        outside the part of their repository that is otherwise read."""
        for spec, why in self.p.get("lean", {}).items():
            key, _, f = spec.partition(":")
            r = self.trees[key]
            if spec in self.ev["lean_missing"]:
                self.find("Evidence that cannot be found", f"{f} (listed under lean in papers.json)")
                continue
            if r.worktree and r.git("status", "--porcelain", "--", f).strip():
                self.find("Files not committed as archived", f"{key}: {f}")
            self.add(key, f, why, named=True)

    def theory_path(self, key, f):
        return f.removeprefix(WORKSHOP + "isabelle/") if key == "workshop" else f.removeprefix("proofs/atomic-commit/")

    def isabelle(self):
        """The sessions the paper needs, with exactly the theory files the build record covers."""
        self.sessions, self.theories = {}, {}
        res = self.run and json.loads((self.run / "result.json").read_text())
        if not self.p["sessions"]:
            return
        if not res:
            self.find("Isabelle", "no build record was given")
            return
        blocks, imports, root = {}, {}, {}
        tree = {res["sessions"][s]["root"].split("/", 1)[0] for s in self.p["sessions"]}.pop()
        for f in sorted((self.run / "theories" / tree).rglob("ROOT")):
            text = re.sub(r"\(\*.*?\*\)", "", f.read_text(), flags=re.S)
            for b in re.split(r"(?=^session )", text, flags=re.M):
                m = re.match(r'session\s+"?([\w-]+)', b)
                if m:
                    blocks[m[1]], root[m[1]] = b.rstrip() + "\n", str(f.relative_to(self.run / "theories" / tree))
                    s = re.search(r"\n\s+sessions\n(.*?)(?=\n\s+(?:theories|document_files|export_files|options)|\Z)", b, re.S)
                    imports[m[1]] = [x.strip('"') for x in s[1].split()] if s else []
        todo, need = list(self.p["sessions"]), []
        while todo:
            s = todo.pop()
            if s in blocks and s not in need:
                need.append(s)
                todo += [res["sessions"][s]["parent"], *imports[s]]
        order = [s for s in blocks if s in need]
        key, base = (("workshop", WORKSHOP + "isabelle/") if tree == "consensus-release" else ("pqois", "proofs/atomic-commit/"))
        for s in order:
            info = res["sessions"][s]
            self.sessions[s] = info
            if info["status"] != "finished":
                self.find("Isabelle", f"{s}: {info['status']}. {info.get('first_error', '')[:300]}")
            for p in info["files"]:
                rel = p.split("/", 1)[1]
                src = self.run / "theories" / p
                dst = self.out / "isabelle" / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
                self.theories[rel] = s
                self.why[f"isabelle/{rel}"] = f"theory of session {s}"
                self.files[f"isabelle/{rel}"] = (key, base + rel)
                r = self.trees[key]
                if base + rel not in r.fileset:
                    self.find("Theories that differ from the build record", f"{rel}: not in the repository at this state")
                elif sha256(r.read(base + rel)) != info["files"][p]:
                    self.find("Theories that differ from the build record", f"{rel}: changed since the build")
                elif base + rel in r.dirty:
                    self.find("Files not committed as archived", f"{key}: {base}{rel}")
                for n, l in self.scrub.hits(src.read_text(errors="replace")):
                    self.find("Machine names or local paths in code (not altered; fix in the source)", f"isabelle/{rel}:{n}: {l}")
        for f in sorted({root[s] for s in order}):
            (self.out / "isabelle" / f).parent.mkdir(parents=True, exist_ok=True)
            (self.out / "isabelle" / f).write_text("\n".join(blocks[s] for s in order if root[s] == f))
            self.why[f"isabelle/{f}"] = "the session file, with only the sessions of this archive"
            if base + f in self.trees[key].dirty:
                self.find("Files not committed as archived", f"{key}: {base}{f}")
        below = sorted({str(P(root[s]).parent) for s in order} - {"."})
        if below:
            (self.out / "isabelle/ROOTS").write_text("\n".join(below) + "\n")
            self.why["isabelle/ROOTS"] = "the directories with further session files"
        rec = {k: res[k] for k in ("isabelle", "started", "finished", "threads", "timeout_scale", "quick_and_dirty",
                                   "library_heaps_reused")}
        rec["sessions"] = self.sessions
        (self.out / "isabelle/build-record.json").write_text(json.dumps(rec, indent=1) + "\n")
        self.why["isabelle/build-record.json"] = "result, time, and the sha256 of every theory, for each session as built"
        for e in ("sorry", "oops"):
            for t in self.theories:
                if f"{tree}/{t}" in res["theories_with_sorry_oops_or_axiomatization"]:
                    self.find("Isabelle", f"{t} contains sorry, oops or axiomatization")

    def names(self):
        """The theorem names in the paper: each must be a fact of an archived theory."""
        self.theorems = []
        for t, v in self.ev["paper_names"].items():
            if t in self.sessions:                    # the name of an archived session
                continue
            here = [self.theory_path(k, f) for k, f in v["facts"] if self.theory_path(k, f) in self.theories]
            if here:
                self.theorems.append((t, here[0], self.theories[here[0]]))
            elif v["facts"]:
                self.find("Theorems the paper names that are in no archived session", f"{t} ({v['file']} l. {v['line']}): only in {v['facts'][0][1]}")
            elif not v["code"] and not v["lean"]:
                self.find("Theorems the paper names that do not exist", f"{t} ({v['file']} l. {v['line']})")

    # ---- reproduction

    def reproduce(self, go):
        lines = ["#!/usr/bin/env bash", "# Reproduce what this archive can reproduce. Run from the archive's top directory.",
                 "#   ./reproduce.sh          every item without a note",
                 "#   ./reproduce.sh ID...    only the named items (an item with a note runs only when named)",
                 "# Each item writes reproduced/ID.out; where a saved output exists, the two are compared.",
                 "set -uo pipefail", 'top=$(cd "$(dirname "$0")" && pwd); mkdir -p "$top/reproduced"; want=" $* "; bad=0',
                 "item() { # id by-name? directory saved mixed? command",
                 '  case "$want" in *" $1 "*) ;; "  ") [ "$2" = no ] || return 0 ;; *) return 0 ;; esac',
                 '  echo "== $1: $6"', '  if ! (cd "$top/$3" && bash -c "$6") > "$top/reproduced/$1.out" 2> "$top/reproduced/$1.err"; then echo "   FAILED, see reproduced/$1.err"; bad=1; return; fi',
                 '  [ -n "$4" ] || { echo "   ok (no saved output)"; return; }',
                 "  # An output that mixes sizes with times: both streams as a set of lines, without the lines of the build tool, of the",
                 "  # test runner and of a transcript (commands, peak memory), with times masked and spacing evened out (a column of times is aligned to its widest entry).",
                 "  mixed() { grep -hvE '^ *(Compiling|Finished|Running|Downloaded|Downloading|Locking|Updating|Blocking|warning|running [0-9]+ tests?|test result:|test .* has been running for|\\$ |\tMaximum resident set size|$)' \"$@\" "
                 "| sed -E 's/^test [^ ]+ \\.\\.\\. //; s/[0-9.]+ ?(ms|s|us)([^a-z]|$)/T\\2/g; s/ +/ /g; s/^ //; s/ $//' | grep -vE '^(ok)?$' | sort -u; }",
                 '  if [ "$5" = yes ]; then diff <(mixed "$top/reproduced/$1.out" "$top/reproduced/$1.err") <(mixed "$top/$3/$4") > "$top/reproduced/$1.diff"',
                 '  else diff "$top/reproduced/$1.out" "$top/$3/$4" > "$top/reproduced/$1.diff"; fi',
                 '  if [ $? = 0 ]; then echo "   same as the saved output"; else echo "   DIFFERS from the saved output, see reproduced/$1.diff"; bad=1; fi', "}"]
        for r in self.p["reproduce"]:
            q = lambda s: "'" + s.replace("'", "'\\''") + "'"
            lines.append(f"item {r['id']} {'yes' if r.get('by_name') else 'no'} {q(r['cwd'])} {q(r.get('saved', ''))} {'yes' if r.get('mixed') else 'no'} {q(r['cmd'])}")
            if not (self.out / r["cwd"]).is_dir():
                self.find("Reproduction items without their files", f"{r['id']}: {r['cwd']}")
            elif r.get("saved") and not (self.out / r["cwd"] / r["saved"]).exists():
                self.find("Reproduction items without their files", f"{r['id']}: saved output {r['saved']}")
            elif not r.get("saved") and not r.get("by_name"):
                self.find("Results with no saved output", f"{r['id']}: {r['shows']}")
        lines.append("exit $bad")
        f = self.out / "reproduce.sh"
        f.write_text("\n".join(lines) + "\n")
        f.chmod(0o755)
        self.why["reproduce.sh"] = "runs the items of the table above"
        if not go:
            return
        small = [r["id"] for r in self.p["reproduce"] if r["cmd"].startswith("python3") and not r.get("by_name")]
        rust = [r["id"] for r in self.p["reproduce"] if r["cmd"].startswith("cargo") and not r.get("by_name")]
        log = ""
        for item in small:                              # scripts run here, each in a slot; what compiles goes to the host
            log += run_local(self.out, item)
        if small:
            shutil.copytree(self.out / "reproduced", self.review / "reproduced")
            shutil.rmtree(self.out / "reproduced")
        if rust:
            log += self.run_on_host(rust)
        (self.review / "reproduce.log").write_text(log)
        cur = ""
        for l in log.splitlines():
            if l.startswith("== "):
                cur = l[3:].split(":")[0]
            elif "FAILED" in l or "DIFFERS" in l:
                d = self.review / "reproduced" / (cur + (".diff" if "DIFFERS" in l else ".err"))
                self.find("Reproduction items that failed or differ", f"{cur}: {'differs from the saved output' if 'DIFFERS' in l else 'failed'}: "
                          + " / ".join(d.read_text(errors="replace").strip().splitlines()[-4:])[:400])

    def run_on_host(self, items):
        """Run reproduce.sh against a copy of the archive on the host the configuration names, detached,
        with a time limit; bring back only its outputs."""
        h = config()["reproduce"]
        work = f"{h['work']}/{self.name}-{self.root.name}"
        if ssh_system(h["ssh"]) != "Linux":
            sys.exit("refused: code is compiled on a Linux build host only")
        ssh = lambda script: subprocess.run(["ssh", h["ssh"], script], stdout=subprocess.PIPE, text=True).stdout
        ssh(f"mkdir -p {work} {h['cargo_target']}")
        subprocess.run(["rsync", "-a", f"{self.out}/", f"{h['ssh']}:{work}/"], check=True)
        ssh(f"cd {work} && {{ {h.get('launch_env', '')} CARGO_TARGET_DIR={h['cargo_target']} PATH={h['path']}:$PATH PYTHONDONTWRITEBYTECODE=1 "
            f"nohup setsid timeout {h.get('limit', '3h')} {h.get('launcher', '')} bash -c './reproduce.sh {' '.join(items)} > reproduce.log 2>&1; echo $? > reproduce.rc' "
            f"> job.log 2>&1 < /dev/null & echo $! > job.pid; }}")
        while True:
            time.sleep(20)
            state = ssh(f"cd {work}; if [ -f reproduce.rc ]; then echo done; elif kill -0 $(cat job.pid); then echo running; else echo dead; fi").strip()
            if state in ("done", "dead"):
                break
        subprocess.run(["rsync", "-a", f"{h['ssh']}:{work}/reproduced", f"{self.review}/"], check=True)
        if state == "dead":
            self.find("Reproduction items that failed or differ", "the run ended before its last item: " + ssh(f"tail -3 {work}/job.log")[:300])
        return ssh(f"cat {work}/reproduce.log")

    def numbers(self):
        """Every measured number of the paper, in main.tex and in what it reads, looked up in the outputs. A number under 100 without a
        decimal point is too common to look up and is left out."""
        def values(text):
            return sorted({float(x.replace(",", "")) for x in re.findall(r"(?<![\w.])\d[\d,]*(?:\.\d+)?", text) if x.replace(",", "").replace(".", "")})
        pools = {"rerun": [], "saved": [], "report": []}
        for f in (self.review / "reproduced").glob("*.out"):
            pools["rerun"] += values(f.read_text(errors="replace"))
        for d in self.files:
            if d.endswith((".out", ".txt", ".tsv", ".json", ".log")) and not d.startswith("paper/"):
                pools["saved"] += values((self.out / d).read_text(errors="replace"))
            elif d.endswith(".md"):
                pools["report"] += values((self.out / d).read_text(errors="replace"))
        pools = {k: sorted(set(v)) for k, v in pools.items()}

        def known(x, dec, unit):
            # an output may hold the number in a smaller unit than the paper prints: a time of 0.230 ms saved as 229.7 µs
            scales = {"kB": (1, 1e3), "MB": (1, 1e3, 1e6), "GB": (1, 1e6, 1e9), "MiB": (1, 2**20), "ms": (1, 1e3, 1e6), "s": (1, 1e3, 1e6), "µs": (1, 1e-3, 1e3)}.get(unit, (1,))
            for pool, vals in pools.items():
                for sc in scales:
                    tol = 0.5000001 * 10 ** -dec * sc
                    i = bisect.bisect_left(vals, x * sc - tol)
                    if i < len(vals) and vals[i] <= x * sc + tol:
                        return pool
            return "nowhere"
        self.numtable = []
        for name, tex in self.tex:
            body = re.sub(r"\\(?:label|ref|eqref|cite\w*|input|isa|lean|texttt)\{[^}]*\}|p\{[^}]*\}", " ", uncommented(tex))
            body = body.replace("{,}", ",").replace("\\kB", " kB").replace("\\MB", " MB").replace("\\GB", " GB").replace("\\B", " B")
            body = re.sub(r"\\[,;!]|~|\{\}", " ", body)
            for n, line in enumerate(body.splitlines(), 1):
                table = " & " in line
                for m in re.finditer(r"(?<![\w.^_\\-])(\d[\d,]*(?:\.\d+)?)(?:\s*(MiB|GiB|kB|MB|GB|bytes|B|ms|µs|seconds|s)\b)?", line):
                    raw = m[1].rstrip(",")
                    if not (m[2] or table):
                        continue
                    dec = len(raw.split(".")[1]) if "." in raw else 0
                    x = float(raw.replace(",", ""))
                    if x < 100 and not dec:
                        continue
                    self.numtable.append((f"{name} l. {n}", raw, m[2] or "", known(x, dec, {"bytes": "B", "seconds": "s"}.get(m[2], m[2]))))
        for where, raw, unit, pool in self.numtable:
            if pool == "nowhere":
                self.find("Numbers of the paper found in no output and no report", f"{where}: {raw} {unit}".rstrip())
            elif pool == "report":
                self.find("Numbers of the paper found only in a report (no script output)", f"{where}: {raw} {unit}".rstrip())

    # ---- text

    def describe(self, d):
        if self.why.get(d, "").startswith(("theory", "the ", "result", "licence", "runs")):
            return self.why[d]
        try:
            text = (self.out / d).read_text(errors="replace")
        except OSError:
            return ""
        if d.endswith(".md"):
            m = re.search(r"^#+ (.+)", text, re.M)
            return m[1].strip() if m else ""
        if d.endswith(".py"):
            m = re.search(r'"""\s*(.+)', text)
            return m[1].strip().strip('"') if m else ""
        if d.endswith(SAVED[:3]):
            script = d.rsplit(".", 1)[0] + ".py"
            return f"saved output of {P(script).name}" if script in self.files else "saved output"
        return self.why.get(d, "")

    def readme(self, commits):
        w = []
        w += [f"# {self.p['title']}: companion archive", "",
              f"This archive belongs to the preprint v{self.p['version']} in `{self.paper_dir}/`. It holds what the paper's claims rest on and nothing else.", ""]
        if self.p["reproduce"]:
            w += ["## Tables and measured claims", "",
                  "`./reproduce.sh` runs every item below that has no note; `./reproduce.sh ID` runs one. "
                  "It needs Python 3" + (" and Rust (the code pins its compiler)" if self.crates else "") + ".", "",
                  "| ID | Shows | Command | In | Note |", "|---|---|---|---|---|"]
            for r in self.p["reproduce"]:
                w.append(f"| {r['id']} | {r['shows']} | `{r['cmd']}` | `{r['cwd']}` | {r.get('by_name', '')} |")
            if any("time" in r.get("by_name", "") for r in self.p["reproduce"]):
                w += ["", "Times depend on the machine: run those items on an idle one. The paper's times were taken on machines with other work on them."]
        if self.sessions:
            w += ["", "## Machine-checked statements", "",
                  "With Isabelle2026 and the Archive of Formal Proofs of the same release registered, from the top directory:", "",
                  "    isabelle build -v -D isabelle", "",
                  ("Every session finishes" if all(i["status"] == "finished" for i in self.sessions.values()) else "Not every session finished in this build")
                  + " with the default `quick_and_dirty=false`, which refuses an unfinished proof. Results of the build this archive was made from:", "",
                  "| Session | Result | Elapsed | Theories | Lines |", "|---|---|---|---|---|"]
            for s, i in self.sessions.items():
                t = f"{i['elapsed_s'] // 60}:{i['elapsed_s'] % 60:02d}" if "elapsed_s" in i else ""
                w.append(f"| {s} | {i['status']} | {t} | {i['theories']} | {i['lines']} |")
            w += ["", "The theorems the paper names:", "", "| Name in the paper | Theory | Session |", "|---|---|---|"]
            w += [f"| `{t}` | `isabelle/{f}` | {s} |" for t, f, s in self.theorems]
        w += ["", "## Files", ""]
        groups = defaultdict(list)
        for d in sorted(set(self.files) | set(self.why)):
            if (self.out / d).exists():
                groups[d.split("/")[0] if "/" in d else "."].append(d)
        for g, ds in groups.items():
            w += [f"### `{g}/`" if g != "." else "### Top", ""]
            crates = defaultdict(list)
            for d in ds:
                c = next((c for c in sorted(self.crates, key=len, reverse=True) if d.startswith(f"code/{c}/")), None)
                if c:
                    crates[c].append(d)
                else:
                    t = self.describe(d)
                    w.append(f"- `{d}`" + (f": {t}" if t else ""))
            for c, l in sorted(crates.items()):
                desc = tomllib.loads((self.out / "code" / c / "Cargo.toml").read_text()).get("package", {}).get("description", "")
                w.append(f"- `code/{c}/` ({len(l)} files): Rust crate" + (f", {desc}" if desc else ""))
            w.append("")
        w += ["## Provenance", "", "Taken from these commits:", ""]
        w += [f"- {k}: `{c}`" for k, c in commits.items()]
        w += ["", "In `reports/` and in saved outputs, names of machines and local paths are replaced by neutral words; nothing else is changed. "
              "Code, theories and the paper are byte for byte those of the commits, except for the workspace, lock and session files, which list only what is here.",
              "", "`SHA256SUMS` lists every file: `shasum -a 256 -c SHA256SUMS`.", ""]
        (self.out / "README.md").write_text("\n".join(w))

    def reviews(self, dry):
        (self.review / "SCRUB.md").write_text(self.scrub.summary())
        (self.review / "SCRUB.diff").write_text("\n".join(self.scrub.diff) + "\n")
        (self.review / "evidence.json").write_text(json.dumps(self.ev, indent=1) + "\n")
        live = [c for c in self.ev["claims"] if not c["superseded"]]
        bare = [c for c in live if not any(e["state"] == "ok" for e in c["evidence"])]
        w = [f"# Claims of {self.p['title']} and their evidence", "", f"{len(live)} rows of the notes, {len(bare)} without a file, theorem or commit.", "",
             "| Notes | Claim | Evidence found | Not found |", "|---|---|---|---|"]
        esc = lambda s: s.replace("|", "\\|")
        for c in live:
            ok = ", ".join(f"`{e['ref']}`" for e in c["evidence"] if e["state"] == "ok")
            no = ", ".join(f"`{e['ref']}`" for e in c["evidence"] if e["state"] != "ok")
            w.append(f"| {c['notes']} {c['line']} | {esc(c['claim'][:160])} | {esc(ok) or '**none**'} | {esc(no)} |")
        (self.review / "CLAIMS.md").write_text("\n".join(w) + "\n")
        pools = defaultdict(int)
        for x in self.numtable:
            pools[x[3]] += 1
        w = [f"# What blocks the archive of {self.p['title']}", "", ("A dry run on working trees." if dry else "Made at pinned commits.") +
             f" The paper is `{self.src}/main.tex` of {self.key}; its notes are {', '.join(self.ev['notes']) or 'missing'}."
             f" {len(self.files)} files. Numbers looked up: {dict(pools)}.", ""]
        if not self.ev["notes"]:
            w += ["## Notes (1)", "", f"- neither NOTES.md nor OUTLINE-NOTES.md at or above {self.src}", ""]
        for k, v in self.findings.items():
            w += [f"## {k} ({len(v)})", ""] + [f"- {x}" for x in v] + [""]
        w += [f"## Left out on purpose ({len(self.excluded)})", ""] + [f"- {f}: {r}" for f, r in self.excluded.items()] + [""]
        (self.review / "FINDINGS.md").write_text("\n".join(w))

    def pack(self, when):
        sums = [f"{sha256(f.read_bytes())}  {f.relative_to(self.out)}" for f in sorted(self.out.rglob("*")) if f.is_file()]
        (self.out / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        name = f"{self.name}-v{self.p['version']}-archive"
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as t:
            for f in sorted(self.out.rglob("*")):
                if f.is_file():
                    i = t.gettarinfo(f, f"{name}/{f.relative_to(self.out)}")
                    i.uid = i.gid = 0
                    i.uname = i.gname = ""
                    i.mtime = when
                    i.mode = 0o755 if os.access(f, os.X_OK) else 0o644
                    t.addfile(i, io.BytesIO(f.read_bytes()))
        with open(self.root / f"{name}.tar.gz", "wb") as out, gzip.GzipFile("", "wb", mtime=when, fileobj=out) as z:
            z.write(raw.getvalue())
        return self.root / f"{name}.tar.gz"

    def make(self, go, dry):
        ev = Evidence(self.name, self.trees, self.src)
        self.ev = ev.run()
        self.refs = self.ev["refs"]
        for x in self.refs:
            if x["state"] != "ok" and not x["superseded"]:
                self.find("Evidence that cannot be found" if x["state"] == "missing" else "Evidence named ambiguously",
                          f"{x['notes']} l. {x['line']}: {x['ref']}")
        self.crate_closure()
        self.paper()
        self.isabelle()
        self.code()
        self.evidence()
        self.lean()
        self.names()
        self.reproduce(go)
        self.numbers()
        commits = {k: r.commit + (" plus uncommitted changes" if r.worktree and any(k == a and b in r.dirty for a, b in self.files.values()) else "")
                   for k, r in self.trees.items() if any(k == a for a, _ in self.files.values())}
        self.readme(commits)
        self.reviews(dry)
        when = max(int(r.git("show", "-s", "--format=%ct", r.commit)) for r in self.trees.values())
        return self.pack(when)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paper", choices=list(papers()))
    p.add_argument("--source", help="the directory of the text, in its repository, when it is not the one in papers.json")
    p.add_argument("--pin", action="append")
    p.add_argument("--isabelle", type=Path)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--no-run", action="store_true")
    a = p.parse_args()
    trees = repos(pins(a.pin), a.dry_run)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    root = Path(config()["archives"]).expanduser() / a.paper / (stamp + ("-dry-run" if a.dry_run else ""))
    ar = Archive(a.paper, trees, a.isabelle, root, a.source)
    tar = ar.make(not a.no_run, a.dry_run)
    print((ar.review / "FINDINGS.md").read_text())
    print(f"{tar}\n{root / 'review'}")


if __name__ == "__main__":
    main()
