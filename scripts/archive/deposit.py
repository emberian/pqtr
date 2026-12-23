#!/usr/bin/env python3
"""Take a finished paper to "ready to draft": its archive, its deposition metadata, an offline check.

    deposit.py PAPER --isabelle RUN --pin pqtr=COMMIT --pin workshop=COMMIT --pin pqois=COMMIT
    deposit.py PAPER --archive DIR --pin ...        # DIR was assembled by make_archive.py at these pins
    deposit.py PAPER --isabelle RUN --dry-run       # a rehearsal on the working trees; never deposited

1. make_archive.py assembles the archive at the pinned commits and reruns what can be rerun;
   isabelle_snapshot.py verify compares its sessions with the build record RUN.
2. The deposition metadata (the format of Zenodo's legacy deposit API) is written from DEPOSIT.md
   beside the paper: title and subtitle, author, version, abstract, keywords, the contents of the
   archive and the known limitations.
3. `zenodo preview` validates the metadata, the PDF and the packed archive.

Nothing is sent anywhere. The result is a directory `deposit/` beside the archive with meta.json, the
PDF under its deposit name and NEXT.md: what is still open, and the commands that create the draft,
bring it up to date and publish it. Those are for the author to run. Exit status 3 means the archive
has open findings or the metadata needs a decision.

--license ID   the licence of the paper (default cc-by-4.0)
--date DATE    the publication date (default today)
--no-run       passed to make_archive.py: no reruns
"""
import argparse, datetime, html, json, re, shutil, subprocess, sys
from pathlib import Path
from common import HERE, papers, repos, source_of
from evidence import pins

FIELD = re.compile(r"^\*\*([\w ]+)\.\*\*\s*(.+)$", re.M)
DOI = re.compile(r"\b(10\.\d{4,9}/[^\s`)>,;]+[^\s`)>,;.])")


def inline(text):
    """A line of the description as HTML: escaped, with `code` kept."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(" ".join(text.split())))


def items(section):
    """The list items of a section, each as one line."""
    out = []
    for line in section.splitlines():
        if line.startswith("- "):
            out.append(line[2:].strip())
        elif out and line.strip():
            out[-1] += " " + line.strip()
    return out


def describe(md):
    """DEPOSIT.md -> (fields, sections by lower-case heading)."""
    head, *rest = re.split(r"^## ", md, flags=re.M)
    return dict(FIELD.findall(head)), {s.split("\n", 1)[0].strip().lower(): s.split("\n", 1)[1].strip() for s in rest if "\n" in s}


def metadata(name, p, md, license, date, tar):
    """-> (the deposition object, what the author should look at)."""
    fields, sec = describe(md)
    check = []
    need = lambda k: fields.get(k) or sys.exit(f"DEPOSIT.md has no **{k}.** line")
    title, sub, author = need("Title"), fields.get("Subtitle", ""), need("Author")
    if title != p["title"]:
        sys.exit(f"DEPOSIT.md is titled {title!r}; papers.json has {p['title']!r}")
    m = re.search(r"\bv(\d+\.\d+\.\d+)\b", need("Series and version"))
    if not m or m[1] != p["version"]:
        sys.exit(f"DEPOSIT.md gives version {m and m[1]}; papers.json has {p['version']}")
    release = p.get("release")                    # the name the paper prints for this release, when it is not "Preprint vX"
    if release and release not in fields["Series and version"]:
        sys.exit(f"DEPOSIT.md does not name the release {release!r} that papers.json has")
    for k in ("abstract", "keywords", "contents of the archive"):
        if not sec.get(k):
            sys.exit(f"DEPOSIT.md has no section {k!r}")
    full = title + ((" " if title[-1] in "?!" else ": ") + sub if sub else "")
    family = author.split()[-1]
    desc = "".join(f"<p>{inline(par)}</p>" for par in re.split(r"\n\s*\n", sec["abstract"]))
    if release and release.lower().startswith("draft"):
        day = datetime.date.fromisoformat(date)
        desc = (f"<p><strong>{html.escape(release)}</strong>, {day.day} {day.strftime('%B %Y')}. This is a draft release. "
                "Later releases will appear as new versions of this record.</p>") + desc
    desc += f"<p>The companion archive (<code>{tar}</code>) contains:</p><ul>" + "".join(f"<li>{inline(x)}</li>" for x in items(sec["contents of the archive"])) + "</ul>"
    limits = items(next((v for k, v in sec.items() if k.startswith("known limitations")), ""))
    if limits:
        desc += "<p>Known limitations of this draft:</p><ul>" + "".join(f"<li>{inline(x)}</li>" for x in limits) + "</ul>"
    else:
        check.append("DEPOSIT.md lists no known limitations; the description has none")
    meta = {"title": full, "creators": [{"name": f"{family}, {' '.join(author.split()[:-1])}"}],
            "upload_type": "publication", "publication_type": "preprint", "language": "eng", "access_right": "open",
            "license": license, "version": release or p["version"], "publication_date": date, "description": desc,
            "keywords": [k.strip() for k in " ".join(sec["keywords"].split()).split(";") if k.strip()]}
    related, seen_doi = [], set()
    for line in items(sec.get("companion papers cited", "")):
        for doi in DOI.findall(line):
            if doi not in seen_doi:
                seen_doi.add(doi)
                related.append({"identifier": doi, "relation": "cites", "resource_type": "publication-preprint", "scheme": "doi"})
    if related:
        meta["related_identifiers"] = related
    without = [l.split(" (")[0] for l in items(sec.get("companion papers cited", "")) if not DOI.search(l)]
    if without:
        check.append("companion papers without a DOI in DEPOSIT.md, so not among the related identifiers: " + "; ".join(without))
    if sec.get("licence"):
        check.append(f"licence {license}; DEPOSIT.md says: " + " ".join(sec["licence"].split()))
    if sec.get("state of the archive"):
        check.append("DEPOSIT.md has a section on the state of the archive; it is not in the description: " + " ".join(sec["state of the archive"].split())[:300])
    return {"metadata": meta}, check


def assemble(a):
    """Run make_archive.py; -> the directory it made."""
    argv = [sys.executable, str(HERE / "make_archive.py"), a.paper]
    for x in a.pin or []:
        argv += ["--pin", x]
    for flag, v in (("--isabelle", a.isabelle), ("--source", a.source)):
        if v:
            argv += [flag, str(v)]
    argv += ["--dry-run"] * a.dry_run + ["--no-run"] * a.no_run
    r = subprocess.run(argv, stdout=subprocess.PIPE, text=True)
    if r.returncode:
        sys.exit(f"make_archive.py failed ({r.returncode}):\n{r.stdout[-2000:]}")
    return Path(r.stdout.strip().splitlines()[-1]).parent


def main():
    q = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    q.add_argument("paper", choices=list(papers()))
    q.add_argument("--pin", action="append")
    q.add_argument("--isabelle", type=Path)
    q.add_argument("--source")
    q.add_argument("--archive", type=Path, help="a directory make_archive.py made, in place of a new assembly")
    q.add_argument("--dry-run", action="store_true")
    q.add_argument("--no-run", action="store_true")
    q.add_argument("--license", default="cc-by-4.0")
    q.add_argument("--date", default=datetime.date.today().isoformat())
    a = q.parse_args()
    if not shutil.which("zenodo"):
        sys.exit("no `zenodo` on the path: the offline check cannot run")
    p = papers()[a.paper]
    trees = repos(pins(a.pin), a.dry_run)
    key, home, _ = source_of(p, a.source)
    if f"{home}/DEPOSIT.md" not in trees[key].fileset:
        sys.exit(f"no DEPOSIT.md in {home} of {key} at {trees[key].commit[:10]}")
    root = (a.archive or assemble(a)).resolve()
    name = f"{a.paper}-v{p['version']}"
    tar, findings = root / f"{name}-archive.tar.gz", root / "review/FINDINGS.md"
    pdfs = sorted((root / "archive/paper").rglob("main.pdf"))
    if not (tar.exists() and findings.exists() and len(pdfs) == 1):
        sys.exit(f"{root} is not a finished assembly of {a.paper}: it needs {tar.name}, review/FINDINGS.md and one paper/**/main.pdf")
    dry = a.dry_run or root.name.endswith("-dry-run")
    out = root / "deposit"
    out.mkdir(exist_ok=True)
    pdf = out / f"{name}.pdf"
    shutil.copyfile(pdfs[0], pdf)
    meta, check = metadata(a.paper, p, trees[key].text(f"{home}/DEPOSIT.md"), a.license, a.date, tar.name)
    front = subprocess.run(["pdftotext", "-l", "1", str(pdf), "-"], stdout=subprocess.PIPE, text=True).stdout if shutil.which("pdftotext") else None
    if front is None:
        check.append("pdftotext is missing: the first page of the PDF was not compared with the metadata, and the author's ORCID was not taken from it")
    else:
        flat = " ".join(front.split())
        orcid = re.search(r"\bORCID:?\s*(\d{4}-\d{4}-\d{4}-\d{3}[\dX])\b", flat)   # the identifier the paper prints under its one author
        if orcid:
            meta["metadata"]["creators"][0]["orcid"] = orcid[1]
        else:
            check.append("the first page of the PDF prints no ORCID; the creator has none in the metadata")
        for want in (p["title"], p.get("release") or f"Preprint v{p['version']}"):
            if want not in flat:
                check.append(f"the first page of the PDF does not have {want!r}")
        if "doi:" not in flat:
            check.append("the first page of the PDF prints no DOI (the earlier deposit has `doi:... (all versions)` under the series line)")
    (out / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
    files = [str(out / "meta.json"), str(pdf), str(tar)]
    if not (root / "archive/isabelle").is_dir():
        sessions = "The archive has no sessions."
    elif not a.isabelle:
        sessions = "Not compared: no --isabelle RUN was given."
        check.append("the archive's sessions were not compared with a build record")
    else:
        v = subprocess.run([sys.executable, str(HERE / "isabelle_snapshot.py"), "verify", str(a.isabelle), str(root / "archive/isabelle")],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        sessions = v.stdout.strip()
    pre = subprocess.run(["zenodo", "preview", *files], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    open_ = [l[3:] for l in findings.read_text().splitlines() if l.startswith("## ") and not l.startswith("## Left out on purpose")]
    if a.isabelle and (root / "archive/isabelle").is_dir() and v.returncode:
        open_.append("Sessions that are not what the build record has (below)")
    state = trees[key].root / home / "deposit" / "zenodo-draft.json"
    title = meta["metadata"]["title"]
    w = [f"# {title}: before the deposit", "",
         ("**A rehearsal on working trees. Do not deposit this.**" if dry else "Assembled at pinned commits: " + ", ".join(f"{k} `{r.commit[:10]}`" for k, r in trees.items()) + "."), "",
         f"## Open findings of the archive ({len(open_)})", "", *([f"- {x}" for x in open_] or ["None."]), "", f"Each is listed in `{findings}`.", "",
         f"## For the author to check ({len(check)})", "", *[f"- {x}" for x in check], "",
         "## The archive's sessions against the build record", "", "    " + sessions.replace("\n", "\n    "), "",
         "## Offline check (`zenodo preview`)", "", "    " + pre.stdout.rstrip().replace("\n", "\n    "), "", f"Exit status {pre.returncode}.", ""]
    if not dry:
        files_q = " ".join(f"'{f}'" for f in files)
        w += ["## Commands, none of which this script runs", "",
              "Create the unpublished draft (a DOI is reserved, not registered), and look at it:", "",
              f"    zenodo draft {files_q} --state '{state}' --preview {pdf.name}", "    zenodo inspect ID", "",
              "Put the DOI in the paper's title block, rebuild the PDF, commit, run this script again at the new commit, then:", "",
              f"    zenodo sync ID {files_q} --preview {pdf.name}",
              f"    zenodo inspect ID --against {files_q} --preview {pdf.name}", "",
              f"Keep `meta.json` beside the state file in `{state.parent}` and commit both.", "",
              "Publish. This registers the DOI for good and is the author's decision:", "",
              f"    zenodo publish ID --confirm '{title}' --against {files_q} --preview {pdf.name}", ""]
    (out / "NEXT.md").write_text("\n".join(w))
    print("\n".join(w))
    print(out)
    sys.exit(1 if pre.returncode else 3 if open_ or dry else 0)


if __name__ == "__main__":
    main()
