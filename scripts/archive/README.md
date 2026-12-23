# Companion archives

Tools that make the archive each paper's "Reproducibility and disclosure" paragraph describes. They write to a
directory outside the repositories and upload nothing.

    export PQTR_ARCHIVE_CONFIG=...           # default: pqtr-archives/config.json beside this repository; see config.example.json
    A=../pqtr-archives

    # 1. Freeze the theories and build every session under its own name.
    ./isabelle_snapshot.py export  $A/isabelle/RUN --tree consensus-release=REPO@COMMIT:docs/papers/consensus-release/isabelle
    ./isabelle_snapshot.py start   $A/isabelle/RUN --host HOST
    ./isabelle_snapshot.py status  $A/isabelle/RUN
    ./isabelle_snapshot.py collect $A/isabelle/RUN      # result.json and table.md

    # 2. One paper, at pinned commits.
    ./make_archive.py consensus-release --isabelle $A/isabelle/RUN --pin pqtr=COMMIT --pin workshop=COMMIT --pin pqois=COMMIT
    #    A text that is not yet where papers.json puts the paper, such as a rewrite beside the old draft:
    ./make_archive.py tske --source papers/tske/rewrite --isabelle $A/isabelle/RUN --dry-run

    # 3. The archive's sessions against the run: the same entries, the same files, and they resolve.
    ./isabelle_snapshot.py verify $A/isabelle/RUN ARCHIVE/archive/isabelle

    # 4. From a finished paper to "ready to draft": steps 2, the deposition metadata from DEPOSIT.md, `zenodo preview`.
    ./deposit.py consensus-release --isabelle $A/isabelle/RUN --pin pqtr=COMMIT --pin workshop=COMMIT --pin pqois=COMMIT

A build host is an entry of the configuration; an entry with `"local": true` is the machine the tools run on, used
without ssh (there Isabelle's own launcher queues the build in that machine's slots). `start` refuses a remote Mac, a host without free cores (`--wait HOURS` waits
for them; `--ignore-load` starts anyway, when whoever answers for the host accepts that) and a second run at a time; the build runs at the lowest priority with its own heap store.

`make_archive.py` compiles nothing on the machine it runs on: Rust items go to the host under "reproduce", through its
build slots. Script items and the paper's LaTeX build run locally, one at a time, each behind the slot wrapper under "local" in the configuration,
at low priority and with worker threads capped at 4; without a configured wrapper they are refused.

While work is in progress, `--tree NAME=DIR` exports a working tree and `make_archive.py PAPER --dry-run` reads the
working trees; both record every file that is not committed.

| File | Does |
|---|---|
| `isabelle_snapshot.py` | Freezes theory trees, builds all their sessions on a build host with a private heap store, and records per session: result, first error, time, theories, lines, and the sha256 of each theory. `--fresh-base` builds the library sessions too; otherwise their heaps are copied, and Isabelle rebuilds one whose sources differ. |
| `evidence.py` | Reads a paper's notes, resolves every file, report, commit, theorem and test they name, and lists what cannot be found. Also checks each theorem name set in typewriter in the paper. |
| `scrub.py` | Replaces machine names and local paths in reports and saved outputs by neutral words, with a summary and a diff. It never alters code or theories: a hit there is a finding, to be fixed in the source. |
| `make_archive.py` | Assembles the archive, reruns what can be rerun, compares, and writes the findings. |
| `deposit.py` | Assembles the archive, writes the deposition metadata from the paper's `DEPOSIT.md`, and checks both offline with `zenodo preview`. It sends nothing: the commands that create, update and publish the draft are written to `deposit/NEXT.md` beside the archive, for the author to run. |
| `papers.json` | Per paper: where its notes' abbreviations point, its sessions and crates, its reproduction commands, and what is left out and why. `version` names the files; `release`, when given, is what the paper's first page and the deposit's version field say ("Draft: Release 1"). |

## The paper and its notes

The paper is `main.tex` in the source directory, with every file it reads and `main.pdf`. The source directory is the
one `papers.json` names, or `--source DIR` in the same repository. The notes are `NOTES.md` and `OUTLINE-NOTES.md`: of
each name, the file nearest to the source directory, looking no higher than the paper's directory in `papers.json`. So
a rewrite in `rewrite/` is read with its own `NOTES.md` and the `OUTLINE-NOTES.md` of the draft above it. Everything
the notes cite is taken, except what a section listed under `superseded_sections` cites, and except files of the
paper's own directory (drafts, plans, working notes), which are taken only when `files` in `papers.json` names them.

When the source reads files from above its directory, `paper/` keeps the layout of the repository (`paper/rewrite/main.tex`
beside `paper/refs.bib`) and the findings say so. Theorem names and numbers are checked in every `.tex` file read.

## What to read before a deposit

`review/` beside each archive is for the person who checks it and is not part of the archive.

- `FINDINGS.md`: everything that blocks the archive. An archive is complete when each item is fixed or consciously waived.
- `SCRUB.md` and `SCRUB.diff`: every altered line, and lines that were left alone but need eyes (addresses, process
  numbers, names of agents).
- `CLAIMS.md`: each row of the notes with the evidence found for it.
- `reproduced/`, `reproduce.log`: the outputs of the reruns.

The number check looks up every number with a unit, and every table entry of at least 100 or with a decimal point, in
the reruns, then in saved outputs, then in reports, allowing for the paper's rounding. A match says that the number
occurs there, not that it is the same quantity.

A theory or report changed after the build record shows up as "Theories that differ from the build record": make the
record again. Machine names live only in the local configuration, never in this directory.
