"""Shared parts of the archive tools: the local configuration, and reading a repository either at
a commit or, for a dry run, from its working tree."""
import hashlib, json, os, subprocess, sys
from functools import cached_property
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG = Path(os.environ.get("PQTR_ARCHIVE_CONFIG", HERE.parents[2] / "pqtr-archives/config.json"))


def config():
    if not CONFIG.exists():
        sys.exit(f"no local configuration at {CONFIG}; copy config.example.json there and fill it in")
    return json.loads(CONFIG.read_text())


def papers():
    return json.loads((HERE / "papers.json").read_text())


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Repo:
    """One repository, limited to `prefix`. rev=None reads the working tree and knows which files
    differ from HEAD; otherwise every read is from that commit."""

    def __init__(self, key, root, prefix="", rev=None):
        self.key, self.root, self.prefix = key, Path(root).expanduser(), prefix
        self.worktree = rev is None
        self.commit = self.git("rev-parse", "--verify", (rev or "HEAD") + "^{commit}").decode().strip()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True, stdout=subprocess.PIPE).stdout

    @cached_property
    def files(self):
        spec = ["--", self.prefix] if self.prefix else []
        if self.worktree:
            out = self.git("ls-files", "-z", "-co", "--exclude-standard", *spec)
            return sorted({f for f in out.decode().split("\0") if f and (self.root / f).is_file()})
        return sorted(f for f in self.git("ls-tree", "-rz", "--name-only", self.commit, *spec).decode().split("\0") if f)

    @cached_property
    def fileset(self):
        return set(self.files)

    @cached_property
    def dirty(self):
        """Files whose working-tree content is not in HEAD (empty when reading a commit)."""
        if not self.worktree:
            return set()
        spec = ["--", self.prefix] if self.prefix else []
        out = self.git("status", "--porcelain", "-z", "--no-renames", "--untracked-files=all", *spec).decode()
        return {l[3:] for l in out.split("\0") if l}

    def read(self, path):
        if self.worktree:
            return (self.root / path).read_bytes()
        return self.git("show", f"{self.commit}:{path}")

    def text(self, path):
        return self.read(path).decode(errors="replace")

    def has_commit(self, h):
        return subprocess.run(["git", "-C", str(self.root), "cat-file", "-e", h + "^{commit}"],
                              stderr=subprocess.DEVNULL).returncode == 0


def repos(pins, dry_run):
    out = {}
    for key, r in config()["repos"].items():
        if key not in pins and not dry_run:
            sys.exit(f"no --pin for {key}; an archive is made at pinned commits (or use --dry-run)")
        out[key] = Repo(key, r["root"], r.get("prefix", ""), pins.get(key))
    return out
