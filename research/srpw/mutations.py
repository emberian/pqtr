"""Run focused tests against one source change at a time in a scratch crate."""
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
CASES = [
    ("lib.rs", "d > 2 && d < s.ring.q - 2", "false", "tests::release_mutations"),
    ("lib.rs", "if seen[r.member]", "if false", "tests::release_mutations"),
    ("cipher.rs", "if c.header(&self.id, &tape) != header", "if false",
     "cipher::tests::reauthenticated_absent_wrap"),
    ("field.rs", "if v != 0 {", "if v != 0 && x != 49 {", "field::tests::privacy_rank"),
]


def run(root, name, expect_pass):
    cmd = ["cargo", "test", "--locked", "--lib", name, "--", "--exact"]
    p = subprocess.run(cmd, cwd=root, text=True, capture_output=True)
    result = "ok" if expect_pass else "FAILED"
    if (p.returncode == 0) != expect_pass or f"test {name} ... {result}" not in p.stdout:
        raise RuntimeError(p.stderr + p.stdout)
    print(f"{name}: {result}", flush=True)


with tempfile.TemporaryDirectory(dir=HERE) as scratch:
    root = Path(scratch)
    for file in ("Cargo.toml", "Cargo.lock"):
        # A shared Cargo target can otherwise reuse a mutant test binary
        # for the unmodified package after the scratch tree is removed.
        data = (HERE / file).read_text()
        assert data.count('name = "srpw"') == 1
        (root / file).write_text(data.replace('name = "srpw"', 'name = "srpw-mutant"'))
    # Give the baseline sources fresh mtimes on repeated runs.
    shutil.copytree(HERE / "src", root / "src", copy_function=shutil.copy)
    for name in dict.fromkeys(case[-1] for case in CASES):
        run(root, name, True)
    for file, before, after, name in CASES:
        path = root / "src" / file
        original = path.read_text()
        assert original.count(before) == 1
        path.write_text(original.replace(before, after))
        print(f"Mutating {before!r} to {after!r}", flush=True)
        run(root, name, False)
        path.write_text(original)
