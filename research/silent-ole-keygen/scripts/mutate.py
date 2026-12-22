"""Run fail-closed source mutations in an isolated copy of this crate.

The baseline and all single-site mutants share one release binary. Each run
sets one selector in a fresh process. A kill requires a reached site AND a
failed assertion from the designated regression test. No production hooks.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ONLINE = "tests::zero_slots_require_bound_mask_openings"
PAIR = "pcg::tests::expanded_seeds_are_valid_correlations"

# Each key names one positive (+) or negative (-) guard. A positive guard
# returns false for this mutant, a negative guard returns true.
SITES = {
    "protocol.rs": {
        "signature": "+auth::verify(&ids.verify[author], &hash, &sig)",
        "product-count": "-m.w.len() != masked",
        "total-width": "-m.total.len() != d",
        "cross-width": "-m.c.len() != d",
        "cross-count": "-m.c.iter().any(|v| v.len() != masked)",
        "product-commit": "-hash_products(m) != public.product_commits[i]",
        "proof-count": "-proofs.len() != zeros.len()",
        "proof-width": "-self.value.len() != d",
        "proof-depth": "-self.path.len() != slots.next_power_of_two().ilog2() as usize",
        "proof-root": "+h == root",
        "zero-cross": "-c.iter().any(|&v| v != F::ZERO)",
        "aggregate": "+balance.iter().all(|&v| v == F::ZERO)",
        "nonzero-square": "-y[k] == F::ZERO",
        "nonzero-mask": "+opened.iter().fold(F::ZERO, |v, m| v + m.c[l][k]) != F::ZERO",
        "capacity": "-usable.len() < keys * bits",
        "square-root": "-roots.iter().any(|r| r.is_none())",
        "deal-opening": "-commit(to, rows, &salts[i]) != commitments[i]",
        "degree": "-l.iter().zip(ys).fold(K::ZERO, |s, (&l, &y)| s + y.scale(l)) != ys[j]",
        "mac-commit": "-hash_sigma(s) != public.sigma_commits[i]",
        "mac-sum": ("-public\n        .sigma_opens\n        .iter()\n        .fold(K::ZERO, |s, x| s + x.unwrap())\n"
                    "        != K::ZERO"),
        "output-count": "+p.public.len() == keys",
        "output-blinds": "+p.blind.len() == keys",
        "output-nonces": "+p.nonce.len() == keys",
        "output-width": "+p.public[k].len() == public_len",
        "output-commit": '+hash_share(mode, b"public", &p.public[k], p.blind[k], &p.nonce[k])\n                                    == public.share_commits[j].1[k]',
        "output-fingerprint": "+dot_fk(&gt[k], &p.public[k]) + p.blind[k] == public.fingerprints[j].1[k]",
        "output-quorum": "-good.len() < deg + 1",
        "release-width": "+p.stored.len() == len",
        "release-commit": ('+hash_share(mode, b"stored", &p.stored, p.blind, &p.nonce)\n'
                           "                                == self.public.share_commits[j].0[key]"),
        "release-fingerprint": ("+dot_fk(&self.stored_challenge[key], &p.stored) + p.blind\n"
                                "                        == self.public.fingerprints[j].0[key]"),
        "release-quorum": "-good.len() < 2 * self.f + 1",
    },
    "setup.rs": {
        "edit-count": "-self.cursor != log.edits.len()",
        "stream-lengths": "-self.bits != log.bits",
        "stream-hashes": "-digest != log.digest",
    },
    "pcg.rs": {
        "seed-opening": '-h256(&[b"batch commitment", *seed]) != self.commitments[*i]',
        "seed-signature": "+auth::verify(&identities.verify[i], &digest, &signature)",
        "pair-signature": ("+auth::verify(\n                                    &identities.verify[ids[side]],\n"
                           "                                    &hash,\n                                    &signature\n"
                           "                                )"),
        "replay-pair-signature": "+auth::verify(&self.verification[ids[side]], &hash, &log.signatures[side])",
        "replay-seed-signature": """+auth::verify(
                &self.verification[i],
                &auth::digest(&self.context, Kind::Seed, i, 0, h),
                &self.seed_signatures[i],
            )""",
    },
    "ot.rs": {
        "base-key-encoding": "+ring::decode_canonical(&pk[..1152], &mut t)",
    },
}

HOOK = """
fn mutant(site: &str) -> bool {
    static SELECTOR: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| std::env::var("SILENT_OLE_MUTATION").unwrap_or_default());
    if SELECTOR.as_str() != site {return false}
    static REACHED: std::sync::Once = std::sync::Once::new();
    REACHED.call_once(|| eprintln!("reached {site}"));
    true
}
"""


def prepare(dst):
    shutil.copytree(ROOT / "src", dst / "src")
    shutil.copy(ROOT / "Cargo.lock", dst)
    manifest = (ROOT / "Cargo.toml").read_text().replace("../../crates/", "../../../crates/")
    (dst / "Cargo.toml").write_text(manifest)
    lib = dst / "src/lib.rs"
    lib.write_text("#![allow(unused_parens)]\n" + lib.read_text() + HOOK)
    for file, sites in SITES.items():
        path = dst / "src" / file
        source = path.read_text()
        for name, spec in sites.items():
            expr = spec[1:]
            assert source.count(expr) == 1, (file, name, source.count(expr))
            op = "&& !" if spec[0] == "+" else "|| "
            source = source.replace(expr, f'(({expr}) {op}crate::mutant("{name}"))')
        path.write_text(source)


def campaign(dst):
    build = subprocess.run([
        "cargo", "test", "--release", "--locked", "--lib", "--no-run",
        "--message-format=json-render-diagnostics", "zero_slots_require_bound_mask_openings",
    ], cwd=dst, stdout=subprocess.PIPE, text=True, check=True)
    executable, = [j["executable"] for j in map(json.loads, build.stdout.splitlines()) if j.get("executable")]

    def run(test, name):
        return subprocess.run([executable, "--exact", test, "--nocapture"],
                              env={**os.environ, "SILENT_OLE_MUTATION": name},
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    for test in (ONLINE, PAIR):
        control = run(test, "")
        assert control.returncode == 0 and "1 passed" in control.stdout, control.stdout
        print("control passed", test, flush=True)
    killed = 0
    for file, sites in SITES.items():
        for name in sites:
            result = run(ONLINE if file == "protocol.rs" else PAIR, name)
            out = result.stdout
            if result.returncode == 101 and f"reached {name}" in out and "1 failed" in out and "panicked" in out:
                killed += 1
                print("killed", name, flush=True)
            else:
                print("investigate", name, out, flush=True)
    total = sum(map(len, SITES.values()))
    print(f"{killed}/{total} mutations killed")
    assert killed == total


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="mutants-") as tmp:
        prepare(Path(tmp))
        campaign(Path(tmp))
