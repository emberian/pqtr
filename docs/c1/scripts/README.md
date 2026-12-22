# C1 v1 parameter scripts, recovered, and their rerun on real SageMath

2026-12-21. Results table: [`ESTIMATES.md`](ESTIMATES.md).

## What is here

| File | What it is |
|---|---|
| `c1_params.py` | The script behind every "[RAN c1_params.py]" figure in `docs/c1/parameters.md` and `docs/reports/carbon-c1.md`. Byte-identical copy (sha256 `759e67f6…3cc37`). |
| `amber_sec.py` | The 2026/021 companion script (`github.com/amber-tkem/pkc-2026-parameter-sets`, commit `7b3f319`, MIT, licence in `amber_sec.LICENSE`). Byte-identical to upstream (sha256 `5b12723c…111e5`). |
| `carbon_fake_sage_all.py.txt` | The stand-in for `sage.all` that both scripts were originally run against. Kept as evidence, with a `.txt` suffix so nothing can import it. |
| `rerun/` | What was used for the rerun: `est.py` (generic runner), `amber_wrap.py` and `c1_wrap.py` (run the two scripts unmodified and log each attack), `ntru_check.py`, `launch.sh`, `summarize.py`, the instance lists (`specs/`), the raw outputs (`out/`), and the three scripts that build `ESTIMATES.md` from `out/` (`gen_tables.py`, `amber_table.py`, `build_report.py`; run `python3 build_report.py ../ESTIMATES.md` inside `rerun/`). |

## Where the two scripts came from

Neither script was in the repository. They were in the scratch directory of the Gemini Carbon session that wrote C1 v1:

    ~/.gemini/antigravity-cli/brain/d71ab832-0b35-4bea-8f45-0539bc2e3cc4/scratch/
        c1_params.py
        pkc-2026-parameter-sets/amber_sec.py      (git clone; clean, except that the empty `estimator` submodule directory was removed)
        lattice-estimator/                        (git clone of malb/lattice-estimator at 6876cd0, clean)
        venv/                                     (uv venv, Python 3.12: numpy, scipy, mpmath, sympy, estimator installed editable)
        venv/lib/python3.12/site-packages/sage/__init__.py   (one line: `from . import all`)
        venv/lib/python3.12/site-packages/sage/all.py        (592 lines, the stand-in)

## They were run against a fake Sage

There was no SageMath on the machine on 2026-12-21. The session wrote its own `sage/all.py` (docstring: "Minimal exact mpmath/scipy/fractions shim for sage.all used by malb/lattice-estimator") and ran the estimator on top of it. Neither `parameters.md` nor `carbon-c1.md` says so; both say "`malb/lattice-estimator`-verified".

What the stand-in implements:
- `RR`, `RealField(prec)`, `RDF`: a `float` subclass for 53-bit precision and an `mpmath` wrapper above that;
- `ZZ` as `int`, `QQ` as `fractions.Fraction`, `oo` as `float("inf")`;
- `sqrt`, `exp`, `log`, `ceil`, `floor`, `round`, `binomial`, `erf`, `tanh`, `coth`, `zeta`, `prod`;
- `find_root` through `scipy.optimize.brentq`;
- `RealDistribution` for the chi-squared and beta distributions only, through `scipy.stats`;
- `PowerSeriesRing` as a truncated list of coefficients;
- `cached_function` as `functools.lru_cache`; `line` does nothing.

How the two scripts were actually invoked (read from the session's own transcript, `~/.gemini/antigravity-cli/conversations/d71ab832-….db`, steps 77–254):
- **`amber_sec.py` was never run as published.** The unmodified script fails on the stand-in. The "reproduces Table 1 Rows 1 and 2 identically" result came from importing `amber_sec.TPKE` and replacing `amber_sec.Estimate` (the full `LWE.estimate`) with four attacks, `primal_usvp`, `primal_bdd`, `dual`, `dual_hybrid`, each wrapped in `try … except Exception: pass`. Only rows 1 and 2 were evaluated, in 4.10 s (steps 195–200).
- **`c1_params.py`** uses the same four attacks with the same `except Exception: pass`, plus `SIS.lattice` (step 203 and later).
- **The NTRU check** in `parameters.md` §2.3 was a one-off command (steps 242–254). On the stand-in, `NTRU.primal_dsd` (the dense-sublattice attack, which is the overstretched-NTRU test) raised `OverflowError: (34, 'Result too large')`; `primal_usvp` returned infinity and `primal_bdd` 2^512.4.

## What the rerun on real SageMath gives

Setup: SageMath 10.9 (`sage -python`, Python 3.14.3), `malb/lattice-estimator` at `6876cd0` (2026-12-17, the commit the session used) and, for `amber_sec.py`, also at `d2bf9ca` (the commit pinned by the 2026/021 repository).

1. **`c1_params.py`: the output is identical.** Standard output of the unmodified script under real Sage is byte-for-byte the output under the stand-in, and all 52 per-attack values agree to two decimals. Every security figure in `parameters.md` §3 stands as an output of the estimator. The run is `rerun/out/c1v1.real.stdout` against `rerun/out/c1v1.fake.stdout`.
2. **`amber_sec.py`, unmodified, on real Sage reproduces Table 1 of 2026/021**, at both estimator commits. See `ESTIMATES.md` §1 for the per-attack values.
3. **`amber_sec.py`, unmodified, on the stand-in crashes.** `coded_bkw` returns no result, `primal_hybrid` with meet-in-the-middle returns NaN, and the script stops with `ValueError: math domain error` at the first parameter set (`rerun/out/amber.fake.stderr`). So the stand-in is not a faithful Sage; it was faithful on the four code paths that were kept.
4. **The four-attack subset did not hide a cheaper attack.** The full `LWE.estimate` attack set on real Sage gives the same minimum for every C1 v1 instance (`ESTIMATES.md` §2).
5. **NTRU.** On real Sage `primal_usvp` and `primal_dsd` both return infinity for the Falcon-type secrets of all four v1 presets, v2 P-R4096, the 2026/021 κ = 128 ring and two L22 profiles (no solution with block size up to the estimator's cap of 1754). So the "not overstretched" conclusion holds, now tested with the attack that actually targets overstretched NTRU.

What the rerun does not change: the v1 figures are gate counts in the MATZOV model. In Core-SVP the same instances are 28 bits lower (`ESTIMATES.md` §2), as `docs/c1/v2/params.md` and the L20 audit already said.

## Reproducing

    git clone https://github.com/malb/lattice-estimator && export LATTICE_ESTIMATOR=$PWD/lattice-estimator
    cd docs/c1/scripts
    (mkdir -p /tmp/c1 && cd /tmp/c1 && cp "$OLDPWD/c1_params.py" . && sage -python "$OLDPWD/rerun/c1_wrap.py")      # about 25 minutes
    sage -python rerun/est.py rerun/specs/v2_ek.json out.jsonl                                                       # one instance list
    python3 rerun/summarize.py out.jsonl

`amber_wrap.py` expects `amber_sec.py` and a directory or link named `estimator` (the estimator checkout) in the current directory, as the upstream script does. On the heavily loaded machine used for the rerun, a full `LWE.estimate` on one n = 2048 instance took 4 to 10 minutes, and 15 to 20 at n = 4096.
