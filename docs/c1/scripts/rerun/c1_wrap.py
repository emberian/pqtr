"""Run c1_params.py unmodified against the real estimator; log every attack result (and every swallowed exception) to stderr."""
import sys, runpy, time, traceback
import os
sys.path.insert(0, os.environ["LATTICE_ESTIMATOR"])  # path of a malb/lattice-estimator checkout
import sage.all
import estimator
from sage.all import log
print("sage.all:", sage.all.__file__, "estimator:", estimator.__file__, file=sys.stderr, flush=True)
def wrap(mod, name):
    orig = getattr(mod, name)
    def f(params, *a, **kw):
        t = time.time()
        try:
            r = orig(params, *a, **kw)
        except Exception as e:
            print(f"## {name:12s} EXCEPTION {type(e).__name__}: {e} :: {params}", file=sys.stderr, flush=True)
            raise
        extra = {x: r[x] for x in ("beta", "d", "zeta", "eta") if x in r}
        print(f"## {name:12s} rop=2^{float(log(r['rop'], 2)):.2f} {extra} ({time.time()-t:.0f}s) :: {params}", file=sys.stderr, flush=True)
        return r
    setattr(mod, name, f)
for n in ("primal_usvp", "primal_bdd", "dual", "dual_hybrid"):
    wrap(estimator.LWE, n)
wrap(estimator.SIS, "lattice")
runpy.run_path("c1_params.py", run_name="__main__")
