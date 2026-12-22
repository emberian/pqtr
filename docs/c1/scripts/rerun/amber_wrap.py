"""Run amber_sec.py unmodified, but log every per-attack result of LWE.estimate to stderr."""
import sys, runpy, time
sys.path.insert(0, "estimator")
import sage.all
import estimator
from sage.all import log
print("sage.all:", sage.all.__file__, "estimator:", estimator.__file__, file=sys.stderr, flush=True)
_orig = estimator.LWE.estimate
class _Wrap:
    rough = _orig.rough
    def __call__(self, params, *a, **kw):
        t = time.time()
        res = _orig(params, *a, **kw)
        print(f"## instance {params}", file=sys.stderr)
        for k, v in res.items():
            extra = {x: v[x] for x in ("beta", "d", "zeta", "eta") if x in v}
            print(f"##   {k:14s} rop=2^{float(log(v['rop'], 2)):.2f}  {extra}", file=sys.stderr)
        print(f"##   (took {time.time()-t:.0f}s)", file=sys.stderr, flush=True)
        return res
estimator.LWE.estimate = _Wrap()
runpy.run_path("amber_sec.py", run_name="__main__")
