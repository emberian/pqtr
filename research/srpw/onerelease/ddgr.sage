# The residual problem after one release, in the leaky-LWE framework of Dachman-Soled, Ducas, Gong and
# Rossi (eprint 2020/292; github.com/lducas/leaky-LWE-Estimator, commit 0a9caf8), diagonal prediction mode.
#
#   sage onerelease/ddgr.sage <leaky-LWE-Estimator/framework> onerelease/out/ddgr_spec.json <out.jsonl>
#
# Each instance is b = A^T y + y' with n secret and m = n error coordinates, ternary prior (variance 2/3),
# as the DBDD lattice of (y', y, 1) with volume q^m. The hints of one release (model.py derives them):
#   - a known coordinate of y or of y' is a perfect hint along that coordinate (dimension minus one);
#     a known coordinate of y' is what makes its row an exact equation;
#   - a coordinate whose posterior is narrower than the prior is an a-posteriori approximate hint along
#     that coordinate with the posterior variance;
#   - then q-vectors are integrated in the order of the largest remaining variance, as the framework's
#     applications do, which is how this model drops the widest coordinates (the primal attack's choice of
#     samples, here made coordinate by coordinate).
# The framework's loads are relative ("../framework/..."), so it is loaded from a fresh temporary
# directory beside a link to the given framework path; nothing runs from inside the checkout.
import json, os, sys, tempfile, time

FW, SPEC, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
here = os.getcwd()
tmp = tempfile.mkdtemp()
os.symlink(os.path.abspath(FW), os.path.join(tmp, "framework"))
os.mkdir(os.path.join(tmp, "run"))
os.chdir(os.path.join(tmp, "run"))
load("../framework/DBDD_predict_diag.sage")
os.chdir(here)

def canon(d, i):
    v = [0] * d
    v[i] = 1
    return vec(v)

out = open(OUT, "a")
for inst in json.load(open(SPEC)):
    t0 = time.time()
    n, m, q = inst["n"], inst["m"], inst["q"]
    d = m + n
    S = diagonal_matrix([RR(2 / 3)] * d + [0])
    mu = vec([0] * d + [1])
    dbdd = DBDD_predict_diag(None, S, mu, u=None, verbosity=0, Bvol=m * log(q))
    beta0, _ = dbdd.estimate_attack(silent=True)
    # coordinates 0..m-1 are y' (errors), m..m+n-1 are y (secret); the same class counts for both
    for base, size in ((0, m), (m, n)):
        i = base
        for _ in range(inst["known"]):
            dbdd.integrate_perfect_hint(canon(d, i), 0, estimate=False)
            i += 1
        for var, count in inst["classes"]:
            for _ in range(count):
                if abs(var - 2 / 3) > 1e-9 and i < base + size:
                    dbdd.integrate_approx_hint(canon(d, i), 0, RR(var), aposteriori=True, estimate=False)
                i += 1
    beta_hints, _ = dbdd.estimate_attack(silent=True)
    dbdd.integrate_q_vectors(q, indices=range(d), report_every=10**9)
    beta, delta = dbdd.estimate_attack(silent=True)
    rec = dict(tag=inst["tag"], dim_left=int(dbdd.dim()), beta_no_hints=float(beta0), beta_hints=float(beta_hints),
               beta=float(beta), core_svp=float(round(0.292r * float(beta), 1)), seconds=float(round(time.time() - t0, 1r)))
    out.write(json.dumps(rec) + "\n")
    out.flush()
    print(json.dumps(rec), flush=True)
