#!/usr/bin/env python3
"""Why the registered columns of construction S cannot be rounded.

If a column is published with its low DP bits dropped, the rounding error delta is public once the key z is
known (delta = u - Abar^T z - small).  Each known key then gives 256 equations
    h = <delta, r> + (small) + y,      y = flooding noise,
on the sender's randomness r, with coefficients of size 2^DP instead of 1.  Least squares over the known keys:
the model below uses independent uniform coefficients (the ring structure is ignored) and reports the error of
the estimate of r against the standard deviation of r (6.34).
Run: python3 column_rounding_lsq.py
"""
import numpy as np, json
rng = np.random.default_rng(3)
n, S0 = 1024, 15.9 / np.sqrt(2 * np.pi)
rows = []
for N, known, DP in [(256, 85, 10), (256, 170, 10), (256, 170, 6), (256, 170, 3), (256, 170, 0)]:
    s1 = S0 * np.sqrt(N * 8) * 512                      # flooding std of section 4.3, rank 4
    r = np.rint(rng.normal(0, S0, n))
    m = known * 256
    half = (1 << DP) // 2
    # two rounded columns (a and c*b) plus the ternary key errors x' + c*y'
    A = rng.integers(-half, half + 1, size=(m, n)) + rng.integers(-half, half + 1, size=(m, n)) \
        + rng.integers(-1, 2, size=(m, n)) + rng.integers(-1, 2, size=(m, n))
    h = A @ r + rng.normal(0, s1, m)
    est = np.linalg.lstsq(A.astype(float), h, rcond=None)[0]
    err = float(np.std(est - r))
    rows.append({"N": N, "known_keys": known, "bits_dropped": DP, "lsq_error_std": round(err, 2),
                 "r_std": round(float(S0), 2), "coefficients_exact": int((np.rint(est) == r).sum())})
    print(json.dumps(rows[-1]), flush=True)
