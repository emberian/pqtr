import sys; import os; sys.path.insert(0, os.path.expanduser(os.environ.get("SECEST", "~/tools/security-estimates")))
from MSIS_security import SIS_l2_cost
from model_BKZ import svp_classical
from math import log2
def best(q, w, h, B):
    for b in range(50, 3000, 5):
        if SIS_l2_cost(q, w, h, B, b, svp_classical) < 9999:
            return round(0.292*b,1), b
for name, d, qb, Bz in [("P-R4096", 4096, 61, 2**53.6), ("P-R2048", 2048, 60, 2**52.6)]:
    print(name, "MSIS [1|a|b-beta], h=d, w=3d, 2B_z=2^%.1f:" % log2(2*Bz), best(2.0**qb, 3*d, d, 2*Bz))
