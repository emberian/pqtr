"""The share commitment of Regime A in "When May a Committee Sign?": what its shape hides and binds.

    sage -python commitment.py <checkout of malb/lattice-estimator>

A seat's commitment is (t_0, t_1) = (B_0 r, B_1 r + x) with B_0 of k0 rows, B_1 of l rows and m_r columns. The
script reads the shape from crates/pqtr-sign/src/lattice.rs and prints

  * how many R_q-linear forms of x a commitment gives away (the left kernel of the stacked matrix),
  * the Module-LWE instance its hiding rests on when it gives none, beside that of the verification key,
  * the Module-SIS instance its binding rests on at the norm bound the verifier of a partial signature enforces,
    for the crate's shape, for the earlier one (m_r = 8) and for k0 = 5 and 6 with m_r = k0 + 2 l,
  * the Module-SIS instance of a forged signature, for comparison,

each with the Core-SVP block size the lattice estimator finds (cost model ADPS16: 0.292 beta classical, 0.265 beta
quantum). The widths are those of Section 5 of the paper: residual width sqrt(m_h) / 2 for m_h uncorrupted dealers
at the epoch's signature capacity. The saved output commitment.out is a run on SageMath 10.9.
"""
import re
import subprocess
import sys
from math import log2, sqrt
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:] = [p for p in sys.path if p and Path(p).resolve() != HERE]   # numbers.py here shadows the library's
REPO = HERE.parents[1]
SIGN = (REPO / "crates/pqtr-sign/src/lattice.rs").read_text()


def const(name):
    m = re.search(rf"pub const {name}: \w+ = ([^;]+);", SIGN)
    return m[1].replace("_", "")


D, K, L, K0, Q, KAPPA, VAR_P = (int(const(x)) for x in ("D", "K", "L", "K0", "Q", "KAPPA", "VAR_P_DEAL"))
MR = eval(const("MR"), {"K0": K0, "L": L})
assert "4 * (MR * D) as u64 * (qualified_dealers as u64) * (VAR_P_DEAL + KAPPA as u64)" in SIGN
assert "pub const B_INF: i32 = (1 << 23) - 1;" in SIGN


def bdlop_bound(dealers, m_r=MR):
    """The Euclidean bound verify_partial puts on r_z (bdlop_norm_bound_sq)."""
    return sqrt(4 * m_r * D * dealers * (VAR_P + KAPPA))


def main():
    sys.path.insert(0, sys.argv[1])
    from estimator import LWE, SIS, ND, RC

    def bits(beta):
        return f"beta = {beta}, Core-SVP {0.292 * beta:.1f} classical / {0.265 * beta:.1f} quantum"

    def lwe(rows, sigma):
        """Block sizes of the primal uSVP and the dual hybrid attack on rank-l Module-LWE with `rows` rows."""
        p = LWE.Parameters(n=L * D, q=Q, Xs=ND.DiscreteGaussian(sigma), Xe=ND.DiscreteGaussian(sigma), m=rows * D)
        usvp = int(LWE.primal_usvp(p, red_cost_model=RC.ADPS16, red_shape_model="gsa")["beta"])
        dual = int(LWE.dual_hybrid(p, red_cost_model=RC.ADPS16)["beta"])
        return f"primal uSVP beta = {usvp}, dual hybrid beta = {dual}; the lower: {bits(min(usvp, dual))}"

    def sis(rows, cols, bound):
        p = SIS.Parameters(n=rows * D, q=Q, length_bound=bound, m=cols * D, norm=2)
        return f"norm 2^{log2(bound):.2f}: {bits(int(SIS.lattice(p, red_cost_model=RC.ADPS16)['beta']))}"

    commit = subprocess.run(["git", "-C", sys.argv[1], "rev-parse", "--short", "HEAD"], capture_output=True, text=True)
    print(f"lattice-estimator at commit {commit.stdout.strip() or 'unknown'}")
    print("== shape, read from crates/pqtr-sign/src/lattice.rs")
    print(f"d = {D}, q = {Q:,}, (k, l) = ({K}, {L}), commitment (k0, m_r) = ({K0}, {MR}): "
          f"the stacked matrix has {K0 + L} rows and {MR} columns")
    for m_r in (8, K0 + L, MR):
        print(f"m_r = {m_r:>2}: linear forms of the share left by a commitment = {max(0, K0 + L - m_r)}; "
              f"rank of the Module-LWE instance that hides it = {max(0, m_r - K0 - L)}")
    print(f"m_r = k0 + 2 l = {K0 + 2 * L}: {MR == K0 + 2 * L}")

    assert MR - K0 - L == L
    print(f"== hiding: Module-LWE of rank {L} in normal form, secret and error of width sqrt(m_h) / 2")
    for m_h, where in ((1, "a sparse cohort with one uncorrupted dealer"), (2, "n = 4"), (34, "n = 100")):
        sigma = sqrt(m_h) / 2
        print(f"m_h = {m_h:>2} ({where}), width {sigma:.4f}")
        print(f"    verification key, {K} rows: {lwe(K, sigma)}")
        print(f"    share commitment, {K0 + L} rows: {lwe(K0 + L, sigma)}")

    cases = ((3, "n = 4"), (11, "n = 16"), (67, "n = 100"), (674, "largest sparse cut at n = 100,000"),
             (1333, "n = 2,000"))
    print("== binding: a kernel vector of B_0 of Euclidean norm at most twice the bound on r_z")
    print(f"infinity norm of a difference of two accepted r_z: at most 2 (2^23 - 1) = {2 * (2**23 - 1):,} < q / 2: "
          f"{2 * (2**23 - 1) < Q / 2}")
    for dealers, where in cases:
        print(f"{dealers:>5} dealers ({where}), q = 2^{log2(Q):.2f}")
        for k0, m_r in dict.fromkeys(((K0, 8), (K0, MR), (5, 5 + 2 * L), (6, 6 + 2 * L))):
            mark = "   <- the crate" if (k0, m_r) == (K0, MR) else ""
            print(f"    B_0 {k0} x {m_r:>2}: {sis(k0, m_r, 2 * bdlop_bound(dealers, m_r))}{mark}")

    print("== for comparison, the forgery relation [A | I | -b] at twice the signature's norm bound")
    assert "4 * ((K + L) * D) as u64 * (qualified_dealers as u64) * (VAR_P_DEAL + KAPPA as u64)" in SIGN
    for dealers, where in cases:
        bound = 2 * sqrt(4 * (K + L) * D * dealers * (VAR_P + KAPPA))
        print(f"{dealers:>5} dealers ({where}): {sis(K, K + L + 1, bound)}")

    print("== sizes")
    dense = 2 + 4 + 4 + 32 + L * D * 28 // 8 + MR * D * 3
    print(f"dense partial signature: 42 + {L * D * 28 // 8:,} + {MR * D * 3:,} = {dense:,} bytes "
          f"({dense - (MR - 8) * D * 3:,} at m_r = 8)")


if __name__ == "__main__":
    main()
