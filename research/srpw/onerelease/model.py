"""The residual problem after one release, for a mask of any distribution, and its instance lists.

A member's pair is a = A^T x + x', b = A^T y + y' over rank K (n = 256 K integer coordinates). y and y' are
uniform ternary (as built); the masks x and x' are drawn from a distribution P on [-B, B] (as built: uniform
ternary, B = 1). One release z = x + c*y, with c = +-X^s, and the public z' = u - A^T z = x' + c*y' tell
the adversary, for every coefficient of y (and, through z', of y'), the posterior

    Pr[y_j = v | z_h] proportional to Pr[y_j = v] * P(z_h - s_h v),     v in {-1, 0, 1},

independently across coefficients (c is a signed permutation of coefficients). A coefficient whose
posterior has one point is known; for y' that makes the sample row an exact equation mod q.

What is left is: n_u = n (1 - p0) unknown coordinates of y, as many noisy rows of b, and n p0 exact rows,
where p0 = Pr[posterior is a point]. Each unknown coordinate (of y or of y') has the variance of its
posterior. Three ways to state that as instances, every one of them an attack the adversary can run:

  elim-T   Use the exact rows to eliminate n p0 coordinates of y. LWE with n' = n (1 - 2 p0) secret
           coordinates and m = n samples (the noisy rows and the eliminated coordinates, whose shortness is
           an error term). Every coordinate given the *prior* law (ternary, sd 0.816): this ignores the
           posterior narrowing, so it over-states the attack's cost. An upper bound on the attack.
  elim-G   The same lattice with every coordinate at the geometric mean of the posterior standard
           deviations. For primal uSVP this is exact: rescaling each coordinate by its own known posterior
           sd gives an isotropic target in a lattice of unchanged volume.
  narrow   (Only when some posteriors are two-point.) Keep only coordinates whose posterior is a uniform
           two-point law: the attacker chooses which n' coordinates are the free ones and which rows it
           keeps, so it can make every kept coordinate binary. LWE with n' secret coordinates and at most
           (number of two-point coordinates) - n' samples, secret and error binary.

The DDGR (leaky-LWE) form is the instance itself, with no reduction: the lattice of (e, s, 1) for
b = A^T y + y', one perfect hint per known coordinate (of y or of y'), one a-posteriori approximate hint per
coordinate whose posterior is narrower than the prior, and q-vectors integrated in the order of the largest
remaining variance (the framework's way of dropping the widest coordinates).

  python3 -I onerelease/model.py           writes out/est_spec.json and out/ddgr_spec.json
"""
import json
import math
from fractions import Fraction
from pathlib import Path

here = Path(__file__).resolve().parent
D = 256
MODULI = {24: 16760833, 25: 33550337, 26: 67104769}
TERNARY = {-1: Fraction(1, 3), 0: Fraction(1, 3), 1: Fraction(1, 3)}


def sum_of_ternaries(k):
    law = {0: Fraction(1)}
    for _ in range(k):
        new = {}
        for v, p in law.items():
            for t in (-1, 0, 1):
                new[v + t] = new.get(v + t, 0) + p / 3
        law = new
    return law


def uniform(b):
    return {v: Fraction(1, 2 * b + 1) for v in range(-b, b + 1)}


def discrete_gaussian(sigma, b):
    """Discrete Gaussian of parameter sigma (sd before truncation) cut to [-b, b] and renormalised.
    Rational weights to 1e-12 so that the posterior arithmetic stays exact enough."""
    w = {v: math.exp(-v * v / (2 * sigma * sigma)) for v in range(-b, b + 1)}
    s = sum(w.values())
    return {v: Fraction(round(1e12 * p / s), 10 ** 12) for v, p in w.items()}


def mean_var(law):
    tot = sum(law.values())
    mu = sum(v * p for v, p in law.items()) / tot
    return float(mu), float(sum((v - mu) ** 2 * p for v, p in law.items()) / tot)


def posterior_classes(mask, secret=TERNARY):
    """For z = x + y (sign irrelevant by symmetry), x ~ mask, y ~ secret: a list of (Pr[z], posterior of y)."""
    zs = {}
    for xv, px in mask.items():
        for yv, py in secret.items():
            zs.setdefault(xv + yv, {})
            zs[xv + yv][yv] = zs[xv + yv].get(yv, 0) + px * py
    out = []
    for zv, post in sorted(zs.items()):
        pz = sum(post.values())
        out.append((pz, {y: p / pz for y, p in post.items() if p > 0}))
    return out


def leak(mask, secret=TERNARY):
    """p0 (known), the classes of unknown coordinates as (weight among all coordinates, variance), the
    mean posterior entropy and the mean log variance over the unknown coordinates."""
    p0 = Fraction(0)
    classes = {}
    ent = 0.0
    for pz, post in posterior_classes(mask, secret):
        if len(post) == 1:
            p0 += pz
            continue
        _, var = mean_var(post)
        key = round(var, 12)
        classes[key] = classes.get(key, 0) + float(pz)
        ent += float(pz) * -sum(float(p) * math.log2(float(p)) for p in post.values())
    unknown = 1 - float(p0)
    two_point = sum(w for v, w in classes.items() if abs(v - 0.25) < 1e-9)
    logsd = sum(w * 0.5 * math.log(v) for v, w in classes.items()) / unknown
    return dict(p0=float(p0), classes=sorted(classes.items()), two_point=two_point,
                entropy=ent / unknown, sd_geo=math.exp(logsd),
                sd_arith=math.sqrt(sum(w * v for v, w in classes.items()) / unknown))


MASKS = {
    "ternary (as built)": sum_of_ternaries(1),
    "sum of 2 ternaries": sum_of_ternaries(2),
    "sum of 3 ternaries": sum_of_ternaries(3),
    "sum of 4 ternaries": sum_of_ternaries(4),
    "sum of 6 ternaries": sum_of_ternaries(6),
    "uniform [-2,2]": uniform(2),
    "uniform [-3,3]": uniform(3),
    "DG sigma 1.0 cut at 3": discrete_gaussian(1.0, 3),
    "DG sigma 1.2 cut at 3": discrete_gaussian(1.2, 3),
    "DG sigma 1.0 cut at 4": discrete_gaussian(1.0, 4),
    "DG sigma 1.2 cut at 4": discrete_gaussian(1.2, 4),
    "DG sigma 1.5 cut at 5": discrete_gaussian(1.5, 5),
}


def instances(name, mask, k, bits, attacks):
    n = k * D
    q = MODULI[bits]
    lk = leak(mask)
    p0 = lk["p0"]
    known = round(n * p0)
    nprime = n - 2 * known
    tag = f"rank {k} q=2^{bits} | {name}"
    out = []
    if known == 0 and name != "none":
        return out
    out.append(dict(tag=tag + " | elim-T", kind="lwe", n=nprime, q=q, m=n, Xs=["T"], Xe=["T"], attacks=attacks))
    out.append(dict(tag=tag + " | elim-G", kind="lwe", n=nprime, q=q, m=n, Xs=["D", lk["sd_geo"]],
                    Xe=["D", lk["sd_geo"]], attacks=attacks))
    narrow = round(2 * n * lk["two_point"])
    if narrow - nprime >= 50:
        out.append(dict(tag=tag + " | narrow", kind="lwe", n=nprime, q=q, m=narrow - nprime, Xs=["U", 0, 1],
                        Xe=["U", 0, 1], attacks=attacks))
    return out


def ddgr(name, mask, k, bits):
    n = k * D
    lk = leak(mask)
    # deterministic expected counts per class, the same for y (secret) and y' (error)
    counts = [(v, round(n * w)) for v, w in lk["classes"]]
    return dict(tag=f"rank {k} q=2^{bits} | {name}", n=n, m=n, q=MODULI[bits], known=round(n * lk["p0"]),
                classes=[[v, c] for v, c in counts])


ATTACKS = ["usvp", "bdd", "dual", "dual_hybrid", "bdd_hybrid", "bdd_mitm_hybrid", "rough_usvp", "rough_dual_hybrid"]


def main():
    print("| mask | sd | |z| bound | coefficients known (p0) | two-point posteriors | posterior sd, geometric / arithmetic | entropy left, bits per unknown coefficient |")
    print("|---|---|---|---|---|---|---|")
    for name, mask in MASKS.items():
        lk = leak(mask)
        _, var = mean_var(mask)
        print("| %s | %.3f | %d | %.3f %% | %.1f %% | %.3f / %.3f | %.3f |" % (
            name, math.sqrt(var), max(mask) + 1, 100 * lk["p0"], 100 * lk["two_point"], lk["sd_geo"], lk["sd_arith"],
            lk["entropy"]))
    est, dd = [], []
    for k in (4, 5):
        for bits in (24, 25, 26):
            q = MODULI[bits]
            est.append(dict(tag=f"rank {k} q=2^{bits} | before any release", kind="lwe", n=k * D, q=q, m=k * D,
                            Xs=["T"], Xe=["T"], attacks=ATTACKS))
            est += instances("ternary (as built)", MASKS["ternary (as built)"], k, bits, ATTACKS)
            dd.append(dict(tag=f"rank {k} q=2^{bits} | before any release", n=k * D, m=k * D, q=q, known=0,
                           classes=[[2 / 3, k * D]]))
            dd.append(ddgr("ternary (as built)", MASKS["ternary (as built)"], k, bits))
    (here / "out").mkdir(exist_ok=True)
    json.dump(est, open(here / "out" / "est_spec.json", "w"), indent=1)
    json.dump(dd, open(here / "out" / "ddgr_spec.json", "w"), indent=1)
    print(f"\n{len(est)} estimator instances, {len(dd)} DDGR instances")


if __name__ == "__main__":
    main()
