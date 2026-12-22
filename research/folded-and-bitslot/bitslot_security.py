"""LWE instances behind a bit-slot key, for the lattice estimator.

  outsider   sees ek only: n = m = 768, q = 3329, secret and error centred Binomial(S, 1/2).
  coalition  of a dealers out of N also knows its own dealt bits. A coefficient whose S slots hold j
             honest bits is (known) + centred Binomial(j, 1/2). Coefficients with j = 0 are known:
             a known coefficient of s removes one unknown; a known coefficient of e is an exact
             equation, which removes one more unknown and turns one small unknown into a sample
             whose error has the secret's law. The instance left is LWE with
                 n' = 768 - k_s - k_e unknowns and 768 samples.
             Per-coordinate standard deviations are known to the attacker, who can rescale, so the
             primal attacks see the geometric mean of sqrt(j/4) over the unknown coefficients
             (Dachman-Soled, Ducas, Gong, Rossi, eprint 2020/292). Entered as a discrete Gaussian
             of that standard deviation. A second, pessimistic entry takes every unknown coefficient
             as one unknown bit (uniform on {0, 1}): a lower bracket for the guessing attacks.

Usage: python3 -I bitslot_security.py spec  N  > spec.json     (instances for est.py)
       python3 -I bitslot_security.py table N                  (the residual laws only)"""
import json, math, sys


def slot_law(N, a, S):
    """P[j honest bits among the S slots], slots from S distinct dealers, a of N dealers colluding."""
    return [math.comb(N - a, j) * math.comb(a, S - j) / math.comb(N, S) for j in range(S + 1)]


def residual(N, a, S, dim=768):
    p = slot_law(N, a, S)
    known = p[0]
    rest = 1 - known
    var = sum(pj * j / 4 for j, pj in enumerate(p))
    geo = math.exp(sum(pj * math.log(math.sqrt(j / 4)) for j, pj in enumerate(p) if j) / rest) if rest > 0 else 0.0
    k = dim * known
    return dict(N=N, colluding_dealers=a, S=S, known_fraction=known, known_per_768=k, known_sd=math.sqrt(dim * known * (1 - known)),
                mean_variance=var, one_bit_fraction=p[1] / rest, geo_sigma=geo, n_eff=round(dim - 2 * k), law=p)


def spec(N):
    f = (N - 1) // 3
    out = [dict(tag="reference ML-KEM-512 key", kind="lwe", n=512, q=3329, m=512, Xs=["CBD", 3], Xe=["CBD", 3]),
           dict(tag="reference ML-KEM-1024 key", kind="lwe", n=1024, q=3329, m=1024, Xs=["CBD", 2], Xe=["CBD", 2])]
    for S in (4, 6, 8, 10, 12, 16):
        out.append(dict(tag=f"outsider S={S}", kind="lwe", n=768, q=3329, m=768, Xs=["CBD", S // 2], Xe=["CBD", S // 2]))
    for S in (4, 6, 8, 10, 12, 16, 24):
        for name, a in (("f", f), ("2f", 2 * f)):
            r = residual(N, a, S)
            out.append(dict(tag=f"coalition {name} S={S} geo", kind="lwe", n=r["n_eff"], q=3329, m=768,
                            Xs=["D", round(r["geo_sigma"], 4)], Xe=["D", round(r["geo_sigma"], 4)]))
    for S in (4, 8, 12):
        r = residual(N, 2 * f, S)
        out.append(dict(tag=f"coalition 2f S={S} every unknown one bit", kind="lwe", n=r["n_eff"], q=3329, m=768,
                        Xs=["U", 0, 1], Xe=["U", 0, 1], attacks=["usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual_hybrid", "rough_usvp"]))
    return out


if __name__ == "__main__":
    N = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    if sys.argv[1] == "spec":
        print(json.dumps(spec(N), indent=1))
    else:
        f = (N - 1) // 3
        print(f"N = {N} dealers, f = {f}")
        print("S   coalition  known coeffs (of 1536)   one-bit share of the rest   mean variance   geo-mean sigma   n'")
        for S in (4, 6, 8, 10, 12, 16, 24):
            for name, a in (("f", f), ("2f", 2 * f)):
                r = residual(N, a, S)
                print(f"{S:2d}  {name:2s}         {100 * r['known_fraction']:6.3f}% = {2 * r['known_per_768']:6.1f} +- {2 ** 0.5 * r['known_sd']:4.1f}    "
                      f"{100 * r['one_bit_fraction']:5.1f}%                      {r['mean_variance']:.3f}           {r['geo_sigma']:.3f}            {r['n_eff']}")
