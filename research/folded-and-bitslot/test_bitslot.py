"""Tests of bitslot.py. Usage: python3 -I test_bitslot.py [quick]

  proof      honest dealers are accepted; every cheating dealer below is rejected
  soundness  over the base field (kappa = 1) the exact acceptance probability of the best cheat we know
             is counted over all challenges and compared with the bound
  hiding     the opened answers of an honest dealer are uniform (kappa = 1, chi-square)
  keygen     n = 10 and n = 100: shares give the plain key, the key is valid, OpenSSL encapsulates to
             ek and the released key decapsulates
  degree     dealt at degree 2f - c, f wrong release shares, key recovered by release_decode"""
import hashlib, os, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from gf import Q, mm, inv, lagrange_at, centered
import mlkem, bitslot as bs


def cheat_tests(P, seed=5):
    rng = np.random.default_rng(seed)
    honest = set(range(P.f, P.n))                      # receivers 0 .. f-1 collude with the dealer
    out = {}
    r0 = bs.run_dealer(P, 0, rng, honest=honest)
    out["honest dealer"] = r0["accepted"]
    for name, val in (("a bit replaced by 2", 2), ("by q-1", Q - 1), ("by (q+1)/2", (Q + 1) // 2), ("by a random value", 1234)):
        vals = rng.integers(0, 2, P.B)
        vals[int(rng.integers(0, P.B))] = val
        r = bs.run_dealer(P, 1, rng, values=vals, honest=honest)
        out[f"non-bit ({name}), proof computed as an honest dealer would"] = (r["accepted"], "identity fails" if not r["identity_ok"] else "identity holds")

    # the dealer repairs the identity after seeing r: it changes the constant term of the posted
    # quotient answer and keeps agreement with deg receivers (as many honest ones as it can)
    def repair(stage, d, data):
        if stage == "aggregate":
            return data[-1]
        if stage != "answers":
            return data[-1] if stage == "round2" else data
        r, lam, mu, U, Vh = data
        k = P.kappa
        a = U[0]
        rho = repair.rho
        want = np.stack([bs.emul(rho[g], bs.emul(a, (a - bs.efrom(1, k)) % Q)).sum(axis=0) % Q for g in range(P.G)])
        want = bs.emul(bs.einv(bs.z_at(P, r)), want)
        delta = (want - Vh[0]) % Q                                             # G x kappa
        keep = sorted(honest)[:P.deg]                                          # receivers that must still agree
        z = np.array([1], dtype=np.int64)                                      # prod (x - x_v) / prod (0 - x_v)
        for v in keep:
            z = (np.concatenate([[0], z]) - int(P.xs[v]) * np.concatenate([z, [0]])) % Q
        z = z * inv(z[0]) % Q
        return U, (Vh + z[:, None, None] * delta[None, :, :]) % Q

    def grab(stage, d, data):
        if stage == "round2":
            repair.rho = data[0]
        return repair(stage, d, data)
    vals = rng.integers(0, 2, P.B)
    vals[3] = 7
    r = bs.run_dealer(P, 2, rng, values=vals, tamper=grab, honest=honest)
    out["non-bit, posted answer repaired to satisfy the identity, agreeing with 2f honest receivers"] = (
        r["accepted"], f"identity holds, {len(r['complaints'])} honest complaint(s), {len(r['upheld'])} upheld")

    # the dealer posts answers that satisfy the identity (it changes c), then, knowing beta, a polynomial
    # with the matching constant term that agrees with 2f honest receivers
    def late(stage, d, data):
        if stage == "round2":
            late.rho = data[0]
            return data[1]
        if stage == "answers":
            r, lam, mu, U, Vh = data
            k = P.kappa
            a = U[0]
            want = np.stack([bs.emul(late.rho[g], bs.emul(a, (a - bs.efrom(1, k)) % Q)).sum(axis=0) % Q for g in range(P.G)])
            late.delta = (bs.emul(bs.einv(bs.z_at(P, r)), want) - Vh[0]) % Q
            Vh = Vh.copy()
            Vh[0] = (Vh[0] + late.delta) % Q                  # only the posted value changes
            late.true_Vh0 = (Vh[0] - late.delta) % Q
            return U, Vh
        if stage == "aggregate":
            beta, a, c, Ubar = data
            keep = sorted(honest)[:P.deg]
            z = np.array([1], dtype=np.int64)
            for v in keep:
                z = (np.concatenate([[0], z]) - int(P.xs[v]) * np.concatenate([z, [0]])) % Q
            z = z * inv(z[0]) % Q
            # Ubar was computed from the changed Vh[0]: its constant term already matches the posted c;
            # the other coefficients are the true ones, so it is off the receivers' points. Move it back
            # onto 2f honest points.
            shift = bs.emul(beta[P.L:], late.delta).sum(axis=0) % Q
            true = Ubar.copy()
            true[0] = (true[0] - shift) % Q
            return (true + z[:, None] * shift[None, :]) % Q
        return data
    vals = rng.integers(0, 2, P.B)
    vals[5] = 3
    r = bs.run_dealer(P, 4, rng, values=vals, tamper=late, honest=honest)
    out["non-bit, false c posted, combined polynomial fitted to 2f honest receivers after beta"] = (
        r["accepted"], f"public checks {'hold' if r['identity_ok'] else 'fail'}, {len(r['complaints'])} honest complaint(s), {len(r['upheld'])} upheld")

    # shares off the polynomial for one honest receiver
    def off(stage, d, data):
        if stage == "round1":
            b, z = data
            b = b.copy()
            b[P.n - 1, 0] = (b[P.n - 1, 0] + 1) % Q
            return b, z
        return data[-1] if stage in ("round2", "aggregate") else data[-2:]
    r = bs.run_dealer(P, 3, rng, tamper=off, honest=honest)
    out["bits are bits, one honest receiver's share is off the polynomial"] = (r["accepted"], f"complaints {r['complaints']}, upheld {r['upheld']}")

    # a false complaint: the complainer's opening does not match the commitment
    d = r0["dealer"]
    bit_sh, z_sh = d.shares_round1()
    forged = bit_sh.copy()
    forged[0, 0] = (forged[0, 0] + 1) % Q
    com1 = d.commitments(bit_sh, z_sh)
    out["false complaint against an honest dealer (opening does not match the commitment) is upheld"] = bs.resolve_complaint(
        P, d, 0, (com1, com1), None, None, None, None, forged, z_sh, None)
    return out


def exact_acceptance(L, M, two_round, forced):
    """kappa = 1: count the challenges r that accept a dealing with one non-bit.
    forced: the dealer picks the quotient so that the identity holds at M + 1 chosen challenges."""
    P = bs.Params(7, L=L, M=M, kappa=1, two_round=two_round)
    rng = np.random.default_rng(L * 1000 + M)
    vals = rng.integers(0, 2, P.B)
    vals[1] = 2
    d = bs.Dealer(P, 0, rng, values=vals)
    rho = bs.weights(P, b"x")
    d.quotient(rho)
    k = 1
    rows = np.zeros((P.L, P.M + 1), dtype=np.int64)
    rows[:, 0] = d.z[:, 0]
    rows[:, 1:] = d.bits.reshape(P.L, P.M)

    def p_at(t):                                   # G values of sum_l rho f_l (f_l - 1) at base point t
        fl = mm(rows, lagrange_at(np.arange(P.M + 1), t)[:, None])[:, 0]
        g = fl * (fl - 1) % Q
        return np.array([int((rho[gi][:, 0] * g).sum() % Q) for gi in range(P.G)])

    def zat(t):
        z = 1
        for j in range(1, P.M + 1):
            z = z * (t - j) % Q
        return z
    h = d.h.copy()
    if forced:
        T = list(range(2 * P.M + 1, 3 * P.M + 2))
        hv = np.stack([p_at(t) * inv(zat(t)) % Q for t in T])                  # (M+1) x G
        for i, node in enumerate(P.hnodes):
            h[:, i, 0] = mm(lagrange_at(np.array(T), node)[None, :], hv)[0]
    acc = 0
    tot = 0
    for r in range(2 * P.M + 1, Q):
        mu = lagrange_at(np.array(P.hnodes), r)
        c = mm(h[:, :, 0], mu[:, None])[:, 0]
        tot += 1
        acc += bool(np.array_equal(p_at(r), zat(r) * c % Q))
    return acc, tot, 2 * P.M / (Q - 2 * P.M - 1)


def hiding_test(trials=30000):
    P = bs.Params(7, L=1, M=4, kappa=1, two_round=False)
    bits = np.array([1, 0, 1, 1])
    r, lam, mu = bs.challenge(P, b"fixed")
    rng = np.random.default_rng(3)
    counts = np.zeros(Q, dtype=np.int64)
    consistent = True
    first = None
    zr = bs.z_at(P, r)
    for _ in range(trials):
        d = bs.Dealer(P, 0, rng, values=bits)
        d.quotient(bs.weights(P, b""))
        U, Vh = d.answers(lam, mu)
        a, c = int(U[0, 0, 0]), int(Vh[0, 0, 0])
        counts[a] += 1
        consistent &= (a * (a - 1) - int(zr[0]) * c) % Q == 0
        if first is None:
            first = []
        if len(first) < 4000:                      # the posted polynomial at a point no receiver holds
            beta = np.array([[5], [7]], dtype=np.int64)
            first.append(int(mm(np.array([[pow(50, j, Q) for j in range(P.deg + 1)]]), bs.aggregate(beta, U, Vh))[0, 0]))
    exp = trials / Q
    chi2 = float(((counts - exp) ** 2 / exp).sum())
    spread = len(set(first)) / len(first)          # distinct values among 4000 draws: 0.57 for uniform on 3329
    return chi2, Q - 1, consistent, spread


def openssl_roundtrip(ek, dk, rounds=3):
    try:
        subprocess.run(["openssl", "list", "-kem-algorithms"], check=True, capture_output=True)
    except Exception:
        return "SKIP: no openssl"
    with tempfile.TemporaryDirectory() as t:
        pub, ct, ss = (os.path.join(t, x) for x in ("pub.der", "ct", "ss"))
        open(pub, "wb").write(mlkem.SPKI_PREFIX + ek)
        for _ in range(rounds):
            subprocess.run(["openssl", "pkeyutl", "-encap", "-inkey", pub, "-keyform", "DER", "-pubin", "-out", ct, "-secret", ss],
                           check=True, capture_output=True)
            if mlkem.decaps(dk, open(ct, "rb").read()) != open(ss, "rb").read():
                return "FAIL"
    return f"{rounds} OpenSSL encapsulations to ek decapsulated with the released key"


def keygen_test(n, S, L, M, kappa=4, two_round=True, deg=None, cheaters=None, seed=1):
    P = bs.Params(n, S=S, L=L, M=M, kappa=kappa, two_round=two_round, deg=deg)
    t = time.time()
    out = bs.keygen(P, seed=seed, cheaters=cheaters)
    dt = time.time() - t
    who = list(range(n - P.deg - 1, n))                                   # the last deg + 1 validators
    s_hat, dk = bs.release(P, out["ek"], out["s_hat_shares"], who)
    s = [[int(x) for x in s_hat[256 * i:256 * (i + 1)]] for i in range(3)]
    sc, ec = mlkem.key_residual(out["ek"], s)
    got = np.array([x for p in sc + ec for x in p])
    plain = centered(out["plain"])
    res = dict(n=n, f=P.f, degree=P.deg, S=S, L=L, M=M, kappa=kappa, two_round=two_round, seconds=round(dt, 2),
               qualified=len(out["qualified"]), bits_per_dealer=P.B, bits_used_per_dealer=P.bits_needed(len(out["qualified"])),
               proof_elements_of_K=P.proof_elements(), soundness_bits=round(P.soundness_bits(), 1),
               shares_give_plain_key=bool(np.array_equal(got, plain)),
               max_abs_coefficient=int(np.abs(plain).max()), key_valid=mlkem.key_valid(out["ek"], s, bound=S // 2),
               openssl=openssl_roundtrip(out["ek"], dk))
    return res, P, out


def main():
    quick = len(sys.argv) > 1 and sys.argv[1] == "quick"
    print("== proof: n = 10, f = 3, degree 6, L = 4, M = 6, K = GF(3329^4), two rounds")
    for k, v in cheat_tests(bs.Params(10, L=4, M=6, kappa=4, two_round=True)).items():
        print(f"   {k}: accepted = {v}")
    print("== proof: same, one round (one quotient per row)")
    for k, v in cheat_tests(bs.Params(10, L=4, M=6, kappa=4, two_round=False)).items():
        print(f"   {k}: accepted = {v}")
    print("== soundness over GF(3329) itself (kappa = 1), exact count over all challenges, one non-bit")
    for L, M, tr in ((1, 8, False), (1, 32, False), (4, 16, True), (2, 64, True)):
        for forced in (False, True):
            acc, tot, bound = exact_acceptance(L, M, tr, forced)
            print(f"   L={L} M={M} two_round={tr} quotient {'forced through M+1 challenges' if forced else 'as an honest dealer computes it'}: "
                  f"accepted by {acc} of {tot} challenges = {acc / tot:.5f}; bound 2M/(q-2M-1) = {bound:.5f}")
    chi2, dof, cons, spread = hiding_test(8000 if quick else 30000)
    print(f"== hiding: answer f(r) of an honest dealer over fresh masks: chi-square {chi2:.0f} on {dof} degrees of freedom "
          f"(mean {dof}, sd {(2 * dof) ** 0.5:.0f}); quotient answer determined by it: {cons}; "
          f"posted polynomial at a point no receiver holds: {spread:.3f} of 4000 draws distinct "
          f"(expected for uniform values: {(1 - (1 - 1 / 3329) ** 4000) * 3329 / 4000:.3f})")
    print("== keygen")
    res, P, out = keygen_test(10, 4, 8, 104)
    print("  ", res)
    cheaters = {0: np.ones(8 * 104, dtype=np.int64), 1: np.full(8 * 104, 2, dtype=np.int64)}
    res, P, out = keygen_test(10, 4, 8, 104, cheaters=cheaters)
    print("   dealer 0 deals all ones (accepted), dealer 1 deals twos (rejected):", res)
    if not quick:
        for S, L, M in ((4, 8, 12), (6, 10, 14), (12, 14, 22)):
            res, P, out = keygen_test(100, S, L, M)
            print("  ", res)
        res, P, out = keygen_test(100, 4, 8, 12, two_round=False)
        print("  ", res)
        # dealt at degree 2f - c, released with f wrong shares through the list decoder
        import release_decode as rd
        c = 3
        res, P, out = keygen_test(100, 4, 8, 12, deg=2 * 33 - c)
        print("  ", res)
        rng = np.random.default_rng(9)
        Y = out["s_hat_shares"].copy()
        bad = np.sort(rng.permutation(100)[:33])
        Y[bad] = (Y[bad] + mm(rng.integers(1, Q, (33, 8)), rng.integers(0, Q, (8, 768)))) % Q      # rank 8 = worst case at c = 3
        lag = lagrange_at(P.xs[:P.deg + 1], 0)
        truth = mm(lag[None, :], out["s_hat_shares"][:P.deg + 1])[0]
        got, info = rd.decode_release(out["ek"], P.xs, Y, P.deg + 1, 33)
        print(f"   bit-slot key at degree 2f-{c} = {P.deg}, 33 wrong release shares of rank 8: recovered = "
              f"{bool(got is not None and np.array_equal(got, truth))}, coset dimension {info['dim']}, {info['method']}, "
              f"{info['coset_seconds'] + info['tag_seconds']:.2f} s")


if __name__ == "__main__":
    main()
