#!/usr/bin/env python3
"""Gram-Schmidt norm of the NTRU trapdoor basis of TrapGen (theorem.md Hyb3, condition (C2)).

    python3 ntru_gs.py replay [--candidates K]   the candidates the Rust generator draws, in order,
                                                 for both profile moduli (the first one for P-R4096
                                                 is the basis of the recorded R-12 run)
    python3 ntru_gs.py sample [--trials N] [--alpha A] [--seed S]
                                                 distribution of the norm, numpy sampling
    python3 ntru_gs.py solvable [--trials N]     how often the resultants of f and g share a prime

Needs numpy (FFT only); the table sampler is the port in decfail.py, in this directory.

The generator (`ntru_trapdoor` in crates/pqtr-c1/src/tests/numeric.rs) draws the 2 d coefficients
of (f, g) from D_{Z, sigma}, sigma = alpha sqrt(q / (2 d)), alpha = 1.17, computes

    ||T||_GS = max( ||(g, f)||_2 ,  q * sqrt( mean_j 1 / (|f(zeta_j)|^2 + |g(zeta_j)|^2) ) )

over the d roots zeta_j of X^d + 1 (`gs_norm`), and keeps the pair if this is at most
NTRU_GS_BOUND sqrt(q), f is a unit of R_q and NTRUSolve succeeds. The norm depends on (f, g)
only, so its law is measured here without NTRUSolve. NTRUSolve fails when the resultants of f and
g share a factor; both are even exactly when f(1) and g(1) are both even (2 is totally ramified),
which `replay` counts.

`replay` rebuilds the SHAKE256 stream `ShakeRng::from_parts(["ntru", d])` and the radix-2 table
sampler of gauss.rs, so its candidates are the Rust generator's. For P-R4096 the first candidate
must give the figures of the recorded run (docs/reports/pqtr-c1-v2.md section 4.3: 1.1687 and
1.1958); the exit code says whether it does.
`sample` draws the coefficients as round(N(0, sigma^2)) with numpy: at sigma near 2^24 that law is
within 2^-40 of D_{Z, sigma} per coefficient in statistical distance; it is not the Rust sampler.
"""
import argparse
import bisect
import hashlib
import math
import sys

import numpy as np

import decfail

Q = {"P_R4096": 0x1FFF_FFFF_FFFD_E001, "P_R4096_N2000": 0x3FFF_FFFF_FFFF_0001}
D = 4096


def gs_norms(f, g, q):
    """(||(f, g)||, second Gram-Schmidt norm), both over sqrt(q)."""
    m = len(f)
    tw = np.exp(1j * np.pi * np.arange(m) / m)
    fe = np.fft.fft(np.asarray(f, dtype=np.float64) * tw)
    ge = np.fft.fft(np.asarray(g, dtype=np.float64) * tw)
    den = fe.real ** 2 + fe.imag ** 2 + ge.real ** 2 + ge.imag ** 2
    first = math.sqrt(float(np.sum(np.asarray(f, dtype=np.float64) ** 2 + np.asarray(g, dtype=np.float64) ** 2)))
    second = float(q) * math.sqrt(float(np.mean(1.0 / den)))
    return first / math.sqrt(q), second / math.sqrt(q)


class ShakeRng:
    """`gauss::ShakeRng::from_parts`: SHAKE256 over length-prefixed parts, read as one stream."""

    def __init__(self, parts, nbytes):
        h = hashlib.shake_256()
        for p in parts:
            h.update(len(p).to_bytes(8, "little"))
            h.update(p)
        self.buf = h.digest(nbytes)
        self.pos = 0

    def take(self, n):
        out = self.buf[self.pos:self.pos + n]
        assert len(out) == n
        self.pos += n
        return out


def wide_sampler(sigma):
    """`GaussianSampler::new` for sigma >= 11.2: (thresholds of the base table, digits, base width)."""
    digits = 1
    while True:
        nxt = digits + 1
        if sigma / math.sqrt((4.0 ** nxt - 1.0) / 3.0) < 5.0:
            break
        digits = nxt
    base_sigma = sigma / math.sqrt((4.0 ** digits - 1.0) / 3.0)
    assert 5.0 <= base_sigma < 11.2
    _, cdf = decfail.narrow_cdt(base_sigma)
    return cdf, digits, base_sigma


def sample_i64(cdf, digits, rng):
    """`GaussianSampler::sample_i64`: 25 bytes per digit; the magnitude is the number of
    thresholds the 192-bit value (high 128 bits first read) reaches."""
    acc = 0
    for j in range(digits):
        raw = rng.take(25)
        u = (int.from_bytes(raw[:16], "little") << 64) | int.from_bytes(raw[16:24], "little")
        mag = bisect.bisect_right(cdf, u)
        acc += (-mag if raw[24] & 1 else mag) << j
    return acc


def replay(candidates, alpha, bound):
    ok = True
    for name, q in Q.items():
        sigma = alpha * math.sqrt(float(q) / (2.0 * D))
        cdf, digits, base_sigma = wide_sampler(sigma)
        rng = ShakeRng([b"ntru", D.to_bytes(8, "little")], candidates * 2 * D * digits * 25)
        print("== %s: d = %d, q = %d, sigma = %.2f (base table sigma = %.6f, %d digits), accept at %.4g sqrt(q)"
              % (name, D, q, sigma, base_sigma, digits, bound))
        gs_all, both_even, kept = [], 0, 0
        for c in range(candidates):
            f = [sample_i64(cdf, digits, rng) for _ in range(D)]
            g = [sample_i64(cdf, digits, rng) for _ in range(D)]
            first, second = gs_norms(f, g, q)
            gs = max(first, second)
            even = sum(f) % 2 == 0 and sum(g) % 2 == 0
            gs_all.append(gs)
            both_even += even
            kept += (gs <= bound) and not even
            if c < 8:
                print("  candidate %d: ||(f,g)|| = %.4f sqrt(q), second norm = %.4f sqrt(q), ||T||_GS = %.4f sqrt(q)%s%s"
                      % (c + 1, first, second, gs, "" if gs <= bound else "  [above the bound]",
                         "  [f(1), g(1) both even: no NTRUSolve solution]" if even else ""))
            if c == 0 and name == "P_R4096" and alpha == 1.17:
                print("  recorded R-12 run:   ||(f,g)|| = 1.1687 sqrt(q), ||T||_GS = 1.1958 sqrt(q)")
                ok = abs(first - 1.1687) < 5e-5 and abs(gs - 1.1958) < 5e-5
        gs_all = np.array(gs_all)
        n = len(gs_all)
        print("  %d candidates: ||T||_GS / sqrt(q) min %.4f, median %.4f, max %.4f" % (n, gs_all.min(), np.median(gs_all), gs_all.max()))
        for cut in (1.2285, 1.24, 1.25, 1.2666):
            k = int(np.sum(gs_all <= cut))
            print("     <= %.4f sqrt(q): %d of %d (%.1f %%)" % (cut, k, n, 100.0 * k / n))
        print("     f(1) and g(1) both even: %d of %d (%.1f %%); within %.4g and not both even: %d of %d (%.1f %%)"
              % (both_even, n, 100.0 * both_even / n, bound, kept, n, 100.0 * kept / n))
    return ok


def sample(trials, alpha, seed):
    cuts = [1.17, 1.19, 1.20, 1.21, 1.22, 1.2285, 1.23, 1.24, 1.25, 1.26, 1.2666]
    for name, q in Q.items():
        rng = np.random.default_rng([seed, q % (1 << 32)])
        sigma = alpha * math.sqrt(float(q) / (2.0 * D))
        firsts, seconds = [], []
        for _ in range(trials):
            f = np.rint(rng.normal(0.0, sigma, D))
            g = np.rint(rng.normal(0.0, sigma, D))
            a, b = gs_norms(f, g, q)
            firsts.append(a)
            seconds.append(b)
        firsts, seconds = np.array(firsts), np.array(seconds)
        gs = np.maximum(firsts, seconds)
        qs = np.quantile(gs, [0.0, 0.01, 0.1, 0.25, 0.5, 0.75, 0.9, 0.99, 1.0])
        print("== %s: q = %d, alpha = %g, sigma = %.2f, %d trials, seed %d" % (name, q, alpha, sigma, trials, seed))
        print("  ||(f,g)|| / sqrt(q): mean %.4f, min %.4f, max %.4f" % (firsts.mean(), firsts.min(), firsts.max()))
        print("  second norm / sqrt(q): mean %.4f, median %.4f" % (seconds.mean(), np.median(seconds)))
        print("  ||T||_GS / sqrt(q): min %.4f, 1%% %.4f, 10%% %.4f, 25%% %.4f, median %.4f, 75%% %.4f, 90%% %.4f, 99%% %.4f, max %.4f"
              % tuple(qs))
        for c in cuts:
            k = int(np.sum(gs <= c))
            print("     <= %.4f sqrt(q): %5d of %d  (%.2f %%; rejected %.2f %%)" % (c, k, trials, 100.0 * k / trials, 100.0 * (1 - k / trials)))


def is_prime(n):
    if n < 2:
        return False
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return True


def ntt_roots(p):
    """Powers psi^(2j+1), j < D, of a primitive 2D-th root of unity psi modulo p (p = 1 mod 2D)."""
    for g in range(2, 1000):
        psi = pow(g, (p - 1) // (2 * D), p)
        if pow(psi, D, p) == p - 1:
            break
    out, cur, sq = [], psi, psi * psi % p
    for _ in range(D):
        out.append(cur)
        cur = cur * sq % p
    return np.array(out, dtype=np.int64)


def has_root(coeffs, roots, p):
    """Whether the polynomial vanishes at one of the roots modulo p (Horner on all roots at once)."""
    acc = np.zeros(len(roots), dtype=np.int64)
    for c in coeffs[::-1]:
        acc = (acc * roots + int(c)) % p
    return bool(np.any(acc == 0))


def solvable(trials, alpha, seed, limit):
    """Fraction of candidates on which NTRUSolve has no solution because the resultants of f and
    g share a prime: 2 (f(1) and g(1) both even) or a prime p = 1 mod 2D below `limit`, which
    divides Res(f) exactly when f has a root modulo p among the roots of X^D + 1. Primes of
    residue degree two or more divide a resultant with probability below D / p^2."""
    primes = [p for p in range(2 * D + 1, limit, 2 * D) if is_prime(p)]
    roots = {p: ntt_roots(p) for p in primes}
    q = Q["P_R4096"]
    sigma = alpha * math.sqrt(float(q) / (2.0 * D))
    rng = np.random.default_rng([seed, 77])
    two = odd = 0
    for _ in range(trials):
        f = np.rint(rng.normal(0.0, sigma, D)).astype(np.int64)
        g = np.rint(rng.normal(0.0, sigma, D)).astype(np.int64)
        if int(f.sum()) % 2 == 0 and int(g.sum()) % 2 == 0:
            two += 1
            continue
        for p in primes:
            if has_root(f % p, roots[p], p) and has_root(g % p, roots[p], p):
                odd += 1
                break
    print("%d candidates (alpha = %g, seed %d), %d primes = 1 mod %d below %d (first: %s)"
          % (trials, alpha, seed, len(primes), 2 * D, limit, primes[:4]))
    print("  resultants both even: %d (%.1f %%); otherwise a common odd prime in the list: %d (%.1f %%); neither: %d (%.1f %%)"
          % (two, 100.0 * two / trials, odd, 100.0 * odd / trials, trials - two - odd, 100.0 * (trials - two - odd) / trials))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["replay", "sample", "solvable"])
    ap.add_argument("--candidates", type=int, default=1)
    ap.add_argument("--bound", type=float, default=1.24, help="acceptance bound over sqrt(q) (NTRU_GS_BOUND)")
    ap.add_argument("--trials", type=int, default=20000)
    ap.add_argument("--alpha", type=float, default=1.17)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    if args.mode == "replay":
        sys.exit(0 if replay(args.candidates, args.alpha, args.bound) else 1)
    if args.mode == "solvable":
        return solvable(args.trials, args.alpha, args.seed, 1 << 21)
    sample(args.trials, args.alpha, args.seed)


if __name__ == "__main__":
    main()
