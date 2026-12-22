"""Size of integer reconstruction coefficients for degree-f Shamir at 0 (points alpha_i = i).

For each (n, f) with n = 3f+1 and t = f+1:
  * log2(n!)  -- the universal clearing factor Delta of BGG+18;
  * for several reconstruction sets T: log2 max|lambda_i^T| (rational), log2 of the least common
    denominator Delta_T, log2 sum_i |Delta * lambda_i^T| and log2 ||Delta * lambda^T||_2.
T sets:
  near   = {1..t}                     (best case; lambda are binomials)
  adv    = {f+1..f+t}                 (adversary holds and withholds 1..f; best consecutive honest set)
  far    = {n-t+1..n}                 (worst consecutive set)
  rand   = 20 random t-subsets of {f+1..n} (max over them)
usage: python3 -I clearing.py
"""
import math, random
from fractions import Fraction

def lam(T):
    out = []
    for i in T:
        num = 1; den = 1
        for j in T:
            if j != i:
                num *= j; den *= (j - i)
        out.append(Fraction(num, den))
    return out

def lg(x):
    x = abs(x)
    if x == 0: return float('-inf')
    if isinstance(x, Fraction):
        return lg(x.numerator) - lg(x.denominator)
    return math.log2(x) if x < 2**1000 else (x.bit_length() - 1 + math.log2(x / 2**(x.bit_length()-1)) if False else x.bit_length())

def stats(T, Delta):
    L = lam(T)
    mx = max(lg(l) for l in L)
    dT = 1
    for l in L: dT = dT * l.denominator // math.gcd(dT, l.denominator)
    s1 = sum(abs(l * Delta) for l in L)
    s2 = sum((l * Delta) ** 2 for l in L)
    s1T = sum(abs(l * dT) for l in L)
    s2T = sum((l * dT) ** 2 for l in L)
    return dict(maxlam=mx, lcd=lg(dT), l1=lg(s1), l2=lg(s2) / 2, l1T=lg(s1T), l2T=lg(s2T) / 2)

random.seed(1)
for n in (16, 100, 128, 256, 1000):
    f = (n - 1) // 3; t = f + 1
    Delta = math.factorial(n)
    print(f"n={n} f={f} t={t}  log2(n!)={lg(Delta):.1f}")
    sets = {"near": list(range(1, t + 1)), "adv": list(range(f + 1, f + t + 1)), "far": list(range(n - t + 1, n + 1))}
    for name, T in sets.items():
        s = stats(T, Delta)
        print(f"  {name:5s} max|lam|=2^{s['maxlam']:.1f}  lcd(Delta_T)=2^{s['lcd']:.1f}  "
              f"||n!*lam||_1=2^{s['l1']:.1f} ||n!*lam||_2=2^{s['l2']:.1f}  "
              f"||Delta_T*lam||_1=2^{s['l1T']:.1f} ||Delta_T*lam||_2=2^{s['l2T']:.1f}")
    nr = 20 if n <= 256 else 3
    worst = None
    for _ in range(nr):
        T = sorted(random.sample(range(f + 1, n + 1), t))
        s = stats(T, Delta)
        if worst is None or s['l2T'] > worst['l2T']: worst = s
    print(f"  rand  (max of {nr}) max|lam|=2^{worst['maxlam']:.1f} lcd=2^{worst['lcd']:.1f} "
          f"||Delta_T*lam||_1=2^{worst['l1T']:.1f} ||Delta_T*lam||_2=2^{worst['l2T']:.1f}")
