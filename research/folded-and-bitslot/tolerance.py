"""Wrong shares tolerated by release decoder (a), from the bound dim <= floor(e / (D + 1)),
D = (shares present) - e - (degree + 1), and the reach of the selection step:
  unique      dimension 0: the coset is a point
  exhaustive  dimension <= 9: all 5^9 values of nine key coefficients are tried (a theorem)
  LLL         dimension <= 66 (measured: lattice_boundary.py, run_release.py)
  BKZ         dimension <= 100 with block size up to 40 (measured: generic cosets to 120, run_release.py at 95 and 96)
Usage: python3 -I tolerance.py"""
REACH = (("unique", 0), ("exhaustive", 9), ("LLL", 66), ("BKZ", 100))


def max_wrong(n, degree, w):
    """Largest e with floor(e / (n - e - degree)) <= w and n - e - degree - 1 >= 0."""
    k = degree + 1
    best = -1
    for e in range(0, n - k + 1):
        if e // (n - e - k + 1) <= w:
            best = e
    return best


def max_degree(n, e, w):
    """Largest degree at which e wrong shares among n leave dimension <= w."""
    best = -1
    for degree in range(0, n - e):
        if e // (n - e - degree) <= w:
            best = degree
    return best


if __name__ == "__main__":
    for n in (100, 2000):
        f = (n - 1) // 3
        print(f"n = {n}, f = {f}, all n shares present. Largest sharing degree (= number of colluders who learn nothing) with f wrong shares:")
        for name, w in REACH:
            d = max_degree(n, f, w)
            print(f"  {name:10s} degree {d:5d} = {d / f:.3f} f   ({d + 1} of {n} to reconstruct)")
        print(f"  wrong shares tolerated at a given degree (more than f is outside the fault model; shown for margin)")
        print("  degree    " + "  ".join(f"{name:>10s}" for name, _ in REACH) + "   spare honest shares needed: D >= 0 means e <= n - degree - 1")
        degs = (33, 44, 50, 56, 60, 63, 64, 65, 66) if n == 100 else (666, 889, 1000, 1200, 1267, 1300, 1324, 1327, 1332, 1333)
        for d in degs:
            print(f"  {d:6d}    " + "  ".join(f"{max_wrong(n, d, w):10d}" for _, w in REACH) + f"   {n - d - 1}")
        print(f"  with a of the honest validators silent, replace n by n - a: at degree 2f - c the f wrong shares are tolerated while a <= c"
              f"{' + 1' if n % 3 == 2 else ''}, with dimension floor(f / (c - a + {1 if n % 3 == 1 else 2}))")
        print()
