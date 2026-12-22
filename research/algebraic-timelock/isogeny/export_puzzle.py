#!/usr/bin/env -S sage -python
"""Generate one base puzzle with the pqTLP prototype (eprint 2026/2306), solve it with the prototype's
own functions while timing each phase, and export everything the Rust solver needs.

usage: sage -python export_puzzle.py <pqTLP checkout> <chunks> <out.txt> [seed-hex]

The solve loop below is `public_pushforward_codomain` and `push_2d_through_cgl_chunk` of the
prototype, unrolled so that each call can be timed and its result recorded. Each call is put in one
of two classes:

  E  work that depends only on the public walk (seed, curves E_i, their torsion bases, the chunk
     isogenies and their duals). It is the same for every puzzle that shares a setup, so a solver can
     do it once and an attacker can do it before the puzzle it wants to open exists.
  F  work that depends on psi, the fresh isogeny of the puzzle. This is the per-puzzle sequential path.

Times are process CPU seconds (time.process_time), not wall-clock.

Output format: one record per line, `key value...`; field elements are 82 bytes of hex (re then im,
each 41 bytes little-endian); integers are decimal.
"""
import hashlib
import sys
import time

sys.path.insert(0, sys.argv[1])

from sage.all import ZZ  # noqa: E402

import pqtlp  # noqa: E402
from pqtlp import curves as C  # noqa: E402
from pqtlp.backend import params  # noqa: E402
from pqtlp.crypto import hpf_curve  # noqa: E402
from pqtlp.parameters import CHUNK_SIZE, PSI_TORSION_EXPONENT  # noqa: E402
from pqtlp.types import Isogeny2D  # noqa: E402


def fp2_hex(x):
    a, b = x
    return (int(a).to_bytes(41, "little") + int(b).to_bytes(41, "little")).hex()


def mont_a(E):
    a = E.a_invariants()
    assert a[0] == 0 and a[2] == 0 and a[3] == 1 and a[4] == 0, "not a Montgomery model"
    return a[1]


def pt_hex(P):
    x, y = P.xy()
    return fp2_hex(x) + " " + fp2_hex(y)


class Clock:
    def __init__(self):
        self.t = {}

    def run(self, key, fn, *args, **kw):
        start = time.process_time()
        out = fn(*args, **kw)
        self.t[key] = self.t.get(key, 0.0) + time.process_time() - start
        return out


def main():
    chunks = int(sys.argv[2])
    out_path = sys.argv[3]
    seed = bytes.fromhex(sys.argv[4]) if len(sys.argv) > 4 else hashlib.shake_256(b"atl-export").digest(32)
    f = int(params.f) if params.f else 324
    a = PSI_TORSION_EXPONENT
    u = CHUNK_SIZE
    solution = b"algebraic-tlp".ljust(pqtlp.SOLUTION_BYTES, b"\0")

    t0 = time.process_time()
    state = pqtlp.setup_delay(chunks * u, walk_seed=seed)
    t1 = time.process_time()
    puzzle = pqtlp.pgen_base(state, solution)
    t2 = time.process_time()
    f = int(params.f)

    lines = []
    lines.append(f"params f {f} a {a} u {u} chunks {chunks}")
    lines.append(f"q {int(pqtlp.parameters.Q)}")
    sigma = puzzle.psi
    lines.append(f"F0 {fp2_hex(mont_a(sigma.codomain))}")
    lines.append(f"img0 {pt_hex(sigma.P_image)} {pt_hex(sigma.Q_image)}")

    clk = Clock()
    forbidden = None
    final_curve = None
    solve_start = time.process_time()
    for i in range(chunks):
        E = sigma.domain
        scalar, chunk_basis = clk.run("E:walk_scalar+basis_u", C.seeded_cgl_scalar, puzzle.delay_seed, E, i, u, forbidden)
        Pf, Qf = sigma.full_domain_basis
        lines.append(f"chunk {i}")
        lines.append(f"EA {fp2_hex(mont_a(E))}")
        lines.append(f"EP {pt_hex(Pf)}")
        lines.append(f"EQ {pt_hex(Qf)}")
        lines.append(f"s {int(scalar)}")
        lines.append(f"FA_expect {fp2_hex(mont_a(sigma.codomain))}")
        lines.append(f"jF_expect {fp2_hex(sigma.codomain.j_invariant())}")
        if i == chunks - 1:
            K = C.kernel_from_basis_2e(chunk_basis, scalar)
            C.check_kernel_order_2e(K, u, label="final CGL chunk kernel")
            kernel = clk.run("F:sigma(K)", C.evaluate_2d_on_torsion, sigma, K)
            sigma.codomain.set_order((params.p + 1) ** 2)

            def last():
                try:
                    return C.isogeny_from_kernel_2e_x_only(sigma.codomain, kernel, u)[1]
                except (ValueError, NotImplementedError, AssertionError):
                    return C.montgomery_isogeny_from_kernel(sigma.codomain, kernel, u).codomain()

            final_curve = clk.run("F:phi'_chunk", last)
            break

        # --- push_2d_through_cgl_chunk, unrolled ---
        phi, _, K = clk.run("E:phi_chunk", C.cgl_chunk_isogeny, E, scalar, u, basis=chunk_basis)
        forbidden = clk.run("E:backtrack", C.cgl_dual_backtrack_subgroup, phi, chunk_basis, u)
        sigma_K = clk.run("F:sigma(K)", C.evaluate_2d_on_torsion, sigma, K)
        phi_prime = clk.run("F:phi'_chunk", C.montgomery_isogeny_from_kernel, sigma.codomain, sigma_K, u)
        E_sigma_next = phi_prime.codomain()
        E_next = phi.codomain()
        P_next_full, Q_next_full = clk.run("E:basis_f_next", C.deterministic_basis_2e, E_next, f)
        sigma_P_full, sigma_Q_full = clk.run("F:2D_eval_full_basis", C.evaluate_2d_on_full_basis, sigma)
        dual_phi = clk.run("E:dual", C.composite_dual_fast, phi)
        refresh_scale = ZZ(2) ** ZZ(f - a - u)
        hphi_P = clk.run("E:dual_eval", dual_phi, refresh_scale * P_next_full)
        hphi_Q = clk.run("E:dual_eval", dual_phi, refresh_scale * Q_next_full)
        pP, pQ = clk.run("E:coords", C.point_coords_in_basis_2e, hphi_P, Pf, Qf, f)
        qP, qQ = clk.run("E:coords", C.point_coords_in_basis_2e, hphi_Q, Pf, Qf, f)
        push_phi_P = clk.run("F:push_full", phi_prime, sigma_P_full)
        push_phi_Q = clk.run("F:push_full", phi_prime, sigma_Q_full)

        def combos():
            return pP * push_phi_P + pQ * push_phi_Q, qP * push_phi_P + qQ * push_phi_Q

        P_image, Q_image = clk.run("F:combos", combos)
        lines.append(f"M {int(pP)} {int(pQ)} {int(qP)} {int(qQ)}")
        sigma = Isogeny2D(
            domain=E_next,
            codomain=E_sigma_next,
            full_domain_basis=(P_next_full, Q_next_full),
            images=(P_image, Q_image),
        )
    solve_cpu = time.process_time() - solve_start

    key = hpf_curve(final_curve)
    recovered = bytes(x ^ y for x, y in zip(puzzle.masked_solution, key))
    assert recovered == solution, "prototype solve did not round-trip"
    lines.append(f"j_final {fp2_hex(final_curve.j_invariant())}")

    e_side = sum(v for k, v in clk.t.items() if k.startswith("E:"))
    f_side = sum(v for k, v in clk.t.items() if k.startswith("F:"))
    lines.append(f"time setup_cpu_s {t1 - t0:.4f} pgen_cpu_s {t2 - t1:.4f} solve_cpu_s {solve_cpu:.4f} E_side_s {e_side:.4f} F_side_s {f_side:.4f}")
    for k in sorted(clk.t):
        lines.append(f"phase {k} {clk.t[k]:.4f}")
    with open(out_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    for line in lines[-(len(clk.t) + 1):]:
        print(line)


if __name__ == "__main__":
    main()
