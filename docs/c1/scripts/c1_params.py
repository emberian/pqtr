#!/usr/bin/env python3
"""
c1_params.py — Complete parameter selection and malb/lattice-estimator verification
for C1 (Threshold Identity-Based Release over R_q = Z_q[X]/(X^256 + 1), k = 8).
"""

from dataclasses import dataclass
import math
from math import sqrt, log, pi
import estimator

Gaussian = estimator.ND.DiscreteGaussian
LWEParams = estimator.LWE.Parameters
SISParams = estimator.SIS.Parameters

ATTACKS = {
    "usvp": estimator.LWE.primal_usvp,
    "bdd": estimator.LWE.primal_bdd,
    "dual": estimator.LWE.dual,
    "dual_hybrid": estimator.LWE.dual_hybrid,
}


def estimate_lwe(n: int, q: int, sigma_s: float, sigma_e: float, m: int):
    inst = LWEParams(n=n, q=q, Xs=Gaussian(sigma_s), Xe=Gaussian(sigma_e), m=m)
    res = {}
    for name, fn in ATTACKS.items():
        try:
            r = fn(inst)
            rop = float(estimator.util.log2(r["rop"]))
            if not math.isinf(rop) and not math.isnan(rop):
                res[name] = rop
        except Exception:
            pass
    best_atk = min(res, key=res.get)
    return res[best_atk], best_atk, res


def estimate_sis(n: int, q: int, length_bound: float, m: int):
    inst = SISParams(n=n, q=q, length_bound=length_bound, m=m, norm=2)
    res = {}
    for name, fn in [("lattice", estimator.SIS.lattice)]:
        r = fn(inst)
        res[name] = float(estimator.util.log2(r["rop"]))
    best_atk = min(res, key=res.get)
    return res[best_atk], best_atk, res


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d_m = n - 1
    s = 0
    while d_m % 2 == 0:
        s += 1
        d_m //= 2
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d_m, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def find_ntt_prime_near(bits: int, ring_deg: int = 256) -> tuple[int, int]:
    """Find prime q < 2^bits (closest below 2^bits) with q == 1 (mod 2*ring_deg) and primitive 2d-th root psi."""
    step = 2 * ring_deg
    top = (1 << bits) - 1
    cand = top - ((top - 1) % step)
    while not is_prime(cand):
        cand -= step
    # Find primitive 512-th root of unity psi (psi^256 == -1 mod q)
    exp = (cand - 1) // step
    g = 2
    while True:
        psi = pow(g, exp, cand)
        if pow(psi, ring_deg, cand) == cand - 1:
            return cand, psi
        g += 1


def eta_eps_z(dim: int, eps_bits: int = 128) -> float:
    """Micciancio-Regev Lemma 3.3 smoothing parameter upper bound eta_eps(Z^dim)."""
    return (1.0 / pi) * sqrt(0.5 * (math.log(2 * dim) + eps_bits * math.log(2.0)))


@dataclass
class C1Profile:
    name: str
    n_parties: int
    t_thresh: int
    f_byz: int
    active_v3s: bool
    q_bits: int
    beta_bits: int
    sigma_s_deal: float
    sigma_p_deal: float
    sigma_p_prime_deal: float
    sigma_r: float
    Q_rel: int
    nu_b: int
    nu_u1: int
    nu_u2: int
    nu_v: int
    d: int = 256
    k: int = 8
    gamma_v3s: float = 8.0
    v3s_leak_factor: float = sqrt(2.5)  # sigma_deal / sigma' when sigma_y = 2*sqrt(B_R)*sigma_deal
    kappa_fail: int = 128
    amber_convention: bool = False  # True = drop factor-2 in sigma_0 and use B_1 = beta*sqrt(D/12) as in 2026/021 amber_sec.py

    def evaluate(self):
        D = self.k * self.d
        q, psi = find_ntt_prime_near(self.q_bits, self.d)
        beta = 1 << self.beta_bits
        M_decomp = math.ceil((q - 1) / (2 * beta))
        M_width = 2 * M_decomp + 1

        # 1. Extracted honest widths after V3S projection leakage (Theorem 1 Cond 1)
        leak = self.v3s_leak_factor if self.active_v3s else 1.0
        h_dkg = (self.n_parties - self.f_byz) if self.active_v3s else self.n_parties
        sigma_s_prime = self.sigma_s_deal / leak
        sigma_sk_hon = sqrt(h_dkg) * sigma_s_prime
        sigma_p_prime_usable = self.sigma_p_prime_deal / leak
        sigma_p_usable = self.sigma_p_deal / leak

        # 2. ModNTRU smoothing condition (Theorem 1 Cond 2)
        eta_4096 = eta_eps_z(2 * D, 128)
        eta_256 = eta_eps_z(self.d, 128)
        modntru_min_p_prime = 1.17 * sqrt(q) * eta_4096
        cond_modntru = sigma_p_prime_usable >= modntru_min_p_prime
        tilde_sigma_p = sqrt(max(0.0, sigma_p_usable**2 - sigma_p_prime_usable**2))

        # 3. Hint-MLWE reduced width sigma_0 (Theorem 1 Cond 3)
        # Check BOTH column-by-column (ring degree d=256, with factor-2 from KLSS23 Thm 1)
        # AND simultaneous MatrixHint-MLWE (degree D=2048, amber_sec convention)
        B_hint_col = self.Q_rel * self.d * (M_width**2) / 12.0
        B_hint_mat = self.Q_rel * D * (M_width**2) / 12.0
        f2 = 1.0 if self.amber_convention else 2.0
        sigma_0_provable_col = (f2 * (sigma_sk_hon**-2 + B_hint_col / (tilde_sigma_p**2))) ** -0.5
        sigma_0_provable_mat = (f2 * (sigma_sk_hon**-2 + B_hint_mat / (tilde_sigma_p**2))) ** -0.5
        cond_smoothing = sigma_0_provable_col >= sqrt(2.0) * eta_256

        # 4. Worst-case Euclidean norm B_z of z = (z_full_0, z_1, c_0, z_3) and decryption noise
        # tau tail factor on honest dealers at 2^{-64}
        tau = 1.0 + sqrt(4.0 * (64.0 * math.log(2.0)) / (3.0 * D))
        if self.active_v3s:
            # Prep has m_deal = f + 1 dealers: >= 1 honest + <= f malicious V3S-slack dealers
            prep_mult = tau * 1.0 + self.f_byz * self.gamma_v3s
            # DKG has <= n dealers: <= (n - f) honest + <= f malicious V3S-slack dealers
            dkg_mult = tau * sqrt(self.n_parties - self.f_byz) + self.f_byz * self.gamma_v3s
        else:
            # Semi-honest / exact-Gaussian independent sum of m_prep = f + 1 and m_dkg = n
            prep_mult = tau * sqrt(self.f_byz + 1)
            dkg_mult = tau * sqrt(self.n_parties)

        norm_p0 = prep_mult * sqrt(D) * self.sigma_p_deal
        norm_p1 = norm_p0
        norm_p3 = prep_mult * sqrt(D) * self.sigma_p_prime_deal
        # ||S * c_0||_2: each of k rows of S has k ring elements; ||c_0||_infty <= M_decomp
        # For Gaussian S of entry width sigma_S, ||S c_0||_2 <= dkg_mult * D * M_decomp * sigma_s_deal / sqrt(k)
        # Wait: let's check exact norm of S * c_0!
        # S is (k x k) over R_d, i.e. D x D negacyclic blocks. c_0 has D entries each <= M_decomp,
        # so ||c_0||_2 <= sqrt(D) * M_decomp. For a single dealer S_j with i.i.d. entries sigma_s,
        # E[||S_j c_0||_2^2] = D * ||c_0||_2^2 * sigma_s^2 <= D^2 * M_decomp^2 * sigma_s^2!
        # And for V3S malicious dealer proving ||vec(S_j)||_F <= gamma_v3s * D * sigma_s:
        # ||S_j c_0||_2 <= ||S_j||_op * ||c_0||_2 <= sqrt(d) * ||vec(S_j)||_F * sqrt(D) * M_decomp?
        # Even simpler: dealer proves V3S on each column (or operator/coeff norm), where in R_d
        # ||a * b||_2 <= sqrt(d) ||a||_2 ||b||_2, so for S_j with ||S_j||_F <= gamma_v3s * D * sigma_s:
        # sum_{col} ||S_{j,col} * c_{0,col}||_2 <= sqrt(d) * ||S_j||_F * ||c_0||_2 <= gamma_v3s * sqrt(d * D) * D * M_decomp * sigma_s.
        # Better: if V3S checks infinity/DFT norm or if beta is large enough that M_decomp * sigma_s << sigma_p,
        # let's compute the exact upper bound ||S_j c_0||_2 <= sqrt(d) * ||S_j||_F * sqrt(D) * M_decomp!
        if self.active_v3s:
            norm_Sc0 = (
                tau * sqrt(self.n_parties - self.f_byz) * D * M_decomp * self.sigma_s_deal
                + self.f_byz * self.gamma_v3s * sqrt(self.d * D) * D * M_decomp * self.sigma_s_deal
            )
        else:
            norm_Sc0 = tau * sqrt(self.n_parties) * D * M_decomp * self.sigma_s_deal

        norm_c1 = (beta * sqrt(D / 12.0)) if self.amber_convention else (0.5 * beta * sqrt(D))
        norm_c0 = M_decomp * sqrt(D)
        norm_DeltaB_c0 = (1 << max(0, self.nu_b - 1)) * D * M_decomp if self.nu_b > 0 else 0.0

        norm_z0_err = norm_p0 + norm_Sc0 + norm_c1
        norm_z0_full = norm_z0_err + norm_DeltaB_c0
        norm_z1 = norm_p1 + norm_Sc0
        norm_z3 = norm_p3

        B_z = sqrt(norm_z0_full**2 + norm_z1**2 + norm_c0**2 + norm_z3**2)
        B_z_dec = sqrt(norm_z0_err**2 + norm_z1**2 + norm_c0**2 + norm_z3**2 + 1.0)

        tail_factor = sqrt(2.0 * (self.kappa_fail + log(self.d, 2) + 1.0) * math.log(2.0))
        noise_gauss = tail_factor * self.sigma_r * B_z_dec

        # Bit-dropping noise (exact sub-Gaussian variance: (r^T Delta_B c_0)_0 has D^2 terms, std = D * sigma_r * (2^nu_b / sqrt(12)) * (M_decomp / sqrt(3)))
        sigma_bd_b = self.sigma_r * D * (M_decomp / sqrt(3.0)) * ((1 << self.nu_b) / sqrt(12.0)) if self.nu_b > 0 else 0.0
        sigma_bd_u1 = sqrt(D) * (M_decomp / sqrt(3.0)) * ((1 << self.nu_u1) / sqrt(12.0)) if self.nu_u1 > 0 else 0.0
        sigma_bd_u2 = norm_z3 * ((1 << self.nu_u2) / sqrt(12.0)) if self.nu_u2 > 0 else 0.0
        det_bd_v = float(1 << (self.nu_v - 1)) if self.nu_v > 0 else 0.0
        noise_bitdrop = tail_factor * sqrt(sigma_bd_b**2 + sigma_bd_u1**2 + sigma_bd_u2**2) + det_bd_v

        noise_total = noise_gauss + noise_bitdrop
        margin_bits = log(noise_total, 2) - log(q / 4.0, 2)

        # 5. Lattice estimator bit-securities
        ek_sec_col, ek_atk_col, _ = estimate_lwe(D, q, sigma_0_provable_col, sigma_0_provable_col, D)
        ek_sec_mat, ek_atk_mat, _ = estimate_lwe(D, q, sigma_0_provable_mat, sigma_0_provable_mat, D)
        ct_sec, ct_atk, _ = estimate_lwe(D, q, self.sigma_r, self.sigma_r, 3 * D + self.d)
        msis_sec, msis_atk, _ = estimate_sis(D, q, 2.0 * B_z, 3 * D)

        # 6. Wire sizes in bytes
        q_ceil = math.ceil(log(q, 2))
        mpk_bytes = 64 + (self.k * self.k * self.d * (q_ceil - self.nu_b) + 7) // 8
        ct_kem_bytes = (
            D * q_ceil
            + D * (q_ceil - self.nu_u1)
            + D * (q_ceil - self.nu_u2)
            + self.d * (q_ceil - self.nu_v)
            + 7
        ) // 8
        pre_commit_bytes = 32
        pre_reveal_bytes = (D * q_ceil + 7) // 8
        rel_full_bytes = (3 * D * q_ceil + 7) // 8   # (z_0, z_1, z_3) for VerParity
        rel_compact_bytes = (2 * D * q_ceil + 7) // 8  # (z_1, z_3) without z_0 (see §2.7!)

        print(f"=== {self.name} (n={self.n_parties}, t={self.t_thresh}, f={self.f_byz}, active_v3s={self.active_v3s}) ===")
        print(f"  q = {q} (0x{q:x}, log2={log(q,2):.4f}, q mod 512 = {q % 512}, psi = {psi})")
        print(f"  beta = 2^{self.beta_bits}, M_decomp = {M_decomp}, Q_rel = 2^{int(log(self.Q_rel,2))}")
        print(f"  ModNTRU cond: sigma'_p' = 2^{log(sigma_p_prime_usable,2):.2f} >= 2^{log(modntru_min_p_prime,2):.2f} -> {cond_modntru}")
        print(f"  sigma_0 (col d=256, w/ factor 2) = {sigma_0_provable_col:.3f} (smoothing>={sqrt(2)*eta_256:.2f}: {cond_smoothing}) -> ek_bitsec = {ek_sec_col:.1f} ({ek_atk_col})")
        print(f"  sigma_0 (mat D=2048, w/ factor 2) = {sigma_0_provable_mat:.3f} -> ek_bitsec_mat = {ek_sec_mat:.1f} ({ek_atk_mat})")
        print(f"  ct_bitsec (sigma_r={self.sigma_r}) = {ct_sec:.1f} ({ct_atk})")
        print(f"  msis_bitsec (2*B_z=2^{log(2*B_z,2):.2f} < q={2*B_z < q}) = {msis_sec:.1f} ({msis_atk})")
        print(f"  B_z = 2^{log(B_z,2):.2f}, noise_gauss = 2^{log(noise_gauss,2):.2f}, noise_bd = 2^{log(noise_bitdrop,2):.2f}")
        print(f"  noise_total = 2^{log(noise_total,2):.2f} vs q/4 = 2^{log(q/4,2):.2f} (margin = {margin_bits:+.2f} bits, OK={margin_bits < 0})")
        print(f"  Sizes: mpk={mpk_bytes} B ({mpk_bytes/1024:.1f} KiB), ct_kem={ct_kem_bytes} B ({ct_kem_bytes/1024:.1f} KiB), "
              f"Pre=(32B cmt + {pre_reveal_bytes} B), Rel={rel_full_bytes} B (compact={rel_compact_bytes} B)")
        print()


if __name__ == "__main__":
    # Profile 1 (K8_TIGHT_128): k=8, d=256 under 2026/021 amber_sec.py conventions (kappa=40, exact-norm dealing, Q=2^46)
    C1Profile(
        name="K8_TIGHT_128 (2026/021 conventions)",
        k=8, n_parties=100, t_thresh=67, f_byz=33, active_v3s=False,
        q_bits=53, beta_bits=42,
        sigma_s_deal=8.0, sigma_p_deal=float(1 << 37), sigma_p_prime_deal=float(1 << 29),
        sigma_r=1.5, Q_rel=1 << 46,
        nu_b=23, nu_u1=28, nu_u2=10, nu_v=42,
        kappa_fail=40, amber_convention=True,
    ).evaluate()

    # Profile 2 (K9_PROVABLE_TIGHT_128): k=9, d=256 under strict Theorem 1 (factor-2, smoothing>=3.10, kappa=128, Q=2^46, exact-norm dealing)
    C1Profile(
        name="K9_PROVABLE_TIGHT_128",
        k=9, n_parties=100, t_thresh=67, f_byz=33, active_v3s=False,
        q_bits=56, beta_bits=44,
        sigma_s_deal=4.0, sigma_p_deal=float(1 << 39) * 1.35, sigma_p_prime_deal=float(1 << 31),
        sigma_r=1.25, Q_rel=1 << 46,
        nu_b=24, nu_u1=30, nu_u2=10, nu_v=44,
    ).evaluate()

    # Profile 3 (K10_ACTIVE_V3S_128): k=10, d=256 Full Active Malicious V3S (gamma_v3s=8, leak=sqrt(2.5), smoothing>=3.10, kappa=128, Q=2^46) at n=100
    C1Profile(
        name="K10_ACTIVE_V3S_128 (n=100, t=67)",
        k=10, n_parties=100, t_thresh=67, f_byz=33, active_v3s=True,
        q_bits=61, beta_bits=49,
        sigma_s_deal=4.0, sigma_p_deal=float(1 << 40) * 1.1, sigma_p_prime_deal=float(1 << 34),
        sigma_r=0.85, Q_rel=1 << 46,
        nu_b=24, nu_u1=31, nu_u2=6, nu_v=45,
    ).evaluate()

    # Profile 4 (K10_ACTIVE_V3S_N2000): k=10, d=256 Full Active Malicious V3S at n=2000, t=1334, f=666 (Q=2^38 = 8,700 yrs @ 1 blk/s)
    C1Profile(
        name="K10_ACTIVE_V3S_N2000 (n=2000, t=1334)",
        k=10, n_parties=2000, t_thresh=1334, f_byz=666, active_v3s=True,
        q_bits=62, beta_bits=50,
        sigma_s_deal=2.0, sigma_p_deal=float(1 << 36) * 1.1, sigma_p_prime_deal=float(1 << 34) * 1.25,
        sigma_r=1.0, Q_rel=1 << 38,
        nu_b=24, nu_u1=31, nu_u2=3, nu_v=45,
    ).evaluate()
