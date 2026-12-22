#!/usr/bin/env python3
"""
amber_sec.py — Security and correctness estimator for the TIBE/TKEM scheme.

Companion script to the paper:
    "IND-CCA Lattice Threshold KEM under 30 KiB", PKC 2026
    Boudgoust, del Pino, Lapiha, Prest
    https://eprint.iacr.org/2026/021

For each parameter set, the script:
  1. Estimates the ciphertext security (RLWE hardness via the lattice estimator).
  2. Estimates the encryption key security (Hint-RLWE, reduced to RLWE).
  3. Checks the decryption correctness bound (noise < q/4), cf. Lemma 12-13.
  4. Computes the encryption key and ciphertext sizes in bytes.

Two variants are covered: semi-honest (IA=False) and robust / identifiable-abort
(IA=True). The robust variant uses Vandermonde secret sharing, whose simulator
leaks Q_v = compute_Qv(N, T) hints on the secret; this is folded into the
encryption-key (Hint-RLWE) hardness. The robust sets support any T <= N <= 32;
see the per-set comments in __main__ for how the worst case over that range is
evaluated.

Usage:
    sage -python amber_sec.py

Requirements:
    - SageMath (for sage -python)
    - The lattice-estimator (https://github.com/malb/lattice-estimator)
      must be available as a subdirectory `estimator/` or in the Python path.

This file is self-contained (it imports no other local module).
"""

from dataclasses import dataclass, field
from functools import lru_cache
import math
from math import sqrt, log
import sys
import contextlib

# ---------------------------------------------------------------------------
# Lattice estimator setup
# ---------------------------------------------------------------------------
sys.path.insert(0, "estimator")
import estimator

Gaussian = estimator.ND.DiscreteGaussian
LWEInstance = estimator.lwe_parameters.LWEParameters
# estimator.LWE.estimate gives the bit-security hardness.
# estimator.LWE.estimate.rough gives the CoreSVP hardness
# (loses about 30 bits compared to estimate).
Estimate = estimator.LWE.estimate

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
# BITCORRECTNESS: target number of bits for the decryption correctness bound.
# The probability of decryption failure is at most 2^{-BITCORRECTNESS}.
BITCORRECTNESS = 30
LOG2 = log(2.0)


def intlog2(x):
    """Return floor(log2(x)) as an integer."""
    return int(log(x, 2))


@lru_cache(maxsize=None)
def compute_Qv(N, T):
    """
    Q_v(N, T): number of hints on the secret leaked by the Vandermonde
    secret-sharing simulator. It enters the Hint-RLWE reduction for the *robust*
    (VSS) sets, inflating the leakage term in sigma_0 (for semi-honest sets there
    is no such leakage, i.e. Q_v = 0).

    This is exactly the worst-case upper bound B_shr from Hermine
    [cryptoeprint:2026/419, p. 19]: the recurrence over the binary sharing tree

        B_shr(N, T) = 0                                                  if T in {0, 1},
        B_shr(N, T) = sum_{T_L} max(1 + B_shr(N_L, T_L), B_shr(N_R, T - T_L))  else,

    with N_L = floor(N/2), N_R = ceil(N/2), and T_L ranging over the integers in
    [max(0, T - N_R), min(N_L, T)]. The +1 (the cost of embedding the secret at
    this node) is charged to the floor half N_L. Q_v is maximal near T = N/2.
    """
    if T in (0, 1):
        return 0
    N_L = N // 2          # floor(N/2)
    N_R = N - N_L         # ceil(N/2)
    s = 0
    for T_L in range(max(0, T - N_R), min(N_L, T) + 1):
        s += max(1 + compute_Qv(N_L, T_L), compute_Qv(N_R, T - T_L))
    return s


@dataclass(kw_only=True)
class TPKE:
    """
    Parameter set for the BCHK+ based lattice TKEM.

    On construction, all derived fields (security levels, noise bounds, sizes)
    are computed automatically via __post_init__.

    Attributes (input — scheme parameters):
        bitsec:        Target bit-security level (e.g. 128, 256).
        IA:            Whether to target identifiable aborts (malicious setting).
        T:             Reconstruction threshold (number of parties needed to decrypt).
        Q_dec:         Upper bound on the number of decryption queries.
        q:             Integer modulus of the ring R_q = Z[x]/(x^n+1, q).
        n:             Degree of the cyclotomic ring (a power of 2).
        beta:          Gadget decomposition base (a la Micciancio-Peikert).
        sigma_s:       Gaussian width for the NTRU secret key (s, s').
        sigma_p:       Gaussian width for the first two perturbation components
                       in TIBE.Extract (Algorithm 11).
        sigma_p_prime: Gaussian width for the last perturbation component (sigma_p').
                       Typically sigma_p' << sigma_p (cf. Table 1 in the paper).
        sigma_r:       Gaussian width for the encryption randomness (r, e, e').

    Attributes (input — optional):
        bitdrop_b:     Bits dropped per coefficient of b in the encryption key.
        bitdrop_u1:    Bits dropped per coefficient of u_1 (pairs with c_0) in ct.
        bitdrop_u2:    Bits dropped per coefficient of u_2 (pairs with p_3) in ct.
        bitdrop_v:     Bits dropped per coefficient of v in the ciphertext.
        N:             Total number of parties (default 64).
        delta_share:   Target extraction share correctness probability (Lemma 11).

    Attributes (output — computed):
        ek_bitsec:     Bit-security of the encryption key (Hint-RLWE).
        ct_bitsec:     Bit-security of the ciphertext (RLWE).
        noise_bitdrop: Noise contribution from bit-dropping.
        noise_oo:      Total decryption noise upper bound.
        is_correct:    True iff noise_oo < q/4 (decryption correctness holds).
        ek_bytes:      Encryption key size in bytes.
        ct_bytes:      Ciphertext size in bytes.
    """

    # --- Scheme parameters (required) ---
    bitsec: int
    IA: bool
    T: int
    Q_dec: int
    q: int
    n: int
    beta: int
    sigma_s: float
    sigma_p: float
    sigma_p_prime: float
    sigma_r: float

    # --- Optional parameters with defaults ---
    bitdrop_b: int = 0
    bitdrop_u1: int = 0
    bitdrop_u2: int = 0
    bitdrop_v: int = 0
    N: int = 64
    delta_share: float = 2**-30

    # --- Computed fields ---
    ek_bitsec: int = field(init=False)
    ct_bitsec: int = field(init=False)
    noise_bitdrop: float = field(init=False)
    noise_oo: float = field(init=False)
    is_correct: bool = field(init=False)
    ek_bytes: int = field(init=False)
    ct_bytes: int = field(init=False)

    def __post_init__(self):
        """
        Post-initialization procedure. It calls four methods:
        - self._ciphertext_hardness_() computes the bit security for ct
        - self._publickey_hardness_() computes the bit security for ek
        - self._correctness_() assesses the correctness of the scheme
        - self._sizes_() computes the sizes
        """
        self._ciphertext_hardness_()
        self._publickey_hardness_()
        self._correctness_()
        self._sizes_()

    def _ciphertext_hardness_(self):
        """
        Estimate the pseudorandomness of the ciphertext.

        The ciphertext ct = (u, v) consists of 4 ring elements (u in R^3, v in R),
        which form an RLWE instance with secret and error both distributed as
        D_{R, sigma_r}. We feed this into the lattice estimator with m = 3n
        LWE samples (3 ring elements) and take the minimum rop across all attacks.

        Sets: self.ct_bitsec
        """
        Xs = Gaussian(self.sigma_r)
        Xe = Gaussian(self.sigma_r)
        instance = LWEInstance(
            n=self.n, q=self.q, Xs=Xs, Xe=Xe, m=3 * self.n, tag="ciphertext"
        )
        with contextlib.redirect_stdout(None):
            hardness = Estimate(instance)
        self.ct_bitsec = int(log(min(hardness[x]["rop"] for x in hardness), 2))

    def _publickey_hardness_(self):
        """
        Estimate the pseudorandomness of the encryption key.

        The encryption key embeds an NTRU trapdoor, and Q_dec decryption queries
        each leak a hint of the form (c_i, z_i) where c_i is a Decomp output
        and z_i is a preimage. This defines a Hint-RLWE instance (Definition 11,
        Lemma 9).

        We reduce Hint-RLWE to standard RLWE via Lemma 9: the effective secret
        width drops from sigma_s to:
            sigma_0 = ((1 + Q_v) * sigma_s^{-2} + B_hint * sigma_p^{-2})^{-1/2}
        where B_hint = Q_dec * n * M^2 / 12, M = 2*ceil((q-1)/(2*beta)) + 1, and
        Q_v = compute_Qv(N, T) is the number of hints leaked by the VSS for
        robust sets (Q_v = 0 for semi-honest sets), per Hermine
        [cryptoeprint:2026/419]. We follow the paper and drop the
        proof-artefact factor 2 in 1/sigma_0^2. We then estimate the hardness of
        the resulting RLWE instance.

        Sets: self.ek_bitsec
        """
        # Hint-RLWE parameters (Lemma 9)
        M = 2 * math.ceil((self.q - 1) / (2 * self.beta)) + 1
        B_hint = self.Q_dec * self.n * (M**2) / 12

        # Robust (VSS) sets additionally leak Q_v = B_shr(N, T) hints on the
        # secret; semi-honest sets have no such leakage. This term is why robust
        # sets require a large sigma_s.
        Q_v = compute_Qv(self.N, self.T) if self.IA else 0

        # Reduced RLWE width after absorbing the hints (factor 2 ignored).
        # 1/sigma_0^2 is the sum of two contributions; the larger one is the
        # bottleneck pulling sigma_0 (and hence ek security) down:
        #   - term_qv:   VSS leakage, (1 + Q_v) / sigma_s^2  (robust sets only);
        #   - term_hint: decryption queries, B_hint / sigma_p^2.
        term_qv = (1 + Q_v) * (self.sigma_s**-2)
        term_hint = B_hint * (self.sigma_p**-2)
        sigma_0 = (term_qv + term_hint) ** (-1 / 2)
        bottleneck = "VSS leakage (sigma_s)" if term_qv > term_hint else "queries (sigma_p)"
        print(f"Q_v                 = {Q_v:.0f} (2^{log(1 + Q_v, 2):.1f})")
        print(f"B_hint              = 2^{log(B_hint, 2):.1f}")
        print(f"(1+Q_v)/sigma_s^2   = {term_qv:.4f}   <- VSS leakage")
        print(f"B_hint/sigma_p^2    = {term_hint:.4f}   <- decryption queries")
        print(f"sigma_0             = {sigma_0:.4f}   (bottleneck: {bottleneck})")

        Xs = Gaussian(sigma_0)
        Xe = Gaussian(sigma_0)
        instance = LWEInstance(
            n=self.n, q=self.q, Xs=Xs, Xe=Xe, m=self.n, tag="public key"
        )
        with contextlib.redirect_stdout(None):
            hardness = Estimate(instance)
        self.ek_bitsec = int(log(min(hardness[x]["rop"] for x in hardness), 2))

    def _correctness_(self):
        """
        Check the decryption correctness condition: noise_oo < q/4.

        The total noise has two components:
          - noise from the preimage reconstruction (depends on IA setting),
          - noise from bit-dropping on (b, u, v).

        Semi-honest case (IA=False, Lemma 12):
            norm_z  = sqrt(T * B_ind^2 + B_1^2)
            noise   = norm_z * B_r   where B_r = sqrt(2(BITCORRECTNESS + log2(d) + 1) ln2) * sigma_r

        Malicious case (IA=True, Lemma 13):
            norm_z  = sqrt((T * B_ind)^2 + B_1^2) + (T-1) * B_0
            noise   = norm_z * sqrt(3d) * sigma_r

        B_ind is the individual share norm bound from Lemma 11:
            B_ind = tau * (sqrt(d(2*sigma_p^2 + sigma_p'^2)) + (dq)/(2*beta) * sqrt(2d(log N + 1)) * sigma_s)
        with tau = 1 + sqrt(4 * ln(1/delta_share) / (3d)).

        Sets: self.noise_bitdrop, self.noise_oo, self.is_correct
        """
        d = self.n

        # --- B_ind: individual share norm bound (Lemma 11) ---
        tau = 1 + sqrt(4 * log(1 / self.delta_share) / (3 * d))
        term1 = sqrt(d * (2 * self.sigma_p**2 + self.sigma_p_prime**2))
        term2 = (
            (d * self.q / (2 * self.beta))
            * sqrt(2 * d * (log(self.N, 2) + 1))
            * self.sigma_s
        )
        B_ind = tau * (term1 + term2)
        print(f"tau                 = {tau}")
        print(f"B_ind term1         = 2^{log(term1, 2):.1f}")
        print(f"B_ind term2         = 2^{log(term2, 2):.1f}")
        print(f"B_ind               = 2^{log(B_ind, 2):.1f}")

        # --- B_1: norm bound on c_1 from Decomp_beta ---
        B_1 = self.beta * sqrt(d / 12)

        # --- Bit-dropping noise contribution ---
        # We drop bits on b, on two ring elements of u (u_1, u_2), and on v.
        # In decryption, the error of dropping nu bits on a ciphertext element
        # is (uniform of width 2^nu) times the matching coefficient of z':
        #   - delta_b   is multiplied by r * c_0 (z'_2 = c_0, ~ q/beta, uniform)
        #   - delta_u1  is multiplied by c_0   (z'_2 = c_0, ~ q/beta, uniform)
        #   - delta_u2  is multiplied by p_3   (z'_3 = p_3, Gaussian width sigma_p')
        #   - delta_v   stands alone.
        # (u_0 pairs with the large z'_1 ~ sigma_p and is kept at full precision.)
        sigma_b = self.sigma_r * (d * self.q / self.beta) * (1 << self.bitdrop_b) / 12
        sigma_u1 = sqrt(d) * (self.q / self.beta) * (1 << self.bitdrop_u1) / 12
        sigma_u2 = sqrt(d) * self.sigma_p_prime * (1 << self.bitdrop_u2) / sqrt(12)
        sigma_v = (1 << self.bitdrop_v) / sqrt(12)
        print(f"sigma_b             = 2^{log(sigma_b, 2):.1f}")
        print(f"sigma_u1            = 2^{log(sigma_u1, 2):.1f}")
        print(f"sigma_u2            = 2^{log(sigma_u2, 2):.1f}")
        print(f"sigma_v             = 2^{log(sigma_v, 2):.1f}")

        sigma_bitdrop = sqrt(sigma_v**2 + sigma_u1**2 + sigma_u2**2 + sigma_b**2)
        # Tail bound on the max bit-drop error over the bitsec used coefficients
        # of v: factor sqrt(2 (kappa + log2(bitsec) + 1) ln2), valid except with
        # probability 2^{-kappa}. Here log2(bitsec) is the union-bound count m
        # (we only decode bitsec coefficients), and kappa is the failure budget:
        #   - semi-honest: an honest, one-shot ciphertext only needs the
        #     decryption-failure budget kappa = BITCORRECTNESS (matching B_r);
        #   - malicious (robust): the ciphertext may be adversarial, so we
        #     require it with overwhelming probability, kappa = bitsec.
        kappa_bd = self.bitsec if self.IA else BITCORRECTNESS
        self.noise_bitdrop = (
            sqrt(2 * (kappa_bd + log(self.bitsec, 2) + 1) * LOG2) * sigma_bitdrop
        )

        # --- Reconstruction noise (depends on the corruption model) ---
        if self.IA is False:
            # Semi-honest case (Lemma 12)
            print(f"sqrt(T) * B_ind     = 2^{log(sqrt(self.T) * B_ind, 2):.1f}")
            norm_z = sqrt(self.T * (B_ind**2) + (B_1**2))
            B_r = sqrt(2 * (BITCORRECTNESS + log(d, 2) + 1) * LOG2) * self.sigma_r
            self.noise_oo = norm_z * B_r
        else:
            # Malicious case (Lemma 13)
            print(f"T * B_ind           = 2^{log(self.T * B_ind, 2):.1f}")
            B_0 = (self.q / self.beta) * sqrt(d / 12)
            norm_z = sqrt((self.T * B_ind) ** 2 + B_1**2) + (self.T - 1) * B_0
            norm_ct_noise = sqrt(3 * d) * self.sigma_r
            self.noise_oo = norm_z * norm_ct_noise

        self.noise_oo += self.noise_bitdrop

        # --- Summary ---
        print(f"B_1                 = 2^{log(B_1, 2):.1f}")
        print(f"norm_z              = 2^{log(norm_z, 2):.1f}")
        print(f"noise_bitdrop       = 2^{log(self.noise_bitdrop, 2):.1f}")
        print(f"noise_oo            = 2^{log(self.noise_oo, 2):.1f}")
        self.is_correct = self.noise_oo < self.q / 4

    def _sizes_(self):
        """
        Compute the encryption key and ciphertext sizes in bytes.

        Encryption key:
            ek contains a hash (2*bitsec bits) and one ring element with
            (logq - bitdrop_b) bits per coefficient.

        Ciphertext:
            ct = (u, v) where u has 3 ring elements and v has bitsec coefficients.
            - 1 ring element of u (u_0) is stored at full precision (logq bits/coeff),
            - 1 ring element of u (u_1) is bit-dropped (logq - bitdrop_u1 bits/coeff),
            - 1 ring element of u (u_2) is bit-dropped (logq - bitdrop_u2 bits/coeff),
            - v has bitsec coefficients at (logq - bitdrop_v) bits each.

        Sets: self.ek_bytes, self.ct_bytes
        """
        logq = int(log(self.q, 2))
        self.ek_bytes = (2 * self.bitsec + self.n * (logq - self.bitdrop_b)) // 8
        # Size of ct = 1 full + 2 "bit-dropped" ring elements (in u)
        #            + 1 "bit-dropped, coefficient-dropped" ring element (in v)
        self.ct_bytes = (
            self.n * (3 * logq - self.bitdrop_u1 - self.bitdrop_u2)
            + self.bitsec * (logq - self.bitdrop_v)
        ) // 8

    def latex_print(self):
        """Print this parameter set as a LaTeX table row, matching the columns
        of the parameter table in the paper. The last two cells are noise_oo as
        2^x and its signed margin to q/4 in bits (negative == decryption is
        correct, i.e. noise_oo < q/4)."""
        print(
            f"{self.bitsec} & {self.IA} & {self.T} & {self.N} & $2^{{{intlog2(self.Q_dec)}}}$ "
            + f"& $2^{{{intlog2(self.q)}}}$ & {self.n} & $2^{{{intlog2(self.beta)}}}$ "
            + f"& {self.sigma_s} & $2^{{{intlog2(self.sigma_p)}}}$ & {self.sigma_r} "
            + f"& {self.bitdrop_b} & {self.bitdrop_u1} & {self.bitdrop_u2} & {self.bitdrop_v} "
            + f"& {self.ek_bitsec} & {self.ct_bitsec} "
            + f"& {self.ek_bytes} & {self.ct_bytes}"
            # noise_oo as 2^x, then its signed margin to q/4 in bits (<0 == correct)
            + f"& $2^{{{log(self.noise_oo, 2):.2f}}}$"
            + f"& {log(self.noise_oo, 2) - log(self.q / 4, 2):+.2f}"
        )


if __name__ == "__main__":
    # 128 bits of security, no IA
    params_128 = dict(
        bitsec=128,
        IA=False,
        T=32,
        Q_dec=1 << 46,
        q=1 << 50,
        n=2048,
        beta=1 << 41,
        sigma_s=64,
        sigma_p=1 << 35,
        sigma_p_prime=1 << 27,
        sigma_r=1,
        bitdrop_b=24,
        bitdrop_u1=29,
        bitdrop_u2=10,
        bitdrop_v=42,
    )
    # 128 bits of security, IA (robust)
    params_128_ia = dict(
        bitsec=128,
        IA=True,
        T=19,
        Q_dec=1 << 24,
        q=1 << 50,
        n=2048,
        beta=1 << 37,
        sigma_s=1 << 5,
        sigma_p=1 << 29,
        sigma_p_prime=1 << 27,
        sigma_r=1,
        bitdrop_b=18,
        bitdrop_u1=24,
        bitdrop_u2=8,
        bitdrop_v=40,
        N=32,
    )

    # 256 bits of security, no IA
    params_256 = dict(
        bitsec=256,
        IA=False,
        T=32,
        Q_dec=1 << 44,
        q=1 << 50,
        n=4096,
        beta=1 << 40,
        sigma_s=64,
        sigma_p=1 << 35,
        sigma_p_prime=1 << 27,
        sigma_r=0.5,
        bitdrop_b=23,
        bitdrop_u1=29,
        bitdrop_u2=10,
        bitdrop_v=43,
    )
    # 256 bits of security, IA (robust)
    params_256_ia = dict(
        bitsec=256,
        IA=True,
        T=19,
        Q_dec=1 << 22,
        q=1 << 50,
        n=4096,
        beta=1 << 37,
        sigma_s=18,
        sigma_p=1 << 28,
        sigma_p_prime=1 << 27,
        sigma_r=0.5,
        bitdrop_b=18,
        bitdrop_u1=24,
        bitdrop_u2=6,
        bitdrop_v=42,
        N=32,
    )

    for params in [params_128, params_128_ia, params_256, params_256_ia]:
        TPKE(**params).latex_print()
