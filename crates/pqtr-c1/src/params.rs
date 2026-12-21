//! Verified C1 lattice parameter sets over `R_q = Z_q[X]/(X^256 + 1)`.
//!
//! All four presets are derived and verified with `malb/lattice-estimator`
//! (see `docs/c1/parameters.md`), with primes `q == 1 (mod 4096)` (`q < 2^62`)
//! supporting both 256-point negacyclic ring NTTs and radix-2 FFT Shamir sharing
//! up to `N_fft = 2048` validators.

pub const RING_DEG: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct C1Params {
    pub name: &'static str,
    /// Module rank `k` (`D = k * 256`).
    pub k: usize,
    /// Prime modulus `q == 1 (mod 4096)` with `q < 2^62`.
    pub q: u64,
    /// `ceil(log2(q))` in bits.
    pub q_bits: u32,
    /// Primitive 512-th root of unity `psi` (`psi^256 == q - 1 mod q`) for `R_q` negacyclic NTT.
    pub psi_512: u64,
    /// Primitive 256-th root of unity (`omega_256^256 == 1`) for Shamir FFT when `n < 256`.
    pub omega_256: u64,
    /// Primitive 2048-th root of unity (`omega_2048^2048 == 1`) for Shamir FFT when `n < 2048`.
    pub omega_2048: u64,
    /// `log2(beta)` for the Plover decomposition radix `beta = 2^beta_bits`.
    pub beta_bits: u32,
    /// Per-dealer trapdoor Gaussian width `sigma_{s,deal}`.
    pub sigma_s_deal: f64,
    /// Per-dealer perturbation width `sigma_{p,deal}` for `(p_0, p_1)`.
    pub sigma_p_deal: f64,
    /// Per-dealer identity-column perturbation width `sigma_{p',deal}` for `p_3`.
    pub sigma_p_prime_deal: f64,
    /// Offline encryption Gaussian width `sigma_r`.
    pub sigma_r: f64,
    /// Public-key bit-dropping count `nu_b` on `hat_B`.
    pub nu_b: u32,
    /// Ciphertext bit-dropping count `nu_{u_1}` on `u_1`.
    pub nu_u1: u32,
    /// Ciphertext bit-dropping count `nu_{u_2}` on `u_2`.
    pub nu_u2: u32,
    /// Ciphertext bit-dropping count `nu_v` on `v`.
    pub nu_v: u32,
    /// Maximum Euclidean norm `B_z` accepted by `KeyValid` (`2 * B_z < q`).
    pub b_z_max: f64,
    /// V3S soundness slack multiplier `gamma_v3s`.
    pub gamma_v3s: f64,
    /// Number of random ternary V3S projections `l_v3s`.
    pub v3s_projections: usize,
}

impl C1Params {
    /// `k = 8, d = 256` (`D = 2048`), 53-bit prime `q`, verified under `2026/021`
    /// `amber_sec.py` conventions (`ek = 129.3b, ct = 128.3b, msis = 160.2b`, `Q = 2^46`).
    pub const K8_TIGHT_128: Self = Self {
        name: "K8_TIGHT_128",
        k: 8,
        q: 0x001f_ffff_fffe_1001, // 9007199254614017
        q_bits: 53,
        psi_512: 1_127_293_743_770_373,
        omega_256: 2_404_887_984_752_757,
        omega_2048: 4_156_503_839_710_694,
        beta_bits: 42,
        sigma_s_deal: 8.0,
        sigma_p_deal: 137_438_953_472.0, // 2^37
        sigma_p_prime_deal: 536_870_912.0, // 2^29
        sigma_r: 1.5,
        nu_b: 23,
        nu_u1: 28,
        nu_u2: 10,
        nu_v: 42,
        b_z_max: 140_737_488_355_328.0, // 2^47 (> 2^46.73, 2*B_z = 2^48 < q = 2^53)
        gamma_v3s: 8.0,
        v3s_projections: 64,
    };

    /// `k = 9, d = 256` (`D = 2304`), 56-bit prime `q`, strict Theorem 1 provable smoothing
    /// (`sigma_0 = 3.28 >= 3.10`, `kappa = 128`, `ek = 143.4b, ct = 135.8b, msis = 172.3b`, `Q = 2^46`).
    pub const K9_PROVABLE_TIGHT_128: Self = Self {
        name: "K9_PROVABLE_TIGHT_128",
        k: 9,
        q: 0x00ff_ffff_fffb_a001, // 72057594037641217
        q_bits: 56,
        psi_512: 9_694_209_717_969_882,
        omega_256: 63_766_173_023_450_837,
        omega_2048: 22_941_627_126_652_745,
        beta_bits: 44,
        sigma_s_deal: 4.0,
        sigma_p_deal: 742_170_348_748.8, // 1.35 * 2^39
        sigma_p_prime_deal: 2_147_483_648.0, // 2^31
        sigma_r: 1.25,
        nu_b: 24,
        nu_u1: 30,
        nu_u2: 10,
        nu_v: 44,
        b_z_max: 1_125_899_906_842_624.0, // 2^50 (> 2^49.40, 2*B_z = 2^51 < q = 2^56)
        gamma_v3s: 8.0,
        v3s_projections: 64,
    };

    /// `k = 10, d = 256` (`D = 2560`), 61-bit prime `q`, full active malicious V3S dealing
    /// at `(n, t, f) = (100, 67, 33)` (`gamma_v3s = 8`, V3S leakage `sqrt(2.5)`,
    /// `sigma_0 = 3.32 >= 3.10`, `kappa = 128`, `ek = 146.1b, ct = 136.3b, msis = 168.8b`, `Q = 2^46`).
    pub const K10_ACTIVE_V3S_128: Self = Self {
        name: "K10_ACTIVE_V3S_128",
        k: 10,
        q: 0x1fff_ffff_fffe_d001, // 2305843009213616129
        q_bits: 61,
        psi_512: 2_218_765_806_715_868_784,
        omega_256: 172_694_679_746_249_389,
        omega_2048: 755_233_914_061_268_820,
        beta_bits: 49,
        sigma_s_deal: 4.0,
        sigma_p_deal: 1_209_462_790_553.6, // 1.1 * 2^40
        sigma_p_prime_deal: 17_179_869_184.0, // 2^34
        sigma_r: 0.85,
        nu_b: 24,
        nu_u1: 31,
        nu_u2: 6,
        nu_v: 45,
        b_z_max: 72_057_594_037_927_936.0, // 2^56 (> 2^54.94, 2*B_z = 2^57 < q = 2^61)
        gamma_v3s: 8.0,
        v3s_projections: 64,
    };

    /// `k = 10, d = 256` (`D = 2560`), 62-bit prime `q`, full active malicious V3S dealing
    /// at `(n, t, f) = (2000, 1334, 666)` (`ek = 143.3b, ct = 135.0b, msis = 167.7b`, `Q = 2^38`).
    pub const K10_ACTIVE_V3S_N2000: Self = Self {
        name: "K10_ACTIVE_V3S_N2000",
        k: 10,
        q: 0x3fff_ffff_ffff_0001, // 4611686018427322369
        q_bits: 62,
        psi_512: 3_117_707_069_289_357_666,
        omega_256: 1_133_784_386_581_535_406,
        omega_2048: 2_953_159_431_647_451_165,
        beta_bits: 50,
        sigma_s_deal: 2.0,
        sigma_p_deal: 75_591_424_409.6, // 1.1 * 2^36
        sigma_p_prime_deal: 21_474_836_480.0, // 1.25 * 2^34
        sigma_r: 1.0,
        nu_b: 24,
        nu_u1: 31,
        nu_u2: 3,
        nu_v: 45,
        b_z_max: 144_115_188_075_855_872.0, // 2^57 (> 2^55.57, 2*B_z = 2^58 < q = 2^62)
        gamma_v3s: 8.0,
        v3s_projections: 64,
    };

    #[inline]
    pub const fn dim(self) -> usize {
        self.k * RING_DEG
    }

    #[inline]
    pub const fn beta(self) -> u64 {
        1u64 << self.beta_bits
    }

    #[inline]
    pub const fn m_decomp(self) -> u64 {
        (self.q - 1).div_ceil(2 * self.beta())
    }

    /// Serialized master public key size: `32 B (rho_A) + 32 B (rho_t) + packed hat_B`.
    #[inline]
    pub const fn mpk_bytes(self) -> usize {
        let b_bits = (self.k * self.k * RING_DEG) * ((self.q_bits - self.nu_b) as usize);
        64 + b_bits.div_ceil(8)
    }

    /// Serialized KEM ciphertext header `(u_0, u_1, u_2, v)` size in bytes (excluding AEAD body).
    #[inline]
    pub const fn ct_kem_bytes(self) -> usize {
        let d = self.dim();
        let bits = d * (self.q_bits as usize)
            + d * ((self.q_bits - self.nu_u1) as usize)
            + d * ((self.q_bits - self.nu_u2) as usize)
            + RING_DEG * ((self.q_bits - self.nu_v) as usize);
        bits.div_ceil(8)
    }

    /// Prevote commitment size in `C1-Commit` (32-byte hash).
    #[inline]
    pub const fn pre_commit_bytes(self) -> usize {
        32
    }

    /// Serialized pre-finality syndrome share `omega_i in R_q^k` size in bytes.
    #[inline]
    pub const fn pre_share_bytes(self) -> usize {
        (self.dim() * (self.q_bits as usize)).div_ceil(8)
    }

    /// Serialized full post-finality release share `(z_{0,i}, z_{1,i}, z_{3,i}) in R_q^{3k}`
    /// supporting `VerParity`.
    #[inline]
    pub const fn rel_share_bytes(self) -> usize {
        (3 * self.dim() * (self.q_bits as usize)).div_ceil(8)
    }

    /// Serialized compact post-finality release share `(z_{1,i}, z_{3,i}) in R_q^{2k}`
    /// when `z_{full,0}` is recovered algebraically (`definitions_and_games.md` §2.7).
    #[inline]
    pub const fn rel_compact_bytes(self) -> usize {
        (2 * self.dim() * (self.q_bits as usize)).div_ceil(8)
    }
}
