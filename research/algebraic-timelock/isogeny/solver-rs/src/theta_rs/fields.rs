#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

// Base field GF(p), p = 3*2^324 - 1, and GF(p^2) = GF(p)[i]/(i^2+1).
// Constants generated with the upstream gen_fp.sage for this prime.

pub mod Fp326 {
    const N: usize = 6;
    const BITLEN: usize = 326;
    const MODULUS: [u64; N] = [
        0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x000000000000002F,
    ];
    const HALF_MODULUS: [u64; N] = [
        0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000018,
    ];
    const R_VAL: [u64; N] = [
        0x0555555555555555, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000010,
    ];
    const MINUS_R_VAL: [u64; N] = [
        0xFAAAAAAAAAAAAAAA, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x000000000000001F,
    ];
    const DR_VAL: [u64; N] = [
        0x0AAAAAAAAAAAAAAA, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000020,
    ];
    const TR_VAL: [u64; N] = [
        0x1000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000,
    ];
    const QR_VAL: [u64; N] = [
        0x1555555555555555, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000010,
    ];
    const R2_VAL: [u64; N] = [
        0xC71C71C71C71C71C, 0x5571C71C71C71C71, 0x5555555555555555, 0x5555555555555555, 0x5555555555555555, 0x0000000000000015,
    ];
    const P0I: u64 = 1;
    const TFIXDIV_VAL: [u64; N] = [
        0xA4587E6B74F03291, 0x097B425F9ADD3C0C, 0x7B425ED097B425ED, 0x425ED097B425ED09, 0x5ED097B425ED097B, 0x0000000000000012,
    ];
    const TDEC_VAL: [u64; N] = [
        0x5571C71C71C71C71, 0x5555555555555555, 0x5555555555555555, 0x5555555555555555, 0x5555555555555555, 0x0000000000000025,
    ];
    const WIN_LEN: usize = 5;
    const SQRT_EH: [u8; 1] = [
        12
    ];
    const SQRT_EL: usize = 64;
    const FOURTH_ROOT_EH: [u8; 1] = [
        6
    ];
    const FOURTH_ROOT_EL: usize = 64;
    const P1: u64 = 3221225471;
    const P1DIV_M: u64 = 6148914698872014623;

    crate::theta_rs::finitefield::fp_gen::define_fp_core!{}

    #[cfg(test)]
    mod tests {
        crate::theta_rs::finitefield::fp_gen::define_fp_tests!{}
    }
}

pub mod Fp326Ext {
    use super::Fp326::Fp;
    const NQR_RE: Fp = Fp::new([
        0xA4E7A56BC5634A72, 0x1E06857A5F8B54CC, 0x3F44482F46359F46, 0x4C24F80BB6DDB1EB, 0xD33DF54F58B2263F, 0x0000000000000001,
    ]);

    crate::theta_rs::finitefield::fp2_gen::define_fp2_core! {}
    #[cfg(test)]
    mod tests {
        crate::theta_rs::finitefield::fp2_gen::define_fp2_tests! {}
    }
}

