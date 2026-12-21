use crate::field::{F, Q};
use std::sync::LazyLock;

static ZETA: LazyLock<[F; 128]> =
    LazyLock::new(|| std::array::from_fn(|i| F(17).pow((i as u8).reverse_bits() as u16 >> 1)));

pub fn ntt(v: &mut [F]) {
    for p in v.chunks_exact_mut(256) {
        let mut i = 1;
        for h in (1..=7).rev() {
            let len = 1 << h;
            for block in p.chunks_exact_mut(2 * len) {
                let z = ZETA[i];
                i += 1;
                let (a, b) = block.split_at_mut(len);
                for (x, y) in a.iter_mut().zip(b) {
                    let t = z * *y;
                    *y = *x - t;
                    *x = *x + t;
                }
            }
        }
    }
}

pub fn inverse(v: &mut [F]) {
    for p in v.chunks_exact_mut(256) {
        let mut i = 128;
        for h in 1..=7 {
            let len = 1 << h;
            for block in p.chunks_exact_mut(2 * len) {
                i -= 1;
                let z = ZETA[i];
                let (a, b) = block.split_at_mut(len);
                for (x, y) in a.iter_mut().zip(b) {
                    let t = *x;
                    *x = t + *y;
                    *y = z * (*y - t);
                }
            }
        }
        for x in p {
            *x = *x * F(3303)
        }
    }
}

pub fn encode(v: &[F], bytes: &mut [u8]) {
    assert_eq!(v.len() * 3, bytes.len() * 2);
    for (pair, b) in v.chunks_exact(2).zip(bytes.chunks_exact_mut(3)) {
        let (x, y) = (pair[0].0, pair[1].0);
        b.copy_from_slice(&[x as u8, ((x >> 8) | (y << 4)) as u8, (y >> 4) as u8]);
    }
}
pub fn unpack(b: &[u8]) -> [u16; 2] {
    [
        b[0] as u16 | ((b[1] as u16 & 15) << 8),
        (b[1] as u16 >> 4) | ((b[2] as u16) << 4),
    ]
}

pub fn decode_canonical(bytes: &[u8], out: &mut [F]) -> bool {
    if out.len() * 3 != bytes.len() * 2 {
        return false;
    }
    for (pair, b) in out.chunks_exact_mut(2).zip(bytes.chunks_exact(3)) {
        let [x, y] = unpack(b);
        if x >= Q || y >= Q {
            return false;
        }
        pair[0] = F(x);
        pair[1] = F(y);
    }
    true
}

#[inline]
pub fn base_gamma(pair_idx: usize) -> F {
    let z = ZETA[pair_idx];
    z * z * F(17)
}

/// Apply forward NTT across `polys * 256` row sharings, each of length `stride` (validator columns).
pub fn ntt_strided(rows: &mut [F], stride: usize) {
    assert_eq!(rows.len() % (256 * stride), 0);
    for poly in rows.chunks_exact_mut(256 * stride) {
        let mut idx = 1;
        for h in (1..=7).rev() {
            let len = 1 << h;
            for block in poly.chunks_exact_mut(2 * len * stride) {
                let z = ZETA[idx];
                idx += 1;
                let (a, b) = block.split_at_mut(len * stride);
                for (ra, rb) in a.chunks_exact_mut(stride).zip(b.chunks_exact_mut(stride)) {
                    for (x, y) in ra.iter_mut().zip(rb.iter_mut()) {
                        let t = z * *y;
                        *y = *x - t;
                        *x = *x + t;
                    }
                }
            }
        }
    }
}

fn sample_ntt(seed: &[u8; 34]) -> [F; 256] {
    // Public rejection sampling. Grow and replay the XOF prefix on short reads.
    let mut bytes = vec![0; 504];
    loop {
        libcrux_sha3::shake128_ema(&mut bytes, seed);
        let mut poly = [F(0); 256];
        let mut j = 0;
        for x in bytes.chunks_exact(3).flat_map(unpack) {
            if x < Q {
                poly[j] = F(x);
                j += 1;
                if j == 256 {
                    return poly;
                }
            }
        }
        bytes.resize(bytes.len() + 168, 0);
    }
}

/// Auxiliary Ring-LWE commitment t̂_z = â_z ∘ NTT(bits(z)) + NTT(e_z) in T_3329 (384 bytes)
/// that binds the 32-byte implicit-rejection seed `z` for list decoding beyond the unique
/// Reed-Solomon radius without altering the stock 1,184-byte FIPS 203 `ek`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZTag(pub [u8; 384]);

impl ZTag {
    pub fn expand_a(rho: [u8; 32]) -> [F; 256] {
        let mut seed = [0u8; 34];
        seed[..32].copy_from_slice(&rho);
        seed[32] = 0xff;
        seed[33] = 0x00;
        sample_ntt(&seed)
    }

    pub fn mul_add_ntt(a_z: &[F; 256], b_hat: &[F], out_hat: &mut [F]) {
        for k in (0..256).step_by(2) {
            let gamma = base_gamma(k / 2);
            out_hat[k] = out_hat[k] + a_z[k] * b_hat[k] + gamma * a_z[k + 1] * b_hat[k + 1];
            out_hat[k + 1] = out_hat[k + 1] + a_z[k] * b_hat[k + 1] + a_z[k + 1] * b_hat[k];
        }
    }

    pub fn verify(&self, rho: [u8; 32], z_bytes: &[u8; 32]) -> bool {
        let mut t_z = [F(0); 256];
        if !decode_canonical(&self.0, &mut t_z) {
            return false;
        }
        let mut b_hat = crate::field::zeros(256);
        for (i, &byte) in z_bytes.iter().enumerate() {
            for bit in 0..8 {
                b_hat[8 * i + bit] = F(((byte >> bit) & 1) as u16);
            }
        }
        ntt(&mut b_hat);
        let a_z = Self::expand_a(rho);
        let mut prod = [F(0); 256];
        Self::mul_add_ntt(&a_z, &b_hat, &mut prod);
        let mut e_z = crate::field::zeros(256);
        for i in 0..256 {
            e_z[i] = t_z[i] - prod[i];
        }
        inverse(&mut e_z);
        e_z.iter().all(|v| v.0 <= 2 || v.0 >= Q - 2)
    }
}

pub struct Matrix(pub [[F; 256]; 9]);
impl Matrix {
    pub fn expand(rho: [u8; 32]) -> Self {
        let mut seed = [0; 34];
        seed[..32].copy_from_slice(&rho);
        Self(std::array::from_fn(|i| {
            seed[32] = (i % 3) as u8;
            seed[33] = (i / 3) as u8;
            sample_ntt(&seed)
        }))
    }
    // FIPS 203 Algorithms 11-13. Also used on each validator's local column.
    pub fn apply(&self, se: &mut [F]) {
        ntt(se);
        let (s, t) = se.split_at_mut(768);
        self.add_product(s, t);
    }
    pub fn add_product(&self, s: &[F], t: &mut [F]) {
        for (i, row) in t.chunks_exact_mut(256).enumerate() {
            for (j, b) in s.chunks_exact(256).enumerate() {
                let a = &self.0[3 * i + j];
                for k in (0..256).step_by(2) {
                    let z = ZETA[k / 2];
                    let gamma = z * z * F(17);
                    row[k] = row[k] + a[k] * b[k] + gamma * a[k + 1] * b[k + 1];
                    row[k + 1] = row[k + 1] + a[k] * b[k + 1] + a[k + 1] * b[k];
                }
            }
        }
    }
}

#[test]
fn seeded_libcrux() {
    use crate::field::zeros;
    use zeroize::Zeroizing;
    for i in 0..32 {
        let coins = libcrux_sha3::shake256::<64>(&[i]);
        let kp = libcrux_ml_kem::mlkem768::generate_key_pair(coins);
        let mut input = [0; 33];
        input[..32].copy_from_slice(&coins[..32]);
        input[32] = 3;
        let expanded = libcrux_sha3::sha512(&input);
        assert_eq!(&expanded[..32], &kp.pk()[1152..]);
        input[..32].copy_from_slice(&expanded[32..]);
        let mut se = zeros(1536);
        for (i, p) in se.chunks_exact_mut(256).enumerate() {
            input[32] = i as u8;
            let bytes = libcrux_sha3::shake256::<128>(&input);
            for (j, x) in p.iter_mut().enumerate() {
                let b = bytes[j / 2] >> (4 * (j % 2));
                *x = F((b & 3).count_ones() as u16) - F((b & 12).count_ones() as u16);
            }
        }
        let mut roundtrip = se.clone();
        ntt(&mut roundtrip);
        inverse(&mut roundtrip);
        assert_eq!(roundtrip, se);
        Matrix::expand(expanded[..32].try_into().unwrap()).apply(&mut se);
        let mut bytes = Zeroizing::new([0; 1152]);
        encode(&se[..768], &mut *bytes);
        assert_eq!(&bytes[..], &kp.sk()[..1152]);
        encode(&se[768..], &mut *bytes);
        assert_eq!(&bytes[..], &kp.pk()[..1152]);
    }
}
