//! Canonical bit-packed wire encodings for C1 master public keys, ciphertexts,
//! pre-finality syndrome shares, and post-finality release shares.

use crate::params::{C1Params, RING_DEG};
use crate::ring::{Poly, PolyMat, PolyVec};

/// Pack `vals` (each strictly `< 2^width`, `1 <= width <= 62`) LSB-first into `out`.
pub fn pack_bits(vals: &[u64], width: u32, out: &mut Vec<u8>) {
    assert!((1..=62).contains(&width));
    let mask = (1u64 << width) - 1;
    let total_bits = vals.len() * (width as usize);
    out.reserve(total_bits.div_ceil(8));
    let mut acc = 0u128;
    let mut bits = 0u32;
    for &v in vals {
        debug_assert_eq!(v & !mask, 0);
        acc |= ((v & mask) as u128) << bits;
        bits += width;
        while bits >= 8 {
            out.push((acc & 0xff) as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push((acc & 0xff) as u8);
    }
}

/// Unpack `count` values of `width` bits each, rejecting non-zero padding bits
/// or values `>= upper_exclusive`.
pub fn unpack_bits(
    bytes: &[u8],
    count: usize,
    width: u32,
    upper_exclusive: u64,
) -> Option<Vec<u64>> {
    if !(1..=62).contains(&width) {
        return None;
    }
    let total_bits = count.checked_mul(width as usize)?;
    let expected_bytes = total_bits.div_ceil(8);
    if bytes.len() != expected_bytes {
        return None;
    }
    let mask = (1u128 << width) - 1;
    let mut out = Vec::with_capacity(count);
    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut byte_idx = 0usize;
    for _ in 0..count {
        while bits < width {
            acc |= (bytes[byte_idx] as u128) << bits;
            bits += 8;
            byte_idx += 1;
        }
        let val = (acc & mask) as u64;
        if val >= upper_exclusive {
            return None;
        }
        out.push(val);
        acc >>= width;
        bits -= width;
    }
    // Enforce canonical zero padding in the final byte.
    if acc != 0 || byte_idx != expected_bytes {
        return None;
    }
    Some(out)
}

pub fn pack_poly_vec(v: &PolyVec, width: u32, out: &mut Vec<u8>) {
    let mut flat = Vec::with_capacity(v.0.len() * RING_DEG);
    for p in &v.0 {
        flat.extend_from_slice(&p.0);
    }
    pack_bits(&flat, width, out);
}

pub fn unpack_poly_vec(
    bytes: &[u8],
    k: usize,
    width: u32,
    upper_exclusive: u64,
) -> Option<PolyVec> {
    let flat = unpack_bits(bytes, k * RING_DEG, width, upper_exclusive)?;
    let mut polys = Vec::with_capacity(k);
    for chunk in flat.chunks_exact(RING_DEG) {
        let mut arr = [0u64; RING_DEG];
        arr.copy_from_slice(chunk);
        polys.push(Poly(arr));
    }
    Some(PolyVec(polys))
}

pub fn pack_poly_mat(mat: &PolyMat, width: u32, out: &mut Vec<u8>) {
    let mut flat = Vec::with_capacity(mat.entries.len() * RING_DEG);
    for p in &mat.entries {
        flat.extend_from_slice(&p.0);
    }
    pack_bits(&flat, width, out);
}

pub fn unpack_poly_mat(
    bytes: &[u8],
    rows: usize,
    cols: usize,
    width: u32,
    upper_exclusive: u64,
) -> Option<PolyMat> {
    let count = rows.checked_mul(cols)?.checked_mul(RING_DEG)?;
    let flat = unpack_bits(bytes, count, width, upper_exclusive)?;
    let mut entries = Vec::with_capacity(rows * cols);
    for chunk in flat.chunks_exact(RING_DEG) {
        let mut arr = [0u64; RING_DEG];
        arr.copy_from_slice(chunk);
        entries.push(Poly(arr));
    }
    Some(PolyMat {
        rows,
        cols,
        entries,
    })
}

/// Bit-packed KEM ciphertext header `(u_0, u_1, u_2, v)` in a single exact-length byte buffer
/// matching [`C1Params::ct_kem_bytes`].
pub fn pack_ct_kem(
    params: C1Params,
    u0: &PolyVec,
    u1_dropped: &PolyVec,
    u2_dropped: &PolyVec,
    v_dropped: &Poly,
) -> Vec<u8> {
    let k = params.k;
    assert_eq!(u0.0.len(), k);
    assert_eq!(u1_dropped.0.len(), k);
    assert_eq!(u2_dropped.0.len(), k);
    let mut out = Vec::with_capacity(params.ct_kem_bytes());
    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut push_sym = |val: u64, w: u32| {
        acc |= (val as u128) << bits;
        bits += w;
        while bits >= 8 {
            out.push((acc & 0xff) as u8);
            acc >>= 8;
            bits -= 8;
        }
    };
    let w0 = params.q_bits;
    let w1 = params.q_bits - params.nu_u1;
    let w2 = params.q_bits - params.nu_u2;
    let wv = params.q_bits - params.nu_v;
    for p in &u0.0 {
        for &c in &p.0 {
            push_sym(c, w0);
        }
    }
    for p in &u1_dropped.0 {
        for &c in &p.0 {
            push_sym(c, w1);
        }
    }
    for p in &u2_dropped.0 {
        for &c in &p.0 {
            push_sym(c, w2);
        }
    }
    for &c in &v_dropped.0 {
        push_sym(c, wv);
    }
    if bits > 0 {
        out.push((acc & 0xff) as u8);
    }
    debug_assert_eq!(out.len(), params.ct_kem_bytes());
    out
}

pub fn unpack_ct_kem(
    params: C1Params,
    bytes: &[u8],
) -> Option<(PolyVec, PolyVec, PolyVec, Poly)> {
    if bytes.len() != params.ct_kem_bytes() {
        return None;
    }
    let k = params.k;
    let w0 = params.q_bits;
    let w1 = params.q_bits - params.nu_u1;
    let w2 = params.q_bits - params.nu_u2;
    let wv = params.q_bits - params.nu_v;
    let max1 = ((params.q - 1) >> params.nu_u1) + 1;
    let max2 = ((params.q - 1) >> params.nu_u2) + 1;
    let maxv = ((params.q - 1) >> params.nu_v) + 1;

    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut idx = 0usize;
    let mut pull = |w: u32, upper: u64| -> Option<u64> {
        while bits < w {
            let b = *bytes.get(idx)?;
            idx += 1;
            acc |= (b as u128) << bits;
            bits += 8;
        }
        let val = (acc & ((1u128 << w) - 1)) as u64;
        if val >= upper {
            return None;
        }
        acc >>= w;
        bits -= w;
        Some(val)
    };

    let mut read_vec = |w: u32, upper: u64| -> Option<PolyVec> {
        let mut vec = Vec::with_capacity(k);
        for _ in 0..k {
            let mut arr = [0u64; RING_DEG];
            for slot in &mut arr {
                *slot = pull(w, upper)?;
            }
            vec.push(Poly(arr));
        }
        Some(PolyVec(vec))
    };

    let u0 = read_vec(w0, params.q)?;
    let u1 = read_vec(w1, max1)?;
    let u2 = read_vec(w2, max2)?;
    let mut v_arr = [0u64; RING_DEG];
    for slot in &mut v_arr {
        *slot = pull(wv, maxv)?;
    }
    if acc != 0 || idx != bytes.len() {
        return None;
    }
    Some((u0, u1, u2, Poly(v_arr)))
}
