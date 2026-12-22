//! Single-core cost of the solver's online inner loop, and of the plain round it shadows.
//!
//! The online step of one multiplication gate of ringkh.py is, per RNS prime and per NTT
//! slot n,   out[col][n] = sum_{i < ell} v[i][n] * D[i][col][n]  mod p,
//! where D = G^-1(A) is public and fixed (so its Shoup companion floor(D * 2^32 / p) is
//! precomputed) and v is the encoding. One round of the toy function is d such gates.
//!
//! usage: atl-lattice-microbench <N> <k> <ell> <d> [reps]
#![forbid(unsafe_code)]
use std::time::Instant;

const P: u32 = 1_073_479_681; // a 30-bit prime; the arithmetic cost does not depend on which

#[inline(always)]
fn shoup_mul(a: u32, b: u32, b_shoup: u32) -> u32 {
    // a * b mod P, result in [0, 2P): two 32x32 products and a subtraction
    let q = ((a as u64 * b_shoup as u64) >> 32) as u32;
    (a.wrapping_mul(b)).wrapping_sub(q.wrapping_mul(P))
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn gate(v: &[u32], d: &[u32], ds: &[u32], out: &mut [u32], ell: usize, kn: usize) {
    // v: ell x kn; d, ds: ell x ell x kn (row i, column col); out: ell x kn
    for col in 0..ell {
        let o = &mut out[col * kn..(col + 1) * kn];
        let mut acc = vec![0u64; kn];
        for i in 0..ell {
            let vi = &v[i * kn..(i + 1) * kn];
            let dd = &d[(i * ell + col) * kn..(i * ell + col + 1) * kn];
            let dsh = &ds[(i * ell + col) * kn..(i * ell + col + 1) * kn];
            for n in 0..kn {
                acc[n] += shoup_mul(vi[n], dd[n], dsh[n]) as u64;
            }
        }
        for n in 0..kn {
            o[n] = (acc[n] % P as u64) as u32;
        }
    }
}

#[inline(always)]
fn plain_round(x: u128, rc: u128) -> u128 {
    // y_i = mux(x_{i+1}; x_{i+2}, x_i), rotate by 3, complement where rc has a one
    let y = x ^ (x.rotate_right(1) & (x.rotate_right(2) ^ x));
    y.rotate_right(3) ^ rc
}

fn main() {
    let a: Vec<usize> = std::env::args()
        .skip(1)
        .map(|s| s.parse().unwrap())
        .collect();
    let (n, k, ell, d) = (a[0], a[1], a[2], a[3]);
    let reps = if a.len() > 4 { a[4] } else { 3 };
    let kn = k * n;
    let mut s = 0x9e3779b97f4a7c15u64;
    let v: Vec<u32> = (0..ell * kn)
        .map(|_| (xorshift(&mut s) % P as u64) as u32)
        .collect();
    let dm: Vec<u32> = (0..ell * ell * kn)
        .map(|_| (xorshift(&mut s) % P as u64) as u32)
        .collect();
    let ds: Vec<u32> = dm
        .iter()
        .map(|&b| (((b as u64) << 32) / P as u64) as u32)
        .collect();
    let mut out = vec![0u32; ell * kn];

    // correctness of the Shoup product against the plain remainder
    for t in 0..1000 {
        let r = shoup_mul(v[t], dm[t], ds[t]) % P;
        assert_eq!(r as u64, (v[t] as u64 * dm[t] as u64) % P as u64);
    }

    let mut best = f64::MAX;
    let mut sink = 0u64;
    for _ in 0..reps {
        let t = Instant::now();
        gate(&v, &dm, &ds, &mut out, ell, kn);
        best = best.min(t.elapsed().as_secs_f64());
        sink ^= out[kn / 2] as u64;
    }
    let mulmods = (ell * ell * kn) as f64;
    println!("gate: N={n} k={k} ell={ell}: {mulmods:.3e} mulmods in {:.3} ms  ({:.2} ns each, {:.3e} per second), one core", best * 1e3, best * 1e9 / mulmods, mulmods / best);
    println!("round of d={d} gates, one core: {:.3} s   (public digit matrices: {:.2} GB per round, reused here from one gate)", best * d as f64, (ell * ell * kn * 8 * d) as f64 / 1e9);

    // the plain round on a 128-bit state
    let iters = 200_000_000u64;
    let mut x: u128 = 0x0123456789abcdef_fedcba9876543210;
    let t = Instant::now();
    for i in 0..iters {
        x = plain_round(x, ((i as u128) << 64) | (!i) as u128); // a cheap stand-in for the round constant
    }
    let tp = t.elapsed().as_secs_f64() / iters as f64;
    println!(
        "plain round, 128-bit state, one core: {:.3} ns  (checksum {:x}{:x})",
        tp * 1e9,
        (x >> 64) as u64 ^ sink,
        x as u64
    );
    println!(
        "ratio encoded round / plain round on one core: {:.3e}",
        best * d as f64 / tp
    );
}
