//! Shamir sharing over Z_q on a multiplicative domain: seat j holds the value
//! at omega^j, the secret is the value at 0. Dealing is one transform per
//! coordinate.
use crate::field::{Fp, add, fp_add, fp_scale, fp_sub, inv, mul, neg, pow, root_of_unity, sub};
use crate::params::{FP, Seat};

pub struct Domain {
    pub n: usize,
    /// Power of two, at least n.
    pub size: usize,
    /// points[j] = omega^j is seat j's evaluation point.
    pub points: Vec<u32>,
    twiddles: Vec<u32>,
}

impl Domain {
    pub fn new(n: usize) -> Self {
        let size = n.next_power_of_two().max(2);
        let omega = root_of_unity(size as u64);
        let mut twiddles = Vec::with_capacity(size / 2);
        let mut w = 1;
        for _ in 0..size / 2 {
            twiddles.push(w);
            w = mul(w, omega);
        }
        let points = (0..n).map(|j| pow(omega, j as u64)).collect();
        Self {
            n,
            size,
            points,
            twiddles,
        }
    }

    /// Evaluate the polynomial with these coefficients at every seat's point.
    /// `buf` is scratch of length `size`; the values land in `buf[..n]`.
    pub fn eval_all(&self, coeffs: &[u32], buf: &mut [u32]) {
        let m = self.size;
        assert!(coeffs.len() <= m && buf.len() == m);
        buf[..coeffs.len()].copy_from_slice(coeffs);
        buf[coeffs.len()..].fill(0);
        let bits = m.trailing_zeros();
        for i in 0..m {
            let j = i.reverse_bits() >> (usize::BITS - bits);
            if i < j {
                buf.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= m {
            let step = m / len;
            for start in (0..m).step_by(len) {
                for j in 0..len / 2 {
                    let u = buf[start + j];
                    let v = mul(buf[start + j + len / 2], self.twiddles[j * step]);
                    buf[start + j] = add(u, v);
                    buf[start + j + len / 2] = sub(u, v);
                }
            }
            len <<= 1;
        }
    }

    /// Lagrange coefficients at 0 for the given distinct seats.
    pub fn lagrange_at_zero(&self, seats: &[Seat]) -> Vec<u32> {
        let xs: Vec<u32> = seats.iter().map(|&s| self.points[s as usize]).collect();
        xs.iter()
            .enumerate()
            .map(|(i, &xi)| {
                let (mut num, mut den) = (1, 1);
                for (m, &xm) in xs.iter().enumerate() {
                    if m != i {
                        num = mul(num, xm);
                        den = mul(den, sub(xm, xi));
                    }
                }
                mul(num, inv(den))
            })
            .collect()
    }
}

pub fn poly_eval(coeffs: &[u32], x: u32) -> u32 {
    coeffs.iter().rev().fold(0, |acc, &c| add(mul(acc, x), c))
}

pub fn fp_poly_eval(coeffs: &[Fp], x: u32) -> Fp {
    coeffs
        .iter()
        .rev()
        .fold([0; FP], |acc, c| fp_add(&fp_scale(&acc, x), c))
}

/// Coefficients of the polynomial of degree below xs.len() through the points
/// (xs[i], ys[i]). The xs must be distinct.
pub fn fp_interpolate(xs: &[u32], ys: &[Fp]) -> Vec<Fp> {
    let m = xs.len();
    assert_eq!(m, ys.len());
    // master(Y) = prod (Y - x_i), degree m.
    let mut master = vec![0u32; m + 1];
    master[0] = 1;
    for (deg, &x) in xs.iter().enumerate() {
        for i in (0..=deg).rev() {
            master[i + 1] = add(master[i + 1], master[i]);
            master[i] = mul(master[i], neg(x));
        }
    }
    let mut out = vec![[0u32; FP]; m];
    let mut quot = vec![0u32; m];
    for (&x, y) in xs.iter().zip(ys) {
        // quot = master / (Y - x) by synthetic division.
        let mut carry = 0;
        for i in (0..m).rev() {
            carry = add(master[i + 1], mul(carry, x));
            quot[i] = carry;
        }
        let den = inv(poly_eval(&quot, x));
        let scale = fp_scale(y, den);
        for (o, &qc) in out.iter_mut().zip(&quot) {
            *o = fp_add(o, &fp_scale(&scale, qc));
        }
    }
    out
}

pub fn fp_poly_add(a: &mut [Fp], b: &[Fp]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = fp_add(x, y);
    }
}

pub fn fp_poly_sub(a: &mut [Fp], b: &[Fp]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = fp_sub(x, y);
    }
}
