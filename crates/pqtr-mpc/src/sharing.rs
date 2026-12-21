//! Rows are packed polynomials, columns are validators. The first free
//! coordinates of an encoding are evaluations, not monomial coefficients.
use crate::field::{Buffer, F, Q, zeros};
use zeroize::Zeroizing;

pub fn parties(n: usize) -> Vec<F> {
    (1..=n).map(|i| F(i as u16)).collect()
}
pub fn slots(w: usize) -> Vec<F> {
    (0..w).map(|i| F((Q - i as u16) % Q)).collect()
}

// Barycentric denominators. All points and dimensions are public.
pub fn weights(xs: &[F]) -> Vec<F> {
    xs.iter()
        .map(|&x| {
            xs.iter()
                .filter(|&&y| y != x)
                .fold(F(1), |a, &y| a * (x - y))
                .inv()
        })
        .collect()
}
pub fn interpolate(xs: &[F], ys: &[F]) -> Vec<F> {
    let inv = weights(xs);
    let mut out = vec![F(0); xs.len() * ys.len()];
    for (&y, row) in ys.iter().zip(out.chunks_mut(xs.len())) {
        // Prefix/suffix products also work when y is a source point.
        let mut p = F(1);
        for (v, &x) in row.iter_mut().zip(xs) {
            *v = p;
            p = p * (y - x);
        }
        p = F(1);
        for j in (0..xs.len()).rev() {
            row[j] = row[j] * p * inv[j];
            p = p * (y - xs[j]);
        }
    }
    out
}
pub fn dot(a: &[F], b: &[F]) -> F {
    debug_assert_eq!(a.len(), b.len());
    let sum: u64 = a.iter().zip(b).map(|(x, y)| x.0 as u64 * y.0 as u64).sum();
    F((sum % Q as u64) as u16)
}

// A public matrix times a secret matrix with contiguous rows. Bound a
// partial sum by 256*(q-1)^2 + q-1 < 2^32 for vectorizable accumulation.
pub fn multiply(a: &[F], b: &[F], width: usize) -> Buffer {
    let inner = b.len() / width;
    assert_eq!(a.len() % inner, 0);
    let mut result = zeros(a.len() / inner * width);
    let mut sums = Zeroizing::new(vec![0u32; width]);
    for (row, out) in a.chunks_exact(inner).zip(result.chunks_mut(width)) {
        sums.fill(0);
        for (coefs, rows) in row.chunks(256).zip(b.chunks(256 * width)) {
            for (&F(x), values) in coefs.iter().zip(rows.chunks_exact(width)) {
                for (s, &F(y)) in sums.iter_mut().zip(values) {
                    *s += x as u32 * y as u32;
                }
            }
            for s in sums.iter_mut() {
                *s %= Q as u32;
            }
        }
        for (r, &s) in out.iter_mut().zip(sums.iter()) {
            *r = F(s as u16);
        }
    }
    result
}

// Fresh independent OS coins for every dealer. Only the rejection flag
// affects timing. It is independent of the retained uniform field element.
pub fn random(len: usize) -> Buffer {
    let mut out = zeros(len);
    let mut buf = Zeroizing::new(vec![0u8; (len + 16).min(32768) * 2]);
    let mut pos = 0;
    while pos < len {
        getrandom::fill(&mut buf).expect("OS randomness unavailable");
        for b in buf.chunks_exact(2) {
            let v = u16::from_le_bytes([b[0], b[1]]);
            if v < 19 * Q {
                out[pos] = F(v % Q);
                pos += 1;
                if pos == len {
                    break;
                }
            }
        }
    }
    out
}

pub struct Code {
    n: usize,
    w: usize,
    free: usize,
    // From [slots, first free parties] to the rest.
    extend: Vec<F>,
    pub open: Vec<F>,
}
impl Code {
    pub fn new(n: usize, w: usize, degree: usize) -> Self {
        let free = degree + 1 - w;
        let xs = parties(n);
        let beta = slots(w);
        let mut src = beta.clone();
        src.extend_from_slice(&xs[..free]);
        let extend = interpolate(&src, &xs[free..]);
        let open = interpolate(&xs[..degree + 1], &beta);
        Self {
            n,
            w,
            free,
            extend,
            open,
        }
    }
    // values is block-major, with one column per slot. Return one
    // polynomial per row, evaluated at all n validators.
    pub fn share(&self, values: &[F]) -> Buffer {
        let count = values.len() / self.w;
        assert_eq!(count * self.w, values.len());
        let mut coords = random((self.w + self.free) * count);
        for (i, &x) in values.iter().enumerate() {
            coords[i % self.w * count + i / self.w] = x;
        }
        let rest = multiply(&self.extend, &coords, count);
        let mut out = zeros(count * self.n);
        for (j, col) in coords[self.w * count..]
            .chunks_exact(count)
            .chain(rest.chunks_exact(count))
            .enumerate()
        {
            for (row, &v) in out.chunks_exact_mut(self.n).zip(col) {
                row[j] = v
            }
        }
        out
    }
    pub fn reveal(&self, row: &[F]) -> Vec<F> {
        self.open
            .chunks_exact(self.w + self.free)
            .map(|c| dot(c, row))
            .collect()
    }

    // A k by (k+f) Cauchy matrix needs 2k+f distinct points.
    pub fn capacity(&self, f: usize) -> usize {
        (self.n - f).min((Q as usize - f) / 2)
    }

    // C[i,j] = 1/(1+i+j). Every square minor is nonsingular, so
    // any k honest columns suffice for k independent outputs.
    pub fn extract(&self, f: usize, count: usize, zero_slots: bool) -> Buffer {
        let mut out = zeros(count * self.n);
        for chunk in out.chunks_mut(self.capacity(f) * self.n) {
            let k = chunk.len() / self.n;
            let m = k + f;
            let values = if zero_slots {
                zeros(m * self.w)
            } else {
                random(m * self.w)
            };
            let dealt = self.share(&values);
            let mut matrix = vec![F(1); k * m];
            let diagonals: Vec<_> = (1..k + m).map(|x| F(x as u16).inv()).collect();
            for (i, row) in matrix.chunks_exact_mut(m).enumerate() {
                row.copy_from_slice(&diagonals[i..i + m]);
            }
            chunk.copy_from_slice(&multiply(&matrix, &dealt, self.n));
        }
        out
    }
}
