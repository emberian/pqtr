//! Combined answer proof. The two share vectors use the same layout for a
//! polynomial coefficient (dealer) and for an evaluation (receiver).
use pqtr_mpc::{
    ext::{EXT_DEG, Ext as K, dot_ext},
    field::F,
    sharing::{dot_base_ext, interpolate, random, weights},
};

pub const S: usize = 8;
pub const WIDTH: usize = 1536;

#[derive(Clone, Copy)]
pub struct Params {
    pub n: usize,
    pub f: usize,
    pub l: usize,
    pub m: usize,
    pub keys: usize,
    pub stride: usize,
}

impl Params {
    pub fn new(n: usize) -> Self {
        Self::batch(n, 1)
    }
    pub fn batch(n: usize, keys: usize) -> Self {
        assert!((11..=3328).contains(&n));
        assert!((1..=96).contains(&keys));
        let f = (n - 1) / 3;
        // Reserve enough bits even if f dealers are rejected.
        let stride = WIDTH.div_ceil((n - f) / S);
        let bits = keys * stride;
        // Minimize two L-vectors and one M-vector, with whole random bytes.
        let m = (8..=552)
            .step_by(8)
            .min_by_key(|&m| 2 * bits.div_ceil(m) + m)
            .unwrap();
        let l = bits.div_ceil(m);
        Self {
            n,
            f,
            l,
            m,
            keys,
            stride,
        }
    }
    pub fn k(self) -> usize {
        2 * self.f + 1
    }
    pub fn bits(self) -> usize {
        self.l * self.m
    }
}

#[derive(Clone)]
pub struct Row {
    pub bits: Vec<F>,
    // Round one: L masks followed by the independent fingerprint blind.
    // Round two: M+1 quotient values and an empty bits vector.
    pub aux: Vec<K>,
}

pub fn deal(p: Params) -> Vec<Row> {
    let mut rows = random_rows(1, p.bits(), p.l + 1);
    let mut buf = vec![0; p.bits() / 8];
    getrandom::fill(&mut buf).unwrap();
    for (i, v) in rows[0].bits.iter_mut().enumerate() {
        *v = F(((buf[i / 8] >> (i % 8)) & 1) as u16);
    }
    rows
}

fn random_rows(count: usize, bits: usize, aux: usize) -> Vec<Row> {
    let len = bits + aux * EXT_DEG;
    random(count * len)
        .chunks_exact(len)
        .map(|row| Row {
            bits: row[..bits].to_vec(),
            aux: row[bits..]
                .chunks_exact(EXT_DEG)
                .map(|c| K(c.try_into().unwrap()))
                .collect(),
        })
        .collect()
}

#[cfg(test)]
pub fn evaluate(rows: &[Row], x: F) -> Row {
    let (top, rest) = rows.split_last().unwrap();
    let mut y = top.clone();
    for c in rest.iter().rev() {
        for (v, &a) in y.bits.iter_mut().zip(&c.bits) {
            *v = *v * x + a;
        }
        for (v, &a) in y.aux.iter_mut().zip(&c.aux) {
            *v = v.scale(x) + a;
        }
    }
    y
}

pub fn at(poly: &[K], x: F) -> K {
    poly.iter().rev().fold(K::ZERO, |acc, &c| acc.scale(x) + c)
}

fn nodes(m: usize, quotient: bool) -> Vec<F> {
    let start = if quotient { m } else { 0 };
    std::iter::once(F(0))
        .chain((1..=m).map(|j| F((start + j) as u16)))
        .collect()
}

fn gate(rho: &[K], values: impl Iterator<Item = K>) -> K {
    rho.iter()
        .zip(values)
        .fold(K::ZERO, |acc, (&w, v)| acc + w * v * (v - K::ONE))
}

/// Evaluate the quotient outside the gate nodes. When a gate is nonzero,
/// these M+1 samples still define a polynomial, but the identity fails at r.
pub fn quotient(p: Params, first: &Row, rho: &[K]) -> Vec<Row> {
    let m = p.m;
    let mut h = random_rows(1, 0, m + 1);
    let xs = nodes(m, false);
    let ys = nodes(m, true);
    for (j, lam) in interpolate(&xs, &ys).chunks_exact(m + 1).enumerate() {
        let z = xs[1..].iter().fold(F(1), |v, &x| v * (ys[j] - x));
        let vals = first
            .bits
            .chunks_exact(m)
            .zip(&first.aux)
            .map(|(b, z)| z.scale(lam[0]) + K::from_base(pqtr_mpc::sharing::dot(b, &lam[1..])));
        h[0].aux[j] = gate(rho, vals).scale(z.inv());
    }
    h
}

fn lagrange(xs: &[F], r: K) -> Vec<K> {
    weights(xs)
        .into_iter()
        .enumerate()
        .map(|(i, w)| {
            xs.iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .fold(K::from_base(w), |v, (_, &x)| v * (r - K::from_base(x)))
        })
        .collect()
}

pub struct Challenge {
    lam: Vec<K>,
    mu: Vec<K>,
    z: K,
}

fn outside_nodes(m: usize, r: &K) -> bool {
    r.0[1..].iter().any(|&x| x != F(0)) || r.0[0].0 > 2 * m as u16
}

impl Challenge {
    pub fn new(m: usize, seed: &[u8; 32]) -> Self {
        let r = (0u64..)
            .map(|i| K::sample_shake(b"bitslot/r", &[seed, &i.to_le_bytes()], 1)[0])
            .find(|r| outside_nodes(m, r))
            .unwrap();
        let xs = nodes(m, false);
        Self {
            lam: lagrange(&xs, r),
            mu: lagrange(&nodes(m, true), r),
            z: xs[1..]
                .iter()
                .fold(K::ONE, |v, &j| v * (r - K::from_base(j))),
        }
    }

    pub fn answers(&self, first: &Row, second: &Row) -> Vec<K> {
        let m = self.lam.len() - 1;
        let values = first
            .bits
            .chunks_exact(m)
            .zip(&first.aux)
            .map(|(bits, &z)| self.lam[0] * z + dot_base_ext(bits, &self.lam[1..]));
        values
            .chain(std::iter::once(dot_ext(&self.mu, &second.aux)))
            .collect()
    }

    pub fn identity(&self, rho: &[K], ans: &[K]) -> bool {
        gate(rho, ans.iter().copied()) == self.z * ans[rho.len()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bitslot_combined_proof() {
        let m = Params::new(16).m;
        for i in 0..=2 * m {
            assert!(!outside_nodes(m, &K::from_base(F(i as u16))));
        }
        assert!(outside_nodes(m, &K::X));
        let p = Params::new(16);
        let rho = K::sample_shake(b"rho", &[], p.l);
        let beta = K::sample_shake(b"beta", &[], p.l + 1);
        let ch = Challenge::new(m, &[1; 32]);
        let mut first = deal(p);
        first.extend(random_rows(p.k() - 1, p.bits(), p.l + 1));
        let mut h = quotient(p, &first[0], &rho);
        h.extend(random_rows(p.k() - 1, 0, p.m + 1));
        let a = ch.answers(&first[0], &h[0]);
        assert!(ch.identity(&rho, &a));
        let poly: Vec<_> = first
            .iter()
            .zip(&h)
            .map(|(b, h)| dot_ext(&beta, &ch.answers(b, h)))
            .collect();
        assert_eq!(poly[0], dot_ext(&beta, &a));
        for x in pqtr_mpc::sharing::parties(p.n) {
            let y = ch.answers(&evaluate(&first, x), &evaluate(&h, x));
            assert_eq!(at(&poly, x), dot_ext(&beta, &y));
        }
        first[0].bits[0] = F(2);
        let h = quotient(p, &first[0], &rho);
        assert!(!ch.identity(&rho, &ch.answers(&first[0], &h[0])));
    }
}

#[test]
fn bitslot_batch_proof() {
    for keys in [8, 96] {
        let p = Params::batch(100, keys);
        assert!(p.stride * p.keys <= p.bits());
        let rho = K::sample_shake(b"batch", &[], p.l);
        let ch = Challenge::new(p.m, &[7; 32]);
        let mut b = deal(p);
        for valid in [true, false] {
            if !valid {
                b[0].bits[p.stride * keys - 1] = F(2);
            }
            let h = quotient(p, &b[0], &rho);
            let a = ch.answers(&b[0], &h[0]);
            assert_eq!(ch.identity(&rho, &a), valid);
        }
    }
}
