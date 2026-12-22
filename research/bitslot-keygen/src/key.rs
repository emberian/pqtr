//! Linear assignment and opening. Every dealer contributes to both s and e.
//! The fingerprint check runs on the same linear map as key generation.
use super::{Error, proof::*, wire::fields};
use pqtr_core::{Hash, sha3_256, shake256};
use pqtr_mpc::{
    ext::Ext as K,
    field::F,
    ring::{self, Matrix},
    sharing::{dot_base_ext, interpolate},
};

pub struct Assignment {
    pub rho: Vec<Hash>,
    matrices: Vec<Matrix>,
    // Indexed by qualified dealer, then successive (never reused) bit.
    slots: Vec<Vec<(usize, bool)>>,
}

impl Assignment {
    pub fn new(p: Params, count: usize, seed: Hash) -> Self {
        let mut slots = vec![vec![]; count];
        let mut rho = vec![];
        for key in 0..p.keys {
            let sub = sha3_256(&[b"bitslot/key", &seed, &(key as u32).to_le_bytes()]);
            let (r, used) = Self::assign(count, sub);
            rho.push(r);
            for (out, chunk) in slots.iter_mut().zip(used) {
                assert!(chunk.len() <= p.stride);
                out.extend(chunk.into_iter().map(|(i, b)| (i + key * WIDTH, b)));
            }
        }
        let matrices = rho.iter().copied().map(Matrix::expand).collect();
        Self {
            rho,
            slots,
            matrices,
        }
    }
    fn assign(count: usize, seed: Hash) -> (Hash, Vec<Vec<(usize, bool)>>) {
        let mut rho = [0; 32];
        shake256(&[b"bitslot/A", &seed], &mut rho);
        let mut flips = [0; WIDTH];
        shake256(&[b"bitslot/flip", &seed], &mut flips);
        let mut slots = vec![vec![]; count];
        let mut order: Vec<_> = (0..count).collect();
        let mut coeff = 0;
        let mut stream = (0u64..).flat_map(|i| {
            let mut buf = [0; 256];
            shake256(&[b"bitslot/shuffle", &seed, &i.to_le_bytes()], &mut buf);
            std::array::from_fn::<_, 128, _>(|j| {
                u16::from_le_bytes([buf[2 * j], buf[2 * j + 1]]) as usize
            })
        });
        while coeff < WIDTH {
            for i in (1..count).rev() {
                let bound = 65536 / (i + 1) * (i + 1);
                let j = stream.find(|&x| x < bound).unwrap() % (i + 1);
                order.swap(i, j);
            }
            for chunk in order.chunks_exact(S) {
                for (j, &d) in chunk.iter().enumerate() {
                    slots[d].push((coeff, flips[coeff] >> j & 1 == 1));
                }
                coeff += 1;
                if coeff == WIDTH {
                    break;
                }
            }
        }
        (rho, slots)
    }

    fn terms<'a>(
        &'a self,
        d: usize,
        bits: &'a [F],
        constant: bool,
    ) -> impl Iterator<Item = (usize, F)> + 'a {
        let one = F(constant as u16);
        self.slots[d]
            .iter()
            .zip(bits)
            .map(move |(&(i, flip), &x)| (i, if flip { one - x } else { x }))
    }

    pub fn local<'a>(&self, rows: impl Iterator<Item = &'a Row>) -> (Vec<F>, Vec<F>, K) {
        let mut se = vec![F(0) - F(4); WIDTH * self.matrices.len()];
        let mut blind = K::ZERO;
        for (d, row) in rows.enumerate() {
            blind = blind + *row.aux.last().unwrap();
            for (i, x) in self.terms(d, &row.bits, true) {
                se[i] = se[i] + x;
            }
        }
        let mut t = Vec::with_capacity(se.len() / 2);
        let mut s = Vec::with_capacity(se.len() / 2);
        for (a, pair) in self.matrices.iter().zip(se.chunks_exact_mut(WIDTH)) {
            a.apply(pair);
            s.extend_from_slice(&pair[..768]);
            t.extend_from_slice(&pair[768..]);
        }
        (s, t, blind)
    }

    /// Pull back the projection through the public map once. A sparse
    /// dealer contribution then costs one multiply-add per assigned bit.
    pub fn dual(&self, r: &[K]) -> Vec<K> {
        self.matrices
            .iter()
            .zip(r.chunks_exact(768))
            .flat_map(|(matrix, r)| {
                (0..WIDTH).map(move |i| {
                    let mut basis = [F(0); WIDTH];
                    basis[i] = F(1);
                    matrix.apply(&mut basis);
                    dot_base_ext(&basis[768..], r)
                })
            })
            .collect()
    }

    pub fn projected(&self, d: usize, row: &Row, constant: bool, dual: &[K]) -> K {
        let blind = *row.aux.last().unwrap();
        self.terms(d, &row.bits, constant)
            .fold(blind, |acc, (i, x)| acc + dual[i].scale(x))
    }
}

pub(crate) fn reconstruct(k: usize, points: &[(usize, Vec<F>)]) -> Result<Vec<F>, Error> {
    if points.len() < k {
        return Err(Error::TooFew);
    }
    let xs: Vec<_> = points.iter().map(|(v, _)| F(*v as u16 + 1)).collect();
    let targets: Vec<_> = std::iter::once(F(0))
        .chain(xs[k..].iter().copied())
        .collect();
    let mut secret = vec![];
    for (i, weights) in interpolate(&xs[..k], &targets).chunks_exact(k).enumerate() {
        let mut row = vec![F(0); points[0].1.len()];
        for (&w, (_, v)) in weights.iter().zip(points) {
            for (y, &x) in row.iter_mut().zip(v) {
                *y = *y + w * x;
            }
        }
        if i == 0 {
            secret = row
        } else if row != points[k + i - 1].1 {
            return Err(Error::Inconsistent);
        }
    }
    Ok(secret)
}

/// Honest release only. Validate both small vectors using the S=8 bound.
pub(crate) fn release(ek: &[u8; 1184], s: &[F]) -> Result<[u8; 2400], Error> {
    let mut e = vec![F(0); 768];
    if !ring::decode_canonical(&ek[..1152], &mut e) {
        return Err(Error::Inconsistent);
    }
    let mut product = vec![F(0); 768];
    Matrix::expand(ek[1152..].try_into().unwrap()).add_product(s, &mut product);
    for (x, y) in e.iter_mut().zip(product) {
        *x = *x - y;
    }
    let mut small = s.to_vec();
    small.extend(e);
    ring::inverse(&mut small);
    if small.iter().any(|x| (*x + F(4)).0 > 8) {
        return Err(Error::Inconsistent);
    }
    let mut dk = [0; 2400];
    dk[..1152].copy_from_slice(&fields(s));
    dk[1152..2336].copy_from_slice(ek);
    dk[2336..2368].copy_from_slice(&sha3_256(&[ek]));
    let (head, z) = dk.split_at_mut(2368);
    shake256(&[b"pqtr/mpc/v2/z", ek, &head[..1152]], z);
    Ok(dk)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bitslot_assignment() {
        for n in [16, 100, 2000] {
            let p = Params::new(n);
            for count in [n, n - p.f] {
                let a = Assignment::new(p, count, [7; 32]);
                let mut counts = [0; WIDTH];
                for slots in a.slots {
                    assert!(slots.len() <= p.bits());
                    assert!(slots.windows(2).all(|v| v[0].0 < v[1].0));
                    for (i, _) in slots {
                        counts[i] += 1;
                    }
                }
                assert_eq!(counts, [S; WIDTH]);
            }
        }
    }
}
