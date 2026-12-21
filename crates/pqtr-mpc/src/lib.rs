//! In-process, static semi-honest MPC simulation for ML-KEM-768.
//! Direct CBD sampling, not seeded FIPS KeyGen. All parties share an address space.
#![forbid(unsafe_code)]
mod bits;
mod field;
mod release;
mod ring;
mod sharing;
mod traffic;
use field::{Buffer, F, zeros};
pub use release::{ReleaseError, Share};
use ring::Matrix;
use sharing::{Code, dot, interpolate, parties, slots};
use traffic::Network;
pub use traffic::{Counts, Traffic};

#[derive(Clone, Copy, Debug)]
pub struct Params {
    n: usize,
    w: usize,
    f: usize,
    d: usize,
}
pub struct Generated {
    pub ek: [u8; 1184],
    pub shares: Vec<Share>,
    pub traffic: Traffic,
}

impl Params {
    /// Use f=floor((n-1)/3) privacy, even when packed.
    pub fn new(n: usize, w: usize) -> Option<Self> {
        if !(2..=3328).contains(&n) || w == 0 || w > 3329 - n {
            return None;
        }
        let f = (n - 1) / 3;
        let d = f + w - 1;
        (2 * d < n).then_some(Self { n, w, f, d })
    }
    pub fn threshold(self) -> usize {
        self.d + 1
    }
    pub fn silent_bound(self) -> usize {
        self.n - 2 * self.d - 1
    }
    fn inputs(self) -> usize {
        1536usize.div_ceil(self.w)
    }
    fn outputs(self) -> usize {
        768usize.div_ceil(self.w)
    }
    fn z_blocks(self) -> usize {
        32usize.div_ceil(self.w)
    }
    pub fn release_bytes(self) -> usize {
        ((self.outputs() + self.z_blocks()) * 12).div_ceil(8)
    }

    /// Fix the public matrix seed before dealing. The simulation draws
    /// independent dealer randomness from the operating system.
    pub fn generate(self, rho: [u8; 32]) -> Generated {
        let Self { n, w, d, .. } = self;
        let mut net = Network::new(n);
        let reduction = (w > 1).then(|| {
            Reduction::schedule(
                self,
                d + w - 1,
                self.inputs() + self.z_blocks(),
                2 * self.outputs() + self.z_blocks(),
                &mut net,
            )
        });
        let matrix = Matrix::expand(rho);
        let low = Code::new(n, w, d);
        let mut inputs = bits::sample(self, &low, &mut net);
        let transformed = if let Some(step) = reduction {
            step.apply(&low, &inputs, &mut net, |x, y| self.map(&matrix, x, y))
        } else {
            let mut column = zeros(1536);
            for i in 0..n {
                for (x, row) in column.iter_mut().zip(inputs.chunks_exact(n)) {
                    *x = row[i];
                }
                matrix.apply(&mut column);
                for (&x, row) in column.iter().zip(inputs.chunks_exact_mut(n)) {
                    row[i] = x;
                }
            }
            inputs
        };
        let span = self.outputs() * n;
        let (s, tail) = transformed.split_at(span);
        let (t, z) = tail.split_at(span);
        net.stats.elements.public_key = net.openings(self.outputs(), w);
        let public: Vec<F> = t.chunks_exact(n).flat_map(|row| low.reveal(row)).collect();
        let mut ek = [0; 1184];
        ring::encode(&public[..768], &mut ek[..1152]);
        ek[1152..].copy_from_slice(&rho);
        let shares = (0..n)
            .map(|i| {
                let mut data = zeros(self.outputs() + self.z_blocks());
                for (v, row) in data
                    .iter_mut()
                    .zip(s.chunks_exact(n).chain(z.chunks_exact(n)))
                {
                    *v = row[i];
                }
                Share { index: i, data }
            })
            .collect();
        Generated {
            ek,
            shares,
            traffic: net.stats,
        }
    }

    fn map(self, a: &Matrix, v: &[F], u: &mut [F]) {
        let mut se = zeros(1536);
        se.copy_from_slice(&v[..1536]);
        a.apply(&mut se);
        let stride = self.outputs() * self.w;
        u[..768].copy_from_slice(&se[..768]);
        u[stride..stride + 768].copy_from_slice(&se[768..]);
        u[2 * stride..].copy_from_slice(&v[self.inputs() * self.w..]);
    }
}

// Public linear map combined with degree reduction. An identity map
// reduces products. Key generation instead folds the NTT, public matrix
// multiply and degree reduction of s and z into the same opening.
struct Reduction {
    params: Params,
    degree: usize,
    ni: usize,
    no: usize,
}
impl Reduction {
    // Pair dealing is independent of the inputs. Schedule it with the
    // first deals, then materialize these buffers lazily to save memory.
    fn schedule(params: Params, degree: usize, ni: usize, no: usize, net: &mut Network) -> Self {
        net.stats.elements.pairs += net.deal(params.f + 1, ni + no);
        Self {
            params,
            degree,
            ni,
            no,
        }
    }

    fn apply(
        self,
        low: &Code,
        input: &[F],
        net: &mut Network,
        map: impl Fn(&[F], &mut [F]),
    ) -> Buffer {
        let Self {
            params: Params { n, w, f, .. },
            degree,
            ni,
            no,
        } = self;
        assert_eq!(input.len(), ni * n);
        let high = Code::new(n, w, degree);
        // Sum independent pairs. One honest contributor suffices.
        let dealers = f + 1;
        let masks = sharing::random(dealers * ni * w);
        let mut images = zeros(dealers * no * w);
        for (v, u) in masks
            .chunks_exact(ni * w)
            .zip(images.chunks_exact_mut(no * w))
        {
            map(v, u);
        }
        let mut pre = zeros(ni * n);
        let mut post = zeros(no * n);
        for (code, values, sum) in [(&high, &masks, &mut pre), (low, &images, &mut post)] {
            let width = sum.len();
            for piece in code.share(values).chunks_exact(width) {
                for (v, &x) in sum.iter_mut().zip(piece) {
                    *v = *v + x;
                }
            }
        }
        for (x, &v) in pre.iter_mut().zip(input) {
            *x = v - *x;
        }
        net.stats.elements.differences += net.openings(ni, w);
        let diff: Vec<_> = pre
            .chunks_exact(n)
            .flat_map(|row| high.reveal(row))
            .collect();
        let mut offset = zeros(no * w);
        map(&diff, &mut offset);
        let basis = interpolate(&slots(w), &parties(n));
        for (row, values) in post.chunks_exact_mut(n).zip(offset.chunks_exact(w)) {
            for (x, coeff) in row.iter_mut().zip(basis.chunks_exact(w)) {
                *x = *x + dot(coeff, values);
            }
        }
        post
    }
}
#[cfg(test)]
mod tests;
