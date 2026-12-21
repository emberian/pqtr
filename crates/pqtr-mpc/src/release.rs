//! The messages supplied for release are public. Error-location branches
//! and validation here operate only on that published input.
use crate::{
    Params,
    field::{Buffer, F, Q, zeros},
    ring,
    sharing::{dot, interpolate, slots, weights},
};
use zeroize::Zeroizing;

pub struct Share {
    pub(crate) index: usize,
    pub(crate) data: Buffer,
}
impl Share {
    pub fn index(&self) -> usize {
        self.index
    }
    /// Little-endian 12-bit fields. The authenticated sender supplies the index.
    pub fn payload(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![0; (12 * self.data.len()).div_ceil(8)]);
        let even = self.data.len() & !1;
        ring::encode(&self.data[..even], &mut out[..even / 2 * 3]);
        if even != self.data.len() {
            out[even / 2 * 3..].copy_from_slice(&self.data[even].0.to_le_bytes())
        }
        out
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum ReleaseError {
    Insufficient,
    InvalidShare,
    Duplicate,
    Uncorrectable,
    InvalidKey,
}

impl Params {
    pub fn parse_share(self, index: usize, bytes: &[u8]) -> Result<Share, ReleaseError> {
        if index >= self.n || bytes.len() != self.release_bytes() {
            return Err(ReleaseError::InvalidShare);
        }
        let mut data = zeros(self.outputs() + self.z_blocks());
        for (pair, b) in data.chunks_mut(2).zip(bytes.chunks(3)) {
            if pair.len() == 2 {
                let [x, y] = ring::unpack(b);
                pair[0] = F(x);
                pair[1] = F(y);
            } else {
                pair[0] = F(u16::from_le_bytes([b[0], b[1]]));
            }
            if pair.iter().any(|x| x.0 >= Q) {
                return Err(ReleaseError::InvalidShare);
            }
        }
        Ok(Share { index, data })
    }
    /// Correct up to floor((received - threshold)/2) erroneous senders.
    /// Call with distinct authenticated releases for the same key.
    pub fn release(
        self,
        ek: &[u8; 1184],
        votes: &[Share],
    ) -> Result<Zeroizing<[u8; 2400]>, ReleaseError> {
        let k = self.threshold();
        if votes.len() < k {
            return Err(ReleaseError::Insufficient);
        }
        let mut seen = vec![false; self.n];
        let mut xs = Vec::new();
        let blocks = self.outputs() + self.z_blocks();
        for v in votes {
            if v.index >= self.n || v.data.len() != blocks {
                return Err(ReleaseError::InvalidShare);
            }
            if seen[v.index] {
                return Err(ReleaseError::Duplicate);
            }
            seen[v.index] = true;
            xs.push(F((v.index + 1) as u16));
        }
        let mut decoded = zeros(blocks * self.w);
        let mut row = zeros(xs.len());
        let mut decoder = Decoder::new(xs, k, self.w);
        for (i, chunk) in decoded.chunks_exact_mut(self.w).enumerate() {
            for (x, vote) in row.iter_mut().zip(votes) {
                *x = vote.data[i];
            }
            decoder.decode(&row, chunk)?;
        }
        let mut dk = Zeroizing::new([0; 2400]);
        ring::encode(&decoded[..768], &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(ek);
        dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
        for (b, x) in dk[2368..]
            .iter_mut()
            .zip(&decoded[self.outputs() * self.w..])
        {
            *b = u8::try_from(x.0).map_err(|_| ReleaseError::InvalidKey)?;
        }
        validate(ek, &mut decoded[..768])?;
        Ok(dk)
    }
}

fn validate(ek: &[u8; 1184], s: &mut [F]) -> Result<(), ReleaseError> {
    let mut neg_e = zeros(768);
    for (v, x) in neg_e
        .iter_mut()
        .zip(ek[..1152].chunks_exact(3).flat_map(ring::unpack))
    {
        if x >= Q {
            return Err(ReleaseError::InvalidKey);
        }
        *v = F(0) - F(x);
    }
    ring::Matrix::expand(ek[1152..].try_into().unwrap()).add_product(s, &mut neg_e);
    ring::inverse(s);
    ring::inverse(&mut neg_e);
    if s.iter().chain(neg_e.iter()).any(|v| v.0 > 2 && v.0 < Q - 2) {
        return Err(ReleaseError::InvalidKey);
    }
    Ok(())
}

struct Decoder {
    xs: Vec<F>,
    k: usize,
    checks: Vec<F>,
    interp: Vec<F>,
    w: usize,
    bad: Vec<bool>,
}
impl Decoder {
    fn new(xs: Vec<F>, k: usize, w: usize) -> Self {
        let mut checks = Vec::new();
        let mut row = weights(&xs);
        for _ in k..xs.len() {
            checks.extend_from_slice(&row);
            for (v, &x) in row.iter_mut().zip(&xs) {
                *v = *v * x;
            }
        }
        let interp = interpolate(&xs[..k], &slots(w));
        let bad = vec![false; xs.len()];
        Self {
            xs,
            k,
            checks,
            interp,
            w,
            bad,
        }
    }
    // Dual RS moments vanish on the code. Locate errors independently
    // per block because an equivocating sender can alter just one field.
    fn decode(&mut self, row: &[F], out: &mut [F]) -> Result<(), ReleaseError> {
        let n = self.xs.len();
        let synd: Vec<F> = self.checks.chunks_exact(n).map(|c| dot(c, row)).collect();
        if synd.iter().all(|&s| s == F(0)) {
            for (v, c) in out.iter_mut().zip(self.interp.chunks_exact(self.k)) {
                *v = dot(c, &row[..self.k])
            }
            return Ok(());
        }
        let loc = locator(&synd);
        let radius = synd.len() / 2;
        if loc.len() > radius + 1 {
            return Err(ReleaseError::Uncorrectable);
        }
        let mut xs = vec![];
        let mut ys = vec![];
        for (i, (&x, &y)) in self.xs.iter().zip(row).enumerate() {
            if loc.iter().fold(F(0), |v, &a| v * x + a) == F(0) {
                self.bad[i] = true;
            } else {
                xs.push(x);
                ys.push(y);
            }
        }
        if n - xs.len() != loc.len() - 1 || self.bad.iter().filter(|&&b| b).count() > radius {
            return Err(ReleaseError::Uncorrectable);
        }
        let mut dst = slots(self.w);
        dst.extend_from_slice(&xs[self.k..]);
        let m = interpolate(&xs[..self.k], &dst);
        for (i, c) in m.chunks_exact(self.k).enumerate() {
            let v = dot(c, &ys[..self.k]);
            if i < self.w {
                out[i] = v
            } else if v != ys[self.k + i - self.w] {
                return Err(ReleaseError::Uncorrectable);
            }
        }
        Ok(())
    }
}

// Berlekamp-Massey. Return the monic characteristic polynomial,
// highest coefficient first, whose roots are the bad party points.
fn locator(s: &[F]) -> Vec<F> {
    let mut c = vec![F(0); s.len() + 1];
    c[0] = F(1);
    let mut old = c.clone();
    let (mut len, mut shift, mut last) = (0, 1, F(1));
    for i in 0..s.len() {
        let discrepancy = (0..=len).fold(F(0), |v, j| v + c[j] * s[i - j]);
        if discrepancy == F(0) {
            shift += 1;
            continue;
        }
        let before = c.clone();
        let scale = discrepancy * last.inv();
        for j in shift..c.len() {
            c[j] = c[j] - scale * old[j - shift];
        }
        if 2 * len <= i {
            old = before;
            last = discrepancy;
            len = i + 1 - len;
            shift = 1;
        } else {
            shift += 1
        }
    }
    c.truncate(len + 1);
    c
}
