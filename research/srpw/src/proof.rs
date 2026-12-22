//! Proof that registered columns are well formed.
//!
//! Statement, for public columns c_0..c_(L-1) in R_q^K (a member's a and b
//! of every slot of an epoch): there are x_j with every coefficient of x_j
//! and of c_j - A^T x_j in {-1, 0, 1}. The bounds are exact.
//!
//! The proof is an interleaved Reed-Solomon proof with Merkle-committed
//! columns (Ligero, eprint 2022/1608), laid out so that the errors need no
//! commitment. Row r of the witness matrix holds coefficient r of every
//! x_j, as the values at the `ell` points of a subgroup S of a polynomial
//! p_r of degree below k = ell + t; the other t coefficients are random.
//! A column of the encoded matrix is then p(eta) in Z_q^(256 K), a ring
//! vector, and the matching column of the error rows is the public
//! C(eta) - A^T p(eta), with C the same encoding of the public columns.
//!
//! The verifier draws alpha and gamma in the degree-6 extension, receives
//!   w = B_0 + sum alpha_r p_r + sum alpha_(m+i) b_i          (degree < k)
//!   g = (sum gamma_r (p_r^3 - p_r) + sum gamma_(m+r) (e_r^3 - e_r)) / Z_S
//!       + b_1 + X^ell b_2 + X^(2 ell) b_3                    (Z_S = X^ell - 1)
//! and checks both at t random columns. B_0 and b_1..b_3 are committed
//! random rows over the extension; because the b_i are rows of the tested
//! code, the mask of g is a polynomial wherever the rows agree with
//! codewords. Sending the quotient g is what forces the sum to vanish on
//! S, which is the claim that every coefficient is ternary.
//!
//! Soundness, by stage (BCIKS, eprint 2020/654, Theorem 1.6 at the unique
//! decoding radius, for the first):
//! 1. Over alpha and gamma, with n columns and e = floor((n - k - 1) / 2):
//!    a matrix more than e columns from codewords yields a combination
//!    within e of a codeword with probability at most n / q^6; a column
//!    off the decoded rows satisfies the first check against the honest
//!    w with probability 1 / q^6 each; rows that decode to a non-ternary
//!    witness give a sum vanishing on S with probability 1 / q^6.
//! 2. Otherwise at most `Shape::passing` columns satisfy both checks, for
//!    any w and g, so t queries pass with probability (passing / n)^t.
//!
//! `Shape::standard` makes each stage at most 2^-128, since a prover that
//! grinds pays for the stages separately.
use crate::{
    Hash, Setup, read,
    ring::{D, Poly},
    xof,
    zq::{Domain, EXT, Ext, Field, ZERO},
};
use sha3::digest::XofReader;

/// Committed base rows that only blind: B_0, b_1, b_2, b_3.
const BLIND: usize = 4 * EXT;
const SALT: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// Columns proved, padded with zero columns to a power of two.
    pub ell: usize,
    /// Order of the subgroup whose cosets carry the code.
    pub h: usize,
    pub cosets: usize,
    /// Queried columns.
    pub t: usize,
}

impl Shape {
    pub fn k(&self) -> usize {
        self.ell + self.t
    }
    pub fn n(&self) -> usize {
        self.h * self.cosets
    }
    pub fn g_len(&self) -> usize {
        2 * self.ell + self.k()
    }
    /// The most columns that can satisfy both checks when the statement is
    /// false and no first-stage event happened: all but e + 1 (rows far
    /// from the code), k - 1 + e (a w other than the honest one), or the
    /// degree of Z_S g (the honest w and another g).
    pub fn passing(&self) -> usize {
        let (n, k) = (self.n(), self.k());
        let e = (n - k - 1) / 2;
        (n - e - 1).max(k - 1 + e).max(self.g_len() + self.ell - 1)
    }
    pub fn query_bits(&self) -> f64 {
        self.t as f64 * (self.n() as f64 / self.passing() as f64).log2()
    }
    pub fn challenge_bits(&self, q: u32) -> f64 {
        EXT as f64 * (q as f64).log2() - (self.n() as f64).log2()
    }
    /// Up to 256 slots, at 2^-128 per stage for the three moduli.
    pub fn standard() -> Self {
        let mut shape = Self {
            ell: 512,
            h: 4096,
            cosets: 2,
            t: 128,
        };
        while shape.query_bits() < 128.0 {
            shape.t += 1;
        }
        shape.check();
        shape
    }
    /// What the protocol needs of its sizes, whatever the soundness.
    pub fn check(&self) {
        let (k, h) = (self.k(), self.h);
        assert!(self.ell.is_power_of_two() && h.is_power_of_two() && self.cosets.is_power_of_two());
        // Masking g needs the quotient to be shorter than the mask.
        assert!(self.ell + 2 >= 2 * self.t && self.t >= 1);
        // One coset determines the cubic sum and Z_S g.
        assert!(self.g_len() + self.ell <= h && 3 * k - 2 <= h);
        // The weights of 2^26-sized terms are summed without reduction.
        assert!(self.ell <= 2048 && k < self.n());
    }
}

/// Zero-padded to a whole byte, little-endian.
fn pack(values: impl IntoIterator<Item = u32>, bits: usize) -> Vec<u8> {
    let mut out = vec![];
    let (mut buf, mut len) = (0u64, 0);
    for v in values {
        buf |= (v as u64) << len;
        len += bits;
        while len >= 8 {
            out.push(buf as u8);
            buf >>= 8;
            len -= 8;
        }
    }
    if len > 0 {
        out.push(buf as u8);
    }
    out
}
fn packed_len(count: usize, bits: usize) -> usize {
    (count * bits).div_ceil(8)
}
/// Refuses a value of at least q and non-zero padding.
fn unpack(raw: &[u8], count: usize, f: &Field) -> Option<Vec<u32>> {
    if raw.len() != packed_len(count, f.bits) {
        return None;
    }
    let mut bytes = raw.iter();
    let (mut buf, mut len) = (0u64, 0);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        while len < f.bits {
            buf |= (*bytes.next()? as u64) << len;
            len += 8;
        }
        let x = (buf & ((1 << f.bits) - 1)) as u32;
        buf >>= f.bits;
        len -= f.bits;
        if x >= f.q {
            return None;
        }
        out.push(x);
    }
    (buf == 0).then_some(out)
}
fn pack_ext(poly: &[Ext], bits: usize) -> Vec<u8> {
    pack(poly.iter().flatten().copied(), bits)
}
fn unpack_ext(raw: &[u8], count: usize, f: &Field) -> Option<Vec<Ext>> {
    let flat = unpack(raw, count * EXT, f)?;
    Some(flat.as_chunks::<EXT>().0.to_vec())
}

fn node(left: &Hash, right: &Hash) -> Hash {
    read(&mut xof(&[b"srpw/1/keyproof/node", left, right]))
}

pub(crate) struct Ctx<'s> {
    s: &'s Setup,
    pub shape: Shape,
    small: Domain,
    big: Domain,
    m: usize,
}

/// Everything the prover draws.
pub(crate) struct Randomness {
    /// Per witness row, the t random coefficients.
    rho: Vec<Vec<u32>>,
    /// The blinding rows, k coefficients each.
    blind: Vec<Vec<u32>>,
    salts: Vec<[u8; SALT]>,
}

struct Committed {
    coef: Vec<Vec<u32>>,
    evals: Vec<Vec<u32>>,
    /// Heap order, leaves at n...
    nodes: Vec<Hash>,
}

impl<'s> Ctx<'s> {
    pub fn new(s: &'s Setup, shape: Shape) -> Self {
        shape.check();
        Self {
            s,
            shape,
            small: Domain::new(&s.field, shape.ell),
            big: Domain::new(&s.field, shape.h),
            m: s.k * D,
        }
    }
    fn f(&self) -> &Field {
        &self.s.field
    }
    fn shift(&self, coset: usize) -> u32 {
        self.f().pow(self.f().generator, coset as u64 + 1)
    }
    /// Column p of the code sits at a point outside the subgroup.
    fn point(&self, p: usize) -> u32 {
        self.f()
            .mul(self.shift(p / self.shape.h), self.big.w[p % self.shape.h])
    }
    /// A^T v, the map of registration.
    fn apply(&self, v: &[u32]) -> Vec<u32> {
        let polys: Vec<Poly> = v
            .as_chunks::<D>()
            .0
            .iter()
            .map(|c| c.map(|x| x as i32))
            .collect();
        let out = self.s.ring.apply(&self.s.matrix, &polys, true);
        out.into_iter().flatten().map(|x| x as u32).collect()
    }
    fn cube(&self, x: u32) -> u32 {
        let f = self.f();
        f.sub(f.mul(f.mul(x, x), x), x)
    }
    fn leaf(&self, salt: &[u8; SALT], column: impl IntoIterator<Item = u32>) -> Hash {
        let packed = pack(column, self.f().bits);
        read(&mut xof(&[b"srpw/1/keyproof/leaf", salt, &packed]))
    }

    pub fn draw(&self, rng: &mut impl XofReader) -> Randomness {
        let (f, sh) = (self.f(), self.shape);
        let mut row = |len| (0..len).map(|_| f.sample(rng)).collect::<Vec<_>>();
        let rho = (0..self.m).map(|_| row(sh.t)).collect();
        let blind = (0..BLIND).map(|_| row(sh.k())).collect();
        let salts = (0..sh.n()).map(|_| read(rng)).collect();
        Randomness { rho, blind, salts }
    }

    fn commit(&self, xs: &[Vec<u32>], rand: &Randomness) -> Committed {
        let (f, sh) = (self.f(), self.shape);
        let mut coef = Vec::with_capacity(self.m + BLIND);
        for r in 0..self.m {
            let mut row = vec![0; sh.ell];
            for (slot, x) in row.iter_mut().zip(xs) {
                *slot = x[r];
            }
            self.small.transform(f, &mut row, true);
            row.resize(sh.k(), 0);
            // Add (X^ell - 1) rho.
            for (d, &c) in rand.rho[r].iter().enumerate() {
                row[d] = f.sub(row[d], c);
                row[sh.ell + d] = c;
            }
            coef.push(row);
        }
        coef.extend(rand.blind.iter().cloned());
        let evals: Vec<Vec<u32>> = coef
            .iter()
            .map(|c| {
                (0..sh.cosets)
                    .flat_map(|i| self.big.evaluate(f, c, self.shift(i)))
                    .collect()
            })
            .collect();
        let n = sh.n();
        let mut nodes = vec![[0; 32]; 2 * n];
        for p in 0..n {
            nodes[n + p] = self.leaf(&rand.salts[p], evals.iter().map(|row| row[p]));
        }
        for i in (1..n).rev() {
            nodes[i] = node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Committed { coef, evals, nodes }
    }

    /// w, g, and whether the cubic sum vanished on S (it does exactly when
    /// the committed witness and its errors are ternary, up to the choice
    /// of gamma).
    fn respond(
        &self,
        cols: &[Vec<u32>],
        c: &Committed,
        alpha: &[Ext],
        gamma: &[Ext],
    ) -> (Vec<Ext>, Vec<Ext>, bool) {
        let (f, sh, m) = (self.f(), self.shape, self.m);
        let (k, h) = (sh.k(), sh.h);
        let blind =
            |i: usize, d: usize| -> Ext { std::array::from_fn(|l| c.coef[m + EXT * i + l][d]) };
        let w: Vec<Ext> = (0..k)
            .map(|d| {
                let mut acc = [0u64; EXT];
                for (a, row) in alpha.iter().zip(&c.coef[..m]) {
                    for l in 0..EXT {
                        acc[l] += a[l] as u64 * row[d] as u64;
                    }
                }
                let mut v = f.ext_add(&acc.map(|x| f.red(x)), &blind(0, d));
                for i in 1..4 {
                    v = f.ext_add(&v, &f.ext_mul(&alpha[m + i - 1], &blind(i, d)));
                }
                v
            })
            .collect();

        // Error rows, coefficient by coefficient: A^T is linear over Z_q.
        let mut err = vec![vec![0; k]; m];
        for (r, row) in err.iter_mut().enumerate() {
            let mut public = vec![0; sh.ell];
            for (slot, col) in public.iter_mut().zip(cols) {
                *slot = col[r];
            }
            self.small.transform(f, &mut public, true);
            row[..sh.ell].copy_from_slice(&public);
        }
        for d in 0..k {
            let v: Vec<u32> = c.coef[..m].iter().map(|row| row[d]).collect();
            for (row, x) in err.iter_mut().zip(self.apply(&v)) {
                row[d] = f.sub(row[d], x);
            }
        }

        // The cubic sum on the first coset, then its coefficients.
        let mut acc = vec![[0u64; EXT]; h];
        for r in 0..m {
            let e = self.big.evaluate(f, &err[r], self.shift(0));
            for j in 0..h {
                let (a, b) = (self.cube(c.evals[r][j]) as u64, self.cube(e[j]) as u64);
                for l in 0..EXT {
                    acc[j][l] += gamma[r][l] as u64 * a + gamma[m + r][l] as u64 * b;
                }
            }
            if r % 256 == 255 {
                for x in acc.as_flattened_mut() {
                    *x = f.red(*x) as u64;
                }
            }
        }
        let mut cubic = vec![ZERO; h];
        for l in 0..EXT {
            let lane: Vec<u32> = acc.iter().map(|a| f.red(a[l])).collect();
            for (slot, x) in cubic
                .iter_mut()
                .zip(self.big.interpolate(f, &lane, self.shift(0)))
            {
                slot[l] = x;
            }
        }
        // Divide by X^ell - 1 in place: quotient above, remainder below.
        for d in (sh.ell..h).rev() {
            cubic[d - sh.ell] = f.ext_add(&cubic[d - sh.ell], &cubic[d]);
        }
        let exact = cubic[..sh.ell].iter().all(|x| *x == ZERO);
        let mut g = cubic[sh.ell..sh.ell + sh.g_len()].to_vec();
        for i in 0..3 {
            for d in 0..k {
                let slot = &mut g[i * sh.ell + d];
                *slot = f.ext_add(slot, &blind(i + 1, d));
            }
        }
        (w, g, exact)
    }

    /// What w(eta) and Z_S(eta) g(eta) must be at column p, from the
    /// opened column alone.
    fn targets(
        &self,
        cols: &[Vec<u32>],
        alpha: &[Ext],
        gamma: &[Ext],
        p: usize,
        column: &[u32],
    ) -> (Ext, Ext) {
        let (f, sh, m) = (self.f(), self.shape, self.m);
        let eta = self.point(p);
        let eta_l = f.pow(eta, sh.ell as u64);
        let vanish = f.sub(eta_l, 1);
        let (u, masks) = column.split_at(m);
        let blind = |i: usize| -> Ext { std::array::from_fn(|l| masks[EXT * i + l]) };

        let mut acc = [0u64; EXT];
        for r in 0..m {
            for l in 0..EXT {
                acc[l] += alpha[r][l] as u64 * u[r] as u64;
            }
        }
        let mut for_w = f.ext_add(&acc.map(|x| f.red(x)), &blind(0));
        for i in 1..4 {
            for_w = f.ext_add(&for_w, &f.ext_mul(&alpha[m + i - 1], &blind(i)));
        }

        // The public columns at eta: Lagrange weights on the subgroup are
        // zeta^j (eta^ell - 1) / (ell (eta - zeta^j)).
        let scale = f.mul(vanish, f.inv(sh.ell as u32));
        let mut public = vec![0u64; m];
        for (j, col) in cols.iter().enumerate() {
            let zeta = self.small.w[j];
            let weight = f.mul(f.mul(scale, zeta), f.inv(f.sub(eta, zeta))) as u64;
            for (acc, &c) in public.iter_mut().zip(col) {
                *acc += weight * c as u64;
            }
        }
        let image = self.apply(u);
        let mut acc = [0u64; EXT];
        for r in 0..m {
            let e = f.sub(f.red(public[r]), image[r]);
            let (a, b) = (self.cube(u[r]) as u64, self.cube(e) as u64);
            for l in 0..EXT {
                acc[l] += gamma[r][l] as u64 * a + gamma[m + r][l] as u64 * b;
            }
            if r % 256 == 255 {
                acc = acc.map(|x| f.red(x) as u64);
            }
        }
        let mask = f.ext_add(
            &blind(1),
            &f.ext_add(
                &f.ext_scale(&blind(2), eta_l),
                &f.ext_scale(&blind(3), f.mul(eta_l, eta_l)),
            ),
        );
        let for_g = f.ext_add(&acc.map(|x| f.red(x)), &f.ext_scale(&mask, vanish));
        (for_w, for_g)
    }

    fn passes(&self, w: &[Ext], g: &[Ext], p: usize, targets: &(Ext, Ext)) -> bool {
        let f = self.f();
        let eta = self.point(p);
        let vanish = f.sub(f.pow(eta, self.shape.ell as u64), 1);
        f.eval_ext(w, eta) == targets.0 && f.ext_scale(&f.eval_ext(g, eta), vanish) == targets.1
    }

    /// First challenge: one coefficient per witness row and per b_i, then
    /// one per ternary constraint row.
    fn first(&self, statement: &Hash, root: &Hash) -> (Hash, Vec<Ext>, Vec<Ext>) {
        let ch: Hash = read(&mut xof(&[b"srpw/1/keyproof/ch1", statement, root]));
        let mut rng = xof(&[b"srpw/1/keyproof/combine", &ch]);
        let mut draw = |len| {
            (0..len)
                .map(|_| self.f().sample_ext(&mut rng))
                .collect::<Vec<_>>()
        };
        let alpha = draw(self.m + 3);
        let gamma = draw(2 * self.m);
        (ch, alpha, gamma)
    }
    /// Second challenge: the queried columns, distinct and ascending.
    fn second(&self, ch: &Hash, w: &[u8], g: &[u8]) -> Vec<usize> {
        let mut rng = xof(&[b"srpw/1/keyproof/ch2", ch, w, g]);
        let mut picks: Vec<usize> = (0..self.shape.t)
            .map(|_| u32::from_le_bytes(read(&mut rng)) as usize & (self.shape.n() - 1))
            .collect();
        picks.sort_unstable();
        picks.dedup();
        picks
    }

    fn column(&self, c: &Committed, p: usize) -> Vec<u32> {
        c.evals.iter().map(|row| row[p]).collect()
    }

    fn assemble(
        &self,
        c: &Committed,
        rand: &Randomness,
        w: &[u8],
        g: &[u8],
        picks: &[usize],
    ) -> Vec<u8> {
        let n = self.shape.n();
        let mut out = c.nodes[1].to_vec();
        out.extend_from_slice(w);
        out.extend_from_slice(g);
        for &p in picks {
            out.extend(pack(self.column(c, p), self.f().bits));
            out.extend(rand.salts[p]);
            let mut i = n + p;
            while i > 1 {
                out.extend(c.nodes[i ^ 1]);
                i /= 2;
            }
        }
        out
    }

    /// None if the witness is not one: the caller's keys are not what it
    /// thinks they are.
    pub fn prove(
        &self,
        statement: &Hash,
        cols: &[Vec<u32>],
        xs: &[Vec<u32>],
        seed: &Hash,
    ) -> Option<Vec<u8>> {
        let (proof, exact) = self.prove_any(statement, cols, xs, seed, |_, _| ());
        exact.then_some(proof)
    }

    /// The prover's algorithm on any witness. With a false one the
    /// remainder of the division is dropped. `adjust` may change the bytes
    /// of w and g before they are bound by the second challenge.
    pub fn prove_any(
        &self,
        statement: &Hash,
        cols: &[Vec<u32>],
        xs: &[Vec<u32>],
        seed: &Hash,
        adjust: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>),
    ) -> (Vec<u8>, bool) {
        let bits = self.f().bits;
        let rand = self.draw(&mut xof(&[b"srpw/1/keyproof/coins", statement, seed]));
        let c = self.commit(xs, &rand);
        let (ch, alpha, gamma) = self.first(statement, &c.nodes[1]);
        let (w, g, exact) = self.respond(cols, &c, &alpha, &gamma);
        let (mut w, mut g) = (pack_ext(&w, bits), pack_ext(&g, bits));
        adjust(&mut w, &mut g);
        let picks = self.second(&ch, &w, &g);
        (self.assemble(&c, &rand, &w, &g, &picks), exact)
    }

    pub fn verify(&self, statement: &Hash, cols: &[Vec<u32>], proof: &[u8]) -> bool {
        self.verified(statement, cols, proof).is_some()
    }

    fn verified(&self, statement: &Hash, cols: &[Vec<u32>], proof: &[u8]) -> Option<()> {
        let (f, sh) = (self.f(), self.shape);
        let mut rest = proof;
        let mut take = |len: usize| rest.split_off(..len);
        let root: Hash = take(32)?.try_into().unwrap();
        let w_raw = take(packed_len(sh.k() * EXT, f.bits))?;
        let g_raw = take(packed_len(sh.g_len() * EXT, f.bits))?;
        let w = unpack_ext(w_raw, sh.k(), f)?;
        let g = unpack_ext(g_raw, sh.g_len(), f)?;
        let (ch, alpha, gamma) = self.first(statement, &root);
        let depth = sh.n().trailing_zeros() as usize;
        for p in self.second(&ch, w_raw, g_raw) {
            let column = unpack(take(packed_len(self.m + BLIND, f.bits))?, self.m + BLIND, f)?;
            let salt: [u8; SALT] = take(SALT)?.try_into().unwrap();
            let mut hash = self.leaf(&salt, column.iter().copied());
            for level in 0..depth {
                let sibling: Hash = take(32)?.try_into().unwrap();
                hash = if (p >> level) & 1 == 0 {
                    node(&hash, &sibling)
                } else {
                    node(&sibling, &hash)
                };
            }
            if hash != root {
                return None;
            }
            if !self.passes(&w, &g, p, &self.targets(cols, &alpha, &gamma, p, &column)) {
                return None;
            }
        }
        rest.is_empty().then_some(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
