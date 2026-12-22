//! Prime-field arithmetic and Shamir decoding.
pub type Row = Vec<u32>;

#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub(crate) p: u32,
}
impl Field {
    pub fn new(p: u32) -> Self {
        assert!(matches!(p, 7 | 31 | 127 | 251 | 8191 | 524287));
        Self { p }
    }
    pub fn add(self, x: u32, y: u32) -> u32 {
        let t = x + y;
        if t >= self.p { t - self.p } else { t }
    }
    pub fn sub(self, x: u32, y: u32) -> u32 {
        if x >= y { x - y } else { x + self.p - y }
    }
    pub fn mul(self, x: u32, y: u32) -> u32 {
        (x as u64 * y as u64 % self.p as u64) as u32
    }
    pub fn pow(self, mut x: u32, mut e: u32) -> u32 {
        let mut r = 1;
        while e > 0 {
            if e & 1 == 1 {
                r = self.mul(r, x)
            }
            x = self.mul(x, x);
            e >>= 1
        }
        r
    }
    pub fn inv(self, x: u32) -> u32 {
        assert_ne!(x, 0);
        self.pow(x, self.p - 2)
    }
    pub fn dot(self, x: &[u32], y: &[u32]) -> u32 {
        debug_assert_eq!(x.len(), y.len());
        (x.iter()
            .zip(y)
            .map(|(&a, &b)| a as u64 * b as u64)
            .sum::<u64>()
            % self.p as u64) as u32
    }
    pub fn axpy(self, out: &mut [u32], c: u32, x: &[u32]) {
        debug_assert_eq!(out.len(), x.len());
        for (a, &b) in out.iter_mut().zip(x) {
            *a = self.add(*a, self.mul(c, b))
        }
    }
    pub fn combine(self, rows: &[Row], cs: &[u32]) -> Row {
        assert_eq!(rows.len(), cs.len());
        let mut acc = vec![0u64; rows[0].len()];
        for (r, &c) in rows.iter().zip(cs) {
            for (a, &b) in acc.iter_mut().zip(r) {
                *a += b as u64 * c as u64
            }
        }
        acc.into_iter()
            .map(|a| (a % self.p as u64) as u32)
            .collect()
    }
    pub fn lagrange(self, xs: &[u32], at: u32) -> Row {
        xs.iter()
            .map(|&x| {
                let (mut a, mut b) = (1, 1);
                for &y in xs {
                    if x != y {
                        a = self.mul(a, self.sub(at, y));
                        b = self.mul(b, self.sub(x, y))
                    }
                }
                self.mul(a, self.inv(b))
            })
            .collect()
    }
}

/// The extension K[X]/(X^d - g) with at least `bits` bits. g generates the
/// multiplicative group of K, every prime factor of d divides p - 1, and 4
/// does not divide d unless p = 1 mod 4; then X^d - g is irreducible (Lidl
/// and Niederreiter, Finite Fields, Theorem 3.75) and this is the field of
/// p^d elements. An element is its d coordinates, the constant first.
#[derive(Clone, Copy, Debug)]
pub struct Ext {
    pub k: Field,
    pub d: usize,
    g: u32,
}
/// An element of an [Ext].
pub type Wide = Vec<u32>;

fn prime_factors(mut n: u32) -> Vec<u32> {
    let mut out = vec![];
    let mut q = 2;
    while q * q <= n {
        if n.is_multiple_of(q) {
            out.push(q);
            while n.is_multiple_of(q) {
                n /= q
            }
        }
        q += 1
    }
    if n > 1 {
        out.push(n)
    }
    out
}

impl Ext {
    pub fn new(k: Field, bits: u32) -> Self {
        let p = k.p;
        let qs = prime_factors(p - 1);
        let g = (2..p)
            .find(|&g| qs.iter().all(|&q| k.pow(g, (p - 1) / q) != 1))
            .expect("a generator");
        let least = (bits as f64 / (p as f64).log2()).ceil() as usize;
        let fits = |d: &usize| {
            prime_factors(*d as u32).iter().all(|q| qs.contains(q))
                && (!d.is_multiple_of(4) || p % 4 == 1)
        };
        let d = (least.max(2)..).find(fits).expect("a degree");
        Self { k, d, g }
    }
    pub fn embed(&self, x: u32) -> Wide {
        let mut out = vec![0; self.d];
        out[0] = x;
        out
    }
    /// Whether the element lies in K.
    pub fn in_base(&self, a: &[u32]) -> bool {
        a[1..].iter().all(|&x| x == 0)
    }
    pub fn sub(&self, a: &[u32], b: &[u32]) -> Wide {
        a.iter().zip(b).map(|(&x, &y)| self.k.sub(x, y)).collect()
    }
    /// 2d - 1 unreduced coordinates to d reduced ones: X^d = g.
    pub fn reduce(&self, acc: &[u64]) -> Wide {
        let p = self.k.p as u64;
        (0..self.d)
            .map(|i| {
                let high = acc.get(i + self.d).map_or(0, |&h| h % p);
                ((acc[i] % p + high * self.g as u64) % p) as u32
            })
            .collect()
    }
    pub fn mul(&self, a: &[u32], b: &[u32]) -> Wide {
        let mut acc = vec![0u64; 2 * self.d - 1];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                acc[i + j] += x as u64 * y as u64
            }
        }
        self.reduce(&acc)
    }
    /// The Lagrange coefficients at `at` for the nodes 1..=m of K.
    pub fn lagrange(&self, m: usize, at: &[u32]) -> Vec<Wide> {
        let k = self.k;
        // (at - j) for every node, and the products of all but one.
        let terms: Vec<Wide> = (1..=m as u32)
            .map(|j| self.sub(at, &self.embed(j)))
            .collect();
        let mut before = vec![self.embed(1)];
        for t in &terms {
            before.push(self.mul(before.last().unwrap(), t))
        }
        let mut after = self.embed(1);
        let mut out = vec![vec![]; m];
        for j in (0..m).rev() {
            let num = self.mul(&before[j], &after);
            let mut den = 1;
            for i in 0..m {
                if i != j {
                    den = k.mul(den, k.sub(j as u32 + 1, i as u32 + 1))
                }
            }
            let inv = k.inv(den);
            out[j] = num.iter().map(|&x| k.mul(x, inv)).collect();
            after = self.mul(&after, &terms[j]);
        }
        out
    }
    /// The inverse, by solving a * x = 1 over K. For tests and fixtures.
    pub fn inv(&self, a: &[u32]) -> Option<Wide> {
        let (k, d) = (self.k, self.d);
        // Column j of the matrix is a * X^j; the augmented column is 1.
        let cols: Vec<Wide> = (0..d)
            .map(|j| {
                let mut x = vec![0; d];
                x[j] = 1;
                self.mul(a, &x)
            })
            .collect();
        let mut m: Vec<Row> = (0..d)
            .map(|i| {
                cols.iter()
                    .map(|c| c[i])
                    .chain([u32::from(i == 0)])
                    .collect()
            })
            .collect();
        for col in 0..d {
            let piv = (col..d).find(|&r| m[r][col] != 0)?;
            m.swap(col, piv);
            let inv = k.inv(m[col][col]);
            for x in &mut m[col] {
                *x = k.mul(*x, inv)
            }
            let row = m[col].clone();
            for (r, line) in m.iter_mut().enumerate() {
                if r != col {
                    let c = k.sub(0, line[col]);
                    k.axpy(line, c, &row)
                }
            }
        }
        Some(m.iter().map(|r| r[d]).collect())
    }
}

/// Evaluate a polynomial given its values at the first degree+1 points.
/// Check all remaining positions, including for degree 2f offline
/// broadcasts. The points are the parties' Shamir points: 1..=n, or the
/// points of the parties still taking part.
pub struct Code {
    pub k: Field,
    xs: Row,
    weights: Vec<Row>,
    t: usize,
}
impl Code {
    pub fn new(k: Field, n: usize, degree: usize) -> Self {
        Self::on(k, &(1..=n as u32).collect::<Row>(), degree)
    }
    pub fn on(k: Field, xs: &[u32], degree: usize) -> Self {
        assert!(degree < xs.len() && xs.iter().all(|&x| x > 0 && x < k.p));
        let t = degree + 1;
        let weights = std::iter::once(0)
            .chain(xs[t..].iter().copied())
            .map(|x| k.lagrange(&xs[..t], x))
            .collect();
        Self {
            k,
            xs: xs.to_vec(),
            weights,
            t,
        }
    }
    pub fn checked(&self, y: &[u32]) -> Option<u32> {
        let (a, b) = y.split_at(self.t);
        assert_eq!(b.len() + 1, self.weights.len());
        for (w, &v) in self.weights[1..].iter().zip(b) {
            if self.k.dot(w, a) != v {
                return None;
            }
        }
        Some(self.k.dot(&self.weights[0], a))
    }
    // n>=3f+1 points. With m present posts, accept at most m-(2f+1)
    // disagreements. Missing messages do not lower the quorum.
    pub fn decode(&self, posts: &[Option<u32>]) -> Option<(u32, Vec<usize>)> {
        let k = self.k;
        let f = self.t - 1;
        assert_eq!(posts.len(), self.xs.len());
        let (xs, ys): (Row, Row) = posts
            .iter()
            .zip(&self.xs)
            .filter_map(|(&v, &x)| Some((x, v?)))
            .unzip();
        let e = xs.len().checked_sub(2 * f + 1)?;
        if xs.len() == self.xs.len()
            && let Some(s) = self.checked(&ys)
        {
            return Some((s, vec![]));
        }
        // Berlekamp-Welch: Q(x_i)=y_i E(x_i), E monic of degree e.
        let q = f + e + 1;
        let cols = q + e;
        let mut a: Vec<Row> = xs
            .iter()
            .zip(&ys)
            .map(|(&x, &y)| {
                let mut r = vec![1; cols + 1];
                for j in 1..q {
                    r[j] = k.mul(r[j - 1], x)
                }
                for j in 0..e {
                    r[q + j] = k.sub(0, k.mul(y, r[j]))
                }
                r[cols] = k.mul(y, r[e]);
                r
            })
            .collect();
        let mut piv = vec![];
        for j in 0..cols {
            let r = piv.len();
            let Some(i) = (r..a.len()).find(|&i| a[i][j] != 0) else {
                continue;
            };
            a.swap(i, r);
            let inv = k.inv(a[r][j]);
            for x in &mut a[r][j..] {
                *x = k.mul(*x, inv)
            }
            let row = a[r].clone();
            for (i, line) in a.iter_mut().enumerate() {
                if i != r {
                    let c = k.sub(0, line[j]);
                    k.axpy(&mut line[j..], c, &row[j..])
                }
            }
            piv.push(j);
        }
        let mut z = vec![0; cols];
        for (i, j) in piv.into_iter().enumerate() {
            z[j] = a[i][cols]
        }
        let mut locator = z.split_off(q);
        locator.push(1);
        let mut poly = vec![0; f + 1];
        for d in (e..q).rev() {
            poly[d - e] = z[d];
            let c = k.sub(0, z[d]);
            k.axpy(&mut z[d - e..=d], c, &locator)
        }
        // Re-evaluate independently, even on inconsistent systems.
        let bad: Vec<_> = posts
            .iter()
            .zip(&self.xs)
            .enumerate()
            .filter_map(|(i, (&y, &x))| {
                let v = poly.iter().rev().fold(0, |a, &b| k.add(k.mul(a, x), b));
                (y? != v).then_some(i)
            })
            .collect();
        (bad.len() <= e).then_some((poly[0], bad))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frel_fields() {
        for p in [7, 31, 8191, 524287] {
            let k = Field::new(p);
            for x in 1..p.min(400) {
                assert_eq!(k.mul(x, k.inv(x)), 1);
            }
        }
    }
    /// At toy size every nonzero element has an inverse, so the binomial
    /// is irreducible there; the degree is the least one the rule allows.
    #[test]
    fn frel_extension_is_a_field() {
        for (p, bits, d) in [(7, 5, 2), (7, 8, 3), (31, 9, 2), (31, 12, 3)] {
            let e = Ext::new(Field::new(p), bits);
            assert_eq!(e.d, d);
            let mut count = 0;
            for x in 1..p.pow(d as u32) {
                let a: Wide = (0..d as u32).map(|i| x / p.pow(i) % p).collect();
                let b = e.inv(&a).expect("no zero divisor");
                assert_eq!(e.mul(&a, &b), e.embed(1));
                count += 1
            }
            assert_eq!(count, p.pow(d as u32) - 1);
        }
        // The degrees in use: 13 * 13 bits and 9 * 19 bits, both over 2^136.
        assert_eq!(Ext::new(Field::new(8191), 136).d, 13);
        assert_eq!(Ext::new(Field::new(524287), 136).d, 9);
        assert_eq!(Ext::new(Field::new(127), 136).d, 21);
        // Interpolation through the nodes: the coefficients at a node are
        // that node's indicator, and they sum to one anywhere.
        let e = Ext::new(Field::new(31), 9);
        let at = vec![5, 17];
        let l = e.lagrange(4, &at);
        let sum = l
            .iter()
            .fold(e.embed(0), |s, x| e.sub(&s, &e.sub(&e.embed(0), x)));
        assert_eq!(sum, e.embed(1));
        // A polynomial of degree 3 over K is recovered at the point.
        let poly = |x: &Wide| -> Wide {
            let x2 = e.mul(x, x);
            let x3 = e.mul(&x2, x);
            let add = |a: &Wide, b: &Wide| e.sub(a, &e.sub(&e.embed(0), b));
            add(
                &add(&e.embed(4), &e.mul(&e.embed(7), x)),
                &add(&e.mul(&e.embed(2), &x2), &e.mul(&e.embed(9), &x3)),
            )
        };
        let mut got = e.embed(0);
        for (j, c) in l.iter().enumerate() {
            let term = e.mul(c, &poly(&e.embed(j as u32 + 1)));
            got = e.sub(&got, &e.sub(&e.embed(0), &term))
        }
        assert_eq!(got, poly(&at));
        assert_eq!(e.lagrange(4, &e.embed(3))[2], e.embed(1));
    }
    #[test]
    fn frel_quorum() {
        let c = Code::new(Field::new(31), 7, 2);
        let mut posts = vec![Some(9); 7];
        posts[1] = None;
        posts[3] = Some(10);
        assert_eq!(c.decode(&posts), Some((9, vec![3])));
        posts[4] = None;
        assert_eq!(c.decode(&posts), None);
        posts[4] = Some(9);
        posts[1] = Some(7);
        assert_eq!(c.decode(&posts), Some((9, vec![1, 3])));
    }
}
