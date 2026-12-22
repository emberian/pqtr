//! Base-field arithmetic and a polynomial basis for proof wires.
pub type Row = Vec<u32>;
pub type E = [u32; 3];
pub const ZERO: E = [0; 3];
pub const ONE: E = [1, 0, 0];
pub fn lift(x: u32) -> E {
    [x, 0, 0]
}

#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub(crate) p: u32,
    pub(crate) d: usize,
    twist: u32,
}
impl Field {
    pub fn new(p: u32, d: usize) -> Self {
        assert!(matches!(p, 7 | 31 | 127 | 251 | 8191 | 524287));
        let mut k = Self { p, d, twist: 1 };
        // X^d - twist has no root, hence is irreducible for d=2,3.
        if d != 1 {
            assert!(matches!(d, 2 | 3) && (p - 1) % d as u32 == 0);
            k.twist = (2..p).find(|&a| k.pow(a, (p - 1) / d as u32) != 1).unwrap();
        }
        k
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
    pub fn plus(self, x: E, y: E) -> E {
        std::array::from_fn(|i| self.add(x[i], y[i]))
    }
    pub fn minus(self, x: E, y: E) -> E {
        std::array::from_fn(|i| self.sub(x[i], y[i]))
    }
    pub fn scale(self, x: E, c: u32) -> E {
        x.map(|v| self.mul(v, c))
    }
    pub fn times(self, x: E, y: E) -> E {
        let mut r = [0u64; 5];
        for i in 0..self.d {
            for j in 0..self.d {
                r[i + j] += x[i] as u64 * y[j] as u64
            }
        }
        for i in self.d..2 * self.d - 1 {
            r[i - self.d] += r[i] * self.twist as u64
        }
        std::array::from_fn(|i| {
            if i < self.d {
                (r[i] % self.p as u64) as u32
            } else {
                0
            }
        })
    }
    pub fn inverse(self, x: E) -> E {
        assert_ne!(x, ZERO);
        let mut e = (self.p as u64).pow(self.d as u32) - 2;
        let (mut r, mut b) = (ONE, x);
        while e > 0 {
            if e & 1 == 1 {
                r = self.times(r, b)
            }
            b = self.times(b, b);
            e >>= 1
        }
        r
    }
    pub fn eval(self, cs: &[E], x: E) -> E {
        cs.iter()
            .rev()
            .fold(ZERO, |s, &c| self.plus(self.times(s, x), c))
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
        for (p, d) in [(7, 1), (31, 3), (8191, 3), (524287, 2)] {
            let k = Field::new(p, d);
            for i in 1..p.min(400) {
                let mut x = [i, i - 1, k.mul(i, i)];
                x[d..].fill(0);
                assert_eq!(k.times(x, k.inverse(x)), ONE);
            }
        }
    }
    #[test]
    fn frel_quorum() {
        let c = Code::new(Field::new(31, 3), 7, 2);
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
