//! The owner sends the quotient in the monomial basis. The verification
//! map is linear over the base field until all its outputs are decoded, so
//! each validator's validity posts are a fixed linear function of the
//! column it was dealt: anyone holding that column recomputes them.
use super::*;

pub(crate) struct Domain {
    basis: Vec<Row>,
    z: Row,
}
impl Domain {
    pub fn new(k: Field, m: usize) -> Self {
        let mut z = vec![1];
        for j in 1..=m {
            z.push(0);
            for i in (1..=j).rev() {
                z[i] = k.sub(z[i - 1], k.mul(j as u32, z[i]))
            }
            z[0] = k.sub(0, k.mul(j as u32, z[0]));
        }
        let basis = (0..=m)
            .map(|j| {
                // X Z(X)/(X-j), normalized at j.
                let mut row = vec![0; m + 1];
                row[m] = 1;
                for i in (1..=m).rev() {
                    row[i - 1] = k.add(z[i - 1], k.mul(j as u32, row[i]))
                }
                let norm = k.inv(
                    row.iter()
                        .rev()
                        .fold(0, |a, &b| k.add(k.mul(j as u32, a), b)),
                );
                row.iter().map(|&x| k.mul(norm, x)).collect()
            })
            .collect();
        Self { basis, z }
    }
    fn prove(&self, k: Field, wires: &[Row; 2], sigma: [E; 2], cheat: &[u32]) -> Vec<E> {
        let m = self.z.len() - 1;
        let interp = |j: usize| {
            let mut v: Vec<_> = self.basis[0]
                .iter()
                .map(|&a| k.scale(sigma[j], a))
                .collect();
            let base = k.combine(&self.basis[1..], &wires[j]);
            for (x, c) in v.iter_mut().zip(base) {
                x[0] = k.add(x[0], c)
            }
            v
        };
        let (a, b) = (interp(0), interp(1));
        let mut prod = vec![ZERO; 2 * m + 1];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                prod[i + j] = k.plus(prod[i + j], k.times(x, y))
            }
        }
        let mut q = vec![ZERO; m + 1];
        if !cheat.is_empty() {
            // Test fixture: interpolate a false quotient at m+1 chosen points.
            for &x in cheat {
                let mut poly = vec![1];
                let mut d = 1;
                for &y in cheat {
                    if x != y {
                        d = k.mul(d, k.sub(x, y));
                        poly.push(0);
                        for j in (1..poly.len()).rev() {
                            poly[j] = k.sub(poly[j - 1], k.mul(y, poly[j]))
                        }
                        poly[0] = k.sub(0, k.mul(y, poly[0]));
                    }
                }
                let z = self.z.iter().rev().fold(0, |a, &b| k.add(k.mul(x, a), b));
                let value = k.scale(k.eval(&prod, lift(x)), k.inv(k.mul(d, z)));
                for (a, c) in q.iter_mut().zip(poly) {
                    *a = k.plus(*a, k.scale(value, c))
                }
            }
        } else {
            for i in (0..=m).rev() {
                let c = prod[m + i];
                q[i] = c;
                for (v, &z) in prod[i..].iter_mut().zip(&self.z) {
                    *v = k.minus(*v, k.scale(c, z))
                }
            }
        }
        q
    }
    fn weights(&self, k: Field, t: E) -> (Vec<E>, E) {
        let m = self.z.len() - 1;
        let mut prefix = vec![ONE];
        for i in 0..=m {
            prefix.push(k.times(prefix[i], k.minus(t, lift(i as u32))))
        }
        let mut tail = ONE;
        let mut lag = vec![ZERO; m + 1];
        let mut z = ONE;
        for i in (0..=m).rev() {
            lag[i] = k.scale(k.times(prefix[i], tail), self.basis[i][m]);
            if i == 0 {
                z = tail
            }
            tail = k.times(tail, k.minus(t, lift(i as u32)));
        }
        (lag, z)
    }
}

/// The owner's private proof state, kept only for the forced-tape
/// construction of the exact view tests.
pub(crate) struct Proving {
    wires: [Row; 2],
    coeffs: Row,
    sigma_pos: usize,
    cheat: Vec<u32>,
}

/// One order's sharings, one row per coordinate over the validators, in
/// column order: w, supply, quantity and bits (blocks), pad, proof, mask.
pub(crate) struct Dealt {
    pub i: usize,
    pub w: Vec<Row>,
    pub supply: Row,
    pub qty: Option<Row>,
    pub bits: Vec<Row>,
    pub pad: Row,
    pub pi: Vec<Row>,
    pub mu: Vec<Row>,
    pub pad_pos: usize,
    pub mu_pos: usize,
    pub coef: E,
    pub mine: bool,
    proving: Option<Proving>,
}
impl Dealt {
    pub fn plain(i: usize, w: Vec<Row>, supply: Row) -> Self {
        Self {
            i,
            w,
            supply,
            qty: None,
            bits: vec![],
            pad: vec![],
            pi: vec![],
            mu: vec![],
            pad_pos: 0,
            mu_pos: 0,
            coef: ZERO,
            mine: false,
            proving: None,
        }
    }
    fn rows_mut(&mut self) -> Vec<&mut Row> {
        let mut v: Vec<&mut Row> = self.w.iter_mut().collect();
        v.push(&mut self.supply);
        v.extend(self.qty.iter_mut());
        v.extend(self.bits.iter_mut());
        v.push(&mut self.pad);
        v.extend(self.pi.iter_mut());
        v.extend(self.mu.iter_mut());
        v
    }
    pub fn coordinates(&mut self) -> usize {
        self.rows_mut().len()
    }
    pub fn column(&mut self, j: usize) -> Row {
        self.rows_mut().into_iter().map(|r| r[j]).collect()
    }
    pub fn set_column(&mut self, j: usize, col: &[u32]) {
        for (r, &v) in self.rows_mut().into_iter().zip(col) {
            r[j] = v
        }
    }
    /// The same shape, holding one validator's column only.
    pub fn single(&self, col: &[u32]) -> Self {
        let mut it = col.iter().map(|&v| vec![v]);
        let mut take = |n: usize| -> Vec<Row> { (0..n).map(|_| it.next().unwrap()).collect() };
        let w = take(self.w.len());
        let supply = take(1).pop().unwrap();
        let qty = take(self.qty.iter().count()).pop();
        let bits = take(self.bits.len());
        let pad = take(1).pop().unwrap();
        let pi = take(self.pi.len());
        let mu = take(self.mu.len());
        Self {
            w,
            supply,
            qty,
            bits,
            pad,
            pi,
            mu,
            proving: None,
            ..Self::plain(self.i, vec![], vec![])
        }
    }
}

/// Flatten the d coordinates of each extension-valued wire for Shamir sharing.
fn flatten(k: Field, cs: &[E]) -> Row {
    cs.iter().flat_map(|c| c[..k.d].iter().copied()).collect()
}
fn ext_dot(k: Field, rows: &[Row], coefs: &[E]) -> Vec<Row> {
    let mut weights = vec![vec![]; k.d];
    for &c in coefs {
        for j in 0..k.d {
            let mut unit = ZERO;
            unit[j] = 1;
            let a = k.times(c, unit);
            for (w, &v) in weights.iter_mut().zip(&a) {
                w.push(v)
            }
        }
    }
    weights.iter().map(|cs| k.combine(rows, cs)).collect()
}

/// The beacon's challenge for one order: the point, its Lagrange weights at
/// the gate nodes, Z(t), and the degree-check coefficient.
pub(crate) struct Challenge {
    pub t: E,
    pub lag: Vec<E>,
    pub z: E,
    pub lam: E,
}

/// Every validity opening of one order as rows over the dealing's width, in
/// posting order: f(t), g(t), Q(t), the zeros, the degree check. Also the
/// degree check's coefficient on the pad.
pub(crate) fn outputs(k: Field, levels: usize, d: &Dealt, c: &Challenge) -> (Vec<(&'static str, Vec<Row>)>, E) {
    let width = d.supply.len();
    let one = vec![1; width];
    let qty = d.qty.clone().unwrap_or_else(|| one.clone());
    let b = d.bits.len();
    let m = levels + 1 + b;
    let mut inputs: Vec<Row> = d.w.clone();
    inputs.push(d.supply.clone());
    inputs.extend(d.bits.iter().cloned());
    let mut outputs = vec![];
    for j in 0..2 {
        let mut f = ext_dot(k, &d.pi[j * k.d..(j + 1) * k.d], &c.lag[..1]);
        for (a, row) in f.iter_mut().enumerate() {
            let cs: Row = c.lag[1..].iter().map(|x| x[a]).collect();
            k.axpy(row, 1, &k.combine(&inputs, &cs));
            if j == 1 {
                let sum = |s: &[u32]| s.iter().fold(0, |x, &y| k.sub(x, y));
                k.axpy(row, sum(&cs[..=levels]), &qty);
                k.axpy(row, sum(&cs[levels + 1..]), &one);
            }
        }
        outputs.push((if j == 0 { "f" } else { "g" }, f))
    }
    let mut powers = vec![ONE];
    for j in 0..m {
        powers.push(k.times(powers[j], c.t))
    }
    outputs.push(("q", ext_dot(k, &d.pi[2 * k.d..], &powers)));
    let mut sum = vec![0; width];
    for r in &d.w {
        k.axpy(&mut sum, 1, r)
    }
    k.axpy(&mut sum, k.p - 1, &qty);
    outputs.push(("sum", vec![sum]));
    if b > 0 {
        let mut check = qty.clone();
        for (j, x) in d.bits.iter().enumerate() {
            k.axpy(&mut check, k.p - (1 << j), x)
        }
        outputs.push(("bits", vec![check]));
        inputs.push(qty);
    }
    // Compress every BASE coordinate, including extension limbs.
    inputs.push(d.pad.clone());
    let pad_index = inputs.len() - 1;
    inputs.extend(d.pi.iter().cloned());
    let mut power = c.lam;
    let mut cs = vec![];
    let mut coef = ZERO;
    for j in 0..inputs.len() {
        if j == pad_index {
            coef = power
        }
        cs.push(power);
        power = k.times(power, c.lam)
    }
    let mut degree = d.mu.clone();
    for (j, row) in degree.iter_mut().enumerate() {
        k.axpy(row, 1, &k.combine(&inputs, &cs.iter().map(|x| x[j]).collect::<Row>()));
    }
    outputs.push(("degree", degree));
    (outputs, coef)
}

/// Accept the decoded values of one order's outputs: Z(t) Q(t) = f(t) g(t)
/// and the zeros are zero.
pub(crate) fn accepts(k: Field, values: &[E], z: E) -> bool {
    k.times(values[0], values[1]) == k.times(z, values[2])
        && values[3..values.len() - 1].iter().all(|&x| x == ZERO)
}

impl Engine {
    fn point(&mut self, min: usize) -> E {
        if let Some(x) = self.fixture.script.pop() {
            return x;
        }
        let k = self.k;
        let beacon = self.beacon.as_mut().expect("the beacon is opened first");
        loop {
            let mut x = ZERO;
            for v in &mut x[..k.d] {
                *v = beacon.next(k)
            }
            if x[1..] != [0, 0] || x[0] as usize >= min {
                return x;
            }
        }
    }
    pub(crate) fn challenge(&mut self, dom: &Domain) -> Challenge {
        let m = dom.z.len() - 1;
        let t = self.point(m + 1);
        let lam = self.point(1);
        let (lag, z) = dom.weights(self.k, t);
        Challenge { t, lag, z, lam }
    }
    fn draw_ext(&mut self) -> E {
        let mut x = ZERO;
        for v in &mut x[..self.k.d] {
            *v = self.draw()
        }
        x
    }
    /// The owner's dealing: every coordinate and the proof, shared. Nothing
    /// here depends on the beacon, which is drawn after delivery.
    pub(crate) fn deal(&mut self, i: usize, o: &Order, dom: &Domain) -> Result<Dealt> {
        let k = self.k;
        let b = self.cfg.bits;
        let levels = self.cfg.levels;
        if o.w.len() != levels
            || o.bits.len() != b
            || o.supply >= k.p
            || o.quantity >= k.p
            || (b == 0 && o.quantity != 1)
            || o.w.iter().chain(&o.bits).any(|&v| v >= k.p)
        {
            return Err(Error::Invalid);
        }
        let start = self.tape.len();
        let mut w: Vec<_> = o.w.iter().map(|&x| self.share(x)).collect();
        for &j in &o.split {
            // Toy split: the two lines agree at member 2.
            let a = k.mul(k.sub(2, j as u32 + 1), k.inv(2));
            w[1][j] = k.sub(w[1][j], a);
            w[3][j] = k.add(w[3][j], a)
        }
        let supply = self.share(o.supply);
        let qty = (b > 0).then(|| self.share(o.quantity));
        let bits: Vec<_> = o.bits.iter().map(|&x| self.share(x)).collect();
        let pad_pos = self.tape.len();
        let rho = self.draw();
        let pad = self.share(rho);
        self.pads.push(rho);
        let mut deal = Dealt {
            i,
            w,
            supply,
            qty,
            bits,
            pad,
            pi: vec![],
            mu: vec![],
            pad_pos,
            mu_pos: 0,
            coef: ZERO,
            mine: o.mine,
            proving: None,
        };
        if self.fixture.skip {
            return Ok(deal);
        }
        let left: Row =
            o.w.iter()
                .copied()
                .chain([o.supply])
                .chain(o.bits.iter().copied())
                .collect();
        let right = left
            .iter()
            .enumerate()
            .map(|(j, &x)| k.sub(x, if j <= levels { o.quantity } else { 1 }))
            .collect();
        let wires = [left, right];
        let sigma_pos = self.tape.len();
        let sigma = [self.draw_ext(), self.draw_ext()];
        deal.mu_pos = self.tape.len();
        let mu = self.draw_ext();
        let mut coeffs = flatten(k, &sigma);
        coeffs.extend(flatten(k, &dom.prove(k, &wires, sigma, &o.cheat)));
        deal.pi = coeffs.iter().map(|&x| self.share(x)).collect();
        deal.mu = mu[..k.d].iter().map(|&x| self.share(x)).collect();
        if o.mine {
            self.view.owner.extend(&self.tape[start..])
        }
        deal.proving = Some(Proving {
            wires,
            coeffs,
            sigma_pos,
            cheat: o.cheat.clone(),
        });
        Ok(deal)
    }

    /// One order's validity openings under the beacon's challenge. `base`
    /// is the number of openings before this order's in the round.
    pub(crate) fn validity_rows(
        &mut self,
        d: &mut Dealt,
        dom: &Domain,
        c: &Challenge,
        base: usize,
    ) -> Vec<(&'static str, Vec<Row>)> {
        let k = self.k;
        let forced = self.fixture.forced.is_some() && !d.mine;
        if forced && let Some(pv) = &d.proving {
            // Construct a second private tape. Recompute the quotient with
            // the translated zeros, holding C's proof shares fixed.
            let mut sigma = [ZERO; 2];
            let want = self.fixture.forced.as_ref().unwrap();
            for (j, s) in sigma.iter_mut().enumerate() {
                let pos = self.view.posts.len() + base + j * k.d;
                let mut target = ZERO;
                target[..k.d].copy_from_slice(&want[pos..pos + k.d]);
                for (&x, &l) in pv.wires[j].iter().zip(&c.lag[1..]) {
                    target = k.minus(target, k.scale(l, x))
                }
                *s = k.times(target, k.inverse(c.lag[0]));
            }
            let mut coeffs = flatten(k, &sigma);
            coeffs.extend(flatten(k, &dom.prove(k, &pv.wires, sigma, &pv.cheat)));
            let (sp, mp) = (pv.sigma_pos, d.mu_pos);
            self.tape[sp..mp].copy_from_slice(&flatten(k, &sigma));
            let old = std::mem::replace(&mut d.proving.as_mut().unwrap().coeffs, coeffs.clone());
            for ((row, o), new) in d.pi.iter_mut().zip(old).zip(coeffs) {
                let delta = k.sub(new, o);
                for (x, w) in row.iter_mut().zip(&self.weights) {
                    *x = k.add(*x, k.mul(delta, w[0]))
                }
            }
        }
        let (mut outs, coef) = outputs(k, self.cfg.levels, d, c);
        d.coef = coef;
        if forced {
            let b = usize::from(self.cfg.bits > 0);
            let degree = &mut outs.last_mut().unwrap().1;
            let mut rows = std::mem::take(degree);
            for (j, row) in rows.iter_mut().enumerate() {
                let delta = self.delta(row, base + 3 * k.d + 1 + b + j);
                self.shift(row, d.mu_pos + j, delta);
            }
            outs.last_mut().unwrap().1 = rows;
        }
        outs
    }
}
