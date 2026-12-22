//! The owner sends the quotient in the monomial basis. The verification
//! map is linear over the base field until all its outputs are decoded.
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

pub(crate) struct Dealt {
    pub i: usize,
    pub w: Vec<Row>,
    pub supply: Row,
    pub pad: Row,
    pub pad_pos: usize,
    pub mu_pos: usize,
    pub coef: E,
    pub mine: bool,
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
impl Engine {
    fn point(&mut self, min: usize) -> E {
        if let Some(x) = self.fixture.script.pop() {
            return x;
        }
        loop {
            let mut x = ZERO;
            for v in &mut x[..self.k.d] {
                *v = self.beacon.next(self.k)
            }
            if x[1..] != [0, 0] || x[0] as usize >= min {
                return x;
            }
        }
    }
    fn draw_ext(&mut self) -> E {
        let mut x = ZERO;
        for v in &mut x[..self.k.d] {
            *v = self.draw()
        }
        x
    }
    pub(crate) fn deal(&mut self, i: usize, o: &Order, dom: &Domain) -> Result<Dealt> {
        let k = self.k;
        let b = self.cfg.bits;
        let levels = self.cfg.levels;
        let m = levels + 1 + b;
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
        let qty = if b == 0 {
            self.constant(1)
        } else {
            self.share(o.quantity)
        };
        let bits: Vec<_> = o.bits.iter().map(|&x| self.share(x)).collect();
        let pad_pos = self.tape.len();
        let rho = self.draw();
        let pad = self.share(rho);
        self.pads.push(rho);
        let mut deal = Dealt {
            i,
            w,
            supply,
            pad,
            pad_pos,
            mu_pos: 0,
            coef: ZERO,
            mine: o.mine,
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
        let mut sigma = [self.draw_ext(), self.draw_ext()];
        let mu_pos = self.tape.len();
        deal.mu_pos = mu_pos;
        let mu = self.draw_ext();
        let proof = |s: [E; 2]| {
            let mut v = flatten(k, &s);
            v.extend(flatten(k, &dom.prove(k, &wires, s, &o.cheat)));
            v
        };
        let mut coeffs = proof(sigma);
        let mut pi: Vec<_> = coeffs.iter().map(|&x| self.share(x)).collect();
        let mu_sh: Vec<_> = mu[..k.d].iter().map(|&x| self.share(x)).collect();
        if o.mine {
            self.view.owner.extend(&self.tape[start..])
        }
        // Only now sample the independent beacon for this order.
        let t = self.point(m + 1);
        let lam = self.point(1);
        let (lag, z) = dom.weights(k, t);
        if let Some(want) = &self.fixture.forced
            && !o.mine
        {
            // Construct a second private tape. Recompute the quotient
            // with the translated zeros, holding C's proof shares fixed.
            for j in 0..2 {
                let pos = self.view.posts.len() + j * k.d;
                let mut target = ZERO;
                target[..k.d].copy_from_slice(&want[pos..pos + k.d]);
                for (&x, &c) in wires[j].iter().zip(&lag[1..]) {
                    target = k.minus(target, k.scale(c, x))
                }
                sigma[j] = k.times(target, k.inverse(lag[0]));
            }
            self.tape[sigma_pos..mu_pos].copy_from_slice(&flatten(k, &sigma));
            for ((row, old), new) in pi.iter_mut().zip(&mut coeffs).zip(proof(sigma)) {
                let delta = k.sub(new, *old);
                *old = new;
                for (x, w) in row.iter_mut().zip(&self.weights) {
                    *x = k.add(*x, k.mul(delta, w[0]))
                }
            }
        }
        let mut inputs = deal.w.clone();
        inputs.push(deal.supply.clone());
        inputs.extend(bits.iter().cloned());
        let mut outputs = vec![];
        for j in 0..2 {
            let mut f = ext_dot(k, &pi[j * k.d..(j + 1) * k.d], &lag[..1]);
            for (a, row) in f.iter_mut().enumerate() {
                let cs: Row = lag[1..].iter().map(|x| x[a]).collect();
                k.axpy(row, 1, &k.combine(&inputs, &cs));
                if j == 1 {
                    let sum = |s: &[u32]| s.iter().fold(0, |x, &y| k.sub(x, y));
                    k.axpy(row, sum(&cs[..=levels]), &qty);
                    k.axpy(row, sum(&cs[levels + 1..]), &self.constant(1));
                }
            }
            outputs.push((if j == 0 { "f" } else { "g" }, f))
        }
        let mut powers = vec![ONE];
        for j in 0..m {
            powers.push(k.times(powers[j], t))
        }
        outputs.push(("q", ext_dot(k, &pi[2 * k.d..], &powers)));
        outputs.push(("sum", vec![self.sub(&self.sum(&deal.w), &qty)]));
        if b > 0 {
            let mut check = qty.clone();
            for (j, x) in bits.iter().enumerate() {
                k.axpy(&mut check, k.p - (1 << j), x)
            }
            outputs.push(("bits", vec![check]));
            inputs.push(qty);
        }
        // Compress every BASE coordinate, including extension limbs.
        inputs.push(deal.pad.clone());
        let pad_index = inputs.len() - 1;
        inputs.extend(pi);
        let mut power = lam;
        let mut cs = vec![];
        for j in 0..inputs.len() {
            if j == pad_index {
                deal.coef = power
            }
            cs.push(power);
            power = k.times(power, lam)
        }
        let mut degree = mu_sh;
        for (j, row) in degree.iter_mut().enumerate() {
            k.axpy(
                row,
                1,
                &k.combine(&inputs, &cs.iter().map(|x| x[j]).collect::<Row>()),
            );
            if !o.mine && self.fixture.forced.is_some() {
                let delta = self.delta(row, 3 * k.d + 1 + usize::from(b > 0) + j);
                self.shift(row, mu_pos + j, delta);
            }
        }
        outputs.push(("degree", degree));
        let mut values = vec![];
        let mut error = None;
        for (name, rows) in outputs {
            let mut v = ZERO;
            for (j, row) in rows.iter().enumerate() {
                match self.post(1, name, i, row) {
                    Ok((x, bad)) => {
                        v[j] = x;
                        for member in bad {
                            // Ideal ticket adjudication: reproduce the post
                            // from this member's dealt share only.
                            if !self.fixture.wrong.contains(&member) {
                                self.stats.exposed.push((i, member as Member + 1));
                                error = Some(Error::Inconsistent)
                            }
                        }
                    }
                    Err(Error::Forcing) => return Err(Error::Forcing),
                    Err(e) => error = Some(e),
                }
            }
            values.push(v)
        }
        if let Some(e) = error {
            return Err(e);
        }
        if k.times(values[0], values[1]) != k.times(z, values[2])
            || values[3..values.len() - 1].iter().any(|&x| x != ZERO)
        {
            return Err(Error::Invalid);
        }
        Ok(deal)
    }
}
