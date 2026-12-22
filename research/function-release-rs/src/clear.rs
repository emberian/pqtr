use super::*;
use proof::{Dealt, Domain};

impl Engine {
    pub(crate) fn run(&mut self, orders: &[Order]) -> Result<Outcome> {
        let Config { levels, bits, .. } = self.cfg;
        let max = if bits == 0 { 1 } else { (1 << bits) - 1 };
        if orders.len().max(1) * max > self.k.p as usize / 2 {
            return Err(Error::Invalid);
        }
        let dom = Domain::new(self.k, levels + 1 + bits);
        let mut live = vec![];
        self.stats.padded = vec![None; orders.len()];
        for (i, o) in orders.iter().enumerate() {
            match self.deal(i, o, &dom) {
                Ok(d) => live.push(d),
                Err(Error::Forcing) => return Err(Error::Forcing),
                Err(e) => {
                    self.pads.resize(i + 1, 0);
                    self.stats.rejected.push((i, e))
                }
            }
        }
        let bound = (live.len().max(1) * max) as u32;
        let price = self.search(&live, bound)?;
        self.stats.price = price;
        self.allocate(live, bound, price)?;
        Ok(std::mem::take(&mut self.stats))
    }
    // Strict demand minus supply. Never post this row.
    fn excess(&self, live: &[Dealt], price: usize) -> Row {
        let mut ex = self.constant(0);
        for d in live {
            self.k.axpy(&mut ex, 1, &self.sum(&d.w[price + 1..]));
            self.k.axpy(&mut ex, self.k.p - 1, &d.supply)
        }
        ex
    }
    pub(crate) fn search(&mut self, live: &[Dealt], bound: u32) -> Result<usize> {
        let (mut lo, mut hi) = (0, self.cfg.levels - 1);
        for i in 0..self.cfg.levels.ilog2() as usize {
            let round = 2 + 3 * i;
            let mid = (lo + hi) / 2;
            let x = self.excess(live, mid);
            let bit = if self.fixture.leak {
                let v = self.open(round, "excess", i, &x)?;
                (v > 0 && v <= self.k.p / 2) as u32
            } else {
                let b = self.gt(round, i, &x, bound)?;
                self.open(round + 2, "sign", i, &b)?
            };
            match bit {
                0 => hi = mid,
                1 => lo = mid + 1,
                _ => return Err(Error::Sign),
            }
        }
        Ok(lo)
    }
    fn coefficient(&mut self) -> u32 {
        loop {
            let x = self.beacon.next(self.k);
            if x != 0 {
                return x;
            }
        }
    }
    fn allocate(&mut self, live: Vec<Dealt>, bound: u32, p: usize) -> Result<()> {
        let k = self.k;
        let bit = self.cfg.mode == Mode::Bit;
        let round = 2 + 3 * self.cfg.levels.ilog2() as usize;
        let mut turn = self.sub(&self.constant(0), &self.excess(&live, p));
        let mut fills = vec![];
        let mut conservation = self.constant(0);
        for d in live {
            let marg = &d.w[p];
            let strict = self.sum(&d.w[p + 1..]);
            let fill = if bit {
                let first = self.gt(round, d.i, &turn, bound)?;
                let take = self.product(round + 2, "take", d.i, marg, &first)?;
                self.add(&strict, &take)
            } else {
                self.product(round, "take", d.i, marg, &turn)?
            };
            turn = self.sub(&turn, marg);
            k.axpy(&mut conservation, 1, &self.sub(&fill, &d.supply));
            fills.push((d, strict, fill));
        }
        if bit {
            let mut acc = self.constant(0);
            k.axpy(&mut acc, self.coefficient(), &conservation);
            for (d, strict, fill) in &fills {
                let a = self.sub(fill, strict);
                let b = self.sub(&d.w[p], &a);
                let term = self.product(round + 3, "argmax", d.i, &a, &b)?;
                k.axpy(&mut acc, self.coefficient(), &term)
            }
            let cert = self.open(round + 4, "certificate", 0, &acc)?;
            if cert != 0 {
                return Err(Error::Certificate);
            }
            self.stats.certificate = Some(cert)
        }
        for (mut d, _, fill) in fills {
            let z = if self.fixture.no_pad {
                self.pads[d.i] = 0;
                fill
            } else {
                if !d.mine && self.fixture.forced.is_some() {
                    let delta = self.delta(&self.add(&fill, &d.pad), 0);
                    self.shift(&mut d.pad, d.pad_pos, delta);
                    self.pads[d.i] = self.tape[d.pad_pos];
                    // Preserve the already-opened degree check on replay.
                    for j in 0..k.d {
                        let mu = &mut self.tape[d.mu_pos + j];
                        *mu = k.sub(*mu, k.mul(delta, d.coef[j]))
                    }
                }
                self.add(&fill, &d.pad)
            };
            self.stats.padded[d.i] =
                Some(self.open(round + if bit { 5 } else { 1 }, "fill", d.i, &z)?)
        }
        Ok(())
    }
}
