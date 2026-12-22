//! Price-only clearing simulator. All parties live in one address space.
//! This models delivery of individual shares, not ticket encryption.
mod clear;
mod draw;
mod field;
mod prep;
mod proof;
use draw::Draw;
pub use field::Field;
use field::*;
use pqtr_sched::{Kind, Member, Tag};
pub use prep::Traffic;
use prep::{Stock, Table, Triple};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Bit,
    Value,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub w: Vec<u32>,
    pub supply: u32,
    pub quantity: u32,
    pub bits: Vec<u32>,
    pub mine: bool,
    // Model-only malformed dealer and proof fixtures.
    split: Vec<usize>,
    cheat: Vec<u32>,
}
impl Order {
    pub fn new(levels: usize, bits: usize, limit: usize, sell: bool, q: u32) -> Self {
        let mut w = vec![0; levels];
        w[limit] = q;
        Self {
            w,
            supply: if sell { q } else { 0 },
            quantity: q,
            bits: (0..bits).map(|i| q >> i & 1).collect(),
            mine: false,
            split: vec![],
            cheat: vec![],
        }
    }
    // Owner computation, using its private pad and public result.
    pub fn read(&self, k: Field, mode: Mode, price: usize, z: u32, pad: u32) -> u32 {
        let v = k.sub(z, pad);
        if mode == Mode::Bit {
            return v;
        }
        let q = self.quantity;
        if q == 0 {
            return 0;
        }
        match self.w.iter().position(|&x| x == q) {
            Some(l) if l > price => q,
            Some(l) if l == price => {
                let turn = k.mul(v, k.inv(q));
                if turn > k.p / 2 { 0 } else { turn.min(q) }
            }
            _ => 0,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Undecodable,
    Inconsistent,
    Invalid,
    Certificate,
    Sign,
    Forcing,
    Offline,
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Post {
    pub round: usize,
    pub label: &'static str,
    pub index: usize,
    pub sent: Vec<Option<u32>>,
    pub value: Option<u32>,
}
#[derive(Default, Debug, PartialEq, Eq)]
struct View {
    posts: Vec<Post>,
    held: Row,
    corrupt: Vec<Row>,
    owner: Row,
}
#[derive(Default, Debug)]
pub struct Outcome {
    pub price: usize,
    pub padded: Vec<Option<u32>>,
    pub rejected: Vec<(usize, Error)>,
    pub exposed: Vec<(usize, Member)>,
    pub certificate: Option<u32>,
    pub comparisons: usize,
    pub products: usize,
    pub entries: usize,
    pub posts: Vec<Post>,
}
impl Outcome {
    pub fn rounds(&self) -> usize {
        self.posts.iter().map(|p| p.round).max().unwrap_or(0)
    }
}
#[derive(Clone, Copy)]
pub struct Config {
    pub tag: Tag,
    pub field: Field,
    pub f: usize,
    pub levels: usize,
    pub bits: usize,
    pub mode: Mode,
}
impl Config {
    /// Run all validators and owners once. The seed makes experiments
    /// reproducible and must never be treated as a protocol secret.
    pub fn simulate(self, orders: &[Order], seed: u64) -> Result<Simulation> {
        let p = self.field.p as usize;
        if self.tag.kind != Kind::Aggregate
            || self.field.d < 2
            || !(p + 1).is_power_of_two()
            || self.f > (p - 2) / 3
            || !self.levels.is_power_of_two()
            || self.levels < 2
            || self.levels >= p
            || self.bits >= 20
            || (self.bits > 0 && self.mode == Mode::Bit)
            || self.levels + self.bits + 2 >= p
            || orders.len().max(1) > (p / 2) / ((1usize << self.bits) - 1).max(1)
        {
            return Err(Error::Invalid);
        }
        let now = std::time::Instant::now();
        let b = orders.len();
        let bit = self.mode == Mode::Bit;
        let cmp = self.levels.ilog2() as usize + if bit { b } else { 0 };
        let stock = prep::prepare(
            self.field,
            self.f,
            cmp,
            2 * cmp + if bit { 2 * b } else { b },
            seed,
            prep::Mutation::None,
        )
        .ok_or(Error::Offline)?;
        let offline = now.elapsed();
        let traffic = stock.traffic;
        let mut e = Engine::new(self, seed);
        e.stock = Some(stock);
        let mut public = e.run(orders)?;
        public.posts = e.view.posts;
        Ok(Simulation {
            public,
            traffic,
            offline,
            pads: e.pads,
        })
    }
}
pub struct Simulation {
    pub public: Outcome,
    pub traffic: Traffic,
    pub offline: std::time::Duration,
    /// Private owner state in order, excluded from the public view.
    pub pads: Vec<u32>,
}

#[derive(Default)]
struct Fixture {
    wrong: Vec<usize>,
    silent: Vec<usize>,
    leak: bool,
    no_pad: bool,
    skip: bool,
    forced: Option<Vec<u32>>,
    replay: Option<Row>,
    script: Vec<E>,
}
struct Engine {
    cfg: Config,
    k: Field,
    n: usize,
    width: usize,
    code: Code,
    corrupt: Vec<usize>,
    weights: Vec<Row>,
    rng: Draw,
    beacon: Draw,
    stock: Option<Stock>,
    view: View,
    tape: Row,
    fixture: Fixture,
    pads: Row,
    stats: Outcome,
}
impl Engine {
    fn new(cfg: Config, seed: u64) -> Self {
        let Config {
            field: k,
            tag,
            f,
            levels,
            bits,
            mode,
        } = cfg;
        assert!(tag.kind == Kind::Aggregate && levels.is_power_of_two() && levels > 1);
        assert!(
            bits < 20 && (bits == 0 || mode == Mode::Value) && levels + bits + 2 < k.p as usize
        );
        let n = 3 * f + 1;
        let mut e = Self {
            cfg,
            k,
            n,
            width: 1 << ((k.p.ilog2() + 1).div_ceil(2)),
            code: Code::new(k, n, f),
            corrupt: vec![],
            weights: vec![],
            rng: Draw::new(seed, b"owner", 0),
            beacon: Draw::new(seed, &tag.encode(), 0),
            stock: None,
            view: View::default(),
            tape: vec![],
            fixture: Fixture::default(),
            pads: vec![],
            stats: Outcome::default(),
        };
        e.set_corrupt((n - f..n).collect());
        e
    }
    fn set_corrupt(&mut self, c: Vec<usize>) {
        assert_eq!(c.len(), self.cfg.f);
        let xs: Row = std::iter::once(0)
            .chain(c.iter().map(|i| *i as u32 + 1))
            .collect();
        self.weights = (1..=self.n)
            .map(|i| self.k.lagrange(&xs, i as u32))
            .collect();
        self.corrupt = c;
    }
    fn draw(&mut self) -> u32 {
        let x = match &self.fixture.replay {
            Some(r) => r.get(self.tape.len()).copied().unwrap_or(0),
            None => self.rng.next(self.k),
        };
        if self.stock.is_none() {
            self.tape.push(x);
        }
        x
    }
    fn share(&mut self, x: u32) -> Row {
        let mut ys = vec![x];
        for _ in 0..self.cfg.f {
            ys.push(self.draw())
        }
        if self.stock.is_none() {
            self.view.held.extend(&ys[1..])
        }
        self.weights.iter().map(|w| self.k.dot(w, &ys)).collect()
    }
    fn constant(&self, x: u32) -> Row {
        vec![x; self.n]
    }
    fn sum(&self, rows: &[Row]) -> Row {
        let mut r = self.constant(0);
        for x in rows {
            self.k.axpy(&mut r, 1, x)
        }
        r
    }
    fn sub(&self, a: &Row, b: &Row) -> Row {
        let mut r = a.clone();
        self.k.axpy(&mut r, self.k.p - 1, b);
        r
    }
    fn add(&self, a: &Row, b: &Row) -> Row {
        let mut r = a.clone();
        self.k.axpy(&mut r, 1, b);
        r
    }
    // Translation of a single secret holding the observed f shares fixed.
    // Only the ideal-dealer differential tests request this operation.
    fn shift(&mut self, row: &mut Row, pos: usize, delta: u32) {
        self.tape[pos] = self.k.add(self.tape[pos], delta);
        for (x, w) in row.iter_mut().zip(&self.weights) {
            *x = self.k.add(*x, self.k.mul(w[0], delta))
        }
    }
    fn delta(&self, row: &Row, offset: usize) -> u32 {
        if let Some(want) = &self.fixture.forced {
            self.k.sub(
                want[self.view.posts.len() + offset],
                self.code.checked(row).unwrap(),
            )
        } else {
            0
        }
    }
    fn post(
        &mut self,
        round: usize,
        label: &'static str,
        index: usize,
        row: &Row,
    ) -> Result<(u32, Vec<usize>)> {
        let sent: Vec<_> = row
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                if self.fixture.silent.contains(&i) {
                    None
                } else if self.fixture.wrong.contains(&i) {
                    Some(self.k.add(x, 1))
                } else {
                    Some(x)
                }
            })
            .collect();
        let decoded = self.code.decode(&sent);
        let value = decoded.as_ref().map(|d| d.0);
        if let Some(want) = &self.fixture.forced
            && want.get(self.view.posts.len()) != value.as_ref()
        {
            return Err(Error::Forcing);
        }
        if self.stock.is_none() {
            self.view
                .corrupt
                .push(self.corrupt.iter().map(|&i| row[i]).collect());
        }
        self.view.posts.push(Post {
            round,
            label,
            index,
            sent,
            value,
        });
        decoded.ok_or(Error::Undecodable)
    }
    fn open(&mut self, round: usize, label: &'static str, index: usize, row: &Row) -> Result<u32> {
        Ok(self.post(round, label, index, row)?.0)
    }
    fn product(
        &mut self,
        round: usize,
        label: &'static str,
        i: usize,
        x: &Row,
        y: &Row,
    ) -> Result<Row> {
        self.stats.products += 1;
        let k = self.k;
        let Triple(a, b, mut c) = if let Some(s) = &mut self.stock {
            s.triples.pop().ok_or(Error::Offline)?
        } else {
            let mut pair = vec![];
            let mut secret = 1;
            for (j, v) in [x, y].into_iter().enumerate() {
                let pos = self.tape.len();
                let z = self.draw();
                let mut a = self.share(z);
                let change = self.delta(&self.sub(v, &a), j);
                self.shift(&mut a, pos, k.sub(0, change));
                secret = k.mul(secret, self.tape[pos]);
                pair.push(a)
            }
            let b = pair.pop().unwrap();
            Triple(pair.pop().unwrap(), b, self.share(secret))
        };
        let d = self.open(round, label, i, &self.sub(x, &a))?;
        let e = self.open(round, label, i, &self.sub(y, &b))?;
        k.axpy(&mut c, d, &b);
        k.axpy(&mut c, e, &a);
        k.axpy(&mut c, 1, &self.constant(k.mul(d, e)));
        Ok(c)
    }
    fn below(
        &mut self,
        round: usize,
        i: usize,
        t: &Table,
        a: usize,
        label: &'static str,
    ) -> Result<Row> {
        if a == 0 {
            return Ok(self.constant(0));
        }
        if a >= self.k.p as usize {
            return Ok(self.constant(1));
        }
        if t.hi.len() == 1 {
            return Ok(self.sum(&t.lo[..a]));
        }
        let (h, l) = (a / self.width, a % self.width);
        let mut out = self.sum(&t.hi[..h]);
        if l != 0 {
            let term = self.product(round, label, i, &t.hi[h], &self.sum(&t.lo[..l]))?;
            self.k.axpy(&mut out, 1, &term);
        }
        Ok(out)
    }
    fn gt(&mut self, round: usize, i: usize, x: &Row, bound: u32) -> Result<Row> {
        self.stats.comparisons += 1;
        let k = self.k;
        assert!(bound <= k.p / 2);
        let t = if let Some(s) = &mut self.stock {
            s.tables.pop().ok_or(Error::Offline)?
        } else {
            let pos = self.tape.len();
            let z = self.draw();
            let mut mask = self.share(z);
            let change = self.delta(&self.add(x, &mask), 0);
            self.shift(&mut mask, pos, change);
            let z = self.tape[pos] as usize;
            let l = self.width;
            let hi = (0..(k.p as usize).div_ceil(l))
                .map(|j| self.share((j == z / l) as u32))
                .collect();
            let lo = (0..l).map(|j| self.share((j == z % l) as u32)).collect();
            Table { mask, hi, lo }
        };
        self.stats.entries += t.hi.len() + t.lo.len();
        let c = self.open(round, "masked", i, &self.add(x, &t.mask))?;
        let lo = k.sub(c, bound);
        let hi = k.sub(c, 1);
        let a = self.below(round + 1, i, &t, hi as usize + 1, "high")?;
        let b = self.below(round + 1, i, &t, lo as usize, "low")?;
        Ok(self.add(&self.sub(&a, &b), &self.constant((lo > hi) as u32)))
    }
}

#[cfg(test)]
mod frel_tests;
