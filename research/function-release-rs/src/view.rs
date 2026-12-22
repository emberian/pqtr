//! The simulation argument on two books, run on the protocol that runs:
//! real preprocessing, owners' channels, admission and signed rounds.
//!
//! [First] clears a book and records all that f chosen validators see. For
//! a second book, [First::against] finds private coins of the honest
//! parties under which the second book gives the same view, and runs the
//! whole protocol on them with no other help. The coins are found in two
//! steps: the second book is cleared on the first one's stock with every
//! opening forced to the first one's value, which says how each random
//! value behind the stock has to move; `prep::couple` turns that into the
//! honest dealers' draws.
use super::*;
use prep::Look;
use prep::couple::{Seen, TicketMove, Trace};

/// Where the value behind a sharing can be moved to fit a forced opening.
#[derive(Clone, Copy)]
pub(crate) enum At {
    /// The adversary knows it.
    Fixed,
    /// An entry of the ideal dealer's tape.
    Tape(usize),
    /// The preprocessed stock: the move is recorded.
    Stock,
}

impl Engine {
    /// The value of a sharing that every validator with shares agrees on.
    pub(crate) fn secret(&self, row: &Row) -> u32 {
        let here: Vec<usize> = (0..self.n)
            .filter(|j| !self.absent.contains(j))
            .take(self.cfg.f + 1)
            .collect();
        let xs: Row = here.iter().map(|&j| j as u32 + 1).collect();
        let ys: Row = here.iter().map(|&j| row[j]).collect();
        self.k.dot(&self.k.lagrange(&xs, 0), &ys)
    }
    /// Move a triple of the stock so that x - a and y - b open as forced.
    pub(crate) fn fit_triple(&mut self, t: &mut Triple, x: &Row, y: &Row, offset: usize) {
        if self.fixture.forced.is_none() {
            return;
        }
        let k = self.k;
        let old = k.mul(self.secret(&t.0), self.secret(&t.1));
        let a = k.sub(0, self.delta(&self.sub(x, &t.0), offset));
        let b = k.sub(0, self.delta(&self.sub(y, &t.1), offset + 1));
        self.nudge(&mut t.0, a);
        self.nudge(&mut t.1, b);
        let new = k.mul(self.secret(&t.0), self.secret(&t.1));
        self.nudge(&mut t.2, k.sub(new, old));
        self.moves.triples.push([a, b])
    }
    /// Move a comparison table of the stock so that x + mask opens as forced.
    pub(crate) fn fit_table(&mut self, t: &mut Table, x: &Row, offset: usize) {
        if self.fixture.forced.is_none() {
            return;
        }
        let by = self.delta(&self.add(x, &t.mask), offset);
        let old = self.secret(&t.mask);
        self.nudge(&mut t.mask, by);
        let new = self.k.add(old, by);
        let l = self.width as u32;
        for (table, old, new) in [(&mut t.hi, old / l, new / l), (&mut t.lo, old % l, new % l)] {
            self.nudge(&mut table[old as usize], self.k.p - 1);
            self.nudge(&mut table[new as usize], 1)
        }
        self.moves.masks.push(new)
    }
    /// Move a ticket of the stock so that order i is published as forced.
    pub(crate) fn fit_mask(&mut self, i: usize, m: &mut mask::Mask, o: &Order) {
        if self.fixture.forced.is_none() {
            return;
        }
        let k = self.k;
        let s = self.cfg.shape();
        let mut now = TicketMove {
            scalars: vec![0; s.randoms() - 1],
            ..TicketMove::default()
        };
        if let Some(want) = self
            .fixture
            .forced_orders
            .get(i)
            .and_then(|b| Fields::decode(&s, b))
        {
            let values: Row = m.answer(k, &s).iter().map(|r| self.secret(r)).collect();
            let old = mask::read_answer(k, &s, &values).0;
            let new = Fields::of(&s, o.limit, o.sell, o.quantity).minus(&s, &want);
            for (j, (&a, &b)) in old.digits.iter().zip(&new.digits).enumerate() {
                let [a, b] = [a as usize, b as usize];
                self.nudge(&mut m.digits[j][a], k.p - 1);
                self.nudge(&mut m.digits[j][b], 1);
                if let Some(s) = &mut m.scale[j] {
                    let x = self.secret(&s.a);
                    self.nudge(&mut s.table[a], k.sub(0, x));
                    self.nudge(&mut s.table[b], x)
                }
            }
            let flip = |a: u32, b: u32| k.sub(b, a);
            self.nudge(&mut m.side, flip(old.side, new.side));
            if let Some(lot) = &mut m.lot {
                let x = self.secret(&m.scale[0].as_ref().unwrap().a);
                self.nudge(lot, k.mul(x, flip(old.side, new.side)))
            }
            for (row, (&a, &b)) in m
                .quantity
                .iter_mut()
                .zip(old.quantity.iter().zip(&new.quantity))
            {
                self.nudge(row, flip(a, b))
            }
            now.fields = Some(new)
        }
        self.moves.tickets.push(now)
    }
}

/// A cleared book, with what `corrupt` saw of it.
pub(crate) struct First<'a> {
    cfg: Config,
    seed: u64,
    adv: &'a Adversary,
    corrupt: Vec<usize>,
    setup: &'a dyn Fn(&mut Engine),
    stock: Stock,
    trace: Trace,
    seen: Seen,
    pub engine: Engine,
    pub outcome: Outcome,
}

/// The second run, and whether preprocessing looked the same.
pub(crate) struct Second {
    pub engine: Engine,
    pub outcome: Outcome,
    pub same_preprocessing: bool,
}

impl<'a> First<'a> {
    /// `corrupt` are exactly f validators; `setup` prepares every engine
    /// used. `adv` acts in preprocessing.
    pub fn run(
        cfg: Config,
        book: &[Order],
        seed: u64,
        corrupt: &[usize],
        adv: &'a Adversary,
        setup: &'a dyn Fn(&mut Engine),
    ) -> Result<Self> {
        let (stock, look) = cfg.traced(book.len(), seed, adv, Look::default())?;
        let trace = look.trace.expect("kept");
        let mut engine = Self::engine(cfg, seed, corrupt, setup, stock.clone());
        let outcome = engine.run(book)?;
        let seen = trace.seen(corrupt);
        Ok(Self {
            cfg,
            seed,
            adv,
            corrupt: corrupt.to_vec(),
            setup,
            stock,
            trace,
            seen,
            engine,
            outcome,
        })
    }
    fn engine(
        cfg: Config,
        seed: u64,
        corrupt: &[usize],
        setup: &dyn Fn(&mut Engine),
        stock: Stock,
    ) -> Engine {
        let mut e = Engine::new(cfg, seed);
        e.set_corrupt(corrupt.to_vec());
        e.record = true;
        setup(&mut e);
        e.absent = stock.absent.clone();
        e.stock = Some(stock);
        e
    }
    /// `Err(Forcing)` if no coins exist, which is what a book with another
    /// price gives.
    pub fn against(&self, book: &[Order]) -> Result<Second> {
        let values: Option<Row> = self.engine.view.posts.iter().map(|p| p.value).collect();
        let mut moved = Self::engine(
            self.cfg,
            self.seed,
            &self.corrupt,
            self.setup,
            self.stock.clone(),
        );
        moved.fixture.forced = Some(values.ok_or(Error::Undecodable)?);
        moved.fixture.forced_orders = self.engine.view.orders.clone();
        moved.run(book)?;
        let look = self
            .cfg
            .couple(
                self.stock.masks.len(),
                &self.trace,
                &self.corrupt,
                &moved.moves,
            )
            .ok_or(Error::Forcing)?;
        let (stock, look) = self.cfg.traced(book.len(), self.seed, self.adv, look)?;
        let mut engine = Self::engine(self.cfg, self.seed, &self.corrupt, self.setup, stock);
        let outcome = engine.run(book)?;
        let same_preprocessing = look.trace.expect("kept").seen(&self.corrupt) == self.seen;
        Ok(Second {
            engine,
            outcome,
            same_preprocessing,
        })
    }
}
