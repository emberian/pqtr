//! One batch step by step, with chosen faults and with what one validator
//! holds, for programs outside this crate that show a run (the browser
//! demo). `Config::simulate` is the same execution in one call and without
//! faults. Nothing here changes what any party does: the engine, its
//! transport and its fault fixtures are the ones the tests use.
use super::*;

/// What corrupt validators and owners do in a batch. Indices count from
/// zero. The protocol's guarantees need at most f faulty validators; more
/// are accepted here and may stop the batch.
#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Validators that post a wrong value in every opening.
    pub wrong: Vec<usize>,
    /// Validators that post nothing.
    pub silent: Vec<usize>,
    /// (validator, round, blocks): this validator's posts of that round
    /// arrive that many blocks late.
    pub late: Vec<(usize, usize, u64)>,
    /// (order, validator): the owner seals this validator a value outside
    /// the field.
    pub garbled: Vec<(usize, usize)>,
}

/// A finished or stopped batch.
pub struct Trial {
    /// Why the batch stopped, if it did. `public` then holds what had been
    /// posted and decided by then.
    pub stopped: Option<Error>,
    pub public: Outcome,
    pub online: Online,
    /// Validators that took no part at the end: excluded by preprocessing,
    /// or missing at the close of the validity round.
    pub absent: Vec<usize>,
    /// Private owner state in order, excluded from the public view.
    pub pads: Vec<u32>,
    /// The watched validator's column of each order as it decapsulated it:
    /// its shares, in the order w, supply, quantity and bits (blocks), pad,
    /// proof, mask. Private to that validator.
    pub column: Vec<(usize, Vec<u32>)>,
    /// (ticket, bytes) of each sealed order, as the chain carries it.
    pub sealed: Vec<Option<(u32, Vec<u8>)>>,
}

impl Order {
    /// This order dealt by an owner that gives the listed validators shares
    /// of another order: they see one unit moved from level 1 to level 3.
    /// Needs at least four levels.
    pub fn two_faced(mut self, validators: Vec<usize>) -> Self {
        assert!(self.w.len() >= 4);
        self.split = validators;
        self
    }
}

impl Config {
    /// Whether `simulate` and `trial` accept a batch of this many orders.
    pub fn accepts(&self, orders: usize) -> bool {
        self.valid(orders)
    }
    /// Generate and commit every validator's keys, kept for the calls after.
    pub fn commit(&self) {
        Registry::get(self.tag, 3 * self.f + 1, self.tickets);
    }
    /// One batch on a stock from `prepare`, watching validator `watch`.
    pub fn trial(self, orders: &[Order], seed: u64, stock: Stock, faults: &Faults, watch: usize) -> Result<Trial> {
        if !self.valid(orders.len()) {
            return Err(Error::Invalid);
        }
        let mut e = Engine::new(self, seed);
        e.absent = stock.absent.clone();
        e.stock = Some(stock);
        e.fixture.wrong = faults.wrong.clone();
        e.fixture.silent = faults.silent.clone();
        e.fixture.late = faults.late.clone();
        e.fixture.garble = faults.garbled.clone();
        e.watch = Some(watch);
        let end = e.run(orders);
        Ok(e.finish(end))
    }
    /// The simulation argument on two books, run: clear `a`, then find
    /// private coins for the honest parties with which `b` produces the
    /// same posts, and clear `b` with those coins and no other help. Both
    /// runs use the ideal preprocessing distribution, dealt inside the
    /// engine; sealing, admission, signed rounds and the beacon are real.
    /// `watch` must be one of the last f validators, whose shares the
    /// construction holds fixed. `Err(Forcing)` if no coins exist, which is
    /// what books with different prices give.
    pub fn same_view(self, a: &[Order], b: &[Order], seed: u64, watch: usize) -> Result<[Trial; 2]> {
        let n = 3 * self.f + 1;
        if !self.valid(a.len()) || a.len() != b.len() || !(n - self.f..n).contains(&watch) {
            return Err(Error::Invalid);
        }
        let new = || {
            let mut e = Engine::new(self, seed);
            e.watch = Some(watch);
            e
        };
        let mut first = new();
        let r = first.run(a)?;
        let values: Option<Row> = first.view.posts.iter().map(|p| p.value).collect();
        let mut moved = new();
        moved.fixture.forced = Some(values.ok_or(Error::Undecodable)?);
        moved.run(b)?;
        let mut second = new();
        second.fixture.replay = Some(std::mem::take(&mut moved.tape));
        let s = second.run(b)?;
        Ok([first.finish(Ok(r)), second.finish(Ok(s))])
    }
}

impl Engine {
    fn finish(mut self, end: Result<Outcome>) -> Trial {
        let (stopped, mut public) = match end {
            Ok(r) => (None, r),
            Err(e) => (Some(e), std::mem::take(&mut self.stats)),
        };
        public.posts = std::mem::take(&mut self.view.posts);
        let net = self.net.expect("a trial runs on the transport");
        let mut online = net.traffic;
        online.acknowledgments = net.world.acknowledgments;
        Trial {
            stopped,
            public,
            online,
            absent: self.absent,
            pads: self.pads,
            column: self.columns,
            sealed: net.sealed.into_iter().map(|s| s.map(|s| (s.ticket, s.bytes))).collect(),
        }
    }
}
