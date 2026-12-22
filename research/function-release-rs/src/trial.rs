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
    /// Validators that post a wrong value in every opening and answer every
    /// owner wrongly.
    pub wrong: Vec<usize>,
    /// Validators that post nothing and answer no owner.
    pub silent: Vec<usize>,
    /// (validator, round, blocks): this validator's posts of that round
    /// arrive that many blocks late.
    pub late: Vec<(usize, usize, u64)>,
}

/// A finished or stopped batch.
pub struct Trial {
    /// Why the batch stopped, if it did. `public` then holds what had been
    /// posted and decided by then.
    pub stopped: Option<Error>,
    pub public: Outcome,
    pub online: Online,
    /// Validators excluded by preprocessing.
    pub absent: Vec<usize>,
    /// Private owner state in order, excluded from the public view.
    pub pads: Vec<u32>,
    /// The watched validator's shares behind each ticket as it sent them to
    /// the owner: the mask's bits, packed, and the pad. Private to the two.
    pub column: Vec<(usize, Vec<u32>)>,
    /// (order, validator): whom each owner can prove to have answered it
    /// wrongly. An owner need not publish that evidence, and it may show
    /// the order (`mask::WrongAnswer`).
    pub provable: Vec<(usize, usize)>,
    /// (ticket, bytes) of each posted order, as the chain carries it.
    pub posted: Vec<Option<(u32, Vec<u8>)>>,
}

impl Config {
    /// Whether `simulate` and `trial` accept a batch of this many orders.
    pub fn accepts(&self, orders: usize) -> bool {
        self.valid(orders)
    }
    /// Generate and commit every validator's keys, kept for the calls after.
    pub fn commit(&self) {
        assert!(self.valid(0), "parameters out of range");
        Registry::get(self.tag, 3 * self.f + 1, self.tickets);
    }
    /// One batch on a stock from `prepare`, watching validator `watch`.
    pub fn trial(
        self,
        orders: &[Order],
        seed: u64,
        stock: Stock,
        faults: &Faults,
        watch: usize,
    ) -> Result<Trial> {
        if !self.valid(orders.len()) || watch > 3 * self.f {
            return Err(Error::Invalid);
        }
        let mut e = Engine::new(self, seed);
        e.absent = stock.absent.clone();
        e.stock = Some(stock);
        e.fixture.wrong = faults.wrong.clone();
        e.fixture.silent = faults.silent.clone();
        e.fixture.late = faults.late.clone();
        e.watch = Some(watch);
        let end = e.run(orders);
        Ok(e.finish(end))
    }
    /// The simulation argument on two books, run: clear `a`, then find
    /// private coins for the honest parties with which `b` produces the
    /// same posts, and clear `b` with those coins and no other help. All of
    /// it is the protocol, preprocessing included (`view`). `watch` must be
    /// one of the last f validators, whose view the construction holds
    /// fixed. `Err(Forcing)` if no coins exist, which is what books with
    /// different prices give.
    pub fn same_view(
        self,
        a: &[Order],
        b: &[Order],
        seed: u64,
        watch: usize,
    ) -> Result<[Trial; 2]> {
        let n = 3 * self.f + 1;
        if !self.valid(a.len()) || a.len() != b.len() || !(n - self.f..n).contains(&watch) {
            return Err(Error::Invalid);
        }
        let corrupt: Vec<usize> = (n - self.f..n).collect();
        let watching = |e: &mut Engine| e.watch = Some(watch);
        let honest = Adversary::default();
        let first = view::First::run(self, a, seed, &corrupt, &honest, &watching)?;
        let second = first.against(b)?;
        if !second.same_preprocessing || second.engine.view != first.engine.view {
            return Err(Error::Forcing);
        }
        Ok([
            first.engine.finish(Ok(first.outcome)),
            second.engine.finish(Ok(second.outcome)),
        ])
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
        let online = net.totals();
        let judged = |a: &clear::Accusation| Some((a.order, a.judge(&self.cfg, &net.board)?));
        Trial {
            provable: self.accusations.iter().filter_map(judged).collect(),
            stopped,
            public,
            online,
            absent: self.absent,
            pads: self.pads,
            column: self.columns,
            posted: net
                .posted
                .into_iter()
                .map(|s| s.map(|s| (s.ticket, s.bytes)))
                .collect(),
        }
    }
}
