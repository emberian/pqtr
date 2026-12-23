//! Price-only clearing among n = 3f + 1 validators. All parties live in one
//! address space; every message between them is a real one:
//! - preprocessing is a protocol among the validators with identifiable
//!   abort (`prep`). It makes every sharing the batch uses, including each
//!   ticket's sharing of a random order;
//! - an owner reserves a ticket on a pqtr-sched lane, gets the validators'
//!   shares of the ticket's random order over ML-KEM, decodes it, and
//!   publishes the difference to its own order in a signed cell (`mask`,
//!   `world`);
//! - everything a validator sends in a round is under one signed statement
//!   of `pqtr_core::auth` (`net`), the answers to the owners included;
//! - the certificate's weights come from preprocessed random sharings opened
//!   after everything they weigh is fixed.
//!
//! No order is checked, because none can be wrong (`mask`), and no round
//! waits for a missing post: a sharing is on one polynomial by
//! construction, so an opening is good as soon as it decodes.
#![deny(unsafe_code)]
mod clear;
mod draw;
mod field;
mod goods;
mod mask;
mod net;
pub mod prep;
mod trial;
mod turning;
mod view;
#[allow(unsafe_code)]
mod wipe;
mod world;
#[cfg(test)]
use clear::Placed;
use draw::Draw;
pub use field::Field;
use field::*;
pub use goods::Coupling;
use mask::{Fields, Shape, split};
use net::{Board, Item};
use pqtr_core::{Hash, auth::Evidence, sha3_256};
use pqtr_sched::{Kind, Member, Tag};
pub use prep::{Adversary, Deviation, Stock, Traffic};
use prep::{Table, Triple};
use std::collections::BTreeSet;
use std::sync::Arc;
pub use trial::{Faults, Trial};
pub use wipe::Wiping;
use world::{Registry, World};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Bit,
    Value,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub limit: usize,
    pub sell: bool,
    pub quantity: u32,
    /// The adversary's own order: its owner's secrets are in the view.
    mine: bool,
    /// Fixture: the owner posts one byte too many.
    malformed: bool,
    /// The book the order is in, when books are coupled (`Coupling`). Public:
    /// the slot names it.
    good: usize,
}
impl Order {
    /// Unit orders have quantity 1.
    pub fn new(limit: usize, sell: bool, quantity: u32) -> Self {
        Self {
            limit,
            sell,
            quantity,
            mine: false,
            malformed: false,
            good: 0,
        }
    }
    /// This order, in the book of good `g`.
    pub fn in_good(mut self, g: usize) -> Self {
        self.good = g;
        self
    }
    pub fn good(&self) -> usize {
        self.good
    }
    /// This order, posted as bytes that are no order.
    pub fn malformed(mut self) -> Self {
        self.malformed = true;
        self
    }
    /// What the owner reads from its padded post with its private pad: its
    /// fill, in every mode.
    pub fn read(k: Field, z: u32, pad: u32) -> u32 {
        k.sub(z, pad)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Undecodable,
    /// Parameters out of range, or an order whose bytes are no order.
    Invalid,
    /// Too few good answers for the owner to learn its mask: it posts
    /// nothing and its ticket stays blank.
    Blank,
    Certificate,
    Sign,
    Forcing,
    Offline,
    /// The chain refused a reservation, a cell or the decision.
    Admission,
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Post {
    pub round: usize,
    pub label: &'static str,
    pub index: usize,
    /// The readable post of each validator, None if it has none.
    pub sent: Vec<Option<u32>>,
    pub value: Option<u32>,
}
#[derive(Default, Debug, PartialEq, Eq)]
struct View {
    posts: Vec<Post>,
    held: Row,
    corrupt: Vec<Row>,
    owner: Row,
    /// What the owners published, and the book of each live order.
    orders: Vec<Vec<u8>>,
    goods: Vec<usize>,
}
#[derive(Default, Debug)]
pub struct Outcome {
    pub price: usize,
    /// Coupled books: every book's price, and the sets the venue minted
    /// (negative: merged).
    pub prices: Vec<usize>,
    pub minted: Option<i64>,
    pub padded: Vec<Option<u32>>,
    pub rejected: Vec<(usize, Error)>,
    /// Members shown faulty: two readable posts for one slot, or a post off
    /// the decoded polynomial.
    pub faulty: BTreeSet<Member>,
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

/// Online traffic of one validator (the first with any post), and totals.
#[derive(Default, Debug, Clone, Copy)]
pub struct Online {
    /// Field elements posted.
    pub elements: usize,
    /// Signed round roots posted.
    pub roots: usize,
    /// Bytes of openings if every post travelled with its own.
    pub path_bytes: usize,
    /// ML-DSA signatures made by all validators (rounds of openings and the
    /// answers' round), and ML-DSA acknowledgments for reservations.
    pub signatures: usize,
    pub acknowledgments: usize,
    /// Blocks spent waiting for posts, over all rounds.
    pub waited: u64,
    /// Bytes on chain, all orders: requests, receipts, the orders
    /// themselves, and the cells that carry them.
    pub request_bytes: usize,
    pub receipt_bytes: usize,
    pub order_bytes: usize,
    pub cell_bytes: usize,
    /// Bytes one owner sends to and gets from all validators, privately.
    pub owner_sends: usize,
    pub owner_gets: usize,
}

#[derive(Clone, Copy)]
pub struct Config {
    /// A sealed lane's tag (`Kind::Sealed`).
    pub tag: Tag,
    pub field: Field,
    pub f: usize,
    pub levels: usize,
    pub bits: usize,
    pub mode: Mode,
    /// Ticket space of the lane: at most 2^tickets orders.
    pub tickets: u8,
    /// Each search step splits the remaining levels 2^fan ways: 1 is
    /// bisection. More comparisons, fewer rounds and signatures.
    pub fan: u32,
    /// Bits of a price digit. A ticket holds one indicator vector per digit:
    /// smaller digits, less preprocessing, and one more round and one more
    /// post per order for each further digit.
    pub digit: u32,
    /// Several books tied by one conversion; None for one good.
    pub coupling: Option<Coupling>,
}

/// How the clamp of `clear.rs` cuts b slots: blocks of `size` slots, `count`
/// of them, the last possibly short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Clamp {
    pub slots: usize,
    pub size: usize,
    pub count: usize,
}
impl Clamp {
    pub fn of(slots: usize) -> Self {
        let size = if slots <= 1 {
            1
        } else {
            (slots - 1).isqrt() + 1
        };
        Self {
            slots,
            size,
            count: slots.div_ceil(size),
        }
    }
    /// The first slot of every block, and every place but the first of the
    /// marked block.
    pub fn comparisons(&self) -> usize {
        if self.slots == 0 {
            0
        } else {
            self.count + self.size - 1
        }
    }
    /// Selecting the marked block, then u·R outside the last block and v·P
    /// off the first place of every block.
    pub fn products(&self) -> usize {
        if self.slots == 0 {
            return 0;
        }
        self.slots + (self.count - 1) * self.size + (self.slots - self.count)
    }
}

/// Labels of a comparison's openings: the masked value, and the two products
/// of its table lookup.
pub(crate) type Labels = [&'static str; 3];
const SEARCH: Labels = ["masked", "high", "low"];
/// The clamp's comparisons: first slots of blocks, places in the marked one.
pub(crate) const BLOCK: Labels = ["block", "block-high", "block-low"];
pub(crate) const SLOT: Labels = ["slot", "slot-high", "slot-low"];

/// Field elements opened as the certificate's coins: at least 128 bits.
pub fn coins(k: Field) -> usize {
    128usize.div_ceil(k.p.ilog2() as usize)
}

/// Extension field for the mode-`Bit` equilibrium certificate (`GF(8191^13)` at `p = 8191`,
/// `8191^-13 ≈ 2^-169` soundness, 13 limbs = 169 bits ≈ 21.1 B).
pub(crate) fn cert_ext(k: Field) -> Ext {
    Ext::new(k, 136)
}

/// The board round of the answers to the owners, before the first opening.
const ANSWERS: u32 = 0;
/// Statement round of the batch's round 0. Preprocessing attempts use lower
/// ones.
const HEIGHT: u64 = 1 << 40;

impl Config {
    fn valid(&self, orders: usize) -> bool {
        let p = self.field.p as usize;
        !(self.tag.kind != Kind::Sealed
            || !(p + 1).is_power_of_two()
            || self.f > (p - 2) / 3
            || !self.levels.is_power_of_two()
            || self.levels < 2
            || !(1..=8).contains(&self.fan)
            // A digit and a quantity have to fit below p.
            || self.digit == 0
            || self.digit.min(self.levels.ilog2()) > self.field.p.ilog2()
            || self.levels.ilog2() > 24
            || self.tickets > 20
            || self.bits >= 20
            || (self.bits > 0 && self.mode == Mode::Bit)
            || orders > 1 << self.tickets
            || orders.max(1) > (p / 2) / ((1usize << self.bits) - 1).max(1)
            || self.coupling.is_some_and(|c| {
                // One digit, so that every level's excess is a sum of shares.
                c.goods == 0
                    || c.goods > 16
                    || c.set as usize >= self.levels
                    || self.shape().digits().len() != 1
                    || 2 * c.bound(orders * self.max_units(), self.levels) + 1 > p
            }))
    }
    /// The most units an order can have.
    fn max_units(&self) -> usize {
        if self.bits == 0 {
            1
        } else {
            (1 << self.bits) - 1
        }
    }
    fn shape(&self) -> Shape {
        Shape {
            price_bits: self.levels.ilog2(),
            digit: self.digit,
            bits: self.bits,
        }
    }
    fn terms(&self) -> mask::Terms {
        mask::Terms {
            k: self.field,
            f: self.f,
            len: self.shape().answer_len(self.field),
        }
    }
    /// For each price digit, log2 of the ways of each search step in it.
    fn steps(&self) -> Vec<Vec<u32>> {
        let digits = self.shape().digits();
        digits.into_iter().map(|w| split(w, self.fan)).collect()
    }
    fn comparisons(&self, b: usize) -> usize {
        match self.coupling {
            Some(c) => c.counts(b, self.max_units(), self.levels, self.fan).0,
            None => {
                let search: usize = self.steps().iter().flatten().map(|s| (1 << s) - 1).sum();
                search + Clamp::of(2 * b).comparisons()
            }
        }
    }
    /// Two products for each table lookup, one side-splitting product per
    /// order, the clamp's (and the coupled search's), and the certificate's
    /// one per order.
    fn triples(&self, b: usize) -> usize {
        let c = self.comparisons(b);
        let products = match self.coupling {
            Some(c) => c.counts(b, self.max_units(), self.levels, self.fan).1,
            None => b + Clamp::of(2 * b).products(),
        };
        2 * c + products + if self.mode == Mode::Bit { b } else { 0 }
    }
    fn params(&self, b: usize) -> prep::Params {
        prep::Params {
            k: self.field,
            f: self.f,
            n: 3 * self.f + 1,
            comparisons: self.comparisons(b),
            triples: self.triples(b),
            // Only the certificate needs coins.
            coins: if self.mode == Mode::Bit {
                coins(self.field)
            } else {
                0
            },
            tickets: b,
            order: self.shape(),
            fold: prep::FOLD,
            sound: 128,
            chance: 24,
        }
    }
    fn pki(&self) -> Arc<net::Pki> {
        Registry::get(self.tag, 3 * self.f + 1, self.tickets)
            .pki
            .clone()
    }
    /// Run preprocessing among the validators for a batch of `b` orders.
    /// None for parameters that [Config::accepts] refuses, or when too few
    /// validators are left.
    pub fn prepare(&self, b: usize, seed: u64, adv: &Adversary) -> Option<Stock> {
        if !self.valid(b) {
            return None;
        }
        prep::prepare(self.params(b), &self.pki(), &self.tag.encode(), seed, adv)
    }
    /// The same, looked at.
    fn traced(
        &self,
        b: usize,
        seed: u64,
        adv: &Adversary,
        mut look: prep::Look,
    ) -> Result<(Stock, prep::Look)> {
        let stock = prep::attempts(
            self.params(b),
            &self.pki(),
            &self.tag.encode(),
            seed,
            adv,
            Some(&mut look),
        );
        Ok((stock.map_err(|_| Error::Offline)?, look))
    }
    fn couple(
        &self,
        b: usize,
        trace: &prep::couple::Trace,
        corrupt: &[usize],
        moves: &prep::couple::Moves,
    ) -> Option<prep::Look> {
        prep::couple(
            self.params(b),
            &self.pki(),
            &self.tag.encode(),
            trace,
            corrupt,
            moves,
        )
    }
    /// Run preprocessing, then the batch. The seed stands for every party's
    /// private randomness in this simulation and must never be treated as a
    /// protocol secret.
    pub fn simulate(self, orders: &[Order], seed: u64) -> Result<Simulation> {
        if !self.valid(orders.len()) {
            return Err(Error::Invalid);
        }
        let now = std::time::Instant::now();
        let stock = self
            .prepare(orders.len(), seed, &Adversary::default())
            .ok_or(Error::Offline)?;
        let offline = now.elapsed();
        let traffic = stock.traffic;
        let mut e = Engine::new(self, seed);
        e.absent = stock.absent.clone();
        e.stock = Some(stock);
        let mut public = e.run(orders)?;
        public.posts = std::mem::take(&mut e.view.posts);
        let net = e.net.as_ref().unwrap();
        let online = net.totals();
        Ok(Simulation {
            public,
            traffic,
            online,
            offline,
            pads: e.pads,
        })
    }
}
pub struct Simulation {
    pub public: Outcome,
    pub traffic: Traffic,
    pub online: Online,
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
    forced: Option<Vec<u32>>,
    /// With `forced`: what the owners have to publish.
    forced_orders: Vec<Vec<u8>>,
    replay: Option<Row>,
    /// Faulty preprocessing, outside every assumption: this order's first
    /// digit holds these entries.
    crooked: Option<(usize, Row)>,
    /// Honest validators in whose name the adversary injects posts.
    forge: Vec<usize>,
    /// Corrupt validators whose answers hold a value outside the field.
    wide: Vec<usize>,
    /// Corrupt validators whose first post stands past the last slot.
    stray: Vec<usize>,
    /// Corrupt validators that sign a second statement for every round.
    tworoots: Vec<usize>,
    /// Honest validators whose answers to owners are changed on the way.
    tamper: Vec<usize>,
    /// Restrict that to one order's owner.
    only: Option<usize>,
    /// Corrupt validators that commit two values for one slot.
    equivocate: Vec<usize>,
    /// Corrupt validators whose round roots carry a broken signature.
    badsig: Vec<usize>,
    /// (validator, round, blocks): a post that arrives late.
    late: Vec<(usize, usize, u64)>,
    /// Corrupt validators whose shares of every order's indicators move, so
    /// that they back another order (`late_posts.py`).
    turn: Vec<usize>,
}

/// One order as posted: its bytes and its ticket.
struct Posted {
    bytes: Vec<u8>,
    ticket: u32,
}

/// The real transport around one batch.
struct Net {
    reg: Arc<Registry>,
    world: World,
    board: Board,
    session: Hash,
    posted: Vec<Option<Posted>>,
    traffic: Online,
}
impl Net {
    fn totals(&self) -> Online {
        Online {
            acknowledgments: self.world.acknowledgments,
            receipt_bytes: self.world.receipt_bytes,
            ..self.traffic
        }
    }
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
    seed: u64,
    stock: Option<Stock>,
    /// Validators excluded by preprocessing: they hold no shares.
    absent: Vec<usize>,
    /// Rounds of openings so far.
    round: usize,
    net: Option<Net>,
    view: View,
    tape: Row,
    fixture: Fixture,
    pads: Row,
    /// Keep the corrupt validators' shares of everything opened in the
    /// view, past the end of the batch.
    record: bool,
    /// With `forced` and a stock: how its random values moved.
    moves: prep::couple::Moves,
    stats: Outcome,
    /// What owners can prove about wrong answers.
    accusations: Vec<clear::Accusation>,
    /// A validator whose opened columns are kept in `columns` for display.
    watch: Option<usize>,
    columns: Vec<(usize, Row)>,
}

/// One opening of a round.
struct Open {
    label: &'static str,
    index: usize,
    row: Row,
}
fn open(label: &'static str, index: usize, row: Row) -> Open {
    Open { label, index, row }
}
type Opened = Option<(u32, Vec<usize>)>;

impl Engine {
    fn new(cfg: Config, seed: u64) -> Self {
        let mut e = Self::arithmetic(cfg, seed);
        let reg = Registry::get(cfg.tag, e.n, cfg.tickets);
        e.net = Some(Net {
            world: World::new(reg.clone()),
            board: Board::new(&reg.pki, HEIGHT),
            reg,
            session: [0; 32],
            posted: vec![],
            traffic: Online::default(),
        });
        e
    }
    /// The arithmetic alone: openings are decoded from every validator's
    /// post directly, with no signatures, sealing or chain. Only the
    /// exhaustive distribution tests use it, to enumerate every draw.
    fn arithmetic(cfg: Config, seed: u64) -> Self {
        let Config {
            field: k,
            f,
            levels,
            bits,
            mode,
            ..
        } = cfg;
        assert!(levels.is_power_of_two() && levels > 1);
        assert!(bits < 20 && (bits == 0 || mode == Mode::Value));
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
            seed,
            stock: None,
            absent: vec![],
            round: 0,
            net: None,
            view: View::default(),
            tape: vec![],
            fixture: Fixture::default(),
            pads: vec![],
            record: false,
            moves: Default::default(),
            stats: Outcome::default(),
            accusations: vec![],
            watch: None,
            columns: vec![],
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
    /// A uniform value of w bits, recorded on the tape as one entry.
    fn draw_bits(&mut self, w: u32) -> u32 {
        let x = match &self.fixture.replay {
            Some(r) => r.get(self.tape.len()).copied().unwrap_or(0),
            None => loop {
                let x = self.rng.next(self.k);
                if x < self.k.p >> w << w {
                    break x & ((1 << w) - 1);
                }
            },
        };
        self.tape.push(x);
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
    /// Move the secret behind an ideal dealer's sharing, holding the f
    /// observed shares fixed.
    fn shift(&mut self, row: &mut Row, pos: usize, delta: u32) {
        self.tape[pos] = self.k.add(self.tape[pos], delta);
        self.nudge(row, delta);
    }
    /// The same for a secret that is a function of others on the tape.
    fn nudge(&self, row: &mut Row, delta: u32) {
        for (x, w) in row.iter_mut().zip(&self.weights) {
            *x = self.k.add(*x, self.k.mul(w[0], delta))
        }
    }
    /// The move that makes `row` open to the forced value `offset` posts
    /// after everything already posted.
    fn delta(&self, row: &Row, offset: usize) -> u32 {
        // A run that opens more than the forced one stops at its round.
        let want = self
            .fixture
            .forced
            .as_ref()
            .and_then(|f| f.get(self.view.posts.len() + offset));
        want.map_or(0, |&want| self.k.sub(want, self.secret(row)))
    }
    fn faulty(&mut self, j: usize) {
        self.stats.faulty.insert(world::member(j));
    }

    /// One round: every validator posts its share of every opening under
    /// one signed root; readers keep readable posts and decode each opening
    /// from at least 2f + 1 posts on one degree-f polynomial.
    fn open_round(&mut self, items: Vec<Open>) -> Result<Vec<Opened>> {
        let n = self.n;
        let k = self.k;
        self.round += 1;
        let round = self.round;
        let silent = |j: usize| self.fixture.silent.contains(&j) || self.absent.contains(&j);
        let sent: Vec<Vec<Option<u32>>> = items
            .iter()
            .map(|it| {
                (0..n)
                    .map(|j| {
                        (!silent(j)).then(|| {
                            if self.fixture.wrong.contains(&j) {
                                k.add(it.row[j], 1)
                            } else {
                                it.row[j]
                            }
                        })
                    })
                    .collect()
            })
            .collect();
        let mut got = match &mut self.net {
            None => sent,
            Some(net) => {
                let (got, conflicts) =
                    Self::transport(net, &self.fixture, &self.corrupt, k.p, round, &items, &sent);
                for j in conflicts {
                    self.stats.faulty.insert(world::member(j));
                }
                got
            }
        };
        self.close(&mut got);
        let mut out = Vec::with_capacity(items.len());
        for (it, posts) in items.iter().zip(got) {
            let decoded = self.code.decode(&posts);
            let value = decoded.as_ref().map(|d| d.0);
            if let Some(want) = &self.fixture.forced
                && want.get(self.view.posts.len()) != value.as_ref()
            {
                return Err(Error::Forcing);
            }
            if self.record {
                self.view
                    .corrupt
                    .push(self.corrupt.iter().map(|&i| it.row[i]).collect());
            }
            self.view.posts.push(Post {
                round,
                label: it.label,
                index: it.index,
                sent: posts,
                value,
            });
            out.push(decoded);
        }
        Ok(out)
    }

    /// Close a round as soon as every opening decodes: drop the posts that
    /// are not on the board by then. Every sharing lies on one polynomial at
    /// all honest validators, so 2f + 1 agreeing posts hold f + 1 honest
    /// ones and fix the value, whoever is missing. No bound on how late a
    /// post is enters. A round that never decodes stops the batch.
    fn close(&mut self, got: &mut [Vec<Option<u32>>]) {
        let late = |j: usize| {
            let l = self
                .fixture
                .late
                .iter()
                .find(|l| l.0 == j && l.1 == self.round);
            l.map_or(0, |l| l.2)
        };
        let arrival: Vec<u64> = (0..self.n).map(late).collect();
        let at = |posts: &[Option<u32>], t: u64| -> Vec<Option<u32>> {
            posts
                .iter()
                .zip(&arrival)
                .map(|(&v, &a)| v.filter(|_| a <= t))
                .collect()
        };
        let mut times = arrival.clone();
        times.sort_unstable();
        times.dedup();
        let last = times.pop().unwrap_or(0);
        let decodes = |t: &u64| {
            got.iter()
                .all(|posts| self.code.decode(&at(posts, *t)).is_some())
        };
        let t = times.into_iter().find(decodes).unwrap_or(last);
        for posts in got.iter_mut() {
            *posts = at(posts, t)
        }
        if let Some(net) = &mut self.net {
            net.traffic.waited = net.traffic.waited.saturating_add(t)
        }
    }

    /// Sign, post and read one round. Returns the readable post of every
    /// validator for every slot, and the validators with two readable posts
    /// for one slot.
    fn transport(
        net: &mut Net,
        fx: &Fixture,
        corrupt: &[usize],
        p: u32,
        round: usize,
        items: &[Open],
        sent: &[Vec<Option<u32>>],
    ) -> (Vec<Vec<Option<u32>>>, Vec<usize>) {
        let n = sent.first().map_or(0, |s| s.len());
        let r = round as u32;
        let pki = net.reg.pki.clone();
        let mut got: Vec<Vec<Option<u32>>> = vec![vec![None; n]; items.len()];
        let mut clash: BTreeSet<(usize, usize)> = BTreeSet::new();
        // Two readable posts for one slot: the slot counts as missing.
        let mut record = |got: &mut Vec<Vec<Option<u32>>>, q: usize, j: usize, v: u32| {
            if clash.contains(&(q, j)) {
                return;
            }
            match got[q][j] {
                Some(w) if w != v => {
                    got[q][j] = None;
                    clash.insert((q, j));
                }
                _ => got[q][j] = Some(v),
            }
        };
        let mut counted = false;
        for j in 0..n {
            let mut leaves: Vec<Item> = items
                .iter()
                .zip(sent)
                .enumerate()
                .filter_map(|(q, (it, sent))| {
                    sent[j].map(|v| Item::post(q, it.label, it.index, vec![v]))
                })
                .collect();
            if leaves.is_empty() {
                continue;
            }
            if fx.stray.contains(&j) {
                leaves[0].slot = items.len() as u32
            }
            if fx.equivocate.contains(&j) {
                let mut twin = leaves[0].clone();
                twin.body[0] = (twin.body[0] + 1) % p;
                leaves.push(twin);
            }
            let c = if fx.equivocate.contains(&j) {
                net.board.commit_any(&pki, &net.session, r, j, leaves)
            } else {
                net.board.commit(&pki, &net.session, r, j, leaves, [0; 32])
            };
            net.traffic.signatures += 1;
            if !counted && !corrupt.contains(&j) {
                counted = true;
                net.traffic.elements += c.items.len();
                net.traffic.roots += 1;
                net.traffic.path_bytes += c.items.len() * c.message(0).opening.wire_len();
            }
            let mut signed = c.signed.clone();
            if fx.badsig.contains(&j) {
                signed.signature[0] ^= 1;
            }
            net.board.post(signed);
            if fx.tworoots.contains(&j) {
                let other = vec![Item::post(0, items[0].label, items[0].index, vec![0])];
                net.board.post(
                    net.board
                        .commit(&pki, &net.session, r, j, other, [0; 32])
                        .signed,
                )
            }
            // One value per slot, at the place the protocol gives the slot.
            let placed = c.items.iter().all(|it| {
                let want = items.get(it.slot as usize);
                it.body.len() == 1
                    && want.is_some_and(|w| w.label == it.label && w.index as u32 == it.index)
            });
            if placed
                && net.board.readable_all(
                    &net.session,
                    r,
                    j,
                    &c.items,
                    &c.delivery(None).unwrap(),
                    p,
                )
            {
                let mut first = vec![None; items.len()];
                for (at, it) in c.items.iter().enumerate() {
                    let q = it.slot as usize;
                    record(&mut got, q, j, it.body[0]);
                    let one = *first[q].get_or_insert(at);
                    if c.items[one].body != it.body {
                        let [a, b] =
                            [one, at].map(|i| net.board.proof(&net.session, &c.message(i)));
                        let twice = Evidence::double_message(&a.unwrap(), &b.unwrap());
                        net.board.evidence.push(twice);
                    }
                }
            }
        }
        // Injected posts: an adversary's own tree, every leaf claiming an
        // honest validator. Readers check each path; none opens.
        if let Some(&forger) = corrupt.first() {
            for &victim in &fx.forge {
                let leaves: Vec<Item> = items
                    .iter()
                    .enumerate()
                    .map(|(q, it)| {
                        Item::post(q, it.label, it.index, vec![(it.row[victim] + 1) % p])
                    })
                    .collect();
                let c = net
                    .board
                    .commit(&pki, &net.session, r, forger, leaves, [0; 32]);
                for q in 0..items.len() {
                    let mut m = c.message(q);
                    m.from = victim;
                    if net.board.readable(&net.session, &m, p) {
                        record(&mut got, q, victim, m.item.body[0]);
                    }
                }
            }
        }
        // Whom the evidence so far convicts: two statements for a round, or
        // two posts at one place.
        let convicted = net
            .board
            .evidence
            .iter()
            .filter_map(|e| e.convicts(net.board.roots.keys()));
        (
            got,
            convicted
                .map(|j| j as usize)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        )
    }

    #[cfg(test)]
    fn open_one(&mut self, label: &'static str, index: usize, row: &Row) -> Result<u32> {
        match self
            .open_round(vec![open(label, index, row.clone())])?
            .pop()
            .unwrap()
        {
            Some((v, bad)) => {
                for j in bad {
                    self.faulty(j)
                }
                Ok(v)
            }
            None => Err(Error::Undecodable),
        }
    }
    /// Every opening of a round must decode; off-polynomial
    /// posts are corrected and their authors listed.
    fn open_all(&mut self, items: Vec<Open>) -> Result<Row> {
        let opened = self.open_round(items)?;
        let mut out = Vec::with_capacity(opened.len());
        for o in opened {
            let (v, bad) = o.ok_or(Error::Undecodable)?;
            for j in bad {
                self.faulty(j)
            }
            out.push(v)
        }
        Ok(out)
    }

    /// Beaver products of one round: open x − a and y − b for every pair.
    fn products(&mut self, reqs: Vec<(&'static str, usize, Row, Row)>) -> Result<Vec<Row>> {
        Ok(self.products_and(reqs, vec![])?.0)
    }
    /// The same with further openings in the round.
    fn products_and(
        &mut self,
        reqs: Vec<(&'static str, usize, Row, Row)>,
        more: Vec<Open>,
    ) -> Result<(Vec<Row>, Row)> {
        let k = self.k;
        let mut triples = Vec::with_capacity(reqs.len());
        for (q, (_, _, x, y)) in reqs.iter().enumerate() {
            self.stats.products += 1;
            let t = if let Some(s) = &mut self.stock {
                let mut t = s.triples.pop().ok_or(Error::Offline)?;
                self.fit_triple(&mut t, x, y, 2 * q);
                t
            } else {
                let mut pair = vec![];
                let mut secret = 1;
                for (j, v) in [x, y].into_iter().enumerate() {
                    let pos = self.tape.len();
                    let z = self.draw();
                    let mut a = self.share(z);
                    let change = self.delta(&self.sub(v, &a), 2 * q + j);
                    self.shift(&mut a, pos, k.sub(0, change));
                    secret = k.mul(secret, self.tape[pos]);
                    pair.push(a)
                }
                let b = pair.pop().unwrap();
                Triple(pair.pop().unwrap(), b, self.share(secret))
            };
            triples.push(t);
        }
        let mut items = vec![];
        for ((label, i, x, y), Triple(a, b, _)) in reqs.iter().zip(&triples) {
            items.push(open(label, *i, self.sub(x, a)));
            items.push(open(label, *i, self.sub(y, b)));
        }
        items.extend(more);
        let mut opened = self.open_all(items)?;
        let more = opened.split_off(2 * triples.len());
        let products = triples
            .into_iter()
            .enumerate()
            .map(|(q, Triple(a, b, mut c))| {
                let (d, e) = (opened[2 * q], opened[2 * q + 1]);
                k.axpy(&mut c, d, &b);
                k.axpy(&mut c, e, &a);
                k.axpy(&mut c, 1, &self.constant(k.mul(d, e)));
                c
            })
            .collect();
        Ok((products, more))
    }
    #[cfg(test)]
    fn product(&mut self, label: &'static str, i: usize, x: &Row, y: &Row) -> Result<Row> {
        Ok(self
            .products(vec![(label, i, x.clone(), y.clone())])?
            .pop()
            .unwrap())
    }

    /// [r < a] from the digit tables: a sum, plus one product unless the
    /// low digit of a is zero.
    fn below(&self, t: &Table, a: usize) -> (Row, Option<(Row, Row)>) {
        if a == 0 {
            return (self.constant(0), None);
        }
        if a >= self.k.p as usize {
            return (self.constant(1), None);
        }
        if t.hi.len() == 1 {
            return (self.sum(&t.lo[..a]), None);
        }
        let (h, l) = (a / self.width, a % self.width);
        let out = self.sum(&t.hi[..h]);
        if l == 0 {
            return (out, None);
        }
        (out, Some((t.hi[h].clone(), self.sum(&t.lo[..l]))))
    }

    /// Comparisons [x > 0] for |x| <= bound, two rounds for any number.
    fn gts(&mut self, reqs: Vec<(usize, Row)>, bound: u32) -> Result<Vec<Row>> {
        self.gts_as(SEARCH, reqs, bound)
    }
    fn gts_as(&mut self, labels: Labels, reqs: Vec<(usize, Row)>, bound: u32) -> Result<Vec<Row>> {
        let k = self.k;
        assert!(bound <= k.p / 2);
        let mut tables = Vec::with_capacity(reqs.len());
        for (q, (_, x)) in reqs.iter().enumerate() {
            self.stats.comparisons += 1;
            let t = if let Some(s) = &mut self.stock {
                let mut t = s.tables.pop().ok_or(Error::Offline)?;
                self.fit_table(&mut t, x, q);
                t
            } else {
                let pos = self.tape.len();
                let z = self.draw();
                let mut mask = self.share(z);
                let change = self.delta(&self.add(x, &mask), q);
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
            tables.push(t);
        }
        let items = reqs
            .iter()
            .zip(&tables)
            .map(|((i, x), t)| open(labels[0], *i, self.add(x, &t.mask)))
            .collect();
        let cs = self.open_all(items)?;
        let mut parts = vec![];
        let mut wanted = vec![];
        for (((i, _), t), &c) in reqs.iter().zip(&tables).zip(&cs) {
            let lo = k.sub(c, bound);
            let hi = k.sub(c, 1);
            let a = self.below(t, hi as usize + 1);
            let b = self.below(t, lo as usize);
            for (label, (_, prod)) in [(labels[1], &a), (labels[2], &b)] {
                if let Some((x, y)) = prod {
                    wanted.push((label, *i, x.clone(), y.clone()));
                }
            }
            parts.push((a, b, lo > hi));
        }
        let mut prods = self.products(wanted)?.into_iter();
        Ok(parts
            .into_iter()
            .map(|((mut a, pa), (mut b, pb), wrap)| {
                if pa.is_some() {
                    k.axpy(&mut a, 1, &prods.next().unwrap());
                }
                if pb.is_some() {
                    k.axpy(&mut b, 1, &prods.next().unwrap());
                }
                self.add(&self.sub(&a, &b), &self.constant(wrap as u32))
            })
            .collect())
    }
    #[cfg(test)]
    fn gt(&mut self, i: usize, x: &Row, bound: u32) -> Result<Row> {
        Ok(self.gts(vec![(i, x.clone())], bound)?.pop().unwrap())
    }

    /// Preprocessed random sharings to open as the certificate's coins,
    /// `offset` openings into their round. Fixed before any order is posted
    /// and f validators hold f shares of each, so nobody predicts them; the
    /// opening corrects f wrong posts, so nobody biases them.
    fn coins(&mut self, offset: usize) -> Result<Vec<Open>> {
        let count = coins(self.k);
        let mut rows = Vec::with_capacity(count);
        for q in 0..count {
            let row = if let Some(s) = &mut self.stock {
                s.coins.pop().ok_or(Error::Offline)?
            } else {
                let pos = self.tape.len();
                let z = self.draw();
                let mut row = self.share(z);
                let change = self.delta(&row, offset + q);
                self.shift(&mut row, pos, change);
                row
            };
            rows.push(open("coin", q, row));
        }
        Ok(rows)
    }
    /// The certificate's weights, expanded from the opened coins with SHAKE.
    fn weights_from(&self, coins: &[u32]) -> Draw {
        let session = self.net.as_ref().map_or([0; 32], |n| n.session);
        let words: Vec<u8> = coins.iter().flat_map(|v| v.to_le_bytes()).collect();
        let key = sha3_256(&[b"pqtr/frel/v2/coins", &session, &words]);
        Draw::keyed(&key, b"certificate")
    }
}

#[cfg(test)]
mod frel_tests;
#[cfg(test)]
mod goods_tests;
