//! Price-only clearing among n = 3f + 1 validators. All parties live in one
//! address space; every message between them is a real one:
//! - owners seal their shares to the validators' per-ticket ML-KEM keys and
//!   sign them into pqtr-sched cells, which the chain admits under reserved,
//!   acknowledged, funded tickets (`seal`, `world`);
//! - preprocessing is a protocol among the validators with identifiable
//!   abort (`prep`);
//! - every round of posts is one ML-DSA-65 signature per validator over a
//!   Merkle root, read by pqtr-mpc's readable rule (`net`);
//! - the beacon is a set of preprocessed random sharings opened after the
//!   batch is decided;
//! - a validator whose validity post is off the decoded polynomial shows its
//!   ticket key, and anyone settles the show.
mod clear;
mod draw;
mod field;
mod net;
pub mod prep;
mod proof;
mod seal;
mod trial;
mod world;
use draw::Draw;
pub use field::Field;
use field::*;
use net::{Board, Item};
use pqtr_core::{Hash, sha3_256};
use pqtr_sched::{Kind, Member, Tag};
pub use prep::{Adversary, Deviation, Stock, Traffic};
use prep::{Table, Triple};
pub use trial::{Faults, Trial};
use std::collections::BTreeSet;
use std::sync::Arc;
use world::{Registry, World};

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
}
#[derive(Default, Debug)]
pub struct Outcome {
    pub price: usize,
    pub padded: Vec<Option<u32>>,
    pub rejected: Vec<(usize, Error)>,
    /// (order, member) for every published ticket key.
    pub exposed: Vec<(usize, Member)>,
    /// Members shown faulty: a show that settles against them, no show
    /// when one was due, two readable posts for one slot, or a post off
    /// the decoded polynomial after validity.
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
    /// Path bytes if every post travelled with its own path.
    pub path_bytes: usize,
    /// ML-DSA signatures made by all validators, and ML-DSA
    /// acknowledgments for reservations.
    pub signatures: usize,
    pub acknowledgments: usize,
    /// Blocks spent waiting for posts, over all rounds.
    pub waited: u64,
    /// Bytes of all sealed orders and of all cells on chain.
    pub order_bytes: usize,
    pub cell_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct Config {
    /// A ticketed lane's tag (`Kind::Clock`).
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
    /// Synchrony bound: every honest post of a round is on the board within
    /// this many blocks. The validity round waits this long for anybody
    /// missing; the other rounds go on as soon as they decode.
    pub delta: u64,
}

/// Field elements of the opened beacon: at least 128 bits.
pub fn coins(k: Field) -> usize {
    128usize.div_ceil(k.p.ilog2() as usize)
}

impl Config {
    fn valid(&self, orders: usize) -> bool {
        let p = self.field.p as usize;
        !(self.tag.kind != Kind::Clock
            || self.field.d < 2
            || !(p + 1).is_power_of_two()
            || self.f > (p - 2) / 3
            || !self.levels.is_power_of_two()
            || self.levels < 2
            || !(1..=8).contains(&self.fan)
            || self.levels >= p
            || self.bits >= 20
            || (self.bits > 0 && self.mode == Mode::Bit)
            || self.levels + self.bits + 2 >= p
            || orders > 1 << self.tickets
            || orders.max(1) > (p / 2) / ((1usize << self.bits) - 1).max(1))
    }
    /// log2 of the ways of each search step; the last takes the remainder.
    fn steps(&self) -> Vec<u32> {
        let mut left = self.levels.ilog2();
        let mut out = vec![];
        while left > 0 {
            out.push(left.min(self.fan));
            left -= left.min(self.fan);
        }
        out
    }
    fn comparisons(&self, b: usize) -> usize {
        let search: usize = self.steps().iter().map(|s| (1 << s) - 1).sum();
        search + if self.mode == Mode::Bit { b } else { 0 }
    }
    fn triples(&self, b: usize) -> usize {
        let c = self.comparisons(b);
        2 * c + if self.mode == Mode::Bit { 2 * b } else { b }
    }
    /// Run preprocessing among the validators for a batch of `b` orders.
    pub fn prepare(&self, b: usize, seed: u64, adv: &Adversary) -> Option<Stock> {
        let n = 3 * self.f + 1;
        let reg = Registry::get(self.tag, n, self.tickets);
        prep::prepare(
            prep::Params {
                k: self.field,
                f: self.f,
                n,
                comparisons: self.comparisons(b),
                triples: self.triples(b),
                coins: coins(self.field),
            },
            &reg.pki,
            &self.tag.encode(),
            seed,
            adv,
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
        let mut online = net.traffic;
        online.acknowledgments = net.world.acknowledgments;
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
    skip: bool,
    forced: Option<Vec<u32>>,
    replay: Option<Row>,
    script: Vec<E>,
    /// Honest validators in whose name the adversary injects posts.
    forge: Vec<usize>,
    /// Corrupt validators that commit two values for one slot.
    equivocate: Vec<usize>,
    /// Corrupt validators whose round roots carry a broken signature.
    badsig: Vec<usize>,
    /// (order, validator): the owner seals a non-canonical column.
    garble: Vec<(usize, usize)>,
    /// Corrupt validators that complain about order 0's wrap.
    complain: Vec<usize>,
    /// (validator, round, blocks): a post that arrives late.
    late: Vec<(usize, usize, u64)>,
    /// (order, validator): after validity this corrupt validator backs the
    /// other polynomial of a `split` order.
    turn: Vec<(usize, usize)>,
    /// Corrupt wrong posters show their ticket key anyway.
    show: bool,
}

/// One order as sealed: its roster, its bytes and its ticket.
struct Sealed {
    roster: seal::Roster,
    bytes: Vec<u8>,
    ticket: u32,
}

/// The real transport around one batch.
struct Net {
    reg: Arc<Registry>,
    world: World,
    board: Board,
    session: Hash,
    last: usize,
    sealed: Vec<Option<Sealed>>,
    traffic: Online,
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
    beacon: Option<Draw>,
    seed: u64,
    stock: Option<Stock>,
    /// Validators excluded by preprocessing: they hold no shares.
    absent: Vec<usize>,
    /// (order, validator) pairs with no validity posts: a complaint.
    mute: BTreeSet<(usize, usize)>,
    net: Option<Net>,
    view: View,
    tape: Row,
    fixture: Fixture,
    pads: Row,
    stats: Outcome,
    /// A validator whose opened columns are kept in `columns` for display.
    watch: Option<usize>,
    columns: Vec<(usize, Row)>,
}

/// One opening of a round.
struct Open {
    label: &'static str,
    index: usize,
    row: Row,
    /// The order whose validity this checks, for complaints.
    order: Option<usize>,
}
fn open(label: &'static str, index: usize, row: Row) -> Open {
    Open {
        label,
        index,
        row,
        order: None,
    }
}
type Opened = Option<(u32, Vec<usize>)>;

impl Engine {
    fn new(cfg: Config, seed: u64) -> Self {
        let mut e = Self::arithmetic(cfg, seed);
        let reg = Registry::get(cfg.tag, e.n, cfg.tickets);
        e.net = Some(Net {
            world: World::new(reg.clone()),
            reg,
            board: Board::default(),
            session: [0; 32],
            last: 0,
            sealed: vec![],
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
            beacon: None,
            seed,
            stock: None,
            absent: vec![],
            mute: BTreeSet::new(),
            net: None,
            view: View::default(),
            tape: vec![],
            fixture: Fixture::default(),
            pads: vec![],
            stats: Outcome::default(),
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
    /// The move that makes `row` open to the forced value `offset` posts
    /// after everything already posted.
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
    fn faulty(&mut self, j: usize) {
        self.stats.faulty.insert(world::member(j));
    }

    /// One round: every validator posts its share of every opening under
    /// one signed root; readers keep readable posts and decode each opening
    /// from at least 2f + 1 posts on one degree-f polynomial.
    fn open_round(&mut self, round: usize, items: Vec<Open>) -> Result<Vec<Opened>> {
        let n = self.n;
        let k = self.k;
        let silent = |j: usize, it: &Open| {
            self.fixture.silent.contains(&j)
                || self.absent.contains(&j)
                || it.order.is_some_and(|i| self.mute.contains(&(i, j)))
        };
        let sent: Vec<Vec<Option<u32>>> = items
            .iter()
            .map(|it| {
                (0..n)
                    .map(|j| {
                        (!silent(j, it)).then(|| {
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
                let (got, conflicts) = Self::transport(net, &self.fixture, &self.corrupt, k.p, round, &items, &sent);
                for j in conflicts {
                    self.stats.faulty.insert(world::member(j));
                }
                got
            }
        };
        self.close(round, &items, &mut got);
        let mut out = Vec::with_capacity(items.len());
        for (it, posts) in items.iter().zip(got) {
            let decoded = self.code.decode(&posts);
            let value = decoded.as_ref().map(|d| d.0);
            if let Some(want) = &self.fixture.forced
                && want.get(self.view.posts.len()) != value.as_ref()
            {
                return Err(Error::Forcing);
            }
            if self.stock.is_none() {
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

    /// Close a round: drop the posts that are not on the board by then.
    ///
    /// Decoding from 2f + 1 agreeing posts is safe as soon as it succeeds
    /// when the dealing is known to be consistent. The validity round is
    /// what establishes that, and an honest post still missing there may be
    /// the one that is off the polynomial. So it closes only when every
    /// validator's posts are in or delta blocks have passed.
    fn close(&mut self, round: usize, items: &[Open], got: &mut [Vec<Option<u32>>]) {
        let late = |j: usize| {
            let l = self.fixture.late.iter().find(|l| l.0 == j && l.1 == round);
            l.map_or(0, |l| l.2)
        };
        let arrival: Vec<u64> = (0..self.n).map(late).collect();
        let at = |posts: &[Option<u32>], t: u64| -> Vec<Option<u32>> {
            posts.iter().zip(&arrival).map(|(&v, &a)| v.filter(|_| a <= t)).collect()
        };
        let done = |t: u64| {
            items.iter().zip(&*got).all(|(it, posts)| {
                let seen = at(posts, t);
                match it.order {
                    Some(i) => (0..self.n).all(|j| seen[j].is_some() || self.mute.contains(&(i, j))),
                    None => self.code.decode(&seen).is_some(),
                }
            })
        };
        let delta = self.cfg.delta;
        let validity = items.iter().any(|it| it.order.is_some());
        // With nothing late, only the validity round can have to wait.
        let t = if !validity && arrival.iter().all(|&a| a == 0) {
            0
        } else {
            (0..delta).find(|&t| done(t)).unwrap_or(delta)
        };
        for posts in got.iter_mut() {
            *posts = at(posts, t)
        }
        if let Some(net) = &mut self.net {
            net.traffic.waited += t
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
        assert!(round > net.last, "one root per validator and round");
        net.last = round;
        let pki = net.reg.pki.clone();
        let mut got: Vec<Vec<Option<u32>>> = vec![vec![None; n]; items.len()];
        let mut clash: BTreeSet<(usize, usize)> = BTreeSet::new();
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
                .enumerate()
                .filter_map(|(q, it)| sent[q][j].map(|v| Item::post(q, it.label, it.index, vec![v])))
                .collect();
            if leaves.is_empty() {
                continue;
            }
            if fx.equivocate.contains(&j) {
                let mut twin = leaves[0].clone();
                twin.body[0] = (twin.body[0] + 1) % p;
                leaves.push(twin);
            }
            let c = net::commit(&pki, &net.session, r, j, leaves);
            net.traffic.signatures += 1;
            if !counted && !corrupt.contains(&j) {
                counted = true;
                net.traffic.elements += c.items.len();
                net.traffic.roots += 1;
                net.traffic.path_bytes += c.items.len() * net::path_bytes(c.items.len());
            }
            let mut root = c.root.clone();
            if fx.badsig.contains(&j) {
                root.sig[0] ^= 1;
            }
            net.board.post(&pki, &net.session, root);
            if net.board.readable_all(&net.session, r, j, &c.items, p) {
                for it in &c.items {
                    record(&mut got, it.slot as usize, j, it.body[0]);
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
                    .map(|(q, it)| Item::post(q, it.label, it.index, vec![(it.row[victim] + 1) % p]))
                    .collect();
                let c = net::commit(&pki, &net.session, r, forger, leaves);
                for q in 0..items.len() {
                    let mut m = c.message(q);
                    m.from = victim;
                    if net.board.readable(&net.session, &m, p) {
                        record(&mut got, q, victim, m.item.body[0]);
                    }
                }
            }
        }
        let conflicts = clash.iter().map(|&(_, j)| j).collect::<BTreeSet<_>>();
        (got, conflicts.into_iter().collect())
    }

    fn open_one(&mut self, round: usize, label: &'static str, index: usize, row: &Row) -> Result<u32> {
        match self.open_round(round, vec![open(label, index, row.clone())])?.pop().unwrap() {
            Some((v, bad)) => {
                for j in bad {
                    self.faulty(j)
                }
                Ok(v)
            }
            None => Err(Error::Undecodable),
        }
    }
    /// Every opening of a round after validity must decode; off-polynomial
    /// posts are corrected and their authors listed.
    fn open_all(&mut self, round: usize, items: Vec<Open>) -> Result<Row> {
        let opened = self.open_round(round, items)?;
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
    fn products(&mut self, round: usize, reqs: Vec<(&'static str, usize, Row, Row)>) -> Result<Vec<Row>> {
        let k = self.k;
        let mut triples = Vec::with_capacity(reqs.len());
        for (q, (_, _, x, y)) in reqs.iter().enumerate() {
            self.stats.products += 1;
            let t = if let Some(s) = &mut self.stock {
                s.triples.pop().ok_or(Error::Offline)?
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
        let opened = self.open_all(round, items)?;
        Ok(triples
            .into_iter()
            .enumerate()
            .map(|(q, Triple(a, b, mut c))| {
                let (d, e) = (opened[2 * q], opened[2 * q + 1]);
                k.axpy(&mut c, d, &b);
                k.axpy(&mut c, e, &a);
                k.axpy(&mut c, 1, &self.constant(k.mul(d, e)));
                c
            })
            .collect())
    }
    #[cfg(test)]
    fn product(&mut self, round: usize, label: &'static str, i: usize, x: &Row, y: &Row) -> Result<Row> {
        Ok(self.products(round, vec![(label, i, x.clone(), y.clone())])?.pop().unwrap())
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
    fn gts(&mut self, round: usize, reqs: Vec<(usize, Row)>, bound: u32) -> Result<Vec<Row>> {
        let k = self.k;
        assert!(bound <= k.p / 2);
        let mut tables = Vec::with_capacity(reqs.len());
        for (q, (_, x)) in reqs.iter().enumerate() {
            self.stats.comparisons += 1;
            let t = if let Some(s) = &mut self.stock {
                s.tables.pop().ok_or(Error::Offline)?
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
            .map(|((i, x), t)| open("masked", *i, self.add(x, &t.mask)))
            .collect();
        let cs = self.open_all(round, items)?;
        let mut parts = vec![];
        let mut wanted = vec![];
        for (((i, _), t), &c) in reqs.iter().zip(&tables).zip(&cs) {
            let lo = k.sub(c, bound);
            let hi = k.sub(c, 1);
            let a = self.below(t, hi as usize + 1);
            let b = self.below(t, lo as usize);
            for (label, (_, prod)) in [("high", &a), ("low", &b)] {
                if let Some((x, y)) = prod {
                    wanted.push((label, *i, x.clone(), y.clone()));
                }
            }
            parts.push((a, b, lo > hi));
        }
        let mut prods = self.products(round + 1, wanted)?.into_iter();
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
    fn gt(&mut self, round: usize, i: usize, x: &Row, bound: u32) -> Result<Row> {
        Ok(self.gts(round, vec![(i, x.clone())], bound)?.pop().unwrap())
    }

    /// Open preprocessed random sharings after the decision and key the
    /// beacon to them. The coins are fixed before any order is sealed and
    /// f validators hold f shares of each, so nobody predicts them; the
    /// opening corrects f wrong posts, so nobody biases them. Every point,
    /// coefficient and certificate weight is expanded from them with SHAKE.
    fn open_beacon(&mut self, round: usize) -> Result<()> {
        let count = coins(self.k);
        let mut rows = Vec::with_capacity(count);
        for q in 0..count {
            let row = if let Some(s) = &mut self.stock {
                s.coins.pop().ok_or(Error::Offline)?
            } else {
                let pos = self.tape.len();
                let z = self.draw();
                let mut row = self.share(z);
                let change = self.delta(&row, q);
                self.shift(&mut row, pos, change);
                row
            };
            rows.push(open("coin", q, row));
        }
        let values = self.open_all(round, rows)?;
        let session = self.net.as_ref().map_or([0; 32], |n| n.session);
        let words: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
        let key = sha3_256(&[b"pqtr/frel/v1/beacon", &session, &words]);
        self.beacon = Some(Draw::keyed(&key, b"beacon"));
        Ok(())
    }
}

#[cfg(test)]
mod frel_tests;
