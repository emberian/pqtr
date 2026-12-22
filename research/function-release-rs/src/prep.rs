//! Preprocessing among the validators, actively secure with identifiable
//! abort, after pqtr-mpc (`protocol.rs`): every party's traffic in a round
//! is one signed Merkle root (`net`), every challenge comes from
//! commit-reveal coins drawn after everything it checks is fixed, and a
//! failed check is settled by replay. Nothing secret has been opened when a
//! check fails, so on failure every party publishes its seed and the deals
//! it received; everyone replays every party's program and blames exactly
//! the parties whose signed traffic differs from the replay. The attempt is
//! discarded and the next runs without them.
//!
//! One attempt, over the parties still active:
//! 1. **Deal.** Each dealer privately sends every other party its
//!    evaluations of independent degree-f and degree-2f polynomials with the
//!    same uniform constant, `chunks` usable pairs and one sacrificial pair
//!    per audit, and posts a commitment to a coin.
//! 2. **Reveal.** Coins are revealed. A missing or wrong reveal blames its
//!    author directly. The challenge is the hash of all reveals.
//! 3. **Audit.** Each party posts, per dealer and audit, the sacrifice plus
//!    the challenge-weighted combination of that dealer's usable pairs, or a
//!    complaint if a deal did not reach it readably. Both degrees and equal
//!    constants are checked.
//! 4. Locally mix the dealers' pairs with n − f rows of a Vandermonde matrix
//!    over the active dealers. Any n − f honest columns span the output.
//! 5. **Products and openings**, in rounds: Beaver triples and squares of
//!    random values, opened squares give random bits, indicator vectors of
//!    the comparison masks' and the tickets' random digits are built level by
//!    level, the tickets' are multiplied by their random scalars, and the
//!    all-ones comparison mask is rejected by one more product and opening.
//!    A product broadcasts the local product plus
//!    the high sharing of a fresh pair and requires an exact degree-2f word;
//!    an opening requires an exact degree-f word.
//!
//! A party with no readable post in a round blames itself (the board is
//! synchronous). A failed audit or word starts a dispute. A party that
//! claims a deal is missing while the dealer committed it puts the pair on
//! the relay list: in later attempts their deals go over the board. Either
//! the dealer or the recipient of such a pair is corrupt, so the relayed
//! shares are already the adversary's. An honest party is in at most f such
//! pairs, so a party in more than f is excluded.
//!
//! The challenge has commit-reveal bias: a coalition that withholds reveals
//! forces another attempt and is excluded for it. A false complaint, made
//! after the challenge is known, also forces one and uses up one of the
//! complainer's f pairs. So a coalition of f sees at most (f + 1)^2
//! challenges, and every audit bound is multiplied by that.
use crate::{
    draw::Draw,
    field::*,
    mask::{Mask, Scale, Shape as OrderShape},
    net::{self, Board, Item, Pid, Pki},
};
use pqtr_core::{Hash, sha3_256};
use std::collections::BTreeSet;

pub struct Triple(pub Row, pub Row, pub Row);
pub struct Table {
    pub mask: Row,
    pub hi: Vec<Row>,
    pub lo: Vec<Row>,
}

/// Per validator, in the attempt that succeeded.
#[derive(Default, Debug, Clone, Copy)]
pub struct Traffic {
    /// Field elements one dealer sends point to point.
    pub private: usize,
    /// Field elements one party posts.
    pub broadcasts: usize,
    pub rounds: usize,
    pub pairs: usize,
    pub products: usize,
    pub candidates: usize,
    /// Merkle path bytes one dealer attaches to its private messages.
    pub path_bytes: usize,
}

#[derive(Default)]
pub struct Stock {
    pub triples: Vec<Triple>,
    pub tables: Vec<Table>,
    /// One per ticket, by ticket index. A ticket that brings no order takes
    /// its mask with it.
    pub masks: Vec<Mask>,
    /// Random sharings, opened as the certificate's coins.
    pub coins: Vec<Row>,
    /// Validators excluded by blame. Their positions hold no shares.
    pub absent: Vec<Pid>,
    pub traffic: Traffic,
    pub attempts: Vec<Attempt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deviation {
    /// A deal off the dealer's polynomial at one recipient.
    Deal,
    /// High sharing of the first pair with another constant.
    Link,
    /// A wrong audit value.
    Audit,
    /// A wrong degree-2f product broadcast.
    Product,
    /// A wrong degree-f opening.
    Reveal,
    /// No coin reveal.
    Withhold,
    /// A reveal of another coin than the committed one.
    Recoin,
    /// No post in the first product round.
    Silent,
    /// A deal committed but not delivered to one party, another one in
    /// every attempt.
    Hide,
    /// A received deal claimed missing.
    Complain,
    /// A deal delivered in an honest dealer's name.
    Forge,
    /// Another seed presented in the dispute.
    Lie,
    /// No received deal presented in the dispute.
    Conceal,
}

/// Corrupt parties and what each does. A party not listed is honest.
#[derive(Clone, Default, Debug)]
pub struct Adversary {
    pub acts: Vec<(Pid, Deviation)>,
    /// (attempt, party): an honest party whose audit post of that attempt
    /// misses its round.
    pub late: Vec<(u64, Pid)>,
}

impl Adversary {
    fn does(&self, p: Pid, d: Deviation) -> bool {
        self.acts.contains(&(p, d))
    }
    fn corrupt(&self, p: Pid) -> bool {
        self.acts.iter().any(|a| a.0 == p)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Parties with no readable post in a round, or no valid coin reveal.
    Missing(u32),
    /// A failed audit or word in this round, settled by replay.
    Dispute(u32),
    /// Too many rejected candidates or zero squares: chance, nobody's fault.
    Short,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub active: Vec<Pid>,
    pub failure: Option<Failure>,
    pub blamed: Vec<Pid>,
    pub relayed: Vec<(Pid, Pid)>,
}

#[derive(Clone, Copy)]
pub struct Params {
    pub k: Field,
    pub f: usize,
    pub n: usize,
    pub comparisons: usize,
    pub triples: usize,
    pub coins: usize,
    pub tickets: usize,
    pub order: OrderShape,
}

impl Params {
    fn shape(&self) -> Shape {
        let k = self.k;
        let bits = k.p.ilog2() as usize + 1;
        assert_eq!(k.p, (1 << bits) - 1);
        let split = bits.div_ceil(2);
        let entries = (1 << split) + (1 << (bits - split));
        // Two spare tables for up to 64 comparisons where a reject has
        // probability <= 1/8191: three rejects in 66 have probability below
        // 10^-7. A shortage costs a fresh attempt before any order exists.
        let candidates =
            self.comparisons + if self.comparisons <= 64 && bits >= 13 { 2 } else { 8 };
        let draws = bits * candidates + self.tickets * self.order.order_bits() + 32;
        // An indicator vector of w bits takes 2^w - w - 1 products.
        let table = entries - bits - 2;
        let mask = self.order.randoms() + self.order.products();
        let count = 3 * self.triples
            + 2 * draws
            + candidates * (table + 1)
            + self.tickets * mask
            + self.coins;
        Shape {
            bits,
            split,
            candidates,
            draws,
            chunks: count.div_ceil(self.n - self.f),
            // At least 128 bits for one bad dealer's linear consistency test.
            checks: 128usize.div_ceil(k.p.ilog2() as usize),
        }
    }
}

#[derive(Clone, Copy)]
struct Shape {
    bits: usize,
    split: usize,
    candidates: usize,
    draws: usize,
    chunks: usize,
    checks: usize,
}

// Coordinates 0..degree are uniform samples at the nodes 0, xs[..degree].
// Extend to the other points.
struct Encoder {
    weights: Vec<Row>,
}
impl Encoder {
    fn new(k: Field, xs: &[u32], d: usize) -> Self {
        let mut nodes = vec![0];
        nodes.extend(&xs[..d]);
        Self {
            weights: xs[d..].iter().map(|&x| k.lagrange(&nodes, x)).collect(),
        }
    }
    fn deal(&self, k: Field, n: usize, x: u32, r: &mut Draw) -> Row {
        let mut samples = vec![x];
        samples.extend((0..n - self.weights.len()).map(|_| r.next(k)));
        let mut out = samples[1..].to_vec();
        out.extend(self.weights.iter().map(|w| k.dot(w, &samples)));
        out
    }
}

/// One attempt's fixed data.
struct Ctx<'a> {
    p: Params,
    s: Shape,
    active: Vec<Pid>,
    low: Code,
    high: Code,
    session: Hash,
    pki: &'a Pki,
    seeds: Vec<[u8; 32]>,
    relay: &'a BTreeSet<(Pid, Pid)>,
}

const DEAL: u32 = 1;
const REVEAL: u32 = 2;
const AUDIT: u32 = 3;

fn coin(seed: &[u8; 32]) -> [u8; 32] {
    sha3_256(&[b"pqtr/frel/v1/prep-coin", seed])
}
fn words(h: &[u8; 32]) -> Vec<u32> {
    h.chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()) & 0xffff)
        .chain(h.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()) >> 16))
        .collect()
}
fn commitment(session: &Hash, p: Pid, coin: &[u8; 32]) -> Vec<u32> {
    words(&sha3_256(&[
        b"pqtr/frel/v1/prep-commit",
        session,
        &(p as u64).to_le_bytes(),
        coin,
    ]))
}

/// A dealer's whole program for the deal round, from its seed: the rows of
/// its pairs (over the active parties) and its committed items.
fn dealing(c: &Ctx, di: usize, seed: &[u8; 32], dev: &Adversary, honest: bool) -> (Vec<Row>, Vec<Row>, Vec<Item>) {
    let k = c.p.k;
    let na = c.active.len();
    let me = c.active[di];
    let xs: Row = c.active.iter().map(|&p| p as u32 + 1).collect();
    let a = Encoder::new(k, &xs, c.p.f);
    let b = Encoder::new(k, &xs, 2 * c.p.f);
    let mut r = Draw::keyed(seed, b"pqtr/frel/v1/prep-deal");
    let (mut lo, mut hi) = (vec![], vec![]);
    let victim = (0..na).find(|&i| i != di && !dev.corrupt(c.active[i]));
    for i in 0..c.s.chunks + c.s.checks {
        let x = r.next(k);
        let y = if !honest && i == 0 && dev.does(me, Deviation::Link) {
            k.add(x, 1)
        } else {
            x
        };
        let mut row = a.deal(k, na, x, &mut r);
        if !honest && i == 0 && dev.does(me, Deviation::Deal)
            && let Some(v) = victim
        {
            row[v] = k.add(row[v], 1)
        }
        lo.push(row);
        hi.push(b.deal(k, na, y, &mut r));
    }
    let mut items = vec![];
    for ri in (0..na).filter(|&ri| ri != di) {
        let body = lo.iter().zip(&hi).flat_map(|(l, h)| [l[ri], h[ri]]).collect();
        items.push(Item {
            to: Some(c.active[ri]),
            slot: items.len() as u32,
            label: "deal",
            index: me as u32,
            body,
        });
    }
    items.push(Item {
        to: None,
        slot: items.len() as u32,
        label: "commit",
        index: me as u32,
        body: commitment(&c.session, me, &coin(seed)),
    });
    (lo, hi, items)
}

/// What each party posted in a round, as readers read it, and what the
/// round decoded to.
#[derive(Default, Clone)]
struct Record {
    posts: Vec<Option<Row>>,
    decoded: Option<Row>,
}

#[derive(Default)]
struct Transcript {
    coin: Hash,
    rounds: Vec<(u32, Record)>,
}

#[derive(Debug)]
enum Stop {
    Missing(u32, Vec<Pid>),
    Dispute(u32),
}

#[derive(Clone, Copy, PartialEq)]
enum Deg {
    Low,
    High,
}

/// Where a round's posts go: the live board, or the replay of a dispute,
/// which compares what a party's program posts with what it did post.
trait Source {
    /// Every party's post of this round (rows over the active parties):
    /// the opened values, or the reason to stop.
    fn exchange(&mut self, round: u32, items: &[(Deg, Row)]) -> Result<Row, Stop>;
    fn audit(&mut self, posts: Vec<Row>, dealers: usize) -> Result<(), Stop>;
}

struct Live<'a, 'b> {
    c: &'a Ctx<'b>,
    adv: &'a Adversary,
    board: Board,
    t: Transcript,
    traffic: Traffic,
    number: u64,
}

impl Live<'_, '_> {
    /// Commit, sign and post one vector per party; read them back.
    fn post_all(&mut self, round: u32, label: &'static str, bound: u32, mut posts: Vec<Option<Row>>) -> Result<Vec<Row>, Stop> {
        let c = self.c;
        let mut read = vec![];
        let mut missing = vec![];
        let mut counted = false;
        for (pi, post) in posts.iter_mut().enumerate() {
            let me = c.active[pi];
            let Some(body) = post.take() else {
                missing.push(me);
                read.push(None);
                continue;
            };
            if !counted {
                counted = true;
                self.traffic.broadcasts += body.len();
                self.traffic.rounds += 1;
            }
            let items = vec![Item::post(0, label, me, body)];
            let committed = net::commit(c.pki, &c.session, round, me, items);
            self.board.post(c.pki, &c.session, committed.root.clone());
            if self
                .board
                .readable_all(&c.session, round, me, &committed.items, bound)
            {
                read.push(Some(committed.items[0].body.clone()));
            } else {
                missing.push(me);
                read.push(None);
            }
        }
        self.t.rounds.push((
            round,
            Record {
                posts: read.clone(),
                decoded: None,
            },
        ));
        if !missing.is_empty() {
            return Err(Stop::Missing(round, missing));
        }
        Ok(read.into_iter().map(Option::unwrap).collect())
    }
}

/// Transpose: one row per item over parties to one vector per party.
fn columns(items: &[(Deg, Row)], na: usize) -> Vec<Row> {
    (0..na).map(|j| items.iter().map(|(_, r)| r[j]).collect()).collect()
}

fn decode(c: &Ctx, items: &[(Deg, Row)], posts: &[Row]) -> Option<Row> {
    items
        .iter()
        .enumerate()
        .map(|(q, (deg, _))| {
            let word: Row = posts.iter().map(|p| p[q]).collect();
            match deg {
                Deg::Low => c.low.checked(&word),
                Deg::High => c.high.checked(&word),
            }
        })
        .collect()
}

impl Source for Live<'_, '_> {
    fn exchange(&mut self, round: u32, items: &[(Deg, Row)]) -> Result<Row, Stop> {
        let c = self.c;
        let mut posts: Vec<Option<Row>> = columns(items, c.active.len()).into_iter().map(Some).collect();
        for (pi, &me) in c.active.iter().enumerate() {
            let dev = |d| self.adv.does(me, d);
            if round == AUDIT + 1 && dev(Deviation::Silent) {
                posts[pi] = None;
            }
            let first = |want: Deg| items.iter().position(|(d, _)| *d == want);
            let post = &mut posts[pi];
            if let Some(v) = post {
                if round == AUDIT + 1 && dev(Deviation::Product) && let Some(q) = first(Deg::High) {
                    v[q] = c.p.k.add(v[q], 1)
                }
                if round == AUDIT + 2 && dev(Deviation::Reveal) && let Some(q) = first(Deg::Low) {
                    v[q] = c.p.k.add(v[q], 1)
                }
            }
        }
        let read = self.post_all(round, "exchange", c.p.k.p, posts)?;
        let decoded = decode(c, items, &read);
        self.t.rounds.last_mut().unwrap().1.decoded = decoded.clone();
        decoded.ok_or(Stop::Dispute(round))
    }
    fn audit(&mut self, mut posts: Vec<Row>, dealers: usize) -> Result<(), Stop> {
        let c = self.c;
        for (pi, &me) in c.active.iter().enumerate() {
            if self.adv.does(me, Deviation::Audit) && posts[pi][0] == 0 {
                posts[pi][1] = c.p.k.add(posts[pi][1], 1)
            }
        }
        let on_time = |pi: usize| !self.adv.late.contains(&(self.number, c.active[pi]));
        let posts = posts.into_iter().enumerate().map(|(pi, p)| on_time(pi).then_some(p)).collect();
        let read = self.post_all(AUDIT, "audit", c.p.k.p, posts)?;
        if !audit_ok(c, &read, dealers) {
            return Err(Stop::Dispute(AUDIT));
        }
        self.t.rounds.last_mut().unwrap().1.decoded = Some(vec![]);
        Ok(())
    }
}

/// Every dealer's audit words: no complaint, both degrees, equal constants.
fn audit_ok(c: &Ctx, posts: &[Row], dealers: usize) -> bool {
    let w = 1 + 2 * c.s.checks;
    (0..dealers).all(|d| {
        posts.iter().all(|p| p[d * w] == 0)
            && (0..c.s.checks).all(|j| {
                let word = |o: usize| -> Row { posts.iter().map(|p| p[d * w + 1 + 2 * j + o]).collect() };
                matches!((c.low.checked(&word(0)), c.high.checked(&word(1))), (Some(a), Some(b)) if a == b)
            })
    })
}

/// The dispute's view of one round: what each party's program posts given
/// the inbox it presented, against what it posted.
struct Replay<'a> {
    t: &'a Transcript,
    at: usize,
    blamed: BTreeSet<usize>,
}

impl Replay<'_> {
    fn compare(&mut self, expected: Vec<Row>) -> Result<Option<Row>, Stop> {
        let Some((round, rec)) = self.t.rounds.get(self.at) else {
            return Err(Stop::Dispute(0));
        };
        self.at += 1;
        for (pi, e) in expected.iter().enumerate() {
            if rec.posts[pi].as_ref() != Some(e) {
                self.blamed.insert(pi);
            }
        }
        match &rec.decoded {
            Some(d) => Ok(Some(d.clone())),
            None => Err(Stop::Dispute(*round)),
        }
    }
}

impl Source for Replay<'_> {
    fn exchange(&mut self, _: u32, items: &[(Deg, Row)]) -> Result<Row, Stop> {
        let n = items.first().map_or(0, |i| i.1.len());
        self.compare(columns(items, n)).map(Option::unwrap)
    }
    fn audit(&mut self, posts: Vec<Row>, _: usize) -> Result<(), Stop> {
        self.compare(posts).map(|_| ())
    }
}

/// Inboxes: `recv[d][r]` is what dealer d's deal to r says, as r holds it;
/// `own` is each dealer's evaluation at itself.
struct Received {
    recv: Vec<Vec<Option<Row>>>,
}

impl Ctx<'_> {
    /// Steps 3–5 for every party at once, given their inboxes and the coin.
    fn compute(&self, inbox: &Received, coin: &Hash, src: &mut dyn Source) -> Result<Stock, Stop> {
        let k = self.p.k;
        let s = self.s;
        let na = self.active.len();
        // Audit posts: per dealer a complaint flag and 2 values per check.
        let mut beacon = Draw::keyed(coin, b"pqtr/frel/v1/prep-audit");
        let cs: Vec<Row> = (0..s.checks)
            .map(|_| (0..s.chunks).map(|_| beacon.next(k)).collect())
            .collect();
        let posts: Vec<Row> = (0..na)
            .map(|r| {
                let mut out = vec![];
                for d in 0..na {
                    match &inbox.recv[d][r] {
                        None => {
                            out.push(1);
                            out.extend(vec![0; 2 * s.checks])
                        }
                        Some(body) => {
                            out.push(0);
                            for (j, c) in cs.iter().enumerate() {
                                for o in 0..2 {
                                    let mut v = body[2 * (s.chunks + j) + o];
                                    for (i, &ci) in c.iter().enumerate() {
                                        v = k.add(v, k.mul(ci, body[2 * i + o]));
                                    }
                                    out.push(v)
                                }
                            }
                        }
                    }
                }
                out
            })
            .collect();
        src.audit(posts, na)?;
        // Mix every dealer's usable pairs; all deals are present after the
        // audit. Products stay below 2^38, so sums of n of them fit in u64.
        let mut pairs = Vec::with_capacity(s.chunks * (self.p.n - self.p.f));
        let mut coeff = vec![1u32; na];
        for _ in 0..self.p.n - self.p.f {
            let mut l = vec![vec![0u64; na]; s.chunks];
            let mut h = vec![vec![0u64; na]; s.chunks];
            for (d, &c) in coeff.iter().enumerate() {
                let c = c as u64;
                for r in 0..na {
                    let body = inbox.recv[d][r].as_ref().unwrap();
                    for i in 0..s.chunks {
                        l[i][r] += c * body[2 * i] as u64;
                        h[i][r] += c * body[2 * i + 1] as u64;
                    }
                }
            }
            let reduce = |v: Vec<u64>| -> Row { v.into_iter().map(|x| (x % k.p as u64) as u32).collect() };
            for (l, h) in l.into_iter().zip(h) {
                pairs.push((reduce(l), reduce(h)));
            }
            for (d, c) in coeff.iter_mut().enumerate() {
                *c = k.mul(*c, self.active[d] as u32 + 1)
            }
        }
        let mut f = Factory {
            k,
            pairs,
            round: AUDIT,
            products: 0,
        };
        let mut stock = Stock::default();
        // Round: triples and squares.
        let mut batch = Batch::default();
        let mut triples = vec![];
        for _ in 0..self.p.triples {
            let a = f.random();
            let b = f.random();
            let c = batch.product(&mut f, &a, &b);
            triples.push((a, b, c));
        }
        let mut xs = vec![];
        for _ in 0..s.draws {
            let x = f.random();
            let sq = batch.product(&mut f, &x, &x);
            xs.push((x, sq));
        }
        let out = f.run(batch, src)?;
        for (a, b, c) in triples {
            stock.triples.push(Triple(a, b, out.get(c)));
        }
        // Round: open the squares. x / sqrt(x^2) is uniform on {-1, 1}.
        let mut batch = Batch::default();
        let sqs: Vec<_> = xs
            .into_iter()
            .map(|(x, sq)| (x, batch.open(out.get(sq))))
            .collect();
        let out = f.run(batch, src)?;
        let pool: Vec<Row> = sqs
            .into_iter()
            .filter_map(|(x, h)| sign_bit(k, x, out.value(h)))
            .collect();
        let shape = self.p.order;
        if pool.len() < s.bits * s.candidates + self.p.tickets * shape.order_bits() {
            return Ok(stock);
        }
        // Digit tables, level by level: split each prefix indicator by the
        // next bit. All digits of every candidate and every ticket advance
        // together.
        let mut trees: Vec<(Vec<Row>, &[Row])> = vec![];
        let chunks: Vec<&[Row]> = pool.chunks_exact(s.bits).take(s.candidates).collect();
        for chunk in &chunks {
            for digit in [&chunk[..s.split], &chunk[s.split..]] {
                let (top, rest) = digit.split_last().unwrap();
                trees.push((vec![top.iter().map(|&x| k.sub(1, x)).collect(), top.clone()], rest));
            }
        }
        let comparing = trees.len();
        let widths = shape.digits();
        let fields: Vec<&[Row]> = pool[s.bits * s.candidates..]
            .chunks_exact(shape.order_bits())
            .take(self.p.tickets)
            .collect();
        for field in &fields {
            let mut rest = *field;
            for &w in &widths {
                let (digit, tail) = rest.split_at(w as usize);
                rest = tail;
                let (top, low) = digit.split_last().unwrap();
                trees.push((vec![top.iter().map(|&x| k.sub(1, x)).collect(), top.clone()], low));
            }
        }
        let depth = trees.iter().map(|t| t.1.len()).max().unwrap_or(0);
        for level in 0..depth {
            let mut batch = Batch::default();
            let mut pending = vec![];
            for (t, (table, rest)) in trees.iter().enumerate() {
                if level < rest.len() {
                    let bit = &rest[rest.len() - 1 - level];
                    pending.push((t, split_by(&mut batch, &mut f, table, bit), bit.clone()));
                }
            }
            let out = f.run(batch, src)?;
            for (t, hs, bit) in pending {
                let table = std::mem::take(&mut trees[t].0);
                let mut children = vec![];
                for (mut parent, right) in table.into_iter().zip(times(k, &out, hs, bit)) {
                    k.axpy(&mut parent, k.p - 1, &right);
                    children.extend([parent, right]);
                }
                trees[t].0 = children;
            }
        }
        // Exclude the all-ones representation of p: multiply and open the
        // last indicators of the two digits. Nothing indexed by a secret.
        // In the same round scale each ticket's indicators and side bit.
        let mut batch = Batch::default();
        let rejects: Vec<_> = (0..chunks.len())
            .map(|c| {
                let (lo, hi) = (&trees[2 * c].0, &trees[2 * c + 1].0);
                batch.product(&mut f, lo.last().unwrap(), hi.last().unwrap())
            })
            .collect();
        struct Scaling {
            pad: Row,
            tables: Vec<Option<(Row, Vec<Handle>)>>,
            lot: Option<Handle>,
        }
        let ticket_trees = trees.split_off(comparing);
        let scalings: Vec<Scaling> = ticket_trees
            .chunks_exact(widths.len())
            .zip(&fields)
            .map(|(digits, field)| {
                let tables: Vec<_> = digits
                    .iter()
                    .enumerate()
                    .map(|(j, (table, _))| {
                        shape.scaled(j).then(|| {
                            let a = f.random();
                            let hs = split_by(&mut batch, &mut f, table, &a);
                            (a, hs)
                        })
                    })
                    .collect();
                let side = &field[shape.price_bits as usize];
                let lot = (shape.bits > 0).then(|| {
                    let (a, _) = tables[0].as_ref().expect("blocks scale every digit");
                    batch.product(&mut f, a, side)
                });
                Scaling { pad: f.random(), tables, lot }
            })
            .collect();
        let out = f.run(batch, src)?;
        stock.masks = scalings
            .into_iter()
            .zip(ticket_trees.chunks_exact(widths.len()))
            .zip(&fields)
            .map(|((s, digits), field)| {
                let at = shape.price_bits as usize;
                let scale = |(a, hs): (Row, Vec<Handle>)| Scale {
                    table: times(k, &out, hs, a.clone()),
                    a,
                };
                Mask {
                    digits: digits.iter().map(|d| d.0.clone()).collect(),
                    side: field[at].clone(),
                    quantity: field[at + 1..].to_vec(),
                    scale: s.tables.into_iter().map(|t| t.map(scale)).collect(),
                    lot: s.lot.map(|h| out.get(h)),
                    pad: s.pad,
                }
            })
            .collect();
        let mut batch = Batch::default();
        let opens: Vec<_> = rejects.into_iter().map(|h| batch.open(out.get(h))).collect();
        let out = f.run(batch, src)?;
        let mut trees = trees.into_iter();
        for (chunk, h) in chunks.iter().zip(opens) {
            let lo = trees.next().unwrap().0;
            let hi = trees.next().unwrap().0;
            if out.value(h) != 0 {
                continue;
            }
            let mask = k.combine(chunk, &(0..s.bits).map(|i| 1 << i).collect::<Row>());
            stock.tables.push(Table { mask, lo, hi });
        }
        stock.coins = (0..self.p.coins).map(|_| f.random()).collect();
        stock.traffic.products = f.products;
        stock.traffic.pairs = s.chunks * (self.p.n - self.p.f);
        stock.traffic.candidates = s.candidates;
        Ok(stock)
    }
}

/// A sharing times each entry of an indicator vector. The entries sum to
/// one, so the products sum to the sharing, and the last needs no product.
fn split_by(batch: &mut Batch, f: &mut Factory, table: &[Row], by: &Row) -> Vec<Handle> {
    let (_, most) = table.split_last().unwrap();
    most.iter().map(|p| batch.product(f, p, by)).collect()
}
/// The products of `split_by`, with the last one.
fn times(k: Field, out: &Opened, hs: Vec<Handle>, by: Row) -> Vec<Row> {
    let mut rows: Vec<Row> = hs.into_iter().map(|h| out.get(h)).collect();
    let mut last = by;
    for r in &rows {
        k.axpy(&mut last, k.p - 1, r)
    }
    rows.push(last);
    rows
}

/// (1 + x / sqrt(x^2)) / 2 from a sharing of x and its opened square;
/// None when x = 0. p = 3 mod 4, so the root is a power.
fn sign_bit(k: Field, mut x: Row, v: u32) -> Option<Row> {
    if v == 0 {
        return None;
    }
    let root = k.pow(v, (k.p + 1) / 4);
    let scale = k.inv(k.mul(2, root));
    for y in &mut x {
        *y = k.add(k.mul(*y, scale), k.p.div_ceil(2))
    }
    Some(x)
}

struct Factory {
    k: Field,
    pairs: Vec<(Row, Row)>,
    round: u32,
    products: usize,
}

/// One round's products and openings.
#[derive(Default)]
struct Batch {
    items: Vec<(Deg, Row)>,
    lows: Vec<Option<Row>>,
}

#[derive(Clone, Copy)]
struct Handle(usize);

impl Batch {
    /// Local product plus the high sharing of a fresh pair; the result is
    /// the opened word minus the low sharing.
    fn product(&mut self, f: &mut Factory, x: &Row, y: &Row) -> Handle {
        let k = f.k;
        let (lo, mut hi) = f.pairs.pop().expect("pairs provisioned");
        for ((a, &b), &c) in hi.iter_mut().zip(x).zip(y) {
            *a = k.add(*a, k.mul(b, c))
        }
        f.products += 1;
        self.items.push((Deg::High, hi));
        self.lows.push(Some(lo));
        Handle(self.items.len() - 1)
    }
    fn open(&mut self, row: Row) -> Handle {
        self.items.push((Deg::Low, row));
        self.lows.push(None);
        Handle(self.items.len() - 1)
    }
}

struct Opened {
    values: Row,
    lows: Vec<Option<Row>>,
}
impl Opened {
    /// A product's low sharing: the opened word minus the pair's low half.
    fn get(&self, h: Handle) -> Row {
        self.lows[h.0].clone().unwrap()
    }
    fn value(&self, h: Handle) -> u32 {
        self.values[h.0]
    }
}

impl Factory {
    fn random(&mut self) -> Row {
        self.pairs.pop().expect("pairs provisioned").0
    }
    fn run(&mut self, b: Batch, src: &mut dyn Source) -> Result<Opened, Stop> {
        self.round += 1;
        let values = src.exchange(self.round, &b.items)?;
        let k = self.k;
        let lows = b
            .lows
            .into_iter()
            .zip(&values)
            .map(|(lo, &z)| lo.map(|lo| lo.into_iter().map(|a| k.sub(z, a)).collect()))
            .collect();
        Ok(Opened { values, lows })
    }
}

/// Run preprocessing until an attempt succeeds. `seed` stands for the
/// parties' private randomness in this simulation; each party's seed for an
/// attempt is derived from it and from nothing another party holds.
pub fn prepare(p: Params, pki: &Pki, tag: &[u8], seed: u64, adv: &Adversary) -> Option<Stock> {
    let n = p.n;
    let mut active: Vec<Pid> = (0..n).collect();
    let mut relay = BTreeSet::new();
    let mut attempts = vec![];
    // Every failed attempt excludes a party or adds a pair to the relay list
    // (or was short by chance), so this ends.
    for attempt in 0u64.. {
        if active.len() < 2 * p.f + 1 {
            return None;
        }
        let xs: Row = active.iter().map(|&q| q as u32 + 1).collect();
        let session = sha3_256(&[
            b"pqtr/frel/v1/prep-session",
            tag,
            &attempt.to_le_bytes(),
            &active.iter().flat_map(|&q| (q as u32).to_le_bytes()).collect::<Vec<_>>(),
        ]);
        let c = Ctx {
            p,
            s: p.shape(),
            low: Code::on(p.k, &xs, p.f),
            high: Code::on(p.k, &xs, 2 * p.f),
            seeds: active
                .iter()
                .map(|&q| Draw::new(seed, &session, q).bytes32())
                .collect(),
            active: active.clone(),
            session,
            pki,
            relay: &relay,
        };
        let (result, blamed, pairs) = c.attempt(adv, attempt);
        let result = result.and_then(|s| {
            if s.tables.len() < p.comparisons { Err(Failure::Short) } else { Ok(s) }
        });
        let known = pairs.is_subset(&relay);
        let mut blamed = blamed;
        if result.is_err() {
            relay.extend(pairs.iter().copied());
            // Every pair holds a corrupt party, so an honest party is in at
            // most f pairs: more than f convict.
            for &q in &active {
                if relay.iter().filter(|(a, b)| *a == q || *b == q).count() > p.f {
                    blamed.insert(q);
                }
            }
        }
        attempts.push(Attempt {
            active: active.clone(),
            failure: result.as_ref().err().cloned(),
            blamed: blamed.iter().copied().collect(),
            relayed: pairs.iter().copied().collect(),
        });
        match result {
            Ok(mut stock) => {
                stock.tables.truncate(p.comparisons);
                let expand = |r: Row| -> Row {
                    let mut out = vec![0; n];
                    for (v, &q) in r.into_iter().zip(&active) {
                        out[q] = v
                    }
                    out
                };
                let fix = |rs: Vec<Row>| rs.into_iter().map(expand).collect::<Vec<_>>();
                stock.triples = std::mem::take(&mut stock.triples)
                    .into_iter()
                    .map(|Triple(a, b, c)| Triple(expand(a), expand(b), expand(c)))
                    .collect();
                stock.tables = std::mem::take(&mut stock.tables)
                    .into_iter()
                    .map(|t| Table {
                        mask: expand(t.mask),
                        hi: fix(t.hi),
                        lo: fix(t.lo),
                    })
                    .collect();
                stock.masks = std::mem::take(&mut stock.masks)
                    .into_iter()
                    .map(|m| m.map(&mut |r| expand(r)))
                    .collect();
                stock.coins = fix(std::mem::take(&mut stock.coins));
                stock.absent = (0..n).filter(|q| !active.contains(q)).collect();
                stock.attempts = attempts;
                return Some(stock);
            }
            Err(why) => {
                // Eight shortages in a row are a defect, not chance.
                let short = attempts.iter().rev().take_while(|a| a.failure == Some(Failure::Short)).count();
                if short >= 8 || (why != Failure::Short && blamed.is_empty() && known) {
                    return None;
                }
                active.retain(|q| !blamed.contains(q));
            }
        }
    }
    None
}

impl Ctx<'_> {
    /// One attempt: the stock, or the failure with whom it blames and which
    /// pairs it puts on the relay list.
    fn attempt(&self, adv: &Adversary, number: u64) -> (Result<Stock, Failure>, BTreeSet<Pid>, BTreeSet<(Pid, Pid)>) {
        let k = self.p.k;
        let na = self.active.len();
        let mut live = Live {
            c: self,
            adv,
            board: Board::default(),
            t: Transcript::default(),
            traffic: Traffic::default(),
            number,
        };
        // Deal: commit, sign and deliver.
        let mut recv: Vec<Vec<Option<Row>>> = vec![vec![None; na]; na];
        let mut deliveries: Vec<Vec<net::Message>> = vec![vec![]; na];
        let mut commits = vec![None; na];
        for di in 0..na {
            let me = self.active[di];
            let (lo, hi, items) = dealing(self, di, &self.seeds[di], adv, false);
            recv[di][di] = Some(lo.iter().zip(&hi).flat_map(|(l, h)| [l[di], h[di]]).collect());
            let committed = net::commit(self.pki, &self.session, DEAL, me, items);
            live.board.post(self.pki, &self.session, committed.root.clone());
            if di == 0 {
                live.traffic.private = committed.items[..na - 1].iter().map(|i| i.body.len()).sum();
                live.traffic.path_bytes = (na - 1) * net::path_bytes(na);
                live.traffic.broadcasts += 16;
                live.traffic.rounds += 1;
            }
            let victim = (0..na).find(|&i| i != di && !adv.corrupt(self.active[i]));
            for (q, item) in committed.items.iter().enumerate() {
                let m = committed.message(q);
                match item.to {
                    Some(to) => {
                        let ri = self.active.iter().position(|&x| x == to).unwrap();
                        // A relayed pair's deal is on the board; it cannot be hidden.
                        let relayed = self.relay.contains(&(me.min(to), me.max(to)));
                        let hidden = (0..na).find(|&i| {
                            let q = self.active[i];
                            !adv.corrupt(q) && !self.relay.contains(&(me.min(q), me.max(q)))
                        });
                        if !relayed && adv.does(me, Deviation::Hide) && Some(ri) == hidden {
                            continue;
                        }
                        deliveries[ri].push(m)
                    }
                    None => commits[di] = Some(m),
                }
            }
            // A forger delivers a deal in an honest dealer's name.
            if adv.does(me, Deviation::Forge)
                && let (Some(v), Some(h)) = (victim, (0..na).find(|&i| i != di && Some(i) != victim && !adv.corrupt(self.active[i])))
            {
                let mut m = committed.message(0);
                m.from = self.active[h];
                m.item.index = self.active[h] as u32;
                m.item.to = Some(self.active[v]);
                m.item.body[0] = k.add(m.item.body[0], 1);
                deliveries[v].insert(0, m);
            }
        }
        for ri in 0..na {
            for m in &deliveries[ri] {
                let Some(di) = self.active.iter().position(|&x| x == m.from) else {
                    continue;
                };
                let me = self.active[ri];
                let wanted = m.round == DEAL && m.item.label == "deal" && m.item.to == Some(me) && m.item.index == m.from as u32;
                if di != ri && wanted && recv[di][ri].is_none() && live.board.readable(&self.session, m, k.p) {
                    recv[di][ri] = Some(m.item.body.clone())
                }
            }
            // A false complaint: drop one received deal from an honest dealer.
            if adv.does(self.active[ri], Deviation::Complain)
                && let Some(di) = (0..na).find(|&d| d != ri && !adv.corrupt(self.active[d]))
            {
                recv[di][ri] = None;
            }
        }
        // Reveal.
        let reveals: Vec<Option<Row>> = (0..na)
            .map(|di| (!adv.does(self.active[di], Deviation::Withhold)).then(|| {
                let c = coin(&self.seeds[di]);
                words(&if adv.does(self.active[di], Deviation::Recoin) { coin(&c) } else { c })
            }))
            .collect();
        let read = match live.post_all(REVEAL, "reveal", 1 << 16, reveals) {
            Ok(r) => r,
            Err(Stop::Missing(r, who)) => return (Err(Failure::Missing(r)), who.into_iter().collect(), BTreeSet::new()),
            Err(_) => unreachable!(),
        };
        let mut wrong = BTreeSet::new();
        for di in 0..na {
            let ok = commits[di]
                .as_ref()
                .is_some_and(|m| live.board.readable(&self.session, m, 1 << 16));
            let committed = commits[di].as_ref().map(|m| m.item.body.clone());
            let reveal: Option<[u8; 32]> = (read[di].len() == 16).then(|| {
                let mut out = [0u8; 32];
                for i in 0..8 {
                    let w = read[di][i] | read[di][i + 8] << 16;
                    out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
                }
                out
            });
            let good =
                ok && reveal.is_some_and(|r| Some(commitment(&self.session, self.active[di], &r)) == committed);
            if !good {
                wrong.insert(self.active[di]);
            }
        }
        if !wrong.is_empty() {
            return (Err(Failure::Missing(REVEAL)), wrong, BTreeSet::new());
        }
        let mut transcript_coin = b"pqtr/frel/v1/prep-coins".to_vec();
        transcript_coin.extend(self.session);
        for r in &read {
            for w in r {
                transcript_coin.extend(w.to_le_bytes())
            }
        }
        let coin = sha3_256(&[&transcript_coin]);
        live.t.coin = coin;
        let inbox = Received { recv };
        match self.compute(&inbox, &coin, &mut live) {
            Ok(mut stock) => {
                let t = live.traffic;
                stock.traffic = Traffic {
                    rounds: t.rounds,
                    private: t.private,
                    broadcasts: t.broadcasts,
                    path_bytes: t.path_bytes,
                    ..stock.traffic
                };
                (Ok(stock), BTreeSet::new(), BTreeSet::new())
            }
            Err(Stop::Missing(r, who)) => (Err(Failure::Missing(r)), who.into_iter().collect(), BTreeSet::new()),
            Err(Stop::Dispute(r)) => {
                let (blamed, pairs) = self.dispute(adv, &live, &inbox, &deliveries);
                (Err(Failure::Dispute(r)), blamed, pairs)
            }
        }
    }

    /// Settle a failed check. Every party publishes its seed and the deals
    /// it received (with their paths). Blame:
    /// - a party that publishes nothing;
    /// - a dealer whose signed deal root is not the root of the deals its
    ///   published seed generates;
    /// - a party whose readable posts differ from its program's posts on the
    ///   inbox it published and the board's public values.
    ///
    /// A deal that the dealer committed and the recipient does not present
    /// puts the pair on the relay list. An honest party is never blamed: its
    /// seed regenerates its signed root, it presents the readable deals it
    /// used, and its posts are its program's.
    fn dispute(
        &self,
        adv: &Adversary,
        live: &Live,
        used: &Received,
        delivered: &[Vec<net::Message>],
    ) -> (BTreeSet<Pid>, BTreeSet<(Pid, Pid)>) {
        let na = self.active.len();
        let k = self.p.k;
        let mut blamed = BTreeSet::new();
        // What each party presents.
        let seeds: Vec<[u8; 32]> = (0..na)
            .map(|i| {
                if adv.does(self.active[i], Deviation::Lie) {
                    sha3_256(&[b"another seed", &self.seeds[i]])
                } else {
                    self.seeds[i]
                }
            })
            .collect();
        let inboxes: Vec<Vec<net::Message>> = (0..na)
            .map(|ri| {
                delivered[ri]
                    .iter()
                    .filter(|m| {
                        let di = self.active.iter().position(|&x| x == m.from);
                        !adv.does(self.active[ri], Deviation::Conceal) && di.is_some_and(|di| used.recv[di][ri].as_ref() == Some(&m.item.body))
                    })
                    .cloned()
                    .collect()
            })
            .collect();
        // Dealers: the signed root must be the replayed one.
        let mut replayed = vec![];
        for di in 0..na {
            let (lo, hi, items) = dealing(self, di, &seeds[di], adv, true);
            let me = self.active[di];
            let root = net::commit(self.pki, &self.session, DEAL, me, items).root;
            if live.board.signed(DEAL, me) != Some((root.root, root.count)) {
                blamed.insert(me);
            }
            replayed.push((lo, hi));
        }
        // Inboxes as presented: readable deals only, else the pair.
        let mut recv: Vec<Vec<Option<Row>>> = vec![vec![None; na]; na];
        let mut pairs = BTreeSet::new();
        for ri in 0..na {
            for di in 0..na {
                if di == ri {
                    let (lo, hi) = &replayed[di];
                    recv[di][di] = Some(lo.iter().zip(hi).flat_map(|(l, h)| [l[di], h[di]]).collect());
                    continue;
                }
                // A relayed deal is on the board: that copy counts, whatever
                // the recipient presents.
                let (a, b) = (self.active[di], self.active[ri]);
                let relayed = self.relay.contains(&(a.min(b), a.max(b)));
                let source = if relayed { &delivered[ri] } else { &inboxes[ri] };
                let m = source.iter().find(|m| {
                    m.from == self.active[di]
                        && m.round == DEAL
                        && m.item.to == Some(self.active[ri])
                        && m.item.label == "deal"
                        && m.item.index == m.from as u32
                        && live.board.readable(&self.session, m, k.p)
                });
                // The flag r posted for d in the audit, if the audit was posted.
                let w = 1 + 2 * self.s.checks;
                let complained = live.t.rounds.get(1).and_then(|(_, rec)| rec.posts[ri].as_ref()).is_none_or(|p| p[di * w] != 0);
                match m {
                    Some(m) => recv[di][ri] = Some(m.item.body.clone()),
                    // r used a deal it does not present: its own posts say so.
                    None if !complained => {
                        blamed.insert(self.active[ri]);
                        let (lo, hi) = &replayed[di];
                        recv[di][ri] = Some(lo.iter().zip(hi).flat_map(|(l, h)| [l[ri], h[ri]]).collect());
                    }
                    None if !blamed.contains(&self.active[di]) => {
                        let (a, b) = (self.active[di], self.active[ri]);
                        pairs.insert((a.min(b), a.max(b)));
                    }
                    None => {}
                }
            }
        }
        // Replay every party's posts on those inboxes.
        let mut rp = Replay {
            t: &live.t,
            at: 1, // the reveal round is settled without replay
            blamed: BTreeSet::new(),
        };
        let _ = self.compute(&Received { recv }, &live.t.coin, &mut rp);
        blamed.extend(rp.blamed.iter().map(|&pi| self.active[pi]));
        let blamed_now = blamed.clone();
        pairs.retain(|(a, b)| !blamed_now.contains(a) && !blamed_now.contains(b));
        (blamed, pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Deviation::*;

    fn params(f: usize, comparisons: usize, triples: usize) -> Params {
        Params {
            k: Field::new(127),
            f,
            n: 3 * f + 1,
            comparisons,
            triples,
            coins: 4,
            tickets: 3,
            order: OrderShape { price_bits: 5, digit: 2, bits: 2 },
        }
    }

    fn check(stock: &Stock, f: usize) {
        let n = 3 * f + 1;
        let xs: Row = (0..n as u32)
            .filter(|q| !stock.absent.contains(&(*q as usize)))
            .map(|q| q + 1)
            .collect();
        let code = Code::on(Field::new(127), &xs, f);
        let k = code.k;
        let read = |r: &Row| {
            let v: Row = (0..n).filter(|q| !stock.absent.contains(q)).map(|q| r[q]).collect();
            code.checked(&v).unwrap()
        };
        for Triple(a, b, c) in &stock.triples {
            assert_eq!(k.mul(read(a), read(b)), read(c))
        }
        for t in &stock.tables {
            let r = read(&t.mask) as usize;
            for (digit, z) in [(&t.hi, r / 16), (&t.lo, r % 16)] {
                for (i, a) in digit.iter().enumerate() {
                    assert_eq!(read(a), u32::from(i == z))
                }
            }
        }
        for c in &stock.coins {
            read(c);
        }
        // Every random sharing is used once.
        let mut fresh: Vec<&Row> = stock.coins.iter().chain(stock.tables.iter().map(|t| &t.mask)).collect();
        fresh.extend(stock.triples.iter().flat_map(|t| [&t.0, &t.1]));
        for m in &stock.masks {
            fresh.extend([&m.pad, &m.side]);
            fresh.extend(&m.quantity);
            fresh.extend(m.scale.iter().flatten().map(|s| &s.a));
        }
        let count = fresh.len();
        assert_eq!(fresh.into_iter().collect::<BTreeSet<_>>().len(), count);
        let shape = params(f, 0, 0).order;
        for m in &stock.masks {
            let values: Row = m.answer(k, &shape).iter().map(&read).collect();
            let (fields, _) = crate::mask::read_answer(k, &shape, &values);
            assert_eq!(read(&m.side), fields.side);
            assert_eq!(m.quantity.iter().map(&read).collect::<Row>(), fields.quantity);
            for ((table, scale), &z) in m.digits.iter().zip(&m.scale).zip(&fields.digits) {
                let s = scale.as_ref().unwrap();
                let a = read(&s.a);
                assert_eq!(table.len(), s.table.len());
                for (i, (u, v)) in table.iter().zip(&s.table).enumerate() {
                    assert_eq!(read(u), u32::from(i == z as usize));
                    assert_eq!(read(v), k.mul(a, read(u)));
                }
            }
            let a = read(&m.scale[0].as_ref().unwrap().a);
            assert_eq!(read(m.lot.as_ref().unwrap()), k.mul(a, fields.side));
        }
    }

    #[test]
    fn frel_preprocessing() {
        let pki = Pki::new(&[3; 32], 7);
        let stock = prepare(params(2, 20, 24), &pki, b"t", 12, &Adversary::default()).unwrap();
        assert_eq!(stock.attempts.len(), 1);
        assert_eq!((stock.triples.len(), stock.tables.len(), stock.masks.len()), (24, 20, 3));
        check(&stock, 2);
    }

    /// Every deviation names its author, never an honest party, and the
    /// next attempt completes without it.
    #[test]
    fn frel_preprocessing_identifiable_abort() {
        let pki = Pki::new(&[3; 32], 7);
        for (who, dev) in [
            (0, Deal),
            (5, Link),
            (2, Audit),
            (6, Product),
            (1, Reveal),
            (3, Withhold),
            (3, Recoin),
            (4, Silent),
        ] {
            let adv = Adversary { late: vec![], acts: vec![(who, dev)] };
            let stock = prepare(params(2, 3, 4), &pki, b"t", 5, &adv).unwrap();
            assert_eq!(stock.attempts.len(), 2, "{dev:?}");
            assert_eq!(stock.attempts[0].blamed, vec![who], "{dev:?}");
            assert_eq!(stock.absent, vec![who]);
            check(&stock, 2);
        }
    }

    /// Exact, over every coin at GF(7), n = 4, f = 1: what a corrupt
    /// party sees of one random bit (its shares of x and of the product
    /// pair, every party's product post, the opened square) has the same
    /// distribution whether the bit is 0 or 1. Runs the prep's own product,
    /// opening and sign code.
    #[test]
    fn frel_random_bit_view_exhaustive() {
        struct Direct(Code, Code);
        impl Source for Direct {
            fn exchange(&mut self, _: u32, items: &[(Deg, Row)]) -> Result<Row, Stop> {
                items
                    .iter()
                    .map(|(d, r)| match d {
                        Deg::Low => self.0.checked(r),
                        Deg::High => self.1.checked(r),
                    })
                    .collect::<Option<Row>>()
                    .ok_or(Stop::Dispute(0))
            }
            fn audit(&mut self, _: Vec<Row>, _: usize) -> Result<(), Stop> {
                Ok(())
            }
        }
        let k = Field::new(7);
        let xs: Row = vec![1, 2, 3, 4];
        let (lo, hi) = (Encoder::new(k, &xs, 1), Encoder::new(k, &xs, 2));
        let mut src = Direct(Code::on(k, &xs, 1), Code::on(k, &xs, 2));
        let mut views: [std::collections::BTreeMap<Row, u32>; 2] = Default::default();
        // Coins: x and one coefficient, the pair's constant and three
        // coefficients. Encoder samples come from a scripted stream.
        for coins in 0..7u32.pow(6) {
            let c: Row = (0..6).map(|i| coins / 7u32.pow(i) % 7).collect();
            let deal = |e: &Encoder, x: u32, rest: &[u32]| -> Row {
                let mut samples = vec![x];
                samples.extend(rest);
                let mut out = samples[1..].to_vec();
                out.extend(e.weights.iter().map(|w| k.dot(w, &samples)));
                out
            };
            let x = deal(&lo, c[0], &c[1..2]);
            let pair = (deal(&lo, c[2], &c[3..4]), deal(&hi, c[2], &c[4..6]));
            let mut f = Factory { k, pairs: vec![pair.clone()], round: 0, products: 0 };
            let mut b = Batch::default();
            let h = b.product(&mut f, &x, &x);
            let words = b.items[0].1.clone();
            let out = f.run(b, &mut src).unwrap();
            let mut b = Batch::default();
            let o = b.open(out.get(h));
            let v = f.run(b, &mut src).unwrap().value(o);
            let Some(bit) = sign_bit(k, x.clone(), v) else { continue };
            let secret = Code::on(k, &xs, 1).checked(&bit).unwrap();
            let mut view = vec![x[3], pair.0[3], pair.1[3], v];
            view.extend(words);
            *views[secret as usize].entry(view).or_default() += 1;
        }
        assert_eq!(views[0], views[1]);
        assert!(views[0].len() > 1);
    }

    /// The extraction lemma, for every active set an attempt can have at
    /// n = 7, f = 2 and every n − f honest dealers among it: their columns
    /// of the n − f Vandermonde rows have full rank.
    #[test]
    fn frel_extraction_rank_exhaustive() {
        let k = Field::new(127);
        let (n, f) = (7usize, 2usize);
        let mut checked = 0;
        for active in 0u32..1 << n {
            let act: Vec<usize> = (0..n).filter(|&i| active >> i & 1 == 1).collect();
            if act.len() < n - f {
                continue;
            }
            for honest in 0u32..1 << act.len() {
                if honest.count_ones() as usize != n - f {
                    continue;
                }
                let cols: Vec<usize> = (0..act.len()).filter(|&i| honest >> i & 1 == 1).collect();
                let mut m: Vec<Row> = (0..n - f)
                    .map(|r| cols.iter().map(|&c| k.pow(act[c] as u32 + 1, r as u32)).collect())
                    .collect();
                let mut rank = 0;
                for col in 0..n - f {
                    let Some(p) = (rank..n - f).find(|&r| m[r][col] != 0) else { continue };
                    m.swap(rank, p);
                    let inv = k.inv(m[rank][col]);
                    let pivot: Row = m[rank].iter().map(|&x| k.mul(x, inv)).collect();
                    for (r, row) in m.iter_mut().enumerate() {
                        if r != rank {
                            let c = row[col];
                            k.axpy(row, k.p - c, &pivot);
                        }
                    }
                    rank += 1;
                }
                assert_eq!(rank, n - f);
                checked += 1;
            }
        }
        assert_eq!(checked, 84);
    }

    /// Proposition 10's attack moved to where sharings are now made: a
    /// dealer deals one honest party off its polynomial, and that party's
    /// audit post misses the round. The party is out, so it holds no share;
    /// whoever is left was checked, and all their shares agree. The dealer
    /// has to deal again, and an audit that is complete names it.
    #[test]
    fn frel_two_faced_dealer_and_a_late_audit() {
        let pki = Pki::new(&[3; 32], 7);
        for dealer in [1, 4] {
            // The dealer's victim is party 0, then the next one left.
            let adv = Adversary { acts: vec![(dealer, Deal)], late: vec![(0, 0)] };
            let s = prepare(params(2, 3, 4), &pki, b"t", 9, &adv).unwrap();
            let blamed: Vec<_> = s.attempts.iter().map(|a| a.blamed.clone()).collect();
            assert_eq!(blamed, vec![vec![0], vec![dealer], vec![]]);
            assert_eq!(s.absent, vec![0, dealer]);
            // `check` reads every row as one polynomial over all who are left.
            check(&s, 2);
        }
    }

    #[test]
    fn frel_preprocessing_disputes() {
        let pki = Pki::new(&[3; 32], 7);
        // Lying in the dispute: the seed does not regenerate the root.
        let adv = Adversary { late: vec![], acts: vec![(1, Deal), (1, Lie)] };
        let s = prepare(params(2, 3, 4), &pki, b"t", 6, &adv).unwrap();
        assert_eq!(s.attempts[0].blamed, vec![1]);
        // Presenting no inbox after using it blames the party, not a pair.
        let adv = Adversary { late: vec![], acts: vec![(2, Product), (2, Conceal)] };
        let s = prepare(params(2, 3, 4), &pki, b"t", 6, &adv).unwrap();
        assert_eq!(s.attempts[0].blamed, vec![2]);
        assert!(s.attempts[0].relayed.is_empty());
        // A forged deal in an honest dealer's name is unreadable: nothing
        // fails and nobody is blamed.
        let adv = Adversary { late: vec![], acts: vec![(6, Forge)] };
        let s = prepare(params(2, 3, 4), &pki, b"t", 6, &adv).unwrap();
        assert_eq!(s.attempts.len(), 1);
        // Hiding a deal or a false complaint: nobody can tell sender from
        // recipient, so the pair is relayed next time, and only then does
        // the attempt complete.
        // A complaint about a relayed deal contradicts the board: the next
        // dispute blames the complainer.
        // Hiding from another party each time ends at f + 1 pairs.
        for (dev, attempts) in [(Hide, 4), (Complain, 3)] {
            let adv = Adversary { late: vec![], acts: vec![(2, dev)] };
            let s = prepare(params(2, 3, 4), &pki, b"t", 7, &adv).unwrap();
            assert_eq!(s.attempts.len(), attempts, "{dev:?}");
            assert!(s.attempts[0].blamed.is_empty());
            assert_eq!(s.attempts[0].relayed.len(), 1);
            assert!(s.attempts[0].relayed[0].0 == 2 || s.attempts[0].relayed[0].1 == 2);
            assert_eq!(s.attempts[attempts - 2].blamed, vec![2]);
            assert_eq!(s.absent, vec![2]);
            check(&s, 2);
        }
        // Two corrupt parties deviating at once are both excluded.
        let adv = Adversary { late: vec![], acts: vec![(0, Deal), (4, Product)] };
        let s = prepare(params(2, 3, 4), &pki, b"t", 8, &adv).unwrap();
        let blamed: Vec<_> = s.attempts.iter().flat_map(|a| a.blamed.clone()).collect();
        assert!(blamed.iter().all(|b| [0, 4].contains(b)) && blamed.contains(&0));
        check(&s, 2);
    }
}
