//! The coupling behind the privacy of preprocessing, computed. Given one
//! run and moves of the random values it made (another order behind a
//! ticket, another comparison mask), find the honest dealers' coins with
//! which the corrupt validators see the same run and the values are moved.
//!
//! With exactly f corrupt among the a active dealers the a - f extracted
//! rows are an invertible map of the honest dealers' columns, so moving an
//! extracted sharing is moving the honest dealers' sharings, and every
//! move holds the corrupt validators' shares fixed: it is a multiple of the
//! polynomial that vanishes at their points. Products follow: the posted
//! word stays, so the pair behind it moves by the difference of the two
//! local products. The audits' sacrifices and the check's random tuple take
//! up what the moves change in the opened combinations.
//!
//! The result is a tape of draws for every honest dealer. Whoever asks runs
//! the protocol on it, with no help, and compares ([Trace::seen]).
use super::*;
use crate::mask::Fields;

/// What the successful attempt posted and dealt.
pub struct Trace {
    pub(super) number: u64,
    pub(super) active: Vec<Pid>,
    pub(super) relay: BTreeSet<(Pid, Pid)>,
    pub(super) coin: Hash,
    pub(super) rounds: Vec<(u32, Record)>,
    pub(super) recv: Vec<Vec<Option<Row>>>,
}

/// Everything the corrupt validators see of an attempt but the hashes that
/// commit to deals they do not get (roots and paths) and the ciphertexts of
/// relayed deals between others: who took part, the
/// revealed coins' hash, every post of every round, every deal to or from
/// them.
#[derive(Debug, PartialEq, Eq)]
pub struct Seen {
    active: Vec<Pid>,
    coin: Hash,
    posts: Vec<Vec<Option<Row>>>,
    deals: Vec<Option<Row>>,
}

impl Trace {
    pub fn seen(&self, corrupt: &[Pid]) -> Seen {
        let bad: Vec<bool> = self.active.iter().map(|p| corrupt.contains(p)).collect();
        let mut deals = vec![];
        for (d, row) in self.recv.iter().enumerate() {
            for (r, body) in row.iter().enumerate() {
                if bad[d] || bad[r] {
                    deals.push(body.clone())
                }
            }
        }
        Seen {
            active: self.active.clone(),
            coin: self.coin,
            posts: self.rounds.iter().map(|r| r.1.posts.clone()).collect(),
            deals,
        }
    }
}

/// One ticket's moves: the random order it is to hold, and what is added to
/// its scalars and its pad.
#[derive(Default, Clone, Debug)]
pub struct TicketMove {
    pub fields: Option<Fields>,
    pub scalars: Vec<u32>,
    pub pad: u32,
}

/// The moves of a batch, in the order it used the stock.
#[derive(Default, Clone, Debug)]
pub struct Moves {
    /// Added to the factors of each triple.
    pub triples: Vec<[u32; 2]>,
    /// The value each comparison mask is to have.
    pub masks: Vec<u32>,
    pub tickets: Vec<TicketMove>,
}

/// The run whose posts have to come out again.
struct Fit<'a> {
    c: &'a Ctx<'a>,
    trace: &'a Trace,
    /// The degree-f polynomial that is 1 at zero and 0 at the corrupt.
    w: &'a Row,
    at: usize,
    /// What the high half of each pair used has to move by.
    highs: Vec<Row>,
    /// Constants of what the last round's openings were short of.
    short: Row,
    point: Option<(Hash, Row)>,
    failed: bool,
}

impl Source for Fit<'_> {
    fn exchange(&mut self, _: u32, _: Phase, items: &[(Deg, Row)]) -> Result<Row, Stop> {
        let k = self.c.p.k;
        let (round, rec) = &self.trace.rounds[self.at];
        self.at += 1;
        // Only the last opening may be short, in the first pass.
        self.failed |= self.short.iter().any(|&x| x != 0);
        self.short.clear();
        for (q, (deg, row)) in items.iter().enumerate() {
            let miss: Row = row
                .iter()
                .enumerate()
                .map(|(j, &x)| k.sub(rec.posts[j].as_ref().unwrap()[q], x))
                .collect();
            self.failed |= miss.iter().zip(self.w).any(|(&m, &w)| w == 0 && m != 0);
            match deg {
                Deg::High => self.highs.push(miss),
                Deg::Low => match self.c.low.checked(&miss) {
                    Some(x) => self.short.push(x),
                    None => self.failed = true,
                },
            }
        }
        rec.decoded.clone().ok_or(Stop::Dispute(*round))
    }
    fn settle(&mut self, lows: &mut [Option<Row>]) {
        let k = self.c.p.k;
        let used = lows.iter().flatten().count();
        let start = self.highs.len() - used;
        for (lo, hi) in lows.iter_mut().flatten().zip(&self.highs[start..]) {
            match self.c.high.checked(hi) {
                Some(x) => k.axpy(lo, x, self.w),
                None => self.failed = true,
            }
        }
    }
    fn audit(&mut self, _: Vec<Row>, _: usize, _: &[u32]) -> Result<(), Stop> {
        Ok(())
    }
    fn challenge(&mut self, session: &Hash, coins: &[u32], what: &[u8]) -> Draw {
        if what == b"point" {
            self.point = Some((*session, coins.to_vec()))
        }
        challenge(session, coins, what)
    }
}

impl Ctx<'_> {
    /// The tapes, by dealer, with which the honest dealers of `trace` make
    /// the moved values and the same view for `corrupt`: exactly f active
    /// parties. None if there are none.
    pub(super) fn couple(
        &self,
        trace: &Trace,
        corrupt: &[Pid],
        moves: &Moves,
    ) -> Option<BTreeMap<Pid, Row>> {
        let (k, s, f) = (self.p.k, self.s, self.p.f);
        let na = self.active.len();
        let rows = na - f;
        let xs: Row = self.active.iter().map(|&p| p as u32 + 1).collect();
        let honest: Vec<usize> = (0..na)
            .filter(|&i| !corrupt.contains(&self.active[i]))
            .collect();
        if honest.len() != rows {
            return None;
        }
        let mut nodes = vec![0];
        nodes.extend((0..na).filter(|i| !honest.contains(i)).map(|i| xs[i]));
        let w: Row = xs.iter().map(|&x| k.lagrange(&nodes, x)[0]).collect();
        // Column d of the inverse of the extraction matrix on the honest
        // dealers: how dealer d takes part in a move of output row j.
        let inverse = invert(
            k,
            (0..rows)
                .map(|j| honest.iter().map(|&d| k.pow(xs[d], j as u32)).collect())
                .collect(),
        )?;
        let mut recv: Vec<Vec<Row>> = trace
            .recv
            .iter()
            .map(|r| r.iter().map(|b| b.clone().unwrap()).collect())
            .collect();
        // Move output row j of a chunk, whose places in a deal are `at`.
        let lift = |recv: &mut Vec<Vec<Row>>, j: usize, at: usize, by: &Row| {
            for (h, &d) in honest.iter().enumerate() {
                for (body, &x) in recv[d].iter_mut().zip(by) {
                    body[at] = k.add(body[at], k.mul(inverse[h][j], x))
                }
            }
        };
        let base = 2 * (s.chunks + s.checks);
        // The t-th single or pair to leave the stock is the t-th from the end.
        let place = |t: usize, chunks: usize| {
            (
                (rows * chunks - 1 - t) / chunks,
                (rows * chunks - 1 - t) % chunks,
            )
        };
        let single = |recv: &mut Vec<Vec<Row>>, t: usize, by: u32| {
            let (j, i) = place(t, s.lone);
            let row = w.iter().map(|&x| k.mul(x, by)).collect();
            lift(recv, j, base + i, &row)
        };
        for (t, by) in self.singles(trace, moves)? {
            single(&mut recv, t, by)
        }
        // First pass: what the check's last opening is short of; the random
        // tuple takes it up. Second pass: nothing is short.
        let mut highs = vec![];
        for pass in 0..2 {
            let inbox = Received {
                recv: recv
                    .iter()
                    .map(|r| r.iter().cloned().map(Some).collect())
                    .collect(),
            };
            let mut fit = Fit {
                c: self,
                trace,
                w: &w,
                at: 2,
                highs: vec![],
                short: vec![],
                point: None,
                failed: false,
            };
            self.compute(&inbox, &trace.coin, &mut fit).ok()?;
            let Fit {
                failed,
                short,
                highs: moved,
                point,
                ..
            } = fit;
            if failed {
                return None;
            }
            highs = moved;
            if short.iter().all(|&x| x == 0) {
                break;
            }
            if pass == 1 {
                return None;
            }
            let (session, coins) = point?;
            let point = self.point(&mut challenge(&session, &coins, b"point"));
            let (_, _, levels) = check_plan(self.products(), s.fold, s.ext.d, s.checks);
            let chunks = *levels.last()?;
            let share = s.ext.inv(&s.ext.lagrange(chunks, &point)[chunks - 1])?;
            let tuple = 2 * self.p.triples
                + s.draws
                + self.p.tickets * self.p.order.randoms()
                + s.checks * levels.len();
            for (side, miss) in short.chunks(s.ext.d).take(2).enumerate() {
                for (i, by) in s.ext.mul(miss, &share).into_iter().enumerate() {
                    single(&mut recv, tuple + side * s.ext.d + i, by)
                }
            }
        }
        for (t, hi) in highs.iter().enumerate() {
            let (j, i) = place(t, s.chunks);
            let by = self.high.checked(hi)?;
            let lo = w.iter().map(|&x| k.mul(x, by)).collect();
            lift(&mut recv, j, 2 * i, &lo);
            lift(&mut recv, j, 2 * i + 1, hi);
        }
        // The sacrifices, so that every audit post stays.
        let (cs, ls) = self.audit_weights(&trace.coin);
        for &d in &honest {
            for (r, body) in recv[d].iter_mut().enumerate() {
                let old = trace.recv[d][r].as_ref().unwrap();
                let mut absorb = |at: usize, step: usize, sacrifice: usize, weights: &Row| {
                    let moved: Row = (0..weights.len())
                        .map(|i| k.sub(body[at + step * i], old[at + step * i]))
                        .collect();
                    body[sacrifice] = k.sub(body[sacrifice], k.dot(weights, &moved))
                };
                for j in 0..s.checks {
                    absorb(0, 2, 2 * (s.chunks + j), &cs[j]);
                    absorb(1, 2, 2 * (s.chunks + j) + 1, &cs[j]);
                    absorb(base, 1, base + s.lone + j, &ls[j]);
                }
            }
        }
        // The draws that deal these: per polynomial its constant and its
        // values at the first points.
        let tape = |d: usize| -> Option<Row> {
            let word = |at: usize| -> Row { recv[d].iter().map(|b| b[at]).collect() };
            let mut out = vec![];
            for i in 0..s.chunks + s.checks {
                let (lo, hi) = (word(2 * i), word(2 * i + 1));
                let x = self
                    .low
                    .checked(&lo)
                    .filter(|&x| self.high.checked(&hi) == Some(x))?;
                out.push(x);
                out.extend(&lo[..f]);
                out.extend(&hi[..2 * f])
            }
            for i in 0..s.lone + s.checks {
                let row = word(base + i);
                out.push(self.low.checked(&row)?);
                out.extend(&row[..f])
            }
            Some(out)
        };
        honest
            .iter()
            .map(|&d| Some((self.active[d], tape(d)?)))
            .collect()
    }

    /// Products the check covers.
    fn products(&self) -> usize {
        self.p.products(&self.s)
    }

    /// The moves as moves of single sharings, by the order in which
    /// [Ctx::compute] takes them: triple factors, the bits' roots, then each
    /// ticket's scalars and pad.
    fn singles(&self, trace: &Trace, moves: &Moves) -> Option<Vec<(usize, u32)>> {
        let (k, s, p) = (self.p.k, self.s, self.p);
        let inbox = Received {
            recv: trace.recv.clone(),
        };
        let (_, singles) = self.extract(&inbox);
        let value = |t: usize| self.low.checked(&singles[singles.len() - 1 - t]);
        let mut out = vec![];
        for (q, by) in moves.triples.iter().enumerate() {
            let at = 2 * p.triples.checked_sub(q + 1)?;
            out.extend([(at, by[0]), (at + 1, by[1])])
        }
        // The bits, as the squares opened in the second product round give
        // them: (draw, its root's value, the bit).
        let squares = trace.rounds.get(3)?.1.decoded.as_ref()?;
        let mut pool = vec![];
        for (i, &v) in squares.iter().enumerate() {
            let at = 2 * p.triples + i;
            if let Some(bit) = sign_bit(k, vec![value(at)?], v) {
                pool.push((at, bit[0]))
            }
        }
        // Flipping a bit negates its root.
        let mut set = |at: usize, bit: u32| -> Option<()> {
            let &(t, now) = pool.get(at)?;
            if now != bit {
                out.push((t, k.mul(k.p - 2, value(t)?)))
            }
            Some(())
        };
        let kept: Vec<usize> = (0..s.candidates)
            .filter(|c| pool[c * s.bits..][..s.bits].iter().any(|b| b.1 == 0))
            .collect();
        for (q, r) in moves.masks.iter().enumerate() {
            let c = kept[p.comparisons.checked_sub(q + 1)?];
            for i in 0..s.bits {
                set(c * s.bits + i, r >> i & 1)?
            }
        }
        for (t, m) in moves.tickets.iter().enumerate() {
            let mut at = s.bits * s.candidates + t * p.order.order_bits();
            if let Some(fields) = &m.fields {
                let ones = std::iter::once(&fields.side)
                    .chain(&fields.quantity)
                    .map(|&v| (v, 1));
                for (v, w) in fields
                    .digits
                    .iter()
                    .copied()
                    .zip(p.order.digits())
                    .chain(ones)
                {
                    for b in 0..w {
                        set(at, v >> b & 1)?;
                        at += 1
                    }
                }
            }
        }
        for (t, m) in moves.tickets.iter().enumerate() {
            let at = 2 * p.triples + s.draws + t * p.order.randoms();
            out.extend(m.scalars.iter().enumerate().map(|(j, &by)| (at + j, by)));
            out.push((at + p.order.randoms() - 1, m.pad))
        }
        Some(out)
    }
}

fn invert(k: Field, mut m: Vec<Row>) -> Option<Vec<Row>> {
    let n = m.len();
    for (i, row) in m.iter_mut().enumerate() {
        row.extend((0..n).map(|j| u32::from(i == j)))
    }
    for col in 0..n {
        let piv = (col..n).find(|&r| m[r][col] != 0)?;
        m.swap(col, piv);
        let inv = k.inv(m[col][col]);
        m[col].iter_mut().for_each(|x| *x = k.mul(*x, inv));
        let row = m[col].clone();
        for (r, line) in m.iter_mut().enumerate() {
            if r != col {
                let c = k.sub(0, line[col]);
                k.axpy(line, c, &row)
            }
        }
    }
    Some(m.into_iter().map(|r| r[n..].to_vec()).collect())
}
