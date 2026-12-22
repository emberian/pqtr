use super::*;
use pqtr_sched::{Cell, Reservation, Ticket};
use proof::{Challenge, Dealt, Domain, accepts, outputs};
use world::{Fault, member};

impl Engine {
    /// What an order's column means; the sealing header binds it.
    fn policy(&self) -> Vec<u8> {
        let c = &self.cfg;
        let mut v = b"pqtr/frel/v1/columns".to_vec();
        v.extend(c.field.p.to_le_bytes());
        v.push(c.field.d as u8);
        v.extend((c.f as u32).to_le_bytes());
        v.extend((c.levels as u32).to_le_bytes());
        v.extend((c.bits as u32).to_le_bytes());
        v.push(c.mode as u8);
        v
    }

    /// The batch. P0 dealing and delivery, the beacon, P1 validity, P2 the
    /// price, P3 the fills.
    pub(crate) fn run(&mut self, orders: &[Order]) -> Result<Outcome> {
        let Config { levels, bits, .. } = self.cfg;
        let max = if bits == 0 { 1 } else { (1 << bits) - 1 };
        if orders.len().max(1) * max > self.k.p as usize / 2 {
            return Err(Error::Invalid);
        }
        let dom = Domain::new(self.k, levels + 1 + bits);
        self.stats.padded = vec![None; orders.len()];
        let mut dealt = Vec::with_capacity(orders.len());
        for (i, o) in orders.iter().enumerate() {
            match self.deal(i, o, &dom) {
                Ok(d) => dealt.push(Some(d)),
                Err(Error::Forcing) => return Err(Error::Forcing),
                Err(e) => {
                    self.pads.resize(i + 1, 0);
                    self.stats.rejected.push((i, e));
                    dealt.push(None)
                }
            }
        }
        self.deliver(&mut dealt)?;
        self.open_beacon(1)?;
        let live = if self.fixture.skip {
            dealt.into_iter().flatten().collect()
        } else {
            self.validity(2, dealt, &dom)?
        };
        let mut live = live;
        for d in &mut live {
            for &(_, j) in self.fixture.turn.iter().filter(|t| t.0 == d.i) {
                d.w[1][j] = self.k.add(d.w[1][j], 1);
                d.w[3][j] = self.k.sub(d.w[3][j], 1);
            }
        }
        // Every show of the batch is settled, and a show needs the ticket
        // key: only now does every validator erase the lane's keys.
        if let Some(net) = &mut self.net {
            net.world.erase()
        }
        self.stats.rejected.sort_by_key(|r| r.0);
        let bound = (live.len().max(1) * max) as u32;
        let price = self.search(&live, bound)?;
        self.stats.price = price;
        self.allocate(live, bound, price)?;
        Ok(std::mem::take(&mut self.stats))
    }

    /// Each owner reserves a ticket, seals its columns to the validators'
    /// keys for that ticket and signs them into a cell; the chain admits
    /// the cells; at the deadline the lane is decided and committed. Only
    /// then does each validator derive its ticket keys, open its wraps and
    /// check them. A wrap that does not open to canonical values is a
    /// complaint: that validator posts nothing for the order's validity and
    /// shows its key.
    fn deliver(&mut self, dealt: &mut [Option<Dealt>]) -> Result<()> {
        let policy = self.policy();
        let (k, n) = (self.k, self.n);
        let Some(net) = self.net.as_mut() else {
            return Ok(());
        };
        let seed = sha3_256(&[b"pqtr/frel/v1/owners", &self.seed.to_le_bytes()]);
        let mut coins = Draw::keyed(&seed, b"kem");
        net.sealed = (0..dealt.len()).map(|_| None).collect();
        for d in dealt.iter_mut().flatten() {
            let (key, holder) = World::holder(&seed, d.i);
            let ticket = net.world.reserve(holder).map_err(|_| Error::Admission)?;
            let roster = net.world.roster(ticket, &policy, k.p, d.coordinates());
            let mut cols: Vec<Row> = (0..n).map(|j| d.column(j)).collect();
            for &(i, j) in &self.fixture.garble {
                if i == d.i {
                    cols[j][0] = k.p
                }
            }
            let bytes = roster.seal(&cols, &mut || coins.bytes32());
            let cell = Cell::new(Reservation { ticket, holder }, key, bytes.clone())
                .map_err(|_| Error::Admission)?;
            net.traffic.cell_bytes += cell.encode().len();
            net.traffic.order_bytes += bytes.len();
            net.world.admit(&cell).map_err(|_| Error::Admission)?;
            net.sealed[d.i] = Some(Sealed {
                roster,
                bytes,
                ticket: ticket.index,
            });
        }
        let decision = net.world.decide().map_err(|_| Error::Admission)?;
        let tickets: Vec<u32> = net.sealed.iter().flatten().map(|s| s.ticket).collect();
        if decision.included().unwrap_or(&[]) != tickets {
            return Err(Error::Admission);
        }
        net.session = sha3_256(&[
            b"pqtr/frel/v1/online",
            &net.reg.tag.encode(),
            &decision.founding(),
        ]);
        let (rosters, orders): (Vec<_>, Vec<_>) = net
            .sealed
            .iter()
            .flatten()
            .map(|s| (&s.roster, &s.bytes[..]))
            .unzip();
        seal::Roster::check_batch(&rosters, &orders).map_err(|_| Error::Admission)?;
        for d in dealt.iter_mut().flatten() {
            let s = net.sealed[d.i].as_ref().unwrap();
            for j in (0..n).filter(|j| !self.absent.contains(j)) {
                let pair = net.world.ticket_key(j, s.ticket);
                match s.roster.open(&s.bytes, j, pair.private_key()) {
                    Ok(col) => {
                        d.set_column(j, &col);
                        if self.watch == Some(j) {
                            self.columns.push((d.i, col))
                        }
                    }
                    Err(_) => {
                        self.mute.insert((d.i, j));
                    }
                }
            }
            if d.i == 0 {
                for &j in &self.fixture.complain {
                    self.mute.insert((0, j));
                }
            }
        }
        Ok(())
    }

    /// P1 for every order in one round, then each order is accepted,
    /// rejected as invalid, or rejected on a settled show.
    pub(crate) fn validity(&mut self, round: usize, dealt: Vec<Option<Dealt>>, dom: &Domain) -> Result<Vec<Dealt>> {
        let mut items = vec![];
        let mut spans = vec![];
        let mut ds = vec![];
        for mut d in dealt.into_iter().flatten() {
            let c = self.challenge(dom);
            let base = items.len();
            let outs = self.validity_rows(&mut d, dom, &c, base);
            let mut lens = vec![];
            for (label, rows) in outs {
                lens.push(rows.len());
                for row in rows {
                    items.push(Open {
                        label,
                        index: d.i,
                        row,
                        order: Some(d.i),
                    })
                }
            }
            spans.push((base, lens, c));
            ds.push(d);
        }
        let total = items.len();
        let opened = self.open_round(round, items)?;
        let first = self.view.posts.len() - total;
        // A validator with a validity post missing at the close takes no
        // further part in the batch. Every honest validator that does was
        // checked, so an accepted order has one polynomial that 2f + 1 of
        // the remaining posts can back: another agrees with it at no more
        // than f honest points. Were an honest post later than delta, the
        // batch could stall, but nobody could choose what the order says.
        for j in 0..self.n {
            let gone = self.view.posts[first..]
                .iter()
                .any(|p| p.sent[j].is_none() && !self.mute.contains(&(p.index, j)));
            if gone && !self.absent.contains(&j) {
                self.absent.push(j)
            }
        }
        let mut live = vec![];
        for (d, (base, lens, c)) in ds.into_iter().zip(spans) {
            match self.judge(&d, &opened, first, base, &lens, &c) {
                Ok(()) => live.push(d),
                Err(e) => self.stats.rejected.push((d.i, e)),
            }
        }
        Ok(live)
    }

    /// Every opening decodes, every validator due to show has shown and the
    /// shows settled, and the proof accepts.
    fn judge(&mut self, d: &Dealt, opened: &[Opened], first: usize, base: usize, lens: &[usize], c: &Challenge) -> Result<()> {
        let count: usize = lens.iter().sum();
        let mut values = vec![];
        let mut error = None;
        let mut due = BTreeSet::new();
        let mut q = base;
        for &len in lens {
            let mut v = ZERO;
            for x in v.iter_mut().take(len) {
                match &opened[q] {
                    Some((y, bad)) => {
                        *x = *y;
                        due.extend(bad.iter().copied())
                    }
                    None => error = Some(Error::Undecodable),
                }
                q += 1;
            }
            values.push(v);
        }
        due.extend((0..self.n).filter(|&j| self.mute.contains(&(d.i, j))));
        if error.is_none() {
            for j in due {
                match self.settle(d, j, first + base, count, c) {
                    Some(Fault::Owner) => error = Some(Error::Inconsistent),
                    Some(Fault::Member) | None => self.faulty(j),
                }
            }
        }
        if let Some(e) = error {
            return Err(e);
        }
        if !accepts(self.k, &values, c.z) {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Validator j shows its key for this order's ticket, or does not
    /// (None). Anyone checks the opening against j's record, decapsulates
    /// j's wrap, and recomputes j's validity posts from the column. If they
    /// are what j posted, or the column is not canonical, the owner dealt
    /// it; otherwise j is at fault.
    fn settle(&mut self, d: &Dealt, j: usize, at: usize, count: usize, c: &Challenge) -> Option<Fault> {
        let deviating = self.fixture.wrong.contains(&j) || self.fixture.complain.contains(&j);
        if deviating && !self.fixture.show {
            return None;
        }
        let net = self.net.as_ref().expect("a show needs the transport");
        let s = net.sealed[d.i].as_ref().unwrap();
        let ticket = Ticket::new(net.reg.tag, net.reg.bits, s.ticket).unwrap();
        let published = net.reg.epochs[j].publish_ticket(ticket).unwrap();
        let opening = net.world.show(j, s.ticket);
        self.stats.exposed.push((d.i, member(j)));
        let pair = match world::check_show(&published, &opening) {
            Ok(p) => p,
            Err(f) => return Some(f),
        };
        let Ok(col) = s.roster.open(&s.bytes, j, pair.private_key()) else {
            return Some(Fault::Owner);
        };
        let (outs, _) = outputs(self.k, self.cfg.levels, &d.single(&col), c);
        let expected: Vec<Option<u32>> = outs
            .iter()
            .flat_map(|(_, rows)| rows.iter().map(|r| Some(r[0])))
            .collect();
        let posted: Vec<Option<u32>> = self.view.posts[at..at + count].iter().map(|p| p.sent[j]).collect();
        Some(if posted == expected { Fault::Owner } else { Fault::Member })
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
    /// Three rounds per step: open one sign at the end of every block but
    /// the last. The signs of a step are ones up to the price's block and
    /// zeros after it, so all of them are a function of the price.
    pub(crate) fn search(&mut self, live: &[Dealt], bound: u32) -> Result<usize> {
        let mut lo = 0;
        let mut size = self.cfg.levels;
        let mut tested = 0;
        for (i, s) in self.cfg.steps().into_iter().enumerate() {
            let round = 3 + 3 * i;
            size >>= s;
            let xs: Vec<(usize, Row)> = (1..1usize << s)
                .map(|b| (tested + b - 1, self.excess(live, lo + b * size - 1)))
                .collect();
            tested += xs.len();
            let signs: Row = if self.fixture.leak {
                let items = xs.into_iter().map(|(q, x)| open("excess", q, x)).collect();
                let half = self.k.p / 2;
                let values = self.open_all(round, items)?;
                values.into_iter().map(|v| u32::from(v > 0 && v <= half)).collect()
            } else {
                let index: Vec<usize> = xs.iter().map(|x| x.0).collect();
                let bits = self.gts(round, xs, bound)?;
                let items = index.into_iter().zip(bits).map(|(q, b)| open("sign", q, b)).collect();
                self.open_all(round + 2, items)?
            };
            let above = signs.iter().take_while(|&&b| b == 1).count();
            if signs[above..].iter().any(|&b| b != 0) {
                return Err(Error::Sign);
            }
            lo += above * size;
        }
        Ok(lo)
    }
    fn coefficient(&mut self) -> u32 {
        let k = self.k;
        let beacon = self.beacon.as_mut().expect("the beacon is opened first");
        loop {
            let x = beacon.next(k);
            if x != 0 {
                return x;
            }
        }
    }
    fn allocate(&mut self, live: Vec<Dealt>, bound: u32, p: usize) -> Result<()> {
        let k = self.k;
        let bit = self.cfg.mode == Mode::Bit;
        let round = 3 + 3 * self.cfg.steps().len();
        let mut turn = self.sub(&self.constant(0), &self.excess(&live, p));
        let mut turns = vec![];
        let mut stricts = vec![];
        for d in &live {
            turns.push(turn.clone());
            stricts.push(self.sum(&d.w[p + 1..]));
            turn = self.sub(&turn, &d.w[p]);
        }
        let fills: Vec<Row> = if bit {
            let firsts = self.gts(round, live.iter().map(|d| d.i).zip(turns).collect(), bound)?;
            let reqs = live
                .iter()
                .zip(firsts)
                .map(|(d, f)| ("take", d.i, d.w[p].clone(), f))
                .collect();
            let takes = self.products(round + 2, reqs)?;
            stricts.iter().zip(takes).map(|(s, t)| self.add(s, &t)).collect()
        } else {
            let reqs = live
                .iter()
                .zip(turns)
                .map(|(d, t)| ("take", d.i, d.w[p].clone(), t))
                .collect();
            self.products(round, reqs)?
        };
        if bit {
            let mut conservation = self.constant(0);
            for (d, fill) in live.iter().zip(&fills) {
                k.axpy(&mut conservation, 1, &self.sub(fill, &d.supply));
            }
            let mut acc = self.constant(0);
            let c = self.coefficient();
            k.axpy(&mut acc, c, &conservation);
            let reqs = live
                .iter()
                .zip(&fills)
                .zip(&stricts)
                .map(|((d, fill), s)| {
                    let a = self.sub(fill, s);
                    let b = self.sub(&d.w[p], &a);
                    ("argmax", d.i, a, b)
                })
                .collect();
            for term in self.products(round + 3, reqs)? {
                let c = self.coefficient();
                k.axpy(&mut acc, c, &term)
            }
            let cert = self.open_one(round + 4, "certificate", 0, &acc)?;
            if cert != 0 {
                return Err(Error::Certificate);
            }
            self.stats.certificate = Some(cert)
        }
        let mut items = vec![];
        for (q, (mut d, fill)) in live.into_iter().zip(fills).enumerate() {
            let z = if self.fixture.no_pad {
                self.pads[d.i] = 0;
                fill
            } else {
                if !d.mine && self.fixture.forced.is_some() {
                    let delta = self.delta(&self.add(&fill, &d.pad), q);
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
            items.push(open("fill", d.i, z));
        }
        let index: Vec<usize> = items.iter().map(|it| it.index).collect();
        let values = self.open_all(round + if bit { 5 } else { 1 }, items)?;
        for (i, v) in index.into_iter().zip(values) {
            self.stats.padded[i] = Some(v)
        }
        Ok(())
    }
}
