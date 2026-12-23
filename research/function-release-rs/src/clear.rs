use super::*;
use mask::{Answer, Channel, Hello, Mask, Record, Roster, Scale, WrongAnswer, read_answer};
use pqtr_core::auth::Transcript;
use pqtr_sched::{Cell, Reservation, Ticket};
use view::At;
use world::World;

/// One posted order as the validators hold it: the ticket's sharings,
/// rotated by the public difference.
pub(crate) struct Placed {
    pub i: usize,
    /// Per price digit: the indicator of the limit's digit. `reach` turns it
    /// into "units here, if every digit above is the price's".
    pub digits: Vec<Vec<Row>>,
    scale: Vec<Option<Scale>>,
    /// The side bit; for blocks `reach` turns `supply` into units while `sell`
    /// stays the 0/1 side indicator `[\varsigma_o]`.
    pub supply: Row,
    pub sell: Row,
    lot: Option<Row>,
    /// Units whose digits so far are the price's, and units above the price
    /// so far.
    pub at: Row,
    pub strict: Row,
    /// The order's book, when books are coupled.
    pub good: usize,
    pad: Row,
    /// What a forced run has to move, and how.
    ideal: Option<Ideal>,
}

/// The order behind a ticket, and where its random scalars and pad come from.
pub(crate) struct Ideal {
    digits: Vec<u32>,
    side: u32,
    scalars: Vec<Option<At>>,
    /// Fixed for the adversary's own order: it knows the pad.
    pad: At,
}

impl Placed {
    /// A mask rotated by what the owner published.
    pub fn new(
        k: Field,
        i: usize,
        mask: Mask,
        public: &Fields,
        one: Row,
        ideal: Option<Ideal>,
    ) -> Self {
        let turn = |table: Vec<Row>, by: u32| -> Vec<Row> {
            let size = table.len();
            (0..size)
                .map(|h| table[(h + size - by as usize) % size].clone())
                .collect()
        };
        // c XOR r = c + (1 - 2c) r; the scaled side bit likewise, from a.
        let flip = |c: u32, r: &Row, one: &Row| -> Row {
            if c == 0 {
                r.clone()
            } else {
                one.iter().zip(r).map(|(&a, &r)| k.sub(a, r)).collect()
            }
        };
        let lot = mask.lot.as_ref().map(|l| {
            let a = &mask.scale[0].as_ref().expect("blocks scale every digit").a;
            flip(public.side, l, a)
        });
        let at = if mask.quantity.is_empty() {
            one.clone()
        } else {
            let mut q = vec![0; one.len()];
            for (b, (&c, r)) in public.quantity.iter().zip(&mask.quantity).enumerate() {
                k.axpy(&mut q, 1 << b, &flip(c, r, &one))
            }
            q
        };
        let sell = flip(public.side, &mask.side, &one);
        Self {
            i,
            supply: sell.clone(),
            sell,
            digits: mask
                .digits
                .into_iter()
                .zip(&public.digits)
                .map(|(t, &d)| turn(t, d))
                .collect(),
            scale: mask
                .scale
                .into_iter()
                .zip(&public.digits)
                .map(|(s, &d)| {
                    s.map(|s| Scale {
                        a: s.a,
                        table: turn(s.table, d),
                    })
                })
                .collect(),
            lot,
            at,
            strict: vec![0; one.len()],
            good: 0,
            pad: mask.pad,
            ideal,
        }
    }
    #[cfg(test)]
    pub fn units(&self) -> Row {
        self.at.clone()
    }
    /// Shares of a given one-digit order, for tests of the search alone.
    #[cfg(test)]
    pub fn plain(i: usize, units: Vec<Row>, supply: Row) -> Self {
        let n = supply.len();
        Self {
            i,
            digits: vec![units],
            scale: vec![None],
            sell: supply.clone(),
            supply,
            lot: None,
            at: vec![1; n],
            strict: vec![0; n],
            good: 0,
            pad: vec![0; n],
            ideal: None,
        }
    }
}

/// One book's orders for the fills: indices of live orders in ticket order;
/// the units the venue adds to its supply (a field element: the sets minted,
/// or merged if negative); whether units may be left unsold, at price 0.
pub(crate) struct Book {
    pub orders: Vec<usize>,
    pub added: u32,
    pub unsold: bool,
}

/// An owner's evidence that a validator answered it wrongly, with what a
/// judge reads on the chain beside it. Private to the owner until it chooses
/// to publish: see [WrongAnswer].
pub(crate) struct Accusation {
    pub order: usize,
    pub roster: Roster,
    pub contact: Hash,
    pub evidence: WrongAnswer,
}

impl Accusation {
    /// The validator that the chain's record and this evidence convict.
    pub fn judge(&self, cfg: &Config, board: &Board) -> Option<usize> {
        let on = Record {
            roots: &board.roots,
            round: board.at(ANSWERS),
            contact: &self.contact,
        };
        self.roster.convicts(on, cfg.terms(), &self.evidence)
    }
}

/// An owner between its request and its order.
struct Waiting {
    ticket: Ticket,
    holder: Hash,
    key: pqtr_sched::OneTimeKey,
    roster: Roster,
    channel: Channel,
    hellos: Vec<Hello>,
}

impl Engine {
    /// What an order's bits mean; the order's header binds it.
    fn policy(&self) -> Vec<u8> {
        let c = &self.cfg;
        let mut v = b"pqtr/frel/v2/order".to_vec();
        v.extend(c.field.p.to_le_bytes());
        v.extend((c.f as u32).to_le_bytes());
        v.extend((c.levels as u32).to_le_bytes());
        v.extend(c.digit.to_le_bytes());
        v.extend((c.bits as u32).to_le_bytes());
        v.push(c.mode as u8);
        if let Some(cp) = c.coupling {
            v.extend((cp.goods as u32).to_le_bytes());
            v.extend(cp.set.to_le_bytes());
        }
        v
    }

    /// The batch: tickets and orders, the decision, the price, the fills.
    /// When it ends, or stops, the validators erase their shares: the
    /// stock's rest here, the tickets and all rows computed with them as
    /// they go out of scope (see `wipe`).
    pub(crate) fn run(&mut self, orders: &[Order]) -> Result<Outcome> {
        let end = self.batch(orders);
        self.stock = None;
        end
    }

    fn batch(&mut self, orders: &[Order]) -> Result<Outcome> {
        let Config { levels, bits, .. } = self.cfg;
        let max = if bits == 0 { 1 } else { (1 << bits) - 1 };
        let fits = |o: &Order| {
            o.limit < levels
                && if bits == 0 {
                    o.quantity == 1
                } else {
                    o.quantity <= max as u32
                }
        };
        let goods = self.cfg.coupling.map_or(1, |c| c.goods);
        if orders.len().max(1) * max > self.k.p as usize / 2
            || !orders.iter().all(fits)
            || orders.iter().any(|o| o.good >= goods)
        {
            return Err(Error::Invalid);
        }
        self.stats.padded = vec![None; orders.len()];
        let mut live = self.place(orders)?;
        if let Some((i, units)) = self.fixture.crooked.clone() {
            live[i].digits[0] = units.into_iter().map(|u| self.share(u)).collect()
        }
        for d in &mut live {
            for &j in &self.fixture.turn {
                for row in d.digits.iter_mut().flatten() {
                    row[j] = self.k.add(row[j], 1);
                }
            }
        }
        let units = live.len().max(1) * max;
        if let Some(c) = self.cfg.coupling {
            if 2 * c.bound(units, levels) + 1 > self.k.p as usize {
                return Err(Error::Invalid);
            }
            let (prices, y) = self.coupled(&mut live, c, units)?;
            self.stats.prices = prices;
            self.stats.minted = Some(y);
            let added = if y >= 0 {
                y as u32
            } else {
                self.k.sub(0, (-y) as u32)
            };
            let books: Vec<Book> = (0..c.goods)
                .map(|g| Book {
                    orders: (0..live.len()).filter(|&o| live[o].good == g).collect(),
                    added,
                    unsold: true,
                })
                .collect();
            self.allocate(live, &books, c.bound(units, levels) as u32)?;
        } else {
            let bound = units as u32;
            let price = self.search(&mut live, bound)?;
            self.stats.price = price;
            let everyone = Book {
                orders: (0..live.len()).collect(),
                added: 0,
                unsold: false,
            };
            self.allocate(live, &[everyone], bound)?;
        }
        Ok(std::mem::take(&mut self.stats))
    }

    /// The ideal dealer's ticket, from the tape: the same sharings with the
    /// same linear relations as `prep` makes. When the public orders are
    /// forced, the random order is moved to fit.
    pub(crate) fn ideal_mask(&mut self, i: usize, o: &Order) -> (Mask, Ideal) {
        let k = self.k;
        let s = self.cfg.shape();
        let start = self.tape.len();
        let widths = s.digits();
        let mut fields = Fields {
            digits: widths.iter().map(|&w| self.draw_bits(w)).collect(),
            side: self.draw_bits(1),
            quantity: (0..s.bits).map(|_| self.draw_bits(1)).collect(),
        };
        let real = Fields::of(&s, o.limit, o.sell, o.quantity);
        if let Some(want) = self
            .fixture
            .forced_orders
            .get(i)
            .and_then(|b| Fields::decode(&s, b))
        {
            fields = real.minus(&s, &want);
            let flat = fields
                .digits
                .iter()
                .chain([&fields.side])
                .chain(&fields.quantity);
            for (at, &v) in flat.enumerate() {
                self.tape[start + at] = v
            }
        }
        // An indicator vector times x: entry 0 is x minus the others.
        let table = |e: &mut Self, x: u32, whole: Row, w: u32, z: u32| -> Vec<Row> {
            let mut out = vec![whole];
            for h in 1..1 << w {
                let row = e.share(if h == z { x } else { 0 });
                out[0] = e.sub(&out[0], &row);
                out.push(row)
            }
            out
        };
        let mut digits = vec![];
        for (&w, &z) in widths.iter().zip(&fields.digits) {
            let one = self.constant(1);
            digits.push(table(self, 1, one, w, z))
        }
        let side = self.share(fields.side);
        let quantity = fields.quantity.iter().map(|&b| self.share(b)).collect();
        let mut scalars = vec![];
        let mut scale = vec![];
        for (j, (&w, &z)) in widths.iter().zip(&fields.digits).enumerate() {
            let (pos, made) = if s.scaled(j) {
                let pos = self.tape.len();
                let x = self.draw();
                let a = self.share(x);
                (
                    Some(pos),
                    Some(Scale {
                        table: table(self, x, a.clone(), w, z),
                        a,
                    }),
                )
            } else {
                (None, None)
            };
            scalars.push(pos);
            scale.push(made)
        }
        let lot = (s.bits > 0).then(|| {
            let x = self.tape[scalars[0].unwrap()];
            self.share(k.mul(x, fields.side))
        });
        let pad_pos = self.tape.len();
        let rho = self.draw();
        let pad = self.share(rho);
        if o.mine {
            let own: Row = self.tape[start..start + widths.len() + 1 + s.bits].to_vec();
            self.view.owner.extend(own);
            self.view.owner.push(rho)
        }
        let ideal = Ideal {
            digits: real.digits,
            side: real.side,
            scalars: scalars.into_iter().map(|p| p.map(At::Tape)).collect(),
            pad: if o.mine { At::Fixed } else { At::Tape(pad_pos) },
        };
        (
            Mask {
                digits,
                side,
                quantity,
                scale,
                lot,
                pad,
            },
            ideal,
        )
    }

    /// Every owner reserves a ticket, learns its mask, and posts its order;
    /// the chain decides which tickets are in; every validator rotates.
    pub(crate) fn place(&mut self, orders: &[Order]) -> Result<Vec<Placed>> {
        let k = self.k;
        let s = self.cfg.shape();
        // Masks leave the stock whether or not their tickets bring an order.
        let mut stock = self
            .stock
            .as_mut()
            .map(|s| std::mem::take(&mut s.masks).into_iter());
        let mut masks = vec![];
        for (i, o) in orders.iter().enumerate() {
            masks.push(match &mut stock {
                Some(masks) => {
                    let mut mask = masks.next().ok_or(Error::Offline)?;
                    self.fit_mask(i, &mut mask, o);
                    let real = Fields::of(&s, o.limit, o.sell, o.quantity);
                    let ideal = Ideal {
                        digits: real.digits,
                        side: real.side,
                        scalars: (0..s.digits().len())
                            .map(|j| s.scaled(j).then_some(At::Stock))
                            .collect(),
                        pad: if o.mine { At::Fixed } else { At::Stock },
                    };
                    (mask, Some(ideal))
                }
                None => {
                    let (mask, ideal) = self.ideal_mask(i, o);
                    (mask, Some(ideal))
                }
            })
        }
        let answers: Vec<Vec<Row>> = masks.iter().map(|(m, _)| m.answer(k, &s)).collect();
        let waiting = self.reserve(orders.len())?;
        let got = match (&waiting, &mut self.net) {
            (Some(w), Some(net)) => Self::answers(net, &self.fixture, &self.absent, k, w, &answers),
            _ => vec![],
        };
        let mut got = got.into_iter();
        let mut posts = vec![];
        for (i, (o, rows)) in orders.iter().zip(&answers).enumerate() {
            let values = match &waiting {
                Some(w) => {
                    let w = &w[i];
                    let got = got.next().expect("one owner's answers per order");
                    let len = rows.len();
                    let read: Vec<Option<Row>> = got
                        .iter()
                        .enumerate()
                        .map(|(j, a)| w.roster.read(k, &w.channel, j, a.as_ref()?, len))
                        .collect();
                    if self.watch.is_some_and(|j| !self.absent.contains(&j)) {
                        let j = self.watch.unwrap();
                        self.columns.push((i, rows.iter().map(|r| r[j]).collect()))
                    }
                    let columns: Vec<Vec<Option<u32>>> = (0..rows.len())
                        .map(|q| read.iter().map(|r| r.as_ref().map(|r| r[q])).collect())
                        .collect();
                    let decoded: Option<Vec<_>> =
                        columns.iter().map(|c| self.code.decode(c)).collect();
                    decoded.map(|decoded| {
                        let bad: BTreeSet<usize> =
                            decoded.iter().flat_map(|d| d.1.iter().copied()).collect();
                        let right: Vec<usize> = (0..self.n)
                            .filter(|j| read[*j].is_some() && !bad.contains(j))
                            .collect();
                        for j in (0..self.n).filter(|j| got[*j].is_some() && !right.contains(j)) {
                            let e = w.roster.accuse(
                                self.cfg.terms(),
                                &w.channel,
                                &w.hellos,
                                &got,
                                j,
                                &right,
                            );
                            if let (Some(evidence), Some(net)) = (e, &self.net) {
                                let roster = net.world.roster(w.ticket, &self.policy());
                                self.accusations.push(Accusation {
                                    order: i,
                                    roster,
                                    contact: w.channel.contact,
                                    evidence,
                                })
                            }
                        }
                        decoded.into_iter().map(|d| d.0).collect::<Row>()
                    })
                }
                _ => rows
                    .iter()
                    .map(|r| self.code.checked(r))
                    .collect::<Option<Row>>(),
            };
            posts.push(match values {
                Some(values) => {
                    let (mask, pad) = read_answer(k, &s, &values);
                    self.pads.push(pad);
                    if self.stock.is_some() && o.mine {
                        self.view.owner.extend(&values)
                    }
                    let real = Fields::of(&s, o.limit, o.sell, o.quantity);
                    let mut bytes = real.minus(&s, &mask).encode(&s);
                    if o.malformed {
                        bytes.push(0)
                    }
                    Some(bytes)
                }
                None => {
                    self.pads.push(0);
                    None
                }
            })
        }
        let posts = self.admit(waiting, posts)?;
        let mut live = vec![];
        for (i, (post, (mask, ideal))) in posts.into_iter().zip(masks).enumerate() {
            let Some(bytes) = post else {
                self.stats.rejected.push((i, Error::Blank));
                continue;
            };
            let public = Fields::decode(&s, &bytes);
            self.view.orders.push(bytes);
            match public {
                Some(public) => {
                    let mut d = Placed::new(k, i, mask, &public, self.constant(1), ideal);
                    d.good = orders[i].good;
                    if self.cfg.coupling.is_some() {
                        self.view.goods.push(d.good)
                    }
                    live.push(d)
                }
                None => self.stats.rejected.push((i, Error::Invalid)),
            }
        }
        Ok(live)
    }

    /// One block of funded requests, each with its owner's contact, and the
    /// block with the one receipt that covers them.
    fn reserve(&mut self, count: usize) -> Result<Option<Vec<Waiting>>> {
        let policy = self.policy();
        let Some(net) = self.net.as_mut() else {
            return Ok(None);
        };
        let seed = sha3_256(&[b"pqtr/frel/v2/owners", &self.seed.to_le_bytes()]);
        let mut coins = Draw::keyed(&seed, b"kem");
        let mut out = vec![];
        for i in 0..count {
            let (key, holder) = World::holder(&seed, i);
            let ticket = net.world.next_free().map_err(|_| Error::Admission)?;
            let roster = net.world.roster(ticket, &policy);
            let (channel, hellos) = roster.hello(&mut || coins.bytes32());
            let r = Reservation { ticket, holder };
            net.world
                .request(r, channel.contact)
                .map_err(|_| Error::Admission)?;
            // Reservation, funding reference, contact.
            net.traffic.request_bytes += Reservation::LEN + 64;
            out.push(Waiting {
                ticket,
                holder,
                key,
                roster,
                channel,
                hellos,
            })
        }
        net.world.acknowledge().map_err(|_| Error::Admission)?;
        Ok(Some(out))
    }

    /// The round of answers. Every validator answers every owner whose
    /// reservation is final and acknowledged, under the contact on record,
    /// in one transcript, and signs its statement; every owner takes the
    /// answers that open under the statements on the board. Returns, per
    /// owner, each validator's answer.
    fn answers(
        net: &mut Net,
        fx: &Fixture,
        absent: &[usize],
        k: Field,
        waiting: &[Waiting],
        rows: &[Vec<Row>],
    ) -> Vec<Vec<Option<Answer>>> {
        let n = net.reg.pki.len();
        let mut got: Vec<Vec<Option<Answer>>> = waiting.iter().map(|_| vec![None; n]).collect();
        let round = net.board.at(ANSWERS);
        for j in 0..n {
            if absent.contains(&j) || fx.silent.contains(&j) {
                continue;
            }
            let mut t = Transcript::new(j as u32, round, net.world.salt(j));
            let mut sent = vec![];
            for (i, w) in waiting.iter().enumerate() {
                let Some(contact) = net.world.contact(w.ticket.index).copied() else {
                    continue;
                };
                let mut shares: Row = rows[i].iter().map(|r| r[j]).collect();
                if fx.wrong.contains(&j) {
                    shares.iter_mut().for_each(|x| *x = k.add(*x, 1))
                }
                if fx.wide.contains(&j) {
                    shares[0] = k.p
                }
                let pair = net.world.ticket_key(j, w.ticket);
                let Ok(body) =
                    w.roster
                        .answer(k, j, pair.private_key(), &contact, &w.hellos[j], &shares)
                else {
                    continue;
                };
                let handle = t
                    .register(w.roster.address(&contact), &body)
                    .expect("one answer per ticket");
                sent.push((i, contact, body, handle))
            }
            let closed = t.close([0; 32]);
            net.board.post(net.reg.pki.sign(closed.statement()));
            net.traffic.signatures += 1;
            for (i, contact, body, handle) in sent {
                let mut answer = Answer {
                    body,
                    opening: closed.opening(handle).unwrap(),
                };
                let w = &waiting[i];
                if w.ticket.index == 0 {
                    let hello = &w.hellos[j];
                    net.traffic.owner_sends +=
                        hello.ciphertext.len() + 32 * hello.path.siblings.len();
                    net.traffic.owner_gets += answer.body.len() + answer.opening.wire_len();
                }
                // Someone on the path changes it: unreadable.
                if fx.tamper.contains(&j) && fx.only.is_none_or(|i| i == w.ticket.index as usize) {
                    answer.body[0] ^= 1
                }
                if w.roster.is_from(
                    Record {
                        roots: &net.board.roots,
                        round,
                        contact: &contact,
                    },
                    j,
                    &answer,
                ) {
                    got[i][j] = Some(answer)
                }
            }
        }
        got
    }

    /// The owners' cells, the decision, and the order bytes it includes.
    fn admit(
        &mut self,
        waiting: Option<Vec<Waiting>>,
        posts: Vec<Option<Vec<u8>>>,
    ) -> Result<Vec<Option<Vec<u8>>>> {
        let (Some(net), Some(waiting)) = (self.net.as_mut(), waiting) else {
            return Ok(posts);
        };
        let mut rosters = vec![];
        for (w, payload) in waiting.into_iter().zip(posts) {
            let Some(payload) = payload else {
                net.posted.push(None);
                rosters.push(w.roster);
                continue;
            };
            let bytes = w.roster.order(&payload);
            let r = Reservation {
                ticket: w.ticket,
                holder: w.holder,
            };
            let cell = Cell::new(r, w.key, bytes.clone()).map_err(|_| Error::Admission)?;
            net.traffic.cell_bytes += cell.encode().len();
            net.traffic.order_bytes += bytes.len();
            net.world.admit(&cell).map_err(|_| Error::Admission)?;
            net.posted.push(Some(Posted {
                bytes,
                ticket: w.ticket.index,
            }));
            rosters.push(w.roster)
        }
        let decision = net.world.decide().map_err(|_| Error::Admission)?;
        let tickets: Vec<u32> = net.posted.iter().flatten().map(|s| s.ticket).collect();
        if decision.included().unwrap_or(&[]) != tickets {
            return Err(Error::Admission);
        }
        net.session = sha3_256(&[
            b"pqtr/frel/v2/online",
            &net.reg.tag.encode(),
            &decision.founding(),
        ]);
        // A header for another ticket, roster or policy is no order either:
        // it leaves an empty payload.
        let payload = |(p, r): (&Option<Posted>, &Roster)| {
            p.as_ref()
                .map(|p| r.payload(&p.bytes).unwrap_or(&[]).to_vec())
        };
        Ok(net.posted.iter().zip(&rosters).map(payload).collect())
    }

    /// Turn digit j's indicators into units that reach this digit: open the
    /// units (or the bit) that reached it minus the ticket's random scalar;
    /// the product is then linear. One post per order.
    pub(crate) fn reach(&mut self, live: &mut [Placed], j: usize) -> Result<()> {
        let k = self.k;
        if !self.cfg.shape().scaled(j) {
            return Ok(());
        }
        let mut items = vec![];
        for (q, d) in live.iter_mut().enumerate() {
            let s = d.scale[j].as_mut().expect("a scaled digit");
            if let Some(ideal) = &d.ideal {
                // Move the scalar, and what was multiplied by it, to fit a
                // forced opening.
                let change = self.k.sub(0, self.delta(&self.sub(&d.at, &s.a), q));
                match ideal.scalars[j].unwrap() {
                    At::Tape(at) => self.shift(&mut s.a, at, change),
                    _ if change == 0 => (),
                    _ => {
                        self.nudge(&mut s.a, change);
                        // The scalars of unscaled digits are not dealt.
                        let first = usize::from(!self.cfg.shape().scaled(0));
                        self.moves.tickets[d.i].scalars[j - first] = change
                    }
                }
                self.nudge(&mut s.table[ideal.digits[j] as usize], change);
                if j == 0
                    && let Some(lot) = d.lot.as_mut().filter(|_| ideal.side == 1)
                {
                    self.nudge(lot, change)
                }
            }
            items.push(open(
                if j == 0 { "quantity" } else { "digit" },
                d.i,
                self.sub(&d.at, &s.a),
            ));
        }
        if items.is_empty() {
            return Ok(());
        }
        let opened = self.open_all(items)?;
        for (d, x) in live.iter_mut().zip(opened) {
            let s = d.scale[j].take().expect("a scaled digit");
            for (row, mut scaled) in d.digits[j].iter_mut().zip(s.table) {
                k.axpy(&mut scaled, x, row);
                *row = scaled
            }
            if j == 0 {
                let mut lot = d.lot.take().expect("blocks have a scaled side bit");
                k.axpy(&mut lot, x, &d.supply);
                d.supply = lot
            }
        }
        Ok(())
    }

    /// The price, digit by digit from the top, and each digit in steps. A
    /// step opens one sign at the end of every block but the last. The signs
    /// are ones up to the price's block and zeros after it, so all of them
    /// are a function of the price.
    pub(crate) fn search(&mut self, live: &mut [Placed], bound: u32) -> Result<usize> {
        let k = self.k;
        let mut price = 0;
        let mut tested = 0;
        for (j, steps) in self.cfg.steps().into_iter().enumerate() {
            self.reach(live, j)?;
            // Demand strictly above each value of this digit, minus supply.
            // Never post these rows.
            let mut size = 1usize << steps.iter().sum::<u32>();
            let mut excess = vec![self.constant(0); size];
            for d in live.iter() {
                k.axpy(&mut excess[size - 1], 1, &d.strict);
                k.axpy(&mut excess[size - 1], k.p - 1, &d.supply);
            }
            for h in (1..size).rev() {
                let mut row = excess[h].clone();
                for d in live.iter() {
                    k.axpy(&mut row, 1, &d.digits[j][h])
                }
                excess[h - 1] = row
            }
            let mut lo = 0;
            for s in steps {
                size >>= s;
                let xs: Vec<(usize, Row)> = (1..1usize << s)
                    .map(|b| (tested + b - 1, excess[lo + b * size - 1].clone()))
                    .collect();
                tested += xs.len();
                let signs: Row = if self.fixture.leak {
                    let items = xs.into_iter().map(|(q, x)| open("excess", q, x)).collect();
                    let half = k.p / 2;
                    let values = self.open_all(items)?;
                    values
                        .into_iter()
                        .map(|v| u32::from(v > 0 && v <= half))
                        .collect()
                } else {
                    let index: Vec<usize> = xs.iter().map(|x| x.0).collect();
                    let bits = self.gts(xs, bound)?;
                    let items = index
                        .into_iter()
                        .zip(bits)
                        .map(|(q, b)| open("sign", q, b))
                        .collect();
                    self.open_all(items)?
                };
                let above = signs.iter().take_while(|&&b| b == 1).count();
                if signs[above..].iter().any(|&b| b != 0) {
                    return Err(Error::Sign);
                }
                lo += above * size;
            }
            for d in live.iter_mut() {
                let mut units = std::mem::take(&mut d.digits[j]);
                for row in &units[lo + 1..] {
                    k.axpy(&mut d.strict, 1, row)
                }
                d.at = units.swap_remove(lo);
            }
            price = price << self.cfg.shape().digits()[j] | lo;
        }
        Ok(price)
    }

    /// Every order's fill as a sharing, computed with no opening that is not
    /// masked, so that an owner learns its fill and nothing else, for each
    /// book in `books`.
    ///
    /// Let R_o be the units left when order o's turn comes: the supply, less
    /// the units bid above the price, less the units at the price of the
    /// orders before o. The fill is q_o·[L_o > p*] + M_o − M_{o+1} with
    /// M_o = max(R_o, 0) (the telescoped clamp of docs/horizon §2.10): for an
    /// order not at the price the two maxima agree, and for one at the price
    /// the difference is min(max(R_o, 0), q_o). Every unit offered is
    /// demanded at the price or above (a seller bids for its own units at its
    /// limit), so in one book the residual after the last order is at most 0
    /// and M_b = 0. Units the venue adds have no such bid: at price 0 they
    /// may be left over (free disposal), and for such a book M_b is computed
    /// like the others, from one more place in the sequence. R_o only falls;
    /// the place where it stops being positive names an order at the price
    /// and stays hidden (`turning`).
    /// Side-aware crossing priority at `p*`: split each order's marginal units
    /// `at_o = q_o[L_o = p*]` into real sell supply `y_o^sell = at_o * sell_o`
    /// (one Beaver product per order) and real buy demand `y_o^buy = at_o - y_o^sell`.
    /// Starting from `left = added + S - D_>(p*) = added + A_<=(p*) - B_>(p*)`,
    /// ration `y_o^buy` in forward slot order `0..b` first and unsold `y_o^sell`
    /// buy-backs in reverse slot order `(0..b).rev()` second, so all crossing
    /// volume `min(B(p*), A(p*) + added)` trades, the shorter side at `p*`
    /// fills 100%, and forward slot priority rations only the longer side.
    pub(crate) fn clamp(
        &mut self,
        live: &[Placed],
        books: &[Book],
        bound: u32,
    ) -> Result<Vec<Row>> {
        let k = self.k;
        let side_reqs: Vec<_> = live
            .iter()
            .map(|d| ("side", d.i, d.at.clone(), d.sell.clone()))
            .collect();
        let at_sell = if side_reqs.is_empty() {
            vec![]
        } else {
            self.products(side_reqs)?
        };
        let at_buy: Vec<Row> = live
            .iter()
            .zip(&at_sell)
            .map(|(d, s)| self.sub(&d.at, s))
            .collect();
        let mut seqs = vec![];
        for b in books {
            let mut left = self.constant(b.added);
            for &o in &b.orders {
                k.axpy(&mut left, 1, &live[o].supply);
                k.axpy(&mut left, k.p - 1, &live[o].strict)
            }
            let mut r = Vec::with_capacity(2 * b.orders.len() + usize::from(b.unsold));
            for &o in &b.orders {
                r.push(left.clone());
                left = self.sub(&left, &at_buy[o]);
            }
            for &o in b.orders.iter().rev() {
                r.push(left.clone());
                left = self.sub(&left, &at_sell[o]);
            }
            if b.unsold {
                r.push(left)
            }
            seqs.push(r)
        }
        let turned = self.turnings(&seqs, bound)?;
        let mut reqs = vec![];
        for (t, r) in turned.iter().zip(&seqs) {
            let Clamp { size, count, .. } = t.shape;
            for o in 0..r.len() {
                let (j, q) = (o / size, o % size);
                if j + 1 < count {
                    reqs.push(("keep", reqs.len(), t.u[j + 1].clone(), r[o].clone()))
                }
                if q > 0 {
                    reqs.push(("clip", reqs.len(), t.v[q - 1].clone(), t.picked[o].clone()))
                }
            }
        }
        let mut terms = self.products(reqs)?.into_iter();
        let mut fills = vec![self.constant(0); live.len()];
        for ((b, t), r) in books.iter().zip(&turned).zip(&seqs) {
            let Clamp { size, count, .. } = t.shape;
            let mut kept = Vec::with_capacity(r.len() + 1);
            for o in 0..r.len() {
                let (j, q) = (o / size, o % size);
                let mut x = if j + 1 < count {
                    terms.next().expect("one term per kept slot")
                } else {
                    self.constant(0)
                };
                let clipped = if q > 0 {
                    terms.next().expect("one term per clipped slot")
                } else {
                    t.picked[o].clone()
                };
                k.axpy(&mut x, 1, &clipped);
                kept.push(x)
            }
            if !b.unsold {
                kept.push(self.constant(0));
            }
            let m_b = b.orders.len();
            for (at, &o) in b.orders.iter().enumerate() {
                let rev = 2 * m_b - 1 - at;
                let buy_take = self.sub(&kept[at], &kept[at + 1]);
                let sell_keep = self.sub(&kept[rev], &kept[rev + 1]);
                fills[o] = self.add(&live[o].strict, &self.add(&buy_take, &sell_keep))
            }
        }
        Ok(fills)
    }

    /// The fills of every book (see `clamp`), the extension-field certificate
    /// in mode `Bit` (`GF(8191^13)` at `p = 8191`, `8191^-13 ≈ 2^-169`), and
    /// the padded results.
    fn allocate(&mut self, live: Vec<Placed>, books: &[Book], bound: u32) -> Result<()> {
        let k = self.k;
        let fills = self.clamp(&live, books, bound)?;
        if self.cfg.mode == Mode::Bit {
            // The certificate: units are conserved, and every fill of a unit
            // order is all of it or nothing, weighted in the extension field
            // K = GF(p^d) \ {0} (d = 13 at p = 8191, error <= 1/(p^d - 1)).
            // The fills are a fixed function of the stock and the orders once
            // the posts before this round are in, and posts of this round are
            // corrected: the coins can open with the products.
            let ext = cert_ext(k);
            let reqs: Vec<_> = live
                .iter()
                .zip(&fills)
                .map(|(d, fill)| {
                    let a = self.sub(fill, &d.strict);
                    let b = self.sub(&d.at, &a);
                    ("argmax", d.i, a, b)
                })
                .collect();
            let coins = self.coins(2 * reqs.len())?;
            let (terms, coins) = self.products_and(reqs, coins)?;
            let mut weights = self.weights_from(&coins);
            let mut weight = || -> Wide {
                loop {
                    let w: Wide = (0..ext.d).map(|_| weights.next(k)).collect();
                    if w.iter().any(|&x| x != 0) {
                        break w;
                    }
                }
            };
            // Each book sells what it had. Coupled books may leave units
            // the venue added unsold at price 0, so for them the sum is not
            // checked: the certificate is a check of one book.
            let mut acc = vec![self.constant(0); ext.d];
            for b in books.iter().filter(|b| !b.unsold) {
                let mut conservation = self.constant(k.sub(0, b.added));
                for &o in &b.orders {
                    k.axpy(&mut conservation, 1, &self.sub(&fills[o], &live[o].supply));
                }
                let gamma = weight();
                for (limb, &w) in acc.iter_mut().zip(&gamma) {
                    k.axpy(limb, w, &conservation);
                }
            }
            for term in terms {
                let gamma = weight();
                for (limb, &w) in acc.iter_mut().zip(&gamma) {
                    k.axpy(limb, w, &term);
                }
            }
            let cert_items = acc
                .into_iter()
                .enumerate()
                .map(|(c, row)| open("certificate", c, row))
                .collect();
            let cert = self.open_all(cert_items)?;
            if cert.iter().any(|&v| v != 0) {
                return Err(Error::Certificate);
            }
            self.stats.certificate = Some(0);
        }
        let mut items = vec![];
        for (q, (mut d, fill)) in live.into_iter().zip(fills).enumerate() {
            let z = if self.fixture.no_pad {
                self.pads[d.i] = 0;
                fill
            } else {
                if self.fixture.forced.is_some()
                    && let Some(ideal) = &d.ideal
                {
                    let delta = self.delta(&self.add(&fill, &d.pad), q);
                    match ideal.pad {
                        At::Fixed => (),
                        At::Tape(at) => {
                            self.shift(&mut d.pad, at, delta);
                            self.pads[d.i] = self.tape[at]
                        }
                        At::Stock => {
                            self.nudge(&mut d.pad, delta);
                            self.pads[d.i] = k.add(self.pads[d.i], delta);
                            self.moves.tickets[d.i].pad = delta
                        }
                    }
                }
                self.add(&fill, &d.pad)
            };
            items.push(open("fill", d.i, z));
        }
        let index: Vec<usize> = items.iter().map(|it| it.index).collect();
        let values = self.open_all(items)?;
        for (i, v) in index.into_iter().zip(values) {
            self.stats.padded[i] = Some(v)
        }
        Ok(())
    }
}
